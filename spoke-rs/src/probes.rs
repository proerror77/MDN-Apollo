use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::config::{LocalState, SpokeRuntimeConfig};

#[cfg(unix)]
pub(crate) fn kill_child_process_group(child: &tokio::process::Child) {
    if let Some(pid) = child.id() {
        if let Ok(raw_pid) = i32::try_from(pid) {
            if let Some(pgid) = rustix::process::Pid::from_raw(raw_pid) {
                let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL);
            }
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn kill_child_process_group(_child: &tokio::process::Child) {}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpProbeConfig {
    pub name: Option<String>,
    pub url: String,
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub expect_ontology_release: bool,
    #[serde(default)]
    pub expect_candidate_digest: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandProbeConfig {
    pub name: Option<String>,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthProbesConfig {
    #[serde(default)]
    pub http: Vec<HttpProbeConfig>,
    #[serde(default)]
    pub commands: Vec<CommandProbeConfig>,
}

#[derive(Debug, Clone)]
pub struct ProbeRunResult {
    pub ok: bool,
    pub health_status: String,
    pub last_verified_at: Option<String>,
    pub checks: Value,
    pub blocked_reason: Option<String>,
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

pub fn is_transient_reqwest_error(err: &reqwest::Error) -> bool {
    let msg = format!("{err:?} {err}").to_ascii_lowercase();
    err.is_connect() && msg.contains("reset")
        || msg.contains("connection reset")
        || msg.contains("broken pipe")
        || msg.contains("socket hang up")
        || msg.contains("premature close")
        || msg.contains("incomplete message")
}

async fn http_get_probe(
    client: &reqwest::Client,
    url: &str,
    timeout_ms: u64,
) -> Result<(u16, String), String> {
    let timeout = Duration::from_millis(timeout_ms);
    let send_once = || async {
        let resp = client
            .get(url)
            .header("accept", "application/json")
            .header("connection", "close")
            .timeout(timeout)
            .send()
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        Ok::<(u16, String), reqwest::Error>((status, text))
    };

    match send_once().await {
        Ok(res) => Ok(res),
        Err(err) if is_transient_reqwest_error(&err) => {
            send_once().await.map_err(|e| e.to_string())
        }
        Err(err) => Err(err.to_string()),
    }
}

pub async fn run_configured_probes(
    client: &reqwest::Client,
    config: &SpokeRuntimeConfig,
    state: &LocalState,
    probe_at_iso: &str,
) -> Option<ProbeRunResult> {
    let effective_cfg = if let Some(ref p) = config.health_probes {
        p.clone()
    } else {
        let url = config.health_url.as_ref()?;
        HealthProbesConfig {
            http: vec![HttpProbeConfig {
                name: Some("default".to_string()),
                url: url.clone(),
                timeout_ms: Some(5_000),
                expect_ontology_release: false,
                expect_candidate_digest: false,
            }],
            commands: Vec::new(),
        }
    };

    if effective_cfg.http.is_empty() && effective_cfg.commands.is_empty() {
        return None;
    }

    let mut checks = Map::new();
    let mut failures = Vec::new();

    for (i, p) in effective_cfg.http.iter().enumerate() {
        let name = p.name.clone().unwrap_or_else(|| format!("http_{i}"));
        let timeout_ms = p.timeout_ms.unwrap_or(5_000).max(100);
        match http_get_probe(client, &p.url, timeout_ms).await {
            Ok((status, text)) => {
                let ok_status = (200..300).contains(&status);
                if !ok_status {
                    checks.insert(
                        name.clone(),
                        json!({
                            "ok": false,
                            "kind": "http",
                            "statusCode": status,
                            "error": format!("HTTP {status}"),
                        }),
                    );
                    failures.push(format!("{name}:HTTP_{status}"));
                    continue;
                }

                let parsed: Option<Value> = if text.trim().is_empty() {
                    None
                } else {
                    serde_json::from_str(&text).ok()
                };

                if let Some(obj) = parsed.as_ref().and_then(Value::as_object) {
                    let payload_unhealthy = obj.get("ok").and_then(Value::as_bool) == Some(false)
                        || matches!(
                            obj.get("status").and_then(Value::as_str),
                            Some("error" | "unhealthy")
                        );
                    if payload_unhealthy {
                        let reason = obj
                            .get("error")
                            .and_then(Value::as_str)
                            .or_else(|| obj.get("status").and_then(Value::as_str))
                            .unwrap_or("unhealthy_payload")
                            .to_string();
                        checks.insert(
                            name.clone(),
                            json!({
                                "ok": false,
                                "kind": "http",
                                "statusCode": status,
                                "error": reason,
                            }),
                        );
                        failures.push(format!("{name}:{reason}"));
                        continue;
                    }
                }

                if p.expect_ontology_release {
                    if let Some(ref expected_rel) = state.ontology_release {
                        let observed = parsed
                            .as_ref()
                            .and_then(Value::as_object)
                            .and_then(|obj| {
                                obj.get("ontologyRelease")
                                    .and_then(Value::as_str)
                                    .or_else(|| obj.get("release").and_then(Value::as_str))
                                    .or_else(|| {
                                        obj.get("ontology")
                                            .and_then(Value::as_object)
                                            .and_then(|o| {
                                                o.get("release")
                                                    .and_then(Value::as_str)
                                                    .or_else(|| {
                                                        o.get("version").and_then(Value::as_str)
                                                    })
                                            })
                                    })
                            });
                        if observed != Some(expected_rel.as_str()) {
                            let obs_display = observed.unwrap_or("null");
                            checks.insert(
                                name.clone(),
                                json!({
                                    "ok": false,
                                    "kind": "http",
                                    "statusCode": status,
                                    "error": format!("ontology_release_mismatch: expected {expected_rel}, got {obs_display}"),
                                }),
                            );
                            failures.push(format!("{name}:ontology_release_mismatch"));
                            continue;
                        }
                    }
                }

                if let Some(ref expected_cand) = state.active_candidate_digest {
                    let observed_cand = parsed
                        .as_ref()
                        .and_then(Value::as_object)
                        .and_then(|obj| {
                            obj.get("active_candidate_digest")
                                .and_then(Value::as_str)
                                .or_else(|| obj.get("activeCandidateDigest").and_then(Value::as_str))
                                .or_else(|| {
                                    obj.get("evolve_provenance")
                                        .and_then(Value::as_object)
                                        .and_then(|p| p.get("candidate_digest"))
                                        .and_then(Value::as_str)
                                })
                                .or_else(|| obj.get("candidate_digest").and_then(Value::as_str))
                                .or_else(|| obj.get("candidateDigest").and_then(Value::as_str))
                        });
                    if (observed_cand.is_some() && observed_cand != Some(expected_cand.as_str()))
                        || (p.expect_candidate_digest
                            && observed_cand != Some(expected_cand.as_str()))
                    {
                        let obs_display = observed_cand.unwrap_or("null");
                        checks.insert(
                            name.clone(),
                            json!({
                                "ok": false,
                                "kind": "http",
                                "statusCode": status,
                                "error": format!("candidate_digest_mismatch: expected {expected_cand}, got {obs_display}"),
                            }),
                        );
                        failures.push(format!("{name}:candidate_digest_mismatch"));
                        continue;
                    }
                }

                checks.insert(
                    name,
                    json!({
                        "ok": true,
                        "kind": "http",
                        "statusCode": status,
                    }),
                );
            }
            Err(err) => {
                checks.insert(
                    name.clone(),
                    json!({
                        "ok": false,
                        "kind": "http",
                        "error": err,
                    }),
                );
                failures.push(format!("{name}:{err}"));
            }
        }
    }

    for (i, c) in effective_cfg.commands.iter().enumerate() {
        let name = c.name.clone().unwrap_or_else(|| format!("command_{i}"));
        let timeout_ms = c.timeout_ms.unwrap_or(5_000).max(100);
        let mut cmd = Command::new(&c.command);
        cmd.env_remove("MDN_PREPARED_RECOVERY")
            .env_remove("MDN_PREPARED_FORWARD")
            .args(&c.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);

        let mut child = match cmd.spawn() {
            Ok(ch) => ch,
            Err(err) => {
                let err_msg = err.to_string();
                checks.insert(
                    name.clone(),
                    json!({
                        "ok": false,
                        "kind": "command",
                        "error": err_msg,
                    }),
                );
                failures.push(format!("{name}:{err_msg}"));
                continue;
            }
        };
        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();
        let stdout_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(ref mut out) = stdout_pipe {
                let _ = out.read_to_end(&mut buf).await;
            }
            buf
        });
        let stderr_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(ref mut err) = stderr_pipe {
                let _ = err.read_to_end(&mut buf).await;
            }
            buf
        });

        match tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait()).await {
            Ok(Ok(status)) if status.success() => {
                let _ = stdout_task.await;
                let _ = stderr_task.await;
                checks.insert(
                    name,
                    json!({
                        "ok": true,
                        "kind": "command",
                    }),
                );
            }
            Ok(Ok(status)) => {
                let _ = stdout_task.await;
                let stderr_bytes = stderr_task.await.unwrap_or_default();
                let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
                let err_msg = if stderr.is_empty() {
                    format!("Command exited with status {status}")
                } else {
                    stderr
                };
                checks.insert(
                    name.clone(),
                    json!({
                        "ok": false,
                        "kind": "command",
                        "error": err_msg,
                    }),
                );
                failures.push(format!("{name}:{err_msg}"));
            }
            Ok(Err(err)) => {
                stdout_task.abort();
                stderr_task.abort();
                let err_msg = err.to_string();
                checks.insert(
                    name.clone(),
                    json!({
                        "ok": false,
                        "kind": "command",
                        "error": err_msg,
                    }),
                );
                failures.push(format!("{name}:{err_msg}"));
            }
            Err(_) => {
                kill_child_process_group(&child);
                let _ = child.kill().await;
                let _ = child.wait().await;
                stdout_task.abort();
                stderr_task.abort();
                let err_msg = format!("Command probe timed out after {timeout_ms}ms");
                checks.insert(
                    name.clone(),
                    json!({
                        "ok": false,
                        "kind": "command",
                        "error": err_msg,
                    }),
                );
                failures.push(format!("{name}:{err_msg}"));
            }
        }
    }

    if failures.is_empty() {
        let mut binding = Map::new();
        binding.insert("verifiedAt".to_string(), Value::String(probe_at_iso.to_string()));
        binding.insert(
            "verifiedDigest".to_string(),
            state
                .archive_digest
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        binding.insert(
            "verifiedRelease".to_string(),
            state
                .ontology_release
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        if let Some(ref cand) = state.active_candidate_digest {
            binding.insert(
                "verifiedCandidateDigest".to_string(),
                Value::String(cand.clone()),
            );
        }
        checks.insert("_binding".to_string(), Value::Object(binding));
        return Some(ProbeRunResult {
            ok: true,
            health_status: "healthy".to_string(),
            last_verified_at: Some(probe_at_iso.to_string()),
            checks: Value::Object(checks),
            blocked_reason: None,
        });
    }

    let blocked = truncate_chars(
        &format!("health_probe_failed: {}", failures.join("; ")),
        480,
    );
    Some(ProbeRunResult {
        ok: false,
        health_status: "unhealthy".to_string(),
        last_verified_at: state.last_verified_at.resolve_or(None),
        checks: Value::Object(checks),
        blocked_reason: Some(blocked),
    })
}
