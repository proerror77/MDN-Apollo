use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::config::{LocalState, SpokeRuntimeConfig};
use crate::crypto::validate_health_metrics;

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
    pub foundry: Vec<Value>,
    #[serde(default)]
    pub http: Vec<HttpProbeConfig>,
    #[serde(default)]
    pub commands: Vec<CommandProbeConfig>,
    #[serde(default)]
    pub metrics_url: Option<String>,
    #[serde(default)]
    pub metrics_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ProbeRunResult {
    pub ok: bool,
    pub health_status: String,
    pub last_verified_at: Option<String>,
    pub checks: Value,
    pub blocked_reason: Option<String>,
    pub metrics: Option<Value>,
}

pub fn effective_metrics_url(config: &SpokeRuntimeConfig) -> Option<&str> {
    config
        .metrics_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            config
                .health_probes
                .as_ref()
                .and_then(|p| p.metrics_url.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
}

fn round_metric(val: f64) -> f64 {
    (val * 1_000_000.0).round() / 1_000_000.0
}

fn insert_finite_num(map: &mut Map<String, Value>, key: &str, val: f64) {
    if !val.is_finite() {
        return;
    }
    if key == "errorRate" {
        if !(0.0..=1.0).contains(&val) {
            return;
        }
    } else if val < 0.0 {
        return;
    }
    if let Some(num) = serde_json::Number::from_f64(val) {
        map.insert(key.to_string(), Value::Number(num));
    }
}

fn merge_metrics_map(target: &mut Map<String, Value>, source: &Map<String, Value>) {
    for (key, val) in source {
        if key == "custom" {
            if let Some(src_custom) = val.as_object() {
                let mut merged_custom = target
                    .get("custom")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                for (ck, cv) in src_custom {
                    if merged_custom.len() >= 32 && !merged_custom.contains_key(ck) {
                        continue;
                    }
                    merged_custom.insert(ck.clone(), cv.clone());
                }
                if !merged_custom.is_empty() {
                    target.insert("custom".to_string(), Value::Object(merged_custom));
                }
            }
        } else {
            target.insert(key.clone(), val.clone());
        }
    }
}

fn extract_json_metrics(raw: &Value) -> Map<String, Value> {
    let Some(root_obj) = raw.as_object() else {
        return Map::new();
    };
    let obj = root_obj
        .get("metrics")
        .and_then(Value::as_object)
        .unwrap_or(root_obj);
    let mut out = Map::new();
    for key in [
        "errorRate",
        "latencyP95Ms",
        "latencyP99Ms",
        "throughputRps",
        "memoryMb",
        "cpuPct",
    ] {
        if let Some(v) = obj.get(key) {
            if let Some(num) = v.as_f64().filter(|n| n.is_finite()) {
                let valid = if key == "errorRate" {
                    (0.0..=1.0).contains(&num)
                } else {
                    num >= 0.0
                };
                if valid {
                    out.insert(key.to_string(), v.clone());
                }
            }
        }
    }
    if let Some(custom_obj) = obj.get("custom").and_then(Value::as_object) {
        let mut custom_out = Map::new();
        for (ck, cv) in custom_obj {
            if custom_out.len() >= 32 {
                break;
            }
            if ck.trim().is_empty() || ck.len() > 64 {
                continue;
            }
            if cv.as_f64().is_some_and(f64::is_finite) {
                custom_out.insert(ck.clone(), cv.clone());
            }
        }
        if !custom_out.is_empty() {
            out.insert("custom".to_string(), Value::Object(custom_out));
        }
    }
    out
}

fn parse_prometheus_labels(raw: &str) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        let key = raw[key_start..i].trim();
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // skip '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = if bytes[i] == b'"' {
            i += 1;
            let mut decoded = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    match bytes[i] {
                        b'n' => decoded.push('\n'),
                        b'\\' => decoded.push('\\'),
                        b'"' => decoded.push('"'),
                        other => decoded.push(other as char),
                    }
                    i += 1;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    let ch = raw[i..].chars().next().unwrap();
                    decoded.push(ch);
                    i += ch.len_utf8();
                }
            }
            decoded
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            raw[val_start..i].trim().to_string()
        };
        if !key.is_empty() {
            labels.insert(key.to_string(), val);
        }
    }
    labels
}

fn parse_prometheus_line(line: &str) -> Option<(&str, BTreeMap<String, String>, f64)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'{' {
        i += 1;
    }
    let name = &trimmed[..i];
    if name.is_empty() {
        return None;
    }
    let labels = if i < bytes.len() && bytes[i] == b'{' {
        i += 1;
        let label_start = i;
        let mut in_quotes = false;
        let mut escaped = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_quotes {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_quotes = false;
                }
            } else if b == b'"' {
                in_quotes = true;
            } else if b == b'}' {
                break;
            }
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'}' {
            return None;
        }
        let parsed = parse_prometheus_labels(&trimmed[label_start..i]);
        i += 1; // skip '}'
        parsed
    } else {
        BTreeMap::new()
    };

    let rest = trimmed[i..].trim_start();
    let val_token = rest.split_whitespace().next()?;
    let val: f64 = val_token.parse().ok()?;
    if !val.is_finite() {
        return None;
    }
    Some((name, labels, val))
}

fn is_quantile(labels: &BTreeMap<String, String>, target: f64) -> bool {
    labels
        .get("quantile")
        .and_then(|q| q.parse::<f64>().ok())
        .is_some_and(|v| (v - target).abs() < 1e-6)
}

pub fn parse_prometheus_metrics(text: &str) -> Map<String, Value> {
    let mut direct_error_rate: Option<(u8, f64)> = None;
    let mut p95_ms: Option<(u8, f64)> = None;
    let mut p99_ms: Option<(u8, f64)> = None;
    let mut throughput_rps: Option<(u8, f64)> = None;
    let mut memory_mb: Option<(u8, f64)> = None;
    let mut cpu_pct: Option<(u8, f64)> = None;
    let mut custom = Map::new();

    let mut errors_counter_sum = 0.0f64;
    let mut saw_errors_counter = false;
    let mut req_5xx_sum = 0.0f64;
    let mut saw_status_label = false;
    let mut req_total_sum = 0.0f64;
    let mut saw_req_total = false;

    let set_with_prio = |slot: &mut Option<(u8, f64)>, prio: u8, val: f64| {
        if slot.is_none_or(|(p, _)| prio >= p) {
            *slot = Some((prio, val));
        }
    };

    for line in text.lines() {
        let Some((name, labels, val)) = parse_prometheus_line(line) else {
            continue;
        };
        match name {
            "apollo_error_rate" if (0.0..=1.0).contains(&val) => {
                set_with_prio(&mut direct_error_rate, 3, val);
            }
            "http_error_rate" if (0.0..=1.0).contains(&val) => {
                set_with_prio(&mut direct_error_rate, 2, val);
            }
            "error_rate" if (0.0..=1.0).contains(&val) => {
                set_with_prio(&mut direct_error_rate, 1, val);
            }
            "http_requests_errors_total" | "apollo_requests_errors_total" if val >= 0.0 => {
                errors_counter_sum += val;
                saw_errors_counter = true;
            }
            "http_requests_total" | "apollo_requests_total" if val >= 0.0 => {
                req_total_sum += val;
                saw_req_total = true;
                let st_opt = labels.get("status").or_else(|| labels.get("code"));
                let out_opt = labels.get("outcome").or_else(|| labels.get("result"));
                if st_opt.is_some() || out_opt.is_some() {
                    saw_status_label = true;
                }
                let is_5xx = st_opt.is_some_and(|st| {
                    let low = st.to_ascii_lowercase();
                    low == "5xx" || low.starts_with('5')
                });
                let is_err_outcome = out_opt.is_some_and(|o| {
                    let low = o.to_ascii_lowercase();
                    low == "error" || low == "failure"
                });
                if is_5xx || is_err_outcome {
                    req_5xx_sum += val;
                }
            }
            "apollo_latency_p95_ms" if val >= 0.0 => {
                set_with_prio(&mut p95_ms, 3, val);
            }
            "apollo_latency_p99_ms" if val >= 0.0 => {
                set_with_prio(&mut p99_ms, 3, val);
            }
            "http_request_duration_ms" if val >= 0.0 => {
                if is_quantile(&labels, 0.95) {
                    set_with_prio(&mut p95_ms, 2, val);
                } else if is_quantile(&labels, 0.99) {
                    set_with_prio(&mut p99_ms, 2, val);
                }
            }
            "http_request_duration_seconds" if val >= 0.0 => {
                let ms = round_metric(val * 1000.0);
                if is_quantile(&labels, 0.95) {
                    set_with_prio(&mut p95_ms, 1, ms);
                } else if is_quantile(&labels, 0.99) {
                    set_with_prio(&mut p99_ms, 1, ms);
                }
            }
            "apollo_throughput_rps" if val >= 0.0 => {
                set_with_prio(&mut throughput_rps, 2, val);
            }
            "http_requests_per_second" if val >= 0.0 => {
                set_with_prio(&mut throughput_rps, 1, val);
            }
            "apollo_memory_mb" if val >= 0.0 => {
                set_with_prio(&mut memory_mb, 2, val);
            }
            "process_resident_memory_bytes" if val >= 0.0 => {
                set_with_prio(&mut memory_mb, 1, round_metric(val / 1_048_576.0));
            }
            "apollo_cpu_pct" if val >= 0.0 => {
                set_with_prio(&mut cpu_pct, 2, val);
            }
            "process_cpu_percent" if val >= 0.0 => {
                set_with_prio(&mut cpu_pct, 1, val);
            }
            other => {
                if let Some(custom_name) = other.strip_prefix("apollo_custom_") {
                    if !custom_name.trim().is_empty()
                        && custom_name.len() <= 64
                        && (custom.len() < 32 || custom.contains_key(custom_name))
                    {
                        if let Some(jn) = serde_json::Number::from_f64(val) {
                            custom.insert(custom_name.to_string(), Value::Number(jn));
                        }
                    }
                }
            }
        }
    }

    let mut out = Map::new();
    if let Some((_, v)) = direct_error_rate {
        insert_finite_num(&mut out, "errorRate", v);
    } else if saw_req_total && req_total_sum > 0.0 {
        let ratio = if saw_errors_counter {
            Some(errors_counter_sum / req_total_sum)
        } else if saw_status_label {
            Some(req_5xx_sum / req_total_sum)
        } else {
            None
        };
        if let Some(r) = ratio {
            insert_finite_num(&mut out, "errorRate", round_metric(r));
        }
    }
    if let Some((_, v)) = p95_ms {
        insert_finite_num(&mut out, "latencyP95Ms", v);
    }
    if let Some((_, v)) = p99_ms {
        insert_finite_num(&mut out, "latencyP99Ms", v);
    }
    if let Some((_, v)) = throughput_rps {
        insert_finite_num(&mut out, "throughputRps", v);
    }
    if let Some((_, v)) = memory_mb {
        insert_finite_num(&mut out, "memoryMb", v);
    }
    if let Some((_, v)) = cpu_pct {
        insert_finite_num(&mut out, "cpuPct", v);
    }
    if !custom.is_empty() {
        out.insert("custom".to_string(), Value::Object(custom));
    }
    out
}

fn percentile_ms(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = ((p * sorted.len() as f64).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted
        .get(idx)
        .copied()
        .filter(|v| v.is_finite() && *v >= 0.0)
}

async fn http_get_metrics(
    client: &reqwest::Client,
    url: &str,
    timeout_ms: u64,
) -> Result<(u16, String), String> {
    let timeout = Duration::from_millis(timeout_ms);
    let send_once = || async {
        let resp = client
            .get(url)
            .header("accept", "application/json, text/plain;version=0.0.4, */*")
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

pub async fn collect_slo_metrics(
    client: &reqwest::Client,
    config: &SpokeRuntimeConfig,
    probe_latencies_ms: &[f64],
    probe_total: usize,
    probe_failures: usize,
    health_metrics_fallback: Option<&Value>,
) -> Option<Value> {
    let mut merged = Map::new();

    // 1. Lowest precedence: real measured HTTP probe latency & errorRate.
    if probe_total > 0 {
        let err_rate = round_metric((probe_failures as f64) / (probe_total as f64));
        insert_finite_num(&mut merged, "errorRate", err_rate);
    }
    let mut sorted_latencies: Vec<f64> = probe_latencies_ms
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect();
    if !sorted_latencies.is_empty() {
        sorted_latencies.sort_by(f64::total_cmp);
        if let Some(p95) = percentile_ms(&sorted_latencies, 0.95) {
            insert_finite_num(&mut merged, "latencyP95Ms", round_metric(p95));
        }
        if let Some(p99) = percentile_ms(&sorted_latencies, 0.99) {
            insert_finite_num(&mut merged, "latencyP99Ms", round_metric(p99));
        }
    }

    // 2. Middle precedence: `/health` JSON `metrics` field.
    if let Some(fb) = health_metrics_fallback {
        let fb_map = extract_json_metrics(fb);
        merge_metrics_map(&mut merged, &fb_map);
    }

    // 3. Highest precedence: explicit `metricsUrl` (JSON or Prometheus text exposition).
    if let Some(url) = effective_metrics_url(config) {
        let timeout_ms = config
            .health_probes
            .as_ref()
            .and_then(|p| p.metrics_timeout_ms)
            .unwrap_or(config.metrics_timeout_ms)
            .max(100);
        if let Ok((status, text)) = http_get_metrics(client, url, timeout_ms).await {
            if (200..300).contains(&status) && !text.trim().is_empty() {
                let explicit = if let Ok(json_val) = serde_json::from_str::<Value>(&text) {
                    extract_json_metrics(&json_val)
                } else {
                    parse_prometheus_metrics(&text)
                };
                merge_metrics_map(&mut merged, &explicit);
            }
        }
    }

    if merged.is_empty() {
        return None;
    }
    validate_health_metrics(&Value::Object(merged)).ok().flatten()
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
            foundry: Vec::new(),
            http: vec![HttpProbeConfig {
                name: Some("default".to_string()),
                url: url.clone(),
                timeout_ms: Some(5_000),
                expect_ontology_release: false,
                expect_candidate_digest: false,
            }],
            commands: Vec::new(),
            metrics_url: None,
            metrics_timeout_ms: None,
        }
    };

    if effective_cfg.foundry.is_empty()
        && effective_cfg.http.is_empty()
        && effective_cfg.commands.is_empty()
    {
        return None;
    }

    let mut checks = Map::new();
    let mut failures = Vec::new();
    let mut probe_latencies_ms: Vec<f64> = Vec::new();
    let mut probe_total: usize = 0;
    let mut probe_failures: usize = 0;
    let mut health_metrics_fallback_map = Map::new();

    for (i, f) in effective_cfg.foundry.iter().enumerate() {
        let name = f
            .as_object()
            .and_then(|o| o.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("foundry_{i}"));
        probe_total += 1;
        probe_failures += 1;
        checks.insert(
            name.clone(),
            json!({
                "ok": false,
                "kind": "foundry",
                "failureCode": "unsupported_probe_kind",
                "error": "healthProbes.foundry requires the Node apollo-spoke runtime (unsupported in spoke-rs)",
            }),
        );
        failures.push(format!("{name}:unsupported_foundry_probe_in_spoke_rs"));
    }

    for (i, p) in effective_cfg.http.iter().enumerate() {
        let name = p.name.clone().unwrap_or_else(|| format!("http_{i}"));
        let timeout_ms = p.timeout_ms.unwrap_or(5_000).max(100);
        let started = Instant::now();
        let resp = http_get_probe(client, &p.url, timeout_ms).await;
        let latency_ms = ((started.elapsed().as_secs_f64() * 1000.0) * 100.0).round() / 100.0;
        probe_total += 1;
        probe_latencies_ms.push(latency_ms);

        match resp {
            Ok((status, text)) => {
                let ok_status = (200..300).contains(&status);
                if !ok_status {
                    probe_failures += 1;
                    checks.insert(
                        name.clone(),
                        json!({
                            "ok": false,
                            "kind": "http",
                            "statusCode": status,
                            "latencyMs": latency_ms,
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
                    if let Some(m_val) = obj.get("metrics").filter(|v| v.is_object()) {
                        let extracted = extract_json_metrics(m_val);
                        merge_metrics_map(&mut health_metrics_fallback_map, &extracted);
                    }
                    let payload_unhealthy = obj.get("ok").and_then(Value::as_bool) == Some(false)
                        || matches!(
                            obj.get("status").and_then(Value::as_str),
                            Some("error" | "unhealthy")
                        );
                    if payload_unhealthy {
                        probe_failures += 1;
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
                                "latencyMs": latency_ms,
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
                            probe_failures += 1;
                            let obs_display = observed.unwrap_or("null");
                            checks.insert(
                                name.clone(),
                                json!({
                                    "ok": false,
                                    "kind": "http",
                                    "statusCode": status,
                                    "latencyMs": latency_ms,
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
                        probe_failures += 1;
                        let obs_display = observed_cand.unwrap_or("null");
                        checks.insert(
                            name.clone(),
                            json!({
                                "ok": false,
                                "kind": "http",
                                "statusCode": status,
                                "latencyMs": latency_ms,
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
                        "latencyMs": latency_ms,
                    }),
                );
            }
            Err(err) => {
                probe_failures += 1;
                checks.insert(
                    name.clone(),
                    json!({
                        "ok": false,
                        "kind": "http",
                        "latencyMs": latency_ms,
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

    let health_metrics_fallback = if health_metrics_fallback_map.is_empty() {
        None
    } else {
        Some(Value::Object(health_metrics_fallback_map))
    };
    let metrics = collect_slo_metrics(
        client,
        config,
        &probe_latencies_ms,
        probe_total,
        probe_failures,
        health_metrics_fallback.as_ref(),
    )
    .await;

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
            metrics,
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
        metrics,
    })
}
