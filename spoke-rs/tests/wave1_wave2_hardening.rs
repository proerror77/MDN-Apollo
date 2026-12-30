use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use apollo_spoke::config::{read_local_state, SpokeRuntimeConfig};
use apollo_spoke::crypto::{
    canonical_json, sha256_hex, sign_ed25519_base64, PublisherKeys, RELEASE_SIGNATURE_FORMAT,
};
use apollo_spoke::reconcile::{build_spoke_http_client, reconcile_once};
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tempfile::tempdir;

fn deterministic_keypair(seed_byte: u8) -> (String, String) {
    let sk = SigningKey::from_bytes(&[seed_byte; 32]);
    let vk = sk.verifying_key();
    (
        sk.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(),
        vk.to_public_key_pem(LineEnding::LF).unwrap().to_string(),
    )
}

fn sign_release(
    solution: &str,
    solution_version: &str,
    kind: &str,
    archive_digest: &str,
    migration_mode: &str,
    reversible: bool,
    pub_priv_pem: &str,
) -> Value {
    let payload = json!({
        "format": RELEASE_SIGNATURE_FORMAT,
        "solution": solution,
        "solutionVersion": solution_version,
        "kind": kind,
        "archiveDigest": archive_digest,
        "ociImage": Value::Null,
        "channel": "release",
        "foundryVersion": Value::Null,
        "dependencies": {},
        "compatibility": Value::Null,
        "migration": { "mode": migration_mode, "reversible": reversible },
        "signedAt": "2026-12-08T00:00:00.000Z",
    });
    let sig = sign_ed25519_base64(canonical_json(&payload).as_bytes(), pub_priv_pem).unwrap();
    let mut obj = payload.as_object().unwrap().clone();
    obj.insert(
        "signature".to_string(),
        json!({ "algorithm": "ed25519", "keyId": "ci-key", "value": sig }),
    );
    Value::Object(obj)
}

struct RedirectMockServer {
    url: String,
    headers_seen: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RedirectMockServer {
    fn start(payload: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}");
        let headers_seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let hs = Arc::clone(&headers_seen);
        let sf = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !sf.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).is_err() {
                            continue;
                        }
                        let mut hdrs = BTreeMap::new();
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                break;
                            }
                            let t = line.trim();
                            if t.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = t.split_once(':') {
                                hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                            }
                        }
                        hs.lock().unwrap().push(hdrs);
                        let resp_hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = stream.write_all(resp_hdr.as_bytes());
                        let _ = stream.write_all(&payload);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            url,
            headers_seen,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for RedirectMockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct FlexibleMockHub {
    url: String,
    heartbeats: Arc<Mutex<Vec<Value>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl FlexibleMockHub {
    fn start(
        directive: Value,
        artifacts: BTreeMap<String, Vec<u8>>,
        redirect_to: Option<String>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}");
        let heartbeats = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let hb_store = Arc::clone(&heartbeats);
        let sf = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !sf.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut request_line = String::new();
                        if reader.read_line(&mut request_line).is_err() {
                            continue;
                        }
                        let mut parts = request_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");
                        let mut content_len = 0usize;
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                break;
                            }
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = trimmed.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        let mut body = vec![0u8; content_len];
                        if content_len > 0 {
                            let _ = reader.read_exact(&mut body);
                        }
                        if method == "POST" && path == "/spoke/v1/heartbeat" {
                            let parsed: Value =
                                serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
                            let mut guard = hb_store.lock().unwrap();
                            let is_first = guard.is_empty();
                            guard.push(parsed);
                            drop(guard);

                            let resp_json = if is_first {
                                json!({ "ok": true, "directive": directive })
                            } else {
                                json!({ "ok": true, "directive": { "action": "noop", "reason": "recorded" } })
                            };
                            let resp_body = serde_json::to_vec(&resp_json).unwrap();
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_body.len()
                            );
                            let _ = stream.write_all(header.as_bytes());
                            let _ = stream.write_all(&resp_body);
                        } else if method == "GET" && path.starts_with("/spoke/v1/artifacts/") {
                            let digest = path.trim_start_matches("/spoke/v1/artifacts/");
                            if let Some(ref target_base) = redirect_to {
                                let loc = format!("{target_base}/{digest}.tar.gz");
                                let header = format!(
                                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                                let _ = stream.write_all(header.as_bytes());
                            } else if let Some(bytes) = artifacts.get(digest) {
                                let header = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    bytes.len()
                                );
                                let _ = stream.write_all(header.as_bytes());
                                let _ = stream.write_all(bytes);
                            } else {
                                let msg = b"not found";
                                let header = format!(
                                    "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    msg.len()
                                );
                                let _ = stream.write_all(header.as_bytes());
                                let _ = stream.write_all(msg);
                            }
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            url,
            heartbeats,
            stop,
            handle: Some(handle),
        }
    }

    fn captured_heartbeats(&self) -> Vec<Value> {
        self.heartbeats.lock().unwrap().clone()
    }
}

impl Drop for FlexibleMockHub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[tokio::test]
async fn redirect_307_strips_apollo_auth_headers_in_rust_spoke() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (spoke_priv, _) = deterministic_keypair(21);
    let (pub_priv, pub_pub) = deterministic_keypair(22);

    let payload = b"rust-redirected-bytes".to_vec();
    let d_target = sha256_hex(&payload);
    let d_prev = sha256_hex(b"rust-prev-bytes");
    let sig = sign_release("eigos", "2.0.0", "solution", &d_target, "online", true, &pub_priv);

    let cdn = RedirectMockServer::start(payload);
    let hub = FlexibleMockHub::start(
        json!({
            "action": "apply",
            "reason": "rollout_permitted",
            "kind": "solution",
            "product": "eigos",
            "productVersion": "2.0.0",
            "solution": "eigos",
            "solutionVersion": "2.0.0",
            "archiveDigest": d_target,
            "artifactPath": format!("/spoke/v1/artifacts/{d_target}"),
            "migrationMode": "online",
            "reversible": true,
            "releaseSignature": sig,
        }),
        BTreeMap::new(),
        Some(cdn.url.clone()),
    );

    let adapter = dir.join("ok.sh");
    fs::write(
        &adapter,
        "#!/bin/sh\nprintf '{\"target\":\"%s\",\"digest\":\"%s\",\"installation\":{\"instance\":\"%s\"}}\\n' \"$2\" \"$3\" \"$2\"\n",
    )
    .unwrap();
    fs::set_permissions(&adapter, fs::Permissions::from_mode(0o755)).unwrap();

    let receipt = dir.join("receipt.json");
    fs::write(
        &receipt,
        serde_json::to_string(&json!({ "solution": "eigos", "solutionVersion": "1.0.0", "digest": d_prev })).unwrap(),
    )
    .unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "rs-redir-1".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "rs-redir-1".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter.to_string_lossy().into_owned()),
        receipt_file: Some(receipt),
        release_file: None,
        archive_cache_dir: None,
        max_cached_archives: 5,
        private_key_pem: spoke_priv,
        key_id: "spoke-default".to_string(),
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub)),
        require_publisher_signature: true,
        rollback_on_failure: true,
        health_url: None,
        health_probes: None,
        interval_ms: 30_000,
        heartbeat_keepalive_ms: 15_000,
        adapter_timeout_ms: 300_000,
        shutdown_grace_ms: 30_000,
        verbose: false,
        daemon: false,
        health_status_override: None,
        last_verified_at_override: None,
        blocked_reason_override: None,
        ..SpokeRuntimeConfig::default()
    };

    let client = build_spoke_http_client().unwrap();
    let res = reconcile_once(&client, &cfg).await.unwrap();
    assert_eq!(res["action"], "applied");

    let seen = cdn.headers_seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(!seen[0].contains_key("x-apollo-installation"));
    assert!(!seen[0].contains_key("x-apollo-timestamp"));
    assert!(!seen[0].contains_key("x-apollo-signature"));
}

#[tokio::test]
async fn irreversible_step_refuses_rollback_and_circuit_breaker_blocks_retry_in_rust_spoke() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (spoke_priv, _) = deterministic_keypair(31);
    let (pub_priv, pub_pub) = deterministic_keypair(32);

    let d1_bytes = b"rs-v1-bytes".to_vec();
    let d1 = sha256_hex(&d1_bytes);
    let d2_bytes = b"rs-v2-irrev-bytes".to_vec();
    let d2 = sha256_hex(&d2_bytes);
    let sig = sign_release("eigos", "2.0.0", "solution", &d2, "maintenance", false, &pub_priv);

    let mut artifacts = BTreeMap::new();
    artifacts.insert(d2.clone(), d2_bytes);

    let directive = json!({
        "action": "apply",
        "reason": "rollout_permitted",
        "kind": "solution",
        "product": "eigos",
        "productVersion": "2.0.0",
        "solution": "eigos",
        "solutionVersion": "2.0.0",
        "archiveDigest": d2,
        "artifactPath": format!("/spoke/v1/artifacts/{d2}"),
        "migrationMode": "maintenance",
        "reversible": false,
        "releaseSignature": sig,
    });
    let hub = FlexibleMockHub::start(directive.clone(), artifacts.clone(), None);

    let cache_dir = dir.join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join(format!("{d1}.tar.gz")), &d1_bytes).unwrap();

    let log_path = dir.join("adapter.log");
    let adapter = dir.join("adapter.sh");
    fs::write(
        &adapter,
        format!(
            "#!/bin/sh\nprintf '%s|%s\\n' \"$3\" \"${{MDN_ROLLBACK:-false}}\" >> \"{}\"\nprintf '{{\"target\":\"%s\",\"digest\":\"%s\",\"installation\":{{\"instance\":\"%s\"}}}}\\n' \"$2\" \"$3\" \"$2\"\n",
            log_path.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&adapter, fs::Permissions::from_mode(0o755)).unwrap();

    let fail_probe = dir.join("probe.sh");
    let flag = dir.join("probe-once");
    fs::write(
        &fail_probe,
        format!(
            "#!/bin/sh\nif [ ! -f \"{}\" ]; then touch \"{}\"; exit 0; fi\necho broken >&2\nexit 1\n",
            flag.display(),
            flag.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fail_probe, fs::Permissions::from_mode(0o755)).unwrap();
    let probes_cfg: apollo_spoke::probes::HealthProbesConfig = serde_json::from_value(json!({
        "commands": [{ "name": "live", "command": fail_probe.to_string_lossy(), "timeoutMs": 2000 }]
    }))
    .unwrap();

    let receipt = dir.join("receipt.json");
    fs::write(
        &receipt,
        serde_json::to_string(&json!({ "solution": "eigos", "solutionVersion": "1.0.0", "digest": d1 })).unwrap(),
    )
    .unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "rs-irrev-1".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "rs-irrev-1".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter.to_string_lossy().into_owned()),
        receipt_file: Some(receipt.clone()),
        release_file: None,
        archive_cache_dir: Some(cache_dir),
        max_cached_archives: 5,
        private_key_pem: spoke_priv,
        key_id: "spoke-default".to_string(),
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub)),
        require_publisher_signature: true,
        rollback_on_failure: true,
        health_url: None,
        health_probes: Some(probes_cfg),
        interval_ms: 30_000,
        heartbeat_keepalive_ms: 15_000,
        adapter_timeout_ms: 300_000,
        shutdown_grace_ms: 30_000,
        verbose: false,
        daemon: false,
        health_status_override: None,
        last_verified_at_override: None,
        blocked_reason_override: None,
        ..SpokeRuntimeConfig::default()
    };

    let client = build_spoke_http_client().unwrap();
    assert!(reconcile_once(&client, &cfg).await.is_err());

    // Adapter ran ONLY once (forward apply); rollback was refused because reversible=false!
    let log_lines: Vec<String> = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(log_lines, vec![format!("{d2}|false")]);

    let hbs = hub.captured_heartbeats();
    let final_hb = hbs.last().unwrap();
    assert_eq!(final_hb["health"]["status"], "unhealthy");
    assert!(final_hb["blockedReason"]
        .as_str()
        .unwrap()
        .contains("irreversible_migration_blocked"));

    // failedTargetDigest is persisted locally; a fresh Hub re-issuing d2 is blocked by Spoke circuit breaker!
    let local = read_local_state(&cfg).unwrap();
    assert_eq!(local.failed_target_digest.as_deref(), Some(d2.as_str()));

    let hub2 = FlexibleMockHub::start(directive, artifacts, None);
    let mut cfg2 = cfg.clone();
    cfg2.hub_url = hub2.url.clone();
    let tick2 = reconcile_once(&client, &cfg2).await.unwrap();
    assert_eq!(tick2["action"], "blocked");
    assert_eq!(tick2["reason"], "circuit_breaker_failed_target_digest");
}

#[tokio::test]
async fn pull_sha256_error_reports_signed_blocked_reason_heartbeat_in_rust_spoke() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (spoke_priv, _) = deterministic_keypair(41);

    let d_expected = sha256_hex(b"expected-good-bytes");
    let mut artifacts = BTreeMap::new();
    artifacts.insert(d_expected.clone(), b"corrupted-wrong-bytes".to_vec());

    let hub = FlexibleMockHub::start(
        json!({
            "action": "apply",
            "reason": "rollout_permitted",
            "kind": "solution",
            "product": "eigos",
            "productVersion": "2.0.0",
            "solution": "eigos",
            "solutionVersion": "2.0.0",
            "archiveDigest": d_expected,
            "artifactPath": format!("/spoke/v1/artifacts/{d_expected}"),
            "migrationMode": "online",
        }),
        artifacts,
        None,
    );

    let adapter = dir.join("ok.sh");
    fs::write(&adapter, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&adapter, fs::Permissions::from_mode(0o755)).unwrap();

    let receipt = dir.join("receipt.json");
    fs::write(
        &receipt,
        serde_json::to_string(&json!({ "solution": "eigos", "solutionVersion": "1.0.0", "digest": sha256_hex(b"v1") })).unwrap(),
    )
    .unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "rs-pullerr-1".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "rs-pullerr-1".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter.to_string_lossy().into_owned()),
        receipt_file: Some(receipt),
        release_file: None,
        archive_cache_dir: None,
        max_cached_archives: 5,
        private_key_pem: spoke_priv,
        key_id: "spoke-default".to_string(),
        publisher_public_keys: None,
        require_publisher_signature: false,
        rollback_on_failure: true,
        health_url: None,
        health_probes: None,
        interval_ms: 30_000,
        heartbeat_keepalive_ms: 15_000,
        adapter_timeout_ms: 300_000,
        shutdown_grace_ms: 30_000,
        verbose: false,
        daemon: false,
        health_status_override: None,
        last_verified_at_override: None,
        blocked_reason_override: None,
        ..SpokeRuntimeConfig::default()
    };

    let client = build_spoke_http_client().unwrap();
    let err = reconcile_once(&client, &cfg).await.unwrap_err();
    assert!(err.contains("SHA-256 mismatch"));

    let hbs = hub.captured_heartbeats();
    assert!(hbs.len() >= 2, "Expected signed pull-failure heartbeat posted back to Hub");
    let last_hb = hbs.last().unwrap();
    assert!(last_hb["blockedReason"]
        .as_str()
        .unwrap()
        .starts_with("artifact_pull_failed:"));
    assert!(last_hb["signature"]["value"].as_str().is_some());
}

#[tokio::test]
async fn foundry_probes_fail_closed_in_rust_spoke() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (spoke_priv, _spoke_pub) = deterministic_keypair(91);
    let priv_path = dir.join("spoke-private.pem");
    fs::write(&priv_path, &spoke_priv).unwrap();
    fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600)).unwrap();

    let hub = FlexibleMockHub::start(
        json!({ "action": "noop", "reason": "in_sync" }),
        BTreeMap::new(),
        None,
    );

    let receipt = dir.join("receipt.json");
    fs::write(
        &receipt,
        serde_json::to_string(&json!({
            "solution": "mdn-company-workshop",
            "solutionVersion": "0.10.8",
            "digest": sha256_hex(b"workshop-v1"),
        }))
        .unwrap(),
    )
    .unwrap();

    let cfg_file = dir.join("spoke-config.json");
    fs::write(
        &cfg_file,
        serde_json::to_string_pretty(&json!({
            "hubUrl": hub.url,
            "installationId": "mdn-company-local",
            "customer": "mdn-company",
            "stage": "production",
            "solution": "mdn-company-workshop",
            "receiptFile": receipt,
            "privateKeyFile": priv_path,
            "healthProbes": {
                "foundry": [
                    { "name": "MDNCompany", "url": "http://127.0.0.1:4780" },
                    { "name": "PersonalLife", "url": "http://127.0.0.1:4781" }
                ],
                "http": [],
                "commands": []
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let flags = apollo_spoke::config::parse_flags(&[
        "--config".to_string(),
        cfg_file.to_string_lossy().into_owned(),
    ]);
    let loaded_cfg =
        apollo_spoke::config::load_spoke_runtime_config(&flags, &BTreeMap::new()).unwrap();
    assert_eq!(
        loaded_cfg
            .health_probes
            .as_ref()
            .map(|p| p.foundry.len())
            .unwrap_or(0),
        2
    );

    let client = build_spoke_http_client().unwrap();
    let _ = reconcile_once(&client, &loaded_cfg).await.unwrap();

    let hbs = hub.captured_heartbeats();
    assert_eq!(hbs.len(), 1);
    let hb = &hbs[0];
    assert_eq!(hb["health"]["status"].as_str(), Some("unhealthy"));
    let blocked = hb["blockedReason"].as_str().unwrap_or("");
    assert!(
        blocked.contains("MDNCompany:unsupported_foundry_probe_in_spoke_rs")
            && blocked.contains("PersonalLife:unsupported_foundry_probe_in_spoke_rs"),
        "Expected fail-closed blockedReason for foundry probes, got: {blocked}"
    );
    assert_eq!(hb["health"]["checks"]["MDNCompany"]["ok"].as_bool(), Some(false));
    assert_eq!(
        hb["health"]["checks"]["MDNCompany"]["failureCode"].as_str(),
        Some("unsupported_probe_kind")
    );
}
