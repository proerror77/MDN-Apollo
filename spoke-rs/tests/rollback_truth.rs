use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use apollo_spoke::config::{read_local_state, SpokeRuntimeConfig};
use apollo_spoke::crypto::{
    canonical_json, sha256_hex, sign_ed25519_base64, PublisherKeys, RELEASE_SIGNATURE_FORMAT,
};
use apollo_spoke::reconcile::reconcile_once;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tempfile::tempdir;

fn deterministic_keypair(seed_byte: u8) -> (String, String) {
    let secret = [seed_byte; 32];
    let sk = SigningKey::from_bytes(&secret);
    let vk = sk.verifying_key();
    let priv_pem = sk
        .to_pkcs8_pem(LineEnding::LF)
        .expect("encode pkcs8")
        .to_string();
    let pub_pem = vk
        .to_public_key_pem(LineEnding::LF)
        .expect("encode spki")
        .to_string();
    (priv_pem, pub_pem)
}

fn sign_release(
    solution: &str,
    solution_version: &str,
    kind: &str,
    archive_digest: &str,
    migration_mode: &str,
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
        "migration": { "mode": migration_mode, "reversible": true },
        "signedAt": "2026-12-06T00:00:00.000Z",
    });
    let sig = sign_ed25519_base64(canonical_json(&payload).as_bytes(), pub_priv_pem).unwrap();
    let mut obj = payload.as_object().unwrap().clone();
    obj.insert(
        "signature".to_string(),
        json!({ "algorithm": "ed25519", "keyId": "ci-key", "value": sig }),
    );
    Value::Object(obj)
}

struct MockHub {
    url: String,
    heartbeats: Arc<Mutex<Vec<Value>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockHub {
    fn start(directive: Value, artifacts: BTreeMap<String, Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock hub");
        listener
            .set_nonblocking(true)
            .expect("set nonblocking");
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}");
        let heartbeats = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let hb_store = Arc::clone(&heartbeats);
        let stop_flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut request_line = String::new();
                        if reader.read_line(&mut request_line).is_err() {
                            continue;
                        }
                        let mut parts = request_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");

                        let mut content_len: usize = 0;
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
                            let parsed: Value = serde_json::from_slice(&body)
                                .unwrap_or_else(|_| json!({}));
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
                            if let Some(bytes) = artifacts.get(digest) {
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
                        } else {
                            let msg = b"bad request";
                            let header = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                msg.len()
                            );
                            let _ = stream.write_all(header.as_bytes());
                            let _ = stream.write_all(msg);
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

impl Drop for MockHub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn write_mock_adapter(
    adapter_path: &Path,
    log_path: &Path,
    engine_state_path: &Path,
    app_state_path: &Path,
    d_engine_1: &str,
    d_engine_2: &str,
    d_app_1: &str,
    d_app_2: &str,
) {
    let script = format!(
        r#"#!/bin/sh
set -eu
OP="$1"
TARGET="$2"
DIGEST="$3"
ARCHIVE="$4"
PROD="${{MDN_PRODUCT_NAME:-}}"
KIND="${{MDN_PRODUCT_KIND:-}}"
MODE="${{MDN_MIGRATION_MODE:-}}"
RB="${{MDN_ROLLBACK:-false}}"
printf '%s|%s|%s|%s|%s|%s\n' "$OP" "$PROD" "$KIND" "$MODE" "$RB" "$DIGEST" >> "{log}"

if [ "$DIGEST" = "{d_app_2}" ]; then
  echo "simulated_app_v2_apply_crash" >&2
  exit 1
fi

if [ "$DIGEST" = "{d_engine_2}" ]; then
  printf '2.0.0|%s\n' "$DIGEST" > "{engine_state}"
  printf '{{"target":"%s","digest":"%s","installation":{{"instance":"%s","release":"rel-eng-2","projection":"proj-1","foundry":{{"version":"2.0.0"}}}}}}\n' "$TARGET" "$DIGEST" "$TARGET"
  exit 0
fi

if [ "$DIGEST" = "{d_engine_1}" ]; then
  printf '1.0.0|%s\n' "$DIGEST" > "{engine_state}"
  printf '{{"target":"%s","digest":"%s","installation":{{"instance":"%s","release":"rel-eng-1","projection":"proj-1","foundry":{{"version":"1.0.0"}}}}}}\n' "$TARGET" "$DIGEST" "$TARGET"
  exit 0
fi

if [ "$DIGEST" = "{d_app_1}" ]; then
  printf '1.0.0|%s\n' "$DIGEST" > "{app_state}"
  printf '{{"target":"%s","digest":"%s","installation":{{"instance":"%s","release":"rel-app-1","projection":"proj-1","foundry":{{"version":"1.0.0"}}}}}}\n' "$TARGET" "$DIGEST" "$TARGET"
  exit 0
fi

echo "unexpected digest $DIGEST" >&2
exit 1
"#,
        log = log_path.display(),
        engine_state = engine_state_path.display(),
        app_state = app_state_path.display(),
        d_engine_1 = d_engine_1,
        d_engine_2 = d_engine_2,
        d_app_1 = d_app_1,
        d_app_2 = d_app_2,
    );
    fs::write(adapter_path, script).expect("write mock adapter");
    fs::set_permissions(adapter_path, fs::Permissions::from_mode(0o755))
        .expect("chmod mock adapter");
}

fn build_plan_directive(
    d_engine_2: &str,
    d_app_2: &str,
    pub_priv: &str,
) -> Value {
    let sig_engine_2 = sign_release(
        "mdn-foundry",
        "2.0.0",
        "engine",
        d_engine_2,
        "maintenance",
        pub_priv,
    );
    let sig_app_2 = sign_release(
        "eigos",
        "2.0.0",
        "solution",
        d_app_2,
        "online",
        pub_priv,
    );
    json!({
        "action": "apply_plan",
        "reason": "multi_step_rollout_permitted",
        "solution": "eigos",
        "solutionVersion": "2.0.0",
        "archiveDigest": d_app_2,
        "steps": [
            {
                "order": 1,
                "product": "mdn-foundry",
                "kind": "engine",
                "toVersion": "2.0.0",
                "archiveDigest": d_engine_2,
                "artifactPath": format!("/spoke/v1/artifacts/{d_engine_2}"),
                "migrationMode": "maintenance",
                "releaseSignature": sig_engine_2,
            },
            {
                "order": 2,
                "product": "eigos",
                "kind": "solution",
                "toVersion": "2.0.0",
                "archiveDigest": d_app_2,
                "artifactPath": format!("/spoke/v1/artifacts/{d_app_2}"),
                "migrationMode": "online",
                "releaseSignature": sig_app_2,
            }
        ]
    })
}

#[tokio::test]
async fn multistep_midflight_failure_missing_prior_engine_archive_reports_partial_rollback_truth() {
    let dir = tempdir().unwrap();
    let (pub_priv, pub_pub) = deterministic_keypair(11);
    let (spoke_priv, _spoke_pub) = deterministic_keypair(22);

    let b_engine_1 = b"mdn-foundry-1.0.0".to_vec();
    let b_engine_2 = b"mdn-foundry-2.0.0".to_vec();
    let b_app_1 = b"eigos-1.0.0".to_vec();
    let b_app_2 = b"eigos-2.0.0-bad".to_vec();
    let d_engine_1 = sha256_hex(&b_engine_1);
    let d_engine_2 = sha256_hex(&b_engine_2);
    let d_app_1 = sha256_hex(&b_app_1);
    let d_app_2 = sha256_hex(&b_app_2);

    let mut artifacts = BTreeMap::new();
    artifacts.insert(d_engine_2.clone(), b_engine_2);
    artifacts.insert(d_app_2.clone(), b_app_2);

    let hub = MockHub::start(
        build_plan_directive(&d_engine_2, &d_app_2, &pub_priv),
        artifacts,
    );

    let cache_dir = dir.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    // Only prior App archive is cached; prior Engine archive (d_engine_1) is MISSING!
    fs::write(cache_dir.join(format!("{d_app_1}.tar.gz")), &b_app_1).unwrap();

    let engine_state_path = dir.path().join("engine.state");
    let app_state_path = dir.path().join("app.state");
    fs::write(&engine_state_path, format!("1.0.0|{d_engine_1}\n")).unwrap();
    fs::write(&app_state_path, format!("1.0.0|{d_app_1}\n")).unwrap();

    let log_path = dir.path().join("adapter.log");
    let adapter_path = dir.path().join("adapter.sh");
    write_mock_adapter(
        &adapter_path,
        &log_path,
        &engine_state_path,
        &app_state_path,
        &d_engine_1,
        &d_engine_2,
        &d_app_1,
        &d_app_2,
    );

    let receipt_path = dir.path().join("receipt.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "eigos",
            "solutionVersion": "1.0.0",
            "digest": d_app_1,
            "release": "rel-app-1",
            "projection": "proj-1",
            "foundry": { "version": "1.0.0" },
            "components": {
                "mdn-foundry": { "version": "1.0.0", "archiveDigest": d_engine_1, "kind": "engine" },
                "eigos": { "version": "1.0.0", "archiveDigest": d_app_1, "kind": "solution" }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "rs-partial-1".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "rs-partial-1".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter_path.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
        release_file: None,
        archive_cache_dir: Some(cache_dir),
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

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let res = reconcile_once(&client, &cfg)
        .await
        .expect("partial rollback should return Ok result");

    // 1. Must report partial_rollback (NEVER full rolled_back!)
    assert_eq!(res["action"], "partial_rollback");
    assert_eq!(res["rollback"]["status"], "partial");
    assert_eq!(res["rollback"]["fullRollback"], false);
    assert_eq!(res["rollback"]["partialRollback"], true);
    assert_eq!(res["rollback"]["revertedProducts"], json!(["eigos"]));
    assert_eq!(res["rollback"]["unrevertedProducts"], json!(["mdn-foundry"]));

    // 2. Verify adapter calls: Step 1 apply, Step 2 apply (failed), Step 2 rollback only
    let log_lines: Vec<String> = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(
        log_lines,
        vec![
            format!("apply|mdn-foundry|engine|maintenance|false|{d_engine_2}"),
            format!("apply|eigos|solution|online|false|{d_app_2}"),
            format!("apply|eigos|solution|maintenance|true|{d_app_1}"),
        ]
    );

    // 3. Verify actual running host state: Engine stayed at 2.0.0, App reverted to 1.0.0
    assert_eq!(
        fs::read_to_string(&engine_state_path).unwrap().trim(),
        format!("2.0.0|{d_engine_2}")
    );
    assert_eq!(
        fs::read_to_string(&app_state_path).unwrap().trim(),
        format!("1.0.0|{d_app_1}")
    );

    // 4. Verify Hub postReport matches truth
    let hbs = hub.captured_heartbeats();
    assert!(hbs.len() >= 2, "expected initial + post-failure heartbeat");
    let post_report = hbs.last().unwrap();
    assert_eq!(post_report, &res["postReport"]);
    assert_eq!(post_report["health"]["status"], "unhealthy");
    let blocked = post_report["blockedReason"].as_str().unwrap();
    assert!(
        blocked.starts_with("partial_rollback:"),
        "expected partial_rollback prefix, got {blocked}"
    );
    assert!(blocked.contains("mdn-foundry@2.0.0"));
    assert_eq!(post_report["health"]["checks"]["rollback"]["status"], "partial");
    assert_eq!(post_report["actual"]["solutionVersion"], "1.0.0");
    assert_eq!(post_report["actual"]["archiveDigest"], d_app_1);
    assert_eq!(post_report["actual"]["foundryVersion"], "2.0.0");
    assert_eq!(
        post_report["actual"]["components"]["mdn-foundry"]["version"],
        "2.0.0"
    );
    assert_eq!(
        post_report["actual"]["components"]["mdn-foundry"]["archiveDigest"],
        d_engine_2
    );
    assert_eq!(
        post_report["actual"]["components"]["eigos"]["version"],
        "1.0.0"
    );
    assert_eq!(
        post_report["actual"]["components"]["eigos"]["archiveDigest"],
        d_app_1
    );

    // 5. Verify local receiptFile matches truth AND survives restart via read_local_state
    let disk_receipt: Value =
        serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    assert_eq!(disk_receipt["solutionVersion"], "1.0.0");
    assert_eq!(disk_receipt["digest"], d_app_1);
    assert_eq!(disk_receipt["foundryVersion"], "2.0.0");
    assert_eq!(disk_receipt["foundry"]["version"], "2.0.0");
    assert_eq!(disk_receipt["components"]["mdn-foundry"]["version"], "2.0.0");
    assert_eq!(disk_receipt["components"]["eigos"]["version"], "1.0.0");
    assert_eq!(disk_receipt["health"]["status"], "unhealthy");
    assert_eq!(disk_receipt["health"]["checks"]["rollback"]["status"], "partial");
    assert!(disk_receipt["blockedReason"]
        .as_str()
        .unwrap()
        .starts_with("partial_rollback:"));

    let reloaded = read_local_state(&cfg).unwrap();
    assert_eq!(reloaded.foundry_version.as_deref(), Some("2.0.0"));
    assert_eq!(reloaded.health_status, "unhealthy");
    assert_eq!(
        reloaded.components.as_ref().unwrap()["mdn-foundry"]["version"],
        "2.0.0"
    );
    assert_eq!(
        reloaded.components.as_ref().unwrap()["eigos"]["version"],
        "1.0.0"
    );
}

#[tokio::test]
async fn multistep_midflight_failure_with_cached_prior_engine_archive_performs_full_rollback() {
    let dir = tempdir().unwrap();
    let (pub_priv, pub_pub) = deterministic_keypair(33);
    let (spoke_priv, _spoke_pub) = deterministic_keypair(44);

    let b_engine_1 = b"mdn-foundry-1.0.0".to_vec();
    let b_engine_2 = b"mdn-foundry-2.0.0".to_vec();
    let b_app_1 = b"eigos-1.0.0".to_vec();
    let b_app_2 = b"eigos-2.0.0-bad".to_vec();
    let d_engine_1 = sha256_hex(&b_engine_1);
    let d_engine_2 = sha256_hex(&b_engine_2);
    let d_app_1 = sha256_hex(&b_app_1);
    let d_app_2 = sha256_hex(&b_app_2);

    let mut artifacts = BTreeMap::new();
    artifacts.insert(d_engine_2.clone(), b_engine_2);
    artifacts.insert(d_app_2.clone(), b_app_2);

    let hub = MockHub::start(
        build_plan_directive(&d_engine_2, &d_app_2, &pub_priv),
        artifacts,
    );

    let cache_dir = dir.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    // BOTH prior App and prior Engine archives are cached!
    fs::write(cache_dir.join(format!("{d_app_1}.tar.gz")), &b_app_1).unwrap();
    fs::write(cache_dir.join(format!("{d_engine_1}.tar.gz")), &b_engine_1).unwrap();

    let engine_state_path = dir.path().join("engine.state");
    let app_state_path = dir.path().join("app.state");
    fs::write(&engine_state_path, format!("1.0.0|{d_engine_1}\n")).unwrap();
    fs::write(&app_state_path, format!("1.0.0|{d_app_1}\n")).unwrap();

    let log_path = dir.path().join("adapter.log");
    let adapter_path = dir.path().join("adapter.sh");
    write_mock_adapter(
        &adapter_path,
        &log_path,
        &engine_state_path,
        &app_state_path,
        &d_engine_1,
        &d_engine_2,
        &d_app_1,
        &d_app_2,
    );

    let receipt_path = dir.path().join("receipt.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "eigos",
            "solutionVersion": "1.0.0",
            "digest": d_app_1,
            "release": "rel-app-1",
            "projection": "proj-1",
            "foundry": { "version": "1.0.0" },
            "components": {
                "mdn-foundry": { "version": "1.0.0", "archiveDigest": d_engine_1, "kind": "engine" },
                "eigos": { "version": "1.0.0", "archiveDigest": d_app_1, "kind": "solution" }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "rs-full-rb-1".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "rs-full-rb-1".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter_path.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
        release_file: None,
        archive_cache_dir: Some(cache_dir),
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

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let res = reconcile_once(&client, &cfg)
        .await
        .expect("full rollback should return Ok result");

    // 1. Full rollback outcome
    assert_eq!(res["action"], "rolled_back");
    assert_eq!(res["rollback"]["status"], "full");
    assert_eq!(res["rollback"]["fullRollback"], true);
    assert_eq!(res["rollback"]["partialRollback"], false);
    assert_eq!(
        res["rollback"]["revertedProducts"],
        json!(["eigos", "mdn-foundry"])
    );
    assert_eq!(res["rollback"]["unrevertedProducts"], json!([]));

    // 2. Verify reverse-order rollback adapter calls with proper productName/productKind/isRollback
    let log_lines: Vec<String> = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(
        log_lines,
        vec![
            format!("apply|mdn-foundry|engine|maintenance|false|{d_engine_2}"),
            format!("apply|eigos|solution|online|false|{d_app_2}"),
            format!("apply|eigos|solution|maintenance|true|{d_app_1}"),
            format!("apply|mdn-foundry|engine|maintenance|true|{d_engine_1}"),
        ]
    );

    // 3. Verify actual running host state: BOTH Engine and App reverted to 1.0.0
    assert_eq!(
        fs::read_to_string(&engine_state_path).unwrap().trim(),
        format!("1.0.0|{d_engine_1}")
    );
    assert_eq!(
        fs::read_to_string(&app_state_path).unwrap().trim(),
        format!("1.0.0|{d_app_1}")
    );

    // 4. Verify Hub postReport and local receiptFile report 1.0.0 / 1.0.0 cleanly
    let hbs = hub.captured_heartbeats();
    let post_report = hbs.last().unwrap();
    assert_eq!(post_report, &res["postReport"]);
    assert_eq!(post_report["health"]["status"], "degraded");
    assert!(post_report["blockedReason"]
        .as_str()
        .unwrap()
        .starts_with("auto_rolled_back:"));
    assert_eq!(post_report["health"]["checks"]["rollback"]["status"], "full");
    assert_eq!(post_report["actual"]["solutionVersion"], "1.0.0");
    assert_eq!(post_report["actual"]["archiveDigest"], d_app_1);
    assert_eq!(post_report["actual"]["foundryVersion"], "1.0.0");
    assert_eq!(
        post_report["actual"]["components"]["mdn-foundry"]["version"],
        "1.0.0"
    );
    assert_eq!(
        post_report["actual"]["components"]["eigos"]["version"],
        "1.0.0"
    );

    let disk_receipt: Value =
        serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    assert_eq!(disk_receipt["solutionVersion"], "1.0.0");
    assert_eq!(disk_receipt["digest"], d_app_1);
    assert_eq!(disk_receipt["foundryVersion"], "1.0.0");
    assert_eq!(disk_receipt["components"]["mdn-foundry"]["version"], "1.0.0");
    assert_eq!(disk_receipt["components"]["eigos"]["version"], "1.0.0");
    assert_eq!(disk_receipt["health"]["status"], "degraded");
    assert_eq!(disk_receipt["health"]["checks"]["rollback"]["status"], "full");
    assert!(disk_receipt["blockedReason"]
        .as_str()
        .unwrap()
        .starts_with("auto_rolled_back:"));
}

#[tokio::test]
async fn multistep_failure_without_prior_archives_reports_spoke_apply_failed_with_truthful_state() {
    let dir = tempdir().unwrap();
    let (pub_priv, pub_pub) = deterministic_keypair(55);
    let (spoke_priv, _spoke_pub) = deterministic_keypair(66);

    let b_engine_1 = b"mdn-foundry-1.0.0".to_vec();
    let b_engine_2 = b"mdn-foundry-2.0.0".to_vec();
    let b_app_1 = b"eigos-1.0.0".to_vec();
    let b_app_2 = b"eigos-2.0.0-bad".to_vec();
    let d_engine_1 = sha256_hex(&b_engine_1);
    let d_engine_2 = sha256_hex(&b_engine_2);
    let d_app_1 = sha256_hex(&b_app_1);
    let d_app_2 = sha256_hex(&b_app_2);

    let mut artifacts = BTreeMap::new();
    artifacts.insert(d_engine_2.clone(), b_engine_2);
    artifacts.insert(d_app_2.clone(), b_app_2);

    let hub = MockHub::start(
        build_plan_directive(&d_engine_2, &d_app_2, &pub_priv),
        artifacts,
    );

    let cache_dir = dir.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    // Neither prior archive is cached!

    let engine_state_path = dir.path().join("engine.state");
    let app_state_path = dir.path().join("app.state");
    fs::write(&engine_state_path, format!("1.0.0|{d_engine_1}\n")).unwrap();
    fs::write(&app_state_path, format!("1.0.0|{d_app_1}\n")).unwrap();

    let log_path = dir.path().join("adapter.log");
    let adapter_path = dir.path().join("adapter.sh");
    write_mock_adapter(
        &adapter_path,
        &log_path,
        &engine_state_path,
        &app_state_path,
        &d_engine_1,
        &d_engine_2,
        &d_app_1,
        &d_app_2,
    );

    let receipt_path = dir.path().join("receipt.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "eigos",
            "solutionVersion": "1.0.0",
            "digest": d_app_1,
            "release": "rel-app-1",
            "projection": "proj-1",
            "foundry": { "version": "1.0.0" },
            "components": {
                "mdn-foundry": { "version": "1.0.0", "archiveDigest": d_engine_1, "kind": "engine" },
                "eigos": { "version": "1.0.0", "archiveDigest": d_app_1, "kind": "solution" }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "rs-norb-1".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "rs-norb-1".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter_path.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
        release_file: None,
        archive_cache_dir: Some(cache_dir),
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

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let err = reconcile_once(&client, &cfg)
        .await
        .expect_err("failed rollback should return Err");
    assert!(err.contains("simulated_app_v2_apply_crash"));

    let hbs = hub.captured_heartbeats();
    let post_report = hbs.last().unwrap();
    assert_eq!(post_report["health"]["status"], "unhealthy");
    assert!(post_report["blockedReason"]
        .as_str()
        .unwrap()
        .starts_with("spoke_apply_failed:"));
    assert_eq!(post_report["health"]["checks"]["rollback"]["status"], "failed");
    assert_eq!(post_report["actual"]["foundryVersion"], "2.0.0");
    assert_eq!(
        post_report["actual"]["components"]["mdn-foundry"]["version"],
        "2.0.0"
    );
    assert_eq!(
        post_report["actual"]["components"]["eigos"]["version"],
        "1.0.0"
    );

    let disk_receipt: Value =
        serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    assert_eq!(disk_receipt["foundryVersion"], "2.0.0");
    assert_eq!(disk_receipt["components"]["mdn-foundry"]["version"], "2.0.0");
    assert_eq!(disk_receipt["components"]["eigos"]["version"], "1.0.0");
    assert_eq!(disk_receipt["health"]["status"], "unhealthy");
    assert!(disk_receipt["blockedReason"]
        .as_str()
        .unwrap()
        .starts_with("spoke_apply_failed:"));
}

#[tokio::test]
async fn multistep_post_probe_failure_main_unreverted_engine_reverted_reports_truthful_main_digest() {
    let dir = tempdir().unwrap();
    let (pub_priv, pub_pub) = deterministic_keypair(77);
    let (spoke_priv, _spoke_pub) = deterministic_keypair(88);

    let b_engine_1 = b"mdn-foundry-1.0.0".to_vec();
    let b_engine_2 = b"mdn-foundry-2.0.0".to_vec();
    let b_app_1 = b"eigos-1.0.0".to_vec();
    let b_app_2 = b"eigos-2.0.0-probe-fail".to_vec();
    let d_engine_1 = sha256_hex(&b_engine_1);
    let d_engine_2 = sha256_hex(&b_engine_2);
    let d_app_1 = sha256_hex(&b_app_1);
    let d_app_2 = sha256_hex(&b_app_2);

    let mut artifacts = BTreeMap::new();
    artifacts.insert(d_engine_2.clone(), b_engine_2);
    artifacts.insert(d_app_2.clone(), b_app_2);

    let hub = MockHub::start(
        build_plan_directive(&d_engine_2, &d_app_2, &pub_priv),
        artifacts,
    );

    // Cache ONLY prior Engine archive (d_engine_1); prior App archive (d_app_1) is MISSING!
    let cache_dir = dir.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join(format!("{d_engine_1}.tar.gz")), &b_engine_1).unwrap();

    let engine_state_path = dir.path().join("engine.state");
    let app_state_path = dir.path().join("app.state");
    fs::write(&engine_state_path, format!("1.0.0|{d_engine_1}\n")).unwrap();
    fs::write(&app_state_path, format!("1.0.0|{d_app_1}\n")).unwrap();

    let adapter_path = dir.path().join("probe-adapter.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
TARGET="$2"
DIGEST="$3"
if [ "$DIGEST" = "{d_engine_2}" ]; then
  printf '2.0.0|%s\n' "$DIGEST" > "{engine_state}"
  printf '{{"target":"%s","digest":"%s","installation":{{"instance":"%s","release":"rel-eng-2","projection":"proj-1","foundry":{{"version":"2.0.0"}}}}}}\n' "$TARGET" "$DIGEST" "$TARGET"
  exit 0
fi
if [ "$DIGEST" = "{d_app_2}" ]; then
  printf '2.0.0|%s\n' "$DIGEST" > "{app_state}"
  printf '{{"target":"%s","digest":"%s","installation":{{"instance":"%s","release":"rel-app-2","projection":"proj-1"}}}}\n' "$TARGET" "$DIGEST" "$TARGET"
  exit 0
fi
if [ "$DIGEST" = "{d_engine_1}" ]; then
  printf '1.0.0|%s\n' "$DIGEST" > "{engine_state}"
  printf '{{"target":"%s","digest":"%s","installation":{{"instance":"%s","release":"rel-eng-1","projection":"proj-1","foundry":{{"version":"1.0.0"}}}}}}\n' "$TARGET" "$DIGEST" "$TARGET"
  exit 0
fi
exit 1
"#,
        engine_state = engine_state_path.display(),
        app_state = app_state_path.display(),
        d_engine_1 = d_engine_1,
        d_engine_2 = d_engine_2,
        d_app_2 = d_app_2,
    );
    fs::write(&adapter_path, script).unwrap();
    fs::set_permissions(&adapter_path, fs::Permissions::from_mode(0o755)).unwrap();

    // Command probe passes when app is 1.0.0, fails when app is 2.0.0!
    let probe_script = dir.path().join("probe.sh");
    fs::write(
        &probe_script,
        format!(
            "#!/bin/sh\ngrep -q '^1\\.0\\.0|' \"{}\"\n",
            app_state_path.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&probe_script, fs::Permissions::from_mode(0o755)).unwrap();

    let receipt_path = dir.path().join("receipt.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "eigos",
            "solutionVersion": "1.0.0",
            "digest": d_app_1,
            "release": "rel-app-1",
            "projection": "proj-1",
            "foundry": { "version": "1.0.0" },
            "components": {
                "mdn-foundry": { "version": "1.0.0", "archiveDigest": d_engine_1, "kind": "engine" },
                "eigos": { "version": "1.0.0", "archiveDigest": d_app_1, "kind": "solution" }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let probes_cfg: apollo_spoke::probes::HealthProbesConfig = serde_json::from_value(json!({
        "commands": [{
            "name": "app-health",
            "command": probe_script.to_string_lossy(),
            "args": [],
            "timeoutMs": 3000
        }]
    }))
    .unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "rs-probe-partial".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "rs-probe-partial".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter_path.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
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

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let res = reconcile_once(&client, &cfg)
        .await
        .expect("partial rollback after post-probe failure should return Ok");

    assert_eq!(res["action"], "partial_rollback");
    assert_eq!(res["rollback"]["status"], "partial");
    assert_eq!(res["rollback"]["revertedProducts"], json!(["mdn-foundry"]));
    assert_eq!(res["rollback"]["unrevertedProducts"], json!(["eigos"]));

    // App stayed at 2.0.0 (main archiveDigest & solutionVersion MUST remain 2.0.0 / d_app_2),
    // while Engine reverted to 1.0.0 (foundryVersion MUST be 1.0.0)!
    let post_report = &res["postReport"];
    assert_eq!(post_report["health"]["status"], "unhealthy");
    assert_eq!(post_report["health"]["checks"]["app-health"]["ok"], false);
    assert_eq!(post_report["health"]["checks"]["rollback"]["status"], "partial");
    assert!(post_report["blockedReason"]
        .as_str()
        .unwrap()
        .starts_with("partial_rollback:"));
    assert_eq!(post_report["actual"]["solutionVersion"], "2.0.0");
    assert_eq!(post_report["actual"]["archiveDigest"], d_app_2);
    assert_eq!(post_report["actual"]["foundryVersion"], "1.0.0");
    assert_eq!(
        post_report["actual"]["components"]["eigos"]["version"],
        "2.0.0"
    );
    assert_eq!(
        post_report["actual"]["components"]["mdn-foundry"]["version"],
        "1.0.0"
    );

    let disk_receipt: Value =
        serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    assert_eq!(disk_receipt["solutionVersion"], "2.0.0");
    assert_eq!(disk_receipt["digest"], d_app_2);
    assert_eq!(disk_receipt["foundryVersion"], "1.0.0");
    assert_eq!(disk_receipt["components"]["eigos"]["version"], "2.0.0");
    assert_eq!(disk_receipt["components"]["mdn-foundry"]["version"], "1.0.0");
}

#[tokio::test]
async fn post_probe_full_rollback_with_minimal_receipt_reverts_foundry_release_projection_and_receipt_file() {
    let dir = tempdir().unwrap();
    let (pub_priv, pub_pub) = deterministic_keypair(91);
    let (spoke_priv, _spoke_pub) = deterministic_keypair(92);

    let b_v1 = b"eigos-min-1.0.0".to_vec();
    let b_v2 = b"eigos-min-2.0.0".to_vec();
    let d_v1 = sha256_hex(&b_v1);
    let d_v2 = sha256_hex(&b_v2);

    let sig_v2 = sign_release("eigos", "2.0.0", "solution", &d_v2, "online", &pub_priv);
    let directive = json!({
        "action": "apply",
        "reason": "rollout_permitted",
        "kind": "solution",
        "product": "eigos",
        "productVersion": "2.0.0",
        "solution": "eigos",
        "solutionVersion": "2.0.0",
        "archiveDigest": d_v2,
        "artifactPath": format!("/spoke/v1/artifacts/{d_v2}"),
        "migrationMode": "online",
        "releaseSignature": sig_v2,
    });

    let mut artifacts = BTreeMap::new();
    artifacts.insert(d_v2.clone(), b_v2);
    let hub = MockHub::start(directive, artifacts);

    let cache_dir = dir.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join(format!("{d_v1}.tar.gz")), &b_v1).unwrap();

    let active_digest_path = dir.path().join("active.digest");
    fs::write(&active_digest_path, format!("{d_v1}\n")).unwrap();

    let adapter_path = dir.path().join("minimal-rb-adapter.sh");
    let adapter_script = format!(
        r#"#!/bin/sh
set -eu
TARGET="$2"
DIGEST="$3"
printf '%s\n' "$DIGEST" > "{active}"
if [ "${{MDN_ROLLBACK:-false}}" = "true" ]; then
  printf '{{"target":"%s","digest":"%s"}}\n' "$TARGET" "$DIGEST"
  exit 0
fi
printf '{{"target":"%s","digest":"%s","installation":{{"instance":"%s","release":"rel-2.0.0","projection":"proj-2.0.0","foundry":{{"version":"2.0.0"}},"extraV2Field":"leaked"}}}}\n' "$TARGET" "$DIGEST" "$TARGET"
"#,
        active = active_digest_path.display(),
    );
    fs::write(&adapter_path, adapter_script).unwrap();
    fs::set_permissions(&adapter_path, fs::Permissions::from_mode(0o755)).unwrap();

    let probe_script = dir.path().join("probe-v1.sh");
    fs::write(
        &probe_script,
        format!(
            "#!/bin/sh\ngrep -qx '{}' \"{}\"\n",
            d_v1,
            active_digest_path.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&probe_script, fs::Permissions::from_mode(0o755)).unwrap();

    let probes_cfg: apollo_spoke::probes::HealthProbesConfig = serde_json::from_value(json!({
        "commands": [{
            "name": "v1-only",
            "command": probe_script.to_string_lossy(),
            "args": [],
            "timeoutMs": 3000
        }]
    }))
    .unwrap();

    let receipt_path = dir.path().join("receipt-prior.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "eigos",
            "solutionVersion": "1.0.0",
            "digest": d_v1,
            "release": "rel-1.0.0",
            "projection": "proj-1.0.0",
            "bindings": "bind-1.0.0",
            "foundry": { "version": "1.0.0" }
        }))
        .unwrap(),
    )
    .unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "rs-min-rb".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "rs-min-rb".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter_path.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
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

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let res = reconcile_once(&client, &cfg)
        .await
        .expect("full rollback with minimal receipt should succeed");

    assert_eq!(res["action"], "rolled_back");
    assert_eq!(res["postReport"]["health"]["status"], "degraded");
    assert_eq!(res["postReport"]["actual"]["solutionVersion"], "1.0.0");
    assert_eq!(res["postReport"]["actual"]["archiveDigest"], d_v1);
    assert_eq!(res["postReport"]["actual"]["foundryVersion"], "1.0.0");
    assert_eq!(res["postReport"]["actual"]["ontologyRelease"], "rel-1.0.0");
    assert_eq!(
        res["postReport"]["actual"]["projectionFingerprint"],
        "proj-1.0.0"
    );
    assert!(res["postReport"]["actual"].get("components").is_none());

    let disk_receipt: Value =
        serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    assert_eq!(disk_receipt["solutionVersion"], "1.0.0");
    assert_eq!(disk_receipt["digest"], d_v1);
    assert_eq!(disk_receipt["release"], "rel-1.0.0");
    assert_eq!(disk_receipt["projection"], "proj-1.0.0");
    assert_eq!(disk_receipt["bindings"], "bind-1.0.0");
    assert_eq!(disk_receipt["foundryVersion"], "1.0.0");
    assert_eq!(disk_receipt["foundry"]["version"], "1.0.0");
    assert!(disk_receipt.get("extraV2Field").is_none());
    assert!(disk_receipt.get("components").is_none());

    let reloaded = read_local_state(&cfg).unwrap();
    assert_eq!(reloaded.foundry_version.as_deref(), Some("1.0.0"));
    assert_eq!(reloaded.ontology_release.as_deref(), Some("rel-1.0.0"));
    assert_eq!(
        reloaded.projection_fingerprint.as_deref(),
        Some("proj-1.0.0")
    );
    assert!(reloaded.components.is_none());
}

fn sign_release_with_oci(
    solution: &str,
    solution_version: &str,
    kind: &str,
    archive_digest: &str,
    oci_image: Option<&str>,
    migration_mode: &str,
    pub_priv_pem: &str,
) -> Value {
    let payload = json!({
        "format": RELEASE_SIGNATURE_FORMAT,
        "solution": solution,
        "solutionVersion": solution_version,
        "kind": kind,
        "archiveDigest": archive_digest,
        "ociImage": oci_image.map(Value::from).unwrap_or(Value::Null),
        "channel": "release",
        "foundryVersion": Value::Null,
        "dependencies": {},
        "compatibility": Value::Null,
        "migration": { "mode": migration_mode, "reversible": true },
        "signedAt": "2026-12-06T00:00:00.000Z",
    });
    let sig = sign_ed25519_base64(canonical_json(&payload).as_bytes(), pub_priv_pem).unwrap();
    let mut obj = payload.as_object().unwrap().clone();
    obj.insert(
        "signature".to_string(),
        json!({ "algorithm": "ed25519", "keyId": "ci-key", "value": sig }),
    );
    Value::Object(obj)
}

#[tokio::test]
async fn multistep_same_product_mutates_main_rollback_preserves_digest_invariant_and_disjoint_sets()
{
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (spoke_priv, _spoke_pub) = deterministic_keypair(51);
    let (pub_priv, pub_pub) = deterministic_keypair(52);

    let b1 = b"eigos-1.0.0".to_vec();
    let b15 = b"eigos-1.5.0".to_vec();
    let b2 = b"eigos-2.0.0".to_vec();
    let d1 = sha256_hex(&b1);
    let d15 = sha256_hex(&b15);
    let d2 = sha256_hex(&b2);

    let mut artifacts = BTreeMap::new();
    artifacts.insert(d15.clone(), b15.clone());
    artifacts.insert(d2.clone(), b2.clone());

    let sig15 = sign_release("eigos", "1.5.0", "solution", &d15, "online", &pub_priv);
    let sig2 = sign_release("eigos", "2.0.0", "solution", &d2, "online", &pub_priv);

    let directive = json!({
        "action": "apply_plan",
        "reason": "bridge_upgrade",
        "solution": "eigos",
        "solutionVersion": "2.0.0",
        "archiveDigest": d2,
        "steps": [
            {
                "order": 1,
                "product": "eigos",
                "kind": "solution",
                "toVersion": "1.5.0",
                "archiveDigest": d15,
                "artifactPath": format!("/spoke/v1/artifacts/{d15}"),
                "migrationMode": "online",
                "releaseSignature": sig15,
            },
            {
                "order": 2,
                "product": "eigos",
                "kind": "solution",
                "toVersion": "2.0.0",
                "archiveDigest": d2,
                "artifactPath": format!("/spoke/v1/artifacts/{d2}"),
                "migrationMode": "online",
                "releaseSignature": sig2,
            }
        ],
    });
    let hub = MockHub::start(directive, artifacts);

    let cache_dir = dir.join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join(format!("{d1}.tar.gz")), &b1).unwrap();

    let receipt_path = dir.join("receipt.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "eigos",
            "solutionVersion": "1.0.0",
            "digest": d1,
            "components": {
                "eigos": { "version": "1.0.0", "archiveDigest": d1, "kind": "solution" }
            },
            "health": { "status": "healthy", "lastVerifiedAt": "2026-12-06T00:00:00.000Z" }
        }))
        .unwrap(),
    )
    .unwrap();

    let log_path = dir.join("adapter.log");
    let adapter_path = dir.join("adapter.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
OP="$1"
TARGET="$2"
DIGEST="$3"
RB="${{MDN_ROLLBACK:-false}}"
printf '%s|%s|%s\n' "$OP" "$RB" "$DIGEST" >> "{log}"
if [ "$DIGEST" = "{d2}" ]; then
  echo "step2_apply_failed" >&2
  exit 1
fi
if [ "$DIGEST" = "{d1}" ] && [ "$RB" = "true" ]; then
  echo "step1_rollback_failed" >&2
  exit 1
fi
printf '{{"target":"%s","digest":"%s","installation":{{"instance":"%s"}}}}\n' "$TARGET" "$DIGEST" "$TARGET"
"#,
        log = log_path.display(),
        d1 = d1,
        d2 = d2,
    );
    fs::write(&adapter_path, script).unwrap();
    fs::set_permissions(&adapter_path, fs::Permissions::from_mode(0o755)).unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "cust-bridge-rs".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "cust-bridge-rs".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter_path.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
        release_file: None,
        archive_cache_dir: Some(cache_dir),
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

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let res = reconcile_once(&client, &cfg)
        .await
        .expect("partial rollback should return Ok(partial_rollback)");

    assert_eq!(res["action"], "partial_rollback");
    let log_lines: Vec<String> = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(
        log_lines,
        vec![
            format!("apply|false|{d15}"),
            format!("apply|false|{d2}"),
            format!("apply|true|{d15}"),
            format!("apply|true|{d1}"),
        ],
        "Step 2 must roll back to D15 (NOT stale D1) and Step 1 rolls back to D1"
    );

    let reverted = res["rollback"]["revertedProducts"].as_array().unwrap();
    let unreverted = res["rollback"]["unrevertedProducts"].as_array().unwrap();
    assert!(
        reverted.is_empty(),
        "revertedProducts and unrevertedProducts must be strictly disjoint"
    );
    assert_eq!(unreverted, &vec![json!("eigos")]);

    let actual = &res["postReport"]["actual"];
    assert_eq!(actual["solutionVersion"], "1.5.0");
    assert_eq!(actual["archiveDigest"], d15);
    assert_eq!(actual["components"]["eigos"]["version"], "1.5.0");
    assert_eq!(actual["components"]["eigos"]["archiveDigest"], d15);
}

#[tokio::test]
async fn oci_only_rollout_auto_rolls_back_without_archive_cache() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (spoke_priv, _spoke_pub) = deterministic_keypair(61);
    let (pub_priv, pub_pub) = deterministic_keypair(62);

    let d1 = sha256_hex(b"oci-v1-meta");
    let d2 = sha256_hex(b"oci-v2-meta");
    let oci_v1 = format!("ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:{d1}");
    let oci_v2 = format!("ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:{d2}");

    let sig2 = sign_release_with_oci(
        "mdn-agents",
        "2.0.0",
        "agent",
        &d2,
        Some(&oci_v2),
        "online",
        &pub_priv,
    );
    let directive = json!({
        "action": "apply",
        "reason": "oci_only_upgrade",
        "solution": "mdn-agents",
        "solutionVersion": "2.0.0",
        "kind": "agent",
        "archiveDigest": d2,
        "artifactPath": Value::Null,
        "ociImage": oci_v2,
        "migrationMode": "online",
        "releaseSignature": sig2,
    });
    let hub = MockHub::start(directive, BTreeMap::new());

    let receipt_path = dir.join("receipt.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "mdn-agents",
            "solutionVersion": "1.0.0",
            "digest": d1,
            "ociImage": oci_v1,
            "components": {
                "mdn-agents": {
                    "version": "1.0.0",
                    "archiveDigest": d1,
                    "kind": "agent",
                    "ociImage": oci_v1
                }
            },
            "health": { "status": "healthy", "lastVerifiedAt": "2026-12-06T00:00:00.000Z" }
        }))
        .unwrap(),
    )
    .unwrap();

    let log_path = dir.join("oci-adapter.log");
    let active_digest_file = dir.join("active-digest");
    fs::write(&active_digest_file, &d1).unwrap();
    let adapter_path = dir.join("oci-adapter.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
OP="$1"
TARGET="$2"
DIGEST="$3"
ARCHIVE="${{4:-}}"
OCI="${{MDN_OCI_IMAGE:-}}"
RB="${{MDN_ROLLBACK:-false}}"
printf '%s' "$DIGEST" > "{active}"
printf '%s|%s|%s|%s|%s\n' "$OP" "$RB" "$DIGEST" "$ARCHIVE" "$OCI" >> "{log}"
printf '{{"target":"%s","digest":"%s","installation":{{"instance":"%s","ociImage":"%s"}}}}\n' "$TARGET" "$DIGEST" "$TARGET" "$OCI"
"#,
        active = active_digest_file.display(),
        log = log_path.display(),
    );
    fs::write(&adapter_path, script).unwrap();
    fs::set_permissions(&adapter_path, fs::Permissions::from_mode(0o755)).unwrap();

    // Command probe that succeeds on v1 (initial and post-rollback) and fails on v2.
    let probe_script = dir.join("probe.sh");
    fs::write(
        &probe_script,
        format!(
            r#"#!/bin/sh
CUR="$(cat "{active}")"
if [ "$CUR" = "{d1}" ]; then
  exit 0
fi
echo "v2_unhealthy" >&2
exit 1
"#,
            active = active_digest_file.display(),
            d1 = d1,
        ),
    )
    .unwrap();
    fs::set_permissions(&probe_script, fs::Permissions::from_mode(0o755)).unwrap();

    let probes_cfg: apollo_spoke::probes::HealthProbesConfig = serde_json::from_value(json!({
        "commands": [{ "name": "live", "command": probe_script.to_string_lossy(), "timeoutMs": 10000 }]
    }))
    .unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "cust-oci-rb-rs".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "cust-oci-rb-rs".to_string(),
        solution: Some("mdn-agents".to_string()),
        adapter: Some(adapter_path.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
        release_file: None,
        archive_cache_dir: None,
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

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let res = reconcile_once(&client, &cfg)
        .await
        .expect("OCI-only rollback should succeed without archiveCacheDir");

    assert_eq!(res["action"], "rolled_back");
    assert_eq!(res["rollback"]["status"], "full");
    assert_eq!(res["postReport"]["actual"]["solutionVersion"], "1.0.0");
    assert_eq!(res["postReport"]["actual"]["archiveDigest"], d1);

    let log_lines: Vec<String> = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(
        log_lines,
        vec![
            format!("apply|false|{d2}||{oci_v2}"),
            format!("apply|true|{d1}||{oci_v1}"),
        ]
    );
}

#[tokio::test]
async fn adapter_timeout_aborts_hung_adapter_and_pins_all_active_component_digests() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (spoke_priv, _spoke_pub) = deterministic_keypair(71);
    let (pub_priv, pub_pub) = deterministic_keypair(72);

    // Part A: Adapter timeout aborts hung adapter cleanly.
    let b_hang = b"hang-release".to_vec();
    let d_hang = sha256_hex(&b_hang);
    let mut artifacts = BTreeMap::new();
    artifacts.insert(d_hang.clone(), b_hang);
    let sig_hang = sign_release("eigos", "2.0.0", "solution", &d_hang, "online", &pub_priv);
    let directive = json!({
        "action": "apply",
        "reason": "timeout_test",
        "solution": "eigos",
        "solutionVersion": "2.0.0",
        "kind": "solution",
        "archiveDigest": d_hang,
        "artifactPath": format!("/spoke/v1/artifacts/{d_hang}"),
        "migrationMode": "online",
        "releaseSignature": sig_hang,
    });
    let hub = MockHub::start(directive, artifacts);

    let adapter_path = dir.join("hang-adapter.sh");
    fs::write(&adapter_path, "#!/bin/sh\nsleep 30\n").unwrap();
    fs::set_permissions(&adapter_path, fs::Permissions::from_mode(0o755)).unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "cust-timeout-rs".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "cust-timeout-rs".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter_path.to_string_lossy().into_owned()),
        receipt_file: Some(dir.join("timeout-receipt.json")),
        release_file: None,
        archive_cache_dir: None,
        max_cached_archives: 5,
        private_key_pem: spoke_priv.clone(),
        key_id: "spoke-default".to_string(),
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub.clone())),
        require_publisher_signature: true,
        rollback_on_failure: false,
        health_url: None,
        health_probes: None,
        interval_ms: 30_000,
        heartbeat_keepalive_ms: 5_000,
        adapter_timeout_ms: 250,
        shutdown_grace_ms: 30_000,
        verbose: false,
        daemon: false,
        health_status_override: None,
        last_verified_at_override: None,
        blocked_reason_override: None,
        ..SpokeRuntimeConfig::default()
    };

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let err = reconcile_once(&client, &cfg)
        .await
        .expect_err("hung adapter must time out");
    assert!(
        err.contains("timed out"),
        "expected timeout error, got: {err}"
    );

    // Part B: prune_archive_cache during apply pins active non-main components (`mdn-foundry`).
    let cache_dir = dir.join("pin-cache");
    fs::create_dir_all(&cache_dir).unwrap();
    let d_foundry = sha256_hex(b"active-foundry-base");
    let d_sol_1 = sha256_hex(b"sol-v1");
    let b_sol_2 = b"sol-v2".to_vec();
    let d_sol_2 = sha256_hex(&b_sol_2);

    fs::write(cache_dir.join(format!("{d_foundry}.tar.gz")), b"foundry").unwrap();
    fs::write(cache_dir.join(format!("{d_sol_1}.tar.gz")), b"sol1").unwrap();
    for idx in 0..6 {
        let extra = sha256_hex(format!("stale-archive-{idx}").as_bytes());
        fs::write(cache_dir.join(format!("{extra}.tar.gz")), b"stale").unwrap();
    }

    let mut artifacts2 = BTreeMap::new();
    artifacts2.insert(d_sol_2.clone(), b_sol_2);
    let sig_sol_2 = sign_release("eigos", "2.0.0", "solution", &d_sol_2, "online", &pub_priv);
    let dir2 = json!({
        "action": "apply",
        "reason": "upgrade_with_active_foundry",
        "solution": "eigos",
        "solutionVersion": "2.0.0",
        "kind": "solution",
        "archiveDigest": d_sol_2,
        "artifactPath": format!("/spoke/v1/artifacts/{d_sol_2}"),
        "migrationMode": "online",
        "releaseSignature": sig_sol_2,
    });
    let hub2 = MockHub::start(dir2, artifacts2);

    let receipt_path2 = dir.join("pin-receipt.json");
    fs::write(
        &receipt_path2,
        serde_json::to_string_pretty(&json!({
            "solution": "eigos",
            "solutionVersion": "1.0.0",
            "digest": d_sol_1,
            "foundryVersion": "1.0.0",
            "components": {
                "mdn-foundry": { "version": "1.0.0", "archiveDigest": d_foundry, "kind": "engine" },
                "eigos": { "version": "1.0.0", "archiveDigest": d_sol_1, "kind": "solution" }
            },
            "health": { "status": "healthy", "lastVerifiedAt": "2026-12-06T00:00:00.000Z" }
        }))
        .unwrap(),
    )
    .unwrap();

    let ok_adapter = dir.join("ok-adapter.sh");
    fs::write(
        &ok_adapter,
        "#!/bin/sh\nprintf '{\"target\":\"%s\",\"digest\":\"%s\",\"installation\":{\"instance\":\"%s\"}}\\n' \"$2\" \"$3\" \"$2\"\n",
    )
    .unwrap();
    fs::set_permissions(&ok_adapter, fs::Permissions::from_mode(0o755)).unwrap();

    let cfg2 = SpokeRuntimeConfig {
        hub_url: hub2.url.clone(),
        installation_id: "cust-pin-rs".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "cust-pin-rs".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(ok_adapter.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path2),
        release_file: None,
        archive_cache_dir: Some(cache_dir.clone()),
        max_cached_archives: 3,
        private_key_pem: spoke_priv,
        key_id: "spoke-default".to_string(),
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub)),
        require_publisher_signature: true,
        rollback_on_failure: false,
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

    let res2 = reconcile_once(&client, &cfg2).await.expect("apply should succeed");
    assert_eq!(res2["action"], "applied");
    assert!(
        cache_dir.join(format!("{d_foundry}.tar.gz")).exists(),
        "Active mdn-foundry archive MUST remain pinned after cache prune!"
    );
    assert!(cache_dir.join(format!("{d_sol_1}.tar.gz")).exists());
    assert!(cache_dir.join(format!("{d_sol_2}.tar.gz")).exists());
}

#[tokio::test]
async fn partial_rollback_preserves_version_and_oci_when_step_receipt_omits_them() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (spoke_priv, _spoke_pub) = deterministic_keypair(81);
    let (pub_priv, pub_pub) = deterministic_keypair(82);

    let b1 = b"eigos-p12r1-1.0.0".to_vec();
    let b15 = b"eigos-p12r1-1.5.0".to_vec();
    let b2 = b"eigos-p12r1-2.0.0".to_vec();
    let d1 = sha256_hex(&b1);
    let d15 = sha256_hex(&b15);
    let d2 = sha256_hex(&b2);
    let oci15 = format!("ghcr.io/proerror77/eigos@sha256:{d15}");
    let oci2 = format!("ghcr.io/proerror77/eigos@sha256:{d2}");

    let sign_with_oci = |ver: &str, digest: &str, oci: &str| {
        let payload = json!({
            "format": RELEASE_SIGNATURE_FORMAT,
            "solution": "eigos",
            "solutionVersion": ver,
            "kind": "solution",
            "archiveDigest": digest,
            "ociImage": oci,
            "channel": "release",
            "foundryVersion": Value::Null,
            "dependencies": {},
            "compatibility": Value::Null,
            "migration": { "mode": "online", "reversible": true },
            "signedAt": "2026-12-06T00:00:00.000Z",
        });
        let sig = sign_ed25519_base64(canonical_json(&payload).as_bytes(), &pub_priv).unwrap();
        let mut obj = payload.as_object().unwrap().clone();
        obj.insert(
            "signature".to_string(),
            json!({ "algorithm": "ed25519", "keyId": "ci-key", "value": sig }),
        );
        Value::Object(obj)
    };

    let mut artifacts = BTreeMap::new();
    artifacts.insert(d15.clone(), b15);
    artifacts.insert(d2.clone(), b2);

    let directive = json!({
        "action": "apply_plan",
        "reason": "r2_merge_components_truth",
        "solution": "eigos",
        "solutionVersion": "2.0.0",
        "archiveDigest": d2,
        "steps": [
            {
                "order": 1,
                "product": "eigos",
                "kind": "solution",
                "toVersion": "1.5.0",
                "archiveDigest": d15,
                "ociImage": oci15,
                "artifactPath": format!("/spoke/v1/artifacts/{d15}"),
                "migrationMode": "online",
                "releaseSignature": sign_with_oci("1.5.0", &d15, &oci15),
            },
            {
                "order": 2,
                "product": "eigos",
                "kind": "solution",
                "toVersion": "2.0.0",
                "archiveDigest": d2,
                "ociImage": oci2,
                "artifactPath": format!("/spoke/v1/artifacts/{d2}"),
                "migrationMode": "online",
                "releaseSignature": sign_with_oci("2.0.0", &d2, &oci2),
            }
        ]
    });
    let hub = MockHub::start(directive, artifacts);

    let cache_dir = dir.join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    // Do NOT cache d1 so Step 2 rolls back to 1.5.0 while Step 1 rollback fails -> host stays at 1.5.0.

    let receipt_path = dir.join("receipt.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "eigos",
            "solutionVersion": "1.0.0",
            "digest": d1,
            "components": {
                "eigos": { "version": "1.0.0", "archiveDigest": d1, "kind": "solution" }
            },
            "health": { "status": "healthy", "lastVerifiedAt": "2026-12-06T00:00:00.000Z" }
        }))
        .unwrap(),
    )
    .unwrap();

    // Adapter receipt returns `installation.components.eigos` omitting `version`/`ociImage` and with empty `kind`.
    let adapter_path = dir.join("adapter.sh");
    fs::write(
        &adapter_path,
        "#!/bin/sh\nset -eu\nTARGET=\"$2\"; DIGEST=\"$3\"\nprintf '{\"target\":\"%s\",\"digest\":\"%s\",\"installation\":{\"instance\":\"%s\",\"components\":{\"eigos\":{\"archiveDigest\":\"%s\",\"kind\":\"\",\"customMeta\":\"from-receipt\"}}}}\\n' \"$TARGET\" \"$DIGEST\" \"$TARGET\" \"$DIGEST\"\n",
    )
    .unwrap();
    fs::set_permissions(&adapter_path, fs::Permissions::from_mode(0o755)).unwrap();

    let probe_flag = dir.join("probe-ran");
    let probe_script = dir.join("probe.sh");
    fs::write(
        &probe_script,
        format!(
            "#!/bin/sh\nif [ ! -f \"{flag}\" ]; then touch \"{flag}\"; exit 0; fi\necho \"ready:HTTP_500\" >&2\nexit 1\n",
            flag = probe_flag.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&probe_script, fs::Permissions::from_mode(0o755)).unwrap();

    let probes_cfg: apollo_spoke::probes::HealthProbesConfig = serde_json::from_value(json!({
        "commands": [{ "name": "ready", "command": probe_script.to_string_lossy(), "timeoutMs": 10000 }]
    }))
    .unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "rs-p12r1".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "rs-p12r1".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter_path.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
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

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let res = reconcile_once(&client, &cfg)
        .await
        .expect("partial rollback should return Ok result");

    assert_eq!(res["action"], "partial_rollback");
    assert_eq!(res["postReport"]["health"]["status"], "unhealthy");
    let blocked = res["postReport"]["blockedReason"].as_str().unwrap();
    assert!(
        blocked.starts_with("partial_rollback:") && blocked.contains("eigos@1.5.0"),
        "expected partial_rollback citing eigos@1.5.0, got: {blocked}"
    );
    assert_eq!(res["postReport"]["actual"]["solutionVersion"], "1.5.0");
    assert_eq!(res["postReport"]["actual"]["archiveDigest"], d15);
    assert_eq!(
        res["postReport"]["actual"]["components"]["eigos"]["version"],
        "1.5.0"
    );
    assert_eq!(
        res["postReport"]["actual"]["components"]["eigos"]["archiveDigest"],
        d15
    );
    assert_eq!(
        res["postReport"]["actual"]["components"]["eigos"]["kind"],
        "solution"
    );
    assert_eq!(
        res["postReport"]["actual"]["components"]["eigos"]["ociImage"],
        oci15
    );
    assert_eq!(
        res["postReport"]["actual"]["components"]["eigos"]["customMeta"],
        "from-receipt"
    );

    let disk_rec: Value =
        serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    assert_eq!(disk_rec["solutionVersion"], "1.5.0");
    assert_eq!(disk_rec["digest"], d15);
    assert_eq!(disk_rec["components"]["eigos"]["version"], "1.5.0");
    assert_eq!(disk_rec["components"]["eigos"]["archiveDigest"], d15);
    assert_eq!(disk_rec["components"]["eigos"]["ociImage"], oci15);

    let reloaded = read_local_state(&cfg).unwrap();
    assert_eq!(reloaded.solution_version, "1.5.0");
    assert_eq!(reloaded.archive_digest.as_deref(), Some(d15.as_str()));
    assert_eq!(
        reloaded.components.as_ref().unwrap()["eigos"]["version"],
        "1.5.0"
    );
}

#[tokio::test]
async fn hot_small_package_agent_pack_and_function_converge_overlay_digest_and_avoid_reapply_loop() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();

    let (pub_priv, pub_pub) = deterministic_keypair(41);
    let (spoke_priv, _spoke_pub) = deterministic_keypair(42);

    let d_agent = sha256_hex(b"mdn-agents-v1");
    let pack_bytes = b"mdn-agents-packs-v1".to_vec();
    let d_pack = sha256_hex(&pack_bytes);
    let fn_bytes = b"fn-pricing-v1".to_vec();
    let d_fn = sha256_hex(&fn_bytes);

    let mut artifacts = BTreeMap::new();
    artifacts.insert(d_pack.clone(), pack_bytes);
    artifacts.insert(d_fn.clone(), fn_bytes);

    let pack_directive = json!({
        "action": "apply",
        "reason": "overlay_hot_update_permitted",
        "kind": "agent-pack",
        "product": "mdn-agents-packs",
        "productVersion": "0.1.0",
        "solution": "mdn-agents",
        "solutionVersion": "0.1.0",
        "archiveDigest": d_pack,
        "artifactPath": format!("/spoke/v1/artifacts/{d_pack}"),
        "migrationMode": "online",
        "releaseSignature": sign_release("mdn-agents-packs", "0.1.0", "agent-pack", &d_pack, "online", &pub_priv),
    });

    let hub = MockHub::start(pack_directive, artifacts.clone());
    let cache_dir = dir.join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    let receipt_path = dir.join("receipt.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "mdn-agents",
            "solutionVersion": "0.1.0",
            "digest": d_agent,
            "components": {
                "mdn-agents": { "version": "0.1.0", "archiveDigest": d_agent, "kind": "agent" }
            },
            "health": { "status": "healthy", "lastVerifiedAt": "2026-12-06T00:00:00.000Z" }
        }))
        .unwrap(),
    )
    .unwrap();

    let adapter_log = dir.join("adapter.log");
    let adapter_path = dir.join("adapter.sh");
    fs::write(
        &adapter_path,
        format!(
            r#"#!/bin/sh
set -eu
OP="$1"; TARGET="$2"; DIGEST="$3"
KIND="${{MDN_PRODUCT_KIND:-solution}}"
printf '%s|%s|%s\n' "$OP" "$KIND" "$DIGEST" >> "{log}"
if [ "$KIND" = "agent-pack" ]; then
  printf '{{"target":"%s","digest":"%s","installation":{{"instance":"%s","solution":"mdn-agents","solutionVersion":"0.1.0","digest":"{d_agent}","agentPackDigest":"%s","components":{{"mdn-agents":{{"version":"0.1.0","archiveDigest":"{d_agent}","kind":"agent"}},"mdn-agents-packs":{{"version":"0.1.0","archiveDigest":"%s","kind":"agent-pack"}}}}}}}}\n' "$TARGET" "$DIGEST" "$TARGET" "$DIGEST" "$DIGEST"
  exit 0
fi
if [ "$KIND" = "function" ]; then
  # Echoes stale overlayDigest alongside new functionDigest to verify kind-specific extraction wins!
  printf '{{"target":"%s","digest":"%s","installation":{{"instance":"%s","solution":"mdn-agents","solutionVersion":"0.1.0","digest":"{d_agent}","overlayDigest":"{d_pack}","functionDigest":"%s","components":{{"mdn-agents":{{"version":"0.1.0","archiveDigest":"{d_agent}","kind":"agent"}},"fn-pricing":{{"version":"1.0.0","archiveDigest":"%s","kind":"function"}}}}}}}}\n' "$TARGET" "$DIGEST" "$TARGET" "$DIGEST" "$DIGEST"
  exit 0
fi
exit 1
"#,
            log = adapter_log.display(),
            d_agent = d_agent,
            d_pack = d_pack,
        ),
    )
    .unwrap();
    fs::set_permissions(&adapter_path, fs::Permissions::from_mode(0o755)).unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "rs-hotpack".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "rs-hotpack".to_string(),
        solution: Some("mdn-agents".to_string()),
        adapter: Some(adapter_path.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
        archive_cache_dir: Some(cache_dir.clone()),
        private_key_pem: spoke_priv.clone(),
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub.clone())),
        require_publisher_signature: true,
        rollback_on_failure: true,
        ..SpokeRuntimeConfig::default()
    };

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();

    let res = reconcile_once(&client, &cfg).await.expect("agent-pack apply");
    assert_eq!(res["action"], "applied");
    assert_eq!(res["postReport"]["actual"]["archiveDigest"], d_agent);
    assert_eq!(res["postReport"]["actual"]["overlayDigest"], d_pack);
    assert_eq!(
        res["postReport"]["actual"]["components"]["mdn-agents"]["archiveDigest"],
        d_agent
    );
    assert_eq!(
        res["postReport"]["actual"]["components"]["mdn-agents-packs"]["archiveDigest"],
        d_pack
    );

    let reloaded = read_local_state(&cfg).unwrap();
    assert_eq!(reloaded.archive_digest.as_deref(), Some(d_agent.as_str()));
    assert_eq!(reloaded.overlay_digest.as_deref(), Some(d_pack.as_str()));

    let noop = reconcile_once(&client, &cfg).await.expect("post-pack noop");
    assert_eq!(noop["action"], "noop");
    assert_eq!(noop["report"]["actual"]["overlayDigest"], d_pack);
    let log_lines: Vec<String> = fs::read_to_string(&adapter_log)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(
        log_lines.len(),
        1,
        "post-pack noop must invoke adapter 0 additional times"
    );

    let fn_directive = json!({
        "action": "apply",
        "reason": "overlay_hot_update_permitted",
        "kind": "function",
        "product": "fn-pricing",
        "productVersion": "1.0.0",
        "solution": "mdn-agents",
        "solutionVersion": "0.1.0",
        "archiveDigest": d_fn,
        "artifactPath": format!("/spoke/v1/artifacts/{d_fn}"),
        "migrationMode": "online",
        "releaseSignature": sign_release("fn-pricing", "1.0.0", "function", &d_fn, "online", &pub_priv),
    });
    let fn_hub = MockHub::start(fn_directive, artifacts);
    let mut fn_cfg = cfg.clone();
    fn_cfg.hub_url = fn_hub.url.clone();
    let fn_res = reconcile_once(&client, &fn_cfg).await.expect("function apply");
    assert_eq!(fn_res["action"], "applied");
    assert_eq!(fn_res["postReport"]["actual"]["archiveDigest"], d_agent);
    assert_eq!(fn_res["postReport"]["actual"]["overlayDigest"], d_fn);
    assert_eq!(
        read_local_state(&fn_cfg).unwrap().overlay_digest.as_deref(),
        Some(d_fn.as_str())
    );
}

#[tokio::test]
async fn hot_small_package_agent_pack_post_probe_failure_rolls_back_and_restores_overlay_digest() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();

    let (pub_priv, pub_pub) = deterministic_keypair(43);
    let (spoke_priv, _spoke_pub) = deterministic_keypair(44);

    let d_agent = sha256_hex(b"mdn-agents-v1-rb");
    let pack1_bytes = b"mdn-agents-packs-v1-rb".to_vec();
    let d_pack_1 = sha256_hex(&pack1_bytes);
    let pack2_bytes = b"mdn-agents-packs-v2-rb".to_vec();
    let d_pack_2 = sha256_hex(&pack2_bytes);

    let mut artifacts = BTreeMap::new();
    artifacts.insert(d_pack_2.clone(), pack2_bytes);

    let directive = json!({
        "action": "apply",
        "reason": "overlay_hot_update_permitted",
        "kind": "agent-pack",
        "product": "mdn-agents-packs",
        "productVersion": "0.2.0",
        "solution": "mdn-agents",
        "solutionVersion": "0.1.0",
        "archiveDigest": d_pack_2,
        "artifactPath": format!("/spoke/v1/artifacts/{d_pack_2}"),
        "migrationMode": "online",
        "releaseSignature": sign_release("mdn-agents-packs", "0.2.0", "agent-pack", &d_pack_2, "online", &pub_priv),
    });
    let hub = MockHub::start(directive, artifacts);

    let cache_dir = dir.join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join(format!("{d_pack_1}.tar.gz")), &pack1_bytes).unwrap();

    let receipt_path = dir.join("receipt.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "mdn-agents",
            "solutionVersion": "0.1.0",
            "digest": d_agent,
            "agentPackDigest": d_pack_1,
            "components": {
                "mdn-agents": { "version": "0.1.0", "archiveDigest": d_agent, "kind": "agent" },
                "mdn-agents-packs": { "version": "0.1.0", "archiveDigest": d_pack_1, "kind": "agent-pack" }
            },
            "health": { "status": "healthy", "lastVerifiedAt": "2026-12-06T00:00:00.000Z" }
        }))
        .unwrap(),
    )
    .unwrap();

    let active_pack_file = dir.join("active-pack");
    fs::write(&active_pack_file, &d_pack_1).unwrap();
    let adapter_path = dir.join("adapter.sh");
    fs::write(
        &adapter_path,
        format!(
            r#"#!/bin/sh
set -eu
TARGET="$2"; DIGEST="$3"
printf '%s' "$DIGEST" > "{active}"
printf '{{"target":"%s","digest":"%s","installation":{{"instance":"%s","solution":"mdn-agents","solutionVersion":"0.1.0","digest":"{d_agent}","agentPackDigest":"%s"}}}}\n' "$TARGET" "$DIGEST" "$TARGET" "$DIGEST"
"#,
            active = active_pack_file.display(),
            d_agent = d_agent,
        ),
    )
    .unwrap();
    fs::set_permissions(&adapter_path, fs::Permissions::from_mode(0o755)).unwrap();

    let probe_script = dir.join("probe.sh");
    fs::write(
        &probe_script,
        format!(
            "#!/bin/sh\nif [ \"$(cat \"{active}\")\" = \"{d_pack_1}\" ]; then exit 0; fi\necho \"packs_marketplace:HTTP_500\" >&2\nexit 1\n",
            active = active_pack_file.display(),
            d_pack_1 = d_pack_1,
        ),
    )
    .unwrap();
    fs::set_permissions(&probe_script, fs::Permissions::from_mode(0o755)).unwrap();

    let probes_cfg: apollo_spoke::probes::HealthProbesConfig = serde_json::from_value(json!({
        "commands": [{ "name": "packs_marketplace", "command": probe_script.to_string_lossy(), "timeoutMs": 10000 }]
    }))
    .unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "rs-hotpack-rb".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "rs-hotpack-rb".to_string(),
        solution: Some("mdn-agents".to_string()),
        adapter: Some(adapter_path.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
        archive_cache_dir: Some(cache_dir),
        private_key_pem: spoke_priv,
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub)),
        require_publisher_signature: true,
        rollback_on_failure: true,
        health_probes: Some(probes_cfg),
        ..SpokeRuntimeConfig::default()
    };

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let res = reconcile_once(&client, &cfg)
        .await
        .expect("agent-pack rollback should succeed");

    assert_eq!(res["action"], "rolled_back");
    assert_eq!(res["rollback"]["fullRollback"], true);
    assert_eq!(res["postReport"]["health"]["status"], "degraded");
    assert_eq!(res["postReport"]["actual"]["archiveDigest"], d_agent);
    assert_eq!(res["postReport"]["actual"]["overlayDigest"], d_pack_1);
    assert_eq!(
        res["postReport"]["actual"]["components"]["mdn-agents-packs"]["archiveDigest"],
        d_pack_1
    );
    assert_eq!(
        res["postReport"]["actual"]["components"]["mdn-agents-packs"]["version"],
        "0.1.0"
    );

    let disk_rec: Value =
        serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    assert_eq!(disk_rec["overlayDigest"], d_pack_1);
    assert_eq!(disk_rec["agentPackDigest"], d_pack_1);
    assert_eq!(
        read_local_state(&cfg).unwrap().overlay_digest.as_deref(),
        Some(d_pack_1.as_str())
    );
}

#[tokio::test]
async fn multistep_apply_plan_with_agent_pack_step_reports_overlay_digest() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();

    let (pub_priv, pub_pub) = deterministic_keypair(45);
    let (spoke_priv, _spoke_pub) = deterministic_keypair(46);

    let d_agent_1 = sha256_hex(b"mdn-agents-plan-v1");
    let agent2_bytes = b"mdn-agents-plan-v2".to_vec();
    let d_agent_2 = sha256_hex(&agent2_bytes);
    let pack2_bytes = b"mdn-agents-packs-plan-v2".to_vec();
    let d_pack_2 = sha256_hex(&pack2_bytes);

    let mut artifacts = BTreeMap::new();
    artifacts.insert(d_agent_2.clone(), agent2_bytes);
    artifacts.insert(d_pack_2.clone(), pack2_bytes);

    let directive = json!({
        "action": "apply_plan",
        "reason": "multi_step_rollout_permitted",
        "solution": "mdn-agents",
        "solutionVersion": "0.2.0",
        "archiveDigest": d_agent_2,
        "steps": [
            {
                "order": 1,
                "product": "mdn-agents",
                "kind": "agent",
                "toVersion": "0.2.0",
                "archiveDigest": d_agent_2,
                "artifactPath": format!("/spoke/v1/artifacts/{d_agent_2}"),
                "migrationMode": "online",
                "releaseSignature": sign_release("mdn-agents", "0.2.0", "agent", &d_agent_2, "online", &pub_priv),
            },
            {
                "order": 2,
                "product": "mdn-agents-packs",
                "kind": "agent-pack",
                "toVersion": "0.2.0",
                "archiveDigest": d_pack_2,
                "artifactPath": format!("/spoke/v1/artifacts/{d_pack_2}"),
                "migrationMode": "online",
                "releaseSignature": sign_release("mdn-agents-packs", "0.2.0", "agent-pack", &d_pack_2, "online", &pub_priv),
            }
        ]
    });
    let hub = MockHub::start(directive, artifacts);

    let receipt_path = dir.join("receipt.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "mdn-agents",
            "solutionVersion": "0.1.0",
            "digest": d_agent_1,
            "components": {
                "mdn-agents": { "version": "0.1.0", "archiveDigest": d_agent_1, "kind": "agent" }
            },
            "health": { "status": "healthy", "lastVerifiedAt": "2026-12-06T00:00:00.000Z" }
        }))
        .unwrap(),
    )
    .unwrap();

    let adapter_path = dir.join("adapter.sh");
    fs::write(
        &adapter_path,
        format!(
            r#"#!/bin/sh
set -eu
TARGET="$2"; DIGEST="$3"; KIND="${{MDN_PRODUCT_KIND:-solution}}"
if [ "$KIND" = "agent-pack" ]; then
  printf '{{"target":"%s","digest":"%s","installation":{{"instance":"%s","solution":"mdn-agents","solutionVersion":"0.2.0","digest":"{d_agent_2}","agentPackDigest":"%s"}}}}\n' "$TARGET" "$DIGEST" "$TARGET" "$DIGEST"
else
  printf '{{"target":"%s","digest":"%s","installation":{{"instance":"%s","solution":"mdn-agents","solutionVersion":"0.2.0","digest":"%s"}}}}\n' "$TARGET" "$DIGEST" "$TARGET" "$DIGEST"
fi
"#,
            d_agent_2 = d_agent_2,
        ),
    )
    .unwrap();
    fs::set_permissions(&adapter_path, fs::Permissions::from_mode(0o755)).unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "rs-plan-pack".to_string(),
        customer: "acme".to_string(),
        stage: "production".to_string(),
        target: "rs-plan-pack".to_string(),
        solution: Some("mdn-agents".to_string()),
        adapter: Some(adapter_path.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
        private_key_pem: spoke_priv,
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub)),
        require_publisher_signature: true,
        rollback_on_failure: false,
        ..SpokeRuntimeConfig::default()
    };

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let res = reconcile_once(&client, &cfg)
        .await
        .expect("multi-step plan with agent-pack");

    assert_eq!(res["action"], "applied_plan");
    assert_eq!(res["postReport"]["actual"]["archiveDigest"], d_agent_2);
    assert_eq!(res["postReport"]["actual"]["overlayDigest"], d_pack_2);
    assert_eq!(
        res["postReport"]["actual"]["components"]["mdn-agents"]["archiveDigest"],
        d_agent_2
    );
    assert_eq!(
        res["postReport"]["actual"]["components"]["mdn-agents-packs"]["archiveDigest"],
        d_pack_2
    );
    assert_eq!(
        read_local_state(&cfg).unwrap().overlay_digest.as_deref(),
        Some(d_pack_2.as_str())
    );
}
