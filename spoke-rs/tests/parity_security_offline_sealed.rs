use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use apollo_spoke::bundle_crypto::{is_sealed_bundle_bytes, unseal_bundle_bytes};
use apollo_spoke::config::{
    load_spoke_runtime_config, parse_flags, read_local_state, SpokeRuntimeConfig,
};
use apollo_spoke::crypto::{
    canonical_json, sha256_hex, sign_ed25519_base64, PublisherKeys, RELEASE_SIGNATURE_FORMAT,
};
use apollo_spoke::prepared::{
    recover_prepared_once, recovery_fingerprint, unlock_prepared_once, PREPARED_RECOVERY_HOLD,
    PREPARED_RECOVERY_PRODUCT, PREPARED_UNLOCK_FENCE, PREPARED_VERIFIED_HOLD,
};
use apollo_spoke::reconcile::{build_spoke_http_client, reconcile_once};
use chrono::{Datelike, Duration as ChronoDuration, Timelike, Utc};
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

#[allow(clippy::too_many_arguments)]
fn sign_release_full(
    solution: &str,
    solution_version: &str,
    kind: &str,
    archive_digest: &str,
    migration_mode: &str,
    reversible: bool,
    oci_image: Option<&str>,
    evolve_provenance: Option<Value>,
    pub_priv_pem: &str,
    key_id: &str,
) -> Value {
    let mut payload = json!({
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
        "migration": { "mode": migration_mode, "reversible": reversible },
        "signedAt": "2026-12-10T00:00:00.000Z",
    });
    if let Some(prov) = evolve_provenance {
        payload["evolve_provenance"] = prov;
    }
    let sig = sign_ed25519_base64(canonical_json(&payload).as_bytes(), pub_priv_pem).unwrap();
    let mut obj = payload.as_object().unwrap().clone();
    obj.insert(
        "signature".to_string(),
        json!({ "algorithm": "ed25519", "keyId": key_id, "value": sig }),
    );
    Value::Object(obj)
}

struct ScriptedHub {
    url: String,
    heartbeats: Arc<Mutex<Vec<Value>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

struct ArtifactEntry {
    bytes: Vec<u8>,
    headers: Vec<(String, String)>,
}

impl ScriptedHub {
    fn start(
        heartbeat_responses: Vec<(u16, Value)>,
        artifacts: BTreeMap<String, ArtifactEntry>,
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
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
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
                            let idx = guard.len();
                            guard.push(parsed);
                            drop(guard);

                            let (status, resp_json) = heartbeat_responses
                                .get(idx)
                                .cloned()
                                .unwrap_or_else(|| {
                                    (
                                        200,
                                        json!({ "ok": true, "directive": { "action": "noop", "reason": "recorded" } }),
                                    )
                                });
                            let resp_body = serde_json::to_vec(&resp_json).unwrap();
                            let status_text = match status {
                                200 => "OK",
                                503 => "Service Unavailable",
                                401 => "Unauthorized",
                                _ => "Response",
                            };
                            let header = format!(
                                "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_body.len()
                            );
                            let _ = stream.write_all(header.as_bytes());
                            let _ = stream.write_all(&resp_body);
                        } else if method == "GET" && path.starts_with("/spoke/v1/artifacts/") {
                            let key = path.trim_start_matches("/spoke/v1/artifacts/");
                            if let Some(entry) = artifacts.get(key) {
                                let mut hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n",
                                    entry.bytes.len()
                                );
                                for (k, v) in &entry.headers {
                                    hdr.push_str(&format!("{k}: {v}\r\n"));
                                }
                                hdr.push_str("Connection: close\r\n\r\n");
                                let _ = stream.write_all(hdr.as_bytes());
                                let _ = stream.write_all(&entry.bytes);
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

impl Drop for ScriptedHub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn make_tar_gz(dir: &Path, entries: &[(&str, &[u8])]) -> Vec<u8> {
    let stage = dir.join(format!("tar-stage-{}", sha256_hex(format!("{:?}", entries.len()).as_bytes())));
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage).unwrap();
    for (name, bytes) in entries {
        let p = stage.join(name);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, bytes).unwrap();
    }
    let out_tar = dir.join("out.tar.gz");
    let mut cmd = Command::new("tar");
    cmd.args(["-czf"]).arg(&out_tar).arg("-C").arg(&stage);
    for (name, _) in entries {
        cmd.arg(name);
    }
    let status = cmd.status().expect("run tar");
    assert!(status.success(), "tar -czf failed");
    fs::read(&out_tar).unwrap()
}

fn write_echo_adapter(dir: &Path, log_path: &Path) -> PathBuf {
    let adapter = dir.join("adapter.sh");
    fs::write(
        &adapter,
        format!(
            r#"#!/bin/sh
set -eu
OP="$1"; TARGET="$2"; DIGEST="$3"; ARCHIVE="${{4:-}}"
printf '%s|%s|%s|%s\n' "$OP" "$TARGET" "$DIGEST" "$ARCHIVE" >> "{log}"
printf '{{"target":"%s","digest":"%s","installation":{{"instance":"%s","solution":"eigos","solutionVersion":"%s","digest":"%s"}}}}\n' "$TARGET" "$DIGEST" "$TARGET" "${{MDN_PRODUCT_VERSION:-1.0.0}}" "$DIGEST"
"#,
            log = log_path.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&adapter, fs::Permissions::from_mode(0o755)).unwrap();
    adapter
}

#[tokio::test]
async fn irreversible_recall_rollback_blocks_before_adapter_unless_forced() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (pub_priv, pub_pub) = deterministic_keypair(61);
    let (spoke_priv, _) = deterministic_keypair(62);

    let d_prev = sha256_hex(b"eigos-v1-prev");
    let prev_bytes = b"eigos-v1-prev".to_vec();
    let d_curr = sha256_hex(b"eigos-v2-curr");

    let receipt_path = dir.join("receipt.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "eigos",
            "solutionVersion": "2.0.0",
            "digest": d_curr,
            "health": { "status": "healthy", "lastVerifiedAt": "2026-12-10T00:00:00.000Z" }
        }))
        .unwrap(),
    )
    .unwrap();

    let adapter_log = dir.join("adapter.log");
    let adapter = write_echo_adapter(dir, &adapter_log);

    // 1. Rollback directive marked reversible=false in releaseSignature.migration -> MUST block before adapter!
    let irrev_sig = sign_release_full(
        "eigos",
        "1.0.0",
        "solution",
        &d_prev,
        "maintenance",
        false,
        None,
        None,
        &pub_priv,
        "ci-key",
    );
    let rollback_dir = json!({
        "action": "rollback",
        "reason": "release_recalled",
        "kind": "solution",
        "product": "eigos",
        "productVersion": "1.0.0",
        "solution": "eigos",
        "solutionVersion": "1.0.0",
        "archiveDigest": d_prev,
        "artifactPath": format!("/spoke/v1/artifacts/{d_prev}"),
        "migrationMode": "maintenance",
        "reversible": false,
        "releaseSignature": irrev_sig,
    });
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        d_prev.clone(),
        ArtifactEntry {
            bytes: prev_bytes.clone(),
            headers: vec![],
        },
    );

    let hub = ScriptedHub::start(
        vec![(200, json!({ "ok": true, "directive": rollback_dir }))],
        artifacts,
    );

    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "inst-irrev".to_string(),
        customer: "acme".to_string(),
        target: "inst-irrev".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
        private_key_pem: spoke_priv.clone(),
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub.clone())),
        require_publisher_signature: true,
        ..SpokeRuntimeConfig::default()
    };

    let client = build_spoke_http_client().unwrap();
    let res = reconcile_once(&client, &cfg).await.expect("blocked result");
    assert_eq!(res["action"], "blocked");
    assert_eq!(res["reason"], "irreversible_migration_blocked");
    assert!(res["blockedReason"]
        .as_str()
        .unwrap()
        .starts_with("irreversible_migration_blocked:"));
    assert!(!adapter_log.exists(), "adapter MUST NOT be invoked when blocked");

    let saved: Value = serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    assert_eq!(saved["health"]["status"], "unhealthy");
    assert!(saved["blockedReason"]
        .as_str()
        .unwrap()
        .starts_with("irreversible_migration_blocked:"));
    let hbs = hub.captured_heartbeats();
    assert_eq!(hbs.len(), 2);
    assert_eq!(hbs[1]["health"]["status"], "unhealthy");
    assert!(hbs[1]["blockedReason"]
        .as_str()
        .unwrap()
        .starts_with("irreversible_migration_blocked:"));

    // 2. With forceIrreversibleRollback=true -> MUST proceed and roll back!
    let mut forced_dir = rollback_dir.clone();
    forced_dir["forceIrreversibleRollback"] = json!(true);
    let mut artifacts2 = BTreeMap::new();
    artifacts2.insert(
        d_prev.clone(),
        ArtifactEntry {
            bytes: prev_bytes.clone(),
            headers: vec![],
        },
    );
    let hub2 = ScriptedHub::start(
        vec![(200, json!({ "ok": true, "directive": forced_dir }))],
        artifacts2,
    );
    let mut cfg2 = cfg.clone();
    cfg2.hub_url = hub2.url.clone();
    let res2 = reconcile_once(&client, &cfg2).await.expect("forced rollback");
    assert_eq!(res2["action"], "rolled_back");
    assert!(adapter_log.exists());

    // 2b. Safe reversible rollback (`directive.reversible: true` from current recalled release)
    //     targeting an older `safeTarget` whose own `releaseSignature.migration.reversible` is `false`
    //     MUST SUCCEED without force override and without failing signature binding!
    let mut safe_rb_dir = rollback_dir.clone();
    safe_rb_dir["reversible"] = json!(true);
    let mut artifacts2b = BTreeMap::new();
    artifacts2b.insert(
        d_prev.clone(),
        ArtifactEntry {
            bytes: prev_bytes.clone(),
            headers: vec![],
        },
    );
    let hub2b = ScriptedHub::start(
        vec![(200, json!({ "ok": true, "directive": safe_rb_dir }))],
        artifacts2b,
    );
    let mut cfg2b = cfg.clone();
    cfg2b.hub_url = hub2b.url.clone();
    let res2b = reconcile_once(&client, &cfg2b)
        .await
        .expect("safe reversible rollback to irreversible safeTarget must succeed");
    assert_eq!(res2b["action"], "rolled_back");

    // 3. Config loader accepts --allow-irreversible-rollback & APOLLO_ALLOW_IRREVERSIBLE_ROLLBACK=1
    let key_path = dir.join("spoke.pem");
    fs::write(&key_path, &spoke_priv).unwrap();
    let mut env = BTreeMap::new();
    env.insert("APOLLO_HUB_URL".into(), hub2.url.clone());
    env.insert("APOLLO_INSTALLATION_ID".into(), "inst-irrev".into());
    env.insert("APOLLO_CUSTOMER".into(), "acme".into());
    env.insert(
        "APOLLO_SPOKE_PRIVATE_KEY".into(),
        key_path.to_string_lossy().into_owned(),
    );
    env.insert("APOLLO_ALLOW_IRREVERSIBLE_ROLLBACK".into(), "1".into());
    let loaded_env = load_spoke_runtime_config(&BTreeMap::new(), &env).unwrap();
    assert!(loaded_env.allow_irreversible_rollback);
    env.remove("APOLLO_ALLOW_IRREVERSIBLE_ROLLBACK");
    let flags = parse_flags(&["--allow-irreversible-rollback".to_string()]);
    let loaded_flag = load_spoke_runtime_config(&flags, &env).unwrap();
    assert!(loaded_flag.allow_irreversible_rollback);
}

#[tokio::test]
async fn circuit_breaker_unlocks_on_resume_generation_and_cleared_failed_target_digest() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (pub_priv, pub_pub) = deterministic_keypair(63);
    let (spoke_priv, _) = deterministic_keypair(64);

    let d_v1 = sha256_hex(b"v1-cb");
    let v2_bytes = b"v2-cb-retry".to_vec();
    let d_v2 = sha256_hex(&v2_bytes);

    let receipt_path = dir.join("receipt.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "eigos",
            "solutionVersion": "1.0.0",
            "digest": d_v1,
            "failedTargetDigest": d_v2,
            "health": { "status": "degraded", "lastVerifiedAt": "2026-12-10T00:00:00.000Z" }
        }))
        .unwrap(),
    )
    .unwrap();

    let adapter_log = dir.join("adapter.log");
    let adapter = write_echo_adapter(dir, &adapter_log);
    let sig_v2 = sign_release_full(
        "eigos",
        "2.0.0",
        "solution",
        &d_v2,
        "online",
        true,
        None,
        None,
        &pub_priv,
        "ci-key",
    );
    let apply_dir = json!({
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
        "reversible": true,
        "releaseSignature": sig_v2,
    });

    // Tick 1: apply without resumeGeneration -> blocked by circuit breaker!
    let hub1 = ScriptedHub::start(
        vec![(200, json!({ "ok": true, "directive": apply_dir }))],
        BTreeMap::new(),
    );
    let mut cfg = SpokeRuntimeConfig {
        hub_url: hub1.url.clone(),
        installation_id: "inst-cb".to_string(),
        customer: "acme".to_string(),
        target: "inst-cb".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
        private_key_pem: spoke_priv,
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub)),
        require_publisher_signature: true,
        ..SpokeRuntimeConfig::default()
    };
    let client = build_spoke_http_client().unwrap();
    let blocked = reconcile_once(&client, &cfg).await.expect("cb blocked");
    assert_eq!(blocked["action"], "blocked");
    assert_eq!(blocked["reason"], "circuit_breaker_failed_target_digest");
    assert!(!adapter_log.exists());

    // Tick 2: noop directive with resumeGeneration: 1 -> clears failedTargetDigest & persists lastResumeGeneration=1!
    // Tick 2: Hub sends blocked (e.g. maintenance window) with resumeGeneration=1 while local receipt has stale auto_rolled_back blockedReason
    {
        let mut stale_rec: Value =
            serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
        stale_rec["blockedReason"] = json!("auto_rolled_back: prior_failure");
        fs::write(&receipt_path, serde_json::to_string_pretty(&stale_rec).unwrap()).unwrap();
    }
    let hub2 = ScriptedHub::start(
        vec![(
            200,
            json!({
                "ok": true,
                "directive": {
                    "action": "blocked",
                    "reason": "outside_maintenance_window",
                    "resumeGeneration": 1
                }
            }),
        )],
        BTreeMap::new(),
    );
    cfg.hub_url = hub2.url.clone();
    let blocked_resume = reconcile_once(&client, &cfg).await.expect("resume blocked");
    assert_eq!(blocked_resume["action"], "blocked");
    // Outgoing initial heartbeat with stale blockedReason MUST stamp _resumeGeneration = 0
    let hbs2 = hub2.heartbeats.lock().unwrap().clone();
    assert_eq!(hbs2[0]["health"]["checks"]["_resumeGeneration"], json!(0));
    let after_resume = read_local_state(&cfg).unwrap();
    assert_eq!(after_resume.failed_target_digest, None);
    assert_eq!(after_resume.last_resume_generation, 1);
    assert_eq!(
        after_resume.blocked_reason, None,
        "resumeGeneration advance must clear stale resumable auto_rolled_back blockedReason"
    );

    // Tick 3: apply now succeeds!
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        d_v2.clone(),
        ArtifactEntry {
            bytes: v2_bytes.clone(),
            headers: vec![],
        },
    );
    let hub3 = ScriptedHub::start(
        vec![(200, json!({ "ok": true, "directive": apply_dir }))],
        artifacts,
    );
    cfg.hub_url = hub3.url.clone();
    let applied = reconcile_once(&client, &cfg).await.expect("apply after resume");
    assert_eq!(applied["action"], "applied");
    assert_eq!(read_local_state(&cfg).unwrap().last_resume_generation, 1);

    // Also test direct unlock via clearedFailedTargetDigest on apply directive
    let mut rec_doc: Value =
        serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    rec_doc["failedTargetDigest"] = json!(d_v2);
    rec_doc["digest"] = json!(d_v1);
    fs::write(&receipt_path, serde_json::to_string_pretty(&rec_doc).unwrap()).unwrap();
    let mut apply_with_clear = apply_dir.clone();
    apply_with_clear["clearedFailedTargetDigest"] = json!(d_v2);
    let mut artifacts4 = BTreeMap::new();
    artifacts4.insert(
        d_v2.clone(),
        ArtifactEntry {
            bytes: v2_bytes,
            headers: vec![],
        },
    );
    let hub4 = ScriptedHub::start(
        vec![(200, json!({ "ok": true, "directive": apply_with_clear }))],
        artifacts4,
    );
    cfg.hub_url = hub4.url.clone();
    let applied2 = reconcile_once(&client, &cfg)
        .await
        .expect("apply with clearedFailedTargetDigest");
    assert_eq!(applied2["action"], "applied");
}

#[tokio::test]
async fn evolve_provenance_archive_inspection_fails_closed_on_malformed_and_contradicting_manifests() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (pub_priv, pub_pub) = deterministic_keypair(65);
    let (spoke_priv, _) = deterministic_keypair(66);

    let client = build_spoke_http_client().unwrap();
    let adapter_log = dir.join("adapter.log");
    let adapter = write_echo_adapter(dir, &adapter_log);

    // Case 1: Invalid JSON in release.json inside tar.gz -> MUST fail closed!
    let bad_json_tar = make_tar_gz(dir, &[("release.json", b"{not valid json")]);
    let d_bad_json = sha256_hex(&bad_json_tar);
    let prov1 = json!({
        "candidate_digest": d_bad_json,
        "proposal_id": "prop-1",
        "eval_run_id": "eval-1",
        "delivery_mode": "artifact_backed",
    });
    let sig1 = sign_release_full(
        "eigos",
        "2.0.0",
        "solution",
        &d_bad_json,
        "online",
        true,
        None,
        Some(prov1.clone()),
        &pub_priv,
        "ci-key",
    );
    let mut arts1 = BTreeMap::new();
    arts1.insert(
        d_bad_json.clone(),
        ArtifactEntry {
            bytes: bad_json_tar,
            headers: vec![],
        },
    );
    let hub1 = ScriptedHub::start(
        vec![(
            200,
            json!({
                "ok": true,
                "directive": {
                    "action": "apply",
                    "kind": "solution",
                    "product": "eigos",
                    "productVersion": "2.0.0",
                    "solution": "eigos",
                    "solutionVersion": "2.0.0",
                    "archiveDigest": d_bad_json,
                    "artifactPath": format!("/spoke/v1/artifacts/{d_bad_json}"),
                    "migrationMode": "online",
                    "evolve_provenance": prov1,
                    "releaseSignature": sig1,
                }
            }),
        )],
        arts1,
    );
    let cfg1 = SpokeRuntimeConfig {
        hub_url: hub1.url.clone(),
        installation_id: "inst-ev".to_string(),
        customer: "acme".to_string(),
        target: "inst-ev".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter.to_string_lossy().into_owned()),
        private_key_pem: spoke_priv.clone(),
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub.clone())),
        require_publisher_signature: true,
        ..SpokeRuntimeConfig::default()
    };
    let err1 = reconcile_once(&client, &cfg1).await.unwrap_err();
    assert!(err1.contains("Invalid JSON"), "got: {err1}");

    // Case 2: Manifest carries matching evolve_provenance AND contradicting top-level candidateDigest -> MUST fail closed!
    let cand_match = "a".repeat(64);
    let cand_other = "b".repeat(64);
    let conflict_manifest = json!({
        "evolveProvenance": {
            "candidateDigest": cand_match,
            "proposalId": "prop-2",
            "evalRunId": "eval-2",
            "deliveryMode": "artifact_backed",
        },
        "candidateDigest": cand_other,
    });
    let conflict_tar = make_tar_gz(
        dir,
        &[("release.json", serde_json::to_vec(&conflict_manifest).unwrap().as_slice())],
    );
    let d_conflict = sha256_hex(&conflict_tar);
    let prov2 = json!({
        "candidate_digest": cand_match,
        "proposal_id": "prop-2",
        "eval_run_id": "eval-2",
        "delivery_mode": "artifact_backed",
    });
    let sig2 = sign_release_full(
        "eigos",
        "2.0.0",
        "solution",
        &d_conflict,
        "online",
        true,
        None,
        Some(prov2.clone()),
        &pub_priv,
        "ci-key",
    );
    let mut arts2 = BTreeMap::new();
    arts2.insert(
        d_conflict.clone(),
        ArtifactEntry {
            bytes: conflict_tar,
            headers: vec![],
        },
    );
    let hub2 = ScriptedHub::start(
        vec![(
            200,
            json!({
                "ok": true,
                "directive": {
                    "action": "apply",
                    "kind": "solution",
                    "product": "eigos",
                    "productVersion": "2.0.0",
                    "solution": "eigos",
                    "solutionVersion": "2.0.0",
                    "archiveDigest": d_conflict,
                    "artifactPath": format!("/spoke/v1/artifacts/{d_conflict}"),
                    "migrationMode": "online",
                    "evolve_provenance": prov2,
                    "releaseSignature": sig2,
                }
            }),
        )],
        arts2,
    );
    let mut cfg2 = cfg1.clone();
    cfg2.hub_url = hub2.url.clone();
    let err2 = reconcile_once(&client, &cfg2).await.unwrap_err();
    assert!(err2.contains("conflicting candidate_digest"), "got: {err2}");

    // Case 3: Manifest > 1 MiB -> MUST fail closed!
    let huge_manifest = format!("{{\"pad\":\"{}\"}}", "x".repeat(1024 * 1024 + 32));
    let huge_tar = make_tar_gz(dir, &[("release.json", huge_manifest.as_bytes())]);
    let d_huge = sha256_hex(&huge_tar);
    let prov3 = json!({
        "candidate_digest": d_huge,
        "proposal_id": "prop-3",
        "eval_run_id": "eval-3",
        "delivery_mode": "artifact_backed",
    });
    let sig3 = sign_release_full(
        "eigos",
        "2.0.0",
        "solution",
        &d_huge,
        "online",
        true,
        None,
        Some(prov3.clone()),
        &pub_priv,
        "ci-key",
    );
    let mut arts3 = BTreeMap::new();
    arts3.insert(
        d_huge.clone(),
        ArtifactEntry {
            bytes: huge_tar,
            headers: vec![],
        },
    );
    let hub3 = ScriptedHub::start(
        vec![(
            200,
            json!({
                "ok": true,
                "directive": {
                    "action": "apply",
                    "kind": "solution",
                    "product": "eigos",
                    "productVersion": "2.0.0",
                    "solution": "eigos",
                    "solutionVersion": "2.0.0",
                    "archiveDigest": d_huge,
                    "artifactPath": format!("/spoke/v1/artifacts/{d_huge}"),
                    "migrationMode": "online",
                    "evolve_provenance": prov3,
                    "releaseSignature": sig3,
                }
            }),
        )],
        arts3,
    );
    let mut cfg3 = cfg1.clone();
    cfg3.hub_url = hub3.url.clone();
    let err3 = reconcile_once(&client, &cfg3).await.unwrap_err();
    assert!(err3.contains("exceeds 1 MiB"), "got: {err3}");
}

#[tokio::test]
async fn parity_stale_oci_deleted_actual_oci_reported_interrupted_sig_and_process_group_kill() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (pub_priv, pub_pub) = deterministic_keypair(67);
    let (spoke_priv, _) = deterministic_keypair(68);
    let client = build_spoke_http_client().unwrap();

    // 1. Stale ociImage deleted when applying non-OCI archive, AND initial heartbeat reports actual.ociImage!
    let old_oci = format!("ghcr.io/mdn/eigos@sha256:{}", "a".repeat(64));
    let d_old = sha256_hex(b"old-oci-release");
    let new_bytes = b"new-non-oci-release".to_vec();
    let d_new = sha256_hex(&new_bytes);
    let receipt_path = dir.join("receipt-oci.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "eigos",
            "solutionVersion": "1.0.0",
            "digest": d_old,
            "ociImage": old_oci,
            "health": { "status": "healthy", "lastVerifiedAt": "2026-12-10T00:00:00.000Z" }
        }))
        .unwrap(),
    )
    .unwrap();
    let adapter_log = dir.join("oci-adapter.log");
    let adapter = write_echo_adapter(dir, &adapter_log);
    let sig_new = sign_release_full(
        "eigos",
        "2.0.0",
        "solution",
        &d_new,
        "online",
        true,
        None,
        None,
        &pub_priv,
        "ci-key",
    );
    let mut arts = BTreeMap::new();
    arts.insert(
        d_new.clone(),
        ArtifactEntry {
            bytes: new_bytes,
            headers: vec![],
        },
    );
    let hub = ScriptedHub::start(
        vec![(
            200,
            json!({
                "ok": true,
                "directive": {
                    "action": "apply",
                    "kind": "solution",
                    "product": "eigos",
                    "productVersion": "2.0.0",
                    "solution": "eigos",
                    "solutionVersion": "2.0.0",
                    "archiveDigest": d_new,
                    "artifactPath": format!("/spoke/v1/artifacts/{d_new}"),
                    "migrationMode": "online",
                    "releaseSignature": sig_new,
                }
            }),
        )],
        arts,
    );
    let cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "inst-oci-clear".to_string(),
        customer: "acme".to_string(),
        target: "inst-oci-clear".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
        private_key_pem: spoke_priv.clone(),
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub.clone())),
        require_publisher_signature: true,
        ..SpokeRuntimeConfig::default()
    };
    let res = reconcile_once(&client, &cfg).await.expect("non-oci apply");
    assert_eq!(res["action"], "applied");
    let hbs = hub.captured_heartbeats();
    assert_eq!(hbs[0]["actual"]["ociImage"], old_oci, "initial heartbeat MUST report actual.ociImage");
    assert!(hbs[1]["actual"].get("ociImage").is_none(), "post-apply non-OCI heartbeat MUST NOT report stale ociImage");
    let saved: Value = serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    assert!(saved.get("ociImage").is_none(), "stale ociImage MUST be removed from persisted receipt");

    // 2. interruptedPreparedSignature recorded on FOUNDRY_RECOVERY_NOT_VERIFIED
    let f_bytes = b"foundry-workshop-v1".to_vec();
    let d_f = sha256_hex(&f_bytes);
    let sig_f = sign_release_full(
        PREPARED_RECOVERY_PRODUCT,
        "1.0.0",
        "solution",
        &d_f,
        "maintenance",
        true,
        None,
        None,
        &pub_priv,
        "ci-key",
    );
    let expected_sig_fp = recovery_fingerprint(&sig_f);
    let f_adapter = dir.join("foundry-adapter.sh");
    fs::write(
        &f_adapter,
        r#"#!/bin/sh
set -eu
TARGET="$2"; DIGEST="$3"
printf '{"protocol":"mdn-company-rollout-v1","target":"%s","digest":"%s","status":"recovery_required","reason":"FOUNDRY_RECOVERY_NOT_VERIFIED","installation":{}}\n' "$TARGET" "$DIGEST"
"#,
    )
    .unwrap();
    fs::set_permissions(&f_adapter, fs::Permissions::from_mode(0o755)).unwrap();
    let f_receipt = dir.join("foundry-receipt.json");
    fs::write(
        &f_receipt,
        serde_json::to_string_pretty(&json!({
            "solution": PREPARED_RECOVERY_PRODUCT,
            "solutionVersion": "0.0.0",
            "digest": Value::Null,
        }))
        .unwrap(),
    )
    .unwrap();
    let mut f_arts = BTreeMap::new();
    f_arts.insert(
        d_f.clone(),
        ArtifactEntry {
            bytes: f_bytes,
            headers: vec![],
        },
    );
    let f_hub = ScriptedHub::start(
        vec![(
            200,
            json!({
                "ok": true,
                "directive": {
                    "action": "apply",
                    "kind": "solution",
                    "product": PREPARED_RECOVERY_PRODUCT,
                    "productVersion": "1.0.0",
                    "solution": PREPARED_RECOVERY_PRODUCT,
                    "solutionVersion": "1.0.0",
                    "archiveDigest": d_f,
                    "artifactPath": format!("/spoke/v1/artifacts/{d_f}"),
                    "migrationMode": "maintenance",
                    "releaseSignature": sig_f,
                }
            }),
        )],
        f_arts,
    );
    let f_cfg = SpokeRuntimeConfig {
        hub_url: f_hub.url.clone(),
        installation_id: "inst-foundry-hold".to_string(),
        customer: "acme".to_string(),
        target: "inst-foundry-hold".to_string(),
        solution: Some(PREPARED_RECOVERY_PRODUCT.to_string()),
        adapter: Some(f_adapter.to_string_lossy().into_owned()),
        receipt_file: Some(f_receipt.clone()),
        private_key_pem: spoke_priv.clone(),
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub.clone())),
        require_publisher_signature: true,
        ..SpokeRuntimeConfig::default()
    };
    let f_res = reconcile_once(&client, &f_cfg)
        .await
        .expect("foundry recovery hold returns blocked");
    assert_eq!(f_res["action"], "blocked");
    assert_eq!(f_res["reason"], PREPARED_RECOVERY_HOLD);
    assert_eq!(
        f_res["postReport"]["health"]["checks"]["interruptedPreparedSignature"],
        expected_sig_fp
    );
    let f_saved: Value = serde_json::from_str(&fs::read_to_string(&f_receipt).unwrap()).unwrap();
    assert_eq!(
        f_saved["health"]["checks"]["interruptedPreparedSignature"],
        expected_sig_fp
    );

    // 3. Process-group kill on adapter timeout terminates grandchild processes!
    let grandchild_pid_file = dir.join("grandchild.pid");
    let slow_adapter = dir.join("slow-adapter.sh");
    fs::write(
        &slow_adapter,
        format!(
            "#!/bin/sh\nsleep 30 &\necho $! > \"{}\"\nwait\n",
            grandchild_pid_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&slow_adapter, fs::Permissions::from_mode(0o755)).unwrap();
    let t_bytes = b"timeout-bytes".to_vec();
    let d_t = sha256_hex(&t_bytes);
    let sig_t = sign_release_full(
        "eigos",
        "3.0.0",
        "solution",
        &d_t,
        "online",
        true,
        None,
        None,
        &pub_priv,
        "ci-key",
    );
    let mut t_arts = BTreeMap::new();
    t_arts.insert(
        d_t.clone(),
        ArtifactEntry {
            bytes: t_bytes,
            headers: vec![],
        },
    );
    let t_hub = ScriptedHub::start(
        vec![(
            200,
            json!({
                "ok": true,
                "directive": {
                    "action": "apply",
                    "kind": "solution",
                    "product": "eigos",
                    "productVersion": "3.0.0",
                    "solution": "eigos",
                    "solutionVersion": "3.0.0",
                    "archiveDigest": d_t,
                    "artifactPath": format!("/spoke/v1/artifacts/{d_t}"),
                    "migrationMode": "online",
                    "releaseSignature": sig_t,
                }
            }),
        )],
        t_arts,
    );
    let t_cfg = SpokeRuntimeConfig {
        hub_url: t_hub.url.clone(),
        installation_id: "inst-pgkill".to_string(),
        customer: "acme".to_string(),
        target: "inst-pgkill".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(slow_adapter.to_string_lossy().into_owned()),
        private_key_pem: spoke_priv,
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub)),
        require_publisher_signature: true,
        adapter_timeout_ms: 400,
        ..SpokeRuntimeConfig::default()
    };
    let t_err = reconcile_once(&client, &t_cfg).await.unwrap_err();
    assert!(t_err.contains("timed out"), "got: {t_err}");
    tokio::time::sleep(Duration::from_millis(150)).await;
    if let Ok(pid_str) = fs::read_to_string(&grandchild_pid_file) {
        let pid_trimmed = pid_str.trim();
        let alive = Command::new("kill")
            .args(["-0", pid_trimmed])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(!alive, "grandchild PID {pid_trimmed} MUST be killed by process-group kill");
    }
}

#[tokio::test]
async fn autonomous_offline_reconciliation_cache_windows_airgap_and_convergence() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (pub_priv, pub_pub) = deterministic_keypair(69);
    let (spoke_priv, _) = deterministic_keypair(70);
    let client = build_spoke_http_client().unwrap();

    let d_v1 = sha256_hex(b"offline-v1");
    let v2_bytes = b"offline-v2-payload".to_vec();
    let d_v2 = sha256_hex(&v2_bytes);
    let sig_v2 = sign_release_full(
        "eigos",
        "2.0.0",
        "solution",
        &d_v2,
        "maintenance",
        true,
        None,
        None,
        &pub_priv,
        "ci-key",
    );

    let cache_dir = dir.join("archive-cache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join(format!("{d_v2}.tar.gz")), &v2_bytes).unwrap();

    let desired_cache = dir.join("desired-state-cache.json");
    let receipt_path = dir.join("receipt.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "eigos",
            "solutionVersion": "1.0.0",
            "digest": d_v1,
            "health": { "status": "healthy", "lastVerifiedAt": "2026-12-10T00:00:00.000Z" }
        }))
        .unwrap(),
    )
    .unwrap();

    let adapter_log = dir.join("adapter.log");
    let adapter = write_echo_adapter(dir, &adapter_log);

    // Tick 1 (online): Hub returns blocked (outside_maintenance_window) carrying signed target -> cached to disk!
    let hub1 = ScriptedHub::start(
        vec![(
            200,
            json!({
                "ok": true,
                "directive": {
                    "action": "blocked",
                    "reason": "outside_maintenance_window",
                    "kind": "solution",
                    "product": "eigos",
                    "productVersion": "2.0.0",
                    "solution": "eigos",
                    "solutionVersion": "2.0.0",
                    "archiveDigest": d_v2,
                    "migrationMode": "maintenance",
                    "releaseSignature": sig_v2,
                }
            }),
        )],
        BTreeMap::new(),
    );
    let mut cfg = SpokeRuntimeConfig {
        hub_url: hub1.url.clone(),
        installation_id: "inst-offline".to_string(),
        customer: "acme".to_string(),
        target: "inst-offline".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
        archive_cache_dir: Some(cache_dir.clone()),
        desired_state_cache_file: Some(desired_cache.clone()),
        offline_reconcile: true,
        private_key_pem: spoke_priv.clone(),
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub.clone())),
        require_publisher_signature: true,
        ..SpokeRuntimeConfig::default()
    };

    let t1 = reconcile_once(&client, &cfg).await.expect("online tick");
    assert_eq!(t1["action"], "blocked");
    assert!(desired_cache.exists(), "desired-state cache MUST be written");

    // Hub goes down (503 Server Error)
    let dead_hub = ScriptedHub::start(
        vec![
            (503, json!({ "error": "hub_unavailable" })),
            (503, json!({ "error": "hub_unavailable" })),
            (503, json!({ "error": "hub_unavailable" })),
            (503, json!({ "error": "hub_unavailable" })),
        ],
        BTreeMap::new(),
    );
    cfg.hub_url = dead_hub.url.clone();

    // Tick 2 (offline + active suppression window) -> offline_deferred!
    let now = Utc::now();
    cfg.suppression_windows = vec![json!({
        "active": true,
        "startsAt": (now - ChronoDuration::hours(1)).to_rfc3339(),
        "endsAt": (now + ChronoDuration::hours(1)).to_rfc3339(),
        "reason": "peak_trading_freeze"
    })];
    let t2 = reconcile_once(&client, &cfg).await.expect("suppressed offline");
    assert_eq!(t2["action"], "offline_deferred");
    assert_eq!(t2["offline"], true);
    assert_eq!(t2["reason"], "suppression_window_active");
    assert!(!adapter_log.exists());

    // Tick 3 (offline + outside maintenance window) -> offline_deferred!
    cfg.suppression_windows.clear();
    let other_day = (now.weekday().num_days_from_sunday() + 3) % 7;
    cfg.maintenance_window = Some(json!({
        "daysOfWeek": [other_day],
        "startHour": 0,
        "startMinute": 0,
        "durationMinutes": 60,
        "timezoneOffsetMinutes": 0
    }));
    let t3 = reconcile_once(&client, &cfg).await.expect("outside mw offline");
    assert_eq!(t3["action"], "offline_deferred");
    assert_eq!(t3["offline"], true);
    assert_eq!(t3["reason"], "outside_maintenance_window");
    assert!(!adapter_log.exists());

    // Tick 4 (offline + inside maintenance window) -> offline_applied!
    let cur_day = now.weekday().num_days_from_sunday();
    let cur_hour = now.hour();
    cfg.maintenance_window = Some(json!({
        "daysOfWeek": [cur_day],
        "startHour": cur_hour,
        "startMinute": 0,
        "durationMinutes": 120,
        "timezoneOffsetMinutes": 0
    }));
    let t4 = reconcile_once(&client, &cfg).await.expect("offline applied");
    assert_eq!(t4["action"], "offline_applied");
    assert_eq!(t4["offline"], true);
    assert_eq!(read_local_state(&cfg).unwrap().archive_digest.as_deref(), Some(d_v2.as_str()));

    // Tick 5 (offline + already converged) -> offline_noop (0 extra adapter calls)!
    let lines_before = fs::read_to_string(&adapter_log).unwrap().lines().count();
    let t5 = reconcile_once(&client, &cfg).await.expect("offline noop");
    assert_eq!(t5["action"], "offline_noop");
    assert_eq!(t5["offline"], true);
    assert_eq!(t5["reason"], "in_sync");
    assert_eq!(fs::read_to_string(&adapter_log).unwrap().lines().count(), lines_before);

    // Tick 5b: Online converged `noop` (`in_sync`) MUST NOT clobber the cached `apply` directive;
    // subsequent offline drift MUST still self-heal via cached `apply`!
    let noop_hub = ScriptedHub::start(
        vec![
            (
                200,
                json!({ "ok": true, "directive": { "action": "noop", "reason": "in_sync", "archiveDigest": d_v2 } }),
            ),
            (503, json!({ "error": "hub_down_again" })),
        ],
        BTreeMap::new(),
    );
    let mut cfg_noop = cfg.clone();
    cfg_noop.hub_url = noop_hub.url.clone();
    let t5_online_noop = reconcile_once(&client, &cfg_noop)
        .await
        .expect("online converged noop");
    assert_eq!(t5_online_noop["action"], "noop");
    // Simulate local drift after converged noop
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&json!({
            "solution": "eigos",
            "solutionVersion": "1.0.0",
            "digest": sha256_hex(b"drifted-after-noop"),
            "health": { "status": "unhealthy", "lastVerifiedAt": Value::Null }
        }))
        .unwrap(),
    )
    .unwrap();
    let t5_offline_heal = reconcile_once(&client, &cfg_noop)
        .await
        .expect("offline heal after converged noop");
    assert_eq!(t5_offline_heal["action"], "offline_applied");
    assert_eq!(t5_offline_heal["offline"], true);
    assert_eq!(
        read_local_state(&cfg_noop).unwrap().archive_digest.as_deref(),
        Some(d_v2.as_str())
    );

    // Also test local_airgap_dir bundle with completely closed port (transport error) + expectedPreviousDigest!
    let airgap_dir = dir.join("airgap-bundle");
    fs::create_dir_all(&airgap_dir).unwrap();
    let v3_bytes = b"airgap-v3-payload".to_vec();
    let d_v3 = sha256_hex(&v3_bytes);
    let d_expected_prev = sha256_hex(b"expected-prior-v2");
    let sig_v3 = sign_release_full(
        "eigos",
        "3.0.0",
        "solution",
        &d_v3,
        "online",
        true,
        None,
        Some(json!({
            "candidate_digest": d_v3,
            "proposal_id": "prop-off-300",
            "eval_run_id": "eval-off-300",
            "delivery_mode": "artifact_backed"
        })),
        &pub_priv,
        "ci-key",
    );
    fs::write(airgap_dir.join("archive.tar.gz"), &v3_bytes).unwrap();
    fs::write(
        airgap_dir.join("release-signature.json"),
        serde_json::to_string_pretty(&sig_v3).unwrap(),
    )
    .unwrap();
    let manifest_payload = json!({
        "format": "mdn-apollo-airgap-v1",
        "exportedAt": "2026-12-10T00:00:00.000Z",
        "installationId": "inst-airgap",
        "customer": "acme",
        "stage": "production",
        "channel": "release",
        "solution": "eigos",
        "solutionVersion": "3.0.0",
        "productName": "eigos",
        "productKind": "solution",
        "archiveDigest": d_v3,
        "expectedPreviousDigest": d_expected_prev,
        "evolve_provenance": {
            "candidate_digest": d_v3,
            "proposal_id": "prop-off-300",
            "eval_run_id": "eval-off-300",
            "delivery_mode": "artifact_backed"
        },
        "migrationMode": "online",
    });
    let manifest_sig =
        sign_ed25519_base64(canonical_json(&manifest_payload).as_bytes(), &pub_priv).unwrap();
    let mut signed_manifest = manifest_payload.as_object().unwrap().clone();
    signed_manifest.insert(
        "signature".to_string(),
        json!({ "algorithm": "ed25519", "keyId": "ci-key", "value": manifest_sig }),
    );
    fs::write(
        airgap_dir.join("bundle-manifest.json"),
        serde_json::to_string_pretty(&Value::Object(signed_manifest)).unwrap(),
    )
    .unwrap();

    // Grab an unused local port for instant connection refused
    let unused_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = unused_listener.local_addr().unwrap().port();
    drop(unused_listener);

    let airgap_receipt = dir.join("airgap-receipt.json");
    let airgap_cfg = SpokeRuntimeConfig {
        hub_url: format!("http://127.0.0.1:{dead_port}"),
        installation_id: "inst-airgap".to_string(),
        customer: "acme".to_string(),
        target: "inst-airgap".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter.to_string_lossy().into_owned()),
        receipt_file: Some(airgap_receipt.clone()),
        local_airgap_dir: Some(airgap_dir),
        offline_reconcile: true,
        private_key_pem: spoke_priv,
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub)),
        require_publisher_signature: true,
        ..SpokeRuntimeConfig::default()
    };
    // Without matching prior receipt -> expectedPreviousDigest MUST block!
    let ag_blocked = reconcile_once(&client, &airgap_cfg)
        .await
        .expect("airgap expectedPreviousDigest mismatch returns offline_blocked");
    assert_eq!(ag_blocked["action"], "offline_blocked");
    assert!(ag_blocked["reason"]
        .as_str()
        .unwrap()
        .starts_with("expected_previous_digest_mismatch:"));

    // Seed matching prior receipt -> offline apply succeeds, and adapter omitting active_candidate_digest
    // MUST NOT cause offline reconcile to fabricate active_candidate_digest or evolve_provenance!
    fs::write(
        &airgap_receipt,
        serde_json::to_string_pretty(&json!({
            "solution": "eigos",
            "solutionVersion": "2.0.0",
            "digest": d_expected_prev,
            "health": { "status": "healthy", "lastVerifiedAt": "2026-12-10T00:00:00.000Z" }
        }))
        .unwrap(),
    )
    .unwrap();
    let ag_res = reconcile_once(&client, &airgap_cfg)
        .await
        .expect("airgap offline apply");
    assert_eq!(ag_res["action"], "offline_applied");
    assert_eq!(ag_res["offline"], true);
    let ag_state = read_local_state(&airgap_cfg).unwrap();
    assert_eq!(ag_state.archive_digest.as_deref(), Some(d_v3.as_str()));
    assert_eq!(
        ag_state.active_candidate_digest, None,
        "offline reconcile must never fabricate active_candidate_digest when adapter omits it"
    );
    assert_eq!(
        ag_state.evolve_provenance, None,
        "offline reconcile must never fabricate evolve_provenance when adapter omits it"
    );
}

#[tokio::test]
async fn sealed_bundle_unsealing_interop_with_node_bundle_crypto_and_e2e_reconcile() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (spoke_priv, _) = deterministic_keypair(71);

    // Create a real tar.gz archive containing a release.json with evolve_provenance
    let cand_digest = "c".repeat(64);
    let inner_manifest = json!({
        "evolve_provenance": {
            "candidate_digest": cand_digest,
            "proposal_id": "prop-sealed-1",
            "eval_run_id": "eval-sealed-1",
            "delivery_mode": "artifact_backed"
        }
    });
    let plaintext_tar = make_tar_gz(
        dir,
        &[("release.json", serde_json::to_vec(&inner_manifest).unwrap().as_slice())],
    );
    let plaintext_path = dir.join("plain.tar.gz");
    fs::write(&plaintext_path, &plaintext_tar).unwrap();
    let expected_pt_sha = sha256_hex(&plaintext_tar);

    // Invoke real Node.js `../bundle-crypto.mjs` to seal the archive for BOTH X25519 and KEK recipients!
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    let bundle_crypto_mjs = repo_root.join("bundle-crypto.mjs");
    let sealed_out_path = dir.join("sealed.mdn-sealed");
    let kek_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let node_script = format!(
        r#"
import {{ readFileSync, writeFileSync }} from 'node:fs';
import {{ generatePublisherKeyPair, generateRecipientKeyPair, sealBundleToBuffer }} from {mod_path};

const pub = generatePublisherKeyPair('pub-key-1');
const rec = generateRecipientKeyPair('site-x25519');
const pt = readFileSync({pt_path});
const sealed = sealBundleToBuffer(pt, {{
  product: 'eigos',
  version: '4.0.0',
  customer: 'acme',
  tenantId: 'tenant-1',
  publisherPrivateKeyPem: pub.privateKeyPem,
  publisherKeyId: pub.keyId,
  recipients: [
    {{ recipientId: 'site-x25519', publicKeyPem: rec.publicKeyPem }},
    {{ recipientId: 'site-kek', kek: '{kek_hex}' }},
  ],
}});
writeFileSync({out_path}, sealed);
console.log(JSON.stringify({{
  pubPrivPem: pub.privateKeyPem,
  pubPubPem: pub.publicKeyPem,
  recPrivPem: rec.privateKeyPem,
  recPubPem: rec.publicKeyPem,
}}));
"#,
        mod_path = serde_json::to_string(bundle_crypto_mjs.to_str().unwrap()).unwrap(),
        pt_path = serde_json::to_string(plaintext_path.to_str().unwrap()).unwrap(),
        out_path = serde_json::to_string(sealed_out_path.to_str().unwrap()).unwrap(),
        kek_hex = kek_hex,
    );

    let node_out = Command::new("node")
        .args(["--input-type=module", "-e", &node_script])
        .output()
        .expect("run node to seal bundle");
    assert!(
        node_out.status.success(),
        "node seal failed: {}",
        String::from_utf8_lossy(&node_out.stderr)
    );
    let keys_json: Value = serde_json::from_slice(&node_out.stdout).unwrap();
    let pub_priv = keys_json["pubPrivPem"].as_str().unwrap().to_string();
    let pub_pub = keys_json["pubPubPem"].as_str().unwrap().to_string();
    let rec_priv = keys_json["recPrivPem"].as_str().unwrap().to_string();

    let sealed_bytes = fs::read(&sealed_out_path).unwrap();
    assert!(is_sealed_bundle_bytes(&sealed_bytes));
    let sealed_sha = sha256_hex(&sealed_bytes);

    let mut keyring = BTreeMap::new();
    keyring.insert("pub-key-1".to_string(), pub_pub.clone());
    let structured_keys = PublisherKeys::Structured {
        keys: keyring.clone(),
        revoked_key_ids: vec![],
    };

    // Direct unseal via X25519
    let unsealed_x = unseal_bundle_bytes(
        &sealed_bytes,
        &structured_keys,
        Some(&rec_priv),
        None,
        Some("site-x25519"),
        Some("acme"),
        Some("eigos"),
    )
    .expect("X25519 unseal succeeds");
    assert_eq!(unsealed_x.plaintext, plaintext_tar);
    assert_eq!(unsealed_x.plaintext_sha256, expected_pt_sha);
    assert_eq!(unsealed_x.recipient_id, "site-x25519");

    // Direct unseal via KEK
    let unsealed_k = unseal_bundle_bytes(
        &sealed_bytes,
        &structured_keys,
        None,
        Some(kek_hex),
        Some("site-kek"),
        Some("acme"),
        Some("eigos"),
    )
    .expect("KEK unseal succeeds");
    assert_eq!(unsealed_k.plaintext, plaintext_tar);
    assert_eq!(unsealed_k.recipient_id, "site-kek");

    // Revoked publisher key MUST fail closed
    let revoked_keys = PublisherKeys::Structured {
        keys: keyring,
        revoked_key_ids: vec!["pub-key-1".to_string()],
    };
    assert!(unseal_bundle_bytes(
        &sealed_bytes,
        &revoked_keys,
        Some(&rec_priv),
        None,
        None,
        Some("acme"),
        Some("eigos"),
    )
    .is_err());

    // Wrong customer MUST fail closed
    assert!(unseal_bundle_bytes(
        &sealed_bytes,
        &structured_keys,
        Some(&rec_priv),
        None,
        None,
        Some("other-customer"),
        Some("eigos"),
    )
    .is_err());

    // Tampered ciphertext MUST fail closed
    let mut tampered = sealed_bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    assert!(unseal_bundle_bytes(
        &tampered,
        &structured_keys,
        Some(&rec_priv),
        None,
        None,
        Some("acme"),
        Some("eigos"),
    )
    .is_err());

    // E2E reconcile_once with sealed bundle:
    let prov = inner_manifest["evolve_provenance"].clone();
    let rel_sig = sign_release_full(
        "eigos",
        "4.0.0",
        "solution",
        &sealed_sha,
        "online",
        true,
        None,
        Some(prov.clone()),
        &pub_priv,
        "pub-key-1",
    );
    let directive = json!({
        "action": "apply",
        "kind": "solution",
        "product": "eigos",
        "productVersion": "4.0.0",
        "solution": "eigos",
        "solutionVersion": "4.0.0",
        "archiveDigest": sealed_sha,
        "artifactPath": format!("/spoke/v1/artifacts/{sealed_sha}.mdn-sealed"),
        "migrationMode": "online",
        "sealed": true,
        "plaintextSha256": expected_pt_sha,
        "evolve_provenance": prov,
        "releaseSignature": rel_sig,
    });
    let mut arts = BTreeMap::new();
    arts.insert(
        format!("{sealed_sha}.mdn-sealed"),
        ArtifactEntry {
            bytes: sealed_bytes.clone(),
            headers: vec![
                ("X-Apollo-Sealed".to_string(), "true".to_string()),
                ("X-Apollo-Plaintext-Sha256".to_string(), expected_pt_sha.clone()),
            ],
        },
    );
    let hub_no_key = ScriptedHub::start(
        vec![(200, json!({ "ok": true, "directive": directive }))],
        arts,
    );
    let adapter_log = dir.join("sealed-adapter.log");
    let adapter = write_echo_adapter(dir, &adapter_log);
    let receipt_path = dir.join("sealed-receipt.json");
    let client = build_spoke_http_client().unwrap();

    // Without decryption key/KEK -> MUST fail closed!
    let cfg_no_key = SpokeRuntimeConfig {
        hub_url: hub_no_key.url.clone(),
        installation_id: "inst-sealed".to_string(),
        customer: "acme".to_string(),
        target: "inst-sealed".to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(adapter.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
        private_key_pem: spoke_priv.clone(),
        publisher_public_keys: Some(structured_keys.clone()),
        require_publisher_signature: true,
        ..SpokeRuntimeConfig::default()
    };
    let err_no_key = reconcile_once(&client, &cfg_no_key).await.unwrap_err();
    assert!(
        err_no_key.contains("no decryption key"),
        "expected fail-closed missing decryption key error, got: {err_no_key}"
    );
    assert!(!adapter_log.exists());

    // With X25519 private key -> unseals to 0600 temp file, runs adapter with plaintext_sha256,
    // persists plaintextSha256 in receipt, reports sealed archiveDigest to Hub, and deletes plaintext temp file!
    let mut arts2 = BTreeMap::new();
    arts2.insert(
        format!("{sealed_sha}.mdn-sealed"),
        ArtifactEntry {
            bytes: sealed_bytes,
            headers: vec![
                ("X-Apollo-Sealed".to_string(), "true".to_string()),
                ("X-Apollo-Plaintext-Sha256".to_string(), expected_pt_sha.clone()),
            ],
        },
    );
    let hub_ok = ScriptedHub::start(
        vec![(200, json!({ "ok": true, "directive": directive }))],
        arts2,
    );
    let mut cfg_ok = cfg_no_key;
    cfg_ok.hub_url = hub_ok.url.clone();
    cfg_ok.decryption_private_key_pem = Some(rec_priv);
    cfg_ok.decryption_recipient_id = Some("site-x25519".to_string());

    let res = reconcile_once(&client, &cfg_ok)
        .await
        .expect("sealed bundle apply succeeds");
    assert_eq!(res["action"], "applied");
    assert_eq!(
        res["postReport"]["actual"]["archiveDigest"], sealed_sha,
        "Hub report MUST report sealed archiveDigest for in_sync convergence"
    );
    let adapter_line = fs::read_to_string(&adapter_log).unwrap();
    let parts: Vec<&str> = adapter_line.trim().split('|').collect();
    assert_eq!(parts[2], expected_pt_sha, "adapter MUST receive plaintext_sha256 as <digest>");
    assert!(
        !Path::new(parts[3]).exists(),
        "temporary unsealed plaintext file MUST be deleted after reconcile"
    );

    let saved: Value = serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    assert_eq!(saved["digest"], sealed_sha);
    assert_eq!(saved["plaintextSha256"], expected_pt_sha);
}

#[tokio::test]
async fn prepared_successor_first_onboarding_recover_unlock_and_poll_e2e() {
    let tmp = tempdir().unwrap();
    let canonical_root = fs::canonicalize(tmp.path()).unwrap();
    fs::set_permissions(&canonical_root, fs::Permissions::from_mode(0o700)).unwrap();

    let (pub_priv, pub_pub) = deterministic_keypair(73);
    let (spoke_priv, _) = deterministic_keypair(74);

    let prev_bytes = b"workshop-v1-predecessor".to_vec();
    let prev_digest = sha256_hex(&prev_bytes);
    let succ_bytes = b"workshop-v2-successor".to_vec();
    let succ_digest = sha256_hex(&succ_bytes);

    let prev_sig = sign_release_full(
        PREPARED_RECOVERY_PRODUCT,
        "1.0.0",
        "solution",
        &prev_digest,
        "maintenance",
        true,
        None,
        None,
        &pub_priv,
        "ci-key",
    );
    let succ_sig = sign_release_full(
        PREPARED_RECOVERY_PRODUCT,
        "1.1.0",
        "solution",
        &succ_digest,
        "maintenance",
        true,
        None,
        None,
        &pub_priv,
        "ci-key",
    );
    let prev_sig_fp = recovery_fingerprint(&prev_sig);
    let succ_sig_fp = recovery_fingerprint(&succ_sig);

    let baseline_rel = "1".repeat(64);
    let prep_rel = "2".repeat(64);
    let prep_bundle = "3".repeat(64);
    let eval_plan_digest = "4".repeat(64);
    let req_id = "11111111-1111-4111-8111-111111111111";
    let prep_id = "22222222-2222-4222-8222-222222222222";
    let anchor_id = "33333333-3333-4333-8333-333333333333";
    let unlock_id = "44444444-4444-4444-8444-444444444444";
    let static_id = "55555555-5555-4555-8555-555555555555";
    let scenario_id = "66666666-6666-4666-8666-666666666666";

    let receipt_path = canonical_root.join("held-receipt.json");
    let held_receipt = json!({
        "solution": PREPARED_RECOVERY_PRODUCT,
        "solutionVersion": "0.0.0",
        "digest": Value::Null,
        "blockedReason": PREPARED_RECOVERY_HOLD,
        "failedTargetDigest": prev_digest,
        "health": {
            "status": "unhealthy",
            "lastVerifiedAt": Value::Null,
            "checks": {
                "interruptedPreparedSignature": prev_sig_fp
            }
        }
    });
    fs::write(&receipt_path, serde_json::to_string_pretty(&held_receipt).unwrap()).unwrap();
    fs::set_permissions(&receipt_path, fs::Permissions::from_mode(0o600)).unwrap();
    let held_sha = sha256_hex(&fs::read(&receipt_path).unwrap());

    let exp = (Utc::now() + ChronoDuration::seconds(300)).to_rfc3339();
    let successor = json!({
        "previousDigest": prev_digest,
        "previousSignatureSha256": prev_sig_fp,
        "evaluationPlanDigest": eval_plan_digest,
        "staticEvaluationId": static_id,
        "scenarioEvaluationId": scenario_id,
        "previousVersion": "1.0.0",
        "version": "1.1.0",
    });
    let prepared = json!({
        "installationId": prep_id,
        "release": prep_rel,
        "bundleDigest": prep_bundle,
    });
    let forward_req = json!({
        "requestId": req_id,
        "approvalName": "Successor First Onboarding",
        "customer": "mdn",
        "stage": "production",
        "anchorInstallationId": anchor_id,
        "installationId": "mdn-company-local",
        "target": "mdn-company-local",
        "digest": succ_digest,
        "receiptSha256": held_sha,
        "baselineRelease": baseline_rel,
        "firstOnboarding": true,
        "successor": successor,
        "prepared": prepared,
        "signatureSha256": succ_sig_fp,
        "expiresAt": exp,
    });
    let req_file = canonical_root.join("forward-req.json");
    fs::write(&req_file, serde_json::to_string_pretty(&forward_req).unwrap()).unwrap();
    fs::set_permissions(&req_file, fs::Permissions::from_mode(0o600)).unwrap();

    let token_file = canonical_root.join("approval.token");
    fs::write(&token_file, "named-approver-token\n").unwrap();
    fs::set_permissions(&token_file, fs::Permissions::from_mode(0o600)).unwrap();

    let installation_obj = json!({
        "anchorInstallationId": anchor_id,
        "release": prep_rel,
        "resident": { "version": "1.1.0" },
        "workshop": { "id": prep_id, "bundleDigest": prep_bundle }
    });
    let installation_sha = recovery_fingerprint(&installation_obj);

    let adapter_log = canonical_root.join("prep-adapter.log");
    let adapter = canonical_root.join("prep-adapter.sh");
    fs::write(
        &adapter,
        format!(
            r#"#!/bin/sh
set -eu
OP="$1"; TARGET="$2"; DIGEST="$3"
printf '%s|%s\n' "$OP" "$DIGEST" >> "{log}"
if [ "$OP" = "preflight" ]; then
  printf '{{"protocol":"mdn-company-rollout-v1","target":"%s","digest":"%s","status":"ready","successor":{succ},"recovery":{prep}}}\n' "$TARGET" "$DIGEST"
  exit 0
fi
printf '{{"protocol":"mdn-company-rollout-v1","target":"%s","digest":"%s","status":"verified","recovery":{prep},"installation":{inst}}}\n' "$TARGET" "$DIGEST"
"#,
            log = adapter_log.display(),
            succ = serde_json::to_string(&successor).unwrap(),
            prep = serde_json::to_string(&prepared).unwrap(),
            inst = serde_json::to_string(&installation_obj).unwrap(),
        ),
    )
    .unwrap();
    fs::set_permissions(&adapter, fs::Permissions::from_mode(0o755)).unwrap();

    // Start a mock Hub handling prepared forward/unlock/releases/artifacts/health/heartbeat
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let hub_url = format!("http://127.0.0.1:{port}");
    let stop = Arc::new(AtomicBool::new(false));
    let sf = Arc::clone(&stop);
    let poll_step = Arc::new(Mutex::new(0usize));
    let ps = Arc::clone(&poll_step);

    let prev_sig_c = prev_sig.clone();
    let succ_sig_c = succ_sig.clone();
    let prev_bytes_c = prev_bytes.clone();
    let succ_bytes_c = succ_bytes.clone();
    let prev_digest_c = prev_digest.clone();
    let succ_digest_c = succ_digest.clone();

    let server_handle = thread::spawn(move || {
        while !sf.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).is_err() {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let mut content_len = 0usize;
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
                            if k.eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = vec![0u8; content_len];
                    if content_len > 0 {
                        let _ = reader.read_exact(&mut body);
                    }
                    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);

                    if method == "GET" && path == "/health" {
                        let b = br#"{"ok":true}"#;
                        let h = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len());
                        let _ = stream.write_all(h.as_bytes());
                        let _ = stream.write_all(b);
                    } else if method == "GET" && path == "/api/v1/whoami" {
                        let b = serde_json::to_vec(&json!({ "id": "alice-approver", "permissions": ["approve"] })).unwrap();
                        let h = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len());
                        let _ = stream.write_all(h.as_bytes());
                        let _ = stream.write_all(&b);
                    } else if method == "GET" && path.starts_with("/api/v1/releases") {
                        let b = serde_json::to_vec(&json!([
                            { "archiveDigest": prev_digest_c, "recalled": false, "signature": prev_sig_c },
                            { "archiveDigest": succ_digest_c, "recalled": false, "signature": succ_sig_c },
                        ]))
                        .unwrap();
                        let h = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len());
                        let _ = stream.write_all(h.as_bytes());
                        let _ = stream.write_all(&b);
                    } else if method == "POST" && path.ends_with("/authorize-prepared-forward") {
                        let b = serde_json::to_vec(&json!({
                            "request": parsed,
                            "actor": "alice-approver",
                            "customer": "mdn",
                            "stage": "production",
                            "firstOnboarding": true,
                            "releaseSignature": succ_sig_c,
                            "previousSignature": prev_sig_c,
                        }))
                        .unwrap();
                        let h = format!("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len());
                        let _ = stream.write_all(h.as_bytes());
                        let _ = stream.write_all(&b);
                    } else if method == "POST" && path.ends_with("/authorize-prepared-unlock") {
                        let b = serde_json::to_vec(&json!({
                            "request": parsed,
                            "actor": "alice-approver",
                            "customer": "mdn",
                            "stage": "production",
                        }))
                        .unwrap();
                        let h = format!("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len());
                        let _ = stream.write_all(h.as_bytes());
                        let _ = stream.write_all(&b);
                    } else if method == "GET" && path.starts_with("/spoke/v1/artifacts/") {
                        let d = path.trim_start_matches("/spoke/v1/artifacts/");
                        let bytes = if d == prev_digest_c {
                            &prev_bytes_c
                        } else {
                            &succ_bytes_c
                        };
                        let h = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len());
                        let _ = stream.write_all(h.as_bytes());
                        let _ = stream.write_all(bytes);
                    } else if method == "POST" && path == "/spoke/v1/heartbeat" {
                        let pending = parsed["health"]["checks"]["preparedUnlock"].clone();
                        let resp_json = if pending.is_object() {
                            let mut g = ps.lock().unwrap();
                            let n = *g;
                            *g += 1;
                            let reason = if n == 0 {
                                "prepared_resume_permitted"
                            } else {
                                "in_sync"
                            };
                            json!({
                                "ok": true,
                                "directive": {
                                    "action": "noop",
                                    "reason": reason,
                                    "archiveDigest": succ_digest_c,
                                    "preparedUnlock": pending,
                                    "releaseSignature": succ_sig_c,
                                }
                            })
                        } else {
                            json!({ "ok": true, "directive": { "action": "noop", "reason": "recorded" } })
                        };
                        let b = serde_json::to_vec(&resp_json).unwrap();
                        let h = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len());
                        let _ = stream.write_all(h.as_bytes());
                        let _ = stream.write_all(&b);
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let cfg = SpokeRuntimeConfig {
        hub_url: hub_url.clone(),
        installation_id: "mdn-company-local".to_string(),
        customer: "mdn".to_string(),
        stage: "production".to_string(),
        target: "mdn-company-local".to_string(),
        solution: Some(PREPARED_RECOVERY_PRODUCT.to_string()),
        adapter: Some(adapter.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
        private_key_pem: spoke_priv,
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub)),
        require_publisher_signature: true,
        health_url: Some(format!("{hub_url}/health")),
        ..SpokeRuntimeConfig::default()
    };
    let client = build_spoke_http_client().unwrap();

    // Step 1: recover_prepared_once (forward=true) with signed successor
    let rec_res = recover_prepared_once(&client, &cfg, &req_file, &token_file, true)
        .await
        .expect("successor forward recovery succeeds");
    assert_eq!(rec_res["action"], "recovered_prepared");
    assert_eq!(rec_res["reason"], PREPARED_VERIFIED_HOLD);

    let log_text = fs::read_to_string(&adapter_log).unwrap();
    assert!(log_text.contains(&format!("preflight|{succ_digest}")), "preflight op MUST run for successor");
    assert!(log_text.contains(&format!("apply|{succ_digest}")), "apply op MUST run after preflight");

    let after_rec_bytes = fs::read(&receipt_path).unwrap();
    let after_rec_sha = sha256_hex(&after_rec_bytes);
    let after_rec: Value = serde_json::from_slice(&after_rec_bytes).unwrap();
    assert_eq!(
        after_rec["health"]["checks"]["preparedRecovery"]["successorSha256"],
        recovery_fingerprint(&successor)
    );

    // Step 2: unlock_prepared_once with matching successor
    let unlock_req = json!({
        "requestId": unlock_id,
        "recoveryId": req_id,
        "customer": "mdn",
        "stage": "production",
        "anchorInstallationId": anchor_id,
        "installationId": "mdn-company-local",
        "target": "mdn-company-local",
        "digest": succ_digest,
        "receiptSha256": after_rec_sha,
        "baselineRelease": baseline_rel,
        "firstOnboarding": true,
        "successor": successor,
        "prepared": prepared,
        "signatureSha256": succ_sig_fp,
        "installationSha256": installation_sha,
        "expiresAt": exp,
    });
    let unlock_file = canonical_root.join("unlock-req.json");
    fs::write(&unlock_file, serde_json::to_string_pretty(&unlock_req).unwrap()).unwrap();
    fs::set_permissions(&unlock_file, fs::Permissions::from_mode(0o600)).unwrap();

    let unlock_res = unlock_prepared_once(&client, &cfg, &unlock_file, &token_file)
        .await
        .expect("successor unlock succeeds");
    assert_eq!(unlock_res["action"], "prepared_unlock_verified");
    assert_eq!(
        read_local_state(&cfg).unwrap().blocked_reason.as_deref(),
        Some(PREPARED_UNLOCK_FENCE)
    );

    // Step 3: reconcile_once polls prepared unlock -> clears fence and converges to in_sync!
    let poll_res = reconcile_once(&client, &cfg)
        .await
        .expect("poll_prepared_unlock succeeds");
    assert_eq!(poll_res["action"], "noop");
    assert_eq!(poll_res["reason"], "in_sync");
    assert_eq!(read_local_state(&cfg).unwrap().blocked_reason, None);

    stop.store(true, Ordering::Relaxed);
    let _ = server_handle.join();
}
