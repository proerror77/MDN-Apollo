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

use apollo_spoke::bundle_crypto::{
    decrypt_secret_envelope, derive_x25519_public_key_pem, RECIPIENT_ALG_KEK,
    RECIPIENT_ALG_X25519, SECRET_ENVELOPE_FORMAT,
};
use apollo_spoke::config::{
    load_spoke_runtime_config, parse_flags, read_local_state, SpokeRuntimeConfig,
};
use apollo_spoke::crypto::{
    canonical_json, sha256_hex, sign_ed25519_base64, validate_health_metrics,
    verify_ed25519_base64, PublisherKeys, RELEASE_SIGNATURE_FORMAT,
};
use apollo_spoke::probes::{
    collect_slo_metrics, parse_prometheus_metrics, HealthProbesConfig, HttpProbeConfig,
};
use apollo_spoke::reconcile::{build_spoke_http_client, reconcile_once};
use chrono::{Datelike, Duration as ChronoDuration, Utc};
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

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn verify_report_with_node_fleet_report(report: &Value, pub_pem: &str) {
    let fleet_report_mjs = repo_root().join("fleet-report.mjs");
    let script = format!(
        r#"
import {{ verifyFleetReportSignature }} from {mod_path};
const report = {report_json};
const pubPem = {pub_pem_json};
const ok = verifyFleetReportSignature(report, pubPem);
if (!ok) {{
  console.error('verifyFleetReportSignature returned false');
  process.exit(1);
}}
console.log('ok');
"#,
        mod_path = serde_json::to_string(fleet_report_mjs.to_str().unwrap()).unwrap(),
        report_json = serde_json::to_string(report).unwrap(),
        pub_pem_json = serde_json::to_string(pub_pem).unwrap(),
    );
    let out = Command::new("node")
        .args(["--input-type=module", "-e", &script])
        .output()
        .expect("run node verifyFleetReportSignature");
    assert!(
        out.status.success(),
        "Node fleet-report.mjs verification failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Calls Node.js (`node:crypto` + `fleet-report.mjs` canonicalJson) to generate an X25519 keypair
/// and encrypt `#108`/`#117` secret envelopes (both `x25519-hkdf-sha256-aes-256-gcm` and `aes-256-gcm-kek`).
fn node_build_secret_envelopes(
    installation_id: &str,
    entity_id: &str,
    secrets_json: &Value,
    kek_hex: &str,
    recipient_id: &str,
) -> Value {
    let fleet_report_mjs = repo_root().join("fleet-report.mjs");
    let script = format!(
        r#"
import {{
  createCipheriv,
  createHash,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
}} from 'node:crypto';
import {{ canonicalJson }} from {mod_path};

const sha256Hex = (buf) => createHash('sha256').update(buf).digest('hex');
const installationId = {inst_json};
const entityId = {ent_json};
const kekHex = {kek_json};
const recipientId = {rid_json};
const rawSecrets = {secrets_json};

const secrets = rawSecrets.map((s) => ({{
  name: s.name,
  version: s.version ?? 1,
  digest: s.digestOverride ?? sha256Hex(Buffer.from(s.value, 'utf8')),
  value: s.value,
  ...(s.envVar ? {{ envVar: s.envVar }} : {{}}),
  ...(s.mountPath ? {{ mountPath: s.mountPath }} : {{}}),
}}));
const secretDigests = Object.fromEntries(secrets.map((s) => [s.name, s.digest]));

const plaintextObj = {{
  format: 'mdn-apollo-secrets-plaintext-v1',
  installationId,
  entityId,
  secrets,
}};
const plaintextBuf = Buffer.from(JSON.stringify(plaintextObj), 'utf8');
const plaintextSha256 = sha256Hex(plaintextBuf);

const {{ publicKey: recPub, privateKey: recPriv }} = generateKeyPairSync('x25519');
const recPubPem = recPub.export({{ type: 'spki', format: 'pem' }}).toString();
const recPrivPem = recPriv.export({{ type: 'pkcs8', format: 'pem' }}).toString();
const recPubFp = sha256Hex(recPub.export({{ type: 'spki', format: 'der' }}));

function buildEnvelope(mode) {{
  const dek = randomBytes(32);
  const cipherIv = randomBytes(12);
  const cipherAad = Buffer.from(canonicalJson({{
    format: 'mdn-apollo-secret-envelope-v1',
    installationId,
    entityId,
    plaintextSha256,
  }}), 'utf8');
  const bodyCipher = createCipheriv('aes-256-gcm', dek, cipherIv, {{ authTagLength: 16 }});
  bodyCipher.setAAD(cipherAad);
  const ciphertext = Buffer.concat([bodyCipher.update(plaintextBuf), bodyCipher.final()]);
  const cipherTag = bodyCipher.getAuthTag();

  const salt = randomBytes(32);
  const wrapIv = randomBytes(12);
  let recipient;
  if (mode === 'x25519') {{
    const {{ publicKey: ephPub, privateKey: ephPriv }} = generateKeyPairSync('x25519');
    const ephPubPem = ephPub.export({{ type: 'spki', format: 'pem' }}).toString();
    const ephPubFp = sha256Hex(ephPub.export({{ type: 'spki', format: 'der' }}));
    const wrapInfo = Buffer.from(canonicalJson({{
      purpose: 'mdn-apollo-secret-dek-wrap-v1',
      recipientId,
      algorithm: 'x25519-hkdf-sha256-aes-256-gcm',
      ephemeralPublicKeyFingerprint: ephPubFp,
      recipientPublicKeyFingerprint: recPubFp,
      installationId,
      entityId,
    }}), 'utf8');
    const shared = diffieHellman({{ privateKey: ephPriv, publicKey: recPub }});
    const wrapKey = Buffer.from(hkdfSync('sha256', shared, salt, wrapInfo, 32));
    const wrapCipher = createCipheriv('aes-256-gcm', wrapKey, wrapIv, {{ authTagLength: 16 }});
    wrapCipher.setAAD(wrapInfo);
    const wrappedDek = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
    const wrapTag = wrapCipher.getAuthTag();
    recipient = {{
      recipientId,
      algorithm: 'x25519-hkdf-sha256-aes-256-gcm',
      ephemeralPublicKeyPem: ephPubPem,
      recipientPublicKeyFingerprint: recPubFp,
      salt: salt.toString('base64'),
      iv: wrapIv.toString('base64'),
      wrappedDek: wrappedDek.toString('base64'),
      authTag: wrapTag.toString('base64'),
    }};
  }} else {{
    const wrapInfo = Buffer.from(canonicalJson({{
      purpose: 'mdn-apollo-secret-dek-wrap-v1',
      recipientId,
      algorithm: 'aes-256-gcm-kek',
      installationId,
      entityId,
    }}), 'utf8');
    const kekBuf = Buffer.from(kekHex, 'hex');
    const wrapKey = Buffer.from(hkdfSync('sha256', kekBuf, salt, wrapInfo, 32));
    const wrapCipher = createCipheriv('aes-256-gcm', wrapKey, wrapIv, {{ authTagLength: 16 }});
    wrapCipher.setAAD(wrapInfo);
    const wrappedDek = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
    const wrapTag = wrapCipher.getAuthTag();
    recipient = {{
      recipientId,
      algorithm: 'aes-256-gcm-kek',
      salt: salt.toString('base64'),
      iv: wrapIv.toString('base64'),
      wrappedDek: wrappedDek.toString('base64'),
      authTag: wrapTag.toString('base64'),
    }};
  }}

  return {{
    format: 'mdn-apollo-secret-envelope-v1',
    installationId,
    entityId,
    createdAt: '2026-12-20T00:00:00.000Z',
    plaintextSha256,
    cipher: {{
      algorithm: 'aes-256-gcm',
      iv: cipherIv.toString('base64'),
      authTag: cipherTag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    }},
    recipient,
  }};
}}

console.log(JSON.stringify({{
  recPrivPem,
  recPubPem,
  recPubFp,
  secretDigests,
  x25519Envelope: buildEnvelope('x25519'),
  kekEnvelope: buildEnvelope('kek'),
}}));
"#,
        mod_path = serde_json::to_string(fleet_report_mjs.to_str().unwrap()).unwrap(),
        inst_json = serde_json::to_string(installation_id).unwrap(),
        ent_json = serde_json::to_string(entity_id).unwrap(),
        kek_json = serde_json::to_string(kek_hex).unwrap(),
        rid_json = serde_json::to_string(recipient_id).unwrap(),
        secrets_json = serde_json::to_string(secrets_json).unwrap(),
    );
    let out = Command::new("node")
        .args(["--input-type=module", "-e", &script])
        .output()
        .expect("run node to build secret envelopes");
    assert!(
        out.status.success(),
        "node envelope builder failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse node envelope builder json")
}

struct CapturedRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    raw_body: Vec<u8>,
}

struct MockRouteResponse {
    status: u16,
    content_type: String,
    body: Vec<u8>,
    delay_ms: u64,
}

type RouteHandler = Box<dyn Fn(&CapturedRequest) -> MockRouteResponse + Send + Sync>;

struct MockHttpServer {
    url: String,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockHttpServer {
    fn start(handler: RouteHandler) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let req_store = Arc::clone(&requests);
        let sf = Arc::clone(&stop);

        let handle = thread::spawn(move || {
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
                        let method = parts.next().unwrap_or("").to_string();
                        let path = parts.next().unwrap_or("").to_string();
                        let mut headers = BTreeMap::new();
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
                                let kl = k.trim().to_ascii_lowercase();
                                let vv = v.trim().to_string();
                                if kl == "content-length" {
                                    content_len = vv.parse().unwrap_or(0);
                                }
                                headers.insert(kl, vv);
                            }
                        }
                        let mut body = vec![0u8; content_len];
                        if content_len > 0 {
                            let _ = reader.read_exact(&mut body);
                        }
                        let req = CapturedRequest {
                            method,
                            path,
                            headers,
                            raw_body: body,
                        };
                        let resp = handler(&req);
                        req_store.lock().unwrap().push(req);
                        if resp.delay_ms > 0 {
                            thread::sleep(Duration::from_millis(resp.delay_ms));
                        }
                        let status_text = match resp.status {
                            200 => "OK",
                            400 => "Bad Request",
                            403 => "Forbidden",
                            404 => "Not Found",
                            500 => "Internal Server Error",
                            503 => "Service Unavailable",
                            _ => "Response",
                        };
                        let hdr = format!(
                            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp.status,
                            status_text,
                            resp.content_type,
                            resp.body.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        let _ = stream.write_all(&resp.body);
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
            requests,
            stop,
            handle: Some(handle),
        }
    }

    #[allow(clippy::type_complexity)]
    fn captured(&self) -> Vec<(String, String, BTreeMap<String, String>, Vec<u8>)> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r.method.clone(),
                    r.path.clone(),
                    r.headers.clone(),
                    r.raw_body.clone(),
                )
            })
            .collect()
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn json_resp(status: u16, val: Value) -> MockRouteResponse {
    MockRouteResponse {
        status,
        content_type: "application/json".to_string(),
        body: serde_json::to_vec(&val).unwrap(),
        delay_ms: 0,
    }
}

fn make_tar_gz(dir: &Path, entries: &[(&str, &[u8])]) -> Vec<u8> {
    let stage = dir.join("tar-stage");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage).unwrap();
    for (name, bytes) in entries {
        let p = stage.join(name);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, bytes).unwrap();
    }
    let out_tar = dir.join("bundle.tar.gz");
    let mut cmd = Command::new("tar");
    cmd.args(["-czf"]).arg(&out_tar).arg("-C").arg(&stage);
    for (name, _) in entries {
        cmd.arg(name);
    }
    let status = cmd.status().expect("run tar");
    assert!(status.success(), "tar -czf failed");
    fs::read(&out_tar).unwrap()
}

fn write_echo_adapter(dir: &Path) -> PathBuf {
    let adapter = dir.join("adapter.sh");
    fs::write(
        &adapter,
        r#"#!/bin/sh
ACTION="$1"
TARGET="$2"
DIGEST="$3"
echo "{\"ok\":true,\"target\":\"$TARGET\",\"digest\":\"$DIGEST\",\"installation\":{\"digest\":\"$DIGEST\",\"release\":\"rel-1\"}}"
"#,
    )
    .unwrap();
    fs::set_permissions(&adapter, fs::Permissions::from_mode(0o755)).unwrap();
    adapter
}

fn sign_release(
    solution: &str,
    solution_version: &str,
    archive_digest: &str,
    pub_priv_pem: &str,
    key_id: &str,
) -> Value {
    let payload = json!({
        "format": RELEASE_SIGNATURE_FORMAT,
        "solution": solution,
        "solutionVersion": solution_version,
        "kind": "solution",
        "archiveDigest": archive_digest,
        "ociImage": Value::Null,
        "channel": "release",
        "foundryVersion": Value::Null,
        "dependencies": {},
        "compatibility": Value::Null,
        "migration": { "mode": "online", "reversible": true },
        "signedAt": "2026-12-20T00:00:00.000Z",
    });
    let sig = sign_ed25519_base64(canonical_json(&payload).as_bytes(), pub_priv_pem).unwrap();
    let mut obj = payload.as_object().unwrap().clone();
    obj.insert(
        "signature".to_string(),
        json!({ "algorithm": "ed25519", "keyId": key_id, "value": sig }),
    );
    Value::Object(obj)
}

#[test]
fn config_loads_wave2_metrics_secrets_and_config_dir_precedence() {
    let dir = tempdir().unwrap();
    let (priv_pem, _) = deterministic_keypair(21);
    let key_path = dir.path().join("spoke.pem");
    fs::write(&key_path, &priv_pem).unwrap();

    let cfg_file = dir.path().join("spoke.json");
    fs::write(
        &cfg_file,
        serde_json::to_string(&json!({
            "hubUrl": "http://127.0.0.1:9999",
            "installationId": "inst-cfg",
            "customer": "acme",
            "privateKeyFile": key_path.to_string_lossy(),
            "metricsUrl": "http://127.0.0.1:9100/file-metrics",
            "metricsTimeoutMs": 2500,
            "secretsDir": "/tmp/file-secrets",
            "configDir": "/tmp/file-config",
        }))
        .unwrap(),
    )
    .unwrap();

    // File overrides env, CLI flags override file
    let mut env = BTreeMap::new();
    env.insert(
        "APOLLO_METRICS_URL".to_string(),
        "http://127.0.0.1:9100/env-metrics".to_string(),
    );
    env.insert("APOLLO_SECRETS_DIR".to_string(), "/tmp/env-secrets".to_string());
    env.insert("APOLLO_CONFIG_DIR".to_string(), "/tmp/env-config".to_string());

    let flags_file_only = parse_flags(&[format!("--config={}", cfg_file.display())]);
    let loaded_from_file = load_spoke_runtime_config(&flags_file_only, &env).unwrap();
    assert_eq!(
        loaded_from_file.metrics_url.as_deref(),
        Some("http://127.0.0.1:9100/file-metrics")
    );
    assert_eq!(loaded_from_file.metrics_timeout_ms, 2500);
    assert_eq!(
        loaded_from_file.secrets_dir.as_deref(),
        Some(Path::new("/tmp/file-secrets"))
    );
    assert_eq!(
        loaded_from_file.config_dir.as_deref(),
        Some(Path::new("/tmp/file-config"))
    );

    let flags_cli = parse_flags(&[
        format!("--config={}", cfg_file.display()),
        "--metrics-url=http://127.0.0.1:9100/cli-metrics".to_string(),
        "--secrets-dir=/tmp/cli-secrets".to_string(),
        "--config-dir=/tmp/cli-config".to_string(),
    ]);
    let loaded_cli = load_spoke_runtime_config(&flags_cli, &env).unwrap();
    assert_eq!(
        loaded_cli.metrics_url.as_deref(),
        Some("http://127.0.0.1:9100/cli-metrics")
    );
    assert_eq!(
        loaded_cli.secrets_dir.as_deref(),
        Some(Path::new("/tmp/cli-secrets"))
    );
    assert_eq!(
        loaded_cli.config_dir.as_deref(),
        Some(Path::new("/tmp/cli-config"))
    );

    // Env fallback when no file fields set + default metricsTimeoutMs = 5000
    let mut env_only = BTreeMap::new();
    env_only.insert("APOLLO_HUB_URL".to_string(), "http://127.0.0.1:8080".to_string());
    env_only.insert("APOLLO_INSTALLATION_ID".to_string(), "inst-env".to_string());
    env_only.insert("APOLLO_CUSTOMER".to_string(), "acme".to_string());
    env_only.insert(
        "APOLLO_SPOKE_PRIVATE_KEY".to_string(),
        key_path.to_string_lossy().into_owned(),
    );
    env_only.insert(
        "APOLLO_METRICS_URL".to_string(),
        "http://127.0.0.1:9100/env-metrics".to_string(),
    );
    env_only.insert("APOLLO_SECRETS_DIR".to_string(), "/tmp/env-secrets".to_string());
    env_only.insert("APOLLO_CONFIG_DIR".to_string(), "/tmp/env-config".to_string());
    let loaded_env = load_spoke_runtime_config(&BTreeMap::new(), &env_only).unwrap();
    assert_eq!(
        loaded_env.metrics_url.as_deref(),
        Some("http://127.0.0.1:9100/env-metrics")
    );
    assert_eq!(loaded_env.metrics_timeout_ms, 5000);
    assert_eq!(
        loaded_env.secrets_dir.as_deref(),
        Some(Path::new("/tmp/env-secrets"))
    );
    assert_eq!(
        loaded_env.config_dir.as_deref(),
        Some(Path::new("/tmp/env-config"))
    );
}

#[tokio::test]
async fn slo_telemetry_json_prometheus_probe_derivation_and_standalone_metrics_url() {
    // Unit checks for Prometheus exposition format and validation rules
    let prom_text = r#"
# HELP http_requests_total Total HTTP requests
# TYPE http_requests_total counter
http_requests_total{method="GET",status="200"} 950
http_requests_total{method="POST",status="500"} 50
# TYPE http_request_duration_seconds summary
http_request_duration_seconds{quantile="0.95",path="/api"} 0.0425
http_request_duration_ms{quantile="0.99"} 128.5
http_requests_per_second 312.5
process_resident_memory_bytes 268435456
process_cpu_percent 37.25
apollo_custom_queue_depth 14
apollo_custom_cache_hit_ratio 0.94
"#;
    let parsed_prom = parse_prometheus_metrics(prom_text);
    assert_eq!(parsed_prom["errorRate"].as_f64().unwrap(), 0.05);
    assert_eq!(parsed_prom["latencyP95Ms"].as_f64().unwrap(), 42.5);
    assert_eq!(parsed_prom["latencyP99Ms"].as_f64().unwrap(), 128.5);
    assert_eq!(parsed_prom["throughputRps"].as_f64().unwrap(), 312.5);
    assert_eq!(parsed_prom["memoryMb"].as_f64().unwrap(), 256.0);
    assert_eq!(parsed_prom["cpuPct"].as_f64().unwrap(), 37.25);
    assert_eq!(parsed_prom["custom"]["queue_depth"].as_f64().unwrap(), 14.0);
    assert_eq!(
        parsed_prom["custom"]["cache_hit_ratio"].as_f64().unwrap(),
        0.94
    );

    // Validation bounds
    assert!(validate_health_metrics(&json!({ "errorRate": 1.2 })).is_err());
    assert!(validate_health_metrics(&json!({ "errorRate": -0.01 })).is_err());
    assert!(validate_health_metrics(&json!({ "latencyP95Ms": -1.0 })).is_err());
    assert!(validate_health_metrics(&json!({ "unknownField": 1.0 })).is_err());

    let (spoke_priv, spoke_pub) = deterministic_keypair(31);
    let client = build_spoke_http_client().unwrap();

    // Start local target app server offering /health, /metrics-json, /metrics-prom, and /health-plain
    let prom_body = prom_text.as_bytes().to_vec();
    let app_server = MockHttpServer::start(Box::new(move |req| match req.path.as_str() {
        "/health-with-metrics" => MockRouteResponse {
            status: 200,
            content_type: "application/json".to_string(),
            body: serde_json::to_vec(&json!({
                "ok": true,
                "metrics": {
                    "errorRate": 0.02,
                    "latencyP95Ms": 55.0,
                    "memoryMb": 128.0,
                    "custom": { "from_health": 1 }
                }
            }))
            .unwrap(),
            delay_ms: 15,
        },
        "/health-plain" => MockRouteResponse {
            status: 200,
            content_type: "application/json".to_string(),
            body: serde_json::to_vec(&json!({ "ok": true })).unwrap(),
            delay_ms: 10,
        },
        "/metrics-json" => json_resp(
            200,
            json!({
                "metrics": {
                    "errorRate": 0.005,
                    "latencyP95Ms": 22.4,
                    "latencyP99Ms": 48.9,
                    "throughputRps": 510.0,
                    "cpuPct": 19.5,
                    "custom": { "from_metrics_url": 42 }
                }
            }),
        ),
        "/metrics-prom" => MockRouteResponse {
            status: 200,
            content_type: "text/plain; version=0.0.4".to_string(),
            body: prom_body.clone(),
            delay_ms: 0,
        },
        _ => json_resp(404, json!({ "error": "not_found" })),
    }));

    let hub_heartbeats: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let hb_store = Arc::clone(&hub_heartbeats);
    let hub = MockHttpServer::start(Box::new(move |req| {
        if req.method == "POST" && req.path == "/spoke/v1/heartbeat" {
            let parsed: Value = serde_json::from_slice(&req.raw_body).unwrap();
            hb_store.lock().unwrap().push(parsed);
            return json_resp(
                200,
                json!({ "ok": true, "directive": { "action": "noop", "reason": "in_sync" } }),
            );
        }
        json_resp(404, json!({ "error": "not_found" }))
    }));

    // Case 1: JSON metricsUrl overrides /health metrics, which overrides measured probe metrics
    let cfg_json = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "inst-slo-1".to_string(),
        customer: "acme".to_string(),
        target: "inst-slo-1".to_string(),
        solution: Some("eigos".to_string()),
        private_key_pem: spoke_priv.clone(),
        metrics_url: Some(format!("{}/metrics-json", app_server.url)),
        health_probes: Some(HealthProbesConfig {
            http: vec![HttpProbeConfig {
                name: Some("gateway".to_string()),
                url: format!("{}/health-with-metrics", app_server.url),
                timeout_ms: Some(2000),
                expect_ontology_release: false,
                expect_candidate_digest: false,
            }],
            commands: Vec::new(),
            metrics_url: None,
            metrics_timeout_ms: None,
            ..HealthProbesConfig::default()
        }),
        ..SpokeRuntimeConfig::default()
    };
    let res1 = reconcile_once(&client, &cfg_json).await.unwrap();
    let rep1 = &res1["report"];
    assert_eq!(rep1["health"]["status"], "healthy");
    assert!(
        rep1["health"]["checks"]["gateway"]["latencyMs"]
            .as_f64()
            .unwrap()
            >= 0.0
    );
    // Explicit metricsUrl overrides errorRate & latencyP95Ms, while preserving memoryMb & custom.from_health from /health
    assert_eq!(rep1["health"]["metrics"]["errorRate"], 0.005);
    assert_eq!(rep1["health"]["metrics"]["latencyP95Ms"], 22.4);
    assert_eq!(rep1["health"]["metrics"]["latencyP99Ms"], 48.9);
    assert_eq!(rep1["health"]["metrics"]["throughputRps"], 510.0);
    assert_eq!(rep1["health"]["metrics"]["memoryMb"], 128.0);
    assert_eq!(rep1["health"]["metrics"]["cpuPct"], 19.5);
    assert_eq!(rep1["health"]["metrics"]["custom"]["from_health"], 1);
    assert_eq!(rep1["health"]["metrics"]["custom"]["from_metrics_url"], 42);
    verify_report_with_node_fleet_report(rep1, &spoke_pub);

    // Case 2: Prometheus metricsUrl ONLY (no HTTP/command probes!) -> keeps health.status == "unknown" AND collects metrics
    let cfg_prom_standalone = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "inst-slo-2".to_string(),
        customer: "acme".to_string(),
        target: "inst-slo-2".to_string(),
        solution: Some("eigos".to_string()),
        private_key_pem: spoke_priv.clone(),
        metrics_url: Some(format!("{}/metrics-prom", app_server.url)),
        ..SpokeRuntimeConfig::default()
    };
    let res2 = reconcile_once(&client, &cfg_prom_standalone).await.unwrap();
    let rep2 = &res2["report"];
    assert_eq!(
        rep2["health"]["status"], "unknown",
        "metricsUrl without probes MUST NOT fabricate healthy status"
    );
    assert_eq!(rep2["health"]["metrics"]["errorRate"], 0.05);
    assert_eq!(rep2["health"]["metrics"]["latencyP95Ms"], 42.5);
    assert_eq!(rep2["health"]["metrics"]["latencyP99Ms"], 128.5);
    assert_eq!(rep2["health"]["metrics"]["memoryMb"], 256.0);
    assert_eq!(
        rep2["health"]["metrics"]["custom"]["queue_depth"]
            .as_f64()
            .unwrap(),
        14.0
    );
    verify_report_with_node_fleet_report(rep2, &spoke_pub);

    // Case 3: Pure HTTP probe without metricsUrl or /health metrics -> derives real measured errorRate/latencyP95Ms/latencyP99Ms
    let cfg_probe_only = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: "inst-slo-3".to_string(),
        customer: "acme".to_string(),
        target: "inst-slo-3".to_string(),
        solution: Some("eigos".to_string()),
        private_key_pem: spoke_priv,
        health_probes: Some(HealthProbesConfig {
            http: vec![HttpProbeConfig {
                name: Some("plain".to_string()),
                url: format!("{}/health-plain", app_server.url),
                timeout_ms: Some(2000),
                expect_ontology_release: false,
                expect_candidate_digest: false,
            }],
            commands: Vec::new(),
            metrics_url: None,
            metrics_timeout_ms: None,
            ..HealthProbesConfig::default()
        }),
        ..SpokeRuntimeConfig::default()
    };
    let res3 = reconcile_once(&client, &cfg_probe_only).await.unwrap();
    let rep3 = &res3["report"];
    assert_eq!(rep3["health"]["status"], "healthy");
    let measured_ms = rep3["health"]["checks"]["plain"]["latencyMs"]
        .as_f64()
        .unwrap();
    assert!(measured_ms >= 5.0, "expected >= 5ms real probe latency, got {measured_ms}");
    assert_eq!(rep3["health"]["metrics"]["errorRate"], 0.0);
    assert!(rep3["health"]["metrics"]["latencyP95Ms"].as_f64().unwrap() >= 5.0);
    assert!(rep3["health"]["metrics"]["latencyP99Ms"].as_f64().unwrap() >= 5.0);
    verify_report_with_node_fleet_report(rep3, &spoke_pub);

    // Direct collect_slo_metrics call with partial failures verifies errorRate derivation
    let derived = collect_slo_metrics(
        &client,
        &SpokeRuntimeConfig::default(),
        &[10.0, 20.0, 40.0, 100.0],
        4,
        1,
        None,
    )
    .await
    .unwrap();
    assert_eq!(derived["errorRate"], 0.25);
    assert_eq!(derived["latencyP95Ms"], 100.0);
    assert_eq!(derived["latencyP99Ms"], 100.0);
}

#[tokio::test]
async fn encrypted_secret_envelope_node_interop_x25519_kek_security_and_apply_config_e2e() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (spoke_priv, spoke_pub) = deterministic_keypair(41);
    let kek_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let installation_id = "inst-sec-1";
    let entity_id = "svc-gateway";

    let secrets_spec = json!([
        {
            "name": "db_password",
            "version": 3,
            "value": "s3cr3t-db-pass-!@#",
            "envVar": "DB_PASSWORD"
        },
        {
            "name": "tls_key",
            "version": 1,
            "value": "-----BEGIN FAKE KEY-----\nSECRET-TLS-DATA\n-----END FAKE KEY-----\n",
            "mountPath": "certs/tls.key"
        }
    ]);
    let bundle = node_build_secret_envelopes(
        installation_id,
        entity_id,
        &secrets_spec,
        kek_hex,
        "site-rec-1",
    );
    let rec_priv_pem = bundle["recPrivPem"].as_str().unwrap().to_string();
    let rec_pub_pem = bundle["recPubPem"].as_str().unwrap().to_string();
    let x25519_env = bundle["x25519Envelope"].clone();
    let kek_env = bundle["kekEnvelope"].clone();
    let expected_secret_digests_val = bundle["secretDigests"].clone();
    let mut expected_secret_digests = BTreeMap::new();
    for (k, v) in expected_secret_digests_val.as_object().unwrap() {
        expected_secret_digests.insert(k.clone(), v.as_str().unwrap().to_string());
    }

    // 1. Verify Rust derive_x25519_public_key_pem matches Node SPKI PEM byte-for-byte!
    let derived_pub = derive_x25519_public_key_pem(&rec_priv_pem).unwrap();
    assert_eq!(derived_pub.trim(), rec_pub_pem.trim());

    // 2. Direct Rust decryption of Node-encrypted X25519 & KEK envelopes
    let dec_x = decrypt_secret_envelope(
        &x25519_env,
        installation_id,
        entity_id,
        Some(&rec_priv_pem),
        None,
        Some(&expected_secret_digests),
    )
    .expect("X25519 Node-interop decrypt succeeds");
    assert_eq!(dec_x.algorithm, RECIPIENT_ALG_X25519);
    assert_eq!(dec_x.secrets.len(), 2);
    assert_eq!(dec_x.secrets[0].value, "s3cr3t-db-pass-!@#");
    // Debug formatting must NEVER leak secret values!
    let dbg_str = format!("{:?}", dec_x.secrets[0]);
    assert!(
        !dbg_str.contains("s3cr3t-db-pass"),
        "Debug impl leaked secret value: {dbg_str}"
    );

    let dec_k = decrypt_secret_envelope(
        &kek_env,
        installation_id,
        entity_id,
        None,
        Some(kek_hex),
        Some(&expected_secret_digests),
    )
    .expect("KEK Node-interop decrypt succeeds");
    assert_eq!(dec_k.algorithm, RECIPIENT_ALG_KEK);
    assert_eq!(dec_k.secret_digests, expected_secret_digests);

    // 3. Security negative cases: missing key, wrong entity/installation, tampered ciphertext, digest mismatch
    assert!(decrypt_secret_envelope(&x25519_env, installation_id, entity_id, None, None, None).is_err());
    assert!(decrypt_secret_envelope(&x25519_env, "other-inst", entity_id, Some(&rec_priv_pem), None, None).is_err());
    assert!(decrypt_secret_envelope(&x25519_env, installation_id, "other-entity", Some(&rec_priv_pem), None, None).is_err());

    let mut wrong_expected = expected_secret_digests.clone();
    wrong_expected.insert("db_password".to_string(), "f".repeat(64));
    assert!(decrypt_secret_envelope(
        &x25519_env,
        installation_id,
        entity_id,
        Some(&rec_priv_pem),
        None,
        Some(&wrong_expected),
    )
    .is_err());

    let mut tampered = x25519_env.clone();
    tampered["cipher"]["authTag"] = json!("AAAAAAAAAAAAAAAAAAAAAA==");
    assert!(decrypt_secret_envelope(&tampered, installation_id, entity_id, Some(&rec_priv_pem), None, None).is_err());

    // Inner secret value digest mismatch inside encrypted payload
    let bad_digest_bundle = node_build_secret_envelopes(
        installation_id,
        entity_id,
        &json!([{
            "name": "db_password",
            "version": 1,
            "value": "real-secret",
            "digestOverride": "a".repeat(64),
        }]),
        kek_hex,
        "site-rec-1",
    );
    assert!(decrypt_secret_envelope(
        &bad_digest_bundle["kekEnvelope"],
        installation_id,
        entity_id,
        None,
        Some(kek_hex),
        None,
    )
    .is_err());

    // 4. Full E2E `reconcile_once` with `action: "apply_config"` + Ed25519-signed POST /spoke/v1/secrets/resolve
    let config_overrides = json!({
        "logLevel": "info",
        "pool": { "max": 32, "min": 4 },
        "features": ["slo", "vault"]
    });
    let expected_cfg_bytes = canonical_json(&config_overrides);
    let expected_cfg_digest = sha256_hex(expected_cfg_bytes.as_bytes());
    let expected_eff_digest = sha256_hex(
        canonical_json(&json!({
            "configOverrides": config_overrides,
            "secretDigests": expected_secret_digests_val,
        }))
        .as_bytes(),
    );

    let directive = json!({
        "action": "apply_config",
        "entityId": entity_id,
        "product": "eigos",
        "kind": "solution",
        "configOverrides": config_overrides,
        "configDigest": expected_cfg_digest,
        "secretRefs": [{ "name": "db_password", "version": 3 }, { "name": "tls_key", "version": 1 }],
        "secretDigests": expected_secret_digests_val,
        "effectiveConfigDigest": expected_eff_digest,
        "secretsResolvePath": "/spoke/v1/secrets/resolve",
    });

    let spoke_pub_for_hub = spoke_pub.clone();
    let expected_rec_pub = rec_pub_pem.clone();
    let x25519_env_for_hub = x25519_env.clone();
    let sec_digests_for_hub = expected_secret_digests_val.clone();
    let eff_for_hub = expected_eff_digest.clone();
    let hb_counter = Arc::new(Mutex::new(0usize));
    let hb_c = Arc::clone(&hb_counter);
    let dir_for_hub = directive.clone();
    let resolve_verified = Arc::new(AtomicBool::new(false));
    let rv = Arc::clone(&resolve_verified);

    let hub = MockHttpServer::start(Box::new(move |req| {
        if req.method == "POST" && req.path == "/spoke/v1/heartbeat" {
            let mut c = hb_c.lock().unwrap();
            let idx = *c;
            *c += 1;
            if idx == 0 {
                return json_resp(200, json!({ "ok": true, "directive": dir_for_hub }));
            }
            return json_resp(
                200,
                json!({ "ok": true, "directive": { "action": "noop", "reason": "in_sync" } }),
            );
        }
        if req.method == "POST" && req.path == "/spoke/v1/secrets/resolve" {
            let inst = req.headers.get("x-apollo-installation").unwrap();
            let ts = req.headers.get("x-apollo-timestamp").unwrap();
            let sig = req.headers.get("x-apollo-signature").unwrap();
            let body_sha = sha256_hex(&req.raw_body);
            let msg = format!("{inst}\n{ts}\n{body_sha}");
            assert!(
                verify_ed25519_base64(msg.as_bytes(), sig, &spoke_pub_for_hub).unwrap(),
                "Hub MUST verify Spoke Ed25519 signature over /spoke/v1/secrets/resolve body"
            );
            let parsed: Value = serde_json::from_slice(&req.raw_body).unwrap();
            assert_eq!(parsed["entityId"], entity_id);
            assert_eq!(parsed["recipientId"], "site-rec-1");
            assert_eq!(
                parsed["recipientPublicKeyPem"].as_str().unwrap().trim(),
                expected_rec_pub.trim()
            );
            rv.store(true, Ordering::SeqCst);
            return json_resp(
                200,
                json!({
                    "format": SECRET_ENVELOPE_FORMAT,
                    "installationId": installation_id,
                    "entityId": entity_id,
                    "effectiveConfigDigest": eff_for_hub,
                    "secretDigests": sec_digests_for_hub,
                    "envelope": x25519_env_for_hub,
                }),
            );
        }
        json_resp(404, json!({ "error": "not_found" }))
    }));

    let config_dir = dir.join("config");
    let secrets_dir = dir.join("secrets");
    let receipt_path = dir.join("receipt.json");
    let cache_path = dir.join("desired-cache.json");
    let client = build_spoke_http_client().unwrap();

    // Fail-closed test WITHOUT decryption key/KEK
    let cfg_no_key = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: installation_id.to_string(),
        customer: "acme".to_string(),
        target: installation_id.to_string(),
        solution: Some("eigos".to_string()),
        receipt_file: Some(receipt_path.clone()),
        desired_state_cache_file: Some(cache_path.clone()),
        config_dir: Some(config_dir.clone()),
        secrets_dir: Some(secrets_dir.clone()),
        private_key_pem: spoke_priv.clone(),
        ..SpokeRuntimeConfig::default()
    };
    let err = reconcile_once(&client, &cfg_no_key).await.unwrap_err();
    assert!(
        err.contains("no Spoke decryption key"),
        "expected fail-closed error, got: {err}"
    );
    assert!(!resolve_verified.load(Ordering::SeqCst));
    assert!(!secrets_dir.join(entity_id).join("db_password").exists());

    // Reset Hub heartbeat counter and run with X25519 decryption private key
    *hb_counter.lock().unwrap() = 0;
    let mut cfg_ok = cfg_no_key.clone();
    cfg_ok.decryption_private_key_pem = Some(rec_priv_pem.clone());
    cfg_ok.decryption_recipient_id = Some("site-rec-1".to_string());

    let res = reconcile_once(&client, &cfg_ok)
        .await
        .expect("apply_config with X25519 secret envelope succeeds");
    assert!(resolve_verified.load(Ordering::SeqCst));
    assert_eq!(res["action"], "applied_config");
    assert_eq!(res["entityId"], entity_id);
    assert_eq!(res["configDigest"], expected_cfg_digest);
    assert_eq!(res["effectiveConfigDigest"], expected_eff_digest);
    assert_eq!(res["secretDigests"], expected_secret_digests_val);

    // Verify on-disk config.json is exact canonical JSON bytes with 0600 permissions
    let cfg_path = config_dir.join(entity_id).join("config.json");
    let cfg_bytes = fs::read(&cfg_path).unwrap();
    assert_eq!(String::from_utf8(cfg_bytes.clone()).unwrap(), expected_cfg_bytes);
    assert_eq!(sha256_hex(&cfg_bytes), expected_cfg_digest);
    assert_eq!(fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777, 0o600);

    // Verify on-disk secret files have 0600 permissions, exact plaintext, and safe subpath mountPath
    let db_pass_path = secrets_dir.join(entity_id).join("db_password");
    assert_eq!(fs::read_to_string(&db_pass_path).unwrap(), "s3cr3t-db-pass-!@#");
    assert_eq!(fs::metadata(&db_pass_path).unwrap().permissions().mode() & 0o777, 0o600);

    let tls_path = secrets_dir.join(entity_id).join("certs/tls.key");
    assert!(fs::read_to_string(&tls_path).unwrap().contains("SECRET-TLS-DATA"));
    assert_eq!(fs::metadata(&tls_path).unwrap().permissions().mode() & 0o777, 0o600);

    // Verify .secret-digests.json is 0600 and contains ONLY digests (no plaintext!)
    let digests_manifest_path = secrets_dir.join(entity_id).join(".secret-digests.json");
    let digests_manifest_text = fs::read_to_string(&digests_manifest_path).unwrap();
    assert_eq!(
        fs::metadata(&digests_manifest_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!digests_manifest_text.contains("s3cr3t-db-pass"));
    assert!(!digests_manifest_text.contains("SECRET-TLS-DATA"));

    // Verify receipt and desired-state cache NEVER store plaintext secrets
    let receipt_text = fs::read_to_string(&receipt_path).unwrap();
    assert!(!receipt_text.contains("s3cr3t-db-pass"));
    let cache_text = fs::read_to_string(&cache_path).unwrap();
    assert!(!cache_text.contains("s3cr3t-db-pass"));

    // Verify postReport actual.{configDigest, secretDigests, entities} + Node signature verification
    let post_report = &res["postReport"];
    assert_eq!(post_report["actual"]["configDigest"], expected_cfg_digest);
    assert_eq!(post_report["actual"]["secretDigests"], expected_secret_digests_val);
    assert_eq!(
        post_report["actual"]["entities"][entity_id]["configDigest"],
        expected_cfg_digest
    );
    assert_eq!(
        post_report["actual"]["entities"][entity_id]["effectiveConfigDigest"],
        expected_eff_digest
    );
    assert_eq!(
        post_report["actual"]["entities"][entity_id]["secretDigests"],
        expected_secret_digests_val
    );
    verify_report_with_node_fleet_report(post_report, &spoke_pub);

    // Verify read_local_state reads back configDigest, secretDigests, entities
    let reloaded = read_local_state(&cfg_ok).unwrap();
    assert_eq!(reloaded.config_digest.as_deref(), Some(expected_cfg_digest.as_str()));
    assert_eq!(reloaded.secret_digests, Some(expected_secret_digests_val.clone()));
    assert!(reloaded.entities.as_ref().unwrap()[entity_id].is_object());

    // 5. Path traversal rejection in mountPath (../../escape.txt) over E2E apply_config
    let traversal_bundle = node_build_secret_envelopes(
        installation_id,
        entity_id,
        &json!([{
            "name": "evil_secret",
            "version": 1,
            "value": "boom",
            "mountPath": "../../escape.txt"
        }]),
        kek_hex,
        "site-rec-1",
    );
    let trav_env = traversal_bundle["kekEnvelope"].clone();
    let trav_digests = traversal_bundle["secretDigests"].clone();
    let trav_hub = MockHttpServer::start(Box::new(move |req| {
        if req.method == "POST" && req.path == "/spoke/v1/heartbeat" {
            return json_resp(
                200,
                json!({
                    "ok": true,
                    "directive": {
                        "action": "apply_config",
                        "entityId": entity_id,
                        "product": "eigos",
                        "secretRefs": [{ "name": "evil_secret", "version": 1 }],
                        "secretDigests": trav_digests,
                    }
                }),
            );
        }
        if req.method == "POST" && req.path == "/spoke/v1/secrets/resolve" {
            return json_resp(
                200,
                json!({
                    "format": SECRET_ENVELOPE_FORMAT,
                    "installationId": installation_id,
                    "entityId": entity_id,
                    "envelope": trav_env,
                }),
            );
        }
        json_resp(404, json!({ "error": "not_found" }))
    }));
    let mut cfg_trav = cfg_no_key.clone();
    cfg_trav.hub_url = trav_hub.url.clone();
    cfg_trav.decryption_kek = Some(kek_hex.to_string());
    let trav_err = reconcile_once(&client, &cfg_trav).await.unwrap_err();
    assert!(
        trav_err.contains("path traversal"),
        "expected path traversal rejection, got: {trav_err}"
    );
    assert!(!dir.join("escape.txt").exists());
    let _ = trav_hub.captured();

    // 5b. Symlink escape inside secretsDir MUST also be rejected fail-closed!
    let symlink_target_outside = dir.join("outside-target.txt");
    fs::write(&symlink_target_outside, b"do-not-overwrite").unwrap();
    let symlink_path = secrets_dir.join(entity_id).join("symlink_secret");
    std::os::unix::fs::symlink(&symlink_target_outside, &symlink_path).unwrap();
    let sym_bundle = node_build_secret_envelopes(
        installation_id,
        entity_id,
        &json!([{
            "name": "symlink_secret",
            "version": 1,
            "value": "overwritten-secret",
        }]),
        kek_hex,
        "site-rec-1",
    );
    let sym_env = sym_bundle["kekEnvelope"].clone();
    let sym_digests = sym_bundle["secretDigests"].clone();
    let sym_hub = MockHttpServer::start(Box::new(move |req| {
        if req.method == "POST" && req.path == "/spoke/v1/heartbeat" {
            return json_resp(
                200,
                json!({
                    "ok": true,
                    "directive": {
                        "action": "apply_config",
                        "entityId": entity_id,
                        "product": "eigos",
                        "secretRefs": [{ "name": "symlink_secret", "version": 1 }],
                        "secretDigests": sym_digests,
                    }
                }),
            );
        }
        if req.method == "POST" && req.path == "/spoke/v1/secrets/resolve" {
            return json_resp(
                200,
                json!({
                    "format": SECRET_ENVELOPE_FORMAT,
                    "installationId": installation_id,
                    "entityId": entity_id,
                    "envelope": sym_env,
                }),
            );
        }
        json_resp(404, json!({ "error": "not_found" }))
    }));
    let mut cfg_sym = cfg_no_key.clone();
    cfg_sym.hub_url = sym_hub.url.clone();
    cfg_sym.decryption_kek = Some(kek_hex.to_string());
    let sym_err = reconcile_once(&client, &cfg_sym).await.unwrap_err();
    assert!(
        sym_err.to_ascii_lowercase().contains("symlink"),
        "expected symlink rejection, got: {sym_err}"
    );
    assert_eq!(
        fs::read_to_string(&symlink_target_outside).unwrap(),
        "do-not-overwrite"
    );
    let _ = fs::remove_file(&symlink_path);

    // 6. Combined `apply` (binary archive + configOverrides + KEK secrets)
    let (pub_priv, pub_pub) = deterministic_keypair(42);
    let tar_bytes = make_tar_gz(dir, &[("hello.txt", b"v2-archive")]);
    let tar_digest = sha256_hex(&tar_bytes);
    let rel_sig = sign_release("eigos", "2.0.0", &tar_digest, &pub_priv, "pub-1");
    let adapter = write_echo_adapter(dir);

    let combined_dir = json!({
        "action": "apply",
        "kind": "solution",
        "product": "eigos",
        "productVersion": "2.0.0",
        "solution": "eigos",
        "solutionVersion": "2.0.0",
        "archiveDigest": tar_digest,
        "artifactPath": format!("/spoke/v1/artifacts/{tar_digest}.tar.gz"),
        "migrationMode": "online",
        "releaseSignature": rel_sig,
        "entityId": entity_id,
        "configOverrides": config_overrides,
        "configDigest": expected_cfg_digest,
        "secretRefs": [{ "name": "db_password", "version": 3 }],
        "secretDigests": expected_secret_digests_val,
        "effectiveConfigDigest": expected_eff_digest,
    });
    let comb_hb_counter = Arc::new(Mutex::new(0usize));
    let comb_c = Arc::clone(&comb_hb_counter);
    let tar_for_hub = tar_bytes.clone();
    let tar_digest_for_hub = tar_digest.clone();
    let kek_env_for_hub = kek_env.clone();
    let comb_hub = MockHttpServer::start(Box::new(move |req| {
        if req.method == "POST" && req.path == "/spoke/v1/heartbeat" {
            let mut c = comb_c.lock().unwrap();
            let idx = *c;
            *c += 1;
            if idx == 0 {
                return json_resp(200, json!({ "ok": true, "directive": combined_dir }));
            }
            return json_resp(
                200,
                json!({ "ok": true, "directive": { "action": "noop", "reason": "in_sync" } }),
            );
        }
        if req.method == "GET"
            && req.path == format!("/spoke/v1/artifacts/{tar_digest_for_hub}.tar.gz")
        {
            return MockRouteResponse {
                status: 200,
                content_type: "application/gzip".to_string(),
                body: tar_for_hub.clone(),
                delay_ms: 0,
            };
        }
        if req.method == "POST" && req.path == "/spoke/v1/secrets/resolve" {
            return json_resp(
                200,
                json!({
                    "format": SECRET_ENVELOPE_FORMAT,
                    "installationId": installation_id,
                    "entityId": entity_id,
                    "envelope": kek_env_for_hub,
                }),
            );
        }
        json_resp(404, json!({ "error": "not_found" }))
    }));

    let mut cfg_comb = cfg_no_key;
    cfg_comb.hub_url = comb_hub.url.clone();
    cfg_comb.adapter = Some(adapter.to_string_lossy().into_owned());
    cfg_comb.decryption_kek = Some(kek_hex.to_string());
    cfg_comb.publisher_public_keys = Some(PublisherKeys::SinglePem(pub_pub));
    cfg_comb.require_publisher_signature = true;

    let comb_res = reconcile_once(&client, &cfg_comb)
        .await
        .expect("combined apply with archive + config + KEK secrets succeeds");
    assert_eq!(comb_res["action"], "applied");
    assert_eq!(comb_res["postReport"]["actual"]["archiveDigest"], tar_digest);
    assert_eq!(
        comb_res["postReport"]["actual"]["configDigest"],
        expected_cfg_digest
    );
    assert_eq!(
        comb_res["postReport"]["actual"]["secretDigests"],
        expected_secret_digests_val
    );
    verify_report_with_node_fleet_report(&comb_res["postReport"], &spoke_pub);
}

#[tokio::test]
async fn multi_entity_cache_persists_across_noop_and_offline_heals_config_drift_with_windows_and_secret_drift() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (spoke_priv, _) = deterministic_keypair(51);
    let kek_hex = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
    let installation_id = "inst-offline-multi";

    let cfg_api = json!({ "port": 8080, "workers": 4 });
    let cfg_api_canonical = canonical_json(&cfg_api);
    let cfg_api_digest = sha256_hex(cfg_api_canonical.as_bytes());

    let cfg_worker = json!({ "concurrency": 16, "queue": "jobs" });
    let cfg_worker_canonical = canonical_json(&cfg_worker);
    let cfg_worker_digest = sha256_hex(cfg_worker_canonical.as_bytes());

    let sec_bundle = node_build_secret_envelopes(
        installation_id,
        "svc-api",
        &json!([{
            "name": "api_token",
            "version": 1,
            "value": "tok-super-secret-value"
        }]),
        kek_hex,
        "site-kek",
    );
    let api_sec_digests = sec_bundle["secretDigests"].clone();
    let api_kek_env = sec_bundle["kekEnvelope"].clone();
    let api_eff_digest = sha256_hex(
        canonical_json(&json!({
            "configOverrides": cfg_api,
            "secretDigests": api_sec_digests,
        }))
        .as_bytes(),
    );
    let worker_eff_digest = sha256_hex(
        canonical_json(&json!({
            "configOverrides": cfg_worker,
            "secretDigests": {},
        }))
        .as_bytes(),
    );

    let multi_directive = json!({
        "action": "apply_config",
        "product": "eigos",
        "entities": [
            {
                "entityId": "svc-api",
                "product": "eigos-api",
                "kind": "solution",
                "configOverrides": cfg_api,
                "configDigest": cfg_api_digest,
                "secretRefs": [{ "name": "api_token", "version": 1 }],
                "secretDigests": api_sec_digests,
                "effectiveConfigDigest": api_eff_digest,
            },
            {
                "entityId": "svc-worker",
                "product": "eigos-worker",
                "kind": "service",
                "configOverrides": cfg_worker,
                "configDigest": cfg_worker_digest,
                "effectiveConfigDigest": worker_eff_digest,
            }
        ]
    });

    let hb_counter = Arc::new(Mutex::new(0usize));
    let hb_c = Arc::clone(&hb_counter);
    let dir_for_hub = multi_directive.clone();
    let env_for_hub = api_kek_env.clone();
    let hub = MockHttpServer::start(Box::new(move |req| {
        if req.method == "POST" && req.path == "/spoke/v1/heartbeat" {
            let mut c = hb_c.lock().unwrap();
            let idx = *c;
            *c += 1;
            if idx == 0 {
                return json_resp(200, json!({ "ok": true, "directive": dir_for_hub }));
            }
            // Tick 2+ returns bare converged noop with NO entities array
            return json_resp(
                200,
                json!({ "ok": true, "directive": { "action": "noop", "reason": "in_sync" } }),
            );
        }
        if req.method == "POST" && req.path == "/spoke/v1/secrets/resolve" {
            return json_resp(
                200,
                json!({
                    "format": SECRET_ENVELOPE_FORMAT,
                    "installationId": installation_id,
                    "entityId": "svc-api",
                    "envelope": env_for_hub,
                }),
            );
        }
        json_resp(404, json!({ "error": "not_found" }))
    }));

    let config_dir = dir.join("config");
    let secrets_dir = dir.join("secrets");
    let receipt_path = dir.join("receipt.json");
    let cache_path = dir.join("desired-cache.json");
    let client = build_spoke_http_client().unwrap();

    let mut cfg = SpokeRuntimeConfig {
        hub_url: hub.url.clone(),
        installation_id: installation_id.to_string(),
        customer: "acme".to_string(),
        target: installation_id.to_string(),
        solution: Some("eigos".to_string()),
        receipt_file: Some(receipt_path.clone()),
        desired_state_cache_file: Some(cache_path.clone()),
        offline_reconcile: true,
        config_dir: Some(config_dir.clone()),
        secrets_dir: Some(secrets_dir.clone()),
        private_key_pem: spoke_priv,
        decryption_kek: Some(kek_hex.to_string()),
        ..SpokeRuntimeConfig::default()
    };

    // Online tick 1: applies multi-entity config + secrets
    let t1 = reconcile_once(&client, &cfg).await.unwrap();
    assert_eq!(t1["action"], "applied_config");
    assert_eq!(
        fs::read_to_string(config_dir.join("svc-api/config.json")).unwrap(),
        cfg_api_canonical
    );
    assert_eq!(
        fs::read_to_string(config_dir.join("svc-worker/config.json")).unwrap(),
        cfg_worker_canonical
    );

    // Online tick 2: Hub returns bare `noop` -> desired-state cache MUST preserve both entities!
    let t2 = reconcile_once(&client, &cfg).await.unwrap();
    assert_eq!(t2["action"], "noop");
    let cached_doc: Value = serde_json::from_str(&fs::read_to_string(&cache_path).unwrap()).unwrap();
    assert_eq!(cached_doc["entities"]["svc-api"]["configDigest"], cfg_api_digest);
    assert_eq!(
        cached_doc["entities"]["svc-worker"]["configDigest"],
        cfg_worker_digest
    );
    assert_eq!(
        cached_doc["entities"]["svc-api"]["secretDigests"],
        api_sec_digests
    );

    // Take Hub offline (503 Server Unavailable)
    let dead_hub = MockHttpServer::start(Box::new(|_req| {
        json_resp(503, json!({ "error": "hub_down" }))
    }));
    cfg.hub_url = dead_hub.url.clone();

    // Tamper svc-api/config.json and DELETE svc-worker/config.json!
    let api_cfg_path = config_dir.join("svc-api/config.json");
    let worker_cfg_path = config_dir.join("svc-worker/config.json");
    fs::write(&api_cfg_path, b"{\"tampered\":true}").unwrap();
    fs::remove_file(&worker_cfg_path).unwrap();

    // Test A: Active suppression window MUST defer offline config self-heal
    let now = Utc::now();
    cfg.suppression_windows = vec![json!({
        "id": "freeze-1",
        "scope": "global",
        "startsAt": (now - ChronoDuration::hours(1)).to_rfc3339(),
        "endsAt": (now + ChronoDuration::hours(1)).to_rfc3339(),
    })];
    let deferred_sw = reconcile_once(&client, &cfg).await.unwrap();
    assert_eq!(deferred_sw["action"], "offline_deferred");
    assert_eq!(deferred_sw["offline"], true);
    assert_eq!(deferred_sw["reason"], "suppression_window_active");
    assert!(!worker_cfg_path.exists(), "must not heal during suppression window");

    // Test B: Outside maintenanceWindow with enforceForAll=true MUST defer
    cfg.suppression_windows.clear();
    let other_day = (now.weekday().num_days_from_sunday() + 3) % 7;
    cfg.maintenance_window = Some(json!({
        "daysOfWeek": [other_day],
        "startHour": 2,
        "durationMinutes": 60,
        "enforceForAll": true,
    }));
    let deferred_mw = reconcile_once(&client, &cfg).await.unwrap();
    assert_eq!(deferred_mw["action"], "offline_deferred");
    assert_eq!(deferred_mw["reason"], "outside_maintenance_window");
    assert!(!worker_cfg_path.exists());

    // Test C: Outside maintenanceWindow with enforceForAll=false -> config defaults to online, so heals!
    cfg.maintenance_window = Some(json!({
        "daysOfWeek": [other_day],
        "startHour": 2,
        "durationMinutes": 60,
        "enforceForAll": false,
    }));
    let healed = reconcile_once(&client, &cfg).await.unwrap();
    assert_eq!(healed["action"], "offline_config_applied");
    assert_eq!(healed["offline"], true);
    let healed_list: Vec<&str> = healed["healedEntities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(healed_list.contains(&"svc-api"));
    assert!(healed_list.contains(&"svc-worker"));

    // Verify exact canonical bytes & 0600 permissions restored on disk!
    let restored_api = fs::read(&api_cfg_path).unwrap();
    assert_eq!(sha256_hex(&restored_api), cfg_api_digest);
    assert_eq!(fs::metadata(&api_cfg_path).unwrap().permissions().mode() & 0o777, 0o600);
    let restored_worker = fs::read(&worker_cfg_path).unwrap();
    assert_eq!(sha256_hex(&restored_worker), cfg_worker_digest);
    assert_eq!(
        fs::metadata(&worker_cfg_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Re-running offline reconcile when everything matches -> offline_noop
    let in_sync = reconcile_once(&client, &cfg).await.unwrap();
    assert_eq!(in_sync["action"], "offline_noop");

    // Test D: Corrupt secret file on disk while offline -> reports secretDrift truthfully without fabricating secrets!
    let api_tok_path = secrets_dir.join("svc-api/api_token");
    fs::write(&api_tok_path, b"corrupted-token").unwrap();
    let sec_drift_res = reconcile_once(&client, &cfg).await.unwrap();
    assert_eq!(sec_drift_res["action"], "offline_blocked");
    assert_eq!(sec_drift_res["reason"], "offline_secret_drift_requires_hub");
    let drift_arr = sec_drift_res["secretDrift"].as_array().unwrap();
    assert_eq!(drift_arr.len(), 1);
    assert_eq!(drift_arr[0]["entityId"], "svc-api");
    assert_eq!(drift_arr[0]["secretName"], "api_token");
    assert_eq!(drift_arr[0]["reason"], "digest_mismatch");
    // Spoke must NOT fabricate or alter the secret file offline
    assert_eq!(fs::read_to_string(&api_tok_path).unwrap(), "corrupted-token");
}

#[tokio::test]
async fn offline_reconcile_heals_both_archive_and_entity_config_drift_together() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (spoke_priv, _) = deterministic_keypair(61);
    let (pub_priv, pub_pub) = deterministic_keypair(62);
    let installation_id = "inst-offline-both";

    let tar_bytes = make_tar_gz(dir, &[("app.bin", b"release-v3")]);
    let tar_digest = sha256_hex(&tar_bytes);
    let rel_sig = sign_release("eigos", "3.0.0", &tar_digest, &pub_priv, "pub-1");

    let cache_dir = dir.join("archives");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join(format!("{tar_digest}.tar.gz")), &tar_bytes).unwrap();

    let cfg_obj = json!({ "mode": "strict", "replicas": 3 });
    let cfg_canonical = canonical_json(&cfg_obj);
    let cfg_digest = sha256_hex(cfg_canonical.as_bytes());

    let receipt_path = dir.join("receipt.json");
    let cache_path = dir.join("desired-cache.json");
    let config_dir = dir.join("config");

    // Pre-seed receipt with an OLD archive digest (drift on archive)
    fs::write(
        &receipt_path,
        serde_json::to_string(&json!({
            "solution": "eigos",
            "solutionVersion": "2.0.0",
            "digest": "0".repeat(64),
            "health": { "status": "healthy", "lastVerifiedAt": "2026-12-20T00:00:00.000Z" }
        }))
        .unwrap(),
    )
    .unwrap();

    // Pre-seed desired-state cache with BOTH archive directive AND cached entity config
    fs::write(
        &cache_path,
        serde_json::to_string(&json!({
            "cachedAt": "2026-12-20T00:00:00.000Z",
            "installationId": installation_id,
            "directive": {
                "action": "apply",
                "kind": "solution",
                "product": "eigos",
                "productVersion": "3.0.0",
                "solution": "eigos",
                "solutionVersion": "3.0.0",
                "archiveDigest": tar_digest,
                "migrationMode": "online",
                "releaseSignature": rel_sig,
            },
            "entities": {
                "eigos": {
                    "entityId": "eigos",
                    "product": "eigos",
                    "kind": "solution",
                    "archiveDigest": tar_digest,
                    "configOverrides": cfg_obj,
                    "configDigest": cfg_digest,
                    "migrationMode": "online",
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Leave <config_dir>/eigos/config.json missing (drift on config too!)
    let dead_hub = MockHttpServer::start(Box::new(|_req| {
        json_resp(503, json!({ "error": "hub_offline" }))
    }));

    // Verify offline adapter sees pre-healed config.json AND MDN_CONFIG_DIR/MDN_ENTITY_ID/MDN_CONFIG_DIGEST
    let env_capture_path = dir.join("offline-adapter-env.json");
    let custom_adapter = dir.join("verify-offline-adapter.sh");
    fs::write(
        &custom_adapter,
        format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
target=$2
digest=$3
test -n "${{MDN_CONFIG_DIR:-}}"
test "${{MDN_ENTITY_ID:-}}" = "eigos"
test "${{MDN_CONFIG_DIGEST:-}}" = "{cfg_digest}"
test -f "${{MDN_CONFIG_DIR}}/eigos/config.json"
printf '{{"configDir":"%s","entityId":"%s","configDigest":"%s","configExisted":true}}\n' \
  "${{MDN_CONFIG_DIR}}" "${{MDN_ENTITY_ID}}" "${{MDN_CONFIG_DIGEST}}" > "{capture}"
printf '{{"target":"%s","digest":"%s","installation":{{"solution":"eigos","solutionVersion":"3.0.0","digest":"%s"}}}}\n' \
  "$target" "$digest" "$digest"
"#,
            cfg_digest = cfg_digest,
            capture = env_capture_path.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&custom_adapter, fs::Permissions::from_mode(0o755)).unwrap();

    let cfg = SpokeRuntimeConfig {
        hub_url: dead_hub.url.clone(),
        installation_id: installation_id.to_string(),
        customer: "acme".to_string(),
        target: installation_id.to_string(),
        solution: Some("eigos".to_string()),
        adapter: Some(custom_adapter.to_string_lossy().into_owned()),
        receipt_file: Some(receipt_path.clone()),
        archive_cache_dir: Some(cache_dir),
        desired_state_cache_file: Some(cache_path),
        offline_reconcile: true,
        config_dir: Some(config_dir.clone()),
        private_key_pem: spoke_priv,
        publisher_public_keys: Some(PublisherKeys::SinglePem(pub_pub)),
        require_publisher_signature: true,
        ..SpokeRuntimeConfig::default()
    };

    let client = build_spoke_http_client().unwrap();
    let res = reconcile_once(&client, &cfg)
        .await
        .expect("combined offline archive + config self-heal succeeds");
    assert_eq!(res["action"], "offline_applied");
    assert_eq!(res["offline"], true);
    assert_eq!(res["healedEntities"], json!(["eigos"]));
    let captured_env: Value =
        serde_json::from_str(&fs::read_to_string(&env_capture_path).unwrap()).unwrap();
    assert_eq!(captured_env["entityId"], "eigos");
    assert_eq!(captured_env["configDigest"], cfg_digest);
    assert_eq!(captured_env["configExisted"], true);

    let cfg_path = config_dir.join("eigos/config.json");
    let cfg_bytes = fs::read(&cfg_path).unwrap();
    assert_eq!(sha256_hex(&cfg_bytes), cfg_digest);
    assert_eq!(fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777, 0o600);

    let saved: Value = serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    assert_eq!(saved["digest"], tar_digest);
    assert_eq!(saved["configDigest"], cfg_digest);
    assert_eq!(saved["entities"]["eigos"]["configDigest"], cfg_digest);
}
