use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Datelike, Timelike, Utc};
use futures_util::StreamExt;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};
use tokio::process::Command;
use tokio::sync::watch;

use crate::bundle_crypto::{
    decrypt_secret_envelope, derive_x25519_public_key_pem, is_sealed_bundle_bytes,
    unseal_bundle_bytes, DecryptedSecretItem, SEALED_BUNDLE_MAGIC, SECRET_ENVELOPE_FORMAT,
};
use crate::config::{
    extract_hot_package_digest, get_non_empty_str, prune_archive_cache, read_local_state,
    resolve_preserved_hot_package_digest, LocalState, SpokeRuntimeConfig, VerifiedTimestamp,
};
use crate::crypto::{
    assert_step_matches_release_signature_for_mode, build_fleet_report, canonical_json,
    default_migration_mode, extract_evolve_provenance, extract_oci_image_digest, format_millis_utc,
    is_hot_small_package_kind, is_sha256_hex, is_valid_id, is_valid_oci_image, parse_iso_millis,
    sha256_hex, sign_artifact_headers, sign_request_headers, validate_evolve_provenance,
    validate_health_metrics, verify_ed25519_base64, verify_release_attestation, FleetReportInput,
    PublisherKeys, RolloutStepSpec,
};
use crate::probes::{
    collect_slo_metrics, effective_metrics_url, is_transient_reqwest_error,
    kill_child_process_group, run_configured_probes,
};

const PREPARED_UNLOCK_FENCE: &str = "foundry_recovery_hold: PREPARED_UNLOCK_AWAITING_TICK";

static WORKDIR_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn build_spoke_http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .build()
}

fn spoke_tar_command() -> std::process::Command {
    let mut command = std::process::Command::new("tar");
    command.env_remove("MDN_PREPARED_RECOVERY").env_remove("MDN_PREPARED_FORWARD");
    command
}

async fn verify_file_sha256(path: &Path, expected_hex: &str) -> bool {
    let Ok(mut file) = tokio::fs::File::open(path).await else {
        return false;
    };
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return false,
        }
    }
    hex::encode(hasher.finalize()) == expected_hex
}

#[derive(Clone)]
struct MonotonicClock {
    last_ms: Arc<Mutex<i64>>,
}

impl MonotonicClock {
    fn new(initial_ms: i64) -> Self {
        Self {
            last_ms: Arc::new(Mutex::new(initial_ms)),
        }
    }

    fn current_iso(&self) -> String {
        let now_ms = Utc::now().timestamp_millis();
        self.advance_at_least(now_ms)
    }

    fn advance_at_least(&self, candidate_ms: i64) -> String {
        let mut guard = self.last_ms.lock().unwrap_or_else(|e| e.into_inner());
        let next = (*guard + 1).max(candidate_ms);
        *guard = next;
        format_millis_utc(next)
    }
}

pub(crate) struct TempWorkDir {
    pub(crate) path: PathBuf,
}

impl TempWorkDir {
    pub(crate) fn create() -> Result<Self, String> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let ts = Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let seq = WORKDIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("mdn-apollo-spoke-rs-{pid}-{ts}-{seq}"));
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(&path)
            .map_err(|e| format!("Failed creating temp workdir '{}': {e}", path.display()))?;
        Ok(Self { path })
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn ensure_dir_secure(dir: &Path, mode: u32) -> Result<(), String> {
    if !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(mode);
        builder
            .create(dir)
            .map_err(|e| format!("Failed creating directory '{}': {e}", dir.display()))?;
    }
    Ok(())
}

pub(crate) fn write_bytes_atomic_0600(
    path: &Path,
    bytes: &[u8],
    parent_mode: u32,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir_secure(parent, parent_mode)?;
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing atomic write to symlink target: '{}'",
                path.display()
            ));
        }
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp_name = format!(
        ".tmp.{file_name}.{}.{}",
        std::process::id(),
        WORKDIR_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("Failed opening temp file '{}': {e}", tmp_path.display()))?;
        use std::io::Write;
        if let Err(e) = f.write_all(bytes) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed writing temp file '{}': {e}", tmp_path.display()));
        }
        if let Err(e) = f.sync_all() {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed syncing temp file '{}': {e}", tmp_path.display()));
        }
    }
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed renaming '{}' to '{}': {e}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

pub(crate) fn write_json_atomic_0600(path: &Path, val: &Value) -> Result<(), String> {
    let rendered = format!(
        "{}\n",
        serde_json::to_string_pretty(val).map_err(|e| e.to_string())?
    );
    write_bytes_atomic_0600(path, rendered.as_bytes(), 0o755)
}

fn read_existing_receipt_map(path: &Path) -> Map<String, Value> {
    if !path.exists() {
        return Map::new();
    }
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

pub(crate) async fn spoke_post_json(
    client: &reqwest::Client,
    url: &str,
    body: &Value,
) -> Result<(u16, Value), String> {
    let payload_str = serde_json::to_string(body).map_err(|e| e.to_string())?;
    let send_once = || async {
        let resp = client
            .post(url)
            .header("content-type", "application/json")
            .header("connection", "close")
            .body(payload_str.clone())
            .send()
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        let val = serde_json::from_str::<Value>(&text)
            .unwrap_or_else(|_| json!({ "error": text }));
        Ok::<(u16, Value), reqwest::Error>((status, val))
    };

    match send_once().await {
        Ok(r) => Ok(r),
        Err(err) if is_transient_reqwest_error(&err) => {
            send_once().await.map_err(|e| e.to_string())
        }
        Err(err) => Err(err.to_string()),
    }
}

async fn spoke_post_signed_json(
    client: &reqwest::Client,
    url: &str,
    raw_body: &str,
    auth_headers: &[(String, String); 3],
) -> Result<(u16, Value), String> {
    let body_owned = raw_body.to_string();
    let send_once = || async {
        let mut req = client
            .post(url)
            .header("content-type", "application/json")
            .header("connection", "close");
        for (k, v) in auth_headers {
            req = req.header(k.as_str(), v.as_str());
        }
        let resp = req.body(body_owned.clone()).send().await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        let val = serde_json::from_str::<Value>(&text)
            .unwrap_or_else(|_| json!({ "error": text }));
        Ok::<(u16, Value), reqwest::Error>((status, val))
    };

    match send_once().await {
        Ok(r) => Ok(r),
        Err(err) if is_transient_reqwest_error(&err) => {
            send_once().await.map_err(|e| e.to_string())
        }
        Err(err) => Err(err.to_string()),
    }
}

fn is_safe_secret_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 || s == "." || s == ".." || s == ".secret-digests.json" {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'-'))
}

fn validate_safe_entity_id(entity_id: &str) -> Result<&str, String> {
    if !is_valid_id(entity_id)
        || entity_id == "."
        || entity_id == ".."
        || entity_id.contains('/')
        || entity_id.contains('\\')
        || entity_id.contains('\0')
    {
        return Err(format!("Invalid entityId: {entity_id}"));
    }
    Ok(entity_id)
}

fn resolve_config_dir(config: &SpokeRuntimeConfig) -> Option<PathBuf> {
    if let Some(ref d) = config.config_dir {
        if !d.as_os_str().is_empty() {
            return Some(d.clone());
        }
    }
    config
        .receipt_file
        .as_ref()
        .and_then(|r| r.parent())
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("config"))
}

fn resolve_secrets_dir(config: &SpokeRuntimeConfig) -> Option<PathBuf> {
    if let Some(ref d) = config.secrets_dir {
        if !d.as_os_str().is_empty() {
            return Some(d.clone());
        }
    }
    config
        .receipt_file
        .as_ref()
        .and_then(|r| r.parent())
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("secrets"))
}

fn sanitize_secret_digests_map(raw: Option<&Value>) -> Option<Map<String, Value>> {
    let obj = raw?.as_object()?;
    let mut out = Map::new();
    for (k, v) in obj {
        if !k.trim().is_empty() && k.len() <= 128 {
            if let Some(s) = v.as_str().filter(|s| is_sha256_hex(s)) {
                out.insert(k.clone(), Value::String(s.to_string()));
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn secret_digests_value_to_btree(raw: Option<&Value>) -> Option<BTreeMap<String, String>> {
    let map = sanitize_secret_digests_map(raw)?;
    let mut out = BTreeMap::new();
    for (k, v) in map {
        if let Some(s) = v.as_str() {
            out.insert(k, s.to_string());
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn btree_to_secret_digests_value(map: &BTreeMap<String, String>) -> Option<Value> {
    if map.is_empty() {
        return None;
    }
    let mut out = Map::new();
    for (k, v) in map {
        out.insert(k.clone(), Value::String(v.clone()));
    }
    Some(Value::Object(out))
}

fn sanitize_entity_record_for_persistence(raw: &Value) -> Option<Value> {
    let obj = raw.as_object()?;
    let mut out = Map::new();
    if let Some(p) = get_non_empty_str(obj, "product") {
        out.insert("product".to_string(), Value::String(p));
    }
    if let Some(k) = get_non_empty_str(obj, "kind") {
        out.insert("kind".to_string(), Value::String(k));
    }
    if let Some(ad) = obj.get("archiveDigest").and_then(Value::as_str).filter(|s| is_sha256_hex(s)) {
        out.insert("archiveDigest".to_string(), Value::String(ad.to_string()));
    }
    if let Some(cd) = obj.get("configDigest").and_then(Value::as_str).filter(|s| is_sha256_hex(s)) {
        out.insert("configDigest".to_string(), Value::String(cd.to_string()));
    }
    if let Some(ecd) = obj
        .get("effectiveConfigDigest")
        .and_then(Value::as_str)
        .filter(|s| is_sha256_hex(s))
    {
        out.insert("effectiveConfigDigest".to_string(), Value::String(ecd.to_string()));
    }
    if let Some(sd) = sanitize_secret_digests_map(obj.get("secretDigests")) {
        out.insert("secretDigests".to_string(), Value::Object(sd));
    }
    if let Some(st) = get_non_empty_str(obj, "status") {
        out.insert("status".to_string(), Value::String(st));
    }
    if out.is_empty() {
        None
    } else {
        Some(Value::Object(out))
    }
}

fn sanitize_entities_map_for_persistence(raw: Option<&Value>) -> Option<Map<String, Value>> {
    let obj = raw?.as_object()?;
    let mut out = Map::new();
    for (eid, ent) in obj {
        if validate_safe_entity_id(eid).is_err() {
            continue;
        }
        if let Some(clean) = sanitize_entity_record_for_persistence(ent) {
            out.insert(eid.clone(), clean);
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn compute_config_digest(config_overrides: &Value) -> String {
    sha256_hex(canonical_json(config_overrides).as_bytes())
}

fn compute_effective_config_digest(
    config_overrides: Option<&Value>,
    secret_digests: Option<&BTreeMap<String, String>>,
) -> Option<String> {
    let has_config = config_overrides.is_some_and(|v| !v.is_null());
    let has_secrets = secret_digests.is_some_and(|m| !m.is_empty());
    if !has_config && !has_secrets {
        return None;
    }
    let mut sd_map = Map::new();
    if let Some(sd) = secret_digests {
        for (k, v) in sd {
            sd_map.insert(k.clone(), Value::String(v.clone()));
        }
    }
    let payload = json!({
        "configOverrides": if has_config {
            config_overrides.cloned().unwrap_or(Value::Null)
        } else {
            Value::Null
        },
        "secretDigests": Value::Object(sd_map),
    });
    Some(sha256_hex(canonical_json(&payload).as_bytes()))
}

fn ensure_root_no_symlink(base_dir: &Path, create_if_missing: bool) -> Result<PathBuf, String> {
    if let Ok(meta) = fs::symlink_metadata(base_dir) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing symlink materialization root directory: '{}'",
                base_dir.display()
            ));
        }
    } else if create_if_missing {
        ensure_dir_secure(base_dir, 0o700)?;
    }
    fs::canonicalize(base_dir)
        .map_err(|e| format!("Failed resolving materialization root '{}': {e}", base_dir.display()))
}

fn check_relative_components_safe(rel: &Path) -> Result<Vec<String>, String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let s = os
                    .to_str()
                    .ok_or_else(|| "Refusing non-UTF-8 path component".to_string())?;
                if s.is_empty() || s == "." || s == ".." || s.contains('\0') || s.contains('\\') {
                    return Err("Refusing unsafe path component".to_string());
                }
                parts.push(s.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("Refusing path traversal outside materialization directory".to_string());
            }
        }
    }
    if parts.is_empty() {
        return Err("Refusing empty materialization target path".to_string());
    }
    Ok(parts)
}

fn ensure_safe_path_under_root(
    root_canon: &Path,
    rel_parts: &[String],
    create_parents: bool,
) -> Result<(PathBuf, PathBuf), String> {
    let mut cur = root_canon.to_path_buf();
    let mut rel_accum = PathBuf::new();
    for (idx, part) in rel_parts.iter().enumerate() {
        cur.push(part);
        rel_accum.push(part);
        let is_last = idx + 1 == rel_parts.len();
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing symlink component inside materialization directory: '{}'",
                    cur.display()
                ));
            }
        } else if !is_last && create_parents {
            ensure_dir_secure(&cur, 0o700)?;
        }
    }
    if create_parents {
        if let Some(parent) = cur.parent() {
            let canon_parent = fs::canonicalize(parent).map_err(|e| {
                format!("Failed verifying parent directory '{}': {e}", parent.display())
            })?;
            if !canon_parent.starts_with(root_canon) {
                return Err(format!(
                    "Refusing path traversal outside '{}'",
                    root_canon.display()
                ));
            }
        }
    }
    Ok((cur, rel_accum))
}

fn resolve_secret_mount_path(
    secrets_dir: &Path,
    entity_id: &str,
    secret: &DecryptedSecretItem,
    create_parents: bool,
) -> Result<(PathBuf, String), String> {
    validate_safe_entity_id(entity_id)?;
    if !is_safe_secret_name(&secret.name) {
        return Err(format!("Invalid secret name: {}", secret.name));
    }
    let root_canon = ensure_root_no_symlink(secrets_dir, create_parents)?;
    let rel_parts = match secret.mount_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => vec![entity_id.to_string(), secret.name.clone()],
        Some(mp) => {
            if mp.contains('\0') || mp.contains('\\') {
                return Err(format!(
                    "Refusing path traversal in mountPath for secret {}",
                    secret.name
                ));
            }
            let mp_path = Path::new(mp);
            if mp_path.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err(format!(
                    "Refusing path traversal in mountPath for secret {}",
                    secret.name
                ));
            }
            if mp_path.is_absolute() {
                let entity_canon = root_canon.join(entity_id);
                let entity_raw = secrets_dir.join(entity_id);
                let stripped = mp_path
                    .strip_prefix(&entity_canon)
                    .or_else(|_| mp_path.strip_prefix(&entity_raw))
                    .map_err(|_| {
                        format!(
                            "Refusing path traversal outside entity secrets directory for secret {}",
                            secret.name
                        )
                    })?;
                let mut parts = vec![entity_id.to_string()];
                parts.extend(check_relative_components_safe(stripped)?);
                parts
            } else {
                let mut parts = vec![entity_id.to_string()];
                parts.extend(check_relative_components_safe(mp_path)?);
                parts
            }
        }
    };
    if rel_parts.len() < 2
        || rel_parts[0] != entity_id
        || rel_parts.last().map(String::as_str) == Some(".secret-digests.json")
    {
        return Err("Refusing secret path outside entity directory or overwriting .secret-digests.json".to_string());
    }
    let (abs_path, rel_path) = ensure_safe_path_under_root(&root_canon, &rel_parts, create_parents)?;
    Ok((abs_path, rel_path.to_string_lossy().into_owned()))
}

fn materialize_entity_config(
    config_dir: &Path,
    entity_id: &str,
    config_overrides: &Value,
    expected_config_digest: Option<&str>,
) -> Result<(PathBuf, String), String> {
    validate_safe_entity_id(entity_id)?;
    let canonical_str = canonical_json(config_overrides);
    let computed_digest = sha256_hex(canonical_str.as_bytes());
    if let Some(exp) = expected_config_digest {
        if !is_sha256_hex(exp) || computed_digest != exp {
            return Err(format!(
                "Config digest mismatch for entity \"{entity_id}\": expected {exp}, computed {computed_digest}"
            ));
        }
    }
    let root_canon = ensure_root_no_symlink(config_dir, true)?;
    let (config_path, _) = ensure_safe_path_under_root(
        &root_canon,
        &[entity_id.to_string(), "config.json".to_string()],
        true,
    )?;
    write_bytes_atomic_0600(&config_path, canonical_str.as_bytes(), 0o700)?;
    let verified_bytes = fs::read(&config_path)
        .map_err(|e| format!("Failed verifying materialized config '{}': {e}", config_path.display()))?;
    let verified_sha = sha256_hex(&verified_bytes);
    if verified_sha != computed_digest {
        return Err(format!(
            "Materialized config verification mismatch for entity \"{entity_id}\""
        ));
    }
    let (meta_path, _) = ensure_safe_path_under_root(
        &root_canon,
        &[entity_id.to_string(), ".config-meta.json".to_string()],
        true,
    )?;
    let meta_json = json!({
        "entityId": entity_id,
        "configDigest": computed_digest,
    });
    let meta_str = format!(
        "{}\n",
        serde_json::to_string_pretty(&meta_json).map_err(|e| e.to_string())?
    );
    write_bytes_atomic_0600(&meta_path, meta_str.as_bytes(), 0o700)?;
    Ok((config_path, computed_digest))
}

fn materialize_entity_secrets(
    secrets_dir: &Path,
    entity_id: &str,
    secrets: &[DecryptedSecretItem],
) -> Result<BTreeMap<String, String>, String> {
    validate_safe_entity_id(entity_id)?;
    let root_canon = ensure_root_no_symlink(secrets_dir, true)?;
    let mut secret_digests = BTreeMap::new();
    let mut relative_files = Map::new();

    for secret in secrets {
        let (target_path, rel_path) =
            resolve_secret_mount_path(secrets_dir, entity_id, secret, true)?;
        let mut val_buf = secret.value.as_bytes().to_vec();
        let write_res = write_bytes_atomic_0600(&target_path, &val_buf, 0o700);
        val_buf.fill(0);
        write_res?;
        secret_digests.insert(secret.name.clone(), secret.digest.clone());
        relative_files.insert(secret.name.clone(), Value::String(rel_path));
    }

    let (manifest_path, _) = ensure_safe_path_under_root(
        &root_canon,
        &[entity_id.to_string(), ".secret-digests.json".to_string()],
        true,
    )?;
    let mut digests_json = Map::new();
    for (k, v) in &secret_digests {
        digests_json.insert(k.clone(), Value::String(v.clone()));
    }
    let manifest_val = json!({
        "entityId": entity_id,
        "secretDigests": Value::Object(digests_json),
        "files": Value::Object(relative_files),
    });
    let manifest_str = format!(
        "{}\n",
        serde_json::to_string_pretty(&manifest_val).map_err(|e| e.to_string())?
    );
    write_bytes_atomic_0600(&manifest_path, manifest_str.as_bytes(), 0o700)?;
    Ok(secret_digests)
}

#[derive(Debug, Clone)]
struct DirectiveEntitySpec {
    entity_id: String,
    product: Option<String>,
    kind: Option<String>,
    archive_digest: Option<String>,
    config_overrides: Option<Value>,
    config_digest: Option<String>,
    secret_refs: Option<Vec<Value>>,
    secret_digests: Option<BTreeMap<String, String>>,
    effective_config_digest: Option<String>,
    migration_mode: Option<String>,
}

fn extract_directive_entity_specs(
    directive_obj: &Map<String, Value>,
    state: Option<&LocalState>,
) -> Vec<DirectiveEntitySpec> {
    let mut order: Vec<String> = Vec::new();
    let mut by_id: BTreeMap<String, DirectiveEntitySpec> = BTreeMap::new();

    let mut upsert = |raw: &Map<String, Value>| {
        let Some(eid) = get_non_empty_str(raw, "entityId")
            .filter(|s| validate_safe_entity_id(s).is_ok())
        else {
            return;
        };
        let prev = by_id.get(&eid).cloned();
        let config_overrides = raw
            .get("configOverrides")
            .filter(|v| !v.is_null())
            .cloned()
            .or_else(|| prev.as_ref().and_then(|p| p.config_overrides.clone()));
        let config_digest = raw
            .get("configDigest")
            .and_then(Value::as_str)
            .filter(|s| is_sha256_hex(s))
            .map(String::from)
            .or_else(|| config_overrides.as_ref().map(compute_config_digest))
            .or_else(|| prev.as_ref().and_then(|p| p.config_digest.clone()));
        let secret_refs = raw
            .get("secretRefs")
            .and_then(Value::as_array)
            .cloned()
            .or_else(|| prev.as_ref().and_then(|p| p.secret_refs.clone()));
        let secret_digests = secret_digests_value_to_btree(raw.get("secretDigests"))
            .or_else(|| prev.as_ref().and_then(|p| p.secret_digests.clone()));
        let effective_config_digest = raw
            .get("effectiveConfigDigest")
            .and_then(Value::as_str)
            .filter(|s| is_sha256_hex(s))
            .map(String::from)
            .or_else(|| prev.as_ref().and_then(|p| p.effective_config_digest.clone()))
            .or_else(|| {
                compute_effective_config_digest(config_overrides.as_ref(), secret_digests.as_ref())
            });
        let product = get_non_empty_str(raw, "product")
            .or_else(|| get_non_empty_str(raw, "solution"))
            .or_else(|| prev.as_ref().and_then(|p| p.product.clone()));
        let kind = get_non_empty_str(raw, "kind")
            .or_else(|| prev.as_ref().and_then(|p| p.kind.clone()));
        let archive_digest = raw
            .get("archiveDigest")
            .or_else(|| raw.get("desiredDigest"))
            .and_then(Value::as_str)
            .filter(|s| is_sha256_hex(s))
            .map(String::from)
            .or_else(|| prev.as_ref().and_then(|p| p.archive_digest.clone()));
        let migration_mode = get_non_empty_str(raw, "migrationMode")
            .or_else(|| prev.as_ref().and_then(|p| p.migration_mode.clone()));

        if !by_id.contains_key(&eid) {
            order.push(eid.clone());
        }
        by_id.insert(
            eid.clone(),
            DirectiveEntitySpec {
                entity_id: eid,
                product,
                kind,
                archive_digest,
                config_overrides,
                config_digest,
                secret_refs,
                secret_digests,
                effective_config_digest,
                migration_mode,
            },
        );
    };

    let has_entity_list = directive_obj
        .get("entities")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
        || directive_obj
            .get("entities")
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty());

    let action = directive_obj.get("action").and_then(Value::as_str).unwrap_or("");
    let top_has_explicit_config_or_secret = directive_obj
        .get("configOverrides")
        .is_some_and(|v| !v.is_null())
        || directive_obj
            .get("configDigest")
            .and_then(Value::as_str)
            .is_some_and(is_sha256_hex)
        || directive_obj
            .get("secretRefs")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
        || sanitize_secret_digests_map(directive_obj.get("secretDigests")).is_some()
        || directive_obj
            .get("effectiveConfigDigest")
            .and_then(Value::as_str)
            .is_some_and(is_sha256_hex);

    let explicit_top_id = get_non_empty_str(directive_obj, "entityId")
        .or_else(|| get_non_empty_str(directive_obj, "product"))
        .or_else(|| get_non_empty_str(directive_obj, "solution"))
        .or_else(|| state.map(|s| s.solution.clone()).filter(|s| !s.trim().is_empty()));

    if (top_has_explicit_config_or_secret && (explicit_top_id.is_some() || !has_entity_list))
        || (action == "apply_config" && !has_entity_list)
    {
        let mut top_map = Map::new();
        let eid = explicit_top_id.unwrap_or_else(|| "primary".to_string());
        top_map.insert("entityId".to_string(), Value::String(eid));
        if let Some(p) = get_non_empty_str(directive_obj, "product")
            .or_else(|| get_non_empty_str(directive_obj, "solution"))
            .or_else(|| state.map(|s| s.solution.clone()).filter(|s| !s.trim().is_empty()))
        {
            top_map.insert("product".to_string(), Value::String(p));
        }
        let kind = get_non_empty_str(directive_obj, "kind").unwrap_or_else(|| "solution".to_string());
        top_map.insert("kind".to_string(), Value::String(kind));
        if let Some(ad) = directive_obj
            .get("archiveDigest")
            .and_then(Value::as_str)
            .filter(|s| is_sha256_hex(s))
            .map(String::from)
            .or_else(|| state.and_then(|s| s.archive_digest.clone()))
        {
            top_map.insert("archiveDigest".to_string(), Value::String(ad));
        }
        if let Some(v) = directive_obj.get("configOverrides") {
            top_map.insert("configOverrides".to_string(), v.clone());
        }
        if let Some(v) = directive_obj.get("configDigest") {
            top_map.insert("configDigest".to_string(), v.clone());
        }
        if let Some(v) = directive_obj.get("secretRefs") {
            top_map.insert("secretRefs".to_string(), v.clone());
        }
        if let Some(v) = directive_obj.get("secretDigests") {
            top_map.insert("secretDigests".to_string(), v.clone());
        }
        if let Some(v) = directive_obj.get("effectiveConfigDigest") {
            top_map.insert("effectiveConfigDigest".to_string(), v.clone());
        }
        let mig = get_non_empty_str(directive_obj, "migrationMode")
            .unwrap_or_else(|| "online".to_string());
        top_map.insert("migrationMode".to_string(), Value::String(mig));
        upsert(&top_map);
    }

    if let Some(entities_arr) = directive_obj.get("entities").and_then(Value::as_array) {
        for item in entities_arr {
            if let Some(obj) = item.as_object() {
                upsert(obj);
            }
        }
    } else if let Some(entities_obj) = directive_obj.get("entities").and_then(Value::as_object) {
        for (eid, item) in entities_obj {
            if let Some(obj) = item.as_object() {
                let mut cloned = obj.clone();
                if !cloned.contains_key("entityId") {
                    cloned.insert("entityId".to_string(), Value::String(eid.clone()));
                }
                upsert(&cloned);
            }
        }
    }

    order
        .into_iter()
        .filter_map(|id| by_id.remove(&id))
        .collect()
}

fn is_authorized_for_entity_cache(directive_obj: &Map<String, Value>) -> bool {
    let action = directive_obj.get("action").and_then(Value::as_str).unwrap_or("");
    if matches!(action, "apply" | "apply_config" | "apply_plan") {
        return true;
    }
    action == "noop"
        && directive_obj.get("reason").and_then(Value::as_str) != Some("unhealthy_on_desired_digest")
}

fn scope_directive_entity_specs(
    directive_obj: &Map<String, Value>,
    specs: Vec<DirectiveEntitySpec>,
) -> Vec<DirectiveEntitySpec> {
    let action = directive_obj.get("action").and_then(Value::as_str).unwrap_or("");
    if matches!(action, "apply_config" | "apply") {
        if let Some(explicit_eid) = get_non_empty_str(directive_obj, "entityId") {
            return specs
                .into_iter()
                .filter(|s| s.entity_id == explicit_eid)
                .collect();
        }
    }
    if action == "apply_plan" {
        if let Some(steps) = directive_obj
            .get("steps")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
        {
            let mut step_eids: BTreeSet<String> = BTreeSet::new();
            let mut step_products: BTreeSet<String> = BTreeSet::new();
            for st in steps {
                if let Some(st_obj) = st.as_object() {
                    if let Some(eid) = get_non_empty_str(st_obj, "entityId") {
                        step_eids.insert(eid);
                    }
                    if let Some(prod) = get_non_empty_str(st_obj, "product")
                        .or_else(|| get_non_empty_str(st_obj, "solution"))
                    {
                        step_products.insert(prod);
                    }
                }
            }
            return specs
                .into_iter()
                .filter(|s| {
                    step_eids.contains(&s.entity_id)
                        || step_products.contains(&s.entity_id)
                        || s.product
                            .as_ref()
                            .is_some_and(|p| step_products.contains(p))
                })
                .collect();
        }
    }
    specs
}

struct MaterializedEntityResult {
    entity_id: String,
    product: Option<String>,
    kind: Option<String>,
    archive_digest: Option<String>,
    config_digest: Option<String>,
    secret_digests: Option<BTreeMap<String, String>>,
    effective_config_digest: Option<String>,
}

#[allow(clippy::too_many_arguments)]
async fn resolve_and_materialize_entity(
    client: &reqwest::Client,
    base_url: &str,
    config: &SpokeRuntimeConfig,
    entity: &DirectiveEntitySpec,
    secrets_resolve_path: &str,
    clock: &MonotonicClock,
) -> Result<MaterializedEntityResult, String> {
    let entity_id = validate_safe_entity_id(&entity.entity_id)?;
    let has_config = entity.config_overrides.as_ref().is_some_and(|v| !v.is_null());
    let has_secret_refs = entity.secret_refs.as_ref().is_some_and(|a| !a.is_empty());
    let has_secret_digests = entity.secret_digests.as_ref().is_some_and(|m| !m.is_empty());
    let needs_secrets = has_secret_refs || has_secret_digests;

    let mut materialized_config_digest = entity.config_digest.clone();
    if let Some(ref overrides) = entity.config_overrides.as_ref().filter(|v| !v.is_null()) {
        let config_dir = resolve_config_dir(config).ok_or_else(|| {
            format!(
                "Cannot materialize config for entity \"{entity_id}\": configDir or receiptFile must be configured"
            )
        })?;
        let (_cfg_path, digest) = materialize_entity_config(
            &config_dir,
            entity_id,
            overrides,
            entity.config_digest.as_deref(),
        )?;
        materialized_config_digest = Some(digest);
    }

    let mut materialized_secret_digests: Option<BTreeMap<String, String>> = None;
    if needs_secrets {
        let has_priv = config
            .decryption_private_key_pem
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_kek = config
            .decryption_kek
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if !has_priv && !has_kek {
            return Err(format!(
                "Refusing secret resolution for entity \"{entity_id}\": no Spoke decryption key or KEK configured"
            ));
        }
        let secrets_dir = resolve_secrets_dir(config).ok_or_else(|| {
            format!(
                "Cannot materialize secrets for entity \"{entity_id}\": secretsDir or receiptFile must be configured"
            )
        })?;
        let resolve_path = if secrets_resolve_path.trim().is_empty() {
            "/spoke/v1/secrets/resolve"
        } else {
            secrets_resolve_path.trim()
        };
        if !resolve_path.starts_with('/')
            || resolve_path.starts_with("//")
            || resolve_path.contains("..")
            || resolve_path.contains("://")
        {
            return Err(format!("Refusing invalid secretsResolvePath: {resolve_path}"));
        }

        let mut req_body = Map::new();
        req_body.insert("entityId".to_string(), Value::String(entity_id.to_string()));
        if let Some(ref refs) = entity.secret_refs {
            if !refs.is_empty() {
                req_body.insert("secretRefs".to_string(), Value::Array(refs.clone()));
            }
        }
        if let Some(rid) = config
            .decryption_recipient_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            req_body.insert("recipientId".to_string(), Value::String(rid.to_string()));
        }
        if let Some(priv_pem) = config
            .decryption_private_key_pem
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let pub_pem = derive_x25519_public_key_pem(priv_pem)?;
            req_body.insert(
                "recipientPublicKeyPem".to_string(),
                Value::String(pub_pem),
            );
        }

        let raw_body =
            serde_json::to_string(&Value::Object(req_body)).map_err(|e| e.to_string())?;
        let timestamp = clock.current_iso();
        let headers = sign_request_headers(
            &config.installation_id,
            raw_body.as_bytes(),
            &config.private_key_pem,
            &timestamp,
        )?;
        let url = format!("{base_url}{resolve_path}");
        let (status, resp_body) =
            spoke_post_signed_json(client, &url, &raw_body, &headers).await?;
        if !(200..300).contains(&status) {
            let err_msg = resp_body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            return Err(format!(
                "Hub secret resolution failed ({status}): {err_msg}"
            ));
        }

        let envelope = resp_body
            .get("envelope")
            .filter(|v| v.is_object())
            .or_else(|| {
                if resp_body.get("format").and_then(Value::as_str) == Some(SECRET_ENVELOPE_FORMAT) {
                    Some(&resp_body)
                } else {
                    None
                }
            })
            .ok_or_else(|| {
                format!(
                    "Hub secret resolution response missing {SECRET_ENVELOPE_FORMAT} envelope"
                )
            })?;

        let combined_expected = entity
            .secret_digests
            .clone()
            .or_else(|| secret_digests_value_to_btree(resp_body.get("secretDigests")));
        let decrypted = decrypt_secret_envelope(
            envelope,
            &config.installation_id,
            entity_id,
            config.decryption_private_key_pem.as_deref(),
            config.decryption_kek.as_deref(),
            combined_expected.as_ref(),
        )?;
        let mat_digests = materialize_entity_secrets(&secrets_dir, entity_id, &decrypted.secrets)?;
        if !mat_digests.is_empty() {
            materialized_secret_digests = Some(mat_digests);
        }
    }

    let computed_effective = compute_effective_config_digest(
        if has_config {
            entity.config_overrides.as_ref()
        } else {
            None
        },
        materialized_secret_digests.as_ref(),
    );
    if let (Some(ref exp), Some(ref comp)) = (&entity.effective_config_digest, &computed_effective)
    {
        if exp != comp {
            return Err(format!(
                "Effective config digest mismatch for entity \"{entity_id}\": expected {exp}, computed {comp}"
            ));
        }
    }
    let effective_config_digest = computed_effective.or_else(|| entity.effective_config_digest.clone());

    Ok(MaterializedEntityResult {
        entity_id: entity_id.to_string(),
        product: entity.product.clone(),
        kind: entity.kind.clone(),
        archive_digest: entity.archive_digest.clone(),
        config_digest: materialized_config_digest,
        secret_digests: materialized_secret_digests,
        effective_config_digest,
    })
}

struct DriftedConfigItem {
    entity_id: String,
    expected_digest: String,
    reason: String,
    config_overrides: Value,
    migration_mode: String,
    entity: Map<String, Value>,
}

fn inspect_offline_entity_drift(
    cached_entities: Option<&Map<String, Value>>,
    config_dir: Option<&Path>,
    secrets_dir: Option<&Path>,
) -> (Vec<DriftedConfigItem>, Vec<Value>) {
    let mut drifted_configs = Vec::new();
    let mut secret_drift = Vec::new();
    let Some(entities_map) = cached_entities else {
        return (drifted_configs, secret_drift);
    };

    for (eid, ent_val) in entities_map {
        if validate_safe_entity_id(eid).is_err() {
            continue;
        }
        let Some(ent_obj) = ent_val.as_object() else {
            continue;
        };

        if let Some(cfg_dir) = config_dir {
            if let Some(overrides) = ent_obj.get("configOverrides").filter(|v| !v.is_null()) {
                let expected_digest = ent_obj
                    .get("configDigest")
                    .and_then(Value::as_str)
                    .filter(|s| is_sha256_hex(s))
                    .map(String::from)
                    .unwrap_or_else(|| compute_config_digest(overrides));
                let migration_mode = get_non_empty_str(ent_obj, "migrationMode")
                    .unwrap_or_else(|| "online".to_string());
                let cfg_path = cfg_dir.join(eid).join("config.json");
                let actual_digest = if cfg_path.exists() {
                    fs::symlink_metadata(&cfg_path)
                        .ok()
                        .filter(|m| !m.file_type().is_symlink())
                        .and_then(|_| fs::read(&cfg_path).ok())
                        .map(|bytes| sha256_hex(&bytes))
                } else {
                    None
                };
                if actual_digest.as_deref() != Some(expected_digest.as_str()) {
                    let reason = if cfg_path.exists() {
                        "digest_mismatch"
                    } else {
                        "missing"
                    };
                    drifted_configs.push(DriftedConfigItem {
                        entity_id: eid.clone(),
                        expected_digest,
                        reason: reason.to_string(),
                        config_overrides: overrides.clone(),
                        migration_mode,
                        entity: ent_obj.clone(),
                    });
                }
            }
        }

        if let (Some(sec_dir), Some(expected_sec_digests)) = (
            secrets_dir,
            secret_digests_value_to_btree(ent_obj.get("secretDigests")),
        ) {
            let root_canon = ensure_root_no_symlink(sec_dir, false).ok();
            let recorded_files: Option<Map<String, Value>> = root_canon
                .as_ref()
                .and_then(|root| {
                    ensure_safe_path_under_root(
                        root,
                        &[eid.clone(), ".secret-digests.json".to_string()],
                        false,
                    )
                    .ok()
                })
                .and_then(|(manifest_path, _)| fs::read_to_string(&manifest_path).ok())
                .and_then(|text| serde_json::from_str::<Value>(&text).ok())
                .and_then(|val| val.get("files").and_then(Value::as_object).cloned());

            for (sec_name, exp_digest) in expected_sec_digests {
                if !is_safe_secret_name(&sec_name) {
                    continue;
                }
                let sec_path_res: Result<PathBuf, String> = match root_canon.as_ref() {
                    None => Ok(sec_dir.join(eid).join(&sec_name)),
                    Some(root) => {
                        let rel_parts_res = match recorded_files
                            .as_ref()
                            .and_then(|f| get_non_empty_str(f, &sec_name))
                        {
                            Some(rec_rel) => check_relative_components_safe(Path::new(&rec_rel))
                                .and_then(|parts| {
                                    if parts.len() < 2
                                        || parts[0] != *eid
                                        || parts.last().map(String::as_str) == Some(".secret-digests.json")
                                    {
                                        Err("Refusing cross-entity recorded secret path".to_string())
                                    } else {
                                        Ok(parts)
                                    }
                                }),
                            None => Ok(vec![eid.clone(), sec_name.clone()]),
                        };
                        rel_parts_res.and_then(|parts| {
                            ensure_safe_path_under_root(root, &parts, false).map(|(p, _)| p)
                        })
                    }
                };
                let sec_path = match sec_path_res {
                    Ok(p) => p,
                    Err(_) => {
                        secret_drift.push(json!({
                            "entityId": eid,
                            "secretName": sec_name,
                            "expectedDigest": exp_digest,
                            "actualDigest": Value::Null,
                            "reason": "unsafe_path",
                        }));
                        continue;
                    }
                };
                if !sec_path.exists() {
                    secret_drift.push(json!({
                        "entityId": eid,
                        "secretName": sec_name,
                        "expectedDigest": exp_digest,
                        "actualDigest": Value::Null,
                        "reason": "missing",
                    }));
                    continue;
                }
                let actual_sec_digest = match fs::symlink_metadata(&sec_path) {
                    Ok(meta) if !meta.file_type().is_symlink() => match fs::read(&sec_path) {
                        Ok(mut bytes) => {
                            let d = sha256_hex(&bytes);
                            bytes.fill(0);
                            Some(d)
                        }
                        Err(_) => None,
                    },
                    _ => None,
                };
                if actual_sec_digest.as_deref() != Some(exp_digest.as_str()) {
                    secret_drift.push(json!({
                        "entityId": eid,
                        "secretName": sec_name,
                        "expectedDigest": exp_digest,
                        "actualDigest": actual_sec_digest,
                        "reason": "digest_mismatch",
                    }));
                }
            }
        }
    }

    (drifted_configs, secret_drift)
}

pub(crate) struct PullArtifactParams<'a> {
    pub(crate) client: &'a reqwest::Client,
    pub(crate) base_url: &'a str,
    pub(crate) installation_id: &'a str,
    pub(crate) step: &'a RolloutStepSpec,
    pub(crate) private_key_pem: &'a str,
    pub(crate) publisher_public_keys: Option<&'a PublisherKeys>,
    pub(crate) require_publisher_signature: bool,
    pub(crate) prefer_verified_cache: bool,
    pub(crate) is_rollback: bool,
    pub(crate) work_dir: &'a Path,
    pub(crate) archive_cache_dir: Option<&'a Path>,
    pub(crate) decryption_private_key_pem: Option<&'a str>,
    pub(crate) decryption_kek: Option<&'a str>,
    pub(crate) decryption_recipient_id: Option<&'a str>,
    pub(crate) expected_customer: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub(crate) struct StagedArtifact {
    pub(crate) path: PathBuf,
    #[allow(dead_code)]
    pub(crate) sealed: bool,
    pub(crate) plaintext_sha256: Option<String>,
    #[allow(dead_code)]
    pub(crate) recipient_id: Option<String>,
}

fn verify_archive_evolve_provenance_integrity(
    step: &RolloutStepSpec,
    archive_path: Option<&Path>,
    plaintext_sha256: Option<&str>,
) -> Result<(), String> {
    let sig_prov = step
        .release_signature
        .as_ref()
        .and_then(Value::as_object)
        .map(extract_evolve_provenance)
        .transpose()?
        .flatten();
    let raw_prov = step
        .evolve_provenance
        .as_ref()
        .filter(|v| !v.is_null())
        .or(sig_prov.as_ref());
    let Some(prov_val) = raw_prov else {
        return Ok(());
    };
    let norm_prov = validate_evolve_provenance(prov_val)?;
    let prov_obj = norm_prov
        .as_object()
        .ok_or_else(|| "Invalid evolve_provenance".to_string())?;
    let candidate_digest = prov_obj
        .get("candidate_digest")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let delivery_mode = prov_obj
        .get("delivery_mode")
        .and_then(Value::as_str)
        .unwrap_or_default();

    let mut matched_manifest_digest = false;
    if let Some(path) = archive_path {
        if let Ok(list_out) = spoke_tar_command().args(["-tzf"]).arg(path).output() {
            if list_out.status.success() {
                let entries: Vec<String> = String::from_utf8_lossy(&list_out.stdout)
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect();
                let manifest_names = [
                    "release.json",
                    "solution-package.json",
                    "ontology-package.json",
                    "release-descriptor.json",
                    "overlay.json",
                    "function.json",
                    "bundle.json",
                    "manifest.json",
                ];
                let mut matched_entry: Option<String> = None;
                for name in manifest_names {
                    if let Some(hit) = entries.iter().find(|e| {
                        !e.contains("..")
                            && !e.starts_with('/')
                            && !e.starts_with('-')
                            && e.trim_start_matches("./")
                                .trim_start_matches("package/")
                                == name
                    }) {
                        matched_entry = Some(hit.clone());
                        break;
                    }
                }
                if let Some(entry_name) = matched_entry {
                    let tv_out = spoke_tar_command()
                        .args(["-tvzf"])
                        .arg(path)
                        .arg(&entry_name)
                        .output()
                        .map_err(|e| {
                            format!(
                                "Failed inspecting manifest entry '{entry_name}' inside release archive: {e}"
                            )
                        })?;
                    if !tv_out.status.success() {
                        return Err(format!(
                            "Failed inspecting manifest entry '{entry_name}' inside release archive (tar -tvzf exited with {})",
                            tv_out.status
                        ));
                    }
                    let lines: Vec<String> = String::from_utf8_lossy(&tv_out.stdout)
                        .lines()
                        .map(|l| l.trim().to_string())
                        .filter(|l| !l.is_empty())
                        .collect();
                    if lines.len() != 1 || !lines[0].starts_with('-') {
                        return Err(format!(
                            "Refusing non-regular manifest entry '{entry_name}' inside release archive"
                        ));
                    }

                    let content_out = spoke_tar_command()
                        .args(["-xzOf"])
                        .arg(path)
                        .arg(&entry_name)
                        .output()
                        .map_err(|e| {
                            format!(
                                "Failed extracting manifest entry '{entry_name}' from release archive: {e}"
                            )
                        })?;
                    if !content_out.status.success() {
                        return Err(format!(
                            "Failed extracting manifest entry '{entry_name}' from release archive (tar -xzOf exited with {})",
                            content_out.status
                        ));
                    }
                    if content_out.stdout.len() > 1024 * 1024 {
                        return Err(format!(
                            "Release manifest '{entry_name}' exceeds 1 MiB limit"
                        ));
                    }
                    let manifest_val: Value = serde_json::from_slice(&content_out.stdout)
                        .map_err(|e| format!("Invalid JSON in release manifest '{entry_name}': {e}"))?;
                    let m_obj = manifest_val.as_object().ok_or_else(|| {
                        format!("Invalid release manifest '{entry_name}': expected JSON object")
                    })?;

                    // Check BOTH evolve_provenance aliases AND top-level candidate digest keys INDEPENDENTLY!
                    let m_prov = extract_evolve_provenance(m_obj)?;
                    let mut explicit_digests: BTreeSet<String> = BTreeSet::new();
                    if let Some(ref norm_m) = m_prov {
                        if canonical_json(norm_m) != canonical_json(&norm_prov) {
                            return Err(
                                "Refusing rollout: archive manifest evolve_provenance contradicts signed evolve_provenance"
                                    .to_string(),
                            );
                        }
                        if let Some(d) = norm_m.get("candidate_digest").and_then(Value::as_str) {
                            explicit_digests.insert(d.to_string());
                        }
                        matched_manifest_digest = true;
                    }
                    for key in [
                        "candidate_digest",
                        "candidateDigest",
                        "attested_candidate_digest",
                        "attestedCandidateDigest",
                    ] {
                        if let Some(val) = m_obj.get(key).filter(|v| !v.is_null() && v.as_str() != Some("")) {
                            let s = val.as_str().filter(|s| is_sha256_hex(s)).ok_or_else(|| {
                                format!(
                                    "Invalid {key} inside release manifest '{entry_name}': expected 64-hex SHA-256"
                                )
                            })?;
                            explicit_digests.insert(s.to_string());
                        }
                    }
                    if explicit_digests.len() > 1 {
                        return Err(format!(
                            "Refusing rollout: conflicting candidate_digest declarations inside release manifest '{entry_name}'"
                        ));
                    }
                    if let Some(m_cd) = explicit_digests.iter().next() {
                        if m_cd != candidate_digest {
                            return Err(format!(
                                "Refusing rollout: archive manifest candidate_digest ({m_cd}) contradicts signed evolve_provenance.candidate_digest ({candidate_digest})"
                            ));
                        }
                        matched_manifest_digest = true;
                    }
                    if !matched_manifest_digest {
                        let def_d = m_obj.get("definitionDigest").and_then(Value::as_str);
                        let ont_d = m_obj
                            .get("ontology")
                            .and_then(Value::as_object)
                            .and_then(|o| o.get("digest"))
                            .and_then(Value::as_str);
                        let ov_d = m_obj.get("overlayDigest").and_then(Value::as_str);
                        let impl_d = m_obj.get("implementationDigest").and_then(Value::as_str);
                        if [def_d, ont_d, ov_d, impl_d]
                            .into_iter()
                            .flatten()
                            .any(|d| d == candidate_digest)
                        {
                            matched_manifest_digest = true;
                        }
                    }
                }
            }
        }
    }

    if delivery_mode == "artifact_backed" {
        let matches_archive = candidate_digest == step.archive_digest
            || plaintext_sha256.is_some_and(|pt| candidate_digest == pt);
        let matches_oci = step
            .oci_image
            .as_deref()
            .and_then(extract_oci_image_digest)
            .is_some_and(|d| d == candidate_digest);
        if !matches_archive && !matches_oci && !matched_manifest_digest {
            return Err(format!(
                "Refusing rollout: artifact_backed evolve_provenance.candidate_digest ({candidate_digest}) does not match archiveDigest ({}) or verified archive manifest",
                step.archive_digest
            ));
        }
    }
    Ok(())
}

fn file_starts_with_sealed_magic(path: &Path) -> Result<bool, String> {
    use std::io::Read;
    let mut f = fs::File::open(path)
        .map_err(|e| format!("Failed opening staged artifact '{}': {e}", path.display()))?;
    let mut head = [0u8; 8];
    let n = f
        .read(&mut head)
        .map_err(|e| format!("Failed reading artifact header '{}': {e}", path.display()))?;
    Ok(n >= SEALED_BUNDLE_MAGIC.len() && is_sealed_bundle_bytes(&head[..n]))
}

#[allow(clippy::too_many_arguments)]
fn finalize_staged_artifact(
    step: &RolloutStepSpec,
    dest_path: &Path,
    work_dir: &Path,
    artifact_path_hint: Option<&str>,
    hdr_sealed: bool,
    hdr_plaintext_sha: Option<&str>,
    publisher_public_keys: Option<&PublisherKeys>,
    decryption_private_key_pem: Option<&str>,
    decryption_kek: Option<&str>,
    decryption_recipient_id: Option<&str>,
    expected_customer: Option<&str>,
) -> Result<StagedArtifact, String> {
    let magic_sealed = file_starts_with_sealed_magic(dest_path)?;
    let path_sealed = artifact_path_hint.is_some_and(|p| p.ends_with(".mdn-sealed"));
    let is_sealed = magic_sealed || step.sealed || hdr_sealed || path_sealed;

    if is_sealed {
        if !magic_sealed {
            return Err(
                "Refusing sealed bundle: expected MDNSB1\\x00\\x01 magic header on artifact"
                    .to_string(),
            );
        }
        if decryption_private_key_pem.is_none() && decryption_kek.is_none() {
            return Err(
                "Refusing sealed bundle: no decryption key or KEK configured on Spoke".to_string(),
            );
        }
        let pub_keys = publisher_public_keys.ok_or_else(|| {
            "Refusing sealed bundle: publisher public keys are required to verify envelope signature"
                .to_string()
        })?;
        let sealed_bytes = fs::read(dest_path)
            .map_err(|e| format!("Failed reading sealed artifact '{}': {e}", dest_path.display()))?;
        let unsealed = unseal_bundle_bytes(
            &sealed_bytes,
            pub_keys,
            decryption_private_key_pem,
            decryption_kek,
            decryption_recipient_id,
            expected_customer,
            Some(&step.product),
        )
        .map_err(|e| format!("Failed unsealing bundle: {e}"))?;

        if let Some(ref exp_pt) = step.plaintext_sha256 {
            if exp_pt != &unsealed.plaintext_sha256 {
                return Err(format!(
                    "Unsealed plaintext SHA-256 mismatch: expected {exp_pt} from directive, got {}",
                    unsealed.plaintext_sha256
                ));
            }
        }
        if let Some(hdr_pt) = hdr_plaintext_sha {
            if hdr_pt != unsealed.plaintext_sha256 {
                return Err(format!(
                    "Unsealed plaintext SHA-256 mismatch: expected {hdr_pt} from x-apollo-plaintext-sha256 header, got {}",
                    unsealed.plaintext_sha256
                ));
            }
        }

        let plaintext_path = work_dir.join(format!(
            "{}.plaintext.{}.tar.gz",
            unsealed.plaintext_sha256,
            WORKDIR_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&plaintext_path)
                .map_err(|e| {
                    format!(
                        "Failed creating plaintext artifact '{}': {e}",
                        plaintext_path.display()
                    )
                })?;
            f.write_all(&unsealed.plaintext).map_err(|e| {
                format!(
                    "Failed writing plaintext artifact '{}': {e}",
                    plaintext_path.display()
                )
            })?;
            f.sync_all().map_err(|e| {
                format!(
                    "Failed syncing plaintext artifact '{}': {e}",
                    plaintext_path.display()
                )
            })?;
        }

        if let Err(err) = verify_archive_evolve_provenance_integrity(
            step,
            Some(&plaintext_path),
            Some(&unsealed.plaintext_sha256),
        ) {
            let _ = fs::remove_file(&plaintext_path);
            return Err(err);
        }

        return Ok(StagedArtifact {
            path: plaintext_path,
            sealed: true,
            plaintext_sha256: Some(unsealed.plaintext_sha256),
            recipient_id: Some(unsealed.recipient_id),
        });
    }

    verify_archive_evolve_provenance_integrity(step, Some(dest_path), None)?;
    Ok(StagedArtifact {
        path: dest_path.to_path_buf(),
        sealed: false,
        plaintext_sha256: None,
        recipient_id: None,
    })
}

pub(crate) async fn pull_and_verify_artifact(
    params: PullArtifactParams<'_>,
) -> Result<Option<StagedArtifact>, String> {
    if !is_sha256_hex(&params.step.archive_digest) {
        return Err(format!(
            "Invalid directive archiveDigest: {}",
            params.step.archive_digest
        ));
    }

    if let Some(ref oci) = params.step.oci_image {
        if !is_valid_oci_image(oci) {
            return Err(format!(
                "Refusing rollout: invalid ociImage digest reference '{}'",
                oci
            ));
        }
    }

    let must_verify_sig =
        params.publisher_public_keys.is_some() || params.require_publisher_signature;

    if must_verify_sig && params.step.release_signature.is_none() {
        return Err(
            "Refusing rollout: Hub directive missing publisher Ed25519 release signature"
                .to_string(),
        );
    }

    if let Some(ref sig_env) = params.step.release_signature {
        assert_step_matches_release_signature_for_mode(params.step, sig_env, params.is_rollback)?;
        if must_verify_sig {
            let Some(pub_keys) = params.publisher_public_keys else {
                return Err(
                    "Refusing rollout: publisher signature required but no publisher public keys configured"
                        .to_string(),
                );
            };
            verify_release_attestation(sig_env, pub_keys)
                .map_err(|reason| format!("Refusing rollout: publisher signature invalid ({reason})"))?;
        }
    }

    let artifact_rel = params
        .step
        .artifact_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(artifact_path) = artifact_rel else {
        if params.step.oci_image.is_some() {
            verify_archive_evolve_provenance_integrity(params.step, None, None)?;
            return Ok(None);
        }
        return Err(
            "Refusing rollout: directive step missing artifactPath and ociImage".to_string(),
        );
    };

    let dest_path = params
        .work_dir
        .join(format!("{}.tar.gz", params.step.archive_digest));

    if params.prefer_verified_cache {
        if let Some(cache_dir) = params.archive_cache_dir {
            let cached_candidates = [
                cache_dir.join(format!("{}.tar.gz", params.step.archive_digest)),
                cache_dir.join(format!("{}.mdn-sealed", params.step.archive_digest)),
            ];
            for cached_path in cached_candidates {
                if cached_path.exists()
                    && verify_file_sha256(&cached_path, &params.step.archive_digest).await
                {
                    tokio::fs::copy(&cached_path, &dest_path)
                        .await
                        .map_err(|e| format!("Failed copying verified cached archive: {e}"))?;
                    let _ = fs::set_permissions(&dest_path, fs::Permissions::from_mode(0o600));
                    let staged = finalize_staged_artifact(
                        params.step,
                        &dest_path,
                        params.work_dir,
                        Some(artifact_path),
                        false,
                        None,
                        params.publisher_public_keys,
                        params.decryption_private_key_pem,
                        params.decryption_kek,
                        params.decryption_recipient_id,
                        params.expected_customer,
                    )?;
                    return Ok(Some(staged));
                }
            }
        }
    }

    let now_iso = format_millis_utc(Utc::now().timestamp_millis());
    let signed_headers = sign_artifact_headers(
        params.installation_id,
        &params.step.archive_digest,
        params.private_key_pem,
        &now_iso,
    )?;

    let initial_url = format!("{}{artifact_path}", params.base_url);
    let send_get = |target_url: String, with_signed_headers: bool| {
        let client = params.client.clone();
        let headers_clone = signed_headers.clone();
        async move {
            let mut req = client.get(&target_url).header("connection", "close");
            if with_signed_headers {
                for (k, v) in &headers_clone {
                    req = req.header(k, v);
                }
            }
            req.send().await
        }
    };

    let mut current_url = initial_url;
    let mut resp = match send_get(current_url.clone(), true).await {
        Ok(r) => r,
        Err(err) if is_transient_reqwest_error(&err) => send_get(current_url.clone(), true)
            .await
            .map_err(|e| e.to_string())?,
        Err(err) => return Err(err.to_string()),
    };

    const MAX_REDIRECT_HOPS: usize = 5;
    let mut hops = 0usize;
    while resp.status().is_redirection() {
        let status = resp.status().as_u16();
        let Some(loc_hdr) = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(format!(
                "Artifact pull redirect ({status}) missing Location header"
            ));
        };
        if hops >= MAX_REDIRECT_HOPS {
            return Err(format!(
                "Artifact pull exceeded maximum redirects ({MAX_REDIRECT_HOPS})"
            ));
        }
        let base_parsed = reqwest::Url::parse(&current_url)
            .map_err(|e| format!("Invalid artifact URL '{current_url}': {e}"))?;
        let next_parsed = base_parsed
            .join(loc_hdr)
            .map_err(|e| format!("Artifact pull redirect returned invalid Location URL '{loc_hdr}': {e}"))?;
        if next_parsed.scheme() != "http" && next_parsed.scheme() != "https" {
            return Err(format!(
                "Artifact pull redirect uses unsupported protocol: {}",
                next_parsed.scheme()
            ));
        }
        current_url = next_parsed.to_string();
        hops += 1;
        // Strip ALL x-apollo-* signed headers before following redirect URLs (S3/OSS/CDN).
        resp = match send_get(current_url.clone(), false).await {
            Ok(r) => r,
            Err(err) if is_transient_reqwest_error(&err) => {
                send_get(current_url.clone(), false)
                    .await
                    .map_err(|e| e.to_string())?
            }
            Err(err) => return Err(err.to_string()),
        };
    }

    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        let err_text = resp.text().await.unwrap_or_default();
        return Err(format!("Artifact pull failed ({status}): {err_text}"));
    }

    let hdr_sealed = resp
        .headers()
        .get("x-apollo-sealed")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true") || v.trim() == "1");
    let hdr_plaintext_sha = resp
        .headers()
        .get("x-apollo-plaintext-sha256")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref pt) = hdr_plaintext_sha {
        if !is_sha256_hex(pt) {
            return Err(format!(
                "Invalid x-apollo-plaintext-sha256 header: {pt}"
            ));
        }
    }

    let mut open_opts = tokio::fs::OpenOptions::new();
    open_opts
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600);
    let file = open_opts
        .open(&dest_path)
        .await
        .map_err(|e| format!("Failed creating staged archive '{}': {e}", dest_path.display()))?;

    // Stream directly to disk with a fixed 64 KiB buffer and incremental SHA-256 hashing.
    let mut writer = BufWriter::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut stream = resp.bytes_stream();

    while let Some(chunk_result) = stream.next().await {
        let chunk = match chunk_result {
            Ok(c) => c,
            Err(e) => {
                drop(writer);
                let _ = tokio::fs::remove_file(&dest_path).await;
                return Err(format!("Artifact stream interrupted: {e}"));
            }
        };
        hasher.update(&chunk);
        if let Err(e) = writer.write_all(&chunk).await {
            drop(writer);
            let _ = tokio::fs::remove_file(&dest_path).await;
            return Err(format!("Failed writing archive stream to disk: {e}"));
        }
    }

    if let Err(e) = writer.flush().await {
        drop(writer);
        let _ = tokio::fs::remove_file(&dest_path).await;
        return Err(format!("Failed flushing archive file: {e}"));
    }
    drop(writer);

    let downloaded_sha = hex::encode(hasher.finalize());
    if downloaded_sha != params.step.archive_digest {
        let _ = tokio::fs::remove_file(&dest_path).await;
        return Err(format!(
            "Downloaded archive SHA-256 mismatch: expected {}, got {downloaded_sha}",
            params.step.archive_digest
        ));
    }

    let staged = match finalize_staged_artifact(
        params.step,
        &dest_path,
        params.work_dir,
        Some(artifact_path),
        hdr_sealed,
        hdr_plaintext_sha.as_deref(),
        params.publisher_public_keys,
        params.decryption_private_key_pem,
        params.decryption_kek,
        params.decryption_recipient_id,
        params.expected_customer,
    ) {
        Ok(s) => s,
        Err(err) => {
            let _ = tokio::fs::remove_file(&dest_path).await;
            return Err(err);
        }
    };

    if let Some(cache_dir) = params.archive_cache_dir {
        ensure_dir_secure(cache_dir, 0o700)?;
        let cached_path = cache_dir.join(format!("{}.tar.gz", params.step.archive_digest));
        if !cached_path.exists() {
            let tmp_cache = cache_dir.join(format!(
                ".tmp.{}.{}.tar.gz",
                params.step.archive_digest,
                WORKDIR_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            tokio::fs::copy(&dest_path, &tmp_cache)
                .await
                .map_err(|e| format!("Failed caching archive: {e}"))?;
            let _ = fs::set_permissions(&tmp_cache, fs::Permissions::from_mode(0o600));
            tokio::fs::rename(&tmp_cache, &cached_path)
                .await
                .map_err(|e| format!("Failed finalizing cached archive: {e}"))?;
        }
    }

    Ok(Some(staged))
}

struct AdapterExecOptions<'a> {
    adapter: &'a str,
    target: &'a str,
    archive_digest: &'a str,
    archive_path: Option<&'a Path>,
    migration_mode: &'a str,
    product_name: Option<&'a str>,
    product_version: Option<&'a str>,
    product_kind: Option<&'a str>,
    oci_image: Option<&'a str>,
    evolve_provenance: Option<&'a Value>,
    is_rollback: bool,
    config_dir: Option<&'a Path>,
    secrets_dir: Option<&'a Path>,
    entity_id: Option<&'a str>,
    config_digest: Option<&'a str>,
    timeout_ms: u64,
}

async fn run_adapter_async(opts: AdapterExecOptions<'_>) -> Result<Value, String> {
    let archive_arg = opts
        .archive_path
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let mut cmd = Command::new(opts.adapter);
    cmd.args(["apply", opts.target, opts.archive_digest, &archive_arg])
        .env("MDN_MIGRATION_MODE", opts.migration_mode)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);

    if let Some(prod) = opts.product_name {
        cmd.env("MDN_PRODUCT_NAME", prod);
    }
    if let Some(version) = opts.product_version {
        cmd.env("MDN_PRODUCT_VERSION", version);
    } else {
        cmd.env_remove("MDN_PRODUCT_VERSION");
    }
    if let Some(kind) = opts.product_kind {
        cmd.env("MDN_PRODUCT_KIND", kind);
    }
    if let Some(oci) = opts.oci_image.filter(|s| !s.is_empty()) {
        cmd.env("MDN_OCI_IMAGE", oci);
    } else {
        cmd.env_remove("MDN_OCI_IMAGE");
    }
    if let Some(prov_obj) = opts.evolve_provenance.and_then(Value::as_object) {
        if let Some(cd) = prov_obj.get("candidate_digest").and_then(Value::as_str) {
            cmd.env("MDN_EVOLVE_CANDIDATE_DIGEST", cd);
        } else {
            cmd.env_remove("MDN_EVOLVE_CANDIDATE_DIGEST");
        }
        if let Some(pid) = prov_obj.get("proposal_id").and_then(Value::as_str) {
            cmd.env("MDN_EVOLVE_PROPOSAL_ID", pid);
        } else {
            cmd.env_remove("MDN_EVOLVE_PROPOSAL_ID");
        }
        if let Some(eid) = prov_obj.get("eval_run_id").and_then(Value::as_str) {
            cmd.env("MDN_EVOLVE_EVAL_RUN_ID", eid);
        } else {
            cmd.env_remove("MDN_EVOLVE_EVAL_RUN_ID");
        }
        if let Some(dm) = prov_obj.get("delivery_mode").and_then(Value::as_str) {
            cmd.env("MDN_EVOLVE_DELIVERY_MODE", dm);
        } else {
            cmd.env_remove("MDN_EVOLVE_DELIVERY_MODE");
        }
        if let Some(prov_val) = opts.evolve_provenance {
            cmd.env("MDN_EVOLVE_PROVENANCE_JSON", canonical_json(prov_val));
        }
    } else {
        cmd.env_remove("MDN_EVOLVE_CANDIDATE_DIGEST");
        cmd.env_remove("MDN_EVOLVE_PROPOSAL_ID");
        cmd.env_remove("MDN_EVOLVE_EVAL_RUN_ID");
        cmd.env_remove("MDN_EVOLVE_DELIVERY_MODE");
        cmd.env_remove("MDN_EVOLVE_PROVENANCE_JSON");
    }
    cmd.env_remove("MDN_PREPARED_RECOVERY").env_remove("MDN_PREPARED_FORWARD");
    if opts.is_rollback {
        cmd.env("MDN_ROLLBACK", "true");
    } else {
        cmd.env_remove("MDN_ROLLBACK");
    }
    if let Some(cfg_dir) = opts.config_dir {
        cmd.env("MDN_CONFIG_DIR", cfg_dir);
    } else {
        cmd.env_remove("MDN_CONFIG_DIR");
    }
    if let Some(sec_dir) = opts.secrets_dir {
        cmd.env("MDN_SECRETS_DIR", sec_dir);
    } else {
        cmd.env_remove("MDN_SECRETS_DIR");
    }
    if let Some(eid) = opts.entity_id.filter(|s| !s.trim().is_empty()) {
        cmd.env("MDN_ENTITY_ID", eid);
    } else {
        cmd.env_remove("MDN_ENTITY_ID");
    }
    if let Some(cd) = opts.config_digest.filter(|s| is_sha256_hex(s)) {
        cmd.env("MDN_CONFIG_DIGEST", cd);
    } else {
        cmd.env_remove("MDN_CONFIG_DIGEST");
    }

    let timeout_ms = if opts.timeout_ms == 0 {
        300_000
    } else {
        opts.timeout_ms.max(100)
    };

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed spawning adapter '{}': {e}", opts.adapter))?;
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

    let status = match tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait()).await {
        Ok(res) => res.map_err(|e| format!("Failed waiting on adapter '{}': {e}", opts.adapter))?,
        Err(_) => {
            kill_child_process_group(&child);
            let _ = child.kill().await;
            let _ = child.wait().await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(format!("Adapter timed out after {timeout_ms}ms"));
        }
    };

    let stdout_bytes = stdout_task.await.unwrap_or_default();
    let stderr_bytes = stderr_task.await.unwrap_or_default();

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("Adapter exited with {status}")
        };
        return Err(format!("Adapter apply failed: {detail}"));
    }

    let stdout_str = String::from_utf8_lossy(&stdout_bytes);
    serde_json::from_str::<Value>(stdout_str.trim())
        .map_err(|e| format!("Adapter returned invalid JSON receipt: {e}"))
}

#[derive(Debug)]
struct RolloutFailure {
    message: String,
    probe_checks: Option<Value>,
}

impl From<String> for RolloutFailure {
    fn from(message: String) -> Self {
        Self {
            message,
            probe_checks: None,
        }
    }
}

#[derive(Debug, Clone)]
struct TouchedStep {
    order: usize,
    product: String,
    kind: String,
    to_version: String,
    archive_digest: String,
    reversible: bool,
    mutates_main: bool,
    mutates_overlay: bool,
    had_prior_component: bool,
    prior_component: Option<Value>,
    prior_archive_digest: Option<String>,
    prior_oci_image: Option<String>,
    prior_version: Option<String>,
    prior_kind: String,
    prior_evolve_provenance: Option<Value>,
    prior_active_candidate_digest: Option<String>,
    prior_active_proposal_id: Option<String>,
    prior_active_eval_run_id: Option<String>,
    resolved_active_candidate_digest: Option<String>,
    resolved_active_proposal_id: Option<String>,
    resolved_active_eval_run_id: Option<String>,
    resolved_evolve_provenance: Option<Value>,
    applied: bool,
    reverted: bool,
    receipt: Option<Value>,
}

#[derive(Debug, Clone)]
struct LiveMainState {
    solution: String,
    version: String,
    archive_digest: String,
    plaintext_sha256: Option<String>,
    oci_image: Option<String>,
    active_candidate_digest: Option<String>,
    active_proposal_id: Option<String>,
    active_eval_run_id: Option<String>,
    evolve_provenance: Option<Value>,
    receipt: Value,
}

#[derive(Debug, Clone)]
struct LiveOverlayState {
    digest: Option<String>,
    config_digest: Option<String>,
    active_candidate_digest: Option<String>,
    active_proposal_id: Option<String>,
    active_eval_run_id: Option<String>,
    evolve_provenance: Option<Value>,
}

fn collect_pinned_archive_digests(
    directive_digest: &str,
    prev_state: &LocalState,
    applied_state: &LocalState,
) -> Vec<String> {
    let mut set = BTreeSet::new();
    let mut add = |val: Option<&str>| {
        if let Some(d) = val.filter(|s| is_sha256_hex(s)) {
            set.insert(d.to_string());
        }
    };
    add(Some(directive_digest));
    for st in [prev_state, applied_state] {
        add(st.archive_digest.as_deref());
        add(st.overlay_digest.as_deref());
        if let Some(comps) = st.components.as_ref().and_then(Value::as_object) {
            for comp in comps.values() {
                if let Some(obj) = comp.as_object() {
                    add(obj.get("archiveDigest").and_then(Value::as_str));
                    add(obj.get("digest").and_then(Value::as_str));
                }
            }
        }
    }
    set.into_iter().collect()
}

fn valid_sha256_opt(value: Option<&str>) -> Option<String> {
    value
        .filter(|s| is_sha256_hex(s))
        .map(String::from)
}

fn truncate_chars(value: &str, max_len: usize) -> String {
    value.chars().take(max_len).collect()
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !item.is_empty() && !list.iter().any(|existing| existing == item) {
        list.push(item.to_string());
    }
}

fn step_mutates_main_solution(
    step: &RolloutStepSpec,
    directive_action: &str,
    directive_solution: &str,
    directive_archive_digest: &str,
    is_hot_small_package: bool,
) -> bool {
    if is_hot_small_package || is_hot_small_package_kind(&step.kind) {
        return false;
    }
    if directive_action != "apply_plan" {
        return true;
    }
    step.product == directive_solution
        || (step.archive_digest == directive_archive_digest && step.kind != "engine")
}

const PROTECTED_COMPONENT_STRING_FIELDS: &[&str] =
    &["version", "archiveDigest", "kind", "ociImage"];

fn merge_components_from_receipt(target: &mut Map<String, Value>, receipt: &Value) {
    if let Some(inst_comps) = receipt
        .get("installation")
        .and_then(Value::as_object)
        .and_then(|inst| inst.get("components"))
        .and_then(Value::as_object)
    {
        for (k, v) in inst_comps {
            let Some(incoming_obj) = v.as_object() else {
                continue;
            };
            if let Some(existing_obj) = target.get_mut(k).and_then(Value::as_object_mut) {
                for (field, val) in incoming_obj {
                    if PROTECTED_COMPONENT_STRING_FIELDS.contains(&field.as_str()) {
                        if let Some(s) = val.as_str() {
                            if !s.trim().is_empty() {
                                existing_obj.insert(field.clone(), Value::String(s.to_string()));
                            }
                        }
                    } else {
                        existing_obj.insert(field.clone(), val.clone());
                    }
                }
            } else {
                target.insert(k.clone(), v.clone());
            }
        }
    }
}

fn is_foundry_recovery_receipt(receipt: &Value, kind: &str) -> bool {
    kind == "solution" && receipt["protocol"] == "mdn-company-rollout-v1"
        && matches!(receipt["status"].as_str(), Some("recovery_blocked" | "recovery_required" | "recovered"))
}

fn receipt_installation_obj(receipt: Option<&Value>) -> Option<Map<String, Value>> {
    receipt
        .and_then(|r| r.get("installation"))
        .and_then(Value::as_object)
        .cloned()
}

fn receipt_foundry_version(receipt: Option<&Value>) -> Option<String> {
    receipt
        .and_then(|r| r.get("installation"))
        .and_then(Value::as_object)
        .and_then(|inst| inst.get("foundry"))
        .and_then(Value::as_object)
        .and_then(|f| f.get("version"))
        .and_then(Value::as_str)
        .map(String::from)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_persisted_receipt(
    prev_receipt: &Map<String, Value>,
    installation: &Map<String, Value>,
    active_state: &LocalState,
    last_verified_at: Option<&str>,
    health_status: &str,
    checks: Option<&Value>,
    blocked_reason: Option<&str>,
    failed_target_digest: Option<Option<&str>>,
) -> Value {
    build_persisted_receipt_with_metrics(
        prev_receipt,
        installation,
        active_state,
        last_verified_at,
        health_status,
        checks,
        None,
        blocked_reason,
        failed_target_digest,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_persisted_receipt_with_metrics(
    prev_receipt: &Map<String, Value>,
    installation: &Map<String, Value>,
    active_state: &LocalState,
    last_verified_at: Option<&str>,
    health_status: &str,
    checks: Option<&Value>,
    metrics: Option<&Value>,
    blocked_reason: Option<&str>,
    failed_target_digest: Option<Option<&str>>,
) -> Value {
    let mut doc = prev_receipt.clone();
    for (k, v) in installation {
        doc.insert(k.clone(), v.clone());
    }
    doc.insert(
        "solution".to_string(),
        Value::String(active_state.solution.clone()),
    );
    doc.insert(
        "solutionVersion".to_string(),
        Value::String(active_state.solution_version.clone()),
    );
    doc.insert(
        "digest".to_string(),
        active_state
            .archive_digest
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    if let Some(ref oci) = active_state.oci_image {
        doc.insert("ociImage".to_string(), Value::String(oci.clone()));
    } else {
        doc.remove("ociImage");
    }
    if let Some(ref pt) = active_state.plaintext_sha256 {
        doc.insert("plaintextSha256".to_string(), Value::String(pt.clone()));
    } else {
        doc.remove("plaintextSha256");
    }
    if let Some(ref rel) = active_state.ontology_release {
        doc.insert("release".to_string(), Value::String(rel.clone()));
    } else {
        doc.remove("release");
    }
    if let Some(ref proj) = active_state.projection_fingerprint {
        doc.insert("projection".to_string(), Value::String(proj.clone()));
    } else {
        doc.remove("projection");
    }
    if let Some(ref ov) = active_state.overlay_digest {
        doc.insert("overlayDigest".to_string(), Value::String(ov.clone()));
    } else {
        doc.remove("overlayDigest");
    }
    if let Some(ref ovc) = active_state.overlay_config_digest {
        doc.insert(
            "overlayConfigDigest".to_string(),
            Value::String(ovc.clone()),
        );
    } else {
        doc.remove("overlayConfigDigest");
    }
    if let Some(ref cd) = active_state.config_digest {
        if is_sha256_hex(cd) {
            doc.insert("configDigest".to_string(), Value::String(cd.clone()));
        } else {
            doc.remove("configDigest");
        }
    } else {
        doc.remove("configDigest");
    }
    if let Some(sd) = sanitize_secret_digests_map(active_state.secret_digests.as_ref()) {
        doc.insert("secretDigests".to_string(), Value::Object(sd));
    } else {
        doc.remove("secretDigests");
    }
    if let Some(ents) = sanitize_entities_map_for_persistence(active_state.entities.as_ref()) {
        doc.insert("entities".to_string(), Value::Object(ents));
    } else {
        doc.remove("entities");
    }
    match &active_state.components {
        Some(comps) if !comps.is_null() => {
            doc.insert("components".to_string(), comps.clone());
        }
        _ => {
            doc.remove("components");
        }
    }
    if let Some(ref fv) = active_state.foundry_version {
        doc.insert("foundryVersion".to_string(), Value::String(fv.clone()));
        let mut foundry_obj = doc
            .get("foundry")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        foundry_obj.insert("version".to_string(), Value::String(fv.clone()));
        doc.insert("foundry".to_string(), Value::Object(foundry_obj));
    } else {
        doc.remove("foundryVersion");
        doc.remove("foundry");
    }
    if let Some(ref cd) = active_state.active_candidate_digest {
        doc.insert("active_candidate_digest".to_string(), Value::String(cd.clone()));
    } else {
        doc.remove("active_candidate_digest");
    }
    if let Some(ref pid) = active_state.active_proposal_id {
        doc.insert("active_proposal_id".to_string(), Value::String(pid.clone()));
    } else {
        doc.remove("active_proposal_id");
    }
    if let Some(ref eid) = active_state.active_eval_run_id {
        doc.insert("active_eval_run_id".to_string(), Value::String(eid.clone()));
    } else {
        doc.remove("active_eval_run_id");
    }
    if let Some(ref ep) = active_state.evolve_provenance {
        if !ep.is_null() {
            doc.insert("evolve_provenance".to_string(), ep.clone());
        } else {
            doc.remove("evolve_provenance");
        }
    } else {
        doc.remove("evolve_provenance");
    }
    doc.insert(
        "lastVerifiedAt".to_string(),
        last_verified_at
            .map(|s| Value::String(s.to_string()))
            .unwrap_or(Value::Null),
    );
    let mut health_obj = Map::new();
    health_obj.insert("status".to_string(), Value::String(health_status.to_string()));
    health_obj.insert(
        "lastVerifiedAt".to_string(),
        last_verified_at
            .map(|s| Value::String(s.to_string()))
            .unwrap_or(Value::Null),
    );
    if let Some(chk) = checks {
        health_obj.insert("checks".to_string(), chk.clone());
    }
    if let Some(valid_m) = metrics.and_then(|m| validate_health_metrics(m).ok().flatten()) {
        health_obj.insert("metrics".to_string(), valid_m);
    }
    doc.insert("health".to_string(), Value::Object(health_obj));
    doc.insert(
        "blockedReason".to_string(),
        blocked_reason
            .map(|s| Value::String(s.to_string()))
            .unwrap_or(Value::Null),
    );
    match failed_target_digest {
        Some(Some(d)) if is_sha256_hex(d) => {
            doc.insert("failedTargetDigest".to_string(), Value::String(d.to_string()));
        }
        Some(None) => {
            doc.remove("failedTargetDigest");
        }
        _ => {}
    }
    if active_state.last_resume_generation > 0 {
        doc.insert(
            "lastResumeGeneration".to_string(),
            json!(active_state.last_resume_generation),
        );
    }
    Value::Object(doc)
}

fn parse_directive_steps(directive: &Map<String, Value>, action: &str) -> Result<Vec<RolloutStepSpec>, String> {
    if action == "apply_plan" {
        let arr = directive
            .get("steps")
            .and_then(Value::as_array)
            .ok_or_else(|| "apply_plan directive missing steps array".to_string())?;
        if arr.is_empty() {
            return Err("apply_plan directive has empty steps array".to_string());
        }
        let mut out = Vec::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            let obj = item
                .as_object()
                .ok_or_else(|| format!("Invalid step at index {idx}"))?;
            let order = obj
                .get("order")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
                .unwrap_or(idx + 1);
            let product = obj
                .get("product")
                .or_else(|| obj.get("solution"))
                .and_then(Value::as_str)
                .ok_or_else(|| format!("Step {order} missing product"))?
                .to_string();
            let kind = obj
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("solution")
                .to_string();
            let to_version = obj
                .get("toVersion")
                .or_else(|| obj.get("productVersion"))
                .or_else(|| obj.get("solutionVersion"))
                .and_then(Value::as_str)
                .ok_or_else(|| format!("Step {order} missing toVersion"))?
                .to_string();
            let archive_digest = obj
                .get("archiveDigest")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("Step {order} missing archiveDigest"))?
                .to_string();
            let artifact_path = obj
                .get("artifactPath")
                .and_then(Value::as_str)
                .map(String::from);
            let migration_mode = obj
                .get("migrationMode")
                .and_then(Value::as_str)
                .unwrap_or_else(|| default_migration_mode(&kind))
                .to_string();
            let reversible = obj.get("reversible").and_then(Value::as_bool);
            let release_signature = obj
                .get("releaseSignature")
                .filter(|v| !v.is_null())
                .cloned();
            let oci_image = obj
                .get("ociImage")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .or_else(|| {
                    release_signature
                        .as_ref()
                        .and_then(Value::as_object)
                        .and_then(|s| s.get("ociImage"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                });
            let evolve_provenance = extract_evolve_provenance(obj)?;
            let sealed = obj.get("sealed").and_then(Value::as_bool) == Some(true)
                || artifact_path
                    .as_deref()
                    .is_some_and(|p| p.ends_with(".mdn-sealed"))
                || release_signature
                    .as_ref()
                    .and_then(Value::as_object)
                    .and_then(|s| s.get("sealed"))
                    .and_then(Value::as_bool)
                    == Some(true);
            let plaintext_sha256 = obj
                .get("plaintextSha256")
                .and_then(Value::as_str)
                .filter(|s| is_sha256_hex(s))
                .map(String::from)
                .or_else(|| {
                    release_signature
                        .as_ref()
                        .and_then(Value::as_object)
                        .and_then(|s| s.get("plaintextSha256"))
                        .and_then(Value::as_str)
                        .filter(|s| is_sha256_hex(s))
                        .map(String::from)
                });
            out.push(RolloutStepSpec {
                order,
                product,
                kind,
                to_version,
                archive_digest,
                artifact_path,
                migration_mode,
                reversible,
                oci_image,
                evolve_provenance,
                release_signature,
                sealed,
                plaintext_sha256,
            });
        }
        Ok(out)
    } else {
        let single_kind = directive
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("solution")
            .to_string();
        let product = directive
            .get("product")
            .or_else(|| directive.get("solution"))
            .and_then(Value::as_str)
            .ok_or_else(|| "Directive missing product/solution".to_string())?
            .to_string();
        let to_version = directive
            .get("productVersion")
            .or_else(|| directive.get("solutionVersion"))
            .and_then(Value::as_str)
            .ok_or_else(|| "Directive missing productVersion/solutionVersion".to_string())?
            .to_string();
        let archive_digest = directive
            .get("archiveDigest")
            .and_then(Value::as_str)
            .ok_or_else(|| "Directive missing archiveDigest".to_string())?
            .to_string();
        let artifact_path = directive
            .get("artifactPath")
            .and_then(Value::as_str)
            .map(String::from);
        let migration_mode = directive
            .get("migrationMode")
            .and_then(Value::as_str)
            .unwrap_or_else(|| default_migration_mode(&single_kind))
            .to_string();
        let reversible = directive.get("reversible").and_then(Value::as_bool);
        let release_signature = directive
            .get("releaseSignature")
            .filter(|v| !v.is_null())
            .cloned();
        let oci_image = directive
            .get("ociImage")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| {
                release_signature
                    .as_ref()
                    .and_then(Value::as_object)
                    .and_then(|s| s.get("ociImage"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            });

        let evolve_provenance = extract_evolve_provenance(directive)?;
        let sealed = directive.get("sealed").and_then(Value::as_bool) == Some(true)
            || artifact_path
                .as_deref()
                .is_some_and(|p| p.ends_with(".mdn-sealed"))
            || release_signature
                .as_ref()
                .and_then(Value::as_object)
                .and_then(|s| s.get("sealed"))
                .and_then(Value::as_bool)
                == Some(true);
        let plaintext_sha256 = directive
            .get("plaintextSha256")
            .and_then(Value::as_str)
            .filter(|s| is_sha256_hex(s))
            .map(String::from)
            .or_else(|| {
                release_signature
                    .as_ref()
                    .and_then(Value::as_object)
                    .and_then(|s| s.get("plaintextSha256"))
                    .and_then(Value::as_str)
                    .filter(|s| is_sha256_hex(s))
                    .map(String::from)
            });

        Ok(vec![RolloutStepSpec {
            order: 1,
            product,
            kind: single_kind,
            to_version,
            archive_digest,
            artifact_path,
            migration_mode,
            reversible,
            oci_image,
            evolve_provenance,
            release_signature,
            sealed,
            plaintext_sha256,
        }])
    }
}

fn is_resumable_failure_blocked_reason(reason: &str) -> bool {
    reason.starts_with("auto_rolled_back:")
        || reason.starts_with("partial_rollback:")
        || reason.starts_with("rollback_probe_failed:")
        || reason.starts_with("spoke_apply_failed:")
        || reason.starts_with("artifact_pull_failed:")
        || reason.starts_with("circuit_breaker:")
}

fn with_resume_generation_check(
    checks: Value,
    blocked_reason: Option<&str>,
    resume_generation: u64,
) -> Value {
    if blocked_reason.is_none() {
        return checks;
    }
    let mut map = checks.as_object().cloned().unwrap_or_default();
    map.insert("_resumeGeneration".to_string(), json!(resume_generation));
    Value::Object(map)
}

pub(crate) fn build_state_heartbeat(
    config: &SpokeRuntimeConfig,
    state: &LocalState,
    reported_at: String,
    health: (&str, Value, Option<String>, Option<String>),
) -> Result<Value, String> {
    build_state_heartbeat_with_metrics(config, state, reported_at, health, None)
}

fn build_state_heartbeat_with_metrics(
    config: &SpokeRuntimeConfig,
    state: &LocalState,
    reported_at: String,
    health: (&str, Value, Option<String>, Option<String>),
    metrics: Option<Value>,
) -> Result<Value, String> {
    let (health_status, checks, blocked_reason, last_verified_at) = health;
    let checks =
        with_resume_generation_check(checks, blocked_reason.as_deref(), state.last_resume_generation);
    build_fleet_report(&FleetReportInput {
        installation_id: config.installation_id.clone(),
        customer: config.customer.clone(),
        stage: config.stage.clone(),
        solution: state.solution.clone(),
        solution_version: state.solution_version.clone(),
        archive_digest: state.archive_digest.clone(),
        oci_image: state.oci_image.clone(),
        foundry_version: state.foundry_version.clone(),
        ontology_release: state.ontology_release.clone(),
        projection_fingerprint: state.projection_fingerprint.clone(),
        pipeline_digests: state.pipeline_digests.clone(),
        overlay_digest: state.overlay_digest.clone(),
        overlay_config_digest: state.overlay_config_digest.clone(),
        config_digest: state.config_digest.clone(),
        secret_digests: state.secret_digests.clone(),
        entities: state.entities.clone(),
        components: state.components.clone(),
        active_candidate_digest: state.active_candidate_digest.clone(),
        active_proposal_id: state.active_proposal_id.clone(),
        active_eval_run_id: state.active_eval_run_id.clone(),
        evolve_provenance: state.evolve_provenance.clone(),
        health_status: health_status.into(),
        checks,
        metrics,
        blocked_reason,
        reported_at,
        last_verified_at,
        private_key_pem: config.private_key_pem.clone(),
        key_id: config.key_id.clone(),
    })
}

async fn poll_prepared_unlock(
    client: &reqwest::Client,
    config: &SpokeRuntimeConfig,
    state: &LocalState,
    receipt_path: &Path,
    clock: &MonotonicClock,
) -> Result<Value, String> {
    let expected_uid = crate::prepared::current_account_uid()?;
    let _lock = crate::prepared::lock_prepared_receipt(receipt_path, expected_uid)?;
    let mut receipt = Value::Object(read_existing_receipt_map(receipt_path));
    let pending = receipt["preparedUnlockPending"].clone();
    let blocked = |reason: &str| Ok(json!({"action": "blocked", "reason": reason}));
    let valid_id = |id: &str| {
        id.len() == 36 && id.bytes().enumerate().all(|(i, byte)| {
            if [8, 13, 18, 23].contains(&i) { byte == b'-' } else { byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase() }
        })
    };
    let Some(id) = pending["id"].as_str().filter(|id| valid_id(id)) else {
        return blocked("prepared unlock marker is invalid");
    };
    let Some(keys) = config.publisher_public_keys.as_ref().filter(|_| config.require_publisher_signature) else {
        return blocked("prepared unlock requires publisher signature verification");
    };
    let audit = receipt_path.with_file_name(format!(
        "{}.prepared-unlock-{id}.json", receipt_path.file_name().unwrap_or_default().to_string_lossy()
    ));
    let metadata = |path: &Path| fs::symlink_metadata(path).map_err(|error| error.to_string());
    let receipt_meta = metadata(receipt_path)?;
    let audit_meta = metadata(&audit)?;
    let parent = receipt_path.parent().ok_or("Prepared unlock receipt has no parent directory")?;
    let parent_meta = metadata(parent)?;
    if !receipt_meta.is_file() || !audit_meta.is_file() || !parent_meta.is_dir() ||
        [receipt_meta.mode(), audit_meta.mode(), parent_meta.mode()].iter().any(|mode| mode & 0o077 != 0) ||
        audit_meta.uid() != receipt_meta.uid() || parent_meta.uid() != receipt_meta.uid() ||
        receipt_path.canonicalize().ok().as_deref() != Some(receipt_path) {
        return blocked("prepared unlock paths must be canonical and private");
    }
    let hub = reqwest::Url::parse(&config.hub_url).map_err(|error| error.to_string())?;
    let hub_url = hub.as_str().trim_end_matches('/');
    let audit = Value::Object(read_existing_receipt_map(&audit));
    if audit["hubUrl"] != hub_url || !hub.username().is_empty() || hub.password().is_some() ||
        hub.query().is_some() || hub.fragment().is_some() ||
        !(hub.scheme() == "https" || hub.scheme() == "http" &&
            matches!(hub.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))) {
        return blocked("prepared unlock approval Hub changed");
    }
    let Ok(request) = crate::prepared::validate_prepared_unlock(
        &audit["request"],
        crate::prepared::historical_now_ms(&audit["request"]),
    ) else {
        return blocked("prepared unlock audit request is invalid");
    };
    let is_named = |actor: &Value| actor.as_str().map(str::trim).is_some_and(|id| !id.is_empty() && id != "default-admin");
    let is_timestamp = |value: &Value| value.as_str().is_some_and(|time| DateTime::parse_from_rfc3339(time).is_ok());
    let recovery_marker = &receipt["health"]["checks"]["preparedRecovery"];
    let Some(recovery_id) = request["recoveryId"].as_str().filter(|id| valid_id(id)) else {
        return blocked("prepared recovery identifier is invalid");
    };
    let operation = if request["anchorInstallationId"].is_null() { "recovery" } else { "forward" };
    let recovery_path = receipt_path.with_file_name(format!(
        "{}.prepared-{operation}-{recovery_id}.json", receipt_path.file_name().unwrap_or_default().to_string_lossy()
    ));
    let recovery_meta = metadata(&recovery_path)?;
    if !recovery_meta.is_file() || recovery_meta.mode() & 0o077 != 0 || recovery_meta.uid() != receipt_meta.uid() {
        return blocked("prepared recovery audit must be private");
    }
    let recovery = Value::Object(read_existing_receipt_map(&recovery_path));
    let hold_sha = STANDARD.decode(audit["heldReceiptBase64"].as_str().unwrap_or_default())
        .ok().map(|bytes| hex::encode(Sha256::digest(bytes)));
    if recovery["action"] != "recovered_prepared" || !is_named(&recovery["actor"]) ||
        !is_timestamp(&recovery["finishedAt"]) || recovery["marker"] != *recovery_marker ||
        !is_named(&audit["actor"]) || !is_timestamp(&audit["verifiedAt"]) ||
        hold_sha.as_deref() != request["receiptSha256"].as_str() {
        return blocked("prepared recovery or unlock audit is incomplete");
    }
    let fingerprint = |value: &Value| hex::encode(Sha256::digest(canonical_json(value).as_bytes()));
    let marker = json!({
        "id": request["requestId"], "digest": request["digest"], "release": request["prepared"]["release"],
        "signatureSha256": request["signatureSha256"], "approvalSha256": fingerprint(&request),
    });
    let is_forward_req = !request["anchorInstallationId"].is_null();
    let req_fo = request["firstOnboarding"].as_bool().unwrap_or(false);
    let marker_fo = recovery_marker["firstOnboarding"].as_bool().unwrap_or(false);
    let rec_fo = recovery["request"]["firstOnboarding"].as_bool().unwrap_or(false);
    let rec_succ = recovery["request"].get("successor").unwrap_or(&Value::Null);
    let req_succ = request.get("successor").unwrap_or(&Value::Null);
    let successor_mismatch = canonical_json(rec_succ) != canonical_json(req_succ)
        || (!req_succ.is_null()
            && recovery_marker["successorSha256"].as_str()
                != Some(fingerprint(req_succ).as_str()));
    if receipt["blockedReason"] != PREPARED_UNLOCK_FENCE || marker != pending ||
        request["installationId"] != config.installation_id || request["target"] != config.target ||
        successor_mismatch ||
        (is_forward_req &&
            (request["anchorInstallationId"] != receipt["health"]["checks"]["preparedRecovery"]["anchorInstallationId"] ||
                req_fo != marker_fo || rec_fo != req_fo ||
                request["customer"] != config.customer || request["stage"] != config.stage)) ||
        (!is_forward_req &&
            (recovery_marker.get("firstOnboarding").is_some() || request.get("firstOnboarding").is_some() || !req_succ.is_null())) ||
        pending["digest"].as_str() != state.archive_digest.as_deref() ||
        pending["release"].as_str() != state.ontology_release.as_deref() ||
        !pending["signatureSha256"].as_str().is_some_and(is_sha256_hex) ||
        receipt["health"]["checks"]["preparedRecovery"]["signatureSha256"] != pending["signatureSha256"] {
        return blocked("prepared unlock audit or publisher trust changed");
    }
    let mut probe_config = config.clone();
    if let Some(probes) = probe_config.health_probes.as_mut() {
        probes.commands.clear();
    }
    let probe = run_configured_probes(client, &probe_config, state, &clock.current_iso()).await;
    let healthy = probe.as_ref().is_some_and(|probe| probe.ok);
    let verified_at = probe.as_ref().and_then(|probe| probe.last_verified_at.clone());
    let mut checks = receipt["health"]["checks"].as_object().cloned().unwrap_or_default();
    if let Some(probe_checks) = probe.as_ref().and_then(|result| result.checks.as_object()) {
        checks.extend(probe_checks.clone());
    }
    checks.insert("preparedUnlock".into(), pending.clone());
    checks.insert("preparedUnlockAuditClosed".into(), pending["approvalSha256"].clone());
    let checks = Value::Object(checks);
    let heartbeat_url = format!("{hub_url}/spoke/v1/heartbeat");
    let heartbeat = async |fenced| {
        let report = build_state_heartbeat(config, state, clock.current_iso(), (
            if healthy { "healthy" } else { "unhealthy" },
            checks.clone(), if fenced { Some(PREPARED_UNLOCK_FENCE.into()) } else { None }, verified_at.clone(),
        ))?;
        let (status, body) = spoke_post_json(client, &heartbeat_url, &report).await?;
        if !(200..300).contains(&status) {
            return Err(format!("Hub prepared unlock heartbeat failed (HTTP {status})"));
        }
        Ok::<_, String>((report, body["directive"].clone()))
    };
    let permitted = |directive: &Value, reason: &str| {
        let signature = &directive["releaseSignature"];
        directive["action"] == "noop" && directive["reason"] == reason &&
            directive["archiveDigest"] == pending["digest"] && directive["preparedUnlock"] == pending &&
            signature["archiveDigest"] == pending["digest"] && signature["solution"] == state.solution &&
            signature["solutionVersion"] == state.solution_version && pending["signatureSha256"] == fingerprint(signature) &&
            verify_release_attestation(signature, keys).is_ok()
    };
    let persist = |updated: &Value, prior: &Value| {
        if Value::Object(read_existing_receipt_map(receipt_path)) != *prior {
            return Err("Prepared unlock receipt changed".into());
        }
        write_json_atomic_0600(receipt_path, updated)?;
        fs::File::open(parent).and_then(|dir| dir.sync_all()).map_err(|error| error.to_string())
    };
    let ready = receipt["preparedUnlockReady"] == true;
    let (mut report, mut directive) = heartbeat(!ready || !healthy).await?;
    if !healthy {
        return blocked("prepared unlock health probe failed");
    }
    if !ready {
        if !permitted(&directive, "prepared_resume_permitted") {
            return blocked(directive["reason"].as_str().unwrap_or("prepared resume not authorized"));
        }
        let old = receipt.clone();
        receipt["preparedUnlockReady"] = json!(true);
        persist(&receipt, &old)?;
        (report, directive) = heartbeat(false).await?;
    }
    if !permitted(&directive, "in_sync") {
        return blocked(directive["reason"].as_str().unwrap_or("prepared resume not committed"));
    }
    let old = receipt.clone();
    let object = receipt.as_object_mut().ok_or("Invalid prepared unlock receipt")?;
    object.remove("preparedUnlockPending");
    object.remove("preparedUnlockReady");
    object.insert("blockedReason".into(), Value::Null);
    object.insert("lastVerifiedAt".into(), json!(verified_at));
    object.insert("health".into(), json!({"status": "healthy", "checks": checks, "lastVerifiedAt": verified_at}));
    persist(&receipt, &old)?;
    Ok(json!({"action": "noop", "reason": "in_sync", "report": report, "directive": directive}))
}

fn resolve_desired_state_cache_path(config: &SpokeRuntimeConfig) -> Option<PathBuf> {
    if let Some(ref p) = config.desired_state_cache_file {
        return Some(p.clone());
    }
    if config.offline_reconcile {
        if let Some(ref r) = config.receipt_file {
            let fname = format!(
                "{}.desired-state-cache.json",
                r.file_name().unwrap_or_default().to_string_lossy()
            );
            return Some(r.with_file_name(fname));
        }
    }
    None
}

fn is_within_maintenance_window(mw: &Value, now_ms: i64) -> bool {
    let Some(obj) = mw.as_object() else {
        return true;
    };
    let Some(days_arr) = obj.get("daysOfWeek").and_then(Value::as_array) else {
        return true;
    };
    let days: BTreeSet<u32> = days_arr
        .iter()
        .filter_map(Value::as_u64)
        .filter(|&d| d <= 6)
        .map(|d| d as u32)
        .collect();
    if days.is_empty() {
        return false;
    }
    let Some(start_hour) = obj.get("startHour").and_then(Value::as_u64) else {
        return true;
    };
    let start_minute = obj.get("startMinute").and_then(Value::as_u64).unwrap_or(0);
    let Some(duration_minutes) = obj.get("durationMinutes").and_then(Value::as_u64) else {
        return true;
    };
    let tz_offset_min = obj
        .get("timezoneOffsetMinutes")
        .and_then(Value::as_i64)
        .unwrap_or(0);

    let shifted_ms = now_ms.saturating_add(tz_offset_min.saturating_mul(60_000));
    let Some(local_dt) = DateTime::<Utc>::from_timestamp_millis(shifted_ms) else {
        return false;
    };
    let local_day = local_dt.weekday().num_days_from_sunday();
    let local_minutes = u64::from(local_dt.hour()) * 60 + u64::from(local_dt.minute());
    let start_total = start_hour * 60 + start_minute;
    let end_total = start_total + duration_minutes;

    if days.contains(&local_day)
        && local_minutes >= start_total
        && local_minutes < end_total.min(1440)
    {
        return true;
    }
    if end_total > 1440 {
        let prev_day = (local_day + 6) % 7;
        let wrapped_end = end_total - 1440;
        if days.contains(&prev_day) && local_minutes < wrapped_end {
            return true;
        }
    }
    false
}

fn is_suppression_window_active(
    win: &Value,
    installation_id: &str,
    customer: &str,
    now_ms: i64,
) -> bool {
    let Some(obj) = win.as_object() else {
        return false;
    };
    if obj.get("active").and_then(Value::as_bool) == Some(false) {
        return false;
    }
    if let Some(scope) = obj.get("scope").and_then(Value::as_str) {
        let matches_scope = scope == "global"
            || scope == format!("customer:{customer}")
            || scope == format!("installation:{installation_id}");
        if !matches_scope {
            return false;
        }
    }
    if obj.contains_key("daysOfWeek") && obj.contains_key("startHour") {
        return is_within_maintenance_window(win, now_ms);
    }
    let start_str = obj
        .get("startsAt")
        .or_else(|| obj.get("startAt"))
        .or_else(|| obj.get("start"))
        .and_then(Value::as_str);
    let end_str = obj
        .get("endsAt")
        .or_else(|| obj.get("endAt"))
        .or_else(|| obj.get("end"))
        .and_then(Value::as_str);
    if start_str.is_none() && end_str.is_none() {
        return obj.get("active").and_then(Value::as_bool) == Some(true);
    }
    if let Some(s) = start_str {
        let Ok(start_ms) = parse_iso_millis(s) else {
            return false;
        };
        if now_ms < start_ms {
            return false;
        }
    }
    if let Some(e) = end_str {
        let Ok(end_ms) = parse_iso_millis(e) else {
            return false;
        };
        if now_ms >= end_ms {
            return false;
        }
    }
    true
}

fn persist_desired_state_cache(
    config: &SpokeRuntimeConfig,
    directive_val: &Value,
    hb_body: &Value,
    cached_at: &str,
) {
    let Some(cache_path) = resolve_desired_state_cache_path(config) else {
        return;
    };
    let Some(dir_obj) = directive_val.as_object() else {
        return;
    };
    if let Some(pub_keys) = config.publisher_public_keys.as_ref() {
        if let Some(sig) = dir_obj.get("releaseSignature").filter(|v| !v.is_null()) {
            if verify_release_attestation(sig, pub_keys).is_err() {
                return;
            }
        }
        if let Some(steps) = dir_obj.get("steps").and_then(Value::as_array) {
            for s in steps {
                if let Some(sig) = s.get("releaseSignature").filter(|v| !v.is_null()) {
                    if verify_release_attestation(sig, pub_keys).is_err() {
                        return;
                    }
                }
            }
        }
    }
    let existing_obj = fs::read_to_string(&cache_path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.as_object().cloned());
    let existing_dir = existing_obj
        .as_ref()
        .and_then(|o| o.get("directive"))
        .filter(|v| v.is_object());

    let raw_action = dir_obj.get("action").and_then(Value::as_str).unwrap_or("");
    let is_actionable = matches!(raw_action, "apply" | "apply_plan" | "rollback");
    let cached_directive = if is_actionable || raw_action == "recalled" {
        directive_val.clone()
    } else if raw_action == "apply_config" {
        if let Some(prev_dir) = existing_dir {
            prev_dir.clone()
        } else {
            directive_val.clone()
        }
    } else if raw_action == "noop" {
        let dir_digest = dir_obj.get("archiveDigest").and_then(Value::as_str);
        let existing_digest = existing_dir
            .and_then(|d| d.get("archiveDigest"))
            .and_then(Value::as_str);
        let existing_has_target = existing_dir.is_some_and(|d| {
            let a = d.get("action").and_then(Value::as_str).unwrap_or("");
            a != "noop"
                && a != "recalled"
                && (d
                    .get("archiveDigest")
                    .and_then(Value::as_str)
                    .is_some_and(is_sha256_hex)
                    || d.get("steps")
                        .and_then(Value::as_array)
                        .is_some_and(|s| !s.is_empty()))
        });
        if existing_has_target && (dir_digest.is_none() || dir_digest == existing_digest) {
            existing_dir.unwrap().clone()
        } else {
            directive_val.clone()
        }
    } else if let Some(prev_dir) = existing_dir {
        let dir_has_target = dir_obj
            .get("archiveDigest")
            .and_then(Value::as_str)
            .is_some_and(is_sha256_hex)
            || dir_obj
                .get("steps")
                .and_then(Value::as_array)
                .is_some_and(|s| !s.is_empty());
        if dir_has_target {
            directive_val.clone()
        } else {
            prev_dir.clone()
        }
    } else {
        directive_val.clone()
    };

    let mut cached_entities: Map<String, Value> = existing_obj
        .as_ref()
        .and_then(|o| o.get("entities"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let incoming_specs = if is_authorized_for_entity_cache(dir_obj) {
        scope_directive_entity_specs(dir_obj, extract_directive_entity_specs(dir_obj, None))
    } else {
        Vec::new()
    };
    for spec in incoming_specs {
        let prev = cached_entities
            .get(&spec.entity_id)
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let next_config_overrides = spec
            .config_overrides
            .filter(|v| !v.is_null())
            .or_else(|| prev.get("configOverrides").filter(|v| !v.is_null()).cloned());
        let next_config_digest = spec
            .config_digest
            .or_else(|| next_config_overrides.as_ref().map(compute_config_digest))
            .or_else(|| {
                prev.get("configDigest")
                    .and_then(Value::as_str)
                    .filter(|s| is_sha256_hex(s))
                    .map(String::from)
            });
        let next_secret_digests = spec
            .secret_digests
            .or_else(|| secret_digests_value_to_btree(prev.get("secretDigests")));
        let next_effective_digest = spec
            .effective_config_digest
            .or_else(|| {
                compute_effective_config_digest(
                    next_config_overrides.as_ref(),
                    next_secret_digests.as_ref(),
                )
            })
            .or_else(|| {
                prev.get("effectiveConfigDigest")
                    .and_then(Value::as_str)
                    .filter(|s| is_sha256_hex(s))
                    .map(String::from)
            });

        let mut ent_doc = Map::new();
        ent_doc.insert("entityId".to_string(), Value::String(spec.entity_id.clone()));
        if let Some(p) = spec.product.or_else(|| get_non_empty_str(&prev, "product")) {
            ent_doc.insert("product".to_string(), Value::String(p));
        }
        if let Some(k) = spec.kind.or_else(|| get_non_empty_str(&prev, "kind")) {
            ent_doc.insert("kind".to_string(), Value::String(k));
        }
        if let Some(ad) = spec.archive_digest.or_else(|| {
            prev.get("archiveDigest")
                .and_then(Value::as_str)
                .filter(|s| is_sha256_hex(s))
                .map(String::from)
        }) {
            ent_doc.insert("archiveDigest".to_string(), Value::String(ad));
        }
        if let Some(overrides) = next_config_overrides {
            ent_doc.insert("configOverrides".to_string(), overrides);
        }
        if let Some(cd) = next_config_digest {
            ent_doc.insert("configDigest".to_string(), Value::String(cd));
        }
        if let Some(sd) = next_secret_digests.as_ref().and_then(btree_to_secret_digests_value) {
            ent_doc.insert("secretDigests".to_string(), sd);
        }
        if let Some(ecd) = next_effective_digest {
            ent_doc.insert("effectiveConfigDigest".to_string(), Value::String(ecd));
        }
        let mig = spec
            .migration_mode
            .or_else(|| get_non_empty_str(&prev, "migrationMode"))
            .unwrap_or_else(|| "online".to_string());
        ent_doc.insert("migrationMode".to_string(), Value::String(mig));
        cached_entities.insert(spec.entity_id, Value::Object(ent_doc));
    }

    let mut cache_doc = Map::new();
    cache_doc.insert("cachedAt".to_string(), Value::String(cached_at.to_string()));
    cache_doc.insert(
        "installationId".to_string(),
        Value::String(config.installation_id.clone()),
    );
    cache_doc.insert("directive".to_string(), cached_directive);
    if !cached_entities.is_empty() {
        cache_doc.insert("entities".to_string(), Value::Object(cached_entities));
    }

    let mw = dir_obj
        .get("maintenanceWindow")
        .filter(|v| v.is_object())
        .or_else(|| hb_body.get("maintenanceWindow").filter(|v| v.is_object()))
        .or_else(|| config.maintenance_window.as_ref().filter(|v| v.is_object()))
        .or_else(|| {
            existing_obj
                .as_ref()
                .and_then(|o| o.get("maintenanceWindow"))
                .filter(|v| v.is_object())
        });
    if let Some(mw_val) = mw {
        cache_doc.insert("maintenanceWindow".to_string(), mw_val.clone());
    }

    let sw = dir_obj
        .get("suppressionWindows")
        .and_then(Value::as_array)
        .or_else(|| hb_body.get("suppressionWindows").and_then(Value::as_array));
    if let Some(sw_arr) = sw {
        cache_doc.insert("suppressionWindows".to_string(), Value::Array(sw_arr.clone()));
    } else if !config.suppression_windows.is_empty() {
        cache_doc.insert(
            "suppressionWindows".to_string(),
            Value::Array(config.suppression_windows.clone()),
        );
    } else if let Some(prev_sw) = existing_obj
        .as_ref()
        .and_then(|o| o.get("suppressionWindows"))
        .and_then(Value::as_array)
    {
        cache_doc.insert("suppressionWindows".to_string(), Value::Array(prev_sw.clone()));
    }

    let _ = write_json_atomic_0600(&cache_path, &Value::Object(cache_doc));
}

fn load_airgap_bundle_directive(
    airgap_dir: &Path,
    config: &SpokeRuntimeConfig,
) -> Result<Option<Value>, String> {
    let manifest_path = airgap_dir.join("bundle-manifest.json");
    if !manifest_path.exists() {
        return Ok(None);
    }
    let manifest_text = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("Failed reading airgap manifest '{}': {e}", manifest_path.display()))?;
    let manifest_val: Value = serde_json::from_str(&manifest_text)
        .map_err(|e| format!("Invalid airgap manifest JSON: {e}"))?;
    let manifest = manifest_val
        .as_object()
        .ok_or_else(|| "Airgap bundle-manifest.json must be a JSON object".to_string())?;
    if manifest.get("format").and_then(Value::as_str) != Some("mdn-apollo-airgap-v1") {
        return Err(format!(
            "Unsupported airgap bundle format: {:?}",
            manifest.get("format")
        ));
    }
    if manifest.get("installationId").and_then(Value::as_str)
        != Some(config.installation_id.as_str())
    {
        return Err(format!(
            "Airgap bundle installationId mismatch: expected {}",
            config.installation_id
        ));
    }

    let must_verify_sig =
        config.publisher_public_keys.is_some() || config.require_publisher_signature;
    if must_verify_sig {
        let pub_keys = config.publisher_public_keys.as_ref().ok_or_else(|| {
            "Refusing airgap bundle: publisher signature required but no publisher public keys configured"
                .to_string()
        })?;
        let sig_obj = manifest
            .get("signature")
            .and_then(Value::as_object)
            .ok_or_else(|| "Airgap bundle missing Ed25519 manifest signature".to_string())?;
        if sig_obj.get("algorithm").and_then(Value::as_str) != Some("ed25519") {
            return Err("Invalid airgap bundle manifest signature algorithm".to_string());
        }
        let key_id = sig_obj
            .get("keyId")
            .and_then(Value::as_str)
            .ok_or_else(|| "Airgap bundle manifest signature missing keyId".to_string())?;
        let sig_val = sig_obj
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| "Airgap bundle manifest signature missing value".to_string())?;
        let pub_pem = pub_keys
            .resolve_key_checked(key_id)
            .map_err(|r| format!("Airgap bundle publisher key error ({r})"))?;
        let mut payload = manifest.clone();
        payload.remove("signature");
        let canonical = canonical_json(&Value::Object(payload));
        if !verify_ed25519_base64(canonical.as_bytes(), sig_val, pub_pem)? {
            return Err("Airgap bundle manifest signature verification failed".to_string());
        }
    }

    let sig_path = airgap_dir.join("release-signature.json");
    let release_signature = if sig_path.exists() {
        let text = fs::read_to_string(&sig_path)
            .map_err(|e| format!("Failed reading airgap release-signature.json: {e}"))?;
        Some(
            serde_json::from_str::<Value>(&text)
                .map_err(|e| format!("Invalid airgap release-signature.json: {e}"))?,
        )
    } else {
        None
    };

    let archive_digest = manifest
        .get("archiveDigest")
        .and_then(Value::as_str)
        .filter(|s| is_sha256_hex(s))
        .ok_or_else(|| "Airgap bundle manifest missing valid archiveDigest".to_string())?;
    let product_kind = manifest
        .get("productKind")
        .and_then(Value::as_str)
        .or_else(|| {
            release_signature
                .as_ref()
                .and_then(|s| s.get("kind"))
                .and_then(Value::as_str)
        })
        .unwrap_or("solution");
    let solution = manifest
        .get("solution")
        .and_then(Value::as_str)
        .unwrap_or(&config.target);
    let product_name = manifest
        .get("productName")
        .and_then(Value::as_str)
        .or_else(|| {
            release_signature
                .as_ref()
                .and_then(|s| s.get("solution"))
                .and_then(Value::as_str)
        })
        .unwrap_or(solution);
    let solution_version = manifest
        .get("solutionVersion")
        .and_then(Value::as_str)
        .unwrap_or("0.0.0");
    let migration_mode = manifest
        .get("migrationMode")
        .and_then(Value::as_str)
        .unwrap_or_else(|| default_migration_mode(product_kind));

    let mut dir_obj = Map::new();
    dir_obj.insert("action".to_string(), Value::String("apply".to_string()));
    dir_obj.insert(
        "reason".to_string(),
        Value::String("local_airgap_bundle".to_string()),
    );
    dir_obj.insert("kind".to_string(), Value::String(product_kind.to_string()));
    dir_obj.insert("product".to_string(), Value::String(product_name.to_string()));
    dir_obj.insert(
        "productVersion".to_string(),
        Value::String(solution_version.to_string()),
    );
    dir_obj.insert("solution".to_string(), Value::String(solution.to_string()));
    dir_obj.insert(
        "solutionVersion".to_string(),
        Value::String(solution_version.to_string()),
    );
    dir_obj.insert(
        "archiveDigest".to_string(),
        Value::String(archive_digest.to_string()),
    );
    dir_obj.insert(
        "migrationMode".to_string(),
        Value::String(migration_mode.to_string()),
    );
    if let Some(oci) = manifest.get("ociImage").filter(|v| !v.is_null()) {
        dir_obj.insert("ociImage".to_string(), oci.clone());
    }
    if let Some(prov) = manifest.get("evolve_provenance").filter(|v| !v.is_null()) {
        dir_obj.insert("evolve_provenance".to_string(), prov.clone());
    }
    if let Some(sealed) = manifest.get("sealed").filter(|v| v.is_boolean()) {
        dir_obj.insert("sealed".to_string(), sealed.clone());
    }
    if let Some(pt) = manifest.get("plaintextSha256").filter(|v| v.is_string()) {
        dir_obj.insert("plaintextSha256".to_string(), pt.clone());
    }
    if let Some(prev_digest) = manifest.get("expectedPreviousDigest").filter(|v| !v.is_null()) {
        dir_obj.insert("expectedPreviousDigest".to_string(), prev_digest.clone());
    }
    if let Some(sig) = release_signature {
        dir_obj.insert("releaseSignature".to_string(), sig);
    }

    Ok(Some(Value::Object(dir_obj)))
}

async fn locate_local_verified_artifact(
    step: &RolloutStepSpec,
    config: &SpokeRuntimeConfig,
    work_dir: &Path,
    is_rollback: bool,
) -> Result<Option<StagedArtifact>, String> {
    if !is_sha256_hex(&step.archive_digest) {
        return Err(format!(
            "Invalid cached directive archiveDigest: {}",
            step.archive_digest
        ));
    }
    if let Some(ref oci) = step.oci_image {
        if !is_valid_oci_image(oci) {
            return Err(format!(
                "Refusing offline rollout: invalid ociImage digest reference '{oci}'"
            ));
        }
    }
    let must_verify_sig =
        config.publisher_public_keys.is_some() || config.require_publisher_signature;
    if must_verify_sig && step.release_signature.is_none() {
        return Err(
            "Refusing offline rollout: cached directive missing publisher Ed25519 release signature"
                .to_string(),
        );
    }
    if let Some(ref sig_env) = step.release_signature {
        assert_step_matches_release_signature_for_mode(step, sig_env, is_rollback)?;
        if must_verify_sig {
            let pub_keys = config.publisher_public_keys.as_ref().ok_or_else(|| {
                "Refusing offline rollout: publisher signature required but no publisher public keys configured"
                    .to_string()
            })?;
            verify_release_attestation(sig_env, pub_keys).map_err(|reason| {
                format!("Refusing offline rollout: publisher signature invalid ({reason})")
            })?;
        }
    }

    let mut search_paths: Vec<PathBuf> = Vec::new();
    if let Some(ref cache_dir) = config.archive_cache_dir {
        search_paths.push(cache_dir.join(format!("{}.tar.gz", step.archive_digest)));
        search_paths.push(cache_dir.join(format!("{}.mdn-sealed", step.archive_digest)));
    }
    if let Some(ref airgap_dir) = config.local_airgap_dir {
        search_paths.push(airgap_dir.join(format!("{}.tar.gz", step.archive_digest)));
        search_paths.push(airgap_dir.join(format!("{}.mdn-sealed", step.archive_digest)));
        search_paths.push(airgap_dir.join("archive.tar.gz"));
        search_paths.push(airgap_dir.join("archive.mdn-sealed"));
    }

    let mut matched_src: Option<PathBuf> = None;
    for candidate in search_paths {
        if candidate.exists() && verify_file_sha256(&candidate, &step.archive_digest).await {
            matched_src = Some(candidate);
            break;
        }
    }

    let Some(src_path) = matched_src else {
        if step.oci_image.is_some() && step.artifact_path.as_deref().unwrap_or("").is_empty() {
            verify_archive_evolve_provenance_integrity(step, None, None)?;
            return Ok(None);
        }
        return Err(format!(
            "Offline reconciliation failed: verified local archive for {} not found in archiveCacheDir or localAirgapDir",
            step.archive_digest
        ));
    };

    let dest_path = work_dir.join(format!("{}.tar.gz", step.archive_digest));
    tokio::fs::copy(&src_path, &dest_path)
        .await
        .map_err(|e| format!("Failed copying verified local archive: {e}"))?;
    let _ = fs::set_permissions(&dest_path, fs::Permissions::from_mode(0o600));

    let hint = src_path
        .file_name()
        .and_then(|n| n.to_str())
        .or(step.artifact_path.as_deref());
    let staged = finalize_staged_artifact(
        step,
        &dest_path,
        work_dir,
        hint,
        false,
        None,
        config.publisher_public_keys.as_ref(),
        config.decryption_private_key_pem.as_deref(),
        config.decryption_kek.as_deref(),
        config.decryption_recipient_id.as_deref(),
        Some(&config.customer),
    )?;
    Ok(Some(staged))
}

fn heal_drifted_entity_configs(
    config_dir: &Path,
    drifted_configs: &[DriftedConfigItem],
    secret_drift: &[Value],
    state: &LocalState,
) -> Result<(Vec<(String, String, String)>, Map<String, Value>), String> {
    let mut healed = Vec::new();
    let mut next_entities = state
        .entities
        .as_ref()
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for item in drifted_configs {
        let (_cfg_path, digest) = materialize_entity_config(
            config_dir,
            &item.entity_id,
            &item.config_overrides,
            Some(&item.expected_digest),
        )?;
        let mut ent_entry = next_entities
            .get(&item.entity_id)
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        if let Some(p) = get_non_empty_str(&item.entity, "product") {
            ent_entry.insert("product".to_string(), Value::String(p));
        }
        if let Some(k) = get_non_empty_str(&item.entity, "kind") {
            ent_entry.insert("kind".to_string(), Value::String(k));
        }
        if let Some(ad) = item
            .entity
            .get("archiveDigest")
            .and_then(Value::as_str)
            .filter(|s| is_sha256_hex(s))
        {
            ent_entry.insert("archiveDigest".to_string(), Value::String(ad.to_string()));
        }
        ent_entry.insert("configDigest".to_string(), Value::String(digest.clone()));
        let ent_sec_digests = secret_digests_value_to_btree(item.entity.get("secretDigests"))
            .or_else(|| secret_digests_value_to_btree(ent_entry.get("secretDigests")));
        if let Some(sd_val) = ent_sec_digests.as_ref().and_then(btree_to_secret_digests_value) {
            ent_entry.insert("secretDigests".to_string(), sd_val);
        }
        let eff_digest =
            compute_effective_config_digest(Some(&item.config_overrides), ent_sec_digests.as_ref())
                .or_else(|| {
                    item.entity
                        .get("effectiveConfigDigest")
                        .and_then(Value::as_str)
                        .filter(|s| is_sha256_hex(s))
                        .map(String::from)
                });
        if let Some(ecd) = eff_digest {
            ent_entry.insert("effectiveConfigDigest".to_string(), Value::String(ecd));
        }
        let has_ent_secret_drift = secret_drift
            .iter()
            .any(|s| s.get("entityId").and_then(Value::as_str) == Some(item.entity_id.as_str()));
        ent_entry.insert(
            "status".to_string(),
            Value::String(
                if has_ent_secret_drift {
                    "secret_drift"
                } else {
                    "converged"
                }
                .to_string(),
            ),
        );
        next_entities.insert(item.entity_id.clone(), Value::Object(ent_entry));
        healed.push((item.entity_id.clone(), digest, item.reason.clone()));
    }
    Ok((healed, next_entities))
}

fn mark_entities_secret_drift(base: Option<&Value>, secret_drift: &[Value]) -> Option<Value> {
    if secret_drift.is_empty() {
        return base.cloned();
    }
    let mut map = base
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for item in secret_drift {
        if let Some(eid) = item
            .get("entityId")
            .and_then(Value::as_str)
            .filter(|s| validate_safe_entity_id(s).is_ok())
        {
            let mut ent = map
                .get(eid)
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            ent.insert("status".to_string(), Value::String("secret_drift".to_string()));
            map.insert(eid.to_string(), Value::Object(ent));
        }
    }
    if map.is_empty() {
        None
    } else {
        Some(Value::Object(map))
    }
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_offline(
    client: &reqwest::Client,
    config: &SpokeRuntimeConfig,
    state: &LocalState,
    effective_health_status: &str,
    effective_last_verified_at: Option<String>,
    effective_checks: &Value,
    effective_metrics: Option<&Value>,
    clock: &MonotonicClock,
    hub_error: &str,
) -> Result<Value, String> {
    let mut cached_mw: Option<Value> = None;
    let mut cached_sw: Vec<Value> = Vec::new();
    let mut directive_opt: Option<Value> = None;
    let mut cached_entities: Option<Map<String, Value>> = None;

    if let Some(cache_path) = resolve_desired_state_cache_path(config) {
        if cache_path.exists() {
            let text = fs::read_to_string(&cache_path).map_err(|e| {
                format!(
                    "Failed reading desired-state cache '{}': {e}",
                    cache_path.display()
                )
            })?;
            let cache_val: Value = serde_json::from_str(&text)
                .map_err(|e| format!("Invalid desired-state cache JSON: {e}"))?;
            let cache_obj = cache_val
                .as_object()
                .ok_or_else(|| "Desired-state cache must be a JSON object".to_string())?;
            if let Some(inst) = cache_obj.get("installationId").and_then(Value::as_str) {
                if inst != config.installation_id {
                    return Err(format!(
                        "Desired-state cache installationId ({inst}) does not match configured installationId ({})",
                        config.installation_id
                    ));
                }
            }
            cached_mw = cache_obj.get("maintenanceWindow").cloned();
            if let Some(arr) = cache_obj.get("suppressionWindows").and_then(Value::as_array) {
                cached_sw = arr.clone();
            }
            if let Some(dir) = cache_obj.get("directive").filter(|v| v.is_object()) {
                directive_opt = Some(dir.clone());
            }
            if let Some(ents) = cache_obj.get("entities").and_then(Value::as_object) {
                if !ents.is_empty() {
                    cached_entities = Some(ents.clone());
                }
            }
        }
    }

    if let Some(ref airgap_dir) = config.local_airgap_dir {
        if let Some(airgap_dir_val) = load_airgap_bundle_directive(airgap_dir, config)? {
            let cache_has_actionable = directive_opt.as_ref().is_some_and(|d| {
                matches!(
                    d.get("action").and_then(Value::as_str),
                    Some("apply" | "apply_plan" | "rollback")
                )
            });
            if !cache_has_actionable {
                directive_opt = Some(airgap_dir_val);
            }
        }
    }

    let has_cached_entities = cached_entities.as_ref().is_some_and(|m| !m.is_empty());
    if directive_opt.is_none() && !has_cached_entities {
        return Err(format!(
            "Hub unreachable ({hub_error}) and no local desired-state cache or airgap bundle available"
        ));
    }

    let directive_val = directive_opt
        .unwrap_or_else(|| json!({ "action": "noop", "reason": "entities_only_cache" }));
    let directive_obj = directive_val
        .as_object()
        .ok_or_else(|| "Invalid cached desired-state directive".to_string())?;
    let raw_action = directive_obj
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("noop");
    let raw_reason = directive_obj
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("none");

    let config_dir = resolve_config_dir(config);
    let secrets_dir = resolve_secrets_dir(config);
    let (drifted_configs, secret_drift) = inspect_offline_entity_drift(
        cached_entities.as_ref(),
        config_dir.as_deref(),
        secrets_dir.as_deref(),
    );

    if raw_action == "recalled" {
        let mut resp = json!({
            "action": "offline_deferred",
            "offline": true,
            "reason": "recalled",
            "hubError": hub_error,
            "directive": directive_val,
        });
        if !secret_drift.is_empty() {
            resp["secretDrift"] = Value::Array(secret_drift);
        }
        return Ok(resp);
    }

    let has_steps = directive_obj
        .get("steps")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let has_target_digest = directive_obj
        .get("archiveDigest")
        .and_then(Value::as_str)
        .is_some_and(is_sha256_hex);

    let archive_actionable = raw_action != "noop"
        && raw_action != "apply_config"
        && (has_target_digest || has_steps);

    let effective_action = if raw_action == "apply_plan" || (raw_action == "blocked" && has_steps) {
        "apply_plan"
    } else if raw_action == "rollback" {
        "rollback"
    } else {
        "apply"
    };
    let is_rollback_directive = effective_action == "rollback";
    let single_kind = directive_obj
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("solution")
        .to_string();
    let is_hot_small_package =
        (effective_action == "apply" || is_rollback_directive)
            && is_hot_small_package_kind(&single_kind);

    let directive_solution = directive_obj
        .get("solution")
        .and_then(Value::as_str)
        .unwrap_or(&state.solution)
        .to_string();
    let directive_solution_version = directive_obj
        .get("solutionVersion")
        .and_then(Value::as_str)
        .unwrap_or(&state.solution_version)
        .to_string();
    let directive_archive_digest = directive_obj
        .get("archiveDigest")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    let steps = if archive_actionable {
        if let Some(expected_prev) = directive_obj
            .get("expectedPreviousDigest")
            .filter(|v| !v.is_null())
        {
            let Some(expected_prev_str) = expected_prev.as_str().filter(|s| is_sha256_hex(s)) else {
                return Ok(json!({
                    "action": "offline_blocked",
                    "offline": true,
                    "reason": "expected_previous_digest_invalid",
                    "archiveDigest": directive_archive_digest,
                    "hubError": hub_error,
                    "directive": directive_val,
                }));
            };
            if state.archive_digest.as_deref() != Some(expected_prev_str)
                && state.archive_digest.as_deref() != Some(directive_archive_digest.as_str())
            {
                return Ok(json!({
                    "action": "offline_blocked",
                    "offline": true,
                    "reason": format!(
                        "expected_previous_digest_mismatch: expected {expected_prev_str}, got {}",
                        state.archive_digest.as_deref().unwrap_or("none")
                    ),
                    "archiveDigest": directive_archive_digest,
                    "hubError": hub_error,
                    "directive": directive_val,
                }));
            }
        }
        parse_directive_steps(directive_obj, effective_action)?
    } else {
        Vec::new()
    };

    let only_secret_drift_blocked = effective_health_status == "degraded"
        && state.blocked_reason.as_deref() == Some("offline_secret_drift_requires_hub");
    let state_is_healthy = effective_health_status == "healthy"
        || only_secret_drift_blocked
        || (effective_health_status == "unknown"
            && config.health_probes.is_none()
            && config.health_url.is_none()
            && state.blocked_reason.is_none()
            && matches!(state.last_verified_at, VerifiedTimestamp::Iso(_)));

    let archive_converged = if !archive_actionable {
        true
    } else if is_hot_small_package {
        !directive_archive_digest.is_empty()
            && state.overlay_digest.as_deref() == Some(directive_archive_digest.as_str())
            && state_is_healthy
    } else if effective_action == "apply_plan" {
        !directive_archive_digest.is_empty()
            && state.archive_digest.as_deref() == Some(directive_archive_digest.as_str())
            && state_is_healthy
            && steps.iter().all(|s| {
                state
                    .components
                    .as_ref()
                    .and_then(Value::as_object)
                    .and_then(|comps| comps.get(&s.product))
                    .and_then(Value::as_object)
                    .and_then(|c| {
                        c.get("archiveDigest")
                            .or_else(|| c.get("digest"))
                            .and_then(Value::as_str)
                    })
                    == Some(s.archive_digest.as_str())
            })
    } else {
        !directive_archive_digest.is_empty()
            && state.archive_digest.as_deref() == Some(directive_archive_digest.as_str())
            && state_is_healthy
    };

    let now_ms = Utc::now().timestamp_millis();
    let mut all_suppression = cached_sw;
    all_suppression.extend(config.suppression_windows.iter().cloned());
    if let Some(dir_sw) = directive_obj
        .get("suppressionWindows")
        .and_then(Value::as_array)
    {
        all_suppression.extend(dir_sw.iter().cloned());
    }
    let effective_mw = config
        .maintenance_window
        .as_ref()
        .or(cached_mw.as_ref())
        .or_else(|| directive_obj.get("maintenanceWindow"));

    if archive_converged {
        if !drifted_configs.is_empty() {
            for win in &all_suppression {
                if is_suppression_window_active(win, &config.installation_id, &config.customer, now_ms)
                {
                    let mut resp = json!({
                        "action": "offline_deferred",
                        "offline": true,
                        "reason": "suppression_window_active",
                        "window": win,
                        "driftedEntities": drifted_configs.iter().map(|d| d.entity_id.clone()).collect::<Vec<_>>(),
                        "hubError": hub_error,
                        "directive": directive_val,
                    });
                    if !secret_drift.is_empty() {
                        resp["secretDrift"] = Value::Array(secret_drift);
                    }
                    return Ok(resp);
                }
            }
            if let Some(mw) = effective_mw.filter(|v| v.is_object()) {
                let enforce_all = mw
                    .get("enforceForAll")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let any_maintenance = drifted_configs
                    .iter()
                    .any(|d| d.migration_mode == "maintenance");
                if (enforce_all || any_maintenance) && !is_within_maintenance_window(mw, now_ms) {
                    let mut resp = json!({
                        "action": "offline_deferred",
                        "offline": true,
                        "reason": "outside_maintenance_window",
                        "driftedEntities": drifted_configs.iter().map(|d| d.entity_id.clone()).collect::<Vec<_>>(),
                        "hubError": hub_error,
                        "directive": directive_val,
                    });
                    if !secret_drift.is_empty() {
                        resp["secretDrift"] = Value::Array(secret_drift);
                    }
                    return Ok(resp);
                }
            }

            let cfg_dir = config_dir.as_deref().ok_or_else(|| {
                "Offline config self-heal requires configDir or receiptFile".to_string()
            })?;
            let (healed, next_entities) =
                heal_drifted_entity_configs(cfg_dir, &drifted_configs, &secret_drift, state)?;
            let healed_ids: Vec<String> = healed.iter().map(|(id, _, _)| id.clone()).collect();
            let mut healed_digests = Map::new();
            for (id, d, _) in &healed {
                healed_digests.insert(id.clone(), Value::String(d.clone()));
            }
            let primary_id = if !state.solution.is_empty()
                && next_entities.contains_key(&state.solution)
            {
                Some(state.solution.clone())
            } else {
                healed_ids.first().cloned()
            };
            let next_primary_config_digest = primary_id
                .as_deref()
                .and_then(|pid| next_entities.get(pid))
                .and_then(|e| e.get("configDigest"))
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| state.config_digest.clone());

            let next_state = LocalState {
                config_digest: next_primary_config_digest,
                entities: if next_entities.is_empty() {
                    None
                } else {
                    Some(Value::Object(next_entities))
                },
                ..state.clone()
            };
            let probe_iso = clock.current_iso();
            let post_probe = run_configured_probes(client, config, &next_state, &probe_iso).await;
            let has_secret_drift = !secret_drift.is_empty();
            let probe_ok = post_probe.as_ref().is_none_or(|p| p.ok);
            let post_health_status = if !probe_ok {
                "unhealthy"
            } else if has_secret_drift {
                "degraded"
            } else {
                "healthy"
            };
            let post_verified_at = if probe_ok && !has_secret_drift {
                post_probe
                    .as_ref()
                    .and_then(|p| p.last_verified_at.clone())
                    .or_else(|| Some(probe_iso.clone()))
            } else {
                effective_last_verified_at.clone()
            };
            let post_blocked = if !probe_ok {
                post_probe
                    .as_ref()
                    .and_then(|p| p.blocked_reason.clone())
                    .or_else(|| Some("offline_probe_failed".to_string()))
            } else if has_secret_drift {
                Some("offline_secret_drift_requires_hub".to_string())
            } else {
                None
            };
            let mut post_checks_map = post_probe
                .as_ref()
                .and_then(|p| p.checks.as_object().cloned())
                .or_else(|| effective_checks.as_object().cloned())
                .unwrap_or_default();
            post_checks_map.insert(
                "offlineConfigReconcile".to_string(),
                json!({
                    "healedEntities": healed_ids,
                    "at": probe_iso,
                }),
            );
            if has_secret_drift {
                post_checks_map.insert("secretDrift".to_string(), Value::Array(secret_drift.clone()));
            }
            let post_checks_val = Value::Object(post_checks_map);
            let post_metrics = post_probe
                .as_ref()
                .and_then(|p| p.metrics.as_ref())
                .or(effective_metrics);

            if let Some(ref receipt_path) = config.receipt_file {
                let prev_rec = read_existing_receipt_map(receipt_path);
                let mut persisted_state = next_state.clone();
                if has_secret_drift {
                    persisted_state.entities =
                        mark_entities_secret_drift(persisted_state.entities.as_ref(), &secret_drift);
                }
                let rec_val = build_persisted_receipt_with_metrics(
                    &prev_rec,
                    &Map::new(),
                    &persisted_state,
                    post_verified_at.as_deref(),
                    post_health_status,
                    Some(&post_checks_val),
                    post_metrics,
                    post_blocked.as_deref(),
                    None,
                );
                write_json_atomic_0600(receipt_path, &rec_val)?;
            }

            let mut resp = json!({
                "action": "offline_config_applied",
                "offline": true,
                "reason": if has_secret_drift {
                    "offline_config_healed_with_secret_drift"
                } else {
                    "offline_config_drift_reconciled"
                },
                "healedEntities": healed_ids,
                "configDigests": Value::Object(healed_digests),
                "healthStatus": post_health_status,
                "lastVerifiedAt": post_verified_at,
                "hubError": hub_error,
                "directive": directive_val,
            });
            if has_secret_drift {
                resp["secretDrift"] = Value::Array(secret_drift);
            }
            return Ok(resp);
        }

        if !secret_drift.is_empty() {
            if let Some(ref receipt_path) = config.receipt_file {
                if receipt_path.exists() {
                    let prev_rec = read_existing_receipt_map(receipt_path);
                    let mut checks_map = effective_checks.as_object().cloned().unwrap_or_default();
                    checks_map.insert("secretDrift".to_string(), Value::Array(secret_drift.clone()));
                    let checks_val = Value::Object(checks_map);
                    let mut drifted_state = state.clone();
                    drifted_state.entities =
                        mark_entities_secret_drift(state.entities.as_ref(), &secret_drift);
                    let rec_val = build_persisted_receipt_with_metrics(
                        &prev_rec,
                        &Map::new(),
                        &drifted_state,
                        effective_last_verified_at.as_deref(),
                        "degraded",
                        Some(&checks_val),
                        effective_metrics,
                        Some("offline_secret_drift_requires_hub"),
                        None,
                    );
                    let _ = write_json_atomic_0600(receipt_path, &rec_val);
                }
            }
            return Ok(json!({
                "action": "offline_blocked",
                "offline": true,
                "reason": "offline_secret_drift_requires_hub",
                "secretDrift": secret_drift,
                "hubError": hub_error,
                "directive": directive_val,
            }));
        }

        return Ok(json!({
            "action": "offline_noop",
            "offline": true,
            "reason": if archive_actionable || raw_action == "noop" {
                "in_sync"
            } else if has_cached_entities {
                "entities_in_sync"
            } else {
                raw_reason
            },
            "hubError": hub_error,
            "directive": directive_val,
        }));
    }

    if !is_rollback_directive
        && !directive_archive_digest.is_empty()
        && state.failed_target_digest.as_deref() == Some(directive_archive_digest.as_str())
    {
        return Ok(json!({
            "action": "offline_deferred",
            "offline": true,
            "reason": "circuit_breaker_failed_target_digest",
            "archiveDigest": directive_archive_digest,
            "hubError": hub_error,
            "directive": directive_val,
        }));
    }

    if is_rollback_directive {
        let is_irrev = directive_is_irreversible_rollback(directive_obj, &steps);
        let force_irrev = directive_allows_irreversible_rollback(directive_obj, config);
        if is_irrev && !force_irrev {
            return Ok(json!({
                "action": "offline_deferred",
                "offline": true,
                "reason": "irreversible_migration_blocked",
                "archiveDigest": directive_archive_digest,
                "hubError": hub_error,
                "directive": directive_val,
            }));
        }
    }

    for win in &all_suppression {
        if is_suppression_window_active(win, &config.installation_id, &config.customer, now_ms) {
            return Ok(json!({
                "action": "offline_deferred",
                "offline": true,
                "reason": "suppression_window_active",
                "window": win,
                "hubError": hub_error,
                "directive": directive_val,
            }));
        }
    }

    if let Some(mw) = effective_mw.filter(|v| v.is_object()) {
        let enforce_all = mw
            .get("enforceForAll")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let any_maintenance = steps.iter().any(|s| s.migration_mode == "maintenance");
        if (enforce_all || any_maintenance) && !is_within_maintenance_window(mw, now_ms) {
            return Ok(json!({
                "action": "offline_deferred",
                "offline": true,
                "reason": "outside_maintenance_window",
                "hubError": hub_error,
                "directive": directive_val,
            }));
        }
    }

    let Some(ref adapter) = config.adapter else {
        return Err("Offline Spoke apply requires an absolute path to rollout adapter".to_string());
    };
    if !Path::new(adapter).is_absolute() {
        return Err("Offline Spoke apply requires an absolute path to rollout adapter".to_string());
    }

    let work_dir = TempWorkDir::create()?;
    let mut staged_steps: Vec<(RolloutStepSpec, Option<StagedArtifact>)> =
        Vec::with_capacity(steps.len());
    for step in &steps {
        let staged =
            locate_local_verified_artifact(step, config, &work_dir.path, is_rollback_directive)
                .await?;
        staged_steps.push((step.clone(), staged));
    }

    // Heal any drifted cached entity configs BEFORE invoking the adapter so the adapter
    // observes canonical configs and fails closed before mutating binaries if config healing fails.
    let mut healed_entity_ids: Vec<String> = Vec::new();
    let mut next_config_digest = state.config_digest.clone();
    let mut next_entities = state.entities.clone();
    if !drifted_configs.is_empty() {
        if let Some(cfg_dir) = config_dir.as_deref() {
            let (healed, updated_ents) =
                heal_drifted_entity_configs(cfg_dir, &drifted_configs, &secret_drift, state)?;
            healed_entity_ids = healed.iter().map(|(id, _, _)| id.clone()).collect();
            let primary_id = if updated_ents.contains_key(&directive_solution) {
                Some(directive_solution.clone())
            } else {
                healed_entity_ids.first().cloned()
            };
            if let Some(cd) = primary_id
                .as_deref()
                .and_then(|pid| updated_ents.get(pid))
                .and_then(|e| e.get("configDigest"))
                .and_then(Value::as_str)
            {
                next_config_digest = Some(cd.to_string());
            }
            if !updated_ents.is_empty() {
                next_entities = Some(Value::Object(updated_ents));
            }
        }
    }

    let mut updated_components = state
        .components
        .as_ref()
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut applied_receipts = Vec::new();
    let mut final_receipt: Option<Value> = None;
    let mut live_main: Option<LiveMainState> = None;
    let mut live_overlay: Option<LiveOverlayState> = None;

    for (step, staged) in &staged_steps {
        let mutates_main = step_mutates_main_solution(
            step,
            effective_action,
            &directive_solution,
            &directive_archive_digest,
            is_hot_small_package,
        );
        let mutates_overlay = is_hot_small_package_kind(&step.kind);
        let effective_step_prov: Option<Value> = step
            .evolve_provenance
            .clone()
            .filter(|v| !v.is_null())
            .or_else(|| {
                step.release_signature
                    .as_ref()
                    .and_then(Value::as_object)
                    .and_then(|s| s.get("evolve_provenance"))
                    .filter(|v| !v.is_null())
                    .cloned()
            })
            .map(|v| validate_evolve_provenance(&v))
            .transpose()?;

        let adapter_digest = staged
            .as_ref()
            .and_then(|s| s.plaintext_sha256.as_deref())
            .unwrap_or(&step.archive_digest);
        let step_config_digest = next_entities
            .as_ref()
            .and_then(Value::as_object)
            .and_then(|ents| ents.get(&step.product))
            .and_then(Value::as_object)
            .and_then(|e| e.get("configDigest"))
            .and_then(Value::as_str)
            .or(next_config_digest.as_deref());
        let receipt = run_adapter_async(AdapterExecOptions {
            adapter,
            target: &config.target,
            archive_digest: adapter_digest,
            archive_path: staged.as_ref().map(|s| s.path.as_path()),
            migration_mode: &step.migration_mode,
            product_name: Some(&step.product),
            product_version: Some(&step.to_version),
            product_kind: Some(&step.kind),
            oci_image: step.oci_image.as_deref(),
            evolve_provenance: effective_step_prov.as_ref(),
            is_rollback: is_rollback_directive,
            config_dir: config_dir.as_deref(),
            secrets_dir: secrets_dir.as_deref(),
            entity_id: Some(&step.product),
            config_digest: step_config_digest,
            timeout_ms: config.adapter_timeout_ms,
        })
        .await?;

        let r_target = receipt.get("target").and_then(Value::as_str);
        let r_digest = receipt.get("digest").and_then(Value::as_str);
        if r_target != Some(config.target.as_str())
            || (r_digest != Some(adapter_digest) && r_digest != Some(step.archive_digest.as_str()))
        {
            return Err(format!(
                "Offline adapter receipt mismatch on step {}@{}",
                step.product, step.to_version
            ));
        }

        // NEVER fabricate active_candidate_digest / evolve_provenance from directive when offline
        // adapter omits live readback; fail closed if adapter returns a contradicting digest!
        let rec_inst_opt = receipt_installation_obj(Some(&receipt));
        let live_step_prov = rec_inst_opt
            .as_ref()
            .and_then(|inst| inst.get("evolve_provenance"))
            .filter(|v| v.is_object())
            .map(validate_evolve_provenance)
            .transpose()?;
        let live_step_cand = rec_inst_opt
            .as_ref()
            .and_then(|inst| {
                inst.get("active_candidate_digest")
                    .and_then(Value::as_str)
                    .map(String::from)
            })
            .or_else(|| {
                live_step_prov.as_ref().and_then(|p| {
                    p.get("candidate_digest")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
            });
        if let (Some(ref expected_prov), Some(ref live_cand)) =
            (&effective_step_prov, &live_step_cand)
        {
            if let Some(expected_cand) = expected_prov.get("candidate_digest").and_then(Value::as_str) {
                if live_cand != expected_cand {
                    return Err(format!(
                        "Offline adapter live active_candidate_digest ({live_cand}) does not match expected candidate_digest ({expected_cand}) on step {}@{}",
                        step.product, step.to_version
                    ));
                }
            }
        }
        let resolved_step_prov = if live_step_prov.is_some() {
            live_step_prov
        } else if let (Some(ref expected_prov), Some(ref live_cand)) =
            (&effective_step_prov, &live_step_cand)
        {
            if expected_prov.get("candidate_digest").and_then(Value::as_str)
                == Some(live_cand.as_str())
            {
                Some(expected_prov.clone())
            } else {
                None
            }
        } else {
            None
        };
        let resolved_step_prov_obj = resolved_step_prov.as_ref().and_then(Value::as_object);
        let resolved_step_cand = live_step_cand;
        let resolved_step_prop = rec_inst_opt
            .as_ref()
            .and_then(|inst| {
                inst.get("active_proposal_id")
                    .and_then(Value::as_str)
                    .map(String::from)
            })
            .or_else(|| {
                resolved_step_prov_obj.and_then(|p| {
                    p.get("proposal_id")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
            });
        let resolved_step_eval = rec_inst_opt
            .as_ref()
            .and_then(|inst| {
                inst.get("active_eval_run_id")
                    .and_then(Value::as_str)
                    .map(String::from)
            })
            .or_else(|| {
                resolved_step_prov_obj.and_then(|p| {
                    p.get("eval_run_id")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
            });

        let step_resolved_oci = step.oci_image.clone().or_else(|| {
            rec_inst_opt.as_ref().and_then(|inst| {
                inst.get("ociImage")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            })
        });
        let mut comp_entry = json!({
            "version": step.to_version,
            "archiveDigest": step.archive_digest,
            "kind": step.kind,
        });
        if let Some(obj) = comp_entry.as_object_mut() {
            if let Some(ref oci) = step_resolved_oci {
                obj.insert("ociImage".to_string(), Value::String(oci.clone()));
            }
            if let Some(ref cd) = resolved_step_cand {
                obj.insert("active_candidate_digest".to_string(), Value::String(cd.clone()));
            }
            if let Some(ref pid) = resolved_step_prop {
                obj.insert("active_proposal_id".to_string(), Value::String(pid.clone()));
            }
            if let Some(ref eid) = resolved_step_eval {
                obj.insert("active_eval_run_id".to_string(), Value::String(eid.clone()));
            }
            if let Some(ref ep) = resolved_step_prov {
                obj.insert("evolve_provenance".to_string(), ep.clone());
            }
        }
        updated_components.insert(step.product.clone(), comp_entry);
        merge_components_from_receipt(&mut updated_components, &receipt);

        if mutates_main {
            live_main = Some(LiveMainState {
                solution: directive_solution.clone(),
                version: step.to_version.clone(),
                archive_digest: step.archive_digest.clone(),
                plaintext_sha256: staged.as_ref().and_then(|s| s.plaintext_sha256.clone()),
                oci_image: step_resolved_oci.clone(),
                active_candidate_digest: resolved_step_cand.clone(),
                active_proposal_id: resolved_step_prop.clone(),
                active_eval_run_id: resolved_step_eval.clone(),
                evolve_provenance: resolved_step_prov.clone(),
                receipt: receipt.clone(),
            });
        }
        if mutates_overlay {
            let prev_config_digest = live_overlay.as_ref().and_then(|o| o.config_digest.clone());
            live_overlay = Some(LiveOverlayState {
                digest: rec_inst_opt
                    .as_ref()
                    .and_then(|inst| extract_hot_package_digest(inst, Some(&step.kind)))
                    .or_else(|| Some(step.archive_digest.clone())),
                config_digest: rec_inst_opt
                    .as_ref()
                    .and_then(|inst| get_non_empty_str(inst, "overlayConfigDigest"))
                    .or(prev_config_digest)
                    .or_else(|| state.overlay_config_digest.clone()),
                active_candidate_digest: resolved_step_cand.clone(),
                active_proposal_id: resolved_step_prop.clone(),
                active_eval_run_id: resolved_step_eval.clone(),
                evolve_provenance: resolved_step_prov.clone(),
            });
        }
        applied_receipts.push(json!({
            "product": step.product,
            "version": step.to_version,
            "receipt": receipt,
        }));
        final_receipt = Some(receipt);
    }

    let final_inst = final_receipt
        .as_ref()
        .and_then(|r| r.get("installation"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let reported_archive_digest = if is_hot_small_package {
        state
            .archive_digest
            .clone()
            .or_else(|| final_inst.get("digest").and_then(Value::as_str).map(String::from))
            .unwrap_or_else(|| directive_archive_digest.clone())
    } else {
        directive_archive_digest.clone()
    };
    let reported_solution_version = if is_hot_small_package {
        state.solution_version.clone()
    } else {
        directive_solution_version.clone()
    };
    let reported_oci_image = if let Some(ref m) = live_main {
        m.oci_image.clone()
    } else {
        final_inst
            .get("ociImage")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| state.oci_image.clone())
    };
    let reported_overlay_digest = live_overlay
        .as_ref()
        .and_then(|o| o.digest.clone())
        .or_else(|| resolve_preserved_hot_package_digest(&final_inst, state.overlay_digest.as_deref()))
        .or_else(|| {
            if is_hot_small_package {
                Some(directive_archive_digest.clone())
            } else {
                state.overlay_digest.clone()
            }
        });
    let reported_overlay_config_digest = live_overlay
        .as_ref()
        .and_then(|o| o.config_digest.clone())
        .or_else(|| get_non_empty_str(&final_inst, "overlayConfigDigest"))
        .or_else(|| state.overlay_config_digest.clone());
    let reported_plaintext_sha256 = if let Some(ref m) = live_main {
        m.plaintext_sha256.clone()
    } else {
        state.plaintext_sha256.clone()
    };
    let post_ontology_release = final_inst
        .get("release")
        .and_then(Value::as_str)
        .map(String::from)
        .or_else(|| state.ontology_release.clone());
    let post_projection = final_inst
        .get("projection")
        .and_then(Value::as_str)
        .map(String::from)
        .or_else(|| state.projection_fingerprint.clone());
    let post_foundry_version = updated_components
        .get("mdn-foundry")
        .and_then(Value::as_object)
        .and_then(|c| c.get("version"))
        .and_then(Value::as_str)
        .map(String::from)
        .or_else(|| state.foundry_version.clone());

    let next_state = LocalState {
        solution: directive_solution.clone(),
        solution_version: reported_solution_version,
        archive_digest: Some(reported_archive_digest.clone()),
        oci_image: reported_oci_image,
        foundry_version: post_foundry_version,
        ontology_release: post_ontology_release.clone(),
        projection_fingerprint: post_projection,
        pipeline_digests: state.pipeline_digests.clone(),
        overlay_digest: reported_overlay_digest,
        overlay_config_digest: reported_overlay_config_digest,
        config_digest: next_config_digest,
        secret_digests: state.secret_digests.clone(),
        entities: next_entities,
        components: Some(Value::Object(updated_components)),
        active_candidate_digest: if let Some(ref m) = live_main {
            m.active_candidate_digest.clone()
        } else {
            live_overlay
                .as_ref()
                .and_then(|o| o.active_candidate_digest.clone())
                .or_else(|| state.active_candidate_digest.clone())
        },
        active_proposal_id: if let Some(ref m) = live_main {
            m.active_proposal_id.clone()
        } else {
            live_overlay
                .as_ref()
                .and_then(|o| o.active_proposal_id.clone())
                .or_else(|| state.active_proposal_id.clone())
        },
        active_eval_run_id: if let Some(ref m) = live_main {
            m.active_eval_run_id.clone()
        } else {
            live_overlay
                .as_ref()
                .and_then(|o| o.active_eval_run_id.clone())
                .or_else(|| state.active_eval_run_id.clone())
        },
        evolve_provenance: if let Some(ref m) = live_main {
            m.evolve_provenance.clone()
        } else {
            live_overlay
                .as_ref()
                .and_then(|o| o.evolve_provenance.clone())
                .or_else(|| state.evolve_provenance.clone())
        },
        health_status: "unknown".to_string(),
        last_verified_at: match effective_last_verified_at.clone() {
            Some(iso) => VerifiedTimestamp::Iso(iso),
            None => VerifiedTimestamp::ExplicitNone,
        },
        checks: Value::Object(Map::new()),
        blocked_reason: None,
        failed_target_digest: None,
        last_resume_generation: state.last_resume_generation,
        plaintext_sha256: reported_plaintext_sha256,
    };

    let probe_iso = clock.current_iso();
    let post_probe = run_configured_probes(client, config, &next_state, &probe_iso).await;
    if let Some(ref p) = post_probe {
        if !p.ok {
            let blocked = p
                .blocked_reason
                .clone()
                .unwrap_or_else(|| "post_apply_health_probe_failed".to_string());
            if let Some(ref receipt_path) = config.receipt_file {
                let empty_prev = Map::new();
                let rec_val = build_persisted_receipt_with_metrics(
                    &empty_prev,
                    &final_inst,
                    &next_state,
                    effective_last_verified_at.as_deref(),
                    "unhealthy",
                    Some(&p.checks),
                    p.metrics.as_ref(),
                    Some(&blocked),
                    Some(Some(directive_archive_digest.as_str())),
                );
                let _ = write_json_atomic_0600(receipt_path, &rec_val);
            }
            return Err(format!("Offline post-apply health probe failed: {blocked}"));
        }
    }

    let has_secret_drift = !secret_drift.is_empty();
    let post_health_status = if has_secret_drift { "degraded" } else { "healthy" };
    let post_blocked = if has_secret_drift {
        Some("offline_secret_drift_requires_hub")
    } else {
        None
    };
    let verified_at = post_probe
        .as_ref()
        .and_then(|p| p.last_verified_at.clone())
        .or_else(|| Some(probe_iso.clone()));
    let mut verified_checks_map = post_probe
        .as_ref()
        .and_then(|p| p.checks.as_object().cloned())
        .unwrap_or_else(|| {
            let mut m = Map::new();
            m.insert("adapterApplyVerified".to_string(), Value::Bool(true));
            m.insert("offlineReconciled".to_string(), Value::Bool(true));
            m
        });
    if !healed_entity_ids.is_empty() {
        verified_checks_map.insert(
            "offlineConfigReconcile".to_string(),
            json!({ "healedEntities": healed_entity_ids }),
        );
    }
    if has_secret_drift {
        verified_checks_map.insert("secretDrift".to_string(), Value::Array(secret_drift.clone()));
    }
    let verified_checks = Value::Object(verified_checks_map);
    let post_metrics = post_probe
        .as_ref()
        .and_then(|p| p.metrics.as_ref())
        .or(effective_metrics);

    if let Some(ref receipt_path) = config.receipt_file {
        let empty_prev = Map::new();
        let mut persisted_state = next_state.clone();
        if has_secret_drift {
            persisted_state.entities =
                mark_entities_secret_drift(persisted_state.entities.as_ref(), &secret_drift);
        }
        let rec_val = build_persisted_receipt_with_metrics(
            &empty_prev,
            &final_inst,
            &persisted_state,
            verified_at.as_deref(),
            post_health_status,
            Some(&verified_checks),
            post_metrics,
            post_blocked,
            Some(None),
        );
        write_json_atomic_0600(receipt_path, &rec_val)?;
    }

    let mut resp = json!({
        "action": "offline_applied",
        "offline": true,
        "hubError": hub_error,
        "directive": directive_val,
        "receipt": final_receipt,
        "appliedReceipts": applied_receipts,
        "healthStatus": post_health_status,
        "lastVerifiedAt": verified_at,
        "checks": verified_checks,
    });
    if !healed_entity_ids.is_empty() {
        resp["healedEntities"] = json!(healed_entity_ids);
    }
    if has_secret_drift {
        resp["secretDrift"] = Value::Array(secret_drift);
    }
    Ok(resp)
}

fn directive_is_irreversible_rollback(
    directive_obj: &Map<String, Value>,
    steps: &[RolloutStepSpec],
) -> bool {
    // On recall rollback, Hub sets `directive.reversible` from the currently running recalled
    // release (`actualRel.migration.reversible`), while `releaseSignature` signs the fallback
    // target (`safeTarget`). Only fall back to `releaseSignature.migration.reversible == Some(false)`
    // when `directive.reversible` is omitted!
    if let Some(dir_rev) = directive_obj.get("reversible").and_then(Value::as_bool) {
        return !dir_rev;
    }
    if let Some(dir_mig_rev) = directive_obj
        .get("migration")
        .and_then(Value::as_object)
        .and_then(|m| m.get("reversible"))
        .and_then(Value::as_bool)
    {
        return !dir_mig_rev;
    }
    let sig_mig_rev = directive_obj
        .get("releaseSignature")
        .and_then(Value::as_object)
        .and_then(|s| s.get("migration"))
        .and_then(Value::as_object)
        .and_then(|m| m.get("reversible"))
        .and_then(Value::as_bool);
    if sig_mig_rev == Some(false) {
        return true;
    }
    steps.iter().any(|step| match step.reversible {
        Some(rev) => !rev,
        None => {
            step.release_signature
                .as_ref()
                .and_then(Value::as_object)
                .and_then(|s| s.get("migration"))
                .and_then(Value::as_object)
                .and_then(|m| m.get("reversible"))
                .and_then(Value::as_bool)
                == Some(false)
        }
    })
}

fn directive_allows_irreversible_rollback(
    directive_obj: &Map<String, Value>,
    config: &SpokeRuntimeConfig,
) -> bool {
    config.allow_irreversible_rollback
        || directive_obj
            .get("forceIrreversibleRollback")
            .and_then(Value::as_bool)
            == Some(true)
        || directive_obj
            .get("allowIrreversibleRollback")
            .and_then(Value::as_bool)
            == Some(true)
}

pub async fn reconcile_once(
    client: &reqwest::Client,
    config: &SpokeRuntimeConfig,
) -> Result<Value, String> {
    let base_url = config.hub_url.trim_end_matches('/').to_string();
    let mut state = read_local_state(config)?;

    let initial_ms = Utc::now().timestamp_millis();
    let clock = MonotonicClock::new(initial_ms - 1);
    let heartbeat_at = clock.advance_at_least(initial_ms);

    if state.blocked_reason.as_deref() == Some(PREPARED_UNLOCK_FENCE) {
        let receipt = config.receipt_file.as_deref().ok_or("Missing prepared unlock receipt")?;
        return poll_prepared_unlock(client, config, &state, receipt, &clock).await;
    }

    let recovery_hold = state.blocked_reason.as_deref()
        .filter(|reason| reason.starts_with("foundry_recovery_hold:"));
    let probe_result = if recovery_hold.is_some() {
        None
    } else {
        run_configured_probes(client, config, &state, &heartbeat_at).await
    };

    let (
        effective_health_status,
        effective_last_verified_at,
        effective_checks,
        effective_metrics,
        mut effective_blocked_reason,
    ) = if let Some(probe) = probe_result {
        let preserve_secret_drift =
            probe.ok && state.blocked_reason.as_deref() == Some("offline_secret_drift_requires_hub");
        let effective_probe_status = if preserve_secret_drift {
            "degraded".to_string()
        } else {
            probe.health_status.clone()
        };
        let blocked = if probe.ok {
            if preserve_secret_drift {
                Some("offline_secret_drift_requires_hub".to_string())
            } else {
                None
            }
        } else {
            probe.blocked_reason.clone()
        };
        if let Some(ref receipt_path) = config.receipt_file {
            if receipt_path.exists() {
                let mut prev = read_existing_receipt_map(receipt_path);
                prev.insert(
                    "lastVerifiedAt".to_string(),
                    probe
                        .last_verified_at
                        .clone()
                        .map(Value::String)
                        .unwrap_or(Value::Null),
                );
                let mut health_obj = Map::new();
                health_obj.insert("status".to_string(), Value::String(effective_probe_status.clone()));
                health_obj.insert(
                    "lastVerifiedAt".to_string(),
                    probe
                        .last_verified_at
                        .clone()
                        .map(Value::String)
                        .unwrap_or(Value::Null),
                );
                health_obj.insert("checks".to_string(), probe.checks.clone());
                if let Some(ref m) = probe.metrics {
                    health_obj.insert("metrics".to_string(), m.clone());
                }
                prev.insert("health".to_string(), Value::Object(health_obj));
                prev.insert(
                    "blockedReason".to_string(),
                    blocked.clone().map(Value::String).unwrap_or(Value::Null),
                );
                let _ = write_json_atomic_0600(receipt_path, &Value::Object(prev));
            }
        }
        (
            effective_probe_status,
            probe.last_verified_at,
            probe.checks,
            probe.metrics,
            blocked,
        )
    } else {
        let lv = state.last_verified_at.resolve_or(
            if state.health_status == "healthy" {
                Some(heartbeat_at.clone())
            } else {
                None
            },
        );
        let standalone_metrics = if recovery_hold.is_none() && effective_metrics_url(config).is_some()
        {
            collect_slo_metrics(client, config, &[], 0, 0, None).await
        } else {
            None
        };
        (
            state.health_status.clone(),
            lv,
            state.checks.clone(),
            standalone_metrics,
            state.blocked_reason.clone(),
        )
    };

    let initial_report = build_state_heartbeat_with_metrics(
        config,
        &state,
        heartbeat_at,
        (
            &effective_health_status,
            effective_checks.clone(),
            effective_blocked_reason.clone(),
            effective_last_verified_at.clone(),
        ),
        effective_metrics.clone(),
    )?;

    let heartbeat_url = format!("{base_url}/spoke/v1/heartbeat");
    let (hb_status, hb_body) = match spoke_post_json(client, &heartbeat_url, &initial_report).await
    {
        Ok((status, body)) if (200..300).contains(&status) => (status, body),
        Ok((status, body)) if status >= 500 => {
            let err_msg = body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let full_err = format!("Hub heartbeat failed ({status}): {err_msg}");
            if config.offline_reconcile && recovery_hold.is_none() {
                return reconcile_offline(
                    client,
                    config,
                    &state,
                    &effective_health_status,
                    effective_last_verified_at,
                    &effective_checks,
                    effective_metrics.as_ref(),
                    &clock,
                    &full_err,
                )
                .await;
            }
            return Err(full_err);
        }
        Ok((status, body)) => {
            let err_msg = body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            return Err(format!("Hub heartbeat failed ({status}): {err_msg}"));
        }
        Err(net_err) => {
            if config.offline_reconcile && recovery_hold.is_none() {
                return reconcile_offline(
                    client,
                    config,
                    &state,
                    &effective_health_status,
                    effective_last_verified_at,
                    &effective_checks,
                    effective_metrics.as_ref(),
                    &clock,
                    &net_err,
                )
                .await;
            }
            return Err(net_err);
        }
    };
    let _ = hb_status;

    let directive_val = hb_body.get("directive").cloned().unwrap_or(Value::Null);
    if let Some(reason) = recovery_hold {
        return Ok(json!({ "action": "blocked", "reason": reason, "report": initial_report, "directive": directive_val }));
    }

    // Persist verified desired-state cache atomically (0600) whenever Hub responds with a directive.
    persist_desired_state_cache(config, &directive_val, &hb_body, &clock.current_iso());

    // Circuit-breaker unlock on Hub resume(): inspect resumeGeneration / clearedFailedTargetDigest
    // on EVERY directive (including noop, blocked, apply, apply_plan, rollback) BEFORE circuit-breaker check!
    let resume_gen = directive_val.get("resumeGeneration").and_then(Value::as_u64);
    let cleared_digest = directive_val
        .get("clearedFailedTargetDigest")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let resume_advanced = resume_gen.is_some_and(|g| g > state.last_resume_generation);
    let digest_cleared = cleared_digest.is_some()
        && state.failed_target_digest.is_some()
        && cleared_digest == state.failed_target_digest.as_deref();
    if resume_advanced || digest_cleared {
        state.failed_target_digest = None;
        if let Some(g) = resume_gen {
            state.last_resume_generation = state.last_resume_generation.max(g);
        }
        if state
            .blocked_reason
            .as_deref()
            .is_some_and(is_resumable_failure_blocked_reason)
        {
            state.blocked_reason = None;
        }
        if effective_blocked_reason
            .as_deref()
            .is_some_and(is_resumable_failure_blocked_reason)
        {
            effective_blocked_reason = None;
        }
        if let Some(ref receipt_path) = config.receipt_file {
            if receipt_path.exists() {
                let mut prev = read_existing_receipt_map(receipt_path);
                prev.remove("failedTargetDigest");
                if state.last_resume_generation > 0 {
                    prev.insert(
                        "lastResumeGeneration".to_string(),
                        json!(state.last_resume_generation),
                    );
                }
                if prev
                    .get("blockedReason")
                    .and_then(Value::as_str)
                    .is_some_and(is_resumable_failure_blocked_reason)
                {
                    prev.insert("blockedReason".to_string(), Value::Null);
                }
                let _ = write_json_atomic_0600(receipt_path, &Value::Object(prev));
            }
        }
    }
    let directive_action = directive_val
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("noop")
        .to_string();
    let directive_reason = directive_val
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("none")
        .to_string();

    if directive_action == "recalled" {
        let recalled_digest = directive_val
            .get("recalledDigest")
            .or_else(|| directive_val.get("archiveDigest"))
            .and_then(Value::as_str);
        let running_recalled = directive_val
            .get("quarantine")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || (state.archive_digest.is_some()
                && state.archive_digest.as_deref() == recalled_digest);
        if running_recalled {
            let quarantine_blocked =
                truncate_chars(&format!("recalled_quarantined: {directive_reason}"), 480);
            let mut q_checks = effective_checks
                .as_object()
                .cloned()
                .unwrap_or_default();
            q_checks.insert(
                "recalled".to_string(),
                json!({
                    "quarantined": true,
                    "recalledDigest": recalled_digest.or(state.archive_digest.as_deref()),
                    "reason": directive_reason,
                }),
            );
            let q_checks_val = Value::Object(q_checks);
            if let Some(ref receipt_path) = config.receipt_file {
                if receipt_path.exists() {
                    let mut prev = read_existing_receipt_map(receipt_path);
                    prev.insert(
                        "health".to_string(),
                        json!({
                            "status": "unhealthy",
                            "lastVerifiedAt": effective_last_verified_at,
                            "checks": q_checks_val,
                        }),
                    );
                    prev.insert(
                        "blockedReason".to_string(),
                        Value::String(quarantine_blocked.clone()),
                    );
                    let _ = write_json_atomic_0600(receipt_path, &Value::Object(prev));
                }
            }
            let mut out_report = initial_report;
            if effective_blocked_reason.as_deref() != Some(quarantine_blocked.as_str())
                || effective_health_status != "unhealthy"
            {
                let q_at = clock.current_iso();
                if let Ok(q_report) = build_fleet_report(&FleetReportInput {
                    installation_id: config.installation_id.clone(),
                    customer: config.customer.clone(),
                    stage: config.stage.clone(),
                    solution: state.solution.clone(),
                    solution_version: state.solution_version.clone(),
                    archive_digest: state.archive_digest.clone(),
                    oci_image: state.oci_image.clone(),
                    foundry_version: state.foundry_version.clone(),
                    ontology_release: state.ontology_release.clone(),
                    projection_fingerprint: state.projection_fingerprint.clone(),
                    pipeline_digests: state.pipeline_digests.clone(),
                    overlay_digest: state.overlay_digest.clone(),
                    overlay_config_digest: state.overlay_config_digest.clone(),
                    config_digest: state.config_digest.clone(),
                    secret_digests: state.secret_digests.clone(),
                    entities: state.entities.clone(),
                    components: state.components.clone(),
                    active_candidate_digest: state.active_candidate_digest.clone(),
                    active_proposal_id: state.active_proposal_id.clone(),
                    active_eval_run_id: state.active_eval_run_id.clone(),
                    evolve_provenance: state.evolve_provenance.clone(),
                    health_status: "unhealthy".to_string(),
                    checks: with_resume_generation_check(
                        q_checks_val,
                        Some(&quarantine_blocked),
                        state.last_resume_generation,
                    ),
                    metrics: effective_metrics.clone(),
                    blocked_reason: Some(quarantine_blocked),
                    reported_at: q_at,
                    last_verified_at: effective_last_verified_at.clone(),
                    private_key_pem: config.private_key_pem.clone(),
                    key_id: config.key_id.clone(),
                }) {
                    let _ = spoke_post_json(client, &heartbeat_url, &q_report).await;
                    out_report = q_report;
                }
            }
            return Ok(json!({
                "action": "recalled",
                "quarantined": true,
                "reason": directive_reason,
                "report": out_report,
                "directive": directive_val,
            }));
        }
        return Ok(json!({
            "action": "recalled",
            "quarantined": false,
            "reason": directive_reason,
            "report": initial_report,
            "directive": directive_val,
        }));
    }

    if directive_action == "apply_config" {
        let directive_obj = directive_val
            .as_object()
            .ok_or_else(|| "Invalid Hub apply_config directive object".to_string())?;
        let target_entities = scope_directive_entity_specs(
            directive_obj,
            extract_directive_entity_specs(directive_obj, Some(&state)),
        );
        let primary_entity_id = get_non_empty_str(directive_obj, "entityId")
            .or_else(|| get_non_empty_str(directive_obj, "product"))
            .or_else(|| get_non_empty_str(directive_obj, "solution"))
            .or_else(|| target_entities.first().map(|e| e.entity_id.clone()))
            .or_else(|| {
                if state.solution.trim().is_empty() {
                    None
                } else {
                    Some(state.solution.clone())
                }
            })
            .unwrap_or_else(|| "primary".to_string());
        let resolve_path = get_non_empty_str(directive_obj, "secretsResolvePath")
            .unwrap_or_else(|| "/spoke/v1/secrets/resolve".to_string());

        let apply_cfg_res: Result<Value, (String, Option<Value>, Option<Value>)> = async {
            let mut next_entities = state
                .entities
                .as_ref()
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let mut primary_res: Option<MaterializedEntityResult> = None;

            for ent_spec in &target_entities {
                let res_ent = resolve_and_materialize_entity(
                    client,
                    &base_url,
                    config,
                    ent_spec,
                    &resolve_path,
                    &clock,
                )
                .await
                .map_err(|e| (e, None, None))?;

                let mut ent_entry = next_entities
                    .get(&res_ent.entity_id)
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let prev_archive_digest = ent_entry
                    .get("archiveDigest")
                    .and_then(Value::as_str)
                    .filter(|s| is_sha256_hex(s))
                    .map(String::from);
                if let Some(ref p) = res_ent.product {
                    ent_entry.insert("product".to_string(), Value::String(p.clone()));
                }
                if let Some(ref k) = res_ent.kind {
                    ent_entry.insert("kind".to_string(), Value::String(k.clone()));
                }
                // Never advance installed archiveDigest from desiredDigest during config-only apply_config.
                let preserved_archive = prev_archive_digest.or_else(|| {
                    state
                        .archive_digest
                        .as_deref()
                        .filter(|sd| {
                            is_sha256_hex(sd) && res_ent.archive_digest.as_deref() == Some(*sd)
                        })
                        .map(String::from)
                });
                if let Some(ad) = preserved_archive {
                    ent_entry.insert("archiveDigest".to_string(), Value::String(ad));
                } else {
                    ent_entry.remove("archiveDigest");
                }
                if let Some(ref cd) = res_ent.config_digest {
                    ent_entry.insert("configDigest".to_string(), Value::String(cd.clone()));
                }
                if let Some(ref sd) = res_ent.secret_digests {
                    if let Some(sd_val) = btree_to_secret_digests_value(sd) {
                        ent_entry.insert("secretDigests".to_string(), sd_val);
                    }
                }
                if let Some(ref ecd) = res_ent.effective_config_digest {
                    ent_entry.insert(
                        "effectiveConfigDigest".to_string(),
                        Value::String(ecd.clone()),
                    );
                }
                ent_entry.insert("status".to_string(), Value::String("converged".to_string()));
                next_entities.insert(res_ent.entity_id.clone(), Value::Object(ent_entry));

                if res_ent.entity_id == primary_entity_id || primary_res.is_none() {
                    primary_res = Some(res_ent);
                }
            }

            let next_config_digest = primary_res
                .as_ref()
                .and_then(|r| r.config_digest.clone())
                .or_else(|| state.config_digest.clone());
            let next_secret_digests = primary_res
                .as_ref()
                .and_then(|r| r.secret_digests.as_ref())
                .and_then(btree_to_secret_digests_value)
                .or_else(|| state.secret_digests.clone());
            let next_effective_config_digest = primary_res
                .as_ref()
                .and_then(|r| r.effective_config_digest.clone());
            let next_entities_val = if next_entities.is_empty() {
                None
            } else {
                Some(Value::Object(next_entities))
            };

            let next_state = LocalState {
                config_digest: next_config_digest.clone(),
                secret_digests: next_secret_digests.clone(),
                entities: next_entities_val.clone(),
                ..state.clone()
            };

            let post_time = clock.current_iso();
            let post_probe =
                run_configured_probes(client, config, &next_state, &post_time).await;
            let post_metrics = match post_probe.as_ref() {
                Some(p) => p.metrics.clone(),
                None => {
                    if effective_metrics_url(config).is_some() {
                        collect_slo_metrics(client, config, &[], 0, 0, None).await
                    } else {
                        effective_metrics.clone()
                    }
                }
            };
            if let Some(ref p) = post_probe {
                if !p.ok {
                    return Err((
                        p.blocked_reason
                            .clone()
                            .unwrap_or_else(|| "post_config_health_probe_failed".to_string()),
                        Some(p.checks.clone()),
                        post_metrics,
                    ));
                }
            }

            let verified_at = post_probe
                .as_ref()
                .and_then(|p| p.last_verified_at.clone())
                .unwrap_or_else(|| post_time.clone());
            let mut verified_checks_map = post_probe
                .as_ref()
                .and_then(|p| p.checks.as_object().cloned())
                .or_else(|| effective_checks.as_object().cloned())
                .unwrap_or_default();
            let mut cfg_check = Map::new();
            cfg_check.insert("entityId".to_string(), Value::String(primary_entity_id.clone()));
            if let Some(ref cd) = next_config_digest {
                cfg_check.insert("configDigest".to_string(), Value::String(cd.clone()));
            }
            if let Some(ref ecd) = next_effective_config_digest {
                cfg_check.insert(
                    "effectiveConfigDigest".to_string(),
                    Value::String(ecd.clone()),
                );
            }
            if let Some(ref sd) = next_secret_digests.as_ref().and_then(Value::as_object) {
                cfg_check.insert("secretCount".to_string(), json!(sd.len()));
            }
            cfg_check.insert("appliedAt".to_string(), Value::String(post_time.clone()));
            verified_checks_map.insert("configApply".to_string(), Value::Object(cfg_check));
            let verified_checks = Value::Object(verified_checks_map);

            if let Some(ref receipt_path) = config.receipt_file {
                let prev_rec = read_existing_receipt_map(receipt_path);
                let rec_val = build_persisted_receipt_with_metrics(
                    &prev_rec,
                    &Map::new(),
                    &next_state,
                    Some(&verified_at),
                    "healthy",
                    Some(&verified_checks),
                    post_metrics.as_ref(),
                    None,
                    None,
                );
                write_json_atomic_0600(receipt_path, &rec_val).map_err(|e| (e, None, None))?;
            }

            let post_report = build_state_heartbeat_with_metrics(
                config,
                &next_state,
                post_time,
                (
                    "healthy",
                    verified_checks,
                    None,
                    Some(verified_at),
                ),
                post_metrics,
            )
            .map_err(|e| (e, None, None))?;

            let (post_status, post_body) = spoke_post_json(client, &heartbeat_url, &post_report)
                .await
                .map_err(|e| (e, None, None))?;
            if !(200..300).contains(&post_status) {
                let err_msg = post_body
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                return Err((
                    format!("Post-config heartbeat failed ({post_status}): {err_msg}"),
                    None,
                    None,
                ));
            }
            if let Some(post_dir) = post_body.get("directive").filter(|v| v.is_object()) {
                persist_desired_state_cache(config, post_dir, &post_body, &clock.current_iso());
            }

            Ok(json!({
                "action": "applied_config",
                "entityId": primary_entity_id,
                "configDigest": next_config_digest,
                "effectiveConfigDigest": next_effective_config_digest,
                "secretDigests": next_secret_digests,
                "entities": next_entities_val,
                "directive": directive_val,
                "postReport": post_report,
                "hubResponse": post_body,
            }))
        }
        .await;

        return match apply_cfg_res {
            Ok(val) => Ok(val),
            Err((err_msg, probe_checks, probe_metrics)) => {
                let fail_time = clock.current_iso();
                let fail_blocked = truncate_chars(&format!("config_apply_failed: {err_msg}"), 480);
                let mut fail_checks_map = probe_checks
                    .as_ref()
                    .and_then(Value::as_object)
                    .or_else(|| effective_checks.as_object())
                    .cloned()
                    .unwrap_or_default();
                fail_checks_map.insert(
                    "configApplyError".to_string(),
                    json!({
                        "entityId": primary_entity_id,
                        "error": truncate_chars(&err_msg, 240),
                    }),
                );
                let fail_checks = Value::Object(fail_checks_map);
                let fail_metrics = probe_metrics.or_else(|| effective_metrics.clone());
                if let Some(ref receipt_path) = config.receipt_file {
                    if receipt_path.exists() {
                        let prev_rec = read_existing_receipt_map(receipt_path);
                        let rec_val = build_persisted_receipt_with_metrics(
                            &prev_rec,
                            &Map::new(),
                            &state,
                            effective_last_verified_at.as_deref(),
                            "unhealthy",
                            Some(&fail_checks),
                            fail_metrics.as_ref(),
                            Some(&fail_blocked),
                            None,
                        );
                        let _ = write_json_atomic_0600(receipt_path, &rec_val);
                    }
                }
                if let Ok(fail_report) = build_state_heartbeat_with_metrics(
                    config,
                    &state,
                    fail_time,
                    (
                        "unhealthy",
                        fail_checks,
                        Some(fail_blocked),
                        effective_last_verified_at.clone(),
                    ),
                    fail_metrics,
                ) {
                    let _ = spoke_post_json(client, &heartbeat_url, &fail_report).await;
                }
                Err(err_msg)
            }
        };
    }

    let is_rollback_directive = directive_action == "rollback";
    if directive_action != "apply" && directive_action != "apply_plan" && !is_rollback_directive {
        return Ok(json!({
            "action": directive_action,
            "reason": directive_reason,
            "report": initial_report,
            "directive": directive_val,
        }));
    }

    let directive_obj = directive_val
        .as_object()
        .ok_or_else(|| "Invalid Hub directive object".to_string())?;
    let single_kind = directive_obj
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("solution")
        .to_string();
    let is_hot_small_package =
        (directive_action == "apply" || is_rollback_directive)
            && is_hot_small_package_kind(&single_kind);

    let directive_solution = directive_obj
        .get("solution")
        .and_then(Value::as_str)
        .unwrap_or(&state.solution)
        .to_string();
    let directive_solution_version = directive_obj
        .get("solutionVersion")
        .and_then(Value::as_str)
        .unwrap_or(&state.solution_version)
        .to_string();
    let directive_archive_digest = directive_obj
        .get("archiveDigest")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    // Irreversible recall rollback guard: REFUSE before pulling/invoking adapter unless explicitly overridden.
    if is_rollback_directive {
        let parsed_for_guard =
            parse_directive_steps(directive_obj, &directive_action).unwrap_or_default();
        if directive_is_irreversible_rollback(directive_obj, &parsed_for_guard)
            && !directive_allows_irreversible_rollback(directive_obj, config)
        {
            let irrev_blocked = truncate_chars(
                &format!(
                    "irreversible_migration_blocked: refusing recall rollback for {} ({directive_archive_digest}) because migration is marked reversible=false; manual/forward remediation or forceIrreversibleRollback required",
                    directive_solution
                ),
                480,
            );
            let mut irrev_checks = effective_checks
                .as_object()
                .cloned()
                .unwrap_or_default();
            irrev_checks.insert(
                "irreversibleRollback".to_string(),
                json!({
                    "blocked": true,
                    "targetDigest": directive_archive_digest,
                    "reversible": false,
                }),
            );
            let irrev_checks_val = Value::Object(irrev_checks);
            if let Some(ref receipt_path) = config.receipt_file {
                let prev = read_existing_receipt_map(receipt_path);
                let rec_val = build_persisted_receipt(
                    &prev,
                    &Map::new(),
                    &state,
                    effective_last_verified_at.as_deref(),
                    "unhealthy",
                    Some(&irrev_checks_val),
                    Some(&irrev_blocked),
                    None,
                );
                let _ = write_json_atomic_0600(receipt_path, &rec_val);
            }
            let mut out_report = initial_report;
            let irrev_at = clock.current_iso();
            if let Ok(irrev_report) = build_state_heartbeat_with_metrics(
                config,
                &state,
                irrev_at,
                (
                    "unhealthy",
                    irrev_checks_val,
                    Some(irrev_blocked.clone()),
                    effective_last_verified_at.clone(),
                ),
                effective_metrics.clone(),
            ) {
                let _ = spoke_post_json(client, &heartbeat_url, &irrev_report).await;
                out_report = irrev_report;
            }
            return Ok(json!({
                "action": "blocked",
                "reason": "irreversible_migration_blocked",
                "blockedReason": irrev_blocked,
                "archiveDigest": directive_archive_digest,
                "report": out_report,
                "directive": directive_val,
            }));
        }
    }

    // Spoke-side circuit breaker: never blindly re-execute the exact target digest that already failed/rolled back.
    if !is_rollback_directive
        && !directive_archive_digest.is_empty()
        && state.failed_target_digest.as_deref() == Some(directive_archive_digest.as_str())
    {
        let cb_blocked = truncate_chars(
            &format!("circuit_breaker: refusing to retry failed target digest {directive_archive_digest}"),
            480,
        );
        let mut out_report = initial_report;
        if effective_blocked_reason.as_deref() != Some(cb_blocked.as_str()) {
            let mut cb_checks = effective_checks
                .as_object()
                .cloned()
                .unwrap_or_default();
            cb_checks.insert(
                "circuitBreaker".to_string(),
                json!({ "failedTargetDigest": directive_archive_digest }),
            );
            let cb_at = clock.current_iso();
            if let Ok(cb_report) = build_fleet_report(&FleetReportInput {
                installation_id: config.installation_id.clone(),
                customer: config.customer.clone(),
                stage: config.stage.clone(),
                solution: state.solution.clone(),
                solution_version: state.solution_version.clone(),
                archive_digest: state.archive_digest.clone(),
                oci_image: state.oci_image.clone(),
                foundry_version: state.foundry_version.clone(),
                ontology_release: state.ontology_release.clone(),
                projection_fingerprint: state.projection_fingerprint.clone(),
                pipeline_digests: state.pipeline_digests.clone(),
                overlay_digest: state.overlay_digest.clone(),
                overlay_config_digest: state.overlay_config_digest.clone(),
                config_digest: state.config_digest.clone(),
                secret_digests: state.secret_digests.clone(),
                entities: state.entities.clone(),
                components: state.components.clone(),
                active_candidate_digest: state.active_candidate_digest.clone(),
                active_proposal_id: state.active_proposal_id.clone(),
                active_eval_run_id: state.active_eval_run_id.clone(),
                evolve_provenance: state.evolve_provenance.clone(),
                health_status: effective_health_status.clone(),
                checks: with_resume_generation_check(
                    Value::Object(cb_checks),
                    Some(&cb_blocked),
                    state.last_resume_generation,
                ),
                metrics: effective_metrics.clone(),
                blocked_reason: Some(cb_blocked),
                reported_at: cb_at,
                last_verified_at: effective_last_verified_at.clone(),
                private_key_pem: config.private_key_pem.clone(),
                key_id: config.key_id.clone(),
            }) {
                let _ = spoke_post_json(client, &heartbeat_url, &cb_report).await;
                out_report = cb_report;
            }
        }
        return Ok(json!({
            "action": "blocked",
            "reason": "circuit_breaker_failed_target_digest",
            "archiveDigest": directive_archive_digest,
            "report": out_report,
            "directive": directive_val,
        }));
    }

    let Some(ref adapter) = config.adapter else {
        return Err("Spoke apply requires an absolute path to rollout adapter".to_string());
    };
    if !Path::new(adapter).is_absolute() {
        return Err("Spoke apply requires an absolute path to rollout adapter".to_string());
    }

    let steps = parse_directive_steps(directive_obj, &directive_action)?;
    let work_dir = TempWorkDir::create()?;

    // Spawn non-blocking background heartbeat keepalive task so slow artifact pulls or
    // long schema migrations NEVER trip Hub `stale_spoke` wave halts.
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let ka_client = client.clone();
    let ka_url = heartbeat_url.clone();
    let ka_clock = clock.clone();
    let ka_cfg = config.clone();
    let ka_state = state.clone();
    let ka_health = effective_health_status.clone();
    let ka_verified = effective_last_verified_at.clone();
    let ka_blocked = effective_blocked_reason.clone();
    let ka_metrics = effective_metrics.clone();
    let mut ka_checks_map = effective_checks
        .as_object()
        .cloned()
        .unwrap_or_default();
    ka_checks_map.insert(
        "_rolloutInProgress".to_string(),
        json!({
            "action": directive_action,
            "targetDigest": directive_archive_digest,
        }),
    );
    let ka_checks = with_resume_generation_check(
        Value::Object(ka_checks_map),
        ka_blocked.as_deref(),
        state.last_resume_generation,
    );

    let keepalive_handle = tokio::spawn(async move {
        let mut ticker =
            tokio::time::interval(Duration::from_millis(ka_cfg.heartbeat_keepalive_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume immediate tick so we wait one full keepalive period after initial heartbeat.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                    let reported_at = ka_clock.current_iso();
                    if let Ok(report) = build_fleet_report(&FleetReportInput {
                        installation_id: ka_cfg.installation_id.clone(),
                        customer: ka_cfg.customer.clone(),
                        stage: ka_cfg.stage.clone(),
                        solution: ka_state.solution.clone(),
                        solution_version: ka_state.solution_version.clone(),
                        archive_digest: ka_state.archive_digest.clone(),
                        oci_image: ka_state.oci_image.clone(),
                        foundry_version: ka_state.foundry_version.clone(),
                        ontology_release: ka_state.ontology_release.clone(),
                        projection_fingerprint: ka_state.projection_fingerprint.clone(),
                        pipeline_digests: ka_state.pipeline_digests.clone(),
                        overlay_digest: ka_state.overlay_digest.clone(),
                        overlay_config_digest: ka_state.overlay_config_digest.clone(),
                        config_digest: ka_state.config_digest.clone(),
                        secret_digests: ka_state.secret_digests.clone(),
                        entities: ka_state.entities.clone(),
                        components: ka_state.components.clone(),
                        active_candidate_digest: ka_state.active_candidate_digest.clone(),
                        active_proposal_id: ka_state.active_proposal_id.clone(),
                        active_eval_run_id: ka_state.active_eval_run_id.clone(),
                        evolve_provenance: ka_state.evolve_provenance.clone(),
                        health_status: ka_health.clone(),
                        checks: ka_checks.clone(),
                        metrics: ka_metrics.clone(),
                        blocked_reason: ka_blocked.clone(),
                        reported_at,
                        last_verified_at: ka_verified.clone(),
                        private_key_pem: ka_cfg.private_key_pem.clone(),
                        key_id: ka_cfg.key_id.clone(),
                    }) {
                        let ka_timeout = Duration::from_millis(
                            ka_cfg.heartbeat_keepalive_ms.clamp(500, 10_000),
                        );
                        if let Ok(payload_str) = serde_json::to_string(&report) {
                            let req_fut = ka_client
                                .post(&ka_url)
                                .header("content-type", "application/json")
                                .header("connection", "close")
                                .timeout(ka_timeout)
                                .body(payload_str)
                                .send();
                            tokio::select! {
                                _ = stop_rx.changed() => {
                                    if *stop_rx.borrow() {
                                        break;
                                    }
                                }
                                _ = req_fut => {}
                            }
                        }
                    }
                }
            }
        }
    });

    // Stage & verify all step artifacts BEFORE mutating the installation.
    let mut staged_steps: Vec<(RolloutStepSpec, Option<StagedArtifact>)> =
        Vec::with_capacity(steps.len());
    for step in &steps {
        match pull_and_verify_artifact(PullArtifactParams {
            client,
            base_url: &base_url,
            installation_id: &config.installation_id,
            step,
            private_key_pem: &config.private_key_pem,
            publisher_public_keys: config.publisher_public_keys.as_ref(),
            require_publisher_signature: config.require_publisher_signature,
            prefer_verified_cache: is_rollback_directive,
            is_rollback: is_rollback_directive,
            work_dir: &work_dir.path,
            archive_cache_dir: config.archive_cache_dir.as_deref(),
            decryption_private_key_pem: config.decryption_private_key_pem.as_deref(),
            decryption_kek: config.decryption_kek.as_deref(),
            decryption_recipient_id: config.decryption_recipient_id.as_deref(),
            expected_customer: Some(&config.customer),
        })
        .await
        {
            Ok(staged_artifact) => staged_steps.push((step.clone(), staged_artifact)),
            Err(err) => {
                let _ = stop_tx.send(true);
                let _ = keepalive_handle.await;
                let pull_blocked = truncate_chars(&format!("artifact_pull_failed: {err}"), 480);
                let mut pull_checks = effective_checks
                    .as_object()
                    .cloned()
                    .unwrap_or_default();
                pull_checks.insert(
                    "pullError".to_string(),
                    json!({
                        "targetDigest": if directive_archive_digest.is_empty() { Value::Null } else { Value::String(directive_archive_digest.clone()) },
                        "error": truncate_chars(&err, 240),
                    }),
                );
                let pull_fail_at = clock.current_iso();
                if let Ok(pull_report) = build_fleet_report(&FleetReportInput {
                    installation_id: config.installation_id.clone(),
                    customer: config.customer.clone(),
                    stage: config.stage.clone(),
                    solution: state.solution.clone(),
                    solution_version: state.solution_version.clone(),
                    archive_digest: state.archive_digest.clone(),
                    oci_image: state.oci_image.clone(),
                    foundry_version: state.foundry_version.clone(),
                    ontology_release: state.ontology_release.clone(),
                    projection_fingerprint: state.projection_fingerprint.clone(),
                    pipeline_digests: state.pipeline_digests.clone(),
                    overlay_digest: state.overlay_digest.clone(),
                    overlay_config_digest: state.overlay_config_digest.clone(),
                    config_digest: state.config_digest.clone(),
                    secret_digests: state.secret_digests.clone(),
                    entities: state.entities.clone(),
                    components: state.components.clone(),
                    active_candidate_digest: state.active_candidate_digest.clone(),
                    active_proposal_id: state.active_proposal_id.clone(),
                    active_eval_run_id: state.active_eval_run_id.clone(),
                    evolve_provenance: state.evolve_provenance.clone(),
                    health_status: effective_health_status.clone(),
                    checks: with_resume_generation_check(
                        Value::Object(pull_checks),
                        Some(&pull_blocked),
                        state.last_resume_generation,
                    ),
                    metrics: effective_metrics.clone(),
                    blocked_reason: Some(pull_blocked),
                    reported_at: pull_fail_at,
                    last_verified_at: effective_last_verified_at.clone(),
                    private_key_pem: config.private_key_pem.clone(),
                    key_id: config.key_id.clone(),
                }) {
                    let _ = spoke_post_json(client, &heartbeat_url, &pull_report).await;
                }
                return Err(err);
            }
        }
    }

    let initial_receipt: Option<Map<String, Value>> = config
        .receipt_file
        .as_deref()
        .filter(|p| p.exists())
        .map(read_existing_receipt_map);
    let had_initial_components_map = state
        .components
        .as_ref()
        .is_some_and(Value::is_object);
    let mut updated_components = state
        .components
        .as_ref()
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut touched_steps: Vec<TouchedStep> = Vec::new();
    let mut applied_receipts = Vec::new();
    let mut final_receipt: Option<Value> = None;
    let mut live_main: Option<LiveMainState> = None;
    let mut live_overlay: Option<LiveOverlayState> = None;
    let mut all_steps_applied = false;
    let mut foundry_recovery: Option<Value> = None;
    let mut interrupted_prepared_signature: Option<String> = None;
    let mut applied_state_snapshot: Option<LocalState> = None;
    let mut applied_installation_obj = Map::new();

    let write_step_checkpoint = |components_map: &Map<String, Value>,
                                 cur_live_main: Option<&LiveMainState>,
                                 cur_live_overlay: Option<&LiveOverlayState>,
                                 last_rec: Option<&Value>,
                                 blocked: &str| {
        let Some(ref receipt_path) = config.receipt_file else {
            return;
        };
        let active_sol = cur_live_main
            .map(|m| m.solution.clone())
            .unwrap_or_else(|| state.solution.clone());
        let active_ver = cur_live_main
            .map(|m| m.version.clone())
            .unwrap_or_else(|| state.solution_version.clone());
        let active_digest = cur_live_main
            .map(|m| Some(m.archive_digest.clone()))
            .unwrap_or_else(|| state.archive_digest.clone());
        let active_oci = if let Some(m) = cur_live_main {
            m.oci_image.clone()
        } else {
            state.oci_image.clone()
        };
        let active_plaintext_sha = if let Some(m) = cur_live_main {
            m.plaintext_sha256.clone()
        } else {
            state.plaintext_sha256.clone()
        };
        let inst_obj = cur_live_main
            .and_then(|m| receipt_installation_obj(Some(&m.receipt)))
            .or_else(|| receipt_installation_obj(last_rec))
            .unwrap_or_default();
        let active_foundry = components_map
            .get("mdn-foundry")
            .and_then(Value::as_object)
            .and_then(|c| c.get("version"))
            .and_then(Value::as_str)
            .map(String::from)
            .or_else(|| receipt_foundry_version(cur_live_main.map(|m| &m.receipt)))
            .or_else(|| receipt_foundry_version(last_rec))
            .or_else(|| state.foundry_version.clone());
        let active_comps = if !components_map.is_empty() || had_initial_components_map {
            Some(Value::Object(components_map.clone()))
        } else {
            None
        };
        let cp_state = LocalState {
            solution: active_sol,
            solution_version: active_ver,
            archive_digest: active_digest,
            oci_image: active_oci,
            foundry_version: active_foundry,
            ontology_release: inst_obj
                .get("release")
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| state.ontology_release.clone()),
            projection_fingerprint: inst_obj
                .get("projection")
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| state.projection_fingerprint.clone()),
            pipeline_digests: state.pipeline_digests.clone(),
            overlay_digest: cur_live_overlay
                .and_then(|o| o.digest.clone())
                .or_else(|| state.overlay_digest.clone()),
            overlay_config_digest: cur_live_overlay
                .and_then(|o| o.config_digest.clone())
                .or_else(|| state.overlay_config_digest.clone()),
            config_digest: state.config_digest.clone(),
            secret_digests: state.secret_digests.clone(),
            entities: state.entities.clone(),
            components: active_comps,
            active_candidate_digest: if let Some(m) = cur_live_main {
                m.active_candidate_digest.clone()
            } else {
                cur_live_overlay
                    .and_then(|o| o.active_candidate_digest.clone())
                    .or_else(|| state.active_candidate_digest.clone())
            },
            active_proposal_id: if let Some(m) = cur_live_main {
                m.active_proposal_id.clone()
            } else {
                cur_live_overlay
                    .and_then(|o| o.active_proposal_id.clone())
                    .or_else(|| state.active_proposal_id.clone())
            },
            active_eval_run_id: if let Some(m) = cur_live_main {
                m.active_eval_run_id.clone()
            } else {
                cur_live_overlay
                    .and_then(|o| o.active_eval_run_id.clone())
                    .or_else(|| state.active_eval_run_id.clone())
            },
            evolve_provenance: if let Some(m) = cur_live_main {
                m.evolve_provenance.clone()
            } else {
                cur_live_overlay
                    .and_then(|o| o.evolve_provenance.clone())
                    .or_else(|| state.evolve_provenance.clone())
            },
            health_status: "unhealthy".to_string(),
            last_verified_at: match effective_last_verified_at.clone() {
                Some(iso) => VerifiedTimestamp::Iso(iso),
                None => VerifiedTimestamp::ExplicitNone,
            },
            checks: Value::Object(Map::new()),
            blocked_reason: Some(blocked.to_string()),
            failed_target_digest: state.failed_target_digest.clone(),
            last_resume_generation: state.last_resume_generation,
            plaintext_sha256: active_plaintext_sha,
        };
        let base_prev = initial_receipt.clone().unwrap_or_default();
        let rec_val = build_persisted_receipt(
            &base_prev,
            &inst_obj,
            &cp_state,
            effective_last_verified_at.as_deref(),
            "unhealthy",
            None,
            Some(blocked),
            None,
        );
        let _ = write_json_atomic_0600(receipt_path, &rec_val);
    };

    let config_dir_opt = resolve_config_dir(config);
    let secrets_dir_opt = resolve_secrets_dir(config);
    let directive_entity_specs = scope_directive_entity_specs(
        directive_obj,
        extract_directive_entity_specs(directive_obj, Some(&state)),
    );
    let mut applied_config_digest = state.config_digest.clone();
    let mut applied_secret_digests = state.secret_digests.clone();
    let mut applied_entities_map = state
        .entities
        .as_ref()
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut materialized_entity_ids: Vec<String> = Vec::new();
    let primary_directive_entity_id = get_non_empty_str(directive_obj, "entityId")
        .or_else(|| get_non_empty_str(directive_obj, "product"))
        .or_else(|| get_non_empty_str(directive_obj, "solution"))
        .unwrap_or_else(|| directive_solution.clone());

    let rollout_outcome: Result<Value, RolloutFailure> = async {
        // Resolve & materialize any entity configs/secrets attached to the directive BEFORE
        // invoking the adapter, so decryption/verification failures fail closed without mutating binaries.
        if !directive_entity_specs.is_empty() && !is_rollback_directive {
            let resolve_path = get_non_empty_str(directive_obj, "secretsResolvePath")
                .unwrap_or_else(|| "/spoke/v1/secrets/resolve".to_string());
            let mut primary_mat: Option<MaterializedEntityResult> = None;
            for ent_spec in &directive_entity_specs {
                let has_work = ent_spec.config_overrides.as_ref().is_some_and(|v| !v.is_null())
                    || ent_spec.secret_refs.as_ref().is_some_and(|a| !a.is_empty())
                    || ent_spec.secret_digests.as_ref().is_some_and(|m| !m.is_empty());
                if !has_work {
                    continue;
                }
                let res_ent = resolve_and_materialize_entity(
                    client,
                    &base_url,
                    config,
                    ent_spec,
                    &resolve_path,
                    &clock,
                )
                .await
                .map_err(RolloutFailure::from)?;
                let mut ent_entry = applied_entities_map
                    .get(&res_ent.entity_id)
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let prev_archive_digest = ent_entry
                    .get("archiveDigest")
                    .and_then(Value::as_str)
                    .filter(|s| is_sha256_hex(s))
                    .map(String::from);
                if let Some(ref p) = res_ent.product {
                    ent_entry.insert("product".to_string(), Value::String(p.clone()));
                }
                if let Some(ref k) = res_ent.kind {
                    ent_entry.insert("kind".to_string(), Value::String(k.clone()));
                }
                // Do NOT claim desired archiveDigest as installed before the adapter applies the binary.
                if let Some(ad) = prev_archive_digest {
                    ent_entry.insert("archiveDigest".to_string(), Value::String(ad));
                } else {
                    ent_entry.remove("archiveDigest");
                }
                if let Some(ref cd) = res_ent.config_digest {
                    ent_entry.insert("configDigest".to_string(), Value::String(cd.clone()));
                }
                if let Some(ref sd) = res_ent.secret_digests {
                    if let Some(sd_val) = btree_to_secret_digests_value(sd) {
                        ent_entry.insert("secretDigests".to_string(), sd_val);
                    }
                }
                if let Some(ref ecd) = res_ent.effective_config_digest {
                    ent_entry.insert(
                        "effectiveConfigDigest".to_string(),
                        Value::String(ecd.clone()),
                    );
                }
                ent_entry.insert("status".to_string(), Value::String("converged".to_string()));
                materialized_entity_ids.push(res_ent.entity_id.clone());
                applied_entities_map.insert(res_ent.entity_id.clone(), Value::Object(ent_entry));
                if res_ent.entity_id == primary_directive_entity_id || primary_mat.is_none() {
                    primary_mat = Some(res_ent);
                }
            }
            if let Some(pm) = primary_mat {
                if let Some(cd) = pm.config_digest {
                    applied_config_digest = Some(cd);
                }
                if let Some(sd_val) = pm.secret_digests.as_ref().and_then(btree_to_secret_digests_value) {
                    applied_secret_digests = Some(sd_val);
                }
            }
        }

        for (step, staged_artifact) in &staged_steps {
            let mutates_main = step_mutates_main_solution(
                step,
                &directive_action,
                &directive_solution,
                &directive_archive_digest,
                is_hot_small_package,
            );
            let mutates_overlay = is_hot_small_package_kind(&step.kind);
            let prior_component = updated_components.get(&step.product).cloned();
            let had_prior_component = prior_component.is_some();
            let prior_comp_obj = prior_component.as_ref().and_then(Value::as_object);
            let prior_comp_digest = prior_comp_obj.and_then(|c| {
                valid_sha256_opt(c.get("archiveDigest").and_then(Value::as_str))
                    .or_else(|| valid_sha256_opt(c.get("digest").and_then(Value::as_str)))
            });
            let state_overlay_digest = valid_sha256_opt(state.overlay_digest.as_deref());
            let state_overlay_owned_by_other = state_overlay_digest.as_deref().is_some_and(|ov| {
                updated_components.iter().any(|(prod, comp)| {
                    prod != &step.product
                        && comp.as_object().is_some_and(|c| {
                            valid_sha256_opt(c.get("archiveDigest").and_then(Value::as_str))
                                .or_else(|| {
                                    valid_sha256_opt(c.get("digest").and_then(Value::as_str))
                                })
                                .as_deref()
                                == Some(ov)
                        })
                })
            });
            let prior_archive_digest = if mutates_main {
                prior_comp_digest.or_else(|| valid_sha256_opt(state.archive_digest.as_deref()))
            } else {
                prior_comp_digest.or_else(|| {
                    if mutates_overlay && !state_overlay_owned_by_other {
                        state_overlay_digest
                    } else {
                        None
                    }
                })
            };
            let prior_oci_image = prior_comp_obj
                .and_then(|c| c.get("ociImage"))
                .and_then(Value::as_str)
                .filter(|s| is_valid_oci_image(s))
                .map(String::from)
                .or_else(|| {
                    if mutates_main {
                        state
                            .oci_image
                            .as_deref()
                            .filter(|s| is_valid_oci_image(s))
                            .map(String::from)
                    } else {
                        None
                    }
                });
            let prior_version = prior_comp_obj
                .and_then(|c| c.get("version"))
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| {
                    if mutates_main {
                        Some(state.solution_version.clone())
                    } else if step.product == "mdn-foundry" {
                        state.foundry_version.clone()
                    } else {
                        None
                    }
                });
            let prior_kind = prior_comp_obj
                .and_then(|c| c.get("kind"))
                .and_then(Value::as_str)
                .map(String::from)
                .unwrap_or_else(|| step.kind.clone());

            let sig_reversible = step
                .release_signature
                .as_ref()
                .and_then(Value::as_object)
                .and_then(|s| s.get("migration"))
                .and_then(Value::as_object)
                .and_then(|m| m.get("reversible"))
                .and_then(Value::as_bool);
            let step_reversible = step.reversible != Some(false) && sig_reversible != Some(false);
            let effective_step_prov: Option<Value> = step
                .evolve_provenance
                .clone()
                .filter(|v| !v.is_null())
                .or_else(|| {
                    step.release_signature
                        .as_ref()
                        .and_then(Value::as_object)
                        .and_then(|s| s.get("evolve_provenance"))
                        .filter(|v| !v.is_null())
                        .cloned()
                })
                .map(|v| validate_evolve_provenance(&v))
                .transpose()
                .map_err(RolloutFailure::from)?;
            let prior_evolve_provenance = prior_comp_obj
                .and_then(|c| c.get("evolve_provenance"))
                .filter(|v| v.is_object())
                .cloned()
                .or_else(|| {
                    if mutates_main {
                        state.evolve_provenance.clone()
                    } else {
                        None
                    }
                });
            let prior_prov_obj = prior_evolve_provenance.as_ref().and_then(Value::as_object);
            let prior_active_candidate_digest = prior_comp_obj
                .and_then(|c| valid_sha256_opt(c.get("active_candidate_digest").and_then(Value::as_str)))
                .or_else(|| {
                    prior_prov_obj
                        .and_then(|p| valid_sha256_opt(p.get("candidate_digest").and_then(Value::as_str)))
                })
                .or_else(|| {
                    if mutates_main {
                        state.active_candidate_digest.clone()
                    } else {
                        None
                    }
                });
            let prior_active_proposal_id = prior_comp_obj
                .and_then(|c| c.get("active_proposal_id").and_then(Value::as_str).map(String::from))
                .or_else(|| {
                    prior_prov_obj
                        .and_then(|p| p.get("proposal_id").and_then(Value::as_str).map(String::from))
                })
                .or_else(|| {
                    if mutates_main {
                        state.active_proposal_id.clone()
                    } else {
                        None
                    }
                });
            let prior_active_eval_run_id = prior_comp_obj
                .and_then(|c| c.get("active_eval_run_id").and_then(Value::as_str).map(String::from))
                .or_else(|| {
                    prior_prov_obj
                        .and_then(|p| p.get("eval_run_id").and_then(Value::as_str).map(String::from))
                })
                .or_else(|| {
                    if mutates_main {
                        state.active_eval_run_id.clone()
                    } else {
                        None
                    }
                });

            touched_steps.push(TouchedStep {
                order: step.order,
                product: step.product.clone(),
                kind: step.kind.clone(),
                to_version: step.to_version.clone(),
                archive_digest: step.archive_digest.clone(),
                reversible: step_reversible,
                mutates_main,
                mutates_overlay,
                had_prior_component,
                prior_component,
                prior_archive_digest,
                prior_oci_image,
                prior_version,
                prior_kind,
                prior_evolve_provenance,
                prior_active_candidate_digest,
                prior_active_proposal_id,
                prior_active_eval_run_id,
                resolved_active_candidate_digest: None,
                resolved_active_proposal_id: None,
                resolved_active_eval_run_id: None,
                resolved_evolve_provenance: None,
                applied: false,
                reverted: false,
                receipt: None,
            });
            let step_idx = touched_steps.len() - 1;

            let adapter_digest = staged_artifact
                .as_ref()
                .and_then(|s| s.plaintext_sha256.as_deref())
                .unwrap_or(&step.archive_digest);
            let step_entity_id = if applied_entities_map.contains_key(&step.product) {
                step.product.as_str()
            } else if !step.product.trim().is_empty() {
                step.product.as_str()
            } else {
                primary_directive_entity_id.as_str()
            };
            let step_config_digest = applied_entities_map
                .get(step_entity_id)
                .and_then(Value::as_object)
                .and_then(|e| e.get("configDigest"))
                .and_then(Value::as_str)
                .or(applied_config_digest.as_deref());
            let receipt = run_adapter_async(AdapterExecOptions {
                adapter,
                target: &config.target,
                archive_digest: adapter_digest,
                archive_path: staged_artifact.as_ref().map(|s| s.path.as_path()),
                migration_mode: &step.migration_mode,
                product_name: Some(&step.product),
                product_version: Some(&step.to_version),
                product_kind: Some(&step.kind),
                oci_image: step.oci_image.as_deref(),
                evolve_provenance: effective_step_prov.as_ref(),
                is_rollback: is_rollback_directive,
                config_dir: config_dir_opt.as_deref(),
                secrets_dir: secrets_dir_opt.as_deref(),
                entity_id: Some(step_entity_id),
                config_digest: step_config_digest,
                timeout_ms: config.adapter_timeout_ms,
            })
            .await
            .map_err(RolloutFailure::from)?;

            let r_target = receipt.get("target").and_then(Value::as_str);
            let r_digest = receipt.get("digest").and_then(Value::as_str);
            if r_target != Some(config.target.as_str())
                || (r_digest != Some(adapter_digest)
                    && r_digest != Some(step.archive_digest.as_str()))
            {
                return Err(RolloutFailure::from(format!(
                    "Local adapter receipt mismatch on step {}@{}",
                    step.product, step.to_version
                )));
            }

            if step.kind == "solution"
                && receipt["protocol"] == "mdn-company-rollout-v1"
                && receipt["status"] != "verified"
            {
                if !is_foundry_recovery_receipt(&receipt, &step.kind) {
                    return Err(RolloutFailure::from(
                        "MDNCompany adapter did not return a terminal rollout receipt".to_string(),
                    ));
                }
                foundry_recovery = Some(receipt.clone());
                if !is_rollback_directive
                    && receipt["reason"].as_str() == Some("FOUNDRY_RECOVERY_NOT_VERIFIED")
                    && step.archive_digest == directive_archive_digest
                    && config.publisher_public_keys.is_some()
                {
                    if let Some(ref sig) = step.release_signature {
                        interrupted_prepared_signature =
                            Some(crate::prepared::recovery_fingerprint(sig));
                    }
                }
                if receipt["status"] != "recovery_blocked"
                    || !receipt["installation"]["release"].as_str().is_some_and(is_sha256_hex)
                {
                    return Err(RolloutFailure::from(receipt["reason"].as_str()
                        .unwrap_or("Foundry recovery requires operator action").to_string()));
                }
            }
            let rec_inst_opt = receipt_installation_obj(Some(&receipt));
            let live_step_cand = rec_inst_opt.as_ref().and_then(|inst| {
                inst.get("active_candidate_digest")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        inst.get("evolve_provenance")
                            .and_then(Value::as_object)
                            .and_then(|p| p.get("candidate_digest"))
                            .and_then(Value::as_str)
                    })
                    .map(String::from)
            });
            if let Some(ref ep) = effective_step_prov {
                let expected_cd = ep
                    .as_object()
                    .and_then(|o| o.get("candidate_digest"))
                    .and_then(Value::as_str);
                if let (Some(live_cd), Some(exp_cd)) = (live_step_cand.as_deref(), expected_cd) {
                    if live_cd != exp_cd {
                        return Err(RolloutFailure::from(format!(
                            "Adapter live readback active_candidate_digest ({live_cd}) does not match expected candidate_digest ({exp_cd}) on step {}@{}",
                            step.product, step.to_version
                        )));
                    }
                }
            }
            let resolved_step_prov = rec_inst_opt
                .as_ref()
                .and_then(|inst| inst.get("evolve_provenance"))
                .filter(|v| v.is_object())
                .map(validate_evolve_provenance)
                .transpose()
                .map_err(RolloutFailure::from)?
                .or(effective_step_prov);
            let resolved_step_prov_obj = resolved_step_prov.as_ref().and_then(Value::as_object);
            let resolved_step_cand = live_step_cand.or_else(|| {
                resolved_step_prov_obj
                    .and_then(|p| p.get("candidate_digest").and_then(Value::as_str).map(String::from))
            });
            let resolved_step_prop = rec_inst_opt
                .as_ref()
                .and_then(|inst| inst.get("active_proposal_id").and_then(Value::as_str).map(String::from))
                .or_else(|| {
                    resolved_step_prov_obj
                        .and_then(|p| p.get("proposal_id").and_then(Value::as_str).map(String::from))
                });
            let resolved_step_eval = rec_inst_opt
                .as_ref()
                .and_then(|inst| inst.get("active_eval_run_id").and_then(Value::as_str).map(String::from))
                .or_else(|| {
                    resolved_step_prov_obj
                        .and_then(|p| p.get("eval_run_id").and_then(Value::as_str).map(String::from))
                });

            touched_steps[step_idx].applied = true;
            touched_steps[step_idx].receipt = Some(receipt.clone());
            touched_steps[step_idx].resolved_active_candidate_digest = resolved_step_cand.clone();
            touched_steps[step_idx].resolved_active_proposal_id = resolved_step_prop.clone();
            touched_steps[step_idx].resolved_active_eval_run_id = resolved_step_eval.clone();
            touched_steps[step_idx].resolved_evolve_provenance = resolved_step_prov.clone();

            let step_resolved_oci = step.oci_image.clone().or_else(|| {
                rec_inst_opt
                    .as_ref()
                    .and_then(|inst| {
                        inst.get("ociImage")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                    })
            });
            let mut comp_entry = json!({
                "version": step.to_version,
                "archiveDigest": step.archive_digest,
                "kind": step.kind,
            });
            if let Some(obj) = comp_entry.as_object_mut() {
                if let Some(ref oci) = step_resolved_oci {
                    obj.insert("ociImage".to_string(), Value::String(oci.clone()));
                }
                if let Some(ref cd) = resolved_step_cand {
                    obj.insert("active_candidate_digest".to_string(), Value::String(cd.clone()));
                }
                if let Some(ref pid) = resolved_step_prop {
                    obj.insert("active_proposal_id".to_string(), Value::String(pid.clone()));
                }
                if let Some(ref eid) = resolved_step_eval {
                    obj.insert("active_eval_run_id".to_string(), Value::String(eid.clone()));
                }
                if let Some(ref ep) = resolved_step_prov {
                    obj.insert("evolve_provenance".to_string(), ep.clone());
                }
            }
            updated_components.insert(step.product.clone(), comp_entry);
            merge_components_from_receipt(&mut updated_components, &receipt);
            if mutates_main {
                live_main = Some(LiveMainState {
                    solution: directive_solution.clone(),
                    version: step.to_version.clone(),
                    archive_digest: step.archive_digest.clone(),
                    plaintext_sha256: staged_artifact
                        .as_ref()
                        .and_then(|s| s.plaintext_sha256.clone()),
                    oci_image: step_resolved_oci.clone(),
                    active_candidate_digest: resolved_step_cand.clone(),
                    active_proposal_id: resolved_step_prop.clone(),
                    active_eval_run_id: resolved_step_eval.clone(),
                    evolve_provenance: resolved_step_prov.clone(),
                    receipt: receipt.clone(),
                });
            }
            if mutates_overlay {
                let prev_config_digest = live_overlay
                    .as_ref()
                    .and_then(|o| o.config_digest.clone());
                live_overlay = Some(LiveOverlayState {
                    digest: rec_inst_opt
                        .as_ref()
                        .and_then(|inst| extract_hot_package_digest(inst, Some(&step.kind)))
                        .or_else(|| Some(step.archive_digest.clone())),
                    config_digest: rec_inst_opt
                        .as_ref()
                        .and_then(|inst| get_non_empty_str(inst, "overlayConfigDigest"))
                        .or(prev_config_digest)
                        .or_else(|| state.overlay_config_digest.clone()),
                    active_candidate_digest: resolved_step_cand.clone(),
                    active_proposal_id: resolved_step_prop.clone(),
                    active_eval_run_id: resolved_step_eval.clone(),
                    evolve_provenance: resolved_step_prov.clone(),
                });
            }
            applied_receipts.push(json!({
                "product": step.product,
                "version": step.to_version,
                "receipt": receipt,
            }));
            final_receipt = Some(receipt);

            // Atomically checkpoint receiptFile after every completed apply step so a mid-plan
            // SIGKILL never leaves a stale pre-plan healthy receipt contradicting live disk state.
            write_step_checkpoint(
                &updated_components,
                live_main.as_ref(),
                live_overlay.as_ref(),
                final_receipt.as_ref(),
                "rollout_in_progress",
            );
            if let Some(ref recovery) = foundry_recovery {
                return Err(RolloutFailure::from(recovery["reason"].as_str()
                    .unwrap_or("Foundry rejected automatic recovery").to_string()));
            }
        }

        let final_inst = final_receipt
            .as_ref()
            .and_then(|r| r.get("installation"))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        applied_installation_obj = final_inst.clone();

        let reported_archive_digest = if is_hot_small_package {
            state
                .archive_digest
                .clone()
                .or_else(|| {
                    final_inst
                        .get("digest")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .unwrap_or_else(|| directive_archive_digest.clone())
        } else {
            directive_archive_digest.clone()
        };

        let reported_solution_version = if is_hot_small_package {
            state.solution_version.clone()
        } else {
            directive_solution_version.clone()
        };

        let reported_oci_image = if let Some(ref m) = live_main {
            m.oci_image.clone()
        } else {
            final_inst
                .get("ociImage")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .or_else(|| state.oci_image.clone())
        };

        let reported_plaintext_sha256 = if let Some(ref m) = live_main {
            m.plaintext_sha256.clone()
        } else {
            state.plaintext_sha256.clone()
        };

        let reported_overlay_digest = live_overlay
            .as_ref()
            .and_then(|o| o.digest.clone())
            .or_else(|| {
                resolve_preserved_hot_package_digest(&final_inst, state.overlay_digest.as_deref())
            })
            .or_else(|| {
                if is_hot_small_package {
                    Some(directive_archive_digest.clone())
                } else {
                    state.overlay_digest.clone()
                }
            });

        let reported_overlay_config_digest = live_overlay
            .as_ref()
            .and_then(|o| o.config_digest.clone())
            .or_else(|| get_non_empty_str(&final_inst, "overlayConfigDigest"))
            .or_else(|| state.overlay_config_digest.clone());

        let mut merged_components = updated_components.clone();
        if let Some(ref rec) = final_receipt {
            merge_components_from_receipt(&mut merged_components, rec);
        }

        let post_ontology_release = final_inst
            .get("release")
            .and_then(Value::as_str)
            .map(String::from)
            .or_else(|| state.ontology_release.clone());

        let post_projection = final_inst
            .get("projection")
            .and_then(Value::as_str)
            .map(String::from)
            .or_else(|| state.projection_fingerprint.clone());

        let post_foundry_version = merged_components
            .get("mdn-foundry")
            .and_then(Value::as_object)
            .and_then(|c| c.get("version"))
            .and_then(Value::as_str)
            .map(String::from)
            .or_else(|| {
                final_inst
                    .get("foundry")
                    .and_then(Value::as_object)
                    .and_then(|f| f.get("version"))
                    .and_then(Value::as_str)
                    .map(String::from)
            })
            .or_else(|| state.foundry_version.clone());

        let directive_prov_obj = directive_obj
            .get("evolve_provenance")
            .and_then(Value::as_object);
        let reported_active_candidate_digest = if is_hot_small_package {
            live_overlay
                .as_ref()
                .and_then(|o| o.active_candidate_digest.clone())
                .or_else(|| {
                    final_inst
                        .get("active_candidate_digest")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .or_else(|| {
                    directive_prov_obj
                        .and_then(|p| p.get("candidate_digest").and_then(Value::as_str).map(String::from))
                })
                .or_else(|| state.active_candidate_digest.clone())
        } else if let Some(ref lm) = live_main {
            lm.active_candidate_digest.clone()
        } else {
            final_inst
                .get("active_candidate_digest")
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| {
                    directive_prov_obj
                        .and_then(|p| p.get("candidate_digest").and_then(Value::as_str).map(String::from))
                })
        };
        let reported_active_proposal_id = if is_hot_small_package {
            live_overlay
                .as_ref()
                .and_then(|o| o.active_proposal_id.clone())
                .or_else(|| {
                    final_inst
                        .get("active_proposal_id")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .or_else(|| {
                    directive_prov_obj
                        .and_then(|p| p.get("proposal_id").and_then(Value::as_str).map(String::from))
                })
                .or_else(|| state.active_proposal_id.clone())
        } else if let Some(ref lm) = live_main {
            lm.active_proposal_id.clone()
        } else {
            final_inst
                .get("active_proposal_id")
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| {
                    directive_prov_obj
                        .and_then(|p| p.get("proposal_id").and_then(Value::as_str).map(String::from))
                })
        };
        let reported_active_eval_run_id = if is_hot_small_package {
            live_overlay
                .as_ref()
                .and_then(|o| o.active_eval_run_id.clone())
                .or_else(|| {
                    final_inst
                        .get("active_eval_run_id")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .or_else(|| {
                    directive_prov_obj
                        .and_then(|p| p.get("eval_run_id").and_then(Value::as_str).map(String::from))
                })
                .or_else(|| state.active_eval_run_id.clone())
        } else if let Some(ref lm) = live_main {
            lm.active_eval_run_id.clone()
        } else {
            final_inst
                .get("active_eval_run_id")
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| {
                    directive_prov_obj
                        .and_then(|p| p.get("eval_run_id").and_then(Value::as_str).map(String::from))
                })
        };
        let reported_evolve_provenance = if is_hot_small_package {
            live_overlay
                .as_ref()
                .and_then(|o| o.evolve_provenance.clone())
                .or_else(|| final_inst.get("evolve_provenance").filter(|v| v.is_object()).cloned())
                .or_else(|| directive_obj.get("evolve_provenance").filter(|v| v.is_object()).cloned())
                .or_else(|| state.evolve_provenance.clone())
        } else if let Some(ref lm) = live_main {
            lm.evolve_provenance.clone()
        } else {
            final_inst
                .get("evolve_provenance")
                .filter(|v| v.is_object())
                .cloned()
                .or_else(|| directive_obj.get("evolve_provenance").filter(|v| v.is_object()).cloned())
        };

        // Update materialized entities' archiveDigest ONLY after their matching binary step succeeded.
        for eid in &materialized_entity_ids {
            if let Some(ent_obj) = applied_entities_map.get_mut(eid).and_then(Value::as_object_mut) {
                let ent_product = ent_obj
                    .get("product")
                    .and_then(Value::as_str)
                    .map(String::from);
                let matched_digest = staged_steps
                    .iter()
                    .enumerate()
                    .find_map(|(idx, (step, _))| {
                        let raw_step_eid = directive_obj
                            .get("steps")
                            .and_then(Value::as_array)
                            .and_then(|arr| arr.get(idx))
                            .and_then(Value::as_object)
                            .and_then(|so| get_non_empty_str(so, "entityId"));
                        let matches = raw_step_eid.as_deref() == Some(eid.as_str())
                            || step.product == *eid
                            || ent_product.as_deref() == Some(step.product.as_str())
                            || (directive_action == "apply" && *eid == primary_directive_entity_id);
                        if matches && is_sha256_hex(&step.archive_digest) {
                            Some(step.archive_digest.clone())
                        } else {
                            None
                        }
                    });
                if let Some(ad) = matched_digest {
                    ent_obj.insert("archiveDigest".to_string(), Value::String(ad));
                }
            }
        }
        let applied_entities_val = if applied_entities_map.is_empty() {
            None
        } else {
            Some(Value::Object(applied_entities_map.clone()))
        };

        let next_state = LocalState {
            solution: directive_solution.clone(),
            solution_version: reported_solution_version,
            archive_digest: Some(reported_archive_digest.clone()),
            oci_image: reported_oci_image,
            foundry_version: post_foundry_version,
            ontology_release: post_ontology_release.clone(),
            projection_fingerprint: post_projection,
            pipeline_digests: state.pipeline_digests.clone(),
            overlay_digest: reported_overlay_digest,
            overlay_config_digest: reported_overlay_config_digest,
            config_digest: applied_config_digest.clone(),
            secret_digests: applied_secret_digests.clone(),
            entities: applied_entities_val,
            components: Some(Value::Object(merged_components.clone())),
            active_candidate_digest: reported_active_candidate_digest.clone(),
            active_proposal_id: reported_active_proposal_id,
            active_eval_run_id: reported_active_eval_run_id,
            evolve_provenance: reported_evolve_provenance,
            health_status: "unknown".to_string(),
            last_verified_at: match effective_last_verified_at.clone() {
                Some(iso) => VerifiedTimestamp::Iso(iso),
                None => VerifiedTimestamp::ExplicitNone,
            },
            checks: Value::Object(Map::new()),
            blocked_reason: None,
            failed_target_digest: None,
            last_resume_generation: state.last_resume_generation,
            plaintext_sha256: reported_plaintext_sha256,
        };
        applied_state_snapshot = Some(next_state.clone());
        all_steps_applied = true;

        // Persist intermediate receipt before post-rollout probes so local disk matches state.
        if let (Some(ref receipt_path), true) = (&config.receipt_file, final_receipt.is_some()) {
            let empty_prev = Map::new();
            let rec_val = build_persisted_receipt(
                &empty_prev,
                &final_inst,
                &next_state,
                effective_last_verified_at.as_deref(),
                "unknown",
                None,
                None,
                None,
            );
            write_json_atomic_0600(receipt_path, &rec_val).map_err(RolloutFailure::from)?;
        }

        // Signal keepalive task to stop before post-rollout probe timestamping.
        let _ = stop_tx.send(true);
        let post_probe_state = LocalState {
            archive_digest: Some(reported_archive_digest),
            ontology_release: post_ontology_release,
            active_candidate_digest: reported_active_candidate_digest,
            last_verified_at: match effective_last_verified_at.clone() {
                Some(iso) => VerifiedTimestamp::Iso(iso),
                None => VerifiedTimestamp::ExplicitNone,
            },
            ..state.clone()
        };
        let probe_iso = format_millis_utc(Utc::now().timestamp_millis());
        let post_probe = run_configured_probes(client, config, &post_probe_state, &probe_iso).await;
        if let Some(ref p) = post_probe {
            if !p.ok {
                return Err(RolloutFailure {
                    message: p
                        .blocked_reason
                        .clone()
                        .unwrap_or_else(|| "post_apply_health_probe_failed".to_string()),
                    probe_checks: Some(p.checks.clone()),
                });
            }
        }
        let post_metrics = match post_probe.as_ref() {
            Some(p) => p.metrics.clone(),
            None => {
                if effective_metrics_url(config).is_some() {
                    collect_slo_metrics(client, config, &[], 0, 0, None).await
                } else {
                    None
                }
            }
        };

        Ok(match post_probe {
            Some(p) => json!({
                "verifiedAt": p.last_verified_at,
                "checks": p.checks,
                "metrics": post_metrics,
            }),
            None => json!({
                "verifiedAt": Value::Null,
                "checks": { "adapterApplyVerified": true },
                "metrics": post_metrics,
            }),
        })
    }
    .await;

    // Ensure background keepalive has completely stopped before emitting final report.
    let _ = stop_tx.send(true);
    let _ = keepalive_handle.await;

    match rollout_outcome {
        Ok(probe_meta) => {
            let applied_state = applied_state_snapshot
                .ok_or_else(|| "Internal missing applied state".to_string())?;
            let post_reported_at = clock.current_iso();
            let verified_at_opt: Option<String> = probe_meta
                .get("verifiedAt")
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| {
                    if is_rollback_directive {
                        effective_last_verified_at.clone()
                    } else {
                        Some(post_reported_at.clone())
                    }
                });
            let verified_checks = probe_meta
                .get("checks")
                .cloned()
                .unwrap_or_else(|| json!({ "adapterApplyVerified": true }));
            let post_metrics = probe_meta
                .get("metrics")
                .filter(|v| v.is_object())
                .cloned();

            if let (Some(ref receipt_path), true) = (&config.receipt_file, final_receipt.is_some())
            {
                let empty_prev = Map::new();
                let rec_val = build_persisted_receipt_with_metrics(
                    &empty_prev,
                    &applied_installation_obj,
                    &applied_state,
                    verified_at_opt.as_deref(),
                    "healthy",
                    Some(&verified_checks),
                    post_metrics.as_ref(),
                    None,
                    Some(None),
                );
                write_json_atomic_0600(receipt_path, &rec_val)?;
            }

            let post_report = build_fleet_report(&FleetReportInput {
                installation_id: config.installation_id.clone(),
                customer: config.customer.clone(),
                stage: config.stage.clone(),
                solution: applied_state.solution.clone(),
                solution_version: applied_state.solution_version.clone(),
                archive_digest: applied_state.archive_digest.clone(),
                oci_image: applied_state.oci_image.clone(),
                foundry_version: applied_state.foundry_version.clone(),
                ontology_release: applied_state.ontology_release.clone(),
                projection_fingerprint: applied_state.projection_fingerprint.clone(),
                pipeline_digests: applied_state.pipeline_digests.clone(),
                overlay_digest: applied_state.overlay_digest.clone(),
                overlay_config_digest: applied_state.overlay_config_digest.clone(),
                config_digest: applied_state.config_digest.clone(),
                secret_digests: applied_state.secret_digests.clone(),
                entities: applied_state.entities.clone(),
                components: applied_state.components.clone(),
                active_candidate_digest: applied_state.active_candidate_digest.clone(),
                active_proposal_id: applied_state.active_proposal_id.clone(),
                active_eval_run_id: applied_state.active_eval_run_id.clone(),
                evolve_provenance: applied_state.evolve_provenance.clone(),
                health_status: "healthy".to_string(),
                checks: verified_checks,
                metrics: post_metrics,
                blocked_reason: None,
                reported_at: post_reported_at,
                last_verified_at: verified_at_opt,
                private_key_pem: config.private_key_pem.clone(),
                key_id: config.key_id.clone(),
            })?;

            let (post_status, post_body) =
                spoke_post_json(client, &heartbeat_url, &post_report).await?;
            if !(200..300).contains(&post_status) {
                let err_msg = post_body
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                return Err(format!(
                    "Post-rollout heartbeat failed ({post_status}): {err_msg}"
                ));
            }

            let pruned_cache_files = if let Some(ref cache_dir) = config.archive_cache_dir {
                let keep = collect_pinned_archive_digests(
                    &directive_archive_digest,
                    &state,
                    &applied_state,
                );
                prune_archive_cache(cache_dir, &keep, config.max_cached_archives)?
            } else {
                Vec::new()
            };

            Ok(json!({
                "action": if is_rollback_directive {
                    "rolled_back"
                } else if directive_action == "apply_plan" {
                    "applied_plan"
                } else {
                    "applied"
                },
                "directive": directive_val,
                "receipt": final_receipt,
                "appliedReceipts": applied_receipts,
                "prunedCacheFiles": pruned_cache_files,
                "postReport": post_report,
                "hubResponse": post_body,
            }))
        }
        Err(failure) => {
            let mut post_failure_components = updated_components.clone();
            let mut rollback_steps: Vec<Value> = Vec::new();
            let mut reverted_products: Vec<String> = Vec::new();
            let mut unreverted_products: Vec<String> = Vec::new();
            let mut unreverted_labels: Vec<String> = Vec::new();
            let mut irreversible_products: Vec<String> = Vec::new();

            let mut reverted_steps_count: usize = 0;
            let mut unreverted_steps_count: usize = 0;
            let mut main_step_reverted = false;
            let mut main_rollback_receipt: Option<Value> = None;
            let mut overlay_step_reverted = false;
            let mut overlay_rollback_receipt: Option<Value> = None;
            let mut last_rollback_receipt: Option<Value> = None;
            let mut foundry_recovery_rollback_main = None;
            let mut live_main_after = live_main.clone();
            let mut live_overlay_after = live_overlay.clone();

            if foundry_recovery.is_none() && !is_rollback_directive
                && config.rollback_on_failure && !touched_steps.is_empty()
            {
                for step in touched_steps.iter_mut().rev() {
                    let prior_digest = step.prior_archive_digest.as_deref();

                    // Refuse automatic binary rollback for steps marked `reversible: false` once `apply` has executed.
                    if !step.reversible {
                        unreverted_steps_count += 1;
                        push_unique(&mut irreversible_products, &step.product);
                        push_unique(&mut unreverted_products, &step.product);
                        unreverted_labels.push(format!("{}@{}(irreversible)", step.product, step.to_version));
                        rollback_steps.push(json!({
                            "order": step.order,
                            "product": step.product,
                            "kind": step.kind,
                            "applied": step.applied,
                            "mutatesMain": step.mutates_main,
                            "reversible": false,
                            "fromVersion": step.prior_version,
                            "toVersion": step.to_version,
                            "priorArchiveDigest": prior_digest,
                            "targetArchiveDigest": step.archive_digest,
                            "status": "irreversible_rollback_refused",
                            "reason": "irreversible_migration_requires_manual_remediation",
                            "remainingVersion": if step.applied {
                                Some(step.to_version.as_str())
                            } else {
                                step.prior_version.as_deref()
                            },
                            "remainingArchiveDigest": if step.applied {
                                Some(step.archive_digest.as_str())
                            } else {
                                prior_digest
                            },
                        }));
                        continue;
                    }

                    let prior_archive = match (&config.archive_cache_dir, prior_digest) {
                        (Some(cache_dir), Some(digest)) => {
                            Some(cache_dir.join(format!("{digest}.tar.gz")))
                        }
                        _ => None,
                    };
                    let rb_migration_mode = if is_hot_small_package_kind(&step.prior_kind) {
                        "online"
                    } else {
                        "maintenance"
                    };

                    let archive_exists = prior_archive.as_ref().is_some_and(|p| p.exists());
                    let mut archive_ready = false;
                    let mut corrupted_archive = false;
                    if archive_exists {
                        if let (Some(p), Some(expected_d)) = (prior_archive.as_deref(), prior_digest) {
                            if verify_file_sha256(p, expected_d).await {
                                archive_ready = true;
                            } else {
                                corrupted_archive = true;
                            }
                        }
                    }
                    let oci_ready = prior_digest.is_some()
                        && step
                            .prior_oci_image
                            .as_deref()
                            .is_some_and(is_valid_oci_image);
                    if !archive_ready && !oci_ready {
                        let missing_reason = if corrupted_archive {
                            "cached_archive_sha256_mismatch"
                        } else if prior_digest.is_none() {
                            "no_prior_digest"
                        } else if config.archive_cache_dir.is_none() {
                            "no_archive_cache_dir"
                        } else {
                            "archive_not_in_cache"
                        };
                        unreverted_steps_count += 1;
                        push_unique(&mut unreverted_products, &step.product);
                        unreverted_labels.push(if step.applied {
                            format!("{}@{}", step.product, step.to_version)
                        } else {
                            format!("{}@{}(apply_failed)", step.product, step.to_version)
                        });
                        rollback_steps.push(json!({
                            "order": step.order,
                            "product": step.product,
                            "kind": step.kind,
                            "applied": step.applied,
                            "mutatesMain": step.mutates_main,
                            "fromVersion": step.prior_version,
                            "toVersion": step.to_version,
                            "priorArchiveDigest": prior_digest,
                            "targetArchiveDigest": step.archive_digest,
                            "status": if corrupted_archive { "corrupted_prior_archive" } else { "missing_prior_archive" },
                            "reason": missing_reason,
                            "remainingVersion": if step.applied {
                                Some(step.to_version.as_str())
                            } else {
                                step.prior_version.as_deref()
                            },
                            "remainingArchiveDigest": if step.applied {
                                Some(step.archive_digest.as_str())
                            } else {
                                prior_digest
                            },
                        }));
                        continue;
                    }

                    let prior_digest_str = prior_digest.expect("prior_digest present");
                    let mut rb_unsealed_path: Option<PathBuf> = None;
                    let mut rb_adapter_digest: String = prior_digest_str.to_string();
                    let mut rb_plaintext_sha: Option<String> = None;
                    let mut rb_unseal_err: Option<String> = None;
                    if archive_ready {
                        if let Some(p) = prior_archive.as_deref() {
                            if file_starts_with_sealed_magic(p).unwrap_or(false) {
                                if let Some(pub_keys) = config.publisher_public_keys.as_ref() {
                                    match fs::read(p)
                                        .map_err(|e| e.to_string())
                                        .and_then(|bytes| {
                                            unseal_bundle_bytes(
                                                &bytes,
                                                pub_keys,
                                                config.decryption_private_key_pem.as_deref(),
                                                config.decryption_kek.as_deref(),
                                                config.decryption_recipient_id.as_deref(),
                                                Some(&config.customer),
                                                Some(&step.product),
                                            )
                                        }) {
                                        Ok(unsealed) => {
                                            let pt_path = work_dir.path.join(format!(
                                                "rb.{}.{}.tar.gz",
                                                unsealed.plaintext_sha256,
                                                WORKDIR_SEQ.fetch_add(1, Ordering::Relaxed)
                                            ));
                                            if let Ok(mut f) = fs::OpenOptions::new()
                                                .create(true)
                                                .write(true)
                                                .truncate(true)
                                                .mode(0o600)
                                                .open(&pt_path)
                                            {
                                                use std::io::Write;
                                                if f.write_all(&unsealed.plaintext).is_ok() {
                                                    rb_adapter_digest =
                                                        unsealed.plaintext_sha256.clone();
                                                    rb_plaintext_sha =
                                                        Some(unsealed.plaintext_sha256);
                                                    rb_unsealed_path = Some(pt_path);
                                                } else {
                                                    rb_unseal_err = Some(
                                                        "Failed writing unsealed rollback archive"
                                                            .to_string(),
                                                    );
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            rb_unseal_err = Some(format!(
                                                "Failed unsealing cached rollback archive: {e}"
                                            ));
                                        }
                                    }
                                } else {
                                    rb_unseal_err = Some(
                                        "Sealed rollback archive requires publisherPublicKeys"
                                            .to_string(),
                                    );
                                }
                            }
                        }
                    }
                    let rb_archive_opt = if rb_unsealed_path.is_some() {
                        rb_unsealed_path.as_deref()
                    } else if archive_ready {
                        prior_archive.as_deref()
                    } else {
                        None
                    };
                    let rb_res = if let Some(u_err) = rb_unseal_err {
                        Err(u_err)
                    } else {
                        run_adapter_async(AdapterExecOptions {
                            adapter,
                            target: &config.target,
                            archive_digest: &rb_adapter_digest,
                            archive_path: rb_archive_opt,
                            migration_mode: rb_migration_mode,
                            product_name: Some(&step.product),
                            product_version: step.prior_version.as_deref(),
                            product_kind: Some(&step.prior_kind),
                            oci_image: step.prior_oci_image.as_deref(),
                            evolve_provenance: step.prior_evolve_provenance.as_ref(),
                            is_rollback: true,
                            config_dir: config_dir_opt.as_deref(),
                            secrets_dir: secrets_dir_opt.as_deref(),
                            entity_id: Some(&step.product),
                            config_digest: state.config_digest.as_deref(),
                            timeout_ms: config.adapter_timeout_ms,
                        })
                        .await
                        .and_then(|rb_rec| {
                            let rb_target = rb_rec.get("target").and_then(Value::as_str);
                            let rb_digest = rb_rec.get("digest").and_then(Value::as_str);
                            if rb_target == Some(config.target.as_str())
                                && (rb_digest == Some(rb_adapter_digest.as_str())
                                    || rb_digest == Some(prior_digest_str))
                                && (rb_rec["protocol"] != "mdn-company-rollout-v1"
                                    || rb_rec["status"] == "verified"
                                    || is_foundry_recovery_receipt(&rb_rec, &step.prior_kind))
                            {
                                Ok(rb_rec)
                            } else {
                                Err(format!(
                                    "Rollback adapter receipt mismatch on step {}@{}",
                                    step.product,
                                    step.prior_version.as_deref().unwrap_or(prior_digest_str)
                                ))
                            }
                        })
                    };

                    match rb_res {
                        Ok(rb_rec) => {
                            if is_foundry_recovery_receipt(&rb_rec, &step.prior_kind) {
                                foundry_recovery_rollback_main = Some(step.mutates_main);
                                rollback_steps.push(json!({
                                    "order": step.order, "product": step.product, "kind": step.kind,
                                    "applied": step.applied, "mutatesMain": step.mutates_main,
                                    "priorArchiveDigest": prior_digest_str, "targetArchiveDigest": step.archive_digest,
                                    "status": rb_rec["status"],
                                }));
                                foundry_recovery = Some(rb_rec);
                                break;
                            }
                            let rb_inst_opt = receipt_installation_obj(Some(&rb_rec));
                            let rb_prov = rb_inst_opt
                                .as_ref()
                                .and_then(|inst| inst.get("evolve_provenance"))
                                .filter(|v| v.is_object())
                                .cloned()
                                .or_else(|| step.prior_evolve_provenance.clone());
                            let rb_prov_obj = rb_prov.as_ref().and_then(Value::as_object);
                            let rb_cand = rb_inst_opt
                                .as_ref()
                                .and_then(|inst| {
                                    inst.get("active_candidate_digest")
                                        .and_then(Value::as_str)
                                        .map(String::from)
                                })
                                .or_else(|| {
                                    rb_prov_obj.and_then(|p| {
                                        p.get("candidate_digest")
                                            .and_then(Value::as_str)
                                            .map(String::from)
                                    })
                                })
                                .or_else(|| step.prior_active_candidate_digest.clone());
                            let rb_prop = rb_inst_opt
                                .as_ref()
                                .and_then(|inst| {
                                    inst.get("active_proposal_id")
                                        .and_then(Value::as_str)
                                        .map(String::from)
                                })
                                .or_else(|| {
                                    rb_prov_obj.and_then(|p| {
                                        p.get("proposal_id")
                                            .and_then(Value::as_str)
                                            .map(String::from)
                                    })
                                })
                                .or_else(|| step.prior_active_proposal_id.clone());
                            let rb_eval = rb_inst_opt
                                .as_ref()
                                .and_then(|inst| {
                                    inst.get("active_eval_run_id")
                                        .and_then(Value::as_str)
                                        .map(String::from)
                                })
                                .or_else(|| {
                                    rb_prov_obj.and_then(|p| {
                                        p.get("eval_run_id")
                                            .and_then(Value::as_str)
                                            .map(String::from)
                                    })
                                })
                                .or_else(|| step.prior_active_eval_run_id.clone());

                            step.reverted = true;
                            reverted_steps_count += 1;
                            push_unique(&mut reverted_products, &step.product);
                            if step.mutates_main {
                                main_step_reverted = true;
                                main_rollback_receipt = Some(rb_rec.clone());
                                let rb_oci = step
                                    .prior_oci_image
                                    .clone()
                                    .or_else(|| {
                                        rb_inst_opt.as_ref().and_then(|inst| {
                                            inst.get("ociImage")
                                                .and_then(Value::as_str)
                                                .filter(|s| !s.is_empty())
                                                .map(String::from)
                                        })
                                    });
                                live_main_after = Some(LiveMainState {
                                    solution: state.solution.clone(),
                                    version: step
                                        .prior_version
                                        .clone()
                                        .unwrap_or_else(|| state.solution_version.clone()),
                                    archive_digest: prior_digest_str.to_string(),
                                    plaintext_sha256: rb_plaintext_sha
                                        .clone()
                                        .or_else(|| state.plaintext_sha256.clone()),
                                    oci_image: rb_oci,
                                    active_candidate_digest: rb_cand.clone(),
                                    active_proposal_id: rb_prop.clone(),
                                    active_eval_run_id: rb_eval.clone(),
                                    evolve_provenance: rb_prov.clone(),
                                    receipt: rb_rec.clone(),
                                });
                            }
                            if step.mutates_overlay {
                                overlay_step_reverted = true;
                                overlay_rollback_receipt = Some(rb_rec.clone());
                                live_overlay_after = Some(LiveOverlayState {
                                    digest: rb_inst_opt
                                        .as_ref()
                                        .and_then(|inst| {
                                            extract_hot_package_digest(inst, Some(&step.prior_kind))
                                        })
                                        .or_else(|| Some(prior_digest_str.to_string())),
                                    config_digest: rb_inst_opt
                                        .as_ref()
                                        .and_then(|inst| {
                                            get_non_empty_str(inst, "overlayConfigDigest")
                                        })
                                        .or_else(|| state.overlay_config_digest.clone()),
                                    active_candidate_digest: rb_cand.clone(),
                                    active_proposal_id: rb_prop.clone(),
                                    active_eval_run_id: rb_eval.clone(),
                                    evolve_provenance: rb_prov.clone(),
                                });
                            }
                            if step.had_prior_component {
                                if let Some(ref prior_comp) = step.prior_component {
                                    post_failure_components
                                        .insert(step.product.clone(), prior_comp.clone());
                                }
                            } else {
                                post_failure_components.remove(&step.product);
                            }
                            merge_components_from_receipt(&mut post_failure_components, &rb_rec);
                            if let Some(comp_obj) = post_failure_components
                                .get_mut(&step.product)
                                .and_then(Value::as_object_mut)
                            {
                                comp_obj.insert(
                                    "archiveDigest".to_string(),
                                    Value::String(prior_digest_str.to_string()),
                                );
                                if let Some(ref pv) = step.prior_version {
                                    comp_obj
                                        .insert("version".to_string(), Value::String(pv.clone()));
                                }
                            }
                            last_rollback_receipt = Some(rb_rec.clone());
                            rollback_steps.push(json!({
                                "order": step.order,
                                "product": step.product,
                                "kind": step.kind,
                                "applied": step.applied,
                                "mutatesMain": step.mutates_main,
                                "fromVersion": step.prior_version,
                                "toVersion": step.to_version,
                                "priorArchiveDigest": prior_digest_str,
                                "targetArchiveDigest": step.archive_digest,
                                "status": "rolled_back",
                                "remainingVersion": step.prior_version,
                                "remainingArchiveDigest": prior_digest_str,
                            }));
                            // Atomically checkpoint receiptFile after every completed rollback step.
                            write_step_checkpoint(
                                &post_failure_components,
                                live_main_after.as_ref(),
                                live_overlay_after.as_ref(),
                                Some(&rb_rec),
                                "rollback_in_progress",
                            );
                        }
                        Err(rb_err) => {
                            unreverted_steps_count += 1;
                            push_unique(&mut unreverted_products, &step.product);
                            unreverted_labels.push(if step.applied {
                                format!("{}@{}", step.product, step.to_version)
                            } else {
                                format!("{}@{}(apply_failed)", step.product, step.to_version)
                            });
                            rollback_steps.push(json!({
                                "order": step.order,
                                "product": step.product,
                                "kind": step.kind,
                                "applied": step.applied,
                                "mutatesMain": step.mutates_main,
                                "fromVersion": step.prior_version,
                                "toVersion": step.to_version,
                                "priorArchiveDigest": prior_digest_str,
                                "targetArchiveDigest": step.archive_digest,
                                "status": "rollback_failed",
                                "error": truncate_chars(&rb_err, 240),
                                "remainingVersion": if step.applied {
                                    Some(step.to_version.as_str())
                                } else {
                                    step.prior_version.as_deref()
                                },
                                "remainingArchiveDigest": if step.applied {
                                    Some(step.archive_digest.as_str())
                                } else {
                                    Some(prior_digest_str)
                                },
                            }));
                        }
                    }
                }
            } else if foundry_recovery.is_some() || !config.rollback_on_failure {
                for step in touched_steps.iter().rev() {
                    push_unique(&mut unreverted_products, &step.product);
                }
            }

            if foundry_recovery_rollback_main.is_some() {
                for step in touched_steps.iter().filter(|step| !step.reverted) {
                    push_unique(&mut unreverted_products, &step.product);
                }
            }
            // Guarantee revertedProducts and unrevertedProducts are strictly disjoint across multi-step plans.
            reverted_products.retain(|p| !unreverted_products.iter().any(|u| u == p));

            let mut last_applied_main_step: Option<&TouchedStep> = None;
            let mut last_applied_overlay_step: Option<&TouchedStep> = None;
            let mut last_unreverted_applied_receipt: Option<&Value> = None;
            let mut has_applied_step = false;
            for step in &touched_steps {
                if step.applied {
                    has_applied_step = true;
                    if !step.reverted {
                        last_unreverted_applied_receipt = step.receipt.as_ref();
                    }
                    if step.mutates_main {
                        last_applied_main_step = Some(step);
                    }
                    if step.mutates_overlay {
                        last_applied_overlay_step = Some(step);
                    }
                }
            }

            let main_remains_upgraded = last_applied_main_step.is_some() && !main_step_reverted;
            let overlay_remains_upgraded =
                last_applied_overlay_step.is_some() && !overlay_step_reverted;

            let active_solution = live_main_after
                .as_ref()
                .map(|m| m.solution.clone())
                .unwrap_or_else(|| {
                    if main_remains_upgraded {
                        directive_solution.clone()
                    } else {
                        state.solution.clone()
                    }
                });
            let mut active_solution_version = live_main_after
                .as_ref()
                .map(|m| m.version.clone())
                .or_else(|| {
                    post_failure_components
                        .get(&active_solution)
                        .and_then(Value::as_object)
                        .and_then(|c| c.get("version"))
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .unwrap_or_else(|| {
                    if let Some(main_step) =
                        last_applied_main_step.filter(|_| main_remains_upgraded)
                    {
                        main_step.to_version.clone()
                    } else {
                        state.solution_version.clone()
                    }
                });
            let mut active_archive_digest = live_main_after
                .as_ref()
                .map(|m| Some(m.archive_digest.clone()))
                .unwrap_or_else(|| {
                    post_failure_components
                        .get(&active_solution)
                        .and_then(Value::as_object)
                        .and_then(|c| {
                            valid_sha256_opt(c.get("archiveDigest").and_then(Value::as_str))
                                .or_else(|| valid_sha256_opt(c.get("digest").and_then(Value::as_str)))
                        })
                        .or_else(|| {
                            if let Some(main_step) =
                                last_applied_main_step.filter(|_| main_remains_upgraded)
                            {
                                Some(main_step.archive_digest.clone())
                            } else {
                                state.archive_digest.clone()
                            }
                        })
                });
            let mut active_oci_image = if let Some(ref m) = live_main_after {
                m.oci_image.clone()
            } else if main_remains_upgraded {
                post_failure_components
                    .get(&active_solution)
                    .and_then(Value::as_object)
                    .and_then(|c| c.get("ociImage"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            } else {
                post_failure_components
                    .get(&active_solution)
                    .and_then(Value::as_object)
                    .and_then(|c| c.get("ociImage"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .or_else(|| state.oci_image.clone())
            };

            let recovery_installation = foundry_recovery.as_ref()
                .filter(|r| match foundry_recovery_rollback_main {
                    Some(mutates_main) => mutates_main && r["status"] != "recovery_required",
                    None => r["status"] == "recovered",
                })
                .filter(|r| r["installation"]["release"].as_str().is_some_and(is_sha256_hex))
                .and_then(|r| r["installation"].as_object());
            let recovered_version = recovery_installation.and_then(|inst| {
                inst.get("resident").and_then(|r| r["version"].as_str())
                    .or_else(|| inst.get("workshop").and_then(|w| w["version"].as_str()))
            });
            if let Some(version) = recovered_version.filter(|version| *version != active_solution_version) {
                active_solution_version = version.to_owned();
                active_archive_digest = None;
                active_oci_image = None;
                post_failure_components.remove(&active_solution);
            }
            // Guarantee top-level archiveDigest === components[solution].archiveDigest invariant.
            if let Some(ref d) = active_archive_digest {
                if is_sha256_hex(d) {
                    if let Some(main_comp) = post_failure_components
                        .get_mut(&active_solution)
                        .and_then(Value::as_object_mut)
                    {
                        main_comp.insert("archiveDigest".to_string(), Value::String(d.clone()));
                        main_comp.insert(
                            "version".to_string(),
                            Value::String(active_solution_version.clone()),
                        );
                    }
                }
            }

            let active_components =
                if !post_failure_components.is_empty() || had_initial_components_map {
                    Some(Value::Object(post_failure_components.clone()))
                } else {
                    None
                };

            let active_overlay_digest = live_overlay_after
                .as_ref()
                .and_then(|o| o.digest.clone())
                .or_else(|| {
                    if let Some(ov_step) =
                        last_applied_overlay_step.filter(|_| overlay_remains_upgraded)
                    {
                        receipt_installation_obj(ov_step.receipt.as_ref())
                            .and_then(|inst| {
                                extract_hot_package_digest(&inst, Some(&ov_step.kind))
                            })
                            .or_else(|| Some(ov_step.archive_digest.clone()))
                    } else if overlay_step_reverted {
                        receipt_installation_obj(overlay_rollback_receipt.as_ref())
                            .and_then(|inst| extract_hot_package_digest(&inst, None))
                            .or_else(|| state.overlay_digest.clone())
                    } else {
                        state.overlay_digest.clone()
                    }
                });
            let active_overlay_config_digest = live_overlay_after
                .as_ref()
                .and_then(|o| o.config_digest.clone())
                .or_else(|| {
                    if let Some(ov_step) =
                        last_applied_overlay_step.filter(|_| overlay_remains_upgraded)
                    {
                        receipt_installation_obj(ov_step.receipt.as_ref())
                            .and_then(|inst| get_non_empty_str(&inst, "overlayConfigDigest"))
                            .or_else(|| state.overlay_config_digest.clone())
                    } else if overlay_step_reverted {
                        receipt_installation_obj(overlay_rollback_receipt.as_ref())
                            .and_then(|inst| get_non_empty_str(&inst, "overlayConfigDigest"))
                            .or_else(|| state.overlay_config_digest.clone())
                    } else {
                        state.overlay_config_digest.clone()
                    }
                });

            let final_step_unreverted = all_steps_applied
                && touched_steps
                    .last()
                    .is_some_and(|s| s.applied && !s.reverted);
            let active_inst_obj = if let Some(installation) = recovery_installation {
                installation.clone()
            } else if let Some(ref lm) = live_main_after {
                receipt_installation_obj(Some(&lm.receipt)).unwrap_or_default()
            } else if main_step_reverted {
                receipt_installation_obj(main_rollback_receipt.as_ref()).unwrap_or_default()
            } else if main_remains_upgraded {
                receipt_installation_obj(
                    last_applied_main_step.and_then(|s| s.receipt.as_ref()),
                )
                .unwrap_or_default()
            } else if overlay_step_reverted {
                receipt_installation_obj(overlay_rollback_receipt.as_ref()).unwrap_or_default()
            } else if overlay_remains_upgraded {
                receipt_installation_obj(
                    last_applied_overlay_step.and_then(|s| s.receipt.as_ref()),
                )
                .unwrap_or_default()
            } else if final_step_unreverted && last_unreverted_applied_receipt.is_some() {
                receipt_installation_obj(last_unreverted_applied_receipt).unwrap_or_default()
            } else if last_rollback_receipt.is_some() {
                receipt_installation_obj(last_rollback_receipt.as_ref()).unwrap_or_default()
            } else {
                Map::new()
            };

            let active_ontology_release = active_inst_obj
                .get("release")
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| state.ontology_release.clone());
            let active_projection_fingerprint = active_inst_obj
                .get("projection")
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| state.projection_fingerprint.clone());
            let active_foundry_version = post_failure_components
                .get("mdn-foundry")
                .and_then(Value::as_object)
                .and_then(|c| c.get("version"))
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| {
                    if main_remains_upgraded {
                        receipt_foundry_version(
                            last_applied_main_step.and_then(|s| s.receipt.as_ref()),
                        )
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    if main_step_reverted {
                        receipt_foundry_version(main_rollback_receipt.as_ref())
                    } else {
                        None
                    }
                })
                .or_else(|| receipt_foundry_version(last_unreverted_applied_receipt))
                .or_else(|| receipt_foundry_version(last_rollback_receipt.as_ref()))
                .or_else(|| state.foundry_version.clone());

            let active_candidate_digest = if main_step_reverted {
                live_main_after
                    .as_ref()
                    .and_then(|m| m.active_candidate_digest.clone())
            } else if main_remains_upgraded {
                live_main_after
                    .as_ref()
                    .and_then(|m| m.active_candidate_digest.clone())
                    .or_else(|| {
                        last_applied_main_step
                            .and_then(|s| s.resolved_active_candidate_digest.clone())
                    })
            } else if overlay_step_reverted {
                live_overlay_after
                    .as_ref()
                    .and_then(|o| o.active_candidate_digest.clone())
                    .or_else(|| state.active_candidate_digest.clone())
            } else if overlay_remains_upgraded {
                live_overlay_after
                    .as_ref()
                    .and_then(|o| o.active_candidate_digest.clone())
                    .or_else(|| {
                        last_applied_overlay_step
                            .and_then(|s| s.resolved_active_candidate_digest.clone())
                    })
                    .or_else(|| state.active_candidate_digest.clone())
            } else {
                state.active_candidate_digest.clone()
            };
            let active_proposal_id = if main_step_reverted {
                live_main_after
                    .as_ref()
                    .and_then(|m| m.active_proposal_id.clone())
            } else if main_remains_upgraded {
                live_main_after
                    .as_ref()
                    .and_then(|m| m.active_proposal_id.clone())
                    .or_else(|| {
                        last_applied_main_step
                            .and_then(|s| s.resolved_active_proposal_id.clone())
                    })
            } else if overlay_step_reverted {
                live_overlay_after
                    .as_ref()
                    .and_then(|o| o.active_proposal_id.clone())
                    .or_else(|| state.active_proposal_id.clone())
            } else if overlay_remains_upgraded {
                live_overlay_after
                    .as_ref()
                    .and_then(|o| o.active_proposal_id.clone())
                    .or_else(|| {
                        last_applied_overlay_step
                            .and_then(|s| s.resolved_active_proposal_id.clone())
                    })
                    .or_else(|| state.active_proposal_id.clone())
            } else {
                state.active_proposal_id.clone()
            };
            let active_eval_run_id = if main_step_reverted {
                live_main_after
                    .as_ref()
                    .and_then(|m| m.active_eval_run_id.clone())
            } else if main_remains_upgraded {
                live_main_after
                    .as_ref()
                    .and_then(|m| m.active_eval_run_id.clone())
                    .or_else(|| {
                        last_applied_main_step
                            .and_then(|s| s.resolved_active_eval_run_id.clone())
                    })
            } else if overlay_step_reverted {
                live_overlay_after
                    .as_ref()
                    .and_then(|o| o.active_eval_run_id.clone())
                    .or_else(|| state.active_eval_run_id.clone())
            } else if overlay_remains_upgraded {
                live_overlay_after
                    .as_ref()
                    .and_then(|o| o.active_eval_run_id.clone())
                    .or_else(|| {
                        last_applied_overlay_step
                            .and_then(|s| s.resolved_active_eval_run_id.clone())
                    })
                    .or_else(|| state.active_eval_run_id.clone())
            } else {
                state.active_eval_run_id.clone()
            };
            let active_evolve_provenance = if main_step_reverted {
                live_main_after
                    .as_ref()
                    .and_then(|m| m.evolve_provenance.clone())
            } else if main_remains_upgraded {
                live_main_after
                    .as_ref()
                    .and_then(|m| m.evolve_provenance.clone())
                    .or_else(|| {
                        last_applied_main_step
                            .and_then(|s| s.resolved_evolve_provenance.clone())
                    })
            } else if overlay_step_reverted {
                live_overlay_after
                    .as_ref()
                    .and_then(|o| o.evolve_provenance.clone())
                    .or_else(|| state.evolve_provenance.clone())
            } else if overlay_remains_upgraded {
                live_overlay_after
                    .as_ref()
                    .and_then(|o| o.evolve_provenance.clone())
                    .or_else(|| {
                        last_applied_overlay_step
                            .and_then(|s| s.resolved_evolve_provenance.clone())
                    })
                    .or_else(|| state.evolve_provenance.clone())
            } else {
                state.evolve_provenance.clone()
            };

            let fail_reported_at = clock.current_iso();
            let mut full_rollback = foundry_recovery.is_none() && !is_rollback_directive
                && config.rollback_on_failure
                && reverted_steps_count > 0
                && unreverted_steps_count == 0;
            let partial_rollback = foundry_recovery.is_none() && !is_rollback_directive
                && config.rollback_on_failure
                && reverted_steps_count > 0
                && unreverted_steps_count > 0;

            let mut rollback_probe_failed = false;
            let mut rollback_probe_ok: Option<bool> = None;
            let mut rollback_probe_checks: Option<Value> = None;
            let mut rollback_probe_blocked: Option<String> = None;
            let mut rollback_probe_verified_at: Option<String> = None;

            if full_rollback {
                let rb_probe_state = LocalState {
                    archive_digest: active_archive_digest.clone(),
                    ontology_release: active_ontology_release.clone(),
                    active_candidate_digest: active_candidate_digest.clone(),
                    last_verified_at: match effective_last_verified_at.clone() {
                        Some(iso) => VerifiedTimestamp::Iso(iso),
                        None => VerifiedTimestamp::ExplicitNone,
                    },
                    ..state.clone()
                };
                if let Some(rb_probe) =
                    run_configured_probes(client, config, &rb_probe_state, &fail_reported_at).await
                {
                    rollback_probe_ok = Some(rb_probe.ok);
                    rollback_probe_checks = Some(rb_probe.checks);
                    if rb_probe.ok {
                        rollback_probe_verified_at = rb_probe.last_verified_at;
                    } else {
                        rollback_probe_failed = true;
                        rollback_probe_blocked = rb_probe.blocked_reason;
                        full_rollback = false;
                    }
                }
            }

            let rollback_status = if let Some(status) = foundry_recovery.as_ref().and_then(|r| r["status"].as_str()) {
                status
            } else if is_rollback_directive {
                "failed"
            } else if !config.rollback_on_failure {
                "disabled"
            } else if rollback_probe_failed {
                "probe_failed"
            } else if full_rollback {
                "full"
            } else if partial_rollback {
                "partial"
            } else {
                "failed"
            };
            let mut rb_summary_map = Map::new();
            rb_summary_map.insert(
                "enabled".to_string(),
                Value::Bool(foundry_recovery.is_none() && config.rollback_on_failure && !is_rollback_directive),
            );
            rb_summary_map.insert("status".to_string(), Value::String(rollback_status.to_string()));
            rb_summary_map.insert("fullRollback".to_string(), Value::Bool(full_rollback));
            rb_summary_map.insert("partialRollback".to_string(), Value::Bool(partial_rollback));
            if let Some(ok) = rollback_probe_ok {
                rb_summary_map.insert("postRollbackProbeOk".to_string(), Value::Bool(ok));
            }
            if !irreversible_products.is_empty() {
                rb_summary_map.insert(
                    "irreversibleProducts".to_string(),
                    json!(irreversible_products),
                );
            }
            rb_summary_map.insert("revertedProducts".to_string(), json!(reverted_products));
            rb_summary_map.insert("unrevertedProducts".to_string(), json!(unreverted_products));
            rb_summary_map.insert("steps".to_string(), Value::Array(rollback_steps));
            let rollback_summary = Value::Object(rb_summary_map);

            let fail_status = if full_rollback { "degraded" } else { "unhealthy" };
            let fail_blocked = if let Some(recovery) = &foundry_recovery {
                let reason = recovery["reason"].as_str().unwrap_or(&failure.message);
                truncate_chars(&format!("foundry_recovery_hold: {reason}"), 480)
            } else if is_rollback_directive {
                if failure.probe_checks.is_some() {
                    truncate_chars(&format!("rollback_probe_failed: {}", failure.message), 480)
                } else {
                    truncate_chars(&format!("recall_rollback_failed: {}", failure.message), 480)
                }
            } else if rollback_probe_failed {
                truncate_chars(
                    &format!(
                        "rollback_probe_failed: {}; {}",
                        rollback_probe_blocked
                            .as_deref()
                            .unwrap_or("post_rollback_health_probe_failed"),
                        failure.message
                    ),
                    480,
                )
            } else if full_rollback {
                truncate_chars(&format!("auto_rolled_back: {}", failure.message), 480)
            } else if partial_rollback && !irreversible_products.is_empty() {
                truncate_chars(
                    &format!(
                        "partial_rollback: irreversible_migration_blocked=[{}], unreverted=[{}]; manual/forward remediation required; {}",
                        irreversible_products.join(","),
                        unreverted_labels.join(","),
                        failure.message
                    ),
                    480,
                )
            } else if partial_rollback {
                truncate_chars(
                    &format!(
                        "partial_rollback: unreverted=[{}]; {}",
                        unreverted_labels.join(","),
                        failure.message
                    ),
                    480,
                )
            } else if !irreversible_products.is_empty() {
                truncate_chars(
                    &format!(
                        "irreversible_migration_blocked: manual/forward remediation required for [{}]; {}",
                        irreversible_products.join(","),
                        failure.message
                    ),
                    480,
                )
            } else {
                truncate_chars(&format!("spoke_apply_failed: {}", failure.message), 480)
            };

            // Never fabricate fail_verified_at = fail_reported_at without passing post-rollback probes.
            let fail_verified_at = if foundry_recovery.is_some() {
                None
            } else if full_rollback && rollback_probe_ok == Some(true) {
                rollback_probe_verified_at.or_else(|| effective_last_verified_at.clone())
            } else {
                effective_last_verified_at.clone()
            };

            let mut fail_checks_map = failure
                .probe_checks
                .as_ref()
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            if let Some(rb_chk) = rollback_probe_checks {
                fail_checks_map.insert("rollbackProbes".to_string(), rb_chk);
            }
            fail_checks_map.insert("rollback".to_string(), rollback_summary.clone());
            if let Some(ref recovery) = foundry_recovery {
                let diagnostics = crate::prepared::rollout_diagnostics(recovery);
                if !diagnostics.is_empty() {
                    fail_checks_map.insert("foundryDiagnostics".to_string(), Value::Object(diagnostics));
                }
            }
            if let Some(ref sig_fp) = interrupted_prepared_signature {
                if fail_blocked == crate::prepared::PREPARED_RECOVERY_HOLD {
                    fail_checks_map.insert(
                        "interruptedPreparedSignature".to_string(),
                        Value::String(sig_fp.clone()),
                    );
                }
            }
            let fail_checks = Value::Object(fail_checks_map);

            let next_failed_target = if !is_rollback_directive && is_sha256_hex(&directive_archive_digest) {
                Some(Some(directive_archive_digest.as_str()))
            } else {
                None
            };

            let active_plaintext_sha256 = if let Some(ref m) = live_main_after {
                m.plaintext_sha256.clone()
            } else {
                state.plaintext_sha256.clone()
            };
            let active_state = LocalState {
                solution: active_solution,
                solution_version: active_solution_version,
                archive_digest: active_archive_digest,
                oci_image: active_oci_image,
                foundry_version: active_foundry_version,
                ontology_release: active_ontology_release,
                projection_fingerprint: active_projection_fingerprint,
                pipeline_digests: state.pipeline_digests.clone(),
                overlay_digest: active_overlay_digest,
                overlay_config_digest: active_overlay_config_digest,
                config_digest: applied_config_digest.clone(),
                secret_digests: applied_secret_digests.clone(),
                entities: if applied_entities_map.is_empty() {
                    None
                } else {
                    Some(Value::Object(applied_entities_map.clone()))
                },
                components: active_components,
                active_candidate_digest,
                active_proposal_id,
                active_eval_run_id,
                evolve_provenance: active_evolve_provenance,
                health_status: fail_status.to_string(),
                last_verified_at: match fail_verified_at.clone() {
                    Some(iso) => VerifiedTimestamp::Iso(iso),
                    None => VerifiedTimestamp::ExplicitNone,
                },
                checks: fail_checks.clone(),
                blocked_reason: Some(fail_blocked.clone()),
                failed_target_digest: next_failed_target
                    .flatten()
                    .map(String::from)
                    .or_else(|| state.failed_target_digest.clone()),
                last_resume_generation: state.last_resume_generation,
                plaintext_sha256: active_plaintext_sha256,
            };

            if let Some(ref receipt_path) = config.receipt_file {
                if foundry_recovery.is_some()
                    || initial_receipt.is_some()
                    || receipt_path.exists()
                    || has_applied_step
                    || reverted_steps_count > 0
                {
                    let base_receipt = initial_receipt.unwrap_or_default();
                    let rec_val = build_persisted_receipt(
                        &base_receipt,
                        &active_inst_obj,
                        &active_state,
                        fail_verified_at.as_deref(),
                        fail_status,
                        Some(&fail_checks),
                        Some(&fail_blocked),
                        next_failed_target,
                    );
                    let _ = write_json_atomic_0600(receipt_path, &rec_val);
                }
            }

            if let Ok(post_report) = build_fleet_report(&FleetReportInput {
                installation_id: config.installation_id.clone(),
                customer: config.customer.clone(),
                stage: config.stage.clone(),
                solution: active_state.solution,
                solution_version: active_state.solution_version,
                archive_digest: active_state.archive_digest,
                oci_image: active_state.oci_image,
                foundry_version: active_state.foundry_version,
                ontology_release: active_state.ontology_release,
                projection_fingerprint: active_state.projection_fingerprint,
                pipeline_digests: active_state.pipeline_digests,
                overlay_digest: active_state.overlay_digest,
                overlay_config_digest: active_state.overlay_config_digest,
                config_digest: active_state.config_digest,
                secret_digests: active_state.secret_digests,
                entities: active_state.entities,
                components: active_state.components,
                active_candidate_digest: active_state.active_candidate_digest,
                active_proposal_id: active_state.active_proposal_id,
                active_eval_run_id: active_state.active_eval_run_id,
                evolve_provenance: active_state.evolve_provenance,
                health_status: fail_status.to_string(),
                checks: with_resume_generation_check(
                    fail_checks,
                    Some(&fail_blocked),
                    active_state.last_resume_generation,
                ),
                metrics: effective_metrics.clone(),
                blocked_reason: Some(fail_blocked.clone()),
                reported_at: fail_reported_at,
                last_verified_at: fail_verified_at,
                private_key_pem: config.private_key_pem.clone(),
                key_id: config.key_id.clone(),
            }) {
                let _ = spoke_post_json(client, &heartbeat_url, &post_report).await;
                if foundry_recovery.is_some() {
                    return Ok(json!({
                        "action": "blocked",
                        "reason": fail_blocked,
                        "rollback": rollback_summary,
                        "postReport": post_report,
                    }));
                }
                if rollback_probe_failed || is_rollback_directive {
                    return Ok(json!({
                        "action": "rollback_failed",
                        "error": failure.message,
                        "rollback": rollback_summary,
                        "postReport": post_report,
                    }));
                }
                if full_rollback {
                    return Ok(json!({
                        "action": "rolled_back",
                        "error": failure.message,
                        "rollback": rollback_summary,
                        "postReport": post_report,
                    }));
                }
                if partial_rollback {
                    return Ok(json!({
                        "action": "partial_rollback",
                        "error": failure.message,
                        "rollback": rollback_summary,
                        "postReport": post_report,
                    }));
                }
            }

            Err(failure.message)
        }
    }
}
