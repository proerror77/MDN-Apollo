use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Utc};
use rustix::fs::{fcntl_lock, FlockOperation};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::config::{read_local_state, LocalState, SpokeRuntimeConfig, VerifiedTimestamp};
use crate::crypto::{
    canonical_json, format_millis_utc, is_sha256_hex, RolloutStepSpec,
};
use crate::probes::{kill_child_process_group, run_configured_probes, HealthProbesConfig};
use crate::reconcile::{
    build_persisted_receipt, build_state_heartbeat, pull_and_verify_artifact, spoke_post_json,
    write_json_atomic_0600, PullArtifactParams, TempWorkDir,
};

pub const PREPARED_RECOVERY_PRODUCT: &str = "mdn-company-workshop";
pub const PREPARED_RECOVERY_HOLD: &str = "foundry_recovery_hold: FOUNDRY_RECOVERY_NOT_VERIFIED";
pub const PREPARED_VERIFIED_HOLD: &str = "foundry_recovery_hold: PREPARED_RECOVERY_VERIFIED";
pub const PREPARED_UNLOCK_FENCE: &str = "foundry_recovery_hold: PREPARED_UNLOCK_AWAITING_TICK";

const PREPARED_DIAGNOSTIC_STAGES: &[&str] = &[
    "preflight",
    "prepare_solution_upgrade",
    "prepare_solution_rollback",
    "activate_solution_upgrade",
    "activate_prepared_solution_recovery",
    "evaluate_bundle_gate",
    "release_evaluation",
    "runtime_queue_guard",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreparedCommand {
    Recover {
        request_file: PathBuf,
        approval_token_file: PathBuf,
        forward: bool,
    },
    Unlock {
        request_file: PathBuf,
        approval_token_file: PathBuf,
    },
}

pub fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, byte)| {
            if [8, 13, 18, 23].contains(&i) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()
            }
        })
}

fn is_safe_target_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn is_valid_approval_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 100
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..].iter().all(|b| {
            b.is_ascii_alphanumeric() || matches!(*b, b' ' | b'_' | b'.' | b':' | b'-')
        })
}

pub fn is_named_approval_actor(actor: &str) -> bool {
    let trimmed = actor.trim();
    !trimmed.is_empty() && trimmed != "default-admin"
}

fn is_diagnostic_reason(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 80
        && bytes[0].is_ascii_uppercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

fn is_valid_stage(stage: &str) -> bool {
    PREPARED_DIAGNOSTIC_STAGES.contains(&stage)
}

fn is_valid_foundry_status(val: Option<&Value>) -> Option<u64> {
    let num = val.and_then(Value::as_u64)?;
    (400..=599).contains(&num).then_some(num)
}

pub fn recovery_fingerprint(val: &Value) -> String {
    hex::encode(Sha256::digest(canonical_json(val).as_bytes()))
}

fn is_absent_or_null(obj: &Map<String, Value>, key: &str) -> bool {
    obj.get(key).is_none_or(Value::is_null)
}

pub fn is_first_onboarding_held_actual(state: &LocalState) -> bool {
    state.solution == PREPARED_RECOVERY_PRODUCT
        && state.solution_version == "0.0.0"
        && state.archive_digest.is_none()
        && state.ontology_release.is_none()
        && state.overlay_digest.is_none()
        && state.overlay_config_digest.is_none()
        && state.oci_image.is_none()
        && state
            .components
            .as_ref()
            .is_none_or(|c| c.is_null() || c.as_object().is_some_and(Map::is_empty))
}

pub fn is_first_onboarding_held_receipt(receipt: &Value, state: &LocalState) -> bool {
    let Some(obj) = receipt.as_object() else {
        return false;
    };
    let inst_release_absent = obj
        .get("installation")
        .and_then(Value::as_object)
        .is_none_or(|inst| is_absent_or_null(inst, "release"));
    obj.get("solutionVersion").and_then(Value::as_str) == Some("0.0.0")
        && is_absent_or_null(obj, "digest")
        && is_absent_or_null(obj, "archiveDigest")
        && is_absent_or_null(obj, "release")
        && inst_release_absent
        && is_absent_or_null(obj, "overlayDigest")
        && is_absent_or_null(obj, "overlayConfigDigest")
        && is_absent_or_null(obj, "ociImage")
        && is_first_onboarding_held_actual(state)
}

fn parse_expires_ms(input: &Value) -> Option<i64> {
    input
        .get("expiresAt")
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.timestamp_millis())
}

pub fn validate_prepared_recovery(
    input: &Value,
    now_ms: i64,
    allow_first_onboarding: bool,
) -> Result<Value, String> {
    let Some(obj) = input.as_object() else {
        return Err("Invalid or expired prepared recovery request".into());
    };
    if !allow_first_onboarding
        && (obj.contains_key("firstOnboarding") || obj.contains_key("successor"))
    {
        return Err("Invalid or expired prepared recovery request".into());
    }
    let request_id = obj.get("requestId").and_then(Value::as_str).unwrap_or("");
    let installation_id = obj.get("installationId").and_then(Value::as_str).unwrap_or("");
    let target = obj.get("target").and_then(Value::as_str).unwrap_or("");
    let digest = obj.get("digest").and_then(Value::as_str).unwrap_or("");
    let receipt_sha = obj.get("receiptSha256").and_then(Value::as_str).unwrap_or("");
    let baseline_release = obj.get("baselineRelease").and_then(Value::as_str).unwrap_or("");
    let signature_sha = obj.get("signatureSha256").and_then(Value::as_str).unwrap_or("");
    let expires_at = obj.get("expiresAt").and_then(Value::as_str).unwrap_or("");
    let prepared = obj.get("prepared").and_then(Value::as_object);
    let prep_id = prepared
        .and_then(|p| p.get("installationId"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let prep_release = prepared
        .and_then(|p| p.get("release"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let prep_bundle = prepared
        .and_then(|p| p.get("bundleDigest"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let Some(expires_ms) = parse_expires_ms(input) else {
        return Err("Invalid or expired prepared recovery request".into());
    };
    if !is_uuid(request_id)
        || !is_safe_target_id(installation_id)
        || !is_safe_target_id(target)
        || ![
            digest,
            receipt_sha,
            baseline_release,
            signature_sha,
            prep_release,
            prep_bundle,
        ]
        .iter()
        .all(|s| is_sha256_hex(s))
        || !is_uuid(prep_id)
        || prep_release == baseline_release
        || expires_ms <= now_ms
        || expires_ms - now_ms > 600_000
    {
        return Err("Invalid or expired prepared recovery request".into());
    }
    Ok(json!({
        "requestId": request_id,
        "installationId": installation_id,
        "target": target,
        "digest": digest,
        "receiptSha256": receipt_sha,
        "baselineRelease": baseline_release,
        "signatureSha256": signature_sha,
        "prepared": {
            "installationId": prep_id,
            "release": prep_release,
            "bundleDigest": prep_bundle,
        },
        "expiresAt": expires_at,
    }))
}

fn parse_strict_successor_version(s: &str) -> Option<(u64, u64, u64)> {
    let mut parts = s.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    let patch = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let parse_part = |part: &str| -> Option<u64> {
        if part == "0" {
            return Some(0);
        }
        if part.is_empty()
            || part.len() > 9
            || part.as_bytes()[0] == b'0'
            || !part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        part.parse::<u64>().ok()
    };
    Some((parse_part(major)?, parse_part(minor)?, parse_part(patch)?))
}

fn successor_scope(input: &Value, request: &Value) -> Result<Option<Value>, String> {
    let Some(s_val) = input.get("successor") else {
        return Ok(None);
    };
    let Some(s) = s_val.as_object() else {
        return Err("Invalid signed prepared successor scope".into());
    };
    let first_onboarding = input.get("firstOnboarding") == Some(&Value::Bool(true));
    let prev_digest = s.get("previousDigest").and_then(Value::as_str).unwrap_or("");
    let prev_sig_sha = s
        .get("previousSignatureSha256")
        .and_then(Value::as_str)
        .unwrap_or("");
    let eval_plan_digest = s
        .get("evaluationPlanDigest")
        .and_then(Value::as_str)
        .unwrap_or("");
    let static_eval_id = s
        .get("staticEvaluationId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let scenario_eval_id = s
        .get("scenarioEvaluationId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let prev_ver_str = s
        .get("previousVersion")
        .and_then(Value::as_str)
        .unwrap_or("");
    let ver_str = s.get("version").and_then(Value::as_str).unwrap_or("");
    let prev_ver = parse_strict_successor_version(prev_ver_str);
    let ver = parse_strict_successor_version(ver_str);

    if !first_onboarding
        || s.len() != 7
        || ![prev_digest, prev_sig_sha, eval_plan_digest]
            .iter()
            .all(|x| is_sha256_hex(x))
        || ![static_eval_id, scenario_eval_id]
            .iter()
            .all(|x| is_uuid(x))
        || prev_ver.is_none()
        || ver.is_none()
        || ver <= prev_ver
        || static_eval_id == scenario_eval_id
        || prev_digest == request["digest"].as_str().unwrap_or("")
        || prev_sig_sha == request["signatureSha256"].as_str().unwrap_or("")
    {
        return Err("Invalid signed prepared successor scope".into());
    }

    Ok(Some(json!({
        "previousDigest": prev_digest,
        "previousSignatureSha256": prev_sig_sha,
        "evaluationPlanDigest": eval_plan_digest,
        "staticEvaluationId": static_eval_id,
        "scenarioEvaluationId": scenario_eval_id,
        "previousVersion": prev_ver_str,
        "version": ver_str,
    })))
}

fn validate_prepared_scope(input: &Value, request: &Value) -> Result<Map<String, Value>, String> {
    let Some(obj) = input.as_object() else {
        return Err("Invalid named prepared forward scope".into());
    };
    let anchor = obj
        .get("anchorInstallationId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let customer = obj.get("customer").and_then(Value::as_str).unwrap_or("");
    let stage = obj.get("stage").and_then(Value::as_str).unwrap_or("");
    let prep_id = request["prepared"]["installationId"].as_str().unwrap_or("");
    let first_onboarding = match obj.get("firstOnboarding") {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return Err("Invalid named prepared forward scope".into()),
    };
    if !is_uuid(anchor)
        || anchor == prep_id
        || customer.is_empty()
        || customer.len() > 100
        || stage.is_empty()
        || stage.len() > 100
    {
        return Err("Invalid named prepared forward scope".into());
    }
    let successor = successor_scope(input, request)?;
    let mut out = Map::new();
    out.insert("anchorInstallationId".into(), Value::String(anchor.into()));
    out.insert("customer".into(), Value::String(customer.into()));
    out.insert("stage".into(), Value::String(stage.into()));
    if let Some(succ) = successor {
        out.insert("successor".into(), succ);
    }
    if first_onboarding == Some(true) {
        out.insert("firstOnboarding".into(), Value::Bool(true));
    }
    Ok(out)
}

pub fn validate_prepared_forward(input: &Value, now_ms: i64) -> Result<Value, String> {
    let mut request = validate_prepared_recovery(input, now_ms, true)?;
    let scope = validate_prepared_scope(input, &request)?;
    let approval_name = input
        .get("approvalName")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !is_valid_approval_name(approval_name) {
        return Err("Invalid prepared forward approval name".into());
    }
    let map = request
        .as_object_mut()
        .ok_or("Invalid prepared forward request")?;
    for (k, v) in scope {
        map.insert(k, v);
    }
    map.insert("approvalName".into(), Value::String(approval_name.into()));
    Ok(request)
}

pub fn validate_prepared_unlock(input: &Value, now_ms: i64) -> Result<Value, String> {
    let Some(obj) = input.as_object() else {
        return Err("Invalid prepared unlock binding".into());
    };
    let has_scope = obj.contains_key("anchorInstallationId");
    let mut request = validate_prepared_recovery(input, now_ms, has_scope)?;
    let recovery_id = obj.get("recoveryId").and_then(Value::as_str).unwrap_or("");
    let inst_sha = obj
        .get("installationSha256")
        .and_then(Value::as_str)
        .unwrap_or("");
    let req_id = request["requestId"].as_str().unwrap_or("");
    if (!has_scope && obj.contains_key("successor"))
        || !is_uuid(recovery_id)
        || recovery_id == req_id
        || !is_sha256_hex(inst_sha)
    {
        return Err("Invalid prepared unlock binding".into());
    }
    let scope = if has_scope {
        validate_prepared_scope(input, &request)?
    } else {
        Map::new()
    };
    let map = request
        .as_object_mut()
        .ok_or("Invalid prepared unlock request")?;
    for (k, v) in scope {
        map.insert(k, v);
    }
    map.insert("recoveryId".into(), Value::String(recovery_id.into()));
    map.insert(
        "installationSha256".into(),
        Value::String(inst_sha.into()),
    );
    Ok(request)
}

pub(crate) fn historical_now_ms(input: &Value) -> i64 {
    let now_ms = Utc::now().timestamp_millis();
    match parse_expires_ms(input) {
        Some(exp) => now_ms.min(exp - 1),
        None => now_ms,
    }
}

pub fn prepared_unlock_marker(request: &Value) -> Value {
    json!({
        "id": request["requestId"],
        "digest": request["digest"],
        "release": request["prepared"]["release"],
        "signatureSha256": request["signatureSha256"],
        "approvalSha256": recovery_fingerprint(request),
    })
}

fn sanitize_diagnostic_entry(entry: &Value, allowed_phases: &[&str]) -> Option<Value> {
    let obj = entry.as_object()?;
    let phase = obj.get("phase").and_then(Value::as_str)?;
    let reason = obj.get("reason").and_then(Value::as_str)?;
    if !allowed_phases.contains(&phase) || !is_diagnostic_reason(reason) {
        return None;
    }
    let mut out = Map::new();
    out.insert("phase".into(), Value::String(phase.into()));
    out.insert("reason".into(), Value::String(reason.into()));
    if let Some(stage) = obj
        .get("failedStage")
        .and_then(Value::as_str)
        .filter(|s| is_valid_stage(s))
    {
        out.insert("failedStage".into(), Value::String(stage.into()));
    }
    if let Some(status) = is_valid_foundry_status(obj.get("foundryStatus")) {
        out.insert("foundryStatus".into(), json!(status));
    }
    Some(Value::Object(out))
}

pub fn rollout_diagnostics(receipt: &Value) -> Map<String, Value> {
    let mut out = Map::new();
    let Some(diag) = receipt.get("diagnostics").and_then(Value::as_object) else {
        return out;
    };
    let rules: [(&str, &[&str]); 3] = [
        ("preflight", &["preflight"]),
        ("apply", &["preflight", "apply", "verify"]),
        ("restore", &["restore"]),
    ];
    for (key, phases) in rules {
        if let Some(entry) = diag
            .get(key)
            .and_then(|v| sanitize_diagnostic_entry(v, phases))
        {
            out.insert(key.into(), entry);
        }
    }
    out
}

pub fn extract_prepared_rejection(
    result: &Value,
    diagnostics: &Map<String, Value>,
    fallback_phase: &str,
) -> Value {
    let phase = if matches!(fallback_phase, "preflight" | "apply" | "verify" | "restore") {
        fallback_phase
    } else {
        "apply"
    };
    if let Some(v) = diagnostics.get("preflight") {
        return v.clone();
    }
    if let Some(v) = diagnostics.get("apply") {
        return v.clone();
    }
    if let Some(reason) = result
        .get("reason")
        .and_then(Value::as_str)
        .filter(|r| is_diagnostic_reason(r))
    {
        let res_phase = result
            .get("phase")
            .and_then(Value::as_str)
            .filter(|p| matches!(*p, "preflight" | "apply" | "verify" | "restore"))
            .unwrap_or(phase);
        let mut out = Map::new();
        out.insert("phase".into(), Value::String(res_phase.into()));
        out.insert("reason".into(), Value::String(reason.into()));
        if let Some(stage) = result
            .get("failedStage")
            .and_then(Value::as_str)
            .filter(|s| is_valid_stage(s))
        {
            out.insert("failedStage".into(), Value::String(stage.into()));
        }
        if let Some(status) = is_valid_foundry_status(result.get("foundryStatus")) {
            out.insert("foundryStatus".into(), json!(status));
        }
        return Value::Object(out);
    }
    json!({ "phase": phase, "reason": "PREPARED_RECOVERY_NOT_VERIFIED" })
}

pub fn extract_prepared_rejection_from_error(
    err_msg: &str,
    fallback_phase: &str,
) -> (Value, Map<String, Value>) {
    let phase = if matches!(fallback_phase, "preflight" | "apply" | "verify" | "restore") {
        fallback_phase
    } else {
        "apply"
    };
    for candidate_phase in ["preflight", "apply", "verify", "restore"] {
        let needle = format!("Forge runtime {candidate_phase} blocked: ");
        if let Some(idx) = err_msg.find(&needle) {
            let rest = &err_msg[idx + needle.len()..];
            let token: String = rest
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            if is_diagnostic_reason(&token) {
                let rejection = json!({ "phase": candidate_phase, "reason": token });
                let mut diag = Map::new();
                let key = if candidate_phase == "preflight" {
                    "preflight"
                } else {
                    "apply"
                };
                diag.insert(key.into(), rejection.clone());
                return (rejection, diag);
            }
        }
    }
    if let Some(start) = err_msg.find('{') {
        if let Ok(parsed) = serde_json::from_str::<Value>(&err_msg[start..]) {
            let diag = rollout_diagnostics(&parsed);
            let has_reason = parsed
                .get("reason")
                .and_then(Value::as_str)
                .is_some_and(is_diagnostic_reason);
            if diag.contains_key("preflight") || diag.contains_key("apply") || has_reason {
                let rejection = extract_prepared_rejection(&parsed, &diag, phase);
                return (rejection, diag);
            }
        }
    }
    (
        json!({ "phase": phase, "reason": "PREPARED_RECOVERY_NOT_VERIFIED" }),
        Map::new(),
    )
}

pub(crate) fn current_account_uid() -> Result<u32, String> {
    let probe = TempWorkDir::create()?;
    let meta = fs::symlink_metadata(&probe.path).map_err(|e| e.to_string())?;
    Ok(meta.uid())
}

fn private_recovery_path(path: &Path, directory: bool, expected_uid: u32) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("Prepared recovery requires canonical private paths".into());
    }
    let canonical = fs::canonicalize(path)
        .map_err(|_| "Prepared recovery requires canonical private paths".to_string())?;
    if canonical != path {
        return Err("Prepared recovery requires canonical private paths".into());
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|_| "Prepared recovery paths must be private and owned by the running account".to_string())?;
    let kind_ok = if directory {
        meta.is_dir()
    } else {
        meta.is_file()
    };
    if !kind_ok || meta.uid() != expected_uid || (meta.mode() & 0o077) != 0 {
        return Err("Prepared recovery paths must be private and owned by the running account".into());
    }
    Ok(canonical)
}

fn prepared_hub_url(hub_url: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(hub_url)
        .map_err(|_| "Prepared recovery approval requires HTTPS or loopback Hub".to_string())?;
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
    {
        return Err("Prepared recovery approval requires HTTPS or loopback Hub".into());
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

static ACTIVE_PREPARED_LOCKS: OnceLock<Mutex<BTreeSet<PathBuf>>> = OnceLock::new();

fn active_prepared_locks() -> &'static Mutex<BTreeSet<PathBuf>> {
    ACTIVE_PREPARED_LOCKS.get_or_init(|| Mutex::new(BTreeSet::new()))
}

pub(crate) struct PreparedReceiptLock {
    path: PathBuf,
    file: Option<File>,
}

impl Drop for PreparedReceiptLock {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            let _ = fcntl_lock(&file, FlockOperation::NonBlockingUnlock);
            drop(file);
        }
        let mut active = active_prepared_locks()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        active.remove(&self.path);
    }
}

pub(crate) fn lock_prepared_receipt(
    receipt_path: &Path,
    expected_uid: u32,
) -> Result<PreparedReceiptLock, String> {
    private_recovery_path(receipt_path, false, expected_uid)?;
    let parent = receipt_path
        .parent()
        .ok_or("Prepared recovery requires canonical private paths")?;
    private_recovery_path(parent, true, expected_uid)?;
    let lock_name = format!(
        "{}.prepared-recovery.sqlite",
        receipt_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
    );
    let lock_path = parent.join(lock_name);
    {
        let mut active = active_prepared_locks()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !active.insert(lock_path.clone()) {
            return Err("Prepared recovery lock is busy".into());
        }
    }
    let release_slot = |path: &Path| {
        let mut active = active_prepared_locks()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        active.remove(path);
    };
    let file = match OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&lock_path)
    {
        Ok(f) => f,
        Err(e) => {
            release_slot(&lock_path);
            return Err(format!("Failed opening prepared recovery lock: {e}"));
        }
    };
    if let Err(err) = private_recovery_path(&lock_path, false, expected_uid) {
        drop(file);
        release_slot(&lock_path);
        return Err(err);
    }
    if let Err(e) = fcntl_lock(&file, FlockOperation::NonBlockingLockExclusive) {
        drop(file);
        release_slot(&lock_path);
        return Err(format!("Prepared recovery lock is busy: {e}"));
    }
    Ok(PreparedReceiptLock {
        path: lock_path,
        file: Some(file),
    })
}

fn write_json_atomic_0600_fsync(path: &Path, val: &Value) -> Result<(), String> {
    write_json_atomic_0600(path, val)?;
    if let Some(parent) = path.parent() {
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn read_prepared_json(path: &Path, expected_uid: u32) -> Result<Value, String> {
    let canonical = private_recovery_path(path, false, expected_uid)?;
    let text = fs::read_to_string(&canonical).map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

fn prepared_audit_path(receipt_path: &Path, request_id: &str, forward: bool) -> PathBuf {
    let op = if forward { "forward" } else { "recovery" };
    receipt_path.with_file_name(format!(
        "{}.prepared-{op}-{request_id}.json",
        receipt_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
    ))
}

fn prepared_unlock_audit_path(receipt_path: &Path, request_id: &str) -> PathBuf {
    receipt_path.with_file_name(format!(
        "{}.prepared-unlock-{request_id}.json",
        receipt_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
    ))
}

async fn prepared_hub_json(
    client: &reqwest::Client,
    base_url: &str,
    path: &str,
    token: &str,
    body: Option<&Value>,
) -> Result<Value, String> {
    let url = format!("{base_url}{path}");
    let expected = if body.is_some() { 201 } else { 200 };
    let mut req = if body.is_some() {
        client.post(&url)
    } else {
        client.get(&url)
    };
    req = req
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("connection", "close")
        .timeout(Duration::from_secs(15));
    if let Some(payload) = body {
        let serialized = serde_json::to_string(payload).map_err(|e| e.to_string())?;
        req = req.body(serialized);
    }
    let resp = req.send().await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    if status != expected {
        return Err(format!(
            "Hub refused prepared recovery authorization or readback (HTTP {status})"
        ));
    }
    let text = resp.text().await.map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

async fn report_prepared_rejection(
    client: &reqwest::Client,
    base_url: &str,
    installation_id: &str,
    token: &str,
    payload: &Value,
) -> bool {
    let path = format!(
        "/api/v1/installations/{}/record-prepared-rejection",
        url_encode_segment(installation_id)
    );
    prepared_hub_json(client, base_url, &path, token, Some(payload))
        .await
        .is_ok()
}

fn url_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for byte in s.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn run_prepared_adapter(
    adapter: &str,
    op: &str,
    target: &str,
    digest: &str,
    archive_path: &Path,
    migration_mode: &str,
    product_version: &str,
    prepared_env: Option<(&str, String)>,
    timeout_ms: u64,
) -> Result<Value, String> {
    let archive_arg = archive_path.to_string_lossy().into_owned();
    let mut cmd = Command::new(adapter);
    cmd.args([op, target, digest, &archive_arg])
        .env("MDN_MIGRATION_MODE", migration_mode)
        .env("MDN_PRODUCT_NAME", PREPARED_RECOVERY_PRODUCT)
        .env("MDN_PRODUCT_VERSION", product_version)
        .env("MDN_PRODUCT_KIND", "solution")
        .env_remove("MDN_ROLLBACK")
        .env_remove("MDN_OCI_IMAGE")
        .env_remove("MDN_EVOLVE_CANDIDATE_DIGEST")
        .env_remove("MDN_EVOLVE_PROPOSAL_ID")
        .env_remove("MDN_EVOLVE_EVAL_RUN_ID")
        .env_remove("MDN_EVOLVE_DELIVERY_MODE")
        .env_remove("MDN_EVOLVE_PROVENANCE_JSON")
        .env_remove("MDN_PREPARED_RECOVERY")
        .env_remove("MDN_PREPARED_FORWARD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    if let Some((env_key, env_val)) = prepared_env {
        cmd.env(env_key, env_val);
    }

    let timeout = Duration::from_millis(timeout_ms.max(100));
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed spawning adapter '{adapter}': {e}"))?;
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
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(res) => res.map_err(|e| format!("Failed waiting on adapter '{adapter}': {e}"))?,
        Err(_) => {
            kill_child_process_group(&child);
            let _ = child.kill().await;
            let _ = child.wait().await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(format!("Command timed out after {}ms", timeout.as_millis()));
        }
    };
    let stdout = String::from_utf8_lossy(&stdout_task.await.unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_task.await.unwrap_or_default()).into_owned();
    if !status.success() {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else if !stdout.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            format!("exit status {status}")
        };
        return Err(format!("Command failed ({adapter}): {detail}"));
    }
    serde_json::from_str::<Value>(stdout.trim())
        .map_err(|e| format!("Invalid adapter JSON output: {e}"))
}

fn open_prepared_command(
    config: &SpokeRuntimeConfig,
    request: &Value,
    approval_token_file: &Path,
    expected_uid: u32,
) -> Result<(PreparedReceiptLock, PathBuf, String, String, String), String> {
    let adapter = config.adapter.as_deref().unwrap_or("");
    let receipt_path = config
        .receipt_file
        .as_deref()
        .ok_or("Prepared recovery requires a matching signed one-shot Spoke installation")?;
    if config.daemon
        || config.private_key_pem.is_empty()
        || !config.require_publisher_signature
        || config.publisher_public_keys.is_none()
        || !Path::new(adapter).is_absolute()
        || request["installationId"].as_str() != Some(config.installation_id.as_str())
        || request["target"].as_str() != Some(config.target.as_str())
    {
        return Err(
            "Prepared recovery requires a matching signed one-shot Spoke installation".into(),
        );
    }
    let base_url = prepared_hub_url(&config.hub_url)?;
    let token_path = private_recovery_path(approval_token_file, false, expected_uid)?;
    let approval_token = fs::read_to_string(&token_path)
        .map_err(|e| e.to_string())?
        .trim()
        .to_string();
    let lock = lock_prepared_receipt(receipt_path, expected_uid)?;
    Ok((
        lock,
        receipt_path.to_path_buf(),
        adapter.to_string(),
        base_url,
        approval_token,
    ))
}

pub fn require_predecessor_signature(successor: &Value, signature: &Value) -> Result<(), String> {
    let has_deps = signature
        .get("dependencies")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty());
    let has_oci = signature
        .get("ociImage")
        .is_some_and(|v| !v.is_null() && v.as_str() != Some(""));
    let has_evolve = signature
        .get("evolve_provenance")
        .is_some_and(|v| !v.is_null());
    if signature["solution"].as_str() != Some(PREPARED_RECOVERY_PRODUCT)
        || signature["kind"].as_str() != Some("solution")
        || signature["solutionVersion"].as_str() != successor["previousVersion"].as_str()
        || signature["archiveDigest"].as_str() != successor["previousDigest"].as_str()
        || recovery_fingerprint(signature)
            != successor["previousSignatureSha256"].as_str().unwrap_or("")
        || has_oci
        || has_evolve
        || has_deps
    {
        return Err("Original signed predecessor identity mismatch".into());
    }
    Ok(())
}

pub async fn verify_predecessor_bytes(
    successor: &Value,
    signature: &Value,
    client: &reqwest::Client,
    base_url: &str,
    config: &SpokeRuntimeConfig,
    work_dir: &Path,
) -> Result<(), String> {
    require_predecessor_signature(successor, signature)?;
    let prev_digest = successor["previousDigest"]
        .as_str()
        .ok_or("Missing predecessor previousDigest")?;
    let prev_version = successor["previousVersion"]
        .as_str()
        .ok_or("Missing predecessor previousVersion")?;
    let migration_mode = signature["migration"]["mode"]
        .as_str()
        .unwrap_or("maintenance");
    let step = RolloutStepSpec {
        order: 1,
        product: PREPARED_RECOVERY_PRODUCT.to_string(),
        kind: "solution".to_string(),
        to_version: prev_version.to_string(),
        archive_digest: prev_digest.to_string(),
        artifact_path: Some(format!("/spoke/v1/artifacts/{prev_digest}")),
        migration_mode: migration_mode.to_string(),
        reversible: signature["migration"]["reversible"].as_bool(),
        oci_image: None,
        evolve_provenance: None,
        release_signature: Some(signature.clone()),
        sealed: false,
        plaintext_sha256: None,
    };
    pull_and_verify_artifact(PullArtifactParams {
        client,
        base_url,
        installation_id: &config.installation_id,
        step: &step,
        private_key_pem: &config.private_key_pem,
        publisher_public_keys: config.publisher_public_keys.as_ref(),
        require_publisher_signature: true,
        prefer_verified_cache: false,
        is_rollback: false,
        work_dir,
        archive_cache_dir: None,
        decryption_private_key_pem: config.decryption_private_key_pem.as_deref(),
        decryption_kek: config.decryption_kek.as_deref(),
        decryption_recipient_id: config.decryption_recipient_id.as_deref(),
        expected_customer: Some(&config.customer),
    })
    .await?
    .ok_or("Prepared recovery missing predecessor archive artifact")?;
    Ok(())
}

fn closed_prepared_recovery_audit(audit: &Value, marker: &Value) -> bool {
    audit["action"].as_str() == Some("recovered_prepared")
        && audit["actor"]
            .as_str()
            .is_some_and(is_named_approval_actor)
        && audit["finishedAt"]
            .as_str()
            .is_some_and(|s| DateTime::parse_from_rfc3339(s).is_ok())
        && !marker.is_null()
        && canonical_json(&audit["marker"]) == canonical_json(marker)
}

pub async fn recover_prepared_once(
    client: &reqwest::Client,
    config: &SpokeRuntimeConfig,
    request_file: &Path,
    approval_token_file: &Path,
    forward: bool,
) -> Result<Value, String> {
    let expected_uid = current_account_uid()?;
    let input = read_prepared_json(request_file, expected_uid)?;
    let hist_now = historical_now_ms(&input);
    let request = if forward {
        validate_prepared_forward(&input, hist_now)?
    } else {
        validate_prepared_recovery(&input, hist_now, false)?
    };
    let (_lock, receipt_path, adapter, base_url, approval_token) =
        open_prepared_command(config, &request, approval_token_file, expected_uid)?;

    let held_bytes = fs::read(&receipt_path).map_err(|e| e.to_string())?;
    let held_receipt: Value = serde_json::from_slice(&held_bytes).map_err(|e| e.to_string())?;
    let old = read_local_state(config)?;
    let req_id = request["requestId"].as_str().unwrap_or("");
    let audit_path = prepared_audit_path(&receipt_path, req_id, forward);

    if forward
        && (request["customer"].as_str() != Some(config.customer.as_str())
            || request["stage"].as_str() != Some(config.stage.as_str()))
    {
        return Err("Named prepared forward customer or stage does not match".into());
    }

    if held_receipt["blockedReason"].as_str() == Some(PREPARED_VERIFIED_HOLD)
        && held_receipt["health"]["checks"]["preparedRecovery"]["id"].as_str() == Some(req_id)
    {
        let prior = read_prepared_json(&audit_path, expected_uid)?;
        let actor = prepared_hub_json(client, &base_url, "/api/v1/whoami", &approval_token, None)
            .await?;
        let has_approve = actor["permissions"]
            .as_array()
            .is_some_and(|p| p.iter().any(|x| x.as_str() == Some("approve")));
        let actor_id = actor["id"].as_str().unwrap_or("");
        if !has_approve
            || !is_named_approval_actor(actor_id)
            || prior["actor"].as_str() != Some(actor_id)
            || canonical_json(&prior["request"]) != canonical_json(&request)
            || !matches!(
                prior["action"].as_str(),
                Some("verified_pending_receipt" | "recovered_prepared")
            )
            || prior["marker"]["signatureSha256"] != request["signatureSha256"]
            || canonical_json(&prior["marker"])
                != canonical_json(&held_receipt["health"]["checks"]["preparedRecovery"])
            || old.ontology_release.as_deref() != request["prepared"]["release"].as_str()
            || old.archive_digest.as_deref() != request["digest"].as_str()
        {
            return Err("Committed prepared recovery audit does not match".into());
        }
        let mut updated = prior.as_object().cloned().unwrap_or_default();
        updated.insert("action".into(), json!("recovered_prepared"));
        if !updated.get("finishedAt").is_some_and(Value::is_string) {
            updated.insert(
                "finishedAt".into(),
                json!(format_millis_utc(Utc::now().timestamp_millis())),
            );
        }
        write_json_atomic_0600_fsync(&audit_path, &Value::Object(updated))?;
        return Ok(json!({
            "action": "already_recovered_prepared",
            "reason": PREPARED_VERIFIED_HOLD,
        }));
    }

    let now_ms = Utc::now().timestamp_millis();
    if forward {
        validate_prepared_forward(&request, now_ms)?;
    } else {
        validate_prepared_recovery(&request, now_ms, false)?;
    }

    let first_onboarding = forward && request["firstOnboarding"] == Value::Bool(true);
    let local_baseline_matches = if first_onboarding {
        is_first_onboarding_held_receipt(&held_receipt, &old)
    } else {
        old.ontology_release.as_deref() == request["baselineRelease"].as_str()
    };
    let expected_failed_digest = request
        .get("successor")
        .and_then(|s| s.get("previousDigest"))
        .and_then(Value::as_str)
        .or_else(|| request["digest"].as_str());
    let expected_interrupted_sig = request
        .get("successor")
        .and_then(|s| s.get("previousSignatureSha256"))
        .and_then(Value::as_str)
        .or_else(|| request["signatureSha256"].as_str());
    let held_sha = hex::encode(Sha256::digest(&held_bytes));
    let interrupted_sig = held_receipt["health"]["checks"].get("interruptedPreparedSignature");
    let interrupted_sig_mismatch = (!forward || interrupted_sig.is_some_and(|v| !v.is_null()))
        && interrupted_sig.and_then(Value::as_str) != expected_interrupted_sig;
    let held_anchor = held_receipt["installation"].get("anchorInstallationId");
    let anchor_mismatch = forward
        && held_anchor.is_some_and(|v| !v.is_null())
        && held_anchor.and_then(Value::as_str) != request["anchorInstallationId"].as_str();

    if held_sha != request["receiptSha256"].as_str().unwrap_or("")
        || held_receipt["blockedReason"].as_str() != Some(PREPARED_RECOVERY_HOLD)
        || held_receipt["failedTargetDigest"].as_str() != expected_failed_digest
        || interrupted_sig_mismatch
        || anchor_mismatch
        || old.solution != PREPARED_RECOVERY_PRODUCT
        || !local_baseline_matches
        || old.archive_digest.as_deref() == request["digest"].as_str()
    {
        return Err("Local receipt does not match the approved inactive prepared recovery".into());
    }

    let auth_path = format!(
        "/api/v1/installations/{}/authorize-prepared-{}",
        url_encode_segment(&config.installation_id),
        if forward { "forward" } else { "recovery" }
    );
    let authorize = || async {
        let resp = prepared_hub_json(
            client,
            &base_url,
            &auth_path,
            &approval_token,
            Some(&request),
        )
        .await?;
        let approved = &resp["request"];
        let actor = resp["actor"].as_str().unwrap_or("");
        let approved_stage = resp["stage"].as_str().unwrap_or("");
        let approved_customer = resp["customer"].as_str().unwrap_or("");
        let approved_first_onboarding = resp["firstOnboarding"].as_bool().unwrap_or(false);
        let release_sig = &resp["releaseSignature"];
        let previous_sig = &resp["previousSignature"];
        let has_deps = release_sig
            .get("dependencies")
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty());
        let has_oci = release_sig
            .get("ociImage")
            .is_some_and(|v| !v.is_null() && v.as_str() != Some(""));
        let has_evolve = release_sig
            .get("evolve_provenance")
            .is_some_and(|v| !v.is_null());

        if canonical_json(approved) != canonical_json(&request)
            || !is_named_approval_actor(actor)
            || approved_stage != config.stage
            || approved_customer != config.customer
            || approved_first_onboarding != first_onboarding
            || release_sig["solution"].as_str() != Some(PREPARED_RECOVERY_PRODUCT)
            || release_sig["kind"].as_str() != Some("solution")
            || release_sig["archiveDigest"].as_str() != request["digest"].as_str()
            || recovery_fingerprint(release_sig) != request["signatureSha256"].as_str().unwrap_or("")
            || has_oci
            || has_evolve
            || has_deps
        {
            return Err("Hub did not authorize the exact signed prepared recovery".into());
        }
        if let Some(succ) = request.get("successor").filter(|v| !v.is_null()) {
            require_predecessor_signature(succ, previous_sig)?;
            if release_sig["solutionVersion"].as_str() != succ["version"].as_str() {
                return Err("Wrong successor version".into());
            }
        }
        Ok::<(String, Value, Value), String>((
            actor.to_string(),
            release_sig.clone(),
            previous_sig.clone(),
        ))
    };

    let (actor, release_signature, previous_signature) = authorize().await?;
    let held_b64 = STANDARD.encode(&held_bytes);
    let prior = if forward && audit_path.exists() {
        Some(read_prepared_json(&audit_path, expected_uid)?)
    } else {
        None
    };
    if let Some(ref p) = prior {
        if p["actor"].as_str() != Some(actor.as_str())
            || canonical_json(&p["request"]) != canonical_json(&request)
            || p["heldReceiptBase64"].as_str() != Some(held_b64.as_str())
        {
            return Err("Prepared forward audit does not match this authorization".into());
        }
    }

    let started_at = prior
        .as_ref()
        .and_then(|p| p["startedAt"].as_str())
        .map(String::from)
        .unwrap_or_else(|| format_millis_utc(Utc::now().timestamp_millis()));
    let orig_diag_wrap = json!({ "diagnostics": held_receipt["health"]["checks"]["foundryDiagnostics"] });
    let orig_diag = rollout_diagnostics(&orig_diag_wrap);
    let mut started = Map::new();
    started.insert("request".into(), request.clone());
    started.insert("actor".into(), Value::String(actor.clone()));
    started.insert("startedAt".into(), Value::String(started_at));
    started.insert("originalDiagnostics".into(), Value::Object(orig_diag));
    if first_onboarding {
        started.insert("firstOnboarding".into(), Value::Bool(true));
    }
    if forward {
        started.insert("heldReceiptBase64".into(), Value::String(held_b64));
    }

    if prior.is_none() {
        let mut init_audit = started.clone();
        init_audit.insert("status".into(), json!("authorized"));
        write_json_atomic_0600_fsync(&audit_path, &Value::Object(init_audit))?;
    }

    let readback_only = prior
        .as_ref()
        .is_some_and(|p| p["status"].as_str() != Some("authorized"));
    let mut apply_started = readback_only;
    let mut checkpoint_written = false;

    let finish = |result: Value, marker: Option<&Value>, apply_started_flag: bool| -> Result<Value, String> {
        if result["action"].as_str() == Some("blocked")
            && prior
                .as_ref()
                .and_then(|p| p["action"].as_str())
                == Some("verified_pending_receipt")
        {
            return Ok(result);
        }
        let retry = forward && result["action"].as_str() == Some("blocked") && !apply_started_flag;
        let mut doc = started.clone();
        if let Some(res_obj) = result.as_object() {
            for (k, v) in res_obj {
                doc.insert(k.clone(), v.clone());
            }
        }
        if let Some(m) = marker {
            doc.insert("marker".into(), m.clone());
        }
        if retry {
            doc.insert("status".into(), json!("authorized"));
        }
        doc.insert(
            "finishedAt".into(),
            json!(format_millis_utc(Utc::now().timestamp_millis())),
        );
        write_json_atomic_0600_fsync(&audit_path, &Value::Object(doc))?;
        Ok(result)
    };

    let work_dir = TempWorkDir::create()?;
    let digest = request["digest"].as_str().unwrap_or("");
    let solution_version = release_signature["solutionVersion"]
        .as_str()
        .unwrap_or("");
    let migration_mode = release_signature["migration"]["mode"]
        .as_str()
        .unwrap_or("maintenance");
    let step = RolloutStepSpec {
        order: 1,
        product: PREPARED_RECOVERY_PRODUCT.to_string(),
        kind: "solution".to_string(),
        to_version: solution_version.to_string(),
        archive_digest: digest.to_string(),
        artifact_path: Some(format!("/spoke/v1/artifacts/{digest}")),
        migration_mode: migration_mode.to_string(),
        reversible: release_signature["migration"]["reversible"].as_bool(),
        oci_image: None,
        evolve_provenance: None,
        release_signature: Some(release_signature.clone()),
        sealed: false,
        plaintext_sha256: None,
    };

    let outcome: Result<Value, String> = async {
        let staged_artifact = pull_and_verify_artifact(PullArtifactParams {
            client,
            base_url: &base_url,
            installation_id: &config.installation_id,
            step: &step,
            private_key_pem: &config.private_key_pem,
            publisher_public_keys: config.publisher_public_keys.as_ref(),
            require_publisher_signature: true,
            prefer_verified_cache: false,
            is_rollback: false,
            work_dir: &work_dir.path,
            archive_cache_dir: None,
            decryption_private_key_pem: config.decryption_private_key_pem.as_deref(),
            decryption_kek: config.decryption_kek.as_deref(),
            decryption_recipient_id: config.decryption_recipient_id.as_deref(),
            expected_customer: Some(&config.customer),
        })
        .await?
        .ok_or("Prepared recovery missing archive artifact")?;
        let archive_path = staged_artifact.path;

        if let Some(succ) = request.get("successor").filter(|v| !v.is_null()) {
            verify_predecessor_bytes(
                succ,
                &previous_signature,
                client,
                &base_url,
                config,
                &work_dir.path,
            )
            .await?;
        }

        let check_now = Utc::now().timestamp_millis();
        if forward {
            validate_prepared_forward(&request, check_now)?;
            authorize().await?;
        } else {
            validate_prepared_recovery(&request, check_now, false)?;
        }
        if fs::read(&receipt_path).map_err(|e| e.to_string())? != held_bytes {
            return Err("Held receipt changed before recovery".into());
        }

        let prepared_env = if !readback_only {
            if forward {
                let req_json = serde_json::to_string(&request).map_err(|e| e.to_string())?;
                if let Some(succ) = request.get("successor").filter(|v| !v.is_null()) {
                    let proof = run_prepared_adapter(
                        &adapter,
                        "preflight",
                        &config.target,
                        digest,
                        &archive_path,
                        migration_mode,
                        solution_version,
                        Some(("MDN_PREPARED_FORWARD", req_json.clone())),
                        config.adapter_timeout_ms,
                    )
                    .await?;
                    if proof["protocol"].as_str() != Some("mdn-company-rollout-v1")
                        || proof["target"].as_str() != Some(config.target.as_str())
                        || proof["digest"].as_str() != Some(digest)
                        || proof["status"].as_str() != Some("ready")
                        || canonical_json(proof.get("successor").unwrap_or(&Value::Null))
                            != canonical_json(succ)
                        || canonical_json(proof.get("recovery").unwrap_or(&Value::Null))
                            != canonical_json(&request["prepared"])
                    {
                        return Err("Prepared successor evaluation preflight did not match".into());
                    }
                    validate_prepared_forward(&request, Utc::now().timestamp_millis())?;
                    authorize().await?;
                    if fs::read(&receipt_path).map_err(|e| e.to_string())? != held_bytes {
                        return Err("Held receipt changed after successor preflight".into());
                    }
                }
                let mut applying = started.clone();
                applying.insert("status".into(), json!("apply_started"));
                write_json_atomic_0600_fsync(&audit_path, &Value::Object(applying))?;
                apply_started = true;
                Some(("MDN_PREPARED_FORWARD", req_json))
            } else {
                Some((
                    "MDN_PREPARED_RECOVERY",
                    serde_json::to_string(&request).map_err(|e| e.to_string())?,
                ))
            }
        } else {
            None
        };

        let result = run_prepared_adapter(
            &adapter,
            if readback_only { "verify" } else { "apply" },
            &config.target,
            digest,
            &archive_path,
            migration_mode,
            solution_version,
            prepared_env,
            config.adapter_timeout_ms,
        )
        .await?;

        let diagnostics = rollout_diagnostics(&result);
        let prior_marker_mismatch = prior
            .as_ref()
            .and_then(|p| p.get("marker"))
            .filter(|m| !m.is_null())
            .is_some_and(|m| {
                recovery_fingerprint(&result["installation"])
                    != m["installationSha256"].as_str().unwrap_or("")
            });

        if result["target"].as_str() != Some(config.target.as_str())
            || result["digest"].as_str() != Some(digest)
            || result["protocol"].as_str() != Some("mdn-company-rollout-v1")
            || result["status"].as_str() != Some("verified")
            || (!readback_only
                && canonical_json(&result["recovery"]) != canonical_json(&request["prepared"]))
            || result["installation"]["release"].as_str() != request["prepared"]["release"].as_str()
            || result["installation"]["resident"]["version"].as_str() != Some(solution_version)
            || result["installation"]["workshop"]["id"].as_str()
                != request["prepared"]["installationId"].as_str()
            || result["installation"]["workshop"]["bundleDigest"].as_str()
                != request["prepared"]["bundleDigest"].as_str()
            || (forward
                && result["installation"]["anchorInstallationId"].as_str()
                    != request["anchorInstallationId"].as_str())
            || prior_marker_mismatch
        {
            let rejection = extract_prepared_rejection(
                &result,
                &diagnostics,
                if readback_only { "verify" } else { "apply" },
            );
            let mut rej_payload = json!({
                "requestId": req_id,
                "forward": forward,
                "rejection": rejection,
            });
            if !diagnostics.is_empty() {
                rej_payload["diagnostics"] = Value::Object(diagnostics.clone());
            }
            let hub_recorded = report_prepared_rejection(
                client,
                &base_url,
                &config.installation_id,
                &approval_token,
                &rej_payload,
            )
            .await;
            return finish(
                json!({
                    "action": "blocked",
                    "reason": "PREPARED_RECOVERY_NOT_VERIFIED",
                    "rejection": rejection,
                    "diagnostics": diagnostics,
                    "hubRejectionRecorded": hub_recorded,
                }),
                None,
                apply_started,
            );
        }

        if fs::read(&receipt_path).map_err(|e| e.to_string())? != held_bytes {
            return Err("Held receipt changed during recovery".into());
        }

        let mut comps = old
            .components
            .as_ref()
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        comps.insert(
            PREPARED_RECOVERY_PRODUCT.into(),
            json!({
                "kind": "solution",
                "version": solution_version,
                "archiveDigest": digest,
            }),
        );
        let active = LocalState {
            solution: PREPARED_RECOVERY_PRODUCT.to_string(),
            solution_version: solution_version.to_string(),
            archive_digest: Some(digest.to_string()),
            ontology_release: result["installation"]["release"]
                .as_str()
                .map(String::from),
            components: Some(Value::Object(comps)),
            health_status: "unhealthy".to_string(),
            last_verified_at: VerifiedTimestamp::ExplicitNone,
            blocked_reason: Some(PREPARED_VERIFIED_HOLD.to_string()),
            failed_target_digest: None,
            ..old.clone()
        };

        let mut marker_map = Map::new();
        marker_map.insert("id".into(), json!(req_id));
        marker_map.insert("applied".into(), json!(true));
        marker_map.insert("signatureSha256".into(), request["signatureSha256"].clone());
        if let Some(succ) = request.get("successor").filter(|v| !v.is_null()) {
            marker_map.insert("successorSha256".into(), json!(recovery_fingerprint(succ)));
        }
        if forward {
            marker_map.insert(
                "anchorInstallationId".into(),
                request["anchorInstallationId"].clone(),
            );
        }
        if first_onboarding {
            marker_map.insert("firstOnboarding".into(), json!(true));
        }
        marker_map.insert(
            "installationSha256".into(),
            json!(recovery_fingerprint(&result["installation"])),
        );
        let marker = Value::Object(marker_map);

        let mut checks_map = held_receipt["health"]["checks"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        checks_map.insert("preparedRecovery".into(), marker.clone());
        let checks = Value::Object(checks_map);

        let mut cp_audit = started.clone();
        cp_audit.insert("action".into(), json!("verified_pending_receipt"));
        cp_audit.insert("marker".into(), marker.clone());
        write_json_atomic_0600_fsync(&audit_path, &Value::Object(cp_audit))?;
        checkpoint_written = true;

        let held_map = held_receipt.as_object().cloned().unwrap_or_default();
        let inst_map = result["installation"].as_object().cloned().unwrap_or_default();
        let persisted = build_persisted_receipt(
            &held_map,
            &inst_map,
            &active,
            None,
            "unhealthy",
            Some(&checks),
            Some(PREPARED_VERIFIED_HOLD),
            Some(None),
        );
        write_json_atomic_0600_fsync(&receipt_path, &persisted)?;

        let report = build_state_heartbeat(
            config,
            &active,
            format_millis_utc(Utc::now().timestamp_millis()),
            (
                "unhealthy",
                checks,
                Some(PREPARED_VERIFIED_HOLD.to_string()),
                None,
            ),
        )?;
        let hb_url = format!("{base_url}/spoke/v1/heartbeat");
        let hb_accepted = spoke_post_json(client, &hb_url, &report)
            .await
            .is_ok_and(|(status, _)| (200..300).contains(&status));

        finish(
            json!({
                "action": "recovered_prepared",
                "reason": PREPARED_VERIFIED_HOLD,
                "heartbeatAccepted": hb_accepted,
            }),
            Some(&marker),
            apply_started,
        )
    }
    .await;

    match outcome {
        Ok(val) => Ok(val),
        Err(err) => {
            if checkpoint_written {
                return Err(err);
            }
            let (rejection, diagnostics) = extract_prepared_rejection_from_error(
                &err,
                if apply_started { "apply" } else { "preflight" },
            );
            let mut rej_payload = json!({
                "requestId": req_id,
                "forward": forward,
                "rejection": rejection,
            });
            if !diagnostics.is_empty() {
                rej_payload["diagnostics"] = Value::Object(diagnostics.clone());
            }
            let hub_recorded = report_prepared_rejection(
                client,
                &base_url,
                &config.installation_id,
                &approval_token,
                &rej_payload,
            )
            .await;
            let mut blocked = json!({
                "action": "blocked",
                "reason": "PREPARED_RECOVERY_NOT_VERIFIED",
                "rejection": rejection,
                "hubRejectionRecorded": hub_recorded,
            });
            if !diagnostics.is_empty() {
                blocked["diagnostics"] = Value::Object(diagnostics);
            }
            finish(blocked, None, apply_started)
        }
    }
}

pub async fn unlock_prepared_once(
    client: &reqwest::Client,
    config: &SpokeRuntimeConfig,
    request_file: &Path,
    approval_token_file: &Path,
) -> Result<Value, String> {
    let expected_uid = current_account_uid()?;
    let input = read_prepared_json(request_file, expected_uid)?;
    let hist_now = historical_now_ms(&input);
    let request = validate_prepared_unlock(&input, hist_now)?;
    let (_lock, receipt_path, adapter, base_url, approval_token) =
        open_prepared_command(config, &request, approval_token_file, expected_uid)?;

    let held_bytes = fs::read(&receipt_path).map_err(|e| e.to_string())?;
    let held: Value = serde_json::from_slice(&held_bytes).map_err(|e| e.to_string())?;
    let state = read_local_state(config)?;
    let marker = &held["health"]["checks"]["preparedRecovery"];
    let req_id = request["requestId"].as_str().unwrap_or("");
    let audit_path = prepared_unlock_audit_path(&receipt_path, req_id);

    if held["blockedReason"].as_str() == Some(PREPARED_UNLOCK_FENCE)
        && canonical_json(&held["preparedUnlockPending"])
            == canonical_json(&prepared_unlock_marker(&request))
    {
        let prior = read_prepared_json(&audit_path, expected_uid)?;
        let actor = prepared_hub_json(client, &base_url, "/api/v1/whoami", &approval_token, None)
            .await?;
        let has_approve = actor["permissions"]
            .as_array()
            .is_some_and(|p| p.iter().any(|x| x.as_str() == Some("approve")));
        let actor_id = actor["id"].as_str().unwrap_or("");
        if !has_approve
            || !is_named_approval_actor(actor_id)
            || prior["actor"].as_str() != Some(actor_id)
            || prior["hubUrl"].as_str() != Some(base_url.as_str())
            || canonical_json(&prior["request"]) != canonical_json(&request)
        {
            return Err("Committed prepared unlock audit does not match".into());
        }
        return Ok(json!({
            "action": "already_prepared_unlock_verified",
            "hubResumeRequired": true,
        }));
    }

    validate_prepared_unlock(&request, Utc::now().timestamp_millis())?;
    let held_sha = hex::encode(Sha256::digest(&held_bytes));
    if held["blockedReason"].as_str() != Some(PREPARED_VERIFIED_HOLD)
        || held_sha != request["receiptSha256"].as_str().unwrap_or("")
        || marker["id"].as_str() != request["recoveryId"].as_str()
        || marker["applied"] != Value::Bool(true)
        || marker["signatureSha256"] != request["signatureSha256"]
        || marker["installationSha256"] != request["installationSha256"]
        || state.solution != PREPARED_RECOVERY_PRODUCT
        || state.archive_digest.as_deref() != request["digest"].as_str()
        || state.ontology_release.as_deref() != request["prepared"]["release"].as_str()
    {
        return Err("Local receipt does not match the verified held recovery".into());
    }

    let is_forward_marker = marker
        .get("anchorInstallationId")
        .is_some_and(|v| !v.is_null());
    let recovery_id = request["recoveryId"].as_str().unwrap_or("");
    let recovery_audit_path = prepared_audit_path(&receipt_path, recovery_id, is_forward_marker);
    let recovery = read_prepared_json(&recovery_audit_path, expected_uid)?;
    let same_core_fields = [
        "installationId",
        "target",
        "digest",
        "baselineRelease",
        "signatureSha256",
    ]
    .iter()
    .all(|k| recovery["request"][*k] == request[*k]);

    let marker_fo = marker["firstOnboarding"].as_bool().unwrap_or(false);
    let rec_fo = recovery["request"]["firstOnboarding"]
        .as_bool()
        .unwrap_or(false);
    let req_fo = request["firstOnboarding"].as_bool().unwrap_or(false);
    let rec_succ = recovery["request"].get("successor").unwrap_or(&Value::Null);
    let req_succ = request.get("successor").unwrap_or(&Value::Null);
    let successor_mismatch = canonical_json(rec_succ) != canonical_json(req_succ)
        || (!req_succ.is_null()
            && marker["successorSha256"].as_str() != Some(recovery_fingerprint(req_succ).as_str()));
    if !closed_prepared_recovery_audit(&recovery, marker)
        || recovery["request"]["requestId"].as_str() != Some(recovery_id)
        || !same_core_fields
        || canonical_json(&recovery["request"]["prepared"]) != canonical_json(&request["prepared"])
        || successor_mismatch
        || recovery["request"]["anchorInstallationId"] != marker["anchorInstallationId"]
        || request["anchorInstallationId"] != marker["anchorInstallationId"]
        || rec_fo != marker_fo
        || req_fo != marker_fo
        || (is_forward_marker
            && (recovery["request"]["customer"].as_str() != Some(config.customer.as_str())
                || recovery["request"]["stage"].as_str() != Some(config.stage.as_str())
                || request["customer"].as_str() != Some(config.customer.as_str())
                || request["stage"].as_str() != Some(config.stage.as_str())))
    {
        return Err("Original prepared recovery audit does not match".into());
    }

    let actor =
        prepared_hub_json(client, &base_url, "/api/v1/whoami", &approval_token, None).await?;
    let has_approve = actor["permissions"]
        .as_array()
        .is_some_and(|p| p.iter().any(|x| x.as_str() == Some("approve")));
    let actor_id = actor["id"].as_str().unwrap_or("");
    if !has_approve || !is_named_approval_actor(actor_id) {
        return Err("Prepared unlock requires Hub approve permission from a named principal".into());
    }

    let releases = prepared_hub_json(
        client,
        &base_url,
        &format!("/api/v1/releases?solution={PREPARED_RECOVERY_PRODUCT}"),
        &approval_token,
        None,
    )
    .await?;
    let digest = request["digest"].as_str().unwrap_or("");
    let release = releases
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|item| item["archiveDigest"].as_str() == Some(digest))
        })
        .ok_or("Original signed release is unavailable for prepared unlock")?;
    let signature = &release["signature"];
    if signature.is_null()
        || release["recalled"] == Value::Bool(true)
        || recovery_fingerprint(signature) != request["signatureSha256"].as_str().unwrap_or("")
        || signature["solution"].as_str() != Some(PREPARED_RECOVERY_PRODUCT)
        || signature["solutionVersion"].as_str() != Some(state.solution_version.as_str())
        || signature["kind"].as_str() != Some("solution")
        || signature["archiveDigest"].as_str() != Some(digest)
    {
        return Err("Original signed release is unavailable for prepared unlock".into());
    }

    let work_dir = TempWorkDir::create()?;
    if let Some(succ) = request.get("successor").filter(|v| !v.is_null()) {
        let prev_digest = succ["previousDigest"].as_str().unwrap_or("");
        let previous = releases
            .as_array()
            .and_then(|arr| {
                arr.iter()
                    .find(|item| item["archiveDigest"].as_str() == Some(prev_digest))
            })
            .filter(|item| item["recalled"] != Value::Bool(true))
            .ok_or("Original signed predecessor unavailable")?;
        verify_predecessor_bytes(
            succ,
            &previous["signature"],
            client,
            &base_url,
            config,
            &work_dir.path,
        )
        .await?;
    }
    let migration_mode = signature["migration"]["mode"]
        .as_str()
        .unwrap_or("maintenance");
    let step = RolloutStepSpec {
        order: 1,
        product: PREPARED_RECOVERY_PRODUCT.to_string(),
        kind: "solution".to_string(),
        to_version: state.solution_version.clone(),
        archive_digest: digest.to_string(),
        artifact_path: Some(format!("/spoke/v1/artifacts/{digest}")),
        migration_mode: migration_mode.to_string(),
        reversible: signature["migration"]["reversible"].as_bool(),
        oci_image: None,
        evolve_provenance: None,
        release_signature: Some(signature.clone()),
        sealed: false,
        plaintext_sha256: None,
    };
    let archive_path = pull_and_verify_artifact(PullArtifactParams {
        client,
        base_url: &base_url,
        installation_id: &config.installation_id,
        step: &step,
        private_key_pem: &config.private_key_pem,
        publisher_public_keys: config.publisher_public_keys.as_ref(),
        require_publisher_signature: true,
        prefer_verified_cache: false,
        is_rollback: false,
        work_dir: &work_dir.path,
        archive_cache_dir: None,
        decryption_private_key_pem: config.decryption_private_key_pem.as_deref(),
        decryption_kek: config.decryption_kek.as_deref(),
        decryption_recipient_id: config.decryption_recipient_id.as_deref(),
        expected_customer: Some(&config.customer),
    })
    .await?
    .ok_or("Prepared unlock missing archive artifact")?
    .path;

    let verified = run_prepared_adapter(
        &adapter,
        "verify",
        &config.target,
        digest,
        &archive_path,
        migration_mode,
        &state.solution_version,
        None,
        config.adapter_timeout_ms,
    )
    .await?;
    if verified["protocol"].as_str() != Some("mdn-company-rollout-v1")
        || verified["status"].as_str() != Some("verified")
        || verified["target"].as_str() != Some(config.target.as_str())
        || verified["digest"].as_str() != Some(digest)
        || verified["installation"]["anchorInstallationId"]
            .as_str()
            .is_none_or(str::is_empty)
        || recovery_fingerprint(&verified["installation"])
            != request["installationSha256"].as_str().unwrap_or("")
    {
        return Err("Independent recovery readback does not match the held installation".into());
    }

    let mut http_only_cfg = config.clone();
    if let Some(ref mut probes) = http_only_cfg.health_probes {
        probes.commands.clear();
    } else if http_only_cfg.health_url.is_none() {
        http_only_cfg.health_probes = Some(HealthProbesConfig::default());
    }
    let probe_at = format_millis_utc(Utc::now().timestamp_millis());
    let health = run_configured_probes(client, &http_only_cfg, &state, &probe_at).await;
    let Some(health) = health.filter(|h| h.ok) else {
        return Err("Prepared unlock requires passing configured read-only HTTP health probes".into());
    };

    validate_prepared_unlock(&request, Utc::now().timestamp_millis())?;
    let unlock_path = format!(
        "/api/v1/installations/{}/authorize-prepared-unlock",
        url_encode_segment(&config.installation_id)
    );
    let authorized = prepared_hub_json(
        client,
        &base_url,
        &unlock_path,
        &approval_token,
        Some(&request),
    )
    .await?;
    if authorized["actor"].as_str() != Some(actor_id)
        || authorized["stage"].as_str() != Some(config.stage.as_str())
        || authorized["customer"].as_str() != Some(config.customer.as_str())
        || canonical_json(&authorized["request"]) != canonical_json(&request)
        || fs::read(&receipt_path).map_err(|e| e.to_string())? != held_bytes
    {
        return Err("Prepared unlock authorization or held receipt changed".into());
    }

    validate_prepared_unlock(&request, Utc::now().timestamp_millis())?;
    let pending = prepared_unlock_marker(&request);
    let local_approval = json!({
        "request": request,
        "actor": actor_id,
        "hubUrl": base_url,
        "verifiedAt": health.last_verified_at,
        "heldReceiptBase64": STANDARD.encode(&held_bytes),
    });
    if !audit_path.exists() {
        write_json_atomic_0600_fsync(&audit_path, &local_approval)?;
    } else {
        let prior = read_prepared_json(&audit_path, expected_uid)?;
        if prior["actor"] != local_approval["actor"]
            || prior["hubUrl"] != local_approval["hubUrl"]
            || canonical_json(&prior["request"]) != canonical_json(&local_approval["request"])
            || prior["heldReceiptBase64"] != local_approval["heldReceiptBase64"]
        {
            return Err("Existing prepared unlock audit does not match".into());
        }
    }

    let mut updated_receipt = held.as_object().cloned().unwrap_or_default();
    updated_receipt.insert("blockedReason".into(), json!(PREPARED_UNLOCK_FENCE));
    let mut updated_checks = held["health"]["checks"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    updated_checks.insert("preparedUnlock".into(), pending.clone());
    updated_receipt.insert(
        "health".into(),
        json!({
            "status": "unhealthy",
            "lastVerifiedAt": health.last_verified_at,
            "checks": updated_checks,
        }),
    );
    updated_receipt.insert("preparedUnlockPending".into(), pending);
    write_json_atomic_0600_fsync(&receipt_path, &Value::Object(updated_receipt))?;

    Ok(json!({
        "action": "prepared_unlock_verified",
        "hubResumeRequired": true,
    }))
}
