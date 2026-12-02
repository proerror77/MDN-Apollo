use std::fs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use futures_util::StreamExt;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncWriteExt, BufWriter};
use tokio::process::Command;
use tokio::sync::watch;

use crate::config::{
    prune_archive_cache, read_local_state, LocalState, SpokeRuntimeConfig, VerifiedTimestamp,
};
use crate::crypto::{
    assert_step_matches_release_signature, build_fleet_report, default_migration_mode,
    format_millis_utc, is_hot_small_package_kind, is_sha256_hex, is_valid_oci_image,
    sign_artifact_headers, verify_release_attestation, FleetReportInput,
    PublisherKeys, RolloutStepSpec,
};
use crate::probes::{is_transient_reqwest_error, run_configured_probes};

static WORKDIR_SEQ: AtomicU64 = AtomicU64::new(1);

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

struct TempWorkDir {
    path: PathBuf,
}

impl TempWorkDir {
    fn create() -> Result<Self, String> {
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

fn write_json_atomic_0600(path: &Path, val: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir_secure(parent, 0o755)?;
        }
    }
    let rendered = format!(
        "{}\n",
        serde_json::to_string_pretty(val).map_err(|e| e.to_string())?
    );
    let tmp_path = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        WORKDIR_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("Failed opening temp file '{}': {e}", tmp_path.display()))?;
        use std::io::Write;
        f.write_all(rendered.as_bytes())
            .map_err(|e| format!("Failed writing temp file '{}': {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("Failed syncing temp file '{}': {e}", tmp_path.display()))?;
    }
    fs::rename(&tmp_path, path)
        .map_err(|e| format!("Failed renaming '{}' to '{}': {e}", tmp_path.display(), path.display()))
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

async fn spoke_post_json(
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

struct PullArtifactParams<'a> {
    client: &'a reqwest::Client,
    base_url: &'a str,
    installation_id: &'a str,
    step: &'a RolloutStepSpec,
    private_key_pem: &'a str,
    publisher_public_keys: Option<&'a PublisherKeys>,
    require_publisher_signature: bool,
    work_dir: &'a Path,
    archive_cache_dir: Option<&'a Path>,
}

async fn pull_and_verify_artifact(
    params: PullArtifactParams<'_>,
) -> Result<Option<PathBuf>, String> {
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
        assert_step_matches_release_signature(params.step, sig_env)?;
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
            return Ok(None);
        }
        return Err(
            "Refusing rollout: directive step missing artifactPath and ociImage".to_string(),
        );
    };

    let now_iso = format_millis_utc(Utc::now().timestamp_millis());
    let signed_headers = sign_artifact_headers(
        params.installation_id,
        &params.step.archive_digest,
        params.private_key_pem,
        &now_iso,
    )?;

    let full_url = format!("{}{artifact_path}", params.base_url);
    let send_get = || async {
        let mut req = params
            .client
            .get(&full_url)
            .header("connection", "close");
        for (k, v) in &signed_headers {
            req = req.header(k, v);
        }
        req.send().await
    };

    let resp = match send_get().await {
        Ok(r) => r,
        Err(err) if is_transient_reqwest_error(&err) => {
            send_get().await.map_err(|e| e.to_string())?
        }
        Err(err) => return Err(err.to_string()),
    };

    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        let err_text = resp.text().await.unwrap_or_default();
        return Err(format!("Artifact pull failed ({status}): {err_text}"));
    }

    let dest_path = params
        .work_dir
        .join(format!("{}.tar.gz", params.step.archive_digest));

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

    Ok(Some(dest_path))
}

struct AdapterExecOptions<'a> {
    adapter: &'a str,
    target: &'a str,
    archive_digest: &'a str,
    archive_path: Option<&'a Path>,
    migration_mode: &'a str,
    product_name: Option<&'a str>,
    product_kind: Option<&'a str>,
    oci_image: Option<&'a str>,
    is_rollback: bool,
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

    if let Some(prod) = opts.product_name {
        cmd.env("MDN_PRODUCT_NAME", prod);
    }
    if let Some(kind) = opts.product_kind {
        cmd.env("MDN_PRODUCT_KIND", kind);
    }
    if let Some(oci) = opts.oci_image.filter(|s| !s.is_empty()) {
        cmd.env("MDN_OCI_IMAGE", oci);
    } else {
        cmd.env_remove("MDN_OCI_IMAGE");
    }
    if opts.is_rollback {
        cmd.env("MDN_ROLLBACK", "true");
    } else {
        cmd.env_remove("MDN_ROLLBACK");
    }

    let output = cmd
        .output()
        .await
        .map_err(|e| format!("Failed spawning adapter '{}': {e}", opts.adapter))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("Adapter exited with {}", output.status)
        };
        return Err(format!("Adapter apply failed: {detail}"));
    }

    let stdout_str = String::from_utf8_lossy(&output.stdout);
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
            out.push(RolloutStepSpec {
                order,
                product,
                kind,
                to_version,
                archive_digest,
                artifact_path,
                migration_mode,
                oci_image,
                release_signature,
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

        Ok(vec![RolloutStepSpec {
            order: 1,
            product,
            kind: single_kind,
            to_version,
            archive_digest,
            artifact_path,
            migration_mode,
            oci_image,
            release_signature,
        }])
    }
}

pub async fn reconcile_once(
    client: &reqwest::Client,
    config: &SpokeRuntimeConfig,
) -> Result<Value, String> {
    let base_url = config.hub_url.trim_end_matches('/').to_string();
    let state = read_local_state(config)?;

    let initial_ms = Utc::now().timestamp_millis();
    let clock = MonotonicClock::new(initial_ms - 1);
    let heartbeat_at = clock.advance_at_least(initial_ms);

    let probe_result = run_configured_probes(client, config, &state, &heartbeat_at).await;

    let (
        effective_health_status,
        effective_last_verified_at,
        effective_checks,
        effective_blocked_reason,
    ) = if let Some(probe) = probe_result {
        let blocked = if probe.ok {
            None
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
                prev.insert(
                    "health".to_string(),
                    json!({
                        "status": probe.health_status,
                        "lastVerifiedAt": probe.last_verified_at,
                        "checks": probe.checks,
                    }),
                );
                prev.insert(
                    "blockedReason".to_string(),
                    blocked.clone().map(Value::String).unwrap_or(Value::Null),
                );
                let _ = write_json_atomic_0600(receipt_path, &Value::Object(prev));
            }
        }
        (
            probe.health_status,
            probe.last_verified_at,
            probe.checks,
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
        (
            state.health_status.clone(),
            lv,
            state.checks.clone(),
            state.blocked_reason.clone(),
        )
    };

    let initial_report = build_fleet_report(&FleetReportInput {
        installation_id: config.installation_id.clone(),
        customer: config.customer.clone(),
        stage: config.stage.clone(),
        solution: state.solution.clone(),
        solution_version: state.solution_version.clone(),
        archive_digest: state.archive_digest.clone(),
        foundry_version: state.foundry_version.clone(),
        ontology_release: state.ontology_release.clone(),
        projection_fingerprint: state.projection_fingerprint.clone(),
        pipeline_digests: state.pipeline_digests.clone(),
        overlay_digest: state.overlay_digest.clone(),
        overlay_config_digest: state.overlay_config_digest.clone(),
        components: state.components.clone(),
        health_status: effective_health_status.clone(),
        checks: effective_checks.clone(),
        blocked_reason: effective_blocked_reason.clone(),
        reported_at: heartbeat_at.clone(),
        last_verified_at: effective_last_verified_at.clone(),
        private_key_pem: config.private_key_pem.clone(),
        key_id: config.key_id.clone(),
    })?;

    let heartbeat_url = format!("{base_url}/spoke/v1/heartbeat");
    let (hb_status, hb_body) = spoke_post_json(client, &heartbeat_url, &initial_report).await?;
    if !(200..300).contains(&hb_status) {
        let err_msg = hb_body
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        return Err(format!("Hub heartbeat failed ({hb_status}): {err_msg}"));
    }

    let directive_val = hb_body.get("directive").cloned().unwrap_or(Value::Null);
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

    if directive_action != "apply" && directive_action != "apply_plan" {
        return Ok(json!({
            "action": directive_action,
            "reason": directive_reason,
            "report": initial_report,
            "directive": directive_val,
        }));
    }

    let Some(ref adapter) = config.adapter else {
        return Err("Spoke apply requires an absolute path to rollout adapter".to_string());
    };
    if !Path::new(adapter).is_absolute() {
        return Err("Spoke apply requires an absolute path to rollout adapter".to_string());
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
        directive_action == "apply" && is_hot_small_package_kind(&single_kind);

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
    let ka_checks = Value::Object(ka_checks_map);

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
                        foundry_version: ka_state.foundry_version.clone(),
                        ontology_release: ka_state.ontology_release.clone(),
                        projection_fingerprint: ka_state.projection_fingerprint.clone(),
                        pipeline_digests: ka_state.pipeline_digests.clone(),
                        overlay_digest: ka_state.overlay_digest.clone(),
                        overlay_config_digest: ka_state.overlay_config_digest.clone(),
                        components: ka_state.components.clone(),
                        health_status: ka_health.clone(),
                        checks: ka_checks.clone(),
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
    let mut staged_steps: Vec<(RolloutStepSpec, Option<PathBuf>)> = Vec::with_capacity(steps.len());
    for step in &steps {
        match pull_and_verify_artifact(PullArtifactParams {
            client,
            base_url: &base_url,
            installation_id: &config.installation_id,
            step,
            private_key_pem: &config.private_key_pem,
            publisher_public_keys: config.publisher_public_keys.as_ref(),
            require_publisher_signature: config.require_publisher_signature,
            work_dir: &work_dir.path,
            archive_cache_dir: config.archive_cache_dir.as_deref(),
        })
        .await
        {
            Ok(staged_path) => staged_steps.push((step.clone(), staged_path)),
            Err(err) => {
                let _ = stop_tx.send(true);
                let _ = keepalive_handle.await;
                return Err(err);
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
    let mut all_steps_applied = false;
    let mut applied_state_snapshot: Option<LocalState> = None;
    let mut applied_installation_obj = Map::new();

    let rollout_outcome: Result<Value, RolloutFailure> = async {
        for (step, archive_path) in &staged_steps {
            let receipt = run_adapter_async(AdapterExecOptions {
                adapter,
                target: &config.target,
                archive_digest: &step.archive_digest,
                archive_path: archive_path.as_deref(),
                migration_mode: &step.migration_mode,
                product_name: Some(&step.product),
                product_kind: Some(&step.kind),
                oci_image: step.oci_image.as_deref(),
                is_rollback: false,
            })
            .await
            .map_err(RolloutFailure::from)?;

            let r_target = receipt.get("target").and_then(Value::as_str);
            let r_digest = receipt.get("digest").and_then(Value::as_str);
            if r_target != Some(config.target.as_str())
                || r_digest != Some(step.archive_digest.as_str())
            {
                return Err(RolloutFailure::from(format!(
                    "Local adapter receipt mismatch on step {}@{}",
                    step.product, step.to_version
                )));
            }

            updated_components.insert(
                step.product.clone(),
                json!({
                    "version": step.to_version,
                    "archiveDigest": step.archive_digest,
                    "kind": step.kind,
                }),
            );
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

        let reported_overlay_digest = final_inst
            .get("overlayDigest")
            .and_then(Value::as_str)
            .map(String::from)
            .or_else(|| {
                if single_kind == "overlay" {
                    Some(directive_archive_digest.clone())
                } else {
                    state.overlay_digest.clone()
                }
            });

        let reported_overlay_config_digest = final_inst
            .get("overlayConfigDigest")
            .and_then(Value::as_str)
            .map(String::from)
            .or_else(|| state.overlay_config_digest.clone());

        let mut merged_components = updated_components.clone();
        if let Some(inst_comps) = final_inst.get("components").and_then(Value::as_object) {
            for (k, v) in inst_comps {
                merged_components.insert(k.clone(), v.clone());
            }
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

        let next_state = LocalState {
            solution: directive_solution.clone(),
            solution_version: reported_solution_version,
            archive_digest: Some(reported_archive_digest.clone()),
            foundry_version: post_foundry_version,
            ontology_release: post_ontology_release.clone(),
            projection_fingerprint: post_projection,
            pipeline_digests: state.pipeline_digests.clone(),
            overlay_digest: reported_overlay_digest,
            overlay_config_digest: reported_overlay_config_digest,
            components: Some(Value::Object(merged_components.clone())),
            health_status: "unknown".to_string(),
            last_verified_at: match effective_last_verified_at.clone() {
                Some(iso) => VerifiedTimestamp::Iso(iso),
                None => VerifiedTimestamp::ExplicitNone,
            },
            checks: Value::Object(Map::new()),
            blocked_reason: None,
        };
        applied_state_snapshot = Some(next_state.clone());
        all_steps_applied = true;

        // Persist intermediate receipt before post-rollout probes so local disk matches state.
        if let (Some(ref receipt_path), true) = (&config.receipt_file, final_receipt.is_some()) {
            let mut rec_doc = final_inst.clone();
            rec_doc.insert("solution".to_string(), Value::String(next_state.solution.clone()));
            rec_doc.insert(
                "solutionVersion".to_string(),
                Value::String(next_state.solution_version.clone()),
            );
            rec_doc.insert(
                "digest".to_string(),
                next_state
                    .archive_digest
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            );
            if let Some(ref ov) = next_state.overlay_digest {
                rec_doc.insert("overlayDigest".to_string(), Value::String(ov.clone()));
            }
            if let Some(ref ovc) = next_state.overlay_config_digest {
                rec_doc.insert("overlayConfigDigest".to_string(), Value::String(ovc.clone()));
            }
            rec_doc.insert("components".to_string(), Value::Object(merged_components.clone()));
            rec_doc.insert(
                "lastVerifiedAt".to_string(),
                effective_last_verified_at
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            );
            rec_doc.insert(
                "health".to_string(),
                json!({
                    "status": "unknown",
                    "lastVerifiedAt": effective_last_verified_at,
                }),
            );
            rec_doc.insert("blockedReason".to_string(), Value::Null);
            write_json_atomic_0600(receipt_path, &Value::Object(rec_doc))
                .map_err(RolloutFailure::from)?;
        }

        // Signal keepalive task to stop before post-rollout probe timestamping.
        let _ = stop_tx.send(true);
        let post_probe_state = LocalState {
            archive_digest: Some(reported_archive_digest),
            ontology_release: post_ontology_release,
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

        Ok(match post_probe {
            Some(p) => json!({
                "verifiedAt": p.last_verified_at,
                "checks": p.checks,
            }),
            None => json!({
                "verifiedAt": Value::Null,
                "checks": { "adapterApplyVerified": true },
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
            let verified_at_iso = probe_meta
                .get("verifiedAt")
                .and_then(Value::as_str)
                .map(String::from)
                .unwrap_or_else(|| post_reported_at.clone());
            let verified_checks = probe_meta
                .get("checks")
                .cloned()
                .unwrap_or_else(|| json!({ "adapterApplyVerified": true }));

            if let (Some(ref receipt_path), true) = (&config.receipt_file, final_receipt.is_some())
            {
                let mut rec_doc = applied_installation_obj.clone();
                rec_doc.insert(
                    "solution".to_string(),
                    Value::String(applied_state.solution.clone()),
                );
                rec_doc.insert(
                    "solutionVersion".to_string(),
                    Value::String(applied_state.solution_version.clone()),
                );
                rec_doc.insert(
                    "digest".to_string(),
                    applied_state
                        .archive_digest
                        .clone()
                        .map(Value::String)
                        .unwrap_or(Value::Null),
                );
                if let Some(ref ov) = applied_state.overlay_digest {
                    rec_doc.insert("overlayDigest".to_string(), Value::String(ov.clone()));
                }
                if let Some(ref ovc) = applied_state.overlay_config_digest {
                    rec_doc.insert(
                        "overlayConfigDigest".to_string(),
                        Value::String(ovc.clone()),
                    );
                }
                if let Some(ref comps) = applied_state.components {
                    rec_doc.insert("components".to_string(), comps.clone());
                }
                rec_doc.insert(
                    "lastVerifiedAt".to_string(),
                    Value::String(verified_at_iso.clone()),
                );
                rec_doc.insert(
                    "health".to_string(),
                    json!({
                        "status": "healthy",
                        "lastVerifiedAt": verified_at_iso,
                        "checks": verified_checks,
                    }),
                );
                rec_doc.insert("blockedReason".to_string(), Value::Null);
                write_json_atomic_0600(receipt_path, &Value::Object(rec_doc))?;
            }

            let post_report = build_fleet_report(&FleetReportInput {
                installation_id: config.installation_id.clone(),
                customer: config.customer.clone(),
                stage: config.stage.clone(),
                solution: applied_state.solution,
                solution_version: applied_state.solution_version,
                archive_digest: applied_state.archive_digest,
                foundry_version: applied_state.foundry_version,
                ontology_release: applied_state.ontology_release,
                projection_fingerprint: applied_state.projection_fingerprint,
                pipeline_digests: applied_state.pipeline_digests,
                overlay_digest: applied_state.overlay_digest,
                overlay_config_digest: applied_state.overlay_config_digest,
                components: applied_state.components,
                health_status: "healthy".to_string(),
                checks: verified_checks,
                blocked_reason: None,
                reported_at: post_reported_at,
                last_verified_at: Some(verified_at_iso),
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
                let mut keep = vec![directive_archive_digest.clone()];
                if let Some(ref prev_d) = state.archive_digest {
                    keep.push(prev_d.clone());
                }
                prune_archive_cache(cache_dir, &keep, config.max_cached_archives)?
            } else {
                Vec::new()
            };

            Ok(json!({
                "action": if directive_action == "apply_plan" { "applied_plan" } else { "applied" },
                "directive": directive_val,
                "receipt": final_receipt,
                "appliedReceipts": applied_receipts,
                "prunedCacheFiles": pruned_cache_files,
                "postReport": post_report,
                "hubResponse": post_body,
            }))
        }
        Err(failure) => {
            let mut rolled_back = false;
            let mut rollback_receipt: Option<Value> = None;

            if config.rollback_on_failure {
                if let (Some(ref prior_digest), Some(ref cache_dir)) =
                    (&state.archive_digest, &config.archive_cache_dir)
                {
                    let prior_archive = cache_dir.join(format!("{prior_digest}.tar.gz"));
                    if prior_archive.exists() {
                        if let Ok(rb_rec) = run_adapter_async(AdapterExecOptions {
                            adapter,
                            target: &config.target,
                            archive_digest: prior_digest,
                            archive_path: Some(&prior_archive),
                            migration_mode: "maintenance",
                            product_name: None,
                            product_kind: None,
                            oci_image: None,
                            is_rollback: true,
                        })
                        .await
                        {
                            let rb_target = rb_rec.get("target").and_then(Value::as_str);
                            let rb_digest = rb_rec.get("digest").and_then(Value::as_str);
                            if rb_target == Some(config.target.as_str())
                                && rb_digest == Some(prior_digest.as_str())
                            {
                                rolled_back = true;
                                rollback_receipt = Some(rb_rec);
                            }
                        }
                    }
                }
            }

            let fail_reported_at = clock.current_iso();
            let fail_status = if rolled_back { "degraded" } else { "unhealthy" };
            let prefix = if rolled_back {
                "auto_rolled_back"
            } else {
                "spoke_apply_failed"
            };
            let fail_blocked: String = format!("{prefix}: {}", failure.message)
                .chars()
                .take(480)
                .collect();
            let fail_verified_at = if rolled_back {
                Some(fail_reported_at.clone())
            } else {
                effective_last_verified_at.clone()
            };

            let (active_state, active_inst_obj) =
                if let Some(applied_state) = applied_state_snapshot.filter(|_| !rolled_back && all_steps_applied) {
                    (
                        applied_state,
                        applied_installation_obj.clone(),
                    )
                } else {
                    let rb_inst = rollback_receipt
                        .as_ref()
                        .and_then(|r| r.get("installation"))
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default();
                    let rb_rel = rb_inst
                        .get("release")
                        .and_then(Value::as_str)
                        .map(String::from)
                        .or_else(|| state.ontology_release.clone());
                    let rb_proj = rb_inst
                        .get("projection")
                        .and_then(Value::as_str)
                        .map(String::from)
                        .or_else(|| state.projection_fingerprint.clone());
                    let comps = if rolled_back {
                        state.components.clone()
                    } else if !updated_components.is_empty() {
                        Some(Value::Object(updated_components))
                    } else {
                        state.components.clone()
                    };
                    (
                        LocalState {
                            ontology_release: rb_rel,
                            projection_fingerprint: rb_proj,
                            components: comps,
                            ..state.clone()
                        },
                        rb_inst,
                    )
                };

            if let Some(ref receipt_path) = config.receipt_file {
                if receipt_path.exists() || (!rolled_back && all_steps_applied) {
                    let mut prev = read_existing_receipt_map(receipt_path);
                    for (k, v) in &active_inst_obj {
                        prev.insert(k.clone(), v.clone());
                    }
                    prev.insert(
                        "solution".to_string(),
                        Value::String(active_state.solution.clone()),
                    );
                    prev.insert(
                        "solutionVersion".to_string(),
                        Value::String(active_state.solution_version.clone()),
                    );
                    prev.insert(
                        "digest".to_string(),
                        active_state
                            .archive_digest
                            .clone()
                            .map(Value::String)
                            .unwrap_or(Value::Null),
                    );
                    if let Some(ref ov) = active_state.overlay_digest {
                        prev.insert("overlayDigest".to_string(), Value::String(ov.clone()));
                    }
                    if let Some(ref ovc) = active_state.overlay_config_digest {
                        prev.insert(
                            "overlayConfigDigest".to_string(),
                            Value::String(ovc.clone()),
                        );
                    }
                    if let Some(ref comps) = active_state.components {
                        prev.insert("components".to_string(), comps.clone());
                    }
                    prev.insert(
                        "lastVerifiedAt".to_string(),
                        fail_verified_at
                            .clone()
                            .map(Value::String)
                            .unwrap_or(Value::Null),
                    );
                    let mut health_obj = Map::new();
                    health_obj.insert("status".to_string(), Value::String(fail_status.to_string()));
                    health_obj.insert(
                        "lastVerifiedAt".to_string(),
                        fail_verified_at
                            .clone()
                            .map(Value::String)
                            .unwrap_or(Value::Null),
                    );
                    if let Some(ref pc) = failure.probe_checks {
                        health_obj.insert("checks".to_string(), pc.clone());
                    }
                    prev.insert("health".to_string(), Value::Object(health_obj));
                    prev.insert(
                        "blockedReason".to_string(),
                        Value::String(fail_blocked.clone()),
                    );
                    let _ = write_json_atomic_0600(receipt_path, &Value::Object(prev));
                }
            }

            let fail_checks = failure
                .probe_checks
                .unwrap_or_else(|| Value::Object(Map::new()));
            if let Ok(post_report) = build_fleet_report(&FleetReportInput {
                installation_id: config.installation_id.clone(),
                customer: config.customer.clone(),
                stage: config.stage.clone(),
                solution: active_state.solution,
                solution_version: active_state.solution_version,
                archive_digest: active_state.archive_digest,
                foundry_version: active_state.foundry_version,
                ontology_release: active_state.ontology_release,
                projection_fingerprint: active_state.projection_fingerprint,
                pipeline_digests: active_state.pipeline_digests,
                overlay_digest: active_state.overlay_digest,
                overlay_config_digest: active_state.overlay_config_digest,
                components: active_state.components,
                health_status: fail_status.to_string(),
                checks: fail_checks,
                blocked_reason: Some(fail_blocked),
                reported_at: fail_reported_at,
                last_verified_at: fail_verified_at,
                private_key_pem: config.private_key_pem.clone(),
                key_id: config.key_id.clone(),
            }) {
                let _ = spoke_post_json(client, &heartbeat_url, &post_report).await;
                if rolled_back {
                    return Ok(json!({
                        "action": "rolled_back",
                        "error": failure.message,
                        "postReport": post_report,
                    }));
                }
            }

            Err(failure.message)
        }
    }
}
