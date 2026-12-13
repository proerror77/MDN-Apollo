use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};
use tokio::process::Command;
use tokio::sync::watch;

use crate::config::{
    prune_archive_cache, read_local_state, LocalState, SpokeRuntimeConfig, VerifiedTimestamp,
};
use crate::crypto::{
    assert_step_matches_release_signature, build_fleet_report, canonical_json,
    default_migration_mode, extract_oci_image_digest, format_millis_utc,
    is_hot_small_package_kind, is_sha256_hex, is_valid_oci_image, sign_artifact_headers,
    validate_evolve_provenance, verify_release_attestation, FleetReportInput, PublisherKeys,
    RolloutStepSpec,
};
use crate::probes::{is_transient_reqwest_error, run_configured_probes};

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
    prefer_verified_cache: bool,
    work_dir: &'a Path,
    archive_cache_dir: Option<&'a Path>,
}

fn verify_archive_evolve_provenance_integrity(
    step: &RolloutStepSpec,
    archive_path: Option<&Path>,
) -> Result<(), String> {
    let raw_prov = step
        .evolve_provenance
        .as_ref()
        .filter(|v| !v.is_null())
        .or_else(|| {
            step.release_signature
                .as_ref()
                .and_then(Value::as_object)
                .and_then(|s| s.get("evolve_provenance"))
                .filter(|v| !v.is_null())
        });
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
        if let Ok(list_out) = spoke_tar_command()
            .args(["-tzf"])
            .arg(path)
            .output()
        {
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
                    if let Ok(tv_out) = spoke_tar_command()
                        .args(["-tvzf"])
                        .arg(path)
                        .arg(&entry_name)
                        .output()
                    {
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
                    }
                    if let Ok(content_out) = spoke_tar_command()
                        .args(["-xzOf"])
                        .arg(path)
                        .arg(&entry_name)
                        .output()
                    {
                        if content_out.status.success() && content_out.stdout.len() <= 1024 * 1024 {
                            if let Ok(manifest_val) =
                                serde_json::from_slice::<Value>(&content_out.stdout)
                            {
                                if let Some(m_obj) = manifest_val.as_object() {
                                    if let Some(m_prov) = m_obj
                                        .get("evolve_provenance")
                                        .or_else(|| m_obj.get("candidate_provenance"))
                                        .filter(|v| !v.is_null())
                                    {
                                        let norm_m = validate_evolve_provenance(m_prov)?;
                                        if canonical_json(&norm_m) != canonical_json(&norm_prov) {
                                            return Err(
                                                "Refusing rollout: archive manifest evolve_provenance contradicts signed evolve_provenance"
                                                    .to_string(),
                                            );
                                        }
                                        matched_manifest_digest = true;
                                    } else if let Some(m_cd) = m_obj
                                        .get("candidate_digest")
                                        .or_else(|| m_obj.get("attested_candidate_digest"))
                                        .and_then(Value::as_str)
                                    {
                                        if m_cd != candidate_digest {
                                            return Err(format!(
                                                "Refusing rollout: archive manifest candidate_digest ({m_cd}) contradicts signed evolve_provenance.candidate_digest ({candidate_digest})"
                                            ));
                                        }
                                        matched_manifest_digest = true;
                                    } else {
                                        let def_d = m_obj.get("definitionDigest").and_then(Value::as_str);
                                        let ont_d = m_obj
                                            .get("ontology")
                                            .and_then(Value::as_object)
                                            .and_then(|o| o.get("digest"))
                                            .and_then(Value::as_str);
                                        let ov_d = m_obj.get("overlayDigest").and_then(Value::as_str);
                                        let impl_d =
                                            m_obj.get("implementationDigest").and_then(Value::as_str);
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
                }
            }
        }
    }

    if delivery_mode == "artifact_backed" {
        let matches_archive = candidate_digest == step.archive_digest;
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
            verify_archive_evolve_provenance_integrity(params.step, None)?;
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
            let cached_path = cache_dir.join(format!("{}.tar.gz", params.step.archive_digest));
            if cached_path.exists()
                && verify_file_sha256(&cached_path, &params.step.archive_digest).await
            {
                tokio::fs::copy(&cached_path, &dest_path)
                    .await
                    .map_err(|e| format!("Failed copying verified cached archive: {e}"))?;
                let _ = fs::set_permissions(&dest_path, fs::Permissions::from_mode(0o600));
                verify_archive_evolve_provenance_integrity(params.step, Some(&dest_path))?;
                return Ok(Some(dest_path));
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
    if let Err(err) = verify_archive_evolve_provenance_integrity(params.step, Some(&dest_path)) {
        let _ = tokio::fs::remove_file(&dest_path).await;
        return Err(err);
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
    product_version: Option<&'a str>,
    product_kind: Option<&'a str>,
    oci_image: Option<&'a str>,
    evolve_provenance: Option<&'a Value>,
    is_rollback: bool,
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
            let _ = child.kill().await;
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
fn build_persisted_receipt(
    prev_receipt: &Map<String, Value>,
    installation: &Map<String, Value>,
    active_state: &LocalState,
    last_verified_at: Option<&str>,
    health_status: &str,
    checks: Option<&Value>,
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
    } else if !doc.get("ociImage").is_some_and(|v| v.is_string()) {
        doc.remove("ociImage");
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
            let evolve_provenance = obj
                .get("evolve_provenance")
                .filter(|v| !v.is_null())
                .cloned();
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

        let evolve_provenance = directive
            .get("evolve_provenance")
            .filter(|v| !v.is_null())
            .cloned();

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
        }])
    }
}

fn build_state_heartbeat(
    config: &SpokeRuntimeConfig,
    state: &LocalState,
    reported_at: String,
    health: (&str, Value, Option<String>, Option<String>),
) -> Result<Value, String> {
    let (health_status, checks, blocked_reason, last_verified_at) = health;
    build_fleet_report(&FleetReportInput {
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
        active_candidate_digest: state.active_candidate_digest.clone(),
        active_proposal_id: state.active_proposal_id.clone(),
        active_eval_run_id: state.active_eval_run_id.clone(),
        evolve_provenance: state.evolve_provenance.clone(),
        health_status: health_status.into(),
        checks,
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
    let request = &audit["request"];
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
        "signatureSha256": request["signatureSha256"], "approvalSha256": fingerprint(request),
    });
    if receipt["blockedReason"] != PREPARED_UNLOCK_FENCE || marker != pending ||
        request["installationId"] != config.installation_id || request["target"] != config.target ||
        (!request["anchorInstallationId"].is_null() &&
            (request["anchorInstallationId"] != receipt["health"]["checks"]["preparedRecovery"]["anchorInstallationId"] ||
                request["customer"] != config.customer || request["stage"] != config.stage)) ||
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

pub async fn reconcile_once(
    client: &reqwest::Client,
    config: &SpokeRuntimeConfig,
) -> Result<Value, String> {
    let base_url = config.hub_url.trim_end_matches('/').to_string();
    let state = read_local_state(config)?;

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

    let initial_report = build_state_heartbeat(config, &state, heartbeat_at, (
        &effective_health_status, effective_checks.clone(), effective_blocked_reason.clone(), effective_last_verified_at.clone(),
    ))?;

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
    if let Some(reason) = recovery_hold {
        return Ok(json!({ "action": "blocked", "reason": reason, "report": initial_report, "directive": directive_val }));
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
                    foundry_version: state.foundry_version.clone(),
                    ontology_release: state.ontology_release.clone(),
                    projection_fingerprint: state.projection_fingerprint.clone(),
                    pipeline_digests: state.pipeline_digests.clone(),
                    overlay_digest: state.overlay_digest.clone(),
                    overlay_config_digest: state.overlay_config_digest.clone(),
                    components: state.components.clone(),
                    active_candidate_digest: state.active_candidate_digest.clone(),
                    active_proposal_id: state.active_proposal_id.clone(),
                    active_eval_run_id: state.active_eval_run_id.clone(),
                    evolve_provenance: state.evolve_provenance.clone(),
                    health_status: "unhealthy".to_string(),
                    checks: q_checks_val,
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
                foundry_version: state.foundry_version.clone(),
                ontology_release: state.ontology_release.clone(),
                projection_fingerprint: state.projection_fingerprint.clone(),
                pipeline_digests: state.pipeline_digests.clone(),
                overlay_digest: state.overlay_digest.clone(),
                overlay_config_digest: state.overlay_config_digest.clone(),
                components: state.components.clone(),
                active_candidate_digest: state.active_candidate_digest.clone(),
                active_proposal_id: state.active_proposal_id.clone(),
                active_eval_run_id: state.active_eval_run_id.clone(),
                evolve_provenance: state.evolve_provenance.clone(),
                health_status: effective_health_status.clone(),
                checks: Value::Object(cb_checks),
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
                        active_candidate_digest: ka_state.active_candidate_digest.clone(),
                        active_proposal_id: ka_state.active_proposal_id.clone(),
                        active_eval_run_id: ka_state.active_eval_run_id.clone(),
                        evolve_provenance: ka_state.evolve_provenance.clone(),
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
            prefer_verified_cache: is_rollback_directive,
            work_dir: &work_dir.path,
            archive_cache_dir: config.archive_cache_dir.as_deref(),
        })
        .await
        {
            Ok(staged_path) => staged_steps.push((step.clone(), staged_path)),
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
                    foundry_version: state.foundry_version.clone(),
                    ontology_release: state.ontology_release.clone(),
                    projection_fingerprint: state.projection_fingerprint.clone(),
                    pipeline_digests: state.pipeline_digests.clone(),
                    overlay_digest: state.overlay_digest.clone(),
                    overlay_config_digest: state.overlay_config_digest.clone(),
                    components: state.components.clone(),
                    active_candidate_digest: state.active_candidate_digest.clone(),
                    active_proposal_id: state.active_proposal_id.clone(),
                    active_eval_run_id: state.active_eval_run_id.clone(),
                    evolve_provenance: state.evolve_provenance.clone(),
                    health_status: effective_health_status.clone(),
                    checks: Value::Object(pull_checks),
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
        let active_oci = cur_live_main
            .and_then(|m| m.oci_image.clone())
            .or_else(|| state.oci_image.clone());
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

    let rollout_outcome: Result<Value, RolloutFailure> = async {
        for (step, archive_path) in &staged_steps {
            let mutates_main = step_mutates_main_solution(
                step,
                &directive_action,
                &directive_solution,
                &directive_archive_digest,
                is_hot_small_package,
            );
            let mutates_overlay = step.kind == "overlay";
            let prior_component = updated_components.get(&step.product).cloned();
            let had_prior_component = prior_component.is_some();
            let prior_comp_obj = prior_component.as_ref().and_then(Value::as_object);
            let prior_comp_digest = prior_comp_obj.and_then(|c| {
                valid_sha256_opt(c.get("archiveDigest").and_then(Value::as_str))
                    .or_else(|| valid_sha256_opt(c.get("digest").and_then(Value::as_str)))
            });
            let prior_archive_digest = if mutates_main {
                prior_comp_digest.or_else(|| valid_sha256_opt(state.archive_digest.as_deref()))
            } else {
                prior_comp_digest.or_else(|| {
                    if mutates_overlay {
                        valid_sha256_opt(state.overlay_digest.as_deref())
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

            let receipt = run_adapter_async(AdapterExecOptions {
                adapter,
                target: &config.target,
                archive_digest: &step.archive_digest,
                archive_path: archive_path.as_deref(),
                migration_mode: &step.migration_mode,
                product_name: Some(&step.product),
                product_version: Some(&step.to_version),
                product_kind: Some(&step.kind),
                oci_image: step.oci_image.as_deref(),
                evolve_provenance: effective_step_prov.as_ref(),
                is_rollback: is_rollback_directive,
                timeout_ms: config.adapter_timeout_ms,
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
                    .and_then(|inst| inst.get("ociImage").and_then(Value::as_str).map(String::from))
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
                    oci_image: step_resolved_oci.clone().or_else(|| state.oci_image.clone()),
                    active_candidate_digest: resolved_step_cand.clone(),
                    active_proposal_id: resolved_step_prop.clone(),
                    active_eval_run_id: resolved_step_eval.clone(),
                    evolve_provenance: resolved_step_prov.clone(),
                    receipt: receipt.clone(),
                });
            }
            if mutates_overlay {
                live_overlay = Some(LiveOverlayState {
                    digest: rec_inst_opt
                        .as_ref()
                        .and_then(|inst| inst.get("overlayDigest").and_then(Value::as_str).map(String::from))
                        .or_else(|| Some(step.archive_digest.clone())),
                    config_digest: rec_inst_opt
                        .as_ref()
                        .and_then(|inst| {
                            inst.get("overlayConfigDigest")
                                .and_then(Value::as_str)
                                .map(String::from)
                        })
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

        let reported_oci_image = live_main
            .as_ref()
            .and_then(|m| m.oci_image.clone())
            .or_else(|| {
                final_inst
                    .get("ociImage")
                    .and_then(Value::as_str)
                    .map(String::from)
            })
            .or_else(|| state.oci_image.clone());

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

            if let (Some(ref receipt_path), true) = (&config.receipt_file, final_receipt.is_some())
            {
                let empty_prev = Map::new();
                let rec_val = build_persisted_receipt(
                    &empty_prev,
                    &applied_installation_obj,
                    &applied_state,
                    verified_at_opt.as_deref(),
                    "healthy",
                    Some(&verified_checks),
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
                foundry_version: applied_state.foundry_version.clone(),
                ontology_release: applied_state.ontology_release.clone(),
                projection_fingerprint: applied_state.projection_fingerprint.clone(),
                pipeline_digests: applied_state.pipeline_digests.clone(),
                overlay_digest: applied_state.overlay_digest.clone(),
                overlay_config_digest: applied_state.overlay_config_digest.clone(),
                components: applied_state.components.clone(),
                active_candidate_digest: applied_state.active_candidate_digest.clone(),
                active_proposal_id: applied_state.active_proposal_id.clone(),
                active_eval_run_id: applied_state.active_eval_run_id.clone(),
                evolve_provenance: applied_state.evolve_provenance.clone(),
                health_status: "healthy".to_string(),
                checks: verified_checks,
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
                    let rb_archive_opt = if archive_ready {
                        prior_archive.as_deref()
                    } else {
                        None
                    };
                    let rb_res = run_adapter_async(AdapterExecOptions {
                        adapter,
                        target: &config.target,
                        archive_digest: prior_digest_str,
                        archive_path: rb_archive_opt,
                        migration_mode: rb_migration_mode,
                        product_name: Some(&step.product),
                        product_version: step.prior_version.as_deref(),
                        product_kind: Some(&step.prior_kind),
                        oci_image: step.prior_oci_image.as_deref(),
                        evolve_provenance: step.prior_evolve_provenance.as_ref(),
                        is_rollback: true,
                        timeout_ms: config.adapter_timeout_ms,
                    })
                    .await
                    .and_then(|rb_rec| {
                        let rb_target = rb_rec.get("target").and_then(Value::as_str);
                        let rb_digest = rb_rec.get("digest").and_then(Value::as_str);
                        if rb_target == Some(config.target.as_str())
                            && rb_digest == Some(prior_digest_str)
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
                    });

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
                                                .map(String::from)
                                        })
                                    })
                                    .or_else(|| state.oci_image.clone());
                                live_main_after = Some(LiveMainState {
                                    solution: state.solution.clone(),
                                    version: step
                                        .prior_version
                                        .clone()
                                        .unwrap_or_else(|| state.solution_version.clone()),
                                    archive_digest: prior_digest_str.to_string(),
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
                                            inst.get("overlayDigest")
                                                .and_then(Value::as_str)
                                                .map(String::from)
                                        })
                                        .or_else(|| Some(prior_digest_str.to_string())),
                                    config_digest: rb_inst_opt
                                        .as_ref()
                                        .and_then(|inst| {
                                            inst.get("overlayConfigDigest")
                                                .and_then(Value::as_str)
                                                .map(String::from)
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
            let mut active_oci_image = live_main_after
                .as_ref()
                .and_then(|m| m.oci_image.clone())
                .or_else(|| {
                    post_failure_components
                        .get(&active_solution)
                        .and_then(Value::as_object)
                        .and_then(|c| c.get("ociImage"))
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .or_else(|| state.oci_image.clone());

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
                                inst.get("overlayDigest")
                                    .and_then(Value::as_str)
                                    .map(String::from)
                            })
                            .or_else(|| Some(ov_step.archive_digest.clone()))
                    } else if overlay_step_reverted {
                        receipt_installation_obj(overlay_rollback_receipt.as_ref())
                            .and_then(|inst| {
                                inst.get("overlayDigest")
                                    .and_then(Value::as_str)
                                    .map(String::from)
                            })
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
                            .and_then(|inst| {
                                inst.get("overlayConfigDigest")
                                    .and_then(Value::as_str)
                                    .map(String::from)
                            })
                            .or_else(|| state.overlay_config_digest.clone())
                    } else if overlay_step_reverted {
                        receipt_installation_obj(overlay_rollback_receipt.as_ref())
                            .and_then(|inst| {
                                inst.get("overlayConfigDigest")
                                    .and_then(Value::as_str)
                                    .map(String::from)
                            })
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
                let mut diagnostics = Map::new();
                for operation in ["apply", "restore"] {
                    let entry = &recovery["diagnostics"][operation];
                    let phase = entry["phase"].as_str().unwrap_or_default();
                    let reason = entry["reason"].as_str().unwrap_or_default();
                    let valid_phase = match operation {
                        "apply" => matches!(phase, "apply" | "verify"),
                        _ => phase == "restore",
                    };
                    if valid_phase && !reason.is_empty() && reason.len() <= 80
                        && reason.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                    {
                        let mut detail = json!({"phase": phase, "reason": reason});
                        if matches!(entry["failedStage"].as_str(), Some("prepare_solution_upgrade" | "prepare_solution_rollback")) {
                            detail["failedStage"] = entry["failedStage"].clone();
                        }
                        diagnostics.insert(operation.to_string(), detail);
                    }
                }
                if !diagnostics.is_empty() {
                    fail_checks_map.insert("foundryDiagnostics".to_string(), Value::Object(diagnostics));
                }
            }
            let fail_checks = Value::Object(fail_checks_map);

            let next_failed_target = if !is_rollback_directive && is_sha256_hex(&directive_archive_digest) {
                Some(Some(directive_archive_digest.as_str()))
            } else {
                None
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
                foundry_version: active_state.foundry_version,
                ontology_release: active_state.ontology_release,
                projection_fingerprint: active_state.projection_fingerprint,
                pipeline_digests: active_state.pipeline_digests,
                overlay_digest: active_state.overlay_digest,
                overlay_config_digest: active_state.overlay_config_digest,
                components: active_state.components,
                active_candidate_digest: active_state.active_candidate_digest,
                active_proposal_id: active_state.active_proposal_id,
                active_eval_run_id: active_state.active_eval_run_id,
                evolve_provenance: active_state.evolve_provenance,
                health_status: fail_status.to_string(),
                checks: fail_checks,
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
