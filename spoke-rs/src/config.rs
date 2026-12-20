use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::crypto::{is_sha256_hex, PublisherKeys};
use crate::probes::HealthProbesConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlagValue {
    Bool(bool),
    Str(String),
}

impl FlagValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            Self::Bool(_) => None,
        }
    }

    pub fn is_truthy(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Str(s) => s == "true" || s == "1",
        }
    }
}

pub fn parse_flags(argv: &[String]) -> BTreeMap<String, FlagValue> {
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        if !arg.starts_with("--") {
            i += 1;
            continue;
        }
        if let Some(eq) = arg.find('=') {
            if eq > 2 {
                out.insert(
                    arg[2..eq].to_string(),
                    FlagValue::Str(arg[eq + 1..].to_string()),
                );
            }
        } else if i + 1 < argv.len() && !argv[i + 1].starts_with("--") {
            out.insert(
                arg[2..].to_string(),
                FlagValue::Str(argv[i + 1].clone()),
            );
            i += 1;
        } else {
            out.insert(arg[2..].to_string(), FlagValue::Bool(true));
        }
        i += 1;
    }
    out
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSpokeFileConfig {
    hub_url: Option<String>,
    installation_id: Option<String>,
    customer: Option<String>,
    stage: Option<String>,
    target: Option<String>,
    solution: Option<String>,
    adapter: Option<String>,
    receipt_file: Option<String>,
    release_file: Option<String>,
    archive_cache_dir: Option<String>,
    max_cached_archives: Option<usize>,
    private_key_file: Option<String>,
    private_key_pem: Option<String>,
    key_id: Option<String>,
    publisher_public_key_file: Option<String>,
    publisher_public_keys: Option<PublisherKeys>,
    require_publisher_signature: Option<bool>,
    rollback_on_failure: Option<bool>,
    health_url: Option<String>,
    health_probes: Option<HealthProbesConfig>,
    probes: Option<HealthProbesConfig>,
    interval_ms: Option<u64>,
    heartbeat_keepalive_ms: Option<u64>,
    adapter_timeout_ms: Option<u64>,
    shutdown_grace_ms: Option<u64>,
    verbose: Option<bool>,
    daemon: Option<bool>,
    health_status: Option<String>,
    #[serde(default)]
    last_verified_at: Option<Option<String>>,
    blocked_reason: Option<String>,
    allow_irreversible_rollback: Option<bool>,
    desired_state_cache_file: Option<String>,
    offline_reconcile: Option<bool>,
    local_airgap_dir: Option<String>,
    maintenance_window: Option<Value>,
    #[serde(default)]
    suppression_windows: Vec<Value>,
    decryption_key_file: Option<String>,
    decryption_private_key_pem: Option<String>,
    decryption_kek: Option<String>,
    decryption_recipient_id: Option<String>,
    metrics_url: Option<String>,
    metrics_timeout_ms: Option<u64>,
    secrets_dir: Option<String>,
    config_dir: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiedTimestamp {
    Unset,
    ExplicitNone,
    Iso(String),
}

impl VerifiedTimestamp {
    pub fn resolve_or(&self, fallback_when_unset: Option<String>) -> Option<String> {
        match self {
            Self::Unset => fallback_when_unset,
            Self::ExplicitNone => None,
            Self::Iso(s) => Some(s.clone()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SpokeRuntimeConfig {
    pub hub_url: String,
    pub installation_id: String,
    pub customer: String,
    pub stage: String,
    pub target: String,
    pub solution: Option<String>,
    pub adapter: Option<String>,
    pub receipt_file: Option<PathBuf>,
    pub release_file: Option<PathBuf>,
    pub archive_cache_dir: Option<PathBuf>,
    pub max_cached_archives: usize,
    pub private_key_pem: String,
    pub key_id: String,
    pub publisher_public_keys: Option<PublisherKeys>,
    pub require_publisher_signature: bool,
    pub rollback_on_failure: bool,
    pub health_url: Option<String>,
    pub health_probes: Option<HealthProbesConfig>,
    pub interval_ms: u64,
    pub heartbeat_keepalive_ms: u64,
    pub adapter_timeout_ms: u64,
    pub shutdown_grace_ms: u64,
    pub verbose: bool,
    pub daemon: bool,
    pub health_status_override: Option<String>,
    pub last_verified_at_override: Option<Option<String>>,
    pub blocked_reason_override: Option<String>,
    pub allow_irreversible_rollback: bool,
    pub desired_state_cache_file: Option<PathBuf>,
    pub offline_reconcile: bool,
    pub local_airgap_dir: Option<PathBuf>,
    pub maintenance_window: Option<Value>,
    pub suppression_windows: Vec<Value>,
    pub decryption_private_key_pem: Option<String>,
    pub decryption_kek: Option<String>,
    pub decryption_recipient_id: Option<String>,
    pub metrics_url: Option<String>,
    pub metrics_timeout_ms: u64,
    pub secrets_dir: Option<PathBuf>,
    pub config_dir: Option<PathBuf>,
}

impl Default for SpokeRuntimeConfig {
    fn default() -> Self {
        Self {
            hub_url: String::new(),
            installation_id: String::new(),
            customer: String::new(),
            stage: "production".to_string(),
            target: String::new(),
            solution: None,
            adapter: None,
            receipt_file: None,
            release_file: None,
            archive_cache_dir: None,
            max_cached_archives: 5,
            private_key_pem: String::new(),
            key_id: "spoke-default".to_string(),
            publisher_public_keys: None,
            require_publisher_signature: false,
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
            allow_irreversible_rollback: false,
            desired_state_cache_file: None,
            offline_reconcile: false,
            local_airgap_dir: None,
            maintenance_window: None,
            suppression_windows: Vec::new(),
            decryption_private_key_pem: None,
            decryption_kek: None,
            decryption_recipient_id: None,
            metrics_url: None,
            metrics_timeout_ms: 5_000,
            secrets_dir: None,
            config_dir: None,
        }
    }
}

fn parse_publisher_keys_str(raw: &str) -> Result<PublisherKeys, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        serde_json::from_str::<PublisherKeys>(trimmed)
            .map_err(|e| format!("Invalid publisher keyring JSON: {e}"))
    } else {
        Ok(PublisherKeys::SinglePem(raw.to_string()))
    }
}

pub fn load_spoke_runtime_config(
    flags: &BTreeMap<String, FlagValue>,
    env_map: &BTreeMap<String, String>,
) -> Result<SpokeRuntimeConfig, String> {
    let env_non_empty = |key: &str| -> Option<String> {
        env_map
            .get(key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };

    let config_path = flags
        .get("config")
        .and_then(FlagValue::as_str)
        .map(String::from)
        .or_else(|| env_non_empty("APOLLO_SPOKE_CONFIG"));

    let raw_cfg: RawSpokeFileConfig = if let Some(ref path) = config_path {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read config file '{path}': {e}"))?;
        serde_json::from_str(&content)
            .map_err(|e| format!("Failed to parse config file '{path}': {e}"))?
    } else {
        RawSpokeFileConfig::default()
    };

    let hub_url = raw_cfg
        .hub_url
        .or_else(|| env_non_empty("APOLLO_HUB_URL"));
    let installation_id = raw_cfg
        .installation_id
        .or_else(|| env_non_empty("APOLLO_INSTALLATION_ID"));
    let customer = raw_cfg
        .customer
        .or_else(|| env_non_empty("APOLLO_CUSTOMER"));

    let stage = raw_cfg
        .stage
        .or_else(|| env_non_empty("APOLLO_STAGE"))
        .unwrap_or_else(|| "production".to_string());

    let target = raw_cfg
        .target
        .or_else(|| env_non_empty("APOLLO_TARGET"))
        .or_else(|| installation_id.clone())
        .unwrap_or_default();

    let solution = raw_cfg
        .solution
        .or_else(|| env_non_empty("APOLLO_SOLUTION"));
    let adapter = raw_cfg
        .adapter
        .or_else(|| env_non_empty("APOLLO_ADAPTER"));
    let receipt_file = raw_cfg
        .receipt_file
        .or_else(|| env_non_empty("APOLLO_RECEIPT_FILE"))
        .map(PathBuf::from);
    let release_file = raw_cfg
        .release_file
        .or_else(|| env_non_empty("APOLLO_RELEASE_FILE"))
        .map(PathBuf::from);
    let archive_cache_dir = raw_cfg
        .archive_cache_dir
        .or_else(|| env_non_empty("APOLLO_ARCHIVE_CACHE"))
        .map(PathBuf::from);

    let max_cached_archives = raw_cfg
        .max_cached_archives
        .or_else(|| {
            env_non_empty("APOLLO_MAX_CACHED_ARCHIVES").and_then(|s| s.parse::<usize>().ok())
        })
        .unwrap_or(5);

    let private_key_file = raw_cfg
        .private_key_file
        .or_else(|| env_non_empty("APOLLO_SPOKE_PRIVATE_KEY"));
    let private_key_pem = match raw_cfg.private_key_pem {
        Some(pem) => Some(pem),
        None => match private_key_file {
            Some(path) => Some(
                fs::read_to_string(&path)
                    .map_err(|e| format!("Failed to read Spoke private key '{path}': {e}"))?,
            ),
            None => None,
        },
    };

    let key_id = raw_cfg
        .key_id
        .or_else(|| env_non_empty("APOLLO_SPOKE_KEY_ID"))
        .unwrap_or_else(|| "spoke-default".to_string());

    let publisher_public_key_file = raw_cfg
        .publisher_public_key_file
        .or_else(|| env_non_empty("APOLLO_PUBLISHER_PUBLIC_KEY"));
    let publisher_public_keys = match raw_cfg.publisher_public_keys {
        Some(keys) => Some(keys),
        None => match publisher_public_key_file {
            Some(path) => {
                let text = fs::read_to_string(&path)
                    .map_err(|e| format!("Failed to read publisher public key '{path}': {e}"))?;
                Some(parse_publisher_keys_str(&text)?)
            }
            None => match env_non_empty("APOLLO_PUBLISHER_PUBLIC_KEYS") {
                Some(inline) => Some(parse_publisher_keys_str(&inline)?),
                None => None,
            },
        },
    };

    let require_publisher_signature = raw_cfg
        .require_publisher_signature
        .or_else(|| env_non_empty("APOLLO_REQUIRE_PUBLISHER_SIGNATURE").map(|v| v == "true"))
        .unwrap_or_else(|| publisher_public_keys.is_some());

    let rollback_on_failure = raw_cfg
        .rollback_on_failure
        .unwrap_or_else(|| env_non_empty("APOLLO_ROLLBACK_ON_FAILURE").as_deref() == Some("true"));

    let health_url = raw_cfg
        .health_url
        .or_else(|| env_non_empty("APOLLO_HEALTH_URL"));

    let health_probes = match raw_cfg.health_probes.or(raw_cfg.probes) {
        Some(p) => Some(p),
        None => match env_non_empty("APOLLO_HEALTH_PROBES") {
            Some(raw_json) => Some(
                serde_json::from_str(&raw_json)
                    .map_err(|e| format!("Invalid APOLLO_HEALTH_PROBES JSON: {e}"))?,
            ),
            None => None,
        },
    };

    let raw_interval = flags
        .get("interval-ms")
        .and_then(FlagValue::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .or(raw_cfg.interval_ms)
        .or_else(|| env_non_empty("APOLLO_POLL_INTERVAL_MS").and_then(|s| s.parse::<u64>().ok()))
        .unwrap_or(30_000);
    let interval_ms = raw_interval.max(100);

    let default_keepalive = (interval_ms / 2).clamp(100, 15_000);
    let heartbeat_keepalive_ms = flags
        .get("heartbeat-keepalive-ms")
        .and_then(FlagValue::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .or(raw_cfg.heartbeat_keepalive_ms)
        .or_else(|| {
            env_non_empty("APOLLO_HEARTBEAT_KEEPALIVE_MS").and_then(|s| s.parse::<u64>().ok())
        })
        .unwrap_or(default_keepalive)
        .max(50);

    let adapter_timeout_ms = flags
        .get("adapter-timeout-ms")
        .and_then(FlagValue::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .or(raw_cfg.adapter_timeout_ms)
        .or_else(|| env_non_empty("MDN_ADAPTER_TIMEOUT_MS").and_then(|s| s.parse::<u64>().ok()))
        .or_else(|| {
            env_non_empty("APOLLO_ADAPTER_TIMEOUT_MS").and_then(|s| s.parse::<u64>().ok())
        })
        .filter(|&v| v > 0)
        .unwrap_or(300_000)
        .max(100);

    let shutdown_grace_ms = flags
        .get("shutdown-grace-ms")
        .and_then(FlagValue::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .or(raw_cfg.shutdown_grace_ms)
        .or_else(|| {
            env_non_empty("APOLLO_SHUTDOWN_GRACE_MS").and_then(|s| s.parse::<u64>().ok())
        })
        .filter(|&v| v > 0)
        .unwrap_or(30_000)
        .max(100);

    let verbose = flags.get("verbose").is_some_and(FlagValue::is_truthy)
        || raw_cfg.verbose.unwrap_or(false)
        || env_non_empty("APOLLO_VERBOSE").as_deref() == Some("true");

    let force_once = flags.get("once").is_some_and(FlagValue::is_truthy);
    let daemon = if force_once {
        false
    } else {
        flags.get("daemon").is_some_and(FlagValue::is_truthy)
            || raw_cfg.daemon.unwrap_or(false)
            || env_non_empty("APOLLO_DAEMON").as_deref() == Some("true")
    };

    let allow_irreversible_rollback = flags
        .get("allow-irreversible-rollback")
        .is_some_and(FlagValue::is_truthy)
        || raw_cfg.allow_irreversible_rollback.unwrap_or(false)
        || env_non_empty("APOLLO_ALLOW_IRREVERSIBLE_ROLLBACK")
            .is_some_and(|v| v == "true" || v == "1");

    let desired_state_cache_file = flags
        .get("desired-state-cache")
        .and_then(FlagValue::as_str)
        .map(String::from)
        .or(raw_cfg.desired_state_cache_file)
        .or_else(|| env_non_empty("APOLLO_DESIRED_STATE_CACHE"))
        .map(PathBuf::from);

    let local_airgap_dir = flags
        .get("local-airgap-dir")
        .and_then(FlagValue::as_str)
        .map(String::from)
        .or(raw_cfg.local_airgap_dir)
        .or_else(|| env_non_empty("APOLLO_LOCAL_AIRGAP_DIR"))
        .map(PathBuf::from);

    let offline_reconcile = flags
        .get("offline-reconcile")
        .map(FlagValue::is_truthy)
        .or(raw_cfg.offline_reconcile)
        .or_else(|| {
            env_non_empty("APOLLO_OFFLINE_RECONCILE").map(|v| v == "true" || v == "1")
        })
        .unwrap_or_else(|| desired_state_cache_file.is_some() || local_airgap_dir.is_some());

    let maintenance_window = match raw_cfg.maintenance_window {
        Some(v) => Some(v),
        None => match env_non_empty("APOLLO_MAINTENANCE_WINDOW") {
            Some(raw_json) => Some(
                serde_json::from_str(&raw_json)
                    .map_err(|e| format!("Invalid APOLLO_MAINTENANCE_WINDOW JSON: {e}"))?,
            ),
            None => None,
        },
    };

    let suppression_windows = if !raw_cfg.suppression_windows.is_empty() {
        raw_cfg.suppression_windows
    } else if let Some(raw_json) = env_non_empty("APOLLO_SUPPRESSION_WINDOWS") {
        serde_json::from_str(&raw_json)
            .map_err(|e| format!("Invalid APOLLO_SUPPRESSION_WINDOWS JSON: {e}"))?
    } else {
        Vec::new()
    };

    let decryption_key_file = flags
        .get("decryption-key-file")
        .and_then(FlagValue::as_str)
        .map(String::from)
        .or(raw_cfg.decryption_key_file)
        .or_else(|| env_non_empty("APOLLO_DECRYPTION_KEY_FILE"));
    let decryption_private_key_pem = match raw_cfg
        .decryption_private_key_pem
        .or_else(|| env_non_empty("APOLLO_DECRYPTION_PRIVATE_KEY_PEM"))
    {
        Some(pem) => Some(pem),
        None => match decryption_key_file {
            Some(path) => Some(
                fs::read_to_string(&path)
                    .map_err(|e| format!("Failed to read decryption key '{path}': {e}"))?,
            ),
            None => None,
        },
    };
    let decryption_kek = flags
        .get("decryption-kek")
        .and_then(FlagValue::as_str)
        .map(String::from)
        .or(raw_cfg.decryption_kek)
        .or_else(|| env_non_empty("APOLLO_DECRYPTION_KEK"));
    let decryption_recipient_id = flags
        .get("decryption-recipient-id")
        .and_then(FlagValue::as_str)
        .map(String::from)
        .or(raw_cfg.decryption_recipient_id)
        .or_else(|| env_non_empty("APOLLO_DECRYPTION_RECIPIENT_ID"));

    let metrics_url = flags
        .get("metrics-url")
        .and_then(FlagValue::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            raw_cfg
                .metrics_url
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| env_non_empty("APOLLO_METRICS_URL"));
    let metrics_timeout_ms = flags
        .get("metrics-timeout-ms")
        .and_then(FlagValue::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .or(raw_cfg.metrics_timeout_ms)
        .or_else(|| {
            env_non_empty("APOLLO_METRICS_TIMEOUT_MS").and_then(|s| s.parse::<u64>().ok())
        })
        .filter(|&v| v > 0)
        .unwrap_or(5_000)
        .max(100);
    let secrets_dir = flags
        .get("secrets-dir")
        .and_then(FlagValue::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            raw_cfg
                .secrets_dir
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| env_non_empty("APOLLO_SECRETS_DIR"))
        .map(PathBuf::from);
    let config_dir = flags
        .get("config-dir")
        .and_then(FlagValue::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            raw_cfg
                .config_dir
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| env_non_empty("APOLLO_CONFIG_DIR"))
        .map(PathBuf::from);

    let (Some(hub_url), Some(installation_id), Some(customer), Some(private_key_pem)) =
        (hub_url, installation_id, customer, private_key_pem)
    else {
        return Err(
            "Usage: apollo-spoke --config=/etc/mdn-apollo/spoke.json [--once|--daemon] [--interval-ms=30000] (or set APOLLO_HUB_URL, APOLLO_INSTALLATION_ID, APOLLO_CUSTOMER, APOLLO_SPOKE_PRIVATE_KEY)"
                .to_string(),
        );
    };

    Ok(SpokeRuntimeConfig {
        hub_url,
        installation_id,
        customer,
        stage,
        target,
        solution,
        adapter,
        receipt_file,
        release_file,
        archive_cache_dir,
        max_cached_archives,
        private_key_pem,
        key_id,
        publisher_public_keys,
        require_publisher_signature,
        rollback_on_failure,
        health_url,
        health_probes,
        interval_ms,
        heartbeat_keepalive_ms,
        adapter_timeout_ms,
        shutdown_grace_ms,
        verbose,
        daemon,
        health_status_override: raw_cfg.health_status,
        last_verified_at_override: raw_cfg.last_verified_at,
        blocked_reason_override: raw_cfg.blocked_reason,
        allow_irreversible_rollback,
        desired_state_cache_file,
        offline_reconcile,
        local_airgap_dir,
        maintenance_window,
        suppression_windows,
        decryption_private_key_pem,
        decryption_kek,
        decryption_recipient_id,
        metrics_url,
        metrics_timeout_ms,
        secrets_dir,
        config_dir,
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalState {
    pub solution: String,
    pub solution_version: String,
    pub archive_digest: Option<String>,
    pub oci_image: Option<String>,
    pub foundry_version: Option<String>,
    pub ontology_release: Option<String>,
    pub projection_fingerprint: Option<String>,
    pub pipeline_digests: Map<String, Value>,
    pub overlay_digest: Option<String>,
    pub overlay_config_digest: Option<String>,
    pub config_digest: Option<String>,
    pub secret_digests: Option<Value>,
    pub entities: Option<Value>,
    pub components: Option<Value>,
    pub active_candidate_digest: Option<String>,
    pub active_proposal_id: Option<String>,
    pub active_eval_run_id: Option<String>,
    pub evolve_provenance: Option<Value>,
    pub health_status: String,
    #[serde(skip)]
    pub last_verified_at: VerifiedTimestamp,
    pub checks: Value,
    pub blocked_reason: Option<String>,
    pub failed_target_digest: Option<String>,
    pub last_resume_generation: u64,
    pub plaintext_sha256: Option<String>,
}

fn read_json_object_if_exists(path: Option<&Path>) -> Result<Map<String, Value>, String> {
    let Some(p) = path else {
        return Ok(Map::new());
    };
    if !p.exists() {
        return Ok(Map::new());
    }
    let text = fs::read_to_string(p)
        .map_err(|e| format!("Failed reading '{}': {e}", p.display()))?;
    let val: Value = serde_json::from_str(&text)
        .map_err(|e| format!("Failed parsing JSON '{}': {e}", p.display()))?;
    Ok(val.as_object().cloned().unwrap_or_default())
}

fn get_opt_str(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key).and_then(Value::as_str).map(String::from)
}

pub fn get_non_empty_str(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(String::from)
}

pub fn extract_hot_package_digest(map: &Map<String, Value>, kind: Option<&str>) -> Option<String> {
    match kind {
        Some("overlay") => get_non_empty_str(map, "overlayDigest"),
        Some("agent-pack") => get_non_empty_str(map, "agentPackDigest"),
        Some("function") => get_non_empty_str(map, "functionDigest"),
        _ => get_non_empty_str(map, "overlayDigest")
            .or_else(|| get_non_empty_str(map, "agentPackDigest"))
            .or_else(|| get_non_empty_str(map, "functionDigest")),
    }
}

pub fn resolve_preserved_hot_package_digest(
    installation: &Map<String, Value>,
    prior_overlay_digest: Option<&str>,
) -> Option<String> {
    let ov = get_non_empty_str(installation, "overlayDigest");
    let pack = get_non_empty_str(installation, "agentPackDigest");
    let func = get_non_empty_str(installation, "functionDigest");
    if let Some(prior) = prior_overlay_digest.filter(|s| !s.trim().is_empty()) {
        if ov.as_deref() == Some(prior)
            || pack.as_deref() == Some(prior)
            || func.as_deref() == Some(prior)
        {
            return Some(prior.to_string());
        }
    }
    ov.or(pack).or(func)
}

pub fn read_local_state(config: &SpokeRuntimeConfig) -> Result<LocalState, String> {
    let receipt = read_json_object_if_exists(config.receipt_file.as_deref())?;
    let release = read_json_object_if_exists(config.release_file.as_deref())?;

    let receipt_health_obj = receipt.get("health").and_then(Value::as_object);
    let prior_verified_at = receipt_health_obj
        .and_then(|h| get_opt_str(h, "lastVerifiedAt"))
        .or_else(|| get_opt_str(&receipt, "lastVerifiedAt"));
    let receipt_health = receipt_health_obj
        .and_then(|h| get_opt_str(h, "status"))
        .or_else(|| get_opt_str(&receipt, "healthStatus"));
    let receipt_blocked = get_opt_str(&receipt, "blockedReason");

    let mut health_status = "unknown".to_string();
    let mut last_verified_at = match prior_verified_at.clone() {
        Some(iso) => VerifiedTimestamp::Iso(iso),
        None => VerifiedTimestamp::ExplicitNone,
    };
    let mut blocked_reason = None;

    if let Some(ref hs) = config.health_status_override {
        health_status = hs.clone();
        last_verified_at = match &config.last_verified_at_override {
            Some(Some(iso)) => VerifiedTimestamp::Iso(iso.clone()),
            Some(None) => VerifiedTimestamp::ExplicitNone,
            None => {
                if hs == "healthy" {
                    VerifiedTimestamp::Unset
                } else {
                    match prior_verified_at {
                        Some(iso) => VerifiedTimestamp::Iso(iso),
                        None => VerifiedTimestamp::ExplicitNone,
                    }
                }
            }
        };
        blocked_reason = config
            .blocked_reason_override
            .clone()
            .or(receipt_blocked);
    } else if receipt_health.as_deref() == Some("unhealthy") || receipt_blocked.is_some() {
        health_status = if receipt_health.as_deref() == Some("degraded") {
            "degraded".to_string()
        } else {
            "unhealthy".to_string()
        };
        blocked_reason = receipt_blocked;
    } else if receipt_health.as_deref() == Some("degraded") {
        health_status = "degraded".to_string();
        blocked_reason = receipt_blocked;
    }

    let solution = config
        .solution
        .clone()
        .or_else(|| get_opt_str(&release, "solutionId"))
        .or_else(|| get_opt_str(&release, "solution"))
        .or_else(|| get_opt_str(&receipt, "solution"))
        .unwrap_or_default();

    let solution_version = get_opt_str(&receipt, "solutionVersion")
        .or_else(|| get_opt_str(&release, "solutionVersion"))
        .unwrap_or_else(|| "0.0.0".to_string());

    let archive_digest = get_opt_str(&receipt, "digest")
        .or_else(|| get_opt_str(&receipt, "archiveDigest"));

    let foundry_version = receipt
        .get("components")
        .and_then(Value::as_object)
        .and_then(|c| c.get("mdn-foundry"))
        .and_then(Value::as_object)
        .and_then(|f| get_opt_str(f, "version"))
        .or_else(|| get_opt_str(&receipt, "foundryVersion"))
        .or_else(|| {
            receipt
                .get("foundry")
                .and_then(Value::as_object)
                .and_then(|f| get_opt_str(f, "version"))
        })
        .or_else(|| {
            release
                .get("foundry")
                .and_then(Value::as_object)
                .and_then(|f| get_opt_str(f, "version"))
        });

    let installation_sub = receipt.get("installation").and_then(Value::as_object);
    let oci_image = get_opt_str(&receipt, "ociImage")
        .or_else(|| installation_sub.and_then(|inst| get_opt_str(inst, "ociImage")));
    let ontology_release = get_opt_str(&receipt, "release")
        .or_else(|| installation_sub.and_then(|inst| get_opt_str(inst, "release")));
    let projection_fingerprint = get_opt_str(&receipt, "projection")
        .or_else(|| installation_sub.and_then(|inst| get_opt_str(inst, "projection")));

    let pipeline_digests = receipt
        .get("pipelineDigests")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let overlay_digest = extract_hot_package_digest(&receipt, None)
        .or_else(|| installation_sub.and_then(|inst| extract_hot_package_digest(inst, None)));
    let overlay_config_digest = get_non_empty_str(&receipt, "overlayConfigDigest")
        .or_else(|| installation_sub.and_then(|inst| get_non_empty_str(inst, "overlayConfigDigest")));
    let config_digest = get_opt_str(&receipt, "configDigest")
        .or_else(|| installation_sub.and_then(|inst| get_opt_str(inst, "configDigest")))
        .filter(|s| is_sha256_hex(s));
    let secret_digests = receipt
        .get("secretDigests")
        .filter(|v| v.is_object())
        .or_else(|| {
            installation_sub
                .and_then(|inst| inst.get("secretDigests"))
                .filter(|v| v.is_object())
        })
        .cloned();
    let entities = receipt
        .get("entities")
        .filter(|v| v.is_object())
        .or_else(|| {
            installation_sub
                .and_then(|inst| inst.get("entities"))
                .filter(|v| v.is_object())
        })
        .cloned();
    let components = receipt
        .get("components")
        .filter(|v| !v.is_null())
        .cloned();
    let evolve_provenance = receipt
        .get("evolve_provenance")
        .filter(|v| v.is_object())
        .or_else(|| {
            installation_sub
                .and_then(|inst| inst.get("evolve_provenance"))
                .filter(|v| v.is_object())
        })
        .or_else(|| release.get("evolve_provenance").filter(|v| v.is_object()))
        .cloned();
    let prov_obj = evolve_provenance.as_ref().and_then(Value::as_object);
    let active_candidate_digest = get_opt_str(&receipt, "active_candidate_digest")
        .or_else(|| installation_sub.and_then(|inst| get_opt_str(inst, "active_candidate_digest")))
        .or_else(|| prov_obj.and_then(|p| get_opt_str(p, "candidate_digest")))
        .filter(|s| is_sha256_hex(s));
    let active_proposal_id = get_opt_str(&receipt, "active_proposal_id")
        .or_else(|| installation_sub.and_then(|inst| get_opt_str(inst, "active_proposal_id")))
        .or_else(|| prov_obj.and_then(|p| get_opt_str(p, "proposal_id")));
    let active_eval_run_id = get_opt_str(&receipt, "active_eval_run_id")
        .or_else(|| installation_sub.and_then(|inst| get_opt_str(inst, "active_eval_run_id")))
        .or_else(|| prov_obj.and_then(|p| get_opt_str(p, "eval_run_id")));
    let checks = receipt_health_obj
        .and_then(|h| h.get("checks"))
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));

    let failed_target_digest = get_opt_str(&receipt, "failedTargetDigest")
        .filter(|s| is_sha256_hex(s));
    let last_resume_generation = receipt
        .get("lastResumeGeneration")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let plaintext_sha256 = get_opt_str(&receipt, "plaintextSha256")
        .filter(|s| is_sha256_hex(s));

    Ok(LocalState {
        solution,
        solution_version,
        archive_digest,
        oci_image,
        foundry_version,
        ontology_release,
        projection_fingerprint,
        pipeline_digests,
        overlay_digest,
        overlay_config_digest,
        config_digest,
        secret_digests,
        entities,
        components,
        active_candidate_digest,
        active_proposal_id,
        active_eval_run_id,
        evolve_provenance,
        health_status,
        last_verified_at,
        checks,
        blocked_reason,
        failed_target_digest,
        last_resume_generation,
        plaintext_sha256,
    })
}

pub fn prune_archive_cache(
    archive_cache_dir: &Path,
    keep_digests: &[String],
    max_cached_archives: usize,
) -> Result<Vec<String>, String> {
    if !archive_cache_dir.exists() {
        return Ok(Vec::new());
    }
    let cap = max_cached_archives.max(2);
    let keep: BTreeSet<String> = keep_digests
        .iter()
        .filter(|d| !d.is_empty())
        .map(|d| format!("{d}.tar.gz"))
        .collect();

    struct CachedEntry {
        name: String,
        path: PathBuf,
        mtime: SystemTime,
    }

    let mut files = Vec::new();
    let read_dir = fs::read_dir(archive_cache_dir)
        .map_err(|e| format!("Failed reading cache dir '{}': {e}", archive_cache_dir.display()))?;
    for entry in read_dir.flatten() {
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        if let Some(stem) = name.strip_suffix(".tar.gz") {
            if is_sha256_hex(stem) {
                let path = entry.path();
                let mtime = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                files.push(CachedEntry {
                    name: name.to_string(),
                    path,
                    mtime,
                });
            }
        }
    }

    files.sort_by_key(|a| std::cmp::Reverse(a.mtime));

    let pinned_count = files.iter().filter(|f| keep.contains(&f.name)).count();
    let mut unpinned_budget = cap.saturating_sub(pinned_count);
    let mut removed = Vec::new();

    for file in files {
        if keep.contains(&file.name) {
            continue;
        }
        if unpinned_budget > 0 {
            unpinned_budget -= 1;
            continue;
        }
        let _ = fs::remove_file(&file.path);
        removed.push(file.name);
    }

    Ok(removed)
}
