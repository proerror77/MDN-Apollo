use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{DateTime, SecondsFormat, Utc};
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub const FLEET_REPORT_FORMAT: &str = "mdn-fleet-report-v1";
pub const RELEASE_SIGNATURE_FORMAT: &str = "mdn-apollo-release-signature-v1";

pub fn default_migration_mode(kind: &str) -> &'static str {
    match kind {
        "overlay" | "function" | "agent-pack" => "online",
        _ => "maintenance",
    }
}

pub fn is_hot_small_package_kind(kind: &str) -> bool {
    matches!(kind, "overlay" | "function" | "agent-pack")
}

pub fn is_valid_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b':' | b'-'))
}

pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn is_valid_oci_image(s: &str) -> bool {
    let Some((repo, digest_part)) = s.split_once("@sha256:") else {
        return false;
    };
    if repo.is_empty()
        || repo.contains('@')
        || repo.chars().any(char::is_whitespace)
    {
        return false;
    }
    is_sha256_hex(digest_part)
}

pub fn extract_oci_image_digest(s: &str) -> Option<&str> {
    let (_, digest_part) = s.split_once("@sha256:")?;
    if is_sha256_hex(digest_part) {
        Some(digest_part)
    } else {
        None
    }
}

fn pick_provenance_field<'a>(
    obj: &'a Map<String, Value>,
    snake_key: &str,
    camel_key: &str,
    label: &str,
) -> Result<Option<&'a Value>, String> {
    let snake = obj.get(snake_key);
    let camel = obj.get(camel_key);
    if let (Some(sv), Some(cv)) = (snake, camel) {
        if sv != cv {
            return Err(format!(
                "Conflicting {label} fields: both {snake_key} and {camel_key} were provided with different values"
            ));
        }
    }
    Ok(snake.or(camel))
}

pub fn validate_evolve_provenance(val: &Value) -> Result<Value, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "Invalid evolve_provenance: must be a JSON object".to_string())?;
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "candidate_digest"
                | "candidateDigest"
                | "proposal_id"
                | "proposalId"
                | "eval_run_id"
                | "evalRunId"
                | "holdout_eval_run_id"
                | "holdoutEvalRunId"
                | "agent_version_id"
                | "agentVersionId"
                | "delivery_mode"
                | "deliveryMode"
        ) {
            return Err(format!("Unknown evolve_provenance field: {key}"));
        }
    }
    let candidate_digest =
        pick_provenance_field(obj, "candidate_digest", "candidateDigest", "candidate_digest")?
            .and_then(Value::as_str)
            .filter(|s| is_sha256_hex(s))
            .ok_or_else(|| "Invalid evolve_provenance.candidate_digest".to_string())?;
    let proposal_id =
        pick_provenance_field(obj, "proposal_id", "proposalId", "proposal_id")?
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| is_valid_id(s))
            .ok_or_else(|| "Invalid evolve_provenance.proposal_id".to_string())?;
    let eval_run_id =
        pick_provenance_field(obj, "eval_run_id", "evalRunId", "eval_run_id")?
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| is_valid_id(s))
            .ok_or_else(|| "Invalid evolve_provenance.eval_run_id".to_string())?;
    let delivery_mode =
        pick_provenance_field(obj, "delivery_mode", "deliveryMode", "delivery_mode")?
            .and_then(Value::as_str)
            .filter(|s| matches!(*s, "artifact_backed" | "behavior_config_only"))
            .ok_or_else(|| "Invalid evolve_provenance.delivery_mode".to_string())?;

    let mut out = Map::new();
    out.insert(
        "candidate_digest".to_string(),
        Value::String(candidate_digest.to_string()),
    );
    out.insert(
        "proposal_id".to_string(),
        Value::String(proposal_id.to_string()),
    );
    out.insert(
        "eval_run_id".to_string(),
        Value::String(eval_run_id.to_string()),
    );
    if let Some(h_val) = pick_provenance_field(
        obj,
        "holdout_eval_run_id",
        "holdoutEvalRunId",
        "holdout_eval_run_id",
    )?
    .filter(|v| !v.is_null() && v.as_str() != Some(""))
    {
        let h_str = h_val
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Invalid evolve_provenance.holdout_eval_run_id".to_string())?;
        if !is_valid_id(h_str) {
            return Err("Invalid evolve_provenance.holdout_eval_run_id".to_string());
        }
        out.insert(
            "holdout_eval_run_id".to_string(),
            Value::String(h_str.to_string()),
        );
    }
    if let Some(av_val) = pick_provenance_field(
        obj,
        "agent_version_id",
        "agentVersionId",
        "agent_version_id",
    )?
    .filter(|v| !v.is_null() && v.as_str() != Some(""))
    {
        let av_str = av_val
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Invalid evolve_provenance.agent_version_id".to_string())?;
        if !is_valid_id(av_str) {
            return Err("Invalid evolve_provenance.agent_version_id".to_string());
        }
        out.insert(
            "agent_version_id".to_string(),
            Value::String(av_str.to_string()),
        );
    }
    out.insert(
        "delivery_mode".to_string(),
        Value::String(delivery_mode.to_string()),
    );
    Ok(Value::Object(out))
}

pub fn extract_evolve_provenance(obj: &Map<String, Value>) -> Result<Option<Value>, String> {
    let aliases = [
        "evolve_provenance",
        "evolveProvenance",
        "candidate_provenance",
        "candidateProvenance",
    ];
    let mut found: Option<Value> = None;
    let mut found_key: Option<&str> = None;
    for key in aliases {
        let Some(raw) = obj.get(key).filter(|v| !v.is_null()) else {
            continue;
        };
        let normalized = validate_evolve_provenance(raw)?;
        if let Some(ref prev) = found {
            if canonical_json(prev) != canonical_json(&normalized) {
                return Err(format!(
                    "Conflicting Evolve provenance fields ({} vs {key})",
                    found_key.unwrap_or("unknown")
                ));
            }
        }
        found = Some(normalized);
        found_key = Some(key);
    }
    Ok(found)
}

pub fn format_millis_utc(ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .unwrap_or_else(Utc::now)
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub fn parse_iso_millis(s: &str) -> Result<i64, String> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.timestamp_millis())
        .map_err(|e| format!("Invalid ISO timestamp '{s}': {e}"))
}

/// Formats a JSON number identically to ECMAScript `Number::toString(10)` (`JSON.stringify`).
pub fn ecmascript_number_to_string(num: &serde_json::Number) -> String {
    if let Some(i) = num.as_i64() {
        if (-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&i) {
            return i.to_string();
        }
    }
    if let Some(u) = num.as_u64() {
        if u <= 9_007_199_254_740_991 {
            return u.to_string();
        }
    }
    let Some(val) = num.as_f64() else {
        return num.to_string();
    };
    if !val.is_finite() {
        return "null".to_string();
    }
    if val == 0.0 {
        return "0".to_string();
    }
    let sign = if val.is_sign_negative() { "-" } else { "" };
    let Some((digits, exp)) = shortest_digits(val.abs()) else {
        return num.to_string();
    };
    let k = digits.len() as i32;
    let n = exp + 1;

    if k <= n && n <= 21 {
        let zeros = "0".repeat((n - k) as usize);
        format!("{sign}{digits}{zeros}")
    } else if 0 < n && n <= 21 {
        let split_at = n as usize;
        format!("{sign}{}.{}", &digits[..split_at], &digits[split_at..])
    } else if -6 < n && n <= 0 {
        let zeros = "0".repeat((-n) as usize);
        format!("{sign}0.{zeros}{digits}")
    } else {
        let exp_sign = if exp >= 0 { "+" } else { "-" };
        let exp_abs = exp.unsigned_abs();
        if k == 1 {
            format!("{sign}{digits}e{exp_sign}{exp_abs}")
        } else {
            format!("{sign}{}.{}e{exp_sign}{exp_abs}", &digits[..1], &digits[1..])
        }
    }
}

/// The shortest significant digits that round-trip to `magnitude` (positive and finite), and the
/// decimal exponent of the first digit. When two shortest digit strings are equally close to the
/// exact value, ECMAScript takes the one whose last digit is even, while Rust's `{:e}` takes the
/// larger one; such ties are settled here. `1000000000000000.25` is `1000000000000000.2`.
fn shortest_digits(magnitude: f64) -> Option<(String, i32)> {
    let (digits, exponent) = scientific_digits(&format!("{magnitude:e}"))?;
    // Two candidates one unit apart can both round-trip only with at least 16 significant digits.
    if digits.len() < 16 {
        return Some((digits, exponent));
    }
    // The exact decimal expansion of a double has at most 767 significant digits.
    let (exact, exact_exponent) = scientific_digits(&format!("{magnitude:.800e}"))?;
    let (Some(lower), Some(rest)) = (exact.get(..digits.len()), exact.get(digits.len()..)) else {
        return Some((digits, exponent));
    };
    if exact_exponent != exponent || rest != "5" {
        return Some((digits, exponent));
    }
    let round_trips = |candidate: &str| {
        let text = format!("{}.{}e{exponent}", &candidate[..1], &candidate[1..]);
        text.parse::<f64>().ok() == Some(magnitude)
    };
    let upper = increment_digits(lower).filter(|upper| upper.len() == lower.len());
    let lower_is_even = lower.bytes().last().is_some_and(|digit| digit % 2 == 0);
    let chosen = match (round_trips(lower), upper.filter(|upper| round_trips(upper))) {
        (true, Some(upper)) if !lower_is_even => upper,
        (true, _) => lower.to_string(),
        (false, Some(upper)) => upper,
        (false, None) => return Some((digits, exponent)),
    };
    Some((chosen.trim_end_matches('0').to_string(), exponent))
}

/// Splits Rust scientific notation (`<d>[.<digits>]e<exponent>`) into its significant digits,
/// without trailing zeros, and its exponent.
fn scientific_digits(text: &str) -> Option<(String, i32)> {
    let (mantissa, exponent) = text.split_once('e')?;
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    Some((digits.trim_end_matches('0').to_string(), exponent.parse().ok()?))
}

/// Adds one to a decimal digit string; `None` when every digit is `9`.
fn increment_digits(digits: &str) -> Option<String> {
    let mut bytes = digits.as_bytes().to_vec();
    for digit in bytes.iter_mut().rev() {
        if *digit == b'9' {
            *digit = b'0';
        } else {
            *digit += 1;
            return String::from_utf8(bytes).ok();
        }
    }
    None
}

/// RFC 8785 (JCS) canonical JSON (contract `mdn-jcs-v1`) matching `fleet-report.mjs` (`canonicalJson`);
/// `contracts/canonical-json/mdn-jcs-v1.json` holds the vectors shared with MDN-Agents and MDN-Foundry.
/// Object keys are sorted in UTF-16 code unit order (identical to JS `Array.prototype.sort()`).
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Number(n) => ecmascript_number_to_string(n),
        Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()),
        Value::Array(items) => {
            let rendered: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", rendered.join(","))
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            let rendered: Vec<String> = entries
                .into_iter()
                .map(|(k, v)| {
                    let key_json =
                        serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string());
                    format!("{key_json}:{}", canonical_json(v))
                })
                .collect();
            format!("{{{}}}", rendered.join(","))
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn sign_ed25519_base64(bytes: &[u8], private_key_pem: &str) -> Result<String, String> {
    let signing_key = SigningKey::from_pkcs8_pem(private_key_pem.trim())
        .map_err(|e| format!("Failed to parse Ed25519 PKCS#8 private key PEM: {e}"))?;
    let sig: Signature = signing_key.sign(bytes);
    Ok(BASE64.encode(sig.to_bytes()))
}

pub fn verify_ed25519_base64(
    bytes: &[u8],
    signature_b64: &str,
    public_key_pem: &str,
) -> Result<bool, String> {
    let verifying_key = VerifyingKey::from_public_key_pem(public_key_pem.trim())
        .map_err(|e| format!("Failed to parse Ed25519 SPKI public key PEM: {e}"))?;
    let sig_bytes = BASE64
        .decode(signature_b64.trim())
        .map_err(|e| format!("Invalid base64 signature: {e}"))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| format!("Invalid Ed25519 signature length: {e}"))?;
    Ok(verifying_key.verify(bytes, &sig).is_ok())
}

pub fn sign_artifact_headers(
    installation_id: &str,
    digest: &str,
    private_key_pem: &str,
    timestamp_iso: &str,
) -> Result<[(String, String); 3], String> {
    let payload = format!("{installation_id}\n{timestamp_iso}\n{digest}");
    let signature = sign_ed25519_base64(payload.as_bytes(), private_key_pem)?;
    Ok([
        (
            "x-apollo-installation".to_string(),
            installation_id.to_string(),
        ),
        ("x-apollo-timestamp".to_string(), timestamp_iso.to_string()),
        ("x-apollo-signature".to_string(), signature),
    ])
}

pub fn sign_request_headers(
    installation_id: &str,
    raw_body: &[u8],
    private_key_pem: &str,
    timestamp_iso: &str,
) -> Result<[(String, String); 3], String> {
    let body_digest = sha256_hex(raw_body);
    sign_artifact_headers(installation_id, &body_digest, private_key_pem, timestamp_iso)
}

pub fn validate_health_metrics(raw: &Value) -> Result<Option<Value>, String> {
    if raw.is_null() {
        return Ok(None);
    }
    let obj = raw
        .as_object()
        .ok_or_else(|| "Invalid health.metrics: expected JSON object".to_string())?;
    let mut out = Map::new();
    for (key, val) in obj {
        if !matches!(
            key.as_str(),
            "errorRate"
                | "latencyP95Ms"
                | "latencyP99Ms"
                | "throughputRps"
                | "memoryMb"
                | "cpuPct"
                | "custom"
        ) {
            return Err(format!("Invalid health.metrics field: {key}"));
        }
        if val.is_null() {
            continue;
        }
        if key == "custom" {
            let custom_obj = val
                .as_object()
                .ok_or_else(|| "Invalid health.metrics.custom: expected object".to_string())?;
            if custom_obj.len() > 32 {
                return Err(
                    "Invalid health.metrics.custom: maximum 32 custom metrics allowed".to_string(),
                );
            }
            let mut custom_out = Map::new();
            for (ck, cv) in custom_obj {
                if ck.trim().is_empty() || ck.len() > 64 {
                    return Err(format!("Invalid health.metrics.custom key: {ck}"));
                }
                let Some(_num) = cv.as_f64().filter(|n| n.is_finite()) else {
                    return Err(format!(
                        "Invalid health.metrics.custom.{ck}: expected finite number"
                    ));
                };
                custom_out.insert(ck.clone(), cv.clone());
            }
            if !custom_out.is_empty() {
                out.insert("custom".to_string(), Value::Object(custom_out));
            }
            continue;
        }
        let Some(num) = val.as_f64().filter(|n| n.is_finite()) else {
            return Err(format!(
                "Invalid health.metrics.{key}: expected finite number"
            ));
        };
        if key == "errorRate" {
            if !(0.0..=1.0).contains(&num) {
                return Err(
                    "Invalid health.metrics.errorRate: expected number between 0 and 1".to_string(),
                );
            }
        } else if num < 0.0 {
            return Err(format!(
                "Invalid health.metrics.{key}: expected non-negative number"
            ));
        }
        out.insert(key.clone(), val.clone());
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(Value::Object(out)))
    }
}

#[derive(Debug, Clone)]
pub struct FleetReportInput {
    pub installation_id: String,
    pub customer: String,
    pub stage: String,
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
    pub checks: Value,
    pub metrics: Option<Value>,
    pub blocked_reason: Option<String>,
    pub reported_at: String,
    pub last_verified_at: Option<String>,
    pub private_key_pem: String,
    pub key_id: String,
}

pub fn build_fleet_report(input: &FleetReportInput) -> Result<Value, String> {
    if !is_valid_id(&input.installation_id) {
        return Err("Invalid installationId".to_string());
    }
    if !is_valid_id(&input.customer) {
        return Err("Invalid customer".to_string());
    }
    if !is_valid_id(&input.stage) {
        return Err("Invalid stage".to_string());
    }
    parse_iso_millis(&input.reported_at)?;
    if !is_valid_id(&input.solution) {
        return Err("Invalid actual.solution".to_string());
    }
    if input.solution_version.trim().is_empty() || input.solution_version.len() > 128 {
        return Err("Invalid actual.solutionVersion".to_string());
    }
    if let Some(ref d) = input.archive_digest {
        if !is_sha256_hex(d) {
            return Err("Invalid actual.archiveDigest".to_string());
        }
    }
    if let Some(ref oci) = input.oci_image {
        if !is_valid_oci_image(oci) {
            return Err("Invalid actual.ociImage".to_string());
        }
    }
    if let Some(ref d) = input.overlay_digest {
        if !is_sha256_hex(d) {
            return Err("Invalid actual.overlayDigest".to_string());
        }
    }
    if let Some(ref d) = input.overlay_config_digest {
        if !is_sha256_hex(d) {
            return Err("Invalid actual.overlayConfigDigest".to_string());
        }
    }
    if let Some(ref d) = input.config_digest {
        if !is_sha256_hex(d) {
            return Err("Invalid actual.configDigest".to_string());
        }
    }
    if let Some(ref sd) = input.secret_digests {
        if !sd.is_null() {
            let sd_obj = sd
                .as_object()
                .ok_or_else(|| "Invalid actual.secretDigests".to_string())?;
            for (sk, sv) in sd_obj {
                if sk.trim().is_empty()
                    || sk.len() > 128
                    || !sv.as_str().is_some_and(is_sha256_hex)
                {
                    return Err(format!("Invalid actual.secretDigests.{sk}"));
                }
            }
        }
    }
    if let Some(ref ents) = input.entities {
        if !ents.is_null() {
            let ents_obj = ents
                .as_object()
                .ok_or_else(|| "Invalid actual.entities".to_string())?;
            for (eid, ent_val) in ents_obj {
                if !is_valid_id(eid) {
                    return Err(format!("Invalid actual.entities.{eid}"));
                }
                let ent_obj = ent_val
                    .as_object()
                    .ok_or_else(|| format!("Invalid actual.entities.{eid}"))?;
                for field in ["archiveDigest", "configDigest", "effectiveConfigDigest"] {
                    if let Some(v) = ent_obj.get(field) {
                        if !v.is_null() && !v.as_str().is_some_and(is_sha256_hex) {
                            return Err(format!("Invalid actual.entities.{eid}.{field}"));
                        }
                    }
                }
                if let Some(sd) = ent_obj.get("secretDigests") {
                    if !sd.is_null() {
                        let sd_obj = sd
                            .as_object()
                            .ok_or_else(|| format!("Invalid actual.entities.{eid}.secretDigests"))?;
                        for (sk, sv) in sd_obj {
                            if sk.trim().is_empty() || !sv.as_str().is_some_and(is_sha256_hex) {
                                return Err(format!(
                                    "Invalid actual.entities.{eid}.secretDigests.{sk}"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(ref d) = input.active_candidate_digest {
        if !is_sha256_hex(d) {
            return Err("Invalid actual.active_candidate_digest".to_string());
        }
    }
    if let Some(ref id) = input.active_proposal_id {
        if !is_valid_id(id) {
            return Err("Invalid actual.active_proposal_id".to_string());
        }
    }
    if let Some(ref id) = input.active_eval_run_id {
        if !is_valid_id(id) {
            return Err("Invalid actual.active_eval_run_id".to_string());
        }
    }
    let validated_prov = match input.evolve_provenance.as_ref() {
        Some(v) if !v.is_null() => Some(validate_evolve_provenance(v)?),
        _ => None,
    };
    let validated_metrics = match input.metrics.as_ref() {
        Some(v) if !v.is_null() => validate_health_metrics(v)?,
        _ => None,
    };
    if !matches!(
        input.health_status.as_str(),
        "healthy" | "degraded" | "unhealthy" | "unknown"
    ) {
        return Err(format!("Invalid health.status: {}", input.health_status));
    }
    if let Some(ref lv) = input.last_verified_at {
        parse_iso_millis(lv)?;
    }
    if let Some(ref br) = input.blocked_reason {
        if br.chars().count() > 500 {
            return Err("Invalid blockedReason".to_string());
        }
    }

    let mut actual = Map::new();
    actual.insert("solution".to_string(), Value::String(input.solution.clone()));
    actual.insert(
        "solutionVersion".to_string(),
        Value::String(input.solution_version.clone()),
    );
    actual.insert(
        "archiveDigest".to_string(),
        input
            .archive_digest
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    actual.insert(
        "foundryVersion".to_string(),
        input
            .foundry_version
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    actual.insert(
        "ontologyRelease".to_string(),
        input
            .ontology_release
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    actual.insert(
        "pipelineDigests".to_string(),
        Value::Object(input.pipeline_digests.clone()),
    );
    actual.insert(
        "projectionFingerprint".to_string(),
        input
            .projection_fingerprint
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    if let Some(ref oci) = input.oci_image {
        actual.insert("ociImage".to_string(), Value::String(oci.clone()));
    }
    if let Some(ref ov) = input.overlay_digest {
        actual.insert("overlayDigest".to_string(), Value::String(ov.clone()));
    }
    if let Some(ref ovc) = input.overlay_config_digest {
        actual.insert("overlayConfigDigest".to_string(), Value::String(ovc.clone()));
    }
    if let Some(ref cd) = input.config_digest {
        actual.insert("configDigest".to_string(), Value::String(cd.clone()));
    }
    if let Some(ref sd) = input.secret_digests {
        if !sd.is_null() {
            actual.insert("secretDigests".to_string(), sd.clone());
        }
    }
    if let Some(ref ents) = input.entities {
        if !ents.is_null() {
            actual.insert("entities".to_string(), ents.clone());
        }
    }
    if let Some(ref comps) = input.components {
        if !comps.is_null() {
            actual.insert("components".to_string(), comps.clone());
        }
    }
    if let Some(ref d) = input.active_candidate_digest {
        actual.insert("active_candidate_digest".to_string(), Value::String(d.clone()));
    }
    if let Some(ref p) = input.active_proposal_id {
        actual.insert("active_proposal_id".to_string(), Value::String(p.clone()));
    }
    if let Some(ref e) = input.active_eval_run_id {
        actual.insert("active_eval_run_id".to_string(), Value::String(e.clone()));
    }
    if let Some(prov) = validated_prov {
        actual.insert("evolve_provenance".to_string(), prov);
    }

    let mut health = Map::new();
    health.insert("status".to_string(), Value::String(input.health_status.clone()));
    health.insert(
        "lastVerifiedAt".to_string(),
        input
            .last_verified_at
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    health.insert("checks".to_string(), input.checks.clone());
    if let Some(metrics_val) = validated_metrics {
        health.insert("metrics".to_string(), metrics_val);
    }

    let payload = json!({
        "format": FLEET_REPORT_FORMAT,
        "installationId": input.installation_id,
        "customer": input.customer,
        "stage": input.stage,
        "reportedAt": input.reported_at,
        "actual": Value::Object(actual),
        "health": Value::Object(health),
        "blockedReason": input.blocked_reason,
    });

    let canonical_bytes = canonical_json(&payload);
    let sig_value = sign_ed25519_base64(canonical_bytes.as_bytes(), &input.private_key_pem)?;

    let mut signed_obj = payload
        .as_object()
        .cloned()
        .ok_or_else(|| "Internal report serialization error".to_string())?;
    signed_obj.insert(
        "signature".to_string(),
        json!({
            "algorithm": "ed25519",
            "keyId": input.key_id,
            "value": sig_value,
        }),
    );

    Ok(Value::Object(signed_obj))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PublisherKeys {
    SinglePem(String),
    Structured {
        keys: BTreeMap<String, String>,
        #[serde(default, rename = "revokedKeyIds")]
        revoked_key_ids: Vec<String>,
    },
    Keyring(BTreeMap<String, String>),
}

impl PublisherKeys {
    pub fn resolve_key_checked(&self, key_id: &str) -> Result<&str, String> {
        match self {
            Self::SinglePem(pem) => Ok(pem.as_str()),
            Self::Structured {
                keys,
                revoked_key_ids,
            } => {
                if revoked_key_ids.iter().any(|r| r == key_id) {
                    return Err(format!("revoked_key_id:{key_id}"));
                }
                keys.get(key_id)
                    .map(String::as_str)
                    .ok_or_else(|| format!("unknown_key_id:{key_id}"))
            }
            Self::Keyring(map) => map
                .get(key_id)
                .map(String::as_str)
                .ok_or_else(|| format!("unknown_key_id:{key_id}")),
        }
    }

    pub fn resolve_key(&self, key_id: &str) -> Option<&str> {
        self.resolve_key_checked(key_id).ok()
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedAttestation {
    pub key_id: String,
    pub archive_digest: String,
}

#[derive(Debug, Clone)]
pub struct RolloutStepSpec {
    pub order: usize,
    pub product: String,
    pub kind: String,
    pub to_version: String,
    pub archive_digest: String,
    pub artifact_path: Option<String>,
    pub migration_mode: String,
    pub reversible: Option<bool>,
    pub oci_image: Option<String>,
    pub evolve_provenance: Option<Value>,
    pub release_signature: Option<Value>,
    pub sealed: bool,
    pub plaintext_sha256: Option<String>,
}

pub fn verify_release_attestation(
    envelope: &Value,
    publisher_keys: &PublisherKeys,
) -> Result<VerifiedAttestation, String> {
    let obj = envelope
        .as_object()
        .ok_or_else(|| "Release signature envelope must be a JSON object".to_string())?;

    let format_str = obj
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if format_str != RELEASE_SIGNATURE_FORMAT {
        return Err(format!("Unsupported release signature format: {format_str}"));
    }

    let solution = obj
        .get("solution")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if solution.is_empty() {
        return Err("Invalid release signature solution".to_string());
    }

    let solution_version = obj
        .get("solutionVersion")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if solution_version.is_empty() {
        return Err("Invalid release signature solutionVersion".to_string());
    }

    let archive_digest = obj
        .get("archiveDigest")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !is_sha256_hex(archive_digest) {
        return Err("Invalid release signature archiveDigest".to_string());
    }

    let signed_at = obj
        .get("signedAt")
        .and_then(Value::as_str)
        .ok_or_else(|| "Invalid release signature signedAt".to_string())?;
    parse_iso_millis(signed_at)?;

    if let Some(oci_val) = obj.get("ociImage") {
        if !oci_val.is_null() {
            let oci_str = oci_val
                .as_str()
                .ok_or_else(|| "Invalid release signature ociImage".to_string())?;
            if !is_valid_oci_image(oci_str) {
                return Err("Invalid release signature ociImage".to_string());
            }
        }
    }
    if let Some(prov_val) = obj.get("evolve_provenance") {
        if !prov_val.is_null() {
            validate_evolve_provenance(prov_val)?;
        }
    }

    let sig_obj = obj
        .get("signature")
        .and_then(Value::as_object)
        .ok_or_else(|| "missing_signature".to_string())?;

    if sig_obj.get("algorithm").and_then(Value::as_str) != Some("ed25519") {
        return Err("Invalid release signature block".to_string());
    }
    let key_id = sig_obj
        .get("keyId")
        .and_then(Value::as_str)
        .ok_or_else(|| "Invalid release signature block".to_string())?;
    let sig_value = sig_obj
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| "Invalid release signature block".to_string())?;

    let pub_pem = publisher_keys.resolve_key_checked(key_id)?;

    let mut payload_map = obj.clone();
    payload_map.remove("signature");
    let canonical = canonical_json(&Value::Object(payload_map));

    match verify_ed25519_base64(canonical.as_bytes(), sig_value, pub_pem) {
        Ok(true) => Ok(VerifiedAttestation {
            key_id: key_id.to_string(),
            archive_digest: archive_digest.to_string(),
        }),
        Ok(false) => Err("invalid_signature".to_string()),
        Err(err) => Err(err),
    }
}

pub fn assert_step_matches_release_signature(
    step: &RolloutStepSpec,
    release_signature: &Value,
) -> Result<(), String> {
    assert_step_matches_release_signature_for_mode(step, release_signature, false)
}

pub fn assert_step_matches_release_signature_for_mode(
    step: &RolloutStepSpec,
    release_signature: &Value,
    is_rollback: bool,
) -> Result<(), String> {
    let Some(sig_obj) = release_signature.as_object() else {
        return Err("Release signature envelope must be a JSON object".to_string());
    };

    let sig_digest = sig_obj
        .get("archiveDigest")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if step.archive_digest != sig_digest {
        return Err(format!(
            "Refusing rollout: directive archiveDigest ({}) diverges from publisher signature ({sig_digest})",
            step.archive_digest
        ));
    }

    let sig_solution = sig_obj
        .get("solution")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if step.product != sig_solution {
        return Err(format!(
            "Refusing rollout: directive product ({}) diverges from publisher signature solution ({sig_solution})",
            step.product
        ));
    }

    let sig_version = sig_obj
        .get("solutionVersion")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim();
    if step.to_version.trim() != sig_version {
        return Err(format!(
            "Refusing rollout: directive version ({}) diverges from publisher signature solutionVersion ({sig_version})",
            step.to_version
        ));
    }

    let sig_kind = sig_obj
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("solution");
    if step.kind != sig_kind {
        return Err(format!(
            "Refusing rollout: directive kind ({}) diverges from publisher signature kind ({sig_kind})",
            step.kind
        ));
    }

    let expected_migration_mode = sig_obj
        .get("migration")
        .and_then(Value::as_object)
        .and_then(|m| m.get("mode"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| default_migration_mode(sig_kind));
    if step.migration_mode != expected_migration_mode {
        return Err(format!(
            "Refusing rollout: directive migrationMode ({}) diverges from publisher signature migration mode ({expected_migration_mode})",
            step.migration_mode
        ));
    }

    let sig_oci = sig_obj
        .get("ociImage")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let step_oci = step.oci_image.as_deref().filter(|s| !s.is_empty());
    if step_oci.is_some() && step_oci != sig_oci {
        return Err(format!(
            "Refusing rollout: directive ociImage ({:?}) diverges from publisher signature ociImage ({:?})",
            step_oci, sig_oci
        ));
    }

    let sig_reversible = sig_obj
        .get("migration")
        .and_then(Value::as_object)
        .and_then(|m| m.get("reversible"))
        .and_then(Value::as_bool);
    if !is_rollback && sig_reversible == Some(false) && step.reversible == Some(true) {
        return Err(
            "Refusing rollout: directive reversible (true) diverges from publisher signature migration.reversible (false)"
                .to_string(),
        );
    }

    if let Some(ref step_prov) = step.evolve_provenance {
        if !step_prov.is_null() {
            let norm_step = validate_evolve_provenance(step_prov)?;
            let sig_prov = sig_obj
                .get("evolve_provenance")
                .filter(|v| !v.is_null())
                .map(validate_evolve_provenance)
                .transpose()?;
            match sig_prov {
                Some(norm_sig) if canonical_json(&norm_step) == canonical_json(&norm_sig) => {}
                _ => {
                    return Err(
                        "Refusing rollout: directive evolve_provenance diverges from publisher signature evolve_provenance"
                            .to_string(),
                    );
                }
            }
        }
    }

    Ok(())
}
