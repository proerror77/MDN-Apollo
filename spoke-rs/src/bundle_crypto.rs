use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use curve25519_dalek::constants::X25519_BASEPOINT;
use curve25519_dalek::montgomery::MontgomeryPoint;
use der::{Decode, Encode};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use serde_json::{json, Map, Value};

use crate::crypto::{
    canonical_json, is_sha256_hex, parse_iso_millis, sha256_hex, verify_ed25519_base64,
    PublisherKeys,
};

pub const SEALED_BUNDLE_FORMAT: &str = "mdn-sealed-bundle-v1";
pub const SEALED_BUNDLE_MAGIC: [u8; 8] = [0x4d, 0x44, 0x4e, 0x53, 0x42, 0x31, 0x00, 0x01];
pub const RECIPIENT_ALG_X25519: &str = "x25519-hkdf-sha256-aes-256-gcm";
pub const RECIPIENT_ALG_KEK: &str = "aes-256-gcm-kek";
pub const SECRET_ENVELOPE_FORMAT: &str = "mdn-apollo-secret-envelope-v1";
pub const SECRET_PLAINTEXT_FORMAT: &str = "mdn-apollo-secrets-plaintext-v1";
pub const SECRET_DEK_WRAP_PURPOSE: &str = "mdn-apollo-secret-dek-wrap-v1";

const MAX_ENVELOPE_BYTES: usize = 1024 * 1024;
const DEK_BYTES: usize = 32;
const IV_BYTES: usize = 12;
const AUTH_TAG_BYTES: usize = 16;
const SALT_BYTES: usize = 32;
const X25519_OID: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("1.3.101.110");

#[derive(Debug, Clone)]
pub struct UnsealedBundle {
    pub envelope: Value,
    pub plaintext: Vec<u8>,
    pub plaintext_sha256: String,
    pub recipient_id: String,
    pub publisher_key_id: String,
}

pub fn is_sealed_bundle_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= SEALED_BUNDLE_MAGIC.len() && bytes[..SEALED_BUNDLE_MAGIC.len()] == SEALED_BUNDLE_MAGIC
}

fn ct_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn safe_eq(a: &str, b: &str) -> bool {
    ct_bytes_eq(a.as_bytes(), b.as_bytes())
}

fn assert_non_empty_string<'a>(
    obj: &'a Map<String, Value>,
    field: &str,
    max_len: usize,
) -> Result<&'a str, String> {
    let val = obj
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("Invalid {field}: expected string"))?;
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed != val || val.encode_utf16().count() > max_len {
        return Err(format!(
            "Invalid {field}: expected trimmed non-empty string (<= {max_len} chars)"
        ));
    }
    Ok(val)
}

fn is_valid_base64_chars(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let bytes = s.as_bytes();
    let pad_start = bytes.iter().position(|&b| b == b'=').unwrap_or(bytes.len());
    let pad_len = bytes.len() - pad_start;
    if pad_len > 2 {
        return false;
    }
    bytes[..pad_start]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        && bytes[pad_start..].iter().all(|&b| b == b'=')
}

fn decode_exact_base64(value: Option<&Value>, expected_bytes: usize, field: &str) -> Result<Vec<u8>, String> {
    let s = value
        .and_then(Value::as_str)
        .filter(|s| is_valid_base64_chars(s))
        .ok_or_else(|| format!("Invalid {field}: expected base64 string"))?;
    let bytes = BASE64
        .decode(s)
        .map_err(|e| format!("Invalid {field}: base64 decode failed: {e}"))?;
    if bytes.len() != expected_bytes {
        return Err(format!(
            "Invalid {field}: expected {expected_bytes} bytes, got {}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

fn normalize_kek(kek: &str) -> Result<[u8; 32], String> {
    let trimmed = kek.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let decoded = hex::decode(trimmed).map_err(|e| format!("Invalid hex KEK: {e}"))?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded);
        return Ok(out);
    }
    if is_valid_base64_chars(trimmed) {
        if let Ok(decoded) = BASE64.decode(trimmed) {
            if decoded.len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(&decoded);
                return Ok(out);
            }
        }
    }
    Err("Invalid KEK: expected 64-char hex string or base64 encoding 32 bytes".to_string())
}

fn encode_x25519_spki_der(pub_bytes: &[u8; 32]) -> Result<Vec<u8>, String> {
    let bit_str = der::asn1::BitStringRef::from_bytes(pub_bytes)
        .map_err(|e| format!("Failed encoding X25519 SPKI bit string: {e}"))?;
    let spki = spki::SubjectPublicKeyInfoRef {
        algorithm: spki::AlgorithmIdentifierRef {
            oid: X25519_OID,
            parameters: None,
        },
        subject_public_key: bit_str,
    };
    spki.to_der()
        .map_err(|e| format!("Failed encoding X25519 SPKI DER: {e}"))
}

fn parse_x25519_private_key_pem(pem: &str) -> Result<([u8; 32], String), String> {
    let (label, doc) = pkcs8::SecretDocument::from_pem(pem.trim())
        .map_err(|e| format!("Invalid X25519 PKCS#8 private key PEM: {e}"))?;
    if label != "PRIVATE KEY" {
        return Err(format!(
            "Unexpected PEM label for X25519 private key: {label}"
        ));
    }
    let pki = pkcs8::PrivateKeyInfo::try_from(doc.as_bytes())
        .map_err(|e| format!("Invalid PKCS#8 PrivateKeyInfo DER: {e}"))?;
    if pki.algorithm.oid != X25519_OID || pki.algorithm.parameters.is_some() {
        return Err(format!(
            "Recipient private key OID {} is not X25519",
            pki.algorithm.oid
        ));
    }
    let raw_octet = der::asn1::OctetStringRef::from_der(pki.private_key)
        .map_err(|e| format!("Invalid X25519 PKCS#8 private key octet string: {e}"))?;
    let raw_slice = raw_octet.as_bytes();
    if raw_slice.len() != 32 {
        return Err(format!(
            "Invalid X25519 private key length: {}",
            raw_slice.len()
        ));
    }
    let mut priv_bytes = [0u8; 32];
    priv_bytes.copy_from_slice(raw_slice);
    let pub_bytes = X25519_BASEPOINT.mul_clamped(priv_bytes).to_bytes();
    let spki_der = encode_x25519_spki_der(&pub_bytes)?;
    let fp = sha256_hex(&spki_der);
    Ok((priv_bytes, fp))
}

fn parse_x25519_public_key_pem(pem: &str) -> Result<([u8; 32], String), String> {
    let (label, doc) = spki::Document::from_pem(pem.trim())
        .map_err(|e| format!("Invalid X25519 SPKI public key PEM: {e}"))?;
    if label != "PUBLIC KEY" {
        return Err(format!(
            "Unexpected PEM label for X25519 public key: {label}"
        ));
    }
    let spki = spki::SubjectPublicKeyInfoRef::try_from(doc.as_bytes())
        .map_err(|e| format!("Invalid X25519 SPKI DER: {e}"))?;
    if spki.algorithm.oid != X25519_OID || spki.algorithm.parameters.is_some() {
        return Err(format!(
            "Ephemeral public key OID {} is not X25519",
            spki.algorithm.oid
        ));
    }
    if spki.subject_public_key.unused_bits() != 0 {
        return Err("Invalid X25519 SPKI bit string (non-zero unused bits)".to_string());
    }
    let raw = spki.subject_public_key.raw_bytes();
    if raw.len() != 32 {
        return Err(format!("Invalid X25519 public key length: {}", raw.len()));
    }
    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(raw);
    let spki_der = encode_x25519_spki_der(&pub_bytes)?;
    let fp = sha256_hex(&spki_der);
    Ok((pub_bytes, fp))
}

struct HkdfLen32;

impl KeyType for HkdfLen32 {
    fn len(&self) -> usize {
        DEK_BYTES
    }
}

fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; 32], String> {
    let salt_obj = Salt::new(HKDF_SHA256, salt);
    let prk = salt_obj.extract(ikm);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, HkdfLen32)
        .map_err(|_| "HKDF-SHA256 expand failed".to_string())?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| "HKDF-SHA256 fill failed".to_string())?;
    Ok(out)
}

fn aes_256_gcm_open(
    key_bytes: &[u8; 32],
    iv_bytes: &[u8],
    aad_bytes: &[u8],
    ciphertext: &[u8],
    auth_tag: &[u8],
) -> Result<Vec<u8>, String> {
    if iv_bytes.len() != IV_BYTES || auth_tag.len() != AUTH_TAG_BYTES {
        return Err("Invalid AES-256-GCM IV or authTag length".to_string());
    }
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| "Invalid AES-256-GCM key".to_string())?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(iv_bytes)
        .map_err(|_| "Invalid AES-256-GCM nonce".to_string())?;
    let mut in_out = Vec::with_capacity(ciphertext.len() + auth_tag.len());
    in_out.extend_from_slice(ciphertext);
    in_out.extend_from_slice(auth_tag);
    let plaintext = key
        .open_in_place(nonce, Aad::from(aad_bytes), &mut in_out)
        .map_err(|_| "Authenticated AES-256-GCM decryption failed".to_string())?;
    Ok(plaintext.to_vec())
}

fn build_bundle_aad(
    format: &str,
    product: &str,
    version: &str,
    customer: &str,
    tenant_id: &str,
    plaintext_sha256: &str,
) -> String {
    canonical_json(&json!({
        "format": format,
        "product": product,
        "version": version,
        "customer": customer,
        "tenantId": tenant_id,
        "plaintextSha256": plaintext_sha256,
    }))
}

#[allow(clippy::too_many_arguments)]
fn build_wrap_info(
    recipient_id: &str,
    algorithm: &str,
    ephemeral_pub_fp: Option<&str>,
    recipient_pub_fp: Option<&str>,
    product: &str,
    version: &str,
    customer: &str,
    tenant_id: &str,
) -> String {
    let mut map = Map::new();
    map.insert(
        "purpose".to_string(),
        Value::String("mdn-sealed-bundle-dek-wrap-v1".to_string()),
    );
    map.insert(
        "recipientId".to_string(),
        Value::String(recipient_id.to_string()),
    );
    map.insert(
        "algorithm".to_string(),
        Value::String(algorithm.to_string()),
    );
    if let Some(fp) = ephemeral_pub_fp {
        map.insert(
            "ephemeralPublicKeyFingerprint".to_string(),
            Value::String(fp.to_string()),
        );
    }
    if let Some(fp) = recipient_pub_fp {
        map.insert(
            "recipientPublicKeyFingerprint".to_string(),
            Value::String(fp.to_string()),
        );
    }
    map.insert("product".to_string(), Value::String(product.to_string()));
    map.insert("version".to_string(), Value::String(version.to_string()));
    map.insert("customer".to_string(), Value::String(customer.to_string()));
    map.insert("tenantId".to_string(), Value::String(tenant_id.to_string()));
    canonical_json(&Value::Object(map))
}

struct ParsedEnvelope<'a> {
    product: &'a str,
    version: &'a str,
    customer: &'a str,
    tenant_id: &'a str,
    plaintext_size: usize,
    plaintext_sha256: &'a str,
    cipher_iv: Vec<u8>,
    cipher_tag: Vec<u8>,
    ciphertext_sha256: &'a str,
    publisher_key_id: &'a str,
    sig_value_b64: &'a str,
    recipients: &'a [Value],
}

fn validate_envelope_schema<'a>(
    envelope: &'a Value,
    ciphertext_len: usize,
) -> Result<ParsedEnvelope<'a>, String> {
    let obj = envelope
        .as_object()
        .ok_or_else(|| "Sealed bundle envelope must be a JSON object".to_string())?;
    let format = obj.get("format").and_then(Value::as_str).unwrap_or("");
    if format != SEALED_BUNDLE_FORMAT {
        return Err(format!("Unsupported sealed bundle format: {format}"));
    }
    let _bundle_id = assert_non_empty_string(obj, "bundleId", 128)?;
    let product = assert_non_empty_string(obj, "product", 128)?;
    let version = assert_non_empty_string(obj, "version", 128)?;
    let customer = assert_non_empty_string(obj, "customer", 256)?;
    let tenant_id = assert_non_empty_string(obj, "tenantId", 128)?;
    let _content_type = assert_non_empty_string(obj, "contentType", 128)?;
    let publisher_key_id = assert_non_empty_string(obj, "publisherKeyId", 128)?;

    let created_at = obj
        .get("createdAt")
        .and_then(Value::as_str)
        .ok_or_else(|| "Invalid createdAt timestamp".to_string())?;
    parse_iso_millis(created_at).map_err(|_| "Invalid createdAt timestamp".to_string())?;

    let plaintext_size_u64 = obj
        .get("plaintextSize")
        .and_then(Value::as_u64)
        .ok_or_else(|| "Invalid plaintextSize".to_string())?;
    let plaintext_size = usize::try_from(plaintext_size_u64)
        .map_err(|_| "Invalid plaintextSize".to_string())?;

    let plaintext_sha256 = obj
        .get("plaintextSha256")
        .and_then(Value::as_str)
        .filter(|s| is_sha256_hex(s))
        .ok_or_else(|| "Invalid plaintextSha256".to_string())?;

    let cipher = obj
        .get("cipher")
        .and_then(Value::as_object)
        .ok_or_else(|| "Missing cipher metadata".to_string())?;
    if cipher.get("algorithm").and_then(Value::as_str) != Some("aes-256-gcm") {
        return Err(format!(
            "Unsupported cipher algorithm: {:?}",
            cipher.get("algorithm")
        ));
    }
    let cipher_iv = decode_exact_base64(cipher.get("iv"), IV_BYTES, "cipher.iv")?;
    let cipher_tag = decode_exact_base64(cipher.get("authTag"), AUTH_TAG_BYTES, "cipher.authTag")?;
    let expected_ct_size = cipher
        .get("ciphertextSize")
        .and_then(Value::as_u64)
        .ok_or_else(|| "Invalid cipher.ciphertextSize".to_string())?;
    if expected_ct_size != ciphertext_len as u64 {
        return Err(format!(
            "Ciphertext length mismatch: expected {expected_ct_size} bytes, got {ciphertext_len}"
        ));
    }
    let ciphertext_sha256 = cipher
        .get("ciphertextSha256")
        .and_then(Value::as_str)
        .filter(|s| is_sha256_hex(s))
        .ok_or_else(|| "Invalid cipher.ciphertextSha256".to_string())?;

    let recipients = obj
        .get("recipients")
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| {
            "Sealed bundle must contain at least one wrapped recipient entry".to_string()
        })?;
    let mut seen_recipients = BTreeSet::new();
    for r in recipients {
        let r_obj = r
            .as_object()
            .ok_or_else(|| "Recipient entry must be an object".to_string())?;
        let rid = assert_non_empty_string(r_obj, "recipientId", 128)?;
        if !seen_recipients.insert(rid.to_string()) {
            return Err(format!("Duplicate recipientId: {rid}"));
        }
        let alg = r_obj.get("algorithm").and_then(Value::as_str).unwrap_or("");
        if alg == RECIPIENT_ALG_X25519 {
            let eph_pem = r_obj
                .get("ephemeralPublicKeyPem")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty() && s.len() <= 4096)
                .ok_or_else(|| "Invalid recipients[].ephemeralPublicKeyPem".to_string())?;
            let _ = eph_pem;
            let fp = r_obj
                .get("recipientPublicKeyFingerprint")
                .and_then(Value::as_str)
                .filter(|s| is_sha256_hex(s))
                .ok_or_else(|| {
                    "Invalid recipients[].recipientPublicKeyFingerprint".to_string()
                })?;
            let _ = fp;
        } else if alg != RECIPIENT_ALG_KEK {
            return Err(format!("Unsupported recipient algorithm: {alg}"));
        }
        decode_exact_base64(r_obj.get("salt"), SALT_BYTES, "recipients[].salt")?;
        decode_exact_base64(r_obj.get("iv"), IV_BYTES, "recipients[].iv")?;
        decode_exact_base64(r_obj.get("wrappedDek"), DEK_BYTES, "recipients[].wrappedDek")?;
        decode_exact_base64(r_obj.get("authTag"), AUTH_TAG_BYTES, "recipients[].authTag")?;
    }

    let sig = obj
        .get("signature")
        .and_then(Value::as_object)
        .ok_or_else(|| "Sealed bundle is missing publisher signature".to_string())?;
    if sig.get("algorithm").and_then(Value::as_str) != Some("ed25519") {
        return Err(format!(
            "Unsupported signature algorithm: {:?}",
            sig.get("algorithm")
        ));
    }
    let sig_key_id = assert_non_empty_string(sig, "keyId", 128)?;
    if sig_key_id != publisher_key_id {
        return Err("signature.keyId does not match publisherKeyId".to_string());
    }
    decode_exact_base64(sig.get("value"), 64, "signature.value")?;
    let sig_value_b64 = sig
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| "Invalid signature.value".to_string())?;

    Ok(ParsedEnvelope {
        product,
        version,
        customer,
        tenant_id,
        plaintext_size,
        plaintext_sha256,
        cipher_iv,
        cipher_tag,
        ciphertext_sha256,
        publisher_key_id,
        sig_value_b64,
        recipients,
    })
}

fn unwrap_dek_x25519(
    parsed: &ParsedEnvelope<'_>,
    recipient_private_key_pem: &str,
    preferred_recipient_id: Option<&str>,
) -> Result<([u8; 32], String), String> {
    let (mut priv_bytes, derived_pub_fp) = parse_x25519_private_key_pem(recipient_private_key_pem)?;
    let mut chosen: Option<&Map<String, Value>> = None;
    for r in parsed.recipients {
        let Some(r_obj) = r.as_object() else {
            continue;
        };
        if r_obj.get("algorithm").and_then(Value::as_str) != Some(RECIPIENT_ALG_X25519) {
            continue;
        }
        if let Some(pref) = preferred_recipient_id {
            if r_obj.get("recipientId").and_then(Value::as_str) != Some(pref) {
                continue;
            }
        }
        if let Some(fp) = r_obj
            .get("recipientPublicKeyFingerprint")
            .and_then(Value::as_str)
        {
            if safe_eq(fp, &derived_pub_fp) {
                chosen = Some(r_obj);
                break;
            }
        }
    }
    let Some(entry) = chosen else {
        priv_bytes.fill(0);
        return Err(match preferred_recipient_id {
            Some(pref) => format!(
                "No X25519 recipient entry matching recipientId \"{pref}\" and provided private key"
            ),
            None => "Provided X25519 private key does not match any recipient in this sealed bundle"
                .to_string(),
        });
    };

    let recipient_id = entry
        .get("recipientId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let eph_pem = entry
        .get("ephemeralPublicKeyPem")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            priv_bytes.fill(0);
            "Missing ephemeralPublicKeyPem".to_string()
        })?;
    let (eph_pub_bytes, eph_pub_fp) = match parse_x25519_public_key_pem(eph_pem) {
        Ok(v) => v,
        Err(e) => {
            priv_bytes.fill(0);
            return Err(e);
        }
    };

    let salt = decode_exact_base64(entry.get("salt"), SALT_BYTES, "recipients[].salt")?;
    let wrap_iv = decode_exact_base64(entry.get("iv"), IV_BYTES, "recipients[].iv")?;
    let wrapped_dek =
        decode_exact_base64(entry.get("wrappedDek"), DEK_BYTES, "recipients[].wrappedDek")?;
    let wrap_tag = decode_exact_base64(entry.get("authTag"), AUTH_TAG_BYTES, "recipients[].authTag")?;

    let wrap_info = build_wrap_info(
        &recipient_id,
        RECIPIENT_ALG_X25519,
        Some(&eph_pub_fp),
        Some(&derived_pub_fp),
        parsed.product,
        parsed.version,
        parsed.customer,
        parsed.tenant_id,
    );

    let mut shared_secret = MontgomeryPoint(eph_pub_bytes)
        .mul_clamped(priv_bytes)
        .to_bytes();
    priv_bytes.fill(0);

    if shared_secret.iter().all(|&b| b == 0) {
        shared_secret.fill(0);
        return Err("Invalid X25519 shared secret (low-order point)".to_string());
    }

    let mut wrap_key = match hkdf_sha256_32(&shared_secret, &salt, wrap_info.as_bytes()) {
        Ok(k) => k,
        Err(e) => {
            shared_secret.fill(0);
            return Err(e);
        }
    };
    shared_secret.fill(0);

    let dek_vec = aes_256_gcm_open(
        &wrap_key,
        &wrap_iv,
        wrap_info.as_bytes(),
        &wrapped_dek,
        &wrap_tag,
    )
    .map_err(|e| format!("Failed to unwrap DEK for recipient \"{recipient_id}\": {e}"));
    wrap_key.fill(0);

    let mut dek_vec = dek_vec?;
    if dek_vec.len() != DEK_BYTES {
        dek_vec.fill(0);
        return Err("Unwrapped DEK has unexpected length".to_string());
    }
    let mut dek = [0u8; 32];
    dek.copy_from_slice(&dek_vec);
    dek_vec.fill(0);
    Ok((dek, recipient_id))
}

fn unwrap_dek_kek(
    parsed: &ParsedEnvelope<'_>,
    kek: &str,
    preferred_recipient_id: Option<&str>,
) -> Result<([u8; 32], String), String> {
    let mut kek_bytes = normalize_kek(kek)?;
    let candidates: Vec<&Map<String, Value>> = parsed
        .recipients
        .iter()
        .filter_map(Value::as_object)
        .filter(|r| {
            r.get("algorithm").and_then(Value::as_str) == Some(RECIPIENT_ALG_KEK)
                && preferred_recipient_id
                    .is_none_or(|pref| r.get("recipientId").and_then(Value::as_str) == Some(pref))
        })
        .collect();
    if candidates.is_empty() {
        kek_bytes.fill(0);
        return Err(match preferred_recipient_id {
            Some(pref) => format!("No KEK recipient entry matching recipientId \"{pref}\""),
            None => "Sealed bundle contains no KEK-wrapped recipient entries".to_string(),
        });
    }

    for entry in candidates {
        let recipient_id = entry
            .get("recipientId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let salt = decode_exact_base64(entry.get("salt"), SALT_BYTES, "recipients[].salt")?;
        let wrap_iv = decode_exact_base64(entry.get("iv"), IV_BYTES, "recipients[].iv")?;
        let wrapped_dek =
            decode_exact_base64(entry.get("wrappedDek"), DEK_BYTES, "recipients[].wrappedDek")?;
        let wrap_tag =
            decode_exact_base64(entry.get("authTag"), AUTH_TAG_BYTES, "recipients[].authTag")?;
        let wrap_info = build_wrap_info(
            &recipient_id,
            RECIPIENT_ALG_KEK,
            None,
            None,
            parsed.product,
            parsed.version,
            parsed.customer,
            parsed.tenant_id,
        );

        let Ok(mut wrap_key) = hkdf_sha256_32(&kek_bytes, &salt, wrap_info.as_bytes()) else {
            continue;
        };
        let unwrapped = aes_256_gcm_open(
            &wrap_key,
            &wrap_iv,
            wrap_info.as_bytes(),
            &wrapped_dek,
            &wrap_tag,
        );
        wrap_key.fill(0);
        if let Ok(mut dek_vec) = unwrapped {
            if dek_vec.len() == DEK_BYTES {
                let mut dek = [0u8; 32];
                dek.copy_from_slice(&dek_vec);
                dek_vec.fill(0);
                kek_bytes.fill(0);
                return Ok((dek, recipient_id));
            }
            dek_vec.fill(0);
        }
    }

    kek_bytes.fill(0);
    Err("Failed to unwrap DEK with provided KEK".to_string())
}

pub fn unseal_bundle_bytes(
    bytes: &[u8],
    publisher_keys: &PublisherKeys,
    decryption_private_key_pem: Option<&str>,
    decryption_kek: Option<&str>,
    preferred_recipient_id: Option<&str>,
    expected_customer: Option<&str>,
    expected_product: Option<&str>,
) -> Result<UnsealedBundle, String> {
    let min_header_len = SEALED_BUNDLE_MAGIC.len() + 4;
    if bytes.len() < min_header_len {
        return Err("Sealed bundle is truncated".to_string());
    }
    if !ct_bytes_eq(&bytes[..SEALED_BUNDLE_MAGIC.len()], &SEALED_BUNDLE_MAGIC) {
        return Err("Invalid sealed bundle magic header".to_string());
    }
    let env_len = u32::from_be_bytes([
        bytes[SEALED_BUNDLE_MAGIC.len()],
        bytes[SEALED_BUNDLE_MAGIC.len() + 1],
        bytes[SEALED_BUNDLE_MAGIC.len() + 2],
        bytes[SEALED_BUNDLE_MAGIC.len() + 3],
    ]) as usize;
    if env_len == 0
        || env_len > MAX_ENVELOPE_BYTES
        || min_header_len.saturating_add(env_len) > bytes.len()
    {
        return Err("Invalid sealed bundle envelope length".to_string());
    }

    let env_slice = &bytes[min_header_len..min_header_len + env_len];
    let envelope: Value = serde_json::from_slice(env_slice)
        .map_err(|e| format!("Malformed sealed bundle envelope JSON: {e}"))?;
    let ciphertext = &bytes[min_header_len + env_len..];

    let parsed = validate_envelope_schema(&envelope, ciphertext.len())?;

    let pub_pem = publisher_keys
        .resolve_key_checked(parsed.publisher_key_id)
        .map_err(|reason| format!("Publisher key resolution failed ({reason})"))?;

    let mut header_map = envelope
        .as_object()
        .cloned()
        .ok_or_else(|| "Sealed bundle envelope must be a JSON object".to_string())?;
    header_map.remove("signature");
    let canonical_header = canonical_json(&Value::Object(header_map));
    let sig_ok = verify_ed25519_base64(canonical_header.as_bytes(), parsed.sig_value_b64, pub_pem)?;
    if !sig_ok {
        return Err("Publisher Ed25519 signature verification failed".to_string());
    }

    let actual_ct_sha = sha256_hex(ciphertext);
    if !safe_eq(&actual_ct_sha, parsed.ciphertext_sha256) {
        return Err(format!(
            "Ciphertext SHA-256 mismatch: expected {}, got {actual_ct_sha}",
            parsed.ciphertext_sha256
        ));
    }

    if let Some(exp_cust) = expected_customer {
        if !safe_eq(parsed.customer, exp_cust) {
            return Err(format!(
                "Bundle customer mismatch: expected {exp_cust}, got {}",
                parsed.customer
            ));
        }
    }
    if let Some(exp_prod) = expected_product {
        if !safe_eq(parsed.product, exp_prod) {
            return Err(format!(
                "Bundle product mismatch: expected {exp_prod}, got {}",
                parsed.product
            ));
        }
    }

    let (mut dek, recipient_id) = match (decryption_private_key_pem, decryption_kek) {
        (Some(priv_pem), Some(kek)) => {
            match unwrap_dek_x25519(&parsed, priv_pem, preferred_recipient_id) {
                Ok(v) => v,
                Err(x_err) => unwrap_dek_kek(&parsed, kek, preferred_recipient_id)
                    .map_err(|_| x_err)?,
            }
        }
        (Some(priv_pem), None) => unwrap_dek_x25519(&parsed, priv_pem, preferred_recipient_id)?,
        (None, Some(kek)) => unwrap_dek_kek(&parsed, kek, preferred_recipient_id)?,
        (None, None) => {
            return Err(
                "Refusing sealed bundle: decryptionPrivateKeyPem (X25519) or decryptionKek is required"
                    .to_string(),
            );
        }
    };

    let aad = build_bundle_aad(
        SEALED_BUNDLE_FORMAT,
        parsed.product,
        parsed.version,
        parsed.customer,
        parsed.tenant_id,
        parsed.plaintext_sha256,
    );
    let plaintext_res = aes_256_gcm_open(
        &dek,
        &parsed.cipher_iv,
        aad.as_bytes(),
        ciphertext,
        &parsed.cipher_tag,
    );
    dek.fill(0);
    let plaintext = plaintext_res?;

    if plaintext.len() != parsed.plaintext_size {
        return Err(format!(
            "Decrypted plaintext size mismatch: expected {}, got {}",
            parsed.plaintext_size,
            plaintext.len()
        ));
    }
    let actual_pt_sha = sha256_hex(&plaintext);
    if !safe_eq(&actual_pt_sha, parsed.plaintext_sha256) {
        return Err(format!(
            "Decrypted plaintext SHA-256 mismatch: expected {}, got {actual_pt_sha}",
            parsed.plaintext_sha256
        ));
    }

    Ok(UnsealedBundle {
        plaintext_sha256: parsed.plaintext_sha256.to_string(),
        publisher_key_id: parsed.publisher_key_id.to_string(),
        envelope,
        plaintext,
        recipient_id,
    })
}

#[derive(Clone)]
pub struct DecryptedSecretItem {
    pub name: String,
    pub version: Option<u64>,
    pub digest: String,
    pub value: String,
    pub env_var: Option<String>,
    pub mount_path: Option<String>,
}

impl fmt::Debug for DecryptedSecretItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedSecretItem")
            .field("name", &self.name)
            .field("version", &self.version)
            .field("digest", &self.digest)
            .field("value", &"[REDACTED]")
            .field("env_var", &self.env_var)
            .field("mount_path", &self.mount_path)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct DecryptedSecretsPayload {
    pub installation_id: String,
    pub entity_id: String,
    pub recipient_id: String,
    pub algorithm: String,
    pub plaintext_sha256: String,
    pub secrets: Vec<DecryptedSecretItem>,
    pub secret_digests: BTreeMap<String, String>,
}

pub fn derive_x25519_public_key_pem(private_key_pem: &str) -> Result<String, String> {
    let (mut priv_bytes, _fp) = parse_x25519_private_key_pem(private_key_pem)?;
    let pub_bytes = X25519_BASEPOINT.mul_clamped(priv_bytes).to_bytes();
    priv_bytes.fill(0);
    let spki_der = encode_x25519_spki_der(&pub_bytes)?;
    let doc = spki::Document::try_from(spki_der.as_slice())
        .map_err(|e| format!("Failed creating X25519 SPKI document: {e}"))?;
    doc.to_pem("PUBLIC KEY", der::pem::LineEnding::LF)
        .map_err(|e| format!("Failed encoding X25519 SPKI PEM: {e}"))
}

fn build_secret_cipher_aad(
    installation_id: &str,
    entity_id: &str,
    plaintext_sha256: &str,
) -> String {
    canonical_json(&json!({
        "format": SECRET_ENVELOPE_FORMAT,
        "installationId": installation_id,
        "entityId": entity_id,
        "plaintextSha256": plaintext_sha256,
    }))
}

fn build_secret_wrap_info(
    recipient_id: &str,
    algorithm: &str,
    ephemeral_pub_fp: Option<&str>,
    recipient_pub_fp: Option<&str>,
    installation_id: &str,
    entity_id: &str,
) -> String {
    let mut map = Map::new();
    map.insert(
        "purpose".to_string(),
        Value::String(SECRET_DEK_WRAP_PURPOSE.to_string()),
    );
    map.insert(
        "recipientId".to_string(),
        Value::String(recipient_id.to_string()),
    );
    map.insert(
        "algorithm".to_string(),
        Value::String(algorithm.to_string()),
    );
    if let Some(fp) = ephemeral_pub_fp {
        map.insert(
            "ephemeralPublicKeyFingerprint".to_string(),
            Value::String(fp.to_string()),
        );
    }
    if let Some(fp) = recipient_pub_fp {
        map.insert(
            "recipientPublicKeyFingerprint".to_string(),
            Value::String(fp.to_string()),
        );
    }
    map.insert(
        "installationId".to_string(),
        Value::String(installation_id.to_string()),
    );
    map.insert("entityId".to_string(), Value::String(entity_id.to_string()));
    canonical_json(&Value::Object(map))
}

fn decode_base64_field(value: Option<&Value>, field: &str) -> Result<Vec<u8>, String> {
    let s = value
        .and_then(Value::as_str)
        .ok_or_else(|| format!("Invalid {field}: expected base64 string"))?;
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if !is_valid_base64_chars(s) {
        return Err(format!("Invalid {field}: expected base64 string"));
    }
    BASE64
        .decode(s)
        .map_err(|e| format!("Invalid {field}: base64 decode failed: {e}"))
}

pub fn decrypt_secret_envelope(
    envelope_val: &Value,
    expected_installation_id: &str,
    expected_entity_id: &str,
    decryption_private_key_pem: Option<&str>,
    decryption_kek: Option<&str>,
    expected_secret_digests: Option<&BTreeMap<String, String>>,
) -> Result<DecryptedSecretsPayload, String> {
    let priv_pem_opt = decryption_private_key_pem
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let kek_opt = decryption_kek.map(str::trim).filter(|s| !s.is_empty());
    if priv_pem_opt.is_none() && kek_opt.is_none() {
        return Err(
            "Refusing secret envelope: decryptionPrivateKeyPem (X25519) or decryptionKek is required"
                .to_string(),
        );
    }

    let obj = envelope_val
        .as_object()
        .ok_or_else(|| "Secret envelope must be a JSON object".to_string())?;
    let format = obj.get("format").and_then(Value::as_str).unwrap_or("");
    if format != SECRET_ENVELOPE_FORMAT {
        return Err(format!("Unsupported secret envelope format: {format}"));
    }

    let installation_id = assert_non_empty_string(obj, "installationId", 128)?;
    if !safe_eq(installation_id, expected_installation_id) {
        return Err(format!(
            "Secret envelope installationId mismatch: expected {expected_installation_id}, got {installation_id}"
        ));
    }
    let entity_id = assert_non_empty_string(obj, "entityId", 128)?;
    if !safe_eq(entity_id, expected_entity_id) {
        return Err(format!(
            "Secret envelope entityId mismatch: expected {expected_entity_id}, got {entity_id}"
        ));
    }

    if let Some(created_at_val) = obj.get("createdAt").filter(|v| !v.is_null()) {
        let created_at = created_at_val
            .as_str()
            .ok_or_else(|| "Invalid secret envelope createdAt timestamp".to_string())?;
        parse_iso_millis(created_at)
            .map_err(|_| "Invalid secret envelope createdAt timestamp".to_string())?;
    }

    let plaintext_sha256 = obj
        .get("plaintextSha256")
        .and_then(Value::as_str)
        .filter(|s| is_sha256_hex(s))
        .ok_or_else(|| "Invalid secret envelope plaintextSha256".to_string())?;

    let cipher = obj
        .get("cipher")
        .and_then(Value::as_object)
        .ok_or_else(|| "Secret envelope missing cipher metadata".to_string())?;
    if cipher.get("algorithm").and_then(Value::as_str) != Some("aes-256-gcm") {
        return Err(format!(
            "Unsupported secret envelope cipher algorithm: {:?}",
            cipher.get("algorithm")
        ));
    }
    let cipher_iv = decode_exact_base64(cipher.get("iv"), IV_BYTES, "cipher.iv")?;
    let cipher_tag = decode_exact_base64(cipher.get("authTag"), AUTH_TAG_BYTES, "cipher.authTag")?;
    let ciphertext = decode_base64_field(cipher.get("ciphertext"), "cipher.ciphertext")?;

    let recipient = obj
        .get("recipient")
        .and_then(Value::as_object)
        .ok_or_else(|| "Secret envelope missing recipient metadata".to_string())?;
    let recipient_id = assert_non_empty_string(recipient, "recipientId", 128)?;
    let algorithm = recipient
        .get("algorithm")
        .and_then(Value::as_str)
        .unwrap_or("");
    let salt = decode_exact_base64(recipient.get("salt"), SALT_BYTES, "recipient.salt")?;
    let wrap_iv = decode_exact_base64(recipient.get("iv"), IV_BYTES, "recipient.iv")?;
    let wrapped_dek =
        decode_exact_base64(recipient.get("wrappedDek"), DEK_BYTES, "recipient.wrappedDek")?;
    let wrap_tag =
        decode_exact_base64(recipient.get("authTag"), AUTH_TAG_BYTES, "recipient.authTag")?;

    let mut dek = match algorithm {
        RECIPIENT_ALG_X25519 => {
            let priv_pem = priv_pem_opt.ok_or_else(|| {
                "Secret envelope requires X25519 decryptionPrivateKeyPem (none configured)"
                    .to_string()
            })?;
            let eph_pem = recipient
                .get("ephemeralPublicKeyPem")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty() && s.len() <= 4096)
                .ok_or_else(|| "Invalid recipient.ephemeralPublicKeyPem".to_string())?;
            let rec_pub_fp = recipient
                .get("recipientPublicKeyFingerprint")
                .and_then(Value::as_str)
                .filter(|s| is_sha256_hex(s))
                .ok_or_else(|| "Invalid recipient.recipientPublicKeyFingerprint".to_string())?;

            let (mut priv_bytes, derived_pub_fp) = parse_x25519_private_key_pem(priv_pem)?;
            if !safe_eq(rec_pub_fp, &derived_pub_fp) {
                priv_bytes.fill(0);
                return Err(format!(
                    "Secret envelope recipientPublicKeyFingerprint mismatch for recipient \"{recipient_id}\""
                ));
            }
            let (eph_pub_bytes, eph_pub_fp) = match parse_x25519_public_key_pem(eph_pem) {
                Ok(v) => v,
                Err(e) => {
                    priv_bytes.fill(0);
                    return Err(e);
                }
            };
            if let Some(claimed_eph_fp) = recipient
                .get("ephemeralPublicKeyFingerprint")
                .filter(|v| !v.is_null())
            {
                let claimed = claimed_eph_fp
                    .as_str()
                    .filter(|s| is_sha256_hex(s))
                    .ok_or_else(|| {
                        priv_bytes.fill(0);
                        "Invalid recipient.ephemeralPublicKeyFingerprint".to_string()
                    })?;
                if !safe_eq(claimed, &eph_pub_fp) {
                    priv_bytes.fill(0);
                    return Err(
                        "Secret envelope ephemeralPublicKeyFingerprint does not match ephemeralPublicKeyPem"
                            .to_string(),
                    );
                }
            }

            let wrap_info = build_secret_wrap_info(
                recipient_id,
                RECIPIENT_ALG_X25519,
                Some(&eph_pub_fp),
                Some(&derived_pub_fp),
                installation_id,
                entity_id,
            );
            let mut shared_secret = MontgomeryPoint(eph_pub_bytes)
                .mul_clamped(priv_bytes)
                .to_bytes();
            priv_bytes.fill(0);
            if shared_secret.iter().all(|&b| b == 0) {
                shared_secret.fill(0);
                return Err("Invalid X25519 shared secret (low-order point)".to_string());
            }
            let mut wrap_key = match hkdf_sha256_32(&shared_secret, &salt, wrap_info.as_bytes()) {
                Ok(k) => k,
                Err(e) => {
                    shared_secret.fill(0);
                    return Err(e);
                }
            };
            shared_secret.fill(0);
            let unwrapped_res = aes_256_gcm_open(
                &wrap_key,
                &wrap_iv,
                wrap_info.as_bytes(),
                &wrapped_dek,
                &wrap_tag,
            )
            .map_err(|e| format!("Failed to unwrap secret DEK for \"{recipient_id}\": {e}"));
            wrap_key.fill(0);
            let mut dek_vec = unwrapped_res?;
            if dek_vec.len() != DEK_BYTES {
                dek_vec.fill(0);
                return Err("Unwrapped secret DEK has unexpected length".to_string());
            }
            let mut dek_arr = [0u8; 32];
            dek_arr.copy_from_slice(&dek_vec);
            dek_vec.fill(0);
            dek_arr
        }
        RECIPIENT_ALG_KEK => {
            let kek = kek_opt.ok_or_else(|| {
                "Secret envelope requires decryptionKek (none configured)".to_string()
            })?;
            let mut kek_bytes = normalize_kek(kek)?;
            let wrap_info = build_secret_wrap_info(
                recipient_id,
                RECIPIENT_ALG_KEK,
                None,
                None,
                installation_id,
                entity_id,
            );
            let mut wrap_key = match hkdf_sha256_32(&kek_bytes, &salt, wrap_info.as_bytes()) {
                Ok(k) => k,
                Err(e) => {
                    kek_bytes.fill(0);
                    return Err(e);
                }
            };
            kek_bytes.fill(0);
            let unwrapped_res = aes_256_gcm_open(
                &wrap_key,
                &wrap_iv,
                wrap_info.as_bytes(),
                &wrapped_dek,
                &wrap_tag,
            )
            .map_err(|e| format!("Failed to unwrap secret DEK with KEK: {e}"));
            wrap_key.fill(0);
            let mut dek_vec = unwrapped_res?;
            if dek_vec.len() != DEK_BYTES {
                dek_vec.fill(0);
                return Err("Unwrapped secret DEK has unexpected length".to_string());
            }
            let mut dek_arr = [0u8; 32];
            dek_arr.copy_from_slice(&dek_vec);
            dek_vec.fill(0);
            dek_arr
        }
        other => {
            return Err(format!(
                "Unsupported secret envelope recipient algorithm: {other}"
            ));
        }
    };

    let cipher_aad = build_secret_cipher_aad(installation_id, entity_id, plaintext_sha256);
    let plaintext_res = aes_256_gcm_open(
        &dek,
        &cipher_iv,
        cipher_aad.as_bytes(),
        &ciphertext,
        &cipher_tag,
    );
    dek.fill(0);
    let mut plaintext_bytes = plaintext_res?;

    let actual_pt_sha = sha256_hex(&plaintext_bytes);
    if !safe_eq(&actual_pt_sha, plaintext_sha256) {
        plaintext_bytes.fill(0);
        return Err(format!(
            "Decrypted secret payload SHA-256 mismatch: expected {plaintext_sha256}, got {actual_pt_sha}"
        ));
    }

    let parsed_res: Result<Value, String> = serde_json::from_slice(&plaintext_bytes)
        .map_err(|e| format!("Malformed decrypted secret payload JSON: {e}"));
    plaintext_bytes.fill(0);
    let parsed_val = parsed_res?;

    let pt_obj = parsed_val
        .as_object()
        .ok_or_else(|| "Decrypted secret payload must be a JSON object".to_string())?;
    let pt_format = pt_obj.get("format").and_then(Value::as_str).unwrap_or("");
    if pt_format != SECRET_PLAINTEXT_FORMAT {
        return Err(format!(
            "Unsupported decrypted secret payload format: {pt_format}"
        ));
    }
    let pt_inst = assert_non_empty_string(pt_obj, "installationId", 128)?;
    if !safe_eq(pt_inst, expected_installation_id) {
        return Err(format!(
            "Decrypted secret payload installationId mismatch: expected {expected_installation_id}, got {pt_inst}"
        ));
    }
    let pt_ent = assert_non_empty_string(pt_obj, "entityId", 128)?;
    if !safe_eq(pt_ent, expected_entity_id) {
        return Err(format!(
            "Decrypted secret payload entityId mismatch: expected {expected_entity_id}, got {pt_ent}"
        ));
    }

    let raw_secrets = pt_obj
        .get("secrets")
        .and_then(Value::as_array)
        .ok_or_else(|| "Decrypted secret payload missing secrets array".to_string())?;

    let mut secrets = Vec::with_capacity(raw_secrets.len());
    let mut secret_digests = BTreeMap::new();
    for entry in raw_secrets {
        let s_obj = entry
            .as_object()
            .ok_or_else(|| "Secret entry must be a JSON object".to_string())?;
        let name = assert_non_empty_string(s_obj, "name", 128)?;
        if secret_digests.contains_key(name) {
            return Err(format!("Duplicate secret name in decrypted payload: {name}"));
        }
        let version = match s_obj.get("version") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_u64()
                    .ok_or_else(|| format!("Invalid version for secret \"{name}\""))?,
            ),
        };
        let digest = s_obj
            .get("digest")
            .and_then(Value::as_str)
            .filter(|s| is_sha256_hex(s))
            .ok_or_else(|| format!("Invalid digest for secret \"{name}\""))?;
        let value = s_obj
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("Missing string value for secret \"{name}\""))?;

        let actual_digest = sha256_hex(value.as_bytes());
        if !safe_eq(&actual_digest, digest) {
            return Err(format!(
                "Decrypted secret \"{name}\" digest mismatch: expected {digest}, got {actual_digest}"
            ));
        }

        let env_var = match s_obj.get("envVar") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| format!("Invalid envVar for secret \"{name}\""))?
                    .to_string(),
            ),
        };
        let mount_path = match s_obj.get("mountPath") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| format!("Invalid mountPath for secret \"{name}\""))?
                    .to_string(),
            ),
        };

        secret_digests.insert(name.to_string(), digest.to_string());
        secrets.push(DecryptedSecretItem {
            name: name.to_string(),
            version,
            digest: digest.to_string(),
            value: value.to_string(),
            env_var,
            mount_path,
        });
    }

    if let Some(expected_map) = expected_secret_digests {
        for (exp_name, exp_digest) in expected_map {
            let Some(actual_digest) = secret_digests.get(exp_name) else {
                return Err(format!(
                    "Missing expected secret \"{exp_name}\" in decrypted secret envelope"
                ));
            };
            if !safe_eq(actual_digest, exp_digest) {
                return Err(format!(
                    "Expected digest mismatch for secret \"{exp_name}\": expected {exp_digest}, got {actual_digest}"
                ));
            }
        }
    }

    Ok(DecryptedSecretsPayload {
        installation_id: installation_id.to_string(),
        entity_id: entity_id.to_string(),
        recipient_id: recipient_id.to_string(),
        algorithm: algorithm.to_string(),
        plaintext_sha256: plaintext_sha256.to_string(),
        secrets,
        secret_digests,
    })
}
