#!/usr/bin/env node
// Offline Ed25519 Commercial License System (`mdn-license-v1`).
// Pure `node:crypto` implementation with zero third-party cryptographic dependencies.
// Supports canonical JSON signing, multi-key public keyrings & key rotation,
// fail-closed verification, host/cluster binding, grace periods, read-only degradation
// signaling, and entitlement evaluation.
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomUUID,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { hostname as osHostname, networkInterfaces } from 'node:os';
import { canonicalJson } from './fleet-report.mjs';

export const LICENSE_FORMAT = 'mdn-license-v1';
export const HOST_FINGERPRINT_FORMAT = 'mdn-host-fingerprint-v1';
export const VALID_EDITIONS = Object.freeze(['commercial', 'enterprise', 'trial']);
export const VALID_BINDING_MODES = Object.freeze(['strict', 'advisory', 'unbound']);

const EDITION_SET = new Set(VALID_EDITIONS);
const BINDING_MODE_SET = new Set(VALID_BINDING_MODES);
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const BASE64_REGEX = /^[A-Za-z0-9+/]+={0,2}$/;

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertNonEmptyString(value, field, maxLength = 256) {
  if (typeof value !== 'string') {
    throw new Error(`Invalid license ${field}: expected string`);
  }
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > maxLength) {
    throw new Error(`Invalid license ${field}: expected non-empty string (<= ${maxLength} chars)`);
  }
  if (trimmed !== value) {
    throw new Error(`Invalid license ${field}: leading or trailing whitespace is not allowed`);
  }
  return value;
}

function parseIsoTimestamp(value, field) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error(`Invalid license ${field}: expected ISO-8601 timestamp string`);
  }
  const ms = Date.parse(value);
  if (Number.isNaN(ms)) {
    throw new Error(`Invalid license ${field}: unparseable ISO-8601 timestamp`);
  }
  return ms;
}

function validateEntitlements(entitlements) {
  if (!isPlainObject(entitlements)) {
    throw new Error('Invalid license entitlements: expected plain JSON object');
  }
  const clean = {};
  for (const key of Object.keys(entitlements)) {
    if (FORBIDDEN_KEYS.has(key) || !key.trim() || key.length > 128) {
      throw new Error(`Invalid entitlement key: ${key}`);
    }
    const val = entitlements[key];
    if (typeof val === 'boolean') {
      clean[key] = val;
    } else if (typeof val === 'number') {
      if (!Number.isFinite(val) || val < 0) {
        throw new Error(`Invalid numeric entitlement "${key}": expected finite number >= 0`);
      }
      clean[key] = val;
    } else if (typeof val === 'string') {
      if (val.length > 256) {
        throw new Error(`Invalid string entitlement "${key}": exceeds 256 chars`);
      }
      clean[key] = val;
    } else if (Array.isArray(val) && val.every(item => typeof item === 'string' && item.length <= 256)) {
      clean[key] = [...val];
    } else {
      throw new Error(`Invalid entitlement value for "${key}": expected boolean, non-negative number, string, or string[]`);
    }
  }
  return clean;
}

function validateBinding(binding) {
  if (!isPlainObject(binding)) {
    throw new Error('Invalid license binding: expected plain JSON object');
  }
  if (!BINDING_MODE_SET.has(binding.mode)) {
    throw new Error(`Invalid license binding.mode: expected one of ${VALID_BINDING_MODES.join(', ')}`);
  }
  const clean = { mode: binding.mode };
  if (binding.machineFingerprint !== undefined && binding.machineFingerprint !== null) {
    clean.machineFingerprint = assertNonEmptyString(binding.machineFingerprint, 'binding.machineFingerprint', 256);
  }
  if (binding.clusterUid !== undefined && binding.clusterUid !== null) {
    clean.clusterUid = assertNonEmptyString(binding.clusterUid, 'binding.clusterUid', 256);
  }
  if (clean.mode === 'strict' && !clean.machineFingerprint && !clean.clusterUid) {
    throw new Error('Invalid license binding: strict mode requires machineFingerprint and/or clusterUid');
  }
  return clean;
}

function safeStringEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const hashA = createHash('sha256').update(a, 'utf8').digest();
  const hashB = createHash('sha256').update(b, 'utf8').digest();
  return timingSafeEqual(hashA, hashB) && a.length === b.length;
}

function decodeEd25519Signature(sig) {
  if (typeof sig !== 'string' || !sig || sig.length > 256 || !BASE64_REGEX.test(sig)) {
    return null;
  }
  const bytes = Buffer.from(sig, 'base64');
  if (bytes.length !== 64) return null;
  return bytes;
}

/**
 * Generates an Ed25519 key pair suitable for issuing and verifying `mdn-license-v1` licenses.
 */
export function generateLicenseKeyPair(keyId = `license-${new Date().toISOString().slice(0, 10)}`) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicKeyFingerprint = createHash('sha256')
    .update(publicKey.export({ type: 'spki', format: 'der' }))
    .digest('hex');
  return {
    keyId,
    algorithm: 'ed25519',
    publicKeyPem,
    privateKeyPem,
    publicKeyFingerprint,
  };
}

/**
 * Returns the canonical signed payload of a license (everything except `signature`).
 */
export function licensePayload(license) {
  const { signature: _sig, ...payload } = license;
  return payload;
}

/**
 * Validates the `mdn-license-v1` schema (with or without `signature`).
 */
export function validateLicenseSchema(raw, { requireSignature = false } = {}) {
  if (!isPlainObject(raw)) {
    throw new Error('License must be a JSON object');
  }
  if (raw.format !== LICENSE_FORMAT) {
    throw new Error(`Unsupported license format: ${String(raw.format)}`);
  }
  const licenseId = assertNonEmptyString(raw.licenseId, 'licenseId', 128);
  const customer = assertNonEmptyString(raw.customer, 'customer', 256);
  const tenantId = assertNonEmptyString(raw.tenantId, 'tenantId', 128);
  const product = assertNonEmptyString(raw.product, 'product', 128);
  if (!EDITION_SET.has(raw.edition)) {
    throw new Error(`Invalid license edition: expected one of ${VALID_EDITIONS.join(', ')}`);
  }
  parseIsoTimestamp(raw.issuedAt, 'issuedAt');
  const notBeforeMs = parseIsoTimestamp(raw.notBefore, 'notBefore');
  const expiresAtMs = parseIsoTimestamp(raw.expiresAt, 'expiresAt');
  if (expiresAtMs <= notBeforeMs) {
    throw new Error('Invalid license validity window: expiresAt must be strictly after notBefore');
  }
  const gracePeriodHours = raw.gracePeriodHours ?? 0;
  if (typeof gracePeriodHours !== 'number' || !Number.isFinite(gracePeriodHours) || gracePeriodHours < 0 || gracePeriodHours > 8760) {
    throw new Error('Invalid license gracePeriodHours: expected finite number between 0 and 8760');
  }
  const entitlements = validateEntitlements(raw.entitlements ?? {});
  const binding = validateBinding(raw.binding ?? { mode: 'unbound' });
  const keyId = assertNonEmptyString(raw.keyId, 'keyId', 128);

  if (requireSignature) {
    if (typeof raw.signature !== 'string' || !raw.signature.trim()) {
      throw new Error('Missing license signature');
    }
  } else if (raw.signature !== undefined && raw.signature !== null && typeof raw.signature !== 'string') {
    throw new Error('Invalid license signature: expected base64 string');
  }

  return {
    format: LICENSE_FORMAT,
    licenseId,
    customer,
    tenantId,
    product,
    edition: raw.edition,
    issuedAt: raw.issuedAt,
    notBefore: raw.notBefore,
    expiresAt: raw.expiresAt,
    gracePeriodHours,
    entitlements,
    binding,
    keyId,
    ...(raw.signature !== undefined ? { signature: raw.signature } : {}),
  };
}

/**
 * Issues and signs an offline Ed25519 commercial license (`mdn-license-v1`).
 */
export function issueLicense(spec, privateKeyPem, keyIdOrOptions = null) {
  if (!isPlainObject(spec)) {
    throw new Error('issueLicense requires a license specification object');
  }
  if (typeof privateKeyPem !== 'string' || !privateKeyPem.trim()) {
    throw new Error('issueLicense requires an Ed25519 private key PEM');
  }
  const keyObj = createPrivateKey(privateKeyPem);
  if (keyObj.asymmetricKeyType !== 'ed25519') {
    throw new Error(`Unsupported signing key type "${keyObj.asymmetricKeyType}": expected ed25519`);
  }

  const overrideKeyId = typeof keyIdOrOptions === 'string'
    ? keyIdOrOptions
    : (keyIdOrOptions && typeof keyIdOrOptions === 'object' ? keyIdOrOptions.keyId : null);
  const nowIso = new Date().toISOString();
  const issuedAt = spec.issuedAt ?? nowIso;
  const notBefore = spec.notBefore ?? issuedAt;
  const keyId = overrideKeyId ?? spec.keyId ?? 'license-default';

  const unsigned = validateLicenseSchema({
    format: LICENSE_FORMAT,
    licenseId: spec.licenseId ?? randomUUID(),
    customer: spec.customer,
    tenantId: spec.tenantId,
    product: spec.product ?? 'mdn-platform',
    edition: spec.edition ?? 'commercial',
    issuedAt,
    notBefore,
    expiresAt: spec.expiresAt,
    gracePeriodHours: spec.gracePeriodHours ?? 0,
    entitlements: spec.entitlements ?? {},
    binding: spec.binding ?? { mode: 'unbound' },
    keyId,
  }, { requireSignature: false });

  const canonicalBytes = Buffer.from(canonicalJson(unsigned), 'utf8');
  const signature = cryptoSign(null, canonicalBytes, keyObj).toString('base64');

  return {
    ...unsigned,
    signature,
  };
}

function readSystemMachineId() {
  for (const candidate of ['/etc/machine-id', '/var/lib/dbus/machine-id']) {
    try {
      if (existsSync(candidate)) {
        const val = readFileSync(candidate, 'utf8').trim();
        if (val) return val;
      }
    } catch {
      // Ignore unreadable system paths.
    }
  }
  if (process.platform === 'darwin') {
    try {
      const out = execFileSync('ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice'], {
        encoding: 'utf8',
        timeout: 1500,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      const match = out.match(/"IOPlatformUUID"\s*=\s*"([^"]+)"/);
      if (match && match[1]) return match[1].trim();
    } catch {
      // Fall back cleanly if ioreg is unavailable.
    }
  }
  return null;
}

function readSystemMacAddresses() {
  const macs = new Set();
  try {
    const ifaces = networkInterfaces();
    for (const entries of Object.values(ifaces)) {
      if (!Array.isArray(entries)) continue;
      for (const entry of entries) {
        if (!entry || entry.internal) continue;
        const mac = typeof entry.mac === 'string' ? entry.mac.trim().toLowerCase() : '';
        if (mac && mac !== '00:00:00:00:00:00') {
          macs.add(mac);
        }
      }
    }
  } catch {
    // Ignore restricted network interface enumeration.
  }
  return [...macs].sort();
}

/**
 * Collects the normalized host signals hashed by `computeHostFingerprint`.
 */
export function collectHostFingerprintSignals(overrides = {}) {
  const machineId = Object.prototype.hasOwnProperty.call(overrides, 'machineId')
    ? (overrides.machineId ?? null)
    : readSystemMachineId();
  const host = Object.prototype.hasOwnProperty.call(overrides, 'hostname')
    ? String(overrides.hostname ?? '')
    : osHostname();
  const platform = Object.prototype.hasOwnProperty.call(overrides, 'platform')
    ? String(overrides.platform ?? '')
    : process.platform;
  const arch = Object.prototype.hasOwnProperty.call(overrides, 'arch')
    ? String(overrides.arch ?? '')
    : process.arch;
  const macAddresses = Object.prototype.hasOwnProperty.call(overrides, 'macAddresses')
    ? [...new Set((overrides.macAddresses ?? []).map(m => String(m).trim().toLowerCase()).filter(Boolean))].sort()
    : readSystemMacAddresses();

  return {
    format: HOST_FINGERPRINT_FORMAT,
    machineId,
    hostname: host,
    platform,
    arch,
    macAddresses,
  };
}

/**
 * Computes a deterministic SHA-256 hex host fingerprint for license binding.
 */
export function computeHostFingerprint(overrides = {}) {
  const signals = collectHostFingerprintSignals(overrides);
  return createHash('sha256').update(canonicalJson(signals), 'utf8').digest('hex');
}

function resolvePublicKeyFromKeyring(publicKeyOrKeyring, keyId) {
  if (typeof publicKeyOrKeyring === 'string') {
    return { keyPem: publicKeyOrKeyring, reason: null };
  }
  if (!isPlainObject(publicKeyOrKeyring)) {
    return { keyPem: null, reason: 'invalid_keyring' };
  }
  const hasStructuredKeys = isPlainObject(publicKeyOrKeyring.keys);
  if (hasStructuredKeys && Array.isArray(publicKeyOrKeyring.revokedKeyIds)) {
    if (publicKeyOrKeyring.revokedKeyIds.includes(keyId)) {
      return { keyPem: null, reason: `revoked_key_id:${keyId}` };
    }
  }
  const keyMap = hasStructuredKeys ? publicKeyOrKeyring.keys : publicKeyOrKeyring;
  if (!Object.prototype.hasOwnProperty.call(keyMap, keyId) || typeof keyMap[keyId] !== 'string') {
    return { keyPem: null, reason: `unknown_key_id:${keyId}` };
  }
  return { keyPem: keyMap[keyId], reason: null };
}

function resolveNowMs(now) {
  if (now === undefined || now === null) return Date.now();
  if (now instanceof Date) {
    const ms = now.getTime();
    if (Number.isNaN(ms)) throw new Error('Invalid options.now Date');
    return ms;
  }
  if (typeof now === 'number' && Number.isFinite(now)) return now;
  if (typeof now === 'string') {
    const ms = Date.parse(now);
    if (!Number.isNaN(ms)) return ms;
  }
  throw new Error('Invalid options.now value');
}

/**
 * Offline fail-closed verification of an `mdn-license-v1` commercial license.
 *
 * Status values:
 * - `"valid"`             -> valid: true,  readOnly: false, recommendedAccess: "full"
 * - `"grace_period"`      -> valid: true,  readOnly: false, recommendedAccess: "grace_warning"
 * - `"expired"`           -> valid: false, readOnly: true,  recommendedAccess: "read_only"
 * - `"not_yet_valid"`     -> valid: false, readOnly: false, recommendedAccess: "deny"
 * - `"binding_mismatch"`  -> valid: false, readOnly: false, recommendedAccess: "deny"
 * - `"invalid_signature"` -> valid: false, readOnly: false, recommendedAccess: "deny"
 * - `"malformed"`         -> valid: false, readOnly: false, recommendedAccess: "deny"
 */
export function verifyLicense(licenseInput, publicKeyOrKeyring, options = {}) {
  const warnings = [];
  let parsed;
  if (typeof licenseInput === 'string') {
    try {
      parsed = JSON.parse(licenseInput);
    } catch (error) {
      return {
        valid: false,
        status: 'malformed',
        readOnly: false,
        inGracePeriod: false,
        recommendedAccess: 'deny',
        reason: `malformed_json: ${error.message}`,
        warnings,
      };
    }
  } else {
    parsed = licenseInput;
  }

  if (!isPlainObject(parsed)) {
    return {
      valid: false,
      status: 'malformed',
      readOnly: false,
      inGracePeriod: false,
      recommendedAccess: 'deny',
      reason: 'License must be a JSON object',
      warnings,
    };
  }

  let validated;
  try {
    validated = validateLicenseSchema(parsed, { requireSignature: false });
  } catch (error) {
    return {
      valid: false,
      status: 'malformed',
      readOnly: false,
      inGracePeriod: false,
      recommendedAccess: 'deny',
      reason: error.message,
      warnings,
    };
  }

  // Always verify cryptographic signature BEFORE checking time or bindings (fail-closed).
  if (typeof validated.signature !== 'string' || !validated.signature.trim()) {
    return {
      valid: false,
      status: 'invalid_signature',
      readOnly: false,
      inGracePeriod: false,
      recommendedAccess: 'deny',
      keyId: validated.keyId,
      reason: 'missing_signature',
      warnings,
    };
  }

  const sigBytes = decodeEd25519Signature(validated.signature);
  if (!sigBytes) {
    return {
      valid: false,
      status: 'invalid_signature',
      readOnly: false,
      inGracePeriod: false,
      recommendedAccess: 'deny',
      keyId: validated.keyId,
      reason: 'malformed_signature',
      warnings,
    };
  }

  const resolvedKey = resolvePublicKeyFromKeyring(publicKeyOrKeyring, validated.keyId);
  if (!resolvedKey.keyPem) {
    return {
      valid: false,
      status: 'invalid_signature',
      readOnly: false,
      inGracePeriod: false,
      recommendedAccess: 'deny',
      keyId: validated.keyId,
      reason: resolvedKey.reason,
      warnings,
    };
  }

  let pubKeyObj;
  try {
    pubKeyObj = createPublicKey(resolvedKey.keyPem);
    if (pubKeyObj.asymmetricKeyType !== 'ed25519') {
      return {
        valid: false,
        status: 'invalid_signature',
        readOnly: false,
        inGracePeriod: false,
        recommendedAccess: 'deny',
        keyId: validated.keyId,
        reason: `unsupported_key_type:${pubKeyObj.asymmetricKeyType}`,
        warnings,
      };
    }
  } catch (error) {
    return {
      valid: false,
      status: 'invalid_signature',
      readOnly: false,
      inGracePeriod: false,
      recommendedAccess: 'deny',
      keyId: validated.keyId,
      reason: `invalid_public_key: ${error.message}`,
      warnings,
    };
  }

  // Verify signature over the original raw payload (excluding signature) so even unexpected extra fields
  // injected into the license object cause cryptographic verification to fail cleanly.
  const rawPayload = licensePayload(parsed);
  const canonicalBytes = Buffer.from(canonicalJson(rawPayload), 'utf8');
  let sigOk = false;
  try {
    sigOk = cryptoVerify(null, canonicalBytes, pubKeyObj, sigBytes);
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    return {
      valid: false,
      status: 'invalid_signature',
      readOnly: false,
      inGracePeriod: false,
      recommendedAccess: 'deny',
      keyId: validated.keyId,
      reason: 'invalid_signature',
      warnings,
    };
  }

  const payload = licensePayload(validated);

  // Check optional caller expectations (product / customer / tenantId / edition).
  if (options.expectedProduct !== undefined && !safeStringEqual(validated.product, String(options.expectedProduct))) {
    return {
      valid: false,
      status: 'binding_mismatch',
      readOnly: false,
      inGracePeriod: false,
      recommendedAccess: 'deny',
      keyId: validated.keyId,
      license: payload,
      bindingMatched: false,
      reason: `product_mismatch: expected ${options.expectedProduct}, got ${validated.product}`,
      warnings,
    };
  }
  if (options.expectedCustomer !== undefined && !safeStringEqual(validated.customer, String(options.expectedCustomer))) {
    return {
      valid: false,
      status: 'binding_mismatch',
      readOnly: false,
      inGracePeriod: false,
      recommendedAccess: 'deny',
      keyId: validated.keyId,
      license: payload,
      bindingMatched: false,
      reason: `customer_mismatch: expected ${options.expectedCustomer}, got ${validated.customer}`,
      warnings,
    };
  }
  if (options.expectedTenantId !== undefined && !safeStringEqual(validated.tenantId, String(options.expectedTenantId))) {
    return {
      valid: false,
      status: 'binding_mismatch',
      readOnly: false,
      inGracePeriod: false,
      recommendedAccess: 'deny',
      keyId: validated.keyId,
      license: payload,
      bindingMatched: false,
      reason: `tenant_mismatch: expected ${options.expectedTenantId}, got ${validated.tenantId}`,
      warnings,
    };
  }
  if (options.expectedEdition !== undefined && !safeStringEqual(validated.edition, String(options.expectedEdition))) {
    return {
      valid: false,
      status: 'binding_mismatch',
      readOnly: false,
      inGracePeriod: false,
      recommendedAccess: 'deny',
      keyId: validated.keyId,
      license: payload,
      bindingMatched: false,
      reason: `edition_mismatch: expected ${options.expectedEdition}, got ${validated.edition}`,
      warnings,
    };
  }

  // Evaluate host & cluster binding before expiry so stolen licenses cannot enter read-only grace/degradation.
  let bindingMatched = true;
  if (validated.binding.mode !== 'unbound') {
    const bindingIssues = [];
    if (validated.binding.machineFingerprint) {
      const observedFp = Object.prototype.hasOwnProperty.call(options, 'machineFingerprint')
        ? options.machineFingerprint
        : computeHostFingerprint();
      if (typeof observedFp !== 'string' || !safeStringEqual(observedFp, validated.binding.machineFingerprint)) {
        bindingIssues.push('machine_fingerprint_mismatch');
      }
    }
    if (validated.binding.clusterUid) {
      const observedCluster = options.clusterUid;
      if (typeof observedCluster !== 'string' || !safeStringEqual(observedCluster, validated.binding.clusterUid)) {
        bindingIssues.push('cluster_uid_mismatch');
      }
    }
    if (bindingIssues.length > 0) {
      bindingMatched = false;
      if (validated.binding.mode === 'strict') {
        return {
          valid: false,
          status: 'binding_mismatch',
          readOnly: false,
          inGracePeriod: false,
          recommendedAccess: 'deny',
          keyId: validated.keyId,
          license: payload,
          bindingMatched: false,
          reason: bindingIssues[0],
          warnings,
        };
      }
      for (const issue of bindingIssues) {
        warnings.push(`${issue}_advisory`);
      }
    }
  }

  // Evaluate time bounds with configurable clock skew tolerance (default 300s).
  const nowMs = resolveNowMs(options.now);
  const clockSkewSeconds = options.clockSkewSeconds ?? 300;
  if (typeof clockSkewSeconds !== 'number' || !Number.isFinite(clockSkewSeconds) || clockSkewSeconds < 0) {
    throw new Error('Invalid options.clockSkewSeconds: expected finite number >= 0');
  }
  const clockSkewMs = clockSkewSeconds * 1000;
  const notBeforeMs = Date.parse(validated.notBefore);
  const expiresAtMs = Date.parse(validated.expiresAt);
  const graceMs = validated.gracePeriodHours * 3600 * 1000;
  const graceEndMs = expiresAtMs + graceMs;

  if (nowMs < notBeforeMs - clockSkewMs) {
    return {
      valid: false,
      status: 'not_yet_valid',
      readOnly: false,
      inGracePeriod: false,
      recommendedAccess: 'deny',
      keyId: validated.keyId,
      license: payload,
      bindingMatched,
      reason: 'license_not_yet_valid',
      notBefore: validated.notBefore,
      warnings,
    };
  }

  if (nowMs > graceEndMs) {
    return {
      valid: false,
      status: 'expired',
      readOnly: true,
      inGracePeriod: false,
      recommendedAccess: 'read_only',
      keyId: validated.keyId,
      license: payload,
      bindingMatched,
      reason: 'license_expired',
      expiredAt: validated.expiresAt,
      graceEndedAt: new Date(graceEndMs).toISOString(),
      remainingSeconds: 0,
      graceRemainingSeconds: 0,
      warnings,
    };
  }

  if (nowMs > expiresAtMs) {
    warnings.push('license_in_grace_period');
    return {
      valid: true,
      status: 'grace_period',
      readOnly: false,
      inGracePeriod: true,
      recommendedAccess: 'grace_warning',
      keyId: validated.keyId,
      license: payload,
      bindingMatched,
      reason: 'license_in_grace_period',
      expiredAt: validated.expiresAt,
      graceEndsAt: new Date(graceEndMs).toISOString(),
      remainingSeconds: 0,
      graceRemainingSeconds: Math.max(0, Math.floor((graceEndMs - nowMs) / 1000)),
      warnings,
    };
  }

  return {
    valid: true,
    status: 'valid',
    readOnly: false,
    inGracePeriod: false,
    recommendedAccess: 'full',
    keyId: validated.keyId,
    license: payload,
    bindingMatched,
    reason: null,
    remainingSeconds: Math.max(0, Math.floor((expiresAtMs - nowMs) / 1000)),
    graceRemainingSeconds: Math.floor(graceMs / 1000),
    warnings,
  };
}

/**
 * Evaluates a feature flag or numeric quota entitlement against a verified license result or license object.
 * Fails closed whenever the verification result is not valid or the entitlement is absent/false/exceeded.
 */
export function evaluateEntitlement(licenseOrVerification, feature, usage = null) {
  if (typeof feature !== 'string' || !feature.trim() || FORBIDDEN_KEYS.has(feature)) {
    return { allowed: false, feature: String(feature), reason: 'invalid_feature_name' };
  }
  if (!isPlainObject(licenseOrVerification)) {
    return { allowed: false, feature, reason: 'missing_license' };
  }

  let entitlements;
  let status = 'valid';
  let readOnly = false;
  if (Object.prototype.hasOwnProperty.call(licenseOrVerification, 'valid') &&
      Object.prototype.hasOwnProperty.call(licenseOrVerification, 'status')) {
    status = licenseOrVerification.status;
    readOnly = Boolean(licenseOrVerification.readOnly);
    if (!licenseOrVerification.valid) {
      return {
        allowed: false,
        feature,
        status,
        readOnly,
        reason: licenseOrVerification.reason ?? status,
      };
    }
    entitlements = licenseOrVerification.license?.entitlements ?? {};
  } else {
    entitlements = licenseOrVerification.entitlements ?? {};
  }

  if (!isPlainObject(entitlements) || !Object.prototype.hasOwnProperty.call(entitlements, feature)) {
    return { allowed: false, feature, status, readOnly, reason: 'entitlement_not_granted', value: false };
  }

  const value = entitlements[feature];
  if (typeof value === 'boolean') {
    return {
      allowed: value,
      feature,
      status,
      readOnly,
      value,
      reason: value ? null : 'entitlement_disabled',
    };
  }
  if (typeof value === 'number') {
    if (usage === null || usage === undefined) {
      return {
        allowed: value > 0,
        feature,
        status,
        readOnly,
        limit: value,
        reason: value > 0 ? null : 'entitlement_limit_zero',
      };
    }
    if (typeof usage !== 'number' || !Number.isFinite(usage) || usage < 0) {
      return { allowed: false, feature, status, readOnly, limit: value, reason: 'invalid_usage_value' };
    }
    const allowed = usage <= value;
    return {
      allowed,
      feature,
      status,
      readOnly,
      limit: value,
      usage,
      remaining: Math.max(0, value - usage),
      reason: allowed ? null : 'entitlement_limit_exceeded',
    };
  }
  if (Array.isArray(value)) {
    if (usage === null || usage === undefined) {
      return { allowed: value.length > 0, feature, status, readOnly, values: [...value], reason: value.length > 0 ? null : 'entitlement_empty' };
    }
    const allowed = value.includes(String(usage));
    return {
      allowed,
      feature,
      status,
      readOnly,
      values: [...value],
      usage: String(usage),
      reason: allowed ? null : 'entitlement_value_not_allowed',
    };
  }
  if (typeof value === 'string') {
    if (usage === null || usage === undefined) {
      return { allowed: value.length > 0, feature, status, readOnly, value, reason: value.length > 0 ? null : 'entitlement_empty' };
    }
    const allowed = safeStringEqual(value, String(usage));
    return {
      allowed,
      feature,
      status,
      readOnly,
      value,
      usage: String(usage),
      reason: allowed ? null : 'entitlement_value_mismatch',
    };
  }
  return { allowed: false, feature, status, readOnly, reason: 'unsupported_entitlement_type' };
}

/**
 * Parses and summarizes an `mdn-license-v1` document without verifying its signature.
 */
export function inspectLicense(licenseInput) {
  const parsed = typeof licenseInput === 'string' ? JSON.parse(licenseInput) : licenseInput;
  const validated = validateLicenseSchema(parsed, { requireSignature: false });
  const payload = licensePayload(validated);
  return {
    verified: false,
    ...payload,
    hasSignature: typeof validated.signature === 'string' && validated.signature.length > 0,
  };
}
