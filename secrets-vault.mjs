// Centralized AES-256-GCM Secret Vault & Versioned Config Diff Governance for MDN Apollo Hub.
// - At rest: Per-secret HKDF-SHA256 derived AES-256-GCM keys from APOLLO_VAULT_KEK with canonical AAD
//   binding (installationId, entityId, secretName, version). Plaintext is never written to logs/audit/errors.
// - In transit (`POST /spoke/v1/secrets/resolve`): Wraps secret payloads in `mdn-apollo-secret-envelope-v1`
//   using X25519+HKDF-SHA256+AES-256-GCM or AES-256-GCM-KEK (matching `bundle-crypto.mjs` primitives).
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';
import { RECIPIENT_ALG_KEK, RECIPIENT_ALG_X25519 } from './bundle-crypto.mjs';
import { canonicalJson } from './fleet-report.mjs';

export const VAULT_SECRET_FORMAT = 'mdn-apollo-vault-secret-v1';
export const SECRET_ENVELOPE_FORMAT = 'mdn-apollo-secret-envelope-v1';
export const SECRET_PLAINTEXT_FORMAT = 'mdn-apollo-secrets-plaintext-v1';
export const SECRET_DEK_WRAP_PURPOSE = 'mdn-apollo-secret-dek-wrap-v1';

const KEY_BYTES = 32;
const IV_BYTES = 12;
const SALT_BYTES = 32;
const AUTH_TAG_BYTES = 16;
const MAX_SECRET_BYTES = 256 * 1024; // 256 KiB per secret value
const MAX_SECRET_REFS = 64;
const SECRET_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$/;
const ENV_VAR_RE = /^[A-Z_][A-Z0-9_]{0,127}$/;
const MOUNT_PATH_RE = /^[a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._-]+)*$/;
const SHA256_RE = /^[a-f0-9]{64}$/;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export class SecretVaultError extends Error {
  constructor(first, second, statusCode = 400) {
    if (second && typeof second === 'object' && !Array.isArray(second)) {
      super(String(first));
      this.name = 'SecretVaultError';
      this.code = second.code ?? 'secret_vault_error';
      this.statusCode = second.statusCode ?? statusCode;
    } else {
      super(String(second ?? first));
      this.name = 'SecretVaultError';
      this.code = String(first);
      this.statusCode = statusCode;
    }
  }
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function publicKeyFingerprint(keyObj) {
  const der = keyObj.export({ type: 'spki', format: 'der' });
  return sha256Hex(der);
}

function safeDigestEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

/**
 * Normalizes a 32-byte KEK from Buffer, Uint8Array, 64-hex string, or base64 string.
 */
export function normalizeVaultKek(raw, label = 'APOLLO_VAULT_KEK') {
  if (raw === undefined || raw === null || raw === '') {
    throw new SecretVaultError(
      'VAULT_KEK_NOT_CONFIGURED',
      `${label} is required for secret encryption/decryption (32-byte hex or base64 key)`,
      503,
    );
  }
  let buf;
  if (Buffer.isBuffer(raw)) {
    buf = Buffer.from(raw);
  } else if (raw instanceof Uint8Array) {
    buf = Buffer.from(raw);
  } else if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (/^[a-f0-9]{64}$/i.test(trimmed)) {
      buf = Buffer.from(trimmed, 'hex');
    } else {
      buf = Buffer.from(trimmed, 'base64');
    }
  } else {
    throw new SecretVaultError('INVALID_VAULT_KEK', `${label} must be a 32-byte Buffer, 64-hex string, or base64 string`, 400);
  }
  if (buf.length !== KEY_BYTES) {
    buf.fill(0);
    throw new SecretVaultError('INVALID_VAULT_KEK', `${label} must decode to exactly 32 bytes (got ${buf.length})`, 400);
  }
  return buf;
}

export function requireSecretName(name) {
  if (typeof name !== 'string' || !SECRET_NAME_RE.test(name) || FORBIDDEN_KEYS.has(name)) {
    throw new SecretVaultError('INVALID_SECRET_NAME', `Invalid secretName: ${String(name)}`, 400);
  }
  return name;
}

export function buildVaultSecretAad({ installationId, entityId, secretName, version }) {
  return Buffer.from(
    canonicalJson({
      format: VAULT_SECRET_FORMAT,
      installationId,
      entityId,
      secretName,
      version,
    }),
    'utf8',
  );
}

/**
 * Encrypts a single secret version at rest with a per-secret HKDF-SHA256 derived AES-256-GCM key.
 * Plaintext is never returned in metadata or leaked into thrown errors.
 */
export function encryptSecretAtRest({
  masterKek,
  vaultKek,
  installationId,
  entityId,
  secretName,
  version,
  value,
  plaintext: plaintextInput,
}) {
  requireSecretName(secretName);
  if (!Number.isSafeInteger(version) || version < 1) {
    throw new SecretVaultError('INVALID_SECRET_VERSION', 'Secret version must be a positive integer', 400);
  }
  const rawVal = value !== undefined ? value : plaintextInput;
  const plaintext = Buffer.isBuffer(rawVal)
    ? Buffer.from(rawVal)
    : (typeof rawVal === 'string' ? Buffer.from(rawVal, 'utf8') : null);
  if (!plaintext) {
    throw new SecretVaultError('INVALID_SECRET_VALUE', 'Secret value must be a string or Buffer', 400);
  }
  if (plaintext.length > MAX_SECRET_BYTES) {
    plaintext.fill(0);
    throw new SecretVaultError('SECRET_TOO_LARGE', `Secret value exceeds ${MAX_SECRET_BYTES} byte limit`, 400);
  }

  const kekBuf = normalizeVaultKek(masterKek ?? vaultKek, 'APOLLO_VAULT_KEK');
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const aad = buildVaultSecretAad({ installationId, entityId, secretName, version });
  let subkey = null;
  try {
    const valueDigest = sha256Hex(plaintext);
    subkey = Buffer.from(hkdfSync('sha256', kekBuf, salt, aad, KEY_BYTES));
    const cipher = createCipheriv('aes-256-gcm', subkey, iv, { authTagLength: AUTH_TAG_BYTES });
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();
    const ciphertextB64 = ciphertext.toString('base64');
    const ivB64 = iv.toString('base64');
    const authTagB64 = authTag.toString('base64');
    const saltB64 = salt.toString('base64');
    return {
      format: VAULT_SECRET_FORMAT,
      salt: saltB64,
      iv: ivB64,
      authTag: authTagB64,
      ciphertext: ciphertextB64,
      plaintextSha256: valueDigest,
      ciphertextB64,
      ivB64,
      authTagB64,
      saltB64,
      valueDigest,
    };
  } finally {
    kekBuf.fill(0);
    plaintext.fill(0);
    if (subkey) subkey.fill(0);
  }
}

/**
 * Decrypts a single secret version stored at rest, verifying GCM AAD binding and `valueDigest`.
 * Returns a UTF-8 string (caller must avoid logging it).
 */
export function decryptSecretAtRest({
  masterKek,
  vaultKek,
  installationId,
  entityId,
  secretName,
  version,
  record = null,
  ciphertextB64,
  ivB64,
  authTagB64,
  saltB64,
  expectedValueDigest = null,
}) {
  const kekBuf = normalizeVaultKek(masterKek ?? vaultKek, 'APOLLO_VAULT_KEK');
  const effSalt = saltB64 ?? record?.salt ?? record?.salt_b64;
  const effIv = ivB64 ?? record?.iv ?? record?.iv_b64;
  const effAuthTag = authTagB64 ?? record?.auth_tag ?? record?.authTag ?? record?.auth_tag_b64;
  const effCiphertext = ciphertextB64 ?? record?.ciphertext ?? record?.ciphertext_b64;
  const effDigest = expectedValueDigest ?? record?.plaintext_sha256 ?? record?.value_digest ?? null;

  const salt = Buffer.from(effSalt, 'base64');
  const iv = Buffer.from(effIv, 'base64');
  const authTag = Buffer.from(effAuthTag, 'base64');
  const ciphertext = Buffer.from(effCiphertext, 'base64');
  const aad = buildVaultSecretAad({ installationId, entityId, secretName, version });
  let subkey = null;
  let plaintext = null;
  try {
    subkey = Buffer.from(hkdfSync('sha256', kekBuf, salt, aad, KEY_BYTES));
    const decipher = createDecipheriv('aes-256-gcm', subkey, iv, { authTagLength: AUTH_TAG_BYTES });
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const actualDigest = sha256Hex(plaintext);
    if (effDigest && !safeDigestEqual(actualDigest, effDigest)) {
      throw new SecretVaultError('SECRET_DIGEST_MISMATCH', 'Decrypted secret integrity check failed', 500);
    }
    const text = plaintext.toString('utf8');
    return { plaintext: text, value: text, digest: actualDigest };
  } catch (err) {
    if (err instanceof SecretVaultError) throw err;
    throw new SecretVaultError('SECRET_DECRYPT_FAILED', 'Failed to decrypt stored secret version (key mismatch or tampered ciphertext)', 500);
  } finally {
    kekBuf.fill(0);
    if (subkey) subkey.fill(0);
    if (plaintext) plaintext.fill(0);
  }
}

function buildEnvelopeCipherAad({ installationId, entityId, plaintextSha256 }) {
  return Buffer.from(
    canonicalJson({
      format: SECRET_ENVELOPE_FORMAT,
      installationId,
      entityId,
      plaintextSha256,
    }),
    'utf8',
  );
}

function buildEnvelopeWrapInfo({
  recipientId,
  algorithm,
  ephemeralPublicKeyFingerprint = null,
  recipientPublicKeyFingerprint = null,
  installationId,
  entityId,
}) {
  return Buffer.from(
    canonicalJson({
      purpose: SECRET_DEK_WRAP_PURPOSE,
      recipientId,
      algorithm,
      ...(ephemeralPublicKeyFingerprint ? { ephemeralPublicKeyFingerprint } : {}),
      ...(recipientPublicKeyFingerprint ? { recipientPublicKeyFingerprint } : {}),
      installationId,
      entityId,
    }),
    'utf8',
  );
}

/**
 * Wraps resolved entity secrets into an end-to-end encrypted `mdn-apollo-secret-envelope-v1`
 * for Spoke delivery over HTTP. Fails closed unless an X25519 recipient public key OR KEK is provided.
 */
export function sealSecretEnvelope({
  installationId,
  entityId,
  secrets,
  recipientId = null,
  recipientPublicKeyPem = null,
  kek = null,
  now = null,
  createdAt = null,
}) {
  const effectiveCreatedAt = createdAt ?? (now instanceof Date ? now.toISOString() : (typeof now === 'string' ? now : new Date().toISOString()));
  if (!Array.isArray(secrets)) {
    throw new SecretVaultError('INVALID_SECRETS_PAYLOAD', 'secrets must be an array', 400);
  }
  const hasX25519 = typeof recipientPublicKeyPem === 'string' && recipientPublicKeyPem.trim().length > 0;
  const hasKek = kek !== undefined && kek !== null && kek !== '';
  if (!hasX25519 && !hasKek) {
    throw new SecretVaultError(
      'recipient_key_required',
      'Encrypted secret resolution requires an X25519 recipientPublicKeyPem or configured spokeSecretKek',
      400,
    );
  }

  const normalizedSecrets = secrets.map(s => ({
    name: s.name,
    version: s.version,
    digest: s.digest,
    value: s.value,
    ...(s.envVar ? { envVar: s.envVar } : {}),
    ...(s.mountPath ? { mountPath: s.mountPath } : {}),
  }));
  const plaintextBuf = Buffer.from(
    canonicalJson({
      format: SECRET_PLAINTEXT_FORMAT,
      installationId,
      entityId,
      secrets: normalizedSecrets,
    }),
    'utf8',
  );
  const plaintextSha256 = sha256Hex(plaintextBuf);
  const dek = randomBytes(KEY_BYTES);
  const iv = randomBytes(IV_BYTES);
  const cipherAad = buildEnvelopeCipherAad({ installationId, entityId, plaintextSha256 });
  const effectiveRecipientId = (typeof recipientId === 'string' && recipientId.trim()) ? recipientId.trim() : installationId;

  let sharedSecret = null;
  let wrapKey = null;
  let kekBuf = null;
  try {
    const cipher = createCipheriv('aes-256-gcm', dek, iv, { authTagLength: AUTH_TAG_BYTES });
    cipher.setAAD(cipherAad);
    const ciphertext = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
    const authTag = cipher.getAuthTag();

    let recipient;
    if (hasX25519) {
      let recipientPub;
      try {
        recipientPub = createPublicKey(recipientPublicKeyPem);
      } catch {
        throw new SecretVaultError('INVALID_RECIPIENT_KEY', 'Invalid recipientPublicKeyPem', 400);
      }
      if (recipientPub.asymmetricKeyType !== 'x25519') {
        throw new SecretVaultError(
          'INVALID_RECIPIENT_KEY',
          `Recipient key type "${recipientPub.asymmetricKeyType}" is not x25519`,
          400,
        );
      }
      const { publicKey: ephPub, privateKey: ephPriv } = generateKeyPairSync('x25519');
      const ephPubPem = ephPub.export({ type: 'spki', format: 'pem' }).toString();
      const ephPubFp = publicKeyFingerprint(ephPub);
      const recPubFp = publicKeyFingerprint(recipientPub);
      const salt = randomBytes(SALT_BYTES);
      const wrapIv = randomBytes(IV_BYTES);
      const wrapInfo = buildEnvelopeWrapInfo({
        recipientId: effectiveRecipientId,
        algorithm: RECIPIENT_ALG_X25519,
        ephemeralPublicKeyFingerprint: ephPubFp,
        recipientPublicKeyFingerprint: recPubFp,
        installationId,
        entityId,
      });
      sharedSecret = diffieHellman({ privateKey: ephPriv, publicKey: recipientPub });
      wrapKey = Buffer.from(hkdfSync('sha256', sharedSecret, salt, wrapInfo, KEY_BYTES));
      const wrapCipher = createCipheriv('aes-256-gcm', wrapKey, wrapIv, { authTagLength: AUTH_TAG_BYTES });
      wrapCipher.setAAD(wrapInfo);
      const wrappedDek = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
      const wrapAuthTag = wrapCipher.getAuthTag();
      recipient = {
        recipientId: effectiveRecipientId,
        algorithm: RECIPIENT_ALG_X25519,
        ephemeralPublicKeyPem: ephPubPem,
        recipientPublicKeyFingerprint: recPubFp,
        salt: salt.toString('base64'),
        iv: wrapIv.toString('base64'),
        wrappedDek: wrappedDek.toString('base64'),
        authTag: wrapAuthTag.toString('base64'),
      };
    } else {
      kekBuf = normalizeVaultKek(kek, 'APOLLO_SPOKE_SECRET_KEK');
      const salt = randomBytes(SALT_BYTES);
      const wrapIv = randomBytes(IV_BYTES);
      const wrapInfo = buildEnvelopeWrapInfo({
        recipientId: effectiveRecipientId,
        algorithm: RECIPIENT_ALG_KEK,
        installationId,
        entityId,
      });
      wrapKey = Buffer.from(hkdfSync('sha256', kekBuf, salt, wrapInfo, KEY_BYTES));
      const wrapCipher = createCipheriv('aes-256-gcm', wrapKey, wrapIv, { authTagLength: AUTH_TAG_BYTES });
      wrapCipher.setAAD(wrapInfo);
      const wrappedDek = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
      const wrapAuthTag = wrapCipher.getAuthTag();
      recipient = {
        recipientId: effectiveRecipientId,
        algorithm: RECIPIENT_ALG_KEK,
        salt: salt.toString('base64'),
        iv: wrapIv.toString('base64'),
        wrappedDek: wrappedDek.toString('base64'),
        authTag: wrapAuthTag.toString('base64'),
      };
    }

    return {
      format: SECRET_ENVELOPE_FORMAT,
      installationId,
      entityId,
      createdAt: effectiveCreatedAt,
      plaintextSha256,
      cipher: {
        algorithm: 'aes-256-gcm',
        iv: iv.toString('base64'),
        authTag: authTag.toString('base64'),
        ciphertext: ciphertext.toString('base64'),
      },
      recipient,
    };
  } finally {
    plaintextBuf.fill(0);
    dek.fill(0);
    if (sharedSecret) sharedSecret.fill(0);
    if (wrapKey) wrapKey.fill(0);
    if (kekBuf) kekBuf.fill(0);
  }
}

/**
 * Unwraps and decrypts an `mdn-apollo-secret-envelope-v1` in memory (for Spoke or verifier testing).
 */
export function unsealSecretEnvelope(
  envelopeOrOptions,
  optionsArg = {},
) {
  let envelope;
  let opts;
  if (envelopeOrOptions && typeof envelopeOrOptions === 'object' && envelopeOrOptions.envelope) {
    envelope = envelopeOrOptions.envelope;
    opts = envelopeOrOptions;
  } else {
    envelope = envelopeOrOptions;
    opts = optionsArg ?? {};
  }
  const {
    recipientPrivateKeyPem = null,
    privateKeyPem = null,
    kek = null,
    expectedInstallationId = null,
    expectedEntityId = null,
    expectedSecretDigests = null,
  } = opts;
  const effectivePrivKeyPem = recipientPrivateKeyPem ?? privateKeyPem;
  if (!envelope || typeof envelope !== 'object' || envelope.format !== SECRET_ENVELOPE_FORMAT) {
    throw new SecretVaultError('INVALID_ENVELOPE', 'Invalid secret envelope format', 400);
  }
  if (expectedInstallationId && envelope.installationId !== expectedInstallationId) {
    throw new SecretVaultError('ENVELOPE_MISMATCH', 'Secret envelope installationId mismatch', 403);
  }
  if (expectedEntityId && envelope.entityId !== expectedEntityId) {
    throw new SecretVaultError('ENVELOPE_MISMATCH', 'Secret envelope entityId mismatch', 403);
  }
  if (typeof envelope.plaintextSha256 !== 'string' || !SHA256_RE.test(envelope.plaintextSha256)) {
    throw new SecretVaultError('INVALID_ENVELOPE', 'Invalid envelope plaintextSha256', 400);
  }
  const rcpt = envelope.recipient;
  if (!rcpt || typeof rcpt !== 'object') {
    throw new SecretVaultError('INVALID_ENVELOPE', 'Missing envelope recipient', 400);
  }

  let sharedSecret = null;
  let wrapKey = null;
  let kekBuf = null;
  let dek = null;
  let plaintext = null;
  try {
    const salt = Buffer.from(rcpt.salt, 'base64');
    const wrapIv = Buffer.from(rcpt.iv, 'base64');
    const wrappedDek = Buffer.from(rcpt.wrappedDek, 'base64');
    const wrapAuthTag = Buffer.from(rcpt.authTag, 'base64');

    let wrapInfo;
    if (rcpt.algorithm === RECIPIENT_ALG_X25519) {
      if (typeof effectivePrivKeyPem !== 'string' || !effectivePrivKeyPem.trim()) {
        throw new SecretVaultError('MISSING_DECRYPTION_KEY', 'X25519 recipientPrivateKeyPem required to decrypt secret envelope', 400);
      }
      const privKey = createPrivateKey(effectivePrivKeyPem);
      if (privKey.asymmetricKeyType !== 'x25519') {
        throw new SecretVaultError('INVALID_DECRYPTION_KEY', 'Decryption key must be x25519', 400);
      }
      const ownPubFp = publicKeyFingerprint(createPublicKey(privKey));
      if (rcpt.recipientPublicKeyFingerprint && !safeDigestEqual(ownPubFp, rcpt.recipientPublicKeyFingerprint)) {
        throw new SecretVaultError('RECIPIENT_MISMATCH', 'Recipient X25519 key fingerprint mismatch', 403);
      }
      const ephPub = createPublicKey(rcpt.ephemeralPublicKeyPem);
      const ephPubFp = publicKeyFingerprint(ephPub);
      wrapInfo = buildEnvelopeWrapInfo({
        recipientId: rcpt.recipientId,
        algorithm: RECIPIENT_ALG_X25519,
        ephemeralPublicKeyFingerprint: ephPubFp,
        recipientPublicKeyFingerprint: ownPubFp,
        installationId: envelope.installationId,
        entityId: envelope.entityId,
      });
      sharedSecret = diffieHellman({ privateKey: privKey, publicKey: ephPub });
      wrapKey = Buffer.from(hkdfSync('sha256', sharedSecret, salt, wrapInfo, KEY_BYTES));
    } else if (rcpt.algorithm === RECIPIENT_ALG_KEK) {
      kekBuf = normalizeVaultKek(kek, 'APOLLO_SPOKE_SECRET_KEK');
      wrapInfo = buildEnvelopeWrapInfo({
        recipientId: rcpt.recipientId,
        algorithm: RECIPIENT_ALG_KEK,
        installationId: envelope.installationId,
        entityId: envelope.entityId,
      });
      wrapKey = Buffer.from(hkdfSync('sha256', kekBuf, salt, wrapInfo, KEY_BYTES));
    } else {
      throw new SecretVaultError('UNSUPPORTED_ALGORITHM', `Unsupported recipient algorithm: ${rcpt.algorithm}`, 400);
    }

    const wrapDecipher = createDecipheriv('aes-256-gcm', wrapKey, wrapIv, { authTagLength: AUTH_TAG_BYTES });
    wrapDecipher.setAAD(wrapInfo);
    wrapDecipher.setAuthTag(wrapAuthTag);
    dek = Buffer.concat([wrapDecipher.update(wrappedDek), wrapDecipher.final()]);

    const cipherAad = buildEnvelopeCipherAad({
      installationId: envelope.installationId,
      entityId: envelope.entityId,
      plaintextSha256: envelope.plaintextSha256,
    });
    const decipher = createDecipheriv('aes-256-gcm', dek, Buffer.from(envelope.cipher.iv, 'base64'), { authTagLength: AUTH_TAG_BYTES });
    decipher.setAAD(cipherAad);
    decipher.setAuthTag(Buffer.from(envelope.cipher.authTag, 'base64'));
    plaintext = Buffer.concat([decipher.update(Buffer.from(envelope.cipher.ciphertext, 'base64')), decipher.final()]);

    const actualSha = sha256Hex(plaintext);
    if (!safeDigestEqual(actualSha, envelope.plaintextSha256)) {
      throw new SecretVaultError('DIGEST_MISMATCH', 'Secret envelope plaintextSha256 verification failed', 400);
    }
    const parsed = JSON.parse(plaintext.toString('utf8'));
    if (parsed.format !== SECRET_PLAINTEXT_FORMAT || parsed.installationId !== envelope.installationId || parsed.entityId !== envelope.entityId) {
      throw new SecretVaultError('INVALID_PAYLOAD', 'Decrypted secret payload metadata mismatch', 400);
    }
    for (const item of parsed.secrets ?? []) {
      const itemDigest = sha256Hex(Buffer.from(String(item.value ?? ''), 'utf8'));
      if (item.digest && !safeDigestEqual(itemDigest, item.digest)) {
        throw new SecretVaultError('DIGEST_MISMATCH', `Decrypted secret ${item.name} digest verification failed`, 400);
      }
      if (expectedSecretDigests && expectedSecretDigests[item.name] && !safeDigestEqual(itemDigest, expectedSecretDigests[item.name])) {
        throw new SecretVaultError('DIGEST_MISMATCH', `Decrypted secret ${item.name} does not match expectedSecretDigests`, 400);
      }
    }
    return parsed;
  } catch (err) {
    if (err instanceof SecretVaultError) throw err;
    throw new SecretVaultError('ENVELOPE_DECRYPT_FAILED', 'Failed to decrypt secret envelope', 400);
  } finally {
    if (sharedSecret) sharedSecret.fill(0);
    if (wrapKey) wrapKey.fill(0);
    if (kekBuf) kekBuf.fill(0);
    if (dek) dek.fill(0);
    if (plaintext) plaintext.fill(0);
  }
}

/**
 * Validates `secretRefs` array attached to a `fleet_entities` row.
 */
export function validateSecretRefs(rawRefs) {
  if (rawRefs === undefined || rawRefs === null) return null;
  if (!Array.isArray(rawRefs)) {
    throw new SecretVaultError('INVALID_SECRET_REFS', 'secretRefs must be an array or null', 400);
  }
  if (rawRefs.length > MAX_SECRET_REFS) {
    throw new SecretVaultError('INVALID_SECRET_REFS', `secretRefs exceeds maximum of ${MAX_SECRET_REFS} entries`, 400);
  }
  const seen = new Set();
  const seenMountPaths = new Set();
  const out = [];
  for (const item of rawRefs) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new SecretVaultError('INVALID_SECRET_REFS', 'Each secretRef must be an object', 400);
    }
    const name = requireSecretName(item.name);
    if (seen.has(name)) {
      throw new SecretVaultError('DUPLICATE_SECRET_REF', `Duplicate secretRef name: ${name}`, 400);
    }
    seen.add(name);
    let version = null;
    if (item.version !== undefined && item.version !== null) {
      const v = Number(item.version);
      if (!Number.isSafeInteger(v) || v < 1) {
        throw new SecretVaultError('INVALID_SECRET_VERSION', `Invalid version for secretRef ${name}`, 400);
      }
      version = v;
    }
    let envVar = null;
    if (item.envVar !== undefined && item.envVar !== null && item.envVar !== '') {
      if (typeof item.envVar !== 'string' || !ENV_VAR_RE.test(item.envVar)) {
        throw new SecretVaultError('INVALID_ENV_VAR', `Invalid envVar for secretRef ${name}: ${String(item.envVar)}`, 400);
      }
      envVar = item.envVar;
    }
    let mountPath = null;
    if (item.mountPath !== undefined && item.mountPath !== null && item.mountPath !== '') {
      if (
        typeof item.mountPath !== 'string' ||
        item.mountPath.length > 256 ||
        !MOUNT_PATH_RE.test(item.mountPath) ||
        item.mountPath.split('/').some(seg => seg === '..' || seg === '.' || seg === '.secret-digests.json')
      ) {
        throw new SecretVaultError('INVALID_MOUNT_PATH', `Invalid mountPath for secretRef ${name}`, 400);
      }
      if (seenMountPaths.has(item.mountPath)) {
        throw new SecretVaultError('DUPLICATE_MOUNT_PATH', `Duplicate mountPath ${item.mountPath} in secretRefs`, 400);
      }
      seenMountPaths.add(item.mountPath);
      mountPath = item.mountPath;
    }
    out.push({
      name,
      ...(version !== null ? { version } : {}),
      ...(envVar ? { envVar } : {}),
      ...(mountPath ? { mountPath } : {}),
    });
  }
  out.sort((a, b) => a.name.localeCompare(b.name));
  return out;
}

/**
 * Computes deterministic SHA-256 of canonical `{ configOverrides, secretDigests }`.
 * Returns `null` when both `configOverrides` is null/undefined and `secretDigests` is empty.
 */
export function computeEffectiveConfigDigest(configOverridesOrOpts, secretDigestsArg) {
  let configOverrides;
  let configDigest = null;
  let secretDigests;
  if (
    secretDigestsArg === undefined &&
    configOverridesOrOpts &&
    typeof configOverridesOrOpts === 'object' &&
    !Array.isArray(configOverridesOrOpts) &&
    ('configOverrides' in configOverridesOrOpts || 'secretDigests' in configOverridesOrOpts || 'configDigest' in configOverridesOrOpts)
  ) {
    configOverrides = configOverridesOrOpts.configOverrides ?? null;
    configDigest = configOverridesOrOpts.configDigest ?? null;
    secretDigests = configOverridesOrOpts.secretDigests ?? {};
  } else {
    configOverrides = configOverridesOrOpts ?? null;
    secretDigests = secretDigestsArg ?? {};
  }
  const hasConfig = configOverrides !== undefined && configOverrides !== null;
  const normalizedSecrets = {};
  if (secretDigests && typeof secretDigests === 'object' && !Array.isArray(secretDigests)) {
    for (const key of Object.keys(secretDigests).sort()) {
      if (typeof secretDigests[key] === 'string' && secretDigests[key]) {
        normalizedSecrets[key] = secretDigests[key];
      }
    }
  }
  const hasSecrets = Object.keys(normalizedSecrets).length > 0;
  if (!hasConfig && !hasSecrets) {
    return configDigest ?? null;
  }
  return sha256Hex(Buffer.from(canonicalJson({
    configOverrides: hasConfig ? configOverrides : (configDigest ? { __configDigest: configDigest } : null),
    secretDigests: normalizedSecrets,
  }), 'utf8'));
}

function flattenConfigDiff(beforeObj, afterObj, prefix = '', out = []) {
  const isObj = v => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
  if (!isObj(beforeObj) && !isObj(afterObj)) {
    if (canonicalJson(beforeObj ?? null) !== canonicalJson(afterObj ?? null)) {
      out.push({
        path: prefix || '$',
        kind: beforeObj === undefined ? 'added' : (afterObj === undefined ? 'removed' : 'changed'),
        before: beforeObj ?? null,
        after: afterObj ?? null,
      });
    }
    return out;
  }
  const bMap = isObj(beforeObj) ? beforeObj : {};
  const aMap = isObj(afterObj) ? afterObj : {};
  const keys = [...new Set([...Object.keys(bMap), ...Object.keys(aMap)])].sort();
  for (const k of keys) {
    const path = prefix ? `${prefix}.${k}` : k;
    const hasB = Object.prototype.hasOwnProperty.call(bMap, k);
    const hasA = Object.prototype.hasOwnProperty.call(aMap, k);
    if (!hasB && hasA) {
      out.push({ path, kind: 'added', before: null, after: aMap[k] });
    } else if (hasB && !hasA) {
      out.push({ path, kind: 'removed', before: bMap[k], after: null });
    } else if (isObj(bMap[k]) && isObj(aMap[k])) {
      flattenConfigDiff(bMap[k], aMap[k], path, out);
    } else if (canonicalJson(bMap[k]) !== canonicalJson(aMap[k])) {
      out.push({ path, kind: 'changed', before: bMap[k], after: aMap[k] });
    }
  }
  return out;
}

/**
 * Produces a deterministic, strictly redacted diff between current and proposed entity config/secret state.
 * Never includes secret plaintext.
 */
export function diffEntityConfigAndSecrets(currentStateOrOpts = {}, proposedStateArg) {
  let currentState;
  let proposedState;
  if (
    proposedStateArg === undefined &&
    currentStateOrOpts &&
    typeof currentStateOrOpts === 'object' &&
    ('current' in currentStateOrOpts || 'proposed' in currentStateOrOpts)
  ) {
    currentState = currentStateOrOpts.current ?? {};
    proposedState = currentStateOrOpts.proposed ?? {};
  } else {
    currentState = currentStateOrOpts ?? {};
    proposedState = proposedStateArg ?? {};
  }
  const curConfig = currentState.configOverrides ?? null;
  const propConfig = proposedState.configOverrides ?? null;
  const curRefs = Array.isArray(currentState.secretRefs) ? currentState.secretRefs : [];
  const propRefs = Array.isArray(proposedState.secretRefs) ? proposedState.secretRefs : [];
  const curDigests = currentState.secretDigests ?? {};
  const propDigests = proposedState.secretDigests ?? {};

  const configChanges = flattenConfigDiff(curConfig, propConfig);
  const configDiff = { added: {}, removed: {}, changed: {} };
  for (const ch of configChanges) {
    if (ch.kind === 'added') configDiff.added[ch.path] = ch.after;
    else if (ch.kind === 'removed') configDiff.removed[ch.path] = ch.before;
    else configDiff.changed[ch.path] = { from: ch.before, to: ch.after };
  }

  const curRefMap = new Map(curRefs.map(r => [r.name, r]));
  const propRefMap = new Map(propRefs.map(r => [r.name, r]));
  const allSecretNames = [...new Set([...curRefMap.keys(), ...propRefMap.keys()])].sort();
  const secretChanges = [];
  const secretDiff = { added: [], removed: [], changed: [] };
  for (const name of allSecretNames) {
    const b = curRefMap.get(name) ?? null;
    const a = propRefMap.get(name) ?? null;
    const bDigest = curDigests[name] ?? null;
    const aDigest = propDigests[name] ?? null;
    if (!b && a) {
      secretChanges.push({
        name,
        kind: 'added',
        beforeVersion: null,
        afterVersion: a.version ?? null,
        beforeDigest: null,
        afterDigest: aDigest,
        envVar: a.envVar ?? null,
        mountPath: a.mountPath ?? null,
      });
      secretDiff.added.push({
        name,
        version: a.version ?? null,
        digest: aDigest,
        envVar: a.envVar ?? null,
        mountPath: a.mountPath ?? null,
      });
    } else if (b && !a) {
      secretChanges.push({
        name,
        kind: 'removed',
        beforeVersion: b.version ?? null,
        afterVersion: null,
        beforeDigest: bDigest,
        afterDigest: null,
      });
      secretDiff.removed.push({
        name,
        version: b.version ?? null,
        digest: bDigest,
      });
    } else if (b && a) {
      const versionChanged = (b.version ?? null) !== (a.version ?? null) || bDigest !== aDigest;
      const metaChanged = (b.envVar ?? null) !== (a.envVar ?? null) || (b.mountPath ?? null) !== (a.mountPath ?? null);
      if (versionChanged || metaChanged) {
        const entry = {
          name,
          kind: versionChanged ? 'rotated' : 'metadata_changed',
          beforeVersion: b.version ?? null,
          afterVersion: a.version ?? null,
          beforeDigest: bDigest,
          afterDigest: aDigest,
          ...(metaChanged ? {
            beforeEnvVar: b.envVar ?? null,
            afterEnvVar: a.envVar ?? null,
            beforeMountPath: b.mountPath ?? null,
            afterMountPath: a.mountPath ?? null,
          } : {}),
        };
        secretChanges.push(entry);
        secretDiff.changed.push(entry);
      }
    }
  }

  const beforeConfigDigest = curConfig !== null
    ? sha256Hex(Buffer.from(canonicalJson(curConfig), 'utf8'))
    : (currentState.configDigest ?? null);
  const afterConfigDigest = propConfig !== null
    ? sha256Hex(Buffer.from(canonicalJson(propConfig), 'utf8'))
    : (proposedState.configDigest ?? null);
  const beforeEffectiveConfigDigest = computeEffectiveConfigDigest({ configOverrides: curConfig, configDigest: beforeConfigDigest, secretDigests: curDigests });
  const afterEffectiveConfigDigest = computeEffectiveConfigDigest({ configOverrides: propConfig, configDigest: afterConfigDigest, secretDigests: propDigests });

  return {
    changed: configChanges.length > 0 || secretChanges.length > 0 || beforeEffectiveConfigDigest !== afterEffectiveConfigDigest,
    beforeConfigDigest,
    afterConfigDigest,
    currentConfigDigest: beforeConfigDigest,
    proposedConfigDigest: afterConfigDigest,
    beforeEffectiveConfigDigest,
    afterEffectiveConfigDigest,
    currentEffectiveConfigDigest: beforeEffectiveConfigDigest,
    proposedEffectiveConfigDigest: afterEffectiveConfigDigest,
    configChanges,
    secretChanges,
    configDiff,
    secretDiff,
  };
}
