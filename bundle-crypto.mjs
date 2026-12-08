#!/usr/bin/env node
// Per-Customer Envelope-Encrypted Release Bundles (`mdn-sealed-bundle-v1`).
// Pure `node:crypto` authenticated envelope encryption (AES-256-GCM + canonical AAD)
// with X25519 ephemeral-static ECDH + HKDF-SHA256 + AES-256-GCM DEK wrapping (or explicit KEK)
// and Ed25519 encrypt-then-sign publisher attestation.
// Supports zero-disk-write in-memory unsealing via `unsealBundleToBuffer`.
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
  randomUUID,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';
import { canonicalJson } from './fleet-report.mjs';

export const SEALED_BUNDLE_FORMAT = 'mdn-sealed-bundle-v1';
export const SEALED_BUNDLE_MAGIC = Buffer.from([0x4d, 0x44, 0x4e, 0x53, 0x42, 0x31, 0x00, 0x01]); // "MDNSB1\x00\x01"
export const RECIPIENT_ALG_X25519 = 'x25519-hkdf-sha256-aes-256-gcm';
export const RECIPIENT_ALG_KEK = 'aes-256-gcm-kek';

const MAX_ENVELOPE_BYTES = 1024 * 1024; // 1 MiB header limit
const DEK_BYTES = 32;
const IV_BYTES = 12;
const AUTH_TAG_BYTES = 16;
const SALT_BYTES = 32;
const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/;
const BASE64_REGEX = /^[A-Za-z0-9+/]+={0,2}$/;

class BundleCryptoError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BundleCryptoError';
    this.code = code;
  }
}

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertNonEmptyString(value, field, maxLength = 256) {
  if (typeof value !== 'string') {
    throw new BundleCryptoError('INVALID_SCHEMA', `Invalid ${field}: expected string`);
  }
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > maxLength || trimmed !== value) {
    throw new BundleCryptoError('INVALID_SCHEMA', `Invalid ${field}: expected trimmed non-empty string (<= ${maxLength} chars)`);
  }
  return value;
}

function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function safeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  return bufA.length === bufB.length && timingSafeEqual(bufA, bufB);
}

function safeStringEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const hashA = createHash('sha256').update(a, 'utf8').digest();
  const hashB = createHash('sha256').update(b, 'utf8').digest();
  return timingSafeEqual(hashA, hashB) && a.length === b.length;
}

function decodeExactBase64(value, expectedBytes, field) {
  if (typeof value !== 'string' || !value || !BASE64_REGEX.test(value)) {
    throw new BundleCryptoError('INVALID_SCHEMA', `Invalid ${field}: expected base64 string`);
  }
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length !== expectedBytes) {
    throw new BundleCryptoError('INVALID_SCHEMA', `Invalid ${field}: expected ${expectedBytes} bytes, got ${bytes.length}`);
  }
  return bytes;
}

function publicKeyFingerprint(keyObj) {
  return sha256Hex(keyObj.export({ type: 'spki', format: 'der' }));
}

function normalizeKek(kek) {
  if (Buffer.isBuffer(kek) || kek instanceof Uint8Array) {
    if (kek.length !== 32) {
      throw new BundleCryptoError('INVALID_KEK', `Invalid KEK length: expected 32 bytes, got ${kek.length}`);
    }
    return Buffer.from(kek);
  }
  if (typeof kek === 'string') {
    const trimmed = kek.trim();
    if (/^[a-f0-9]{64}$/i.test(trimmed)) {
      return Buffer.from(trimmed, 'hex');
    }
    if (BASE64_REGEX.test(trimmed)) {
      const buf = Buffer.from(trimmed, 'base64');
      if (buf.length === 32) return buf;
    }
  }
  throw new BundleCryptoError('INVALID_KEK', 'Invalid KEK: expected 32-byte Buffer, 64-char hex string, or base64 encoding 32 bytes');
}

function resolvePublisherKey(publisherPublicKeys, keyId) {
  if (typeof publisherPublicKeys === 'string') {
    return { keyPem: publisherPublicKeys, reason: null };
  }
  if (!isPlainObject(publisherPublicKeys)) {
    return { keyPem: null, reason: 'invalid_publisher_keyring' };
  }
  const hasStructuredKeys = isPlainObject(publisherPublicKeys.keys);
  if (hasStructuredKeys && Array.isArray(publisherPublicKeys.revokedKeyIds)) {
    if (publisherPublicKeys.revokedKeyIds.includes(keyId)) {
      return { keyPem: null, reason: `revoked_publisher_key_id:${keyId}` };
    }
  }
  const keyMap = hasStructuredKeys ? publisherPublicKeys.keys : publisherPublicKeys;
  if (!Object.prototype.hasOwnProperty.call(keyMap, keyId) || typeof keyMap[keyId] !== 'string') {
    return { keyPem: null, reason: `unknown_publisher_key_id:${keyId}` };
  }
  return { keyPem: keyMap[keyId], reason: null };
}

/**
 * Generates an X25519 customer/site key pair for envelope DEK wrapping.
 */
export function generateRecipientKeyPair(recipientId = 'site-default') {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  return {
    recipientId,
    algorithm: 'x25519',
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyFingerprint: publicKeyFingerprint(publicKey),
  };
}

/**
 * Generates an Ed25519 publisher key pair for signing sealed bundle envelopes.
 */
export function generatePublisherKeyPair(keyId = `publisher-${new Date().toISOString().slice(0, 10)}`) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    keyId,
    algorithm: 'ed25519',
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyFingerprint: publicKeyFingerprint(publicKey),
  };
}

/**
 * Builds canonical AES-256-GCM AAD binding format, product, version, customer, tenantId, and plaintextSha256.
 * Prevents transplanting ciphertext across customers, tenants, products, or versions.
 */
export function buildBundleAad({ format = SEALED_BUNDLE_FORMAT, product, version, customer, tenantId, plaintextSha256 }) {
  return Buffer.from(
    canonicalJson({
      format,
      product,
      version,
      customer,
      tenantId,
      plaintextSha256,
    }),
    'utf8',
  );
}

function buildWrapInfo({
  recipientId,
  algorithm,
  ephemeralPublicKeyFingerprint = null,
  recipientPublicKeyFingerprint = null,
  product,
  version,
  customer,
  tenantId,
}) {
  return Buffer.from(
    canonicalJson({
      purpose: 'mdn-sealed-bundle-dek-wrap-v1',
      recipientId,
      algorithm,
      ...(ephemeralPublicKeyFingerprint ? { ephemeralPublicKeyFingerprint } : {}),
      ...(recipientPublicKeyFingerprint ? { recipientPublicKeyFingerprint } : {}),
      product,
      version,
      customer,
      tenantId,
    }),
    'utf8',
  );
}

function wrapDekForX25519(dek, recipient, context) {
  const recipientId = assertNonEmptyString(recipient.recipientId, 'recipient.recipientId', 128);
  const recipientPub = createPublicKey(recipient.publicKeyPem);
  if (recipientPub.asymmetricKeyType !== 'x25519') {
    throw new BundleCryptoError(
      'INVALID_RECIPIENT_KEY',
      `Recipient "${recipientId}" key type "${recipientPub.asymmetricKeyType}" is not x25519`,
    );
  }
  const { publicKey: ephPub, privateKey: ephPriv } = generateKeyPairSync('x25519');
  const ephPubPem = ephPub.export({ type: 'spki', format: 'pem' }).toString();
  const ephPubFp = publicKeyFingerprint(ephPub);
  const recPubFp = publicKeyFingerprint(recipientPub);

  const salt = randomBytes(SALT_BYTES);
  const wrapIv = randomBytes(IV_BYTES);
  const wrapInfo = buildWrapInfo({
    recipientId,
    algorithm: RECIPIENT_ALG_X25519,
    ephemeralPublicKeyFingerprint: ephPubFp,
    recipientPublicKeyFingerprint: recPubFp,
    ...context,
  });

  const sharedSecret = diffieHellman({ privateKey: ephPriv, publicKey: recipientPub });
  let wrapKey;
  try {
    wrapKey = Buffer.from(hkdfSync('sha256', sharedSecret, salt, wrapInfo, DEK_BYTES));
    const cipher = createCipheriv('aes-256-gcm', wrapKey, wrapIv, { authTagLength: AUTH_TAG_BYTES });
    cipher.setAAD(wrapInfo);
    const wrappedDek = Buffer.concat([cipher.update(dek), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      recipientId,
      algorithm: RECIPIENT_ALG_X25519,
      ephemeralPublicKeyPem: ephPubPem,
      recipientPublicKeyFingerprint: recPubFp,
      salt: salt.toString('base64'),
      iv: wrapIv.toString('base64'),
      wrappedDek: wrappedDek.toString('base64'),
      authTag: authTag.toString('base64'),
    };
  } finally {
    sharedSecret.fill(0);
    if (wrapKey) wrapKey.fill(0);
  }
}

function wrapDekForKek(dek, recipient, context) {
  const recipientId = assertNonEmptyString(recipient.recipientId, 'recipient.recipientId', 128);
  const kekBytes = normalizeKek(recipient.kek);
  const salt = randomBytes(SALT_BYTES);
  const wrapIv = randomBytes(IV_BYTES);
  const wrapInfo = buildWrapInfo({
    recipientId,
    algorithm: RECIPIENT_ALG_KEK,
    ...context,
  });

  let wrapKey;
  try {
    wrapKey = Buffer.from(hkdfSync('sha256', kekBytes, salt, wrapInfo, DEK_BYTES));
    const cipher = createCipheriv('aes-256-gcm', wrapKey, wrapIv, { authTagLength: AUTH_TAG_BYTES });
    cipher.setAAD(wrapInfo);
    const wrappedDek = Buffer.concat([cipher.update(dek), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      recipientId,
      algorithm: RECIPIENT_ALG_KEK,
      salt: salt.toString('base64'),
      iv: wrapIv.toString('base64'),
      wrappedDek: wrappedDek.toString('base64'),
      authTag: authTag.toString('base64'),
    };
  } finally {
    kekBytes.fill(0);
    if (wrapKey) wrapKey.fill(0);
  }
}

export function envelopePayload(envelope) {
  const { signature: _sig, ...header } = envelope;
  return header;
}

/**
 * Serializes `{ envelope, ciphertext }` into the self-contained `MDNSB1\x00\x01` binary container.
 */
export function serializeSealedBundle({ envelope, ciphertext }) {
  const envelopeBytes = Buffer.from(JSON.stringify(envelope), 'utf8');
  if (envelopeBytes.length > MAX_ENVELOPE_BYTES) {
    throw new BundleCryptoError('ENVELOPE_TOO_LARGE', `Sealed bundle envelope exceeds ${MAX_ENVELOPE_BYTES} bytes`);
  }
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(envelopeBytes.length, 0);
  const ctBuf = Buffer.isBuffer(ciphertext) ? ciphertext : Buffer.from(ciphertext);
  return Buffer.concat([SEALED_BUNDLE_MAGIC, lenBuf, envelopeBytes, ctBuf]);
}

/**
 * Parses a sealed bundle from a binary `Buffer`/`Uint8Array` container or in-memory object form.
 */
export function parseSealedBundle(sealedBundle) {
  if (Buffer.isBuffer(sealedBundle) || sealedBundle instanceof Uint8Array) {
    const buf = Buffer.isBuffer(sealedBundle) ? sealedBundle : Buffer.from(sealedBundle);
    const minHeaderLen = SEALED_BUNDLE_MAGIC.length + 4;
    if (buf.length < minHeaderLen) {
      throw new BundleCryptoError('MALFORMED_BUNDLE', 'Sealed bundle is truncated');
    }
    if (!timingSafeEqual(buf.subarray(0, SEALED_BUNDLE_MAGIC.length), SEALED_BUNDLE_MAGIC)) {
      throw new BundleCryptoError('MALFORMED_BUNDLE', 'Invalid sealed bundle magic header');
    }
    const envelopeLen = buf.readUInt32BE(SEALED_BUNDLE_MAGIC.length);
    if (envelopeLen === 0 || envelopeLen > MAX_ENVELOPE_BYTES || minHeaderLen + envelopeLen > buf.length) {
      throw new BundleCryptoError('MALFORMED_BUNDLE', 'Invalid sealed bundle envelope length');
    }
    const envelopeJson = buf.subarray(minHeaderLen, minHeaderLen + envelopeLen).toString('utf8');
    let envelope;
    try {
      envelope = JSON.parse(envelopeJson);
    } catch (error) {
      throw new BundleCryptoError('MALFORMED_BUNDLE', `Malformed sealed bundle envelope JSON: ${error.message}`);
    }
    const ciphertext = buf.subarray(minHeaderLen + envelopeLen);
    return { envelope, ciphertext };
  }

  if (isPlainObject(sealedBundle)) {
    if (Buffer.isBuffer(sealedBundle.bundle) || sealedBundle.bundle instanceof Uint8Array) {
      return parseSealedBundle(sealedBundle.bundle);
    }
    if (isPlainObject(sealedBundle.envelope) && sealedBundle.ciphertext !== undefined) {
      const ciphertext = Buffer.isBuffer(sealedBundle.ciphertext)
        ? sealedBundle.ciphertext
        : sealedBundle.ciphertext instanceof Uint8Array
          ? Buffer.from(sealedBundle.ciphertext)
          : typeof sealedBundle.ciphertext === 'string'
            ? Buffer.from(sealedBundle.ciphertext, 'base64')
            : null;
      if (!ciphertext) {
        throw new BundleCryptoError('MALFORMED_BUNDLE', 'Invalid ciphertext in sealed bundle object');
      }
      return { envelope: sealedBundle.envelope, ciphertext };
    }
    if (sealedBundle.format === SEALED_BUNDLE_FORMAT && sealedBundle.ciphertext !== undefined) {
      const { ciphertext: rawCt, ...envelope } = sealedBundle;
      const ciphertext = Buffer.isBuffer(rawCt)
        ? rawCt
        : rawCt instanceof Uint8Array
          ? Buffer.from(rawCt)
          : typeof rawCt === 'string'
            ? Buffer.from(rawCt, 'base64')
            : null;
      if (!ciphertext) {
        throw new BundleCryptoError('MALFORMED_BUNDLE', 'Invalid ciphertext in flat sealed bundle object');
      }
      return { envelope, ciphertext };
    }
  }

  throw new BundleCryptoError('MALFORMED_BUNDLE', 'Unsupported sealed bundle input');
}

function validateEnvelopeSchema(envelope, ciphertextLength = null) {
  if (!isPlainObject(envelope)) {
    throw new BundleCryptoError('INVALID_SCHEMA', 'Sealed bundle envelope must be a JSON object');
  }
  if (envelope.format !== SEALED_BUNDLE_FORMAT) {
    throw new BundleCryptoError('INVALID_SCHEMA', `Unsupported sealed bundle format: ${String(envelope.format)}`);
  }
  assertNonEmptyString(envelope.bundleId, 'bundleId', 128);
  assertNonEmptyString(envelope.product, 'product', 128);
  assertNonEmptyString(envelope.version, 'version', 128);
  assertNonEmptyString(envelope.customer, 'customer', 256);
  assertNonEmptyString(envelope.tenantId, 'tenantId', 128);
  assertNonEmptyString(envelope.contentType, 'contentType', 128);
  assertNonEmptyString(envelope.publisherKeyId, 'publisherKeyId', 128);
  if (typeof envelope.createdAt !== 'string' || Number.isNaN(Date.parse(envelope.createdAt))) {
    throw new BundleCryptoError('INVALID_SCHEMA', 'Invalid createdAt timestamp');
  }
  if (!Number.isInteger(envelope.plaintextSize) || envelope.plaintextSize < 0) {
    throw new BundleCryptoError('INVALID_SCHEMA', 'Invalid plaintextSize');
  }
  if (typeof envelope.plaintextSha256 !== 'string' || !SHA256_HEX_REGEX.test(envelope.plaintextSha256)) {
    throw new BundleCryptoError('INVALID_SCHEMA', 'Invalid plaintextSha256');
  }
  if (!isPlainObject(envelope.cipher)) {
    throw new BundleCryptoError('INVALID_SCHEMA', 'Missing cipher metadata');
  }
  if (envelope.cipher.algorithm !== 'aes-256-gcm') {
    throw new BundleCryptoError('INVALID_SCHEMA', `Unsupported cipher algorithm: ${String(envelope.cipher.algorithm)}`);
  }
  const iv = decodeExactBase64(envelope.cipher.iv, IV_BYTES, 'cipher.iv');
  const authTag = decodeExactBase64(envelope.cipher.authTag, AUTH_TAG_BYTES, 'cipher.authTag');
  if (!Number.isInteger(envelope.cipher.ciphertextSize) || envelope.cipher.ciphertextSize < 0) {
    throw new BundleCryptoError('INVALID_SCHEMA', 'Invalid cipher.ciphertextSize');
  }
  if (typeof envelope.cipher.ciphertextSha256 !== 'string' || !SHA256_HEX_REGEX.test(envelope.cipher.ciphertextSha256)) {
    throw new BundleCryptoError('INVALID_SCHEMA', 'Invalid cipher.ciphertextSha256');
  }
  if (ciphertextLength !== null && ciphertextLength !== envelope.cipher.ciphertextSize) {
    throw new BundleCryptoError(
      'CIPHERTEXT_SIZE_MISMATCH',
      `Ciphertext length mismatch: expected ${envelope.cipher.ciphertextSize} bytes, got ${ciphertextLength}`,
    );
  }
  if (!Array.isArray(envelope.recipients) || envelope.recipients.length === 0) {
    throw new BundleCryptoError('INVALID_SCHEMA', 'Sealed bundle must contain at least one wrapped recipient entry');
  }
  const seenRecipients = new Set();
  for (const r of envelope.recipients) {
    if (!isPlainObject(r)) {
      throw new BundleCryptoError('INVALID_SCHEMA', 'Recipient entry must be an object');
    }
    const rid = assertNonEmptyString(r.recipientId, 'recipients[].recipientId', 128);
    if (seenRecipients.has(rid)) {
      throw new BundleCryptoError('INVALID_SCHEMA', `Duplicate recipientId: ${rid}`);
    }
    seenRecipients.add(rid);
    if (r.algorithm === RECIPIENT_ALG_X25519) {
      if (typeof r.ephemeralPublicKeyPem !== 'string' || !r.ephemeralPublicKeyPem.trim() || r.ephemeralPublicKeyPem.length > 4096) {
        throw new BundleCryptoError('INVALID_SCHEMA', 'Invalid recipients[].ephemeralPublicKeyPem');
      }
      if (typeof r.recipientPublicKeyFingerprint !== 'string' || !SHA256_HEX_REGEX.test(r.recipientPublicKeyFingerprint)) {
        throw new BundleCryptoError('INVALID_SCHEMA', 'Invalid recipients[].recipientPublicKeyFingerprint');
      }
    } else if (r.algorithm !== RECIPIENT_ALG_KEK) {
      throw new BundleCryptoError('INVALID_SCHEMA', `Unsupported recipient algorithm: ${String(r.algorithm)}`);
    }
    decodeExactBase64(r.salt, SALT_BYTES, 'recipients[].salt');
    decodeExactBase64(r.iv, IV_BYTES, 'recipients[].iv');
    decodeExactBase64(r.wrappedDek, DEK_BYTES, 'recipients[].wrappedDek');
    decodeExactBase64(r.authTag, AUTH_TAG_BYTES, 'recipients[].authTag');
  }

  if (!isPlainObject(envelope.signature)) {
    throw new BundleCryptoError('MISSING_SIGNATURE', 'Sealed bundle is missing publisher signature');
  }
  if (envelope.signature.algorithm !== 'ed25519') {
    throw new BundleCryptoError('INVALID_SIGNATURE', `Unsupported signature algorithm: ${String(envelope.signature.algorithm)}`);
  }
  assertNonEmptyString(envelope.signature.keyId, 'signature.keyId', 128);
  if (envelope.signature.keyId !== envelope.publisherKeyId) {
    throw new BundleCryptoError('INVALID_SIGNATURE', 'signature.keyId does not match publisherKeyId');
  }
  const sigBytes = decodeExactBase64(envelope.signature.value, 64, 'signature.value');
  return { iv, authTag, sigBytes };
}

/**
 * Seals (encrypts + wraps DEK + Ed25519 signs) a plaintext release archive/buffer for one or more recipients.
 * Returns `{ format, envelope, ciphertext, bundle }` where `bundle` is the binary `MDNSB1\x00\x01` Buffer.
 */
export function sealBundle(plaintextInput, options = {}) {
  const plaintext = Buffer.isBuffer(plaintextInput)
    ? plaintextInput
    : plaintextInput instanceof Uint8Array
      ? Buffer.from(plaintextInput)
      : typeof plaintextInput === 'string'
        ? Buffer.from(plaintextInput, 'utf8')
        : null;
  if (!plaintext) {
    throw new BundleCryptoError('INVALID_INPUT', 'sealBundle requires a Buffer, Uint8Array, or string plaintext');
  }

  const product = assertNonEmptyString(options.product, 'product', 128);
  const version = assertNonEmptyString(options.version, 'version', 128);
  const customer = assertNonEmptyString(options.customer, 'customer', 256);
  const tenantId = assertNonEmptyString(options.tenantId, 'tenantId', 128);
  const contentType = assertNonEmptyString(options.contentType ?? 'application/gzip', 'contentType', 128);
  const bundleId = assertNonEmptyString(options.bundleId ?? randomUUID(), 'bundleId', 128);
  const publisherKeyId = assertNonEmptyString(options.publisherKeyId ?? 'publisher-default', 'publisherKeyId', 128);
  const createdAt = options.createdAt ?? new Date().toISOString();
  if (typeof createdAt !== 'string' || Number.isNaN(Date.parse(createdAt))) {
    throw new BundleCryptoError('INVALID_SCHEMA', 'Invalid createdAt ISO timestamp');
  }

  if (typeof options.publisherPrivateKeyPem !== 'string' || !options.publisherPrivateKeyPem.trim()) {
    throw new BundleCryptoError('INVALID_PUBLISHER_KEY', 'sealBundle requires publisherPrivateKeyPem (Ed25519)');
  }
  const publisherPriv = createPrivateKey(options.publisherPrivateKeyPem);
  if (publisherPriv.asymmetricKeyType !== 'ed25519') {
    throw new BundleCryptoError(
      'INVALID_PUBLISHER_KEY',
      `Publisher key type "${publisherPriv.asymmetricKeyType}" is not ed25519`,
    );
  }

  // Normalize recipient definitions (multi-recipient array or single shorthand).
  const recipientInputs = [];
  if (Array.isArray(options.recipients)) {
    recipientInputs.push(...options.recipients);
  }
  if (options.recipientPublicKeyPem) {
    recipientInputs.push({
      recipientId: options.recipientId ?? 'default',
      publicKeyPem: options.recipientPublicKeyPem,
    });
  }
  if (options.kek !== undefined && options.kek !== null) {
    recipientInputs.push({
      recipientId: options.kekId ?? options.recipientId ?? 'kek-default',
      kek: options.kek,
    });
  }
  if (recipientInputs.length === 0) {
    throw new BundleCryptoError(
      'MISSING_RECIPIENTS',
      'sealBundle requires at least one recipient (recipients[], recipientPublicKeyPem, or kek)',
    );
  }

  const seenIds = new Set();
  for (const r of recipientInputs) {
    const rid = assertNonEmptyString(r?.recipientId, 'recipient.recipientId', 128);
    if (seenIds.has(rid)) {
      throw new BundleCryptoError('DUPLICATE_RECIPIENT', `Duplicate recipientId: ${rid}`);
    }
    seenIds.add(rid);
  }

  const plaintextSha256 = sha256Hex(plaintext);
  const dek = randomBytes(DEK_BYTES);
  const iv = randomBytes(IV_BYTES);
  const aad = buildBundleAad({
    format: SEALED_BUNDLE_FORMAT,
    product,
    version,
    customer,
    tenantId,
    plaintextSha256,
  });

  let ciphertext;
  let authTag;
  let wrappedRecipients;
  try {
    const cipher = createCipheriv('aes-256-gcm', dek, iv, { authTagLength: AUTH_TAG_BYTES });
    cipher.setAAD(aad);
    ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    authTag = cipher.getAuthTag();

    const context = { product, version, customer, tenantId };
    wrappedRecipients = recipientInputs.map(r => {
      if (r.publicKeyPem) {
        return wrapDekForX25519(dek, r, context);
      }
      if (r.kek !== undefined && r.kek !== null) {
        return wrapDekForKek(dek, r, context);
      }
      throw new BundleCryptoError(
        'INVALID_RECIPIENT',
        `Recipient "${r.recipientId}" must provide publicKeyPem (X25519) or kek`,
      );
    });
  } finally {
    dek.fill(0);
  }

  const header = {
    format: SEALED_BUNDLE_FORMAT,
    bundleId,
    product,
    version,
    customer,
    tenantId,
    createdAt,
    contentType,
    plaintextSize: plaintext.length,
    plaintextSha256,
    cipher: {
      algorithm: 'aes-256-gcm',
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      ciphertextSize: ciphertext.length,
      ciphertextSha256: sha256Hex(ciphertext),
    },
    recipients: wrappedRecipients,
    publisherKeyId,
  };

  const sigValue = cryptoSign(null, Buffer.from(canonicalJson(header), 'utf8'), publisherPriv).toString('base64');
  const envelope = {
    ...header,
    signature: {
      algorithm: 'ed25519',
      keyId: publisherKeyId,
      value: sigValue,
    },
  };

  const bundle = serializeSealedBundle({ envelope, ciphertext });
  return {
    format: SEALED_BUNDLE_FORMAT,
    envelope,
    ciphertext,
    bundle,
  };
}

/**
 * Seals a plaintext buffer and returns the self-contained binary `MDNSB1\x00\x01` Buffer.
 */
export function sealBundleToBuffer(plaintextInput, options = {}) {
  return sealBundle(plaintextInput, options).bundle;
}

/**
 * Verifies the Ed25519 publisher signature, envelope schema, ciphertext SHA-256, and optional
 * customer/product/tenant/version bindings WITHOUT decrypting or requiring any recipient private key.
 */
export function verifySealedBundle(sealedBundle, options = {}) {
  let parsed;
  try {
    parsed = parseSealedBundle(sealedBundle);
  } catch (error) {
    return { valid: false, code: error.code ?? 'MALFORMED_BUNDLE', reason: error.message };
  }

  const { envelope, ciphertext } = parsed;
  let validated;
  try {
    validated = validateEnvelopeSchema(envelope, ciphertext.length);
  } catch (error) {
    return { valid: false, code: error.code ?? 'INVALID_SCHEMA', reason: error.message };
  }

  if (!options.publisherPublicKeys) {
    return { valid: false, code: 'MISSING_PUBLISHER_KEY', reason: 'publisherPublicKeys is required for verification' };
  }

  const resolved = resolvePublisherKey(options.publisherPublicKeys, envelope.signature.keyId);
  if (!resolved.keyPem) {
    return { valid: false, code: 'UNKNOWN_PUBLISHER_KEY', reason: resolved.reason };
  }

  let pubKeyObj;
  try {
    pubKeyObj = createPublicKey(resolved.keyPem);
    if (pubKeyObj.asymmetricKeyType !== 'ed25519') {
      return {
        valid: false,
        code: 'INVALID_PUBLISHER_KEY',
        reason: `Unsupported publisher key type: ${pubKeyObj.asymmetricKeyType}`,
      };
    }
  } catch (error) {
    return { valid: false, code: 'INVALID_PUBLISHER_KEY', reason: `Invalid publisher public key: ${error.message}` };
  }

  const headerBytes = Buffer.from(canonicalJson(envelopePayload(envelope)), 'utf8');
  let sigValid = false;
  try {
    sigValid = cryptoVerify(null, headerBytes, pubKeyObj, validated.sigBytes);
  } catch {
    sigValid = false;
  }
  if (!sigValid) {
    return { valid: false, code: 'INVALID_SIGNATURE', reason: 'Publisher Ed25519 signature verification failed' };
  }

  const actualCiphertextSha256 = sha256Hex(ciphertext);
  if (!safeHexEqual(actualCiphertextSha256, envelope.cipher.ciphertextSha256)) {
    return {
      valid: false,
      code: 'CIPHERTEXT_DIGEST_MISMATCH',
      reason: `Ciphertext SHA-256 mismatch: expected ${envelope.cipher.ciphertextSha256}, got ${actualCiphertextSha256}`,
    };
  }

  if (options.expectedCustomer !== undefined && !safeStringEqual(envelope.customer, String(options.expectedCustomer))) {
    return {
      valid: false,
      code: 'CUSTOMER_MISMATCH',
      reason: `Bundle customer mismatch: expected ${options.expectedCustomer}, got ${envelope.customer}`,
    };
  }
  if (options.expectedProduct !== undefined && !safeStringEqual(envelope.product, String(options.expectedProduct))) {
    return {
      valid: false,
      code: 'PRODUCT_MISMATCH',
      reason: `Bundle product mismatch: expected ${options.expectedProduct}, got ${envelope.product}`,
    };
  }
  if (options.expectedTenantId !== undefined && !safeStringEqual(envelope.tenantId, String(options.expectedTenantId))) {
    return {
      valid: false,
      code: 'TENANT_MISMATCH',
      reason: `Bundle tenantId mismatch: expected ${options.expectedTenantId}, got ${envelope.tenantId}`,
    };
  }
  if (options.expectedVersion !== undefined && !safeStringEqual(envelope.version, String(options.expectedVersion))) {
    return {
      valid: false,
      code: 'VERSION_MISMATCH',
      reason: `Bundle version mismatch: expected ${options.expectedVersion}, got ${envelope.version}`,
    };
  }

  return {
    valid: true,
    publisherKeyId: envelope.signature.keyId,
    envelope,
    ciphertext,
    iv: validated.iv,
    authTag: validated.authTag,
  };
}

function unwrapDekWithX25519(envelope, recipientPrivateKeyPem, preferredRecipientId = null) {
  const privKey = createPrivateKey(recipientPrivateKeyPem);
  if (privKey.asymmetricKeyType !== 'x25519') {
    throw new BundleCryptoError(
      'INVALID_RECIPIENT_KEY',
      `Recipient private key type "${privKey.asymmetricKeyType}" is not x25519`,
    );
  }
  const derivedPubFp = publicKeyFingerprint(createPublicKey(privKey));

  const candidates = envelope.recipients.filter(r => {
    if (r.algorithm !== RECIPIENT_ALG_X25519) return false;
    if (preferredRecipientId && r.recipientId !== preferredRecipientId) return false;
    return safeHexEqual(r.recipientPublicKeyFingerprint, derivedPubFp);
  });

  if (candidates.length === 0) {
    throw new BundleCryptoError(
      'RECIPIENT_KEY_MISMATCH',
      preferredRecipientId
        ? `No X25519 recipient entry matching recipientId "${preferredRecipientId}" and provided private key`
        : 'Provided X25519 private key does not match any recipient in this sealed bundle',
    );
  }

  const entry = candidates[0];
  const ephPub = createPublicKey(entry.ephemeralPublicKeyPem);
  if (ephPub.asymmetricKeyType !== 'x25519') {
    throw new BundleCryptoError('INVALID_RECIPIENT_KEY', 'Ephemeral key in recipient entry is not x25519');
  }
  const ephPubFp = publicKeyFingerprint(ephPub);
  const salt = decodeExactBase64(entry.salt, SALT_BYTES, 'recipients[].salt');
  const wrapIv = decodeExactBase64(entry.iv, IV_BYTES, 'recipients[].iv');
  const wrappedDek = decodeExactBase64(entry.wrappedDek, DEK_BYTES, 'recipients[].wrappedDek');
  const wrapTag = decodeExactBase64(entry.authTag, AUTH_TAG_BYTES, 'recipients[].authTag');

  const wrapInfo = buildWrapInfo({
    recipientId: entry.recipientId,
    algorithm: RECIPIENT_ALG_X25519,
    ephemeralPublicKeyFingerprint: ephPubFp,
    recipientPublicKeyFingerprint: derivedPubFp,
    product: envelope.product,
    version: envelope.version,
    customer: envelope.customer,
    tenantId: envelope.tenantId,
  });

  const sharedSecret = diffieHellman({ privateKey: privKey, publicKey: ephPub });
  let wrapKey;
  try {
    wrapKey = Buffer.from(hkdfSync('sha256', sharedSecret, salt, wrapInfo, DEK_BYTES));
    const decipher = createDecipheriv('aes-256-gcm', wrapKey, wrapIv, { authTagLength: AUTH_TAG_BYTES });
    decipher.setAAD(wrapInfo);
    decipher.setAuthTag(wrapTag);
    const dek = Buffer.concat([decipher.update(wrappedDek), decipher.final()]);
    if (dek.length !== DEK_BYTES) {
      dek.fill(0);
      throw new BundleCryptoError('DEK_UNWRAP_FAILED', 'Unwrapped DEK has unexpected length');
    }
    return { dek, recipientId: entry.recipientId };
  } catch (error) {
    if (error instanceof BundleCryptoError) throw error;
    throw new BundleCryptoError('DEK_UNWRAP_FAILED', `Failed to unwrap DEK for recipient "${entry.recipientId}": ${error.message}`);
  } finally {
    sharedSecret.fill(0);
    if (wrapKey) wrapKey.fill(0);
  }
}

function unwrapDekWithKek(envelope, kek, preferredRecipientId = null) {
  const kekBytes = normalizeKek(kek);
  const candidates = envelope.recipients.filter(r => {
    if (r.algorithm !== RECIPIENT_ALG_KEK) return false;
    if (preferredRecipientId && r.recipientId !== preferredRecipientId) return false;
    return true;
  });
  if (candidates.length === 0) {
    kekBytes.fill(0);
    throw new BundleCryptoError(
      'RECIPIENT_KEY_MISMATCH',
      preferredRecipientId
        ? `No KEK recipient entry matching recipientId "${preferredRecipientId}"`
        : 'Sealed bundle contains no KEK-wrapped recipient entries',
    );
  }

  try {
    for (const entry of candidates) {
      const salt = decodeExactBase64(entry.salt, SALT_BYTES, 'recipients[].salt');
      const wrapIv = decodeExactBase64(entry.iv, IV_BYTES, 'recipients[].iv');
      const wrappedDek = decodeExactBase64(entry.wrappedDek, DEK_BYTES, 'recipients[].wrappedDek');
      const wrapTag = decodeExactBase64(entry.authTag, AUTH_TAG_BYTES, 'recipients[].authTag');
      const wrapInfo = buildWrapInfo({
        recipientId: entry.recipientId,
        algorithm: RECIPIENT_ALG_KEK,
        product: envelope.product,
        version: envelope.version,
        customer: envelope.customer,
        tenantId: envelope.tenantId,
      });

      let wrapKey;
      try {
        wrapKey = Buffer.from(hkdfSync('sha256', kekBytes, salt, wrapInfo, DEK_BYTES));
        const decipher = createDecipheriv('aes-256-gcm', wrapKey, wrapIv, { authTagLength: AUTH_TAG_BYTES });
        decipher.setAAD(wrapInfo);
        decipher.setAuthTag(wrapTag);
        const dek = Buffer.concat([decipher.update(wrappedDek), decipher.final()]);
        if (dek.length === DEK_BYTES) {
          return { dek, recipientId: entry.recipientId };
        }
        dek.fill(0);
      } catch {
        // Try next candidate KEK entry if multiple exist.
      } finally {
        if (wrapKey) wrapKey.fill(0);
      }
    }
    throw new BundleCryptoError('DEK_UNWRAP_FAILED', 'Failed to unwrap DEK with provided KEK');
  } finally {
    kekBytes.fill(0);
  }
}

/**
 * Verifies Ed25519 signature, checks ciphertext digest & metadata expectations, unwraps DEK,
 * decrypts entirely in memory with canonical AAD, verifies `plaintextSha256`, and returns
 * `{ plaintext, envelope, publisherKeyId, recipientId }` without ever writing plaintext to disk.
 */
export function unsealBundle(sealedBundle, options = {}) {
  const verified = verifySealedBundle(sealedBundle, options);
  if (!verified.valid) {
    throw new BundleCryptoError(verified.code ?? 'VERIFICATION_FAILED', verified.reason);
  }

  const { envelope, ciphertext, iv, authTag, publisherKeyId } = verified;

  let unwrapped;
  if (options.recipientPrivateKeyPem) {
    unwrapped = unwrapDekWithX25519(envelope, options.recipientPrivateKeyPem, options.recipientId ?? null);
  } else if (options.kek !== undefined && options.kek !== null) {
    unwrapped = unwrapDekWithKek(envelope, options.kek, options.recipientId ?? null);
  } else {
    throw new BundleCryptoError('MISSING_DECRYPTION_KEY', 'unsealBundle requires recipientPrivateKeyPem (X25519) or kek');
  }

  const { dek, recipientId } = unwrapped;
  const aad = buildBundleAad({
    format: envelope.format,
    product: envelope.product,
    version: envelope.version,
    customer: envelope.customer,
    tenantId: envelope.tenantId,
    plaintextSha256: envelope.plaintextSha256,
  });

  let plaintext;
  try {
    const decipher = createDecipheriv('aes-256-gcm', dek, iv, { authTagLength: AUTH_TAG_BYTES });
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch (error) {
    throw new BundleCryptoError('DECRYPTION_FAILED', `Authenticated AES-256-GCM decryption failed: ${error.message}`);
  } finally {
    dek.fill(0);
  }

  if (plaintext.length !== envelope.plaintextSize) {
    throw new BundleCryptoError(
      'PLAINTEXT_SIZE_MISMATCH',
      `Decrypted plaintext size mismatch: expected ${envelope.plaintextSize}, got ${plaintext.length}`,
    );
  }
  const actualPlaintextSha256 = sha256Hex(plaintext);
  if (!safeHexEqual(actualPlaintextSha256, envelope.plaintextSha256)) {
    throw new BundleCryptoError(
      'PLAINTEXT_DIGEST_MISMATCH',
      `Decrypted plaintext SHA-256 mismatch: expected ${envelope.plaintextSha256}, got ${actualPlaintextSha256}`,
    );
  }

  return {
    plaintext,
    envelope,
    publisherKeyId,
    recipientId,
  };
}

/**
 * In-memory-only unseal API returning the verified plaintext `Buffer` without ever touching disk.
 */
export function unsealBundleToBuffer(sealedBundle, options = {}) {
  return unsealBundle(sealedBundle, options).plaintext;
}

/**
 * Inspects sealed bundle envelope metadata without verifying signature or decrypting ciphertext.
 */
export function inspectSealedBundle(sealedBundle) {
  const { envelope, ciphertext } = parseSealedBundle(sealedBundle);
  validateEnvelopeSchema(envelope, ciphertext.length);
  return {
    verified: false,
    format: envelope.format,
    bundleId: envelope.bundleId,
    product: envelope.product,
    version: envelope.version,
    customer: envelope.customer,
    tenantId: envelope.tenantId,
    createdAt: envelope.createdAt,
    contentType: envelope.contentType,
    plaintextSize: envelope.plaintextSize,
    plaintextSha256: envelope.plaintextSha256,
    ciphertextSize: envelope.cipher.ciphertextSize,
    ciphertextSha256: envelope.cipher.ciphertextSha256,
    cipherAlgorithm: envelope.cipher.algorithm,
    publisherKeyId: envelope.publisherKeyId,
    recipients: envelope.recipients.map(r => ({
      recipientId: r.recipientId,
      algorithm: r.algorithm,
      ...(r.recipientPublicKeyFingerprint ? { recipientPublicKeyFingerprint: r.recipientPublicKeyFingerprint } : {}),
    })),
  };
}
