#!/usr/bin/env node
// MDN Apollo Spoke Pull Agent (v0.8.0).
// Runs outbound-only from customer VPC/NAT installations:
// 1. Collects read-only installation receipt, component versions & health status, signs `mdn-fleet-report-v1`.
// 2. Posts signed heartbeat to Apollo Hub and receives single (`apply`) or multi-step (`apply_plan`) directive.
// 3. Streams verified archive bytes directly to disk per step (or verifies signed OCI image digest), verifies SHA-256 +
//    Ed25519 publisher signature, forwards MDN_MIGRATION_MODE & MDN_OCI_IMAGE to the local adapter asynchronously
//    while keeping periodic Hub heartbeats alive, and supports automatic local rollback on failure.
import {
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  hkdfSync,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';
import { spawn } from 'node:child_process';
import {
  chmodSync,
  closeSync,
  copyFileSync,
  createWriteStream,
  existsSync,
  fsyncSync,
  mkdirSync,
  lstatSync,
  realpathSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import {
  assertEvolveProvenanceDigestIntegrity,
  extractEvolveProvenance,
  inspectReleaseArchiveProvenance,
  validateEvolveProvenance,
  verifyCandidateDeliveryConvergence,
} from './evolve-provenance.mjs';
import { isNamedApprovalActor } from './auth.mjs';
import { SEALED_BUNDLE_MAGIC, unsealBundle } from './bundle-crypto.mjs';
import { buildFleetReport, canonicalJson, validateHealthMetrics } from './fleet-report.mjs';
import { defaultMigrationMode, fileSha256, verifyReleaseAttestation } from './signing.mjs';
import { extractPreparedRejection, extractPreparedRejectionFromError, isFirstOnboardingHeldReceipt, preparedRecoveryHold, preparedRecoveryProduct, preparedUnlockFence, preparedVerifiedHold, preparedUnlockMarker, recoveryFingerprint, rolloutDiagnostics, validatePreparedForward, validatePreparedRecovery, validatePreparedUnlock } from './prepared-recovery.mjs';

export { verifyCandidateDeliveryConvergence };

const sha256Regex = /^[a-f0-9]{64}$/;
const ociImageRegex = /^[^\s@]+@sha256:[a-f0-9]{64}$/;
const DEFAULT_ADAPTER_TIMEOUT_MS = 300_000;
const SECRET_ENVELOPE_FORMAT = 'mdn-apollo-secret-envelope-v1';
const SECRET_PLAINTEXT_FORMAT = 'mdn-apollo-secrets-plaintext-v1';
const SECRET_DEK_WRAP_PURPOSE = 'mdn-apollo-secret-dek-wrap-v1';
const SECRET_ALG_X25519 = 'x25519-hkdf-sha256-aes-256-gcm';
const SECRET_ALG_KEK = 'aes-256-gcm-kek';
const BASE64_REGEX = /^[A-Za-z0-9+/]+={0,2}$/;
const SAFE_ENTITY_ID_REGEX = /^[a-z0-9][a-z0-9_.:-]{0,127}$/i;
const SAFE_SECRET_NAME_REGEX = /^[a-z0-9][a-z0-9_.-]{0,127}$/i;
let atomicTmpSeq = 0;

function writeBytesAtomic0600(filePath, data, flush = false) {
  const parent = dirname(filePath);
  if (parent) {
    mkdirSync(parent, { recursive: true, mode: 0o700 });
  }
  if (existsSync(filePath) && lstatSync(filePath).isSymbolicLink()) {
    throw new Error(`Refusing atomic write to symlink target: ${filePath}`);
  }
  const tmpPath = join(
    parent,
    `.tmp.${basename(filePath)}.${process.pid}.${Date.now()}.${++atomicTmpSeq}`,
  );
  writeFileSync(tmpPath, data, { mode: 0o600, flush });
  chmodSync(tmpPath, 0o600);
  renameSync(tmpPath, filePath);
  if (flush) {
    const fd = openSync(parent, 'r');
    try { fsyncSync(fd); } finally { closeSync(fd); }
  }
}

function writeJsonAtomic0600(filePath, data, flush = false) {
  writeBytesAtomic0600(filePath, JSON.stringify(data, null, 2) + '\n', flush);
}

function resolveAdapterTimeoutMs(config, env = process.env) {
  const raw = config.adapterTimeoutMs ?? env.MDN_ADAPTER_TIMEOUT_MS ?? env.APOLLO_ADAPTER_TIMEOUT_MS;
  if (raw === undefined || raw === null || raw === '') {
    return DEFAULT_ADAPTER_TIMEOUT_MS;
  }
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return DEFAULT_ADAPTER_TIMEOUT_MS;
  }
  return Math.max(100, Math.floor(parsed));
}

function collectPinnedArchiveDigests(directiveDigest, prevState, nextState) {
  const pinned = new Set();
  const add = (val) => {
    const valid = validSha256(val);
    if (valid) pinned.add(valid);
  };
  add(directiveDigest);
  if (prevState) {
    add(prevState.archiveDigest);
    add(prevState.overlayDigest);
    if (isPlainObject(prevState.components)) {
      for (const comp of Object.values(prevState.components)) {
        if (isPlainObject(comp)) {
          add(comp.archiveDigest ?? comp.digest);
        }
      }
    }
  }
  if (nextState) {
    add(nextState.archiveDigest);
    add(nextState.overlayDigest);
    if (isPlainObject(nextState.components)) {
      for (const comp of Object.values(nextState.components)) {
        if (isPlainObject(comp)) {
          add(comp.archiveDigest ?? comp.digest);
        }
      }
    }
  }
  return [...pinned];
}

export function spokeDefaultMigrationMode(kind = 'solution') {
  if (kind === 'overlay' || kind === 'function' || kind === 'agent-pack') return 'online';
  return defaultMigrationMode(kind);
}

function isHotSmallPackageKind(kind = 'solution') {
  return kind === 'overlay' || kind === 'function' || kind === 'agent-pack';
}

function isPlainObject(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function cloneJson(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

function validSha256(value) {
  return typeof value === 'string' && sha256Regex.test(value) ? value : null;
}

function nonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0 ? value : null;
}

function extractHotPackageDigest(obj, kind = null) {
  if (!isPlainObject(obj)) return null;
  if (kind === 'overlay') return nonEmptyString(obj.overlayDigest);
  if (kind === 'agent-pack') return nonEmptyString(obj.agentPackDigest);
  if (kind === 'function') return nonEmptyString(obj.functionDigest);
  return nonEmptyString(obj.overlayDigest)
    ?? nonEmptyString(obj.agentPackDigest)
    ?? nonEmptyString(obj.functionDigest)
    ?? null;
}

function resolvePreservedHotPackageDigest(installation, priorOverlayDigest) {
  if (!isPlainObject(installation)) return null;
  const ov = nonEmptyString(installation.overlayDigest);
  const pack = nonEmptyString(installation.agentPackDigest);
  const fn = nonEmptyString(installation.functionDigest);
  if (priorOverlayDigest && (priorOverlayDigest === ov || priorOverlayDigest === pack || priorOverlayDigest === fn)) {
    return priorOverlayDigest;
  }
  return ov ?? pack ?? fn ?? null;
}

export function isSealedBundleBuffer(buf) {
  if (!buf || buf.length < SEALED_BUNDLE_MAGIC.length) return false;
  for (let i = 0; i < SEALED_BUNDLE_MAGIC.length; i += 1) {
    if (buf[i] !== SEALED_BUNDLE_MAGIC[i]) return false;
  }
  return true;
}

export function isSealedBundleFile(filePath) {
  if (!filePath || !existsSync(filePath)) return false;
  const fd = openSync(filePath, 'r');
  try {
    const magic = Buffer.alloc(SEALED_BUNDLE_MAGIC.length);
    const bytesRead = readSync(fd, magic, 0, SEALED_BUNDLE_MAGIC.length, 0);
    if (bytesRead < SEALED_BUNDLE_MAGIC.length) return false;
    return isSealedBundleBuffer(magic);
  } finally {
    closeSync(fd);
  }
}

function unsealStagedArtifact({
  sealedPath,
  workDir,
  archiveDigest,
  expectedPlaintextSha256 = null,
  publisherPublicKeys = null,
  decryptionPrivateKeyPem = null,
  decryptionKek = null,
  decryptionRecipientId = null,
  expectedCustomer = undefined,
  expectedProduct = undefined,
}) {
  if (!decryptionPrivateKeyPem && (decryptionKek === null || decryptionKek === undefined || decryptionKek === '')) {
    throw new Error(
      `Refusing sealed rollout: artifact ${archiveDigest} is sealed (mdn-sealed-bundle-v1) but no Spoke decryption key or KEK is configured`,
    );
  }
  if (!publisherPublicKeys) {
    throw new Error(
      `Refusing sealed rollout: publisherPublicKeys is required to verify sealed bundle ${archiveDigest}`,
    );
  }
  const sealedBytes = readFileSync(sealedPath);
  const unsealed = unsealBundle(sealedBytes, {
    publisherPublicKeys,
    ...(decryptionPrivateKeyPem ? { recipientPrivateKeyPem: decryptionPrivateKeyPem } : {}),
    ...(decryptionKek !== null && decryptionKek !== undefined && decryptionKek !== '' ? { kek: decryptionKek } : {}),
    ...(decryptionRecipientId ? { recipientId: decryptionRecipientId } : {}),
    ...(expectedCustomer !== undefined ? { expectedCustomer } : {}),
    ...(expectedProduct !== undefined ? { expectedProduct } : {}),
  });
  const plaintextSha256 = unsealed.envelope.plaintextSha256;
  if (expectedPlaintextSha256 && plaintextSha256 !== expectedPlaintextSha256) {
    unsealed.plaintext.fill(0);
    throw new Error(
      `Sealed bundle plaintextSha256 mismatch: expected ${expectedPlaintextSha256}, got ${plaintextSha256}`,
    );
  }
  const plaintextPath = join(workDir, `${plaintextSha256}.unsealed.tar.gz`);
  try {
    writeFileSync(plaintextPath, unsealed.plaintext, { mode: 0o600 });
    chmodSync(plaintextPath, 0o600);
  } finally {
    unsealed.plaintext.fill(0);
  }
  return {
    archivePath: plaintextPath,
    adapterDigest: plaintextSha256,
    plaintextSha256,
    sealed: true,
    bundleId: unsealed.envelope.bundleId,
    recipientId: unsealed.recipientId,
  };
}

function sha256HexBuffer(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function safeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  return bufA.length === bufB.length && timingSafeEqual(bufA, bufB);
}

function decodeBase64Strict(value, expectedBytes, field) {
  if (typeof value !== 'string' || !value || !BASE64_REGEX.test(value)) {
    throw new Error(`Invalid ${field}: expected base64 string`);
  }
  const bytes = Buffer.from(value, 'base64');
  if (expectedBytes !== null && bytes.length !== expectedBytes) {
    throw new Error(`Invalid ${field}: expected ${expectedBytes} bytes, got ${bytes.length}`);
  }
  return bytes;
}

function normalizeSecretKek(kek) {
  if (Buffer.isBuffer(kek) || kek instanceof Uint8Array) {
    if (kek.length !== 32) {
      throw new Error(`Invalid decryption KEK length: expected 32 bytes, got ${kek.length}`);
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
  throw new Error('Invalid decryption KEK: expected 32-byte Buffer, 64-char hex, or 32-byte base64');
}

function validateSafeEntityId(entityId) {
  if (typeof entityId !== 'string' || !SAFE_ENTITY_ID_REGEX.test(entityId) || entityId === '.' || entityId === '..') {
    throw new Error(`Invalid entityId: ${String(entityId ?? '')}`);
  }
  return entityId;
}

function validateSafeSecretName(name) {
  if (typeof name !== 'string' || !SAFE_SECRET_NAME_REGEX.test(name) || name === '.' || name === '..') {
    throw new Error(`Invalid secret name: ${String(name ?? '')}`);
  }
  return name;
}

function assertNoSymlinkInsideRoot(rootDir, targetPath) {
  const rel = relative(rootDir, targetPath);
  if (!rel || rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    throw new Error(`Refusing path traversal outside ${rootDir}`);
  }
  let cur = rootDir;
  if (existsSync(cur) && lstatSync(cur).isSymbolicLink()) {
    throw new Error(`Refusing symlink root directory: ${cur}`);
  }
  const parts = rel.split(sep).filter(Boolean);
  for (const part of parts) {
    if (part === '.' || part === '..' || part.includes('\0')) {
      throw new Error(`Refusing unsafe path component in ${targetPath}`);
    }
    cur = join(cur, part);
    if (existsSync(cur) && lstatSync(cur).isSymbolicLink()) {
      throw new Error(`Refusing symlink component inside materialization directory: ${cur}`);
    }
  }
}

function resolveSafeChildPath(baseDir, ...segments) {
  if (typeof baseDir !== 'string' || !baseDir.trim()) {
    throw new Error('Materialization base directory is required');
  }
  const root = resolve(baseDir);
  for (const seg of segments) {
    if (typeof seg !== 'string' || !seg.trim() || seg.includes('\0') || seg === '.' || seg === '..') {
      throw new Error(`Refusing path traversal: invalid path segment`);
    }
  }
  const target = resolve(root, ...segments);
  assertNoSymlinkInsideRoot(root, target);
  return target;
}

function resolveSecretMountPath(secretsDir, entityId, secret) {
  validateSafeEntityId(entityId);
  validateSafeSecretName(secret.name);
  const root = resolve(secretsDir);
  const entityRoot = resolveSafeChildPath(root, entityId);
  const mountPath = nonEmptyString(secret.mountPath);
  if (!mountPath) {
    return resolveSafeChildPath(entityRoot, secret.name);
  }
  if (mountPath.includes('\0') || mountPath.includes('\\')) {
    throw new Error(`Refusing path traversal in mountPath for secret ${secret.name}`);
  }
  const rawParts = mountPath.split('/');
  if (rawParts.some(p => p === '..' || p === '.')) {
    throw new Error(`Refusing path traversal in mountPath for secret ${secret.name}`);
  }
  const candidate = isAbsolute(mountPath)
    ? resolve(mountPath)
    : resolve(entityRoot, mountPath);
  assertNoSymlinkInsideRoot(entityRoot, candidate);
  if (basename(candidate) === '.secret-digests.json') {
    throw new Error(`Refusing mountPath overwriting .secret-digests.json for secret ${secret.name}`);
  }
  return candidate;
}

export function deriveX25519PublicKeyPem(privateKeyPem) {
  const priv = createPrivateKey(privateKeyPem);
  if (priv.asymmetricKeyType !== 'x25519') {
    throw new Error(`Expected x25519 decryption private key, got ${priv.asymmetricKeyType}`);
  }
  const pub = createPublicKey(priv);
  return pub.export({ type: 'spki', format: 'pem' }).toString();
}

export function signSpokeBodyHeaders(installationId, rawBody, privateKeyPem, now = new Date()) {
  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody ?? ''), 'utf8');
  const bodySha256 = sha256HexBuffer(bodyBuf);
  const timestamp = now.toISOString();
  const payload = Buffer.from(`${installationId}\n${timestamp}\n${bodySha256}`, 'utf8');
  const signature = cryptoSign(null, payload, createPrivateKey(privateKeyPem)).toString('base64');
  return {
    'x-apollo-installation': installationId,
    'x-apollo-timestamp': timestamp,
    'x-apollo-signature': signature,
  };
}

export function computeConfigDigest(configOverrides) {
  if (configOverrides === undefined || configOverrides === null) return null;
  return sha256HexBuffer(Buffer.from(canonicalJson(configOverrides), 'utf8'));
}

export function computeEffectiveConfigDigest(configOverrides, secretDigests) {
  const hasConfig = configOverrides !== undefined && configOverrides !== null;
  const normalizedSecrets = sanitizeSecretDigestsMap(secretDigests);
  const hasSecrets = Boolean(normalizedSecrets && Object.keys(normalizedSecrets).length > 0);
  if (!hasConfig && !hasSecrets) return null;
  return sha256HexBuffer(
    Buffer.from(
      canonicalJson({
        configOverrides: hasConfig ? configOverrides : null,
        secretDigests: hasSecrets ? normalizedSecrets : {},
      }),
      'utf8',
    ),
  );
}

function sanitizeSecretDigestsMap(raw) {
  if (!isPlainObject(raw)) return null;
  const out = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof k === 'string' && k.trim() && validSha256(v)) {
      out[k] = v;
    }
  }
  return Object.keys(out).length > 0 ? out : null;
}

function sanitizeEntityRecordForPersistence(raw) {
  if (!isPlainObject(raw)) return null;
  const out = {};
  if (nonEmptyString(raw.product)) out.product = raw.product;
  if (nonEmptyString(raw.kind)) out.kind = raw.kind;
  if (validSha256(raw.archiveDigest)) out.archiveDigest = raw.archiveDigest;
  if (validSha256(raw.configDigest)) out.configDigest = raw.configDigest;
  if (validSha256(raw.effectiveConfigDigest)) out.effectiveConfigDigest = raw.effectiveConfigDigest;
  const secDigests = sanitizeSecretDigestsMap(raw.secretDigests);
  if (secDigests) out.secretDigests = secDigests;
  if (nonEmptyString(raw.status)) out.status = raw.status;
  return Object.keys(out).length > 0 ? out : null;
}

function sanitizeEntitiesMapForPersistence(raw) {
  if (!isPlainObject(raw)) return null;
  const out = {};
  for (const [eid, ent] of Object.entries(raw)) {
    if (!SAFE_ENTITY_ID_REGEX.test(eid)) continue;
    const cleaned = sanitizeEntityRecordForPersistence(ent);
    if (cleaned) out[eid] = cleaned;
  }
  return Object.keys(out).length > 0 ? out : null;
}

export function decryptSecretEnvelope(envelope, options = {}) {
  const {
    expectedInstallationId = null,
    expectedEntityId = null,
    decryptionPrivateKeyPem = null,
    decryptionKek = null,
    expectedSecretDigests = null,
  } = options;

  if (!decryptionPrivateKeyPem && (decryptionKek === null || decryptionKek === undefined || decryptionKek === '')) {
    throw new Error('Refusing secret resolution: no Spoke decryption key or KEK configured');
  }
  if (!isPlainObject(envelope)) {
    throw new Error('Invalid secret envelope: expected JSON object');
  }
  if (envelope.format !== SECRET_ENVELOPE_FORMAT) {
    throw new Error(`Unsupported secret envelope format: ${String(envelope.format)}`);
  }
  const installationId = nonEmptyString(envelope.installationId);
  const entityId = nonEmptyString(envelope.entityId);
  const plaintextSha256 = validSha256(envelope.plaintextSha256);
  if (!installationId || !entityId || !plaintextSha256) {
    throw new Error('Invalid secret envelope metadata');
  }
  if (expectedInstallationId && installationId !== expectedInstallationId) {
    throw new Error(`Secret envelope installationId mismatch: expected ${expectedInstallationId}, got ${installationId}`);
  }
  if (expectedEntityId && entityId !== expectedEntityId) {
    throw new Error(`Secret envelope entityId mismatch: expected ${expectedEntityId}, got ${entityId}`);
  }
  if (!isPlainObject(envelope.cipher) || envelope.cipher.algorithm !== 'aes-256-gcm') {
    throw new Error('Invalid secret envelope cipher');
  }
  if (!isPlainObject(envelope.recipient)) {
    throw new Error('Invalid secret envelope recipient');
  }

  const cipherIv = decodeBase64Strict(envelope.cipher.iv, 12, 'cipher.iv');
  const cipherAuthTag = decodeBase64Strict(envelope.cipher.authTag, 16, 'cipher.authTag');
  const ciphertext = decodeBase64Strict(envelope.cipher.ciphertext, null, 'cipher.ciphertext');

  const rec = envelope.recipient;
  const recipientId = nonEmptyString(rec.recipientId);
  if (!recipientId) throw new Error('Invalid secret envelope recipient.recipientId');
  const salt = decodeBase64Strict(rec.salt, 32, 'recipient.salt');
  const wrapIv = decodeBase64Strict(rec.iv, 12, 'recipient.iv');
  const wrappedDek = decodeBase64Strict(rec.wrappedDek, 32, 'recipient.wrappedDek');
  const wrapAuthTag = decodeBase64Strict(rec.authTag, 16, 'recipient.authTag');

  let ikm = null;
  let wrapKey = null;
  let dek = null;
  let plaintextBuf = null;

  try {
    let wrapInfoObj;
    if (rec.algorithm === SECRET_ALG_X25519) {
      if (!decryptionPrivateKeyPem) {
        throw new Error('Refusing X25519 secret envelope: no Spoke X25519 private key configured');
      }
      const recPriv = createPrivateKey(decryptionPrivateKeyPem);
      if (recPriv.asymmetricKeyType !== 'x25519') {
        throw new Error(`Invalid Spoke decryption key type: expected x25519, got ${recPriv.asymmetricKeyType}`);
      }
      const recPub = createPublicKey(recPriv);
      const recPubFp = sha256HexBuffer(recPub.export({ type: 'spki', format: 'der' }));
      const envRecFp = validSha256(rec.recipientPublicKeyFingerprint);
      if (!envRecFp || !safeHexEqual(envRecFp, recPubFp)) {
        throw new Error('Secret envelope recipientPublicKeyFingerprint does not match Spoke X25519 key');
      }
      if (typeof rec.ephemeralPublicKeyPem !== 'string' || !rec.ephemeralPublicKeyPem.includes('BEGIN PUBLIC KEY')) {
        throw new Error('Invalid secret envelope ephemeralPublicKeyPem');
      }
      const ephPub = createPublicKey(rec.ephemeralPublicKeyPem);
      if (ephPub.asymmetricKeyType !== 'x25519') {
        throw new Error(`Invalid ephemeral key type: ${ephPub.asymmetricKeyType}`);
      }
      const ephPubFp = sha256HexBuffer(ephPub.export({ type: 'spki', format: 'der' }));
      wrapInfoObj = {
        purpose: SECRET_DEK_WRAP_PURPOSE,
        recipientId,
        algorithm: SECRET_ALG_X25519,
        ephemeralPublicKeyFingerprint: ephPubFp,
        recipientPublicKeyFingerprint: recPubFp,
        installationId,
        entityId,
      };
      ikm = diffieHellman({ privateKey: recPriv, publicKey: ephPub });
    } else if (rec.algorithm === SECRET_ALG_KEK) {
      if (decryptionKek === null || decryptionKek === undefined || decryptionKek === '') {
        throw new Error('Refusing KEK secret envelope: no Spoke decryption KEK configured');
      }
      ikm = normalizeSecretKek(decryptionKek);
      wrapInfoObj = {
        purpose: SECRET_DEK_WRAP_PURPOSE,
        recipientId,
        algorithm: SECRET_ALG_KEK,
        installationId,
        entityId,
      };
    } else {
      throw new Error(`Unsupported secret envelope recipient algorithm: ${String(rec.algorithm)}`);
    }

    const wrapInfo = Buffer.from(canonicalJson(wrapInfoObj), 'utf8');
    wrapKey = Buffer.from(hkdfSync('sha256', ikm, salt, wrapInfo, 32));

    const unwrapDecipher = createDecipheriv('aes-256-gcm', wrapKey, wrapIv, { authTagLength: 16 });
    unwrapDecipher.setAAD(wrapInfo);
    unwrapDecipher.setAuthTag(wrapAuthTag);
    try {
      dek = Buffer.concat([unwrapDecipher.update(wrappedDek), unwrapDecipher.final()]);
    } catch {
      throw new Error('Secret envelope DEK unwrap authentication failed');
    }
    if (dek.length !== 32) {
      throw new Error('Unwrapped DEK has invalid length');
    }

    const cipherAad = Buffer.from(
      canonicalJson({
        format: SECRET_ENVELOPE_FORMAT,
        installationId,
        entityId,
        plaintextSha256,
      }),
      'utf8',
    );
    const bodyDecipher = createDecipheriv('aes-256-gcm', dek, cipherIv, { authTagLength: 16 });
    bodyDecipher.setAAD(cipherAad);
    bodyDecipher.setAuthTag(cipherAuthTag);
    try {
      plaintextBuf = Buffer.concat([bodyDecipher.update(ciphertext), bodyDecipher.final()]);
    } catch {
      throw new Error('Secret envelope ciphertext authentication failed');
    }

    const actualPlaintextSha = sha256HexBuffer(plaintextBuf);
    if (!safeHexEqual(actualPlaintextSha, plaintextSha256)) {
      throw new Error('Secret envelope plaintextSha256 integrity mismatch');
    }

    let parsed;
    try {
      parsed = JSON.parse(plaintextBuf.toString('utf8'));
    } catch {
      throw new Error('Secret envelope plaintext is not valid JSON');
    }
    if (!isPlainObject(parsed) || parsed.format !== SECRET_PLAINTEXT_FORMAT) {
      throw new Error('Invalid secret envelope plaintext format');
    }
    if (parsed.installationId !== installationId || parsed.entityId !== entityId) {
      throw new Error('Secret envelope plaintext installationId/entityId mismatch');
    }
    if (!Array.isArray(parsed.secrets)) {
      throw new Error('Invalid secret envelope plaintext: missing secrets array');
    }

    const secrets = [];
    const secretDigests = {};
    for (const item of parsed.secrets) {
      if (!isPlainObject(item)) throw new Error('Invalid secret entry in envelope plaintext');
      const name = validateSafeSecretName(item.name);
      const digest = validSha256(item.digest);
      if (!digest) throw new Error(`Invalid secret digest for ${name}`);
      if (typeof item.value !== 'string') throw new Error(`Invalid secret value type for ${name}`);
      const valBuf = Buffer.from(item.value, 'utf8');
      let actualValueDigest;
      try {
        actualValueDigest = sha256HexBuffer(valBuf);
      } finally {
        valBuf.fill(0);
      }
      if (!safeHexEqual(actualValueDigest, digest)) {
        throw new Error(`Decrypted secret digest mismatch for ${name}`);
      }
      secrets.push({
        name,
        version: item.version ?? null,
        digest,
        value: item.value,
        ...(nonEmptyString(item.envVar) ? { envVar: item.envVar } : {}),
        ...(nonEmptyString(item.mountPath) ? { mountPath: item.mountPath } : {}),
      });
      secretDigests[name] = digest;
    }

    if (isPlainObject(expectedSecretDigests)) {
      for (const [expName, expDigest] of Object.entries(expectedSecretDigests)) {
        if (!validSha256(expDigest)) continue;
        const gotDigest = secretDigests[expName];
        if (!gotDigest || !safeHexEqual(gotDigest, expDigest)) {
          throw new Error(`Resolved secret "${expName}" digest mismatch against expected directive digest`);
        }
      }
    }

    return {
      installationId,
      entityId,
      secrets,
      secretDigests,
    };
  } finally {
    if (ikm) ikm.fill(0);
    if (wrapKey) wrapKey.fill(0);
    if (dek) dek.fill(0);
    if (plaintextBuf) plaintextBuf.fill(0);
  }
}

function resolveConfigDir(config) {
  if (nonEmptyString(config.configDir)) return config.configDir.trim();
  if (nonEmptyString(config.receiptFile)) return join(dirname(config.receiptFile), 'config');
  return null;
}

function resolveSecretsDir(config) {
  if (nonEmptyString(config.secretsDir)) return config.secretsDir.trim();
  if (nonEmptyString(config.receiptFile)) return join(dirname(config.receiptFile), 'secrets');
  return null;
}

function materializeEntityConfig(configDir, entityId, configOverrides, expectedConfigDigest = null) {
  validateSafeEntityId(entityId);
  if (!configDir) {
    throw new Error(`Cannot materialize config for entity "${entityId}": configDir or receiptFile must be configured`);
  }
  const canonicalStr = canonicalJson(configOverrides ?? {});
  const bytes = Buffer.from(canonicalStr, 'utf8');
  const computedDigest = sha256HexBuffer(bytes);
  if (expectedConfigDigest && !safeHexEqual(expectedConfigDigest, computedDigest)) {
    throw new Error(
      `Config digest mismatch for entity "${entityId}": expected ${expectedConfigDigest}, computed ${computedDigest}`,
    );
  }
  const configPath = resolveSafeChildPath(configDir, entityId, 'config.json');
  writeBytesAtomic0600(configPath, bytes, false);
  const metaPath = resolveSafeChildPath(configDir, entityId, '.config-meta.json');
  writeJsonAtomic0600(metaPath, {
    entityId,
    configDigest: computedDigest,
  });
  return { configPath, configDigest: computedDigest };
}

function materializeEntitySecrets(secretsDir, entityId, secrets) {
  validateSafeEntityId(entityId);
  if (!secretsDir) {
    throw new Error(`Cannot materialize secrets for entity "${entityId}": secretsDir or receiptFile must be configured`);
  }
  const root = resolve(secretsDir);
  const secretDigests = {};
  const relativeFiles = {};
  for (const secret of secrets) {
    const targetPath = resolveSecretMountPath(root, entityId, secret);
    const valBuf = Buffer.from(secret.value, 'utf8');
    try {
      writeBytesAtomic0600(targetPath, valBuf, false);
    } finally {
      valBuf.fill(0);
    }
    secretDigests[secret.name] = secret.digest;
    relativeFiles[secret.name] = relative(root, targetPath);
  }
  const manifestPath = resolveSafeChildPath(root, entityId, '.secret-digests.json');
  writeJsonAtomic0600(manifestPath, {
    entityId,
    secretDigests,
    files: relativeFiles,
  });
  return { secretDigests, materializedCount: secrets.length };
}

async function resolveAndMaterializeEntityConfigAndSecrets({
  baseUrl,
  installationId,
  entity,
  secretsResolvePath = '/spoke/v1/secrets/resolve',
  privateKeyPem,
  decryptionPrivateKeyPem = null,
  decryptionKek = null,
  decryptionRecipientId = null,
  configDir = null,
  secretsDir = null,
  now = () => new Date(),
}) {
  const entityId = validateSafeEntityId(entity.entityId);
  const hasConfig = entity.configOverrides !== undefined && entity.configOverrides !== null;
  const expectedConfigDigest = validSha256(entity.configDigest);
  const hasSecretRefs = Array.isArray(entity.secretRefs) && entity.secretRefs.length > 0;
  const expectedSecretDigests = sanitizeSecretDigestsMap(entity.secretDigests);
  const needsSecrets = Boolean(hasSecretRefs || expectedSecretDigests);

  let materializedConfigDigest = expectedConfigDigest;
  if (hasConfig) {
    const mat = materializeEntityConfig(configDir, entityId, entity.configOverrides, expectedConfigDigest);
    materializedConfigDigest = mat.configDigest;
  }

  let materializedSecretDigests = null;
  if (needsSecrets) {
    if (!decryptionPrivateKeyPem && (decryptionKek === null || decryptionKek === undefined || decryptionKek === '')) {
      throw new Error(
        `Refusing secret resolution for entity "${entityId}": no Spoke decryption key or KEK configured`,
      );
    }
    const resolvePath = nonEmptyString(secretsResolvePath) ?? '/spoke/v1/secrets/resolve';
    if (!resolvePath.startsWith('/') || resolvePath.includes('..')) {
      throw new Error(`Refusing invalid secretsResolvePath: ${resolvePath}`);
    }
    const reqBodyObj = {
      entityId,
      ...(hasSecretRefs ? { secretRefs: entity.secretRefs } : {}),
      ...(nonEmptyString(decryptionRecipientId) ? { recipientId: decryptionRecipientId } : {}),
      ...(decryptionPrivateKeyPem ? { recipientPublicKeyPem: deriveX25519PublicKeyPem(decryptionPrivateKeyPem) } : {}),
    };
    const rawBody = JSON.stringify(reqBodyObj);
    const headers = {
      'content-type': 'application/json',
      ...signSpokeBodyHeaders(installationId, rawBody, privateKeyPem, now()),
    };
    const res = await spokeFetch(`${baseUrl}${resolvePath}`, {
      method: 'POST',
      headers,
      body: rawBody,
    });
    const resText = await res.text();
    let resBody = null;
    try {
      resBody = resText ? JSON.parse(resText) : null;
    } catch {
      resBody = null;
    }
    if (!res.ok) {
      throw new Error(`Hub secret resolution failed (${res.status}): ${resBody?.error ?? 'unknown'}`);
    }
    const envelope = isPlainObject(resBody?.envelope)
      ? resBody.envelope
      : (isPlainObject(resBody) && resBody.format === SECRET_ENVELOPE_FORMAT ? resBody : null);
    if (!envelope) {
      throw new Error(`Hub secret resolution response missing ${SECRET_ENVELOPE_FORMAT} envelope`);
    }
    const combinedExpectedDigests = expectedSecretDigests ?? sanitizeSecretDigestsMap(resBody?.secretDigests);
    const decrypted = decryptSecretEnvelope(envelope, {
      expectedInstallationId: installationId,
      expectedEntityId: entityId,
      decryptionPrivateKeyPem,
      decryptionKek,
      expectedSecretDigests: combinedExpectedDigests,
    });
    const matSec = materializeEntitySecrets(secretsDir, entityId, decrypted.secrets);
    materializedSecretDigests = Object.keys(matSec.secretDigests).length > 0 ? matSec.secretDigests : null;
  }

  const computedEffective = computeEffectiveConfigDigest(
    hasConfig ? entity.configOverrides : null,
    materializedSecretDigests,
  );
  const expectedEffective = validSha256(entity.effectiveConfigDigest);
  if (expectedEffective && computedEffective && !safeHexEqual(expectedEffective, computedEffective)) {
    throw new Error(
      `Effective config digest mismatch for entity "${entityId}": expected ${expectedEffective}, computed ${computedEffective}`,
    );
  }

  return {
    entityId,
    product: nonEmptyString(entity.product) ?? null,
    kind: nonEmptyString(entity.kind) ?? null,
    archiveDigest: validSha256(entity.archiveDigest) ?? null,
    configDigest: materializedConfigDigest ?? null,
    secretDigests: materializedSecretDigests,
    effectiveConfigDigest: computedEffective ?? expectedEffective ?? null,
    status: 'converged',
  };
}

function extractDirectiveEntitySpecs(directive, state) {
  const byId = new Map();
  const upsert = (raw) => {
    if (!isPlainObject(raw)) return;
    const eid = nonEmptyString(raw.entityId) ?? nonEmptyString(raw.product) ?? nonEmptyString(raw.solution) ?? nonEmptyString(state?.solution);
    if (!eid || !SAFE_ENTITY_ID_REGEX.test(eid)) return;
    const prev = byId.get(eid) ?? {};
    const configOverrides = raw.configOverrides !== undefined ? raw.configOverrides : prev.configOverrides;
    const configDigest = validSha256(raw.configDigest) ?? (configOverrides !== undefined && configOverrides !== null ? computeConfigDigest(configOverrides) : prev.configDigest ?? null);
    const secretRefs = Array.isArray(raw.secretRefs) ? raw.secretRefs : prev.secretRefs;
    const secretDigests = sanitizeSecretDigestsMap(raw.secretDigests) ?? prev.secretDigests ?? null;
    const effectiveConfigDigest = validSha256(raw.effectiveConfigDigest)
      ?? prev.effectiveConfigDigest
      ?? computeEffectiveConfigDigest(configOverrides ?? null, secretDigests);
    byId.set(eid, {
      entityId: eid,
      product: nonEmptyString(raw.product) ?? nonEmptyString(raw.solution) ?? prev.product ?? null,
      kind: nonEmptyString(raw.kind) ?? prev.kind ?? null,
      archiveDigest: validSha256(raw.archiveDigest ?? raw.desiredDigest) ?? prev.archiveDigest ?? null,
      configOverrides: configOverrides !== undefined ? configOverrides : undefined,
      configDigest,
      secretRefs: secretRefs ?? undefined,
      secretDigests,
      effectiveConfigDigest,
      migrationMode: nonEmptyString(raw.migrationMode) ?? prev.migrationMode ?? null,
    });
  };
  const hasEntityList = Array.isArray(directive?.entities) && directive.entities.length > 0;
  const topHasExplicitConfigOrSecret = Boolean(
    directive?.configOverrides !== undefined ||
    validSha256(directive?.configDigest) ||
    (Array.isArray(directive?.secretRefs) && directive.secretRefs.length > 0) ||
    sanitizeSecretDigestsMap(directive?.secretDigests) ||
    validSha256(directive?.effectiveConfigDigest),
  );
  const explicitTopId = nonEmptyString(directive?.entityId)
    ?? nonEmptyString(directive?.product)
    ?? nonEmptyString(directive?.solution)
    ?? nonEmptyString(state?.solution)
    ?? null;
  if (
    (topHasExplicitConfigOrSecret && (explicitTopId !== null || !hasEntityList)) ||
    (directive?.action === 'apply_config' && !hasEntityList)
  ) {
    upsert({
      entityId: explicitTopId ?? 'primary',
      product: directive.product ?? directive.solution ?? state?.solution,
      kind: directive.kind ?? 'solution',
      archiveDigest: directive.archiveDigest ?? state?.archiveDigest ?? null,
      configOverrides: directive.configOverrides,
      configDigest: directive.configDigest,
      secretRefs: directive.secretRefs,
      secretDigests: directive.secretDigests,
      effectiveConfigDigest: directive.effectiveConfigDigest,
      migrationMode: directive.migrationMode ?? 'online',
    });
  }
  if (hasEntityList) {
    for (const ent of directive.entities) upsert(ent);
  }
  return [...byId.values()];
}

function isAuthorizedForEntityCache(directive) {
  const action = directive?.action;
  if (action === 'apply' || action === 'apply_config' || action === 'apply_plan') {
    return true;
  }
  return action === 'noop' && directive?.reason !== 'unhealthy_on_desired_digest';
}

function scopeDirectiveEntitySpecs(directive, specs, steps = null) {
  const action = directive?.action;
  const explicitEntityId = nonEmptyString(directive?.entityId);
  if ((action === 'apply_config' || action === 'apply') && explicitEntityId) {
    return specs.filter(s => s.entityId === explicitEntityId);
  }
  const stepList = Array.isArray(steps) && steps.length > 0
    ? steps
    : (Array.isArray(directive?.steps) ? directive.steps : []);
  if (action === 'apply_plan' && stepList.length > 0) {
    const stepEntityIds = new Set(stepList.map(s => nonEmptyString(s?.entityId)).filter(Boolean));
    const stepProducts = new Set(
      stepList.map(s => nonEmptyString(s?.product) ?? nonEmptyString(s?.solution)).filter(Boolean),
    );
    return specs.filter(s =>
      stepEntityIds.has(s.entityId) ||
      stepProducts.has(s.entityId) ||
      (s.product && stepProducts.has(s.product)),
    );
  }
  return specs;
}

function getLocalWallClockParts(nowMs, windowConfig) {
  if (typeof windowConfig.timezone === 'string' && windowConfig.timezone.trim()) {
    const dtf = new Intl.DateTimeFormat('en-US', {
      timeZone: windowConfig.timezone.trim(),
      weekday: 'short',
      hour: '2-digit',
      minute: '2-digit',
      hourCycle: 'h23',
    });
    const parts = Object.fromEntries(dtf.formatToParts(new Date(nowMs)).map(p => [p.type, p.value]));
    const dayMap = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
    const localDay = dayMap[parts.weekday];
    const hour = Number(parts.hour) % 24;
    const minute = Number(parts.minute);
    if (localDay !== undefined && Number.isInteger(hour) && Number.isInteger(minute)) {
      return { localDay, localMinutes: hour * 60 + minute };
    }
  }
  const offset = Number(windowConfig.timezoneOffsetMinutes ?? 0) || 0;
  const local = new Date(nowMs + offset * 60_000);
  return {
    localDay: local.getUTCDay(),
    localMinutes: local.getUTCHours() * 60 + local.getUTCMinutes(),
  };
}

export function isWithinLocalWindow(windowConfig, nowInput = new Date()) {
  if (!isPlainObject(windowConfig)) return true;
  const nowMs = nowInput instanceof Date ? nowInput.getTime() : Date.parse(nowInput);
  if (Number.isNaN(nowMs)) return false;

  // Absolute ISO start/end window (common for ad-hoc suppression/blackout windows)
  if (windowConfig.startsAt || windowConfig.endsAt) {
    const startsMs = windowConfig.startsAt ? Date.parse(windowConfig.startsAt) : -Infinity;
    const endsMs = windowConfig.endsAt ? Date.parse(windowConfig.endsAt) : Infinity;
    if (Number.isNaN(startsMs) || Number.isNaN(endsMs)) return false;
    return nowMs >= startsMs && nowMs < endsMs;
  }

  if (!Array.isArray(windowConfig.daysOfWeek) || windowConfig.daysOfWeek.length === 0) {
    return true;
  }
  const { localDay, localMinutes } = getLocalWallClockParts(nowMs, windowConfig);
  const startTotal = (Number(windowConfig.startHour) || 0) * 60 + (Number(windowConfig.startMinute) || 0);
  const endTotal = startTotal + (Number(windowConfig.durationMinutes) || 0);
  const days = new Set(windowConfig.daysOfWeek.map(Number));

  if (days.has(localDay) && localMinutes >= startTotal && localMinutes < Math.min(endTotal, 1440)) {
    return true;
  }
  if (endTotal > 1440) {
    const prevDay = (localDay + 6) % 7;
    const wrappedEnd = endTotal - 1440;
    if (days.has(prevDay) && localMinutes < wrappedEnd) {
      return true;
    }
  }
  return false;
}

export function evaluateLocalRolloutPolicy({
  maintenanceWindow = null,
  suppressionWindows = [],
  migrationMode = 'maintenance',
  now = new Date(),
} = {}) {
  const suppressions = Array.isArray(suppressionWindows) ? suppressionWindows : [];
  for (const sw of suppressions) {
    if (!isPlainObject(sw) || sw.active === false) continue;
    if (isWithinLocalWindow(sw, now)) {
      return {
        allowed: false,
        reason: `suppressed_by_local_window${sw.name ? `:${sw.name}` : ''}`,
        window: sw,
      };
    }
  }
  if (isPlainObject(maintenanceWindow)) {
    const requiresWindow = migrationMode === 'maintenance' || maintenanceWindow.enforceForAll === true;
    if (requiresWindow && !isWithinLocalWindow(maintenanceWindow, now)) {
      return {
        allowed: false,
        reason: 'outside_local_maintenance_window',
        window: maintenanceWindow,
      };
    }
  }
  return { allowed: true, reason: 'permitted', window: null };
}

function resolveDesiredStateCachePath(config) {
  if (typeof config.desiredStateCacheFile === 'string' && config.desiredStateCacheFile.trim()) {
    return config.desiredStateCacheFile.trim();
  }
  if (config.offlineReconcile === true && config.receiptFile) {
    return `${config.receiptFile}.desired-cache.json`;
  }
  return null;
}

function persistDesiredStateCache(config, { installationId, directive, hbBody = null, cachedAt }) {
  const cachePath = resolveDesiredStateCachePath(config);
  if (!cachePath) return;
  try {
    const existing = existsSync(cachePath) ? JSON.parse(readFileSync(cachePath, 'utf8')) : {};
    const maintenanceWindow = directive?.maintenanceWindow
      ?? hbBody?.maintenanceWindow
      ?? config.maintenanceWindow
      ?? existing.maintenanceWindow
      ?? null;
    const suppressionWindows = directive?.suppressionWindows
      ?? hbBody?.suppressionWindows
      ?? config.suppressionWindows
      ?? existing.suppressionWindows
      ?? [];
    // Keep the last actionable binary desired directive (apply / apply_plan / rollback) if current tick is
    // noop/blocked/recalled/apply_config with matching digest, or overwrite when a fresh actionable binary directive arrives.
    const isBinaryActionable = directive && ['apply', 'apply_plan', 'rollback'].includes(directive.action);
    const cachedDirective = isBinaryActionable
      ? cloneJson(directive)
      : (directive?.action === 'noop' && directive?.archiveDigest
        ? (existing.directive?.archiveDigest === directive.archiveDigest ? existing.directive : cloneJson(directive))
        : (existing.directive ?? cloneJson(directive)));

    // Preserve and merge per-entity desired state ONLY on authorized directives (NEVER on blocked/recalled
    // or unhealthy_on_desired_digest, and NEVER persist secret plaintext; only configOverrides + digests).
    const cachedEntities = isPlainObject(existing.entities) ? cloneJson(existing.entities) : {};
    const incomingSpecs = isAuthorizedForEntityCache(directive)
      ? scopeDirectiveEntitySpecs(directive, extractDirectiveEntitySpecs(directive, null))
      : [];
    for (const spec of incomingSpecs) {
      const prev = isPlainObject(cachedEntities[spec.entityId]) ? cachedEntities[spec.entityId] : {};
      const nextConfigOverrides = spec.configOverrides !== undefined && spec.configOverrides !== null
        ? cloneJson(spec.configOverrides)
        : (prev.configOverrides !== undefined ? prev.configOverrides : undefined);
      const nextConfigDigest = spec.configDigest
        ?? (nextConfigOverrides !== undefined ? computeConfigDigest(nextConfigOverrides) : null)
        ?? validSha256(prev.configDigest)
        ?? null;
      const nextSecretDigests = spec.secretDigests
        ?? sanitizeSecretDigestsMap(prev.secretDigests)
        ?? null;
      const nextEffectiveDigest = spec.effectiveConfigDigest
        ?? computeEffectiveConfigDigest(nextConfigOverrides ?? null, nextSecretDigests)
        ?? validSha256(prev.effectiveConfigDigest)
        ?? null;
      cachedEntities[spec.entityId] = {
        entityId: spec.entityId,
        ...(spec.product ?? prev.product ? { product: spec.product ?? prev.product } : {}),
        ...(spec.kind ?? prev.kind ? { kind: spec.kind ?? prev.kind } : {}),
        ...(spec.archiveDigest ?? validSha256(prev.archiveDigest) ? { archiveDigest: spec.archiveDigest ?? validSha256(prev.archiveDigest) } : {}),
        ...(nextConfigOverrides !== undefined ? { configOverrides: nextConfigOverrides } : {}),
        ...(nextConfigDigest ? { configDigest: nextConfigDigest } : {}),
        ...(nextSecretDigests ? { secretDigests: nextSecretDigests } : {}),
        ...(nextEffectiveDigest ? { effectiveConfigDigest: nextEffectiveDigest } : {}),
        migrationMode: spec.migrationMode ?? prev.migrationMode ?? 'online',
      };
    }

    writeJsonAtomic0600(cachePath, {
      format: 'mdn-apollo-spoke-desired-cache-v1',
      installationId,
      cachedAt,
      directive: cachedDirective ?? null,
      ...(Object.keys(cachedEntities).length > 0 ? { entities: cachedEntities } : {}),
      lastDirectiveAction: directive?.action ?? null,
      lastArchiveDigest: directive?.archiveDigest ?? existing.lastArchiveDigest ?? null,
      maintenanceWindow,
      suppressionWindows,
    });
  } catch {
    // Non-fatal: cache persistence must never interrupt an online tick.
  }
}

function findCachedArchiveFile(archiveCacheDir, digest) {
  if (!archiveCacheDir || !digest) return null;
  for (const suffix of ['.mdn-sealed', '.tar.gz']) {
    const candidate = join(archiveCacheDir, `${digest}${suffix}`);
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

function findLocalAirgapBundle(localAirgapDir, installationId) {
  if (!localAirgapDir || !existsSync(localAirgapDir)) return null;
  const directManifest = join(localAirgapDir, 'bundle-manifest.json');
  const candidates = existsSync(directManifest)
    ? [localAirgapDir]
    : readdirSync(localAirgapDir)
      .sort()
      .map(name => join(localAirgapDir, name))
      .filter(p => existsSync(join(p, 'bundle-manifest.json')));

  for (const dir of candidates) {
    try {
      const manifest = JSON.parse(readFileSync(join(dir, 'bundle-manifest.json'), 'utf8'));
      if (manifest?.format !== 'mdn-apollo-airgap-v1') continue;
      if (manifest.installationId !== installationId) continue;
      const sigPath = join(dir, 'release-signature.json');
      const releaseSignature = existsSync(sigPath) ? JSON.parse(readFileSync(sigPath, 'utf8')) : null;
      const sealedPath = join(dir, 'archive.mdn-sealed');
      const tarPath = join(dir, 'archive.tar.gz');
      const archivePath = existsSync(sealedPath) ? sealedPath : (existsSync(tarPath) ? tarPath : null);
      if (!archivePath) continue;
      return { bundleDir: dir, manifest, releaseSignature, archivePath };
    } catch {
      continue;
    }
  }
  return null;
}

function isResumableFailureBlockedReason(reason) {
  if (typeof reason !== 'string') return false;
  return (
    reason.startsWith('auto_rolled_back:') ||
    reason.startsWith('partial_rollback:') ||
    reason.startsWith('rollback_probe_failed:') ||
    reason.startsWith('spoke_apply_failed:') ||
    reason.startsWith('artifact_pull_failed:') ||
    reason.startsWith('circuit_breaker:')
  );
}

function withResumeGenerationCheck(checks, blockedReason, resumeGeneration) {
  const base = isPlainObject(checks) ? cloneJson(checks) : {};
  if (blockedReason) {
    base._resumeGeneration = Number.isInteger(resumeGeneration) && resumeGeneration >= 0 ? resumeGeneration : 0;
  }
  return base;
}

function isFoundryRecoveryReceipt(receipt, kind) {
  return kind === 'solution' && receipt.protocol === 'mdn-company-rollout-v1' &&
    ['recovery_blocked', 'recovery_required', 'recovered'].includes(receipt.status);
}

function truncateChars(value, maxLen) {
  return Array.from(String(value ?? '')).slice(0, maxLen).join('');
}

function stepMutatesMainSolution(step, directive, state, isHotSmallPackage) {
  if (isHotSmallPackage || isHotSmallPackageKind(step.kind)) {
    return false;
  }
  if (directive.action !== 'apply_plan') {
    return true;
  }
  const targetSolution = directive.solution ?? state.solution;
  return (
    step.product === targetSolution ||
    (step.archiveDigest === directive.archiveDigest && step.kind !== 'engine')
  );
}

const PROTECTED_COMPONENT_STRING_FIELDS = new Set(['version', 'archiveDigest', 'kind', 'ociImage']);

function mergeComponentsFromReceipt(targetMap, receipt) {
  const instComponents = receipt?.installation?.components;
  if (!isPlainObject(instComponents)) return;
  for (const [k, v] of Object.entries(instComponents)) {
    if (!isPlainObject(v)) continue;
    const existing = targetMap[k];
    if (isPlainObject(existing)) {
      const merged = cloneJson(existing);
      for (const [field, val] of Object.entries(v)) {
        if (PROTECTED_COMPONENT_STRING_FIELDS.has(field)) {
          if (typeof val === 'string' && val.trim().length > 0) {
            merged[field] = val;
          }
        } else {
          merged[field] = cloneJson(val);
        }
      }
      targetMap[k] = merged;
    } else {
      targetMap[k] = cloneJson(v);
    }
  }
}

function extractReceiptOntologyRelease(obj) {
  if (!isPlainObject(obj)) return null;
  return nonEmptyString(
    obj.release
      ?? obj.ontologyRelease
      ?? obj.resident?.release
      ?? obj.alignment?.ontologyRelease
      ?? obj.installation?.release
      ?? obj.installation?.ontologyRelease
      ?? obj.installation?.resident?.release
      ?? obj.installation?.alignment?.ontologyRelease,
  );
}

function extractReceiptDefinitionDigest(obj) {
  if (!isPlainObject(obj)) return null;
  return nonEmptyString(
    obj.definitionDigest
      ?? obj.resident?.definitionDigest
      ?? obj.alignment?.definitionDigest
      ?? obj.installation?.definitionDigest
      ?? obj.installation?.resident?.definitionDigest
      ?? obj.installation?.alignment?.definitionDigest,
  );
}

function extractReceiptImplementationDigest(obj) {
  if (!isPlainObject(obj)) return null;
  return nonEmptyString(
    obj.implementationDigest
      ?? obj.implementation_digest
      ?? obj.runtimeId
      ?? obj.runtime_id
      ?? obj.resident?.implementationDigest
      ?? obj.resident?.runtimeId
      ?? obj.alignment?.runtimeId
      ?? obj.installation?.implementationDigest
      ?? obj.installation?.implementation_digest
      ?? obj.installation?.runtimeId
      ?? obj.installation?.runtime_id
      ?? obj.installation?.resident?.implementationDigest
      ?? obj.installation?.resident?.runtimeId
      ?? obj.installation?.alignment?.runtimeId,
  );
}

function extractReceiptEngineCoreDigest(obj) {
  if (!isPlainObject(obj)) return null;
  return nonEmptyString(
    obj.foundryEngineDigest
      ?? obj.engineCoreDigest
      ?? obj.foundry?.engineDigest
      ?? obj.foundry?.engineCoreDigest
      ?? obj.installation?.foundryEngineDigest
      ?? obj.installation?.engineCoreDigest
      ?? obj.installation?.foundry?.engineDigest
      ?? obj.installation?.foundry?.engineCoreDigest,
  );
}

function extractReceiptCandidateBundleDigest(obj) {
  if (!isPlainObject(obj)) return null;
  const target = isPlainObject(obj.installation) ? obj.installation : obj;
  const explicit = nonEmptyString(
    obj.active_candidate_digest
      ?? obj.activeCandidateDigest
      ?? obj.evolve_provenance?.candidate_digest
      ?? target.active_candidate_digest
      ?? target.activeCandidateDigest
      ?? target.evolve_provenance?.candidate_digest,
  );
  if (explicit) return explicit;
  const workshop = isPlainObject(target.workshop)
    ? target.workshop
    : (isPlainObject(obj.workshop) ? obj.workshop : null);
  if (!workshop) return null;
  const activeRel = nonEmptyString(
    target.release
      ?? target.ontologyRelease
      ?? target.resident?.release
      ?? obj.release
      ?? obj.ontologyRelease
      ?? obj.resident?.release,
  );
  const workshopRel = nonEmptyString(workshop.release);
  if (activeRel && (!workshopRel || workshopRel !== activeRel)) {
    return null;
  }
  return nonEmptyString(workshop.bundleDigest);
}

function resolveRolloutManagedFoundryDomains(config, primaryOntology = null) {
  const probeCfg = config?.healthProbes ?? config?.probes;
  const probes = Array.isArray(probeCfg?.foundry) ? probeCfg.foundry : [];
  const managed = [];
  for (let i = 0; i < probes.length; i++) {
    const p = probes[i];
    const name = nonEmptyString(p?.name ?? p?.dataHealthChecks?.ontology);
    if (!name) continue;
    if (p.rolloutManaged === false || p.useTopLevelReceipt === false || p.primaryReceiptDomain === false) {
      continue;
    }
    const isManaged =
      p.rolloutManaged === true ||
      p.useTopLevelReceipt === true ||
      p.primaryReceiptDomain === true ||
      (primaryOntology ? name === primaryOntology : i === 0);
    if (isManaged && !managed.includes(name)) managed.push(name);
  }
  if (managed.length === 0 && primaryOntology) managed.push(primaryOntology);
  return managed;
}

function mergeReceiptDomains({
  config,
  priorDomains,
  inst,
  isMainMutation = false,
  primaryOntology = null,
  resolvedPrimaryPins = null,
}) {
  const hasPrior = isPlainObject(priorDomains);
  const instDomains = isPlainObject(inst?.domains) ? inst.domains : null;
  if (!hasPrior && !instDomains) return null;

  const nextDomains = hasPrior ? cloneJson(priorDomains) : {};
  if (instDomains) {
    for (const [domName, domVal] of Object.entries(instDomains)) {
      if (domVal === null) {
        delete nextDomains[domName];
      } else if (isPlainObject(domVal)) {
        nextDomains[domName] = {
          ...(isPlainObject(nextDomains[domName]) ? nextDomains[domName] : {}),
          ...cloneJson(domVal),
        };
      }
    }
  }

  if (isMainMutation && resolvedPrimaryPins) {
    const managed = resolveRolloutManagedFoundryDomains(config, primaryOntology);
    for (const domName of managed) {
      if (instDomains && Object.hasOwn(instDomains, domName)) continue;
      if (!isPlainObject(nextDomains[domName])) continue;
      const entry = cloneJson(nextDomains[domName]);
      delete entry.release;
      delete entry.runtimeId;
      delete entry.runtime_id;
      delete entry.implementation_digest;
      delete entry.foundryEngineDigest;
      delete entry.active_candidate_digest;
      for (const [pinKey, val] of Object.entries(resolvedPrimaryPins)) {
        if (typeof val === 'string' && val.trim() !== '') {
          entry[pinKey] = val.trim();
        } else if (val === null) {
          delete entry[pinKey];
        }
      }
      nextDomains[domName] = entry;
    }
  }

  return Object.keys(nextDomains).length > 0 ? nextDomains : null;
}

function buildPersistedReceipt(
  prevReceipt,
  installation,
  activeState,
  { lastVerifiedAt, healthStatus, checks, metrics = undefined, blockedReason, failedTargetDigest = undefined, lastResumeGeneration = undefined },
) {
  const doc = {
    ...(isPlainObject(prevReceipt) ? cloneJson(prevReceipt) : {}),
    ...(isPlainObject(installation) ? cloneJson(installation) : {}),
  };
  doc.solution = activeState.solution;
  doc.solutionVersion = activeState.solutionVersion;
  doc.digest = activeState.archiveDigest ?? null;
  if (activeState.plaintextSha256) {
    doc.plaintextSha256 = activeState.plaintextSha256;
  } else if (activeState.plaintextSha256 === null) {
    delete doc.plaintextSha256;
  }
  if (activeState.ociImage) {
    doc.ociImage = activeState.ociImage;
  } else if (activeState.ociImage === null) {
    delete doc.ociImage;
  }
  if (activeState.ontologyRelease !== undefined && activeState.ontologyRelease !== null) {
    doc.release = activeState.ontologyRelease;
  } else {
    delete doc.release;
  }
  if (activeState.projectionFingerprint !== undefined && activeState.projectionFingerprint !== null) {
    doc.projection = activeState.projectionFingerprint;
  } else {
    delete doc.projection;
  }
  if (activeState.overlayDigest) {
    doc.overlayDigest = activeState.overlayDigest;
  } else {
    delete doc.overlayDigest;
  }
  if (activeState.overlayConfigDigest) {
    doc.overlayConfigDigest = activeState.overlayConfigDigest;
  } else {
    delete doc.overlayConfigDigest;
  }
  if (validSha256(activeState.configDigest)) {
    doc.configDigest = activeState.configDigest;
  } else if (activeState.configDigest === null) {
    delete doc.configDigest;
  }
  const cleanSecretDigests = sanitizeSecretDigestsMap(activeState.secretDigests);
  if (cleanSecretDigests) {
    doc.secretDigests = cleanSecretDigests;
  } else if (activeState.secretDigests === null) {
    delete doc.secretDigests;
  }
  const cleanEntities = sanitizeEntitiesMapForPersistence(activeState.entities);
  if (cleanEntities) {
    doc.entities = cleanEntities;
  } else if (activeState.entities === null) {
    delete doc.entities;
  }
  if (activeState.components !== null && activeState.components !== undefined) {
    doc.components = cloneJson(activeState.components);
  } else {
    delete doc.components;
  }
  if (activeState.foundryVersion) {
    doc.foundryVersion = activeState.foundryVersion;
    doc.foundry = {
      ...(isPlainObject(doc.foundry) ? doc.foundry : {}),
      version: activeState.foundryVersion,
      ...(activeState.foundryEngineDigest ? { engineDigest: activeState.foundryEngineDigest } : {}),
    };
  } else if (activeState.foundryEngineDigest && isPlainObject(doc.foundry)) {
    doc.foundry = { ...doc.foundry, engineDigest: activeState.foundryEngineDigest };
  } else {
    delete doc.foundryVersion;
    delete doc.foundry;
  }
  if (activeState.definitionDigest !== undefined) {
    if (activeState.definitionDigest) doc.definitionDigest = activeState.definitionDigest;
    else delete doc.definitionDigest;
  }
  if (activeState.implementationDigest !== undefined) {
    if (activeState.implementationDigest) doc.runtimeId = activeState.implementationDigest;
    else delete doc.runtimeId;
  }
  if (activeState.domains !== undefined) {
    if (isPlainObject(activeState.domains)) doc.domains = cloneJson(activeState.domains);
    else delete doc.domains;
  }
  if (activeState.active_candidate_digest) {
    doc.active_candidate_digest = activeState.active_candidate_digest;
  } else {
    delete doc.active_candidate_digest;
  }
  if (activeState.active_proposal_id) {
    doc.active_proposal_id = activeState.active_proposal_id;
  } else {
    delete doc.active_proposal_id;
  }
  if (activeState.active_eval_run_id) {
    doc.active_eval_run_id = activeState.active_eval_run_id;
  } else {
    delete doc.active_eval_run_id;
  }
  if (activeState.evolve_provenance) {
    doc.evolve_provenance = cloneJson(activeState.evolve_provenance);
  } else {
    delete doc.evolve_provenance;
  }
  doc.lastVerifiedAt = lastVerifiedAt ?? null;
  const resolvedMetrics = metrics !== undefined ? validateHealthMetrics(metrics) : null;
  doc.health = {
    status: healthStatus,
    lastVerifiedAt: lastVerifiedAt ?? null,
    ...(checks !== undefined ? { checks } : {}),
    ...(resolvedMetrics ? { metrics: resolvedMetrics } : {}),
  };
  doc.blockedReason = blockedReason ?? null;
  if (failedTargetDigest === null) {
    delete doc.failedTargetDigest;
  } else if (typeof failedTargetDigest === 'string' && sha256Regex.test(failedTargetDigest)) {
    doc.failedTargetDigest = failedTargetDigest;
  }
  if (Number.isInteger(lastResumeGeneration) && lastResumeGeneration >= 0) {
    doc.lastResumeGeneration = lastResumeGeneration;
  } else if (Number.isInteger(activeState.lastResumeGeneration) && activeState.lastResumeGeneration >= 0) {
    doc.lastResumeGeneration = activeState.lastResumeGeneration;
  }
  return doc;
}

function signArtifactHeaders(installationId, digest, privateKeyPem, now = new Date()) {
  const timestamp = now.toISOString();
  const payload = Buffer.from(`${installationId}\n${timestamp}\n${digest}`, 'utf8');
  const signature = cryptoSign(null, payload, createPrivateKey(privateKeyPem)).toString('base64');
  return {
    'x-apollo-installation': installationId,
    'x-apollo-timestamp': timestamp,
    'x-apollo-signature': signature,
  };
}

export function readLocalState(config) {
  if (typeof config.readState === 'function') {
    const custom = config.readState();
    return {
      ...custom,
      overlayDigest: extractHotPackageDigest(custom) ?? null,
      lastResumeGeneration: Number.isInteger(custom.lastResumeGeneration) && custom.lastResumeGeneration >= 0
        ? custom.lastResumeGeneration
        : 0,
      lastVerifiedAt: custom.lastVerifiedAt !== undefined
        ? custom.lastVerifiedAt
        : (custom.healthStatus === 'healthy' ? undefined : null),
    };
  }
  const receipt = config.receiptFile && existsSync(config.receiptFile)
    ? JSON.parse(readFileSync(config.receiptFile, 'utf8'))
    : {};
  const release = config.releaseFile && existsSync(config.releaseFile)
    ? JSON.parse(readFileSync(config.releaseFile, 'utf8'))
    : {};
  const priorVerifiedAt = receipt.health?.lastVerifiedAt ?? receipt.lastVerifiedAt ?? null;
  const receiptHealth = receipt.health?.status ?? receipt.healthStatus ?? null;
  const receiptBlocked = receipt.blockedReason ?? null;

  let healthStatus = 'unknown';
  let lastVerifiedAt = priorVerifiedAt;
  let blockedReason = null;

  if (config.healthStatus !== undefined) {
    healthStatus = config.healthStatus;
    lastVerifiedAt = config.lastVerifiedAt !== undefined
      ? config.lastVerifiedAt
      : (healthStatus === 'healthy' ? undefined : priorVerifiedAt);
    blockedReason = config.blockedReason ?? receiptBlocked ?? null;
  } else if (receiptHealth === 'unhealthy' || receiptBlocked) {
    healthStatus = receiptHealth === 'degraded' ? 'degraded' : 'unhealthy';
    blockedReason = receiptBlocked;
  } else if (receiptHealth === 'degraded') {
    healthStatus = 'degraded';
    blockedReason = receiptBlocked;
  }

  return {
    solution: config.solution ?? release.solutionId ?? release.solution ?? receipt.solution,
    solutionVersion: receipt.solutionVersion ?? release.solutionVersion ?? '0.0.0',
    archiveDigest: receipt.digest ?? receipt.archiveDigest ?? null,
    preparedUnlockPending: receipt.preparedUnlockPending ?? null,
    preparedUnlockReady: receipt.preparedUnlockReady === true,
    ociImage: receipt.ociImage ?? receipt.installation?.ociImage ?? null,
    foundryVersion: receipt.components?.['mdn-foundry']?.version
      ?? receipt.foundryVersion
      ?? receipt.foundry?.version
      ?? release.foundry?.version
      ?? null,
    foundryEngineDigest: extractReceiptEngineCoreDigest(receipt)
      ?? extractReceiptEngineCoreDigest(release)
      ?? null,
    ontologyRelease: extractReceiptOntologyRelease(receipt),
    definitionDigest: extractReceiptDefinitionDigest(receipt),
    implementationDigest: extractReceiptImplementationDigest(receipt),
    foundryCandidateDigest: extractReceiptCandidateBundleDigest(receipt)
      ?? extractReceiptCandidateBundleDigest(release)
      ?? null,
    primaryOntology: nonEmptyString(receipt.alignment?.ontology ?? receipt.ontology ?? receipt.installation?.ontology) ?? null,
    domains: isPlainObject(receipt.domains)
      ? cloneJson(receipt.domains)
      : (isPlainObject(receipt.installation?.domains) ? cloneJson(receipt.installation.domains) : null),
    projectionFingerprint: receipt.projection ?? receipt.installation?.projection ?? null,
    overlayDigest: extractHotPackageDigest(receipt)
      ?? extractHotPackageDigest(receipt.installation)
      ?? null,
    overlayConfigDigest: nonEmptyString(receipt.overlayConfigDigest)
      ?? nonEmptyString(receipt.installation?.overlayConfigDigest)
      ?? null,
    configDigest: validSha256(receipt.configDigest) ?? null,
    secretDigests: sanitizeSecretDigestsMap(receipt.secretDigests),
    entities: sanitizeEntitiesMapForPersistence(receipt.entities),
    plaintextSha256: validSha256(receipt.plaintextSha256),
    components: receipt.components ?? null,
    active_candidate_digest: receipt.active_candidate_digest
      ?? receipt.installation?.active_candidate_digest
      ?? receipt.evolve_provenance?.candidate_digest
      ?? release.evolve_provenance?.candidate_digest
      ?? null,
    active_proposal_id: receipt.active_proposal_id
      ?? receipt.installation?.active_proposal_id
      ?? receipt.evolve_provenance?.proposal_id
      ?? release.evolve_provenance?.proposal_id
      ?? null,
    active_eval_run_id: receipt.active_eval_run_id
      ?? receipt.installation?.active_eval_run_id
      ?? receipt.evolve_provenance?.eval_run_id
      ?? release.evolve_provenance?.eval_run_id
      ?? null,
    evolve_provenance: receipt.evolve_provenance
      ?? receipt.installation?.evolve_provenance
      ?? release.evolve_provenance
      ?? null,
    healthStatus,
    lastVerifiedAt,
    checks: receipt.health?.checks ?? {},
    metrics: isPlainObject(receipt.health?.metrics) ? cloneJson(receipt.health.metrics) : null,
    blockedReason,
    failedTargetDigest: validSha256(receipt.failedTargetDigest),
    lastResumeGeneration: Number.isInteger(receipt.lastResumeGeneration) && receipt.lastResumeGeneration >= 0
      ? receipt.lastResumeGeneration
      : 0,
  };
}

function isTransientSocketError(err) {
  const code = err?.code ?? err?.cause?.code ?? '';
  const msg = `${err?.message ?? ''} ${err?.cause?.message ?? ''}`;
  return (
    code === 'ECONNRESET' ||
    code === 'UND_ERR_SOCKET' ||
    /other side closed|socket hang up|premature close/i.test(msg)
  );
}

async function spokeFetch(url, init = {}) {
  const mergedInit = {
    ...init,
    headers: {
      connection: 'close',
      ...(init.headers ?? {}),
    },
  };
  try {
    return await fetch(url, mergedInit);
  } catch (err) {
    if (isTransientSocketError(err)) {
      return await fetch(url, mergedInit);
    }
    throw err;
  }
}

function httpGetProbeOnce(rawUrl, timeoutMs, accept = 'application/json') {
  return new Promise((resolvePromise, rejectPromise) => {
    let parsedUrl;
    try {
      parsedUrl = new URL(rawUrl);
    } catch (err) {
      rejectPromise(err);
      return;
    }
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      rejectPromise(new Error(`Unsupported probe protocol: ${parsedUrl.protocol}`));
      return;
    }
    const transport = parsedUrl.protocol === 'https:' ? httpsRequest : httpRequest;
    const startNs = process.hrtime.bigint();
    let settled = false;
    const finish = (err, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) rejectPromise(err);
      else resolvePromise(result);
    };
    const req = transport(
      parsedUrl,
      {
        method: 'GET',
        // Use the environment-aware global agent when the launcher enables it.
        agent: process.env.NODE_USE_ENV_PROXY === '1' ? undefined : false,
        headers: {
          accept,
          connection: 'close',
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', chunk => chunks.push(chunk));
        res.on('end', () => {
          const status = res.statusCode ?? 0;
          const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
          finish(null, {
            ok: status >= 200 && status < 300,
            status,
            text: Buffer.concat(chunks).toString('utf8'),
            latencyMs: Math.round(elapsedMs * 1000) / 1000,
          });
        });
        res.on('error', err => finish(err));
      },
    );
    const timer = setTimeout(() => {
      req.destroy(new Error(`Probe timeout after ${timeoutMs}ms`));
    }, timeoutMs);
    req.on('error', err => finish(err));
    req.end();
  });
}

async function httpGetProbe(rawUrl, timeoutMs, accept = 'application/json') {
  try {
    return await httpGetProbeOnce(rawUrl, timeoutMs, accept);
  } catch (err) {
    if (isTransientSocketError(err)) {
      return await httpGetProbeOnce(rawUrl, timeoutMs, accept);
    }
    throw err;
  }
}

function parsePrometheusLabels(labelStr) {
  const labels = {};
  if (!labelStr) return labels;
  const regex = /([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*"((?:\\.|[^"\\])*)"/g;
  let match;
  while ((match = regex.exec(labelStr)) !== null) {
    labels[match[1]] = match[2].replace(/\\"/g, '"').replace(/\\\\/g, '\\');
  }
  return labels;
}

export function parsePrometheusMetrics(text) {
  if (typeof text !== 'string' || !text.trim()) return null;
  const out = {};
  const custom = {};
  let totalRequests = 0;
  let errorRequestsFromTotal = 0;
  let explicitErrorRequests = 0;
  let sawErrorCounter = false;
  let sawStatusLabel = false;

  const lineRegex = /^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)(?:\s+\S+)?$/;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = lineRegex.exec(line);
    if (!match) continue;
    const [, name, labelStr, valStr] = match;
    const value = Number(valStr);
    if (!Number.isFinite(value)) continue;
    const labels = parsePrometheusLabels(labelStr);

    if (name === 'apollo_error_rate' || name === 'http_error_rate' || name === 'error_rate') {
      if (value >= 0 && value <= 1) out.errorRate = value;
    } else if (name === 'http_requests_errors_total' || name === 'apollo_requests_errors_total') {
      if (value >= 0) {
        explicitErrorRequests += value;
        sawErrorCounter = true;
      }
    } else if (name === 'http_requests_total' || name === 'apollo_requests_total') {
      if (value >= 0) {
        totalRequests += value;
        const hasStatus = labels.status !== undefined || labels.code !== undefined;
        const hasOutcome = labels.outcome !== undefined || labels.result !== undefined;
        if (hasStatus || hasOutcome) {
          sawStatusLabel = true;
        }
        const st = labels.status ?? labels.code ?? '';
        const outcome = (labels.outcome ?? labels.result ?? '').toLowerCase();
        if (/^5/.test(st) || st.toLowerCase() === '5xx' || outcome === 'error' || outcome === 'failure') {
          errorRequestsFromTotal += value;
        }
      }
    } else if (name === 'apollo_latency_p95_ms') {
      if (value >= 0) out.latencyP95Ms = value;
    } else if (name === 'apollo_latency_p99_ms') {
      if (value >= 0) out.latencyP99Ms = value;
    } else if (name === 'http_request_duration_ms' || name === 'apollo_request_duration_ms') {
      const q = Number(labels.quantile);
      if (q === 0.95 && value >= 0) out.latencyP95Ms = value;
      else if (q === 0.99 && value >= 0) out.latencyP99Ms = value;
    } else if (name === 'http_request_duration_seconds' || name === 'apollo_request_duration_seconds') {
      const q = Number(labels.quantile);
      if (q === 0.95 && value >= 0) out.latencyP95Ms = Math.round(value * 1000 * 1000) / 1000;
      else if (q === 0.99 && value >= 0) out.latencyP99Ms = Math.round(value * 1000 * 1000) / 1000;
    } else if (name === 'apollo_throughput_rps' || name === 'http_requests_per_second' || name === 'requests_per_second') {
      if (value >= 0) out.throughputRps = value;
    } else if (name === 'apollo_memory_mb') {
      if (value >= 0) out.memoryMb = value;
    } else if (name === 'process_resident_memory_bytes') {
      if (value >= 0) out.memoryMb = Math.round((value / (1024 * 1024)) * 1000) / 1000;
    } else if (name === 'apollo_cpu_pct' || name === 'process_cpu_percent' || name === 'apollo_cpu_percent') {
      if (value >= 0) out.cpuPct = value;
    } else if (name.startsWith('apollo_custom_')) {
      const ck = name.slice('apollo_custom_'.length);
      if (ck && ck.length <= 64 && Object.keys(custom).length < 32) {
        custom[ck] = value;
      }
    }
  }

  if (out.errorRate === undefined && totalRequests > 0 && (sawStatusLabel || sawErrorCounter)) {
    const errCount = errorRequestsFromTotal > 0
      ? errorRequestsFromTotal
      : (sawErrorCounter ? explicitErrorRequests : 0);
    out.errorRate = Math.min(1, Math.max(0, Math.round((errCount / totalRequests) * 1_000_000) / 1_000_000));
  }
  if (Object.keys(custom).length > 0) {
    out.custom = custom;
  }
  return Object.keys(out).length > 0 ? validateHealthMetrics(out) : null;
}

function computePercentileMs(values, p) {
  if (!Array.isArray(values) || values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx] * 1000) / 1000;
}

function extractSafeHealthMetrics(raw) {
  if (!isPlainObject(raw)) return null;
  const candidate = isPlainObject(raw.metrics) ? raw.metrics : raw;
  const allowed = ['errorRate', 'latencyP95Ms', 'latencyP99Ms', 'throughputRps', 'memoryMb', 'cpuPct', 'custom'];
  const filtered = {};
  for (const key of allowed) {
    if (candidate[key] !== undefined && candidate[key] !== null) {
      filtered[key] = candidate[key];
    }
  }
  if (Object.keys(filtered).length === 0) return null;
  try {
    return validateHealthMetrics(filtered);
  } catch {
    return null;
  }
}

function resolveMetricsEndpoint(config) {
  const probeCfg = config?.healthProbes ?? config?.probes ?? null;
  const url = nonEmptyString(config?.metricsUrl)
    ?? nonEmptyString(config?.probeMetrics?.url)
    ?? nonEmptyString(probeCfg?.metricsUrl)
    ?? null;
  if (!url) return null;
  const timeoutMs = Math.max(
    100,
    Number(
      config?.metricsTimeoutMs
      ?? config?.probeMetrics?.timeoutMs
      ?? probeCfg?.metricsTimeoutMs,
    ) || 5000,
  );
  return { url, timeoutMs };
}

export async function collectSloMetrics(config, probeTelemetry = null) {
  return mergeSloMetrics(probeTelemetry, await readEndpointMetrics(config));
}

async function readEndpointMetrics(config) {
  const endpoint = resolveMetricsEndpoint(config);
  if (!endpoint) return null;
  try {
    const res = await httpGetProbe(
      endpoint.url,
      endpoint.timeoutMs,
      'application/json, text/plain;version=0.0.4;q=0.9, */*;q=0.8',
    );
    if (!res.ok || !res.text?.trim()) return null;
    const text = res.text.trim();
    return text.startsWith('{') ? extractSafeHealthMetrics(JSON.parse(text)) : parsePrometheusMetrics(text);
  } catch {
    // Telemetry collection is best-effort and never breaks probe evaluation.
    return null;
  }
}

function mergeSloMetrics(probeTelemetry, endpointMetrics) {
  const merged = {};
  // Priority 1 (lowest): real measured HTTP probe telemetry
  if (probeTelemetry && typeof probeTelemetry === 'object') {
    if (Number(probeTelemetry.totalChecks) > 0) {
      const rate = Number(probeTelemetry.failedChecks || 0) / Number(probeTelemetry.totalChecks);
      merged.errorRate = Math.min(1, Math.max(0, Math.round(rate * 1_000_000) / 1_000_000));
    }
    if (Array.isArray(probeTelemetry.latenciesMs) && probeTelemetry.latenciesMs.length > 0) {
      const p95 = computePercentileMs(probeTelemetry.latenciesMs, 95);
      const p99 = computePercentileMs(probeTelemetry.latenciesMs, 99);
      if (p95 !== null) merged.latencyP95Ms = p95;
      if (p99 !== null) merged.latencyP99Ms = p99;
    }
    // Priority 2: /health JSON embedded metrics
    const fromHealth = extractSafeHealthMetrics(probeTelemetry.healthMetrics);
    if (fromHealth) {
      Object.assign(merged, fromHealth);
      if (fromHealth.custom) {
        merged.custom = { ...(merged.custom ?? {}), ...fromHealth.custom };
      }
    }
  }

  // Priority 3 (highest): explicit metricsUrl (JSON or Prometheus text exposition)
  if (endpointMetrics) {
    const prevCustom = merged.custom;
    Object.assign(merged, endpointMetrics);
    if (prevCustom && endpointMetrics.custom) {
      merged.custom = { ...prevCustom, ...endpointMetrics.custom };
    }
  }

  if (Object.keys(merged).length === 0) return null;
  try {
    return validateHealthMetrics(merged);
  } catch {
    return null;
  }
}

function spokeChildEnv() {
  const { MDN_PREPARED_RECOVERY, MDN_PREPARED_FORWARD, _APOLLO_DEFAULTED_PROXY, ...env } = process.env;
  if (_APOLLO_DEFAULTED_PROXY === '1') delete env.NODE_USE_ENV_PROXY;
  return env;
}

function execCommandAsync(command, args = [], { env = spokeChildEnv(), timeoutMs = 0 } = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    let timer = null;
    const useProcessGroup = timeoutMs > 0 && process.platform !== 'win32';
    const child = spawn(command, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      env,
      detached: useProcessGroup,
    });
    const stdoutChunks = [];
    const stderrChunks = [];
    const finish = (err, out) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (err) rejectPromise(err);
      else resolvePromise(out);
    };
    if (timeoutMs > 0) {
      timer = setTimeout(() => {
        if (useProcessGroup && child.pid) {
          try {
            process.kill(-child.pid, 'SIGKILL');
          } catch {
            // Fall back to direct child kill below.
          }
        }
        try {
          child.kill('SIGKILL');
        } catch {
          // Ignore kill errors if child already exited.
        }
        child.stdout?.destroy();
        child.stderr?.destroy();
        finish(new Error(`Command timed out after ${timeoutMs}ms`));
      }, timeoutMs);
    }
    child.stdout.on('data', chunk => stdoutChunks.push(chunk));
    child.stderr.on('data', chunk => stderrChunks.push(chunk));
    child.on('error', err => finish(err));
    child.on('close', (code, signal) => {
      const stdout = Buffer.concat(stdoutChunks).toString('utf8');
      const stderr = Buffer.concat(stderrChunks).toString('utf8');
      if (code === 0) {
        finish(null, { stdout, stderr });
      } else {
        const detail = stderr.trim() || stdout.trim() || (signal ? `signal ${signal}` : `exit code ${code}`);
        finish(new Error(`Command failed (${command}): ${detail}`));
      }
    });
  });
}

async function runAdapterAsync(adapter, args, env, timeoutMs = DEFAULT_ADAPTER_TIMEOUT_MS) {
  const { stdout } = await execCommandAsync(adapter, args, { env, timeoutMs });
  return stdout;
}

const CONTROL_CHAR_PROBE_REGEX = /[\x00-\x1f\x7f]/;

function validateFoundryProbeBaseUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim() || CONTROL_CHAR_PROBE_REGEX.test(rawUrl)) {
    throw Object.assign(new Error(`Invalid Foundry probe URL: ${rawUrl}`), { failureCode: 'invalid_probe_url' });
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch (err) {
    throw Object.assign(new Error(`Invalid Foundry probe URL "${rawUrl}": ${err.message}`), {
      failureCode: 'invalid_probe_url',
    });
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw Object.assign(new Error(`Unsupported Foundry probe protocol: ${parsed.protocol}`), {
      failureCode: 'unsupported_probe_protocol',
    });
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw Object.assign(
      new Error('Foundry probe URL must not include credentials, query string, or fragment'),
      { failureCode: 'invalid_probe_url' },
    );
  }
  return `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '');
}

function resolveFoundryProbeToken(probe, options = {}) {
  const allowRelaxed = Boolean(
    options?.allowRelaxedTokenFilePermissions || probe?.allowRelaxedTokenFilePermissions,
  );
  if (probe?.tokenFile !== undefined && probe?.tokenFile !== null && probe?.tokenFile !== '') {
    if (typeof probe.tokenFile !== 'string' || !isAbsolute(probe.tokenFile) || CONTROL_CHAR_PROBE_REGEX.test(probe.tokenFile)) {
      throw Object.assign(
        new Error(`Foundry probe tokenFile must be an absolute path: ${probe.tokenFile}`),
        { failureCode: 'token_file_invalid_path' },
      );
    }
    let st;
    try {
      st = lstatSync(probe.tokenFile);
    } catch (err) {
      throw Object.assign(
        new Error(`Unable to stat Foundry probe tokenFile (${probe.tokenFile}): ${err.message}`),
        { failureCode: 'token_file_unreadable' },
      );
    }
    if (st.isSymbolicLink()) {
      throw Object.assign(
        new Error(`Refusing Foundry probe tokenFile symlink: ${probe.tokenFile}`),
        { failureCode: 'token_file_symlink' },
      );
    }
    if (!st.isFile()) {
      throw Object.assign(
        new Error(`Refusing Foundry probe tokenFile (not a regular file): ${probe.tokenFile}`),
        { failureCode: 'token_file_not_regular' },
      );
    }
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
      throw Object.assign(
        new Error(`Refusing Foundry probe tokenFile owned by uid ${st.uid} (expected ${process.getuid()})`),
        { failureCode: 'token_file_uid_mismatch' },
      );
    }
    if (!allowRelaxed && (st.mode & 0o077) !== 0) {
      throw Object.assign(
        new Error(
          `Refusing Foundry probe tokenFile with unsafe permissions 0${(st.mode & 0o777).toString(8)} (group/other permissions must be 0)`,
        ),
        { failureCode: 'token_file_unsafe_permissions' },
      );
    }
    const token = readFileSync(probe.tokenFile, 'utf8').trim();
    if (!token || CONTROL_CHAR_PROBE_REGEX.test(token)) {
      throw Object.assign(
        new Error(`Refusing empty or malformed Foundry probe tokenFile: ${probe.tokenFile}`),
        { failureCode: 'token_file_invalid' },
      );
    }
    return token;
  }
  if (probe?.bearerToken !== undefined && probe?.bearerToken !== null && probe?.bearerToken !== '') {
    const token = String(probe.bearerToken).trim();
    if (!token || CONTROL_CHAR_PROBE_REGEX.test(token)) {
      throw Object.assign(
        new Error('Refusing empty or malformed Foundry probe bearerToken'),
        { failureCode: 'bearer_token_invalid' },
      );
    }
    return token;
  }
  return null;
}

async function foundryProbeJsonRequest(url, { method = 'GET', token = null, body = undefined, timeoutMs = 5000 } = {}) {
  const headers = {
    accept: 'application/json',
    ...(token ? { authorization: `Bearer ${token}` } : {}),
    ...(body !== undefined ? { 'content-type': 'application/json; charset=utf-8' } : {}),
  };
  const res = await spokeFetch(url, {
    method,
    headers,
    redirect: 'error',
    signal: AbortSignal.timeout(Math.max(1, Math.floor(Number(timeoutMs) || 5000))),
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  if (res.status >= 300 && res.status < 400) {
    await res.body?.cancel();
    throw Object.assign(
      new Error(`Refusing HTTP redirect (${res.status}) during Foundry probe`),
      { failureCode: 'redirect_rejected' },
    );
  }
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: res.status, text, json };
}

const warningIdentity = ['ontology', 'id', 'name', 'kind', 'lastReasonCode'];

function isPipelineTarget(target) {
  return isPlainObject(target) && Object.keys(target).length === 2
    && target.kind === 'pipeline' && !!nonEmptyString(target.pipelineId);
}

export function isValidFoundryWarningException(checks) {
  const rule = checks?.allowedWarning;
  return checks?.enabled === true && checks.allowWarning === false && isPlainObject(rule)
    && rule.ontology === checks.ontology && Object.keys(rule).length === warningIdentity.length + 1
    && isPipelineTarget(rule.target)
    && warningIdentity.every(key => Object.hasOwn(rule, key) && nonEmptyString(rule[key]));
}

export function isValidFoundryDegradedCheckRule(rule, expectedOntology = null) {
  if (!isPlainObject(rule) || Object.keys(rule).length !== warningIdentity.length + 1) return false;
  if (!warningIdentity.every(key => Object.hasOwn(rule, key) && nonEmptyString(rule[key]))) return false;
  if (expectedOntology && rule.ontology !== expectedOntology) return false;
  if (rule.kind !== 'freshness' || rule.lastReasonCode !== 'STALE_DATA') return false;
  return isPipelineTarget(rule.target);
}

export function isValidFoundryDegradedChecks(checks) {
  const rules = checks?.allowedDegradedChecks;
  if (checks?.enabled !== true || (checks.allowWarning !== undefined && checks.allowWarning !== false)) return false;
  if (!Array.isArray(rules)) return false;
  const expectedOntology = nonEmptyString(checks.ontology);
  const seenIds = new Set();
  for (const rule of rules) {
    if (!isValidFoundryDegradedCheckRule(rule, expectedOntology)) return false;
    if (seenIds.has(rule.id)) return false;
    seenIds.add(rule.id);
  }
  return true;
}

export async function runFoundryDomainProbe(probe, state = {}, options = {}) {
  return readFoundryDomain(probe, state, options);
}

async function readFoundryDomain(probe, state, options, observation = {}) {
  const now = typeof options?.now === 'function' ? options.now : () => new Date();
  const startNs = process.hrtime.bigint();
  const elapsedMs = () => Math.round((Number(process.hrtime.bigint() - startNs) / 1e6) * 1000) / 1000;

  let statusCode = null;
  let backend = null;
  let foundryVersion = null;
  let ontologyRelease = null;
  let definitionDigest = null;
  let implementationDigest = null;
  let engineCoreDigest = null;
  let activeCandidateDigest = null;
  let extraSolutionsParity = null;
  let dataHealthCounts = null;
  let maxStalenessObservedMs = null;

  const buildResult = (ok, failureCode = null, error = null, extra = null) => ({
    ok,
    kind: 'foundry',
    ...(statusCode !== null ? { statusCode } : {}),
    latencyMs: elapsedMs(),
    backend,
    foundryVersion,
    ontologyRelease,
    definitionDigest,
    implementationDigest,
    engineCoreDigest,
    ...(activeCandidateDigest ? { activeCandidateDigest } : {}),
    ...(extraSolutionsParity ? { extraSolutionsParity } : {}),
    ...(dataHealthCounts ? { dataHealthCounts } : {}),
    ...(maxStalenessObservedMs !== null ? { maxStalenessObservedMs } : {}),
    ...(extra?.degraded === true
      ? { degraded: true, ...(extra.degradedReason ? { degradedReason: extra.degradedReason } : {}) }
      : {}),
    ...(failureCode ? { failureCode } : {}),
    ...(error ? { error } : {}),
  });

  if (!isPlainObject(probe)) {
    return buildResult(false, 'invalid_probe_config', 'Foundry probe entry must be a JSON object');
  }
  const allowedWarning = probe.dataHealthChecks?.allowedWarning;
  if (allowedWarning !== undefined && !isValidFoundryWarningException(probe.dataHealthChecks)) {
    return buildResult(false, 'invalid_probe_config', 'Invalid scoped dataHealthChecks.allowedWarning');
  }
  if (probe.dataHealthChecks?.degradeOnReasonCodes !== undefined) {
    return buildResult(
      false,
      'invalid_probe_config',
      'Unpinned dataHealthChecks.degradeOnReasonCodes is forbidden; use pinned dataHealthChecks.allowedDegradedChecks',
    );
  }
  const rawAllowedDegradedChecks = probe.dataHealthChecks?.allowedDegradedChecks;
  if (rawAllowedDegradedChecks !== undefined && !isValidFoundryDegradedChecks(probe.dataHealthChecks)) {
    return buildResult(false, 'invalid_probe_config', 'Invalid pinned dataHealthChecks.allowedDegradedChecks');
  }
  const allowedDegradedRules = Array.isArray(rawAllowedDegradedChecks) ? rawAllowedDegradedChecks : [];

  const timeoutMs = Math.max(100, Number(probe.timeoutMs) || 5000);
  let baseUrl;
  let token;
  try {
    baseUrl = validateFoundryProbeBaseUrl(probe.url);
    token = resolveFoundryProbeToken(probe, options);
  } catch (err) {
    return buildResult(false, err.failureCode ?? 'invalid_probe_config', err.message);
  }

  try {
    const healthRes = await foundryProbeJsonRequest(`${baseUrl}/health?strict=1`, {
      method: 'GET',
      token,
      timeoutMs,
    });
    statusCode = healthRes.status;
    const health = healthRes.json;

    if (isPlainObject(health)) {
      backend = nonEmptyString(health.backend ?? health.storage?.backend ?? health.database?.backend) ?? null;
      foundryVersion = nonEmptyString(
        health.foundryVersion ?? health.engineVersion ?? health.version ?? health.foundry?.version,
      ) ?? null;
      ontologyRelease = nonEmptyString(
        health.ontologyRelease ?? health.release ?? health.ontology?.release ?? health.ontology?.version,
      ) ?? null;
      definitionDigest = nonEmptyString(
        health.definitionDigest ?? health.ontology?.definitionDigest ?? health.ontology?.digest,
      ) ?? null;
      implementationDigest = nonEmptyString(
        health.implementationDigest ?? health.foundry?.implementationDigest,
      ) ?? null;
      engineCoreDigest = nonEmptyString(
        health.engineCoreDigest ?? health.foundry?.engineCoreDigest ?? health.engineDigest,
      ) ?? null;
      activeCandidateDigest = nonEmptyString(
        health.active_candidate_digest
          ?? health.activeCandidateDigest
          ?? health.evolve_provenance?.candidate_digest
          ?? health.evolveProvenance?.candidateDigest
          ?? health.candidate_digest
          ?? health.candidateDigest,
      ) ?? null;
      extraSolutionsParity = isPlainObject(health.extraSolutionsParity)
        ? cloneJson(health.extraSolutionsParity)
        : null;

      if (isPlainObject(health.metrics) && typeof options?.onHealthMetrics === 'function') {
        const extracted = extractSafeHealthMetrics(health.metrics);
        if (extracted) options.onHealthMetrics(extracted);
      }
    }

    if (healthRes.status !== 200) {
      return buildResult(false, `HTTP_${healthRes.status}`, `HTTP ${healthRes.status}`);
    }
    if (!isPlainObject(health)) {
      return buildResult(false, 'invalid_health_json', 'Foundry /health?strict=1 did not return a JSON object');
    }
    if (health.status !== 'ok' || health.ok === false) {
      const reason = nonEmptyString(health.error) ?? nonEmptyString(String(health.status ?? '')) ?? 'unhealthy';
      return buildResult(false, 'unhealthy_status', `Foundry /health status is not ok (${reason})`);
    }

    const probeName = nonEmptyString(probe.name);
    const domainReceipt = probeName && isPlainObject(state?.domains?.[probeName])
      ? state.domains[probeName]
      : null;
    const useReceiptBindings = Boolean(domainReceipt || probe.preferReceiptBindings === true);
    const domainIndex = Number.isInteger(options?.domainIndex) && options.domainIndex >= 0
      ? options.domainIndex
      : null;
    const explicitTopLevelPolicy =
      probe.useTopLevelReceipt !== undefined
        ? Boolean(probe.useTopLevelReceipt)
        : (probe.primaryReceiptDomain !== undefined
          ? Boolean(probe.primaryReceiptDomain)
          : (probe.rolloutManaged !== undefined ? Boolean(probe.rolloutManaged) : undefined));
    const isPrimaryReceiptDomain = Boolean(
      probe.preferReceiptBindings === true && (
        explicitTopLevelPolicy !== undefined
          ? explicitTopLevelPolicy
          : (state?.primaryOntology
            ? state.primaryOntology === probeName
            : (domainIndex !== null ? domainIndex === 0 : probeName === 'MDNCompany'))
      ),
    );
    const hasConfiguredPin = val => val !== undefined && val !== null && val !== '' && val !== false;
    const pickReceiptPin = (domainVal, primaryVal, configuredVal) => {
      if (!useReceiptBindings) return configuredVal;
      if (typeof domainVal === 'string' && domainVal.trim() !== '') {
        return domainVal.trim();
      }
      if (hasConfiguredPin(configuredVal) && typeof primaryVal === 'string' && primaryVal.trim() !== '') {
        return primaryVal.trim();
      }
      return configuredVal;
    };

    const effectiveExpectFoundryVersion = (() => {
      if (!useReceiptBindings) return probe.expectFoundryVersion;
      if (typeof domainReceipt?.foundryVersion === 'string' && domainReceipt.foundryVersion.trim() !== '') {
        const domVer = domainReceipt.foundryVersion.trim();
        return (typeof probe.expectFoundryVersion === 'string' && probe.expectFoundryVersion.trim() && !probe.expectFoundryVersion.includes('+'))
          ? domVer.split('+')[0]
          : domVer;
      }
      if (
        isPrimaryReceiptDomain &&
        hasConfiguredPin(probe.expectFoundryVersion) &&
        typeof state?.foundryVersion === 'string' &&
        state.foundryVersion.trim() !== ''
      ) {
        const rawVer = state.foundryVersion.trim();
        return (typeof probe.expectFoundryVersion === 'string' && !probe.expectFoundryVersion.includes('+'))
          ? rawVer.split('+')[0]
          : rawVer;
      }
      return probe.expectFoundryVersion;
    })();
    const effectiveExpectOntologyRelease = pickReceiptPin(
      nonEmptyString(domainReceipt?.ontologyRelease) ?? nonEmptyString(domainReceipt?.release),
      isPrimaryReceiptDomain ? state?.ontologyRelease : undefined,
      probe.expectOntologyRelease,
    );
    const effectiveExpectDefinitionDigest = pickReceiptPin(
      nonEmptyString(domainReceipt?.definitionDigest),
      isPrimaryReceiptDomain ? state?.definitionDigest : undefined,
      probe.expectDefinitionDigest,
    );
    const effectiveExpectImplementationDigest = pickReceiptPin(
      nonEmptyString(domainReceipt?.implementationDigest) ?? nonEmptyString(domainReceipt?.runtimeId),
      isPrimaryReceiptDomain ? state?.implementationDigest : undefined,
      probe.expectImplementationDigest,
    );
    const effectiveExpectEngineCoreDigest = pickReceiptPin(
      nonEmptyString(domainReceipt?.engineCoreDigest) ?? nonEmptyString(domainReceipt?.foundryEngineDigest),
      isPrimaryReceiptDomain ? (nonEmptyString(state?.foundryEngineDigest) ?? nonEmptyString(state?.engineCoreDigest)) : undefined,
      probe.expectEngineCoreDigest,
    );
    const effectiveExpectActiveCandidateDigest = pickReceiptPin(
      nonEmptyString(domainReceipt?.activeCandidateDigest) ?? nonEmptyString(domainReceipt?.active_candidate_digest),
      isPrimaryReceiptDomain
        ? (nonEmptyString(state?.foundryCandidateDigest) ?? nonEmptyString(state?.active_candidate_digest) ?? nonEmptyString(state?.activeCandidateDigest))
        : undefined,
      probe.expectActiveCandidateDigest,
    );

    if (hasConfiguredPin(probe.expectBackend)) {
      if (typeof probe.expectBackend !== 'string' || !probe.expectBackend.trim()) {
        return buildResult(
          false,
          'invalid_expect_backend',
          `Invalid expectBackend: ${String(probe.expectBackend)}`,
        );
      }
      const wantBackend = probe.expectBackend.trim();
      if (backend !== wantBackend) {
        return buildResult(
          false,
          'backend_mismatch',
          `backend_mismatch: expected ${wantBackend}, got ${backend ?? 'null'}`,
        );
      }
    }

    if (hasConfiguredPin(effectiveExpectFoundryVersion)) {
      if (typeof effectiveExpectFoundryVersion !== 'string' || !effectiveExpectFoundryVersion.trim()) {
        return buildResult(
          false,
          'invalid_expect_foundry_version',
          `Invalid expectFoundryVersion: ${String(effectiveExpectFoundryVersion)}`,
        );
      }
      const wantVersion = effectiveExpectFoundryVersion.trim();
      if (foundryVersion !== wantVersion) {
        return buildResult(
          false,
          'foundry_version_mismatch',
          `foundry_version_mismatch: expected ${wantVersion}, got ${foundryVersion ?? 'null'}`,
        );
      }
    }

    if (hasConfiguredPin(effectiveExpectOntologyRelease)) {
      if (typeof effectiveExpectOntologyRelease === 'string' && effectiveExpectOntologyRelease.trim() !== '') {
        const wantRel = effectiveExpectOntologyRelease.trim();
        if (!sha256Regex.test(wantRel)) {
          return buildResult(
            false,
            'invalid_expect_ontology_release',
            `Invalid expectOntologyRelease (expected 64-hex digest): ${wantRel}`,
          );
        }
        if (ontologyRelease !== wantRel) {
          return buildResult(
            false,
            'ontology_release_mismatch',
            `ontology_release_mismatch: expected ${wantRel}, got ${ontologyRelease ?? 'null'}`,
          );
        }
      } else if (effectiveExpectOntologyRelease === true) {
        if (!ontologyRelease || !sha256Regex.test(ontologyRelease)) {
          return buildResult(
            false,
            'ontology_release_mismatch',
            `ontology_release_mismatch: expected 64-hex ontologyRelease, got ${ontologyRelease ?? 'null'}`,
          );
        }
        if (probe.bindStateOntologyRelease !== false && typeof state?.ontologyRelease === 'string' && state.ontologyRelease.trim() && ontologyRelease !== state.ontologyRelease.trim()) {
          return buildResult(
            false,
            'ontology_release_mismatch',
            `ontology_release_mismatch: expected ${state.ontologyRelease.trim()}, got ${ontologyRelease}`,
          );
        }
      } else {
        return buildResult(
          false,
          'invalid_expect_ontology_release',
          `Invalid expectOntologyRelease (expected 64-hex digest): ${String(effectiveExpectOntologyRelease)}`,
        );
      }
    }

    if (hasConfiguredPin(effectiveExpectDefinitionDigest)) {
      if (typeof effectiveExpectDefinitionDigest !== 'string' || !sha256Regex.test(effectiveExpectDefinitionDigest.trim())) {
        return buildResult(
          false,
          'invalid_expect_definition_digest',
          `Invalid expectDefinitionDigest (expected 64-hex digest): ${String(effectiveExpectDefinitionDigest)}`,
        );
      }
      const wantDef = effectiveExpectDefinitionDigest.trim();
      if (definitionDigest !== wantDef) {
        return buildResult(
          false,
          'definition_digest_mismatch',
          `definition_digest_mismatch: expected ${wantDef}, got ${definitionDigest ?? 'null'}`,
        );
      }
    }

    if (hasConfiguredPin(effectiveExpectImplementationDigest)) {
      if (typeof effectiveExpectImplementationDigest !== 'string' || !sha256Regex.test(effectiveExpectImplementationDigest.trim())) {
        return buildResult(
          false,
          'invalid_expect_implementation_digest',
          `Invalid expectImplementationDigest (expected 64-hex digest): ${String(effectiveExpectImplementationDigest)}`,
        );
      }
      const wantImpl = effectiveExpectImplementationDigest.trim();
      if (implementationDigest !== wantImpl) {
        return buildResult(
          false,
          'implementation_digest_mismatch',
          `implementation_digest_mismatch: expected ${wantImpl}, got ${implementationDigest ?? 'null'}`,
        );
      }
    }

    if (hasConfiguredPin(effectiveExpectEngineCoreDigest)) {
      if (typeof effectiveExpectEngineCoreDigest !== 'string' || !sha256Regex.test(effectiveExpectEngineCoreDigest.trim())) {
        return buildResult(
          false,
          'invalid_expect_engine_core_digest',
          `Invalid expectEngineCoreDigest (expected 64-hex digest): ${String(effectiveExpectEngineCoreDigest)}`,
        );
      }
      const wantCore = effectiveExpectEngineCoreDigest.trim();
      if (engineCoreDigest !== wantCore) {
        return buildResult(
          false,
          'engine_core_digest_mismatch',
          `engine_core_digest_mismatch: expected ${wantCore}, got ${engineCoreDigest ?? 'null'}`,
        );
      }
    }

    if (probe.expectExtraSolutionsParity === true) {
      const driftedRaw = extraSolutionsParity?.driftedCount ?? 0;
      const parityOk =
        extraSolutionsParity?.ok === true &&
        typeof driftedRaw === 'number' &&
        driftedRaw === 0;
      if (!parityOk) {
        return buildResult(
          false,
          'extra_solutions_parity_drift',
          `extra_solutions_parity_drift: ok=${String(extraSolutionsParity?.ok ?? null)}, driftedCount=${String(extraSolutionsParity?.driftedCount ?? null)}`,
        );
      }
    }

    if (hasConfiguredPin(effectiveExpectActiveCandidateDigest)) {
      if (typeof effectiveExpectActiveCandidateDigest !== 'string' || !sha256Regex.test(effectiveExpectActiveCandidateDigest.trim())) {
        return buildResult(
          false,
          'invalid_expect_active_candidate_digest',
          `Invalid expectActiveCandidateDigest (expected 64-hex digest): ${String(effectiveExpectActiveCandidateDigest)}`,
        );
      }
      const wantCandidate = effectiveExpectActiveCandidateDigest.trim();
      if (activeCandidateDigest !== wantCandidate) {
        return buildResult(
          false,
          'active_candidate_digest_mismatch',
          `active_candidate_digest_mismatch: expected ${wantCandidate}, got ${activeCandidateDigest ?? 'null'}`,
        );
      }
    }

    if (
      (probe.bindStateActiveCandidate === true || probe.expectCandidateDigest === true) &&
      state?.active_candidate_digest
    ) {
      if (activeCandidateDigest !== state.active_candidate_digest) {
        return buildResult(
          false,
          'candidate_digest_mismatch',
          `candidate_digest_mismatch: expected ${state.active_candidate_digest}, got ${activeCandidateDigest ?? 'null'}`,
        );
      }
    }

    if (isPlainObject(probe.dataHealthChecks) && probe.dataHealthChecks.enabled === true) {
      const dhCfg = probe.dataHealthChecks;
      let matchedWarning = false;
      if (!token) {
        return buildResult(
          false,
          'data_health_checks_missing_token',
          'dataHealthChecks requires tokenFile or bearerToken',
        );
      }
      const wantOntology = nonEmptyString(dhCfg.ontology);
      const counts = {
        total: 0,
        healthy: 0,
        warning: 0,
        critical: 0,
        error: 0,
      };
      const hasMaxStaleness = dhCfg.maxStalenessMs !== undefined && dhCfg.maxStalenessMs !== null;
      const maxStalenessMs = hasMaxStaleness ? Number(dhCfg.maxStalenessMs) : null;
      if (hasMaxStaleness && (!Number.isFinite(maxStalenessMs) || maxStalenessMs < 0)) {
        return buildResult(
          false,
          'invalid_max_staleness_ms',
          `Invalid dataHealthChecks.maxStalenessMs: ${dhCfg.maxStalenessMs}`,
        );
      }

      const staleDetails = [];
      const hardFailures = [];
      const degradedMatches = [];
      let oldestCheck = null;
      const blanketAllowWarning = allowedWarning === undefined && dhCfg.allowWarning === true;
      const matchesPinnedDegradedRule = item =>
        allowedDegradedRules.some(
          rule => warningIdentity.every(key => item[key] === rule[key])
            && isPipelineTarget(item.target) && item.target.pipelineId === rule.target.pipelineId,
        );

      const countCheck = item => {
        counts.total++;
        const checkLabel = nonEmptyString(item.apiName ?? item.name ?? item.id) ?? 'unnamed_check';
        const reasonCode = nonEmptyString(item.lastReasonCode ?? item.last_reason_code ?? item.lastResult?.reasonCode);
        const rawStatus = String(
          item.lastStatus ?? item.healthStatus ?? item.lastResult?.status ?? item.status ?? '',
        ).trim().toLowerCase();
        if (rawStatus === 'healthy' || rawStatus === 'ok' || rawStatus === 'pass' || rawStatus === 'passed') {
          counts.healthy += 1;
        } else if (rawStatus === 'warning' || rawStatus === 'warn') {
          counts.warning += 1;
          // Foundry may retain a check ID across an upsert that changes its pipeline.
          const isExactAllowed = Boolean(
            allowedWarning && warningIdentity.every(key => item[key] === allowedWarning[key])
              && isPipelineTarget(item.target) && item.target.pipelineId === allowedWarning.target.pipelineId,
          );
          if (isExactAllowed) matchedWarning = true;
          if (!blanketAllowWarning && !isExactAllowed) {
            if (matchesPinnedDegradedRule(item)) {
              degradedMatches.push({ checkLabel, status: 'warning', reasonCode });
            } else {
              hardFailures.push({ checkLabel, status: 'warning', reasonCode });
            }
          }
        } else if (rawStatus === 'critical') {
          counts.critical += 1;
          if (matchesPinnedDegradedRule(item)) {
            degradedMatches.push({ checkLabel, status: 'critical', reasonCode });
          } else {
            hardFailures.push({ checkLabel, status: 'critical', reasonCode });
          }
        } else {
          counts.error += 1;
          hardFailures.push({ checkLabel, status: 'error', reasonCode });
        }

        const rawEvalAt = item.lastEvaluatedAt ?? item.last_evaluated_at ?? item.lastResult?.evaluatedAt ?? null;
        if (typeof rawEvalAt !== 'string' || !rawEvalAt.trim()) {
          if (hasMaxStaleness && staleDetails.length < 5) {
            staleDetails.push(`${checkLabel}:missing_lastEvaluatedAt`);
          }
        } else {
          const evalMs = Date.parse(rawEvalAt);
          if (Number.isNaN(evalMs)) {
            if (hasMaxStaleness && staleDetails.length < 5) {
              staleDetails.push(`${checkLabel}:invalid_lastEvaluatedAt`);
            }
          } else if (!oldestCheck || evalMs < oldestCheck.evalMs) {
            oldestCheck = { evalMs, checkLabel };
          }
        }
      };

      // The same deadline covers strict health, every page and response decoding.
      const limit = 200;
      const cursors = new Set();
      const ids = new Set();
      let cursor;
      let incomplete = false;
      do {
        const remaining = timeoutMs - elapsedMs();
        if (remaining <= 0) return buildResult(false, 'data_health_timeout', 'Data health probe deadline exceeded');
        const page = await foundryProbeJsonRequest(`${baseUrl}/ontology/services/list_data_health_checks`, {
          method: 'POST',
          token,
          body: { enabled: true, limit, ...(cursor ? { cursor } : {}) },
          timeoutMs: remaining,
        });
        statusCode = page.status;
        if (statusCode !== 200) {
          return buildResult(false, `data_health_HTTP_${statusCode}`, `list_data_health_checks HTTP ${statusCode}`);
        }
        const items = Array.isArray(page.json) ? page.json : page.json?.items;
        const next = page.json?.cursor;
        if (!Array.isArray(items) || items.length > limit || (!items.length && (cursor || next != null))) {
          return buildResult(false, 'invalid_data_health_payload', 'Invalid data health page');
        }
        if (next != null && (!nonEmptyString(next) || next.length > 1024 || cursors.has(next))) {
          return buildResult(false, 'invalid_data_health_payload', 'Invalid or repeated data health cursor');
        }
        for (const item of items) {
          if (!isPlainObject(item) || (item.enabled !== undefined && typeof item.enabled !== 'boolean')) {
            return buildResult(false, 'invalid_data_health_payload', 'Invalid data health check');
          }
          const id = nonEmptyString(item.id);
          if ((!id && (cursor || next !== undefined)) || (id && ids.has(id))) {
            return buildResult(false, 'invalid_data_health_payload', 'Missing or repeated data health check ID');
          }
          if (id) ids.add(id);
          if (item.enabled === false) continue;
          const ontology = nonEmptyString(item.ontology ?? item.ontologyId);
          if (wantOntology && !ontology) return buildResult(false, 'invalid_data_health_payload', 'Missing check ontology');
          if (!wantOntology || ontology === wantOntology) countCheck(item);
        }
        // A legacy short first page is complete. A full one without an explicit
        // terminal cursor cannot establish health, even if expectCount is 200.
        incomplete = next === undefined && (Boolean(cursor) || items.length === limit);
        if (next) cursors.add(next);
        cursor = next;
      } while (cursor);

      if (elapsedMs() > timeoutMs) return buildResult(false, 'data_health_timeout', 'Data health probe deadline exceeded');
      dataHealthCounts = counts;
      // An early page can expire while the remaining checks are being fetched.
      if (oldestCheck) {
        if (hasMaxStaleness) observation.freshness = { ...oldestCheck, maxStalenessMs };
        maxStalenessObservedMs = Math.max(0, now().getTime() - oldestCheck.evalMs);
        if (hasMaxStaleness && maxStalenessObservedMs > maxStalenessMs) {
          staleDetails.push(`${oldestCheck.checkLabel}:stale_${maxStalenessObservedMs}ms`);
        }
      }

      if (dhCfg.expectCount !== undefined && dhCfg.expectCount !== null) {
        const expectCount = Number(dhCfg.expectCount);
        if (!Number.isInteger(expectCount) || expectCount < 0) {
          return buildResult(
            false,
            'invalid_expect_count',
            `Invalid dataHealthChecks.expectCount: ${dhCfg.expectCount}`,
          );
        }
        if (counts.total !== expectCount) {
          return buildResult(
            false,
            'data_health_count_mismatch',
            `data_health_count_mismatch: expected ${expectCount}, got ${counts.total}`,
          );
        }
      }

      // Legacy sites may opt into all warnings. An exact exception never widens that policy.
      const allowWarning = allowedWarning === undefined
        ? dhCfg.allowWarning === true
        : counts.warning === 1 && matchedWarning;
      const hasHardUnhealthy =
        counts.error > 0 ||
        hardFailures.length > 0 ||
        (allowedDegradedRules.length === 0 && (counts.critical > 0 || (!allowWarning && counts.warning > 0)));
      if (hasHardUnhealthy) {
        return buildResult(
          false,
          'data_health_unhealthy',
          `data_health_unhealthy: healthy=${counts.healthy}, warning=${counts.warning}, critical=${counts.critical}, error=${counts.error}`,
        );
      }

      if (incomplete) {
        return buildResult(false, 'data_health_incomplete', 'Data health page has no completion marker');
      }

      if (hasMaxStaleness && staleDetails.length > 0) {
        return buildResult(
          false,
          'data_health_stale',
          `data_health_stale: ${staleDetails.slice(0, 5).join(', ')} (maxStalenessMs=${maxStalenessMs})`,
        );
      }

      if (degradedMatches.length > 0) {
        const summaries = degradedMatches
          .slice(0, 5)
          .map(c => `${c.checkLabel}:${c.status}:${c.reasonCode}`);
        return buildResult(true, null, null, {
          degraded: true,
          degradedReason: `data_health_degraded: ${summaries.join(', ')} (healthy=${counts.healthy}, warning=${counts.warning}, critical=${counts.critical}, error=${counts.error})`,
        });
      }
    }

    return buildResult(true);
  } catch (err) {
    return buildResult(false, err.failureCode ?? 'probe_request_failed', err.message);
  }
}

export async function runConfiguredProbes(config, state, now = () => new Date()) {
  const probeCfg = config.healthProbes
    ?? config.probes
    ?? (config.healthUrl ? { http: [{ name: 'default', url: config.healthUrl }] } : null);
  if (!probeCfg || typeof probeCfg !== 'object') return null;

  const httpProbes = Array.isArray(probeCfg.http) ? probeCfg.http : [];
  const foundryProbes = Array.isArray(probeCfg.foundry) ? probeCfg.foundry : [];
  const commandProbes = Array.isArray(probeCfg.commands) ? probeCfg.commands : [];
  if (httpProbes.length === 0 && foundryProbes.length === 0 && commandProbes.length === 0) return null;

  const checks = {};
  const failures = [];
  const httpLatenciesMs = [];
  let httpTotal = 0;
  let httpFailed = 0;
  let healthMetricsFallback = null;
  function mergeHealthMetrics(extracted) {
    if (!extracted) return;
    healthMetricsFallback = {
      ...healthMetricsFallback,
      ...extracted,
      ...(healthMetricsFallback?.custom || extracted.custom
        ? { custom: { ...healthMetricsFallback?.custom, ...extracted.custom } }
        : {}),
    };
  }

  for (let i = 0; i < httpProbes.length; i++) {
    const p = httpProbes[i];
    const name = p.name ?? `http_${i}`;
    const timeoutMs = Math.max(100, Number(p.timeoutMs) || 5000);
    httpTotal += 1;
    const attemptStartNs = process.hrtime.bigint();
    try {
      const res = await httpGetProbe(p.url, timeoutMs);
      const latencyMs = typeof res.latencyMs === 'number'
        ? res.latencyMs
        : Math.round((Number(process.hrtime.bigint() - attemptStartNs) / 1e6) * 1000) / 1000;
      httpLatenciesMs.push(latencyMs);
      const text = res.text;
      let parsed = null;
      try {
        parsed = text ? JSON.parse(text) : null;
      } catch {
        parsed = null;
      }
      if (parsed && isPlainObject(parsed.metrics)) {
        mergeHealthMetrics(extractSafeHealthMetrics(parsed.metrics));
      }
      if (!res.ok) {
        checks[name] = { ok: false, kind: 'http', statusCode: res.status, latencyMs, error: `HTTP ${res.status}` };
        failures.push(`${name}:HTTP_${res.status}`);
        httpFailed += 1;
        continue;
      }
      if (parsed && typeof parsed === 'object' && (parsed.ok === false || parsed.status === 'error' || parsed.status === 'unhealthy')) {
        const reason = parsed.error ?? parsed.status ?? 'unhealthy_payload';
        checks[name] = { ok: false, kind: 'http', statusCode: res.status, latencyMs, error: String(reason) };
        failures.push(`${name}:${reason}`);
        httpFailed += 1;
        continue;
      }
      if (p.expectOntologyRelease && state.ontologyRelease) {
        const observed = parsed?.ontologyRelease ?? parsed?.release ?? parsed?.ontology?.release ?? parsed?.ontology?.version ?? null;
        if (observed !== state.ontologyRelease) {
          checks[name] = {
            ok: false,
            kind: 'http',
            statusCode: res.status,
            latencyMs,
            error: `ontology_release_mismatch: expected ${state.ontologyRelease}, got ${observed ?? 'null'}`,
          };
          failures.push(`${name}:ontology_release_mismatch`);
          httpFailed += 1;
          continue;
        }
      }
      if (state.active_candidate_digest) {
        const observedCandidate = parsed?.active_candidate_digest
          ?? parsed?.activeCandidateDigest
          ?? parsed?.evolve_provenance?.candidate_digest
          ?? parsed?.candidate_digest
          ?? parsed?.candidateDigest
          ?? null;
        if (
          (observedCandidate !== null && observedCandidate !== state.active_candidate_digest) ||
          (p.expectCandidateDigest && observedCandidate !== state.active_candidate_digest)
        ) {
          checks[name] = {
            ok: false,
            kind: 'http',
            statusCode: res.status,
            latencyMs,
            error: `candidate_digest_mismatch: expected ${state.active_candidate_digest}, got ${observedCandidate ?? 'null'}`,
          };
          failures.push(`${name}:candidate_digest_mismatch`);
          httpFailed += 1;
          continue;
        }
      }
      checks[name] = { ok: true, kind: 'http', statusCode: res.status, latencyMs };
    } catch (err) {
      const latencyMs = Math.round((Number(process.hrtime.bigint() - attemptStartNs) / 1e6) * 1000) / 1000;
      httpLatenciesMs.push(latencyMs);
      httpFailed += 1;
      checks[name] = { ok: false, kind: 'http', latencyMs, error: err.message };
      failures.push(`${name}:${err.message}`);
    }
  }

  async function readDomain(domainIndex) {
    const probe = foundryProbes[domainIndex];
    const name = nonEmptyString(probe?.name) ?? `foundry_${domainIndex}`;
    const observation = {};
    const result = await readFoundryDomain(probe, state, {
      now,
      domainIndex,
      allowRelaxedTokenFilePermissions: Boolean(
        config.allowRelaxedTokenFilePermissions ?? probeCfg.allowRelaxedTokenFilePermissions,
      ),
      onHealthMetrics(metrics) { observation.metrics = metrics; },
    }, observation);
    return { name, result, ...observation };
  }

  // Overlap at most two distinct origins. Keep page reads and same-origin probes serial.
  const origin = probe => typeof probe?.url === 'string' ? URL.parse(probe.url)?.origin : null;
  const results = [];
  for (let i = 0; i < foundryProbes.length;) {
    const first = origin(foundryProbes[i]);
    const next = origin(foundryProbes[i + 1]);
    const batch = [readDomain(i++)];
    if (first && next && first !== next) batch.push(readDomain(i++));
    results.push(...await Promise.all(batch));
  }

  for (let i = 0; i < commandProbes.length; i++) {
    const c = commandProbes[i];
    const name = c.name ?? `command_${i}`;
    try {
      await execCommandAsync(c.command, Array.isArray(c.args) ? c.args : [], {
        timeoutMs: Math.max(100, Number(c.timeoutMs) || 5000),
      });
      results.push({ name, result: { ok: true, kind: 'command' } });
    } catch (err) {
      results.push({ name, result: { ok: false, kind: 'command', error: err.message } });
    }
  }

  const endpointMetrics = await readEndpointMetrics(config);
  // Finalize in configuration order at the verification time, after all I/O.
  const completedAt = now();
  for (const { name, result, metrics, freshness } of results) {
    checks[name] = result;
    if (result.kind === 'command') {
      if (!result.ok) failures.push(`${name}:${result.error}`);
      continue;
    }
    if (result.ok && freshness) {
      const age = Math.max(0, completedAt.getTime() - freshness.evalMs);
      result.maxStalenessObservedMs = age;
      if (age > freshness.maxStalenessMs) {
        result.ok = false;
        result.failureCode = 'data_health_stale';
        result.error = `data_health_stale: ${freshness.checkLabel}:stale_${age}ms (maxStalenessMs=${freshness.maxStalenessMs})`;
        delete result.degraded;
        delete result.degradedReason;
      }
    }
    mergeHealthMetrics(metrics);
    httpTotal += 1;
    if (Number.isFinite(result.latencyMs)) httpLatenciesMs.push(result.latencyMs);
    if (!result.ok) {
      httpFailed += 1;
      failures.push(`${name}:${result.failureCode ?? result.error ?? 'foundry_probe_failed'}`);
    }
  }

  const metrics = mergeSloMetrics({
    latenciesMs: httpLatenciesMs,
    totalChecks: httpTotal,
    failedChecks: httpFailed,
    healthMetrics: healthMetricsFallback,
  }, endpointMetrics);

  const probeAt = completedAt.toISOString();
  if (failures.length === 0) {
    const hasDegradedProbe = Object.entries(checks).some(
      ([key, val]) => key !== '_binding' && isPlainObject(val) && val.degraded === true,
    );
    if (hasDegradedProbe) {
      const sameBinding = Boolean(
        state?.lastVerifiedAt &&
        isPlainObject(state?.checks?._binding) &&
        state.checks._binding.verifiedDigest === (state.archiveDigest ?? null) &&
        state.checks._binding.verifiedRelease === (state.ontologyRelease ?? null),
      );
      if (sameBinding) {
        checks._binding = cloneJson(state.checks._binding);
      }
      return {
        ok: true,
        healthStatus: 'degraded',
        lastVerifiedAt: sameBinding ? state.lastVerifiedAt : null,
        checks,
        metrics,
        blockedReason: null,
      };
    }
    checks._binding = {
      verifiedAt: probeAt,
      verifiedDigest: state.archiveDigest ?? null,
      verifiedRelease: state.ontologyRelease ?? null,
      ...(state.active_candidate_digest ? { verifiedCandidateDigest: state.active_candidate_digest } : {}),
    };
    return {
      ok: true,
      healthStatus: 'healthy',
      lastVerifiedAt: probeAt,
      checks,
      metrics,
      blockedReason: null,
    };
  }

  return {
    ok: false,
    healthStatus: 'unhealthy',
    lastVerifiedAt: state.lastVerifiedAt ?? null,
    checks,
    metrics,
    blockedReason: `health_probe_failed: ${failures.join('; ')}`.slice(0, 480),
  };
}

function verifyReleaseAttestationWithKeyring(envelope, publisherPublicKeys) {
  if (isPlainObject(publisherPublicKeys)) {
    const keyId = envelope?.signature?.keyId;
    if (Array.isArray(publisherPublicKeys.revokedKeyIds) && keyId && publisherPublicKeys.revokedKeyIds.includes(keyId)) {
      return { valid: false, reason: `revoked_key_id:${keyId}` };
    }
    if (isPlainObject(publisherPublicKeys.keys)) {
      return verifyReleaseAttestation(envelope, publisherPublicKeys.keys);
    }
  }
  return verifyReleaseAttestation(envelope, publisherPublicKeys);
}

function assertStepMatchesReleaseSignature(step, releaseSignature, { isRollback = false } = {}) {
  if (!releaseSignature) return;
  if (step.archiveDigest !== releaseSignature.archiveDigest) {
    throw new Error(
      `Refusing rollout: directive archiveDigest (${step.archiveDigest}) diverges from publisher signature (${releaseSignature.archiveDigest})`,
    );
  }
  if (step.product !== releaseSignature.solution) {
    throw new Error(
      `Refusing rollout: directive product (${step.product}) diverges from publisher signature solution (${releaseSignature.solution})`,
    );
  }
  if (String(step.toVersion ?? '').trim() !== String(releaseSignature.solutionVersion ?? '').trim()) {
    throw new Error(
      `Refusing rollout: directive version (${step.toVersion}) diverges from publisher signature solutionVersion (${releaseSignature.solutionVersion})`,
    );
  }
  const stepKind = step.kind ?? 'solution';
  const sigKind = releaseSignature.kind ?? 'solution';
  if (stepKind !== sigKind) {
    throw new Error(
      `Refusing rollout: directive kind (${stepKind}) diverges from publisher signature kind (${sigKind})`,
    );
  }
  const expectedMigrationMode = releaseSignature.migration?.mode ?? spokeDefaultMigrationMode(sigKind);
  const actualMigrationMode = step.migrationMode ?? spokeDefaultMigrationMode(stepKind);
  if (actualMigrationMode !== expectedMigrationMode) {
    throw new Error(
      `Refusing rollout: directive migrationMode (${actualMigrationMode}) diverges from publisher signature migration mode (${expectedMigrationMode})`,
    );
  }
  const stepOci = step.ociImage ? String(step.ociImage) : null;
  const sigOci = releaseSignature.ociImage ? String(releaseSignature.ociImage) : null;
  if (stepOci !== null && stepOci !== sigOci) {
    throw new Error(
      `Refusing rollout: directive ociImage (${stepOci}) diverges from publisher signature ociImage (${sigOci})`,
    );
  }
  if (!isRollback && isPlainObject(releaseSignature.migration) && releaseSignature.migration.reversible === false && step.reversible === true) {
    throw new Error(
      'Refusing rollout: directive reversible (true) diverges from publisher signature migration.reversible (false)',
    );
  }
  const stepProv = extractEvolveProvenance(step);
  const sigProv = validateEvolveProvenance(releaseSignature.evolve_provenance ?? null);
  if (stepProv !== null && canonicalJson(stepProv) !== canonicalJson(sigProv)) {
    throw new Error(
      'Refusing rollout: directive evolve_provenance diverges from publisher signature evolve_provenance',
    );
  }
}

async function streamResponseToFileWithSha256(webBody, destPath) {
  const hasher = createHash('sha256');
  const hashPass = new Transform({
    highWaterMark: 64 * 1024,
    transform(chunk, _encoding, callback) {
      hasher.update(chunk);
      callback(null, chunk);
    },
  });
  const outStream = createWriteStream(destPath, { mode: 0o600, highWaterMark: 64 * 1024 });
  if (!webBody) {
    outStream.end();
    await new Promise((resolvePromise, rejectPromise) => {
      outStream.on('finish', resolvePromise);
      outStream.on('error', rejectPromise);
    });
    return hasher.digest('hex');
  }
  try {
    await pipeline(Readable.fromWeb(webBody), hashPass, outStream);
  } catch (err) {
    rmSync(destPath, { force: true });
    throw err;
  }
  return hasher.digest('hex');
}

async function pullAndVerifyArtifact({
  baseUrl,
  installationId,
  step,
  archiveDigest,
  artifactPath,
  ociImage,
  releaseSignature,
  privateKeyPem,
  publisherPublicKeys,
  requirePublisherSignature,
  decryptionPrivateKeyPem = null,
  decryptionKek = null,
  decryptionRecipientId = null,
  expectedCustomer = undefined,
  expectedProduct = undefined,
  returnMeta = false,
  workDir,
  archiveCacheDir,
  now,
}) {
  if (typeof archiveDigest !== 'string' || !sha256Regex.test(archiveDigest)) {
    throw new Error(`Refusing rollout: invalid archiveDigest (${archiveDigest})`);
  }
  if (ociImage !== undefined && ociImage !== null && ociImage !== '') {
    if (typeof ociImage !== 'string' || !ociImageRegex.test(ociImage)) {
      throw new Error(`Refusing rollout: invalid ociImage digest reference (${ociImage})`);
    }
  }
  if ((publisherPublicKeys || requirePublisherSignature) && !releaseSignature) {
    throw new Error('Refusing rollout: Hub directive missing publisher Ed25519 release signature');
  }
  if (releaseSignature && step) {
    assertStepMatchesReleaseSignature(step, releaseSignature, {
      isRollback: Boolean(step.isRollback || step.preferVerifiedCache),
    });
  }
  if (publisherPublicKeys || requirePublisherSignature) {
    if (!publisherPublicKeys) {
      throw new Error('Refusing rollout: publisher signature required but no publisher public keys configured');
    }
    const sigVerified = verifyReleaseAttestationWithKeyring(releaseSignature, publisherPublicKeys);
    if (!sigVerified.valid) {
      throw new Error(`Refusing rollout: publisher signature invalid (${sigVerified.reason})`);
    }
    if (sigVerified.archiveDigest !== archiveDigest) {
      throw new Error(
        `Refusing rollout: directive archiveDigest (${archiveDigest}) diverges from publisher signature (${sigVerified.archiveDigest})`,
      );
    }
  }

  if (!artifactPath) {
    if (ociImage) {
      const effectiveProv = extractEvolveProvenance(step) ?? validateEvolveProvenance(releaseSignature?.evolve_provenance ?? null);
      if (effectiveProv) {
        assertEvolveProvenanceDigestIntegrity({
          evolveProvenance: effectiveProv,
          archiveDigest,
          ociImage,
        });
      }
      return returnMeta
        ? { archivePath: '', adapterDigest: archiveDigest, plaintextSha256: null, sealed: false }
        : '';
    }
    throw new Error('Refusing rollout: Hub directive missing artifactPath and ociImage');
  }

  const verifyDownloadedProvenance = async (filePath, plaintextSha256 = null) => {
    const effectiveProv = extractEvolveProvenance(step) ?? validateEvolveProvenance(releaseSignature?.evolve_provenance ?? null);
    if (!effectiveProv) return;
    const archiveManifestAttestation = await inspectReleaseArchiveProvenance(filePath, null);
    assertEvolveProvenanceDigestIntegrity({
      evolveProvenance: effectiveProv,
      archiveDigest,
      plaintextSha256,
      ociImage: ociImage ?? null,
      archiveManifestAttestation,
    });
  };

  const finalizeStagedFile = async (stagedPath, { sealedHint = false, expectedPlaintextSha256 = null } = {}) => {
    const isSealed = Boolean(
      sealedHint ||
      step?.sealed === true ||
      isSealedBundleFile(stagedPath) ||
      (typeof artifactPath === 'string' && artifactPath.endsWith('.mdn-sealed')),
    );
    if (isSealed) {
      const unsealed = unsealStagedArtifact({
        sealedPath: stagedPath,
        workDir,
        archiveDigest,
        expectedPlaintextSha256: expectedPlaintextSha256 ?? validSha256(step?.plaintextSha256) ?? null,
        publisherPublicKeys,
        decryptionPrivateKeyPem,
        decryptionKek,
        decryptionRecipientId,
        expectedCustomer,
        expectedProduct,
      });
      try {
        await verifyDownloadedProvenance(unsealed.archivePath, unsealed.plaintextSha256);
      } catch (err) {
        rmSync(unsealed.archivePath, { force: true });
        throw err;
      }
      return returnMeta ? unsealed : unsealed.archivePath;
    }
    await verifyDownloadedProvenance(stagedPath, null);
    return returnMeta
      ? { archivePath: stagedPath, adapterDigest: archiveDigest, plaintextSha256: null, sealed: false }
      : stagedPath;
  };

  const destPath = join(workDir, `${archiveDigest}.tar.gz`);
  if (step?.preferVerifiedCache && archiveCacheDir) {
    const cached = findCachedArchiveFile(archiveCacheDir, archiveDigest);
    if (cached) {
      const cachedSha = await fileSha256(cached);
      if (cachedSha === archiveDigest) {
        copyFileSync(cached, destPath);
        chmodSync(destPath, 0o600);
        return await finalizeStagedFile(destPath, { sealedHint: cached.endsWith('.mdn-sealed') });
      }
    }
  }
  const headers = signArtifactHeaders(installationId, archiveDigest, privateKeyPem, now());
  const MAX_REDIRECT_HOPS = 5;
  let currentUrl = `${baseUrl}${artifactPath}`;
  let dlRes = await spokeFetch(currentUrl, { headers, redirect: 'manual' });
  let dlSealedHeader = dlRes.headers.get('x-apollo-sealed') === 'true';
  let dlPlaintextHeader = validSha256(dlRes.headers.get('x-apollo-plaintext-sha256'));
  let hops = 0;
  while (dlRes.status >= 300 && dlRes.status < 400) {
    const location = dlRes.headers.get('location');
    if (!location) {
      throw new Error(`Artifact pull redirect (${dlRes.status}) missing Location header`);
    }
    if (hops >= MAX_REDIRECT_HOPS) {
      throw new Error(`Artifact pull exceeded maximum redirects (${MAX_REDIRECT_HOPS})`);
    }
    // Drain redirect body before following.
    try { await dlRes.arrayBuffer(); } catch {}
    let nextUrl;
    try {
      nextUrl = new URL(location, currentUrl);
    } catch {
      throw new Error(`Artifact pull redirect returned invalid Location URL: ${location}`);
    }
    if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
      throw new Error(`Artifact pull redirect uses unsupported protocol: ${nextUrl.protocol}`);
    }
    currentUrl = nextUrl.toString();
    hops += 1;
    // Strip ALL x-apollo-* signed headers before following redirect URLs (S3/OSS/CDN).
    dlRes = await spokeFetch(currentUrl, { redirect: 'manual' });
    if (dlRes.headers.get('x-apollo-sealed') === 'true') dlSealedHeader = true;
    const hdrPt = validSha256(dlRes.headers.get('x-apollo-plaintext-sha256'));
    if (hdrPt) dlPlaintextHeader = hdrPt;
  }
  if (!dlRes.ok) {
    const errText = await dlRes.text();
    throw new Error(`Artifact pull failed (${dlRes.status}): ${errText}`);
  }

  const downloadedSha = await streamResponseToFileWithSha256(dlRes.body, destPath);
  if (downloadedSha !== archiveDigest) {
    rmSync(destPath, { force: true });
    throw new Error(`Downloaded archive SHA-256 mismatch: expected ${archiveDigest}, got ${downloadedSha}`);
  }
  const detectedSealed = Boolean(
    dlSealedHeader ||
    step?.sealed === true ||
    isSealedBundleFile(destPath) ||
    (typeof artifactPath === 'string' && artifactPath.endsWith('.mdn-sealed')),
  );
  let result;
  try {
    result = await finalizeStagedFile(destPath, {
      sealedHint: detectedSealed,
      expectedPlaintextSha256: dlPlaintextHeader ?? validSha256(step?.plaintextSha256) ?? null,
    });
  } catch (err) {
    rmSync(destPath, { force: true });
    throw err;
  }

  if (archiveCacheDir) {
    mkdirSync(archiveCacheDir, { recursive: true, mode: 0o700 });
    // Store the verified delivered container bytes (never persist decrypted plaintext to long-lived cache).
    const cacheSuffix = detectedSealed ? '.mdn-sealed' : '.tar.gz';
    const cached = join(archiveCacheDir, `${archiveDigest}${cacheSuffix}`);
    if (!existsSync(cached)) {
      const tmpCached = join(archiveCacheDir, `.tmp.${archiveDigest}.${process.pid}.${Date.now()}${cacheSuffix}`);
      copyFileSync(destPath, tmpCached);
      chmodSync(tmpCached, 0o600);
      renameSync(tmpCached, cached);
    }
  }
  return result;
}

/**
 * Prunes older cached archives while preserving pinned digests (e.g. current + previous verified version).
 */
export function pruneArchiveCache(archiveCacheDir, keepDigests = [], maxCachedArchives = 5) {
  if (!archiveCacheDir || !existsSync(archiveCacheDir)) return [];
  const cap = Math.max(2, Number(maxCachedArchives) || 5);
  const keep = new Set();
  for (const d of keepDigests.filter(Boolean)) {
    keep.add(`${d}.tar.gz`);
    keep.add(`${d}.mdn-sealed`);
  }
  const files = readdirSync(archiveCacheDir)
    .filter(name => /^[a-f0-9]{64}\.(?:tar\.gz|mdn-sealed)$/.test(name))
    .map(name => ({ name, path: join(archiveCacheDir, name), mtimeMs: statSync(join(archiveCacheDir, name)).mtimeMs }))
    .sort((a, b) => b.mtimeMs - a.mtimeMs);
  const removed = [];
  const pinnedCount = files.filter(f => keep.has(f.name)).length;
  let unpinnedBudget = Math.max(0, cap - pinnedCount);
  for (const file of files) {
    if (keep.has(file.name)) continue;
    if (unpinnedBudget > 0) {
      unpinnedBudget -= 1;
      continue;
    }
    rmSync(file.path, { force: true });
    removed.push(file.name);
  }
  return removed;
}

function buildAdapterEnv({
  migrationMode,
  productName,
  productVersion,
  productKind,
  ociImage,
  evolveProvenance = null,
  isRollback = false,
  configDir = null,
  secretsDir = null,
  entityId = null,
  configDigest = null,
}) {
  const childEnv = spokeChildEnv();
  childEnv.MDN_MIGRATION_MODE = migrationMode;
  if (productName !== undefined && productName !== null) {
    childEnv.MDN_PRODUCT_NAME = productName;
  }
  if (productVersion) childEnv.MDN_PRODUCT_VERSION = productVersion;
  else delete childEnv.MDN_PRODUCT_VERSION;
  if (productKind !== undefined && productKind !== null) {
    childEnv.MDN_PRODUCT_KIND = productKind;
  }
  if (ociImage) {
    childEnv.MDN_OCI_IMAGE = ociImage;
  } else {
    delete childEnv.MDN_OCI_IMAGE;
  }
  if (evolveProvenance && typeof evolveProvenance === 'object') {
    if (evolveProvenance.candidate_digest) childEnv.MDN_EVOLVE_CANDIDATE_DIGEST = evolveProvenance.candidate_digest;
    else delete childEnv.MDN_EVOLVE_CANDIDATE_DIGEST;
    if (evolveProvenance.proposal_id) childEnv.MDN_EVOLVE_PROPOSAL_ID = evolveProvenance.proposal_id;
    else delete childEnv.MDN_EVOLVE_PROPOSAL_ID;
    if (evolveProvenance.eval_run_id) childEnv.MDN_EVOLVE_EVAL_RUN_ID = evolveProvenance.eval_run_id;
    else delete childEnv.MDN_EVOLVE_EVAL_RUN_ID;
    if (evolveProvenance.delivery_mode) childEnv.MDN_EVOLVE_DELIVERY_MODE = evolveProvenance.delivery_mode;
    else delete childEnv.MDN_EVOLVE_DELIVERY_MODE;
    childEnv.MDN_EVOLVE_PROVENANCE_JSON = canonicalJson(evolveProvenance);
  } else {
    delete childEnv.MDN_EVOLVE_CANDIDATE_DIGEST;
    delete childEnv.MDN_EVOLVE_PROPOSAL_ID;
    delete childEnv.MDN_EVOLVE_EVAL_RUN_ID;
    delete childEnv.MDN_EVOLVE_DELIVERY_MODE;
    delete childEnv.MDN_EVOLVE_PROVENANCE_JSON;
  }
  if (isRollback) {
    childEnv.MDN_ROLLBACK = 'true';
  } else {
    delete childEnv.MDN_ROLLBACK;
  }
  if (nonEmptyString(configDir)) childEnv.MDN_CONFIG_DIR = configDir;
  else delete childEnv.MDN_CONFIG_DIR;
  if (nonEmptyString(secretsDir)) childEnv.MDN_SECRETS_DIR = secretsDir;
  else delete childEnv.MDN_SECRETS_DIR;
  if (nonEmptyString(entityId)) childEnv.MDN_ENTITY_ID = entityId;
  else delete childEnv.MDN_ENTITY_ID;
  if (validSha256(configDigest)) childEnv.MDN_CONFIG_DIGEST = configDigest;
  else delete childEnv.MDN_CONFIG_DIGEST;
  return childEnv;
}

function startRolloutKeepalive({
  baseUrl,
  keepaliveMs,
  advanceClock,
  now,
  reportTemplate,
}) {
  let stopped = false;
  let inFlightPromise = Promise.resolve();
  const stopController = new AbortController();
  const interval = Math.max(50, Number(keepaliveMs) || 15000);
  const reqTimeoutMs = Math.max(500, Math.min(10000, interval));

  const timer = setInterval(() => {
    if (stopped) return;
    inFlightPromise = inFlightPromise.then(async () => {
      if (stopped) return;
      const kaDate = advanceClock(now().getTime());
      const kaReport = buildFleetReport({
        ...reportTemplate,
        reportedAt: kaDate.toISOString(),
      });
      const signal = AbortSignal.any([stopController.signal, AbortSignal.timeout(reqTimeoutMs)]);
      await spokeFetch(`${baseUrl}/spoke/v1/heartbeat`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(kaReport),
        signal,
      }).catch(() => {});
    });
  }, interval);
  if (typeof timer.unref === 'function') timer.unref();

  return async function stopKeepalive() {
    stopped = true;
    clearInterval(timer);
    stopController.abort();
    await inFlightPromise;
  };
}

function inspectOfflineEntityDrift(cachedEntities, { configDir, secretsDir }) {
  const driftedConfigs = [];
  const secretDrift = [];
  if (!isPlainObject(cachedEntities)) return { driftedConfigs, secretDrift };

  for (const [eid, ent] of Object.entries(cachedEntities)) {
    if (!SAFE_ENTITY_ID_REGEX.test(eid) || !isPlainObject(ent)) continue;

    if (ent.configOverrides !== undefined && ent.configOverrides !== null && configDir) {
      const expectedDigest = validSha256(ent.configDigest) ?? computeConfigDigest(ent.configOverrides);
      const cfgPath = resolveSafeChildPath(configDir, eid, 'config.json');
      if (!existsSync(cfgPath)) {
        driftedConfigs.push({
          entityId: eid,
          expectedDigest,
          actualDigest: null,
          reason: 'missing',
          configOverrides: ent.configOverrides,
          migrationMode: nonEmptyString(ent.migrationMode) ?? 'online',
          entity: ent,
        });
      } else {
        let actualDigest = null;
        try {
          actualDigest = sha256HexBuffer(readFileSync(cfgPath));
        } catch {
          actualDigest = null;
        }
        if (actualDigest !== expectedDigest) {
          driftedConfigs.push({
            entityId: eid,
            expectedDigest,
            actualDigest,
            reason: 'digest_mismatch',
            configOverrides: ent.configOverrides,
            migrationMode: nonEmptyString(ent.migrationMode) ?? 'online',
            entity: ent,
          });
        }
      }
    }

    const expectedSecDigests = sanitizeSecretDigestsMap(ent.secretDigests);
    if (expectedSecDigests && secretsDir) {
      const secretsRoot = resolve(secretsDir);
      let recordedFiles = null;
      try {
        const manifestPath = resolveSafeChildPath(secretsRoot, eid, '.secret-digests.json');
        if (existsSync(manifestPath)) {
          const parsedManifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
          if (isPlainObject(parsedManifest?.files)) recordedFiles = parsedManifest.files;
        }
      } catch {
        recordedFiles = null;
      }

      const entitySecretsRoot = resolveSafeChildPath(secretsRoot, eid);
      for (const [secName, expDigest] of Object.entries(expectedSecDigests)) {
        if (!SAFE_SECRET_NAME_REGEX.test(secName)) continue;
        let secPath;
        try {
          const recordedRel = recordedFiles && nonEmptyString(recordedFiles[secName]);
          if (recordedRel) {
            secPath = resolve(secretsRoot, recordedRel);
            assertNoSymlinkInsideRoot(entitySecretsRoot, secPath);
          } else {
            secPath = resolveSafeChildPath(entitySecretsRoot, secName);
          }
        } catch {
          secretDrift.push({
            entityId: eid,
            secretName: secName,
            expectedDigest: expDigest,
            actualDigest: null,
            reason: 'unsafe_path',
          });
          continue;
        }
        if (!existsSync(secPath)) {
          secretDrift.push({
            entityId: eid,
            secretName: secName,
            expectedDigest: expDigest,
            actualDigest: null,
            reason: 'missing',
          });
          continue;
        }
        let secBuf = null;
        let actualSecDigest = null;
        try {
          secBuf = readFileSync(secPath);
          actualSecDigest = sha256HexBuffer(secBuf);
        } catch {
          actualSecDigest = null;
        } finally {
          if (secBuf) secBuf.fill(0);
        }
        if (actualSecDigest !== expDigest) {
          secretDrift.push({
            entityId: eid,
            secretName: secName,
            expectedDigest: expDigest,
            actualDigest: actualSecDigest,
            reason: 'digest_mismatch',
          });
        }
      }
    }
  }

  return { driftedConfigs, secretDrift };
}

function markEntitiesSecretDrift(baseEntities, secretDrift) {
  if (!Array.isArray(secretDrift) || secretDrift.length === 0) {
    return isPlainObject(baseEntities) ? cloneJson(baseEntities) : null;
  }
  const out = isPlainObject(baseEntities) ? cloneJson(baseEntities) : {};
  for (const item of secretDrift) {
    const eid = nonEmptyString(item?.entityId);
    if (!eid || !SAFE_ENTITY_ID_REGEX.test(eid)) continue;
    const prev = isPlainObject(out[eid]) ? out[eid] : {};
    out[eid] = { ...prev, status: 'secret_drift' };
  }
  return Object.keys(out).length > 0 ? out : null;
}

async function reconcileOfflineFromCache(config, {
  state,
  effectiveHealthStatus,
  effectiveLastVerifiedAt,
  effectiveChecks,
  effectiveMetrics = null,
  hubError,
  now,
}) {
  const {
    installationId,
    customer,
    target = installationId,
    adapter,
    publisherPublicKeys = null,
    requirePublisherSignature = false,
    archiveCacheDir = null,
    decryptionPrivateKeyPem = null,
    decryptionKek = null,
    decryptionRecipientId = null,
    localAirgapDir = null,
  } = config;

  const cachePath = resolveDesiredStateCachePath(config);
  let cached = null;
  if (cachePath && existsSync(cachePath)) {
    try {
      const parsed = JSON.parse(readFileSync(cachePath, 'utf8'));
      if (isPlainObject(parsed) && parsed.installationId === installationId) {
        cached = parsed;
      }
    } catch {
      cached = null;
    }
  }

  const cachedEntities = isPlainObject(cached?.entities) ? cached.entities : null;
  const hasCachedEntities = Boolean(cachedEntities && Object.keys(cachedEntities).length > 0);
  const airgapCandidate = findLocalAirgapBundle(localAirgapDir, installationId);
  if (!cached?.directive && !hasCachedEntities && !airgapCandidate) {
    return null;
  }

  const nowDate = now();
  const maintenanceWindow = config.maintenanceWindow ?? cached?.maintenanceWindow ?? null;
  const suppressionWindows = [
    ...(Array.isArray(cached?.suppressionWindows) ? cached.suppressionWindows : []),
    ...(Array.isArray(config.suppressionWindows) ? config.suppressionWindows : []),
  ];
  const configDir = resolveConfigDir(config);
  const secretsDir = resolveSecretsDir(config);
  const { driftedConfigs, secretDrift } = inspectOfflineEntityDrift(cachedEntities, { configDir, secretsDir });

  // Build candidate rollout spec: prefer verified local airgap bundle if present, else cached Hub directive.
  let source = 'desired_cache';
  let targetDigest = null;
  let productKind = 'solution';
  let productName = state.solution;
  let productVersion = state.solutionVersion;
  let solutionName = state.solution;
  let migrationMode = 'maintenance';
  let releaseSignature = null;
  let ociImage = null;
  let evolveProvenance = null;
  let sealedHint = false;
  let expectedPlaintextSha256 = null;
  let localArchivePath = null;

  if (airgapCandidate) {
    const { manifest, releaseSignature: agSig, archivePath } = airgapCandidate;
    // Verify airgap manifest signature fail-closed when publisher keys are configured.
    if (publisherPublicKeys || requirePublisherSignature) {
      if (!publisherPublicKeys) {
        throw new Error('Offline airgap reconciliation requires publisherPublicKeys');
      }
      const { signature, ...manifestPayload } = manifest;
      if (!signature || signature.algorithm !== 'ed25519') {
        throw new Error('Offline airgap bundle missing Ed25519 manifest signature');
      }
      const resolvedKey = typeof publisherPublicKeys === 'string'
        ? publisherPublicKeys
        : (isPlainObject(publisherPublicKeys.keys) ? publisherPublicKeys.keys[signature.keyId] : publisherPublicKeys[signature.keyId]);
      if (!resolvedKey) {
        throw new Error(`Offline airgap bundle signed by unknown publisher keyId: ${signature.keyId}`);
      }
      if (isPlainObject(publisherPublicKeys) && Array.isArray(publisherPublicKeys.revokedKeyIds) && publisherPublicKeys.revokedKeyIds.includes(signature.keyId)) {
        throw new Error(`Offline airgap bundle signed by revoked publisher keyId: ${signature.keyId}`);
      }
      const okSig = cryptoVerify(
        null,
        Buffer.from(canonicalJson(manifestPayload), 'utf8'),
        createPublicKey(resolvedKey),
        Buffer.from(signature.value, 'base64'),
      );
      if (!okSig) {
        throw new Error('Offline airgap bundle manifest signature verification failed');
      }
    }
    if (
      manifest.expectedPreviousDigest &&
      state.archiveDigest !== manifest.expectedPreviousDigest &&
      state.archiveDigest !== manifest.archiveDigest
    ) {
      return {
        action: 'offline_blocked',
        offline: true,
        reason: `expected_previous_digest_mismatch: expected ${manifest.expectedPreviousDigest}, got ${state.archiveDigest ?? 'none'}`,
        archiveDigest: manifest.archiveDigest,
        hubError: hubError.message,
      };
    }
    source = 'local_airgap_bundle';
    targetDigest = manifest.archiveDigest;
    productKind = manifest.productKind ?? agSig?.kind ?? 'solution';
    productName = manifest.productName ?? agSig?.solution ?? manifest.solution;
    productVersion = manifest.solutionVersion ?? agSig?.solutionVersion ?? state.solutionVersion;
    solutionName = manifest.solution ?? state.solution;
    migrationMode = manifest.migrationMode ?? agSig?.migration?.mode ?? spokeDefaultMigrationMode(productKind);
    releaseSignature = agSig;
    ociImage = manifest.ociImage ?? agSig?.ociImage ?? null;
    evolveProvenance = manifest.evolve_provenance ?? agSig?.evolve_provenance ?? null;
    sealedHint = Boolean(manifest.sealed || archivePath.endsWith('.mdn-sealed'));
    expectedPlaintextSha256 = validSha256(manifest.plaintextSha256);
    localArchivePath = archivePath;
  } else if (cached?.directive && validSha256(cached.directive.archiveDigest)) {
    const dir = cached.directive;
    targetDigest = dir.archiveDigest;
    productKind = dir.kind ?? 'solution';
    productName = dir.product ?? dir.solution ?? state.solution;
    productVersion = dir.productVersion ?? dir.solutionVersion ?? state.solutionVersion;
    solutionName = dir.solution ?? state.solution;
    migrationMode = dir.migrationMode ?? spokeDefaultMigrationMode(productKind);
    releaseSignature = dir.releaseSignature ?? null;
    ociImage = dir.ociImage ?? releaseSignature?.ociImage ?? null;
    evolveProvenance = extractEvolveProvenance(dir) ?? validateEvolveProvenance(releaseSignature?.evolve_provenance ?? null);
    sealedHint = Boolean(dir.sealed);
    expectedPlaintextSha256 = validSha256(dir.plaintextSha256);
  }

  const isHotSmall = isHotSmallPackageKind(productKind);
  const currentComparableDigest = isHotSmall ? state.overlayDigest : state.archiveDigest;
  const hasDigestDrift = Boolean(targetDigest && currentComparableDigest !== targetDigest);
  const needsSelfHeal = Boolean(
    targetDigest &&
    state.blockedReason !== 'offline_secret_drift_requires_hub' &&
    (effectiveHealthStatus === 'unhealthy' || (effectiveHealthStatus === 'degraded' && Boolean(state.blockedReason))),
  );
  const needsArchiveAction = hasDigestDrift || needsSelfHeal;

  const healDriftedConfigs = () => {
    const healed = [];
    const nextEntities = isPlainObject(state.entities) ? cloneJson(state.entities) : {};
    for (const item of driftedConfigs) {
      const mat = materializeEntityConfig(configDir, item.entityId, item.configOverrides, item.expectedDigest);
      const verifiedSha = sha256HexBuffer(readFileSync(mat.configPath));
      if (verifiedSha !== item.expectedDigest) {
        throw new Error(`Offline config self-heal verification mismatch for entity "${item.entityId}"`);
      }
      const prevEnt = isPlainObject(nextEntities[item.entityId]) ? nextEntities[item.entityId] : {};
      const entSecretDigests = sanitizeSecretDigestsMap(item.entity.secretDigests)
        ?? sanitizeSecretDigestsMap(prevEnt.secretDigests);
      const effDigest = computeEffectiveConfigDigest(item.configOverrides, entSecretDigests)
        ?? validSha256(item.entity.effectiveConfigDigest)
        ?? null;
      nextEntities[item.entityId] = {
        ...prevEnt,
        ...(item.entity.product ? { product: item.entity.product } : {}),
        ...(item.entity.kind ? { kind: item.entity.kind } : {}),
        ...(validSha256(item.entity.archiveDigest) ? { archiveDigest: item.entity.archiveDigest } : {}),
        configDigest: mat.configDigest,
        ...(entSecretDigests ? { secretDigests: entSecretDigests } : {}),
        ...(effDigest ? { effectiveConfigDigest: effDigest } : {}),
        status: secretDrift.some(s => s.entityId === item.entityId) ? 'secret_drift' : 'converged',
      };
      healed.push({ entityId: item.entityId, configDigest: mat.configDigest, reason: item.reason });
    }
    return { healed, nextEntities };
  };

  // Config-only offline reconciliation (no binary drift/self-heal required)
  if (!needsArchiveAction) {
    if (driftedConfigs.length > 0) {
      const configMigrationMode = driftedConfigs.some(d => d.migrationMode === 'maintenance') ? 'maintenance' : 'online';
      const cfgPolicy = evaluateLocalRolloutPolicy({
        maintenanceWindow,
        suppressionWindows,
        migrationMode: configMigrationMode,
        now: nowDate,
      });
      if (!cfgPolicy.allowed) {
        return {
          action: 'offline_deferred',
          offline: true,
          source,
          reason: cfgPolicy.reason,
          driftedEntities: driftedConfigs.map(d => d.entityId),
          ...(secretDrift.length > 0 ? { secretDrift } : {}),
          archiveDigest: targetDigest,
          hubError: hubError.message,
        };
      }
      const { healed, nextEntities } = healDriftedConfigs();
      const primaryId = state.solution && nextEntities[state.solution]
        ? state.solution
        : (healed[0]?.entityId ?? null);
      const nextPrimaryConfigDigest = (primaryId && nextEntities[primaryId]?.configDigest)
        ?? state.configDigest
        ?? null;
      const postProbe = await runConfiguredProbes(config, state, now);
      const hasSecretDrift = secretDrift.length > 0;
      const probeOk = postProbe ? postProbe.ok : true;
      const postHealthStatus = !probeOk ? 'unhealthy' : (hasSecretDrift ? 'degraded' : (postProbe?.healthStatus ?? 'healthy'));
      const postVerifiedAt = probeOk && !hasSecretDrift
        ? (postProbe ? postProbe.lastVerifiedAt : now().toISOString())
        : (effectiveLastVerifiedAt ?? null);
      const postBlockedReason = !probeOk
        ? (postProbe?.blockedReason ?? 'offline_probe_failed')
        : (hasSecretDrift ? 'offline_secret_drift_requires_hub' : null);
      const postChecks = {
        ...(postProbe?.checks ?? effectiveChecks ?? {}),
        offlineConfigReconcile: {
          healedEntities: healed.map(h => h.entityId),
          at: now().toISOString(),
        },
        ...(hasSecretDrift ? { secretDrift } : {}),
      };
      if (config.receiptFile) {
        const prevRec = existsSync(config.receiptFile) ? JSON.parse(readFileSync(config.receiptFile, 'utf8')) : {};
        const persistedEntities = hasSecretDrift
          ? markEntitiesSecretDrift(nextEntities, secretDrift)
          : nextEntities;
        writeJsonAtomic0600(
          config.receiptFile,
          buildPersistedReceipt(prevRec, {}, {
            ...state,
            configDigest: nextPrimaryConfigDigest,
            entities: persistedEntities,
          }, {
            lastVerifiedAt: postVerifiedAt,
            healthStatus: postHealthStatus,
            checks: postChecks,
            metrics: postProbe?.metrics ?? effectiveMetrics ?? undefined,
            blockedReason: postBlockedReason,
            lastResumeGeneration: state.lastResumeGeneration ?? 0,
          }),
        );
      }
      return {
        action: 'offline_config_applied',
        offline: true,
        source,
        reason: hasSecretDrift ? 'offline_config_healed_with_secret_drift' : 'offline_config_drift_reconciled',
        healedEntities: healed.map(h => h.entityId),
        configDigests: Object.fromEntries(healed.map(h => [h.entityId, h.configDigest])),
        ...(hasSecretDrift ? { secretDrift } : {}),
        archiveDigest: targetDigest,
        hubError: hubError.message,
      };
    }

    if (secretDrift.length > 0) {
      if (config.receiptFile && existsSync(config.receiptFile)) {
        try {
          const prevRec = JSON.parse(readFileSync(config.receiptFile, 'utf8'));
          const driftedEntities = markEntitiesSecretDrift(state.entities, secretDrift);
          writeJsonAtomic0600(
            config.receiptFile,
            buildPersistedReceipt(prevRec, {}, {
              ...state,
              entities: driftedEntities,
            }, {
              lastVerifiedAt: effectiveLastVerifiedAt ?? null,
              healthStatus: 'degraded',
              checks: { ...(effectiveChecks ?? {}), secretDrift },
              metrics: effectiveMetrics ?? undefined,
              blockedReason: 'offline_secret_drift_requires_hub',
              lastResumeGeneration: state.lastResumeGeneration ?? 0,
            }),
          );
        } catch {
          // Non-fatal
        }
      }
      return {
        action: 'offline_blocked',
        offline: true,
        source,
        reason: 'offline_secret_drift_requires_hub',
        secretDrift,
        archiveDigest: targetDigest,
        hubError: hubError.message,
      };
    }

    return {
      action: 'offline_noop',
      offline: true,
      source,
      reason: targetDigest ? 'in_sync' : (hasCachedEntities ? 'entities_in_sync' : 'no_cached_target_digest'),
      archiveDigest: targetDigest,
      hubError: hubError.message,
    };
  }

  if (state.failedTargetDigest && state.failedTargetDigest === targetDigest) {
    return {
      action: 'offline_blocked',
      offline: true,
      source,
      reason: 'circuit_breaker_failed_target_digest',
      archiveDigest: targetDigest,
      hubError: hubError.message,
    };
  }

  const policy = evaluateLocalRolloutPolicy({
    maintenanceWindow,
    suppressionWindows,
    migrationMode,
    now: nowDate,
  });
  if (!policy.allowed) {
    return {
      action: 'offline_deferred',
      offline: true,
      source,
      reason: policy.reason,
      archiveDigest: targetDigest,
      hubError: hubError.message,
    };
  }

  if (!adapter || !isAbsolute(adapter)) {
    throw new Error('Offline reconciliation requires an absolute path to rollout adapter');
  }

  const stepSpec = {
    product: productName,
    kind: productKind,
    toVersion: productVersion,
    archiveDigest: targetDigest,
    migrationMode,
    ociImage,
    evolve_provenance: evolveProvenance,
  };
  if (releaseSignature) {
    assertStepMatchesReleaseSignature(stepSpec, releaseSignature);
  }
  if (publisherPublicKeys || requirePublisherSignature) {
    if (!releaseSignature) {
      throw new Error('Offline reconciliation refused: missing publisher Ed25519 release signature');
    }
    if (!publisherPublicKeys) {
      throw new Error('Offline reconciliation refused: publisherPublicKeys not configured');
    }
    const sigCheck = verifyReleaseAttestationWithKeyring(releaseSignature, publisherPublicKeys);
    if (!sigCheck.valid) {
      throw new Error(`Offline reconciliation refused: publisher signature invalid (${sigCheck.reason})`);
    }
    if (sigCheck.archiveDigest !== targetDigest) {
      throw new Error(`Offline reconciliation refused: release signature digest mismatch`);
    }
  }

  const candidateArchive = localArchivePath ?? findCachedArchiveFile(archiveCacheDir, targetDigest);
  if (!candidateArchive && !ociImage) {
    return {
      action: 'offline_blocked',
      offline: true,
      source,
      reason: 'cached_archive_unavailable',
      archiveDigest: targetDigest,
      hubError: hubError.message,
    };
  }

  // Also heal any drifted cached entity configs prior to invoking adapter so adapter observes canonical configs.
  const healedConfigsResult = driftedConfigs.length > 0 ? healDriftedConfigs() : null;

  const workDir = mkdtempSync(join(tmpdir(), 'mdn-apollo-offline-'));
  try {
    let adapterArchivePath = '';
    let adapterDigest = targetDigest;
    let plaintextSha256 = null;

    if (candidateArchive) {
      const actualSha = await fileSha256(candidateArchive);
      if (actualSha !== targetDigest) {
        throw new Error(`Offline cached archive SHA-256 mismatch: expected ${targetDigest}, got ${actualSha}`);
      }
      const isSealed = Boolean(sealedHint || isSealedBundleFile(candidateArchive) || candidateArchive.endsWith('.mdn-sealed'));
      if (isSealed) {
        const unsealed = unsealStagedArtifact({
          sealedPath: candidateArchive,
          workDir,
          archiveDigest: targetDigest,
          expectedPlaintextSha256,
          publisherPublicKeys,
          decryptionPrivateKeyPem,
          decryptionKek,
          decryptionRecipientId,
          expectedCustomer: customer,
          expectedProduct: productName,
        });
        adapterArchivePath = unsealed.archivePath;
        adapterDigest = unsealed.adapterDigest;
        plaintextSha256 = unsealed.plaintextSha256;
      } else {
        const stagedCopy = join(workDir, `${targetDigest}.tar.gz`);
        copyFileSync(candidateArchive, stagedCopy);
        chmodSync(stagedCopy, 0o600);
        adapterArchivePath = stagedCopy;
      }
      if (evolveProvenance) {
        const archiveManifestAttestation = await inspectReleaseArchiveProvenance(adapterArchivePath, null);
        assertEvolveProvenanceDigestIntegrity({
          evolveProvenance,
          archiveDigest: targetDigest,
          plaintextSha256,
          ociImage,
          archiveManifestAttestation,
        });
      }
    }

    const mergedOfflineEntities = secretDrift.length > 0
      ? markEntitiesSecretDrift(healedConfigsResult?.nextEntities ?? state.entities ?? null, secretDrift)
      : (healedConfigsResult?.nextEntities ?? state.entities ?? null);
    const primaryOfflineConfigDigest = (mergedOfflineEntities?.[solutionName]?.configDigest)
      ?? state.configDigest
      ?? null;

    const out = await runAdapterAsync(
      adapter,
      ['apply', target, adapterDigest, adapterArchivePath],
      buildAdapterEnv({
        migrationMode,
        productName,
        productVersion,
        productKind,
        ociImage,
        evolveProvenance,
        isRollback: false,
        configDir,
        secretsDir,
        entityId: productName,
        configDigest: primaryOfflineConfigDigest,
      }),
      resolveAdapterTimeoutMs(config),
    );
    const receipt = JSON.parse(out);
    if (receipt.target !== target || (receipt.digest !== adapterDigest && receipt.digest !== targetDigest)) {
      throw new Error(`Offline adapter receipt mismatch for ${productName}@${productVersion}`);
    }

    const updatedComponents = isPlainObject(state.components) ? cloneJson(state.components) : {};
    updatedComponents[productName] = {
      version: productVersion,
      archiveDigest: targetDigest,
      kind: productKind,
      ...(ociImage ? { ociImage } : {}),
    };
    mergeComponentsFromReceipt(updatedComponents, receipt);

    // NEVER fabricate active_candidate_digest / evolve_provenance from signed directive when offline adapter omits live readback!
    const offlineLiveCand = receipt?.installation?.active_candidate_digest
      ?? receipt?.installation?.evolve_provenance?.candidate_digest
      ?? null;
    if (evolveProvenance && offlineLiveCand && offlineLiveCand !== evolveProvenance.candidate_digest) {
      throw new Error(
        `Offline adapter live active_candidate_digest (${offlineLiveCand}) does not match expected candidate_digest (${evolveProvenance.candidate_digest})`,
      );
    }
    const offlineLiveProv = receipt?.installation?.evolve_provenance
      ? validateEvolveProvenance(receipt.installation.evolve_provenance)
      : (evolveProvenance && offlineLiveCand === evolveProvenance.candidate_digest ? evolveProvenance : null);
    const offlineLiveProp = receipt?.installation?.active_proposal_id
      ?? receipt?.installation?.evolve_provenance?.proposal_id
      ?? (offlineLiveProv ? offlineLiveProv.proposal_id : null);
    const offlineLiveEval = receipt?.installation?.active_eval_run_id
      ?? receipt?.installation?.evolve_provenance?.eval_run_id
      ?? (offlineLiveProv ? offlineLiveProv.eval_run_id : null);

    const offlineInst = receipt?.installation ?? {};
    const offlineFoundryVer = updatedComponents['mdn-foundry']?.version
      ?? offlineInst?.foundry?.version
      ?? state.foundryVersion
      ?? null;
    const offlineEngineCoreDigest = extractReceiptEngineCoreDigest(offlineInst)
      ?? state.foundryEngineDigest
      ?? null;
    const offlineOntologyRelease = extractReceiptOntologyRelease(offlineInst)
      ?? (isHotSmall ? state.ontologyRelease : (state.ontologyRelease ?? null));
    const offlineDefinitionDigest = extractReceiptDefinitionDigest(offlineInst)
      ?? (isHotSmall ? (state.definitionDigest ?? null) : null);
    const offlineImplementationDigest = extractReceiptImplementationDigest(offlineInst)
      ?? (isHotSmall ? (state.implementationDigest ?? null) : null);
    const offlineFoundryCandidateDigest = extractReceiptCandidateBundleDigest(offlineInst)
      ?? offlineLiveCand
      ?? (isHotSmall ? (state.foundryCandidateDigest ?? state.active_candidate_digest ?? null) : null);
    const offlineDomains = mergeReceiptDomains({
      config,
      priorDomains: state.domains,
      inst: offlineInst,
      isMainMutation: !isHotSmall,
      primaryOntology: nonEmptyString(offlineInst?.alignment?.ontology ?? offlineInst?.ontology) ?? state.primaryOntology ?? null,
      resolvedPrimaryPins: {
        foundryVersion: typeof offlineFoundryVer === 'string' && offlineFoundryVer.trim()
          ? offlineFoundryVer.trim().split('+')[0]
          : null,
        ontologyRelease: offlineOntologyRelease,
        definitionDigest: offlineDefinitionDigest,
        implementationDigest: offlineImplementationDigest,
        engineCoreDigest: offlineEngineCoreDigest,
        activeCandidateDigest: offlineFoundryCandidateDigest,
      },
    });

    const appliedState = {
      solution: solutionName,
      solutionVersion: isHotSmall ? state.solutionVersion : productVersion,
      archiveDigest: isHotSmall ? (state.archiveDigest ?? targetDigest) : targetDigest,
      plaintextSha256: isHotSmall ? (state.plaintextSha256 ?? null) : (plaintextSha256 ?? null),
      ociImage: isHotSmall ? (state.ociImage ?? null) : (ociImage ?? offlineInst?.ociImage ?? null),
      foundryVersion: offlineFoundryVer,
      foundryEngineDigest: offlineEngineCoreDigest,
      ontologyRelease: offlineOntologyRelease,
      definitionDigest: offlineDefinitionDigest,
      implementationDigest: offlineImplementationDigest,
      foundryCandidateDigest: offlineFoundryCandidateDigest,
      domains: offlineDomains,
      projectionFingerprint: offlineInst?.projection ?? state.projectionFingerprint ?? null,
      overlayDigest: isHotSmall
        ? (extractHotPackageDigest(offlineInst, productKind) ?? targetDigest)
        : (resolvePreservedHotPackageDigest(offlineInst, state.overlayDigest) ?? state.overlayDigest ?? null),
      overlayConfigDigest: nonEmptyString(offlineInst?.overlayConfigDigest) ?? state.overlayConfigDigest ?? null,
      configDigest: primaryOfflineConfigDigest,
      secretDigests: state.secretDigests ?? null,
      entities: mergedOfflineEntities,
      active_candidate_digest: offlineLiveCand ?? (isHotSmall ? (state.active_candidate_digest ?? null) : null),
      active_proposal_id: offlineLiveProp ?? (isHotSmall ? (state.active_proposal_id ?? null) : null),
      active_eval_run_id: offlineLiveEval ?? (isHotSmall ? (state.active_eval_run_id ?? null) : null),
      evolve_provenance: offlineLiveProv ?? (isHotSmall ? (state.evolve_provenance ?? null) : null),
      components: updatedComponents,
      lastResumeGeneration: state.lastResumeGeneration ?? 0,
    };

    const postProbe = await runConfiguredProbes(config, {
      ...state,
      archiveDigest: appliedState.archiveDigest,
      foundryVersion: appliedState.foundryVersion,
      foundryEngineDigest: appliedState.foundryEngineDigest,
      ontologyRelease: appliedState.ontologyRelease,
      definitionDigest: appliedState.definitionDigest,
      implementationDigest: appliedState.implementationDigest,
      foundryCandidateDigest: appliedState.foundryCandidateDigest,
      domains: appliedState.domains,
      active_candidate_digest: appliedState.active_candidate_digest,
      lastVerifiedAt: effectiveLastVerifiedAt ?? null,
    }, now);
    const probeOk = postProbe ? postProbe.ok : true;
    const postHealthStatus = probeOk ? (secretDrift.length > 0 ? 'degraded' : (postProbe?.healthStatus ?? 'healthy')) : 'unhealthy';
    const postVerifiedAt = probeOk ? (postProbe ? postProbe.lastVerifiedAt : now().toISOString()) : (effectiveLastVerifiedAt ?? null);
    const postBlockedReason = probeOk ? (secretDrift.length > 0 ? 'offline_secret_drift_requires_hub' : null) : (postProbe?.blockedReason ?? 'offline_probe_failed');
    const postChecks = {
      ...(postProbe?.checks ?? { adapterApplyVerified: true }),
      offlineReconcile: { source, reason: hasDigestDrift ? 'offline_drift_reconciled' : 'offline_self_heal', at: now().toISOString() },
      ...(healedConfigsResult ? { offlineConfigReconcile: { healedEntities: healedConfigsResult.healed.map(h => h.entityId) } } : {}),
      ...(secretDrift.length > 0 ? { secretDrift } : {}),
    };

    if (config.receiptFile) {
      const prevRec = existsSync(config.receiptFile) ? JSON.parse(readFileSync(config.receiptFile, 'utf8')) : {};
      writeJsonAtomic0600(
        config.receiptFile,
        buildPersistedReceipt(prevRec, receipt.installation ?? {}, appliedState, {
          lastVerifiedAt: postVerifiedAt,
          healthStatus: postHealthStatus,
          checks: postChecks,
          metrics: postProbe?.metrics ?? effectiveMetrics ?? undefined,
          blockedReason: postBlockedReason,
          failedTargetDigest: probeOk ? null : targetDigest,
          lastResumeGeneration: state.lastResumeGeneration ?? 0,
        }),
      );
    }

    return {
      action: probeOk ? 'offline_applied' : 'offline_failed',
      offline: true,
      source,
      reason: hasDigestDrift ? 'offline_drift_reconciled' : 'offline_self_heal',
      archiveDigest: targetDigest,
      ...(healedConfigsResult ? { healedEntities: healedConfigsResult.healed.map(h => h.entityId) } : {}),
      ...(secretDrift.length > 0 ? { secretDrift } : {}),
      receipt,
      probe: postProbe,
      hubError: hubError.message,
    };
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

export async function reconcileOnce(config) {
  const {
    hubUrl,
    installationId,
    customer,
    stage = 'production',
    target = installationId,
    adapter,
    privateKeyPem,
    publisherPublicKeys = null,
    requirePublisherSignature = false,
    rollbackOnFailure = false,
    allowIrreversibleRollback: configAllowIrreversibleRollback = false,
    decryptionPrivateKeyPem = null,
    decryptionKek = null,
    decryptionRecipientId = null,
    archiveCacheDir = null,
    maxCachedArchives = 5,
    keyId = 'spoke-default',
    now = () => new Date(),
  } = config;

  if (!hubUrl || !installationId || !customer || !privateKeyPem) {
    throw new Error('Spoke config requires hubUrl, installationId, customer, and privateKeyPem');
  }

  const baseUrl = hubUrl.replace(/\/$/, '');
  const state = readLocalState(config);
  const unlockTransition = state.blockedReason === preparedUnlockFence && state.preparedUnlockPending;
  if (unlockTransition) return pollPreparedUnlock(config, state, unlockTransition);
  const recoveryHold = state.blockedReason?.startsWith('foundry_recovery_hold:') ? state.blockedReason : null;
  const probeResult = recoveryHold ? null : await runConfiguredProbes(config, state, now);
  const initialDate = now();
  let lastReportedMs = initialDate.getTime();
  const advanceClock = (candidateMs) => {
    lastReportedMs = Math.max(lastReportedMs + 1, candidateMs);
    return new Date(lastReportedMs);
  };
  // Read a live clock throughout verification without advancing the report sequence per domain.
  const probeClock = () => new Date(Math.max(lastReportedMs + 1, now().getTime()));
  const heartbeatAt = initialDate.toISOString();

  let effectiveHealthStatus;
  let effectiveLastVerifiedAt;
  let effectiveChecks;
  let effectiveBlockedReason;
  let effectiveMetrics = null;

  if (probeResult) {
    const preserveSecretDrift = probeResult.ok && state.blockedReason === 'offline_secret_drift_requires_hub';
    effectiveHealthStatus = preserveSecretDrift ? 'degraded' : probeResult.healthStatus;
    effectiveLastVerifiedAt = probeResult.lastVerifiedAt;
    effectiveChecks = probeResult.checks;
    effectiveMetrics = probeResult.metrics ?? null;
    effectiveBlockedReason = probeResult.ok
      ? (preserveSecretDrift ? 'offline_secret_drift_requires_hub' : null)
      : probeResult.blockedReason;
    if (config.receiptFile && existsSync(config.receiptFile)) {
      const prevReceipt = JSON.parse(readFileSync(config.receiptFile, 'utf8'));
      writeJsonAtomic0600(config.receiptFile, {
        ...prevReceipt,
        lastVerifiedAt: effectiveLastVerifiedAt,
        health: {
          status: effectiveHealthStatus,
          lastVerifiedAt: effectiveLastVerifiedAt,
          checks: effectiveChecks,
          ...(effectiveMetrics ? { metrics: effectiveMetrics } : {}),
        },
        blockedReason: effectiveBlockedReason,
      });
    }
  } else {
    effectiveHealthStatus = state.healthStatus ?? 'unknown';
    effectiveLastVerifiedAt = state.lastVerifiedAt !== undefined
      ? state.lastVerifiedAt
      : (effectiveHealthStatus === 'healthy' ? heartbeatAt : null);
    effectiveChecks = state.checks ?? {};
    effectiveBlockedReason = state.blockedReason ?? null;
    if (!recoveryHold && resolveMetricsEndpoint(config)) {
      effectiveMetrics = await collectSloMetrics(config, null);
    } else {
      effectiveMetrics = state.metrics ?? null;
    }
  }

  const initialReport = buildFleetReport({
    installationId,
    customer,
    stage,
    solution: state.solution,
    solutionVersion: state.solutionVersion,
    archiveDigest: state.archiveDigest,
    ociImage: state.ociImage ?? undefined,
    foundryVersion: state.foundryVersion,
    ontologyRelease: state.ontologyRelease,
    projectionFingerprint: state.projectionFingerprint,
    overlayDigest: state.overlayDigest ?? undefined,
    overlayConfigDigest: state.overlayConfigDigest ?? undefined,
    configDigest: state.configDigest ?? undefined,
    secretDigests: state.secretDigests ?? undefined,
    entities: state.entities ?? undefined,
    components: state.components ?? undefined,
    active_candidate_digest: state.active_candidate_digest ?? null,
    active_proposal_id: state.active_proposal_id ?? null,
    active_eval_run_id: state.active_eval_run_id ?? null,
    evolve_provenance: state.evolve_provenance ?? null,
    healthStatus: effectiveHealthStatus,
    checks: withResumeGenerationCheck(effectiveChecks, effectiveBlockedReason, state.lastResumeGeneration ?? 0),
    metrics: effectiveMetrics ?? undefined,
    blockedReason: effectiveBlockedReason,
    reportedAt: heartbeatAt,
    lastVerifiedAt: effectiveLastVerifiedAt,
    privateKeyPem,
    keyId,
  });

  const offlineAutonomyEnabled = config.offlineReconcile ?? Boolean(config.desiredStateCacheFile || config.localAirgapDir);
  let hbRes;
  let hbBody;
  try {
    hbRes = await spokeFetch(`${baseUrl}/spoke/v1/heartbeat`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(initialReport),
    });
    hbBody = await hbRes.json();
    if (!hbRes.ok) {
      const err = new Error(`Hub heartbeat failed (${hbRes.status}): ${hbBody.error ?? 'unknown'}`);
      err.statusCode = hbRes.status;
      throw err;
    }
  } catch (hubErr) {
    const isUnreachableOr5xx = !hubErr.statusCode || hubErr.statusCode >= 500;
    if (offlineAutonomyEnabled && !recoveryHold && isUnreachableOr5xx) {
      const offlineResult = await reconcileOfflineFromCache(config, {
        state,
        effectiveHealthStatus,
        effectiveLastVerifiedAt,
        effectiveChecks,
        effectiveMetrics,
        hubError: hubErr,
        now,
      });
      if (offlineResult) return offlineResult;
    }
    throw hubErr;
  }

  const directive = hbBody.directive;
  if (recoveryHold) return { action: 'blocked', reason: recoveryHold, report: initialReport, directive };
  if (!directive) {
    return { action: 'noop', reason: 'none', report: initialReport, directive };
  }

  // Keep an explicit cache fresh even while offline recovery is disabled.
  persistDesiredStateCache(config, { installationId, directive, hbBody, cachedAt: heartbeatAt });

  // Hub resume() circuit-breaker unlock protocol: clear local failedTargetDigest whenever Hub advances
  // `resumeGeneration` past our persisted `lastResumeGeneration` (or explicitly clears our failed target).
  const dirResumeGen = Number.isInteger(directive.resumeGeneration) && directive.resumeGeneration >= 0
    ? directive.resumeGeneration
    : null;
  const dirClearedFailed = validSha256(directive.clearedFailedTargetDigest);
  const currentResumeGen = Number.isInteger(state.lastResumeGeneration) && state.lastResumeGeneration >= 0
    ? state.lastResumeGeneration
    : 0;
  const shouldUnlockCircuitBreaker = Boolean(
    (dirResumeGen !== null && dirResumeGen > currentResumeGen) ||
    (dirClearedFailed && state.failedTargetDigest && dirClearedFailed === state.failedTargetDigest),
  );
  if (shouldUnlockCircuitBreaker) {
    state.failedTargetDigest = null;
    state.lastResumeGeneration = Math.max(currentResumeGen, dirResumeGen ?? currentResumeGen);
    if (isResumableFailureBlockedReason(state.blockedReason)) {
      state.blockedReason = null;
    }
    if (isResumableFailureBlockedReason(effectiveBlockedReason)) {
      effectiveBlockedReason = null;
    }
    if (config.receiptFile && existsSync(config.receiptFile)) {
      try {
        const prevRec = JSON.parse(readFileSync(config.receiptFile, 'utf8'));
        if (isPlainObject(prevRec)) {
          delete prevRec.failedTargetDigest;
          prevRec.lastResumeGeneration = state.lastResumeGeneration;
          if (isResumableFailureBlockedReason(prevRec.blockedReason)) {
            prevRec.blockedReason = null;
          }
          writeJsonAtomic0600(config.receiptFile, prevRec);
        }
      } catch {
        // Non-fatal: in-memory state already cleared for this tick.
      }
    }
  }

  // Handle Hub-issued `recalled` quarantine directives explicitly (never silently treat as noop).
  if (directive.action === 'recalled') {
    const runningRecalled = Boolean(
      directive.quarantine ||
      (state.archiveDigest && (state.archiveDigest === directive.recalledDigest || state.archiveDigest === directive.archiveDigest)),
    );
    if (runningRecalled) {
      const quarantineBlocked = truncateChars(`recalled_quarantined: ${directive.reason ?? 'release_recalled'}`, 480);
      let quarantineReport = initialReport;
      if (config.receiptFile && existsSync(config.receiptFile)) {
        try {
          const prevRec = JSON.parse(readFileSync(config.receiptFile, 'utf8'));
          writeJsonAtomic0600(config.receiptFile, {
            ...prevRec,
            health: {
              ...(isPlainObject(prevRec.health) ? prevRec.health : {}),
              status: 'unhealthy',
              lastVerifiedAt: effectiveLastVerifiedAt ?? null,
              checks: {
                ...(isPlainObject(prevRec.health?.checks) ? prevRec.health.checks : effectiveChecks),
                recalled: {
                  quarantined: true,
                  recalledDigest: directive.recalledDigest ?? directive.archiveDigest ?? state.archiveDigest,
                  reason: directive.reason ?? 'release_recalled',
                },
              },
            },
            blockedReason: quarantineBlocked,
          });
        } catch {
          // Ignore receipt write failures during quarantine reporting
        }
      }
      if (effectiveBlockedReason !== quarantineBlocked || effectiveHealthStatus !== 'unhealthy') {
        const qTime = advanceClock(now().getTime());
        quarantineReport = buildFleetReport({
          installationId,
          customer,
          stage,
          solution: state.solution,
          solutionVersion: state.solutionVersion,
          archiveDigest: state.archiveDigest,
          ociImage: state.ociImage ?? undefined,
          foundryVersion: state.foundryVersion,
          ontologyRelease: state.ontologyRelease,
          projectionFingerprint: state.projectionFingerprint,
          overlayDigest: state.overlayDigest ?? undefined,
          overlayConfigDigest: state.overlayConfigDigest ?? undefined,
          configDigest: state.configDigest ?? undefined,
          secretDigests: state.secretDigests ?? undefined,
          entities: state.entities ?? undefined,
          components: state.components ?? undefined,
          active_candidate_digest: state.active_candidate_digest ?? null,
          active_proposal_id: state.active_proposal_id ?? null,
          active_eval_run_id: state.active_eval_run_id ?? null,
          evolve_provenance: state.evolve_provenance ?? null,
          healthStatus: 'unhealthy',
          checks: withResumeGenerationCheck({
            ...effectiveChecks,
            recalled: {
              quarantined: true,
              recalledDigest: directive.recalledDigest ?? directive.archiveDigest ?? state.archiveDigest,
              reason: directive.reason ?? 'release_recalled',
            },
          }, quarantineBlocked, state.lastResumeGeneration ?? 0),
          metrics: effectiveMetrics ?? undefined,
          blockedReason: quarantineBlocked,
          reportedAt: qTime.toISOString(),
          lastVerifiedAt: effectiveLastVerifiedAt ?? null,
          privateKeyPem,
          keyId,
        });
        await spokeFetch(`${baseUrl}/spoke/v1/heartbeat`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(quarantineReport),
        }).catch(() => {});
      }
      return {
        action: 'recalled',
        quarantined: true,
        reason: directive.reason ?? 'release_recalled',
        report: quarantineReport,
        directive,
      };
    }
    return {
      action: 'recalled',
      quarantined: false,
      reason: directive.reason ?? 'release_recalled',
      report: initialReport,
      directive,
    };
  }

  // Handle `apply_config` directives (config overrides & encrypted secret envelope materialization without binary rollout).
  if (directive.action === 'apply_config') {
    const configDir = resolveConfigDir(config);
    const secretsDir = resolveSecretsDir(config);
    const targetEntities = scopeDirectiveEntitySpecs(directive, extractDirectiveEntitySpecs(directive, state));
    const primaryEntityId = nonEmptyString(directive.entityId)
      ?? nonEmptyString(directive.product)
      ?? nonEmptyString(directive.solution)
      ?? targetEntities[0]?.entityId
      ?? state.solution
      ?? 'primary';
    const resolvePath = nonEmptyString(directive.secretsResolvePath) ?? '/spoke/v1/secrets/resolve';
    try {
      const nextEntities = isPlainObject(state.entities) ? cloneJson(state.entities) : {};
      let primaryResult = null;
      for (const entSpec of targetEntities) {
        const resEnt = await resolveAndMaterializeEntityConfigAndSecrets({
          baseUrl,
          installationId,
          entity: entSpec,
          secretsResolvePath: resolvePath,
          privateKeyPem,
          decryptionPrivateKeyPem,
          decryptionKek,
          decryptionRecipientId,
          configDir,
          secretsDir,
          now,
        });
        const prevEnt = isPlainObject(nextEntities[resEnt.entityId]) ? nextEntities[resEnt.entityId] : {};
        // Never advance installed archiveDigest from desiredDigest during config-only apply_config.
        const prevArchiveDigest = validSha256(prevEnt.archiveDigest);
        const preservedArchiveDigest = prevArchiveDigest
          ?? (validSha256(state.archiveDigest) && resEnt.archiveDigest === state.archiveDigest
            ? state.archiveDigest
            : null);
        const updatedEnt = {
          ...prevEnt,
          ...(resEnt.product ? { product: resEnt.product } : {}),
          ...(resEnt.kind ? { kind: resEnt.kind } : {}),
          ...(resEnt.configDigest ? { configDigest: resEnt.configDigest } : {}),
          ...(resEnt.secretDigests ? { secretDigests: resEnt.secretDigests } : {}),
          ...(resEnt.effectiveConfigDigest ? { effectiveConfigDigest: resEnt.effectiveConfigDigest } : {}),
          status: 'converged',
        };
        if (preservedArchiveDigest) {
          updatedEnt.archiveDigest = preservedArchiveDigest;
        } else {
          delete updatedEnt.archiveDigest;
        }
        nextEntities[resEnt.entityId] = updatedEnt;
        if (resEnt.entityId === primaryEntityId || !primaryResult) {
          primaryResult = resEnt;
        }
      }

      const nextConfigDigest = primaryResult?.configDigest ?? state.configDigest ?? null;
      const nextSecretDigests = primaryResult?.secretDigests ?? state.secretDigests ?? null;
      const nextState = {
        ...state,
        configDigest: nextConfigDigest,
        secretDigests: nextSecretDigests,
        entities: Object.keys(nextEntities).length > 0 ? nextEntities : null,
      };
      const postProbe = await runConfiguredProbes(config, nextState, probeClock);
      const postTime = advanceClock(now().getTime());
      const postMetrics = postProbe
        ? (postProbe.metrics ?? null)
        : (resolveMetricsEndpoint(config) ? await collectSloMetrics(config, null) : effectiveMetrics);
      if (postProbe && !postProbe.ok) {
        const probeErr = new Error(postProbe.blockedReason ?? 'post_config_health_probe_failed');
        probeErr.probeChecks = postProbe.checks;
        probeErr.probeMetrics = postMetrics;
        throw probeErr;
      }
      const postHealthStatus = postProbe?.healthStatus ?? 'healthy';
      const verifiedAtIso = postProbe ? postProbe.lastVerifiedAt : postTime.toISOString();
      const verifiedChecks = {
        ...(postProbe?.checks ?? effectiveChecks ?? {}),
        configApply: {
          entityId: primaryEntityId,
          ...(nextConfigDigest ? { configDigest: nextConfigDigest } : {}),
          ...(primaryResult?.effectiveConfigDigest ? { effectiveConfigDigest: primaryResult.effectiveConfigDigest } : {}),
          ...(nextSecretDigests ? { secretCount: Object.keys(nextSecretDigests).length } : {}),
          appliedAt: postTime.toISOString(),
        },
      };
      if (config.receiptFile) {
        const prevRec = existsSync(config.receiptFile) ? JSON.parse(readFileSync(config.receiptFile, 'utf8')) : {};
        writeJsonAtomic0600(
          config.receiptFile,
          buildPersistedReceipt(prevRec, {}, nextState, {
            lastVerifiedAt: verifiedAtIso,
            healthStatus: postHealthStatus,
            checks: verifiedChecks,
            metrics: postMetrics ?? undefined,
            blockedReason: null,
            lastResumeGeneration: state.lastResumeGeneration ?? 0,
          }),
        );
      }
      const postReport = buildFleetReport({
        installationId,
        customer,
        stage,
        solution: nextState.solution,
        solutionVersion: nextState.solutionVersion,
        archiveDigest: nextState.archiveDigest,
        ociImage: nextState.ociImage ?? undefined,
        foundryVersion: nextState.foundryVersion,
        ontologyRelease: nextState.ontologyRelease,
        projectionFingerprint: nextState.projectionFingerprint,
        overlayDigest: nextState.overlayDigest ?? undefined,
        overlayConfigDigest: nextState.overlayConfigDigest ?? undefined,
        configDigest: nextState.configDigest ?? undefined,
        secretDigests: nextState.secretDigests ?? undefined,
        entities: nextState.entities ?? undefined,
        components: nextState.components ?? undefined,
        active_candidate_digest: nextState.active_candidate_digest ?? null,
        active_proposal_id: nextState.active_proposal_id ?? null,
        active_eval_run_id: nextState.active_eval_run_id ?? null,
        evolve_provenance: nextState.evolve_provenance ?? null,
        healthStatus: postHealthStatus,
        checks: verifiedChecks,
        metrics: postMetrics ?? undefined,
        blockedReason: null,
        reportedAt: postTime.toISOString(),
        lastVerifiedAt: verifiedAtIso,
        privateKeyPem,
        keyId,
      });
      const postRes = await spokeFetch(`${baseUrl}/spoke/v1/heartbeat`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(postReport),
      });
      const postBody = await postRes.json();
      if (!postRes.ok) {
        throw new Error(`Post-config heartbeat failed (${postRes.status}): ${postBody.error ?? 'unknown'}`);
      }
      if (isPlainObject(postBody.directive)) {
        persistDesiredStateCache(config, {
          installationId, directive: postBody.directive, hbBody: postBody, cachedAt: postReport.reportedAt,
        });
      }
      return {
        action: 'applied_config',
        entityId: primaryEntityId,
        configDigest: nextConfigDigest,
        effectiveConfigDigest: primaryResult?.effectiveConfigDigest ?? null,
        secretDigests: nextSecretDigests,
        entities: nextState.entities,
        directive,
        postReport,
        hubResponse: postBody,
      };
    } catch (cfgErr) {
      const failTime = advanceClock(now().getTime());
      const failBlockedReason = truncateChars(`config_apply_failed: ${cfgErr.message}`, 480);
      const failChecks = {
        ...(isPlainObject(cfgErr.probeChecks) ? cfgErr.probeChecks : effectiveChecks),
        configApplyError: {
          entityId: primaryEntityId,
          error: truncateChars(cfgErr.message, 240),
        },
      };
      const failMetrics = cfgErr.probeMetrics ?? effectiveMetrics;
      if (config.receiptFile && existsSync(config.receiptFile)) {
        try {
          const prevRec = JSON.parse(readFileSync(config.receiptFile, 'utf8'));
          writeJsonAtomic0600(
            config.receiptFile,
            buildPersistedReceipt(prevRec, {}, state, {
              lastVerifiedAt: effectiveLastVerifiedAt ?? null,
              healthStatus: 'unhealthy',
              checks: failChecks,
              metrics: failMetrics ?? undefined,
              blockedReason: failBlockedReason,
              lastResumeGeneration: state.lastResumeGeneration ?? 0,
            }),
          );
        } catch {
          // Non-fatal
        }
      }
      try {
        const failReport = buildFleetReport({
          installationId,
          customer,
          stage,
          solution: state.solution,
          solutionVersion: state.solutionVersion,
          archiveDigest: state.archiveDigest,
          ociImage: state.ociImage ?? undefined,
          foundryVersion: state.foundryVersion,
          ontologyRelease: state.ontologyRelease,
          projectionFingerprint: state.projectionFingerprint,
          overlayDigest: state.overlayDigest ?? undefined,
          overlayConfigDigest: state.overlayConfigDigest ?? undefined,
          configDigest: state.configDigest ?? undefined,
          secretDigests: state.secretDigests ?? undefined,
          entities: state.entities ?? undefined,
          components: state.components ?? undefined,
          active_candidate_digest: state.active_candidate_digest ?? null,
          active_proposal_id: state.active_proposal_id ?? null,
          active_eval_run_id: state.active_eval_run_id ?? null,
          evolve_provenance: state.evolve_provenance ?? null,
          healthStatus: 'unhealthy',
          checks: withResumeGenerationCheck(failChecks, failBlockedReason, state.lastResumeGeneration ?? 0),
          metrics: failMetrics ?? undefined,
          blockedReason: failBlockedReason,
          reportedAt: failTime.toISOString(),
          lastVerifiedAt: effectiveLastVerifiedAt ?? null,
          privateKeyPem,
          keyId,
        });
        await spokeFetch(`${baseUrl}/spoke/v1/heartbeat`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(failReport),
        }).catch(() => {});
      } catch {
        // Ignore report construction failure so original config error surfaces.
      }
      throw cfgErr;
    }
  }

  const isRollbackDirective = directive.action === 'rollback';
  if (directive.action !== 'apply' && directive.action !== 'apply_plan' && !isRollbackDirective) {
    return { action: directive.action ?? 'noop', reason: directive.reason ?? 'none', report: initialReport, directive };
  }

  // Irreversible recall rollback guard: NEVER bypass irreversible_migration_blocked just because
  // `isRollbackDirective` is true when the running release's migration is marked `reversible: false`,
  // unless an explicit operator force override is passed.
  const allowIrreversibleRollback = Boolean(
    directive.forceIrreversibleRollback === true ||
    directive.allowIrreversibleRollback === true ||
    configAllowIrreversibleRollback === true,
  );
  // On recall rollback, Hub sets `directive.reversible` from the currently running recalled release
  // (`actualRel.migration.reversible`), while `releaseSignature` signs the fallback target (`safeTarget`).
  // Only fall back to `releaseSignature.migration.reversible === false` when `directive.reversible` is omitted.
  const directiveIrreversible = directive.reversible !== undefined && directive.reversible !== null
    ? directive.reversible === false
    : directive.releaseSignature?.migration?.reversible === false;
  if (isRollbackDirective && directiveIrreversible && !allowIrreversibleRollback) {
    const irrevProduct = directive.product ?? directive.solution ?? state.solution ?? 'solution';
    const irrevBlocked = truncateChars(
      `irreversible_migration_blocked: refusing recall rollback for irreversible migration (${irrevProduct}); manual/forward remediation or explicit force override required`,
      480,
    );
    const irrevChecks = {
      ...effectiveChecks,
      rollback: {
        enabled: false,
        status: 'irreversible_rollback_refused',
        irreversibleProducts: [irrevProduct],
        reason: 'irreversible_migration_requires_manual_remediation',
      },
    };
    if (config.receiptFile && existsSync(config.receiptFile)) {
      try {
        const prevRec = JSON.parse(readFileSync(config.receiptFile, 'utf8'));
        writeJsonAtomic0600(config.receiptFile, {
          ...prevRec,
          health: {
            ...(isPlainObject(prevRec.health) ? prevRec.health : {}),
            status: 'unhealthy',
            lastVerifiedAt: effectiveLastVerifiedAt ?? null,
            checks: irrevChecks,
          },
          blockedReason: irrevBlocked,
          lastResumeGeneration: state.lastResumeGeneration ?? 0,
        });
      } catch {
        // Ignore receipt persistence failure during irreversible rollback refusal
      }
    }
    const irrevTime = advanceClock(now().getTime());
    const irrevReport = buildFleetReport({
      installationId,
      customer,
      stage,
      solution: state.solution,
      solutionVersion: state.solutionVersion,
      archiveDigest: state.archiveDigest,
      ociImage: state.ociImage ?? undefined,
      foundryVersion: state.foundryVersion,
      ontologyRelease: state.ontologyRelease,
      projectionFingerprint: state.projectionFingerprint,
      overlayDigest: state.overlayDigest ?? undefined,
      overlayConfigDigest: state.overlayConfigDigest ?? undefined,
      configDigest: state.configDigest ?? undefined,
      secretDigests: state.secretDigests ?? undefined,
      entities: state.entities ?? undefined,
      components: state.components ?? undefined,
      active_candidate_digest: state.active_candidate_digest ?? null,
      active_proposal_id: state.active_proposal_id ?? null,
      active_eval_run_id: state.active_eval_run_id ?? null,
      evolve_provenance: state.evolve_provenance ?? null,
      healthStatus: 'unhealthy',
      checks: withResumeGenerationCheck(irrevChecks, irrevBlocked, state.lastResumeGeneration ?? 0),
      metrics: effectiveMetrics ?? undefined,
      blockedReason: irrevBlocked,
      reportedAt: irrevTime.toISOString(),
      lastVerifiedAt: effectiveLastVerifiedAt ?? null,
      privateKeyPem,
      keyId,
    });
    await spokeFetch(`${baseUrl}/spoke/v1/heartbeat`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(irrevReport),
    }).catch(() => {});
    return {
      action: 'blocked',
      reason: 'irreversible_migration_blocked',
      archiveDigest: directive.archiveDigest ?? null,
      report: irrevReport,
      directive,
    };
  }

  // Spoke-side circuit breaker: never blindly re-execute the exact target digest that already failed/rolled back.
  if (!isRollbackDirective && state.failedTargetDigest && directive.archiveDigest && state.failedTargetDigest === directive.archiveDigest) {
    const cbBlocked = truncateChars(
      `circuit_breaker: refusing to retry failed target digest ${directive.archiveDigest}`,
      480,
    );
    let cbReport = initialReport;
    if (effectiveBlockedReason !== cbBlocked) {
      const cbTime = advanceClock(now().getTime());
      cbReport = buildFleetReport({
        installationId,
        customer,
        stage,
        solution: state.solution,
        solutionVersion: state.solutionVersion,
        archiveDigest: state.archiveDigest,
        ociImage: state.ociImage ?? undefined,
        foundryVersion: state.foundryVersion,
        ontologyRelease: state.ontologyRelease,
        projectionFingerprint: state.projectionFingerprint,
        overlayDigest: state.overlayDigest ?? undefined,
        overlayConfigDigest: state.overlayConfigDigest ?? undefined,
        configDigest: state.configDigest ?? undefined,
        secretDigests: state.secretDigests ?? undefined,
        entities: state.entities ?? undefined,
        components: state.components ?? undefined,
        active_candidate_digest: state.active_candidate_digest ?? null,
        active_proposal_id: state.active_proposal_id ?? null,
        active_eval_run_id: state.active_eval_run_id ?? null,
        evolve_provenance: state.evolve_provenance ?? null,
        healthStatus: effectiveHealthStatus,
        checks: withResumeGenerationCheck({
          ...effectiveChecks,
          circuitBreaker: { failedTargetDigest: state.failedTargetDigest },
        }, cbBlocked, state.lastResumeGeneration ?? 0),
        metrics: effectiveMetrics ?? undefined,
        blockedReason: cbBlocked,
        reportedAt: cbTime.toISOString(),
        lastVerifiedAt: effectiveLastVerifiedAt ?? null,
        privateKeyPem,
        keyId,
      });
      await spokeFetch(`${baseUrl}/spoke/v1/heartbeat`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(cbReport),
      }).catch(() => {});
    }
    return {
      action: 'blocked',
      reason: 'circuit_breaker_failed_target_digest',
      archiveDigest: directive.archiveDigest,
      report: cbReport,
      directive,
    };
  }

  if (!adapter || !isAbsolute(adapter)) {
    throw new Error('Spoke apply requires an absolute path to rollout adapter');
  }

  const singleKind = directive.kind ?? 'solution';
  const isHotSmallPackage = (directive.action === 'apply' || isRollbackDirective) && isHotSmallPackageKind(singleKind);
  if (directive.action === 'apply_plan') {
    if (!Array.isArray(directive.steps)) {
      throw new Error('apply_plan directive missing steps array');
    }
    if (directive.steps.length === 0) {
      throw new Error('apply_plan directive has empty steps array');
    }
  }
  const steps = directive.action === 'apply_plan'
    ? directive.steps
    : [{
      order: 1,
      product: directive.product ?? directive.solution,
      kind: singleKind,
      toVersion: directive.productVersion ?? directive.solutionVersion,
      archiveDigest: directive.archiveDigest,
      artifactPath: directive.artifactPath ?? null,
      ociImage: directive.ociImage ?? null,
      sealed: Boolean(directive.sealed),
      plaintextSha256: validSha256(directive.plaintextSha256),
      migrationMode: directive.migrationMode ?? spokeDefaultMigrationMode(singleKind),
      reversible: directive.reversible,
      isRollback: isRollbackDirective,
      preferVerifiedCache: isRollbackDirective,
      evolve_provenance: directive.evolve_provenance ?? null,
      releaseSignature: directive.releaseSignature ?? null,
    }];

  const adapterTimeoutMs = resolveAdapterTimeoutMs(config);

  const defaultKeepaliveMs = Math.max(100, Math.min(15000, Math.floor((Number(config.intervalMs) || 30000) / 2)));
  const keepaliveMs = Number(config.heartbeatKeepaliveMs) > 0
    ? Number(config.heartbeatKeepaliveMs)
    : defaultKeepaliveMs;

  const stopKeepalive = startRolloutKeepalive({
    baseUrl,
    keepaliveMs,
    advanceClock,
    now,
    reportTemplate: {
      installationId,
      customer,
      stage,
      solution: state.solution,
      solutionVersion: state.solutionVersion,
      archiveDigest: state.archiveDigest,
      ociImage: state.ociImage ?? undefined,
      foundryVersion: state.foundryVersion,
      ontologyRelease: state.ontologyRelease,
      projectionFingerprint: state.projectionFingerprint,
      overlayDigest: state.overlayDigest ?? undefined,
      overlayConfigDigest: state.overlayConfigDigest ?? undefined,
      configDigest: state.configDigest ?? undefined,
      secretDigests: state.secretDigests ?? undefined,
      entities: state.entities ?? undefined,
      components: state.components ?? undefined,
      active_candidate_digest: state.active_candidate_digest ?? null,
      active_proposal_id: state.active_proposal_id ?? null,
      active_eval_run_id: state.active_eval_run_id ?? null,
      evolve_provenance: state.evolve_provenance ?? null,
      healthStatus: effectiveHealthStatus,
      checks: withResumeGenerationCheck({
        ...effectiveChecks,
        _rolloutInProgress: {
          action: directive.action,
          targetDigest: directive.archiveDigest,
        },
      }, effectiveBlockedReason, state.lastResumeGeneration ?? 0),
      metrics: effectiveMetrics ?? undefined,
      blockedReason: effectiveBlockedReason,
      lastVerifiedAt: effectiveLastVerifiedAt,
      privateKeyPem,
      keyId,
    },
  });

  const workDir = mkdtempSync(join(tmpdir(), 'mdn-apollo-spoke-'));
  try {
    // Stage and verify ALL step archives (or signed OCI digests) BEFORE mutating anything on the host.
    const stagedSteps = [];
    try {
      for (const step of steps) {
        const stepKind = step.kind ?? 'solution';
        const rawStepProv = extractEvolveProvenance(step);
        const sigProv = validateEvolveProvenance(step.releaseSignature?.evolve_provenance ?? null);
        const normalizedStep = {
          ...step,
          kind: stepKind,
          migrationMode: step.migrationMode ?? spokeDefaultMigrationMode(stepKind),
          ociImage: step.ociImage ?? step.releaseSignature?.ociImage ?? null,
          evolve_provenance: rawStepProv ?? sigProv ?? null,
        };
        const staged = await pullAndVerifyArtifact({
          baseUrl,
          installationId,
          step: {
            ...normalizedStep,
            evolve_provenance: rawStepProv,
          },
          archiveDigest: normalizedStep.archiveDigest,
          artifactPath: normalizedStep.artifactPath,
          ociImage: normalizedStep.ociImage,
          sealed: Boolean(normalizedStep.sealed),
          plaintextSha256: validSha256(normalizedStep.plaintextSha256),
          releaseSignature: normalizedStep.releaseSignature,
          privateKeyPem,
          publisherPublicKeys,
          requirePublisherSignature,
          decryptionPrivateKeyPem,
          decryptionKek,
          decryptionRecipientId,
          expectedCustomer: customer,
          expectedProduct: normalizedStep.product,
          returnMeta: true,
          workDir,
          archiveCacheDir,
          now,
        });
        stagedSteps.push({
          ...normalizedStep,
          archivePath: staged.archivePath,
          adapterDigest: staged.adapterDigest ?? normalizedStep.archiveDigest,
          plaintextSha256: staged.plaintextSha256 ?? null,
          sealed: Boolean(staged.sealed),
        });
      }
    } catch (pullErr) {
      await stopKeepalive();
      const pullBlockedReason = truncateChars(`artifact_pull_failed: ${pullErr.message}`, 480);
      const pullFailTime = advanceClock(now().getTime());
      try {
        const pullFailReport = buildFleetReport({
          installationId,
          customer,
          stage,
          solution: state.solution,
          solutionVersion: state.solutionVersion,
          archiveDigest: state.archiveDigest,
          ociImage: state.ociImage ?? undefined,
          foundryVersion: state.foundryVersion,
          ontologyRelease: state.ontologyRelease,
          projectionFingerprint: state.projectionFingerprint,
          overlayDigest: state.overlayDigest ?? undefined,
          overlayConfigDigest: state.overlayConfigDigest ?? undefined,
          configDigest: state.configDigest ?? undefined,
          secretDigests: state.secretDigests ?? undefined,
          entities: state.entities ?? undefined,
          components: state.components ?? undefined,
          active_candidate_digest: state.active_candidate_digest ?? null,
          active_proposal_id: state.active_proposal_id ?? null,
          active_eval_run_id: state.active_eval_run_id ?? null,
          evolve_provenance: state.evolve_provenance ?? null,
          healthStatus: effectiveHealthStatus,
          checks: withResumeGenerationCheck({
            ...effectiveChecks,
            pullError: {
              targetDigest: directive.archiveDigest ?? null,
              error: truncateChars(pullErr.message, 240),
            },
          }, pullBlockedReason, state.lastResumeGeneration ?? 0),
          metrics: effectiveMetrics ?? undefined,
          blockedReason: pullBlockedReason,
          reportedAt: pullFailTime.toISOString(),
          lastVerifiedAt: effectiveLastVerifiedAt ?? null,
          privateKeyPem,
          keyId,
        });
        await spokeFetch(`${baseUrl}/spoke/v1/heartbeat`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(pullFailReport),
        }).catch(() => {});
      } catch {
        // Ignore report construction failure so original pull error surfaces
      }
      throw pullErr;
    }

    let initialReceipt = null;
    if (config.receiptFile && existsSync(config.receiptFile)) {
      try {
        const parsedReceipt = JSON.parse(readFileSync(config.receiptFile, 'utf8'));
        if (isPlainObject(parsedReceipt)) {
          initialReceipt = parsedReceipt;
        }
      } catch {
        initialReceipt = null;
      }
    }
    const hadInitialComponentsMap = isPlainObject(state.components);
    const updatedComponents = hadInitialComponentsMap ? cloneJson(state.components) : {};
    const touchedSteps = [];
    const appliedReceipts = [];
    let finalReceipt = null;
    let liveMain = null;
    let liveOverlay = null;
    let allStepsApplied = false;
    let foundryRecovery = null;
    let interruptedPreparedSignature;
    let appliedState = null;
    let postReport;

    const configDir = resolveConfigDir(config);
    const secretsDir = resolveSecretsDir(config);
    const directiveEntitySpecs = scopeDirectiveEntitySpecs(
      directive,
      extractDirectiveEntitySpecs(directive, state),
      stagedSteps,
    );
    const materializedEntitiesMap = isPlainObject(state.entities) ? cloneJson(state.entities) : {};
    const materializedEntityIds = [];
    let materializedConfigDigest = state.configDigest ?? null;
    let materializedSecretDigests = state.secretDigests ? cloneJson(state.secretDigests) : null;
    const resolvePath = nonEmptyString(directive.secretsResolvePath) ?? '/spoke/v1/secrets/resolve';
    const primaryDirectiveEntityId = nonEmptyString(directive.entityId)
      ?? nonEmptyString(directive.product)
      ?? nonEmptyString(directive.solution)
      ?? state.solution
      ?? null;

    const checkpointReceipt = (componentsMap, currentLiveMain, currentLiveOverlay, lastReceipt, blockedReason) => {
      if (!config.receiptFile) return;
      try {
        const activeSol = currentLiveMain?.solution ?? state.solution;
        const activeVer = currentLiveMain?.version ?? state.solutionVersion;
        const activeDigest = currentLiveMain?.archiveDigest ?? state.archiveDigest ?? null;
        const activePlaintextSha256 = currentLiveMain
          ? (currentLiveMain.plaintextSha256 ?? null)
          : (state.plaintextSha256 ?? null);
        const activeOci = currentLiveMain
          ? (currentLiveMain.ociImage ?? null)
          : (state.ociImage ?? null);
        const instObj = isPlainObject(currentLiveMain?.receipt?.installation)
          ? currentLiveMain.receipt.installation
          : (isPlainObject(lastReceipt?.installation) ? lastReceipt.installation : {});
        const activeFoundry = componentsMap?.['mdn-foundry']?.version
          ?? instObj?.foundry?.version
          ?? state.foundryVersion
          ?? null;
        const activeComponentsObj = (Object.keys(componentsMap).length > 0 || hadInitialComponentsMap)
          ? componentsMap
          : null;
        const cpMainMutated = Boolean(currentLiveMain);
        const cpOntologyRelease = extractReceiptOntologyRelease(instObj) ?? state.ontologyRelease ?? null;
        const cpDefinitionDigest = extractReceiptDefinitionDigest(instObj)
          ?? (cpMainMutated ? null : (state.definitionDigest ?? null));
        const cpImplementationDigest = extractReceiptImplementationDigest(instObj)
          ?? (cpMainMutated ? null : (state.implementationDigest ?? null));
        const cpFoundryEngineDigest = extractReceiptEngineCoreDigest(instObj) ?? state.foundryEngineDigest ?? null;
        const cpFoundryCandidateDigest = extractReceiptCandidateBundleDigest(instObj)
          ?? (cpMainMutated ? (currentLiveMain?.active_candidate_digest ?? null) : (state.foundryCandidateDigest ?? state.active_candidate_digest ?? null));
        const cpDomains = mergeReceiptDomains({
          config,
          priorDomains: state.domains,
          inst: instObj,
          isMainMutation: cpMainMutated,
          primaryOntology: nonEmptyString(instObj?.alignment?.ontology ?? instObj?.ontology) ?? state.primaryOntology ?? null,
          resolvedPrimaryPins: {
            foundryVersion: typeof activeFoundry === 'string' && activeFoundry.trim()
              ? activeFoundry.trim().split('+')[0]
              : null,
            ontologyRelease: cpOntologyRelease,
            definitionDigest: cpDefinitionDigest,
            implementationDigest: cpImplementationDigest,
            engineCoreDigest: cpFoundryEngineDigest,
            activeCandidateDigest: cpFoundryCandidateDigest,
          },
        });
        const checkpointState = {
          solution: activeSol,
          solutionVersion: activeVer,
          archiveDigest: activeDigest,
          plaintextSha256: activePlaintextSha256,
          ociImage: activeOci,
          foundryVersion: activeFoundry,
          foundryEngineDigest: cpFoundryEngineDigest,
          ontologyRelease: cpOntologyRelease,
          definitionDigest: cpDefinitionDigest,
          implementationDigest: cpImplementationDigest,
          foundryCandidateDigest: cpFoundryCandidateDigest,
          domains: cpDomains,
          projectionFingerprint: instObj?.projection ?? state.projectionFingerprint ?? null,
          overlayDigest: currentLiveOverlay?.digest ?? state.overlayDigest ?? null,
          overlayConfigDigest: currentLiveOverlay?.configDigest ?? state.overlayConfigDigest ?? null,
          configDigest: materializedConfigDigest,
          secretDigests: materializedSecretDigests,
          entities: Object.keys(materializedEntitiesMap).length > 0 ? materializedEntitiesMap : null,
          active_candidate_digest: currentLiveMain
            ? (currentLiveMain.active_candidate_digest ?? null)
            : (currentLiveOverlay?.active_candidate_digest ?? state.active_candidate_digest ?? null),
          active_proposal_id: currentLiveMain
            ? (currentLiveMain.active_proposal_id ?? null)
            : (currentLiveOverlay?.active_proposal_id ?? state.active_proposal_id ?? null),
          active_eval_run_id: currentLiveMain
            ? (currentLiveMain.active_eval_run_id ?? null)
            : (currentLiveOverlay?.active_eval_run_id ?? state.active_eval_run_id ?? null),
          evolve_provenance: currentLiveMain
            ? (currentLiveMain.evolve_provenance ?? null)
            : (currentLiveOverlay?.evolve_provenance ?? state.evolve_provenance ?? null),
          components: activeComponentsObj,
          lastResumeGeneration: state.lastResumeGeneration ?? 0,
        };
        writeJsonAtomic0600(
          config.receiptFile,
          buildPersistedReceipt(initialReceipt ?? {}, instObj, checkpointState, {
            lastVerifiedAt: effectiveLastVerifiedAt ?? null,
            healthStatus: 'unhealthy',
            checks: undefined,
            blockedReason,
            lastResumeGeneration: state.lastResumeGeneration ?? 0,
          }),
        );
      } catch {
        // Ignore checkpoint write failures during step transitions.
      }
    };

    try {
      // Materialize any entity configs/secrets attached to the apply/apply_plan directive before invoking the adapter.
      for (const entSpec of directiveEntitySpecs) {
        const hasEntConfig = entSpec.configOverrides !== undefined && entSpec.configOverrides !== null;
        const hasEntSecrets = Boolean(
          (Array.isArray(entSpec.secretRefs) && entSpec.secretRefs.length > 0) ||
          sanitizeSecretDigestsMap(entSpec.secretDigests),
        );
        if (!hasEntConfig && !hasEntSecrets) continue;
        const resEnt = await resolveAndMaterializeEntityConfigAndSecrets({
          baseUrl,
          installationId,
          entity: entSpec,
          secretsResolvePath: resolvePath,
          privateKeyPem,
          decryptionPrivateKeyPem,
          decryptionKek,
          decryptionRecipientId,
          configDir,
          secretsDir,
          now,
        });
        const prevEnt = isPlainObject(materializedEntitiesMap[resEnt.entityId]) ? materializedEntitiesMap[resEnt.entityId] : {};
        // Do NOT claim desired archiveDigest as installed before the adapter applies the binary.
        const preAdapterEnt = {
          ...prevEnt,
          ...(resEnt.product ? { product: resEnt.product } : {}),
          ...(resEnt.kind ? { kind: resEnt.kind } : {}),
          ...(resEnt.configDigest ? { configDigest: resEnt.configDigest } : {}),
          ...(resEnt.secretDigests ? { secretDigests: resEnt.secretDigests } : {}),
          ...(resEnt.effectiveConfigDigest ? { effectiveConfigDigest: resEnt.effectiveConfigDigest } : {}),
          status: 'converged',
        };
        if (!validSha256(prevEnt.archiveDigest)) {
          delete preAdapterEnt.archiveDigest;
        }
        materializedEntitiesMap[resEnt.entityId] = preAdapterEnt;
        materializedEntityIds.push(resEnt.entityId);
        if (resEnt.entityId === primaryDirectiveEntityId || materializedConfigDigest === null) {
          if (resEnt.configDigest) materializedConfigDigest = resEnt.configDigest;
          if (resEnt.secretDigests) materializedSecretDigests = resEnt.secretDigests;
        }
      }

      for (const step of stagedSteps) {
        const stepKind = step.kind ?? 'solution';
        const mutatesMain = stepMutatesMainSolution(step, directive, state, isHotSmallPackage);
        const mutatesOverlay = isHotSmallPackageKind(stepKind);
        const hadPriorComponent = Object.prototype.hasOwnProperty.call(updatedComponents, step.product);
        const priorComponent = hadPriorComponent ? cloneJson(updatedComponents[step.product]) : null;
        const priorCompDigest = isPlainObject(priorComponent)
          ? validSha256(priorComponent.archiveDigest ?? priorComponent.digest)
          : null;
        const stateOverlayDigest = validSha256(state.overlayDigest);
        const stateOverlayOwnedByOther = Boolean(
          stateOverlayDigest && Object.entries(updatedComponents).some(
            ([prod, comp]) => prod !== step.product
              && isPlainObject(comp)
              && validSha256(comp.archiveDigest ?? comp.digest) === stateOverlayDigest,
          ),
        );
        const priorArchiveDigest = mutatesMain
          ? (priorCompDigest ?? validSha256(state.archiveDigest))
          : (priorCompDigest ?? (mutatesOverlay && !stateOverlayOwnedByOther ? stateOverlayDigest : null));
        const priorVersion = (isPlainObject(priorComponent) && typeof priorComponent.version === 'string'
          ? priorComponent.version
          : null)
          ?? (mutatesMain ? state.solutionVersion : null)
          ?? (step.product === 'mdn-foundry' ? state.foundryVersion : null);
        const priorKind = (isPlainObject(priorComponent) && typeof priorComponent.kind === 'string'
          ? priorComponent.kind
          : null)
          ?? stepKind;
        const priorCompOci = isPlainObject(priorComponent)
          && typeof priorComponent.ociImage === 'string'
          && ociImageRegex.test(priorComponent.ociImage)
          ? priorComponent.ociImage
          : null;
        const stateOci = typeof state.ociImage === 'string' && ociImageRegex.test(state.ociImage)
          ? state.ociImage
          : null;
        const priorOciImage = priorCompOci ?? (mutatesMain ? stateOci : null);

        const sigMig = isPlainObject(step.releaseSignature?.migration) ? step.releaseSignature.migration : null;
        const stepReversible = (step.reversible === false || sigMig?.reversible === false) ? false : true;
        const priorCompProv = isPlainObject(priorComponent?.evolve_provenance) ? cloneJson(priorComponent.evolve_provenance) : null;
        const priorEvolveProvenance = priorCompProv
          ?? (mutatesMain ? (state.evolve_provenance ? cloneJson(state.evolve_provenance) : null) : null);
        const priorActiveCandidateDigest = (isPlainObject(priorComponent) && validSha256(priorComponent.active_candidate_digest))
          ?? priorEvolveProvenance?.candidate_digest
          ?? (mutatesMain ? (state.active_candidate_digest ?? null) : null);
        const priorActiveProposalId = (isPlainObject(priorComponent) && typeof priorComponent.active_proposal_id === 'string'
          ? priorComponent.active_proposal_id
          : null)
          ?? priorEvolveProvenance?.proposal_id
          ?? (mutatesMain ? (state.active_proposal_id ?? null) : null);
        const priorActiveEvalRunId = (isPlainObject(priorComponent) && typeof priorComponent.active_eval_run_id === 'string'
          ? priorComponent.active_eval_run_id
          : null)
          ?? priorEvolveProvenance?.eval_run_id
          ?? (mutatesMain ? (state.active_eval_run_id ?? null) : null);

        const stepRecord = {
          order: step.order,
          product: step.product,
          kind: stepKind,
          toVersion: step.toVersion,
          archiveDigest: step.archiveDigest,
          ociImage: step.ociImage ?? null,
          evolve_provenance: step.evolve_provenance ?? null,
          reversible: stepReversible,
          mutatesMain,
          mutatesOverlay,
          hadPriorComponent,
          priorComponent,
          priorArchiveDigest,
          priorOciImage,
          priorVersion,
          priorKind,
          priorEvolveProvenance,
          priorActiveCandidateDigest,
          priorActiveProposalId,
          priorActiveEvalRunId,
          applied: false,
          reverted: false,
          receipt: null,
        };
        touchedSteps.push(stepRecord);

        const stepAdapterDigest = step.adapterDigest ?? step.archiveDigest;
        const stepEntityId = nonEmptyString(step.entityId) ?? nonEmptyString(step.product) ?? primaryDirectiveEntityId;
        const stepEntityConfigDigest = (stepEntityId && materializedEntitiesMap[stepEntityId]?.configDigest)
          ?? materializedConfigDigest
          ?? null;
        const out = await runAdapterAsync(
          adapter,
          ['apply', target, stepAdapterDigest, step.archivePath],
          buildAdapterEnv({
            migrationMode: step.migrationMode ?? spokeDefaultMigrationMode(stepKind),
            productName: step.product,
            productVersion: step.toVersion,
            productKind: stepKind,
            ociImage: step.ociImage,
            evolveProvenance: step.evolve_provenance ?? null,
            isRollback: isRollbackDirective,
            configDir,
            secretsDir,
            entityId: stepEntityId,
            configDigest: stepEntityConfigDigest,
          }),
          adapterTimeoutMs,
        );
        const receipt = JSON.parse(out);
        if (receipt.target !== target || (receipt.digest !== stepAdapterDigest && receipt.digest !== step.archiveDigest)) {
          throw new Error(`Local adapter receipt mismatch on step ${step.product}@${step.toVersion}`);
        }
        if (stepKind === 'solution' && receipt.protocol === 'mdn-company-rollout-v1' && receipt.status !== 'verified') {
          if (!isFoundryRecoveryReceipt(receipt, stepKind)) {
            throw new Error('MDNCompany adapter did not return a terminal rollout receipt');
          }
          foundryRecovery = receipt;
          if (!isRollbackDirective && receipt.reason === 'FOUNDRY_RECOVERY_NOT_VERIFIED' &&
              step.archiveDigest === directive.archiveDigest && publisherPublicKeys && step.releaseSignature) {
            interruptedPreparedSignature = recoveryFingerprint(step.releaseSignature);
          }
          if (receipt.status !== 'recovery_blocked' || !validSha256(receipt.installation?.release)) {
            throw new Error(receipt.reason || 'Foundry recovery requires operator action');
          }
        }
        const liveStepCandidateDigest = receipt?.installation?.active_candidate_digest
          ?? receipt?.installation?.evolve_provenance?.candidate_digest
          ?? null;
        if (
          step.evolve_provenance &&
          liveStepCandidateDigest &&
          liveStepCandidateDigest !== step.evolve_provenance.candidate_digest
        ) {
          throw new Error(
            `Adapter live readback active_candidate_digest (${liveStepCandidateDigest}) does not match expected candidate_digest (${step.evolve_provenance.candidate_digest}) on step ${step.product}@${step.toVersion}`,
          );
        }
        const resolvedStepProv = receipt?.installation?.evolve_provenance
          ? validateEvolveProvenance(receipt.installation.evolve_provenance)
          : (step.evolve_provenance ?? null);
        const resolvedStepCandidateDigest = liveStepCandidateDigest
          ?? resolvedStepProv?.candidate_digest
          ?? null;
        const resolvedStepProposalId = receipt?.installation?.active_proposal_id
          ?? resolvedStepProv?.proposal_id
          ?? null;
        const resolvedStepEvalRunId = receipt?.installation?.active_eval_run_id
          ?? resolvedStepProv?.eval_run_id
          ?? null;
        stepRecord.applied = true;
        stepRecord.receipt = receipt;
        stepRecord.resolvedActiveCandidateDigest = resolvedStepCandidateDigest;
        stepRecord.resolvedActiveProposalId = resolvedStepProposalId;
        stepRecord.resolvedActiveEvalRunId = resolvedStepEvalRunId;
        stepRecord.resolvedEvolveProvenance = resolvedStepProv;
        const stepResolvedOci = step.ociImage ?? receipt?.installation?.ociImage ?? null;
        updatedComponents[step.product] = {
          version: step.toVersion,
          archiveDigest: step.archiveDigest,
          kind: stepKind,
          ...(stepResolvedOci ? { ociImage: stepResolvedOci } : {}),
          ...(resolvedStepCandidateDigest ? { active_candidate_digest: resolvedStepCandidateDigest } : {}),
          ...(resolvedStepProposalId ? { active_proposal_id: resolvedStepProposalId } : {}),
          ...(resolvedStepEvalRunId ? { active_eval_run_id: resolvedStepEvalRunId } : {}),
          ...(resolvedStepProv ? { evolve_provenance: resolvedStepProv } : {}),
        };
        mergeComponentsFromReceipt(updatedComponents, receipt);
        if (mutatesMain) {
          liveMain = {
            solution: directive.solution ?? state.solution,
            version: step.toVersion,
            archiveDigest: step.archiveDigest,
            plaintextSha256: step.plaintextSha256 ?? null,
            ociImage: stepResolvedOci ?? null,
            active_candidate_digest: resolvedStepCandidateDigest,
            active_proposal_id: resolvedStepProposalId,
            active_eval_run_id: resolvedStepEvalRunId,
            evolve_provenance: resolvedStepProv,
            receipt,
          };
        }
        if (mutatesOverlay) {
          liveOverlay = {
            digest: extractHotPackageDigest(receipt?.installation, stepKind) ?? step.archiveDigest,
            configDigest: nonEmptyString(receipt?.installation?.overlayConfigDigest)
              ?? liveOverlay?.configDigest
              ?? state.overlayConfigDigest
              ?? null,
            active_candidate_digest: resolvedStepCandidateDigest,
            active_proposal_id: resolvedStepProposalId,
            active_eval_run_id: resolvedStepEvalRunId,
            evolve_provenance: resolvedStepProv,
            receipt,
          };
        }
        appliedReceipts.push({ product: step.product, version: step.toVersion, receipt });
        finalReceipt = receipt;

        // Atomically checkpoint receiptFile after every completed apply step so a mid-plan
        // SIGKILL never leaves a stale pre-plan healthy receipt contradicting live disk state.
        checkpointReceipt(updatedComponents, liveMain, liveOverlay, receipt, 'rollout_in_progress');
        if (foundryRecovery) throw new Error(receipt.reason || 'Foundry rejected automatic recovery');
      }

      const reportedArchiveDigest = isHotSmallPackage
        ? (state.archiveDigest ?? finalReceipt?.installation?.digest ?? directive.archiveDigest)
        : directive.archiveDigest;
      const reportedPlaintextSha256 = liveMain
        ? (liveMain.plaintextSha256 ?? null)
        : (state.plaintextSha256 ?? null);
      const reportedSolutionVersion = isHotSmallPackage
        ? (state.solutionVersion ?? directive.solutionVersion)
        : directive.solutionVersion;
      const reportedOciImage = liveMain
        ? (liveMain.ociImage ?? null)
        : (finalReceipt?.installation?.ociImage ?? state.ociImage ?? null);
      const reportedOverlayDigest = liveOverlay?.digest
        ?? resolvePreservedHotPackageDigest(finalReceipt?.installation, state.overlayDigest)
        ?? (isHotSmallPackage ? directive.archiveDigest : state.overlayDigest ?? null);
      const reportedOverlayConfigDigest = liveOverlay?.configDigest
        ?? nonEmptyString(finalReceipt?.installation?.overlayConfigDigest)
        ?? state.overlayConfigDigest ?? null;
      const mergedComponents = cloneJson(updatedComponents);
      mergeComponentsFromReceipt(mergedComponents, finalReceipt);
      const postOntologyRelease = finalReceipt?.installation?.release ?? state.ontologyRelease ?? null;
      const postProjection = finalReceipt?.installation?.projection ?? state.projectionFingerprint ?? null;
      const postFoundryVersion = mergedComponents['mdn-foundry']?.version
        ?? finalReceipt?.installation?.foundry?.version
        ?? state.foundryVersion
        ?? null;
      const reportedActiveCandidateDigest = isHotSmallPackage
        ? (liveOverlay?.active_candidate_digest
          ?? finalReceipt?.installation?.active_candidate_digest
          ?? directive.evolve_provenance?.candidate_digest
          ?? state.active_candidate_digest
          ?? null)
        : (liveMain
          ? (liveMain.active_candidate_digest ?? null)
          : (finalReceipt?.installation?.active_candidate_digest ?? directive.evolve_provenance?.candidate_digest ?? null));
      const reportedActiveProposalId = isHotSmallPackage
        ? (liveOverlay?.active_proposal_id
          ?? finalReceipt?.installation?.active_proposal_id
          ?? directive.evolve_provenance?.proposal_id
          ?? state.active_proposal_id
          ?? null)
        : (liveMain
          ? (liveMain.active_proposal_id ?? null)
          : (finalReceipt?.installation?.active_proposal_id ?? directive.evolve_provenance?.proposal_id ?? null));
      const reportedActiveEvalRunId = isHotSmallPackage
        ? (liveOverlay?.active_eval_run_id
          ?? finalReceipt?.installation?.active_eval_run_id
          ?? directive.evolve_provenance?.eval_run_id
          ?? state.active_eval_run_id
          ?? null)
        : (liveMain
          ? (liveMain.active_eval_run_id ?? null)
          : (finalReceipt?.installation?.active_eval_run_id ?? directive.evolve_provenance?.eval_run_id ?? null));
      const reportedEvolveProvenance = isHotSmallPackage
        ? (liveOverlay?.evolve_provenance
          ?? finalReceipt?.installation?.evolve_provenance
          ?? directive.evolve_provenance
          ?? state.evolve_provenance
          ?? null)
        : (liveMain
          ? (liveMain.evolve_provenance ?? null)
          : (finalReceipt?.installation?.evolve_provenance ?? directive.evolve_provenance ?? null));

      // Update materialized entities' archiveDigest ONLY after their corresponding binary step succeeded.
      for (const eid of materializedEntityIds) {
        const entObj = materializedEntitiesMap[eid];
        if (!isPlainObject(entObj)) continue;
        const matchedStep = stagedSteps.find(s =>
          nonEmptyString(s.entityId) === eid ||
          s.product === eid ||
          (entObj.product && s.product === entObj.product) ||
          (directive.action === 'apply' && eid === primaryDirectiveEntityId),
        );
        const appliedStepDigest = validSha256(matchedStep?.archiveDigest);
        if (appliedStepDigest) {
          entObj.archiveDigest = appliedStepDigest;
        }
      }

      const finalEntitiesMap = Object.keys(materializedEntitiesMap).length > 0 ? materializedEntitiesMap : null;
      const finalInst = finalReceipt?.installation ?? {};
      const postFoundryEngineDigest = extractReceiptEngineCoreDigest(finalInst)
        ?? state.foundryEngineDigest
        ?? undefined;
      const postDefinitionDigest = extractReceiptDefinitionDigest(finalInst)
        ?? (isHotSmallPackage ? state.definitionDigest : null);
      const postImplementationDigest = extractReceiptImplementationDigest(finalInst)
        ?? (isHotSmallPackage ? state.implementationDigest : null);
      const postFoundryCandidateDigest = extractReceiptCandidateBundleDigest(finalInst)
        ?? reportedActiveCandidateDigest
        ?? (isHotSmallPackage ? (state.foundryCandidateDigest ?? state.active_candidate_digest ?? null) : null);
      const postDomains = mergeReceiptDomains({
        config,
        priorDomains: state.domains,
        inst: finalInst,
        isMainMutation: !isHotSmallPackage,
        primaryOntology: nonEmptyString(finalInst?.alignment?.ontology ?? finalInst?.ontology) ?? state.primaryOntology ?? null,
        resolvedPrimaryPins: {
          foundryVersion: typeof postFoundryVersion === 'string' && postFoundryVersion.trim()
            ? postFoundryVersion.trim().split('+')[0]
            : null,
          ontologyRelease: postOntologyRelease,
          definitionDigest: postDefinitionDigest,
          implementationDigest: postImplementationDigest,
          engineCoreDigest: postFoundryEngineDigest ?? null,
          activeCandidateDigest: postFoundryCandidateDigest,
        },
      });

      appliedState = {
        solution: directive.solution,
        solutionVersion: reportedSolutionVersion,
        archiveDigest: reportedArchiveDigest,
        plaintextSha256: reportedPlaintextSha256,
        ociImage: reportedOciImage,
        foundryVersion: postFoundryVersion,
        ...(postFoundryEngineDigest !== undefined ? { foundryEngineDigest: postFoundryEngineDigest } : {}),
        ontologyRelease: postOntologyRelease,
        definitionDigest: postDefinitionDigest,
        implementationDigest: postImplementationDigest,
        foundryCandidateDigest: postFoundryCandidateDigest,
        domains: postDomains,
        projectionFingerprint: postProjection,
        overlayDigest: reportedOverlayDigest,
        overlayConfigDigest: reportedOverlayConfigDigest,
        configDigest: materializedConfigDigest,
        secretDigests: materializedSecretDigests,
        entities: finalEntitiesMap,
        active_candidate_digest: reportedActiveCandidateDigest,
        active_proposal_id: reportedActiveProposalId,
        active_eval_run_id: reportedActiveEvalRunId,
        evolve_provenance: reportedEvolveProvenance,
        components: mergedComponents,
        installation: finalReceipt?.installation ?? {},
        lastResumeGeneration: state.lastResumeGeneration ?? 0,
      };
      allStepsApplied = true;

      // Persist the newly applied deployment receipt immediately so local state matches disk
      // even if a subsequent post-rollout health probe fails without rollback.
      if (config.receiptFile && finalReceipt) {
        writeJsonAtomic0600(
          config.receiptFile,
          buildPersistedReceipt({}, finalReceipt.installation, appliedState, {
            lastVerifiedAt: effectiveLastVerifiedAt ?? null,
            healthStatus: 'unknown',
            checks: undefined,
            blockedReason: null,
            lastResumeGeneration: state.lastResumeGeneration ?? 0,
          }),
        );
      }

      await stopKeepalive();
      const postProbe = await runConfiguredProbes(
        config,
        {
          ...state,
          archiveDigest: reportedArchiveDigest,
          foundryVersion: postFoundryVersion,
          ...(postFoundryEngineDigest !== undefined ? { foundryEngineDigest: postFoundryEngineDigest } : {}),
          ontologyRelease: postOntologyRelease,
          definitionDigest: postDefinitionDigest,
          implementationDigest: postImplementationDigest,
          foundryCandidateDigest: postFoundryCandidateDigest,
          domains: postDomains,
          active_candidate_digest: reportedActiveCandidateDigest,
          lastVerifiedAt: effectiveLastVerifiedAt ?? null,
        },
        probeClock,
      );
      const postTime = advanceClock(now().getTime());
      const postMetrics = postProbe
        ? (postProbe.metrics ?? null)
        : (resolveMetricsEndpoint(config) ? await collectSloMetrics(config, null) : effectiveMetrics);
      if (postProbe && !postProbe.ok) {
        const probeErr = new Error(postProbe.blockedReason ?? 'post_apply_health_probe_failed');
        probeErr.probeChecks = postProbe.checks;
        probeErr.probeMetrics = postMetrics;
        throw probeErr;
      }
      const postHealthStatus = postProbe?.healthStatus ?? 'healthy';
      const verifiedAtIso = postProbe
        ? postProbe.lastVerifiedAt
        : (isRollbackDirective ? (effectiveLastVerifiedAt ?? null) : postTime.toISOString());
      const verifiedChecks = postProbe?.checks ?? { adapterApplyVerified: true };

      if (config.receiptFile && finalReceipt) {
        writeJsonAtomic0600(
          config.receiptFile,
          buildPersistedReceipt({}, finalReceipt.installation, appliedState, {
            lastVerifiedAt: verifiedAtIso,
            healthStatus: postHealthStatus,
            checks: verifiedChecks,
            metrics: postMetrics ?? undefined,
            blockedReason: null,
            failedTargetDigest: null,
            lastResumeGeneration: state.lastResumeGeneration ?? 0,
          }),
        );
      }

      postReport = buildFleetReport({
        installationId,
        customer,
        stage,
        solution: appliedState.solution,
        solutionVersion: appliedState.solutionVersion,
        archiveDigest: appliedState.archiveDigest,
        ociImage: appliedState.ociImage ?? undefined,
        foundryVersion: appliedState.foundryVersion,
        ontologyRelease: appliedState.ontologyRelease,
        projectionFingerprint: appliedState.projectionFingerprint,
        overlayDigest: appliedState.overlayDigest ?? undefined,
        overlayConfigDigest: appliedState.overlayConfigDigest ?? undefined,
        configDigest: appliedState.configDigest ?? undefined,
        secretDigests: appliedState.secretDigests ?? undefined,
        entities: appliedState.entities ?? undefined,
        components: appliedState.components,
        active_candidate_digest: appliedState.active_candidate_digest ?? null,
        active_proposal_id: appliedState.active_proposal_id ?? null,
        active_eval_run_id: appliedState.active_eval_run_id ?? null,
        evolve_provenance: appliedState.evolve_provenance ?? null,
        healthStatus: postHealthStatus,
        checks: verifiedChecks,
        metrics: postMetrics ?? undefined,
        blockedReason: null,
        reportedAt: postTime.toISOString(),
        lastVerifiedAt: verifiedAtIso,
        privateKeyPem,
        keyId,
      });
    } catch (rolloutError) {
      // Stop `health: healthy` keepalives immediately on rollout failure before running rollback.
      await stopKeepalive();

      const postFailureComponents = cloneJson(updatedComponents);
      const rollbackSteps = [];
      const revertedProducts = [];
      const unrevertedProducts = [];
      const unrevertedLabels = [];
      const irreversibleProducts = [];
      const addUnique = (arr, item) => {
        if (item && !arr.includes(item)) arr.push(item);
      };

      let revertedStepsCount = 0;
      let unrevertedStepsCount = 0;
      let mainStepReverted = false;
      let mainRollbackReceipt = null;
      let overlayStepReverted = false;
      let overlayRollbackReceipt = null;
      let lastRollbackReceipt = null;
      let foundryRecoveryStep = null;
      let liveMainAfter = liveMain ? { ...liveMain } : null;
      let liveOverlayAfter = liveOverlay ? { ...liveOverlay } : null;

      if (!foundryRecovery && !isRollbackDirective && rollbackOnFailure && touchedSteps.length > 0) {
        for (let i = touchedSteps.length - 1; i >= 0; i -= 1) {
          const step = touchedSteps[i];
          const priorDigest = step.priorArchiveDigest;

          // Refuse automatic binary rollback for steps marked `reversible: false` once `apply` has executed.
          if (step.reversible === false) {
            unrevertedStepsCount += 1;
            addUnique(irreversibleProducts, step.product);
            addUnique(unrevertedProducts, step.product);
            unrevertedLabels.push(`${step.product}@${step.toVersion}(irreversible)`);
            rollbackSteps.push({
              order: step.order,
              product: step.product,
              kind: step.kind,
              applied: step.applied,
              mutatesMain: step.mutatesMain,
              reversible: false,
              fromVersion: step.priorVersion,
              toVersion: step.toVersion,
              priorArchiveDigest: priorDigest,
              targetArchiveDigest: step.archiveDigest,
              status: 'irreversible_rollback_refused',
              reason: 'irreversible_migration_requires_manual_remediation',
              remainingVersion: step.applied ? step.toVersion : step.priorVersion,
              remainingArchiveDigest: step.applied ? step.archiveDigest : priorDigest,
            });
            continue;
          }

          const priorArchive = archiveCacheDir && priorDigest
            ? findCachedArchiveFile(archiveCacheDir, priorDigest)
            : null;
          const priorArchiveExists = Boolean(priorArchive && existsSync(priorArchive));
          let hasPriorArchive = false;
          let corruptedArchive = false;
          if (priorArchiveExists) {
            try {
              const cachedSha = await fileSha256(priorArchive);
              if (cachedSha === priorDigest) {
                hasPriorArchive = true;
              } else {
                corruptedArchive = true;
              }
            } catch {
              corruptedArchive = true;
            }
          }
          const hasPriorOci = Boolean(priorDigest && step.priorOciImage && ociImageRegex.test(step.priorOciImage));
          const rbMigrationMode = isHotSmallPackageKind(step.priorKind) ? 'online' : 'maintenance';

          if (!hasPriorArchive && !hasPriorOci) {
            const missingReason = corruptedArchive
              ? 'cached_archive_sha256_mismatch'
              : (!priorDigest
                ? 'no_prior_digest'
                : (!archiveCacheDir ? 'no_archive_cache_dir' : 'archive_not_in_cache'));
            unrevertedStepsCount += 1;
            addUnique(unrevertedProducts, step.product);
            unrevertedLabels.push(
              step.applied
                ? `${step.product}@${step.toVersion}`
                : `${step.product}@${step.toVersion}(apply_failed)`,
            );
            rollbackSteps.push({
              order: step.order,
              product: step.product,
              kind: step.kind,
              applied: step.applied,
              mutatesMain: step.mutatesMain,
              fromVersion: step.priorVersion,
              toVersion: step.toVersion,
              priorArchiveDigest: priorDigest,
              targetArchiveDigest: step.archiveDigest,
              status: corruptedArchive ? 'corrupted_prior_archive' : 'missing_prior_archive',
              reason: missingReason,
              remainingVersion: step.applied ? step.toVersion : step.priorVersion,
              remainingArchiveDigest: step.applied ? step.archiveDigest : priorDigest,
            });
            continue;
          }

          try {
            let rbArchivePath = hasPriorArchive ? priorArchive : '';
            let rbAdapterDigest = priorDigest;
            let rbPlaintextSha256 = null;
            if (hasPriorArchive && (priorArchive.endsWith('.mdn-sealed') || isSealedBundleFile(priorArchive))) {
              const unsealedPrior = unsealStagedArtifact({
                sealedPath: priorArchive,
                workDir,
                archiveDigest: priorDigest,
                publisherPublicKeys,
                decryptionPrivateKeyPem,
                decryptionKek,
                decryptionRecipientId,
                expectedCustomer: customer,
                expectedProduct: step.product,
              });
              rbArchivePath = unsealedPrior.archivePath;
              rbAdapterDigest = unsealedPrior.adapterDigest;
              rbPlaintextSha256 = unsealedPrior.plaintextSha256;
            }
            const rbOut = await runAdapterAsync(
              adapter,
              ['apply', target, rbAdapterDigest, rbArchivePath],
              buildAdapterEnv({
                migrationMode: rbMigrationMode,
                productName: step.product,
                productVersion: step.priorVersion,
                productKind: step.priorKind,
                ociImage: step.priorOciImage ?? null,
                evolveProvenance: step.priorEvolveProvenance ?? null,
                isRollback: true,
              }),
              adapterTimeoutMs,
            );
            const rbReceipt = JSON.parse(rbOut);
            const recovery = isFoundryRecoveryReceipt(rbReceipt, step.priorKind);
            if (rbReceipt.target !== target || (rbReceipt.digest !== rbAdapterDigest && rbReceipt.digest !== priorDigest) ||
                (rbReceipt.protocol === 'mdn-company-rollout-v1' && rbReceipt.status !== 'verified' && !recovery)) {
              throw new Error(`Rollback adapter receipt mismatch on step ${step.product}@${step.priorVersion ?? priorDigest}`);
            }
            if (recovery) {
              foundryRecovery = rbReceipt;
              foundryRecoveryStep = step;
              for (const remaining of touchedSteps.slice(0, i + 1)) addUnique(unrevertedProducts, remaining.product);
              rollbackSteps.push({
                order: step.order, product: step.product, kind: step.kind, applied: step.applied,
                mutatesMain: step.mutatesMain, priorArchiveDigest: priorDigest, targetArchiveDigest: step.archiveDigest,
                status: rbReceipt.status,
              });
              break;
            }
            const rbCandidateDigest = rbReceipt?.installation?.active_candidate_digest
              ?? rbReceipt?.installation?.evolve_provenance?.candidate_digest
              ?? step.priorActiveCandidateDigest
              ?? null;
            const rbProposalId = rbReceipt?.installation?.active_proposal_id
              ?? rbReceipt?.installation?.evolve_provenance?.proposal_id
              ?? step.priorActiveProposalId
              ?? null;
            const rbEvalRunId = rbReceipt?.installation?.active_eval_run_id
              ?? rbReceipt?.installation?.evolve_provenance?.eval_run_id
              ?? step.priorActiveEvalRunId
              ?? null;
            const rbEvolveProv = rbReceipt?.installation?.evolve_provenance
              ? validateEvolveProvenance(rbReceipt.installation.evolve_provenance)
              : (step.priorEvolveProvenance ?? null);
            step.reverted = true;
            revertedStepsCount += 1;
            addUnique(revertedProducts, step.product);
            lastRollbackReceipt = rbReceipt;
            if (step.mutatesMain) {
              mainStepReverted = true;
              mainRollbackReceipt = rbReceipt;
              liveMainAfter = {
                solution: state.solution,
                version: step.priorVersion ?? state.solutionVersion,
                archiveDigest: priorDigest,
                plaintextSha256: rbPlaintextSha256 ?? null,
                ociImage: step.priorOciImage ?? rbReceipt?.installation?.ociImage ?? null,
                active_candidate_digest: rbCandidateDigest,
                active_proposal_id: rbProposalId,
                active_eval_run_id: rbEvalRunId,
                evolve_provenance: rbEvolveProv,
                receipt: rbReceipt,
              };
            }
            if (step.mutatesOverlay) {
              overlayStepReverted = true;
              overlayRollbackReceipt = rbReceipt;
              liveOverlayAfter = {
                digest: extractHotPackageDigest(rbReceipt?.installation, step.priorKind)
                  ?? priorDigest
                  ?? state.overlayDigest
                  ?? null,
                configDigest: nonEmptyString(rbReceipt?.installation?.overlayConfigDigest)
                  ?? state.overlayConfigDigest
                  ?? null,
                active_candidate_digest: rbCandidateDigest,
                active_proposal_id: rbProposalId,
                active_eval_run_id: rbEvalRunId,
                evolve_provenance: rbEvolveProv,
                receipt: rbReceipt,
              };
            }
            if (step.hadPriorComponent) {
              postFailureComponents[step.product] = cloneJson(step.priorComponent);
            } else {
              delete postFailureComponents[step.product];
            }
            mergeComponentsFromReceipt(postFailureComponents, rbReceipt);
            // Guarantee component archiveDigest matches verified rollback digest if component exists.
            if (isPlainObject(postFailureComponents[step.product])) {
              postFailureComponents[step.product].archiveDigest = priorDigest;
              if (step.priorVersion) {
                postFailureComponents[step.product].version = step.priorVersion;
              }
            }
            rollbackSteps.push({
              order: step.order,
              product: step.product,
              kind: step.kind,
              applied: step.applied,
              mutatesMain: step.mutatesMain,
              fromVersion: step.priorVersion,
              toVersion: step.toVersion,
              priorArchiveDigest: priorDigest,
              targetArchiveDigest: step.archiveDigest,
              status: 'rolled_back',
              remainingVersion: step.priorVersion,
              remainingArchiveDigest: priorDigest,
            });
            // Atomically checkpoint receiptFile after every completed rollback step.
            checkpointReceipt(postFailureComponents, liveMainAfter, liveOverlayAfter, rbReceipt, 'rollback_in_progress');
          } catch (rbErr) {
            unrevertedStepsCount += 1;
            addUnique(unrevertedProducts, step.product);
            unrevertedLabels.push(
              step.applied
                ? `${step.product}@${step.toVersion}`
                : `${step.product}@${step.toVersion}(apply_failed)`,
            );
            rollbackSteps.push({
              order: step.order,
              product: step.product,
              kind: step.kind,
              applied: step.applied,
              mutatesMain: step.mutatesMain,
              fromVersion: step.priorVersion,
              toVersion: step.toVersion,
              priorArchiveDigest: priorDigest,
              targetArchiveDigest: step.archiveDigest,
              status: 'rollback_failed',
              error: truncateChars(rbErr?.message ?? String(rbErr), 240),
              remainingVersion: step.applied ? step.toVersion : step.priorVersion,
              remainingArchiveDigest: step.applied ? step.archiveDigest : priorDigest,
            });
          }
        }
      } else if (foundryRecovery || !rollbackOnFailure) {
        for (let i = touchedSteps.length - 1; i >= 0; i -= 1) {
          addUnique(unrevertedProducts, touchedSteps[i].product);
        }
      }

      // Ensure revertedProducts and unrevertedProducts are strictly disjoint across multi-step plans.
      const disjointRevertedProducts = revertedProducts.filter(p => !unrevertedProducts.includes(p));

      let lastAppliedMainStep = null;
      let lastAppliedOverlayStep = null;
      let lastUnrevertedAppliedReceipt = null;
      let hasAppliedStep = false;
      for (const step of touchedSteps) {
        if (step.applied) {
          hasAppliedStep = true;
          if (!step.reverted) {
            lastUnrevertedAppliedReceipt = step.receipt;
          }
          if (step.mutatesMain) lastAppliedMainStep = step;
          if (step.mutatesOverlay) lastAppliedOverlayStep = step;
        }
      }

      const activeComponents = (Object.keys(postFailureComponents).length > 0 || hadInitialComponentsMap)
        ? postFailureComponents
        : null;
      const mainRemainsUpgraded = Boolean(lastAppliedMainStep && !mainStepReverted);
      const overlayRemainsUpgraded = Boolean(lastAppliedOverlayStep && !overlayStepReverted);

      const activeSolution = liveMainAfter?.solution
        ?? (mainRemainsUpgraded ? (directive.solution ?? state.solution) : state.solution);
      let activeMainComp = isPlainObject(activeComponents?.[activeSolution])
        ? activeComponents[activeSolution]
        : null;
      let activeSolutionVersion = liveMainAfter?.version
        ?? (typeof activeMainComp?.version === 'string' ? activeMainComp.version : null)
        ?? (mainRemainsUpgraded ? lastAppliedMainStep.toVersion : state.solutionVersion);
      let activeArchiveDigest = liveMainAfter?.archiveDigest
        ?? validSha256(activeMainComp?.archiveDigest ?? activeMainComp?.digest)
        ?? (mainRemainsUpgraded ? lastAppliedMainStep.archiveDigest : state.archiveDigest);
      let activeOciImage = liveMainAfter
        ? (liveMainAfter.ociImage ?? null)
        : ((typeof activeMainComp?.ociImage === 'string' ? activeMainComp.ociImage : null)
          ?? state.ociImage
          ?? null);
      let activePlaintextSha256 = liveMainAfter
        ? (liveMainAfter.plaintextSha256 ?? null)
        : (state.plaintextSha256 ?? null);
      const recoveryInstallation = validSha256(foundryRecovery?.installation?.release) &&
        (foundryRecoveryStep
          ? foundryRecoveryStep.mutatesMain && foundryRecovery.status !== 'recovery_required'
          : foundryRecovery.status === 'recovered')
        ? foundryRecovery.installation : null;
      const recoveredVersion = recoveryInstallation?.resident?.version ?? recoveryInstallation?.workshop?.version;
      if (typeof recoveredVersion === 'string' && recoveredVersion !== activeSolutionVersion) {
        activeSolutionVersion = recoveredVersion;
        activeArchiveDigest = null;
        activeOciImage = null;
        if (activeComponents) delete activeComponents[activeSolution];
        activeMainComp = null;
      }
      // Guarantee top-level archiveDigest === components[solution].archiveDigest invariant.
      if (activeMainComp && validSha256(activeArchiveDigest)) {
        activeMainComp.archiveDigest = activeArchiveDigest;
        if (activeSolutionVersion) activeMainComp.version = activeSolutionVersion;
      }

      const activeOverlayDigest = liveOverlayAfter?.digest
        ?? (overlayRemainsUpgraded
          ? (extractHotPackageDigest(lastAppliedOverlayStep.receipt?.installation, lastAppliedOverlayStep.kind)
            ?? lastAppliedOverlayStep.archiveDigest)
          : (overlayStepReverted
            ? (extractHotPackageDigest(overlayRollbackReceipt?.installation) ?? state.overlayDigest ?? null)
            : (state.overlayDigest ?? null)));
      const activeOverlayConfigDigest = liveOverlayAfter?.configDigest
        ?? (overlayRemainsUpgraded
          ? (nonEmptyString(lastAppliedOverlayStep.receipt?.installation?.overlayConfigDigest) ?? state.overlayConfigDigest ?? null)
          : (overlayStepReverted
            ? (nonEmptyString(overlayRollbackReceipt?.installation?.overlayConfigDigest) ?? state.overlayConfigDigest ?? null)
            : (state.overlayConfigDigest ?? null)));

      const finalStepUnreverted = allStepsApplied
        && touchedSteps.length > 0
        && touchedSteps[touchedSteps.length - 1].applied
        && !touchedSteps[touchedSteps.length - 1].reverted;
      let activeInstallation = {};
      if (liveMainAfter?.receipt && isPlainObject(liveMainAfter.receipt.installation)) {
        activeInstallation = liveMainAfter.receipt.installation;
      } else if (mainStepReverted) {
        activeInstallation = isPlainObject(mainRollbackReceipt?.installation)
          ? mainRollbackReceipt.installation
          : {};
      } else if (mainRemainsUpgraded) {
        activeInstallation = isPlainObject(lastAppliedMainStep?.receipt?.installation)
          ? lastAppliedMainStep.receipt.installation
          : {};
      } else if (overlayStepReverted) {
        activeInstallation = isPlainObject(overlayRollbackReceipt?.installation)
          ? overlayRollbackReceipt.installation
          : {};
      } else if (overlayRemainsUpgraded) {
        activeInstallation = isPlainObject(lastAppliedOverlayStep?.receipt?.installation)
          ? lastAppliedOverlayStep.receipt.installation
          : {};
      } else if (finalStepUnreverted && lastUnrevertedAppliedReceipt) {
        activeInstallation = isPlainObject(lastUnrevertedAppliedReceipt.installation)
          ? lastUnrevertedAppliedReceipt.installation
          : {};
      } else if (lastRollbackReceipt) {
        activeInstallation = isPlainObject(lastRollbackReceipt.installation)
          ? lastRollbackReceipt.installation
          : {};
      }

      if (recoveryInstallation) activeInstallation = recoveryInstallation;
      const activeOntologyRelease = extractReceiptOntologyRelease(activeInstallation) ?? state.ontologyRelease ?? null;
      const activeProjectionFingerprint = activeInstallation?.projection ?? state.projectionFingerprint ?? null;
      const activeFoundryVersion = activeComponents?.['mdn-foundry']?.version
        ?? (mainRemainsUpgraded ? lastAppliedMainStep?.receipt?.installation?.foundry?.version : null)
        ?? (mainStepReverted ? mainRollbackReceipt?.installation?.foundry?.version : null)
        ?? lastUnrevertedAppliedReceipt?.installation?.foundry?.version
        ?? lastRollbackReceipt?.installation?.foundry?.version
        ?? state.foundryVersion
        ?? null;
      const activeFoundryEngineDigest = extractReceiptEngineCoreDigest(activeInstallation)
        ?? state.foundryEngineDigest
        ?? null;
      const activeDefinitionDigest = mainRemainsUpgraded
        ? extractReceiptDefinitionDigest(activeInstallation)
        : (extractReceiptDefinitionDigest(activeInstallation) ?? state.definitionDigest ?? null);
      const activeImplementationDigest = mainRemainsUpgraded
        ? extractReceiptImplementationDigest(activeInstallation)
        : (extractReceiptImplementationDigest(activeInstallation) ?? state.implementationDigest ?? null);
      const activeCandidateDigest = mainStepReverted
        ? (liveMainAfter?.active_candidate_digest ?? null)
        : (mainRemainsUpgraded
          ? (liveMainAfter?.active_candidate_digest ?? lastAppliedMainStep?.resolvedActiveCandidateDigest ?? null)
          : (overlayStepReverted
            ? (liveOverlayAfter?.active_candidate_digest ?? state.active_candidate_digest ?? null)
            : (overlayRemainsUpgraded
              ? (liveOverlayAfter?.active_candidate_digest ?? lastAppliedOverlayStep?.resolvedActiveCandidateDigest ?? state.active_candidate_digest ?? null)
              : (state.active_candidate_digest ?? null))));
      const activeFoundryCandidateDigest = mainRemainsUpgraded
        ? (extractReceiptCandidateBundleDigest(activeInstallation) ?? activeCandidateDigest ?? null)
        : (extractReceiptCandidateBundleDigest(activeInstallation)
          ?? activeCandidateDigest
          ?? state.foundryCandidateDigest
          ?? state.active_candidate_digest
          ?? null);
      const activeDomains = mergeReceiptDomains({
        config,
        priorDomains: state.domains,
        inst: activeInstallation,
        isMainMutation: Boolean(mainStepReverted || mainRemainsUpgraded || recoveryInstallation),
        primaryOntology: nonEmptyString(activeInstallation?.alignment?.ontology ?? activeInstallation?.ontology) ?? state.primaryOntology ?? null,
        resolvedPrimaryPins: {
          foundryVersion: typeof activeFoundryVersion === 'string' && activeFoundryVersion.trim()
            ? activeFoundryVersion.trim().split('+')[0]
            : null,
          ontologyRelease: activeOntologyRelease,
          definitionDigest: activeDefinitionDigest,
          implementationDigest: activeImplementationDigest,
          engineCoreDigest: activeFoundryEngineDigest,
          activeCandidateDigest: activeFoundryCandidateDigest,
        },
      });
      const activeProposalId = mainStepReverted
        ? (liveMainAfter?.active_proposal_id ?? null)
        : (mainRemainsUpgraded
          ? (liveMainAfter?.active_proposal_id ?? lastAppliedMainStep?.resolvedActiveProposalId ?? null)
          : (overlayStepReverted
            ? (liveOverlayAfter?.active_proposal_id ?? state.active_proposal_id ?? null)
            : (overlayRemainsUpgraded
              ? (liveOverlayAfter?.active_proposal_id ?? lastAppliedOverlayStep?.resolvedActiveProposalId ?? state.active_proposal_id ?? null)
              : (state.active_proposal_id ?? null))));
      const activeEvalRunId = mainStepReverted
        ? (liveMainAfter?.active_eval_run_id ?? null)
        : (mainRemainsUpgraded
          ? (liveMainAfter?.active_eval_run_id ?? lastAppliedMainStep?.resolvedActiveEvalRunId ?? null)
          : (overlayStepReverted
            ? (liveOverlayAfter?.active_eval_run_id ?? state.active_eval_run_id ?? null)
            : (overlayRemainsUpgraded
              ? (liveOverlayAfter?.active_eval_run_id ?? lastAppliedOverlayStep?.resolvedActiveEvalRunId ?? state.active_eval_run_id ?? null)
              : (state.active_eval_run_id ?? null))));
      const activeEvolveProvenance = mainStepReverted
        ? (liveMainAfter?.evolve_provenance ?? null)
        : (mainRemainsUpgraded
          ? (liveMainAfter?.evolve_provenance ?? lastAppliedMainStep?.resolvedEvolveProvenance ?? null)
          : (overlayStepReverted
            ? (liveOverlayAfter?.evolve_provenance ?? state.evolve_provenance ?? null)
            : (overlayRemainsUpgraded
              ? (liveOverlayAfter?.evolve_provenance ?? lastAppliedOverlayStep?.resolvedEvolveProvenance ?? state.evolve_provenance ?? null)
              : (state.evolve_provenance ?? null))));

      const activeAfterFailure = {
        solution: activeSolution,
        solutionVersion: activeSolutionVersion,
        archiveDigest: activeArchiveDigest,
        plaintextSha256: activePlaintextSha256,
        ociImage: activeOciImage,
        foundryVersion: activeFoundryVersion,
        foundryEngineDigest: activeFoundryEngineDigest,
        ontologyRelease: activeOntologyRelease,
        definitionDigest: activeDefinitionDigest,
        implementationDigest: activeImplementationDigest,
        foundryCandidateDigest: activeFoundryCandidateDigest,
        domains: activeDomains,
        projectionFingerprint: activeProjectionFingerprint,
        overlayDigest: activeOverlayDigest,
        overlayConfigDigest: activeOverlayConfigDigest,
        configDigest: materializedConfigDigest,
        secretDigests: materializedSecretDigests,
        entities: Object.keys(materializedEntitiesMap).length > 0 ? materializedEntitiesMap : null,
        active_candidate_digest: activeCandidateDigest,
        active_proposal_id: activeProposalId,
        active_eval_run_id: activeEvalRunId,
        evolve_provenance: activeEvolveProvenance,
        components: activeComponents,
        installation: activeInstallation,
        lastResumeGeneration: state.lastResumeGeneration ?? 0,
      };

      let fullRollback = Boolean(!foundryRecovery && !isRollbackDirective && rollbackOnFailure && revertedStepsCount > 0 && unrevertedStepsCount === 0);
      const partialRollback = Boolean(!foundryRecovery && !isRollbackDirective && rollbackOnFailure && revertedStepsCount > 0 && unrevertedStepsCount > 0);
      let rollbackProbe = null;
      let rollbackProbeFailed = false;
      if (fullRollback) {
        rollbackProbe = await runConfiguredProbes(
          config,
          {
            ...state,
            archiveDigest: activeAfterFailure.archiveDigest,
            foundryVersion: activeAfterFailure.foundryVersion,
            foundryEngineDigest: activeAfterFailure.foundryEngineDigest,
            ontologyRelease: activeAfterFailure.ontologyRelease,
            definitionDigest: activeAfterFailure.definitionDigest,
            implementationDigest: activeAfterFailure.implementationDigest,
            foundryCandidateDigest: activeAfterFailure.foundryCandidateDigest,
            domains: activeAfterFailure.domains,
            active_candidate_digest: activeAfterFailure.active_candidate_digest,
            lastVerifiedAt: effectiveLastVerifiedAt ?? null,
          },
          probeClock,
        );
        if (rollbackProbe && !rollbackProbe.ok) {
          rollbackProbeFailed = true;
          fullRollback = false;
        }
      }

      const failTime = advanceClock(now().getTime());
      const rollbackStatus = foundryRecovery?.status ?? (isRollbackDirective
        ? 'failed'
        : (!rollbackOnFailure
          ? 'disabled'
          : (rollbackProbeFailed
            ? 'probe_failed'
            : (fullRollback ? 'full' : (partialRollback ? 'partial' : 'failed')))));
      const rollbackSummary = {
        enabled: Boolean(!foundryRecovery && rollbackOnFailure && !isRollbackDirective),
        status: rollbackStatus,
        fullRollback,
        partialRollback,
        ...(rollbackProbe !== null ? { postRollbackProbeOk: Boolean(rollbackProbe.ok) } : {}),
        ...(irreversibleProducts.length > 0 ? { irreversibleProducts } : {}),
        revertedProducts: disjointRevertedProducts,
        unrevertedProducts,
        steps: rollbackSteps,
      };

      const failStatus = fullRollback ? 'degraded' : 'unhealthy';
      let failBlockedReason;
      if (foundryRecovery) {
        failBlockedReason = truncateChars(`foundry_recovery_hold: ${foundryRecovery.reason || rolloutError.message}`, 480);
      } else if (isRollbackDirective) {
        const isProbeErr = Boolean(rolloutError.probeChecks);
        failBlockedReason = isProbeErr
          ? truncateChars(`rollback_probe_failed: ${rolloutError.message}`, 480)
          : truncateChars(`recall_rollback_failed: ${rolloutError.message}`, 480);
      } else if (rollbackProbeFailed) {
        failBlockedReason = truncateChars(
          `rollback_probe_failed: ${rollbackProbe?.blockedReason ?? 'post_rollback_health_probe_failed'}; ${rolloutError.message}`,
          480,
        );
      } else if (fullRollback) {
        failBlockedReason = truncateChars(`auto_rolled_back: ${rolloutError.message}`, 480);
      } else if (partialRollback && irreversibleProducts.length > 0) {
        failBlockedReason = truncateChars(
          `partial_rollback: irreversible_migration_blocked=[${irreversibleProducts.join(',')}], unreverted=[${unrevertedLabels.join(',')}]; manual/forward remediation required; ${rolloutError.message}`,
          480,
        );
      } else if (partialRollback) {
        failBlockedReason = truncateChars(
          `partial_rollback: unreverted=[${unrevertedLabels.join(',')}]; ${rolloutError.message}`,
          480,
        );
      } else if (irreversibleProducts.length > 0) {
        failBlockedReason = truncateChars(
          `irreversible_migration_blocked: manual/forward remediation required for [${irreversibleProducts.join(',')}]; ${rolloutError.message}`,
          480,
        );
      } else {
        failBlockedReason = truncateChars(`spoke_apply_failed: ${rolloutError.message}`, 480);
      }

      // Never fabricate failVerifiedAt = failTime without passing post-rollback probes.
      const failVerifiedAt = foundryRecovery ? null : ((fullRollback && rollbackProbe?.ok)
        ? rollbackProbe.lastVerifiedAt
        : (effectiveLastVerifiedAt ?? null));
      const failChecks = {
        ...(isPlainObject(rolloutError.probeChecks) ? cloneJson(rolloutError.probeChecks) : {}),
        ...(rollbackProbe?.checks ? { rollbackProbes: rollbackProbe.checks } : {}),
        rollback: rollbackSummary,
        ...(foundryRecovery && { foundryDiagnostics: rolloutDiagnostics(foundryRecovery) }),
        ...(interruptedPreparedSignature && failBlockedReason === preparedRecoveryHold && { interruptedPreparedSignature }),
      };
      const nextFailedTargetDigest = !isRollbackDirective && validSha256(directive.archiveDigest)
        ? directive.archiveDigest
        : undefined;

      const failMetrics = rollbackProbe?.metrics ?? rolloutError.probeMetrics ?? effectiveMetrics ?? null;
      if (config.receiptFile && (foundryRecovery || initialReceipt !== null || existsSync(config.receiptFile) || hasAppliedStep || revertedStepsCount > 0)) {
        try {
          const baseReceipt = initialReceipt ?? {};
          writeJsonAtomic0600(
            config.receiptFile,
            buildPersistedReceipt(baseReceipt, activeAfterFailure.installation, activeAfterFailure, {
              lastVerifiedAt: failVerifiedAt,
              healthStatus: failStatus,
              checks: failChecks,
              metrics: failMetrics ?? undefined,
              blockedReason: failBlockedReason,
              failedTargetDigest: nextFailedTargetDigest,
              lastResumeGeneration: state.lastResumeGeneration ?? 0,
            }),
          );
        } catch {
          // Ignore receipt persistence errors during failure reporting
        }
      }

      postReport = buildFleetReport({
        installationId,
        customer,
        stage,
        solution: activeAfterFailure.solution,
        solutionVersion: activeAfterFailure.solutionVersion,
        archiveDigest: activeAfterFailure.archiveDigest,
        ociImage: activeAfterFailure.ociImage ?? undefined,
        foundryVersion: activeAfterFailure.foundryVersion,
        ontologyRelease: activeAfterFailure.ontologyRelease,
        projectionFingerprint: activeAfterFailure.projectionFingerprint,
        overlayDigest: activeAfterFailure.overlayDigest ?? undefined,
        overlayConfigDigest: activeAfterFailure.overlayConfigDigest ?? undefined,
        configDigest: activeAfterFailure.configDigest ?? undefined,
        secretDigests: activeAfterFailure.secretDigests ?? undefined,
        entities: activeAfterFailure.entities ?? undefined,
        components: activeAfterFailure.components ?? undefined,
        active_candidate_digest: activeAfterFailure.active_candidate_digest ?? null,
        active_proposal_id: activeAfterFailure.active_proposal_id ?? null,
        active_eval_run_id: activeAfterFailure.active_eval_run_id ?? null,
        evolve_provenance: activeAfterFailure.evolve_provenance ?? null,
        healthStatus: failStatus,
        checks: withResumeGenerationCheck(failChecks, failBlockedReason, state.lastResumeGeneration ?? 0),
        metrics: failMetrics ?? undefined,
        blockedReason: failBlockedReason,
        reportedAt: failTime.toISOString(),
        lastVerifiedAt: failVerifiedAt,
        privateKeyPem,
        keyId,
      });
      await spokeFetch(`${baseUrl}/spoke/v1/heartbeat`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(postReport),
      }).catch(() => {});
      if (foundryRecovery) {
        return { action: 'blocked', reason: failBlockedReason, rollback: rollbackSummary, postReport };
      }
      if (rollbackProbeFailed || isRollbackDirective) {
        return {
          action: 'rollback_failed',
          error: rolloutError.message,
          rollback: rollbackSummary,
          postReport,
        };
      }
      if (fullRollback) {
        return { action: 'rolled_back', error: rolloutError.message, rollback: rollbackSummary, postReport };
      }
      if (partialRollback) {
        return { action: 'partial_rollback', error: rolloutError.message, rollback: rollbackSummary, postReport };
      }
      throw rolloutError;
    }

    const postRes = await spokeFetch(`${baseUrl}/spoke/v1/heartbeat`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(postReport),
    });
    const postBody = await postRes.json();
    if (!postRes.ok) {
      throw new Error(`Post-rollout heartbeat failed (${postRes.status}): ${postBody.error ?? 'unknown'}`);
    }
    const pinnedDigests = collectPinnedArchiveDigests(directive.archiveDigest, state, appliedState);
    const prunedCacheFiles = archiveCacheDir
      ? pruneArchiveCache(archiveCacheDir, pinnedDigests, maxCachedArchives)
      : [];
    return {
      action: isRollbackDirective
        ? 'rolled_back'
        : (directive.action === 'apply_plan' ? 'applied_plan' : 'applied'),
      directive,
      receipt: finalReceipt,
      appliedReceipts,
      prunedCacheFiles,
      postReport,
      hubResponse: postBody,
    };
  } finally {
    await stopKeepalive();
    rmSync(workDir, { recursive: true, force: true });
  }
}

export function startSpokeDaemon(runtimeCfg, {
  onResult = undefined,
  onError = err => console.error(JSON.stringify({ error: err.message })),
  reconcileFn = reconcileOnce,
} = {}) {
  let inFlight = false;
  let stopped = false;
  let skippedTicks = 0;
  let activeTickPromise = null;
  let lastNoopSignature = null;

  const verbose = Boolean(runtimeCfg?.verbose);
  const handleResult = typeof onResult === 'function'
    ? onResult
    : (res) => {
      if (!verbose && res?.action === 'noop') {
        const sig = `${res.action}:${res.reason ?? 'none'}`;
        if (sig === lastNoopSignature) return;
        lastNoopSignature = sig;
        console.log(JSON.stringify({ action: res.action, reason: res.reason ?? 'none' }));
        return;
      }
      lastNoopSignature = null;
      console.log(JSON.stringify(res));
    };

  const tick = () => {
    if (stopped || inFlight) {
      if (inFlight) skippedTicks += 1;
      return activeTickPromise ?? Promise.resolve();
    }
    inFlight = true;
    const run = (async () => {
      try {
        const res = await reconcileFn(runtimeCfg);
        if (!stopped || res?.action !== 'noop') handleResult(res);
      } catch (err) {
        if (!stopped) onError(err);
      } finally {
        inFlight = false;
        if (activeTickPromise === run) activeTickPromise = null;
      }
    })();
    activeTickPromise = run;
    return run;
  };

  const initialPromise = tick();
  const timer = setInterval(tick, runtimeCfg.intervalMs);

  return {
    initialPromise,
    isInFlight: () => inFlight,
    getSkippedTicks: () => skippedTicks,
    stop() {
      stopped = true;
      clearInterval(timer);
    },
    async drain(graceMs = runtimeCfg?.shutdownGraceMs ?? 30_000) {
      stopped = true;
      clearInterval(timer);
      if (!activeTickPromise) return { drained: true };
      const boundedGrace = Math.max(50, Number(graceMs) || 30_000);
      let timeoutHandle = null;
      const outcome = await Promise.race([
        activeTickPromise.then(() => ({ drained: true })),
        new Promise((resolvePromise) => {
          timeoutHandle = setTimeout(() => resolvePromise({ drained: false }), boundedGrace);
          if (typeof timeoutHandle.unref === 'function') timeoutHandle.unref();
        }),
      ]);
      if (timeoutHandle) clearTimeout(timeoutHandle);
      return outcome;
    },
  };
}

function privateRecoveryPath(path, directory = false) {
  if (typeof path !== 'string' || !isAbsolute(path) || realpathSync(path) !== path) {
    throw new Error('Prepared recovery requires canonical private paths');
  }
  const info = lstatSync(path);
  if (!(directory ? info.isDirectory() : info.isFile()) || info.uid !== process.getuid() || (info.mode & 0o077) !== 0) {
    throw new Error('Prepared recovery paths must be private and owned by the running account');
  }
  return path;
}

function preparedHubUrl(hubUrl) {
  const hub = new URL(hubUrl);
  if (hub.username || hub.password || hub.search || hub.hash ||
      (hub.protocol !== 'https:' && !(hub.protocol === 'http:' && ['localhost','127.0.0.1','[::1]'].includes(hub.hostname)))) {
    throw new Error('Prepared recovery approval requires HTTPS or loopback Hub');
  }
  return hub.href.replace(/\/$/, '');
}

async function openPreparedCommand(config, request, approvalTokenFile) {
  const { receiptFile, installationId, target, customer, stage, hubUrl, privateKeyPem, publisherPublicKeys } = config;
  if (config.daemon || config.readState || !privateKeyPem || !config.requirePublisherSignature || !publisherPublicKeys ||
      !isAbsolute(config.adapter ?? '') || request.installationId !== installationId || request.target !== target) {
    throw new Error('Prepared recovery requires a matching signed one-shot Spoke installation');
  }
  const baseUrl = preparedHubUrl(hubUrl);
  const approvalToken = readFileSync(privateRecoveryPath(approvalTokenFile), 'utf8').trim();
  const ledger = await lockPreparedReceipt(receiptFile);
  return { ledger, baseUrl, headers: {
    'content-type': 'application/json', authorization: `Bearer ${approvalToken}`,
  } };
}

async function lockPreparedReceipt(receiptFile) {
  privateRecoveryPath(receiptFile);
  const parent = privateRecoveryPath(dirname(receiptFile), true);
  const ledgerPath = join(parent, basename(receiptFile) + '.prepared-recovery.sqlite');
  try { writeFileSync(ledgerPath, '', { flag: 'wx', mode: 0o600 }); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  privateRecoveryPath(ledgerPath);
  const { DatabaseSync } = await import('node:sqlite');
  const ledger = new DatabaseSync(ledgerPath);
  try { ledger.exec('BEGIN IMMEDIATE'); }
  catch (error) { ledger.close(); throw error; }
  return ledger;
}

async function preparedHubJson(baseUrl, path, headers, body) {
  const response = await fetch(baseUrl + path, { headers, redirect: 'error', signal: AbortSignal.timeout(15_000),
    ...(body && { method: 'POST', body: JSON.stringify(body) }) });
  const expected = body ? 201 : 200;
  if (response.status !== expected) {
    await response.body?.cancel();
    throw new Error(`Hub refused prepared recovery authorization or readback (HTTP ${response.status})`);
  }
  return response.json();
}

async function reportPreparedRejection(baseUrl, installationId, headers, payload) {
  try {
    await preparedHubJson(baseUrl, `/api/v1/installations/${encodeURIComponent(installationId)}/record-prepared-rejection`, headers, payload);
    return true;
  } catch {
    return false;
  }
}

function readPreparedRequest(file) {
  return JSON.parse(readFileSync(privateRecoveryPath(file), 'utf8'));
}

function preparedForwardAuditPath(receiptFile, requestId) {
  return receiptFile + '.prepared-forward-' + requestId + '.json';
}

function preparedAuditPath(receiptFile, requestId) {
  return receiptFile + '.prepared-recovery-' + requestId + '.json';
}

function validateHistoricalRequest(validate, input) {
  return validate(input, Math.min(Date.now(), typeof input?.expiresAt === 'string' ? Date.parse(input.expiresAt) - 1 : NaN));
}

function requirePredecessorSignature(successor, signature) {
  if (signature?.solution !== preparedRecoveryProduct || signature.kind !== 'solution' ||
      signature.solutionVersion !== successor.previousVersion || signature.archiveDigest !== successor.previousDigest ||
      recoveryFingerprint(signature) !== successor.previousSignatureSha256 || signature.ociImage ||
      signature.evolve_provenance || Object.keys(signature.dependencies ?? {}).length) {
    throw new Error('Original signed predecessor identity mismatch');
  }
}

async function verifyPredecessorBytes(successor, signature, options) {
  requirePredecessorSignature(successor, signature);
  await pullAndVerifyArtifact({ ...options, archiveDigest: successor.previousDigest,
    artifactPath: `/spoke/v1/artifacts/${successor.previousDigest}`, releaseSignature: signature,
    requirePublisherSignature: true, now: () => new Date() });
}

export async function recoverPreparedOnce(config, { requestFile, approvalTokenFile, forward = false }) {
  const input = readPreparedRequest(requestFile);
  // Expired requests can repair an already committed audit, never reenter apply.
  const validate = forward ? validatePreparedForward : validatePreparedRecovery;
  const request = validateHistoricalRequest(validate, input);
  const { receiptFile, installationId, target, customer, stage, privateKeyPem, publisherPublicKeys } = config;
  const { ledger, baseUrl, headers } = await openPreparedCommand(config, request, approvalTokenFile);
  try {
    const heldBytes = readFileSync(receiptFile);
    const heldReceipt = JSON.parse(heldBytes);
    const old = readLocalState(config);
    const audit = forward ? preparedForwardAuditPath(receiptFile, request.requestId) : preparedAuditPath(receiptFile, request.requestId);
    if (forward && (request.customer !== customer || request.stage !== stage)) {
      throw new Error('Named prepared forward customer or stage does not match');
    }
    if (heldReceipt.blockedReason === preparedVerifiedHold && heldReceipt.health?.checks?.preparedRecovery?.id === request.requestId) {
      const prior = readPreparedRequest(audit);
      const actor = await preparedHubJson(baseUrl, '/api/v1/whoami', headers);
      if (!actor.permissions?.includes('approve') || !isNamedApprovalActor(actor.id) || actor.id !== prior.actor ||
          canonicalJson(prior.request) !== canonicalJson(request) ||
          !['verified_pending_receipt', 'recovered_prepared'].includes(prior.action) ||
          prior.marker?.signatureSha256 !== request.signatureSha256 ||
          canonicalJson(prior.marker) !== canonicalJson(heldReceipt.health.checks.preparedRecovery) ||
          old.ontologyRelease !== request.prepared.release || old.archiveDigest !== request.digest) {
        throw new Error('Committed prepared recovery audit does not match');
      }
      writeJsonAtomic0600(audit, { ...prior, action: 'recovered_prepared', finishedAt: prior.finishedAt ?? new Date().toISOString() }, true);
      return { action: 'already_recovered_prepared', reason: preparedVerifiedHold };
    }
    validate(request);
    const firstOnboarding = forward && request.firstOnboarding === true;
    const localBaselineMatches = firstOnboarding
      ? isFirstOnboardingHeldReceipt(heldReceipt, old)
      : old.ontologyRelease === request.baselineRelease;
    if (createHash('sha256').update(heldBytes).digest('hex') !== request.receiptSha256 ||
        heldReceipt.blockedReason !== preparedRecoveryHold || heldReceipt.failedTargetDigest !== (request.successor?.previousDigest ?? request.digest) ||
        ((!forward || heldReceipt.health?.checks?.interruptedPreparedSignature != null) &&
          heldReceipt.health?.checks?.interruptedPreparedSignature !== (request.successor?.previousSignatureSha256 ?? request.signatureSha256)) ||
        (forward && heldReceipt.installation?.anchorInstallationId != null &&
          heldReceipt.installation.anchorInstallationId !== request.anchorInstallationId) ||
        old.solution !== preparedRecoveryProduct || !localBaselineMatches ||
        old.archiveDigest === request.digest) {
      throw new Error('Local receipt does not match the approved inactive prepared recovery');
    }
    const authorize = async () => {
      const { request: approved, actor, releaseSignature, previousSignature, stage: approvedStage, customer: approvedCustomer,
        firstOnboarding: approvedFirstOnboarding } =
        await preparedHubJson(baseUrl, `/api/v1/installations/${encodeURIComponent(installationId)}/authorize-prepared-${forward ? 'forward' : 'recovery'}`, headers, request);
      if (canonicalJson(approved) !== canonicalJson(request) || !isNamedApprovalActor(actor) ||
          approvedStage !== stage || approvedCustomer !== customer ||
          Boolean(approvedFirstOnboarding) !== firstOnboarding ||
          releaseSignature?.solution !== preparedRecoveryProduct || releaseSignature.kind !== 'solution' ||
          releaseSignature.archiveDigest !== request.digest || recoveryFingerprint(releaseSignature) !== request.signatureSha256 || releaseSignature.ociImage ||
          releaseSignature.evolve_provenance || Object.keys(releaseSignature.dependencies ?? {}).length) {
        throw new Error('Hub did not authorize the exact signed prepared recovery');
      }
      if (request.successor) {
        requirePredecessorSignature(request.successor, previousSignature);
        if (releaseSignature.solutionVersion !== request.successor.version) throw new Error('Wrong successor version');
      }
      return { actor, releaseSignature, previousSignature };
    };
    const { actor, releaseSignature, previousSignature } = await authorize();
    const prior = forward && existsSync(audit) ? readPreparedRequest(audit) : null;
    if (prior && (prior.actor !== actor || canonicalJson(prior.request) !== canonicalJson(request) ||
        prior.heldReceiptBase64 !== heldBytes.toString('base64'))) {
      throw new Error('Prepared forward audit does not match this authorization');
    }
    const started = { request, actor, startedAt: prior?.startedAt ?? new Date().toISOString(),
      originalDiagnostics: rolloutDiagnostics({ diagnostics: heldReceipt.health?.checks?.foundryDiagnostics }),
      ...(firstOnboarding && { firstOnboarding: true }),
      ...(forward && { heldReceiptBase64: heldBytes.toString('base64') }) };
    if (!prior) writeJsonAtomic0600(audit, { ...started, status: 'authorized' }, true);
    const workDir = mkdtempSync(join(tmpdir(), 'mdn-prepared-recovery-'));
    let checkpointWritten = false;
    const readbackOnly = Boolean(prior && prior.status !== 'authorized');
    let applyStarted = readbackOnly;
    try {
      const archivePath = await pullAndVerifyArtifact({ baseUrl, installationId, archiveDigest: request.digest,
        artifactPath: `/spoke/v1/artifacts/${request.digest}`, releaseSignature, privateKeyPem, publisherPublicKeys,
        requirePublisherSignature: true, workDir, now: () => new Date() });
      if (request.successor) {
        await verifyPredecessorBytes(request.successor, previousSignature, { baseUrl, installationId, privateKeyPem, publisherPublicKeys, workDir });
      }
      validate(request);
      if (forward) await authorize();
      if (!readFileSync(receiptFile).equals(heldBytes)) throw new Error('Held receipt changed before recovery');
      const env = buildAdapterEnv({ migrationMode: releaseSignature.migration?.mode ?? 'maintenance',
        productName: preparedRecoveryProduct, productVersion: releaseSignature.solutionVersion, productKind: 'solution' });
      if (!readbackOnly) {
        if (forward) {
          if (request.successor) {
            // An older adapter cannot silently ignore the extra approval scope.
            const proof = JSON.parse(await runAdapterAsync(config.adapter,
              ['preflight', target, request.digest, archivePath],
              { ...env, MDN_PREPARED_FORWARD: JSON.stringify(request) }, resolveAdapterTimeoutMs(config)));
            if (proof?.protocol !== 'mdn-company-rollout-v1' || proof.target !== target || proof.digest !== request.digest ||
                proof.status !== 'ready' || canonicalJson(proof.successor ?? null) !== canonicalJson(request.successor) ||
                canonicalJson(proof.recovery ?? null) !== canonicalJson(request.prepared)) {
              throw new Error('Prepared successor evaluation preflight did not match');
            }
            validate(request);
            await authorize();
            if (!readFileSync(receiptFile).equals(heldBytes)) throw new Error('Held receipt changed after successor preflight');
          }
          writeJsonAtomic0600(audit, { ...started, status: 'apply_started' }, true);
          applyStarted = true;
          env.MDN_PREPARED_FORWARD = JSON.stringify(request);
        } else {
          env.MDN_PREPARED_RECOVERY = JSON.stringify(request);
        }
      }
      const result = JSON.parse(await runAdapterAsync(config.adapter,
        [readbackOnly ? 'verify' : 'apply', target, request.digest, archivePath], env, resolveAdapterTimeoutMs(config)));
      const diagnostics = rolloutDiagnostics(result);
      if (result.target !== target || result.digest !== request.digest || result.protocol !== 'mdn-company-rollout-v1' ||
          result.status !== 'verified' || (!readbackOnly && canonicalJson(result.recovery) !== canonicalJson(request.prepared)) ||
          result.installation?.release !== request.prepared.release || result.installation.resident?.version !== releaseSignature.solutionVersion ||
          result.installation.workshop?.id !== request.prepared.installationId ||
          result.installation.workshop?.bundleDigest !== request.prepared.bundleDigest ||
          (forward && result.installation.anchorInstallationId !== request.anchorInstallationId) ||
          (prior?.marker && recoveryFingerprint(result.installation) !== prior.marker.installationSha256)) {
        const rejection = extractPreparedRejection(result, diagnostics, readbackOnly ? 'verify' : 'apply');
        const hubRejectionRecorded = await reportPreparedRejection(baseUrl, installationId, headers, {
          requestId: request.requestId, forward, rejection, diagnostics,
        });
        return finish({
          action: 'blocked', reason: 'PREPARED_RECOVERY_NOT_VERIFIED', rejection, diagnostics, hubRejectionRecorded,
        });
      }
      if (!readFileSync(receiptFile).equals(heldBytes)) throw new Error('Held receipt changed during recovery');
      const recoveredInst = isPlainObject(result.installation) ? result.installation : {};
      const recFoundryVersion = nonEmptyString(recoveredInst.foundryVersion ?? recoveredInst.foundry?.version)
        ?? old.foundryVersion
        ?? null;
      const recFoundryEngineDigest = extractReceiptEngineCoreDigest(recoveredInst)
        ?? old.foundryEngineDigest
        ?? undefined;
      const recOntologyRelease = extractReceiptOntologyRelease(recoveredInst) ?? recoveredInst.release;
      const recDefinitionDigest = extractReceiptDefinitionDigest(recoveredInst);
      const recImplementationDigest = extractReceiptImplementationDigest(recoveredInst);
      const recActiveCandidateDigest = nonEmptyString(
        recoveredInst.active_candidate_digest ?? recoveredInst.activeCandidateDigest,
      ) ?? null;
      const recActiveProposalId = nonEmptyString(
        recoveredInst.active_proposal_id ?? recoveredInst.activeProposalId,
      ) ?? null;
      const recActiveEvalRunId = nonEmptyString(
        recoveredInst.active_eval_run_id ?? recoveredInst.activeEvalRunId,
      ) ?? null;
      const recEvolveProvenance = isPlainObject(recoveredInst.evolve_provenance)
        ? cloneJson(recoveredInst.evolve_provenance)
        : null;
      const recFoundryCandidateDigest = extractReceiptCandidateBundleDigest(recoveredInst)
        ?? recActiveCandidateDigest
        ?? null;
      const recProjection = nonEmptyString(recoveredInst.projection ?? recoveredInst.projectionFingerprint)
        ?? old.projectionFingerprint
        ?? null;
      const recDomains = mergeReceiptDomains({
        config,
        priorDomains: old.domains,
        inst: recoveredInst,
        isMainMutation: true,
        primaryOntology: nonEmptyString(recoveredInst?.alignment?.ontology ?? recoveredInst?.ontology)
          ?? old.primaryOntology
          ?? null,
        resolvedPrimaryPins: {
          foundryVersion: typeof recFoundryVersion === 'string' && recFoundryVersion.trim()
            ? recFoundryVersion.trim().split('+')[0]
            : null,
          ontologyRelease: recOntologyRelease,
          definitionDigest: recDefinitionDigest,
          implementationDigest: recImplementationDigest,
          engineCoreDigest: recFoundryEngineDigest ?? null,
          activeCandidateDigest: recFoundryCandidateDigest,
        },
      });
      const active = {
        ...old,
        solution: preparedRecoveryProduct,
        solutionVersion: releaseSignature.solutionVersion,
        archiveDigest: request.digest,
        foundryVersion: recFoundryVersion,
        ...(recFoundryEngineDigest !== undefined ? { foundryEngineDigest: recFoundryEngineDigest } : {}),
        ontologyRelease: recOntologyRelease,
        definitionDigest: recDefinitionDigest,
        implementationDigest: recImplementationDigest,
        foundryCandidateDigest: recFoundryCandidateDigest,
        domains: recDomains,
        projectionFingerprint: recProjection,
        active_candidate_digest: recActiveCandidateDigest,
        active_proposal_id: recActiveProposalId,
        active_eval_run_id: recActiveEvalRunId,
        evolve_provenance: recEvolveProvenance,
        components: {
          ...old.components,
          [preparedRecoveryProduct]: {
            kind: 'solution',
            version: releaseSignature.solutionVersion,
            archiveDigest: request.digest,
          },
        },
      };
      const blockedReason = preparedVerifiedHold;
      const marker = { id: request.requestId, applied: true, signatureSha256: request.signatureSha256,
        ...(request.successor && { successorSha256: recoveryFingerprint(request.successor) }),
        ...(forward && { anchorInstallationId: request.anchorInstallationId }),
        ...(firstOnboarding && { firstOnboarding: true }),
        installationSha256: recoveryFingerprint(result.installation) };
      const checks = { ...heldReceipt.health?.checks, preparedRecovery: marker };
      writeJsonAtomic0600(audit, { ...started, action: 'verified_pending_receipt', marker }, true);
      checkpointWritten = true;
      writeJsonAtomic0600(receiptFile, buildPersistedReceipt(heldReceipt, result.installation, active, {
        lastVerifiedAt: null, healthStatus: 'unhealthy', checks, blockedReason, failedTargetDigest: null,
      }), true);
      const report = buildFleetReport({ installationId, customer, stage, ...active,
        healthStatus: 'unhealthy', checks, blockedReason, lastVerifiedAt: null, reportedAt: new Date().toISOString(),
        privateKeyPem, keyId: config.keyId ?? 'spoke-default' });
      const heartbeat = await spokeFetch(`${baseUrl}/spoke/v1/heartbeat`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(report),
        signal: AbortSignal.timeout(15_000),
      }).catch(() => null);
      return finish({ action: 'recovered_prepared', reason: blockedReason, heartbeatAccepted: heartbeat?.ok === true }, marker);
    } catch (error) {
      if (checkpointWritten) throw error;
      const { rejection, diagnostics } = extractPreparedRejectionFromError(error, applyStarted ? 'apply' : 'preflight');
      const hubRejectionRecorded = await reportPreparedRejection(baseUrl, installationId, headers, {
        requestId: request.requestId, forward, rejection, diagnostics,
      });
      return finish({
        action: 'blocked', reason: 'PREPARED_RECOVERY_NOT_VERIFIED', rejection,
        ...(Object.keys(diagnostics).length > 0 && { diagnostics }), hubRejectionRecorded,
      });
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }

    function finish(result, marker) {
      if (result.action === 'blocked' && prior?.action === 'verified_pending_receipt') return result;
      const retry = forward && result.action === 'blocked' && !applyStarted;
      writeJsonAtomic0600(audit, { ...started, ...result, ...(marker && { marker }),
        ...(retry && { status: 'authorized' }), finishedAt: new Date().toISOString() }, true);
      return result;
    }
  } finally {
    ledger.close();
  }
}

function preparedUnlockAuditPath(receiptFile, id) {
  return receiptFile + '.prepared-unlock-' + id + '.json';
}

function isValidIsoVerifiedAt(val) {
  return typeof val === 'string' && val.trim() !== '' && Number.isFinite(Date.parse(val));
}

function isVerifiedHealthyProbeResult(probe) {
  return Boolean(
    probe?.ok === true &&
      probe.healthStatus === 'healthy' &&
      isValidIsoVerifiedAt(probe.lastVerifiedAt),
  );
}

function closedPreparedRecoveryAudit(audit, marker) {
  return audit.action === 'recovered_prepared' && isNamedApprovalActor(audit.actor) &&
    Number.isFinite(Date.parse(audit.finishedAt)) && Boolean(marker) && canonicalJson(audit.marker ?? null) === canonicalJson(marker);
}

export async function unlockPreparedOnce(config, { requestFile, approvalTokenFile }) {
  const request = validateHistoricalRequest(validatePreparedUnlock, readPreparedRequest(requestFile));
  const { receiptFile, installationId, customer, stage, target, privateKeyPem, publisherPublicKeys } = config;
  const { ledger, baseUrl, headers } = await openPreparedCommand(config, request, approvalTokenFile);
  try {
    const heldBytes = readFileSync(receiptFile);
    const held = JSON.parse(heldBytes);
    const state = readLocalState(config);
    const marker = held.health?.checks?.preparedRecovery;
    const audit = preparedUnlockAuditPath(receiptFile, request.requestId);
    if (held.blockedReason === preparedUnlockFence && canonicalJson(held.preparedUnlockPending ?? null) ===
        canonicalJson(preparedUnlockMarker(request))) {
      const prior = readPreparedRequest(audit);
      const actor = await preparedHubJson(baseUrl, '/api/v1/whoami', headers);
      if (!actor.permissions?.includes('approve') || !isNamedApprovalActor(actor.id) || actor.id !== prior.actor || prior.hubUrl !== baseUrl ||
          !isValidIsoVerifiedAt(prior.verifiedAt) ||
          canonicalJson(prior.request) !== canonicalJson(request)) throw new Error('Committed prepared unlock audit does not match');
      return { action: 'already_prepared_unlock_verified', hubResumeRequired: true };
    }
    validatePreparedUnlock(request);
    if (held.blockedReason !== preparedVerifiedHold ||
        createHash('sha256').update(heldBytes).digest('hex') !== request.receiptSha256 ||
        marker?.id !== request.recoveryId || marker.applied !== true ||
        marker.signatureSha256 !== request.signatureSha256 || marker.installationSha256 !== request.installationSha256 ||
        state.solution !== preparedRecoveryProduct || state.archiveDigest !== request.digest ||
        state.ontologyRelease !== request.prepared.release) {
      throw new Error('Local receipt does not match the verified held recovery');
    }
    const recovery = readPreparedRequest(marker.anchorInstallationId ?
      preparedForwardAuditPath(receiptFile, request.recoveryId) : preparedAuditPath(receiptFile, request.recoveryId));
    if (!closedPreparedRecoveryAudit(recovery, marker) ||
        recovery.request?.requestId !== request.recoveryId ||
        ['installationId', 'target', 'digest', 'baselineRelease', 'signatureSha256'].some(key => recovery.request[key] !== request[key]) ||
        canonicalJson(recovery.request.prepared) !== canonicalJson(request.prepared) ||
        canonicalJson(recovery.request.successor ?? null) !== canonicalJson(request.successor ?? null) ||
        (request.successor && marker.successorSha256 !== recoveryFingerprint(request.successor)) ||
        recovery.request.anchorInstallationId !== marker.anchorInstallationId ||
        request.anchorInstallationId !== marker.anchorInstallationId ||
        Boolean(recovery.request.firstOnboarding) !== Boolean(marker.firstOnboarding) ||
        Boolean(request.firstOnboarding) !== Boolean(marker.firstOnboarding) ||
        (marker.anchorInstallationId && (recovery.request.customer !== customer || recovery.request.stage !== stage ||
          request.customer !== customer || request.stage !== stage))) {
      throw new Error('Original prepared recovery audit does not match');
    }
    const actor = await preparedHubJson(baseUrl, '/api/v1/whoami', headers);
    if (!actor.permissions?.includes('approve') || !isNamedApprovalActor(actor.id)) {
      throw new Error('Prepared unlock requires Hub approve permission from a named principal');
    }
    const releases = await preparedHubJson(baseUrl, '/api/v1/releases?solution=' + preparedRecoveryProduct, headers);
    const release = releases.find(item => item.archiveDigest === request.digest);
    const signature = release?.signature;
    if (!signature || release.recalled || recoveryFingerprint(signature) !== request.signatureSha256 ||
        signature.solution !== preparedRecoveryProduct || signature.solutionVersion !== state.solutionVersion ||
        signature.kind !== 'solution' || signature.archiveDigest !== request.digest) {
      throw new Error('Original signed release is unavailable for prepared unlock');
    }
    const workDir = mkdtempSync(join(tmpdir(), 'mdn-prepared-unlock-'));
    try {
      if (request.successor) {
        const previous = releases.find(item => item.archiveDigest === request.successor.previousDigest);
        if (!previous || previous.recalled) throw new Error('Original signed predecessor unavailable');
        await verifyPredecessorBytes(request.successor, previous.signature, { baseUrl, installationId, privateKeyPem, publisherPublicKeys, workDir });
      }
      const archivePath = await pullAndVerifyArtifact({ baseUrl, installationId, archiveDigest: request.digest,
        artifactPath: `/spoke/v1/artifacts/${request.digest}`, releaseSignature: signature, privateKeyPem,
        publisherPublicKeys, requirePublisherSignature: true, workDir, now: () => new Date() });
      const env = buildAdapterEnv({ migrationMode: signature.migration?.mode ?? 'maintenance',
        productName: preparedRecoveryProduct, productVersion: signature.solutionVersion, productKind: 'solution' });
      const verified = JSON.parse(await runAdapterAsync(config.adapter, ['verify', target, request.digest, archivePath],
        env, resolveAdapterTimeoutMs(config)));
      if (verified.protocol !== 'mdn-company-rollout-v1' || verified.status !== 'verified' ||
          verified.target !== target || verified.digest !== request.digest || !verified.installation?.anchorInstallationId ||
          recoveryFingerprint(verified.installation) !== request.installationSha256) {
        throw new Error('Independent recovery readback does not match the held installation');
      }
      const configuredProbes = config.healthProbes ?? config.probes;
      const http = configuredProbes?.http ?? (config.healthUrl ? [{ url: config.healthUrl }] : []);
      const foundry = Array.isArray(configuredProbes?.foundry) ? configuredProbes.foundry : [];
      const health = await runConfiguredProbes(
        {
          allowRelaxedTokenFilePermissions: config.allowRelaxedTokenFilePermissions,
          healthProbes: { http, ...(foundry.length > 0 ? { foundry } : {}) },
        },
        state,
      );
      if (!health?.ok) throw new Error('Prepared unlock requires passing configured read-only HTTP health probes');
      if (!isVerifiedHealthyProbeResult(health)) {
        throw new Error(
          `Prepared unlock requires healthy (non-degraded) read-only health probes with a verified timestamp (got status=${health.healthStatus ?? 'unknown'}, lastVerifiedAt=${health.lastVerifiedAt ?? 'null'})`,
        );
      }
      validatePreparedUnlock(request);
      const authorized = await preparedHubJson(baseUrl, `/api/v1/installations/${encodeURIComponent(installationId)}/authorize-prepared-unlock`, headers, request);
      if (authorized.actor !== actor.id || authorized.stage !== stage || authorized.customer !== customer ||
          canonicalJson(authorized.request) !== canonicalJson(request) || !readFileSync(receiptFile).equals(heldBytes)) {
        throw new Error('Prepared unlock authorization or held receipt changed');
      }
      validatePreparedUnlock(request);
      const pending = preparedUnlockMarker(request);
      const localApproval = { request, actor: actor.id, hubUrl: baseUrl, verifiedAt: health.lastVerifiedAt,
        heldReceiptBase64: heldBytes.toString('base64') };
      if (!existsSync(audit)) {
        writeJsonAtomic0600(audit, localApproval, true);
      } else {
        const prior = readPreparedRequest(audit);
        if (prior.actor !== localApproval.actor || prior.hubUrl !== baseUrl ||
            !isValidIsoVerifiedAt(prior.verifiedAt) ||
            canonicalJson(prior.request) !== canonicalJson(request) ||
            prior.heldReceiptBase64 !== localApproval.heldReceiptBase64) throw new Error('Existing prepared unlock audit does not match');
      }
      writeJsonAtomic0600(receiptFile, {
        ...held, blockedReason: preparedUnlockFence, health: { status: 'unhealthy', lastVerifiedAt: health.lastVerifiedAt, checks: {
          ...held.health.checks, preparedUnlock: pending,
        } }, preparedUnlockPending: pending,
      }, true);
      return { action: 'prepared_unlock_verified', hubResumeRequired: true };
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  } finally {
    ledger.close();
  }
}

async function pollPreparedUnlock(config, state, pending) {
  const { hubUrl, receiptFile, installationId, customer, stage = 'production', target = installationId,
    privateKeyPem, publisherPublicKeys, requirePublisherSignature, keyId = 'spoke-default', now = () => new Date() } = config;
  const blocked = reason => ({ action: 'blocked', reason });
  const ledger = await lockPreparedReceipt(receiptFile);
  try {
    const receipt = readPreparedRequest(receiptFile);
    if (receipt.blockedReason !== preparedUnlockFence || canonicalJson(receipt.preparedUnlockPending ?? null) !== canonicalJson(pending)) {
      return blocked('prepared unlock receipt changed');
    }
    if (typeof pending.id !== 'string' || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(pending.id)) {
      return blocked('prepared unlock marker is invalid');
    }
    const baseUrl = preparedHubUrl(hubUrl);
    const audit = readPreparedRequest(preparedUnlockAuditPath(receiptFile, pending.id));
    const request = validateHistoricalRequest(validatePreparedUnlock, audit.request);
    const marker = receipt.health?.checks?.preparedRecovery;
    const recovery = readPreparedRequest(request.anchorInstallationId ?
      preparedForwardAuditPath(receiptFile, request.recoveryId) : preparedAuditPath(receiptFile, request.recoveryId));
    if (!closedPreparedRecoveryAudit(recovery, marker) || !isNamedApprovalActor(audit.actor) ||
        !isValidIsoVerifiedAt(audit.verifiedAt) ||
        createHash('sha256').update(Buffer.from(audit.heldReceiptBase64 ?? '', 'base64')).digest('hex') !== request.receiptSha256 ||
        baseUrl !== audit.hubUrl || !requirePublisherSignature || !publisherPublicKeys || canonicalJson(preparedUnlockMarker(request)) !== canonicalJson(pending) ||
        request.target !== target || request.installationId !== installationId ||
        (request.anchorInstallationId && (request.anchorInstallationId !== receipt.health?.checks?.preparedRecovery?.anchorInstallationId ||
          Boolean(request.firstOnboarding) !== Boolean(receipt.health?.checks?.preparedRecovery?.firstOnboarding) ||
          Boolean(recovery.request?.firstOnboarding) !== Boolean(request.firstOnboarding) ||
          request.customer !== customer || request.stage !== stage)) ||
        (!request.anchorInstallationId && (receipt.health?.checks?.preparedRecovery?.firstOnboarding !== undefined ||
          request.firstOnboarding !== undefined)) ||
        pending.digest !== state.archiveDigest || pending.release !== state.ontologyRelease ||
        receipt.health?.checks?.preparedRecovery?.signatureSha256 !== pending.signatureSha256) {
      return blocked('prepared unlock audit or publisher trust changed');
    }
    const configuredProbes = config.healthProbes ?? config.probes;
    const http = configuredProbes?.http ?? (config.healthUrl ? [{ url: config.healthUrl }] : []);
    const foundry = Array.isArray(configuredProbes?.foundry) ? configuredProbes.foundry : [];
    const probe = await runConfiguredProbes(
      {
        allowRelaxedTokenFilePermissions: config.allowRelaxedTokenFilePermissions,
        healthProbes: { http, ...(foundry.length > 0 ? { foundry } : {}) },
      },
      state,
      now,
    );
    const probeHealthyVerified = isVerifiedHealthyProbeResult(probe);
    const probeDegraded = Boolean(probe?.ok === true && probe.healthStatus === 'degraded');
    const validProbeVerifiedAt = isValidIsoVerifiedAt(probe?.lastVerifiedAt)
      ? probe.lastVerifiedAt
      : null;
    let reportedAt = now().getTime();
    const heartbeat = async (fenced) => {
      const report = buildFleetReport({ ...state, installationId, customer, stage,
        healthStatus: probeHealthyVerified ? 'healthy' : (probeDegraded ? 'degraded' : 'unhealthy'),
        checks: { ...receipt.health.checks, ...probe?.checks, preparedUnlock: pending,
          preparedUnlockAuditClosed: pending.approvalSha256 },
        blockedReason: fenced ? preparedUnlockFence : null, lastVerifiedAt: validProbeVerifiedAt,
        reportedAt: new Date(reportedAt++).toISOString(), privateKeyPem, keyId });
      const response = await spokeFetch(baseUrl + '/spoke/v1/heartbeat', {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(report),
        signal: AbortSignal.timeout(15_000),
      });
      const { directive } = await response.json();
      if (!response.ok) throw new Error(`Hub prepared unlock heartbeat failed (HTTP ${response.status})`);
      return { report, directive };
    };
    let result = await heartbeat(!receipt.preparedUnlockReady || !probeHealthyVerified);
    const permitted = reason => {
      const signed = result.directive?.releaseSignature;
      return result.directive?.action === 'noop' && result.directive.reason === reason &&
        result.directive.archiveDigest === pending.digest && canonicalJson(result.directive.preparedUnlock ?? null) === canonicalJson(pending) &&
        signed?.archiveDigest === pending.digest && signed.solution === state.solution && signed.solutionVersion === state.solutionVersion &&
        recoveryFingerprint(signed) === pending.signatureSha256 && verifyReleaseAttestationWithKeyring(signed, publisherPublicKeys).valid;
    };
    if (!probeHealthyVerified) {
      return {
        ...blocked(probeDegraded ? 'prepared unlock requires healthy non-degraded health probe' : 'prepared unlock health probe failed'),
        ...result,
      };
    }
    if (!receipt.preparedUnlockReady) {
      if (!permitted('prepared_resume_permitted')) return { ...blocked(result.directive?.reason ?? 'prepared resume not authorized'), ...result };
      receipt.preparedUnlockReady = true;
      writeJsonAtomic0600(receiptFile, receipt, true);
      result = await heartbeat(false);
    }
    if (!permitted('in_sync')) return { ...blocked(result.directive?.reason ?? 'prepared resume not committed'), ...result };
    delete receipt.preparedUnlockPending;
    delete receipt.preparedUnlockReady;
    writeJsonAtomic0600(receiptFile, { ...receipt, blockedReason: null, lastVerifiedAt: probe.lastVerifiedAt,
      health: { status: 'healthy', checks: result.report.health.checks, lastVerifiedAt: probe.lastVerifiedAt } }, true);
    return { action: 'noop', reason: 'in_sync', ...result };
  } finally {
    ledger.close();
  }
}

function parseFlags(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    if (eq > 0) out[arg.slice(2, eq)] = arg.slice(eq + 1);
    else if (argv[i + 1] !== undefined && !argv[i + 1].startsWith('--')) out[arg.slice(2)] = argv[++i];
    else out[arg.slice(2)] = true;
  }
  return out;
}

function parseSpokeJson(text, name) {
  try {
    return JSON.parse(text);
  } catch {
    // SyntaxError may include part of a credential or private key.
    throw new Error(`Invalid ${name} JSON`);
  }
}

function parsePublisherKeys(raw) {
  if (raw == null) return null;
  if (typeof raw === 'string') {
    if (!raw.trim()) throw new Error('Empty publisher keyring. Set publisherPublicKeys or APOLLO_PUBLISHER_PUBLIC_KEY.');
    if (!raw.trimStart().startsWith('{')) return raw;
    raw = parseSpokeJson(raw, 'publisher keyring');
  }
  const keys = isPlainObject(raw.keys) ? raw.keys : raw;
  const revoked = raw.revokedKeyIds;
  if (!isPlainObject(keys) || !Object.values(keys).every(nonEmptyString) ||
      (revoked !== undefined && (!Array.isArray(revoked) || !revoked.every(nonEmptyString)))) {
    throw new Error('Invalid publisher keyring. Check keys and revokedKeyIds.');
  }
  return raw;
}

function spokeSwitch(value, name) {
  if (value == null) return undefined;
  if (value === true || value === 'true' || value === '1' || value === 1) return true;
  if (value === false || value === 'false' || value === '0' || value === 0) return false;
  throw new Error(`Invalid ${name}. Expected true, false, 1 or 0.`);
}

function spokeNumber(sources, fallback, { minimum = 100, allowZero = false, maximum = 2_147_483_647 } = {}) {
  const source = sources.find(([, value]) => value != null);
  if (!source) return fallback;
  const [name, raw] = source;
  const value = typeof raw === 'string' && /^\d+$/.test(raw) ? Number(raw) : raw;
  // Node timers turn out-of-range delays into a one-millisecond loop.
  if (!Number.isSafeInteger(value) || value < 0 || (!allowZero && value === 0) || value > maximum) {
    console.warn(`Invalid ${name}. Using the default.`);
    return fallback;
  }
  return Math.max(minimum, value);
}

function validateSpokeProbes(healthProbes, source) {
  if (!isPlainObject(healthProbes)) throw new Error(`${source} must be an object`);
  for (const group of ['http', 'commands', 'foundry']) {
    if (healthProbes[group] === undefined) continue;
    if (!Array.isArray(healthProbes[group])) throw new Error(`${source}.${group} must be an array`);
    for (const [i, probe] of healthProbes[group].entries()) {
      const path = `${source}.${group}[${i}]`;
      if (!isPlainObject(probe)) throw new Error(`${path} must be an object`);
      if (probe.timeoutMs != null) probe.timeoutMs = spokeNumber([[`${path}.timeoutMs`, probe.timeoutMs]], 5000);
    }
  }
}

export function loadSpokeRuntimeConfig(flags = {}, environment = process.env) {
  const env = {};
  for (const [key, raw] of Object.entries(environment)) {
    if (!key.startsWith('APOLLO_') && key !== 'MDN_ADAPTER_TIMEOUT_MS') continue;
    const value = raw?.trim();
    // An explicitly empty keyring must not turn signature verification off.
    if (value || key === 'APOLLO_PUBLISHER_PUBLIC_KEYS') env[key] = value;
  }
  for (const flag of [
    'config', 'desired-state-cache', 'local-airgap-dir', 'decryption-key-file', 'decryption-kek',
    'decryption-recipient-id', 'metrics-url', 'secrets-dir', 'config-dir', 'recover-prepared',
    'forward-prepared', 'unlock-prepared', 'approval-token-file',
  ]) {
    if (flags[flag] !== undefined && !nonEmptyString(flags[flag])) throw new Error(`--${flag} requires a value`);
  }
  const configPath = flags.config ?? env.APOLLO_SPOKE_CONFIG;
  const cfg = configPath ? parseSpokeJson(readFileSync(configPath, 'utf8'), 'Spoke config') : {};
  if (!isPlainObject(cfg)) throw new Error('Spoke config must be a JSON object');
  const envJson = key => env[key] ? parseSpokeJson(env[key], key) : undefined;
  const enabled = (field, key, flag) =>
    (flag ? spokeSwitch(flags[flag], '--' + flag) : undefined)
    ?? spokeSwitch(cfg[field], field)
    ?? spokeSwitch(env[key], key);
  const hubUrl = cfg.hubUrl ?? env.APOLLO_HUB_URL ?? null;
  const installationId = cfg.installationId ?? env.APOLLO_INSTALLATION_ID ?? null;
  const customer = cfg.customer ?? env.APOLLO_CUSTOMER ?? null;
  const stage = cfg.stage ?? env.APOLLO_STAGE ?? 'production';
  const target = cfg.target ?? env.APOLLO_TARGET ?? installationId;
  const solution = cfg.solution ?? env.APOLLO_SOLUTION;
  const adapter = cfg.adapter ?? env.APOLLO_ADAPTER;
  const receiptFile = cfg.receiptFile ?? env.APOLLO_RECEIPT_FILE;
  const releaseFile = cfg.releaseFile ?? env.APOLLO_RELEASE_FILE;
  const archiveCacheDir = cfg.archiveCacheDir ?? env.APOLLO_ARCHIVE_CACHE ?? null;
  const maxCachedArchives = spokeNumber([
    ['maxCachedArchives', cfg.maxCachedArchives], ['APOLLO_MAX_CACHED_ARCHIVES', env.APOLLO_MAX_CACHED_ARCHIVES],
  ], 5, { minimum: 0, allowZero: true, maximum: Number.MAX_SAFE_INTEGER });
  const privateKeyFile = cfg.privateKeyFile ?? env.APOLLO_SPOKE_PRIVATE_KEY;
  const privateKeyPem = cfg.privateKeyPem ?? (privateKeyFile ? readFileSync(privateKeyFile, 'utf8') : null);
  const publisherPublicKeyFile = cfg.publisherPublicKeyFile ?? env.APOLLO_PUBLISHER_PUBLIC_KEY;
  const keyId = cfg.keyId ?? env.APOLLO_SPOKE_KEY_ID ?? 'spoke-default';
  const publisherPublicKeys = parsePublisherKeys(cfg.publisherPublicKeys ?? (
    publisherPublicKeyFile ? readFileSync(publisherPublicKeyFile, 'utf8') : env.APOLLO_PUBLISHER_PUBLIC_KEYS
  ));
  const requirePublisherSignature = enabled('requirePublisherSignature', 'APOLLO_REQUIRE_PUBLISHER_SIGNATURE')
    ?? Boolean(publisherPublicKeys);
  const rollbackOnFailure = enabled('rollbackOnFailure', 'APOLLO_ROLLBACK_ON_FAILURE') ?? false;
  const allowIrreversibleRollback = enabled('allowIrreversibleRollback', 'APOLLO_ALLOW_IRREVERSIBLE_ROLLBACK', 'allow-irreversible-rollback') ?? false;
  const decryptionKeyFile = flags['decryption-key-file'] ?? cfg.decryptionKeyFile ?? env.APOLLO_DECRYPTION_KEY_FILE;
  const decryptionPrivateKeyPem = cfg.decryptionPrivateKeyPem
    ?? env.APOLLO_DECRYPTION_PRIVATE_KEY_PEM
    ?? (decryptionKeyFile ? readFileSync(decryptionKeyFile, 'utf8') : env.APOLLO_DECRYPTION_PRIVATE_KEY);
  const decryptionKek = flags['decryption-kek'] ?? cfg.decryptionKek ?? env.APOLLO_DECRYPTION_KEK;
  const decryptionRecipientId = flags['decryption-recipient-id'] ?? cfg.decryptionRecipientId ?? env.APOLLO_DECRYPTION_RECIPIENT_ID;
  const desiredStateCacheFile = flags['desired-state-cache'] ?? cfg.desiredStateCacheFile ?? env.APOLLO_DESIRED_STATE_CACHE;
  const localAirgapDir = flags['local-airgap-dir'] ?? cfg.localAirgapDir ?? env.APOLLO_LOCAL_AIRGAP_DIR;
  const offlineReconcile = enabled('offlineReconcile', 'APOLLO_OFFLINE_RECONCILE', 'offline-reconcile')
    ?? Boolean(desiredStateCacheFile || localAirgapDir);
  const maintenanceWindow = cfg.maintenanceWindow ?? envJson('APOLLO_MAINTENANCE_WINDOW');
  if (cfg.suppressionWindows != null && !Array.isArray(cfg.suppressionWindows)) {
    throw new Error('suppressionWindows must be an array');
  }
  const suppressionWindows = cfg.suppressionWindows?.length
    ? cfg.suppressionWindows
    : envJson('APOLLO_SUPPRESSION_WINDOWS') ?? cfg.suppressionWindows;
  if (suppressionWindows != null && !Array.isArray(suppressionWindows)) {
    throw new Error('APOLLO_SUPPRESSION_WINDOWS must be an array');
  }
  const healthUrl = cfg.healthUrl ?? env.APOLLO_HEALTH_URL;
  const fileProbes = cfg.healthProbes ?? cfg.probes;
  const healthProbes = fileProbes ?? envJson('APOLLO_HEALTH_PROBES');
  if (healthProbes != null) validateSpokeProbes(healthProbes, fileProbes != null ? 'healthProbes' : 'APOLLO_HEALTH_PROBES');
  const metricsUrl = nonEmptyString(flags['metrics-url'])?.trim() ?? nonEmptyString(cfg.metricsUrl)?.trim() ?? env.APOLLO_METRICS_URL;
  const probeMetrics = cfg.probeMetrics;
  const metricsTimeoutMs = spokeNumber([
    ['--metrics-timeout-ms', flags['metrics-timeout-ms']], ['metricsTimeoutMs', cfg.metricsTimeoutMs],
    ['APOLLO_METRICS_TIMEOUT_MS', env.APOLLO_METRICS_TIMEOUT_MS],
    ['probeMetrics.timeoutMs', probeMetrics?.timeoutMs], ['healthProbes.metricsTimeoutMs', healthProbes?.metricsTimeoutMs],
  ], 5000);
  const secretsDir = nonEmptyString(flags['secrets-dir'])?.trim() ?? nonEmptyString(cfg.secretsDir)?.trim() ?? env.APOLLO_SECRETS_DIR;
  const configDir = nonEmptyString(flags['config-dir'])?.trim() ?? nonEmptyString(cfg.configDir)?.trim() ?? env.APOLLO_CONFIG_DIR;
  const intervalMs = spokeNumber([
    ['--interval-ms', flags['interval-ms']], ['intervalMs', cfg.intervalMs], ['APOLLO_POLL_INTERVAL_MS', env.APOLLO_POLL_INTERVAL_MS],
  ], 30000, { allowZero: true });
  const heartbeatKeepaliveMs = spokeNumber([
    ['--heartbeat-keepalive-ms', flags['heartbeat-keepalive-ms']], ['heartbeatKeepaliveMs', cfg.heartbeatKeepaliveMs],
    ['APOLLO_HEARTBEAT_KEEPALIVE_MS', env.APOLLO_HEARTBEAT_KEEPALIVE_MS],
  ], Math.max(100, Math.min(15000, Math.floor(intervalMs / 2))), { minimum: 50, allowZero: true });
  const adapterTimeoutMs = spokeNumber([
    ['--adapter-timeout-ms', flags['adapter-timeout-ms']], ['adapterTimeoutMs', cfg.adapterTimeoutMs],
    ['MDN_ADAPTER_TIMEOUT_MS', env.MDN_ADAPTER_TIMEOUT_MS], ['APOLLO_ADAPTER_TIMEOUT_MS', env.APOLLO_ADAPTER_TIMEOUT_MS],
  ], DEFAULT_ADAPTER_TIMEOUT_MS);
  const shutdownGraceMs = spokeNumber([
    ['--shutdown-grace-ms', flags['shutdown-grace-ms']], ['shutdownGraceMs', cfg.shutdownGraceMs],
    ['APOLLO_SHUTDOWN_GRACE_MS', env.APOLLO_SHUTDOWN_GRACE_MS],
  ], 30000);
  const verbose = enabled('verbose', 'APOLLO_VERBOSE', 'verbose') ?? false;
  const daemonRequested = enabled('daemon', 'APOLLO_DAEMON', 'daemon') ?? false;
  const daemon = spokeSwitch(flags.once, '--once') ? false : daemonRequested;

  if (!hubUrl || !installationId || !customer || !privateKeyPem) {
    throw new Error(
      'Usage: spoke.mjs --config=/etc/mdn-apollo/spoke.json [--once|--daemon] [--interval-ms=30000] (or set APOLLO_HUB_URL, APOLLO_INSTALLATION_ID, APOLLO_CUSTOMER, APOLLO_SPOKE_PRIVATE_KEY)',
    );
  }

  return {
    ...cfg,
    hubUrl,
    installationId,
    customer,
    stage,
    target,
    ...(solution !== undefined ? { solution } : {}),
    ...(adapter !== undefined ? { adapter } : {}),
    ...(receiptFile !== undefined ? { receiptFile } : {}),
    ...(releaseFile !== undefined ? { releaseFile } : {}),
    archiveCacheDir,
    maxCachedArchives,
    privateKeyPem,
    keyId,
    publisherPublicKeys,
    requirePublisherSignature,
    rollbackOnFailure,
    allowIrreversibleRollback,
    ...(decryptionPrivateKeyPem ? { decryptionPrivateKeyPem } : {}),
    ...(decryptionKek !== null && decryptionKek !== undefined && decryptionKek !== '' ? { decryptionKek } : {}),
    ...(decryptionRecipientId ? { decryptionRecipientId } : {}),
    ...(desiredStateCacheFile !== undefined ? { desiredStateCacheFile } : {}),
    offlineReconcile,
    ...(localAirgapDir !== undefined ? { localAirgapDir } : {}),
    ...(maintenanceWindow !== undefined ? { maintenanceWindow } : {}),
    ...(suppressionWindows !== undefined ? { suppressionWindows } : {}),
    ...(healthUrl ? { healthUrl } : {}),
    ...(healthProbes !== undefined ? { healthProbes } : {}),
    ...(metricsUrl !== undefined ? { metricsUrl } : {}),
    metricsTimeoutMs,
    ...(probeMetrics !== undefined ? { probeMetrics } : {}),
    ...(secretsDir !== undefined ? { secretsDir } : {}),
    ...(configDir !== undefined ? { configDir } : {}),
    intervalMs,
    heartbeatKeepaliveMs,
    adapterTimeoutMs,
    shutdownGraceMs,
    verbose,
    daemon,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.umask(0o077);
  const flags = parseFlags(process.argv.slice(2));
  const runtimeCfg = loadSpokeRuntimeConfig(flags, process.env);
  const onceOnly = spokeSwitch(flags.once, '--once') && !spokeSwitch(flags.daemon, '--daemon');
  if (flags['unlock-prepared']) {
    if (!onceOnly || flags['recover-prepared'] || flags['forward-prepared']) throw new Error('Prepared unlock requires its own --once invocation');
    console.log(JSON.stringify(await unlockPreparedOnce(runtimeCfg, {
      requestFile: flags['unlock-prepared'], approvalTokenFile: flags['approval-token-file'],
    }), null, 2));
  } else if (flags['recover-prepared'] || flags['forward-prepared']) {
    if (!onceOnly || (flags['recover-prepared'] && flags['forward-prepared'])) throw new Error('Prepared recovery requires --once');
    console.log(JSON.stringify(await recoverPreparedOnce(runtimeCfg, {
      requestFile: flags['forward-prepared'] ?? flags['recover-prepared'], approvalTokenFile: flags['approval-token-file'],
      forward: Boolean(flags['forward-prepared']),
    }), null, 2));
  } else if (runtimeCfg.daemon) {
    const runner = startSpokeDaemon(runtimeCfg);
    let shuttingDown = false;
    const shutdown = async () => {
      if (shuttingDown) return;
      shuttingDown = true;
      const { drained } = await runner.drain(runtimeCfg.shutdownGraceMs);
      process.exit(drained ? 0 : 1);
    };
    process.on('SIGTERM', () => { void shutdown(); });
    process.on('SIGINT', () => { void shutdown(); });
    await runner.initialPromise;
  } else {
    console.log(JSON.stringify(await reconcileOnce(runtimeCfg), null, 2));
  }
}
