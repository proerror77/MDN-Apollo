#!/usr/bin/env node
// MDN Apollo Hub HTTP Control Plane Service & Fleet Console Host (v0.10.0).
// Supports PostgreSQL 17 HA backend (--database-url / APOLLO_DATABASE_URL) or zero-dep SQLite (--db / APOLLO_HUB_DB).
// - /api/v1/* & /metrics : Multi-principal RBAC (viewer/operator/approver/admin) via Bearer token (SHA-256 + timing-safe).
// - /spoke/v1/* : Spoke Pull Agent APIs authenticated via Ed25519 signatures (fail-closed, dual-key rotation supported).
// - / & /console/* : Strict-CSP Fleet Console Web UI.
import { createServer } from 'node:http';
import { createHash, createPublicKey, randomUUID, verify as cryptoVerify } from 'node:crypto';
import { createReadStream, createWriteStream, existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync } from 'node:fs';
import { dirname, extname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ApolloAuthenticator, isNamedApprovalActor } from './auth.mjs';
import {
  assertEvolveProvenanceDigestIntegrity,
  inspectReleaseArchiveProvenance,
  verifyCandidateDeliveryConvergence,
} from './evolve-provenance.mjs';
import { ADDON_PRODUCT_KINDS } from './fleet-store.mjs';
import { FleetRegistry } from './fleet.mjs';

export { verifyCandidateDeliveryConvergence };
import { assertSafeWebhookUrl, dispatchEventWebhooks, renderPrometheusMetrics } from './observability.mjs';
import { PgFleetRegistry } from './pg-fleet.mjs';
import { ApolloReconciler } from './reconciler.mjs';
import { defaultMigrationMode, fileSha256 } from './signing.mjs';
import { computePlanDigest } from './solver.mjs';
import { findPreparedConfirmationId, findPreparedRequestId, preparedUnlockFence, preparedUnlockMarker, samePreparedUnlock,
  validatePreparedForward, validatePreparedRecovery, validatePreparedRejection, validatePreparedUnlock } from './prepared-recovery.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const HUB_VERSION = (() => {
  try {
    return JSON.parse(readFileSync(join(__dirname, 'package.json'), 'utf8')).version || '0.10.0';
  } catch {
    return '0.10.0';
  }
})();
const sha256Regex = /^[a-f0-9]{64}$/;
const MAX_JSON_BYTES = 1024 * 1024;
const DEFAULT_MAX_ARTIFACT_BYTES = 2 * 1024 * 1024 * 1024; // 2 GiB
const MAX_VERIFIED_ARTIFACT_CACHE = 4096;
const SPOKE_AUTH_MAX_SKEW_MS = 5 * 60 * 1000;

const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
].join('; ');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function sendJson(res, statusCode, payload, { closeConnection = false } = {}) {
  const body = JSON.stringify(payload, null, 2);
  if (closeConnection) {
    res.shouldKeepAlive = false;
  }
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...(closeConnection ? { connection: 'close' } : {}),
  });
  res.end(body);
}

async function drainRequestBounded(req, maxDrainBytes = 4 * 1024 * 1024) {
  if (req.complete || req.destroyed) return true;
  let drained = 0;
  try {
    for await (const chunk of req) {
      drained += chunk.length;
      if (drained > maxDrainBytes) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

function readJsonBody(req) {
  return new Promise((resolvePromise, rejectPromise) => {
    const chunks = [];
    let total = 0;
    req.on('data', chunk => {
      total += chunk.length;
      if (total > MAX_JSON_BYTES) {
        rejectPromise(Object.assign(new Error('Request body exceeds 1 MiB limit'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolvePromise({});
      try {
        resolvePromise(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        rejectPromise(Object.assign(new Error('Invalid JSON request body'), { statusCode: 400 }));
      }
    });
    req.on('error', rejectPromise);
  });
}

function normalizeArtifactRedirectBaseUrl(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  if (typeof raw !== 'string') throw new Error('artifactRedirectBaseUrl must be a valid HTTP(S) URL');
  let parsed;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new Error(`Invalid artifactRedirectBaseUrl: ${raw}`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('artifactRedirectBaseUrl must use https:// or http://');
  }
  return parsed.toString().replace(/\/+$/, '');
}

export async function verifySpokeArtifactRequest(req, digest, registry, nowMs = Date.now()) {
  const installationId = req.headers['x-apollo-installation'];
  const timestamp = req.headers['x-apollo-timestamp'];
  const signature = req.headers['x-apollo-signature'];
  if (typeof installationId !== 'string' || typeof timestamp !== 'string' || typeof signature !== 'string') {
    return { ok: false, reason: 'missing_spoke_auth_headers' };
  }
  const tsMs = Date.parse(timestamp);
  if (Number.isNaN(tsMs) || Math.abs(nowMs - tsMs) > SPOKE_AUTH_MAX_SKEW_MS) {
    return { ok: false, reason: 'expired_or_invalid_timestamp' };
  }
  const pubPems = typeof registry.getInstallationPublicKeys === 'function'
    ? await registry.getInstallationPublicKeys(installationId)
    : [await registry.getInstallationPublicKey(installationId)].filter(Boolean);
  if (!pubPems || pubPems.length === 0) return { ok: false, reason: 'unregistered_spoke_public_key' };
  const message = Buffer.from(`${installationId}\n${timestamp}\n${digest}`, 'utf8');
  let sigBuf;
  try {
    sigBuf = Buffer.from(signature, 'base64');
  } catch {
    return { ok: false, reason: 'invalid_spoke_signature' };
  }
  for (const pem of pubPems) {
    try {
      if (cryptoVerify(null, message, createPublicKey(pem), sigBuf)) {
        return { ok: true, installationId };
      }
    } catch {
      // Try next registered key (e.g., secondary key during Spoke key rotation).
    }
  }
  return { ok: false, reason: 'invalid_spoke_signature' };
}

const TRANSIENT_STORAGE_ERROR_CODES = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'ETIMEDOUT',
  'EPIPE',
  'ENOTFOUND',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'SQLITE_BUSY',
  'SQLITE_LOCKED',
]);
const INTERNAL_OS_ERROR_CODES = new Set([
  'EACCES',
  'EPERM',
  'ENOSPC',
  'EROFS',
  'EIO',
  'EMFILE',
  'ENFILE',
  'EISDIR',
]);

export function classifyHubError(error) {
  const msg = typeof error?.message === 'string' ? error.message : 'Internal server error';
  const errCode = typeof error?.code === 'string' ? error.code : null;

  if (Number.isInteger(error?.statusCode)) {
    const statusCode = error.statusCode;
    if (statusCode >= 500) {
      return {
        statusCode,
        message: statusCode === 503 ? 'Service temporarily unavailable' : 'Internal server error',
        code: statusCode === 503 ? 'service_unavailable' : 'internal_error',
      };
    }
    return {
      statusCode,
      message: msg,
      ...(errCode ? { code: errCode } : {}),
    };
  }

  // PostgreSQL SQLSTATE (5-char alphanumeric) or pg DatabaseError metadata
  const isPgSqlState = Boolean(errCode && /^[0-9A-Z]{5}$/.test(errCode));
  const isPgUnavailable = isPgSqlState && (
    errCode.startsWith('08') || // Connection exception
    errCode.startsWith('53') || // Insufficient resources
    errCode.startsWith('57')    // Operator intervention / admin shutdown
  );
  const isPgError = isPgSqlState || Boolean(error?.severity && error?.routine);

  // Node SQLite errors
  const isSqliteError = errCode === 'ERR_SQLITE_ERROR' ||
    error?.errcode !== undefined ||
    /\bSQLITE_[A-Z_]+\b|database is locked|database is not open|disk I\/O error/i.test(msg);
  const isSqliteBusy = /SQLITE_BUSY|SQLITE_LOCKED|database is locked|database is not open/i.test(msg) ||
    error?.errcode === 5 ||
    error?.errcode === 6;

  // Connection / pool unavailable errors
  const isConnUnavailable = Boolean(errCode && TRANSIENT_STORAGE_ERROR_CODES.has(errCode)) ||
    /connection terminated|timeout exceeded when trying to connect|cannot use a pool after calling end|client has encountered a connection error|sorry, too many clients/i.test(msg);

  if (isPgUnavailable || isSqliteBusy || isConnUnavailable) {
    return {
      statusCode: 503,
      message: 'Storage backend temporarily unavailable',
      code: 'storage_unavailable',
    };
  }

  if (
    isPgError ||
    isSqliteError ||
    (errCode && INTERNAL_OS_ERROR_CODES.has(errCode)) ||
    error instanceof TypeError ||
    error instanceof ReferenceError ||
    error instanceof RangeError
  ) {
    return {
      statusCode: 500,
      message: 'Internal storage error',
      code: 'internal_error',
    };
  }

  if (/signature verification failed|signature_required/i.test(msg)) {
    return {
      statusCode: 401,
      message: msg,
      ...(errCode ? { code: errCode } : {}),
    };
  }

  return {
    statusCode: 400,
    message: msg,
    ...(errCode ? { code: errCode } : {}),
  };
}

export function createApolloHubServer({
  dbPath = null,
  databaseUrl = null,
  pgSchema = 'apollo',
  artifactDir = null,
  artifactRedirectBaseUrl = process.env.APOLLO_ARTIFACT_REDIRECT_BASE_URL ?? null,
  maxArtifactBytes = Number(process.env.APOLLO_MAX_ARTIFACT_BYTES || DEFAULT_MAX_ARTIFACT_BYTES),
  operatorToken = null,
  principals = [],
  publisherPublicKeys = null,
  requireSignature = false,
  uiDir = join(__dirname, 'ui'),
  hubId = undefined,
  leaseTtlMs = 30_000,
  reconcileIntervalMs = 0,
  defaultHeartbeatTimeoutSeconds = 0,
  allowLoopbackWebhooks = false,
  heartbeatAuditCheckpointMs = undefined,
  maxReportsPerInstallation = undefined,
  reportRetentionMs = undefined,
  nowFn = () => new Date(),
}) {
  const authenticator = new ApolloAuthenticator({ operatorToken, principals });
  if (artifactDir && !isAbsolute(artifactDir)) {
    throw new Error('artifactDir must be an absolute path');
  }
  if (!databaseUrl && !dbPath) {
    throw new Error('createApolloHubServer requires either databaseUrl (PostgreSQL) or dbPath (SQLite)');
  }
  const normalizedRedirectBaseUrl = normalizeArtifactRedirectBaseUrl(artifactRedirectBaseUrl);
  const effectiveMaxArtifactBytes = Math.max(1024, Number(maxArtifactBytes) || DEFAULT_MAX_ARTIFACT_BYTES);

  const counters = { heartbeats: 0, webhooksOk: 0, webhooksErr: 0, artifactHashComputations: 0 };
  const pendingWebhooks = new Set();
  // Memoizes verified immutable staged archives by `(filePath) -> { ino, size, mtimeMs, digest }`
  // so multi-hundred-MB archives are never re-hashed across repeated Spoke pulls unless modified on disk.
  const verifiedArtifactCache = new Map();

  function setCachedVerifiedArtifact(filePath, st, digest) {
    if (verifiedArtifactCache.size >= MAX_VERIFIED_ARTIFACT_CACHE && !verifiedArtifactCache.has(filePath)) {
      const oldestKey = verifiedArtifactCache.keys().next().value;
      if (oldestKey !== undefined) verifiedArtifactCache.delete(oldestKey);
    }
    verifiedArtifactCache.set(filePath, {
      ino: st.ino,
      size: st.size,
      mtimeMs: st.mtimeMs,
      digest,
    });
  }

  async function ensureVerifiedArtifact(filePath, expectedDigest) {
    const st = statSync(filePath);
    const cached = verifiedArtifactCache.get(filePath);
    if (
      cached &&
      cached.ino === st.ino &&
      cached.size === st.size &&
      cached.mtimeMs === st.mtimeMs &&
      cached.digest === expectedDigest
    ) {
      return { ok: true, stat: st, fromCache: true };
    }
    counters.artifactHashComputations += 1;
    const actualSha = await fileSha256(filePath);
    const stAfter = statSync(filePath);
    if (
      actualSha !== expectedDigest ||
      stAfter.ino !== st.ino ||
      stAfter.size !== st.size ||
      stAfter.mtimeMs !== st.mtimeMs
    ) {
      verifiedArtifactCache.delete(filePath);
      return { ok: false, stat: stAfter, fromCache: false };
    }
    setCachedVerifiedArtifact(filePath, stAfter, actualSha);
    return { ok: true, stat: stAfter, fromCache: false };
  }

  // O(1) cached/incremental audit-chain status updated on audit writes and explicit `/api/v1/audit/verify`.
  // Keeps `/metrics` and `/api/v1/overview` strictly O(1) with zero synchronous full-table scans.
  const auditChainStatus = {
    valid: true,
    verified: false,
    status: 'tracked',
    checked: 0,
    lastSeq: 0,
    headHash: 'GENESIS',
    brokenAtSeq: null,
    reason: null,
    verifiedAt: null,
    updatedAt: null,
  };

  function updateAuditStatusFromEvent(event) {
    if (!event) return;
    const seq = Number(event.seq) || 0;
    const nowIso = nowFn().toISOString();
    if (auditChainStatus.valid !== false) {
      if (
        auditChainStatus.lastSeq > 0 &&
        seq === auditChainStatus.lastSeq + 1 &&
        event.prevHash &&
        auditChainStatus.headHash &&
        event.prevHash !== auditChainStatus.headHash
      ) {
        auditChainStatus.valid = false;
        auditChainStatus.status = 'broken';
        auditChainStatus.brokenAtSeq = seq;
        auditChainStatus.reason = 'prev_hash_mismatch';
      } else {
        if (seq > auditChainStatus.lastSeq) {
          auditChainStatus.lastSeq = seq;
          if (event.eventHash) auditChainStatus.headHash = event.eventHash;
        }
        auditChainStatus.checked = Math.max(auditChainStatus.checked + 1, seq);
        auditChainStatus.status = auditChainStatus.verified ? 'incremental' : 'tracked';
      }
    }
    auditChainStatus.updatedAt = nowIso;
  }

  function recordExplicitAuditVerification(result) {
    const nowIso = nowFn().toISOString();
    auditChainStatus.valid = Boolean(result.valid);
    auditChainStatus.verified = true;
    auditChainStatus.status = result.valid ? 'verified' : 'broken';
    auditChainStatus.checked = Number(result.checked) || 0;
    if (result.headHash) auditChainStatus.headHash = result.headHash;
    if (registry._auditCheckpoint?.lastSeq) {
      auditChainStatus.lastSeq = registry._auditCheckpoint.lastSeq;
    }
    auditChainStatus.brokenAtSeq = result.brokenAtSeq ?? null;
    auditChainStatus.reason = result.reason ?? null;
    auditChainStatus.verifiedAt = nowIso;
    auditChainStatus.updatedAt = nowIso;
  }

  function getCachedAuditChain() {
    const cp = registry._auditCheckpoint;
    if (auditChainStatus.valid !== false && cp && cp.lastSeq >= auditChainStatus.lastSeq && cp.lastSeq > 0) {
      auditChainStatus.lastSeq = cp.lastSeq;
      auditChainStatus.headHash = cp.headHash;
      auditChainStatus.checked = Math.max(auditChainStatus.checked, cp.checkedCount);
      auditChainStatus.verified = true;
      if (auditChainStatus.status === 'tracked') {
        auditChainStatus.status = 'verified';
      }
    }
    return {
      valid: auditChainStatus.valid,
      verified: auditChainStatus.verified,
      status: auditChainStatus.status,
      checked: auditChainStatus.checked,
      headHash: auditChainStatus.headHash,
      ...(auditChainStatus.brokenAtSeq !== null ? { brokenAtSeq: auditChainStatus.brokenAtSeq } : {}),
      ...(auditChainStatus.reason !== null ? { reason: auditChainStatus.reason } : {}),
      verifiedAt: auditChainStatus.verifiedAt,
      updatedAt: auditChainStatus.updatedAt,
    };
  }

  const onEvent = (event) => {
    updateAuditStatusFromEvent(event);
    const p = dispatchEventWebhooks({
      registry,
      event,
      allowLoopback: allowLoopbackWebhooks,
      counters,
    }).finally(() => pendingWebhooks.delete(p));
    pendingWebhooks.add(p);
  };

  const storageBackend = databaseUrl ? 'postgresql' : 'sqlite';
  const registryOpts = {
    publisherPublicKeys,
    requireSignature,
    onEvent,
    nowFn,
    ...(heartbeatAuditCheckpointMs !== undefined ? { heartbeatAuditCheckpointMs } : {}),
    ...(maxReportsPerInstallation !== undefined ? { maxReportsPerInstallation } : {}),
    ...(reportRetentionMs !== undefined ? { reportRetentionMs } : {}),
  };
  const registry = databaseUrl
    ? new PgFleetRegistry(databaseUrl, { schema: pgSchema, ...registryOpts })
    : new FleetRegistry(dbPath, registryOpts);

  const reconciler = new ApolloReconciler({
    registry,
    hubId,
    leaseTtlMs,
    defaultHeartbeatTimeoutSeconds,
    nowFn,
  });

  function resolveArtifactPath(digest) {
    if (!artifactDir || !sha256Regex.test(digest)) return null;
    for (const candidate of [
      join(artifactDir, `${digest}.tar.gz`),
      join(artifactDir, `${digest}.tgz`),
      join(artifactDir, digest),
    ]) {
      if (existsSync(candidate) && statSync(candidate).isFile()) return candidate;
    }
    return null;
  }

  function hasDeliverableArtifact(digest) {
    return Boolean(resolveArtifactPath(digest) || normalizedRedirectBaseUrl);
  }

  async function evaluateSpokeDirective(installationId, now) {
    const entry = await registry.statusOne(installationId);
    const desiredDigest = entry.desired.archiveDigest;
    const actualDigest = entry.actual?.archiveDigest ?? null;
    // A guarded recovery hold also prevents a recall from applying a fallback archive.
    const recoveryHold = [entry.pauseReason, entry.blockedReason]
      .find(reason => /^(?:circuit_breaker: |auto_paused: )?foundry_recovery_hold:/.test(reason ?? ''));
    const pendingUnlock = entry.healthChecks?.preparedUnlock;
    if (pendingUnlock && (entry.paused || recoveryHold === preparedUnlockFence)) {
      const blocked = reason => ({ action: 'blocked', reason, archiveDigest: actualDigest });
      const named = await registry.findPreparedEvent(installationId, 'prepared_recovery_resume_authorized', pendingUnlock.id);
      const request = named?.detail?.request;
      if (!request || !isNamedApprovalActor(named.actor) || named.detail.pauseReason !== entry.pauseReason || !entry.signatureVerified || !samePreparedUnlock(entry, request) ||
          !hasDeliverableArtifact(request.digest)) return blocked('prepared_unlock_awaiting_named_resume');
      if (entry.healthStatus !== 'healthy' || !entry.lastVerifiedAt) return blocked('prepared_unlock_awaiting_healthy_tick');
      try {
        if (entry.blockedReason === preparedUnlockFence) {
          await registry.checkGate(installationId, { archiveDigest: request.digest, preparedResume: request, now });
        } else if (entry.blockedReason || !await registry.completePreparedResume(installationId, request, now)) {
          return blocked('prepared_resume_state_changed');
        }
        const release = await registry.getRelease(request.digest);
        return { action: 'noop', reason: entry.blockedReason ? 'prepared_resume_permitted' : 'in_sync',
          archiveDigest: request.digest, preparedUnlock: preparedUnlockMarker(request), releaseSignature: release?.signature };
      } catch (error) {
        return blocked(error.message);
      }
    }
    if (recoveryHold) return { action: 'blocked', reason: recoveryHold, archiveDigest: actualDigest };
    if (pendingUnlock) {
      // A restarted Spoke can finish its local receipt after the Hub already committed.
      const completed = await registry.findPreparedEvent(installationId, 'prepared_recovery_resumed', pendingUnlock.id);
      const request = completed?.detail;
      if (!request || !isNamedApprovalActor(completed.actor) || !entry.signatureVerified || entry.healthStatus !== 'healthy' || !entry.lastVerifiedAt || !samePreparedUnlock(entry, request) ||
          !hasDeliverableArtifact(request.digest)) {
        return { action: 'blocked', reason: 'prepared_resume_state_changed', archiveDigest: actualDigest };
      }
      try {
        await registry.checkGate(installationId, { archiveDigest: request.digest, preparedCompletion: request, now });
        const release = await registry.getRelease(request.digest);
        return { action: 'noop', reason: 'in_sync', archiveDigest: request.digest,
          preparedUnlock: preparedUnlockMarker(request), releaseSignature: release?.signature };
      } catch (error) {
        return { action: 'blocked', reason: error.message, archiveDigest: actualDigest };
      }
    }

    // Evaluate active recalls & revoked publisher keys on the currently running release
    // BEFORE any `in_sync` noop early return so compromised spokes always receive remediation.
    if (actualDigest) {
      const recalls = await registry.listRecalls();
      const actualRecall = recalls.find(r => r.archiveDigest === actualDigest) ?? null;
      const actualRel = await registry.getRelease(actualDigest);
      const actualKeyId = actualRel?.signature?.signature?.keyId ?? null;
      const actualRevokedReason = actualKeyId
        ? await registry._isPublisherKeyRevoked(actualKeyId)
        : false;
      if (actualRecall || actualRevokedReason) {
        const compromisedReason = actualRecall
          ? `running_release_recalled: ${actualRecall.reason}`
          : `running_release_revoked_key: ${actualKeyId} (${actualRevokedReason})`;
        const safeCandidates = await registry.listSafeFallbackReleases(installationId, {
          excludeDigest: actualDigest,
        });
        let safeTarget = null;
        if (desiredDigest && desiredDigest !== actualDigest) {
          const matchingDesired = safeCandidates.find(
            rel => rel.archiveDigest === desiredDigest && (hasDeliverableArtifact(rel.archiveDigest) || Boolean(rel.ociImage)),
          );
          if (matchingDesired) safeTarget = matchingDesired;
        }
        if (!safeTarget) {
          safeTarget = safeCandidates.find(
            rel => hasDeliverableArtifact(rel.archiveDigest) || Boolean(rel.ociImage),
          ) ?? null;
        }
        if (safeTarget) {
          const safeKind = safeTarget.kind ?? 'solution';
          const safeOciImage = safeTarget.ociImage ?? null;
          const safeHasArtifact = hasDeliverableArtifact(safeTarget.archiveDigest);
          return {
            action: 'rollback',
            reason: compromisedReason,
            recalledDigest: actualDigest,
            kind: safeKind,
            product: safeTarget.solution,
            productVersion: safeTarget.solutionVersion,
            solution: entry.desired.solution,
            solutionVersion: safeTarget.solutionVersion,
            archiveDigest: safeTarget.archiveDigest,
            ...(safeOciImage ? { ociImage: safeOciImage } : {}),
            ...(safeTarget.evolve_provenance ? { evolve_provenance: safeTarget.evolve_provenance } : {}),
            artifactPath: safeHasArtifact ? `/spoke/v1/artifacts/${safeTarget.archiveDigest}` : null,
            migrationMode: safeTarget.migration?.mode ?? defaultMigrationMode(safeKind),
            reversible: safeTarget.migration ? Boolean(safeTarget.migration.reversible) : true,
            releaseSignature: safeTarget.signature ?? null,
          };
        }
        if (!entry.paused) {
          try {
            await registry.pause(installationId, `quarantined: ${compromisedReason}`);
          } catch {
            // Non-fatal if concurrently paused
          }
        }
        return {
          action: 'recalled',
          quarantine: true,
          paused: true,
          reason: compromisedReason,
          recalledDigest: actualDigest,
          archiveDigest: actualDigest,
        };
      }
    }

    if (!desiredDigest) {
      return { action: 'noop', reason: 'no_desired_archive_digest' };
    }
    if (actualDigest === desiredDigest) {
      if (entry.healthStatus === 'unhealthy' || entry.blockedReason) {
        return { action: 'noop', reason: 'unhealthy_on_desired_digest', archiveDigest: desiredDigest };
      }
      // Base solution is in sync; check if an independent customer overlay hot-update is desired and staged.
      if (entry.drift === 'overlay_outdated' && entry.desired?.overlayDigest) {
        const ovDigest = entry.desired.overlayDigest;
        try {
          const ovRel = await registry.getRelease(ovDigest);
          const ovKind = ovRel?.kind ?? 'overlay';
          const ovOciImage = ovRel?.ociImage ?? null;
          const ovMigrationMode = ovRel?.migration?.mode ?? defaultMigrationMode(ovKind);
          const ovPlanDigest = ovRel?.solution && ovRel?.solutionVersion
            ? computePlanDigest([{
              order: 1,
              product: ovRel.solution,
              kind: ovKind,
              toVersion: ovRel.solutionVersion,
              archiveDigest: ovDigest,
              ...(ovOciImage ? { ociImage: ovOciImage } : {}),
              ...(ovRel.evolve_provenance ? { evolve_provenance: ovRel.evolve_provenance } : {}),
              migrationMode: ovMigrationMode,
            }])
            : null;
          await registry.checkGate(installationId, {
            archiveDigest: ovDigest,
            planDigest: ovPlanDigest,
            kind: ovKind,
            now,
          });
          const hasOvArtifact = hasDeliverableArtifact(ovDigest);
          const canDeliverOv = hasOvArtifact || Boolean(ovOciImage);
          return {
            action: canDeliverOv ? 'apply' : 'blocked',
            reason: canDeliverOv ? 'overlay_hot_update_permitted' : 'overlay_artifact_not_staged_on_hub',
            kind: ovKind,
            product: ovRel?.solution ?? `overlay:${entry.customer}`,
            productVersion: ovRel?.solutionVersion ?? null,
            solution: entry.desired.solution,
            solutionVersion: entry.desired.solutionVersion,
            archiveDigest: ovDigest,
            ...(ovOciImage ? { ociImage: ovOciImage } : {}),
            ...(ovRel?.evolve_provenance ? { evolve_provenance: ovRel.evolve_provenance } : {}),
            ...(ovPlanDigest ? { planDigest: ovPlanDigest } : {}),
            artifactPath: hasOvArtifact ? `/spoke/v1/artifacts/${ovDigest}` : null,
            migrationMode: ovMigrationMode,
            reversible: ovRel?.migration ? Boolean(ovRel.migration.reversible) : true,
            releaseSignature: ovRel?.signature ?? null,
          };
        } catch (error) {
          const isRecalled = /recalled/i.test(error.message);
          return {
            action: isRecalled ? 'recalled' : 'blocked',
            reason: error.message,
            kind: 'overlay',
            archiveDigest: ovDigest,
          };
        }
      }
      return { action: 'noop', reason: 'in_sync', archiveDigest: desiredDigest };
    }
    if (entry.failedTargetDigest && entry.failedTargetDigest === desiredDigest) {
      return {
        action: 'blocked',
        reason: `circuit_breaker: desired digest ${desiredDigest} previously failed/rolled back; resume installation or promote a new release`,
        archiveDigest: desiredDigest,
      };
    }
    try {
      const release = await registry.getRelease(desiredDigest);
      let singleStepPlanDigest = null;
      if (release) {
        const rootKind = release.kind ?? 'solution';
        if (!ADDON_PRODUCT_KINDS.has(rootKind) && release.solution && release.solution !== entry.desired.solution) {
          throw new Error(`Promotion blocked: Release solution ${release.solution} does not match installation solution ${entry.desired.solution}`);
        }
        const solved = await registry.solvePlan(installationId, {
          targetProduct: release.solution ?? entry.desired.solution,
          targetDigest: desiredDigest,
        });
        singleStepPlanDigest = solved.steps.length > 0 ? (solved.planDigest ?? null) : null;
        if (solved.steps.length > 1 || (solved.steps.length === 1 && solved.steps[0].archiveDigest !== desiredDigest)) {
          const planGate = await registry.checkPlanGate(installationId, solved, { now });
          const steps = [];
          let allStaged = true;
          for (const s of solved.steps) {
            const stepRel = await registry.getRelease(s.archiveDigest);
            const stepOciImage = stepRel?.ociImage ?? s.ociImage ?? null;
            const stepHasArtifact = hasDeliverableArtifact(s.archiveDigest);
            if (!stepHasArtifact && !stepOciImage) {
              allStaged = false;
            }
            steps.push({
              ...s,
              ...(stepOciImage ? { ociImage: stepOciImage } : {}),
              ...(stepRel?.evolve_provenance ? { evolve_provenance: stepRel.evolve_provenance } : {}),
              artifactPath: stepHasArtifact ? `/spoke/v1/artifacts/${s.archiveDigest}` : null,
              releaseSignature: stepRel?.signature ?? null,
            });
          }
          return {
            action: allStaged ? 'apply_plan' : 'blocked',
            reason: allStaged ? 'multi_step_rollout_permitted' : 'dependency_artifact_not_staged_on_hub',
            solution: entry.desired.solution,
            solutionVersion: entry.desired.solutionVersion,
            archiveDigest: desiredDigest,
            ...(release.ociImage ? { ociImage: release.ociImage } : {}),
            ...(release.evolve_provenance ? { evolve_provenance: release.evolve_provenance } : {}),
            planDigest: solved.planDigest,
            requiresMaintenanceWindow: planGate.requiresMaintenanceWindow,
            steps,
          };
        }
      }
      const relKind = release?.kind ?? 'solution';
      const relOciImage = release?.ociImage ?? null;
      const gate = await registry.checkGate(installationId, {
        archiveDigest: desiredDigest,
        planDigest: singleStepPlanDigest,
        kind: relKind,
        solution: entry.desired.solution,
        now,
      });
      const hasArtifact = hasDeliverableArtifact(desiredDigest);
      const canDeliver = hasArtifact || Boolean(relOciImage);
      return {
        action: canDeliver ? 'apply' : 'blocked',
        reason: canDeliver ? 'rollout_permitted' : 'artifact_not_staged_on_hub',
        kind: relKind,
        product: release?.solution ?? entry.desired.solution,
        productVersion: release?.solutionVersion ?? entry.desired.solutionVersion,
        solution: entry.desired.solution,
        solutionVersion: entry.desired.solutionVersion,
        archiveDigest: desiredDigest,
        ...(relOciImage ? { ociImage: relOciImage } : {}),
        ...(release?.evolve_provenance ? { evolve_provenance: release.evolve_provenance } : {}),
        ...(singleStepPlanDigest ? { planDigest: singleStepPlanDigest } : {}),
        artifactPath: hasArtifact ? `/spoke/v1/artifacts/${desiredDigest}` : null,
        migrationMode: gate.migrationMode ?? defaultMigrationMode(relKind),
        reversible: release?.migration ? Boolean(release.migration.reversible) : true,
        releaseSignature: release?.signature ?? null,
      };
    } catch (error) {
      const isRecalled = /recalled/i.test(error.message);
      return {
        action: isRecalled ? 'recalled' : 'blocked',
        reason: error.message,
        archiveDigest: desiredDigest,
      };
    }
  }

  async function buildMetricsSnapshot() {
    const [installations, recalls, freezes, changeRequests, waves] = await Promise.all([
      registry.status(),
      registry.listRecalls(),
      registry.listFreezes(),
      registry.listChangeRequests(),
      registry.listWaves(),
    ]);
    const summary = {
      totalInstallations: installations.length,
      inSync: installations.filter(i => i.drift === 'in_sync').length,
      outdated: installations.filter(i => i.drift === 'outdated' || i.drift === 'overlay_outdated').length,
      paused: installations.filter(i => i.paused).length,
      stale: installations.filter(i => Boolean(i.staleNotifiedAt)).length,
      unhealthyOrBlocked: installations.filter(i => i.drift === 'unhealthy' || i.drift === 'blocked' || i.drift === 'recalled').length,
      activeRecalls: recalls.length,
      activeFreezes: freezes.length,
      pendingChangeRequests: changeRequests.filter(cr => cr.state === 'pending').length,
      activeWaves: waves.filter(w => ['pending', 'rolling', 'soaking'].includes(w.state)).length,
    };
    return {
      summary,
      installations,
      waves,
      changeRequests,
      auditChain: getCachedAuditChain(),
    };
  }

  async function buildOverview(principal = null) {
    const [
      installations,
      releases,
      recalls,
      freezes,
      changeRequests,
      waves,
      channelRules,
      publisherKeys,
      webhooks,
      events,
      platformBaselines,
    ] = await Promise.all([
      registry.status(),
      registry.listReleases(),
      registry.listRecalls(),
      registry.listFreezes(),
      registry.listChangeRequests(),
      registry.listWaves(),
      registry.listChannelRules(),
      registry.listPublisherKeys(),
      registry.listWebhooks({ redactSecret: true }),
      registry.listEvents({ limit: 50 }),
      registry.listPlatformBaselines({ limit: 20 }),
    ]);
    const auditChain = getCachedAuditChain();
    const summary = {
      totalInstallations: installations.length,
      inSync: installations.filter(i => i.drift === 'in_sync').length,
      outdated: installations.filter(i => i.drift === 'outdated' || i.drift === 'overlay_outdated').length,
      paused: installations.filter(i => i.paused).length,
      stale: installations.filter(i => Boolean(i.staleNotifiedAt)).length,
      unhealthyOrBlocked: installations.filter(i => i.drift === 'unhealthy' || i.drift === 'blocked' || i.drift === 'recalled').length,
      activeRecalls: recalls.length,
      activeFreezes: freezes.length,
      pendingChangeRequests: changeRequests.filter(cr => cr.state === 'pending').length,
      activeWaves: waves.filter(w => ['pending', 'rolling', 'soaking'].includes(w.state)).length,
      platformBaselines: platformBaselines.length,
    };
    return {
      version: HUB_VERSION,
      principal,
      storageBackend,
      summary,
      installations,
      releases,
      recalls,
      freezes,
      changeRequests,
      waves,
      channelRules,
      publisherKeys,
      webhooks,
      platformBaselines,
      auditChain,
      events,
    };
  }

  function requirePerm(principal, perm, res, { closeConnection = false } = {}) {
    if (!authenticator.authorize(principal, perm)) {
      sendJson(
        res,
        403,
        { error: `Forbidden: role '${principal.role}' lacks '${perm}' permission` },
        { closeConnection },
      );
      return false;
    }
    return true;
  }

  function requireNamedPreparedApproval(principal, res) {
    if (!requirePerm(principal, 'approve', res)) return false;
    if (isNamedApprovalActor(principal.id)) return true;
    sendJson(res, 403, { error: 'Prepared approval requires an authenticated named approver' });
    return false;
  }

  function serveUi(pathname, res) {
    const rel = pathname === '/' || pathname === '/console' || pathname === '/console/' ? 'index.html' : pathname.replace(/^\/console\//, '').replace(/^\//, '');
    if (rel.includes('..') || rel.includes('\0')) {
      res.writeHead(400);
      return res.end('Bad path');
    }
    const filePath = resolve(uiDir, rel);
    if (!filePath.startsWith(resolve(uiDir))) {
      res.writeHead(403);
      return res.end('Forbidden');
    }
    if (!existsSync(filePath) || !statSync(filePath).isFile()) {
      res.writeHead(404);
      return res.end('Not found');
    }
    const ext = extname(filePath);
    res.writeHead(200, {
      'content-type': MIME_TYPES[ext] ?? 'application/octet-stream',
      'content-security-policy': CSP_HEADER,
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'cache-control': 'no-cache',
    });
    createReadStream(filePath).pipe(res);
  }

  async function handleArtifactUpload(req, res, digest) {
    if (!artifactDir) {
      await drainRequestBounded(req);
      return sendJson(res, 503, { error: 'Artifact directory is not configured on Hub' }, { closeConnection: true });
    }
    mkdirSync(artifactDir, { recursive: true });
    const finalPath = join(artifactDir, `${digest}.tar.gz`);
    const existed = existsSync(finalPath);
    const tempPath = join(artifactDir, `.upload-${digest}-${randomUUID()}.tmp`);
    const hasher = createHash('sha256');
    let totalBytes = 0;
    let renamed = false;
    let exceededLimit = false;
    let drainBytesAfterLimit = 0;

    const ws = createWriteStream(tempPath, { mode: 0o600 });
    let wsError = null;
    ws.on('error', err => {
      wsError = err;
    });

    try {
      for await (const chunk of req) {
        if (wsError) throw wsError;
        totalBytes += chunk.length;
        if (totalBytes > effectiveMaxArtifactBytes) {
          exceededLimit = true;
          drainBytesAfterLimit += chunk.length;
          if (drainBytesAfterLimit > 4 * 1024 * 1024) {
            break;
          }
          continue;
        }
        hasher.update(chunk);
        if (!ws.write(chunk)) {
          await new Promise((resolveDrain, rejectDrain) => {
            const onDrain = () => {
              ws.off('error', onErr);
              resolveDrain();
            };
            const onErr = err => {
              ws.off('drain', onDrain);
              rejectDrain(err);
            };
            ws.once('drain', onDrain);
            ws.once('error', onErr);
          });
        }
      }
      await new Promise((resolveFinish, rejectFinish) => {
        ws.once('error', rejectFinish);
        ws.end(() => resolveFinish());
      });
      if (wsError) throw wsError;

      if (exceededLimit) {
        return sendJson(
          res,
          413,
          { error: `Artifact upload exceeds ${effectiveMaxArtifactBytes} byte limit` },
          { closeConnection: true },
        );
      }

      const actualDigest = hasher.digest('hex');
      if (actualDigest !== digest) {
        return sendJson(res, 400, {
          error: `Artifact SHA-256 mismatch: expected ${digest}, got ${actualDigest}`,
          expectedDigest: digest,
          actualDigest,
        });
      }
      // If a release with evolve_provenance is already registered for this digest, verify
      // the uploaded tarball's inner manifest does not contradict the registered provenance.
      const existingRelease = await registry.getRelease(digest);
      if (existingRelease?.evolve_provenance) {
        const uploadedAtt = await inspectReleaseArchiveProvenance(tempPath, null);
        assertEvolveProvenanceDigestIntegrity({
          evolveProvenance: existingRelease.evolve_provenance,
          archiveDigest: digest,
          ociImage: existingRelease.ociImage ?? null,
          archiveManifestAttestation: uploadedAtt,
        });
      }
      renameSync(tempPath, finalPath);
      renamed = true;
      const st = statSync(finalPath);
      setCachedVerifiedArtifact(finalPath, st, digest);
      return sendJson(res, existed ? 200 : 201, {
        ok: true,
        archiveDigest: digest,
        size: st.size,
        artifactPath: `/spoke/v1/artifacts/${digest}`,
      });
    } finally {
      ws.destroy();
      if (!renamed) {
        rmSync(tempPath, { force: true });
      }
    }
  }

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const path = url.pathname;
      const method = req.method ?? 'GET';

      if (method === 'GET' && path === '/livez') {
        return sendJson(res, 200, {
          ok: true,
          status: 'live',
          service: 'mdn-apollo-hub',
          version: HUB_VERSION,
          hubId: reconciler.hubId,
          now: nowFn().toISOString(),
        });
      }

      if (method === 'GET' && path === '/readyz') {
        try {
          await registry.ping();
          return sendJson(res, 200, {
            ok: true,
            status: 'ready',
            service: 'mdn-apollo-hub',
            version: HUB_VERSION,
            storageBackend,
            hubId: reconciler.hubId,
            now: nowFn().toISOString(),
          });
        } catch {
          return sendJson(res, 503, {
            ok: false,
            status: 'not_ready',
            error: 'Storage backend unavailable',
            service: 'mdn-apollo-hub',
            storageBackend,
            hubId: reconciler.hubId,
            now: nowFn().toISOString(),
          });
        }
      }

      if (method === 'GET' && path === '/health') {
        return sendJson(res, 200, {
          ok: true,
          service: 'mdn-apollo-hub',
          version: HUB_VERSION,
          storageBackend,
          hubId: reconciler.hubId,
          now: nowFn().toISOString(),
        });
      }

      // --- Spoke Pull Agent Endpoints (fail-closed Ed25519 authenticated, dual-key rotation supported) ---
      if (method === 'POST' && path === '/spoke/v1/heartbeat') {
        const report = await readJsonBody(req);
        counters.heartbeats += 1;
        const ingested = await registry.ingestReport(report, {
          requireSignature: true,
          nowMs: nowFn().getTime(),
          maxClockSkewMs: SPOKE_AUTH_MAX_SKEW_MS,
        });
        const directive = await evaluateSpokeDirective(report.installationId, nowFn());
        return sendJson(res, 200, { ingested, directive });
      }

      const artifactMatch = /^\/spoke\/v1\/artifacts\/([a-f0-9]{64})$/.exec(path);
      if (method === 'GET' && artifactMatch) {
        const digest = artifactMatch[1];
        const auth = await verifySpokeArtifactRequest(req, digest, registry, nowFn().getTime());
        if (!auth.ok) return sendJson(res, 401, { error: auth.reason });
        const recalls = await registry.listRecalls();
        const recall = recalls.find(r => r.archiveDigest === digest);
        if (recall) return sendJson(res, 409, { error: `Archive ${digest} is recalled (${recall.reason})` });
        const rel = await registry.getRelease(digest);
        if (rel?.signature?.signature?.keyId && (await registry._isPublisherKeyRevoked(rel.signature.signature.keyId))) {
          return sendJson(res, 409, { error: `Archive ${digest} signed by revoked publisher key ${rel.signature.signature.keyId}` });
        }
        if (normalizedRedirectBaseUrl) {
          res.writeHead(307, {
            location: `${normalizedRedirectBaseUrl}/${digest}.tar.gz`,
            'x-apollo-archive-sha256': digest,
            'cache-control': 'no-store',
          });
          return res.end();
        }
        const filePath = resolveArtifactPath(digest);
        if (!filePath) return sendJson(res, 404, { error: 'Artifact not found' });
        const verified = await ensureVerifiedArtifact(filePath, digest);
        if (!verified.ok) return sendJson(res, 500, { error: 'Staged artifact integrity failure' });
        res.writeHead(200, {
          'content-type': 'application/gzip',
          'content-length': String(verified.stat.size),
          'x-apollo-archive-sha256': digest,
          'cache-control': 'no-store',
        });
        const stream = createReadStream(filePath);
        stream.on('error', () => res.destroy());
        res.on('close', () => stream.destroy());
        return stream.pipe(res);
      }

      // --- Fleet Console Static UI ---
      if (method === 'GET' && (path === '/' || path === '/console' || path.startsWith('/console/') || path === '/app.js' || path === '/styles.css')) {
        return serveUi(path, res);
      }

      // --- Prometheus Metrics (viewer+, strictly O(1) cached audit status) ---
      if (method === 'GET' && path === '/metrics') {
        const principal = authenticator.authenticate(req);
        if (!principal) return sendJson(res, 401, { error: 'Unauthorized: invalid bearer token' });
        if (!requirePerm(principal, 'read', res)) return;
        const text = renderPrometheusMetrics(await buildMetricsSnapshot(), counters);
        res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4; charset=utf-8', 'cache-control': 'no-store' });
        return res.end(text);
      }

      // --- RBAC Operator Control Plane APIs ---
      if (path.startsWith('/api/v1/')) {
        const principal = authenticator.authenticate(req);
        if (!principal) {
          await drainRequestBounded(req);
          return sendJson(res, 401, { error: 'Unauthorized: invalid bearer token' }, { closeConnection: !req.complete });
        }

        // --- Content-Addressed Streaming Artifact Upload (`operate` RBAC) ---
        if (method === 'PUT' && path.startsWith('/api/v1/artifacts/')) {
          if (!authenticator.authorize(principal, 'operate')) {
            await drainRequestBounded(req);
            requirePerm(principal, 'operate', res, { closeConnection: true });
            return;
          }
          const putMatch = /^\/api\/v1\/artifacts\/([a-f0-9]{64})$/.exec(path);
          if (!putMatch) {
            await drainRequestBounded(req);
            return sendJson(res, 400, { error: 'Invalid artifact SHA-256 digest' }, { closeConnection: true });
          }
          return await handleArtifactUpload(req, res, putMatch[1]);
        }

        if (method === 'GET' && path === '/api/v1/whoami') {
          return sendJson(res, 200, principal);
        }
        if (method === 'GET' && path === '/api/v1/overview') {
          if (!requirePerm(principal, 'read', res)) return;
          return sendJson(res, 200, await buildOverview(principal));
        }
        if (method === 'GET' && path === '/api/v1/installations') {
          if (!requirePerm(principal, 'read', res)) return;
          return sendJson(res, 200, await registry.status({
            customer: url.searchParams.get('customer') ?? undefined,
            channel: url.searchParams.get('channel') ?? undefined,
          }));
        }
        if (method === 'POST' && path === '/api/v1/installations') {
          if (!requirePerm(principal, 'operate', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 201, await registry.registerInstallation(body));
        }

        const instSingle = /^\/api\/v1\/installations\/([^/]+)$/.exec(path);
        if (method === 'GET' && instSingle) {
          if (!requirePerm(principal, 'read', res)) return;
          return sendJson(res, 200, await registry.statusOne(decodeURIComponent(instSingle[1])));
        }
        const instVerifyConv = /^\/api\/v1\/installations\/([^/]+)\/verify-convergence$/.exec(path);
        if (method === 'POST' && instVerifyConv) {
          if (!requirePerm(principal, 'read', res)) return;
          const body = await readJsonBody(req);
          const installationStatus = await registry.statusOne(decodeURIComponent(instVerifyConv[1]));
          return sendJson(res, 200, verifyCandidateDeliveryConvergence({
            ...body,
            installationStatus,
          }));
        }

        const preparedRecovery = /^\/api\/v1\/installations\/([^/]+)\/authorize-prepared-(recovery|forward)$/.exec(path);
        if (method === 'POST' && preparedRecovery) {
          if (!requireNamedPreparedApproval(principal, res)) return;
          const forward = preparedRecovery[2] === 'forward';
          const now = nowFn();
          const request = (forward ? validatePreparedForward : validatePreparedRecovery)(await readJsonBody(req), now.getTime());
          if (request.installationId !== decodeURIComponent(preparedRecovery[1]) || !hasDeliverableArtifact(request.digest) ||
              (request.successor && !hasDeliverableArtifact(request.successor.previousDigest))) {
            return sendJson(res, 409, { error: 'Prepared recovery target or artifact mismatch' });
          }
          await registry.recordPreparedRecovery(request, principal.id, { forward, now });
          const current = await registry.statusOne(request.installationId);
          const release = await registry.getRelease(request.digest);
          return sendJson(res, 201, { request, actor: principal.id, stage: current.stage, customer: current.customer,
            releaseSignature: release?.signature,
            ...(request.successor && { previousSignature: (await registry.getRelease(request.successor.previousDigest))?.signature }),
            ...(forward && { firstOnboarding: request.firstOnboarding === true }) });
        }
        const preparedRejection = /^\/api\/v1\/installations\/([^/]+)\/record-prepared-rejection$/.exec(path);
        if (method === 'POST' && preparedRejection) {
          if (!requireNamedPreparedApproval(principal, res)) return;
          const installationId = decodeURIComponent(preparedRejection[1]);
          const payload = validatePreparedRejection(await readJsonBody(req));
          const { kind } = await registry.recordPreparedRejection(installationId, payload, principal.id);
          return sendJson(res, 201, { recorded: true, kind, requestId: payload.requestId, rejection: payload.rejection });
        }
        const preparedUnlock = /^\/api\/v1\/installations\/([^/]+)\/authorize-prepared-unlock$/.exec(path);
        if (method === 'POST' && preparedUnlock) {
          if (!requireNamedPreparedApproval(principal, res)) return;
          const now = nowFn();
          const request = validatePreparedUnlock(await readJsonBody(req), now.getTime());
          if (request.installationId !== decodeURIComponent(preparedUnlock[1]) || !hasDeliverableArtifact(request.digest)) {
            return sendJson(res, 409, { error: 'Prepared unlock target or artifact mismatch' });
          }
          await registry.recordPreparedUnlock(request, principal.id, now);
          const current = await registry.statusOne(request.installationId);
          return sendJson(res, 201, { request, actor: principal.id, stage: current.stage, customer: current.customer });
        }
        const preparedResume = /^\/api\/v1\/installations\/([^/]+)\/(resume-prepared|reconfirm-prepared-resume)$/.exec(path);
        if (method === 'POST' && preparedResume) {
          if (!requireNamedPreparedApproval(principal, res)) return;
          const installationId = decodeURIComponent(preparedResume[1]);
          const body = await readJsonBody(req);
          const requestId = findPreparedRequestId(body);
          const confirmationId = preparedResume[2] === 'reconfirm-prepared-resume' ? findPreparedConfirmationId(body) : null;
          const unlock = await registry.findPreparedEvent(installationId, 'prepared_recovery_unlock_authorized', requestId);
          if (!unlock || !hasDeliverableArtifact(unlock.detail.digest)) {
            return sendJson(res, 409, { error: 'Prepared resume has no deliverable authorized release' });
          }
          await registry.recordPreparedResume(installationId, requestId, principal.id, nowFn(), confirmationId);
          return sendJson(res, 201, { requestId, actor: principal.id, ...(confirmationId && { confirmationId }) });
        }
        const instPause = /^\/api\/v1\/installations\/([^/]+)\/pause$/.exec(path);
        if (method === 'POST' && instPause) {
          if (!requirePerm(principal, 'operate', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 200, await registry.pause(decodeURIComponent(instPause[1]), body.reason));
        }
        const instResume = /^\/api\/v1\/installations\/([^/]+)\/resume$/.exec(path);
        if (method === 'POST' && instResume) {
          if (!requirePerm(principal, 'operate', res)) return;
          return sendJson(res, 200, await registry.resume(decodeURIComponent(instResume[1])));
        }
        const instDesired = /^\/api\/v1\/installations\/([^/]+)\/desired$/.exec(path);
        if (method === 'PUT' && instDesired) {
          if (!requirePerm(principal, 'operate', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 200, await registry.setDesired({
            installationId: decodeURIComponent(instDesired[1]),
            desiredSolutionVersion: body.desiredSolutionVersion,
            desiredArchiveDigest: body.desiredArchiveDigest,
            ...(body.expected_candidate_digest !== undefined ? { expected_candidate_digest: body.expected_candidate_digest } : {}),
            ...(body.expectedCandidateDigest !== undefined ? { expectedCandidateDigest: body.expectedCandidateDigest } : {}),
          }));
        }
        const instWindow = /^\/api\/v1\/installations\/([^/]+)\/window$/.exec(path);
        if (method === 'PUT' && instWindow) {
          if (!requirePerm(principal, 'operate', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 200, await registry.setMaintenanceWindow(decodeURIComponent(instWindow[1]), body.window ?? null));
        }
        const instOverlay = /^\/api\/v1\/installations\/([^/]+)\/overlay$/.exec(path);
        if (method === 'PUT' && instOverlay) {
          if (!requirePerm(principal, 'operate', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 200, await registry.setDesiredOverlay({
            installationId: decodeURIComponent(instOverlay[1]),
            overlayDigest: body.overlayDigest ?? null,
            overlayConfigDigest: body.overlayConfigDigest ?? null,
          }));
        }
        const instRotateKey = /^\/api\/v1\/installations\/([^/]+)\/rotate-key$/.exec(path);
        if (method === 'POST' && instRotateKey) {
          if (!requirePerm(principal, 'admin', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 200, await registry.rotateSpokeKey(decodeURIComponent(instRotateKey[1]), {
            nextPublicKeyPem: body.nextPublicKeyPem ?? null,
            promote: Boolean(body.promote),
            actor: principal.id,
          }));
        }

        if (method === 'GET' && path === '/api/v1/channel-rules') {
          if (!requirePerm(principal, 'read', res)) return;
          return sendJson(res, 200, await registry.listChannelRules());
        }
        if (method === 'POST' && path === '/api/v1/channel-rules') {
          if (!requirePerm(principal, 'operate', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 201, await registry.setChannelRule(body));
        }
        const ruleDel = /^\/api\/v1\/channel-rules\/([^/]+)$/.exec(path);
        if (method === 'DELETE' && ruleDel) {
          if (!requirePerm(principal, 'operate', res)) return;
          return sendJson(res, 200, await registry.deleteChannelRule(decodeURIComponent(ruleDel[1])));
        }

        if (method === 'POST' && path === '/api/v1/reconcile') {
          if (!requirePerm(principal, 'operate', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 200, await reconciler.reconcileTick({ now: body.now ?? nowFn() }));
        }

        if (method === 'GET' && path === '/api/v1/releases') {
          if (!requirePerm(principal, 'read', res)) return;
          return sendJson(res, 200, await registry.listReleases({
            solution: url.searchParams.get('solution') ?? undefined,
            kind: url.searchParams.get('kind') ?? undefined,
            channel: url.searchParams.get('channel') ?? undefined,
            candidate_digest: url.searchParams.get('candidate_digest') ?? url.searchParams.get('candidateDigest') ?? undefined,
            proposal_id: url.searchParams.get('proposal_id') ?? url.searchParams.get('proposalId') ?? undefined,
            eval_run_id: url.searchParams.get('eval_run_id') ?? url.searchParams.get('evalRunId') ?? undefined,
          }));
        }
        if (method === 'POST' && path === '/api/v1/releases') {
          if (!requirePerm(principal, 'operate', res)) return;
          const body = await readJsonBody(req);
          const {
            publisherPublicKeys: _untrustedKeys,
            requireSignature: _untrustedReqSig,
            archiveManifestAttestation: _untrustedAtt,
            _verifiedArchiveManifestAttestation: _untrustedAtt2,
            archivePath: _untrustedArchivePath,
            ...safeBody
          } = body ?? {};
          const candidateArchiveDigest = safeBody.signatureEnvelope?.archiveDigest ?? safeBody.archiveDigest ?? null;
          let verifiedArchiveManifestAttestation = null;
          if (typeof candidateArchiveDigest === 'string' && sha256Regex.test(candidateArchiveDigest)) {
            const stagedPath = resolveArtifactPath(candidateArchiveDigest);
            if (stagedPath) {
              const verified = await ensureVerifiedArtifact(stagedPath, candidateArchiveDigest);
              if (!verified.ok) {
                return sendJson(res, 500, { error: 'Staged artifact integrity failure' });
              }
              verifiedArchiveManifestAttestation = await inspectReleaseArchiveProvenance(stagedPath, null);
            }
          }
          return sendJson(res, 201, await registry.registerRelease({
            ...safeBody,
            ...(verifiedArchiveManifestAttestation ? { _verifiedArchiveManifestAttestation: verifiedArchiveManifestAttestation } : {}),
            actor: principal.id,
          }));
        }

        if (method === 'GET' && path === '/api/v1/recalls') {
          if (!requirePerm(principal, 'read', res)) return;
          return sendJson(res, 200, await registry.listRecalls({ includeCleared: url.searchParams.get('all') === 'true' }));
        }
        if (method === 'POST' && path === '/api/v1/recalls') {
          if (!requirePerm(principal, 'recall', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 201, await registry.recallRelease({ ...body, actor: principal.id }));
        }
        const recallDel = /^\/api\/v1\/recalls\/([a-f0-9]{64})$/.exec(path);
        if (method === 'DELETE' && recallDel) {
          if (!requirePerm(principal, 'recall', res)) return;
          return sendJson(res, 200, await registry.clearRecall(recallDel[1]));
        }

        if (method === 'GET' && path === '/api/v1/freezes') {
          if (!requirePerm(principal, 'read', res)) return;
          return sendJson(res, 200, await registry.listFreezes({ includeInactive: url.searchParams.get('all') === 'true' }));
        }
        if (method === 'POST' && path === '/api/v1/freezes') {
          if (!requirePerm(principal, 'freeze', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 201, await registry.createFreeze({ ...body, createdBy: principal.id === 'default-admin' ? (body.createdBy ?? principal.id) : principal.id }));
        }
        const freezeDel = /^\/api\/v1\/freezes\/([^/]+)$/.exec(path);
        if (method === 'DELETE' && freezeDel) {
          if (!requirePerm(principal, 'freeze', res)) return;
          return sendJson(res, 200, await registry.liftFreeze(decodeURIComponent(freezeDel[1])));
        }

        if (method === 'GET' && path === '/api/v1/change-requests') {
          if (!requirePerm(principal, 'read', res)) return;
          return sendJson(res, 200, await registry.listChangeRequests({
            installationId: url.searchParams.get('installationId') ?? undefined,
            state: url.searchParams.get('state') ?? undefined,
          }));
        }
        if (method === 'POST' && path === '/api/v1/change-requests') {
          if (!requirePerm(principal, 'operate', res)) return;
          const body = await readJsonBody(req);
          const requestedBy = principal.id === 'default-admin' ? (body.requestedBy ?? principal.id) : principal.id;
          return sendJson(res, 201, await registry.createChangeRequest({ ...body, requestedBy }));
        }
        const crApprove = /^\/api\/v1\/change-requests\/([^/]+)\/approve$/.exec(path);
        if (method === 'POST' && crApprove) {
          if (!requirePerm(principal, 'approve', res)) return;
          const body = await readJsonBody(req);
          const approver = principal.id === 'default-admin' ? (body.approver ?? principal.id) : principal.id;
          return sendJson(res, 200, await registry.approveChangeRequest(decodeURIComponent(crApprove[1]), { approver, comment: body.comment ?? null }));
        }
        const crReject = /^\/api\/v1\/change-requests\/([^/]+)\/reject$/.exec(path);
        if (method === 'POST' && crReject) {
          if (!requirePerm(principal, 'approve', res)) return;
          const body = await readJsonBody(req);
          const approver = principal.id === 'default-admin' ? (body.approver ?? principal.id) : principal.id;
          return sendJson(res, 200, await registry.rejectChangeRequest(decodeURIComponent(crReject[1]), { approver, reason: body.reason }));
        }

        if (method === 'GET' && path === '/api/v1/waves') {
          if (!requirePerm(principal, 'read', res)) return;
          return sendJson(res, 200, await registry.listWaves({ state: url.searchParams.get('state') ?? undefined }));
        }
        if (method === 'POST' && path === '/api/v1/waves') {
          if (!requirePerm(principal, 'operate', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 201, await registry.createWave({ ...body, now: body.now ?? nowFn() }));
        }
        const waveTick = /^\/api\/v1\/waves\/([^/]+)\/tick$/.exec(path);
        if (method === 'POST' && waveTick) {
          if (!requirePerm(principal, 'operate', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 200, await registry.tickWave(decodeURIComponent(waveTick[1]), { now: body.now ?? nowFn() }));
        }
        const waveHalt = /^\/api\/v1\/waves\/([^/]+)\/halt$/.exec(path);
        if (method === 'POST' && waveHalt) {
          if (!requirePerm(principal, 'operate', res)) return;
          const body = await readJsonBody(req);
          const restoreDesired = body.restoreDesired === undefined ? true : Boolean(body.restoreDesired);
          const includeCompleted = Boolean(body.includeCompleted);
          return sendJson(res, 200, await registry.haltWave(decodeURIComponent(waveHalt[1]), body.reason, {
            restoreDesired,
            includeCompleted,
          }));
        }

        if (method === 'POST' && path === '/api/v1/solve') {
          if (!requirePerm(principal, 'read', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 200, await registry.solvePlan(body.installationId, {
            targetProduct: body.targetProduct,
            targetVersion: body.targetVersion ?? '*',
            targetDigest: body.targetDigest ?? null,
          }));
        }

        // --- Publisher Keyring & Rotation (admin for write, viewer+ for read) ---
        if (method === 'GET' && path === '/api/v1/publisher-keys') {
          if (!requirePerm(principal, 'read', res)) return;
          return sendJson(res, 200, await registry.listPublisherKeys());
        }
        if (method === 'POST' && path === '/api/v1/publisher-keys') {
          if (!requirePerm(principal, 'admin', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 201, await registry.addPublisherKey({ ...body, actor: principal.id }));
        }
        const keyRevoke = /^\/api\/v1\/publisher-keys\/([^/]+)\/revoke$/.exec(path);
        if (method === 'POST' && keyRevoke) {
          if (!requirePerm(principal, 'admin', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 200, await registry.revokePublisherKey(decodeURIComponent(keyRevoke[1]), { reason: body.reason, actor: principal.id }));
        }

        // --- Alerting Webhooks (admin for write, viewer+ for read) ---
        if (method === 'GET' && path === '/api/v1/webhooks') {
          if (!requirePerm(principal, 'read', res)) return;
          return sendJson(res, 200, await registry.listWebhooks({ redactSecret: true }));
        }
        if (method === 'POST' && path === '/api/v1/webhooks') {
          if (!requirePerm(principal, 'admin', res)) return;
          const body = await readJsonBody(req);
          await assertSafeWebhookUrl(body.url, { allowLoopback: allowLoopbackWebhooks });
          return sendJson(res, 201, await registry.registerWebhook({ ...body, actor: principal.id }));
        }
        const hookDel = /^\/api\/v1\/webhooks\/([^/]+)$/.exec(path);
        if (method === 'DELETE' && hookDel) {
          if (!requirePerm(principal, 'admin', res)) return;
          return sendJson(res, 200, await registry.deleteWebhook(decodeURIComponent(hookDel[1]), { actor: principal.id }));
        }
        if (method === 'GET' && path === '/api/v1/webhooks/deliveries') {
          if (!requirePerm(principal, 'read', res)) return;
          return sendJson(res, 200, await registry.listWebhookDeliveries({
            limit: url.searchParams.get('limit') ? Number(url.searchParams.get('limit')) : 50,
          }));
        }

        // --- Tamper-Evident Audit Chain Verification & Compliance Export ---
        if (method === 'GET' && path === '/api/v1/audit/verify') {
          if (!requirePerm(principal, 'read', res)) return;
          const full = url.searchParams.get('incremental') !== 'true';
          const result = await registry.verifyAuditChain({ full });
          recordExplicitAuditVerification(result);
          return sendJson(res, 200, result);
        }
        if (method === 'GET' && path === '/api/v1/audit/export') {
          if (!requirePerm(principal, 'read', res)) return;
          const bundle = await registry.exportAuditBundle({
            fromSeq: url.searchParams.get('fromSeq') ? Number(url.searchParams.get('fromSeq')) : 0,
            limit: url.searchParams.get('limit') ? Number(url.searchParams.get('limit')) : 1000,
          });
          if (url.searchParams.get('format') === 'ndjson') {
            res.writeHead(200, { 'content-type': 'application/x-ndjson; charset=utf-8', 'cache-control': 'no-store' });
            return res.end(bundle.events.map(e => JSON.stringify(e)).join('\n') + '\n');
          }
          return sendJson(res, 200, bundle);
        }

        if (method === 'GET' && path === '/api/v1/events') {
          if (!requirePerm(principal, 'read', res)) return;
          return sendJson(res, 200, await registry.listEvents({
            installationId: url.searchParams.get('installationId') ?? undefined,
            limit: url.searchParams.get('limit') ? Number(url.searchParams.get('limit')) : 100,
          }));
        }

        // --- Unified Platform Baseline Manifest, Dependency Check, Hot-Upgrade Plan & Business Acceptance ---
        if (method === 'GET' && path === '/api/v1/platform/baselines') {
          if (!requirePerm(principal, 'read', res)) return;
          return sendJson(res, 200, await registry.listPlatformBaselines({
            stage: url.searchParams.get('stage') ?? undefined,
            limit: url.searchParams.get('limit') ? Number(url.searchParams.get('limit')) : 50,
          }));
        }
        if (method === 'POST' && path === '/api/v1/platform/baselines') {
          if (!requirePerm(principal, 'operate', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 201, await registry.registerPlatformBaseline(body, { actor: principal.id }));
        }
        if (method === 'POST' && path === '/api/v1/platform/baselines/check') {
          if (!requirePerm(principal, 'read', res)) return;
          const body = await readJsonBody(req);
          const baseline = body.baseline ?? body;
          return sendJson(res, 200, await registry.checkPlatformBaseline(baseline, { runtimeContext: body.runtimeContext ?? {} }));
        }
        if (method === 'POST' && path === '/api/v1/platform/baselines/plan') {
          if (!requirePerm(principal, 'operate', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 200, await registry.planPlatformUpgrade({
            currentBaseline: body.currentBaseline ?? null,
            targetBaseline: body.targetBaseline,
            runtimeContext: body.runtimeContext ?? {},
          }));
        }
        const baselineAcc = /^\/api\/v1\/platform\/baselines\/([^/]+)\/acceptance$/.exec(path);
        if (method === 'POST' && baselineAcc) {
          if (!requirePerm(principal, 'operate', res)) return;
          const body = await readJsonBody(req);
          return sendJson(res, 201, await registry.recordPlatformAcceptance(decodeURIComponent(baselineAcc[1]), body, { actor: principal.id }));
        }
        const baselineGet = /^\/api\/v1\/platform\/baselines\/([^/]+)$/.exec(path);
        if (method === 'GET' && baselineGet) {
          if (!requirePerm(principal, 'read', res)) return;
          return sendJson(res, 200, await registry.getPlatformBaseline(decodeURIComponent(baselineGet[1])));
        }

        return sendJson(res, 404, { error: `Unknown API route: ${method} ${path}` });
      }

      return sendJson(res, 404, { error: 'Not found' });
    } catch (error) {
      const classified = classifyHubError(error);
      return sendJson(
        res,
        classified.statusCode,
        {
          error: classified.message,
          ...(classified.code ? { code: classified.code } : {}),
        },
        { closeConnection: !req.complete || classified.statusCode === 413 || classified.statusCode >= 500 },
      );
    }
  });

  return {
    server,
    registry,
    reconciler,
    storageBackend,
    counters,
    get artifactHashComputations() {
      return counters.artifactHashComputations;
    },
    async flushWebhooks() {
      await Promise.all([...pendingWebhooks]);
    },
    async start(port = 8090, host = '127.0.0.1') {
      if (typeof registry.initialize === 'function') {
        await registry.initialize();
      }
      return new Promise((resolvePromise, rejectPromise) => {
        server.once('error', rejectPromise);
        server.listen(port, host, () => {
          if (reconcileIntervalMs > 0) reconciler.start(reconcileIntervalMs);
          const addr = server.address();
          resolvePromise({ host, port: typeof addr === 'object' && addr ? addr.port : port });
        });
      });
    },
    async close() {
      await reconciler.stop();
      await Promise.all([...pendingWebhooks]);
      server.closeAllConnections?.();
      await new Promise(resolvePromise => {
        server.close(() => resolvePromise());
      });
      await registry.close();
    },
  };
}

function parseFlags(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    if (eq > 0) out[arg.slice(2, eq)] = arg.slice(eq + 1);
    else if (argv[i + 1] && !argv[i + 1].startsWith('--')) out[arg.slice(2)] = argv[++i];
    else out[arg.slice(2)] = true;
  }
  return out;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.umask(0o077);
  const flags = parseFlags(process.argv.slice(2));
  const databaseUrl = flags['database-url'] ?? process.env.APOLLO_DATABASE_URL ?? null;
  const pgSchema = flags['pg-schema'] ?? process.env.APOLLO_PG_SCHEMA ?? 'apollo';
  const dbPath = flags.db ?? process.env.APOLLO_HUB_DB ?? null;
  const artifactDir = flags.artifacts ?? process.env.APOLLO_ARTIFACT_DIR ?? null;
  const artifactRedirectBaseUrl = flags['artifact-redirect-base-url'] ?? process.env.APOLLO_ARTIFACT_REDIRECT_BASE_URL ?? null;
  const operatorToken = process.env.APOLLO_OPERATOR_TOKEN ?? null;
  const principalsFile = flags['principals-file'] ?? process.env.APOLLO_PRINCIPALS_FILE;
  const principals = principalsFile ? JSON.parse(readFileSync(principalsFile, 'utf8')) : [];
  const host = flags.host ?? process.env.APOLLO_HUB_HOST ?? '127.0.0.1';
  const port = Number(flags.port ?? process.env.APOLLO_HUB_PORT ?? 8090);
  const hubId = flags['hub-id'] ?? process.env.APOLLO_HUB_ID ?? undefined;
  const reconcileIntervalMs = Number(flags['reconcile-interval-ms'] ?? process.env.APOLLO_RECONCILE_INTERVAL_MS ?? 15000);
  const publisherKeyFile = flags['publisher-public-key'] ?? process.env.APOLLO_PUBLISHER_PUBLIC_KEY;
  const publisherPublicKeys = publisherKeyFile ? readFileSync(publisherKeyFile, 'utf8') : null;
  const requireSignature = Boolean(flags['require-signature'] || process.env.APOLLO_REQUIRE_SIGNATURE === 'true');
  if (!databaseUrl && !dbPath) {
    throw new Error('Apollo Hub requires --database-url / APOLLO_DATABASE_URL (PostgreSQL) or --db / APOLLO_HUB_DB (SQLite)');
  }
  const hub = createApolloHubServer({
    dbPath,
    databaseUrl,
    pgSchema,
    artifactDir,
    artifactRedirectBaseUrl,
    operatorToken,
    principals,
    publisherPublicKeys,
    requireSignature,
    hubId,
    reconcileIntervalMs,
  });
  const listening = await hub.start(port, host);
  console.log(JSON.stringify({
    service: 'mdn-apollo-hub',
    version: HUB_VERSION,
    storageBackend: hub.storageBackend,
    hubId: hub.reconciler.hubId,
    listening,
    pgSchema: databaseUrl ? pgSchema : null,
    dbPath: databaseUrl ? null : dbPath,
    artifactDir,
    artifactRedirectBaseUrl,
    reconcileIntervalMs,
  }));
}
