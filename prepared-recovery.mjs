import { createHash } from 'node:crypto';
import { canonicalJson } from './fleet-report.mjs';

// The operator authorizes a particular held receipt and an already-prepared installation.
const sha = /^[0-9a-f]{64}$/;
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
export const preparedRecoveryProduct = 'mdn-company-workshop';
export const preparedUnlockFence = 'foundry_recovery_hold: PREPARED_UNLOCK_AWAITING_TICK';
export const preparedVerifiedHold = 'foundry_recovery_hold: PREPARED_RECOVERY_VERIFIED';
export const preparedRecoveryHold = 'foundry_recovery_hold: FOUNDRY_RECOVERY_NOT_VERIFIED';

export function validatePreparedRecovery(input, now = Date.now()) {
  const { requestId, installationId, target, digest, receiptSha256, baselineRelease, prepared, expiresAt, signatureSha256 } = input ?? {};
  const expires = typeof expiresAt === 'string' ? Date.parse(expiresAt) : NaN;
  if (typeof requestId !== 'string' || !uuid.test(requestId) || typeof installationId !== 'string' || !/^[a-zA-Z0-9_.-]{1,100}$/.test(installationId)
      || typeof target !== 'string' || !/^[a-zA-Z0-9_.-]{1,100}$/.test(target)
      || ![digest, receiptSha256, baselineRelease, signatureSha256, prepared?.release, prepared?.bundleDigest].every(x => typeof x === 'string' && sha.test(x))
      || typeof prepared?.installationId !== 'string' || !uuid.test(prepared.installationId) || prepared.release === baselineRelease || typeof expiresAt !== 'string'
      || !Number.isFinite(expires) || expires <= now || expires - now > 600_000) {
    throw Object.assign(new Error('Invalid or expired prepared recovery request'), { statusCode: 400 });
  }
  return { requestId, installationId, target, digest, receiptSha256, baselineRelease, signatureSha256,
    prepared: { installationId: prepared.installationId, release: prepared.release, bundleDigest: prepared.bundleDigest }, expiresAt };
}

export function assertHeldPreparedRecovery(status, request) {
  if (!status.paused || !status.signatureVerified || status.blockedReason !== preparedRecoveryHold
      || status.actual?.ontologyRelease !== request.baselineRelease || status.actual?.archiveDigest === request.digest
      || status.desired?.solution !== preparedRecoveryProduct || status.desired.archiveDigest !== request.digest
      || status.desired.recalled || status.healthChecks?.interruptedPreparedSignature !== request.signatureSha256) {
    throw Object.assign(new Error('Installation does not match the held prepared recovery request'), { statusCode: 409 });
  }
}

export const recoveryFingerprint = value => createHash('sha256').update(canonicalJson(value)).digest('hex');

export function validatePreparedUnlock(input) {
  const { recoveryId, installationSha256, ...base } = input ?? {};
  const request = validatePreparedRecovery(base);
  if (typeof recoveryId !== 'string' || !uuid.test(recoveryId) || recoveryId === request.requestId ||
      typeof installationSha256 !== 'string' || !sha.test(installationSha256)) {
    throw Object.assign(new Error('Invalid prepared unlock binding'), { statusCode: 400 });
  }
  return { ...request, recoveryId, installationSha256 };
}

export function assertPreparedUnlock(status, request, recovery) {
  const marker = status.healthChecks?.preparedRecovery;
  if (!status.paused || !status.signatureVerified || status.blockedReason !== preparedVerifiedHold ||
      marker?.id !== request.recoveryId || marker.applied !== true ||
      marker.installationSha256 !== request.installationSha256 || marker.signatureSha256 !== request.signatureSha256 ||
      status.actual?.archiveDigest !== request.digest || status.actual?.ontologyRelease !== request.prepared.release ||
      status.actual?.solution !== preparedRecoveryProduct || status.actual?.solutionVersion !== status.desired?.solutionVersion ||
      status.desired?.solution !== preparedRecoveryProduct || status.desired.archiveDigest !== request.digest ||
      status.desired.recalled || (status.desired.overlayDigest ?? null) !== (status.actual.overlayDigest ?? null) ||
      recovery?.requestId !== request.recoveryId ||
      ['installationId', 'target', 'digest', 'baselineRelease', 'signatureSha256'].some(key => request[key] !== recovery[key]) ||
      canonicalJson(recovery.prepared) !== canonicalJson(request.prepared)) {
    throw Object.assign(new Error('Installation does not match the verified held recovery'), { statusCode: 409 });
  }
}

const nativePrepareStages = new Set(['prepare_solution_upgrade', 'prepare_solution_rollback']);

export function rolloutDiagnostics(receipt) {
  const diagnostics = {};
  for (const key of ['apply', 'restore']) {
    const entry = receipt?.diagnostics?.[key];
    if (typeof entry?.reason === 'string' && /^[A-Z_0-9]{1,80}$/.test(entry.reason)
        && (key === 'apply' ? ['apply', 'verify'].includes(entry.phase) : entry.phase === 'restore')) {
      diagnostics[key] = { phase: entry.phase, reason: entry.reason,
        ...(nativePrepareStages.has(entry.failedStage) && { failedStage: entry.failedStage }) };
    }
  }
  return diagnostics;
}
