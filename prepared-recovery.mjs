import { createHash } from 'node:crypto';
import { isNamedApprovalActor } from './auth.mjs';
import { verifyReleaseAttestation } from './signing.mjs';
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

function validatePreparedScope(input, request) {
  const { anchorInstallationId, customer, stage } = input;
  if (typeof anchorInstallationId !== 'string' || !uuid.test(anchorInstallationId) ||
      anchorInstallationId === request.prepared.installationId ||
      ![customer, stage].every(value => typeof value === 'string' && value.length > 0 && value.length <= 100)) {
    throw Object.assign(new Error('Invalid named prepared forward scope'), { statusCode: 400 });
  }
  return { anchorInstallationId, customer, stage };
}

export function validatePreparedForward(input, now = Date.now()) {
  const request = validatePreparedRecovery(input, now);
  const scope = validatePreparedScope(input, request);
  const { approvalName } = input;
  if (typeof approvalName !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9 _.:-]{0,99}$/.test(approvalName)) {
    throw Object.assign(new Error('Invalid prepared forward approval name'), { statusCode: 400 });
  }
  return { ...request, ...scope, approvalName };
}

export function assertHeldPreparedRecovery(status, request, { forward = false } = {}) {
  if (!status.paused || !status.signatureVerified || status.blockedReason !== preparedRecoveryHold
      || status.actual?.ontologyRelease !== request.baselineRelease || status.actual?.archiveDigest === request.digest
      || status.desired?.solution !== preparedRecoveryProduct || status.desired.archiveDigest !== request.digest
      || status.desired.recalled || (forward && (status.customer !== request.customer || status.stage !== request.stage)) ||
      (!forward || status.healthChecks?.interruptedPreparedSignature != null) &&
        status.healthChecks?.interruptedPreparedSignature !== request.signatureSha256) {
    throw Object.assign(new Error('Installation does not match the held prepared recovery request'), { statusCode: 409 });
  }
}

export const recoveryFingerprint = value => createHash('sha256').update(canonicalJson(value)).digest('hex');

export function validatePreparedUnlock(input, now = Date.now()) {
  const { recoveryId, installationSha256, ...base } = input ?? {};
  const request = validatePreparedRecovery(base, now);
  if (typeof recoveryId !== 'string' || !uuid.test(recoveryId) || recoveryId === request.requestId ||
      typeof installationSha256 !== 'string' || !sha.test(installationSha256)) {
    throw Object.assign(new Error('Invalid prepared unlock binding'), { statusCode: 400 });
  }
  const scope = base.anchorInstallationId === undefined ? {} : validatePreparedScope(base, request);
  return { ...request, ...scope, recoveryId, installationSha256 };
}

export function assertPreparedUnlock(status, request, recovery) {
  const marker = status.healthChecks?.preparedRecovery;
  const forwardScope = recovery?.anchorInstallationId !== undefined;
  if (forwardScope && (marker?.anchorInstallationId !== recovery.anchorInstallationId ||
      request.anchorInstallationId !== recovery.anchorInstallationId ||
      request.customer !== recovery.customer || request.stage !== recovery.stage ||
      recovery.customer !== status.customer || recovery.stage !== status.stage)) {
    throw Object.assign(new Error('Prepared unlock forward scope changed'), { statusCode: 409 });
  }
  if (!status.paused || !status.signatureVerified || status.blockedReason !== preparedVerifiedHold ||
      marker?.id !== request.recoveryId || marker.applied !== true ||
      marker.installationSha256 !== request.installationSha256 || marker.signatureSha256 !== request.signatureSha256 ||
      status.actual?.archiveDigest !== request.digest || status.actual?.ontologyRelease !== request.prepared.release ||
      status.actual?.solution !== preparedRecoveryProduct || status.actual?.solutionVersion !== status.desired?.solutionVersion ||
      status.desired?.solution !== preparedRecoveryProduct || status.desired.archiveDigest !== request.digest ||
      status.desired.recalled || (status.desired.overlayDigest ?? null) !== (status.actual.overlayDigest ?? null) ||
      recovery?.requestId !== request.recoveryId ||
      (status.desired.overlayConfigDigest ?? null) !== (status.actual.overlayConfigDigest ?? null) ||
      ['installationId', 'target', 'digest', 'baselineRelease', 'signatureSha256'].some(key => request[key] !== recovery[key]) ||
      canonicalJson(recovery.prepared) !== canonicalJson(request.prepared)) {
    throw Object.assign(new Error('Installation does not match the verified held recovery'), { statusCode: 409 });
  }
}


export function assertPreparedRelease(status, release, request, trust) {
  const signature = release?.signature;
  let trusted = false;
  try {
    trusted = verifyReleaseAttestation(signature, trust).valid;
  } catch {
    // A malformed envelope is ineligible.
  }
  if (!trusted || release.recalled || release.kind !== 'solution' || release.solution !== preparedRecoveryProduct ||
      release.channel !== status.channel || release.solutionVersion !== status.desired.solutionVersion ||
      release.archiveDigest !== request.digest || signature.archiveDigest !== request.digest ||
      signature.solution !== release.solution || signature.solutionVersion !== release.solutionVersion ||
      signature.kind !== release.kind || signature.channel !== release.channel ||
      release.ociImage || release.evolve_provenance || Object.keys(release.dependencies ?? {}).length ||
      recoveryFingerprint(signature) !== request.signatureSha256) {
    throw Object.assign(new Error('Prepared release is not eligible or trusted'), { statusCode: 409 });
  }
}

export function preparedUnlockMarker(request) {
  return { id: request.requestId, digest: request.digest, release: request.prepared.release,
    signatureSha256: request.signatureSha256, approvalSha256: recoveryFingerprint(request) };
}

export function assertPreparedResume(status, request) {
  const marker = status.healthChecks?.preparedUnlock;
  if (!status.signatureVerified || !status.paused || status.blockedReason !== preparedUnlockFence ||
      !samePreparedUnlock(status, request, marker)) {
    throw Object.assign(new Error('Installation has no matching pending prepared unlock'), { statusCode: 409 });
  }
}

export function samePreparedUnlock(status, request, marker = status.healthChecks?.preparedUnlock) {
  const recovery = status.healthChecks?.preparedRecovery;
  return Boolean(request?.target) && status.installationId === request.installationId &&
    recovery?.id === request.recoveryId && recovery.applied === true &&
    recovery.installationSha256 === request.installationSha256 && recovery.signatureSha256 === request.signatureSha256 &&
    (!request.anchorInstallationId || (request.customer === status.customer && request.stage === status.stage &&
      recovery.anchorInstallationId === request.anchorInstallationId)) &&
    marker?.approvalSha256 === status.healthChecks?.preparedUnlockAuditClosed &&
    canonicalJson(marker ?? null) === canonicalJson(preparedUnlockMarker(request)) &&
    status.actual?.archiveDigest === request.digest && status.actual?.ontologyRelease === request.prepared.release &&
    status.actual?.solution === preparedRecoveryProduct && status.desired?.solution === preparedRecoveryProduct &&
    status.actual?.solutionVersion === status.desired.solutionVersion && status.desired.archiveDigest === request.digest &&
    (status.actual.overlayDigest ?? null) === (status.desired.overlayDigest ?? null) &&
    (status.actual.overlayConfigDigest ?? null) === (status.desired.overlayConfigDigest ?? null);
}

export function assertOrdinaryResume(status) {
  if ([status.pauseReason, status.blockedReason].some(reason => reason?.includes('foundry_recovery_hold:')) ||
      status.healthChecks?.preparedUnlock && status.paused) {
    throw Object.assign(new Error('Foundry recovery hold requires a named prepared resume'), { statusCode: 409 });
  }
}

export function findPreparedRequestId(input) {
  if (typeof input?.requestId !== 'string' || !uuid.test(input.requestId)) {
    throw Object.assign(new Error('Invalid prepared resume request ID'), { statusCode: 400 });
  }
  return input.requestId;
}

export function findPreparedConfirmationId(input) {
  const requestId = findPreparedRequestId(input);
  const confirmationId = input.confirmationId;
  if (typeof confirmationId !== 'string' || !uuid.test(confirmationId) || confirmationId === requestId) {
    throw Object.assign(new Error('Invalid prepared resume confirmation ID'), { statusCode: 400 });
  }
  return confirmationId;
}

export function requireNamedPreparedActor(actor) {
  if (!isNamedApprovalActor(actor)) {
    throw Object.assign(new Error('Prepared approval requires an authenticated named approver'), { statusCode: 403 });
  }
}

export function preparedResumeRequest(unlock) {
  if (!unlock || !isNamedApprovalActor(unlock.actor)) {
    throw Object.assign(new Error('Unknown or unnamed prepared unlock authorization'), { statusCode: 409 });
  }
  const expires = Date.parse(unlock.detail.expiresAt);
  return validatePreparedUnlock(unlock.detail, expires - 1);
}

export function preparedResumeAuthorization(status, unlock, request, existing, actor, confirmationId, now) {
  requireNamedPreparedActor(actor);
  const { requestId } = request;
  const pauseReason = status.pauseReason;
  const knownHold = [preparedRecoveryHold, preparedVerifiedHold, preparedUnlockFence].some(reason =>
    pauseReason === reason || pauseReason === 'auto_paused: ' + reason || pauseReason === 'circuit_breaker: ' + reason);
  if (!knownHold || (unlock.detail.holdPauseReason !== undefined && unlock.detail.holdPauseReason !== pauseReason)) {
    throw Object.assign(new Error('The prepared resume pause changed'), { statusCode: 409 });
  }
  if (existing) {
    if (existing.actor === actor && existing.detail.pauseReason === pauseReason &&
        (existing.detail.confirmationId ?? null) === confirmationId &&
        recoveryFingerprint(existing.detail.request) === recoveryFingerprint(request)) return null;
    throw Object.assign(new Error('A different prepared resume authorization already exists'), { statusCode: 409 });
  }
  const expired = Date.parse(request.expiresAt) <= now.getTime();
  if (expired !== Boolean(confirmationId) || confirmationId === request.recoveryId) {
    throw Object.assign(new Error(expired ? 'Expired unlock requires named resume reconfirmation'
      : 'Prepared resume reconfirmation requires an expired unlock'), { statusCode: 409 });
  }
  return { requestId, request, pauseReason, ...(confirmationId && {
    confirmationId, unlockActor: unlock.actor, unlockSha256: recoveryFingerprint(unlock.detail),
  }) };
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
