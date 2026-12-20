import { createHash } from 'node:crypto';
import { compareSemver } from './semver.mjs';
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

export const preparedDiagnosticStages = new Set([
  'preflight',
  'prepare_solution_upgrade',
  'prepare_solution_rollback',
  'activate_solution_upgrade',
  'activate_prepared_solution_recovery',
  'evaluate_bundle_gate',
  'release_evaluation',
  'runtime_queue_guard',
]);
const diagnosticReason = /^[A-Z][A-Z0-9_]{0,79}$/;
const diagnosticPhases = new Set(['preflight', 'apply', 'verify', 'restore']);
const isValidFoundryStatus = status => Number.isInteger(status) && status >= 400 && status <= 599;

export function isFirstOnboardingHeldActual(actual) {
  return Boolean(actual) && typeof actual === 'object' && !Array.isArray(actual) &&
    actual.solution === preparedRecoveryProduct &&
    actual.solutionVersion === '0.0.0' &&
    (actual.archiveDigest ?? null) === null &&
    (actual.ontologyRelease ?? null) === null &&
    (actual.overlayDigest ?? null) === null &&
    (actual.overlayConfigDigest ?? null) === null &&
    (actual.ociImage ?? null) === null &&
    (actual.components == null || (typeof actual.components === 'object' && !Array.isArray(actual.components) && Object.keys(actual.components).length === 0));
}

export function isFirstOnboardingHeldReceipt(receipt, localState) {
  return Boolean(receipt) && typeof receipt === 'object' && !Array.isArray(receipt) &&
    receipt.solutionVersion === '0.0.0' &&
    (receipt.digest ?? null) === null &&
    (receipt.archiveDigest ?? null) === null &&
    (receipt.release ?? null) === null &&
    (receipt.installation?.release ?? null) === null &&
    (receipt.overlayDigest ?? null) === null &&
    (receipt.overlayConfigDigest ?? null) === null &&
    (receipt.ociImage ?? null) === null &&
    isFirstOnboardingHeldActual(localState);
}

export function validatePreparedRecovery(input, now = Date.now(), { allowFirstOnboarding = false } = {}) {
  const { requestId, installationId, target, digest, receiptSha256, baselineRelease, prepared, expiresAt, signatureSha256, firstOnboarding } = input ?? {};
  const expires = typeof expiresAt === 'string' ? Date.parse(expiresAt) : NaN;
  if ((!allowFirstOnboarding && (firstOnboarding !== undefined || input?.successor !== undefined))
      || typeof requestId !== 'string' || !uuid.test(requestId) || typeof installationId !== 'string' || !/^[a-zA-Z0-9_.-]{1,100}$/.test(installationId)
      || typeof target !== 'string' || !/^[a-zA-Z0-9_.-]{1,100}$/.test(target)
      || ![digest, receiptSha256, baselineRelease, signatureSha256, prepared?.release, prepared?.bundleDigest].every(x => typeof x === 'string' && sha.test(x))
      || typeof prepared?.installationId !== 'string' || !uuid.test(prepared.installationId) || prepared.release === baselineRelease || typeof expiresAt !== 'string'
      || !Number.isFinite(expires) || expires <= now || expires - now > 600_000) {
    throw Object.assign(new Error('Invalid or expired prepared recovery request'), { statusCode: 400 });
  }
  return { requestId, installationId, target, digest, receiptSha256, baselineRelease, signatureSha256,
    prepared: { installationId: prepared.installationId, release: prepared.release, bundleDigest: prepared.bundleDigest }, expiresAt };
}

// Explicitly bound to the uninstalled first-onboarding case. No fallback to an
// ordinary recovery when a successor field is malformed or unsupported.
function successorScope(input, request) {
  const s = input.successor;
  if (s === undefined) return {};
  const version = /^(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})$/;
  if (input.firstOnboarding !== true || !s || typeof s !== 'object' || Array.isArray(s) ||
      Object.keys(s).length !== 7 ||
      ![s.previousDigest, s.previousSignatureSha256, s.evaluationPlanDigest].every(x => typeof x === 'string' && sha.test(x)) ||
      ![s.staticEvaluationId, s.scenarioEvaluationId].every(x => typeof x === 'string' && uuid.test(x)) ||
      ![s.previousVersion, s.version].every(x => typeof x === 'string' && version.test(x)) ||
      compareSemver(s.version, s.previousVersion) <= 0 || s.staticEvaluationId === s.scenarioEvaluationId ||
      s.previousDigest === request.digest || s.previousSignatureSha256 === request.signatureSha256) {
    throw Object.assign(new Error('Invalid signed prepared successor scope'), { statusCode: 400 });
  }
  return { successor: { ...s } };
}

// During forward authorization and until the independent unlock, the actual
// desired release must remain the failed one. Only compare the candidate's
// version using this projection. Never persist it during forward authorization.
export function successorTarget(entry, request) {
  const s = request.successor;
  if (!s) return entry;
  if (entry.desired?.archiveDigest !== s.previousDigest || entry.failedTargetDigest !== s.previousDigest ||
      entry.desired.solutionVersion !== s.previousVersion || entry.desired.recalled) {
    throw Object.assign(new Error('Signed predecessor does not match the held target'), { statusCode: 409 });
  }
  return { ...entry, desired: { ...entry.desired, archiveDigest: request.digest, solutionVersion: s.version } };
}

function validatePreparedScope(input, request) {
  const { anchorInstallationId, customer, stage, firstOnboarding } = input;
  if (typeof anchorInstallationId !== 'string' || !uuid.test(anchorInstallationId) ||
      anchorInstallationId === request.prepared.installationId ||
      (firstOnboarding !== undefined && typeof firstOnboarding !== 'boolean') ||
      ![customer, stage].every(value => typeof value === 'string' && value.length > 0 && value.length <= 100)) {
    throw Object.assign(new Error('Invalid named prepared forward scope'), { statusCode: 400 });
  }
  return { anchorInstallationId, customer, stage, ...successorScope(input, request), ...(firstOnboarding === true && { firstOnboarding: true }) };
}

export function validatePreparedForward(input, now = Date.now()) {
  const request = validatePreparedRecovery(input, now, { allowFirstOnboarding: true });
  const scope = validatePreparedScope(input, request);
  const { approvalName } = input;
  if (typeof approvalName !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9 _.:-]{0,99}$/.test(approvalName)) {
    throw Object.assign(new Error('Invalid prepared forward approval name'), { statusCode: 400 });
  }
  return { ...request, ...scope, approvalName };
}

export function assertHeldPreparedRecovery(status, request, { forward = false } = {}) {
  const firstOnboarding = forward && request.firstOnboarding === true;
  const baselineMatches = firstOnboarding
    ? isFirstOnboardingHeldActual(status.actual)
    : status.actual?.ontologyRelease === request.baselineRelease;
  if (!status.paused || !status.signatureVerified || status.blockedReason !== preparedRecoveryHold
      || !baselineMatches || status.actual?.archiveDigest === request.digest
      || status.desired?.solution !== preparedRecoveryProduct || status.desired.archiveDigest !== (request.successor?.previousDigest ?? request.digest)
      || status.desired.recalled || (forward && (status.customer !== request.customer || status.stage !== request.stage)) ||
      (!forward || status.healthChecks?.interruptedPreparedSignature != null) &&
        status.healthChecks?.interruptedPreparedSignature !== (request.successor?.previousSignatureSha256 ?? request.signatureSha256)) {
    throw Object.assign(new Error('Installation does not match the held prepared recovery request'), { statusCode: 409 });
  }
}

export const recoveryFingerprint = value => createHash('sha256').update(canonicalJson(value)).digest('hex');

export function validatePreparedUnlock(input, now = Date.now()) {
  const { recoveryId, installationSha256, ...base } = input ?? {};
  const hasScope = base.anchorInstallationId !== undefined;
  const request = validatePreparedRecovery(base, now, { allowFirstOnboarding: hasScope });
  if ((!hasScope && base.successor !== undefined) || typeof recoveryId !== 'string' || !uuid.test(recoveryId) || recoveryId === request.requestId ||
      typeof installationSha256 !== 'string' || !sha.test(installationSha256)) {
    throw Object.assign(new Error('Invalid prepared unlock binding'), { statusCode: 400 });
  }
  const scope = hasScope ? validatePreparedScope(base, request) : {};
  return { ...request, ...scope, recoveryId, installationSha256 };
}

export function assertPreparedUnlock(status, request, recovery) {
  const marker = status.healthChecks?.preparedRecovery;
  const forwardScope = recovery?.anchorInstallationId !== undefined;
  if (canonicalJson(recovery?.successor ?? null) !== canonicalJson(request.successor ?? null) ||
      (request.successor && marker?.successorSha256 !== recoveryFingerprint(request.successor))) {
    throw Object.assign(new Error('Signed successor authorization changed'), { statusCode: 409 });
  }
  if (forwardScope && (marker?.anchorInstallationId !== recovery.anchorInstallationId ||
      request.anchorInstallationId !== recovery.anchorInstallationId ||
      Boolean(marker?.firstOnboarding) !== Boolean(recovery.firstOnboarding) ||
      Boolean(request.firstOnboarding) !== Boolean(recovery.firstOnboarding) ||
      request.customer !== recovery.customer || request.stage !== recovery.stage ||
      recovery.customer !== status.customer || recovery.stage !== status.stage)) {
    throw Object.assign(new Error('Prepared unlock forward scope changed'), { statusCode: 409 });
  }
  if (!forwardScope && (marker?.firstOnboarding !== undefined || request.firstOnboarding !== undefined)) {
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


const PREPARED_CHANNEL_RANK = { dev: 0, rc: 1, release: 2 };

export function assertPreparedRelease(status, release, request, trust) {
  const signature = release?.signature;
  let trusted = false;
  try {
    trusted = verifyReleaseAttestation(signature, trust).valid;
  } catch {
    // A malformed envelope is ineligible.
  }
  const relRank = PREPARED_CHANNEL_RANK[release?.channel];
  const sigRank = PREPARED_CHANNEL_RANK[signature?.channel];
  const statusRank = PREPARED_CHANNEL_RANK[status?.channel];
  if (!trusted || release.recalled || release.kind !== 'solution' || release.solution !== preparedRecoveryProduct ||
      relRank === undefined || statusRank === undefined || sigRank === undefined ||
      relRank < statusRank || relRank < sigRank ||
      release.solutionVersion !== status.desired.solutionVersion ||
      release.archiveDigest !== request.digest || signature.archiveDigest !== request.digest ||
      signature.solution !== release.solution || signature.solutionVersion !== release.solutionVersion ||
      signature.kind !== release.kind ||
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
      recovery.anchorInstallationId === request.anchorInstallationId &&
      Boolean(recovery.firstOnboarding) === Boolean(request.firstOnboarding))) &&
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

function sanitizeDiagnosticEntry(entry, allowedPhases) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return null;
  if (typeof entry.reason !== 'string' || !diagnosticReason.test(entry.reason) || !allowedPhases.has(entry.phase)) {
    return null;
  }
  return {
    phase: entry.phase,
    reason: entry.reason,
    ...(preparedDiagnosticStages.has(entry.failedStage) && { failedStage: entry.failedStage }),
    ...(isValidFoundryStatus(entry.foundryStatus) && { foundryStatus: entry.foundryStatus }),
  };
}

export function rolloutDiagnostics(receipt) {
  const diagnostics = {};
  const phaseRules = {
    preflight: new Set(['preflight']),
    apply: new Set(['preflight', 'apply', 'verify']),
    restore: new Set(['restore']),
  };
  for (const key of ['preflight', 'apply', 'restore']) {
    const clean = sanitizeDiagnosticEntry(receipt?.diagnostics?.[key], phaseRules[key]);
    if (clean) diagnostics[key] = clean;
  }
  return diagnostics;
}

export function extractPreparedRejection(result, diagnostics = rolloutDiagnostics(result), fallbackPhase = 'apply') {
  const phase = diagnosticPhases.has(fallbackPhase) ? fallbackPhase : 'apply';
  if (diagnostics?.preflight) return diagnostics.preflight;
  if (diagnostics?.apply) return diagnostics.apply;
  if (typeof result?.reason === 'string' && diagnosticReason.test(result.reason)) {
    return {
      phase: diagnosticPhases.has(result.phase) ? result.phase : phase,
      reason: result.reason,
      ...(preparedDiagnosticStages.has(result.failedStage) && { failedStage: result.failedStage }),
      ...(isValidFoundryStatus(result.foundryStatus) && { foundryStatus: result.foundryStatus }),
    };
  }
  return { phase, reason: 'PREPARED_RECOVERY_NOT_VERIFIED' };
}

export function extractPreparedRejectionFromError(error, fallbackPhase = 'apply') {
  const phase = diagnosticPhases.has(fallbackPhase) ? fallbackPhase : 'apply';
  const msg = typeof error?.message === 'string' ? error.message : '';
  const blockedMatch = /\bForge runtime (preflight|apply|verify|restore) blocked: ([A-Z][A-Z0-9_]{0,79})\b/.exec(msg);
  if (blockedMatch) {
    const rejection = { phase: blockedMatch[1], reason: blockedMatch[2] };
    return { rejection, diagnostics: { [blockedMatch[1] === 'preflight' ? 'preflight' : 'apply']: rejection } };
  }
  const jsonStart = msg.indexOf('{');
  if (jsonStart >= 0) {
    try {
      const parsed = JSON.parse(msg.slice(jsonStart));
      const diagnostics = rolloutDiagnostics(parsed);
      if (diagnostics.preflight || diagnostics.apply || (typeof parsed?.reason === 'string' && diagnosticReason.test(parsed.reason))) {
        return { rejection: extractPreparedRejection(parsed, diagnostics, phase), diagnostics };
      }
    } catch {
      // Ignore non-JSON stderr; never leak raw error strings.
    }
  }
  return { rejection: { phase, reason: 'PREPARED_RECOVERY_NOT_VERIFIED' }, diagnostics: {} };
}

export function validatePreparedRejection(input) {
  const { requestId, forward, rejection, diagnostics } = input ?? {};
  const cleanRejection = sanitizeDiagnosticEntry(rejection, diagnosticPhases);
  if (typeof requestId !== 'string' || !uuid.test(requestId) || typeof forward !== 'boolean' || !cleanRejection) {
    throw Object.assign(new Error('Invalid prepared rejection audit payload'), { statusCode: 400 });
  }
  return {
    requestId,
    forward,
    rejection: cleanRejection,
    diagnostics: diagnostics === undefined ? {} : rolloutDiagnostics({ diagnostics }),
  };
}
