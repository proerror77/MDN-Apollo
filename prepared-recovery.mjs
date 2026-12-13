// The operator authorizes a particular held receipt and an already-prepared installation.
const sha = /^[0-9a-f]{64}$/;
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
export const preparedRecoveryProduct = 'mdn-company-workshop';
export const preparedRecoveryHold = 'foundry_recovery_hold: FOUNDRY_RECOVERY_NOT_VERIFIED';

export function validatePreparedRecovery(input, now = Date.now()) {
  const { requestId, installationId, target, digest, receiptSha256, baselineRelease, prepared, expiresAt } = input ?? {};
  const expires = Date.parse(expiresAt);
  if (!uuid.test(requestId) || typeof installationId !== 'string' || !/^[a-zA-Z0-9_.-]{1,100}$/.test(installationId)
      || typeof target !== 'string' || !/^[a-zA-Z0-9_.-]{1,100}$/.test(target)
      || ![digest, receiptSha256, baselineRelease, prepared?.release, prepared?.bundleDigest].every(x => typeof x === 'string' && sha.test(x))
      || !uuid.test(prepared?.installationId) || prepared.release === baselineRelease || typeof expiresAt !== 'string'
      || !Number.isFinite(expires) || expires <= now || expires - now > 600_000) {
    throw Object.assign(new Error('Invalid or expired prepared recovery request'), { statusCode: 400 });
  }
  return { requestId, installationId, target, digest, receiptSha256, baselineRelease,
    prepared: { installationId: prepared.installationId, release: prepared.release, bundleDigest: prepared.bundleDigest }, expiresAt };
}

export function assertHeldPreparedRecovery(status, request) {
  if (!status.paused || !status.signatureVerified || status.blockedReason !== preparedRecoveryHold
      || status.actual?.ontologyRelease !== request.baselineRelease || status.actual?.archiveDigest === request.digest
      || status.desired?.solution !== preparedRecoveryProduct || status.desired.archiveDigest !== request.digest
      || status.desired.recalled) {
    throw Object.assign(new Error('Installation does not match the held prepared recovery request'), { statusCode: 409 });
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
