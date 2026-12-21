// First-class AIP Evolve candidate provenance schema validation, fail-closed digest integrity
// enforcement, safe archive manifest inspection, and live delivery convergence verification.
// Zero third-party dependencies.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream, existsSync, lstatSync, readFileSync } from 'node:fs';

export const EVOLVE_DELIVERY_MODES = new Set(['artifact_backed', 'behavior_config_only']);
const SHA256_REGEX = /^[a-f0-9]{64}$/;
const SAFE_ID_REGEX = /^[a-z0-9][a-z0-9_.:-]{0,127}$/i;
const OCI_DIGEST_SUFFIX_REGEX = /@sha256:([a-f0-9]{64})$/;
const MAX_MANIFEST_BYTES = 1024 * 1024;

const ALLOWED_PROVENANCE_KEYS = new Set([
  'candidate_digest',
  'candidateDigest',
  'proposal_id',
  'proposalId',
  'eval_run_id',
  'evalRunId',
  'holdout_eval_run_id',
  'holdoutEvalRunId',
  'agent_version_id',
  'agentVersionId',
  'delivery_mode',
  'deliveryMode',
]);

const MANIFEST_CANDIDATE_NAMES = [
  'release.json',
  'solution-package.json',
  'ontology-package.json',
  'release-descriptor.json',
  'overlay.json',
  'function.json',
  'bundle.json',
  'manifest.json',
];

function isPlainObject(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function makeError(message, statusCode = 400, code = undefined) {
  const err = new Error(message);
  err.statusCode = statusCode;
  if (code) err.code = code;
  return err;
}

function stableJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(stableJson).join(',') + ']';
  const keys = Object.keys(value).filter(k => value[k] !== undefined).sort();
  return '{' + keys.map(k => JSON.stringify(k) + ':' + stableJson(value[k])).join(',') + '}';
}

function pickField(obj, snakeKey, camelKey, label) {
  const hasSnake = Object.prototype.hasOwnProperty.call(obj, snakeKey) && obj[snakeKey] !== undefined;
  const hasCamel = Object.prototype.hasOwnProperty.call(obj, camelKey) && obj[camelKey] !== undefined;
  if (hasSnake && hasCamel && obj[snakeKey] !== obj[camelKey]) {
    throw makeError(
      `Conflicting ${label} fields: both ${snakeKey} and ${camelKey} were provided with different values`,
      400,
      'invalid_evolve_provenance',
    );
  }
  return hasSnake ? obj[snakeKey] : (hasCamel ? obj[camelKey] : undefined);
}

function requireSafeId(value, label) {
  if (typeof value !== 'string' || !SAFE_ID_REGEX.test(value.trim())) {
    throw makeError(
      `Invalid evolve_provenance.${label}: expected safe identifier (1-128 chars matching [a-zA-Z0-9_.:-])`,
      400,
      'invalid_evolve_provenance',
    );
  }
  return value.trim();
}

function optionalSafeId(value, label) {
  if (value === undefined || value === null || value === '') return null;
  return requireSafeId(value, label);
}

export function extractOciImageDigest(ociImage) {
  if (typeof ociImage !== 'string') return null;
  const match = OCI_DIGEST_SUFFIX_REGEX.exec(ociImage.trim());
  return match ? match[1] : null;
}

/**
 * Strictly validates and normalizes an optional `evolve_provenance` claim object into
 * canonical snake_case form. Returns `null` when absent/null.
 */
export function validateEvolveProvenance(raw) {
  if (raw === undefined || raw === null) return null;
  if (!isPlainObject(raw)) {
    throw makeError('Invalid evolve_provenance: must be a JSON object', 400, 'invalid_evolve_provenance');
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_PROVENANCE_KEYS.has(key)) {
      throw makeError(`Unknown evolve_provenance field: ${key}`, 400, 'invalid_evolve_provenance');
    }
  }

  const candidateDigest = pickField(raw, 'candidate_digest', 'candidateDigest', 'candidate_digest');
  if (typeof candidateDigest !== 'string' || !SHA256_REGEX.test(candidateDigest)) {
    throw makeError(
      'Invalid evolve_provenance.candidate_digest: expected 64-character lowercase hex SHA-256 digest',
      400,
      'invalid_evolve_provenance',
    );
  }

  const proposalId = requireSafeId(
    pickField(raw, 'proposal_id', 'proposalId', 'proposal_id'),
    'proposal_id',
  );
  const evalRunId = requireSafeId(
    pickField(raw, 'eval_run_id', 'evalRunId', 'eval_run_id'),
    'eval_run_id',
  );
  const holdoutEvalRunId = optionalSafeId(
    pickField(raw, 'holdout_eval_run_id', 'holdoutEvalRunId', 'holdout_eval_run_id'),
    'holdout_eval_run_id',
  );
  const agentVersionId = optionalSafeId(
    pickField(raw, 'agent_version_id', 'agentVersionId', 'agent_version_id'),
    'agent_version_id',
  );

  const deliveryMode = pickField(raw, 'delivery_mode', 'deliveryMode', 'delivery_mode');
  if (typeof deliveryMode !== 'string' || !EVOLVE_DELIVERY_MODES.has(deliveryMode)) {
    throw makeError(
      `Invalid evolve_provenance.delivery_mode: expected "artifact_backed" or "behavior_config_only"`,
      400,
      'invalid_evolve_provenance',
    );
  }

  return {
    candidate_digest: candidateDigest,
    proposal_id: proposalId,
    eval_run_id: evalRunId,
    ...(holdoutEvalRunId ? { holdout_eval_run_id: holdoutEvalRunId } : {}),
    ...(agentVersionId ? { agent_version_id: agentVersionId } : {}),
    delivery_mode: deliveryMode,
  };
}

/**
 * Extracts and validates `evolve_provenance` (accepting aliases `evolveProvenance`,
 * `candidate_provenance`, `candidateProvenance`) from a container object, failing closed
 * if conflicting aliases are supplied.
 */
export function extractEvolveProvenance(obj) {
  if (!isPlainObject(obj)) return null;
  const aliases = ['evolve_provenance', 'evolveProvenance', 'candidate_provenance', 'candidateProvenance'];
  let found = null;
  let foundKey = null;
  for (const key of aliases) {
    if (!Object.prototype.hasOwnProperty.call(obj, key) || obj[key] === undefined || obj[key] === null) {
      continue;
    }
    const normalized = validateEvolveProvenance(obj[key]);
    if (found && stableJson(found) !== stableJson(normalized)) {
      throw makeError(
        `Conflicting Evolve provenance fields (${foundKey} vs ${key})`,
        400,
        'invalid_evolve_provenance',
      );
    }
    found = normalized;
    foundKey = key;
  }
  return found;
}

/**
 * Extracts and validates an optional `expected_candidate_digest` (or `expectedCandidateDigest`)
 * precondition from request/CLI options.
 */
export function extractExpectedCandidateDigest(options) {
  if (!isPlainObject(options)) return null;
  const hasSnake = Object.prototype.hasOwnProperty.call(options, 'expected_candidate_digest')
    && options.expected_candidate_digest !== undefined
    && options.expected_candidate_digest !== null
    && options.expected_candidate_digest !== '';
  const hasCamel = Object.prototype.hasOwnProperty.call(options, 'expectedCandidateDigest')
    && options.expectedCandidateDigest !== undefined
    && options.expectedCandidateDigest !== null
    && options.expectedCandidateDigest !== '';
  if (hasSnake && hasCamel && options.expected_candidate_digest !== options.expectedCandidateDigest) {
    throw makeError(
      'Conflicting expected_candidate_digest and expectedCandidateDigest values',
      400,
      'invalid_expected_candidate_digest',
    );
  }
  const raw = hasSnake ? options.expected_candidate_digest : (hasCamel ? options.expectedCandidateDigest : null);
  if (raw === null) return null;
  if (typeof raw !== 'string' || !SHA256_REGEX.test(raw)) {
    throw makeError(
      'Invalid expected_candidate_digest: expected 64-character lowercase hex SHA-256 digest',
      400,
      'invalid_expected_candidate_digest',
    );
  }
  return raw;
}

async function computeFileSha256(filePath) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(filePath)) hash.update(chunk);
  return hash.digest('hex');
}

function normalizeTarEntryPath(rawPath) {
  return String(rawPath ?? '')
    .trim()
    .replace(/^\.\//, '')
    .replace(/^package\//, '');
}

/**
 * Extracts attested candidate provenance metadata from a parsed manifest JSON object
 * located inside a verified release archive.
 */
export function extractManifestCandidateAttestation(manifest, manifestFile = 'manifest.json') {
  if (!isPlainObject(manifest)) return null;
  const evolveProvenance = extractEvolveProvenance(manifest);
  const explicitDigests = new Set();
  const contentDigests = new Set();

  if (evolveProvenance?.candidate_digest) {
    explicitDigests.add(evolveProvenance.candidate_digest);
  }
  for (const key of ['candidate_digest', 'candidateDigest', 'attested_candidate_digest', 'attestedCandidateDigest']) {
    const val = manifest[key];
    if (val !== undefined && val !== null && val !== '') {
      if (typeof val !== 'string' || !SHA256_REGEX.test(val)) {
        throw makeError(
          `Invalid ${key} inside release manifest ${manifestFile}: expected 64-hex SHA-256`,
          400,
          'invalid_evolve_provenance',
        );
      }
      explicitDigests.add(val);
    }
  }
  if (explicitDigests.size > 1) {
    throw makeError(
      `Conflicting candidate_digest declarations inside release manifest ${manifestFile}`,
      409,
      'candidate_digest_mismatch',
    );
  }

  for (const val of [
    manifest.definitionDigest,
    manifest.ontology?.digest,
    manifest.overlayDigest,
    manifest.implementationDigest,
  ]) {
    if (typeof val === 'string' && SHA256_REGEX.test(val)) {
      contentDigests.add(val);
    }
  }

  return {
    manifestFile,
    evolveProvenance,
    explicitCandidateDigest: explicitDigests.size === 1 ? [...explicitDigests][0] : null,
    contentDigests: [...contentDigests],
  };
}

function inspectTarArchiveManifestSync(archivePath) {
  let listOut;
  try {
    listOut = execFileSync('tar', ['-tzf', archivePath], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 8 * 1024 * 1024,
    });
  } catch {
    // Not a tar.gz archive (e.g. raw binary test fixture) — nothing to inspect inside.
    return null;
  }

  const entries = listOut
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(Boolean);

  let matchedEntry = null;
  let matchedCanonicalName = null;
  for (const candidateName of MANIFEST_CANDIDATE_NAMES) {
    const hit = entries.find(e => {
      if (e.includes('..') || e.startsWith('/')) return false;
      return normalizeTarEntryPath(e) === candidateName;
    });
    if (hit) {
      matchedEntry = hit;
      matchedCanonicalName = candidateName;
      break;
    }
  }
  if (!matchedEntry || matchedEntry.startsWith('-')) return null;

  // Verify the selected entry is a single regular file (not a symlink/hardlink/device) via `tar -tvzf`.
  let verboseLines = [];
  try {
    verboseLines = execFileSync('tar', ['-tvzf', archivePath, matchedEntry], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 64 * 1024,
    })
      .split(/\r?\n/)
      .map(l => l.trim())
      .filter(Boolean);
  } catch (err) {
    throw makeError(
      `Failed to inspect manifest entry "${matchedEntry}" inside release archive: ${err.message}`,
      400,
      'invalid_archive',
    );
  }
  if (verboseLines.length !== 1 || !verboseLines[0].startsWith('-')) {
    throw makeError(
      `Refusing non-regular manifest entry "${matchedEntry}" inside release archive`,
      400,
      'invalid_archive',
    );
  }

  let contentBuf;
  try {
    contentBuf = execFileSync('tar', ['-xzOf', archivePath, matchedEntry], {
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: MAX_MANIFEST_BYTES + 1024,
    });
  } catch (err) {
    throw makeError(
      `Failed to read release manifest "${matchedEntry}" (corrupt archive or exceeds 1 MiB limit): ${err.message}`,
      400,
      'invalid_archive',
    );
  }
  if (contentBuf.length > MAX_MANIFEST_BYTES) {
    throw makeError(`Release manifest "${matchedEntry}" exceeds 1 MiB limit`, 400, 'invalid_archive');
  }

  let parsed;
  try {
    parsed = JSON.parse(contentBuf.toString('utf8'));
  } catch {
    throw makeError(`Invalid JSON in release manifest "${matchedEntry}"`, 400, 'invalid_archive');
  }
  return extractManifestCandidateAttestation(parsed, matchedCanonicalName);
}

/**
 * Synchronous variant of `inspectReleaseArchiveProvenance` for SQLite FleetRegistry / CLI callers.
 */
export function inspectReleaseArchiveProvenanceSync(archivePath, expectedArchiveDigest = null) {
  if (!archivePath || !existsSync(archivePath)) return null;
  const st = lstatSync(archivePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw makeError(`Refusing non-regular file for archive inspection: ${archivePath}`, 400, 'invalid_archive');
  }
  if (expectedArchiveDigest) {
    const actualSha = createHash('sha256').update(readFileSync(archivePath)).digest('hex');
    if (actualSha !== expectedArchiveDigest) {
      throw makeError(
        `Staged archive SHA-256 integrity failure: expected ${expectedArchiveDigest}, got ${actualSha}`,
        409,
        'archive_digest_mismatch',
      );
    }
  }
  return inspectTarArchiveManifestSync(archivePath);
}

/**
 * Safely inspects a `.tar.gz` archive on disk (first verifying its SHA-256 matches
 * `expectedArchiveDigest` when supplied) and extracts attested candidate metadata from
 * any standard Apollo/Foundry manifest inside the archive.
 * Returns `null` if the file is not a `.tar.gz` archive or contains no recognized manifest.
 */
export async function inspectReleaseArchiveProvenance(archivePath, expectedArchiveDigest = null) {
  if (!archivePath || !existsSync(archivePath)) return null;
  const st = lstatSync(archivePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw makeError(`Refusing non-regular file for archive inspection: ${archivePath}`, 400, 'invalid_archive');
  }
  if (expectedArchiveDigest) {
    const actualSha = await computeFileSha256(archivePath);
    if (actualSha !== expectedArchiveDigest) {
      throw makeError(
        `Staged archive SHA-256 integrity failure: expected ${expectedArchiveDigest}, got ${actualSha}`,
        409,
        'archive_digest_mismatch',
      );
    }
  }
  return inspectTarArchiveManifestSync(archivePath);
}

/**
 * Enforces fail-closed cryptographic digest integrity when publishing or binding a release
 * carrying `evolve_provenance`.
 *
 * Rules:
 * 1. If the verified archive's inner manifest explicitly declares `evolve_provenance` or
 *    `candidate_digest`, it MUST exactly match `evolveProvenance` (both `artifact_backed` and
 *    `behavior_config_only`).
 * 2. If `callerManifest` (e.g. `releaseManifest` passed on registration) declares an explicit
 *    `evolve_provenance` / `candidate_digest`, it MUST NOT contradict `evolveProvenance`.
 *    (An unverified caller manifest NEVER waives archive digest verification!)
 * 3. For `delivery_mode === 'artifact_backed'`, `evolveProvenance.candidate_digest` MUST match
 *    at least one cryptographically verified artifact identity:
 *      - `archiveDigest` (the signed release archive SHA-256), OR
 *      - immutable `ociImage` digest (`repo@sha256:<64-hex>`), OR
 *      - an attested candidate/content digest inside the SHA-256-verified archive manifest
 *        (`archiveManifestAttestation`).
 *    Otherwise fails closed with HTTP 409 (`code: 'candidate_digest_mismatch'`).
 */
export function extractFoundryBundleDeliveryProvenance(response) {
  if (!isPlainObject(response)) {
    throw makeError('Invalid Foundry bundle delivery provenance response: expected JSON object', 400, 'invalid_evolve_provenance');
  }
  const evolveProvenance = extractEvolveProvenance(response);
  if (!evolveProvenance) {
    throw makeError('Foundry bundle delivery provenance response missing evolve_provenance', 400, 'invalid_evolve_provenance');
  }
  const declaredDigests = [
    response.candidate_digest,
    response.candidateDigest,
    response.bundle_digest,
    response.bundleDigest,
  ].filter(v => v !== undefined && v !== null && v !== '');
  for (const d of declaredDigests) {
    if (typeof d !== 'string' || !SHA256_REGEX.test(d)) {
      throw makeError('Invalid candidate/bundle digest in Foundry delivery provenance response', 400, 'invalid_evolve_provenance');
    }
    if (d !== evolveProvenance.candidate_digest) {
      throw makeError(
        `Conflicting digest in Foundry delivery provenance (${d} vs evolve_provenance.candidate_digest ${evolveProvenance.candidate_digest})`,
        409,
        'candidate_digest_mismatch',
      );
    }
  }
  return {
    candidate_digest: evolveProvenance.candidate_digest,
    evolve_provenance: evolveProvenance,
    bundle_provenance: isPlainObject(response.bundle_provenance) ? response.bundle_provenance : null,
  };
}

export function assertEvolveProvenanceDigestIntegrity({
  evolveProvenance,
  archiveDigest,
  plaintextSha256 = null,
  ociImage = null,
  archiveManifestAttestation = null,
  callerManifest = null,
}) {
  if (!evolveProvenance) return;
  const prov = validateEvolveProvenance(evolveProvenance);

  // Check optional caller-provided manifest for contradictions only (never as a trust bypass).
  if (callerManifest && isPlainObject(callerManifest)) {
    const callerAtt = extractManifestCandidateAttestation(callerManifest, 'releaseManifest');
    if (callerAtt?.evolveProvenance && stableJson(callerAtt.evolveProvenance) !== stableJson(prov)) {
      throw makeError(
        `Release evolve_provenance conflicts with releaseManifest evolve_provenance`,
        409,
        'candidate_digest_mismatch',
      );
    }
    if (callerAtt?.explicitCandidateDigest && callerAtt.explicitCandidateDigest !== prov.candidate_digest) {
      throw makeError(
        `Release evolve_provenance.candidate_digest (${prov.candidate_digest}) conflicts with releaseManifest candidate_digest (${callerAtt.explicitCandidateDigest})`,
        409,
        'candidate_digest_mismatch',
      );
    }
  }

  // Check SHA-256-verified staged archive manifest for contradictions or attested match.
  let matchedArchiveManifestDigest = false;
  if (archiveManifestAttestation) {
    if (archiveManifestAttestation.evolveProvenance) {
      if (stableJson(archiveManifestAttestation.evolveProvenance) !== stableJson(prov)) {
        throw makeError(
          `Release evolve_provenance does not match attested evolve_provenance inside verified archive (${archiveManifestAttestation.manifestFile})`,
          409,
          'candidate_digest_mismatch',
        );
      }
      matchedArchiveManifestDigest = true;
    } else if (archiveManifestAttestation.explicitCandidateDigest) {
      if (archiveManifestAttestation.explicitCandidateDigest !== prov.candidate_digest) {
        throw makeError(
          `Release evolve_provenance.candidate_digest (${prov.candidate_digest}) does not match attested candidate_digest (${archiveManifestAttestation.explicitCandidateDigest}) inside verified archive (${archiveManifestAttestation.manifestFile})`,
          409,
          'candidate_digest_mismatch',
        );
      }
      matchedArchiveManifestDigest = true;
    } else if (
      Array.isArray(archiveManifestAttestation.contentDigests) &&
      archiveManifestAttestation.contentDigests.includes(prov.candidate_digest)
    ) {
      matchedArchiveManifestDigest = true;
    }
  }

  if (prov.delivery_mode === 'artifact_backed') {
    const matchesArchiveDigest = Boolean(archiveDigest && prov.candidate_digest === archiveDigest);
    const matchesPlaintextDigest = Boolean(plaintextSha256 && prov.candidate_digest === plaintextSha256);
    const ociDigest = extractOciImageDigest(ociImage);
    const matchesOciDigest = Boolean(ociDigest && prov.candidate_digest === ociDigest);
    if (!matchesArchiveDigest && !matchesPlaintextDigest && !matchesOciDigest && !matchedArchiveManifestDigest) {
      throw makeError(
        `Fail-closed digest integrity violation: artifact_backed evolve_provenance.candidate_digest (${prov.candidate_digest}) does not match signed archiveDigest (${archiveDigest ?? 'null'})${plaintextSha256 ? `, plaintextSha256 (${plaintextSha256})` : ''}${ociDigest ? `, ociImage digest (${ociDigest})` : ''}, or any attested candidate digest inside the verified release archive`,
        409,
        'candidate_digest_mismatch',
      );
    }
  }
}

/**
 * Enforces the optional `expected_candidate_digest` precondition check against a target release
 * during wave planning/creation or desired-state deployment. Fails closed with HTTP 409 Conflict.
 */
export function assertExpectedCandidateDigestPrecondition(expectedCandidateDigest, releaseMeta, archiveDigest = null) {
  if (!expectedCandidateDigest) return;
  if (typeof expectedCandidateDigest !== 'string' || !SHA256_REGEX.test(expectedCandidateDigest)) {
    throw makeError(
      'Invalid expected_candidate_digest: expected 64-character lowercase hex SHA-256 digest',
      400,
      'invalid_expected_candidate_digest',
    );
  }
  const targetLabel = archiveDigest ?? releaseMeta?.archiveDigest ?? 'unknown';
  if (!releaseMeta) {
    throw makeError(
      `Precondition failed: target release ${targetLabel} is not registered in catalog (expected_candidate_digest=${expectedCandidateDigest})`,
      409,
      'expected_candidate_digest_mismatch',
    );
  }
  const actualDigest = releaseMeta.evolve_provenance?.candidate_digest ?? null;
  if (!actualDigest) {
    throw makeError(
      `Precondition failed: target release ${targetLabel} has no evolve_provenance.candidate_digest (expected ${expectedCandidateDigest})`,
      409,
      'expected_candidate_digest_mismatch',
    );
  }
  if (actualDigest !== expectedCandidateDigest) {
    throw makeError(
      `Precondition failed: target release ${targetLabel} evolve_provenance.candidate_digest (${actualDigest}) does not match expected_candidate_digest (${expectedCandidateDigest})`,
      409,
      'expected_candidate_digest_mismatch',
    );
  }
}

/**
 * Resolves live active Evolve provenance readback strictly from actual/running state
 * (NEVER from `desired`), with optional catalog lookup strictly keyed by `actual.archiveDigest`.
 */
export function resolveActiveEvolveReadback(actual, actualReleaseMeta = null) {
  if (!actual || typeof actual !== 'object') {
    return {
      active_candidate_digest: null,
      active_proposal_id: null,
      active_eval_run_id: null,
    };
  }
  const actualProv = isPlainObject(actual.evolve_provenance) ? actual.evolve_provenance : null;
  const relProv = isPlainObject(actualReleaseMeta?.evolve_provenance) ? actualReleaseMeta.evolve_provenance : null;

  const hasExplicitCandidateDigest =
    (typeof actual.active_candidate_digest === 'string' && SHA256_REGEX.test(actual.active_candidate_digest)) ||
    (typeof actualProv?.candidate_digest === 'string' && SHA256_REGEX.test(actualProv.candidate_digest));

  const activeCandidateDigest =
    (typeof actual.active_candidate_digest === 'string' && SHA256_REGEX.test(actual.active_candidate_digest)
      ? actual.active_candidate_digest
      : null) ??
    (typeof actualProv?.candidate_digest === 'string' && SHA256_REGEX.test(actualProv.candidate_digest)
      ? actualProv.candidate_digest
      : null) ??
    (relProv?.candidate_digest ?? null);

  // Only fall back to catalog proposal/eval IDs when the running candidate digest matches
  // the catalog release (never attach catalog IDs onto a contradicting live candidate digest).
  const canFallbackToCatalog = Boolean(
    relProv && (!hasExplicitCandidateDigest || activeCandidateDigest === relProv.candidate_digest),
  );

  const activeProposalId =
    (typeof actual.active_proposal_id === 'string' && actual.active_proposal_id.trim()
      ? actual.active_proposal_id.trim()
      : null) ??
    (typeof actualProv?.proposal_id === 'string' && actualProv.proposal_id.trim()
      ? actualProv.proposal_id.trim()
      : null) ??
    (canFallbackToCatalog ? (relProv.proposal_id ?? null) : null);

  const activeEvalRunId =
    (typeof actual.active_eval_run_id === 'string' && actual.active_eval_run_id.trim()
      ? actual.active_eval_run_id.trim()
      : null) ??
    (typeof actualProv?.eval_run_id === 'string' && actualProv.eval_run_id.trim()
      ? actualProv.eval_run_id.trim()
      : null) ??
    (canFallbackToCatalog ? (relProv.eval_run_id ?? null) : null);

  return {
    active_candidate_digest: activeCandidateDigest,
    active_proposal_id: activeProposalId,
    active_eval_run_id: activeEvalRunId,
  };
}

/**
 * Verifies that live runtime readback (from a Hub installation status, Spoke signed fleet report,
 * or local/Foundry rollout receipt) proves the actually running, healthy, converged release
 * matches the exact evaluated & approved candidate.
 *
 * Returns `{ matched: true, ... }` ONLY when ALL checks pass fail-closed.
 */
export function verifyCandidateDeliveryConvergence(params = {}) {
  const expectedCandidateDigest = params.expectedCandidateDigest ?? params.expected_candidate_digest ?? null;
  const expectedReleaseVersion = params.expectedReleaseVersion ?? params.expected_release_version ?? params.expectedSolutionVersion ?? null;
  const expectedProposalId = params.expectedProposalId ?? params.expected_proposal_id ?? null;
  const expectedEvalRunId = params.expectedEvalRunId ?? params.expected_eval_run_id ?? null;
  const expectedArchiveDigest = params.expectedArchiveDigest ?? params.expected_archive_digest ?? null;
  const source = params.installationStatus ?? params.status ?? params.report ?? params.receipt ?? null;

  const reasons = [];
  if (typeof expectedCandidateDigest !== 'string' || !SHA256_REGEX.test(expectedCandidateDigest)) {
    reasons.push('invalid_expected_candidate_digest');
  }

  let actual = null;
  let healthStatus = 'unknown';
  let blockedReason = null;
  let lastVerifiedAt = null;
  let drift = null;
  let paused = false;
  let isHubStatus = false;
  let observedCandidateDigest = null;
  let observedProposalId = null;
  let observedEvalRunId = null;
  let observedReleaseVersion = null;
  let observedOntologyRelease = null;
  let observedArchiveDigest = null;

  if (!isPlainObject(source)) {
    reasons.push('missing_live_readback');
  } else if (isPlainObject(source.installation)) {
    // Adapter receipt: `{ target, digest, installation: { ... } }`
    const inst = source.installation;
    actual = inst;
    observedCandidateDigest = inst.active_candidate_digest ?? inst.evolve_provenance?.candidate_digest ?? null;
    observedProposalId = inst.active_proposal_id ?? inst.evolve_provenance?.proposal_id ?? null;
    observedEvalRunId = inst.active_eval_run_id ?? inst.evolve_provenance?.eval_run_id ?? null;
    observedReleaseVersion = inst.solutionVersion ?? null;
    observedOntologyRelease = inst.ontologyRelease ?? inst.release ?? null;
    observedArchiveDigest = inst.digest ?? source.digest ?? null;
    healthStatus = inst.health?.status ?? 'unknown';
    lastVerifiedAt = inst.health?.lastVerifiedAt ?? inst.lastVerifiedAt ?? null;
    blockedReason = inst.blockedReason ?? null;
  } else if (Object.prototype.hasOwnProperty.call(source, 'drift') || Object.prototype.hasOwnProperty.call(source, 'desired')) {
    // Hub installation status object (`statusOne()` / `GET /api/v1/installations`)
    isHubStatus = true;
    actual = isPlainObject(source.actual) ? source.actual : null;
    drift = source.drift ?? null;
    paused = Boolean(source.paused);
    healthStatus = source.healthStatus ?? 'unknown';
    lastVerifiedAt = source.lastVerifiedAt ?? source.lastSuccessfulProbeAt ?? null;
    blockedReason = source.blockedReason ?? null;
    observedCandidateDigest =
      source.active_candidate_digest ??
      actual?.active_candidate_digest ??
      actual?.evolve_provenance?.candidate_digest ??
      null;
    observedProposalId =
      source.active_proposal_id ??
      actual?.active_proposal_id ??
      actual?.evolve_provenance?.proposal_id ??
      null;
    observedEvalRunId =
      source.active_eval_run_id ??
      actual?.active_eval_run_id ??
      actual?.evolve_provenance?.eval_run_id ??
      null;
    observedReleaseVersion = actual?.solutionVersion ?? null;
    observedOntologyRelease = actual?.ontologyRelease ?? null;
    observedArchiveDigest = actual?.archiveDigest ?? null;
  } else if (source.format === 'mdn-fleet-report-v1' && isPlainObject(source.actual)) {
    // Signed Spoke `mdn-fleet-report-v1`
    actual = source.actual;
    healthStatus = source.health?.status ?? 'unknown';
    lastVerifiedAt = source.health?.lastVerifiedAt ?? null;
    blockedReason = source.blockedReason ?? null;
    observedCandidateDigest = actual.active_candidate_digest ?? actual.evolve_provenance?.candidate_digest ?? null;
    observedProposalId = actual.active_proposal_id ?? actual.evolve_provenance?.proposal_id ?? null;
    observedEvalRunId = actual.active_eval_run_id ?? actual.evolve_provenance?.eval_run_id ?? null;
    observedReleaseVersion = actual.solutionVersion ?? null;
    observedOntologyRelease = actual.ontologyRelease ?? null;
    observedArchiveDigest = actual.archiveDigest ?? null;
  } else {
    // Local persisted receipt JSON (e.g. `receiptFile` or `installation.json`)
    actual = source;
    observedCandidateDigest = source.active_candidate_digest ?? source.evolve_provenance?.candidate_digest ?? null;
    observedProposalId = source.active_proposal_id ?? source.evolve_provenance?.proposal_id ?? null;
    observedEvalRunId = source.active_eval_run_id ?? source.evolve_provenance?.eval_run_id ?? null;
    observedReleaseVersion = source.solutionVersion ?? null;
    observedOntologyRelease = source.ontologyRelease ?? source.release ?? null;
    observedArchiveDigest = source.digest ?? source.archiveDigest ?? null;
    healthStatus = source.health?.status ?? source.healthStatus ?? 'unknown';
    lastVerifiedAt = source.health?.lastVerifiedAt ?? source.lastVerifiedAt ?? null;
    blockedReason = source.blockedReason ?? null;
  }

  if (isPlainObject(source)) {
    if (!actual) reasons.push('no_live_report');
    if (paused) reasons.push('installation_paused');
    if (drift === 'recalled') reasons.push('release_recalled');
    if (isHubStatus && drift && drift !== 'in_sync') reasons.push(`drift_not_in_sync:${drift}`);
    if (healthStatus !== 'healthy') reasons.push(`health_not_healthy:${healthStatus}`);
    if (blockedReason) reasons.push(`installation_blocked:${blockedReason}`);
    if (!lastVerifiedAt) reasons.push('not_verified');

    if (typeof expectedCandidateDigest === 'string' && SHA256_REGEX.test(expectedCandidateDigest)) {
      if (!observedCandidateDigest) {
        reasons.push('missing_active_candidate_digest');
      } else if (observedCandidateDigest !== expectedCandidateDigest) {
        reasons.push('candidate_digest_mismatch');
      }
    }

    if (expectedReleaseVersion !== null && expectedReleaseVersion !== undefined && String(expectedReleaseVersion).trim() !== '') {
      const wantVer = String(expectedReleaseVersion).trim();
      const versionMatches = observedReleaseVersion === wantVer || observedOntologyRelease === wantVer;
      if (!versionMatches) {
        reasons.push('release_version_mismatch');
      }
    }

    if (expectedProposalId !== null && expectedProposalId !== undefined && String(expectedProposalId).trim() !== '') {
      if (observedProposalId !== String(expectedProposalId).trim()) {
        reasons.push('proposal_id_mismatch');
      }
    }

    if (expectedEvalRunId !== null && expectedEvalRunId !== undefined && String(expectedEvalRunId).trim() !== '') {
      if (observedEvalRunId !== String(expectedEvalRunId).trim()) {
        reasons.push('eval_run_id_mismatch');
      }
    }

    if (expectedArchiveDigest !== null && expectedArchiveDigest !== undefined && String(expectedArchiveDigest).trim() !== '') {
      if (observedArchiveDigest !== String(expectedArchiveDigest).trim()) {
        reasons.push('archive_digest_mismatch');
      }
    }
  }

  return {
    matched: reasons.length === 0,
    reasons,
    expected: {
      candidate_digest: expectedCandidateDigest,
      release_version: expectedReleaseVersion ?? null,
      ...(expectedProposalId ? { proposal_id: expectedProposalId } : {}),
      ...(expectedEvalRunId ? { eval_run_id: expectedEvalRunId } : {}),
      ...(expectedArchiveDigest ? { archive_digest: expectedArchiveDigest } : {}),
    },
    observed: {
      active_candidate_digest: observedCandidateDigest,
      active_proposal_id: observedProposalId,
      active_eval_run_id: observedEvalRunId,
      release_version: observedReleaseVersion,
      ontology_release: observedOntologyRelease,
      archive_digest: observedArchiveDigest,
      health_status: healthStatus,
      drift,
      blocked_reason: blockedReason,
      last_verified_at: lastVerifiedAt,
    },
  };
}
