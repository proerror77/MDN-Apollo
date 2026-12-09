// Shared validation, compatibility, drift, release-registration, and incremental audit-chain helpers
// used by both FleetRegistry (SQLite) and PgFleetRegistry (PostgreSQL 17).
import { createHash } from 'node:crypto';
import {
  assertEvolveProvenanceDigestIntegrity,
  assertExpectedCandidateDigestPrecondition,
  extractEvolveProvenance,
  extractExpectedCandidateDigest,
  inspectReleaseArchiveProvenance,
  inspectReleaseArchiveProvenanceSync,
  resolveActiveEvolveReadback,
  validateEvolveProvenance,
  verifyCandidateDeliveryConvergence,
} from './evolve-provenance.mjs';
import { canonicalJson } from './fleet-report.mjs';
import { compareSemver, parseSemver, satisfiesRange } from './semver.mjs';
import { validateOciImage, verifyReleaseAttestation } from './signing.mjs';
import { PRODUCT_KINDS } from './solver.mjs';

export {
  assertEvolveProvenanceDigestIntegrity,
  assertExpectedCandidateDigestPrecondition,
  extractEvolveProvenance,
  extractExpectedCandidateDigest,
  inspectReleaseArchiveProvenance,
  inspectReleaseArchiveProvenanceSync,
  resolveActiveEvolveReadback,
  validateEvolveProvenance,
  validateOciImage,
  verifyCandidateDeliveryConvergence,
};

export const CHANNEL_ORDER = { dev: 0, rc: 1, release: 2 };
export const CHANNELS = new Set(Object.keys(CHANNEL_ORDER));
export const COMPATIBILITY_KEYS = ['foundry', 'agents', 'node', 'postgres', 'apollo'];
export const ADDON_PRODUCT_KINDS = new Set(['overlay', 'function', 'agent-pack']);

const idRegex = /^[a-z0-9][a-z0-9_.:-]{0,127}$/i;
const sha256Regex = /^[a-f0-9]{64}$/;
const migrationModes = new Set(['online', 'maintenance']);

export function requireId(value, label) {
  if (typeof value !== 'string' || !idRegex.test(value)) throw new Error(`Invalid ${label}`);
  return value;
}

export function requireDigest(value, label = 'archiveDigest') {
  if (typeof value !== 'string' || !sha256Regex.test(value)) throw new Error(`Invalid ${label} SHA-256 digest`);
  return value;
}

export function optionalDigest(value, label = 'archive') {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string' || !sha256Regex.test(value)) throw new Error(`Invalid ${label} SHA-256 digest`);
  return value;
}

export function requireChannel(value) {
  const ch = value ?? 'release';
  if (!CHANNELS.has(ch)) throw new Error(`Invalid channel: ${ch} (expected dev, rc, or release)`);
  return ch;
}

export function parseMaybeJson(val, fallback = null) {
  if (val === null || val === undefined) return fallback;
  return typeof val === 'string' ? JSON.parse(val) : val;
}

export function validateDependencies(deps) {
  if (deps === undefined || deps === null) return null;
  if (typeof deps !== 'object' || Array.isArray(deps)) throw new Error('Invalid dependencies map');
  const out = {};
  for (const [k, v] of Object.entries(deps)) {
    requireId(k, 'dependency product');
    if (typeof v !== 'string' || !v.trim()) throw new Error(`Invalid dependency version range for ${k}`);
    const range = v.trim();
    try {
      satisfiesRange('0.0.0', range);
    } catch (err) {
      throw new Error(`Invalid dependency version range for ${k}: ${err.message}`);
    }
    out[k] = range;
  }
  return out;
}

export function validateCompatibility(compat) {
  if (compat === undefined || compat === null) return null;
  if (typeof compat !== 'object' || Array.isArray(compat)) throw new Error('Invalid compatibility object');
  const out = {};
  for (const key of COMPATIBILITY_KEYS) {
    if (compat[key] !== undefined && compat[key] !== null) {
      if (typeof compat[key] !== 'string' || !compat[key].trim()) throw new Error(`Invalid compatibility.${key}`);
      const range = compat[key].trim();
      try {
        satisfiesRange('0.0.0', range);
      } catch (err) {
        throw new Error(`Invalid compatibility.${key} semver range "${range}": ${err.message}`);
      }
      out[key] = range;
    }
  }
  return out;
}

export function validateMigration(migration) {
  if (migration === undefined || migration === null) return null;
  if (typeof migration !== 'object' || Array.isArray(migration)) throw new Error('Invalid migration object');
  const mode = migration.mode ?? 'maintenance';
  if (!migrationModes.has(mode)) throw new Error(`Invalid migration.mode: ${mode}`);
  const out = { mode, reversible: Boolean(migration.reversible) };
  if (migration.minFromVersion !== undefined && migration.minFromVersion !== null) {
    if (typeof migration.minFromVersion !== 'string' || !parseSemver(migration.minFromVersion)) {
      throw new Error(`Invalid migration.minFromVersion: ${migration.minFromVersion}`);
    }
    out.minFromVersion = migration.minFromVersion.trim();
  }
  return out;
}

export function computeDrift(installation, latestReport, activeRecalls) {
  if (installation.paused) return 'paused';
  if (!latestReport) return 'unreported';
  if (latestReport.blocked_reason) return 'blocked';
  const actual = parseMaybeJson(latestReport.actual_json, {});
  if (actual.archiveDigest && activeRecalls.has(actual.archiveDigest)) return 'recalled';
  if (actual.solution !== installation.desired_solution) return 'solution_mismatch';
  if (installation.desired_archive_digest && actual.archiveDigest !== installation.desired_archive_digest) {
    return 'outdated';
  }
  if (actual.solutionVersion !== installation.desired_solution_version) return 'outdated';
  if (installation.desired_overlay_digest && actual.overlayDigest !== installation.desired_overlay_digest) {
    return 'overlay_outdated';
  }
  if (installation.desired_overlay_config_digest && actual.overlayConfigDigest !== installation.desired_overlay_config_digest) {
    return 'overlay_outdated';
  }
  if (latestReport.health_status === 'unknown') return 'unknown';
  if (latestReport.health_status !== 'healthy') return 'unhealthy';
  if (!latestReport.last_verified_at) return 'unknown';
  return 'in_sync';
}

export function resolveInstalledAgentsVersion(entry, plannedVersions = null) {
  if (plannedVersions) {
    if (plannedVersions.has('mdn-agents')) return plannedVersions.get('mdn-agents');
    if (plannedVersions.has('__kind:agent__')) return plannedVersions.get('__kind:agent__');
  }
  const directComp = entry?.components?.['mdn-agents']?.version
    ?? entry?.actual?.components?.['mdn-agents']?.version
    ?? null;
  if (directComp) return directComp;

  for (const map of [entry?.components, entry?.actual?.components]) {
    if (!map || typeof map !== 'object') continue;
    for (const comp of Object.values(map)) {
      if (comp && comp.kind === 'agent' && typeof comp.version === 'string' && comp.version.trim()) {
        return comp.version.trim();
      }
    }
  }
  if (entry?.actual?.solution === 'mdn-agents' && entry?.actual?.solutionVersion) {
    return entry.actual.solutionVersion;
  }
  return null;
}

export function resolveInstalledFoundryVersion(entry, plannedVersions = null) {
  if (plannedVersions && plannedVersions.has('mdn-foundry')) {
    return plannedVersions.get('mdn-foundry');
  }
  const actualFoundry = typeof entry?.actual?.foundryVersion === 'string' && entry.actual.foundryVersion.trim()
    ? entry.actual.foundryVersion.trim()
    : null;
  if (actualFoundry) return actualFoundry;
  const compFoundry = entry?.components?.['mdn-foundry']?.version
    ?? entry?.actual?.components?.['mdn-foundry']?.version
    ?? null;
  if (typeof compFoundry === 'string' && compFoundry.trim()) {
    return compFoundry.trim();
  }
  return null;
}

export function evaluateCompatibility(entry, releaseMeta, plannedVersions = null) {
  if (!releaseMeta) return null;
  const kind = releaseMeta.kind ?? 'solution';
  const isAddonProduct = ADDON_PRODUCT_KINDS.has(kind);
  if (!isAddonProduct && releaseMeta.solution && releaseMeta.solution !== entry.desired.solution) {
    return `Release solution ${releaseMeta.solution} does not match installation solution ${entry.desired.solution}`;
  }
  if (releaseMeta.channel && CHANNEL_ORDER[releaseMeta.channel] < CHANNEL_ORDER[entry.channel]) {
    return `Release channel ${releaseMeta.channel} cannot promote to ${entry.channel} channel installation`;
  }
  if (releaseMeta.compatibility?.foundry) {
    const foundryVer = resolveInstalledFoundryVersion(entry, plannedVersions);
    if (!foundryVer) {
      return `Installation lacks installed mdn-foundry version required by compatibility.foundry ${releaseMeta.compatibility.foundry}`;
    }
    if (!satisfiesRange(foundryVer, releaseMeta.compatibility.foundry)) {
      return `Installed foundryVersion ${foundryVer} does not satisfy compatibility.foundry ${releaseMeta.compatibility.foundry}`;
    }
  }
  if (releaseMeta.compatibility?.agents && kind !== 'agent') {
    const agentsVer = resolveInstalledAgentsVersion(entry, plannedVersions);
    if (!agentsVer) {
      return `Installation lacks installed mdn-agents version required by compatibility.agents ${releaseMeta.compatibility.agents}`;
    }
    if (!satisfiesRange(agentsVer, releaseMeta.compatibility.agents)) {
      return `Installed agents version ${agentsVer} does not satisfy compatibility.agents ${releaseMeta.compatibility.agents}`;
    }
  }
  if (releaseMeta.migration?.minFromVersion) {
    const currentVerRaw = isAddonProduct
      ? (entry.components?.[releaseMeta.solution]?.version ?? null)
      : (entry.actual?.solutionVersion ?? entry.components?.[releaseMeta.solution]?.version ?? null);
    if (currentVerRaw) {
      const actualVer = parseSemver(currentVerRaw);
      if (actualVer && compareSemver(actualVer, releaseMeta.migration.minFromVersion) < 0) {
        return `Actual solutionVersion ${currentVerRaw} is below migration.minFromVersion ${releaseMeta.migration.minFromVersion}`;
      }
    }
  }
  return null;
}

export function normalizeReleaseRegistrationInput(input, { mustSign, verifierKey, archiveManifestAttestation = null }) {
  const signatureEnvelope = input.signatureEnvelope ?? null;
  if (mustSign && !signatureEnvelope) {
    throw new Error('Release registration requires a valid Ed25519 signature envelope');
  }

  const hasExplicitInputProv =
    Object.prototype.hasOwnProperty.call(input, 'evolve_provenance') ||
    Object.prototype.hasOwnProperty.call(input, 'evolveProvenance') ||
    Object.prototype.hasOwnProperty.call(input, 'candidate_provenance') ||
    Object.prototype.hasOwnProperty.call(input, 'candidateProvenance');
  const inputProv = extractEvolveProvenance(input);
  const callerManifest = input.releaseManifest ?? input.manifest ?? null;

  if (signatureEnvelope) {
    if (!verifierKey) {
      throw new Error('Release signature verification failed: no trusted publisher public keys configured');
    }
    const res = verifyReleaseAttestation(signatureEnvelope, verifierKey);
    if (!res.valid) throw new Error(`Release signature verification failed: ${res.reason}`);

    const sigDigest = requireDigest(signatureEnvelope.archiveDigest);
    if (input.archiveDigest !== undefined && input.archiveDigest !== sigDigest) {
      throw new Error('Release signature envelope does not match release archiveDigest');
    }
    const sigSolution = requireId(signatureEnvelope.solution, 'solution');
    if (input.solution !== undefined && input.solution !== sigSolution) {
      throw new Error('Release signature envelope does not match release solution');
    }
    const sigVersion = String(signatureEnvelope.solutionVersion ?? '').trim();
    if (!sigVersion) throw new Error('Invalid solutionVersion');
    if (input.solutionVersion !== undefined && String(input.solutionVersion).trim() !== sigVersion) {
      throw new Error('Release signature envelope does not match release solutionVersion');
    }
    const sigKind = signatureEnvelope.kind ?? 'solution';
    if (!PRODUCT_KINDS.has(sigKind)) throw new Error(`Invalid product kind: ${sigKind}`);
    if (input.kind !== undefined && input.kind !== sigKind) {
      throw new Error(`Release kind (${input.kind}) does not match signed attestation kind (${sigKind})`);
    }
    const sigOciImage = validateOciImage(signatureEnvelope.ociImage);
    if (input.ociImage !== undefined) {
      const inOciImage = validateOciImage(input.ociImage);
      if (inOciImage !== sigOciImage) {
        throw new Error(`Release ociImage (${inOciImage}) does not match signed attestation ociImage (${sigOciImage})`);
      }
    }
    const sigFoundry = signatureEnvelope.foundryVersion ? String(signatureEnvelope.foundryVersion).trim() : null;
    if (input.foundryVersion !== undefined) {
      const inFoundry = input.foundryVersion ? String(input.foundryVersion).trim() : null;
      if (inFoundry !== sigFoundry) {
        throw new Error(`Release foundryVersion (${inFoundry}) does not match signed attestation foundryVersion (${sigFoundry})`);
      }
    }
    const sigDepsObj = validateDependencies(signatureEnvelope.dependencies) ?? {};
    if (input.dependencies !== undefined) {
      const inDepsObj = validateDependencies(input.dependencies) ?? {};
      if (canonicalJson(inDepsObj) !== canonicalJson(sigDepsObj)) {
        throw new Error('Release dependencies do not match signed attestation dependencies');
      }
    }
    const sigCompat = validateCompatibility(signatureEnvelope.compatibility);
    if (input.compatibility !== undefined) {
      const inCompat = validateCompatibility(input.compatibility);
      if (canonicalJson(inCompat) !== canonicalJson(sigCompat)) {
        throw new Error('Release compatibility does not match signed attestation compatibility');
      }
    }
    const sigMig = validateMigration(signatureEnvelope.migration);
    if (input.migration !== undefined) {
      const inMig = validateMigration(input.migration);
      if (canonicalJson(inMig) !== canonicalJson(sigMig)) {
        throw new Error('Release migration metadata does not match signed attestation migration');
      }
    }
    const sigProv = validateEvolveProvenance(signatureEnvelope.evolve_provenance ?? null);
    if (hasExplicitInputProv && canonicalJson(inputProv) !== canonicalJson(sigProv)) {
      const err = new Error('Release evolve_provenance does not match signed attestation evolve_provenance');
      err.statusCode = 409;
      err.code = 'evolve_provenance_mismatch';
      throw err;
    }

    const hasSigChannel = signatureEnvelope.channel !== undefined && signatureEnvelope.channel !== null && signatureEnvelope.channel !== '';
    const sigChannel = hasSigChannel ? requireChannel(signatureEnvelope.channel) : null;
    if (sigChannel && input.channel !== undefined && input.channel !== null && input.channel !== '') {
      const inChannel = requireChannel(input.channel);
      if (inChannel !== sigChannel) {
        const err = new Error(`Release channel (${inChannel}) does not match signed attestation channel (${sigChannel})`);
        err.statusCode = 400;
        throw err;
      }
    }

    assertEvolveProvenanceDigestIntegrity({
      evolveProvenance: sigProv,
      archiveDigest: sigDigest,
      ociImage: sigOciImage,
      archiveManifestAttestation,
      callerManifest,
    });

    return {
      archiveDigest: sigDigest,
      solution: sigSolution,
      solutionVersion: sigVersion,
      kind: sigKind,
      ociImage: sigOciImage,
      channel: sigChannel ?? requireChannel(input.channel),
      foundryVersion: sigFoundry,
      dependencies: Object.keys(sigDepsObj).length > 0 ? sigDepsObj : null,
      compatibility: sigCompat,
      migration: sigMig,
      evolveProvenance: sigProv,
      signatureEnvelope,
    };
  }

  const archiveDigest = requireDigest(input.archiveDigest);
  const solution = requireId(input.solution, 'solution');
  if (typeof input.solutionVersion !== 'string' || !input.solutionVersion.trim()) {
    throw new Error('Invalid solutionVersion');
  }
  const solutionVersion = input.solutionVersion.trim();
  const kind = input.kind ?? 'solution';
  if (!PRODUCT_KINDS.has(kind)) throw new Error(`Invalid product kind: ${kind}`);
  const ociImage = validateOciImage(input.ociImage);
  const channel = requireChannel(input.channel);
  const foundryVersion = input.foundryVersion ? String(input.foundryVersion).trim() : null;
  const validDeps = validateDependencies(input.dependencies);
  const dependencies = validDeps && Object.keys(validDeps).length > 0 ? validDeps : null;
  const compatibility = validateCompatibility(input.compatibility);
  const migration = validateMigration(input.migration);

  assertEvolveProvenanceDigestIntegrity({
    evolveProvenance: inputProv,
    archiveDigest,
    ociImage,
    archiveManifestAttestation,
    callerManifest,
  });

  return {
    archiveDigest,
    solution,
    solutionVersion,
    kind,
    ociImage,
    channel,
    foundryVersion,
    dependencies,
    compatibility,
    migration,
    evolveProvenance: inputProv,
    signatureEnvelope: null,
  };
}

export function assertImmutableReleaseMetadata(existing, normalized) {
  if (!existing) return;
  const { archiveDigest, solution, solutionVersion, kind, ociImage, foundryVersion, dependencies, compatibility, migration, evolveProvenance, signatureEnvelope } = normalized;
  if (existing.solution !== solution || existing.solution_version !== solutionVersion) {
    throw new Error(`Archive digest ${archiveDigest} is already registered for ${existing.solution}@${existing.solution_version}`);
  }
  if ((existing.kind ?? 'solution') !== kind) {
    throw new Error(`Cannot mutate immutable release kind for ${archiveDigest}`);
  }
  const exSig = parseMaybeJson(existing.signature_json, null);
  const exOciImage = existing.oci_image ?? exSig?.ociImage ?? null;
  if ((exOciImage ?? null) !== (ociImage ?? null)) {
    throw new Error(`Cannot mutate immutable release ociImage for ${archiveDigest}`);
  }
  if ((existing.foundry_version ?? null) !== (foundryVersion ?? null)) {
    throw new Error(`Cannot mutate immutable release foundryVersion for ${archiveDigest}`);
  }
  const exDeps = parseMaybeJson(existing.dependencies_json, {});
  if (canonicalJson(exDeps ?? {}) !== canonicalJson(dependencies ?? {})) {
    throw new Error(`Cannot mutate immutable release dependencies for ${archiveDigest}`);
  }
  const exCompat = parseMaybeJson(existing.compatibility_json, null);
  if (canonicalJson(exCompat) !== canonicalJson(compatibility ?? null)) {
    throw new Error(`Cannot mutate immutable release compatibility for ${archiveDigest}`);
  }
  const exMig = parseMaybeJson(existing.migration_json, null);
  if (canonicalJson(exMig) !== canonicalJson(migration ?? null)) {
    throw new Error(`Cannot mutate immutable release migration for ${archiveDigest}`);
  }
  const exProv = parseMaybeJson(existing.evolve_provenance_json, null) ?? exSig?.evolve_provenance ?? null;
  if (canonicalJson(exProv ?? null) !== canonicalJson(evolveProvenance ?? null)) {
    const err = new Error(`Cannot mutate immutable release evolve_provenance for ${archiveDigest}`);
    err.statusCode = 409;
    err.code = 'immutable_evolve_provenance';
    throw err;
  }
  if (existing.signature_json && !signatureEnvelope) {
    throw new Error(`Cannot downgrade signed release ${archiveDigest} to unsigned`);
  }
  if (existing.channel && normalized.channel && CHANNEL_ORDER[normalized.channel] > CHANNEL_ORDER[existing.channel]) {
    const err = new Error(
      `Cannot advance release channel from ${existing.channel} to ${normalized.channel} via registerRelease; use promoteReleaseChannel`,
    );
    err.statusCode = 403;
    throw err;
  }
}

export function computeAuditEventHash({ prevHash, installationId, kind, detail, actor }) {
  return createHash('sha256')
    .update(`${prevHash}|${installationId}|${kind}|${canonicalJson(detail ?? {})}|${actor ?? 'system'}`, 'utf8')
    .digest('hex');
}

export function verifyAuditRows(rows, startPrevHash = 'GENESIS', baseChecked = 0) {
  let expectedPrev = startPrevHash;
  let lastSeq = 0;
  let lastPrevHash = startPrevHash;
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];
    const seq = Number(row.seq);
    if (row.prev_hash !== expectedPrev) {
      return { valid: false, checked: baseChecked + rows.length, brokenAtSeq: seq, reason: 'prev_hash_mismatch' };
    }
    const parsedDetail = parseMaybeJson(row.detail, {});
    const recomputed = computeAuditEventHash({
      prevHash: row.prev_hash,
      installationId: row.installation_id,
      kind: row.kind,
      detail: parsedDetail,
      actor: row.actor ?? 'system',
    });
    if (recomputed !== row.event_hash) {
      return { valid: false, checked: baseChecked + rows.length, brokenAtSeq: seq, reason: 'event_hash_tampered' };
    }
    lastSeq = seq;
    lastPrevHash = row.prev_hash;
    expectedPrev = row.event_hash;
  }
  return {
    valid: true,
    checked: baseChecked + rows.length,
    headHash: expectedPrev,
    lastSeq,
    lastPrevHash,
  };
}

export function requireSpokeSignatureError(installationId, reason = 'no registered publicKeyPem') {
  const err = new Error(`Spoke authentication failed (signature_required): installation ${installationId} (${reason})`);
  err.statusCode = 401;
  err.code = 'signature_required';
  return err;
}
