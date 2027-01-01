// Shared validation, compatibility, drift, release-registration, and incremental audit-chain helpers
// for the PostgreSQL fleet registry.
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SEALED_BUNDLE_FORMAT } from './bundle-crypto.mjs';
import {
  assertEvolveProvenanceDigestIntegrity,
  assertExpectedCandidateDigestPrecondition,
  extractEvolveProvenance,
  extractExpectedCandidateDigest,
  inspectReleaseArchiveProvenance,
  reportedComponent,
  resolveActiveEvolveReadback,
  validateEvolveProvenance,
  verifyCandidateDeliveryConvergence,
} from './evolve-provenance.mjs';
import { canonicalJson } from './fleet-report.mjs';
import { compareSemver, parseSemver, satisfiesRange } from './semver.mjs';
import { validateOciImage, verifyReleaseAttestation } from './signing.mjs';
import { PRODUCT_KINDS } from './solver.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
export const CONTROLLER_UPGRADE_HELP = 'Run history with the old build, original configuration and old fleet. ' +
  'Settle applying, uncertain and verifying rows there, recheck history and take a final backup before editing the configuration.';

// Reject mixed settings too. Silently connecting to an empty fleet would bypass its gates.
export function rejectLegacyFleetSettings(settings = {}) {
  const obsolete = { ...settings, APOLLO_HUB_DB: process.env.APOLLO_HUB_DB };
  for (const [name, value] of Object.entries(obsolete)) {
    if (value !== undefined) {
      const help = name === 'fleet.database' ? CONTROLLER_UPGRADE_HELP + ' ' : '';
      throw new Error(`SQLite fleet setting ${name} is no longer supported. ${help}The last migration tag is v0.10.0 (scripts/migrate-sqlite-to-pg.mjs). For newer schemas see the README before switching to PostgreSQL.`);
    }
  }
}

export const DEFAULT_APOLLO_VERSION = (() => {
  try {
    return JSON.parse(readFileSync(join(__dirname, 'package.json'), 'utf8')).version || '0.11.0';
  } catch {
    return '0.11.0';
  }
})();

export {
  assertEvolveProvenanceDigestIntegrity,
  assertExpectedCandidateDigestPrecondition,
  extractEvolveProvenance,
  extractExpectedCandidateDigest,
  inspectReleaseArchiveProvenance,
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

export function optionalIsoTimestamp(value, label = 'timestamp') {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string') {
    const err = new Error(`Invalid ${label}: expected ISO-8601 timestamp string`);
    err.statusCode = 400;
    throw err;
  }
  const ms = Date.parse(value);
  if (Number.isNaN(ms)) {
    const err = new Error(`Invalid ${label} ISO-8601 timestamp: ${value}`);
    err.statusCode = 400;
    throw err;
  }
  return new Date(ms).toISOString();
}

export function validateSealedMetadata(raw) {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    const err = new Error('Invalid sealedMetadata: expected JSON object');
    err.statusCode = 400;
    throw err;
  }
  const out = {
    format: raw.format ? String(raw.format).trim() : SEALED_BUNDLE_FORMAT,
  };
  if (out.format !== SEALED_BUNDLE_FORMAT) {
    const err = new Error(`Unsupported sealedMetadata.format: ${out.format}`);
    err.statusCode = 400;
    throw err;
  }
  if (raw.plaintextSha256 !== undefined && raw.plaintextSha256 !== null && raw.plaintextSha256 !== '') {
    out.plaintextSha256 = requireDigest(raw.plaintextSha256, 'sealedMetadata.plaintextSha256');
  }
  for (const field of ['bundleId', 'customer', 'tenantId', 'contentType', 'publisherKeyId']) {
    if (raw[field] !== undefined && raw[field] !== null && raw[field] !== '') {
      if (typeof raw[field] !== 'string' || !raw[field].trim() || raw[field].length > 256) {
        const err = new Error(`Invalid sealedMetadata.${field}`);
        err.statusCode = 400;
        throw err;
      }
      out[field] = raw[field].trim();
    }
  }
  return out;
}

export function requireChannel(value) {
  const ch = value ?? 'release';
  if (!CHANNELS.has(ch)) throw new Error(`Invalid channel: ${ch} (expected dev, rc, or release)`);
  return ch;
}

export function validateFreezeScope(rawScope) {
  const scope = rawScope ?? 'global';
  if (typeof scope !== 'string' || !scope.trim()) {
    const err = new Error('Invalid freeze scope');
    err.statusCode = 400;
    throw err;
  }
  const s = scope.trim();
  if (s === 'global') return s;
  if (s.startsWith('customer:')) {
    requireId(s.slice('customer:'.length), 'freeze customer scope');
    return s;
  }
  if (s.startsWith('installation:')) {
    requireId(s.slice('installation:'.length), 'freeze installation scope');
    return s;
  }
  if (s.startsWith('product:')) {
    requireId(s.slice('product:'.length), 'freeze product scope');
    return s;
  }
  if (s.startsWith('channel:')) {
    requireChannel(s.slice('channel:'.length));
    return s;
  }
  const err = new Error(
    `Invalid freeze scope: ${s} (expected global, customer:<id>, installation:<id>, product:<name>, or channel:<dev|rc|release>)`,
  );
  err.statusCode = 400;
  throw err;
}

export function freezeTargetFromEntry(entry, { product = null, solution = null, channel = null } = {}) {
  return {
    installationId: entry?.installationId ?? entry?.installation_id ?? null,
    customer: entry?.customer ?? null,
    product: product ?? solution ?? entry?.desired?.solution ?? entry?.desired_solution ?? null,
    channel: channel ?? entry?.channel ?? null,
  };
}

export function validateEncryptionPublicKeyPem(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  if (typeof raw !== 'string') {
    const err = new Error('encryptionPublicKeyPem must be an X25519 SPKI PEM string');
    err.statusCode = 400;
    throw err;
  }
  let keyObj;
  try {
    keyObj = createPublicKey(raw.trim());
  } catch {
    const err = new Error('Invalid encryptionPublicKeyPem: failed to parse PEM public key');
    err.statusCode = 400;
    throw err;
  }
  if (keyObj.asymmetricKeyType !== 'x25519') {
    const err = new Error(`Invalid encryptionPublicKeyPem key type "${keyObj.asymmetricKeyType}": expected x25519`);
    err.statusCode = 400;
    throw err;
  }
  return raw.trim();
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

// A settings-only record carries no evidence of an installed copy. A
// sibling with an archive digest makes the product checkpoint ambiguous.
export function reportedEntityLookup(entry, mainProduct) {
  const actual = entry.actual ?? {};
  const entities = actual.entities ?? {};
  const installedProducts = new Set(Object.values(entities)
    .filter(record => record?.archiveDigest).map(record => record.product));
  return ({ entityId, product }) => {
    const named = entities[entityId];
    if (installedProducts.has(product)) return named ?? {};
    const component = actual.components?.[product] ?? entry.components?.[product];
    const main = product === mainProduct ? actual : null;
    return {
      ...named,
      archiveDigest: named?.archiveDigest ?? component?.archiveDigest ?? main?.archiveDigest ?? null,
      configDigest: named?.configDigest ?? component?.configDigest ?? main?.configDigest ?? null,
      secretDigests: named?.secretDigests ?? main?.secretDigests ?? null,
    };
  };
}

// Select the product before resolving any of its identity fields. Only the
// main report may use catalog provenance, keyed by the archive it reports.
export function installedReleaseRecord(actual, release, mainCatalog = null) {
  const addon = ADDON_PRODUCT_KINDS.has(release?.kind);
  const record = addon ? reportedComponent(actual, release.solution) : actual ?? null;
  if (addon) {
    mainCatalog = null;
  } else if (actual?.archiveDigest && actual.archiveDigest === release?.archiveDigest) {
    mainCatalog = release;
  }
  return {
    actual: record,
    active_product: addon ? release.solution : actual?.solution ?? null,
    ...resolveActiveEvolveReadback(record, mainCatalog),
  };
}

export function installedReleaseDigest(actual, release) {
  return installedReleaseRecord(actual, release).actual?.archiveDigest ?? null;
}

// Use only this signed report. The registry's accumulated component map may
// still name products that are no longer installed. Prefer a specific entity
// when its digest is repeated in the product and overlay summaries.
export function reportedReleases(actual) {
  const installed = new Map();
  function add(archiveDigest, product, entityId) {
    if (typeof archiveDigest !== 'string' || !sha256Regex.test(archiveDigest) || installed.has(archiveDigest)) return;
    installed.set(archiveDigest, { archiveDigest, product, ...(entityId && { entityId }) });
  }
  add(actual?.archiveDigest, actual?.solution);
  for (const [id, entity] of Object.entries(actual?.entities ?? {})) {
    add(entity?.archiveDigest, entity?.product, id);
  }
  for (const [product, component] of Object.entries(actual?.components ?? {})) {
    add(component?.archiveDigest ?? component?.digest, product);
  }
  add(actual?.overlayDigest);
  return [...installed.values()];
}

export function computeDrift(installation, latestReport, activeRecalls, release = null) {
  if (installation.paused) return 'paused';
  if (!latestReport) return 'unreported';
  if (latestReport.blocked_reason) return 'blocked';
  const actual = parseMaybeJson(latestReport.actual_json, {});
  const installed = installedReleaseDigest(actual, release);
  const addon = ADDON_PRODUCT_KINDS.has(release?.kind);
  if (activeRecalls.get(actual.archiveDigest)?.recalled) return 'recalled';
  if (actual.solution !== installation.desired_solution) return 'solution_mismatch';
  if (installation.desired_archive_digest && installed !== installation.desired_archive_digest) {
    return 'outdated';
  }
  // A wave may carry the add-on version here. The signed digest identifies it.
  if (!addon && actual.solutionVersion !== installation.desired_solution_version) return 'outdated';
  if (installation.desired_overlay_digest && actual.overlayDigest !== installation.desired_overlay_digest) {
    return 'overlay_outdated';
  }
  if (installation.desired_overlay_config_digest && actual.overlayConfigDigest !== installation.desired_overlay_config_digest) {
    return 'overlay_outdated';
  }
  if (latestReport.health_status === 'unknown') return 'unknown';
  if (latestReport.health_status === 'degraded') return 'degraded';
  if (latestReport.health_status !== 'healthy') return 'unhealthy';
  if (!latestReport.last_verified_at) return 'unknown';
  // Only a recall of the primary archive can stop main-release planning.
  if (reportedReleases(actual).some(r => r.archiveDigest !== actual.archiveDigest && activeRecalls.has(r.archiveDigest))) {
    return 'component_recalled';
  }
  return 'in_sync';
}

export function isSameReportedActual(prevActual, nextActual) {
  if (!prevActual || !nextActual) return false;
  const scalarKeys = [
    'solution',
    'solutionVersion',
    'archiveDigest',
    'ociImage',
    'foundryVersion',
    'ontologyRelease',
    'projectionFingerprint',
    'overlayDigest',
    'overlayConfigDigest',
    'configDigest',
    'active_candidate_digest',
    'active_proposal_id',
    'active_eval_run_id',
  ];
  for (const k of scalarKeys) {
    if ((prevActual[k] ?? null) !== (nextActual[k] ?? null)) return false;
  }
  if (canonicalJson(prevActual.pipelineDigests ?? {}) !== canonicalJson(nextActual.pipelineDigests ?? {})) {
    return false;
  }
  for (const objKey of ['secretDigests', 'entities', 'components', 'evolve_provenance']) {
    if (canonicalJson(prevActual[objKey] ?? null) !== canonicalJson(nextActual[objKey] ?? null)) {
      return false;
    }
  }
  return true;
}

export function reportedOpenCopies(checks) {
  const open = checks?._rolloutInProgress?.open;
  return Array.isArray(open) ? open.filter(item => typeof item?.product === 'string') : [];
}

// A product order goes to the sole registered entity, or to every copy.
// Repeat a release only when all affected copies share the product checkpoint.
export function interruptedRollout(entry) {
  const open = entry.signatureVerified ? reportedOpenCopies(entry.healthChecks) : [];
  const coversEntity = ({ product, entityId }) => open.some(copy =>
    copy.product === product && (!copy.entityId || copy.entityId === entityId));
  const uncertainProducts = new Map();
  if (!open.length) return { uncertainProducts, coversEntity };

  const readEntity = reportedEntityLookup(entry, entry.actual?.solution);
  for (const product of new Set(open.map(copy => copy.product))) {
    const entities = (entry.entities ?? []).filter(ent => ent.product === product);
    if (entities.some(ent => ent.desiredDigest)) continue;
    const sole = entities.length === 1 ? entities[0].entityId : null;
    const copies = open.filter(copy => copy.product === product && (!sole || !copy.entityId || copy.entityId === sole));
    if (!copies.length) continue;
    const ids = new Set(entities.map(ent => ent.entityId));
    if (!sole) {
      for (const [id, actual] of Object.entries(entry.actual?.entities ?? {})) {
        if (actual?.product === product) ids.add(id);
      }
      for (const copy of copies) if (copy.entityId) ids.add(copy.entityId);
    }
    const digest = product === entry.actual?.solution ? entry.actual.archiveDigest : entry.components?.[product]?.archiveDigest;
    if ([...ids].every(entityId => {
      const entity = entry.actual?.entities?.[entityId];
      if (entity?.version && !entity.archiveDigest) return false;
      return coversEntity({ product, entityId }) && readEntity({ product, entityId }).archiveDigest === digest;
    })) {
      uncertainProducts.set(product, { recordedDigest: digest, reversible: !copies.some(copy => copy.reversible === false) });
    }
  }
  return { uncertainProducts, coversEntity };
}

export function isSameControlHealthChecks(prevChecks, nextChecks) {
  const previous = prevChecks?._rolloutInProgress;
  const next = nextChecks?._rolloutInProgress;
  if (previous || next) {
    if (previous?.action || next?.action || !Array.isArray(previous?.open) || !Array.isArray(next?.open) ||
        canonicalJson(previous.open) !== canonicalJson(next.open)) return false;
  }
  if ((prevChecks?._resumeGeneration ?? null) !== (nextChecks?._resumeGeneration ?? null)) {
    return false;
  }
  if (canonicalJson(prevChecks?.preparedUnlock ?? null) !== canonicalJson(nextChecks?.preparedUnlock ?? null)) {
    return false;
  }
  if (canonicalJson(prevChecks?.preparedRecovery ?? null) !== canonicalJson(nextChecks?.preparedRecovery ?? null)) {
    return false;
  }
  if ((prevChecks?.preparedUnlockAuditClosed ?? null) !== (nextChecks?.preparedUnlockAuditClosed ?? null)) {
    return false;
  }
  return true;
}

export function resolveInstalledAgentsVersion(entry, plannedVersions = null) {
  if (plannedVersions) {
    if (plannedVersions.has('mdn-agents')) return plannedVersions.get('mdn-agents');
    if (plannedVersions.has('__kind:agent__')) return plannedVersions.get('__kind:agent__');
  }
  const rawComp = entry?.components?.['mdn-agents'] ?? entry?.actual?.components?.['mdn-agents'] ?? null;
  const directComp = typeof rawComp === 'string' ? rawComp.trim() : (rawComp?.version ?? null);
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
  const rawFoundryComp = entry?.components?.['mdn-foundry'] ?? entry?.actual?.components?.['mdn-foundry'] ?? null;
  const compFoundry = typeof rawFoundryComp === 'string' ? rawFoundryComp : (rawFoundryComp?.version ?? null);
  if (typeof compFoundry === 'string' && compFoundry.trim()) {
    return compFoundry.trim();
  }
  return null;
}

function normalizeRuntimeSemver(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (parseSemver(trimmed)) return trimmed;
  // Normalize short major/major.minor runtime versions (e.g. PostgreSQL "17" or "17.2", Node "22")
  const shortMatch = /^v?(\d+)(?:\.(\d+))?(?:\s.*)?$/.exec(trimmed);
  if (shortMatch) {
    const normalized = `${shortMatch[1]}.${shortMatch[2] ?? '0'}.0`;
    if (parseSemver(normalized)) return normalized;
  }
  return null;
}

function componentVersionValue(comp) {
  if (typeof comp === 'string') return comp;
  if (comp && typeof comp === 'object' && typeof comp.version === 'string') return comp.version;
  return null;
}

export function resolveInstalledNodeVersion(entry, plannedVersions = null) {
  const candidates = [
    plannedVersions?.get('node'),
    entry?.actual?.nodeVersion,
    entry?.actual?.runtime?.node,
    componentVersionValue(entry?.components?.node),
    componentVersionValue(entry?.actual?.components?.node),
    entry?.healthChecks?.runtime?.node,
    entry?.healthChecks?.nodeVersion,
  ];
  for (const c of candidates) {
    const norm = normalizeRuntimeSemver(c);
    if (norm) return norm;
  }
  return null;
}

export function resolveInstalledPostgresVersion(entry, plannedVersions = null) {
  const candidates = [
    plannedVersions?.get('postgres'),
    entry?.actual?.postgresVersion,
    entry?.actual?.runtime?.postgres,
    componentVersionValue(entry?.components?.postgres),
    componentVersionValue(entry?.actual?.components?.postgres),
    entry?.healthChecks?.runtime?.postgres,
    entry?.healthChecks?.postgresVersion,
  ];
  for (const c of candidates) {
    const norm = normalizeRuntimeSemver(c);
    if (norm) return norm;
  }
  return null;
}

export function resolveApolloVersion(entry, plannedVersions = null, context = null) {
  const candidates = [
    plannedVersions?.get('apollo'),
    entry?.actual?.apolloVersion,
    entry?.actual?.runtime?.apollo,
    componentVersionValue(entry?.components?.apollo),
    componentVersionValue(entry?.actual?.components?.apollo),
    entry?.healthChecks?.runtime?.apollo,
    entry?.healthChecks?.apolloVersion,
    context?.apolloVersion,
    DEFAULT_APOLLO_VERSION,
  ];
  for (const c of candidates) {
    const norm = normalizeRuntimeSemver(c);
    if (norm) return norm;
  }
  return null;
}

export function evaluateCompatibility(entry, releaseMeta, plannedVersions = null, context = null) {
  if (!releaseMeta) return null;
  const kind = releaseMeta.kind ?? 'solution';
  const isAddonProduct = ADDON_PRODUCT_KINDS.has(kind);
  const expectedSolution = context?.expectedSolution ?? entry.desired.solution;
  const requiredChannel = context?.channel ?? entry.channel;
  if (!isAddonProduct && releaseMeta.solution && releaseMeta.solution !== expectedSolution) {
    return `Release solution ${releaseMeta.solution} does not match installation solution ${expectedSolution}`;
  }
  if (releaseMeta.channel && CHANNEL_ORDER[releaseMeta.channel] < CHANNEL_ORDER[requiredChannel]) {
    return `Release channel ${releaseMeta.channel} cannot promote to ${requiredChannel} channel installation`;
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
  if (releaseMeta.compatibility?.node) {
    const nodeVer = resolveInstalledNodeVersion(entry, plannedVersions);
    if (nodeVer && !satisfiesRange(nodeVer, releaseMeta.compatibility.node)) {
      return `Installed node version ${nodeVer} does not satisfy compatibility.node ${releaseMeta.compatibility.node}`;
    }
  }
  if (releaseMeta.compatibility?.postgres) {
    const pgVer = resolveInstalledPostgresVersion(entry, plannedVersions);
    if (pgVer && !satisfiesRange(pgVer, releaseMeta.compatibility.postgres)) {
      return `Installed postgres version ${pgVer} does not satisfy compatibility.postgres ${releaseMeta.compatibility.postgres}`;
    }
  }
  if (releaseMeta.compatibility?.apollo) {
    const apolloVer = resolveApolloVersion(entry, plannedVersions, context);
    if (apolloVer && !satisfiesRange(apolloVer, releaseMeta.compatibility.apollo)) {
      return `Apollo version ${apolloVer} does not satisfy compatibility.apollo ${releaseMeta.compatibility.apollo}`;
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

    const sealedMetadata = validateSealedMetadata(input.sealedMetadata ?? null);
    const sealed = Boolean(input.sealed || sealedMetadata);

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
      sealed,
      sealedMetadata,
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
  const sealedMetadata = validateSealedMetadata(input.sealedMetadata ?? null);
  const sealed = Boolean(input.sealed || sealedMetadata);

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
    sealed,
    sealedMetadata,
  };
}

export function assertReleaseVersionAvailable(productRows, { solution, solutionVersion, archiveDigest, sealed, sealedMetadata }) {
  const version = parseSemver(solutionVersion);
  if (!version) return; // Non-SemVer catalog entries have no solver precedence.
  const content = sealed ? sealedMetadata?.plaintextSha256 : archiveDigest;
  for (const row of productRows) {
    const registered = parseSemver(row.solution_version);
    if (!registered || compareSemver(version, registered) !== 0) continue;
    const metadata = parseMaybeJson(row.sealed_metadata_json);
    const registeredContent = row.sealed || metadata ? metadata?.plaintextSha256 : row.archive_digest;
    if (content && content === registeredContent) continue;
    const error = new Error(
      `Cannot register ${solution}@${solutionVersion}: ${solution}@${row.solution_version} ` +
      `already has digest ${row.archive_digest}. Publish a higher version. Build metadata does not order releases.`,
    );
    error.statusCode = 409;
    error.code = 'release_version_conflict';
    throw error;
  }
}

export function assertImmutableReleaseMetadata(existing, normalized) {
  if (!existing) return;
  const { archiveDigest, solution, solutionVersion, kind, ociImage, foundryVersion, dependencies, compatibility, migration, evolveProvenance, signatureEnvelope, sealed, sealedMetadata } = normalized;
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
  const exSealed = Boolean(existing.sealed);
  if (exSealed && !sealed) {
    throw new Error(`Cannot mutate immutable release sealed flag for ${archiveDigest}`);
  }
  const exSealedMeta = parseMaybeJson(existing.sealed_metadata_json, null);
  if (exSealedMeta && sealedMetadata && canonicalJson(exSealedMeta) !== canonicalJson(sealedMetadata)) {
    throw new Error(`Cannot mutate immutable release sealedMetadata for ${archiveDigest}`);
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
