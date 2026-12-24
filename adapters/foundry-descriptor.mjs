#!/usr/bin/env node
// Shared zero-dependency descriptor, topology config, archive extraction, and HTTP control-plane
// helpers for native MDN-Foundry Engine (`kind: engine`) and Foundry Ontology/Solution/Overlay/Function
// (`kind: solution | overlay | function`) adapters.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
} from 'node:fs';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { isAbsolute, join, relative, resolve } from 'node:path';
import process from 'node:process';
import { assertNoSymlinksRecursive, resolveSafeRelativePath } from './agents-descriptor.mjs';
import { resolveLaunchdDomain, validateLaunchdLabel } from './launchd/launchd-helper.mjs';

const SHA256_REGEX = /^[a-f0-9]{64}$/;
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SAFE_ID_REGEX = /^[a-z0-9][a-z0-9_.:-]{0,127}$/i;
const VALID_UPGRADE_MODES = new Set(['standard', 'guarded']);
const EVOLVE_DELIVERY_MODES = new Set(['artifact_backed', 'behavior_config_only']);
const ALLOWED_EVOLVE_KEYS = new Set([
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
const UNIT_NAME_REGEX = /^[a-zA-Z0-9@_][a-zA-Z0-9@_.:-]{0,127}$/;
const INSTANCE_NAME_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;
const ALLOWED_ROLES = new Set(['indexer', 'worker', 'gateway', 'mcp', 'engine', 'custom']);
const DEFAULT_ROLLING_ORDER = ['indexer', 'worker', 'gateway', 'mcp', 'engine', 'custom'];

export const DEFAULT_CONTROL_PLANE_ENDPOINTS = {
  health: '/health',
  installedSolutionViews: '/ontology/services/installed_solution_views',
  listAppliedComponents: '/ontology/services/list_applied_components',
  appliedComponents: '/ontology/services/list_applied_components',
  installSolutionPackage: '/ontology/services/install_solution_package',
  installSolution: '/ontology/services/install_solution_package',
  prepareSolutionUpgrade: '/ontology/services/prepare_solution_upgrade',
  activateSolutionUpgrade: '/ontology/services/activate_solution_upgrade',
  evaluateBundleGate: '/ontology/services/evaluate_bundle_gate',
  applyComponent: '/ontology/services/apply_component',
  getBundleDeliveryProvenance: '/ontology/services/get_bundle_delivery_provenance',
};

function isPlainObject(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function pickEvolveField(obj, snakeKey, camelKey, label) {
  const hasSnake = Object.prototype.hasOwnProperty.call(obj, snakeKey) && obj[snakeKey] !== undefined;
  const hasCamel = Object.prototype.hasOwnProperty.call(obj, camelKey) && obj[camelKey] !== undefined;
  if (hasSnake && hasCamel && obj[snakeKey] !== obj[camelKey]) {
    throw new Error(`Conflicting evolve_provenance.${label} fields (${snakeKey} vs ${camelKey})`);
  }
  return hasSnake ? obj[snakeKey] : (hasCamel ? obj[camelKey] : undefined);
}

/**
 * Self-contained strict validator/normalizer for `evolve_provenance` metadata inside Foundry
 * adapters (keeps `adapters/` self-contained for minimal Spoke container images).
 */
export function validateFoundryEvolveProvenance(raw) {
  if (raw === undefined || raw === null) return null;
  if (!isPlainObject(raw)) {
    throw new Error('Invalid evolve_provenance: must be a JSON object');
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_EVOLVE_KEYS.has(key)) {
      throw new Error(`Unknown evolve_provenance field: ${key}`);
    }
  }
  const candidateDigest = pickEvolveField(raw, 'candidate_digest', 'candidateDigest', 'candidate_digest');
  if (typeof candidateDigest !== 'string' || !SHA256_REGEX.test(candidateDigest)) {
    throw new Error('Invalid evolve_provenance.candidate_digest: expected 64-hex SHA-256');
  }
  const proposalIdRaw = pickEvolveField(raw, 'proposal_id', 'proposalId', 'proposal_id');
  if (typeof proposalIdRaw !== 'string' || !SAFE_ID_REGEX.test(proposalIdRaw.trim())) {
    throw new Error('Invalid evolve_provenance.proposal_id');
  }
  const evalRunIdRaw = pickEvolveField(raw, 'eval_run_id', 'evalRunId', 'eval_run_id');
  if (typeof evalRunIdRaw !== 'string' || !SAFE_ID_REGEX.test(evalRunIdRaw.trim())) {
    throw new Error('Invalid evolve_provenance.eval_run_id');
  }
  const holdoutRaw = pickEvolveField(raw, 'holdout_eval_run_id', 'holdoutEvalRunId', 'holdout_eval_run_id');
  let holdoutEvalRunId = null;
  if (holdoutRaw !== undefined && holdoutRaw !== null && holdoutRaw !== '') {
    if (typeof holdoutRaw !== 'string' || !SAFE_ID_REGEX.test(holdoutRaw.trim())) {
      throw new Error('Invalid evolve_provenance.holdout_eval_run_id');
    }
    holdoutEvalRunId = holdoutRaw.trim();
  }
  const agentVerRaw = pickEvolveField(raw, 'agent_version_id', 'agentVersionId', 'agent_version_id');
  let agentVersionId = null;
  if (agentVerRaw !== undefined && agentVerRaw !== null && agentVerRaw !== '') {
    if (typeof agentVerRaw !== 'string' || !SAFE_ID_REGEX.test(agentVerRaw.trim())) {
      throw new Error('Invalid evolve_provenance.agent_version_id');
    }
    agentVersionId = agentVerRaw.trim();
  }
  const deliveryMode = pickEvolveField(raw, 'delivery_mode', 'deliveryMode', 'delivery_mode');
  if (typeof deliveryMode !== 'string' || !EVOLVE_DELIVERY_MODES.has(deliveryMode)) {
    throw new Error('Invalid evolve_provenance.delivery_mode');
  }
  return {
    candidate_digest: candidateDigest,
    proposal_id: proposalIdRaw.trim(),
    eval_run_id: evalRunIdRaw.trim(),
    ...(holdoutEvalRunId ? { holdout_eval_run_id: holdoutEvalRunId } : {}),
    ...(agentVersionId ? { agent_version_id: agentVersionId } : {}),
    delivery_mode: deliveryMode,
  };
}

function validateEvaluationSuitePin(raw, idx, label) {
  if (!isPlainObject(raw)) {
    throw new Error(`Invalid ${label}.evaluationSuites[${idx}]: expected object`);
  }
  const allowedKeys = new Set(['id', 'revision', 'trialDigest', 'set']);
  for (const key of Object.keys(raw)) {
    if (!allowedKeys.has(key)) {
      throw new Error(`Unknown key "${key}" in ${label}.evaluationSuites[${idx}]`);
    }
  }
  if (typeof raw.id !== 'string' || !UUID_REGEX.test(raw.id.trim())) {
    throw new Error(`Invalid ${label}.evaluationSuites[${idx}].id: expected UUID`);
  }
  if (!Number.isInteger(raw.revision) || raw.revision <= 0) {
    throw new Error(`Invalid ${label}.evaluationSuites[${idx}].revision: expected positive integer`);
  }
  if (typeof raw.trialDigest !== 'string' || !SHA256_REGEX.test(raw.trialDigest.trim())) {
    throw new Error(`Invalid ${label}.evaluationSuites[${idx}].trialDigest: expected 64-hex SHA-256`);
  }
  let normalizedSet;
  if (raw.set !== undefined) {
    if (!isPlainObject(raw.set)) {
      throw new Error(`Invalid ${label}.evaluationSuites[${idx}].set: expected object`);
    }
    const allowedSetKeys = new Set(['id', 'revision', 'digest']);
    for (const key of Object.keys(raw.set)) {
      if (!allowedSetKeys.has(key)) {
        throw new Error(`Unknown key "${key}" in ${label}.evaluationSuites[${idx}].set`);
      }
    }
    if (typeof raw.set.id !== 'string' || !UUID_REGEX.test(raw.set.id.trim())) {
      throw new Error(`Invalid ${label}.evaluationSuites[${idx}].set.id: expected UUID`);
    }
    if (!Number.isInteger(raw.set.revision) || raw.set.revision <= 0) {
      throw new Error(`Invalid ${label}.evaluationSuites[${idx}].set.revision: expected positive integer`);
    }
    if (typeof raw.set.digest !== 'string' || !SHA256_REGEX.test(raw.set.digest.trim())) {
      throw new Error(`Invalid ${label}.evaluationSuites[${idx}].set.digest: expected 64-hex SHA-256`);
    }
    normalizedSet = {
      id: raw.set.id.trim(),
      revision: raw.set.revision,
      digest: raw.set.digest.trim(),
    };
  }
  return {
    id: raw.id.trim(),
    revision: raw.revision,
    trialDigest: raw.trialDigest.trim(),
    ...(normalizedSet ? { set: normalizedSet } : {}),
  };
}

/**
 * Parses and strictly validates Foundry's SolutionEvaluationGuard fields
 * (`evaluationPlanDigest`, `evaluationPolicyDigest`, `evaluationSuites`) from a package descriptor.
 */
export function parseFoundryEvaluationGuard(descriptor, payload = null, label = 'descriptor') {
  const nested = isPlainObject(descriptor?.evaluationGuard)
    ? descriptor.evaluationGuard
    : (isPlainObject(payload?.evaluationGuard) ? payload.evaluationGuard : null);
  const evaluationPlanDigest =
    descriptor?.evaluationPlanDigest ?? nested?.evaluationPlanDigest ?? payload?.evaluationPlanDigest;
  const evaluationPolicyDigest =
    descriptor?.evaluationPolicyDigest ?? nested?.evaluationPolicyDigest ?? payload?.evaluationPolicyDigest;
  const evaluationSuites =
    descriptor?.evaluationSuites ?? nested?.evaluationSuites ?? payload?.evaluationSuites;

  const hasAny =
    evaluationPlanDigest !== undefined ||
    evaluationPolicyDigest !== undefined ||
    evaluationSuites !== undefined;
  if (!hasAny) return null;

  if (typeof evaluationPlanDigest !== 'string' || !SHA256_REGEX.test(evaluationPlanDigest.trim())) {
    throw new Error(`Invalid ${label}.evaluationPlanDigest: expected 64-hex SHA-256`);
  }
  if (typeof evaluationPolicyDigest !== 'string' || !SHA256_REGEX.test(evaluationPolicyDigest.trim())) {
    throw new Error(`Invalid ${label}.evaluationPolicyDigest: expected 64-hex SHA-256`);
  }
  if (!Array.isArray(evaluationSuites) || evaluationSuites.length < 1 || evaluationSuites.length > 8) {
    throw new Error(`Invalid ${label}.evaluationSuites: expected 1..8 suite pins`);
  }
  const normalizedSuites = evaluationSuites.map((suite, idx) => validateEvaluationSuitePin(suite, idx, label));
  const ids = new Set(normalizedSuites.map(s => s.id));
  if (ids.size !== normalizedSuites.length) {
    throw new Error(`Invalid ${label}.evaluationSuites: suite IDs must be distinct`);
  }
  return {
    evaluationPlanDigest: evaluationPlanDigest.trim(),
    evaluationPolicyDigest: evaluationPolicyDigest.trim(),
    evaluationSuites: normalizedSuites,
  };
}

export function validateEvaluationEvidenceIds(raw, label = 'evaluationEvidenceIds') {
  if (raw === undefined || raw === null) return null;
  if (!Array.isArray(raw) || raw.length < 1 || raw.length > 8) {
    throw new Error(`Invalid ${label}: expected 1..8 UUIDs`);
  }
  const normalized = raw.map((id, idx) => {
    if (typeof id !== 'string' || !UUID_REGEX.test(id.trim())) {
      throw new Error(`Invalid ${label}[${idx}]: expected UUID`);
    }
    return id.trim();
  });
  if (new Set(normalized).size !== normalized.length) {
    throw new Error(`Invalid ${label}: evaluation evidence IDs must be distinct`);
  }
  return normalized;
}

export function extractFoundryEvolveProvenance(obj) {
  if (!isPlainObject(obj)) return null;
  const aliases = ['evolve_provenance', 'evolveProvenance', 'candidate_provenance', 'candidateProvenance'];
  let found = null;
  for (const key of aliases) {
    if (!Object.prototype.hasOwnProperty.call(obj, key) || obj[key] === undefined || obj[key] === null) continue;
    const norm = validateFoundryEvolveProvenance(obj[key]);
    if (found && JSON.stringify(found) !== JSON.stringify(norm)) {
      throw new Error(`Conflicting Evolve provenance metadata (${key})`);
    }
    found = norm;
  }
  return found;
}

export function validateHttpUrl(raw, label = 'URL') {
  if (typeof raw !== 'string' || !raw.trim() || CONTROL_CHAR_REGEX.test(raw)) {
    throw new Error(`Invalid ${label}: ${raw}`);
  }
  let parsed;
  try {
    parsed = new URL(raw.trim());
  } catch (err) {
    throw new Error(`Invalid ${label} "${raw}": ${err.message}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported protocol for ${label}: ${parsed.protocol}`);
  }
  return parsed.toString().replace(/\/+$/, '');
}

export function validateEndpointPath(raw, label = 'endpoint') {
  if (typeof raw !== 'string' || !raw.trim() || CONTROL_CHAR_REGEX.test(raw) || /\s/.test(raw)) {
    throw new Error(`Invalid ${label}: ${raw}`);
  }
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.includes('..') || trimmed.includes('://')) {
    throw new Error(`Invalid ${label} path: ${trimmed}`);
  }
  return trimmed;
}

export function joinUrlPath(baseUrl, endpointPath) {
  const base = validateHttpUrl(baseUrl, 'controlPlaneUrl');
  const ep = validateEndpointPath(endpointPath, 'endpoint');
  const parsedBase = new URL(base);
  const combined = new URL(`${base}${ep}`);
  if (combined.origin !== parsedBase.origin) {
    throw new Error(`Endpoint "${ep}" escapes base origin ${parsedBase.origin}`);
  }
  return combined.href;
}

/**
 * Extracts a `.tar.gz`/`.tgz` archive into `destDir` and fails closed if any symlinks
 * or special files exist inside the extracted tree.
 */
export function extractTarGzSafe(archivePath, destDir) {
  if (!archivePath || !existsSync(archivePath) || !statSync(archivePath).isFile()) {
    throw new Error(`Archive file not found: ${archivePath}`);
  }
  mkdirSync(destDir, { recursive: true });
  const tarArgs = ['-xzf', archivePath, '-C', destDir];
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    tarArgs.push('--no-same-owner');
  }
  execFileSync('tar', tarArgs, { stdio: ['ignore', 'pipe', 'pipe'] });
  assertNoSymlinksRecursive(destDir, 'extracted foundry archive');
  return destDir;
}

/**
 * If an archive extracted a single `package/` directory (standard `npm pack` layout),
 * return that inner root; otherwise return `dir`.
 */
export function unwrapPackageRoot(dir) {
  const entries = readdirSync(dir).filter(name => !name.startsWith('.'));
  if (entries.length === 1 && entries[0] === 'package') {
    const candidate = join(dir, 'package');
    if (lstatSync(candidate).isDirectory()) {
      return candidate;
    }
  }
  return dir;
}

/**
 * Computes a deterministic SHA-256 tree digest over regular files in `rootDir`.
 */
export function computeDirectoryDigest(rootDir) {
  assertNoSymlinksRecursive(rootDir, 'foundry directory');
  const files = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      const full = join(dir, name);
      const st = lstatSync(full);
      if (st.isDirectory()) walk(full);
      else if (st.isFile()) files.push(full);
    }
  };
  walk(rootDir);
  const hasher = createHash('sha256');
  for (const full of files) {
    const rel = relative(rootDir, full).replace(/\\/g, '/');
    const fileHash = createHash('sha256').update(readFileSync(full)).digest('hex');
    hasher.update(`${rel}\t${fileHash}\n`);
  }
  return hasher.digest('hex');
}

function readJsonIfExists(filePath) {
  if (!existsSync(filePath)) return null;
  const parsed = JSON.parse(readFileSync(filePath, 'utf8'));
  if (!isPlainObject(parsed)) {
    throw new Error(`Expected JSON object in ${filePath}`);
  }
  return parsed;
}

/**
 * Detects whether an extracted directory is a native MDN-Foundry engine bundle/directory.
 */
export function isFoundryEngineDir(dir) {
  if (!dir || !existsSync(dir) || !statSync(dir).isDirectory()) return false;
  if (existsSync(join(dir, 'install.mjs')) || existsSync(join(dir, 'apps/eigos-vm.js'))) {
    return false;
  }
  const root = unwrapPackageRoot(dir);
  const relDesc = readJsonIfExists(join(root, 'release-descriptor.json'));
  if (relDesc?.kind === 'engine') return true;
  const manifest = readJsonIfExists(join(root, 'manifest.json'));
  if (manifest && (manifest.kind === 'engine' || manifest.engine === true || manifest.implementationDigest || manifest.engineDigest || manifest.product === 'mdn-foundry' || manifest.solution === 'mdn-foundry' || /^mdn-foundry-engine-/.test(Object.keys(manifest.artifacts ?? {})[0] ?? ''))) {
    return true;
  }
  const implJson = readJsonIfExists(join(root, 'implementation.json'))
    ?? readJsonIfExists(join(root, 'dist/engine/implementation.json'));
  if (implJson && typeof (implJson.digest ?? implJson.implementationDigest) === 'string' &&
      SHA256_REGEX.test(String(implJson.digest ?? implJson.implementationDigest).trim())) {
    return true;
  }
  const pkg = readJsonIfExists(join(root, 'package.json'));
  if (pkg && typeof pkg.name === 'string' && /^(?:@mdn-foundry\/engine|(?:@mdn\/)?mdn-foundry(?:-engine)?)$/.test(pkg.name)) {
    return true;
  }
  return false;
}

/**
 * Parses a native MDN-Foundry engine release archive directory or pre-built engine directory.
 * Supports:
 * - Standard `MDN-Foundry` release archives (`mdn-foundry-engine-<version>.tgz` + `manifest.json`)
 * - `release-descriptor.json` (`kind: "engine"`)
 * - Pre-built engine directories (`package.json` / `implementation.json` / `manifest.json`)
 */
export function parseFoundryEngineDescriptor(releaseDir) {
  assertNoSymlinksRecursive(releaseDir, 'mdn-foundry engine directory');
  const root = unwrapPackageRoot(releaseDir);

  const manifest = readJsonIfExists(join(root, 'manifest.json'));
  const relDesc = readJsonIfExists(join(root, 'release-descriptor.json'));
  const pkg = readJsonIfExists(join(root, 'package.json'));
  let engineRoot = root;
  if (typeof manifest?.engineSubdir === 'string' && manifest.engineSubdir.trim()) {
    engineRoot = resolveSafeRelativePath(root, manifest.engineSubdir.trim(), 'manifest.engineSubdir');
    if (!existsSync(engineRoot) || !statSync(engineRoot).isDirectory()) {
      throw new Error(`manifest.engineSubdir does not exist: ${manifest.engineSubdir}`);
    }
  }
  const implJson = readJsonIfExists(join(root, 'implementation.json'))
    ?? (engineRoot !== root ? readJsonIfExists(join(engineRoot, 'implementation.json')) : null)
    ?? readJsonIfExists(join(root, 'dist/engine/implementation.json'));

  if (!manifest && !relDesc && !pkg && !implJson) {
    throw new Error(`Missing manifest.json, release-descriptor.json, implementation.json, or package.json in Foundry engine directory ${root}`);
  }
  if (relDesc && relDesc.kind && relDesc.kind !== 'engine') {
    throw new Error(`Unsupported release-descriptor.json kind for Foundry engine adapter: ${relDesc.kind}`);
  }

  const product = String(
    relDesc?.solution ??
    manifest?.solution ??
    manifest?.product ??
    pkg?.name ??
    'mdn-foundry',
  ).trim();
  const version = String(
    relDesc?.solutionVersion ??
    manifest?.version ??
    manifest?.engineVersion ??
    pkg?.version ??
    implJson?.version ??
    '',
  ).trim();
  if (!version) {
    throw new Error(`Unable to determine Foundry engine version from ${root}`);
  }

  const implementationDigest = String(
    manifest?.engineCoreDigest ??
    manifest?.implementationDigest ??
    relDesc?.engineCoreDigest ??
    relDesc?.implementationDigest ??
    manifest?.engineDigest ??
    relDesc?.engineDigest ??
    implJson?.digest ??
    implJson?.implementationDigest ??
    '',
  ).trim() || null;

  const migrationCommand = Array.isArray(manifest?.migration?.command)
    ? manifest.migration.command.map(String)
    : (Array.isArray(relDesc?.migration?.command) ? relDesc.migration.command.map(String) : null);

  return {
    kind: 'engine',
    product,
    version,
    gitRevision: manifest?.source ?? relDesc?.gitRevision ?? null,
    engineCoreDigest: implementationDigest,
    implementationDigest,
    treeDigest: computeDirectoryDigest(engineRoot),
    engineRoot,
    defaultMigrationMode: relDesc?.migration?.mode ?? manifest?.migration?.mode ?? 'online',
    migrationCommand,
    manifest,
    implementationJson: implJson,
    releaseDescriptor: relDesc,
  };
}

/**
 * Parses a Foundry Ontology / Solution / Overlay / Function package directory.
 */
export function parseFoundryOntologyPackage(packageDir, { defaultKind = 'solution' } = {}) {
  assertNoSymlinksRecursive(packageDir, 'foundry ontology package');
  const root = unwrapPackageRoot(packageDir);

  const candidates = [
    'solution-package.json',
    'ontology-package.json',
    'release-descriptor.json',
    'overlay.json',
    'function.json',
    'bundle.json',
    'manifest.json',
  ];
  let descriptor = null;
  let descriptorFile = null;
  for (const name of candidates) {
    const parsed = readJsonIfExists(join(root, name));
    if (parsed) {
      descriptor = parsed;
      descriptorFile = name;
      break;
    }
  }
  if (!descriptor) {
    throw new Error(`Missing Foundry ontology/solution package descriptor (${candidates.join(', ')}) in ${root}`);
  }

  const kind = String(descriptor.kind ?? defaultKind).trim();
  if (!['solution', 'overlay', 'function'].includes(kind)) {
    throw new Error(`Unsupported Foundry ontology package kind: ${kind}`);
  }

  const solution = String(
    descriptor.solution ??
    descriptor.product ??
    descriptor.solutionId ??
    descriptor.packageId ??
    descriptor.componentId ??
    descriptor.ontologyId ??
    descriptor.package?.solutionId ??
    descriptor.package?.name ??
    descriptor.name ??
    '',
  ).trim();
  if (!solution) {
    throw new Error(`Foundry package ${descriptorFile} requires solution / product / solutionId / packageId`);
  }

  const solutionVersion = String(
    descriptor.solutionVersion ??
    descriptor.version ??
    descriptor.package?.version ??
    descriptor.ontologyRelease ??
    '',
  ).trim();
  if (!solutionVersion) {
    throw new Error(`Foundry package ${descriptorFile} requires solutionVersion or version`);
  }

  let operation = descriptor.operation ? String(descriptor.operation).trim() : null;
  if (operation === 'install_solution') operation = 'install_solution_package';
  if (!operation) {
    if (descriptor.upgrade === true) {
      operation = 'prepare_solution_upgrade';
    } else if (descriptor.installationId && (descriptor.bundleDigest || descriptor.candidateBundleDigest || descriptor.bundleId || descriptor.candidateBundleId)) {
      operation = 'activate_solution_upgrade';
    } else if (descriptor.bundleDigest || descriptor.candidateBundleDigest || descriptor.candidateBundleId || descriptor.bundleId || descriptor.candidateBundle) {
      operation = 'upgrade_solution_package';
    } else if (kind === 'overlay' || kind === 'function') {
      operation = 'apply_component';
    } else {
      operation = 'install_solution_package';
    }
  }
  const validOps = new Set([
    'install_solution_package',
    'prepare_solution_upgrade',
    'activate_solution_upgrade',
    'upgrade_solution_package',
    'apply_component',
  ]);
  if (!validOps.has(operation)) {
    throw new Error(`Unsupported Foundry ontology operation: ${operation}`);
  }

  let payload = descriptor.payload ?? null;
  if (!payload && typeof descriptor.payloadFile === 'string' && descriptor.payloadFile.trim()) {
    const pFile = resolveSafeRelativePath(root, descriptor.payloadFile.trim(), 'payloadFile');
    payload = JSON.parse(readFileSync(pFile, 'utf8'));
  }
  if (!payload) {
    payload = descriptor;
  }

  const solutionPackage = isPlainObject(descriptor.package)
    ? descriptor.package
    : (isPlainObject(payload?.package) ? payload.package : null);
  const solutionOverlay = isPlainObject(descriptor.overlay) && kind === 'solution'
    ? descriptor.overlay
    : (isPlainObject(payload?.overlay) && kind === 'solution' ? payload.overlay : null);
  const componentManifest = isPlainObject(descriptor.manifest)
    ? descriptor.manifest
    : (isPlainObject(payload?.manifest)
      ? payload.manifest
      : ((kind === 'overlay' || kind === 'function') ? payload : null));
  const wasmFile = typeof descriptor.wasmFile === 'string' && descriptor.wasmFile.trim()
    ? descriptor.wasmFile.trim()
    : (typeof componentManifest?.wasmFile === 'string' && componentManifest.wasmFile.trim()
      ? componentManifest.wasmFile.trim()
      : null);
  const wasmBase64 = typeof descriptor.wasmBase64 === 'string' && descriptor.wasmBase64.trim()
    ? descriptor.wasmBase64.trim()
    : (typeof payload?.wasmBase64 === 'string' && payload.wasmBase64.trim() ? payload.wasmBase64.trim() : null);

  const definitionDigest = descriptor.definitionDigest
    ? String(descriptor.definitionDigest).trim()
    : (descriptor.ontology?.digest ? String(descriptor.ontology.digest).trim() : null);
  const overlayDigest = descriptor.overlayDigest
    ? String(descriptor.overlayDigest).trim()
    : (kind === 'overlay' && descriptor.packageDigest ? String(descriptor.packageDigest).trim() : null);
  const overlayConfigDigest = descriptor.overlayConfigDigest ? String(descriptor.overlayConfigDigest).trim() : null;
  const ontologyRelease = descriptor.ontologyRelease
    ? String(descriptor.ontologyRelease).trim()
    : (descriptor.ontology?.release ?? descriptor.ontology?.version ?? null);
  const bundleDigest = descriptor.bundleDigest
    ?? descriptor.candidateBundleDigest
    ?? descriptor.candidateBundleId
    ?? descriptor.bundleId
    ?? null;
  const installationId = descriptor.installationId ?? payload?.installationId ?? null;
  const requiredPolicies = Array.isArray(descriptor.requiredPolicies)
    ? descriptor.requiredPolicies
    : (Array.isArray(payload?.requiredPolicies) ? payload.requiredPolicies : null);
  const rawEvidenceIds = descriptor.evaluationEvidenceIds ?? payload?.evaluationEvidenceIds ?? null;
  const evaluationEvidenceIds = rawEvidenceIds !== null
    ? validateEvaluationEvidenceIds(rawEvidenceIds, `${descriptorFile}.evaluationEvidenceIds`)
    : null;
  const evaluationGuard = parseFoundryEvaluationGuard(descriptor, payload, descriptorFile);
  const rawUpgradeMode = descriptor.upgradeMode ?? payload?.upgradeMode ?? null;
  let upgradeMode = null;
  if (rawUpgradeMode !== null && rawUpgradeMode !== undefined && rawUpgradeMode !== '') {
    upgradeMode = String(rawUpgradeMode).trim();
    if (!VALID_UPGRADE_MODES.has(upgradeMode)) {
      throw new Error(`Unsupported upgradeMode "${upgradeMode}" in ${descriptorFile} (expected standard or guarded)`);
    }
  } else {
    upgradeMode = (evaluationGuard || evaluationEvidenceIds) ? 'guarded' : 'standard';
  }
  if (upgradeMode === 'standard' && (evaluationGuard || evaluationEvidenceIds)) {
    throw new Error(
      `Conflicting upgradeMode="standard" in ${descriptorFile}: cannot supply evaluationGuard or evaluationEvidenceIds in standard mode`,
    );
  }
  if (
    upgradeMode === 'guarded' &&
    (operation === 'prepare_solution_upgrade' || operation === 'upgrade_solution_package') &&
    !evaluationGuard
  ) {
    throw new Error(
      `Guarded upgrade in ${descriptorFile} requires evaluationPlanDigest, evaluationPolicyDigest, and evaluationSuites during ${operation}`,
    );
  }
  const rawExpectedPolicyDigest =
    descriptor.expectedEffectivePolicyDigest ?? payload?.expectedEffectivePolicyDigest ?? null;
  let expectedEffectivePolicyDigest = null;
  if (rawExpectedPolicyDigest !== null && rawExpectedPolicyDigest !== undefined && rawExpectedPolicyDigest !== '') {
    if (typeof rawExpectedPolicyDigest !== 'string' || !SHA256_REGEX.test(rawExpectedPolicyDigest.trim())) {
      throw new Error(`Invalid expectedEffectivePolicyDigest in ${descriptorFile}: expected 64-hex SHA-256`);
    }
    expectedEffectivePolicyDigest = rawExpectedPolicyDigest.trim();
  }
  const expectedBundleDigest = descriptor.expectedBundleDigest ?? payload?.expectedBundleDigest ?? null;
  const componentId = descriptor.componentId ?? descriptor.product ?? (kind === 'overlay' || kind === 'function' ? solution : null);
  const targetInstance = descriptor.instance ?? descriptor.targetInstance ?? null;
  const evolveProvenance = extractFoundryEvolveProvenance(descriptor);
  const explicitCandidateDigest = (() => {
    const rawCd = descriptor.candidate_digest ?? descriptor.candidateDigest ?? descriptor.attested_candidate_digest ?? null;
    if (rawCd === null || rawCd === undefined || rawCd === '') return null;
    if (typeof rawCd !== 'string' || !SHA256_REGEX.test(rawCd)) {
      throw new Error(`Invalid candidate_digest in ${descriptorFile}`);
    }
    if (evolveProvenance && evolveProvenance.candidate_digest !== rawCd) {
      throw new Error(`Conflicting candidate_digest and evolve_provenance.candidate_digest in ${descriptorFile}`);
    }
    return rawCd;
  })();

  return {
    root,
    descriptorFile,
    kind,
    solution,
    solutionVersion,
    operation,
    bundleDigest: bundleDigest ? String(bundleDigest).trim() : null,
    bundleId: bundleDigest ? String(bundleDigest).trim() : null,
    installationId: installationId ? String(installationId).trim() : null,
    upgradeMode,
    evaluationGuard,
    requiredPolicies,
    expectedEffectivePolicyDigest,
    evaluationEvidenceIds,
    expectedBundleDigest: expectedBundleDigest ? String(expectedBundleDigest).trim() : null,
    solutionPackage,
    solutionOverlay,
    componentManifest,
    wasmFile,
    wasmBase64,
    componentId: componentId ? String(componentId).trim() : null,
    targetInstance: targetInstance ? String(targetInstance).trim() : null,
    ontologyRelease: ontologyRelease ? String(ontologyRelease).trim() : null,
    definitionDigest,
    overlayDigest,
    overlayConfigDigest,
    evolveProvenance,
    candidateDigest: evolveProvenance?.candidate_digest ?? explicitCandidateDigest ?? null,
    migrationMode: descriptor.migration?.mode ?? (kind === 'overlay' || kind === 'function' ? 'online' : 'online'),
    payload,
    raw: descriptor,
  };
}

function validateServiceName(service, serviceManager) {
  const clean = String(service ?? '').trim();
  if (!clean) return null;
  if (serviceManager === 'launchd') {
    return validateLaunchdLabel(clean);
  }
  if (!UNIT_NAME_REGEX.test(clean)) {
    throw new Error(`Invalid service unit name: ${clean}`);
  }
  return clean;
}

/**
 * Loads and validates a declarative Foundry multi-instance target configuration.
 */
export function loadFoundryTargetConfig({
  configPath = null,
  target = null,
  env = process.env,
  platform = process.platform,
} = {}) {
  const resolvedConfigPath = configPath || env.MDN_FOUNDRY_CONFIG || null;
  let raw = {};
  if (resolvedConfigPath) {
    if (!existsSync(resolvedConfigPath)) {
      throw new Error(`Foundry target config not found: ${resolvedConfigPath}`);
    }
    raw = JSON.parse(readFileSync(resolvedConfigPath, 'utf8'));
    if (!isPlainObject(raw)) {
      throw new Error(`Foundry target config must be a JSON object: ${resolvedConfigPath}`);
    }
  } else if (env.MDN_FOUNDRY_INSTANCES_JSON) {
    const parsedInstances = JSON.parse(env.MDN_FOUNDRY_INSTANCES_JSON);
    raw = { instances: parsedInstances };
  }

  const serviceManager = String(
    env.MDN_SERVICE_MANAGER ||
    raw.serviceManager ||
    (platform === 'darwin' ? 'launchd' : 'systemd'),
  ).trim().toLowerCase();
  if (!['launchd', 'systemd', 'none'].includes(serviceManager)) {
    throw new Error(`Unsupported serviceManager: ${serviceManager}`);
  }

  const launchdDomain = serviceManager === 'launchd'
    ? resolveLaunchdDomain(raw.launchdDomain ?? env.MDN_LAUNCHD_DOMAIN ?? null, env)
    : null;

  const baseDir = String(env.MDN_FOUNDRY_BASE_DIR || env.MDN_BASE_DIR || raw.baseDir || '/opt/mdn-foundry').trim();
  const stateDir = String(env.MDN_FOUNDRY_STATE_DIR || env.MDN_STATE_DIR || raw.stateDir || '/var/lib/mdn-foundry').trim();
  if (!isAbsolute(baseDir)) throw new Error(`baseDir must be an absolute path: ${baseDir}`);
  if (!isAbsolute(stateDir)) throw new Error(`stateDir must be an absolute path: ${stateDir}`);

  const envFile = (env.MDN_FOUNDRY_ENV_FILE || raw.envFile || null)
    ? String(env.MDN_FOUNDRY_ENV_FILE || raw.envFile).trim()
    : null;
  if (envFile && !isAbsolute(envFile)) {
    throw new Error(`envFile must be an absolute path: ${envFile}`);
  }

  const engineDirVar = String(raw.engineDirVar || env.MDN_FOUNDRY_ENGINE_DIR_VAR || 'MDN_FOUNDRY_ENGINE_DIR').trim();
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(engineDirVar)) {
    throw new Error(`Invalid engineDirVar: ${engineDirVar}`);
  }

  const engineDirMode = String(raw.engineDirMode || 'release').trim();
  if (!['release', 'symlink'].includes(engineDirMode)) {
    throw new Error(`Invalid engineDirMode: ${engineDirMode} (expected release or symlink)`);
  }

  const rawEndpoints = isPlainObject(raw.endpoints) ? raw.endpoints : {};
  const endpoints = {
    ...DEFAULT_CONTROL_PLANE_ENDPOINTS,
    ...rawEndpoints,
  };
  // Keep alias keys synchronized when either canonical or alias key is overridden in config.
  if (rawEndpoints.listAppliedComponents && !rawEndpoints.appliedComponents) {
    endpoints.appliedComponents = rawEndpoints.listAppliedComponents;
  } else if (rawEndpoints.appliedComponents && !rawEndpoints.listAppliedComponents) {
    endpoints.listAppliedComponents = rawEndpoints.appliedComponents;
  }
  if (rawEndpoints.installSolutionPackage && !rawEndpoints.installSolution) {
    endpoints.installSolution = rawEndpoints.installSolutionPackage;
  } else if (rawEndpoints.installSolution && !rawEndpoints.installSolutionPackage) {
    endpoints.installSolutionPackage = rawEndpoints.installSolution;
  }
  for (const [k, v] of Object.entries(endpoints)) {
    endpoints[k] = validateEndpointPath(v, `endpoints.${k}`);
  }

  let rawInstances = Array.isArray(raw.instances) ? raw.instances : [];
  if (rawInstances.length === 0) {
    const singleUrl = env.MDN_FOUNDRY_URL || raw.controlPlaneUrl || null;
    const singleHealth = env.MDN_FOUNDRY_HEALTH_URL || raw.healthUrl || (singleUrl ? joinUrlPath(singleUrl, endpoints.health) : null);
    const singleService = env.MDN_FOUNDRY_SERVICE || raw.service || null;
    if (singleUrl || singleHealth || singleService) {
      rawInstances = [{
        name: env.MDN_FOUNDRY_INSTANCE || raw.instance || target || 'default',
        service: singleService,
        plistPath: env.MDN_FOUNDRY_PLIST || raw.plistPath || null,
        envFile,
        controlPlaneUrl: singleUrl,
        healthUrl: singleHealth,
        role: raw.role || 'gateway',
      }];
    }
  }

  const instances = rawInstances.map((item, idx) => {
    if (!isPlainObject(item)) {
      throw new Error(`Invalid Foundry instance entry at index ${idx}`);
    }
    const name = String(item.name ?? `instance-${idx}`).trim();
    if (!INSTANCE_NAME_REGEX.test(name)) {
      throw new Error(`Invalid Foundry instance name: ${name}`);
    }
    const role = String(item.role ?? 'gateway').trim().toLowerCase();
    if (!ALLOWED_ROLES.has(role)) {
      throw new Error(`Invalid role "${role}" for instance ${name}`);
    }
    const instControlPlane = item.controlPlaneUrl ? validateHttpUrl(item.controlPlaneUrl, `instances[${name}].controlPlaneUrl`) : null;
    const instHealth = item.healthUrl
      ? validateHttpUrl(item.healthUrl, `instances[${name}].healthUrl`)
      : (instControlPlane ? joinUrlPath(instControlPlane, endpoints.health) : null);
    const instService = item.service ? validateServiceName(item.service, serviceManager) : null;
    const instPlist = item.plistPath ? String(item.plistPath).trim() : null;
    if (instPlist && !isAbsolute(instPlist)) {
      throw new Error(`plistPath must be absolute for instance ${name}: ${instPlist}`);
    }
    const instEnvFile = item.envFile ? String(item.envFile).trim() : null;
    if (instEnvFile && !isAbsolute(instEnvFile)) {
      throw new Error(`envFile must be absolute for instance ${name}: ${instEnvFile}`);
    }
    const authToken = item.authToken ?? env.MDN_FOUNDRY_TOKEN ?? raw.authToken ?? null;
    return {
      name,
      role,
      service: instService,
      plistPath: instPlist,
      envFile: instEnvFile,
      controlPlaneUrl: instControlPlane,
      healthUrl: instHealth,
      authToken: authToken ? String(authToken) : null,
      launchdDomain: serviceManager === 'launchd'
        ? resolveLaunchdDomain(item.launchdDomain ?? launchdDomain, env)
        : null,
      verifyImplementationDigest: item.verifyImplementationDigest !== false,
    };
  });

  const rollingOrder = Array.isArray(raw.rollingOrder) && raw.rollingOrder.length > 0
    ? raw.rollingOrder.map(r => String(r).trim().toLowerCase())
    : DEFAULT_ROLLING_ORDER;

  const migrationCommand = Array.isArray(raw.migrationCommand)
    ? raw.migrationCommand.map(String)
    : null;

  return {
    target: raw.target ? String(raw.target).trim() : target,
    configPath: resolvedConfigPath,
    serviceManager,
    launchdDomain,
    launchctlBin: raw.launchctlBin ?? env.MDN_LAUNCHCTL_BIN ?? null,
    systemctlBin: raw.systemctlBin ?? env.MDN_SYSTEMCTL_BIN ?? 'systemctl',
    baseDir,
    stateDir,
    envFile,
    engineDirVar,
    engineDirMode,
    endpoints,
    instances,
    rollingOrder,
    migrationCommand,
    verifyImplementationDigest: raw.verifyImplementationDigest !== false,
    healthTimeoutMs: Math.max(200, Number(raw.healthTimeoutMs ?? env.MDN_FOUNDRY_HEALTH_TIMEOUT_MS ?? 30_000)),
    healthPollIntervalMs: Math.max(25, Number(raw.healthPollIntervalMs ?? env.MDN_FOUNDRY_HEALTH_POLL_MS ?? 200)),
    serviceTimeoutMs: Math.max(200, Number(raw.serviceTimeoutMs ?? env.MDN_FOUNDRY_SERVICE_TIMEOUT_MS ?? 15_000)),
    authToken: env.MDN_FOUNDRY_TOKEN ?? raw.authToken ?? null,
    authHeader: raw.authHeader ?? env.MDN_FOUNDRY_AUTH_HEADER ?? 'authorization',
  };
}

/**
 * Orders instances deterministically according to `rollingOrder` (indexer -> worker -> gateway -> mcp).
 */
export function sortInstancesByRole(instances, rollingOrder = DEFAULT_ROLLING_ORDER) {
  const rank = (role) => {
    const idx = rollingOrder.indexOf(role);
    return idx === -1 ? rollingOrder.length : idx;
  };
  return instances
    .map((inst, index) => ({ inst, index }))
    .sort((a, b) => rank(a.inst.role) - rank(b.inst.role) || a.index - b.index)
    .map(x => x.inst);
}

/**
 * Zero-dependency HTTP/HTTPS JSON request helper for Foundry control plane & `/health` checks.
 */
export function foundryHttpJson(rawUrl, {
  method = 'GET',
  headers = {},
  body = undefined,
  authToken = null,
  authHeader = 'authorization',
  timeoutMs = 10_000,
} = {}) {
  const normalizedUrl = validateHttpUrl(rawUrl, 'Foundry HTTP URL');
  const parsed = new URL(normalizedUrl);
  const transport = parsed.protocol === 'https:' ? httpsRequest : httpRequest;
  const bodyBuf = body === undefined
    ? null
    : (Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8'));

  const reqHeaders = {
    accept: 'application/json',
    connection: 'close',
    ...headers,
  };
  if (bodyBuf !== null && !reqHeaders['content-type']) {
    reqHeaders['content-type'] = 'application/json; charset=utf-8';
  }
  if (bodyBuf !== null) {
    reqHeaders['content-length'] = String(bodyBuf.length);
  }
  if (authToken) {
    const lowerHeader = String(authHeader || 'authorization').toLowerCase();
    reqHeaders[lowerHeader] = lowerHeader === 'authorization' && !/^Bearer\s+/i.test(authToken)
      ? `Bearer ${authToken}`
      : authToken;
  }

  return new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    const finish = (err, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) rejectPromise(err);
      else resolvePromise(result);
    };

    const req = transport(
      parsed,
      {
        method,
        agent: false,
        headers: reqHeaders,
      },
      (res) => {
        const chunks = [];
        res.on('data', chunk => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = text ? JSON.parse(text) : null;
          } catch {
            json = null;
          }
          const status = res.statusCode ?? 0;
          finish(null, {
            ok: status >= 200 && status < 300,
            status,
            text,
            json,
          });
        });
        res.on('error', err => finish(err));
      },
    );

    const timer = setTimeout(() => {
      req.destroy(new Error(`Foundry HTTP ${method} ${parsed.pathname} timed out after ${timeoutMs}ms`));
    }, Math.max(100, Number(timeoutMs) || 10_000));

    req.on('error', err => finish(err));
    if (bodyBuf !== null) req.write(bodyBuf);
    req.end();
  });
}

/**
 * Extracts normalized telemetry fields from a Foundry `/health` JSON response.
 */
export function extractFoundryHealthFields(payload) {
  if (!isPlainObject(payload)) {
    return {
      ok: false,
      status: 'invalid',
      foundryVersion: null,
      engineCoreDigest: null,
      ontologyRelease: null,
      definitionDigest: null,
      implementationDigest: null,
      ontologyRuntimeIds: null,
      overlayDigest: null,
      overlayConfigDigest: null,
      appliedComponents: null,
      activeCandidateDigest: null,
      activeProposalId: null,
      activeEvalRunId: null,
    };
  }
  const status = String(payload.status ?? (payload.ok === true ? 'ok' : 'unknown')).toLowerCase();
  const ok = (status === 'ok' || status === 'healthy') && payload.ok !== false;
  const healthProv = isPlainObject(payload.evolve_provenance)
    ? payload.evolve_provenance
    : (isPlainObject(payload.evolveProvenance) ? payload.evolveProvenance : null);
  const engineCoreDigest =
    payload.engineCoreDigest ??
    payload.foundry?.engineCoreDigest ??
    payload.engineDigest ??
    null;
  const implementationDigest =
    payload.implementationDigest ??
    payload.foundry?.implementationDigest ??
    engineCoreDigest ??
    null;
  return {
    ok,
    status,
    foundryVersion: payload.foundryVersion ?? payload.engineVersion ?? payload.version ?? payload.foundry?.version ?? null,
    engineCoreDigest,
    ontologyRelease: payload.ontologyRelease ?? payload.release ?? payload.ontology?.release ?? payload.ontology?.version ?? null,
    definitionDigest: payload.definitionDigest ?? payload.ontology?.definitionDigest ?? payload.ontology?.digest ?? null,
    implementationDigest,
    ontologyRuntimeIds: isPlainObject(payload.ontologyRuntimeIds) ? payload.ontologyRuntimeIds : null,
    overlayDigest: payload.overlayDigest ?? payload.overlay?.digest ?? null,
    overlayConfigDigest: payload.overlayConfigDigest ?? payload.overlay?.configDigest ?? null,
    appliedComponents: Array.isArray(payload.appliedComponents) ? payload.appliedComponents : null,
    activeCandidateDigest:
      payload.active_candidate_digest ??
      payload.activeCandidateDigest ??
      payload.activeBundleDigest ??
      healthProv?.candidate_digest ??
      healthProv?.candidateDigest ??
      payload.candidate_digest ??
      payload.candidateDigest ??
      null,
    activeProposalId:
      payload.active_proposal_id ??
      payload.activeProposalId ??
      healthProv?.proposal_id ??
      healthProv?.proposalId ??
      payload.proposal_id ??
      payload.proposalId ??
      null,
    activeEvalRunId:
      payload.active_eval_run_id ??
      payload.activeEvalRunId ??
      healthProv?.eval_run_id ??
      healthProv?.evalRunId ??
      payload.eval_run_id ??
      payload.evalRunId ??
      null,
  };
}

/**
 * Polls a Foundry instance `/health` endpoint until healthy and (optionally) matching expected digests.
 */
export async function pollFoundryHealth(healthUrl, {
  authToken = null,
  authHeader = 'authorization',
  timeoutMs = 30_000,
  pollIntervalMs = 200,
  expectedEngineCoreDigest = null,
  expectedImplementationDigest = null,
  expectedDefinitionDigest = null,
  expectedOntologyRelease = null,
  expectedCandidateDigest = null,
  requireCandidateDigestMatch = false,
} = {}) {
  const deadline = Date.now() + Math.max(100, Number(timeoutMs) || 30_000);
  const interval = Math.max(25, Number(pollIntervalMs) || 200);
  let lastError = 'no response';

  while (Date.now() <= deadline) {
    try {
      const res = await foundryHttpJson(healthUrl, {
        method: 'GET',
        authToken,
        authHeader,
        timeoutMs: Math.min(5000, Math.max(200, deadline - Date.now() + 100)),
      });
      if (!res.ok) {
        lastError = `HTTP ${res.status}: ${res.text.slice(0, 200)}`;
      } else {
        const fields = extractFoundryHealthFields(res.json);
        // For Solution-bound Foundry instances, `/health` exposes `engineCoreDigest` (engine digest)
        // distinct from `implementationDigest` (= primaryRuntimeId). Match against `engineCoreDigest`
        // when present, falling back to `implementationDigest` for un-bound or older instances.
        const effectiveEngineDigest = fields.engineCoreDigest ?? fields.implementationDigest;
        const wantEngineDigest = expectedEngineCoreDigest ?? expectedImplementationDigest;
        if (!fields.ok) {
          lastError = `unhealthy status=${fields.status}`;
        } else if (wantEngineDigest && effectiveEngineDigest !== wantEngineDigest) {
          lastError = `engineCoreDigest/implementationDigest mismatch: expected ${wantEngineDigest}, got ${effectiveEngineDigest ?? 'null'}`;
        } else if (expectedDefinitionDigest && fields.definitionDigest !== expectedDefinitionDigest) {
          lastError = `definitionDigest mismatch: expected ${expectedDefinitionDigest}, got ${fields.definitionDigest ?? 'null'}`;
        } else if (expectedOntologyRelease && fields.ontologyRelease !== expectedOntologyRelease) {
          lastError = `ontologyRelease mismatch: expected ${expectedOntologyRelease}, got ${fields.ontologyRelease ?? 'null'}`;
        } else if (
          expectedCandidateDigest &&
          ((fields.activeCandidateDigest !== null && fields.activeCandidateDigest !== expectedCandidateDigest) ||
            (requireCandidateDigestMatch && fields.activeCandidateDigest !== expectedCandidateDigest))
        ) {
          lastError = `active_candidate_digest mismatch: expected ${expectedCandidateDigest}, got ${fields.activeCandidateDigest ?? 'null'}`;
        } else {
          return { ...fields, raw: res.json };
        }
      }
    } catch (err) {
      lastError = err.message;
    }
    if (Date.now() + interval > deadline) break;
    await new Promise(resolvePromise => setTimeout(resolvePromise, interval));
  }

  throw new Error(`Foundry health check failed for ${healthUrl}: ${lastError}`);
}

export function validateSha256(digest, label = 'digest') {
  const clean = String(digest ?? '').trim().toLowerCase();
  if (!SHA256_REGEX.test(clean)) {
    throw new Error(`Invalid ${label} SHA-256: ${digest}`);
  }
  return clean;
}
