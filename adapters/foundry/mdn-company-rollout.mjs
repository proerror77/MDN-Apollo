#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, realpathSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { pathToFileURL } from 'node:url';
import { resolveSafeRelativePath } from '../agents-descriptor.mjs';
import { extractTarGzSafe, foundryHttpJson, unwrapPackageRoot, validateSha256 } from '../foundry-descriptor.mjs';

const protocol = 'mdn-company-rollout-v1';
const solutionId = 'mdn-company-workshop';
const ontologyId = 'MDNCompany';
// Host-allowlisted Forge/OMCP runtime payload paths for `mdn-company-runtime-files-v1`:
//   - runtime/sync/*.mjs, runtime/lib/*.mjs
//   - runtime/sync/comm-intake-archive.required.json, runtime/sync/*.swift
//   - runtime/mcp-permissions-matrix.json
//   - omcp/runtime/{gateway.mjs,app-scopes.json,oauth21.mjs}
export const COMPANY_RUNTIME_FILE_PATH_REGEX =
  /^(?:runtime\/(?:(?:sync|lib)\/[\w.-]+\.mjs|sync\/(?:comm-intake-archive\.required\.json|[\w.-]+\.swift)|mcp-permissions-matrix\.json)|omcp\/runtime\/(?:gateway\.mjs|app-scopes\.json|oauth21\.mjs))$/u;
export function isAllowedCompanyRuntimeFilePath(relPath) {
  return (
    typeof relPath === 'string' &&
    COMPANY_RUNTIME_FILE_PATH_REGEX.test(relPath) &&
    !relPath.split('/').some(seg => seg === '.' || seg === '..')
  );
}
const sha256 = path => createHash('sha256').update(readFileSync(path)).digest('hex');
const jsonFile = path => JSON.parse(readFileSync(path, 'utf8'));
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const diagnosticReason = /^[A-Z][A-Z0-9_]{0,79}$/;
const preparedDiagnosticStages = new Set([
  'preflight',
  'prepare_solution_upgrade',
  'prepare_solution_rollback',
  'activate_solution_upgrade',
  'activate_prepared_solution_recovery',
  'evaluate_bundle_gate',
  'release_evaluation',
  'runtime_queue_guard',
]);
const isValidFoundryStatus = status => Number.isInteger(status) && status >= 400 && status <= 599;

function requireMatch(condition, message) {
  if (!condition) throw new Error(message);
}

function localPath(path, label) {
  requireMatch(typeof path === 'string' && isAbsolute(path), `Configure an absolute ${label}`);
  return path;
}

function readToken(path) {
  const token = readFileSync(localPath(path, 'token file path'), 'utf8').trim();
  requireMatch(token.length > 0 && !/[\r\n]/.test(token), 'Invalid token file');
  return token;
}

function origin(raw, label) {
  const url = new URL(raw);
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  requireMatch((url.protocol === 'https:' || (url.protocol === 'http:' && loopback)) &&
    !url.username && !url.password && url.pathname === '/' && !url.search && !url.hash,
  `Invalid ${label} origin`);
  return url.origin;
}

function loadTarget(configPath, target, env) {
  const cfg = jsonFile(localPath(configPath, 'rollout configuration path'));
  requireMatch(cfg.protocol === protocol && cfg.target === target &&
    typeof cfg.product === 'string' && cfg.product.length > 0 &&
    (!env.MDN_PRODUCT_NAME || cfg.product === env.MDN_PRODUCT_NAME),
  'MDNCompany rollout target or product mismatch');
  requireMatch(typeof cfg.owner === 'string' && cfg.owner && typeof cfg.customerId === 'string' &&
    cfg.customerId && uuid.test(cfg.workshopInstallationId) &&
    (cfg.storageId === undefined || (typeof cfg.storageId === 'string' && uuid.test(cfg.storageId))) &&
    (!cfg.organizationId || cfg.owner === `org:${cfg.organizationId}`),
    'Configure the existing Workshop receipt ID and tenant identity');
  const foundry = origin(cfg.foundryUrl, 'Foundry');
  const replica = cfg.replicaUrl === undefined ? foundry : origin(cfg.replicaUrl, 'OMCP replica');
  const omcp = origin(cfg.omcpUrl, 'OMCP gateway');
  requireMatch(omcp !== foundry && omcp !== replica, 'Configure a separate OMCP gateway origin');
  const maintenance = cfg.maintenanceUrl === undefined ? null : origin(cfg.maintenanceUrl, 'Foundry maintenance');
  if (maintenance) {
    requireMatch(['localhost', '127.0.0.1', '[::1]'].includes(new URL(maintenance).hostname) &&
      ![foundry, replica, omcp].includes(maintenance), 'Configure a separate loopback Foundry maintenance origin');
  }
  const overlayPath = localPath(cfg.overlayPath, 'Foundry overlay path');
  const overlay = jsonFile(overlayPath);
  requireMatch(overlay.format === 'mdn-solution-overlay-v1' && overlay.customerId === cfg.customerId &&
    (overlay.ontologyId ?? ontologyId) === ontologyId &&
    (overlay.organizationId ?? null) === (cfg.organizationId ?? null),
  'Foundry overlay targets a different tenant or ontology');
  return {
    cfg, foundry, replica, omcp, maintenance, overlayPath, overlay,
    foundryToken: readToken(cfg.foundryTokenFile),
    omcpToken: readToken(cfg.omcpTokenFile),
    maintenanceToken: maintenance ? readToken(cfg.maintenanceTokenFile ?? cfg.foundryTokenFile) : null,
    runtimeCommand: localPath(cfg.runtimeCommand, 'Forge runtime command'),
  };
}

function archiveFile(root, name, label, digest) {
  const path = resolveSafeRelativePath(root, name, label);
  requireMatch(statSync(path).isFile(), `Missing ${label} file`);
  if (digest !== undefined) {
    requireMatch(sha256(path) === validateSha256(digest, label), `${label} digest mismatch`);
  }
  return path;
}

function readCandidate(root, version) {
  const d = jsonFile(join(root, 'release-descriptor.json'));
  requireMatch(d.protocol === protocol && d.kind === 'solution' && d.solution === solutionId &&
    typeof d.solutionVersion === 'string' && d.solutionVersion === version &&
    d.operation === 'install_solution',
  'MDNCompany descriptor does not match the signed release version or protocol');
  const expected = {
    version,
    packageDigest: validateSha256(d.packageDigest, 'Foundry Solution package'),
    definitionDigest: validateSha256(d.definitionDigest, 'definition'),
    implementationDigest: validateSha256(d.implementation?.sha256, 'implementation'),
    runtimeId: validateSha256(d.runtimeId, 'runtime ID'),
    runtimeSha256: validateSha256(d.runtimeSha256, 'Forge runtime archive'),
  };
  const packagePath = archiveFile(root, d.payloadFile, 'Foundry Solution package');
  const implementationPath = archiveFile(root, d.implementation.file, 'implementation', expected.implementationDigest);
  const runtimePath = archiveFile(root, d.runtimeFile, 'Forge runtime archive', expected.runtimeSha256);
  const pkg = jsonFile(packagePath);
  requireMatch(pkg.format === 'mdn-solution-package-v1' && pkg.solutionId === solutionId &&
    pkg.version === version && pkg.packageDigest === expected.packageDigest &&
    pkg.ontologyPackage?.ontology === ontologyId && pkg.ontologyPackage?.version === version &&
    pkg.ontologyPackage?.digest === expected.definitionDigest,
  'Foundry Solution package identity or digest mismatch');
  let alignmentProof = null;
  if (d.alignmentProof !== undefined) {
    const proof = d.alignmentProof;
    alignmentProof = {
      sha256: validateSha256(proof?.sha256, 'alignment proof file'),
      packageDigest: validateSha256(proof?.packageDigest, 'alignment proof package'),
      rollbackRuntimeId: validateSha256(proof?.rollbackRuntimeId, 'recovery runtime ID'),
      implementationDigest: validateSha256(proof?.implementationSha256, 'prior implementation'),
    };
    alignmentProof.path = archiveFile(root, proof.file, 'alignment proof', alignmentProof.sha256);
  }
  return { expected, pkg, packagePath, implementationPath, runtimePath, alignmentProof };
}

function readbackApi(config) {
  const { cfg, foundry, replica, omcp, maintenance, foundryToken, omcpToken, maintenanceToken } = config;
  async function request(url, label, options) {
    const result = await foundryHttpJson(url, { ...options, timeoutMs: 10_000 });
    requireMatch(result.ok && result.json && typeof result.json === 'object',
      `MDNCompany ${label} read failed (HTTP ${result.status})`);
    return result.json;
  }
  const scoped = cfg.organizationId ? { _ontology: ontologyId, _organization: cfg.organizationId } : { _ontology: ontologyId };
  const service = (name, input = {}, upstream = foundry) => request(
    `${upstream}/ontology/services/${name}`, name,
    { method: 'POST', authToken: upstream === maintenance ? maintenanceToken : foundryToken, body: { ...input, ...scoped } },
  );
  const getInstallation = (installationId, upstream) => service('get_solution_installation', { installationId }, upstream);
  let observedStorageId = null;
  const recordStorageId = (candidate, label) => {
    if (candidate === undefined || candidate === null) return null;
    requireMatch(typeof candidate === 'string' && uuid.test(candidate), `Invalid ${label} storage identity`);
    if (cfg.storageId !== undefined) {
      requireMatch(candidate === cfg.storageId, `${label} storage identity mismatch`);
    }
    if (observedStorageId !== null) {
      requireMatch(candidate === observedStorageId, `${label} storage identity mismatch`);
    } else {
      observedStorageId = candidate;
    }
    return candidate;
  };
  async function runtime(upstream) {
    const [health, access] = await Promise.all([
      request(`${upstream}/health`, 'runtime health'),
      service('workbench_access', {}, upstream),
    ]);
    requireMatch(health.status === 'ok' && access.ontology === ontologyId && typeof access.version === 'string' &&
      health.ontologyRelease === access.release &&
      (!health.extraSolutionsParity || health.extraSolutionsParity.ok === true),
    'MDNCompany runtime is unhealthy or serves another ontology');
    const healthStorageId = recordStorageId(health.storageId, 'Foundry health');
    const accessStorageId = recordStorageId(access.storageId, 'Foundry workbench');
    if (cfg.storageId !== undefined) {
      requireMatch((healthStorageId ?? accessStorageId) === cfg.storageId, 'Foundry storage identity mismatch');
    }
    const runtimeId = health.ontologyRuntimeIds === undefined ? health.implementationDigest : health.ontologyRuntimeIds[ontologyId];
    return {
      version: access.version,
      release: validateSha256(health.ontologyRelease, 'active Foundry release'),
      definitionDigest: validateSha256(health.definitionDigest, 'active definition'),
      runtimeId: validateSha256(runtimeId, 'active runtime ID'),
    };
  }
  return {
    service, getInstallation,
    storageId: () => observedStorageId,
    recordStorageId,
    async readRuntime() {
      const residentRead = runtime(foundry);
      const [resident, replicaState, gateway] = await Promise.all([
        residentRead, replica === foundry ? residentRead : runtime(replica),
        request(`${omcp}/health?fresh=1`, 'OMCP gateway health', { authToken: omcpToken }),
      ]);
      const company = gateway.ontologies?.company;
      requireMatch(isDeepStrictEqual(resident, replicaState) && gateway.ok === true &&
        gateway.service === 'mdn-mcp' && company?.ok === true && company.ontology === ontologyId &&
        company.endpoint === `${replica}/mcp` && company.releaseId === replicaState.release &&
        company.definitionDigest === replicaState.definitionDigest && company.version === replicaState.version,
      'MDNCompany resident, replica and authenticated OMCP readbacks disagree');
      return { resident, replica: replicaState, omcp: { endpoint: company.endpoint, release: company.releaseId, version: company.version } };
    },
  };
}

function installationIdentity(row, cfg) {
  requireMatch(uuid.test(row?.id) && row.owner === cfg.owner && row.ontology === ontologyId &&
    row.solutionId === solutionId && row.customerId === cfg.customerId,
  'Foundry Workshop receipt belongs to another tenant or installation');
  return row;
}

async function readWorkshop(api, cfg, upstream) {
  const [list, views] = await Promise.all([
    api.service('list_solution_installations', { solutionId, customerId: cfg.customerId }, upstream),
    api.service('installed_solution_views', {}, upstream),
  ]);
  requireMatch(Array.isArray(list.items) && Array.isArray(views.items), 'Invalid Workshop list or view receipt');
  const installed = list.items.filter(row => row.ontology === ontologyId && row.state === 'installed');
  requireMatch(installed.length === 1, 'Expected exactly one installed MDNCompany Workshop receipt');
  const current = installationIdentity(installed[0], cfg);
  const listed = new Map(list.items.map(row => [row.id, row]));
  let ancestor = current;
  const visited = new Set();
  while (ancestor.id !== cfg.workshopInstallationId) {
    const parentId = ancestor.details?.baseInstallationId;
    requireMatch(uuid.test(parentId) && !visited.has(parentId),
      'Active Workshop receipt does not descend from the configured installation');
    visited.add(parentId);
    ancestor = installationIdentity(listed.get(parentId) ?? await api.getInstallation(parentId, upstream), cfg);
    requireMatch(ancestor.id === parentId && ancestor.state === 'superseded', 'Invalid Workshop receipt lineage');
  }
  const receipt = installationIdentity(await api.getInstallation(current.id, upstream), cfg);
  requireMatch(receipt.id === current.id && receipt.state === 'installed' &&
    receipt.ontologyRelease === current.ontologyRelease &&
    views.items.some(view => view.id === receipt.id && view.solution === solutionId &&
      view.version === receipt.solutionVersion && Array.isArray(view.views) && view.views.length > 0),
  'Active Workshop receipt changed or has no visible installed views');
  return receipt;
}

async function readBaseline(api, cfg) {
  const [readback, row] = await Promise.all([api.readRuntime(), readWorkshop(api, cfg)]);
  return {
    ...readback,
    workshop: {
      id: row.id,
      version: row.solutionVersion,
      release: validateSha256(row.ontologyRelease, 'Workshop release'),
      packageDigest: validateSha256(row.packageDigest, 'installed package'),
      solutionConfigDigest: validateSha256(row.solutionConfigDigest, 'installed solution config'),
      bundleDigest: row.bundleDigest,
    },
    row,
  };
}

function stateReadback({ row, ...state }) {
  return state;
}

function isAligned(state) {
  return state.resident.release === state.workshop.release && state.resident.version === state.workshop.version;
}

async function readLinkedBundle(api, cfg, upstream, bundleDigest, release, baseBundleDigest, solutionConfigDigest) {
  validateSha256(bundleDigest, 'Foundry bundle digest');
  const bundle = await api.service('get_candidate_bundle', { bundleDigest }, upstream);
  requireMatch(bundle.bundleDigest === bundleDigest && bundle.owner === cfg.owner && bundle.ontology === ontologyId &&
    bundle.ontologyRelease === release && bundle.baseBundleDigest === baseBundleDigest &&
    bundle.manifest?.solutionConfigDigest === solutionConfigDigest,
  'Foundry bundle differs from the expected installation lineage');
}

function effectiveBaseline(state, alignment) {
  return {
    installationId: state.workshop.id,
    version: state.resident.version,
    release: state.resident.release,
    bundleDigest: alignment?.bundleDigest ?? (isAligned(state) ? state.workshop.bundleDigest : null),
    definitionDigest: state.resident.definitionDigest,
    runtimeId: state.resident.runtimeId,
    packageDigest: alignment?.packageDigest ?? (isAligned(state) ? state.workshop.packageDigest : null),
    solutionConfigDigest: state.workshop.solutionConfigDigest,
  };
}

async function resolveProof(config, api, proof) {
  requireMatch(config.maintenance, 'Alignment proof requires a migrated loopback Foundry maintenance host');
  const pkg = jsonFile(proof.path);
  requireMatch(pkg.format === 'mdn-solution-package-v1' && pkg.solutionId === solutionId &&
    pkg.packageDigest === proof.packageDigest && pkg.ontologyPackage?.ontology === ontologyId &&
    ['views', 'pipelineTemplates', 'requiredPolicies'].every(key => Array.isArray(pkg[key]) && pkg[key].length === 0),
  'Alignment proof must be a sealed definition-only MDNCompany Solution');
  const resolved = await api.service('resolve_solution_for_customer', { package: pkg, overlay: config.overlay }, config.maintenance);
  requireMatch(resolved.solutionId === solutionId && resolved.customerId === config.cfg.customerId &&
    resolved.organizationId === (config.cfg.organizationId ?? null) && resolved.packageDigest === proof.packageDigest &&
    resolved.resolvedDocument?.id === ontologyId && resolved.solutionVersion === pkg.version &&
    pkg.ontologyPackage.version === pkg.version && resolved.resolvedOntologyDigest === pkg.ontologyPackage.digest &&
    Array.isArray(resolved.requiredPolicies) && resolved.requiredPolicies.length === 0,
  'Foundry resolved a different alignment proof identity or digest');
  validateSha256(resolved.solutionConfigDigest, 'alignment proof config digest');
  return resolved;
}

async function readAlignment(config, api, row, resolvedProof) {
  const { alignment } = await api.service('get_solution_installation_alignment', { installationId: row.id }, config.maintenance);
  requireMatch(alignment === null || (alignment && typeof alignment === 'object'), 'Invalid Foundry alignment readback');
  if (!alignment) return null;
  requireMatch(alignment.installationId === row.id && alignment.owner === row.owner &&
    alignment.customerId === row.customerId && alignment.solutionId === row.solutionId && alignment.ontology === row.ontology &&
    alignment.originalRelease === row.ontologyRelease && alignment.originalBundleDigest === row.bundleDigest &&
    alignment.ontologyRelease !== row.ontologyRelease &&
    (!resolvedProof || (alignment.packageDigest === resolvedProof.packageDigest &&
      alignment.definitionDigest === resolvedProof.resolvedOntologyDigest && alignment.version === resolvedProof.solutionVersion &&
      resolvedProof.solutionConfigDigest === alignment.solutionConfigDigest && resolvedProof.overlayDigest === row.overlayDigest)),
  'Foundry alignment receipt does not bind the original installation and verified proof');
  for (const key of ['ontologyRelease', 'runtimeId', 'definitionDigest', 'packageDigest', 'originalBundleDigest', 'solutionConfigDigest']) {
    validateSha256(alignment[key], 'alignment ' + key);
  }
  // The alignment receipt hashes the proof configuration. Its bundle keeps the installed Workshop configuration.
  await readLinkedBundle(api, config.cfg, config.maintenance, alignment.bundleDigest, alignment.ontologyRelease,
    alignment.originalBundleDigest, row.solutionConfigDigest);
  return alignment;
}

async function requireMaintenancePointer(config, api, live) {
  const access = await api.service('workbench_access', {}, config.maintenance);
  requireMatch(access.ontology === ontologyId && access.release === live.release && access.version === live.version,
    'Foundry maintenance host does not see the expected active publication');
  const maintenanceStorageId = api.recordStorageId(access.storageId, 'Foundry maintenance');
  if (config.cfg.storageId !== undefined) {
    requireMatch(maintenanceStorageId === config.cfg.storageId, 'Foundry maintenance storage identity mismatch');
  }
}

function requireEffectiveAlignment(alignment, baseline) {
  requireMatch(alignment && alignment.ontologyRelease === baseline.resident.release &&
    alignment.runtimeId === baseline.resident.runtimeId && alignment.definitionDigest === baseline.resident.definitionDigest &&
    alignment.version === baseline.resident.version,
  'Foundry alignment does not match the active resident baseline');
}

function runForge(config, phase, input) {
  const { PATH, HOME, TMPDIR } = process.env;
  const result = spawnSync(config.runtimeCommand, [phase], {
    input: JSON.stringify({ ...input, resolvedProof: undefined,
      recovery: ['preflight', 'apply'].includes(phase) ? input.recovery : undefined }),
    encoding: 'utf8', env: { PATH, HOME, TMPDIR },
    timeout: phase === 'apply' || phase === 'restore' ? 240_000 : 15_000,
    maxBuffer: 256 * 1024,
  });
  if (result.error || ![0, 2].includes(result.status)) {
    throw Object.assign(new Error(`Forge runtime command failed during ${phase}`), {
      machineReason: result.error?.code === 'ETIMEDOUT' ? 'FORGE_PROCESS_TIMEOUT' : 'FORGE_PROCESS_FAILED',
    });
  }
  let receipt;
  try {
    receipt = JSON.parse(result.stdout);
  } catch {
    throw Object.assign(new Error(`Forge runtime command returned invalid JSON during ${phase}`), {
      machineReason: 'FORGE_RESPONSE_INVALID',
    });
  }
  requireMatch(receipt?.protocol === protocol && receipt.phase === phase && receipt.target === input.target &&
    receipt.digest === input.digest && isDeepStrictEqual(receipt.identity, input.identity),
  `Forge runtime receipt mismatch during ${phase}`);
  if (result.status === 2 && receipt.status === 'blocked' && typeof receipt.reason === 'string' && diagnosticReason.test(receipt.reason)) {
    if (phase === 'preflight' ||
        (['apply', 'restore'].includes(phase) && receipt.reason === 'FOUNDRY_ROLLBACK_CONFLICT' && receipt.foundryStatus === 409)) return receipt;
    throw Object.assign(new Error(`Forge runtime ${phase} blocked: ${receipt.reason}`), {
      machineReason: receipt.reason,
      ...(preparedDiagnosticStages.has(receipt.failedStage) && { failedStage: receipt.failedStage }),
      ...(isValidFoundryStatus(receipt.foundryStatus) && { foundryStatus: receipt.foundryStatus }),
    });
  }
  const status = { preflight: 'ready', apply: 'applied', restore: 'restored', verify: 'verified' };
  requireMatch(result.status === 0 && receipt.status === status[phase], `Forge runtime receipt mismatch during ${phase}`);
  return receipt;
}

function matchesCandidate(state, expected, resolved) {
  return state.workshop.version === expected.version && state.workshop.packageDigest === expected.packageDigest &&
    state.workshop.solutionConfigDigest === resolved.solutionConfigDigest &&
    state.workshop.release === state.resident.release &&
    state.resident.version === expected.version && state.resident.definitionDigest === expected.definitionDigest &&
    state.resident.runtimeId === expected.runtimeId;
}

async function verifyRuntimeBinding(config, api, input, state, runtime) {
  const { row } = state;
  if (row.details?.alignmentBundleDigest || (!isAligned(input.baseline) && input.alignmentProof)) {
    requireMatch(config.maintenance && input.alignmentProof && uuid.test(row.details?.baseInstallationId),
      'Aligned upgrade lacks the signed proof or maintenance readback');
    const original = installationIdentity(await api.getInstallation(row.details.baseInstallationId, config.maintenance), config.cfg);
    const alignment = await readAlignment(config, api, original, input.resolvedProof);
    requireMatch(original.state === 'superseded' && alignment?.bundleDigest === row.details.alignmentBundleDigest &&
      (runtime.alignment === undefined || isDeepStrictEqual(runtime.alignment, alignment)),
    'Forge verify does not match Foundry’s persisted alignment receipt');
    if (state.workshop.id !== input.baseline.workshop.id) {
      requireMatch(original.id === input.baseline.workshop.id, 'Activation does not descend from the preflight installation');
      requireEffectiveAlignment(alignment, input.baseline);
    }
    await readLinkedBundle(api, config.cfg, config.maintenance, row.bundleDigest, row.ontologyRelease,
      alignment.bundleDigest, row.solutionConfigDigest);
    state.alignment = alignment;
  } else if (state.workshop.id !== input.baseline.workshop.id && input.alignmentProof) {
    requireMatch(row.details?.baseInstallationId === input.baseline.workshop.id,
      'Activation does not descend from the preflight installation');
    await readLinkedBundle(api, config.cfg, config.maintenance, row.bundleDigest, row.ontologyRelease,
      input.baseline.workshop.bundleDigest, row.solutionConfigDigest);
  }
  return validateSha256(state.workshop.bundleDigest, 'activated bundle');
}

async function verifyCandidate(config, api, input, resolved) {
  const state = await readBaseline(api, config.cfg);
  requireMatch(matchesCandidate(state, input.expected, resolved), 'MDNCompany rollout has not converged');
  const runtime = runForge(config, 'verify', input);
  const bundleDigest = await verifyRuntimeBinding(config, api, input, state, runtime);
  const gate = await api.service('evaluate_bundle_gate', { bundleDigest });
  requireMatch(gate.passed === true && gate.bundleDigest === bundleDigest && runtime.installationId === state.workshop.id &&
    runtime.bundleDigest === bundleDigest && runtime.implementationDigest === input.expected.implementationDigest &&
    (runtime.release === undefined || runtime.release === state.workshop.release),
  'Forge implementation or Foundry activation receipt mismatch');
  return state;
}

function outcome(input, status, reason, installation = undefined) {
  return { protocol, target: input.target, digest: input.digest, status, reason, installation };
}

async function verifyConflict(config, api, input, receipt, resolved) {
  const row = await readWorkshop(api, config.cfg, config.maintenance);
  const source = { installationId: row.id, release: row.ontologyRelease, bundleDigest: row.bundleDigest };
  requireMatch(isDeepStrictEqual(receipt.source, source) &&
    row.details?.baseInstallationId === input.baseline.workshop.id && !row.details?.rollback &&
    row.solutionVersion === input.expected.version && row.packageDigest === input.expected.packageDigest &&
    row.solutionConfigDigest === resolved.solutionConfigDigest,
  'Foundry recovery conflict does not identify this activated candidate');
  const original = installationIdentity(await api.getInstallation(row.details.baseInstallationId, config.maintenance), config.cfg);
  const alignment = input.alignmentProof ? await readAlignment(config, api, original, input.resolvedProof) : null;
  if (!isAligned(input.baseline)) requireEffectiveAlignment(alignment, input.baseline);
  requireMatch(original.state === 'superseded' && original.ontologyRelease === input.baseline.workshop.release &&
    (row.details.alignmentBundleDigest ?? null) === (alignment?.bundleDigest ?? null),
  'Foundry recovery conflict does not bind the effective baseline');
  await requireMaintenancePointer(config, api, { release: source.release, version: row.solutionVersion });
  await readLinkedBundle(api, config.cfg, config.maintenance, source.bundleDigest, source.release,
    alignment?.bundleDigest ?? input.baseline.workshop.bundleDigest, row.solutionConfigDigest);
  return { release: source.release, workshop: { id: row.id, version: row.solutionVersion, release: source.release, bundleDigest: source.bundleDigest } };
}

async function verifyRestored(config, api, input, receipt, resolved) {
  const state = await readBaseline(api, config.cfg);
  const { baseline } = input;
  if (isDeepStrictEqual(stateReadback(state), stateReadback(baseline))) {
    if (!isAligned(baseline) && input.alignmentProof) {
      const alignment = await readAlignment(config, api, state.row, input.resolvedProof);
      if (alignment) {
        requireEffectiveAlignment(alignment, baseline);
        requireMatch(isDeepStrictEqual(receipt.alignment, alignment), 'Forge restore alignment differs from Foundry’s persisted receipt');
      } else {
        requireMatch(!baseline.alignment && !receipt.alignment, 'Foundry alignment receipt disappeared during restore');
      }
    }
    return state;
  }

  requireMatch(input.alignmentProof && isAligned(state) && state.row.details?.rollback,
    'Prior installation and live runtime were not restored');
  const { row } = state;
  const recovery = row.details.rollback;
  const original = installationIdentity(await api.getInstallation(baseline.workshop.id, config.maintenance), config.cfg);
  const source = installationIdentity(await api.getInstallation(row.details.baseInstallationId, config.maintenance), config.cfg);
  const alignment = await readAlignment(config, api, original, input.resolvedProof);
  if (!isAligned(baseline)) requireEffectiveAlignment(alignment, baseline);
  requireMatch(isDeepStrictEqual(receipt.alignment ?? null, alignment) &&
    original.state === 'superseded' && original.ontologyRelease === baseline.workshop.release &&
    original.bundleDigest === baseline.workshop.bundleDigest && original.packageDigest === baseline.workshop.packageDigest &&
    original.solutionConfigDigest === baseline.workshop.solutionConfigDigest &&
    source.state === 'superseded' && !source.details?.rollback && source.details?.baseInstallationId === original.id &&
    (source.details.alignmentBundleDigest ?? null) === (alignment?.bundleDigest ?? null) &&
    source.solutionVersion === input.expected.version && source.packageDigest === input.expected.packageDigest &&
    source.solutionConfigDigest === resolved.solutionConfigDigest && source.ontologyRelease !== row.ontologyRelease &&
    row.id !== original.id && row.id !== source.id && row.ontologyRelease !== baseline.resident.release,
  'Recovery successor does not belong to this activation and its original installation');

  const effective = effectiveBaseline(baseline, alignment);
  const proof = input.alignmentProof;
  // Foundry creates the rollback successor with the alignment proof configuration.
  const rollbackConfigDigest = alignment?.solutionConfigDigest ?? effective.solutionConfigDigest;
  requireMatch(isDeepStrictEqual(recovery.request, {
    installationId: source.id,
    expectedRelease: source.ontologyRelease,
    expectedBundleDigest: source.bundleDigest,
    targetRelease: effective.release,
    expectedRuntimeId: proof.rollbackRuntimeId,
  }) && recovery.targetInstallationId === original.id && recovery.targetBundleDigest === effective.bundleDigest &&
    recovery.targetDefinitionDigest === effective.definitionDigest && recovery.targetPackageDigest === effective.packageDigest &&
    recovery.historicalRuntimeId === effective.runtimeId && recovery.sourceDefinitionDigest === input.expected.definitionDigest &&
    recovery.sourceRuntimeId === input.expected.runtimeId && recovery.sourcePackageDigest === input.expected.packageDigest &&
    state.workshop.version === effective.version && state.workshop.packageDigest === effective.packageDigest &&
    state.workshop.solutionConfigDigest === rollbackConfigDigest &&
    state.resident.definitionDigest === effective.definitionDigest && state.resident.runtimeId === proof.rollbackRuntimeId &&
    receipt.installationId === row.id && receipt.release === row.ontologyRelease && receipt.targetRelease === effective.release &&
    receipt.bundleDigest === row.bundleDigest && receipt.implementationDigest === proof.implementationDigest &&
    isDeepStrictEqual(receipt.rollback, recovery),
  'Recovery successor does not match the effective baseline, implementation or native rollback receipt');
  await Promise.all([
    readLinkedBundle(api, config.cfg, config.maintenance, source.bundleDigest, source.ontologyRelease,
      effective.bundleDigest, source.solutionConfigDigest),
    readLinkedBundle(api, config.cfg, config.maintenance, row.bundleDigest, row.ontologyRelease,
      source.bundleDigest, row.solutionConfigDigest),
    requireMaintenancePointer(config, api, state.resident),
  ]);
  const gate = await api.service('evaluate_bundle_gate', { bundleDigest: row.bundleDigest });
  requireMatch(gate.passed === true && gate.bundleDigest === row.bundleDigest, 'Recovery successor bundle gate was not verified');
  return state;
}

async function preserveConflict(config, api, input, receipt, resolved) {
  try {
    requireMatch(config.maintenance, 'Missing independent recovery readback');
    const installation = await verifyConflict(config, api, input, receipt, resolved);
    return outcome(input, 'recovery_blocked', 'FOUNDRY_ROLLBACK_CONFLICT', installation);
  } catch {
    return outcome(input, 'recovery_required', 'FOUNDRY_ROLLBACK_CONFLICT_UNVERIFIED');
  }
}

export function requireSuccessorGate(gate, row, successor) {
  requireMatch(row.details?.evaluationGuard?.evaluationPlanDigest === successor.evaluationPlanDigest &&
    gate.passed === true && gate.bundleDigest === row.bundleDigest && Array.isArray(gate.policies),
  'Signed successor requires its own evaluated preparation');
  for (const [policy, kind, id] of [
    ['mdn-company-release-gate-v1', 'static_check', successor.staticEvaluationId],
    ['mdn-company-scenario-eval-suite-v1', 'agent_eval', successor.scenarioEvaluationId],
  ]) {
    const matches = gate.policies.filter(p => p.policy === policy);
    const e = matches[0]?.evaluation;
    requireMatch(matches.length === 1 && matches[0].status === 'passed' && e?.passed === true &&
      e.id === id && e.policy === policy && e.evaluatorKind === kind && e.bundleDigest === row.bundleDigest &&
      e.owner === row.owner && e.ontology === ontologyId && e.summary?.planDigest === successor.evaluationPlanDigest &&
      Array.isArray(e.checks) && e.checks.length > 0 && e.checks.every(check => check.passed === true),
    'Signed successor evaluation receipt does not match');
  }
}

export async function runMdnCompanyRollout({ op, target, digest, archivePath, configPath, env = process.env }) {
  requireMatch(['preflight', 'apply', 'verify'].includes(op), 'Invalid MDNCompany rollout operation');
  requireMatch(env.MDN_PRODUCT_KIND === 'solution' && env.MDN_PRODUCT_NAME && env.MDN_PRODUCT_VERSION,
    'Pass the signed release product, kind and version from the Apollo Spoke');
  requireMatch(!env.MDN_EVOLVE_PROVENANCE_JSON, 'MDNCompany Workshop rollout requires a Solution release without Evolve provenance');
  requireMatch(!(env.MDN_PREPARED_RECOVERY && env.MDN_PREPARED_FORWARD), 'Conflicting prepared approval modes');
  const forward = env.MDN_PREPARED_FORWARD ? JSON.parse(env.MDN_PREPARED_FORWARD) : null;
  const recovery = forward ?? (env.MDN_PREPARED_RECOVERY ? JSON.parse(env.MDN_PREPARED_RECOVERY) : null);
  if (recovery) {
    requireMatch((op === 'apply' || (op === 'preflight' && forward?.successor)) && env.MDN_ROLLBACK !== 'true' && recovery.target === target && recovery.digest === digest &&
      Date.parse(recovery.expiresAt) > Date.now() && uuid.test(recovery.prepared?.installationId),
    'Prepared recovery request does not match adapter invocation');
    validateSha256(recovery.baselineRelease, 'approved baseline release');
    validateSha256(recovery.prepared.release, 'approved prepared release');
    validateSha256(recovery.prepared.bundleDigest, 'approved prepared bundle');
  }
  const config = loadTarget(configPath, target, env);
  if (forward) requireMatch(uuid.test(forward.anchorInstallationId) && forward.anchorInstallationId === config.cfg.workshopInstallationId,
    'Named forward approval does not match the Workshop installation anchor');
  validateSha256(digest, 'Apollo archive');
  requireMatch(sha256(archivePath) === digest, 'Apollo signed archive digest mismatch');
  const extracted = mkdtempSync(join(tmpdir(), 'mdn-company-rollout-'));
  try {
    extractTarGzSafe(archivePath, extracted);
    const { pkg, ...candidate } = readCandidate(unwrapPackageRoot(extracted), env.MDN_PRODUCT_VERSION);
    const { cfg, overlay, overlayPath } = config;
    const api = readbackApi(config);
    const identity = {
      solutionId, ontologyId, customerId: cfg.customerId, owner: cfg.owner,
      organizationId: cfg.organizationId ?? null, installationId: cfg.workshopInstallationId,
    };
    const resolved = await api.service('resolve_solution_for_customer', { package: pkg, overlay });
    requireMatch(resolved.solutionId === solutionId && resolved.customerId === identity.customerId &&
      resolved.organizationId === identity.organizationId && resolved.resolvedDocument?.id === ontologyId &&
      resolved.solutionVersion === candidate.expected.version && resolved.packageDigest === candidate.expected.packageDigest &&
      resolved.resolvedOntologyDigest === candidate.expected.definitionDigest,
    'Foundry resolved a different tenant, version or digest');
    validateSha256(resolved.solutionConfigDigest, 'resolved solution config');

    const observed = await readBaseline(api, cfg);
    const baseline = stateReadback(observed);
    const split = !isAligned(baseline);
    if (split && !candidate.alignmentProof) {
      const reason = 'Active Foundry release differs from its existing Workshop installation';
      if (op === 'preflight') return { protocol, target, digest, status: 'blocked', reason, baseline };
      throw new Error(reason);
    }

    let resolvedProof;
    let alignment = null;
    if (candidate.alignmentProof) {
      const runtime = jsonFile(candidate.runtimePath);
      requireMatch(runtime.format === 'mdn-company-runtime-files-v1' &&
        validateSha256(runtime.overlaySha256, 'signed overlay') === sha256(overlayPath),
      'Local Foundry overlay does not match the signed runtime input');
      if (runtime.files !== undefined) {
        requireMatch(
          runtime.files && typeof runtime.files === 'object' && !Array.isArray(runtime.files) &&
            Object.keys(runtime.files).every(isAllowedCompanyRuntimeFilePath),
          'INVALID_RUNTIME_FILE_PATH',
        );
      }
      resolvedProof = await resolveProof(config, api, candidate.alignmentProof);
      await requireMaintenancePointer(config, api, baseline.resident);
      alignment = await readAlignment(config, api, observed.row, split ? resolvedProof : null);
      if (split) {
        const original = installationIdentity(await api.getInstallation(observed.row.id, config.maintenance), cfg);
        requireMatch(original.state === 'installed' && original.ontologyRelease === observed.row.ontologyRelease &&
          original.bundleDigest === observed.row.bundleDigest && original.overlayDigest === observed.row.overlayDigest &&
          original.solutionConfigDigest === observed.row.solutionConfigDigest &&
          resolvedProof.overlayDigest === original.overlayDigest && resolvedProof.resolvedOntologyDigest === baseline.resident.definitionDigest &&
          resolvedProof.solutionVersion === baseline.resident.version, 'Signed alignment proof or overlay does not match the exact live baseline');
        validateSha256(original.bundleDigest, 'original Workshop bundle');
        if (alignment) requireEffectiveAlignment(alignment, baseline);
      } else if (!matchesCandidate(baseline, candidate.expected, resolved)) {
        requireMatch(resolvedProof.overlayDigest === observed.row.overlayDigest &&
          resolvedProof.resolvedOntologyDigest === baseline.resident.definitionDigest &&
          resolvedProof.solutionVersion === baseline.resident.version, 'Signed recovery proof does not match the active baseline');
      }
    }
    const input = {
      protocol, target, digest, identity,
      baseline: { ...baseline, effective: effectiveBaseline(baseline, alignment), alignment },
      ...candidate, resolvedProof, overlayPath, rollback: env.MDN_ROLLBACK === 'true',
      ...(candidate.alignmentProof && { maintenance: { origin: config.maintenance } }),
    };
    if (recovery) {
      requireMatch(config.maintenance && candidate.alignmentProof && baseline.resident.release === recovery.baselineRelease &&
        !matchesCandidate(baseline, candidate.expected, resolved),
      'Prepared recovery requires an unchanged old publication');
      const { items } = await api.service('list_solution_installations', { solutionId, customerId: cfg.customerId }, config.maintenance);
      const pending = items.filter(row => row.state === 'upgrade_prepared');
      requireMatch(pending.length === 1, 'Prepared recovery requires exactly one prepared installation');
      const row = installationIdentity(pending[0], cfg);
      const { installationId, release, bundleDigest } = recovery.prepared;
      requireMatch(row.id === installationId && row.ontologyRelease === release && row.bundleDigest === bundleDigest &&
        row.details?.baseInstallationId === observed.row.id && !row.details?.rollback &&
        (row.details?.alignmentBundleDigest ?? null) === (alignment?.bundleDigest ?? null) &&
        row.solutionVersion === candidate.expected.version && row.packageDigest === candidate.expected.packageDigest &&
        row.solutionConfigDigest === resolved.solutionConfigDigest,
      'Prepared recovery receipt does not match the approved candidate');
      if (forward?.successor) {
        requireMatch(forward.successor.version === candidate.expected.version && forward.firstOnboarding === true,
          'Signed successor target mismatch');
        await readLinkedBundle(api, cfg, config.maintenance, bundleDigest, release,
          alignment?.bundleDigest ?? observed.row.bundleDigest, row.solutionConfigDigest);
        const gate = await api.service('evaluate_bundle_gate', { bundleDigest }, config.maintenance);
        requireSuccessorGate(gate, row, forward.successor);
      }
      input.recovery = recovery.prepared;
    }
    const preflight = () => {
      const result = runForge(config, 'preflight', input);
      if (recovery && result.status === 'ready') {
        requireMatch(isDeepStrictEqual(result.recovery, input.recovery), 'Forge does not support the approved prepared recovery');
      }
      if (result.status === 'ready' && candidate.alignmentProof) {
        requireMatch(result.maintenance?.origin === config.maintenance && result.maintenance.storageMigrationApplied === true,
          'Forge preflight did not confirm the configured maintenance host and storage migration');
        if (result.maintenance?.storageId !== undefined) {
          api.recordStorageId(result.maintenance.storageId, 'Forge maintenance');
        }
      }
      return result;
    };
    if (op === 'preflight') {
      const { status, reason } = preflight();
      return { protocol, target, digest, status, reason, baseline: input.baseline,
        ...(forward?.successor && status === 'ready' && { successor: forward.successor, recovery: input.recovery }) };
    }
    const alreadyActive = matchesCandidate(baseline, candidate.expected, resolved);
    let state;
    if (op === 'verify' || alreadyActive) {
      state = await verifyCandidate(config, api, input, resolved);
    } else {
      const prepared = preflight();
      if (prepared.status !== 'ready') {
        if (recovery) {
          const reason = typeof prepared.reason === 'string' && diagnosticReason.test(prepared.reason)
            ? prepared.reason
            : 'PREFLIGHT_BLOCKED';
          return {
            ...outcome(input, 'recovery_required', 'FOUNDRY_RECOVERY_NOT_VERIFIED'),
            diagnostics: {
              preflight: {
                phase: 'preflight',
                reason,
                ...(preparedDiagnosticStages.has(prepared.failedStage) && { failedStage: prepared.failedStage }),
                ...(isValidFoundryStatus(prepared.foundryStatus) && { foundryStatus: prepared.foundryStatus }),
              },
              restore: { phase: 'restore', reason: 'NOT_RUN' },
            },
          };
        }
        requireMatch(false, `Forge runtime preflight blocked: ${prepared.reason}`);
      }
      let phase = 'apply';
      try {
        requireMatch(!recovery || Date.parse(recovery.expiresAt) > Date.now(), 'Prepared recovery authorization expired before apply');
        const applied = runForge(config, 'apply', input);
        if (applied.status === 'blocked') {
          return { ...await preserveConflict(config, api, input, applied, resolved),
            diagnostics: { apply: { phase, reason: applied.reason }, restore: { phase: 'restore', reason: 'NOT_RUN' } } };
        }
        requireMatch(!recovery || isDeepStrictEqual(applied.recovery, input.recovery), 'Forge prepared recovery receipt mismatch');
        phase = 'verify';
        state = await verifyCandidate(config, api, input, resolved);
        requireMatch(!recovery || (state.workshop.id === input.recovery.installationId &&
          state.workshop.release === input.recovery.release && state.workshop.bundleDigest === input.recovery.bundleDigest),
        'Prepared recovery activated a different installation');
        requireMatch(applied.installationId === state.workshop.id && applied.bundleDigest === state.workshop.bundleDigest &&
          isDeepStrictEqual(applied.alignment ?? null, state.alignment ?? null),
        'Forge apply and live activation receipts differ');
      } catch (error) {
        const diagnostics = { apply: { phase, reason: error.machineReason ?? 'ROLLOUT_CHECK_FAILED',
          ...(error.failedStage && { failedStage: error.failedStage }),
          ...(error.foundryStatus && { foundryStatus: error.foundryStatus }) } };
        if (recovery) {
          return { ...outcome(input, 'recovery_required', 'FOUNDRY_RECOVERY_NOT_VERIFIED'),
            diagnostics: { ...diagnostics, restore: { phase: 'restore', reason: 'NOT_AUTHORIZED' } } };
        }
        let restored;
        try {
          const receipt = runForge(config, 'restore', input);
          if (receipt.status === 'blocked') return { ...await preserveConflict(config, api, input, receipt, resolved),
            diagnostics: { ...diagnostics, restore: { phase: 'restore', reason: receipt.reason } } };
          restored = await verifyRestored(config, api, { ...input, baseline }, receipt, resolved);
        } catch (restoreError) {
          if (candidate.alignmentProof) return { ...outcome(input, 'recovery_required', 'FOUNDRY_RECOVERY_NOT_VERIFIED'),
            diagnostics: { ...diagnostics, restore: { phase: 'restore', reason: restoreError.machineReason ?? 'RESTORE_CHECK_FAILED',
              ...(restoreError.failedStage && { failedStage: restoreError.failedStage }) } } };
          throw new Error('MDNCompany rollout failed and prior state could not be verified; Forge recovery required', { cause: error });
        }
        if (candidate.alignmentProof) {
          return { ...outcome(input, 'recovered', 'PRIOR_STATE_VERIFIED',
            { release: restored.resident.release, ...stateReadback(restored) }),
          diagnostics: { ...diagnostics, restore: { phase: 'restore', reason: 'PRIOR_STATE_VERIFIED' } } };
        }
        throw new Error(`MDNCompany rollout failed; prior state verified: ${error.message}`, { cause: error });
      }
    }
    return {
      protocol, target, digest, status: 'verified',
      ...(recovery && { recovery: input.recovery }),
      installation: { release: state.resident.release, definitionDigest: state.resident.definitionDigest,
        anchorInstallationId: cfg.workshopInstallationId, ...stateReadback(state) },
    };
  } finally {
    rmSync(extracted, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  const [op, target, digest, archivePath, configPath] = process.argv.slice(2);
  runMdnCompanyRollout({ op, target, digest, archivePath, configPath }).then(
    receipt => { process.stdout.write(`${JSON.stringify(receipt)}\n`); },
    error => { process.stderr.write(`${error.message}\n`); process.exitCode = 1; },
  );
}
