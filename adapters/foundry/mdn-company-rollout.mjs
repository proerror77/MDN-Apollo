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
const sha256 = path => createHash('sha256').update(readFileSync(path)).digest('hex');
const jsonFile = path => JSON.parse(readFileSync(path, 'utf8'));
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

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
    (!cfg.organizationId || cfg.owner === `org:${cfg.organizationId}`),
    'Configure the existing Workshop receipt ID and tenant identity');
  const foundry = origin(cfg.foundryUrl, 'Foundry');
  const replica = cfg.replicaUrl === undefined ? foundry : origin(cfg.replicaUrl, 'OMCP replica');
  const omcp = origin(cfg.omcpUrl, 'OMCP gateway');
  requireMatch(omcp !== foundry && omcp !== replica, 'Configure a separate OMCP gateway origin');
  const overlayPath = localPath(cfg.overlayPath, 'Foundry overlay path');
  const overlay = jsonFile(overlayPath);
  requireMatch(overlay.format === 'mdn-solution-overlay-v1' && overlay.customerId === cfg.customerId &&
    (overlay.ontologyId ?? ontologyId) === ontologyId &&
    (overlay.organizationId ?? null) === (cfg.organizationId ?? null),
  'Foundry overlay targets a different tenant or ontology');
  return {
    cfg, foundry, replica, omcp, overlayPath, overlay,
    foundryToken: readToken(cfg.foundryTokenFile),
    omcpToken: readToken(cfg.omcpTokenFile),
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
  return { expected, pkg, packagePath, implementationPath, runtimePath };
}

function readbackApi(config) {
  const { cfg, foundry, replica, omcp, foundryToken, omcpToken } = config;
  async function request(url, label, options) {
    const result = await foundryHttpJson(url, { ...options, timeoutMs: 10_000 });
    requireMatch(result.ok && result.json && typeof result.json === 'object',
      `MDNCompany ${label} read failed (HTTP ${result.status})`);
    return result.json;
  }
  const scoped = cfg.organizationId ? { _ontology: ontologyId, _organization: cfg.organizationId } : { _ontology: ontologyId };
  const service = (name, input = {}, upstream = foundry) => request(
    `${upstream}/ontology/services/${name}`, name,
    { method: 'POST', authToken: foundryToken, body: { ...input, ...scoped } },
  );
  const getInstallation = installationId => service('get_solution_installation', { installationId });
  async function runtime(upstream) {
    const [health, access] = await Promise.all([
      request(`${upstream}/health`, 'runtime health'),
      service('workbench_access', {}, upstream),
    ]);
    requireMatch(health.status === 'ok' && access.ontology === ontologyId && typeof access.version === 'string' &&
      health.ontologyRelease === access.release &&
      (!health.extraSolutionsParity || health.extraSolutionsParity.ok === true),
    'MDNCompany runtime is unhealthy or serves another ontology');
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

async function readBaseline(api, cfg) {
  const [readback, list, views] = await Promise.all([
    api.readRuntime(),
    api.service('list_solution_installations', { solutionId, customerId: cfg.customerId }),
    api.service('installed_solution_views'),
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
    ancestor = installationIdentity(listed.get(parentId) ?? await api.getInstallation(parentId), cfg);
    requireMatch(ancestor.id === parentId && ancestor.state === 'superseded', 'Invalid Workshop receipt lineage');
  }
  const receipt = installationIdentity(await api.getInstallation(current.id), cfg);
  requireMatch(receipt.id === current.id && receipt.state === 'installed' &&
    receipt.ontologyRelease === current.ontologyRelease &&
    views.items.some(view => view.id === receipt.id && view.solution === solutionId &&
      view.version === receipt.solutionVersion && Array.isArray(view.views) && view.views.length > 0),
  'Active Workshop receipt changed or has no visible installed views');
  return {
    ...readback,
    workshop: {
      id: receipt.id,
      version: receipt.solutionVersion,
      release: validateSha256(receipt.ontologyRelease, 'Workshop release'),
      packageDigest: validateSha256(receipt.packageDigest, 'installed package'),
      solutionConfigDigest: validateSha256(receipt.solutionConfigDigest, 'installed solution config'),
      bundleDigest: receipt.bundleDigest,
    },
  };
}

function runForge(config, phase, input) {
  const { PATH, HOME, TMPDIR } = process.env;
  const result = spawnSync(config.runtimeCommand, [phase], {
    input: JSON.stringify(input), encoding: 'utf8', env: { PATH, HOME, TMPDIR },
    timeout: phase === 'apply' || phase === 'restore' ? 240_000 : 15_000,
    maxBuffer: 256 * 1024,
  });
  requireMatch(!result.error && [0, 2].includes(result.status), `Forge runtime command failed during ${phase}`);
  let receipt;
  try {
    receipt = JSON.parse(result.stdout);
  } catch {
    throw new Error(`Forge runtime command returned invalid JSON during ${phase}`);
  }
  requireMatch(receipt?.protocol === protocol && receipt.phase === phase && receipt.target === input.target &&
    receipt.digest === input.digest && isDeepStrictEqual(receipt.identity, input.identity),
  `Forge runtime receipt mismatch during ${phase}`);
  if (result.status === 2 && receipt.status === 'blocked' && /^[A-Z_0-9]{1,80}$/.test(receipt.reason)) {
    if (phase === 'preflight') return receipt;
    throw new Error(`Forge runtime ${phase} blocked: ${receipt.reason}`);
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

async function verifyCandidate(config, api, input, resolved) {
  const state = await readBaseline(api, config.cfg);
  requireMatch(matchesCandidate(state, input.expected, resolved), 'MDNCompany rollout has not converged');
  const runtime = runForge(config, 'verify', input);
  const bundleDigest = validateSha256(state.workshop.bundleDigest, 'activated bundle');
  const gate = await api.service('evaluate_bundle_gate', { bundleDigest });
  requireMatch(gate.passed === true && gate.bundleDigest === bundleDigest && runtime.installationId === state.workshop.id &&
    runtime.bundleDigest === bundleDigest && runtime.implementationDigest === input.expected.implementationDigest,
  'Forge implementation or Foundry activation receipt mismatch');
  return state;
}

export async function runMdnCompanyRollout({ op, target, digest, archivePath, configPath, env = process.env }) {
  requireMatch(['preflight', 'apply', 'verify'].includes(op), 'Invalid MDNCompany rollout operation');
  requireMatch(env.MDN_PRODUCT_KIND === 'solution' && env.MDN_PRODUCT_NAME && env.MDN_PRODUCT_VERSION,
    'Pass the signed release product, kind and version from the Apollo Spoke');
  requireMatch(!env.MDN_EVOLVE_PROVENANCE_JSON, 'MDNCompany Workshop rollout requires a Solution release without Evolve provenance');
  const config = loadTarget(configPath, target, env);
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

    const baseline = await readBaseline(api, cfg);
    const input = { protocol, target, digest, identity, baseline, ...candidate, overlayPath, rollback: env.MDN_ROLLBACK === 'true' };
    if (baseline.resident.release !== baseline.workshop.release || baseline.resident.version !== baseline.workshop.version) {
      const reason = 'Active Foundry release differs from its existing Workshop installation';
      if (op === 'preflight') return { protocol, target, digest, status: 'blocked', reason, baseline };
      throw new Error(reason);
    }
    if (op === 'preflight') {
      const { status, reason } = runForge(config, 'preflight', input);
      return { protocol, target, digest, status, reason, baseline };
    }
    const alreadyActive = matchesCandidate(baseline, candidate.expected, resolved);
    let state;
    if (op === 'verify' || alreadyActive) {
      state = await verifyCandidate(config, api, input, resolved);
    } else {
      const preflight = runForge(config, 'preflight', input);
      requireMatch(preflight.status === 'ready', `Forge runtime preflight blocked: ${preflight.reason}`);
      try {
        const applied = runForge(config, 'apply', input);
        state = await verifyCandidate(config, api, input, resolved);
        requireMatch(applied.installationId === state.workshop.id && applied.bundleDigest === state.workshop.bundleDigest,
          'Forge apply and live activation receipts differ');
      } catch (error) {
        try {
          runForge(config, 'restore', input);
          requireMatch(isDeepStrictEqual(await readBaseline(api, cfg), baseline),
            'Prior installation and live runtime were not restored');
        } catch {
          throw new Error('MDNCompany rollout failed and prior state could not be verified; Forge recovery required', { cause: error });
        }
        throw new Error(`MDNCompany rollout failed; prior state verified: ${error.message}`, { cause: error });
      }
    }
    return {
      protocol, target, digest, status: 'verified',
      installation: { release: state.resident.release, definitionDigest: state.resident.definitionDigest, ...state },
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
