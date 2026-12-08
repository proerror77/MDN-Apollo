#!/usr/bin/env node
// First-class native Foundry Ontology / Solution / Overlay / Function adapter
// (`kind: solution | overlay | function`) for MDN Apollo.
// Drives Foundry's HTTP control plane (`/ontology/services/...`) with preflight checks,
// idempotent apply (`install_solution`, `activate_candidate_bundle`, `apply_component`,
// `publish_ontology`), and live `/health` + `installed_solution_views` / `applied_components`
// readback into Apollo telemetry (`ontologyRelease`, `definitionDigest`, `overlayDigest`,
// `overlayConfigDigest`).
import { randomBytes } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';
import {
  extractTarGzSafe,
  foundryHttpJson,
  joinUrlPath,
  loadFoundryTargetConfig,
  parseFoundryOntologyPackage,
  pollFoundryHealth,
  validateSha256,
} from '../foundry-descriptor.mjs';
import { verifyFileSha256 } from '../launchd/launchd-helper.mjs';

function writeJsonAtomic(filePath, data) {
  mkdirSync(dirname(filePath), { recursive: true });
  const tmpPath = join(dirname(filePath), `.tmp.${process.pid}.${Date.now()}.${randomBytes(4).toString('hex')}`);
  writeFileSync(tmpPath, JSON.stringify(data, null, 2) + '\n', { mode: 0o644 });
  chmodSync(tmpPath, 0o644);
  renameSync(tmpPath, filePath);
}

function readJsonSafe(filePath) {
  if (!filePath || !existsSync(filePath)) return null;
  try {
    return JSON.parse(readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function extractList(payload, keys) {
  if (Array.isArray(payload)) return payload;
  if (!payload || typeof payload !== 'object') return [];
  for (const k of keys) {
    if (Array.isArray(payload[k])) return payload[k];
  }
  return [];
}

async function fetchControlPlaneViews(inst, config) {
  const viewsUrl = joinUrlPath(inst.controlPlaneUrl, config.endpoints.installedSolutionViews);
  const compsUrl = joinUrlPath(inst.controlPlaneUrl, config.endpoints.appliedComponents);
  const authToken = inst.authToken ?? config.authToken;
  const authHeader = config.authHeader;

  const [viewsRes, compsRes] = await Promise.all([
    foundryHttpJson(viewsUrl, { method: 'GET', authToken, authHeader, timeoutMs: config.healthTimeoutMs })
      .catch(err => ({ ok: false, status: 0, error: err.message, json: null })),
    foundryHttpJson(compsUrl, { method: 'GET', authToken, authHeader, timeoutMs: config.healthTimeoutMs })
      .catch(err => ({ ok: false, status: 0, error: err.message, json: null })),
  ]);

  const installedSolutionViews = viewsRes.ok
    ? extractList(viewsRes.json, ['views', 'solutions', 'installedSolutionViews', 'items', 'data'])
    : [];
  const appliedComponents = compsRes.ok
    ? extractList(compsRes.json, ['components', 'appliedComponents', 'items', 'data'])
    : [];

  return {
    viewsAvailable: viewsRes.ok,
    componentsAvailable: compsRes.ok,
    installedSolutionViews,
    appliedComponents,
  };
}

function matchesInstalledState({ pkg, digest, health, views, appliedComponents }) {
  if (!health?.ok) return false;

  if (pkg.kind === 'overlay' || pkg.kind === 'function') {
    const compMatch = appliedComponents.some(c => {
      if (!c || typeof c !== 'object') return false;
      const cDigest = c.archiveDigest ?? c.digest ?? c.overlayDigest ?? c.functionDigest ?? null;
      const cId = c.componentId ?? c.id ?? c.name ?? c.solution ?? null;
      const cVer = c.version ?? c.solutionVersion ?? null;
      if (cDigest && (cDigest === digest || (pkg.overlayDigest && cDigest === pkg.overlayDigest))) {
        return true;
      }
      if (pkg.componentId && cId === pkg.componentId && cVer && cVer === pkg.solutionVersion) {
        return !pkg.overlayDigest || (c.overlayDigest ?? health.overlayDigest) === pkg.overlayDigest;
      }
      return false;
    });
    if (compMatch) return true;
    if (pkg.kind === 'overlay' && health.overlayDigest) {
      if (health.overlayDigest === digest || (pkg.overlayDigest && health.overlayDigest === pkg.overlayDigest)) {
        return !pkg.overlayConfigDigest || health.overlayConfigDigest === pkg.overlayConfigDigest;
      }
    }
    return false;
  }

  // kind === 'solution'
  const viewMatch = views.some(v => {
    if (!v || typeof v !== 'object') return false;
    const vSol = v.solution ?? v.solutionId ?? v.packageId ?? v.name ?? null;
    const vVer = v.solutionVersion ?? v.version ?? null;
    const vDigest = v.archiveDigest ?? v.digest ?? null;
    const vDef = v.definitionDigest ?? null;
    if (vDigest && vDigest === digest) return true;
    if (pkg.definitionDigest && vDef && vDef === pkg.definitionDigest) return true;
    if (vSol === pkg.solution && vVer === pkg.solutionVersion) {
      return !pkg.definitionDigest || !health.definitionDigest || health.definitionDigest === pkg.definitionDigest;
    }
    return false;
  });
  if (viewMatch) {
    if (pkg.definitionDigest && health.definitionDigest && health.definitionDigest !== pkg.definitionDigest) {
      return false;
    }
    if (pkg.ontologyRelease && health.ontologyRelease && health.ontologyRelease !== pkg.ontologyRelease) {
      return false;
    }
    return true;
  }
  if (pkg.definitionDigest && health.definitionDigest === pkg.definitionDigest) {
    if (!pkg.ontologyRelease || health.ontologyRelease === pkg.ontologyRelease) {
      return true;
    }
  }
  return false;
}

function selectTargetInstances(config, { targetInstance = null, env = process.env } = {}) {
  const filterName = targetInstance || env.MDN_FOUNDRY_INSTANCE || null;
  const withControlPlane = config.instances.filter(i => Boolean(i.controlPlaneUrl));
  if (filterName) {
    const matched = withControlPlane.filter(i => i.name === filterName);
    if (matched.length === 0) {
      throw new Error(`No configured Foundry instance named "${filterName}" with a controlPlaneUrl`);
    }
    return matched;
  }
  if (withControlPlane.length === 0) {
    throw new Error('No Foundry instance with controlPlaneUrl configured (set MDN_FOUNDRY_URL or MDN_FOUNDRY_CONFIG)');
  }
  return withControlPlane;
}

async function applyToInstance(inst, pkg, digest, migrationMode, config) {
  const authToken = inst.authToken ?? config.authToken;
  const authHeader = config.authHeader;
  const healthUrl = inst.healthUrl || joinUrlPath(inst.controlPlaneUrl, config.endpoints.health);

  // 1. Preflight health check
  const preHealth = await pollFoundryHealth(healthUrl, {
    authToken,
    authHeader,
    timeoutMs: Math.min(config.healthTimeoutMs, 10_000),
    pollIntervalMs: config.healthPollIntervalMs,
  });
  const preViews = await fetchControlPlaneViews(inst, config);

  // 2. Idempotency check
  if (
    matchesInstalledState({
      pkg,
      digest,
      health: preHealth,
      views: preViews.installedSolutionViews,
      appliedComponents: preViews.appliedComponents,
    })
  ) {
    return {
      instance: inst.name,
      idempotent: true,
      operation: pkg.operation,
      health: preHealth,
      installedSolutionViews: preViews.installedSolutionViews,
      appliedComponents: preViews.appliedComponents,
    };
  }

  // 3. Execute Foundry HTTP control-plane operation
  const idempotencyHeaders = { 'idempotency-key': digest };
  let applyResponse;
  if (pkg.operation === 'activate_candidate_bundle') {
    if (pkg.bundleId && pkg.raw?.skipGateEvaluation !== true) {
      const gateUrl = joinUrlPath(inst.controlPlaneUrl, config.endpoints.evaluateBundleGate);
      const gateRes = await foundryHttpJson(gateUrl, {
        method: 'POST',
        authToken,
        authHeader,
        headers: idempotencyHeaders,
        timeoutMs: config.healthTimeoutMs,
        body: {
          bundleId: pkg.bundleId,
          archiveDigest: digest,
          solution: pkg.solution,
          solutionVersion: pkg.solutionVersion,
          definitionDigest: pkg.definitionDigest,
        },
      });
      if (!gateRes.ok && gateRes.status !== 404 && gateRes.status !== 405) {
        throw new Error(`Foundry evaluate_bundle_gate failed on ${inst.name} (HTTP ${gateRes.status}): ${gateRes.text.slice(0, 300)}`);
      }
      if (gateRes.ok && gateRes.json && (gateRes.json.allowed === false || gateRes.json.passed === false)) {
        throw new Error(`Foundry bundle gate rejected ${pkg.bundleId} on ${inst.name}: ${gateRes.json.reason ?? 'gate_denied'}`);
      }
    }
    const actUrl = joinUrlPath(inst.controlPlaneUrl, config.endpoints.activateCandidateBundle);
    applyResponse = await foundryHttpJson(actUrl, {
      method: 'POST',
      authToken,
      authHeader,
      headers: idempotencyHeaders,
      timeoutMs: config.healthTimeoutMs,
      body: {
        bundleId: pkg.bundleId,
        solution: pkg.solution,
        solutionVersion: pkg.solutionVersion,
        archiveDigest: digest,
        definitionDigest: pkg.definitionDigest,
        ontologyRelease: pkg.ontologyRelease,
        migrationMode,
        payload: pkg.payload,
      },
    });
  } else if (pkg.operation === 'apply_component') {
    const compUrl = joinUrlPath(inst.controlPlaneUrl, config.endpoints.applyComponent);
    applyResponse = await foundryHttpJson(compUrl, {
      method: 'POST',
      authToken,
      authHeader,
      headers: idempotencyHeaders,
      timeoutMs: config.healthTimeoutMs,
      body: {
        kind: pkg.kind,
        componentId: pkg.componentId ?? pkg.solution,
        solution: pkg.solution,
        solutionVersion: pkg.solutionVersion,
        archiveDigest: digest,
        overlayDigest: pkg.overlayDigest ?? (pkg.kind === 'overlay' ? digest : null),
        overlayConfigDigest: pkg.overlayConfigDigest,
        migrationMode,
        payload: pkg.payload,
      },
    });
  } else if (pkg.operation === 'publish_ontology') {
    const pubUrl = joinUrlPath(inst.controlPlaneUrl, config.endpoints.publishOntology);
    applyResponse = await foundryHttpJson(pubUrl, {
      method: 'POST',
      authToken,
      authHeader,
      headers: idempotencyHeaders,
      timeoutMs: config.healthTimeoutMs,
      body: {
        solution: pkg.solution,
        solutionVersion: pkg.solutionVersion,
        archiveDigest: digest,
        definitionDigest: pkg.definitionDigest,
        ontologyRelease: pkg.ontologyRelease,
        migrationMode,
        payload: pkg.payload,
      },
    });
  } else {
    const installUrl = joinUrlPath(inst.controlPlaneUrl, config.endpoints.installSolution);
    applyResponse = await foundryHttpJson(installUrl, {
      method: 'POST',
      authToken,
      authHeader,
      headers: idempotencyHeaders,
      timeoutMs: config.healthTimeoutMs,
      body: {
        solution: pkg.solution,
        solutionVersion: pkg.solutionVersion,
        archiveDigest: digest,
        definitionDigest: pkg.definitionDigest,
        ontologyRelease: pkg.ontologyRelease,
        migrationMode,
        payload: pkg.payload,
      },
    });
  }

  if (!applyResponse.ok) {
    throw new Error(
      `Foundry ${pkg.operation} failed on ${inst.name} (HTTP ${applyResponse.status}): ${applyResponse.text.slice(0, 300)}`,
    );
  }
  if (applyResponse.json && applyResponse.json.ok === false) {
    throw new Error(
      `Foundry ${pkg.operation} rejected on ${inst.name}: ${applyResponse.json.error ?? applyResponse.json.reason ?? 'rejected'}`,
    );
  }

  // 4. Live post-apply readback: /health + installed_solution_views + applied_components
  const postHealth = await pollFoundryHealth(healthUrl, {
    authToken,
    authHeader,
    timeoutMs: config.healthTimeoutMs,
    pollIntervalMs: config.healthPollIntervalMs,
    expectedDefinitionDigest: pkg.definitionDigest,
    expectedOntologyRelease: pkg.ontologyRelease,
  });
  const postViews = await fetchControlPlaneViews(inst, config);

  const hasLiveCheckData =
    postViews.viewsAvailable ||
    postViews.componentsAvailable ||
    Boolean(pkg.definitionDigest || pkg.overlayDigest || pkg.ontologyRelease);

  if (
    hasLiveCheckData &&
    !matchesInstalledState({
      pkg,
      digest,
      health: postHealth,
      views: postViews.installedSolutionViews,
      appliedComponents: postViews.appliedComponents,
    })
  ) {
    throw new Error(
      `Post-apply live readback on ${inst.name} did not confirm ${pkg.kind} ${pkg.solution}@${pkg.solutionVersion} (${digest.slice(0, 12)})`,
    );
  }

  return {
    instance: inst.name,
    idempotent: false,
    operation: pkg.operation,
    applyResult: applyResponse.json ?? null,
    health: postHealth,
    installedSolutionViews: postViews.installedSolutionViews,
    appliedComponents: postViews.appliedComponents,
  };
}

function buildOntologyReceipt({
  target,
  digest,
  productKind,
  pkg,
  migrationMode,
  instanceResults,
  previousState,
}) {
  const primary = Object.values(instanceResults)[0] ?? null;
  const liveHealth = primary?.health ?? null;
  const liveViews = primary?.installedSolutionViews ?? [];
  const liveApplied = primary?.appliedComponents ?? [];

  const matchedOverlayComp = liveApplied.find(c => c && (c.kind === 'overlay' || c.overlayDigest));
  const matchedFuncComp = liveApplied.find(c => c && (c.kind === 'function' || c.functionDigest));

  const liveOntologyRelease = liveHealth?.ontologyRelease
    ?? liveViews[0]?.ontologyRelease
    ?? liveViews[0]?.release
    ?? pkg?.ontologyRelease
    ?? previousState?.release
    ?? null;
  const liveDefinitionDigest = liveHealth?.definitionDigest
    ?? liveViews[0]?.definitionDigest
    ?? pkg?.definitionDigest
    ?? previousState?.projection
    ?? null;
  const liveImplementationDigest = liveHealth?.implementationDigest
    ?? previousState?.implementationDigest
    ?? null;
  const liveFoundryVersion = liveHealth?.foundryVersion
    ?? previousState?.foundryVersion
    ?? previousState?.foundry?.version
    ?? null;
  const liveOverlayDigest = liveHealth?.overlayDigest
    ?? matchedOverlayComp?.overlayDigest
    ?? matchedOverlayComp?.archiveDigest
    ?? (productKind === 'overlay' ? (pkg?.overlayDigest ?? digest) : previousState?.overlayDigest ?? null);
  const liveOverlayConfigDigest = liveHealth?.overlayConfigDigest
    ?? matchedOverlayComp?.overlayConfigDigest
    ?? pkg?.overlayConfigDigest
    ?? previousState?.overlayConfigDigest
    ?? null;
  const liveFunctionDigest = matchedFuncComp?.functionDigest
    ?? matchedFuncComp?.archiveDigest
    ?? (productKind === 'function' ? digest : previousState?.functionDigest ?? null);

  const components = {
    ...(previousState?.components && typeof previousState.components === 'object' ? previousState.components : {}),
  };
  if (liveFoundryVersion) {
    components['mdn-foundry'] = {
      ...(components['mdn-foundry'] ?? {}),
      kind: 'engine',
      version: liveFoundryVersion,
      ...(liveImplementationDigest ? { implementationDigest: liveImplementationDigest } : {}),
    };
  }
  if (pkg) {
    components[pkg.solution] = {
      kind: pkg.kind,
      version: pkg.solutionVersion,
      archiveDigest: digest,
      ...(liveDefinitionDigest ? { definitionDigest: liveDefinitionDigest } : {}),
      ...(pkg.kind === 'overlay' && liveOverlayDigest ? { overlayDigest: liveOverlayDigest } : {}),
      ...(pkg.kind === 'overlay' && liveOverlayConfigDigest ? { overlayConfigDigest: liveOverlayConfigDigest } : {}),
    };
  }
  for (const c of liveApplied) {
    if (!c || typeof c !== 'object') continue;
    const key = c.componentId ?? c.solution ?? c.name ?? c.id;
    if (!key) continue;
    components[key] = {
      ...(components[key] ?? {}),
      kind: c.kind ?? components[key]?.kind ?? 'overlay',
      version: c.version ?? c.solutionVersion ?? components[key]?.version ?? '0.0.0',
      ...(c.archiveDigest ?? c.digest ? { archiveDigest: c.archiveDigest ?? c.digest } : {}),
      ...(c.overlayDigest ? { overlayDigest: c.overlayDigest } : {}),
      ...(c.overlayConfigDigest ? { overlayConfigDigest: c.overlayConfigDigest } : {}),
    };
  }

  const isMainSolution = productKind === 'solution';
  const installation = {
    ...(previousState && typeof previousState === 'object' ? previousState : {}),
    instance: target,
    storage: 'foundry',
    solution: isMainSolution ? (pkg?.solution ?? previousState?.solution ?? target) : (previousState?.solution ?? pkg?.solution ?? target),
    solutionVersion: isMainSolution
      ? (pkg?.solutionVersion ?? previousState?.solutionVersion ?? '0.0.0')
      : (previousState?.solutionVersion ?? pkg?.solutionVersion ?? '0.0.0'),
    digest: isMainSolution ? digest : (previousState?.digest ?? digest),
    release: liveOntologyRelease,
    ontologyRelease: liveOntologyRelease,
    projection: liveDefinitionDigest,
    definitionDigest: liveDefinitionDigest,
    bindings: liveImplementationDigest ?? previousState?.bindings ?? null,
    ...(liveImplementationDigest ? { implementationDigest: liveImplementationDigest } : {}),
    runtime: 'foundry-http',
    ...(liveFoundryVersion
      ? {
        foundryVersion: liveFoundryVersion,
        foundry: {
          ...(previousState?.foundry ?? {}),
          version: liveFoundryVersion,
          ...(liveImplementationDigest ? { implementationDigest: liveImplementationDigest } : {}),
        },
      }
      : {}),
    ...(liveOverlayDigest ? { overlayDigest: liveOverlayDigest } : {}),
    ...(liveOverlayConfigDigest ? { overlayConfigDigest: liveOverlayConfigDigest } : {}),
    ...(liveFunctionDigest ? { functionDigest: liveFunctionDigest } : {}),
    migrationMode,
    installedSolutionViews: liveViews,
    appliedComponents: liveApplied,
    instances: instanceResults,
    components,
    health: {
      status: 'healthy',
      lastVerifiedAt: new Date().toISOString(),
    },
    blockedReason: null,
  };

  return {
    target,
    digest,
    installation,
  };
}

/**
 * Main programmatic entrypoint for Foundry Ontology / Solution / Overlay / Function rollout (`apply` | `verify`).
 */
export async function runFoundryOntologyRollout({
  op,
  target,
  digest,
  archivePath = null,
  migrationMode = 'online',
  productKind = 'solution',
  configPath = null,
  env = process.env,
}) {
  if (op !== 'apply' && op !== 'verify') {
    throw new Error(`Unsupported operation "${op}" (expected apply or verify)`);
  }
  const cleanDigest = validateSha256(digest, 'archiveDigest');
  if (!['solution', 'overlay', 'function'].includes(productKind)) {
    throw new Error(`Unsupported productKind for Foundry ontology adapter: ${productKind}`);
  }

  const config = loadFoundryTargetConfig({ configPath, target, env });
  if (config.target && target && config.target !== target) {
    throw new Error(`Target mismatch: config targets "${config.target}", got "${target}"`);
  }
  const effectiveTarget = target || config.target || 'mdn-foundry';
  const stateFile = join(config.stateDir, 'installation.json');
  const previousState = readJsonSafe(stateFile);

  let pkg = null;
  let tempExtractDir = null;
  try {
    if (archivePath) {
      if (!existsSync(archivePath)) {
        throw new Error(`Foundry ontology package not found: ${archivePath}`);
      }
      const st = lstatSync(archivePath);
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing symlink as Foundry ontology package: ${archivePath}`);
      }
      if (st.isFile()) {
        await verifyFileSha256(archivePath, cleanDigest);
        tempExtractDir = join(tmpdir(), `apollo-foundry-ont-${process.pid}-${Date.now()}-${randomBytes(4).toString('hex')}`);
        extractTarGzSafe(archivePath, tempExtractDir);
        pkg = parseFoundryOntologyPackage(tempExtractDir, { defaultKind: productKind });
      } else if (st.isDirectory()) {
        pkg = parseFoundryOntologyPackage(archivePath, { defaultKind: productKind });
      }
    }

    if (op === 'apply' && !pkg) {
      throw new Error('Foundry ontology apply requires an archive path or package directory');
    }

    const instances = selectTargetInstances(config, {
      targetInstance: pkg?.targetInstance ?? null,
      env,
    });

    const instanceResults = {};
    if (op === 'apply') {
      for (const inst of instances) {
        instanceResults[inst.name] = await applyToInstance(inst, pkg, cleanDigest, migrationMode, config);
      }
    } else {
      for (const inst of instances) {
        const authToken = inst.authToken ?? config.authToken;
        const authHeader = config.authHeader;
        const healthUrl = inst.healthUrl || joinUrlPath(inst.controlPlaneUrl, config.endpoints.health);
        const liveHealth = await pollFoundryHealth(healthUrl, {
          authToken,
          authHeader,
          timeoutMs: config.healthTimeoutMs,
          pollIntervalMs: config.healthPollIntervalMs,
          expectedDefinitionDigest: pkg?.definitionDigest ?? null,
          expectedOntologyRelease: pkg?.ontologyRelease ?? null,
        });
        const liveViews = await fetchControlPlaneViews(inst, config);

        // Verify requested digest is reflected in live views/components/health when verifying
        const knownComps = Object.values(previousState?.components ?? {});
        const matchedLive =
          (pkg && matchesInstalledState({
            pkg,
            digest: cleanDigest,
            health: liveHealth,
            views: liveViews.installedSolutionViews,
            appliedComponents: liveViews.appliedComponents,
          })) ||
          liveHealth.overlayDigest === cleanDigest ||
          liveHealth.definitionDigest === cleanDigest ||
          liveViews.installedSolutionViews.some(v => v && (v.archiveDigest === cleanDigest || v.digest === cleanDigest)) ||
          liveViews.appliedComponents.some(c => c && (c.archiveDigest === cleanDigest || c.digest === cleanDigest || c.overlayDigest === cleanDigest || c.functionDigest === cleanDigest)) ||
          (previousState?.digest === cleanDigest && liveHealth.ok) ||
          (knownComps.some(c => c && c.archiveDigest === cleanDigest) && liveHealth.ok);

        if (!matchedLive) {
          throw new Error(
            `Live Foundry instance ${inst.name} does not reflect expected ${productKind} digest ${cleanDigest}`,
          );
        }

        instanceResults[inst.name] = {
          instance: inst.name,
          health: liveHealth,
          installedSolutionViews: liveViews.installedSolutionViews,
          appliedComponents: liveViews.appliedComponents,
        };
      }
    }

    const receipt = buildOntologyReceipt({
      target: effectiveTarget,
      digest: cleanDigest,
      productKind: pkg?.kind ?? productKind,
      pkg,
      migrationMode,
      instanceResults,
      previousState,
    });
    mkdirSync(config.stateDir, { recursive: true });
    writeJsonAtomic(stateFile, receipt.installation);
    return receipt;
  } finally {
    if (tempExtractDir) {
      rmSync(tempExtractDir, { recursive: true, force: true });
    }
  }
}

async function runCli() {
  const args = process.argv.slice(2);
  let configPath = null;
  const positional = [];
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--config' && args[i + 1]) {
      configPath = args[++i];
    } else if (args[i].startsWith('--config=')) {
      configPath = args[i].slice('--config='.length);
    } else {
      positional.push(args[i]);
    }
  }
  const [op, target, digest, arg4, arg5, arg6] = positional;
  if (!op || !target || !digest) {
    throw new Error('Usage: mdn-ontology-rollout.mjs <apply|verify> <target> <archive-sha256> [archive-path] [migration-mode] [product-kind] [--config path]');
  }
  let archivePath = null;
  let migrationMode = process.env.MDN_MIGRATION_MODE || 'online';
  let productKind = process.env.MDN_PRODUCT_KIND || 'solution';
  if (arg4 === 'online' || arg4 === 'maintenance') {
    migrationMode = arg4;
    if (arg5) productKind = arg5;
  } else if (arg4) {
    archivePath = arg4;
    if (arg5 === 'online' || arg5 === 'maintenance') {
      migrationMode = arg5;
      if (arg6) productKind = arg6;
    } else if (arg5) {
      productKind = arg5;
    }
  }

  const receipt = await runFoundryOntologyRollout({
    op,
    target,
    digest,
    archivePath,
    migrationMode,
    productKind,
    configPath,
    env: process.env,
  });
  process.stdout.write(JSON.stringify(receipt) + '\n');
}

const isDirectEntry = Boolean(
  process.argv[1] &&
  import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href,
);
if (isDirectEntry) {
  runCli().catch(err => {
    process.stderr.write(`${err.message}\n`);
    process.exit(1);
  });
}
