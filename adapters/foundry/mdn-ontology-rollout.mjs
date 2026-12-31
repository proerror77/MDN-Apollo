#!/usr/bin/env node
// First-class native Foundry Ontology / Solution / Overlay / Function adapter
// (`kind: solution | overlay | function`) for MDN Apollo.
// Drives Foundry's POST HTTP control plane (`/ontology/services/:operation`) with preflight checks,
// idempotent apply (`install_solution_package`, `prepare_solution_upgrade`, `activate_solution_upgrade`,
// `evaluate_bundle_gate`, `apply_component`), and live `/health` + `installed_solution_views` /
// `list_applied_components` readback into Apollo telemetry (`ontologyRelease`, `definitionDigest`,
// `overlayDigest`, `overlayConfigDigest`, `active_candidate_digest`).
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
import { resolveSafeRelativePath } from '../agents-descriptor.mjs';
import {
  extractFoundryEvolveProvenance,
  extractFoundryHealthFields,
  extractTarGzSafe,
  foundryHttpJson,
  joinUrlPath,
  loadFoundryTargetConfig,
  parseFoundryOntologyPackage,
  pollFoundryHealth,
  validateFoundryEvolveProvenance,
  validateSha256,
} from '../foundry-descriptor.mjs';
import { verifyFileSha256 } from '../launchd/launchd-helper.mjs';

const SHA256_REGEX = /^[a-f0-9]{64}$/;

function isPlainObject(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function resolveEnvEvolveProvenance(env = process.env) {
  if (!env || typeof env !== 'object') return null;
  if (typeof env.MDN_EVOLVE_PROVENANCE_JSON === 'string' && env.MDN_EVOLVE_PROVENANCE_JSON.trim()) {
    return validateFoundryEvolveProvenance(JSON.parse(env.MDN_EVOLVE_PROVENANCE_JSON));
  }
  if (env.MDN_EVOLVE_CANDIDATE_DIGEST) {
    return validateFoundryEvolveProvenance({
      candidate_digest: env.MDN_EVOLVE_CANDIDATE_DIGEST,
      proposal_id: env.MDN_EVOLVE_PROPOSAL_ID,
      eval_run_id: env.MDN_EVOLVE_EVAL_RUN_ID,
      delivery_mode: env.MDN_EVOLVE_DELIVERY_MODE || 'artifact_backed',
    });
  }
  return null;
}

function extractItemEvolveReadback(item) {
  if (!isPlainObject(item)) return { active_candidate_digest: null, active_proposal_id: null, active_eval_run_id: null };
  const prov = isPlainObject(item.evolve_provenance)
    ? item.evolve_provenance
    : (isPlainObject(item.evolveProvenance) ? item.evolveProvenance : null);
  return {
    active_candidate_digest:
      item.active_candidate_digest ??
      item.activeCandidateDigest ??
      prov?.candidate_digest ??
      prov?.candidateDigest ??
      item.candidate_digest ??
      item.candidateDigest ??
      item.bundleDigest ??
      null,
    active_proposal_id:
      item.active_proposal_id ??
      item.activeProposalId ??
      prov?.proposal_id ??
      prov?.proposalId ??
      item.proposal_id ??
      item.proposalId ??
      null,
    active_eval_run_id:
      item.active_eval_run_id ??
      item.activeEvalRunId ??
      prov?.eval_run_id ??
      prov?.evalRunId ??
      item.eval_run_id ??
      item.evalRunId ??
      null,
  };
}

function mergeAppliedComponents(appliedComponents = [], healthAppliedComponents = null) {
  if (Array.isArray(appliedComponents) && appliedComponents.length > 0) return appliedComponents;
  if (Array.isArray(healthAppliedComponents) && healthAppliedComponents.length > 0) return healthAppliedComponents;
  return [];
}

function extractLiveEvolveReadback({ health, views = [], appliedComponents = [], pkg = null, productKind = 'solution' }) {
  const fromHealth = {
    active_candidate_digest: health?.activeCandidateDigest ?? null,
    active_proposal_id: health?.activeProposalId ?? null,
    active_eval_run_id: health?.activeEvalRunId ?? null,
  };
  const effectiveApplied = mergeAppliedComponents(appliedComponents, health?.appliedComponents);
  let matchedItem = null;
  if (productKind === 'overlay' || productKind === 'function') {
    matchedItem = effectiveApplied.find(c =>
      isPlainObject(c) && (
        (pkg?.componentId && (
          c.componentId === pkg.componentId ||
          c.product === pkg.componentId ||
          c.id === pkg.componentId ||
          c.solution === pkg.componentId
        )) ||
        c.kind === productKind
      ),
    ) ?? effectiveApplied[0] ?? null;
  } else {
    matchedItem = views.find(v =>
      isPlainObject(v) && (
        (pkg?.solution && (v.solution === pkg.solution || v.solutionId === pkg.solution || v.name === pkg.solution))
      ),
    ) ?? views[0] ?? null;
  }
  const fromItem = extractItemEvolveReadback(matchedItem);
  return {
    active_candidate_digest: fromHealth.active_candidate_digest ?? fromItem.active_candidate_digest ?? null,
    active_proposal_id: fromHealth.active_proposal_id ?? fromItem.active_proposal_id ?? null,
    active_eval_run_id: fromHealth.active_eval_run_id ?? fromItem.active_eval_run_id ?? null,
  };
}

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
  const compsEndpoint = config.endpoints.listAppliedComponents ?? config.endpoints.appliedComponents;
  const compsUrl = joinUrlPath(inst.controlPlaneUrl, compsEndpoint);
  const authToken = inst.authToken ?? config.authToken;
  const authHeader = config.authHeader;

  // Foundry mounts ALL `/ontology/services/:operation` routes strictly as POST with JSON body.
  const [viewsRes, compsRes] = await Promise.all([
    foundryHttpJson(viewsUrl, { method: 'POST', body: {}, authToken, authHeader, timeoutMs: config.healthTimeoutMs })
      .catch(err => ({ ok: false, status: 0, error: err.message, json: null })),
    foundryHttpJson(compsUrl, { method: 'POST', body: {}, authToken, authHeader, timeoutMs: config.healthTimeoutMs })
      .catch(err => ({ ok: false, status: 0, error: err.message, json: null })),
  ]);

  const installedSolutionViews = viewsRes.ok
    ? extractList(viewsRes.json, ['items', 'views', 'solutions', 'installedSolutionViews', 'data'])
    : [];
  const appliedComponents = compsRes.ok
    ? extractList(compsRes.json, ['items', 'components', 'appliedComponents', 'data'])
    : [];

  return {
    viewsAvailable: viewsRes.ok,
    componentsAvailable: compsRes.ok,
    installedSolutionViews,
    appliedComponents,
  };
}

function matchesInstalledState({
  pkg,
  digest,
  health,
  views,
  appliedComponents,
  evolveProvenance = null,
  requireLiveCandidateDigest = false,
}) {
  if (!health?.ok) return false;

  if (evolveProvenance) {
    const liveProv = extractLiveEvolveReadback({
      health,
      views,
      appliedComponents,
      pkg,
      productKind: pkg.kind,
    });
    if (requireLiveCandidateDigest && liveProv.active_candidate_digest !== evolveProvenance.candidate_digest) {
      return false;
    }
    if (liveProv.active_candidate_digest && liveProv.active_candidate_digest !== evolveProvenance.candidate_digest) {
      return false;
    }
    if (liveProv.active_proposal_id && liveProv.active_proposal_id !== evolveProvenance.proposal_id) {
      return false;
    }
    if (liveProv.active_eval_run_id && liveProv.active_eval_run_id !== evolveProvenance.eval_run_id) {
      return false;
    }
  }

  const effectiveApplied = mergeAppliedComponents(appliedComponents, health?.appliedComponents);
  if (pkg.kind === 'overlay' || pkg.kind === 'function') {
    const compMatch = effectiveApplied.some(c => {
      if (!c || typeof c !== 'object') return false;
      const cDigest = c.archiveDigest ?? c.digest ?? c.overlayDigest ?? c.functionDigest ?? c.packageDigest ?? null;
      const cId = c.product ?? c.componentId ?? c.id ?? c.name ?? c.solution ?? null;
      const cVer = c.version ?? c.solutionVersion ?? null;
      if (cDigest && (cDigest === digest || (pkg.overlayDigest && cDigest === pkg.overlayDigest))) {
        return true;
      }
      if (pkg.componentId && cId === pkg.componentId && cVer && cVer === pkg.solutionVersion) {
        return !pkg.overlayDigest || (c.overlayDigest ?? c.packageDigest ?? health.overlayDigest) === pkg.overlayDigest;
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
    const vBundle = v.bundleDigest ?? null;
    const vDef = v.definitionDigest ?? null;
    if (vDigest && vDigest === digest) return true;
    if (pkg.bundleDigest && vBundle && vBundle === pkg.bundleDigest) return true;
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

async function applyToInstance(inst, pkg, digest, migrationMode, config, evolveProvenance = null, { isRollback = false } = {}) {
  const authToken = inst.authToken ?? config.authToken;
  const authHeader = config.authHeader;
  const healthUrl = inst.healthUrl || joinUrlPath(inst.controlPlaneUrl, config.endpoints.health);

  // 1. Preflight health check (during rollback, an unhealthy currently-active release MUST NOT block restoring the prior release)
  let preHealth = null;
  let preViews = null;
  if (isRollback) {
    try {
      const quickRes = await foundryHttpJson(healthUrl, {
        authToken,
        authHeader,
        timeoutMs: Math.min(config.healthTimeoutMs, 2_000),
      });
      if (quickRes.ok) {
        const parsed = extractFoundryHealthFields(quickRes.json);
        if (parsed.ok) {
          preHealth = parsed;
          preViews = await fetchControlPlaneViews(inst, config);
        }
      }
    } catch {
      // Best-effort preflight during rollback; post-rollback health check in step 4 remains fail-closed.
    }
  } else {
    preHealth = await pollFoundryHealth(healthUrl, {
      authToken,
      authHeader,
      timeoutMs: Math.min(config.healthTimeoutMs, 10_000),
      pollIntervalMs: config.healthPollIntervalMs,
    });
    preViews = await fetchControlPlaneViews(inst, config);
  }

  // 2. Idempotency check
  if (
    preHealth &&
    preViews &&
    matchesInstalledState({
      pkg,
      digest,
      health: preHealth,
      views: preViews.installedSolutionViews,
      appliedComponents: preViews.appliedComponents,
      evolveProvenance,
      requireLiveCandidateDigest: Boolean(evolveProvenance),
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

  // 3. Execute Foundry POST /ontology/services/:operation with real Foundry request schemas
  const idempotencyHeaders = {
    'idempotency-key': digest,
    'x-apollo-archive-digest': digest,
    ...(evolveProvenance
      ? {
        'x-apollo-evolve-candidate-digest': evolveProvenance.candidate_digest,
        'x-apollo-evolve-proposal-id': evolveProvenance.proposal_id,
        'x-apollo-evolve-eval-run-id': evolveProvenance.eval_run_id,
        'x-apollo-evolve-delivery-mode': evolveProvenance.delivery_mode,
        'x-apollo-evolve-provenance': JSON.stringify(evolveProvenance),
      }
      : {}),
  };
  const buildSolutionPackageBody = ({ includeEvaluationGuard = false } = {}) => {
    const basePkg = pkg.solutionPackage ?? pkg.payload ?? {};
    // Never inject unknown keys into a real sealed `mdn-solution-package-v1` (strict Zod schema on Foundry);
    // carry evolve_provenance in HTTP headers for strict Foundry packages, and also inside non-strict descriptors.
    const isStrictFoundryPkg = basePkg?.format === 'mdn-solution-package-v1';
    const pkgPayload = isStrictFoundryPkg
      ? basePkg
      : {
        ...basePkg,
        ...(evolveProvenance
          ? {
            evolve_provenance: evolveProvenance,
            candidate_digest: evolveProvenance.candidate_digest,
            proposal_id: evolveProvenance.proposal_id,
            eval_run_id: evolveProvenance.eval_run_id,
          }
          : {}),
      };
    const guardPayload = includeEvaluationGuard && pkg.evaluationGuard
      ? {
        evaluationPlanDigest: pkg.evaluationGuard.evaluationPlanDigest,
        evaluationPolicyDigest: pkg.evaluationGuard.evaluationPolicyDigest,
        evaluationSuites: pkg.evaluationGuard.evaluationSuites,
      }
      : {};
    return {
      package: pkgPayload,
      overlay: pkg.solutionOverlay ?? {},
      ...guardPayload,
    };
  };
  let applyResponse;
  let prepareResult = null;
  let gateResult = null;

  if (
    pkg.operation === 'prepare_solution_upgrade' ||
    pkg.operation === 'activate_solution_upgrade' ||
    pkg.operation === 'upgrade_solution_package'
  ) {
    let installationId = pkg.installationId ?? null;
    let bundleDigest = pkg.bundleDigest ?? pkg.candidateDigest ?? null;
    const isGuardedUpgrade = pkg.upgradeMode === 'guarded';
    const shouldPrepare =
      pkg.operation === 'prepare_solution_upgrade' ||
      pkg.operation === 'upgrade_solution_package' ||
      (!installationId && pkg.solutionPackage && pkg.solutionOverlay);
    const shouldActivate =
      pkg.operation === 'activate_solution_upgrade' ||
      pkg.operation === 'upgrade_solution_package' ||
      pkg.raw?.autoActivate === true;

    if (shouldPrepare && isGuardedUpgrade && !pkg.evaluationGuard) {
      throw new Error(
        `Foundry guarded upgrade on ${inst.name} requires evaluationPlanDigest, evaluationPolicyDigest, and evaluationSuites in prepare_solution_upgrade`,
      );
    }
    if (shouldActivate && isGuardedUpgrade && (!pkg.evaluationEvidenceIds || pkg.evaluationEvidenceIds.length === 0)) {
      throw new Error(
        `Foundry guarded upgrade activation on ${inst.name} requires evaluationEvidenceIds`,
      );
    }
    if (shouldActivate && !isGuardedUpgrade && pkg.evaluationEvidenceIds && pkg.evaluationEvidenceIds.length > 0) {
      throw new Error(
        `Foundry standard upgrade activation on ${inst.name} cannot submit evaluationEvidenceIds without a guarded evaluation plan`,
      );
    }

    if (shouldPrepare) {
      const prepUrl = joinUrlPath(inst.controlPlaneUrl, config.endpoints.prepareSolutionUpgrade);
      const prepBody = buildSolutionPackageBody({ includeEvaluationGuard: true });
      const prepRes = await foundryHttpJson(prepUrl, {
        method: 'POST',
        authToken,
        authHeader,
        headers: idempotencyHeaders,
        timeoutMs: config.healthTimeoutMs,
        body: prepBody,
      });
      if (!prepRes.ok) {
        throw new Error(
          `Foundry prepare_solution_upgrade failed on ${inst.name} (HTTP ${prepRes.status}): ${prepRes.text.slice(0, 300)}`,
        );
      }
      if (prepRes.json && prepRes.json.ok === false) {
        throw new Error(
          `Foundry prepare_solution_upgrade rejected on ${inst.name}: ${prepRes.json.error ?? prepRes.json.reason ?? 'rejected'}`,
        );
      }
      prepareResult = prepRes.json ?? null;
      installationId = prepRes.json?.installation?.id ?? prepRes.json?.installationId ?? installationId;
      bundleDigest = prepRes.json?.bundleDigest ?? bundleDigest;
      applyResponse = prepRes;
    }

    let gateEffectivePolicyDigest = pkg.expectedEffectivePolicyDigest ?? null;
    if (bundleDigest && pkg.raw?.skipGateEvaluation !== true) {
      const gateUrl = joinUrlPath(inst.controlPlaneUrl, config.endpoints.evaluateBundleGate);
      const gateBody = {
        bundleDigest,
        ...(pkg.requiredPolicies ? { requiredPolicies: pkg.requiredPolicies } : {}),
      };
      const gateRes = await foundryHttpJson(gateUrl, {
        method: 'POST',
        authToken,
        authHeader,
        headers: idempotencyHeaders,
        timeoutMs: config.healthTimeoutMs,
        body: gateBody,
      });
      // Fail closed on ALL non-2xx statuses (including 404/405 — never silently bypass gate!).
      if (!gateRes.ok) {
        throw new Error(
          `Foundry evaluate_bundle_gate failed on ${inst.name} (HTTP ${gateRes.status}): ${gateRes.text.slice(0, 300)}`,
        );
      }
      if (
        !gateRes.json ||
        gateRes.json.allowed === false ||
        gateRes.json.passed === false ||
        (gateRes.json.passed !== true && gateRes.json.allowed !== true)
      ) {
        throw new Error(
          `Foundry bundle gate rejected ${bundleDigest} on ${inst.name}: ${gateRes.json?.reason ?? 'gate_denied'}`,
        );
      }
      if (gateRes.json.evolve_provenance !== undefined && gateRes.json.evolve_provenance !== null) {
        validateFoundryEvolveProvenance(gateRes.json.evolve_provenance);
      }
      if (typeof gateRes.json.effectivePolicyDigest === 'string' && SHA256_REGEX.test(gateRes.json.effectivePolicyDigest)) {
        if (pkg.expectedEffectivePolicyDigest && gateRes.json.effectivePolicyDigest !== pkg.expectedEffectivePolicyDigest) {
          throw new Error(
            `Foundry gate effectivePolicyDigest mismatch on ${inst.name}: expected ${pkg.expectedEffectivePolicyDigest}, got ${gateRes.json.effectivePolicyDigest}`,
          );
        }
        gateEffectivePolicyDigest = gateRes.json.effectivePolicyDigest;
      }
      gateResult = gateRes.json;
    }

    if (shouldActivate) {
      if (!installationId) {
        throw new Error(`Foundry activate_solution_upgrade on ${inst.name} requires installationId (from package or prepare_solution_upgrade)`);
      }
      const actUrl = joinUrlPath(inst.controlPlaneUrl, config.endpoints.activateSolutionUpgrade);
      const actBody = {
        installationId,
        ...(pkg.evaluationEvidenceIds ? { evaluationEvidenceIds: pkg.evaluationEvidenceIds } : {}),
        ...(pkg.requiredPolicies ? { requiredPolicies: pkg.requiredPolicies } : {}),
        ...(gateEffectivePolicyDigest ? { expectedEffectivePolicyDigest: gateEffectivePolicyDigest } : {}),
      };
      applyResponse = await foundryHttpJson(actUrl, {
        method: 'POST',
        authToken,
        authHeader,
        headers: idempotencyHeaders,
        timeoutMs: config.healthTimeoutMs,
        body: actBody,
      });
      if (
        applyResponse?.ok &&
        gateEffectivePolicyDigest &&
        typeof applyResponse.json?.effectivePolicyDigest === 'string' &&
        SHA256_REGEX.test(applyResponse.json.effectivePolicyDigest) &&
        applyResponse.json.effectivePolicyDigest !== gateEffectivePolicyDigest
      ) {
        throw new Error(
          `Foundry activation effectivePolicyDigest mismatch on ${inst.name}: preflight=${gateEffectivePolicyDigest}, activated=${applyResponse.json.effectivePolicyDigest}`,
        );
      }
    }
  } else if (pkg.operation === 'apply_component') {
    const compUrl = joinUrlPath(inst.controlPlaneUrl, config.endpoints.applyComponent);
    let wasmBase64 = pkg.wasmBase64 ?? null;
    if (!wasmBase64 && pkg.kind === 'function' && pkg.wasmFile && pkg.root) {
      const wasmPath = resolveSafeRelativePath(pkg.root, pkg.wasmFile, 'wasmFile');
      if (!existsSync(wasmPath)) {
        throw new Error(`Foundry function package missing wasmFile "${pkg.wasmFile}"`);
      }
      wasmBase64 = readFileSync(wasmPath).toString('base64');
    }
    const compBody = {
      kind: pkg.kind,
      manifest: pkg.componentManifest ?? pkg.payload,
      ...(wasmBase64 ? { wasmBase64 } : {}),
      archiveDigest: digest,
      ...(pkg.expectedBundleDigest ? { expectedBundleDigest: pkg.expectedBundleDigest } : {}),
      ...(evolveProvenance ? { evolve_provenance: evolveProvenance } : {}),
    };
    applyResponse = await foundryHttpJson(compUrl, {
      method: 'POST',
      authToken,
      authHeader,
      headers: idempotencyHeaders,
      timeoutMs: config.healthTimeoutMs,
      body: compBody,
    });
  } else {
    const installEndpoint = config.endpoints.installSolutionPackage ?? config.endpoints.installSolution;
    const installUrl = joinUrlPath(inst.controlPlaneUrl, installEndpoint);
    const installBody = buildSolutionPackageBody();
    applyResponse = await foundryHttpJson(installUrl, {
      method: 'POST',
      authToken,
      authHeader,
      headers: idempotencyHeaders,
      timeoutMs: config.healthTimeoutMs,
      body: installBody,
    });
  }

  if (!applyResponse || !applyResponse.ok) {
    throw new Error(
      `Foundry ${pkg.operation} failed on ${inst.name} (HTTP ${applyResponse?.status ?? 0}): ${String(applyResponse?.text ?? '').slice(0, 300)}`,
    );
  }
  if (applyResponse.json && applyResponse.json.ok === false) {
    throw new Error(
      `Foundry ${pkg.operation} rejected on ${inst.name}: ${applyResponse.json.error ?? applyResponse.json.reason ?? 'rejected'}`,
    );
  }

  // 4. Live post-apply readback: /health + POST installed_solution_views + POST list_applied_components
  //    Never fabricate active_candidate_digest; require genuine live readback match!
  const isPrepareOnly = pkg.operation === 'prepare_solution_upgrade' && pkg.raw?.autoActivate !== true;
  const postHealth = await pollFoundryHealth(healthUrl, {
    authToken,
    authHeader,
    timeoutMs: config.healthTimeoutMs,
    pollIntervalMs: config.healthPollIntervalMs,
    expectedDefinitionDigest: isPrepareOnly ? null : pkg.definitionDigest,
    expectedOntologyRelease: isPrepareOnly ? null : pkg.ontologyRelease,
    expectedCandidateDigest: isPrepareOnly ? null : (evolveProvenance?.candidate_digest ?? null),
    requireCandidateDigestMatch: false,
  });
  const postViews = await fetchControlPlaneViews(inst, config);

  if (isPrepareOnly) {
    if (!prepareResult?.installation?.id || !prepareResult?.bundleDigest) {
      throw new Error(
        `Post-prepare readback on ${inst.name} did not confirm prepared installation and bundleDigest for ${pkg.solution}@${pkg.solutionVersion}`,
      );
    }
  } else {
    const hasLiveCheckData =
      postViews.viewsAvailable ||
      postViews.componentsAvailable ||
      Boolean(pkg.definitionDigest || pkg.overlayDigest || pkg.ontologyRelease || evolveProvenance?.candidate_digest);

    if (
      hasLiveCheckData &&
      !matchesInstalledState({
        pkg,
        digest,
        health: postHealth,
        views: postViews.installedSolutionViews,
        appliedComponents: postViews.appliedComponents,
        evolveProvenance,
        requireLiveCandidateDigest: Boolean(evolveProvenance),
      })
    ) {
      throw new Error(
        `Post-apply live readback on ${inst.name} did not confirm ${pkg.kind} ${pkg.solution}@${pkg.solutionVersion} (${digest.slice(0, 12)})`,
      );
    }
  }

  return {
    instance: inst.name,
    idempotent: false,
    operation: pkg.operation,
    ...(prepareResult ? { prepareResult } : {}),
    ...(gateResult ? { gateResult } : {}),
    applyResult: applyResponse.json ?? null,
    health: postHealth,
    installedSolutionViews: postViews.installedSolutionViews,
    appliedComponents: mergeAppliedComponents(postViews.appliedComponents, postHealth.appliedComponents),
  };
}

function buildOntologyReceipt({
  op = 'apply',
  target,
  digest,
  productKind,
  pkg,
  migrationMode,
  instanceResults,
  previousState,
  evolveProvenance = null,
}) {
  const primary = Object.values(instanceResults)[0] ?? null;
  const liveHealth = primary?.health ?? null;
  const liveViews = primary?.installedSolutionViews ?? [];
  const liveApplied = primary?.appliedComponents ?? [];
  const liveEvolve = extractLiveEvolveReadback({
    health: liveHealth,
    views: liveViews,
    appliedComponents: liveApplied,
    pkg,
    productKind,
  });
  // Never fabricate active_candidate_digest / active_proposal_id / active_eval_run_id from desired
  // evolveProvenance when live Foundry readback did not genuinely confirm them.
  const isMainSolution = productKind === 'solution';
  const prevMatchesDigest = Boolean(previousState && previousState.digest === digest);
  const canInheritPrevProv = (!isMainSolution || (op === 'verify' && prevMatchesDigest));
  const activeCandidateDigest = liveEvolve.active_candidate_digest
    ?? (canInheritPrevProv ? (previousState?.active_candidate_digest ?? null) : null);
  const activeProposalId = liveEvolve.active_proposal_id
    ?? (canInheritPrevProv ? (previousState?.active_proposal_id ?? null) : null);
  const activeEvalRunId = liveEvolve.active_eval_run_id
    ?? (canInheritPrevProv ? (previousState?.active_eval_run_id ?? null) : null);
  const liveConfirmedRequestedProv = Boolean(
    evolveProvenance &&
    liveEvolve.active_candidate_digest &&
    liveEvolve.active_candidate_digest === evolveProvenance.candidate_digest,
  );
  const effectiveEvolveProvenance = liveConfirmedRequestedProv
    ? evolveProvenance
    : (canInheritPrevProv ? (previousState?.evolve_provenance ?? null) : null);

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

  const isPrepareOnly =
    op === 'apply'
    && pkg?.operation === 'prepare_solution_upgrade'
    && pkg?.raw?.autoActivate !== true;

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
  if (pkg && !isPrepareOnly) {
    components[pkg.solution] = {
      kind: pkg.kind,
      version: pkg.solutionVersion,
      archiveDigest: digest,
      ...(liveDefinitionDigest ? { definitionDigest: liveDefinitionDigest } : {}),
      ...(pkg.kind === 'overlay' && liveOverlayDigest ? { overlayDigest: liveOverlayDigest } : {}),
      ...(pkg.kind === 'overlay' && liveOverlayConfigDigest ? { overlayConfigDigest: liveOverlayConfigDigest } : {}),
      ...(activeCandidateDigest ? { active_candidate_digest: activeCandidateDigest } : {}),
      ...(activeProposalId ? { active_proposal_id: activeProposalId } : {}),
      ...(activeEvalRunId ? { active_eval_run_id: activeEvalRunId } : {}),
      ...(effectiveEvolveProvenance ? { evolve_provenance: effectiveEvolveProvenance } : {}),
    };
  }
  for (const c of liveApplied) {
    if (!c || typeof c !== 'object') continue;
    const key = c.product ?? c.componentId ?? c.solution ?? c.name ?? c.id;
    if (!key) continue;
    const cEvolve = extractItemEvolveReadback(c);
    components[key] = {
      ...(components[key] ?? {}),
      kind: c.kind ?? components[key]?.kind ?? 'overlay',
      version: c.version ?? c.solutionVersion ?? components[key]?.version ?? '0.0.0',
      ...(c.archiveDigest ?? c.digest ?? c.packageDigest ? { archiveDigest: c.archiveDigest ?? c.digest ?? c.packageDigest } : {}),
      ...(c.overlayDigest ? { overlayDigest: c.overlayDigest } : {}),
      ...(c.overlayConfigDigest ? { overlayConfigDigest: c.overlayConfigDigest } : {}),
      ...(cEvolve.active_candidate_digest ? { active_candidate_digest: cEvolve.active_candidate_digest } : {}),
      ...(cEvolve.active_proposal_id ? { active_proposal_id: cEvolve.active_proposal_id } : {}),
      ...(cEvolve.active_eval_run_id ? { active_eval_run_id: cEvolve.active_eval_run_id } : {}),
    };
  }

  const liveEffectivePolicyDigest =
    primary?.applyResult?.effectivePolicyDigest ??
    primary?.gateResult?.effectivePolicyDigest ??
    pkg?.expectedEffectivePolicyDigest ??
    previousState?.effectivePolicyDigest ??
    null;

  const preparedInstallation = isPrepareOnly
    ? {
      solution: pkg.solution,
      solutionVersion: pkg.solutionVersion,
      archiveDigest: digest,
      installationId: primary?.prepareResult?.installation?.id ?? null,
      bundleDigest: primary?.prepareResult?.bundleDigest ?? null,
      preparedRelease: primary?.prepareResult?.preparedRelease ?? pkg.ontologyRelease ?? null,
      ...(pkg.upgradeMode ? { upgradeMode: pkg.upgradeMode } : {}),
      ...(pkg.evaluationGuard
        ? {
          evaluationPlanDigest: pkg.evaluationGuard.evaluationPlanDigest,
          evaluationPolicyDigest: pkg.evaluationGuard.evaluationPolicyDigest,
        }
        : {}),
      ...(liveEffectivePolicyDigest ? { effectivePolicyDigest: liveEffectivePolicyDigest } : {}),
      preparedAt: new Date().toISOString(),
    }
    : null;

  const activeSolutionVersion = isPrepareOnly
    ? (liveViews[0]?.solutionVersion ?? liveViews[0]?.version ?? previousState?.solutionVersion ?? '0.0.0')
    : isMainSolution
      ? (pkg?.solutionVersion ?? previousState?.solutionVersion ?? '0.0.0')
      : (previousState?.solutionVersion ?? pkg?.solutionVersion ?? '0.0.0');
  const activeDigest = isPrepareOnly
    ? (previousState?.digest ?? liveViews[0]?.archiveDigest ?? liveViews[0]?.digest ?? null)
    : isMainSolution
      ? digest
      : (previousState?.digest ?? digest);

  const installation = {
    ...(previousState && typeof previousState === 'object' ? previousState : {}),
    instance: target,
    storage: 'foundry',
    solution: isPrepareOnly
      ? (previousState?.solution ?? liveViews[0]?.solution ?? pkg?.solution ?? target)
      : isMainSolution
        ? (pkg?.solution ?? previousState?.solution ?? target)
        : (previousState?.solution ?? pkg?.solution ?? target),
    solutionVersion: activeSolutionVersion,
    digest: activeDigest,
    release: liveOntologyRelease,
    ontologyRelease: liveOntologyRelease,
    projection: liveDefinitionDigest,
    definitionDigest: liveDefinitionDigest,
    ...(preparedInstallation ? { preparedInstallation } : {}),
    ...(!isPrepareOnly && pkg?.upgradeMode ? { upgradeMode: pkg.upgradeMode } : {}),
    ...(!isPrepareOnly && pkg?.evaluationGuard
      ? {
        evaluationPlanDigest: pkg.evaluationGuard.evaluationPlanDigest,
        evaluationPolicyDigest: pkg.evaluationGuard.evaluationPolicyDigest,
      }
      : {}),
    ...(!isPrepareOnly && pkg?.evaluationEvidenceIds ? { evaluationEvidenceIds: pkg.evaluationEvidenceIds } : {}),
    ...(!isPrepareOnly && liveEffectivePolicyDigest ? { effectivePolicyDigest: liveEffectivePolicyDigest } : {}),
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
    active_candidate_digest: activeCandidateDigest,
    active_proposal_id: activeProposalId,
    active_eval_run_id: activeEvalRunId,
    ...(effectiveEvolveProvenance ? { evolve_provenance: effectiveEvolveProvenance } : {}),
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
  if (!effectiveEvolveProvenance) {
    delete installation.evolve_provenance;
  }
  if (!isPrepareOnly && op === 'apply') {
    delete installation.preparedInstallation;
  }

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
  evolveProvenance = null,
  isRollback = undefined,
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

    const optProv = evolveProvenance ? validateFoundryEvolveProvenance(evolveProvenance) : null;
    const envProv = resolveEnvEvolveProvenance(env);
    const pkgProv = pkg?.evolveProvenance ?? null;
    const externalProv = optProv ?? envProv ?? null;
    if (optProv && envProv && JSON.stringify(optProv) !== JSON.stringify(envProv)) {
      throw new Error('Conflicting evolve_provenance between options and MDN_EVOLVE_* environment');
    }
    if (externalProv && pkgProv && JSON.stringify(externalProv) !== JSON.stringify(pkgProv)) {
      throw new Error('Evolve provenance mismatch between directive/environment and verified Foundry ontology package');
    }
    const effectiveEvolveProvenance = externalProv ?? pkgProv ?? null;
    if (op === 'apply' && effectiveEvolveProvenance?.delivery_mode === 'artifact_backed') {
      const cd = effectiveEvolveProvenance.candidate_digest;
      const matchedPkg =
        cd === cleanDigest ||
        cd === pkg?.candidateDigest ||
        cd === pkg?.definitionDigest ||
        cd === pkg?.overlayDigest;
      if (!matchedPkg) {
        throw new Error(
          `Fail-closed digest integrity violation: artifact_backed evolve_provenance.candidate_digest (${cd}) does not match verified package archive (${cleanDigest}) or attested manifest digests`,
        );
      }
    }

    const instances = selectTargetInstances(config, {
      targetInstance: pkg?.targetInstance ?? null,
      env,
    });

    const effectiveIsRollback = isRollback === undefined
      ? (env?.MDN_ROLLBACK === 'true' || env?.MDN_ROLLBACK === '1')
      : Boolean(isRollback);
    const instanceResults = {};
    if (op === 'apply') {
      for (const inst of instances) {
        instanceResults[inst.name] = await applyToInstance(
          inst,
          pkg,
          cleanDigest,
          migrationMode,
          config,
          effectiveEvolveProvenance,
          { isRollback: effectiveIsRollback },
        );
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
          expectedCandidateDigest: effectiveEvolveProvenance?.candidate_digest ?? null,
        });
        const liveViews = await fetchControlPlaneViews(inst, config);

        // Verify requested digest is reflected in live views/components/health when verifying
        const knownComps = Object.values(previousState?.components ?? {});
        const liveProv = extractLiveEvolveReadback({
          health: liveHealth,
          views: liveViews.installedSolutionViews,
          appliedComponents: liveViews.appliedComponents,
          pkg,
          productKind: pkg?.kind ?? productKind,
        });
        const candidateMatches = !effectiveEvolveProvenance
          || liveProv.active_candidate_digest === effectiveEvolveProvenance.candidate_digest;
        const effectiveApplied = mergeAppliedComponents(liveViews.appliedComponents, liveHealth.appliedComponents);
        const matchedLive =
          candidateMatches && (
            (pkg && matchesInstalledState({
              pkg,
              digest: cleanDigest,
              health: liveHealth,
              views: liveViews.installedSolutionViews,
              appliedComponents: effectiveApplied,
              evolveProvenance: effectiveEvolveProvenance,
              requireLiveCandidateDigest: Boolean(effectiveEvolveProvenance),
            })) ||
            liveHealth.overlayDigest === cleanDigest ||
            liveHealth.definitionDigest === cleanDigest ||
            liveViews.installedSolutionViews.some(v => v && (v.archiveDigest === cleanDigest || v.digest === cleanDigest)) ||
            effectiveApplied.some(c => c && (c.archiveDigest === cleanDigest || c.digest === cleanDigest || c.overlayDigest === cleanDigest || c.functionDigest === cleanDigest || c.packageDigest === cleanDigest)) ||
            (previousState?.digest === cleanDigest && liveHealth.ok) ||
            (knownComps.some(c => c && c.archiveDigest === cleanDigest) && liveHealth.ok)
          );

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
      op,
      target: effectiveTarget,
      digest: cleanDigest,
      productKind: pkg?.kind ?? productKind,
      pkg,
      migrationMode,
      instanceResults,
      previousState,
      evolveProvenance: effectiveEvolveProvenance,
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

// This image ships the adapters without the root convergence module.
// Read an add-on's identity from its own component, including legacy reports.
function hubStatusComponent(actual, product) {
  const record = actual?.components?.[product];
  const digest = value => typeof value === 'string' && SHA256_REGEX.test(value) ? value : null;
  const id = value => typeof value === 'string' && value.trim() ? value.trim() : null;
  const archiveDigest = digest(record?.archiveDigest ?? record?.digest);
  if (!archiveDigest) return null;
  const provenance = isPlainObject(record.evolve_provenance) ? record.evolve_provenance : null;
  return {
    ...record,
    archiveDigest,
    solutionVersion: record.version ?? record.solutionVersion ?? null,
    active_candidate_digest: digest(record.active_candidate_digest) ?? digest(provenance?.candidate_digest) ?? record.active_candidate_digest,
    active_proposal_id: id(record.active_proposal_id) ?? id(provenance?.proposal_id) ?? record.active_proposal_id,
    active_eval_run_id: id(record.active_eval_run_id) ?? id(provenance?.eval_run_id) ?? record.active_eval_run_id,
  };
}

/**
 * Verifies live candidate delivery convergence against either:
 * 1. A supplied Hub installation status / Spoke report / Foundry rollout receipt object, OR
 * 2. Live Foundry HTTP runtime readback (`/health` + `/ontology/services/installed_solution_views`
 *    + `/ontology/services/applied_components`) across all configured target instances.
 *
 * Returns `{ matched: true, ... }` ONLY when live runtime readback proves the running, healthy
 * release matches the exact evaluated & approved candidate (and `expectedReleaseVersion` if given).
 */
export async function verifyCandidateDeliveryConvergence({
  expectedCandidateDigest = null,
  expected_candidate_digest = null,
  expectedReleaseVersion = null,
  expected_release_version = null,
  expectedProposalId = null,
  expected_proposal_id = null,
  expectedEvalRunId = null,
  expected_eval_run_id = null,
  expectedArchiveDigest = null,
  expected_archive_digest = null,
  installationStatus = null,
  status = null,
  receipt = null,
  report = null,
  target = null,
  targetInstance = null,
  configPath = null,
  env = process.env,
} = {}) {
  const wantCandidateDigest = expectedCandidateDigest ?? expected_candidate_digest ?? null;
  const wantReleaseVersion = expectedReleaseVersion ?? expected_release_version ?? null;
  const wantProposalId = expectedProposalId ?? expected_proposal_id ?? null;
  const wantEvalRunId = expectedEvalRunId ?? expected_eval_run_id ?? null;
  const wantArchiveDigest = expectedArchiveDigest ?? expected_archive_digest ?? null;

  const expected = {
    candidate_digest: wantCandidateDigest,
    release_version: wantReleaseVersion ?? null,
    ...(wantProposalId ? { proposal_id: wantProposalId } : {}),
    ...(wantEvalRunId ? { eval_run_id: wantEvalRunId } : {}),
    ...(wantArchiveDigest ? { archive_digest: wantArchiveDigest } : {}),
  };

  if (typeof wantCandidateDigest !== 'string' || !SHA256_REGEX.test(wantCandidateDigest)) {
    return {
      matched: false,
      reasons: ['invalid_expected_candidate_digest'],
      expected,
      observed: null,
    };
  }

  const providedSource = installationStatus ?? status ?? report ?? receipt ?? null;
  if (providedSource !== null) {
    const reasons = [];
    if (!isPlainObject(providedSource)) {
      return { matched: false, reasons: ['missing_live_readback'], expected, observed: null };
    }

    let actual = null;
    let healthStatus = 'unknown';
    let blockedReason = null;
    let lastVerifiedAt = null;
    let drift = null;
    let paused = false;
    let isHubStatus = false;
    let activeCandidateDigest = null;
    let activeProposalId = null;
    let activeEvalRunId = null;
    let releaseVersion = null;
    let ontologyRelease = null;
    let archiveDigest = null;

    if (isPlainObject(providedSource.installation)) {
      const inst = providedSource.installation;
      actual = inst;
      activeCandidateDigest = inst.active_candidate_digest ?? inst.evolve_provenance?.candidate_digest ?? null;
      activeProposalId = inst.active_proposal_id ?? inst.evolve_provenance?.proposal_id ?? null;
      activeEvalRunId = inst.active_eval_run_id ?? inst.evolve_provenance?.eval_run_id ?? null;
      releaseVersion = inst.solutionVersion ?? null;
      ontologyRelease = inst.ontologyRelease ?? inst.release ?? null;
      archiveDigest = inst.digest ?? providedSource.digest ?? null;
      healthStatus = inst.health?.status ?? 'unknown';
      lastVerifiedAt = inst.health?.lastVerifiedAt ?? inst.lastVerifiedAt ?? null;
      blockedReason = inst.blockedReason ?? null;
    } else if (Object.prototype.hasOwnProperty.call(providedSource, 'drift') || Object.prototype.hasOwnProperty.call(providedSource, 'desired')) {
      isHubStatus = true;
      const product = providedSource.active_product;
      const component = product && product !== providedSource.actual?.solution;
      actual = component ? hubStatusComponent(providedSource.actual, product)
        : (isPlainObject(providedSource.actual) ? providedSource.actual : null);
      const active = component ? null : providedSource;
      drift = providedSource.drift ?? null;
      paused = Boolean(providedSource.paused);
      healthStatus = providedSource.healthStatus ?? 'unknown';
      lastVerifiedAt = providedSource.lastVerifiedAt ?? providedSource.lastSuccessfulProbeAt ?? null;
      blockedReason = providedSource.blockedReason ?? null;
      activeCandidateDigest = active?.active_candidate_digest ?? actual?.active_candidate_digest ?? actual?.evolve_provenance?.candidate_digest ?? null;
      activeProposalId = active?.active_proposal_id ?? actual?.active_proposal_id ?? actual?.evolve_provenance?.proposal_id ?? null;
      activeEvalRunId = active?.active_eval_run_id ?? actual?.active_eval_run_id ?? actual?.evolve_provenance?.eval_run_id ?? null;
      releaseVersion = actual?.solutionVersion ?? null;
      ontologyRelease = actual?.ontologyRelease ?? null;
      archiveDigest = actual?.archiveDigest ?? null;
    } else if (providedSource.format === 'mdn-fleet-report-v1' && isPlainObject(providedSource.actual)) {
      actual = providedSource.actual;
      healthStatus = providedSource.health?.status ?? 'unknown';
      lastVerifiedAt = providedSource.health?.lastVerifiedAt ?? null;
      blockedReason = providedSource.blockedReason ?? null;
      activeCandidateDigest = actual.active_candidate_digest ?? actual.evolve_provenance?.candidate_digest ?? null;
      activeProposalId = actual.active_proposal_id ?? actual.evolve_provenance?.proposal_id ?? null;
      activeEvalRunId = actual.active_eval_run_id ?? actual.evolve_provenance?.eval_run_id ?? null;
      releaseVersion = actual.solutionVersion ?? null;
      ontologyRelease = actual.ontologyRelease ?? null;
      archiveDigest = actual.archiveDigest ?? null;
    } else {
      actual = providedSource;
      activeCandidateDigest = providedSource.active_candidate_digest ?? providedSource.evolve_provenance?.candidate_digest ?? null;
      activeProposalId = providedSource.active_proposal_id ?? providedSource.evolve_provenance?.proposal_id ?? null;
      activeEvalRunId = providedSource.active_eval_run_id ?? providedSource.evolve_provenance?.eval_run_id ?? null;
      releaseVersion = providedSource.solutionVersion ?? null;
      ontologyRelease = providedSource.ontologyRelease ?? providedSource.release ?? null;
      archiveDigest = providedSource.digest ?? providedSource.archiveDigest ?? null;
      healthStatus = providedSource.health?.status ?? providedSource.healthStatus ?? 'unknown';
      lastVerifiedAt = providedSource.health?.lastVerifiedAt ?? providedSource.lastVerifiedAt ?? null;
      blockedReason = providedSource.blockedReason ?? null;
    }

    if (!actual) reasons.push('no_live_report');
    if (paused) reasons.push('installation_paused');
    if (drift === 'recalled') reasons.push('release_recalled');
    if (isHubStatus && drift && drift !== 'in_sync') reasons.push(`drift_not_in_sync:${drift}`);
    if (healthStatus !== 'healthy') reasons.push(`health_not_healthy:${healthStatus}`);
    if (blockedReason) reasons.push(`installation_blocked:${blockedReason}`);
    if (!lastVerifiedAt) reasons.push('not_verified');
    if (!activeCandidateDigest) reasons.push('missing_active_candidate_digest');
    else if (activeCandidateDigest !== wantCandidateDigest) reasons.push('candidate_digest_mismatch');
    if (wantReleaseVersion && releaseVersion !== String(wantReleaseVersion).trim() && ontologyRelease !== String(wantReleaseVersion).trim()) {
      reasons.push('release_version_mismatch');
    }
    if (wantProposalId && activeProposalId !== String(wantProposalId).trim()) {
      reasons.push('proposal_id_mismatch');
    }
    if (wantEvalRunId && activeEvalRunId !== String(wantEvalRunId).trim()) {
      reasons.push('eval_run_id_mismatch');
    }
    if (wantArchiveDigest && archiveDigest !== String(wantArchiveDigest).trim()) {
      reasons.push('archive_digest_mismatch');
    }

    return {
      matched: reasons.length === 0,
      reasons,
      expected,
      observed: {
        active_candidate_digest: activeCandidateDigest,
        active_proposal_id: activeProposalId,
        active_eval_run_id: activeEvalRunId,
        release_version: releaseVersion,
        ontology_release: ontologyRelease,
        archive_digest: archiveDigest,
        health_status: healthStatus,
        drift,
        blocked_reason: blockedReason,
        last_verified_at: lastVerifiedAt,
      },
    };
  }

  // Live Foundry HTTP runtime readback across all configured instances
  const config = loadFoundryTargetConfig({ configPath, target, env });
  const instances = selectTargetInstances(config, { targetInstance, env });
  const reasons = [];
  const instanceChecks = {};
  let primaryObserved = null;

  for (const inst of instances) {
    const authToken = inst.authToken ?? config.authToken;
    const authHeader = config.authHeader;
    const healthUrl = inst.healthUrl || joinUrlPath(inst.controlPlaneUrl, config.endpoints.health);
    const instReasons = [];

    let healthFields = null;
    try {
      const res = await foundryHttpJson(healthUrl, {
        method: 'GET',
        authToken,
        authHeader,
        timeoutMs: Math.min(config.healthTimeoutMs, 10_000),
      });
      if (!res.ok) {
        instReasons.push(`health_http_${res.status}`);
      } else {
        healthFields = extractFoundryHealthFields(res.json);
        if (!healthFields.ok) {
          instReasons.push(`health_not_healthy:${healthFields.status}`);
        }
      }
    } catch (err) {
      instReasons.push(`health_unreachable:${err.message}`);
    }

    const viewsData = await fetchControlPlaneViews(inst, config);
    const liveEvolve = extractLiveEvolveReadback({
      health: healthFields,
      views: viewsData.installedSolutionViews,
      appliedComponents: viewsData.appliedComponents,
      pkg: null,
      productKind: 'solution',
    });
    const firstView = viewsData.installedSolutionViews[0] ?? null;
    const firstComp = viewsData.appliedComponents[0] ?? null;
    const obsReleaseVersion = firstView?.solutionVersion ?? firstView?.version ?? firstComp?.version ?? null;
    const obsOntologyRelease = healthFields?.ontologyRelease ?? firstView?.ontologyRelease ?? firstView?.release ?? null;
    const obsArchiveDigest = firstView?.archiveDigest ?? firstView?.digest ?? firstComp?.archiveDigest ?? null;

    if (!liveEvolve.active_candidate_digest) {
      instReasons.push('missing_active_candidate_digest');
    } else if (liveEvolve.active_candidate_digest !== wantCandidateDigest) {
      instReasons.push('candidate_digest_mismatch');
    }
    if (wantReleaseVersion) {
      const wantVer = String(wantReleaseVersion).trim();
      const matchedVer =
        obsReleaseVersion === wantVer ||
        obsOntologyRelease === wantVer ||
        viewsData.installedSolutionViews.some(v => v && (v.solutionVersion === wantVer || v.version === wantVer || v.ontologyRelease === wantVer)) ||
        viewsData.appliedComponents.some(c => c && (c.version === wantVer || c.solutionVersion === wantVer));
      if (!matchedVer) {
        instReasons.push('release_version_mismatch');
      }
    }
    if (wantProposalId && liveEvolve.active_proposal_id !== String(wantProposalId).trim()) {
      instReasons.push('proposal_id_mismatch');
    }
    if (wantEvalRunId && liveEvolve.active_eval_run_id !== String(wantEvalRunId).trim()) {
      instReasons.push('eval_run_id_mismatch');
    }
    if (wantArchiveDigest && obsArchiveDigest !== String(wantArchiveDigest).trim()) {
      instReasons.push('archive_digest_mismatch');
    }

    const observed = {
      active_candidate_digest: liveEvolve.active_candidate_digest,
      active_proposal_id: liveEvolve.active_proposal_id,
      active_eval_run_id: liveEvolve.active_eval_run_id,
      release_version: obsReleaseVersion,
      ontology_release: obsOntologyRelease,
      archive_digest: obsArchiveDigest,
      health_status: healthFields?.ok ? 'healthy' : (healthFields?.status ?? 'unhealthy'),
    };
    if (!primaryObserved) primaryObserved = observed;
    instanceChecks[inst.name] = {
      matched: instReasons.length === 0,
      reasons: instReasons,
      observed,
    };
    for (const r of instReasons) {
      reasons.push(`${inst.name}:${r}`);
    }
  }

  return {
    matched: reasons.length === 0,
    reasons,
    expected,
    observed: primaryObserved,
    instances: instanceChecks,
  };
}

// Never read previous installation state here. A cached archive and a healthy
// gateway can refer to different releases. Only the live view can bind them.
async function attestSolution(target, digest, solution, configPath) {
  const effectiveConfigPath = configPath || process.env.MDN_FOUNDRY_CONFIG || null;
  if (!effectiveConfigPath || !SHA256_REGEX.test(digest) ||
      (process.env.MDN_PRODUCT_KIND ?? 'solution') !== 'solution' ||
      !solution || !/^[a-z][a-z0-9-]{0,62}$/.test(solution))
    throw Error('Invalid solution attestation request');
  const config = loadFoundryTargetConfig({ configPath: effectiveConfigPath, target });
  if (config.target !== target)
    throw Error('Invalid solution attestation request');
  let release;
  for (const inst of selectTargetInstances(config, { env: {} })) {
    const auth = { authHeader: config.authHeader,
      authToken: inst.authToken ?? config.authToken, timeoutMs: config.healthTimeoutMs };
    const views = await foundryHttpJson(
      joinUrlPath(inst.controlPlaneUrl, config.endpoints.installedSolutionViews),
      { ...auth, method: 'POST', body: {} },
    );
    const health = await foundryHttpJson(
      inst.healthUrl || joinUrlPath(inst.controlPlaneUrl, config.endpoints.health),
      { ...auth, method: 'GET' },
    );
    const matches = extractList(views.json, ['views', 'solutions', 'installedSolutionViews', 'items', 'data'])
      .filter(v => (v?.solution ?? v?.solutionId) === solution);
    const view = matches[0];
    const live = extractFoundryHealthFields(health.json);
    if (!views.ok || !health.ok || !live.ok || matches.length !== 1 || view.archiveDigest !== digest ||
        typeof view.ontologyRelease !== 'string' || !view.ontologyRelease.trim() ||
        view.ontologyRelease !== health.json.ontologyRelease ||
        (release !== undefined && release !== view.ontologyRelease) ||
        (view.definitionDigest && view.definitionDigest !== live.definitionDigest))
      throw Error('Live Foundry installation does not confirm archive and release');
    release = view.ontologyRelease;
  }
  return { target, digest, installation: { release } };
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
  if (op === 'attest') {
    if (positional.length !== 4) throw Error('Expected a solution identifier');
    const result = await attestSolution(target, digest, arg4, configPath);
    process.stdout.write(JSON.stringify(result) + '\n');
    return;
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
