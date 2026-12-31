// Unified MDN Platform Baseline Manifest, Dependency Checker, Hot-Upgrade Planner,
// Automatic Rollback Coordinator, and Business-Level Acceptance Contract for MDN Apollo.
// Zero runtime imports from MDN-Foundry, MDN-Agents, or Solution repositories.
import { createHash } from 'node:crypto';
import { canonicalJson } from './fleet-report.mjs';

export const PLATFORM_BASELINE_FORMAT = 'mdn-platform-baseline-v1';
export const PLATFORM_ACCEPTANCE_FORMAT = 'mdn-platform-acceptance-v1';

const SHA256_RE = /^[a-f0-9]{64}$/;
const GIT_SHA_RE = /^[a-f0-9]{7,40}$/;
const ID_RE = /^[a-z0-9][a-z0-9_.:-]{0,127}$/i;
const STAGES = new Set(['dev', 'staging', 'production']);
const CHANNELS = new Set(['dev', 'rc', 'release']);

function sha256Hex(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function requireNonEmptyString(value, label) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error(`${label} must be a non-empty string`);
  }
  return value.trim();
}

function optionalSha256(value, label) {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string' || !SHA256_RE.test(value.trim())) {
    throw new Error(`${label} must be a 64-char lowercase hex SHA-256 digest`);
  }
  return value.trim();
}

function requireSha256(value, label) {
  const out = optionalSha256(value, label);
  if (!out) throw new Error(`${label} is required and must be a 64-char SHA-256 digest`);
  return out;
}

function optionalGitSha(value, label) {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string' || !GIT_SHA_RE.test(value.trim())) {
    throw new Error(`${label} must be a 7-40 char lowercase hex git SHA`);
  }
  return value.trim();
}

const STRICT_VERIFIED_AT_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/;

function parseVerifiedAtMs(value) {
  if (typeof value !== 'string') return null;
  const match = STRICT_VERIFIED_AT_RE.exec(value);
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const ms = match[7] ? Number(match[7].padEnd(3, '0').slice(0, 3)) : 0;
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    return null;
  }
  const utc = new Date(0);
  utc.setUTCFullYear(year, month - 1, day);
  utc.setUTCHours(hour, minute, second, ms);
  if (utc.getUTCFullYear() !== year || utc.getUTCMonth() !== month - 1 || utc.getUTCDate() !== day) {
    return null;
  }
  let offsetMs = 0;
  if (match[8] !== 'Z') {
    const offHours = Number(match[10]);
    const offMinutes = Number(match[11]);
    if (offHours > 23 || offMinutes > 59) return null;
    offsetMs = (match[9] === '+' ? 1 : -1) * (offHours * 60 + offMinutes) * 60_000;
  }
  const epochMs = utc.getTime() - offsetMs;
  return Number.isFinite(epochMs) && epochMs >= 0 ? epochMs : null;
}

/**
 * Computes Foundry's canonical per-ontology runtimeId from the shared engine core digest
 * and the solution's implementation.mjs SHA-256 digest (matches MDN-Foundry `computeOntologyRuntimeId`).
 */
export function computeOntologyRuntimeId(engineCoreDigest, implementationSha256 = null) {
  const core = requireNonEmptyString(engineCoreDigest, 'engineCoreDigest');
  const impl = implementationSha256 === null || implementationSha256 === undefined
    ? null
    : requireNonEmptyString(implementationSha256, 'implementationSha256');
  return sha256Hex(JSON.stringify([core, impl]));
}

export function validatePlatformBaseline(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('Platform baseline must be a JSON object');
  }
  const format = input.format ?? PLATFORM_BASELINE_FORMAT;
  if (format !== PLATFORM_BASELINE_FORMAT) {
    throw new Error(`Unsupported baseline format: ${format} (expected ${PLATFORM_BASELINE_FORMAT})`);
  }
  const baselineId = requireNonEmptyString(input.baselineId, 'baselineId');
  if (!ID_RE.test(baselineId)) throw new Error(`Invalid baselineId: ${baselineId}`);
  const stage = input.stage ?? 'production';
  if (!STAGES.has(stage)) throw new Error(`Invalid stage: ${stage}`);
  const channel = input.channel ?? 'release';
  if (!CHANNELS.has(channel)) throw new Error(`Invalid channel: ${channel}`);

  if (!input.apollo || typeof input.apollo !== 'object') {
    throw new Error('baseline.apollo is required');
  }
  const apollo = {
    version: requireNonEmptyString(input.apollo.version, 'apollo.version'),
    commitSha: optionalGitSha(input.apollo.commitSha, 'apollo.commitSha'),
    hubDigest: optionalSha256(input.apollo.hubDigest, 'apollo.hubDigest'),
    spokeDigest: optionalSha256(input.apollo.spokeDigest, 'apollo.spokeDigest'),
  };

  if (!input.foundry || typeof input.foundry !== 'object') {
    throw new Error('baseline.foundry is required');
  }
  const foundry = {
    version: requireNonEmptyString(input.foundry.version, 'foundry.version'),
    commitSha: optionalGitSha(input.foundry.commitSha, 'foundry.commitSha'),
    engineDigest: requireSha256(input.foundry.engineDigest, 'foundry.engineDigest'),
    engineName: input.foundry.engineName ? requireNonEmptyString(input.foundry.engineName, 'foundry.engineName') : null,
  };

  if (!Array.isArray(input.solutions) || input.solutions.length === 0) {
    throw new Error('baseline.solutions must be a non-empty array');
  }
  const seenOntologies = new Set();
  const solutions = input.solutions.map((s, idx) => {
    if (!s || typeof s !== 'object') throw new Error(`solutions[${idx}] must be an object`);
    const ontology = requireNonEmptyString(s.ontology, `solutions[${idx}].ontology`);
    if (seenOntologies.has(ontology)) throw new Error(`Duplicate ontology in baseline.solutions: ${ontology}`);
    seenOntologies.add(ontology);
    return {
      solutionId: requireNonEmptyString(s.solutionId, `solutions[${idx}].solutionId`),
      ontology,
      version: requireNonEmptyString(s.version, `solutions[${idx}].version`),
      installationId: s.installationId ? requireNonEmptyString(s.installationId, `solutions[${idx}].installationId`) : null,
      apolloInstallationId: s.apolloInstallationId ? requireNonEmptyString(s.apolloInstallationId, `solutions[${idx}].apolloInstallationId`) : null,
      archiveDigest: optionalSha256(s.archiveDigest, `solutions[${idx}].archiveDigest`),
      ontologyRelease: requireSha256(s.ontologyRelease, `solutions[${idx}].ontologyRelease`),
      definitionDigest: requireSha256(s.definitionDigest, `solutions[${idx}].definitionDigest`),
      implementationSha256: optionalSha256(s.implementationSha256, `solutions[${idx}].implementationSha256`),
      runtimeId: requireSha256(s.runtimeId, `solutions[${idx}].runtimeId`),
      alignmentBundleDigest: optionalSha256(s.alignmentBundleDigest, `solutions[${idx}].alignmentBundleDigest`),
      missingRoleGrants: Array.isArray(s.missingRoleGrants) ? s.missingRoleGrants.map(String).sort() : [],
      requiresLocalHttpCompute: Boolean(s.requiresLocalHttpCompute),
    };
  }).sort((a, b) => a.ontology.localeCompare(b.ontology));

  let agents = null;
  if (input.agents !== undefined && input.agents !== null) {
    if (typeof input.agents !== 'object' || Array.isArray(input.agents)) {
      throw new Error('baseline.agents must be an object or null');
    }
    agents = {
      installationId: input.agents.installationId ? requireNonEmptyString(input.agents.installationId, 'agents.installationId') : 'mdn-agents-local',
      solutionId: input.agents.solutionId ? requireNonEmptyString(input.agents.solutionId, 'agents.solutionId') : 'mdn-agents',
      version: requireNonEmptyString(input.agents.version, 'agents.version'),
      sourceGitSha: optionalGitSha(input.agents.sourceGitSha, 'agents.sourceGitSha'),
      archiveDigest: requireSha256(input.agents.archiveDigest, 'agents.archiveDigest'),
      migrationsApplied: Number.isInteger(input.agents.migrationsApplied) ? input.agents.migrationsApplied : null,
      dependencyOntology: input.agents.dependencyOntology ? requireNonEmptyString(input.agents.dependencyOntology, 'agents.dependencyOntology') : null,
      dependencyRelease: optionalSha256(input.agents.dependencyRelease, 'agents.dependencyRelease'),
      dependencyRuntimeId: optionalSha256(input.agents.dependencyRuntimeId, 'agents.dependencyRuntimeId'),
      dependencyDefinitionDigest: optionalSha256(input.agents.dependencyDefinitionDigest, 'agents.dependencyDefinitionDigest'),
    };
  }

  const workflows = Array.isArray(input.workflows)
    ? input.workflows.map((w, idx) => {
        if (!w || typeof w !== 'object') throw new Error(`workflows[${idx}] must be an object`);
        return {
          ontology: requireNonEmptyString(w.ontology, `workflows[${idx}].ontology`),
          workflowId: requireNonEmptyString(w.workflowId, `workflows[${idx}].workflowId`),
          name: requireNonEmptyString(w.name, `workflows[${idx}].name`),
          revision: Number.isInteger(w.revision) ? w.revision : 1,
          publishedRevision: Number.isInteger(w.publishedRevision) ? w.publishedRevision : (Number.isInteger(w.revision) ? w.revision : 1),
          publishedRelease: requireSha256(w.publishedRelease, `workflows[${idx}].publishedRelease`),
          generation: w.generation !== undefined && w.generation !== null ? String(w.generation) : '0',
        };
      }).sort((a, b) => `${a.ontology}:${a.workflowId}`.localeCompare(`${b.ontology}:${b.workflowId}`))
    : [];

  const schedules = Array.isArray(input.schedules)
    ? input.schedules.map((sc, idx) => {
        if (!sc || typeof sc !== 'object') throw new Error(`schedules[${idx}] must be an object`);
        return {
          id: requireNonEmptyString(sc.id, `schedules[${idx}].id`),
          ontology: requireNonEmptyString(sc.ontology, `schedules[${idx}].ontology`),
          pinnedRelease: optionalSha256(sc.pinnedRelease, `schedules[${idx}].pinnedRelease`),
          enabled: sc.enabled !== false,
        };
      }).sort((a, b) => a.id.localeCompare(b.id))
    : [];

  const normalized = {
    format: PLATFORM_BASELINE_FORMAT,
    baselineId,
    name: input.name ? String(input.name).trim() : baselineId,
    stage,
    channel,
    apollo,
    foundry,
    solutions,
    agents,
    workflows,
    schedules,
    notes: input.notes ? String(input.notes).trim() : null,
  };

  const baselineDigest = sha256Hex(canonicalJson(normalized));
  return { ...normalized, baselineDigest };
}

/**
 * Evaluates cross-layer platform dependencies, runtimeId compatibility, workflow pins,
 * Apollo Hub drift, blocking queue invariants, role grants, and schedule pins.
 */
export function checkPlatformBaseline(rawBaseline, context = {}) {
  const baseline = validatePlatformBaseline(rawBaseline);
  const findings = [];
  const add = (severity, code, component, message, expected = null, actual = null) => {
    findings.push({ severity, code, component, message, expected, actual });
  };

  const solutionByOntology = new Map(baseline.solutions.map(s => [s.ontology, s]));
  const installations = Array.isArray(context.installations) ? context.installations : [];
  const installById = new Map(installations.map(i => [i.installationId ?? i.installation_id, i]));
  const releases = Array.isArray(context.releases) ? context.releases : [];
  const releaseByDigest = new Map(releases.map(r => [r.archiveDigest ?? r.archive_digest, r]));
  const recalls = context.recalls instanceof Set
    ? context.recalls
    : new Set(Array.isArray(context.recalls) ? context.recalls : []);
  const queueHealth = context.queueHealth ?? null;
  const runtimeCapabilities = context.runtimeCapabilities ?? null;

  // 1. Engine <-> Solution runtimeId binding check
  for (const sol of baseline.solutions) {
    if (sol.implementationSha256) {
      const expectedRuntimeId = computeOntologyRuntimeId(baseline.foundry.engineDigest, sol.implementationSha256);
      if (sol.runtimeId !== expectedRuntimeId) {
        add(
          'error',
          'RUNTIME_ID_MISMATCH',
          `solution:${sol.ontology}`,
          `Solution ${sol.ontology}@${sol.version} runtimeId does not match Foundry engine ${baseline.foundry.engineDigest.slice(0, 12)}`,
          expectedRuntimeId,
          sol.runtimeId,
        );
      }
    }
    if (sol.missingRoleGrants.length > 0) {
      add(
        'error',
        'MISSING_ROLE_GRANTS',
        `solution:${sol.ontology}`,
        `Solution ${sol.ontology}@${sol.version} has ${sol.missingRoleGrants.length} unapplied role grants`,
        0,
        sol.missingRoleGrants.length,
      );
    }
    if (sol.archiveDigest) {
      if (recalls.has(sol.archiveDigest)) {
        add(
          'error',
          'RELEASE_RECALLED',
          `solution:${sol.ontology}`,
          `Archive digest ${sol.archiveDigest.slice(0, 12)} for ${sol.solutionId}@${sol.version} is recalled in Apollo`,
          'not_recalled',
          sol.archiveDigest,
        );
      } else if (releases.length > 0 && !releaseByDigest.has(sol.archiveDigest)) {
        add(
          'error',
          'CATALOG_RELEASE_MISSING',
          `solution:${sol.ontology}`,
          `Archive digest ${sol.archiveDigest.slice(0, 12)} for ${sol.solutionId}@${sol.version} is not registered in Apollo catalog`,
          'registered_in_apollo',
          sol.archiveDigest,
        );
      }
    }
    if (sol.apolloInstallationId && installById.has(sol.apolloInstallationId)) {
      const inst = installById.get(sol.apolloInstallationId);
      const desiredVer = inst.desired?.solutionVersion ?? inst.desiredSolutionVersion ?? inst.desired_solution_version ?? null;
      const desiredDig = inst.desired?.archiveDigest ?? inst.desiredArchiveDigest ?? inst.desired_archive_digest ?? null;
      const actualVer = inst.actual?.solutionVersion ?? null;
      const healthStatus = inst.health?.status ?? inst.healthStatus ?? null;
      if (desiredVer !== sol.version) {
        add(
          'error',
          'APOLLO_VERSION_DRIFT',
          `apollo:${sol.apolloInstallationId}`,
          `Apollo desired version (${desiredVer}) diverges from baseline ${sol.ontology} version (${sol.version})`,
          sol.version,
          desiredVer,
        );
      }
      if (sol.archiveDigest && desiredDig && desiredDig !== sol.archiveDigest) {
        add(
          'error',
          'APOLLO_DIGEST_DRIFT',
          `apollo:${sol.apolloInstallationId}`,
          `Apollo desired archive digest diverges from baseline ${sol.ontology} digest`,
          sol.archiveDigest,
          desiredDig,
        );
      }
      if (actualVer && actualVer !== sol.version) {
        add(
          'error',
          'APOLLO_ACTUAL_VERSION_DRIFT',
          `apollo:${sol.apolloInstallationId}`,
          `Apollo reported actual version (${actualVer}) diverges from live ${sol.ontology} version (${sol.version})`,
          sol.version,
          actualVer,
        );
      }
      if (healthStatus && healthStatus !== 'healthy') {
        add(
          'error',
          'APOLLO_INSTALLATION_UNHEALTHY',
          `apollo:${sol.apolloInstallationId}`,
          `Apollo installation ${sol.apolloInstallationId} reports non-healthy status (${healthStatus})`,
          'healthy',
          healthStatus,
        );
      }
    }
    if (sol.requiresLocalHttpCompute && runtimeCapabilities) {
      if (runtimeCapabilities.workerAllowLocalHttp !== true || runtimeCapabilities.indexerAllowLocalHttp !== true) {
        add(
          'error',
          'MISSING_LOCAL_HTTP_FORWARDING',
          `runtime:${sol.ontology}`,
          `Loopback compute endpoints require allowLocalHttp forwarding in both worker and indexer runtimes`,
          { workerAllowLocalHttp: true, indexerAllowLocalHttp: true },
          {
            workerAllowLocalHttp: Boolean(runtimeCapabilities.workerAllowLocalHttp),
            indexerAllowLocalHttp: Boolean(runtimeCapabilities.indexerAllowLocalHttp),
          },
        );
      }
    }
  }

  // 2. Published workflow release pin verification
  for (const wf of baseline.workflows) {
    const sol = solutionByOntology.get(wf.ontology);
    if (!sol) {
      add(
        'error',
        'WORKFLOW_UNKNOWN_ONTOLOGY',
        `workflow:${wf.name}`,
        `Published workflow ${wf.name} references ontology ${wf.ontology} missing from baseline`,
        [...solutionByOntology.keys()],
        wf.ontology,
      );
      continue;
    }
    if (wf.publishedRelease !== sol.ontologyRelease) {
      add(
        'error',
        'WORKFLOW_RELEASE_DRIFT',
        `workflow:${wf.ontology}/${wf.name}`,
        `Workflow ${wf.name} (${wf.workflowId.slice(0, 8)}) is pinned to stale release ${wf.publishedRelease.slice(0, 12)} instead of active ${sol.ontologyRelease.slice(0, 12)}`,
        sol.ontologyRelease,
        wf.publishedRelease,
      );
    }
  }

  // 3. Agents <-> Ontology dependency alignment & Apollo parity
  if (baseline.agents) {
    const ag = baseline.agents;
    if (recalls.has(ag.archiveDigest)) {
      add('error', 'RELEASE_RECALLED', `agents:${ag.installationId}`, `MDN Agents archive ${ag.archiveDigest.slice(0, 12)} is recalled`, 'not_recalled', ag.archiveDigest);
    } else if (releases.length > 0 && !releaseByDigest.has(ag.archiveDigest)) {
      add('error', 'CATALOG_RELEASE_MISSING', `agents:${ag.installationId}`, `MDN Agents archive ${ag.archiveDigest.slice(0, 12)} is not registered in Apollo catalog`, 'registered_in_apollo', ag.archiveDigest);
    }
    if (ag.dependencyOntology) {
      const depSol = solutionByOntology.get(ag.dependencyOntology);
      if (!depSol) {
        add('error', 'AGENTS_UNKNOWN_DEPENDENCY', `agents:${ag.installationId}`, `Agents depends on unknown ontology ${ag.dependencyOntology}`, [...solutionByOntology.keys()], ag.dependencyOntology);
      } else {
        if (ag.dependencyRelease && ag.dependencyRelease !== depSol.ontologyRelease) {
          add(
            'error',
            'AGENTS_DEPENDENCY_RELEASE_DRIFT',
            `agents:${ag.installationId}`,
            `Agents dependency pin for ${depSol.ontology} (${ag.dependencyRelease.slice(0, 12)}) does not match active release (${depSol.ontologyRelease.slice(0, 12)})`,
            depSol.ontologyRelease,
            ag.dependencyRelease,
          );
        }
        if (ag.dependencyRuntimeId && ag.dependencyRuntimeId !== depSol.runtimeId) {
          add(
            'error',
            'AGENTS_DEPENDENCY_RUNTIME_DRIFT',
            `agents:${ag.installationId}`,
            `Agents dependency runtimeId for ${depSol.ontology} does not match active runtimeId`,
            depSol.runtimeId,
            ag.dependencyRuntimeId,
          );
        }
      }
    }
    if (ag.installationId && installById.has(ag.installationId)) {
      const inst = installById.get(ag.installationId);
      const desiredVer = inst.desired?.solutionVersion ?? inst.desiredSolutionVersion ?? inst.desired_solution_version ?? null;
      const desiredDig = inst.desired?.archiveDigest ?? inst.desiredArchiveDigest ?? inst.desired_archive_digest ?? null;
      const actualVer = inst.actual?.solutionVersion ?? null;
      const healthStatus = inst.health?.status ?? inst.healthStatus ?? null;
      if (desiredVer && desiredVer !== ag.version) {
        add('error', 'APOLLO_VERSION_DRIFT', `apollo:${ag.installationId}`, `Apollo desired version (${desiredVer}) diverges from baseline agents version (${ag.version})`, ag.version, desiredVer);
      }
      if (desiredDig && desiredDig !== ag.archiveDigest) {
        add('error', 'APOLLO_DIGEST_DRIFT', `apollo:${ag.installationId}`, `Apollo desired archive for ${ag.installationId} diverges from baseline`, ag.archiveDigest, desiredDig);
      }
      if (actualVer && actualVer !== ag.version) {
        add('error', 'APOLLO_ACTUAL_VERSION_DRIFT', `apollo:${ag.installationId}`, `Apollo reported actual version (${actualVer}) diverges from live agents version (${ag.version})`, ag.version, actualVer);
      }
      if (healthStatus && healthStatus !== 'healthy') {
        add('error', 'APOLLO_INSTALLATION_UNHEALTHY', `apollo:${ag.installationId}`, `Apollo installation ${ag.installationId} reports non-healthy status (${healthStatus})`, 'healthy', healthStatus);
      }
    }
  }

  // 4. Scheduled jobs (e.g. Evolve discovery) release pin check
  for (const sc of baseline.schedules) {
    if (!sc.enabled) continue;
    const sol = solutionByOntology.get(sc.ontology);
    if (!sol) {
      add('error', 'SCHEDULE_UNKNOWN_ONTOLOGY', `schedule:${sc.id}`, `Schedule ${sc.id} targets unknown ontology ${sc.ontology}`, [...solutionByOntology.keys()], sc.ontology);
      continue;
    }
    if (sc.pinnedRelease && sc.pinnedRelease !== sol.ontologyRelease) {
      add(
        'error',
        'SCHEDULE_PIN_DRIFT',
        `schedule:${sc.id}`,
        `Scheduled job ${sc.id} is pinned to stale release ${sc.pinnedRelease.slice(0, 12)} instead of active ${sol.ontologyRelease.slice(0, 12)}`,
        sol.ontologyRelease,
        sc.pinnedRelease,
      );
    }
  }

  // 5. Blocking queue / index health check
  if (queueHealth) {
    if (Number(queueHealth.otherBlockers ?? 0) > 0) {
      add(
        'error',
        'BLOCKING_WORKFLOW_RUNS',
        'foundry:queue',
        `${queueHealth.otherBlockers} failed/in-flight blocking workflow run(s) must be resolved before cutover`,
        0,
        Number(queueHealth.otherBlockers),
      );
    }
    if (Number(queueHealth.indexErrors ?? 0) > 0) {
      add(
        'error',
        'INDEX_ERRORS',
        'foundry:index',
        `${queueHealth.indexErrors} pending or failed index transaction(s) must clear before cutover`,
        0,
        Number(queueHealth.indexErrors),
      );
    }
  }

  const blockingCount = findings.filter(f => f.severity === 'error').length;
  const warningCount = findings.filter(f => f.severity === 'warning').length;

  return {
    ok: blockingCount === 0,
    baselineId: baseline.baselineId,
    baselineDigest: baseline.baselineDigest,
    blockingCount,
    warningCount,
    summary: {
      solutions: baseline.solutions.length,
      workflows: baseline.workflows.length,
      workflowsAligned: baseline.workflows.filter(w => solutionByOntology.get(w.ontology)?.ontologyRelease === w.publishedRelease).length,
      schedules: baseline.schedules.length,
      hasAgents: Boolean(baseline.agents),
    },
    findings,
  };
}

/**
 * Generates a topologically ordered, rollback-safe hot-upgrade plan from a current baseline
 * to a target baseline, preserving old artifacts, approvals, and in-flight tasks.
 */
export function planPlatformHotUpgrade({ currentBaseline = null, targetBaseline, context = {} }) {
  const target = validatePlatformBaseline(targetBaseline);
  const current = currentBaseline ? validatePlatformBaseline(currentBaseline) : null;
  const targetCheck = checkPlatformBaseline(target, context);
  const currentCheck = current ? checkPlatformBaseline(current, context) : null;

  const phases = [];
  const pushPhase = (id, title, kind, actions, rollbackStrategy) => {
    phases.push({
      order: phases.length + 1,
      id,
      title,
      kind,
      actions,
      rollbackStrategy,
    });
  };

  pushPhase(
    'P0_PREFLIGHT_AND_BACKUP',
    'Capture backups, verify queue cleanliness, and freeze replay of canceled tasks',
    'preflight',
    [
      'pg_dump_company_and_personal',
      'pg_dump_agents',
      'pg_dump_apollo_fleet',
      'verify_zero_blocking_runs',
      'preserve_pending_approvals_and_audit_canceled_runs',
    ],
    'Read-only backup & verification; abort without mutating live services if preflight fails',
  );

  if (!current || current.apollo.commitSha !== target.apollo.commitSha || current.apollo.version !== target.apollo.version) {
    pushPhase(
      'P1_APOLLO_CONTROL_PLANE',
      `Upgrade Apollo Hub & Spoke to ${target.apollo.version}${target.apollo.commitSha ? '+' + target.apollo.commitSha.slice(0, 7) : ''}`,
      'apollo',
      ['shadow_verify_apollo_against_pg_restore', 'atomic_switch_hub_and_spoke_launchd', 'verify_hub_health_and_audit_chain'],
      'Keep prior release directory on disk and atomically restore LaunchAgent plist and the PostgreSQL fleet backup',
    );
  }

  if (!current || current.foundry.engineDigest !== target.foundry.engineDigest) {
    pushPhase(
      'P2_FOUNDRY_SHARED_ENGINE',
      `Hot-upgrade shared Foundry engine to ${target.foundry.version} (${target.foundry.engineDigest.slice(0, 12)})`,
      'engine',
      [
        'isolated_pg_clone_rehearsal_and_12_gate_checks',
        'online_upgrade_storage_schema',
        'hold_ingress_drain_active_slot',
        'prepare_evaluate_activate_all_shared_ontologies',
        'switch_engine_dir_and_verify_strict_health_then_open_ingress',
      ],
      'Retain prior engine directory under ~/.mdn-engines, revert env & activate prior release if probe fails',
    );
  }

  const currentSolByOnt = new Map((current?.solutions ?? []).map(s => [s.ontology, s]));
  const changedSolutions = target.solutions.filter(sol => {
    const prev = currentSolByOnt.get(sol.ontology);
    return !prev || prev.version !== sol.version || prev.ontologyRelease !== sol.ontologyRelease || prev.runtimeId !== sol.runtimeId || prev.archiveDigest !== sol.archiveDigest;
  });
  if (changedSolutions.length > 0) {
    pushPhase(
      'P3_SOLUTIONS_AND_ALIGNMENTS',
      `Align solutions (${changedSolutions.map(s => `${s.ontology}@${s.version}`).join(', ')}) across Foundry & Apollo`,
      'solution',
      changedSolutions.map(s => `align_and_activate:${s.ontology}@${s.version}:release=${s.ontologyRelease.slice(0, 12)}`),
      'Preserve prior solution installation IDs, alignment receipts, and signed archives for guarded rollback',
    );
  }

  if (target.workflows.length > 0) {
    pushPhase(
      'P4_WORKFLOW_REPIN',
      `Atomically re-publish and verify ${target.workflows.length} published workflow(s) on active releases`,
      'workflow',
      ['serializable_tx_republish_published_workflows', 'verify_rule_definitions_and_zero_conflicts'],
      'Serializable transaction rolls back all workflow publications on first conflict; prior publication generations remain immutable',
    );
  }

  if (target.agents && (!current?.agents || current.agents.archiveDigest !== target.agents.archiveDigest || current.agents.dependencyRelease !== target.agents.dependencyRelease)) {
    pushPhase(
      'P5_AGENTS_AND_DEPENDENCIES',
      `Upgrade MDN Agents to ${target.agents.version} and refresh Foundry/model dependencies`,
      'agent',
      [
        'verify_signed_native_agents_archive',
        'update_foundry_dependency_pin',
        'drain_worker_and_apply_via_apollo_adapter',
        'verify_readyz_ui_csp_and_live_queue_settlement',
      ],
      'apollo-adapter retains prior release symlink + pre-upgrade pg_dump and automatically rolls back on health/queue failure',
    );
  }

  pushPhase(
    'P6_SCHEDULES_AND_ACCEPTANCE',
    'Align scheduled discovery pins and execute business-level production acceptance',
    'acceptance',
    [
      ...target.schedules.map(sc => `align_schedule:${sc.id}:release=${(sc.pinnedRelease ?? '').slice(0, 12)}`),
      'run_business_workflow_acceptance_with_cost_and_readback',
      'record_platform_baseline_and_acceptance_in_apollo',
    ],
    'Keep acceptance isolated from live customer mutations; restore prior schedule plist on failure',
  );

  const rollbackCheckpoint = {
    capturedAt: new Date().toISOString(),
    preserveOldArtifacts: true,
    preserveInFlightTasks: true,
    preservePendingApprovals: true,
    canceledTasksPolicy: 'audit_only_no_replay',
    previousBaselineId: current?.baselineId ?? null,
    previousBaselineDigest: current?.baselineDigest ?? null,
    previousEngineDigest: current?.foundry?.engineDigest ?? null,
    previousSolutions: (current?.solutions ?? []).map(s => ({
      ontology: s.ontology,
      version: s.version,
      ontologyRelease: s.ontologyRelease,
      runtimeId: s.runtimeId,
      archiveDigest: s.archiveDigest,
    })),
    previousAgentsDigest: current?.agents?.archiveDigest ?? null,
  };

  const planBody = {
    format: 'mdn-platform-hot-upgrade-plan-v1',
    currentBaselineId: current?.baselineId ?? null,
    currentBaselineDigest: current?.baselineDigest ?? null,
    targetBaselineId: target.baselineId,
    targetBaselineDigest: target.baselineDigest,
    phases,
  };

  return {
    ...planBody,
    planDigest: sha256Hex(canonicalJson(planBody)),
    readyToExecute: targetCheck.ok,
    targetCheck,
    currentCheck,
    rollbackCheckpoint,
  };
}

/**
 * Fail-closed unified hot-cutover executor.
 * Validates preflight and candidate readiness before switching traffic;
 * on any failure after mutation begins, automatically executes reverse rollback hooks
 * while preserving prior artifacts, in-flight tasks, and approvals.
 */
export async function executePlatformHotCutover({ plan, steps, onPhase = null }) {
  if (!plan || !Array.isArray(plan.phases) || plan.phases.length === 0) {
    throw new Error('Hot cutover requires a valid plan with phases');
  }
  if (plan.readyToExecute !== true) {
    const err = new Error('Platform hot cutover blocked: target baseline failed dependency check');
    err.code = 'CUTOVER_PREFLIGHT_BLOCKED';
    err.findings = plan.targetCheck?.findings ?? [];
    throw err;
  }
  if (!steps || typeof steps !== 'object') {
    throw new Error('steps handler map is required');
  }

  // Capture every callback before the first mutation. A later missing step must
  // not strand a partially applied release outside the compensation path.
  const seen = new Set();
  const stages = Array.from(plan.phases, phase => {
    const id = requireNonEmptyString(phase?.id, 'phase.id');
    if (seen.has(id)) throw new Error(`Duplicate phase id: ${id}`);
    seen.add(id);
    const handler = Object.hasOwn(steps, id) && steps[id];
    for (const key of ['apply', 'verify', 'rollback']) {
      if (typeof handler?.[key] !== 'function') throw new Error(`Missing ${key} handler for phase ${id}`);
    }
    if (handler.preflight != null && typeof handler.preflight !== 'function') {
      throw new Error(`Invalid preflight handler for phase ${id}`);
    }
    return {
      phase, preflight: handler.preflight?.bind(handler), apply: handler.apply.bind(handler),
      verify: handler.verify.bind(handler), rollback: handler.rollback.bind(handler),
    };
  });
  if (onPhase !== null && typeof onPhase !== 'function') throw new Error('Invalid onPhase handler');

  const attempted = [];
  const receipts = [];
  for (const { phase, preflight, apply, verify, rollback } of stages) {
    const startedAt = new Date().toISOString();
    try {
      if (preflight) {
        const pre = await preflight(phase);
        if (pre !== true && pre?.ok !== true) {
          throw new Error(pre?.reason || `Preflight failed for ${phase.id}`);
        }
      }
      // apply may throw after a partial mutation. Enqueue exactly once, and
      // retain its checkpoint through verification and receipt persistence.
      const attempt = { phase, rollback, applyResult: null };
      attempted.push(attempt);
      const applyResult = await apply(phase);
      attempt.applyResult = applyResult;
      if (applyResult === false || applyResult?.ok === false) {
        throw new Error(applyResult?.reason || `Apply failed for ${phase.id}`);
      }
      const verifyResult = await verify(phase, applyResult);
      if (verifyResult !== true && verifyResult?.ok !== true) {
        throw new Error(verifyResult?.reason || `Post-switch verification failed for ${phase.id}`);
      }
      const rec = {
        phaseId: phase.id,
        status: 'verified',
        startedAt,
        finishedAt: new Date().toISOString(),
        applyResult,
        verifyResult,
      };
      receipts.push(rec);
      if (onPhase) await onPhase(rec);
    } catch (cause) {
      const rollbackReceipts = [];
      let rollbackOk = true;
      for (const item of attempted.reverse()) {
        try {
          const result = await item.rollback(item.phase, item.applyResult);
          // A command acknowledgement is insufficient. The adapter must read
          // back the previous state and explicitly attest its restoration.
          if (result?.restored !== true || (result.ok !== undefined && result.ok !== true)) {
            throw new Error(result?.reason || `Restoration not confirmed for ${item.phase.id}`);
          }
          rollbackReceipts.push({ phaseId: item.phase.id, status: 'rolled_back', result });
        } catch (rbErr) {
          rollbackOk = false;
          rollbackReceipts.push({
            phaseId: item.phase.id,
            status: 'rollback_failed',
            error: rbErr instanceof Error ? rbErr.message : String(rbErr),
          });
        }
      }
      return {
        ok: false,
        status: attempted.length === 0 ? 'preflight_failed' : rollbackOk ? 'rolled_back' : 'rollback_incomplete',
        failedPhaseId: phase.id,
        error: cause instanceof Error ? cause.message : String(cause),
        planDigest: plan.planDigest,
        receipts,
        rollbackReceipts,
        rollbackCheckpoint: plan.rollbackCheckpoint,
      };
    }
  }

  return {
    ok: true,
    status: 'converged',
    planDigest: plan.planDigest,
    targetBaselineId: plan.targetBaselineId,
    targetBaselineDigest: plan.targetBaselineDigest,
    receipts,
    rollbackReceipts: [],
    rollbackCheckpoint: plan.rollbackCheckpoint,
  };
}

function belowCount(value, expected) {
  return Number.isSafeInteger(value) && value >= 0 && value < expected;
}

// Keep the facts we can validate even when another field is malformed.
// A null value is unknown to the coverage check and rejected by normalizeRuns.
function readRunPin(run) {
  const text = value => typeof value === 'string' ? value.trim() || null : null;
  const release = text(run?.publishedRelease);
  const revision = run?.publishedRevision;
  const generation = text(run?.generation);
  return {
    ontology: text(run?.ontology),
    workflowId: text(run?.workflowId),
    publishedRelease: SHA256_RE.test(release) ? release : null,
    publishedRevision: Number.isSafeInteger(revision) && revision > 0 ? revision : null,
    generation: /^[1-9]\d*$/.test(generation) ? generation : null,
  };
}

// Assign each missing workflow one compatible row. When a group is full,
// search for an earlier assignment we can move, without recursive backtracking.
function assignPartialRun(workflow) {
  const queue = [workflow];
  const predecessor = new Map();
  for (let current of queue) {
    let group = current.options.find(g => g.assigned.size < g.count);
    if (group) {
      while (group) {
        const previous = current.group;
        previous?.assigned.delete(current);
        group.assigned.add(current);
        current.group = group;
        group = previous;
        current = predecessor.get(group);
      }
      return true;
    }
    for (const option of current.options) {
      if (predecessor.has(option)) continue;
      predecessor.set(option, current);
      for (const assigned of option.assigned) queue.push(assigned);
    }
  }
  return false;
}

function partialRunsCoverMissing(pins, expected, covered) {
  // Group equal partial pins by their known fields and values. Each workflow
  // has at most one option per subset of the five fields, even for many retries.
  const projections = new Map();
  const key = (fields, pin) => JSON.stringify(fields.map(field => pin[field]));
  const unmatched = new Set();
  for (const pin of pins) {
    const fields = Object.keys(pin).filter(field => pin[field] !== null);
    const shape = fields.join(',');
    if (!projections.has(shape)) projections.set(shape, { fields, groups: new Map() });
    const { groups } = projections.get(shape);
    const values = key(fields, pin);
    if (!groups.has(values)) groups.set(values, { count: 0, assigned: new Set() });
    const group = groups.get(values);
    group.count++;
    unmatched.add(group);
  }
  // Reserve broader groups for workflows with fewer alternatives.
  const specificFirst = [...projections.values()].sort((a, b) => b.fields.length - a.fields.length);
  for (const [id, workflow] of expected) {
    const options = [];
    for (const { fields, groups } of specificFirst) {
      const group = groups.get(key(fields, workflow));
      if (!group) continue;
      unmatched.delete(group);
      options.push(group);
    }
    if (!covered.has(id) && !assignPartialRun({ options, group: null })) return false;
  }
  // Even a surplus run must be a possible retry of a registered workflow.
  return unmatched.size === 0;
}

// Check explicit coverage independently of metrics, receipt validation and
// other fields that can cause an earlier validation error.
function hasRunCoverageGap(exec, workflows) {
  if (!Array.isArray(exec?.runs)) return false;
  const { runs, executedCount } = exec;
  if (Number.isSafeInteger(executedCount) && executedCount >= 0 && runs.length !== executedCount) return true;
  const identity = w => JSON.stringify([w.ontology, w.workflowId]);
  const expected = new Map(workflows.map(w => [identity(w), w]));
  if (runs.length < expected.size) return true;
  const covered = new Set();
  const partial = [];
  for (const run of runs) {
    const pin = readRunPin(run);
    if (!pin.ontology || !pin.workflowId) {
      partial.push(pin);
      continue;
    }
    const key = identity(pin);
    const workflow = expected.get(key);
    if (!workflow) return true;
    for (const field of ['publishedRelease', 'publishedRevision', 'generation']) {
      if (pin[field] !== null && pin[field] !== workflow[field]) return true;
    }
    covered.add(key);
  }
  if (covered.size + partial.length < expected.size) return true;
  return partial.length > 0 && !partialRunsCoverMissing(partial, expected, covered);
}

/**
 * Validates business-level production acceptance evidence.
 * Explicitly rejects health-only acceptance: requires real workflow execution metrics,
 * before/after comparison, metered token/cost ledger, invariant preservation, and readback.
 */
export function validateBusinessAcceptance(input, expectedBaseline = null) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('Acceptance payload must be a JSON object');
  }
  const format = input.format ?? PLATFORM_ACCEPTANCE_FORMAT;
  if (format !== PLATFORM_ACCEPTANCE_FORMAT) {
    throw new Error(`Unsupported acceptance format: ${format}`);
  }
  const baselineId = requireNonEmptyString(input.baselineId, 'baselineId');
  const baselineDigest = requireSha256(input.baselineDigest, 'baselineDigest');
  if (expectedBaseline) {
    if (expectedBaseline.baselineId !== baselineId || expectedBaseline.baselineDigest !== baselineDigest) {
      throw new Error('Acceptance baselineId/baselineDigest does not match registered baseline');
    }
  }

  const wf = input.workflowsVerified;
  if (!wf || typeof wf !== 'object' || !Number.isSafeInteger(wf.total) || wf.total < 1 ||
      wf.matchedActiveRelease !== wf.total || wf.failed !== 0 ||
      (wf.skipped !== undefined && wf.skipped !== 0) ||
      (expectedBaseline && (!Array.isArray(expectedBaseline.workflows) || wf.total !== expectedBaseline.workflows.length))) {
    throw new Error('workflowsVerified must confirm all published workflows match active release with 0 failures');
  }

  if (expectedBaseline) {
    const releases = new Map(expectedBaseline.solutions?.map(s => [s.ontology, s.ontologyRelease]));
    const seen = new Set();
    for (const workflow of expectedBaseline.workflows) {
      const key = JSON.stringify([workflow.ontology, workflow.workflowId]);
      if (seen.has(key) || !releases.has(workflow.ontology) ||
          releases.get(workflow.ontology) !== workflow.publishedRelease) {
        throw new Error('workflowsVerified requires distinct workflow pins matching the registered solution releases');
      }
      seen.add(key);
    }
  }

  const hasMetrics = value => value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length > 0;
  const exec = input.realExecution;
  if (!exec || typeof exec !== 'object' || !Number.isSafeInteger(exec.executedCount) || exec.executedCount < 1 ||
      (expectedBaseline && exec.executedCount < expectedBaseline.workflows.length) ||
      exec.passedCount !== exec.executedCount || exec.failedCount !== 0 ||
      (exec.skippedCount !== undefined && exec.skippedCount !== 0) ||
      !hasMetrics(exec.beforeMetrics) || !hasMetrics(exec.afterMetrics)) {
    throw new Error('realExecution requires all executions to pass (>0), at least one per registered workflow, 0 failures or skips, and beforeMetrics/afterMetrics (health-only acceptance is rejected)');
  }

  const runs = exec.runs === undefined ? undefined : normalizeRuns(exec.runs);
  if (expectedBaseline && hasRunCoverageGap(exec, expectedBaseline.workflows)) {
    throw new Error('realExecution.runs must cover every workflow pin and match executedCount');
  }

  const cost = input.consumptionAndCost;
  if (!cost || typeof cost !== 'object' || !Number.isSafeInteger(cost.meteredCalls) || cost.meteredCalls < 1 ||
      !Number.isSafeInteger(cost.promptTokens) || cost.promptTokens < 0 ||
      !Number.isSafeInteger(cost.completionTokens) || cost.completionTokens < 0 ||
      cost.promptTokens + cost.completionTokens === 0 ||
      typeof cost.estimatedUsd !== 'number' || cost.estimatedUsd < 0 || !Number.isFinite(cost.estimatedUsd)) {
    throw new Error('consumptionAndCost requires meteredCalls >= 1, promptTokens, completionTokens, and finite non-negative estimatedUsd');
  }
  const ledgerDigest = requireSha256(cost.ledgerDigest, 'consumptionAndCost.ledgerDigest');

  const inv = input.invariantsPreserved;
  if (!inv || typeof inv !== 'object' || inv.approvalsPreserved !== true ||
      inv.canceledTasksNotReplayed !== true || inv.rollbackVerified !== true) {
    throw new Error('invariantsPreserved must confirm approvalsPreserved, canceledTasksNotReplayed, and rollbackVerified');
  }

  const rb = input.independentReadback;
  if (!rb || typeof rb !== 'object' || !Array.isArray(rb.servicesChecked) || rb.servicesChecked.length === 0 ||
      rb.servicesChecked.some(service => typeof service !== 'string' || !service.trim())) {
    throw new Error('independentReadback requires verifiedAt and non-empty servicesChecked');
  }
  const verifiedAt = rb.verifiedAt;
  if (typeof verifiedAt !== 'string' || !verifiedAt.trim()) {
    throw new Error('independentReadback.verifiedAt must be a non-empty string');
  }
  if (parseVerifiedAtMs(verifiedAt) === null) {
    throw new Error('independentReadback.verifiedAt must be a valid ISO timestamp');
  }

  const normalized = {
    format: PLATFORM_ACCEPTANCE_FORMAT,
    baselineId,
    baselineDigest,
    scope: input.scope ? String(input.scope).trim() : 'production_isolated_acceptance',
    workflowsVerified: {
      total: wf.total,
      matchedActiveRelease: wf.matchedActiveRelease,
      failed: wf.failed,
    },
    realExecution: {
      executedCount: exec.executedCount,
      passedCount: exec.passedCount,
      failedCount: exec.failedCount,
      beforeMetrics: exec.beforeMetrics,
      afterMetrics: exec.afterMetrics,
      ...(runs === undefined ? {} : { runs }),
    },
    consumptionAndCost: {
      meteredCalls: cost.meteredCalls,
      promptTokens: cost.promptTokens,
      completionTokens: cost.completionTokens,
      estimatedUsd: cost.estimatedUsd,
      currency: cost.currency ? String(cost.currency) : 'USD',
      ledgerDigest,
    },
    invariantsPreserved: {
      approvalsPreserved: true,
      canceledTasksNotReplayed: true,
      rollbackVerified: true,
    },
    independentReadback: {
      verifiedAt,
      servicesChecked: rb.servicesChecked.map(String),
    },
    evidencePath: input.evidencePath ? String(input.evidencePath) : null,
  };

  return {
    ...normalized,
    acceptanceDigest: sha256Hex(canonicalJson(normalized)),
  };
}

// A reported failure for this exact manifest revokes an earlier green
// receipt. Return its validation error so the caller can commit the revocation
// and its audit event *before* rejecting the request.
export function evaluateAcceptanceSubmission(input, manifest, row, nowMs = Date.now()) {
  const latestId = row?.latest_acceptance_id ?? null;
  const prior = row?.readback_watermark_ms == null ? -Infinity : Number(row.readback_watermark_ms);
  if (!Number.isFinite(nowMs) || Number.isNaN(prior)) throw new Error('Invalid acceptance clock');
  let validated;
  try {
    validated = validateBusinessAcceptance(input, manifest);
  } catch (error) {
    if ((input?.format ?? PLATFORM_ACCEPTANCE_FORMAT) !== PLATFORM_ACCEPTANCE_FORMAT ||
        typeof input?.baselineId !== 'string' || input.baselineId.trim() !== manifest.baselineId ||
        typeof input.baselineDigest !== 'string' || input.baselineDigest.trim() !== manifest.baselineDigest) {
      throw error;
    }
    const wf = input.workflowsVerified;
    const exec = input.realExecution;
    const inv = input.invariantsPreserved;
    const positive = n => Number.isSafeInteger(n) && n > 0;
    const required = Math.max(1, manifest.workflows.length);
    const negative = hasRunCoverageGap(exec, manifest.workflows) ||
      belowCount(wf?.total, required) || belowCount(exec?.executedCount, required) ||
      // A malformed total cannot hide a shortfall against independently known counts.
      belowCount(wf?.matchedActiveRelease, required) || belowCount(exec?.passedCount, required) ||
      (Array.isArray(exec?.runs) && belowCount(exec.passedCount, exec.runs.length)) ||
      positive(wf?.failed) || positive(wf?.skipped) ||
      positive(exec?.failedCount) || positive(exec?.skippedCount) ||
      (positive(exec?.executedCount) && belowCount(exec.passedCount, exec.executedCount)) ||
      (positive(wf?.total) && belowCount(wf.matchedActiveRelease, wf.total)) ||
      inv?.approvalsPreserved === false || inv?.canceledTasksNotReplayed === false || inv?.rollbackVerified === false;
    if (!negative) throw error;
    // Repeated failures advance the floor even when no active receipt remains.
    const at = parseVerifiedAtMs(input.independentReadback?.verifiedAt);
    const watermarkMs = Math.max(prior, at !== null && at <= nowMs ? at : nowMs);
    return {
      error,
      watermarkMs,
      invalidation: {
        watermarkMs,
        baselineId: manifest.baselineId,
        baselineDigest: manifest.baselineDigest,
        invalidatedAcceptanceId: latestId,
        reason: 'negative_business_evidence',
        submissionDigest: sha256Hex(canonicalJson(input)),
      },
    };
  }
  const watermarkMs = parseVerifiedAtMs(validated.independentReadback.verifiedAt);
  if (watermarkMs === null || watermarkMs > nowMs || watermarkMs <= prior) {
    throw new Error('independentReadback.verifiedAt must be newer than the last observation and not in the future');
  }
  return { validated, watermarkMs };
}

// The rule/installation owns the policy. A receipt cannot loosen the latency budget or
// declare a smaller set of services to be sufficient for promotion or rollout.
export function validateBusinessGate(gate) {
  if (!gate || typeof gate !== 'object' || Array.isArray(gate) ||
      Object.keys(gate).some(k => !['baselineId', 'baselineDigest', 'scope', 'requiredServices', 'maxAgeSeconds', 'maxP95Ratio'].includes(k))) {
    throw new Error('Invalid businessGate policy');
  }
  const baselineId = requireNonEmptyString(gate.baselineId, 'businessGate.baselineId');
  if (!ID_RE.test(baselineId)) throw new Error('Invalid businessGate.baselineId');
  const baselineDigest = requireSha256(gate.baselineDigest, 'businessGate.baselineDigest');
  const scope = requireNonEmptyString(gate.scope, 'businessGate.scope');
  if (!Array.isArray(gate.requiredServices) || !gate.requiredServices.length) {
    throw new Error('businessGate.requiredServices must be non-empty');
  }
  const requiredServices = gate.requiredServices.map(s => requireNonEmptyString(s, 'businessGate.requiredServices')).sort();
  const { maxAgeSeconds, maxP95Ratio } = gate;
  if (!Number.isSafeInteger(maxAgeSeconds) || maxAgeSeconds < 1 ||
      !Number.isFinite(maxP95Ratio) || maxP95Ratio <= 0) {
    throw new Error('businessGate requires a positive integer maxAgeSeconds and a positive maxP95Ratio');
  }
  return { baselineId, baselineDigest, scope, requiredServices, maxAgeSeconds, maxP95Ratio };
}

function normalizeRuns(runs) {
  if (!Array.isArray(runs)) throw new Error('realExecution.runs must be an array');
  return runs.map(r => {
    const pin = readRunPin(r);
    for (const [field, value] of Object.entries(pin)) {
      if (value === null) throw new Error(`run.${field} is missing or invalid`);
    }
    return {
      ...pin,
      runId: requireNonEmptyString(r.runId, 'run.runId'),
      consumerReceiptDigest: requireSha256(r.consumerReceiptDigest, 'run.consumerReceiptDigest'),
    };
  });
}

export function assertPromotionEvidence({ businessGate, baseline, acceptance, release, toChannel, nowMs = Date.now() }) {
  const gate = validateBusinessGate(businessGate);
  if (!baseline || !acceptance) throw new Error('Missing baseline or business acceptance');
  const manifest = validatePlatformBaseline(baseline);
  if (manifest.baselineId !== gate.baselineId || manifest.baselineDigest !== gate.baselineDigest ||
      manifest.channel !== toChannel || ![...manifest.solutions, manifest.agents].some(s =>
        s && s.solutionId === release.solution && s.version === release.solutionVersion &&
        s.archiveDigest && s.archiveDigest === release.archiveDigest)) {
    throw new Error('Promotion target does not match the pinned baseline');
  }
  const evidence = validateBusinessAcceptance(acceptance, manifest);
  if (evidence.scope !== gate.scope) throw new Error('Acceptance scope mismatch');
  const { verifiedAt, servicesChecked } = evidence.independentReadback;
  const verifiedAtMs = parseVerifiedAtMs(verifiedAt);
  const age = verifiedAtMs === null ? NaN : nowMs - verifiedAtMs;
  if (!Number.isFinite(age) || age < 0 || age > gate.maxAgeSeconds * 1000) {
    throw new Error('Stale, invalid or future independent readback');
  }
  if (gate.requiredServices.some(s => !servicesChecked.includes(s))) {
    throw new Error('Missing required service readback');
  }
  const { runs, executedCount, beforeMetrics, afterMetrics } = evidence.realExecution;
  const before = beforeMetrics.p95Ms;
  const after = afterMetrics.p95Ms;
  if (!Number.isFinite(before) || before <= 0 || !Number.isFinite(after) || after <= 0 ||
      after / before > gate.maxP95Ratio) {
    throw new Error('Missing or regressed p95Ms');
  }
  if (!runs || runs.length !== executedCount || new Set(runs.map(r => r.runId)).size !== executedCount ||
      new Set(runs.map(r => r.consumerReceiptDigest)).size !== executedCount) {
    throw new Error('Each execution requires a distinct run and consumer receipt');
  }
  return true;
}

export class PromotionBlocked extends Error {}

// Re-read the rule inside the release update transaction. The reconciler may
// have evaluated health before an operator changed or disabled the rule.
export function promotionGateForRule(row, autoRule) {
  if (autoRule && (!row || !row.enabled || row.id !== autoRule.id ||
      row.min_healthy_installations !== autoRule.minHealthyInstallations ||
      row.soak_seconds !== autoRule.soakSeconds || row.from_channel !== autoRule.fromChannel)) {
    throw new PromotionBlocked('Channel rule changed during reconciliation');
  }
  if (row?.business_gate_json == null) return null;
  return typeof row.business_gate_json === 'string' ? JSON.parse(row.business_gate_json) : row.business_gate_json;
}

export function verifyStoredPromotion(gate, record, candidate, toChannel, nowMs = Date.now()) {
  try {
    const decode = value => typeof value === 'string' ? JSON.parse(value) : value;
    const baseline = decode(record?.manifest_json);
    const acceptance = decode(record?.acceptance_json);
    const release = {
      solution: candidate.solution,
      solutionVersion: candidate.solution_version ?? candidate.solutionVersion,
      archiveDigest: candidate.archive_digest ?? candidate.archiveDigest,
    };
    assertPromotionEvidence({ businessGate: gate, baseline, acceptance, release, toChannel, nowMs });
    const digest = validateBusinessAcceptance(acceptance, baseline).acceptanceDigest;
    if (record.baseline_digest !== gate.baselineDigest || record.acceptance_digest !== digest) {
      throw new Error('Stored business evidence digest mismatch');
    }
    return {
      baselineDigest: gate.baselineDigest,
      acceptanceDigest: digest,
      acceptanceId: record.latest_acceptance_id,
    };
  } catch (error) {
    throw new PromotionBlocked(error.message);
  }
}
