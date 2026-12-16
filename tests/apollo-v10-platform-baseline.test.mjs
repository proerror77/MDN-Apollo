import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createApolloHubServer } from '../hub.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';
import {
  checkPlatformBaseline,
  computeOntologyRuntimeId,
  executePlatformHotCutover,
  planPlatformHotUpgrade,
  validateBusinessAcceptance,
  validatePlatformBaseline,
} from '../platform-baseline.mjs';

const sha = s => createHash('sha256').update(s).digest('hex');

function makeBaseline(overrides = {}) {
  const engineDigest = overrides.engineDigest ?? '0f464f4ad1856dadf55ab572003cd44802517b095081a316d55fc14a6c8de384';
  const companyImpl = 'c38ca0439d2f34126668e4e725276bb3f21056170a485af7c4fd31e6bbb91c50';
  const mondayImpl = sha('monday-2.5.0-impl');
  const companyRel = overrides.companyRelease ?? sha('company-0.8.5-on-6d3fcd7');
  const mondayRel = overrides.mondayRelease ?? sha('monday-2.5.0-on-6d3fcd7');
  const companyRt = overrides.companyRuntimeId ?? computeOntologyRuntimeId(engineDigest, companyImpl);
  const mondayRt = overrides.mondayRuntimeId ?? computeOntologyRuntimeId(engineDigest, mondayImpl);
  const companyArchive = overrides.companyArchive ?? sha('company-0.8.5-archive');
  const mondayArchive = overrides.mondayArchive ?? sha('monday-2.5.0-archive');
  const agentsArchive = overrides.agentsArchive ?? sha('agents-edb3354c-archive');

  return {
    baselineId: overrides.baselineId ?? 'mdn-baseline-2026-12-16',
    name: 'MDN Unified Baseline 2026-12-16',
    stage: 'production',
    channel: 'release',
    apollo: { version: '0.10.0', commitSha: '23ff010' },
    foundry: { version: '0.20.2', commitSha: '6d3fcd7', engineDigest, engineName: 'foundry-0.20.2-6d3fcd7-0f464f4a' },
    solutions: [
      {
        solutionId: 'mdn-company-workshop',
        ontology: 'MDNCompany',
        version: '0.8.5',
        apolloInstallationId: 'mdn-company-local',
        archiveDigest: companyArchive,
        ontologyRelease: companyRel,
        definitionDigest: 'febe55b9da56ac554569e9edce01e7756de3ccab7d0e459e62a113713d1a9e70',
        implementationSha256: companyImpl,
        runtimeId: companyRt,
        requiresLocalHttpCompute: true,
      },
      {
        solutionId: 'monday-v2',
        ontology: 'MondayV2',
        version: '2.5.0',
        archiveDigest: mondayArchive,
        ontologyRelease: mondayRel,
        definitionDigest: '8c9e5d3f27c8afc145ba27c3370dbfe13553386d90bdeec3057c55681b000e78',
        implementationSha256: mondayImpl,
        runtimeId: mondayRt,
        missingRoleGrants: overrides.mondayMissingGrants ?? [],
      },
    ],
    agents: {
      installationId: 'mdn-agents-local',
      solutionId: 'mdn-agents',
      version: '0.3.0+git.edb3354c',
      sourceGitSha: 'edb3354c',
      archiveDigest: agentsArchive,
      migrationsApplied: 105,
      dependencyOntology: 'MDNCompany',
      dependencyRelease: overrides.agentsDepRelease ?? companyRel,
      dependencyRuntimeId: overrides.agentsDepRuntime ?? companyRt,
    },
    workflows: [
      {
        ontology: 'MDNCompany',
        workflowId: '6a672dca-7922-4cf4-8c3d-a6940481abd1',
        name: 'SeoIndexRegressionWorkflow',
        revision: 3,
        publishedRevision: 3,
        publishedRelease: overrides.workflowRelease ?? companyRel,
        generation: '3',
      },
    ],
    schedules: [
      {
        id: 'com.mandonothing.mdn-evolve.discovery',
        ontology: 'MDNCompany',
        pinnedRelease: overrides.scheduleRelease ?? companyRel,
        enabled: true,
      },
    ],
  };
}

test('computeOntologyRuntimeId matches MDN-Foundry canonical digest', () => {
  // Known live value from MDNCompany 0.8.5 on engine bd9a6fd (83c9f33e...)
  const engine = '83c9f33ee00e1f8d480ed1701cc870e722042b26364215e6a28d0f9cdea5963c';
  const impl = 'c38ca0439d2f34126668e4e725276bb3f21056170a485af7c4fd31e6bbb91c50';
  assert.equal(
    computeOntologyRuntimeId(engine, impl),
    'd5c9907e5a2a2d92ec6dfaa3c8a32bc9be3d27d3ced1025bdcecdaec9fe3b395',
  );
});

test('checkPlatformBaseline detects drift across engine, workflows, Apollo, Agents, schedules, role grants & queues', () => {
  const staleRel = sha('old-0.8.4-release');
  const drifted = makeBaseline({
    companyRuntimeId: sha('stale-engine-runtime'),
    workflowRelease: staleRel,
    agentsDepRelease: staleRel,
    scheduleRelease: staleRel,
    mondayMissingGrants: ['MondayV2/action/ReviewOpportunityCandidate'],
  });
  const res = checkPlatformBaseline(drifted, {
    installations: [
      {
        installationId: 'mdn-company-local',
        desiredSolutionVersion: '0.8.4',
        desiredArchiveDigest: sha('old-0.8.4-archive'),
        actual: { solutionVersion: '0.8.4' },
        health: { status: 'degraded' },
      },
    ],
    queueHealth: { otherBlockers: 5, indexErrors: 1 },
    runtimeCapabilities: { workerAllowLocalHttp: true, indexerAllowLocalHttp: false },
  });
  assert.equal(res.ok, false);
  const codes = new Set(res.findings.map(f => f.code));
  for (const expected of [
    'RUNTIME_ID_MISMATCH',
    'MISSING_ROLE_GRANTS',
    'APOLLO_VERSION_DRIFT',
    'APOLLO_DIGEST_DRIFT',
    'APOLLO_ACTUAL_VERSION_DRIFT',
    'APOLLO_INSTALLATION_UNHEALTHY',
    'MISSING_LOCAL_HTTP_FORWARDING',
    'WORKFLOW_RELEASE_DRIFT',
    'AGENTS_DEPENDENCY_RELEASE_DRIFT',
    'SCHEDULE_PIN_DRIFT',
    'BLOCKING_WORKFLOW_RUNS',
    'INDEX_ERRORS',
  ]) {
    assert.ok(codes.has(expected), `Expected finding ${expected}, got ${[...codes].join(',')}`);
  }
});

test('planPlatformHotUpgrade and executePlatformHotCutover auto-rollback on post-switch verification failure', async () => {
  const prev = makeBaseline({
    baselineId: 'mdn-baseline-prev',
    engineDigest: '83c9f33ee00e1f8d480ed1701cc870e722042b26364215e6a28d0f9cdea5963c',
    companyRelease: sha('company-prev'),
    mondayRelease: sha('monday-prev'),
    agentsArchive: sha('agents-prev'),
  });
  const next = makeBaseline({ baselineId: 'mdn-baseline-next' });
  const plan = planPlatformHotUpgrade({
    currentBaseline: prev,
    targetBaseline: next,
    context: {
      queueHealth: { otherBlockers: 0, indexErrors: 0 },
      runtimeCapabilities: { workerAllowLocalHttp: true, indexerAllowLocalHttp: true },
    },
  });
  assert.equal(plan.readyToExecute, true);
  assert.equal(plan.rollbackCheckpoint.preservePendingApprovals, true);
  assert.equal(plan.rollbackCheckpoint.canceledTasksPolicy, 'audit_only_no_replay');

  const log = [];
  const steps = {};
  for (const phase of plan.phases) {
    steps[phase.id] = {
      preflight: async () => ({ ok: true }),
      apply: async () => {
        log.push(`apply:${phase.id}`);
        return { applied: phase.id };
      },
      verify: async () => {
        if (phase.id === 'P4_WORKFLOW_REPIN') {
          return { ok: false, reason: 'simulated_workflow_readback_mismatch' };
        }
        return { ok: true };
      },
      rollback: async () => {
        log.push(`rollback:${phase.id}`);
        return { restored: true };
      },
    };
  }

  const outcome = await executePlatformHotCutover({ plan, steps });
  assert.equal(outcome.ok, false);
  assert.equal(outcome.status, 'rolled_back');
  assert.equal(outcome.failedPhaseId, 'P4_WORKFLOW_REPIN');
  assert.ok(log.includes('rollback:P4_WORKFLOW_REPIN'));
  assert.ok(log.includes('rollback:P3_SOLUTIONS_AND_ALIGNMENTS'));
  assert.ok(log.includes('rollback:P2_FOUNDRY_SHARED_ENGINE'));
  // Ensure reverse rollback order
  assert.ok(log.indexOf('rollback:P4_WORKFLOW_REPIN') < log.indexOf('rollback:P2_FOUNDRY_SHARED_ENGINE'));
});

test('validateBusinessAcceptance rejects health-only checks and accepts full business + cost evidence', () => {
  const baseline = validatePlatformBaseline(makeBaseline());
  assert.throws(
    () => validateBusinessAcceptance({
      baselineId: baseline.baselineId,
      baselineDigest: baseline.baselineDigest,
      workflowsVerified: { total: 15, matchedActiveRelease: 15, failed: 0 },
      realExecution: { executedCount: 0, passedCount: 0, failedCount: 0 },
      consumptionAndCost: { meteredCalls: 0, promptTokens: 0, completionTokens: 0, estimatedUsd: 0, ledgerDigest: sha('empty') },
      invariantsPreserved: { approvalsPreserved: true, canceledTasksNotReplayed: true, rollbackVerified: true },
      independentReadback: { verifiedAt: new Date().toISOString(), servicesChecked: ['apollo'] },
    }, baseline),
    /health-only acceptance is rejected/i,
  );

  const valid = validateBusinessAcceptance({
    baselineId: baseline.baselineId,
    baselineDigest: baseline.baselineDigest,
    workflowsVerified: { total: 15, matchedActiveRelease: 15, failed: 0 },
    realExecution: {
      executedCount: 102,
      passedCount: 102,
      failedCount: 0,
      beforeMetrics: { actions: 102, edits: 36, passRate: 1.0, p50Ms: 26.3 },
      afterMetrics: { actions: 54, edits: 36, passRate: 1.0, p50Ms: 25.1 },
    },
    consumptionAndCost: {
      meteredCalls: 6,
      promptTokens: 6069,
      completionTokens: 1088,
      estimatedUsd: 0.001563,
      currency: 'USD',
      ledgerDigest: sha('ledger-bytes'),
    },
    invariantsPreserved: {
      approvalsPreserved: true,
      canceledTasksNotReplayed: true,
      rollbackVerified: true,
    },
    independentReadback: {
      verifiedAt: new Date().toISOString(),
      servicesChecked: ['apollo-hub', 'foundry-company', 'foundry-monday', 'mdn-agents', 'evolve-discovery'],
    },
  }, baseline);
  assert.match(valid.acceptanceDigest, /^[a-f0-9]{64}$/);
});

test('Apollo Hub HTTP API persists platform baselines, plans upgrades, records business acceptance & keeps audit chain valid', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-platform-baseline-'));
  const token = 'test-op-token-platform-baseline-12345678';
  const hub = createApolloHubServer({
    dbPath: join(dir, 'fleet.sqlite'),
    artifactDir: join(dir, 'artifacts'),
    operatorToken: token,
    reconcileIntervalMs: 600_000,
  });
  const addr = await hub.start(0, '127.0.0.1');
  try {
    const baseUrl = `http://${addr.host}:${addr.port}`;
    const req = async (method, path, body) => {
      const r = await fetch(`${baseUrl}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          ...(body ? { 'content-type': 'application/json' } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
      });
      return { status: r.status, body: await r.json() };
    };

    const baseline = makeBaseline();
    const reg = await req('POST', '/api/v1/platform/baselines', baseline);
    assert.equal(reg.status, 201);
    assert.equal(reg.body.baselineId, baseline.baselineId);
    assert.equal(reg.body.status, 'registered');

    const chk = await req('POST', '/api/v1/platform/baselines/check', {
      baseline,
      runtimeContext: {
        queueHealth: { otherBlockers: 0, indexErrors: 0 },
        runtimeCapabilities: { workerAllowLocalHttp: true, indexerAllowLocalHttp: true },
      },
    });
    assert.equal(chk.status, 200);
    assert.equal(chk.body.ok, true);

    const plan = await req('POST', '/api/v1/platform/baselines/plan', {
      targetBaseline: baseline,
      runtimeContext: {
        queueHealth: { otherBlockers: 0, indexErrors: 0 },
        runtimeCapabilities: { workerAllowLocalHttp: true, indexerAllowLocalHttp: true },
      },
    });
    assert.equal(plan.status, 200);
    assert.equal(plan.body.readyToExecute, true);
    assert.ok(plan.body.phases.length >= 4);

    const acc = await req('POST', `/api/v1/platform/baselines/${baseline.baselineId}/acceptance`, {
      baselineId: baseline.baselineId,
      baselineDigest: reg.body.baselineDigest,
      workflowsVerified: { total: 15, matchedActiveRelease: 15, failed: 0 },
      realExecution: {
        executedCount: 102,
        passedCount: 102,
        failedCount: 0,
        beforeMetrics: { actions: 102, edits: 36 },
        afterMetrics: { actions: 54, edits: 36 },
      },
      consumptionAndCost: {
        meteredCalls: 6,
        promptTokens: 6069,
        completionTokens: 1088,
        estimatedUsd: 0.001563,
        ledgerDigest: sha('real-ledger'),
      },
      invariantsPreserved: { approvalsPreserved: true, canceledTasksNotReplayed: true, rollbackVerified: true },
      independentReadback: { verifiedAt: new Date().toISOString(), servicesChecked: ['apollo', 'foundry', 'agents'] },
    });
    assert.equal(acc.status, 201);
    assert.equal(acc.body.status, 'accepted');

    const detail = await req('GET', `/api/v1/platform/baselines/${baseline.baselineId}`);
    assert.equal(detail.status, 200);
    assert.equal(detail.body.status, 'accepted');
    assert.equal(detail.body.acceptances.length, 1);

    const overview = await req('GET', '/api/v1/overview');
    assert.equal(overview.status, 200);
    assert.equal(overview.body.summary.platformBaselines, 1);

    const audit = await req('GET', '/api/v1/audit/verify');
    assert.equal(audit.status, 200);
    assert.equal(audit.body.valid, true);
  } finally {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('checkPlatformBaseline validates nested live registry.status() desired/actual/health shapes for solutions and agents', () => {
  const baseline = makeBaseline();
  const companySol = baseline.solutions.find(s => s.ontology === 'MDNCompany');
  const mondaySol = baseline.solutions.find(s => s.ontology === 'MondayV2');

  const aligned = checkPlatformBaseline(baseline, {
    installations: [
      {
        installationId: 'mdn-company-local',
        desired: { solutionVersion: companySol.version, archiveDigest: companySol.archiveDigest },
        actual: { solutionVersion: companySol.version, archiveDigest: companySol.archiveDigest },
        healthStatus: 'healthy',
      },
      {
        installationId: 'mdn-agents-local',
        desired: { solutionVersion: baseline.agents.version, archiveDigest: baseline.agents.archiveDigest },
        actual: { solutionVersion: baseline.agents.version, archiveDigest: baseline.agents.archiveDigest },
        healthStatus: 'healthy',
      },
    ],
    releases: [
      { archiveDigest: companySol.archiveDigest },
      { archiveDigest: mondaySol.archiveDigest },
      { archiveDigest: baseline.agents.archiveDigest },
    ],
    queueHealth: { otherBlockers: 0, indexErrors: 0 },
    runtimeCapabilities: { workerAllowLocalHttp: true, indexerAllowLocalHttp: true },
  });
  assert.equal(aligned.ok, true, JSON.stringify(aligned.findings));
  assert.equal(aligned.blockingCount, 0);

  const driftedAgents = checkPlatformBaseline(baseline, {
    installations: [
      {
        installationId: 'mdn-agents-local',
        desired: { solutionVersion: '0.3.0+git.oldsha', archiveDigest: sha('old-agents') },
        actual: { solutionVersion: '0.3.0+git.oldsha' },
        healthStatus: 'degraded',
      },
    ],
  });
  assert.equal(driftedAgents.ok, false);
  const agentCodes = new Set(driftedAgents.findings.map(f => f.code));
  assert.ok(agentCodes.has('APOLLO_VERSION_DRIFT'));
  assert.ok(agentCodes.has('APOLLO_DIGEST_DRIFT'));
  assert.ok(agentCodes.has('APOLLO_ACTUAL_VERSION_DRIFT'));
  assert.ok(agentCodes.has('APOLLO_INSTALLATION_UNHEALTHY'));
});

test(
  'PgFleetRegistry persists platform baselines, acceptances, and audit chain on PostgreSQL',
  { skip: !process.env.APOLLO_TEST_DATABASE_URL ? 'APOLLO_TEST_DATABASE_URL not set' : false },
  async () => {
    const schema = `apollo_pb_${Date.now().toString(36)}`;
    const registry = new PgFleetRegistry(process.env.APOLLO_TEST_DATABASE_URL, {
      schema,
      requireSignature: false,
    });
    await registry.initialize();
    try {
      const baseline = validatePlatformBaseline(makeBaseline({ baselineId: `pg-${schema}` }));
      const reg = await registry.registerPlatformBaseline(baseline, { actor: 'ci-test' });
      assert.equal(reg.baselineId, baseline.baselineId);
      assert.equal(reg.status, 'registered');

      const acc = await registry.recordPlatformAcceptance(baseline.baselineId, {
        baselineId: baseline.baselineId,
        baselineDigest: reg.baselineDigest,
        workflowsVerified: { total: 15, matchedActiveRelease: 15, failed: 0 },
        realExecution: {
          executedCount: 102,
          passedCount: 102,
          failedCount: 0,
          beforeMetrics: { actions: 102 },
          afterMetrics: { actions: 54 },
        },
        consumptionAndCost: {
          meteredCalls: 6,
          promptTokens: 5472,
          completionTokens: 870,
          estimatedUsd: 0.00117346,
          ledgerDigest: sha('pg-ledger'),
        },
        invariantsPreserved: { approvalsPreserved: true, canceledTasksNotReplayed: true, rollbackVerified: true },
        independentReadback: { verifiedAt: new Date().toISOString(), servicesChecked: ['apollo-hub'] },
      }, { actor: 'ci-test' });
      assert.equal(acc.status, 'accepted');

      const fetched = await registry.getPlatformBaseline(baseline.baselineId);
      assert.equal(fetched.status, 'accepted');
      assert.equal(fetched.acceptances.length, 1);

      const list = await registry.listPlatformBaselines({ stage: 'production' });
      assert.equal(list.length, 1);

      const audit = await registry.verifyAuditChain();
      assert.equal(audit.valid, true);
    } finally {
      await registry.pool.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`).catch(() => {});
      await registry.close();
    }
  },
);
