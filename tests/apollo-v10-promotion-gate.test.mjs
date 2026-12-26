import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { FleetRegistry } from '../fleet.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';
import { ApolloReconciler } from '../reconciler.mjs';
import { buildFleetReport } from '../fleet-report.mjs';
import { assertPromotionEvidence, validatePlatformBaseline } from '../platform-baseline.mjs';
import { migrateSqliteToPostgres } from '../scripts/migrate-sqlite-to-pg.mjs';

const sha = s => createHash('sha256').update(s).digest('hex');
const url = process.env.APOLLO_TEST_DATABASE_URL;
const release = { solution: 'demo', solutionVersion: '1.0.0', archiveDigest: sha('artifact'), channel: 'dev' };
const rule = { solution: release.solution, fromChannel: 'dev', toChannel: 'release', soakSeconds: 0 };
const baseline = validatePlatformBaseline({
  baselineId: 'demo-pilot', channel: rule.toChannel, stage: 'staging',
  apollo: { version: '1.0.0' }, foundry: { version: '1.0.0', engineDigest: sha('engine') },
  solutions: [{
    solutionId: release.solution, version: release.solutionVersion, archiveDigest: release.archiveDigest,
    ontology: 'Demo', ontologyRelease: sha('release'), definitionDigest: sha('def'), runtimeId: sha('runtime'),
  }],
  workflows: ['a', 'b'].map(workflowId => ({
    ontology: 'Demo', workflowId, name: workflowId, publishedRelease: sha('release'), publishedRevision: 2, generation: '3',
  })),
});
const { baselineId, baselineDigest } = baseline;
const businessGate = {
  baselineId, baselineDigest, scope: 'isolated', requiredServices: ['agents', 'apollo', 'foundry'],
  maxAgeSeconds: 600, maxP95Ratio: 1.25,
};
function evidence(verifiedAt = new Date().toISOString()) {
  return {
    baselineId, baselineDigest, scope: businessGate.scope,
    workflowsVerified: { total: 2, matchedActiveRelease: 2, failed: 0 },
    realExecution: {
      executedCount: 2, passedCount: 2, failedCount: 0, beforeMetrics: { p95Ms: 100 }, afterMetrics: { p95Ms: 125 },
      runs: baseline.workflows.map(w => ({ ...w, runId: w.name, consumerReceiptDigest: sha(w.name) })),
    },
    consumptionAndCost: { meteredCalls: 2, promptTokens: 10, completionTokens: 5, estimatedUsd: 0.01, ledgerDigest: sha('cost') },
    invariantsPreserved: { approvalsPreserved: true, canceledTasksNotReplayed: true, rollbackVerified: true },
    independentReadback: { verifiedAt, servicesChecked: [...businessGate.requiredServices] },
  };
}

test('binds release, scope, coverage, readback, and p95 to operator policy', () => {
  const params = { businessGate, baseline, release, toChannel: rule.toChannel, acceptance: evidence() };
  assert.equal(assertPromotionEvidence(params), true);
  for (const patch of [
    { toChannel: 'rc' }, { release: { ...release, archiveDigest: sha('other') } },
    { release: { ...release, solutionVersion: '2.0.0' } },
    { businessGate: { ...businessGate, requiredServices: [] } }, { businessGate: { ...businessGate, maxP95Ratio: Infinity } },
    { baseline: { ...baseline, name: 'replaced' } },
  ]) assert.throws(() => assertPromotionEvidence({ ...params, ...patch }));
  for (const change of [
    a => { a.scope = 'different'; },
    a => { a.independentReadback.verifiedAt = 0; },
    a => { a.independentReadback.verifiedAt = '0'; },
    a => { a.independentReadback.verifiedAt = -1; },
    a => { a.independentReadback.verifiedAt = '-1'; },
    a => { a.independentReadback.verifiedAt = '1969-12-31T23:59:59Z'; },
    a => { a.independentReadback.verifiedAt = '1970-01-01T00:00:00+01:00'; },
    a => { a.independentReadback.verifiedAt = '2026-02-31T00:00:00Z'; },
    a => { a.independentReadback.verifiedAt = '2026-12-26T12:00:00'; },
    a => { a.independentReadback.verifiedAt = '2026-12-26T12:00:00+25:00'; },
    a => { a.independentReadback.verifiedAt = '2020-01-01T00:00:00.000Z'; },
    a => { a.independentReadback.verifiedAt = '2999-01-01T00:00:00.000Z'; },
    a => { a.independentReadback.servicesChecked.pop(); },
    a => { a.realExecution.afterMetrics.p95Ms = 10000; },
    a => { a.realExecution.beforeMetrics = { n: 1 }; },
    a => { a.realExecution.runs[1].generation = '2'; },
    a => { a.realExecution.runs[1].workflowId = 'a'; },
    a => { a.realExecution.runs[1].runId = 'a'; },
    a => { a.realExecution.runs[1].consumerReceiptDigest = sha('a'); },
    a => { a.realExecution.runs.pop(); a.realExecution.executedCount = a.realExecution.passedCount = 1; },
    a => { delete a.realExecution.runs; },
  ]) {
    const acceptance = evidence();
    change(acceptance);
    assert.throws(() => assertPromotionEvidence({ ...params, acceptance }), undefined, String(change));
  }
});

function sqlite(t, options = {}) {
  const root = mkdtempSync(join(tmpdir(), 'gate-'));
  const sqlitePath = join(root, 'fleet.sqlite');
  const registry = new FleetRegistry(sqlitePath, options);
  t.after(() => { registry.close(); rmSync(root, { recursive: true, force: true }); });
  return { registry, sqlitePath };
}
async function postgres(t, options = {}) {
  const schema = 'gate_' + randomUUID().replaceAll('-', '');
  const registry = new PgFleetRegistry(url, { schema, ...options });
  await registry.initialize();
  t.after(async () => {
    try { await registry.pool.query(`DROP SCHEMA "${schema}" CASCADE`); } finally { await registry.close(); }
  });
  return registry;
}

async function prepare(registry) {
  await registry.registerRelease(release);
  await registry.setChannelRule({ ...rule, businessGate });
  await registry.registerPlatformBaseline(baseline);
}

for (const backend of ['sqlite', 'pg']) {
  test(backend + ': healthy signed canary stays blocked until fresh complete evidence, recall still wins',
    { skip: backend === 'pg' && !url }, async t => {
      const registry = backend === 'pg' ? await postgres(t) : sqlite(t).registry;
      await prepare(registry);
      const saved = await registry.setChannelRule(rule);
      assert.deepEqual(saved.businessGate, businessGate);
      const keys = generateKeyPairSync('ed25519');
      const installation = { installationId: 'demo-1', customer: 'demo', stage: 'dev' };
      await registry.registerInstallation({
        ...installation, channel: 'dev', desiredSolution: release.solution, desiredSolutionVersion: release.solutionVersion,
        desiredArchiveDigest: release.archiveDigest, publicKeyPem: keys.publicKey.export({ type: 'spki', format: 'pem' }),
      });
      const at = new Date().toISOString();
      await registry.ingestReport(buildFleetReport({
        ...installation, ...release, healthStatus: 'healthy', reportedAt: at, lastVerifiedAt: at,
        privateKeyPem: keys.privateKey.export({ type: 'pkcs8', format: 'pem' }),
      }), { requireSignature: true });
      const reconciler = new ApolloReconciler({ registry });
      async function blocked(pattern) {
        const tick = await reconciler.reconcileTick();
        assert.equal(tick.autoPromotedReleases.length, 0);
        assert.match(tick.blockedPromotions[0].reason, pattern);
        assert.equal((await registry.getRelease(release.archiveDigest)).channel, 'dev');
      }
      let observed = Date.parse(at) - 60_000;
      const fresh = () => evidence(new Date(++observed).toISOString());
      await blocked(/Missing baseline/);
      await registry.recordPlatformAcceptance(baselineId, fresh());
      const original = fresh();
      const green = await registry.recordPlatformAcceptance(baselineId, original);
      async function rejectReplay(observation) {
        await assert.rejects(async () => registry.recordPlatformAcceptance(baselineId, observation), /verifiedAt must be newer/);
      }
      const latest = async () => (await registry.listPlatformBaselines())[0].latestAcceptance?.id ?? null;
      assert.equal(await latest(), green.id);
      assert.equal((await registry.getPlatformBaseline(baselineId)).acceptances[0].id, green.id);
      const failed = fresh();
      failed.realExecution.failedCount = 1;
      failed.realExecution.passedCount = 1;
      await assert.rejects(async () => registry.recordPlatformAcceptance(baselineId, {
        ...failed, baselineDigest: sha('another'),
      }), /does not match/);
      assert.equal(await latest(), green.id);
      await assert.rejects(async () => registry.recordPlatformAcceptance(baselineId, failed), /realExecution/);
      await rejectReplay(original);
      await rejectReplay(evidence(failed.independentReadback.verifiedAt));
      await blocked(/Missing baseline/);
      assert.equal(await latest(), null);
      const event = (await registry.listEvents({ installationId: '__platform__' }))[0];
      assert.equal(event.kind, 'platform_acceptance_invalidated');
      assert.equal(event.detail.invalidatedAcceptanceId, green.id);
      const history = await registry.getPlatformBaseline(baselineId);
      assert.equal(history.latestAcceptanceId, null);
      assert.equal(history.acceptances.length, 2);
      await registry.recordPlatformAcceptance(baselineId, fresh());
      const skipped = fresh();
      skipped.realExecution.skippedCount = 1;
      await assert.rejects(async () => registry.recordPlatformAcceptance(baselineId, skipped), /realExecution/);
      await blocked(/Missing baseline/);
      const restored = fresh();
      await registry.recordPlatformAcceptance(baselineId, restored);
      const bad = fresh();
      bad.realExecution.afterMetrics.p95Ms = 10000;
      const degraded = await registry.recordPlatformAcceptance(baselineId, bad);
      await rejectReplay(restored);
      await rejectReplay(evidence(bad.independentReadback.verifiedAt));
      assert.equal(await latest(), degraded.id);
      await blocked(/regressed/);
      await registry.recordPlatformAcceptance(baselineId, fresh());
      await registry.registerPlatformBaseline({ ...baseline, name: 'other' });
      assert.equal(await latest(), null);
      assert.equal((await registry.getPlatformBaseline(baselineId)).latestAcceptanceId, null);
      await registry.registerPlatformBaseline(baseline);
      await rejectReplay(original);
      await blocked(/Missing baseline/);
      await registry.recordPlatformAcceptance(baselineId, fresh());
      await registry.recallRelease({ archiveDigest: release.archiveDigest, reason: 'test' });
      assert.equal((await reconciler.reconcileTick()).autoPromotedReleases.length, 0);
      await assert.rejects(async () => registry.promoteReleaseChannel(release.archiveDigest, 'release'), /recalled/);
      await registry.clearRecall(release.archiveDigest);
      assert.equal((await reconciler.reconcileTick()).autoPromotedReleases.length, 1);
      assert.equal((await registry.getRelease(release.archiveDigest)).channel, 'release');
      assert.equal((await registry.verifyAuditChain()).valid, true);
    });

  test(backend + ': invalid, zero, or negative verifiedAt on failure advances watermark to registry clock and blocks delayed green',
    { skip: backend === 'pg' && !url }, async t => {
      let clockMs = Date.parse('2026-12-26T12:00:00.000Z');
      const nowFn = () => new Date(clockMs);
      const registry = backend === 'pg' ? await postgres(t, { nowFn }) : sqlite(t, { nowFn }).registry;
      await prepare(registry);
      const keys = generateKeyPairSync('ed25519');
      const installation = { installationId: 'demo-clock-1', customer: 'demo', stage: 'dev' };
      await registry.registerInstallation({
        ...installation, channel: 'dev', desiredSolution: release.solution, desiredSolutionVersion: release.solutionVersion,
        desiredArchiveDigest: release.archiveDigest, publicKeyPem: keys.publicKey.export({ type: 'spki', format: 'pem' }),
      });
      const reportedIso = new Date(clockMs - 120_000).toISOString();
      await registry.ingestReport(buildFleetReport({
        ...installation, ...release, healthStatus: 'healthy', reportedAt: reportedIso, lastVerifiedAt: reportedIso,
        privateKeyPem: keys.privateKey.export({ type: 'pkcs8', format: 'pem' }),
      }), { requireSignature: true });
      const reconciler = new ApolloReconciler({ registry, nowFn });

      for (const badVerifiedAt of [
        0,
        '0',
        -1,
        '-1',
        '1969-12-31T23:59:59Z',
        '1970-01-01T00:00:00+01:00',
        '2026-02-31T00:00:00Z',
        '2026-12-26T12:00:00',
        'invalid',
        undefined,
      ]) {
        clockMs += 120_000;
        // 1. Green report itself cannot forge a zero/negative/non-ISO timestamp.
        const badGreen = evidence();
        badGreen.independentReadback.verifiedAt = badVerifiedAt;
        await assert.rejects(
          async () => registry.recordPlatformAcceptance(baselineId, badGreen),
          /verifiedAt/,
        );

        // 2. Record valid green verification at T - 60s.
        const greenBefore = await registry.recordPlatformAcceptance(
          baselineId,
          evidence(new Date(clockMs - 60_000).toISOString()),
        );
        assert.equal((await registry.getPlatformBaseline(baselineId)).latestAcceptanceId, greenBefore.id);

        // 3. Submit matching failure at T with badVerifiedAt -> must advance watermark to registry clock T.
        const failed = evidence();
        failed.realExecution.failedCount = 1;
        failed.realExecution.passedCount = 1;
        failed.independentReadback.verifiedAt = badVerifiedAt;
        await assert.rejects(
          async () => registry.recordPlatformAcceptance(baselineId, failed),
          /realExecution/,
        );
        const event = (await registry.listEvents({ installationId: '__platform__' }))[0];
        assert.equal(event.kind, 'platform_acceptance_invalidated');
        assert.equal(event.detail.watermarkMs, clockMs);

        // 4. Submit delayed green dated T - 30s -> must be rejected and promotion must stay blocked.
        await assert.rejects(
          async () => registry.recordPlatformAcceptance(
            baselineId,
            evidence(new Date(clockMs - 30_000).toISOString()),
          ),
          /verifiedAt must be newer/,
        );
        const tick = await reconciler.reconcileTick({ now: new Date(clockMs) });
        assert.equal(tick.autoPromotedReleases.length, 0);
        assert.match(tick.blockedPromotions[0].reason, /Missing baseline/);
        await assert.rejects(
          async () => registry.promoteReleaseChannel(release.archiveDigest, 'release'),
          /Missing baseline/,
        );
        assert.equal((await registry.getRelease(release.archiveDigest)).channel, 'dev');
      }

      // Fresh valid readback strictly after the last failure watermark T admits promotion.
      clockMs += 2_000;
      await registry.recordPlatformAcceptance(baselineId, evidence(new Date(clockMs - 1_000).toISOString()));
      const tickOk = await reconciler.reconcileTick({ now: new Date(clockMs) });
      assert.equal(tickOk.autoPromotedReleases.length, 1);
      assert.equal((await registry.getRelease(release.archiveDigest)).channel, 'release');
      assert.equal((await registry.verifyAuditChain()).valid, true);
    });
}

test('migration retains policy and current receipt', { skip: !url }, async t => {
  const { registry, sqlitePath } = sqlite(t);
  await prepare(registry);
  const original = evidence();
  await registry.recordPlatformAcceptance(baselineId, original);
  const pg = await postgres(t);
  await migrateSqliteToPostgres({ sqlitePath, databaseUrl: url, schema: pg.schema });
  await assert.rejects(pg.recordPlatformAcceptance(baselineId, original), /verifiedAt must be newer/);
  assert.deepEqual((await pg.listChannelRules())[0].businessGate, businessGate);
  assert.equal((await pg.promoteReleaseChannel(release.archiveDigest, 'release')).channel, 'release');
});
