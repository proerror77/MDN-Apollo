import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { setImmediate } from 'node:timers/promises';
import { queryPrometheusMetrics } from '../canary-slo.mjs';
import { buildFleetReport } from '../fleet-report.mjs';
import { createApolloHubServer } from '../hub.mjs';

const url = process.env.APOLLO_TEST_DATABASE_URL;
const old = { solution: 'example', solutionVersion: '1.0.0', archiveDigest: 'a'.repeat(64) };
const next = { ...old, solutionVersion: '2.0.0', archiveDigest: 'b'.repeat(64) };
const site = { installationId: 'canary', stage: 'dev', customer: 'test' };
const clock = Date.parse('2026-12-01T00:00:00Z');

async function startHub(t, backend) {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-ticks-'));
  const pgSchema = 'ticks_' + randomUUID().replaceAll('-', '');
  const operatorToken = 'test-only-operator-token';
  const hub = createApolloHubServer({
    dbPath: join(dir, 'fleet.sqlite'), databaseUrl: backend === 'postgres' ? url : null, pgSchema,
    operatorToken, hubId: 'test-hub', allowLoopbackWebhooks: true, nowFn: () => new Date(clock),
  });
  const { port } = await hub.start(0);
  t.after(async () => {
    try {
      if (hub.registry.pool) await hub.registry.pool.query(`DROP SCHEMA "${pgSchema}" CASCADE`);
    } finally {
      await hub.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
  const logs = [];
  t.mock.method(console, 'error', line => logs.push(JSON.parse(line)));
  async function metrics() {
    const res = await fetch(`http://127.0.0.1:${port}/metrics`, { headers: { authorization: 'Bearer ' + operatorToken } });
    assert.equal(res.status, 200);
    const lines = (await res.text()).split('\n').filter(l => l.startsWith('apollo_reconciler_'));
    return Object.fromEntries(lines.map(line => line.split(' ')));
  }
  return { ...hub, logs, metrics };
}

async function seed(registry, autoTrackChannel) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  await registry.registerRelease(old);
  await registry.registerRelease(next);
  await registry.registerInstallation({
    ...site, desiredSolution: old.solution, desiredSolutionVersion: old.solutionVersion,
    desiredArchiveDigest: old.archiveDigest, autoTrackChannel,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
  });
  return release => registry.ingestReport(buildFleetReport({
    ...site, ...release, healthStatus: 'healthy', metrics: { errorRate: 0 },
    reportedAt: new Date(clock).toISOString(), privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  }), { requireSignature: true, nowMs: clock });
}

test('Prometheus null, blank and empty samples do not become successful zeroes', async t => {
  let data;
  const server = createServer((_req, res) => res.end(JSON.stringify({ status: 'success', data })));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  for (data of [
    { resultType: 'scalar', result: [1, null] },
    { resultType: 'vector', result: [{ value: [1, '  '] }] },
    { resultType: 'vector', result: [] },
  ]) {
    await assert.rejects(queryPrometheusMetrics('http://127.0.0.1:' + server.address().port,
      { errorRate: 'errors' }, { allowLoopback: true }), /no numeric value/);
  }
});

test('scheduled failures log once, skips preserve the streak, and the next success resets it', async t => {
  const { registry, reconciler, logs, metrics } = await startHub(t, 'sqlite');
  const acquire = registry.acquireReconcilerLease.bind(registry);
  let attempts = 0;
  registry.acquireReconcilerLease = (...args) => {
    attempts++;
    if (attempts === 1) throw new TypeError('unavailable postgres://bob:private@db.example/test');
    if (attempts === 2) return false;
    if (attempts === 3) throw new Error('connection lost');
    return acquire(...args);
  };
  t.mock.timers.enable({ apis: ['setInterval'] });
  reconciler.start(50);
  for (let i = 0; i < 3; i++) {
    t.mock.timers.tick(50);
    await setImmediate();
  }
  assert.equal(attempts, 3);
  assert.equal(logs.length, 2);
  assert.equal(logs[0].hubId, 'test-hub');
  assert.equal(logs[0].errorName, 'TypeError');
  assert.equal(logs[0].message, '[redacted]');
  assert.doesNotMatch(JSON.stringify(logs), /postgres:|bob|private|db\.example/);
  assert.deepEqual(logs.map(l => l.consecutiveFailures), [1, 2]);
  assert.equal(logs[1].message, 'connection lost');
  const failed = await metrics();
  assert.equal(failed['apollo_reconciler_ticks_total{outcome="error"}'], '2');
  assert.equal(failed['apollo_reconciler_ticks_total{outcome="skipped"}'], '1');
  assert.equal(failed.apollo_reconciler_consecutive_failures, '2');
  assert.equal(failed.apollo_reconciler_last_success_timestamp_seconds, '0');
  t.mock.timers.tick(50);
  await setImmediate();
  await reconciler.stop();
  const recovered = await metrics();
  assert.equal(recovered['apollo_reconciler_ticks_total{outcome="ok"}'], '1');
  assert.equal(recovered.apollo_reconciler_consecutive_failures, '0');
  assert.equal(Number(recovered.apollo_reconciler_last_success_timestamp_seconds), clock / 1000);
  assert.equal(logs.length, 2);
  const pending = reconciler.reconcileTick();
  assert.equal((await reconciler.reconcileTick()).reason, 'tick_in_flight');
  await pending;
  assert.equal((await metrics())['apollo_reconciler_ticks_total{outcome="skipped"}'], '2');
});

for (const backend of ['sqlite', 'postgres']) {
  const options = { skip: backend === 'postgres' && !url };
  for (const failureMode of ['empty', 'http']) {
    test(backend + ': preserve an observed breach alongside a query failure (' + failureMode + ')', options, async t => {
      const { registry, reconciler, logs } = await startHub(t, backend);
      const report = await seed(registry, false);
      const server = createServer((req, res) => {
        if (req.url.includes('errors')) {
          res.end(JSON.stringify({ status: 'success', data: { resultType: 'scalar', result: [1, '0.9'] } }));
        } else if (failureMode === 'empty') {
          res.end(JSON.stringify({ status: 'success', data: { resultType: 'vector', result: [] } }));
        } else {
          res.writeHead(503);
          res.end();
        }
      });
      await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
      t.after(() => new Promise(resolve => server.close(resolve)));
      const wave = await registry.createWave({
        ...next, soakSeconds: 0, sloPolicy: {
          maxErrorRate: 0.1, maxLatencyP95Ms: 100, prometheusUrl: 'http://127.0.0.1:' + server.address().port,
          promqlQueries: failureMode === 'empty'
            ? { errorRate: 'errors', latencyP95Ms: 'latency' }
            : { latencyP95Ms: 'latency', errorRate: 'errors' },
        },
      });
      await registry.tickWave(wave.id, { now: new Date(clock), prometheusMetrics: { errorRate: 0, latencyP95Ms: 10 } });
      await report(next);
      const tick = await reconciler.reconcileTick();
      const halted = await registry.getWave(wave.id);
      assert.equal(halted.state, 'halted');
      assert.equal(halted.sloEvaluation.prometheusMetrics.errorRate, 0.9);
      assert.equal(halted.sloEvaluation.verdict, 'breach');
      assert.equal((await registry.getRelease(next.archiveDigest)).recalled, true);
      assert.equal((await registry.statusOne(site.installationId)).desired.archiveDigest, old.archiveDigest);
      assert.equal(tick.prometheusFailures?.[0]?.waveId, wave.id);
      assert.equal(logs.length, 1);
    });
  }

  test(backend + ': healthy Spoke samples alone cannot complete a wave with a missing PromQL result', options, async t => {
    const { registry } = await startHub(t, backend);
    const report = await seed(registry, false);
    const wave = await registry.createWave({
      ...next, soakSeconds: 0, sloPolicy: {
        maxErrorRate: 0.1, prometheusUrl: 'https://metrics.example', promqlQueries: { errorRate: 'errors' },
      },
    });
    const now = new Date(clock);
    await registry.tickWave(wave.id, { now, prometheusMetrics: { errorRate: 0 } });
    await report(next);
    const held = await registry.tickWave(wave.id, { now, prometheusMetrics: { memoryMb: 20 } });
    assert.equal(held.state, 'soaking');
    assert.equal(held.sloEvaluation.verdict, 'insufficient_data');
    await registry.recallRelease({ archiveDigest: next.archiveDigest, reason: 'withdrawn' });
    assert.equal((await registry.tickWave(wave.id, { now })).state, 'halted');
  });

  test(backend + ': planning failures leave the first installation unchanged and upgrade the second', options, async t => {
    const { registry, reconciler, logs, metrics } = await startHub(t, backend);
    await seed(registry, true);
    await registry.registerInstallation({
      ...site, installationId: 'second', desiredSolution: old.solution, desiredSolutionVersion: old.solutionVersion,
      desiredArchiveDigest: old.archiveDigest, autoTrackChannel: true,
    });
    const latest = { ...old, solutionVersion: '3.0.0', archiveDigest: 'c'.repeat(64) };
    await registry.registerRelease(latest);
    const solve = registry.solvePlan.bind(registry);
    const attempts = [];
    registry.solvePlan = (id, input) => {
      attempts.push([id, input.targetDigest]);
      if (id === site.installationId) throw Object.assign(new Error('budget exhausted'), { code: 'SOLVER_STEP_LIMIT' });
      return solve(id, input);
    };
    const tick = await reconciler.reconcileTick();
    assert.deepEqual(attempts, [[site.installationId, latest.archiveDigest], ['second', latest.archiveDigest]]);
    assert.deepEqual(tick.planningFailures, [
      { installationId: site.installationId, errorName: 'Error', message: 'budget exhausted' },
    ]);
    assert.deepEqual(tick.prometheusFailures, []);
    assert.equal((await registry.statusOne(site.installationId)).desired.archiveDigest, old.archiveDigest);
    assert.equal((await registry.statusOne('second')).desired.archiveDigest, latest.archiveDigest);
    assert.equal(tick.autoPlannedUpgrades[0].installationId, 'second');
    assert.equal(logs.length, 1);
    assert.equal(logs[0].installationId, site.installationId);
    const counters = await metrics();
    assert.equal(counters['apollo_reconciler_ticks_total{outcome="error"}'], '1');
    assert.equal(counters['apollo_reconciler_ticks_total{outcome="ok"}'], '0');
    assert.equal(counters.apollo_reconciler_last_success_timestamp_seconds, '0');
    registry.solvePlan = solve;
    registry.setDesired = () => { throw new Error('write failed'); };
    await assert.rejects(reconciler.reconcileTick(), /write failed/);
    await registry.registerInstallation({
      ...site, desiredSolution: old.solution, desiredSolutionVersion: old.solutionVersion,
      desiredArchiveDigest: old.archiveDigest, autoTrackChannel: true, requireApproval: true,
    });
    registry.createChangeRequest = () => { throw new Error('approval write failed'); };
    await assert.rejects(reconciler.reconcileTick(), /approval write failed/);
  });

  test(backend + ': planning failures identify each failed entity and count once per tick', options, async t => {
    const { registry, reconciler, logs, metrics } = await startHub(t, backend);
    await seed(registry, false);
    for (const entityId of ['a', 'b', 'c']) {
      await registry.upsertEntity(site.installationId, {
        entityId, product: old.solution, desiredVersion: old.solutionVersion, autoTrackChannel: true,
      });
    }
    const solve = registry.solvePlan.bind(registry);
    let attempts = 0;
    registry.solvePlan = (...args) => {
      if (++attempts < 3) throw new Error('password=private');
      return solve(...args);
    };
    const tick = await reconciler.reconcileTick();
    assert.deepEqual(tick.planningFailures.map(f => f.entityId), ['a', 'b']);
    assert.deepEqual(tick.autoPlannedUpgrades.map(u => u.entityId), ['c']);
    assert.deepEqual(logs.map(l => [l.installationId, l.entityId, l.consecutiveFailures]),
      [[site.installationId, 'a', 1], [site.installationId, 'b', 1]]);
    assert.doesNotMatch(JSON.stringify([tick, logs]), /private/);
    assert.equal((await metrics())['apollo_reconciler_ticks_total{outcome="error"}'], '1');
    registry.upsertEntity = () => { throw new Error('entity write failed'); };
    await assert.rejects(reconciler.reconcileTick(), /entity write failed/);
  });

  test(backend + ': planning retries a conflict but reports storage and solver errors', options, async t => {
    const { registry, reconciler, logs, metrics } = await startHub(t, backend);
    const report = await seed(registry, true);
    await report(old);
    const broken = { ...old, solutionVersion: '3.0.0', archiveDigest: 'c'.repeat(64), dependencies: { absent: '^1.0.0' } };
    await registry.registerRelease(broken);
    const solve = registry.solvePlan.bind(registry);
    const failure = Object.assign(new Error('host=db.example user=bob password=private'), { code: '08006' });
    registry.solvePlan = (id, input) => {
      if (input.targetDigest === broken.archiveDigest) throw failure;
      return solve(id, input);
    };
    const partial = await reconciler.reconcileTick();
    assert.deepEqual(partial.planningFailures, [
      { installationId: site.installationId, errorName: 'Error', message: '[redacted]' },
    ]);
    assert.equal((await registry.statusOne(site.installationId)).desired.archiveDigest, old.archiveDigest);
    assert.doesNotMatch(JSON.stringify(logs), /db\.example|bob|private/);
    assert.equal((await metrics())['apollo_reconciler_ticks_total{outcome="error"}'], '1');
    registry.solvePlan = () => { throw new Error('unexpected solver error'); };
    assert.equal((await reconciler.reconcileTick()).planningFailures[0].message, 'unexpected solver error');
    assert.equal(logs.length, 2);
    assert.equal((await metrics()).apollo_reconciler_consecutive_failures, '2');
    const cycle = { ...old, solutionVersion: '3.1.0', archiveDigest: 'e'.repeat(64), dependencies: { example: '*' } };
    const blocked = { ...old, solutionVersion: '3.2.0', archiveDigest: 'f'.repeat(64), migration: { minFromVersion: '3.1.5' } };
    await registry.registerRelease(cycle);
    await registry.registerRelease(blocked);
    const refusals = [];
    registry.solvePlan = async (...args) => {
      try { return await solve(...args); } catch (error) { refusals.push(error.code); throw error; }
    };
    const tick = await reconciler.reconcileTick({ now: new Date(clock + 60_000) });
    assert.deepEqual(refusals, ['SOLVER_MIGRATION_BLOCKED', 'SOLVER_CYCLE', 'SOLVER_CONFLICT']);
    assert.equal(tick.autoPlannedUpgrades[0].archiveDigest, next.archiveDigest);
    assert.equal(Number((await metrics()).apollo_reconciler_last_success_timestamp_seconds), clock / 1000);
    const racing = { ...next, solutionVersion: '4.0.0', archiveDigest: 'd'.repeat(64) };
    await registry.registerRelease(racing);
    registry.solvePlan = async (id, input) => {
      if (input.targetDigest === racing.archiveDigest) {
        await registry.recallRelease({ archiveDigest: racing.archiveDigest, reason: 'recalled during planning' });
      }
      return solve(id, input);
    };
    assert.deepEqual((await reconciler.reconcileTick()).autoPlannedUpgrades, []);
    assert.equal(logs.length, 2);
  });

  test(backend + ': missing Prometheus data holds pending and healthy waves until every query recovers', options, async t => {
    const { registry, reconciler, logs, metrics } = await startHub(t, backend);
    const report = await seed(registry, false);
    let mode = 'down';
    const server = createServer((req, res) => {
      if (mode === 'down') { res.writeHead(503); res.end('private'); return; }
      const empty = mode === 'partial' && req.url.includes('latency');
      res.end(JSON.stringify({ status: 'success', data: { resultType: 'vector', result: empty ? [] : [{ value: [1, '0'] }] } }));
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise(resolve => server.close(resolve)));
    const wave = await registry.createWave({
      solution: next.solution, archiveDigest: next.archiveDigest, batchSizes: [1], soakSeconds: 0,
      sloPolicy: {
        maxErrorRate: 0.1, maxLatencyP95Ms: 100, prometheusUrl: 'http://127.0.0.1:' + server.address().port,
        promqlQueries: { errorRate: 'errors', latencyP95Ms: 'latency' },
      },
    });
    const failed = await reconciler.reconcileTick();
    assert.deepEqual(failed.advancedWaves, []);
    assert.equal((await registry.getWave(wave.id)).state, 'pending');
    assert.equal((await registry.statusOne(site.installationId)).desired.archiveDigest, old.archiveDigest);
    assert.equal(failed.prometheusFailures[0].waveId, wave.id);
    assert.match(failed.prometheusFailures[0].message, /503/);
    assert.equal(logs.length, 1);
    assert.equal(logs[0].waveId, wave.id);
    assert.match(logs[0].message, /503/);
    assert.equal((await metrics())['apollo_reconciler_ticks_total{outcome="error"}'], '1');
    mode = 'ok';
    await reconciler.reconcileTick();
    assert.equal((await registry.getWave(wave.id)).state, 'rolling');
    await report(next);
    for (const failure of ['down', 'partial']) {
      mode = failure;
      const tick = await reconciler.reconcileTick();
      assert.equal(tick.prometheusFailures.length, 1);
      const held = await registry.getWave(wave.id);
      assert.equal(held.state, 'soaking');
      assert.equal(held.sloEvaluation.verdict, 'insufficient_data');
      assert.equal(held.sloEvaluation.reason, 'missing_prometheus_metrics');
    }
    assert.equal(logs.length, 3);
    mode = 'ok';
    await reconciler.reconcileTick();
    assert.equal((await registry.getWave(wave.id)).state, 'completed');
  });
}
