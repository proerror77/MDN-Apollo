import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { signFleetReport } from '../fleet-report.mjs';
import { reconcileOnce } from '../spoke.mjs';
import { rolloutSite } from './rollout-site.mjs';
import { read, write } from './spoke-fixture.mjs';

const freeze = s => s.registry.createFreeze({ scope: 'channel:dev', reason: 'hold' });
function devTarget(s, entityId, name, configOverrides) {
  const { product, kind, archiveDigest } = s.releases[name];
  return s.registry.upsertEntity('site', {
    entityId, product, kind, channel: 'dev', desiredDigest: archiveDigest, configOverrides,
  });
}

// Wait until a real keepalive response has reached the Spoke. The next
// heartbeat proves the client consumed the preceding decision.
async function duringRollout(t, s, change, { adapter, legacy }) {
  const resume = join(s.artifactDir, 'resume');
  write(join(s.artifactDir, 'faults.json'), []);
  if (adapter) {
    writeFileSync(s.config.adapter, readFileSync(s.config.adapter, 'utf8').replace('console.log(', `
if (!undo) {
  const deadline = Date.now() + 10000;
  while (!fs.existsSync(${JSON.stringify(resume)})) {
    if (Date.now() > deadline) throw Error('missing keepalive');
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
  }
}
console.log(`));
  }
  const send = globalThis.fetch;
  const hold = Promise.withResolvers();
  let downloading = false;
  let decision;
  const intercept = t.mock.method(globalThis, 'fetch', async (url, init) => {
    if (!adapter && url.endsWith('/artifacts/' + s.digest('Engine2'))) {
      const response = await send(url, init);
      downloading = true;
      const timeout = setTimeout(hold.resolve, 10000);
      await hold.promise;
      clearTimeout(timeout);
      return response;
    }
    if (!url.endsWith('/heartbeat')) return send(url, init);
    const report = JSON.parse(init.body);
    const progress = report.health.checks?._rolloutInProgress;
    if (!progress?.action || !(adapter ? s.calls().length : downloading)) return send(url, init);
    if (legacy) {
      delete progress.entityId;
      const oldReport = signFleetReport(report, s.config.privateKeyPem, report.signature.keyId);
      init = { ...init, body: JSON.stringify(oldReport) };
    }
    if (decision) {
      hold.resolve();
      writeFileSync(resume, 'go');
      return send(url, init);
    }
    await change();
    const response = await send(url, init);
    decision = (await response.clone().json()).directive;
    return response;
  });
  try {
    const result = await reconcileOnce({ ...s.config, heartbeatKeepaliveMs: 60 });
    assert.ok(decision, 'the Hub answered a keepalive during the order');
    return { result, decision };
  } finally {
    intercept.mock.restore();
  }
}

for (const [event, expected] of [
  ['freeze during download', 'blocked'],
  ['recall during download', 'recalled'],
  ['recall during apply', 'rolled_back'],
  ['freeze while an earlier copy gets work', 'blocked'],
]) {
  test('the active entity gets its own answer on ' + event, async t => {
    const later = event.includes('earlier');
    const active = later ? 'eb' : 'ea';
    const other = later ? 'ea' : 'eb';
    const s = await rolloutSite(t, { entities: { [active]: 'Engine1', [other]: 'Pack1' } });
    await devTarget(s, active, 'Engine2');
    if (!later) await s.entity(other, 'Pack2');
    const change = async () => {
      if (later) await s.entity(other, 'Pack2');
      if (event.startsWith('recall')) await s.recall('Engine2');
      else await freeze(s);
    };
    const { decision, result } = await duringRollout(t, s, change, { adapter: event.endsWith('apply') });
    assert.equal(result.action, expected);
    assert.equal(decision.entityId, active);
    assert.equal(decision.action, event.startsWith('recall') ? 'recalled' : 'blocked');
    assert.deepEqual(s.calls(), expected === 'rolled_back' ? ['Engine2/ea', 'Engine1/ea back'] : []);
    assert.equal(s.receipt().entities[active].archiveDigest, s.digest('Engine1'));
    assert.ok(s.reports().some(report => report.health.checks?._rolloutInProgress?.entityId === active));
    await s.tick();
    assert.deepEqual(s.calls(), ['Pack2/' + other]);
  });
}

for (const [legacy, held] of [[false, 'ea'], [true, 'ea'], [true, 'eb']]) {
  test('two copies sharing a digest during a ' + (legacy ? 'legacy' : 'named') + ' heartbeat with ' + held + ' held', async t => {
    const active = held === 'ea' ? 'eb' : 'ea';
    const s = await rolloutSite(t, { entities: { ea: 'Engine1', eb: 'Engine1' } });
    await devTarget(s, held, 'Engine2');
    await s.entity(active, 'Engine2');
    await freeze(s);
    const { result, decision } = await duringRollout(t, s, async () => {}, { legacy });
    assert.equal(decision.action, legacy ? 'blocked' : 'apply');
    assert.equal(result.action, legacy ? 'blocked' : 'applied');
    assert.deepEqual(s.calls(), legacy ? [] : ['Engine2/eb']);
    if (!legacy) assert.equal(decision.entityId, 'eb');
  });
}

const packNeedsEngine = { Pack2: { dependencies: { Engine: '2.0.0' } } };
for (const first of ['Engine', 'Pack']) {
  test('a held ' + first + ' also holds its related copy', async t => {
    const second = first === 'Engine' ? 'Pack' : 'Engine';
    const s = await rolloutSite(t, {
      entities: { ea: first + '1', eb: second + '1' }, metadata: packNeedsEngine,
    });
    await devTarget(s, 'ea', first + '2');
    await s.entity('eb', second + '2');
    const hold = await freeze(s);
    const refused = await s.tick();
    assert.equal(refused.action, 'blocked');
    assert.deepEqual(s.calls(), []);
    assert.deepEqual(refused.directive.refusedEntities, ['ea', 'eb']);
    await s.registry.liftFreeze(hold.id);
    await s.tick();
    assert.deepEqual(s.calls(), [first + '2/ea']);
    await s.tick();
    assert.deepEqual(s.calls(), [second + '2/eb']);
  });
}

test('a settings hold leaves the later dependency chain to its own gates', async t => {
  const s = await rolloutSite(t, {
    entities: { ea: 'Extra2', eb: 'Engine1', ec: 'Pack1' },
    metadata: { ...packNeedsEngine, Extra2: { dependencies: { Engine: '2.0.0' } } },
  });
  await devTarget(s, 'ea', 'Extra2', { replicas: 2 });
  await freeze(s);
  await s.entity('eb', 'Engine2');
  await s.entity('ec', 'Pack2');
  const engine = await s.registry.createFreeze({ scope: 'product:Engine', reason: 'wait' });
  const refused = await s.tick();
  assert.equal(refused.action, 'blocked');
  assert.equal(refused.directive.entityId, 'ea');
  assert.deepEqual(refused.directive.refusedEntities, ['ea', 'eb', 'ec']);
  assert.deepEqual(s.calls(), []);
  await s.registry.liftFreeze(engine.id);
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine2/eb']);
  await s.tick();
  assert.deepEqual(s.calls(), ['Pack2/ec']);
});

test('a held release also holds settings for a related copy', async t => {
  const s = await rolloutSite(t, {
    entities: { ea: 'Engine1', eb: 'Pack2' }, metadata: packNeedsEngine,
  });
  await devTarget(s, 'ea', 'Engine2');
  await s.entity('eb', 'Pack2', { replicas: 2 });
  await freeze(s);
  const refused = await s.tick();
  assert.equal(refused.action, 'blocked');
  assert.deepEqual(refused.directive.refusedEntities, ['ea', 'eb']);
  assert.equal(existsSync(join(s.config.configDir, 'eb', 'config.json')), false);
});

test('a hold follows dependencies through another refused release', async t => {
  const s = await rolloutSite(t, {
    entities: { ea: 'Engine1', eb: 'Pack1' },
    metadata: { ...packNeedsEngine, Extra2: { dependencies: { Pack: '2.0.0' } } },
  });
  await devTarget(s, 'ea', 'Engine2');
  await s.entity('eb', 'Pack2');
  await s.entity('ec', 'Extra2');
  await freeze(s);
  const refused = await s.tick();
  assert.equal(refused.action, 'blocked');
  assert.deepEqual(refused.directive.refusedEntities, ['ea', 'eb', 'ec']);
  assert.deepEqual(s.calls(), []);
});

async function stopAfterCache(s) {
  const preload = `
    import fs from 'node:fs';
    import { syncBuiltinESMExports } from 'node:module';
    const rename = fs.renameSync;
    fs.renameSync = (from, to) => {
      rename(from, to);
      if (to === ${JSON.stringify(s.config.desiredStateCacheFile)}) process.kill(process.pid, 'SIGKILL');
    };
    syncBuiltinESMExports();`;
  await assert.rejects(s.tick([], {}, preload), { signal: 'SIGKILL' });
  return read(s.config.desiredStateCacheFile);
}

for (const held of [true, false]) {
  test('offline settings after two cached grants, first held=' + held, async t => {
    const s = await rolloutSite(t, { entities: { ea: 'Engine1', eb: 'Pack1' } });
    // Without a hold, grant the later copy first so both polls grant new work.
    const first = held ? 'ea' : 'eb';
    const second = held ? 'eb' : 'ea';
    const settings = id => id === 'ea'
      ? devTarget(s, 'ea', 'Engine1', { replicas: 2 })
      : s.entity('eb', 'Pack1', { replicas: 3 });
    await settings(first);
    assert.equal((await stopAfterCache(s)).entities[first].configAction, 'apply_config');
    if (held) await freeze(s);
    await settings(second);
    assert.equal((await stopAfterCache(s)).entities[second].configAction, 'apply_config');
    const file = id => join(s.config.configDir, id, 'config.json');
    assert.equal(existsSync(file('ea')) || existsSync(file('eb')), false);
    const result = await s.tick([], { hubUrl: 'http://127.0.0.1:9' });
    assert.equal(result.action, 'offline_config_applied');
    assert.deepEqual(read(file('eb')), { replicas: 3 });
    assert.equal(existsSync(file('ea')), !held);
    if (!held) assert.deepEqual(read(file('ea')), { replicas: 2 });
  });
}
