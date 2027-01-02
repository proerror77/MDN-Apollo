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
async function duringRollout(t, s, change, { adapter, legacy, download = 'Engine2', disconnect } = {}) {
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
    if (!adapter && url.endsWith('/artifacts/' + s.digest(download))) {
      const response = await send(url, init);
      assert.equal(response.status, 200);
      downloading = true;
      const timeout = setTimeout(hold.resolve, 10000);
      await hold.promise;
      clearTimeout(timeout);
      return response;
    }
    if (!url.endsWith('/heartbeat')) return send(url, init);
    if (decision && disconnect) {
      hold.resolve();
      throw new Error('Hub disconnected after keepalive');
    }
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
    const tick = reconcileOnce({ ...s.config, heartbeatKeepaliveMs: 60 });
    const result = disconnect ? await assert.rejects(tick, /Hub disconnected after keepalive/) : await tick;
    assert.ok(decision, 'the Hub answered a keepalive during the order');
    return { result, decision };
  } finally {
    intercept.mock.restore();
  }
}

for (const recallEngine of [false, true]) {
  test('a recalled overlay cannot hide a pause during an Engine download, recalled=' + recallEngine, async t => {
    const s = await rolloutSite(t, { entities: { ea: 'Engine1' } });
    await s.entity('ea', 'Engine2');
    const { result, decision } = await duringRollout(t, s, async () => {
      await s.registry.pause('site', 'wait');
      await s.overlay('Pack2');
      await s.recall('Pack2');
      if (recallEngine) await s.recall('Engine2');
    });
    assert.deepEqual(s.calls(), []);
    assert.equal(result.action, recallEngine ? 'recalled' : 'blocked');
    assert.equal(decision.archiveDigest, s.digest('Engine2'));
    assert.deepEqual(decision.refusedEntities, ['ea']);
    assert.equal(s.installed().ea, 'Engine1');
  });
}

for (const hold of ['pause', 'global', 'product:Engine']) {
  test('a recalled replacement for the only copy cannot mask ' + hold, async t => {
    const s = await rolloutSite(t, { entities: { ea: 'Engine1' } });
    await s.entity('ea', 'Engine2');
    const { result, decision } = await duringRollout(t, s, async () => {
      await s.entity('ea', 'Engine3');
      await s.recall('Engine3');
      if (hold === 'pause') await s.registry.pause('site', 'wait');
      else await s.registry.createFreeze({ scope: hold, reason: 'wait' });
    });
    assert.deepEqual(s.calls(), []);
    assert.equal(result.action, 'blocked');
    assert.equal(decision.entityId, undefined);
    assert.deepEqual(decision.refusedEntities, ['ea']);
    assert.equal(s.installed().ea, 'Engine1');
  });

  test('a digest-only keepalive with one remaining match honors ' + hold, async t => {
    const s = await rolloutSite(t, { entities: { ea: 'Engine1', eb: 'Engine1' } });
    await s.entity('ea', 'Engine2');
    await s.entity('eb', 'Engine2');
    const { result, decision } = await duringRollout(t, s, async () => {
      await s.entity('ea', 'Engine3');
      if (hold === 'pause') await s.registry.pause('site', 'wait');
      else await s.registry.createFreeze({ scope: hold, reason: 'wait' });
    }, { legacy: true });
    assert.equal(result.action, 'blocked');
    assert.deepEqual(s.calls(), []);
    assert.equal(decision.entityId, undefined);
    assert.equal(decision.archiveDigest, s.digest('Engine2'));
    assert.deepEqual(decision.refusedEntities, ['ea', 'eb']);
    assert.equal(s.installed().ea, 'Engine1');
  });
}

test('a recalled overlay replacement cannot mask a global freeze', async t => {
  const s = await rolloutSite(t);
  await s.release('Pack', 3, 'agent-pack');
  await s.overlay('Pack2');
  const { result } = await duringRollout(t, s, async () => {
    await s.overlay('Pack3');
    await s.recall('Pack3');
    await s.registry.createFreeze({ scope: 'global', reason: 'wait' });
  }, { download: 'Pack2' });
  assert.deepEqual(s.calls(), []);
  assert.equal(result.action, 'blocked');
  assert.equal(s.receipt().overlayDigest, undefined);
});

test('a paused overlay download named only by overlayConfigDigest sees its recall', async t => {
  const s = await rolloutSite(t);
  await s.registry.setDesiredOverlay({ installationId: 'site', overlayConfigDigest: s.digest('Pack2') });
  const { result, decision } = await duringRollout(t, s, async () => {
    await s.registry.pause('site', 'wait');
    await s.recall('Pack2');
  }, { download: 'Pack2' });
  assert.deepEqual(s.calls(), []);
  assert.equal(result.action, 'recalled');
  assert.equal(decision.archiveDigest, s.digest('Pack2'));
  assert.equal(s.receipt().overlayConfigDigest, undefined);
});

test('a retargeted plan still sees a recall of the archive under way', async t => {
  const s = await rolloutSite(t, { dependency: '2.0.0' });
  await s.want('App2');
  const { result, decision } = await duringRollout(t, s, async () => {
    await s.want('App1');
    await s.recall('App2');
  }, { download: 'App2' });
  assert.ok(s.reports().some(r => r.health.checks?._rolloutInProgress?.action === 'apply_plan'));
  assert.deepEqual(s.calls(), []);
  assert.equal(result.action, 'recalled');
  assert.equal(decision.archiveDigest, s.digest('App2'));
  assert.equal(s.receipt().digest, s.digest('App1'));
});

test('the active recall keeps other refusals after the last matching order disappears', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'Engine1', eb: 'Pack1' } });
  await s.entity('ea', 'Engine2');
  const { result, decision } = await duringRollout(t, s, async () => {
    await s.entity('ea', 'Engine3');
    await devTarget(s, 'eb', 'Pack2');
    await freeze(s);
    await s.recall('Engine2');
  }, { adapter: true, legacy: true });
  assert.equal(result.action, 'rolled_back');
  assert.equal(decision.action, 'recalled');
  assert.equal(decision.archiveDigest, s.digest('Engine2'));
  assert.equal(decision.entityId, undefined);
  assert.deepEqual(decision.refusedEntities, ['eb']);
  assert.deepEqual(s.calls(), ['Engine2/ea', 'Engine1/ea back']);
  assert.equal(s.installed().ea, 'Engine1');
});

for (const shared of [false, true]) {
  for (const adapter of [false, true]) {
    const phase = adapter ? 'apply' : 'download';
    test('a recall takes priority over a channel freeze during ' + phase + ', shared=' + shared, async t => {
      const s = await rolloutSite(t, { entities: shared ? { ea: 'Engine1', eb: 'Engine1' } : { eb: 'Engine1' } });
      await devTarget(s, 'eb', 'Engine2');
      const { result, decision } = await duringRollout(t, s, async () => {
        if (shared) await s.entity('ea', 'Engine2');
        await freeze(s);
        await s.recall('Engine2');
      }, { adapter });
      assert.equal(result.action, adapter ? 'rolled_back' : 'recalled');
      assert.equal(decision.action, 'recalled');
      assert.equal(decision.entityId, undefined);
      assert.deepEqual(decision.refusedEntities, shared ? ['ea', 'eb'] : ['eb']);
      assert.equal(decision.archiveDigest, s.digest('Engine2'));
      assert.deepEqual(s.calls(), adapter ? ['Engine2/eb', 'Engine1/eb back'] : []);
      assert.equal(s.installed().eb, 'Engine1');
      assert.equal(s.receipt().entities.eb.archiveDigest, s.digest('Engine1'));
    });
  }
}

test('a deleted copy gets its own archive recall before an earlier Pack recall', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'Pack1', eb: 'Engine1', ec: 'Engine1' } });
  await s.entity('eb', 'Engine2');
  await s.entity('ec', 'Engine2');
  const { result, decision } = await duringRollout(t, s, async () => {
    await s.registry.deleteEntity('site', 'eb');
    await s.entity('ea', 'Pack2');
    await s.recall('Pack2');
    await s.recall('Engine2');
  }, { adapter: true });
  assert.equal(result.action, 'rolled_back');
  assert.equal(decision.action, 'recalled');
  assert.equal(decision.archiveDigest, s.digest('Engine2'));
  assert.equal(decision.entityId, undefined);
  assert.deepEqual(decision.refusedEntities, ['ea', 'ec']);
  assert.deepEqual(s.calls(), ['Engine2/eb', 'Engine1/eb back']);
  assert.equal(s.installed().eb, 'Engine1');
  assert.equal(s.receipt().entities.eb.archiveDigest, s.digest('Engine1'));
});

for (const adapter of [false, true]) {
  test('a deleted entity still sees a shared recall during ' + (adapter ? 'apply' : 'download'), async t => {
    const s = await rolloutSite(t, { entities: { ea: 'Engine1', eb: 'Engine1', ec: 'Pack1' } });
    await s.entity('ea', 'Engine2');
    await s.entity('eb', 'Engine2');
    await s.entity('ec', 'Pack2');
    const { result, decision } = await duringRollout(t, s, async () => {
      await s.registry.deleteEntity('site', 'ea');
      await s.recall('Engine2');
    }, { adapter });
    assert.equal(result.action, adapter ? 'rolled_back' : 'recalled');
    assert.equal(decision.entityId, undefined);
    assert.equal(decision.archiveDigest, s.digest('Engine2'));
    assert.deepEqual(decision.refusedEntities, ['eb']);
    assert.deepEqual(s.calls(), adapter ? ['Engine2/ea', 'Engine1/ea back'] : []);
    assert.equal(s.installed().ea, 'Engine1');
    await s.tick();
    assert.deepEqual(s.calls(), ['Pack2/ec']);
  });
}

for (const scope of ['product:Engine', 'channel:dev', 'legacy channel:dev', null]) {
  test('a retarget during download with ' + (scope ?? 'no hold'), async t => {
    const s = await rolloutSite(t, { entities: { ea: 'Engine1', ec: 'Pack1' } });
    await devTarget(s, 'ea', 'Engine2');
    await s.entity('ec', 'Pack2');
    const { result, decision } = await duringRollout(t, s, async () => {
      await devTarget(s, 'ea', 'Engine3');
      if (scope) await s.registry.createFreeze({ scope: scope.replace('legacy ', ''), reason: 'wait' });
    }, { legacy: scope?.startsWith('legacy') });
    assert.equal(result.action, scope ? 'blocked' : 'applied');
    assert.deepEqual(s.calls(), scope ? [] : ['Engine2/ea']);
    if (scope) {
      assert.equal(decision.entityId, undefined);
      assert.deepEqual(decision.refusedEntities, ['ea']);
    }
    await s.tick();
    assert.deepEqual(s.calls(), scope ? ['Pack2/ec'] : ['Engine3/ea']);
  });
}

test('a reset main target leaves an archive hold in force during download', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'Engine1', ec: 'Pack1' } });
  await s.want('App2');
  const { result, decision } = await duringRollout(t, s, async () => {
    await s.want('App1');
    await devTarget(s, 'ea', 'Engine2');
    await freeze(s);
    await s.entity('ec', 'Pack2');
  }, { download: 'App2' });
  assert.equal(result.action, 'blocked');
  assert.equal(decision.entityId, undefined);
  assert.deepEqual(s.calls(), []);
});

test('a newly held dependency stops the active copy by its own ID and product', async t => {
  const s = await rolloutSite(t, {
    entities: { eb: 'Pack1', ec: 'Engine1' },
    metadata: { Engine2: { dependencies: { Pack: '2.0.0' } } },
  });
  await s.entity('ec', 'Engine2');
  const { result, decision } = await duringRollout(t, s, async () => {
    await devTarget(s, 'eb', 'Pack2');
    await freeze(s);
  });
  assert.equal(result.action, 'blocked');
  assert.deepEqual(s.calls(), []);
  assert.equal(decision.entityId, 'ec');
  assert.equal(decision.product, 'Engine');
  assert.equal(decision.archiveDigest, s.digest('Engine2'));
  assert.match(decision.reason, /\beb\b/);
  assert.deepEqual(decision.refusedEntities, ['eb', 'ec']);
});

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
    assert.equal(decision.entityId, event.startsWith('recall') ? undefined : active);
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

const ids = ['ea', 'eb', 'ec'];
for (const frozen of ['Engine', 'Extra']) {
  const other = frozen === 'Engine' ? 'Extra' : 'Engine';
  for (const products of [[frozen, 'Pack', other], [frozen, other, 'Pack'], [other, frozen, 'Pack'], [other, 'Pack', frozen]]) {
    test('a transitive ' + frozen + ' hold with IDs in order ' + products.join(', '), async t => {
      const s = await rolloutSite(t, {
        entities: { [ids[products.indexOf('Engine')]]: 'Engine1', [ids[products.indexOf('Pack')]]: 'Pack1' },
        metadata: { ...packNeedsEngine, Extra2: { dependencies: { Pack: '2.0.0' } } },
      });
      for (const [i, product] of products.entries()) await s.entity(ids[i], product + '2');
      const hold = await s.registry.createFreeze({ scope: 'product:' + frozen, reason: 'wait' });
      const refused = await s.tick();
      assert.equal(refused.action, 'blocked');
      assert.equal(refused.directive.entityId, ids[products.indexOf(frozen)]);
      assert.deepEqual(refused.directive.refusedEntities, ids);
      assert.deepEqual(s.calls(), []);
      await s.registry.liftFreeze(hold.id);
      for (const [i, product] of products.entries()) {
        await s.tick();
        assert.deepEqual(s.calls(), [product + '2/' + ids[i]]);
      }
      assert.equal((await s.tick()).reason, 'in_sync');
    });
  }
}

test('a refusal at the last ID is reported alongside independent work', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'Engine1', eb: 'Pack1' } });
  await s.entity('ea', 'Engine2');
  await s.entity('eb', 'Pack2');
  await devTarget(s, 'ec', 'Extra2');
  await freeze(s);
  for (const call of ['Engine2/ea', 'Pack2/eb']) {
    const { directive } = await s.tick();
    assert.deepEqual(s.calls(), [call]);
    assert.deepEqual(directive.refusedEntities, ['ec']);
  }
  assert.equal((await s.tick()).directive.entityId, 'ec');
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

test('a keepalive withdraws another entity’s cached settings before going offline', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'Engine1', eb: 'Pack1' } });
  const settings = () => devTarget(s, 'ea', 'Engine1', { replicas: 2 });
  await settings();
  assert.equal((await stopAfterCache(s)).entities.ea.configAction, 'apply_config');
  await devTarget(s, 'ea', 'Engine1');
  await s.entity('eb', 'Pack2');
  const { decision } = await duringRollout(t, s, async () => {
    await settings();
    await freeze(s);
  }, { download: 'Pack2', disconnect: true });
  assert.equal(decision.entityId, 'eb');
  assert.deepEqual(s.calls(), ['Pack2/eb']);
  const file = join(s.config.configDir, 'ea', 'config.json');
  assert.equal(existsSync(file), false);
  assert.equal((await s.tick([], { hubUrl: 'http://127.0.0.1:9' })).offline, true);
  assert.equal(existsSync(file), false);
  assert.deepEqual(decision.refusedEntities, ['ea']);
});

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
