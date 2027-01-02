import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { applyAirgapBundle, exportAirgapBundle } from '../airgap.mjs';
import { rolloutSite } from './rollout-site.mjs';
import { publisher, read, write } from './spoke-fixture.mjs';

const twoApps = { ea: 'App1', eb: 'App1' };
const enginePlan = { initialDependency: '1.0.0', dependency: '2.0.0', entities: { ea: 'Engine1' } };
const freeze = s => s.registry.createFreeze({ scope: 'channel:dev', reason: 'investigation' });

function registerCopy(s, name, channel = 'dev') {
  const { product, kind } = s.releases[name];
  return s.registry.upsertEntity('site', { entityId: 'ea', product, kind, channel });
}

async function blocked(s, ...details) {
  const before = s.installed();
  const polls = [];
  for (let i = 0; i < 3; i++) {
    const { action, reason } = await s.tick();
    polls.push({ action, reason, calls: s.calls() });
  }
  const { reason } = polls[0];
  assert.deepEqual(polls, Array(3).fill({ action: 'blocked', reason, calls: [] }));
  assert.deepEqual(s.installed(), before);
  assert.match(reason, /^Promotion blocked: /);
  assert.match(reason, /\bea\b/);
  for (const detail of details) assert.ok(reason.includes(detail), reason);
  if (!details.includes('channel:dev')) {
    assert.match(reason, /remove .*target/i);
    assert.match(reason, /separate installation/i);
  }
}

async function inSync(s) {
  assert.equal((await s.tick()).reason, 'in_sync');
  assert.deepEqual(s.calls(), []);
}

for (const [order, name, entities, calls] of [
  ['plan step', 'Engine1', { ea: 'Engine1' }, ['Engine2/ea', 'App2']],
  ['main', 'App1', { ea: 'App1' }, ['App2/ea']],
  ['overlay', 'Pack1', { ea: 'Pack1' }, ['Pack2/ea']],
  ['main with two copies', 'App1', twoApps, ['App2']],
]) {
  test('a frozen copy holds the ' + order + ' until thaw', async t => {
    const s = await rolloutSite(t, { entities, dependency: name === 'Engine1' ? '2.0.0' : undefined });
    await registerCopy(s, name);
    if (entities.eb) await s.entity('eb', null);
    const hold = await freeze(s);
    if (name === 'Pack1') await s.overlay('Pack2');
    else await s.want('App2');
    await blocked(s, 'channel:dev', 'investigation');
    await s.registry.liftFreeze(hold.id);
    await s.tick();
    assert.deepEqual(s.calls(), calls);
    for (const id of Object.keys(entities)) assert.equal(s.receipt().entities[id].version, '2.0.0');
    await inSync(s);
  });
}

for (const product of ['App', 'Pack']) {
  test('an entity cannot replace the site target for ' + product, async t => {
    const s = await rolloutSite(t, { entities: { ea: product + '1', eb: product + '1' } });
    if (product === 'Pack') {
      await s.release('Pack', 3, 'agent-pack');
      await s.overlay('Pack1');
      write(s.config.receiptFile, { ...s.initial, overlayDigest: s.digest('Pack1') });
    }
    await s.entity('ea', product + '3');
    await blocked(s, product, '3.0.0', '1.0.0');
    await s.entity('ea', null);
    await inSync(s);
  });
}

test('a main promotion waits for every conflicting entity target to be removed', async t => {
  const s = await rolloutSite(t, { entities: twoApps });
  await s.want('App2');
  await blocked(s, 'App', '1.0.0', '2.0.0');
  await s.entity('ea', null);
  const second = await s.tick();
  assert.equal(second.action, 'blocked');
  assert.match(second.reason, /\beb\b/);
  assert.deepEqual(s.calls(), []);
  await s.entity('eb', null);
  await s.tick();
  assert.deepEqual(s.calls(), ['App2']);
  for (const id of ['ea', 'eb']) assert.equal(s.receipt().entities[id].archiveDigest, s.digest('App2'));
  await inSync(s);
});

test('the whole App plan waits when an Engine copy wants the old version', async t => {
  const s = await rolloutSite(t, enginePlan);
  await s.want('App2');
  await blocked(s, 'Engine', '1.0.0', '2.0.0');
  await s.entity('ea', null);
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine2/ea', 'App2']);
  await inSync(s);
});

test('an Engine downgrade cannot break the installed App target', async t => {
  const s = await rolloutSite(t, { ...enginePlan, dependency: '^2.0.0' });
  await s.entity('ea', null);
  await s.want('App2');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine2/ea', 'App2']);
  await s.entity('ea', 'Engine1');
  await blocked(s, 'Engine', '1.0.0', 'App', '^2.0.0');
  await s.entity('ea', null);
  await inSync(s);
});

test('an overlay also constrains an entity dependency', async t => {
  const s = await rolloutSite(t, {
    entities: { ea: 'Engine1' }, metadata: { Pack1: { dependencies: { Engine: '^1.0.0' } } },
  });
  await s.overlay('Pack1');
  await s.tick();
  await s.entity('ea', 'Engine2');
  await blocked(s, 'Engine', '2.0.0', 'Pack', '^1.0.0');
  await s.entity('ea', 'Engine1.5');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine1.5/ea']);
  await inSync(s);
});

test('a recalled overlay no longer constrains a replacement Engine', async t => {
  const s = await rolloutSite(t, {
    entities: { ea: 'Engine1' }, metadata: { Pack1: { dependencies: { Engine: '1.0.0' } } },
  });
  await s.overlay('Pack1');
  await s.tick();
  await s.recall('Pack1');
  await s.entity('ea', 'Engine2');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine2/ea']);
});

// With optional publisher signatures the Hub can order uncatalogued archives.
function stageUncatalogued(s, name) {
  s.registry.requireSignature = false;
  s.config.requirePublisherSignature = false;
  delete s.config.publisherPublicKeys;
  const digest = createHash('sha256').update(name).digest('hex');
  writeFileSync(join(s.artifactDir, digest + '.tar.gz'), name);
  return digest;
}

test('an uncatalogued Engine uses its entity version for the App dependency', async t => {
  const s = await rolloutSite(t, enginePlan);
  await s.registry.upsertEntity('site', {
    entityId: 'ea', product: 'Engine', kind: 'engine',
    desiredDigest: stageUncatalogued(s, 'Engine4'), desiredVersion: '4.0.0',
  });
  await blocked(s, 'Engine', '4.0.0', 'App', '1.0.0');
});

test('an uncatalogued overlay settings order leaves the App copies alone', async t => {
  const s = await rolloutSite(t, { entities: twoApps });
  await s.registry.setDesiredOverlay({
    installationId: 'site', overlayConfigDigest: stageUncatalogued(s, 'settings'),
  });
  await s.tick();
  assert.deepEqual(s.calls(), ['settings']);
  for (const id of ['ea', 'eb']) assert.equal(s.receipt().entities[id].archiveDigest, s.digest('App1'));
});

test('an uncatalogued overlay waits for its customer product freeze', async t => {
  const s = await rolloutSite(t);
  const overlayDigest = stageUncatalogued(s, 'Custom2');
  await s.registry.setDesiredOverlay({ installationId: 'site', overlayDigest });
  const hold = await s.registry.createFreeze({ scope: 'product:overlay:acme', reason: 'hold overlay' });
  const refused = await s.tick();
  assert.equal(refused.action, 'blocked');
  assert.match(refused.reason, /product:overlay:acme/);
  assert.deepEqual(s.calls(), []);
  await s.registry.liftFreeze(hold.id);
  const { directive } = await s.tick();
  assert.equal(directive.product, 'overlay:acme');
  assert.deepEqual(s.calls(), ['Custom2']);
});

test('Engine 2 waits for App 2, then installs before it', async t => {
  const s = await rolloutSite(t, enginePlan);
  await s.entity('ea', 'Engine2');
  await blocked(s, 'Engine', '2.0.0', 'App', '1.0.0');
  await s.want('App2');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine2/ea', 'App2']);
  await inSync(s);
});

test('only the last Engine step has to match the entity target', async t => {
  const s = await rolloutSite(t, {
    ...enginePlan, metadata: { Engine2: { migration: { minFromVersion: '1.5.0', mode: 'online', reversible: true } } },
  });
  await s.entity('ea', 'Engine2');
  await s.want('App2');
  assert.equal((await s.tick()).action, 'applied_plan');
  assert.deepEqual(s.calls(), ['Engine1.5/ea', 'Engine2/ea', 'App2']);
  await inSync(s);
});

function preview(s) {
  return fetch(s.config.hubUrl + '/api/v1/installations/site/reconcile-plan', {
    method: 'POST', headers: { authorization: 'Bearer ' + 'test'.repeat(10), 'content-type': 'application/json' }, body: '{}',
  });
}

test('reconcile-plan reports the frozen copy and keeps the conflicting digest 409', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'App1' } });
  await registerCopy(s, 'App1');
  await inSync(s);
  await s.want('App2');
  const hold = await freeze(s);
  const response = await preview(s);
  assert.equal(response.status, 200);
  const { gates } = await response.json();
  assert.equal(gates.allowed, false);
  assert.match(gates.reasons[0], /channel:dev.*ea/);
  await s.registry.liftFreeze(hold.id);
  await s.entity('ea', 'App1');
  const conflict = await preview(s);
  assert.equal(conflict.status, 409);
  assert.match((await conflict.json()).error, /Conflicting target digests/);
});

for (const frozen of [true, false]) {
  test('wave planning and launch ' + (frozen ? 'defer a frozen copy' : 'skip conflicting targets'), async t => {
    const s = await rolloutSite(t, { entities: { ea: 'App1' } });
    await registerCopy(s, 'App1');
    await inSync(s);
    await s.registry.registerInstallation({
      installationId: 'other', customer: 'other', desiredSolution: 'App',
      desiredSolutionVersion: '1.0.0', desiredArchiveDigest: s.digest('App1'),
    });
    const options = { solution: 'App', archiveDigest: s.digest('App2') };
    const wave = await s.registry.createWave({ ...options, batchSizes: [2] });
    const hold = frozen ? await freeze(s) : await s.entity('ea', 'App1');
    const planned = await s.registry.planWave(options);
    const running = await s.registry.tickWave(wave.id);
    const target = running.targets.find(t => t.installationId === 'site');
    assert.deepEqual(planned.canary.map(c => c.installationId), ['other']);
    assert.equal(running.state, 'rolling');
    assert.equal(target.state, frozen ? 'pending' : 'skipped');
    assert.equal(target.detail, planned.skipped[0].reason);
    assert.match(target.detail, frozen ? /frozen: channel:dev.*ea/ : /ea.*1\.0\.0.*2\.0\.0/);
    assert.equal((await s.status()).desired.archiveDigest, s.digest('App1'));
    if (frozen) {
      await s.registry.liftFreeze(hold.id);
      const resumed = await s.registry.tickWave(wave.id);
      assert.equal(resumed.targets.find(t => t.installationId === 'site').state, 'rolling');
      await s.tick();
      assert.deepEqual(s.calls(), ['App2/ea']);
      await inSync(s);
    }
  });
}

test('an unrelated channel freeze leaves untargeted copies free to move', async t => {
  const s = await rolloutSite(t, { entities: twoApps });
  await s.entity('ea', null);
  await s.entity('eb', null);
  await freeze(s);
  await s.want('App2');
  await s.tick();
  assert.deepEqual(s.calls(), ['App2']);
  await inSync(s);
});

test('a freeze reason mentioning a recalled release still blocks the order', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'App1' } });
  await registerCopy(s, 'App1');
  await s.registry.createFreeze({ scope: 'channel:dev', reason: 'investigate recalled release' });
  await s.want('App2');
  assert.equal((await s.tick()).action, 'blocked');
  assert.deepEqual(s.calls(), []);
});

test('two independent Engine targets can differ and settings still apply separately', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'Engine1', eb: 'Engine1' } });
  await s.entity('ea', 'Engine2');
  await s.entity('eb', 'Engine3');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine2/ea']);
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine3/eb']);
  assert.deepEqual(s.installed(), { ea: 'Engine2', eb: 'Engine3' });
  await s.entity('ea', 'Engine2', { replicas: 2 });
  assert.equal((await s.tick()).action, 'applied_config');
  assert.deepEqual(s.calls(), []);
  assert.deepEqual(read(join(s.config.configDir, 'ea', 'config.json')), { replicas: 2 });
  await inSync(s);
});

test('a recall rollback still runs through a copy freeze and a conflicting target', async t => {
  const s = await rolloutSite(t, { entities: twoApps });
  await registerCopy(s, 'App1');
  await s.entity('eb', 'App3');
  await freeze(s);
  await s.recall('App1');
  assert.equal((await s.tick()).action, 'rolled_back');
  assert.deepEqual(s.calls(), ['App0.9 back']);
});

const independent = { ea: 'Engine1', eb: 'Pack1' };

async function holdEngine(s, settings = false) {
  await s.registry.upsertEntity('site', {
    entityId: 'ea', product: 'Engine', kind: 'engine', channel: 'dev',
    desiredDigest: s.digest(settings ? 'Engine1' : 'Engine2'),
    ...(settings && { configOverrides: { replicas: 2 } }),
  });
  await freeze(s);
}

for (const [hold, reason] of [
  ['frozen channel', /channel:dev/],
  ['recalled target', /is recalled/],
  ['missing archive', /entity_artifact_not_staged/],
  ['frozen settings', /channel:dev/],
  ['dependency conflict', /App@1\.0\.0 requires Engine/],
]) {
  test('a permitted copy can move while ea waits for ' + hold, async t => {
    const s = await rolloutSite(t, {
      entities: independent, initialDependency: hold === 'dependency conflict' ? '1.0.0' : undefined,
    });
    if (hold.startsWith('frozen')) await holdEngine(s, hold === 'frozen settings');
    else await s.entity('ea', 'Engine2');
    if (hold === 'missing archive') rmSync(join(s.artifactDir, s.digest('Engine2') + '.tar.gz'));
    if (hold === 'recalled target') {
      await s.recall('Engine2');
      await s.recall('Pack1');
    }
    await s.entity('eb', 'Pack2');
    const order = await s.tick();
    assert.deepEqual(s.calls(), ['Pack2/eb'], order.reason);
    assert.equal(order.directive.entityId, 'eb');
    if (hold === 'frozen settings') {
      assert.equal((await s.tick([], { hubUrl: 'http://127.0.0.1:9' })).offline, true);
      assert.equal(existsSync(join(s.config.configDir, 'ea', 'config.json')), false);
    }
    const refused = await s.tick();
    assert.equal(refused.action, hold === 'recalled target' ? 'recalled' : 'blocked');
    assert.equal(refused.directive.entityId, 'ea');
    assert.match(refused.reason, reason);
    assert.deepEqual(s.calls(), []);
    await s.entity('eb', 'Pack2', { replicas: 3 });
    assert.equal((await s.tick()).action, 'applied_config');
    assert.deepEqual(read(join(s.config.configDir, 'eb', 'config.json')), { replicas: 3 });
    assert.equal((await s.tick()).reason, refused.reason);
  });
}

test('a permitted copy failure still trips the site circuit breaker', async t => {
  const s = await rolloutSite(t, { entities: independent, autoPause: true });
  await holdEngine(s);
  await s.entity('eb', 'Pack2');
  const result = await s.tick(['fail']);
  assert.equal(result.action, 'rolled_back');
  assert.deepEqual(s.calls(), ['Pack2/eb', 'Pack1/eb back']);
  const status = await s.status();
  assert.equal(status.paused, true);
  assert.equal(status.failedTargetDigest, s.digest('Pack2'));
});

test('the first refusal survives another refusal and a new target for the second copy', async t => {
  const s = await rolloutSite(t, { entities: independent });
  await holdEngine(s);
  await s.entity('eb', 'Pack2');
  await s.recall('Pack2');
  const first = await s.tick();
  assert.equal(first.directive.entityId, 'ea');
  assert.equal(first.action, 'blocked');
  await s.release('Pack', 3, 'agent-pack');
  await s.entity('eb', 'Pack3');
  await s.tick();
  assert.deepEqual(s.calls(), ['Pack3/eb']);
  assert.equal((await s.tick()).reason, first.reason);
});

function singleArchive(s, name) {
  const archiveDigest = s.digest(name);
  return { archiveDigest, archivePath: join(s.artifactDir, archiveDigest + '.tar.gz') };
}

for (const registered of [false, true]) {
  test('overlay product freezes apply with ' + (registered ? 'one copy' : 'no copies'), async t => {
    const s = await rolloutSite(t, { entities: registered ? { ea: 'Pack1' } : {} });
    if (registered) await s.entity('ea', null);
    await s.overlay('Pack2');
    for (const product of ['App', 'Pack']) {
      const hold = await s.registry.createFreeze({ scope: 'product:' + product, reason: 'hold' });
      const result = await s.tick();
      assert.equal(result.action, 'blocked');
      assert.ok(result.reason.includes(hold.scope), result.reason);
      assert.deepEqual(s.calls(), []);
      await assert.rejects(exportOrder(s, singleArchive(s, 'Pack2')), new RegExp(hold.scope));
      await s.registry.liftFreeze(hold.id);
    }
    await s.registry.createFreeze({ scope: 'product:Engine', reason: 'unrelated' });
    await s.tick();
    assert.deepEqual(s.calls(), [registered ? 'Pack2/ea' : 'Pack2']);
    assert.equal((await exportOrder(s, singleArchive(s, 'Pack2'))).productName, 'Pack');
  });
}

test('a freeze of the main product leaves an independent entity order alone', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'Engine1' } });
  await s.registry.createFreeze({ scope: 'product:App', reason: 'hold App' });
  await s.entity('ea', 'Engine2');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine2/ea']);
});

for (const target of ['App2', 'Pack2', 'Engine2']) {
  test('a paused site with no rollout keeps its usual answer for recalled ' + target, async t => {
    const s = await rolloutSite(t, { entities: { ea: 'Engine1' } });
    if (target === 'App2') await s.want(target);
    if (target === 'Pack2') await s.overlay(target);
    if (target === 'Engine2') await s.entity('ea', target);
    await s.registry.pause('site', 'wait');
    await s.recall(target);
    const result = await s.tick();
    // The main solver sees the recall. A pause hides overlay drift and blocks the entity gate.
    assert.equal(result.action, { App2: 'recalled', Pack2: 'noop', Engine2: 'blocked' }[target]);
    assert.equal(result.directive.archiveDigest, s.digest(target === 'Pack2' ? 'App1' : target));
    assert.deepEqual(s.calls(), []);
    await assert.rejects(s.registry.checkGate('site', { archiveDigest: s.digest(target) }), /is paused/);
  });

  test('a hold mentioning a recall differs from a real recall for ' + target, async t => {
    const s = await rolloutSite(t, { entities: { ea: 'Engine1' } });
    if (target === 'App2') await s.want(target);
    if (target === 'Pack2') await s.overlay(target);
    if (target === 'Engine2') await s.entity('ea', target);
    const hold = await s.registry.createFreeze({ scope: 'global', reason: 'investigate recalled release' });
    const held = await s.tick();
    assert.equal(held.action, 'blocked');
    assert.match(held.reason, /investigate recalled release/);
    await s.registry.liftFreeze(hold.id);
    await s.recall(target);
    assert.equal((await s.tick()).action, 'recalled');
    assert.deepEqual(s.calls(), []);
  });
}

test('a key revocation mentioning a recall remains blocked', async t => {
  const s = await rolloutSite(t);
  await s.want('App2');
  await s.registry.addPublisherKey({ keyId: 'next', publicKeyPem: s.config.publisherPublicKeys.next });
  await s.registry.revokePublisherKey('next', { reason: 'investigate recalled release' });
  const held = await s.tick();
  assert.equal(held.action, 'blocked');
  assert.match(held.reason, /revoked publisher key/);
});

test('a dependency named recalled-tool does not make a solver conflict a recall', async t => {
  const s = await rolloutSite(t, { metadata: { App2: { dependencies: { 'recalled-tool': '1.0.0' } } } });
  await s.want('App2');
  const held = await s.tick();
  assert.equal(held.action, 'blocked');
  assert.match(held.reason, /dependency conflict for recalled-tool/);
});

test('a dependency recalled after solving still withdraws the plan at its gate', async t => {
  const s = await rolloutSite(t, { dependency: '2.0.0' });
  await s.want('App2');
  const solve = s.registry.solvePlan.bind(s.registry);
  t.mock.method(s.registry, 'solvePlan', async (...args) => {
    const plan = await solve(...args);
    await s.recall('Engine2');
    return plan;
  }, { times: 1 });
  const held = await s.tick();
  assert.equal(held.action, 'recalled');
  assert.match(held.reason, /plan step Engine@2\.0\.0.*is recalled/);
  assert.deepEqual(s.calls(), []);
});

for (const alert of ['recalled', 'revoked']) {
  test('App 3 can replace a ' + alert + ' App 2 target on both copies', async t => {
    const s = await rolloutSite(t, { entities: twoApps });
    for (const id of ['ea', 'eb']) await s.entity(id, 'App2');
    if (alert === 'recalled') await s.recall('App2');
    else {
      await s.registry.addPublisherKey({ keyId: 'next', publicKeyPem: s.config.publisherPublicKeys.next });
      await s.registry.revokePublisherKey('next');
    }
    await s.want('App3');
    await s.tick();
    assert.deepEqual(s.calls(), ['App3']);
    for (const id of ['ea', 'eb']) assert.equal(s.receipt().entities[id].archiveDigest, s.digest('App3'));
  });
}

function exportOrder(s, options) {
  return exportAirgapBundle({
    installationId: 'site', registry: s.registry, artifactsDir: s.artifactDir, outputDir: join(s.artifactDir, 'out'),
    publisherPrivateKeyPem: publisher.privateKey, ...options,
  });
}

function planExport(s, mode) {
  if (mode === 'solved') return { includePlan: true, targetDigest: s.digest('App2') };
  // Explicit steps may carry only the digest. The catalog identifies the product.
  return { steps: ['Engine2', 'App2'].map(name => ({ archiveDigest: s.digest(name) })) };
}

for (const [catalog, explicit, expected] of [
  [null, 'online', 'maintenance'],
  ['online', 'maintenance', 'maintenance'],
  ['online', 'online', 'online'],
]) {
  test('explicit migration uses the stricter mode for ' + catalog + ' and ' + explicit, async t => {
    const s = await rolloutSite(t, {
      metadata: { App2: { migration: catalog && { mode: catalog, reversible: true } } },
    });
    const order = { steps: [{ archiveDigest: s.digest('App2'), migrationMode: explicit }] };
    await s.registry.setMaintenanceWindow('site', {
      daysOfWeek: [(new Date().getUTCDay() + 3) % 7], startHour: 0, durationMinutes: 60,
    });
    if (expected === 'maintenance') {
      await assert.rejects(exportOrder(s, order), /requires maintenance window/);
      assert.equal(existsSync(join(s.artifactDir, 'out')), false);
      await s.registry.setMaintenanceWindow('site', {
        daysOfWeek: [0, 1, 2, 3, 4, 5, 6], startHour: 0, durationMinutes: 1440,
      });
    }
    const bundle = await exportOrder(s, order);
    assert.equal(bundle.migrationMode, expected);
    assert.equal(bundle.steps[0].migrationMode, expected);
  });
}

test('an explicit migration uses the step mode or kind default without a catalog record', async t => {
  const s = await rolloutSite(t);
  const step = { product: 'App', kind: 'solution', archiveDigest: stageUncatalogued(s, 'App4'), toVersion: '4.0.0' };
  await s.registry.setMaintenanceWindow('site', {
    daysOfWeek: [(new Date().getUTCDay() + 3) % 7], startHour: 0, durationMinutes: 60,
  });
  await assert.rejects(exportOrder(s, { steps: [step] }), /requires maintenance window/);
  const bundle = await exportOrder(s, { steps: [{ ...step, migrationMode: 'online' }] });
  assert.equal(bundle.steps[0].migrationMode, 'online');
});

test('an explicit migration uses the running App before its retained component', async t => {
  const s = await rolloutSite(t, {
    metadata: { App3: { migration: { mode: 'online', reversible: true, minFromVersion: '2.0.0' } } },
  });
  await s.want('App2');
  await s.tick();
  await s.want('App1');
  write(s.config.receiptFile, { ...s.initial, components: { Engine: s.releases.Engine1 } });
  await inSync(s);
  const status = await s.status();
  assert.equal(status.actual.solutionVersion, '1.0.0');
  assert.equal(status.components.App.version, '2.0.0');
  const step = name => ({ archiveDigest: s.digest(name) });
  await assert.rejects(exportOrder(s, { steps: [step('App3')] }), /current version 1\.0\.0 is below migration.minFromVersion 2\.0\.0/);
  assert.equal(existsSync(join(s.artifactDir, 'out')), false);
  const bundle = await exportOrder(s, { steps: [step('App2'), step('App3')] });
  assert.deepEqual(bundle.steps.map(item => item.toVersion), ['2.0.0', '3.0.0']);
});

for (const mode of ['solved', 'explicit']) {
  for (const [gate, message] of [
    ['Engine freeze', /product:Engine/],
    ['Engine window', /maintenance window/],
    ['Engine approval', /approved change request.*Engine/],
    ['site freeze', /channel:release/],
  ]) {
    test('air-gap preflight checks ' + gate + ' before writing the ' + mode + ' plan', async t => {
      const s = await rolloutSite(t, {
        dependency: '2.0.0', requireApproval: gate === 'Engine approval',
        metadata: { Engine2: { migration: { mode: 'maintenance', reversible: true } } },
      });
      await inSync(s);
      if (gate === 'Engine window') {
        await s.registry.setMaintenanceWindow('site', {
          daysOfWeek: [(new Date().getUTCDay() + 3) % 7], startHour: 0, durationMinutes: 60,
        });
      } else if (gate === 'Engine approval') {
        const request = await s.registry.createChangeRequest({
          installationId: 'site', archiveDigest: s.digest('App2'), reason: 'App only', requestedBy: 'operator',
        });
        await s.registry.approveChangeRequest(request.id, { approver: 'reviewer' });
      } else {
        await s.registry.createFreeze({ scope: gate === 'site freeze' ? 'channel:release' : 'product:Engine', reason: 'hold' });
      }
      await s.want('App2');
      const online = await s.tick();
      assert.equal(online.action, 'blocked');
      assert.match(online.reason, message);
      await assert.rejects(exportOrder(s, planExport(s, mode)), message);
      assert.equal(existsSync(join(s.artifactDir, 'out')), false);
      if (gate === 'Engine approval') {
        const { planDigest } = await s.registry.solvePlan('site', { targetDigest: s.digest('App2') });
        const request = await s.registry.createChangeRequest({
          installationId: 'site', planDigest, reason: 'full plan', requestedBy: 'operator',
        });
        await s.registry.approveChangeRequest(request.id, { approver: 'reviewer' });
        const manifest = await exportOrder(s, planExport(s, mode));
        assert.deepEqual(manifest.steps.map(step => step.product), ['Engine', 'App']);
      }
    });
  }
}

const businessGate = {
  baselineId: 'unaccepted', baselineDigest: 'a'.repeat(64), scope: 'isolated',
  requiredServices: ['apollo'], maxAgeSeconds: 600, maxP95Ratio: 1.25,
};

for (const mode of ['single', 'solved', 'explicit']) {
  test('a missing platform baseline holds the ' + mode + ' App export', async t => {
    const s = await rolloutSite(t, { dependency: mode === 'single' ? undefined : '2.0.0' });
    await s.registry.setBusinessGate('site', businessGate);
    await s.want('App2');
    const online = await s.tick();
    assert.equal(online.action, 'blocked');
    assert.match(online.reason, /platform_baseline_gate_blocked: Missing baseline/);
    const order = mode === 'single' ? singleArchive(s, 'App2') : planExport(s, mode);
    await assert.rejects(exportOrder(s, order), /Missing baseline or business acceptance/);
    assert.equal(existsSync(join(s.artifactDir, 'out')), false);
  });
}

test('a missing platform baseline leaves an overlay alone online and in both exports', async t => {
  const s = await rolloutSite(t);
  await s.registry.setBusinessGate('site', businessGate);
  await s.overlay('Pack2');
  await s.tick();
  assert.deepEqual(s.calls(), ['Pack2']);
  const pack = singleArchive(s, 'Pack2');
  assert.equal((await exportOrder(s, pack)).productName, 'Pack');
  assert.equal((await exportOrder(s, { steps: [pack] })).productName, 'Pack');
});

test('an uncatalogued step stays unavailable online and when signatures are required', async t => {
  const s = await rolloutSite(t);
  const step = { product: 'Pack', kind: 'agent-pack', archiveDigest: stageUncatalogued(s, 'Pack4'), toVersion: '4.0.0' };
  await assert.rejects(s.registry.checkPlanGate('site', { steps: [step] }), /not registered in catalog/);
  s.registry.requireSignature = true;
  await assert.rejects(exportOrder(s, { steps: [step] }), /not registered in catalog|lacks required publisher signature/);
});

function exportPack4(s) {
  const archiveDigest = stageUncatalogued(s, 'Pack4');
  return exportOrder(s, { steps: [{ product: 'Pack', kind: 'agent-pack', toVersion: '4.0.0', archiveDigest }] });
}

test('an uncatalogued air-gap Pack ignores an App target on export and apply', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'App1' } });
  await inSync(s);
  await exportPack4(s);
  const result = await applyAirgapBundle({
    bundleDir: join(s.artifactDir, 'out'), installationId: 'site', adapter: s.config.adapter,
    publisherPublicKeys: publisher.publicKey, spokePrivateKeyPem: s.config.privateKeyPem,
    currentArchiveDigest: s.digest('App1'),
  });
  assert.deepEqual(result.appliedReceipts.map(r => [r.product, r.version]), [['Pack', '4.0.0']]);
  assert.deepEqual(s.calls(), ['Pack4']);
  assert.deepEqual(s.installed(), { ea: 'App1', Pack: 'Pack4' });
});

test('an uncatalogued air-gap Pack still checks the Pack copy target before export', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'Pack1' } });
  await s.release('Pack', 3, 'agent-pack');
  await s.entity('ea', 'Pack3');
  await assert.rejects(exportPack4(s), /entity ea targets Pack@3\.0\.0.*Pack@4\.0\.0/);
  assert.equal(existsSync(join(s.artifactDir, 'out')), false);
});

test('an air-gap plan may cross an intermediate App version', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'App1' } });
  await s.entity('ea', 'App3');
  // Air-gap apply uses step order even if the file lists the last step first.
  const steps = ['App3', 'App2'].map((name, i) => ({ order: 2 - i, archiveDigest: s.digest(name) }));
  const manifest = await exportOrder(s, { steps });
  assert.deepEqual(manifest.steps.sort((a, b) => a.order - b.order).map(step => step.toVersion), ['2.0.0', '3.0.0']);
});

for (const mode of ['single overlay', 'solved plan', 'explicit plan']) {
  for (const frozen of [true, false]) {
    test('air-gap ' + mode + ' writes nothing for a ' + (frozen ? 'frozen copy' : 'conflicting target'), async t => {
      const single = mode === 'single overlay';
      const name = single ? 'Pack1' : 'Engine1';
      const s = await rolloutSite(t, { dependency: '2.0.0', entities: { ea: name } });
      await inSync(s);
      if (frozen) {
        await registerCopy(s, name);
        await freeze(s);
      }
      const archiveDigest = s.digest('Pack2');
      const options = single ? { archiveDigest, archivePath: join(s.artifactDir, archiveDigest + '.tar.gz') }
        : mode === 'solved plan' ? { includePlan: true, targetDigest: s.digest('App2') }
        : { steps: ['App2', 'Engine2'].map(n => ({ archiveDigest: s.digest(n) })) };
      await assert.rejects(exportOrder(s, options), frozen ? /channel:dev.*ea/ : /ea.*1\.0\.0.*2\.0\.0/);
      const out = join(s.artifactDir, 'out');
      if (existsSync(out)) assert.deepEqual(readdirSync(out, { recursive: true }), []);
    });
  }
}
