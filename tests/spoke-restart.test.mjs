import assert from 'node:assert/strict';
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { rolloutSite } from './rollout-site.mjs';
import { read, write } from './spoke-fixture.mjs';

const plan = { dependency: '2.0.0' };
const bothPlans = { ...plan, initialDependency: '>=1.0.0 <2.0.0' };
const oneEngine = { entities: { ea: 'Engine1' } };
const offline = { hubUrl: 'http://127.0.0.1:9' };

test('the Hub can select App 1 again after an irreversible App 2 was interrupted', async t => {
  const s = await rolloutSite(t, { irreversible: 'App2' });
  await s.want('App2');
  await s.cut();
  await s.want('App1');
  await s.tick();
  const first = s.reports()[0];
  assert.equal(first.health.status, 'unknown');
  assert.equal(first.blockedReason, null);
  assert.equal(first.health.lastVerifiedAt, s.initial.lastVerifiedAt);
  assert.deepEqual(first.health.checks._rolloutInProgress, {
    open: [{ product: 'App', archiveDigest: s.digest('App2'), reversible: false }],
  });
  assert.deepEqual(s.calls(), ['App1']);
  assert.equal((await s.status()).healthStatus, 'healthy');
});

test('the same desired plan starts with the interrupted Engine again', async t => {
  const s = await rolloutSite(t, plan);
  await s.want('App2');
  await s.cut();
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine2', 'App2']);
  assert.deepEqual(s.reports()[0].health.checks._rolloutInProgress.open,
    [{ product: 'Engine', archiveDigest: s.digest('Engine2') }]);
  assert.equal(s.receipt().rolloutProgress, undefined);
});

async function cutTool(t, { target = 'App1.5', toolDependency = '^1.0.0', irreversible } = {}) {
  const s = await rolloutSite(t, { ...bothPlans, toolDependency, irreversible });
  await s.want(target);
  await s.cut(target === 'App2' ? [null, null, 'cut'] : ['cut']);
  assert.deepEqual(s.calls(), target === 'App2' ? ['Engine2', 'App2', 'Tool2'] : ['Tool2']);
  assert.equal(s.installed().Tool, 'Tool2');
  assert.equal(s.receipt().components.Tool.archiveDigest, s.digest('Tool1'));
  return s;
}

async function checkToolRepair(s, calls, app, engine) {
  await s.tick();
  assert.deepEqual(s.calls(), calls);
  const installed = { App: app, Engine: engine, Tool: 'Tool2' };
  assert.deepEqual(s.installed(), installed);
  const receipt = s.receipt();
  for (const [product, name] of Object.entries(installed)) {
    assert.equal(receipt.components[product].archiveDigest, s.digest(name));
  }
  assert.equal(receipt.rolloutProgress, undefined);
  assert.equal((await s.status()).healthStatus, 'healthy');
}

test('the next tick finishes the interrupted Tool step after App and Engine are installed', async t => {
  const s = await cutTool(t, { target: 'App2', toolDependency: '^2.0.0' });
  await checkToolRepair(s, ['Tool2'], 'App2', 'Engine2');
});

test('the Hub blocks an Engine upgrade that would break the open Tool and can resume the original plan', async t => {
  const s = await cutTool(t);
  await s.want('App2');
  const result = await s.tick();
  assert.equal(result.action, 'blocked');
  assert.match(result.reason, /dependency conflict for Engine/i);
  assert.deepEqual(s.calls(), []);
  const status = await s.status();
  assert.equal(status.healthStatus, 'unknown');
  assert.deepEqual(status.healthChecks._rolloutInProgress.open, [{ product: 'Tool', archiveDigest: s.digest('Tool2') }]);
  await s.want('App1.5');
  await checkToolRepair(s, ['Tool2', 'App1.5'], 'App1.5', 'Engine1');
});

test('a recalled open Tool waits on the installed App and moves with a new App', async t => {
  const s = await cutTool(t);
  await s.want('App1');
  await s.recall('Tool1');
  assert.equal((await s.tick()).action, 'recalled');
  assert.deepEqual(s.calls(), []);
  assert.equal((await s.status()).healthStatus, 'unknown');
  await s.want('App3');
  await checkToolRepair(s, ['App3', 'Tool2'], 'App3', 'Engine1');
});

test('an Engine upgrade repeats an interrupted irreversible Tool step when Tool 1 no longer fits', async t => {
  const s = await cutTool(t, { irreversible: 'Tool2', toolDependency: '>=1.0.0 <3.0.0' });
  assert.equal(s.receipt().rolloutProgress.open[0].reversible, false);
  await s.want('App2');
  await checkToolRepair(s, ['Engine2', 'App2', 'Tool2'], 'App2', 'Engine2');
});

test('dropping a dependency leaves it open until a desired plan includes it', async t => {
  const s = await rolloutSite(t, plan);
  await s.want('App2');
  await s.cut();
  await s.want('App1');
  await assertWaiting(s, [undefined]);
  await s.want('App2');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine2', 'App2']);
  assert.equal(s.receipt().health.status, 'healthy');
});

test('an irreversible dependency waits for a plan containing it', async t => {
  const s = await rolloutSite(t, { ...plan, irreversible: 'Engine2' });
  await s.want('App2');
  await s.cut();
  await s.want('App1');
  await s.tick();
  assert.deepEqual(s.calls(), []);
  assert.equal((await s.status()).healthStatus, 'unknown');
  assert.deepEqual(s.receipt().rolloutProgress, {
    open: [{ product: 'Engine', archiveDigest: s.digest('Engine2'), reversible: false }],
  });
  await s.want('App2');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine2', 'App2']);
});

test('a recalled desired App waits for a different selection', async t => {
  const s = await rolloutSite(t);
  await s.want('App2');
  await s.cut();
  await s.recall('App2');
  assert.equal((await s.tick()).action, 'recalled');
  assert.deepEqual(s.calls(), []);
  assert.equal((await s.status()).healthStatus, 'unknown');
  await s.want('App1');
  await s.tick();
  assert.deepEqual(s.calls(), ['App1']);
  assert.equal(s.receipt().rolloutProgress, undefined);
});

test('a recalled entity waits for a new target and uses its current Hub settings', async t => {
  const s = await rolloutSite(t, oneEngine);
  await s.entity('ea', 'Engine2', { replicas: 2 });
  await s.cut();
  await s.entity('ea', 'Engine2', { replicas: 3 });
  await s.recall('Engine2');
  assert.equal((await s.tick()).action, 'recalled');
  assert.deepEqual(s.calls(), []);
  assert.equal((await s.status()).healthStatus, 'unknown');
  await s.entity('ea', 'Engine1', { replicas: 3 });
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine1/ea']);
  assert.deepEqual(read(join(s.config.configDir, 'ea', 'config.json')), { replicas: 3 });
  assert.equal(s.receipt().entities.ea.archiveDigest, s.digest('Engine1'));
});

test('recall of both App versions still uses the safe fallback after an irreversible attempt', async t => {
  const s = await rolloutSite(t, { irreversible: 'App2' });
  await s.want('App2');
  await s.cut();
  await s.recall('App2');
  await s.recall('App1');
  await s.tick();
  assert.deepEqual(s.calls(), ['App0.9 back']);
  assert.ok(s.reports()[0].health.checks._rolloutInProgress.open);
  assert.equal(s.receipt().rolloutProgress, undefined);
});

test('a cut in the fallback follows the current recall and then a lifted recall', async t => {
  const s = await rolloutSite(t);
  await s.want('App2');
  await s.tick();
  await s.want('App1');
  await s.recall('App2');
  await s.cut();
  await s.cut();
  assert.deepEqual(s.calls(), ['App1 back']);
  await s.registry.clearRecall(s.digest('App2'));
  await s.want('App2');
  await s.tick();
  assert.deepEqual(s.calls(), ['App2']);
  assert.equal(s.receipt().health.status, 'healthy');
});

test('a probe broken by App 2 cannot blame a pending Engine update', async t => {
  const s = await rolloutSite(t, oneEngine);
  s.config.healthProbes = { commands: [{ command: process.execPath, args: ['-e',
    `if (require(${JSON.stringify(s.log)}).at(-1) === 'App2') process.exit(1)`] }] };
  await s.want('App2');
  await s.cut();
  await s.want('App1');
  await s.entity('ea', 'Engine2');
  await s.tick();
  assert.deepEqual(s.calls(), ['App1']);
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine2/ea']);
  assert.equal((await s.status()).failedTargetDigest, null);
});

test('one resume after fixing settings lets the site advance past an interrupted App', async t => {
  const s = await rolloutSite(t, { ...oneEngine, autoPause: true });
  s.config.healthProbes = { commands: [{ command: process.execPath, args: ['-v'] }] };
  await s.want('App2');
  await s.cut();
  await s.want('App1');
  await s.entity('ea', 'Engine1', { replicas: 2 });
  writeFileSync(s.config.configDir, 'file');
  await s.tick();
  assert.deepEqual(s.calls(), ['App1']);
  await assert.rejects(s.tick(), /ENOTDIR|EEXIST/);
  assert.match((await s.status()).blockedReason, /^config_apply_failed:/);
  rmSync(s.config.configDir);
  mkdirSync(s.config.configDir);
  await s.resume();
  await s.tick();
  assert.deepEqual(read(join(s.config.configDir, 'ea', 'config.json')), { replicas: 2 });
  await s.want('App3');
  await s.tick();
  assert.deepEqual(s.calls(), ['App3']);
  assert.equal((await s.status()).paused, false);
});

test('a sibling replacing the product checkpoint cannot authorize a recalled Engine on ea', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'Engine1', eb: 'Engine1' } });
  write(s.config.receiptFile, { ...s.initial, entities: {} });
  await s.entity('ea', 'Engine2');
  await s.cut();
  await s.recall('Engine1');
  await s.entity('ea', null);
  await s.tick();
  assert.deepEqual(s.calls(), []);
  await s.entity('eb', 'Engine3');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine3/eb']);
  await s.tick();
  assert.deepEqual(s.calls(), []);
  assert.equal((await s.status()).healthStatus, 'unknown');
  await s.entity('ea', 'Engine3');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine3/ea']);
});

test('a different overlay cannot authorize a missing, recalled Pack checkpoint', async t => {
  const s = await rolloutSite(t);
  write(s.config.receiptFile, { ...s.initial, overlayDigest: s.digest('Pack1') });
  await s.overlay('Pack2');
  await s.cut();
  await s.overlay('Extra2');
  await s.tick();
  assert.deepEqual(s.calls(), ['Extra2']);
  await s.recall('Pack1');
  await s.tick();
  assert.deepEqual(s.calls(), []);
  assert.equal((await s.status()).healthStatus, 'unknown');
});

test('an open overlay repeats the selected Pack and waits when the selection is withdrawn', async t => {
  const s = await rolloutSite(t);
  await s.overlay('Pack1');
  await s.tick();
  await s.overlay('Pack2');
  await s.cut();
  await s.overlay('Pack1');
  const desired = await s.tick();
  assert.deepEqual(s.calls(), ['Pack1']);
  assert.equal(desired.directive.reason, 'overlay_hot_update_permitted');
  await s.overlay('Pack2');
  await s.cut();
  await s.overlay(null);
  await assertWaiting(s, [undefined]);
});

test('a cut in undo retries the order and keeps App open if both calls fail', async t => {
  const s = await rolloutSite(t);
  await s.want('App2');
  s.config.healthProbes = { commands: [{ command: process.execPath, args: ['-e',
    `if (require(${JSON.stringify(s.log)}).at(-1) === 'App2') process.exit(1)`] }] };
  await s.cut([null, 'cut']);
  delete s.config.healthProbes;
  await assert.rejects(s.tick(['fail', 'fail']), /Command failed/);
  assert.deepEqual(s.calls(), ['App2', 'App2 back']);
  assert.equal(s.reports().at(-1).health.status, 'unhealthy');
  assert.deepEqual(s.receipt().rolloutProgress, { open: [{ product: 'App', archiveDigest: s.digest('App2') }] });
  assert.equal((await s.tick()).action, 'blocked');
  assert.deepEqual(s.calls(), []);
  assert.ok(s.reports().every(r => r.health.status !== 'healthy'));
  await s.resume();
  await s.tick();
  assert.deepEqual(s.calls(), ['App2']);
});

test('after cutting the last undo one plan runs Engine before App', async t => {
  const s = await rolloutSite(t, plan);
  await s.want('App2');
  await s.cut([null, 'fail', null, 'cut']);
  assert.equal((await s.tick()).action, 'applied_plan');
  assert.deepEqual(s.calls(), ['Engine2', 'App2']);
  assert.equal(s.receipt().health.status, 'healthy');
});

test('the first installation of a dependency has no recorded version to restore', async t => {
  const s = await rolloutSite(t, plan);
  write(s.config.receiptFile, { ...s.initial, components: { App: s.releases.App1 } });
  await s.want('App2');
  await s.cut();
  await s.want('App1');
  await s.tick();
  assert.deepEqual(s.calls(), []);
  assert.deepEqual((await s.status()).healthChecks._rolloutInProgress.open,
    [{ product: 'Engine', archiveDigest: s.digest('Engine2') }]);
  await s.want('App2');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine2', 'App2']);
});

test('a missing Engine archive downloads as a dependency step of the installed App', async t => {
  const s = await rolloutSite(t, bothPlans);
  await s.want('App2');
  await s.cut();
  await s.want('App1');
  const archive = join(s.config.archiveCacheDir, s.digest('Engine1') + '.tar.gz');
  rmSync(archive);
  const result = await s.tick();
  assert.equal(result.action, 'applied_plan');
  assert.deepEqual(s.calls(), ['Engine1']);
  assert.ok(existsSync(archive));
  assert.equal(s.receipt().rolloutProgress, undefined);
});

test('a dependency repair waits for approval of its step', async t => {
  const s = await rolloutSite(t, bothPlans);
  await s.want('App2');
  await s.cut();
  await s.want('App1');
  await s.registry.pool.query(`UPDATE ${s.registry._t('fleet_installations')} SET require_approval=true`);
  const result = await s.tick();
  assert.equal(result.action, 'blocked');
  assert.match(result.reason, /approved/);
  assert.deepEqual(s.calls(), []);
  assert.equal((await s.status()).healthStatus, 'unknown');
  const request = await s.registry.createChangeRequest({
    installationId: 'site', archiveDigest: s.digest('Engine1'), reason: 'repair', requestedBy: 'operator',
  });
  await s.registry.approveChangeRequest(request.id, { approver: 'reviewer' });
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine1']);
});

test('a pause holds even a matching desired digest until resume', async t => {
  const s = await rolloutSite(t);
  await s.want('App2');
  await s.cut();
  await s.registry.pause('site', 'investigating');
  await s.want('App1');
  await s.tick();
  assert.deepEqual(s.calls(), []);
  await s.resume();
  await s.tick();
  assert.deepEqual(s.calls(), ['App1']);
});

test('offline retry needs a cached step for the interrupted copy', async t => {
  const s = await rolloutSite(t);
  await s.tick();
  const noWork = read(s.config.desiredStateCacheFile);
  await s.want('App2');
  await s.cut();
  const order = read(s.config.desiredStateCacheFile);
  write(s.config.desiredStateCacheFile, noWork);
  const wait = await s.tick([], offline);
  assert.equal(wait.action, 'offline_deferred');
  assert.equal(wait.reason, 'interrupted_rollout');
  assert.equal(s.receipt().health.status, 'unknown');
  write(s.config.desiredStateCacheFile, order);
  await s.tick([], offline);
  assert.deepEqual(s.calls(), ['App2']);
  assert.equal(s.receipt().rolloutProgress, undefined);
});

test('lifting a quarantine with App open takes one resume', async t => {
  const s = await rolloutSite(t, { autoPause: true });
  await s.want('App2');
  await s.cut();
  await s.recall('App0.9');
  await s.recall('App1');
  assert.equal((await s.tick()).action, 'recalled');
  await s.registry.clearRecall(s.digest('App1'));
  await s.want('App3');
  await s.resume();
  await s.tick();
  assert.deepEqual(s.calls(), ['App3']);
  assert.equal(s.reports()[0].blockedReason, null);
  assert.equal((await s.status()).paused, false);
});

test('one product step settles both open entities in the selected App plan', async t => {
  const s = await rolloutSite(t, { ...bothPlans, entities: { ea: 'Engine1.5', eb: 'Engine1' } });
  await s.entity('ea', null);
  await s.entity('eb', null);
  await s.want('App2');
  await s.cut();
  assert.deepEqual(s.receipt().rolloutProgress.open.map(c => c.entityId).sort(), ['ea', 'eb']);
  await s.want('App1');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine1']);
  assert.equal(s.receipt().rolloutProgress, undefined);
  for (const id of ['ea', 'eb']) assert.equal(s.receipt().entities[id].archiveDigest, s.digest('Engine1'));
  assert.equal((await s.status()).healthStatus, 'healthy');
});

test('an interrupted first site installation runs the desired release again', async t => {
  const s = await rolloutSite(t);
  rmSync(s.config.receiptFile);
  await s.cut();
  await s.tick();
  assert.deepEqual(s.calls(), ['App1']);
  assert.deepEqual(s.reports()[0].health.checks._rolloutInProgress.open,
    [{ product: 'App', archiveDigest: s.digest('App1') }]);
  assert.equal(s.receipt().health.status, 'healthy');
});

test('a legacy rollout_in_progress receipt still reports its original failure', async t => {
  const s = await rolloutSite(t);
  write(s.config.receiptFile, { ...s.initial, health: { status: 'unhealthy' }, blockedReason: 'rollout_in_progress' });
  await s.tick();
  assert.equal(s.reports()[0].blockedReason, 'rollout_in_progress');
  assert.equal(s.reports()[0].health.status, 'unhealthy');
  await s.want('App2');
  await s.cut();
  assert.equal(s.receipt().health.status, 'unknown');
  assert.equal(s.receipt().blockedReason, null);
  await s.tick();
  assert.deepEqual(s.calls(), ['App2']);
  assert.equal(s.receipt().health.status, 'healthy');
});

test('installing App with a one-archive cache retains the entity archive', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'Engine1.5' } });
  s.config.maxCachedArchives = 1;
  await s.want('App2');
  await s.tick();
  assert.ok(existsSync(join(s.config.archiveCacheDir, s.digest('Engine1.5') + '.tar.gz')));
});

async function assertWaiting(s, ids) {
  await s.tick();
  assert.deepEqual(s.calls(), []);
  const status = await s.status();
  assert.equal(status.healthStatus, 'unknown');
  assert.deepEqual(status.healthChecks._rolloutInProgress.open.map(c => c.entityId).sort(), ids);
}

test('a frozen sole entity never receives an unwanted Engine after a cut, even after thaw', async t => {
  const s = await rolloutSite(t, plan);
  await s.want('App2');
  await s.cut();
  await s.want('App1');
  await s.registry.upsertEntity('site', { entityId: 'ea', product: 'Engine', kind: 'engine', channel: 'dev' });
  const freeze = await s.registry.createFreeze({ scope: 'channel:dev', reason: 'investigation' });
  await assertWaiting(s, [undefined]);
  await s.registry.liftFreeze(freeze.id);
  await assertWaiting(s, [undefined]);
});

test('a product checkpoint keeps a first installation open alongside a recorded sibling', async t => {
  const s = await rolloutSite(t, { ...plan, entities: { eb: 'Engine1' }, irreversible: 'Engine3' });
  await s.entity('eb', null);
  await s.entity('ea', 'Engine3');
  await s.cut();
  await s.entity('ea', null);
  await s.want('App2');
  await s.cut(['cut-before']);
  assert.deepEqual(s.receipt().rolloutProgress.open.sort((a, b) => a.entityId.localeCompare(b.entityId)), [
    { product: 'Engine', entityId: 'ea', archiveDigest: s.digest('Engine2'), reversible: false },
    { product: 'Engine', entityId: 'eb', archiveDigest: s.digest('Engine2') },
  ]);
  await s.want('App1');
  await assertWaiting(s, ['ea', 'eb']);
  await s.entity('eb', 'Engine1');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine1/eb']);
  assert.ok(s.reports().every(r => r.health.status === 'unknown'));
  await assertWaiting(s, ['ea']);
  assert.equal(s.installed().ea, 'Engine3');
  await s.entity('ea', 'Engine3');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine3/ea']);
  assert.equal((await s.status()).healthStatus, 'healthy');
});

test('a recalled plan with no prior Engine archive cannot fail or pause the desired App', async t => {
  const s = await rolloutSite(t, { ...bothPlans, autoPause: true });
  await s.want('App2');
  await s.cut();
  rmSync(join(s.config.archiveCacheDir, s.digest('Engine1') + '.tar.gz'));
  await s.recall('App2');
  assert.equal((await s.tick()).action, 'recalled');
  assert.deepEqual(s.calls(), []);
  const status = await s.status();
  assert.equal(status.failedTargetDigest, null);
  assert.equal(status.paused, false);
  await s.registry.clearRecall(s.digest('App2'));
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine2', 'App2']);
});

for (const product of ['Pack', 'App']) {
  test(`a removed ${product} entity cannot repeatedly order its only remaining sibling`, async t => {
    const first = product + '1';
    const second = product + '2';
    const s = await rolloutSite(t, { entities: { ea: first, eb: first } });
    await s.entity('ea', null);
    await s.entity('eb', null);
    if (product === 'Pack') {
      write(s.config.receiptFile, { ...s.initial, overlayDigest: s.digest(first) });
      await s.overlay(second);
    } else await s.want(second);
    await s.cut();
    await s.registry.deleteEntity('site', 'eb');
    if (product === 'App') await s.want(first);
    const desired = product === 'App' ? first : second;
    await s.tick();
    assert.deepEqual(s.calls(), [desired + '/ea']);
    await assertWaiting(s, ['eb']);
    await s.entity('eb', desired);
    await s.tick();
    assert.deepEqual(s.calls(), [desired + '/eb']);
    assert.equal((await s.status()).healthStatus, 'healthy');
  });
}

test('removing a target leaves its known sibling untouched even when the App needs Engine', async t => {
  const s = await rolloutSite(t, { ...bothPlans, entities: { ea: 'Engine1', eb: 'Engine1.5' } });
  await s.entity('eb', null);
  await s.entity('ea', 'Engine1.5');
  await s.cut();
  await s.entity('ea', null);
  await assertWaiting(s, ['ea']);
  await s.registry.deleteEntity('site', 'ea');
  await s.registry.deleteEntity('site', 'eb');
  await assertWaiting(s, ['ea']);
  assert.equal(s.installed().eb, 'Engine1.5');
});

test('an old clearance cannot authorize repeated failures of the same open entity target', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'Engine1.5' } });
  s.config.healthProbes = { commands: [{ command: process.execPath, args: ['-v'] }] };
  await s.entity('ea', 'Engine1');
  assert.equal((await s.tick(['fail'])).action, 'rolled_back');
  await s.resume();
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine1/ea']);
  assert.equal((await s.status()).clearedFailedTargetDigest, s.digest('Engine1'));
  await s.entity('ea', 'Engine2');
  await s.cut();
  await s.entity('ea', 'Engine1');
  for (let attempt = 0; attempt < 2; attempt++) {
    await assert.rejects(s.tick(['fail', 'fail']), /Command failed/);
    assert.deepEqual(s.calls(), ['Engine1/ea', 'Engine1/ea back']);
    const status = await s.status();
    assert.equal(status.failedTargetDigest, s.digest('Engine1'));
    assert.equal(status.clearedFailedTargetDigest, null);
    assert.equal((await s.tick()).action, 'blocked');
    assert.deepEqual(s.calls(), []);
    await s.resume();
  }
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine1/ea']);
});

test('a failed dependency repair holds the installed App until each new resume', async t => {
  const s = await rolloutSite(t, bothPlans);
  await s.want('App2');
  await s.cut();
  await s.want('App1');
  for (let attempt = 0; attempt < 2; attempt++) {
    await assert.rejects(s.tick(['fail', 'fail']), /Command failed/);
    assert.deepEqual(s.calls(), ['Engine1', 'Engine1 back']);
    assert.equal((await s.status()).failedTargetDigest, s.digest('App1'));
    assert.equal((await s.tick()).action, 'blocked');
    assert.deepEqual(s.calls(), []);
    await s.resume();
  }
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine1']);
});

test('each receipt of an unrelated App order keeps the open entity retry refusal', async t => {
  for (let stop = 1; stop <= 4; stop++) {
    const s = await rolloutSite(t, oneEngine);
    s.config.rollbackOnFailure = false;
    await s.entity('ea', 'Engine2');
    await s.cut();
    await s.entity('ea', 'Engine1');
    await assert.rejects(s.tick(['fail']), /Command failed/);
    assert.equal(s.receipt().failedTargetDigest, s.digest('Engine1'));
    await s.want('App3');
    const preload = `
      import fs from 'node:fs';
      import { syncBuiltinESMExports } from 'node:module';
      const rename = fs.renameSync;
      let count = 0;
      fs.renameSync = (from, to) => {
        rename(from, to);
        if (to === ${JSON.stringify(s.config.receiptFile)} && ++count === ${stop}) process.kill(process.pid, 'SIGKILL');
      };
      syncBuiltinESMExports();`;
    await assert.rejects(s.tick([], {}, preload), { signal: 'SIGKILL' });
    assert.equal(s.receipt().failedTargetDigest, s.digest('Engine1'), 'receipt ' + stop);
    if (stop === 1) await s.tick();
    assert.equal((await s.tick()).reason, 'circuit_breaker_failed_target_digest');
    assert.deepEqual(s.calls(), []);
  }
});

test('a recalled Engine on an installed App waits for a different desired release', async t => {
  const s = await rolloutSite(t, bothPlans);
  await s.want('App2');
  await s.cut();
  await s.recall('Engine1');
  await s.want('App1');
  assert.equal((await s.tick()).action, 'recalled');
  assert.deepEqual(s.calls(), []);
  await s.want('App2');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine2', 'App2']);
});
