import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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

test('an overlay repeat cannot give ea the Pack release recorded for eb', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'Pack1' } });
  await s.release('Pack', 3, 'agent-pack');
  s.initial.components.Pack = s.releases.Pack1;
  s.initial.entities.eb = { ...s.releases.Pack3, status: 'converged' };
  write(s.config.receiptFile, s.initial);
  write(s.live, { ea: 'Pack1', eb: 'Pack3' });
  await s.entity('ea', null);
  await s.entity('eb', null);
  const adapter = readFileSync(s.config.adapter, 'utf8');
  writeFileSync(s.config.adapter, adapter.replace('installation: {', `installation: { overlayDigest: '${s.digest('Pack3')}',`));
  await s.want('App2');
  await s.tick();
  assert.equal(s.receipt().overlayDigest, s.digest('Pack3'));
  await s.overlay('Pack3');
  await s.tick();
  assert.deepEqual(s.calls(), []);
  await s.registry.deleteEntity('site', 'eb');
  await s.overlay('Pack2');
  await s.cut(['cut-before']);
  await s.overlay('Pack3');
  await assertWaiting(s, ['ea']);
  assert.equal(s.installed().ea, 'Pack1');
  assert.equal(s.receipt().entities.ea.archiveDigest, s.digest('Pack1'));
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

for (const record of [{ version: '1.0.0', digest: 'a'.repeat(64) }, { version: '1.0.0' }]) {
  test(`an open Engine with only ${Object.keys(record).join(' and ')} waits for an exact build`, async t => {
    const s = await rolloutSite(t, { ...plan, initialDependency: '*' });
    s.initial.components.Engine = record;
    write(s.config.receiptFile, s.initial);
    await s.want('App2');
    await s.cut(['cut-before']);
    await s.want('App1');
    await assertWaiting(s, [undefined]);
    assert.deepEqual(s.receipt().components.Engine, record);
  });
}

async function failDownload(t, { repair, changeTarget, autoPause }) {
  const s = await rolloutSite(t, { ...bothPlans, autoPause });
  await s.want('App2');
  if (repair) {
    await s.cut(['cut-before']);
    await s.want('App1');
  }
  if (changeTarget) {
    const ingest = s.registry.ingestReport.bind(s.registry);
    s.registry.ingestReport = async (report, options) => {
      if (report.blockedReason?.startsWith('artifact_pull_failed:')) await s.want('App3');
      return ingest(report, options);
    };
  }
  await corruptDownload(s, repair ? 'Engine1' : 'Engine2', repair ? 'App1' : 'App2');
  return s;
}

async function corruptDownload(s, name, target = name) {
  const file = s.digest(name) + '.tar.gz';
  rmSync(join(s.config.archiveCacheDir, file), { force: true });
  const staged = join(s.artifactDir, file);
  writeFileSync(staged, 'corrupt');
  await assert.rejects(s.tick(), /Artifact pull failed \(500\)/);
  assert.deepEqual(s.calls(), []);
  const failure = s.reports().at(-1);
  assert.match(failure.blockedReason, /^artifact_pull_failed:/);
  assert.equal(failure.health.checks.pullError.targetDigest, s.digest(target));
  writeFileSync(staged, name);
  return failure.health.checks;
}

test('an earlier rollback on ea cannot suppress automatic pause for a failed download on eb', async t => {
  const s = await rolloutSite(t, { entities: twoEngines, autoPause: true });
  await s.entity('ea', 'Engine2');
  assert.equal((await s.tick(['fail-before'])).action, 'rolled_back');
  await s.entity('ea', 'Engine1');
  await s.resume();
  await s.tick();
  await s.tick();
  await s.entity('eb', 'Engine3');
  const checks = await corruptDownload(s, 'Engine3');
  assert.equal(checks.rollback.targetEntityId, 'ea');
  const status = await s.status();
  assert.equal(status.paused, true);
  assert.equal(status.failedTargetDigest, null);
});

test('a failed download of the recall fallback pauses the site without refusing the main target', async t => {
  const s = await rolloutSite(t, { autoPause: true });
  await s.want('App2');
  await s.tick();
  await s.recall('App2');
  await corruptDownload(s, 'App1');
  const status = await s.status();
  assert.equal(status.paused, true);
  assert.equal(status.failedTargetDigest, null);
});

for (const overlay of [true, false]) {
  test(`a failed ${overlay ? 'overlay' : 'entity'} download retries on the next tick without a refusal`, async t => {
    const s = await rolloutSite(t, overlay ? {} : oneEngine);
    const select = name => overlay ? s.overlay(name) : s.entity('ea', name);
    const product = overlay ? 'Pack' : 'Engine';
    if (overlay) {
      await select('Pack1');
      await s.tick();
    }
    await select(product + '2');
    await s.cut(['cut-before']);
    await select(product + '1');
    await corruptDownload(s, product + '1');
    assert.equal((await s.status()).failedTargetDigest, null);
    await s.tick();
    assert.deepEqual(s.calls(), [overlay ? 'Pack1' : 'Engine1/ea']);
    assert.equal(s.installed()[overlay ? 'Pack' : 'ea'], product + '1');
    assert.equal(s.receipt().rolloutProgress, undefined);
  });
}

test('a failed repair download holds the installed App even after restaging until resume', async t => {
  const s = await failDownload(t, { repair: true });
  assert.equal((await s.status()).failedTargetDigest, s.digest('App1'));
  assert.equal((await s.tick()).action, 'blocked');
  assert.deepEqual(s.calls(), []);
  await s.resume();
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine1']);
  assert.equal(s.receipt().rolloutProgress, undefined);
});

for (const [repair, autoPause] of [[true, false], [true, true], [false, true]]) {
  test(`a late ${repair ? 'repair' : 'ordinary'} download failure does not refuse the new App (auto pause: ${autoPause})`, async t => {
    const s = await failDownload(t, { repair, changeTarget: true, autoPause });
    const status = await s.status();
    assert.equal(status.desired.archiveDigest, s.digest('App3'));
    assert.equal(status.failedTargetDigest, null);
    assert.equal(status.paused, autoPause);
    if (autoPause) await s.resume();
    await s.tick();
    assert.deepEqual(s.calls(), ['App3']);
    assert.equal(s.receipt().digest, s.digest('App3'));
  });
}

test('a complete undo leaves the overlay free after manual repair of an earlier cut', async t => {
  const s = await rolloutSite(t, plan);
  await s.want('App2');
  await s.cut();
  assert.equal(s.installed().Engine, 'Engine2');
  await s.want('App3');
  assert.equal((await s.tick(['fail-before'])).action, 'rolled_back');
  assert.deepEqual(s.calls(), ['App3', 'App1 back']);
  const receipt = s.receipt();
  assert.equal(receipt.health.status, 'degraded');
  assert.deepEqual(receipt.rolloutProgress.open, [{ product: 'Engine', archiveDigest: s.digest('Engine2') }]);
  await s.want('App1');
  await s.overlay('Pack1');
  write(s.live, { ...s.installed(), Engine: 'Engine1' });
  for (const [product, name] of Object.entries(s.installed())) {
    assert.equal(receipt.components[product].archiveDigest, s.digest(name));
  }
  delete receipt.rolloutProgress;
  write(s.config.receiptFile, receipt);
  await s.resume();
  await s.tick();
  await s.tick();
  assert.deepEqual(s.calls(), ['Pack1']);
  assert.equal(s.receipt().overlayDigest, s.digest('Pack1'));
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
  // Leave no permitted forward order while checking quarantine.
  await s.recall('App2');
  assert.equal((await s.tick()).action, 'recalled');
  assert.equal((await s.status()).paused, true);
  assert.deepEqual(s.calls(), []);
  await s.registry.clearRecall(s.digest('App1'));
  await s.want('App3');
  await s.resume();
  await s.tick();
  assert.deepEqual(s.calls(), ['App3']);
  assert.equal(s.reports()[0].blockedReason, null);
  assert.equal((await s.status()).paused, false);
});

const twoEngines = { ea: 'Engine1', eb: 'Engine1' };

for (const product of ['App', 'Engine']) {
  test(`a version-only ${product} entity cannot inherit the product digest for a repeat`, async t => {
    const s = await rolloutSite(t, { initialDependency: '*', entities: { ea: product + '2' } });
    delete s.initial.entities.ea.archiveDigest;
    write(s.config.receiptFile, s.initial);
    await s.entity('ea', product + '3');
    if (product === 'App') await s.want('App3');
    await s.cut(['cut-before']);
    assert.deepEqual(s.calls(), [product + '3/ea']);
    await s.entity('ea', null);
    if (product === 'App') await s.want('App1');
    await assertWaiting(s, ['ea']);
    assert.equal(s.installed().ea, product + '2');
    assert.equal(s.receipt().entities.ea.version, '2.0.0');
  });
}

for (const reported of [true, false]) {
  test(`open Tool and Engine with Engine dependencies ${reported ? 'reported as empty' : 'omitted'}`, async t => {
    const s = await rolloutSite(t, {
      initialDependency: '*', dependency: '*', toolDependency: '*',
      metadata: {
        Engine1: { dependencies: { Tool: '1.0.0' } }, Tool1: { dependencies: {} },
        App3: { dependencies: { Tool: '2.0.0' } },
      },
    });
    await s.release('App', 4, 'solution', { Engine: '2.0.0' });
    s.initial.components.Engine.dependencies = {};
    write(s.config.receiptFile, s.initial);
    await s.want('App3');
    await s.cut();
    assert.deepEqual(s.calls(), ['Tool2']);
    await s.want('App4');
    await s.cut(['cut-before']);
    assert.deepEqual(s.calls(), ['Engine2']);
    if (!reported) {
      const receipt = s.receipt();
      delete receipt.components.Engine.dependencies;
      write(s.config.receiptFile, receipt);
    }
    await s.want('App2');
    await s.tick();
    assert.deepEqual(s.calls(), reported ? ['App2'] : ['Tool1', 'Engine1', 'App2']);
    assert.deepEqual(s.installed(), { App: 'App2', Engine: 'Engine1', Tool: reported ? 'Tool2' : 'Tool1' });
    assert.equal((await s.status()).healthStatus, reported ? 'unknown' : 'healthy');
  });
}

for (const duringSolve of [true, false]) {
  test(`removing eb ${duringSolve ? 'during solve' : 'before the tick'} keeps its own Engine release`, async t => {
    const s = await rolloutSite(t, { dependency: '*', entities: { ea: 'Engine1', eb: 'Engine2' } });
    await s.entity('ea', 'Engine3');
    await s.cut(['cut-before']);
    await s.entity('ea', null);
    await s.entity('eb', null);
    await s.want('App2');
    const remove = () => s.registry.deleteEntity('site', 'eb');
    if (duringSolve) {
      const solve = s.registry.solvePlan.bind(s.registry);
      t.mock.method(s.registry, 'solvePlan', async (...args) => {
        await remove();
        return solve(...args);
      }, { times: 1 });
    } else await remove();
    await s.tick();
    assert.deepEqual(s.calls(), duringSolve ? ['App2'] : ['Engine1/ea', 'App2']);
    assert.equal(s.installed().App, 'App2');
    assert.equal(s.installed().eb, 'Engine2');
    assert.equal(s.receipt().entities.eb.archiveDigest, s.digest('Engine2'));
  });
}

for (const minimum of [false, true]) {
  test(`a sole open entity cannot take its sibling's checkpoint (migration minimum: ${minimum})`, async t => {
    const s = await rolloutSite(t, {
      dependency: '*', entities: twoEngines,
      metadata: minimum ? { Engine3: { migration: { mode: 'online', reversible: true, minFromVersion: '2.0.0' } } } : {},
    });
    await s.want('App2');
    await s.tick();
    assert.deepEqual(s.calls(), ['App2']);
    await s.entity('ea', null);
    for (const name of minimum ? ['Engine2', 'Engine3'] : ['Engine2']) {
      await s.entity('eb', name);
      await s.tick();
      assert.deepEqual(s.calls(), [name + '/eb']);
    }
    await s.entity('ea', 'Engine2');
    await s.cut(['cut-before']);
    assert.deepEqual(s.calls(), ['Engine2/ea']);
    await s.entity('ea', null);
    await s.registry.deleteEntity('site', 'eb');
    assert.equal(s.receipt().components.Engine.archiveDigest, s.digest(minimum ? 'Engine3' : 'Engine2'));
    await assertWaiting(s, ['ea']);
    assert.equal(s.installed().ea, 'Engine1');
    assert.equal(s.receipt().entities.ea.archiveDigest, s.digest('Engine1'));
  });
}

test('two interrupted irreversible entity upgrades keep their own attempts', async t => {
  const s = await rolloutSite(t, {
    ...plan, initialDependency: '*', entities: twoEngines, irreversible: 'Engine2',
    metadata: {
      App3: { dependencies: { Engine: '3.0.0' } },
      Engine3: { migration: { mode: 'online', reversible: false } },
    },
  });
  await s.entity('ea', null);
  await s.registry.deleteEntity('site', 'eb');
  await s.want('App3');
  await s.cut();
  await s.registry.deleteEntity('site', 'ea');
  await s.entity('eb', null);
  await s.want('App2');
  await s.cut();
  await s.entity('ea', null);
  await s.want('App1');
  const attempts = [
    { product: 'Engine', entityId: 'ea', archiveDigest: s.digest('Engine3'), reversible: false },
    { product: 'Engine', entityId: 'eb', archiveDigest: s.digest('Engine2'), reversible: false },
  ];
  assert.deepEqual(s.receipt().rolloutProgress.open, attempts);
  await assertWaiting(s, ['ea', 'eb']);
  assert.deepEqual((await s.status()).healthChecks._rolloutInProgress.open, attempts);
  assert.deepEqual(s.installed(), { ea: 'Engine3', eb: 'Engine2' });
});

async function cutBroadStep(t, entities, fault) {
  const s = await rolloutSite(t, { ...bothPlans, entities });
  await s.entity('ea', null);
  await s.entity('eb', null);
  await s.want('App2');
  await s.cut([fault]);
  assert.deepEqual(s.receipt().rolloutProgress.open.map(c => c.entityId).sort(), ['ea', 'eb']);
  await s.want('App1');
  return s;
}

test('one product step settles both open entities at the same recorded version', async t => {
  const s = await cutBroadStep(t, twoEngines, 'cut');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine1']);
  assert.equal(s.receipt().rolloutProgress, undefined);
  for (const id of ['ea', 'eb']) assert.equal(s.receipt().entities[id].archiveDigest, s.digest('Engine1'));
  assert.equal((await s.status()).healthStatus, 'healthy');
});

test('a product repair waits when two open entities have different recorded versions', async t => {
  const s = await cutBroadStep(t, { ea: 'Engine1.5', eb: 'Engine1' }, 'cut');
  await assertWaiting(s, ['ea', 'eb']);
  assert.equal(s.receipt().entities.ea.archiveDigest, s.digest('Engine1.5'));
  assert.equal(s.receipt().entities.eb.archiveDigest, s.digest('Engine1'));
});

test('a recalled entity target takes precedence over a broad dependency repair', async t => {
  const s = await cutBroadStep(t, twoEngines, 'cut-before');
  await s.entity('ea', 'Engine3');
  await s.recall('Engine3');
  assert.equal((await s.tick()).action, 'recalled');
  assert.deepEqual(s.calls(), []);
  assert.deepEqual(s.receipt().rolloutProgress.open.map(c => c.entityId).sort(), ['ea', 'eb']);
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

test('a cut at C0 leaves the default search budget for the App 2 upgrade', async t => {
  const products = Array.from({ length: 11 }, (_, i) => 'C' + i);
  const dependencies = Object.fromEntries(['B', ...products].map(p => [p, '*']));
  const s = await rolloutSite(t, { metadata: {
    App2: { dependencies: { ...dependencies, D: '>=2.0.0' } },
    App3: { dependencies: { C0: '2.0.0' } },
  } });
  const components = { App: s.releases.App1 };
  for (const product of ['B', ...products, 'D']) {
    await s.release(product, 1, 'solution');
    components[product] = s.releases[product + 1];
    if (product !== 'D') await s.release(product, 2, 'solution');
  }
  for (const version of [2, 3]) await s.release('D', version, 'solution', { B: '2.0.0' });
  write(s.config.receiptFile, { ...s.initial, components });
  await s.want('App3');
  await s.cut();
  assert.deepEqual(s.calls(), ['C02']);
  await s.want('App2');
  assert.equal((await s.tick()).action, 'applied_plan');
  assert.deepEqual(s.calls(), ['B2', 'C01', 'D3', 'App2']);
  assert.equal(s.receipt().rolloutProgress, undefined);
});
