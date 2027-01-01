import assert from 'node:assert/strict';
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { rolloutSite } from './rollout-site.mjs';
import { read, write } from './spoke-fixture.mjs';

const plan = { dependency: '2.0.0' };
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

test('dropping a dependency lets the Hub order its recorded version from the local cache', async t => {
  const s = await rolloutSite(t, plan);
  await s.want('App2');
  await s.cut();
  await s.want('App1');
  const result = await s.tick();
  assert.deepEqual(s.calls(), ['Engine1']);
  assert.equal(result.directive.reason, 'interrupted_step_restore_permitted');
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

test('a recalled desired App is reported again after restoring the recorded App', async t => {
  const s = await rolloutSite(t);
  await s.want('App2');
  await s.cut();
  await s.recall('App2');
  await s.tick();
  assert.deepEqual(s.calls(), ['App1']);
  assert.equal((await s.tick()).action, 'recalled');
  assert.deepEqual(s.calls(), []);
});

test('a recalled entity target restores the recorded copy with current Hub settings', async t => {
  const s = await rolloutSite(t, oneEngine);
  await s.entity('ea', 'Engine2', { replicas: 2 });
  await s.cut();
  await s.entity('ea', 'Engine2', { replicas: 3 });
  await s.recall('Engine2');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine1/ea']);
  assert.deepEqual(read(join(s.config.configDir, 'ea', 'config.json')), { replicas: 3 });
  assert.equal(s.receipt().entities.ea.archiveDigest, s.digest('Engine1'));
});

test('recall of both App versions still uses the ordinary safe fallback', async t => {
  const s = await rolloutSite(t);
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

test('a matching desired overlay and a withdrawn overlay both reinstall the recorded Pack', async t => {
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
  assert.equal((await s.tick()).directive.reason, 'interrupted_step_restore_permitted');
  assert.deepEqual(s.calls(), ['Pack1']);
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

test('after cutting the last undo the main release precedes the recorded Engine', async t => {
  const s = await rolloutSite(t, plan);
  await s.want('App2');
  await s.cut([null, 'fail', null, 'cut']);
  await s.tick();
  assert.deepEqual(s.calls(), ['App2']);
  assert.equal(s.reports().at(-1).health.status, 'unknown');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine2']);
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

test('a missing local archive needs an authorized download before the copy can close', async t => {
  const s = await rolloutSite(t, plan);
  await s.want('App2');
  await s.cut();
  await s.want('App1');
  rmSync(join(s.config.archiveCacheDir, s.digest('Engine1') + '.tar.gz'));
  await assert.rejects(s.tick(), /Artifact pull failed \(403\)/);
  assert.deepEqual(s.calls(), []);
  assert.match(s.reports().at(-1).blockedReason, /^artifact_pull_failed:/);
  assert.equal((await s.status()).healthStatus, 'unknown');
  await s.entity('ea', 'Engine1');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine1/ea']);
  assert.equal(s.receipt().rolloutProgress, undefined);
});

test('restoring a dependency waits for approval', async t => {
  const s = await rolloutSite(t, plan);
  await s.want('App2');
  await s.cut();
  await s.want('App1');
  await s.registry.pool.query(`UPDATE ${s.registry._t('fleet_installations')} SET require_approval=true`);
  const result = await s.tick();
  assert.equal(result.action, 'blocked');
  assert.match(result.reason, /approved/);
  assert.deepEqual(s.calls(), []);
  assert.equal((await s.status()).healthStatus, 'unknown');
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

test('a product step opens both installed entities and each gets its own recorded version', async t => {
  const s = await rolloutSite(t, { dependency: '3.0.0', entities: { ea: 'Engine2', eb: 'Engine1.5' } });
  await s.entity('ea', null);
  await s.entity('eb', null);
  await s.want('App2');
  await s.cut();
  assert.deepEqual(s.receipt().rolloutProgress.open.map(c => c.entityId).sort(), ['ea', 'eb']);
  await s.want('App1');
  await s.tick();
  const first = s.calls();
  assert.equal(s.receipt().rolloutProgress.open.length, 1);
  assert.equal((await s.status()).healthStatus, 'unknown');
  await s.tick();
  assert.deepEqual([...first, ...s.calls()].sort(), ['Engine1.5/eb', 'Engine2/ea']);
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

test('installing App with a one-archive cache retains the recorded entity release for repair', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'Engine1.5' } });
  s.config.maxCachedArchives = 1;
  await s.want('App2');
  await s.tick();
  assert.ok(existsSync(join(s.config.archiveCacheDir, s.digest('Engine1.5') + '.tar.gz')));
  await s.entity('ea', 'Engine2');
  await s.cut();
  await s.recall('Engine2');
  await s.tick();
  assert.deepEqual(s.calls(), ['Engine1.5/ea']);
  assert.equal(s.receipt().entities.ea.archiveDigest, s.digest('Engine1.5'));
  assert.equal((await s.status()).healthStatus, 'healthy');
});
