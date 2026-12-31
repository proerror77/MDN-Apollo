import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { signReleaseAttestation } from '../signing.mjs';
import { loadSpokeRuntimeConfig } from '../spoke.mjs';
import { apply, cli, failOnDigest, oldDigest, onceInNewProcess, plan, publisher, read, site, write } from './spoke-fixture.mjs';

function configFile(s, extra = {}) {
  const file = join(s.config.archiveCacheDir, 'site config.json');
  write(file, { ...s.config, ...extra });
  return file;
}

async function runOnce(s, { entry = cli, extra, preload = '' } = {}) {
  const args = preload ? ['--import', `data:text/javascript,${encodeURIComponent(preload)}`] : [];
  return promisify(execFile)(process.execPath, [...args, entry, '--config', configFile(s, extra), '--once'], { timeout: 12_000 });
}

test('an installation path with a space performs a real signed poll', async t => {
  const s = await site(t);
  s.live({ action: 'noop' });
  const dir = join(s.config.archiveCacheDir, 'Node Release');
  mkdirSync(dir);
  for (const name of readdirSync(dirname(cli)).filter(n => n.endsWith('.mjs'))) {
    const install = name === 'spoke.mjs' ? copyFileSync : symlinkSync;
    install(join(dirname(cli), name), join(dir, name));
  }
  const { stdout } = await runOnce(s, { entry: join(dir, 'spoke.mjs') });
  assert.equal(s.reports.length, 1);
  assert.ok(s.reports[0].signature.value);
  assert.equal(JSON.parse(stdout).action, 'noop');
});

test('the default shutdown grace leaves time to reap children before the launchd deadline', async t => {
  const s = await site(t);
  const { shutdownGraceMs } = loadSpokeRuntimeConfig({ config: configFile(s) }, {});
  assert.ok(shutdownGraceMs > 0 && shutdownGraceMs < 20_000);
});

for (const mode of ['--once', '--daemon']) {
  test(`${mode} stops the adapter and its child before exiting on a short SIGTERM deadline`, async t => {
    const s = await site(t);
    const marker = join(s.config.archiveCacheDir, 'child');
    s.cache(apply(s.release()));
    writeFileSync(s.config.adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const path = ${JSON.stringify(marker)};
require('node:child_process').spawn(process.execPath, ['-e',
  "const fs = require('node:fs'); const path = process.argv[1]; fs.writeFileSync(path, 'ready'); setTimeout(() => fs.writeFileSync(path + '.late', 'late'), 800)",
  path], { stdio: 'ignore' });
setTimeout(() => fs.writeFileSync(path + '.adapter', 'late'), 800);
`);
    const child = spawn(process.execPath, [cli, mode, '--config', configFile(s, { shutdownGraceMs: 100 })], {
      stdio: 'ignore', env: { ...process.env, TMPDIR: s.config.archiveCacheDir },
    });
    t.after(() => { if (child.exitCode === null && !child.signalCode) child.kill('SIGKILL'); });
    const exited = once(child, 'exit');
    const deadline = Date.now() + 5000;
    while (!existsSync(marker) && Date.now() < deadline) await delay(15);
    assert.ok(existsSync(marker), 'adapter child should be running');
    child.kill('SIGTERM');
    const [code] = await exited;
    await delay(950);
    assert.equal(existsSync(marker + '.adapter'), false);
    assert.equal(existsSync(marker + '.late'), false);
    assert.equal(code, 1);
    assert.deepEqual(readdirSync(s.config.archiveCacheDir).filter(name => name.startsWith('mdn-apollo-spoke-')), []);
  });
}

// Intercept the filesystem only in a single disposable CLI process. This makes
// the publish boundary deterministic without exposing test switches in the Spoke.
function instrument(source) {
  return `import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
const { openSync, fsyncSync, renameSync } = fs;
${source}
syncBuiltinESMExports();`;
}

for (const target of ['config', 'receipt']) {
  for (const stage of ['open', 'sync', 'rename']) {
    test(`${target} publish preserves the old file and cleans up after a failed ${stage}`, async t => {
      const s = await site(t);
      const configDir = join(s.config.archiveCacheDir, 'configs');
      mkdirSync(join(configDir, 'app'), { recursive: true });
      const file = target === 'config' ? join(configDir, 'app', 'config.json') : s.config.receiptFile;
      if (target === 'config') write(file, { previous: true });
      const before = readFileSync(file);
      const marker = join(s.config.archiveCacheDir, 'injected');
      s.live(target === 'config'
        ? { action: 'apply_config', entityId: 'app', product: 'App', configOverrides: { items: 3 } }
        : { action: 'noop' });
      const preload = instrument(`
const target = ${JSON.stringify(file)};
const stage = ${JSON.stringify(stage)};
const marker = ${JSON.stringify(marker)};
let tracked;
let temp;
function fail() {
  fs.writeFileSync(marker, temp);
  throw new Error('injected failure at ' + stage);
}
fs.openSync = (path, flags, mode) => {
  if (!String(path).includes(${JSON.stringify('.tmp.' + basename(file) + '.')}) || flags === 'r') return openSync(path, flags, mode);
  temp = path;
  if (stage === 'open') {
    fs.writeFileSync(marker, path);
    fs.closeSync(openSync(path, 'wx', 0o600));
  }
  tracked = openSync(path, flags, mode);
  return tracked;
};
fs.fsyncSync = fd => {
  if (stage === 'sync' && tracked === fd) fail();
  return fsyncSync(fd);
};
fs.renameSync = (from, to) => {
  if (to === target && stage === 'rename') { temp = from; fail(); }
  return renameSync(from, to);
};`);
      const extra = target === 'config' ? { configDir } : { healthProbes: { commands: [{ command: process.execPath, args: ['-v'] }] } };
      await assert.rejects(runOnce(s, { preload, extra }), /EEXIST|injected failure/);
      const temp = readFileSync(marker, 'utf8');
      assert.deepEqual(readFileSync(file), before);
      assert.equal(existsSync(temp), stage === 'open', 'remove only a temp owned by this write');
      if (stage === 'open') assert.equal(statSync(temp).size, 0);
    });
  }
}

async function interruptedPlan(t) {
  const s = await site(t);
  const old = s.release();
  const oldEngine = s.release('Engine');
  const engine = s.release('Engine', 'online', '2.0.0');
  const app = s.release('App', 'online', '2.0.0');
  const directive = plan(engine, app);
  const components = {
    App: { archiveDigest: old.archiveDigest, version: '1.0.0', kind: 'solution' },
    Engine: { archiveDigest: oldEngine.archiveDigest, version: '1.0.0', kind: 'engine' },
  };
  s.installed(old.archiveDigest, { components });
  s.cache(directive);
  // Adapter readback is independent of the Spoke receipt even if the Spoke
  // died immediately after the adapter changed the installed version.
  const live = join(s.config.archiveCacheDir, 'live.json');
  write(live, components);
  const adapter = readFileSync(s.config.adapter, 'utf8').replace('const sha =', `
const file = ${JSON.stringify(live)};
const current = JSON.parse(fs.readFileSync(file));
if (op === 'verify') {
  const actual = current[product];
  if (actual?.archiveDigest !== digest) process.exit(1);
  console.log(JSON.stringify({ target, digest: actual.archiveDigest,
    installation: { solution: product, solutionVersion: actual.version, digest: actual.archiveDigest } }));
  process.exit(0);
}
current[product] = { version, archiveDigest: digest };
fs.writeFileSync(file, JSON.stringify(current));
const sha =`);
  writeFileSync(s.config.adapter, adapter);
  const cut = async (point, extra = {}) => {
    const preload = instrument(`
import cp from 'node:child_process';
const point = ${JSON.stringify(point)};
const digest = ${JSON.stringify(app.archiveDigest)};
const engine = ${JSON.stringify(engine.archiveDigest)};
const old = ${JSON.stringify(old.archiveDigest)};
const stop = () => process.kill(process.pid, 'SIGKILL');
const { copyFileSync } = fs;
fs.copyFileSync = (from, to, ...rest) => {
  const result = copyFileSync(from, to, ...rest);
  if (point === 'copied Engine' && from.includes(engine) || point === 'copied App' && from.includes(digest)) stop();
  return result;
};
const { spawn } = cp;
cp.spawn = (cmd, args, opts) => {
  if (cmd === ${JSON.stringify(s.config.adapter)} && args[0] === 'apply') {
    if (opts.env.MDN_ROLLBACK === 'true' && (point === 'before rollback' || point === 'undo ' + opts.env.MDN_PRODUCT_NAME)) stop();
    if (point === 'before ' + opts.env.MDN_PRODUCT_NAME || point === 'before ' + args[2]) stop();
  }
  return spawn(cmd, args, opts);
};
fs.renameSync = (from, to) => {
  if (point === 'cache' && to === ${JSON.stringify(s.config.desiredStateCacheFile)}) {
    renameSync(from, to);
    stop();
  }
  if (point === 'config' && to.endsWith('/config.json')) {
    renameSync(from, to);
    stop();
  }
  if (to !== ${JSON.stringify(s.config.receiptFile)}) return renameSync(from, to);
  const receipt = JSON.parse(fs.readFileSync(from));
  let stage;
  if (receipt.blockedReason === 'rollout_in_progress' && receipt.components?.Engine?.archiveDigest === engine) {
    stage = receipt.digest === digest ? 'App' : 'Engine';
  } else if (!receipt.blockedReason && receipt.digest === digest) {
    stage = receipt.health.status === 'unknown' ? 'applied' : 'verified';
  } else if (receipt.blockedReason === 'rollback_in_progress' && receipt.digest === old) {
    stage = 'rollback';
  }
  if (point === 'returned ' + stage) stop();
  renameSync(from, to);
  if (point === 'saved ' + stage || (point === 'first App receipt' && receipt.digest === digest)
      || (point === 'verifying' && receipt.rolloutProgress?.phase === 'verifying')) stop();
};`);
    await assert.rejects(runOnce(s, { preload, extra }), err => err.signal === 'SIGKILL');
  };
  return { s, old, engine, app, directive, cut, live };
}

for (const connected of [false, true]) {
  for (const point of [
    'copied Engine', 'copied App', 'before Engine', 'returned Engine', 'saved Engine',
    'before App', 'returned App', 'saved App', 'saved applied', 'saved verified',
  ]) {
    test(`${connected ? 'online' : 'offline'} restart after ${point} runs the current order from its first step`, async t => {
      const { s, engine, app, directive, cut, live } = await interruptedPlan(t);
      await cut(point);
      const saved = s.receipt();
      if (connected) {
        s.live(saved.digest === app.archiveDigest ? { action: 'noop', archiveDigest: saved.digest }
          : saved.components.Engine.archiveDigest === engine.archiveDigest ? apply(app) : directive);
      }
      const before = s.calls().length;
      await onceInNewProcess(s.config);
      const complete = saved.digest === app.archiveDigest;
      const appOnly = connected && saved.components.Engine.archiveDigest === engine.archiveDigest;
      assert.deepEqual(s.calls().slice(before).map(c => c.product), complete ? [] : appOnly ? ['App'] : ['Engine', 'App']);
      assert.equal(read(live).App.archiveDigest, app.archiveDigest);
      assert.equal(s.receipt().digest, app.archiveDigest);
      assert.equal(s.receipt().components.Engine.archiveDigest, engine.archiveDigest);
      assert.equal(s.receipt().blockedReason, null);
      assert.equal(s.receipt().health.status, 'healthy');
    });
  }
}

test('after a config write and a cut, the matching file still gets a receipt for its entity', async t => {
  const { s, directive, cut, engine } = await interruptedPlan(t);
  const configDir = join(s.config.archiveCacheDir, 'configs');
  s.cache(directive, { entities: { worker: { product: 'Engine', archiveDigest: engine.archiveDigest, configOverrides: { replicas: 2 } } } });
  await cut('config', { configDir });
  assert.deepEqual(read(join(configDir, 'worker', 'config.json')), { replicas: 2 });
  await onceInNewProcess({ ...s.config, configDir });
  const entity = s.receipt().entities?.worker;
  assert.equal(entity?.archiveDigest, engine.archiveDigest);
  assert.match(entity.configDigest, /^[a-f0-9]{64}$/);
  assert.equal(entity.status, 'converged');
});

test('a failed probe after the last checkpoint cannot replay or roll a target back to itself', async t => {
  const { s, app, cut } = await interruptedPlan(t);
  await cut('saved App');
  const extra = { rollbackOnFailure: true, healthProbes: failOnDigest(s, app.archiveDigest) };
  await onceInNewProcess({ ...s.config, ...extra });
  assert.deepEqual(s.calls().map(c => c.product), ['Engine', 'App']);
  assert.equal(s.receipt().failedTargetDigest, app.archiveDigest);
  assert.notEqual(s.receipt().health.checks.rollback?.fullRollback, true);
  assert.equal(s.receipt().health.status, 'unhealthy');
  s.live({ action: 'blocked', archiveDigest: app.archiveDigest });
  await onceInNewProcess({ ...s.config, ...extra });
  assert.equal(s.reports.at(-1).health.checks.rollback?.targetArchiveDigest, app.archiveDigest);
});

for (const point of ['before rollback', 'saved rollback']) {
  test(`restart after ${point} cannot reinstall the failed target`, async t => {
    const { s, app, old, cut } = await interruptedPlan(t);
    s.cache(apply(app));
    const extra = { rollbackOnFailure: true, healthProbes: failOnDigest(s, app.archiveDigest) };
    await cut(point, extra);
    const calls = s.calls().length;
    await onceInNewProcess({ ...s.config, ...extra });
    const retried = s.calls().slice(calls);
    assert.deepEqual(retried.map(c => c.digest), point === 'saved rollback' ? [] : [old.archiveDigest]);
    assert.ok(retried.every(c => c.rollback === 'true'));
    assert.equal(s.receipt().failedTargetDigest, app.archiveDigest);
    assert.equal(s.receipt().digest, old.archiveDigest);
    assert.notEqual(s.receipt().health.status, 'healthy');
    s.live({ action: 'blocked', archiveDigest: app.archiveDigest });
    await onceInNewProcess({ ...s.config, ...extra });
    assert.match(s.reports.at(-1).blockedReason, /rollback|rolled_back/);
    assert.equal(s.reports.at(-1).health.checks.rollback.targetArchiveDigest, app.archiveDigest);
  });
}

test('a failure of the only reverse step after restart names the unreverted release', async t => {
  const { s, old, app, cut } = await interruptedPlan(t);
  s.live(apply(app));
  await cut('before rollback', { rollbackOnFailure: true, healthProbes: failOnDigest(s, app.archiveDigest) });
  rmSync(join(s.config.archiveCacheDir, old.archiveDigest + '.tar.gz'));
  const result = await onceInNewProcess(s.config);
  assert.equal(result.action, 'partial_rollback');
  assert.match(s.reports.at(-1).blockedReason, /^partial_rollback:.*App@2\.0\.0/);
  assert.equal(s.receipt().failedTargetDigest, app.archiveDigest);
  assert.equal(s.receipt().digest, app.archiveDigest);
});

for (const [mode, signal, stopAt, next] of [
  ['--once', 'SIGTERM', 'Engine', 'same'],
  ['--daemon', 'SIGTERM', 'Engine', 'same'],
  ['--once', 'SIGTERM', 'App', 'same'],
  ['--daemon', 'SIGTERM', 'App', 'offline'],
  ['--once', 'SIGKILL', 'App', 'same'],
  ['--once', 'SIGKILL', 'App', 'offline'],
  ['--once', 'SIGTERM', 'Engine', 'failed undo'],
  ['--once', 'SIGTERM', 'App', 'new target'],
]) {
  test(`resume rollback at ${stopAt} after ${signal} in ${mode}, next=${next}`, async t => {
    const { s, old, engine, app, directive, live, cut } = await interruptedPlan(t);
    const original = read(live);
    const flag = join(s.config.archiveCacheDir, 'undo-started');
    const config = { rollbackOnFailure: true, shutdownGraceMs: 100 };
    // App fails after changing the live files. Stop before a reverse step
    // updates them. A retry must use the cached old archive.
    const adapter = readFileSync(s.config.adapter, 'utf8')
      .replace('current[product] =', `
const flag = ${JSON.stringify(flag)};
if (rollback === 'true' && product === '${stopAt}' && '${signal}' === 'SIGTERM') {
  if (!fs.existsSync(flag)) {
    fs.writeFileSync(flag, 'ready');
    setTimeout(() => process.exit(3), 15000);
    return;
  }
  if ('${next}' === 'failed undo') process.exit(4);
}
current[product] =`)
      .replace('const sha =', `
if (product === 'App' && version === '2.0.0') {
  console.error('App failed after publication');
  process.exit(2);
}
const sha =`);
    writeFileSync(s.config.adapter, adapter);
    s.live(directive);
    if (signal === 'SIGKILL') {
      // Kill at the first rollback spawn, without leaving an orphan adapter.
      await cut('before rollback', config);
    } else {
      const child = spawn(process.execPath, [cli, mode, '--config', configFile(s, config)], { stdio: 'ignore' });
      t.after(() => { if (child.exitCode === null && !child.signalCode) child.kill('SIGKILL'); });
      const exited = once(child, 'exit');
      const deadline = Date.now() + 10000;
      while (!existsSync(flag) && Date.now() < deadline) await delay(15);
      assert.ok(existsSync(flag));
      const before = readFileSync(s.config.receiptFile);
      const sent = s.reports.length;
      child.kill(signal);
      assert.equal((await exited)[0], 1);
      assert.ok(before.equals(readFileSync(s.config.receiptFile)), 'shutdown must preserve the rollback checkpoint');
      assert.equal(s.reports.length, sent);
    }
    assert.equal(s.receipt().rolloutProgress?.phase, 'rollingBack');
    assert.equal(read(live).App.archiveDigest, stopAt === 'Engine' ? old.archiveDigest : app.archiveDigest);
    const count = s.calls().length;
    const reportCount = s.reports.length;
    const replacement = s.release('App', 'online', '3.0.0');
    if (next === 'offline') s.disconnect();
    else s.live(next === 'new target' ? apply(replacement) : directive);
    rmSync(join(s.config.archiveCacheDir, app.archiveDigest + '.tar.gz'));
    // Completing an authorized rollback needs no permission for new offline installs.
    if (next === 'offline' && signal === 'SIGKILL') {
      Object.assign(config, { offlineReconcile: false, localAirgapDir: null, desiredStateCacheFile: null });
    }
    const result = await onceInNewProcess({ ...s.config, ...config });
    const after = s.calls().slice(count);
    const receipt = s.receipt();
    assert.equal(receipt.rolloutProgress, undefined);
    if (next === 'new target') {
      assert.equal(result.action, 'applied');
      assert.deepEqual(after.map(c => c.digest), [replacement.archiveDigest]);
      assert.equal(receipt.digest, replacement.archiveDigest);
      assert.equal(read(live).App.archiveDigest, replacement.archiveDigest);
      return;
    }
    const partial = next === 'failed undo';
    assert.equal(result.action, next === 'offline' ? 'offline_failed' : partial ? 'partial_rollback' : 'rolled_back');
    const expected = partial ? [] : stopAt === 'App' ? ['App', 'Engine'] : ['Engine'];
    assert.deepEqual(after.map(c => c.product), expected);
    assert.ok(after.every(c => c.rollback === 'true'));
    assert.equal(receipt.digest, old.archiveDigest);
    assert.equal(receipt.failedTargetDigest, app.archiveDigest);
    assert.match(receipt.blockedReason, partial ? /^partial_rollback:.*Engine@2\.0\.0/ : /^auto_rolled_back:/);
    assert.match(receipt.blockedReason, /App failed after publication/);
    const disk = read(live);
    assert.equal(disk.App.archiveDigest, old.archiveDigest);
    assert.equal(disk.Engine.archiveDigest, partial ? engine.archiveDigest : original.Engine.archiveDigest);
    assert.equal(receipt.components.Engine.archiveDigest, disk.Engine.archiveDigest);
    if (next === 'offline') {
      assert.equal(receipt.offlineFailurePending, true);
      s.live({ action: 'noop' });
      await onceInNewProcess(s.config);
    }
    const failures = s.reports.slice(reportCount).filter(r => r.blockedReason === receipt.blockedReason);
    assert.equal(failures.length, 1);
    assert.equal(failures[0].actual.archiveDigest, receipt.digest);
    assert.equal(failures[0].actual.components.Engine.archiveDigest, disk.Engine.archiveDigest);
    assert.deepEqual(failures[0].health.checks.rollback.revertedProducts, partial ? ['App'] : ['App', 'Engine']);
  });
}

test('a new site retries after secret resolution fails before the first adapter call', async t => {
  const s = await site(t);
  rmSync(s.config.receiptFile);
  const order = apply(s.release());
  s.live({ ...order, entityId: 'App', secretRefs: [{ name: 'KEY' }] });
  await assert.rejects(s.tick(), /no Spoke decryption key/);
  assert.deepEqual(s.calls(), []);
  assert.equal(existsSync(s.config.receiptFile), false);
  s.live(order);
  assert.equal((await s.tick()).action, 'applied');
  assert.equal(s.receipt().digest, order.archiveDigest);
});

test('the first failed apply with no receipt is held across restart', async t => {
  const s = await site(t);
  rmSync(s.config.receiptFile);
  const step = s.release();
  s.cache(apply(step));
  const counter = join(s.config.archiveCacheDir, 'attempts');
  writeFileSync(s.config.adapter, `#!/usr/bin/env node
require('node:fs').appendFileSync(${JSON.stringify(counter)}, 'x');
process.exit(3);
`);
  assert.equal((await onceInNewProcess(s.config)).action, 'offline_failed');
  await onceInNewProcess(s.config);
  assert.equal(readFileSync(counter, 'utf8'), 'x');
  assert.equal(s.receipt().failedTargetDigest, step.archiveDigest);
});

for (const slow of ['Engine', 'App']) {
  test(`SIGTERM during ${slow} retries a step that did not commit and finishes the plan`, async t => {
    const { s, app, engine, directive, live } = await interruptedPlan(t);
    const flag = join(s.config.archiveCacheDir, 'running');
    const adapter = readFileSync(s.config.adapter, 'utf8');
    writeFileSync(s.config.adapter, adapter.replace('current[product] =', `
const flag = ${JSON.stringify(flag)};
if (product === '${slow}' && !fs.existsSync(flag)) {
  fs.writeFileSync(flag, 'ready');
  setTimeout(() => process.exit(2), 15000);
  return;
}
current[product] =`));
    s.live(directive);
    const child = spawn(process.execPath, [cli, '--once', '--config', configFile(s, { shutdownGraceMs: 100 })], { stdio: 'ignore' });
    t.after(() => { if (child.exitCode === null && !child.signalCode) child.kill('SIGKILL'); });
    const exited = once(child, 'exit');
    const deadline = Date.now() + 8000;
    while (!existsSync(flag) && Date.now() < deadline) await delay(15);
    assert.ok(existsSync(flag));
    child.kill('SIGTERM');
    assert.equal((await exited)[0], 1);
    assert.equal(s.receipt().rolloutProgress?.phase, 'applying');
    assert.equal(read(live)[slow].version, '1.0.0');
    s.live(slow === 'Engine' ? directive : apply(app));
    const ticks = [];
    for (let i = 0; i < 3; i++) ticks.push((await onceInNewProcess(s.config)).action);
    assert.deepEqual(ticks, [slow === 'Engine' ? 'applied_plan' : 'applied', 'noop', 'noop']);
    assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest, app.archiveDigest]);
    assert.equal(read(live).App.archiveDigest, app.archiveDigest);
    assert.equal(s.receipt().rolloutProgress, undefined);
  });
}

test('a failed retry after an interrupted apply rolls back the attempted step and its dependency', async t => {
  const { s, app, engine, cut, live, directive } = await interruptedPlan(t);
  const original = read(live);
  await cut('before App');
  const adapter = readFileSync(s.config.adapter, 'utf8');
  writeFileSync(s.config.adapter, adapter.replace('current[product] =', `
if (product === 'App' && rollback !== 'true') process.exit(3);
current[product] =`));
  s.live(directive);
  const result = await onceInNewProcess({ ...s.config, rollbackOnFailure: true });
  assert.equal(result.action, 'rolled_back');
  assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest, engine.archiveDigest, original.App.archiveDigest, original.Engine.archiveDigest]);
  assert.equal(s.receipt().failedTargetDigest, app.archiveDigest);
  assert.match(s.reports.at(-1).blockedReason, /^auto_rolled_back:/);
});

for (const point of ['returned Engine', 'saved Engine', 'before App']) {
  for (const action of ['blocked', 'noop', 'recalled']) {
    test(`a restart after ${point} handles a ${action} target without leaving a mixed plan`, async t => {
      const { s, old, engine, app, cut, live } = await interruptedPlan(t);
      const originalEngine = read(live).Engine.archiveDigest;
      await cut(point, { rollbackOnFailure: true });
      const decision = { action, archiveDigest: app.archiveDigest, reason: action === 'blocked' ? 'window closed' : 'withdrawn' };
      s.live(decision);
      await onceInNewProcess({ ...s.config, rollbackOnFailure: true });
      const actual = read(live);
      assert.equal(actual.App.archiveDigest, old.archiveDigest);
      assert.equal(actual.Engine.archiveDigest, originalEngine);
      const reversed = point === 'before App' ? [old.archiveDigest, originalEngine] : [originalEngine];
      assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest, ...reversed]);
      assert.equal(s.calls().at(-1).rollback, 'true');
      const report = s.reports.at(-1);
      assert.equal(report.blockedReason, null);
      assert.equal(report.actual.archiveDigest, actual.App.archiveDigest);
      assert.equal(report.actual.components.Engine.archiveDigest, actual.Engine.archiveDigest);
      assert.deepEqual(report.health.checks.withdrawn, decision);
      assert.equal(s.receipt().rolloutProgress, undefined);
      assert.equal(s.receipt().failedTargetDigest, undefined);
    });
  }
}

for (const action of ['blocked', 'noop', 'recalled']) {
  test(`an applying marker on the first step counts as started on ${action}`, async t => {
    const { s, app, cut, old, live } = await interruptedPlan(t);
    const prior = read(live).Engine.archiveDigest;
    await cut('before Engine');
    const decision = { action, archiveDigest: app.archiveDigest, reason: 'Hub decision' };
    s.live(decision);
    await onceInNewProcess({ ...s.config, rollbackOnFailure: true });
    assert.deepEqual(s.calls().map(c => c.digest), [prior]);
    assert.equal(s.receipt().digest, old.archiveDigest);
    assert.equal(s.receipt().rolloutProgress, undefined);
    assert.equal(s.receipt().blockedReason, null);
    assert.equal(s.calls()[0].rollback, 'true');
    assert.deepEqual(s.reports.at(-1).health.checks.withdrawn, decision);
  });
}

test('a cut after Engine waits offline when the last answer closed the window', async t => {
  const { s, app, engine, cut } = await interruptedPlan(t);
  await cut('saved Engine');
  s.cache({ action: 'blocked', archiveDigest: app.archiveDigest, reason: 'window closed' });
  const next = await onceInNewProcess(s.config);
  assert.equal(next.action, 'offline_deferred');
  assert.equal(next.reason, 'interrupted_rollout');
  assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest]);
  assert.equal(s.receipt().rolloutProgress.phase, 'applying');
});

test('a restart can undo Engine when the recalled App archive is no longer available', async t => {
  const { s, app, engine, live, cut } = await interruptedPlan(t);
  const original = read(live).Engine.archiveDigest;
  await cut('saved Engine', { rollbackOnFailure: true });
  rmSync(join(s.config.archiveCacheDir, app.archiveDigest + '.tar.gz'));
  const decision = { action: 'recalled', archiveDigest: app.archiveDigest, reason: 'withdrawn' };
  s.live(decision);
  await onceInNewProcess({ ...s.config, rollbackOnFailure: true });
  assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest, original]);
  assert.equal(s.reports.at(-1).blockedReason, null);
  assert.deepEqual(s.reports.at(-1).health.checks.withdrawn, decision);
});

for (const point of ['before App', 'returned App']) {
  for (const mode of ['unknown digest', 'failed verify']) {
    test(`an interrupted second step after ${point} is repaired on ${mode}`, async t => {
      const { s, app, engine, cut, live } = await interruptedPlan(t);
      await cut(point);
      const adapter = readFileSync(s.config.adapter, 'utf8');
      const reply = mode === 'failed verify' ? 'process.exit(2);'
        : "console.log(JSON.stringify({ target, digest: 'f'.repeat(64) })); process.exit(0);";
      writeFileSync(s.config.adapter, adapter.replace("if (op === 'verify') {", "if (op === 'verify') { " + reply));
      const result = await onceInNewProcess({ ...s.config, rollbackOnFailure: true });
      assert.equal(result.action, 'offline_applied');
      assert.deepEqual(s.calls().map(c => c.product), point === 'before App' ? ['Engine', 'Engine', 'App'] : ['Engine', 'App', 'Engine', 'App']);
      assert.equal(read(live).App.archiveDigest, app.archiveDigest);
      assert.equal(s.receipt().components.Engine.archiveDigest, engine.archiveDigest);
      assert.equal(s.receipt().health.status, 'healthy');
      assert.equal(s.receipt().rolloutProgress, undefined);
    });
  }
}

for (const stage of ['first marker', 'second marker', 'retry marker', 'completed step', 'rollback']) {
  test(`a receipt write error at ${stage} cannot suppress the outcome or start an unmarked step`, async t => {
    const { s, old, engine, app, directive, live, cut } = await interruptedPlan(t);
    const oldEngine = read(live).Engine.archiveDigest;
    if (stage === 'retry marker') await cut('before App');
    s.live(directive);
    if (stage === 'rollback') {
      const adapter = readFileSync(s.config.adapter, 'utf8');
      writeFileSync(s.config.adapter, adapter.replace('current[product] =', `
if (product === 'App' && rollback !== 'true') process.exit(1);
current[product] =`));
    }
    const failed = join(s.config.archiveCacheDir, 'write-failed');
    const preload = instrument(`
const stage = ${JSON.stringify(stage)};
let readOnly = false;
fs.renameSync = (from, to) => {
  if (to !== ${JSON.stringify(s.config.receiptFile)}) return renameSync(from, to);
  const progress = JSON.parse(fs.readFileSync(from)).rolloutProgress;
  const applying = progress?.phase === 'applying';
  const marker = progress?.undo.at(-1)?.product === 'App' ? 'second marker' : 'first marker';
  if (applying && stage === marker || stage === 'completed step' && progress?.phase === 'verifying' ||
      stage === 'rollback' && progress?.phase === 'rollingBack') readOnly = true;
  // A refused retry can still start undo if its own marker can be saved.
  if (readOnly || (applying && stage === 'retry marker')) {
    fs.writeFileSync(${JSON.stringify(failed)}, 'failed');
    throw new Error('receipt volume read-only');
  }
  return renameSync(from, to);
};`);
    const extra = { rollbackOnFailure: true };
    const run = runOnce(s, { extra, preload });
    if (stage === 'first marker') {
      await assert.rejects(run, /Cannot checkpoint rollout progress/);
      assert.deepEqual(s.calls(), []);
      assert.match(s.reports.at(-1).blockedReason, /^spoke_apply_failed:/);
    } else {
      const { stdout } = await run;
      const success = stage === 'completed step';
      assert.equal(JSON.parse(stdout).action, success ? 'applied_plan' : 'rolled_back');
      const report = s.reports.at(-1);
      assert.equal(report.actual.archiveDigest, success ? app.archiveDigest : old.archiveDigest);
      assert.equal(report.actual.components.Engine.archiveDigest, success ? engine.archiveDigest : oldEngine);
      if (success) {
        assert.equal(report.health.status, 'healthy');
        s.live({ action: 'noop', archiveDigest: app.archiveDigest });
        await onceInNewProcess(s.config);
        assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest, app.archiveDigest]);
      } else {
        assert.match(report.blockedReason, /^auto_rolled_back:/);
        assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest, ...(stage === 'second marker' ? [] : [old.archiveDigest]), oldEngine]);
      }
    }
    assert.ok(existsSync(failed));
    assert.equal(read(live).Engine.archiveDigest, stage === 'completed step' ? engine.archiveDigest : oldEngine);
    assert.equal(read(live).App.archiveDigest, stage === 'completed step' ? app.archiveDigest : old.archiveDigest);
  });
}

for (const cached of [false, true]) {
  test(`a new Hub target supersedes a cut App step without requesting its retired archive, cached=${cached}`, async t => {
    const { s, app, engine, cut, live } = await interruptedPlan(t);
    const next = s.release('App', 'online', '3.0.0');
    await cut('before App');
    if (!cached) rmSync(join(s.config.archiveCacheDir, app.archiveDigest + '.tar.gz'));
    s.live(apply(next));
    const deliver = s.reply.handle;
    const retired = [];
    s.reply.handle = (req, res) => {
      if (req.url === app.artifactPath) {
        retired.push(req.url);
        return res.writeHead(403).end();
      }
      return deliver(req, res);
    };
    assert.equal((await onceInNewProcess(s.config)).action, 'applied');
    assert.equal((await onceInNewProcess(s.config)).action, 'noop');
    assert.deepEqual(retired, []);
    assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest, next.archiveDigest]);
    assert.equal(read(live).App.archiveDigest, next.archiveDigest);
    assert.equal(s.receipt().rolloutProgress, undefined);
  });
}

test('a Hub rollback recalling the installed release replaces a plan that never targeted it', async t => {
  const { s, engine, old, cut, live } = await interruptedPlan(t);
  const fallback = s.release('App', 'online', '0.9.0');
  await cut('before App');
  s.live({ ...apply(fallback), action: 'rollback', reversible: true, recalledDigest: old.archiveDigest });
  const result = await onceInNewProcess(s.config);
  assert.equal(result.action, 'rolled_back');
  assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest, fallback.archiveDigest]);
  assert.equal(s.calls().at(-1).rollback, 'true');
  assert.equal(read(live).App.archiveDigest, fallback.archiveDigest);
  assert.equal(s.receipt().rolloutProgress, undefined);
});

test('a failed download of the replacement cannot revive the retired plan during an outage', async t => {
  const { s, engine, cut } = await interruptedPlan(t);
  const next = s.release('App', 'online', '3.0.0');
  await cut('before App');
  rmSync(join(s.config.archiveCacheDir, next.archiveDigest + '.tar.gz'));
  s.live(apply(next));
  await assert.rejects(onceInNewProcess(s.config), /Artifact pull failed \(404\)/);
  s.disconnect();
  await onceInNewProcess(s.config);
  assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest]);
  assert.equal(s.receipt().rolloutProgress.phase, 'applying');
});

for (const outcome of ['success', 'failure', 'timeout']) {
  test(`a background service survives only an adapter with a successful exit, outcome=${outcome}`, async t => {
    const s = await site(t);
    const flag = join(s.config.archiveCacheDir, 'service');
    const adapter = readFileSync(s.config.adapter, 'utf8');
    writeFileSync(s.config.adapter, adapter.replace('const sha =', `
const service = require('node:child_process').spawn(process.execPath, ['-e',
  "const fs = require('node:fs'), flag = process.argv[1]; const until = Date.now() + 15000; " +
  "const poll = setInterval(() => { if (Date.now() > until) clearInterval(poll); " +
  "if (fs.existsSync(flag + '.check')) { fs.writeFileSync(flag, 'alive'); clearInterval(poll); } }, 20)", ${JSON.stringify(flag)}],
  { stdio: 'ignore' });
service.unref();
fs.writeFileSync(${JSON.stringify(flag + '.started')}, 'started');
if ('${outcome}' === 'failure') process.exit(2);
if ('${outcome}' === 'timeout') setTimeout(() => {}, 10000);
const sha =`));
    s.cache(apply(s.release()));
    const result = await onceInNewProcess({ ...s.config, adapterTimeoutMs: outcome === 'timeout' ? 4000 : 10000 });
    assert.equal(result.action, outcome === 'success' ? 'offline_applied' : 'offline_failed');
    assert.ok(existsSync(flag + '.started'));
    writeFileSync(flag + '.check', 'check after the Spoke exits');
    const until = Date.now() + (outcome === 'success' ? 5000 : 600);
    while (!existsSync(flag) && Date.now() < until) await delay(25);
    assert.equal(existsSync(flag), outcome === 'success');
  });
}

test('the first App receipt preserves a Foundry recovery hold across restart', async t => {
  const { s, app, engine, cut } = await interruptedPlan(t);
  const diagnostic = { phase: 'apply', reason: 'FOUNDRY_PREPARE_TRANSPORT_ERROR', failedStage: 'prepare_solution_upgrade' };
  const adapter = readFileSync(s.config.adapter, 'utf8');
  writeFileSync(s.config.adapter, adapter.replace('console.log(JSON.stringify({ target, digest, installation:', `
if (product === 'App') {
  console.log(JSON.stringify({ protocol: 'mdn-company-rollout-v1', target, digest,
    status: 'recovery_blocked', reason: 'FOUNDRY_ROLLBACK_CONFLICT',
    diagnostics: { apply: ${JSON.stringify(diagnostic)} }, installation: { release: digest } }));
  process.exit(0);
}
console.log(JSON.stringify({ target, digest, installation:`));
  await cut('first App receipt', { rollbackOnFailure: true });
  const before = s.receipt();
  s.live({ action: 'noop' });
  const next = await onceInNewProcess({ ...s.config, rollbackOnFailure: true });
  assert.equal(next.action, 'blocked');
  for (const record of [before, s.receipt(), s.reports.at(-1)]) {
    assert.match(record.blockedReason, /^foundry_recovery_hold: FOUNDRY_ROLLBACK_CONFLICT/);
    assert.equal(record.health.status, 'unhealthy');
    assert.deepEqual(record.health.checks.foundryDiagnostics.apply, diagnostic);
    assert.equal(record.rolloutProgress, undefined);
  }
  assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest, app.archiveDigest]);
});

for (const online of [true, false]) {
  test(`a new recall rollback replaces an interrupted App-first plan before Engine, online=${online}`, async t => {
    const { s, old, engine, app, directive, cut, live } = await interruptedPlan(t);
    const original = read(live);
    s.cache({ ...directive, steps: [{ ...app, order: 1 }, { ...engine, order: 2 }] });
    const extra = { rollbackOnFailure: true };
    await cut('first App receipt', extra);
    const rollback = { ...apply(old), action: 'rollback', reversible: true, recalledDigest: app.archiveDigest, reason: 'release_recalled' };
    if (online) s.live(rollback);
    else s.cache(rollback);
    await onceInNewProcess({ ...s.config, ...extra });
    assert.deepEqual(s.calls().map(c => c.digest), [app.archiveDigest, old.archiveDigest]);
    assert.equal(s.calls().at(-1).rollback, 'true');
    assert.equal(read(live).App.archiveDigest, original.App.archiveDigest);
    assert.deepEqual(read(live).Engine, original.Engine);
    assert.equal(s.receipt().rolloutProgress, undefined);
    assert.equal(s.receipt().blockedReason, null);
    if (online) assert.equal(s.reports.at(-1).health.checks.withdrawn, undefined);
  });
}

for (const appFirst of [false, true]) {
  test(`a restart between App and Pack preserves both readbacks, appFirst=${appFirst}`, async t => {
    const { s, app, cut } = await interruptedPlan(t);
    const pack = { ...s.release('Pack', 'online', '2.0.0'), kind: 'agent-pack' };
    pack.releaseSignature = signReleaseAttestation({
      solution: pack.product, solutionVersion: pack.toVersion, kind: pack.kind, archiveDigest: pack.archiveDigest,
      channel: 'release', migration: { mode: pack.migrationMode, reversible: true },
    }, publisher.privateKey, 'ci');
    const adapter = readFileSync(s.config.adapter, 'utf8');
    writeFileSync(s.config.adapter, adapter.replace('installation: { solution: product, solutionVersion: version,',
      `installation: {
        active_candidate_digest: product === 'App' ? 'a'.repeat(64) : 'b'.repeat(64),
        ...(product === 'Pack' && { agentPackDigest: digest }), solution: product, solutionVersion: version,`));
    const steps = appFirst ? [app, pack] : [pack, app];
    s.cache({ ...plan(pack, app), steps: steps.map((step, i) => ({ ...step, order: i + 1 })) });
    await cut(appFirst ? 'first App receipt' : 'before App');
    if (appFirst) assert.equal(s.receipt().active_candidate_digest, 'a'.repeat(64));
    else assert.equal(s.receipt().agentPackDigest, pack.archiveDigest);
    await onceInNewProcess(s.config);
    assert.deepEqual(s.calls().map(c => c.digest), [steps[0], ...steps].map(step => step.archiveDigest));
    assert.equal(s.receipt().digest, app.archiveDigest);
    assert.equal(s.receipt().overlayDigest, pack.archiveDigest);
    assert.equal(s.receipt().agentPackDigest, pack.archiveDigest);

    assert.equal(s.receipt().active_candidate_digest, 'a'.repeat(64));
    const actual = await s.reconnect();
    assert.equal(actual.active_candidate_digest, 'a'.repeat(64));
    assert.equal(actual.components.Pack.active_candidate_digest, 'b'.repeat(64));
  });
}

for (const [name, answer] of [
  ['settings', { action: 'blocked', entityId: 'worker', product: 'Worker', effectiveConfigDigest: 'c'.repeat(64) }],
  ['another entity', { action: 'blocked', entityId: 'app-b', product: 'App' }],
  ['the named entity', { action: 'blocked', entityId: 'app-a', product: 'App' }],
  ['the site', { action: 'blocked' }],
  ['a recall', { action: 'recalled' }],
]) {
  test(`a single interrupted apply handles ${name} at the same digest`, async t => {
    const { s, app, old, cut, live } = await interruptedPlan(t);
    s.cache({ ...apply(app), entityId: 'app-a' });
    await cut('before App');
    assert.equal(s.receipt().rolloutProgress.phase, 'applying');
    s.live({ ...answer, archiveDigest: app.archiveDigest, reason: 'Hub decision' });
    await onceInNewProcess({ ...s.config, rollbackOnFailure: true });
    assert.deepEqual(s.calls().map(c => [c.entityId, c.digest, c.rollback]), [['app-a', old.archiveDigest, 'true']]);
    assert.equal(read(live).App.archiveDigest, old.archiveDigest);
    assert.equal(s.receipt().digest, old.archiveDigest);
    assert.equal(s.reports.at(-1).actual.archiveDigest, old.archiveDigest);
    assert.equal(s.reports.at(-1).health.checks.withdrawn.action, answer.action);
    assert.equal(s.receipt().rolloutProgress, undefined);
  });
}

test('a restart and rollback fill sparse package fields from the restored App', async t => {
  const { s, app, engine, old, cut } = await interruptedPlan(t);
  const pack = { ...s.release('Pack', 'online', '2.0.0'), reversible: false };
  const adapter = readFileSync(s.config.adapter, 'utf8');
  writeFileSync(s.config.adapter, adapter.replace('installation: { solution: product, solutionVersion: version,',
    `installation: {
      ...(product === 'App' && {
        overlayConfigDigest: digest, appliedComponents: [{ product: 'Pack', version }],
      }), solution: product, solutionVersion: version,`));
  s.cache({ ...plan(engine, app), steps: [pack, app, engine].map((step, i) => ({ ...step, order: i + 1 })) });
  await cut('before Engine', { rollbackOnFailure: true });
  assert.equal(s.receipt().overlayConfigDigest, app.archiveDigest);
  s.live({ action: 'recalled', archiveDigest: app.archiveDigest, reason: 'withdrawn' });
  await onceInNewProcess({ ...s.config, rollbackOnFailure: true });
  const receipt = s.receipt();
  assert.equal(receipt.digest, old.archiveDigest);
  assert.equal(receipt.overlayDigest, pack.archiveDigest);
  assert.equal(receipt.overlayConfigDigest, old.archiveDigest);
  assert.deepEqual(receipt.appliedComponents, [{ product: 'Pack', version: old.toVersion }]);
  assert.equal(s.reports.at(-1).actual.overlayConfigDigest, old.archiveDigest);
});

test('a single interrupted rollback keeps its adapter mode when the window closes', async t => {
  const { s, app, old, cut, live } = await interruptedPlan(t);
  s.installed(app.archiveDigest);
  write(live, { App: { archiveDigest: app.archiveDigest, version: app.toVersion } });
  s.cache({ ...apply(old), action: 'rollback', reversible: true, recalledDigest: app.archiveDigest });
  await cut('before App');
  s.live({ action: 'blocked', archiveDigest: old.archiveDigest, reason: 'window closed' });
  assert.equal((await onceInNewProcess(s.config)).action, 'blocked');
  assert.deepEqual(s.calls(), []);
  assert.equal(s.receipt().rolloutProgress.action, 'rollback');
  assert.equal(s.reports.at(-1).health.checks._rolloutInProgress.action, 'rollback');
  s.live({ ...apply(old), action: 'rollback', reversible: true, recalledDigest: app.archiveDigest });
  await onceInNewProcess(s.config);
  assert.deepEqual(s.calls().map(c => [c.digest, c.rollback]), [[old.archiveDigest, 'true']]);
  assert.equal(read(live).App.archiveDigest, old.archiveDigest);
  assert.equal(s.receipt().rolloutProgress, undefined);
});

const auto = { rollbackOnFailure: true };
const block = step => ({ action: 'blocked', archiveDigest: step.archiveDigest, reason: 'window closed' });
const back = (step, recalled, reversible = true) => ({
  ...apply(step), action: 'rollback', reversible, recalledDigest: recalled.archiveDigest, reason: 'release_recalled',
});

for (const outcome of ['withdrawn', 'retry fails', 'replacement fails']) {
  test(`an interrupted App bridge goes back through 1.5 when ${outcome}`, async t => {
    const { s, old, app, cut, live } = await interruptedPlan(t);
    const bridge = s.release('App', 'online', '1.5.0');
    for (let i = 0; i < (outcome === 'retry fails' ? 5 : 1); i++) {
      s.live(plan(bridge, app));
      await cut('before ' + app.archiveDigest);
    }
    assert.deepEqual(s.receipt().rolloutProgress.undo.map(r => r.archiveDigest), [bridge.archiveDigest, app.archiveDigest]);
    const next = outcome === 'replacement fails' ? s.release('App', 'online', '3.0.0') : app;
    s.live(outcome === 'withdrawn' ? block(app) : apply(next));
    await onceInNewProcess({ ...s.config, ...auto, healthProbes: failOnDigest(s, next.archiveDigest) });
    assert.deepEqual(s.calls().filter(c => c.rollback).map(c => c.digest), [bridge.archiveDigest, old.archiveDigest]);
    assert.equal(read(live).App.archiveDigest, old.archiveDigest);
  });
}

for (const first of ['applied', 'irreversible applied', 'irreversible open']) {
  test(`a replacement plan fails after Engine 2 was ${first}`, async t => {
    const { s, old, engine, app, cut, live } = await interruptedPlan(t);
    const original = read(live).Engine.archiveDigest;
    s.live(plan({ ...engine, reversible: first === 'applied' }, app));
    await cut(first === 'irreversible open' ? 'before Engine' : 'before App');
    const engine3 = s.release('Engine', 'online', '3.0.0');
    const app3 = s.release('App', 'online', '3.0.0');
    s.live(plan(engine3, app3));
    const result = await onceInNewProcess({ ...s.config, ...auto, healthProbes: failOnDigest(s, app3.archiveDigest) });
    const expected = first === 'applied' ? [engine.archiveDigest, original]
      : first === 'irreversible applied' ? [engine.archiveDigest] : [];
    assert.deepEqual(s.calls().filter(c => c.rollback).map(c => c.digest), [old.archiveDigest, ...expected]);
    assert.equal(result.action, first === 'applied' ? 'rolled_back' : 'partial_rollback');
    assert.equal(read(live).Engine.archiveDigest, expected.at(-1) ?? engine3.archiveDigest);
    assert.equal(s.receipt().components.Engine.archiveDigest, read(live).Engine.archiveDigest);
  });
}

for (const phase of ['offline', 'applying', 'rollingBack']) {
  test(`an Engine-only order cannot clear an open App step while ${phase}`, async t => {
    const { s, app, old, cut, live } = await interruptedPlan(t);
    const prior = read(live).Engine.archiveDigest;
    const engine3 = s.release('Engine', 'online', '3.0.0');
    s.live(apply(app));
    await cut('before App');
    s.live(plan(engine3, app));
    await cut('before Engine');
    if (phase === 'offline') {
      s.disconnect();
      s.cache(apply(engine3));
      assert.equal((await onceInNewProcess({ ...s.config, ...auto })).action, 'offline_deferred');
      assert.deepEqual(s.calls(), []);
      assert.equal(s.receipt().rolloutProgress.undo.length, 2);
      return;
    }
    if (phase === 'rollingBack') {
      s.live(block(app));
      await cut('undo Engine', auto);
    }
    s.live(apply(engine3));
    await onceInNewProcess({ ...s.config, ...auto });
    assert.deepEqual(s.calls().map(c => c.digest), [prior, old.archiveDigest]);
    assert.equal(s.receipt().rolloutProgress, undefined);
  });
}

for (const withdraw of [false, true]) {
  test(`an older failed target stays blocked after a ${withdraw ? 'withdrawal' : 'cut'}`, async t => {
    const { s, app, cut } = await interruptedPlan(t);
    write(s.config.receiptFile, { ...s.receipt(), failedTargetDigest: app.archiveDigest });
    const next = s.release('App', 'online', '3.0.0');
    s.live(apply(next));
    await cut('before App');
    if (withdraw) {
      s.live(block(next));
      await onceInNewProcess({ ...s.config, ...auto });
      assert.equal(s.receipt().rolloutProgress, undefined);
    }
    assert.equal(s.receipt().failedTargetDigest, app.archiveDigest);
    s.live(apply(app));
    assert.equal((await onceInNewProcess(s.config)).reason, 'circuit_breaker_failed_target_digest');
    assert.ok(!s.calls().some(c => c.digest === app.archiveDigest));
  });
}

test('a resumed rollback sends keepalives until the slow adapter finishes', async t => {
  const { s, app, cut } = await interruptedPlan(t);
  s.live(apply(app));
  await cut('before rollback', { ...auto, healthProbes: failOnDigest(s, app.archiveDigest) });
  writeFileSync(s.config.adapter, readFileSync(s.config.adapter, 'utf8') + '\nsetTimeout(() => {}, 350);');
  const before = s.reports.length;
  s.live(block(app));
  const result = await onceInNewProcess({ ...s.config, heartbeatKeepaliveMs: 50 });
  assert.equal(result.action, 'rolled_back');
  assert.ok(s.reports.slice(before + 1, -1).some(r => r.health.status === 'unknown' &&
    r.health.checks._rolloutInProgress?.targetDigest === app.archiveDigest));
  assert.equal(s.reports.at(-1).health.checks.rollback.fullRollback, true);
});

for (const reversible of [false, true]) {
  test(`the same digest now requires rollback, reversible=${reversible}`, async t => {
    const { s, app, old, cut } = await interruptedPlan(t);
    s.live(apply(app));
    await cut('before App');
    const marker = s.receipt().rolloutProgress;
    s.live(back(app, old, reversible));
    const next = await onceInNewProcess(s.config);
    assert.deepEqual(s.calls().map(c => c.rollback), reversible ? ['true'] : []);
    if (!reversible) assert.equal(next.reason, 'irreversible_migration_blocked');
    assert.equal(s.reports[1].health.checks._rolloutInProgress.action, 'apply');
    assert.equal(marker.undo.at(-1).applied, false);
    assert.equal(marker.undo.at(-1).priorArchiveDigest, old.archiveDigest);
    for (const key of ['directive', 'planId', 'stepId', 'completed']) assert.equal(key in marker, false);
  });
}

test('a new dependency wins even when the App digest is unchanged', async t => {
  const { s, app, cut } = await interruptedPlan(t);
  await cut('before Engine');
  const replacement = s.release('Engine', 'online', '3.0.0');
  s.live(plan(replacement, app));
  await onceInNewProcess(s.config);
  assert.deepEqual(s.calls().map(c => c.digest), [replacement.archiveDigest, app.archiveDigest]);
});

for (const rollbackOnFailure of [false, true]) {
  test(`an order for a sibling at the same digest uses its own settings, undo=${rollbackOnFailure}`, async t => {
    const { s, engine, cut, live } = await interruptedPlan(t);
    const prior = read(live).Engine.archiveDigest;
    const order = entityId => ({
      ...apply(engine), solution: 'App', solutionVersion: '1.0.0', productVersion: engine.toVersion,
      entityId, configOverrides: { name: entityId },
    });
    const configDir = join(s.config.archiveCacheDir, 'settings');
    const opts = { configDir, rollbackOnFailure };
    s.live(order('worker-a'));
    await cut('before Engine', opts);
    s.live(order('worker-b'));
    await onceInNewProcess({ ...s.config, ...opts });
    if (rollbackOnFailure) {
      assert.deepEqual(s.calls().map(c => [c.entityId, c.digest]), [['worker-a', prior]]);
      s.live(order('worker-b'));
      await onceInNewProcess({ ...s.config, ...opts });
    }
    assert.equal(s.calls().at(-1).entityId, 'worker-b');
    assert.deepEqual(read(join(configDir, 'worker-b', 'config.json')), { name: 'worker-b' });
    assert.equal(s.receipt().rolloutProgress, undefined);
  });
}

for (const resume of [false, true]) {
  test(`a live ${resume ? 'operator resume' : 'safe rollback'} can replace an interrupted undo`, async t => {
    const { s, app, cut } = await interruptedPlan(t);
    s.live(apply(app));
    await cut('before rollback', { ...auto, healthProbes: failOnDigest(s, app.archiveDigest) });
    const next = resume ? app : s.release('App', 'online', '3.0.0');
    s.live(resume ? { ...apply(app), resumeGeneration: 1 } : back(next, app));
    await onceInNewProcess({ ...s.config, ...auto });
    assert.deepEqual(s.calls().slice(1).map(c => [c.digest, c.rollback]), [[next.archiveDigest, resume ? undefined : 'true']]);
    assert.equal(s.receipt().failedTargetDigest, undefined);
    assert.equal(s.receipt().rolloutProgress, undefined);
  });
}

for (const recall of [false, true]) {
  test(`a cut after the cache rename honors the new ${recall ? 'recall and block' : 'offline order'}`, async t => {
    const { s, old, app, cut } = await interruptedPlan(t);
    s.live(apply(app));
    await cut('before App');
    const next = s.release('App', 'online', '3.0.0');
    s.live(recall ? { action: 'recalled', archiveDigest: app.archiveDigest, reason: 'withdrawn' } : apply(next));
    await cut('cache');
    if (recall) s.live(block(app));
    else s.disconnect();
    await onceInNewProcess({ ...s.config, ...auto });
    assert.deepEqual(s.calls().map(c => c.digest), [recall ? old.archiveDigest : next.archiveDigest]);
    if (recall) assert.deepEqual(s.reports.at(-1).health.checks.withdrawn, block(app));
  });
}

function refuseReceipt(s, when = 'true') {
  return instrument(`
fs.renameSync = (from, to) => {
  if (to === ${JSON.stringify(s.config.receiptFile)} && (${when})) throw new Error('read-only receipt');
  return renameSync(from, to);
};`);
}

test('a stale applying marker after a reported undo cannot revive the blocked target', async t => {
  const { s, app, old, live } = await interruptedPlan(t);
  s.live(apply(app));
  const probe = { commands: [{ command: process.execPath, args: ['-e',
    `if (require(${JSON.stringify(live)}).App.version === '2.0.0') process.exit(1)`] }] };
  const preload = refuseReceipt(s, `fs.existsSync(${JSON.stringify(join(dirname(live), '..', 'calls'))})`);
  await runOnce(s, { extra: { ...auto, healthProbes: probe }, preload });
  assert.equal(s.receipt().rolloutProgress.phase, 'applying');
  assert.match(s.reports.at(-1).blockedReason, /^auto_rolled_back:/);
  const count = s.calls().length;
  s.live(block(app));
  await onceInNewProcess({ ...s.config, ...auto });
  assert.deepEqual(s.calls().slice(count).map(c => c.digest), [old.archiveDigest]);
  assert.deepEqual(s.reports.at(-1).health.checks.withdrawn, block(app));
});

test('a permanently read-only receipt on a retry starts neither forward work nor undo', async t => {
  const { s, cut, directive } = await interruptedPlan(t);
  await cut('before App');
  const before = s.receipt();
  const calls = s.calls();
  s.live(directive);
  await assert.rejects(runOnce(s, { extra: auto, preload: refuseReceipt(s) }), /Cannot checkpoint rollout progress/);
  assert.deepEqual(s.receipt(), before);
  assert.deepEqual(s.calls(), calls);
});

for (const phase of ['applying', 'verifying', 'rollingBack']) {
  test(`a restart with a read-only receipt in ${phase} sends a heartbeat and starts no adapter`, async t => {
    const { s, app, cut } = await interruptedPlan(t);
    s.live(apply(app));
    const undo = phase === 'rollingBack';
    await cut(undo ? 'before rollback' : phase === 'verifying' ? 'verifying' : 'before App',
      undo ? { ...auto, healthProbes: failOnDigest(s, app.archiveDigest) } : auto);
    const count = s.calls().length;
    const reports = s.reports.length;
    s.live(phase === 'verifying' ? { action: 'noop' } : block(app));
    const run = runOnce(s, { extra: auto, preload: refuseReceipt(s) });
    if (phase === 'verifying') await run;
    else await assert.rejects(run, /Cannot checkpoint rollout progress/);
    assert.equal(s.reports.length, reports + 1);
    assert.equal(s.calls().length, count);
    assert.equal(s.receipt().rolloutProgress.phase, phase);
  });
}

test('positive verify for a staged engine does not skip activation', async t => {
  const { s, engine, cut, live } = await interruptedPlan(t);
  s.live(apply(engine));
  await cut('before Engine');
  const adapter = readFileSync(s.config.adapter, 'utf8');
  writeFileSync(s.config.adapter, adapter.replace('const actual = current[product];',
    'const actual = { archiveDigest: digest, version };'));
  s.live(apply(engine));
  await onceInNewProcess(s.config);
  assert.equal(read(live).Engine.archiveDigest, engine.archiveDigest);
  assert.deepEqual(s.calls().map(c => c.product), ['Engine']);
});

test('a restarted offline apply reports missing secrets', async t => {
  const { s, app, cut } = await interruptedPlan(t);
  const opts = { configDir: join(s.config.archiveCacheDir, 'cfg'), secretsDir: join(s.config.archiveCacheDir, 'secrets') };
  s.cache(apply(app), { entities: { App: { product: 'App', archiveDigest: app.archiveDigest,
    configOverrides: { replicas: 2 }, secretRefs: [{ name: 'KEY' }], secretDigests: { KEY: 'c'.repeat(64) } } } });
  await cut('before App', opts);
  await onceInNewProcess({ ...s.config, ...opts });
  assert.equal(s.receipt().health.status, 'degraded');
  assert.equal(s.receipt().blockedReason, 'offline_secret_drift_requires_hub');
});

test('an offline verification cut keeps missing secrets degraded after a passing probe', async t => {
  const { s, app, old, cut } = await interruptedPlan(t);
  const at = '2026-01-01T01:00:00.000Z';
  const opts = { configDir: join(s.config.archiveCacheDir, 'cfg'), secretsDir: join(s.config.archiveCacheDir, 'secrets') };
  write(s.config.receiptFile, { ...s.receipt(), lastVerifiedAt: at });
  s.cache(apply(app), { entities: { App: { product: 'App', archiveDigest: app.archiveDigest,
    configOverrides: { replicas: 2 }, secretRefs: [{ name: 'KEY' }], secretDigests: { KEY: 'c'.repeat(64) } } } });
  await cut('verifying', opts);
  s.live({ action: 'noop' });
  await onceInNewProcess({ ...s.config, ...opts, healthProbes: failOnDigest(s, old.archiveDigest) });
  for (const record of [s.receipt(), s.reports.at(-1)]) {
    assert.equal(record.health.status, 'degraded');
    assert.equal(record.blockedReason, 'offline_secret_drift_requires_hub');
    assert.equal(record.health.lastVerifiedAt, at);
    assert.deepEqual(record.health.checks.secretDrift, [{ entityId: 'App', secretName: 'KEY',
      expectedDigest: 'c'.repeat(64), actualDigest: null, reason: 'missing' }]);
  }
  assert.equal(s.receipt().lastVerifiedAt, at);
});

test('an online verification cut ignores secret drift on another entity', async t => {
  const { s, app, cut } = await interruptedPlan(t);
  write(s.config.receiptFile, { ...s.receipt(), entities: { worker: { product: 'Engine', status: 'secret_drift' } } });
  s.live(apply(app));
  await cut('verifying');
  s.live({ action: 'noop' });
  await onceInNewProcess(s.config);
  assert.equal(s.receipt().entities.worker.status, 'secret_drift');
  assert.equal(s.receipt().health.status, 'healthy');
  assert.equal(s.reports.at(-1).health.status, 'healthy');
});

test('a live restart republishes missing settings before activation', async t => {
  const { s, app, cut } = await interruptedPlan(t);
  const configDir = join(s.config.archiveCacheDir, 'cfg');
  const file = join(configDir, 'web', 'config.json');
  const order = { ...apply(app), entityId: 'web', configOverrides: { replicas: 2 } };
  s.live(order);
  await cut('before App', { configDir });
  rmSync(file);
  s.live(order);
  await onceInNewProcess({ ...s.config, configDir });
  assert.deepEqual(read(file), order.configOverrides);
  assert.equal(s.receipt().entities.web.status, 'converged');
});


test('cut and uncut package undo keep the main candidate and configuration', async t => {
  const identity = { active_candidate_digest: 'c'.repeat(64), active_proposal_id: 'proposal-c', active_eval_run_id: 'eval-c' };
  for (const interrupted of [false, true]) {
    const { s, old, cut } = await interruptedPlan(t);
    const pack = { ...s.release('Pack'), kind: 'agent-pack' };
    const update = { ...s.release('Pack', 'online', '2.0.0'), kind: pack.kind };
    update.releaseSignature = signReleaseAttestation({
      solution: update.product, solutionVersion: update.toVersion, kind: update.kind, archiveDigest: update.archiveDigest,
      channel: 'release', migration: { mode: update.migrationMode, reversible: true },
    }, publisher.privateKey, 'ci');
    const components = s.receipt().components;
    Object.assign(components.App, identity);
    components.Pack = { archiveDigest: pack.archiveDigest, version: '1.0.0', kind: pack.kind };
    s.installed(old.archiveDigest, { ...identity, components, agentPackDigest: pack.archiveDigest,
      overlayDigest: pack.archiveDigest, overlayConfigDigest: '1'.repeat(64) });
    const adapter = readFileSync(s.config.adapter, 'utf8');
    writeFileSync(s.config.adapter, adapter.replace('installation: { solution: product, solutionVersion: version,', `installation: {
      agentPackDigest: digest, ...(rollback !== 'true' && { active_candidate_digest: 'd'.repeat(64), overlayConfigDigest: '2'.repeat(64) }),
      solution: product, solutionVersion: version,`));
    const opts = { ...auto, healthProbes: { commands: [{ command: process.execPath, args: ['-e',
      `if (require(${JSON.stringify(s.config.receiptFile)}).overlayDigest === '${update.archiveDigest}') process.exit(1)`] }] } };
    s.live(apply(update));
    if (interrupted) {
      await cut('before rollback', opts);
      assert.equal(s.receipt().active_candidate_digest, 'd'.repeat(64));
      s.live(block(update));
    }
    const next = await onceInNewProcess({ ...s.config, ...opts });
    assert.equal(next.action, 'rolled_back');
    for (const doc of [s.receipt(), s.reports.at(-1).actual]) {
      assert.equal(doc.overlayDigest, pack.archiveDigest);
      assert.equal(doc.overlayConfigDigest, '1'.repeat(64));
      for (const [field, value] of Object.entries(identity)) assert.equal(doc[field], value);
    }
  }
});

test('after undoing a failed App, a later Pack undo preserves the restored App candidate', async t => {
  for (const interrupted of [false, true]) {
    const { s, old, app, cut } = await interruptedPlan(t);
    const pack = s.release('Pack');
    const update = s.release('Pack', 'online', '2.0.0');
    const components = s.receipt().components;
    components.Pack = { archiveDigest: pack.archiveDigest, version: pack.toVersion, kind: pack.kind };
    s.installed(old.archiveDigest, { components, overlayDigest: pack.archiveDigest, active_candidate_digest: 'c'.repeat(64) });
    const adapter = readFileSync(s.config.adapter, 'utf8');
    writeFileSync(s.config.adapter, adapter.replace('const sha =', `
if (product === 'App' && !rollback) process.exit(1);
const sha =`).replace('installation: { solution: product, solutionVersion: version,', `installation: {
  active_candidate_digest: (product === 'App' ? 'c' : rollback ? 'e' : 'f').repeat(64),
  solution: product, solutionVersion: version,`));
    s.live(plan(update, app));
    if (interrupted) {
      await cut('undo Pack', auto);
      assert.equal(s.receipt().active_candidate_digest, 'c'.repeat(64));
      s.live(block(app));
    }
    const result = await onceInNewProcess({ ...s.config, ...auto });
    assert.equal(result.action, 'rolled_back');
    assert.equal(s.receipt().active_candidate_digest, 'c'.repeat(64));
    assert.equal(s.reports.at(-1).actual.active_candidate_digest, 'c'.repeat(64));
  }
});

test('a verifying rollback without probes retains the last verified time', async t => {
  const { s, app, old, cut } = await interruptedPlan(t);
  const at = '2026-01-01T01:00:00.000Z';
  s.installed(app.archiveDigest, { solutionVersion: app.toVersion, lastVerifiedAt: at });
  s.live(back(old, app));
  await cut('verifying');
  s.live({ action: 'noop' });
  await onceInNewProcess(s.config);
  assert.equal(s.receipt().lastVerifiedAt, at);
  assert.equal(s.reports.at(-1).health.lastVerifiedAt, at);
  assert.equal(s.receipt().rolloutProgress, undefined);
});

for (const field of ['installationId', 'target']) {
  test(`verifying rejects a different ${field} before probing or reporting`, async t => {
    const { s, app, cut } = await interruptedPlan(t);
    s.live(apply(app));
    await cut('verifying');
    const sent = s.reports.length;
    s.live({ action: 'noop' });
    await assert.rejects(onceInNewProcess({ ...s.config, [field]: 'another-site' }), /does not match this installation or target/);
    assert.equal(s.reports.length, sent);
    assert.equal(s.receipt().rolloutProgress.phase, 'verifying');
  });
}

test('a restart reopens the signed local bundle with its original archive name', async t => {
  const { s, old, cut } = await interruptedPlan(t);
  rmSync(s.config.desiredStateCacheFile);
  const digest = s.bundle(old.archiveDigest);
  await cut('before App');
  assert.equal((await onceInNewProcess(s.config)).action, 'offline_applied');
  assert.equal((await onceInNewProcess(s.config)).action, 'offline_noop');
  assert.deepEqual(s.calls().map(c => c.digest), [digest]);
});

for (const why of ['automatic rollback off', 'irreversible dependency', 'first install', 'missing prior archive']) {
  test(`a block waits for a fresh order with ${why}`, async t => {
    const { s, app, engine, old, cut } = await interruptedPlan(t);
    const opts = { rollbackOnFailure: why !== 'automatic rollback off' };
    if (why === 'first install') write(s.config.receiptFile, {});
    if (why === 'missing prior archive') rmSync(join(s.config.archiveCacheDir, old.archiveDigest + '.tar.gz'));
    const initial = why === 'irreversible dependency' ? plan({ ...engine, reversible: false }, app) : apply(app);
    s.live(initial);
    await cut('before App', opts);
    const count = s.calls().length;
    s.live(block(app), block(app));
    for (let i = 0; i < 2; i++) {
      assert.equal((await onceInNewProcess({ ...s.config, ...opts })).action, 'blocked');
      assert.equal(s.reports.at(-1).health.status, 'unknown');
      assert.equal(s.receipt().rolloutProgress.phase, 'applying');
      assert.equal(s.calls().length, count);
    }
    s.live(apply(app));
    await onceInNewProcess({ ...s.config, ...opts });
    assert.equal(s.receipt().digest, app.archiveDigest);
    assert.equal(s.receipt().rolloutProgress, undefined);
  });
}

test('failure of a replacement order restores the last settled set including omitted dependencies', async t => {
  const { s, old, cut, live } = await interruptedPlan(t);
  const original = read(live);
  await cut('returned App');
  const next = s.release('App', 'online', '3.0.0');
  s.live(apply(next));
  const adapter = readFileSync(s.config.adapter, 'utf8');
  writeFileSync(s.config.adapter, adapter.replace('console.log(JSON.stringify({ target, digest, installation:',
    "if (version === '3.0.0') process.exit(2);\nconsole.log(JSON.stringify({ target, digest, installation:"));
  const result = await onceInNewProcess({ ...s.config, ...auto });
  assert.equal(result.action, 'rolled_back');
  assert.deepEqual(s.calls().slice(-3).map(c => c.digest), [next.archiveDigest, old.archiveDigest, original.Engine.archiveDigest]);
  assert.equal(s.receipt().components.Engine.archiveDigest, original.Engine.archiveDigest);
  assert.equal(s.receipt().failedTargetDigest, next.archiveDigest);
});

test('withdrawal uses the same local archive that passed the restore check', async t => {
  const { s, app, old, cut } = await interruptedPlan(t);
  s.live(apply(app));
  await cut('before App');
  const filename = old.archiveDigest + '.tar.gz';
  const prior = join(s.config.archiveCacheDir, filename);
  copyFileSync(prior, join(s.config.localAirgapDir, filename));
  rmSync(prior);
  s.live(block(app));
  const next = await onceInNewProcess({ ...s.config, ...auto });
  assert.equal(next.action, 'rolled_back');
  assert.deepEqual(s.calls().map(c => c.digest), [old.archiveDigest]);
  assert.equal(s.receipt().failedTargetDigest, undefined);
});

test('settings alone do not certify an unfinished binary when automatic rollback is off', async t => {
  const { s, app, cut } = await interruptedPlan(t);
  s.live(apply(app));
  await cut('before App');
  s.live({ ...apply(app), action: 'apply_config', entityId: 'web', configOverrides: { replicas: 2 } });
  const configDir = join(s.config.archiveCacheDir, 'cfg');
  const next = await onceInNewProcess({ ...s.config, configDir, rollbackOnFailure: false });
  assert.equal(next.action, 'applied_config');
  assert.deepEqual(read(join(configDir, 'web', 'config.json')), { replicas: 2 });
  assert.equal(s.receipt().rolloutProgress.phase, 'applying');
  assert.equal(s.reports.at(-1).health.status, 'unknown');
  assert.equal(s.reports.at(-1).health.checks._rolloutInProgress.action, 'apply');
  assert.deepEqual(s.calls(), []);
});

test('a block interrupted during withdrawal finishes offline without a new failure', async t => {
  const { s, old, app, cut, live } = await interruptedPlan(t);
  const original = read(live);
  await cut('before App');
  s.live(block(app));
  await cut('undo Engine', auto);
  assert.deepEqual(s.receipt().rolloutProgress.withdrawn, block(app));
  assert.equal(s.receipt().failedTargetDigest, undefined);
  s.disconnect();
  await onceInNewProcess({ ...s.config, offlineReconcile: false, localAirgapDir: null, desiredStateCacheFile: null });
  assert.deepEqual(s.calls().slice(-2).map(c => c.digest), [old.archiveDigest, original.Engine.archiveDigest]);
  assert.equal(s.receipt().failedTargetDigest, undefined);
  assert.equal(s.receipt().rolloutProgress, undefined);
});

test('an unfinished repair counts as drift even at the installed digest', async t => {
  const { s, old, cut } = await interruptedPlan(t);
  s.installed(old.archiveDigest, { health: { status: 'unhealthy' }, blockedReason: 'health_probe_failed: test' });
  s.cache(apply(old));
  await cut('before App');
  assert.equal((await onceInNewProcess(s.config)).action, 'offline_applied');
  assert.equal((await onceInNewProcess(s.config)).action, 'offline_noop');
  assert.deepEqual(s.calls().map(c => c.digest), [old.archiveDigest]);
});


async function stopOnce(t, s, ready, env) {
  const child = spawn(process.execPath, [cli, '--once', '--config', configFile(s, { shutdownGraceMs: 100 })],
    { stdio: 'ignore', env });
  t.after(() => { if (child.exitCode === null && !child.signalCode) child.kill('SIGKILL'); });
  const exited = once(child, 'exit');
  const until = Date.now() + 8000;
  while (!existsSync(ready) && Date.now() < until) await delay(20);
  assert.ok(existsSync(ready), 'adapter did not reach the stop point');
  child.kill('SIGINT');
  assert.equal((await exited)[0], 1);
}

test('shutdown leaves a service holding the pipes alone after a successful adapter exit', async t => {
  const s = await site(t);
  const flag = join(s.config.archiveCacheDir, 'service');
  const script = `const fs = require('node:fs'), file = process.argv[1], end = Date.now() + 10000;
    const timer = setInterval(() => {
      if (process.ppid !== Number(process.argv[2])) fs.writeFileSync(file + '.orphan', 'ready');
      if (Date.now() > end) clearInterval(timer);
      if (fs.existsSync(file + '.check')) { fs.writeFileSync(file, 'alive'); clearInterval(timer); }
    }, 20)`;
  const adapter = readFileSync(s.config.adapter, 'utf8');
  writeFileSync(s.config.adapter, adapter.replace('const sha =', `
require('node:child_process').spawn(process.execPath, ['-e', ${JSON.stringify(script)},
  ${JSON.stringify(flag)}, String(process.pid)], { stdio: 'inherit' }).unref();
const sha =`));
  s.cache(apply(s.release()));
  await stopOnce(t, s, flag + '.orphan');
  writeFileSync(flag + '.check', 'check');
  const until = Date.now() + 2000;
  while (!existsSync(flag) && Date.now() < until) await delay(20);
  assert.ok(existsSync(flag));
});

for (const how of ['shutdown', 'adapter timeout']) {
  test(`the VM wrapper releases its directory lock without flock on ${how}`, async t => {
    const s = await site(t);
    const dir = s.config.archiveCacheDir;
    const bin = join(dir, 'bin');
    mkdirSync(bin);
    for (const tool of ['bash', 'basename', 'dirname', 'cat', 'install', 'mkdir', 'rmdir', 'uname', 'sleep']) {
      const path = ['/bin', '/usr/bin'].map(root => join(root, tool)).find(existsSync);
      symlinkSync(path, join(bin, tool));
    }
    writeFileSync(join(dir, 'deployment-target'), s.config.installationId);
    const stub = join(bin, 'stub');
    writeFileSync(stub, `#!/bin/bash
if [[ ! -e "$MDN_BASE_DIR/ready" ]]; then
  echo ready > "$MDN_BASE_DIR/ready"
  sleep 12
fi
echo "{\\"target\\":\\"$3\\",\\"digest\\":\\"$4\\",\\"installation\\":{\\"digest\\":\\"$4\\"}}"
`, { mode: 0o755 });
    const env = { PATH: bin, MDN_ETC_DIR: dir, MDN_BASE_DIR: join(dir, 'base'), MDN_STATE_DIR: join(dir, 'state'),
      MDN_NODE_BIN: stub, MDN_FOUNDRY_ROLLOUT: '1' };
    s.config.adapter = join(dirname(cli), 'adapters/vm/mdn-rollout');
    const app = s.release();
    s.live(apply(app));
    const flag = join(env.MDN_BASE_DIR, 'ready');
    if (how === 'shutdown') await stopOnce(t, s, flag, env);
    else {
      const args = [cli, '--once', '--config', configFile(s, { adapterTimeoutMs: 1500 })];
      await assert.rejects(promisify(execFile)(process.execPath, args, { env, timeout: 8000 }), /Command timed out/);
    }
    assert.ok(existsSync(flag));
    assert.equal(existsSync(join(env.MDN_BASE_DIR, '.rollout-lock.d')), false);
    s.live({ ...apply(app), resumeGeneration: 1 });
    const { stdout } = await promisify(execFile)(process.execPath,
      [cli, '--once', '--config', configFile(s, { adapterTimeoutMs: 3000 })], { env, timeout: 8000 });
    assert.equal(JSON.parse(stdout).action, 'applied');
  });
}
