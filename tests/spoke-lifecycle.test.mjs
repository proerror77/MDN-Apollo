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
import { apply, cli, failOnDigest, oldDigest, onceInNewProcess, plan, publisher, read, reportingHub, site, write } from './spoke-fixture.mjs';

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
  if (receipt.blockedReason === 'rollback_in_progress' && receipt.digest === old) stage = 'rollback';
  else if (receipt.digest === digest) {
    stage = receipt.blockedReason ? 'App' : receipt.health.status === 'unknown' ? 'applied' : 'verified';
  } else if (receipt.components?.Engine?.archiveDigest === engine) stage = 'Engine';
  if (point === 'returned ' + stage || point === 'returned ' + receipt.components?.Engine?.archiveDigest) stop();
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
    if (next === 'new target') {
      s.live(apply(replacement));
      assert.equal((await s.tick(config)).action, 'applied');
      assert.equal(read(live).App.archiveDigest, replacement.archiveDigest);
    }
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

test('a failed retry restores the versions confirmed before this order', async t => {
  const { s, app, engine, old, cut, live, directive } = await interruptedPlan(t);
  await cut('before App');
  failApply(s, app);
  s.live(directive);
  assert.equal((await s.tick(auto)).action, 'rolled_back');
  assert.deepEqual(s.calls().slice(1).map(c => c.digest), [engine, app, old, engine].map(r => r.archiveDigest));
  assert.equal(read(live).Engine.archiveDigest, engine.archiveDigest);
  assert.equal(s.receipt().failedTargetDigest, app.archiveDigest);
  assert.match(s.reports.at(-1).blockedReason, /^auto_rolled_back:/);
});

for (const point of ['before Engine', 'returned Engine', 'saved Engine', 'before App']) {
  for (const action of ['blocked', 'noop', 'recalled']) {
    const result = action === 'noop' ? 'in_sync restores only an open step' : `${action} waits`;
    test(`after ${point}, ${result}`, async t => {
      const { s, old, engine, app, cut, live } = await interruptedPlan(t);
      const prior = read(live).Engine.archiveDigest;
      await cut(point);
      const decision = action === 'noop' ? { ...noop, archiveDigest: old.archiveDigest }
        : action === 'recalled' ? recall(app) : block(app);
      const open = point !== 'saved Engine';
      const restore = open && action === 'noop';
      const count = s.calls().length;
      s.live(decision);
      await s.tick(auto);
      const back = point === 'before App' ? old.archiveDigest : prior;
      assert.deepEqual(s.calls().slice(count).map(c => [c.digest, c.rollback]), restore ? [[back, 'true']] : []);
      const report = s.reports.at(-1);
      assert.equal(report.actual.archiveDigest, old.archiveDigest);
      assert.equal(read(live).Engine.archiveDigest, point === 'before Engine' || (point === 'returned Engine' && restore)
        ? prior : engine.archiveDigest);
      assert.equal(Boolean(s.receipt().rolloutProgress), open && !restore);
      assert.equal(s.receipt().failedTargetDigest, undefined);
      assert.deepEqual(report.health.checks?.withdrawn, restore ? decision : undefined);
      if (!restore) assert.equal(report.health.status, 'unknown');
      if (!open) assert.equal(s.receipt().blockedReason, null);
    });
  }
}

test('a noop before the Hub has checked releases waits, including a cached in_sync', async t => {
  const { s, app, cut } = await interruptedPlan(t);
  s.live(apply(app));
  await cut('returned App');
  const progress = s.receipt().rolloutProgress;
  s.live({ action: 'noop', reason: 'prepared_resume_permitted' });
  await s.tick(auto);
  s.cache(noop);
  s.disconnect();
  await s.tick(auto);
  assert.deepEqual(s.calls().map(c => c.digest), [app.archiveDigest]);
  assert.deepEqual(s.receipt().rolloutProgress, progress);
});

test('a cut after Engine waits offline when the last answer closed the window', async t => {
  const { s, app, engine, cut } = await interruptedPlan(t);
  await cut('before App');
  s.cache(block(app));
  const next = await onceInNewProcess(s.config);
  assert.equal(next.action, 'offline_deferred');
  assert.equal(next.reason, 'interrupted_rollout');
  assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest]);
  assert.equal(s.receipt().rolloutProgress.phase, 'applying');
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

async function failDirectorySync(t, verifying) {
  const { s, app, engine, directive, live } = await interruptedPlan(t);
  const preload = instrument(`
let renamed = false;
fs.renameSync = (from, to) => {
  if (to === ${JSON.stringify(s.config.receiptFile)}) {
    if (renamed) throw new Error('receipt volume read-only');
    const r = JSON.parse(fs.readFileSync(from));
    renamed = r.components?.Engine?.version === '2.0.0' &&
      (${verifying} ? r.rolloutProgress?.phase === 'verifying' : !r.rolloutProgress);
  }
  return renameSync(from, to);
};
fs.fsyncSync = fd => {
  if (renamed && fs.fstatSync(fd).isDirectory()) throw new Error('directory sync failed');
  return fsyncSync(fd);
};`);
  s.live(directive);
  const extra = { ...auto, ...(verifying && { healthProbes: failOnDigest(s, app.archiveDigest) }) };
  const error = await runOnce(s, { preload, extra }).catch(err => err);
  assert.deepEqual(s.calls().map(c => c.digest), verifying ? [engine.archiveDigest, app.archiveDigest] : [engine.archiveDigest]);
  assert.match(error.message, verifying ? /health_probe_failed/ : /Cannot checkpoint rollout progress/);
  assert.equal(s.receipt().rolloutProgress?.phase, verifying ? 'verifying' : undefined);
  assert.equal(s.receipt().components.Engine.archiveDigest, read(live).Engine.archiveDigest);
  assert.equal(s.receipt().digest, read(live).App.archiveDigest);
  assert.equal(s.reports.at(-1).health.checks.rollback.steps.at(-1).status, 'receipt_not_saved');
}

test('a directory sync error after confirming Engine cannot authorize a reversal', async t => {
  await failDirectorySync(t, false);
});

test('a directory sync error after publishing verifying cannot authorize a reversal on probe failure', async t => {
  await failDirectorySync(t, true);
});

test('a refused first undo save is retried before either confirmed product changes', async t => {
  const { s, app, old, directive, live } = await interruptedPlan(t);
  const prior = read(live).Engine.archiveDigest;
  const preload = instrument(`
import cp from 'node:child_process';
const file = ${JSON.stringify(s.config.receiptFile)};
let refused = false;
fs.renameSync = (from, to) => {
  if (!refused && to === file && JSON.parse(fs.readFileSync(from)).rolloutProgress?.phase === 'rollingBack') {
    refused = true;
    throw new Error('first undo write refused');
  }
  return renameSync(from, to);
};
const { spawn } = cp;
cp.spawn = (cmd, args, opts) => {
  if (opts.env?.MDN_ROLLBACK === 'true') {
    const progress = JSON.parse(fs.readFileSync(file)).rolloutProgress;
    if (!refused || !progress?.undo?.some(step => step.priorArchiveDigest === args[2] && !step.reverted))
      throw new Error('reversed before saving undo');
  }
  return spawn(cmd, args, opts);
};`);
  s.live(directive);
  await runOnce(s, { preload, extra: { ...auto, healthProbes: failOnDigest(s, app.archiveDigest) } });
  assert.deepEqual(s.calls().filter(c => c.rollback).map(c => c.digest), [old.archiveDigest, prior]);
  assert.equal(s.receipt().rolloutProgress, undefined);
});

for (const stage of ['first marker', 'second marker', 'retry marker', 'completed step', 'rollback', 'probe failure']) {
  test(`a receipt write error at ${stage} permits changes only to products already open on disk`, async t => {
    const { s, old, engine, app, directive, live, cut } = await interruptedPlan(t);
    const probe = stage === 'probe failure';
    if (stage === 'retry marker') await cut('before App');
    const before = s.receipt();
    s.live(directive);
    if (stage === 'rollback') failApply(s, app);
    const preload = instrument(`
const stage = ${JSON.stringify(stage)};
let readOnly = false;
fs.renameSync = (from, to) => {
  if (to !== ${JSON.stringify(s.config.receiptFile)}) return renameSync(from, to);
  const receipt = JSON.parse(fs.readFileSync(from));
  const phase = receipt.rolloutProgress?.phase;
  const marker = receipt.components?.Engine?.version === '2.0.0' ? 'second marker' : 'first marker';
  if (phase === 'applying' && stage === marker || stage === 'completed step' && phase === 'verifying' ||
      stage === 'rollback' && phase === 'rollingBack') readOnly = true;
  if (readOnly || (stage === 'retry marker' && phase === 'applying') || (stage === 'probe failure' && phase === 'rollingBack'))
    throw new Error('receipt volume read-only');
  return renameSync(from, to);
};`);
    const run = runOnce(s, { preload, extra: { ...auto, ...(probe && { healthProbes: failOnDigest(s, app.archiveDigest) }) } });
    if (stage.endsWith('marker') || probe) {
      await assert.rejects(run, probe ? /health_probe_failed/ : /Cannot checkpoint rollout progress/);
      assert.match(s.reports.at(-1).blockedReason, /^spoke_apply_failed:/);
      if (stage === 'retry marker') assert.deepEqual(s.receipt().rolloutProgress, before.rolloutProgress);
    } else {
      assert.equal(JSON.parse((await run).stdout).action, stage === 'rollback' ? 'partial_rollback' : 'applied_plan');
    }
    const report = s.reports.at(-1);
    if (stage === 'rollback' || probe) {
      assert.equal(report.health.checks.rollback.steps.at(-1).status, 'receipt_not_saved');
      if (!probe) assert.equal(s.receipt().rolloutProgress.open.at(-1).product, 'App');
    }
    if (stage === 'completed step' || probe) {
      if (!probe) assert.equal(report.health.status, 'healthy');
      s.live(probe ? block(app) : { ...noop, archiveDigest: app.archiveDigest });
      await onceInNewProcess(s.config);
      if (probe) assert.equal(s.reports.at(-1).health.status, 'unhealthy');
    }
    const expected = stage === 'first marker' ? [] : stage.endsWith('marker') ? [engine]
      : stage === 'rollback' ? [engine, app, old] : [engine, app];
    assert.deepEqual(s.calls().map(c => c.digest), expected.map(r => r.archiveDigest));
    assert.equal(report.actual.components.Engine.archiveDigest, read(live).Engine.archiveDigest);
    assert.equal(report.actual.archiveDigest, read(live).App.archiveDigest);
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

for (const scope of [{ entityId: 'worker', product: 'Worker', effectiveConfigDigest: 'c'.repeat(64) },
  { entityId: 'app-b', product: 'App' }, { entityId: 'app-a', product: 'App' }, {}]) {
  test(`a block for ${scope.entityId ?? 'the site'} waits at the open App digest`, async t => {
    const { s, app, cut } = await interruptedPlan(t);
    s.cache({ ...apply(app), entityId: 'app-a' });
    await cut('before App');
    s.live({ ...block(app), ...scope });
    await s.tick(auto);
    assert.deepEqual(s.calls(), []);
    assert.equal(s.reports.at(-1).health.status, 'unknown');
    assert.equal(s.receipt().rolloutProgress.phase, 'applying');
  });
}

test('a rollback fills sparse package fields from the restored App', async t => {
  const { s, app, engine, old } = await interruptedPlan(t);
  const pack = { ...s.release('Pack', 'online', '2.0.0'), reversible: false };
  writeFileSync(s.config.adapter, readFileSync(s.config.adapter, 'utf8').replace('installation: { solution: product, solutionVersion: version,',
    `installation: {
      ...(product === 'App' && {
        overlayConfigDigest: digest, appliedComponents: [{ product: 'Pack', version }],
      }), solution: product, solutionVersion: version,`));
  s.live({ ...plan(engine, app), steps: [pack, app, engine].map((step, i) => ({ ...step, order: i + 1 })) });
  failApply(s, engine);
  await s.tick(auto);
  const receipt = s.receipt();
  assert.equal(receipt.digest, old.archiveDigest);
  assert.equal(receipt.overlayDigest, pack.archiveDigest);
  assert.equal(receipt.overlayConfigDigest, old.archiveDigest);
  assert.deepEqual(receipt.appliedComponents, [{ product: 'Pack', version: old.toVersion }]);
  assert.equal(s.reports.at(-1).actual.overlayConfigDigest, old.archiveDigest);
});

const auto = { rollbackOnFailure: true };
const noop = { action: 'noop', reason: 'in_sync' };
const block = step => ({ action: 'blocked', archiveDigest: step.archiveDigest, reason: 'window closed' });
const recall = step => ({ action: 'recalled', archiveDigest: step.archiveDigest, reason: 'withdrawn' });
const engineOnly = step => ({ ...apply(step), solution: 'App', solutionVersion: '1.0.0', productVersion: step.toVersion });
function failApply(s, step) {
  writeFileSync(s.config.adapter, readFileSync(s.config.adapter, 'utf8') +
    `\nif (digest === '${step.archiveDigest}' && rollback !== 'true') process.exit(3);`);
}
const back = (step, recalled, reversible = true) => ({
  ...apply(step), action: 'rollback', reversible, recalledDigest: recalled.archiveDigest, reason: 'release_recalled',
});

test('a site-wide restore waits when Engine entities have different prior versions', async t => {
  const { s, engine, cut } = await interruptedPlan(t);
  s.live({ ...engineOnly(engine), entityId: 'ea', reversible: false });
  await s.tick(auto);
  const bridge = s.release('Engine', 'online', '1.5.0');
  s.live({ ...engineOnly(bridge), entityId: 'eb' });
  await s.tick(auto);
  const next = s.release('Engine', 'online', '3.0.0');
  s.live(engineOnly(next));
  await cut('before Engine');
  s.live(noop);
  await s.tick(auto);
  assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest, bridge.archiveDigest]);
  const { entities, rolloutProgress } = s.receipt();
  assert.deepEqual([entities.ea.archiveDigest, entities.eb.archiveDigest], [engine.archiveDigest, bridge.archiveDigest]);
  assert.equal(rolloutProgress.open[0].product, 'Engine');
  assert.equal(s.reports.at(-1).health.status, 'unknown');
  s.live(engineOnly(next));
  await s.tick(auto);
  assert.equal(s.receipt().rolloutProgress, undefined);
  assert.deepEqual(Object.values(s.receipt().entities).map(e => e.archiveDigest), [next.archiveDigest, next.archiveDigest]);
});

test('a recalled prior Engine stays untouched through no desired release and an App recall', async t => {
  const { s, app, engine, cut, live, old } = await interruptedPlan(t);
  const prior = read(live).Engine.archiveDigest;
  await cut('returned Engine');
  for (const answer of [recall({ archiveDigest: prior }), { action: 'noop', reason: 'no_desired_archive_digest' }, recall(app)]) {
    s.live(answer);
    await s.tick(auto);
    assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest]);
    assert.equal(s.receipt().rolloutProgress.open[0].product, 'Engine');
  }
  s.live({ ...noop, archiveDigest: old.archiveDigest });
  await s.tick(auto);
  assert.equal(s.calls().at(-1).digest, prior);
  assert.equal(s.calls().at(-1).rollback, 'true');
  assert.equal(s.receipt().rolloutProgress, undefined);
});

function recallDuringApply(s, live, step) {
  writeFileSync(s.config.adapter, readFileSync(s.config.adapter, 'utf8') + '\nif (!rollback) setTimeout(() => {}, 350);');
  const deliver = s.reply.handle;
  s.reply.handle = (req, res) => {
    if (req.url.endsWith('/heartbeat') && read(live)[step.product].archiveDigest === step.archiveDigest)
      return res.end(JSON.stringify({ directive: recall(step) }));
    return deliver(req, res);
  };
}

test('a recall during apply keeps its rollback reason after a cut during undo', async t => {
  const { s, app, old, cut, live } = await interruptedPlan(t);
  s.live(apply(app));
  recallDuringApply(s, live, app);
  await cut('before rollback', { ...auto, heartbeatKeepaliveMs: 50 });
  assert.equal(s.receipt().rolloutProgress.withdrawn.action, 'recalled');
  rmSync(join(s.config.archiveCacheDir, old.archiveDigest + '.tar.gz'));
  s.live(block(app));
  await s.tick(auto);
  assert.match(s.receipt().blockedReason, /^partial_rollback:/);
  assert.equal(s.reports.at(-1).blockedReason, s.receipt().blockedReason);
});

test('recalling a running Engine order leaves an open App unknown even with passing probes', async t => {
  const { s, app, engine, cut, live } = await interruptedPlan(t);
  const prior = read(live).Engine.archiveDigest;
  s.live(apply(app));
  await cut('returned App');
  s.live(engineOnly(engine));
  recallDuringApply(s, live, engine);
  await s.tick({ ...auto, heartbeatKeepaliveMs: 50, healthProbes: failOnDigest(s, 'never') });
  assert.deepEqual(s.calls().filter(c => c.rollback).map(c => c.digest), [prior]);
  assert.equal(s.receipt().rolloutProgress.open[0].product, 'App');
  const last = s.reports.at(-1);
  assert.equal(last.health.checks.withdrawn.action, 'recalled');
  assert.deepEqual([s.receipt().health.status, last.health.status], ['unknown', 'unknown']);
  s.live(block(app));
  const { report } = await s.tick(auto);
  assert.equal(report.blockedReason, null);
  assert.deepEqual(Object.keys(report.health.checks), ['_rolloutInProgress']);
});

test('retrying an interrupted App after Engine 3 reverses App first on failure', async t => {
  const { s, old, app, cut, live } = await interruptedPlan(t);
  const prior = read(live).Engine.archiveDigest;
  s.live(apply(app));
  await cut('before App');
  const next = s.release('Engine', 'online', '3.0.0');
  s.live(plan(next, app));
  failApply(s, app);
  assert.equal((await s.tick(auto)).action, 'rolled_back');
  assert.deepEqual(s.calls().map(c => c.digest), [next.archiveDigest, app.archiveDigest, old.archiveDigest, prior]);
  assert.equal(s.receipt().rolloutProgress, undefined);
});

test('a failed probe after restoring App 1 does not turn a recall into a failed rollout', async t => {
  const { s, old, app, cut } = await interruptedPlan(t);
  const failed = s.release('App', 'online', '0.9.0');
  failApply(s, failed);
  s.live(apply(failed));
  assert.equal((await s.tick(auto)).action, 'rolled_back');
  s.live(apply(app));
  await cut('returned App');
  const count = s.calls().length;
  const hub = await reportingHub(t, s, app);
  const opts = { ...auto, healthProbes: failOnDigest(s, old.archiveDigest) };
  s.live(recall(app));
  await s.tick(opts);
  const waiting = await hub.ingest(s.reports.at(-1));
  assert.deepEqual([waiting.failedTargetDigest, waiting.paused], [null, false]);
  assert.equal(s.calls().length, count);
  await hub.desire(old);
  s.live({ ...noop, archiveDigest: old.archiveDigest });
  await s.tick(opts);
  const report = s.reports.at(-1);
  const status = await hub.ingest(report);
  assert.deepEqual([status.failedTargetDigest, status.paused], [null, false]);
  assert.match(report.blockedReason, /^health_probe_failed:/);
  assert.equal(s.receipt().failedTargetDigest, failed.archiveDigest);
  assert.equal(s.receipt().rolloutProgress, undefined);
  assert.deepEqual(s.calls().slice(count).map(c => [c.digest, c.rollback]), [[old.archiveDigest, 'true']]);
});

function failAppRestore(s) {
  const adapter = readFileSync(s.config.adapter, 'utf8');
  const fail = "rollback && product === 'App'";
  writeFileSync(s.config.adapter, adapter.replace('current[product] =', `if (!(${fail})) current[product] =`) +
    `\nif (${fail}) process.exit(3);`);
  return () => writeFileSync(s.config.adapter, adapter);
}

test('a failed App restore stays open and unhealthy until resume permits another in_sync', async t => {
  const { s, old, app, cut, live } = await interruptedPlan(t);
  s.live(apply(app));
  await cut('returned App');
  const repair = failAppRestore(s);
  const hub = await reportingHub(t, s, old);
  s.live({ ...noop, archiveDigest: old.archiveDigest });
  await s.tick(auto);
  const report = s.reports.at(-1);
  const status = await hub.ingest(report);
  assert.deepEqual([status.failedTargetDigest, status.paused], [null, false]);
  assert.match(report.blockedReason, /^restore_failed: unreverted=\[App@2\.0\.0/);
  const failed = s.receipt();
  assert.equal(failed.blockedReason, report.blockedReason);
  assert.equal(failed.rolloutProgress.open[0].product, 'App');
  assert.equal(read(live).App.archiveDigest, app.archiveDigest);
  assert.deepEqual([failed.health.status, report.health.status], ['unhealthy', 'unhealthy']);
  repair();
  const wait = { action: 'noop', reason: 'unhealthy_on_desired_digest' };
  s.live(wait);
  await s.tick(auto);
  assert.equal(s.reports.at(-1).blockedReason, failed.blockedReason);
  assert.equal(s.reports.at(-1).health.status, 'unhealthy');
  const { resumeGeneration } = await hub.resume();
  s.live({ ...wait, resumeGeneration });
  await s.tick(auto);
  assert.equal(s.receipt().blockedReason, null);
  assert.equal(s.calls().length, 2);
  s.live({ ...noop, resumeGeneration });
  await s.tick(auto);
  assert.equal(s.reports.at(-2).health.status, 'unknown');
  assert.equal(s.reports.at(-2).health.checks.rollback, undefined);
  assert.equal(s.receipt().rolloutProgress, undefined);
  assert.equal(read(live).App.archiveDigest, old.archiveDigest);
  assert.deepEqual(s.calls().filter(c => c.rollback).map(c => c.digest), [old.archiveDigest, old.archiveDigest]);
});

test('a failed restore does not hold App 2 when it becomes desired again', async t => {
  const { s, app, old, cut } = await interruptedPlan(t);
  s.config.now = () => new Date();
  s.live(apply(app));
  await cut('returned App');
  const hub = await reportingHub(t, s, old);
  failAppRestore(s);
  s.live(noop);
  await s.tick(auto);
  await hub.ingest(s.reports.at(-1));
  await hub.desire(app);
  const index = s.reports.length;
  s.live(apply(app));
  assert.equal((await s.tick(auto)).action, 'applied');
  const status = await hub.ingest(s.reports[index]);
  assert.deepEqual([status.failedTargetDigest, status.paused], [null, false]);
  assert.equal(s.receipt().digest, app.archiveDigest);
  assert.equal(s.receipt().rolloutProgress, undefined);
});

test('only App remains open when restoring Engine succeeds and restoring App fails', async t => {
  const { s, app, old, cut, live } = await interruptedPlan(t);
  const prior = read(live).Engine.archiveDigest;
  s.live(apply(app));
  await cut('returned App');
  const next = s.release('Engine', 'online', '3.0.0');
  s.live(engineOnly(next));
  await cut('returned ' + next.archiveDigest);
  assert.equal(read(live).Engine.archiveDigest, next.archiveDigest);
  failAppRestore(s);
  s.live(noop);
  await s.tick(auto);
  assert.deepEqual(s.calls().filter(c => c.rollback).map(c => c.digest), [prior, old.archiveDigest]);
  assert.deepEqual(s.receipt().rolloutProgress?.open.map(e => e.product), ['App']);
  assert.equal(s.reports.at(-1).health.checks._rolloutInProgress.targetDigest, app.archiveDigest);
});

test('an irreversible App retry that fails stays open until the same order succeeds', async t => {
  const { s, app, cut } = await interruptedPlan(t);
  const order = { ...apply(app), reversible: false };
  s.live(order);
  await cut('returned App');
  const adapter = readFileSync(s.config.adapter, 'utf8');
  failApply(s, app);
  s.live(order);
  await assert.rejects(s.tick(auto));
  assert.match(s.receipt().blockedReason, /^irreversible_migration_blocked:/);
  assert.equal(s.receipt().rolloutProgress?.open[0].archiveDigest, app.archiveDigest);
  writeFileSync(s.config.adapter, adapter);
  s.live({ ...order, resumeGeneration: 1 });
  assert.equal((await s.tick(auto)).action, 'applied');
  assert.equal(s.receipt().rolloutProgress, undefined);
  assert.equal(s.receipt().digest, app.archiveDigest);
});

test('a failed irreversible replacement of an open App blocks restoration after resume', async t => {
  const { s, old, app, cut, live } = await interruptedPlan(t);
  s.live(apply(app));
  await cut('returned App');
  const next = s.release('App', 'online', '3.0.0');
  failApply(s, next);
  s.live({ ...apply(next), reversible: false });
  await assert.rejects(s.tick(auto));
  assert.match(s.receipt().blockedReason, /^irreversible_migration_blocked:/);
  s.live({ ...noop, archiveDigest: old.archiveDigest, resumeGeneration: 1 });
  await s.tick(auto);
  assert.deepEqual(s.calls().map(c => c.digest), [app.archiveDigest, next.archiveDigest]);
  assert.equal(read(live).App.archiveDigest, next.archiveDigest);
  const [open] = s.receipt().rolloutProgress.open;
  assert.equal(open.archiveDigest, next.archiveDigest);
  assert.equal(open.reversible, false);
});

test('a recalled interrupted App waits until the Hub confirms App 1 is in sync', async t => {
  const { s, app, old, cut } = await interruptedPlan(t);
  s.live(apply(app));
  await cut('returned App');
  s.live(recall(app));
  await s.tick(auto);
  assert.deepEqual(s.calls().map(c => c.digest), [app.archiveDigest]);
  assert.equal(s.receipt().rolloutProgress.open[0].product, 'App');
  s.live({ ...noop, archiveDigest: old.archiveDigest });
  await s.tick(auto);
  assert.equal(s.calls().at(-1).digest, old.archiveDigest);
  assert.equal(s.calls().at(-1).rollback, 'true');
  assert.equal(s.receipt().rolloutProgress, undefined);
});

for (const answer of ['block', 'recall', 'lift']) {
  test(`an interrupted Hub rollback waits for a retry or a lifted recall, answer=${answer}`, async t => {
    const { s, app, old, cut } = await interruptedPlan(t);
    s.installed(app.archiveDigest);
    s.cache(back(old, app));
    await cut('before App');
    s.live(answer === 'block' ? block(old) : answer === 'recall' ? recall(app) : { ...noop, archiveDigest: app.archiveDigest });
    await s.tick(auto);
    if (answer !== 'lift') {
      assert.deepEqual(s.calls(), []);
      assert.equal(s.reports.at(-1).health.checks._rolloutInProgress.action, 'rollback');
      if (answer === 'recall') assert.equal(s.reports.at(-1).health.status, 'unhealthy');
      s.live(back(old, app));
      await s.tick(auto);
    }
    assert.deepEqual(s.calls().map(c => [c.digest, c.rollback]), [[(answer === 'lift' ? app : old).archiveDigest, 'true']]);
    assert.equal(s.receipt().rolloutProgress, undefined);
  });
}

for (const outcome of ['withdrawn', 'retry fails', 'replacement fails']) {
  test(`an interrupted App bridge returns to 1.5 when ${outcome}`, async t => {
    const { s, app, cut, live } = await interruptedPlan(t);
    const bridge = s.release('App', 'online', '1.5.0');
    s.live(plan(bridge, app));
    await cut('before ' + app.archiveDigest);
    const next = outcome === 'replacement fails' ? s.release('App', 'online', '3.0.0') : app;
    s.live(outcome === 'withdrawn' ? noop : apply(next));
    await s.tick({ ...auto, healthProbes: failOnDigest(s, next.archiveDigest) });
    assert.deepEqual(s.calls().filter(c => c.rollback).map(c => c.digest), [bridge.archiveDigest]);
    assert.equal(read(live).App.archiveDigest, bridge.archiveDigest);
  });
}

for (const first of ['applied', 'irreversible applied', 'irreversible open', 'repeat', 'irreversible repeat', 'irreversible replacement']) {
  test(`a replacement plan fails after Engine 2, case=${first}`, async t => {
    const { s, old, engine, app, cut, live } = await interruptedPlan(t);
    const reversible = !['irreversible applied', 'irreversible repeat', 'irreversible open'].includes(first);
    const order = plan({ ...engine, reversible }, app);
    s.live(order, order);
    await cut(first === 'irreversible open' ? 'before Engine' : 'before App');
    if (first.endsWith('repeat')) await cut('before Engine');
    const engine3 = s.release('Engine', 'online', '3.0.0');
    const app3 = s.release('App', 'online', '3.0.0');
    const refused = first === 'irreversible open' || first === 'irreversible replacement';
    s.live(plan({ ...engine3, reversible: first !== 'irreversible replacement' }, app3));
    failApply(s, app3);
    const count = s.calls().length;
    const result = await s.tick(auto);
    const expected = refused ? [engine3, app3, old] : [engine3, app3, old, engine];
    assert.deepEqual(s.calls().slice(count).map(c => c.digest), expected.map(r => r.archiveDigest));
    assert.equal(result.action, refused ? 'partial_rollback' : 'rolled_back');
    assert.equal(read(live).Engine.archiveDigest, (refused ? engine3 : engine).archiveDigest);
    assert.equal(s.receipt().components.Engine.archiveDigest, read(live).Engine.archiveDigest);
  });
}

for (const outcome of ['offline', 'success', 'failure', 'two cuts']) {
  test(`an Engine-only order preserves an open App step, outcome=${outcome}`, async t => {
    const { s, app, old, engine, cut, live } = await interruptedPlan(t);
    const prior = read(live).Engine.archiveDigest;
    s.cache(apply(app));
    await cut('before App');
    if (outcome === 'offline') s.cache(engineOnly(engine));
    else s.live(engineOnly(engine));
    if (outcome === 'failure') failApply(s, engine);
    if (outcome === 'two cuts') {
      await cut('before Engine');
      assert.deepEqual(s.receipt().rolloutProgress.open.map(r => r.product), ['App', 'Engine']);
    } else {
      await s.tick(auto);
      assert.deepEqual(s.calls().map(c => c.digest), outcome === 'failure' ? [engine.archiveDigest, prior] : [engine.archiveDigest]);
      assert.equal(s.receipt().rolloutProgress.targetDigest, app.archiveDigest);
      if (outcome === 'offline') {
        const next = await s.tick(auto);
        assert.equal(next.action, 'offline_deferred');
        assert.equal(next.reason, 'interrupted_rollout');
      } else if (outcome === 'success') {
        assert.equal(s.reports.at(-1).health.status, 'unknown');
        assert.equal(s.reports.at(-1).health.checks._rolloutInProgress.targetDigest, app.archiveDigest);
        assert.equal(s.receipt().lastVerifiedAt ?? null, null);
      }
    }
    s.live(noop);
    await s.tick(auto);
    const reversed = outcome === 'failure' || outcome === 'two cuts' ? [prior, old.archiveDigest] : [old.archiveDigest];
    assert.deepEqual(s.calls().filter(c => c.rollback).map(c => c.digest), reversed);
    assert.equal(s.receipt().rolloutProgress, undefined);
    assert.equal(s.receipt().failedTargetDigest, outcome === 'failure' ? engine.archiveDigest : undefined);
  });
}

for (const withdraw of [false, true]) {
  test(`an older failed target stays blocked after a ${withdraw ? 'withdrawal' : 'cut'}`, async t => {
    const { s, app, old, engine, cut } = await interruptedPlan(t);
    const failed = s.release('App', 'online', '0.9.0');
    write(s.config.receiptFile, { ...s.receipt(), failedTargetDigest: failed.archiveDigest });
    s.live(plan({ ...engine, reversible: false }, app));
    await cut('before App');
    if (withdraw) {
      s.live({ ...noop, archiveDigest: old.archiveDigest });
      await s.tick(auto);
      assert.deepEqual(s.reports.at(-1).health.checks.withdrawn, { ...noop, archiveDigest: old.archiveDigest });
      assert.equal(s.receipt().rolloutProgress, undefined);
    }
    assert.equal(s.receipt().failedTargetDigest, failed.archiveDigest);
    s.live(apply(failed));
    assert.equal((await s.tick()).reason, 'circuit_breaker_failed_target_digest');
    assert.ok(!s.calls().some(c => c.digest === failed.archiveDigest));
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
    assert.equal(marker.open.at(-1).applied, false);
    assert.equal(marker.open.at(-1).priorArchiveDigest, old.archiveDigest);
    for (const key of ['directive', 'planId', 'stepId', 'completed', 'undo']) assert.equal(key in marker, false);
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
  test(`a sibling at the same digest uses its own settings and leaves the first entity open, undo=${rollbackOnFailure}`, async t => {
    const { s, engine, cut, live } = await interruptedPlan(t);
    const prior = read(live).Engine.archiveDigest;
    const order = entityId => ({ ...engineOnly(engine), entityId, configOverrides: { name: entityId } });
    const configDir = join(s.config.archiveCacheDir, 'settings');
    const opts = { configDir, rollbackOnFailure, maxCachedArchives: 2 };
    s.live(order('worker-a'));
    await cut('before Engine', opts);
    // On the second run the old archive is absent from both component snapshots.
    for (let i = 0; i < 2; i++) {
      s.live(order('worker-b'));
      await s.tick(opts);
      assert.equal(s.receipt().rolloutProgress.open[0].entityId, 'worker-a');
    }
    assert.deepEqual(read(join(configDir, 'worker-b', 'config.json')), { name: 'worker-b' });
    s.live(noop);
    await s.tick(opts);
    assert.deepEqual(s.calls().map(c => [c.entityId, c.digest]),
      [['worker-b', engine.archiveDigest], ['worker-b', engine.archiveDigest], ...(rollbackOnFailure ? [['worker-a', prior]] : [])]);
    assert.equal(Boolean(s.receipt().rolloutProgress), !rollbackOnFailure);
  });
}

for (const next of ['operator resume', 'safe rollback', 'App only']) {
  test(`an interrupted undo finishes before ${next}`, async t => {
    const { s, app, engine, cut, old, live } = await interruptedPlan(t);
    const prior = read(live).Engine.archiveDigest;
    const skipApp = next === 'App only';
    s.live(skipApp ? plan(engine, { ...app, reversible: false }) : apply(app));
    await cut('before rollback', { ...auto, healthProbes: failOnDigest(s, app.archiveDigest) });
    const replacement = s.release('App', 'online', '3.0.0');
    const order = skipApp ? apply(replacement) : next === 'operator resume'
      ? { ...apply(app), resumeGeneration: 1 } : back(replacement, app);
    s.live(order);
    await s.tick(auto);
    assert.equal(s.calls().at(-1).digest, skipApp ? prior : old.archiveDigest);
    assert.equal(s.receipt().failedTargetDigest, app.archiveDigest);
    assert.equal(s.receipt().lastResumeGeneration ?? 0, 0);
    s.live(order);
    await s.tick(auto);
    assert.equal(s.calls().at(-1).digest, order.archiveDigest);
    assert.equal(read(live).Engine.archiveDigest, prior);
    assert.equal(s.receipt().failedTargetDigest, undefined);
    assert.equal(s.receipt().rolloutProgress, undefined);
  });
}

for (const recall of [false, true]) {
  test(`a cut after the cache rename ${recall ? 'waits on both block and recall' : 'honors the new offline order'}`, async t => {
    const { s, app, cut } = await interruptedPlan(t);
    s.live(apply(app));
    await cut('before App');
    const next = s.release('App', 'online', '3.0.0');
    s.live(recall ? { action: 'recalled', archiveDigest: app.archiveDigest, reason: 'withdrawn' } : apply(next));
    await cut('cache');
    if (recall) {
      s.live(block(app));
      await s.tick(auto);
      assert.deepEqual(s.calls(), []);
      s.live({ action: 'recalled', archiveDigest: app.archiveDigest, reason: 'withdrawn' });
    }
    else s.disconnect();
    await onceInNewProcess({ ...s.config, ...auto });
    assert.deepEqual(s.calls().map(c => c.digest), recall ? [] : [next.archiveDigest]);
    if (recall) {
      assert.equal(s.reports.at(-1).health.status, 'unknown');
      assert.equal(s.receipt().rolloutProgress.open[0].archiveDigest, app.archiveDigest);
    }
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
  await s.tick(auto);
  assert.equal(s.calls().length, count);
  s.live(noop);
  await s.tick(auto);
  assert.deepEqual(s.calls().slice(count).map(c => c.digest), [old.archiveDigest]);
  assert.equal(s.reports.at(-1).health.checks.withdrawn.action, 'noop');
});

for (const stage of ['marker', 'secrets', 'read-only receipt']) {
  test(`an order that fails at its ${stage} leaves the earlier open step intact`, async t => {
    const { s, app, engine, cut } = await interruptedPlan(t);
    s.cache(apply(app));
    await cut('before App');
    const before = s.receipt().rolloutProgress;
    const order = stage === 'secrets' ? { ...engineOnly(engine), entityId: 'worker', secretRefs: [{ name: 'KEY' }] } : apply(app);
    s.live(order);
    const preload = stage === 'marker' ? refuseReceipt(s, "JSON.parse(fs.readFileSync(from)).blockedReason === 'rollout_in_progress'")
      : stage === 'secrets' ? '' : refuseReceipt(s);
    await assert.rejects(runOnce(s, { preload }), /Cannot checkpoint rollout progress|no Spoke decryption key/);
    assert.deepEqual(s.receipt().rolloutProgress, before);
    assert.equal(s.receipt().failedTargetDigest, stage === 'read-only receipt' ? undefined : order.archiveDigest);
    if (stage !== 'read-only receipt') assert.match(s.receipt().blockedReason, /^spoke_apply_failed:/);
    assert.deepEqual(s.calls(), []);
  });
}

for (const phase of ['applying', 'verifying', 'rollingBack']) {
  test(`a restart with a read-only receipt in ${phase} sends a heartbeat and starts no adapter`, async t => {
    const { s, app, cut } = await interruptedPlan(t);
    s.live(apply(app));
    const undo = phase === 'rollingBack';
    await cut(undo ? 'before rollback' : phase === 'verifying' ? 'verifying' : 'before App',
      undo ? { ...auto, healthProbes: failOnDigest(s, app.archiveDigest) } : auto);
    const reports = s.reports.length;
    const calls = s.calls();
    s.live(undo ? block(app) : noop);
    const run = runOnce(s, { extra: auto, preload: refuseReceipt(s) });
    if (phase === 'verifying') await run;
    else await assert.rejects(run, /Cannot checkpoint rollout progress/);
    assert.equal(s.reports.length, reports + 1);
    assert.deepEqual(s.calls(), calls);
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

for (const why of ['automatic rollback off', 'irreversible step', 'first install', 'missing prior archive']) {
  test(`noop waits for a fresh order with ${why}`, async t => {
    const { s, app, old, cut } = await interruptedPlan(t);
    const opts = { rollbackOnFailure: why !== 'automatic rollback off' };
    if (why === 'first install') write(s.config.receiptFile, {});
    if (why === 'missing prior archive') rmSync(join(s.config.archiveCacheDir, old.archiveDigest + '.tar.gz'));
    s.live({ ...apply(app), reversible: why !== 'irreversible step' });
    await cut('before App', opts);
    s.live(noop);
    await s.tick(opts);
    assert.equal(s.reports.at(-1).health.status, 'unknown');
    assert.equal(s.receipt().rolloutProgress.phase, 'applying');
    assert.deepEqual(s.calls(), []);
    s.live(apply(app));
    await s.tick(opts);
    assert.equal(s.receipt().digest, app.archiveDigest);
    assert.equal(s.receipt().rolloutProgress, undefined);
  });
}

test('failure of a replacement App leaves the confirmed Engine installed', async t => {
  const { s, old, cut, engine } = await interruptedPlan(t);
  await cut('returned App');
  const next = s.release('App', 'online', '3.0.0');
  s.live(apply(next));
  failApply(s, next);
  assert.equal((await s.tick(auto)).action, 'rolled_back');
  assert.deepEqual(s.calls().slice(2).map(c => c.digest), [next.archiveDigest, old.archiveDigest]);
  assert.equal(s.receipt().components.Engine.archiveDigest, engine.archiveDigest);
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
  s.live(noop);
  const next = await onceInNewProcess({ ...s.config, ...auto });
  assert.equal(next.action, 'rolled_back');
  assert.deepEqual(s.calls().map(c => c.digest), [old.archiveDigest]);
  assert.equal(s.receipt().failedTargetDigest, undefined);
});

test('settings alone do not certify an unfinished binary or trigger undo', async t => {
  const { s, app, cut } = await interruptedPlan(t);
  s.live(apply(app));
  await cut('before App');
  s.live({ ...apply(app), action: 'apply_config', entityId: 'web', configOverrides: { replicas: 2 } });
  const configDir = join(s.config.archiveCacheDir, 'cfg');
  const next = await onceInNewProcess({ ...s.config, configDir, ...auto });
  assert.equal(next.action, 'applied_config');
  assert.deepEqual(read(join(configDir, 'web', 'config.json')), { replicas: 2 });
  assert.equal(s.receipt().rolloutProgress.phase, 'applying');
  assert.equal(s.reports.at(-1).health.status, 'unknown');
  assert.equal(s.reports.at(-1).health.checks._rolloutInProgress.action, 'apply');
  assert.deepEqual(s.calls(), []);
});

test('an interrupted noop withdrawal finishes offline without a new failure', async t => {
  const { s, old, engine, cut } = await interruptedPlan(t);
  await cut('before App');
  s.live(noop);
  await cut('undo App', auto);
  assert.equal(s.receipt().rolloutProgress.withdrawn.action, 'noop');
  s.disconnect();
  await onceInNewProcess({ ...s.config, offlineReconcile: false, localAirgapDir: null, desiredStateCacheFile: null });
  assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest, old.archiveDigest]);
  assert.equal(s.receipt().failedTargetDigest, undefined);
  assert.equal(s.receipt().rolloutProgress, undefined);
});

test('a named App step closes an open product-wide step', async t => {
  const { s, app, engine, cut } = await interruptedPlan(t);
  s.cache(apply(app));
  await cut('before App');
  const next = s.release('App', 'online', '3.0.0');
  s.live(plan(engine, { ...next, entityId: 'app-a' }));
  await s.tick(auto);
  s.live(noop);
  await s.tick(auto);
  assert.equal(s.receipt().rolloutProgress, undefined);
  assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest, next.archiveDigest]);
});

test('a refused reversal stops older reversals of the same product in this order', async t => {
  const { s, old, engine, app, live } = await interruptedPlan(t);
  const bridge = s.release('Engine', 'online', '1.5.0');
  const steps = [bridge, { ...engine, reversible: false }, app].map((r, i) => ({ ...r, order: i + 1 }));
  s.live({ ...plan(engine, app), steps });
  failApply(s, app);
  const result = await s.tick(auto);
  assert.equal(result.action, 'partial_rollback');
  assert.deepEqual(s.calls().filter(c => c.rollback).map(c => c.digest), [old.archiveDigest]);
  assert.equal(read(live).Engine.archiveDigest, engine.archiveDigest);
  assert.equal(result.rollback.steps.at(-1).status, 'later_step_not_reverted');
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
