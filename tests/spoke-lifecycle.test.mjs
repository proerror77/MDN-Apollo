import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { loadSpokeRuntimeConfig } from '../spoke.mjs';
import { apply, cli, failOnDigest, oldDigest, onceInNewProcess, plan, read, site, write } from './spoke-fixture.mjs';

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
    const child = spawn(process.execPath, [cli, mode, '--config', configFile(s, { shutdownGraceMs: 100 })], { stdio: 'ignore' });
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
