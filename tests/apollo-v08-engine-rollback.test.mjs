import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { test } from 'node:test';
import { runFoundryEngineRollout } from '../adapters/foundry/mdn-foundry-rollout.mjs';

const old = 'a'.repeat(64);
const next = 'b'.repeat(64);

async function fixture(t, fault) {
  const dir = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), 'apollo-engine-rollback-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const baseDir = join(dir, 'engine');
  const current = join(baseDir, 'current');
  const configPath = join(dir, 'target.json');
  const receipt = join(dir, 'installation.json');
  const release = digest => join(baseDir, 'releases', digest);
  const files = ['a.env', 'b.env', 'c.env'].map(name => join(dir, name));
  const original = '# keep\r\nMDN_FOUNDRY_ENGINE_DIR=' + release(old) + '\r\n';
  for (const digest of [old, next]) {
    fs.mkdirSync(release(digest), { recursive: true });
    fs.writeFileSync(join(release(digest), 'manifest.json'), JSON.stringify({ version: '1', engineCoreDigest: digest }));
  }
  if (fault !== 'first') {
    fs.symlinkSync(release(old), current);
    fs.writeFileSync(receipt, JSON.stringify({ digest: old }));
    // The third file must become absent again after rollback.
    for (const file of files.slice(0, 2)) fs.writeFileSync(file, original, { mode: 0o640 });
  }

  const probes = [];
  const server = createServer((req, res) => {
    const digest = fs.existsSync(current) ? basename(fs.realpathSync(current)) : null;
    probes.push([req.url, digest]);
    res.setHeader('content-type', 'application/json');
    const wrongVersion = fault === 'stale' && digest === old && req.url === '/health/0';
    res.end(JSON.stringify({ status: 'ok', engineCoreDigest: wrongVersion ? next : digest }));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.closeAllConnections(); server.close(); });
  fs.writeFileSync(configPath, JSON.stringify({
    baseDir, stateDir: dir, serviceManager: 'none', healthTimeoutMs: 400, healthPollIntervalMs: 25,
    instances: files.map((envFile, i) => ({
      name: 'instance-' + i, envFile, healthUrl: 'http://127.0.0.1:' + server.address().port + '/health/' + i,
    })),
  }));

  // Fail the actual atomic file operation, leaving the rest of the rollout intact.
  const { renameSync, rmSync } = fs;
  let injected = false;
  fs.renameSync = (src, dst) => {
    if (!injected && (fault === 'partial' ? dst === files[1] : fault !== 'cleanup' && dst === receipt)) {
      injected = true;
      throw new Error('injected commit failure');
    }
    if (injected && dst === files[0] && fault === 'restore') throw new Error('injected restore failure');
    renameSync(src, dst);
    if (injected && dst === files[0] && fault === 'drift') fs.writeFileSync(dst, 'unexpected data');
  };
  fs.rmSync = (file, options) => {
    if (fault === 'cleanup' && file.startsWith(files[0] + '.apollo-bak.')) {
      injected = true;
      throw new Error('injected cleanup failure');
    }
    return rmSync(file, options);
  };
  syncBuiltinESMExports();
  let result, err;
  try {
    result = await runFoundryEngineRollout({ op: 'apply', configPath, target: 'fixture', digest: next, env: {} });
  } catch (error) {
    err = error;
  } finally {
    Object.assign(fs, { renameSync, rmSync });
    syncBuiltinESMExports();
  }
  assert.ok(injected, err?.message);
  const state = JSON.parse(fs.readFileSync(receipt, 'utf8'));
  const backups = fs.readdirSync(dir).filter(file => file.includes('.apollo-bak.'));
  return { current, release, files, state, dir, err, result, backups, original, probes };
}

for (const fault of ['partial', 'receipt']) {
  test('Foundry restores every engine pointer after ' + fault + ' failure', async t => {
    const { current, release, files, state, err, backups, original, probes } = await fixture(t, fault);
    assert.equal(err.rolledBack, true);
    assert.equal(fs.realpathSync(current), release(old));
    for (const file of files.slice(0, 2)) {
      assert.equal(fs.readFileSync(file, 'utf8'), original);
      assert.equal(fs.statSync(file).mode & 0o777, 0o640);
    }
    assert.equal(fs.existsSync(files[2]), false);
    assert.deepEqual(state, { digest: old });
    assert.equal(backups.length, 0);
    assert.equal(probes.filter(([, digest]) => digest === old).length, 3);
  });
}

for (const fault of ['restore', 'drift']) {
  test('Foundry continues independent restores and preserves failed backup after ' + fault, async t => {
    const { current, release, files, dir, state, err, backups, original, probes } = await fixture(t, fault);
    assert.equal(err.rolledBack, false);
    assert.equal(fs.realpathSync(current), release(old));
    assert.equal(fs.readFileSync(files[1], 'utf8'), original);
    assert.equal(fs.existsSync(files[2]), false);
    assert.equal(state.health.status, 'unhealthy');
    assert.equal(state.digest, old);
    assert.equal(fs.readFileSync(join(dir, backups.find(file => file.startsWith('a.env.'))), 'utf8'), original);
    assert.ok(probes.some(([url, digest]) => url === '/health/1' && digest === old));
  });
}

test('Foundry rejects an old pointer with a still-new runtime and checks later instances', async t => {
  const { current, release, state, err, probes } = await fixture(t, 'stale');
  assert.equal(fs.realpathSync(current), release(old));
  assert.equal(err.rolledBack, false);
  assert.ok(err.rollbackError.message.includes(`mismatch: expected ${old}, got ${next}`));
  assert.equal(state.health.status, 'unhealthy');
  assert.ok(probes.some(([url, digest]) => url === '/health/2' && digest === old));
});

test('Foundry never reports a first install as a rollback to a previous engine', async t => {
  const { current, files, err, state } = await fixture(t, 'first');
  assert.equal(err.rolledBack, false);
  assert.equal(state.health.status, 'unhealthy');
  assert.equal(fs.existsSync(current), false);
  assert.ok(files.every(file => !fs.existsSync(file)));
});

test('Foundry backup cleanup cannot undo a committed receipt', async t => {
  const { current, release, state, result, files, backups } = await fixture(t, 'cleanup');
  assert.equal(state.digest, next);
  assert.equal(result.digest, next);
  assert.equal(fs.realpathSync(current), release(next));
  assert.ok(files.every(file => fs.readFileSync(file, 'utf8').includes(release(next))));
  assert.equal(backups.length, 1);
});
