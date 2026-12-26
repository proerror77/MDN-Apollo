import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import test from 'node:test';
import { admitNode, deployBundle, parseNvidiaInventory, probeNode, signBundle } from '../private-inference.mjs';

const sha = x => createHash('sha256').update(x).digest('hex');
const policy = {
  arch: process.arch, orgId: 'test-org', appId: 'test-app', accelerator: 'cpu',
  minMemoryBytes: 1024, minDiskBytes: 1024, maxLatencyMs: 100, minThroughput: 1,
};

function setup(t) {
  const temp = mkdtempSync(join(tmpdir(), 'apollo-inference-'));
  t.after(() => rmSync(temp, { recursive: true }));
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const root = join(temp, 'node');
  const enginePath = join(temp, 'model-host');
  writeFileSync(enginePath, 'fixture-engine');
  const make = (version, patch = {}) => {
    const directory = join(temp, version);
    mkdirSync(directory);
    const put = (file, value) => {
      const bytes = JSON.stringify(value);
      writeFileSync(join(directory, file), bytes);
      return sha(bytes);
    };
    const baseDigest = put('base.json', { weights: [[0]] });
    const adapters = ['alpha', 'beta'].map(task => ({
      task, file: task + '.json', baseDigest, authorizationId: 'auth',
      digest: put(task + '.json', { task, baseDigest, labels: [version], a: [[1]], b: [[1]] }),
      datasetDigest: sha('data'), evaluationDigest: sha('eval'),
    }));
    put('manifest.json', {
      version: 1, orgId: policy.orgId, appId: policy.appId, quantization: 'f32', baseDigest, adapters,
      tokenizerDigest: put('tokenizer.json', { tokens: ['word'] }), engineDigest: sha('fixture-engine'), ...patch,
    });
    return { root, directory, enginePath, requirements: policy, publicKey, signature: signBundle(directory, privateKey), verify: read };
  };
  return { root, make, privateKey };
}

function read({ directory, enginePath }) {
  const raw = readFileSync(join(directory, 'manifest.json'));
  const data = JSON.parse(raw);
  assert.equal(sha(readFileSync(enginePath)), data.engineDigest);
  return {
    releaseDigest: sha(raw), baseDigest: sha(readFileSync(join(directory, 'base.json'))),
    adapterDigests: data.adapters.map(a => sha(readFileSync(join(directory, a.file)))),
    latencyMs: 2, throughput: 50,
  };
}

test('admission checks the actual node and fails closed for stale, incompatible or insufficient inventory', () => {
  const node = probeNode();
  assert.equal(admitNode(node, policy).accelerator, 'cpu');
  for (const changes of [
    { arch: 'wrong' }, { observedAt: Date.now() - 60000 }, { observedAt: Date.now() + 60000 },
    { memoryBytes: 1023 }, { diskBytes: 0 }, { transport: 'remote' },
  ]) assert.throws(() => admitNode({ ...node, ...changes }, policy));
});

test('GB10 and Apple unified memory counted once, discrete memory stays per device, drivers pinned', () => {
  const devices = parseNvidiaInventory('NVIDIA GB10, 580.1, N/A\nGPU, 580.2, 8\nGPU, 580.2, 8\nunknown, 580.1, N/A', 8192);
  assert.equal(devices.length, 3);
  devices.push({ accelerator: 'apple', unified: true, driver: '25.1', memoryBytes: 8192 });
  const node = { arch: process.arch, transport: 'local-process', observedAt: Date.now(), memoryBytes: 8192, diskBytes: 65536, devices };
  for (const [accelerator, driver] of [['nvidia', '580.1'], ['apple', '25.1']]) {
    const req = { ...policy, accelerator, driver, minMemoryBytes: 8192 };
    assert.ok(admitNode(node, req).unified);
    assert.throws(() => admitNode(node, { ...req, minMemoryBytes: 8193 }));
    assert.throws(() => admitNode(node, { ...req, driver: '1.0' }));
  }
  assert.throws(() => admitNode(node, { ...policy, accelerator: 'nvidia', driver: '580.2', minMemoryBytes: 9 * 1024 ** 2 }));
});

test('bad trust anchor, tenant, manifest, traversal, symlinks and modified engine or payload cannot activate', async t => {
  const { make, root, privateKey } = setup(t);
  const config = make('first');
  await assert.rejects(deployBundle({ ...config, publicKey: generateKeyPairSync('ed25519').publicKey }), /signature/);
  await assert.rejects(deployBundle(make('other', { orgId: 'other' })), /scope/);
  const path = join(config.directory, 'manifest.json');
  const parsed = JSON.parse(readFileSync(path));
  writeFileSync(path, JSON.stringify(parsed, null, 2));
  await assert.rejects(deployBundle(config), /signature/);
  parsed.adapters[0].file = '../outside.json';
  writeFileSync(path, JSON.stringify(parsed));
  assert.throws(() => signBundle(config.directory, privateKey), /adapter/);
  const other = make('changed');
  writeFileSync(join(other.directory, 'alpha.json'), 'different');
  await assert.rejects(deployBundle(other), /file digest/);
  const symlink = make('link');
  const base = join(symlink.directory, 'base.json');
  rmSync(base);
  symlinkSync(join(other.directory, 'base.json'), base);
  await assert.rejects(deployBundle(symlink), /regular/);
  const bad = make('bad-engine');
  writeFileSync(bad.enginePath, 'bad');
  await assert.rejects(deployBundle(bad), /engine digest/);
  assert.equal(existsSync(join(root, 'active')), false);
});

test('probe reads copied engine and files, actual pointer rollback restores previously verified release', async t => {
  const { make, root } = setup(t);
  const input = make('a');
  const prior = await deployBundle(input);
  assert.equal(prior.status, 'active');
  assert.notEqual(prior.directory, input.directory);
  const active = join(root, 'active');
  const prev = readlinkSync(active);
  assert.equal(prev, basename(dirname(prior.directory)));
  rmSync(input.directory, { recursive: true });
  const calls = [];
  const result = await deployBundle({ ...make('b'), verify(slot) {
    calls.push(slot.phase);
    const report = read(slot);
    if (slot.phase === 'active') {
      assert.notEqual(readlinkSync(active), prev);
      report.latencyMs = 101;
    }
    return report;
  } });
  assert.deepEqual(calls, ['warmup', 'active', 'rollback']);
  assert.equal(result.status, 'rolled_back');
  assert.match(result.reason, /performance/);
  assert.equal(readlinkSync(active), prev);
  assert.equal(result.releaseDigest, prior.releaseDigest);
  assert.equal(result.report.releaseDigest, prior.releaseDigest);
  const upgraded = await deployBundle(make('c'));
  assert.notEqual(upgraded.releaseDigest, prior.releaseDigest);
  assert.equal(upgraded.status, 'active');
});

test('missing readback, partial adapter coverage, service failure and unhealthy throughput fail closed', async t => {
  const { make, root } = setup(t);
  const config = make('a');
  for (const patch of [{ adapterDigests: [] }, { baseDigest: sha('wrong') }, { throughput: 0.5 }, { latencyMs: NaN }]) {
    await assert.rejects(deployBundle({ ...config, verify: slot => ({ ...read(slot), ...patch }) }), /performance|mismatch/);
  }
  await assert.rejects(deployBundle({ ...config, verify(slot) {
    if (slot.phase === 'active') throw new Error('worker lost');
    return read(slot);
  } }), /worker lost/);
  assert.equal(existsSync(join(root, 'active')), false);
  const prior = await deployBundle(config);
  await assert.rejects(deployBundle({ ...make('b'), verify: () => null }), /rollback incomplete/);
  rmSync(prior.enginePath);
  writeFileSync(prior.enginePath, 'modified', { mode: 0o700, flag: 'w' });
  await assert.rejects(deployBundle(make('c')), /engine digest/);
});

test('concurrent deploys cannot race the active pointer', async t => {
  const { make } = setup(t);
  const contender = make('b');
  await deployBundle({ ...make('a'), async verify(slot) {
    await assert.rejects(deployBundle(contender), /EEXIST/);
    return read(slot);
  } });
});

test('a stalled probe aborts and never exposes the first slot', async t => {
  const { make, root } = setup(t);
  let signal;
  await assert.rejects(deployBundle({
    ...make('slow'), requirements: { ...policy, probeTimeoutMs: 25 },
    verify(slot) { signal = slot.signal; return new Promise(() => {}); },
  }), /timed out/);
  assert.ok(signal.aborted);
  assert.equal(existsSync(join(root, 'active')), false);
});

test('a synchronous probe cannot return a valid readback after blocking past the deadline', async t => {
  const { make, root } = setup(t);
  let signal;
  await assert.rejects(deployBundle({
    ...make('blocking'), requirements: { ...policy, probeTimeoutMs: 25 },
    verify(slot) {
      signal = slot.signal;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
      return read(slot);
    },
  }), /timed out/);
  assert.ok(signal.aborted);
  assert.equal(existsSync(join(root, 'active')), false);
});

test('a probe that resolves on abort cannot outrun timeout rejection', async t => {
  const { make, root } = setup(t);
  let resolvedOnAbort = false;
  await assert.rejects(deployBundle({
    ...make('resolve-on-abort'), requirements: { ...policy, probeTimeoutMs: 25 },
    verify(slot) {
      const report = read(slot);
      return new Promise(resolve => slot.signal.addEventListener('abort', () => {
        resolvedOnAbort = true;
        resolve(report);
      }, { once: true }));
    },
  }), /timed out/);
  assert.ok(resolvedOnAbort);
  assert.equal(existsSync(join(root, 'active')), false);
});
