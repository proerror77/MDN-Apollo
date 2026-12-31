import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { canonicalJson, verifyFleetReportSignature } from '../fleet-report.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { loadSpokeRuntimeConfig, reconcileOnce } from '../spoke.mjs';

const keyPair = () => generateKeyPairSync('ed25519', {
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
const publisher = keyPair();
const installationId = 'offline-site';
const oldDigest = 'a'.repeat(64);
const read = file => JSON.parse(readFileSync(file, 'utf8'));
const write = (file, value) => writeFileSync(file, JSON.stringify(value));
const outside = { daysOfWeek: [1], startHour: 1, durationMinutes: 60 };

async function site(t) {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-offline-'));
  const requests = [];
  const reply = { status: 503, body: 'offline' };
  const server = createServer((req, res) => {
    requests.push(req.url);
    req.resume();
    res.writeHead(reply.status).end(reply.body);
  });
  t.after(() => {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const config = {
    installationId, customer: 'acme', solution: 'App', stage: 'production',
    hubUrl: `http://127.0.0.1:${server.address().port}`,
    privateKeyPem: keyPair().privateKey, publisherPublicKeys: { ci: publisher.publicKey },
    requirePublisherSignature: true, offlineReconcile: true,
    receiptFile: join(dir, 'receipt.json'), desiredStateCacheFile: join(dir, 'desired.json'),
    archiveCacheDir: join(dir, 'cache'), localAirgapDir: join(dir, 'local'),
    adapter: join(dir, 'adapter.cjs'), now: () => new Date('2026-01-04T01:30:00Z'),
  };
  mkdirSync(config.archiveCacheDir);
  mkdirSync(config.localAirgapDir);
  const log = join(dir, 'calls');
  writeFileSync(config.adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const [, , op, target, digest, archive] = process.argv;
const { MDN_PRODUCT_NAME: product, MDN_PRODUCT_VERSION: version, MDN_ROLLBACK: rollback } = process.env;
const sha = require('node:crypto').createHash('sha256').update(fs.readFileSync(archive)).digest('hex');
if (op !== 'apply' || sha !== digest) process.exit(2);
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify({ product, digest, rollback }) + '\\n');
console.log(JSON.stringify({ target, digest, installation: { solution: product, solutionVersion: version, digest } }));
`, { mode: 0o755 });
  const calls = () => existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n').map(JSON.parse) : [];
  const installed = (digest, extra = {}) => write(config.receiptFile, {
    solution: 'App', solutionVersion: '1.0.0', digest, health: { status: 'healthy' }, ...extra,
  });
  installed(oldDigest);
  function release(product = 'App', mode = 'online', version = '1.0.0', directory = config.archiveCacheDir) {
    const bytes = Buffer.from(`${product} ${version} ${mode}`);
    const archiveDigest = createHash('sha256').update(bytes).digest('hex');
    const kind = product === 'App' ? 'solution' : 'engine';
    const releaseSignature = signReleaseAttestation({
      solution: product, solutionVersion: version, archiveDigest, kind, channel: 'release',
      migration: { mode, reversible: true },
    }, publisher.privateKey, 'ci');
    writeFileSync(join(directory, `${archiveDigest}.tar.gz`), bytes);
    return { product, kind, toVersion: version, archiveDigest, migrationMode: mode, releaseSignature,
      artifactPath: `/spoke/v1/artifacts/${archiveDigest}` };
  }
  function bundle(expectedPreviousDigest) {
    const { archiveDigest, releaseSignature } = release('App', 'online', '0.9.0', dir);
    const manifest = {
      format: 'mdn-apollo-airgap-v1', installationId, solution: 'App', solutionVersion: '0.9.0',
      archiveDigest, expectedPreviousDigest, migrationMode: 'online',
    };
    const value = sign(null, Buffer.from(canonicalJson(manifest)), publisher.privateKey).toString('base64');
    write(join(config.localAirgapDir, 'bundle-manifest.json'), {
      ...manifest, signature: { algorithm: 'ed25519', keyId: 'ci', value },
    });
    write(join(config.localAirgapDir, 'release-signature.json'), releaseSignature);
    writeFileSync(join(config.localAirgapDir, 'archive.tar.gz'), readFileSync(join(dir, `${archiveDigest}.tar.gz`)));
    return archiveDigest;
  }
  const cache = (directive, extra = {}) => write(config.desiredStateCacheFile, {
    format: 'mdn-apollo-spoke-desired-cache-v1', installationId, directive, ...extra,
  });
  async function tick(overrides = {}) {
    requests.length = 0;
    try {
      return await reconcileOnce({ ...config, ...overrides });
    } finally {
      if (reply.status !== 200) assert.deepEqual(requests, ['/spoke/v1/heartbeat']);
    }
  }
  return { config, installed, release, bundle, reply, cache, tick, calls, receipt: () => read(config.receiptFile) };
}

const apply = step => ({ action: 'apply', solution: step.product, solutionVersion: step.toVersion, ...step });
const recall = digest => ({
  action: 'recalled', reason: 'release_recalled', quarantine: true, archiveDigest: digest, recalledDigest: digest,
});
const noKeys = { publisherPublicKeys: null, requirePublisherSignature: false };

test('live recall replaces a signed cached apply and survives a failed heartbeat', async t => {
  const s = await site(t);
  const step = s.release();
  s.installed(step.archiveDigest);
  s.cache(apply(step));
  s.reply.status = 200;
  s.reply.body = JSON.stringify({ directive: recall(step.archiveDigest) });
  assert.equal((await s.tick()).action, 'recalled');
  const quarantine = s.receipt();
  assert.match(quarantine.blockedReason, /^recalled_quarantined:/);
  s.reply.status = 503;
  const result = await s.tick();
  assert.equal(read(s.config.desiredStateCacheFile).directive.action, 'recalled');
  assert.equal(result.action, 'offline_deferred');
  assert.deepEqual(s.receipt(), quarantine);
  assert.deepEqual(s.calls(), []);
});

test('a cached recall without publisher keys cannot trigger self-healing', async t => {
  const s = await site(t);
  const { archiveDigest } = s.release();
  s.installed(archiveDigest, { blockedReason: 'recalled_quarantined: recalled', health: { status: 'unhealthy' } });
  s.cache(recall(archiveDigest));
  const before = s.receipt();
  assert.equal((await s.tick(noKeys)).action, 'offline_deferred');
  assert.deepEqual(s.receipt(), before);
  assert.deepEqual(s.calls(), []);
});

test('the running migration still blocks a signed reversible fallback after loss of the Hub', async t => {
  const s = await site(t);
  const directive = { ...apply(s.release()), action: 'rollback', reversible: false };
  s.reply.status = 200;
  s.reply.body = JSON.stringify({ directive });
  assert.equal((await s.tick()).reason, 'irreversible_migration_blocked');
  s.reply.status = 503;
  const result = await s.tick();
  assert.equal(result.reason, 'irreversible_migration_blocked');
  assert.equal(result.action, 'offline_blocked');
  assert.match(s.receipt().blockedReason, /^irreversible_migration_blocked:/);
  assert.deepEqual(s.calls(), []);
});

test('a permitted cached rollback invokes the adapter in rollback mode', async t => {
  const s = await site(t);
  const step = s.release();
  s.cache({ ...apply(step), action: 'rollback', reversible: true });
  assert.equal((await s.tick()).action, 'offline_applied');
  assert.deepEqual(s.calls(), [{ product: 'App', digest: step.archiveDigest, rollback: 'true' }]);
});

function plan(engine, app) {
  return { action: 'apply_plan', solution: 'App', solutionVersion: app.toVersion, archiveDigest: app.archiveDigest,
    steps: [{ order: 1, ...engine }, { order: 2, ...app }] };
}

for (const scenario of ['App current', 'both stale', 'no keys']) {
  test(`cached plan converges Engine and App in order with ${scenario}`, async t => {
    const s = await site(t);
    const engine = s.release('Engine');
    const app = s.release();
    const current = scenario === 'App current' ? app.archiveDigest : oldDigest;
    s.installed(current, { components: {
      Engine: { kind: 'engine', version: '0.9.0', archiveDigest: oldDigest },
      App: { kind: 'solution', version: '1.0.0', archiveDigest: current },
    } });
    s.cache(plan(engine, app));
    const options = scenario === 'no keys' ? noKeys : {};
    assert.equal((await s.tick(options)).action, 'offline_applied');
    assert.equal(s.receipt().components.Engine.archiveDigest, engine.archiveDigest);
    assert.equal(s.receipt().components.App.archiveDigest, app.archiveDigest);
    assert.equal((await s.tick(options)).action, 'offline_noop');
    assert.deepEqual(s.calls().map(c => c.product), ['Engine', 'App']);
  });
}

for (const defect of ['signature', 'bytes', 'missing archive', 'maintenance window', 'suppression']) {
  test(`a second step blocked by its ${defect} prevents the first offline apply`, async t => {
    const s = await site(t);
    const app = s.release('App', defect === 'maintenance window' ? 'maintenance' : 'online');
    const archive = join(s.config.archiveCacheDir, `${app.archiveDigest}.tar.gz`);
    if (defect === 'signature') app.releaseSignature.signature.value = 'invalid';
    if (defect === 'bytes') writeFileSync(archive, 'different');
    if (defect === 'missing archive') rmSync(archive);
    s.cache(plan(s.release('Engine'), app));
    if (defect === 'signature') await assert.rejects(s.tick(), /publisher signature invalid/);
    if (defect === 'bytes') await assert.rejects(s.tick(), /SHA-256 mismatch/);
    if (defect === 'missing archive') assert.equal((await s.tick()).reason, 'cached_archive_unavailable');
    if (defect === 'maintenance window') assert.equal((await s.tick({ maintenanceWindow: outside })).action, 'offline_deferred');
    if (defect === 'suppression') {
      assert.equal((await s.tick({ suppressionWindows: [{ active: true, scope: 'product:App' }] })).action, 'offline_deferred');
    }
    assert.deepEqual(s.calls(), []);
  });
}

for (const [status, body] of [[403, 'forbidden'], [403, ''], [403, '{"error":"forbidden"}'], [429, 'slow down'], [200, 'broken']]) {
  test(`HTTP ${status} with body ${JSON.stringify(body)} never authorizes offline work`, async t => {
    const s = await site(t);
    s.cache(apply(s.release()));
    Object.assign(s.reply, { status, body });
    await assert.rejects(s.tick(), status === 200 ? SyntaxError : { statusCode: status });
    assert.deepEqual(s.calls(), []);
  });
}

test('a plain text 503 permits a cached rollout with an archive stored by digest in the local directory', async t => {
  const s = await site(t);
  const step = s.release('App', 'online', '1.0.0', s.config.localAirgapDir);
  s.cache(apply(step));
  assert.equal((await s.tick()).action, 'offline_applied');
  assert.deepEqual(s.calls(), [{ product: 'App', digest: step.archiveDigest }]);
});

test('an empty maintenance day set in a cache never opens a maintenance window', async t => {
  const s = await site(t);
  s.cache(apply(s.release('App', 'maintenance')), { maintenanceWindow: { ...outside, daysOfWeek: [] } });
  assert.equal((await s.tick()).action, 'offline_deferred');
  assert.deepEqual(s.calls(), []);
});

for (const freeze of [
  { active: true, scope: 'installation:other' }, { active: true, endAt: '2021-01-01T00:00:00Z' },
  { active: true, end: '2021-01-01T00:00:00Z' }, { active: true, startAt: '2027-01-01T00:00:00Z' },
  { active: true, start: '2027-01-01T00:00:00Z' },
]) {
  test(`an unrelated or inactive freeze allows maintenance work (${JSON.stringify(freeze)})`, async t => {
    const s = await site(t);
    s.cache(apply(s.release('App', 'maintenance')));
    const result = await s.tick({ maintenanceWindow: { ...outside, daysOfWeek: [0] }, suppressionWindows: [freeze] });
    assert.equal(result.action, 'offline_applied');
    assert.equal(s.calls().length, 1);
  });
}

test('startup identifies the invalid local window and uses the Hub schedule limits', async t => {
  const s = await site(t);
  const file = join(s.config.archiveCacheDir, 'spoke.json');
  for (const [settings, field] of [
    [{ maintenanceWindow: { ...outside, daysOfWeek: [] } }, /maintenanceWindow.*daysOfWeek/],
    [{ maintenanceWindow: { ...outside, durationMinutes: 1441 } }, /maintenanceWindow.*durationMinutes/],
    [{ suppressionWindows: [outside, { ...outside, startHour: 24 }] }, /suppressionWindows\[1\].*startHour/],
    [{ suppressionWindows: [{ startsAt: '2026-01-03', endsAt: '2026-01-01' }] }, /suppressionWindows\[0\].*endsAt/],
    [{ suppressionWindows: {} }, /suppressionWindows/],
  ]) {
    write(file, { ...s.config, ...settings });
    assert.throws(() => loadSpokeRuntimeConfig({ config: file }, {}), field);
  }
  write(file, { ...s.config, suppressionWindows: [{ scope: 'installation:other', active: true }, { endAt: '2021-01-01' }] });
  assert.doesNotThrow(() => loadSpokeRuntimeConfig({ config: file }, {}));
  write(file, s.config);
  assert.throws(() => loadSpokeRuntimeConfig({ config: file }, { APOLLO_MAINTENANCE_WINDOW: '{' }), /MAINTENANCE_WINDOW|maintenanceWindow/);
});

test('the current cached Hub target takes priority over a matching signed older bundle', async t => {
  const s = await site(t);
  const step = s.release();
  s.installed(step.archiveDigest);
  s.cache(apply(step));
  s.bundle(step.archiveDigest);
  assert.equal((await s.tick()).action, 'offline_noop');
  assert.deepEqual(s.calls(), []);
  assert.equal(s.receipt().digest, step.archiveDigest);
});

test('without a cached target the offline tick checks the signed bundle predecessor before applying it', async t => {
  const s = await site(t);
  s.bundle('b'.repeat(64));
  const blocked = await s.tick();
  assert.equal(blocked.action, 'offline_blocked');
  assert.match(blocked.reason, /^expected_previous_digest_mismatch/);
  assert.deepEqual(s.calls(), []);
  const digest = s.bundle(oldDigest);
  const result = await s.tick();
  assert.equal(result.action, 'offline_applied');
  assert.equal(result.source, 'local_airgap_bundle');
  assert.equal(s.receipt().digest, digest);
  assert.deepEqual(s.calls(), [{ product: 'App', digest }]);
});

test('a plan with a bridge version compares the final target of each product on the next tick', async t => {
  const s = await site(t);
  const bridge = s.release('App', 'online', '0.9.0');
  const app = s.release();
  s.cache(plan(bridge, app));
  assert.equal((await s.tick()).action, 'offline_applied');
  assert.equal(s.receipt().components.App.archiveDigest, app.archiveDigest);
  assert.equal((await s.tick()).action, 'offline_noop');
  assert.deepEqual(s.calls().map(c => c.digest), [bridge.archiveDigest, app.archiveDigest]);
});

test('an offline adapter failure stays local and the cached resume marker cannot clear its circuit breaker', async t => {
  const s = await site(t);
  const step = s.release();
  s.cache({ ...apply(step), resumeGeneration: 4, clearedFailedTargetDigest: step.archiveDigest });
  writeFileSync(s.config.adapter, '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  const failed = await s.tick();
  assert.equal(failed.action, 'offline_failed');
  assert.equal(s.receipt().failedTargetDigest, step.archiveDigest);
  assert.equal((await s.tick()).reason, 'circuit_breaker_failed_target_digest');
});

test('a cached binary rollout heals local config and keeps missing secrets degraded without a Hub request', async t => {
  const s = await site(t);
  const step = s.release();
  const configOverrides = { replicas: 2 };
  const secretDigests = { token: 'd'.repeat(64) };
  const configDigest = createHash('sha256').update(canonicalJson(configOverrides)).digest('hex');
  const configDir = join(s.config.archiveCacheDir, 'config');
  const entity = { entityId: 'App', product: 'App', configOverrides, configDigest, secretDigests, migrationMode: 'online' };
  s.cache({ ...apply(step), ...entity, secretRefs: [{ name: 'token' }] }, { entities: { App: entity } });
  const result = await s.tick({ configDir });
  assert.equal(result.action, 'offline_applied');
  assert.deepEqual(result.healedEntities, ['App']);
  assert.deepEqual(read(join(configDir, 'App', 'config.json')), configOverrides);
  assert.equal(s.receipt().configDigest, configDigest);
  assert.equal(s.receipt().entities.App.status, 'secret_drift');
  assert.equal(s.receipt().health.status, 'degraded');
  assert.equal(s.receipt().blockedReason, 'offline_secret_drift_requires_hub');
  assert.equal((await s.tick({ configDir })).action, 'offline_blocked');
  assert.equal(s.calls().length, 1);
});

test('startup rejects the same invalid freeze scope as the Hub', async t => {
  const s = await site(t);
  const file = join(s.config.archiveCacheDir, 'spoke.json');
  write(file, { ...s.config, suppressionWindows: [{ active: true, scope: 'channel:other' }] });
  assert.throws(() => loadSpokeRuntimeConfig({ config: file }, {}), /suppressionWindows\[0\].*channel/i);
});

for (const policy of ['product freeze', 'maintenance window']) {
  test(`an allowed binary rollout defers a different entity under its own ${policy}`, async t => {
    const s = await site(t);
    const configDir = join(s.config.archiveCacheDir, 'configs');
    const otherFile = join(configDir, 'Other', 'config.json');
    mkdirSync(join(configDir, 'Other'), { recursive: true });
    write(otherFile, { keep: true });
    s.cache(apply(s.release()), { entities: {
      App: { product: 'App', configOverrides: { replicas: 2 } },
      Other: { product: 'Other', configOverrides: { replicas: 3 },
        migrationMode: policy === 'maintenance window' ? 'maintenance' : 'online' },
    } });
    const result = await s.tick({
      configDir, maintenanceWindow: outside,
      suppressionWindows: policy === 'product freeze' ? [{ active: true, scope: 'product:Other' }] : [],
    });
    assert.equal(result.action, 'offline_applied');
    assert.deepEqual(s.calls().map(c => c.product), ['App']);
    assert.deepEqual(read(otherFile), { keep: true });
    assert.deepEqual(read(join(configDir, 'App', 'config.json')), { replicas: 2 });
    assert.deepEqual(result.healedEntities, ['App']);
    assert.deepEqual(result.deferredEntities, ['Other']);
    assert.deepEqual(s.receipt().health.checks.offlineConfigReconcile.deferredEntities, ['Other']);
    assert.equal(s.receipt().entities.Other, undefined);
  });
}

for (const kind of ['overlay', 'function', 'agent-pack']) {
  for (const probeFails of [false, true]) {
    test(`offline OCI ${kind} with no live readback leaves provenance unset on ${probeFails ? 'probe failure' : 'success'}`, async t => {
      const s = await site(t);
      const archiveDigest = 'b'.repeat(64);
      const ociImage = `demo/pack@sha256:${archiveDigest}`;
      const evolve_provenance = {
        candidate_digest: archiveDigest, proposal_id: 'proposal', eval_run_id: 'evaluation', delivery_mode: 'artifact_backed',
      };
      const releaseSignature = signReleaseAttestation({
        solution: 'Pack', solutionVersion: '2.0.0', kind, archiveDigest, ociImage, evolve_provenance,
        migration: { mode: 'online', reversible: true },
      }, publisher.privateKey, 'ci');
      s.cache({ action: 'apply', solution: 'App', solutionVersion: '1.0.0', product: 'Pack', productVersion: '2.0.0',
        kind, archiveDigest, ociImage, evolve_provenance, releaseSignature, migrationMode: 'online' });
      writeFileSync(s.config.adapter, `#!/usr/bin/env node
const [, , , target, digest] = process.argv;
if (process.env.MDN_OCI_IMAGE !== ${JSON.stringify(ociImage)} || process.env.MDN_EVOLVE_CANDIDATE_DIGEST !== digest) process.exit(2);
console.log(JSON.stringify({ target, digest, installation: {} }));
`, { mode: 0o755 });
      const healthProbes = probeFails ? { commands: [{ command: process.execPath, args: ['-e', 'process.exit(1)'] }] } : undefined;
      const result = await s.tick({ healthProbes });
      assert.equal(result.action, probeFails ? 'offline_failed' : 'offline_applied');
      const receipt = s.receipt();
      assert.equal(receipt.overlayDigest, archiveDigest);
      assert.equal(receipt.components.Pack.archiveDigest, archiveDigest);
      assert.deepEqual(read(s.config.desiredStateCacheFile).directive.evolve_provenance, evolve_provenance);
      s.reply.status = 200;
      s.reply.body = JSON.stringify({ directive: { action: 'noop' } });
      const { report } = await s.tick();
      const key = createPublicKey(s.config.privateKeyPem).export({ type: 'spki', format: 'pem' });
      assert.equal(verifyFleetReportSignature(report, key), true);
      for (const actual of [receipt, receipt.components.Pack, report.actual, report.actual.components.Pack]) {
        for (const field of ['active_candidate_digest', 'active_proposal_id', 'active_eval_run_id', 'evolve_provenance']) {
          assert.equal(actual[field], undefined, field);
        }
      }
    });
  }
}

for (const name of ['APOLLO_MAINTENANCE_WINDOW', 'APOLLO_SUPPRESSION_WINDOWS']) {
  test(`blank ${name} is unset at startup`, async t => {
    const s = await site(t);
    const file = join(s.config.archiveCacheDir, 'spoke.json');
    write(file, s.config);
    const defaults = loadSpokeRuntimeConfig({ config: file }, {});
    for (const value of ['', '  ']) {
      assert.deepEqual(loadSpokeRuntimeConfig({ config: file }, { [name]: value }), defaults);
    }
  });
}

test('a release signature does not determine the installation channel for an offline freeze', async t => {
  const s = await site(t);
  const step = s.release();
  assert.equal(step.releaseSignature.channel, 'release');
  s.cache(apply(step));
  const freeze = { active: true, scope: 'channel:dev' };
  assert.equal((await s.tick({ suppressionWindows: [freeze] })).action, 'offline_deferred');
  assert.deepEqual(s.calls(), []);
  assert.equal((await s.tick({ suppressionWindows: [{ ...freeze, end: '2021-01-01' }] })).action, 'offline_applied');
});

for (const action of ['noop', 'blocked']) {
  test(`a cached ${action} with a Hub digest prevents a competing bundle install`, async t => {
    const s = await site(t);
    s.cache({ action, reason: action === 'noop' ? 'in_sync' : 'frozen', archiveDigest: oldDigest }, { lastDirectiveAction: action });
    s.bundle(oldDigest);
    const result = await s.tick();
    assert.equal(result.source, 'desired_cache');
    assert.deepEqual(s.calls(), []);
    assert.equal(s.receipt().digest, oldDigest);
  });
}
