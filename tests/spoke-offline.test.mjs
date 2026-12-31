import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { canonicalJson, verifyFleetReportSignature } from '../fleet-report.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { loadSpokeRuntimeConfig, readLocalState, reconcileOnce, startSpokeDaemon } from '../spoke.mjs';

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
    if (reply.handle) return reply.handle(req, res);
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
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify({ product, digest, rollback, entityId: process.env.MDN_ENTITY_ID }) + '\\n');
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
    const kind = ['App', 'Other'].includes(product) ? 'solution' : ['Pack', 'Pack2'].includes(product) ? 'overlay' : 'engine';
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
  function live(...answers) {
    reply.status = 200;
    reply.handle = (req, res) => {
      if (req.url.startsWith('/spoke/v1/artifacts/')) {
        const file = join(config.archiveCacheDir, req.url.split('/').at(-1) + '.tar.gz');
        return existsSync(file) ? res.end(readFileSync(file)) : res.writeHead(404).end();
      }
      res.end(JSON.stringify({ directive: answers.shift() ?? { action: 'noop' } }));
    };
  }
  function disconnect() {
    reply.status = 503;
    delete reply.handle;
  }
  async function reconnect() {
    live({ action: 'noop' });
    const { report } = await tick();
    const key = createPublicKey(config.privateKeyPem).export({ type: 'spki', format: 'pem' });
    assert.equal(verifyFleetReportSignature(report, key), true);
    return report.actual;
  }
  return { config, installed, release, bundle, reply, cache, tick, calls, live, disconnect, reconnect, receipt: () => read(config.receiptFile) };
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
  assert.deepEqual(s.calls(), [{ product: 'App', entityId: 'App', digest: step.archiveDigest, rollback: 'true' }]);
});

function plan(engine, app) {
  return { action: 'apply_plan', solution: 'App', solutionVersion: app.toVersion, archiveDigest: app.archiveDigest,
    steps: [{ order: 1, ...engine }, { order: 2, ...app }] };
}

for (const online of [false, true]) {
  const cases = [[false, 'reported', '4'], [true, 'reported', '1']];
  if (online) cases.push([false, 'site', '0'], [false, 'package', '2'], [true, 'package', '3']);
  for (const [rollback, configSource, expectedConfig] of cases) {
    test(`mixed plan keeps Pack and Function readback beside App, online=${online} rollback=${rollback} config=${configSource}`, async t => {
      const s = await site(t);
      const omitPackConfig = configSource === 'site' || (rollback && configSource === 'package');
      const omitFunctionConfig = !rollback && configSource !== 'reported';
      const old = [s.release(), packageRelease(s, 'Pack', 'agent-pack', '1.0.0'), packageRelease(s, 'Fn', 'function', '1.0.0')];
      const steps = [s.release('App', 'online', '2.0.0'), packageRelease(s, 'Pack', 'agent-pack'), packageRelease(s, 'Fn', 'function')];
      const [app, pack] = steps;
      s.installed(old[0].archiveDigest, {
        agentPackDigest: old[1].archiveDigest, functionDigest: old[2].archiveDigest, overlayDigest: old[1].archiveDigest,
        overlayConfigDigest: '0'.repeat(64),
        components: Object.fromEntries(old.map(step => [step.product, {
          version: step.toVersion, archiveDigest: step.archiveDigest, kind: step.kind,
        }])),
      });
      const adapter = readFileSync(s.config.adapter, 'utf8');
      const checkpoint = join(s.config.archiveCacheDir, 'before-function.json');
      writeFileSync(s.config.adapter, adapter.replace('const sha =', `
if (product === 'Fn' && rollback !== 'true') fs.copyFileSync(${JSON.stringify(s.config.receiptFile)}, ${JSON.stringify(checkpoint)});
const sha =`).replace('installation: { solution:', `installation: {
  ...(product === 'App' && { active_candidate_digest: 'a'.repeat(64) }),
  ...(product === 'Pack' && { agentPackDigest: digest, active_candidate_digest: 'b'.repeat(64),
    overlayConfigDigest: ${omitPackConfig} ? undefined : (rollback === 'true' ? '1' : '2').repeat(64) }),
  ...(product === 'Fn' && { functionDigest: digest, active_candidate_digest: 'c'.repeat(64),
    overlayConfigDigest: ${omitFunctionConfig} ? undefined : (rollback === 'true' ? '3' : '4').repeat(64) }),
  solution:`));
      const directive = { ...plan(pack, app), steps: steps.map((step, i) => ({ ...step, order: i + 1 })) };
      if (online) s.live(directive);
      else s.cache(directive);
      const result = await s.tick({ rollbackOnFailure: true, ...(rollback && { healthProbes: failOnDigest(s, app.archiveDigest) }) });
      assert.equal(result.action, online ? (rollback ? 'rolled_back' : 'applied_plan') : (rollback ? 'offline_failed' : 'offline_applied'));
      if (rollback) assert.equal(result.rollback.fullRollback, true);
      assert.equal(read(checkpoint).agentPackDigest, pack.archiveDigest);
      const expected = rollback ? old : steps;
      const receipt = s.receipt();
      assert.equal(receipt.digest, expected[0].archiveDigest);
      assert.equal(receipt.active_candidate_digest, 'a'.repeat(64));
      assert.equal(receipt.agentPackDigest, expected[1].archiveDigest);
      assert.equal(receipt.functionDigest, expected[2].archiveDigest);
      assert.equal(receipt.overlayDigest, rollback ? old[1].archiveDigest : steps[2].archiveDigest);
      assert.equal(receipt.overlayConfigDigest, expectedConfig.repeat(64));
      const report = await s.reconnect();
      assert.equal(report.archiveDigest, receipt.digest);
      assert.equal(report.components.Pack.archiveDigest, receipt.agentPackDigest);
      assert.equal(report.components.Fn.archiveDigest, receipt.functionDigest);
      assert.equal(report.overlayConfigDigest, receipt.overlayConfigDigest);
    });
  }
}

function packageRelease(s, product, kind, version = '2.0.0') {
  const step = s.release(product, 'online', version);
  const releaseSignature = signReleaseAttestation({
    solution: product, solutionVersion: step.toVersion, kind, archiveDigest: step.archiveDigest,
    channel: 'release', migration: { mode: 'online', reversible: true },
  }, publisher.privateKey, 'ci');
  return { ...step, kind, releaseSignature };
}

for (const [product, kind, field] of [
  ['Pack', 'agent-pack', 'agentPackDigest'], ['Fn', 'function', 'functionDigest'], ['Layer', 'overlay', 'overlayDigest'],
]) {
  test(`a mixed App and ${kind} plan keeps the complete receipt in either order`, async t => {
    const receipts = [];
    const appCandidate = 'a'.repeat(64);
    const older = '0'.repeat(64);
    const configDigest = 'c'.repeat(64);
    const locations = { packsDir: '/packs/current', packsConfigMap: 'current-packs' };
    const applied = { product, kind, version: '2.0.0' };
    const unrelated = { product: 'Separate', kind: 'overlay', version: '3.0.0' };
    for (const appFirst of [true, false]) {
      const s = await site(t);
      const app = s.release('App', 'online', '2.0.0');
      const hot = packageRelease(s, product, kind);
      const main = {
        solution: 'App', digest: app.archiveDigest, solutionVersion: app.toVersion, active_candidate_digest: appCandidate,
        gitRevision: 'app-build', installDir: '/app/current', units: ['app'], images: { api: 'app:2' },
        installedSolutionViews: [{ solution: 'App', version: app.toVersion }],
        components: { [product]: { kind, version: '1.0.0', archiveDigest: older } },
        [field]: older, overlayConfigDigest: older,
        appliedComponents: [unrelated, ...(kind === 'agent-pack' ? [] : [{ product, kind, version: '1.0.0' }])],
        ...(kind === 'agent-pack' && { packsDir: '/packs/previous', packsConfigMap: 'old' }),
      };
      const addon = {
        ...main, active_candidate_digest: 'b'.repeat(64), gitRevision: 'old-build', installDir: '/app/previous',
        units: ['old'], images: { api: 'app:1' }, installedSolutionViews: [], [field]: hot.archiveDigest,
        components: { [product]: { kind, version: hot.toVersion, archiveDigest: hot.archiveDigest, gitRevision: 'package-build' } },
        ...(kind === 'agent-pack' ? locations : { appliedComponents: [{ ...unrelated, version: '1.0.0' }, applied] }),
        overlayConfigDigest: configDigest,
      };
      const adapter = readFileSync(s.config.adapter, 'utf8');
      writeFileSync(s.config.adapter, adapter.replace('installation: { solution: product, solutionVersion: version, digest }',
        `installation: product === 'App' ? ${JSON.stringify(main)} : ${JSON.stringify(addon)}`));
      const steps = appFirst ? [app, hot] : [hot, app];
      s.live({ ...plan(hot, app), steps: steps.map((step, i) => ({ ...step, order: i + 1 })) });
      assert.equal((await s.tick()).action, 'applied_plan');
      receipts.push(s.receipt());
    }
    assert.deepEqual(receipts[1], receipts[0]);
    const [receipt] = receipts;
    assert.equal(receipt.active_candidate_digest, appCandidate);
    assert.equal(receipt.gitRevision, 'app-build');
    assert.equal(receipt.installDir, '/app/current');
    assert.equal(receipt.components[product].gitRevision, 'package-build');
    assert.equal(receipt.components[product].archiveDigest, receipt.overlayDigest);
    assert.equal(receipt[field], receipt.overlayDigest);
    if (kind === 'agent-pack') {
      assert.equal(receipt.packsDir, locations.packsDir);
      assert.equal(receipt.packsConfigMap, locations.packsConfigMap);
    } else {
      assert.deepEqual(receipt.appliedComponents, [unrelated, applied]);
    }
    assert.equal(receipt.overlayConfigDigest, configDigest);
  });

  // Which live App, if any, may supply fields omitted by the package?
  for (const [order, action, source] of [
    ['App first', 'applied_plan', null],
    ['App last', 'applied_plan', 2],
    ['App first', 'partial_rollback', 1],
    ['App last', 'partial_rollback', 1],
    ['App first', 'rolled_back', 1],
    ['App last', 'rolled_back', null],
  ]) {
    test(`a sparse ${kind} readback follows the live App with ${order}, ${action}`, async t => {
      const s = await site(t);
      const rollback = action !== 'applied_plan';
      const app = s.release('App', 'online', '2.0.0');
      const hot = { ...packageRelease(s, product, kind), reversible: action !== 'partial_rollback' };
      // Observe the on-disk checkpoint after the pair, including in reverse order on rollback.
      const observer = s.release('Observer', 'online', '2.0.0');
      const old = [s.release(), s.release(product), s.release('Observer')];
      const unrelated = { product: 'Separate', version: '3.0.0' };
      const oldEntry = { product, kind, version: '1.0.0' };
      const retained = { product: 'Retained', version: '1.0.0' };
      const previous = {
        [field]: old[1].archiveDigest,
        ...(kind === 'agent-pack' && { packsDir: '/packs/before', packsConfigMap: 'before' }),
        appliedComponents: [unrelated, oldEntry],
      };
      s.installed(old[0].archiveDigest, {
        ...previous, installation: previous, appliedComponents: [retained, oldEntry],
        components: Object.fromEntries(old.map(r => [r.product, {
          kind: r.product === product ? kind : r.kind, version: r.toVersion, archiveDigest: r.archiveDigest,
        }])),
      });
      const snapshot = n => ({
        [field]: String(n).repeat(64), overlayConfigDigest: String(n).repeat(64),
        appliedComponents: [unrelated, { product, kind, version: `${n}.0.0` }],
        ...(kind === 'agent-pack' && { packsDir: `/packs/app${n}`, packsConfigMap: `app${n}` }),
      });
      const checkpoint = join(s.config.archiveCacheDir, 'after-pair.json');
      const adapter = readFileSync(s.config.adapter, 'utf8');
      writeFileSync(s.config.adapter, adapter.slice(0, adapter.indexOf('console.log')) + `
if (product === 'Observer' && (rollback === 'true') === ${rollback}) {
  fs.copyFileSync(${JSON.stringify(s.config.receiptFile)}, ${JSON.stringify(checkpoint)});
}
const app = rollback === 'true' ? ${JSON.stringify(snapshot(1))} : ${JSON.stringify(snapshot(2))};
const installation = { solution: product, solutionVersion: version, digest,
  ...(product === 'App' && { ...app, installation: app }) };
console.log(JSON.stringify({ target, digest, installation }));
`);
      const pair = order === 'App first' ? [app, hot] : [hot, app];
      const steps = rollback ? [observer, ...pair] : [...pair, observer];
      s.live({ ...plan(hot, app), steps: steps.map((r, i) => ({ ...r, order: i + 1 })) });
      const result = await s.tick(rollback ? { rollbackOnFailure: true, healthProbes: failOnDigest(s, app.archiveDigest) } : {});
      assert.equal(result.action, action, result.error);
      const expectedDigest = action === 'rolled_back' ? old[1].archiveDigest : hot.archiveDigest;
      const laterApp = source ? snapshot(source) : {};
      const key = createPublicKey(s.config.privateKeyPem).export({ type: 'spki', format: 'pem' });
      assert.equal(verifyFleetReportSignature(result.postReport, key), true);
      for (const doc of [read(checkpoint), s.receipt()]) {
        assert.equal(doc.components[product].archiveDigest, expectedDigest);
        for (const fields of [doc, doc.installation]) {
          assert.equal(fields.overlayConfigDigest, laterApp.overlayConfigDigest);
          assert.equal(fields.overlayDigest, expectedDigest);
          if (kind !== 'overlay') assert.equal(fields[field], laterApp[field]);
          assert.equal(fields.packsDir, laterApp.packsDir);
          assert.equal(fields.packsConfigMap, laterApp.packsConfigMap);
          assert.deepEqual(fields.appliedComponents, [unrelated, retained, ...(source ? [laterApp.appliedComponents[1]] : [])]);
        }
      }
      for (const actual of [result.postReport.actual, await s.reconnect()]) {
        assert.equal(actual.overlayDigest, expectedDigest);
        assert.equal(actual.overlayConfigDigest, laterApp.overlayConfigDigest);
        assert.equal(actual.components[product].archiveDigest, expectedDigest);
      }
    });
  }
}

test('two cached hot products converge using their own component digests', async t => {
  const s = await site(t);
  const steps = ['Pack', 'Pack2', 'App'].map((p, i) => ({ ...s.release(p), order: i + 1 }));
  const directive = { ...plan(steps[0], steps[2]), steps };
  s.cache(directive);
  assert.equal((await s.tick()).action, 'offline_applied');
  for (const step of steps) assert.equal(s.receipt().components[step.product].archiveDigest, step.archiveDigest);
  for (let i = 0; i < 2; i++) assert.equal((await s.tick()).action, 'offline_noop');
  assert.deepEqual(s.calls().map(c => c.product), ['Pack', 'Pack2', 'App']);
  const changed = s.receipt();
  changed.components.Pack2.archiveDigest = oldDigest;
  changed.overlayDigest = steps[1].archiveDigest;
  write(s.config.receiptFile, changed);
  s.cache({ ...apply(steps[1]), solution: 'App' });
  assert.equal((await s.tick()).action, 'offline_applied');
  assert.equal((await s.tick()).action, 'offline_noop');
  assert.deepEqual(s.calls().map(c => c.product), ['Pack', 'Pack2', 'App', 'Pack2']);
});

for (const [name, products, failure] of [
  ['engine alone', ['mdn-foundry']],
  ['engine then App', ['mdn-foundry', 'App']],
  ['engine then App with a stale version alias', ['mdn-foundry', 'App']],
  ['App then engine', ['App', 'mdn-foundry']],
  ['engine fails', ['mdn-foundry'], 'mdn-foundry'],
  ['App fails after engine', ['mdn-foundry', 'App'], 'App'],
  ['unrelated engine', ['Worker']],
  ['missing ontology', ['mdn-foundry']],
  ['probe fails without rollback', ['mdn-foundry'], 'probe'],
]) {
  test(`a secondary Foundry update uses live receipt pins when running ${name}`, async t => {
    const s = await site(t);
    const old = Object.fromEntries(['App', 'mdn-foundry', 'Worker'].map(p => [p, s.release(p)]));
    const steps = products.map(p => s.release(p, 'online', '2.0.0'));
    const app = steps.find(step => step.product === 'App');
    const engine = steps.find(step => step.product === 'mdn-foundry');
    const pin = (label, v) => createHash('sha256').update(label + v).digest('hex');
    const pins = (engineVersion, appVersion) => ({
      foundryVersion: engineVersion, engineCoreDigest: pin('core', engineVersion),
      implementationDigest: pin('impl', engineVersion), definitionDigest: pin('def', appVersion),
      ontologyRelease: pin('ontology', appVersion),
    });
    const prior = pins('1.0.0', '1.0.0');
    const managed = name !== 'missing ontology';
    s.installed(old.App.archiveDigest, {
      ...prior, release: prior.ontologyRelease, projection: prior.definitionDigest,
      foundry: { version: prior.foundryVersion, engineDigest: prior.engineCoreDigest },
      foundryEngineDigest: prior.engineCoreDigest, runtimeId: prior.implementationDigest,
      ...(managed && { domains: { App: prior, Other: prior } }),
      components: Object.fromEntries(Object.entries(old).map(([p, r]) =>
        [p, { version: r.toVersion, archiveDigest: r.archiveDigest, kind: r.kind }])),
    });
    const livePins = () => {
      const calls = s.calls();
      const version = p => calls.findLast(c => c.product === p)?.digest === old[p].archiveDigest
        || !calls.some(c => c.product === p) ? '1.0.0' : '2.0.0';
      return pins(version('mdn-foundry'), version('App'));
    };
    const health = createServer((_req, res) => {
      const live = livePins();
      if (!managed) delete live.ontologyRelease;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ status: 'ok', ...live }));
    });
    health.listen(0, '127.0.0.1');
    await once(health, 'listening');
    t.after(() => health.close());
    const url = `http://127.0.0.1:${health.address().port}`;
    const healthProbes = { foundry: [{
      name: 'App', url, preferReceiptBindings: true, expectEngineCoreDigest: prior.engineCoreDigest,
      expectImplementationDigest: prior.implementationDigest, expectFoundryVersion: prior.foundryVersion,
    }] };
    // Use the engine adapter's real readback with staged releases and no service manager.
    const baseDir = join(s.config.archiveCacheDir, 'engine');
    for (const r of [old['mdn-foundry'], engine].filter(Boolean)) {
      const dest = join(baseDir, 'releases', r.archiveDigest);
      mkdirSync(dest, { recursive: true });
      write(join(dest, 'manifest.json'), { version: r.toVersion, engineCoreDigest: pin('core', r.toVersion) });
    }
    const configPath = join(baseDir, 'target.json');
    write(configPath, {
      baseDir, stateDir: baseDir, serviceManager: 'none', healthTimeoutMs: 1000,
      instances: [{ name: 'gateway', envFile: join(baseDir, 'engine.env'), healthUrl: url }],
    });
    const adapterPath = fileURLToPath(new URL('../adapters/foundry/mdn-foundry-rollout.mjs', import.meta.url));
    const adapter = readFileSync(s.config.adapter, 'utf8');
    const checkpoint = join(baseDir, 'checkpoint.json');
    writeFileSync(s.config.adapter, adapter.slice(0, adapter.indexOf('console.log')) + `
if (product === ${JSON.stringify(failure ?? '')} && !rollback) process.exit(3);
if (product === 'mdn-foundry') {
  process.stdout.write(require('node:child_process').execFileSync(process.execPath,
    [${JSON.stringify(adapterPath)}, op, target, digest, archive, '--config', ${JSON.stringify(configPath)}]));
} else if (product === 'Worker') {
  const otherPins = ${JSON.stringify(pins('9.0.0', '9.0.0'))};
  console.log(JSON.stringify({ target, digest, installation: { ...otherPins, digest } }));
} else {
  if (!rollback) fs.copyFileSync(${JSON.stringify(s.config.receiptFile)}, ${JSON.stringify(checkpoint)});
  fetch(${JSON.stringify(url)}).then(r => r.json()).then(live => {
    const { ontologyRelease: release, definitionDigest, implementationDigest } = live;
    console.log(JSON.stringify({ target, digest, installation: { solution: product, solutionVersion: version, digest,
      // The ontology adapter can fall back to the previous installation's version.
      ...${JSON.stringify(name === 'engine then App with a stale version alias' ? { foundryVersion: prior.foundryVersion } : {})},
      release, definitionDigest, implementationDigest, projection: definitionDigest } }));
  });
}`);
    if (failure === 'probe') {
      const check = `if (require(${JSON.stringify(s.config.receiptFile)}).components['mdn-foundry'].version === '2.0.0') process.exit(1)`;
      healthProbes.commands = [{ command: process.execPath, args: ['-e', check] }];
    }
    s.live(app ? { ...plan(engine, app), steps: steps.map((r, i) => ({ ...r, order: i + 1 })) }
      : { ...apply(steps[0]), solution: 'App', productVersion: '2.0.0', solutionVersion: '1.0.0' });
    const result = s.tick({ healthProbes, rollbackOnFailure: failure !== 'probe' });
    if (failure === 'probe') await assert.rejects(result, /health_probe_failed/);
    else {
      const tick = await result;
      assert.equal(tick.action, failure ? 'rolled_back' : app ? 'applied_plan' : 'applied', tick.error);
      if (name.endsWith('stale version alias')) {
        const key = createPublicKey(s.config.privateKeyPem).export({ type: 'spki', format: 'pem' });
        assert.equal(verifyFleetReportSignature(tick.postReport, key), true);
        assert.equal(tick.postReport.actual.foundryVersion, tick.postReport.actual.components['mdn-foundry'].version);
      }
    }
    const rolledBack = failure && failure !== 'probe';
    const expected = pins(engine && !rolledBack ? '2.0.0' : '1.0.0', app && !rolledBack ? '2.0.0' : '1.0.0');
    function checkPins(receipt, expectedPins) {
      assert.equal(receipt.foundryVersion, expectedPins.foundryVersion);
      assert.equal(receipt.foundry.engineDigest, expectedPins.engineCoreDigest);
      assert.equal(receipt.runtimeId, expectedPins.implementationDigest);
      assert.equal(receipt.definitionDigest, expectedPins.definitionDigest);
      assert.equal(receipt.release, expectedPins.ontologyRelease);
      assert.equal(receipt.projection, expectedPins.definitionDigest);
      if (managed) {
        assert.deepEqual(receipt.domains.App, expectedPins);
        assert.deepEqual(receipt.domains.Other, prior);
      }
    }
    if (name.startsWith('engine then App')) checkPins(read(checkpoint), pins('2.0.0', '1.0.0'));
    const receipt = s.receipt();
    checkPins(receipt, expected);
    const active = readLocalState(s.config);
    assert.equal(active.foundryEngineDigest, expected.engineCoreDigest);
    assert.equal(active.implementationDigest, expected.implementationDigest);
    assert.equal(active.ontologyRelease, expected.ontologyRelease);
    assert.equal(active.archiveDigest, app && !rolledBack ? app.archiveDigest : old.App.archiveDigest);
    assert.equal(active.solutionVersion, app && !rolledBack ? '2.0.0' : '1.0.0');
    if (failure === 'App') assert.deepEqual(s.calls().map(c => c.digest),
      [engine.archiveDigest, app.archiveDigest, old.App.archiveDigest, old['mdn-foundry'].archiveDigest]);
    if (failure !== 'probe') {
      s.live({ action: 'noop', archiveDigest: receipt.digest });
      const report = (await s.tick({ healthProbes })).report;
      assert.equal(report.health.status, 'healthy');
      assert.equal(report.actual.archiveDigest, receipt.digest);
      assert.equal(report.actual.foundryVersion, expected.foundryVersion);
    }
  });
}

test('a legacy receipt reads the installed engine component before either Foundry version alias', async t => {
  const s = await site(t);
  s.installed(oldDigest, {
    foundryVersion: '1.0.0', foundry: { version: '1.0.0' },
    components: { 'mdn-foundry': { kind: 'engine', version: '2.0.0' } },
  });
  assert.equal(readLocalState(s.config).foundryVersion, '2.0.0');
});

for (const [failed, bare, staleAlias] of [['App'], ['mdn-foundry'], ['probe'], ['probe', true], ['probe', false, true]]) {
  const readback = staleAlias ? 'a stale version alias' : bare ? 'no installation' : 'no pins';
  test(`App rollback with ${readback} after ${failed} failure restores only its own fields`, async t => {
    const s = await site(t);
    const oldApp = s.release('App');
    const oldEngine = s.release('mdn-foundry');
    const app = s.release('App', 'online', '2.0.0');
    const engine = s.release('mdn-foundry', 'online', '2.0.0');
    const engineStays = failed === 'probe';
    const prior = {
      foundryVersion: '1.0.0', engineCoreDigest: '1'.repeat(64), implementationDigest: '2'.repeat(64),
      definitionDigest: '3'.repeat(64), ontologyRelease: 'onto-1', activeCandidateDigest: '4'.repeat(64),
    };
    const enginePins = { foundryVersion: '2.0.0', engineCoreDigest: '5'.repeat(64), implementationDigest: '6'.repeat(64) };
    const appPins = {
      implementationDigest: '7'.repeat(64), definitionDigest: '8'.repeat(64), release: 'onto-2',
      projection: 'proj-2', ontology: 'AppNext', active_candidate_digest: '9'.repeat(64),
    };
    s.installed(oldApp.archiveDigest, {
      ...prior, ontology: 'App', projection: 'proj-1', active_candidate_digest: prior.activeCandidateDigest,
      domains: { App: prior, Other: prior },
      components: {
        App: { version: '1.0.0', archiveDigest: oldApp.archiveDigest, kind: 'solution' },
        'mdn-foundry': { version: '1.0.0', archiveDigest: oldEngine.archiveDigest, kind: 'engine' },
      },
    });
    const adapter = readFileSync(s.config.adapter, 'utf8');
    writeFileSync(s.config.adapter, adapter.slice(0, adapter.indexOf('console.log')) + `
if (!rollback && product === ${JSON.stringify(failed)}) process.exit(3);
const pins = rollback ? ${JSON.stringify(staleAlias ? { foundryVersion: prior.foundryVersion } : {})}
  : product === 'App' ? ${JSON.stringify(appPins)} : ${JSON.stringify(enginePins)};
const installation = rollback && ${Boolean(bare)} ? undefined : { solution: product, solutionVersion: version, digest, ...pins };
console.log(JSON.stringify({ target, digest, installation }));
`);
    const steps = [{ ...app, order: 1 }, { ...engine, order: 2, reversible: !engineStays }];
    s.live(failed === 'App' ? apply(app) : { ...plan(engine, app), steps });
    const check = `if (require(${JSON.stringify(s.config.receiptFile)}).digest === ${JSON.stringify(app.archiveDigest)}) process.exit(1)`;
    const result = await s.tick({ rollbackOnFailure: true, healthProbes: engineStays
      ? { commands: [{ command: process.execPath, args: ['-e', check] }] } : { foundry: [] } });
    assert.equal(result.action, engineStays ? 'partial_rollback' : 'rolled_back', result.error);
    const expected = engineStays ? { ...prior, ...enginePins } : prior;
    const active = readLocalState(s.config);
    assert.equal(active.archiveDigest, oldApp.archiveDigest);
    assert.equal(active.foundryVersion, expected.foundryVersion);
    assert.equal(active.foundryEngineDigest, expected.engineCoreDigest);
    assert.equal(active.implementationDigest, expected.implementationDigest);
    assert.equal(active.definitionDigest, prior.definitionDigest);
    assert.equal(active.ontologyRelease, prior.ontologyRelease);
    assert.equal(active.projectionFingerprint, 'proj-1');
    assert.equal(active.primaryOntology, 'App');
    assert.equal(active.foundryCandidateDigest, prior.activeCandidateDigest);
    assert.deepEqual(active.domains.App, expected);
    assert.deepEqual(active.domains.Other, prior);
    assert.equal(result.postReport.actual.ontologyRelease, prior.ontologyRelease);
    assert.equal(result.postReport.actual.projectionFingerprint, 'proj-1');
    if (staleAlias) {
      const key = createPublicKey(s.config.privateKeyPem).export({ type: 'spki', format: 'pem' });
      assert.equal(verifyFleetReportSignature(result.postReport, key), true);
      for (const doc of [s.receipt(), result.postReport.actual, await s.reconnect()]) {
        assert.equal(doc.components['mdn-foundry'].version, engine.toVersion);
        assert.equal(doc.foundryVersion, doc.components['mdn-foundry'].version);
      }
    }
  });
}

test('a main adapter that omits definition and implementation clears both pins', async t => {
  const s = await site(t);
  const stale = { definitionDigest: oldDigest, implementationDigest: oldDigest };
  s.installed(oldDigest, { ...stale, domains: { App: stale } });
  s.live(apply(s.release('App', 'online', '2.0.0')));
  assert.equal((await s.tick({ healthProbes: { foundry: [] } })).action, 'applied');
  const active = readLocalState(s.config);
  assert.equal(active.definitionDigest, null);
  assert.equal(active.implementationDigest, null);
});

test('a secondary-only cached plan converges without replacing the main archive', async t => {
  const s = await site(t);
  const engine = s.release('Engine');
  const pack = s.release('Pack', 'online', '2.0.0');
  s.cache(plan(engine, pack));
  assert.equal((await s.tick()).action, 'offline_applied');
  assert.equal(s.receipt().digest, oldDigest);
  assert.equal(s.receipt().solutionVersion, '1.0.0');
  assert.equal(s.receipt().components.Engine.archiveDigest, engine.archiveDigest);
  assert.equal(s.receipt().components.Pack.archiveDigest, pack.archiveDigest);
  for (let i = 0; i < 2; i++) assert.equal((await s.tick()).action, 'offline_noop');
  assert.deepEqual(s.calls().map(c => c.product), ['Engine', 'Pack']);
});

for (const online of [true, false]) {
  test(`a secondary-only plan keeps live overlay identity when ${online ? 'online' : 'cached'}`, async t => {
    const s = await site(t);
    const pack = s.release('Pack', 'online', '2.0.0');
    const directive = plan(s.release('Engine'), pack);
    const identity = {
      active_candidate_digest: 'c'.repeat(64), active_proposal_id: 'proposal', active_eval_run_id: 'evaluation',
      evolve_provenance: { candidate_digest: 'c'.repeat(64), proposal_id: 'proposal', eval_run_id: 'evaluation', delivery_mode: 'artifact_backed' },
    };
    s.installed(oldDigest, { active_candidate_digest: oldDigest });
    const adapter = readFileSync(s.config.adapter, 'utf8');
    writeFileSync(s.config.adapter, adapter.replace('installation: { solution:',
      `installation: { ...(product === 'Pack' && ${JSON.stringify(identity)}), solution:`));
    if (online) s.live(directive);
    else s.cache(directive);
    const result = await s.tick();
    assert.equal(result.action, online ? 'applied_plan' : 'offline_applied');
    for (const doc of [s.receipt(), ...(online ? [result.postReport.actual] : []), await s.reconnect()]) {
      assert.equal(doc.digest ?? doc.archiveDigest, oldDigest);
      assert.equal(doc.solutionVersion, '1.0.0');
      assert.equal(doc.overlayDigest, pack.archiveDigest);
      for (const [key, value] of Object.entries(identity)) {
        assert.deepEqual(doc.components.Pack[key], value, key);
        assert.deepEqual(doc[key], value, key);
      }
    }
  });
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
  assert.deepEqual(s.calls(), [{ product: 'App', entityId: 'App', digest: step.archiveDigest }]);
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
  assert.deepEqual(s.calls(), [{ product: 'App', entityId: 'App', digest }]);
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
      const old = 'c'.repeat(64);
      s.installed(oldDigest, {
        overlayDigest: old, active_candidate_digest: old,
        components: { Pack: { kind, archiveDigest: old, active_candidate_digest: old } },
      });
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
      const reported = await s.reconnect();
      for (const actual of [receipt, receipt.components.Pack, reported, reported.components.Pack]) {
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

const cli = fileURLToPath(new URL('../spoke.mjs', import.meta.url));
async function onceInNewProcess(config) {
  const path = join(config.archiveCacheDir, 'spoke.json');
  write(path, config);
  try {
    const { stdout } = await promisify(execFile)(process.execPath, [cli, '--once', '--config', path]);
    return { code: 0, ...JSON.parse(stdout) };
  } catch (error) {
    if (!error.stdout) throw error;
    return { code: error.code, ...JSON.parse(error.stdout) };
  }
}

function failOnDigest(s, digest) {
  return { commands: [{
    command: process.execPath,
    args: ['-e', `if (require(${JSON.stringify(s.config.receiptFile)}).digest === '${digest}') process.exit(1)`],
  }] };
}

test('a failed cached rollback probe permits only one attempt across restarts until a fresh live rollback', async t => {
  const s = await site(t);
  const step = s.release();
  const directive = { ...apply(step), action: 'rollback', reversible: true };
  s.cache(directive);
  const config = { ...s.config, healthProbes: failOnDigest(s, step.archiveDigest) };
  assert.equal((await onceInNewProcess(config)).action, 'offline_failed');
  const retry = await onceInNewProcess(config);
  assert.equal(s.calls().length, 1);
  assert.equal(s.receipt().failedTargetDigest, step.archiveDigest);
  assert.equal(retry.reason, 'circuit_breaker_failed_target_digest');
  s.live(directive);
  assert.equal((await s.tick()).action, 'rolled_back');
  assert.deepEqual(s.calls().map(c => c.rollback), ['true', 'true']);
});

test('an offline rollback respects a failed target already in the receipt', async t => {
  const s = await site(t);
  const step = s.release();
  s.installed(oldDigest, { failedTargetDigest: step.archiveDigest });
  s.cache({ ...apply(step), action: 'rollback', reversible: true });
  assert.equal((await s.tick()).reason, 'circuit_breaker_failed_target_digest');
  assert.deepEqual(s.calls(), []);
});

test('an offline adapter failure exits --once with status 1 and keeps the failed target', async t => {
  const s = await site(t);
  const step = s.release();
  s.cache(apply(step));
  writeFileSync(s.config.adapter, '#!/bin/sh\nexit 3\n');
  const failed = await onceInNewProcess(s.config);
  assert.equal(failed.action, 'offline_failed');
  assert.equal(s.receipt().failedTargetDigest, step.archiveDigest);
  assert.equal(failed.code, 1);
});

test('local automatic rollback can recover a verified archive from the airgap directory', async t => {
  const s = await site(t);
  const prior = s.release('App', 'online', '1.0.0', s.config.localAirgapDir);
  const step = s.release('App', 'online', '2.0.0');
  s.installed(prior.archiveDigest);
  s.cache(apply(step));
  const failed = await s.tick({ rollbackOnFailure: true, healthProbes: failOnDigest(s, step.archiveDigest) });
  assert.equal(failed.action, 'offline_failed');
  assert.deepEqual(s.calls(), [
    { product: 'App', entityId: 'App', digest: step.archiveDigest },
    { product: 'App', entityId: 'App', digest: prior.archiveDigest, rollback: 'true' },
  ]);
  assert.equal(s.receipt().digest, prior.archiveDigest);
  assert.equal(s.receipt().failedTargetDigest, step.archiveDigest);
});

for (const channel of ['dev', 'release']) {
  test(`a config-only repair uses the ${channel} channel of the entity in the Hub reply`, async t => {
    const s = await site(t);
    const configDir = join(s.config.archiveCacheDir, 'configs');
    const entity = { entityId: 'worker', product: 'Worker', channel, desiredDigest: oldDigest, configOverrides: { threads: 2 } };
    s.live({ action: 'noop', reason: 'in_sync', archiveDigest: oldDigest, entities: [entity] });
    await s.tick();
    s.disconnect();
    const result = await s.tick({ configDir, suppressionWindows: [{ active: true, scope: 'channel:dev' }] });
    assert.equal(result.action, channel === 'dev' ? 'offline_deferred' : 'offline_config_applied');
    assert.equal(existsSync(join(configDir, 'worker', 'config.json')), channel !== 'dev');
    assert.equal(read(s.config.desiredStateCacheFile).entities.worker.channel, channel);
  });
}

test('a failed offline step cannot publish the desired entity digest or convergence on reconnect', async t => {
  const s = await site(t);
  const step = s.release('App', 'online', '2.0.0');
  const prior = { archiveDigest: oldDigest, version: '1.0.0', kind: 'solution' };
  s.installed(oldDigest, { components: { App: prior }, entities: { app: { ...prior, product: 'App', status: 'converged' } } });
  const entity = { entityId: 'app', product: 'App', desiredDigest: step.archiveDigest, configOverrides: { replicas: 3 } };
  s.live({ ...apply(step), entityId: 'app', entities: [entity] });
  rmSync(join(s.config.archiveCacheDir, `${step.archiveDigest}.tar.gz`));
  await assert.rejects(s.tick(), /404/);
  s.release('App', 'online', '2.0.0');
  writeFileSync(s.config.adapter, '#!/bin/sh\nexit 3\n');
  s.disconnect();
  assert.equal((await s.tick()).action, 'offline_failed');
  const actual = await s.reconnect();
  assert.equal(actual.archiveDigest, oldDigest);
  assert.equal(actual.components.App.archiveDigest, oldDigest);
  assert.equal(actual.entities.app.archiveDigest, oldDigest);
  assert.notEqual(actual.entities.app.status, 'converged');
});

test('the signed entity in a completed offline bridge identifies the last installed version', async t => {
  const s = await site(t);
  const bridge = s.release('App', 'online', '1.5.0');
  const final = s.release('App', 'online', '2.0.0');
  const entity = { entityId: 'app', product: 'App', desiredDigest: final.archiveDigest, configOverrides: { replicas: 3 } };
  s.live({ ...plan(bridge, final), entities: [entity] });
  rmSync(join(s.config.archiveCacheDir, `${bridge.archiveDigest}.tar.gz`));
  await assert.rejects(s.tick(), /404/);
  s.release('App', 'online', '1.5.0');
  s.disconnect();
  assert.equal((await s.tick()).action, 'offline_applied');
  const actual = await s.reconnect();
  assert.equal(actual.entities.app.archiveDigest, final.archiveDigest);
  assert.equal(actual.entities.app.archiveDigest, actual.components.App.archiveDigest);
  assert.equal(actual.entities.app.status, 'converged');
});

test('a post-apply recall immediately quarantines the installed digest and replaces the cached apply', async t => {
  const s = await site(t);
  const step = s.release();
  s.live(apply(step), recall(step.archiveDigest));
  const result = await s.tick();
  assert.equal(result.hubResponse.directive.action, 'recalled');
  assert.equal(read(s.config.desiredStateCacheFile).directive.action, 'recalled');
  assert.match(s.receipt().blockedReason, /^recalled_quarantined:/);
  assert.equal(s.receipt().health.checks.recalled.quarantined, true);
  s.disconnect();
  assert.equal((await s.tick({ healthProbes: failOnDigest(s, step.archiveDigest) })).action, 'offline_deferred');
  assert.equal(s.calls().length, 1);
});

test('a recall on the post-config report replaces the earlier cache', async t => {
  const s = await site(t);
  s.live({ action: 'apply_config', entityId: 'app', product: 'App', configOverrides: { retries: 2 } }, recall(oldDigest));
  assert.equal((await s.tick()).action, 'applied_config');
  assert.equal(read(s.config.desiredStateCacheFile).directive.action, 'recalled');
  assert.match(s.receipt().blockedReason, /^recalled_quarantined:/);
});

test('a same-digest noop following a lifted recall removes stale quarantine without authorizing the old apply', async t => {
  const s = await site(t);
  const step = s.release();
  s.installed(step.archiveDigest);
  s.live(recall(step.archiveDigest), recall(step.archiveDigest));
  assert.equal((await s.tick()).action, 'recalled');
  s.live({ action: 'noop', reason: 'in_sync', archiveDigest: step.archiveDigest });
  assert.equal((await s.tick()).action, 'noop');
  s.disconnect();
  const result = await s.tick();
  assert.equal(read(s.config.desiredStateCacheFile).directive.action, 'noop');
  assert.equal(result.action, 'offline_noop');
  assert.equal(s.receipt().blockedReason, null);
  assert.equal(s.receipt().health.checks.recalled, undefined);
  assert.deepEqual(s.calls(), []);
});

test('a cached plan retains the migration mode of a step for later config-only repairs', async t => {
  const s = await site(t);
  const configDir = join(s.config.archiveCacheDir, 'configs');
  const engine = { ...s.release('Engine', 'maintenance'), entityId: 'worker' };
  const entity = { entityId: 'worker', product: 'Engine', channel: 'release',
    desiredDigest: engine.archiveDigest, configOverrides: { threads: 2 } };
  s.live({ ...plan(engine, s.release()), entities: [entity] });
  assert.equal((await s.tick({ configDir })).action, 'applied_plan');
  const file = join(configDir, 'worker', 'config.json');
  rmSync(file);
  s.disconnect();
  const result = await s.tick({ configDir, maintenanceWindow: outside });
  assert.equal(result.action, 'offline_deferred');
  assert.equal(existsSync(file), false);
  assert.equal(read(s.config.desiredStateCacheFile).entities.worker.migrationMode, 'maintenance');
});

test('a recall on the failed pull report supersedes the cached delivery before the next tick', async t => {
  const s = await site(t);
  const step = s.release();
  rmSync(join(s.config.archiveCacheDir, `${step.archiveDigest}.tar.gz`));
  s.live(apply(step), recall(oldDigest));
  await assert.rejects(s.tick(), /404/);
  s.disconnect();
  assert.equal((await s.tick()).reason, 'recalled');
  assert.equal(read(s.config.desiredStateCacheFile).directive.action, 'recalled');
  assert.match(s.receipt().blockedReason, /^recalled_quarantined:/);
  assert.deepEqual(s.calls(), []);
});

for (const scenario of ['missing archive', 'wrong provenance', 'corrupt archive']) {
  test(`offline dual-format release with ${scenario} verifies the local source before apply`, async t => {
    const s = await site(t);
    const archiveDigest = 'b'.repeat(64);
    const imageDigest = 'c'.repeat(64);
    const ociImage = `demo/pack@sha256:${imageDigest}`;
    const evolve_provenance = {
      candidate_digest: scenario === 'wrong provenance' ? 'd'.repeat(64) : imageDigest,
      proposal_id: 'proposal', eval_run_id: 'evaluation', delivery_mode: 'artifact_backed',
    };
    const release = { solution: 'App', solutionVersion: '2.0.0', kind: 'solution', archiveDigest, ociImage, evolve_provenance };
    const releaseSignature = signReleaseAttestation({
      ...release, migration: { mode: 'online', reversible: true },
    }, publisher.privateKey, 'ci');
    s.cache({ action: 'apply', ...release, releaseSignature, migrationMode: 'online',
      artifactPath: `/spoke/v1/artifacts/${archiveDigest}` });
    if (scenario === 'corrupt archive') {
      writeFileSync(join(s.config.archiveCacheDir, `${archiveDigest}.tar.gz`), 'different');
      return assert.rejects(s.tick(), /SHA-256 mismatch/);
    }
    if (scenario === 'wrong provenance') return assert.rejects(s.tick(), /digest integrity violation/);
    writeFileSync(s.config.adapter, `#!/usr/bin/env node
const [, , , target, digest, archive] = process.argv;
if (archive !== '' || process.env.MDN_OCI_IMAGE !== ${JSON.stringify(ociImage)}) process.exit(2);
console.log(JSON.stringify({ target, digest, installation: {} }));
`);
    assert.equal((await s.tick()).action, 'offline_applied');
    assert.equal(s.receipt().digest, archiveDigest);
    assert.equal(s.receipt().ociImage, ociImage);
  });
}

for (const stall of ['rejected body', 'accepted body', 'headers']) {
  test(`a stalled best-effort quarantine report cannot stop daemon polling: ${stall}`, async t => {
    const s = await site(t);
    let calls = 0;
    let stalled;
    s.reply.status = 200;
    const polledAgain = Promise.withResolvers();
    s.reply.handle = (_req, res) => {
      if (++calls === 2) {
        stalled = res;
        if (stall !== 'headers') res.writeHead(stall === 'accepted body' ? 200 : 503).write('{');
        return;
      }
      res.end(JSON.stringify({ directive: recall(oldDigest) }));
      if (calls === 3) polledAgain.resolve();
    };
    const heartbeatKeepaliveMs = stall === 'rejected body' ? 5000 : 50;
    const runner = startSpokeDaemon({ ...s.config, intervalMs: 40, heartbeatKeepaliveMs }, { onResult() {} });
    const deadline = setTimeout(() => polledAgain.reject(new Error('daemon stopped polling')), 1800);
    try {
      await polledAgain.promise;
      assert.ok(calls >= 3);
    } finally {
      clearTimeout(deadline);
      stalled?.destroy();
      await runner.drain(500);
    }
  });
}

for (const outcome of ['complete', 'interrupted', 'reverted']) {
  test(`entity version survives a ${outcome} bridge and the first signed poll after restart`, async t => {
    const s = await site(t);
    const first = s.release();
    const middle = s.release('App', 'online', '1.5.0');
    const last = s.release('App', 'online', '2.0.0');
    const engine = s.release('Engine');
    const installed = { kind: 'solution', version: '1.0.0', archiveDigest: first.archiveDigest };
    s.installed(first.archiveDigest, { components: { App: installed }, entities: {
      app: { ...installed, product: 'App', status: 'converged' },
    } });
    const directive = plan(middle, last);
    directive.steps = [middle, engine, last].map((step, i) => ({ ...step, order: i + 1 }));
    s.cache(directive);
    if (outcome !== 'complete') {
      const adapter = readFileSync(s.config.adapter, 'utf8');
      writeFileSync(s.config.adapter, adapter.replace('const sha =', "if (product === 'Engine') process.exit(3);\nconst sha ="));
    }
    const result = await s.tick({ rollbackOnFailure: outcome === 'reverted' });
    assert.equal(result.action, outcome === 'complete' ? 'offline_applied' : 'offline_failed');
    const expected = outcome === 'complete' ? last : outcome === 'reverted' ? first : middle;
    const saved = s.receipt().entities.app;
    s.live({ action: 'noop' });
    const { report } = await onceInNewProcess(s.config);
    assert.equal(verifyFleetReportSignature(report, createPublicKey(s.config.privateKeyPem).export({ type: 'spki', format: 'pem' })), true);
    for (const entity of [saved, report.actual.entities.app]) {
      assert.equal(entity.archiveDigest, expected.archiveDigest);
      assert.equal(entity.version, expected.toVersion);
      assert.equal(entity.status, outcome === 'complete' ? 'converged' : 'pending');
    }
  });
}

for (const config of ['matching', 'absent', 'deferred']) {
  test(`a targeted entity is pending after a ${config} config and incomplete rollout`, async t => {
    const s = await site(t);
    const step = s.release('App', 'online', '2.0.0');
    const configDir = join(s.config.archiveCacheDir, 'configs');
    const configOverrides = { threads: 2 };
    s.installed(oldDigest, { entities: { app: { product: 'App', archiveDigest: oldDigest, version: '1.0.0', status: 'converged' } } });
    const entity = { product: 'App', configOverrides, archiveDigest: step.archiveDigest, migrationMode: 'maintenance' };
    s.cache({ ...apply(step), entityId: 'app' }, config === 'absent' ? {} : { entities: { app: entity } });
    if (config === 'matching') {
      mkdirSync(join(configDir, 'app'), { recursive: true });
      writeFileSync(join(configDir, 'app', 'config.json'), canonicalJson(configOverrides));
    }
    if (config !== 'deferred') writeFileSync(s.config.adapter, '#!/bin/sh\nexit 3\n');
    const result = await s.tick({ configDir, maintenanceWindow: outside });
    assert.equal(result.action, config === 'deferred' ? 'offline_applied' : 'offline_failed');
    if (config === 'deferred') assert.deepEqual(result.deferredEntities, ['app']);
    for (const state of [s.receipt(), await s.reconnect()]) {
      assert.equal(state.entities.app.archiveDigest, config === 'deferred' ? step.archiveDigest : oldDigest);
      assert.equal(state.entities.app.status, 'pending');
    }
  });
}

for (const owner of ['replaced', 'same digest', 'main solution']) {
  for (const probeFails of [false, true]) {
    test(`offline hot identity owned by ${owner} after ${probeFails ? 'failed probe' : 'successful rollout'}`, async t => {
      const s = await site(t);
      const archiveDigest = 'b'.repeat(64);
      const prior = owner === 'same digest' ? archiveDigest : 'c'.repeat(64);
      const candidate = owner === 'main solution' ? oldDigest : prior;
      const identity = {
        active_candidate_digest: candidate, active_proposal_id: 'prior', active_eval_run_id: 'run',
        evolve_provenance: { candidate_digest: candidate, proposal_id: 'prior', eval_run_id: 'run', delivery_mode: 'artifact_backed' },
      };
      s.installed(oldDigest, { ...identity, overlayDigest: prior, health: { status: 'unhealthy' }, components: {
        App: { kind: 'solution', archiveDigest: oldDigest, ...(owner === 'main solution' && identity) },
        Pack: { kind: 'overlay', archiveDigest: prior, ...(owner !== 'main solution' && identity) },
      } });
      const ociImage = `demo/pack@sha256:${archiveDigest}`;
      const releaseSignature = signReleaseAttestation({
        solution: 'Pack', solutionVersion: '2.0.0', kind: 'overlay', archiveDigest, ociImage,
        migration: { mode: 'online', reversible: true },
      }, publisher.privateKey, 'ci');
      s.cache({ action: 'apply', solution: 'App', solutionVersion: '1.0.0', product: 'Pack', productVersion: '2.0.0',
        kind: 'overlay', archiveDigest, ociImage, releaseSignature, migrationMode: 'online' });
      writeFileSync(s.config.adapter, '#!/usr/bin/env node\nconst [, , , target, digest] = process.argv;\nconsole.log(JSON.stringify({ target, digest, installation: {} }));\n');
      const healthProbes = probeFails ? { commands: [{ command: process.execPath, args: ['-e', 'process.exit(1)'] }] } : undefined;
      assert.equal((await s.tick({ healthProbes })).action, probeFails ? 'offline_failed' : 'offline_applied');
      for (const state of [s.receipt(), await s.reconnect()]) {
        assert.equal(state.overlayDigest, archiveDigest);
        for (const [key, value] of Object.entries(identity)) assert.deepEqual(state[key], owner === 'replaced' ? undefined : value, key);
      }
    });
  }
}

for (const [description, solution, desired, firstInstall] of [
  ['rename without config', undefined, 'Other', false],
  ['rename with stale config', 'App', 'Other', false],
  ['local alias', 'app-local-name', 'App', false],
  ['first installation with local alias', 'app-local-name', 'App', true],
]) {
  test(`the Hub names the main solution across polls and an outage: ${description}`, async t => {
    const s = await site(t);
    if (firstInstall) rmSync(s.config.receiptFile);
    const step = s.release(desired, 'online', '2.0.0');
    const directive = apply(step);
    const received = [];
    s.live();
    const serveArtifact = s.reply.handle;
    s.reply.handle = (req, res) => {
      if (req.url !== '/spoke/v1/heartbeat') return serveArtifact(req, res);
      let body = '';
      req.on('data', chunk => { body += chunk; });
      req.on('end', () => {
        const report = JSON.parse(body);
        received.push(report);
        const current = report.actual.archiveDigest === directive.archiveDigest;
        res.end(JSON.stringify({ directive: current
          ? { action: 'noop', reason: 'in_sync', archiveDigest: directive.archiveDigest } : directive }));
      });
    };
    const actions = [];
    for (let i = 0; i < 3; i++) actions.push((await s.tick({ solution })).action);
    assert.deepEqual(actions, ['applied', 'noop', 'noop']);
    const installed = s.receipt();
    assert.equal(installed.solution, desired);
    assert.equal(installed.solutionVersion, step.toVersion);
    assert.equal(installed.digest, step.archiveDigest);
    assert.equal(received[1].actual.solution, desired);
    const key = createPublicKey(s.config.privateKeyPem).export({ type: 'spki', format: 'pem' });
    for (const report of received.slice(1)) {
      assert.equal(verifyFleetReportSignature(report, key), true);
      assert.equal(report.actual.archiveDigest, step.archiveDigest);
    }
    s.disconnect();
    s.cache(directive);
    // A receipt without a components map still identifies the main archive.
    delete installed.components;
    write(s.config.receiptFile, installed);
    assert.equal((await s.tick({ solution })).action, 'offline_noop');
    assert.deepEqual(s.calls().map(c => c.product), [desired]);
  });
}

function workers(s) {
  const v1 = s.release('Worker');
  const v2 = s.release('Worker', 'online', '2.0.0');
  const prior = { product: 'Worker', archiveDigest: v1.archiveDigest, version: v1.toVersion, status: 'converged' };
  s.installed(oldDigest, {
    components: {
      App: { version: '1.0.0', kind: 'solution', archiveDigest: oldDigest },
      Worker: { version: v1.toVersion, kind: 'engine', archiveDigest: v1.archiveDigest },
    },
    entities: { 'worker-a': prior, 'worker-b': prior },
  });
  const directive = {
    ...v2, action: 'apply', entityId: 'worker-a', solution: 'App', solutionVersion: '1.0.0', productVersion: v2.toVersion,
    entities: [{ entityId: 'worker-a', product: 'Worker', kind: 'engine', desiredDigest: v2.archiveDigest, configOverrides: { threads: 2 } }],
  };
  return { v1, v2, prior, directive };
}

for (const source of ['live', 'cached']) {
  for (const action of ['apply', 'rollback']) {
    test(`${source} ${action} updates only the named sibling in the receipt and signed report`, async t => {
      const s = await site(t);
      const { prior, v2, directive } = workers(s);
      if (source === 'live') s.live({ ...directive, action });
      else s.cache({ ...directive, action });
      const result = await s.tick();
      const report = source === 'live' ? result.postReport : null;
      if (report) assert.equal(verifyFleetReportSignature(report, createPublicKey(s.config.privateKeyPem).export({ type: 'spki', format: 'pem' })), true);
      const actual = source === 'live' ? report.actual : await s.reconnect();
      for (const doc of [s.receipt(), actual]) {
        const { entities } = doc;
        assert.equal(doc.digest ?? doc.archiveDigest, oldDigest);
        assert.equal(doc.components.App.archiveDigest, oldDigest);
        assert.equal(doc.components.Worker.archiveDigest, v2.archiveDigest);
        assert.equal(entities['worker-a'].archiveDigest, v2.archiveDigest);
        assert.equal(entities['worker-b'].archiveDigest, prior.archiveDigest);
        assert.equal(entities['worker-a'].version, '2.0.0');
        assert.deepEqual(entities['worker-b'], prior);
      }
      assert.deepEqual(s.calls().map(c => c.entityId), ['worker-a']);
    });
  }
}

test('a product-wide step still updates both siblings', async t => {
  const s = await site(t);
  const { directive, v2 } = workers(s);
  delete directive.entityId;
  s.cache(directive);
  assert.equal((await s.tick()).action, 'offline_applied');
  for (const entity of Object.values(s.receipt().entities)) assert.equal(entity.archiveDigest, v2.archiveDigest);
  assert.equal(s.calls()[0].entityId, 'Worker');
  assert.equal((await s.tick()).action, 'offline_noop');
  assert.equal(s.calls().length, 1);
});

test('an offline secondary step with no entity receipt converges on its component', async t => {
  const s = await site(t);
  const { directive, v2 } = workers(s);
  const installed = s.receipt();
  delete installed.entities;
  write(s.config.receiptFile, installed);
  s.cache(directive);
  assert.equal((await s.tick()).action, 'offline_applied');
  assert.equal(s.receipt().digest, oldDigest);
  assert.equal(s.receipt().components.Worker.archiveDigest, v2.archiveDigest);
  assert.equal((await s.tick()).action, 'offline_noop');
  assert.equal(s.calls().length, 1);
});

test('a config repair for a sibling does not wait for an unrelated failed step', async t => {
  const s = await site(t);
  const { directive, v1 } = workers(s);
  s.cache(directive, { entities: {
    'worker-b': { product: 'Worker', archiveDigest: v1.archiveDigest, configOverrides: { threads: 4 } },
  } });
  writeFileSync(s.config.adapter, '#!/bin/sh\nexit 3\n');
  const failed = await s.tick();
  assert.equal(failed.action, 'offline_failed');
  assert.deepEqual(failed.healedEntities, ['worker-b']);
  assert.equal(s.receipt().entities['worker-b'].status, 'converged');
  assert.equal(s.receipt().entities['worker-b'].archiveDigest, v1.archiveDigest);
});

test('automatic rollback of a named plan step leaves its sibling untouched', async t => {
  const s = await site(t);
  const { v1, v2, prior } = workers(s);
  const app = s.release('App', 'online', '2.0.0');
  s.cache(plan({ ...v2, entityId: 'worker-a' }, app));
  const failed = await s.tick({ rollbackOnFailure: true, healthProbes: failOnDigest(s, app.archiveDigest) });
  assert.equal(failed.action, 'offline_failed');
  assert.equal(s.receipt().entities['worker-a'].archiveDigest, v1.archiveDigest);
  assert.deepEqual(s.receipt().entities['worker-b'], prior);
  assert.deepEqual(s.calls().filter(c => c.product === 'Worker').map(c => c.entityId), ['worker-a', 'worker-a']);
});

test('a named plan step only materializes config for the targeted sibling', async t => {
  const s = await site(t);
  const { v2, prior } = workers(s);
  const configDir = join(s.config.archiveCacheDir, 'configs');
  const entities = ['worker-a', 'worker-b'].map(entityId => ({
    entityId, product: 'Worker', desiredDigest: v2.archiveDigest, configOverrides: { entityId },
  }));
  s.live({ ...plan({ ...v2, entityId: 'worker-a' }, s.release()), entities });
  const r = await s.tick({ configDir });
  assert.equal(existsSync(join(configDir, 'worker-a', 'config.json')), true);
  assert.equal(existsSync(join(configDir, 'worker-b', 'config.json')), false);
  assert.deepEqual(r.postReport.actual.entities['worker-b'], prior);
});

for (const rollback of [false, true]) {
  test(`a named plan uses the installed sibling digest for ${rollback ? 'automatic rollback' : 'drift'}`, async t => {
    const s = await site(t);
    const { v1, v2, prior } = workers(s);
    const app = s.release();
    const installed = s.receipt();
    // The product checkpoint reflects the last updated sibling.
    installed.components.Worker = { version: v2.toVersion, archiveDigest: v2.archiveDigest, kind: 'engine' };
    installed.entities['worker-a'] = { ...prior, version: v2.toVersion, archiveDigest: v2.archiveDigest };
    if (!rollback) {
      installed.digest = app.archiveDigest;
      installed.components.App.archiveDigest = app.archiveDigest;
    }
    write(s.config.receiptFile, installed);
    s.cache(plan({ ...v2, entityId: 'worker-b' }, app));
    await s.tick(rollback ? { rollbackOnFailure: true, healthProbes: failOnDigest(s, app.archiveDigest) } : {});
    const updated = s.receipt().entities;
    assert.deepEqual(updated['worker-a'], installed.entities['worker-a']);
    assert.equal(updated['worker-b'].archiveDigest, (rollback ? v1 : v2).archiveDigest);
    assert.equal(updated['worker-b'].version, (rollback ? v1 : v2).toVersion);
    assert.deepEqual(s.calls().filter(c => c.product === 'Worker').map(c => [c.entityId, c.digest]),
      (rollback ? [v2, v1] : [v2]).map(step => ['worker-b', step.archiveDigest]));
  });
}

for (const source of ['archive', 'missing', 'matching state', 'matching component']) {
  test(`named entity rollback uses only the prior digest's identity with ${source}`, async t => {
    const s = await site(t);
    const v1 = s.release();
    const v2 = s.release('App', 'online', '2.0.0');
    const v3 = s.release('App', 'online', '3.0.0');
    const identity = n => ({
      ociImage: `demo/app@sha256:${n.repeat(64)}`,
      active_candidate_digest: n.repeat(64), active_proposal_id: `proposal-${n}`, active_eval_run_id: `eval-${n}`,
      evolve_provenance: { candidate_digest: n.repeat(64), proposal_id: `proposal-${n}`,
        eval_run_id: `eval-${n}`, delivery_mode: 'artifact_backed' },
    });
    const entity = step => ({ product: 'App', version: step.toVersion, kind: 'solution', archiveDigest: step.archiveDigest, status: 'converged' });
    const main = source === 'matching state' ? v1 : v2;
    const component = source === 'matching component' ? v1 : v2;
    s.installed(main.archiveDigest, {
      solutionVersion: main.toVersion, ...identity(main === v1 ? '1' : '2'),
      components: { App: { ...entity(component), ...identity(component === v1 ? '1' : '2') } },
      entities: { 'app-a': entity(v2), 'app-b': entity(v1) },
    });
    const code = readFileSync(s.config.adapter, 'utf8').replace('product, digest, rollback, entityId:',
      'product, digest, rollback, image: process.env.MDN_OCI_IMAGE, candidate: process.env.MDN_EVOLVE_CANDIDATE_DIGEST, entityId:');
    writeFileSync(s.config.adapter, code);
    if (source === 'missing') rmSync(join(s.config.archiveCacheDir, `${v1.archiveDigest}.tar.gz`));
    s.live({ ...apply(v3), entityId: 'app-b' });
    const options = { rollbackOnFailure: true, healthProbes: failOnDigest(s, v3.archiveDigest) };
    if (source === 'missing') {
      await assert.rejects(s.tick(options), /health_probe_failed/);
      assert.equal(s.receipt().health.checks.rollback.steps[0].status, 'missing_prior_archive');
      assert.equal(s.calls().length, 1);
      return;
    }
    const result = await s.tick(options);
    assert.equal(result.action, 'rolled_back');
    const expected = source === 'archive' ? {} : identity('1');
    const [, rollback] = s.calls();
    assert.equal(rollback.entityId, 'app-b');
    assert.equal(rollback.digest, v1.archiveDigest);
    assert.equal(rollback.image, expected.ociImage);
    assert.equal(rollback.candidate, expected.active_candidate_digest);
    const receipt = s.receipt();
    assert.equal(receipt.digest, v1.archiveDigest);
    assert.deepEqual(receipt.entities['app-a'], entity(v2));
    for (const doc of [receipt, result.postReport.actual, await s.reconnect()]) {
      for (const key of Object.keys(identity('1'))) {
        assert.deepEqual(doc[key], expected[key], key);
        if (source === 'archive') assert.equal(doc.components.App[key], undefined, key);
      }
    }
  });
}

for (const online of [false, true]) {
  test(`a named plan without an entity receipt stays in sync after ${online ? 'online' : 'offline'} installation`, async t => {
    const s = await site(t);
    const { directive, v2 } = workers(s);
    const installed = s.receipt();
    delete installed.entities;
    write(s.config.receiptFile, installed);
    const steps = plan({ ...v2, entityId: directive.entityId }, s.release('App', 'online', '2.0.0'));
    if (online) s.live(steps);
    else s.cache(steps);
    await s.tick();
    s.disconnect();
    s.cache(steps);
    for (let i = 0; i < 2; i++) assert.equal((await s.tick()).action, 'offline_noop');
    assert.deepEqual(s.calls().map(c => c.product), ['Worker', 'App']);
  });
}

for (const owner of [
  'top level only', 'App', 'second package', 'no package record', 'replacement',
  'App and Pack', 'App on first Pack2 install', 'top level only on first Pack2 install',
]) {
  test(`online overlay rollout respects an identity from ${owner}`, async t => {
    const s = await site(t);
    const old = s.release('Pack');
    const newPackage = owner.endsWith('first Pack2 install');
    const next = s.release(newPackage ? 'Pack2' : 'Pack', 'online', '2.0.0');
    const identity = {
      active_candidate_digest: 'c'.repeat(64), active_proposal_id: 'proposal', active_eval_run_id: 'evaluation',
      evolve_provenance: { candidate_digest: 'c'.repeat(64), proposal_id: 'proposal', eval_run_id: 'evaluation', delivery_mode: 'artifact_backed' },
    };
    s.installed(oldDigest, {
      ...identity, overlayDigest: old.archiveDigest,
      components: {
        App: { version: '1.0.0', kind: 'solution', archiveDigest: oldDigest, ...(owner.startsWith('App') && identity) },
        ...(owner !== 'no package record' && {
          Pack: { kind: 'overlay', archiveDigest: old.archiveDigest, ...(owner === 'App and Pack' && identity) },
        }),
        ...(owner === 'second package' && { Other: { kind: 'function', archiveDigest: 'd'.repeat(64), ...identity } }),
      },
    });
    s.live({ ...apply(next), solution: 'App', solutionVersion: '1.0.0', productVersion: next.toVersion });
    const replacement = { active_candidate_digest: 'f'.repeat(64) };
    if (owner === 'replacement') {
      const code = readFileSync(s.config.adapter, 'utf8');
      writeFileSync(s.config.adapter, code.replace('installation: { solution:', `installation: { ...${JSON.stringify(replacement)}, solution:`));
    }
    const result = await s.tick();
    assert.equal(result.action, 'applied');
    const expected = owner === 'replacement' ? replacement : identity;
    for (const doc of [s.receipt(), result.postReport.actual, await s.reconnect()]) {
      assert.equal(doc.overlayDigest, next.archiveDigest);
      assert.equal(doc.components[next.product].archiveDigest, next.archiveDigest);
      if (newPackage) assert.equal(doc.components.Pack.archiveDigest, old.archiveDigest);
      for (const key of Object.keys(identity)) assert.deepEqual(doc[key], expected[key], key);
    }
  });
}
