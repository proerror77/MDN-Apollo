import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { canonicalJson, verifyFleetReportSignature } from '../fleet-report.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { sealSecretEnvelope } from '../secrets-vault.mjs';
import { loadSpokeRuntimeConfig, readLocalState, reconcileOnce, startSpokeDaemon } from '../spoke.mjs';
import { apply, failOnDigest, oldDigest, onceInNewProcess, plan, publisher, read, reportingHub, site, write } from './spoke-fixture.mjs';

const outside = { daysOfWeek: [1], startHour: 1, durationMinutes: 60 };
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

function invalidUtf8Cache(s) {
  const configOverrides = { threads: 2 };
  const configDigest = createHash('sha256').update(canonicalJson(configOverrides)).digest('hex');
  const worker = { entityId: 'worker', product: 'Worker', configOverrides, configDigest };
  s.installed(oldDigest, { entities: { worker: { configDigest } } });
  s.cache({ action: 'noop', reason: 'in_sync' }, { entities: { worker } });
  // A replacement character in this string would leave the JSON parseable.
  const bytes = readFileSync(s.config.desiredStateCacheFile);
  bytes[bytes.indexOf('in_sync')] = 0xff;
  writeFileSync(s.config.desiredStateCacheFile, bytes);
}

test('invalid UTF-8 in the cache prevents offline repair of previously applied settings', async t => {
  const s = await site(t);
  invalidUtf8Cache(s);
  const configDir = join(s.config.archiveCacheDir, 'config');
  const before = s.receipt();
  const result = await onceInNewProcess({ ...s.config, configDir });
  assert.equal(existsSync(join(configDir, 'worker', 'config.json')), false);
  assert.equal(result.code, 1);
  assert.equal(result.reason, 'invalid_desired_state_cache');
  assert.deepEqual(s.receipt(), before);
  assert.deepEqual(s.calls(), []);
});

for (const [kind, reason] of [
  ['malformed', 'invalid_desired_state_cache'],
  ['invalid UTF-8', 'invalid_desired_state_cache'],
  ['foreign', 'desired_state_cache_installation_mismatch'],
  ['unreadable', 'unreadable_desired_state_cache'],
]) {
  function badCache(s) {
    const file = s.config.desiredStateCacheFile;
    if (kind === 'malformed') writeFileSync(file, '{broken');
    else if (kind === 'invalid UTF-8') invalidUtf8Cache(s);
    else if (kind === 'unreadable') mkdirSync(file);
    else s.cache(apply(s.release()), {
      installationId: 'other', entities: { private: { configOverrides: { other: true } } },
      suppressionWindows: [{ active: true }], lastArchiveDigest: 'b'.repeat(64),
    });
  }

  test(`offline work stops with a valid local bundle and a cache that is ${kind}`, async t => {
    const s = await site(t);
    badCache(s);
    const archiveDigest = s.bundle(oldDigest);
    if (kind === 'unreadable') s.installed(oldDigest, { rolloutProgress: { open: [{ product: 'App', archiveDigest }] } });
    const before = s.receipt();
    const result = await onceInNewProcess(s.config);
    assert.equal(result.code, 1);
    assert.equal(result.action, 'offline_failed');
    assert.equal(result.reason, reason);
    assert.deepEqual(s.calls(), []);
    assert.deepEqual(s.receipt(), before);
  });

  test(`the next Hub answer ignores a desired-state cache that is ${kind}`, async t => {
    const s = await site(t);
    badCache(s);
    s.live({ action: 'noop', reason: 'in_sync', archiveDigest: oldDigest });
    const warnings = [];
    t.mock.method(console, 'warn', text => warnings.push(text));
    assert.equal((await s.tick()).action, 'noop');
    const file = s.config.desiredStateCacheFile;
    if (kind === 'unreadable') {
      assert.ok(warnings.some(text => text.includes(file) && /writ/i.test(text)));
      return;
    }
    const renewed = read(file);
    assert.equal(renewed.installationId, s.config.installationId);
    assert.equal(renewed.lastDirectiveAction, 'noop');
    assert.deepEqual(renewed.directive, { action: 'noop', archiveDigest: oldDigest });
    assert.equal(renewed.entities, undefined);
    assert.deepEqual(renewed.suppressionWindows, []);
    s.disconnect();
    s.bundle(oldDigest);
    assert.equal((await s.tick()).action, 'offline_noop');
    assert.deepEqual(s.calls(), []);
  });
}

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
      Other: { product: 'Other', configOverrides: { replicas: 3 }, configAction: 'apply_config',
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
  const directive = { ...apply(step), entityId: 'app', entities: [entity] };
  s.live(directive, directive);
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
  const directive = { ...plan(bridge, final), entities: [entity] };
  s.live(directive, directive);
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

for (const asPlan of [false, true]) {
  test(`a direct rollout after a lifted recall releases its digest without a noop, plan=${asPlan}`, async t => {
    const s = await site(t);
    const step = { ...s.release(), entityId: 'copy-b' };
    s.installed(step.archiveDigest, {
      entities: { 'copy-a': { product: 'App', kind: 'solution', archiveDigest: step.archiveDigest } },
    });
    s.live(recall(step.archiveDigest), recall(step.archiveDigest));
    assert.equal((await s.tick()).action, 'recalled');
    assert.match(s.receipt().blockedReason, /^recalled_quarantined:/);
    const main = s.release('App', 'online', '2.0.0');
    s.live(asPlan ? plan(step, main) : apply(step));
    const result = await s.tick();
    assert.equal(result.action, asPlan ? 'applied_plan' : 'applied');
    assert.deepEqual(s.calls().map(call => call.digest), asPlan ? [step.archiveDigest, main.archiveDigest] : [step.archiveDigest]);
    for (const doc of [s.receipt(), result.postReport]) {
      assert.equal(doc.health.status, 'healthy');
      assert.equal(doc.health.checks?.recalled, undefined);
      assert.ok(!doc.blockedReason);
    }
  });
}

for (const installed of [true, false]) {
  test(`an offline settings-only sibling leaves the component fallback intact, installed=${installed}`, async t => {
    const s = await site(t);
    const step = { ...s.release('Worker'), entityId: 'worker-a' };
    s.installed(oldDigest, {
      components: installed ? { Worker: { version: step.toVersion, kind: step.kind, archiveDigest: step.archiveDigest } } : {},
      entities: { 'worker-b': { product: 'Worker', kind: step.kind, configDigest: 'b'.repeat(64) } },
    });
    s.cache({ ...apply(step), solution: 'App' });
    assert.equal((await s.tick()).action, installed ? 'offline_noop' : 'offline_applied');
    assert.equal(s.calls().length, installed ? 0 : 1);
  });
}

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

for (const planStep of [false, true]) {
  test(`a cached ${planStep ? 'plan' : 'apply'} cannot count a sibling as an unconfigured entity`, async t => {
    const s = await site(t);
    const { v2, directive } = workers(s);
    const installed = s.receipt();
    delete installed.entities['worker-a'];
    const sibling = { product: 'Worker', kind: 'engine', archiveDigest: v2.archiveDigest, version: v2.toVersion, status: 'converged' };
    installed.entities['worker-b'] = sibling;
    installed.components.Worker = sibling;
    write(s.config.receiptFile, installed);
    delete directive.entities;
    s.cache(planStep ? { ...directive, action: 'apply_plan', steps: [{ ...v2, order: 1, entityId: 'worker-a' }] } : directive);
    assert.equal((await s.tick()).action, 'offline_applied');
    assert.equal((await s.tick()).action, 'offline_noop');
    assert.deepEqual(s.calls().map(c => c.entityId), ['worker-a']);
    for (const doc of [s.receipt(), await s.reconnect()]) {
      assert.deepEqual(doc.entities['worker-b'], sibling);
      assert.equal(doc.entities['worker-a'].product, 'Worker');
      assert.equal(doc.entities['worker-a'].archiveDigest, v2.archiveDigest);
      assert.equal(doc.entities['worker-a'].version, v2.toVersion);
      assert.equal(doc.entities['worker-a'].status, 'converged');
    }
  });
}

test('a new unconfigured entity cannot roll back to a sibling archive', async t => {
  const s = await site(t);
  const { directive, v2, prior } = workers(s);
  const installed = s.receipt();
  delete installed.entities['worker-a'];
  write(s.config.receiptFile, installed);
  delete directive.entities;
  s.live(directive);
  const adapter = readFileSync(s.config.adapter, 'utf8');
  writeFileSync(s.config.adapter, adapter.replace('console.log(', `if (digest === '${v2.archiveDigest}') process.exit(3);\nconsole.log(`));
  await assert.rejects(s.tick({ rollbackOnFailure: true }), /Command failed/);
  assert.deepEqual(s.calls().map(c => c.digest), [v2.archiveDigest]);
  const { entities } = s.receipt();
  assert.equal(entities['worker-a'].status, 'pending');
  assert.equal(entities['worker-a'].archiveDigest, undefined);
  assert.deepEqual(entities['worker-b'], prior);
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
    'worker-b': { product: 'Worker', archiveDigest: v1.archiveDigest, configOverrides: { threads: 4 }, configAction: 'apply_config' },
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

const probe = ok => ({ commands: [{ command: process.execPath, args: ['-e', `process.exit(${ok ? 0 : 1})`] }] });
function signedReport(s, index) {
  const report = s.reports[index];
  const key = createPublicKey(s.config.privateKeyPem).export({ type: 'spki', format: 'pem' });
  assert.equal(verifyFleetReportSignature(report, key), true);
  return report;
}

for (const ok of [true, false]) {
  test(`quarantine survives a ${ok ? 'passing' : 'failing'} probe, outage and process restart`, async t => {
    const s = await site(t);
    const d = recall(oldDigest);
    s.live(d, d);
    await s.tick();
    s.disconnect();
    const config = { ...s.config, healthProbes: probe(ok) };
    assert.equal((await onceInNewProcess(config)).action, 'offline_deferred');
    assert.match(s.receipt().blockedReason, /^recalled_quarantined:/);
    assert.equal(s.receipt().health.checks.recalled.quarantined, true);
    const index = s.reports.length;
    s.live({ action: 'noop', archiveDigest: oldDigest });
    await onceInNewProcess(config);
    const first = signedReport(s, index);
    assert.match(first.blockedReason, /^recalled_quarantined:/);
    assert.equal(first.health.status, 'unhealthy');
    assert.equal(first.health.checks.recalled.quarantined, true);
    assert.equal(s.receipt().blockedReason, null);
    assert.deepEqual(s.calls(), []);
  });
}

for (const rollback of [false, true]) {
  for (const withProbe of [true, false]) {
    test(`an offline ${rollback ? 'rollback' : 'failure'} survives until one accepted report, probes=${withProbe}`, async t => {
      const s = await site(t);
      const prior = s.release();
      const next = s.release('App', 'online', '2.0.0');
      s.installed(prior.archiveDigest);
      s.cache(apply(next));
      if (!rollback) writeFileSync(s.config.adapter, '#!/bin/sh\nexit 3\n');
      const failed = await s.tick({ rollbackOnFailure: rollback, healthProbes: failOnDigest(s, next.archiveDigest) });
      assert.equal(failed.action, 'offline_failed');
      const receipt = s.receipt();
      assert.match(receipt.blockedReason, rollback ? /^auto_rolled_back:/ : /^spoke_apply_failed:/);
      const config = { ...s.config, ...(withProbe && { healthProbes: probe(true) }) };
      await onceInNewProcess(config);
      assert.equal(s.receipt().blockedReason, receipt.blockedReason);
      const index = s.reports.length;
      const blocked = { action: 'blocked', reason: 'failed_target', archiveDigest: next.archiveDigest };
      s.live(blocked, blocked);
      await onceInNewProcess(config);
      await onceInNewProcess(config);
      const first = signedReport(s, index);
      assert.equal(first.blockedReason, receipt.blockedReason);
      assert.equal(first.health.status, receipt.health.status);
      assert.deepEqual(first.health.checks.rollback, receipt.health.checks.rollback);
      assert.equal(first.actual.archiveDigest, prior.archiveDigest);
      const second = signedReport(s, index + 1);
      assert.equal(second.blockedReason, null);
      assert.equal(second.health.checks.rollback, undefined);
      assert.equal(s.receipt().failedTargetDigest, next.archiveDigest);
    });
  }
}

async function failedDependencyAfterCut(t, offline) {
  const s = await site(t);
  s.config.now = () => new Date();
  const old = s.release('Engine');
  const engine = s.release('Engine', 'online', '2.0.0');
  const app = s.release('App', 'online', '2.0.0');
  const failed = s.release('App', 'online', '1.5.0');
  const next = s.release('App', 'online', '3.0.0');
  s.installed(s.release().archiveDigest, { components: { Engine: { archiveDigest: old.archiveDigest, version: '1.0.0' } } });
  writeFileSync(s.config.adapter, readFileSync(s.config.adapter, 'utf8') + `
if (digest === '${app.archiveDigest}') process.kill(process.ppid, 'SIGKILL');
if (digest === '${engine.archiveDigest}') process.exit(3);`);
  s.live(apply(app));
  await assert.rejects(onceInNewProcess(s.config), err => err.signal === 'SIGKILL');
  const hub = await reportingHub(t, s, failed);
  const order = plan(engine, failed);
  if (offline) {
    s.cache(order);
    s.disconnect();
  } else s.live(order);
  await s.tick({ rollbackOnFailure: true });
  assert.deepEqual(s.calls().map(c => c.digest), [app, engine, old].map(r => r.archiveDigest));
  const receipt = s.receipt();
  assert.match(receipt.blockedReason, /^auto_rolled_back:/);
  assert.equal(receipt.health.checks.rollback.targetArchiveDigest, failed.archiveDigest);
  let resumeGeneration = 0;
  if (!offline) {
    const status = await hub.ingest(s.reports.at(-1));
    assert.deepEqual([status.failedTargetDigest, status.paused], [failed.archiveDigest, true]);
    resumeGeneration = (await hub.resume()).resumeGeneration;
  }
  await hub.desire(next);
  const index = s.reports.length;
  s.live({ ...apply(next), resumeGeneration });
  assert.equal((await s.tick()).action, 'applied');
  const first = signedReport(s, index);
  const status = await hub.ingest(first);
  assert.deepEqual([status.failedTargetDigest, status.paused], [null, false]);
  assert.equal(first.blockedReason, offline ? receipt.blockedReason : null);
  assert.deepEqual(first.health.checks.rollback, offline ? receipt.health.checks.rollback : undefined);
  assert.deepEqual(first.health.checks._rolloutInProgress.open, [{ product: 'App', archiveDigest: app.archiveDigest }]);
  assert.equal(receipt.health.status, 'degraded');
  assert.equal(first.health.status, offline ? receipt.health.status : 'unknown');
  assert.equal(s.receipt().digest, next.archiveDigest);
  assert.equal(s.receipt().rolloutProgress, undefined);
}

test('reconnecting with an open App reports the failed offline plan without pausing App 3', async t => {
  await failedDependencyAfterCut(t, true);
});

test('resuming an online failure with an open App does not trip the breaker again for App 3', async t => {
  await failedDependencyAfterCut(t, false);
});

test('an online failure already accepted by the Hub can clear on the next passing probe', async t => {
  const s = await site(t);
  const step = s.release();
  writeFileSync(s.config.adapter, '#!/bin/sh\nexit 3\n');
  s.live(apply(step), { action: 'blocked', archiveDigest: step.archiveDigest });
  await assert.rejects(s.tick());
  assert.match(signedReport(s, 1).blockedReason, /^spoke_apply_failed:/);
  s.live({ action: 'noop', archiveDigest: oldDigest });
  await s.tick({ healthProbes: probe(true) });
  assert.equal(signedReport(s, 2).blockedReason, null);
});

test('a heartbeat redirect loop stops the tick with no offline work', async t => {
  const s = await site(t);
  s.cache(apply(s.release()));
  s.reply.status = 200;
  s.reply.handle = (req, res) => res.writeHead(307, { location: req.url }).end();
  await assert.rejects(s.tick(), /307|redirect/);
  assert.deepEqual(s.calls(), []);
});

test('a refused connection still permits the signed cached target', async t => {
  const s = await site(t);
  s.cache(apply(s.release()));
  const closed = createServer().listen(0, '127.0.0.1');
  await once(closed, 'listening');
  const hubUrl = `http://127.0.0.1:${closed.address().port}`;
  await new Promise(resolve => closed.close(resolve));
  assert.equal((await reconcileOnce({ ...s.config, hubUrl })).action, 'offline_applied');
});

test('an invalid Hub URL stops startup and cannot authorize an offline rollout', async t => {
  const s = await site(t);
  s.cache(apply(s.release()));
  const file = join(s.config.archiveCacheDir, 'spoke.json');
  for (const hubUrl of ['not a URL', 'file:///tmp/hub', 'http://', 'http://bad:port', 'https://example.invalid/?query']) {
    const config = { ...s.config, hubUrl };
    write(file, config);
    assert.throws(() => loadSpokeRuntimeConfig({ config: file }, {}), /hubUrl/);
    await assert.rejects(reconcileOnce(config), /hubUrl/);
  }
  assert.deepEqual(s.calls(), []);
});

for (const mode of ['online', 'maintenance']) {
  for (const multi of [false, true]) {
    test(`a maintenance-only suppression respects ${mode} mode for a ${multi ? 'plan' : 'single release'}`, async t => {
      const s = await site(t);
      const directive = multi ? plan(s.release('Engine'), s.release('App', mode)) : apply(s.release('App', mode));
      s.cache(directive);
      const suppressionWindows = [{ daysOfWeek: [0], startHour: 1, durationMinutes: 60, enforceForAll: false }];
      const result = await s.tick({ suppressionWindows });
      assert.equal(result.action, mode === 'online' ? 'offline_applied' : 'offline_deferred');
      assert.equal(s.calls().length, mode === 'maintenance' ? 0 : multi ? 2 : 1);
    });
  }
}

for (const [action, reason] of [
  ['blocked', 'paused'], ['blocked', 'freeze_active'], ['blocked', 'outside_maintenance_window'],
  ['noop', 'paused'], ['noop', 'no_desired_archive_digest'],
]) {
  test(`a ${reason} ${action} after a failed pull withdraws permission and keeps the bundle out`, async t => {
    const s = await site(t);
    const step = s.release('App', 'online', '2.0.0');
    const file = join(s.config.archiveCacheDir, `${step.archiveDigest}.tar.gz`);
    const bytes = readFileSync(file);
    rmSync(file);
    const permitted = apply(step);
    s.live(permitted, permitted);
    await assert.rejects(s.tick(), /404/);
    s.live({ action, reason, ...(reason !== 'no_desired_archive_digest' && { archiveDigest: step.archiveDigest }) });
    await s.tick();
    writeFileSync(file, bytes);
    s.bundle(oldDigest);
    s.disconnect();
    await onceInNewProcess(s.config);
    assert.deepEqual(s.calls(), []);
    assert.equal(s.receipt().digest, oldDigest);
    s.live(permitted);
    assert.equal((await s.tick()).action, 'applied');
    assert.equal(s.receipt().digest, step.archiveDigest);
  });
}

for (const [name, other] of [
  ['Worker permission', { action: 'apply_config', entityId: 'worker-a', product: 'Worker', configOverrides: { threads: 2 } }],
  ['Worker block', { action: 'blocked', entityId: 'worker-a', product: 'Worker' }],
  ['settings gate', { action: 'blocked', entityId: 'worker-a', product: 'Worker', effectiveConfigDigest: oldDigest }],
  ['overlay freeze', { action: 'blocked', kind: 'overlay', product: 'Pack' }],
  ['next App freeze', { action: 'blocked' }],
]) {
  for (const installed of [false, true]) {
    test(`offline after ${name} permits repair only, installed=${installed}`, async t => {
      const s = await site(t);
      const configDir = join(s.config.archiveCacheDir, 'configs');
      const step = s.release('App', 'online', '2.0.0');
      if (installed) s.installed(step.archiveDigest);
      s.cache(apply(step), {
        lastDirectiveAction: 'apply',
        entities: { app: { product: 'App', configOverrides: { level: 'two' }, configAction: 'apply' } },
      });
      const answer = { archiveDigest: other.effectiveConfigDigest ? step.archiveDigest : 'd'.repeat(64), ...other };
      s.live(answer, answer);
      await s.tick({ configDir });
      s.disconnect();
      await onceInNewProcess({ ...s.config, configDir, healthProbes: probe(false) });
      assert.deepEqual(s.calls().map(c => c.digest), installed ? [step.archiveDigest] : []);
      assert.equal(s.receipt().digest, installed ? step.archiveDigest : oldDigest);
      assert.equal(existsSync(join(configDir, 'app', 'config.json')), false);
    });
  }
}

for (const version of ['2.0.0', '3.0.0']) {
  test(`an unstaged Worker ${version} leaves both the old rollout and its settings unapplied`, async t => {
    const s = await site(t);
    const configDir = join(s.config.archiveCacheDir, 'configs');
    const worker = s.release('Worker', 'online', '2.0.0');
    const target = { ...apply(worker), solution: 'App', entityId: 'worker', configOverrides: { level: 'two' } };
    s.live({ action: 'apply_config', entityId: 'app', product: 'App', configOverrides: { level: 'old' } }, target);
    await s.tick({ configDir });
    s.live({
      action: 'blocked', reason: 'entity_artifact_not_staged_on_hub', product: 'Worker', entityId: 'worker',
      productVersion: version, archiveDigest: s.release('Worker', 'online', version).archiveDigest,
      effectiveConfigDigest: oldDigest, artifactPath: null,
    });
    await s.tick({ configDir });
    s.disconnect();
    await onceInNewProcess({ ...s.config, configDir });
    assert.deepEqual(s.calls(), []);
    assert.equal(existsSync(join(configDir, 'worker', 'config.json')), false);
    assert.deepEqual(read(join(configDir, 'app', 'config.json')), { level: 'old' });
  });
}

test('an older independent settings grant survives a later site block', async t => {
  const s = await site(t);
  const configDir = join(s.config.archiveCacheDir, 'configs');
  const worker = { product: 'Worker', entityId: 'worker', configOverrides: { level: 'pending' } };
  s.cache({ action: 'apply_config', ...worker }, { lastDirectiveAction: 'apply_config', entities: { worker } });
  s.live({ action: 'blocked', archiveDigest: oldDigest });
  await s.tick({ configDir });
  s.disconnect();
  await onceInNewProcess({ ...s.config, configDir });
  assert.deepEqual(read(join(configDir, 'worker', 'config.json')), worker.configOverrides);
  assert.deepEqual(s.calls(), []);
});

for (const [name, respond, error, attempts = 1] of [
  ['no directive', res => res.end('{"status":"ok"}'), /Invalid Hub heartbeat/],
  ['Hub unavailable', res => res.writeHead(503).end('offline'), /Post-config heartbeat failed \(503\)/],
  ['connection closed', res => res.socket.destroy(), /fetch failed|socket hang up|ECONNRESET/, 2],
]) {
  test(`a failed post-config reply preserves the published receipt on ${name}`, async t => {
    const s = await site(t);
    const configDir = join(s.config.archiveCacheDir, 'configs');
    const change = level => ({ action: 'apply_config', entityId: 'app', product: 'App', configOverrides: { level } });
    s.live(change('old'));
    await s.tick({ configDir });
    const start = s.reports.length;
    let count = 0;
    s.reply.handle = (_req, res) => {
      if (++count === 1) return res.end(JSON.stringify({ directive: change('new') }));
      if (count <= 1 + attempts) return respond(res);
      res.writeHead(503).end();
    };
    await assert.rejects(s.tick({ configDir }), error);
    const file = join(configDir, 'app', 'config.json');
    assert.deepEqual(read(file), { level: 'new' });
    const digest = createHash('sha256').update(readFileSync(file)).digest('hex');
    const receipt = s.receipt();
    assert.equal(receipt.entities.app.configDigest, digest);
    assert.equal(receipt.health.status, 'healthy');
    assert.equal(receipt.blockedReason, null);
    assert.equal(s.reports.length - start, 1 + attempts);
    const post = signedReport(s, start + 1);
    if (attempts === 2) assert.deepEqual(s.reports.at(-1), post);
    assert.equal(post.actual.entities.app.configDigest, digest);
    assert.equal(post.health.status, 'healthy');
  });
}

for (const action of ['noop', 'blocked']) {
  test(`a ${action} for the installed digest ${action === 'noop' ? 'preserves' : 'withdraws'} repair permission`, async t => {
    const s = await site(t);
    const target = s.release();
    s.installed(target.archiveDigest);
    s.cache(apply(target));
    s.live({ action, archiveDigest: target.archiveDigest });
    await s.tick();
    s.disconnect();
    await s.tick({ healthProbes: probe(false) });
    assert.equal(s.calls().length, action === 'noop' ? 1 : 0);
  });
}

test('a noop after a temporary block restores repair of the installed digest', async t => {
  const s = await site(t);
  const app = s.release('App', 'online', '2.0.0');
  s.installed(app.archiveDigest, { solutionVersion: app.toVersion });
  s.cache(apply(app));
  s.live({ action: 'blocked', archiveDigest: app.archiveDigest });
  await s.tick();
  s.disconnect();
  await s.tick({ healthProbes: probe(false) });
  assert.deepEqual(s.calls(), []);
  s.live({ action: 'noop', archiveDigest: app.archiveDigest });
  await s.tick();
  s.disconnect();
  await s.tick({ healthProbes: probe(false) });
  assert.deepEqual(s.calls().map(c => c.digest), [app.archiveDigest]);
});

test('a noop for the installed digest cannot authorize installing it again after a local change', async t => {
  const s = await site(t);
  const step = s.release();
  s.installed(step.archiveDigest);
  s.cache(apply(step));
  s.live({ action: 'noop', archiveDigest: step.archiveDigest });
  await s.tick();
  s.installed(oldDigest);
  s.disconnect();
  await s.tick({ healthProbes: probe(false) });
  assert.deepEqual(s.calls(), []);
});

for (const installed of [false, true]) {
  test(`an older cache with a blocked last answer cannot revive the preceding apply, installed=${installed}`, async t => {
    const s = await site(t);
    const step = s.release();
    if (installed) s.installed(step.archiveDigest);
    s.cache(apply(step), { lastDirectiveAction: 'blocked', lastArchiveDigest: step.archiveDigest });
    await s.tick({ healthProbes: probe(false) });
    assert.deepEqual(s.calls(), []);
  });
}

for (const [afterBlock, expectedApp, expectedWorker] of [
  ['no permission', 'old', null],
  ['damaged file', 'damaged', null],
  ['Worker settings', 'old', 'worker'],
  ['App noop', 'new', null],
  ['fresh rollout', 'new', 'worker'],
]) {
  test(`a blocked rollout scopes cached settings across restart with ${afterBlock}`, async t => {
    const s = await site(t);
    const configDir = join(s.config.archiveCacheDir, 'configs');
    const file = id => join(configDir, id, 'config.json');
    const entity = (entityId, product, level) => ({ entityId, product, configOverrides: { level } });
    const app = entity('app', 'App', 'new');
    const worker = entity('worker', 'Worker', 'worker');
    const step = s.release('App', 'online', '2.0.0');
    const target = { ...apply(step), entities: [app, worker] };
    s.live({ action: 'apply_config', ...entity('app', 'App', 'old') });
    await s.tick({ configDir });
    rmSync(join(s.config.archiveCacheDir, `${step.archiveDigest}.tar.gz`));
    s.live(target, target);
    await assert.rejects(s.tick({ configDir }), /404/);
    s.live({ action: 'blocked', archiveDigest: step.archiveDigest });
    assert.equal((await s.tick({ configDir })).action, 'blocked');
    if (afterBlock === 'damaged file') write(file('app'), { level: 'damaged' });
    if (afterBlock === 'Worker settings') {
      s.live({ action: 'apply_config', ...worker });
      assert.equal((await s.tick({ configDir })).action, 'applied_config');
      rmSync(file('worker'));
    }
    if (afterBlock === 'App noop') {
      s.live({ action: 'noop', archiveDigest: oldDigest, entities: [app] });
      await s.tick({ configDir });
    }
    if (afterBlock === 'fresh rollout') {
      s.live(target, target);
      await assert.rejects(s.tick({ configDir }), /404/);
    }
    s.release('App', 'online', '2.0.0');
    s.disconnect();
    const result = await onceInNewProcess({ ...s.config, configDir });
    const allowed = afterBlock === 'fresh rollout';
    assert.equal(s.calls().length, allowed ? 1 : 0, result.error);
    assert.equal(s.receipt().digest, allowed ? step.archiveDigest : oldDigest);
    const level = read(file('app')).level;
    if (afterBlock === 'damaged file') assert.ok(['old', 'damaged'].includes(level), level);
    else assert.equal(level, expectedApp);
    assert.equal(existsSync(file('worker')) ? read(file('worker')).level : null, expectedWorker);
  });
}

test('an older blocked cache with no per-entity permission cannot install new settings after restart', async t => {
  const s = await site(t);
  const configDir = join(s.config.archiveCacheDir, 'configs');
  s.cache({ action: 'blocked', archiveDigest: oldDigest }, {
    lastDirectiveAction: 'blocked',
    entities: { app: { product: 'App', configOverrides: { level: 'new' } } },
  });
  await onceInNewProcess({ ...s.config, configDir });
  assert.equal(existsSync(join(configDir, 'app', 'config.json')), false);
});

test('a block still allows repairing the config digest in the receipt after restart', async t => {
  const s = await site(t);
  const configDir = join(s.config.archiveCacheDir, 'configs');
  s.live({ action: 'apply_config', entityId: 'app', product: 'App', configOverrides: { level: 'old' } });
  await s.tick({ configDir });
  s.live({ action: 'blocked', archiveDigest: oldDigest });
  await s.tick({ configDir });
  const file = join(configDir, 'app', 'config.json');
  write(file, { level: 'damaged' });
  s.disconnect();
  await onceInNewProcess({ ...s.config, configDir });
  assert.deepEqual(read(file), { level: 'old' });
});

for (const [reason, block, targetEntity, stop, later] of [
  ['Worker settings', { entityId: 'worker', product: 'Worker', effectiveConfigDigest: oldDigest }, null, false],
  ['App settings', { entityId: 'app', product: 'App', effectiveConfigDigest: oldDigest }, 'app', false],
  ['another product', { entityId: 'worker', product: 'Worker' }, null, false],
  ['a sibling', { entityId: 'app-b', product: 'App' }, 'app-a', false],
  ['the named entity', { entityId: 'app-a', product: 'App' }, 'app-a', true],
  ['an unstaged entity artifact with settings', {
    entityId: 'app-a', product: 'App', reason: 'entity_artifact_not_staged_on_hub',
    effectiveConfigDigest: oldDigest, artifactPath: null,
  }, 'app-a', true],
  ['the whole product', { entityId: 'app-a', product: 'App' }, null, true],
  ['the site then apply_config', {}, null, true, { action: 'apply_config', entityId: 'w', product: 'Worker' }],
  ['the site then another block', {}, null, true, { action: 'blocked', entityId: 'w', product: 'Worker' }],
]) {
  test(`a keepalive block for ${reason} has the same scope during download and after restart`, async t => {
    const s = await site(t);
    const step = s.release('App', 'online', '2.0.0');
    const target = { ...apply(step), ...(targetEntity && { entityId: targetEntity }) };
    const answer = { action: 'blocked', reason: 'withdrawn_by_hub', archiveDigest: step.archiveDigest, ...block };
    const cfg = duringRollout(s, target, answer, { followUp: later && { ...later, archiveDigest: oldDigest } });
    assert.equal((await s.tick(cfg)).action, stop ? 'blocked' : 'applied');
    assert.equal(s.calls().length, stop ? 0 : 1);
    if (stop) assert.equal(signedReport(s, s.reports.length - 1).health.checks.withdrawn.action, 'blocked');
    s.disconnect();
    const log = join(s.config.archiveCacheDir, '..', 'calls');
    const check = `const fs = require('node:fs'); const log = ${JSON.stringify(log)};
      process.exit(fs.existsSync(log) && fs.readFileSync(log, 'utf8').trim().split('\\n').length > 1 ? 0 : 1)`;
    const result = await onceInNewProcess({ ...s.config, healthProbes: { commands: [{ command: process.execPath, args: ['-e', check] }] } });
    assert.equal(s.calls().length, stop ? 0 : 2, result.error);
    if (!stop) assert.equal(result.action, 'offline_applied');
  });
}

test('only a Hub reply with an action acknowledges an offline failure after restart', async t => {
  const s = await site(t);
  const old = s.release();
  const step = s.release('App', 'online', '2.0.0');
  s.installed(old.archiveDigest);
  s.cache(apply(step));
  const failure = await onceInNewProcess({ ...s.config, rollbackOnFailure: true, healthProbes: failOnDigest(s, step.archiveDigest) });
  assert.equal(failure.action, 'offline_failed');
  const cache = read(s.config.desiredStateCacheFile);
  const pending = s.receipt();
  assert.equal(pending.offlineFailurePending, true);
  s.reply.status = 200;
  for (const body of [{}, { status: 'ok' }, { directive: {} }, { directive: { action: 7 } }]) {
    s.reply.body = JSON.stringify(body);
    await assert.rejects(s.tick(), /directive/);
    assert.deepEqual(read(s.config.desiredStateCacheFile), cache);
    assert.deepEqual(s.receipt(), pending);
  }
  const first = s.reports.length;
  s.reply.body = JSON.stringify({ ingested: true, directive: { action: 'noop', archiveDigest: old.archiveDigest } });
  await onceInNewProcess(s.config);
  await onceInNewProcess(s.config);
  assert.equal(signedReport(s, first).blockedReason, pending.blockedReason);
  assert.deepEqual(signedReport(s, first).health.checks.rollback, pending.health.checks.rollback);
  assert.equal(signedReport(s, first + 1).blockedReason, null);
  assert.equal(signedReport(s, first + 1).health.checks.rollback, undefined);
});

// Pause a real download or adapter until the Spoke has sent two keepalives.
// Seeing the second request proves the first response was consumed.
function duringRollout(s, target, answer, { adapter = false, failPull = false, followUp, envelope } = {}) {
  const ready = join(s.config.archiveCacheDir, 'started');
  const resume = join(s.config.archiveCacheDir, 'resume');
  if (adapter) {
    const code = readFileSync(s.config.adapter, 'utf8');
    writeFileSync(s.config.adapter, code.replace('const sha =', `
fs.writeFileSync(${JSON.stringify(ready)}, '1');
const deadline = Date.now() + 5000;
while (!fs.existsSync(${JSON.stringify(resume)})) {
  if (Date.now() > deadline) process.exit(4);
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
}
const sha =`));
  }
  let held;
  let sent = false;
  let answered = 0;
  const bytes = url => readFileSync(join(s.config.archiveCacheDir, url.split('/').at(-1) + '.tar.gz'));
  s.reply.status = 200;
  s.reply.handle = (req, res) => {
    const resolving = req.url === '/spoke/v1/secrets/resolve';
    if (resolving || req.url.startsWith('/spoke/v1/artifacts/')) {
      if (!resolving && (adapter || envelope)) return res.end(bytes(req.url));
      const timeout = setTimeout(() => res.writeHead(504).end(), 5000);
      held = () => {
        clearTimeout(timeout);
        if (resolving && failPull) res.writeHead(403).end();
        else if (resolving) res.end(JSON.stringify({ envelope }));
        else if (failPull) res.writeHead(404).end();
        else res.end(bytes(req.url));
      };
      return;
    }
    if (!sent) {
      sent = true;
      return res.end(JSON.stringify({ directive: target }));
    }
    req.on('end', () => {
      const report = s.reports.at(-1);
      if (!report.health.checks?._rolloutInProgress) {
        if (answer.action === 'blocked' || answer.reason === 'withdrawn_by_hub') {
          return res.end(JSON.stringify({ directive: followUp ?? answer }));
        }
        return res.writeHead(503).end();
      }
      if (!answered && !(held || existsSync(ready))) return res.end(JSON.stringify({ directive: target }));
      if (answered >= (followUp ? 2 : 1)) {
        held?.();
        held = null;
        if (adapter) writeFileSync(resume, '1');
      }
      const directive = answered++ && followUp ? followUp : answer;
      res.end(JSON.stringify({ directive }));
    });
  };
  return { heartbeatKeepaliveMs: 50 };
}

for (const withCache of [true, false]) {
  for (const timing of ['download', 'between steps', 'running adapter']) {
    for (const action of ['blocked', 'recalled']) {
      test(`${action} during ${timing} respects the rollout boundary, cache=${withCache}`, async t => {
        const s = await site(t);
        const app = s.release('App', 'online', '2.0.0');
        const engine = s.release('Engine', 'online', '2.0.0');
        const prior = s.release('App');
        const priorEngine = s.release('Engine');
        s.installed(prior.archiveDigest, { components: {
          App: { version: '1.0.0', kind: 'solution', archiveDigest: prior.archiveDigest },
          Engine: { version: '1.0.0', kind: 'engine', archiveDigest: priorEngine.archiveDigest },
        } });
        const multi = timing === 'between steps';
        const target = multi ? plan(engine, app) : apply(app);
        const decision = { action, archiveDigest: app.archiveDigest, reason: 'withdrawn_by_hub' };
        const cfg = duringRollout(s, target, decision, { adapter: timing !== 'download' });
        if (!withCache) Object.assign(cfg, { offlineReconcile: false, desiredStateCacheFile: null });
        const result = await s.tick({ ...cfg, rollbackOnFailure: true });
        const started = timing !== 'download';
        const finish = started && action === 'blocked';
        const expected = !started ? [] : multi
          ? [engine, finish ? app : priorEngine]
          : finish ? [app] : [app, prior];
        assert.deepEqual(s.calls().map(c => c.digest), expected.map(r => r.archiveDigest));
        if (started && !finish) assert.equal(s.calls().at(-1).rollback, 'true');
        const installed = finish ? app.archiveDigest : prior.archiveDigest;
        assert.equal(s.receipt().digest, installed);
        assert.equal(s.receipt().components.Engine.archiveDigest, multi && finish ? engine.archiveDigest : priorEngine.archiveDigest);
        assert.equal(result.action, !started ? action : finish ? (multi ? 'applied_plan' : 'applied') : 'rolled_back');
        const report = signedReport(s, s.reports.length - 1);
        assert.equal(report.actual.archiveDigest, installed);
        assert.equal(report.blockedReason, null);
        if (!finish) assert.deepEqual(report.health.checks.withdrawn, decision);
        assert.equal(s.receipt().failedTargetDigest, undefined);
        assert.equal(existsSync(s.config.desiredStateCacheFile), withCache);
      });
    }
  }
}

test('a recall of the completed dependency rolls it back before the main step', async t => {
  const s = await site(t);
  const app = s.release('App', 'online', '2.0.0');
  const engine = s.release('Engine', 'online', '2.0.0');
  const prior = s.release('Engine');
  s.installed(oldDigest, { components: { Engine: { version: '1.0.0', kind: 'engine', archiveDigest: prior.archiveDigest } } });
  const decision = { action: 'recalled', archiveDigest: engine.archiveDigest, reason: 'withdrawn_by_hub' };
  const cfg = duringRollout(s, plan(engine, app), decision, { adapter: true });
  const result = await s.tick({ ...cfg, rollbackOnFailure: true });
  assert.equal(result.action, 'rolled_back');
  assert.deepEqual(s.calls().map(c => c.digest), [engine.archiveDigest, prior.archiveDigest]);
  const report = signedReport(s, s.reports.length - 1);
  assert.deepEqual(report.health.checks.withdrawn, decision);
  assert.equal(report.blockedReason, null);
});

test('a recall with rollback disabled still reports the installed digest and the failure', async t => {
  const s = await site(t);
  const app = s.release('App', 'online', '2.0.0');
  const decision = { action: 'recalled', archiveDigest: app.archiveDigest, reason: 'withdrawn_by_hub' };
  const cfg = duringRollout(s, apply(app), decision, { adapter: true });
  await assert.rejects(s.tick({ ...cfg, rollbackOnFailure: false }), /withdrawn_by_hub/);
  assert.deepEqual(s.calls().map(c => c.digest), [app.archiveDigest]);
  const report = signedReport(s, s.reports.length - 1);
  assert.match(report.blockedReason, /spoke_apply_failed:.*withdrawn_by_hub/);
  assert.equal(report.health.checks.rollback.status, 'disabled');
  assert.equal(report.health.checks.recalled.recalledDigest, app.archiveDigest);
});

for (const [reply, allowed] of [
  ['apply B', true], ['apply C', false], ['noop A', false], ['noop B', false], ['plan B', true],
]) {
  test(`a keepalive version block on B followed by ${reply} checks the held download`, async t => {
    const s = await site(t);
    const app = s.release('App', 'online', '2.0.0');
    const target = apply(app);
    const block = { action: 'blocked', reason: 'freeze', archiveDigest: app.archiveDigest };
    const followUp = {
      'apply B': target,
      'apply C': apply(s.release('App', 'online', '3.0.0')),
      'noop A': { action: 'noop', archiveDigest: oldDigest },
      'noop B': { action: 'noop', archiveDigest: app.archiveDigest },
      'plan B': { ...target, action: 'apply_plan', steps: [{ ...app, order: 1 }] },
    }[reply];
    const result = await s.tick(duringRollout(s, target, block, { followUp }));
    assert.equal(result.action, allowed ? 'applied' : 'blocked');
    assert.deepEqual(s.calls().map(c => c.digest), allowed ? [app.archiveDigest] : []);
    assert.equal(s.receipt().digest, allowed ? app.archiveDigest : oldDigest);
    if (reply === 'apply C') assert.equal(read(s.config.desiredStateCacheFile).directive.archiveDigest, followUp.archiveDigest);
  });
}

// A release can belong to two siblings or to two different dependency plans.
for (const change of ['sibling', 'settings', 'rollback', 'dependency', 'order', 'same plan']) {
  test(`a held rollout needs a matching grant after a freeze: ${change}`, async t => {
    const s = await site(t);
    const { directive, v2 } = workers(s);
    const app = s.release('App', 'online', '2.0.0');
    const pending = plan(v2, app);
    const single = ['sibling', 'settings', 'rollback'].includes(change);
    const target = single ? directive : pending;
    const block = { action: 'blocked', reason: 'freeze', archiveDigest: target.archiveDigest };
    const followUp = {
      sibling: { ...directive, entityId: 'worker-b', entities: [{ ...directive.entities[0], entityId: 'worker-b' }] },
      settings: { ...directive, entities: [{ ...directive.entities[0], configOverrides: { threads: 3 } }] },
      rollback: { ...directive, action: 'rollback' },
      dependency: plan(s.release('Worker', 'online', '3.0.0'), app),
      order: { ...pending, steps: [{ ...app, order: 1 }, { ...v2, order: 2 }] },
      'same plan': pending,
    }[change];
    const configDir = join(s.config.archiveCacheDir, 'configs');
    const result = await s.tick({ ...duringRollout(s, target, block, { followUp }), configDir });
    const allowed = change === 'same plan';
    assert.equal(result.action, allowed ? 'applied_plan' : 'blocked');
    assert.deepEqual(s.calls().map(c => c.digest), allowed ? [v2.archiveDigest, app.archiveDigest] : []);
    assert.equal(existsSync(join(configDir, 'worker-a', 'config.json')), false);
    assert.deepEqual(read(s.config.desiredStateCacheFile).directive, followUp);
    if (change === 'sibling') {
      s.disconnect();
      assert.equal((await s.tick({ configDir })).action, 'offline_applied');
      assert.deepEqual(s.calls().map(c => c.entityId), ['worker-b']);
      assert.equal(existsSync(join(configDir, 'worker-a', 'config.json')), false);
    }
  });
}

for (const change of ['sibling', 'removed settings', 'same grant']) {
  test(`a new grant for the same archive replaces pending rollout settings: ${change}`, async t => {
    const s = await site(t);
    const { directive, v2 } = workers(s);
    const configDir = join(s.config.archiveCacheDir, 'configs');
    const file = id => join(configDir, id, 'config.json');
    s.live({ action: 'apply_config', product: 'App', entityId: 'app', configOverrides: { level: 1 } }, directive);
    assert.equal((await s.tick({ configDir })).action, 'applied_config');
    const next = structuredClone(directive);
    if (change === 'sibling') {
      next.entityId = 'worker-b';
      next.entities[0].entityId = 'worker-b';
      next.entities[0].configOverrides = { threads: 3 };
    }
    if (change === 'removed settings') delete next.entities[0].configOverrides;
    rmSync(join(s.config.archiveCacheDir, `${v2.archiveDigest}.tar.gz`));
    s.live(next, next);
    await assert.rejects(s.tick({ configDir }), /404/);
    s.release('Worker', 'online', '2.0.0');
    s.disconnect();
    assert.equal((await s.tick({ configDir })).action, 'offline_applied');
    assert.deepEqual(s.calls().map(c => c.entityId), [next.entityId]);
    assert.equal(existsSync(file('worker-a')), change === 'same grant');
    if (change === 'same grant') assert.deepEqual(read(file('worker-a')), { threads: 2 });
    if (change === 'sibling') assert.deepEqual(read(file('worker-b')), { threads: 3 });
  });
}

for (const latest of ['other settings', 'rewrite', 'unhealthy noop', 'older blocked grant', 'original grant', 'applied']) {
  test(`a legacy cache grants only the last answer's own settings: ${latest}`, async t => {
    const s = await site(t);
    const { directive, v2, prior } = workers(s);
    const configDir = join(s.config.archiveCacheDir, 'configs');
    const file = join(configDir, 'worker-a', 'config.json');
    const configOverrides = { threads: 2 };
    const configDigest = createHash('sha256').update(canonicalJson(configOverrides)).digest('hex');
    const worker = { ...directive.entities[0], archiveDigest: v2.archiveDigest, configDigest };
    const cache = {
      lastDirectiveAction: 'apply_config', lastArchiveDigest: oldDigest,
      entities: { 'worker-a': worker },
    };
    if (latest === 'original grant') cache.lastDirectiveAction = 'apply';
    if (latest === 'unhealthy noop') cache.lastDirectiveAction = 'noop';
    if (latest === 'older blocked grant') {
      cache.lastDirectiveAction = 'blocked';
      cache.lastBinaryAction = 'apply';
      worker.configAction = 'apply';
    }
    s.cache(directive, cache);
    if (latest === 'applied') s.installed(oldDigest, { entities: { 'worker-a': { ...prior, configDigest } } });
    else {
      mkdirSync(join(configDir, 'worker-a'), { recursive: true });
      write(file, { threads: 1 });
    }
    if (latest === 'rewrite') {
      s.live({ action: 'blocked', archiveDigest: oldDigest, reason: 'license' });
      assert.equal((await s.tick({ configDir })).action, 'blocked');
      s.disconnect();
    }
    await s.tick({ configDir });
    assert.deepEqual(s.calls().map(c => c.entityId), latest === 'original grant' ? ['worker-a'] : []);
    assert.deepEqual(read(file), ['original grant', 'applied'].includes(latest) ? configOverrides : { threads: 1 });
  });
}

for (const confirmed of [false, true]) {
  test(`a noop lifts a cached secondary recall only with a digest: confirmed=${confirmed}`, async t => {
    const s = await site(t);
    const { v1 } = workers(s);
    const configDir = join(s.config.archiveCacheDir, 'configs');
    const file = join(configDir, 'worker-a', 'config.json');
    const worker = { entityId: 'worker-a', product: 'Worker', archiveDigest: v1.archiveDigest };
    s.live({ ...worker, action: 'apply_config', configOverrides: { threads: 1 } }, { ...worker, ...recall(v1.archiveDigest) });
    assert.equal((await s.tick({ configDir })).action, 'applied_config');
    s.live(confirmed ? { action: 'noop', reason: 'in_sync', archiveDigest: oldDigest }
      : { action: 'noop', reason: 'no_desired_archive_digest' });
    await s.tick({ configDir });
    rmSync(file);
    s.disconnect();
    const result = await s.tick({ configDir });
    assert.equal(result.action, confirmed ? 'offline_config_applied' : 'offline_deferred');
    if (!confirmed) assert.equal(result.reason, 'recalled');
    assert.equal(existsSync(file), confirmed);
    assert.deepEqual(s.calls(), []);
  });
}

test('a different apply during the download waits until the next tick', async t => {
  const s = await site(t);
  const app = s.release('App', 'online', '2.0.0');
  const next = s.release('App', 'online', '3.0.0');
  const cfg = duringRollout(s, apply(app), apply(next));
  await assert.rejects(s.tick(cfg), /Post-rollout heartbeat failed \(503\)/);
  assert.deepEqual(s.calls().map(c => c.digest), [app.archiveDigest]);
  assert.equal(s.receipt().digest, app.archiveDigest);
  assert.equal(read(s.config.desiredStateCacheFile).directive.archiveDigest, next.archiveDigest);
});

for (const failure of ['pull', 'adapter', 'probe rollback', 'replacement']) {
  test(`a quarantine received mid-rollout follows the installed digest through ${failure}`, async t => {
    const s = await site(t);
    const old = s.release();
    s.installed(old.archiveDigest);
    const app = s.release('App', 'online', '2.0.0');
    const cfg = duringRollout(s, apply(app), recall(old.archiveDigest), { failPull: failure === 'pull' });
    if (failure === 'adapter') writeFileSync(s.config.adapter, '#!/bin/sh\nexit 3\n');
    if (failure === 'probe rollback') {
      const result = await s.tick({ ...cfg, rollbackOnFailure: true, healthProbes: failOnDigest(s, app.archiveDigest) });
      assert.equal(result.action, 'rolled_back');
    } else {
      await assert.rejects(s.tick(cfg), failure === 'pull' ? /404/ : failure === 'replacement' ? /Post-rollout heartbeat failed/ : /3/);
    }
    const receipt = s.receipt();
    const failureReport = signedReport(s, s.reports.length - 1);
    const index = s.reports.length;
    s.live({ action: 'noop', archiveDigest: receipt.digest });
    await onceInNewProcess({ ...s.config, healthProbes: probe(true) });
    const first = signedReport(s, index);
    if (failure === 'replacement') {
      assert.equal(receipt.digest, app.archiveDigest);
      for (const doc of [receipt, first, failureReport]) assert.equal(doc.health.checks?.recalled, undefined);
      return;
    }
    assert.equal(receipt.digest, old.archiveDigest);
    for (const doc of [receipt, first, failureReport]) {
      assert.equal(doc.health.checks?.recalled?.recalledDigest, old.archiveDigest);
      assert.equal(doc.health.status, 'unhealthy');
    }
    assert.match(failureReport.blockedReason, /auto_rolled_back|spoke_apply_failed|pull_failed/);
    assert.equal(s.receipt().health.checks?.recalled, undefined);
  });
}

test('a recall in the acknowledgement retires the offline failure and keeps the new quarantine', async t => {
  const s = await site(t);
  const next = s.release('App', 'online', '2.0.0');
  s.cache(apply(next));
  writeFileSync(s.config.adapter, '#!/bin/sh\nexit 3\n');
  assert.equal((await s.tick()).action, 'offline_failed');
  const first = s.reports.length;
  s.live(recall(oldDigest), recall(oldDigest), recall(oldDigest));
  await s.tick({ healthProbes: probe(true) });
  await onceInNewProcess({ ...s.config, healthProbes: probe(true) });
  assert.match(signedReport(s, first).blockedReason, /^spoke_apply_failed:/);
  assert.ok(signedReport(s, first).health.checks.rollback);
  for (const doc of [s.receipt(), signedReport(s, s.reports.length - 1)]) {
    assert.equal(doc.health.checks.rollback, undefined);
    assert.equal(doc.health.checks.recalled.recalledDigest, oldDigest);
    assert.match(doc.blockedReason, /^recalled_quarantined:/);
  }
});

test('a configuration update cannot lift a binary quarantine', async t => {
  const s = await site(t);
  s.live(recall(oldDigest), recall(oldDigest));
  await s.tick();
  s.live({ action: 'apply_config', entityId: 'app', product: 'App', configOverrides: { replicas: 2 } });
  await s.tick({ configDir: join(s.config.archiveCacheDir, 'config') });
  for (const doc of [s.receipt(), signedReport(s, s.reports.length - 1)]) {
    assert.match(doc.blockedReason, /^recalled_quarantined:/);
    assert.equal(doc.health.status, 'unhealthy');
    assert.equal(doc.health.checks.recalled.recalledDigest, oldDigest);
  }
});

for (const code of ['CERT_HAS_EXPIRED', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'ENETDOWN', 'EPIPE', 'UND_ERR_BODY_TIMEOUT']) {
  test(`a heartbeat with no response can use verified local work on ${code}`, async t => {
    const s = await site(t);
    const next = s.release();
    s.cache(apply(next));
    t.mock.method(globalThis, 'fetch', async () => {
      throw new TypeError('fetch failed', { cause: Object.assign(new Error(code), { code }) });
    });
    assert.equal((await reconcileOnce(s.config)).action, 'offline_applied');
    assert.deepEqual(s.calls().map(call => call.digest), [next.archiveDigest]);
  });
}

test('an HTTPParserError without a code cannot start offline work', async t => {
  const s = await site(t);
  s.cache(apply(s.release()));
  const cause = Object.assign(new Error('invalid HTTP response'), { name: 'HTTPParserError' });
  t.mock.method(globalThis, 'fetch', async () => { throw new TypeError('fetch failed', { cause }); });
  await assert.rejects(reconcileOnce(s.config), error => error.cause === cause);
  assert.deepEqual(s.calls(), []);
});

for (const protocol of ['non-HTTP', 'malformed JSON']) {
  test(`a ${protocol} heartbeat response stops the tick with no offline work`, async t => {
    const s = await site(t);
    s.cache(apply(s.release()));
    s.reply.status = 200;
    s.reply.handle = (req, res) => {
      if (protocol === 'non-HTTP') res.socket.end('unrecognized protocol\r\n');
      else res.end('not json');
    };
    await assert.rejects(s.tick(), error => protocol === 'non-HTTP'
      ? error.cause?.name === 'HTTPParserError' || /^HPE_/.test(error.cause?.code)
      : error.statusCode === 200);
    assert.deepEqual(s.calls(), []);
  });
}

test('a revoked download and matching recall before apply report the withdrawal', async t => {
  const s = await site(t);
  const app = s.release('App', 'online', '2.0.0');
  const decision = { action: 'recalled', archiveDigest: app.archiveDigest, reason: 'withdrawn_by_hub' };
  const cfg = duringRollout(s, apply(app), decision, { failPull: true });
  const result = await s.tick(cfg);
  assert.equal(result.action, 'recalled');
  assert.deepEqual(s.calls(), []);
  const report = signedReport(s, s.reports.length - 1);
  assert.equal(report.blockedReason, null);
  assert.deepEqual(report.health.checks.withdrawn, decision);
});

test('the Hub can clear only the failed target without advancing the resume generation', async t => {
  const s = await site(t);
  const step = s.release('App', 'online', '2.0.0');
  s.installed(oldDigest, { failedTargetDigest: step.archiveDigest, lastResumeGeneration: 4 });
  const directive = { ...apply(step), resumeGeneration: 4 };
  s.live({ ...directive, clearedFailedTargetDigest: oldDigest });
  await s.tick();
  assert.equal(s.receipt().failedTargetDigest, step.archiveDigest);
  assert.deepEqual(s.calls(), []);
  s.live({ ...directive, clearedFailedTargetDigest: step.archiveDigest });
  assert.equal((await s.tick()).action, 'applied');
  assert.deepEqual(s.calls().map(c => c.digest), [step.archiveDigest]);
  assert.equal(s.receipt().failedTargetDigest, undefined);
  assert.equal(s.receipt().lastResumeGeneration, 4);
});

for (const adapter of [false, true]) {
  test(`an outstanding recall survives a newer apply during ${adapter ? 'Engine' : 'download'}`, async t => {
    const s = await site(t);
    const engine = s.release('Engine', 'online', '2.0.0');
    const prior = s.release('Engine');
    const app = s.release('App', 'online', '2.0.0');
    s.installed(oldDigest, { components: { Engine: { version: '1.0.0', kind: 'engine', archiveDigest: prior.archiveDigest } } });
    const recall = { action: 'recalled', archiveDigest: app.archiveDigest, reason: 'withdrawn_by_hub' };
    const followUp = apply(s.release('App', 'online', '3.0.0'));
    const cfg = duringRollout(s, adapter ? plan(engine, app) : apply(app), recall, { adapter, followUp });
    const result = await s.tick({ ...cfg, rollbackOnFailure: true });
    assert.equal(result.action, adapter ? 'rolled_back' : 'recalled');
    assert.deepEqual(s.calls().map(c => c.digest), adapter ? [engine.archiveDigest, prior.archiveDigest] : []);
    const report = signedReport(s, s.reports.length - 1);
    assert.deepEqual(report.health.checks.withdrawn, recall);
    assert.equal(report.blockedReason, null);
    assert.equal(s.receipt().digest, oldDigest);
  });
}

for (const [action, refused] of [['blocked', false], ['recalled', false], ['blocked', true]]) {
  test(`${action} during secret resolution leaves the previous files in place, refused=${refused}`, async t => {
    const s = await site(t);
    const configDir = join(s.config.archiveCacheDir, 'config');
    const secretsDir = join(s.config.archiveCacheDir, 'secrets');
    const before = [
      [configDir, 'App', 'config.json'], [configDir, 'App', '.config-meta.json'],
      [secretsDir, 'App', 'token'], [secretsDir, 'App', '.secret-digests.json'],
    ].map(([root, id, file]) => {
      mkdirSync(join(root, id), { recursive: true });
      const name = join(root, id, file);
      writeFileSync(name, 'previous');
      return name;
    });
    const app = s.release('App', 'online', '2.0.0');
    const secret = { name: 'token', version: 1, value: 'next', digest: createHash('sha256').update('next').digest('hex') };
    const decryptionKek = 'ab'.repeat(32);
    const envelope = sealSecretEnvelope({
      installationId: s.config.installationId, entityId: 'App', secrets: [secret], kek: decryptionKek,
    });
    const target = { ...apply(app), configOverrides: { concurrency: 3 }, secretRefs: [{ name: secret.name }],
      secretDigests: { token: secret.digest } };
    const stop = { action, archiveDigest: app.archiveDigest, reason: 'withdrawn_by_hub' };
    const cfg = duringRollout(s, target, stop, { envelope, failPull: refused });
    const result = await s.tick({ ...cfg, configDir, secretsDir, decryptionKek });
    assert.equal(result.action, action);
    assert.deepEqual(s.calls(), []);
    assert.deepEqual(before.map(file => readFileSync(file, 'utf8')), before.map(() => 'previous'));
    const report = signedReport(s, s.reports.length - 1);
    assert.equal(report.blockedReason, null);
    assert.deepEqual(report.health.checks.withdrawn, stop);
  });
}
