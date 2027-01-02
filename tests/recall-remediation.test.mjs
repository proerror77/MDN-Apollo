import assert from 'node:assert/strict';
import { once } from 'node:events';
import { appendFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { buildFleetReport } from '../fleet-report.mjs';
import { generateLicenseKeyPair, issueLicense } from '../license.mjs';
import { rolloutSite } from './rollout-site.mjs';
import { failOnDigest, keyPair } from './spoke-fixture.mjs';

const plan = { metadata: { App3: { dependencies: { Engine: '3.0.0' } } } };

async function onApp2(t, options) {
  const s = await rolloutSite(t, options);
  await s.want('App2');
  assert.equal((await s.tick()).action, 'applied');
  assert.equal(s.installed().App, 'App2');
  return s;
}

async function recallWithoutFallback(s) {
  for (const name of ['App0.9', 'App1', 'App2']) await s.recall(name);
}

async function updateToApp3(s, calls = ['App3']) {
  const result = await s.tick();
  assert.deepEqual(s.calls(), calls);
  assert.equal(result.directive.action, calls.length === 1 ? 'apply' : 'apply_plan');
  assert.equal(s.installed().App, 'App3');
  assert.equal(s.receipt().digest, s.digest('App3'));
  const status = await s.status();
  assert.equal(status.actual.archiveDigest, s.digest('App3'));
  assert.equal(status.healthStatus, 'healthy');
  assert.equal(status.paused, false);
}

async function fallbackToApp1(s) {
  const result = await s.tick();
  assert.equal(result.directive.action, 'rollback');
  assert.deepEqual(s.calls(), ['App1 back']);
  assert.equal(s.receipt().digest, s.digest('App1'));
}

test('a recalled App without a fallback can move straight to a newer target', async t => {
  const s = await onApp2(t);
  await recallWithoutFallback(s);
  await s.want('App3');
  await updateToApp3(s);
});

test('quarantine waits for an explicit newer target and resume', async t => {
  const s = await onApp2(t);
  await recallWithoutFallback(s);
  assert.equal((await s.tick()).quarantined, true);
  assert.equal((await s.status()).paused, true);
  await s.want('App3');
  assert.equal((await s.tick()).quarantined, true);
  assert.deepEqual(s.calls(), []);
  await s.resume();
  await updateToApp3(s);
});

test('an irreversible recalled App can move forward without trying a rollback', async t => {
  const s = await onApp2(t, { irreversible: 'App2' });
  await s.recall('App2');
  await s.want('App3');
  await updateToApp3(s);
});

test('a replacement for an App signed by a revoked key goes before a safe fallback', async t => {
  const s = await onApp2(t);
  await s.registry.addPublisherKey({ keyId: 'next', publicKeyPem: s.config.publisherPublicKeys.next });
  await s.registry.revokePublisherKey('next');
  await s.want('App3');
  await updateToApp3(s);
});

test('a recalled App moves forward with its required Engine step first', async t => {
  const s = await onApp2(t, plan);
  await s.recall('App2');
  await s.want('App3');
  await updateToApp3(s, ['Engine3', 'App3']);
  assert.equal(s.installed().Engine, 'Engine3');
});

test('after a failed replacement the next poll rolls back the recalled App and holds the replacement until resume', async t => {
  const s = await onApp2(t);
  await s.recall('App2');
  await s.want('App3');
  assert.equal((await s.tick(['fail'])).action, 'rolled_back');
  assert.deepEqual(s.calls(), ['App3', 'App2 back']);
  assert.equal(s.receipt().digest, s.digest('App2'));
  await fallbackToApp1(s);
  assert.equal((await s.status()).failedTargetDigest, s.digest('App3'));
  const refused = await s.tick();
  assert.match(refused.directive.reason, /circuit_breaker/);
  assert.deepEqual(s.calls(), []);
  await s.resume();
  await updateToApp3(s);
});

async function failDownload(s) {
  const file = join(s.artifactDir, s.digest('App3') + '.tar.gz');
  writeFileSync(file, 'corrupt');
  await assert.rejects(s.tick(), /Artifact pull failed \(500\)/);
  assert.deepEqual(s.calls(), []);
  assert.equal(s.reports().at(-1).health.checks.pullError.targetDigest, s.digest('App3'));
  writeFileSync(file, 'App3');
}

test('a failed download of the replacement leads to the recall fallback on the next poll', async t => {
  const s = await onApp2(t);
  await s.recall('App2');
  await s.want('App3');
  await failDownload(s);
  await fallbackToApp1(s);
});

test('a frozen newer target waits until after the recall fallback and the end of the freeze', async t => {
  const s = await onApp2(t);
  await s.recall('App2');
  await s.want('App3');
  const freeze = await s.registry.createFreeze({ scope: 'product:App', reason: 'hold' });
  await fallbackToApp1(s);
  await s.registry.liftFreeze(freeze.id);
  await updateToApp3(s);
});

// Hold the download before the Spoke consumes the body, or keep the adapter
// running. All artifact requests and signed heartbeats still go to the Hub.
async function changeDuring(s, phase, change, target = 'App3') {
  const gate = createServer();
  gate.listen(0, '127.0.0.1');
  await once(gate, 'listening');
  const url = `http://127.0.0.1:${gate.address().port}/`;
  let preload;
  if (phase === 'download') {
    preload = `
      const request = globalThis.fetch;
      let first = true;
      globalThis.fetch = async (...args) => {
        const response = await request(...args);
        if (first && response.ok && response.url.includes('/spoke/v1/artifacts/')) {
          first = false;
          await request('${url}', { signal: AbortSignal.timeout(15000) });
        }
        return response;
      };`;
  } else {
    appendFileSync(s.config.adapter, `
      if (name === '${target}') require('node:http').get('${url}', res => res.resume())
        .setTimeout(15000, () => process.exit(5));`);
  }
  async function waitForDecision() {
    const [, res] = await once(gate, 'request', { signal: AbortSignal.timeout(15000) });
    try {
      await change();
      const start = s.reports().length;
      const deadline = Date.now() + 10000;
      const inProgress = r => r.health.checks?._rolloutInProgress?.targetDigest === s.digest(target);
      // Keepalives are serial. The second proves the first answer was consumed.
      while (s.reports().slice(start).filter(inProgress).length < 2) {
        assert.ok(Date.now() < deadline, `missing keepalives for ${target} during ${phase}`);
        await delay(10);
      }
    } finally {
      res.end();
    }
  }
  try {
    const [, result] = await Promise.all([waitForDecision(), s.tick([], { heartbeatKeepaliveMs: 100 }, preload)]);
    return result;
  } finally {
    gate.close();
  }
}

function holdReplacement(s, event) {
  if (event === 'freeze') return s.registry.createFreeze({ scope: 'product:App', reason: 'hold' });
  if (event === 'pause') return s.registry.pause('site', 'operator hold');
  return s.recall(event === 'Engine recall' ? 'Engine3' : 'App3');
}

async function heldRollback(t, event, noFallback = false) {
  // Revoking App 3's key must leave App 1 available as a fallback.
  const s = await rolloutSite(t, { nextKeyVersion: 3 });
  await s.want('App3');
  await updateToApp3(s);
  await s.want('App2');
  assert.equal((await s.tick()).action, 'applied');
  if (noFallback) await recallWithoutFallback(s);
  else await s.recall('App2');
  await s.want('App3');
  const hold = await holdReplacement(s, event);
  rmSync(join(s.config.archiveCacheDir, s.digest('App3') + '.tar.gz'));
  return { s, lift: () => event === 'freeze' ? s.registry.liftFreeze(hold.id) : s.resume() };
}

async function withdrawnRollback(s, target, change, action) {
  const result = await changeDuring(s, 'download', change, target);
  assert.ok(s.reports().some(r => r.health.checks?._rolloutInProgress?.action === 'rollback'));
  assert.deepEqual(s.calls(), []);
  assert.equal(result.action, action);
  assert.equal(result.directive.archiveDigest, s.digest(target));
  assert.equal(s.installed().App, 'App2');
  assert.equal(s.receipt().digest, s.digest('App2'));
}

for (const event of ['freeze', 'pause']) {
  test('a rollback to the desired App survives a slow download under ' + event, async t => {
    const { s } = await heldRollback(t, event);
    const result = await changeDuring(s, 'download', () => {});
    assert.ok(s.reports().some(r => r.health.checks?._rolloutInProgress?.action === 'rollback'));
    assert.equal(result.directive.action, 'rollback');
    assert.deepEqual(s.calls(), ['App3 back']);
    assert.equal(s.installed().App, 'App3');
    assert.equal(s.receipt().digest, s.digest('App3'));
  });

  test('a replacement adapter finishes when the ' + event + ' reason mentions the old recall', async t => {
    const s = await onApp2(t);
    await s.recall('App2');
    await s.want('App3');
    const reason = 'App 2 was recalled';
    const result = await changeDuring(s, 'adapter', () => event === 'pause'
      ? s.registry.pause('site', reason)
      : s.registry.createFreeze({ scope: 'product:App', reason }));
    assert.equal(result.action, 'applied');
    assert.deepEqual(s.calls(), ['App3']);
    assert.equal(s.installed().App, 'App3');
    assert.equal(s.receipt().digest, s.digest('App3'));
  });
}

for (const withdrawal of ['recall', 'key revocation']) {
  for (const [event, liftHold, noFallback] of [
    ['freeze', false, false],
    ['pause', true, false],
    ['freeze', true, true],
    ['pause', false, true],
  ]) {
    const scenario = `${withdrawal}, ${event} ${liftHold ? 'lifted' : 'held'}, ${noFallback ? 'no fallback' : 'fallback'}`;
    test('a rollback download stops on ' + scenario, async t => {
      const { s, lift } = await heldRollback(t, event, noFallback);
      const recall = withdrawal === 'recall';
      if (!recall) await s.registry.addPublisherKey({ keyId: 'next', publicKeyPem: s.config.publisherPublicKeys.next });
      await withdrawnRollback(s, 'App3', async () => {
        if (recall) await s.recall('App3');
        else await s.registry.revokePublisherKey('next');
        if (liftHold) await lift();
      }, recall ? 'recalled' : 'blocked');
      if (noFallback) {
        const next = await s.tick();
        assert.equal(next.quarantined, true);
        assert.equal(next.directive.archiveDigest, s.digest('App2'));
        assert.deepEqual(s.calls(), []);
        assert.equal(s.installed().App, 'App2');
      } else {
        await fallbackToApp1(s);
        assert.equal(s.installed().App, 'App1');
      }
    });
  }
}

test('a rollback download stops on recall of a fallback different from the desired release', async t => {
  const s = await onApp2(t);
  await s.recall('App2');
  rmSync(join(s.config.archiveCacheDir, s.digest('App1') + '.tar.gz'));
  await withdrawnRollback(s, 'App1', () => s.recall('App1'), 'recalled');
  const next = await s.tick();
  assert.equal(next.directive.action, 'rollback');
  assert.deepEqual(s.calls(), ['App0.9 back']);
  assert.equal(s.installed().App, 'App0.9');
  assert.equal(s.receipt().digest, s.digest('App0.9'));
});

for (const event of ['freeze', 'pause', 'recall', 'Engine recall']) {
  test(`replacement download stops on ${event} before any adapter call, then recovers`, async t => {
    const s = await onApp2(t, event === 'Engine recall' ? plan : {});
    await s.recall('App2');
    await s.want('App3');
    const result = await changeDuring(s, 'download', () => holdReplacement(s, event));
    assert.deepEqual(s.calls(), []);
    assert.equal(result.postReport.health.checks.withdrawn.archiveDigest, s.digest('App3'));
    assert.equal(s.installed().App, 'App2');
    assert.equal(s.receipt().digest, s.digest('App2'));
    await fallbackToApp1(s);
  });
}

for (const event of ['freeze', 'pause', 'recall']) {
  test(`replacement adapter ${event === 'recall' ? 'rolls back' : 'finishes'} on ${event}`, async t => {
    const s = await onApp2(t);
    await s.recall('App2');
    await s.want('App3');
    const result = await changeDuring(s, 'adapter', () => holdReplacement(s, event));
    if (event === 'recall') {
      assert.deepEqual(s.calls(), ['App3', 'App2 back']);
      assert.equal(result.action, 'rolled_back');
      assert.equal(s.installed().App, 'App2');
      assert.equal(s.receipt().digest, s.digest('App2'));
      await fallbackToApp1(s);
    } else {
      assert.deepEqual(s.calls(), ['App3']);
      assert.equal(result.action, 'applied');
      assert.equal(s.installed().App, 'App3');
      assert.equal(s.receipt().digest, s.digest('App3'));
    }
  });
}

for (const frozen of [false, true]) {
  test(`replacement download finishes after retargeting to App 4, frozen=${frozen}`, async t => {
    const s = await onApp2(t);
    await s.release('App', 4, 'solution');
    await s.recall('App2');
    await s.want('App3');
    const result = await changeDuring(s, 'download', async () => {
      await s.want('App4');
      if (frozen) await holdReplacement(s, 'freeze');
    });
    assert.equal(result.action, 'applied');
    assert.deepEqual(s.calls(), ['App3']);
    assert.equal(s.receipt().digest, s.digest('App3'));
  });
}

test('replacement becoming permitted during a rollback waits for the next poll', async t => {
  const s = await onApp2(t);
  await s.recall('App2');
  await s.want('App3');
  const freeze = await holdReplacement(s, 'freeze');
  const result = await changeDuring(s, 'adapter', () => s.registry.liftFreeze(freeze.id), 'App1');
  assert.equal(result.directive.action, 'rollback');
  assert.deepEqual(s.calls(), ['App1 back']);
  assert.equal(s.receipt().digest, s.digest('App1'));
  await updateToApp3(s);
});

test('a replacement interrupted before recall is ordered again', async t => {
  const s = await onApp2(t);
  await s.want('App3');
  await s.cut();
  assert.equal(s.receipt().rolloutProgress.open[0].archiveDigest, s.digest('App3'));
  await s.recall('App2');
  await updateToApp3(s);
  assert.equal(s.receipt().rolloutProgress, undefined);
});

for (const target of ['App1', 'Pack3', 'Appnightly']) {
  test(`a recall keeps the safe fallback with ${target} as the target`, async t => {
    const s = await onApp2(t);
    if (target === 'Appnightly') await s.release('App', 'nightly', 'solution');
    if (target === 'Pack3') await s.release('Pack', 3, 'agent-pack');
    await s.want(target);
    await s.recall('App2');
    await fallbackToApp1(s);
  });
}

test('a missing dependency archive prevents the newer order and leaves the fallback available', async t => {
  const s = await onApp2(t, plan);
  await s.want('App3');
  await s.recall('App2');
  rmSync(join(s.artifactDir, s.digest('Engine3') + '.tar.gz'));
  await fallbackToApp1(s);
});

test('an expired license blocks the newer target and still permits the recall fallback', async t => {
  const key = generateLicenseKeyPair('license');
  const license = issueLicense({
    customer: 'acme', tenantId: 'acme', edition: 'commercial', gracePeriodHours: 0,
    issuedAt: '2020-01-01T00:00:00Z', notBefore: '2020-01-01T00:00:00Z', expiresAt: '2021-01-01T00:00:00Z',
  }, key.privateKeyPem, 'license');
  const s = await rolloutSite(t, { hubOptions: { license, licenseRequired: true, licensePublicKeys: key.publicKeyPem } });
  await s.want('App3');
  assert.match((await s.tick()).directive.reason, /license_expired/);
  await s.recall('App1');
  assert.equal((await s.tick()).directive.action, 'rollback');
  assert.deepEqual(s.calls(), ['App0.9 back']);
});

async function launchWave(s, sloPolicy, batchSize = 1) {
  const wave = await s.registry.createWave({
    solution: 'App', archiveDigest: s.digest('App3'), batchSizes: [batchSize], soakSeconds: 0, sloPolicy,
  });
  const tick = () => s.registry.tickWave(wave.id);
  assert.equal((await tick()).state, 'rolling');
  assert.equal((await s.status()).desired.archiveDigest, s.digest('App3'));
  return tick;
}

async function halted(s, tick, recalled) {
  const result = await tick();
  assert.equal(result.state, 'halted');
  assert.match(result.haltReason, /batch_0_failure/);
  const status = await s.status();
  assert.equal(status.desired.archiveDigest, s.digest('App2'));
  assert.equal(status.paused, true);
  assert.equal((await s.registry.getRelease(s.digest('App3'))).recalled, recalled);
  return result;
}

test('a wave replaces a recalled App without a fallback and completes', async t => {
  const s = await onApp2(t);
  await recallWithoutFallback(s);
  const tick = await launchWave(s);
  await updateToApp3(s);
  assert.equal((await tick()).state, 'completed');
  assert.equal((await s.registry.getRelease(s.digest('App3'))).recalled, false);
});

test('a failed probe on App 2 halts the wave without recalling App 3 while approval is pending', async t => {
  const s = await onApp2(t);
  await s.registry.registerInstallation({
    installationId: 'site', customer: 'acme', stage: 'production', channel: 'release',
    desiredSolution: 'App', desiredSolutionVersion: '2.0.0', desiredArchiveDigest: s.digest('App2'), requireApproval: true,
  });
  const tick = await launchWave(s);
  const blocked = await s.tick([], { healthProbes: failOnDigest(s, s.digest('App2')) });
  assert.match(blocked.directive.reason, /approved change request/);
  assert.equal((await s.status()).healthStatus, 'unhealthy');
  assert.deepEqual(s.calls(), []);
  await halted(s, tick, false);
});

test('quarantine before any attempt halts a wave without recalling the frozen replacement', async t => {
  const s = await onApp2(t);
  await recallWithoutFallback(s);
  const tick = await launchWave(s);
  await s.registry.createFreeze({ scope: 'product:App', reason: 'hold' });
  assert.equal((await s.tick()).quarantined, true);
  assert.deepEqual(s.calls(), []);
  await halted(s, tick, false);
});

for (const failure of ['App', 'Engine', 'download']) {
  test(`a canary ${failure} failure naming the wave target still recalls it`, async t => {
    const s = await onApp2(t, failure === 'Engine' ? plan : {});
    const tick = await launchWave(s);
    if (failure === 'download') await failDownload(s);
    else {
      await s.tick(['fail']);
      assert.equal(s.calls()[0], failure + '3');
      assert.equal(s.reports().at(-1).health.checks.rollback.targetArchiveDigest, s.digest('App3'));
    }
    await halted(s, tick, true);
  });
}

async function failedReplacement(t, step) {
  const s = await onApp2(t, step === 'Engine' ? plan : {});
  const tick = await launchWave(s);
  await s.recall('App2');
  await s.tick(['fail']);
  assert.equal(s.calls()[0], step + '3');
  await fallbackToApp1(s);
  const status = await s.status();
  assert.equal(status.healthStatus, 'healthy');
  assert.equal(status.failedTargetDigest, s.digest('App3'));
  return { s, tick };
}

for (const step of ['App', 'Engine']) {
  test(`a failed ${step} step recalls App 3 even after a healthy fallback before the wave tick`, async t => {
    const { s, tick } = await failedReplacement(t, step);
    const result = await halted(s, tick, true);
    assert.match(result.haltReason, /failed_wave_release/);
    assert.doesNotMatch(result.haltReason, /healthy/);
  });
}

test('resume clears the failed replacement and lets a successful retry complete the wave', async t => {
  const { s, tick } = await failedReplacement(t, 'App');
  await s.resume();
  assert.equal((await s.status()).failedTargetDigest, null);
  await updateToApp3(s);
  assert.equal((await tick()).state, 'completed');
});

for (const reason of ['auto_rolled_back: App failed', 'foundry_recovery_hold: FOUNDRY_RECOVERY_NOT_VERIFIED']) {
  test(`the Hub records the failed wave target and recalls it for ${reason}`, async t => {
    const s = await onApp2(t);
    const tick = await launchWave(s);
    const rollback = reason.startsWith('auto_rolled_back')
      ? { fullRollback: true, steps: [{ product: 'App', targetArchiveDigest: s.digest('App3') }] }
      : { targetArchiveDigest: s.digest('App3') };
    await s.registry.ingestReport(buildFleetReport({
      ...s.config, healthStatus: 'unhealthy', blockedReason: reason, checks: { rollback },
    }), { requireSignature: true });
    assert.equal((await s.status()).failedTargetDigest, s.digest('App3'));
    await halted(s, tick, true);
  });
}

test('a late failure naming App 2 leaves the App 3 wave rolling', async t => {
  const s = await onApp2(t);
  const tick = await launchWave(s);
  await s.registry.ingestReport(buildFleetReport({
    ...s.config, healthStatus: 'unhealthy', blockedReason: 'auto_rolled_back: previous rollout',
    checks: { rollback: { targetArchiveDigest: s.digest('App2') } },
  }), { requireSignature: true });
  assert.equal((await s.status()).failedTargetDigest, null);
  assert.equal((await tick()).state, 'rolling');
  assert.equal((await s.registry.getRelease(s.digest('App3'))).recalled, false);
});

for (const [target, healthy] of [['App2', false], ['App2', true], ['App3', true], [null, false]]) {
  test(`a recovery hold for ${target ?? 'an unnamed target'} pauses the site, healthy fallback=${healthy}`, async t => {
    const s = await rolloutSite(t);
    await s.tick();
    await s.want('App2');
    const tick = await launchWave(s);
    const hold = await s.registry.ingestReport(buildFleetReport({
      ...s.config, healthStatus: 'unhealthy', blockedReason: 'foundry_recovery_hold: FOUNDRY_RECOVERY_NOT_VERIFIED',
      checks: { rollback: target ? { targetArchiveDigest: s.digest(target) } : {} },
    }), { requireSignature: true });
    assert.equal(hold.autoPaused, true);
    if (healthy) {
      await s.registry.ingestReport(buildFleetReport({ ...s.config, healthStatus: 'healthy' }), { requireSignature: true });
    }
    const status = await s.status();
    assert.equal(status.actual.archiveDigest, s.digest('App1'));
    assert.equal(status.paused, true);
    const result = await tick();
    const matches = target !== 'App2';
    assert.deepEqual([status.failedTargetDigest, result.state, (await s.registry.getRelease(s.digest('App3'))).recalled],
      [matches ? s.digest('App3') : null, matches ? 'halted' : 'rolling', matches]);
  });
}

async function secondSite(s, installationId) {
  const key = keyPair();
  const site = { installationId, customer: 'acme', stage: 'production' };
  await s.registry.registerInstallation({
    ...site, channel: 'release', desiredSolution: 'App', desiredSolutionVersion: '2.0.0',
    desiredArchiveDigest: s.digest('App2'), publicKeyPem: key.publicKey,
  });
  let time = Date.now() - 5000;
  return (name, extra = {}) => s.registry.ingestReport(buildFleetReport({
    ...site, solution: 'App', solutionVersion: s.releases[name].version, archiveDigest: s.digest(name),
    reportedAt: new Date(++time).toISOString(), healthStatus: 'healthy', privateKeyPem: key.privateKey, ...extra,
  }), { requireSignature: true });
}

for (const id of ['aaa', 'zzz']) {
  test(`the wave recalls failed App 3 even when ${id} is unhealthy on App 2`, async t => {
    const s = await onApp2(t);
    const report = await secondSite(s, id);
    await report('App2');
    const tick = await launchWave(s, undefined, 2);
    await report('App2', { healthStatus: 'unhealthy' });
    await s.tick(['fail']);
    const result = await halted(s, tick, true);
    assert.match(result.haltReason, /^batch_0_failure:site:/);
    assert.equal((await s.registry.statusOne(id)).desired.archiveDigest, s.digest('App2'));
  });
}

test('an unhealthy site already running the canary release recalls it without a named failure', async t => {
  const s = await onApp2(t);
  const tick = await launchWave(s);
  await updateToApp3(s);
  await s.tick([], { healthProbes: failOnDigest(s, s.digest('App3')) });
  assert.equal((await s.status()).healthStatus, 'unhealthy');
  await halted(s, tick, true);
});

test('an installed copy of the canary counts even when the main report still names App 2', async t => {
  const s = await onApp2(t);
  const tick = await launchWave(s);
  await s.registry.ingestReport(buildFleetReport({
    ...s.config, healthStatus: 'unhealthy', entities: { copy: s.releases.App3 },
  }), { requireSignature: true });
  assert.equal((await s.status()).actual.archiveDigest, s.digest('App2'));
  await halted(s, tick, true);
});

for (const name of ['App3', 'App1']) {
  test(`an unhealthy report with an open copy of ${name} recalls only a matching canary`, async t => {
    const s = await onApp2(t);
    const tick = await launchWave(s);
    await s.registry.ingestReport(buildFleetReport({
      ...s.config, solutionVersion: '2.0.0', archiveDigest: s.digest('App2'), healthStatus: 'unhealthy',
      checks: { _rolloutInProgress: { open: [{ product: 'App', archiveDigest: s.digest(name) }] } },
    }), { requireSignature: true });
    await halted(s, tick, name === 'App3');
  });
}

const withMetrics = s => ({ healthProbes: { http: [{ url: s.config.hubUrl + '/health' }] } });
const withoutMetrics = { healthProbes: { commands: [{ command: process.execPath, args: ['-e', 'process.exit(0)'] }] } };

const expectedCandidate = 'c'.repeat(64);
const otherCandidate = 'd'.repeat(64);

async function candidateWave(t, candidate, { errorRate = 0.9, blockedReason, firstCandidate = expectedCandidate } = {}) {
  const provenance = {
    candidate_digest: expectedCandidate, proposal_id: 'app-proposal', eval_run_id: 'app-eval',
    delivery_mode: 'behavior_config_only',
  };
  const s = await onApp2(t, { metadata: { App3: { evolve_provenance: provenance } } });
  const report = await secondSite(s, 'other');
  await report('App2');
  const wave = await s.registry.createWave({
    solution: 'App', archiveDigest: s.digest('App3'), batchSizes: [2], soakSeconds: 0,
    expected_candidate_digest: expectedCandidate, sloPolicy: { maxErrorRate: 0.1 },
  });
  const tick = () => s.registry.tickWave(wave.id);
  assert.equal((await tick()).state, 'rolling');
  await s.registry.ingestReport(buildFleetReport({
    ...s.config, solutionVersion: '3.0.0', archiveDigest: s.digest('App3'), active_candidate_digest: firstCandidate,
    healthStatus: 'healthy', metrics: { errorRate: 0 },
  }), { requireSignature: true });
  await report('App3', { active_candidate_digest: candidate, metrics: { errorRate }, blockedReason });
  const before = await s.registry.getWave(wave.id);
  const { liveEvaluation } = await s.registry.getWaveSloReport(wave.id);
  assert.deepEqual(await s.registry.getWave(wave.id), before);
  return { s, report, tick, liveEvaluation };
}

for (const [first, second] of [[expectedCandidate, otherCandidate], [expectedCandidate, expectedCandidate], [otherCandidate, otherCandidate]]) {
  const matches = [first, second].filter(candidate => candidate === expectedCandidate).length;
  test(`App 3 archive errors breach the SLO with ${matches} of 2 sites on the expected candidate`, async t => {
    const { s, tick, liveEvaluation } = await candidateWave(t, second, { firstCandidate: first });
    assert.equal(liveEvaluation.verdict, 'breach');
    assert.equal(liveEvaluation.canary.sampleCount, 2);
    const result = await tick();
    assert.equal(result.sloEvaluation?.verdict, 'breach');
    assert.equal(result.sloEvaluation.canary.sampleCount, 2);
    assert.equal(result.state, 'halted');
    assert.match(result.haltReason, /^batch_0_slo_breach:/);
    assert.equal((await s.registry.getRelease(s.digest('App3'))).recalled, true);
  });
}

test('App 3 archive metrics count while the other site waits for the expected candidate', async t => {
  const { report, tick, liveEvaluation } = await candidateWave(t, otherCandidate, { errorRate: 0 });
  assert.equal(liveEvaluation.canary.sampleCount, 2);
  const result = await tick();
  const other = result.targets.find(target => target.installationId === 'other');
  assert.equal(other.state, 'rolling');
  assert.equal(other.healthySinceMs, null);
  assert.equal(result.sloEvaluation.verdict, 'pass');
  assert.equal(result.sloEvaluation.canary.sampleCount, 2);
  await report('App3', { active_candidate_digest: expectedCandidate, metrics: { errorRate: 0 } });
  assert.equal((await tick()).state, 'completed');
});

test('App 3 archive metrics exclude a healthy but blocked site that halts the wave', async t => {
  const { tick, liveEvaluation } = await candidateWave(t, expectedCandidate, { blockedReason: 'operator hold' });
  assert.equal(liveEvaluation.verdict, 'pass');
  assert.equal(liveEvaluation.canary.sampleCount, 1);
  const result = await tick();
  assert.equal(result.state, 'halted');
  assert.match(result.haltReason, /^batch_0_failure:other:operator hold/);
});

for (const id of ['aaa', 'zzz']) {
  for (const priorPass of [false, true]) {
    for (const breach of [true, false]) {
      test(`an old-release probe failure with canary ${id}, prior pass=${priorPass}, breach=${breach}`, async t => {
        const s = await onApp2(t);
        const report = await secondSite(s, id);
        await report('App2');
        const tick = await launchWave(s, { maxErrorRate: 0.1 }, 2);
        if (priorPass) {
          await report('App3', { metrics: { errorRate: 0 } });
          assert.equal((await tick()).sloEvaluation.verdict, 'pass');
        }
        await report('App3', { metrics: { errorRate: breach ? 0.9 : 0 } });
        await s.registry.createFreeze({ scope: 'installation:site', reason: 'hold' });
        await s.tick([], { healthProbes: failOnDigest(s, s.digest('App2')) });
        assert.equal((await s.status()).healthStatus, 'unhealthy');
        assert.deepEqual(s.calls(), []);
        const result = await tick();
        assert.equal(result.state, 'halted');
        assert.match(result.haltReason, breach ? /^batch_0_slo_breach:/ : /^batch_0_failure:site:/);
        assert.equal((await s.registry.getRelease(s.digest('App3'))).recalled, breach);
        assert.equal(result.sloEvaluation.verdict, breach ? 'breach' : 'pass');
        assert.equal(result.sloEvaluation.canary.sampleCount, priorPass ? 2 : 1);
      });
    }
  }
}

for (const priorPass of [false, true]) {
  test(`the live SLO report follows the current App 3 interval between ticks, prior pass=${priorPass}`, async t => {
    const s = await onApp2(t);
    const report = await secondSite(s, 'other');
    await report('App2');
    const wave = await s.registry.createWave({
      solution: 'App', archiveDigest: s.digest('App3'), batchSizes: [2], sloPolicy: { maxErrorRate: 0.1 },
    });
    await s.registry.tickWave(wave.id);
    if (priorPass) {
      await report('App3', { metrics: { errorRate: 0 } });
      assert.equal((await s.registry.tickWave(wave.id)).sloEvaluation.verdict, 'pass');
    }
    const before = await s.registry.getWave(wave.id);
    await report('App3', { metrics: { errorRate: 0.9 } });
    const live = await s.registry.getWaveSloReport(wave.id);
    assert.equal(live.liveEvaluation.verdict, 'breach');
    await report('App2');
    const departed = await s.registry.getWaveSloReport(wave.id);
    assert.equal(departed.liveEvaluation.canary.sampleCount, 0);
    assert.equal(departed.liveEvaluation.verdict, 'insufficient_data');
    assert.deepEqual(await s.registry.getWave(wave.id), before);
    assert.equal((await s.registry.getRelease(s.digest('App3'))).recalled, false);
  });
}

for (const departed of ['before launch', 'during the wave']) {
  test(`canary samples expire when a site left App 3 ${departed}`, async t => {
    const s = await onApp2(t);
    const report = await secondSite(s, 'other');
    const launch = () => launchWave(s, { maxErrorRate: 0.1 }, 2);
    let tick;
    if (departed === 'during the wave') {
      await report('App2');
      tick = await launch();
      await report('App3', { metrics: { errorRate: 0 } });
      assert.equal((await tick()).sloEvaluation.verdict, 'pass');
    }
    await report('App3', { metrics: { errorRate: 0.9 } });
    await report('App2');
    tick ??= await launch();
    await s.tick([], withMetrics(s));
    const partial = await tick();
    assert.equal(partial.sloEvaluation.verdict, 'pass');
    assert.equal(partial.sloEvaluation.canary.sampleCount, 1);
    assert.equal((await s.registry.getRelease(s.digest('App3'))).recalled, false);
    await report('App3', { metrics: { errorRate: 0 } });
    const done = await tick();
    assert.equal(done.sloEvaluation.canary.sampleCount, 2);
    assert.equal(done.state, 'completed');
  });
}

async function previousSample(t) {
  const s = await rolloutSite(t);
  await s.want('App3');
  const first = await s.tick([], withMetrics(s));
  assert.equal(first.postReport.health.metrics.errorRate, 0);
  await s.want('App2');
  await s.tick([], withoutMetrics);
  assert.equal((await s.status()).actual.archiveDigest, s.digest('App2'));
  return s;
}

test('a retained sample cannot pass the canary check before the new healthy interval starts', async t => {
  const s = await previousSample(t);
  await s.registry.pruneReports({ maxPerInstallation: 1 });
  const wave = await s.registry.createWave({
    solution: 'App', archiveDigest: s.digest('App3'), sloPolicy: { maxErrorRate: 0.1 },
  });
  assert.equal((await s.registry.tickWave(wave.id)).state, 'rolling');
  const report = await s.registry.getWaveSloReport(wave.id);
  assert.equal(report.liveEvaluation.verdict, 'insufficient_data');
});

test('canary SLO waits for current metrics after reinstalling the same release', async t => {
  const s = await previousSample(t);
  const tick = await launchWave(s, { maxErrorRate: 0.1 });
  const second = await s.tick([], withoutMetrics);
  assert.equal(second.postReport.health.metrics, undefined);
  const held = await tick();
  assert.equal(held.sloEvaluation.verdict, 'insufficient_data');
  assert.equal(held.sloEvaluation.canary.sampleCount, 0);
  assert.equal(held.state, 'soaking');
  await s.tick([], withMetrics(s));
  assert.equal((await tick()).state, 'completed');
});

test('a retained canary sample at the start of the healthy interval counts after report pruning', async t => {
  const s = await onApp2(t);
  const tick = await launchWave(s, { maxErrorRate: 0.1 });
  const first = await s.tick([], withMetrics(s));
  assert.equal(first.postReport.health.metrics.errorRate, 0);
  assert.equal((await s.status()).continuousHealthySinceMs, Date.parse(first.postReport.reportedAt));
  await s.tick([], withoutMetrics);
  assert.equal(s.reports().at(-1).health.metrics, undefined);
  await s.registry.pruneReports({ maxPerInstallation: 1 });
  const result = await tick();
  assert.equal(result.state, 'completed');
  assert.equal(result.sloEvaluation.canary.sampleCount, 1);
});
