import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { FleetRegistry } from '../fleet.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { ApolloReconciler } from '../reconciler.mjs';
import { reconcileOnce } from '../spoke.mjs';
import { signReleaseAttestation } from '../signing.mjs';

const sha = s => createHash('sha256').update(s).digest('hex');

test('Apollo v0.3.0: Autonomous Reconciler (lease fencing, stale spoke wave halt, CR expiry, channel auto-promotion), multi-step Spoke plan, overlay drift, and local auto-rollback', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'mdn-apollo-v03-'));
  let hub;
  t.after(async () => {
    if (hub) await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const dbPath = join(dir, 'fleet.sqlite');
  const artifactDir = join(dir, 'artifacts');
  const cacheDir = join(dir, 'spoke-cache');
  mkdirSync(artifactDir, { recursive: true });
  mkdirSync(cacheDir, { recursive: true });

  const operatorToken = 'apollo-v03-operator-secret-token-2026';
  const pubKp = generateKeyPairSync('ed25519');
  const pubPriv = pubKp.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pubPub = pubKp.publicKey.export({ type: 'spki', format: 'pem' });
  const spokeKp = generateKeyPairSync('ed25519');
  const spokePriv = spokeKp.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const spokePub = spokeKp.publicKey.export({ type: 'spki', format: 'pem' });

  // Stage archives: mdn-foundry 0.12.0 (engine), eigos 0.3.0 (solution depending on foundry), eigos 0.4.0 (failing rollback test)
  const dFoundry = sha('mdn-foundry-0.12.0');
  const dEigosV1 = sha('eigos-0.2.0');
  const dEigosV2 = sha('eigos-0.3.0');
  const dEigosBad = sha('eigos-0.4.0-bad');
  for (const [digest, content] of [
    [dFoundry, 'mdn-foundry-0.12.0'],
    [dEigosV1, 'eigos-0.2.0'],
    [dEigosV2, 'eigos-0.3.0'],
    [dEigosBad, 'eigos-0.4.0-bad'],
  ]) {
    writeFileSync(join(artifactDir, `${digest}.tar.gz`), content);
  }
  // Pre-seed cache with v1 so auto-rollback can restore it cleanly
  copyFileSync(join(artifactDir, `${dEigosV1}.tar.gz`), join(cacheDir, `${dEigosV1}.tar.gz`));

  let fakeNowMs = Date.parse('2026-12-01T03:00:00Z');
  const nowFn = () => new Date(fakeNowMs);

  hub = createApolloHubServer({
    dbPath,
    artifactDir,
    operatorToken,
    publisherPublicKeys: pubPub,
    defaultHeartbeatTimeoutSeconds: 120,
    nowFn,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;

  const opFetch = async (path, init = {}) => {
    const res = await fetch(`${hubUrl}${path}`, {
      ...init,
      headers: {
        authorization: `Bearer ${operatorToken}`,
        'content-type': 'application/json',
        ...(init.headers || {}),
      },
    });
    return { status: res.status, body: await res.json() };
  };

  // Register signed multi-component releases (dev channel initially to test auto-promotion!)
  const regRelease = (meta) => opFetch('/api/v1/releases', {
    method: 'POST',
    body: JSON.stringify({
      ...meta,
      signatureEnvelope: signReleaseAttestation({ ...meta, signedAt: nowFn().toISOString() }, pubPriv, 'ci'),
    }),
  });

  await regRelease({
    archiveDigest: dFoundry,
    solution: 'mdn-foundry',
    solutionVersion: '0.12.0',
    kind: 'engine',
    channel: 'dev',
    migration: { mode: 'maintenance', reversible: false },
  });
  await regRelease({
    archiveDigest: dEigosV2,
    solution: 'eigos',
    solutionVersion: '0.3.0',
    kind: 'solution',
    channel: 'dev',
    dependencies: { 'mdn-foundry': '>=0.12.0 <1.0.0' },
    migration: { mode: 'online', reversible: true },
  });
  await regRelease({
    archiveDigest: dEigosBad,
    solution: 'eigos',
    solutionVersion: '0.4.0',
    kind: 'solution',
    channel: 'dev',
    migration: { mode: 'online', reversible: true },
  });

  // Register dev installation initially on foundry 0.11.1 + eigos 0.2.0
  await opFetch('/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'cust-dev',
      customer: 'customer-a',
      stage: 'dev',
      channel: 'dev',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '0.3.0',
      desiredArchiveDigest: dEigosV2,
      components: { 'mdn-foundry': { version: '0.11.1' }, eigos: { version: '0.2.0' } },
      heartbeatTimeoutSeconds: 120,
      autoPauseOnUnhealthy: true,
      publicKeyPem: spokePub,
    }),
  });

  // Local adapter records ordered steps & migration modes and simulates failure on dEigosBad
  const logFile = join(dir, 'adapter-log.txt');
  const adapter = join(dir, 'adapter');
  writeFileSync(adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const [op, target, digest] = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(logFile)}, [op, process.env.MDN_PRODUCT_NAME || '', process.env.MDN_MIGRATION_MODE || '', process.env.MDN_ROLLBACK || '', digest].join('|') + '\\n');
if (digest === ${JSON.stringify(dEigosBad)}) {
  console.error('simulated_v04_boot_crash');
  process.exit(1);
}
console.log(JSON.stringify({
  target,
  digest,
  installation: {
    instance: target,
    storage: 'pg',
    release: 'rel-' + digest.slice(0, 8),
    projection: 'proj-1',
    bindings: 'bind-1',
    runtime: 'rt-1',
  },
}));
`, { mode: 0o700 });

  const receiptFile = join(dir, 'receipt.json');
  writeFileSync(receiptFile, JSON.stringify({
    solution: 'eigos',
    solutionVersion: '0.2.0',
    digest: dEigosV1,
    release: 'rel-v1',
    projection: 'proj-1',
    components: { 'mdn-foundry': { version: '0.11.1' }, eigos: { version: '0.2.0' } },
  }));

  // 1. Multi-Step Spoke Pull Plan: Hub computes 2-step topological plan (mdn-foundry -> eigos) and Spoke applies both in order!
  const stepResult = await reconcileOnce({
    hubUrl,
    installationId: 'cust-dev',
    customer: 'customer-a',
    stage: 'dev',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    rollbackOnFailure: true,
    privateKeyPem: spokePriv,
    publisherPublicKeys: pubPub,
    requirePublisherSignature: true,
    now: nowFn,
  });
  assert.equal(stepResult.action, 'applied_plan');
  assert.equal(stepResult.appliedReceipts.length, 2);
  const logLines = readFileSync(logFile, 'utf8').trim().split('\n');
  assert.match(logLines[0], /^apply\|mdn-foundry\|maintenance\|\|/);
  assert.match(logLines[1], /^apply\|eigos\|online\|\|/);

  // 2. Channel Auto-Promotion Rule: dev -> rc after 1 healthy installation soaked >= 60s
  const ruleRes = await opFetch('/api/v1/channel-rules', {
    method: 'POST',
    body: JSON.stringify({
      solution: 'eigos',
      fromChannel: 'dev',
      toChannel: 'rc',
      minHealthyInstallations: 1,
      soakSeconds: 60,
    }),
  });
  assert.equal(ruleRes.status, 201);

  // Also test Change Request TTL expiry via reconciler!
  const cr = hub.registry.createChangeRequest({
    installationId: 'cust-dev',
    archiveDigest: dEigosBad,
    reason: 'short lived CR',
    requestedBy: 'alice',
    expiresAt: new Date(fakeNowMs + 30_000).toISOString(),
  });
  assert.equal(cr.state, 'pending');

  // Reconcile at +70s: CR expires AND eigos@0.3.0 auto-promotes dev -> rc!
  fakeNowMs += 70_000;
  const rec = await opFetch('/api/v1/reconcile', { method: 'POST', body: '{}' });
  assert.equal(rec.status, 200);
  assert.deepEqual(rec.body.expiredChangeRequests, [cr.id]);
  assert.equal(rec.body.autoPromotedReleases.length, 1);
  assert.equal(rec.body.autoPromotedReleases[0].toChannel, 'rc');
  assert.equal(hub.registry.getRelease(dEigosV2).channel, 'rc');

  // 3. Leader Lease Fencing: a second peer reconciler MUST skip while Hub's lease is active!
  const peer = new ApolloReconciler({ registry: hub.registry, hubId: 'peer-hub-2', leaseTtlMs: 30_000, nowFn });
  const peerRes = await peer.reconcileTick({ now: nowFn() });
  assert.equal(peerRes.skipped, true);
  assert.equal(peerRes.reason, 'lease_held_by_peer');

  // 4. Customer Overlay Drift (Foundry D4a parity)
  const overlayDigest = sha('cust-a-overlay-v2');
  const overlayCfgDigest = sha('cust-a-overlay-cfg-v2');
  const ovRes = await opFetch('/api/v1/installations/cust-dev/overlay', {
    method: 'PUT',
    body: JSON.stringify({ overlayDigest, overlayConfigDigest: overlayCfgDigest }),
  });
  assert.equal(ovRes.body.drift, 'overlay_outdated');

  // 5. Automatic Local Rollback on Failed Apply: target dEigosBad -> Spoke fails apply -> auto-rolls back to cached dEigosV2 -> reports degraded + auto-pauses on Hub!
  await opFetch('/api/v1/installations/cust-dev/desired', {
    method: 'PUT',
    body: JSON.stringify({ desiredSolutionVersion: '0.4.0', desiredArchiveDigest: dEigosBad }),
  });
  fakeNowMs += 5_000;
  const rbRes = await reconcileOnce({
    hubUrl,
    installationId: 'cust-dev',
    customer: 'customer-a',
    stage: 'dev',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    rollbackOnFailure: true,
    privateKeyPem: spokePriv,
    publisherPublicKeys: pubPub,
    requirePublisherSignature: true,
    now: nowFn,
  });
  assert.equal(rbRes.action, 'rolled_back');
  assert.equal(rbRes.postReport.health.status, 'degraded');
  assert.match(rbRes.postReport.blockedReason, /auto_rolled_back/);
  assert.equal(hub.registry.statusOne('cust-dev').paused, true);

  // 6. Stale Spoke Detection: resume & advance clock +200s (> 120s timeout) -> reconciler detects stale spoke!
  fakeNowMs += 200_000;
  const staleRec = await opFetch('/api/v1/reconcile', { method: 'POST', body: '{}' });
  assert.equal(staleRec.body.staleInstallations.length, 1);
  assert.equal(staleRec.body.staleInstallations[0].installationId, 'cust-dev');
});

for (const backend of ['sqlite', 'postgres']) {
  test(`Reconciler fences a paused Hub and rolls back expired writes on ${backend}`, {
    skip: backend === 'postgres' && !process.env.APOLLO_TEST_DATABASE_URL,
    timeout: 15_000,
  }, async t => {
    let clock = Date.parse('2026-12-01T03:00:00Z');
    const nowFn = () => new Date(clock);
    const dir = mkdtempSync(join(tmpdir(), 'apollo-fence-'));
    const schema = 'apollo_fence_' + randomUUID().slice(0, 8);
    const events = [];
    const options = { schema, nowFn, onEvent: e => events.push(e) };
    const registry = backend === 'sqlite'
      ? new FleetRegistry(join(dir, 'fleet.sqlite'), options)
      : new PgFleetRegistry(process.env.APOLLO_TEST_DATABASE_URL, options);
    t.after(async () => {
      if (registry.pool) await registry.pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
      await registry.close();
      rmSync(dir, { recursive: true, force: true });
    });
    if (backend === 'postgres') await registry.initialize();
    const installationId = 'fenced';
    const solution = 'eigos';
    const channel = 'dev';
    const original = sha('original');
    const target = sha('target');
    await registry.registerRelease({ solution, channel, solutionVersion: '1.0.0', archiveDigest: original });
    await registry.registerRelease({ solution, channel, solutionVersion: '2.0.0', archiveDigest: target });
    await registry.registerInstallation({
      installationId, customer: 'acme', stage: 'prod', channel,
      desiredSolution: solution, desiredSolutionVersion: '1.0.0', desiredArchiveDigest: original,
      publicKeyPem: generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }),
    });
    const wave = await registry.createWave({ solution, channel, archiveDigest: target, batchSizes: [1] });
    const a = new ApolloReconciler({ registry, hubId: 'same-name', nowFn });
    const b = new ApolloReconciler({ registry, hubId: 'same-name', nowFn });
    const peer = new ApolloReconciler({ registry, hubId: 'peer', nowFn });
    const realTick = registry.tickWave.bind(registry);
    // Pause between the caller's preflight and the actual write transaction.
    const entered = Promise.withResolvers();
    const resume = Promise.withResolvers();
    let commits = 0;
    let delayed;
    registry.tickWave = async (...args) => {
      if (!delayed) {
        delayed = args;
        entered.resolve();
        await resume.promise;
      }
      const result = await realTick(...args);
      commits++;
      return result;
    };
    const pending = a.reconcileTick();
    await Promise.race([entered.promise, pending.then(() => assert.fail('did not reach wave'))]);
    clock += 29_000;
    assert.equal((await peer.reconcileTick()).reason, 'lease_held_by_peer');
    clock += 2_000;
    const takeover = await b.reconcileTick();
    assert.equal(takeover.advancedWaves.length, 1);
    assert.equal(takeover.advancedWaves[0].state, 'rolling');
    resume.resolve();
    const stale = await pending;
    assert.equal(commits, 1);
    assert.equal(stale.reason, 'lease_lost');
    await a.stop();
    // A caller-provided future evaluation timestamp cannot take a live lease.
    assert.equal((await peer.reconcileTick({ now: new Date(clock + 60_000) })).reason, 'lease_held_by_peer');
    assert.equal((await peer.reconcileTick()).reason, 'lease_held_by_peer');
    await b.stop();

    // Even the original instance gets a new generation when it takes over again.
    await a.reconcileTick();
    await assert.rejects(async () => realTick(...delayed), /lease lost/i);
    await a.stop();
    const oldEmit = registry._emitEvent.bind(registry);
    const before = events.length;
    registry._emitEvent = (...args) => {
      clock += 31_000;
      return oldEmit(...args);
    };
    // A stale target triggers an automatic halt. Expire the lease in the transaction.
    const realStatus = registry.status.bind(registry);
    registry.status = async (...args) => (await realStatus(...args)).map(inst => ({
      ...inst, heartbeatTimeoutSeconds: 1, lastReportedAt: new Date(clock - 5000).toISOString(),
    }));
    registry.recordStaleObservation = () => false;
    assert.equal((await peer.reconcileTick()).reason, 'lease_lost');
    assert.equal((await registry.getWave(wave.id)).state, 'rolling');
    assert.equal(events.length, before);
    assert.equal((await registry.statusOne(installationId)).desired.archiveDigest, target);
    await peer.stop();
    await registry.haltWave(wave.id, 'manual stop');
    assert.equal((await registry.getWave(wave.id)).state, 'halted');

    // A healthy but long-running pass renews without holding a transaction across status().
    registry._emitEvent = oldEmit;
    const waiting = Promise.withResolvers();
    const finish = Promise.withResolvers();
    const renewed = Promise.withResolvers();
    const renew = registry.renewReconcilerLease.bind(registry);
    registry.renewReconcilerLease = async (...args) => {
      const ok = await renew(...args);
      renewed.resolve(ok);
      return ok;
    };
    registry.status = async () => {
      waiting.resolve();
      await finish.promise;
      return [];
    };
    t.mock.timers.enable({ apis: ['setInterval'] });
    const slow = a.reconcileTick();
    await waiting.promise;
    clock += 20_000;
    t.mock.timers.tick(20_000);
    assert.equal(await renewed.promise, true);
    // Allow the asynchronous renewal callback to observe its committed result.
    await new Promise(resolve => setImmediate(resolve));
    clock += 11_000;
    assert.equal((await b.reconcileTick()).reason, 'lease_held_by_peer');
    finish.resolve();
    assert.equal((await slow).skipped, false);
    await a.stop();
  });
}
