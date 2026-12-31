import { testDatabase } from './postgres.mjs';
import { test } from 'node:test';
import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApolloHubServer } from '../hub.mjs';
import { reconcileOnce } from '../spoke.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { applyAirgapBundle, exportAirgapBundle } from '../airgap.mjs';

const sha = s => createHash('sha256').update(s).digest('hex');

test('Apollo Hub + Spoke Pull Agent + Fleet Console UI + Autonomous Wave Soak & Canary Auto-Recall + Air-Gapped Sync', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'mdn-apollo-e2e-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const db = testDatabase(t);
  const artifactDir = join(dir, 'artifacts');
  const operatorToken = 'apollo-test-operator-secret-token-2026';

  // Generate publisher keypair and 3 customer spoke keypairs
  const pubKey = generateKeyPairSync('ed25519');
  const pubPrivPem = pubKey.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pubPubPem = pubKey.publicKey.export({ type: 'spki', format: 'pem' });

  const makeKeyPair = () => {
    const kp = generateKeyPairSync('ed25519');
    return {
      priv: kp.privateKey.export({ type: 'pkcs8', format: 'pem' }),
      pub: kp.publicKey.export({ type: 'spki', format: 'pem' }),
    };
  };
  const keys = { a: makeKeyPair(), b: makeKeyPair(), c: makeKeyPair(), airgap: makeKeyPair() };

  // Stage signed release archives in artifactDir
  const archiveV1 = join(dir, 'v1.tar.gz');
  const archiveV2 = join(dir, 'v2.tar.gz');
  const archiveV3Bad = join(dir, 'v3-bad.tar.gz');
  writeFileSync(archiveV1, 'eigos-bundle-v1');
  writeFileSync(archiveV2, 'eigos-bundle-v2');
  writeFileSync(archiveV3Bad, 'eigos-bundle-v3-bad');
  const d1 = sha('eigos-bundle-v1');
  const d2 = sha('eigos-bundle-v2');
  const d3Bad = sha('eigos-bundle-v3-bad');

  const fs = await import('node:fs');
  fs.mkdirSync(artifactDir, { recursive: true });
  fs.copyFileSync(archiveV1, join(artifactDir, `${d1}.tar.gz`));
  fs.copyFileSync(archiveV2, join(artifactDir, `${d2}.tar.gz`));
  fs.copyFileSync(archiveV3Bad, join(artifactDir, `${d3Bad}.tar.gz`));

  // Deterministic controllable clock for soak tests
  let fakeNowMs = Date.parse('2026-12-01T02:00:00Z');
  const nowFn = () => new Date(fakeNowMs);

  const hub = createApolloHubServer({
    ...db,
    artifactDir,
    operatorToken,
    publisherPublicKeys: pubPubPem,
    nowFn,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  t.after(() => hub.server.listening && hub.close());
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
    const body = await res.json();
    return { status: res.status, body };
  };

  // 1. Operator API auth & Strict-CSP Fleet Console UI
  const unauth = await fetch(`${hubUrl}/api/v1/overview`);
  assert.equal(unauth.status, 401);

  const uiRes = await fetch(`${hubUrl}/console/`);
  assert.equal(uiRes.status, 200);
  assert.match(uiRes.headers.get('content-security-policy'), /script-src 'self'/);
  assert.match(await uiRes.text(), /MDN Apollo/);

  // 2. Register signed releases v1, v2, and v3-bad via Hub API
  for (const [ver, digest] of [['0.2.0', d1], ['0.3.0', d2], ['0.4.0', d3Bad]]) {
    const signatureEnvelope = signReleaseAttestation({
      solution: 'eigos',
      solutionVersion: ver,
      archiveDigest: digest,
      channel: 'release',
      foundryVersion: '0.12.0',
      migration: { mode: 'online', reversible: true },
      signedAt: nowFn().toISOString(),
    }, pubPrivPem, 'publisher-ci');
    const reg = await opFetch('/api/v1/releases', {
      method: 'POST',
      body: JSON.stringify({
        archiveDigest: digest,
        solution: 'eigos',
        solutionVersion: ver,
        channel: 'release',
        foundryVersion: '0.12.0',
        migration: { mode: 'online', reversible: true },
        signatureEnvelope,
      }),
    });
    assert.equal(reg.status, 201);
    assert.equal(reg.body.signed, true);
  }

  // 3. Register 3 online spokes (a, b, c) initially on v1 + 1 airgapped installation
  for (const [k, id, cust] of [
    ['a', 'cust-a-prod', 'customer-a'],
    ['b', 'cust-b-prod', 'customer-b'],
    ['c', 'cust-c-prod', 'customer-c'],
    ['airgap', 'cust-airgap-prod', 'customer-airgap'],
  ]) {
    const reg = await opFetch('/api/v1/installations', {
      method: 'POST',
      body: JSON.stringify({
        installationId: id,
        customer: cust,
        stage: 'production',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '0.2.0',
        desiredArchiveDigest: d1,
        autoPauseOnUnhealthy: true,
        publicKeyPem: keys[k].pub,
      }),
    });
    assert.equal(reg.status, 201);
  }

  // Create local rollout adapter script shared by spokes
  const adapter = join(dir, 'local-adapter');
  writeFileSync(adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const [op, target, digest] = process.argv.slice(2);
if (op === 'apply' && fs.existsSync(__dirname + '/fail-' + target + '-' + digest)) {
  console.error('simulated_crash');
  process.exit(1);
}
console.log(JSON.stringify({
  target,
  digest,
  installation: {
    instance: target,
    storage: 'pg-local',
    release: 'rel-' + digest.slice(0, 8),
    projection: 'proj-1',
    bindings: 'bind-1',
    runtime: 'rt-1',
  },
}));
`, { mode: 0o700 });

  const receiptFiles = {
    a: join(dir, 'receipt-a.json'),
    b: join(dir, 'receipt-b.json'),
    c: join(dir, 'receipt-c.json'),
  };
  for (const k of ['a', 'b', 'c']) {
    writeFileSync(receiptFiles[k], JSON.stringify({
      solution: 'eigos',
      solutionVersion: '0.2.0',
      digest: d1,
      release: 'rel-initial',
      projection: 'proj-1',
    }));
  }

  const runSpoke = (k, id, cust) => reconcileOnce({
    hubUrl,
    installationId: id,
    customer: cust,
    stage: 'production',
    target: id,
    adapter,
    receiptFile: receiptFiles[k],
    privateKeyPem: keys[k].priv,
    publisherPublicKeys: pubPubPem,
    requirePublisherSignature: true,
    now: nowFn,
  });

  // Initial heartbeats -> all 3 spokes report v1 in_sync
  for (const [k, id, cust] of [['a', 'cust-a-prod', 'customer-a'], ['b', 'cust-b-prod', 'customer-b'], ['c', 'cust-c-prod', 'customer-c']]) {
    const res = await runSpoke(k, id, cust);
    assert.equal(res.action, 'noop');
    assert.equal(res.reason, 'in_sync');
  }

  // 4. Autonomous Wave Rollout (v2): batchSizes [1, 2], soakSeconds 60
  // Note: cust-airgap-prod is excluded via manual pause before wave or included; pause airgap so wave targets a, b, c.
  await opFetch('/api/v1/installations/cust-airgap-prod/pause', {
    method: 'POST',
    body: JSON.stringify({ reason: 'offline_airgap_managed' }),
  });

  const waveRes = await opFetch('/api/v1/waves', {
    method: 'POST',
    body: JSON.stringify({
      solution: 'eigos',
      archiveDigest: d2,
      channel: 'release',
      stage: 'production',
      batchSizes: [1, 2],
      soakSeconds: 60,
    }),
  });
  assert.equal(waveRes.status, 201);
  const waveId = waveRes.body.id;
  assert.equal(waveRes.body.targets.length, 3);

  // Tick 1: activates Batch 0 (cust-a-prod canary)
  const tick1 = await opFetch(`/api/v1/waves/${waveId}/tick`, { method: 'POST', body: '{}' });
  assert.equal(tick1.body.state, 'rolling');
  assert.equal(tick1.body.currentBatch, 0);

  // Spoke B is still in Batch 1 -> gets noop; Spoke A (canary) gets apply -> pulls signed v2 -> reports healthy!
  fakeNowMs += 5_000;
  assert.equal((await runSpoke('b', 'cust-b-prod', 'customer-b')).action, 'noop');
  const spokeA = await runSpoke('a', 'cust-a-prod', 'customer-a');
  assert.equal(spokeA.action, 'applied');
  assert.equal(spokeA.receipt.digest, d2);

  // Tick 2 at +30s: Canary is healthy but hasn't finished 60s soak -> state === 'soaking', still batch 0
  fakeNowMs += 30_000;
  const tick2 = await opFetch(`/api/v1/waves/${waveId}/tick`, { method: 'POST', body: '{}' });
  assert.equal(tick2.body.state, 'soaking');
  assert.equal(tick2.body.currentBatch, 0);

  // Tick 3 at +40s (total 70s >= 60s soak): Canary passes soak -> auto-promotes Batch 1 (b & c)!
  fakeNowMs += 40_000;
  const tick3 = await opFetch(`/api/v1/waves/${waveId}/tick`, { method: 'POST', body: '{}' });
  assert.equal(tick3.body.state, 'rolling');
  assert.equal(tick3.body.currentBatch, 1);

  // Spokes B & C pull and apply v2
  fakeNowMs += 5_000;
  assert.equal((await runSpoke('b', 'cust-b-prod', 'customer-b')).action, 'applied');
  assert.equal((await runSpoke('c', 'cust-c-prod', 'customer-c')).action, 'applied');

  // Advance past soak -> wave completes!
  fakeNowMs += 70_000;
  await opFetch(`/api/v1/waves/${waveId}/tick`, { method: 'POST', body: '{}' });
  fakeNowMs += 70_000;
  const tickDone = await opFetch(`/api/v1/waves/${waveId}/tick`, { method: 'POST', body: '{}' });
  assert.equal(tickDone.body.state, 'completed');

  // 5. Autonomous Wave Failure + Canary Auto-Halt + Auto-Recall (v3-bad)
  const badWaveRes = await opFetch('/api/v1/waves', {
    method: 'POST',
    body: JSON.stringify({
      solution: 'eigos',
      archiveDigest: d3Bad,
      channel: 'release',
      stage: 'production',
      batchSizes: [1, 2],
      soakSeconds: 60,
      autoRecallOnCanaryFailure: true,
    }),
  });
  const badWaveId = badWaveRes.body.id;
  await opFetch(`/api/v1/waves/${badWaveId}/tick`, { method: 'POST', body: '{}' });

  // Inject failure on canary (cust-a-prod) for d3Bad
  writeFileSync(join(dir, `fail-cust-a-prod-${d3Bad}`), '');
  fakeNowMs += 5_000;
  await assert.rejects(() => runSpoke('a', 'cust-a-prod', 'customer-a'));

  // Tick wave -> auto-halts wave AND auto-recalls d3Bad!
  const halted = await opFetch(`/api/v1/waves/${badWaveId}/tick`, { method: 'POST', body: '{}' });
  assert.equal(halted.body.state, 'halted');
  assert.match(halted.body.haltReason, /batch_0_failure/);

  const recalls = await opFetch('/api/v1/recalls');
  assert.ok(recalls.body.some(r => r.archiveDigest === d3Bad));

  // Verify Fleet Console overview reflects everything accurately
  const overview = await opFetch('/api/v1/overview');
  assert.equal(overview.body.summary.activeRecalls, 1);
  assert.equal(overview.body.summary.totalInstallations, 4);

  // 6. Air-Gapped Offline Bundle Export -> Offline Apply -> Sneakernet Receipt Import
  await opFetch('/api/v1/installations/cust-airgap-prod/resume', { method: 'POST', body: '{}' });
  await opFetch('/api/v1/installations/cust-airgap-prod/desired', {
    method: 'PUT',
    body: JSON.stringify({ desiredSolutionVersion: '0.3.0', desiredArchiveDigest: d2 }),
  });

  const airgapOut = join(dir, 'offline-bundle');
  const receiptOut = join(dir, 'offline-receipt.json');
  const manifest = await exportAirgapBundle({
    ...db,
    installationId: 'cust-airgap-prod',
    archivePath: archiveV2,
    archiveDigest: d2,
    outputDir: airgapOut,
    publisherPrivateKeyPem: pubPrivPem,
    keyId: 'publisher-ci',
    now: nowFn(),
  });
  assert.equal(manifest.archiveDigest, d2);

  await hub.close();
  assert.equal(hub.server.listening, false);

  // Wrong installationId MUST be rejected offline
  await assert.rejects(() => applyAirgapBundle({
    bundleDir: airgapOut,
    installationId: 'cust-a-prod',
    adapter,
    publisherPublicKeys: pubPubPem,
    spokePrivateKeyPem: keys.airgap.priv,
    now: nowFn(),
  }), /targets installation cust-airgap-prod/);

  // Only the bundle, local adapter and signing material travel to the site.
  const publisherFile = join(dir, 'publisher.pub');
  const keyFile = join(dir, 'site.key');
  writeFileSync(publisherFile, pubPubPem);
  writeFileSync(keyFile, keys.airgap.priv, { mode: 0o600 });
  const appliedOffline = JSON.parse(execFileSync(process.execPath, [
    'airgap.mjs', 'apply', '--bundle', airgapOut, '--installation-id', 'cust-airgap-prod',
    '--adapter', adapter, '--publisher-public-key', publisherFile, '--spoke-sign-key', keyFile,
    '--receipt-out', receiptOut,
  ], { env: { PATH: process.env.PATH }, encoding: 'utf8' }));
  assert.equal(appliedOffline.applied, true);

  // Reconnect to the original fleet only after returning the signed receipt.
  const imported = JSON.parse(execFileSync(process.execPath, [
    'fleet.mjs', 'ingest-report', '--database-url', db.databaseUrl, '--pg-schema', db.pgSchema, '--report', receiptOut,
  ], { encoding: 'utf8' }));
  assert.equal(imported.status.drift, 'in_sync');
  assert.equal(imported.status.signatureVerified, true);
});
