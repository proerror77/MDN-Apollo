import { testDatabase } from './postgres.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApolloHubServer } from '../hub.mjs';
import { reconcileOnce } from '../spoke.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { buildFleetReport } from '../fleet-report.mjs';
import { reconcileAgentReceipt } from '../bin/reconcile-agent-receipt.mjs';

const sha = data => createHash('sha256').update(data).digest('hex');
const keys = () => generateKeyPairSync('ed25519', {
  publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
const previous = sha('before'), desired = sha('after');
const solution = 'mdn-agents', installationId = 'test-agent', customer = 'test', stage = 'dev';
const oldVersion = '0.3.0+git.111111111111', version = '0.3.1+git.222222222222';

function native(archiveDigest, release, digit) {
  return { instance: installationId, release, storage: 'db', projection: digit.repeat(40), bindings: { queue: 'pg' },
    components: { [solution]: { archiveDigest, version: release, kind: 'agent' } },
    runtime: { platform: 'native', apiPid: 123, workerPid: 456, binarySha256: sha(release), queueJobId: 'q' + digit } };
}

async function setup(t) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-verified-agent-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const publisher = keys(), spoke = keys();
  const operatorToken = 'local-test-operator-token';
  const hub = createApolloHubServer({ ...testDatabase(t), artifactDir: dir, operatorToken,
    publisherPublicKeys: publisher.publicKey });
  const { port } = await hub.start(0, '127.0.0.1');
  t.after(() => hub.close());
  const hubUrl = 'http://127.0.0.1:' + port;
  async function api(path, body) {
    const resp = await fetch(hubUrl + path, { headers: { authorization: 'Bearer ' + operatorToken, 'content-type': 'application/json' },
      ...(body && { method: 'POST', body: JSON.stringify(body) }) });
    const data = await resp.json();
    assert.ok(resp.ok, JSON.stringify(data));
    return data;
  }
  const token = join(dir, 'token');
  writeFileSync(token, operatorToken, { mode: 0o600 });
  for (const [archiveDigest, solutionVersion, archive] of [[previous, oldVersion, 'before'], [desired, version, 'after']]) {
    writeFileSync(join(dir, archiveDigest + '.tar.gz'), archive);
    const signatureEnvelope = signReleaseAttestation({ solution, solutionVersion, kind: 'agent', archiveDigest,
      channel: 'dev', migration: { mode: 'online', reversible: true } }, publisher.privateKey);
    await api('/api/v1/releases', { signatureEnvelope });
  }
  const site = '/api/v1/installations/' + installationId;
  await api('/api/v1/installations', { installationId, stage, customer, channel: 'dev', desiredSolution: solution,
    desiredArchiveDigest: desired, desiredSolutionVersion: version, autoPauseOnUnhealthy: false, publicKeyPem: spoke.publicKey });
  const before = native(previous, oldVersion, '1');
  const receipt = { ...before, digest: previous, solution, solutionVersion: oldVersion, failedTargetDigest: desired,
    foundryVersion: '0.17.0', health: { status: 'healthy' }, blockedReason: null };
  const receiptFile = join(dir, 'receipt.json');
  writeFileSync(receiptFile, JSON.stringify(receipt), { mode: 0o600 });
  const adapter = join(dir, 'adapter');
  const result = { target: installationId, digest: desired, installation: native(desired, version, '2') };
  const fakeAdapter = (body = '', response = result) => writeFileSync(adapter, `#!/usr/bin/env node
const fs = require('node:fs');
fs.appendFileSync(__dirname + '/calls', process.argv[2] + '\\n');
${body}
console.log(JSON.stringify(${JSON.stringify(response)}));
`, { mode: 0o700 });
  fakeAdapter();
  const config = { installationId, stage, customer, hubUrl, solution, target: installationId, receiptFile, adapter,
    privateKeyPem: spoke.privateKey, publisherPublicKeys: publisher.publicKey, requirePublisherSignature: true,
    archiveCacheDir: dir, healthProbes: { commands: [{ command: '/usr/bin/true' }] }, adapterTimeoutMs: 5000 };
  const beat = (blockedReason, healthStatus) => api('/spoke/v1/heartbeat', buildFleetReport({
    installationId, stage, customer, solution, solutionVersion: oldVersion, privateKeyPem: spoke.privateKey,
    archiveDigest: previous, ontologyRelease: oldVersion, projectionFingerprint: before.projection,
    foundryVersion: receipt.foundryVersion, components: before.components, blockedReason, healthStatus, checks: { circuitBreaker: { failedTargetDigest: desired } },
  }));
  await beat('spoke_apply_failed: Command timed out after 300000ms', 'unhealthy');
  await api(site + '/resume', {});
  await beat('circuit_breaker: refusing to retry failed target digest ' + desired, 'healthy');
  const events = await api('/api/v1/events?installationId=' + installationId);
  const resume = events.find(e => e.kind === 'resumed').eventHash;
  const options = { previous, desired, resume, token, commit: true };
  return { dir, receiptFile, config, result, options, fakeAdapter, api, site, receipt, attempt: () => reconcileAgentReceipt(config, options) };
}

test('operator reconciles verified install and normal Spoke publishes signed in-sync heartbeat without apply', async t => {
  const { config, options, dir, receiptFile, attempt, api, site } = await setup(t);
  const original = readFileSync(receiptFile);
  await reconcileAgentReceipt(config, { ...options, commit: false });
  assert.deepEqual(readFileSync(receiptFile), original);
  const { audit } = await attempt();
  assert.deepEqual(readFileSync(join(audit, 'original.json')), original);
  assert.equal(JSON.parse(readFileSync(join(audit, 'proof.json'))).after, sha(readFileSync(receiptFile)));
  const current = JSON.parse(readFileSync(receiptFile));
  assert.equal(current.digest, desired);
  assert.equal(current.failedTargetDigest, undefined);
  assert.equal(current.health.checks._binding.verifiedDigest, desired);
  assert.equal((await reconcileOnce(config)).action, 'noop');
  const hub = await api(site);
  assert.equal(hub.drift, 'in_sync');
  assert.equal(hub.signatureVerified, true);
  assert.equal(hub.actual.archiveDigest, desired);
  assert.equal(readFileSync(join(dir, 'calls'), 'utf8'), 'verify\nverify\n');
  await assert.rejects(attempt, /Receipt drift/);
});

test('preconditions preserve original receipt on unrelated hold, wrong resume, bad publisher key, archive or pause', async t => {
  const { config, options, dir, receiptFile, attempt, api, site, receipt } = await setup(t);
  const original = readFileSync(receiptFile);
  writeFileSync(receiptFile, JSON.stringify({ ...receipt, blockedReason: 'foundry_recovery_hold: absent' }));
  await assert.rejects(attempt, /hold/);
  writeFileSync(receiptFile, original);
  await assert.rejects(reconcileAgentReceipt(config, { ...options, resume: sha('wrong') }), /resume/);
  await assert.rejects(reconcileAgentReceipt({ ...config, publisherPublicKeys: keys().publicKey }, options), /permission/);
  writeFileSync(join(dir, desired + '.tar.gz'), 'changed');
  await assert.rejects(attempt, /permission/);
  await api(site + '/pause', { reason: 'separate operation' });
  await assert.rejects(attempt, /Hub drift/);
  assert.deepEqual(readFileSync(receiptFile), original);
  assert.equal(existsSync(join(dir, 'calls')), false);
});

test('adapter, probe and CAS failures cannot promote a receipt', async t => {
  const { config, options, result, receiptFile, attempt, fakeAdapter } = await setup(t);
  const original = readFileSync(receiptFile);
  fakeAdapter('', { ...result, digest: previous });
  await assert.rejects(attempt, /Wrong adapter target/);
  fakeAdapter();
  await assert.rejects(reconcileAgentReceipt({ ...config, healthProbes: { commands: [{ command: '/usr/bin/false' }] } }, options), /Fresh probes/);
  assert.deepEqual(readFileSync(receiptFile), original);
  fakeAdapter("fs.appendFileSync(__dirname + '/receipt.json', ' ')");
  await assert.rejects(attempt, /Receipt changed/);
  assert.equal(readFileSync(receiptFile, 'utf8'), original.toString() + ' ');
});

test('Hub change during adapter verification prevents commit', async t => {
  const { config, receiptFile, attempt, fakeAdapter, site } = await setup(t);
  const original = readFileSync(receiptFile);
  fakeAdapter(`fetch('${config.hubUrl}${site}/pause', {
    method: 'POST', headers: { authorization: 'Bearer local-test-operator-token', 'content-type': 'application/json' },
    body: JSON.stringify({reason: 'during_verify'})
  }).then(r => { if (!r.ok) process.exitCode = 1 })`);
  await assert.rejects(attempt, /Hub drift/);
  assert.deepEqual(readFileSync(receiptFile), original);
});

test('an active recall prevents recovery before any adapter call', async t => {
  const { api, dir, attempt, receiptFile } = await setup(t);
  const original = readFileSync(receiptFile);
  await api('/api/v1/recalls', { archiveDigest: desired, reason: 'recalled' });
  await assert.rejects(attempt, /Hub drift/);
  assert.equal(existsSync(join(dir, 'calls')), false);
  assert.deepEqual(readFileSync(receiptFile), original);
});
