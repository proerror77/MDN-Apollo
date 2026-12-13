import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import pg from 'pg';
import { buildFleetReport } from '../fleet-report.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { preparedRecoveryHold, preparedRecoveryProduct as solution, recoveryFingerprint } from '../prepared-recovery.mjs';
import { signReleaseAttestation } from '../signing.mjs';

const run = promisify(execFile);
const spoke = fileURLToPath(new URL('../spoke.mjs', import.meta.url));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const pair = () => generateKeyPairSync('ed25519', {
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

const databaseUrl = process.env.APOLLO_TEST_DATABASE_URL;
for (const backend of ['SQLite', 'PostgreSQL']) {
  test(`one-shot prepared recovery requires an exact hold and audited Hub approval (${backend})`, {
    skip: backend === 'PostgreSQL' && !databaseUrl && 'APOLLO_TEST_DATABASE_URL not set',
  }, t => testPreparedRecovery(t, backend));
}

async function testPreparedRecovery(t, backend) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-recover-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const publisher = pair();
  const replacement = pair();
  const key = pair();
  const admin = 'prepared-recovery-admin-synthetic';
  const operator = 'prepared-recovery-operator-synthetic';
  const approver = 'prepared-recovery-approver-synthetic';
  const pgSchema = 'apollo_prepared_' + randomUUID().replaceAll('-', '');
  const usePg = backend === 'PostgreSQL';
  const hub = createApolloHubServer({
    ...(usePg ? { databaseUrl, pgSchema } : { dbPath: join(dir, 'hub.db') }),
    artifactDir: join(dir, 'artifacts'), requireSignature: true,
    operatorToken: admin, publisherPublicKeys: { publisher: publisher.publicKey, replacement: replacement.publicKey },
    principals: [{ id: 'operations', role: 'operator', token: operator }, { id: 'reviewer', role: 'approver', token: approver }],
  });
  const { port } = await hub.start(0, '127.0.0.1');
  t.after(async () => {
    await hub.close();
    if (usePg) {
      const pool = new pg.Pool({ connectionString: databaseUrl });
      try { await pool.query(`DROP SCHEMA "${pgSchema}" CASCADE`); }
      finally { await pool.end(); }
    }
  });
  const hubUrl = 'http://127.0.0.1:' + port;
  const call = async (path, method = 'GET', body, token = admin) => {
    const res = await fetch(hubUrl + path, { method, headers: {
      authorization: 'Bearer ' + token, ...(body && !Buffer.isBuffer(body) && { 'content-type': 'application/json' }),
    }, body: Buffer.isBuffer(body) ? body : JSON.stringify(body) });
    return { status: res.status, data: await res.json() };
  };
  let healthy = true;
  const healthServer = createServer((_req, res) => { res.writeHead(healthy ? 200 : 503); res.end(); });
  healthServer.listen(0, '127.0.0.1');
  await once(healthServer, 'listening');
  t.after(() => healthServer.close());
  const bytes = Buffer.from('isolated signed artifact');
  const digest = sha(bytes);
  const oldDigest = sha('old archive');
  const baselineRelease = sha('old publication');
  const candidateRelease = sha('unique prepared release');
  const installationId = 'isolated-spoke';
  const stage = 'production';
  const customer = 'isolated-customer';
  const target = 'isolated-workshop';
  const prepared = { installationId: randomUUID(), release: candidateRelease, bundleDigest: sha('candidate bundle') };
  const endpoint = '/api/v1/installations/' + installationId;
  const approval = endpoint + '/authorize-prepared-recovery';
  assert.equal((await call('/api/v1/artifacts/' + digest, 'PUT', bytes)).status, 201);
  const signatureEnvelope = signReleaseAttestation({
    solution, solutionVersion: '0.8.3', archiveDigest: digest, channel: 'release', kind: 'solution',
    migration: { mode: 'maintenance', reversible: true },
  }, publisher.privateKey, 'publisher');
  assert.equal((await call('/api/v1/releases', 'POST', { signatureEnvelope })).status, 201);
  assert.equal((await call('/api/v1/installations', 'POST', {
    installationId, customer, stage, channel: 'release', desiredSolution: solution,
    desiredSolutionVersion: '0.8.3', desiredArchiveDigest: digest, publicKeyPem: key.publicKey,
  })).status, 201);
  const checks = { interruptedPreparedSignature: recoveryFingerprint(signatureEnvelope), foundryDiagnostics: { apply: { phase: 'apply', reason: 'FORGE_PROCESS_FAILED' } } };
  const receiptFile = join(dir, 'receipt.json');
  writeFileSync(receiptFile, JSON.stringify({
    solution, solutionVersion: '0.8.1', digest: oldDigest, release: baselineRelease, failedTargetDigest: digest,
    health: { status: 'unhealthy', checks }, blockedReason: preparedRecoveryHold,
  }), { mode: 0o600 });
  const heldBytes = readFileSync(receiptFile);
  const held = buildFleetReport({
    installationId, stage, customer, solution, solutionVersion: '0.8.1', archiveDigest: oldDigest, ontologyRelease: baselineRelease,
    healthStatus: 'unhealthy', checks, blockedReason: preparedRecoveryHold, privateKeyPem: key.privateKey,
  });
  assert.equal((await call('/spoke/v1/heartbeat', 'POST', held)).status, 200);
  const request = {
    requestId: randomUUID(), installationId, target, digest, receiptSha256: sha(heldBytes), baselineRelease, prepared, signatureSha256: recoveryFingerprint(signatureEnvelope),
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  };
  const requestFile = join(dir, 'request.json');
  const approvalTokenFile = join(dir, 'token');
  const adapter = join(dir, 'adapter');
  const calls = join(dir, 'adapter-calls');
  const configFile = join(dir, 'spoke.json');
  const failVerify = join(dir, 'fail-verify');
  const preload = join(dir, 'interrupt.mjs');
  writeFileSync(preload, `const fetchOriginal = globalThis.fetch;
globalThis.fetch = async (url, options) => {
  const endpoint = String(url);
  if (process.env.INTERRUPT_RECOVERY && endpoint.endsWith('/heartbeat') &&
      options?.body?.includes('PREPARED_RECOVERY_VERIFIED')) process.kill(process.pid, 'SIGKILL');
  const response = await fetchOriginal(url, options);
  if (process.env.INTERRUPT_UNLOCK && endpoint.endsWith('/authorize-prepared-unlock') && response.status === 201) {
    await response.body.cancel();
    throw new Error('isolated response lost');
  }
  return response;
};
`);
  const config = {
    healthUrl: 'http://127.0.0.1:' + healthServer.address().port + '/health',
    hubUrl, installationId, target, stage, customer, solution, receiptFile, adapter, privateKeyPem: key.privateKey,
    publisherPublicKeys: { publisher: publisher.publicKey, replacement: replacement.publicKey }, requirePublisherSignature: true,
  };
  const saveRequest = (body = request) => writeFileSync(requestFile, JSON.stringify(body), { mode: 0o600 });
  const command = (flag, selectedRequest, fault) => run(process.execPath, ['--import', preload, spoke, '--once',
    '--config', configFile, flag, selectedRequest, '--approval-token-file', approvalTokenFile], {
    env: { ...process.env, ...(fault && { [fault]: '1' }) },
  });
  const recover = (selectedRequest = requestFile, fault) => command('--recover-prepared', selectedRequest, fault);
  const unlock = fault => command('--unlock-prepared', requestFile, fault);
  const tick = async () => JSON.parse((await run(process.execPath, [spoke, '--once', '--config', configFile])).stdout);
  writeFileSync(configFile, JSON.stringify(config), { mode: 0o600 });
  writeFileSync(adapter, `#!${process.execPath}
const { appendFileSync, existsSync, readFileSync } = require('node:fs');
const [, , op, target, digest, archive] = process.argv;
const recovery = process.env.MDN_PREPARED_RECOVERY ? JSON.parse(process.env.MDN_PREPARED_RECOVERY) : null;
appendFileSync(${JSON.stringify(calls)}, op + '\\n');
if (readFileSync(archive).toString() !== ${JSON.stringify(bytes.toString())}) process.exit(1);
if (op === 'verify' && existsSync(${JSON.stringify(failVerify)})) {
  console.log(JSON.stringify({target,digest,status:'recovery_blocked'}));
  process.exit(0);
}
const prepared = recovery?.prepared ?? ${JSON.stringify(prepared)};
console.log(JSON.stringify({target,digest,status:'verified',protocol:'mdn-company-rollout-v1', recovery:prepared,
  installation:{anchorInstallationId:'isolated-anchor',release:prepared.release,resident:{version:'0.8.3'},workshop:{id:prepared.installationId,bundleDigest:prepared.bundleDigest}}}));
`, { mode: 0o700 });

  saveRequest();
  writeFileSync(approvalTokenFile, operator, { mode: 0o600 });
  await assert.rejects(recover(), /HTTP 403/);
  writeFileSync(approvalTokenFile, approver);
  assert.equal((await call(approval, 'POST', { ...request, installationId: 'another-spoke' }, approver)).status, 409);
  assert.equal((await call(approval, 'POST', { ...request, expiresAt: new Date().toISOString() }, approver)).status, 400);
  saveRequest({ ...request, target: 'wrong-target' });
  await assert.rejects(recover(), /matching signed one-shot/);
  assert.equal((await call(endpoint + '/resume', 'POST')).status, 200);
  await tick();
  assert.equal((await call(endpoint)).data.paused, true);
  assert.equal(existsSync(calls), false);

  assert.equal((await call('/api/v1/recalls', 'POST', { archiveDigest: digest, reason: 'fixture recall' }, approver)).status, 201);
  saveRequest();
  await assert.rejects(recover(), /HTTP 409/);
  await tick();
  assert.equal((await call(endpoint)).data.paused, true);
  assert.equal(existsSync(calls), false);
  assert.equal((await call('/api/v1/recalls/' + digest, 'DELETE', undefined, approver)).status, 200);
  await tick();

  const legacy = JSON.parse(heldBytes);
  delete legacy.health.checks.interruptedPreparedSignature;
  const legacyBytes = JSON.stringify(legacy);
  writeFileSync(receiptFile, legacyBytes);
  saveRequest({ ...request, receiptSha256: sha(legacyBytes) });
  await assert.rejects(recover(), /Local receipt does not match/);
  writeFileSync(receiptFile, heldBytes);

  const protectedReceipt = JSON.stringify({ ...JSON.parse(heldBytes), blockedReason: 'foundry_recovery_hold: FOUNDRY_ROLLBACK_CONFLICT' });
  writeFileSync(receiptFile, protectedReceipt);
  saveRequest({ ...request, receiptSha256: sha(protectedReceipt) });
  await assert.rejects(recover(), /Local receipt does not match/);
  assert.equal(existsSync(calls), false);
  writeFileSync(receiptFile, heldBytes);

  const replacementEnvelope = signReleaseAttestation({
    solution, solutionVersion: '0.8.3', archiveDigest: digest, channel: 'release', kind: 'solution',
    migration: { mode: 'maintenance', reversible: true },
  }, replacement.privateKey, 'replacement');
  assert.equal((await call('/api/v1/releases', 'POST', { signatureEnvelope: replacementEnvelope })).status, 201);
  saveRequest();
  await assert.rejects(recover(), /HTTP 409/);
  assert.equal(existsSync(calls), false);
  assert.equal((await call('/api/v1/releases', 'POST', { signatureEnvelope })).status, 201);

  // Fresh Hub authorization alone is insufficient if the Spoke does not trust the publisher.
  saveRequest({ ...request, requestId: randomUUID() });
  writeFileSync(configFile, JSON.stringify({ ...config, publisherPublicKeys: { publisher: pair().publicKey } }));
  assert.equal(JSON.parse((await recover()).stdout).action, 'blocked');
  assert.equal(existsSync(calls), false);
  assert.deepEqual(readFileSync(receiptFile), heldBytes);
  writeFileSync(configFile, JSON.stringify(config));
  saveRequest();
  const competing = { ...request, requestId: randomUUID() };
  const competingFile = join(dir, 'competing-request.json');
  writeFileSync(competingFile, JSON.stringify(competing), { mode: 0o600 });
  const crash = backend === 'SQLite';
  const [first, second] = await Promise.allSettled([
    recover(requestFile, crash && 'INTERRUPT_RECOVERY'), recover(competingFile, crash && 'INTERRUPT_RECOVERY'),
  ]);
  const localMarker = JSON.parse(readFileSync(receiptFile)).health.checks.preparedRecovery;
  const chosen = localMarker.id === request.requestId ? request : competing;
  const chosenFile = chosen === request ? requestFile : competingFile;
  const auditPath = receiptFile + '.prepared-recovery-' + chosen.requestId + '.json';
  const accepted = [first, second].filter(x => x.status === 'fulfilled');
  if (crash) {
    assert.equal(accepted.length, 0);
    assert.ok([first, second].some(result => result.reason.signal === 'SIGKILL'));
    assert.equal(JSON.parse(readFileSync(auditPath)).action, 'verified_pending_receipt');
  } else {
    assert.equal(accepted.length, 1);
    assert.equal(JSON.parse(accepted[0].value.stdout).action, 'recovered_prepared');
  }
  assert.equal(readFileSync(calls, 'utf8'), 'apply\n');
  assert.equal(JSON.parse((await recover(chosenFile)).stdout).action, 'already_recovered_prepared');
  assert.equal(JSON.parse(readFileSync(auditPath)).action, 'recovered_prepared');
  await tick();
  const { data: state } = await call(endpoint);
  assert.equal(state.paused, true);
  assert.equal(state.actual.ontologyRelease, candidateRelease);
  assert.equal(state.actual.archiveDigest, digest);
  assert.equal(readFileSync(calls, 'utf8'), 'apply\n');
  const local = JSON.parse(readFileSync(receiptFile));
  assert.deepEqual(local.health.checks.foundryDiagnostics, checks.foundryDiagnostics);
  const audit = JSON.parse(readFileSync(receiptFile + '.prepared-recovery-' + chosen.requestId + '.json'));
  assert.equal(audit.actor, 'reviewer');
  const events = (await call('/api/v1/events?installationId=' + installationId)).data;
  const validAudits = events.filter(event => event.kind === 'prepared_recovery_authorized' &&
    [request.requestId, competing.requestId].includes(event.detail.requestId));
  assert.equal(validAudits.length, 1);
  assert.equal(validAudits[0].actor, 'reviewer');
  assert.equal(validAudits[0].detail.requestId, chosen.requestId);
  assert.deepEqual(validAudits[0].detail.prepared, prepared);
  assert.deepEqual(audit.originalDiagnostics, checks.foundryDiagnostics);

  const recoveredBytes = readFileSync(receiptFile);
  const unlockRequest = { ...chosen, recoveryId: chosen.requestId, requestId: randomUUID(),
    installationSha256: localMarker.installationSha256, receiptSha256: sha(recoveredBytes),
    expiresAt: new Date(Date.now() + 60_000).toISOString() };
  const unlockEndpoint = endpoint + '/authorize-prepared-unlock';
  assert.equal((await call(unlockEndpoint, 'POST', { ...unlockRequest, baselineRelease: sha('wrong anchor') }, approver)).status, 409);
  saveRequest(unlockRequest);
  writeFileSync(approvalTokenFile, operator);
  await assert.rejects(unlock(), /requires Hub approve/);
  writeFileSync(approvalTokenFile, approver);
  writeFileSync(failVerify, '');
  await assert.rejects(unlock(), /Independent recovery readback/);
  rmSync(failVerify);
  healthy = false;
  await assert.rejects(unlock(), /passing configured read-only/);
  assert.deepEqual(readFileSync(receiptFile), recoveredBytes);
  healthy = true;
  await assert.rejects(unlock('INTERRUPT_UNLOCK'), /isolated response lost/);
  assert.deepEqual(readFileSync(receiptFile), recoveredBytes);
  const unlocked = JSON.parse((await unlock()).stdout);
  assert.deepEqual(unlocked, { action: 'prepared_unlock_verified', hubResumeRequired: true });
  assert.equal(JSON.parse(readFileSync(receiptFile)).blockedReason, 'foundry_recovery_hold: PREPARED_UNLOCK_AWAITING_TICK');
  await assert.rejects(unlock(), /Local receipt does not match/);
  assert.equal((await tick()).action, 'blocked');
  assert.equal((await call(endpoint)).data.paused, true);
  if (usePg) {
    assert.equal((await call('/api/v1/recalls', 'POST', { archiveDigest: digest, reason: 'recall after unlock' }, approver)).status, 201);
  }
  assert.equal((await call(endpoint + '/resume', 'POST')).status, 200);
  const healthyTick = await tick();
  if (usePg) {
    assert.equal(healthyTick.action, 'blocked');
    assert.equal((await call(endpoint)).data.paused, true);
    assert.equal(JSON.parse(readFileSync(receiptFile)).blockedReason, 'foundry_recovery_hold: PREPARED_UNLOCK_TICK_CONFLICT');
    assert.equal((await call('/api/v1/recalls/' + digest, 'DELETE', undefined, approver)).status, 200);
    assert.equal((await tick()).action, 'blocked');
    assert.equal((await call(endpoint)).data.paused, true);
    assert.deepEqual(readFileSync(calls, 'utf8').trim().split('\n'), ['apply', 'verify', 'verify', 'verify', 'verify']);
    return;
  }
  assert.equal(healthyTick.action, 'noop');
  assert.equal(healthyTick.reason, 'in_sync');
  assert.equal(healthyTick.report.health.status, 'healthy');
  assert.equal(JSON.parse(readFileSync(receiptFile)).preparedUnlockPending, undefined);
  const finalEvents = (await call('/api/v1/events?installationId=' + installationId)).data;
  assert.equal(finalEvents.filter(event => event.kind === 'prepared_recovery_unlock_authorized').length, 1);
  assert.deepEqual(readFileSync(calls, 'utf8').trim().split('\n'), ['apply', 'verify', 'verify', 'verify', 'verify']);
}
