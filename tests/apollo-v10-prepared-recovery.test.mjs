import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import pg from 'pg';
import { buildFleetReport } from '../fleet-report.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { preparedRecoveryHold, preparedRecoveryProduct as solution } from '../prepared-recovery.mjs';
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
  const key = pair();
  const admin = 'prepared-recovery-admin-synthetic';
  const operator = 'prepared-recovery-operator-synthetic';
  const approver = 'prepared-recovery-approver-synthetic';
  const pgSchema = 'apollo_prepared_' + randomUUID().replaceAll('-', '');
  const usePg = backend === 'PostgreSQL';
  const hub = createApolloHubServer({
    ...(usePg ? { databaseUrl, pgSchema } : { dbPath: join(dir, 'hub.db') }),
    artifactDir: join(dir, 'artifacts'), requireSignature: true,
    operatorToken: admin, publisherPublicKeys: { publisher: publisher.publicKey },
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
  const checks = { foundryDiagnostics: { apply: { phase: 'apply', reason: 'FORGE_PROCESS_FAILED' } } };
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
    requestId: randomUUID(), installationId, target, digest, receiptSha256: sha(heldBytes), baselineRelease, prepared,
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  };
  const requestFile = join(dir, 'request.json');
  const approvalTokenFile = join(dir, 'token');
  const adapter = join(dir, 'adapter');
  const calls = join(dir, 'adapter-calls');
  const configFile = join(dir, 'spoke.json');
  const config = {
    hubUrl, installationId, target, stage, customer, solution, receiptFile, adapter, privateKeyPem: key.privateKey,
    publisherPublicKeys: { publisher: publisher.publicKey }, requirePublisherSignature: true,
  };
  const saveRequest = (body = request) => writeFileSync(requestFile, JSON.stringify(body), { mode: 0o600 });
  const recover = (selectedRequest = requestFile) => run(process.execPath, [spoke, '--once', '--config', configFile, '--recover-prepared', selectedRequest,
    '--approval-token-file', approvalTokenFile]);
  const tick = async () => JSON.parse((await run(process.execPath, [spoke, '--once', '--config', configFile])).stdout);
  writeFileSync(configFile, JSON.stringify(config), { mode: 0o600 });
  writeFileSync(adapter, `#!${process.execPath}
const { appendFileSync, readFileSync } = require('node:fs');
const [, , op, target, digest, archive] = process.argv;
const recovery = JSON.parse(process.env.MDN_PREPARED_RECOVERY);
appendFileSync(${JSON.stringify(calls)}, op + '\\n');
if (readFileSync(archive).toString() !== ${JSON.stringify(bytes.toString())}) process.exit(1);
const prepared = recovery.prepared;
console.log(JSON.stringify({target,digest,status:'verified',protocol:'mdn-company-rollout-v1', recovery:prepared,
  installation:{release:prepared.release,resident:{version:'0.8.3'},workshop:{id:prepared.installationId,bundleDigest:prepared.bundleDigest}}}));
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

  const protectedReceipt = JSON.stringify({ ...JSON.parse(heldBytes), blockedReason: 'foundry_recovery_hold: FOUNDRY_ROLLBACK_CONFLICT' });
  writeFileSync(receiptFile, protectedReceipt);
  saveRequest({ ...request, receiptSha256: sha(protectedReceipt) });
  await assert.rejects(recover(), /Local receipt does not match/);
  assert.equal(existsSync(calls), false);
  writeFileSync(receiptFile, heldBytes);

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
  const [first, second] = await Promise.allSettled([recover(), recover(competingFile)]);
  const chosen = first.status === 'fulfilled' ? request : competing;
  const accepted = [first, second].filter(x => x.status === 'fulfilled');
  assert.equal(accepted.length, 1);
  assert.deepEqual(JSON.parse(accepted[0].value.stdout), {
    action: 'recovered_prepared', reason: 'foundry_recovery_hold: PREPARED_RECOVERY_VERIFIED', heartbeatAccepted: true,
  });
  assert.equal(readFileSync(calls, 'utf8'), 'apply\n');
  await assert.rejects(recover(), /Local receipt does not match/);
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
}
