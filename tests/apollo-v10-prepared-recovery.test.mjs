import { testDatabase } from './postgres.mjs';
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
import { buildFleetReport } from '../fleet-report.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { preparedRecoveryHold, preparedRecoveryProduct as solution, recoveryFingerprint } from '../prepared-recovery.mjs';
import { signReleaseAttestation } from '../signing.mjs';

const run = promisify(execFile);
const spoke = fileURLToPath(new URL('../spoke.mjs', import.meta.url));
const rustSpoke = process.env.APOLLO_TEST_RUST_SPOKE ?? fileURLToPath(new URL('../spoke-rs/target/debug/apollo-spoke', import.meta.url));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const pair = () => generateKeyPairSync('ed25519', {
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

for (const beforeReceipt of [false, true]) {
  const interruption = beforeReceipt ? 'before receipt' : 'competing recoveries';
  test(`named forward release reconfirms an expired guarded unlock with the original signature (${interruption})`,
    t => testPreparedRecovery(t, beforeReceipt, true));
}

test('fresh prepared unlock still supports the first named resume', t => testPreparedRecovery(t, false, false));

for (const otherOpen of [false, true]) {
  test(`prepared forward closes only the verified copy (another open copy: ${otherOpen})`,
    t => testPreparedRecovery(t, false, false, otherOpen));
}

async function testPreparedRecovery(t, beforeReceipt, reconfirm, otherOpen) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-recover-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const publisher = pair();
  const replacement = pair();
  const key = pair();
  const admin = 'prepared-recovery-admin-synthetic';
  const operator = 'prepared-recovery-operator-synthetic';
  const approver = 'prepared-recovery-approver-synthetic';
  const confirmer = 'prepared-resume-confirmer-synthetic';
  let clockOffsetMs = 0;
  const hubConfig = {
    ...testDatabase(t),
    artifactDir: join(dir, 'artifacts'), requireSignature: true,
    operatorToken: admin, publisherPublicKeys: { publisher: publisher.publicKey, replacement: replacement.publicKey },
    nowFn: () => new Date(Date.now() + clockOffsetMs),
    principals: [{ id: 'operations', role: 'operator', token: operator }, { id: 'reviewer', role: 'approver', token: approver },
      { id: 'confirmer', role: 'approver', token: confirmer }],
  };
  let hub = createApolloHubServer(hubConfig);
  const { port } = await hub.start(0, '127.0.0.1');
  t.after(() => hub.close());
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
  const legacyApproval = endpoint + '/authorize-prepared-recovery';
  const approval = endpoint + '/authorize-prepared-forward';
  const anchorInstallationId = randomUUID();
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
  const other = { product: 'Engine', archiveDigest: sha('unfinished engine') };
  if (otherOpen !== undefined) {
    // Generate the held bytes through a cut and a real recovery_required retry.
    const attempt = join(dir, 'ordinary');
    const config = join(dir, 'ordinary.json');
    writeFileSync(receiptFile, JSON.stringify({
      solution, solutionVersion: '0.8.1', digest: oldDigest, release: baselineRelease,
      ...(otherOpen && { rolloutProgress: { open: [other] } }),
    }), { mode: 0o600 });
    writeFileSync(config, JSON.stringify({
      hubUrl, installationId, target, stage, customer, solution, receiptFile, adapter: attempt,
      privateKeyPem: key.privateKey, publisherPublicKeys: hubConfig.publisherPublicKeys, requirePublisherSignature: true,
    }), { mode: 0o600 });
    writeFileSync(attempt, `#!${process.execPath}
const fs = require('node:fs');
const mark = __filename + '.started';
if (!fs.existsSync(mark)) {
  fs.writeFileSync(mark, 'started');
  process.kill(process.ppid, 'SIGKILL');
}
const [, , op, target, digest] = process.argv;
console.log(JSON.stringify({ target, digest, protocol: 'mdn-company-rollout-v1', status: 'recovery_required',
  reason: 'FOUNDRY_RECOVERY_NOT_VERIFIED', diagnostics: ${JSON.stringify(checks.foundryDiagnostics)} }));
`, { mode: 0o700 });
    const ordinary = () => run(process.execPath, [spoke, '--once', '--config', config]);
    await assert.rejects(ordinary(), { signal: 'SIGKILL' });
    const retry = JSON.parse((await ordinary()).stdout);
    assert.equal(retry.postReport.blockedReason, preparedRecoveryHold);
    assert.deepEqual(retry.postReport.health.checks._rolloutInProgress.open,
      [...(otherOpen ? [other] : []), { product: solution, archiveDigest: digest }]);
  } else {
    writeFileSync(receiptFile, JSON.stringify({
      solution, solutionVersion: '0.8.1', digest: oldDigest, release: baselineRelease, failedTargetDigest: digest,
      health: { status: 'unhealthy', checks }, blockedReason: preparedRecoveryHold,
    }), { mode: 0o600 });
    const held = buildFleetReport({
      installationId, stage, customer, solution, solutionVersion: '0.8.1', archiveDigest: oldDigest, ontologyRelease: baselineRelease,
      healthStatus: 'unhealthy', checks, blockedReason: preparedRecoveryHold, privateKeyPem: key.privateKey,
    });
    assert.equal((await call('/spoke/v1/heartbeat', 'POST', held)).status, 200);
  }
  const heldBytes = readFileSync(receiptFile);
  const request = {
    requestId: randomUUID(), approvalName: 'Item 157 synthetic forward release', customer, stage, anchorInstallationId, installationId, target, digest, receiptSha256: sha(heldBytes), baselineRelease, prepared, signatureSha256: recoveryFingerprint(signatureEnvelope),
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  };
  const requestFile = join(dir, 'request.json');
  const approvalTokenFile = join(dir, 'token');
  const adapter = join(dir, 'adapter');
  const calls = join(dir, 'adapter-calls');
  const configFile = join(dir, 'spoke.json');
  const failVerify = join(dir, 'fail-verify');
  const activation = join(dir, 'synthetic-active-publication');
  const commandProbe = join(dir, 'command-probe');
  writeFileSync(commandProbe, `#!${process.execPath}
if (process.env.MDN_PREPARED_RECOVERY !== undefined || process.env.MDN_PREPARED_FORWARD !== undefined) process.exit(1);
`, { mode: 0o700 });
  const preload = join(dir, 'interrupt.mjs');
  writeFileSync(preload, `import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
const rename = fs.renameSync;
if (process.env.INTERRUPT_BEFORE_RECEIPT) {
  fs.renameSync = (source, destination) => {
    if (destination === ${JSON.stringify(receiptFile)} && fs.readFileSync(source, 'utf8').includes('PREPARED_RECOVERY_VERIFIED')) {
      process.kill(process.pid, 'SIGKILL');
    }
    return rename(source, destination);
  };
  syncBuiltinESMExports();
}
const fetchOriginal = globalThis.fetch;
globalThis.fetch = async (url, options) => {
  const endpoint = String(url);
  if (process.env.INTERRUPT_RECOVERY && endpoint.endsWith('/heartbeat') &&
      options?.body?.includes('PREPARED_RECOVERY_VERIFIED')) process.kill(process.pid, 'SIGKILL');
  const response = await fetchOriginal(url, options);
  if (process.env.INTERRUPT_RESUME && endpoint.endsWith('/heartbeat') && response.status === 200 &&
      !options?.body?.includes('PREPARED_UNLOCK_AWAITING_TICK')) {
    await response.body.cancel();
    throw new Error('isolated resume heartbeat response lost');
  }
  if (process.env.INTERRUPT_UNLOCK && endpoint.endsWith('/authorize-prepared-unlock') && response.status === 201) {
    await response.body.cancel();
    throw new Error('isolated response lost');
  }
  return response;
};
`);
  const config = {
    ...(beforeReceipt && { desiredStateCacheFile: join(dir, 'desired.json') }),
    healthProbes: {
      http: [{ url: 'http://127.0.0.1:' + healthServer.address().port + '/health' }],
      commands: [{ command: commandProbe }],
    },
    hubUrl, installationId, target, stage, customer, solution, receiptFile, adapter, privateKeyPem: key.privateKey,
    publisherPublicKeys: { publisher: publisher.publicKey, replacement: replacement.publicKey }, requirePublisherSignature: true,
  };
  const saveRequest = (body = request) => writeFileSync(requestFile, JSON.stringify(body), { mode: 0o600 });
  const probeEnvironment = { ...process.env, MDN_PREPARED_FORWARD: 'fixture-sentinel', MDN_PREPARED_RECOVERY: 'fixture-sentinel' };
  const command = (flag, selectedRequest, fault) => run(process.execPath, ['--import', preload, spoke, '--once',
    '--config', configFile, flag, selectedRequest, '--approval-token-file', approvalTokenFile], {
    env: { ...probeEnvironment, ...(fault && { [fault]: '1' }) },
  });
  const recover = (selectedRequest = requestFile, fault) => command('--forward-prepared', selectedRequest, fault);
  const unlock = fault => command('--unlock-prepared', requestFile, fault);
  const tick = async fault => JSON.parse((await run(process.execPath, ['--import', preload, spoke, '--once', '--config', configFile], {
    env: { ...probeEnvironment, ...(fault && { [fault]: '1' }) },
  })).stdout);
  const rustTick = existsSync(rustSpoke) && (async () =>
    JSON.parse((await run(rustSpoke, ['--once', '--config', configFile], { env: probeEnvironment })).stdout));
  writeFileSync(configFile, JSON.stringify(config), { mode: 0o600 });
  writeFileSync(adapter, `#!${process.execPath}
const { appendFileSync, existsSync, readFileSync, writeFileSync } = require('node:fs');
const [, , op, target, digest, archive] = process.argv;
if (op === 'verify' && (process.env.MDN_PREPARED_RECOVERY !== undefined ||
    process.env.MDN_PREPARED_FORWARD !== undefined)) process.exit(1);
if (op === 'apply' && process.env.MDN_PREPARED_RECOVERY !== undefined) process.exit(1);
const recovery = process.env.MDN_PREPARED_FORWARD ? JSON.parse(process.env.MDN_PREPARED_FORWARD) : null;
if (op === 'apply' && recovery?.anchorInstallationId !== ${JSON.stringify(anchorInstallationId)}) process.exit(1);
appendFileSync(${JSON.stringify(calls)}, op + '\\n');
if (readFileSync(archive).toString() !== ${JSON.stringify(bytes.toString())}) process.exit(1);
if (op === 'apply') writeFileSync(${JSON.stringify(activation)}, 'published');
if (op === 'verify' && (existsSync(${JSON.stringify(failVerify)}) || !existsSync(${JSON.stringify(activation)}))) {
  console.log(JSON.stringify({target,digest,status:'recovery_blocked'}));
  process.exit(0);
}
const prepared = recovery?.prepared ?? ${JSON.stringify(prepared)};
console.log(JSON.stringify({target,digest,status:'verified',protocol:'mdn-company-rollout-v1', recovery:prepared,
  installation:{anchorInstallationId:${JSON.stringify(anchorInstallationId)},release:prepared.release,resident:{version:'0.8.3'},workshop:{id:prepared.installationId,bundleDigest:prepared.bundleDigest}}}));
`, { mode: 0o700 });

  if (otherOpen !== undefined) {
    saveRequest();
    writeFileSync(approvalTokenFile, approver, { mode: 0o600 });
    assert.equal(JSON.parse((await recover()).stdout).heartbeatAccepted, true);
    const bytes = readFileSync(receiptFile);
    const recovered = JSON.parse(bytes);
    const progress = otherOpen ? { open: [other] } : undefined;
    assert.deepEqual(recovered.rolloutProgress, progress);
    assert.deepEqual(recovered.health.checks._rolloutInProgress, progress);
    const { data: reported } = await call(endpoint);
    assert.equal(reported.signatureVerified, true);
    assert.deepEqual(reported.healthChecks._rolloutInProgress, progress);
    const requestId = randomUUID();
    saveRequest({ ...request, requestId, recoveryId: request.requestId,
      installationSha256: recovered.health.checks.preparedRecovery.installationSha256, receiptSha256: sha(bytes) });
    assert.equal(JSON.parse((await unlock()).stdout).action, 'prepared_unlock_verified');
    assert.equal((await tick()).reason, 'prepared_unlock_awaiting_named_resume');
    assert.equal((await call(endpoint + '/resume-prepared', 'POST', { requestId }, approver)).status, 201);
    for (let i = 0; i < 2; i++) {
      const result = await tick();
      assert.equal(result.reason, otherOpen ? 'prepared_unlock_awaiting_healthy_tick' : 'in_sync');
      assert.equal(result.report.health.status, otherOpen ? 'unknown' : 'healthy');
      assert.deepEqual(result.report.health.checks._rolloutInProgress, progress);
      assert.deepEqual(JSON.parse(readFileSync(receiptFile)).rolloutProgress, progress);
      assert.equal((await call(endpoint)).data.paused, otherOpen);
    }
    if (otherOpen) {
      const repaired = JSON.parse(readFileSync(receiptFile));
      delete repaired.rolloutProgress;
      writeFileSync(receiptFile, JSON.stringify(repaired));
      const completed = await tick();
      assert.equal(completed.reason, 'in_sync');
      assert.equal(completed.report.health.checks._rolloutInProgress, undefined);
      assert.equal((await call(endpoint)).data.paused, false);
    }
    assert.equal(readFileSync(calls, 'utf8'), 'apply\nverify\n');
    return;
  }

  assert.equal((await call(approval, 'POST', request)).status, 403);
  assert.equal((await call(legacyApproval, 'POST', request)).status, 403);
  saveRequest();
  writeFileSync(approvalTokenFile, operator, { mode: 0o600 });
  await assert.rejects(recover(), /HTTP 403/);
  writeFileSync(approvalTokenFile, approver);
  assert.equal((await call(approval, 'POST', { ...request, installationId: 'another-spoke' }, approver)).status, 409);
  assert.equal((await call(approval, 'POST', { ...request, expiresAt: new Date().toISOString() }, approver)).status, 400);
  saveRequest({ ...request, target: 'wrong-target' });
  await assert.rejects(recover(), /matching signed one-shot/);
  assert.equal((await call(endpoint + '/resume', 'POST')).status, 409);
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

  assert.equal((await call(legacyApproval, 'POST', request, approver)).status, 409);
  assert.equal((await call(approval, 'POST', { ...request, customer: 'other-customer' }, approver)).status, 409);
  assert.equal((await call(approval, 'POST', { ...request, approvalName: '' }, approver)).status, 400);
  const freeze = await call('/api/v1/freezes', 'POST', { scope: 'global', reason: 'synthetic release freeze' }, approver);
  assert.equal(freeze.status, 201);
  await assert.rejects(recover(), /Hub refused/);
  assert.equal(existsSync(calls), false);
  assert.equal((await call('/api/v1/freezes/' + freeze.data.id, 'DELETE', undefined, approver)).status, 200);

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
  let chosen;
  if (beforeReceipt) {
    await assert.rejects(recover(requestFile, 'INTERRUPT_BEFORE_RECEIPT'), { signal: 'SIGKILL' });
    const auditPath = receiptFile + '.prepared-forward-' + request.requestId + '.json';
    assert.equal(JSON.parse(readFileSync(auditPath)).action, 'verified_pending_receipt');
    assert.deepEqual(readFileSync(receiptFile), heldBytes);
    assert.equal(readFileSync(calls, 'utf8'), 'apply\n');
    const completed = JSON.parse((await recover()).stdout);
    assert.equal(completed.action, 'recovered_prepared');
    assert.equal(completed.heartbeatAccepted, true);
    const cached = JSON.parse(readFileSync(config.desiredStateCacheFile));
    assert.equal(cached.installationId, installationId);
    assert.equal(cached.lastDirectiveAction, 'blocked');
    assert.equal(JSON.parse(readFileSync(receiptFile)).blockedReason, 'foundry_recovery_hold: PREPARED_RECOVERY_VERIFIED');
    assert.equal(readFileSync(calls, 'utf8'), 'apply\nverify\n');
    chosen = request;
  } else {
    const results = await Promise.allSettled([
      recover(requestFile, 'INTERRUPT_RECOVERY'), recover(competingFile, 'INTERRUPT_RECOVERY'),
    ]);
    assert.ok(results.every(result => result.status === 'rejected'));
    assert.ok(results.some(result => result.reason.signal === 'SIGKILL'));
    const marker = JSON.parse(readFileSync(receiptFile)).health.checks.preparedRecovery;
    chosen = marker.id === request.requestId ? request : competing;
    const auditPath = receiptFile + '.prepared-forward-' + chosen.requestId + '.json';
    assert.equal(JSON.parse(readFileSync(auditPath)).action, 'verified_pending_receipt');
    assert.equal(readFileSync(calls, 'utf8'), 'apply\n');
    assert.equal(JSON.parse((await recover(chosen === request ? requestFile : competingFile)).stdout).action, 'already_recovered_prepared');
    assert.equal(JSON.parse(readFileSync(auditPath)).action, 'recovered_prepared');
  }
  const localMarker = JSON.parse(readFileSync(receiptFile)).health.checks.preparedRecovery;
  await tick();
  const { data: state } = await call(endpoint);
  assert.equal(state.paused, true);
  assert.equal(state.actual.ontologyRelease, candidateRelease);
  assert.equal(state.actual.archiveDigest, digest);
  assert.equal(readFileSync(calls, 'utf8'), beforeReceipt ? 'apply\nverify\n' : 'apply\n');
  const local = JSON.parse(readFileSync(receiptFile));
  assert.deepEqual(local.health.checks.foundryDiagnostics, checks.foundryDiagnostics);
  const audit = JSON.parse(readFileSync(receiptFile + '.prepared-forward-' + chosen.requestId + '.json'));
  assert.equal(audit.actor, 'reviewer');
  const events = (await call('/api/v1/events?installationId=' + installationId)).data;
  const validAudits = events.filter(event => event.kind === 'prepared_forward_authorized' &&
    [request.requestId, competing.requestId].includes(event.detail.requestId));
  assert.equal(validAudits.length, 1);
  assert.equal(validAudits[0].actor, 'reviewer');
  assert.equal(validAudits[0].detail.requestId, chosen.requestId);
  assert.deepEqual(validAudits[0].detail.prepared, prepared);
  assert.deepEqual(audit.originalDiagnostics, checks.foundryDiagnostics);
  assert.deepEqual(Buffer.from(audit.heldReceiptBase64, 'base64'), heldBytes);
  assert.equal(audit.request.anchorInstallationId, anchorInstallationId);

  const recoveredBytes = readFileSync(receiptFile);
  const unlockRequest = { ...chosen, recoveryId: chosen.requestId, requestId: randomUUID(),
    installationSha256: localMarker.installationSha256, receiptSha256: sha(recoveredBytes),
    expiresAt: new Date(Date.now() + 60_000).toISOString() };
  const unlockEndpoint = endpoint + '/authorize-prepared-unlock';
  assert.equal((await call(unlockEndpoint, 'POST', unlockRequest)).status, 403);
  assert.equal((await call(unlockEndpoint, 'POST', { ...unlockRequest, baselineRelease: sha('wrong anchor') }, approver)).status, 409);
  saveRequest(unlockRequest);
  writeFileSync(approvalTokenFile, operator);
  await assert.rejects(unlock(), /requires Hub approve/);
  writeFileSync(approvalTokenFile, approver);
  const recoveryAuditPath = receiptFile + '.prepared-forward-' + chosen.requestId + '.json';
  writeFileSync(recoveryAuditPath, JSON.stringify({ ...audit, action: 'verified_pending_receipt' }));
  assert.equal((await call(endpoint + '/reconfirm-prepared-resume', 'POST', {
    requestId: unlockRequest.requestId, confirmationId: randomUUID(),
  }, confirmer)).status, 409);
  await assert.rejects(unlock(), /Original prepared recovery audit does not match/);
  assert.deepEqual(readFileSync(receiptFile), recoveredBytes);
  writeFileSync(recoveryAuditPath, JSON.stringify(audit));
  writeFileSync(failVerify, '');
  await assert.rejects(unlock(), /Independent recovery readback/);
  rmSync(failVerify);
  healthy = false;
  await assert.rejects(unlock(), /passing configured read-only/);
  assert.deepEqual(readFileSync(receiptFile), recoveredBytes);
  healthy = true;
  await assert.rejects(unlock('INTERRUPT_UNLOCK'), /isolated response lost/);
  assert.deepEqual(readFileSync(receiptFile), recoveredBytes);
  clockOffsetMs = Date.parse(unlockRequest.expiresAt) - Date.now() + 1_000;
  assert.equal((await call(endpoint + '/reconfirm-prepared-resume', 'POST', {
    requestId: unlockRequest.requestId, confirmationId: randomUUID(),
  }, confirmer)).status, 409);
  assert.equal((await call(endpoint)).data.paused, true);
  clockOffsetMs = 0;
  const unlocked = JSON.parse((await unlock()).stdout);
  assert.deepEqual(unlocked, { action: 'prepared_unlock_verified', hubResumeRequired: true });
  assert.equal(JSON.parse(readFileSync(receiptFile)).blockedReason, 'foundry_recovery_hold: PREPARED_UNLOCK_AWAITING_TICK');
  assert.equal(JSON.parse((await unlock()).stdout).action, 'already_prepared_unlock_verified');
  assert.equal((await ((beforeReceipt && rustTick) || tick)()).action, 'blocked');
  assert.equal((await call(endpoint)).data.paused, true);
  const resume = endpoint + '/resume-prepared';
  const resumeBody = { requestId: unlockRequest.requestId };
  assert.equal((await call(endpoint + '/resume', 'POST')).status, 409);
  const renew = endpoint + '/reconfirm-prepared-resume';
  const renewalBody = { ...resumeBody, confirmationId: randomUUID() };
  assert.equal((await call(resume, 'POST', resumeBody)).status, 403);
  assert.equal((await call(renew, 'POST', renewalBody)).status, 403);
  assert.equal((await call(resume, 'POST', resumeBody, operator)).status, 403);
  assert.equal((await call(renew, 'POST', renewalBody, confirmer)).status, 409);
  if (reconfirm) {
    clockOffsetMs = Date.parse(unlockRequest.expiresAt) - Date.now() + 1_000;
    assert.equal((await call(resume, 'POST', resumeBody, approver)).status, 409);
    assert.equal((await tick()).action, 'blocked');
    assert.equal((await call(endpoint)).data.paused, true);
  }
  assert.equal((await call(resume, 'POST', { requestId: randomUUID() }, approver)).status, 409);

  // An archive with the same digest but a replacement envelope cannot unlock or release the hold.
  assert.equal((await call('/api/v1/releases', 'POST', { signatureEnvelope: replacementEnvelope })).status, 201);
  const resumePath = reconfirm ? renew : resume;
  const resumeRequest = reconfirm ? renewalBody : resumeBody;
  const resumeToken = reconfirm ? confirmer : approver;
  assert.equal((await call(resumePath, 'POST', resumeRequest, resumeToken)).status, 409);
  assert.equal((await call('/api/v1/releases', 'POST', { signatureEnvelope })).status, 201);
  assert.equal((await call(resumePath, 'POST', resumeRequest, resumeToken)).status, 201);
  assert.equal((await call(resumePath, 'POST', resumeRequest, resumeToken)).status, 201);
  assert.equal((await call(renew, 'POST', { ...renewalBody, confirmationId: randomUUID() }, confirmer)).status, 409);
  assert.equal((await call(endpoint)).data.paused, true);

  assert.equal((await call('/api/v1/recalls', 'POST', { archiveDigest: digest, reason: 'recall after named resume' }, approver)).status, 201);
  assert.equal((await tick()).action, 'blocked');
  assert.equal((await call(endpoint)).data.paused, true);
  assert.equal((await call('/api/v1/recalls/' + digest, 'DELETE', undefined, approver)).status, 200);

  writeFileSync(configFile, JSON.stringify({ ...config, publisherPublicKeys: { publisher: pair().publicKey } }));
  assert.equal((await tick()).action, 'blocked');
  assert.equal((await call(endpoint)).data.paused, true);
  writeFileSync(configFile, JSON.stringify(config));
  await assert.rejects(tick('INTERRUPT_RESUME'), /isolated resume heartbeat response lost/);
  assert.equal(JSON.parse(readFileSync(receiptFile)).preparedUnlockReady, true);
  assert.equal((await call(endpoint)).data.paused, false);
  await hub.close();
  hub = createApolloHubServer(hubConfig);
  await hub.start(port, '127.0.0.1');
  const restartedTick = (beforeReceipt && rustTick) || tick;
  const healthyTick = await restartedTick();
  assert.equal(healthyTick.action, 'noop');
  assert.equal(healthyTick.reason, 'in_sync');
  assert.equal(healthyTick.report.health.status, 'healthy');
  assert.equal(healthyTick.report.health.checks.preparedUnlockAuditClosed,
    healthyTick.report.health.checks.preparedUnlock.approvalSha256);
  assert.equal(JSON.parse(readFileSync(receiptFile)).preparedUnlockPending, undefined);
  const regular = await restartedTick();
  assert.equal(regular.action, 'noop');
  assert.equal(regular.report.health.checks.command_0.ok, true);
  const finalEvents = (await call('/api/v1/events?installationId=' + installationId)).data;
  for (const kind of ['prepared_recovery_unlock_authorized', 'prepared_recovery_resume_authorized', 'prepared_recovery_resumed']) {
    const matching = finalEvents.filter(event => event.kind === kind);
    assert.equal(matching.length, 1);
    assert.equal(matching[0].actor, kind === 'prepared_recovery_unlock_authorized' || !reconfirm ? 'reviewer' : 'confirmer');
  }
  const confirmations = finalEvents.filter(event => event.kind === 'prepared_recovery_resume_reconfirmed');
  assert.equal(confirmations.length, reconfirm ? 1 : 0);
  if (reconfirm) {
    const confirmation = confirmations[0];
    const originalUnlock = finalEvents.find(event => event.kind === 'prepared_recovery_unlock_authorized');
    assert.equal(confirmation.actor, 'confirmer');
    assert.equal(confirmation.detail.requestId, renewalBody.confirmationId);
    assert.equal(confirmation.detail.unlockRequestId, unlockRequest.requestId);
    assert.equal(confirmation.detail.unlockSha256, recoveryFingerprint(originalUnlock.detail));
  }
  assert.equal((await call('/api/v1/audit/verify')).data.valid, true);
  assert.deepEqual(readFileSync(calls, 'utf8').trim().split('\n'), ['apply', ...(beforeReceipt ? ['verify'] : []), 'verify', 'verify', 'verify', 'verify']);
}
