import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import pg from 'pg';
import { buildFleetReport } from '../fleet-report.mjs';
import { createApolloHubServer } from '../hub.mjs';
import {
  preparedRecoveryHold,
  preparedRecoveryProduct as solution,
  preparedUnlockFence,
  preparedVerifiedHold,
  recoveryFingerprint,
} from '../prepared-recovery.mjs';
import { signReleaseAttestation } from '../signing.mjs';

const run = promisify(execFile);
const spoke = fileURLToPath(new URL('../spoke.mjs', import.meta.url));
const rustSpoke = process.env.APOLLO_TEST_RUST_SPOKE ?? fileURLToPath(new URL('../spoke-rs/target/debug/apollo-spoke', import.meta.url));
const vmAdapter = fileURLToPath(new URL('../adapters/vm/mdn-rollout', import.meta.url));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const pair = () => generateKeyPairSync('ed25519', {
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
const databaseUrl = process.env.APOLLO_TEST_DATABASE_URL;

function spokeRunner(flavor) {
  const bin = flavor === 'rust' ? rustSpoke : process.execPath;
  const prefix = flavor === 'rust' ? [] : [spoke];
  return (args, env) => run(bin, [...prefix, ...args], { env });
}

async function startJsonServer(t, handler) {
  const server = createServer(async (req, res) => {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks)) : undefined;
      const out = await handler(req, body);
      const status = out?.__status ?? 200;
      const payload = out?.__status ? out.body : out;
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(payload));
    } catch (error) {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: String(error) }));
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  return `http://127.0.0.1:${server.address().port}`;
}

async function createHubFixture(t, dir, backend) {
  const publisher = pair();
  const key = pair();
  const admin = 'first-onboard-admin-synthetic-token';
  const operator = 'first-onboard-operator-synthetic-token';
  const approver = 'first-onboard-approver-synthetic-token';
  const confirmer = 'first-onboard-confirmer-synthetic-token';
  let clockOffsetMs = 0;
  const pgSchema = 'apollo_fo_' + randomUUID().replaceAll('-', '');
  const usePg = backend === 'PostgreSQL';
  const hubConfig = {
    ...(usePg ? { databaseUrl, pgSchema } : { dbPath: join(dir, 'hub.db') }),
    artifactDir: join(dir, 'artifacts'),
    requireSignature: true,
    operatorToken: admin,
    publisherPublicKeys: { publisher: publisher.publicKey },
    nowFn: () => new Date(Date.now() + clockOffsetMs),
    principals: [
      { id: 'operations', role: 'operator', token: operator },
      { id: 'reviewer', role: 'approver', token: approver },
      { id: 'confirmer', role: 'approver', token: confirmer },
    ],
  };
  let hub = createApolloHubServer(hubConfig);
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
    const res = await fetch(hubUrl + path, {
      method,
      headers: {
        authorization: 'Bearer ' + token,
        ...(body && !Buffer.isBuffer(body) && { 'content-type': 'application/json' }),
      },
      body: Buffer.isBuffer(body) ? body : JSON.stringify(body),
    });
    return { status: res.status, data: await res.json() };
  };
  const restartHub = async () => {
    await hub.close();
    hub = createApolloHubServer(hubConfig);
    await hub.start(port, '127.0.0.1');
  };
  return {
    publisher, key, admin, operator, approver, confirmer, hubUrl, call, restartHub,
    setClockOffset: ms => { clockOffsetMs = ms; },
  };
}

// 1. Happy path + Report 2 HTTP health probes + expired unlock reconfirmation + restart + healthy polling
//    across BOTH Node Spoke & compiled Rust Spoke, and BOTH SQLite & PostgreSQL 17.
for (const backend of ['SQLite', 'PostgreSQL']) {
  for (const flavor of ['node', 'rust', 'node-successor']) {
    test(`first-onboarding paused forward recovery + read-only HTTP health probes + reconfirm + restart (${flavor}, ${backend})`, {
      skip: (backend === 'PostgreSQL' && !databaseUrl && 'APOLLO_TEST_DATABASE_URL not set')
        || (flavor === 'rust' && !existsSync(rustSpoke) && 'compiled apollo-spoke binary not found'),
    }, async t => {
      const dir = realpathSync(mkdtempSync(join(tmpdir(), `apollo-fo-${flavor}-`)));
      t.after(() => rmSync(dir, { recursive: true, force: true }));
      const env = await createHubFixture(t, dir, backend);
      const execSpoke = spokeRunner(flavor);

      const bytes = Buffer.from(`first-onboarding signed archive ${flavor} ${backend}`);
      const digest = sha(bytes);
      const useSuccessor = flavor === 'node-successor';
      const version = useSuccessor ? '0.8.4' : '0.8.3';
      const previousBytes = Buffer.from('original held archive');
      const previousDigest = useSuccessor ? sha(previousBytes) : digest;
      const previousSignature = signReleaseAttestation({
        solution, solutionVersion: '0.8.3', archiveDigest: previousDigest, channel: 'release', kind: 'solution',
        migration: { mode: 'maintenance', reversible: true },
      }, env.publisher.privateKey, 'publisher');
      if (useSuccessor) {
        assert.equal((await env.call('/api/v1/artifacts/' + previousDigest, 'PUT', previousBytes)).status, 201);
        assert.equal((await env.call('/api/v1/releases', 'POST', {signatureEnvelope:previousSignature})).status, 201);
      }
      const baselineRelease = sha('live-resident-0.8.1-release');
      const candidateRelease = sha('unique-prepared-0.8.3-release');
      const installationId = `mdn-company-fo-${flavor}`;
      const customer = 'mdn-company';
      const stage = 'production';
      const target = installationId;
      const anchorInstallationId = randomUUID();
      const prepared = {
        installationId: randomUUID(),
        release: candidateRelease,
        bundleDigest: sha('candidate-bundle-' + flavor),
      };
      const endpoint = `/api/v1/installations/${installationId}`;

      assert.equal((await env.call('/api/v1/artifacts/' + digest, 'PUT', bytes)).status, 201);
      const signatureEnvelope = signReleaseAttestation({
        solution, solutionVersion: version, archiveDigest: digest, channel: 'release', kind: 'solution',
        migration: { mode: 'maintenance', reversible: true },
      }, env.publisher.privateKey, 'publisher');
      assert.equal((await env.call('/api/v1/releases', 'POST', { signatureEnvelope })).status, 201);
      assert.equal((await env.call('/api/v1/installations', 'POST', {
        installationId, customer, stage, channel: 'release', desiredSolution: solution,
        desiredSolutionVersion: '0.8.3', desiredArchiveDigest: previousDigest, publicKeyPem: env.key.publicKey,
      })).status, 201);

      // Realistic first-onboarding hold (NO prior release anywhere on Hub or Spoke!)
      const holdChecks = {
        rollback: { enabled: false, status: 'recovery_required', fullRollback: false, partialRollback: false, revertedProducts: [], unrevertedProducts: [], steps: [] },
        foundryDiagnostics: {
          apply: { phase: 'apply', reason: 'FOUNDRY_PREPARE_TRANSPORT_ERROR', failedStage: 'prepare_solution_upgrade' },
          restore: { phase: 'restore', reason: 'NO_APPLIED_CANDIDATE' },
        },
      };
      const receiptFile = join(dir, 'spoke-receipt.json');
      writeFileSync(receiptFile, JSON.stringify({
        solution,
        solutionVersion: '0.0.0',
        digest: null,
        lastVerifiedAt: null,
        health: { status: 'unhealthy', lastVerifiedAt: null, checks: holdChecks },
        blockedReason: preparedRecoveryHold,
        failedTargetDigest: previousDigest,
      }), { mode: 0o600 });
      const heldBytes = readFileSync(receiptFile);

      const heldHeartbeat = buildFleetReport({
        installationId, stage, customer, solution,
        solutionVersion: '0.0.0', archiveDigest: null, ontologyRelease: null,
        healthStatus: 'unhealthy', checks: holdChecks, blockedReason: preparedRecoveryHold,
        lastVerifiedAt: null, privateKeyPem: env.key.privateKey,
      });
      assert.equal((await env.call('/spoke/v1/heartbeat', 'POST', heldHeartbeat)).status, 200);
      const beforeStatus = (await env.call(endpoint)).data;
      assert.equal(beforeStatus.paused, true);
      assert.equal(beforeStatus.actual.solutionVersion, '0.0.0');
      assert.equal(beforeStatus.actual.archiveDigest, null);
      assert.equal(beforeStatus.actual.ontologyRelease, null);

      // Report 2 read-only HTTP health probe endpoints
      let residentRelease = candidateRelease;
      let residentStatus = 200;
      let gatewayOk = true;
      const residentUrl = await startJsonServer(t, req => {
        assert.equal(req.url, '/health');
        assert.equal(req.headers.authorization, undefined);
        return { __status: residentStatus, body: { status: residentStatus === 200 ? 'ok' : 'unhealthy', ontologyRelease: residentRelease } };
      });
      const gatewayUrl = await startJsonServer(t, req => {
        assert.equal(req.url, '/health');
        assert.equal(req.headers.authorization, undefined);
        return gatewayOk
          ? { ok: true, service: 'mdn-mcp', status: 'ok' }
          : { __status: 503, body: { ok: false, service: 'mdn-mcp', status: 'unhealthy' } };
      });

      const commandProbe = join(dir, 'command-probe');
      writeFileSync(commandProbe, `#!${process.execPath}
if (process.env.MDN_PREPARED_RECOVERY !== undefined || process.env.MDN_PREPARED_FORWARD !== undefined) process.exit(1);
`, { mode: 0o700 });

      const callsFile = join(dir, 'adapter-calls.log');
      const activeFlag = join(dir, 'activated');
      const adapter = join(dir, 'adapter');
      writeFileSync(adapter, `#!${process.execPath}
const { appendFileSync, existsSync, readFileSync, writeFileSync } = require('node:fs');
const [, , op, targetArg, digestArg, archiveArg] = process.argv;
if (op === 'verify' && (process.env.MDN_PREPARED_RECOVERY !== undefined || process.env.MDN_PREPARED_FORWARD !== undefined)) process.exit(1);
if (op === 'apply' && process.env.MDN_PREPARED_RECOVERY !== undefined) process.exit(1);
const fwd = process.env.MDN_PREPARED_FORWARD ? JSON.parse(process.env.MDN_PREPARED_FORWARD) : null;
if (op === 'apply') {
  if (!fwd || fwd.firstOnboarding !== true || fwd.baselineRelease !== ${JSON.stringify(baselineRelease)} || fwd.anchorInstallationId !== ${JSON.stringify(anchorInstallationId)}) process.exit(1);
}
if (readFileSync(archiveArg).toString() !== ${JSON.stringify(bytes.toString())}) process.exit(1);
appendFileSync(${JSON.stringify(callsFile)}, op + '\\n');
if (op === 'apply') writeFileSync(${JSON.stringify(activeFlag)}, '1');
if (op === 'verify' && !existsSync(${JSON.stringify(activeFlag)})) {
  console.log(JSON.stringify({ target: targetArg, digest: digestArg, status: 'recovery_blocked' }));
  process.exit(0);
}
const prep = fwd?.prepared ?? ${JSON.stringify(prepared)};
console.log(JSON.stringify({
  protocol: 'mdn-company-rollout-v1',
  target: targetArg,
  digest: digestArg,
  status: op === 'preflight' ? 'ready' : 'verified',
  successor: fwd?.successor,
  recovery: prep,
  installation: {
    anchorInstallationId: ${JSON.stringify(anchorInstallationId)},
    release: prep.release,
    resident: { version: ${JSON.stringify(version)} },
    workshop: { id: prep.installationId, bundleDigest: prep.bundleDigest },
  },
}));
`, { mode: 0o700 });

      const configFile = join(dir, 'spoke-config.json');
      const baseConfig = {
        hubUrl: env.hubUrl,
        installationId,
        target,
        stage,
        customer,
        solution,
        receiptFile,
        adapter,
        privateKeyPem: env.key.privateKey,
        publisherPublicKeys: { publisher: env.publisher.publicKey },
        requirePublisherSignature: true,
        healthProbes: {
          http: [
            { name: 'mdn_company_resident', url: `${residentUrl}/health`, timeoutMs: 5000, expectOntologyRelease: true },
            { name: 'mdn_mcp_gateway', url: `${gatewayUrl}/health`, timeoutMs: 5000 },
          ],
          commands: [{ command: commandProbe }],
        },
      };
      const writeCfg = (cfg = baseConfig) => writeFileSync(configFile, JSON.stringify(cfg), { mode: 0o600 });
      writeCfg();

      const request = {
        requestId: randomUUID(),
        approvalName: `First-onboarding forward ${flavor} ${backend}`,
        customer,
        stage,
        anchorInstallationId,
        installationId,
        target,
        digest,
        receiptSha256: sha(heldBytes),
        baselineRelease,
        firstOnboarding: true,
        ...(useSuccessor && { successor: {
          previousDigest, previousVersion:'0.8.3', version, previousSignatureSha256:recoveryFingerprint(previousSignature),
          evaluationPlanDigest:sha('new-plan'), staticEvaluationId:randomUUID(), scenarioEvaluationId:randomUUID(),
        } }),
        prepared,
        signatureSha256: recoveryFingerprint(signatureEnvelope),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      };
      const requestFile = join(dir, 'forward-request.json');
      const tokenFile = join(dir, 'approver-token');
      writeFileSync(requestFile, JSON.stringify(request), { mode: 0o600 });
      writeFileSync(tokenFile, env.approver, { mode: 0o600 });

      const dirtyEnv = {
        ...process.env,
        MDN_PREPARED_FORWARD: 'leaked-parent-sentinel',
        MDN_PREPARED_RECOVERY: 'leaked-parent-sentinel',
      };

      if (useSuccessor) {
        const path = endpoint + '/authorize-prepared-forward';
        for (const patch of [{ previousSignatureSha256: sha('wrong') }, { previousDigest:sha('other') },
          { version:'0.8.3' }, { version:'0.8.5' }, { scenarioEvaluationId:request.successor.staticEvaluationId }]) {
          const rejected = await env.call(path, 'POST', { ...request, successor:{ ...request.successor, ...patch } }, env.approver);
          assert.ok(rejected.status >= 400, JSON.stringify(rejected));
        }
        assert.equal((await env.call(endpoint)).data.desired.archiveDigest, previousDigest);
        assert.deepEqual(readFileSync(receiptFile), heldBytes);
      }
      // Execute first-onboarding --forward-prepared!
      const forwardOut = JSON.parse((await execSpoke([
        '--once', '--config', configFile, '--forward-prepared', requestFile, '--approval-token-file', tokenFile,
      ], dirtyEnv)).stdout);
      assert.equal(forwardOut.action, 'recovered_prepared');
      assert.equal(forwardOut.reason, preparedVerifiedHold);
      assert.equal(forwardOut.heartbeatAccepted, true);

      // Exactly ONE apply call!
      assert.deepEqual(readFileSync(callsFile, 'utf8').trim().split('\n'), useSuccessor ? ['preflight','apply'] : ['apply']);

      // Original failed receipt preserved byte-for-byte in local forward audit!
      const auditPath = `${receiptFile}.prepared-forward-${request.requestId}.json`;
      const audit = JSON.parse(readFileSync(auditPath, 'utf8'));
      assert.equal(audit.action, 'recovered_prepared');
      assert.equal(audit.actor, 'reviewer');
      assert.equal(audit.firstOnboarding, true);
      assert.equal(audit.request.firstOnboarding, true);
      assert.deepEqual(Buffer.from(audit.heldReceiptBase64, 'base64'), heldBytes);

      // Verified-hold marker + Hub status bind firstOnboarding: true
      const verifiedReceiptBytes = readFileSync(receiptFile);
      const verifiedReceipt = JSON.parse(verifiedReceiptBytes);
      assert.equal(verifiedReceipt.blockedReason, preparedVerifiedHold);
      assert.equal(verifiedReceipt.health.checks.preparedRecovery.firstOnboarding, true);
      assert.equal(verifiedReceipt.health.checks.preparedRecovery.anchorInstallationId, anchorInstallationId);
      assert.equal(verifiedReceipt.release, candidateRelease);
      const afterForwardStatus = (await env.call(endpoint)).data;
      assert.equal(afterForwardStatus.paused, true);
      assert.equal(afterForwardStatus.actual.ontologyRelease, candidateRelease);
      assert.equal(afterForwardStatus.actual.archiveDigest, digest);
      assert.equal(afterForwardStatus.desired.archiveDigest, previousDigest);
      if (useSuccessor) assert.equal(afterForwardStatus.failedTargetDigest, previousDigest);

      const authEvents = (await env.call(`/api/v1/events?installationId=${installationId}`)).data
        .filter(e => e.kind === 'prepared_forward_authorized');
      assert.equal(authEvents.length, 1);
      assert.equal(authEvents[0].detail.firstOnboarding, true);
      assert.equal(authEvents[0].actor, 'reviewer');

      // Build unlock request
      const unlockRequest = {
        ...request,
        recoveryId: request.requestId,
        requestId: randomUUID(),
        receiptSha256: sha(verifiedReceiptBytes),
        installationSha256: verifiedReceipt.health.checks.preparedRecovery.installationSha256,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      };
      const unlockFile = join(dir, 'unlock-request.json');

      // Negative unlock: dropping firstOnboarding: true MUST be rejected fail-closed!
      if (useSuccessor) {
        const altered = { ...unlockRequest, successor: { ...request.successor, staticEvaluationId: randomUUID() } };
        assert.equal((await env.call(endpoint+'/authorize-prepared-unlock','POST',altered,env.approver)).status,409);
        assert.equal((await env.call(endpoint)).data.desired.archiveDigest,previousDigest);
      }
      const droppedFoUnlock = { ...unlockRequest };
      delete droppedFoUnlock.firstOnboarding;
      writeFileSync(unlockFile, JSON.stringify(droppedFoUnlock), { mode: 0o600 });
      await assert.rejects(execSpoke([
        '--once', '--config', configFile, '--unlock-prepared', unlockFile, '--approval-token-file', tokenFile,
      ], dirtyEnv), useSuccessor ? /Invalid signed prepared successor scope/ : /Original prepared recovery audit does not match/);
      assert.equal((await env.call(endpoint + '/authorize-prepared-unlock', 'POST', droppedFoUnlock, env.approver)).status, useSuccessor ? 400 : 409);

      // Report 2 probe test 1: missing healthProbes.http (even with passing command probe) BLOCKS --unlock-prepared!
      writeFileSync(unlockFile, JSON.stringify(unlockRequest), { mode: 0o600 });
      writeCfg({ ...baseConfig, healthProbes: { commands: [{ command: commandProbe }] } });
      await assert.rejects(execSpoke([
        '--once', '--config', configFile, '--unlock-prepared', unlockFile, '--approval-token-file', tokenFile,
      ], dirtyEnv), /passing configured read-only HTTP health probes/);
      assert.deepEqual(readFileSync(receiptFile), verifiedReceiptBytes);

      writeCfg({ ...baseConfig, healthProbes: undefined });
      await assert.rejects(execSpoke([
        '--once', '--config', configFile, '--unlock-prepared', unlockFile, '--approval-token-file', tokenFile,
      ], dirtyEnv), /passing configured read-only HTTP health probes/);
      assert.deepEqual(readFileSync(receiptFile), verifiedReceiptBytes);

      // Report 2 probe test 2: resident /health ontologyRelease mismatch BLOCKS --unlock-prepared!
      writeCfg(baseConfig);
      residentRelease = baselineRelease;
      await assert.rejects(execSpoke([
        '--once', '--config', configFile, '--unlock-prepared', unlockFile, '--approval-token-file', tokenFile,
      ], dirtyEnv), /passing configured read-only HTTP health probes/);
      assert.deepEqual(readFileSync(receiptFile), verifiedReceiptBytes);
      residentRelease = candidateRelease;

      // Report 2 probe test 3: gateway /health unhealthy BLOCKS --unlock-prepared!
      gatewayOk = false;
      await assert.rejects(execSpoke([
        '--once', '--config', configFile, '--unlock-prepared', unlockFile, '--approval-token-file', tokenFile,
      ], dirtyEnv), /passing configured read-only HTTP health probes/);
      assert.deepEqual(readFileSync(receiptFile), verifiedReceiptBytes);
      gatewayOk = true;

      // Passing read-only HTTP health probes PASS --unlock-prepared!
      const unlockOut = JSON.parse((await execSpoke([
        '--once', '--config', configFile, '--unlock-prepared', unlockFile, '--approval-token-file', tokenFile,
      ], dirtyEnv)).stdout);
      assert.equal((await env.call(endpoint)).data.desired.archiveDigest,digest);
      assert.deepEqual(unlockOut, { action: 'prepared_unlock_verified', hubResumeRequired: true });
      assert.equal(JSON.parse(readFileSync(receiptFile, 'utf8')).blockedReason, preparedUnlockFence);

      // Report fenced unlock tick to Hub
      const fencedTick = JSON.parse((await execSpoke(['--once', '--config', configFile], dirtyEnv)).stdout);
      assert.equal(fencedTick.action, 'blocked');
      assert.equal((await env.call(endpoint)).data.paused, true);

      // Expire unlock -> resume-prepared returns 409 -> reconfirm-prepared-resume succeeds 201!
      env.setClockOffset(Date.parse(unlockRequest.expiresAt) - Date.now() + 2_000);
      assert.equal((await env.call(endpoint + '/resume-prepared', 'POST', { requestId: unlockRequest.requestId }, env.approver)).status, 409);
      const confirmationId = randomUUID();
      assert.equal((await env.call(endpoint + '/reconfirm-prepared-resume', 'POST', {
        requestId: unlockRequest.requestId, confirmationId,
      }, env.confirmer)).status, 201);

      // During pollPreparedUnlock: mismatched resident ontologyRelease MUST fail closed!
      residentRelease = baselineRelease;
      const badProbeTick = JSON.parse((await execSpoke(['--once', '--config', configFile], dirtyEnv)).stdout);
      assert.equal(badProbeTick.action, 'blocked');
      assert.match(badProbeTick.reason, /health probe failed/);
      assert.equal((await env.call(endpoint)).data.paused, true);
      residentRelease = candidateRelease;

      // Hub restart + Spoke poll completes resume cleanly!
      await env.restartHub();
      const resumedTick = JSON.parse((await execSpoke(['--once', '--config', configFile], dirtyEnv)).stdout);
      assert.equal(resumedTick.action, 'noop');
      assert.equal(resumedTick.reason, 'in_sync');
      assert.equal(resumedTick.report.health.status, 'healthy');
      assert.equal(resumedTick.report.health.checks.mdn_company_resident.ok, true);
      assert.equal(resumedTick.report.health.checks.mdn_mcp_gateway.ok, true);
      assert.equal((await env.call(endpoint)).data.paused, false);

      // Subsequent regular healthy signed poll verifies command probe (child env sanitized)
      const regularTick = JSON.parse((await execSpoke(['--once', '--config', configFile], dirtyEnv)).stdout);
      assert.equal(regularTick.action, 'noop');
      assert.equal(regularTick.reason, 'in_sync');
      assert.equal(regularTick.report.health.checks.command_0.ok, true);
      assert.equal(regularTick.report.health.checks.mdn_company_resident.ok, true);
      assert.equal(regularTick.report.health.checks.mdn_mcp_gateway.ok, true);

      // Exactly ONE apply across entire lifecycle!
      const loggedOps = readFileSync(callsFile, 'utf8').trim().split('\n');
      assert.equal(loggedOps.filter(op => op === 'apply').length, 1);

      // Hub audit hash chain valid!
      assert.equal((await env.call('/api/v1/audit/verify')).data.valid, true);
    });
  }
}

// 2. Comprehensive fail-closed negative cases with ZERO writes on Hub & Spoke (Node + Rust)
test('first-onboarding fail-closed negative cases reject with zero writes on Hub, Node Spoke, and Rust Spoke', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-fo-neg-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const env = await createHubFixture(t, dir, 'SQLite');

  const bytes = Buffer.from('negative-test-archive');
  const digest = sha(bytes);
  const oldDigest = sha('existing-0.8.1-archive');
  const baselineRelease = sha('existing-0.8.1-release');
  const candidateRelease = sha('candidate-0.8.3-release');
  const anchorInstallationId = randomUUID();
  const prepared = { installationId: randomUUID(), release: candidateRelease, bundleDigest: sha('cand-bundle') };
  const customer = 'mdn-neg';
  const stage = 'production';

  assert.equal((await env.call('/api/v1/artifacts/' + digest, 'PUT', bytes)).status, 201);
  const signatureEnvelope = signReleaseAttestation({
    solution, solutionVersion: '0.8.3', archiveDigest: digest, channel: 'release', kind: 'solution',
    migration: { mode: 'maintenance', reversible: true },
  }, env.publisher.privateKey, 'publisher');
  assert.equal((await env.call('/api/v1/releases', 'POST', { signatureEnvelope })).status, 201);

  const callsFile = join(dir, 'never-called.log');
  const adapter = join(dir, 'adapter');
  writeFileSync(adapter, `#!${process.execPath}
require('node:fs').appendFileSync(${JSON.stringify(callsFile)}, process.argv[2] + '\\n');
process.exit(1);
`, { mode: 0o700 });
  const tokenFile = join(dir, 'token');
  writeFileSync(tokenFile, env.approver, { mode: 0o600 });

  const checks = { foundryDiagnostics: { apply: { phase: 'apply', reason: 'FOUNDRY_PREPARE_TRANSPORT_ERROR' } } };
  const flavors = existsSync(rustSpoke) ? ['node', 'rust'] : ['node'];

  async function setupCase(name, hubActual, localReceiptDoc) {
    const installationId = `neg-${name}`;
    assert.equal((await env.call('/api/v1/installations', 'POST', {
      installationId, customer, stage, channel: 'release', desiredSolution: solution,
      desiredSolutionVersion: '0.8.3', desiredArchiveDigest: digest, publicKeyPem: env.key.publicKey,
    })).status, 201);
    const hb = buildFleetReport({
      installationId, customer, stage, solution,
      solutionVersion: hubActual.solutionVersion,
      archiveDigest: hubActual.archiveDigest,
      ontologyRelease: hubActual.ontologyRelease,
      healthStatus: 'unhealthy', checks, blockedReason: preparedRecoveryHold,
      lastVerifiedAt: null, privateKeyPem: env.key.privateKey,
    });
    assert.equal((await env.call('/spoke/v1/heartbeat', 'POST', hb)).status, 200);
    const receiptFile = join(dir, `${name}-receipt.json`);
    writeFileSync(receiptFile, JSON.stringify({
      ...localReceiptDoc,
      solution,
      failedTargetDigest: digest,
      health: { status: 'unhealthy', lastVerifiedAt: null, checks },
      blockedReason: preparedRecoveryHold,
    }), { mode: 0o600 });
    const receiptBytes = readFileSync(receiptFile);
    const configFile = join(dir, `${name}-config.json`);
    writeFileSync(configFile, JSON.stringify({
      hubUrl: env.hubUrl, installationId, target: installationId, stage, customer, solution,
      receiptFile, adapter, privateKeyPem: env.key.privateKey,
      publisherPublicKeys: { publisher: env.publisher.publicKey }, requirePublisherSignature: true,
    }), { mode: 0o600 });
    const makeReq = (overrides = {}) => ({
      requestId: randomUUID(),
      approvalName: `Neg ${name}`,
      customer, stage, anchorInstallationId, installationId, target: installationId,
      digest, receiptSha256: sha(receiptBytes), baselineRelease, prepared,
      signatureSha256: recoveryFingerprint(signatureEnvelope),
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      ...overrides,
    });
    const eventCount = async () => (await env.call(`/api/v1/events?installationId=${installationId}`)).data.length;
    return { installationId, receiptFile, receiptBytes, configFile, makeReq, eventCount };
  }

  // Case A: First-onboarding both sides — invalid requests & non-forward recovery
  const cFo = await setupCase('both-fo',
    { solutionVersion: '0.0.0', archiveDigest: null, ontologyRelease: null },
    { solutionVersion: '0.0.0', digest: null });
  const beforeFoEvents = await cFo.eventCount();
  const reqFile = join(dir, 'neg-req.json');

  // A1: baselineRelease: null or non-64-hex -> HTTP 400
  assert.equal((await env.call(`/api/v1/installations/${cFo.installationId}/authorize-prepared-forward`, 'POST',
    cFo.makeReq({ firstOnboarding: true, baselineRelease: null }), env.approver)).status, 400);
  assert.equal((await env.call(`/api/v1/installations/${cFo.installationId}/authorize-prepared-forward`, 'POST',
    cFo.makeReq({ firstOnboarding: true, baselineRelease: 'not-a-sha256' }), env.approver)).status, 400);
  assert.equal((await env.call(`/api/v1/installations/${cFo.installationId}/authorize-prepared-forward`, 'POST',
    cFo.makeReq({ firstOnboarding: 'yes' }), env.approver)).status, 400);

  // A2: Ordinary --recover-prepared (non-forward) against first-onboarding 0.0.0/null -> rejected!
  assert.equal((await env.call(`/api/v1/installations/${cFo.installationId}/authorize-prepared-recovery`, 'POST',
    cFo.makeReq({ firstOnboarding: true }), env.approver)).status, 400);
  assert.equal((await env.call(`/api/v1/installations/${cFo.installationId}/authorize-prepared-recovery`, 'POST',
    cFo.makeReq(), env.approver)).status, 409);

  // A3: Forward without firstOnboarding: true against 0.0.0/null -> rejected!
  assert.equal((await env.call(`/api/v1/installations/${cFo.installationId}/authorize-prepared-forward`, 'POST',
    cFo.makeReq(), env.approver)).status, 409);
  assert.equal((await env.call(`/api/v1/installations/${cFo.installationId}/authorize-prepared-forward`, 'POST',
    cFo.makeReq({ firstOnboarding: false }), env.approver)).status, 409);

  for (const flavor of flavors) {
    const execSpoke = spokeRunner(flavor);
    for (const [flag, req] of [
      ['--recover-prepared', cFo.makeReq()],
      ['--recover-prepared', cFo.makeReq({ firstOnboarding: true })],
      ['--forward-prepared', cFo.makeReq()],
      ['--forward-prepared', cFo.makeReq({ firstOnboarding: false })],
      ['--forward-prepared', cFo.makeReq({ firstOnboarding: true, baselineRelease: null })],
    ]) {
      writeFileSync(reqFile, JSON.stringify(req), { mode: 0o600 });
      await assert.rejects(execSpoke(['--once', '--config', cFo.configFile, flag, reqFile, '--approval-token-file', tokenFile]));
    }
  }
  assert.equal(await cFo.eventCount(), beforeFoEvents);
  assert.deepEqual(readFileSync(cFo.receiptFile), cFo.receiptBytes);

  // Case B: Non-first-onboarding (existing 0.8.1 release on both sides) passing firstOnboarding: true or mismatch
  const cOld = await setupCase('both-existing',
    { solutionVersion: '0.8.1', archiveDigest: oldDigest, ontologyRelease: baselineRelease },
    { solutionVersion: '0.8.1', digest: oldDigest, release: baselineRelease });
  const beforeOldEvents = await cOld.eventCount();
  assert.equal((await env.call(`/api/v1/installations/${cOld.installationId}/authorize-prepared-forward`, 'POST',
    cOld.makeReq({ firstOnboarding: true }), env.approver)).status, 409);
  assert.equal((await env.call(`/api/v1/installations/${cOld.installationId}/authorize-prepared-forward`, 'POST',
    cOld.makeReq({ baselineRelease: sha('wrong-baseline') }), env.approver)).status, 409);
  for (const flavor of flavors) {
    const execSpoke = spokeRunner(flavor);
    for (const req of [cOld.makeReq({ firstOnboarding: true }), cOld.makeReq({ baselineRelease: sha('wrong-baseline') })]) {
      writeFileSync(reqFile, JSON.stringify(req), { mode: 0o600 });
      await assert.rejects(execSpoke(['--once', '--config', cOld.configFile, '--forward-prepared', reqFile, '--approval-token-file', tokenFile]));
    }
  }
  assert.equal(await cOld.eventCount(), beforeOldEvents);
  assert.deepEqual(readFileSync(cOld.receiptFile), cOld.receiptBytes);

  // Case C: Partial/corrupted state (0.0.0 with non-null archiveDigest!) passing firstOnboarding: true
  const cPartial = await setupCase('partial-digest',
    { solutionVersion: '0.0.0', archiveDigest: oldDigest, ontologyRelease: null },
    { solutionVersion: '0.0.0', digest: oldDigest });
  const beforePartialEvents = await cPartial.eventCount();
  assert.equal((await env.call(`/api/v1/installations/${cPartial.installationId}/authorize-prepared-forward`, 'POST',
    cPartial.makeReq({ firstOnboarding: true }), env.approver)).status, 409);
  for (const flavor of flavors) {
    writeFileSync(reqFile, JSON.stringify(cPartial.makeReq({ firstOnboarding: true })), { mode: 0o600 });
    await assert.rejects(spokeRunner(flavor)(['--once', '--config', cPartial.configFile, '--forward-prepared', reqFile, '--approval-token-file', tokenFile]));
  }
  assert.equal(await cPartial.eventCount(), beforePartialEvents);
  assert.deepEqual(readFileSync(cPartial.receiptFile), cPartial.receiptBytes);

  // Case D: One-sided null #1 — Hub has old 0.8.1 release, Spoke local receipt is 0.0.0/null!
  const cOneHubOld = await setupCase('onesided-hub-old',
    { solutionVersion: '0.8.1', archiveDigest: oldDigest, ontologyRelease: baselineRelease },
    { solutionVersion: '0.0.0', digest: null });
  const beforeOne1 = await cOneHubOld.eventCount();
  for (const flavor of flavors) {
    for (const req of [cOneHubOld.makeReq({ firstOnboarding: true }), cOneHubOld.makeReq()]) {
      writeFileSync(reqFile, JSON.stringify(req), { mode: 0o600 });
      await assert.rejects(spokeRunner(flavor)(['--once', '--config', cOneHubOld.configFile, '--forward-prepared', reqFile, '--approval-token-file', tokenFile]));
    }
  }
  assert.equal(await cOneHubOld.eventCount(), beforeOne1, 'One-sided null (Hub old / Spoke null) MUST cause ZERO Hub writes');
  assert.deepEqual(readFileSync(cOneHubOld.receiptFile), cOneHubOld.receiptBytes);

  // Case E: One-sided null #2 — Hub has 0.0.0/null, Spoke local receipt has old 0.8.1 release!
  const cOneSpokeOld = await setupCase('onesided-spoke-old',
    { solutionVersion: '0.0.0', archiveDigest: null, ontologyRelease: null },
    { solutionVersion: '0.8.1', digest: oldDigest, release: baselineRelease });
  const beforeOne2 = await cOneSpokeOld.eventCount();
  for (const flavor of flavors) {
    for (const req of [cOneSpokeOld.makeReq({ firstOnboarding: true }), cOneSpokeOld.makeReq()]) {
      writeFileSync(reqFile, JSON.stringify(req), { mode: 0o600 });
      await assert.rejects(spokeRunner(flavor)(['--once', '--config', cOneSpokeOld.configFile, '--forward-prepared', reqFile, '--approval-token-file', tokenFile]));
    }
  }
  assert.equal(await cOneSpokeOld.eventCount(), beforeOne2, 'One-sided null (Hub null / Spoke old) MUST cause ZERO Hub writes');
  assert.deepEqual(readFileSync(cOneSpokeOld.receiptFile), cOneSpokeOld.receiptBytes);

  assert.equal(existsSync(callsFile), false, 'Adapter MUST NEVER be called on any rejected negative case');
  assert.equal((await env.call('/api/v1/audit/verify')).data.valid, true);
});

// 3. Real adapters/foundry/mdn-company-rollout.mjs + Blocker 2/3 sanitized rejection audit (Node + Rust, SQLite + PG 17)
for (const backend of ['SQLite', 'PostgreSQL']) {
  test(`real MDNCompany adapter verifies live baseline/anchor/storageId and preserves Blocker 2/3 sanitized rejection in Spoke & Hub audit (${backend})`, {
    skip: backend === 'PostgreSQL' && !databaseUrl && 'APOLLO_TEST_DATABASE_URL not set',
  }, async t => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), `apollo-fo-adapter-${backend}-`)));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const env = await createHubFixture(t, dir, backend);

    const protocol = 'mdn-company-rollout-v1';
    const ontology = 'MDNCompany';
    const owner = 'org:mdn-org';
    const organizationId = 'mdn-org';
    const customerId = 'mdn-customer';
    const expectedStorageId = randomUUID();
    const otherStorageId = randomUUID();
    const save = (rel, data, mode = 0o600) => {
      const p = join(dir, rel);
      writeFileSync(p, typeof data === 'string' ? data : JSON.stringify(data), { mode });
      return p;
    };

    const mkInst = (version, baseInstallationId = undefined) => ({
      id: randomUUID(), owner, customerId, ontology, solutionId: solution, solutionVersion: version,
      packageDigest: sha('pkg-' + version), solutionConfigDigest: sha('cfg-' + version),
      ontologyRelease: sha('rel-' + version), bundleDigest: sha('bnd-' + version),
      state: 'installed', details: { ...(baseInstallationId && { baseInstallationId }) },
    });
    const historical = { ...mkInst('0.7.2'), overlayDigest: sha('orig-overlay') };
    const residentLive = mkInst('0.8.1');
    const upgrade = mkInst('0.8.3', historical.id);
    const def = row => sha('def-' + row.solutionVersion);
    const runtimeId = row => sha('rt-' + row.solutionVersion);
    const implementationDigest = sha('synthetic-impl-0.8.3');
    const proofPkgDigest = sha('proof-pkg-0.8.1');
    const alignment = {
      installationId: historical.id, owner, ontology, customerId, solutionId: solution,
      originalRelease: historical.ontologyRelease, originalBundleDigest: historical.bundleDigest,
      ontologyRelease: residentLive.ontologyRelease, bundleDigest: sha('align-bnd'),
      definitionDigest: def(residentLive), runtimeId: runtimeId(residentLive), version: residentLive.solutionVersion,
      packageDigest: proofPkgDigest, solutionConfigDigest: sha('proof-cfg'),
    };
    upgrade.details.alignmentBundleDigest = alignment.bundleDigest;

    let active = historical;
    let liveResident = residentLive;
    let pendingList = [{ ...upgrade, state: 'upgrade_prepared' }];
    let residentStorageId = expectedStorageId;
    let maintenanceStorageId = expectedStorageId;
    let forgePreflightReject = null;
    let forgeApplyReject = null;
    const forgePhases = [];

    const foundryHandler = (isMaint) => (req, body) => {
      const live = active === upgrade ? upgrade : liveResident;
      const sid = isMaint ? maintenanceStorageId : residentStorageId;
      if (req.url === '/health') {
        return {
          status: 'ok',
          storageId: sid,
          ontologyRelease: live.ontologyRelease,
          definitionDigest: def(live),
          implementationDigest: runtimeId(live),
        };
      }
      const svc = req.url.split('/').at(-1);
      if (svc === 'workbench_access') return { ontology, version: live.solutionVersion, release: live.ontologyRelease, storageId: sid };
      if (svc === 'resolve_solution_for_customer') {
        if (body.package?.packageDigest === proofPkgDigest) {
          return {
            solutionId: solution, customerId, organizationId, resolvedDocument: { id: ontology },
            solutionVersion: residentLive.solutionVersion, packageDigest: proofPkgDigest,
            resolvedOntologyDigest: def(residentLive), overlayDigest: historical.overlayDigest,
            requiredPolicies: [], solutionConfigDigest: alignment.solutionConfigDigest,
          };
        }
        return {
          solutionId: solution, customerId, organizationId, resolvedDocument: { id: ontology },
          solutionVersion: upgrade.solutionVersion, packageDigest: upgrade.packageDigest,
          resolvedOntologyDigest: def(upgrade), solutionConfigDigest: upgrade.solutionConfigDigest,
        };
      }
      if (svc === 'list_solution_installations') return { items: [active, ...pendingList] };
      if (svc === 'get_solution_installation') {
        if (body.installationId === active.id) return active;
        if (body.installationId === historical.id) return { ...historical, state: 'superseded' };
        return { ...upgrade, state: 'superseded' };
      }
      if (svc === 'installed_solution_views') {
        return { items: [{ id: active.id, solution, version: active.solutionVersion, views: [{ id: 'v1' }] }] };
      }
      if (svc === 'get_solution_installation_alignment') {
        return { alignment: body.installationId === historical.id ? alignment : null };
      }
      if (svc === 'get_candidate_bundle') {
        if (body.bundleDigest === alignment.bundleDigest) {
          return {
            owner, ontology, bundleDigest: alignment.bundleDigest, baseBundleDigest: historical.bundleDigest,
            ontologyRelease: alignment.ontologyRelease, manifest: { solutionConfigDigest: historical.solutionConfigDigest },
          };
        }
        return {
          owner, ontology, bundleDigest: upgrade.bundleDigest, baseBundleDigest: alignment.bundleDigest,
          ontologyRelease: upgrade.ontologyRelease, manifest: { solutionConfigDigest: upgrade.solutionConfigDigest },
        };
      }
      if (svc === 'evaluate_bundle_gate') return { passed: true, bundleDigest: body.bundleDigest };
      return { __status: 404, body: { error: `unknown service ${svc}` } };
    };

    const foundryUrl = await startJsonServer(t, foundryHandler(false));
    const maintenanceUrl = await startJsonServer(t, foundryHandler(true));
    const omcpUrl = await startJsonServer(t, () => {
      const live = active === upgrade ? upgrade : liveResident;
      return {
        ok: true, service: 'mdn-mcp',
        ontologies: { company: { ok: true, ontology, endpoint: `${foundryUrl}/mcp`, version: live.solutionVersion, releaseId: live.ontologyRelease, definitionDigest: def(live) } },
      };
    });
    const controllerUrl = await startJsonServer(t, (req, input) => {
      const phase = req.url.slice(1);
      forgePhases.push(phase);
      const common = { protocol, phase, digest: input.digest, target: input.target, identity: input.identity };
      if (phase === 'preflight') {
        if (forgePreflightReject) {
          return { ...common, status: 'blocked', ...forgePreflightReject };
        }
        return {
          ...common, status: 'ready',
          maintenance: { origin: maintenanceUrl, storageMigrationApplied: true, storageId: maintenanceStorageId },
          recovery: input.recovery,
        };
      }
      if (phase === 'apply') {
        if (forgeApplyReject) {
          return { ...common, status: 'blocked', ...forgeApplyReject };
        }
        active = upgrade;
        return {
          ...common, status: 'applied', alignment, installationId: upgrade.id,
          bundleDigest: upgrade.bundleDigest, recovery: input.recovery,
        };
      }
      if (phase === 'verify') {
        return {
          ...common, status: 'verified', installationId: upgrade.id,
          bundleDigest: upgrade.bundleDigest, implementationDigest,
        };
      }
      return { ...common, status: 'blocked', reason: 'NO_APPLIED_CANDIDATE' };
    });

    // Build signed artifact archive
    mkdirSync(join(dir, 'artifact'));
    const overlayPath = save('overlay.json', { format: 'mdn-solution-overlay-v1', customerId, organizationId });
    save('artifact/payload.json', {
      format: 'mdn-solution-package-v1', solutionId: solution, version: upgrade.solutionVersion,
      packageDigest: upgrade.packageDigest,
      ontologyPackage: { ontology, version: upgrade.solutionVersion, digest: def(upgrade) },
    });
    save('artifact/implementation.mjs', 'synthetic-impl-0.8.3');
    const proofPath = save('artifact/proof.json', {
      format: 'mdn-solution-package-v1', solutionId: solution, packageDigest: proofPkgDigest,
      version: residentLive.solutionVersion,
      ontologyPackage: { ontology, version: residentLive.solutionVersion, digest: def(residentLive) },
      views: [], requiredPolicies: [], pipelineTemplates: [],
    });
    const runtimePath = save('artifact/runtime.tgz', {
      format: 'mdn-company-runtime-files-v1',
      overlaySha256: sha(readFileSync(overlayPath)),
      files: {},
    });
    save('artifact/release-descriptor.json', {
      protocol, kind: 'solution', solution, operation: 'install_solution', solutionVersion: upgrade.solutionVersion,
      packageDigest: upgrade.packageDigest, definitionDigest: def(upgrade), runtimeId: runtimeId(upgrade),
      payloadFile: 'payload.json',
      implementation: { file: 'implementation.mjs', sha256: implementationDigest },
      runtimeFile: 'runtime.tgz', runtimeSha256: sha(readFileSync(runtimePath)),
      alignmentProof: {
        file: 'proof.json', sha256: sha(readFileSync(proofPath)), packageDigest: proofPkgDigest,
        rollbackRuntimeId: sha('rollback-rt'), implementationSha256: sha('prior-impl'),
      },
    });
    const archivePath = join(dir, 'release.tgz');
    execFileSync('tar', ['-czf', archivePath, '-C', join(dir, 'artifact'), '.']);
    const archiveBytes = readFileSync(archivePath);
    const digest = sha(archiveBytes);

    assert.equal((await env.call('/api/v1/artifacts/' + digest, 'PUT', archiveBytes)).status, 201);
    const signatureEnvelope = signReleaseAttestation({
      solution, solutionVersion: '0.8.3', archiveDigest: digest, channel: 'release', kind: 'solution',
      migration: { mode: 'maintenance', reversible: true },
    }, env.publisher.privateKey, 'publisher');
    assert.equal((await env.call('/api/v1/releases', 'POST', { signatureEnvelope })).status, 201);

    const foundryTokenFile = save('foundry-token', 'synthetic-foundry-token');
    const omcpTokenFile = save('omcp-token', 'synthetic-omcp-token');
    const runtimeCommand = save('runtime-cmd', `#!${process.execPath}
let body = '';
for await (const chunk of process.stdin) body += chunk;
const res = await fetch(${JSON.stringify(controllerUrl)} + '/' + process.argv[2], { method: 'POST', body });
if (!res.ok) process.exit(1);
const data = await res.json();
console.log(JSON.stringify(data));
if (data.status === 'blocked') process.exitCode = 2;
`, 0o700);

    // Part A: Direct real adapter fail-closed checks (baseline mismatch, prepared mismatch, digest, anchor, storageId)
    const rolloutTarget = 'mdn-company-adapter-neg';
    const rolloutCfgPath = save('rollout-config.json', {
      protocol, target: rolloutTarget, product: solution, owner, organizationId, customerId,
      workshopInstallationId: historical.id, storageId: expectedStorageId,
      foundryUrl, maintenanceUrl, omcpUrl, overlayPath, foundryTokenFile, omcpTokenFile, runtimeCommand,
    });
    save('deployment-target', rolloutTarget);
    const adapterEnv = (fwd) => ({
      ...process.env,
      MDN_ETC_DIR: dir,
      MDN_BASE_DIR: join(dir, 'releases'),
      MDN_NODE_BIN: process.execPath,
      MDN_COMPANY_ROLLOUT_CONFIG: rolloutCfgPath,
      MDN_PRODUCT_KIND: 'solution',
      MDN_PRODUCT_NAME: solution,
      MDN_PRODUCT_VERSION: '0.8.3',
      MDN_PREPARED_FORWARD: JSON.stringify(fwd),
    });
    const baseFwd = {
      target: rolloutTarget,
      digest,
      baselineRelease: residentLive.ontologyRelease,
      anchorInstallationId: historical.id,
      firstOnboarding: true,
      prepared: { installationId: upgrade.id, release: upgrade.ontologyRelease, bundleDigest: upgrade.bundleDigest },
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    };
    const phasesBeforeNeg = forgePhases.length;

    // A1: Live resident baseline mismatch -> rejected with ZERO Forge calls!
    await assert.rejects(
      run(vmAdapter, ['apply', rolloutTarget, digest, archivePath], { env: adapterEnv({ ...baseFwd, baselineRelease: sha('wrong-live-release') }) }),
      /unchanged old publication/,
    );
    // A2: Prepared receipt mismatch -> rejected with ZERO Forge calls!
    await assert.rejects(
      run(vmAdapter, ['apply', rolloutTarget, digest, archivePath], { env: adapterEnv({ ...baseFwd, prepared: { ...baseFwd.prepared, bundleDigest: sha('wrong-bundle') } }) }),
      /Prepared recovery receipt does not match/,
    );
    // A3: Archive digest mismatch -> rejected with ZERO Forge calls!
    await assert.rejects(
      run(vmAdapter, ['apply', rolloutTarget, sha('wrong-archive'), archivePath], { env: adapterEnv({ ...baseFwd, digest: sha('wrong-archive') }) }),
      /archive digest mismatch/,
    );
    // A4: Installation anchor mismatch -> rejected with ZERO Forge calls!
    await assert.rejects(
      run(vmAdapter, ['apply', rolloutTarget, digest, archivePath], { env: adapterEnv({ ...baseFwd, anchorInstallationId: randomUUID() }) }),
      /Workshop installation anchor/,
    );
    // A5: Storage identity mismatch -> rejected with ZERO Forge calls!
    maintenanceStorageId = otherStorageId;
    await assert.rejects(
      run(vmAdapter, ['apply', rolloutTarget, digest, archivePath], { env: adapterEnv(baseFwd) }),
      /storage identity mismatch/,
    );
    maintenanceStorageId = expectedStorageId;
    assert.equal(forgePhases.length, phasesBeforeNeg, 'All pre-preflight adapter negative checks MUST NOT invoke Forge');

    // Part B: Blocker 2/3 preflight & apply rejection audit preservation on BOTH Node Spoke and Rust Spoke!
    const tokenFile = save('approver-token', env.approver);
    const flavors = existsSync(rustSpoke) ? ['node', 'rust'] : ['node'];
    for (const flavor of flavors) {
      active = historical;
      forgePreflightReject = null;
      forgeApplyReject = null;
      const installationId = `mdn-company-b23-${flavor}`;
      const endpoint = `/api/v1/installations/${installationId}`;
      assert.equal((await env.call('/api/v1/installations', 'POST', {
        installationId, customer: customerId, stage: 'production', channel: 'release',
        desiredSolution: solution, desiredSolutionVersion: '0.8.3', desiredArchiveDigest: digest,
        publicKeyPem: env.key.publicKey,
      })).status, 201);

      const instDir = join(dir, `inst-${flavor}`);
      mkdirSync(instDir, { mode: 0o700 });
      const etcDir = join(instDir, 'etc');
      mkdirSync(etcDir, { mode: 0o700 });
      writeFileSync(join(etcDir, 'deployment-target'), installationId, { mode: 0o600 });
      const instRolloutCfg = join(instDir, 'rollout-config.json');
      writeFileSync(instRolloutCfg, JSON.stringify({
        protocol, target: installationId, product: solution, owner, organizationId, customerId,
        workshopInstallationId: historical.id, storageId: expectedStorageId,
        foundryUrl, maintenanceUrl, omcpUrl, overlayPath, foundryTokenFile, omcpTokenFile, runtimeCommand,
      }), { mode: 0o600 });
      const wrapperAdapter = join(instDir, 'adapter-wrapper');
      writeFileSync(wrapperAdapter, `#!/bin/sh
export MDN_ETC_DIR=${JSON.stringify(etcDir)}
export MDN_BASE_DIR=${JSON.stringify(join(instDir, 'releases'))}
export MDN_NODE_BIN=${JSON.stringify(process.execPath)}
export MDN_COMPANY_ROLLOUT_CONFIG=${JSON.stringify(instRolloutCfg)}
exec ${JSON.stringify(vmAdapter)} "$@"
`, { mode: 0o700 });

      const holdChecks = {
        foundryDiagnostics: {
          apply: { phase: 'apply', reason: 'FOUNDRY_PREPARE_TRANSPORT_ERROR', failedStage: 'prepare_solution_upgrade' },
          restore: { phase: 'restore', reason: 'NO_APPLIED_CANDIDATE' },
        },
      };
      const receiptFile = join(instDir, 'spoke-receipt.json');
      writeFileSync(receiptFile, JSON.stringify({
        solution, solutionVersion: '0.0.0', digest: null, lastVerifiedAt: null,
        health: { status: 'unhealthy', lastVerifiedAt: null, checks: holdChecks },
        blockedReason: preparedRecoveryHold, failedTargetDigest: digest,
      }), { mode: 0o600 });
      const heldBytes = readFileSync(receiptFile);

      assert.equal((await env.call('/spoke/v1/heartbeat', 'POST', buildFleetReport({
        installationId, customer: customerId, stage: 'production', solution,
        solutionVersion: '0.0.0', archiveDigest: null, ontologyRelease: null,
        healthStatus: 'unhealthy', checks: holdChecks, blockedReason: preparedRecoveryHold,
        lastVerifiedAt: null, privateKeyPem: env.key.privateKey,
      }))).status, 200);

      const spokeCfgFile = join(instDir, 'spoke-config.json');
      writeFileSync(spokeCfgFile, JSON.stringify({
        hubUrl: env.hubUrl, installationId, target: installationId, stage: 'production',
        customer: customerId, solution, receiptFile, adapter: wrapperAdapter,
        privateKeyPem: env.key.privateKey,
        publisherPublicKeys: { publisher: env.publisher.publicKey },
        requirePublisherSignature: true,
      }), { mode: 0o600 });

      const execSpoke = spokeRunner(flavor);
      const rejectionCases = [
        {
          mode: 'preflight',
          reject: {
            reason: 'STALE_CASE_EVIDENCE',
            failedStage: 'release_evaluation',
            foundryStatus: 409,
            secretPii: 'customer-secret-email@example.com',
          },
          expectedRejection: {
            phase: 'preflight',
            reason: 'STALE_CASE_EVIDENCE',
            failedStage: 'release_evaluation',
            foundryStatus: 409,
          },
        },
        {
          mode: 'preflight',
          reject: {
            reason: 'RECOVERY_EVALUATION_GUARD_MISMATCH',
            failedStage: 'preflight',
            foundryStatus: 409,
          },
          expectedRejection: {
            phase: 'preflight',
            reason: 'RECOVERY_EVALUATION_GUARD_MISMATCH',
            failedStage: 'preflight',
            foundryStatus: 409,
          },
        },
        {
          mode: 'preflight',
          reject: {
            reason: 'RUNTIME_QUEUE_NOT_EMPTY',
            failedStage: 'runtime_queue_guard',
            foundryStatus: 409,
          },
          expectedRejection: {
            phase: 'preflight',
            reason: 'RUNTIME_QUEUE_NOT_EMPTY',
            failedStage: 'runtime_queue_guard',
            foundryStatus: 409,
          },
        },
        {
          mode: 'apply',
          reject: {
            reason: 'SOLUTION_EVALUATION_STALE',
            failedStage: 'activate_prepared_solution_recovery',
            foundryStatus: 409,
          },
          expectedRejection: {
            phase: 'apply',
            reason: 'SOLUTION_EVALUATION_STALE',
            failedStage: 'activate_prepared_solution_recovery',
            foundryStatus: 409,
          },
        },
      ];

      for (const rc of rejectionCases) {
        forgePreflightReject = rc.mode === 'preflight' ? rc.reject : null;
        forgeApplyReject = rc.mode === 'apply' ? rc.reject : null;
        const phasesBefore = forgePhases.length;

        const req = {
          requestId: randomUUID(),
          approvalName: `Reject ${rc.reject.reason} ${flavor}`,
          customer: customerId,
          stage: 'production',
          anchorInstallationId: historical.id,
          installationId,
          target: installationId,
          digest,
          receiptSha256: sha(heldBytes),
          baselineRelease: residentLive.ontologyRelease,
          firstOnboarding: true,
          prepared: { installationId: upgrade.id, release: upgrade.ontologyRelease, bundleDigest: upgrade.bundleDigest },
          signatureSha256: recoveryFingerprint(signatureEnvelope),
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        };
        const reqFile = join(instDir, `req-${req.requestId}.json`);
        writeFileSync(reqFile, JSON.stringify(req), { mode: 0o600 });

        const out = JSON.parse((await execSpoke([
          '--once', '--config', spokeCfgFile, '--forward-prepared', reqFile, '--approval-token-file', tokenFile,
        ])).stdout);
        assert.equal(out.action, 'blocked');
        assert.equal(out.reason, 'PREPARED_RECOVERY_NOT_VERIFIED');
        assert.deepEqual(out.rejection, rc.expectedRejection);
        assert.equal(out.hubRejectionRecorded, true);

        // Preflight rejections MUST NEVER invoke Forge apply!
        const ranPhases = forgePhases.slice(phasesBefore);
        if (rc.mode === 'preflight') {
          assert.deepEqual(ranPhases, ['preflight']);
        } else {
          assert.deepEqual(ranPhases, ['preflight', 'apply']);
        }

        // Original spoke-receipt.json preserved BYTE-FOR-BYTE!
        assert.deepEqual(readFileSync(receiptFile), heldBytes);

        // Hub & Spoke remain paused with untouched historical actual state!
        const hubStatus = (await env.call(endpoint)).data;
        assert.equal(hubStatus.paused, true);
        assert.equal(hubStatus.blockedReason, preparedRecoveryHold);
        assert.equal(hubStatus.actual.solutionVersion, '0.0.0');
        assert.equal(hubStatus.actual.archiveDigest, null);
        assert.equal(hubStatus.actual.ontologyRelease, null);

        // Local Spoke audit contains sanitized rejection and ZERO leaked PII!
        const localAuditText = readFileSync(`${receiptFile}.prepared-forward-${req.requestId}.json`, 'utf8');
        assert.equal(localAuditText.includes('customer-secret-email@example.com'), false);
        const localAudit = JSON.parse(localAuditText);
        assert.deepEqual(localAudit.rejection, rc.expectedRejection);
        assert.equal(localAudit.firstOnboarding, true);
        assert.equal(localAudit.hubRejectionRecorded, true);
        assert.deepEqual(Buffer.from(localAudit.heldReceiptBase64, 'base64'), heldBytes);

        // Hub hash-chained audit contains exact sanitized rejection event!
        const events = (await env.call(`/api/v1/events?installationId=${installationId}`)).data;
        const rejEvent = events.find(e => e.kind === 'prepared_forward_rejected' && e.detail.requestId === req.requestId);
        assert.ok(rejEvent, `Expected prepared_forward_rejected event for ${rc.reject.reason}`);
        assert.equal(rejEvent.actor, 'reviewer');
        assert.equal(rejEvent.detail.firstOnboarding, true);
        assert.deepEqual(rejEvent.detail.rejection, rc.expectedRejection);
        assert.equal(JSON.stringify(rejEvent).includes('customer-secret-email@example.com'), false);
      }

      // Security checks on POST /record-prepared-rejection
      assert.equal((await env.call(endpoint + '/record-prepared-rejection', 'POST', {
        requestId: randomUUID(), forward: true, rejection: { phase: 'preflight', reason: 'STALE_CASE_EVIDENCE' },
      })).status, 403); // default-admin rejected
      assert.equal((await env.call(endpoint + '/record-prepared-rejection', 'POST', {
        requestId: randomUUID(), forward: true, rejection: { phase: 'preflight', reason: 'STALE_CASE_EVIDENCE' },
      }, env.operator)).status, 403); // operator without approve rejected
      assert.equal((await env.call(endpoint + '/record-prepared-rejection', 'POST', {
        requestId: randomUUID(), forward: true, rejection: { phase: 'preflight', reason: 'free form PII leak' },
      }, env.approver)).status, 400); // free-form text rejected
      assert.equal((await env.call(endpoint + '/record-prepared-rejection', 'POST', {
        requestId: randomUUID(), forward: true, rejection: { phase: 'preflight', reason: 'STALE_CASE_EVIDENCE' },
      }, env.approver)).status, 409); // unknown requestId rejected

      // Finally clear rejections and verify real adapter first-onboarding recovery SUCCEEDS!
      forgePreflightReject = null;
      forgeApplyReject = null;
      active = historical;
      const okReq = {
        requestId: randomUUID(),
        approvalName: `Real adapter first-onboarding ${flavor}`,
        customer: customerId,
        stage: 'production',
        anchorInstallationId: historical.id,
        installationId,
        target: installationId,
        digest,
        receiptSha256: sha(heldBytes),
        baselineRelease: residentLive.ontologyRelease,
        firstOnboarding: true,
        prepared: { installationId: upgrade.id, release: upgrade.ontologyRelease, bundleDigest: upgrade.bundleDigest },
        signatureSha256: recoveryFingerprint(signatureEnvelope),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      };
      const okReqFile = join(instDir, `req-ok.json`);
      writeFileSync(okReqFile, JSON.stringify(okReq), { mode: 0o600 });
      const phasesBeforeOk = forgePhases.length;
      const okOut = JSON.parse((await execSpoke([
        '--once', '--config', spokeCfgFile, '--forward-prepared', okReqFile, '--approval-token-file', tokenFile,
      ])).stdout);
      assert.equal(okOut.action, 'recovered_prepared');
      assert.equal(okOut.reason, preparedVerifiedHold);
      assert.deepEqual(forgePhases.slice(phasesBeforeOk), ['preflight', 'apply', 'verify']);
      assert.equal((await env.call(endpoint)).data.actual.ontologyRelease, upgrade.ontologyRelease);
    }

    assert.equal((await env.call('/api/v1/audit/verify')).data.valid, true);
  });
}

// 4. Finding 1 regression: signed irreversible release (migration.reversible: false)
//    succeeds identically on Node & Rust --forward-prepared and --unlock-prepared (including cross-runtime unlock).
for (const [recoverFlavor, unlockFlavor] of [['rust', 'rust'], ['node', 'rust'], ['rust', 'node']]) {
  test(`signed irreversible release (migration.reversible: false) succeeds across --forward-prepared (${recoverFlavor}) and --unlock-prepared (${unlockFlavor})`, {
    skip: !existsSync(rustSpoke) && 'compiled apollo-spoke binary not found',
  }, async t => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), `apollo-irrev-${recoverFlavor}-${unlockFlavor}-`)));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const env = await createHubFixture(t, dir, 'SQLite');
    const runRecover = spokeRunner(recoverFlavor);
    const runUnlock = spokeRunner(unlockFlavor);

    const bytes = Buffer.from(`irreversible signed archive ${recoverFlavor}-${unlockFlavor}`);
    const digest = sha(bytes);
    const baselineRelease = sha('irrev-baseline-0.8.1');
    const candidateRelease = sha('irrev-candidate-0.8.3');
    const installationId = `mdn-irrev-${recoverFlavor}-${unlockFlavor}`;
    const customer = 'mdn-company';
    const stage = 'production';
    const anchorInstallationId = randomUUID();
    const prepared = {
      installationId: randomUUID(),
      release: candidateRelease,
      bundleDigest: sha(`irrev-bundle-${recoverFlavor}-${unlockFlavor}`),
    };
    const endpoint = `/api/v1/installations/${installationId}`;

    assert.equal((await env.call('/api/v1/artifacts/' + digest, 'PUT', bytes)).status, 201);
    const signatureEnvelope = signReleaseAttestation({
      solution, solutionVersion: '0.8.3', archiveDigest: digest, channel: 'release', kind: 'solution',
      migration: { mode: 'maintenance', reversible: false },
    }, env.publisher.privateKey, 'publisher');
    assert.equal((await env.call('/api/v1/releases', 'POST', { signatureEnvelope })).status, 201);
    assert.equal((await env.call('/api/v1/installations', 'POST', {
      installationId, customer, stage, channel: 'release', desiredSolution: solution,
      desiredSolutionVersion: '0.8.3', desiredArchiveDigest: digest, publicKeyPem: env.key.publicKey,
    })).status, 201);

    const holdChecks = {
      foundryDiagnostics: {
        apply: { phase: 'apply', reason: 'FOUNDRY_PREPARE_TRANSPORT_ERROR', failedStage: 'prepare_solution_upgrade' },
        restore: { phase: 'restore', reason: 'NO_APPLIED_CANDIDATE' },
      },
    };
    const receiptFile = join(dir, 'spoke-receipt.json');
    writeFileSync(receiptFile, JSON.stringify({
      solution, solutionVersion: '0.0.0', digest: null, lastVerifiedAt: null,
      health: { status: 'unhealthy', lastVerifiedAt: null, checks: holdChecks },
      blockedReason: preparedRecoveryHold, failedTargetDigest: digest,
    }), { mode: 0o600 });
    const heldBytes = readFileSync(receiptFile);
    assert.equal((await env.call('/spoke/v1/heartbeat', 'POST', buildFleetReport({
      installationId, stage, customer, solution,
      solutionVersion: '0.0.0', archiveDigest: null, ontologyRelease: null,
      healthStatus: 'unhealthy', checks: holdChecks, blockedReason: preparedRecoveryHold,
      lastVerifiedAt: null, privateKeyPem: env.key.privateKey,
    }))).status, 200);

    const residentUrl = await startJsonServer(t, () => ({ status: 'ok', ontologyRelease: candidateRelease }));
    const gatewayUrl = await startJsonServer(t, () => ({ ok: true, service: 'mdn-mcp', status: 'ok' }));
    const callsFile = join(dir, 'adapter-calls.log');
    const adapter = join(dir, 'adapter');
    writeFileSync(adapter, `#!${process.execPath}
const { appendFileSync } = require('node:fs');
const [, , op, targetArg, digestArg] = process.argv;
appendFileSync(${JSON.stringify(callsFile)}, op + '\\n');
console.log(JSON.stringify({
  protocol: 'mdn-company-rollout-v1',
  target: targetArg,
  digest: digestArg,
  status: 'verified',
  recovery: ${JSON.stringify(prepared)},
  installation: {
    anchorInstallationId: ${JSON.stringify(anchorInstallationId)},
    release: ${JSON.stringify(candidateRelease)},
    resident: { version: '0.8.3' },
    workshop: { id: ${JSON.stringify(prepared.installationId)}, bundleDigest: ${JSON.stringify(prepared.bundleDigest)} },
  },
}));
`, { mode: 0o700 });

    const configFile = join(dir, 'spoke-config.json');
    writeFileSync(configFile, JSON.stringify({
      hubUrl: env.hubUrl, installationId, target: installationId, stage, customer, solution,
      receiptFile, adapter, privateKeyPem: env.key.privateKey,
      publisherPublicKeys: { publisher: env.publisher.publicKey }, requirePublisherSignature: true,
      healthProbes: {
        http: [
          { name: 'mdn_company_resident', url: `${residentUrl}/health`, timeoutMs: 5000, expectOntologyRelease: true },
          { name: 'mdn_mcp_gateway', url: `${gatewayUrl}/health`, timeoutMs: 5000 },
        ],
      },
    }), { mode: 0o600 });

    const tokenFile = join(dir, 'approver-token');
    writeFileSync(tokenFile, env.approver, { mode: 0o600 });

    const fwdReq = {
      requestId: randomUUID(),
      approvalName: `Irreversible forward ${recoverFlavor} ${unlockFlavor}`,
      customer, stage, anchorInstallationId, installationId, target: installationId,
      digest, receiptSha256: sha(heldBytes), baselineRelease, firstOnboarding: true,
      prepared, signatureSha256: recoveryFingerprint(signatureEnvelope),
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    };
    const fwdReqFile = join(dir, 'fwd-req.json');
    writeFileSync(fwdReqFile, JSON.stringify(fwdReq), { mode: 0o600 });

    const fwdOut = JSON.parse((await runRecover([
      '--once', '--config', configFile, '--forward-prepared', fwdReqFile, '--approval-token-file', tokenFile,
    ])).stdout);
    assert.equal(fwdOut.action, 'recovered_prepared');
    assert.equal(fwdOut.reason, preparedVerifiedHold);

    const verifiedBytes = readFileSync(receiptFile);
    const verifiedReceipt = JSON.parse(verifiedBytes);
    const unlockReq = {
      ...fwdReq,
      recoveryId: fwdReq.requestId,
      requestId: randomUUID(),
      receiptSha256: sha(verifiedBytes),
      installationSha256: verifiedReceipt.health.checks.preparedRecovery.installationSha256,
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    };
    const unlockReqFile = join(dir, 'unlock-req.json');
    writeFileSync(unlockReqFile, JSON.stringify(unlockReq), { mode: 0o600 });

    const unlockOut = JSON.parse((await runUnlock([
      '--once', '--config', configFile, '--unlock-prepared', unlockReqFile, '--approval-token-file', tokenFile,
    ])).stdout);
    assert.deepEqual(unlockOut, { action: 'prepared_unlock_verified', hubResumeRequired: true });

    // Poll fenced unlock -> named resume -> healthy in_sync
    const fenced = JSON.parse((await runUnlock(['--once', '--config', configFile])).stdout);
    assert.equal(fenced.action, 'blocked');
    assert.equal((await env.call(endpoint + '/resume-prepared', 'POST', { requestId: unlockReq.requestId }, env.approver)).status, 201);
    const resumed = JSON.parse((await runUnlock(['--once', '--config', configFile])).stdout);
    assert.equal(resumed.action, 'noop');
    assert.equal(resumed.reason, 'in_sync');
    assert.equal((await env.call(endpoint)).data.paused, false);
    assert.deepEqual(readFileSync(callsFile, 'utf8').trim().split('\n'), ['apply', 'verify']);
    assert.equal((await env.call('/api/v1/audit/verify')).data.valid, true);
  });
}

// 5. Finding 2 regression: unified cross-runtime lock on <receipt>.prepared-recovery.sqlite
//    (a) Node SQLite lock blocks Rust --forward-prepared & poll_prepared_unlock;
//    (b) Rust fcntl lock blocks Node --forward-prepared & pollPreparedUnlock (and second Rust);
//    (c) Releasing the lock allows clean completion on both runtimes.
test('unified prepared-recovery lock prevents Node<->Rust concurrent overlap across forward, unlock, and poll_prepared_unlock', {
  skip: !existsSync(rustSpoke) && 'compiled apollo-spoke binary not found',
}, async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-cross-lock-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const env = await createHubFixture(t, dir, 'SQLite');
  const runNode = spokeRunner('node');
  const runRust = spokeRunner('rust');

  const bytes = Buffer.from('cross-runtime-lock-archive');
  const digest = sha(bytes);
  const baselineRelease = sha('lock-baseline-0.8.1');
  const candidateRelease = sha('lock-candidate-0.8.3');
  const installationId = 'mdn-cross-lock';
  const customer = 'mdn-company';
  const stage = 'production';
  const anchorInstallationId = randomUUID();
  const prepared = { installationId: randomUUID(), release: candidateRelease, bundleDigest: sha('lock-bundle') };
  const endpoint = `/api/v1/installations/${installationId}`;

  assert.equal((await env.call('/api/v1/artifacts/' + digest, 'PUT', bytes)).status, 201);
  const signatureEnvelope = signReleaseAttestation({
    solution, solutionVersion: '0.8.3', archiveDigest: digest, channel: 'release', kind: 'solution',
    migration: { mode: 'maintenance', reversible: true },
  }, env.publisher.privateKey, 'publisher');
  assert.equal((await env.call('/api/v1/releases', 'POST', { signatureEnvelope })).status, 201);
  assert.equal((await env.call('/api/v1/installations', 'POST', {
    installationId, customer, stage, channel: 'release', desiredSolution: solution,
    desiredSolutionVersion: '0.8.3', desiredArchiveDigest: digest, publicKeyPem: env.key.publicKey,
  })).status, 201);

  const holdChecks = {
    foundryDiagnostics: { apply: { phase: 'apply', reason: 'FOUNDRY_PREPARE_TRANSPORT_ERROR', failedStage: 'prepare_solution_upgrade' } },
  };
  const receiptFile = join(dir, 'spoke-receipt.json');
  writeFileSync(receiptFile, JSON.stringify({
    solution, solutionVersion: '0.0.0', digest: null, lastVerifiedAt: null,
    health: { status: 'unhealthy', lastVerifiedAt: null, checks: holdChecks },
    blockedReason: preparedRecoveryHold, failedTargetDigest: digest,
  }), { mode: 0o600 });
  const heldBytes = readFileSync(receiptFile);
  assert.equal((await env.call('/spoke/v1/heartbeat', 'POST', buildFleetReport({
    installationId, stage, customer, solution,
    solutionVersion: '0.0.0', archiveDigest: null, ontologyRelease: null,
    healthStatus: 'unhealthy', checks: holdChecks, blockedReason: preparedRecoveryHold,
    lastVerifiedAt: null, privateKeyPem: env.key.privateKey,
  }))).status, 200);

  let holdHealthProbe = false;
  let releaseHealthProbe = null;
  let healthProbeEntered = null;
  const residentUrl = await startJsonServer(t, async () => {
    if (holdHealthProbe) {
      healthProbeEntered?.();
      await new Promise(resolve => { releaseHealthProbe = resolve; });
    }
    return { status: 'ok', ontologyRelease: candidateRelease };
  });
  const gatewayUrl = await startJsonServer(t, () => ({ ok: true, service: 'mdn-mcp', status: 'ok' }));

  const startedFlag = join(dir, 'adapter-started');
  const releaseFlag = join(dir, 'adapter-release');
  const callsFile = join(dir, 'adapter-calls.log');
  const adapter = join(dir, 'adapter');
  writeFileSync(adapter, `#!${process.execPath}
const { appendFileSync, existsSync, writeFileSync } = require('node:fs');
const [, , op, targetArg, digestArg] = process.argv;
appendFileSync(${JSON.stringify(callsFile)}, op + '\\n');
if (op === 'apply') {
  writeFileSync(${JSON.stringify(startedFlag)}, '1');
  const deadline = Date.now() + 10_000;
  while (!existsSync(${JSON.stringify(releaseFlag)}) && Date.now() < deadline) {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
  }
}
console.log(JSON.stringify({
  protocol: 'mdn-company-rollout-v1',
  target: targetArg,
  digest: digestArg,
  status: 'verified',
  recovery: ${JSON.stringify(prepared)},
  installation: {
    anchorInstallationId: ${JSON.stringify(anchorInstallationId)},
    release: ${JSON.stringify(candidateRelease)},
    resident: { version: '0.8.3' },
    workshop: { id: ${JSON.stringify(prepared.installationId)}, bundleDigest: ${JSON.stringify(prepared.bundleDigest)} },
  },
}));
`, { mode: 0o700 });

  const configFile = join(dir, 'spoke-config.json');
  writeFileSync(configFile, JSON.stringify({
    hubUrl: env.hubUrl, installationId, target: installationId, stage, customer, solution,
    receiptFile, adapter, privateKeyPem: env.key.privateKey,
    publisherPublicKeys: { publisher: env.publisher.publicKey }, requirePublisherSignature: true,
    healthProbes: {
      http: [
        { name: 'mdn_company_resident', url: `${residentUrl}/health`, timeoutMs: 5000, expectOntologyRelease: true },
        { name: 'mdn_mcp_gateway', url: `${gatewayUrl}/health`, timeoutMs: 5000 },
      ],
    },
  }), { mode: 0o600 });

  const tokenFile = join(dir, 'approver-token');
  writeFileSync(tokenFile, env.approver, { mode: 0o600 });
  const fwdReq = {
    requestId: randomUUID(),
    approvalName: 'Cross runtime lock test',
    customer, stage, anchorInstallationId, installationId, target: installationId,
    digest, receiptSha256: sha(heldBytes), baselineRelease, firstOnboarding: true,
    prepared, signatureSha256: recoveryFingerprint(signatureEnvelope),
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  };
  const fwdReqFile = join(dir, 'fwd-req.json');
  writeFileSync(fwdReqFile, JSON.stringify(fwdReq), { mode: 0o600 });
  const ledgerPath = `${receiptFile}.prepared-recovery.sqlite`;

  // (a) Node holding SQLite BEGIN IMMEDIATE on <receipt>.prepared-recovery.sqlite MUST block Rust --forward-prepared!
  writeFileSync(ledgerPath, '', { mode: 0o600 });
  const nodeLock = new DatabaseSync(ledgerPath);
  nodeLock.exec('BEGIN IMMEDIATE');
  const eventsBeforeNodeLock = (await env.call(`/api/v1/events?installationId=${installationId}`)).data.length;
  try {
    await assert.rejects(
      runRust(['--once', '--config', configFile, '--forward-prepared', fwdReqFile, '--approval-token-file', tokenFile]),
      /Prepared recovery lock is busy/,
    );
    assert.equal(existsSync(callsFile), false);
    assert.equal((await env.call(`/api/v1/events?installationId=${installationId}`)).data.length, eventsBeforeNodeLock);
    assert.deepEqual(readFileSync(receiptFile), heldBytes);
  } finally {
    nodeLock.exec('ROLLBACK');
    nodeLock.close();
  }

  // (b) Rust holding fcntl lock during --forward-prepared MUST block concurrent Node & Rust --forward-prepared!
  const rustChild = spawn(rustSpoke, [
    '--once', '--config', configFile, '--forward-prepared', fwdReqFile, '--approval-token-file', tokenFile,
  ], { stdio: ['ignore', 'pipe', 'pipe'] });
  let rustStdout = '';
  rustChild.stdout.on('data', chunk => { rustStdout += chunk.toString('utf8'); });
  const rustExit = new Promise((resolve, reject) => {
    rustChild.on('error', reject);
    rustChild.on('close', code => resolve(code));
  });
  // Wait until Rust entered adapter apply (guaranteed holding .prepared-recovery.sqlite fcntl lock!)
  const waitStart = Date.now();
  while (!existsSync(startedFlag) && Date.now() - waitStart < 10_000) {
    await new Promise(r => setTimeout(r, 20));
  }
  assert.equal(existsSync(startedFlag), true, 'Rust forward recovery should have entered adapter apply');

  try {
    await assert.rejects(
      runNode(['--once', '--config', configFile, '--forward-prepared', fwdReqFile, '--approval-token-file', tokenFile]),
      /database is locked/,
    );
    await assert.rejects(
      runRust(['--once', '--config', configFile, '--forward-prepared', fwdReqFile, '--approval-token-file', tokenFile]),
      /Prepared recovery lock is busy/,
    );
  } finally {
    writeFileSync(releaseFlag, '1');
  }
  assert.equal(await rustExit, 0);
  assert.equal(JSON.parse(rustStdout).action, 'recovered_prepared');
  assert.deepEqual(readFileSync(callsFile, 'utf8').trim().split('\n'), ['apply']);

  // Advance to PREPARED_UNLOCK_FENCE to test cross-runtime lock contention on poll_prepared_unlock / pollPreparedUnlock!
  const verifiedBytes = readFileSync(receiptFile);
  const verifiedReceipt = JSON.parse(verifiedBytes);
  const unlockReq = {
    ...fwdReq,
    recoveryId: fwdReq.requestId,
    requestId: randomUUID(),
    receiptSha256: sha(verifiedBytes),
    installationSha256: verifiedReceipt.health.checks.preparedRecovery.installationSha256,
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  };
  const unlockReqFile = join(dir, 'unlock-req.json');
  writeFileSync(unlockReqFile, JSON.stringify(unlockReq), { mode: 0o600 });
  assert.deepEqual(JSON.parse((await runRust([
    '--once', '--config', configFile, '--unlock-prepared', unlockReqFile, '--approval-token-file', tokenFile,
  ])).stdout), { action: 'prepared_unlock_verified', hubResumeRequired: true });

  // (a2) Node holding SQLite BEGIN IMMEDIATE MUST block Rust poll_prepared_unlock!
  const nodePollLock = new DatabaseSync(ledgerPath);
  nodePollLock.exec('BEGIN IMMEDIATE');
  try {
    await assert.rejects(
      runRust(['--once', '--config', configFile]),
      /Prepared recovery lock is busy/,
    );
  } finally {
    nodePollLock.exec('ROLLBACK');
    nodePollLock.close();
  }

  // (b2) Rust holding fcntl lock inside poll_prepared_unlock MUST block Node pollPreparedUnlock & second Rust poll!
  holdHealthProbe = true;
  const enteredPromise = new Promise(resolve => { healthProbeEntered = resolve; });
  const rustPollChild = spawn(rustSpoke, ['--once', '--config', configFile], { stdio: ['ignore', 'pipe', 'pipe'] });
  let rustPollStdout = '';
  rustPollChild.stdout.on('data', chunk => { rustPollStdout += chunk.toString('utf8'); });
  const rustPollExit = new Promise((resolve, reject) => {
    rustPollChild.on('error', reject);
    rustPollChild.on('close', code => resolve(code));
  });
  await enteredPromise;
  try {
    await assert.rejects(runNode(['--once', '--config', configFile]), /database is locked/);
    await assert.rejects(runRust(['--once', '--config', configFile]), /Prepared recovery lock is busy/);
  } finally {
    holdHealthProbe = false;
    releaseHealthProbe?.();
  }
  assert.equal(await rustPollExit, 0);
  assert.equal(JSON.parse(rustPollStdout).action, 'blocked');

  // (c) After release, named resume + Node pollPreparedUnlock completes cleanly!
  assert.equal((await env.call(endpoint + '/resume-prepared', 'POST', { requestId: unlockReq.requestId }, env.approver)).status, 201);
  const completed = JSON.parse((await runNode(['--once', '--config', configFile])).stdout);
  assert.equal(completed.action, 'noop');
  assert.equal(completed.reason, 'in_sync');
  assert.equal((await env.call(endpoint)).data.paused, false);
  assert.equal((await env.call('/api/v1/audit/verify')).data.valid, true);
});
