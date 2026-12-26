import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { FleetRegistry } from '../fleet.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { ApolloReconciler } from '../reconciler.mjs';
import { FLEET_REPORT_FORMAT, signFleetReport } from '../fleet-report.mjs';
import { evaluateCanarySlo, validateHealthMetrics, validateSloPolicy } from '../canary-slo.mjs';
import {
  computeEffectiveConfigDigest,
  decryptSecretAtRest,
  SECRET_ENVELOPE_FORMAT,
  unsealSecretEnvelope,
} from '../secrets-vault.mjs';
import { isFreezeActiveFor } from '../governance.mjs';
import { migrateSqliteToPostgres } from '../scripts/migrate-sqlite-to-pg.mjs';

function sha(input) {
  return createHash('sha256').update(input).digest('hex');
}

function makeEd25519KeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    pub: publicKey.export({ type: 'spki', format: 'pem' }),
    priv: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

function makeX25519KeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  return {
    pub: publicKey.export({ type: 'spki', format: 'pem' }),
    priv: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

function signSpokeReport(payload, privateKeyPem) {
  return signFleetReport({
    format: FLEET_REPORT_FORMAT,
    installationId: payload.installationId,
    customer: payload.customer ?? 'acme',
    stage: payload.stage ?? 'production',
    reportedAt: payload.reportedAt,
    actual: payload.actual,
    health: payload.health,
    blockedReason: payload.blockedReason ?? null,
  }, privateKeyPem);
}

function signSpokeBodyHeaders(installationId, rawBody, privateKeyPem, timestamp = new Date().toISOString()) {
  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, 'utf8');
  const bodyHash = createHash('sha256').update(bodyBuf).digest('hex');
  const sig = cryptoSign(null, Buffer.from(`${installationId}\n${timestamp}\n${bodyHash}`, 'utf8'), privateKeyPem).toString('base64');
  return {
    'x-apollo-installation': installationId,
    'x-apollo-timestamp': timestamp,
    'x-apollo-signature': sig,
  };
}

async function apiFetch(baseUrl, token, path, options = {}) {
  const headers = {
    ...(token ? { authorization: `Bearer ${token}` } : {}),
    ...(options.body ? { 'content-type': 'application/json' } : {}),
    ...(options.headers ?? {}),
  };
  const res = await fetch(`${baseUrl}${path}`, { ...options, headers });
  const text = await res.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    body = text;
  }
  return { status: res.status, headers: res.headers, body, rawText: text };
}

// =============================================================================
// Deliverable 1A: Structured SLO metrics, SSRF validation, minSampleCount & SLO pass
// =============================================================================
test('W2.1A: Structured health.metrics ingestion, SSRF-protected sloPolicy, minSampleCount hold, and canary SLO pass', async t => {
  // Metric validation
  assert.throws(() => validateHealthMetrics({ errorRate: 1.5 }), /errorRate/i);
  assert.throws(() => validateHealthMetrics({ latencyP95Ms: -5 }), /latencyP95Ms/i);
  const validM = validateHealthMetrics({ errorRate: 0.01, latencyP95Ms: 85, latencyP99Ms: 140, throughputRps: 250, memoryMb: 512, cpuPct: 24, custom: { queueDepth: 3 } });
  assert.equal(validM.custom.queueDepth, 3);

  // SSRF protection on prometheusUrl
  assert.throws(() => validateSloPolicy({
    prometheusUrl: 'http://127.0.0.1:9090',
    promqlQueries: { errorRate: 'up' },
  }, { allowLoopback: false }), /https|loopback|private|blocked/i);
  assert.throws(() => validateSloPolicy({
    prometheusUrl: 'https://169.254.169.254/latest/meta-data',
    promqlQueries: { errorRate: 'up' },
  }, { allowLoopback: false }), /private|metadata|blocked|not allowed|link-local/i);

  const dir = mkdtempSync(join(tmpdir(), 'apollo-v13-slo-pass-'));
  const token = 'tok-slo-pass-12345678';
  let fakeNowMs = Date.parse('2026-12-20T12:00:00Z');
  const hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    operatorToken: token,
    nowFn: () => new Date(fakeNowMs),
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const d1 = sha('slo-pass-v1');
  const d2 = sha('slo-pass-v2');
  hub.registry.registerRelease({ archiveDigest: d1, solution: 'billing', solutionVersion: '1.0.0', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: d2, solution: 'billing', solutionVersion: '2.0.0', channel: 'release' });

  const kCanary = makeEd25519KeyPair();
  const kBatch2 = makeEd25519KeyPair();
  const kBase = makeEd25519KeyPair();

  for (const [id, pub] of [['inst-canary', kCanary.pub], ['inst-batch2', kBatch2.pub], ['inst-baseline', kBase.pub]]) {
    hub.registry.registerInstallation({
      installationId: id,
      customer: id,
      stage: 'production',
      channel: 'release',
      desiredSolution: 'billing',
      desiredSolutionVersion: '1.0.0',
      desiredArchiveDigest: d1,
      publicKeyPem: pub,
    });
    hub.registry.ingestReport(signSpokeReport({
      installationId: id,
      customer: id,
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: { solution: 'billing', solutionVersion: '1.0.0', archiveDigest: d1 },
      health: {
        status: 'healthy',
        lastVerifiedAt: new Date(fakeNowMs).toISOString(),
        metrics: { errorRate: 0.005, latencyP95Ms: 100, latencyP99Ms: 180, throughputRps: 300, memoryMb: 400, cpuPct: 20 },
      },
    }, id === 'inst-canary' ? kCanary.priv : (id === 'inst-batch2' ? kBatch2.priv : kBase.priv)));
  }

  // Pause baseline so wave only targets inst-canary (batch 0) and inst-batch2 (batch 1), leaving inst-baseline on v1 as healthy baseline!
  hub.registry.pause('inst-baseline', 'hold_as_baseline');

  const waveRes = await apiFetch(baseUrl, token, '/api/v1/waves', {
    method: 'POST',
    body: JSON.stringify({
      solution: 'billing',
      archiveDigest: d2,
      batchSizes: [1, 10],
      soakSeconds: 10,
      sloPolicy: {
        maxErrorRate: 0.05,
        maxErrorRateDelta: 0.02,
        maxLatencyP95Ms: 250,
        maxLatencyP95Ratio: 1.5,
        maxMemoryMb: 1024,
        maxCpuPct: 80,
        minSampleCount: 2,
      },
    }),
  });
  assert.equal(waveRes.status, 201);
  const waveId = waveRes.body.id;
  assert.equal(waveRes.body.sloPolicy.minSampleCount, 2);

  // Tick 1: launches batch 0 (inst-batch2 or inst-canary depending on sort order: inst-batch2 < inst-canary!)
  const tick1 = await apiFetch(baseUrl, token, `/api/v1/waves/${waveId}/tick`, { method: 'POST', body: '{}' });
  assert.equal(tick1.status, 200);
  assert.equal(tick1.body.state, 'rolling');
  const batch0Target = tick1.body.targets.find(x => x.batchIndex === 0);
  const batch1Target = tick1.body.targets.find(x => x.batchIndex === 1);
  const batch0Key = batch0Target.installationId === 'inst-canary' ? kCanary.priv : kBatch2.priv;

  // Report ONLY 1 healthy metric sample on v2, then advance clock past soakSeconds -> MUST hold in 'soaking' due to minSampleCount=2!
  fakeNowMs += 2000;
  hub.registry.ingestReport(signSpokeReport({
    installationId: batch0Target.installationId,
    customer: batch0Target.installationId,
    reportedAt: new Date(fakeNowMs).toISOString(),
    actual: { solution: 'billing', solutionVersion: '2.0.0', archiveDigest: d2 },
    health: {
      status: 'healthy',
      lastVerifiedAt: new Date(fakeNowMs).toISOString(),
      metrics: { errorRate: 0.008, latencyP95Ms: 115, latencyP99Ms: 190, throughputRps: 310, memoryMb: 420, cpuPct: 22 },
    },
  }, batch0Key));

  fakeNowMs += 15_000;
  const tick2 = await apiFetch(baseUrl, token, `/api/v1/waves/${waveId}/tick`, { method: 'POST', body: '{}' });
  assert.equal(tick2.status, 200);
  assert.equal(tick2.body.state, 'soaking');
  assert.equal(tick2.body.currentBatch, 0, 'Must NOT advance batch while sampleCount < minSampleCount');
  assert.equal(tick2.body.sloEvaluation.verdict, 'insufficient_data');

  // Report 2nd healthy metric sample -> NOW meets minSampleCount=2 & passes all absolute + baseline-relative checks -> advances to batch 1!
  fakeNowMs += 2000;
  hub.registry.ingestReport(signSpokeReport({
    installationId: batch0Target.installationId,
    customer: batch0Target.installationId,
    reportedAt: new Date(fakeNowMs).toISOString(),
    actual: { solution: 'billing', solutionVersion: '2.0.0', archiveDigest: d2 },
    health: {
      status: 'healthy',
      lastVerifiedAt: new Date(fakeNowMs).toISOString(),
      metrics: { errorRate: 0.01, latencyP95Ms: 125, latencyP99Ms: 200, throughputRps: 305, memoryMb: 430, cpuPct: 23 },
    },
  }, batch0Key));

  const tick3 = await apiFetch(baseUrl, token, `/api/v1/waves/${waveId}/tick`, { method: 'POST', body: '{}' });
  assert.equal(tick3.status, 200);
  assert.equal(tick3.body.currentBatch, 1, 'Should promote to batch 1 after SLO pass');
  assert.equal(tick3.body.sloEvaluation.verdict, 'pass');
  assert.equal(hub.registry.statusOne(batch1Target.installationId).desired.archiveDigest, d2);

  // Verify GET /api/v1/waves/:id/slo-report
  const reportRes = await apiFetch(baseUrl, token, `/api/v1/waves/${waveId}/slo-report`);
  assert.equal(reportRes.status, 200);
  assert.equal(reportRes.body.persistedEvaluation.verdict, 'pass');
  assert.equal(reportRes.body.persistedEvaluation.canary.sampleCount, 2);
  assert.equal(reportRes.body.persistedEvaluation.baseline.sampleCount, 2);
  assert.equal(reportRes.body.persistedEvaluation.baselineInstallations.includes('inst-baseline'), true);
});

// =============================================================================
// Deliverable 1B: Canary SLO breach (baseline-relative + live Prometheus) -> auto-halt + restore + auto-recall
// =============================================================================
test('W2.1B: Canary SLO breach via baseline-relative metrics AND live Prometheus auto-halts, restores desired state, pauses canary, and recalls release', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v13-slo-breach-'));
  const token = 'tok-slo-breach-123456';
  let fakeNowMs = Date.parse('2026-12-20T12:00:00Z');

  // Local mock Prometheus HTTP server
  let promErrorRateValue = 0.14;
  let promP95Value = 420;
  const promServer = createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://127.0.0.1');
    const q = u.searchParams.get('query') ?? '';
    const val = q.includes('error') ? promErrorRateValue : promP95Value;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({
      status: 'success',
      data: { resultType: 'vector', result: [{ metric: {}, value: [Math.floor(fakeNowMs / 1000), String(val)] }] },
    }));
  });
  await new Promise(resolve => promServer.listen(0, '127.0.0.1', resolve));
  const promPort = promServer.address().port;

  const hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    operatorToken: token,
    allowLoopbackWebhooks: true,
    nowFn: () => new Date(fakeNowMs),
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    await new Promise(resolve => promServer.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  });

  const d1 = sha('breach-v1');
  const d2 = sha('breach-v2-bad-latency');
  const d3 = sha('breach-v3-prom-bad');
  hub.registry.registerRelease({ archiveDigest: d1, solution: 'checkout', solutionVersion: '1.0.0', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: d2, solution: 'checkout', solutionVersion: '2.0.0', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: d3, solution: 'checkout', solutionVersion: '3.0.0', channel: 'release' });

  const kCan = makeEd25519KeyPair();
  const kBase = makeEd25519KeyPair();
  for (const [id, pub, priv] of [['inst-a-canary', kCan.pub, kCan.priv], ['inst-z-base', kBase.pub, kBase.priv]]) {
    hub.registry.registerInstallation({
      installationId: id,
      customer: id,
      stage: 'production',
      channel: 'release',
      desiredSolution: 'checkout',
      desiredSolutionVersion: '1.0.0',
      desiredArchiveDigest: d1,
      publicKeyPem: pub,
    });
    hub.registry.ingestReport(signSpokeReport({
      installationId: id,
      customer: id,
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: { solution: 'checkout', solutionVersion: '1.0.0', archiveDigest: d1 },
      health: {
        status: 'healthy',
        lastVerifiedAt: new Date(fakeNowMs).toISOString(),
        metrics: { errorRate: 0.005, latencyP95Ms: 100, latencyP99Ms: 160, memoryMb: 300, cpuPct: 25 },
      },
    }, priv));
  }
  hub.registry.pause('inst-z-base', 'keep_baseline');

  // Subcase A: Canary reports healthy status=healthy, but latencyP95Ms=260 (2.6x baseline) & errorRate=0.08 (+0.075 delta)
  const waveA = await apiFetch(baseUrl, token, '/api/v1/waves', {
    method: 'POST',
    body: JSON.stringify({
      solution: 'checkout',
      archiveDigest: d2,
      batchSizes: [1],
      soakSeconds: 120,
      autoRecallOnCanaryFailure: true,
      sloPolicy: {
        maxErrorRate: 0.05,
        maxErrorRateDelta: 0.02,
        maxLatencyP95Ratio: 1.5,
        minSampleCount: 1,
      },
    }),
  });
  assert.equal(waveA.status, 201);
  await apiFetch(baseUrl, token, `/api/v1/waves/${waveA.body.id}/tick`, { method: 'POST', body: '{}' });

  fakeNowMs += 5000;
  hub.registry.ingestReport(signSpokeReport({
    installationId: 'inst-a-canary',
    customer: 'inst-a-canary',
    reportedAt: new Date(fakeNowMs).toISOString(),
    actual: { solution: 'checkout', solutionVersion: '2.0.0', archiveDigest: d2 },
    health: {
      status: 'healthy',
      lastVerifiedAt: new Date(fakeNowMs).toISOString(),
      metrics: { errorRate: 0.08, latencyP95Ms: 260, latencyP99Ms: 380, memoryMb: 320, cpuPct: 30 },
    },
  }, kCan.priv));

  // Tick IMMEDIATELY (only 5s into 120s soak!) -> MUST auto-halt, restore desired=d1, pause canary, and recall d2!
  const haltRes = await apiFetch(baseUrl, token, `/api/v1/waves/${waveA.body.id}/tick`, { method: 'POST', body: '{}' });
  assert.equal(haltRes.status, 200);
  assert.equal(haltRes.body.state, 'halted');
  assert.match(haltRes.body.haltReason, /slo_breach/);
  assert.equal(haltRes.body.sloEvaluation.verdict, 'breach');
  const breachCodes = haltRes.body.sloEvaluation.breaches.map(b => b.code);
  assert.ok(breachCodes.includes('max_error_rate'));
  assert.ok(breachCodes.includes('max_error_rate_delta'));
  assert.ok(breachCodes.includes('max_latency_p95_ratio'));

  const canAfter = hub.registry.statusOne('inst-a-canary');
  assert.equal(canAfter.desired.archiveDigest, d1, 'Canary desired digest MUST be restored to prior v1');
  assert.equal(canAfter.paused, true, 'Canary MUST be paused after SLO breach');
  assert.equal(hub.registry.getRelease(d2).recalled, true, 'v2 MUST be auto-recalled on canary SLO breach');

  const sloReport = await apiFetch(baseUrl, token, `/api/v1/waves/${waveA.body.id}/slo-report`);
  assert.equal(sloReport.status, 200);
  assert.equal(sloReport.body.persistedEvaluation.verdict, 'breach');
  assert.equal(sloReport.body.canaryDigestMetrics[0].rollingMetrics.sampleCount, 1);

  // Subcase B: Reconciler live Prometheus PromQL query triggers SLO breach even with minimal heartbeat metrics!
  hub.registry.resume('inst-a-canary');
  fakeNowMs += 5000;
  hub.registry.ingestReport(signSpokeReport({
    installationId: 'inst-a-canary',
    customer: 'inst-a-canary',
    reportedAt: new Date(fakeNowMs).toISOString(),
    actual: { solution: 'checkout', solutionVersion: '1.0.0', archiveDigest: d1 },
    health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
  }, kCan.priv));

  const waveB = await apiFetch(baseUrl, token, '/api/v1/waves', {
    method: 'POST',
    body: JSON.stringify({
      solution: 'checkout',
      archiveDigest: d3,
      batchSizes: [1],
      soakSeconds: 60,
      autoRecallOnCanaryFailure: true,
      sloPolicy: {
        maxErrorRate: 0.03,
        maxLatencyP95Ms: 250,
        minSampleCount: 1,
        prometheusUrl: `http://127.0.0.1:${promPort}`,
        promqlQueries: {
          errorRate: 'rate(http_errors_total[5m])',
          latencyP95Ms: 'histogram_quantile(0.95, rate(http_duration_bucket[5m]))',
        },
      },
    }),
  });
  assert.equal(waveB.status, 201);
  await hub.reconciler.reconcileTick({ now: new Date(fakeNowMs) });

  fakeNowMs += 5000;
  hub.registry.ingestReport(signSpokeReport({
    installationId: 'inst-a-canary',
    customer: 'inst-a-canary',
    reportedAt: new Date(fakeNowMs).toISOString(),
    actual: { solution: 'checkout', solutionVersion: '3.0.0', archiveDigest: d3 },
    health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
  }, kCan.priv));

  await hub.reconciler.reconcileTick({ now: new Date(fakeNowMs) });
  const waveBAfter = hub.registry.getWave(waveB.body.id);
  assert.equal(waveBAfter.state, 'halted');
  assert.match(waveBAfter.haltReason, /slo_breach/);
  assert.equal(waveBAfter.sloEvaluation.prometheusMetrics.errorRate, 0.14);
  assert.equal(hub.registry.getRelease(d3).recalled, true);
});

// =============================================================================
// Deliverable 2A & 2B: Secret Vault at-rest encryption, zero plaintext leaks,
// versioned secretRefs, redacted config-diff, write-time & delivery-time governance
// =============================================================================
test('W2.2A/B: AES-256-GCM vault at rest, tamper detection, zero plaintext leakage, redacted config-diff, and governed config/secret updates + apply_config', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v13-vault-gov-'));
  const dbPath = join(dir, 'hub.sqlite');
  const vaultKek = randomBytes(32).toString('hex');
  const principals = [
    { id: 'op-alice', role: 'operator', token: 'tok-op-alice-v13-1234' },
    { id: 'app-bob', role: 'approver', token: 'tok-app-bob-v13-12345' },
  ];
  let fakeNowMs = Date.parse('2026-12-20T12:00:00Z');
  const hub = createApolloHubServer({
    dbPath,
    principals,
    vaultKek,
    nowFn: () => new Date(fakeNowMs),
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const spoke = makeEd25519KeyPair();
  const spokeX25519 = makeX25519KeyPair();
  const d1 = sha('vault-app-1.0.0');
  hub.registry.registerRelease({ archiveDigest: d1, solution: 'api-suite', solutionVersion: '1.0.0', channel: 'release' });
  hub.registry.registerInstallation({
    installationId: 'inst-sec',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'api-suite',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: d1,
    requireApproval: true,
    publicKeyPem: spoke.pub,
    encryptionPublicKeyPem: spokeX25519.pub,
  });

  // Create entity
  const entRes = await apiFetch(baseUrl, 'tok-op-alice-v13-1234', '/api/v1/installations/inst-sec/entities', {
    method: 'POST',
    body: JSON.stringify({
      entityId: 'api-svc',
      product: 'api-suite',
      kind: 'solution',
      channel: 'release',
      desiredVersion: '1.0.0',
      desiredDigest: d1,
      configOverrides: { logLevel: 'info', retries: 3 },
    }),
  });
  assert.equal(entRes.status, 201);

  const secretV1 = 'super-secret-db-pass-v1-alpha99';
  const secretV2 = 'super-secret-db-pass-v2-omega77';

  const put1 = await apiFetch(baseUrl, 'tok-op-alice-v13-1234', '/api/v1/installations/inst-sec/entities/api-svc/secrets', {
    method: 'POST',
    body: JSON.stringify({ name: 'DB_PASSWORD', value: secretV1, description: 'Primary PG password' }),
  });
  assert.equal(put1.status, 201);
  assert.equal(put1.body.version, 1);
  assert.equal(put1.body.digest, sha(secretV1));
  assert.ok(!put1.rawText.includes(secretV1), 'PUT secret response MUST NOT echo plaintext');

  const put2 = await apiFetch(baseUrl, 'tok-op-alice-v13-1234', '/api/v1/installations/inst-sec/entities/api-svc/secrets', {
    method: 'POST',
    body: JSON.stringify({ name: 'DB_PASSWORD', value: secretV2 }),
  });
  assert.equal(put2.status, 201);
  assert.equal(put2.body.version, 2);
  assert.equal(put2.body.digest, sha(secretV2));

  // Verify at-rest ciphertext & GCM tamper detection directly against SQLite
  const rawDb = new DatabaseSync(dbPath, { readOnly: true });
  const rawRow = rawDb.prepare(
    'SELECT * FROM fleet_secret_versions WHERE installation_id=? AND entity_id=? AND secret_name=? AND version=2',
  ).get('inst-sec', 'api-svc', 'DB_PASSWORD');
  rawDb.close();
  assert.ok(rawRow);
  assert.ok(!rawRow.ciphertext.includes(secretV2));
  assert.ok(!Buffer.from(rawRow.ciphertext, 'base64').toString('utf8').includes(secretV2));
  const decryptedOk = decryptSecretAtRest({
    installationId: 'inst-sec',
    entityId: 'api-svc',
    secretName: 'DB_PASSWORD',
    version: 2,
    record: rawRow,
    vaultKek,
  });
  assert.equal(decryptedOk.plaintext, secretV2);

  // Tamper auth_tag -> MUST throw
  const badTagBuf = Buffer.from(rawRow.auth_tag, 'base64');
  badTagBuf[0] ^= 0xff;
  assert.throws(() => decryptSecretAtRest({
    installationId: 'inst-sec',
    entityId: 'api-svc',
    secretName: 'DB_PASSWORD',
    version: 2,
    record: { ...rawRow, auth_tag: badTagBuf.toString('base64') },
    vaultKek,
  }), /auth|gcm|decrypt/i);

  // Wrong AAD (cross-installation decrypt attempt) -> MUST throw
  assert.throws(() => decryptSecretAtRest({
    installationId: 'inst-other',
    entityId: 'api-svc',
    secretName: 'DB_PASSWORD',
    version: 2,
    record: rawRow,
    vaultKek,
  }), /auth|gcm|decrypt/i);

  // Redacted config-diff proposing config change + secretRefs binding to v2
  const diffRes = await apiFetch(baseUrl, 'tok-op-alice-v13-1234', '/api/v1/installations/inst-sec/entities/api-svc/config-diff', {
    method: 'POST',
    body: JSON.stringify({
      configOverrides: { logLevel: 'debug', retries: 3, timeoutMs: 5000 },
      secretRefs: [{ name: 'DB_PASSWORD', version: 2, envVar: 'DB_PASS' }],
    }),
  });
  assert.equal(diffRes.status, 200);
  assert.equal(diffRes.body.changed, true);
  assert.ok(diffRes.body.proposedEffectiveConfigDigest);
  assert.notEqual(diffRes.body.currentEffectiveConfigDigest, diffRes.body.proposedEffectiveConfigDigest);
  assert.deepEqual(diffRes.body.configDiff.added, { timeoutMs: 5000 });
  assert.deepEqual(diffRes.body.configDiff.changed, { logLevel: { from: 'info', to: 'debug' } });
  assert.equal(diffRes.body.secretDiff.added[0].name, 'DB_PASSWORD');
  assert.equal(diffRes.body.secretDiff.added[0].version, 2);
  assert.equal(diffRes.body.secretDiff.added[0].digest, sha(secretV2));
  assert.ok(!diffRes.rawText.includes(secretV1) && !diffRes.rawText.includes(secretV2), 'config-diff MUST NEVER leak secret plaintext');

  // Verify listSecrets & audit events contain ZERO plaintext
  const listSec = await apiFetch(baseUrl, 'tok-op-alice-v13-1234', '/api/v1/installations/inst-sec/secrets');
  const eventsRes = await apiFetch(baseUrl, 'tok-op-alice-v13-1234', '/api/v1/events?limit=100');
  assert.ok(!listSec.rawText.includes(secretV1) && !listSec.rawText.includes(secretV2));
  assert.ok(!eventsRes.rawText.includes(secretV1) && !eventsRes.rawText.includes(secretV2));

  // Governance gate 1: PUT .../config blocked without approved CR matching effectiveConfigDigest
  const cfgNoCr = await apiFetch(baseUrl, 'tok-op-alice-v13-1234', '/api/v1/installations/inst-sec/entities/api-svc/config', {
    method: 'PUT',
    body: JSON.stringify({
      configOverrides: { logLevel: 'debug', retries: 3, timeoutMs: 5000 },
      secretRefs: [{ name: 'DB_PASSWORD', version: 2, envVar: 'DB_PASS' }],
    }),
  });
  assert.equal(cfgNoCr.status, 400);
  assert.match(cfgNoCr.body.error, /approved change request/i);

  // Create & approve CR for proposedEffectiveConfigDigest (two-person rule: op-alice requests, app-bob approves)
  const crRes = await apiFetch(baseUrl, 'tok-op-alice-v13-1234', '/api/v1/change-requests', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'inst-sec',
      archiveDigest: diffRes.body.proposedEffectiveConfigDigest,
      reason: 'Rotate DB_PASSWORD to v2 and set debug logLevel',
    }),
  });
  assert.equal(crRes.status, 201);
  const appRes = await apiFetch(baseUrl, 'tok-app-bob-v13-12345', `/api/v1/change-requests/${crRes.body.id}/approve`, {
    method: 'POST',
    body: JSON.stringify({ comment: 'LGTM' }),
  });
  assert.equal(appRes.status, 200);
  assert.equal(appRes.body.state, 'approved');

  // Governance gate 2: Active suppression window blocks PUT .../config even with approved CR!
  await apiFetch(baseUrl, 'tok-op-alice-v13-1234', '/api/v1/installations/inst-sec/suppression-windows', {
    method: 'PUT',
    body: JSON.stringify({ windows: [{ startsAt: '2026-12-20T11:00:00Z', endsAt: '2026-12-20T13:00:00Z', reason: 'peak_traffic' }] }),
  });
  const cfgSup = await apiFetch(baseUrl, 'tok-op-alice-v13-1234', '/api/v1/installations/inst-sec/entities/api-svc/config', {
    method: 'PUT',
    body: JSON.stringify({
      configOverrides: { logLevel: 'debug', retries: 3, timeoutMs: 5000 },
      secretRefs: [{ name: 'DB_PASSWORD', version: 2, envVar: 'DB_PASS' }],
    }),
  });
  assert.equal(cfgSup.status, 400);
  assert.match(cfgSup.body.error, /suppression window/i);

  // Clear suppression window -> PUT .../config SUCCEEDS!
  await apiFetch(baseUrl, 'tok-op-alice-v13-1234', '/api/v1/installations/inst-sec/suppression-windows', {
    method: 'PUT',
    body: JSON.stringify({ windows: null }),
  });
  const cfgOk = await apiFetch(baseUrl, 'tok-op-alice-v13-1234', '/api/v1/installations/inst-sec/entities/api-svc/config', {
    method: 'PUT',
    body: JSON.stringify({
      configOverrides: { logLevel: 'debug', retries: 3, timeoutMs: 5000 },
      secretRefs: [{ name: 'DB_PASSWORD', version: 2, envVar: 'DB_PASS' }],
    }),
  });
  assert.equal(cfgOk.status, 200);
  assert.equal(cfgOk.body.effectiveConfigDigest, diffRes.body.proposedEffectiveConfigDigest);

  // Delivery-time gate: Add product:api-suite freeze -> Spoke heartbeat with drifted config MUST receive action='blocked'!
  const freezeRes = await apiFetch(baseUrl, 'tok-app-bob-v13-12345', '/api/v1/freezes', {
    method: 'POST',
    body: JSON.stringify({ scope: 'product:api-suite', reason: 'incident_freeze' }),
  });
  assert.equal(freezeRes.status, 201);
  const hbBlocked = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-sec',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: {
        solution: 'api-suite',
        solutionVersion: '1.0.0',
        archiveDigest: d1,
        entities: { 'api-svc': { archiveDigest: d1, effectiveConfigDigest: entRes.body.effectiveConfigDigest } },
      },
      health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
    }, spoke.priv)),
  });
  assert.equal(hbBlocked.status, 200);
  assert.equal(hbBlocked.body.directive.action, 'blocked');
  assert.match(hbBlocked.body.directive.reason, /product:api-suite freeze/i);

  // Lift freeze -> Spoke heartbeat receives action='apply_config' with secretRefs, secretDigests, effectiveConfigDigest, secretsResolvePath!
  await apiFetch(baseUrl, 'tok-app-bob-v13-12345', `/api/v1/freezes/${freezeRes.body.id}`, { method: 'DELETE' });
  fakeNowMs += 2000;
  const hbApplyCfg = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-sec',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: {
        solution: 'api-suite',
        solutionVersion: '1.0.0',
        archiveDigest: d1,
        entities: { 'api-svc': { archiveDigest: d1, effectiveConfigDigest: entRes.body.effectiveConfigDigest } },
      },
      health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
    }, spoke.priv)),
  });
  assert.equal(hbApplyCfg.status, 200);
  assert.equal(hbApplyCfg.body.directive.action, 'apply_config');
  assert.equal(hbApplyCfg.body.directive.entityId, 'api-svc');
  assert.equal(hbApplyCfg.body.directive.effectiveConfigDigest, cfgOk.body.effectiveConfigDigest);
  assert.equal(hbApplyCfg.body.directive.secretsResolvePath, '/spoke/v1/secrets/resolve');
  assert.deepEqual(hbApplyCfg.body.directive.secretDigests, { DB_PASSWORD: sha(secretV2) });
  assert.ok(!hbApplyCfg.rawText.includes(secretV2), 'Directive MUST NEVER contain secret plaintext');

  // Once Spoke converges and reports matching effectiveConfigDigest -> action='noop' (in_sync)
  fakeNowMs += 2000;
  const hbConverged = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-sec',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: {
        solution: 'api-suite',
        solutionVersion: '1.0.0',
        archiveDigest: d1,
        entities: {
          'api-svc': {
            archiveDigest: d1,
            configDigest: cfgOk.body.configDigest,
            secretDigests: { DB_PASSWORD: sha(secretV2) },
            effectiveConfigDigest: cfgOk.body.effectiveConfigDigest,
          },
        },
      },
      health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
    }, spoke.priv)),
  });
  assert.equal(hbConverged.status, 200);
  assert.equal(hbConverged.body.directive.action, 'noop');
});

// =============================================================================
// Deliverable 2C: POST /spoke/v1/secrets/resolve (Ed25519 + X25519 / KEK + Cross-Tenant 403)
// =============================================================================
test('W2.2C: POST /spoke/v1/secrets/resolve Ed25519 body-bound auth, X25519 & KEK unseal, cross-tenant 403, missing key 400', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v13-secrets-resolve-'));
  const vaultKek = randomBytes(32).toString('hex');
  const spokeKek = randomBytes(32).toString('hex');
  const token = 'tok-resolve-12345678';
  const now = new Date('2026-12-20T12:00:00Z');

  const hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    operatorToken: token,
    vaultKek,
    nowFn: () => now,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const edA = makeEd25519KeyPair();
  const xA = makeX25519KeyPair();
  const edB = makeEd25519KeyPair();
  const d1 = sha('sec-resolve-sol');

  hub.registry.registerInstallation({
    installationId: 'inst-a',
    customer: 'tenant-a',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'core',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: d1,
    publicKeyPem: edA.pub,
    encryptionPublicKeyPem: xA.pub,
  });
  hub.registry.registerInstallation({
    installationId: 'inst-b',
    customer: 'tenant-b',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'core',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: d1,
    publicKeyPem: edB.pub,
  });

  hub.registry.upsertEntity('inst-a', { entityId: 'svc-a', product: 'core', desiredDigest: d1 });
  hub.registry.upsertEntity('inst-b', { entityId: 'svc-b', product: 'core', desiredDigest: d1 });

  const secretA = 'tenant-a-api-key-top-secret-12345';
  const secretUnbound = 'tenant-a-unbound-secret-do-not-expose';
  const secretB = 'tenant-b-private-key-99999';

  hub.registry.putSecret('inst-a', 'svc-a', { name: 'API_KEY', value: secretA });
  hub.registry.putSecret('inst-a', 'svc-a', { name: 'UNBOUND_SECRET', value: secretUnbound });
  hub.registry.putSecret('inst-b', 'svc-b', { name: 'TENANT_B_KEY', value: secretB });

  // Bind ONLY API_KEY v1 on svc-a, and TENANT_B_KEY v1 on svc-b
  hub.registry.upsertEntity('inst-a', {
    entityId: 'svc-a',
    product: 'core',
    desiredDigest: d1,
    secretRefs: [{ name: 'API_KEY', version: 1, envVar: 'API_KEY', mountPath: 'api/key' }],
  });
  hub.registry.upsertEntity('inst-b', {
    entityId: 'svc-b',
    product: 'core',
    desiredDigest: d1,
    secretRefs: [{ name: 'TENANT_B_KEY', version: 1 }],
  });

  // 1. Bad signature -> 401
  const reqBodyA = JSON.stringify({ entityId: 'svc-a' });
  const badSigRes = await apiFetch(baseUrl, null, '/spoke/v1/secrets/resolve', {
    method: 'POST',
    body: reqBodyA,
    headers: signSpokeBodyHeaders('inst-a', 'tampered-body', edA.priv, now.toISOString()),
  });
  assert.equal(badSigRes.status, 401);

  // 2. Cross-tenant entity access (inst-a trying to read svc-b) -> 403 secret_forbidden
  const crossBody = JSON.stringify({ entityId: 'svc-b' });
  const crossRes = await apiFetch(baseUrl, null, '/spoke/v1/secrets/resolve', {
    method: 'POST',
    body: crossBody,
    headers: signSpokeBodyHeaders('inst-a', crossBody, edA.priv, now.toISOString()),
  });
  assert.equal(crossRes.status, 403);
  assert.equal(crossRes.body.code, 'secret_forbidden');

  // 3. Unbound secret requested by inst-a -> 403 secret_forbidden
  const unboundBody = JSON.stringify({ entityId: 'svc-a', secretRefs: [{ name: 'UNBOUND_SECRET' }] });
  const unboundRes = await apiFetch(baseUrl, null, '/spoke/v1/secrets/resolve', {
    method: 'POST',
    body: unboundBody,
    headers: signSpokeBodyHeaders('inst-a', unboundBody, edA.priv, now.toISOString()),
  });
  assert.equal(unboundRes.status, 403);
  assert.equal(unboundRes.body.code, 'secret_forbidden');

  // 4. Valid X25519 secret resolution for inst-a -> 200 encrypted envelope, zero plaintext on wire!
  const okRes = await apiFetch(baseUrl, null, '/spoke/v1/secrets/resolve', {
    method: 'POST',
    body: reqBodyA,
    headers: signSpokeBodyHeaders('inst-a', reqBodyA, edA.priv, now.toISOString()),
  });
  assert.equal(okRes.status, 200);
  assert.equal(okRes.headers.get('cache-control'), 'no-store');
  assert.equal(okRes.body.format, SECRET_ENVELOPE_FORMAT);
  assert.equal(okRes.body.envelope.recipient.algorithm, 'x25519-hkdf-sha256-aes-256-gcm');
  assert.ok(!okRes.rawText.includes(secretA), 'HTTP wire payload MUST NOT contain plaintext secret');

  const unsealed = unsealSecretEnvelope({
    envelope: okRes.body.envelope,
    privateKeyPem: xA.priv,
    expectedInstallationId: 'inst-a',
    expectedEntityId: 'svc-a',
    expectedSecretDigests: okRes.body.secretDigests,
  });
  assert.equal(unsealed.secrets.length, 1);
  assert.equal(unsealed.secrets[0].name, 'API_KEY');
  assert.equal(unsealed.secrets[0].version, 1);
  assert.equal(unsealed.secrets[0].value, secretA);
  assert.equal(unsealed.secrets[0].envVar, 'API_KEY');
  assert.equal(unsealed.secrets[0].mountPath, 'api/key');

  // 5. Missing X25519 key & no spokeSecretKek on inst-b -> 400 recipient_key_required
  const bodyB = JSON.stringify({ entityId: 'svc-b' });
  const noKeyRes = await apiFetch(baseUrl, null, '/spoke/v1/secrets/resolve', {
    method: 'POST',
    body: bodyB,
    headers: signSpokeBodyHeaders('inst-b', bodyB, edB.priv, now.toISOString()),
  });
  assert.equal(noKeyRes.status, 400);
  assert.equal(noKeyRes.body.code, 'recipient_key_required');

  // 6. KEK-mode fallback on a Hub with spokeSecretKek configured
  const hubKek = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    operatorToken: token,
    vaultKek,
    spokeSecretKek: spokeKek,
    nowFn: () => now,
  });
  const { port: portKek } = await hubKek.start(0, '127.0.0.1');
  t.after(async () => { await hubKek.close(); });
  const kekRes = await apiFetch(`http://127.0.0.1:${portKek}`, null, '/spoke/v1/secrets/resolve', {
    method: 'POST',
    body: bodyB,
    headers: signSpokeBodyHeaders('inst-b', bodyB, edB.priv, now.toISOString()),
  });
  assert.equal(kekRes.status, 200);
  assert.equal(kekRes.body.envelope.recipient.algorithm, 'aes-256-gcm-kek');
  assert.ok(!kekRes.rawText.includes(secretB));
  const unsealedB = unsealSecretEnvelope({
    envelope: kekRes.body.envelope,
    kek: spokeKek,
    expectedInstallationId: 'inst-b',
    expectedEntityId: 'svc-b',
    expectedSecretDigests: kekRes.body.secretDigests,
  });
  assert.equal(unsealedB.secrets[0].value, secretB);
});

// =============================================================================
// Deliverable 3: product:<name> & channel:<name> Freezes + Multi-Entity Joint Reconcile Plan API
// =============================================================================
test('W2.3: product:<name> & channel:<name> freeze granularity and POST /api/v1/installations/:id/reconcile-plan joint solver', async t => {
  // Unit verify governance scope matching
  assert.equal(isFreezeActiveFor({ active: true, scope: 'product:payments' }, { product: 'payments', channel: 'release' }), true);
  assert.equal(isFreezeActiveFor({ active: true, scope: 'product:payments' }, { product: 'analytics', channel: 'release' }), false);
  assert.equal(isFreezeActiveFor({ active: true, scope: 'channel:release' }, { product: 'analytics', channel: 'release' }), true);
  assert.equal(isFreezeActiveFor({ active: true, scope: 'channel:release' }, { product: 'analytics', channel: 'dev' }), false);

  const dir = mkdtempSync(join(tmpdir(), 'apollo-v13-freeze-reconcile-'));
  const token = 'tok-rec-1234567890';
  const vaultKek = randomBytes(32).toString('hex');
  const now = new Date('2026-12-20T12:00:00Z');
  const hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    operatorToken: token,
    vaultKek,
    nowFn: () => now,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  // Invalid freeze scopes rejected with 400
  assert.equal((await apiFetch(baseUrl, token, '/api/v1/freezes', {
    method: 'POST',
    body: JSON.stringify({ scope: 'region:us-east', reason: 'invalid scope' }),
  })).status, 400);
  assert.equal((await apiFetch(baseUrl, token, '/api/v1/freezes', {
    method: 'POST',
    body: JSON.stringify({ scope: 'channel:staging', reason: 'invalid channel' }),
  })).status, 400);

  // Register shared dependency + two co-located entity products
  const dLib1 = sha('shared-lib-1.0.0');
  const dLib2 = sha('shared-lib-2.1.0');
  const dPay1 = sha('payments-1.0.0');
  const dPay2 = sha('payments-2.0.0');
  const dAna1 = sha('analytics-1.0.0');
  const dAna2 = sha('analytics-2.0.0');
  const dAnaConflict = sha('analytics-conflict-3.0.0');
  const dBase = sha('suite-1.0.0');

  hub.registry.registerRelease({ archiveDigest: dBase, solution: 'suite', solutionVersion: '1.0.0', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: dLib1, solution: 'shared-lib', solutionVersion: '1.0.0', kind: 'bundle', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: dLib2, solution: 'shared-lib', solutionVersion: '2.1.0', kind: 'bundle', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: dPay1, solution: 'payments', solutionVersion: '1.0.0', kind: 'bundle', channel: 'release', dependencies: { 'shared-lib': '^1.0.0' } });
  hub.registry.registerRelease({ archiveDigest: dPay2, solution: 'payments', solutionVersion: '2.0.0', kind: 'bundle', channel: 'release', dependencies: { 'shared-lib': '^2.0.0' } });
  hub.registry.registerRelease({ archiveDigest: dAna1, solution: 'analytics', solutionVersion: '1.0.0', kind: 'bundle', channel: 'release', dependencies: { 'shared-lib': '>=1.0.0 <3.0.0' } });
  hub.registry.registerRelease({ archiveDigest: dAna2, solution: 'analytics', solutionVersion: '2.0.0', kind: 'bundle', channel: 'release', dependencies: { 'shared-lib': '^2.0.0' } });
  hub.registry.registerRelease({ archiveDigest: dAnaConflict, solution: 'analytics', solutionVersion: '3.0.0', kind: 'bundle', channel: 'release', dependencies: { 'shared-lib': '^1.0.0' } });

  hub.registry.registerInstallation({
    installationId: 'inst-prod',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'suite',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: dBase,
    components: {
      suite: { version: '1.0.0', archiveDigest: dBase },
      'shared-lib': { version: '1.0.0', archiveDigest: dLib1 },
      payments: { version: '1.0.0', archiveDigest: dPay1 },
      analytics: { version: '1.0.0', archiveDigest: dAna1 },
    },
  });
  hub.registry.registerInstallation({
    installationId: 'inst-dev',
    customer: 'acme',
    stage: 'dev',
    channel: 'dev',
    desiredSolution: 'payments',
    desiredSolutionVersion: '2.0.0',
    desiredArchiveDigest: dPay2,
  });

  // Configure entities on inst-prod with desired upgrades + config/secret overrides
  hub.registry.upsertEntity('inst-prod', {
    entityId: 'pay-svc',
    product: 'payments',
    kind: 'bundle',
    channel: 'release',
    desiredVersion: '2.0.0',
    desiredDigest: dPay2,
    configOverrides: { currency: 'USD' },
  });
  hub.registry.putSecret('inst-prod', 'pay-svc', { name: 'STRIPE_KEY', value: 'sk_live_secret_12345' });
  hub.registry.upsertEntity('inst-prod', {
    entityId: 'pay-svc',
    product: 'payments',
    kind: 'bundle',
    channel: 'release',
    desiredVersion: '2.0.0',
    desiredDigest: dPay2,
    configOverrides: { currency: 'USD' },
    secretRefs: [{ name: 'STRIPE_KEY', version: 1 }],
  });
  hub.registry.upsertEntity('inst-prod', {
    entityId: 'ana-svc',
    product: 'analytics',
    kind: 'bundle',
    channel: 'release',
    desiredVersion: '2.0.0',
    desiredDigest: dAna2,
    configOverrides: { sampleRate: 0.5 },
  });

  // 1. Joint multi-entity reconcile-plan resolves shared-lib@2.1.0 BEFORE payments@2.0.0 and analytics@2.0.0!
  const planRes = await apiFetch(baseUrl, token, '/api/v1/installations/inst-prod/reconcile-plan', {
    method: 'POST',
    body: '{}',
  });
  assert.equal(planRes.status, 200);
  const productsOrdered = planRes.body.steps.map(s => `${s.product}@${s.toVersion}`);
  assert.ok(productsOrdered.includes('shared-lib@2.1.0'), `Expected shared-lib@2.1.0 in ${productsOrdered}`);
  assert.ok(productsOrdered.includes('payments@2.0.0'));
  assert.ok(productsOrdered.includes('analytics@2.0.0'));
  assert.ok(
    productsOrdered.indexOf('shared-lib@2.1.0') < productsOrdered.indexOf('payments@2.0.0') &&
    productsOrdered.indexOf('shared-lib@2.1.0') < productsOrdered.indexOf('analytics@2.0.0'),
    'shared-lib must upgrade BEFORE dependent entities',
  );
  assert.equal(planRes.body.gates.allowed, true);
  assert.equal(planRes.body.entities.length, 2);
  const payPlanEnt = planRes.body.entities.find(e => e.entityId === 'pay-svc');
  assert.ok(payPlanEnt.effectiveConfigDigest);
  assert.equal(payPlanEnt.secretDigests.STRIPE_KEY, sha('sk_live_secret_12345'));
  assert.ok(!planRes.rawText.includes('sk_live_secret_12345'), 'reconcile-plan MUST NOT leak secret plaintext');

  // 2. Conflicting entity targets (payments@2.0.0 needs shared-lib ^2.0.0 vs analytics@3.0.0 needs shared-lib ^1.0.0) -> 409 reconcile_conflict!
  const conflictRes = await apiFetch(baseUrl, token, '/api/v1/installations/inst-prod/reconcile-plan', {
    method: 'POST',
    body: JSON.stringify({
      targets: [
        { product: 'payments', digest: dPay2 },
        { product: 'analytics', digest: dAnaConflict },
      ],
    }),
  });
  assert.equal(conflictRes.status, 409);
  assert.equal(conflictRes.body.code, 'reconcile_conflict');

  // 3. product:payments freeze blocks payments checkGate & joint plan gate, while ALLOWING analytics checkGate!
  const payFreeze = await apiFetch(baseUrl, token, '/api/v1/freezes', {
    method: 'POST',
    body: JSON.stringify({ scope: 'product:payments', reason: 'freeze_payments_only' }),
  });
  assert.equal(payFreeze.status, 201);
  assert.throws(
    () => hub.registry.checkGate('inst-prod', { archiveDigest: dPay2, entityProduct: 'payments', now }),
    /product:payments freeze/i,
  );
  assert.equal(
    hub.registry.checkGate('inst-prod', { archiveDigest: dAna2, entityProduct: 'analytics', now }).allowed,
    true,
    'product:payments freeze MUST NOT block unrelated product analytics',
  );
  const planFrozen = await apiFetch(baseUrl, token, '/api/v1/installations/inst-prod/reconcile-plan', {
    method: 'POST',
    body: '{}',
  });
  assert.equal(planFrozen.status, 200);
  assert.equal(planFrozen.body.gates.allowed, false);
  assert.match(planFrozen.body.gates.reasons[0], /product:payments freeze/i);
  await apiFetch(baseUrl, token, `/api/v1/freezes/${payFreeze.body.id}`, { method: 'DELETE' });

  // 4. channel:release freeze blocks release-channel inst-prod while ALLOWING dev-channel inst-dev!
  const chanFreeze = await apiFetch(baseUrl, token, '/api/v1/freezes', {
    method: 'POST',
    body: JSON.stringify({ scope: 'channel:release', reason: 'freeze_release_channel' }),
  });
  assert.equal(chanFreeze.status, 201);
  assert.throws(
    () => hub.registry.checkGate('inst-prod', { archiveDigest: dAna2, entityProduct: 'analytics', channel: 'release', now }),
    /channel:release freeze/i,
  );
  assert.equal(
    hub.registry.checkGate('inst-dev', { archiveDigest: dPay2, now }).allowed,
    true,
    'channel:release freeze MUST NOT block dev-channel installation',
  );
});

// =============================================================================
// Deliverable 4: SQLite-to-PG Migration & Live PostgreSQL 17 Parity
// =============================================================================
test('W2.4: SQLite-to-PG migration script copies Wave 2 tables & columns (mock PG + live PG17 parity)', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v13-pg-'));
  const sqlitePath = join(dir, 'source.sqlite');
  const vaultKek = randomBytes(32).toString('hex');
  const now = new Date('2026-12-20T12:00:00Z');
  const edKey = makeEd25519KeyPair();
  const xKey = makeX25519KeyPair();
  const d1 = sha('pg-v1');
  const d2 = sha('pg-v2');

  const reg = new FleetRegistry(sqlitePath, { vaultKek, nowFn: () => now });
  t.after(() => {
    reg.close();
    rmSync(dir, { recursive: true, force: true });
  });

  reg.registerRelease({ archiveDigest: d1, solution: 'billing', solutionVersion: '1.0.0', channel: 'release' });
  reg.registerRelease({ archiveDigest: d2, solution: 'billing', solutionVersion: '2.0.0', channel: 'release' });
  reg.registerInstallation({
    installationId: 'inst-mig',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'billing',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: d1,
    publicKeyPem: edKey.pub,
    encryptionPublicKeyPem: xKey.pub,
  });
  reg.upsertEntity('inst-mig', { entityId: 'svc-1', product: 'billing', desiredDigest: d1, configOverrides: { mode: 'strict' } });
  reg.putSecret('inst-mig', 'svc-1', { name: 'JWT_SIGNING_KEY', value: 'mig-secret-value-42' });
  reg.upsertEntity('inst-mig', {
    entityId: 'svc-1',
    product: 'billing',
    desiredDigest: d1,
    configOverrides: { mode: 'strict' },
    secretRefs: [{ name: 'JWT_SIGNING_KEY', version: 1 }],
  });
  reg.ingestReport(signSpokeReport({
    installationId: 'inst-mig',
    reportedAt: now.toISOString(),
    actual: { solution: 'billing', solutionVersion: '1.0.0', archiveDigest: d1 },
    health: {
      status: 'healthy',
      lastVerifiedAt: now.toISOString(),
      metrics: { errorRate: 0.002, latencyP95Ms: 70, latencyP99Ms: 110 },
    },
  }, edKey.priv));
  reg.createWave({
    solution: 'billing',
    archiveDigest: d2,
    batchSizes: [1],
    soakSeconds: 30,
    sloPolicy: { maxErrorRate: 0.05, maxLatencyP95Ms: 200, minSampleCount: 1 },
    now,
  });

  // Mock PG migration check (always runs even without PG server)
  const insertedTables = new Map();
  const mockPg = {
    schema: 'apollo_mig_mock',
    async initialize() {},
    async _withTx(fn) {
      return fn({
        async query(sql, params = []) {
          const m = /INSERT INTO "apollo_mig_mock"\.([a-z_]+)/.exec(sql);
          if (m) {
            insertedTables.set(m[1], (insertedTables.get(m[1]) ?? 0) + 1);
            if (m[1] === 'fleet_secret_versions') {
              assert.ok(!JSON.stringify(params).includes('mig-secret-value-42'), 'Migrated secret row MUST remain encrypted');
            }
          }
          return { rows: [], rowCount: 1 };
        },
      });
    },
    async verifyAuditChain() {
      return { valid: true, checked: 5, headHash: 'ok' };
    },
    async close() {},
  };
  const migMock = await migrateSqliteToPostgres({ sqlitePath, databaseUrl: 'postgres://unused/unused', pgRegistry: mockPg });
  assert.equal(migMock.migrated, true);
  assert.equal(insertedTables.get('fleet_secrets'), 1);
  assert.equal(insertedTables.get('fleet_secret_versions'), 1);
  assert.equal(insertedTables.get('fleet_digest_metrics'), 1);
  assert.equal(insertedTables.get('fleet_waves'), 1);

  // Full Live PostgreSQL 17 Parity (runs whenever APOLLO_TEST_DATABASE_URL is configured)
  const dbUrl = process.env.APOLLO_TEST_DATABASE_URL;
  if (!dbUrl) return;

  const schema = `apollo_v13_${randomBytes(4).toString('hex')}`;
  const pgMig = await migrateSqliteToPostgres({ sqlitePath, databaseUrl: dbUrl, schema });
  assert.equal(pgMig.migrated, true);
  assert.equal(pgMig.auditChain.valid, true);
  assert.equal(pgMig.counts.fleet_secrets, 1);
  assert.equal(pgMig.counts.fleet_secret_versions, 1);
  assert.equal(pgMig.counts.fleet_digest_metrics, 1);

  const pgHub = createApolloHubServer({
    databaseUrl: dbUrl,
    pgSchema: schema,
    operatorToken: 'tok-pg-v13-12345678',
    vaultKek,
    nowFn: () => now,
  });
  const { port: pgPort } = await pgHub.start(0, '127.0.0.1');
  const pgBase = `http://127.0.0.1:${pgPort}`;
  t.after(async () => {
    try {
      await pgHub.registry.pool?.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
    } catch {}
    await pgHub.close();
  });

  // Verify migrated secret resolves & decrypts over live PG17 Hub with X25519 envelope
  // (including omitted optional version in secretRefs!).
  const resolveBody = JSON.stringify({ entityId: 'svc-1', secretRefs: [{ name: 'JWT_SIGNING_KEY' }] });
  const pgResolve = await apiFetch(pgBase, null, '/spoke/v1/secrets/resolve', {
    method: 'POST',
    body: resolveBody,
    headers: signSpokeBodyHeaders('inst-mig', resolveBody, edKey.priv, now.toISOString()),
  });
  assert.equal(pgResolve.status, 200);
  const pgUnsealed = unsealSecretEnvelope({
    envelope: pgResolve.body.envelope,
    privateKeyPem: xKey.priv,
    expectedInstallationId: 'inst-mig',
    expectedEntityId: 'svc-1',
    expectedSecretDigests: pgResolve.body.secretDigests,
  });
  assert.equal(pgUnsealed.secrets[0].value, 'mig-secret-value-42');

  // Verify live PG17 SLO breach + auto-halt + auto-recall
  const pgWaves = await pgHub.registry.listWaves();
  assert.equal(pgWaves.length, 1);
  const pgWaveId = pgWaves[0].id;
  await pgHub.registry.tickWave(pgWaveId, { now });
  await pgHub.registry.ingestReport(signSpokeReport({
    installationId: 'inst-mig',
    reportedAt: new Date(now.getTime() + 5000).toISOString(),
    actual: { solution: 'billing', solutionVersion: '2.0.0', archiveDigest: d2 },
    health: {
      status: 'healthy',
      lastVerifiedAt: new Date(now.getTime() + 5000).toISOString(),
      metrics: { errorRate: 0.20, latencyP95Ms: 500 },
    },
  }, edKey.priv));
  const pgHalted = await pgHub.registry.tickWave(pgWaveId, { now: new Date(now.getTime() + 6000) });
  assert.equal(pgHalted.state, 'halted');
  assert.match(pgHalted.haltReason, /slo_breach/);
  assert.equal((await pgHub.registry.getRelease(d2)).recalled, true);

  // Verify live PG17 product/channel freeze + reconcile-plan + audit chain
  const pgFreeze = await pgHub.registry.createFreeze({ scope: 'product:billing', reason: 'pg_prod_freeze' });
  assert.equal(pgFreeze.scope, 'product:billing');
  const pgPlan = await apiFetch(pgBase, 'tok-pg-v13-12345678', '/api/v1/installations/inst-mig/reconcile-plan', {
    method: 'POST',
    body: '{}',
  });
  assert.equal(pgPlan.status, 200);
  assert.equal(pgPlan.body.gates.allowed, false);
  const pgAudit = await pgHub.registry.verifyAuditChain({ full: true });
  assert.equal(pgAudit.valid, true);
});

// =============================================================================
// Verifier Regressions (#134): (1) omitted secretRef version, (2) HTTP gate/clock
// spoof & invalid now 400, (3) 0-check SLO insufficient_data + tick prometheusMetrics
// validation, (4) secret name colon rejection + digest-only convergence (no infinite
// apply_config loop), (5) reconnect self-heal for offline_secret_drift_requires_hub
// =============================================================================
test('W2.5: Verifier #134 regressions (secretRef version omission, HTTP gate/clock hardening, 0-check SLO, secret regex & convergence, offline secret drift heal)', async t => {
  // (3a) evaluateCanarySlo MUST return insufficient_data when 0 checks evaluated
  const zeroCheckUnrelated = evaluateCanarySlo({
    policy: { maxErrorRate: 0.05, minSampleCount: 1 },
    canarySamples: [{ cpuPct: 15 }],
    baselineSamples: [],
  });
  assert.equal(zeroCheckUnrelated.verdict, 'insufficient_data');
  assert.equal(zeroCheckUnrelated.passed, false);
  assert.equal(zeroCheckUnrelated.checks.length, 0);

  const zeroCheckNoBaseline = evaluateCanarySlo({
    policy: { maxLatencyP95Ratio: 1.5, minSampleCount: 1 },
    canarySamples: [{ latencyP95Ms: 120 }],
    baselineSamples: [],
  });
  assert.equal(zeroCheckNoBaseline.verdict, 'insufficient_data');
  assert.equal(zeroCheckNoBaseline.passed, false);

  const dir = mkdtempSync(join(tmpdir(), 'apollo-v13-reg134-'));
  const vaultKek = randomBytes(32).toString('hex');
  const token = 'tok-reg134-12345678';
  let fakeNowMs = Date.parse('2026-12-20T12:00:00Z');
  const hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    operatorToken: token,
    vaultKek,
    nowFn: () => new Date(fakeNowMs),
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const ed = makeEd25519KeyPair();
  const x = makeX25519KeyPair();
  const d1 = sha('reg134-v1');
  const d2 = sha('reg134-v2');
  hub.registry.registerRelease({ archiveDigest: d1, solution: 'edge', solutionVersion: '1.0.0', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: d2, solution: 'edge', solutionVersion: '2.0.0', channel: 'release' });
  hub.registry.registerInstallation({
    installationId: 'inst-reg',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'edge',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: d1,
    publicKeyPem: ed.pub,
    encryptionPublicKeyPem: x.pub,
  });
  const ent0 = hub.registry.upsertEntity('inst-reg', {
    entityId: 'edge-svc',
    product: 'edge',
    desiredDigest: d1,
    configOverrides: { mode: 'fast' },
  });

  // (4a) Secret names containing ':' MUST be rejected (aligned with Node & Rust Spokes)
  const badColonSecret = await apiFetch(baseUrl, token, '/api/v1/installations/inst-reg/entities/edge-svc/secrets', {
    method: 'POST',
    body: JSON.stringify({ name: 'db:password', value: 'val' }),
  });
  assert.equal(badColonSecret.status, 400);

  const secVal = 'reg134-secret-token-value';
  hub.registry.putSecret('inst-reg', 'edge-svc', { name: 'EDGE_TOKEN', value: secVal });
  const ent1 = hub.registry.upsertEntity('inst-reg', {
    entityId: 'edge-svc',
    product: 'edge',
    desiredDigest: d1,
    configOverrides: { mode: 'fast' },
    secretRefs: [{ name: 'EDGE_TOKEN', version: 1 }],
  });

  // (1) POST /spoke/v1/secrets/resolve with omitted optional version in secretRefs MUST succeed (200)
  // while wrong explicit version MUST still return 403 secret_forbidden!
  const omitVerBody = JSON.stringify({ entityId: 'edge-svc', secretRefs: [{ name: 'EDGE_TOKEN' }] });
  const omitVerRes = await apiFetch(baseUrl, null, '/spoke/v1/secrets/resolve', {
    method: 'POST',
    body: omitVerBody,
    headers: signSpokeBodyHeaders('inst-reg', omitVerBody, ed.priv, new Date(fakeNowMs).toISOString()),
  });
  assert.equal(omitVerRes.status, 200);
  const unsealed = unsealSecretEnvelope({
    envelope: omitVerRes.body.envelope,
    privateKeyPem: x.priv,
    expectedInstallationId: 'inst-reg',
    expectedEntityId: 'edge-svc',
    expectedSecretDigests: omitVerRes.body.secretDigests,
  });
  assert.equal(unsealed.secrets[0].value, secVal);

  const wrongVerBody = JSON.stringify({ entityId: 'edge-svc', secretRefs: [{ name: 'EDGE_TOKEN', version: 99 }] });
  const wrongVerRes = await apiFetch(baseUrl, null, '/spoke/v1/secrets/resolve', {
    method: 'POST',
    body: wrongVerBody,
    headers: signSpokeBodyHeaders('inst-reg', wrongVerBody, ed.priv, new Date(fakeNowMs).toISOString()),
  });
  assert.equal(wrongVerRes.status, 403);
  assert.equal(wrongVerRes.body.code, 'secret_forbidden');

  // (2) PUT .../entities/:entityId/config MUST ignore enforceGates:false & spoofed body.now,
  // and POST .../reconcile-plan MUST reject invalid body.now with HTTP 400!
  await apiFetch(baseUrl, token, '/api/v1/installations/inst-reg/suppression-windows', {
    method: 'PUT',
    body: JSON.stringify({ windows: [{ startsAt: '2026-12-20T11:00:00Z', endsAt: '2026-12-20T13:00:00Z', reason: 'no_changes' }] }),
  });
  const bypassAttempt = await apiFetch(baseUrl, token, '/api/v1/installations/inst-reg/entities/edge-svc/config', {
    method: 'PUT',
    body: JSON.stringify({
      configOverrides: { mode: 'bypassed' },
      enforceGates: false,
      now: '2020-01-01T00:00:00Z',
    }),
  });
  assert.equal(bypassAttempt.status, 400);
  assert.match(bypassAttempt.body.error, /suppression window/i);

  const badPlanNow = await apiFetch(baseUrl, token, '/api/v1/installations/inst-reg/reconcile-plan', {
    method: 'POST',
    body: JSON.stringify({ now: 'not-a-valid-date' }),
  });
  assert.equal(badPlanNow.status, 400);

  // Clear suppression window for heartbeat convergence & self-heal checks
  await apiFetch(baseUrl, token, '/api/v1/installations/inst-reg/suppression-windows', {
    method: 'PUT',
    body: JSON.stringify({ windows: null }),
  });

  // (3b) POST /api/v1/waves/:id/tick MUST validate caller-supplied prometheusMetrics (400 on invalid)
  const waveRes = await apiFetch(baseUrl, token, '/api/v1/waves', {
    method: 'POST',
    body: JSON.stringify({
      solution: 'edge',
      archiveDigest: d2,
      batchSizes: [1],
      soakSeconds: 10,
      sloPolicy: { maxErrorRate: 0.05, minSampleCount: 1 },
    }),
  });
  assert.equal(waveRes.status, 201);
  const badPromTick = await apiFetch(baseUrl, token, `/api/v1/waves/${waveRes.body.id}/tick`, {
    method: 'POST',
    body: JSON.stringify({ prometheusMetrics: { errorRate: 5.0 } }),
  });
  assert.equal(badPromTick.status, 400);
  await apiFetch(baseUrl, token, `/api/v1/waves/${waveRes.body.id}/halt`, {
    method: 'POST',
    body: JSON.stringify({ reason: 'cleanup_after_bad_prom_check' }),
  });

  // (4b) Heartbeat with matching configDigest + secretDigests (OMITTING effectiveConfigDigest) MUST converge to noop!
  const hbLegacyConverged = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-reg',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: {
        solution: 'edge',
        solutionVersion: '1.0.0',
        archiveDigest: d1,
        entities: {
          'edge-svc': {
            archiveDigest: d1,
            configDigest: ent1.configDigest,
            secretDigests: { EDGE_TOKEN: sha(secVal) },
          },
        },
      },
      health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
    }, ed.priv)),
  });
  assert.equal(hbLegacyConverged.status, 200);
  assert.equal(hbLegacyConverged.body.directive.action, 'noop');
  assert.equal(hbLegacyConverged.body.directive.reason, 'in_sync');

  // (5) Reconnect self-heal: Spoke reports healthStatus='degraded' + blockedReason='offline_secret_drift_requires_hub'
  // (even with cached effectiveConfigDigest still matching!) -> Hub MUST emit apply_config so Spoke re-fetches missing secrets!
  fakeNowMs += 2000;
  const hbOfflineDrift = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-reg',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: {
        solution: 'edge',
        solutionVersion: '1.0.0',
        archiveDigest: d1,
        entities: {
          'edge-svc': {
            archiveDigest: d1,
            configDigest: ent1.configDigest,
            secretDigests: { EDGE_TOKEN: sha(secVal) },
            effectiveConfigDigest: ent1.effectiveConfigDigest,
            status: 'secret_drift',
          },
        },
      },
      health: { status: 'degraded', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
      blockedReason: 'offline_secret_drift_requires_hub',
    }, ed.priv)),
  });
  assert.equal(hbOfflineDrift.status, 200);
  assert.equal(hbOfflineDrift.body.directive.action, 'apply_config');
  assert.equal(hbOfflineDrift.body.directive.entityId, 'edge-svc');
  assert.equal(hbOfflineDrift.body.directive.secretsResolvePath, '/spoke/v1/secrets/resolve');
  assert.ok(ent0);
});

// =============================================================================
// Verifier Regressions (#144): finalizeSpokeDirective scoping
// (a) noop (in_sync) MUST NOT hoist top-level configOverrides/secretRefs/effectiveConfigDigest
//     while preserving directive.entities
// (b) root apply when entityId !== product MUST include entityId: matchedEntity.entityId
//     and scope directive.entities to [matchedEntity]
// (c) blocked directives MUST NOT leak unapproved entity configs in directive.entities
// =============================================================================
test('W2.6: Verifier #144 directive scoping (clean noop, root apply entityId hoisting, blocked non-leakage)', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v13-reg144-'));
  const artifactDir = join(dir, 'artifacts');
  const vaultKek = randomBytes(32).toString('hex');
  const token = 'tok-reg144-12345678';
  let fakeNowMs = Date.parse('2026-12-20T12:00:00Z');
  const hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    artifactDir,
    operatorToken: token,
    vaultKek,
    nowFn: () => new Date(fakeNowMs),
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const stage = async (label) => {
    const buf = Buffer.from(`reg144-${label}`);
    const d = sha(buf);
    await fetch(`${baseUrl}/api/v1/artifacts/${d}`, { method: 'PUT', headers: { authorization: `Bearer ${token}` }, body: buf });
    return d;
  };

  const ed = makeEd25519KeyPair();
  const x = makeX25519KeyPair();
  const d1 = await stage('erp-1.0.0');
  const d2 = await stage('erp-2.0.0');
  const dSidecar = await stage('sidecar-1.0.0');
  hub.registry.registerRelease({ archiveDigest: d1, solution: 'erp-suite', solutionVersion: '1.0.0', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: d2, solution: 'erp-suite', solutionVersion: '2.0.0', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: dSidecar, solution: 'sidecar', solutionVersion: '1.0.0', kind: 'bundle', channel: 'release' });

  hub.registry.registerInstallation({
    installationId: 'inst-144',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'erp-suite',
    desiredSolutionVersion: '2.0.0',
    desiredArchiveDigest: d2,
    publicKeyPem: ed.pub,
    encryptionPublicKeyPem: x.pub,
  });

  // Entity whose entityId ('acme-app') !== product ('erp-suite') + a second untargeted entity ('sidecar-svc')
  hub.registry.upsertEntity('inst-144', {
    entityId: 'acme-app',
    product: 'erp-suite',
    desiredDigest: d2,
    configOverrides: { region: 'us-east' },
  });
  hub.registry.putSecret('inst-144', 'acme-app', { name: 'ERP_API_KEY', value: 'erp-secret-v1' });
  const appEnt = hub.registry.upsertEntity('inst-144', {
    entityId: 'acme-app',
    product: 'erp-suite',
    desiredDigest: d2,
    configOverrides: { region: 'us-east' },
    secretRefs: [{ name: 'ERP_API_KEY', version: 1 }],
  });
  const sidecarEnt = hub.registry.upsertEntity('inst-144', {
    entityId: 'sidecar-svc',
    product: 'sidecar',
    kind: 'bundle',
    desiredDigest: dSidecar,
    configOverrides: { secretFlag: 'unapproved-yet' },
  });

  // (b) Root `apply` (d1 -> d2) when entityId ('acme-app') !== product ('erp-suite'):
  // MUST include entityId: 'acme-app', top-level config/secret fields, secretsResolvePath,
  // AND scope directive.entities strictly to [acme-app] (NOT sidecar-svc)!
  const hbRootApply = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-144',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: { solution: 'erp-suite', solutionVersion: '1.0.0', archiveDigest: d1 },
      health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
    }, ed.priv)),
  });
  assert.equal(hbRootApply.status, 200);
  const applyDir = hbRootApply.body.directive;
  assert.equal(applyDir.action, 'apply');
  assert.equal(applyDir.entityId, 'acme-app', 'Root apply MUST attach matchedEntity.entityId when entityId !== product');
  assert.deepEqual(applyDir.configOverrides, { region: 'us-east' });
  assert.equal(applyDir.effectiveConfigDigest, appEnt.effectiveConfigDigest);
  assert.equal(applyDir.secretsResolvePath, '/spoke/v1/secrets/resolve');
  assert.deepEqual(applyDir.entities.map(e => e.entityId), ['acme-app'], 'Root apply must scope entities to matched entity only');

  // (a) Converged `noop` (`in_sync`):
  // MUST NOT hoist top-level configOverrides/configDigest/secretRefs/secretDigests/effectiveConfigDigest/secretsResolvePath,
  // while preserving directive.entities containing all converged entities!
  fakeNowMs += 2000;
  const hbNoop = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-144',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: {
        solution: 'erp-suite',
        solutionVersion: '2.0.0',
        archiveDigest: d2,
        entities: {
          'acme-app': {
            archiveDigest: d2,
            configDigest: appEnt.configDigest,
            secretDigests: appEnt.secretDigests,
            effectiveConfigDigest: appEnt.effectiveConfigDigest,
          },
          'sidecar-svc': {
            archiveDigest: dSidecar,
            configDigest: sidecarEnt.configDigest,
            effectiveConfigDigest: sidecarEnt.effectiveConfigDigest,
          },
        },
      },
      health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
    }, ed.priv)),
  });
  assert.equal(hbNoop.status, 200);
  const noopDir = hbNoop.body.directive;
  assert.equal(noopDir.action, 'noop');
  assert.equal(noopDir.reason, 'in_sync');
  assert.equal(noopDir.configOverrides, undefined, 'noop MUST NOT hoist top-level configOverrides');
  assert.equal(noopDir.configDigest, undefined, 'noop MUST NOT hoist top-level configDigest');
  assert.equal(noopDir.secretRefs, undefined, 'noop MUST NOT hoist top-level secretRefs');
  assert.equal(noopDir.secretDigests, undefined, 'noop MUST NOT hoist top-level secretDigests');
  assert.equal(noopDir.effectiveConfigDigest, undefined, 'noop MUST NOT hoist top-level effectiveConfigDigest');
  assert.equal(noopDir.secretsResolvePath, undefined, 'noop MUST NOT emit secretsResolvePath');
  assert.deepEqual(noopDir.entities.map(e => e.entityId).sort(), ['acme-app', 'sidecar-svc']);

  // (c) `blocked` directive under active freeze:
  // MUST NOT leak unapproved entity configs/secrets in directive.entities OR top-level configOverrides!
  hub.registry.createFreeze({ scope: 'product:sidecar', reason: 'freeze_sidecar' });
  hub.registry.upsertEntity('inst-144', {
    entityId: 'sidecar-svc',
    product: 'sidecar',
    kind: 'bundle',
    desiredDigest: dSidecar,
    configOverrides: { secretFlag: 'blocked-new-config' },
  });
  fakeNowMs += 2000;
  const hbBlocked = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-144',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: {
        solution: 'erp-suite',
        solutionVersion: '2.0.0',
        archiveDigest: d2,
        entities: {
          'acme-app': {
            archiveDigest: d2,
            configDigest: appEnt.configDigest,
            secretDigests: appEnt.secretDigests,
            effectiveConfigDigest: appEnt.effectiveConfigDigest,
          },
          'sidecar-svc': {
            archiveDigest: dSidecar,
            configDigest: sidecarEnt.configDigest,
            effectiveConfigDigest: sidecarEnt.effectiveConfigDigest,
          },
        },
      },
      health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
    }, ed.priv)),
  });
  assert.equal(hbBlocked.status, 200);
  const blockedDir = hbBlocked.body.directive;
  assert.equal(blockedDir.action, 'blocked');
  assert.equal(blockedDir.entities, undefined, 'blocked directive MUST omit entities so unapproved configs never leak');
  assert.equal(blockedDir.configOverrides, undefined, 'blocked directive MUST NOT hoist configOverrides');
  assert.equal(blockedDir.secretRefs, undefined, 'blocked directive MUST NOT hoist secretRefs');
  assert.ok(!JSON.stringify(blockedDir).includes('blocked-new-config'), 'blocked directive MUST NOT leak blocked configOverrides');
});
