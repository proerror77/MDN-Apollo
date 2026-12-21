import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import {
  createCipheriv,
  createHash,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  verify as cryptoVerify,
} from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { generateRecipientKeyPair } from '../bundle-crypto.mjs';
import {
  buildFleetReport,
  canonicalJson,
  validateFleetReport,
  validateHealthMetrics,
  verifyFleetReportSignature,
} from '../fleet-report.mjs';
import {
  computeConfigDigest,
  computeEffectiveConfigDigest,
  decryptSecretEnvelope,
  deriveX25519PublicKeyPem,
  loadSpokeRuntimeConfig,
  parsePrometheusMetrics,
  reconcileOnce,
} from '../spoke.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = dirname(__dirname);
const rustSpokeBin = join(repoRoot, 'spoke-rs/target/debug/apollo-spoke');

const sha256Hex = (data) => createHash('sha256').update(data).digest('hex');

function makeEd25519() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    pub: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    priv: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

function listenServer(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function closeServer(server) {
  if (!server) return Promise.resolve();
  return new Promise((resolve) => server.close(() => resolve()));
}

function readRequestBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function verifySpokeBodySignature(req, rawBody, spokePubPem, expectedInstallationId) {
  const inst = req.headers['x-apollo-installation'];
  const ts = req.headers['x-apollo-timestamp'];
  const sig = req.headers['x-apollo-signature'];
  if (!inst || !ts || !sig) return false;
  if (expectedInstallationId && inst !== expectedInstallationId) return false;
  const bodySha = sha256Hex(Buffer.from(rawBody, 'utf8'));
  const payload = Buffer.from(`${inst}\n${ts}\n${bodySha}`, 'utf8');
  return cryptoVerify(null, payload, createPublicKey(spokePubPem), Buffer.from(String(sig), 'base64'));
}

/**
 * Seals a secret envelope matching the locked Wave 2 #108/#117 contract
 * (`mdn-apollo-secret-envelope-v1`) for both X25519 and KEK recipients.
 */
function sealSecretEnvelope({
  installationId,
  entityId,
  secrets,
  recipientId = 'spoke-x25519-1',
  recipientPublicKeyPem = null,
  kek = null,
}) {
  const normalizedSecrets = secrets.map(s => ({
    name: s.name,
    version: s.version ?? 1,
    digest: sha256Hex(Buffer.from(s.value, 'utf8')),
    value: s.value,
    ...(s.envVar ? { envVar: s.envVar } : {}),
    ...(s.mountPath ? { mountPath: s.mountPath } : {}),
  }));
  const plaintextObj = {
    format: 'mdn-apollo-secrets-plaintext-v1',
    installationId,
    entityId,
    secrets: normalizedSecrets,
  };
  const plaintextBuf = Buffer.from(JSON.stringify(plaintextObj), 'utf8');
  const plaintextSha256 = sha256Hex(plaintextBuf);

  const dek = randomBytes(32);
  const cipherIv = randomBytes(12);
  const cipherAad = Buffer.from(
    canonicalJson({
      format: 'mdn-apollo-secret-envelope-v1',
      installationId,
      entityId,
      plaintextSha256,
    }),
    'utf8',
  );
  const cipher = createCipheriv('aes-256-gcm', dek, cipherIv, { authTagLength: 16 });
  cipher.setAAD(cipherAad);
  const ciphertext = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const cipherAuthTag = cipher.getAuthTag();

  const salt = randomBytes(32);
  const wrapIv = randomBytes(12);
  let recipient;

  if (recipientPublicKeyPem) {
    const recPub = createPublicKey(recipientPublicKeyPem);
    const recPubFp = sha256Hex(recPub.export({ type: 'spki', format: 'der' }));
    const { publicKey: ephPub, privateKey: ephPriv } = generateKeyPairSync('x25519');
    const ephPubPem = ephPub.export({ type: 'spki', format: 'pem' }).toString();
    const ephPubFp = sha256Hex(ephPub.export({ type: 'spki', format: 'der' }));
    const wrapInfo = Buffer.from(
      canonicalJson({
        purpose: 'mdn-apollo-secret-dek-wrap-v1',
        recipientId,
        algorithm: 'x25519-hkdf-sha256-aes-256-gcm',
        ephemeralPublicKeyFingerprint: ephPubFp,
        recipientPublicKeyFingerprint: recPubFp,
        installationId,
        entityId,
      }),
      'utf8',
    );
    const shared = diffieHellman({ privateKey: ephPriv, publicKey: recPub });
    const wrapKey = Buffer.from(hkdfSync('sha256', shared, salt, wrapInfo, 32));
    const wrapCipher = createCipheriv('aes-256-gcm', wrapKey, wrapIv, { authTagLength: 16 });
    wrapCipher.setAAD(wrapInfo);
    const wrappedDek = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
    const wrapAuthTag = wrapCipher.getAuthTag();
    recipient = {
      recipientId,
      algorithm: 'x25519-hkdf-sha256-aes-256-gcm',
      ephemeralPublicKeyPem: ephPubPem,
      recipientPublicKeyFingerprint: recPubFp,
      salt: salt.toString('base64'),
      iv: wrapIv.toString('base64'),
      wrappedDek: wrappedDek.toString('base64'),
      authTag: wrapAuthTag.toString('base64'),
    };
  } else if (kek) {
    const kekBuf = Buffer.isBuffer(kek) ? kek : Buffer.from(kek, 'hex');
    const wrapInfo = Buffer.from(
      canonicalJson({
        purpose: 'mdn-apollo-secret-dek-wrap-v1',
        recipientId,
        algorithm: 'aes-256-gcm-kek',
        installationId,
        entityId,
      }),
      'utf8',
    );
    const wrapKey = Buffer.from(hkdfSync('sha256', kekBuf, salt, wrapInfo, 32));
    const wrapCipher = createCipheriv('aes-256-gcm', wrapKey, wrapIv, { authTagLength: 16 });
    wrapCipher.setAAD(wrapInfo);
    const wrappedDek = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
    const wrapAuthTag = wrapCipher.getAuthTag();
    recipient = {
      recipientId,
      algorithm: 'aes-256-gcm-kek',
      salt: salt.toString('base64'),
      iv: wrapIv.toString('base64'),
      wrappedDek: wrappedDek.toString('base64'),
      authTag: wrapAuthTag.toString('base64'),
    };
  } else {
    throw new Error('sealSecretEnvelope requires recipientPublicKeyPem or kek');
  }

  const secretDigests = Object.fromEntries(normalizedSecrets.map(s => [s.name, s.digest]));
  return {
    secretDigests,
    envelope: {
      format: 'mdn-apollo-secret-envelope-v1',
      installationId,
      entityId,
      createdAt: new Date().toISOString(),
      plaintextSha256,
      cipher: {
        algorithm: 'aes-256-gcm',
        iv: cipherIv.toString('base64'),
        authTag: cipherAuthTag.toString('base64'),
        ciphertext: ciphertext.toString('base64'),
      },
      recipient,
    },
  };
}

function createBaseReceipt(filePath, { solution = 'acme-app', version = '1.0.0', digest = sha256Hex('v1') } = {}) {
  writeFileSync(filePath, JSON.stringify({
    solution,
    solutionVersion: version,
    digest,
    health: { status: 'healthy', lastVerifiedAt: new Date().toISOString(), checks: {} },
    blockedReason: null,
  }, null, 2), { mode: 0o600 });
}

// =============================================================================
// 1. fleet-report.mjs validation & Ed25519 signature roundtrip for Wave 2 fields
// =============================================================================
test('v1.3 (1): fleet-report validates & signs health.metrics and actual.{configDigest, secretDigests, entities}', () => {
  const spokeKeys = makeEd25519();
  const cfgDigest = computeConfigDigest({ logLevel: 'info', retries: 3 });
  const secDigest = sha256Hex('super-secret-value');
  const effDigest = computeEffectiveConfigDigest({ logLevel: 'info', retries: 3 }, { db_pass: secDigest });

  const report = buildFleetReport({
    installationId: 'inst-slo-1',
    customer: 'acme',
    stage: 'production',
    solution: 'acme-app',
    solutionVersion: '1.2.3',
    archiveDigest: sha256Hex('archive-1.2.3'),
    configDigest: cfgDigest,
    secretDigests: { db_pass: secDigest },
    entities: {
      'acme-app': {
        product: 'acme-app',
        archiveDigest: sha256Hex('archive-1.2.3'),
        configDigest: cfgDigest,
        effectiveConfigDigest: effDigest,
        secretDigests: { db_pass: secDigest },
        status: 'converged',
      },
    },
    healthStatus: 'healthy',
    metrics: {
      errorRate: 0.005,
      latencyP95Ms: 42.5,
      latencyP99Ms: 99.1,
      throughputRps: 250,
      memoryMb: 512,
      cpuPct: 33.2,
      custom: { queue_depth: 4 },
    },
    privateKeyPem: spokeKeys.priv,
    keyId: 'k1',
  });

  assert.equal(verifyFleetReportSignature(report, spokeKeys.pub), true);
  assert.equal(report.health.metrics.errorRate, 0.005);
  assert.equal(report.health.metrics.custom.queue_depth, 4);
  assert.equal(report.actual.configDigest, cfgDigest);
  assert.equal(report.actual.secretDigests.db_pass, secDigest);
  assert.equal(report.actual.entities['acme-app'].effectiveConfigDigest, effDigest);

  // Tampering any metric invalidates Ed25519 signature
  const tampered = JSON.parse(JSON.stringify(report));
  tampered.health.metrics.errorRate = 0.99;
  assert.equal(verifyFleetReportSignature(tampered, spokeKeys.pub), false);

  // Negative schema checks
  assert.throws(() => validateHealthMetrics({ errorRate: 1.5 }), /between 0 and 1/);
  assert.throws(() => validateHealthMetrics({ errorRate: -0.1 }), /between 0 and 1/);
  assert.throws(() => validateHealthMetrics({ latencyP95Ms: -5 }), /non-negative/);
  assert.throws(() => validateHealthMetrics({ bogusKey: 1 }), /Invalid health\.metrics field/);
  const tooManyCustom = Object.fromEntries(Array.from({ length: 33 }, (_, i) => [`m_${i}`, i]));
  assert.throws(() => validateHealthMetrics({ custom: tooManyCustom }), /maximum 32/);

  const badReport = JSON.parse(JSON.stringify(report));
  badReport.actual.configDigest = 'not-a-sha256';
  assert.throws(() => validateFleetReport(badReport), /Invalid actual\.configDigest/);

  const badSecretReport = JSON.parse(JSON.stringify(report));
  badSecretReport.actual.secretDigests = { db_pass: 'short' };
  assert.throws(() => validateFleetReport(badSecretReport), /Invalid actual\.secretDigests/);

  // Prometheus text exposition parser unit test
  const promParsed = parsePrometheusMetrics(`
# HELP http_requests_total Total requests
# TYPE http_requests_total counter
http_requests_total{status="200"} 950
http_requests_total{status="500"} 50
http_request_duration_seconds{quantile="0.95"} 0.045
http_request_duration_seconds{quantile="0.99"} 0.120
http_requests_per_second 88.5
process_resident_memory_bytes 134217728
process_cpu_percent 18.2
apollo_custom_pending_jobs 9
`);
  assert.equal(promParsed.errorRate, 0.05);
  assert.equal(promParsed.latencyP95Ms, 45);
  assert.equal(promParsed.latencyP99Ms, 120);
  assert.equal(promParsed.throughputRps, 88.5);
  assert.equal(promParsed.memoryMb, 128);
  assert.equal(promParsed.cpuPct, 18.2);
  assert.equal(promParsed.custom.pending_jobs, 9);

  // Unlabeled http_requests_total must NOT fabricate errorRate: 0
  const promUnlabeled = parsePrometheusMetrics('http_requests_total 100\nhttp_requests_per_second 42\n');
  assert.equal(promUnlabeled.errorRate, undefined);
  assert.equal(promUnlabeled.throughputRps, 42);
});

// =============================================================================
// 2. Deliverable 1: Structured SLO Telemetry Collection (Node + Rust parity)
// =============================================================================
test('v1.3 (2): Structured SLO telemetry (JSON, Prometheus, real probe latency/errorRate) in Node & Rust Spokes', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v13-slo-')));
  let appSrv;
  let hubSrv;
  t.after(async () => {
    await closeServer(appSrv);
    await closeServer(hubSrv);
    rmSync(dir, { recursive: true, force: true });
  });

  const spokeKeys = makeEd25519();
  const receivedReports = [];

  appSrv = createServer((req, res) => {
    if (req.url === '/health-plain') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, status: 'healthy' }));
    }
    if (req.url === '/health-with-metrics') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, metrics: { throughputRps: 40, memoryMb: 200 } }));
    }
    if (req.url === '/metrics-json') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({
        errorRate: 0.015,
        latencyP95Ms: 42.5,
        latencyP99Ms: 91.2,
        throughputRps: 120.5,
        memoryMb: 512.25,
        cpuPct: 37.8,
        custom: { queueDepth: 7 },
      }));
    }
    if (req.url === '/metrics-prom') {
      res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' });
      return res.end([
        '# HELP http_requests_total Total HTTP requests',
        'http_requests_total{status="200"} 980',
        'http_requests_total{status="500"} 20',
        'http_request_duration_seconds{quantile="0.95"} 0.085',
        'http_request_duration_seconds{quantile="0.99"} 0.210',
        'http_requests_per_second 150.5',
        'process_resident_memory_bytes 268435456',
        'process_cpu_percent 24.5',
        'apollo_custom_active_workers 12',
      ].join('\n'));
    }
    if (req.url === '/health-fail') {
      res.writeHead(500, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: false, status: 'unhealthy' }));
    }
    if (req.url === '/metrics-prom-unlabeled') {
      res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' });
      return res.end('http_requests_total 100\nhttp_requests_per_second 42\n');
    }
    if (req.url === '/metrics-prom-outcome') {
      res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' });
      return res.end('http_requests_total{outcome="ok"} 90\nhttp_requests_total{outcome="error"} 10\n');
    }
    res.writeHead(404);
    res.end();
  });
  const appPort = await listenServer(appSrv);

  hubSrv = createServer(async (req, res) => {
    if (req.method === 'POST' && req.url === '/spoke/v1/heartbeat') {
      const body = JSON.parse(await readRequestBody(req));
      assert.equal(verifyFleetReportSignature(body, spokeKeys.pub), true, 'Heartbeat signature must verify');
      receivedReports.push(body);
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, directive: { action: 'noop', reason: 'in_sync' } }));
    }
    res.writeHead(404);
    res.end();
  });
  const hubPort = await listenServer(hubSrv);
  const hubUrl = `http://127.0.0.1:${hubPort}`;

  const runScenario = async (mode, name, extraCfg) => {
    const recPath = join(dir, `${mode}-${name}-receipt.json`);
    createBaseReceipt(recPath);
    receivedReports.length = 0;
    if (mode === 'node') {
      await reconcileOnce({
        hubUrl,
        installationId: `inst-${mode}-${name}`,
        customer: 'acme',
        stage: 'production',
        solution: 'acme-app',
        receiptFile: recPath,
        privateKeyPem: spokeKeys.priv,
        ...extraCfg,
      });
    } else {
      const keyPath = join(dir, `${mode}-${name}-spoke.pem`);
      writeFileSync(keyPath, spokeKeys.priv, { mode: 0o600 });
      const cfgPath = join(dir, `${mode}-${name}-config.json`);
      writeFileSync(cfgPath, JSON.stringify({
        hubUrl,
        installationId: `inst-${mode}-${name}`,
        customer: 'acme',
        stage: 'production',
        solution: 'acme-app',
        receiptFile: recPath,
        privateKeyFile: keyPath,
        ...extraCfg,
      }, null, 2), { mode: 0o600 });
      await execFileAsync(rustSpokeBin, ['--config', cfgPath, '--once']);
    }
    assert.equal(receivedReports.length, 1);
    return receivedReports[0];
  };

  const modes = existsSync(rustSpokeBin) ? ['node', 'rust'] : ['node'];
  assert.ok(modes.includes('rust'), `Rust binary must be built at ${rustSpokeBin} for full Wave 2 parity`);

  for (const mode of modes) {
    // (a) Real HTTP probe latency & errorRate derivation
    const repProbe = await runScenario(mode, 'probe-only', {
      healthUrl: `http://127.0.0.1:${appPort}/health-plain`,
    });
    assert.equal(repProbe.health.status, 'healthy');
    assert.equal(typeof repProbe.health.checks.default.latencyMs, 'number');
    assert.ok(repProbe.health.checks.default.latencyMs >= 0);
    assert.equal(repProbe.health.metrics.errorRate, 0);
    assert.equal(typeof repProbe.health.metrics.latencyP95Ms, 'number');
    assert.equal(typeof repProbe.health.metrics.latencyP99Ms, 'number');

    // (b) JSON metricsUrl overrides /health metrics + probe defaults
    const repJson = await runScenario(mode, 'json', {
      healthUrl: `http://127.0.0.1:${appPort}/health-with-metrics`,
      metricsUrl: `http://127.0.0.1:${appPort}/metrics-json`,
    });
    assert.equal(repJson.health.metrics.errorRate, 0.015);
    assert.equal(repJson.health.metrics.latencyP95Ms, 42.5);
    assert.equal(repJson.health.metrics.latencyP99Ms, 91.2);
    assert.equal(repJson.health.metrics.throughputRps, 120.5);
    assert.equal(repJson.health.metrics.memoryMb, 512.25);
    assert.equal(repJson.health.metrics.cpuPct, 37.8);
    assert.equal(repJson.health.metrics.custom.queueDepth, 7);

    // (c) Prometheus text exposition metricsUrl
    const repProm = await runScenario(mode, 'prom', {
      healthUrl: `http://127.0.0.1:${appPort}/health-plain`,
      metricsUrl: `http://127.0.0.1:${appPort}/metrics-prom`,
    });
    assert.equal(repProm.health.metrics.errorRate, 0.02);
    assert.equal(repProm.health.metrics.latencyP95Ms, 85);
    assert.equal(repProm.health.metrics.latencyP99Ms, 210);
    assert.equal(repProm.health.metrics.throughputRps, 150.5);
    assert.equal(repProm.health.metrics.memoryMb, 256);
    assert.equal(repProm.health.metrics.cpuPct, 24.5);
    assert.equal(repProm.health.metrics.custom.active_workers, 12);

    // (c2) Unlabeled http_requests_total must NOT clobber measured HTTP probe errorRate!
    const repUnlabeled = await runScenario(mode, 'prom-unlabeled', {
      healthUrl: `http://127.0.0.1:${appPort}/health-fail`,
      metricsUrl: `http://127.0.0.1:${appPort}/metrics-prom-unlabeled`,
    });
    assert.equal(repUnlabeled.health.status, 'unhealthy');
    assert.equal(repUnlabeled.health.metrics.errorRate, 1, `${mode}: unlabeled http_requests_total must preserve probe errorRate=1`);
    assert.equal(repUnlabeled.health.metrics.throughputRps, 42);

    // (c3) outcome="error" label ratio recognized in BOTH Node & Rust
    const repOutcome = await runScenario(mode, 'prom-outcome', {
      healthUrl: `http://127.0.0.1:${appPort}/health-plain`,
      metricsUrl: `http://127.0.0.1:${appPort}/metrics-prom-outcome`,
    });
    assert.equal(repOutcome.health.metrics.errorRate, 0.1, `${mode}: outcome="error" ratio must yield 0.1`);

    // (d) Standalone metricsUrl without health probes keeps health.status === 'unknown'
    const recStandalone = join(dir, `${mode}-standalone-receipt.json`);
    writeFileSync(recStandalone, JSON.stringify({
      solution: 'acme-app',
      solutionVersion: '1.0.0',
      digest: sha256Hex('v1'),
    }, null, 2), { mode: 0o600 });
    receivedReports.length = 0;
    if (mode === 'node') {
      await reconcileOnce({
        hubUrl,
        installationId: `inst-${mode}-standalone`,
        customer: 'acme',
        stage: 'production',
        solution: 'acme-app',
        receiptFile: recStandalone,
        privateKeyPem: spokeKeys.priv,
        metricsUrl: `http://127.0.0.1:${appPort}/metrics-json`,
      });
    } else {
      const keyPath = join(dir, `${mode}-standalone-spoke.pem`);
      writeFileSync(keyPath, spokeKeys.priv, { mode: 0o600 });
      const cfgPath = join(dir, `${mode}-standalone-config.json`);
      writeFileSync(cfgPath, JSON.stringify({
        hubUrl,
        installationId: `inst-${mode}-standalone`,
        customer: 'acme',
        stage: 'production',
        solution: 'acme-app',
        receiptFile: recStandalone,
        privateKeyFile: keyPath,
        metricsUrl: `http://127.0.0.1:${appPort}/metrics-json`,
      }, null, 2), { mode: 0o600 });
      await execFileAsync(rustSpokeBin, ['--config', cfgPath, '--once']);
    }
    assert.equal(receivedReports.length, 1);
    assert.equal(receivedReports[0].health.status, 'unknown');
    assert.equal(receivedReports[0].health.metrics.throughputRps, 120.5);
  }
});

// =============================================================================
// 3. Deliverable 2: Encrypted Secret Envelope Resolution & Safe Materialization
//    (X25519 + KEK + fail-closed + path traversal + tamper checks, Node & Rust)
// =============================================================================
test('v1.3 (3): Encrypted secret envelope resolution, 0600 materialization, fail-closed & security checks in Node & Rust Spokes', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v13-secrets-')));
  let hubSrv;
  t.after(async () => {
    await closeServer(hubSrv);
    rmSync(dir, { recursive: true, force: true });
  });

  const spokeKeys = makeEd25519();
  const x25519Pair = generateRecipientKeyPair('spoke-x25519-01');
  const kekHex = randomBytes(32).toString('hex');
  const dbSecretPlain = 'TOP_SECRET_DB_PASSWORD_9f8e7d6c!';
  const apiTokenPlain = 'sk-live-super-sensitive-token-42';

  // Quick unit check: deriveX25519PublicKeyPem matches generated SPKI PEM
  assert.equal(
    deriveX25519PublicKeyPem(x25519Pair.privateKeyPem).trim(),
    x25519Pair.publicKeyPem.trim(),
  );

  // Unit security checks on decryptSecretEnvelope
  const unitSealed = sealSecretEnvelope({
    installationId: 'inst-unit',
    entityId: 'api-svc',
    secrets: [{ name: 'db_pass', value: dbSecretPlain }],
    recipientId: 'spoke-x25519-01',
    recipientPublicKeyPem: x25519Pair.publicKeyPem,
  });
  const unitDecrypted = decryptSecretEnvelope(unitSealed.envelope, {
    expectedInstallationId: 'inst-unit',
    expectedEntityId: 'api-svc',
    decryptionPrivateKeyPem: x25519Pair.privateKeyPem,
    expectedSecretDigests: unitSealed.secretDigests,
  });
  assert.equal(unitDecrypted.secrets[0].value, dbSecretPlain);

  // Tampered ciphertext rejected
  const badCipher = JSON.parse(JSON.stringify(unitSealed.envelope));
  const ctBuf = Buffer.from(badCipher.cipher.ciphertext, 'base64');
  ctBuf[0] ^= 0xff;
  badCipher.cipher.ciphertext = ctBuf.toString('base64');
  assert.throws(() => decryptSecretEnvelope(badCipher, {
    expectedInstallationId: 'inst-unit',
    expectedEntityId: 'api-svc',
    decryptionPrivateKeyPem: x25519Pair.privateKeyPem,
  }), /authentication failed/);

  // Wrong entityId AAD binding rejected
  assert.throws(() => decryptSecretEnvelope(unitSealed.envelope, {
    expectedInstallationId: 'inst-unit',
    expectedEntityId: 'wrong-entity',
    decryptionPrivateKeyPem: x25519Pair.privateKeyPem,
  }), /entityId mismatch/);

  // Expected secret digest mismatch rejected
  assert.throws(() => decryptSecretEnvelope(unitSealed.envelope, {
    expectedInstallationId: 'inst-unit',
    expectedEntityId: 'api-svc',
    decryptionPrivateKeyPem: x25519Pair.privateKeyPem,
    expectedSecretDigests: { db_pass: sha256Hex('different-secret') },
  }), /digest mismatch/);

  // Live Hub server for Node + Rust end-to-end apply_config tests
  let currentDirective = null;
  let resolveHandler = null;
  const heartbeats = [];
  const resolveRequests = [];

  hubSrv = createServer(async (req, res) => {
    const rawBody = await readRequestBody(req);
    if (req.method === 'POST' && req.url === '/spoke/v1/heartbeat') {
      const body = JSON.parse(rawBody);
      assert.equal(verifyFleetReportSignature(body, spokeKeys.pub), true, 'Heartbeat signature must verify');
      heartbeats.push(body);
      const dirToReturn = heartbeats.length === 1 ? currentDirective : { action: 'noop', reason: 'in_sync' };
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, directive: dirToReturn }));
    }
    if (req.method === 'POST' && req.url === '/spoke/v1/secrets/resolve') {
      const body = JSON.parse(rawBody);
      const sigOk = verifySpokeBodySignature(req, rawBody, spokeKeys.pub, req.headers['x-apollo-installation']);
      assert.equal(sigOk, true, 'POST /spoke/v1/secrets/resolve must carry valid Ed25519 body signature');
      resolveRequests.push({ headers: req.headers, body });
      const payload = resolveHandler(req.headers['x-apollo-installation'], body);
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      return res.end(JSON.stringify(payload));
    }
    res.writeHead(404);
    res.end();
  });
  const hubPort = await listenServer(hubSrv);
  const hubUrl = `http://127.0.0.1:${hubPort}`;

  const configOverrides = { maxConnections: 64, mode: 'strict', nested: { b: 2, a: 1 } };
  const expectedConfigDigest = computeConfigDigest(configOverrides);
  const expectedSecretDigests = {
    db_password: sha256Hex(dbSecretPlain),
    api_token: sha256Hex(apiTokenPlain),
  };
  const expectedEffectiveDigest = computeEffectiveConfigDigest(configOverrides, expectedSecretDigests);

  const modes = existsSync(rustSpokeBin) ? ['node', 'rust'] : ['node'];
  assert.ok(modes.includes('rust'), `Rust binary must be built at ${rustSpokeBin}`);

  const execMode = async (mode, tag, opts) => {
    const runDir = join(dir, `${mode}-${tag}`);
    mkdirSync(runDir, { recursive: true });
    const recPath = join(runDir, 'receipt.json');
    const configDir = join(runDir, 'config');
    const secretsDir = join(runDir, 'secrets');
    createBaseReceipt(recPath);
    heartbeats.length = 0;
    resolveRequests.length = 0;

    let stdout = '';
    let resultObj = null;
    if (mode === 'node') {
      resultObj = await reconcileOnce({
        hubUrl,
        installationId: `inst-${mode}-${tag}`,
        customer: 'acme',
        stage: 'production',
        solution: 'acme-app',
        receiptFile: recPath,
        configDir,
        secretsDir,
        privateKeyPem: spokeKeys.priv,
        ...opts,
      });
      stdout = JSON.stringify(resultObj);
    } else {
      const keyPath = join(runDir, 'spoke.pem');
      writeFileSync(keyPath, spokeKeys.priv, { mode: 0o600 });
      const cfg = {
        hubUrl,
        installationId: `inst-${mode}-${tag}`,
        customer: 'acme',
        stage: 'production',
        solution: 'acme-app',
        receiptFile: recPath,
        configDir,
        secretsDir,
        privateKeyFile: keyPath,
      };
      if (opts.decryptionPrivateKeyPem) {
        const decPath = join(runDir, 'dec-x25519.pem');
        writeFileSync(decPath, opts.decryptionPrivateKeyPem, { mode: 0o600 });
        cfg.decryptionKeyFile = decPath;
      }
      if (opts.decryptionKek) cfg.decryptionKek = opts.decryptionKek;
      if (opts.decryptionRecipientId) cfg.decryptionRecipientId = opts.decryptionRecipientId;
      const cfgPath = join(runDir, 'spoke.json');
      writeFileSync(cfgPath, JSON.stringify(cfg, null, 2), { mode: 0o600 });
      const res = await execFileAsync(rustSpokeBin, ['--config', cfgPath, '--once']);
      stdout = res.stdout;
      resultObj = JSON.parse(stdout);
    }
    return { runDir, recPath, configDir, secretsDir, resultObj, stdout };
  };

  for (const mode of modes) {
    // (a) X25519 apply_config end-to-end
    currentDirective = {
      action: 'apply_config',
      entityId: 'acme-app',
      product: 'acme-app',
      kind: 'solution',
      configOverrides,
      configDigest: expectedConfigDigest,
      secretRefs: [{ name: 'db_password', version: 1 }, { name: 'api_token', version: 2 }],
      secretDigests: expectedSecretDigests,
      effectiveConfigDigest: expectedEffectiveDigest,
      secretsResolvePath: '/spoke/v1/secrets/resolve',
    };
    resolveHandler = (instId, reqBody) => {
      assert.equal(reqBody.entityId, 'acme-app');
      assert.ok(reqBody.recipientPublicKeyPem?.includes('BEGIN PUBLIC KEY'), `${mode} must send derived X25519 recipientPublicKeyPem`);
      const sealed = sealSecretEnvelope({
        installationId: instId,
        entityId: 'acme-app',
        secrets: [
          { name: 'db_password', version: 1, value: dbSecretPlain },
          { name: 'api_token', version: 2, value: apiTokenPlain, mountPath: 'nested/token.key' },
        ],
        recipientId: reqBody.recipientId ?? 'spoke-x25519-01',
        recipientPublicKeyPem: reqBody.recipientPublicKeyPem,
      });
      return {
        format: 'mdn-apollo-secret-envelope-v1',
        installationId: instId,
        entityId: 'acme-app',
        effectiveConfigDigest: expectedEffectiveDigest,
        secretDigests: sealed.secretDigests,
        envelope: sealed.envelope,
      };
    };

    const x25519Run = await execMode(mode, 'x25519', {
      decryptionPrivateKeyPem: x25519Pair.privateKeyPem,
      decryptionRecipientId: 'spoke-x25519-01',
    });
    assert.equal(x25519Run.resultObj.action, 'applied_config');
    assert.equal(x25519Run.resultObj.configDigest, expectedConfigDigest);
    assert.equal(resolveRequests.length, 1);

    // Check materialized config file (exact canonicalJson bytes + 0600)
    const cfgFile = join(x25519Run.configDir, 'acme-app', 'config.json');
    const cfgBytes = readFileSync(cfgFile);
    assert.equal(sha256Hex(cfgBytes), expectedConfigDigest);
    assert.equal(cfgBytes.toString('utf8'), canonicalJson(configOverrides));
    assert.equal(statSync(cfgFile).mode & 0o777, 0o600);

    // Check materialized secret files (exact plaintext + 0600)
    const secDbPath = join(x25519Run.secretsDir, 'acme-app', 'db_password');
    const secTokPath = join(x25519Run.secretsDir, 'acme-app', 'nested', 'token.key');
    assert.equal(readFileSync(secDbPath, 'utf8'), dbSecretPlain);
    assert.equal(statSync(secDbPath).mode & 0o777, 0o600);
    assert.equal(readFileSync(secTokPath, 'utf8'), apiTokenPlain);
    assert.equal(statSync(secTokPath).mode & 0o777, 0o600);

    // Check ZERO plaintext leak in receipt, .secret-digests.json, stdout, and heartbeats!
    const receiptText = readFileSync(x25519Run.recPath, 'utf8');
    const secMetaText = readFileSync(join(x25519Run.secretsDir, 'acme-app', '.secret-digests.json'), 'utf8');
    const hbText = JSON.stringify(heartbeats);
    for (const [label, blob] of [['receipt', receiptText], ['secMeta', secMetaText], ['stdout', x25519Run.stdout], ['heartbeats', hbText]]) {
      assert.equal(blob.includes(dbSecretPlain), false, `${mode}: ${label} must NEVER contain dbSecretPlain`);
      assert.equal(blob.includes(apiTokenPlain), false, `${mode}: ${label} must NEVER contain apiTokenPlain`);
    }

    // Check post-report heartbeat reports converged actual.{configDigest, secretDigests, entities}
    assert.equal(heartbeats.length, 2);
    const postHb = heartbeats[1];
    assert.equal(postHb.health.status, 'healthy');
    assert.equal(postHb.actual.configDigest, expectedConfigDigest);
    assert.deepEqual(postHb.actual.secretDigests, expectedSecretDigests);
    assert.equal(postHb.actual.entities['acme-app'].configDigest, expectedConfigDigest);
    assert.equal(postHb.actual.entities['acme-app'].effectiveConfigDigest, expectedEffectiveDigest);

    // (b) KEK apply_config end-to-end
    resolveHandler = (instId, reqBody) => {
      const sealed = sealSecretEnvelope({
        installationId: instId,
        entityId: 'acme-app',
        secrets: [
          { name: 'db_password', version: 1, value: dbSecretPlain },
          { name: 'api_token', version: 2, value: apiTokenPlain },
        ],
        recipientId: reqBody.recipientId ?? 'spoke-kek-01',
        kek: kekHex,
      });
      return {
        format: 'mdn-apollo-secret-envelope-v1',
        installationId: instId,
        entityId: 'acme-app',
        effectiveConfigDigest: expectedEffectiveDigest,
        secretDigests: sealed.secretDigests,
        envelope: sealed.envelope,
      };
    };
    const kekRun = await execMode(mode, 'kek', {
      decryptionKek: kekHex,
      decryptionRecipientId: 'spoke-kek-01',
    });
    assert.equal(kekRun.resultObj.action, 'applied_config');
    assert.equal(readFileSync(join(kekRun.secretsDir, 'acme-app', 'db_password'), 'utf8'), dbSecretPlain);
    assert.equal(heartbeats[1].actual.secretDigests.api_token, expectedSecretDigests.api_token);

    // (c) Fail-closed without decryption key or KEK
    await assert.rejects(
      () => execMode(mode, 'no-key', {}),
      (err) => /decryption key|KEK/i.test(`${err.message} ${err.stderr ?? ''}`),
    );
    assert.equal(resolveRequests.length, 0, `${mode} must fail-closed before fetching secrets when no key is configured`);
    assert.equal(heartbeats.length, 2, `${mode} must send unhealthy failure heartbeat`);
    assert.equal(heartbeats[1].health.status, 'unhealthy');
    assert.match(heartbeats[1].blockedReason, /config_apply_failed/);

    // (d) Reject path traversal, cross-entity escape (relative & absolute), and .secret-digests.json overwrite
    const badMountCases = [
      { tag: 'traversal', mountPath: '../../../pwned.txt' },
      { tag: 'cross-rel', mountPath: '../other-entity/pwned.key' },
      { tag: 'cross-abs', mountPath: (runDir) => join(runDir, 'secrets', 'other-entity', 'pwned.key') },
      { tag: 'overwrite-meta', mountPath: '.secret-digests.json' },
    ];
    for (const c of badMountCases) {
      const caseRunDir = join(dir, `${mode}-${c.tag}`);
      const mp = typeof c.mountPath === 'function' ? c.mountPath(caseRunDir) : c.mountPath;
      resolveHandler = (instId, reqBody) => {
        const sealed = sealSecretEnvelope({
          installationId: instId,
          entityId: 'acme-app',
          secrets: [
            { name: 'db_password', version: 1, value: dbSecretPlain, mountPath: mp },
            { name: 'api_token', version: 2, value: apiTokenPlain },
          ],
          recipientId: 'spoke-x25519-01',
          recipientPublicKeyPem: reqBody.recipientPublicKeyPem,
        });
        return {
          format: 'mdn-apollo-secret-envelope-v1',
          installationId: instId,
          entityId: 'acme-app',
          effectiveConfigDigest: expectedEffectiveDigest,
          secretDigests: sealed.secretDigests,
          envelope: sealed.envelope,
        };
      };
      await assert.rejects(
        () => execMode(mode, c.tag, { decryptionPrivateKeyPem: x25519Pair.privateKeyPem }),
        (err) => /traversal|outside|mountPath|invalid|secret-digests/i.test(`${err.message} ${err.stderr ?? ''}`),
        `${mode}: must reject unsafe mountPath (${c.tag})`,
      );
      assert.equal(existsSync(join(caseRunDir, 'secrets', 'other-entity', 'pwned.key')), false);
    }
    assert.equal(existsSync(join(dir, 'pwned.txt')), false, 'Traversal file must never be written');
  }

  // Symlink escape guard in Node materialization
  const symDir = join(dir, 'sym-escape');
  mkdirSync(join(symDir, 'secrets', 'acme-app'), { recursive: true });
  const outsideTarget = join(dir, 'outside-secret.txt');
  writeFileSync(outsideTarget, 'untouched');
  symlinkSync(outsideTarget, join(symDir, 'secrets', 'acme-app', 'db_password'));
  const symReceipt = join(symDir, 'receipt.json');
  createBaseReceipt(symReceipt);
  resolveHandler = (instId, reqBody) => {
    const sealed = sealSecretEnvelope({
      installationId: instId,
      entityId: 'acme-app',
      secrets: [
        { name: 'db_password', version: 1, value: dbSecretPlain },
        { name: 'api_token', version: 2, value: apiTokenPlain },
      ],
      recipientId: 'spoke-x25519-01',
      recipientPublicKeyPem: reqBody.recipientPublicKeyPem,
    });
    return {
      format: 'mdn-apollo-secret-envelope-v1',
      installationId: instId,
      entityId: 'acme-app',
      effectiveConfigDigest: expectedEffectiveDigest,
      secretDigests: sealed.secretDigests,
      envelope: sealed.envelope,
    };
  };
  heartbeats.length = 0;
  await assert.rejects(
    () => reconcileOnce({
      hubUrl,
      installationId: 'inst-sym-escape',
      customer: 'acme',
      stage: 'production',
      solution: 'acme-app',
      receiptFile: symReceipt,
      configDir: join(symDir, 'config'),
      secretsDir: join(symDir, 'secrets'),
      privateKeyPem: spokeKeys.priv,
      decryptionPrivateKeyPem: x25519Pair.privateKeyPem,
    }),
    /symlink/i,
  );
  assert.equal(readFileSync(outsideTarget, 'utf8'), 'untouched');
});

// =============================================================================
// 4. Deliverable 3: Multi-Entity Local Config Drift & Offline Entity Reconciliation
//    (Node + Rust parity)
// =============================================================================
test('v1.3 (4): Multi-entity desired-state cache, offline config drift self-heal, window gating, and secretDrift in Node & Rust Spokes', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v13-offline-entities-')));
  let hubSrv;
  t.after(async () => {
    await closeServer(hubSrv);
    rmSync(dir, { recursive: true, force: true });
  });

  const spokeKeys = makeEd25519();
  const x25519Pair = generateRecipientKeyPair('spoke-offline-01');
  const secretVal = 'OFFLINE_SECRET_DO_NOT_CACHE_IN_PLAINTEXT';
  const secretDigest = sha256Hex(secretVal);

  const apiCfg = { port: 8080, featureFlags: { canary: true, shadow: false } };
  const workerCfg = { concurrency: 16, pollMs: 500 };
  const apiCfgDigest = computeConfigDigest(apiCfg);
  const workerCfgDigest = computeConfigDigest(workerCfg);
  const apiEffDigest = computeEffectiveConfigDigest(apiCfg, { db_password: secretDigest });
  const workerEffDigest = computeEffectiveConfigDigest(workerCfg, null);

  let hubMode = 'apply_config'; // 'apply_config' | 'noop' | 'offline_503'
  let hbCount = 0;
  const capturedHeartbeats = [];

  hubSrv = createServer(async (req, res) => {
    const rawBody = await readRequestBody(req);
    if (req.method === 'GET' && req.url === '/health-ok') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, status: 'healthy' }));
    }
    if (hubMode === 'offline_503') {
      res.writeHead(503, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ error: 'hub_temporarily_unreachable' }));
    }
    if (req.method === 'POST' && req.url === '/spoke/v1/heartbeat') {
      const body = JSON.parse(rawBody);
      assert.equal(verifyFleetReportSignature(body, spokeKeys.pub), true);
      capturedHeartbeats.push(body);
      hbCount += 1;
      if (hubMode === 'apply_config' && hbCount === 1) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          ok: true,
          directive: {
            action: 'apply_config',
            product: 'acme-app',
            kind: 'solution',
            entities: [
              {
                entityId: 'ent-api',
                product: 'acme-api',
                kind: 'solution',
                migrationMode: 'maintenance',
                configOverrides: apiCfg,
                configDigest: apiCfgDigest,
                secretRefs: [{ name: 'db_password', version: 1 }],
                secretDigests: { db_password: secretDigest },
                effectiveConfigDigest: apiEffDigest,
              },
              {
                entityId: 'ent-worker',
                product: 'acme-worker',
                kind: 'agent-pack',
                migrationMode: 'online',
                configOverrides: workerCfg,
                configDigest: workerCfgDigest,
                effectiveConfigDigest: workerEffDigest,
              },
            ],
          },
        }));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, directive: { action: 'noop', reason: 'in_sync' } }));
    }
    if (req.method === 'POST' && req.url === '/spoke/v1/secrets/resolve') {
      const body = JSON.parse(rawBody);
      assert.equal(verifySpokeBodySignature(req, rawBody, spokeKeys.pub, req.headers['x-apollo-installation']), true);
      const sealed = sealSecretEnvelope({
        installationId: req.headers['x-apollo-installation'],
        entityId: body.entityId,
        secrets: [{ name: 'db_password', version: 1, value: secretVal }],
        recipientId: 'spoke-offline-01',
        recipientPublicKeyPem: body.recipientPublicKeyPem,
      });
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      return res.end(JSON.stringify({
        format: 'mdn-apollo-secret-envelope-v1',
        installationId: req.headers['x-apollo-installation'],
        entityId: body.entityId,
        effectiveConfigDigest: apiEffDigest,
        secretDigests: sealed.secretDigests,
        envelope: sealed.envelope,
      }));
    }
    res.writeHead(404);
    res.end();
  });
  const hubPort = await listenServer(hubSrv);
  const hubUrl = `http://127.0.0.1:${hubPort}`;

  const modes = existsSync(rustSpokeBin) ? ['node', 'rust'] : ['node'];
  assert.ok(modes.includes('rust'), `Rust binary must be built at ${rustSpokeBin}`);

  for (const mode of modes) {
    const runDir = join(dir, mode);
    mkdirSync(runDir, { recursive: true });
    const recPath = join(runDir, 'receipt.json');
    const cachePath = join(runDir, 'desired-cache.json');
    const configDir = join(runDir, 'config');
    const secretsDir = join(runDir, 'secrets');
    const keyPath = join(runDir, 'spoke.pem');
    const decPath = join(runDir, 'dec.pem');
    createBaseReceipt(recPath);
    writeFileSync(keyPath, spokeKeys.priv, { mode: 0o600 });
    writeFileSync(decPath, x25519Pair.privateKeyPem, { mode: 0o600 });

    const runTick = async (extra = {}) => {
      if (mode === 'node') {
        return await reconcileOnce({
          hubUrl,
          installationId: `inst-off-${mode}`,
          customer: 'acme',
          stage: 'production',
          solution: 'acme-app',
          receiptFile: recPath,
          desiredStateCacheFile: cachePath,
          offlineReconcile: true,
          configDir,
          secretsDir,
          privateKeyPem: spokeKeys.priv,
          decryptionPrivateKeyPem: x25519Pair.privateKeyPem,
          ...extra,
        });
      }
      const cfgPath = join(runDir, 'spoke.json');
      writeFileSync(cfgPath, JSON.stringify({
        hubUrl,
        installationId: `inst-off-${mode}`,
        customer: 'acme',
        stage: 'production',
        solution: 'acme-app',
        receiptFile: recPath,
        desiredStateCacheFile: cachePath,
        offlineReconcile: true,
        configDir,
        secretsDir,
        privateKeyFile: keyPath,
        decryptionKeyFile: decPath,
        ...extra,
      }, null, 2), { mode: 0o600 });
      const { stdout } = await execFileAsync(rustSpokeBin, ['--config', cfgPath, '--once']);
      return JSON.parse(stdout);
    };

    // Tick 1 (online apply_config): populates both entities + desired cache
    hubMode = 'apply_config';
    hbCount = 0;
    const t1 = await runTick();
    assert.equal(t1.action, 'applied_config');
    assert.equal(sha256Hex(readFileSync(join(configDir, 'ent-api', 'config.json'))), apiCfgDigest);
    assert.equal(sha256Hex(readFileSync(join(configDir, 'ent-worker', 'config.json'))), workerCfgDigest);
    assert.equal(readFileSync(join(secretsDir, 'ent-api', 'db_password'), 'utf8'), secretVal);

    // Desired cache must NEVER contain secret plaintext
    const cacheText1 = readFileSync(cachePath, 'utf8');
    assert.equal(cacheText1.includes(secretVal), false, `${mode}: desiredStateCacheFile must never contain secret plaintext`);

    // Tick 2 (online converged noop): desiredStateCacheFile MUST preserve ONLY the real entities (no phantom entity!)
    // AND preserve explicit per-entity migrationMode ('maintenance' on ent-api).
    hubMode = 'noop';
    hbCount = 0;
    const t2 = await runTick();
    assert.equal(t2.action, 'noop');
    const cacheAfterNoop = JSON.parse(readFileSync(cachePath, 'utf8'));
    assert.deepEqual(
      Object.keys(cacheAfterNoop.entities).sort(),
      ['ent-api', 'ent-worker'],
      `${mode}: must NOT inject phantom top-level entity when directive.entities[] is non-empty`,
    );
    assert.equal(cacheAfterNoop.entities['ent-api'].configDigest, apiCfgDigest);
    assert.equal(cacheAfterNoop.entities['ent-api'].migrationMode, 'maintenance');
    assert.equal(cacheAfterNoop.entities['ent-worker'].configDigest, workerCfgDigest);

    // Tick 3 (offline, intact): offline_noop
    hubMode = 'offline_503';
    const t3 = await runTick();
    assert.equal(t3.action, 'offline_noop');
    assert.equal(t3.offline, true);

    // Tamper ent-api config & delete ent-worker config!
    writeFileSync(join(configDir, 'ent-api', 'config.json'), '{"tampered":true}');
    rmSync(join(configDir, 'ent-worker', 'config.json'));

    // Tick 4a (offline, outside maintenanceWindow with enforceForAll=false): MUST STILL DEFER because
    // ent-api preserved migrationMode='maintenance'!
    const otherDay = (new Date().getUTCDay() + 3) % 7;
    const t4mw = await runTick({
      maintenanceWindow: {
        daysOfWeek: [otherDay],
        startHour: 2,
        durationMinutes: 60,
        enforceForAll: false,
      },
    });
    assert.equal(t4mw.action, 'offline_deferred', `${mode}: ent-api migrationMode=maintenance must defer outside maintenanceWindow`);
    assert.equal(existsSync(join(configDir, 'ent-worker', 'config.json')), false);

    // Tick 4b (offline, active suppression window): deferred, files stay tampered/deleted
    const t4 = await runTick({
      suppressionWindows: [{
        name: 'blackout-freeze',
        startsAt: new Date(Date.now() - 60_000).toISOString(),
        endsAt: new Date(Date.now() + 60_000).toISOString(),
      }],
    });
    assert.equal(t4.action, 'offline_deferred');
    assert.match(t4.reason, /suppressed_by_local_window:blackout-freeze|suppression_window_active/);
    assert.equal(existsSync(join(configDir, 'ent-worker', 'config.json')), false);

    // Tick 5 (offline, permitted window): self-heals BOTH entities deterministically!
    const t5 = await runTick();
    assert.equal(t5.action, 'offline_config_applied');
    assert.equal(t5.offline, true);
    assert.deepEqual([...t5.healedEntities].sort(), ['ent-api', 'ent-worker']);
    assert.equal(sha256Hex(readFileSync(join(configDir, 'ent-api', 'config.json'))), apiCfgDigest);
    assert.equal(sha256Hex(readFileSync(join(configDir, 'ent-worker', 'config.json'))), workerCfgDigest);
    assert.equal(statSync(join(configDir, 'ent-api', 'config.json')).mode & 0o777, 0o600);
    assert.equal(statSync(join(configDir, 'ent-worker', 'config.json')).mode & 0o777, 0o600);

    // Seed a converged cached binary directive + sentinel adapter to verify Tick 6 & Tick 7 secretDrift
    // NEVER spuriously triggers binary archive re-apply when archive is already in sync!
    const curReceipt = JSON.parse(readFileSync(recPath, 'utf8'));
    const curCache = JSON.parse(readFileSync(cachePath, 'utf8'));
    curCache.directive = {
      action: 'apply',
      solution: 'acme-app',
      product: 'acme-app',
      kind: 'solution',
      solutionVersion: '1.0.0',
      productVersion: '1.0.0',
      archiveDigest: curReceipt.digest,
      migrationMode: 'online',
    };
    writeFileSync(cachePath, JSON.stringify(curCache, null, 2), { mode: 0o600 });
    const sentinelMarker = join(runDir, 'spurious-adapter-invoked');
    const sentinelAdapter = join(runDir, 'sentinel-adapter.sh');
    writeFileSync(sentinelAdapter, `#!/usr/bin/env bash\ntouch "${sentinelMarker}"\nexit 1\n`, { mode: 0o755 });
    chmodSync(sentinelAdapter, 0o755);

    // Tick 6 & Tick 7 (offline, tampered secret file across TWO consecutive ticks):
    // must report secretDrift truthfully and NEVER trigger a spurious binary rollout!
    writeFileSync(join(secretsDir, 'ent-api', 'db_password'), 'corrupted-secret-bytes');
    for (const tickNum of [6, 7]) {
      const tSec = await runTick({ adapter: sentinelAdapter });
      assert.equal(tSec.action, 'offline_blocked', `${mode} tick ${tickNum} must stay offline_blocked on secretDrift`);
      assert.equal(tSec.reason, 'offline_secret_drift_requires_hub');
      assert.ok(Array.isArray(tSec.secretDrift) && tSec.secretDrift.length === 1);
      assert.equal(tSec.secretDrift[0].entityId, 'ent-api');
      assert.equal(tSec.secretDrift[0].secretName, 'db_password');
      assert.equal(readFileSync(join(secretsDir, 'ent-api', 'db_password'), 'utf8'), 'corrupted-secret-bytes');
      assert.equal(existsSync(sentinelMarker), false, `${mode} tick ${tickNum}: secretDrift must NOT trigger binary re-apply`);
      const recAfterDrift = JSON.parse(readFileSync(recPath, 'utf8'));
      assert.equal(recAfterDrift.entities['ent-api'].status, 'secret_drift', `${mode} tick ${tickNum}: receipt entity status must be secret_drift`);
    }

    // Tick 8 (reconnect WITH passing healthUrl 200 OK): MUST preserve blockedReason='offline_secret_drift_requires_hub'
    // and entities['ent-api'].status === 'secret_drift' in the reconnect heartbeat so Hub re-delivers apply_config!
    hubMode = 'apply_config';
    hbCount = 0;
    capturedHeartbeats.length = 0;
    const t8 = await runTick({ healthUrl: `${hubUrl}/health-ok` });
    assert.equal(t8.action, 'applied_config', `${mode}: reconnect apply_config must heal secret`);
    assert.equal(capturedHeartbeats.length, 2);
    assert.equal(
      capturedHeartbeats[0].blockedReason,
      'offline_secret_drift_requires_hub',
      `${mode}: passing healthUrl must NOT wipe offline_secret_drift_requires_hub before reconnect heartbeat`,
    );
    assert.equal(capturedHeartbeats[0].health.status, 'degraded');
    assert.equal(capturedHeartbeats[0].actual.entities['ent-api'].status, 'secret_drift');
    // After Hub re-delivers apply_config, secret is restored and post-heartbeat clears blockedReason + restores converged!
    assert.equal(readFileSync(join(secretsDir, 'ent-api', 'db_password'), 'utf8'), secretVal);
    assert.equal(capturedHeartbeats[1].blockedReason, null);
    assert.equal(capturedHeartbeats[1].health.status, 'healthy');
    assert.equal(capturedHeartbeats[1].actual.entities['ent-api'].status, 'converged');
  }
});

// =============================================================================
// 5. Combined `apply` with configOverrides + secretRefs + adapter env + CLI config
// =============================================================================
test('v1.3 (5): Combined binary apply + config/secret materialization + safe adapter env & loadSpokeRuntimeConfig', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v13-combined-')));
  let hubSrv;
  t.after(async () => {
    await closeServer(hubSrv);
    rmSync(dir, { recursive: true, force: true });
  });

  // Verify loadSpokeRuntimeConfig parses Wave 2 CLI flags & env vars cleanly
  const spokeKeys = makeEd25519();
  const keyFile = join(dir, 'spoke-cli.pem');
  writeFileSync(keyFile, spokeKeys.priv, { mode: 0o600 });
  const loadedFromEnv = loadSpokeRuntimeConfig({}, {
    APOLLO_HUB_URL: 'http://127.0.0.1:9999',
    APOLLO_INSTALLATION_ID: 'inst-cfg-1',
    APOLLO_CUSTOMER: 'acme',
    APOLLO_SPOKE_PRIVATE_KEY: keyFile,
    APOLLO_METRICS_URL: 'http://127.0.0.1:9100/metrics',
    APOLLO_METRICS_TIMEOUT_MS: '2500',
    APOLLO_SECRETS_DIR: join(dir, 'sec-env'),
    APOLLO_CONFIG_DIR: join(dir, 'cfg-env'),
  });
  assert.equal(loadedFromEnv.metricsUrl, 'http://127.0.0.1:9100/metrics');
  assert.equal(loadedFromEnv.metricsTimeoutMs, 2500);
  assert.equal(loadedFromEnv.secretsDir, join(dir, 'sec-env'));
  assert.equal(loadedFromEnv.configDir, join(dir, 'cfg-env'));

  const loadedFromFlags = loadSpokeRuntimeConfig({
    'metrics-url': 'http://127.0.0.1:9200/metrics',
    'metrics-timeout-ms': '1500',
    'secrets-dir': join(dir, 'sec-flag'),
    'config-dir': join(dir, 'cfg-flag'),
  }, {
    APOLLO_HUB_URL: 'http://127.0.0.1:9999',
    APOLLO_INSTALLATION_ID: 'inst-cfg-1',
    APOLLO_CUSTOMER: 'acme',
    APOLLO_SPOKE_PRIVATE_KEY: keyFile,
  });
  assert.equal(loadedFromFlags.metricsUrl, 'http://127.0.0.1:9200/metrics');
  assert.equal(loadedFromFlags.metricsTimeoutMs, 1500);
  assert.equal(loadedFromFlags.secretsDir, join(dir, 'sec-flag'));
  assert.equal(loadedFromFlags.configDir, join(dir, 'cfg-flag'));

  // Combined `apply` with binary archive + configOverrides + secretRefs
  const x25519Pair = generateRecipientKeyPair('spoke-combined-01');
  const archiveBytes = Buffer.from('fake-release-tarball-payload-v2');
  const archiveDigest = sha256Hex(archiveBytes);
  const combinedCfg = { workers: 8, tls: true };
  const combinedCfgDigest = computeConfigDigest(combinedCfg);
  const secretPlain = 'COMBINED_APPLY_SECRET_777';
  const secretDigest = sha256Hex(secretPlain);
  const effDigest = computeEffectiveConfigDigest(combinedCfg, { api_key: secretDigest });

  const heartbeats = [];
  hubSrv = createServer(async (req, res) => {
    if (req.method === 'POST' && req.url === '/spoke/v1/heartbeat') {
      const body = JSON.parse(await readRequestBody(req));
      assert.equal(verifyFleetReportSignature(body, spokeKeys.pub), true);
      heartbeats.push(body);
      if (heartbeats.length === 1) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          ok: true,
          directive: {
            action: 'apply',
            solution: 'acme-app',
            product: 'acme-app',
            kind: 'solution',
            solutionVersion: '2.0.0',
            productVersion: '2.0.0',
            archiveDigest,
            artifactPath: `/spoke/v1/artifacts/${archiveDigest}`,
            entityId: 'acme-app',
            configOverrides: combinedCfg,
            configDigest: combinedCfgDigest,
            secretRefs: [{ name: 'api_key', version: 1 }],
            secretDigests: { api_key: secretDigest },
            effectiveConfigDigest: effDigest,
            secretsResolvePath: '/spoke/v1/secrets/resolve',
          },
        }));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, directive: { action: 'noop', reason: 'in_sync' } }));
    }
    if (req.method === 'GET' && req.url === `/spoke/v1/artifacts/${archiveDigest}`) {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      return res.end(archiveBytes);
    }
    if (req.method === 'POST' && req.url === '/spoke/v1/secrets/resolve') {
      const rawBody = await readRequestBody(req);
      const body = JSON.parse(rawBody);
      assert.equal(verifySpokeBodySignature(req, rawBody, spokeKeys.pub, 'inst-combined'), true);
      const sealed = sealSecretEnvelope({
        installationId: 'inst-combined',
        entityId: body.entityId,
        secrets: [{ name: 'api_key', version: 1, value: secretPlain }],
        recipientId: 'spoke-combined-01',
        recipientPublicKeyPem: body.recipientPublicKeyPem,
      });
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      return res.end(JSON.stringify({
        format: 'mdn-apollo-secret-envelope-v1',
        installationId: 'inst-combined',
        entityId: body.entityId,
        effectiveConfigDigest: effDigest,
        secretDigests: sealed.secretDigests,
        envelope: sealed.envelope,
      }));
    }
    res.writeHead(404);
    res.end();
  });
  const hubPort = await listenServer(hubSrv);

  const modes = existsSync(rustSpokeBin) ? ['node', 'rust'] : ['node'];
  assert.ok(modes.includes('rust'), `Rust binary must be built at ${rustSpokeBin}`);

  for (const mode of modes) {
    const modeDir = join(dir, mode);
    mkdirSync(modeDir, { recursive: true });
    const recPath = join(modeDir, 'receipt.json');
    const configDir = join(modeDir, 'config');
    const secretsDir = join(modeDir, 'secrets');
    const modeCapturePath = join(modeDir, 'adapter-env-capture.json');
    const modeAdapterPath = join(modeDir, 'mock-adapter.mjs');
    writeFileSync(modeAdapterPath, `#!/usr/bin/env node
import { existsSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const [op, target, digest] = process.argv.slice(2);
const cfgDir = process.env.MDN_CONFIG_DIR;
const secDir = process.env.MDN_SECRETS_DIR;
const eid = process.env.MDN_ENTITY_ID;
writeFileSync(${JSON.stringify(modeCapturePath)}, JSON.stringify({
  op, target, digest,
  MDN_CONFIG_DIR: cfgDir,
  MDN_SECRETS_DIR: secDir,
  MDN_ENTITY_ID: eid,
  MDN_CONFIG_DIGEST: process.env.MDN_CONFIG_DIGEST,
  envContainsSecretPlain: Object.values(process.env).some(v => String(v).includes(${JSON.stringify(secretPlain)})),
  configExistsBeforeAdapter: Boolean(cfgDir && eid && existsSync(join(cfgDir, eid, 'config.json'))),
  secretExistsBeforeAdapter: Boolean(secDir && eid && existsSync(join(secDir, eid, 'api_key'))),
}));
console.log(JSON.stringify({ target, digest, installation: { solution: 'acme-app', solutionVersion: '2.0.0' } }));
`, { mode: 0o755 });
    chmodSync(modeAdapterPath, 0o755);

    // (a) Fail-closed ordering check: combined `apply` WITHOUT decryption key MUST fail BEFORE invoking adapter!
    createBaseReceipt(recPath);
    heartbeats.length = 0;
    if (mode === 'node') {
      await assert.rejects(
        () => reconcileOnce({
          hubUrl: `http://127.0.0.1:${hubPort}`,
          installationId: 'inst-combined',
          customer: 'acme',
          stage: 'production',
          solution: 'acme-app',
          adapter: modeAdapterPath,
          receiptFile: recPath,
          configDir,
          secretsDir,
          privateKeyPem: spokeKeys.priv,
        }),
        /decryption key|KEK/i,
      );
    } else {
      const noKeyCfg = join(modeDir, 'spoke-nokey.json');
      writeFileSync(noKeyCfg, JSON.stringify({
        hubUrl: `http://127.0.0.1:${hubPort}`,
        installationId: 'inst-combined',
        customer: 'acme',
        stage: 'production',
        solution: 'acme-app',
        adapter: modeAdapterPath,
        receiptFile: recPath,
        configDir,
        secretsDir,
        privateKeyFile: keyFile,
      }, null, 2), { mode: 0o600 });
      await assert.rejects(
        () => execFileAsync(rustSpokeBin, ['--config', noKeyCfg, '--once']),
        (err) => /decryption|KEK/i.test(`${err.message} ${err.stderr ?? ''}`),
      );
    }
    assert.equal(existsSync(modeCapturePath), false, `${mode}: adapter MUST NOT be invoked if secret resolution fails`);

    // (b) Authorized combined `apply` materializes config & secret BEFORE adapter and forwards safe MDN_* env vars!
    createBaseReceipt(recPath);
    heartbeats.length = 0;
    let out;
    if (mode === 'node') {
      out = await reconcileOnce({
        hubUrl: `http://127.0.0.1:${hubPort}`,
        installationId: 'inst-combined',
        customer: 'acme',
        stage: 'production',
        solution: 'acme-app',
        adapter: modeAdapterPath,
        receiptFile: recPath,
        configDir,
        secretsDir,
        privateKeyPem: spokeKeys.priv,
        decryptionPrivateKeyPem: x25519Pair.privateKeyPem,
      });
    } else {
      const decFile = join(modeDir, 'dec.pem');
      writeFileSync(decFile, x25519Pair.privateKeyPem, { mode: 0o600 });
      const okCfg = join(modeDir, 'spoke-ok.json');
      writeFileSync(okCfg, JSON.stringify({
        hubUrl: `http://127.0.0.1:${hubPort}`,
        installationId: 'inst-combined',
        customer: 'acme',
        stage: 'production',
        solution: 'acme-app',
        adapter: modeAdapterPath,
        receiptFile: recPath,
        configDir,
        secretsDir,
        privateKeyFile: keyFile,
        decryptionKeyFile: decFile,
      }, null, 2), { mode: 0o600 });
      const { stdout } = await execFileAsync(rustSpokeBin, ['--config', okCfg, '--once']);
      out = JSON.parse(stdout);
    }

    assert.equal(out.action, 'applied', `${mode}: combined apply must succeed`);
    const captured = JSON.parse(readFileSync(modeCapturePath, 'utf8'));
    assert.equal(captured.MDN_CONFIG_DIR, configDir, `${mode}: MDN_CONFIG_DIR mismatch`);
    assert.equal(captured.MDN_SECRETS_DIR, secretsDir, `${mode}: MDN_SECRETS_DIR mismatch`);
    assert.equal(captured.MDN_ENTITY_ID, 'acme-app', `${mode}: MDN_ENTITY_ID mismatch`);
    assert.equal(captured.MDN_CONFIG_DIGEST, combinedCfgDigest, `${mode}: MDN_CONFIG_DIGEST mismatch`);
    assert.equal(captured.envContainsSecretPlain, false, `${mode}: Secret plaintext must NEVER be passed via process.env`);
    assert.equal(captured.configExistsBeforeAdapter, true, `${mode}: config.json must exist before adapter runs`);
    assert.equal(captured.secretExistsBeforeAdapter, true, `${mode}: secret file must exist before adapter runs`);

    assert.equal(heartbeats.length, 2);
    assert.equal(heartbeats[1].actual.archiveDigest, archiveDigest);
    assert.equal(heartbeats[1].actual.configDigest, combinedCfgDigest);
    assert.deepEqual(heartbeats[1].actual.secretDigests, { api_key: secretDigest });
    assert.equal(heartbeats[1].actual.entities['acme-app'].effectiveConfigDigest, effDigest);
  }
});

// =============================================================================
// 6. Defense-in-depth regressions (#145): apply_config archiveDigest preservation,
//    blocked cache non-poisoning, single-entity scoping, and no phantom "primary"
// =============================================================================
test('v1.3 (6): apply_config preserves installed archiveDigest, blocked never poisons cache, single-entity scoping & no phantom primary (Node & Rust)', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v13-defense-')));
  let hubSrv;
  t.after(async () => {
    await closeServer(hubSrv);
    rmSync(dir, { recursive: true, force: true });
  });

  const spokeKeys = makeEd25519();
  const installedDigest = sha256Hex('installed-v1');
  const unappliedDesiredDigest = sha256Hex('unapplied-v2-binary');
  const apiCfg1 = { retries: 3 };
  const apiCfg1Digest = computeConfigDigest(apiCfg1);
  const workerCfg1 = { workers: 4 };
  const workerCfg1Digest = computeConfigDigest(workerCfg1);
  const blockedCfg = { retries: 999, unapproved: true };
  const blockedCfgDigest = computeConfigDigest(blockedCfg);

  let nextDirective = null;
  const heartbeats = [];

  hubSrv = createServer(async (req, res) => {
    if (req.method === 'POST' && req.url === '/spoke/v1/heartbeat') {
      const body = JSON.parse(await readRequestBody(req));
      assert.equal(verifyFleetReportSignature(body, spokeKeys.pub), true);
      heartbeats.push(body);
      const replyDir = heartbeats.length === 1 ? nextDirective : { action: 'noop', reason: 'in_sync' };
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, directive: replyDir }));
    }
    res.writeHead(404);
    res.end();
  });
  const hubPort = await listenServer(hubSrv);
  const hubUrl = `http://127.0.0.1:${hubPort}`;

  const modes = existsSync(rustSpokeBin) ? ['node', 'rust'] : ['node'];
  assert.ok(modes.includes('rust'), `Rust binary must be built at ${rustSpokeBin}`);

  for (const mode of modes) {
    const runDir = join(dir, mode);
    mkdirSync(runDir, { recursive: true });
    const recPath = join(runDir, 'receipt.json');
    const cachePath = join(runDir, 'desired-cache.json');
    const configDir = join(runDir, 'config');
    const secretsDir = join(runDir, 'secrets');
    const keyPath = join(runDir, 'spoke.pem');
    writeFileSync(keyPath, spokeKeys.priv, { mode: 0o600 });
    writeFileSync(recPath, JSON.stringify({
      solution: 'acme-app',
      solutionVersion: '1.0.0',
      digest: installedDigest,
      entities: {
        'ent-api': { product: 'acme-api', archiveDigest: installedDigest, status: 'converged' },
      },
      health: { status: 'healthy', lastVerifiedAt: new Date().toISOString(), checks: {} },
      blockedReason: null,
    }, null, 2), { mode: 0o600 });

    const runTick = async () => {
      heartbeats.length = 0;
      if (mode === 'node') {
        return await reconcileOnce({
          hubUrl,
          installationId: `inst-def-${mode}`,
          customer: 'acme',
          stage: 'production',
          solution: 'acme-app',
          receiptFile: recPath,
          desiredStateCacheFile: cachePath,
          offlineReconcile: true,
          configDir,
          secretsDir,
          privateKeyPem: spokeKeys.priv,
        });
      }
      const cfgPath = join(runDir, 'spoke.json');
      writeFileSync(cfgPath, JSON.stringify({
        hubUrl,
        installationId: `inst-def-${mode}`,
        customer: 'acme',
        stage: 'production',
        solution: 'acme-app',
        receiptFile: recPath,
        desiredStateCacheFile: cachePath,
        offlineReconcile: true,
        configDir,
        secretsDir,
        privateKeyFile: keyPath,
      }, null, 2), { mode: 0o600 });
      const { stdout } = await execFileAsync(rustSpokeBin, ['--config', cfgPath, '--once']);
      return JSON.parse(stdout);
    };

    // (1) Single-entity apply_config with explicit entityId + unapplied desiredDigest + unrelated entity in entities[]
    nextDirective = {
      action: 'apply_config',
      entityId: 'ent-api',
      product: 'acme-api',
      kind: 'solution',
      configOverrides: apiCfg1,
      configDigest: apiCfg1Digest,
      entities: [
        {
          entityId: 'ent-api',
          product: 'acme-api',
          kind: 'solution',
          desiredDigest: unappliedDesiredDigest,
          configOverrides: apiCfg1,
          configDigest: apiCfg1Digest,
        },
        {
          entityId: 'ent-worker',
          product: 'acme-worker',
          kind: 'service',
          desiredDigest: unappliedDesiredDigest,
          configOverrides: workerCfg1,
          configDigest: workerCfg1Digest,
        },
      ],
    };
    const r1 = await runTick();
    assert.equal(r1.action, 'applied_config');
    // Must preserve previously installed archiveDigest, NEVER claiming unappliedDesiredDigest!
    assert.equal(heartbeats[1].actual.entities['ent-api'].archiveDigest, installedDigest, `${mode}: apply_config must preserve installed archiveDigest`);
    assert.notEqual(heartbeats[1].actual.entities['ent-api'].archiveDigest, unappliedDesiredDigest);
    // Single-entity directive.entityId scoping: must NOT materialize or cache untargeted ent-worker!
    assert.equal(existsSync(join(configDir, 'ent-worker', 'config.json')), false, `${mode}: must not materialize untargeted ent-worker`);
    const cache1 = JSON.parse(readFileSync(cachePath, 'utf8'));
    assert.deepEqual(Object.keys(cache1.entities), ['ent-api'], `${mode}: cache must scope to directive.entityId`);

    // (2) Blocked directive carrying unapproved configOverrides MUST NOT poison desiredStateCacheFile!
    nextDirective = {
      action: 'blocked',
      reason: 'freeze_active',
      entities: [
        {
          entityId: 'ent-api',
          product: 'acme-api',
          configOverrides: blockedCfg,
          configDigest: blockedCfgDigest,
        },
      ],
    };
    const r2 = await runTick();
    assert.equal(r2.action, 'blocked');
    const cache2 = JSON.parse(readFileSync(cachePath, 'utf8'));
    assert.equal(cache2.entities['ent-api'].configDigest, apiCfg1Digest, `${mode}: blocked directive must NOT poison cached configDigest`);
    assert.deepEqual(cache2.entities['ent-api'].configOverrides, apiCfg1);

    // (3) noop (in_sync) with top-level configOverrides & NO top-level entityId/product/solution alongside entities[]
    //     must NOT synthesize a phantom "primary" entity in desiredStateCacheFile!
    nextDirective = {
      action: 'noop',
      reason: 'in_sync',
      configOverrides: apiCfg1,
      configDigest: apiCfg1Digest,
      entities: [
        {
          entityId: 'ent-api',
          product: 'acme-api',
          configOverrides: apiCfg1,
          configDigest: apiCfg1Digest,
        },
      ],
    };
    const r3 = await runTick();
    assert.equal(r3.action, 'noop');
    const cache3 = JSON.parse(readFileSync(cachePath, 'utf8'));
    assert.equal(Object.prototype.hasOwnProperty.call(cache3.entities, 'primary'), false, `${mode}: must NEVER create phantom "primary" entity`);
    assert.deepEqual(Object.keys(cache3.entities), ['ent-api']);
  }
});
