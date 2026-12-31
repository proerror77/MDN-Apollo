import { testDatabase } from './postgres.mjs';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import { generateRecipientKeyPair } from '../bundle-crypto.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { computeConfigDigest, reconcileOnce } from '../spoke.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = dirname(__dirname);
const rustSpokeBin = join(repoRoot, 'spoke-rs/target/debug/apollo-spoke');

const sha = (data) => createHash('sha256').update(data).digest('hex');

function makeEd25519() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    pub: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    priv: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

function createTarGz(srcDir, outFile) {
  execFileSync('tar', ['-czf', outFile, '-C', srcDir, '.']);
  return sha(readFileSync(outFile));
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

async function apiFetch(baseUrl, token, path, options = {}) {
  const isBytes = options.body instanceof Uint8Array || Buffer.isBuffer(options.body);
  const headers = {
    ...(token ? { authorization: `Bearer ${token}` } : {}),
    ...(options.body !== undefined && !isBytes ? { 'content-type': 'application/json' } : {}),
    ...(options.headers ?? {}),
  };
  const res = await fetch(`${baseUrl}${path}`, {
    ...options,
    headers,
    body: options.body === undefined ? undefined : (isBytes ? options.body : (typeof options.body === 'string' ? options.body : JSON.stringify(options.body))),
  });
  const text = await res.text();
  let body = text;
  try {
    body = JSON.parse(text);
  } catch {
    // raw text
  }
  return { status: res.status, headers: res.headers, body, rawText: text };
}

function signSpokeBodyHeaders(installationId, rawBody, privateKeyPem, timestamp = new Date().toISOString()) {
  const bodyHash = sha(Buffer.from(rawBody, 'utf8'));
  const sig = cryptoSign(null, Buffer.from(`${installationId}\n${timestamp}\n${bodyHash}`, 'utf8'), privateKeyPem).toString('base64');
  return {
    'x-apollo-installation': installationId,
    'x-apollo-timestamp': timestamp,
    'x-apollo-signature': sig,
  };
}

async function runRustSpokeOnce(cfgPath) {
  const { stdout } = await execFileAsync(rustSpokeBin, ['--config', cfgPath, '--once'], {
    encoding: 'utf8',
  });
  return JSON.parse(stdout);
}

// =============================================================================
// Test 1: Merged Hub + Node Spoke + Rust Spoke live E2E for X25519 secrets,
//         0600 materialization, offline config/secret drift & reconnect self-heal,
//         cross-tenant 403, and frozen-entity blocked cache non-poisoning
// =============================================================================
test('W2 Integrated (1): Live Hub + Node & Rust Spokes — X25519 secret resolve, 0600 files, offline drift/reconnect heal with live /health, & blocked non-poisoning', async (t) => {
  assert.equal(existsSync(rustSpokeBin), true, `Expected compiled Rust binary at ${rustSpokeBin}`);
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v13-int-sec-')));
  const operatorToken = 'op-w2-int-sec-12345678';
  const vaultKek = randomBytes(32).toString('hex');

  const hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir: join(dir, 'artifacts'),
    operatorToken,
    vaultKek,
  });
  const { port: hubPort } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${hubPort}`;

  const appSrv = createServer((req, res) => {
    if (req.url === '/health') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, status: 'healthy' }));
    }
    if (req.url === '/metrics') {
      res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' });
      return res.end([
        'apollo_error_rate 0.01',
        'apollo_latency_p95_ms 55',
        'apollo_latency_p99_ms 105',
        'apollo_throughput_rps 220',
        'apollo_memory_mb 384',
        'apollo_cpu_pct 18',
      ].join('\n') + '\n');
    }
    res.writeHead(404);
    res.end();
  });
  const appPort = await listenServer(appSrv);
  const healthUrl = `http://127.0.0.1:${appPort}/health`;
  const metricsUrl = `http://127.0.0.1:${appPort}/metrics`;

  // Guaranteed unreachable port for offline simulation
  const deadSrv = createServer();
  const deadPort = await listenServer(deadSrv);
  await closeServer(deadSrv);
  const deadHubUrl = `http://127.0.0.1:${deadPort}`;

  t.after(async () => {
    await closeServer(appSrv);
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const dApp = sha('w2-int-erp-suite-1.0.0');
  const dAddon = sha('w2-int-billing-addon-1.0.0');
  await hub.registry.registerRelease({ archiveDigest: dApp, solution: 'erp-suite', solutionVersion: '1.0.0', channel: 'release' });
  await hub.registry.registerRelease({ archiveDigest: dAddon, solution: 'billing-addon', solutionVersion: '1.0.0', channel: 'release' });

  const otherKey = makeEd25519();
  const otherX = generateRecipientKeyPair('other-x25519');
  await hub.registry.registerInstallation({
    installationId: 'inst-other-tenant',
    customer: 'other-corp',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'erp-suite',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: dApp,
    publicKeyPem: otherKey.pub,
    encryptionPublicKeyPem: otherX.publicKeyPem,
  });

  for (const mode of ['node', 'rust']) {
    const modeDir = join(dir, mode);
    mkdirSync(modeDir, { recursive: true });
    const instId = `inst-w2-${mode}`;
    const spokeKey = makeEd25519();
    const x25519 = generateRecipientKeyPair(`x25519-${mode}`);
    const secretVal = `TOP_SECRET_DB_PASS_${mode.toUpperCase()}_9942`;
    const desiredCfg = { logLevel: 'info', workers: 4, featureFlags: { slo: true } };
    const desiredCfgDigest = computeConfigDigest(desiredCfg);

    assert.equal((await apiFetch(hubUrl, operatorToken, '/api/v1/installations', {
      method: 'POST',
      body: {
        installationId: instId,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'erp-suite',
        desiredSolutionVersion: '1.0.0',
        desiredArchiveDigest: dApp,
        publicKeyPem: spokeKey.pub,
        encryptionPublicKeyPem: x25519.publicKeyPem,
      },
    })).status, 201);

    // Create entity where entityId !== product (verifying Wave 2 #144 entityId hoisting!)
    assert.equal((await apiFetch(hubUrl, operatorToken, `/api/v1/installations/${instId}/entities`, {
      method: 'POST',
      body: {
        entityId: 'acme-api',
        product: 'erp-suite',
        kind: 'solution',
        channel: 'release',
        desiredVersion: '1.0.0',
        desiredDigest: dApp,
      },
    })).status, 201);

    // Store secret in AES-256-GCM vault and bind to acme-api
    const secRes = await apiFetch(hubUrl, operatorToken, `/api/v1/installations/${instId}/entities/acme-api/secrets`, {
      method: 'POST',
      body: { name: 'DB_PASSWORD', value: secretVal },
    });
    assert.equal(secRes.status, 201);
    assert.equal(secRes.rawText.includes(secretVal), false, 'Vault API must never echo plaintext');

    const cfgRes = await apiFetch(hubUrl, operatorToken, `/api/v1/installations/${instId}/entities/acme-api/config`, {
      method: 'PUT',
      body: {
        configOverrides: desiredCfg,
        secretRefs: [{ name: 'DB_PASSWORD', version: 1, mountPath: 'certs/db.pass' }],
      },
    });
    assert.equal(cfgRes.status, 200);

    // Cross-tenant secret resolution MUST be rejected with 403 secret_forbidden
    const xtBody = JSON.stringify({
      entityId: 'acme-api',
      secretRefs: [{ name: 'DB_PASSWORD', version: 1 }],
      recipientPublicKeyPem: otherX.publicKeyPem,
    });
    const xtRes = await apiFetch(hubUrl, null, '/spoke/v1/secrets/resolve', {
      method: 'POST',
      body: xtBody,
      headers: signSpokeBodyHeaders('inst-other-tenant', xtBody, otherKey.priv),
    });
    assert.equal(xtRes.status, 403, 'Cross-tenant secret resolution must return 403');
    assert.equal(xtRes.body.code, 'secret_forbidden');

    const receiptFile = join(modeDir, 'receipt.json');
    const cacheFile = join(modeDir, 'desired-cache.json');
    const configDir = join(modeDir, 'config');
    const secretsDir = join(modeDir, 'secrets');
    const spokePrivFile = join(modeDir, 'spoke.pem');
    const xPrivFile = join(modeDir, 'x25519.pem');
    writeFileSync(spokePrivFile, spokeKey.priv, { mode: 0o600 });
    writeFileSync(xPrivFile, x25519.privateKeyPem, { mode: 0o600 });
    writeFileSync(receiptFile, JSON.stringify({
      solution: 'erp-suite',
      solutionVersion: '1.0.0',
      digest: dApp,
      health: { status: 'healthy', lastVerifiedAt: new Date().toISOString(), checks: {} },
      blockedReason: null,
    }, null, 2), { mode: 0o600 });

    const runTick = async ({ url = hubUrl, withHealth = true } = {}) => {
      if (mode === 'node') {
        return reconcileOnce({
          hubUrl: url,
          installationId: instId,
          customer: 'acme',
          stage: 'production',
          solution: 'erp-suite',
          receiptFile,
          desiredStateCacheFile: cacheFile,
          offlineReconcile: true,
          configDir,
          secretsDir,
          privateKeyPem: spokeKey.priv,
          decryptionPrivateKeyPem: x25519.privateKeyPem,
          decryptionRecipientId: `x25519-${mode}`,
          ...(withHealth ? { healthUrl } : {}),
          metricsUrl,
        });
      }
      const cfgPath = join(modeDir, `cfg-${url === hubUrl ? 'on' : 'off'}.json`);
      writeFileSync(cfgPath, JSON.stringify({
        hubUrl: url,
        installationId: instId,
        customer: 'acme',
        stage: 'production',
        solution: 'erp-suite',
        receiptFile,
        desiredStateCacheFile: cacheFile,
        offlineReconcile: true,
        configDir,
        secretsDir,
        privateKeyFile: spokePrivFile,
        decryptionKeyFile: xPrivFile,
        decryptionRecipientId: `x25519-${mode}`,
        ...(withHealth ? { healthUrl } : {}),
        metricsUrl,
      }), { mode: 0o600 });
      return runRustSpokeOnce(cfgPath);
    };

    // Tick 1 (online apply_config): X25519 resolve + 0600 materialization + live Prometheus telemetry
    const t1 = await runTick();
    assert.equal(t1.action, 'applied_config', `${mode}: expected applied_config, got ${JSON.stringify(t1)}`);
    const cfgPathOnDisk = join(configDir, 'acme-api', 'config.json');
    const secPathOnDisk = join(secretsDir, 'acme-api', 'certs', 'db.pass');
    assert.equal(sha(readFileSync(cfgPathOnDisk)), desiredCfgDigest);
    assert.equal(readFileSync(secPathOnDisk, 'utf8'), secretVal);
    assert.equal(statSync(cfgPathOnDisk).mode & 0o777, 0o600);
    assert.equal(statSync(secPathOnDisk).mode & 0o777, 0o600);

    // Zero plaintext leakage in receipt, cache, or Hub audit events
    assert.equal(readFileSync(receiptFile, 'utf8').includes(secretVal), false);
    assert.equal(readFileSync(cacheFile, 'utf8').includes(secretVal), false);
    const events = await apiFetch(hubUrl, operatorToken, '/api/v1/events?limit=100');
    assert.equal(events.rawText.includes(secretVal), false);

    // Verify Hub ingested real Prometheus health.metrics from Spoke
    const st1 = await apiFetch(hubUrl, operatorToken, `/api/v1/installations/${instId}`);
    assert.equal(st1.body.drift, 'in_sync');
    assert.equal(st1.body.healthMetrics?.errorRate, 0.01);
    assert.equal(st1.body.healthMetrics?.latencyP99Ms, 105);

    // Tick 2 (online noop: in_sync): clean noop (no phantom 'primary' in desiredStateCacheFile!)
    const t2 = await runTick();
    assert.equal(t2.action, 'noop');
    assert.equal(t2.directive.reason, 'in_sync');
    assert.equal(t2.directive.configOverrides, undefined, 'noop directive must not hoist top-level configOverrides');
    const cacheAfterNoop = JSON.parse(readFileSync(cacheFile, 'utf8'));
    assert.deepEqual(Object.keys(cacheAfterNoop.entities), ['acme-api']);

    // Tick 3 (offline config drift -> atomic self-heal)
    writeFileSync(cfgPathOnDisk, '{"corrupted":true}');
    const t3 = await runTick({ url: deadHubUrl });
    assert.equal(t3.action, 'offline_config_applied', `${mode}: expected offline_config_applied`);
    assert.equal(sha(readFileSync(cfgPathOnDisk)), desiredCfgDigest);
    assert.equal(statSync(cfgPathOnDisk).mode & 0o777, 0o600);

    // Tick 4 (offline secret deletion -> truthful offline_blocked + entity status='secret_drift')
    unlinkSync(secPathOnDisk);
    const t4 = await runTick({ url: deadHubUrl });
    assert.equal(t4.action, 'offline_blocked', `${mode}: expected offline_blocked on secret deletion`);
    assert.equal(t4.reason, 'offline_secret_drift_requires_hub');
    assert.equal(existsSync(secPathOnDisk), false);
    const recAfterSecretDrift = JSON.parse(readFileSync(receiptFile, 'utf8'));
    assert.equal(recAfterSecretDrift.blockedReason, 'offline_secret_drift_requires_hub');
    assert.equal(recAfterSecretDrift.entities['acme-api'].status, 'secret_drift');

    // Tick 5 (reconnect WITH passing 200 /health -> automatic apply_config secret self-heal!)
    const t5 = await runTick({ url: hubUrl, withHealth: true });
    assert.equal(t5.action, 'applied_config', `${mode}: reconnect with 200 /health must trigger apply_config heal`);
    assert.equal(readFileSync(secPathOnDisk, 'utf8'), secretVal);
    assert.equal(statSync(secPathOnDisk).mode & 0o777, 0o600);

    // Tick 6 (online converged noop: blockedReason cleared & healthy)
    const t6 = await runTick({ url: hubUrl, withHealth: true });
    assert.equal(t6.action, 'noop');
    const st6 = await apiFetch(hubUrl, operatorToken, `/api/v1/installations/${instId}`);
    assert.equal(st6.body.drift, 'in_sync');
    assert.equal(st6.body.healthStatus, 'healthy');
    assert.equal(st6.body.blockedReason, null);

    // Tick 7 (frozen second entity -> Hub returns blocked without leaking entities, cache NOT poisoned)
    assert.equal((await apiFetch(hubUrl, operatorToken, `/api/v1/installations/${instId}/entities`, {
      method: 'POST',
      body: {
        entityId: 'acme-billing',
        product: 'billing-addon',
        kind: 'solution',
        channel: 'release',
        desiredVersion: '1.0.0',
        desiredDigest: dAddon,
        configOverrides: { frozenSecretMode: 'should-never-cache' },
      },
    })).status, 201);
    const freezeRes = await apiFetch(hubUrl, operatorToken, '/api/v1/freezes', {
      method: 'POST',
      body: { scope: 'product:billing-addon', reason: 'freeze_addon_check' },
    });
    assert.equal(freezeRes.status, 201);

    const t7 = await runTick({ url: hubUrl, withHealth: true });
    assert.equal(t7.action, 'blocked', `${mode}: frozen entity must produce blocked directive`);
    assert.equal(t7.directive.entities, undefined, 'blocked directive must not leak unapproved entities[]');
    const cacheAfterBlocked = JSON.parse(readFileSync(cacheFile, 'utf8'));
    assert.equal(
      Object.prototype.hasOwnProperty.call(cacheAfterBlocked.entities, 'acme-billing'),
      false,
      `${mode}: blocked directive MUST NOT poison desiredStateCacheFile with frozen entity`,
    );

    // Lift freeze so next mode iteration starts clean
    await apiFetch(hubUrl, operatorToken, `/api/v1/freezes/${freezeRes.body.id}`, { method: 'DELETE' });
  }
});

// =============================================================================
// Test 2: Live Prometheus SLO telemetry scraped by BOTH Node & Rust Spokes ->
//         Hub Canary Wave SLO breach auto-halt, desired restore, pause & auto-recall
// =============================================================================
test('W2 Integrated (2): Live Prometheus SLO breach scraped by Node & Rust Spokes auto-halts wave, restores desired digest, pauses canaries, and auto-recalls', async (t) => {
  assert.equal(existsSync(rustSpokeBin), true, `Expected compiled Rust binary at ${rustSpokeBin}`);
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v13-int-slo-')));
  const operatorToken = 'op-w2-int-slo-12345678';
  const pubKey = makeEd25519();

  const hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir: join(dir, 'artifacts'),
    operatorToken,
    publisherPublicKeys: { 'pub-slo': pubKey.pub },
    requireSignature: true,
  });
  const { port: hubPort } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${hubPort}`;

  let breached = false;
  const appSrv = createServer((req, res) => {
    if (req.url === '/health') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, status: 'healthy' }));
    }
    if (req.url === '/metrics') {
      res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' });
      return res.end(breached
        ? [
          'apollo_error_rate 0.16',
          'apollo_latency_p95_ms 310',
          'apollo_latency_p99_ms 480',
          'apollo_throughput_rps 180',
          'apollo_memory_mb 512',
          'apollo_cpu_pct 45',
        ].join('\n') + '\n'
        : [
          'apollo_error_rate 0.004',
          'apollo_latency_p95_ms 55',
          'apollo_latency_p99_ms 105',
          'apollo_throughput_rps 300',
          'apollo_memory_mb 320',
          'apollo_cpu_pct 20',
        ].join('\n') + '\n');
    }
    res.writeHead(404);
    res.end();
  });
  const appPort = await listenServer(appSrv);
  const healthUrl = `http://127.0.0.1:${appPort}/health`;
  const metricsUrl = `http://127.0.0.1:${appPort}/metrics`;

  t.after(async () => {
    await closeServer(appSrv);
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  // Stage real signed v1.0.0 and v2.0.0 tarballs
  const pkgSrc = join(dir, 'pkg');
  mkdirSync(pkgSrc, { recursive: true });
  writeFileSync(join(pkgSrc, 'version.txt'), '1.0.0\n');
  const tarV1 = join(dir, 'v1.tar.gz');
  const d1 = createTarGz(pkgSrc, tarV1);
  writeFileSync(join(pkgSrc, 'version.txt'), '2.0.0\n');
  const tarV2 = join(dir, 'v2.tar.gz');
  const d2 = createTarGz(pkgSrc, tarV2);

  const sig1 = signReleaseAttestation({
    solution: 'payments',
    solutionVersion: '1.0.0',
    kind: 'solution',
    archiveDigest: d1,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  }, pubKey.priv, 'pub-slo');
  const sig2 = signReleaseAttestation({
    solution: 'payments',
    solutionVersion: '2.0.0',
    kind: 'solution',
    archiveDigest: d2,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  }, pubKey.priv, 'pub-slo');

  assert.equal((await apiFetch(hubUrl, operatorToken, `/api/v1/artifacts/${d1}`, { method: 'PUT', body: readFileSync(tarV1) })).status, 201);
  assert.equal((await apiFetch(hubUrl, operatorToken, `/api/v1/artifacts/${d2}`, { method: 'PUT', body: readFileSync(tarV2) })).status, 201);
  assert.equal((await apiFetch(hubUrl, operatorToken, '/api/v1/releases', { method: 'POST', body: { signatureEnvelope: sig1 } })).status, 201);
  assert.equal((await apiFetch(hubUrl, operatorToken, '/api/v1/releases', { method: 'POST', body: { signatureEnvelope: sig2 } })).status, 201);

  const adapterPath = join(dir, 'slo-adapter.mjs');
  writeFileSync(adapterPath, `#!/usr/bin/env node
const [, , , target, digest] = process.argv;
console.log(JSON.stringify({
  target,
  digest,
  installation: { solution: 'payments', solutionVersion: process.env.MDN_PRODUCT_VERSION || '2.0.0', digest },
}));
`, { mode: 0o755 });
  chmodSync(adapterPath, 0o755);

  const kBase = makeEd25519();
  const kNode = makeEd25519();
  const kRust = makeEd25519();
  const kNext = makeEd25519();

  // Named alphabetically so batch 0 picks 'canary-a-node' & 'canary-b-rust', batch 1 holds 'prod-z-batch1'
  for (const [id, pub] of [
    ['baseline-hold', kBase.pub],
    ['canary-a-node', kNode.pub],
    ['canary-b-rust', kRust.pub],
    ['prod-z-batch1', kNext.pub],
  ]) {
    assert.equal((await apiFetch(hubUrl, operatorToken, '/api/v1/installations', {
      method: 'POST',
      body: {
        installationId: id,
        customer: id,
        stage: 'production',
        channel: 'release',
        desiredSolution: 'payments',
        desiredSolutionVersion: '1.0.0',
        desiredArchiveDigest: d1,
        publicKeyPem: pub,
      },
    })).status, 201);
  }

  const baseReceipt = join(dir, 'base-receipt.json');
  const nodeReceipt = join(dir, 'node-receipt.json');
  const rustReceipt = join(dir, 'rust-receipt.json');
  for (const f of [baseReceipt, nodeReceipt, rustReceipt]) {
    writeFileSync(f, JSON.stringify({
      solution: 'payments',
      solutionVersion: '1.0.0',
      digest: d1,
      health: { status: 'healthy', lastVerifiedAt: new Date().toISOString(), checks: {} },
    }));
  }

  const rustPrivFile = join(dir, 'rust-slo.pem');
  const pubJsonFile = join(dir, 'pub-slo.json');
  const rustCfgFile = join(dir, 'rust-slo.json');
  writeFileSync(rustPrivFile, kRust.priv, { mode: 0o600 });
  writeFileSync(pubJsonFile, JSON.stringify({ 'pub-slo': pubKey.pub }));
  writeFileSync(rustCfgFile, JSON.stringify({
    hubUrl,
    installationId: 'canary-b-rust',
    customer: 'canary-b-rust',
    stage: 'production',
    solution: 'payments',
    adapter: adapterPath,
    receiptFile: rustReceipt,
    archiveCacheDir: join(dir, 'rust-cache'),
    privateKeyFile: rustPrivFile,
    publisherPublicKeyFile: pubJsonFile,
    requirePublisherSignature: true,
    healthUrl,
    metricsUrl,
  }));

  const nodeCfg = {
    hubUrl,
    installationId: 'canary-a-node',
    customer: 'canary-a-node',
    stage: 'production',
    solution: 'payments',
    adapter: adapterPath,
    receiptFile: nodeReceipt,
    archiveCacheDir: join(dir, 'node-cache'),
    privateKeyPem: kNode.priv,
    publisherPublicKeys: { 'pub-slo': pubKey.pub },
    requirePublisherSignature: true,
    healthUrl,
    metricsUrl,
  };

  // Seed healthy baseline heartbeats on v1.0.0 from real Spokes, then pause baseline-hold
  await reconcileOnce({
    hubUrl,
    installationId: 'baseline-hold',
    customer: 'baseline-hold',
    stage: 'production',
    solution: 'payments',
    receiptFile: baseReceipt,
    privateKeyPem: kBase.priv,
    healthUrl,
    metricsUrl,
  });
  await reconcileOnce(nodeCfg);
  await runRustSpokeOnce(rustCfgFile);
  await hub.registry.pause('baseline-hold', 'keep_as_v1_baseline');

  // Create canary wave with SLO policy & autoRecallOnHalt
  const waveRes = await apiFetch(hubUrl, operatorToken, '/api/v1/waves', {
    method: 'POST',
    body: {
      solution: 'payments',
      archiveDigest: d2,
      batchSizes: [2, 10],
      soakSeconds: 0,
      autoRecallOnHalt: true,
      sloPolicy: {
        maxErrorRate: 0.05,
        maxLatencyP99Ms: 250,
        maxLatencyP95Ratio: 2.0,
        minSampleCount: 2,
      },
    },
  });
  assert.equal(waveRes.status, 201);
  const waveId = waveRes.body.id;

  // Tick 1 launches batch 0 -> canary-a-node & canary-b-rust desired becomes d2
  const tick1 = await apiFetch(hubUrl, operatorToken, `/api/v1/waves/${waveId}/tick`, { method: 'POST', body: {} });
  assert.equal(tick1.status, 200);
  assert.equal(tick1.body.state, 'rolling');

  // Flip live Prometheus /metrics to breached state AFTER apply so post-rollout heartbeats report SLO breach!
  // Both Node Spoke & Rust Spoke apply d2 and scrape live breached Prometheus metrics in post-rollout heartbeat!
  breached = true;
  const nodeApplied = await reconcileOnce(nodeCfg);
  assert.equal(nodeApplied.action, 'applied');
  assert.equal(nodeApplied.postReport.health.metrics.errorRate, 0.16);
  assert.equal(nodeApplied.postReport.health.metrics.latencyP99Ms, 480);

  const rustApplied = await runRustSpokeOnce(rustCfgFile);
  assert.equal(rustApplied.action, 'applied');
  assert.equal(rustApplied.postReport.health.metrics.errorRate, 0.16);
  assert.equal(rustApplied.postReport.health.metrics.latencyP99Ms, 480);

  // Tick 2 evaluates live SLO metrics from both Spokes -> MUST halt wave, restore d1, pause canaries, & auto-recall d2!
  const tick2 = await apiFetch(hubUrl, operatorToken, `/api/v1/waves/${waveId}/tick`, { method: 'POST', body: {} });
  assert.equal(tick2.status, 200);
  assert.equal(tick2.body.state, 'halted');
  assert.match(tick2.body.haltReason ?? '', /slo/i);
  assert.equal(tick2.body.sloEvaluation.verdict, 'breach');

  // Verify both breached canaries were restored to prior desired d1 and paused, batch1 untouched, and d2 recalled
  const stNode = await apiFetch(hubUrl, operatorToken, '/api/v1/installations/canary-a-node');
  const stRust = await apiFetch(hubUrl, operatorToken, '/api/v1/installations/canary-b-rust');
  const stNext = await apiFetch(hubUrl, operatorToken, '/api/v1/installations/prod-z-batch1');
  assert.equal(stNode.body.desired.archiveDigest, d1, 'canary-a-node desired must restore to d1');
  assert.equal(stNode.body.paused, true, 'canary-a-node must be paused after SLO breach');
  assert.equal(stRust.body.desired.archiveDigest, d1, 'canary-b-rust desired must restore to d1');
  assert.equal(stRust.body.paused, true, 'canary-b-rust must be paused after SLO breach');
  assert.equal(stNext.body.desired.archiveDigest, d1, 'batch 1 must never advance to breached d2');

  const recallsRes = await apiFetch(hubUrl, operatorToken, '/api/v1/recalls');
  assert.ok(
    recallsRes.body.some((r) => r.archiveDigest === d2),
    `Expected breached release ${d2} to be auto-recalled`,
  );

  const sloReport = await apiFetch(hubUrl, operatorToken, `/api/v1/waves/${waveId}/slo-report`);
  assert.equal(sloReport.status, 200);
  assert.equal(sloReport.body.persistedEvaluation.verdict, 'breach');
  assert.ok(sloReport.body.persistedEvaluation.canary.sampleCount >= 2);
});
