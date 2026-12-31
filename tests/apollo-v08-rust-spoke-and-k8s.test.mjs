import { testDatabase } from './postgres.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { createHash, createPrivateKey, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import { canonicalJson, verifyFleetReportSignature } from '../fleet-report.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { RELEASE_SIGNATURE_FORMAT, signReleaseAttestation } from '../signing.mjs';
import {
  reconcileOnce,
  spokeDefaultMigrationMode,
  startSpokeDaemon,
} from '../spoke.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const spokeManifest = join(repoRoot, 'spoke-rs/Cargo.toml');

// Ensure the static Rust `apollo-spoke` binary is built and up-to-date before tests run.
const rustSpokeBin = join(repoRoot, 'spoke-rs/target/debug/apollo-spoke');
const rustSources = [
  spokeManifest,
  join(repoRoot, 'spoke-rs/Cargo.lock'),
  join(repoRoot, 'spoke-rs/src/lib.rs'),
  join(repoRoot, 'spoke-rs/src/main.rs'),
  join(repoRoot, 'spoke-rs/src/config.rs'),
  join(repoRoot, 'spoke-rs/src/crypto.rs'),
  join(repoRoot, 'spoke-rs/src/probes.rs'),
  join(repoRoot, 'spoke-rs/src/reconcile.rs'),
];
const binMtime = existsSync(rustSpokeBin) ? statSync(rustSpokeBin).mtimeMs : 0;
const needsRustBuild = !binMtime || rustSources.some(src => statSync(src).mtimeMs > binMtime);
if (needsRustBuild) {
  execFileSync('cargo', ['build', '--manifest-path', spokeManifest, '--locked'], {
    cwd: repoRoot,
    stdio: 'inherit',
  });
}
assert.ok(existsSync(rustSpokeBin), 'Compiled apollo-spoke binary must exist');

function sha256(bufOrStr) {
  return createHash('sha256').update(bufOrStr).digest('hex');
}

function makeEd25519() {
  const kp = generateKeyPairSync('ed25519');
  return {
    priv: kp.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    pub: kp.publicKey.export({ type: 'spki', format: 'pem' }),
  };
}

function signCustomEnvelope(payloadFields, privateKeyPem, keyId = 'ci-publisher') {
  const payload = {
    format: RELEASE_SIGNATURE_FORMAT,
    channel: 'release',
    foundryVersion: null,
    dependencies: {},
    compatibility: null,
    migration: null,
    signedAt: new Date().toISOString(),
    ...payloadFields,
  };
  const sig = cryptoSign(
    null,
    Buffer.from(canonicalJson(payload), 'utf8'),
    createPrivateKey(privateKeyPem),
  ).toString('base64');
  return {
    ...payload,
    signature: {
      algorithm: 'ed25519',
      keyId,
      value: sig,
    },
  };
}

function listenServer(srv) {
  return new Promise((resolvePromise, rejectPromise) => {
    srv.once('error', rejectPromise);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolvePromise(addr.port);
    });
  });
}

function closeServer(srv) {
  return new Promise(resolvePromise => {
    if (!srv) return resolvePromise();
    srv.closeAllConnections?.();
    srv.close(() => resolvePromise());
  });
}

test('v0.8 Rust apollo-spoke E2E against live Hub: Ed25519 heartbeat, streaming multi-MB pull, multi-step apply_plan, probes, cache GC, and daemon SIGTERM', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v08-rust-e2e-')));
  let hub;
  let probeSrv;
  let daemonChild;
  t.after(async () => {
    if (daemonChild && daemonChild.exitCode === null && daemonChild.signalCode === null) {
      daemonChild.kill('SIGTERM');
      await new Promise(r => daemonChild.once('exit', r));
    }
    if (hub) await hub.close();
    await closeServer(probeSrv);
    rmSync(dir, { recursive: true, force: true });
  });

  const publisher = makeEd25519();
  const spokeKeys = makeEd25519();
  const adminToken = 'apollo-v08-admin-token-0123456789abcdef';
  const artifactDir = join(dir, 'artifacts');
  const cacheDir = join(dir, 'cache');
  mkdirSync(artifactDir, { recursive: true });
  mkdirSync(cacheDir, { recursive: true });

  // Build >1.5 MiB deterministic payload to exercise chunked 64 KiB streaming SHA-256 verification.
  const foundryBytes = Buffer.alloc(512 * 1024, 0x41);
  const eigosV2Bytes = Buffer.alloc(1536 * 1024, 0x42);
  const dFoundry = sha256(foundryBytes);
  const dEigosV1 = sha256('eigos-v0.7.0-initial');
  const dEigosV2 = sha256(eigosV2Bytes);
  writeFileSync(join(artifactDir, `${dFoundry}.tar.gz`), foundryBytes);
  writeFileSync(join(artifactDir, `${dEigosV2}.tar.gz`), eigosV2Bytes);

  // Seed cacheDir with 3 older archives + v1 archive to verify cache GC preserves pinned digests.
  writeFileSync(join(cacheDir, `${dEigosV1}.tar.gz`), 'eigos-v0.7.0-initial');
  const staleDigests = ['1'.repeat(64), '2'.repeat(64), '3'.repeat(64)];
  staleDigests.forEach((d, idx) => {
    const p = join(cacheDir, `${d}.tar.gz`);
    writeFileSync(p, `old-${idx}`);
    const past = new Date(Date.now() - (idx + 10) * 60_000);
    utimesSync(p, past, past);
  });

  let activeOntologyRelease = 'ont-0.7.0';
  probeSrv = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, ontologyRelease: activeOntologyRelease }));
  });
  const probePort = await listenServer(probeSrv);

  hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir,
    operatorToken: adminToken,
    publisherPublicKeys: { 'pub-v08': publisher.pub },
    requireSignature: true,
  });
  const { port: hubPort } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${hubPort}`;

  const opFetch = async (path, init = {}) => {
    const res = await fetch(`${hubUrl}${path}`, {
      ...init,
      headers: {
        authorization: `Bearer ${adminToken}`,
        'content-type': 'application/json',
        ...(init.headers ?? {}),
      },
    });
    return { status: res.status, body: await res.json() };
  };

  const sigFoundry = signReleaseAttestation({
    solution: 'mdn-foundry',
    solutionVersion: '0.13.0',
    kind: 'engine',
    archiveDigest: dFoundry,
    channel: 'release',
    migration: { mode: 'online', reversible: true, backoffFactor: 0.000001, minEpsilon: 1e-7 },
  }, publisher.priv, 'pub-v08');

  const sigEigosV2 = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '0.8.0',
    kind: 'solution',
    archiveDigest: dEigosV2,
    channel: 'release',
    foundryVersion: '0.13.0',
    dependencies: { 'mdn-foundry': '>=0.13.0 <1.0.0' },
    migration: { mode: 'online', reversible: true },
  }, publisher.priv, 'pub-v08');

  assert.equal((await opFetch('/api/v1/releases', { method: 'POST', body: JSON.stringify({ signatureEnvelope: sigFoundry }) })).status, 201);
  assert.equal((await opFetch('/api/v1/releases', { method: 'POST', body: JSON.stringify({ signatureEnvelope: sigEigosV2 }) })).status, 201);

  assert.equal((await opFetch('/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'rs-prod-1',
      customer: 'acme',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '0.8.0',
      desiredArchiveDigest: dEigosV2,
      components: {
        'mdn-foundry': { version: '0.12.0' },
        eigos: { version: '0.7.0', archiveDigest: dEigosV1, kind: 'solution' },
      },
      publicKeyPem: spokeKeys.pub,
    }),
  })).status, 201);

  // Proxy HTTP server in front of probeSrv that switches ontologyRelease when adapter writes marker file.
  const ontologyFile = join(dir, 'active-ontology.txt');
  writeFileSync(ontologyFile, 'ont-0.7.0');
  await closeServer(probeSrv);
  probeSrv = createServer((_req, res) => {
    const rel = readFileSync(ontologyFile, 'utf8').trim();
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, ontologyRelease: rel }));
  });
  const liveProbePort = await listenServer(probeSrv);

  const adapterLog = join(dir, 'adapter.log');
  const adapterScript = join(dir, 'adapter.sh');
  writeFileSync(adapterScript, `#!/usr/bin/env node
const fs = require('node:fs');
const [op, target, digest, archivePath] = process.argv.slice(2);
const size = fs.statSync(archivePath).size;
fs.appendFileSync(${JSON.stringify(adapterLog)}, [
  op,
  target,
  process.env.MDN_PRODUCT_NAME,
  process.env.MDN_PRODUCT_KIND,
  process.env.MDN_MIGRATION_MODE,
  digest,
  size,
].join('|') + '\\n');
let rel = ${JSON.stringify('ont-0.7.0')};
if (process.env.MDN_PRODUCT_NAME === 'eigos') {
  rel = 'ont-0.8.0';
  fs.writeFileSync(${JSON.stringify(ontologyFile)}, rel);
}
console.log(JSON.stringify({
  target,
  digest,
  installation: {
    instance: target,
    storage: 'pg',
    release: rel,
    projection: 'proj-v08',
    bindings: 'bind-v08',
    runtime: 'rt-v08',
  },
}));
`, { mode: 0o755 });

  const receiptFile = join(dir, 'receipt.json');
  writeFileSync(receiptFile, JSON.stringify({
    solution: 'eigos',
    solutionVersion: '0.7.0',
    digest: dEigosV1,
    release: 'ont-0.7.0',
    projection: 'proj-v07',
    components: {
      'mdn-foundry': { version: '0.12.0' },
      eigos: { version: '0.7.0', archiveDigest: dEigosV1, kind: 'solution' },
    },
  }, null, 2));

  const spokeKeyFile = join(dir, 'spoke.key.pem');
  const pubKeyringFile = join(dir, 'publisher-keyring.json');
  writeFileSync(spokeKeyFile, spokeKeys.priv, { mode: 0o600 });
  writeFileSync(pubKeyringFile, JSON.stringify({ 'pub-v08': publisher.pub }));

  const spokeConfigPath = join(dir, 'spoke.json');
  writeFileSync(spokeConfigPath, JSON.stringify({
    hubUrl,
    installationId: 'rs-prod-1',
    customer: 'acme',
    stage: 'production',
    target: 'rs-prod-1',
    solution: 'eigos',
    adapter: adapterScript,
    receiptFile,
    archiveCacheDir: cacheDir,
    maxCachedArchives: 2,
    privateKeyFile: spokeKeyFile,
    publisherPublicKeyFile: pubKeyringFile,
    requirePublisherSignature: true,
    rollbackOnFailure: true,
    healthProbes: {
      http: [{
        name: 'gateway',
        url: `http://127.0.0.1:${liveProbePort}/health`,
        timeoutMs: 3000,
        expectOntologyRelease: true,
      }],
      commands: [{
        name: 'local-true',
        command: process.execPath,
        args: ['-e', 'process.exit(0)'],
        timeoutMs: 3000,
      }],
    },
  }, null, 2));

  const { stdout } = await execFileAsync(rustSpokeBin, ['--config', spokeConfigPath, '--once']);
  const out = JSON.parse(stdout);
  assert.equal(out.action, 'applied_plan');
  assert.equal(out.appliedReceipts.length, 2);
  assert.equal(out.postReport.health.status, 'healthy');
  assert.equal(out.postReport.actual.solutionVersion, '0.8.0');
  assert.equal(out.postReport.actual.archiveDigest, dEigosV2);
  assert.equal(out.postReport.actual.foundryVersion, '0.13.0');
  assert.equal(out.postReport.actual.ontologyRelease, 'ont-0.8.0');
  assert.equal(verifyFleetReportSignature(out.postReport, spokeKeys.pub), true);

  // Verify adapter ran both steps in solver order with exact streamed byte sizes.
  const logLines = readFileSync(adapterLog, 'utf8').trim().split('\n');
  assert.deepEqual(logLines, [
    `apply|rs-prod-1|mdn-foundry|engine|online|${dFoundry}|${foundryBytes.length}`,
    `apply|rs-prod-1|eigos|solution|online|${dEigosV2}|${eigosV2Bytes.length}`,
  ]);

  // Verify receipt.json has 0o600 permissions and updated state.
  const receiptStat = statSync(receiptFile);
  assert.equal(receiptStat.mode & 0o777, 0o600);
  const persistedReceipt = JSON.parse(readFileSync(receiptFile, 'utf8'));
  assert.equal(persistedReceipt.solutionVersion, '0.8.0');
  assert.equal(persistedReceipt.health.status, 'healthy');

  // Verify cache GC kept v1 + v2 (2 pinned archives == maxCachedArchives: 2) and pruned stale digests + foundry unpinned.
  assert.equal(existsSync(join(cacheDir, `${dEigosV1}.tar.gz`)), true);
  assert.equal(existsSync(join(cacheDir, `${dEigosV2}.tar.gz`)), true);
  for (const stale of staleDigests) {
    assert.equal(existsSync(join(cacheDir, `${stale}.tar.gz`)), false);
  }

  // Verify Hub marks installation in_sync and healthy.
  const statusRes = await opFetch('/api/v1/installations');
  const inst = statusRes.body.find(i => i.installationId === 'rs-prod-1');
  assert.equal(inst.drift, 'in_sync');
  assert.equal(inst.healthStatus, 'healthy');

  // Verify `--daemon` mode ticks cleanly and shuts down on SIGTERM.
  daemonChild = spawn(rustSpokeBin, ['--config', spokeConfigPath, '--daemon', '--interval-ms=150'], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const firstDaemonLine = await new Promise((resolvePromise, rejectPromise) => {
    let buf = '';
    daemonChild.stdout.on('data', chunk => {
      buf += chunk.toString('utf8');
      const nl = buf.indexOf('\n');
      if (nl >= 0) resolvePromise(buf.slice(0, nl));
    });
    daemonChild.once('error', rejectPromise);
  });
  const daemonTick = JSON.parse(firstDaemonLine);
  assert.equal(daemonTick.action, 'noop');
  assert.equal(daemonTick.reason, 'in_sync');
  daemonChild.kill('SIGTERM');
  const exitCode = await new Promise(r => daemonChild.once('exit', r));
  assert.equal(exitCode, 0);
});

test('v0.8 Non-blocking rollout state machine: background heartbeat keepalive prevents stale_spoke wave halts & daemon inFlight mutex prevents overlap', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v08-keepalive-')));
  let hub;
  let jsDaemon;
  t.after(async () => {
    if (jsDaemon) jsDaemon.stop();
    if (hub) await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const publisher = makeEd25519();
  const rsKey = makeEd25519();
  const jsKey = makeEd25519();
  const adminToken = 'apollo-v08-wave-token-0123456789abcdef';
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });

  const v1Digest = sha256('wave-v1');
  const v2Bytes = Buffer.from('wave-v2-archive-payload');
  const v2Digest = sha256(v2Bytes);
  writeFileSync(join(artifactDir, `${v2Digest}.tar.gz`), v2Bytes);

  hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir,
    operatorToken: adminToken,
    publisherPublicKeys: publisher.pub,
    requireSignature: true,
    defaultHeartbeatTimeoutSeconds: 1, // Aggressive 1-second stale timeout!
  });
  const { port: hubPort } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${hubPort}`;

  const opFetch = async (path, init = {}) => {
    const res = await fetch(`${hubUrl}${path}`, {
      ...init,
      headers: {
        authorization: `Bearer ${adminToken}`,
        'content-type': 'application/json',
        ...(init.headers ?? {}),
      },
    });
    return { status: res.status, body: await res.json() };
  };

  const sigV2 = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '0.8.0',
    kind: 'solution',
    archiveDigest: v2Digest,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  }, publisher.priv, 'pub-wave');
  assert.equal((await opFetch('/api/v1/releases', { method: 'POST', body: JSON.stringify({ signatureEnvelope: sigV2 }) })).status, 201);

  for (const [id, pub] of [['ka-rs-1', rsKey.pub], ['ka-js-1', jsKey.pub]]) {
    assert.equal((await opFetch('/api/v1/installations', {
      method: 'POST',
      body: JSON.stringify({
        installationId: id,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '0.7.0',
        desiredArchiveDigest: v1Digest,
        heartbeatTimeoutSeconds: 1,
        publicKeyPem: pub,
      }),
    })).status, 201);
  }

  // Seed initial healthy reports so both targets enter the wave cleanly.
  const slowAdapterCountFile = join(dir, 'adapter-concurrency.log');
  const slowAdapter = join(dir, 'slow-adapter.cjs');
  writeFileSync(slowAdapter, `#!/usr/bin/env node
const fs = require('node:fs');
const [op, target, digest] = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(slowAdapterCountFile)}, 'START:' + target + ':' + Date.now() + '\\n');
setTimeout(() => {
  fs.appendFileSync(${JSON.stringify(slowAdapterCountFile)}, 'END:' + target + ':' + Date.now() + '\\n');
  console.log(JSON.stringify({
    target,
    digest,
    installation: { instance: target, storage: 'pg', release: 'rel-0.8.0', projection: 'p', bindings: 'b', runtime: 'r' },
  }));
}, 900);
`, { mode: 0o755 });

  const rsReceipt = join(dir, 'rs-receipt.json');
  const jsReceipt = join(dir, 'js-receipt.json');
  for (const rf of [rsReceipt, jsReceipt]) {
    writeFileSync(rf, JSON.stringify({
      solution: 'eigos',
      solutionVersion: '0.7.0',
      digest: v1Digest,
      release: 'rel-0.7.0',
      health: { status: 'healthy', lastVerifiedAt: new Date().toISOString() },
    }));
  }

  const rsKeyPath = join(dir, 'rs.pem');
  const pubKeyPath = join(dir, 'pub.pem');
  writeFileSync(rsKeyPath, rsKey.priv, { mode: 0o600 });
  writeFileSync(pubKeyPath, publisher.pub);

  const rsCfgPath = join(dir, 'rs-spoke.json');
  writeFileSync(rsCfgPath, JSON.stringify({
    hubUrl,
    installationId: 'ka-rs-1',
    customer: 'acme',
    stage: 'production',
    target: 'ka-rs-1',
    solution: 'eigos',
    adapter: slowAdapter,
    receiptFile: rsReceipt,
    privateKeyFile: rsKeyPath,
    publisherPublicKeyFile: pubKeyPath,
    requirePublisherSignature: true,
    healthStatus: 'healthy',
    intervalMs: 120,
    heartbeatKeepaliveMs: 120,
  }));

  // Initial sync heartbeats before wave starts.
  await execFileAsync(rustSpokeBin, ['--config', rsCfgPath, '--once']);
  await reconcileOnce({
    hubUrl,
    installationId: 'ka-js-1',
    customer: 'acme',
    stage: 'production',
    target: 'ka-js-1',
    solution: 'eigos',
    adapter: slowAdapter,
    receiptFile: jsReceipt,
    privateKeyPem: jsKey.priv,
    publisherPublicKeys: publisher.pub,
    requirePublisherSignature: true,
    healthStatus: 'healthy',
  });

  // Create and start an autonomous rollout wave across both installations in batch 0.
  const waveRes = await opFetch('/api/v1/waves', {
    method: 'POST',
    body: JSON.stringify({
      solution: 'eigos',
      solutionVersion: '0.8.0',
      archiveDigest: v2Digest,
      batchSizes: [2],
      soakSeconds: 0,
    }),
  });
  assert.equal(waveRes.status, 201);
  const waveId = waveRes.body.id;

  // Activate batch 0 via reconciler tick.
  await hub.reconciler.reconcileTick();

  // Launch BOTH Rust apollo-spoke (--daemon --interval-ms=100) AND Node startSpokeDaemon concurrently
  // while ticking Hub reconciler every 220ms — exercising Rust try_lock_owned() inFlight guard + immediate SIGTERM!
  const rsDaemonProc = spawn(rustSpokeBin, ['--config', rsCfgPath, '--daemon', '--interval-ms=100'], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const rsRolloutPromise = new Promise((resolvePromise, rejectPromise) => {
    let stdoutBuf = '';
    rsDaemonProc.stdout.on('data', chunk => {
      stdoutBuf += chunk.toString('utf8');
      const nl = stdoutBuf.indexOf('\n');
      if (nl >= 0) {
        resolvePromise({ stdout: stdoutBuf.slice(0, nl) });
      }
    });
    rsDaemonProc.once('error', rejectPromise);
  });

  const jsResults = [];
  const jsErrors = [];
  jsDaemon = startSpokeDaemon({
    hubUrl,
    installationId: 'ka-js-1',
    customer: 'acme',
    stage: 'production',
    target: 'ka-js-1',
    solution: 'eigos',
    adapter: slowAdapter,
    receiptFile: jsReceipt,
    privateKeyPem: jsKey.priv,
    publisherPublicKeys: publisher.pub,
    requirePublisherSignature: true,
    healthStatus: 'healthy',
    intervalMs: 100,
    heartbeatKeepaliveMs: 120,
  }, {
    onResult: r => jsResults.push(r),
    onError: e => jsErrors.push(e),
  });

  const staleObservations = [];
  const reconcilerLoop = (async () => {
    for (let i = 0; i < 4; i++) {
      await new Promise(r => setTimeout(r, 230));
      const tickSummary = await hub.reconciler.reconcileTick();
      staleObservations.push(...tickSummary.staleInstallations);
    }
  })();

  const [rsExec] = await Promise.all([rsRolloutPromise, jsDaemon.initialPromise, reconcilerLoop]);
  jsDaemon.stop();
  rsDaemonProc.kill('SIGTERM');
  const rsDaemonExit = await new Promise(r => rsDaemonProc.once('exit', r));
  assert.equal(rsDaemonExit, 0);

  assert.equal(jsErrors.length, 0);
  assert.equal(JSON.parse(rsExec.stdout).action, 'applied');
  assert.equal(jsResults[0]?.action, 'applied');
  assert.ok(jsDaemon.getSkippedTicks() >= 3, `Expected inFlight mutex to skip overlapping ticks, got ${jsDaemon.getSkippedTicks()}`);

  // Neither spoke went stale during the 900ms adapter run despite 1s timeout and 4 reconciler ticks!
  assert.deepEqual(staleObservations, []);

  // Verify adapter only ran ONCE for ka-js-1 (no overlapping daemon execution).
  const concurrencyEvents = readFileSync(slowAdapterCountFile, 'utf8').trim().split('\n');
  assert.equal(concurrencyEvents.filter(l => l.startsWith('START:ka-js-1:')).length, 1);
  assert.equal(concurrencyEvents.filter(l => l.startsWith('START:ka-rs-1:')).length, 1);

  // Verify background keepalive reports (_rolloutInProgress) were actually ingested into Hub!
  const allEvents = await hub.registry.listEvents({ limit: 100 });
  const rsIngested = allEvents.filter(e => e.installationId === 'ka-rs-1' && e.kind === 'report_ingested');
  const jsIngested = allEvents.filter(e => e.installationId === 'ka-js-1' && e.kind === 'report_ingested');
  // Initial pre-wave + rollout pre-heartbeat + >=3 keepalive heartbeats + post-rollout heartbeat >= 5
  assert.ok(rsIngested.length >= 5, `Expected >=5 ingested reports for ka-rs-1 (with keepalives), got ${rsIngested.length}`);
  assert.ok(jsIngested.length >= 5, `Expected >=5 ingested reports for ka-js-1 (with keepalives), got ${jsIngested.length}`);

  // Final reconciler tick completes the wave!
  await hub.reconciler.reconcileTick();
  const finalWave = await hub.registry.getWave(waveId);
  assert.equal(finalWave.state, 'completed');
  assert.equal(finalWave.haltReason, null);
});

test('v0.8 Auto-rollback on post-apply probe failure in both spoke-rs & spoke.mjs', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v08-rollback-')));
  let hub;
  let badProbeSrv;
  t.after(async () => {
    if (hub) await hub.close();
    await closeServer(badProbeSrv);
    rmSync(dir, { recursive: true, force: true });
  });

  const publisher = makeEd25519();
  const rsKey = makeEd25519();
  const jsKey = makeEd25519();
  const adminToken = 'apollo-v08-rb-token-0123456789abcdef';
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });

  const dGood = sha256('good-v0.7.0');
  const dBad = sha256('bad-v0.8.0');
  writeFileSync(join(artifactDir, `${dBad}.tar.gz`), 'bad-v0.8.0');

  const activeDigests = new Map([
    ['rb-rs', dGood],
    ['rb-js', dGood],
  ]);

  badProbeSrv = createServer((req, res) => {
    const id = req.url.slice(1);
    if (activeDigests.get(id) === dBad) {
      res.writeHead(503, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'crashloop_after_upgrade' }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  const probePort = await listenServer(badProbeSrv);

  // Local HTTP state tracker so adapter updates activeDigests via file.
  const stateFilesDir = join(dir, 'active-state');
  mkdirSync(stateFilesDir, { recursive: true });
  writeFileSync(join(stateFilesDir, 'rb-rs'), dGood);
  writeFileSync(join(stateFilesDir, 'rb-js'), dGood);

  await closeServer(badProbeSrv);
  badProbeSrv = createServer((req, res) => {
    const id = req.url.slice(1);
    const cur = readFileSync(join(stateFilesDir, id), 'utf8').trim();
    if (cur === dBad) {
      res.writeHead(503, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'crashloop_after_upgrade' }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  const livePort = await listenServer(badProbeSrv);

  hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir,
    operatorToken: adminToken,
    publisherPublicKeys: publisher.pub,
    requireSignature: true,
  });
  const { port: hubPort } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${hubPort}`;

  const opFetch = async (path, init = {}) => {
    const res = await fetch(`${hubUrl}${path}`, {
      ...init,
      headers: {
        authorization: `Bearer ${adminToken}`,
        'content-type': 'application/json',
        ...(init.headers ?? {}),
      },
    });
    return { status: res.status, body: await res.json() };
  };

  const sigBad = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '0.8.0-bad',
    kind: 'solution',
    archiveDigest: dBad,
    channel: 'release',
  }, publisher.priv, 'ci');
  assert.equal((await opFetch('/api/v1/releases', { method: 'POST', body: JSON.stringify({ signatureEnvelope: sigBad }) })).status, 201);

  for (const [id, pub] of [['rb-rs', rsKey.pub], ['rb-js', jsKey.pub]]) {
    assert.equal((await opFetch('/api/v1/installations', {
      method: 'POST',
      body: JSON.stringify({
        installationId: id,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '0.8.0-bad',
        desiredArchiveDigest: dBad,
        publicKeyPem: pub,
      }),
    })).status, 201);
  }

  const rbLog = join(dir, 'rb.log');
  const adapter = join(dir, 'rb-adapter.cjs');
  writeFileSync(adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const [op, target, digest, archivePath] = process.argv.slice(2);
fs.writeFileSync(path.join(${JSON.stringify(stateFilesDir)}, target), digest);
fs.appendFileSync(${JSON.stringify(rbLog)}, [target, digest, process.env.MDN_ROLLBACK || 'false', fs.existsSync(archivePath)].join('|') + '\\n');
console.log(JSON.stringify({
  target,
  digest,
  installation: { instance: target, storage: 'pg', release: 'rel-' + digest.slice(0, 6), projection: 'p', bindings: 'b', runtime: 'r' },
}));
`, { mode: 0o755 });

  for (const [id, keyPair, isRust] of [['rb-rs', rsKey, true], ['rb-js', jsKey, false]]) {
    const cacheDir = join(dir, `cache-${id}`);
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(join(cacheDir, `${dGood}.tar.gz`), 'good-v0.7.0');
    const receiptFile = join(dir, `receipt-${id}.json`);
    writeFileSync(receiptFile, JSON.stringify({
      solution: 'eigos',
      solutionVersion: '0.7.0',
      digest: dGood,
      release: `rel-${dGood.slice(0, 6)}`,
    }));

    let result;
    if (isRust) {
      const kp = join(dir, `${id}.pem`);
      const pp = join(dir, `${id}-pub.pem`);
      const cp = join(dir, `${id}-cfg.json`);
      writeFileSync(kp, keyPair.priv, { mode: 0o600 });
      writeFileSync(pp, publisher.pub);
      writeFileSync(cp, JSON.stringify({
        hubUrl,
        installationId: id,
        customer: 'acme',
        stage: 'production',
        target: id,
        solution: 'eigos',
        adapter,
        receiptFile,
        archiveCacheDir: cacheDir,
        privateKeyFile: kp,
        publisherPublicKeyFile: pp,
        requirePublisherSignature: true,
        rollbackOnFailure: true,
        healthUrl: `http://127.0.0.1:${livePort}/${id}`,
      }));
      const { stdout } = await execFileAsync(rustSpokeBin, ['--config', cp, '--once']);
      result = JSON.parse(stdout);
    } else {
      result = await reconcileOnce({
        hubUrl,
        installationId: id,
        customer: 'acme',
        stage: 'production',
        target: id,
        solution: 'eigos',
        adapter,
        receiptFile,
        archiveCacheDir: cacheDir,
        privateKeyPem: keyPair.priv,
        publisherPublicKeys: publisher.pub,
        requirePublisherSignature: true,
        rollbackOnFailure: true,
        healthUrl: `http://127.0.0.1:${livePort}/${id}`,
      });
    }

    assert.equal(result.action, 'rolled_back');
    assert.equal(result.postReport.health.status, 'degraded');
    assert.equal(result.postReport.actual.archiveDigest, dGood);
    assert.match(result.postReport.blockedReason, /^auto_rolled_back:/);
    assert.equal(readFileSync(join(stateFilesDir, id), 'utf8').trim(), dGood);
  }

  const logEntries = readFileSync(rbLog, 'utf8').trim().split('\n');
  assert.deepEqual(logEntries, [
    `rb-rs|${dBad}|false|true`,
    `rb-rs|${dGood}|true|true`,
    `rb-js|${dBad}|false|true`,
    `rb-js|${dGood}|true|true`,
  ]);
});

test('v0.8 MDN_OCI_IMAGE signed directive forwarding (OCI-only without .tar.gz), agent/agent-pack kinds, and offline VM mdn-rollout', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v08-oci-vm-')));
  let mockHubSrv;
  t.after(async () => {
    await closeServer(mockHubSrv);
    rmSync(dir, { recursive: true, force: true });
  });

  assert.equal(spokeDefaultMigrationMode('agent-pack'), 'online');
  assert.equal(spokeDefaultMigrationMode('agent'), 'maintenance');

  const publisher = makeEd25519();
  const spokeKey = makeEd25519();
  const dAgent = sha256('mdn-agents-v0.8.0-image-manifest');
  const ociImage = `ghcr.io/proerror77/mdn-agents@sha256:${sha256('oci-layer-manifest')}`;
  const dAgentPack = sha256('agent-pack-skills-v1');

  const signedOciEnvelope = signCustomEnvelope({
    solution: 'mdn-agents',
    solutionVersion: '0.8.0',
    kind: 'agent',
    archiveDigest: dAgent,
    ociImage,
    migration: { mode: 'online', reversible: true },
  }, publisher.priv, 'pub-oci');

  const signedPackEnvelope = signCustomEnvelope({
    solution: 'ops-skill-pack',
    solutionVersion: '1.1.0',
    kind: 'agent-pack',
    archiveDigest: dAgentPack,
    migration: null, // Default migration mode for agent-pack must resolve to 'online'!
  }, publisher.priv, 'pub-oci');

  let currentDirective = null;
  let artifactDownloads = 0;
  mockHubSrv = createServer(async (req, res) => {
    if (req.method === 'POST' && req.url === '/spoke/v1/heartbeat') {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const report = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      assert.equal(verifyFleetReportSignature(report, spokeKey.pub), true);
      const directive = currentDirective ?? { action: 'noop', reason: 'in_sync' };
      currentDirective = { action: 'noop', reason: 'in_sync' };
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ingested: { ok: true }, directive }));
      return;
    }
    if (req.method === 'GET' && req.url === `/spoke/v1/artifacts/${dAgentPack}`) {
      artifactDownloads += 1;
      res.writeHead(200, { 'content-type': 'application/gzip' });
      res.end('agent-pack-skills-v1');
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });
  const hubPort = await listenServer(mockHubSrv);
  const hubUrl = `http://127.0.0.1:${hubPort}`;

  const envLog = join(dir, 'oci-env.log');
  const ociAdapter = join(dir, 'oci-adapter.cjs');
  writeFileSync(ociAdapter, `#!/usr/bin/env node
const fs = require('node:fs');
const [op, target, digest, archivePath] = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(envLog)}, JSON.stringify({
  op,
  target,
  digest,
  archivePath,
  ociImage: process.env.MDN_OCI_IMAGE ?? null,
  kind: process.env.MDN_PRODUCT_KIND,
  mode: process.env.MDN_MIGRATION_MODE,
}) + '\\n');
console.log(JSON.stringify({
  target,
  digest,
  installation: { instance: target, storage: 'pg', release: 'rel-oci', projection: 'p', bindings: 'b', runtime: 'r' },
}));
`, { mode: 0o755 });

  // 1. Rust apollo-spoke: OCI-only directive (artifactPath: null + signed ociImage) -> zero .tar.gz download!
  const kp = join(dir, 'spoke.pem');
  const pp = join(dir, 'pub.pem');
  const cp = join(dir, 'cfg.json');
  writeFileSync(kp, spokeKey.priv, { mode: 0o600 });
  writeFileSync(pp, publisher.pub);
  writeFileSync(cp, JSON.stringify({
    hubUrl,
    installationId: 'k8s-spoke-1',
    customer: 'acme',
    stage: 'production',
    target: 'k8s-spoke-1',
    solution: 'mdn-agents',
    adapter: ociAdapter,
    privateKeyFile: kp,
    publisherPublicKeyFile: pp,
    requirePublisherSignature: true,
  }));

  const baseOciDirective = {
    action: 'apply',
    reason: 'rollout_permitted',
    kind: 'agent',
    product: 'mdn-agents',
    productVersion: '0.8.0',
    solution: 'mdn-agents',
    solutionVersion: '0.8.0',
    archiveDigest: dAgent,
    artifactPath: null,
    ociImage,
    migrationMode: 'online',
    releaseSignature: signedOciEnvelope,
  };
  currentDirective = { ...baseOciDirective };
  const rsOut = JSON.parse((await execFileAsync(rustSpokeBin, ['--config', cp, '--once'])).stdout);
  assert.equal(rsOut.action, 'applied');
  assert.equal(artifactDownloads, 0, 'OCI-only directive must not download a dummy .tar.gz');

  // 2. Tampered ociImage in directive must be rejected by both spoke-rs and spoke.mjs!
  const tamperedDirective = {
    ...baseOciDirective,
    ociImage: `ghcr.io/evil/rogue@sha256:${'f'.repeat(64)}`,
  };
  currentDirective = tamperedDirective;
  await assert.rejects(
    execFileAsync(rustSpokeBin, ['--config', cp, '--once']),
    /ociImage/i,
  );
  currentDirective = tamperedDirective;
  await assert.rejects(
    reconcileOnce({
      hubUrl,
      installationId: 'k8s-spoke-1',
      customer: 'acme',
      stage: 'production',
      target: 'k8s-spoke-1',
      solution: 'mdn-agents',
      adapter: ociAdapter,
      privateKeyPem: spokeKey.priv,
      publisherPublicKeys: publisher.pub,
      requirePublisherSignature: true,
    }),
    /ociImage/i,
  );

  // 3. spoke.mjs: OCI-only apply + hot small-package `agent-pack` apply (defaultMigrationMode -> 'online')
  currentDirective = {
    action: 'apply',
    reason: 'rollout_permitted',
    kind: 'agent',
    product: 'mdn-agents',
    productVersion: '0.8.0',
    solution: 'mdn-agents',
    solutionVersion: '0.8.0',
    archiveDigest: dAgent,
    artifactPath: null,
    ociImage,
    migrationMode: 'online',
    releaseSignature: signedOciEnvelope,
  };
  const jsOciOut = await reconcileOnce({
    hubUrl,
    installationId: 'k8s-spoke-1',
    customer: 'acme',
    stage: 'production',
    target: 'k8s-spoke-1',
    solution: 'mdn-agents',
    adapter: ociAdapter,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: publisher.pub,
    requirePublisherSignature: true,
  });
  assert.equal(jsOciOut.action, 'applied');
  assert.equal(artifactDownloads, 0);

  currentDirective = {
    action: 'apply',
    reason: 'hot_package_permitted',
    kind: 'agent-pack',
    product: 'ops-skill-pack',
    productVersion: '1.1.0',
    solution: 'mdn-agents',
    solutionVersion: '1.1.0',
    archiveDigest: dAgentPack,
    artifactPath: `/spoke/v1/artifacts/${dAgentPack}`,
    releaseSignature: signedPackEnvelope,
  };
  const packOut = await reconcileOnce({
    hubUrl,
    installationId: 'k8s-spoke-1',
    customer: 'acme',
    stage: 'production',
    target: 'k8s-spoke-1',
    solution: 'mdn-agents',
    adapter: ociAdapter,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: publisher.pub,
    requirePublisherSignature: true,
    readState: () => ({
      solution: 'mdn-agents',
      solutionVersion: '0.8.0',
      archiveDigest: dAgent,
      healthStatus: 'healthy',
    }),
  });
  assert.equal(packOut.action, 'applied');
  assert.equal(packOut.postReport.actual.solutionVersion, '0.8.0', 'agent-pack must preserve base solution version');
  assert.equal(packOut.postReport.actual.archiveDigest, dAgent, 'agent-pack must preserve base archiveDigest');
  assert.equal(packOut.postReport.actual.components['ops-skill-pack'].kind, 'agent-pack');

  const recordedAdapterCalls = readFileSync(envLog, 'utf8').trim().split('\n').map(l => JSON.parse(l));
  assert.equal(recordedAdapterCalls[0].ociImage, ociImage);
  assert.equal(recordedAdapterCalls[0].archivePath, '');
  assert.equal(recordedAdapterCalls[1].ociImage, ociImage);
  assert.equal(recordedAdapterCalls[2].ociImage, null, 'MDN_OCI_IMAGE must not leak onto non-OCI steps');
  assert.equal(recordedAdapterCalls[2].kind, 'agent-pack');
  assert.equal(recordedAdapterCalls[2].mode, 'online');

  // 4. Verify real `adapters/vm/mdn-rollout` skips `npm ci` when `node_modules` is bundled & supports `agent` + `agent-pack`!
  const etcDir = join(dir, 'etc-vm');
  const baseDir = join(dir, 'opt-vm');
  const stateDir = join(dir, 'state-vm');
  const shimBin = join(dir, 'shim-bin');
  mkdirSync(etcDir, { recursive: true });
  mkdirSync(baseDir, { recursive: true });
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(shimBin, { recursive: true });

  writeFileSync(join(etcDir, 'deployment-target'), 'airgap-vm-1\n');
  writeFileSync(join(etcDir, 'administration.env'), '');
  writeFileSync(join(etcDir, 'installation.env'), '');
  for (const h of ['before-upgrade', 'backup', 'health-check']) {
    writeFileSync(join(etcDir, h), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  }
  // `npm` shim intentionally FAILS if called — proving offline bundle with `node_modules` never invokes `npm ci`!
  writeFileSync(join(shimBin, 'npm'), '#!/usr/bin/env bash\necho "ERR: live npm ci invoked in airgap mode!" >&2\nexit 99\n', { mode: 0o755 });
  writeFileSync(join(shimBin, 'flock'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  writeFileSync(join(shimBin, 'sha256sum'), `#!/usr/bin/env node
const fs = require('node:fs');
const crypto = require('node:crypto');
const [expected, file] = fs.readFileSync(0, 'utf8').trim().split(/\\s+/);
const actual = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
process.exit(actual === expected ? 0 : 1);
`, { mode: 0o755 });
  writeFileSync(join(shimBin, 'mv'), `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2).filter(a => !a.startsWith('-'));
const [src, dst] = args;
try { fs.rmSync(dst, { recursive: true, force: true }); } catch {}
fs.renameSync(src, dst);
`, { mode: 0o755 });
  writeFileSync(join(shimBin, 'readlink'), `#!/usr/bin/env node
const fs = require('node:fs');
const target = process.argv[process.argv.length - 1];
if (target.startsWith('/proc/')) {
  console.log(fs.realpathSync(${JSON.stringify(join(baseDir, 'current'))}));
} else {
  console.log(fs.realpathSync(target));
}
`, { mode: 0o755 });
  writeFileSync(join(shimBin, 'systemctl'), `#!/usr/bin/env bash
if [[ "$1" == "show" ]]; then echo "12345"; fi
exit 0
`, { mode: 0o755 });
  writeFileSync(join(shimBin, 'systemd-run'), `#!/usr/bin/env node
const { execFileSync } = require('node:child_process');
const args = process.argv.slice(2);
let wd = process.cwd();
let i = 0;
while (i < args.length) {
  if (args[i] === '-p') {
    const kv = args[i + 1];
    if (kv.startsWith('WorkingDirectory=')) wd = kv.slice('WorkingDirectory='.length);
    i += 2;
    continue;
  }
  if (args[i].startsWith('--')) { i += 1; continue; }
  break;
}
const cmd = args[i];
const cmdArgs = args.slice(i + 1);
const out = execFileSync(cmd, cmdArgs, { cwd: wd, stdio: ['ignore', 'pipe', 'inherit'] });
process.stdout.write(out);
`, { mode: 0o755 });

  const pkgSrc = join(dir, 'offline-pkg');
  mkdirSync(pkgSrc, { recursive: true });
  writeFileSync(join(pkgSrc, 'install.mjs'), `
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const dest = process.argv[2];
mkdirSync(join(dest, 'apps'), { recursive: true });
mkdirSync(join(dest, 'node_modules/.bundled'), { recursive: true });
writeFileSync(join(dest, 'package.json'), '{"name":"offline-agent","version":"0.8.0"}');
writeFileSync(join(dest, 'apps/eigos-vm.js'), \`
const fs = require('node:fs');
const crypto = require('node:crypto');
const stateFile = process.env.EIGOS_STATE_DIR + '/installation.json';
const action = process.argv[2];
if (action === 'verify') {
  console.log(fs.readFileSync(stateFile, 'utf8'));
} else if (action === 'apply-agent-pack') {
  const cur = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  cur.agentPackDigest = crypto.createHash('sha256').update(fs.readFileSync(process.argv[3])).digest('hex');
  fs.writeFileSync(stateFile, JSON.stringify(cur));
} else {
  fs.writeFileSync(stateFile, JSON.stringify({ release: 'agent-0.8.0', migrationMode: process.env.MDN_MIGRATION_MODE }));
}
\`);
`);
  const offlineBundle = join(dir, 'offline-agent.tar.gz');
  execFileSync('tar', ['-czf', offlineBundle, '-C', pkgSrc, '.']);
  const offlineSha = sha256(readFileSync(offlineBundle));

  const vmEnv = {
    ...process.env,
    PATH: `${shimBin}:${process.env.PATH}`,
    MDN_ETC_DIR: etcDir,
    MDN_BASE_DIR: baseDir,
    MDN_STATE_DIR: stateDir,
    MDN_NODE_BIN: process.execPath,
    MDN_PRODUCT_KIND: 'agent',
    MDN_MIGRATION_MODE: 'maintenance',
  };
  const rolloutBin = join(repoRoot, 'adapters/vm/mdn-rollout');
  const vmOut = JSON.parse(execFileSync('bash', [rolloutBin, 'apply', 'airgap-vm-1', offlineSha, offlineBundle], {
    env: vmEnv,
    encoding: 'utf8',
  }));
  assert.equal(vmOut.digest, offlineSha);
  assert.equal(vmOut.installation.release, 'agent-0.8.0');

  // Also test zero-downtime `agent-pack` hot-apply on VM mdn-rollout!
  const packTar = join(dir, 'pack.tar.gz');
  writeFileSync(join(dir, 'skill.json'), '{"skill":"triage"}');
  execFileSync('tar', ['-czf', packTar, '-C', dir, 'skill.json']);
  const packSha = sha256(readFileSync(packTar));
  const packVmOut = JSON.parse(execFileSync('bash', [rolloutBin, 'apply', 'airgap-vm-1', packSha, packTar], {
    env: { ...vmEnv, MDN_PRODUCT_KIND: 'agent-pack', MDN_MIGRATION_MODE: 'online' },
    encoding: 'utf8',
  }));
  assert.equal(packVmOut.digest, packSha);
  assert.equal(packVmOut.installation.agentPackDigest, packSha);
});

test('v0.8 Multi-node Kubernetes Helm chart (splitWorkloads, RWO affinity, stateless emptyDir, ttlSecondsAfterFinished) & mdn-kubernetes MDN_OCI_IMAGE', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v08-k8s-')));
  t.after(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  const chartDir = join(repoRoot, 'kubernetes/chart');
  const sampleImg = `ghcr.io/proerror77/eigos@sha256:${'a'.repeat(64)}`;
  const sampleDigest = 'b'.repeat(64);

  // Verify helm CLI availability (installed on macOS dev & GitHub ubuntu-24.04 runners).
  let hasHelm = false;
  try {
    execFileSync('helm', ['version', '--short'], { stdio: 'ignore' });
    hasHelm = true;
  } catch {
    hasHelm = false;
  }
  assert.equal(hasHelm, true, 'helm CLI must be available to validate chart rendering');

  // 1. Lint chart
  execFileSync('helm', [
    'lint',
    chartDir,
    '--set-string', `image=${sampleImg}`,
    '--set-string', `archiveDigest=${sampleDigest}`,
  ], { stdio: 'pipe' });

  // 2. Default splitWorkloads=true + RWO stateClaim + online RollingUpdate:
  //    renders 3 decoupled Deployments (eigos-gateway, eigos-worker, eigos-indexer) + gateway-only Service + RWO node co-location podAffinity!
  const rwoRendered = execFileSync('helm', [
    'template', 'eigos', chartDir,
    '--set-string', `image=${sampleImg}`,
    '--set-string', `archiveDigest=${sampleDigest}`,
    '--set', 'migrationMode=online',
  ], { encoding: 'utf8' });

  assert.match(rwoRendered, /name: eigos-gateway/);
  assert.match(rwoRendered, /name: eigos-worker/);
  assert.match(rwoRendered, /name: eigos-indexer/);
  assert.doesNotMatch(rwoRendered, /kind: Deployment\nmetadata:\n  name: eigos\n/);
  assert.match(rwoRendered, /type: RollingUpdate/);
  assert.match(rwoRendered, /podAffinity:/);
  assert.match(rwoRendered, /topologyKey: kubernetes\.io\/hostname/);
  assert.match(rwoRendered, /selector:\n    app: eigos-runtime\n    role: gateway/);

  // 3. Multi-node cloud ReadWriteMany mode (shared stateClaim preserved across Jobs & pods, independent replicas, gateway podAntiAffinity):
  const multiNodeRendered = execFileSync('helm', [
    'template', 'eigos', chartDir,
    '--set-string', `image=${sampleImg}`,
    '--set-string', `archiveDigest=${sampleDigest}`,
    '--set-string', 'stateAccessMode=ReadWriteMany',
    '--set', 'migrationMode=online',
    '--set', 'gatewayReplicas=3',
    '--set', 'workerReplicas=2',
    '--set', 'indexerReplicas=1',
  ], { encoding: 'utf8' });

  assert.match(multiNodeRendered, /persistentVolumeClaim:/);
  assert.doesNotMatch(multiNodeRendered, /requiredDuringSchedulingIgnoredDuringExecution:/);
  assert.match(multiNodeRendered, /podAntiAffinity:/);
  assert.match(multiNodeRendered, /replicas: 3/);
  assert.match(multiNodeRendered, /replicas: 2/);

  // Empty stateClaim must fail closed so migration Jobs & runtime pods never diverge onto isolated emptyDirs!
  assert.throws(() => execFileSync('helm', [
    'template', 'eigos', chartDir,
    '--set-string', `image=${sampleImg}`,
    '--set-string', `archiveDigest=${sampleDigest}`,
    '--set-string', 'stateClaim=',
  ], { stdio: 'pipe' }));

  // 4. Migration Job includes ttlSecondsAfterFinished: 3600, supports apply-agent-pack,
  //    and uses requiredDuringSchedulingIgnoredDuringExecution (role: gateway) for online non-install RWO Jobs!
  const migRendered = execFileSync('helm', [
    'template', 'eigos', chartDir,
    '--set-string', `image=${sampleImg}`,
    '--set-string', `archiveDigest=${sampleDigest}`,
    '--set', 'migration=true',
    '--set', 'migrationMode=online',
    '--set-string', 'action=apply-agent-pack',
    '--set-string', `packageDigest=${'c'.repeat(64)}`,
  ], { encoding: 'utf8' });

  assert.match(migRendered, /kind: Job/);
  assert.match(migRendered, /ttlSecondsAfterFinished: 3600/);
  assert.match(migRendered, /apply-agent-pack/);
  assert.match(migRendered, /requiredDuringSchedulingIgnoredDuringExecution:/);
  assert.match(migRendered, /role: gateway/);

  const migInstallRendered = execFileSync('helm', [
    'template', 'eigos', chartDir,
    '--set-string', `image=${sampleImg}`,
    '--set-string', `archiveDigest=${sampleDigest}`,
    '--set', 'migration=true',
    '--set', 'migrationMode=online',
    '--set-string', 'action=install',
  ], { encoding: 'utf8' });
  assert.match(migInstallRendered, /preferredDuringSchedulingIgnoredDuringExecution:/);

  // 5. Legacy splitWorkloads=false backward-compatibility
  const legacyRendered = execFileSync('helm', [
    'template', 'eigos', chartDir,
    '--set-string', `image=${sampleImg}`,
    '--set-string', `archiveDigest=${sampleDigest}`,
    '--set', 'splitWorkloads=false',
  ], { encoding: 'utf8' });
  assert.match(legacyRendered, /kind: Deployment\nmetadata:\n  name: eigos\n/);

  // 6. Execute real `kubernetes/mdn-kubernetes` with shimmed kubectl/helm to verify
  //    direct MDN_OCI_IMAGE rollout (with empty archive arg & no images/$digest file) + agent-pack hot-apply!
  const k8sSiteRoot = join(dir, 'etc-k8s');
  const target = 'prod-cluster-a';
  const siteDir = join(k8sSiteRoot, target);
  mkdirSync(siteDir, { recursive: true });
  writeFileSync(join(siteDir, 'values.yaml'), '{}\n');
  for (const h of ['before-upgrade', 'backup', 'health-check']) {
    writeFileSync(join(siteDir, h), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  }

  const clusterStateFile = join(dir, 'k8s-cluster-state.json');
  writeFileSync(clusterStateFile, JSON.stringify({
    installed: false,
    archiveDigest: null,
    image: null,
    agentPackDigest: null,
  }));

  const k8sShimBin = join(dir, 'k8s-shims');
  mkdirSync(k8sShimBin, { recursive: true });
  writeFileSync(join(k8sShimBin, 'flock'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  writeFileSync(join(k8sShimBin, 'sha256sum'), `#!/usr/bin/env node
const fs = require('node:fs');
const crypto = require('node:crypto');
const [expected, file] = fs.readFileSync(0, 'utf8').trim().split(/\\s+/);
const actual = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
process.exit(actual === expected ? 0 : 1);
`, { mode: 0o755 });

  writeFileSync(join(k8sShimBin, 'helm'), `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
const state = JSON.parse(fs.readFileSync(${JSON.stringify(clusterStateFile)}, 'utf8'));
const getSet = (prefix) => {
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--set-string' && args[i + 1]?.startsWith(prefix + '=')) {
      return args[i + 1].slice(prefix.length + 1);
    }
  }
  return null;
};
if (args.includes('template')) {
  const act = getSet('action') || 'install';
  const pkg = getSet('packageDigest') || '';
  console.log(JSON.stringify({ kind: 'Job', action: act, archiveDigest: getSet('archiveDigest'), image: getSet('image'), packageDigest: pkg }));
} else if (args.includes('upgrade')) {
  state.installed = true;
  state.archiveDigest = getSet('archiveDigest');
  state.image = getSet('image');
  fs.writeFileSync(${JSON.stringify(clusterStateFile)}, JSON.stringify(state));
}
`, { mode: 0o755 });

  writeFileSync(join(k8sShimBin, 'kubectl'), `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
const state = JSON.parse(fs.readFileSync(${JSON.stringify(clusterStateFile)}, 'utf8'));
if (args.includes('namespace')) {
  process.stdout.write(${JSON.stringify(target)});
  process.exit(0);
}
if (args.includes('get') && args.includes('jobs')) {
  console.log(JSON.stringify({ items: [] }));
  process.exit(0);
}
if (args.includes('create') && args.includes('-f')) {
  const jobSpec = JSON.parse(fs.readFileSync(0, 'utf8'));
  if (jobSpec.action === 'apply-agent-pack') {
    state.agentPackDigest = jobSpec.packageDigest;
    fs.writeFileSync(${JSON.stringify(clusterStateFile)}, JSON.stringify(state));
  }
  console.log('job.batch/eigos-migration-1');
  process.exit(0);
}
if (args.includes('get') && args.includes('job.batch/eigos-migration-1')) {
  process.stdout.write('Complete ');
  process.exit(0);
}
if (args.includes('get') && args.some(a => a === 'deployment' || a.startsWith('deployment/'))) {
  const slashArg = args.find(a => a.startsWith('deployment/'));
  const depName = slashArg ? slashArg.slice('deployment/'.length) : args[args.indexOf('deployment') + 1];
  if (!state.installed || depName === 'eigos') process.exit(1);
  if (args.some(a => a.includes('.spec.replicas'))) {
    process.stdout.write('1');
  } else if (args.some(a => a.includes('.image'))) {
    process.stdout.write(state.image);
  } else {
    console.log('deployment.apps/' + depName);
  }
  process.exit(0);
}
if (args.includes('rollout')) process.exit(0);
if (args.includes('exec')) {
  if (args.includes('/opt/eigos/archive-sha256')) {
    process.stdout.write(state.archiveDigest);
  } else if (args.includes('verify')) {
    console.log(JSON.stringify({
      release: 'k8s-oci-0.8.0',
      migrationMode: 'online',
      ...(state.agentPackDigest ? { agentPackDigest: state.agentPackDigest } : {}),
    }));
  }
  process.exit(0);
}
`, { mode: 0o755 });

  const k8sAdapter = join(repoRoot, 'kubernetes/mdn-kubernetes');
  const k8sEnv = {
    ...process.env,
    PATH: `${k8sShimBin}:${process.env.PATH}`,
    MDN_K8S_SITE_ROOT: k8sSiteRoot,
    MDN_MIGRATION_MODE: 'online',
    MDN_PRODUCT_KIND: 'agent',
    MDN_OCI_IMAGE: sampleImg,
  };
  const k8sApplyOut = JSON.parse(execFileSync('bash', [k8sAdapter, 'apply', target, sampleDigest, ''], {
    env: k8sEnv,
    encoding: 'utf8',
  }));
  assert.equal(k8sApplyOut.target, target);
  assert.equal(k8sApplyOut.digest, sampleDigest);
  assert.equal(k8sApplyOut.installation.release, 'k8s-oci-0.8.0');

  // Hot-apply agent-pack against the split eigos-gateway deployment without needing /etc/mdn-deploy/kubernetes/images/$digest!
  const packArchive = join(dir, 'k8s-agent-pack.tar.gz');
  writeFileSync(join(dir, 'pack-manifest.json'), '{"format":"mdn-agent-pack-v1"}');
  execFileSync('tar', ['-czf', packArchive, '-C', dir, 'pack-manifest.json']);
  const k8sPackDigest = sha256(readFileSync(packArchive));
  const k8sPackOut = JSON.parse(execFileSync('bash', [k8sAdapter, 'apply', target, k8sPackDigest, packArchive], {
    env: {
      ...process.env,
      PATH: `${k8sShimBin}:${process.env.PATH}`,
      MDN_K8S_SITE_ROOT: k8sSiteRoot,
      MDN_MIGRATION_MODE: 'online',
      MDN_PRODUCT_KIND: 'agent-pack',
    },
    encoding: 'utf8',
  }));
  assert.equal(k8sPackOut.digest, k8sPackDigest);
  assert.equal(k8sPackOut.installation.agentPackDigest, k8sPackDigest);
});
