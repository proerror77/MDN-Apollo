import { testDatabase } from './postgres.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import { verifyFleetReportSignature } from '../fleet-report.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { readLocalState, reconcileOnce } from '../spoke.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const spokeLauncher = join(repoRoot, 'deploy/apollo-spoke');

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

function listenServer(srv) {
  return new Promise((resolvePromise, rejectPromise) => {
    srv.once('error', rejectPromise);
    srv.listen(0, '127.0.0.1', () => resolvePromise(srv.address().port));
  });
}

function closeServer(srv) {
  return new Promise(resolvePromise => {
    if (!srv) return resolvePromise();
    srv.closeAllConnections?.();
    srv.close(() => resolvePromise());
  });
}

async function runSpoke({
  useLauncher,
  dir,
  hubUrl,
  installationId,
  adapter,
  receiptFile,
  cacheDir,
  spokeKey,
  publisherPub,
  rollbackOnFailure = true,
  healthProbes = null,
}) {
  if (useLauncher) {
    const kp = join(dir, `${installationId}.pem`);
    const pp = join(dir, `${installationId}-pub.pem`);
    const cp = join(dir, `${installationId}-cfg.json`);
    writeFileSync(kp, spokeKey.priv, { mode: 0o600 });
    writeFileSync(pp, publisherPub);
    writeFileSync(cp, JSON.stringify({
      hubUrl,
      installationId,
      customer: 'acme',
      stage: 'production',
      target: installationId,
      solution: 'eigos',
      adapter,
      receiptFile,
      archiveCacheDir: cacheDir,
      privateKeyFile: kp,
      publisherPublicKeyFile: pp,
      requirePublisherSignature: true,
      rollbackOnFailure,
      ...(healthProbes ? { healthProbes } : {}),
    }, null, 2));
    const { stdout } = await execFileAsync(spokeLauncher, ['--config', cp, '--once']);
    return JSON.parse(stdout);
  }
  return reconcileOnce({
    hubUrl,
    installationId,
    customer: 'acme',
    stage: 'production',
    target: installationId,
    solution: 'eigos',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: publisherPub,
    requirePublisherSignature: true,
    rollbackOnFailure,
    ...(healthProbes ? { healthProbes } : {}),
  });
}

async function setupMultiStepHub(t, dir, {
  publisher,
  dEngine1,
  dEngine2,
  dApp1,
  dApp2,
  installations,
}) {
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });
  writeFileSync(join(artifactDir, `${dEngine1}.tar.gz`), 'engine-1.0.0');
  writeFileSync(join(artifactDir, `${dEngine2}.tar.gz`), 'engine-2.0.0');
  writeFileSync(join(artifactDir, `${dApp1}.tar.gz`), 'app-1.0.0');
  writeFileSync(join(artifactDir, `${dApp2}.tar.gz`), 'app-2.0.0');

  const adminToken = 'apollo-partial-rb-token-0123456789abcdef';
  const hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir,
    operatorToken: adminToken,
    publisherPublicKeys: publisher.pub,
    requireSignature: true,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;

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

  const regRelease = (meta) => opFetch('/api/v1/releases', {
    method: 'POST',
    body: JSON.stringify({
      ...meta,
      signatureEnvelope: signReleaseAttestation(meta, publisher.priv, 'ci'),
    }),
  });

  assert.equal((await regRelease({
    solution: 'mdn-foundry',
    solutionVersion: '2.0.0',
    kind: 'engine',
    archiveDigest: dEngine2,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  })).status, 201);

  assert.equal((await regRelease({
    solution: 'eigos',
    solutionVersion: '2.0.0',
    kind: 'solution',
    archiveDigest: dApp2,
    channel: 'release',
    foundryVersion: '2.0.0',
    dependencies: { 'mdn-foundry': '>=2.0.0 <3.0.0' },
    migration: { mode: 'online', reversible: true },
  })).status, 201);

  for (const inst of installations) {
    assert.equal((await opFetch('/api/v1/installations', {
      method: 'POST',
      body: JSON.stringify({
        installationId: inst.id,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '2.0.0',
        desiredArchiveDigest: dApp2,
        components: {
          'mdn-foundry': { version: '1.0.0', archiveDigest: dEngine1, kind: 'engine' },
          eigos: { version: '1.0.0', archiveDigest: dApp1, kind: 'solution' },
        },
        autoPauseOnUnhealthy: true,
        publicKeyPem: inst.pub,
      }),
    })).status, 201);
  }

  return { hub, hubUrl, opFetch };
}

test('Multi-step mid-flight failure with missing prior Engine archive -> partial rollback truth through the module and launcher', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-partial-rb-missing-')));
  let hub;
  t.after(async () => {
    if (hub) await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const publisher = makeEd25519();
  const jsKey = makeEd25519();
  const cliKey = makeEd25519();
  const dEngine1 = sha256('engine-1.0.0');
  const dEngine2 = sha256('engine-2.0.0');
  const dApp1 = sha256('app-1.0.0');
  const dApp2 = sha256('app-2.0.0');

  const setup = await setupMultiStepHub(t, dir, {
    publisher,
    dEngine1,
    dEngine2,
    dApp1,
    dApp2,
    installations: [
      { id: 'partial-js', pub: jsKey.pub },
      { id: 'partial-cli', pub: cliKey.pub },
    ],
  });
  hub = setup.hub;

  const stateDir = join(dir, 'host-state');
  mkdirSync(stateDir, { recursive: true });
  const adapter = join(dir, 'partial-adapter.cjs');
  writeFileSync(adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const [op, target, digest] = process.argv.slice(2);
const prod = process.env.MDN_PRODUCT_NAME || '';
const kind = process.env.MDN_PRODUCT_KIND || '';
const mode = process.env.MDN_MIGRATION_MODE || '';
const isRb = process.env.MDN_ROLLBACK || 'false';
const logPath = path.join(${JSON.stringify(stateDir)}, target + '.log');
fs.appendFileSync(logPath, [op, prod, kind, mode, isRb, digest].join('|') + '\\n');

const hostFile = path.join(${JSON.stringify(stateDir)}, target + '.json');
const host = JSON.parse(fs.readFileSync(hostFile, 'utf8'));

if (digest === ${JSON.stringify(dApp2)}) {
  console.error('simulated_app_v2_midflight_crash');
  process.exit(1);
}
if (digest === ${JSON.stringify(dEngine2)}) {
  host['mdn-foundry'] = { version: '2.0.0', archiveDigest: digest, kind: 'engine' };
  fs.writeFileSync(hostFile, JSON.stringify(host));
  console.log(JSON.stringify({
    target,
    digest,
    installation: { instance: target, release: 'rel-eng-2', projection: 'proj-1', foundry: { version: '2.0.0' } },
  }));
  process.exit(0);
}
if (digest === ${JSON.stringify(dApp1)}) {
  host['eigos'] = { version: '1.0.0', archiveDigest: digest, kind: 'solution' };
  fs.writeFileSync(hostFile, JSON.stringify(host));
  // Intentionally emit stale foundry.version=1.0.0 from old App bundle metadata to verify Spoke never lies about Engine 2.0.0!
  console.log(JSON.stringify({
    target,
    digest,
    installation: { instance: target, release: 'rel-app-1', projection: 'proj-1', foundry: { version: '1.0.0' } },
  }));
  process.exit(0);
}
process.exit(2);
`, { mode: 0o755 });

  for (const [id, spokeKey, useLauncher] of [['partial-js', jsKey, false], ['partial-cli', cliKey, true]]) {
    const cacheDir = join(dir, `cache-${id}`);
    mkdirSync(cacheDir, { recursive: true });
    // Prior App archive is cached, but prior Engine archive (dEngine1) is MISSING!
    writeFileSync(join(cacheDir, `${dApp1}.tar.gz`), 'app-1.0.0');

    const hostFile = join(stateDir, `${id}.json`);
    writeFileSync(hostFile, JSON.stringify({
      'mdn-foundry': { version: '1.0.0', archiveDigest: dEngine1, kind: 'engine' },
      eigos: { version: '1.0.0', archiveDigest: dApp1, kind: 'solution' },
    }));

    const receiptFile = join(dir, `receipt-${id}.json`);
    writeFileSync(receiptFile, JSON.stringify({
      solution: 'eigos',
      solutionVersion: '1.0.0',
      digest: dApp1,
      release: 'rel-app-1',
      projection: 'proj-1',
      foundry: { version: '1.0.0' },
      components: {
        'mdn-foundry': { version: '1.0.0', archiveDigest: dEngine1, kind: 'engine' },
        eigos: { version: '1.0.0', archiveDigest: dApp1, kind: 'solution' },
      },
    }, null, 2));

    const result = await runSpoke({
      useLauncher,
      dir,
      hubUrl: setup.hubUrl,
      installationId: id,
      adapter,
      receiptFile,
      cacheDir,
      spokeKey,
      publisherPub: publisher.pub,
      rollbackOnFailure: true,
    });

    // 1. Return value must clearly mark partial_rollback (NEVER rolled_back)
    assert.equal(result.action, 'partial_rollback', `${id}: action must be partial_rollback`);
    assert.equal(result.rollback.status, 'partial');
    assert.equal(result.rollback.fullRollback, false);
    assert.equal(result.rollback.partialRollback, true);
    assert.deepEqual(result.rollback.revertedProducts, ['eigos']);
    assert.deepEqual(result.rollback.unrevertedProducts, ['mdn-foundry']);

    // 2. Adapter ran Step 1 apply, Step 2 apply (fail), Step 2 rollback ONLY
    const logLines = readFileSync(join(stateDir, `${id}.log`), 'utf8').trim().split('\n');
    assert.deepEqual(logLines, [
      `apply|mdn-foundry|engine|online|false|${dEngine2}`,
      `apply|eigos|solution|online|false|${dApp2}`,
      `apply|eigos|solution|maintenance|true|${dApp1}`,
    ]);

    // 3. Actual host state: Engine stayed at 2.0.0, App reverted to 1.0.0
    const actualHost = JSON.parse(readFileSync(hostFile, 'utf8'));
    assert.equal(actualHost['mdn-foundry'].version, '2.0.0');
    assert.equal(actualHost.eigos.version, '1.0.0');

    // 4. Signed Hub postReport matches actual running truth
    assert.equal(verifyFleetReportSignature(result.postReport, spokeKey.pub), true);
    assert.equal(result.postReport.health.status, 'unhealthy');
    assert.match(result.postReport.blockedReason, /^partial_rollback:.*mdn-foundry@2\.0\.0/);
    assert.equal(result.postReport.health.checks.rollback.status, 'partial');
    assert.equal(result.postReport.actual.solutionVersion, '1.0.0');
    assert.equal(result.postReport.actual.archiveDigest, dApp1);
    assert.equal(result.postReport.actual.foundryVersion, '2.0.0');
    assert.equal(result.postReport.actual.components['mdn-foundry'].version, '2.0.0');
    assert.equal(result.postReport.actual.components['mdn-foundry'].archiveDigest, dEngine2);
    assert.equal(result.postReport.actual.components.eigos.version, '1.0.0');
    assert.equal(result.postReport.actual.components.eigos.archiveDigest, dApp1);

    // 5. Local receiptFile matches truth AND survives restart via readLocalState
    const diskReceipt = JSON.parse(readFileSync(receiptFile, 'utf8'));
    assert.equal(diskReceipt.solutionVersion, '1.0.0');
    assert.equal(diskReceipt.digest, dApp1);
    assert.equal(diskReceipt.foundryVersion, '2.0.0');
    assert.equal(diskReceipt.foundry.version, '2.0.0');
    assert.equal(diskReceipt.components['mdn-foundry'].version, '2.0.0');
    assert.equal(diskReceipt.components.eigos.version, '1.0.0');
    assert.equal(diskReceipt.health.status, 'unhealthy');
    assert.equal(diskReceipt.health.checks.rollback.status, 'partial');
    assert.match(diskReceipt.blockedReason, /^partial_rollback:/);

    const reloaded = readLocalState({ receiptFile, solution: 'eigos' });
    assert.equal(reloaded.foundryVersion, '2.0.0');
    assert.equal(reloaded.healthStatus, 'unhealthy');
    assert.equal(reloaded.components['mdn-foundry'].version, '2.0.0');
    assert.equal(reloaded.components.eigos.version, '1.0.0');

    // 6. Live Hub registry state matches truth & auto-paused the installation
    const hubStatus = await hub.registry.statusOne(id);
    assert.equal(hubStatus.healthStatus, 'unhealthy');
    assert.equal(hubStatus.paused, true);
    assert.match(hubStatus.blockedReason, /^partial_rollback:/);
    assert.equal(hubStatus.actual.foundryVersion, '2.0.0');
    assert.equal(hubStatus.actual.archiveDigest, dApp1);
    assert.equal(hubStatus.components['mdn-foundry'].version, '2.0.0');
    assert.equal(hubStatus.components.eigos.version, '1.0.0');
  }
});

test('Multi-step mid-flight failure with prior Engine archive cached -> full reverse-order rollback through the module and launcher', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-full-rb-cached-')));
  let hub;
  t.after(async () => {
    if (hub) await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const publisher = makeEd25519();
  const jsKey = makeEd25519();
  const cliKey = makeEd25519();
  const dEngine1 = sha256('engine-1.0.0');
  const dEngine2 = sha256('engine-2.0.0');
  const dApp1 = sha256('app-1.0.0');
  const dApp2 = sha256('app-2.0.0');

  const setup = await setupMultiStepHub(t, dir, {
    publisher,
    dEngine1,
    dEngine2,
    dApp1,
    dApp2,
    installations: [
      { id: 'fullrb-js', pub: jsKey.pub },
      { id: 'fullrb-cli', pub: cliKey.pub },
    ],
  });
  hub = setup.hub;

  const stateDir = join(dir, 'host-state');
  mkdirSync(stateDir, { recursive: true });
  const adapter = join(dir, 'fullrb-adapter.cjs');
  writeFileSync(adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const [op, target, digest] = process.argv.slice(2);
const prod = process.env.MDN_PRODUCT_NAME || '';
const kind = process.env.MDN_PRODUCT_KIND || '';
const mode = process.env.MDN_MIGRATION_MODE || '';
const isRb = process.env.MDN_ROLLBACK || 'false';
const logPath = path.join(${JSON.stringify(stateDir)}, target + '.log');
fs.appendFileSync(logPath, [op, prod, kind, mode, isRb, digest].join('|') + '\\n');

const hostFile = path.join(${JSON.stringify(stateDir)}, target + '.json');
const host = JSON.parse(fs.readFileSync(hostFile, 'utf8'));

if (digest === ${JSON.stringify(dApp2)}) {
  console.error('simulated_app_v2_midflight_crash');
  process.exit(1);
}
if (digest === ${JSON.stringify(dEngine2)}) {
  host['mdn-foundry'] = { version: '2.0.0', archiveDigest: digest, kind: 'engine' };
  fs.writeFileSync(hostFile, JSON.stringify(host));
  console.log(JSON.stringify({
    target,
    digest,
    installation: { instance: target, release: 'rel-eng-2', projection: 'proj-1', foundry: { version: '2.0.0' }, components: host },
  }));
  process.exit(0);
}
if (digest === ${JSON.stringify(dEngine1)}) {
  host['mdn-foundry'] = { version: '1.0.0', archiveDigest: digest, kind: 'engine' };
  fs.writeFileSync(hostFile, JSON.stringify(host));
  console.log(JSON.stringify({
    target,
    digest,
    installation: { instance: target, release: 'rel-eng-1', projection: 'proj-1', foundry: { version: '1.0.0' }, components: host },
  }));
  process.exit(0);
}
if (digest === ${JSON.stringify(dApp1)}) {
  host['eigos'] = { version: '1.0.0', archiveDigest: digest, kind: 'solution' };
  fs.writeFileSync(hostFile, JSON.stringify(host));
  console.log(JSON.stringify({
    target,
    digest,
    installation: { instance: target, release: 'rel-app-1', projection: 'proj-1', components: host },
  }));
  process.exit(0);
}
process.exit(2);
`, { mode: 0o755 });

  for (const [id, spokeKey, useLauncher] of [['fullrb-js', jsKey, false], ['fullrb-cli', cliKey, true]]) {
    const cacheDir = join(dir, `cache-${id}`);
    mkdirSync(cacheDir, { recursive: true });
    // BOTH prior App and prior Engine archives are cached!
    writeFileSync(join(cacheDir, `${dApp1}.tar.gz`), 'app-1.0.0');
    writeFileSync(join(cacheDir, `${dEngine1}.tar.gz`), 'engine-1.0.0');

    const hostFile = join(stateDir, `${id}.json`);
    writeFileSync(hostFile, JSON.stringify({
      'mdn-foundry': { version: '1.0.0', archiveDigest: dEngine1, kind: 'engine' },
      eigos: { version: '1.0.0', archiveDigest: dApp1, kind: 'solution' },
    }));

    const receiptFile = join(dir, `receipt-${id}.json`);
    writeFileSync(receiptFile, JSON.stringify({
      solution: 'eigos',
      solutionVersion: '1.0.0',
      digest: dApp1,
      release: 'rel-app-1',
      projection: 'proj-1',
      foundry: { version: '1.0.0' },
      components: {
        'mdn-foundry': { version: '1.0.0', archiveDigest: dEngine1, kind: 'engine' },
        eigos: { version: '1.0.0', archiveDigest: dApp1, kind: 'solution' },
      },
    }, null, 2));

    const result = await runSpoke({
      useLauncher,
      dir,
      hubUrl: setup.hubUrl,
      installationId: id,
      adapter,
      receiptFile,
      cacheDir,
      spokeKey,
      publisherPub: publisher.pub,
      rollbackOnFailure: true,
    });

    // 1. Clean full rollback
    assert.equal(result.action, 'rolled_back', `${id}: action must be rolled_back`);
    assert.equal(result.rollback.status, 'full');
    assert.equal(result.rollback.fullRollback, true);
    assert.equal(result.rollback.partialRollback, false);
    assert.deepEqual(result.rollback.revertedProducts, ['eigos', 'mdn-foundry']);
    assert.deepEqual(result.rollback.unrevertedProducts, []);

    // 2. Exact reverse-order rollback invocations with proper productName/productKind/isRollback
    const logLines = readFileSync(join(stateDir, `${id}.log`), 'utf8').trim().split('\n');
    assert.deepEqual(logLines, [
      `apply|mdn-foundry|engine|online|false|${dEngine2}`,
      `apply|eigos|solution|online|false|${dApp2}`,
      `apply|eigos|solution|maintenance|true|${dApp1}`,
      `apply|mdn-foundry|engine|maintenance|true|${dEngine1}`,
    ]);

    // 3. Actual host state reverted cleanly to Engine 1.0.0 & App 1.0.0
    const actualHost = JSON.parse(readFileSync(hostFile, 'utf8'));
    assert.equal(actualHost['mdn-foundry'].version, '1.0.0');
    assert.equal(actualHost.eigos.version, '1.0.0');

    // 4. Signed Hub postReport, local receiptFile, and live Hub status ALL report 1.0.0 / 1.0.0 & degraded full rollback
    assert.equal(verifyFleetReportSignature(result.postReport, spokeKey.pub), true);
    assert.equal(result.postReport.health.status, 'degraded');
    assert.match(result.postReport.blockedReason, /^auto_rolled_back:/);
    assert.equal(result.postReport.health.checks.rollback.status, 'full');
    assert.equal(result.postReport.actual.solutionVersion, '1.0.0');
    assert.equal(result.postReport.actual.archiveDigest, dApp1);
    assert.equal(result.postReport.actual.foundryVersion, '1.0.0');
    assert.equal(result.postReport.actual.components['mdn-foundry'].version, '1.0.0');
    assert.equal(result.postReport.actual.components.eigos.version, '1.0.0');

    const diskReceipt = JSON.parse(readFileSync(receiptFile, 'utf8'));
    assert.equal(diskReceipt.solutionVersion, '1.0.0');
    assert.equal(diskReceipt.digest, dApp1);
    assert.equal(diskReceipt.foundryVersion, '1.0.0');
    assert.equal(diskReceipt.components['mdn-foundry'].version, '1.0.0');
    assert.equal(diskReceipt.components.eigos.version, '1.0.0');
    assert.equal(diskReceipt.health.status, 'degraded');
    assert.equal(diskReceipt.health.checks.rollback.status, 'full');
    assert.match(diskReceipt.blockedReason, /^auto_rolled_back:/);

    const hubStatus = await hub.registry.statusOne(id);
    assert.equal(hubStatus.healthStatus, 'degraded');
    assert.equal(hubStatus.paused, true);
    assert.match(hubStatus.blockedReason, /^auto_rolled_back:/);
    assert.equal(hubStatus.actual.foundryVersion, '1.0.0');
    assert.equal(hubStatus.actual.archiveDigest, dApp1);
    assert.equal(hubStatus.components['mdn-foundry'].version, '1.0.0');
    assert.equal(hubStatus.components.eigos.version, '1.0.0');
  }
});

test('Multi-step post-apply probe failure: partial rollback with authoritative readback AND no-rollback truthful state through the module and launcher', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-probe-rb-truth-')));
  let hub;
  let probeSrv;
  t.after(async () => {
    if (hub) await hub.close();
    await closeServer(probeSrv);
    rmSync(dir, { recursive: true, force: true });
  });

  const publisher = makeEd25519();
  const jsPartialKey = makeEd25519();
  const cliPartialKey = makeEd25519();
  const engineOnlyKey = makeEd25519();
  const jsNoRbKey = makeEd25519();
  const cliNoRbKey = makeEd25519();
  const dEngine1 = sha256('engine-1.0.0');
  const dEngine2 = sha256('engine-2.0.0');
  const dApp1 = sha256('app-1.0.0');
  const dApp2 = sha256('app-2.0.0');

  const setup = await setupMultiStepHub(t, dir, {
    publisher,
    dEngine1,
    dEngine2,
    dApp1,
    dApp2,
    installations: [
      { id: 'probe-partial-js', pub: jsPartialKey.pub },
      { id: 'probe-partial-cli', pub: cliPartialKey.pub },
      { id: 'probe-engine-only', pub: engineOnlyKey.pub },
      { id: 'probe-norb-js', pub: jsNoRbKey.pub },
      { id: 'probe-norb-cli', pub: cliNoRbKey.pub },
    ],
  });
  hub = setup.hub;

  const stateDir = join(dir, 'host-state');
  mkdirSync(stateDir, { recursive: true });

  probeSrv = createServer((req, res) => {
    const id = req.url.slice(1);
    const host = JSON.parse(readFileSync(join(stateDir, `${id}.json`), 'utf8'));
    if (host.eigos?.version === '2.0.0') {
      res.writeHead(503, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'app_v2_unhealthy' }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  const probePort = await listenServer(probeSrv);

  const adapter = join(dir, 'probe-adapter.cjs');
  writeFileSync(adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const [op, target, digest] = process.argv.slice(2);
const hostFile = path.join(${JSON.stringify(stateDir)}, target + '.json');
const host = JSON.parse(fs.readFileSync(hostFile, 'utf8'));
if (digest === ${JSON.stringify(dEngine2)}) {
  host['mdn-foundry'] = { version: '2.0.0', archiveDigest: digest, kind: 'engine' };
} else if (digest === ${JSON.stringify(dEngine1)}) {
  host['mdn-foundry'] = { version: '1.0.0', archiveDigest: digest, kind: 'engine' };
} else if (digest === ${JSON.stringify(dApp2)}) {
  host['eigos'] = { version: '2.0.0', archiveDigest: digest, kind: 'solution' };
} else if (digest === ${JSON.stringify(dApp1)}) {
  host['eigos'] = { version: '1.0.0', archiveDigest: digest, kind: 'solution', rollbackVerified: true };
}
fs.writeFileSync(hostFile, JSON.stringify(host));
console.log(JSON.stringify({
  target,
  digest,
  installation: {
    instance: target,
    release: 'rel-' + digest.slice(0, 6),
    projection: 'proj-1',
    components: host,
  },
}));
`, { mode: 0o755 });

  // Exercise both possible partial rollbacks with just one prior archive.
  for (const [id, spokeKey, useLauncher, engineOnly] of [
    ['probe-partial-js', jsPartialKey, false, false],
    ['probe-partial-cli', cliPartialKey, true, false],
    ['probe-engine-only', engineOnlyKey, true, true],
  ]) {
    const cacheDir = join(dir, `cache-${id}`);
    mkdirSync(cacheDir, { recursive: true });
    const [digest, bytes] = engineOnly ? [dEngine1, 'engine-1.0.0'] : [dApp1, 'app-1.0.0'];
    writeFileSync(join(cacheDir, `${digest}.tar.gz`), bytes);

    writeFileSync(join(stateDir, `${id}.json`), JSON.stringify({
      'mdn-foundry': { version: '1.0.0', archiveDigest: dEngine1, kind: 'engine' },
      eigos: { version: '1.0.0', archiveDigest: dApp1, kind: 'solution' },
    }));
    const receiptFile = join(dir, `receipt-${id}.json`);
    writeFileSync(receiptFile, JSON.stringify({
      solution: 'eigos',
      solutionVersion: '1.0.0',
      digest: dApp1,
      release: `rel-${dApp1.slice(0, 6)}`,
      projection: 'proj-1',
      foundry: { version: '1.0.0' },
      components: {
        'mdn-foundry': { version: '1.0.0', archiveDigest: dEngine1, kind: 'engine' },
        eigos: { version: '1.0.0', archiveDigest: dApp1, kind: 'solution' },
      },
    }, null, 2));

    const res = await runSpoke({
      useLauncher,
      dir,
      hubUrl: setup.hubUrl,
      installationId: id,
      adapter,
      receiptFile,
      cacheDir,
      spokeKey,
      publisherPub: publisher.pub,
      rollbackOnFailure: true,
      healthProbes: { http: [{ name: 'gateway', url: `http://127.0.0.1:${probePort}/${id}`, timeoutMs: 2000 }] },
    });

    assert.equal(res.action, 'partial_rollback');
    assert.equal(res.postReport.health.status, 'unhealthy');
    assert.equal(res.postReport.health.checks.gateway.ok, false);
    assert.equal(res.postReport.health.checks.rollback.status, 'partial');
    const diskReceipt = JSON.parse(readFileSync(receiptFile, 'utf8'));
    const { actual } = await hub.registry.statusOne(id);
    for (const state of [res.postReport.actual, diskReceipt, actual]) {
      assert.equal(state.foundryVersion, engineOnly ? '1.0.0' : '2.0.0');
      assert.equal(state.components['mdn-foundry'].version, engineOnly ? '1.0.0' : '2.0.0');
      assert.equal(state.components.eigos.version, engineOnly ? '2.0.0' : '1.0.0');
      assert.equal(state === diskReceipt ? state.digest : state.archiveDigest, engineOnly ? dApp2 : dApp1);
      assert.equal(state.solutionVersion, engineOnly ? '2.0.0' : '1.0.0');
      if (!engineOnly) assert.equal(state.components.eigos.rollbackVerified, true);
    }
    assert.equal(diskReceipt.health.checks.gateway.ok, false);
    assert.equal(diskReceipt.health.checks.rollback.status, 'partial');
  }

  // Part B: Post-probe failure with rollbackOnFailure: false -> spoke_apply_failed + truthful 2.0.0/2.0.0 state
  for (const [id, spokeKey, useLauncher] of [
    ['probe-norb-js', jsNoRbKey, false],
    ['probe-norb-cli', cliNoRbKey, true],
  ]) {
    const cacheDir = join(dir, `cache-${id}`);
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(join(stateDir, `${id}.json`), JSON.stringify({
      'mdn-foundry': { version: '1.0.0', archiveDigest: dEngine1, kind: 'engine' },
      eigos: { version: '1.0.0', archiveDigest: dApp1, kind: 'solution' },
    }));
    const receiptFile = join(dir, `receipt-${id}.json`);
    writeFileSync(receiptFile, JSON.stringify({
      solution: 'eigos',
      solutionVersion: '1.0.0',
      digest: dApp1,
      release: `rel-${dApp1.slice(0, 6)}`,
      projection: 'proj-1',
      foundry: { version: '1.0.0' },
      components: {
        'mdn-foundry': { version: '1.0.0', archiveDigest: dEngine1, kind: 'engine' },
        eigos: { version: '1.0.0', archiveDigest: dApp1, kind: 'solution' },
      },
    }, null, 2));

    await assert.rejects(
      () => runSpoke({
        useLauncher,
        dir,
        hubUrl: setup.hubUrl,
        installationId: id,
        adapter,
        receiptFile,
        cacheDir,
        spokeKey,
        publisherPub: publisher.pub,
        rollbackOnFailure: false,
        healthProbes: { http: [{ name: 'gateway', url: `http://127.0.0.1:${probePort}/${id}`, timeoutMs: 2000 }] },
      }),
    );

    const diskReceipt = JSON.parse(readFileSync(receiptFile, 'utf8'));
    assert.equal(diskReceipt.solutionVersion, '2.0.0');
    assert.equal(diskReceipt.digest, dApp2);
    assert.equal(diskReceipt.foundryVersion, '2.0.0');
    assert.equal(diskReceipt.components['mdn-foundry'].version, '2.0.0');
    assert.equal(diskReceipt.components.eigos.version, '2.0.0');
    assert.equal(diskReceipt.health.status, 'unhealthy');
    assert.equal(diskReceipt.health.checks.rollback.status, 'disabled');
    assert.match(diskReceipt.blockedReason, /^spoke_apply_failed:/);

    const hubStatus = await hub.registry.statusOne(id);
    assert.equal(hubStatus.healthStatus, 'unhealthy');
    assert.match(hubStatus.blockedReason, /^spoke_apply_failed:/);
    assert.equal(hubStatus.actual.solutionVersion, '2.0.0');
    assert.equal(hubStatus.actual.archiveDigest, dApp2);
    assert.equal(hubStatus.actual.foundryVersion, '2.0.0');
    assert.equal(hubStatus.components['mdn-foundry'].version, '2.0.0');
    assert.equal(hubStatus.components.eigos.version, '2.0.0');
  }
});

test('Post-probe full rollback with minimal { target, digest } rollback receipt cleanly reverts foundryVersion, release, projection, and receiptFile through the module and launcher', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-minimal-rb-')));
  let hub;
  let probeSrv;
  t.after(async () => {
    if (hub) await hub.close();
    await closeServer(probeSrv);
    rmSync(dir, { recursive: true, force: true });
  });

  const publisher = makeEd25519();
  const keys = {
    'min-prior-js': makeEd25519(),
    'min-prior-cli': makeEd25519(),
    'min-null-js': makeEd25519(),
    'min-null-cli': makeEd25519(),
  };
  const dV1 = sha256('eigos-min-1.0.0');
  const dV2 = sha256('eigos-min-2.0.0');

  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });
  writeFileSync(join(artifactDir, `${dV2}.tar.gz`), 'eigos-min-2.0.0');

  const adminToken = 'apollo-min-rb-token-0123456789abcdef';
  hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir,
    operatorToken: adminToken,
    publisherPublicKeys: publisher.pub,
    requireSignature: true,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;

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

  assert.equal((await opFetch('/api/v1/releases', {
    method: 'POST',
    body: JSON.stringify({
      signatureEnvelope: signReleaseAttestation({
        solution: 'eigos',
        solutionVersion: '2.0.0',
        kind: 'solution',
        archiveDigest: dV2,
        channel: 'release',
        migration: { mode: 'online', reversible: true },
      }, publisher.priv, 'ci'),
    }),
  })).status, 201);

  for (const [id, kp] of Object.entries(keys)) {
    assert.equal((await opFetch('/api/v1/installations', {
      method: 'POST',
      body: JSON.stringify({
        installationId: id,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '2.0.0',
        desiredArchiveDigest: dV2,
        publicKeyPem: kp.pub,
      }),
    })).status, 201);
  }

  const stateDir = join(dir, 'active');
  mkdirSync(stateDir, { recursive: true });
  probeSrv = createServer((req, res) => {
    const id = req.url.slice(1);
    const cur = readFileSync(join(stateDir, id), 'utf8').trim();
    if (cur === dV2) {
      res.writeHead(503, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'v2_probe_crash' }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  const probePort = await listenServer(probeSrv);

  // Forward apply emits rich 2.0.0 installation metadata (foundry 2.0.0, rel-2.0.0, proj-2.0.0, extraV2Field);
  // rollback emits a minimal { target, digest } receipt with NO installation object!
  const adapter = join(dir, 'minimal-rb-adapter.cjs');
  writeFileSync(adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const [_op, target, digest] = process.argv.slice(2);
fs.writeFileSync(path.join(${JSON.stringify(stateDir)}, target), digest);
if (process.env.MDN_ROLLBACK === 'true') {
  console.log(JSON.stringify({ target, digest }));
  process.exit(0);
}
console.log(JSON.stringify({
  target,
  digest,
  installation: {
    instance: target,
    release: 'rel-2.0.0',
    projection: 'proj-2.0.0',
    foundry: { version: '2.0.0' },
    extraV2Field: 'must-not-leak-after-rollback',
  },
}));
`, { mode: 0o755 });

  // Variant A: prior receipt had 1.0.0 foundry, release, projection, bindings (no components map)
  for (const [id, useLauncher] of [['min-prior-js', false], ['min-prior-cli', true]]) {
    const cacheDir = join(dir, `cache-${id}`);
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(join(cacheDir, `${dV1}.tar.gz`), 'eigos-min-1.0.0');
    writeFileSync(join(stateDir, id), dV1);

    const receiptFile = join(dir, `receipt-${id}.json`);
    writeFileSync(receiptFile, JSON.stringify({
      solution: 'eigos',
      solutionVersion: '1.0.0',
      digest: dV1,
      release: 'rel-1.0.0',
      projection: 'proj-1.0.0',
      bindings: 'bind-1.0.0',
      foundry: { version: '1.0.0' },
    }, null, 2));

    const res = await runSpoke({
      useLauncher,
      dir,
      hubUrl,
      installationId: id,
      adapter,
      receiptFile,
      cacheDir,
      spokeKey: keys[id],
      publisherPub: publisher.pub,
      rollbackOnFailure: true,
      healthProbes: { http: [{ name: 'gateway', url: `http://127.0.0.1:${probePort}/${id}`, timeoutMs: 2000 }] },
    });

    assert.equal(res.action, 'rolled_back');
    assert.equal(res.postReport.health.status, 'degraded');
    assert.match(res.postReport.blockedReason, /^auto_rolled_back:/);
    assert.equal(res.postReport.actual.solutionVersion, '1.0.0');
    assert.equal(res.postReport.actual.archiveDigest, dV1);
    assert.equal(res.postReport.actual.foundryVersion, '1.0.0');
    assert.equal(res.postReport.actual.ontologyRelease, 'rel-1.0.0');
    assert.equal(res.postReport.actual.projectionFingerprint, 'proj-1.0.0');
    assert.equal(res.postReport.actual.components, undefined);

    const diskReceipt = JSON.parse(readFileSync(receiptFile, 'utf8'));
    assert.equal(diskReceipt.solutionVersion, '1.0.0');
    assert.equal(diskReceipt.digest, dV1);
    assert.equal(diskReceipt.release, 'rel-1.0.0');
    assert.equal(diskReceipt.projection, 'proj-1.0.0');
    assert.equal(diskReceipt.bindings, 'bind-1.0.0');
    assert.equal(diskReceipt.foundryVersion, '1.0.0');
    assert.equal(diskReceipt.foundry?.version, '1.0.0');
    assert.equal(diskReceipt.extraV2Field, undefined);
    assert.equal(diskReceipt.components, undefined);

    const reloaded = readLocalState({ receiptFile, solution: 'eigos' });
    assert.equal(reloaded.foundryVersion, '1.0.0');
    assert.equal(reloaded.ontologyRelease, 'rel-1.0.0');
    assert.equal(reloaded.projectionFingerprint, 'proj-1.0.0');
    assert.equal(reloaded.components, null);
  }

  // Variant B: prior receipt had NO foundry, NO release, NO projection, NO components -> must clear all 2.0.0 fields cleanly!
  for (const [id, useLauncher] of [['min-null-js', false], ['min-null-cli', true]]) {
    const cacheDir = join(dir, `cache-${id}`);
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(join(cacheDir, `${dV1}.tar.gz`), 'eigos-min-1.0.0');
    writeFileSync(join(stateDir, id), dV1);

    const receiptFile = join(dir, `receipt-${id}.json`);
    writeFileSync(receiptFile, JSON.stringify({
      solution: 'eigos',
      solutionVersion: '1.0.0',
      digest: dV1,
    }, null, 2));

    const res = await runSpoke({
      useLauncher,
      dir,
      hubUrl,
      installationId: id,
      adapter,
      receiptFile,
      cacheDir,
      spokeKey: keys[id],
      publisherPub: publisher.pub,
      rollbackOnFailure: true,
      healthProbes: { http: [{ name: 'gateway', url: `http://127.0.0.1:${probePort}/${id}`, timeoutMs: 2000 }] },
    });

    assert.equal(res.action, 'rolled_back');
    assert.equal(res.postReport.actual.foundryVersion, null);
    assert.equal(res.postReport.actual.ontologyRelease, null);
    assert.equal(res.postReport.actual.projectionFingerprint, null);
    assert.equal(res.postReport.actual.components, undefined);

    const diskReceipt = JSON.parse(readFileSync(receiptFile, 'utf8'));
    assert.equal(diskReceipt.release, undefined);
    assert.equal(diskReceipt.projection, undefined);
    assert.equal(diskReceipt.foundry, undefined);
    assert.equal(diskReceipt.foundryVersion, undefined);
    assert.equal(diskReceipt.extraV2Field, undefined);
    assert.equal(diskReceipt.components, undefined);

    const reloaded = readLocalState({ receiptFile, solution: 'eigos' });
    assert.equal(reloaded.foundryVersion, null);
    assert.equal(reloaded.ontologyRelease, null);
    assert.equal(reloaded.projectionFingerprint, null);
    assert.equal(reloaded.components, null);
  }
});

test('a failed apply with neither prior archive preserves the running Engine and old App on disk and at the Hub', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-no-prior-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const publisher = makeEd25519();
  const spokeKey = makeEd25519();
  const id = 'empty-cache';
  const dEngine1 = sha256('engine-1.0.0');
  const dEngine2 = sha256('engine-2.0.0');
  const dApp1 = sha256('app-1.0.0');
  const dApp2 = sha256('app-2.0.0');
  const { hub, hubUrl } = await setupMultiStepHub(t, dir, {
    publisher, dEngine1, dEngine2, dApp1, dApp2, installations: [{ id, pub: spokeKey.pub }],
  });
  t.after(() => hub.close());
  const receiptFile = join(dir, 'receipt.json');
  writeFileSync(receiptFile, JSON.stringify({
    solution: 'eigos', solutionVersion: '1.0.0', digest: dApp1, foundry: { version: '1.0.0' },
    components: {
      'mdn-foundry': { version: '1.0.0', archiveDigest: dEngine1, kind: 'engine' },
      eigos: { version: '1.0.0', archiveDigest: dApp1, kind: 'solution' },
    },
  }));
  const adapter = join(dir, 'apply.sh');
  writeFileSync(adapter, `#!/bin/sh
set -eu
if [ "$3" = "${dApp2}" ]; then echo simulated_app_v2_apply_crash >&2; exit 1; fi
[ "$3" = "${dEngine2}" ]
printf '{"target":"%s","digest":"%s","installation":{"foundry":{"version":"2.0.0"}}}\\n' "$2" "$3"
`, { mode: 0o755 });
  await assert.rejects(runSpoke({
    useLauncher: true, dir, hubUrl, installationId: id, adapter, receiptFile,
    cacheDir: join(dir, 'cache'), spokeKey, publisherPub: publisher.pub,
  }), /simulated_app_v2_apply_crash/);

  const status = await hub.registry.statusOne(id);
  const disk = JSON.parse(readFileSync(receiptFile, 'utf8'));
  assert.equal(status.healthStatus, 'unhealthy');
  assert.equal(status.healthChecks.rollback.status, 'failed');
  assert.equal(disk.health.status, 'unhealthy');
  assert.equal(disk.health.checks.rollback.status, 'failed');
  assert.match(status.blockedReason, /^spoke_apply_failed:/);
  assert.match(disk.blockedReason, /^spoke_apply_failed:/);
  assert.equal(status.actual.foundryVersion, '2.0.0');
  assert.equal(disk.foundryVersion, '2.0.0');
  for (const { components } of [status, disk]) {
    assert.equal(components['mdn-foundry'].version, '2.0.0');
    assert.equal(components['mdn-foundry'].archiveDigest, dEngine2);
    assert.equal(components.eigos.version, '1.0.0');
    assert.equal(components.eigos.archiveDigest, dApp1);
  }
});
