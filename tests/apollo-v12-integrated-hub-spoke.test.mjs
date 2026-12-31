import { testDatabase } from './postgres.mjs';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import {
  generateRecipientKeyPair,
  sealBundle,
  SEALED_BUNDLE_FORMAT,
  SEALED_BUNDLE_MAGIC,
} from '../bundle-crypto.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { readLocalState, reconcileOnce } from '../spoke.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = dirname(__dirname);
const spokeLauncher = join(repoRoot, 'deploy/apollo-spoke');

const sha = (data) => createHash('sha256').update(data).digest('hex');

function makeEd25519() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    pub: publicKey.export({ type: 'spki', format: 'pem' }),
    priv: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

function createTarGz(srcDir, outFile) {
  execFileSync('tar', ['-czf', outFile, '-C', srcDir, '.']);
  return sha(readFileSync(outFile));
}

function signSpokeArtifactHeaders(installationId, digest, privateKeyPem, now = new Date()) {
  const ts = now.toISOString();
  const msg = Buffer.from(`${installationId}\n${ts}\n${digest}`, 'utf8');
  return {
    'x-apollo-installation': installationId,
    'x-apollo-timestamp': ts,
    'x-apollo-signature': cryptoSign(null, msg, privateKeyPem).toString('base64'),
  };
}

async function opApi(hubUrl, operatorToken, path, { method = 'GET', body = undefined } = {}) {
  const isBytes = body instanceof Uint8Array || Buffer.isBuffer(body);
  const res = await fetch(`${hubUrl}${path}`, {
    method,
    headers: {
      authorization: `Bearer ${operatorToken}`,
      ...(body !== undefined && !isBytes ? { 'content-type': 'application/json' } : {}),
    },
    body: body === undefined ? undefined : (isBytes ? body : JSON.stringify(body)),
  });
  const text = await res.text();
  let parsed = text;
  try {
    parsed = JSON.parse(text);
  } catch {
    // Keep raw text if not JSON
  }
  return { status: res.status, headers: res.headers, body: parsed };
}

function makeAdapter(dir, name, {
  logFile,
  failFlagFile = null,
  failDigest = null,
  expectedPlaintextSha = null,
} = {}) {
  const adapterPath = join(dir, name);
  writeFileSync(adapterPath, `#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, readFileSync } from 'node:fs';

const [, , op, target, digest, archivePath] = process.argv;
const failFlag = ${JSON.stringify(failFlagFile)};
const failDigest = ${JSON.stringify(failDigest)};
const expectedPlainSha = ${JSON.stringify(expectedPlaintextSha)};
const logFile = ${JSON.stringify(logFile)};

appendFileSync(logFile, [op, target, digest, process.env.MDN_ROLLBACK || '0'].join('|') + '\\n');

if (failFlag && failDigest && digest === failDigest && existsSync(failFlag)) {
  console.error('Simulated rollout failure for ' + digest);
  process.exit(1);
}

if (expectedPlainSha) {
  const actualSha = createHash('sha256').update(readFileSync(archivePath)).digest('hex');
  if (actualSha !== expectedPlainSha) {
    console.error('Expected plaintext sha ' + expectedPlainSha + ' got ' + actualSha);
    process.exit(2);
  }
}

console.log(JSON.stringify({
  target,
  digest,
  installation: {
    solution: process.env.MDN_PRODUCT_NAME || 'eigos',
    solutionVersion: process.env.MDN_PRODUCT_VERSION || '1.0.0',
    digest,
  },
}));
`, { mode: 0o755 });
  chmodSync(adapterPath, 0o755);
  return adapterPath;
}

async function runLauncherSpokeOnce(cfgPath) {
  const { stdout } = await execFileAsync(spokeLauncher, ['--config', cfgPath, '--once'], {
    encoding: 'utf8',
  });
  return JSON.parse(stdout);
}

// =============================================================================
// (a) Hub resume() -> resumeGeneration unlocking the module and launcher
//     failedTargetDigest circuit breaker
// =============================================================================
test('Integrated (a): Hub resume() advances resumeGeneration and unlocks failedTargetDigest circuit breaker on the module and launcher', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v12-int-a-')));
  const operatorToken = 'op-int-a-token-12345678';
  const pubKey = makeEd25519();
  const nodeKey = makeEd25519();
  const launcherKey = makeEd25519();

  const hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir: join(dir, 'artifacts'),
    operatorToken,
    publisherPublicKeys: { 'pub-int': pubKey.pub },
    requireSignature: true,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  // Build signed v1.0.0 and v2.0.0 tarballs
  const pkgSrc = join(dir, 'pkg');
  mkdirSync(pkgSrc, { recursive: true });
  writeFileSync(join(pkgSrc, 'version.txt'), '1.0.0\n');
  const tarV1 = join(dir, 'v1.tar.gz');
  const dV1 = createTarGz(pkgSrc, tarV1);
  writeFileSync(join(pkgSrc, 'version.txt'), '2.0.0\n');
  const tarV2 = join(dir, 'v2.tar.gz');
  const dV2 = createTarGz(pkgSrc, tarV2);

  const sigV1 = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '1.0.0',
    kind: 'solution',
    archiveDigest: dV1,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  }, pubKey.priv, 'pub-int');
  const sigV2 = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '2.0.0',
    kind: 'solution',
    archiveDigest: dV2,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  }, pubKey.priv, 'pub-int');

  assert.equal((await opApi(hubUrl, operatorToken, `/api/v1/artifacts/${dV1}`, { method: 'PUT', body: readFileSync(tarV1) })).status, 201);
  assert.equal((await opApi(hubUrl, operatorToken, `/api/v1/artifacts/${dV2}`, { method: 'PUT', body: readFileSync(tarV2) })).status, 201);
  assert.equal((await opApi(hubUrl, operatorToken, '/api/v1/releases', { method: 'POST', body: { signatureEnvelope: sigV1 } })).status, 201);
  assert.equal((await opApi(hubUrl, operatorToken, '/api/v1/releases', { method: 'POST', body: { signatureEnvelope: sigV2 } })).status, 201);

  for (const [instId, pub] of [['int-cb-node', nodeKey.pub], ['int-cb-launcher', launcherKey.pub]]) {
    assert.equal((await opApi(hubUrl, operatorToken, '/api/v1/installations', {
      method: 'POST',
      body: {
        installationId: instId,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '2.0.0',
        desiredArchiveDigest: dV2,
        publicKeyPem: pub,
      },
    })).status, 201);
  }

  // Seed both spokes on v1.0.0 with v1 archive cached (enables real auto-rollback on dV2 failure)
  const nodeReceipt = join(dir, 'node-receipt.json');
  const nodeCache = join(dir, 'node-cache');
  const nodeLog = join(dir, 'node-adapter.log');
  const nodeFailFlag = join(dir, 'node-fail.flag');
  mkdirSync(nodeCache, { recursive: true });
  writeFileSync(join(nodeCache, `${dV1}.tar.gz`), readFileSync(tarV1));
  writeFileSync(nodeFailFlag, 'fail-once\n');
  writeFileSync(nodeReceipt, JSON.stringify({
    solution: 'eigos',
    solutionVersion: '1.0.0',
    digest: dV1,
    lastResumeGeneration: 0,
    health: { status: 'healthy', lastVerifiedAt: '2026-12-20T00:00:00.000Z' },
  }));
  const nodeAdapter = makeAdapter(dir, 'node-adapter.mjs', {
    logFile: nodeLog,
    failFlagFile: nodeFailFlag,
    failDigest: dV2,
  });

  const launcherReceipt = join(dir, 'launcher-receipt.json');
  const launcherCache = join(dir, 'launcher-cache');
  const launcherLog = join(dir, 'launcher-adapter.log');
  const launcherFailFlag = join(dir, 'launcher-fail.flag');
  mkdirSync(launcherCache, { recursive: true });
  writeFileSync(join(launcherCache, `${dV1}.tar.gz`), readFileSync(tarV1));
  writeFileSync(launcherFailFlag, 'fail-once\n');
  writeFileSync(launcherReceipt, JSON.stringify({
    solution: 'eigos',
    solutionVersion: '1.0.0',
    digest: dV1,
    lastResumeGeneration: 0,
    health: { status: 'healthy', lastVerifiedAt: '2026-12-20T00:00:00.000Z' },
  }));
  const launcherAdapter = makeAdapter(dir, 'launcher-adapter.mjs', {
    logFile: launcherLog,
    failFlagFile: launcherFailFlag,
    failDigest: dV2,
  });

  const launcherPrivFile = join(dir, 'launcher.pem');
  const launcherPubFile = join(dir, 'pub.json');
  const launcherCfgFile = join(dir, 'launcher-cb.json');
  writeFileSync(launcherPrivFile, launcherKey.priv, { mode: 0o600 });
  writeFileSync(launcherPubFile, JSON.stringify({ 'pub-int': pubKey.pub }));
  writeFileSync(launcherCfgFile, JSON.stringify({
    hubUrl,
    installationId: 'int-cb-launcher',
    customer: 'acme',
    stage: 'production',
    solution: 'eigos',
    adapter: launcherAdapter,
    receiptFile: launcherReceipt,
    archiveCacheDir: launcherCache,
    privateKeyFile: launcherPrivFile,
    publisherPublicKeyFile: launcherPubFile,
    requirePublisherSignature: true,
    rollbackOnFailure: true,
  }));

  const nodeCfg = {
    hubUrl,
    installationId: 'int-cb-node',
    customer: 'acme',
    stage: 'production',
    solution: 'eigos',
    adapter: nodeAdapter,
    receiptFile: nodeReceipt,
    archiveCacheDir: nodeCache,
    privateKeyPem: nodeKey.priv,
    publisherPublicKeys: { 'pub-int': pubKey.pub },
    requirePublisherSignature: true,
    rollbackOnFailure: true,
  };

  // Step 1: First rollout fails on both Spokes -> both auto-rollback to dV1, set local failedTargetDigest=dV2,
  // and Hub records failedTargetDigest=dV2 + auto-pauses.
  const nodeFail = await reconcileOnce(nodeCfg);
  assert.equal(nodeFail.action, 'rolled_back');
  assert.equal(readLocalState({ receiptFile: nodeReceipt }).failedTargetDigest, dV2);
  assert.equal(readLocalState({ receiptFile: nodeReceipt }).lastResumeGeneration, 0);

  const launcherFail = await runLauncherSpokeOnce(launcherCfgFile);
  assert.equal(launcherFail.action, 'rolled_back');
  assert.equal(JSON.parse(readFileSync(launcherReceipt, 'utf8')).failedTargetDigest, dV2);

  const hubNodeFailed = await opApi(hubUrl, operatorToken, '/api/v1/installations/int-cb-node');
  const hubLauncherFailed = await opApi(hubUrl, operatorToken, '/api/v1/installations/int-cb-launcher');
  assert.equal(hubNodeFailed.body.failedTargetDigest, dV2);
  assert.equal(hubNodeFailed.body.paused, true);
  assert.equal(hubNodeFailed.body.resumeGeneration, 0);
  assert.equal(hubLauncherFailed.body.failedTargetDigest, dV2);
  assert.equal(hubLauncherFailed.body.paused, true);
  assert.equal(hubLauncherFailed.body.resumeGeneration, 0);

  // Step 2: Before Hub resume(), both Spokes stay blocked with local failedTargetDigest intact
  const nodePreResume = await reconcileOnce(nodeCfg);
  assert.equal(nodePreResume.action, 'blocked');
  assert.equal(nodePreResume.directive.resumeGeneration, 0);
  assert.equal(readLocalState({ receiptFile: nodeReceipt }).failedTargetDigest, dV2);

  const launcherPreResume = await runLauncherSpokeOnce(launcherCfgFile);
  assert.equal(launcherPreResume.action, 'blocked');
  assert.equal(launcherPreResume.directive.resumeGeneration, 0);
  assert.equal(JSON.parse(readFileSync(launcherReceipt, 'utf8')).failedTargetDigest, dV2);

  // Step 3: First Hub resume() (gen 0 -> 1) while fail flags are STILL present:
  // Both Spokes MUST unlock from stale gen-0 receipt, retry dV2, fail a SECOND time,
  // re-trip Hub circuit breaker, clear stale clearedFailedTargetDigest, and keep local failedTargetDigest locked!
  const resNode1 = await opApi(hubUrl, operatorToken, '/api/v1/installations/int-cb-node/resume', { method: 'POST', body: {} });
  assert.equal(resNode1.status, 200);
  assert.equal(resNode1.body.resumeGeneration, 1);
  assert.equal(resNode1.body.clearedFailedTargetDigest, dV2);
  assert.equal(resNode1.body.failedTargetDigest, null);

  const resLauncher1 = await opApi(hubUrl, operatorToken, '/api/v1/installations/int-cb-launcher/resume', { method: 'POST', body: {} });
  assert.equal(resLauncher1.status, 200);
  assert.equal(resLauncher1.body.resumeGeneration, 1);
  assert.equal(resLauncher1.body.clearedFailedTargetDigest, dV2);
  assert.equal(resLauncher1.body.failedTargetDigest, null);

  const nodeFail2 = await reconcileOnce(nodeCfg);
  assert.equal(nodeFail2.action, 'rolled_back');
  assert.equal(readLocalState({ receiptFile: nodeReceipt }).failedTargetDigest, dV2);
  assert.equal(readLocalState({ receiptFile: nodeReceipt }).lastResumeGeneration, 1);

  const launcherFail2 = await runLauncherSpokeOnce(launcherCfgFile);
  assert.equal(launcherFail2.action, 'rolled_back');
  assert.equal(JSON.parse(readFileSync(launcherReceipt, 'utf8')).failedTargetDigest, dV2);
  assert.equal(JSON.parse(readFileSync(launcherReceipt, 'utf8')).lastResumeGeneration, 1);

  // Verify Hub cleared stale clearedFailedTargetDigest on second failure and re-paused both installations
  const hubNodeFailed2 = await opApi(hubUrl, operatorToken, '/api/v1/installations/int-cb-node');
  const hubLauncherFailed2 = await opApi(hubUrl, operatorToken, '/api/v1/installations/int-cb-launcher');
  assert.equal(hubNodeFailed2.body.failedTargetDigest, dV2);
  assert.equal(hubNodeFailed2.body.clearedFailedTargetDigest, null);
  assert.equal(hubNodeFailed2.body.paused, true);
  assert.equal(hubLauncherFailed2.body.failedTargetDigest, dV2);
  assert.equal(hubLauncherFailed2.body.clearedFailedTargetDigest, null);
  assert.equal(hubLauncherFailed2.body.paused, true);

  // Clear simulated failure flags now, then verify a tick BEFORE second resume() stays blocked
  // and does NOT wipe local failedTargetDigest!
  unlinkSync(nodeFailFlag);
  unlinkSync(launcherFailFlag);

  const nodePreResume2 = await reconcileOnce(nodeCfg);
  assert.equal(nodePreResume2.action, 'blocked');
  assert.equal(nodePreResume2.directive.resumeGeneration, 1);
  assert.equal(nodePreResume2.directive.clearedFailedTargetDigest, undefined);
  assert.equal(readLocalState({ receiptFile: nodeReceipt }).failedTargetDigest, dV2);

  const launcherPreResume2 = await runLauncherSpokeOnce(launcherCfgFile);
  assert.equal(launcherPreResume2.action, 'blocked');
  assert.equal(launcherPreResume2.directive.resumeGeneration, 1);
  assert.equal(launcherPreResume2.directive.clearedFailedTargetDigest, undefined);
  assert.equal(JSON.parse(readFileSync(launcherReceipt, 'utf8')).failedTargetDigest, dV2);

  // Step 4: Second Hub resume() (gen 1 -> 2) unlocks the module and launcher and converges to in_sync!
  const resNode2 = await opApi(hubUrl, operatorToken, '/api/v1/installations/int-cb-node/resume', { method: 'POST', body: {} });
  assert.equal(resNode2.status, 200);
  assert.equal(resNode2.body.resumeGeneration, 2);
  assert.equal(resNode2.body.clearedFailedTargetDigest, dV2);
  assert.equal(resNode2.body.failedTargetDigest, null);

  const resLauncher2 = await opApi(hubUrl, operatorToken, '/api/v1/installations/int-cb-launcher/resume', { method: 'POST', body: {} });
  assert.equal(resLauncher2.status, 200);
  assert.equal(resLauncher2.body.resumeGeneration, 2);
  assert.equal(resLauncher2.body.clearedFailedTargetDigest, dV2);
  assert.equal(resLauncher2.body.failedTargetDigest, null);

  const nodeApplied = await reconcileOnce(nodeCfg);
  assert.equal(nodeApplied.action, 'applied');
  assert.equal(nodeApplied.directive.resumeGeneration, 2);
  assert.equal(nodeApplied.directive.clearedFailedTargetDigest, dV2);
  assert.equal(readLocalState({ receiptFile: nodeReceipt }).failedTargetDigest, null);
  assert.equal(readLocalState({ receiptFile: nodeReceipt }).lastResumeGeneration, 2);
  assert.equal(readLocalState({ receiptFile: nodeReceipt }).archiveDigest, dV2);

  const launcherApplied = await runLauncherSpokeOnce(launcherCfgFile);
  assert.equal(launcherApplied.action, 'applied');
  assert.equal(launcherApplied.directive.resumeGeneration, 2);
  assert.equal(launcherApplied.directive.clearedFailedTargetDigest, dV2);
  const launcherReceiptAfter = JSON.parse(readFileSync(launcherReceipt, 'utf8'));
  assert.equal(launcherReceiptAfter.failedTargetDigest ?? null, null);
  assert.equal(launcherReceiptAfter.lastResumeGeneration, 2);
  assert.equal(launcherReceiptAfter.digest, dV2);

  const hubNodeDone = await opApi(hubUrl, operatorToken, '/api/v1/installations/int-cb-node');
  const hubLauncherDone = await opApi(hubUrl, operatorToken, '/api/v1/installations/int-cb-launcher');
  assert.equal(hubNodeDone.body.drift, 'in_sync');
  assert.equal(hubNodeDone.body.actual.archiveDigest, dV2);
  assert.equal(hubLauncherDone.body.drift, 'in_sync');
  assert.equal(hubLauncherDone.body.actual.archiveDigest, dV2);
});

// =============================================================================
// (b) Hub recall rollback:
//     (b1) actualRel.migration.reversible: false -> module and launcher block
//          (`irreversible_migration_blocked`)
//     (b2) actualRel.migration.reversible: true with safeTarget.migration.reversible: false
//          -> module and launcher succeed (`rolled_back`)
// =============================================================================
test('Integrated (b): Hub recall rollback enforces actualRel.migration.reversible across the module and launcher', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v12-int-b-')));
  const operatorToken = 'op-int-b-token-12345678';
  const pubKey = makeEd25519();

  const hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir: join(dir, 'artifacts'),
    operatorToken,
    publisherPublicKeys: { 'pub-recall': pubKey.pub },
    requireSignature: true,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const makeRelease = async (solution, version, reversible) => {
    const src = join(dir, `src-${solution}-${version}`);
    mkdirSync(src, { recursive: true });
    writeFileSync(join(src, 'version.txt'), `${solution}@${version}\n`);
    const tarPath = join(dir, `${solution}-${version}.tar.gz`);
    const digest = createTarGz(src, tarPath);
    const sig = signReleaseAttestation({
      solution,
      solutionVersion: version,
      kind: 'solution',
      archiveDigest: digest,
      channel: 'release',
      migration: { mode: reversible ? 'online' : 'maintenance', reversible },
    }, pubKey.priv, 'pub-recall');
    assert.equal((await opApi(hubUrl, operatorToken, `/api/v1/artifacts/${digest}`, { method: 'PUT', body: readFileSync(tarPath) })).status, 201);
    assert.equal((await opApi(hubUrl, operatorToken, '/api/v1/releases', { method: 'POST', body: { signatureEnvelope: sig } })).status, 201);
    return { digest, sig, tarPath };
  };

  // Suite b1: solution "irrev-app" — 1.0.0 (reversible: true) -> 2.0.0 (reversible: false, RECALLED)
  const b1Safe = await makeRelease('irrev-app', '1.0.0', true);
  const b1Recalled = await makeRelease('irrev-app', '2.0.0', false);
  assert.equal((await opApi(hubUrl, operatorToken, '/api/v1/recalls', {
    method: 'POST',
    body: { archiveDigest: b1Recalled.digest, reason: 'CVE-2026-IRREV' },
  })).status, 201);

  // Suite b2: solution "rev-app" — 1.0.0 (reversible: false) -> 2.0.0 (reversible: true, RECALLED)
  const b2Safe = await makeRelease('rev-app', '1.0.0', false);
  const b2Recalled = await makeRelease('rev-app', '2.0.0', true);
  assert.equal((await opApi(hubUrl, operatorToken, '/api/v1/recalls', {
    method: 'POST',
    body: { archiveDigest: b2Recalled.digest, reason: 'CVE-2026-REV' },
  })).status, 201);

  const pubJsonFile = join(dir, 'pub-recall.json');
  writeFileSync(pubJsonFile, JSON.stringify({ 'pub-recall': pubKey.pub }));

  // --- (b1) actualRel.migration.reversible: false -> BOTH module and launcher MUST block! ---
  const b1NodeKey = makeEd25519();
  const b1LauncherKey = makeEd25519();
  for (const [id, pub] of [['b1-node', b1NodeKey.pub], ['b1-launcher', b1LauncherKey.pub]]) {
    assert.equal((await opApi(hubUrl, operatorToken, '/api/v1/installations', {
      method: 'POST',
      body: {
        installationId: id,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'irrev-app',
        desiredSolutionVersion: '2.0.0',
        desiredArchiveDigest: b1Recalled.digest,
        publicKeyPem: pub,
      },
    })).status, 201);
  }

  const b1NodeLog = join(dir, 'b1-node.log');
  const b1NodeAdapter = makeAdapter(dir, 'b1-node-adapter.mjs', { logFile: b1NodeLog });
  const b1NodeReceipt = join(dir, 'b1-node-receipt.json');
  writeFileSync(b1NodeReceipt, JSON.stringify({
    solution: 'irrev-app',
    solutionVersion: '2.0.0',
    digest: b1Recalled.digest,
    health: { status: 'healthy', lastVerifiedAt: '2026-12-20T00:00:00.000Z' },
  }));

  const b1NodeRes = await reconcileOnce({
    hubUrl,
    installationId: 'b1-node',
    customer: 'acme',
    stage: 'production',
    solution: 'irrev-app',
    adapter: b1NodeAdapter,
    receiptFile: b1NodeReceipt,
    archiveCacheDir: join(dir, 'b1-node-cache'),
    privateKeyPem: b1NodeKey.priv,
    publisherPublicKeys: { 'pub-recall': pubKey.pub },
    requirePublisherSignature: true,
  });
  assert.equal(b1NodeRes.directive.action, 'rollback');
  assert.equal(b1NodeRes.directive.archiveDigest, b1Safe.digest);
  assert.equal(b1NodeRes.directive.reversible, false, 'Hub MUST set reversible=false from recalled actualRel');
  assert.equal(b1NodeRes.action, 'blocked');
  assert.equal(b1NodeRes.reason, 'irreversible_migration_blocked');
  assert.equal(existsSync(b1NodeLog), false, 'Node Spoke adapter MUST NOT execute when rollback is irreversible');
  const b1NodeHub = await opApi(hubUrl, operatorToken, '/api/v1/installations/b1-node');
  assert.match(b1NodeHub.body.blockedReason, /^irreversible_migration_blocked:/);

  const b1LauncherLog = join(dir, 'b1-launcher.log');
  const b1LauncherAdapter = makeAdapter(dir, 'b1-launcher-adapter.mjs', { logFile: b1LauncherLog });
  const b1LauncherReceipt = join(dir, 'b1-launcher-receipt.json');
  const b1LauncherPriv = join(dir, 'b1-launcher.pem');
  const b1LauncherCfg = join(dir, 'b1-launcher.json');
  writeFileSync(b1LauncherPriv, b1LauncherKey.priv, { mode: 0o600 });
  writeFileSync(b1LauncherReceipt, JSON.stringify({
    solution: 'irrev-app',
    solutionVersion: '2.0.0',
    digest: b1Recalled.digest,
    health: { status: 'healthy', lastVerifiedAt: '2026-12-20T00:00:00.000Z' },
  }));
  writeFileSync(b1LauncherCfg, JSON.stringify({
    hubUrl,
    installationId: 'b1-launcher',
    customer: 'acme',
    stage: 'production',
    solution: 'irrev-app',
    adapter: b1LauncherAdapter,
    receiptFile: b1LauncherReceipt,
    archiveCacheDir: join(dir, 'b1-launcher-cache'),
    privateKeyFile: b1LauncherPriv,
    publisherPublicKeyFile: pubJsonFile,
    requirePublisherSignature: true,
  }));

  const b1LauncherRes = await runLauncherSpokeOnce(b1LauncherCfg);
  assert.equal(b1LauncherRes.directive.action, 'rollback');
  assert.equal(b1LauncherRes.directive.archiveDigest, b1Safe.digest);
  assert.equal(b1LauncherRes.directive.reversible, false);
  assert.equal(b1LauncherRes.action, 'blocked');
  assert.equal(b1LauncherRes.reason, 'irreversible_migration_blocked');
  assert.equal(existsSync(b1LauncherLog), false, 'Spoke launcher adapter MUST NOT execute when rollback is irreversible');
  const b1LauncherHub = await opApi(hubUrl, operatorToken, '/api/v1/installations/b1-launcher');
  assert.match(b1LauncherHub.body.blockedReason, /^irreversible_migration_blocked:/);

  // --- (b2) actualRel.migration.reversible: true + safeTarget.migration.reversible: false -> BOTH succeed! ---
  const b2NodeKey = makeEd25519();
  const b2LauncherKey = makeEd25519();
  for (const [id, pub] of [['b2-node', b2NodeKey.pub], ['b2-launcher', b2LauncherKey.pub]]) {
    assert.equal((await opApi(hubUrl, operatorToken, '/api/v1/installations', {
      method: 'POST',
      body: {
        installationId: id,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'rev-app',
        desiredSolutionVersion: '2.0.0',
        desiredArchiveDigest: b2Recalled.digest,
        publicKeyPem: pub,
      },
    })).status, 201);
  }

  const b2NodeLog = join(dir, 'b2-node.log');
  const b2NodeAdapter = makeAdapter(dir, 'b2-node-adapter.mjs', { logFile: b2NodeLog });
  const b2NodeReceipt = join(dir, 'b2-node-receipt.json');
  writeFileSync(b2NodeReceipt, JSON.stringify({
    solution: 'rev-app',
    solutionVersion: '2.0.0',
    digest: b2Recalled.digest,
    health: { status: 'healthy', lastVerifiedAt: '2026-12-20T00:00:00.000Z' },
  }));

  const b2NodeRes = await reconcileOnce({
    hubUrl,
    installationId: 'b2-node',
    customer: 'acme',
    stage: 'production',
    solution: 'rev-app',
    adapter: b2NodeAdapter,
    receiptFile: b2NodeReceipt,
    archiveCacheDir: join(dir, 'b2-node-cache'),
    privateKeyPem: b2NodeKey.priv,
    publisherPublicKeys: { 'pub-recall': pubKey.pub },
    requirePublisherSignature: true,
  });
  assert.equal(b2NodeRes.directive.action, 'rollback');
  assert.equal(b2NodeRes.directive.archiveDigest, b2Safe.digest);
  assert.equal(b2NodeRes.directive.reversible, true, 'Hub MUST set reversible=true from recalled actualRel');
  assert.equal(b2NodeRes.directive.releaseSignature.migration.reversible, false, 'safeTarget signature itself is reversible:false');
  assert.equal(b2NodeRes.action, 'rolled_back');
  assert.equal(readLocalState({ receiptFile: b2NodeReceipt }).archiveDigest, b2Safe.digest);
  const b2NodeHub = await opApi(hubUrl, operatorToken, '/api/v1/installations/b2-node');
  assert.equal(b2NodeHub.body.actual.archiveDigest, b2Safe.digest);

  const b2LauncherLog = join(dir, 'b2-launcher.log');
  const b2LauncherAdapter = makeAdapter(dir, 'b2-launcher-adapter.mjs', { logFile: b2LauncherLog });
  const b2LauncherReceipt = join(dir, 'b2-launcher-receipt.json');
  const b2LauncherPriv = join(dir, 'b2-launcher.pem');
  const b2LauncherCfg = join(dir, 'b2-launcher.json');
  writeFileSync(b2LauncherPriv, b2LauncherKey.priv, { mode: 0o600 });
  writeFileSync(b2LauncherReceipt, JSON.stringify({
    solution: 'rev-app',
    solutionVersion: '2.0.0',
    digest: b2Recalled.digest,
    health: { status: 'healthy', lastVerifiedAt: '2026-12-20T00:00:00.000Z' },
  }));
  writeFileSync(b2LauncherCfg, JSON.stringify({
    hubUrl,
    installationId: 'b2-launcher',
    customer: 'acme',
    stage: 'production',
    solution: 'rev-app',
    adapter: b2LauncherAdapter,
    receiptFile: b2LauncherReceipt,
    archiveCacheDir: join(dir, 'b2-launcher-cache'),
    privateKeyFile: b2LauncherPriv,
    publisherPublicKeyFile: pubJsonFile,
    requirePublisherSignature: true,
  }));

  const b2LauncherRes = await runLauncherSpokeOnce(b2LauncherCfg);
  assert.equal(b2LauncherRes.directive.action, 'rollback');
  assert.equal(b2LauncherRes.directive.archiveDigest, b2Safe.digest);
  assert.equal(b2LauncherRes.directive.reversible, true);
  assert.equal(b2LauncherRes.directive.releaseSignature.migration.reversible, false);
  assert.equal(b2LauncherRes.action, 'rolled_back');
  assert.equal(JSON.parse(readFileSync(b2LauncherReceipt, 'utf8')).digest, b2Safe.digest);
  const b2LauncherHub = await opApi(hubUrl, operatorToken, '/api/v1/installations/b2-launcher');
  assert.equal(b2LauncherHub.body.actual.archiveDigest, b2Safe.digest);
});

// =============================================================================
// (c) Hub serving .mdn-sealed bundle (MDNSB1\x00\x01) -> the module and launcher
//     unseal and converge to in_sync (fail-closed without key)
// =============================================================================
test('Integrated (c): Hub stages & serves .mdn-sealed (MDNSB1) bundle with sealed metadata/headers; the module and launcher unseal and converge to in_sync', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v12-int-c-')));
  const artifactDir = join(dir, 'artifacts');
  const operatorToken = 'op-int-c-token-12345678';
  const pubKey = makeEd25519();
  const nodeKey = makeEd25519();
  const launcherKey = makeEd25519();
  const recipientKey = generateRecipientKeyPair();

  const hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir,
    operatorToken,
    publisherPublicKeys: { 'pub-sealed': pubKey.pub },
    requireSignature: true,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const pkgSrc = join(dir, 'sealed-src');
  mkdirSync(pkgSrc, { recursive: true });
  writeFileSync(join(pkgSrc, 'model-weights.txt'), 'confidential-enterprise-solution-v5\n');
  const plainTar = join(dir, 'plain.tar.gz');
  const plainSha = createTarGz(pkgSrc, plainTar);

  const sealed = sealBundle(readFileSync(plainTar), {
    publisherPrivateKeyPem: pubKey.priv,
    publisherKeyId: 'pub-sealed',
    recipients: [{ recipientId: 'acme-edge-1', publicKeyPem: recipientKey.publicKeyPem }],
    customer: 'acme',
    tenantId: 'tenant-acme',
    product: 'eigos',
    version: '5.0.0',
  });
  assert.deepEqual(sealed.bundle.subarray(0, 8), SEALED_BUNDLE_MAGIC);
  const sealedSha = sha(sealed.bundle);

  // Stage sealed bundle on Hub -> Hub detects MDNSB1\x00\x01 and stores .mdn-sealed
  const putRes = await opApi(hubUrl, operatorToken, `/api/v1/artifacts/${sealedSha}`, {
    method: 'PUT',
    body: sealed.bundle,
  });
  assert.equal(putRes.status, 201);
  assert.equal(putRes.body.sealed, true);
  assert.equal(putRes.body.sealedFormat, SEALED_BUNDLE_FORMAT);
  assert.equal(putRes.body.plaintextSha256, plainSha);
  assert.equal(existsSync(join(artifactDir, `${sealedSha}.mdn-sealed`)), true, 'Hub must store sealed bundle as .mdn-sealed');

  const sigSealed = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '5.0.0',
    kind: 'solution',
    archiveDigest: sealedSha,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  }, pubKey.priv, 'pub-sealed');

  const relRes = await opApi(hubUrl, operatorToken, '/api/v1/releases', {
    method: 'POST',
    body: { signatureEnvelope: sigSealed },
  });
  assert.equal(relRes.status, 201);
  assert.equal(relRes.body.sealed, true);
  assert.equal(relRes.body.sealedMetadata.plaintextSha256, plainSha);

  for (const [id, pub] of [['sealed-node', nodeKey.pub], ['sealed-launcher', launcherKey.pub]]) {
    assert.equal((await opApi(hubUrl, operatorToken, '/api/v1/installations', {
      method: 'POST',
      body: {
        installationId: id,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '5.0.0',
        desiredArchiveDigest: sealedSha,
        publicKeyPem: pub,
      },
    })).status, 201);
  }

  // Verify live Hub artifact headers for authorized Spoke pull
  const dlCheck = await fetch(`${hubUrl}/spoke/v1/artifacts/${sealedSha}`, {
    headers: signSpokeArtifactHeaders('sealed-node', sealedSha, nodeKey.priv),
  });
  assert.equal(dlCheck.status, 200);
  assert.equal(dlCheck.headers.get('content-type'), 'application/vnd.mdn.sealed-bundle+octet-stream');
  assert.equal(dlCheck.headers.get('x-apollo-sealed'), 'true');
  assert.equal(dlCheck.headers.get('x-apollo-sealed-format'), SEALED_BUNDLE_FORMAT);
  assert.equal(dlCheck.headers.get('x-apollo-plaintext-sha256'), plainSha);
  assert.deepEqual(Buffer.from(await dlCheck.arrayBuffer()), sealed.bundle);

  const adapterLog = join(dir, 'sealed-adapter.log');
  const adapter = makeAdapter(dir, 'sealed-adapter.mjs', {
    logFile: adapterLog,
    expectedPlaintextSha: plainSha,
  });

  // Node Spoke: fail-closed without decryption key, then resume & unseal to in_sync
  const nodeReceipt = join(dir, 'sealed-node-receipt.json');
  const nodeCache = join(dir, 'sealed-node-cache');
  await assert.rejects(() => reconcileOnce({
    hubUrl,
    installationId: 'sealed-node',
    customer: 'acme',
    stage: 'production',
    solution: 'eigos',
    adapter,
    receiptFile: nodeReceipt,
    archiveCacheDir: nodeCache,
    privateKeyPem: nodeKey.priv,
    publisherPublicKeys: { 'pub-sealed': pubKey.pub },
    requirePublisherSignature: true,
  }), /no Spoke decryption key or KEK is configured/i);
  assert.equal(existsSync(adapterLog), false);

  await opApi(hubUrl, operatorToken, '/api/v1/installations/sealed-node/resume', { method: 'POST', body: {} });
  const nodeApplied = await reconcileOnce({
    hubUrl,
    installationId: 'sealed-node',
    customer: 'acme',
    stage: 'production',
    solution: 'eigos',
    adapter,
    receiptFile: nodeReceipt,
    archiveCacheDir: nodeCache,
    privateKeyPem: nodeKey.priv,
    publisherPublicKeys: { 'pub-sealed': pubKey.pub },
    requirePublisherSignature: true,
    decryptionPrivateKeyPem: recipientKey.privateKeyPem,
    decryptionRecipientId: 'acme-edge-1',
  });
  assert.equal(nodeApplied.action, 'applied');
  assert.equal(nodeApplied.directive.sealed, true);
  assert.equal(nodeApplied.directive.plaintextSha256, plainSha);
  assert.equal(nodeApplied.postReport.actual.archiveDigest, sealedSha);
  assert.equal(readLocalState({ receiptFile: nodeReceipt }).plaintextSha256, plainSha);
  const hubNode = await opApi(hubUrl, operatorToken, '/api/v1/installations/sealed-node');
  assert.equal(hubNode.body.drift, 'in_sync');
  assert.equal(hubNode.body.actual.archiveDigest, sealedSha);

  // Spoke launcher: fail-closed without decryption key, then resume & unseal to in_sync
  const launcherPrivFile = join(dir, 'sealed-launcher.pem');
  const launcherPubFile = join(dir, 'sealed-pub.json');
  const launcherDecFile = join(dir, 'sealed-dec.pem');
  const launcherReceipt = join(dir, 'sealed-launcher-receipt.json');
  const launcherCache = join(dir, 'sealed-launcher-cache');
  writeFileSync(launcherPrivFile, launcherKey.priv, { mode: 0o600 });
  writeFileSync(launcherPubFile, JSON.stringify({ 'pub-sealed': pubKey.pub }));
  writeFileSync(launcherDecFile, recipientKey.privateKeyPem, { mode: 0o600 });

  const launcherNoKeyCfg = join(dir, 'sealed-launcher-nokey.json');
  writeFileSync(launcherNoKeyCfg, JSON.stringify({
    hubUrl,
    installationId: 'sealed-launcher',
    customer: 'acme',
    stage: 'production',
    solution: 'eigos',
    adapter,
    receiptFile: launcherReceipt,
    archiveCacheDir: launcherCache,
    privateKeyFile: launcherPrivFile,
    publisherPublicKeyFile: launcherPubFile,
    requirePublisherSignature: true,
  }));
  await assert.rejects(() => runLauncherSpokeOnce(launcherNoKeyCfg));

  await opApi(hubUrl, operatorToken, '/api/v1/installations/sealed-launcher/resume', { method: 'POST', body: {} });
  const launcherWithKeyCfg = join(dir, 'sealed-launcher-withkey.json');
  writeFileSync(launcherWithKeyCfg, JSON.stringify({
    hubUrl,
    installationId: 'sealed-launcher',
    customer: 'acme',
    stage: 'production',
    solution: 'eigos',
    adapter,
    receiptFile: launcherReceipt,
    archiveCacheDir: launcherCache,
    privateKeyFile: launcherPrivFile,
    publisherPublicKeyFile: launcherPubFile,
    requirePublisherSignature: true,
    decryptionKeyFile: launcherDecFile,
    decryptionRecipientId: 'acme-edge-1',
  }));
  const launcherApplied = await runLauncherSpokeOnce(launcherWithKeyCfg);
  assert.equal(launcherApplied.action, 'applied');
  assert.equal(launcherApplied.directive.sealed, true);
  assert.equal(launcherApplied.directive.plaintextSha256, plainSha);
  assert.equal(launcherApplied.postReport.actual.archiveDigest, sealedSha);
  const hubLauncher = await opApi(hubUrl, operatorToken, '/api/v1/installations/sealed-launcher');
  assert.equal(hubLauncher.body.drift, 'in_sync');
  assert.equal(hubLauncher.body.actual.archiveDigest, sealedSha);
  assert.equal(readFileSync(adapterLog, 'utf8').trim().split('\n').length, 2, 'Both the module and launcher spokes ran adapter with verified plaintext');
});

// =============================================================================
// (d) Cross-tenant GET /spoke/v1/artifacts/:digest 403 rejection
// =============================================================================
test('Integrated (d): Cross-tenant GET /spoke/v1/artifacts/:digest returns 403 artifact_forbidden while authorized pulls succeed', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v12-int-d-')));
  const operatorToken = 'op-int-d-token-12345678';
  const pubKey = makeEd25519();
  const tenantAKey = makeEd25519();
  const tenantBKey = makeEd25519();

  const hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir: join(dir, 'artifacts'),
    operatorToken,
    publisherPublicKeys: { 'pub-xt': pubKey.pub },
    requireSignature: true,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const stageAndRegister = async (solution, version, kind, channel) => {
    const src = join(dir, `xt-${solution}-${version}-${channel}`);
    mkdirSync(src, { recursive: true });
    writeFileSync(join(src, 'tenant.txt'), `${solution}:${version}:${channel}\n`);
    const tarPath = join(dir, `xt-${solution}-${version}-${channel}.tar.gz`);
    const digest = createTarGz(src, tarPath);
    const bytes = readFileSync(tarPath);
    assert.equal((await opApi(hubUrl, operatorToken, `/api/v1/artifacts/${digest}`, { method: 'PUT', body: bytes })).status, 201);
    const sig = signReleaseAttestation({
      solution,
      solutionVersion: version,
      kind,
      archiveDigest: digest,
      channel,
      migration: { mode: 'online', reversible: true },
    }, pubKey.priv, 'pub-xt');
    assert.equal((await opApi(hubUrl, operatorToken, '/api/v1/releases', { method: 'POST', body: { signatureEnvelope: sig } })).status, 201);
    return { digest, bytes, sig };
  };

  const alphaRel = await stageAndRegister('alpha-sol', '1.0.0', 'solution', 'release');
  const alphaOverlay = await stageAndRegister('alpha-ov', '1.0.0', 'overlay', 'release');
  const alphaDev = await stageAndRegister('alpha-sol', '2.0.0', 'solution', 'dev');
  const betaRel = await stageAndRegister('beta-sol', '1.0.0', 'solution', 'release');
  const betaOverlay = await stageAndRegister('beta-ov', '1.0.0', 'overlay', 'release');

  assert.equal((await opApi(hubUrl, operatorToken, '/api/v1/installations', {
    method: 'POST',
    body: {
      installationId: 'tenant-a-inst',
      customer: 'tenant-a',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'alpha-sol',
      desiredSolutionVersion: '1.0.0',
      desiredArchiveDigest: alphaRel.digest,
      publicKeyPem: tenantAKey.pub,
    },
  })).status, 201);
  assert.equal((await opApi(hubUrl, operatorToken, '/api/v1/installations/tenant-a-inst/overlay', {
    method: 'PUT',
    body: { overlayDigest: alphaOverlay.digest },
  })).status, 200);

  assert.equal((await opApi(hubUrl, operatorToken, '/api/v1/installations', {
    method: 'POST',
    body: {
      installationId: 'tenant-b-inst',
      customer: 'tenant-b',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'beta-sol',
      desiredSolutionVersion: '1.0.0',
      desiredArchiveDigest: betaRel.digest,
      publicKeyPem: tenantBKey.pub,
    },
  })).status, 201);
  assert.equal((await opApi(hubUrl, operatorToken, '/api/v1/installations/tenant-b-inst/overlay', {
    method: 'PUT',
    body: { overlayDigest: betaOverlay.digest },
  })).status, 200);

  const pull = async (instId, priv, digest) => {
    const res = await fetch(`${hubUrl}/spoke/v1/artifacts/${digest}`, {
      headers: signSpokeArtifactHeaders(instId, digest, priv),
    });
    const buf = Buffer.from(await res.arrayBuffer());
    let json = null;
    try { json = JSON.parse(buf.toString('utf8')); } catch { /* binary */ }
    return { status: res.status, buf, json };
  };

  // Cross-tenant & wrong-channel artifact pulls MUST be rejected with 403 artifact_forbidden
  for (const [instId, priv, digest, label] of [
    ['tenant-a-inst', tenantAKey.priv, betaRel.digest, 'tenant A -> tenant B solution'],
    ['tenant-a-inst', tenantAKey.priv, betaOverlay.digest, 'tenant A -> tenant B overlay'],
    ['tenant-a-inst', tenantAKey.priv, alphaDev.digest, 'tenant A (release) -> unassigned dev artifact'],
    ['tenant-b-inst', tenantBKey.priv, alphaRel.digest, 'tenant B -> tenant A solution'],
    ['tenant-b-inst', tenantBKey.priv, alphaOverlay.digest, 'tenant B -> tenant A overlay'],
  ]) {
    const r = await pull(instId, priv, digest);
    assert.equal(r.status, 403, `Expected 403 for ${label}, got ${r.status}`);
    assert.equal(r.json?.code, 'artifact_forbidden', `Expected artifact_forbidden for ${label}`);
  }

  // Authorized tenant pulls MUST return 200 with exact artifact bytes
  const aOk = await pull('tenant-a-inst', tenantAKey.priv, alphaRel.digest);
  assert.equal(aOk.status, 200);
  assert.deepEqual(aOk.buf, alphaRel.bytes);

  const aOvOk = await pull('tenant-a-inst', tenantAKey.priv, alphaOverlay.digest);
  assert.equal(aOvOk.status, 200);
  assert.deepEqual(aOvOk.buf, alphaOverlay.bytes);

  const bOk = await pull('tenant-b-inst', tenantBKey.priv, betaRel.digest);
  assert.equal(bOk.status, 200);
  assert.deepEqual(bOk.buf, betaRel.bytes);

  const bOvOk = await pull('tenant-b-inst', tenantBKey.priv, betaOverlay.digest);
  assert.equal(bOvOk.status, 200);
  assert.deepEqual(bOvOk.buf, betaOverlay.bytes);
});
