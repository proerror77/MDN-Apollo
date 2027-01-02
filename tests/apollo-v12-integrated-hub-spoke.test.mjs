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
import { buildFleetReport } from '../fleet-report.mjs';
import { createApolloHubServer, verifyCandidateDeliveryConvergence } from '../hub.mjs';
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
  productReadbacks = null,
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

const product = process.env.MDN_PRODUCT_NAME;
const readbacks = ${JSON.stringify(productReadbacks)};
const details = readbacks ? [product, process.env.MDN_PRODUCT_VERSION] : [];
if (readbacks && createHash('sha256').update(readFileSync(archivePath)).digest('hex') !== digest) {
  throw new Error('Unexpected archive bytes for ' + product);
}
appendFileSync(logFile, [op, target, digest, process.env.MDN_ROLLBACK || '0', ...details].join('|') + '\\n');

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
    ...(readbacks?.[digest] ?? readbacks?.[product]),
    solution: product || 'eigos',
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

  // Seed both installations on v1.0.0 with v1 archive cached (enables real auto-rollback on dV2 failure)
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

  // Step 1: First rollout fails at both sites -> both auto-rollback to dV1, set local failedTargetDigest=dV2,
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

  // Step 2: Before Hub resume(), both sites stay blocked with local failedTargetDigest intact
  const nodePreResume = await reconcileOnce(nodeCfg);
  assert.equal(nodePreResume.action, 'blocked');
  assert.equal(nodePreResume.directive.resumeGeneration, 0);
  assert.equal(readLocalState({ receiptFile: nodeReceipt }).failedTargetDigest, dV2);

  const launcherPreResume = await runLauncherSpokeOnce(launcherCfgFile);
  assert.equal(launcherPreResume.action, 'blocked');
  assert.equal(launcherPreResume.directive.resumeGeneration, 0);
  assert.equal(JSON.parse(readFileSync(launcherReceipt, 'utf8')).failedTargetDigest, dV2);

  // Step 3: First Hub resume() (gen 0 -> 1) while fail flags are STILL present:
  // Both sites MUST unlock from stale gen-0 receipt, retry dV2, fail a SECOND time,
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
  assert.equal(readFileSync(adapterLog, 'utf8').trim().split('\n').length, 2, 'Both entry points ran the adapter with verified plaintext');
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

async function productSite(t, { channel = 'release', mainVersion = '1.0.0', mainDependencies, autoPauseOnUnhealthy = false } = {}) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-entity-')));
  const node = makeEd25519();
  const pub = makeEd25519();
  const addon = makeEd25519();
  const operatorToken = 'op-entity-test-12345678';
  const publisherPublicKeys = { fixture: pub.pub, addon: addon.pub };
  const hub = createApolloHubServer({
    ...testDatabase(t), artifactDir: join(dir, 'registry'), operatorToken, publisherPublicKeys, requireSignature: true,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });
  await hub.registry.addPublisherKey({ keyId: 'addon', publicKeyPem: addon.pub });
  const archiveCacheDir = join(dir, 'cache');
  mkdirSync(archiveCacheDir);
  async function release(solution, solutionVersion, kind, dependencies, provenance, reversible = true) {
    const bytes = Buffer.from(`${solution} ${solutionVersion}`);
    const archiveDigest = sha(bytes);
    const pack = solution === 'Pack' || (solution === 'App' && solutionVersion === '2.0.0');
    const signatureEnvelope = signReleaseAttestation({
      ...(dependencies && { dependencies }),
      ...(provenance && { evolve_provenance: provenance }),
      solution, solutionVersion, kind, archiveDigest, channel, migration: { mode: 'online', reversible },
    }, pack ? addon.priv : pub.priv, pack ? 'addon' : 'fixture');
    const uploaded = await opApi(hubUrl, operatorToken, `/api/v1/artifacts/${archiveDigest}`, { method: 'PUT', body: bytes });
    assert.equal(uploaded.status, 201);
    await hub.registry.registerRelease({ signatureEnvelope });
    if (solutionVersion === '1.0.0' || (solution === 'App' && solutionVersion === mainVersion)) {
      writeFileSync(join(archiveCacheDir, `${archiveDigest}.tar.gz`), bytes);
    }
    return { product: solution, version: solutionVersion, kind, archiveDigest };
  }
  const main = await release('App', mainVersion, 'solution', mainDependencies);
  const installationId = 'entity-node';
  await hub.registry.registerInstallation({
    installationId, customer: 'acme', stage: 'production', channel, publicKeyPem: node.pub, autoPauseOnUnhealthy,
    desiredSolution: 'App', desiredSolutionVersion: main.version, desiredArchiveDigest: main.archiveDigest,
  });
  return { dir, pub, node, hub, hubUrl, operatorToken, publisherPublicKeys, archiveCacheDir, main, installationId, release };
}

async function addonSite(t, { plan = false, kind = 'overlay', channel = 'release', replacement = true } = {}) {
  const site = await productSite(t, { channel });
  const { dir, node, hub, hubUrl, publisherPublicKeys, archiveCacheDir, main, installationId, release } = site;
  const prior = await release('Worker', '1.0.0', 'engine');
  const next = await release('Worker', '2.0.0', 'engine');
  const old = await release('Pack', '1.0.0', kind);
  const pack = replacement ? await release('Pack', '2.0.0', kind, plan && { Worker: '>=2.0.0' }) : null;
  const receiptFile = join(dir, 'receipt.json');
  const logFile = join(dir, 'calls.log');
  const failFlagFile = join(dir, 'fail');
  const oldIdentity = { active_candidate_digest: 'a'.repeat(64), active_proposal_id: 'app', active_eval_run_id: 'app-run' };
  const identity = { active_candidate_digest: 'b'.repeat(64), active_proposal_id: 'pack', active_eval_run_id: 'pack-run' };
  writeFileSync(receiptFile, JSON.stringify({
    solution: main.product, solutionVersion: main.version, digest: main.archiveDigest, ...oldIdentity,
    overlayDigest: old.archiveDigest, components: { App: { ...main, ...oldIdentity }, Worker: prior, Pack: old },
  }));
  const adapter = makeAdapter(dir, 'adapter.mjs', {
    logFile, failFlagFile, failDigest: pack?.archiveDigest,
    productReadbacks: pack ? { [pack.archiveDigest]: { overlayDigest: pack.archiveDigest, ...identity } } : {},
  });
  const config = { hubUrl, installationId, customer: 'acme', solution: 'App', privateKeyPem: node.priv,
    publisherPublicKeys, requirePublisherSignature: true, archiveCacheDir, adapter, receiptFile,
    offlineReconcile: true, desiredStateCacheFile: join(dir, 'desired.json'), rollbackOnFailure: true,
    healthProbes: { http: [{ url: hubUrl + '/health' }] } };
  const calls = () => readFileSync(logFile, 'utf8').trim().split('\n').map(line => line.split('|').slice(4).join(' '));
  const target = { solution: 'App', archiveDigest: pack?.archiveDigest, batchSizes: [1], soakSeconds: 0,
    sloPolicy: { minSampleCount: 1, maxErrorRate: 0.05 } };
  const receipt = () => JSON.parse(readFileSync(receiptFile));
  const registry = hub.registry;
  async function startWave() {
    assert.equal((await reconcileOnce(config)).action, 'noop');
    const wave = await registry.createWave(target);
    assert.equal((await registry.tickWave(wave.id)).state, 'rolling');
    return wave.id;
  }
  return { ...site, registry, prior, next, old, pack, oldIdentity, identity, failFlagFile, config, calls, receipt, target, startWave };
}

for (const [kind, field] of [['overlay', 'overlayDigest'], ['function', 'functionDigest'], ['agent-pack', 'agentPackDigest']]) {
  test(`a real Hub converges after one ${kind} install with an overlay config digest`, async t => {
    const { registry, config, installationId, pack, dir, calls, receipt } = await addonSite(t, { kind });
    const overlayConfigDigest = 'c'.repeat(64);
    config.adapter = makeAdapter(dir, 'adapter.mjs', {
      logFile: join(dir, 'calls.log'),
      productReadbacks: { [pack.archiveDigest]: { [field]: pack.archiveDigest, overlayConfigDigest } },
    });
    assert.equal((await reconcileOnce(config)).directive.reason, 'in_sync');
    await registry.setDesiredOverlay({ installationId, overlayDigest: pack.archiveDigest, overlayConfigDigest });
    const actions = [];
    for (let i = 0; i < 4; i++) actions.push((await reconcileOnce(config)).action);
    assert.deepEqual(actions, ['applied', 'noop', 'noop', 'noop']);
    assert.deepEqual(calls(), ['Pack 2.0.0']);
    const status = await registry.statusOne(installationId);
    assert.equal(status.drift, 'in_sync');
    for (const record of [receipt(), status.actual]) {
      assert.equal(record.overlayDigest, pack.archiveDigest);
      assert.equal(record.overlayConfigDigest, overlayConfigDigest);
    }
  });
}

for (const plan of [false, true]) {
  test(`a real add-on wave installs ${plan ? 'Worker then Pack' : 'Pack'} once and completes`, async t => {
    const s = await addonSite(t, { plan, kind: plan ? 'overlay' : 'agent-pack' });
    const { registry, config, pack, installationId } = s;
    if (!plan) {
      // The site-level overlay digest and another package can both match.
      // Only the named product proves that the target is installed.
      const current = s.receipt();
      current.overlayDigest = pack.archiveDigest;
      current.components.Another = { ...pack, product: 'Another' };
      writeFileSync(config.receiptFile, JSON.stringify(current));
    }
    const waveId = await s.startWave();
    assert.equal((await registry.statusOne(installationId)).drift, 'outdated');
    if (plan) {
      const unrelated = await s.release('Another', '2.0.0', 'function');
      for (const [release, expected] of [[s.next, 200], [unrelated, 403]]) {
        const headers = signSpokeArtifactHeaders(installationId, release.archiveDigest, config.privateKeyPem);
        const res = await fetch(`${s.hubUrl}/spoke/v1/artifacts/${release.archiveDigest}`, { headers });
        await res.arrayBuffer();
        assert.equal(res.status, expected, release.product);
      }
    }
    const actions = [];
    for (let i = 0; i < 3; i++) actions.push((await reconcileOnce(config)).action);
    assert.deepEqual(actions, [plan ? 'applied_plan' : 'applied', 'noop', 'noop']);
    assert.deepEqual(s.calls(), plan ? ['Worker 2.0.0', 'Pack 2.0.0'] : ['Pack 2.0.0']);
    const entry = await registry.statusOne(installationId);
    assert.equal(entry.actual.components.Pack.archiveDigest, pack.archiveDigest);
    assert.equal(entry.drift, 'in_sync');
    assert.equal((await registry.status())[0].drift, 'in_sync');
    assert.ok(await registry.getContinuousHealthySinceMs(installationId, pack.archiveDigest));
    const completed = await registry.tickWave(waveId);
    assert.equal(completed.state, 'completed');
    assert.equal(completed.sloEvaluation.verdict, 'pass');
    const slo = await registry.getWaveSloReport(waveId);
    assert.equal(slo.liveEvaluation.verdict, 'pass');
    assert.ok(slo.canaryDigestMetrics[0].rollingMetrics?.sampleCount > 0);
    assert.equal((await registry.planWave(s.target)).skipped[0]?.reason, 'already_in_sync');
  });
}

test('a failed add-on install records its digest and halts the canary wave', async t => {
  const s = await addonSite(t);
  const waveId = await s.startWave();
  writeFileSync(s.failFlagFile, 'fail');
  assert.equal((await reconcileOnce(s.config)).action, 'rolled_back');
  const failed = await s.registry.statusOne(s.installationId);
  assert.equal(failed.failedTargetDigest, s.pack.archiveDigest);
  assert.equal(failed.paused, true);
  assert.equal(failed.actual.components.Pack.archiveDigest, s.old.archiveDigest);
  assert.equal((await s.registry.tickWave(waveId)).state, 'halted');
  assert.equal((await s.registry.getRelease(s.pack.archiveDigest)).recalled, true);
});

for (const reason of ['recall', 'revoked key']) {
  test(`the Hub reports an installed add-on affected by a ${reason}`, async t => {
    const { config, registry, installationId, pack, main, calls, receipt } = await addonSite(t, { kind: 'function' });
    await registry.setDesired({ installationId, desiredArchiveDigest: pack.archiveDigest, desiredSolutionVersion: main.version });
    assert.equal((await reconcileOnce(config)).action, 'applied');
    if (reason === 'recall') await registry.recallRelease({ archiveDigest: pack.archiveDigest, reason });
    else await registry.revokePublisherKey('addon');
    const answer = await reconcileOnce(config);
    assert.equal(answer.action, 'recalled');
    assert.equal(answer.directive.archiveDigest, pack.archiveDigest);
    assert.equal((await registry.statusOne(installationId)).drift, 'component_recalled');
    assert.equal((await registry.status())[0].drift, 'component_recalled');
    assert.deepEqual(calls(), ['Pack 2.0.0']);
    assert.equal(receipt().digest, main.archiveDigest);
    assert.equal(receipt().components.Pack.archiveDigest, pack.archiveDigest);
    assert.equal(JSON.parse(readFileSync(config.desiredStateCacheFile)).directive.action, 'recalled');
  });
}

test('an add-on channel rule counts a healthy installation of the add-on on another solution', async t => {
  const { hub, registry, installationId, main, pack, config } = await addonSite(t, { channel: 'dev' });
  await registry.setDesired({ installationId, desiredArchiveDigest: pack.archiveDigest, desiredSolutionVersion: main.version });
  assert.equal((await reconcileOnce(config)).action, 'applied');
  await registry.setChannelRule({ solution: 'Pack', fromChannel: 'dev', toChannel: 'rc', soakSeconds: 0 });
  const tick = await hub.reconciler.reconcileTick({ now: new Date() });
  assert.deepEqual(tick.autoPromotedReleases.map(r => r.archiveDigest), [pack.archiveDigest]);
});

for (const mode of ['component', 'entity', 'overlay', 'revoked key']) {
  test(`a secondary recall reaches the Spoke on every poll for ${mode}`, async t => {
    const s = await addonSite(t);
    const { registry, installationId, config, main } = s;
    const overlay = mode === 'overlay' || mode === 'revoked key';
    const installed = overlay ? s.old : s.prior;
    const next = overlay ? s.pack : s.next;
    const entityId = 'worker-a';
    const setTarget = release => overlay
      ? registry.setDesiredOverlay({ installationId, overlayDigest: release.archiveDigest })
      : registry.upsertEntity(installationId, {
        entityId, product: release.product, kind: release.kind, channel: 'release',
        desiredVersion: release.version, desiredDigest: release.archiveDigest,
      });
    const local = s.receipt();
    if (mode === 'entity') local.entities = { [entityId]: { ...installed, status: 'converged' } };
    if (mode === 'overlay') delete local.components.Pack;
    writeFileSync(config.receiptFile, JSON.stringify(local));
    if (mode !== 'component') await setTarget(installed);
    assert.equal((await reconcileOnce(config)).directive.reason, 'in_sync');
    if (mode === 'revoked key') await registry.revokePublisherKey('addon');
    else await registry.recallRelease({ archiveDigest: installed.archiveDigest, reason: 'withdrawn' });
    for (let i = 0; i < 2; i++) {
      const result = await reconcileOnce(config);
      assert.equal(result.action, 'recalled');
      assert.equal(result.quarantined, false);
      assert.equal(result.directive.product, installed.product);
      assert.equal(result.directive.entityId, mode === 'entity' ? entityId : undefined);
      assert.equal(result.directive.archiveDigest, installed.archiveDigest);
      assert.match(result.directive.reason, mode === 'revoked key' ? /revoked/ : /withdrawn/);
      assert.equal(result.directive.quarantine, undefined);
      const status = await registry.statusOne(installationId);
      assert.equal(status.paused, false);
      assert.equal(status.drift, 'component_recalled');
      assert.equal((await registry.status())[0].drift, 'component_recalled');
      assert.equal(s.receipt().digest, main.archiveDigest);
      assert.equal(s.receipt().blockedReason ?? null, null);
    }
    if (mode === 'revoked key') return;
    await setTarget(next);
    const updated = await reconcileOnce(config);
    assert.equal(updated.action, 'applied', updated.directive.reason);
    assert.equal(updated.directive.archiveDigest, next.archiveDigest);
    assert.equal(s.receipt().components[next.product].archiveDigest, next.archiveDigest);
    assert.equal(s.receipt().digest, main.archiveDigest);
    assert.equal((await reconcileOnce(config)).directive.reason, 'in_sync');
    assert.equal((await registry.statusOne(installationId)).drift, 'in_sync');
  });
}

for (const mode of ['replacement', 'no replacement', 'overlay only']) {
  test(`a pending App update respects the recalled Pack with ${mode}`, async t => {
    const s = await addonSite(t, { replacement: mode === 'replacement' });
    const { registry, release, installationId, old, config, calls } = s;
    const app = await release('App', '2.0.0', 'solution');
    if (mode === 'overlay only') {
      const current = s.receipt();
      delete current.components.Pack;
      writeFileSync(config.receiptFile, JSON.stringify(current));
    }
    assert.equal((await reconcileOnce(config)).directive.reason, 'in_sync');
    await registry.recallRelease({ archiveDigest: old.archiveDigest, reason: 'withdrawn' });
    await registry.setDesired({ installationId, desiredSolutionVersion: app.version, desiredArchiveDigest: app.archiveDigest });
    assert.equal((await registry.statusOne(installationId)).drift, 'outdated');
    const updated = await reconcileOnce(config);
    if (mode === 'no replacement') {
      assert.equal(updated.action, 'blocked');
      assert.match(updated.directive.reason, /Pack@1\.0\.0/);
      assert.ok(updated.directive.reason.includes(old.archiveDigest));
      assert.equal(s.receipt().digest, s.main.archiveDigest);
    } else if (mode === 'replacement') {
      assert.equal(updated.action, 'applied_plan');
      assert.deepEqual(calls().sort(), ['App 2.0.0', 'Pack 2.0.0']);
      assert.equal(s.receipt().components.Pack.archiveDigest, s.pack.archiveDigest);
      assert.equal((await reconcileOnce(config)).directive.reason, 'in_sync');
    } else {
      assert.equal(updated.action, 'applied', updated.directive.reason);
      assert.deepEqual(calls(), ['App 2.0.0']);
      const next = await reconcileOnce(config);
      assert.equal(next.action, 'recalled');
      assert.equal(next.directive.archiveDigest, old.archiveDigest);
      assert.equal(next.quarantined, false);
    }
  });
}

test('an add-on wave compares metrics only with sites running another version of that product', async t => {
  const { registry, node, main, pack, old, startWave } = await addonSite(t);
  const waveId = await startWave();
  for (const [installationId, installed] of [['prior', old], ['updated', pack], ['absent', null]]) {
    await registry.registerInstallation({
      installationId, customer: 'acme', stage: 'production', channel: 'release', publicKeyPem: node.pub,
      desiredSolution: 'App', desiredSolutionVersion: main.version, desiredArchiveDigest: pack.archiveDigest,
    });
    const report = buildFleetReport({
      installationId, customer: 'acme', stage: 'production', privateKeyPem: node.priv,
      solution: 'App', solutionVersion: main.version, archiveDigest: main.archiveDigest,
      healthStatus: 'healthy', metrics: { errorRate: 0.002 },
      components: { App: main, ...(installed && { Pack: installed }) },
    });
    await registry.ingestReport(report, { requireSignature: true });
  }
  const slo = await registry.getWaveSloReport(waveId);
  assert.deepEqual(slo.liveEvaluation.baselineInstallations, ['prior']);
  assert.ok(await registry.getContinuousHealthySinceMs('prior', old.archiveDigest));
  assert.equal(await registry.getContinuousHealthySinceMs('absent', pack.archiveDigest), null);
});

test('a secondary recall takes priority only after site health recovers', async t => {
  const s = await addonSite(t);
  await s.registry.recallRelease({ archiveDigest: s.old.archiveDigest, reason: 'withdrawn' });
  const probe = { commands: [{ command: process.execPath, args: ['-e', 'process.exit(1)'] }] };
  const failed = await reconcileOnce({ ...s.config, healthProbes: probe });
  assert.equal(failed.directive.reason, 'unhealthy_on_desired_digest');
  const send = async (healthStatus, blockedReason) => {
    const report = buildFleetReport({
      installationId: s.installationId, customer: 'acme', stage: 'production', privateKeyPem: s.node.priv,
      solution: 'App', solutionVersion: s.main.version, archiveDigest: s.main.archiveDigest,
      components: s.receipt().components, healthStatus, blockedReason,
    });
    const res = await fetch(s.hubUrl + '/spoke/v1/heartbeat', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(report),
    });
    assert.equal(res.status, 200);
    return res.json();
  };
  const blocked = await send('healthy', 'site_hold');
  assert.equal(blocked.ingested.status.drift, 'blocked');
  assert.equal(blocked.directive.reason, 'unhealthy_on_desired_digest');
  const unhealthy = await send('unhealthy');
  assert.equal(unhealthy.ingested.status.drift, 'unhealthy');
  assert.equal(unhealthy.directive.reason, 'unhealthy_on_desired_digest');
  for (const status of ['degraded', 'unknown']) assert.equal((await send(status)).ingested.status.drift, status);
  const healthy = await send('healthy');
  assert.equal(healthy.ingested.status.drift, 'component_recalled');
  assert.equal(healthy.directive.action, 'recalled');
  assert.equal(healthy.directive.archiveDigest, s.old.archiveDigest);
});

async function appWave(s, app) {
  return (await s.registry.createWave({
    solution: 'App', solutionVersion: app.version, archiveDigest: app.archiveDigest, batchSizes: [1], soakSeconds: 3600,
  })).id;
}

test('a recalled Pack cannot fail a soaking App wave', async t => {
  const s = await addonSite(t);
  const app = await s.release('App', '2.0.0', 'solution');
  await reconcileOnce(s.config);
  const id = await appWave(s, app);
  assert.equal((await s.registry.tickWave(id)).state, 'rolling');
  assert.equal((await reconcileOnce(s.config)).action, 'applied');
  assert.equal((await s.registry.tickWave(id)).state, 'soaking');
  await s.registry.recallRelease({ archiveDigest: s.old.archiveDigest, reason: 'withdrawn' });
  assert.equal((await s.registry.tickWave(id)).state, 'soaking');
  const status = await s.registry.statusOne(s.installationId);
  assert.equal(status.paused, false);
  assert.equal(status.drift, 'component_recalled');
  assert.equal((await s.registry.getRelease(app.archiveDigest)).recalled, false);
  await s.registry.recallRelease({ archiveDigest: app.archiveDigest, reason: 'stop this wave' });
  assert.equal((await s.registry.tickWave(id)).state, 'halted');
});

for (const reason of ['revoked key', 'recall']) {
  test(`a replacement wave survives an old App ${reason}`, async t => {
    const s = await addonSite(t);
    const local = s.receipt();
    local.components = { App: local.components.App };
    delete local.overlayDigest;
    writeFileSync(s.config.receiptFile, JSON.stringify(local));
    await s.registry.addPublisherKey({ keyId: 'fixture', publicKeyPem: s.pub.pub });
    const app = await s.release('App', '2.0.0', 'solution');
    await reconcileOnce(s.config);
    if (reason === 'recall') await s.registry.recallRelease({ archiveDigest: s.main.archiveDigest, reason: 'withdrawn' });
    else await s.registry.revokePublisherKey('fixture');
    const id = await appWave(s, app);
    for (let i = 0; i < 2; i++) assert.equal((await s.registry.tickWave(id)).state, 'rolling');
    assert.equal((await s.registry.getRelease(app.archiveDigest)).recalled, false);
    const status = await s.registry.statusOne(s.installationId);
    assert.equal(status.paused, false);
    assert.equal(status.drift, reason === 'recall' ? 'recalled' : 'outdated');
    // The wave has explicitly selected the newer release.
    const { directive } = await reconcileOnce(s.config);
    assert.equal(directive.action, 'apply');
    assert.equal(directive.archiveDigest, app.archiveDigest);
    assert.deepEqual(s.calls(), ['App 2.0.0']);
    assert.equal((await s.registry.tickWave(id)).state, 'soaking');
    assert.equal((await s.registry.getRelease(app.archiveDigest)).recalled, false);
  });
}

test('automatic channel planning replaces a recalled entity', async t => {
  const s = await addonSite(t);
  const local = s.receipt();
  local.entities = { 'worker-a': { ...s.prior, status: 'converged' } };
  writeFileSync(s.config.receiptFile, JSON.stringify(local));
  await s.registry.upsertEntity(s.installationId, {
    entityId: 'worker-a', product: 'Worker', kind: 'engine', channel: 'release',
    desiredVersion: s.prior.version, desiredDigest: s.prior.archiveDigest, autoTrackChannel: true,
  });
  await reconcileOnce(s.config);
  await s.registry.recallRelease({ archiveDigest: s.prior.archiveDigest, reason: 'withdrawn' });
  assert.equal((await reconcileOnce(s.config)).action, 'recalled');
  const tick = await s.hub.reconciler.reconcileTick({ now: new Date() });
  assert.ok(tick.autoPlannedUpgrades.some(u => u.product === 'Worker' && u.toVersion === s.next.version));
});

test('the main soak clock and metrics continue during an add-on rollout', async t => {
  const s = await addonSite(t);
  const { registry, installationId, main, pack, config } = s;
  const since = digest => registry.getContinuousHealthySinceMs(installationId, digest);
  await reconcileOnce(config);
  const before = await since(main.archiveDigest);
  assert.ok(before);
  await registry.setDesired({ installationId, desiredArchiveDigest: pack.archiveDigest, desiredSolutionVersion: main.version });
  assert.equal((await reconcileOnce(config)).action, 'applied');
  const started = await since(pack.archiveDigest);
  assert.ok(started);
  assert.equal((await reconcileOnce(config)).action, 'noop');
  assert.equal(await since(main.archiveDigest), before);
  assert.equal(await since(pack.archiveDigest), started);
  const { rows } = await registry.pool.query(
    `SELECT archive_digest, sample_count FROM ${registry._t('fleet_digest_metrics')} WHERE installation_id=$1`, [installationId],
  );
  const counts = new Map(rows.map(row => [row.archive_digest, Number(row.sample_count)]));
  assert.equal(counts.get(main.archiveDigest), 4);
  assert.equal(counts.get(pack.archiveDigest), 2);
  assert.equal(counts.get(s.old.archiveDigest), 1);
});

test('a blocked report on the main target cannot clear an earlier failure', async t => {
  const { registry, installationId, main, release, node } = await addonSite(t);
  const next = await release('App', '2.0.0', 'solution');
  await registry.setDesired({ installationId, desiredArchiveDigest: next.archiveDigest, desiredSolutionVersion: next.version });
  const report = async (r, blockedReason) => (await registry.ingestReport(buildFleetReport({
    installationId, customer: 'acme', stage: 'production', privateKeyPem: node.priv,
    solution: 'App', solutionVersion: r.version, archiveDigest: r.archiveDigest, blockedReason, healthStatus: 'healthy',
  }), { requireSignature: true })).status;
  assert.equal((await report(main, 'spoke_apply_failed: step failed')).failedTargetDigest, next.archiveDigest);
  assert.equal((await report(next, 'site_hold')).failedTargetDigest, next.archiveDigest);
  assert.equal((await report(next, null)).failedTargetDigest, null);
});

test('pack convergence over HTTP follows the product through a subsequent App rollout', async t => {
  const s = await addonSite(t, { kind: 'agent-pack' });
  const { registry, installationId, identity, config, pack } = s;
  const api = (path, method, body) => opApi(s.hubUrl, s.operatorToken,
    '/api/v1/installations/' + installationId + path, { method, body });
  async function verify(expected) {
    const result = await api('/verify-convergence', 'POST', {
      expected_archive_digest: pack.archiveDigest, expected_candidate_digest: identity.active_candidate_digest,
      expected_proposal_id: identity.active_proposal_id, expected_eval_run_id: identity.active_eval_run_id,
    });
    assert.equal(result.status, 200);
    assert.equal(result.body.matched, expected, result.body.reasons.join(', '));
    if (expected) {
      assert.equal(result.body.observed.release_version, pack.version);
      assert.equal(result.body.observed.archive_digest, pack.archiveDigest);
    }
  }
  await reconcileOnce(config);
  await verify(false);
  assert.equal((await api('/overlay', 'PUT', { overlayDigest: pack.archiveDigest })).status, 200);
  assert.equal((await reconcileOnce(config)).action, 'applied');
  assert.equal((await reconcileOnce(config)).directive.reason, 'in_sync');
  await verify(true);
  const newApp = await s.release('App', '3.0.0', 'solution');
  await registry.setDesired({ installationId, desiredArchiveDigest: newApp.archiveDigest, desiredSolutionVersion: newApp.version });
  assert.equal((await reconcileOnce(config)).action, 'applied');
  assert.equal(s.receipt().digest, newApp.archiveDigest);
  await verify(true);
  const local = s.receipt();
  delete local.components.Pack;
  writeFileSync(config.receiptFile, JSON.stringify({ ...local, ...identity }));
  await reconcileOnce(config);
  await verify(false);
});

test('a Pack wave checks its own candidate, independent of the App identity', async t => {
  const s = await addonSite(t);
  const { installationId, registry, main, node, identity, oldIdentity } = s;
  const pack = await s.release('Pack', '3.0.0', 'agent-pack', null, {
    candidate_digest: identity.active_candidate_digest, proposal_id: identity.active_proposal_id,
    eval_run_id: identity.active_eval_run_id, delivery_mode: 'behavior_config_only',
  });
  await reconcileOnce(s.config);
  const wave = await registry.createWave({ solution: 'App', archiveDigest: pack.archiveDigest, batchSizes: [1],
    soakSeconds: 0, expected_candidate_digest: identity.active_candidate_digest });
  await registry.tickWave(wave.id);
  for (const match of [false, true]) {
    const active = match ? identity : oldIdentity;
    await registry.ingestReport(buildFleetReport({
      installationId, customer: 'acme', stage: 'production', privateKeyPem: node.priv,
      solution: 'App', solutionVersion: main.version, archiveDigest: main.archiveDigest, healthStatus: 'healthy',
      ...(match ? oldIdentity : identity), components: { App: main, Pack: { ...pack, ...active } },
    }), { requireSignature: true });
    for (const status of [await registry.statusOne(installationId), (await registry.status())[0]]) {
      for (const [key, value] of Object.entries(active)) assert.equal(status[key], value, key);
    }
    assert.equal((await registry.tickWave(wave.id)).state, match ? 'completed' : 'rolling');
  }
});

function catalogIdentity(identity) {
  return {
    candidate_digest: identity.active_candidate_digest, proposal_id: identity.active_proposal_id,
    eval_run_id: identity.active_eval_run_id, delivery_mode: 'behavior_config_only',
  };
}

function targetRelease(s, target) {
  return s.registry.setDesired({
    installationId: s.installationId, desiredArchiveDigest: target.archiveDigest,
    desiredSolutionVersion: target.product === 'App' ? target.version : s.main.version,
  });
}

async function reportProducts(s, app, pack, reportedAt = new Date().toISOString(), healthStatus = 'healthy') {
  const report = buildFleetReport({
    installationId: s.installationId, customer: 'acme', stage: 'production', privateKeyPem: s.node.priv,
    solution: 'App', solutionVersion: app.version, archiveDigest: app.archiveDigest, healthStatus,
    active_candidate_digest: app.active_candidate_digest, active_proposal_id: app.active_proposal_id,
    active_eval_run_id: app.active_eval_run_id, ontologyRelease: 'app-ontology', reportedAt,
    components: { App: app, Worker: s.prior, ...(pack && { Pack: pack }) },
  });
  await s.registry.ingestReport(report, { requireSignature: true });
  return report;
}

async function checkConvergence(s, identity, version, digest) {
  const result = await opApi(s.hubUrl, s.operatorToken, `/api/v1/installations/${s.installationId}/verify-convergence`, {
    method: 'POST', body: {
      expected_archive_digest: digest, expected_release_version: version,
      expected_candidate_digest: identity.active_candidate_digest, expected_proposal_id: identity.active_proposal_id,
      expected_eval_run_id: identity.active_eval_run_id,
    },
  });
  assert.equal(result.status, 200);
  return result.body;
}

for (const product of ['App', 'Pack']) {
  test(`the ${product} wave keeps its own candidate after retargeting`, async t => {
    const s = await addonSite(t);
    const appWave = product === 'App';
    const release = await s.release(product, '3.0.0', appWave ? 'solution' : 'agent-pack', null, catalogIdentity(s.identity));
    await reportProducts(s, s.main, s.old);
    const wave = await s.registry.createWave({
      solution: 'App', archiveDigest: release.archiveDigest, batchSizes: [1], soakSeconds: 0,
      expected_candidate_digest: s.identity.active_candidate_digest,
    });
    const tick = async () => (await s.registry.tickWave(wave.id)).state;
    assert.equal(await tick(), 'rolling');
    const other = appWave ? s.pack : s.main;
    const report = active => reportProducts(s,
      appWave ? { ...release, ...active } : { ...other, ...s.identity },
      appWave ? { ...other, ...s.identity } : { ...release, ...active });
    await report(s.oldIdentity);
    assert.equal(await tick(), 'rolling');
    await targetRelease(s, other);
    assert.equal(await tick(), 'rolling');
    // Main-only legacy reports may rely on their own catalog identity.
    if (!appWave) {
      await report({});
      assert.equal(await tick(), 'rolling');
    }
    await report(appWave ? {} : s.identity);
    assert.equal(await tick(), 'completed');
  });
}

for (const reported of ['legacy digest', 'no component', 'installed archive']) {
  test(`a Pack wave plan uses the product version with ${reported}`, async t => {
    const s = await addonSite(t);
    const release = await s.release('Pack', '3.0.0', 'agent-pack', null, catalogIdentity(s.identity));
    const legacy = reported === 'legacy digest';
    const installed = reported === 'installed archive';
    const pack = installed ? { ...release, ...s.oldIdentity } :
      legacy ? { version: s.pack.version, digest: s.pack.archiveDigest } : null;
    await reportProducts(s, s.main, pack);
    const plan = await s.registry.planWave({
      solution: 'App', archiveDigest: release.archiveDigest, expected_candidate_digest: s.identity.active_candidate_digest,
    });
    if (installed) {
      assert.equal(plan.skipped[0].reason, 'already_in_sync');
      return;
    }
    assert.equal(plan.canary[0].currentDigest, legacy ? s.pack.archiveDigest : null);
    assert.equal(plan.canary[0].currentVersion, legacy ? s.pack.version : null);
  });
}

test('Pack convergence defaults to the desired product without an expected archive', async t => {
  const s = await addonSite(t);
  await targetRelease(s, s.pack);
  const app = { ...s.main, ...s.oldIdentity };
  await reportProducts(s, app, { ...s.pack, ...s.identity, ontologyRelease: 'pack-ontology' });
  const implicit = await checkConvergence(s, s.identity, s.pack.version);
  assert.equal(implicit.matched, true, implicit.reasons.join(', '));
  assert.equal(implicit.observed.archive_digest, s.pack.archiveDigest);
  assert.equal(implicit.observed.ontology_release, 'pack-ontology');
  for (const version of [s.main.version, 'app-ontology']) {
    assert.deepEqual((await checkConvergence(s, s.identity, version)).reasons, ['release_version_mismatch']);
  }
  assert.equal((await checkConvergence(s, s.oldIdentity, s.main.version, s.main.archiveDigest)).matched, true);
});

test('Pack convergence cannot borrow an App identity or invent a missing component', async t => {
  const s = await addonSite(t);
  const pack = await s.release('Pack', '3.0.0', 'agent-pack', null, catalogIdentity(s.identity));
  await targetRelease(s, pack);
  for (const component of [pack, null]) {
    await reportProducts(s, { ...s.main, ...s.oldIdentity }, component);
    for (const status of [await s.registry.statusOne(s.installationId), (await s.registry.status())[0]]) {
      for (const key of Object.keys(s.identity)) assert.equal(status[key], null);
    }
    for (const digest of [undefined, pack.archiveDigest]) {
      const check = await checkConvergence(s, s.oldIdentity, s.main.version, digest);
      assert.equal(check.matched, false);
      for (const key of Object.keys(s.identity)) assert.equal(check.observed[key], null, key);
      assert.equal(check.observed.archive_digest, component?.archiveDigest ?? null);
      assert.equal(check.observed.release_version, component?.version ?? null);
      assert.equal(check.observed.ontology_release, null);
    }
  }
});

test('solution convergence preserves the complete live response on a match and mismatch', async t => {
  const s = await addonSite(t);
  const app = await s.release('App', '3.0.0', 'solution', null, catalogIdentity(s.identity));
  await targetRelease(s, app);
  const report = await reportProducts(s, app, s.old);
  const status = await s.registry.statusOne(s.installationId);
  const legacy = { ...status };
  delete legacy.active_product;
  // These are the full responses from the main-only Hub, including the
  // catalog identity of the reported App on an archive mismatch.
  for (const digest of [app.archiveDigest, s.main.archiveDigest, 'd'.repeat(64)]) {
    const match = digest === app.archiveDigest;
    const http = await checkConvergence(s, s.identity, app.version, digest);
    for (const installationStatus of [status, legacy]) {
      assert.deepEqual(verifyCandidateDeliveryConvergence({
        installationStatus, expectedCandidateDigest: s.identity.active_candidate_digest, expectedReleaseVersion: app.version,
        expectedProposalId: s.identity.active_proposal_id, expectedEvalRunId: s.identity.active_eval_run_id, expectedArchiveDigest: digest,
      }), http);
    }
    assert.deepEqual(http, {
      matched: match, reasons: match ? [] : ['archive_digest_mismatch'],
      expected: {
        candidate_digest: s.identity.active_candidate_digest, release_version: app.version,
        proposal_id: s.identity.active_proposal_id, eval_run_id: s.identity.active_eval_run_id, archive_digest: digest,
      },
      observed: {
        ...s.identity, release_version: app.version, ontology_release: 'app-ontology', archive_digest: app.archiveDigest,
        health_status: 'healthy', drift: 'in_sync', blocked_reason: null, last_verified_at: report.reportedAt,
      },
    });
  }
  assert.equal(status.active_product, 'App');
});

for (const phase of ['read after upgrade', 'next report', 'same timestamp', 'same timestamp twice']) {
  test(`an old Hub report breaks only the Pack soak on ${phase}`, async t => {
    const s = await addonSite(t, { channel: 'dev' });
    const { registry, installationId, main, old, pack } = s;
    const now = Date.now();
    const send = (component, ago) => reportProducts(s, main, component, new Date(now - ago * 1000).toISOString());
    const since = product => registry.getContinuousHealthySinceMs(installationId, product.archiveDigest);
    await send(old, 150);
    await targetRelease(s, pack);
    await send(pack, 120);
    if (phase.startsWith('same timestamp')) await send(pack, 20);
    assert.equal(await since(pack), now - 120_000);
    // The previous Hub writes the signed report and heartbeat while leaving
    // the add-on columns untouched. Restore just those columns after ingest.
    const table = registry._t('fleet_installations');
    const { rows: [before] } = await registry.pool.query(`SELECT * FROM ${table} WHERE installation_id=$1`, [installationId]);
    await targetRelease(s, main);
    await send(old, 20);
    if (phase === 'same timestamp twice') await send(pack, 20);
    const columns = Object.keys(before).filter(key => key.startsWith('addon_healthy_'));
    await registry.pool.query(
      `UPDATE ${table} SET ${columns.map((key, i) => key + '=$' + (i + 2)).join(', ')} WHERE installation_id=$1`,
      [installationId, ...columns.map(key => before[key])],
    );
    assert.equal(await since(main), now - 150_000);
    const firstRead = await since(pack);
    if (phase === 'read after upgrade') {
      assert.equal(firstRead, null);
      return;
    }
    await targetRelease(s, pack);
    if (phase !== 'same timestamp twice') await send(pack, 0);
    await registry.setChannelRule({ solution: 'Pack', fromChannel: 'dev', toChannel: 'rc', soakSeconds: 90 });
    const tick = await s.hub.reconciler.reconcileTick({ now: new Date(now + 1000) });
    assert.deepEqual(tick.autoPromotedReleases, []);
    assert.equal(firstRead, null);
    assert.equal(await since(pack), phase === 'same timestamp twice' ? null : now);
    assert.equal(await since(main), now - 150_000);
  });
}

test('the Pack clock survives a duplicate but not a missing latest report', async t => {
  const s = await addonSite(t);
  const { registry, installationId, main, pack } = s;
  const now = Date.now();
  await targetRelease(s, pack);
  const report = await reportProducts(s, main, pack, new Date(now - 30_000).toISOString());
  const since = () => registry.getContinuousHealthySinceMs(installationId, pack.archiveDigest);
  assert.equal((await registry.ingestReport(report, { requireSignature: true })).duplicate, true);
  assert.equal(await since(), now - 30_000);
  await registry.pool.query(`DELETE FROM ${registry._t('fleet_reports')} WHERE installation_id=$1`, [installationId]);
  assert.equal(await since(), null);
  await reportProducts(s, main, pack, new Date(now).toISOString());
  assert.equal(await since(), now);
});

test('a revoked Pack promotion leaves Worker planning in the same tick', async t => {
  const s = await addonSite(t, { channel: 'dev' });
  const { registry, installationId, pack, prior, next } = s;
  await targetRelease(s, pack);
  await registry.upsertEntity(installationId, {
    entityId: 'worker-a', product: 'Worker', kind: 'engine', channel: 'dev',
    desiredVersion: prior.version, desiredDigest: prior.archiveDigest, autoTrackChannel: true,
  });
  await reportProducts(s, s.main, pack);
  await registry.setChannelRule({ solution: 'Pack', fromChannel: 'dev', toChannel: 'rc', soakSeconds: 0 });
  await registry.revokePublisherKey('addon', { reason: 'retired' });
  const refusal = `Cannot promote release ${pack.archiveDigest}: signed by revoked publisher key addon (retired)`;
  const result = await opApi(s.hubUrl, s.operatorToken, `/api/v1/releases/${pack.archiveDigest}/promote`,
    { method: 'POST', body: { toChannel: 'rc' } });
  assert.equal(result.status, 400);
  assert.equal(result.body.error, refusal);
  const tick = await s.hub.reconciler.reconcileTick({ now: new Date() });
  assert.deepEqual(tick.blockedPromotions.map(p => [p.archiveDigest, p.reason]), [[pack.archiveDigest, refusal]]);
  assert.ok(tick.autoPlannedUpgrades.some(u => u.product === 'Worker' && u.toVersion === next.version));
  assert.equal((await registry.getRelease(pack.archiveDigest)).channel, 'dev');
});

for (const refusal of ['recalled', 'unsigned', 'channel changed', 'storage failure', 'lease lost']) {
  test(`automatic promotion of App when the release changes during a tick: ${refusal}`, async t => {
    const s = await addonSite(t, { channel: 'dev' });
    const { registry, main } = s;
    await reportProducts(s, main, s.old);
    await registry.setChannelRule({ solution: 'App', fromChannel: 'dev', toChannel: 'rc', soakSeconds: 0 });
    const promote = registry.promoteReleaseChannel.bind(registry);
    registry.promoteReleaseChannel = async (digest, ...args) => {
      assert.equal(digest, main.archiveDigest);
      if (refusal === 'recalled') await registry.recallRelease({ archiveDigest: digest, reason: 'withdrawn' });
      else if (refusal === 'unsigned') {
        await registry.pool.query(`UPDATE ${registry._t('fleet_releases')} SET signature_json=NULL WHERE archive_digest=$1`, [digest]);
      } else if (refusal === 'channel changed') await promote(digest, 'rc');
      else if (refusal === 'lease lost') await s.hub.reconciler.releaseLease();
      else registry._isPublisherKeyRevoked = () => registry.pool.query('SELECT 1 / 0');
      return promote(digest, ...args);
    };
    const tick = s.hub.reconciler.reconcileTick({ now: new Date() });
    if (refusal === 'storage failure') {
      await assert.rejects(tick, { code: '22012' });
      return;
    }
    const summary = await tick;
    if (refusal === 'lease lost') {
      assert.equal(summary.reason, 'lease_lost');
      assert.equal((await registry.getRelease(main.archiveDigest)).channel, 'dev');
      return;
    }
    assert.deepEqual(summary.blockedPromotions.map(p => p.archiveDigest), [main.archiveDigest]);
    assert.deepEqual(summary.autoPromotedReleases, []);
  });
}

for (const interruption of ['unhealthy', 'prior Pack', 'none']) {
  test(`Pack soak after retargeting to App with interruption: ${interruption}`, async t => {
    const s = await addonSite(t);
    const start = Date.now() - 20_000;
    const at = offset => new Date(start + offset * 1000);
    const send = (sec, pack, status) => reportProducts(s, s.main, pack, at(sec).toISOString(), status);
    await send(-2, s.old);
    const wave = await s.registry.createWave({
      solution: 'App', archiveDigest: s.pack.archiveDigest, batchSizes: [1], soakSeconds: 10,
    });
    const tick = async sec => (await s.registry.tickWave(wave.id, { now: at(sec) })).state;
    assert.equal(await tick(-1), 'rolling');
    await send(0, s.pack);
    assert.equal(await tick(1), 'soaking');
    await targetRelease(s, s.main);
    await send(4, interruption === 'prior Pack' ? s.old : s.pack, interruption === 'unhealthy' ? 'unhealthy' : 'healthy');
    await send(8, s.pack);
    assert.equal(await tick(11), interruption === 'none' ? 'completed' : 'soaking');
    const since = await s.registry.getContinuousHealthySinceMs(s.installationId, s.pack.archiveDigest);
    assert.equal(since, interruption === 'prior Pack' ? null : at(interruption === 'none' ? 0 : 8).getTime());
    if (interruption === 'prior Pack') {
      // A missing clock cannot prove continuity. Retarget to track Pack again.
      await targetRelease(s, s.pack);
      await send(12, s.pack);
    }
    assert.equal(await tick(interruption === 'prior Pack' ? 22 : 18), 'completed');
  });
}

test('the exported convergence check keeps identity and version on the same product as the HTTP check', async t => {
  const s = await addonSite(t);
  await targetRelease(s, s.pack);
  await reportProducts(s, { ...s.main, ...s.oldIdentity }, { ...s.pack, ...s.identity, ontologyRelease: 'pack-ontology' });
  const status = await opApi(s.hubUrl, s.operatorToken, `/api/v1/installations/${s.installationId}`);
  assert.equal(status.status, 200);
  const verify = (record, version, digest) => verifyCandidateDeliveryConvergence({
    installationStatus: record, expectedArchiveDigest: digest, expectedReleaseVersion: version,
    expectedCandidateDigest: s.identity.active_candidate_digest, expectedProposalId: s.identity.active_proposal_id,
    expectedEvalRunId: s.identity.active_eval_run_id,
  });
  const direct = verify(status.body, s.pack.version, s.pack.archiveDigest);
  assert.equal(direct.matched, true);
  assert.equal(status.body.active_product, 'Pack');
  assert.equal(status.body.actual.archiveDigest, s.main.archiveDigest);
  assert.equal((await s.registry.status())[0].active_product, 'Pack');
  assert.deepEqual(verify(status.body, s.main.version, s.pack.archiveDigest).reasons, ['release_version_mismatch']);
  assert.deepEqual(verify(status.body, s.pack.version, s.main.archiveDigest).reasons, ['archive_digest_mismatch']);
  for (const digest of [undefined, s.pack.archiveDigest]) {
    const http = await checkConvergence(s, s.identity, s.pack.version, digest);
    const direct = verify(status.body, s.pack.version, digest);
    assert.deepEqual(direct, http);
  }
  const component = status.body.actual.components.Pack;
  component.digest = component.archiveDigest;
  component.solutionVersion = component.version;
  delete component.archiveDigest;
  delete component.version;
  assert.deepEqual(verify(status.body, s.pack.version, s.pack.archiveDigest), direct);
  delete status.body.actual.components.Pack;
  const missing = verify(status.body, s.pack.version, s.pack.archiveDigest);
  assert.equal(missing.matched, false);
  assert.equal(missing.observed.archive_digest, null);
  assert.equal(missing.observed.active_candidate_digest, null);
});

async function entitySite(t, withDependency = false) {
  const site = await productSite(t, { mainVersion: '2.0.0' });
  const upgrade = await site.release('App', '3.0.0', 'solution', withDependency && { Worker: '>=2.0.0' });
  const prior = await site.release('Worker', '1.0.0', 'engine');
  const next = await site.release('Worker', '2.0.0', 'engine');
  return { ...site, upgrade, prior, next };
}

const outcomes = ['success', 'adapter failure', 'probe failure', 'failed App step', 'unreverted probe failure'];
for (const { outcome, withEntity } of outcomes.flatMap(outcome => [true, false].map(withEntity => ({ outcome, withEntity })))) {
  test(`a secondary product keeps the main solution intact on ${outcome} at a real Hub, App entity=${withEntity}`, async t => {
    const plan = outcome === 'failed App step';
    const { dir, node, hub, hubUrl, publisherPublicKeys, archiveCacheDir, main, upgrade, prior, next, installationId } =
      await entitySite(t, plan);
    await hub.registry.upsertEntity(installationId, {
      entityId: 'worker-a', product: next.product, kind: next.kind, channel: 'release',
      desiredVersion: next.version, desiredDigest: next.archiveDigest,
    });
    const requestApp = () => hub.registry.setDesired({
      installationId, desiredArchiveDigest: upgrade.archiveDigest, desiredSolutionVersion: upgrade.version,
    });
    if (plan) await requestApp();
    const receiptFile = join(dir, 'receipt.json');
    const identity = { ociImage: `demo/app@sha256:${'a'.repeat(64)}`, active_candidate_digest: 'a'.repeat(64),
      active_proposal_id: 'app-proposal', active_eval_run_id: 'app-run' };
    const pins = {
      plaintextSha256: '1'.repeat(64), definitionDigest: '2'.repeat(64), runtimeId: '3'.repeat(64),
      foundryVersion: '1.5.0', foundry: { version: '1.5.0', engineDigest: '4'.repeat(64) },
      domains: { App: { definitionDigest: '2'.repeat(64), implementationDigest: '3'.repeat(64) } },
    };
    writeFileSync(receiptFile, JSON.stringify({
      ...pins,
      solution: main.product, solutionVersion: main.version, digest: main.archiveDigest, ...identity,
      components: { App: main, Worker: prior },
      entities: { ...(withEntity && { App: { ...main, status: 'converged' } }), 'worker-a': { ...prior, status: 'converged' } },
    }));
    const logFile = join(dir, 'calls.log');
    const failFlagFile = join(dir, 'fail');
    function adapterFor(failDigest) {
      // Some adapters include a whole-site snapshot in their response. A
      // Worker readback must not replace App's deployment or pins.
      return makeAdapter(dir, 'adapter.mjs', {
        logFile, failFlagFile, failDigest,
        productReadbacks: { Worker: {
          components: { App: { version: '0.0.1', archiveDigest: next.archiveDigest } },
          foundry: { version: '9.0.0' }, domains: { App: { definitionDigest: next.archiveDigest } },
          definitionDigest: next.archiveDigest, runtimeId: next.archiveDigest, active_candidate_digest: next.archiveDigest,
        } },
      });
    }
    if (outcome === 'adapter failure' || plan) writeFileSync(failFlagFile, '1');
    const adapter = adapterFor(plan ? upgrade.archiveDigest : next.archiveDigest);
    const probe = outcome.includes('probe failure')
      ? `if (require(${JSON.stringify(receiptFile)}).components.Worker.archiveDigest === '${next.archiveDigest}') process.exit(1)`
      : 'process.exit(0)';
    const config = { hubUrl, installationId, customer: 'acme', solution: 'App', privateKeyPem: node.priv,
      publisherPublicKeys, requirePublisherSignature: true, archiveCacheDir, adapter, receiptFile,
      rollbackOnFailure: outcome !== 'unreverted probe failure',
      healthProbes: { commands: [{ command: process.execPath, args: ['-e', probe] }] } };
    const calls = () => readFileSync(logFile, 'utf8').trim().split('\n').map(line => line.split('|').slice(2));
    if (outcome === 'success') {
      const result = await reconcileOnce(config);
      assert.equal(result.directive.reason, 'entity_rollout_permitted');
      assert.equal(result.hubResponse.directive.reason, 'in_sync');
      assert.equal((await reconcileOnce(config)).directive.reason, 'in_sync');
    } else if (config.rollbackOnFailure) {
      assert.equal((await reconcileOnce(config)).action, 'rolled_back');
    } else {
      await assert.rejects(reconcileOnce(config), /health_probe_failed/);
    }
    const expectRollback = outcome !== 'success' && config.rollbackOnFailure;
    const sequence = plan ? [next, upgrade, main, prior] : expectRollback ? [next, prior] : [next];
    assert.deepEqual(calls().map(c => c[0]), sequence.map(r => r.archiveDigest));
    const receipt = JSON.parse(readFileSync(receiptFile));
    const expected = expectRollback ? prior : next;
    if (!plan) for (const [key, value] of Object.entries(pins)) assert.deepEqual(receipt[key], value, key);
    const entry = await hub.registry.statusOne(installationId);
    for (const doc of [receipt, entry.actual]) {
      assert.equal(doc.solution, 'App');
      assert.equal(doc.solutionVersion, main.version);
      assert.equal(doc.digest ?? doc.archiveDigest, main.archiveDigest);
      assert.equal(doc.components.App.archiveDigest, main.archiveDigest);
      if (withEntity) assert.equal(doc.entities.App.archiveDigest, main.archiveDigest);
      assert.equal(doc.components.Worker.archiveDigest, expected.archiveDigest);
      assert.equal(doc.entities['worker-a'].archiveDigest, expected.archiveDigest);
      for (const [key, value] of Object.entries(identity)) assert.equal(doc[key], value, key);
    }

    if (plan || !config.rollbackOnFailure) return;
    // A later App failure must use the App archive and version even on sites
    // with no separate App entity in the receipt.
    await hub.registry.resume(installationId);
    await requestApp();
    writeFileSync(failFlagFile, '1');
    const rollback = await reconcileOnce({ ...config, adapter: adapterFor(upgrade.archiveDigest) });
    assert.equal(rollback.action, 'rolled_back', rollback.directive?.reason);
    assert.deepEqual(calls().slice(-2), [
      [upgrade.archiveDigest, '0', 'App', upgrade.version],
      [main.archiveDigest, 'true', 'App', main.version],
    ]);
    assert.equal(JSON.parse(readFileSync(receiptFile)).digest, main.archiveDigest);
  });
}

for (const rollback of [false, true]) {
  test(`a secondary-only add-on plan preserves App and reports live identity after ${rollback ? 'rollback' : 'success'}`, async t => {
    const s = await addonSite(t, { plan: true });
    const { config, registry, main, installationId, pack, old, prior, next } = s;
    await registry.setDesired({ installationId, desiredArchiveDigest: pack.archiveDigest, desiredSolutionVersion: main.version });
    const probe = rollback
      ? `if (require(${JSON.stringify(config.receiptFile)}).overlayDigest === '${pack.archiveDigest}') process.exit(1)`
      : 'process.exit(0)';
    config.healthProbes = { commands: [{ command: process.execPath, args: ['-e', probe] }] };
    const first = await reconcileOnce(config);
    assert.equal(first.action, rollback ? 'rolled_back' : 'applied_plan');
    const expectedCalls = ['Worker 2.0.0', 'Pack 2.0.0', ...(rollback ? ['Pack 1.0.0', 'Worker 1.0.0'] : [])];
    assert.deepEqual(s.calls(), expectedCalls);
    const entry = await registry.statusOne(installationId);
    for (const actual of [s.receipt(), entry.actual]) {
      assert.equal(actual.digest ?? actual.archiveDigest, main.archiveDigest);
      assert.equal(actual.solutionVersion, main.version);
      assert.equal(actual.components.Worker.archiveDigest, (rollback ? prior : next).archiveDigest);
      assert.equal(actual.components.Pack.archiveDigest, (rollback ? old : pack).archiveDigest);
      assert.equal(actual.overlayDigest, actual.components.Pack.archiveDigest);
      for (const [key, value] of Object.entries(rollback ? s.oldIdentity : s.identity)) assert.equal(actual[key], value, key);
    }
    if (rollback) return;
    for (let n = 0; n < 2; n++) assert.equal((await reconcileOnce(config)).directive.reason, 'in_sync');
    await new Promise(resolve => s.hub.server.close(resolve));
    for (let n = 0; n < 2; n++) assert.equal((await reconcileOnce(config)).action, 'offline_noop');
    assert.deepEqual(s.calls(), expectedCalls);
  });
}

for (const mode of ['new siblings', 'only one named Worker', 'only one named App', 'legacy product report']) {
  test(`a real Hub tracks unconfigured siblings separately with ${mode}`, async t => {
    const { hub, hubUrl, installationId, node, publisherPublicKeys, dir, archiveCacheDir, main, prior, next } = await entitySite(t);
    const legacy = mode === 'legacy product report';
    const fresh = mode === 'new siblings';
    const product = mode === 'only one named App' ? main : next;
    for (const entityId of ['copy-a', 'copy-b']) {
      await hub.registry.upsertEntity(installationId, {
        entityId, product: product.product, kind: product.kind, channel: 'release',
        desiredVersion: product.version, desiredDigest: product.archiveDigest,
      });
    }
    const receiptFile = join(dir, 'receipt.json');
    writeFileSync(receiptFile, JSON.stringify({
      solution: main.product, solutionVersion: main.version, digest: main.archiveDigest,
      components: { App: main, Worker: fresh ? prior : next },
      entities: legacy ? { unrelated: main } : fresh ? {} : { 'copy-a': { ...product, status: 'converged' } },
    }));
    const logFile = join(dir, 'calls.log');
    const config = {
      hubUrl, installationId, customer: 'acme', solution: 'App', privateKeyPem: node.priv,
      publisherPublicKeys, requirePublisherSignature: true, archiveCacheDir, receiptFile,
      adapter: makeAdapter(dir, 'adapter.mjs', { logFile }),
    };
    const plan = async () => (await hub.registry.computeJointReconcilePlan(installationId)).entities;
    const first = await reconcileOnce(config);
    if (legacy) {
      assert.equal(first.directive.reason, 'in_sync');
      assert.equal(existsSync(logFile), false);
      for (const row of await plan()) {
        assert.equal(row.currentDigest, next.archiveDigest);
        assert.equal(row.digestDrifted, false);
      }
      return;
    }
    if (fresh) {
      assert.equal(first.directive.entityId, 'copy-a');
      assert.equal(first.hubResponse.directive.entityId, 'copy-b', first.hubResponse.directive.reason);
      const rows = await plan();
      const sibling = rows.find(row => row.entityId === 'copy-b');
      assert.equal(sibling.currentDigest, null);
      assert.equal(sibling.digestDrifted, true);
      assert.equal(rows.find(row => row.entityId === 'copy-a').digestDrifted, false);
      assert.equal(first.postReport.actual.entities['copy-a'].archiveDigest, next.archiveDigest);
      assert.equal(first.postReport.actual.entities['copy-b'], undefined);
    }
    const last = fresh ? await reconcileOnce(config) : first;
    assert.equal(last.directive.entityId, 'copy-b', last.directive.reason);
    assert.equal(last.hubResponse.directive.reason, 'in_sync');
    assert.equal((await reconcileOnce(config)).directive.reason, 'in_sync');
    const actual = (await hub.registry.statusOne(installationId)).actual;
    for (const record of [actual, JSON.parse(readFileSync(receiptFile))]) {
      for (const id of ['copy-a', 'copy-b']) {
        assert.equal(record.entities[id].archiveDigest, product.archiveDigest);
        assert.equal(record.entities[id].version, product.version);
        assert.equal(record.entities[id].status, 'converged');
      }
    }
    assert.equal(readFileSync(logFile, 'utf8').trim().split('\n').length, fresh ? 2 : 1);
    for (const row of await plan()) assert.equal(row.digestDrifted, false);
  });
}

test('an older Spoke failing the first dependency halts the App wave on its first rollback report', async t => {
  const { hub, hubUrl, installationId, node, main, release } =
    await productSite(t, { mainDependencies: { Engine: '<2.0.0' } });
  const { registry } = hub;
  const old = await release('Engine', '1.0.0', 'engine');
  const engine = await release('Engine', '2.0.0', 'engine');
  const app = await release('App', '2.0.0', 'solution', { Engine: '>=2.0.0' });
  async function heartbeat(extra = {}) {
    const report = buildFleetReport({
      installationId, customer: 'acme', stage: 'production', privateKeyPem: node.priv,
      solution: 'App', solutionVersion: main.version, archiveDigest: main.archiveDigest,
      components: { App: main, Engine: old }, healthStatus: 'healthy', ...extra,
    });
    const response = await fetch(hubUrl + '/spoke/v1/heartbeat', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(report),
    });
    assert.equal(response.status, 200);
    return (await response.json()).directive;
  }
  assert.equal((await heartbeat()).reason, 'in_sync');
  const wave = await registry.createWave({ solution: 'App', archiveDigest: app.archiveDigest, batchSizes: [1], soakSeconds: 0 });
  assert.equal((await registry.tickWave(wave.id)).state, 'rolling');
  assert.deepEqual((await heartbeat()).steps.map(step => step.archiveDigest), [engine.archiveDigest, app.archiveDigest]);
  // The old format lists only attempted steps. App was never attempted.
  await heartbeat({
    healthStatus: 'unhealthy', blockedReason: 'auto_rolled_back: Engine failed',
    checks: { rollback: { fullRollback: true, steps: [{ product: 'Engine', targetArchiveDigest: engine.archiveDigest }] } },
  });
  const status = await registry.statusOne(installationId);
  const after = await registry.tickWave(wave.id);
  const target = await registry.getRelease(app.archiveDigest);
  assert.deepEqual([status.paused, status.failedTargetDigest, after.state, target.recalled],
    [true, app.archiveDigest, 'halted', true]);
});

for (const sibling of [false, true]) {
  test(`Worker settings alone keep the known component installed, settings-only sibling=${sibling}`, async t => {
    const { registry, installationId, prior, config, dir, receipt } = await addonSite(t);
    config.configDir = join(dir, 'config');
    if (sibling) writeFileSync(config.receiptFile, JSON.stringify({
      ...receipt(), entities: { second: { product: 'Worker', kind: 'engine', configDigest: 'c'.repeat(64) } },
    }));
    assert.equal((await reconcileOnce(config)).directive.reason, 'in_sync');
    await registry.upsertEntity(installationId, {
      entityId: 'first', product: 'Worker', kind: 'engine', channel: 'release',
      desiredVersion: prior.version, desiredDigest: prior.archiveDigest, configOverrides: { level: 'info' },
    });
    const first = await reconcileOnce(config);
    const next = await reconcileOnce(config);
    assert.deepEqual([first.action, next.action, next.directive.reason], ['applied_config', 'noop', 'in_sync']);
    assert.equal(existsSync(join(dir, 'calls.log')), false);
    const [entity] = (await registry.computeJointReconcilePlan(installationId)).entities;
    assert.equal(entity.currentDigest, prior.archiveDigest);
    assert.equal(entity.digestDrifted, false);
    assert.equal(entity.configDrifted, false);
  });
}

for (const [promote, named] of [[false, false], [true, false], ['wave', false], [false, true]]) {
  test(`a late offline rollback is attributed to its failed digest, promoted=${promote} named=${named}`, async t => {
    const { hub, hubUrl, installationId, main, release, config, node, receipt } = await addonSite(t);
    const { registry } = hub;
    const failed = await release('App', '2.0.0', 'solution');
    const next = await release('App', '3.0.0', 'solution');
    await registry.registerInstallation({
      installationId, customer: 'acme', stage: 'production', channel: 'release', publicKeyPem: node.pub,
      desiredSolution: 'App', desiredSolutionVersion: failed.version, desiredArchiveDigest: failed.archiveDigest,
      autoPauseOnUnhealthy: true,
    });
    // The Hub can attach the site's one App entity for its settings even
    // when the desired binary is set only on the installation.
    if (named) await registry.upsertEntity(installationId, { entityId: 'app', product: 'App', kind: 'solution' });
    const initial = buildFleetReport({
      installationId, customer: 'acme', stage: 'production', privateKeyPem: node.priv,
      solution: 'App', solutionVersion: main.version, archiveDigest: main.archiveDigest,
      components: receipt().components, healthStatus: 'healthy',
    });
    const response = await fetch(hubUrl + '/spoke/v1/heartbeat', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(initial),
    });
    const { directive } = await response.json();
    assert.equal(directive.action, 'apply', directive.reason);
    if (named) assert.equal(directive.entityId, 'app');
    writeFileSync(config.desiredStateCacheFile, JSON.stringify({ installationId, directive }));
    writeFileSync(join(config.archiveCacheDir, failed.archiveDigest + '.tar.gz'), 'App 2.0.0');
    const probe = `if (require(${JSON.stringify(config.receiptFile)}).digest === '${failed.archiveDigest}') process.exit(1)`;
    const offline = t.mock.method(globalThis, 'fetch', async () => { throw new TypeError('Hub unavailable'); });
    const result = await reconcileOnce({
      ...config, healthProbes: { commands: [{ command: process.execPath, args: ['-e', probe] }] },
    });
    offline.mock.restore();
    assert.equal(result.action, 'offline_failed');
    assert.equal(receipt().digest, main.archiveDigest);
    assert.equal(receipt().health.checks.rollback.steps[0].targetArchiveDigest, failed.archiveDigest);
    assert.match(receipt().blockedReason, /^auto_rolled_back:/);
    let onReceipt;
    if (promote === 'wave') {
      const wave = await registry.createWave({ solution: 'App', archiveDigest: next.archiveDigest, batchSizes: [1], soakSeconds: 0 });
      assert.equal((await registry.tickWave(wave.id)).state, 'rolling');
      const send = globalThis.fetch;
      t.mock.method(globalThis, 'fetch', async (...args) => {
        const response = await send(...args);
        if (!onReceipt && args[0] === hubUrl + '/spoke/v1/heartbeat') onReceipt = await registry.tickWave(wave.id);
        return response;
      });
    } else if (promote) {
      await registry.setDesired({ installationId, desiredSolutionVersion: next.version, desiredArchiveDigest: next.archiveDigest });
    }
    await reconcileOnce(config);
    if (promote === 'wave') {
      assert.equal(onReceipt.state, 'rolling');
      assert.equal((await registry.getRelease(next.archiveDigest)).recalled, false);
    }
    const status = await registry.statusOne(installationId);
    const events = await registry.listEvents({ installationId });
    assert.ok(events.some(e => e.kind === 'report_ingested' && e.detail.blockedReason?.startsWith('auto_rolled_back:')));
    assert.equal(status.failedTargetDigest, promote ? null : failed.archiveDigest);
    assert.equal(status.paused, !promote);
    assert.equal(events.some(e => e.kind === 'auto_paused'), !promote);
  });
}

// Hold the first real download or adapter until a keepalive has delivered
// a new Hub decision. All reports and artifact requests still reach the Hub.
async function gatePlan(t, gate, beforeStart) {
  const site = await productSite(t, { mainDependencies: { Engine: '<2.0.0' }, autoPauseOnUnhealthy: true });
  const { hub, hubUrl, dir, installationId, main, node, release, archiveCacheDir, publisherPublicKeys } = site;
  const { registry } = hub;
  const old = await release('Engine', '1.0.0', 'engine');
  const engine = await release('Engine', '2.0.0', 'engine', null, null, gate !== 'irreversible');
  const app = await release('App', '2.0.0', 'solution', { Engine: '>=2.0.0' });
  const receiptFile = join(dir, 'receipt.json');
  const logFile = join(dir, 'calls.log');
  const resume = join(dir, 'resume');
  const adapter = makeAdapter(dir, 'adapter.mjs', { logFile, productReadbacks: {} });
  if (!beforeStart) {
    writeFileSync(adapter, readFileSync(adapter, 'utf8').replace('console.log(JSON.stringify({', `
if (digest === '${engine.archiveDigest}') {
  const deadline = Date.now() + 10000;
  while (!existsSync(${JSON.stringify(resume)})) {
    if (Date.now() > deadline) throw new Error('missing keepalive');
    await new Promise(resolve => setTimeout(resolve, 10));
  }
}
console.log(JSON.stringify({`));
  }
  writeFileSync(receiptFile, JSON.stringify({
    solution: main.product, solutionVersion: main.version, digest: main.archiveDigest, components: { App: main, Engine: old },
  }));
  const config = {
    hubUrl, installationId, customer: 'acme', solution: 'App', privateKeyPem: node.priv,
    publisherPublicKeys, requirePublisherSignature: true, archiveCacheDir, adapter, receiptFile,
    rollbackOnFailure: true, heartbeatKeepaliveMs: 80, healthProbes: { http: [{ url: hubUrl + '/health' }] },
  };
  assert.equal((await reconcileOnce(config)).directive.reason, 'in_sync');
  const wave = await registry.createWave({ solution: 'App', archiveDigest: app.archiveDigest, batchSizes: [1], soakSeconds: 0 });
  assert.equal((await registry.tickWave(wave.id)).state, 'rolling');
  const send = globalThis.fetch;
  const held = Promise.withResolvers();
  let downloading = false;
  let decision;
  let freeze;
  const intercept = t.mock.method(globalThis, 'fetch', async (url, init) => {
    if (beforeStart && url.endsWith('/artifacts/' + engine.archiveDigest)) {
      const response = await send(url, init);
      downloading = true;
      const deadline = setTimeout(() => held.resolve(), 10000);
      await held.promise;
      clearTimeout(deadline);
      return response;
    }
    if (!url.endsWith('/heartbeat') || !JSON.parse(init.body).health.checks?._rolloutInProgress ||
        !(beforeStart ? downloading : existsSync(logFile))) return send(url, init);
    if (decision) {
      // The client has consumed the previous response before it can send another one.
      held.resolve();
      writeFileSync(resume, 'go');
      return send(url, init);
    }
    if (gate === 'window') {
      await registry.setMaintenanceWindow(installationId, {
        daysOfWeek: [(new Date().getUTCDay() + 3) % 7], startHour: 0, durationMinutes: 60, enforceForAll: true,
      });
    } else if (gate === 'freeze') {
      freeze = await registry.createFreeze({ scope: 'global', reason: 'pause new starts' });
    } else if (gate === 'freeze mentioning recall') {
      await registry.createFreeze({ scope: 'global', reason: 'investigating a recalled version' });
    } else if (gate === 'pause mentioning recall') {
      await registry.pause(installationId, 'investigating a recalled version');
    } else if (gate === 'dependency recall') {
      await registry.recallRelease({ archiveDigest: engine.archiveDigest, reason: 'withdraw Engine' });
    } else {
      await registry.recallRelease({ archiveDigest: app.archiveDigest, reason: 'withdraw App' });
    }
    const response = await send(url, init);
    decision = (await response.clone().json()).directive;
    return response;
  });
  const result = await reconcileOnce(config).catch(error => error);
  intercept.mock.restore();
  const status = () => registry.statusOne(installationId);
  const calls = () => existsSync(logFile) ? readFileSync(logFile, 'utf8').trim().split('\n').map(line => line.split('|').slice(4).join(' ')) : [];
  const tickWave = () => registry.tickWave(wave.id);
  const reopen = () => freeze ? registry.liftFreeze(freeze.id) : registry.setMaintenanceWindow(installationId, null);
  assert.ok(decision, result.message ?? result.directive?.reason);
  assert.equal(decision.archiveDigest, app.archiveDigest);
  return { registry, config, status, calls, tickWave, reopen, decision, result, app, engine, main, old };
}

for (const gate of ['window', 'freeze']) {
  for (const beforeStart of [true, false]) {
    test(`a canary ${gate} closes ${beforeStart ? 'before Engine' : 'after Engine starts'} without failing the site`, async t => {
      const s = await gatePlan(t, gate, beforeStart);
      const current = await s.status();
      assert.equal(s.decision.action, 'blocked', s.decision.reason);
      assert.equal(current.blockedReason, null);
      assert.equal(current.paused, false);
      assert.equal(current.failedTargetDigest, null);
      if (beforeStart) {
        assert.deepEqual(s.calls(), []);
        assert.equal((await s.tickWave()).state, 'rolling');
        assert.deepEqual(current.healthChecks.withdrawn, {
          action: 'blocked', reason: s.decision.reason, archiveDigest: s.app.archiveDigest,
        });
      } else {
        assert.equal(s.result.action, 'applied_plan');
      }
      await s.reopen();
      if (beforeStart) assert.equal((await reconcileOnce(s.config)).action, 'applied_plan');
      assert.deepEqual(s.calls(), ['Engine 2.0.0', 'App 2.0.0']);
      assert.equal((await s.tickWave()).state, 'completed');
      assert.equal((await s.registry.getRelease(s.app.archiveDigest)).recalled, false);
      assert.equal((await s.status()).paused, false);
    });
  }
}

for (const gate of ['freeze mentioning recall', 'pause mentioning recall']) {
  test('a ' + gate + ' allows an active plan to finish', async t => {
    const s = await gatePlan(t, gate, false);
    assert.equal(s.decision.action, 'blocked', s.decision.reason);
    assert.match(s.decision.reason, /recalled version/);
    assert.equal(s.result.action, 'applied_plan');
    assert.deepEqual(s.calls(), ['Engine 2.0.0', 'App 2.0.0']);
  });
}

for (const gate of ['recall', 'irreversible', 'dependency recall']) {
  test('a canary recall after Engine starts restores or reports the remaining step, ' + gate, async t => {
    const irreversible = gate === 'irreversible';
    const s = await gatePlan(t, gate, false);
    const current = await s.status();
    assert.equal(s.decision.action, 'recalled', s.decision.reason);
    if (gate === 'dependency recall') assert.match(s.decision.reason, /Engine@2\.0\.0 \(recalled\)/);
    assert.equal(current.actual.archiveDigest, s.main.archiveDigest);
    assert.equal(current.actual.components.Engine.archiveDigest, (irreversible ? s.engine : s.old).archiveDigest);
    if (irreversible) {
      assert.deepEqual(s.calls(), ['Engine 2.0.0']);
      assert.match(current.blockedReason, /irreversible_migration_blocked:.*Engine/);
      assert.deepEqual(current.rollbackStatus.unrevertedProducts, ['Engine']);
      assert.equal(current.paused, true);
    } else {
      assert.deepEqual(s.calls(), ['Engine 2.0.0', 'Engine 1.0.0']);
      assert.equal(s.result.action, 'rolled_back');
      assert.equal(current.blockedReason, null);
      assert.equal(current.paused, false);
      assert.equal(current.failedTargetDigest, null);
      assert.deepEqual(current.healthChecks.withdrawn, {
        action: 'recalled', reason: s.decision.reason, archiveDigest: s.app.archiveDigest,
      });
    }
  });
}

for (const owner of ['entity', 'overlay']) {
  test(`a failed independent ${owner} rollout pauses the site against its own target`, async t => {
    const s = await addonSite(t);
    const { registry, installationId, main, next, prior, pack, config } = s;
    const target = owner === 'entity' ? next : pack;
    if (owner === 'entity') {
      await registry.upsertEntity(installationId, {
        entityId: 'worker-a', product: target.product, kind: target.kind, channel: 'release',
        desiredVersion: target.version, desiredDigest: target.archiveDigest,
      });
      writeFileSync(config.receiptFile, JSON.stringify({ ...s.receipt(), entities: { 'worker-a': prior } }));
      config.adapter = makeAdapter(s.dir, 'worker.mjs', { logFile: join(s.dir, 'worker.log'),
        failFlagFile: s.failFlagFile, failDigest: target.archiveDigest });
    } else {
      await registry.setDesiredOverlay({ installationId, overlayDigest: target.archiveDigest });
    }
    writeFileSync(s.failFlagFile, 'fail');
    const result = await reconcileOnce(config);
    assert.equal(result.action, 'rolled_back');
    const status = await registry.statusOne(installationId);
    assert.equal(status.actual.archiveDigest, main.archiveDigest);
    assert.equal(status.paused, true);
    assert.equal(status.failedTargetDigest, target.archiveDigest);
    if (owner === 'entity') assert.equal(result.postReport.health.checks.rollback.targetEntityId, 'worker-a');
  });

  for (const current of [false, true]) {
    test(`a delayed ${owner} failure checks the current target, current=${current}`, async t => {
      const { registry, installationId, node, main, next, prior, pack, old, receipt } = await addonSite(t);
      await registry.registerInstallation({
        installationId, customer: 'acme', stage: 'production', channel: 'release', publicKeyPem: node.pub,
        desiredSolution: 'App', desiredSolutionVersion: main.version, desiredArchiveDigest: main.archiveDigest,
        autoPauseOnUnhealthy: true,
      });
      if (owner === 'entity') {
        for (const entityId of ['worker-a', 'worker-b']) {
          const target = current || entityId === 'worker-b' ? next : prior;
          await registry.upsertEntity(installationId, {
            entityId, product: target.product, kind: target.kind, channel: 'release',
            desiredVersion: target.version, desiredDigest: target.archiveDigest,
          });
        }
      } else {
        await registry.setDesiredOverlay({ installationId, overlayDigest: (current ? pack : old).archiveDigest });
      }
      const failed = owner === 'entity' ? next : pack;
      const failure = {
        installationId, customer: 'acme', stage: 'production', privateKeyPem: node.priv, healthStatus: 'unhealthy',
        solution: 'App', solutionVersion: main.version, archiveDigest: main.archiveDigest,
        components: receipt().components, overlayDigest: old.archiveDigest,
        blockedReason: 'spoke_apply_failed: adapter rejected the target',
        checks: { rollback: {
          targetArchiveDigest: failed.archiveDigest,
          ...(owner === 'entity' && { targetEntityId: 'worker-a' }),
          steps: [{ product: failed.product, targetArchiveDigest: failed.archiveDigest }],
        } },
      };
      const { status } = await registry.ingestReport(buildFleetReport(failure), { requireSignature: true });
      assert.equal(status.paused, current);
      assert.equal(status.failedTargetDigest, current ? failed.archiveDigest : null);
      assert.equal(status.actual.archiveDigest, main.archiveDigest);
      if (current) {
        await registry.resume(installationId);
        const stale = buildFleetReport({ ...failure, checks: { ...failure.checks, _resumeGeneration: 0 } });
        const resumed = await registry.ingestReport(stale, { requireSignature: true });
        assert.equal(resumed.status.paused, false, 'a stale secondary failure cannot undo resume');
        assert.equal(resumed.status.failedTargetDigest, null);
      }
    });
  }
}
