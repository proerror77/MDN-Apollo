import { testDatabase } from './postgres.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApolloHubServer } from '../hub.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { readLocalState, reconcileOnce } from '../spoke.mjs';

const sha = s => createHash('sha256').update(s).digest('hex');

test('Apollo v0.6.0: Zero-downtime Overlay & WASM Function small-package hot-apply channel over Hub + Spoke', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'mdn-apollo-v06-hot-'));
  let hub;
  t.after(async () => {
    if (hub) await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const db = testDatabase(t);
  const artifactDir = join(dir, 'artifacts');
  const cacheDir = join(dir, 'cache');
  mkdirSync(artifactDir, { recursive: true });
  mkdirSync(cacheDir, { recursive: true });

  const adminToken = 'apollo-v06-hot-admin-token-0123456789';
  const pubKp = generateKeyPairSync('ed25519');
  const pubPriv = pubKp.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pubPub = pubKp.publicKey.export({ type: 'spki', format: 'pem' });
  const spokeKp = generateKeyPairSync('ed25519');
  const spokePriv = spokeKp.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const spokePub = spokeKp.publicKey.export({ type: 'spki', format: 'pem' });

  const dBase = sha('eigos-base-0.2.0');
  const dOverlay = sha('overlay-acme-v2-tar-gz');
  const dOverlayCfg = sha('overlay-acme-v2-cfg');
  const dFunc = sha('wasm-fn-pricing-1.0.0');

  writeFileSync(join(artifactDir, `${dBase}.tar.gz`), 'eigos-base-0.2.0');
  writeFileSync(join(artifactDir, `${dOverlay}.tar.gz`), 'overlay-acme-v2-tar-gz');
  writeFileSync(join(artifactDir, `${dFunc}.tar.gz`), 'wasm-fn-pricing-1.0.0');

  let fakeNowMs = Date.parse('2026-12-01T12:00:00Z');
  const nowFn = () => new Date(fakeNowMs);

  hub = createApolloHubServer({
    ...db,
    artifactDir,
    operatorToken: adminToken,
    publisherPublicKeys: pubPub,
    nowFn,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;
  const opFetch = async (path, init = {}) => {
    const res = await fetch(`${hubUrl}${path}`, {
      ...init,
      headers: { authorization: `Bearer ${adminToken}`, 'content-type': 'application/json', ...(init.headers || {}) },
    });
    return { status: res.status, body: await res.json() };
  };

  const regRelease = (meta) => opFetch('/api/v1/releases', {
    method: 'POST',
    body: JSON.stringify({
      ...meta,
      signatureEnvelope: signReleaseAttestation({ ...meta, signedAt: nowFn().toISOString() }, pubPriv, 'ci'),
    }),
  });

  await regRelease({ archiveDigest: dBase, solution: 'eigos', solutionVersion: '0.2.0', kind: 'solution', channel: 'release', migration: { mode: 'online', reversible: true } });
  await regRelease({ archiveDigest: dOverlay, solution: 'overlay-acme', solutionVersion: '2.0.0', kind: 'overlay', channel: 'release', migration: { mode: 'online', reversible: true } });
  await regRelease({
    archiveDigest: dFunc,
    solution: 'fn-pricing',
    solutionVersion: '1.0.0',
    kind: 'function',
    channel: 'release',
    dependencies: { eigos: '>=0.2.0 <1.0.0' },
    migration: { mode: 'online', reversible: true },
  });

  // Register installation already running base eigos@0.2.0
  await opFetch('/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'cust-hot',
      customer: 'acme',
      stage: 'prod',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '0.2.0',
      desiredArchiveDigest: dBase,
      publicKeyPem: spokePub,
    }),
  });

  // Local mock adapter logs MDN_PRODUCT_KIND + MDN_MIGRATION_MODE and returns updated overlay/function receipt
  const logFile = join(dir, 'adapter.log');
  const adapter = join(dir, 'adapter');
  writeFileSync(adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const [op, target, digest] = process.argv.slice(2);
const kind = process.env.MDN_PRODUCT_KIND || 'solution';
const mode = process.env.MDN_MIGRATION_MODE || 'maintenance';
fs.appendFileSync(${JSON.stringify(logFile)}, [op, kind, mode, process.env.MDN_PRODUCT_NAME || '', digest].join('|') + '\\n');
const installation = {
  instance: target,
  storage: 'pg',
  release: 'rel-base',
  projection: 'proj-base',
  bindings: 'bind-1',
  runtime: 'rt-1',
};
if (kind === 'overlay') {
  installation.overlayDigest = digest;
  installation.overlayConfigDigest = ${JSON.stringify(dOverlayCfg)};
}
if (kind === 'function') {
  installation.components = { 'fn-pricing': { version: '1.0.0', archiveDigest: digest, kind: 'function' } };
}
console.log(JSON.stringify({ target, digest, installation }));
`, { mode: 0o700 });

  const receiptFile = join(dir, 'receipt.json');
  writeFileSync(receiptFile, JSON.stringify({
    solution: 'eigos',
    solutionVersion: '0.2.0',
    digest: dBase,
    release: 'rel-base',
    projection: 'proj-base',
    components: { eigos: { version: '0.2.0', archiveDigest: dBase, kind: 'solution' } },
  }));

  // Initial heartbeat puts base solution in_sync
  const syncRes = await reconcileOnce({
    hubUrl,
    installationId: 'cust-hot',
    customer: 'acme',
    stage: 'prod',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokePriv,
    publisherPublicKeys: pubPub,
    requirePublisherSignature: true,
    now: nowFn,
  });
  assert.equal(syncRes.action, 'noop');
  assert.equal(syncRes.reason, 'in_sync');

  // 1. Hot-update customer Overlay WITHOUT changing base eigos archive digest!
  const ovSet = await opFetch('/api/v1/installations/cust-hot/overlay', {
    method: 'PUT',
    body: JSON.stringify({ overlayDigest: dOverlay, overlayConfigDigest: dOverlayCfg }),
  });
  assert.equal(ovSet.status, 200);
  assert.equal(ovSet.body.drift, 'overlay_outdated');

  fakeNowMs += 5_000;
  const ovApply = await reconcileOnce({
    hubUrl,
    installationId: 'cust-hot',
    customer: 'acme',
    stage: 'prod',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokePriv,
    publisherPublicKeys: pubPub,
    requirePublisherSignature: true,
    now: nowFn,
  });
  assert.equal(ovApply.action, 'applied');
  assert.equal(ovApply.directive.kind, 'overlay');
  assert.equal(ovApply.directive.migrationMode, 'online');

  // Verify base archiveDigest was preserved AND overlay drift cleared back to in_sync
  // AND overlay's actual version (2.0.0) is preserved (NOT overwritten by base solution version 0.2.0)!
  const afterOv = (await opFetch('/api/v1/installations')).body[0];
  assert.equal(afterOv.drift, 'in_sync');
  assert.equal(afterOv.actual.archiveDigest, dBase);
  assert.equal(afterOv.actual.overlayDigest, dOverlay);
  assert.equal(afterOv.actual.overlayConfigDigest, dOverlayCfg);
  assert.equal(afterOv.actual.components['overlay-acme'].version, '2.0.0');
  assert.equal(afterOv.actual.components['eigos'].version, '0.2.0');
  const savedReceipt = JSON.parse(readFileSync(receiptFile, 'utf8'));
  assert.equal(savedReceipt.components['overlay-acme'].version, '2.0.0');

  const lines = readFileSync(logFile, 'utf8').trim().split('\n');
  assert.equal(lines.length, 1);
  assert.match(lines[0], /^apply\|overlay\|online\|overlay-acme\|/);

  // 2. Hot-update WASM Function (`kind: 'function'`) via /overlay — adapter omits top-level functionDigest,
  //    yet Spoke MUST converge `actual.overlayDigest === dFunc`, Hub `drift === 'in_sync'`, and next poll `noop`!
  const fnSet = await opFetch('/api/v1/installations/cust-hot/overlay', {
    method: 'PUT',
    body: JSON.stringify({ overlayDigest: dFunc }),
  });
  assert.equal(fnSet.status, 200);
  assert.equal(fnSet.body.drift, 'overlay_outdated');

  fakeNowMs += 5_000;
  const fnApply = await reconcileOnce({
    hubUrl,
    installationId: 'cust-hot',
    customer: 'acme',
    stage: 'prod',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokePriv,
    publisherPublicKeys: pubPub,
    requirePublisherSignature: true,
    now: nowFn,
  });
  assert.equal(fnApply.action, 'applied');
  assert.equal(fnApply.directive.kind, 'function');
  assert.equal(fnApply.directive.migrationMode, 'online');

  const afterFn = (await opFetch('/api/v1/installations')).body[0];
  assert.equal(afterFn.drift, 'in_sync');
  assert.equal(afterFn.actual.archiveDigest, dBase);
  assert.equal(afterFn.actual.overlayDigest, dFunc);
  assert.equal(afterFn.actual.components['fn-pricing'].archiveDigest, dFunc);
  assert.equal(afterFn.actual.components['eigos'].version, '0.2.0');

  // Subsequent heartbeat must return noop with ZERO additional adapter invocations!
  fakeNowMs += 5_000;
  const fnNoop = await reconcileOnce({
    hubUrl,
    installationId: 'cust-hot',
    customer: 'acme',
    stage: 'prod',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokePriv,
    publisherPublicKeys: pubPub,
    requirePublisherSignature: true,
    now: nowFn,
  });
  assert.equal(fnNoop.action, 'noop');
  assert.equal(fnNoop.reason, 'in_sync');
  assert.equal(fnNoop.report.actual.overlayDigest, dFunc);

  const linesAfterFn = readFileSync(logFile, 'utf8').trim().split('\n');
  assert.equal(linesAfterFn.length, 2, 'Subsequent heartbeat after function hot-apply must not re-invoke adapter');
  assert.match(linesAfterFn[1], /^apply\|function\|online\|fn-pricing\|/);

  // 3. Restart convergence: readLocalState MUST read agentPackDigest / functionDigest when overlayDigest is absent.
  const packOnlyReceipt = join(dir, 'pack-only-receipt.json');
  const dPackRestart = sha('restart-agent-pack');
  writeFileSync(packOnlyReceipt, JSON.stringify({
    solution: 'mdn-agents',
    solutionVersion: '0.1.0',
    digest: dBase,
    agentPackDigest: dPackRestart,
  }));
  assert.equal(readLocalState({ receiptFile: packOnlyReceipt }).overlayDigest, dPackRestart);

  const fnOnlyReceipt = join(dir, 'fn-only-receipt.json');
  writeFileSync(fnOnlyReceipt, JSON.stringify({
    solution: 'eigos',
    solutionVersion: '0.2.0',
    digest: dBase,
    functionDigest: dFunc,
  }));
  assert.equal(readLocalState({ receiptFile: fnOnlyReceipt }).overlayDigest, dFunc);

  const preferred = sha('explicit-overlay');
  writeFileSync(packOnlyReceipt, JSON.stringify({
    digest: dBase, overlayDigest: preferred, agentPackDigest: dPackRestart, functionDigest: dFunc,
  }));
  assert.equal(readLocalState({ receiptFile: packOnlyReceipt }).overlayDigest, preferred);
});
