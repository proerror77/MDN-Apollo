import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import { FleetRegistry } from '../fleet.mjs';
import { buildFleetReport } from '../fleet-report.mjs';
import { evaluateCompatibility } from '../fleet-store.mjs';
import { classifyHubError, createApolloHubServer } from '../hub.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';
import { ApolloReconciler } from '../reconciler.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { readLocalState, reconcileOnce, startSpokeDaemon } from '../spoke.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const spokeManifest = join(repoRoot, 'spoke-rs/Cargo.toml');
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
if (!binMtime || rustSources.some(src => statSync(src).mtimeMs > binMtime)) {
  execFileSync('cargo', ['build', '--manifest-path', spokeManifest, '--locked'], {
    cwd: repoRoot,
    stdio: 'inherit',
  });
}

const sha = s => createHash('sha256').update(s).digest('hex');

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
  isRust,
  dir,
  hubUrl,
  installationId,
  adapter,
  receiptFile,
  cacheDir = null,
  spokeKey,
  publisherPub = null,
  requirePublisherSignature = false,
  rollbackOnFailure = true,
  healthProbes = null,
  now = undefined,
}) {
  if (isRust) {
    const kp = join(dir, `${installationId}-${Math.random().toString(36).slice(2)}.pem`);
    const cp = join(dir, `${installationId}-${Math.random().toString(36).slice(2)}-cfg.json`);
    writeFileSync(kp, spokeKey.priv, { mode: 0o600 });
    let pp = null;
    if (publisherPub) {
      pp = join(dir, `${installationId}-${Math.random().toString(36).slice(2)}-pub.pem`);
      writeFileSync(pp, typeof publisherPub === 'string' ? publisherPub : JSON.stringify(publisherPub));
    }
    writeFileSync(cp, JSON.stringify({
      hubUrl,
      installationId,
      customer: 'acme',
      stage: 'production',
      target: installationId,
      solution: 'eigos',
      adapter,
      receiptFile,
      ...(cacheDir ? { archiveCacheDir: cacheDir } : {}),
      privateKeyFile: kp,
      ...(pp ? { publisherPublicKeyFile: pp } : {}),
      requirePublisherSignature,
      rollbackOnFailure,
      ...(healthProbes ? { healthProbes } : {}),
    }, null, 2));
    const { stdout } = await execFileAsync(rustSpokeBin, ['--config', cp, '--once']);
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
    requirePublisherSignature,
    rollbackOnFailure,
    ...(healthProbes ? { healthProbes } : {}),
    ...(now ? { now } : {}),
  });
}

// =============================================================================
// P0-1: CR minApprovals/preventSelfApproval & Release Channel Override Bypasses
// =============================================================================
test('P0-1: createChangeRequest clamps minApprovals & forces preventSelfApproval, registerRelease rejects channel override and never mutates channel on conflict', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p01-')));
  let hub;
  t.after(async () => {
    if (hub) await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const pub = makeEd25519();
  const adminToken = 'p01-admin-token-0123456789abcdef';
  hub = createApolloHubServer({
    dbPath: join(dir, 'fleet.sqlite'),
    artifactDir: join(dir, 'artifacts'),
    operatorToken: adminToken,
    publisherPublicKeys: pub.pub,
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

  const d1 = sha('p01-rel-v1');
  const signedDev = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '1.0.0',
    kind: 'solution',
    archiveDigest: d1,
    channel: 'dev',
    migration: { mode: 'online', reversible: true },
  }, pub.priv, 'ci');

  // 1. Signed channel override attempt (dev -> release) MUST fail with HTTP 400.
  const overrideRes = await opFetch('/api/v1/releases', {
    method: 'POST',
    body: JSON.stringify({ channel: 'release', signatureEnvelope: signedDev }),
  });
  assert.equal(overrideRes.status, 400);
  assert.match(overrideRes.body.error, /does not match signed attestation channel/i);

  // Register honestly on dev channel -> succeeds.
  const okReg = await opFetch('/api/v1/releases', {
    method: 'POST',
    body: JSON.stringify({ signatureEnvelope: signedDev }),
  });
  assert.equal(okReg.status, 201);
  assert.equal(okReg.body.channel, 'dev');

  // Unsigned registry: re-registering existing digest with higher channel MUST NOT advance channel!
  const unsignedReg = new FleetRegistry(join(dir, 'unsigned.sqlite'));
  t.after(() => unsignedReg.close());
  unsignedReg.registerRelease({
    archiveDigest: d1,
    solution: 'eigos',
    solutionVersion: '1.0.0',
    channel: 'dev',
  });
  assert.throws(
    () => unsignedReg.registerRelease({
      archiveDigest: d1,
      solution: 'eigos',
      solutionVersion: '1.0.0',
      channel: 'release',
    }),
    /Cannot advance release channel/i,
  );
  assert.equal(unsignedReg.getRelease(d1).channel, 'dev');
  // Promote exclusively through promoteReleaseChannel
  unsignedReg.promoteReleaseChannel(d1, 'release', { reason: 'qa_soak_complete' });
  assert.equal(unsignedReg.getRelease(d1).channel, 'release');
  // Idempotent re-registration of dev metadata MUST NOT downgrade release back to dev
  const idempotent = unsignedReg.registerRelease({
    archiveDigest: d1,
    solution: 'eigos',
    solutionVersion: '1.0.0',
    channel: 'dev',
  });
  assert.equal(idempotent.channel, 'release');

  // 2. createChangeRequest clamping: installation requires 3 approvals + requireApproval=true
  await opFetch('/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'ent-p01',
      customer: 'acme',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '1.0.0',
      desiredArchiveDigest: d1,
      requireApproval: true,
      minApprovals: 3,
    }),
  });
  const crRes = await opFetch('/api/v1/change-requests', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'ent-p01',
      archiveDigest: d1,
      reason: 'Attempt to weaken CR',
      requestedBy: 'alice',
      minApprovals: 1,
      preventSelfApproval: false,
    }),
  });
  assert.equal(crRes.status, 201);
  assert.equal(crRes.body.minApprovals, 3, 'Caller must NEVER lower minApprovals below installation threshold');
  assert.equal(crRes.body.preventSelfApproval, true, 'Caller must NEVER weaken preventSelfApproval when requireApproval is enabled');
  // Self-approval MUST be rejected
  const selfApp = await opFetch(`/api/v1/change-requests/${crRes.body.id}/approve`, {
    method: 'POST',
    body: JSON.stringify({ approver: 'alice' }),
  });
  assert.equal(selfApp.status, 400);
  assert.match(selfApp.body.error, /Self-approval prohibited/i);

  // Higher minApprovals than installation default IS allowed
  const stricterCr = await opFetch('/api/v1/change-requests', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'ent-p01',
      archiveDigest: d1,
      reason: 'Stricter threshold',
      requestedBy: 'alice',
      minApprovals: 5,
    }),
  });
  assert.equal(stricterCr.body.minApprovals, 5);
});

// =============================================================================
// P0-3: Foundry Compatibility Gate Self-Check & Fail-Open
// =============================================================================
test('P0-3: Foundry compatibility gate never self-checks releaseMeta.foundryVersion and fails closed when installation lacks Foundry version', () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p03-')));
  const reg = new FleetRegistry(join(dir, 'fleet.sqlite'));
  try {
    const dSol = sha('p03-eigos-2.0.0');
    const dEng1 = sha('p03-foundry-1.0.0');
    const dEng2 = sha('p03-foundry-2.0.0');

    reg.registerRelease({
      archiveDigest: dEng1,
      solution: 'mdn-foundry',
      solutionVersion: '1.0.0',
      kind: 'engine',
      channel: 'release',
    });
    reg.registerRelease({
      archiveDigest: dEng2,
      solution: 'mdn-foundry',
      solutionVersion: '2.0.0',
      kind: 'engine',
      channel: 'release',
    });
    // Release claims foundryVersion: 2.0.0 AND requires compatibility.foundry >=2.0.0
    reg.registerRelease({
      archiveDigest: dSol,
      solution: 'eigos',
      solutionVersion: '2.0.0',
      kind: 'solution',
      channel: 'release',
      foundryVersion: '2.0.0',
      compatibility: { foundry: '>=2.0.0 <3.0.0' },
    });

    // 1. Installation with NO known Foundry version -> MUST FAIL CLOSED!
    reg.registerInstallation({
      installationId: 'inst-no-foundry',
      customer: 'acme',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '2.0.0',
      desiredArchiveDigest: dSol,
    });
    assert.throws(
      () => reg.checkGate('inst-no-foundry', { archiveDigest: dSol }),
      /lacks installed mdn-foundry version required by compatibility\.foundry/i,
    );
    const noFoundryCompat = evaluateCompatibility(reg.statusOne('inst-no-foundry'), reg.getRelease(dSol));
    assert.match(noFoundryCompat, /lacks installed mdn-foundry version/i);

    // 2. Installation running old Foundry 1.0.0 -> MUST FAIL even though releaseMeta.foundryVersion === 2.0.0!
    reg.registerInstallation({
      installationId: 'inst-old-foundry',
      customer: 'acme',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '2.0.0',
      desiredArchiveDigest: dSol,
      components: { 'mdn-foundry': { version: '1.0.0', archiveDigest: dEng1, kind: 'engine' } },
    });
    assert.throws(
      () => reg.checkGate('inst-old-foundry', { archiveDigest: dSol }),
      /Installed foundryVersion 1\.0\.0 does not satisfy compatibility\.foundry >=2\.0\.0 <3\.0\.0/i,
    );

    // 3. checkPlanGate MUST fail closed if plan does not upgrade Foundry and installation lacks compatible Foundry
    assert.throws(
      () => reg.checkPlanGate('inst-old-foundry', {
        planDigest: sha('plan-bad'),
        steps: [{ order: 1, product: 'eigos', kind: 'solution', toVersion: '2.0.0', archiveDigest: dSol }],
      }),
      /foundryVersion 1\.0\.0 does not satisfy compatibility\.foundry/i,
    );
    assert.throws(
      () => reg.checkPlanGate('inst-no-foundry', {
        planDigest: sha('plan-missing'),
        steps: [{ order: 1, product: 'eigos', kind: 'solution', toVersion: '2.0.0', archiveDigest: dSol }],
      }),
      /lacks installed or planned mdn-foundry version/i,
    );

    // 4. checkPlanGate SUCCEEDS when an earlier plan step upgrades mdn-foundry to 2.0.0!
    const okPlan = reg.checkPlanGate('inst-old-foundry', {
      planDigest: sha('plan-good'),
      steps: [
        { order: 1, product: 'mdn-foundry', kind: 'engine', toVersion: '2.0.0', archiveDigest: dEng2 },
        { order: 2, product: 'eigos', kind: 'solution', toVersion: '2.0.0', archiveDigest: dSol },
      ],
    });
    assert.equal(okPlan.allowed, true);
  } finally {
    reg.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// =============================================================================
// P0-2: Recall Propagation (Rollback & Quarantine), Revoked Key, Cache SHA-256,
//       Irreversible Rollback Refusal, Post-Rollback Probe Truth & Circuit Breaker
// =============================================================================
test('P0-2a: Active recall & revoked key propagate BEFORE in_sync noop -> rollback when safe fallback exists, quarantine when none (BOTH spoke.mjs & spoke-rs)', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p02-recall-')));
  let hub;
  let probeSrv;
  t.after(async () => {
    if (hub) await hub.close();
    await closeServer(probeSrv);
    rmSync(dir, { recursive: true, force: true });
  });

  const pubA = makeEd25519();
  const pubB = makeEd25519();
  const dSafe = sha('eigos-safe-1.0.0');
  const dBad = sha('eigos-bad-2.0.0');
  const dRevoked = sha('eigos-revoked-3.0.0');
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });
  writeFileSync(join(artifactDir, `${dSafe}.tar.gz`), 'eigos-safe-1.0.0');
  writeFileSync(join(artifactDir, `${dBad}.tar.gz`), 'eigos-bad-2.0.0');
  writeFileSync(join(artifactDir, `${dRevoked}.tar.gz`), 'eigos-revoked-3.0.0');

  const adminToken = 'p02-admin-token-0123456789abcdef';
  hub = createApolloHubServer({
    dbPath: join(dir, 'fleet.sqlite'),
    artifactDir,
    operatorToken: adminToken,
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

  await opFetch('/api/v1/publisher-keys', { method: 'POST', body: JSON.stringify({ keyId: 'key-a', publicKeyPem: pubA.pub }) });
  await opFetch('/api/v1/publisher-keys', { method: 'POST', body: JSON.stringify({ keyId: 'key-b', publicKeyPem: pubB.pub }) });

  const sigSafe = signReleaseAttestation({ solution: 'eigos', solutionVersion: '1.0.0', kind: 'solution', archiveDigest: dSafe, channel: 'release', migration: { mode: 'online', reversible: true } }, pubA.priv, 'key-a');
  const sigBad = signReleaseAttestation({ solution: 'eigos', solutionVersion: '2.0.0', kind: 'solution', archiveDigest: dBad, channel: 'release', migration: { mode: 'online', reversible: true } }, pubA.priv, 'key-a');
  const sigRevoked = signReleaseAttestation({ solution: 'eigos', solutionVersion: '3.0.0', kind: 'solution', archiveDigest: dRevoked, channel: 'release', migration: { mode: 'online', reversible: true } }, pubB.priv, 'key-b');

  assert.equal((await opFetch('/api/v1/releases', { method: 'POST', body: JSON.stringify({ signatureEnvelope: sigSafe }) })).status, 201);
  assert.equal((await opFetch('/api/v1/releases', { method: 'POST', body: JSON.stringify({ signatureEnvelope: sigBad }) })).status, 201);
  assert.equal((await opFetch('/api/v1/releases', { method: 'POST', body: JSON.stringify({ signatureEnvelope: sigRevoked }) })).status, 201);

  const stateDir = join(dir, 'state');
  mkdirSync(stateDir, { recursive: true });
  const adapter = join(dir, 'adapter.cjs');
  writeFileSync(adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const [op, target, digest] = process.argv.slice(2);
fs.writeFileSync(path.join(${JSON.stringify(stateDir)}, target), digest);
fs.appendFileSync(path.join(${JSON.stringify(stateDir)}, target + '.log'), [op, digest, process.env.MDN_ROLLBACK || 'false'].join('|') + '\\n');
console.log(JSON.stringify({ target, digest, installation: { instance: target, release: 'rel-' + digest.slice(0, 6) } }));
`, { mode: 0o755 });

  probeSrv = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  const probePort = await listenServer(probeSrv);
  const probes = { http: [{ name: 'gw', url: `http://127.0.0.1:${probePort}/health`, timeoutMs: 2000 }] };

  const keyring = { 'key-a': pubA.pub, 'key-b': pubB.pub };

  // Recall dBad while BOTH spokes are `in_sync` on dBad -> Hub MUST NOT return noop; MUST issue `rollback` to dSafe!
  await opFetch('/api/v1/recalls', { method: 'POST', body: JSON.stringify({ archiveDigest: dBad, reason: 'critical_cve' }) });

  for (const [id, isRust] of [['recall-rb-js', false], ['recall-rb-rs', true]]) {
    const sk = makeEd25519();
    await opFetch('/api/v1/installations', {
      method: 'POST',
      body: JSON.stringify({
        installationId: id,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '2.0.0',
        desiredArchiveDigest: dBad,
        publicKeyPem: sk.pub,
      }),
    });
    const receiptFile = join(dir, `${id}-receipt.json`);
    writeFileSync(receiptFile, JSON.stringify({ solution: 'eigos', solutionVersion: '2.0.0', digest: dBad }));
    const res = await runSpoke({
      isRust,
      dir,
      hubUrl,
      installationId: id,
      adapter,
      receiptFile,
      spokeKey: sk,
      publisherPub: keyring,
      requirePublisherSignature: true,
      healthProbes: probes,
    });
    assert.equal(res.action, 'rolled_back', `${id} must execute Hub-issued rollback directive`);
    assert.equal(res.directive.action, 'rollback');
    assert.equal(res.directive.archiveDigest, dSafe);
    assert.equal(readFileSync(join(stateDir, id), 'utf8').trim(), dSafe);
    assert.match(readFileSync(join(stateDir, `${id}.log`), 'utf8'), new RegExp(`apply\\|${dSafe}\\|true`));
  }

  // Revoke key-b while spoke is `in_sync` on dRevoked -> Hub MUST issue rollback to dSafe (signed by key-a)!
  await opFetch('/api/v1/publisher-keys/key-b/revoke', { method: 'POST', body: JSON.stringify({ reason: 'key_leaked' }) });
  for (const [id, isRust] of [['revoked-js', false], ['revoked-rs', true]]) {
    const sk = makeEd25519();
    await opFetch('/api/v1/installations', {
      method: 'POST',
      body: JSON.stringify({
        installationId: id,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '3.0.0',
        desiredArchiveDigest: dRevoked,
        publicKeyPem: sk.pub,
      }),
    });
    const receiptFile = join(dir, `${id}-receipt.json`);
    writeFileSync(receiptFile, JSON.stringify({ solution: 'eigos', solutionVersion: '3.0.0', digest: dRevoked }));
    const res = await runSpoke({
      isRust,
      dir,
      hubUrl,
      installationId: id,
      adapter,
      receiptFile,
      spokeKey: sk,
      publisherPub: { 'key-a': pubA.pub },
      requirePublisherSignature: true,
      healthProbes: probes,
    });
    assert.equal(res.action, 'rolled_back');
    assert.equal(res.directive.action, 'rollback');
    assert.match(res.directive.reason, /running_release_revoked_key/);
    assert.equal(res.directive.archiveDigest, dSafe);
  }

  // Now ALSO recall dSafe so NO safe fallback exists -> Hub MUST issue `recalled` quarantine & pause!
  await opFetch('/api/v1/recalls', { method: 'POST', body: JSON.stringify({ archiveDigest: dSafe, reason: 'no_safe_fallback' }) });
  for (const [id, isRust] of [['quar-js', false], ['quar-rs', true]]) {
    const sk = makeEd25519();
    await opFetch('/api/v1/installations', {
      method: 'POST',
      body: JSON.stringify({
        installationId: id,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '1.0.0',
        desiredArchiveDigest: dSafe,
        publicKeyPem: sk.pub,
      }),
    });
    const receiptFile = join(dir, `${id}-receipt.json`);
    writeFileSync(receiptFile, JSON.stringify({ solution: 'eigos', solutionVersion: '1.0.0', digest: dSafe }));
    const res = await runSpoke({
      isRust,
      dir,
      hubUrl,
      installationId: id,
      adapter,
      receiptFile,
      spokeKey: sk,
      publisherPub: keyring,
      requirePublisherSignature: true,
      healthProbes: probes,
    });
    assert.equal(res.action, 'recalled', `${id} must handle recalled quarantine directive explicitly`);
    assert.equal(res.quarantined, true);
    assert.equal(res.directive.quarantine, true);
    const hubSt = hub.registry.statusOne(id);
    assert.equal(hubSt.paused, true);
    assert.match(hubSt.blockedReason, /^recalled_quarantined:/);
    assert.equal(hubSt.healthStatus, 'unhealthy');
  }
});

test('P0-2b: Corrupted cached rollback archive refused, reversible:false refused, post-rollback probe failure reported, and 15s rollback loop broken (BOTH spoke.mjs & spoke-rs)', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p02-truth-')));
  let hub;
  let probeSrv;
  t.after(async () => {
    if (hub) await hub.close();
    await closeServer(probeSrv);
    rmSync(dir, { recursive: true, force: true });
  });

  const pub = makeEd25519();
  const d1 = sha('truth-v1');
  const d2Rev = sha('truth-v2-rev');
  const d2Irrev = sha('truth-v2-irrev');
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });
  writeFileSync(join(artifactDir, `${d1}.tar.gz`), 'truth-v1');
  writeFileSync(join(artifactDir, `${d2Rev}.tar.gz`), 'truth-v2-rev');
  writeFileSync(join(artifactDir, `${d2Irrev}.tar.gz`), 'truth-v2-irrev');

  const adminToken = 'p02b-admin-token-0123456789abcdef';
  hub = createApolloHubServer({
    dbPath: join(dir, 'fleet.sqlite'),
    artifactDir,
    operatorToken: adminToken,
    publisherPublicKeys: pub.pub,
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

  for (const meta of [
    { solution: 'eigos', solutionVersion: '1.0.0', kind: 'solution', archiveDigest: d1, channel: 'release', migration: { mode: 'online', reversible: true } },
    { solution: 'eigos', solutionVersion: '2.0.0', kind: 'solution', archiveDigest: d2Rev, channel: 'release', migration: { mode: 'online', reversible: true } },
    { solution: 'eigos', solutionVersion: '2.1.0', kind: 'solution', archiveDigest: d2Irrev, channel: 'release', migration: { mode: 'maintenance', reversible: false } },
  ]) {
    assert.equal((await opFetch('/api/v1/releases', {
      method: 'POST',
      body: JSON.stringify({ signatureEnvelope: signReleaseAttestation(meta, pub.priv, 'ci') }),
    })).status, 201);
  }

  const stateDir = join(dir, 'state');
  mkdirSync(stateDir, { recursive: true });
  const adapter = join(dir, 'adapter.cjs');
  writeFileSync(adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const [op, target, digest] = process.argv.slice(2);
fs.writeFileSync(path.join(${JSON.stringify(stateDir)}, target), digest);
fs.appendFileSync(path.join(${JSON.stringify(stateDir)}, target + '.log'), [op, digest, process.env.MDN_ROLLBACK || 'false'].join('|') + '\\n');
console.log(JSON.stringify({ target, digest, installation: { instance: target, release: 'rel-' + digest.slice(0, 6) } }));
`, { mode: 0o755 });

  // Probe server keyed by installationId:
  // - 'probe-fail-*': healthy on initial d1, unhealthy on d2Rev AND STILL UNHEALTHY after rolling back to d1!
  // - everything else: healthy on d1, unhealthy on d2Rev/d2Irrev
  const probeCalls = new Map();
  probeSrv = createServer((req, res) => {
    const id = req.url.slice(1);
    const n = (probeCalls.get(id) ?? 0) + 1;
    probeCalls.set(id, n);
    const cur = readFileSync(join(stateDir, id), 'utf8').trim();
    if (id.startsWith('probe-fail-') && n >= 2) {
      res.writeHead(503, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'post_rollback_still_broken' }));
      return;
    }
    if (cur === d1) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    res.writeHead(503, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'v2_broken' }));
  });
  const probePort = await listenServer(probeSrv);

  // 1. Corrupted cached rollback archive SHA-256 -> refused BEFORE rollback adapter runs!
  for (const [id, isRust] of [['corrupt-js', false], ['corrupt-rs', true]]) {
    const sk = makeEd25519();
    await opFetch('/api/v1/installations', {
      method: 'POST',
      body: JSON.stringify({
        installationId: id,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '2.0.0',
        desiredArchiveDigest: d2Rev,
        publicKeyPem: sk.pub,
      }),
    });
    const cacheDir = join(dir, `cache-${id}`);
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(join(cacheDir, `${d1}.tar.gz`), 'TAMPERED-CORRUPTED-BYTES');
    writeFileSync(join(stateDir, id), d1);
    const receiptFile = join(dir, `${id}-receipt.json`);
    writeFileSync(receiptFile, JSON.stringify({ solution: 'eigos', solutionVersion: '1.0.0', digest: d1 }));

    await assert.rejects(() => runSpoke({
      isRust,
      dir,
      hubUrl,
      installationId: id,
      adapter,
      receiptFile,
      cacheDir,
      spokeKey: sk,
      publisherPub: pub.pub,
      requirePublisherSignature: true,
      rollbackOnFailure: true,
      healthProbes: { http: [{ name: 'gw', url: `http://127.0.0.1:${probePort}/${id}`, timeoutMs: 2000 }] },
    }));
    const lines = readFileSync(join(stateDir, `${id}.log`), 'utf8').trim().split('\n');
    assert.equal(lines.length, 1, `${id}: rollback adapter MUST NOT be invoked with corrupted archive`);
    const rec = JSON.parse(readFileSync(receiptFile, 'utf8'));
    assert.equal(rec.health.checks.rollback.steps[0].status, 'corrupted_prior_archive');
    assert.equal(rec.health.checks.rollback.steps[0].reason, 'cached_archive_sha256_mismatch');
  }

  // 2. Irreversible step (`reversible: false`) -> automatic binary rollback refused!
  for (const [id, isRust] of [['irrev-js', false], ['irrev-rs', true]]) {
    const sk = makeEd25519();
    await opFetch('/api/v1/installations', {
      method: 'POST',
      body: JSON.stringify({
        installationId: id,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '2.1.0',
        desiredArchiveDigest: d2Irrev,
        publicKeyPem: sk.pub,
      }),
    });
    const cacheDir = join(dir, `cache-${id}`);
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(join(cacheDir, `${d1}.tar.gz`), 'truth-v1');
    writeFileSync(join(stateDir, id), d1);
    const receiptFile = join(dir, `${id}-receipt.json`);
    writeFileSync(receiptFile, JSON.stringify({ solution: 'eigos', solutionVersion: '1.0.0', digest: d1 }));

    await assert.rejects(() => runSpoke({
      isRust,
      dir,
      hubUrl,
      installationId: id,
      adapter,
      receiptFile,
      cacheDir,
      spokeKey: sk,
      publisherPub: pub.pub,
      requirePublisherSignature: true,
      rollbackOnFailure: true,
      healthProbes: { http: [{ name: 'gw', url: `http://127.0.0.1:${probePort}/${id}`, timeoutMs: 2000 }] },
    }));
    const lines = readFileSync(join(stateDir, `${id}.log`), 'utf8').trim().split('\n');
    assert.equal(lines.length, 1, `${id}: irreversible step MUST NOT run rollback adapter`);
    const st = hub.registry.statusOne(id);
    assert.equal(st.healthStatus, 'unhealthy');
    assert.match(st.blockedReason, /irreversible_migration_blocked.*manual\/forward remediation/i);
  }

  // 3. Post-rollback probes fail -> MUST report healthStatus='unhealthy' & blockedReason='rollback_probe_failed' (never fabricate lastVerifiedAt)!
  for (const [id, isRust] of [['probe-fail-js', false], ['probe-fail-rs', true]]) {
    const sk = makeEd25519();
    await opFetch('/api/v1/installations', {
      method: 'POST',
      body: JSON.stringify({
        installationId: id,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '2.0.0',
        desiredArchiveDigest: d2Rev,
        publicKeyPem: sk.pub,
      }),
    });
    const cacheDir = join(dir, `cache-${id}`);
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(join(cacheDir, `${d1}.tar.gz`), 'truth-v1');
    writeFileSync(join(stateDir, id), d1);
    const receiptFile = join(dir, `${id}-receipt.json`);
    writeFileSync(receiptFile, JSON.stringify({ solution: 'eigos', solutionVersion: '1.0.0', digest: d1 }));

    const res = await runSpoke({
      isRust,
      dir,
      hubUrl,
      installationId: id,
      adapter,
      receiptFile,
      cacheDir,
      spokeKey: sk,
      publisherPub: pub.pub,
      requirePublisherSignature: true,
      rollbackOnFailure: true,
      healthProbes: { http: [{ name: 'gw', url: `http://127.0.0.1:${probePort}/${id}`, timeoutMs: 2000 }] },
    });
    assert.equal(res.action, 'rollback_failed');
    assert.equal(res.postReport.health.status, 'unhealthy');
    assert.match(res.postReport.blockedReason, /^rollback_probe_failed:/);
    assert.notEqual(res.postReport.health.lastVerifiedAt, res.postReport.reportedAt, 'Must NEVER fabricate failVerifiedAt on probe failure');
  }

  // 4. Break 15s infinite upgrade->fail->rollback loop even with autoPauseOnUnhealthy=false!
  for (const [id, isRust] of [['loop-js', false], ['loop-rs', true]]) {
    const sk = makeEd25519();
    await opFetch('/api/v1/installations', {
      method: 'POST',
      body: JSON.stringify({
        installationId: id,
        customer: 'acme',
        stage: 'production',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '2.0.0',
        desiredArchiveDigest: d2Rev,
        autoPauseOnUnhealthy: false,
        publicKeyPem: sk.pub,
      }),
    });
    const cacheDir = join(dir, `cache-${id}`);
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(join(cacheDir, `${d1}.tar.gz`), 'truth-v1');
    writeFileSync(join(stateDir, id), d1);
    const receiptFile = join(dir, `${id}-receipt.json`);
    writeFileSync(receiptFile, JSON.stringify({ solution: 'eigos', solutionVersion: '1.0.0', digest: d1 }));

    // Tick 1: tries d2Rev -> probe fails -> rolls back to d1 -> post-rollback probe passes
    const tick1 = await runSpoke({
      isRust,
      dir,
      hubUrl,
      installationId: id,
      adapter,
      receiptFile,
      cacheDir,
      spokeKey: sk,
      publisherPub: pub.pub,
      requirePublisherSignature: true,
      rollbackOnFailure: true,
      healthProbes: { http: [{ name: 'gw', url: `http://127.0.0.1:${probePort}/${id}`, timeoutMs: 2000 }] },
    });
    assert.equal(tick1.action, 'rolled_back');
    assert.equal(readLocalState({ receiptFile, solution: 'eigos' }).failedTargetDigest, d2Rev);

    // Hub auto-paused & recorded failedTargetDigest even though autoPauseOnUnhealthy was false!
    const st1 = hub.registry.statusOne(id);
    assert.equal(st1.paused, true);
    assert.equal(st1.failedTargetDigest, d2Rev);

    // Tick 2: MUST NOT re-apply d2Rev!
    const tick2 = await runSpoke({
      isRust,
      dir,
      hubUrl,
      installationId: id,
      adapter,
      receiptFile,
      cacheDir,
      spokeKey: sk,
      publisherPub: pub.pub,
      requirePublisherSignature: true,
      rollbackOnFailure: true,
      healthProbes: { http: [{ name: 'gw', url: `http://127.0.0.1:${probePort}/${id}`, timeoutMs: 2000 }] },
    });
    assert.equal(tick2.action, 'blocked');
    // Adapter log must STILL have only the 2 invocations from Tick 1 (apply d2Rev + rollback d1)
    const lines = readFileSync(join(stateDir, `${id}.log`), 'utf8').trim().split('\n');
    assert.equal(lines.length, 2, `${id}: circuit breaker must stop 15s infinite retry loop`);
  }
});

// =============================================================================
// P1-1 / P1-2: WAL Mode, Audit Decoupling, Retention Pruning, Soak > 12.5m, Quiet Daemon
// =============================================================================
test('P1-1 / P1-2: SQLite WAL, steady-state heartbeat audit decoupling, report retention pruning, >12.5m soak tracking, and quiet daemon noop stdout', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p11-')));
  let hub;
  t.after(async () => {
    if (hub) await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  let fakeNowMs = Date.parse('2026-12-08T00:00:00.000Z');
  const nowFn = () => new Date(fakeNowMs);
  const dbPath = join(dir, 'fleet.sqlite');
  const d1 = sha('soak-v1');

  const reg = new FleetRegistry(dbPath, {
    nowFn,
    heartbeatAuditCheckpointMs: 3_600_000, // 1h checkpoint
    maxReportsPerInstallation: 10,
  });
  t.after(() => reg.close());

  // 1. Verify WAL journal mode is enabled
  const jMode = reg.db.prepare('PRAGMA journal_mode').get().journal_mode;
  assert.equal(String(jMode).toLowerCase(), 'wal');

  reg.registerRelease({ archiveDigest: d1, solution: 'eigos', solutionVersion: '1.0.0', channel: 'dev' });
  reg.setChannelRule({ solution: 'eigos', fromChannel: 'dev', toChannel: 'rc', minHealthyInstallations: 1, soakSeconds: 1800 });
  const sk = makeEd25519();
  reg.registerInstallation({
    installationId: 'soak-dev-1',
    customer: 'acme',
    stage: 'dev',
    channel: 'dev',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: d1,
    publicKeyPem: sk.pub,
  });

  // Send 80 steady-state healthy in_sync heartbeats every 15s (= 20 minutes total, > 50 reports & > 12.5m!)
  const t0 = fakeNowMs;
  let auditedCount = 0;
  for (let i = 0; i < 80; i++) {
    fakeNowMs = t0 + i * 15_000;
    const rep = buildFleetReport({
      installationId: 'soak-dev-1',
      customer: 'acme',
      stage: 'dev',
      solution: 'eigos',
      solutionVersion: '1.0.0',
      archiveDigest: d1,
      healthStatus: 'healthy',
      reportedAt: new Date(fakeNowMs).toISOString(),
      lastVerifiedAt: new Date(fakeNowMs).toISOString(),
      privateKeyPem: sk.priv,
    });
    const out = reg.ingestReport(rep, { requireSignature: true, nowMs: fakeNowMs });
    if (out.auditRecorded) auditedCount += 1;
  }

  // Only the VERY FIRST report (transition to in_sync) should have appended a fleet_events row!
  assert.equal(auditedCount, 1, `Expected 1 audited report across 80 steady-state heartbeats, got ${auditedCount}`);
  assert.equal(reg.verifyAuditChain().valid, true);

  // Retention pruning kept fleet_reports capped at 10 rows!
  const reportRows = reg.db.prepare("SELECT COUNT(*) AS c FROM fleet_reports WHERE installation_id='soak-dev-1'").get().c;
  assert.equal(reportRows, 10, 'fleet_reports must be pruned to configured maxReportsPerInstallation');

  // Even with only 10 rows retained (and > 50 total heartbeats), continuous_healthy_since_ms is STILL t0!
  assert.equal(reg.getContinuousHealthySinceMs('soak-dev-1', d1), t0);

  // Advance to +35 min (2100s >= 1800s soak rule) -> reconciler auto-promotes dev -> rc!
  fakeNowMs = t0 + 35 * 60_000;
  const rep35 = buildFleetReport({
    installationId: 'soak-dev-1',
    customer: 'acme',
    stage: 'dev',
    solution: 'eigos',
    solutionVersion: '1.0.0',
    archiveDigest: d1,
    healthStatus: 'healthy',
    reportedAt: new Date(fakeNowMs).toISOString(),
    lastVerifiedAt: new Date(fakeNowMs).toISOString(),
    privateKeyPem: sk.priv,
  });
  reg.ingestReport(rep35, { requireSignature: true, nowMs: fakeNowMs });
  const reconciler = new ApolloReconciler({ registry: reg, hubId: 'hub-soak', nowFn });
  const tick = await reconciler.reconcileTick({ now: nowFn() });
  assert.equal(tick.autoPromotedReleases.length, 1);
  assert.equal(tick.autoPromotedReleases[0].toChannel, 'rc');

  // An unhealthy report resets continuous_healthy_since_ms AND emits an audit event!
  fakeNowMs += 15_000;
  const badRep = buildFleetReport({
    installationId: 'soak-dev-1',
    customer: 'acme',
    stage: 'dev',
    solution: 'eigos',
    solutionVersion: '1.0.0',
    archiveDigest: d1,
    healthStatus: 'unhealthy',
    blockedReason: 'oom',
    reportedAt: new Date(fakeNowMs).toISOString(),
    lastVerifiedAt: null,
    privateKeyPem: sk.priv,
  });
  const badOut = reg.ingestReport(badRep, { requireSignature: true, nowMs: fakeNowMs });
  assert.equal(badOut.auditRecorded, true);
  assert.equal(reg.getContinuousHealthySinceMs('soak-dev-1', d1), null);

  // Quiet daemon stdout check in Node spoke.mjs (non-verbose suppresses full JSON & repeated noop ticks)
  const logged = [];
  const origLog = console.log;
  console.log = (...args) => logged.push(args.join(' '));
  let ticks = 0;
  try {
    const daemon = startSpokeDaemon(
      { intervalMs: 30, verbose: false },
      {
        reconcileFn: async () => {
          ticks += 1;
          return { action: 'noop', reason: 'in_sync', report: { huge: 'payload', signature: { value: 'abc' } } };
        },
      },
    );
    await new Promise(r => setTimeout(r, 140));
    await daemon.drain(1000);
  } finally {
    console.log = origLog;
  }
  assert.ok(ticks >= 3, `Expected >=3 ticks, got ${ticks}`);
  assert.equal(logged.length, 1, 'Non-verbose daemon must only emit one compact transition line for repeated noop ticks');
  assert.equal(logged[0], JSON.stringify({ action: 'noop', reason: 'in_sync' }));
  assert.ok(!logged[0].includes('signature'), 'Non-verbose noop must not dump full JSON report');
});

// =============================================================================
// P1-3 / P1-5: Clock Skew, 307 Redirect Header Stripping, Error Classification,
//              Graceful SIGTERM Drain, Pull Error Reporting, /readyz & /livez,
//              Dockerfile.spoke & Migration Script
// =============================================================================
test('P1-3 / P1-5: Clock skew ±5m, 307 redirect strips x-apollo-* headers, DB 503/500 classification, /readyz & /livez, pull error reporting, and graceful SIGTERM drain', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p13-')));
  let hub;
  let cdnSrv;
  let redirectHubSrv;
  t.after(async () => {
    if (hub) await hub.close();
    await closeServer(cdnSrv);
    await closeServer(redirectHubSrv);
    rmSync(dir, { recursive: true, force: true });
  });

  // 1. Clock skew rejection (±5 min) + /livez + /readyz + DB error classification
  const adminToken = 'p13-admin-token-0123456789abcdef';
  const dbPath = join(dir, 'fleet.sqlite');
  hub = createApolloHubServer({
    dbPath,
    artifactDir: join(dir, 'artifacts'),
    operatorToken: adminToken,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;

  assert.equal((await fetch(`${hubUrl}/livez`)).status, 200);
  assert.equal((await fetch(`${hubUrl}/readyz`)).status, 200);

  const sk = makeEd25519();
  const d1 = sha('p13-rel-1');
  hub.registry.registerRelease({ archiveDigest: d1, solution: 'eigos', solutionVersion: '1.0.0', channel: 'release' });
  hub.registry.registerInstallation({
    installationId: 'skew-1',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: d1,
    publicKeyPem: sk.pub,
  });

  const futureRep = buildFleetReport({
    installationId: 'skew-1',
    customer: 'acme',
    stage: 'production',
    solution: 'eigos',
    solutionVersion: '1.0.0',
    archiveDigest: d1,
    healthStatus: 'healthy',
    reportedAt: new Date(Date.now() + 10 * 60_000).toISOString(),
    privateKeyPem: sk.priv,
  });
  const futureRes = await fetch(`${hubUrl}/spoke/v1/heartbeat`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(futureRep),
  });
  assert.equal(futureRes.status, 400);
  assert.match((await futureRes.json()).error, /clock skew/i);

  const pastRep = buildFleetReport({
    installationId: 'skew-1',
    customer: 'acme',
    stage: 'production',
    solution: 'eigos',
    solutionVersion: '1.0.0',
    archiveDigest: d1,
    healthStatus: 'healthy',
    reportedAt: new Date(Date.now() - 10 * 60_000).toISOString(),
    privateKeyPem: sk.priv,
  });
  const pastRes = await fetch(`${hubUrl}/spoke/v1/heartbeat`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(pastRep),
  });
  assert.equal(pastRes.status, 400);

  // Error classifier tests (503 for transient DB/conn, 500 for internal SQL, never leaking raw DB strings as 400)
  const pgConnErr = Object.assign(new Error('FATAL: terminating connection due to administrator command'), { code: '57P01' });
  const c503 = classifyHubError(pgConnErr);
  assert.equal(c503.statusCode, 503);
  assert.ok(!c503.message.includes('FATAL'));

  const sqliteBusy = Object.assign(new Error('database is locked'), { code: 'ERR_SQLITE_ERROR', errcode: 5 });
  assert.equal(classifyHubError(sqliteBusy).statusCode, 503);

  const pgSyntax = Object.assign(new Error('relation "apollo.secret_table" does not exist'), { code: '42P01' });
  const c500 = classifyHubError(pgSyntax);
  assert.equal(c500.statusCode, 500);
  assert.ok(!c500.message.includes('secret_table'));

  assert.equal(classifyHubError(new Error('Invalid installationId')).statusCode, 400);

  // 2. 307 redirect strips x-apollo-* headers on external CDN target in BOTH spoke.mjs and spoke-rs!
  const cdnBytes = Buffer.from('redirected-archive-payload');
  const dCdn = sha(cdnBytes);
  const cdnReceivedHeaders = [];
  cdnSrv = createServer((req, res) => {
    cdnReceivedHeaders.push({ ...req.headers });
    res.writeHead(200, { 'content-type': 'application/gzip' });
    res.end(cdnBytes);
  });
  const cdnPort = await listenServer(cdnSrv);

  const hubReceivedPullErrors = [];
  let serveCorrupt = false;
  redirectHubSrv = createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      if (req.method === 'POST' && req.url === '/spoke/v1/heartbeat') {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (body.blockedReason) hubReceivedPullErrors.push(body);
        const alreadyApplied = body.actual?.archiveDigest === dCdn;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          ok: true,
          directive: alreadyApplied || body.blockedReason
            ? { action: 'noop', reason: 'done' }
            : {
              action: 'apply',
              reason: 'rollout_permitted',
              kind: 'solution',
              product: 'eigos',
              productVersion: '1.0.0',
              solution: 'eigos',
              solutionVersion: '1.0.0',
              archiveDigest: dCdn,
              artifactPath: `/spoke/v1/artifacts/${dCdn}`,
              migrationMode: 'online',
            },
        }));
        return;
      }
      if (req.method === 'GET' && req.url === `/spoke/v1/artifacts/${dCdn}`) {
        // Verify Hub received x-apollo-* headers on initial hop
        assert.ok(req.headers['x-apollo-signature'], 'Initial Hub artifact request must carry x-apollo-signature');
        if (serveCorrupt) {
          res.writeHead(200, { 'content-type': 'application/gzip' });
          res.end('BAD-SHA256-BYTES');
          return;
        }
        res.writeHead(307, { location: `http://127.0.0.1:${cdnPort}/cdn/${dCdn}.tar.gz` });
        res.end();
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });
  });
  const redirectHubPort = await listenServer(redirectHubSrv);
  const redirectHubUrl = `http://127.0.0.1:${redirectHubPort}`;

  const okAdapter = join(dir, 'ok-adapter.cjs');
  writeFileSync(okAdapter, `#!/usr/bin/env node
const [op, target, digest] = process.argv.slice(2);
console.log(JSON.stringify({ target, digest, installation: { instance: target } }));
`, { mode: 0o755 });

  for (const [id, isRust] of [['redir-js', false], ['redir-rs', true]]) {
    const rKey = makeEd25519();
    const receiptFile = join(dir, `${id}-receipt.json`);
    writeFileSync(receiptFile, JSON.stringify({ solution: 'eigos', solutionVersion: '0.1.0', digest: d1 }));
    const res = await runSpoke({
      isRust,
      dir,
      hubUrl: redirectHubUrl,
      installationId: id,
      adapter: okAdapter,
      receiptFile,
      spokeKey: rKey,
    });
    assert.equal(res.action, 'applied');
  }
  assert.equal(cdnReceivedHeaders.length, 2);
  for (const hdrs of cdnReceivedHeaders) {
    assert.equal(hdrs['x-apollo-installation'], undefined, '307 redirect MUST strip x-apollo-installation');
    assert.equal(hdrs['x-apollo-timestamp'], undefined, '307 redirect MUST strip x-apollo-timestamp');
    assert.equal(hdrs['x-apollo-signature'], undefined, '307 redirect MUST strip x-apollo-signature');
  }

  // 3. Pull SHA-256 failure MUST be reported back to Hub via signed blockedReason heartbeat in BOTH spokes!
  serveCorrupt = true;
  for (const [id, isRust] of [['pullerr-js', false], ['pullerr-rs', true]]) {
    const rKey = makeEd25519();
    const receiptFile = join(dir, `${id}-receipt.json`);
    writeFileSync(receiptFile, JSON.stringify({ solution: 'eigos', solutionVersion: '0.1.0', digest: d1 }));
    await assert.rejects(() => runSpoke({
      isRust,
      dir,
      hubUrl: redirectHubUrl,
      installationId: id,
      adapter: okAdapter,
      receiptFile,
      spokeKey: rKey,
    }));
  }
  assert.ok(hubReceivedPullErrors.some(r => r.installationId === 'pullerr-js' && /artifact_pull_failed:.*SHA-256 mismatch/i.test(r.blockedReason)));
  assert.ok(hubReceivedPullErrors.some(r => r.installationId === 'pullerr-rs' && /artifact_pull_failed:.*SHA-256 mismatch/i.test(r.blockedReason)));

  // 4. Graceful SIGTERM drain: active slow rollout finishes cleanly on SIGTERM in BOTH Node & Rust daemons!
  serveCorrupt = false;
  const slowMarker = join(dir, 'slow-done');
  const slowAdapter = join(dir, 'slow-adapter.cjs');
  writeFileSync(slowAdapter, `#!/usr/bin/env node
const fs = require('node:fs');
const [op, target, digest] = process.argv.slice(2);
fs.writeFileSync(${JSON.stringify(slowMarker)} + '-' + target + '.started', '1');
setTimeout(() => {
  fs.writeFileSync(${JSON.stringify(slowMarker)} + '-' + target + '.done', digest);
  console.log(JSON.stringify({ target, digest, installation: { instance: target } }));
}, 350);
`, { mode: 0o755 });

  for (const [id, isRust] of [['drain-js', false], ['drain-rs', true]]) {
    const rKey = makeEd25519();
    const keyFile = join(dir, `${id}.pem`);
    writeFileSync(keyFile, rKey.priv, { mode: 0o600 });
    const receiptFile = join(dir, `${id}-receipt.json`);
    writeFileSync(receiptFile, JSON.stringify({ solution: 'eigos', solutionVersion: '0.1.0', digest: d1 }));
    const cfgFile = join(dir, `${id}-cfg.json`);
    writeFileSync(cfgFile, JSON.stringify({
      hubUrl: redirectHubUrl,
      installationId: id,
      customer: 'acme',
      stage: 'production',
      target: id,
      solution: 'eigos',
      adapter: slowAdapter,
      receiptFile,
      privateKeyFile: keyFile,
      intervalMs: 5000,
      shutdownGraceMs: 5000,
      daemon: true,
    }));
    const child = isRust
      ? spawn(rustSpokeBin, ['--config', cfgFile, '--daemon'], { stdio: ['ignore', 'pipe', 'pipe'] })
      : spawn(process.execPath, [join(repoRoot, 'spoke.mjs'), `--config=${cfgFile}`, '--daemon'], { stdio: ['ignore', 'pipe', 'pipe'] });
    // Wait until slow adapter actually starts, then send SIGTERM!
    const startedPath = `${slowMarker}-${id}.started`;
    const deadline = Date.now() + 5000;
    while (!existsSync(startedPath) && Date.now() < deadline) {
      await new Promise(r => setTimeout(r, 25));
    }
    assert.equal(existsSync(startedPath), true, `${id}: slow adapter should have started`);
    child.kill('SIGTERM');
    const exitCode = await new Promise(r => child.once('exit', r));
    assert.equal(exitCode, 0, `${id}: graceful SIGTERM drain must exit 0`);
    assert.equal(existsSync(`${slowMarker}-${id}.done`), true, `${id}: in-flight rollout must complete before daemon exits`);
  }

  // 5. /readyz returns 503 when DB is closed/unavailable while /livez stays 200!
  hub.registry.close();
  assert.equal((await fetch(`${hubUrl}/livez`)).status, 200);
  const readyAfterClose = await fetch(`${hubUrl}/readyz`);
  assert.equal(readyAfterClose.status, 503);
  const readyBody = await readyAfterClose.json();
  assert.equal(readyBody.ok, false);
  // Re-open or null out so t.after hub.close() doesn't fail on already-closed DB
  hub.registry.close = () => {};
});

test('P0-4 & P1-5 static contracts: Dockerfile.spoke pins Node & kubectl/helm SHA-256, deployment.yaml uses /readyz & /livez, migrate-sqlite-to-pg includes oci_image, and PgFleetRegistry parity', async () => {
  const dockerfile = readFileSync(join(repoRoot, 'deploy/Dockerfile.spoke'), 'utf8');
  assert.match(dockerfile, /node:22\.22\.3-bookworm-slim/);
  assert.match(dockerfile, /KUBECTL_SHA256_AMD64=/);
  assert.match(dockerfile, /HELM_SHA256_AMD64=/);
  assert.match(dockerfile, /sha256sum -c -/);

  const ciYml = readFileSync(join(repoRoot, '.github/workflows/check.yml'), 'utf8');
  assert.match(ciYml, /Dockerfile\.spoke/);
  assert.match(ciYml, /node --version/);

  const deployYaml = readFileSync(join(repoRoot, 'deploy/chart/apollo-hub/templates/deployment.yaml'), 'utf8');
  assert.match(deployYaml, /readinessProbe:\s+httpGet:\s+path: \/readyz/m);
  assert.match(deployYaml, /livenessProbe:\s+httpGet:\s+path: \/livez/m);

  const migrateScript = readFileSync(join(repoRoot, 'scripts/migrate-sqlite-to-pg.mjs'), 'utf8');
  assert.match(migrateScript, /'oci_image'/);
  assert.match(migrateScript, /'continuous_healthy_digest'/);
  assert.match(migrateScript, /'continuous_healthy_since_ms'/);

  // Verify PgFleetRegistry parity for P0-1, P1-1 (advisory lock skipped on steady-state in_sync), P1-2 (soak > 50 reports), and P1-3 (clock skew) via mock pool
  let advisoryLocks = 0;
  let fakeNowMs = Date.parse('2026-12-08T00:00:00.000Z');
  const pgState = {
    insts: new Map(),
    reports: [],
    events: [],
    crs: [],
  };
  const pgQuery = async (sql, params = []) => {
    const norm = sql.replace(/\s+/g, ' ').trim();
    if (/^(BEGIN|COMMIT|ROLLBACK)/i.test(norm)) return { rows: [], rowCount: 0 };
    if (norm.includes('pg_advisory_xact_lock')) {
      advisoryLocks += 1;
      return { rows: [], rowCount: 0 };
    }
    if (norm === 'SELECT 1 AS ok') return { rows: [{ ok: 1 }], rowCount: 1 };
    if (norm.includes('SELECT event_hash FROM')) {
      const last = pgState.events[pgState.events.length - 1];
      return { rows: last ? [{ event_hash: last.event_hash }] : [], rowCount: last ? 1 : 0 };
    }
    if (norm.startsWith('INSERT INTO "apollo"."fleet_events"')) {
      const seq = pgState.events.length + 1;
      const at = new Date(fakeNowMs).toISOString();
      pgState.events.push({ seq, installation_id: params[0], kind: params[1], detail: params[2], actor: params[3], prev_hash: params[4], event_hash: params[5], at });
      return { rows: [{ seq, at }], rowCount: 1 };
    }
    if (norm.includes('SELECT archive_digest FROM "apollo"."fleet_recalls"')) return { rows: [], rowCount: 0 };
    if (norm.includes('FROM "apollo"."fleet_recalls" WHERE archive_digest=$1')) return { rows: [], rowCount: 0 };
    if (norm.includes('FROM "apollo"."fleet_installations" WHERE installation_id=$1')) {
      const inst = pgState.insts.get(params[0]);
      return { rows: inst ? [inst] : [], rowCount: inst ? 1 : 0 };
    }
    if (norm.startsWith('INSERT INTO "apollo"."fleet_change_requests"')) {
      pgState.crs.push({
        id: params[0], installation_id: params[1], solution: params[2], archive_digest: params[3],
        plan_digest: params[4], reason: params[5], requested_by: params[6],
        min_approvals: params[7], prevent_self_approval: params[8], state: 'pending',
        expires_at: params[9], created_at: new Date(fakeNowMs).toISOString(), updated_at: new Date(fakeNowMs).toISOString(),
      });
      return { rows: [], rowCount: 1 };
    }
    if (norm.includes('FROM "apollo"."fleet_change_requests" WHERE id=$1')) {
      const cr = pgState.crs.find(c => c.id === params[0]);
      return { rows: cr ? [cr] : [], rowCount: cr ? 1 : 0 };
    }
    if (norm.includes('FROM "apollo"."fleet_change_approvals"')) return { rows: [], rowCount: 0 };
    if (norm.includes('FROM "apollo"."fleet_reports" WHERE installation_id=$1 ORDER BY')) {
      const rows = pgState.reports.filter(r => r.installation_id === params[0]);
      const latest = rows[rows.length - 1];
      return { rows: latest ? [latest] : [], rowCount: latest ? 1 : 0 };
    }
    if (norm.startsWith('INSERT INTO "apollo"."fleet_reports"')) {
      pgState.reports.push({
        id: params[0], installation_id: params[1], reported_at: params[2], reported_at_ms: params[3],
        actual_json: JSON.parse(params[4]), health_status: params[5], last_verified_at: params[6],
        blocked_reason: params[7], report_digest: params[8], signature_valid: params[9],
      });
      return { rows: [], rowCount: 1 };
    }
    if (norm.startsWith('UPDATE "apollo"."fleet_installations" SET stale_notified_at = NULL')) {
      const inst = pgState.insts.get(params[7]);
      inst.stale_notified_at = null;
      inst.continuous_healthy_digest = params[1];
      inst.continuous_healthy_since_ms = params[2];
      inst.last_heartbeat_at = params[3];
      inst.last_heartbeat_at_ms = params[4];
      if (params[5] !== null) inst.last_audit_event_at_ms = params[5];
      inst.failed_target_digest = params[6];
      return { rows: [], rowCount: 1 };
    }
    if (norm.includes('FROM "apollo"."fleet_releases" WHERE archive_digest=$1')) {
      return { rows: [], rowCount: 0 };
    }
    if (norm.startsWith('DELETE FROM "apollo"."fleet_reports"')) return { rows: [], rowCount: 0 };
    throw new Error(`Unhandled mock PG SQL: ${norm}`);
  };

  const pgReg = new PgFleetRegistry('postgres://mock:mock@127.0.0.1:5432/apollo', {
    nowFn: () => new Date(fakeNowMs),
    heartbeatAuditCheckpointMs: 3_600_000,
    maxReportsPerInstallation: 10,
  });
  pgReg._initialized = true;
  pgReg.pool = { query: pgQuery, connect: async () => ({ query: pgQuery, release() {} }), end: async () => {} };

  assert.equal(await pgReg.ping(), true);

  const dPg = sha('pg-soak-1');
  const pgSk = makeEd25519();
  pgState.insts.set('pg-inst-1', {
    installation_id: 'pg-inst-1',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desired_solution: 'eigos',
    desired_solution_version: '1.0.0',
    desired_archive_digest: dPg,
    paused: false,
    pause_reason: null,
    auto_pause_on_unhealthy: false,
    require_approval: true,
    min_approvals: 3,
    public_key_pem: pgSk.pub,
    continuous_healthy_digest: null,
    continuous_healthy_since_ms: null,
    last_audit_event_at_ms: null,
    failed_target_digest: null,
  });

  // P0-1 PG CR clamp
  const pgCr = await pgReg.createChangeRequest({
    installationId: 'pg-inst-1',
    archiveDigest: dPg,
    reason: 'pg clamp test',
    requestedBy: 'alice',
    minApprovals: 1,
    preventSelfApproval: false,
  });
  assert.equal(pgCr.minApprovals, 3);
  assert.equal(pgCr.preventSelfApproval, true);

  // P1-3 PG clock skew
  await assert.rejects(
    () => pgReg.ingestReport(buildFleetReport({
      installationId: 'pg-inst-1',
      customer: 'acme',
      stage: 'production',
      solution: 'eigos',
      solutionVersion: '1.0.0',
      archiveDigest: dPg,
      healthStatus: 'healthy',
      reportedAt: new Date(fakeNowMs + 600_000).toISOString(),
      privateKeyPem: pgSk.priv,
    }), { requireSignature: true, nowMs: fakeNowMs }),
    /clock skew/i,
  );

  // P1-1 & P1-2 PG steady-state heartbeats: 60 heartbeats over 15 minutes -> only 1 advisory lock for initial report!
  const locksBefore = advisoryLocks;
  const startMs = fakeNowMs;
  for (let i = 0; i < 60; i++) {
    fakeNowMs = startMs + i * 15_000;
    await pgReg.ingestReport(buildFleetReport({
      installationId: 'pg-inst-1',
      customer: 'acme',
      stage: 'production',
      solution: 'eigos',
      solutionVersion: '1.0.0',
      archiveDigest: dPg,
      healthStatus: 'healthy',
      reportedAt: new Date(fakeNowMs).toISOString(),
      lastVerifiedAt: new Date(fakeNowMs).toISOString(),
      privateKeyPem: pgSk.priv,
    }), { requireSignature: true, nowMs: fakeNowMs });
  }
  assert.equal(advisoryLocks - locksBefore, 1, 'PG steady-state in_sync heartbeats must NOT acquire global audit advisory lock');
  assert.equal(await pgReg.getContinuousHealthySinceMs('pg-inst-1', dPg), startMs);
});
