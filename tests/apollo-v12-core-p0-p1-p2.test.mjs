import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { FLEET_REPORT_FORMAT, signFleetReport } from '../fleet-report.mjs';
import { FleetRegistry } from '../fleet.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { ApolloReconciler } from '../reconciler.mjs';
import { solveUpgradePlan as solveDependencies } from '../solver.mjs';
import { satisfiesRange as satisfiesSemver } from '../semver.mjs';
import {
  isWithinMaintenanceWindow,
  isWithinSuppressionWindow,
  validateMaintenanceWindow,
  validateSuppressionWindow,
} from '../governance.mjs';
import { assertPreparedRelease, preparedRecoveryProduct, recoveryFingerprint } from '../prepared-recovery.mjs';
import { generateLicenseKeyPair, issueLicense } from '../license.mjs';
import { generateRecipientKeyPair, sealBundle, SEALED_BUNDLE_FORMAT } from '../bundle-crypto.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { validatePlatformBaseline } from '../platform-baseline.mjs';
import { migrateSqliteToPostgres } from '../scripts/migrate-sqlite-to-pg.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');

function sha(text) {
  return createHash('sha256').update(text).digest('hex');
}

function makeEd25519KeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    pub: publicKey.export({ type: 'spki', format: 'pem' }),
    priv: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

function makeReport({ installationId, customer = 'acme', stage = 'production', reportedAt, actual, health, blockedReason = null }) {
  return {
    format: FLEET_REPORT_FORMAT,
    installationId,
    customer,
    stage,
    reportedAt,
    actual,
    health: {
      status: health?.status ?? 'healthy',
      lastVerifiedAt: health?.lastVerifiedAt ?? null,
      checks: health?.checks ?? {},
    },
    blockedReason,
  };
}

function signSpokeReport(reportInput, privateKeyPem) {
  const full = makeReport(reportInput);
  return signFleetReport(full, privateKeyPem);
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

async function apiFetch(baseUrl, token, path, init = {}) {
  const res = await fetch(`${baseUrl}${path}`, {
    ...init,
    headers: {
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(init.body && typeof init.body === 'string' ? { 'content-type': 'application/json' } : {}),
      ...(init.headers ?? {}),
    },
  });
  const text = await res.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch {
    body = text;
  }
  return { status: res.status, headers: res.headers, body };
}

// =============================================================================
// P0 #1: Cross-Tenant Artifact Authorization
// =============================================================================
test('P0 #1: GET /spoke/v1/artifacts/:digest enforces per-installation authorization (403 on cross-tenant / unauthorized)', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v12-p0-1-'));
  const artifactDir = join(dir, 'artifacts');
  const token = 'op-token-p01-12345678';
  const keyA = makeEd25519KeyPair();
  const keyB = makeEd25519KeyPair();
  const now = new Date('2026-12-20T12:00:00Z');
  const hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    artifactDir,
    operatorToken: token,
    nowFn: () => now,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const stage = async (label) => {
    const buf = Buffer.from(`artifact-${label}`);
    const digest = sha(buf);
    const res = await fetch(`${baseUrl}/api/v1/artifacts/${digest}`, {
      method: 'PUT',
      headers: { authorization: `Bearer ${token}` },
      body: buf,
    });
    assert.equal(res.status, 201);
    return digest;
  };

  const dDep = await stage('dep-1.0.0');
  const dAlpha1 = await stage('alpha-1.0.0');
  const dAlpha2 = await stage('alpha-2.0.0');
  const dAlpha3 = await stage('alpha-3.0.0');
  const dAlphaDev = await stage('alpha-2.1.0-dev');
  const dOverlayA = await stage('overlay-a');
  const dEntityA = await stage('entity-a');
  const dBeta1 = await stage('beta-1.0.0');
  const dOverlayB = await stage('overlay-b');

  hub.registry.registerRelease({ archiveDigest: dDep, solution: 'mdn-foundry', solutionVersion: '1.0.0', kind: 'engine', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: dAlpha1, solution: 'alpha', solutionVersion: '1.0.0', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: dAlpha2, solution: 'alpha', solutionVersion: '2.0.0', channel: 'release', dependencies: { 'mdn-foundry': '^1.0.0' } });
  hub.registry.registerRelease({ archiveDigest: dAlpha3, solution: 'alpha', solutionVersion: '3.0.0', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: dAlphaDev, solution: 'alpha', solutionVersion: '2.1.0', channel: 'dev' });
  hub.registry.registerRelease({ archiveDigest: dOverlayA, solution: 'alpha-ov', solutionVersion: '1.0.0', kind: 'overlay', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: dEntityA, solution: 'alpha-addon', solutionVersion: '1.0.0', kind: 'bundle', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: dBeta1, solution: 'beta', solutionVersion: '1.0.0', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: dOverlayB, solution: 'beta-ov', solutionVersion: '1.0.0', kind: 'overlay', channel: 'release' });

  hub.registry.registerInstallation({
    installationId: 'inst-a',
    customer: 'tenant-a',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'alpha',
    desiredSolutionVersion: '2.0.0',
    desiredArchiveDigest: dAlpha2,
    publicKeyPem: keyA.pub,
  });
  hub.registry.setDesiredOverlay({ installationId: 'inst-a', overlayDigest: dOverlayA });
  hub.registry.upsertEntity('inst-a', { entityId: 'addon-1', product: 'alpha-addon', kind: 'bundle', channel: 'release', desiredVersion: '1.0.0', desiredDigest: dEntityA });
  // Report inst-a currently running alpha 2.0.0 so alpha 1.0.0 is a valid safe fallback
  hub.registry.ingestReport(signSpokeReport({
    installationId: 'inst-a',
    customer: 'tenant-a',
    reportedAt: now.toISOString(),
    actual: { solution: 'alpha', solutionVersion: '2.0.0', archiveDigest: dAlpha2, components: { 'mdn-foundry': '0.9.0' } },
    health: { status: 'healthy', lastVerifiedAt: now.toISOString() },
  }, keyA.priv), { requireSignature: true, nowMs: now.getTime() });

  hub.registry.registerInstallation({
    installationId: 'inst-b',
    customer: 'tenant-b',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'beta',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: dBeta1,
    publicKeyPem: keyB.pub,
  });
  hub.registry.setDesiredOverlay({ installationId: 'inst-b', overlayDigest: dOverlayB });

  const pull = (instId, priv, digest) => fetch(`${baseUrl}/spoke/v1/artifacts/${digest}`, {
    headers: signSpokeArtifactHeaders(instId, digest, priv, now),
  });

  // Cross-tenant and unauthorized downloads MUST return 403
  assert.equal((await pull('inst-a', keyA.priv, dBeta1)).status, 403, 'tenant A must not download tenant B solution');
  assert.equal((await pull('inst-a', keyA.priv, dOverlayB)).status, 403, 'tenant A must not download tenant B overlay');
  assert.equal((await pull('inst-a', keyA.priv, dAlphaDev)).status, 403, 'release-channel inst must not download dev artifact');
  assert.equal((await pull('inst-a', keyA.priv, dAlpha3)).status, 403, 'inst must not download unassigned newer release');
  assert.equal((await pull('inst-b', keyB.priv, dAlpha1)).status, 403, 'tenant B must not download tenant A fallback');

  // Authorized downloads for inst-a MUST succeed (200)
  assert.equal((await pull('inst-a', keyA.priv, dAlpha2)).status, 200, 'desired archiveDigest allowed');
  assert.equal((await pull('inst-a', keyA.priv, dDep)).status, 200, 'active plan step dependency allowed');
  assert.equal((await pull('inst-a', keyA.priv, dOverlayA)).status, 200, 'desired overlayDigest allowed');
  assert.equal((await pull('inst-a', keyA.priv, dEntityA)).status, 200, 'entity desiredDigest allowed');
  assert.equal((await pull('inst-a', keyA.priv, dAlpha1)).status, 200, 'valid older safe fallback allowed');
});

// =============================================================================
// P0 #2: Recall Rollback Correctness (reversible from actualRel + compat + never newer)
// =============================================================================
test('P0 #2: Recall rollback sets reversible from recalled running release and never falls back to incompatible or newer releases', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v12-p0-2-'));
  const artifactDir = join(dir, 'artifacts');
  const token = 'op-token-p02-12345678';
  const spoke = makeEd25519KeyPair();
  const now = new Date('2026-12-20T12:00:00Z');
  const hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    artifactDir,
    operatorToken: token,
    nowFn: () => now,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const stage = async (label) => {
    const buf = Buffer.from(`recall-${label}`);
    const d = sha(buf);
    await fetch(`${baseUrl}/api/v1/artifacts/${d}`, { method: 'PUT', headers: { authorization: `Bearer ${token}` }, body: buf });
    return d;
  };

  const dV1Incompat = await stage('v1.0.0-incompat');
  const dV1Safe = await stage('v1.1.0-safe');
  const dV2Irrev = await stage('v2.0.0-irrev');
  const dV3Newer = await stage('v3.0.0-newer');

  hub.registry.registerRelease({
    archiveDigest: dV1Incompat,
    solution: 'eigos',
    solutionVersion: '1.0.0',
    channel: 'release',
    compatibility: { foundry: '>=9.0.0' },
    migration: { mode: 'online', reversible: true },
  });
  hub.registry.registerRelease({
    archiveDigest: dV1Safe,
    solution: 'eigos',
    solutionVersion: '1.1.0',
    channel: 'release',
    compatibility: { foundry: '>=1.0.0' },
    migration: { mode: 'online', reversible: true },
  });
  hub.registry.registerRelease({
    archiveDigest: dV2Irrev,
    solution: 'eigos',
    solutionVersion: '2.0.0',
    channel: 'release',
    migration: { mode: 'maintenance', reversible: false },
  });
  hub.registry.registerRelease({
    archiveDigest: dV3Newer,
    solution: 'eigos',
    solutionVersion: '3.0.0',
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  });

  hub.registry.registerInstallation({
    installationId: 'inst-irrev',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '2.0.0',
    desiredArchiveDigest: dV2Irrev,
    publicKeyPem: spoke.pub,
  });
  hub.registry.recallRelease({ archiveDigest: dV2Irrev, reason: 'CVE-2026-9999' });

  const hb1 = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-irrev',
      reportedAt: now.toISOString(),
      actual: { solution: 'eigos', solutionVersion: '2.0.0', archiveDigest: dV2Irrev, components: { 'mdn-foundry': '1.2.0' } },
      health: { status: 'healthy', lastVerifiedAt: now.toISOString() },
    }, spoke.priv)),
  });
  assert.equal(hb1.status, 200);
  assert.equal(hb1.body.directive.action, 'rollback');
  assert.equal(hb1.body.directive.archiveDigest, dV1Safe, 'Must select compatible older 1.1.0, skipping incompatible 1.0.0 and newer 3.0.0');
  assert.equal(hb1.body.directive.reversible, false, 'reversible MUST come from recalled actualRel (2.0.0 -> false), NOT safeTarget (1.1.0 -> true)');

  // Now recall 1.1.0 as well: no compatible older version exists for 1.1.0 (1.0.0 is incompatible, 3.0.0 is newer!)
  hub.registry.recallRelease({ archiveDigest: dV1Safe, reason: 'bad 1.1.0' });
  hub.registry.registerInstallation({
    installationId: 'inst-no-older',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '1.1.0',
    desiredArchiveDigest: dV1Safe,
    publicKeyPem: spoke.pub,
  });
  const hb2 = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-no-older',
      reportedAt: new Date(now.getTime() + 1000).toISOString(),
      actual: { solution: 'eigos', solutionVersion: '1.1.0', archiveDigest: dV1Safe, components: { 'mdn-foundry': '1.2.0' } },
      health: { status: 'healthy', lastVerifiedAt: now.toISOString() },
    }, spoke.priv)),
  });
  assert.equal(hb2.status, 200);
  assert.equal(hb2.body.directive.action, 'recalled', 'MUST quarantine instead of rolling forward to newer 3.0.0');
  assert.deepEqual(hub.registry.listSafeFallbackReleases('inst-no-older', { excludeDigest: dV1Safe }), []);
});

// =============================================================================
// P0 #3: Spoke Circuit-Breaker Unlock on Hub resume()
// =============================================================================
test('P0 #3: Hub resume() bumps monotonic resumeGeneration, suppresses stale pre-resume failure, and re-locks circuit breaker on second failure', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v12-p0-3-'));
  const artifactDir = join(dir, 'artifacts');
  const token = 'op-token-p03-12345678';
  const spoke = makeEd25519KeyPair();
  let fakeNowMs = Date.parse('2026-12-20T12:00:00Z');
  const hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    artifactDir,
    operatorToken: token,
    nowFn: () => new Date(fakeNowMs),
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const d1 = sha('cb-v1');
  const d2Buf = Buffer.from('cb-v2-archive');
  const d2 = sha(d2Buf);
  const d3 = sha('cb-v3');
  assert.equal((await fetch(`${baseUrl}/api/v1/artifacts/${d2}`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${token}` },
    body: d2Buf,
  })).status, 201);
  hub.registry.registerRelease({ archiveDigest: d1, solution: 'eigos', solutionVersion: '1.0.0', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: d2, solution: 'eigos', solutionVersion: '2.0.0', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: d3, solution: 'eigos', solutionVersion: '3.0.0', channel: 'release' });
  hub.registry.registerInstallation({
    installationId: 'inst-cb',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '2.0.0',
    desiredArchiveDigest: d2,
    autoPauseOnUnhealthy: true,
    publicKeyPem: spoke.pub,
  });

  // 1. Spoke fails d2 at _resumeGeneration=0 -> Hub sets failedTargetDigest=d2 and auto-pauses
  const hbFail1 = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-cb',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: { solution: 'eigos', solutionVersion: '1.0.0', archiveDigest: d1 },
      health: { status: 'unhealthy', checks: { _resumeGeneration: 0 } },
      blockedReason: 'auto_rolled_back: health probe failed',
    }, spoke.priv)),
  });
  assert.equal(hbFail1.status, 200);
  assert.equal(hbFail1.body.directive.action, 'blocked');
  assert.equal(hbFail1.body.directive.resumeGeneration, 0);
  assert.equal(hbFail1.body.directive.clearedFailedTargetDigest, undefined);
  assert.equal(hub.registry.statusOne('inst-cb').failedTargetDigest, d2);
  assert.equal(hub.registry.statusOne('inst-cb').paused, true);

  // 2. Operator resumes installation -> bumps resumeGeneration to 1 and records clearedFailedTargetDigest=d2
  const res1 = await apiFetch(baseUrl, token, '/api/v1/installations/inst-cb/resume', { method: 'POST', body: '{}' });
  assert.equal(res1.status, 200);
  assert.equal(res1.body.resumeGeneration, 1);
  assert.equal(res1.body.clearedFailedTargetDigest, d2);
  assert.equal(hub.registry.statusOne('inst-cb').failedTargetDigest, null);
  assert.equal(hub.registry.statusOne('inst-cb').paused, false);

  // 3. Stale pre-resume heartbeat carrying old blockedReason & _resumeGeneration=0 MUST NOT re-pause or re-set failedTargetDigest!
  fakeNowMs += 5000;
  const hbStale = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-cb',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: { solution: 'eigos', solutionVersion: '1.0.0', archiveDigest: d1 },
      health: { status: 'unhealthy', checks: { _resumeGeneration: 0 } },
      blockedReason: 'auto_rolled_back: health probe failed',
    }, spoke.priv)),
  });
  assert.equal(hbStale.status, 200);
  assert.equal(hbStale.body.ingested.autoPaused, false, 'Stale pre-resume heartbeat must NOT auto-pause');
  assert.equal(hbStale.body.directive.action, 'apply', 'Stale pre-resume heartbeat must receive apply directive, not deadlock');
  assert.equal(hbStale.body.directive.archiveDigest, d2);
  assert.equal(hbStale.body.directive.resumeGeneration, 1);
  assert.equal(hbStale.body.directive.clearedFailedTargetDigest, d2);
  assert.equal(hub.registry.statusOne('inst-cb').failedTargetDigest, null);
  assert.equal(hub.registry.statusOne('inst-cb').paused, false);

  // 4. Genuine SECOND failure of d2 at _resumeGeneration=1 MUST re-lock circuit breaker and clear clearedFailedTargetDigest!
  fakeNowMs += 5000;
  const hbFail2 = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-cb',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: { solution: 'eigos', solutionVersion: '1.0.0', archiveDigest: d1 },
      health: { status: 'unhealthy', checks: { _resumeGeneration: 1 } },
      blockedReason: 'auto_rolled_back: second failure',
    }, spoke.priv)),
  });
  assert.equal(hbFail2.status, 200);
  assert.equal(hbFail2.body.ingested.autoPaused, true);
  assert.equal(hbFail2.body.directive.action, 'blocked');
  assert.equal(hbFail2.body.directive.resumeGeneration, 1);
  assert.equal(hbFail2.body.directive.clearedFailedTargetDigest, undefined, 'Second failure must clear clearedFailedTargetDigest so Spoke stays locked');
  assert.equal(hub.registry.statusOne('inst-cb').failedTargetDigest, d2);
  assert.equal(hub.registry.statusOne('inst-cb').clearedFailedTargetDigest, null);

  // 5. Second resume bumps monotonically to 2; foundry_recovery_hold is NEVER suppressed even at _resumeGeneration=0
  const res2 = await apiFetch(baseUrl, token, '/api/v1/installations/inst-cb/resume', { method: 'POST', body: '{}' });
  assert.equal(res2.body.resumeGeneration, 2);
  assert.equal(res2.body.clearedFailedTargetDigest, d2);
  fakeNowMs += 5000;
  const hbHold = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-cb',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: { solution: 'eigos', solutionVersion: '1.0.0', archiveDigest: d1 },
      health: { status: 'unhealthy', checks: { _resumeGeneration: 0 } },
      blockedReason: 'foundry_recovery_hold: FOUNDRY_RECOVERY_NOT_VERIFIED',
    }, spoke.priv)),
  });
  assert.equal(hbHold.body.ingested.autoPaused, true, 'foundry_recovery_hold must NEVER be suppressed');
  assert.equal(hbHold.body.directive.action, 'blocked');
  assert.equal(hub.registry.statusOne('inst-cb').clearedFailedTargetDigest, null);

  // 6. setDesired to a new digest clears clearedFailedTargetDigest
  hub.registry.db.prepare('UPDATE fleet_installations SET cleared_failed_target_digest=? WHERE installation_id=?').run(d2, 'inst-cb');
  hub.registry.setDesired({ installationId: 'inst-cb', desiredSolutionVersion: '3.0.0', desiredArchiveDigest: d3 });
  assert.equal(hub.registry.statusOne('inst-cb').clearedFailedTargetDigest, null);
});

// =============================================================================
// P1 #4: Solver Correctness (keep-current deps/recalled, sibling satisfaction, minFromVersion backtracking & multi-hop)
// =============================================================================
test('P1 #4: Solver enforces keep-current catalog deps & recalls, solves sibling constraints jointly, and synthesizes multi-hop minFromVersion plans', () => {
  // 1. Sibling joint satisfaction + keep-current dependencies from catalog
  const dCore1 = sha('s-core-1');
  const dCore2 = sha('s-core-2');
  const dAlpha1 = sha('s-alpha-1');
  const dAlpha2 = sha('s-alpha-2');
  const dBeta1 = sha('s-beta-1');
  const dBeta2 = sha('s-beta-2');

  const catalogWithCoUpgrade = [
    { solution: 'core', solutionVersion: '1.0.0', kind: 'engine', channel: 'release', archiveDigest: dCore1, dependencies: {} },
    { solution: 'core', solutionVersion: '2.0.0', kind: 'engine', channel: 'release', archiveDigest: dCore2, dependencies: {} },
    { solution: 'alpha', solutionVersion: '1.0.0', kind: 'solution', channel: 'release', archiveDigest: dAlpha1, dependencies: { core: '^1.0.0' } },
    { solution: 'alpha', solutionVersion: '2.0.0', kind: 'solution', channel: 'release', archiveDigest: dAlpha2, dependencies: { core: '^2.0.0' } },
    { solution: 'beta', solutionVersion: '1.0.0', kind: 'solution', channel: 'release', archiveDigest: dBeta1, dependencies: { core: '^1.0.0' } },
    { solution: 'beta', solutionVersion: '2.0.0', kind: 'solution', channel: 'release', archiveDigest: dBeta2, dependencies: { core: '^2.0.0' } },
  ];

  // Co-upgrade succeeds: upgrading alpha -> 2.0.0 forces core -> 2.0.0 AND co-upgrades sibling beta -> 2.0.0!
  const solvedCoUpgrade = solveDependencies({
    targetProduct: 'alpha',
    targetVersion: '^2.0.0',
    channel: 'release',
    catalog: catalogWithCoUpgrade,
    currentComponents: {
      core: { version: '1.0.0', archiveDigest: dCore1 },
      alpha: { version: '1.0.0', archiveDigest: dAlpha1 },
      beta: { version: '1.0.0', archiveDigest: dBeta1 },
    },
  });
  assert.equal(solvedCoUpgrade.target.version, '2.0.0');
  assert.equal(solvedCoUpgrade.steps.some(s => s.product === 'core' && s.toVersion === '2.0.0'), true);
  assert.equal(solvedCoUpgrade.steps.some(s => s.product === 'alpha' && s.toVersion === '2.0.0'), true);
  assert.equal(solvedCoUpgrade.steps.some(s => s.product === 'beta' && s.toVersion === '2.0.0'), true);

  // Without beta@2.0.0, upgrading alpha -> 2.0.0 MUST fail with SOLVER_CONFLICT instead of breaking installed sibling beta@1.0.0!
  const catalogConflict = catalogWithCoUpgrade.filter(r => !(r.solution === 'beta' && r.solutionVersion === '2.0.0'));
  assert.throws(() => solveDependencies({
    targetProduct: 'alpha',
    targetVersion: '^2.0.0',
    channel: 'release',
    catalog: catalogConflict,
    currentComponents: {
      core: { version: '1.0.0', archiveDigest: dCore1 },
      alpha: { version: '1.0.0', archiveDigest: dAlpha1 },
      beta: { version: '1.0.0', archiveDigest: dBeta1 },
    },
  }), err => err.code === 'SOLVER_CONFLICT');

  // 2. makeKeepCurrentCandidate rejects catalog-recalled entry (`r.recalled === true`)
  const dRecalled = sha('s-recalled-1');
  const dFixed = sha('s-fixed-2');
  const solvedRecalled = solveDependencies({
    targetProduct: 'svc',
    targetVersion: '>=1.0.0',
    channel: 'release',
    catalog: [
      { solution: 'svc', solutionVersion: '1.0.0', kind: 'solution', channel: 'release', archiveDigest: dRecalled, recalled: true, dependencies: {} },
      { solution: 'svc', solutionVersion: '1.1.0', kind: 'solution', channel: 'release', archiveDigest: dFixed, dependencies: {} },
    ],
    currentComponents: { svc: { version: '1.0.0', archiveDigest: dRecalled } },
  });
  assert.equal(solvedRecalled.target.version, '1.1.0', 'Must not keep recalled catalog release');

  // 3. Multi-hop stepped upgrade synthesis for migration.minFromVersion (1.0.0 -> 2.0.0 -> 3.0.0)
  const dStep1 = sha('step-1');
  const dStep2 = sha('step-2');
  const dStep3 = sha('step-3');
  const stepped = solveDependencies({
    targetProduct: 'eigos',
    targetVersion: '=3.0.0',
    channel: 'release',
    catalog: [
      { solution: 'eigos', solutionVersion: '1.0.0', kind: 'solution', channel: 'release', archiveDigest: dStep1 },
      { solution: 'eigos', solutionVersion: '2.0.0', kind: 'solution', channel: 'release', archiveDigest: dStep2, migration: { mode: 'maintenance', minFromVersion: '1.0.0' } },
      { solution: 'eigos', solutionVersion: '3.0.0', kind: 'solution', channel: 'release', archiveDigest: dStep3, migration: { mode: 'maintenance', minFromVersion: '2.0.0' } },
    ],
    currentComponents: { eigos: { version: '1.0.0', archiveDigest: dStep1 } },
  });
  assert.deepEqual(stepped.steps.map(s => `${s.fromVersion}->${s.toVersion}`), ['1.0.0->2.0.0', '2.0.0->3.0.0']);

  // 4. Backtracking skips unreachable minFromVersion candidate and selects reachable alternative
  const dReach = sha('bt-1.5');
  const dUnreach = sha('bt-2.0');
  const backtracked = solveDependencies({
    targetProduct: 'eigos',
    targetVersion: '*',
    channel: 'release',
    catalog: [
      { solution: 'eigos', solutionVersion: '1.5.0', kind: 'solution', channel: 'release', archiveDigest: dReach },
      { solution: 'eigos', solutionVersion: '2.0.0', kind: 'solution', channel: 'release', archiveDigest: dUnreach, migration: { mode: 'maintenance', minFromVersion: '1.9.0' } },
    ],
    currentComponents: { eigos: { version: '1.0.0', archiveDigest: dStep1 } },
  });
  assert.equal(backtracked.target.version, '1.5.0', 'Backtracking must skip unreachable 2.0.0 and pick 1.5.0');

  // 5. Totally unreachable exact target fails with SOLVER_MIGRATION_BLOCKED
  assert.throws(() => solveDependencies({
    targetProduct: 'eigos',
    targetVersion: '=2.0.0',
    channel: 'release',
    catalog: [
      { solution: 'eigos', solutionVersion: '2.0.0', kind: 'solution', channel: 'release', archiveDigest: dUnreach, migration: { mode: 'maintenance', minFromVersion: '1.9.0' } },
    ],
    currentComponents: { eigos: { version: '1.0.0', archiveDigest: dStep1 } },
  }), err => err.code === 'SOLVER_MIGRATION_BLOCKED');
});

// =============================================================================
// P1 #5: SemVer Prerelease Upper Bounds
// =============================================================================
test('P1 #5: SemVer ^ and ~ ranges enforce npm/semver prerelease semantics on upper bounds', () => {
  assert.equal(satisfiesSemver('2.0.0-alpha.1', '^1.0.0'), false);
  assert.equal(satisfiesSemver('1.2.0-alpha.1', '^1.0.0'), false);
  assert.equal(satisfiesSemver('1.1.0-alpha.1', '~1.0.0'), false);
  assert.equal(satisfiesSemver('0.2.0-alpha.1', '^0.1.0'), false);
  assert.equal(satisfiesSemver('0.0.2-alpha.1', '^0.0.1'), false);
  assert.equal(satisfiesSemver('1.0.0-alpha.2', '^1.0.0-alpha.1'), true);
  assert.equal(satisfiesSemver('1.0.0', '^1.0.0-alpha.1'), true);
  assert.equal(satisfiesSemver('2.0.0-alpha.1', '^1.0.0-alpha.1'), false);
  assert.equal(satisfiesSemver('1.0.0-beta.1', '~1.0.0-alpha.1'), true);
  assert.equal(satisfiesSemver('1.1.0-alpha.1', '~1.0.0-alpha.1'), false);
  assert.equal(satisfiesSemver('1.0.5', '~1.0.0'), true);
  assert.equal(satisfiesSemver('1.9.9', '^1.0.0'), true);
});

// =============================================================================
// P1 #6: Compatibility Enforcement (node, postgres, apollo)
// =============================================================================
test('P1 #6: FleetRegistry enforces compatibility.node, compatibility.postgres, and compatibility.apollo', () => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v12-p1-6-'));
  const reg = new FleetRegistry(join(dir, 'fleet.sqlite'), {
    apolloVersion: '0.10.0',
    nowFn: () => new Date('2026-12-20T12:05:00Z'),
  });
  try {
    const dNode = sha('compat-node');
    const dPg = sha('compat-pg');
    const dApollo = sha('compat-apollo');
    const dOk = sha('compat-ok');
    reg.registerRelease({ archiveDigest: dNode, solution: 'eigos', solutionVersion: '1.0.0', channel: 'release', compatibility: { node: '>=22.0.0' } });
    reg.registerRelease({ archiveDigest: dPg, solution: 'eigos', solutionVersion: '1.1.0', channel: 'release', compatibility: { postgres: '>=17.0.0' } });
    reg.registerRelease({ archiveDigest: dApollo, solution: 'eigos', solutionVersion: '1.2.0', channel: 'release', compatibility: { apollo: '>=99.0.0' } });
    reg.registerRelease({ archiveDigest: dOk, solution: 'eigos', solutionVersion: '1.3.0', channel: 'release', compatibility: { node: '>=20.0.0', postgres: '^17.0.0', apollo: '>=0.1.0' } });

    reg.registerInstallation({
      installationId: 'inst-compat',
      customer: 'acme',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '1.0.0',
      desiredArchiveDigest: dNode,
    });
    reg.ingestReport(makeReport({
      installationId: 'inst-compat',
      reportedAt: '2026-12-20T12:00:00Z',
      actual: {
        solution: 'eigos',
        solutionVersion: '0.9.0',
        archiveDigest: sha('compat-09'),
        components: { node: '20.11.0', postgres: '16' },
      },
      health: { status: 'healthy', lastVerifiedAt: '2026-12-20T12:00:00Z' },
    }));

    assert.throws(() => reg.checkGate('inst-compat', { archiveDigest: dNode }), /does not satisfy compatibility\.node >=22\.0\.0/i);
    assert.throws(() => reg.checkGate('inst-compat', { archiveDigest: dPg }), /does not satisfy compatibility\.postgres >=17\.0\.0/i);
    assert.throws(() => reg.checkGate('inst-compat', { archiveDigest: dApollo }), /does not satisfy compatibility\.apollo >=99\.0\.0/i);

    // Report postgres 17 -> dOk satisfies node >=20, postgres ^17, apollo >=0.1
    reg.ingestReport(makeReport({
      installationId: 'inst-compat',
      reportedAt: '2026-12-20T12:05:00Z',
      actual: {
        solution: 'eigos',
        solutionVersion: '0.9.0',
        archiveDigest: sha('compat-09'),
        components: { node: '20.11.0', postgres: '17' },
      },
      health: { status: 'healthy', lastVerifiedAt: '2026-12-20T12:05:00Z' },
    }));
    assert.equal(reg.checkGate('inst-compat', { archiveDigest: dOk }).allowed, true);
  } finally {
    reg.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// =============================================================================
// P1 #7: Channel Promotion (Hub + CLI + revoked key + prepared-recovery) + CR expiry + ISO 400 + tickWave
// =============================================================================
test('P1 #7: Channel promotion API/CLI/prepared-recovery, CR expiration, invalid ISO 400, and tickWave fixes', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v12-p1-7-'));
  const pub1 = makeEd25519KeyPair();
  const pub2 = makeEd25519KeyPair();
  let fakeNowMs = Date.parse('2026-12-20T12:00:00Z');
  const principals = [
    { id: 'alice', role: 'operator', token: 'tok-alice-p17-123456' },
    { id: 'bob', role: 'approver', token: 'tok-bob-p17-12345678' },
    { id: 'carol', role: 'admin', token: 'tok-carol-p17-123456' },
  ];
  const hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    principals,
    nowFn: () => new Date(fakeNowMs),
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  // Add two publisher keys, sign two dev releases, revoke key-2
  await apiFetch(baseUrl, 'tok-carol-p17-123456', '/api/v1/publisher-keys', { method: 'POST', body: JSON.stringify({ keyId: 'k1', publicKeyPem: pub1.pub }) });
  await apiFetch(baseUrl, 'tok-carol-p17-123456', '/api/v1/publisher-keys', { method: 'POST', body: JSON.stringify({ keyId: 'k2', publicKeyPem: pub2.pub }) });

  const dGood = sha('prom-good');
  const dRevoked = sha('prom-revoked');
  const sigGood = signReleaseAttestation({ solution: preparedRecoveryProduct, solutionVersion: '1.0.0', channel: 'dev', archiveDigest: dGood }, pub1.priv, 'k1');
  const sigRev = signReleaseAttestation({ solution: preparedRecoveryProduct, solutionVersion: '1.0.1', channel: 'dev', archiveDigest: dRevoked }, pub2.priv, 'k2');

  assert.equal((await apiFetch(baseUrl, 'tok-alice-p17-123456', '/api/v1/releases', { method: 'POST', body: JSON.stringify({ signatureEnvelope: sigGood }) })).status, 201);
  assert.equal((await apiFetch(baseUrl, 'tok-alice-p17-123456', '/api/v1/releases', { method: 'POST', body: JSON.stringify({ signatureEnvelope: sigRev }) })).status, 201);

  // Revoke k2 BEFORE promoting dRevoked -> MUST reject promotion!
  await apiFetch(baseUrl, 'tok-carol-p17-123456', '/api/v1/publisher-keys/k2/revoke', { method: 'POST', body: JSON.stringify({ reason: 'compromised' }) });
  const revProm = await apiFetch(baseUrl, 'tok-alice-p17-123456', `/api/v1/releases/${dRevoked}/promote`, {
    method: 'POST',
    body: JSON.stringify({ toChannel: 'release', reason: 'try promote revoked' }),
  });
  assert.equal(revProm.status, 400);
  assert.match(revProm.body.error, /revoked publisher key/i);

  // Promote dGood via Hub HTTP API -> records actor === 'alice'
  const goodProm = await apiFetch(baseUrl, 'tok-alice-p17-123456', `/api/v1/releases/${dGood}/promote`, {
    method: 'POST',
    body: JSON.stringify({ toChannel: 'release', reason: 'verified_in_dev' }),
  });
  assert.equal(goodProm.status, 200);
  assert.equal(goodProm.body.channel, 'release');
  const promEvt = hub.registry.listEvents({ limit: 20 }).find(e => e.kind === 'channel_auto_promoted');
  assert.equal(promEvt.actor, 'alice');

  // prepared-recovery.mjs accepts legitimately channel-promoted release (dev -> release) and rejects downgrade!
  const promotedRel = hub.registry.getRelease(dGood);
  const prepReq = { digest: dGood, signatureSha256: recoveryFingerprint(promotedRel.signature) };
  assert.doesNotThrow(() => assertPreparedRelease(
    { desired: { solution: preparedRecoveryProduct, solutionVersion: '1.0.0' }, channel: 'release' },
    promotedRel,
    prepReq,
    { k1: pub1.pub },
  ));
  assert.throws(() => assertPreparedRelease(
    { desired: { solution: preparedRecoveryProduct, solutionVersion: '1.0.0' }, channel: 'dev' },
    { ...promotedRel, channel: 'dev', signature: signReleaseAttestation({ solution: preparedRecoveryProduct, solutionVersion: '1.0.0', channel: 'release', archiveDigest: dGood }, pub1.priv, 'k1') },
    prepReq,
    { k1: pub1.pub },
  ), /not eligible or trusted/i);

  // CLI fleet.mjs promote-release subcommand
  const cliDb = join(dir, 'cli-fleet.sqlite');
  const cliReg = new FleetRegistry(cliDb);
  const dCli = sha('cli-prom');
  cliReg.registerRelease({ archiveDigest: dCli, solution: 'eigos', solutionVersion: '2.0.0', channel: 'dev' });
  cliReg.close();
  const cliOut = JSON.parse(execFileSync(process.execPath, [
    join(repoRoot, 'fleet.mjs'), 'promote-release',
    cliDb, '--digest', dCli, '--to-channel', 'rc', '--actor', 'cli-op', '--reason', 'cli_test',
  ], { encoding: 'utf8' }));
  assert.equal(cliOut.channel, 'rc');
  const cliRegCheck = new FleetRegistry(cliDb);
  assert.equal(cliRegCheck.listEvents({ limit: 10 }).find(e => e.kind === 'channel_auto_promoted').actor, 'cli-op');
  cliRegCheck.close();

  // Invalid ISO timestamps in createFreeze & createChangeRequest -> HTTP 400 (NOT 500)
  const badFreeze = await apiFetch(baseUrl, 'tok-bob-p17-12345678', '/api/v1/freezes', {
    method: 'POST',
    body: JSON.stringify({ scope: 'global', reason: 'bad ts', startsAt: 'not-a-timestamp' }),
  });
  assert.equal(badFreeze.status, 400);

  hub.registry.registerInstallation({
    installationId: 'inst-cr-exp',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: preparedRecoveryProduct,
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: dGood,
    requireApproval: true,
  });
  const badCr = await apiFetch(baseUrl, 'tok-alice-p17-123456', '/api/v1/change-requests', {
    method: 'POST',
    body: JSON.stringify({ installationId: 'inst-cr-exp', archiveDigest: dGood, reason: 'bad exp', expiresAt: 'invalid-iso' }),
  });
  assert.equal(badCr.status, 400);

  // Expired pending CR MUST be rejected by approveChangeRequest and transitioned to 'expired'
  const expCr = await apiFetch(baseUrl, 'tok-alice-p17-123456', '/api/v1/change-requests', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'inst-cr-exp',
      archiveDigest: dGood,
      reason: 'short lived',
      expiresAt: new Date(fakeNowMs + 60_000).toISOString(),
    }),
  });
  assert.equal(expCr.status, 201);
  fakeNowMs += 120_000;
  const expApprove = await apiFetch(baseUrl, 'tok-bob-p17-12345678', `/api/v1/change-requests/${expCr.body.id}/approve`, {
    method: 'POST',
    body: JSON.stringify({ comment: 'too late' }),
  });
  assert.equal(expApprove.status, 400);
  assert.match(expApprove.body.error, /expired/i);
  const crAfter = hub.registry.listChangeRequests({ installationId: 'inst-cr-exp' }).find(c => c.id === expCr.body.id);
  assert.equal(crAfter.state, 'expired');

  // tickWave: soak anchored to continuous_healthy_since_ms (not backdated lastVerifiedAt), clears failed_target_digest, re-checks pause before batch N+1
  const dW1 = sha('wave-v1');
  const dW2 = sha('wave-v2');
  hub.registry.registerRelease({ archiveDigest: dW1, solution: 'waveapp', solutionVersion: '1.0.0', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: dW2, solution: 'waveapp', solutionVersion: '2.0.0', channel: 'release' });
  for (const id of ['w-canary', 'w-b1-ok', 'w-b1-paused']) {
    hub.registry.registerInstallation({
      installationId: id,
      customer: 'acme',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'waveapp',
      desiredSolutionVersion: '1.0.0',
      desiredArchiveDigest: dW1,
    });
    hub.registry.ingestReport(makeReport({
      installationId: id,
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: { solution: 'waveapp', solutionVersion: '1.0.0', archiveDigest: dW1 },
      health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
    }));
  }
  // Put a stale failedTargetDigest on w-b1-ok so advancing batch 1 must clear it
  hub.registry.db.prepare('UPDATE fleet_installations SET failed_target_digest=? WHERE installation_id=?').run(dW2, 'w-b1-ok');

  const wave = hub.registry.createWave({
    solution: 'waveapp',
    solutionVersion: '2.0.0',
    archiveDigest: dW2,
    channel: 'release',
    batchSizes: [1, 2],
    soakSeconds: 300,
    now: new Date(fakeNowMs),
  });
  const canaryId = wave.targets.find(x => x.batchIndex === 0).installationId;
  const batch1Ids = wave.targets.filter(x => x.batchIndex === 1).map(x => x.installationId);
  const pausedBatch1Id = batch1Ids.find(id => id !== 'w-b1-ok') ?? batch1Ids[0];
  const activeBatch1Id = batch1Ids.find(id => id !== pausedBatch1Id);

  // Pause one batch-1 target AFTER wave creation
  hub.registry.pause(pausedBatch1Id, 'maintenance_hold');

  // Canary reports dW2 healthy with a BACKDATED lastVerifiedAt (1 hour ago!) -> soak MUST NOT finish immediately!
  fakeNowMs += 10_000;
  hub.registry.ingestReport(makeReport({
    installationId: canaryId,
    reportedAt: new Date(fakeNowMs).toISOString(),
    actual: { solution: 'waveapp', solutionVersion: '2.0.0', archiveDigest: dW2 },
    health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs - 3600_000).toISOString() },
  }));
  const tickEarly = hub.registry.tickWave(wave.id, { now: new Date(fakeNowMs + 30_000) });
  assert.equal(tickEarly.currentBatch, 0, 'Backdated lastVerifiedAt must NOT prematurely satisfy soak');
  assert.equal(tickEarly.state, 'soaking');

  // Advance clock past 300s from continuousHealthySinceMs -> batch 1 launches!
  const tickAdvance = hub.registry.tickWave(wave.id, { now: new Date(fakeNowMs + 301_000) });
  assert.equal(tickAdvance.currentBatch, 1);
  assert.equal(hub.registry.statusOne(pausedBatch1Id).desired.archiveDigest, dW1, 'Paused batch-1 target must NOT receive wave desired digest');
  assert.equal(hub.registry.statusOne(activeBatch1Id).desired.archiveDigest, dW2, 'Healthy unpaused batch-1 target receives desired digest');
  if (activeBatch1Id === 'w-b1-ok') {
    assert.equal(hub.registry.statusOne('w-b1-ok').failedTargetDigest, null, 'Advancing batch must clear failed_target_digest');
    assert.ok(hub.registry.statusOne('w-b1-ok').resumeGeneration >= 1);
  }
});

// =============================================================================
// P1 #8: Hub RBAC Audit Integrity & Anti-Spoofing
// =============================================================================
test('P1 #8: Hub passes principal.id to all 11 mutating endpoints and blocks default-admin body spoofing', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v12-p1-8-'));
  const now = new Date('2026-12-20T12:00:00Z');
  const hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    operatorToken: 'default-admin-tok-p18-1234',
    principals: [
      { id: 'alice-op', role: 'operator', token: 'tok-alice-p18-123456' },
      { id: 'bob-app', role: 'approver', token: 'tok-bob-p18-12345678' },
    ],
    nowFn: () => now,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const d1 = sha('audit-v1');
  const d2 = sha('audit-v2');
  const dOv = sha('audit-ov');
  await apiFetch(baseUrl, 'tok-alice-p18-123456', '/api/v1/releases', { method: 'POST', body: JSON.stringify({ archiveDigest: d1, solution: 'eigos', solutionVersion: '1.0.0', channel: 'release' }) });
  await apiFetch(baseUrl, 'tok-alice-p18-123456', '/api/v1/releases', { method: 'POST', body: JSON.stringify({ archiveDigest: d2, solution: 'eigos', solutionVersion: '2.0.0', channel: 'release' }) });
  await apiFetch(baseUrl, 'tok-alice-p18-123456', '/api/v1/releases', { method: 'POST', body: JSON.stringify({ archiveDigest: dOv, solution: 'eigos-ov', solutionVersion: '1.0.0', kind: 'overlay', channel: 'release' }) });

  // Exercise all 11 mutating endpoints under named principals
  await apiFetch(baseUrl, 'tok-alice-p18-123456', '/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({ installationId: 'inst-audit', customer: 'acme', stage: 'production', channel: 'release', desiredSolution: 'eigos', desiredSolutionVersion: '1.0.0', desiredArchiveDigest: d1, requireApproval: true }),
  });
  await apiFetch(baseUrl, 'tok-alice-p18-123456', '/api/v1/installations/inst-audit/pause', { method: 'POST', body: JSON.stringify({ reason: 'check' }) });
  await apiFetch(baseUrl, 'tok-alice-p18-123456', '/api/v1/installations/inst-audit/resume', { method: 'POST', body: '{}' });
  await apiFetch(baseUrl, 'tok-alice-p18-123456', '/api/v1/installations/inst-audit/desired', { method: 'PUT', body: JSON.stringify({ desiredSolutionVersion: '2.0.0', desiredArchiveDigest: d2 }) });
  await apiFetch(baseUrl, 'tok-alice-p18-123456', '/api/v1/installations/inst-audit/window', { method: 'PUT', body: JSON.stringify({ window: { daysOfWeek: [6], startHour: 2, durationMinutes: 120 } }) });
  await apiFetch(baseUrl, 'tok-alice-p18-123456', '/api/v1/installations/inst-audit/overlay', { method: 'PUT', body: JSON.stringify({ overlayDigest: dOv }) });
  const ruleRes = await apiFetch(baseUrl, 'tok-alice-p18-123456', '/api/v1/channel-rules', { method: 'POST', body: JSON.stringify({ solution: 'eigos', fromChannel: 'dev', toChannel: 'rc' }) });
  await apiFetch(baseUrl, 'tok-alice-p18-123456', `/api/v1/channel-rules/${ruleRes.body.id}`, { method: 'DELETE' });
  await apiFetch(baseUrl, 'tok-bob-p18-12345678', '/api/v1/recalls', { method: 'POST', body: JSON.stringify({ archiveDigest: d1, reason: 'r' }) });
  await apiFetch(baseUrl, 'tok-bob-p18-12345678', `/api/v1/recalls/${d1}`, { method: 'DELETE' });
  const frzRes = await apiFetch(baseUrl, 'tok-bob-p18-12345678', '/api/v1/freezes', { method: 'POST', body: JSON.stringify({ scope: 'global', reason: 'f' }) });
  await apiFetch(baseUrl, 'tok-bob-p18-12345678', `/api/v1/freezes/${frzRes.body.id}`, { method: 'DELETE' });
  const waveRes = await apiFetch(baseUrl, 'tok-alice-p18-123456', '/api/v1/waves', { method: 'POST', body: JSON.stringify({ solution: 'eigos', solutionVersion: '2.0.0', archiveDigest: d2, channel: 'release', batchSizes: [1] }) });
  await apiFetch(baseUrl, 'tok-alice-p18-123456', `/api/v1/waves/${waveRes.body.id}/halt`, { method: 'POST', body: JSON.stringify({ reason: 'done' }) });

  const events = hub.registry.listEvents({ limit: 100 });
  const expectActor = (kind, actor) => {
    const ev = events.find(e => e.kind === kind);
    assert.ok(ev, `Expected event kind=${kind}`);
    assert.equal(ev.actor, actor, `Event ${kind} must record actor=${actor}, got ${ev.actor}`);
  };
  expectActor('registered', 'alice-op');
  expectActor('paused', 'alice-op');
  expectActor('resumed', 'alice-op');
  expectActor('desired_updated', 'alice-op');
  expectActor('window_updated', 'alice-op');
  expectActor('desired_overlay_updated', 'alice-op');
  expectActor('channel_rule_saved', 'alice-op');
  expectActor('channel_rule_deleted', 'alice-op');
  expectActor('recall_cleared', 'bob-app');
  expectActor('freeze_lifted', 'bob-app');
  expectActor('wave_created', 'alice-op');
  expectActor('wave_halted', 'alice-op');

  // Anti-spoofing: default-admin CANNOT spoof requestedBy/approver/createdBy via request body!
  const spoofCr = await apiFetch(baseUrl, 'default-admin-tok-p18-1234', '/api/v1/change-requests', {
    method: 'POST',
    body: JSON.stringify({ installationId: 'inst-audit', archiveDigest: d2, reason: 'spoof attempt', requestedBy: 'spoofed-alice' }),
  });
  assert.equal(spoofCr.status, 201);
  assert.equal(spoofCr.body.requestedBy, 'default-admin', 'default-admin must NOT spoof requestedBy');

  const spoofApp = await apiFetch(baseUrl, 'default-admin-tok-p18-1234', `/api/v1/change-requests/${spoofCr.body.id}/approve`, {
    method: 'POST',
    body: JSON.stringify({ approver: 'spoofed-bob' }),
  });
  assert.equal(spoofApp.status, 400);
  assert.match(spoofApp.body.error, /Self-approval prohibited/i);

  const spoofFrz = await apiFetch(baseUrl, 'default-admin-tok-p18-1234', '/api/v1/freezes', {
    method: 'POST',
    body: JSON.stringify({ scope: 'global', reason: 'spoof freeze', createdBy: 'spoofed-bob' }),
  });
  assert.equal(spoofFrz.status, 201);
  assert.equal(spoofFrz.body.createdBy, 'default-admin', 'default-admin must NOT spoof createdBy');
});

// =============================================================================
// P1 #9: SQLite/PG Parity, onEvent buffering, history() fields, PG statusOne error propagation, migration, overlay-config-only drift
// =============================================================================
test('P1 #9: SQLite onEvent commit buffering, history() actor/eventHash, PG statusOne error propagation, migration coverage, and overlay-config-only drift', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v12-p1-9-'));
  const observedEvents = [];
  const dbPath = join(dir, 'fleet.sqlite');
  const reg = new FleetRegistry(dbPath, { onEvent: ev => observedEvents.push(ev) });
  t.after(() => {
    try { reg.close(); } catch {}
    rmSync(dir, { recursive: true, force: true });
  });

  // 1. onEvent MUST NOT fire on rolled-back SQLite transactions
  const countBefore = observedEvents.length;
  assert.throws(() => reg._transaction(() => {
    reg._emitEvent('ghost-inst', 'should_not_fire', { x: 1 }, 'tester');
    throw new Error('forced_rollback');
  }), /forced_rollback/);
  assert.equal(observedEvents.length, countBefore, 'Rolled-back events must NEVER fire onEvent');

  // 2. history() includes actor & eventHash; recallRelease default actor is 'approver'
  const d1 = sha('p19-v1');
  reg.registerRelease({ archiveDigest: d1, solution: 'eigos', solutionVersion: '1.0.0', channel: 'release', sealed: true, sealedMetadata: { format: SEALED_BUNDLE_FORMAT, plaintextSha256: sha('pt') } });
  reg.registerInstallation({
    installationId: 'inst-p19',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: d1,
    autoTrackChannel: true,
    actor: 'init-op',
  });
  reg.upsertEntity('inst-p19', { entityId: 'ent-1', product: 'addon', kind: 'bundle', channel: 'release', configOverrides: { replicas: 3 } });
  reg.setChannelRule({ solution: 'eigos', fromChannel: 'dev', toChannel: 'rc' });
  reg.recallRelease({ archiveDigest: d1, reason: 'check default actor' });
  const hist = reg.history('inst-p19');
  assert.ok(hist.length >= 1);
  assert.equal(hist[0].actor, 'init-op');
  assert.match(hist[0].eventHash, /^[a-f0-9]{64}$/);
  const recallEvt = reg.listEvents({ limit: 20 }).find(e => e.kind === 'release_recalled');
  assert.equal(recallEvt.actor, 'approver');

  // Populate platform baseline + acceptance to verify migrate-sqlite-to-pg.mjs migrates them too
  const bl = reg.registerPlatformBaseline({
    baselineId: 'bl-mig-1',
    name: 'Mig Baseline',
    stage: 'production',
    channel: 'release',
    apollo: { version: '0.10.0' },
    foundry: { version: '1.0.0', engineDigest: sha('eng') },
    solutions: [{ solutionId: 'eigos', ontology: 'eigos', version: '1.0.0', ontologyRelease: sha('ont'), definitionDigest: sha('def'), runtimeId: sha('rt'), archiveDigest: d1 }],
    workflows: [{ ontology: 'eigos', workflowId: 'wf-1', name: 'Workflow 1', publishedRelease: sha('ont'), publishedRevision: 1, generation: '1' }],
  });
  reg.recordPlatformAcceptance('bl-mig-1', {
    baselineId: 'bl-mig-1',
    baselineDigest: bl.baselineDigest,
    workflowsVerified: { total: 1, matchedActiveRelease: 1, failed: 0 },
    realExecution: { executedCount: 1, passedCount: 1, failedCount: 0, beforeMetrics: { p95Ms: 100 }, afterMetrics: { p95Ms: 95 } },
    consumptionAndCost: { meteredCalls: 1, promptTokens: 10, completionTokens: 10, estimatedUsd: 0.01, ledgerDigest: sha('ledger') },
    invariantsPreserved: { approvalsPreserved: true, canceledTasksNotReplayed: true, rollbackVerified: true },
    independentReadback: { verifiedAt: '2026-12-20T12:00:00Z', servicesChecked: ['gateway'] },
  });

  // 3. Verify migrate-sqlite-to-pg.mjs copies fleet_entities, fleet_platform_baselines, fleet_platform_acceptances & new columns
  const insertedTables = new Map();
  const mockPg = {
    schema: 'apollo',
    async initialize() {},
    async _withTx(fn) {
      await fn({
        async query(sql, params) {
          const m = /INSERT INTO "apollo"\.([a-z_]+) \(([^)]+)\)/.exec(sql);
          if (m) {
            insertedTables.set(m[1], { cols: m[2].split(','), rows: [...(insertedTables.get(m[1])?.rows ?? []), params] });
          }
          return { rows: [] };
        },
      });
    },
    async verifyAuditChain() { return { valid: true, checked: 5 }; },
    async close() {},
  };
  const mig = await migrateSqliteToPostgres({ sqlitePath: dbPath, databaseUrl: 'postgres://mock/db', pgRegistry: mockPg });
  assert.equal(mig.migrated, true);
  assert.equal(mig.counts.fleet_entities, 1);
  assert.equal(mig.counts.fleet_platform_baselines, 1);
  assert.equal(mig.counts.fleet_platform_acceptances, 1);
  assert.ok(insertedTables.get('fleet_installations').cols.includes('resume_generation'));
  assert.ok(insertedTables.get('fleet_installations').cols.includes('suppression_windows_json'));
  assert.ok(insertedTables.get('fleet_installations').cols.includes('auto_track_channel'));
  assert.ok(insertedTables.get('fleet_installations').cols.includes('business_gate_json'));
  assert.ok(insertedTables.get('fleet_releases').cols.includes('sealed'));
  assert.ok(insertedTables.get('fleet_channel_rules').cols.includes('business_gate_json'));
  assert.ok(insertedTables.get('fleet_platform_baselines').cols.includes('readback_watermark_ms'));

  // 4. PG statusOne MUST NOT swallow DB errors inside a transaction (no 25P02 aborted-tx trap)
  const pgReg = new PgFleetRegistry('postgres://unused/db');
  pgReg._initialized = true;
  const mockClient = {
    async query(sql) {
      if (sql.includes('fleet_installations')) {
        return { rows: [{ installation_id: 'i1', customer: 'c', stage: 'production', channel: 'release', desired_solution: 'eigos', desired_solution_version: '1.0.0', desired_archive_digest: d1 }] };
      }
      if (sql.includes('fleet_releases')) {
        throw Object.assign(new Error('db_failure_in_tx'), { code: '40001' });
      }
      return { rows: [] };
    },
  };
  await assert.rejects(() => pgReg.statusOne('i1', mockClient), /db_failure_in_tx/);

  // 5. Overlay-config-only drift dispatches overlay directive AND preserves ovRel.kind ('function') on gate block!
  const hubDir = join(dir, 'ov-hub');
  const spoke = makeEd25519KeyPair();
  const now = new Date('2026-12-20T12:00:00Z');
  const hub = createApolloHubServer({
    dbPath: join(dir, 'ov.sqlite'),
    artifactDir: hubDir,
    operatorToken: 'tok-ov-1234567890',
    nowFn: () => now,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => { await hub.close(); });

  const dSol = sha('ov-sol-1');
  const dFn = sha('ov-fn-1');
  const dCfg1 = sha('ov-cfg-1');
  const dCfg2 = sha('ov-cfg-2');
  hub.registry.registerRelease({ archiveDigest: dSol, solution: 'eigos', solutionVersion: '1.0.0', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: dFn, solution: 'scorer', solutionVersion: '1.0.0', kind: 'function', channel: 'release' });
  hub.registry.registerInstallation({
    installationId: 'inst-ov',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: dSol,
    publicKeyPem: spoke.pub,
  });
  hub.registry.setDesiredOverlay({ installationId: 'inst-ov', overlayDigest: dFn, overlayConfigDigest: dCfg2 });

  // Report base solution in_sync AND overlayDigest === dFn, ONLY overlayConfigDigest differs (dCfg1 vs dCfg2)
  const hbCfgDrift = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-ov',
      reportedAt: now.toISOString(),
      actual: { solution: 'eigos', solutionVersion: '1.0.0', archiveDigest: dSol, overlayDigest: dFn, overlayConfigDigest: dCfg1 },
      health: { status: 'healthy', lastVerifiedAt: now.toISOString() },
    }, spoke.priv)),
  });
  assert.equal(hbCfgDrift.status, 200);
  assert.notEqual(hbCfgDrift.body.directive.action, 'noop', 'Overlay config-only drift MUST NOT return noop');
  assert.equal(hbCfgDrift.body.directive.kind, 'function', 'Must preserve function kind on overlay dispatch');
  assert.equal(hbCfgDrift.body.directive.overlayConfigDigest, dCfg2);

  // Trigger catch block (active global freeze) -> MUST preserve kind: 'function' (NOT hardcode 'overlay')!
  hub.registry.createFreeze({ scope: 'global', reason: 'freeze fn' });
  const hbFrozen = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-ov',
      reportedAt: new Date(now.getTime() + 1000).toISOString(),
      actual: { solution: 'eigos', solutionVersion: '1.0.0', archiveDigest: dSol, overlayDigest: dFn, overlayConfigDigest: dCfg1 },
      health: { status: 'healthy', lastVerifiedAt: now.toISOString() },
    }, spoke.priv)),
  });
  assert.equal(hbFrozen.body.directive.action, 'blocked');
  assert.equal(hbFrozen.body.directive.kind, 'function', 'Catch block MUST preserve ovRel.kind instead of hardcoding overlay');
});

// =============================================================================
// P2 #10: Multi-Entity CRUD + Config Overrides + Suppression Windows + IANA Timezone
// =============================================================================
test('P2 #10: Multi-entity CRUD & directive dispatch, config overrides digest, suppression windows, and IANA DST-aware timezones', async t => {
  // 1. IANA timezone (DST-aware America/New_York: EST UTC-5 in Jan vs EDT UTC-4 in Jul)
  const win = validateMaintenanceWindow({ daysOfWeek: [4], startHour: 2, durationMinutes: 120, timezone: 'America/New_York' });
  assert.equal(win.timezone, 'America/New_York');
  // 2026-01-15 is Thursday: 07:30 UTC == 02:30 EST (inside); 06:30 UTC == 01:30 EST (outside)
  assert.equal(isWithinMaintenanceWindow(win, new Date('2026-01-15T07:30:00Z')), true);
  assert.equal(isWithinMaintenanceWindow(win, new Date('2026-01-15T06:30:00Z')), false);
  // 2026-07-16 is Thursday: 06:30 UTC == 02:30 EDT (inside); 08:30 UTC == 04:30 EDT (outside)
  assert.equal(isWithinMaintenanceWindow(win, new Date('2026-07-16T06:30:00Z')), true);
  assert.equal(isWithinMaintenanceWindow(win, new Date('2026-07-16T08:30:00Z')), false);
  assert.throws(() => validateMaintenanceWindow({ daysOfWeek: [1], startHour: 1, durationMinutes: 60, timezone: 'Invalid/Zone' }));

  // 2. Suppression windows (recurring + absolute)
  const recSup = validateSuppressionWindow({ daysOfWeek: [1], startHour: 9, durationMinutes: 480, timezone: 'America/New_York', reason: 'peak_trading' });
  const absSup = validateSuppressionWindow({ startsAt: '2026-12-24T00:00:00Z', endsAt: '2026-12-26T00:00:00Z', reason: 'holiday_freeze' });
  assert.equal(isWithinSuppressionWindow([recSup, absSup], new Date('2026-01-19T15:00:00Z')), true); // Mon 10:00 EST
  assert.equal(isWithinSuppressionWindow([recSup, absSup], new Date('2026-01-19T23:00:00Z')), false); // Mon 18:00 EST
  assert.equal(isWithinSuppressionWindow([recSup, absSup], new Date('2026-12-25T12:00:00Z')), true); // Holiday

  // 3. Hub Multi-Entity CRUD + Config Overrides + Suppression Window Enforcement
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v12-p2-10-'));
  const artifactDir = join(dir, 'artifacts');
  const token = 'op-token-p210-123456';
  const spoke = makeEd25519KeyPair();
  let fakeNowMs = Date.parse('2026-12-20T12:00:00Z');
  const hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    artifactDir,
    operatorToken: token,
    nowFn: () => new Date(fakeNowMs),
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const stage = async (label) => {
    const buf = Buffer.from(`ent-${label}`);
    const d = sha(buf);
    await fetch(`${baseUrl}/api/v1/artifacts/${d}`, { method: 'PUT', headers: { authorization: `Bearer ${token}` }, body: buf });
    return d;
  };
  const dBase = await stage('base-1.0.0');
  const dEnt1 = await stage('addon-1.0.0');
  hub.registry.registerRelease({ archiveDigest: dBase, solution: 'eigos', solutionVersion: '1.0.0', channel: 'release' });
  hub.registry.registerRelease({ archiveDigest: dEnt1, solution: 'analytics', solutionVersion: '1.0.0', kind: 'bundle', channel: 'release' });
  hub.registry.registerInstallation({
    installationId: 'inst-ent',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: dBase,
    publicKeyPem: spoke.pub,
  });

  // POST entity with configOverrides -> computes deterministic configDigest
  const postEnt = await apiFetch(baseUrl, token, '/api/v1/installations/inst-ent/entities', {
    method: 'POST',
    body: JSON.stringify({
      entityId: 'analytics-primary',
      product: 'analytics',
      kind: 'bundle',
      channel: 'release',
      desiredVersion: '1.0.0',
      desiredDigest: dEnt1,
      configOverrides: { batchSize: 64, mode: 'fast' },
      autoTrackChannel: true,
    }),
  });
  assert.equal(postEnt.status, 201);
  assert.match(postEnt.body.configDigest, /^[a-f0-9]{64}$/);
  assert.equal((await apiFetch(baseUrl, token, '/api/v1/installations/inst-ent/entities')).body.length, 1);
  assert.equal((await apiFetch(baseUrl, token, '/api/v1/installations/inst-ent/entities/analytics-primary')).status, 200);

  // Base solution is in_sync, entity is missing -> Hub dispatches entity apply with configOverrides & configDigest!
  const hbEnt = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-ent',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: { solution: 'eigos', solutionVersion: '1.0.0', archiveDigest: dBase },
      health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
    }, spoke.priv)),
  });
  assert.equal(hbEnt.status, 200);
  assert.equal(hbEnt.body.directive.action, 'apply');
  assert.equal(hbEnt.body.directive.entityId, 'analytics-primary');
  assert.equal(hbEnt.body.directive.archiveDigest, dEnt1);
  assert.deepEqual(hbEnt.body.directive.configOverrides, { batchSize: 64, mode: 'fast' });
  assert.equal(hbEnt.body.directive.configDigest, postEnt.body.configDigest);
  assert.equal(hbEnt.body.directive.entities.length, 1);

  // Add active suppression window -> rollout is blocked AND suppressionWindows emitted on directive!
  const supRes = await apiFetch(baseUrl, token, '/api/v1/installations/inst-ent/suppression-windows', {
    method: 'PUT',
    body: JSON.stringify({ windows: [{ startsAt: '2026-12-20T11:00:00Z', endsAt: '2026-12-20T13:00:00Z', reason: 'peak_hours' }] }),
  });
  assert.equal(supRes.status, 200);
  fakeNowMs += 2000;
  const hbSup = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-ent',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: { solution: 'eigos', solutionVersion: '1.0.0', archiveDigest: dBase },
      health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
    }, spoke.priv)),
  });
  assert.equal(hbSup.body.directive.action, 'blocked');
  assert.match(hbSup.body.directive.reason, /suppression window/i);
  assert.equal(hbSup.body.directive.suppressionWindows.length, 1);

  // PUT & DELETE entity CRUD
  const putEnt = await apiFetch(baseUrl, token, '/api/v1/installations/inst-ent/entities/analytics-primary', {
    method: 'PUT',
    body: JSON.stringify({ product: 'analytics', kind: 'bundle', channel: 'release', desiredVersion: '1.0.0', desiredDigest: dEnt1, configOverrides: { batchSize: 128 } }),
  });
  assert.equal(putEnt.status, 200);
  assert.notEqual(putEnt.body.configDigest, postEnt.body.configDigest);
  assert.equal((await apiFetch(baseUrl, token, '/api/v1/installations/inst-ent/entities/analytics-primary', { method: 'DELETE' })).status, 200);
  assert.equal((await apiFetch(baseUrl, token, '/api/v1/installations/inst-ent/entities/analytics-primary')).status, 404);
});

// =============================================================================
// P2 #11: Autonomous Channel Auto-Planning in reconciler.mjs
// =============================================================================
test('P2 #11: Reconciler autonomously plans channel upgrades for autoTrackChannel installations & entities with CR/freeze/window/suppression gating', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v12-p2-11-'));
  let fakeNowMs = Date.parse('2026-12-20T12:00:00Z'); // Sunday 12:00 UTC
  const reg = new FleetRegistry(join(dir, 'fleet.sqlite'), { nowFn: () => new Date(fakeNowMs) });
  const reconciler = new ApolloReconciler({ registry: reg, hubId: 'hub-auto', nowFn: () => new Date(fakeNowMs) });
  t.after(() => {
    reg.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const d1 = sha('auto-1.0.0');
  const d2 = sha('auto-1.1.0');
  const dEnt1 = sha('auto-ent-1.0.0');
  const dEnt2 = sha('auto-ent-1.2.0');
  reg.registerRelease({ archiveDigest: d1, solution: 'eigos', solutionVersion: '1.0.0', channel: 'release', migration: { mode: 'online' } });
  reg.registerRelease({ archiveDigest: d2, solution: 'eigos', solutionVersion: '1.1.0', channel: 'release', migration: { mode: 'online' } });
  reg.registerRelease({ archiveDigest: dEnt1, solution: 'addon', solutionVersion: '1.0.0', kind: 'bundle', channel: 'release', migration: { mode: 'online' } });
  reg.registerRelease({ archiveDigest: dEnt2, solution: 'addon', solutionVersion: '1.2.0', kind: 'bundle', channel: 'release', migration: { mode: 'online' } });

  // 1. Direct auto-tracking installation (no CR required) + auto-tracking entity
  reg.registerInstallation({
    installationId: 'auto-direct',
    customer: 'acme',
    stage: 'staging',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: d1,
    autoTrackChannel: true,
  });
  reg.upsertEntity('auto-direct', {
    entityId: 'ent-auto',
    product: 'addon',
    kind: 'bundle',
    channel: 'release',
    desiredVersion: '1.0.0',
    desiredDigest: dEnt1,
    autoTrackChannel: true,
  });
  // Active suppression window blocks auto-planning on first tick
  reg.setSuppressionWindows('auto-direct', [{ startsAt: '2026-12-20T11:00:00Z', endsAt: '2026-12-20T13:00:00Z', reason: 'quiet_hours' }]);

  // 2. Approval-gated auto-tracking installation
  reg.registerInstallation({
    installationId: 'auto-cr',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: d1,
    requireApproval: true,
    autoTrackChannel: true,
  });

  const tick1 = await reconciler.reconcileTick({ now: new Date(fakeNowMs) });
  // auto-direct deferred by suppression window
  assert.equal(reg.statusOne('auto-direct').desired.archiveDigest, d1);
  assert.equal(reg.getEntity('auto-direct', 'ent-auto').desiredDigest, dEnt1);
  // auto-cr created ONE pending CR without mutating desired yet
  assert.equal(reg.statusOne('auto-cr').desired.archiveDigest, d1);
  const crs1 = reg.listChangeRequests({ installationId: 'auto-cr', state: 'pending' });
  assert.equal(crs1.length, 1);
  assert.equal(crs1[0].archiveDigest, d2);
  assert.equal(tick1.autoCreatedChangeRequests.length, 1);

  // Repeat tick -> MUST NOT create duplicate CR!
  const tick2 = await reconciler.reconcileTick({ now: new Date(fakeNowMs + 1000) });
  assert.equal(reg.listChangeRequests({ installationId: 'auto-cr', state: 'pending' }).length, 1);
  assert.equal(tick2.autoCreatedChangeRequests.length, 0);

  // Approve CR and move past suppression window -> BOTH auto-direct (+ entity) AND auto-cr advance to new releases!
  reg.approveChangeRequest(crs1[0].id, { approver: 'bob-approver', now: new Date(fakeNowMs + 2000) });
  fakeNowMs = Date.parse('2026-12-20T14:00:00Z');
  const tick3 = await reconciler.reconcileTick({ now: new Date(fakeNowMs) });
  assert.equal(reg.statusOne('auto-direct').desired.archiveDigest, d2);
  assert.equal(reg.getEntity('auto-direct', 'ent-auto').desiredDigest, dEnt2);
  assert.equal(reg.statusOne('auto-cr').desired.archiveDigest, d2);
  assert.ok(tick3.autoPlannedUpgrades.length >= 3);
});

// =============================================================================
// P2 #12: License Enforcement + Sealed Bundles + Platform Baseline Business Gates
// =============================================================================
test('P2 #12a: Hub fail-closed license enforcement (missing, expired read-only, valid + maxInstallations entitlement)', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v12-p2-12a-'));
  const licKey = generateLicenseKeyPair('lic-k1');
  const spoke = makeEd25519KeyPair();
  const token = 'op-lic-1234567890';
  const now = new Date('2026-12-20T12:00:00Z');
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  // 1. Missing license with licenseRequired=true -> fail-closed 403 on API + blocked Spoke apply, recall still allowed!
  const hubMissing = createApolloHubServer({
    dbPath: join(dir, 'missing.sqlite'),
    operatorToken: token,
    licenseRequired: true,
    licensePublicKeys: licKey.publicKeyPem,
    nowFn: () => now,
  });
  const mListen = await hubMissing.start(0, '127.0.0.1');
  const mUrl = `http://127.0.0.1:${mListen.port}`;
  t.after(async () => { await hubMissing.close(); });

  assert.equal((await apiFetch(mUrl, token, '/api/v1/license')).status, 200);
  assert.equal((await apiFetch(mUrl, token, '/api/v1/whoami')).status, 200);
  const blockedGet = await apiFetch(mUrl, token, '/api/v1/installations');
  assert.equal(blockedGet.status, 403);
  assert.equal(blockedGet.body.code, 'license_invalid');

  // Seed directly in registry to test Spoke heartbeat under missing license
  const d1 = sha('lic-v1');
  const d2 = sha('lic-v2');
  hubMissing.registry.registerRelease({ archiveDigest: d1, solution: 'eigos', solutionVersion: '1.0.0', channel: 'release' });
  hubMissing.registry.registerRelease({ archiveDigest: d2, solution: 'eigos', solutionVersion: '2.0.0', channel: 'release' });
  hubMissing.registry.registerInstallation({
    installationId: 'inst-lic',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '2.0.0',
    desiredArchiveDigest: d2,
    publicKeyPem: spoke.pub,
  });
  const hbLicBlocked = await apiFetch(mUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-lic',
      reportedAt: now.toISOString(),
      actual: { solution: 'eigos', solutionVersion: '1.0.0', archiveDigest: d1 },
      health: { status: 'healthy', lastVerifiedAt: now.toISOString() },
    }, spoke.priv)),
  });
  assert.equal(hbLicBlocked.body.directive.action, 'blocked');
  assert.match(hbLicBlocked.body.directive.reason, /license_invalid/i);

  // 2. Expired license -> read-only degradation (GET 200, POST 403 license_read_only)
  const expiredLic = issueLicense({
    customer: 'acme',
    tenantId: 't-acme',
    edition: 'commercial',
    issuedAt: '2026-01-01T00:00:00Z',
    notBefore: '2026-01-01T00:00:00Z',
    expiresAt: '2026-06-01T00:00:00Z',
    gracePeriodHours: 0,
  }, licKey.privateKeyPem, 'lic-k1');
  const hubExp = createApolloHubServer({
    dbPath: join(dir, 'expired.sqlite'),
    operatorToken: token,
    licenseRequired: true,
    license: expiredLic,
    licensePublicKeys: licKey.publicKeyPem,
    nowFn: () => now,
  });
  const eListen = await hubExp.start(0, '127.0.0.1');
  const eUrl = `http://127.0.0.1:${eListen.port}`;
  t.after(async () => { await hubExp.close(); });

  assert.equal((await apiFetch(eUrl, token, '/api/v1/installations')).status, 200, 'Expired license allows read-only GET');
  const mutExp = await apiFetch(eUrl, token, '/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({ installationId: 'i1', customer: 'acme', stage: 'production', channel: 'release', desiredSolution: 'eigos', desiredSolutionVersion: '1.0.0' }),
  });
  assert.equal(mutExp.status, 403);
  assert.equal(mutExp.body.code, 'license_read_only');

  // 3. Valid license with maxInstallations: 1 entitlement
  const validLic = issueLicense({
    customer: 'acme',
    tenantId: 't-acme',
    edition: 'enterprise',
    issuedAt: '2026-01-01T00:00:00Z',
    notBefore: '2026-01-01T00:00:00Z',
    expiresAt: '2027-01-01T00:00:00Z',
    entitlements: { maxInstallations: 1 },
  }, licKey.privateKeyPem, 'lic-k1');
  const hubVal = createApolloHubServer({
    dbPath: join(dir, 'valid.sqlite'),
    operatorToken: token,
    licenseRequired: true,
    license: validLic,
    licensePublicKeys: licKey.publicKeyPem,
    nowFn: () => now,
  });
  const vListen = await hubVal.start(0, '127.0.0.1');
  const vUrl = `http://127.0.0.1:${vListen.port}`;
  t.after(async () => { await hubVal.close(); });

  assert.equal((await apiFetch(vUrl, token, '/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({ installationId: 'i1', customer: 'acme', stage: 'production', channel: 'release', desiredSolution: 'eigos', desiredSolutionVersion: '1.0.0' }),
  })).status, 201);
  const secondInst = await apiFetch(vUrl, token, '/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({ installationId: 'i2', customer: 'acme', stage: 'production', channel: 'release', desiredSolution: 'eigos', desiredSolutionVersion: '1.0.0' }),
  });
  assert.equal(secondInst.status, 403);
  assert.equal(secondInst.body.code, 'license_entitlement_exceeded');
});

test('P2 #12b: Hub sealed bundle upload, catalog auto-detection, directive flags, and Spoke artifact sealed headers', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v12-p2-12b-'));
  const artifactDir = join(dir, 'artifacts');
  const token = 'op-sealed-12345678';
  const pubKey = makeEd25519KeyPair();
  const recipient = generateRecipientKeyPair('tenant-acme-rcpt');
  const spoke = makeEd25519KeyPair();
  const now = new Date('2026-12-20T12:00:00Z');
  const hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    artifactDir,
    operatorToken: token,
    nowFn: () => now,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const plaintext = Buffer.from('fake-tarball-plaintext-payload-for-sealed-bundle');
  const plaintextSha = sha(plaintext);
  const sealed = sealBundle(plaintext, {
    recipients: [{ recipientId: recipient.recipientId, publicKeyPem: recipient.publicKeyPem }],
    publisherPrivateKeyPem: pubKey.priv,
    publisherKeyId: 'pub-1',
    customer: 'acme',
    tenantId: 't-acme',
    product: 'eigos',
    version: '1.0.0',
  });
  const sealedBytes = sealed.bundle;
  const sealedDigest = sha(sealedBytes);

  // Upload sealed bundle -> Hub detects MDNSB1 magic, stores .mdn-sealed, returns sealed metadata
  const upRes = await fetch(`${baseUrl}/api/v1/artifacts/${sealedDigest}`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${token}` },
    body: sealedBytes,
  });
  assert.equal(upRes.status, 201);
  const upBody = await upRes.json();
  assert.equal(upBody.sealed, true);
  assert.equal(upBody.sealedFormat, SEALED_BUNDLE_FORMAT);
  assert.equal(upBody.plaintextSha256, plaintextSha);

  // Register release -> auto-populates sealed=true & sealedMetadata.plaintextSha256
  const relRes = await apiFetch(baseUrl, token, '/api/v1/releases', {
    method: 'POST',
    body: JSON.stringify({ archiveDigest: sealedDigest, solution: 'eigos', solutionVersion: '1.0.0', channel: 'release' }),
  });
  assert.equal(relRes.status, 201);
  assert.equal(relRes.body.sealed, true);
  assert.equal(relRes.body.sealedMetadata.plaintextSha256, plaintextSha);

  hub.registry.registerInstallation({
    installationId: 'inst-sealed',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: sealedDigest,
    publicKeyPem: spoke.pub,
  });

  // Heartbeat directive carries sealed: true and plaintextSha256
  const hb = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'inst-sealed',
      reportedAt: now.toISOString(),
      actual: { solution: 'eigos', solutionVersion: '0.9.0', archiveDigest: sha('old') },
      health: { status: 'healthy', lastVerifiedAt: now.toISOString() },
    }, spoke.priv)),
  });
  assert.equal(hb.body.directive.action, 'apply');
  assert.equal(hb.body.directive.sealed, true);
  assert.equal(hb.body.directive.plaintextSha256, plaintextSha);

  // Authorized Spoke download receives sealed headers and exact bytes
  const dl = await fetch(`${baseUrl}/spoke/v1/artifacts/${sealedDigest}`, {
    headers: signSpokeArtifactHeaders('inst-sealed', sealedDigest, spoke.priv, now),
  });
  assert.equal(dl.status, 200);
  assert.equal(dl.headers.get('content-type'), 'application/vnd.mdn.sealed-bundle+octet-stream');
  assert.equal(dl.headers.get('x-apollo-sealed'), 'true');
  assert.equal(dl.headers.get('x-apollo-sealed-format'), SEALED_BUNDLE_FORMAT);
  assert.equal(dl.headers.get('x-apollo-plaintext-sha256'), plaintextSha);
  assert.deepEqual(Buffer.from(await dl.arrayBuffer()), sealedBytes);
});

test('P2 #12c: Pinned platform-baseline business gates enforce promotion (reconciler + API), negative evidence invalidation, and Spoke directive gating', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v12-p2-12c-'));
  const artifactDir = join(dir, 'artifacts');
  const token = 'op-gate-1234567890';
  const spoke = makeEd25519KeyPair();
  let fakeNowMs = Date.parse('2026-12-20T12:00:00Z');
  const hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    artifactDir,
    operatorToken: token,
    nowFn: () => new Date(fakeNowMs),
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const buf = Buffer.from('gated-release-2.0.0');
  const dTarget = sha(buf);
  await fetch(`${baseUrl}/api/v1/artifacts/${dTarget}`, { method: 'PUT', headers: { authorization: `Bearer ${token}` }, body: buf });
  const ontRel = sha('ont-release-2');

  hub.registry.registerRelease({ archiveDigest: dTarget, solution: 'eigos', solutionVersion: '2.0.0', channel: 'rc' });

  const bl = hub.registry.registerPlatformBaseline({
    baselineId: 'bl-prod-2',
    name: 'Prod Baseline 2.0',
    stage: 'production',
    channel: 'release',
    apollo: { version: '0.10.0' },
    foundry: { version: '1.0.0', engineDigest: sha('eng-1') },
    solutions: [{ solutionId: 'eigos', ontology: 'eigos', version: '2.0.0', ontologyRelease: ontRel, definitionDigest: sha('def-2'), runtimeId: sha('rt-2'), archiveDigest: dTarget }],
    workflows: [{ ontology: 'eigos', workflowId: 'wf-core', name: 'Core Workflow', publishedRelease: ontRel, publishedRevision: 1, generation: '1' }],
  });

  const businessGate = {
    baselineId: 'bl-prod-2',
    baselineDigest: bl.baselineDigest,
    scope: 'production_isolated_acceptance',
    maxAgeSeconds: 3600,
    maxP95Ratio: 1.2,
    requiredServices: ['gateway', 'worker'],
  };

  // Channel rule rc -> release pinned to businessGate
  hub.registry.setChannelRule({
    solution: 'eigos',
    fromChannel: 'rc',
    toChannel: 'release',
    minHealthyInstallations: 1,
    soakSeconds: 60,
    businessGate,
  });

  // RC installation soaking on dTarget
  hub.registry.registerInstallation({
    installationId: 'stg-1',
    customer: 'acme',
    stage: 'staging',
    channel: 'rc',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '2.0.0',
    desiredArchiveDigest: dTarget,
  });
  hub.registry.ingestReport(makeReport({
    installationId: 'stg-1',
    stage: 'staging',
    reportedAt: new Date(fakeNowMs).toISOString(),
    actual: { solution: 'eigos', solutionVersion: '2.0.0', archiveDigest: dTarget },
    health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
  }));

  // 1. Before acceptance: reconciler promotion AND operator API promotion are BOTH blocked (409)!
  fakeNowMs += 120_000;
  const tickBlocked = await hub.reconciler.reconcileTick({ now: new Date(fakeNowMs) });
  assert.equal(tickBlocked.autoPromotedReleases.length, 0);
  assert.equal(tickBlocked.blockedPromotions.length, 1);
  const promBlocked = await apiFetch(baseUrl, token, `/api/v1/releases/${dTarget}/promote`, {
    method: 'POST',
    body: JSON.stringify({ toChannel: 'release' }),
  });
  assert.equal(promBlocked.status, 409);
  assert.equal(promBlocked.body.code, 'promotion_blocked');

  // 2. Record valid acceptance -> passes!
  const makeAcceptance = (verifiedAtIso, runSuffix, failedCount = 0) => ({
    baselineId: 'bl-prod-2',
    baselineDigest: bl.baselineDigest,
    scope: 'production_isolated_acceptance',
    workflowsVerified: { total: 1, matchedActiveRelease: failedCount === 0 ? 1 : 0, failed: failedCount },
    realExecution: {
      executedCount: 1,
      passedCount: failedCount === 0 ? 1 : 0,
      failedCount,
      beforeMetrics: { p95Ms: 100 },
      afterMetrics: { p95Ms: 110 },
      runs: [{
        ontology: 'eigos',
        workflowId: 'wf-core',
        publishedRelease: ontRel,
        publishedRevision: 1,
        generation: '1',
        runId: `run-${runSuffix}`,
        consumerReceiptDigest: sha(`rcpt-${runSuffix}`),
      }],
    },
    consumptionAndCost: { meteredCalls: 1, promptTokens: 50, completionTokens: 20, estimatedUsd: 0.02, ledgerDigest: sha(`ledger-${runSuffix}`) },
    invariantsPreserved: { approvalsPreserved: true, canceledTasksNotReplayed: true, rollbackVerified: true },
    independentReadback: { verifiedAt: verifiedAtIso, servicesChecked: ['gateway', 'worker'] },
  });

  const t1Iso = new Date(fakeNowMs - 10_000).toISOString();
  const acc1 = await apiFetch(baseUrl, token, '/api/v1/platform/baselines/bl-prod-2/acceptance', {
    method: 'POST',
    body: JSON.stringify(makeAcceptance(t1Iso, '1', 0)),
  });
  assert.equal(acc1.status, 201);

  // 3. Negative evidence at t2 > t1 invalidates previous acceptance AND advances watermark!
  const t2Iso = new Date(fakeNowMs - 5_000).toISOString();
  const negAcc = await apiFetch(baseUrl, token, '/api/v1/platform/baselines/bl-prod-2/acceptance', {
    method: 'POST',
    body: JSON.stringify(makeAcceptance(t2Iso, '2', 1)),
  });
  assert.equal(negAcc.status, 400);
  assert.equal(hub.registry.getPlatformBaseline('bl-prod-2').status, 'registered');
  assert.equal(hub.registry.getPlatformBaseline('bl-prod-2').latestAcceptanceId ?? null, null);

  // Replaying older t1 evidence MUST be rejected (monotonic readback watermark)!
  const replayOld = await apiFetch(baseUrl, token, '/api/v1/platform/baselines/bl-prod-2/acceptance', {
    method: 'POST',
    body: JSON.stringify(makeAcceptance(t1Iso, 'replay', 0)),
  });
  assert.equal(replayOld.status, 400);

  // 4. Production installation with pinned businessGate blocks Spoke directive while baseline is rejected!
  hub.registry.registerInstallation({
    installationId: 'prod-gated',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '2.0.0',
    desiredArchiveDigest: dTarget,
    publicKeyPem: spoke.pub,
  });
  assert.equal((await apiFetch(baseUrl, token, '/api/v1/installations/prod-gated/business-gate', {
    method: 'PUT',
    body: JSON.stringify({ businessGate }),
  })).status, 200);

  const hbGateBlocked = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'prod-gated',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: { solution: 'eigos', solutionVersion: '1.0.0', archiveDigest: sha('old-1') },
      health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
    }, spoke.priv)),
  });
  assert.equal(hbGateBlocked.body.directive.action, 'blocked');
  assert.match(hbGateBlocked.body.directive.reason, /platform_baseline_gate_blocked/i);

  // 5. Submit fresh passing acceptance at t3 > t2 -> reconciler promotes staging->release AND prod-gated Spoke directive unblocks!
  const t3Iso = new Date(fakeNowMs).toISOString();
  const acc3 = await apiFetch(baseUrl, token, '/api/v1/platform/baselines/bl-prod-2/acceptance', {
    method: 'POST',
    body: JSON.stringify(makeAcceptance(t3Iso, '3', 0)),
  });
  assert.equal(acc3.status, 201);

  const tickProm = await hub.reconciler.reconcileTick({ now: new Date(fakeNowMs + 1000) });
  assert.equal(tickProm.autoPromotedReleases.length, 1);
  assert.equal(hub.registry.getRelease(dTarget).channel, 'release');

  fakeNowMs += 2000;
  const hbGatePass = await apiFetch(baseUrl, null, '/spoke/v1/heartbeat', {
    method: 'POST',
    body: JSON.stringify(signSpokeReport({
      installationId: 'prod-gated',
      reportedAt: new Date(fakeNowMs).toISOString(),
      actual: { solution: 'eigos', solutionVersion: '1.0.0', archiveDigest: sha('old-1') },
      health: { status: 'healthy', lastVerifiedAt: new Date(fakeNowMs).toISOString() },
    }, spoke.priv)),
  });
  assert.equal(hbGatePass.body.directive.action, 'apply');
  assert.equal(hbGatePass.body.directive.archiveDigest, dTarget);
});
