import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { FleetRegistry } from '../fleet.mjs';
import { isWithinMaintenanceWindow } from '../governance.mjs';
import { signReleaseAttestation, verifyReleaseAttestation, verifySignedArchive } from '../signing.mjs';
import { solveUpgradePlan } from '../solver.mjs';

const sha = s => createHash('sha256').update(s).digest('hex');

test('Supply-chain Ed25519 release signing verifies valid archives and rejects tampering or unknown keys', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'mdn-apollo-sign-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const pubKeyPair = generateKeyPairSync('ed25519');
  const otherPair = generateKeyPairSync('ed25519');
  const privPem = pubKeyPair.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pubPem = pubKeyPair.publicKey.export({ type: 'spki', format: 'pem' });
  const otherPubPem = otherPair.publicKey.export({ type: 'spki', format: 'pem' });

  const archive = join(dir, 'eigos.tgz');
  writeFileSync(archive, 'immutable-bytes-v0.2.0');
  const digest = sha('immutable-bytes-v0.2.0');

  const attestation = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '0.2.0',
    kind: 'solution',
    archiveDigest: digest,
    channel: 'release',
    foundryVersion: '0.12.0',
    dependencies: { 'mdn-foundry': '>=0.12.0 <1.0.0' },
  }, privPem, 'ci-key-2026');

  assert.equal(verifyReleaseAttestation(attestation, { 'ci-key-2026': pubPem }).valid, true);
  assert.equal(verifyReleaseAttestation(attestation, { 'ci-key-2026': otherPubPem }).valid, false);
  assert.equal((await verifySignedArchive(archive, attestation, pubPem)).valid, true);

  // Tamper archive bytes -> digest mismatch
  writeFileSync(archive, 'tampered-bytes');
  const tampered = await verifySignedArchive(archive, attestation, pubPem);
  assert.equal(tampered.valid, false);
  assert.match(tampered.reason, /archive_digest_mismatch/);
});

test('Multi-product dependency constraint solver orders engine -> solution -> overlay -> function and detects cycles/recalls', t => {
  const dir = mkdtempSync(join(tmpdir(), 'mdn-apollo-solver-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const registry = new FleetRegistry(join(dir, 'fleet.sqlite'));
  t.after(() => registry.close());

  const dFoundry012 = sha('mdn-foundry-0.12.0');
  const dFoundry013Bad = sha('mdn-foundry-0.13.0');
  const dWasm10 = sha('wasm-pricing-1.0.0');
  const dEigos03 = sha('eigos-0.3.0');
  const dOverlay11 = sha('cust-a-overlay-1.1.0');

  registry.registerRelease({
    archiveDigest: dFoundry012,
    solution: 'mdn-foundry',
    solutionVersion: '0.12.0',
    kind: 'engine',
    channel: 'release',
    migration: { mode: 'maintenance', reversible: false, minFromVersion: '0.11.0' },
  });
  registry.registerRelease({
    archiveDigest: dFoundry013Bad,
    solution: 'mdn-foundry',
    solutionVersion: '0.13.0',
    kind: 'engine',
    channel: 'release',
  });
  registry.recallRelease({ archiveDigest: dFoundry013Bad, reason: 'regression_in_0_13' });

  registry.registerRelease({
    archiveDigest: dWasm10,
    solution: 'wasm-pricing',
    solutionVersion: '1.0.0',
    kind: 'function',
    channel: 'release',
    dependencies: { 'mdn-foundry': '>=0.12.0 <1.0.0' },
    migration: { mode: 'online', reversible: true },
  });
  registry.registerRelease({
    archiveDigest: dEigos03,
    solution: 'eigos',
    solutionVersion: '0.3.0',
    kind: 'solution',
    channel: 'release',
    dependencies: { 'mdn-foundry': '>=0.12.0 <1.0.0', 'wasm-pricing': '^1.0.0' },
    migration: { mode: 'online', reversible: true },
  });
  registry.registerRelease({
    archiveDigest: dOverlay11,
    solution: 'cust-a-overlay',
    solutionVersion: '1.1.0',
    kind: 'overlay',
    channel: 'release',
    dependencies: { eigos: '^0.3.0' },
    migration: { mode: 'online', reversible: true },
  });

  registry.registerInstallation({
    installationId: 'cust-a-prod',
    customer: 'customer-a',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'cust-a-overlay',
    desiredSolutionVersion: '1.0.0',
    components: {
      'mdn-foundry': { version: '0.11.1' },
      eigos: { version: '0.2.0' },
      'cust-a-overlay': { version: '1.0.0' },
    },
  });

  const plan = registry.solvePlan('cust-a-prod', { targetProduct: 'cust-a-overlay', targetVersion: '^1.1.0' });
  assert.equal(plan.upToDate, false);
  assert.equal(plan.requiresMaintenanceWindow, true);
  // Topological order: mdn-foundry (skips recalled 0.13.0, picks 0.12.0) -> wasm-pricing -> eigos -> cust-a-overlay
  assert.deepEqual(plan.steps.map(s => `${s.product}@${s.toVersion}`), [
    'mdn-foundry@0.12.0',
    'wasm-pricing@1.0.0',
    'eigos@0.3.0',
    'cust-a-overlay@1.1.0',
  ]);

  // Cycle detection
  assert.throws(() => solveUpgradePlan({
    targetProduct: 'a',
    targetVersion: '1.0.0',
    channel: 'release',
    catalog: [
      { solution: 'a', solutionVersion: '1.0.0', archiveDigest: sha('a1'), channel: 'release', dependencies: { b: '1.0.0' } },
      { solution: 'b', solutionVersion: '1.0.0', archiveDigest: sha('b1'), channel: 'release', dependencies: { a: '1.0.0' } },
    ],
  }), /Cyclic product dependency/);
});

test('Declarative governance enforces maintenance windows (including timezone & midnight wrap), freezes, and dual-approval change requests', t => {
  // Timezone +08:00, Saturday 23:00 for 180 min -> wraps into Sunday 02:00 local time
  const win = { daysOfWeek: [6], startHour: 23, startMinute: 0, durationMinutes: 180, timezoneOffsetMinutes: 480, enforceForAll: false };
  // 2026-12-05 is Saturday. Saturday 23:30 UTC+8 = 2026-12-05T15:30:00Z
  assert.equal(isWithinMaintenanceWindow(win, '2026-12-05T15:30:00Z'), true);
  // Sunday 01:30 UTC+8 = 2026-12-05T17:30:00Z (wrapped past midnight!)
  assert.equal(isWithinMaintenanceWindow(win, '2026-12-05T17:30:00Z'), true);
  // Sunday 02:30 UTC+8 = 2026-12-05T18:30:00Z (outside window)
  assert.equal(isWithinMaintenanceWindow(win, '2026-12-05T18:30:00Z'), false);

  const dir = mkdtempSync(join(tmpdir(), 'mdn-apollo-gov-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const registry = new FleetRegistry(join(dir, 'fleet.sqlite'));
  t.after(() => registry.close());

  const dMaint = sha('eigos-maint');
  const dOnline = sha('eigos-online');
  registry.registerRelease({
    archiveDigest: dMaint,
    solution: 'eigos',
    solutionVersion: '0.3.0',
    channel: 'release',
    migration: { mode: 'maintenance', reversible: false },
  });
  registry.registerRelease({
    archiveDigest: dOnline,
    solution: 'eigos',
    solutionVersion: '0.3.1',
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  });

  registry.registerInstallation({
    installationId: 'ent-prod',
    customer: 'enterprise-1',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '0.3.0',
    desiredArchiveDigest: dMaint,
    requireApproval: true,
    minApprovals: 2,
    maintenanceWindow: win,
  });

  // 1. Outside maintenance window -> maintenance release blocked
  assert.throws(() => registry.checkGate('ent-prod', { archiveDigest: dMaint, now: '2026-12-05T18:30:00Z' }), /outside maintenance window/);

  // 2. Inside maintenance window, but no approved CR -> blocked
  assert.throws(() => registry.checkGate('ent-prod', { archiveDigest: dMaint, now: '2026-12-05T15:30:00Z' }), /requires an approved change request/);

  // 3. Create CR with minApprovals=2: self-approval rejected, duplicate approver rejected, 2 distinct approvers unlocks!
  const cr = registry.createChangeRequest({
    installationId: 'ent-prod',
    archiveDigest: dMaint,
    reason: 'Scheduled Q4 upgrade',
    requestedBy: 'alice',
  });
  assert.equal(cr.state, 'pending');
  assert.throws(() => registry.approveChangeRequest(cr.id, { approver: 'alice' }), /Self-approval prohibited/);
  const afterOne = registry.approveChangeRequest(cr.id, { approver: 'bob', comment: 'LGTM' });
  assert.equal(afterOne.state, 'pending');
  assert.throws(() => registry.approveChangeRequest(cr.id, { approver: 'bob' }), /already approved/);
  const afterTwo = registry.approveChangeRequest(cr.id, { approver: 'carol', comment: 'Approved' });
  assert.equal(afterTwo.state, 'approved');

  // Inside window + approved CR -> allowed!
  assert.equal(registry.checkGate('ent-prod', { archiveDigest: dMaint, now: '2026-12-05T15:30:00Z' }).allowed, true);

  // Online migration passes even OUTSIDE maintenance window (once CR approved; minApprovals cannot be weakened below installation's 2)
  const crOnline = registry.createChangeRequest({
    installationId: 'ent-prod',
    archiveDigest: dOnline,
    reason: 'Hotfix online rollout',
    requestedBy: 'alice',
    minApprovals: 1,
  });
  assert.equal(crOnline.minApprovals, 2);
  registry.approveChangeRequest(crOnline.id, { approver: 'bob' });
  registry.approveChangeRequest(crOnline.id, { approver: 'carol' });
  assert.equal(registry.checkGate('ent-prod', { archiveDigest: dOnline, now: '2026-12-05T18:30:00Z' }).allowed, true);

  // 4. Global or customer freeze immediately blocks even approved online rollouts
  const freeze = registry.createFreeze({ scope: 'customer:enterprise-1', reason: 'Peak holiday freeze', createdBy: 'ops' });
  assert.throws(() => registry.checkGate('ent-prod', { archiveDigest: dOnline, now: '2026-12-05T15:30:00Z' }), /active customer:enterprise-1 freeze/);
  registry.liftFreeze(freeze.id);
  assert.equal(registry.checkGate('ent-prod', { archiveDigest: dOnline, now: '2026-12-05T15:30:00Z' }).allowed, true);
});
