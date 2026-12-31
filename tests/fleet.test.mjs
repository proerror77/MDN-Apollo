import { testDatabase } from './postgres.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

test('Apollo Fleet Registry tracks two isolated customer installations, verifies signatures, detects drift, and isolates pause gates', t => {
  const dir = mkdtempSync(join(tmpdir(), 'mdn-fleet-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const db = testDatabase(t);

  const keyA = generateKeyPairSync('ed25519');
  const keyB = generateKeyPairSync('ed25519');
  const privA = join(dir, 'cust-a.priv.pem');
  const pubA = join(dir, 'cust-a.pub.pem');
  const privB = join(dir, 'cust-b.priv.pem');
  const pubB = join(dir, 'cust-b.pub.pem');
  writeFileSync(privA, keyA.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  writeFileSync(pubA, keyA.publicKey.export({ type: 'spki', format: 'pem' }));
  writeFileSync(privB, keyB.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  writeFileSync(pubB, keyB.publicKey.export({ type: 'spki', format: 'pem' }));

  const sha = text => createHash('sha256').update(text).digest('hex');
  const digest110 = sha('mdn-crm-1.1.0');
  const digest120 = sha('mdn-crm-1.2.0');

  const fleet = (...args) => JSON.parse(
    execFileSync(process.execPath, ['fleet.mjs', args[0], '--database-url', db.databaseUrl, '--pg-schema', db.pgSchema, ...args.slice(1)], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }),
  );
  const makeReport = (...args) => JSON.parse(
    execFileSync(process.execPath, ['fleet-report.mjs', ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }),
  );

  // Register Customer A (release channel, desired 1.1.0) and Customer B (rc channel, desired 1.2.0)
  const regA = fleet(
    'register-installation',
    '--installation-id=cust-a-prod',
    '--customer=customer-a',
    '--stage=production',
    '--channel=release',
    '--solution=mdn-crm',
    '--desired-version=1.1.0',
    `--desired-digest=${digest110}`,
    `--public-key=${pubA}`,
  );
  assert.equal(regA.drift, 'unreported');

  const regB = fleet(
    'register-installation',
    '--installation-id=cust-b-prod',
    '--customer=customer-b',
    '--stage=production',
    '--channel=rc',
    '--solution=mdn-crm',
    '--desired-version=1.2.0',
    `--desired-digest=${digest120}`,
    `--public-key=${pubB}`,
  );
  assert.equal(regB.drift, 'unreported');

  // Customer A reports signed healthy 1.1.0 snapshot
  const reportA = makeReport(
    '--installation-id=cust-a-prod',
    '--customer=customer-a',
    '--stage=production',
    '--solution=mdn-crm',
    '--solution-version=1.1.0',
    `--archive-digest=${digest110}`,
    '--foundry-version=0.9.0',
    '--ontology-release=rel-a-1',
    '--projection-fingerprint=proj-a-1',
    '--health-status=healthy',
    '--reported-at=2026-11-30T01:00:00Z',
    '--last-verified-at=2026-11-30T00:59:30Z',
    `--sign-key=${privA}`,
  );
  const reportAFile = join(dir, 'report-a.json');
  writeFileSync(reportAFile, JSON.stringify(reportA));

  // Verify standalone report verification CLI
  const verifyOut = JSON.parse(
    execFileSync(process.execPath, ['fleet-report.mjs', '--verify', `--report=${reportAFile}`, `--public-key=${pubA}`], {
      encoding: 'utf8',
    }),
  );
  assert.equal(verifyOut.valid, true);

  const ingestedA = fleet('ingest-report', `--report=${reportAFile}`);
  assert.equal(ingestedA.duplicate, false);
  assert.equal(ingestedA.status.drift, 'in_sync');
  assert.equal(ingestedA.status.signatureVerified, true);

  // Re-ingesting identical report is idempotent
  const dupA = fleet('ingest-report', `--report=${reportAFile}`);
  assert.equal(dupA.duplicate, true);

  // Tampered report MUST fail signature verification
  const tamperedA = { ...reportA, actual: { ...reportA.actual, solutionVersion: '9.9.9' } };
  const tamperedFile = join(dir, 'tampered-a.json');
  writeFileSync(tamperedFile, JSON.stringify(tamperedA));
  assert.throws(() => fleet('ingest-report', `--report=${tamperedFile}`), /signature verification failed/i);

  // Stale report timestamp MUST be rejected
  const staleA = makeReport(
    '--installation-id=cust-a-prod',
    '--customer=customer-a',
    '--stage=production',
    '--solution=mdn-crm',
    '--solution-version=1.1.0',
    `--archive-digest=${digest110}`,
    '--health-status=healthy',
    '--reported-at=2026-11-29T23:00:00Z',
    `--sign-key=${privA}`,
  );
  const staleFile = join(dir, 'stale-a.json');
  writeFileSync(staleFile, JSON.stringify(staleA));
  assert.throws(() => fleet('ingest-report', `--report=${staleFile}`), /Stale fleet report/i);

  // Customer B reports degraded/blocked status still on 1.1.0 when desired is 1.2.0
  const reportB = makeReport(
    '--installation-id=cust-b-prod',
    '--customer=customer-b',
    '--stage=production',
    '--solution=mdn-crm',
    '--solution-version=1.1.0',
    `--archive-digest=${digest110}`,
    '--foundry-version=0.9.0',
    '--health-status=degraded',
    '--blocked-reason=health_check_failed',
    '--reported-at=2026-11-30T01:05:00Z',
    `--sign-key=${privB}`,
  );
  const reportBFile = join(dir, 'report-b.json');
  writeFileSync(reportBFile, JSON.stringify(reportB));
  const ingestedB = fleet('ingest-report', `--report=${reportBFile}`);
  assert.equal(ingestedB.status.drift, 'blocked');
  assert.equal(ingestedB.status.blockedReason, 'health_check_failed');

  // Pause Customer B -> Customer B gate blocks, Customer A gate stays allowed
  const pausedB = fleet('pause', '--installation-id=cust-b-prod', '--reason=investigating health_check_failed');
  assert.equal(pausedB.paused, true);
  assert.equal(pausedB.drift, 'paused');
  assert.throws(() => fleet('check-gate', '--installation-id=cust-b-prod'), /Promotion blocked/);
  assert.equal(fleet('check-gate', '--installation-id=cust-a-prod').allowed, true);

  // Fleet status reports both installations accurately
  const all = fleet('status');
  assert.equal(all.length, 2);
  assert.equal(all.find(x => x.installationId === 'cust-a-prod').drift, 'in_sync');
  assert.equal(all.find(x => x.installationId === 'cust-b-prod').drift, 'paused');

  // Resume Customer B, verify it recovers cleanly after healthy 1.2.0 report
  fleet('resume', '--installation-id=cust-b-prod');
  assert.equal(fleet('check-gate', '--installation-id=cust-b-prod').allowed, true);
  const reportBRecovered = makeReport(
    '--installation-id=cust-b-prod',
    '--customer=customer-b',
    '--stage=production',
    '--solution=mdn-crm',
    '--solution-version=1.2.0',
    `--archive-digest=${digest120}`,
    '--foundry-version=0.9.0',
    '--health-status=healthy',
    '--reported-at=2026-11-30T01:20:00Z',
    `--sign-key=${privB}`,
  );
  const reportBRecFile = join(dir, 'report-b-recovered.json');
  writeFileSync(reportBRecFile, JSON.stringify(reportBRecovered));
  const recB = fleet('ingest-report', `--report=${reportBRecFile}`);
  assert.equal(recB.status.drift, 'in_sync');

  // Re-registering existing installationId with a different customer or stage MUST fail closed
  assert.throws(
    () => fleet(
      'register-installation',
      '--installation-id=cust-a-prod',
      '--customer=customer-b',
      '--stage=production',
      '--channel=release',
      '--solution=mdn-crm',
      '--desired-version=1.1.0',
    ),
    /Cannot change immutable identity/i,
  );

  // Fractional-second timestamp later than whole-second timestamp MUST sort chronologically as latest
  const reportAFrac = makeReport(
    '--installation-id=cust-a-prod',
    '--customer=customer-a',
    '--stage=production',
    '--solution=mdn-crm',
    '--solution-version=1.1.0',
    `--archive-digest=${digest110}`,
    '--foundry-version=0.9.0',
    '--ontology-release=rel-a-2',
    '--health-status=healthy',
    '--reported-at=2026-11-30T01:00:00.500Z',
    `--sign-key=${privA}`,
  );
  const reportAFracFile = join(dir, 'report-a-frac.json');
  writeFileSync(reportAFracFile, JSON.stringify(reportAFrac));
  const ingestedAFrac = fleet('ingest-report', `--report=${reportAFracFile}`);
  assert.equal(ingestedAFrac.status.actual.ontologyRelease, 'rel-a-2');
  assert.equal(ingestedAFrac.status.lastReportedAt, '2026-11-30T01:00:00.500Z');
  // An older intermediate timestamp (01:00:00.250Z) MUST be rejected as stale
  const reportAIntermediate = makeReport(
    '--installation-id=cust-a-prod',
    '--customer=customer-a',
    '--stage=production',
    '--solution=mdn-crm',
    '--solution-version=1.1.0',
    `--archive-digest=${digest110}`,
    '--health-status=healthy',
    '--reported-at=2026-11-30T01:00:00.250Z',
    `--sign-key=${privA}`,
  );
  const reportAInterFile = join(dir, 'report-a-inter.json');
  writeFileSync(reportAInterFile, JSON.stringify(reportAIntermediate));
  assert.throws(() => fleet('ingest-report', `--report=${reportAInterFile}`), /Stale fleet report/i);

  const histB = fleet('history', '--installation-id=cust-b-prod');
  assert.deepEqual(histB.map(e => e.kind), ['registered', 'report_ingested', 'paused', 'resumed', 'report_ingested']);
});
