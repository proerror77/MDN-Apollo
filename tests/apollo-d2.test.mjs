import { testDatabase } from './postgres.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

test('Apollo D2: release catalog, recall blocklist, channel & compatibility gates, health auto-pause, wave planner, and deploy.mjs gate integration', t => {
  const dir = mkdtempSync(join(tmpdir(), 'mdn-apollo-d2-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const db = testDatabase(t);
  const deployDb = join(dir, 'deploy.sqlite');
  const adapterPath = join(dir, 'adapter');
  const configPath = join(dir, 'config.json');
  const archive1 = join(dir, 'eigos-0.2.0.tgz');
  const archive2 = join(dir, 'eigos-0.3.0.tgz');
  const archiveDev = join(dir, 'eigos-0.4.0-dev.tgz');
  const archiveIncompat = join(dir, 'eigos-0.5.0.tgz');

  const sha = bytes => createHash('sha256').update(bytes).digest('hex');
  writeFileSync(archive1, 'archive-0.2.0');
  writeFileSync(archive2, 'archive-0.3.0');
  writeFileSync(archiveDev, 'archive-0.4.0-dev');
  writeFileSync(archiveIncompat, 'archive-0.5.0');
  const d1 = sha('archive-0.2.0');
  const d2 = sha('archive-0.3.0');
  const dDev = sha('archive-0.4.0-dev');
  const dIncompat = sha('archive-0.5.0');

  writeFileSync(adapterPath, `#!/usr/bin/env node
const fs = require('node:fs');
const [op, target, digest] = process.argv.slice(2);
const stateFile = __dirname + '/state-' + target;
if (op === 'apply') {
  if (fs.existsSync(__dirname + '/fail-' + target)) process.exit(1);
  fs.writeFileSync(stateFile, digest);
}
console.log(JSON.stringify({
  target,
  digest: fs.readFileSync(stateFile, 'utf8'),
  installation: {
    instance: target,
    storage: 'pg-db',
    release: 'rel-' + digest.slice(0, 8),
    projection: 'proj-1',
    bindings: 'bind-1',
    runtime: 'rt-1',
  },
}));
`, { mode: 0o700 });

  writeFileSync(configPath, JSON.stringify({
    solution: 'eigos',
    database: deployDb,
    adapter: adapterPath,
    targets: { dev: 'cust-a-dev', staging: 'cust-a-stage', production: 'cust-a-prod' },
    fleet: {
      ...db,
      autoPauseOnFailure: true,
      installations: { dev: 'cust-a-dev', staging: 'cust-a-stage', production: 'cust-a-prod' },
    },
  }));

  const fleet = (...args) => JSON.parse(
    execFileSync(process.execPath, ['fleet.mjs', args[0], '--database-url', db.databaseUrl, '--pg-schema', db.pgSchema, ...args.slice(1)], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }),
  );
  const deploy = (...args) => JSON.parse(
    execFileSync(process.execPath, ['deploy.mjs', args[0], configPath, ...args.slice(1)], {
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

  // Register releases with channel, compatibility, and migration metadata
  const r1 = fleet(
    'register-release',
    '--solution=eigos',
    '--version=0.2.0',
    `--digest=${d1}`,
    '--channel=release',
    '--foundry-version=0.11.1',
    '--compatibility={"foundry":">=0.11.0 <1.0.0"}',
    '--migration={"mode":"maintenance","reversible":false,"minFromVersion":"0.1.0"}',
  );
  assert.equal(r1.channel, 'release');
  assert.equal(r1.migration.mode, 'maintenance');

  fleet(
    'register-release',
    '--solution=eigos',
    '--version=0.3.0',
    `--digest=${d2}`,
    '--channel=release',
    '--foundry-version=0.11.1',
    '--compatibility={"foundry":">=0.11.0 <1.0.0"}',
    '--migration={"mode":"online","reversible":true,"minFromVersion":"0.2.0"}',
  );

  fleet(
    'register-release',
    '--solution=eigos',
    '--version=0.4.0-dev.1',
    `--digest=${dDev}`,
    '--channel=dev',
    '--foundry-version=0.11.1',
  );

  fleet(
    'register-release',
    '--solution=eigos',
    '--version=0.5.0',
    `--digest=${dIncompat}`,
    '--channel=release',
    '--foundry-version=0.11.1',
    '--migration={"mode":"maintenance","reversible":false,"minFromVersion":"0.4.0"}',
  );

  // Register Customer A (dev/staging/production) + Customer B & C (production)
  const keyB = generateKeyPairSync('ed25519');
  const privB = join(dir, 'b.priv.pem');
  const pubB = join(dir, 'b.pub.pem');
  writeFileSync(privB, keyB.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  writeFileSync(pubB, keyB.publicKey.export({ type: 'spki', format: 'pem' }));

  for (const [id, stage, channel] of [
    ['cust-a-dev', 'dev', 'dev'],
    ['cust-a-stage', 'staging', 'rc'],
    ['cust-a-prod', 'production', 'release'],
  ]) {
    fleet(
      'register-installation',
      `--installation-id=${id}`,
      '--customer=customer-a',
      `--stage=${stage}`,
      `--channel=${channel}`,
      '--solution=eigos',
      '--desired-version=0.2.0',
      `--desired-digest=${d1}`,
      '--components={"mdn-foundry":{"version":"0.11.1"}}',
    );
  }

  fleet(
    'register-installation',
    '--installation-id=cust-b-prod',
    '--customer=customer-b',
    '--stage=production',
    '--channel=release',
    '--solution=eigos',
    '--desired-version=0.2.0',
    `--desired-digest=${d1}`,
    '--components={"mdn-foundry":{"version":"0.11.1"}}',
    `--public-key=${pubB}`,
    '--auto-pause',
  );

  fleet(
    'register-installation',
    '--installation-id=cust-c-prod',
    '--customer=customer-c',
    '--stage=production',
    '--channel=release',
    '--solution=eigos',
    '--desired-version=0.2.0',
    `--desired-digest=${d1}`,
    '--components={"mdn-foundry":{"version":"0.11.1"}}',
  );

  // 1. Channel gate: dev-channel archive can plan on dev, but MUST be blocked on staging (rc) and production (release)
  const devPlan = deploy('plan', 'dev', archiveDev, dDev);
  deploy('apply', devPlan.id);
  assert.throws(() => deploy('plan', 'staging', archiveDev, dDev), /cannot promote to rc channel/i);

  // 2. Normal promotion of release-channel archive d1 succeeds across dev -> staging -> production
  for (const stage of ['dev', 'staging', 'production']) {
    const p = deploy('plan', stage, archive1, d1);
    deploy('apply', p.id);
  }

  // 3. Recall gate: recalling d2 immediately blocks both set-desired, check-gate, plan-wave, and deploy.mjs plan
  const recall = fleet('recall-release', `--digest=${d2}`, '--reason=memory_leak_in_worker');
  assert.equal(recall.archiveDigest, d2);
  assert.throws(() => fleet('set-desired', '--installation-id=cust-a-prod', '--desired-version=0.3.0', `--desired-digest=${d2}`), /recalled/i);
  assert.throws(() => fleet('check-gate', '--installation-id=cust-a-prod', `--digest=${d2}`), /recalled/i);
  assert.throws(() => fleet('plan-wave', '--solution=eigos', `--digest=${d2}`), /recalled/i);
  assert.throws(() => deploy('plan', 'dev', archive2, d2), /recalled/i);

  // If a plan was created BEFORE a recall, apply MUST still block after recall!
  fleet('clear-recall', `--digest=${d2}`);
  const preRecallPlan = deploy('plan', 'dev', archive2, d2);
  fleet('recall-release', `--digest=${d2}`, '--reason=late_discovered_bug');
  assert.throws(() => deploy('apply', preRecallPlan.id), /recalled/i);

  // Clear recall -> apply succeeds
  fleet('clear-recall', `--digest=${d2}`);
  deploy('apply', preRecallPlan.id);

  // 4. Health observation auto-pause isolates unhealthy Customer B without affecting A or C
  const unhealthyReport = makeReport(
    '--installation-id=cust-b-prod',
    '--customer=customer-b',
    '--stage=production',
    '--solution=eigos',
    '--solution-version=0.2.0',
    `--archive-digest=${d1}`,
    '--foundry-version=0.11.1',
    '--health-status=unhealthy',
    '--blocked-reason=kernel_oom',
    '--reported-at=2026-12-01T01:00:00Z',
    `--sign-key=${privB}`,
  );
  const reportBPath = join(dir, 'report-b.json');
  writeFileSync(reportBPath, JSON.stringify(unhealthyReport));
  const ingestedB = fleet('ingest-report', `--report=${reportBPath}`);
  assert.equal(ingestedB.autoPaused, true);
  assert.equal(ingestedB.status.paused, true);
  assert.match(ingestedB.status.pauseReason, /auto_paused: kernel_oom/);
  assert.throws(() => fleet('check-gate', '--installation-id=cust-b-prod', `--digest=${d2}`), /paused/);

  // 5. Compatibility minFromVersion check: Customer A reports 0.2.0 -> upgrading directly to 0.5.0 (minFromVersion 0.4.0) is blocked!
  const reportA = makeReport(
    '--installation-id=cust-a-prod',
    '--customer=customer-a',
    '--stage=production',
    '--solution=eigos',
    '--solution-version=0.2.0',
    `--archive-digest=${d1}`,
    '--foundry-version=0.11.1',
    '--health-status=healthy',
    '--reported-at=2026-12-01T01:05:00Z',
  );
  const reportAPath = join(dir, 'report-a.json');
  writeFileSync(reportAPath, JSON.stringify(reportA));
  fleet('ingest-report', `--report=${reportAPath}`);
  assert.throws(() => fleet('check-gate', '--installation-id=cust-a-prod', `--digest=${dIncompat}`), /below migration\.minFromVersion/i);

  // 6. Canary / Wave planning skips paused cust-b-prod, picks 1 canary and 1 remaining across prod release channel
  const wave = fleet('plan-wave', '--solution=eigos', `--digest=${d2}`, '--channel=release', '--stage=production', '--canary-limit=1');
  assert.equal(wave.canary.length, 1);
  assert.equal(wave.canary[0].installationId, 'cust-a-prod');
  assert.equal(wave.remaining.length, 1);
  assert.equal(wave.remaining[0].installationId, 'cust-c-prod');
  assert.equal(wave.skipped.length, 1);
  assert.equal(wave.skipped[0].installationId, 'cust-b-prod');
  assert.match(wave.skipped[0].reason, /paused/);

  // 7. Auto-pause on rollout failure in deploy.mjs blocks subsequent plans on that stage
  writeFileSync(join(dir, 'fail-cust-a-stage'), '');
  const failingStagePlan = deploy('plan', 'staging', archive2, d2);
  assert.throws(() => deploy('apply', failingStagePlan.id));
  const stageStatus = fleet('status', '--installation-id=cust-a-stage');
  assert.equal(stageStatus.paused, true);
  assert.match(stageStatus.pauseReason, /rollout_failed/);
  assert.throws(() => deploy('plan', 'staging', archive2, d2), /paused/);
});
