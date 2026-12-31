import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { exportAirgapBundle } from '../airgap.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { testDatabase, testRegistry } from './postgres.mjs';

const migration = /SQLite.*v0\.10\.0.*migrate-sqlite-to-pg\.mjs/i;

test('old fleet settings stop every entry point before I/O even with a PostgreSQL URL', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-old-setting-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const dbPath = join(dir, 'old.db');
  const database = join(dir, 'journal.db');
  const config = join(dir, 'config.json');
  const db = testDatabase(t);
  writeFileSync(config, JSON.stringify({
    solution: 'demo', database, adapter: join(dir, 'adapter'),
    targets: { dev: 'dev', staging: 'stage', production: 'prod' },
    fleet: { database: dbPath, ...db },
  }));
  const env = { ...process.env, APOLLO_DATABASE_URL: db.databaseUrl, APOLLO_PG_SCHEMA: db.pgSchema };
  for (const [file, args, extra] of [
    ['fleet.mjs', ['status', dbPath]],
    ['fleet.mjs', ['status', '--db', dbPath]],
    ['fleet.mjs', ['status'], { APOLLO_HUB_DB: '' }],
    ['hub.mjs', ['--db=' + dbPath]],
    ['hub.mjs', [], { APOLLO_HUB_DB: dbPath }],
    ['airgap.mjs', ['export', '--fleet-db', dbPath]],
    ['airgap.mjs', ['export-plan'], { APOLLO_HUB_DB: dbPath }],
    ['deploy.mjs', ['history', config]],
  ]) {
    const result = spawnSync(process.execPath, [resolve(file), ...args], {
      cwd: dir, encoding: 'utf8', env: { ...env, ...extra }, timeout: 5000,
    });
    assert.notEqual(result.status, 0, file);
    assert.match(result.stderr, migration, file);
  }
  assert.throws(() => createApolloHubServer({ dbPath, ...db }), migration);
  await assert.rejects(exportAirgapBundle({ fleetDbPath: dbPath, ...db, outputDir: dir }), migration);
  assert.equal(existsSync(dbPath), false);
  assert.equal(existsSync(database), false);
});

test('fleet commands share an explicit PostgreSQL schema and keep the freeze id check', async t => {
  const db = testDatabase(t);
  const registry = await testRegistry(t, {}, db);
  await assert.rejects(registry.liftFreeze(' '), /Invalid freezeId/);
  const run = (command, ...args) => JSON.parse(execFileSync(process.execPath, [
    'fleet.mjs', command, '--database-url', db.databaseUrl, '--pg-schema', db.pgSchema, ...args,
  ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }));
  const freeze = run('create-freeze', '--reason=maintenance');
  assert.equal(run('list-freezes')[0].id, freeze.id);
  assert.equal(run('lift-freeze', '--id', freeze.id).active, false);
  assert.deepEqual(await registry.listFreezes(), []);
});

test('fleet CLI persists governance, solver decisions and rollout state across processes', t => {
  const db = testDatabase(t);
  const run = (command, ...args) => JSON.parse(execFileSync(process.execPath, [
    'fleet.mjs', command, '--database-url', db.databaseUrl, '--pg-schema', db.pgSchema, ...args,
  ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }));
  const site = '--installation-id=canary';
  const solution = '--solution=example';
  const digest = '--digest=' + 'a'.repeat(64);
  run('register-release', solution, digest, '--version=1.1.0', '--channel=dev');
  assert.equal(run('list-releases', solution)[0].solutionVersion, '1.1.0');
  assert.deepEqual(run('list-recalls'), []);
  run('register-installation', site, solution, '--customer=test', '--desired-version=1.0.0', '--channel=dev');
  run('set-desired', site, '--desired-version=1.0.1');
  run('set-window', site, '--window={"daysOfWeek":[1],"startHour":0,"startMinute":0,"durationMinutes":30}');
  assert.equal(run('set-window', site, '--clear').maintenanceWindow, null);
  assert.equal(run('solve-plan', site, digest).steps[0].toVersion, '1.1.0');
  const rejected = run('create-cr', site, digest, '--reason=review');
  assert.equal(run('reject-cr', '--id', rejected.id, '--approver=reviewer', '--reason=deferred').state, 'rejected');
  const approved = run('create-cr', site, digest, '--reason=ready');
  assert.equal(run('approve-cr', '--id', approved.id, '--approver=reviewer').state, 'approved');
  assert.equal(run('list-crs', site).length, 2);
  const wave = run('create-wave', solution, digest, '--batch-sizes=1');
  assert.equal(run('tick-wave', '--id', wave.id).state, 'rolling');
  run('halt-wave', '--id', wave.id, '--reason=stop');
  assert.equal(run('list-waves')[0].state, 'halted');
  assert.equal(run('status', site).desired.solutionVersion, '1.0.1');
});
