#!/usr/bin/env node
// Run on the trusted release controller. Adapter paths and target names are operator-owned.
// Supports optional Hub Fleet Registry gate enforcement (SQLite `fleet.database` or PostgreSQL `databaseUrl` / `APOLLO_DATABASE_URL`):
// pause, recall, channel, and compatibility checks.
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomUUID } from 'node:crypto';
import { createReadStream, existsSync } from 'node:fs';
import { readFile, realpath } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { isAbsolute } from 'node:path';
import { probeResource, validateTargets } from './infrastructure/providers.mjs';
import { FleetRegistry } from './fleet.mjs';
import { PgFleetRegistry } from './pg-fleet.mjs';

const [command, configFile, ...args] = process.argv.slice(2);
if (!configFile) throw Error('Usage: deploy.mjs plan|apply|verify|recover|status|history|events CONFIG [arguments]');
process.umask(0o077);
const configBytes = await readFile(configFile);
const config = JSON.parse(configBytes);
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const configHash = hash(configBytes);
const stages = ['dev', 'staging', 'production'];
const name = /^[a-z][a-z0-9-]{0,62}$/;
const pgUrlRegex = /^postgres(?:ql)?:\/\//i;
if (typeof config.solution !== 'string' || !name.test(config.solution) || !isAbsolute(config.database) || !isAbsolute(config.adapter))
  throw Error('Invalid controller configuration');
const targets = stages.map(stage => config.targets[stage]);
if (targets.some(target => typeof target !== 'string' || !name.test(target)) || new Set(targets).size !== stages.length)
  throw Error('Configure a distinct target for each stage');

const infrastructure = config.infrastructure === undefined
  ? null : validateTargets(config.infrastructure, targets);

const fleetDatabaseUrl = config.fleet?.databaseUrl ?? config.databaseUrl ?? process.env.APOLLO_DATABASE_URL ?? null;
const fleetPgSchema = config.fleet?.pgSchema ?? config.fleet?.schema ?? config.pgSchema ?? process.env.APOLLO_PG_SCHEMA ?? 'apollo';

if (config.fleet !== undefined && config.fleet !== null) {
  if (typeof config.fleet !== 'object' || Array.isArray(config.fleet)) {
    throw Error('Invalid fleet controller configuration');
  }
  const hasPg = typeof fleetDatabaseUrl === 'string' && pgUrlRegex.test(fleetDatabaseUrl);
  const hasSqlite = typeof config.fleet.database === 'string' && isAbsolute(config.fleet.database);
  if (!hasPg && !hasSqlite) {
    throw Error('Invalid fleet controller configuration');
  }
} else if (config.databaseUrl !== undefined && config.databaseUrl !== null) {
  if (typeof config.databaseUrl !== 'string' || !pgUrlRegex.test(config.databaseUrl)) {
    throw Error('Invalid fleet databaseUrl configuration');
  }
}

const fleetConfigured = Boolean(
  (config.fleet && (config.fleet.database || fleetDatabaseUrl)) ||
  fleetDatabaseUrl,
);

const db = new DatabaseSync(config.database);
db.exec(`PRAGMA busy_timeout=5000;
 CREATE TABLE IF NOT EXISTS deployment (
 id TEXT PRIMARY KEY, solution TEXT NOT NULL, stage TEXT NOT NULL, target TEXT NOT NULL,
 archive TEXT NOT NULL, digest TEXT NOT NULL, config TEXT NOT NULL, previous TEXT,
 state TEXT NOT NULL, receipt TEXT, created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE UNIQUE INDEX IF NOT EXISTS target_busy ON deployment(target)
 WHERE state IN ('applying','uncertain','verifying');
 CREATE TABLE IF NOT EXISTS deployment_binding (
 target TEXT PRIMARY KEY, spec TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS deployment_event (
 seq INTEGER PRIMARY KEY,id TEXT NOT NULL,state TEXT NOT NULL,at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TRIGGER IF NOT EXISTS deployment_created AFTER INSERT ON deployment BEGIN
 INSERT INTO deployment_event(id,state) VALUES(new.id,new.state); END;
 CREATE TRIGGER IF NOT EXISTS deployment_changed AFTER UPDATE OF state ON deployment BEGIN
 INSERT INTO deployment_event(id,state) VALUES(new.id,new.state); END;`);
const one = (sql, ...params) => db.prepare(sql).get(...params);
const latest = (solution, stage, target) => one(
  "SELECT * FROM deployment WHERE solution=? AND stage=? AND target=? AND state='verified' ORDER BY rowid DESC LIMIT 1",
  solution, stage, target);
function transaction(fn) {
  db.exec('BEGIN IMMEDIATE');
  try { const value = fn(); db.exec('COMMIT'); return value; }
  catch (error) { db.exec('ROLLBACK'); throw error; }
}
async function checksum(path) {
  const digest = createHash('sha256');
  for await (const bytes of createReadStream(path)) digest.update(bytes);
  return digest.digest('hex');
}
function fleetInstallationForStage(stage) {
  return config.fleet?.installations?.[stage] ?? config.installations?.[stage] ?? null;
}
async function openFleetRegistry() {
  if (fleetDatabaseUrl) {
    const pgReg = new PgFleetRegistry(fleetDatabaseUrl, { schema: fleetPgSchema });
    await pgReg.initialize();
    return pgReg;
  }
  return new FleetRegistry(config.fleet.database);
}
async function checkFleetGate(stage, digest) {
  if (!fleetConfigured) return;
  const registry = await openFleetRegistry();
  try {
    const installationId = fleetInstallationForStage(stage);
    if (installationId) {
      await registry.checkGate(installationId, { archiveDigest: digest, solution: config.solution });
    } else {
      // Even without a per-stage installation binding, enforce global recall blocklist.
      const recalls = await registry.listRecalls();
      const hit = recalls.find(r => r.archiveDigest === digest);
      if (hit) throw Error(`Promotion blocked: archive ${digest} is recalled (${hit.reason})`);
    }
  } finally {
    await registry.close();
  }
}
async function autoPauseFleetOnFailure(stage, error) {
  if (!fleetConfigured || !(config.fleet?.autoPauseOnFailure || config.autoPauseOnFailure)) return;
  const installationId = fleetInstallationForStage(stage);
  if (!installationId) return;
  const registry = await openFleetRegistry();
  try {
    const status = await registry.statusOne(installationId);
    if (!status.paused) {
      await registry.pause(installationId, `rollout_failed: ${error?.message ?? 'apply_error'}`.slice(0, 300));
    }
  } finally {
    await registry.close();
  }
}
// An alias is a fixed routing boundary. Reassignments require a new alias.
// Check even on a legacy configuration to prevent dropping the cloud gate.
function requireBinding(target, enroll = false) {
  const spec = infrastructure?.[target];
  const binding = one('SELECT spec FROM deployment_binding WHERE target=?', target);
  if (binding) {
    if (binding.spec !== JSON.stringify(spec)) throw Error('Infrastructure binding changed');
  } else if (spec) {
    if (!enroll || one("SELECT id FROM deployment WHERE target=?", target))
      throw Error('Infrastructure target requires a fresh alias');
    db.prepare('INSERT INTO deployment_binding VALUES (?,?)').run(target, JSON.stringify(spec));
  }
}
function requireSettledVM(target) {
  if (one("SELECT 1 FROM sqlite_master WHERE type='table' AND name='vm_lifecycle'") &&
      one("SELECT 1 FROM vm_lifecycle WHERE target=? AND state='uncertain'", target))
    throw Error('Unresolved VM lifecycle operation');
}
function cloudObservation(target) {
  requireSettledVM(target);
  return infrastructure && probeResource(infrastructure[target], { adapter: config.adapter, target });
}
function probe(target) {
  requireBinding(target);
  return cloudObservation(target);
}
function qualifyLocal(stage, digest) {
  const index = stages.indexOf(stage);
  if (index < 0) throw Error('Unknown stage');
  if (index && one("SELECT id FROM deployment WHERE target=? AND state IN ('applying','uncertain','verifying')", targets[index-1]))
    throw Error('Previous stage has an unresolved rollout');
  if (index) {
    const prior = latest(config.solution, stages[index-1], targets[index-1]);
    if (prior?.digest !== digest) throw Error('Previous stage must verify this exact archive first');
    requireBinding(prior.target);
  }
}
function plan(stage, archive, digest, observation) {
  qualifyLocal(stage, digest);
  const target = config.targets[stage];
  requireBinding(target, true);
  const previous = latest(config.solution, stage, target)?.id ?? null;
  const id = randomUUID();
  db.prepare(`INSERT INTO deployment(id,solution,stage,target,archive,digest,config,previous,state)
    VALUES(?,?,?,?,?,?,?,?,'planned')`).run(id, config.solution, stage, target, archive, digest, configHash, previous);
  return {id, stage, target, archive, digest, previous, ...(observation && { infrastructure: observation })};
}
function transition(row, from, to, receipt = null) {
  const result = db.prepare('UPDATE deployment SET state=?,receipt=? WHERE id=? AND state=?')
    .run(to, receipt, row.id, from);
  if (result.changes !== 1) throw Error('Deployment state changed concurrently');
}
async function execute(id) {
  const row = one('SELECT * FROM deployment WHERE id=? AND solution=?', id, config.solution);
  if (!row || row.config !== configHash) throw Error('Plan or controller configuration mismatch');
  requireBinding(row.target);
  if (!infrastructure && row.state === 'verified' && command !== 'recover') return JSON.parse(row.receipt);
  const lock = new DatabaseSync(config.database + '.' + row.target + '.lock');
  try {
    lock.exec('BEGIN IMMEDIATE');
    requireSettledVM(row.target);
    if (row.state === 'verified' && command !== 'recover') {
      if (latest(config.solution, row.stage, row.target)?.id !== row.id ||
          one("SELECT id FROM deployment WHERE target=? AND state IN ('applying','uncertain','verifying')", row.target))
        throw Error('Deployment is no longer current');
      return inspect(row, 'verify');
    }
    return await run(row);
  } finally { lock.close(); }
}
// Only an adapter-level verification failure permits recovery by reapplying
// the archive. A cloud identity or health failure must never trigger writes.
class AdapterFailure extends Error {}
function inspect(row, operation) {
  probe(row.target);
  let receipt;
  try {
    receipt = inspectAdapter(row, operation);
  } catch (error) {
    throw new AdapterFailure(error.message);
  }
  const observed = probe(row.target);
  if (observed) receipt.infrastructure = observed;
  return receipt;
}
function inspectAdapter(row, operation) {
  const output = execFileSync(config.adapter, [operation,row.target,row.digest,row.archive],
    {encoding:'utf8', stdio:['ignore','pipe','inherit']});
  const receipt = JSON.parse(output);
  if (receipt.target !== row.target || receipt.digest !== row.digest || !receipt.installation?.release)
    throw Error('Target receipt does not identify the planned deployment');
  return receipt;
}
async function run(row) {
  const id = row.id;
  const apply = command === 'apply';
  if (apply && await checksum(row.archive) !== row.digest) throw Error('Archive checksum mismatch');
  const recovering = command === 'recover';
  const expected = recovering && row.previous
    ? one("SELECT * FROM deployment WHERE id=? AND state='verified'", row.previous) : row;
  const canReconcileInitial = recovering && expected === row && config.reconcileOnRecover !== false && existsSync(row.archive);
  if (recovering && expected === row && !canReconcileInitial) throw Error('No prior verified deployment to reconcile');
  if (apply) {
    qualifyLocal(row.stage, row.digest);
    await checkFleetGate(row.stage, row.digest);
  }
  const busy = apply ? 'applying' : 'verifying';
  transaction(() => {
    if (apply) {
      qualifyLocal(row.stage, row.digest);
      if ((latest(config.solution,row.stage,row.target)?.id ?? null) !== row.previous) throw Error('Stale plan');
      transition(row,'planned',busy);
    } else {
      if (!['applying','uncertain','verifying'].includes(row.state)) throw Error('No interrupted rollout');
      transition(row,row.state,busy);
    }
  });
  try {
    const previous = row.previous && one('SELECT * FROM deployment WHERE id=?',row.previous);
    let receipt;
    if (recovering) {
      try {
        receipt = inspect(expected, 'verify');
      } catch (verifyError) {
        if (verifyError instanceof AdapterFailure && config.reconcileOnRecover !== false && existsSync(expected.archive) && await checksum(expected.archive) === expected.digest) {
          if (expected === row) {
            qualifyLocal(expected.stage, expected.digest);
          }
          await checkFleetGate(expected.stage, expected.digest);
          receipt = inspect(expected, 'apply');
        } else {
          throw verifyError;
        }
      }
      if (expected !== row) {
        const prior = JSON.parse(expected.receipt).installation;
        for (const key of ['instance','storage','release','projection','bindings','runtime'])
          if (!prior[key] || receipt.installation[key] !== prior[key]) throw Error('Restored installation differs: ' + key);
      }
    } else {
      receipt = inspect(expected, apply && previous?.digest !== row.digest ? 'apply' : 'verify');
    }
    transition(row,busy,recovering ? 'recovered' : 'verified',JSON.stringify(receipt));
    return receipt;
  } catch (error) {
    db.prepare("UPDATE deployment SET state='uncertain' WHERE id=? AND state=?").run(id,busy);
    if (apply) await autoPauseFleetOnFailure(row.stage, error);
    throw error;
  }
}
try {
  let result;
  if (command === 'plan' && args.length === 3) {
    const [stage, path, digest] = args;
    const archive = await realpath(path);
    if (await checksum(archive) !== digest) throw Error('Archive checksum mismatch');
    qualifyLocal(stage, digest);
    await checkFleetGate(stage, digest);
    const observation = cloudObservation(config.targets[stage]);
    result = transaction(() => plan(stage, archive, digest, observation));
  } else if (['apply','verify','recover'].includes(command) && args.length === 1) {
    result = await execute(args[0]);
  } else if (command === 'status' && args.length === 1 && stages.includes(args[0])) {
    const stage = args[0];
    const row = latest(config.solution,stage,config.targets[stage]);
    if (!row || row.config !== configHash) throw Error('No matching verified deployment');
    if (one("SELECT id FROM deployment WHERE target=? AND state IN ('applying','uncertain','verifying')", row.target))
      throw Error('Target has an unresolved rollout');
    result = inspect(row,'verify');
  } else if (command === 'events' && args.length === 1) {
    result = db.prepare('SELECT e.seq,e.at,e.state FROM deployment_event e JOIN deployment d ON d.id=e.id WHERE d.solution=? AND e.id=? ORDER BY e.seq')
      .all(config.solution,args[0]);
  } else if (command === 'history' && !args.length) {
    result = db.prepare('SELECT id,stage,target,digest,previous,state,created,receipt FROM deployment WHERE solution=? ORDER BY rowid')
      .all(config.solution);
  } else throw Error('Expected plan CONFIG STAGE ARCHIVE SHA256, apply|verify CONFIG PLAN_ID, or history CONFIG');
  console.log(JSON.stringify(result,null,2));
} finally { db.close(); }
