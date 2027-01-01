#!/usr/bin/env node
// Run on the trusted release controller. Adapter paths and target names are operator-owned.
// Supports optional Hub Fleet Registry gate enforcement (PostgreSQL `databaseUrl` / `APOLLO_DATABASE_URL`):
// pause, recall, channel, and compatibility checks.
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomUUID } from 'node:crypto';
import { createReadStream, existsSync, realpathSync } from 'node:fs';
import { readFile, realpath } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { basename, isAbsolute } from 'node:path';
import { enrollTargets, ensureBindingTable, requireBinding } from './infrastructure/bindings.mjs';
import { probeResource, validateTargets } from './infrastructure/providers.mjs';
import { CONTROLLER_UPGRADE_HELP, rejectLegacyFleetSettings } from './fleet-store.mjs';
import { PgFleetRegistry } from './pg-fleet.mjs';

const [command, configFile, ...args] = process.argv.slice(2);
if (!configFile) throw Error('Usage: deploy.mjs register|attest|plan|apply|verify|recover|status|history|events CONFIG [arguments]');
process.umask(0o077);
const configBytes = await readFile(configFile);
const config = JSON.parse(configBytes);
rejectLegacyFleetSettings({ 'fleet.database': config.fleet?.database });
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const configHash = hash(configBytes);
const allStages = ['dev', 'staging', 'production'];
// A standalone site can be inspected without inventing a promotion chain.
// Every plan, rollout and recovery command still requires the full chain.
const singleStage = ['register', 'attest'].includes(command) &&
  allStages.includes(args[0]) && Object.keys(config.targets ?? {}).length === 1 &&
  Object.hasOwn(config.targets, args[0]);
const stages = singleStage ? [args[0]] : allStages;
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
  if (!fleetDatabaseUrl) throw Error('Fleet gate requires databaseUrl or APOLLO_DATABASE_URL');
}
if (fleetDatabaseUrl !== null && (typeof fleetDatabaseUrl !== 'string' || !pgUrlRegex.test(fleetDatabaseUrl))) {
  throw Error('Invalid fleet databaseUrl configuration');
}
const fleetConfigured = Boolean(fleetDatabaseUrl);

const readOnly = command === 'attest';
const db = new DatabaseSync(config.database, { readOnly });
db.exec('PRAGMA busy_timeout=5000');
if (!readOnly) db.exec(`
 CREATE TABLE IF NOT EXISTS deployment (
 id TEXT PRIMARY KEY, solution TEXT NOT NULL, stage TEXT NOT NULL, target TEXT NOT NULL,
 archive TEXT NOT NULL, digest TEXT NOT NULL, config TEXT NOT NULL, previous TEXT,
 state TEXT NOT NULL, receipt TEXT, created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE UNIQUE INDEX IF NOT EXISTS target_busy ON deployment(target)
 WHERE state IN ('applying','uncertain','verifying');
 CREATE TABLE IF NOT EXISTS deployment_event (
 seq INTEGER PRIMARY KEY,id TEXT NOT NULL,state TEXT NOT NULL,at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TRIGGER IF NOT EXISTS deployment_created AFTER INSERT ON deployment BEGIN
 INSERT INTO deployment_event(id,state) VALUES(new.id,new.state); END;
 CREATE TRIGGER IF NOT EXISTS deployment_changed AFTER UPDATE OF state ON deployment BEGIN
 INSERT INTO deployment_event(id,state) VALUES(new.id,new.state); END;`);
if (!readOnly) ensureBindingTable(db);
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
  const registry = new PgFleetRegistry(fleetDatabaseUrl, { schema: fleetPgSchema });
  try {
    await registry.initialize();
    return registry;
  } catch (error) {
    await registry.close();
    throw error;
  }
}
async function checkFleetGate(stage, digest) {
  if (!fleetConfigured) return;
  const registry = await openFleetRegistry();
  try {
    const installationId = fleetInstallationForStage(stage);
    if (installationId) {
      await registry.checkGate(installationId, { archiveDigest: digest, solution: config.solution },
        undefined, { controllerRecovery: command === 'recover' });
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
function checkBinding(target) {
  requireBinding(db, config, stages[targets.indexOf(target)], infrastructure?.[target]);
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
  checkBinding(target);
  return cloudObservation(target);
}
function checkRolloutConfig(target) {
  if (one(`SELECT 1 FROM deployment WHERE target=? AND config<>?
      AND state IN ('applying','uncertain','verifying')`, target, configHash)) {
    throw Error('Interrupted rollout uses another controller configuration. ' + CONTROLLER_UPGRADE_HELP);
  }
}
function qualifyLocal(stage, digest) {
  const index = stages.indexOf(stage);
  if (index < 0) throw Error('Unknown stage');
  checkRolloutConfig(targets[index]);
  if (index && one("SELECT id FROM deployment WHERE target=? AND state IN ('applying','uncertain','verifying')", targets[index-1]))
    throw Error('Previous stage has an unresolved rollout');
  if (index) {
    const prior = latest(config.solution, stages[index-1], targets[index-1]);
    if (prior?.digest !== digest) throw Error('Previous stage must verify this exact archive first');
    checkBinding(prior.target);
  }
}
function plan(stage, archive, digest, observation) {
  qualifyLocal(stage, digest);
  const target = config.targets[stage];
  if (infrastructure) enrollTargets(db, config);
  else checkBinding(target);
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
// A reservation pins identity for all stages. Only a successful live probe
// explicitly registers one stage. Neither operation supplies promotion evidence.
function registration(stage, digest) {
  if (!stages.includes(stage) || !infrastructure) throw Error('Expected a configured cloud stage');
  if (command === 'attest' && !/^[a-f0-9]{64}$/.test(digest)) throw Error('Expected archive SHA256');
  const target = config.targets[stage];
  const lock = new DatabaseSync(config.database + '.' + target + '.lock');
  try {
    lock.exec('BEGIN IMMEDIATE');
    if (one("SELECT id FROM deployment WHERE target=? AND state IN ('applying','uncertain','verifying')", target))
      throw Error('Target has an unresolved rollout');
    const registered = one("SELECT 1 FROM sqlite_master WHERE type='table' AND name='deployment_registration'") &&
      one('SELECT adapter FROM deployment_registration WHERE target=?', target);
    if (registered && registered.adapter !== config.adapter) throw Error('Registered adapter changed');
    if (command === 'register') {
      if (registered) checkBinding(target);
      const observation = cloudObservation(target);
      transaction(() => {
        if (singleStage) requireBinding(db, config, stage, infrastructure[target], true);
        else enrollTargets(db, config);
        db.exec(`CREATE TABLE IF NOT EXISTS deployment_registration (
          target TEXT PRIMARY KEY REFERENCES deployment_binding(target), adapter TEXT NOT NULL,
          registered TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`);
        if (!registered) db.prepare('INSERT INTO deployment_registration(target,adapter) VALUES(?,?)')
          .run(target, config.adapter);
      });
      return { solution: config.solution, stage, target, infrastructure: observation };
    }
    if (!registered) throw Error('Cloud target is not registered');
    const adapterNames = new Set([basename(config.adapter)]);
    try { adapterNames.add(basename(realpathSync(config.adapter))); } catch {}
    const attestOnly = [
      'mdn-ssh',
      'eigos-ssh',
      'mdn-ontology-rollout.mjs',
      'mdn-foundry-rollout.mjs',
      'mdn-company-rollout.mjs',
      'mdn-rollout',
      'eigos-rollout',
    ].some(item => adapterNames.has(item));
    const receipt = inspect({ target, digest, archive: '' }, attestOnly ? 'attest' : 'verify');
    const release = receipt.installation.release;
    if (typeof release !== 'string' || !release.trim()) throw Error('Missing installation release');
    return { solution: config.solution, stage, target, digest, installation: { release },
      infrastructure: receipt.infrastructure };
  } finally { lock.close(); }
}
async function execute(id) {
  const row = one('SELECT * FROM deployment WHERE id=? AND solution=?', id, config.solution);
  if (row) checkRolloutConfig(row.target);
  if (!row || row.config !== configHash) throw Error('Plan or controller configuration mismatch');
  checkBinding(row.target);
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
  return dispatchAndObserve(row, operation);
}
function dispatchAndObserve(row, operation) {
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
  let receipt;
  try {
    const timeout = config.attestTimeoutMs ?? 60000;
    if (readOnly && (!Number.isSafeInteger(timeout) || timeout < 1 || timeout > 120000))
      throw Error('Invalid attest timeout');
    const input = operation === 'attest' ? config.solution : row.archive;
    const output = execFileSync(config.adapter, [operation,row.target,row.digest,input],
      {...(readOnly && { timeout, killSignal: 'SIGKILL' }),
        encoding:'utf8', stdio:['ignore','pipe',readOnly ? 'ignore' : 'inherit']});
    receipt = JSON.parse(output);
  } catch (error) {
    // Failed attestation must not print raw adapter streams or JSON fragments.
    if (readOnly && error.code === 'ETIMEDOUT') throw Error('Read-only adapter verification timed out');
    if (readOnly) throw Error('Read-only adapter verification failed');
    throw error;
  }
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
  // The shared lock is held. A failed preflight has not dispatched a write.
  // Keep planned rows restartable and interrupted rows in their original state.
  probe(row.target);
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
        receipt = dispatchAndObserve(expected, 'verify');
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
      receipt = dispatchAndObserve(expected, apply && previous?.digest !== row.digest ? 'apply' : 'verify');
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
  if ((command === 'register' && args.length === 1) || (command === 'attest' && args.length === 2)) {
    result = registration(...args);
  } else if (command === 'plan' && args.length === 3) {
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
    checkRolloutConfig(config.targets[stage]);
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
  } else throw Error('Expected register CONFIG STAGE, attest CONFIG STAGE SHA256, plan CONFIG STAGE ARCHIVE SHA256, apply|verify CONFIG PLAN_ID, or history CONFIG');
  console.log(JSON.stringify(result,null,2));
} finally { db.close(); }
