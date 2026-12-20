#!/usr/bin/env node
// Trusted operator host only. No lifecycle changes are triggered by deployment.
import { execFileSync } from 'node:child_process';
import { createHash, createPublicKey, randomUUID, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { canonicalJson } from '../fleet-report.mjs';
import { observeResource, validateSpec } from './providers.mjs';

const ttl = 300_000;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const check = (condition, message) => { if (!condition) throw Error(message); };
const load = file => JSON.parse(readFileSync(file, 'utf8'));
const name = /^[a-z][a-z0-9-]{0,62}$/;

function binding(config, stage, action) {
  check(['dev', 'staging'].includes(stage) && ['start', 'stop'].includes(action), 'Unsupported stage or action');
  const target = config.targets?.[stage];
  const policy = config.lifecycle?.[target];
  check(typeof config.solution === 'string' && name.test(config.solution) &&
    typeof target === 'string' && name.test(target) && isAbsolute(config.database) &&
    policy?.enabled === true && policy.owner === config.solution && policy[action] === true,
  'VM lifecycle is not enabled for this owner and action');
  check(typeof policy.approver === 'string' && /^[a-z0-9@_.-]{1,128}$/i.test(policy.approver) &&
    typeof policy.publicKey === 'string' && policy.publicKey.startsWith('-----BEGIN PUBLIC KEY-----') &&
    createPublicKey(policy.publicKey).asymmetricKeyType === 'ed25519', 'Invalid approver');
  const spec = validateSpec(config.infrastructure?.[target]);
  check(spec.kind === 'vm', 'Only existing VMs are supported');
  for (const other of ['dev', 'staging', 'production']) {
    if (other === stage) continue;
    const alias = config.targets[other];
    const peer = config.infrastructure[alias];
    validateSpec(peer);
    check(alias !== target && (peer.provider !== spec.provider || peer.account !== spec.account ||
      peer.kind !== spec.kind || (peer.uid !== spec.uid &&
        (peer.resourceId !== spec.resourceId || peer.location !== spec.location))), 'Shared lifecycle target');
  }
  const running = spec.provider === 'aliyun' ? 'Running' : 'RUNNING';
  const stopped = spec.provider === 'aliyun' ? 'Stopped' : 'TERMINATED';
  return { solution: config.solution, stage, target, action, spec, approver: policy.approver,
    configDigest: hash(canonicalJson(config)), desired: action === 'start' ? running : stopped,
    initial: action === 'start' ? stopped : running };
}

function observe(scope) {
  const current = observeResource(scope.spec);
  check(Object.entries(scope.spec).every(([key, value]) => current[key] === value), 'VM identity drift');
  return current.status;
}

function preview(scope) {
  const state = observe(scope);
  check(state === scope.desired || state === scope.initial, 'VM is not in a stable state');
  const issuedAt = Date.now();
  const plan = { format: 'apollo-vm-lifecycle-v1', id: randomUUID(), ...scope,
    state, issuedAt, expiresAt: issuedAt + ttl };
  return { plan, digest: hash(canonicalJson(plan)), changeRequired: state !== scope.desired };
}

function authorize(scope, key, { plan, digest }, approval) {
  check(plan?.format === 'apollo-vm-lifecycle-v1' && typeof plan.id === 'string' &&
    /^[a-f0-9-]{36}$/.test(plan.id) && hash(canonicalJson(plan)) === digest &&
    Object.entries(scope).every(([k, v]) => canonicalJson(plan[k]) === canonicalJson(v)) &&
    [scope.initial, scope.desired].includes(plan.state), 'Plan, scope or configuration mismatch');
  check(Number.isSafeInteger(plan.issuedAt) && plan.expiresAt === plan.issuedAt + ttl &&
    plan.issuedAt <= Date.now() && Date.now() < plan.expiresAt, 'Approval expired or not yet valid');
  check(approval?.approver === scope.approver && approval.digest === digest &&
    typeof approval.signature === 'string' && verify(null, Buffer.from('apollo-vm-approval-v1\0' + digest),
      key, Buffer.from(approval.signature, 'base64')), 'Invalid operator approval');
}

function dispatch({ spec, action }) {
  const aliyun = spec.provider === 'aliyun';
  const args = aliyun
    ? ['ecs', action === 'start' ? 'StartInstance' : 'StopInstance', '--region', spec.location,
      '--InstanceId', spec.resourceId, ...(action === 'stop' ? ['--ForceStop', 'false', '--StoppedMode', 'KeepCharging'] : [])]
    : ['compute', 'instances', action, spec.resourceId, '--project=' + spec.account,
      '--zone=' + spec.location, '--quiet', '--async'];
  // Any lost reply is ambiguous. Never retry a mutation or log the CLI output.
  try {
    execFileSync(aliyun ? 'aliyun' : 'gcloud', args,
      { timeout: 20_000, killSignal: 'SIGKILL', stdio: 'ignore' });
    return 'accepted';
  } catch { return 'unknown'; }
}

async function execute(config, scope, envelope, approval, reconcile) {
  const key = config.lifecycle[scope.target].publicKey;
  if (!reconcile) authorize(scope, key, envelope, approval);
  const lock = new DatabaseSync(config.database + '.' + scope.target + '.lock');
  try {
    lock.exec('BEGIN IMMEDIATE');
    const db = new DatabaseSync(config.database);
    try {
      db.exec(`CREATE TABLE IF NOT EXISTS vm_lifecycle (
        digest TEXT PRIMARY KEY, target TEXT NOT NULL, plan TEXT NOT NULL, approval TEXT NOT NULL,
        state TEXT NOT NULL, receipt TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE UNIQUE INDEX IF NOT EXISTS vm_lifecycle_busy ON vm_lifecycle(target) WHERE state='uncertain';`);
      const { digest, plan } = envelope;
      const previous = db.prepare('SELECT * FROM vm_lifecycle WHERE digest=?').get(digest);
      const receipt = (state, status, dispatchResult) => {
        const data = { digest, ...scope, state, status, dispatchResult, observedAt: new Date().toISOString() };
        db.prepare('UPDATE vm_lifecycle SET state=?, receipt=? WHERE digest=?').run(state, JSON.stringify(data), digest);
        return data;
      };
      if (reconcile) {
        check(previous?.state === 'uncertain' && previous.plan === canonicalJson(plan) &&
          plan.configDigest === scope.configDigest && plan.action === scope.action && plan.target === scope.target,
        'No matching unresolved lifecycle operation');
        const status = observe(scope);
        return receipt(status === scope.desired ? 'verified' : 'uncertain', status, 'reconciled');
      }
      check(!previous, 'Approval already consumed');
      const status = observe(scope);
      check(status === plan.state || status === scope.desired, 'VM state drift');
      db.exec('BEGIN IMMEDIATE');
      db.exec('CREATE TABLE IF NOT EXISTS deployment_binding (target TEXT PRIMARY KEY, spec TEXT NOT NULL)');
      const pinned = db.prepare('SELECT spec FROM deployment_binding WHERE target=?').get(scope.target);
      if (db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='deployment'").get()) {
        check(!db.prepare("SELECT 1 FROM deployment WHERE target=? AND state IN ('applying','uncertain','verifying')")
          .get(scope.target), 'Unresolved software deployment');
        check(pinned || !db.prepare('SELECT 1 FROM deployment WHERE target=?').get(scope.target),
          'Unbound legacy deployment target');
      }
      const spec = JSON.stringify(scope.spec);
      if (pinned) check(pinned.spec === spec, 'Infrastructure binding changed');
      else db.prepare('INSERT INTO deployment_binding(target,spec) VALUES(?,?)').run(scope.target, spec);
      authorize(scope, key, envelope, approval);
      // Commit before dispatch so a crash cannot silently re-arm the same approval.
      db.prepare('INSERT INTO vm_lifecycle(digest,target,plan,approval,state) VALUES(?,?,?,?,?)')
        .run(digest, scope.target, canonicalJson(plan), canonicalJson(approval), 'uncertain');
      db.exec('COMMIT');
      if (status === scope.desired) return receipt('unchanged', status, 'skipped');
      const result = dispatch(scope);
      let observed = null;
      for (const wait of [0, 500, 1500, 3000, 5000]) {
        if (wait) await delay(wait);
        try { observed = observe(scope); }
        catch { observed = null; break; }
        if (observed === scope.desired) return receipt('verified', observed, result);
      }
      return receipt('uncertain', observed, result);
    } finally { db.close(); }
  } finally { lock.close(); }
}

async function main() {
  process.umask(0o077);
  const [command, path, stage, action, ...args] = process.argv.slice(2);
  check(({ plan: 0, apply: 2, reconcile: 1 })[command] === args.length,
    'Usage: lifecycle.mjs plan|apply|reconcile CONFIG STAGE start|stop [PLAN [APPROVAL]]');
  const config = load(path);
  const scope = binding(config, stage, action);
  if (command === 'plan') return preview(scope);
  return execute(config, scope, load(args[0]), args[1] && load(args[1]), command === 'reconcile');
}

try {
  const result = await main();
  console.log(JSON.stringify(result));
  if (result.state === 'uncertain') process.exitCode = 2;
} catch (error) {
  // JSON/PEM/SQLite errors may contain raw file content.
  console.error(error.constructor === Error && !error.code ? error.message : 'Lifecycle operation rejected');
  process.exitCode = 1;
}
