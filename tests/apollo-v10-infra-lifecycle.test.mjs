import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { DatabaseSync } from 'node:sqlite';
import { ensureBindingTable, enrollTargets } from '../infrastructure/bindings.mjs';
import { canonicalJson } from '../fleet-report.mjs';

// This fixture has no host CLI in PATH, no cloud credentials and no fallback.
function setup(t, provider = 'gcp') {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-vm-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = k => join(dir, k);
  const save = (key, object) => writeFileSync(path(key), JSON.stringify(object));
  const calls = () => existsSync(path('calls')) ?
    readFileSync(path('calls'), 'utf8').trim().split('\n').map(line => JSON.parse(line)) : [];
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const spec = provider === 'aliyun'
    ? { provider, kind: 'vm', account: '1234567890', location: 'cn-hangzhou', resourceId: 'i-test', uid: 'i-test' }
    : { provider, kind: 'vm', account: 'my-project', location: 'us-central1-a', resourceId: 'dev-vm', uid: '123' };
  const peer = id => ({ provider: 'aliyun', kind: 'vm', account: '1234567890', location: 'cn-hangzhou',
    resourceId: 'i-' + id, uid: 'i-' + id });
  const config = {
    solution: 'sample', database: path('audit.sqlite'),
    targets: { dev: 'vm-dev', staging: 'vm-stage', production: 'vm-prod' },
    infrastructure: { 'vm-dev': spec, 'vm-stage': peer('stage'), 'vm-prod': peer('prod') },
    lifecycle: { 'vm-dev': { enabled: true, owner: 'sample', start: true, stop: true, approver: 'operator',
      publicKey: publicKey.export({ type: 'spki', format: 'pem' }) } },
  };
  const state = (status, extra) => save('state', { ...spec, status, ...extra });
  for (const binary of ['aliyun', 'gcloud']) {
    writeFileSync(path(binary), '#!' + process.execPath + '\n' + `
const fs = require('node:fs');
const args = process.argv.slice(2);
fs.appendFileSync('calls', JSON.stringify(args) + '\\n');
const row = JSON.parse(fs.readFileSync('state'));
const { resourceId, account, location, uid, status } = row;
const zone = 'https://www.googleapis.com/compute/v1/projects/' + account + '/zones/' + location;
if (args[1] === 'GetCallerIdentity') console.log(JSON.stringify({AccountId:account}));
else if (args[1] === 'DescribeInstances') console.log(JSON.stringify({
  TotalCount:1, Instances:{Instance:[{InstanceId:resourceId,RegionId:location,Status:status}]}
}));
else if (args[2] === 'describe') console.log(JSON.stringify({
  name:resourceId,id:uid,zone,selfLink:zone + '/instances/' + resourceId,status
}));
else {
  if (!row.stuck) {
    row.status = args[0] === 'ecs' ? (args[1] === 'StartInstance' ? 'Running' : 'Stopped') :
      (args[2] === 'start' ? 'RUNNING' : 'TERMINATED');
    fs.writeFileSync('state',JSON.stringify(row));
  }
  if(row.lost) { console.error('sensitive-cli-diagnostic');process.exit(1); }
}
`, { mode: 0o700 });
  }
  function run(op, command = 'plan', expected = 0, stage = 'dev') {
    save('config', config);
    const args = command === 'apply' ? ['plan','approval'] : command === 'reconcile' ? ['plan'] : [];
    const result = spawnSync(process.execPath, [join(process.cwd(), 'infrastructure/lifecycle.mjs'),
      command,'config',stage,op,...args], { cwd:dir,env:{PATH:dir,HOME:dir},encoding:'utf8',timeout:30000 });
    assert.equal(result.status, expected, result.stderr + result.stdout);
    assert.doesNotMatch(result.stdout + result.stderr, /sensitive-cli-diagnostic/);
    return result.stdout ? JSON.parse(result.stdout) : result.stderr;
  }
  function approve(envelope, key = privateKey) {
    const digest = createHash('sha256').update(canonicalJson(envelope.plan)).digest('hex');
    const signature = sign(null, Buffer.from('apollo-vm-approval-v1\0' + digest), key).toString('base64');
    save('plan', { ...envelope, digest });
    save('approval', { digest, approver:'operator', signature });
  }
  function deploy(command, ...args) {
    config.adapter = path('adapter');
    writeFileSync(config.adapter, '#!' + process.execPath + '\n' + `
const [operation,target,digest]=process.argv.slice(2);
require('node:fs').appendFileSync('calls', JSON.stringify(['adapter',operation])+'\\n');
console.log(JSON.stringify({target,digest,installation:{release:'synthetic'}}));
`,{mode:0o700});
    save('config', config);
    if (command === 'plan') {
      writeFileSync(path('archive'), 'release');
      args = ['dev','archive',createHash('sha256').update('release').digest('hex')];
    }
    const result = spawnSync(process.execPath, [join(process.cwd(),'deploy.mjs'),command,'config',...args],
      { cwd:dir,env:{PATH:dir,HOME:dir},encoding:'utf8',timeout:30000 });
    if (result.status !== 0) throw Error(result.stderr);
    return JSON.parse(result.stdout);
  }
  return { run, state, calls, approve, config, save, deploy };
}

test('disabled, unowned, production and shared targets invoke no commands', t => {
  const { run, calls, config } = setup(t);
  run('stop','plan',1,'production');
  const policy = config.lifecycle['vm-dev'];
  policy.enabled = false;
  run('stop','plan',1);
  policy.enabled = true;
  policy.owner = 'other';
  run('stop','plan',1);
  policy.owner = config.solution;
  policy.stop = false;
  run('stop','plan',1);
  config.infrastructure['vm-prod'] = config.infrastructure['vm-dev'];
  run('start','plan',1);
  assert.deepEqual(calls(), []);
});

test('GCE single-use approval, exact arguments, uncertain reply recovered by fresh read, noop', t => {
  const { run, calls, approve, state, config } = setup(t);
  state('TERMINATED', {lost:true});
  const envelope = run('start');
  assert.equal(envelope.changeRequired, true);
  assert.equal(calls().length, 1);
  approve(envelope);
  const result = run('start','apply');
  assert.equal(result.state, 'verified');
  assert.equal(result.dispatchResult, 'unknown');
  assert.equal(calls().length, 4);
  assert.deepEqual(calls()[2], ['compute','instances','start','dev-vm','--project=my-project',
    '--zone=us-central1-a','--quiet','--async']);
  assert.match(run('start','apply',1), /consumed/);
  const noop = run('start');
  assert.equal(noop.changeRequired, false);
  approve(noop);
  assert.equal(run('start','apply').state, 'unchanged');
  assert.equal(calls().filter(args => args[2] === 'start').length, 1);
  const db = new DatabaseSync(config.database);
  try {
    assert.equal(db.prepare('SELECT state FROM vm_lifecycle WHERE digest=?').get(envelope.digest).state, 'verified');
  } finally { db.close(); }
});

test('ECS checks account and identity before graceful stop and again for readback', t => {
  const { state, calls, run, approve } = setup(t, 'aliyun');
  state('Running');
  approve(run('stop'));
  state('Running', {account:'9999999999'});
  assert.match(run('stop','apply',1), /account mismatch/);
  state('Running');
  const result = run('stop','apply');
  assert.equal(result.status, 'Stopped');
  assert.deepEqual(calls().slice(-3), [
    ['ecs','StopInstance','--region','cn-hangzhou','--InstanceId','i-test','--ForceStop','false','--StoppedMode','KeepCharging'],
    ['sts','GetCallerIdentity'],
    ['ecs','DescribeInstances','--RegionId','cn-hangzhou','--InstanceIds','["i-test"]'],
  ]);
  approve(run('start'));
  assert.equal(run('start','apply').status, 'Running');
});

test('reject forged, expired, mismatched or stale approvals without sending commands', t => {
  const { state, calls, run, approve, save, config } = setup(t);
  state('RUNNING');
  const envelope = run('stop');
  approve(envelope, generateKeyPairSync('ed25519').privateKey);
  assert.match(run('stop','apply',1), /Invalid operator/);
  const stale = structuredClone(envelope);
  stale.plan.issuedAt -= 310000;
  stale.plan.expiresAt -= 310000;
  approve(stale);
  assert.match(run('stop','apply',1), /expired/);
  approve(envelope);
  assert.match(run('start','apply',1), /mismatch/);
  save('plan', { ...envelope, plan:{...envelope.plan,state:'TERMINATED'} });
  assert.match(run('stop','apply',1), /mismatch/);
  approve(envelope);
  config.adapter = '/different';
  assert.match(run('stop','apply',1), /mismatch/);
  delete config.adapter;
  assert.equal(calls().length, 1);
  state('RUNNING', {uid:'456'});
  assert.match(run('stop','apply',1), /identity mismatch/);
  state('STOPPING');
  assert.match(run('stop','apply',1), /drift/);
  assert(calls().every(args=>args[2]==='describe'));
});

test('bounded timeout, no redispatch, independent read-only reconciliation', t => {
  const { state, run, approve, calls } = setup(t);
  state('RUNNING',{stuck:true});
  const envelope = run('stop');
  approve(envelope);
  assert.equal(run('stop','apply',2).state,'uncertain');
  assert.equal(calls().length, 8);
  assert.match(run('stop','apply',1),/consumed/);
  assert.equal(run('stop','reconcile',2).state,'uncertain');
  const other = run('stop');
  approve(other);
  run('stop','apply',1);
  approve(envelope);
  state('TERMINATED');
  assert.equal(run('stop','reconcile').state,'verified');
  assert.equal(calls().filter(args=>args[2]==='stop').length,1);
});

test('shared deployment lock, unresolved deployment, legacy and immutable alias gates', t => {
  const { state, calls, run, approve, config } = setup(t);
  state('RUNNING');
  approve(run('stop'));
  const db = new DatabaseSync(config.database);
  const lock = new DatabaseSync(config.database + '.vm-dev.lock');
  try {
    lock.exec('BEGIN IMMEDIATE');
    run('stop','apply',1);
    lock.exec('ROLLBACK');
    db.exec(`CREATE TABLE deployment (target TEXT, state TEXT);
      INSERT INTO deployment VALUES ('vm-dev','applying');`);
    ensureBindingTable(db);
    for (const value of ['applying','uncertain','verifying']) {
      db.prepare('UPDATE deployment SET state=?').run(value);
      assert.match(run('stop','apply',1),/Unresolved software/);
    }
    db.exec("UPDATE deployment SET state='verified'");
    assert.match(run('stop','apply',1), /legacy/);
    db.exec("DELETE FROM deployment; BEGIN IMMEDIATE");
    enrollTargets(db, config);
    db.exec("COMMIT; UPDATE deployment_binding SET spec='{}' WHERE target='vm-dev'");
    assert.match(run('stop','apply',1), /binding changed/);
    assert(calls().every(args=>args[2]==='describe'));
    db.prepare("UPDATE deployment_binding SET spec=? WHERE target='vm-dev'").run(JSON.stringify(config.infrastructure['vm-dev']));
    assert.equal(run('stop','apply').state,'verified');
  } finally { lock.close(); db.close(); }
});

test('stopped after plan keeps deployment planned and permits signed restart before retry', t => {
  const { state, calls, run, approve, deploy } = setup(t);
  state('RUNNING');
  const plan = deploy('plan');
  state('TERMINATED');
  assert.throws(() => deploy('apply', plan.id), /not running/);
  assert.deepEqual(deploy('history').map(r => r.state), ['planned']);
  assert(!calls().some(args => args[0] === 'adapter'));
  approve(run('start'));
  assert.equal(run('start','apply').state, 'verified');
  assert.equal(deploy('apply', plan.id).digest, plan.digest);
  assert.deepEqual(calls().filter(args => args[0] === 'adapter'), [['adapter','apply']]);
});

test('production identity stays reserved across solutions, alias swaps and new aliases', t => {
  const { state, calls, run, approve, deploy, config } = setup(t);
  state('RUNNING');
  const { targets, infrastructure, lifecycle } = config;
  deploy('plan');
  config.solution = 'other';
  assert.throws(() => deploy('plan'), /binding changed/);
  config.solution = 'sample';
  targets.production = 'vm-dev';
  targets.dev = 'vm-prod';
  lifecycle['vm-prod'] = lifecycle['vm-dev'];
  state('Running', infrastructure['vm-prod']);
  approve(run('stop'));
  assert.match(run('stop','apply',1), /binding changed/);
  targets.dev = 'fresh';
  infrastructure.fresh = infrastructure['vm-prod'];
  delete infrastructure['vm-prod'];
  lifecycle.fresh = lifecycle['vm-dev'];
  approve(run('stop'));
  assert.match(run('stop','apply',1), /already bound/);
  assert(calls().every(args => ['GetCallerIdentity','DescribeInstances'].includes(args[1]) || args[2] === 'describe'));
});

test('VM enrollment prevents the same resource entering deployment under a second alias', t => {
  const { state, run, approve, deploy, config } = setup(t);
  state('RUNNING');
  approve(run('start'));
  assert.equal(run('start','apply').state,'unchanged');
  config.targets.dev = 'duplicate';
  config.infrastructure.duplicate = config.infrastructure['vm-dev'];
  delete config.infrastructure['vm-dev'];
  assert.throws(() => deploy('plan'), /already bound/);
  assert.deepEqual(deploy('history'), []);
});
