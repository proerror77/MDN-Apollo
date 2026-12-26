import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir } from 'node:os';
import { validateSpec, validateTargets } from '../infrastructure/providers.mjs';

const ecs = { provider: 'aliyun', account: '1234567890123456', location: 'cn-hangzhou',
  kind: 'vm', resourceId: 'i-sales', uid: 'i-sales' };
const ack = { ...ecs, kind: 'kubernetes', resourceId: 'c456', uid: 'c456' };
const gce = { provider: 'gcp', account: 'demo-sales', location: 'us-central1-a',
  kind: 'vm', resourceId: 'vm-sales', uid: '9007199254740993123' };
const gke = { ...gce, kind: 'kubernetes', location: 'us-central1', resourceId: 'sales', uid: 'uid-a1' };
const zone = 'https://www.googleapis.com/compute/v1/projects/demo-sales/zones/us-central1-a';
const instance = { zone, selfLink: zone + '/instances/vm-sales', status: 'RUNNING', name: 'vm-sales', id: gce.uid };
const cluster = { location: gke.location, id: gke.uid, name: gke.resourceId, status: 'RUNNING',
  selfLink: 'https://container.googleapis.com/v1/projects/demo-sales/locations/us-central1/clusters/sales' };

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'mdn-infra-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = name => join(dir, name);
  const json = (name, data) => writeFileSync(path(name), JSON.stringify(data));
  const script = (name, body) => writeFileSync(path(name), '#!' + process.execPath +
    "\nconst fs=require('node:fs');process.chdir(__dirname);\n" + body, { mode: 0o700 });
  for (const executable of ['aliyun', 'gcloud']) {
    script(executable, `
const args=process.argv.slice(2);
fs.appendFileSync('calls', args.join(' ')+'\\n');
if(fs.existsSync('deny')) {console.error('SENSITIVE_CLOUD_OUTPUT');process.exit(1)}
const key = ['sts','ecs','cs','compute','container'].includes(args[0]) ? args[0] : 'invalid';
process.stdout.write(fs.readFileSync(key));
`);
  }
  script('adapter', `
const [op,target,digest]=process.argv.slice(2);
fs.appendFileSync('adapter-log',op+'\\n');
if(op==='apply')fs.writeFileSync('installed',digest);
if(fs.existsSync('drift'))fs.writeFileSync('compute','{}');
console.log(JSON.stringify({target,digest:fs.readFileSync('installed','utf8'),
 installation:{instance:target,storage:'db',release:'release',projection:'v1',bindings:'b',runtime:'r'}}));
`);
  const run = (file, ...args) => JSON.parse(execFileSync(process.execPath, [file, ...args],
    { encoding: 'utf8', stdio: 'pipe', env: { PATH: dir } }));
  const cli = (command, ...args) => run('deploy.mjs', command, path('config'), ...args);
  const inspect = spec => { json('spec', spec); return run('bin/apollo-infrastructure.mjs', 'inspect', path('spec')); };
  const config = { solution: 'demo', database: path('deploy.sqlite'), adapter: path('adapter'),
    targets: { dev: 'dev', staging: 'pre', production: 'prod' }, infrastructure: structuredClone({ dev: gce, pre: gke, prod: ecs }) };
  json('config', config);
  json('compute', instance);
  json('container', cluster);
  json('sts', { AccountId: ecs.account });
  json('ecs', { TotalCount: 1, Instances: { Instance: [{ RegionId: ecs.location, InstanceId: ecs.uid, Status: 'Running' }] } });
  json('cs', { cluster_id: ack.uid, region_id: ack.location, state: 'running' });
  const plan = (stage, content) => {
    writeFileSync(path(content), content);
    return cli('plan', stage, path(content), createHash('sha256').update(content).digest('hex'));
  };
  return { cli, inspect, plan, config, json, path, read: name => readFileSync(path(name), 'utf8') };
}

test('infrastructure requires a complete, distinct and unambiguous set of targets', () => {
  for (const spec of [null, { ...ecs, uid: 'other' }, { ...ack, location: '--other' },
    { ...gke, account: 'bad/account' }, { ...gce, uid: 1234 }, { ...gce, command: 'abc' }])
    assert.throws(() => validateSpec(spec), /Invalid infrastructure/);
  assert.throws(() => validateTargets({ a: gce }, ['a', 'b']), /all infrastructure/);
  assert.throws(() => validateTargets({ a: gce, b: gce }, ['a', 'b']), /Duplicate cloud/);
});

test('inspect reads only pinned resources and omits raw cloud output', t => {
  const { inspect, read, json } = fixture(t);
  for (const spec of [ecs, ack, gce, gke]) {
    const { observedAt, status, ...identity } = inspect(spec);
    assert(Number.isFinite(Date.parse(observedAt)));
    assert.equal(status.toLowerCase(), 'running');
    assert.deepEqual(identity, spec);
  }
  assert.match(read('calls'), /ecs DescribeInstances --RegionId cn-hangzhou --InstanceIds \["i-sales"\]/);
  assert.match(read('calls'), /cs GET \/clusters\/c456 --region cn-hangzhou/);
  assert.match(read('calls'), /compute instances describe vm-sales --project=demo-sales --zone=us-central1-a/);
  assert.match(read('calls'), /container clusters describe sales --project=demo-sales --location=us-central1/);
  json('compute', { ...instance, status: 'TERMINATED' });
  assert.equal(inspect(gce).status, 'TERMINATED');
  json('container', { ...cluster, selfLink: cluster.selfLink.replace('demo-sales', 'other-sales') });
  assert.throws(() => inspect(gke), /identity mismatch/);
  json('ecs', { TotalCount: 2, Instances: { Instance: [] } });
  assert.throws(() => inspect(ecs), /identity mismatch/);
  json('sts', { AccountId: '1234567890' });
  assert.throws(() => inspect(ack), /account mismatch/);
  json('deny', true);
  assert.throws(() => inspect(gce), e => /cloud probe failed/.test(e.message) && !e.message.includes('SENSITIVE_CLOUD_OUTPUT'));
});

test('deployment rechecks health and immutable target before and after writes, including recovery', t => {
  const { cli, read, json, path, plan, config } = fixture(t);
  json('compute', { ...instance, status: 'TERMINATED' });
  assert.throws(() => plan('dev', 'one'), /not running/);
  json('compute', instance);
  const first = plan('dev', 'one');
  assert.equal(first.infrastructure.uid, gce.uid);
  assert.equal(cli('apply', first.id).infrastructure.uid, gce.uid);
  json('compute', { ...instance, id: '456' });
  assert.throws(() => cli('verify', first.id), /identity mismatch/);
  assert.throws(() => cli('status', 'dev'), /identity mismatch/);
  assert.equal(read('adapter-log'), 'apply\n');
  json('compute', instance);
  assert.equal(cli('apply', plan('staging', 'one').id).infrastructure.uid, gke.uid);
  json('drift', true);
  const second = plan('dev', 'two');
  assert.throws(() => cli('apply', second.id), /identity mismatch/);
  assert.equal(cli('history').at(-1).state, 'uncertain');
  const db = new DatabaseSync(config.database);
  db.exec("CREATE TABLE vm_lifecycle(target TEXT,state TEXT); INSERT INTO vm_lifecycle VALUES ('dev','uncertain')");
  assert.throws(() => cli('recover', second.id), /Unresolved VM/);
  db.exec("UPDATE vm_lifecycle SET state='verified'");
  db.close();
  const log = read('adapter-log');
  assert.throws(() => cli('recover', second.id), /identity mismatch/);
  assert.equal(read('adapter-log'), log);
  rmSync(path('drift'));
  json('compute', instance);
  assert.equal(cli('recover', second.id).digest, first.digest);
  assert.equal(cli('status', 'dev').infrastructure.uid, gce.uid);
  json('compute', { ...instance, id: '456' });
  config.infrastructure.dev.uid = '456';
  json('config', config);
  assert.throws(() => plan('dev', 'one'), /binding changed/);
  delete config.infrastructure;
  json('config', config);
  assert.throws(() => plan('dev', 'one'), /binding changed/);
});

test('pending VM lifecycle decisions block software changes before applying', t => {
  const { cli, path, plan, config } = fixture(t);
  const row = plan('dev', 'one');
  const db = new DatabaseSync(config.database);
  db.exec("CREATE TABLE vm_lifecycle(target TEXT,state TEXT); INSERT INTO vm_lifecycle VALUES ('dev','uncertain')");
  db.close();
  assert.throws(() => cli('apply', row.id), /Unresolved VM/);
  assert.throws(() => readFileSync(path('adapter-log')), { code: 'ENOENT' });
  assert.equal(cli('history')[0].state, 'planned');
});

test('built-in alias transport must match cloud instance IP or cluster API address', t => {
  const { cli, json, path, plan, config } = fixture(t);
  const stub = (name, value) => writeFileSync(path(name), '#!' + process.execPath +
    '\nconsole.log(' + JSON.stringify(value) + ');', { mode: 0o700 });
  json('compute', { ...instance, networkInterfaces: [{ networkIP: '192.0.2.5' }] });
  config.adapter = path('mdn-ssh');
  json('config', config);
  stub('ssh', 'hostname 192.0.2.8');
  assert.throws(() => plan('dev', 'one'), /SSH target mismatch/);
  stub('ssh', 'hostname 192.0.2.5');
  assert.equal(plan('dev', 'one').infrastructure.transport, 'ssh');
  // The independent Kubernetes test uses its own inventory and journal.
  config.database = path('kube.sqlite');
  config.adapter = path('mdn-kubernetes');
  config.targets = { ...config.targets, dev: 'pre', staging: 'dev' };
  json('config', config);
  json('container', { ...cluster, endpoint: '192.0.2.2' });
  stub('kubectl', 'https://192.0.2.6');
  assert.throws(() => plan('dev', 'two'), /Kubernetes target mismatch/);
  stub('kubectl', 'https://192.0.2.2');
  assert.equal(plan('dev', 'two').infrastructure.transport, 'kubernetes');
  assert.equal(cli('history').length, 1);
});
