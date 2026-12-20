import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const entry = fileURLToPath(new URL('../infrastructure/inventory.mjs', import.meta.url));
const account = '1234567890123456';
const region = 'ap-northeast-1';
const project = 'synthetic-project';
const name = 'mdn-company';
const secret = 'hidden-provider-detail';

function fixture(t, args, replies, success = true) {
  const dir = mkdtempSync(join(tmpdir(), 'inventory-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, 'replies'), JSON.stringify(replies));
  const fake = `#!/bin/sh
exec "$NODE" "$HOME/cli.cjs" "$0" "$@"
`;
  for (const bin of ['gcloud', 'aliyun']) writeFileSync(join(dir, bin), fake, { mode: 0o700 });
  writeFileSync(join(dir, 'cli.cjs'), `
const fs = require('node:fs');
const log = 'calls';
const i = fs.existsSync(log) ? fs.readFileSync(log,'utf8').trim().split('\\n').length : 0;
fs.appendFileSync(log, JSON.stringify([require('node:path').basename(process.argv[2]),...process.argv.slice(3)])+'\\n');
const row = JSON.parse(fs.readFileSync('replies'))[i];
if(row.warning) console.error(row.warning);
if(row.exit) process.exitCode = row.exit;
console.log(row.raw ?? JSON.stringify(row));
`);
  const result = spawnSync(process.execPath, [entry, ...args], {
    cwd: dir, env: { HOME: dir, PATH: dir, NODE: process.execPath }, encoding: 'utf8',
  });
  const log = join(dir, 'calls');
  const calls = existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n').map(JSON.parse) : [];
  assert.equal(result.status, success ? 0 : 1, result.stderr);
  for (const value of [secret, account, project]) assert(!result.stderr.includes(value));
  assert(!result.stdout.includes(secret));
  if (!success) assert.equal(result.stdout, '');
  return { calls, report: success ? JSON.parse(result.stdout) : null };
}

const caller = { AccountId: account };
const ecs = ['aliyun','vm',account,region,name];
const ack = ['aliyun','kubernetes',account,region,name];
const gce = ['gcp','vm',project,'all',name];
const gke = ['gcp','kubernetes',project,'us-central1',name];

test('invalid scopes never invoke a cloud CLI; wrong STS account stops discovery', t => {
  for (const args of [[], [...ecs,'--all'], [...ack.slice(0,4),'*'], ['gcp','vm','--help','all',name]]) {
    assert.deepEqual(fixture(t, args, [], false).calls, []);
  }
  assert.deepEqual(fixture(t, ecs, [{ AccountId: '0000000000' }], false).calls,
    [['aliyun','sts','GetCallerIdentity']]);
});

test('ECS only projects scoped binding and status; no false empty success for malformed pages', t => {
  const vm = { InstanceId: 'i-123', InstanceName: name, RegionId: region, Status: 'Stopped', detail: secret };
  const page = { TotalCount: 1, PageNumber: 1, PageSize: 20, Instances: { Instance: [vm] } };
  const { calls, report } = fixture(t, ecs, [caller,page]);
  assert.deepEqual(calls[1], ['aliyun','ecs','DescribeInstances','--RegionId',region,'--InstanceName',name,
    '--PageSize','20','--PageNumber','1']);
  assert.deepEqual(report.resources, [{spec: { provider: 'aliyun', kind: 'vm', account, location: region,
    resourceId: 'i-123', uid: 'i-123' }, status: 'Stopped' }]);
  assert.equal(report.count, 1);
  for(const bad of [{ ...page, TotalCount: 2 }, { ...page, Instances: { Instance: [{...vm,RegionId:'cn-hangzhou'}] } },
    { raw: secret }, { ...page, NextToken: secret }]) fixture(t, ecs, [caller,bad], false);
});

test('ACK paginates, excludes partial names and rejects repeated rows', t => {
  const cluster = i => ({ cluster_id: 'c'+i, name: i === 20 ? name : name+'-other', region_id: region, state:'running' });
  const page = (n,clusters) => ({clusters,page_info:{page_number:n,page_size:20,total_count:21}});
  const first = page(1,Array.from({length:20},(_,i)=>cluster(i)));
  const { calls,report } = fixture(t,ack,[caller,first,page(2,[cluster(20)])]);
  assert.equal(report.count,1);
  assert.equal(report.resources[0].spec.uid,'c20');
  assert.deepEqual(calls[2], ['aliyun','cs','GET','/api/v1/clusters','--region_id',region,
    '--name',name,'--region',region,'--page_size','20','--page_number','2']);
  fixture(t,ack,[caller,first,page(2,[cluster(0)])],false);
});

test('GCE and GKE pin project and preserve canonical location; partial responses and CLI failures are redacted', t => {
  const zone = 'https://www.googleapis.com/compute/v1/projects/'+project+'/zones/us-central1-a';
  const vm = { name, zone, id:'123456789', selfLink: zone+'/instances/'+name, status:'RUNNING', detail: secret };
  const cluster = { name, location:'us-central1', id:'gke-123', status:'RUNNING',
    selfLink: 'https://container.googleapis.com/v1/projects/'+project+'/locations/us-central1/clusters/'+name };
  for (const [args, row] of [[gce,vm],[gke,cluster]]) {
    const { calls, report } = fixture(t,args,[[row]]);
    assert(calls[0].includes('--project='+project) && calls[0].includes('--filter=name='+name));
    assert.equal(report.resources[0].spec.location, row.location ?? 'us-central1-a');
    fixture(t,args,[[{...row,selfLink:row.selfLink.replace(project,'other-project')}]],false);
  }
  assert.equal(fixture(t,gce,[[]]).report.count,0);
  fixture(t,gce,[{raw:'[]',warning:secret}],false);
  fixture(t,gke,[{exit:1,warning:'SERVICE_DISABLED '+secret}],false);
  fixture(t,gke,[[{...cluster,location:'us-central2'}]],false);
});
