import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync,readFileSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

test('promote verified bytes and reconcile interrupted writes', t => {
  const dir = mkdtempSync(join(tmpdir(),'mdn-deploy-'));
  t.after(() => rmSync(dir,{recursive:true,force:true}));
  const path = name => join(dir,name);
  const targets = {dev:'customer-dev',staging:'customer-stage',production:'customer-prod'};
  writeFileSync(path('config'), JSON.stringify({solution:'demo',targets,database:path('journal'),adapter:path('adapter')}));
  writeFileSync(path('adapter'), `#!/usr/bin/env node
const fs=require('node:fs'), [op,target,digest]=process.argv.slice(2);
const file=__dirname+'/'+target;
if(op==='apply') {
  fs.appendFileSync(__dirname+'/writes', target+'\\n');
  if(fs.existsSync(__dirname+'/fail-before')) process.exit(1);
  fs.writeFileSync(file,digest);
  if(fs.existsSync(__dirname+'/fail-after')) process.exit(1);
}
console.log(JSON.stringify({target,digest:fs.readFileSync(file,'utf8'),
 installation:{instance:target,storage:'db',release:'release',projection:'projection',bindings:'bindings',runtime:'runtime'}}));
`,{mode:0o700});
  const cli = (...args) => JSON.parse(execFileSync(process.execPath,
    ['deployment/deploy.mjs',args[0],path('config'),...args.slice(1)],{stdio:['ignore','pipe','pipe']}));
  const archive = path('archive');
  const sha = value => createHash('sha256').update(value).digest('hex');
  const plan = (stage,value) => cli('plan',stage,archive,sha(value)).id;
  writeFileSync(archive,'first');
  assert.throws(() => plan('production','first'),/Previous stage/);
  const first = plan('dev','first');
  const stale = plan('dev','first');
  writeFileSync(archive,'changed');
  assert.throws(() => cli('apply',first),/checksum mismatch/);
  writeFileSync(archive,'first');
  cli('apply',first);
  cli('apply',first);
  assert.throws(() => cli('apply',stale),/Stale plan/);
  for (const stage of ['staging','production']) cli('apply',plan(stage,'first'));
  cli('apply',plan('dev','first'));
  assert.equal(cli('status','dev').digest,sha('first'));
  writeFileSync(archive,'second');
  const second = plan('dev','second');
  writeFileSync(path('fail-before'),'');
  assert.throws(() => cli('apply',second));
  assert.throws(() => cli('verify',second),/receipt/);
  assert.throws(() => plan('staging','second'),/unresolved rollout/);
  cli('recover',second);
  rmSync(path('fail-before'));
  const retry = plan('dev','second');
  writeFileSync(path('fail-after'),'');
  assert.throws(() => cli('apply',retry));
  assert.throws(() => cli('apply',plan('dev','second')),/UNIQUE/);
  assert.throws(() => cli('apply',retry),/concurrently/);
  cli('verify',retry);
  assert.deepEqual(cli('events',retry).map(e=>e.state), ['planned','applying','uncertain','verifying','verified']);
  const history = cli('history');
  assert.equal(history.find(row=>row.id===second).state,'recovered');
  assert.equal(history.find(row=>row.id===retry).state,'verified');
  assert.equal(readFileSync(path('writes'),'utf8').trim().split('\n').length,5);
});
