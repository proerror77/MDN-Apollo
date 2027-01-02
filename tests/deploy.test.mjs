import {test} from 'node:test';
import {testDatabase, testRegistry} from './postgres.mjs';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync,readFileSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

function controller(t, fleet) {
  const dir = mkdtempSync(join(tmpdir(),'mdn-deploy-'));
  t.after(() => rmSync(dir,{recursive:true,force:true}));
  const path = name => join(dir,name);
  const targets = {dev:'customer-dev',staging:'customer-stage',production:'customer-prod'};
  writeFileSync(path('config'), JSON.stringify({solution:'demo',targets,database:path('journal'),adapter:path('adapter'),fleet}));
  writeFileSync(path('adapter'), `#!/usr/bin/env node
const fs=require('node:fs'), [op,target,digest]=process.argv.slice(2);
const file=__dirname+'/'+target;
if(op==='apply') {
  fs.appendFileSync(__dirname+'/writes', target+'\\n');
  if(fs.existsSync(__dirname+'/fail-before')) process.exit(1);
  fs.writeFileSync(file,digest);
  if(fs.existsSync(__dirname+'/fail-after')) process.exit(3);
}
console.log(JSON.stringify({target,digest:fs.readFileSync(file,'utf8'),
 installation:{instance:target,storage:'db',release:'release',projection:'projection',bindings:'bindings',runtime:'runtime'}}));
`,{mode:0o700});
  const cli = (...args) => JSON.parse(execFileSync(process.execPath,
    ['deploy.mjs',args[0],path('config'),...args.slice(1)],{stdio:['ignore','pipe','pipe']}));
  const archive = path('archive');
  const sha = value => createHash('sha256').update(value).digest('hex');
  const plan = (stage,value) => cli('plan',stage,archive,sha(value)).id;
  return {path, cli, archive, plan, sha};
}

test('promote verified bytes and reconcile interrupted writes', t => {
  const {path, cli, archive, plan, sha} = controller(t);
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

async function fleetController(t) {
  const db = testDatabase(t);
  const registry = await testRegistry(t, {}, db);
  const { path, cli, sha } = controller(t, { ...db, installations: { dev: 'site' } });
  for (const version of ['1.0.0', '2.0.0']) {
    writeFileSync(path(version), version);
    await registry.registerRelease({
      solution: 'demo', solutionVersion: version, archiveDigest: sha(version), channel: 'release',
    });
  }
  await registry.registerInstallation({
    installationId: 'site', customer: 'acme', stage: 'dev', channel: 'release',
    desiredSolution: 'demo', desiredSolutionVersion: '1.0.0', desiredArchiveDigest: sha('1.0.0'),
  });
  const plan = version => cli('plan', 'dev', path(version), sha(version)).id;
  const pin = version => registry.upsertEntity('site', {
    entityId: 'ea', product: 'demo', channel: 'dev', desiredVersion: version, desiredDigest: sha(version),
  });
  return { registry, path, cli, sha, plan, pin };
}

for (const frozen of [false, true]) {
  test('recover restores verified bytes despite ' + (frozen ? 'a frozen copy' : 'a conflicting copy target'), async t => {
    const { registry, path, cli, sha, plan, pin } = await fleetController(t);
    cli('apply', plan('1.0.0'));
    const next = plan('2.0.0');
    await registry.setDesired({
      installationId: 'site', desiredSolutionVersion: '2.0.0', desiredArchiveDigest: sha('2.0.0'),
    });
    await pin('1.0.0');
    assert.throws(() => cli('apply', next), /Promotion blocked: entity ea/);
    assert.equal(cli('history').at(-1).state, 'planned');
    await pin('2.0.0');
    writeFileSync(path('fail-after'), '');
    assert.throws(() => cli('apply', next));
    rmSync(path('fail-after'));
    assert.equal(readFileSync(path('customer-dev'), 'utf8'), sha('2.0.0'));
    assert.equal(cli('history').at(-1).state, 'uncertain');

    if (frozen) await registry.createFreeze({ scope: 'channel:dev', reason: 'hold copy' });
    const hold = await registry.createFreeze({ scope: 'channel:release', reason: 'hold site' });
    assert.throws(() => cli('recover', next), /active channel:release freeze/);
    await registry.liftFreeze(hold.id);
    assert.equal(cli('recover', next).digest, sha('1.0.0'));
    assert.equal(readFileSync(path('customer-dev'), 'utf8'), sha('1.0.0'));
    assert.equal(cli('history').at(-1).state, 'recovered');
  });
}

test('recover restores a frozen add-on but still honors the main product freeze', async t => {
  const { registry, path, cli, sha, plan } = await fleetController(t);
  for (const version of ['3.0.0', '4.0.0']) {
    writeFileSync(path(version), version);
    await registry.registerRelease({
      solution: 'Pack', kind: 'agent-pack', solutionVersion: version, archiveDigest: sha(version), channel: 'release',
    });
  }
  cli('apply', plan('3.0.0'));
  const next = plan('4.0.0');
  writeFileSync(path('fail-after'), '');
  assert.throws(() => cli('apply', next));
  rmSync(path('fail-after'));
  assert.equal(readFileSync(path('customer-dev'), 'utf8'), sha('4.0.0'));
  await registry.createFreeze({ scope: 'product:Pack', reason: 'hold Pack' });
  const main = await registry.createFreeze({ scope: 'product:demo', reason: 'hold site' });
  assert.throws(() => cli('recover', next), /active product:demo freeze/);
  await registry.liftFreeze(main.id);
  assert.equal(cli('recover', next).digest, sha('3.0.0'));
  assert.equal(readFileSync(path('customer-dev'), 'utf8'), sha('3.0.0'));
  assert.equal(cli('history').at(-1).state, 'recovered');
  assert.throws(() => plan('4.0.0'), /active product:Pack freeze/);
});

test('recover completes an interrupted first deployment despite a frozen copy', async t => {
  const { registry, path, cli, sha, plan, pin } = await fleetController(t);
  await pin('1.0.0');
  const first = plan('1.0.0');
  writeFileSync(path('fail-before'), '');
  assert.throws(() => cli('apply', first));
  rmSync(path('fail-before'));
  await registry.createFreeze({ scope: 'channel:dev', reason: 'hold copy' });
  // Ordinary gate options cannot request the controller's recovery exception.
  await assert.rejects(registry.checkGate('site', {
    archiveDigest: sha('1.0.0'), controllerRecovery: true,
  }), /active channel:dev freeze for entity ea/);
  assert.equal(cli('recover', first).digest, sha('1.0.0'));
  assert.equal(readFileSync(path('customer-dev'), 'utf8'), sha('1.0.0'));
  assert.equal(cli('history').at(-1).state, 'recovered');
});

for (const interrupted of [true, false]) {
  test(`controller config upgrade preserves ${interrupted ? 'interrupted' : 'verified'} history`, t => {
    const {path, cli, archive, plan, sha} = controller(t);
    const original = readFileSync(path('config'));
    const config = JSON.parse(original);
    const save = fleet => writeFileSync(path('config'), JSON.stringify({...config, fleet}));
    const fleet = testDatabase(t);
    writeFileSync(archive, 'first');
    const first = plan('dev', 'first');
    cli('apply', first);
    const stale = plan('dev', 'first');
    assert.equal(cli('status', 'dev').digest, sha('first'));

    if (interrupted) {
      writeFileSync(archive, 'next');
      const next = plan('dev', 'next');
      writeFileSync(path('fail-before'), '');
      assert.throws(() => cli('apply', next));
      assert.equal(cli('history').at(-1).state, 'uncertain');
      save({database: path('legacy')});
      const stop = /history.*old build.*original configuration.*old fleet/i;
      assert.throws(() => cli('recover', next), stop);
      save(fleet);
      for (const op of ['verify', 'recover']) assert.throws(() => cli(op, next), stop);
      assert.throws(() => plan('dev', 'next'), stop);
      assert.equal(cli('history').at(-1).state, 'uncertain');

      // Restore the exact bytes accepted by the original controller before settling.
      writeFileSync(path('config'), original);
      rmSync(path('fail-before'));
      cli('recover', next);
      assert.equal(cli('history').at(-1).state, 'recovered');
    }
    const before = cli('history');
    save(fleet);
    assert.throws(() => cli('apply', stale), /configuration mismatch/);
    assert.throws(() => cli('status', 'dev'), /No matching verified deployment/);
    // Re-plan the last verified archive. Applying the same digest only verifies it.
    writeFileSync(archive, 'first');
    const writes = readFileSync(path('writes'), 'utf8');
    cli('apply', plan('dev', 'first'));
    assert.equal(cli('status', 'dev').digest, sha('first'));
    assert.equal(readFileSync(path('writes'), 'utf8'), writes);
    writeFileSync(archive, 'next');
    cli('apply', plan('dev', 'next'));
    assert.equal(cli('status', 'dev').digest, sha('next'));
    assert.deepEqual(cli('history').slice(0, before.length), before);
  });
}

function upgradeConfig(t, path) {
  const config = JSON.parse(readFileSync(path('config')));
  writeFileSync(path('config'), JSON.stringify({...config, fleet: testDatabase(t)}));
}

test('restore verified A before recreating the pending plan for B', t => {
  const {path, cli, sha} = controller(t);
  const plan = version => cli('plan', 'dev', path(version), sha(version)).id;
  writeFileSync(path('A'), 'A');
  writeFileSync(path('B'), 'B');
  cli('apply', plan('A'));
  const original = plan('B');
  upgradeConfig(t, path);
  assert.throws(() => cli('apply', original), /configuration mismatch/);

  // Recreating B too early records the old verified row as its predecessor.
  const premature = plan('B');
  const restored = plan('A');
  cli('apply', restored);
  assert.equal(cli('status', 'dev').digest, sha('A'));
  assert.throws(() => cli('apply', premature), /Stale plan/);
  assert.equal(readFileSync(path('writes'), 'utf8'), 'customer-dev\n');
  const fresh = plan('B');
  assert.equal(cli('history').find(row => row.id === fresh).previous, restored);
  cli('apply', fresh);
  assert.equal(cli('status', 'dev').digest, sha('B'));
  assert.equal(cli('history').find(row => row.id === original).state, 'planned');
});

test('a lagging stage keeps its verified history and regains status on promotion', t => {
  const {path, cli, sha} = controller(t);
  const plan = (stage, version) => cli('plan', stage, path(version), sha(version)).id;
  writeFileSync(path('A'), 'A');
  writeFileSync(path('B'), 'B');
  cli('apply', plan('dev', 'A'));
  cli('apply', plan('staging', 'A'));
  cli('apply', plan('dev', 'B'));
  const writes = readFileSync(path('writes'), 'utf8');
  upgradeConfig(t, path);
  cli('apply', plan('dev', 'B'));
  assert.throws(() => plan('staging', 'A'), /Previous stage must verify this exact archive first/);
  assert.throws(() => cli('status', 'staging'), /No matching verified deployment/);
  const latest = cli('history').findLast(row => row.stage === 'staging' && row.state === 'verified');
  assert.equal(latest.digest, sha('A'));
  assert.equal(readFileSync(path('writes'), 'utf8'), writes);

  cli('apply', plan('staging', 'B'));
  assert.equal(cli('status', 'staging').digest, sha('B'));
  assert.equal(readFileSync(path('writes'), 'utf8'), writes + 'customer-stage\n');
});
