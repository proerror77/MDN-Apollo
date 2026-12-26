import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { DatabaseSync } from 'node:sqlite';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const digest = 'd'.repeat(64);
const uid = '9007199254740993123';
const zone = 'https://www.googleapis.com/compute/v1/projects/demo-sales/zones/us-central1-a';
const instance = { zone, selfLink: zone + '/instances/sales', status: 'RUNNING', name: 'sales', id: uid,
  networkInterfaces: [{ networkIP: '192.0.2.1' }] };

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'mdn-registration-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = file => join(dir, file);
  const json = (file, value) => writeFileSync(path(file), JSON.stringify(value));
  const script = (name, body) => writeFileSync(path(name), '#!' + process.execPath +
    "\nconst fs = require('node:fs'); process.chdir(__dirname);\n" + body, { mode: 0o700 });
  const config = { solution: 'demo', database: path('deploy.sqlite'), adapter: path('mdn-ssh'),
    targets: { dev: 'dev', staging: 'pre', production: 'prod' },
    infrastructure: {
      dev: { provider: 'aliyun', kind: 'vm', account: '1234567890123456', location: 'cn-hangzhou',
        resourceId: 'i-sales', uid: 'i-sales' },
      pre: { provider: 'aliyun', kind: 'vm', account: '1234567890123456', location: 'cn-hangzhou',
        resourceId: 'i-staging', uid: 'i-staging' },
      prod: { provider: 'gcp', kind: 'vm', account: 'demo-sales', location: 'us-central1-a',
        resourceId: 'sales', uid },
    } };
  script('gcloud', "process.stdout.write(fs.readFileSync('instance'))");
  script('aliyun', "process.stdout.write(fs.readFileSync(process.argv[2]))");
  script('ssh', "console.log('hostname ' + JSON.parse(fs.readFileSync('host')))");
  script('mdn-ssh', `
    const [op,target,sha,archive] = process.argv.slice(2);
    fs.appendFileSync('operations', JSON.stringify([op,target,sha,archive]) + '\\n');
    if (fs.existsSync('stall')) setInterval(() => {}, 1000);
    if (fs.existsSync('fail')) {
      console.error('PRIVATE_ERROR');
      console.log('PRIVATE_OUTPUT');
      process.exit(1);
    }
    if (fs.existsSync('drift')) fs.writeFileSync('instance','{}');
    console.log(fs.readFileSync('receipt','utf8'));
  `);
  json('instance', instance);
  json('host', '192.0.2.1');
  json('sts', { AccountId: config.infrastructure.dev.account });
  json('ecs', { TotalCount: 1, Instances: { Instance: [{ RegionId: 'cn-hangzhou',
    InstanceId: 'i-sales', Status: 'Running', InnerIpAddress: { IpAddress: ['192.0.2.1'] } }] } });
  json('receipt', { target: 'prod', digest, installation: { release: 'release-1' } });
  writeFileSync(path('operations'), '');
  const cli = (command, ...args) => {
    json('config', config);
    return JSON.parse(execFileSync(process.execPath, ['deploy.mjs', command, path('config'), ...args],
      { env: { PATH: dir }, encoding: 'utf8', stdio: 'pipe' }));
  };
  return { cli, config, json, read: file => readFileSync(path(file), 'utf8') };
}

test('register probes one stage before reserving all aliases and refuses route, account and UID drift', t => {
  const { cli, config, json, read } = fixture(t);
  json('instance', { ...instance, status: 'TERMINATED' });
  assert.throws(() => cli('register', 'production'), /not running/);
  json('instance', instance);
  json('host', '192.0.2.2');
  assert.throws(() => cli('register', 'production'), /SSH target mismatch/);
  json('host', '192.0.2.1');
  json('sts', { AccountId: '9999999999999999' });
  assert.throws(() => cli('register', 'dev'), /account mismatch/);
  const db = new DatabaseSync(config.database);
  t.after(() => db.close());
  const count = () => db.prepare('SELECT count(*) AS n FROM deployment_binding').get().n;
  assert.equal(count(), 0);
  json('sts', { AccountId: config.infrastructure.dev.account });
  assert.equal(cli('register', 'dev').infrastructure.uid, 'i-sales');
  assert.equal(count(), 3);
  assert.throws(() => cli('attest', 'production', digest), /not registered/);
  for (let n = 0; n < 2; n++)
    assert.equal(cli('register', 'production').infrastructure.transport, 'ssh');
  assert.equal(db.prepare('SELECT count(*) AS n FROM deployment_registration').get().n, 2);
  json('instance', { ...instance, id: '123' });
  assert.throws(() => cli('attest', 'production', digest), /identity mismatch/);
  config.infrastructure.prod.uid = '123';
  assert.throws(() => cli('register', 'production'), /binding changed/);
  assert.throws(() => cli('attest', 'production', digest), /binding changed/);
  assert.equal(read('operations'), '');
});

test('attest verifies only, rechecks resource, and never qualifies promotion or changes journal', t => {
  const { cli, config, json, read } = fixture(t);
  cli('register', 'production');
  const journal = readFileSync(config.database);
  const attested = cli('attest', 'production', digest);
  assert.equal(attested.installation.release, 'release-1');
  assert.equal(attested.infrastructure.uid, uid);
  assert.deepEqual(JSON.parse(read('operations')), ['attest', 'prod', digest, 'demo']);
  assert.throws(() => cli('attest', 'production', 'invalid'), /Expected archive SHA256/);
  assert.throws(() => cli('attest', 'production', 'f'.repeat(64)), /receipt does not identify/);
  json('receipt', { target: 'prod', digest, installation: { release: ' ' } });
  assert.throws(() => cli('attest', 'production', digest), /Missing installation release/);
  json('receipt', { target: 'prod', digest, installation: { release: 'release-1' } });
  json('drift', true);
  assert.throws(() => cli('attest', 'production', digest), /identity mismatch/);
  json('instance', instance);
  json('fail', true);
  assert.throws(() => cli('attest', 'production', digest), error =>
    /Read-only adapter verification failed/.test(error.message) && !/PRIVATE_/.test(error.message));
  config.adapter += '-other';
  assert.throws(() => cli('attest', 'production', digest), /adapter changed/);
  assert.deepEqual(readFileSync(config.database), journal);
  assert.deepEqual(cli('history'), []);
  assert.ok(read('operations').trim().split('\n').every(line => JSON.parse(line)[0] === 'attest'));
});

test('attest refuses conflicts under the shared deployment and lifecycle lock', t => {
  const { cli, config, read } = fixture(t);
  cli('register', 'production');
  const lock = new DatabaseSync(config.database + '.prod.lock');
  try {
    lock.exec('BEGIN IMMEDIATE');
    assert.throws(() => cli('attest', 'production', digest), /locked/);
  } finally { lock.close(); }
  const db = new DatabaseSync(config.database);
  t.after(() => db.close());
  db.exec(`INSERT INTO deployment (id,solution,stage,target,archive,digest,config,state)
    VALUES ('1','demo','production','prod','archive','digest','config','uncertain')`);
  assert.throws(() => cli('attest', 'production', digest), /unresolved rollout/);
  db.exec(`UPDATE deployment SET state='recovered';
    CREATE TABLE vm_lifecycle (target TEXT, state TEXT);
    INSERT INTO vm_lifecycle VALUES ('prod','uncertain')`);
  assert.throws(() => cli('attest', 'production', digest), /Unresolved VM/);
  delete config.infrastructure;
  assert.throws(() => cli('attest', 'production', digest), /configured cloud stage/);
  assert.throws(() => cli('register', 'production'), /configured cloud stage/);
  assert.equal(read('operations'), '');
});

test('a standalone site pins production even when the promotion chain is configured later', t => {
  const { cli, config, read } = fixture(t);
  const { targets, infrastructure } = config;
  config.targets = { production: 'prod' };
  config.infrastructure = { prod: infrastructure.prod };
  assert.equal(cli('register', 'production').stage, 'production');
  assert.equal(cli('attest', 'production', digest).digest, digest);
  const db = new DatabaseSync(config.database);
  t.after(() => db.close());
  const count = () => db.prepare('SELECT count(*) AS n FROM deployment_binding').get().n;
  assert.equal(count(), 1);
  assert.throws(() => cli('plan', 'production', 'missing', digest), /distinct target/);
  assert.throws(() => cli('register', 'dev'), /distinct target/);
  config.targets = { dev: 'prod' };
  assert.throws(() => cli('register', 'dev'), /binding changed/);
  config.targets = { dev: 'alternate' };
  config.infrastructure = { alternate: infrastructure.prod };
  assert.throws(() => cli('register', 'dev'), /already bound/);
  assert.equal(count(), 1);
  config.targets = targets;
  config.infrastructure = infrastructure;
  assert.equal(cli('register', 'production').infrastructure.uid, uid);
  assert.equal(count(), 3);
  assert.throws(() => cli('attest', 'dev', digest), /not registered/);
  assert.equal(read('operations').trim().split('\n').length, 1);
});

test('custom verify uses no archive and cannot hold the registration lock indefinitely', t => {
  const { cli, config, json, read } = fixture(t);
  config.adapter = config.adapter.replace('mdn-ssh', 'custom');
  writeFileSync(config.adapter, read('mdn-ssh'), { mode: 0o700 });
  cli('register', 'production');
  cli('attest', 'production', digest);
  assert.deepEqual(JSON.parse(read('operations')), ['verify', 'prod', digest, '']);
  config.attestTimeoutMs = 200;
  json('stall', true);
  assert.throws(() => cli('attest', 'production', digest), /verification timed out/);
  cli('register', 'production');
});

test('direct bundled mdn-ontology-rollout.mjs routes to read-only POST attest and never mutates installation.json', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'mdn-registration-foundry-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = file => join(dir, file);
  const digestA = 'a'.repeat(64);
  const digestB = 'b'.repeat(64);
  const requests = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      requests.push([req.method, req.url, Buffer.concat(chunks).toString('utf8')]);
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/health') {
        if (req.method !== 'GET') return res.writeHead(405).end();
        return res.end(JSON.stringify({ status: 'ok', ontologyRelease: 'release-live-b' }));
      }
      if (req.url === '/ontology/services/installed_solution_views') {
        if (req.method !== 'POST') return res.writeHead(405).end();
        return res.end(JSON.stringify({
          views: [{ solution: 'demo', archiveDigest: digestB, ontologyRelease: 'release-live-b' }],
        }));
      }
      res.writeHead(404).end();
    });
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());

  writeFileSync(path('gcloud'), `#!${process.execPath}\nprocess.stdout.write(${JSON.stringify(JSON.stringify(instance))});\n`, { mode: 0o700 });
  const cachedState = JSON.stringify({ digest: digestA, release: 'release-cached-a' });
  writeFileSync(path('installation.json'), cachedState);
  writeFileSync(path('foundry-target.json'), JSON.stringify({
    target: 'prod',
    stateDir: dir,
    serviceManager: 'none',
    controlPlaneUrl: `http://127.0.0.1:${server.address().port}`,
  }));

  const runDeploy = async (cfg, command, ...args) => {
    writeFileSync(path('config.json'), JSON.stringify(cfg));
    const { stdout } = await execFileAsync(process.execPath, ['deploy.mjs', command, path('config.json'), ...args], {
      env: {
        PATH: `${dir}:${dirname(process.execPath)}:/usr/bin:/bin`,
        MDN_FOUNDRY_CONFIG: path('foundry-target.json'),
      },
      encoding: 'utf8',
    });
    return JSON.parse(stdout);
  };

  const baseConfig = {
    solution: 'demo',
    database: path('deploy.sqlite'),
    adapter: resolve('adapters/foundry/mdn-ontology-rollout.mjs'),
    targets: { production: 'prod' },
    infrastructure: {
      prod: { provider: 'gcp', kind: 'vm', account: 'demo-sales', location: 'us-central1-a', resourceId: 'sales', uid },
    },
  };

  const reg = await runDeploy(baseConfig, 'register', 'production');
  assert.equal(reg.target, 'prod');
  const journal = readFileSync(baseConfig.database);

  // Cached digest A != live POST view digest B: MUST fail closed and leave installation.json byte-for-byte unchanged.
  await assert.rejects(
    runDeploy(baseConfig, 'attest', 'production', digestA),
    /Read-only adapter verification failed/,
  );
  assert.equal(readFileSync(path('installation.json'), 'utf8'), cachedState);

  // Matching live POST view digest B: MUST succeed read-only and leave installation.json byte-for-byte unchanged.
  const attested = await runDeploy(baseConfig, 'attest', 'production', digestB);
  assert.equal(attested.digest, digestB);
  assert.equal(attested.installation.release, 'release-live-b');
  assert.equal(readFileSync(path('installation.json'), 'utf8'), cachedState);
  assert.deepEqual(readFileSync(baseConfig.database), journal);
  assert.deepEqual(requests, [
    ['POST', '/ontology/services/installed_solution_views', '{}'],
    ['GET', '/health', ''],
    ['POST', '/ontology/services/installed_solution_views', '{}'],
    ['GET', '/health', ''],
  ]);

  // Symlinked alias to mdn-ontology-rollout.mjs also routes strictly through read-only attest.
  const symlinkAdapter = path('symlink-ontology-adapter');
  symlinkSync(resolve('adapters/foundry/mdn-ontology-rollout.mjs'), symlinkAdapter);
  const symConfig = { ...baseConfig, database: path('sym.sqlite'), adapter: symlinkAdapter };
  await runDeploy(symConfig, 'register', 'production');
  await assert.rejects(runDeploy(symConfig, 'attest', 'production', digestA), /Read-only adapter verification failed/);
  assert.equal((await runDeploy(symConfig, 'attest', 'production', digestB)).installation.release, 'release-live-b');
  assert.equal(readFileSync(path('installation.json'), 'utf8'), cachedState);
});
