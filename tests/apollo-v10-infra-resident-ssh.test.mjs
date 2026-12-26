import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';

const run = promisify(execFile);
const hash = value => createHash('sha256').update(value).digest('hex');

test('resident SSH proof pins target, solution, archive and live release without exposing site details', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'apollo-resident-ssh-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = name => join(dir, name);
  const save = (name, data) => writeFile(file(name), JSON.stringify(data));
  const target = 'prod', solution = 'workshop', digest = hash('archive'), release = hash('release');
  const document = { id: 'Example', version: '1.2.3' };
  const definitionDigest = hash(JSON.stringify(document));
  const runtimeId = hash('runtime');
  const live = { status: 'ok', ontologyRelease: release, definitionDigest, implementationDigest: runtimeId };
  const hits = [];
  const server = createServer((req, res) => {
    hits.push([req.method, req.url]);
    res.end(JSON.stringify(live));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  await save('adapter', { target, product: solution, customerId: 'tenant', workshopInstallationId: 'anchor',
    foundryUrl: 'http://127.0.0.1:' + server.address().port });
  await save('spoke', { target, solution, customer: 'tenant', installationId: 'site', stage: 'production',
    receiptFile: file('receipt') });
  const receipt = { solution, anchorInstallationId: 'anchor', digest, solutionVersion: document.version,
    definitionDigest, release, runtimeId, resident: { version: document.version, definitionDigest, release, runtimeId } };
  await save('receipt', receipt);
  await save('installation.json', { format: 'ontology-installation-v1', definition: 'ontology.json', definitionDigest,
    implementation: { file: 'implementation.mjs', sha256: hash('passive') } });
  await save('ontology.json', { format: 'eigos-ontology-package-v1', digest: definitionDigest,
    ontology: document.id, version: document.version, document });
  await writeFile(file('implementation.mjs'), 'passive');
  const config = { spokeConfig: file('spoke'), adapterConfig: file('adapter'), installationDir: dir };
  await save('site', config);
  const attest = (alias = target, pin = digest, product = solution) =>
    run(process.execPath, ['infrastructure/resident-ssh.mjs', file('site'), alias, pin, product]);
  const denied = promise => assert.rejects(promise, error =>
    error.stdout === '' && error.stderr === 'Resident deployment evidence unavailable or mismatched\n');
  const { stdout } = await attest();
  assert.deepEqual(JSON.parse(stdout), { target, digest, installation: { release } });
  assert.deepEqual(hits, [['GET', '/health']]);
  await denied(attest('other'));
  await denied(attest(target, digest, 'other'));
  await denied(attest(target, hash('other')));
  live.ontologyRelease = hash('stale');
  await denied(attest());
  live.ontologyRelease = release;
  await save('site', { ...config, installationDir: 'relative' });
  await denied(attest());
  await save('site', { ...config, extra: 'sensitive-field' });
  await denied(attest());
  assert.equal(hits.length, 4);
  assert.equal(await readFile(file('receipt'), 'utf8'), JSON.stringify(receipt));
});
