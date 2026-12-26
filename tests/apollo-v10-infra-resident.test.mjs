import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const cli = fileURLToPath(new URL('../infrastructure/resident.mjs', import.meta.url));
const sha = s => createHash('sha256').update(s).digest('hex');
const exec = promisify(execFile);

test('resident inspection pins a local deployment without running an adapter', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'resident-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const save = (name, object) => writeFile(join(dir, name), JSON.stringify(object));
  const digest = sha('archive');
  const document = { id: 'Company', version: '1.0.0' };
  const definitionDigest = sha(JSON.stringify(document));
  const resident = { version: document.version, definitionDigest, release: sha('release'), runtimeId: sha('runtime') };
  const receipt = {
    solution: 'workshop', anchorInstallationId: 'anchor', digest, resident,
    solutionVersion: resident.version, definitionDigest, release: resident.release, runtimeId: resident.runtimeId,
    health: { status: 'degraded' },
  };
  const live = {
    status: 'ok', ontologyRelease: resident.release, definitionDigest,
    implementationDigest: resident.runtimeId, privateField: 'private-detail',
  };
  const requests = [];
  let redirect = false;
  const server = createServer((req, res) => {
    requests.push([req.method, req.url, req.headers.authorization]);
    if (redirect) res.writeHead(302, { Location: '/unexpected' });
    res.end(JSON.stringify(live));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const adapter = {
    product: receipt.solution, target: 'local', customerId: 'tenant', workshopInstallationId: 'anchor',
    foundryUrl: 'http://127.0.0.1:' + server.address().port,
  };
  await save('adapter', adapter);
  await save('spoke', {
    solution: receipt.solution, target: adapter.target, customer: adapter.customerId, installationId: 'local',
    stage: 'production', receiptFile: join(dir, 'receipt'),
  });
  await save('receipt', receipt);
  await save('installation.json', {
    format: 'ontology-installation-v1', definition: 'ontology.json', definitionDigest,
    implementation: { file: 'implementation.mjs', sha256: sha('implementation') },
  });
  const pkg = { format: 'eigos-ontology-package-v1', digest: definitionDigest,
    ontology: document.id, version: document.version, document };
  await save('ontology.json', pkg);
  await writeFile(join(dir, 'implementation.mjs'), 'implementation');
  const run = (pin = digest) => exec(process.execPath, [cli, join(dir, 'spoke'), join(dir, 'adapter'), dir, pin]);
  const { stdout } = await run();
  const result = JSON.parse(stdout);
  assert.equal(result.identityMatched, true);
  assert.equal(result.receiptHealth, 'degraded');
  assert.equal(result.deploymentAuthorized, false);
  assert.equal(result.cloudVerified, false);
  assert.equal(result.runtimeId, resident.runtimeId);
  assert.doesNotMatch(stdout, /private-detail/);
  assert.deepEqual(requests, [['GET', '/health', undefined]]);

  await assert.rejects(run(sha('other')), /receipt mismatch/);
  await save('receipt', { ...receipt, anchorInstallationId: 'different' });
  await assert.rejects(run(), /receipt mismatch/);
  await save('receipt', receipt);
  await save('adapter', { ...adapter, foundryUrl: 'http://127.0.0.1:4780@external.invalid:80' });
  await assert.rejects(run(), /loopback Foundry origin/);
  await save('adapter', adapter);
  await save('ontology.json', { ...pkg, document: { ...document, changed: true } });
  await assert.rejects(run(), /Ontology package mismatch/);
  await save('ontology.json', pkg);
  await writeFile(join(dir, 'implementation.mjs'), 'drift');
  await assert.rejects(run(), /Implementation checksum mismatch/);
  await writeFile(join(dir, 'implementation.mjs'), 'implementation');
  assert.equal(requests.length, 1);

  live.implementationDigest = sha('changed');
  await assert.rejects(run(), /Live Foundry identity/);
  live.implementationDigest = resident.runtimeId;
  live.ontologyRelease = sha('other');
  await assert.rejects(run(), /Live Foundry identity/);
  redirect = true;
  await assert.rejects(run(), /health unavailable/);
  assert.equal(requests.length, 4);
});
