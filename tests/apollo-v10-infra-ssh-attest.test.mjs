import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtempSync, readFileSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';

const run = promisify(execFile);
test('SSH attestation uses live solution evidence and leaves stale installation state untouched', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-ssh-attest-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = file => join(dir, file);
  const digest = 'a'.repeat(64);
  const release = 'release-active';
  const view = { solution: 'demo', archiveDigest: digest, ontologyRelease: release };
  let views = [view];
  const methods = [];
  const server = createServer((req, res) => {
    methods.push(req.method);
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/health') return res.end(JSON.stringify({ status: 'ok', ontologyRelease: release }));
    if (req.url === '/ontology/services/installed_solution_views') return res.end(JSON.stringify({ views }));
    res.writeHead(404).end();
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const state = JSON.stringify({ digest, release: 'old' });
  writeFileSync(path('installation.json'), state);
  writeFileSync(path('deployment-target'), 'prod');
  writeFileSync(path('foundry-target.json'), JSON.stringify({ target: 'prod', stateDir: dir,
    serviceManager: 'none', controlPlaneUrl: 'http://127.0.0.1:' + server.address().port }));
  // Replace only the network hop. Exercise the real SSH, VM and Foundry adapters.
  writeFileSync(path('ssh'), '#!/bin/bash\nset -eu\n[[ $5 == prod && $6 == sudo && $7 == -n ]]\nshift 7\nexec "$@"\n', { mode: 0o700 });
  const env = { PATH: dir + ':/usr/bin:/bin', MDN_REMOTE_ROLLOUT: resolve('adapters/vm/mdn-rollout'),
    MDN_ETC_DIR: dir, MDN_BASE_DIR: path('base'), MDN_NODE_BIN: process.execPath };
  const attest = () => run('adapters/vm/mdn-ssh', ['attest', 'prod', digest, 'demo'], { env });
  assert.deepEqual(JSON.parse((await attest()).stdout), { target: 'prod', digest, installation: { release } });
  for (views of [[], [view, view], [{ ...view, archiveDigest: 'b'.repeat(64) }],
    [{ ...view, ontologyRelease: 'old' }], [{ ...view, solution: 'other' }]]) {
    await assert.rejects(attest, /does not confirm archive and release/);
  }
  assert.equal(methods.length, 12);
  assert.ok(methods.every(method => method === 'GET'));
  views = [view];
  // A configured resident verifier must never fall through to the HTTP view.
  writeFileSync(path('resident-attest.json'), '{}');
  await assert.rejects(attest);
  rmSync(path('resident-attest.json'));
  writeFileSync(path('deployment-target'), 'different');
  await assert.rejects(attest);
  writeFileSync(path('deployment-target'), 'prod');
  env.MDN_PRODUCT_KIND = 'engine';
  await assert.rejects(attest);
  assert.equal(methods.length, 12);
  delete env.MDN_PRODUCT_KIND;
  env.MDN_REMOTE_ROLLOUT = path('legacy');
  writeFileSync(path('legacy'), '#!/bin/bash\nset -euo pipefail\nop=$1 target=$2 digest=$3\ntouch "$MDN_BASE_DIR"\n', { mode: 0o700 });
  await assert.rejects(attest, /unbound variable/);
  assert.equal(readFileSync(path('installation.json'), 'utf8'), state);
  assert.equal(existsSync(path('base')), false);
});
