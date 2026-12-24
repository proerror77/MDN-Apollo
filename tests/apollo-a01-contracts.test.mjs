import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { executePlatformHotCutover } from '../platform-baseline.mjs';
import { generate, installation, loadTarget, publisher, spoke } from './apollo-a01-bench.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const target = await loadTarget(root);

function temporary(t) {
  const dir = mkdtempSync(join(tmpdir(), 'a01-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('A01 signed release, receipt and report reproduce independently and bind the same payload', async t => {
  const a = await generate(target, temporary(t), 1);
  const b = await generate(target, temporary(t), 1);
  assert.equal(a.bytes, 1048576);
  assert.equal(a.protocolBytes, 1291);
  assert.equal(a.sampleDigest, '03c2e0b93480455f784c18688efec8ac6ac7169c7db04d7f5b3a284bc16a15ea');
  assert.equal(a.sampleDigest, b.sampleDigest);
  assert.equal(target.fleet.verifyFleetReportSignature({ ...a.report, installationId: 'other' }, spoke.publicKeyPem), false);
  writeFileSync(a.archive, 'wrong');
  assert.match((await target.signing.verifySignedArchive(a.archive, a.release, publisher.publicKeyPem)).reason,
    /^archive_digest_mismatch/);
});

test('A01 Node and Rust --once read one receipt and send one verifiable heartbeat each', async t => {
  const dir = temporary(t);
  // This test must work alone, even when the other Rust suites have not started.
  await promisify(execFile)('cargo', ['build', '--locked', '--manifest-path', 'spoke-rs/Cargo.toml',
    '--bin', 'apollo-spoke', '--target-dir', 'spoke-rs/target'], { cwd: root });
  const { receiptFile, report } = await generate(target, dir, 1);
  const calls = [];
  const hub = createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    calls.push({ method: req.method, url: req.url, body });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ directive: { action: 'noop', reason: 'in_sync' } }));
  });
  await new Promise((resolve, reject) => hub.once('error', reject).listen(0, '127.0.0.1', resolve));
  t.after(() => hub.close());
  const config = join(dir, 'spoke.json');
  writeFileSync(config, JSON.stringify({
    ...installation, receiptFile, privateKeyPem: spoke.privateKeyPem,
    hubUrl: 'http://127.0.0.1:' + hub.address().port, keyId: 'a01-spoke',
  }), { mode: 0o600 });
  for (const [bin, args] of [
    [process.execPath, [join(root, 'spoke.mjs')]],
    [join(root, 'spoke-rs/target/debug/apollo-spoke'), []],
  ]) {
    const run = (...flags) => promisify(execFile)(bin, [...args, '--config', config, ...flags], {
      env: { PATH: process.env.PATH }, cwd: dir, timeout: 30000,
    });
    await assert.rejects(run('--daemon', '--recover-prepared', 'request.json'), /Prepared recovery requires --once/);
    assert.equal(calls.length, 0);
    await run('--once');
    assert.equal(calls.length, 1);
    const { method, url, body } = calls.pop();
    assert.equal(method, 'POST');
    assert.equal(url, '/spoke/v1/heartbeat');
    const observed = JSON.parse(body);
    assert.equal(target.fleet.verifyFleetReportSignature(observed, spoke.publicKeyPem), true);
    for (const key of ['format', 'installationId', 'customer', 'stage']) assert.equal(observed[key], report[key]);
    for (const key of ['solution', 'solutionVersion', 'archiveDigest']) assert.equal(observed.actual[key], report.actual[key]);
    assert.equal(observed.signature.keyId, 'a01-spoke');
    assert.equal(observed.health.status, 'unknown');
  }
});

test('A01 incomplete phase map cannot change a synthetic installation (#24)', async t => {
  const { report } = await generate(target, temporary(t), 1);
  const before = report.actual.archiveDigest;
  let actual = before;
  await assert.rejects(executePlatformHotCutover({
    plan: { readyToExecute: true, phases: [{ id: 'install' }, { id: 'readback' }] },
    steps: {
      install: {
        apply() { actual = 'changed'; },
        verify() { return true; },
        rollback() { return { restored: false }; },
      },
      readback: { apply() {}, verify() { return true; } },
    },
  }), /Missing rollback handler for phase readback/);
  assert.equal(actual, before);
});
