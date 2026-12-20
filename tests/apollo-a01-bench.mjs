// A01 measures the creation of signed distribution samples, not deployment.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const fixedTime = '2026-01-01T00:00:00.000Z';
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

// Public test seeds, deliberately reproducible. Never provision these identities.
function testKey(role) {
  const key = createPrivateKey({
    format: 'der', type: 'pkcs8',
    key: Buffer.from('302e020100300506032b657004220420' + sha('synthetic-apollo-a01-' + role), 'hex'),
  });
  return {
    privateKeyPem: key.export({ format: 'pem', type: 'pkcs8' }),
    publicKeyPem: createPublicKey(key).export({ format: 'pem', type: 'spki' }),
  };
}

export const installation = { installationId: 'a01-lab', customer: 'synthetic', stage: 'dev' };
export const publisher = testKey('publisher');
export const spoke = testKey('spoke');

export async function loadTarget(root) {
  const signing = await import(pathToFileURL(join(root, 'signing.mjs')));
  const fleet = await import(pathToFileURL(join(root, 'fleet-report.mjs')));
  return { signing, fleet };
}

export async function generate({ signing, fleet }, dir, mib, source) {
  assert.ok(mib === 1 || mib === 100);
  const archive = join(dir, 'payload.bin');
  const receiptFile = join(dir, 'receipt.json');
  const start = performance.now();
  // Opaque bytes, like the v0.8 Spoke tests. No adapter or extraction.
  let payload = source ?? Buffer.alloc(mib * 1024 * 1024, 0x41);
  const payloadReady = performance.now();
  writeFileSync(archive, payload);
  payload = undefined; // Do not retain a fresh buffer across the asynchronous file reads.
  const written = performance.now();
  const archiveDigest = await signing.fileSha256(archive);
  const hashed = performance.now();
  const release = signing.signReleaseAttestation({
    solution: 'a01-synthetic', solutionVersion: '1.0.0', archiveDigest, signedAt: fixedTime,
  }, publisher.privateKeyPem, 'a01-publisher');
  const signed = performance.now();
  const receipt = {
    instance: installation.installationId, solution: release.solution,
    solutionVersion: release.solutionVersion, digest: archiveDigest,
  };
  writeFileSync(receiptFile, fleet.canonicalJson(receipt));
  const receiptWritten = performance.now();
  const report = fleet.buildFleetReport({
    ...installation, receiptFile, reportedAt: fixedTime, healthStatus: 'unknown',
    privateKeyPem: spoke.privateKeyPem, keyId: 'a01-spoke',
  });
  const wire = fleet.canonicalJson({ release, receipt, report });
  const sampleDigest = sha(wire);
  const generated = performance.now();
  assert.equal((await signing.verifySignedArchive(archive, release, publisher.publicKeyPem)).valid, true);
  const archiveVerified = performance.now();
  assert.equal(fleet.verifyFleetReportSignature(report, spoke.publicKeyPem), true);
  assert.equal(report.actual.archiveDigest, archiveDigest);
  const verified = performance.now();
  return {
    release, report, archive, receiptFile, archiveDigest, sampleDigest,
    bytes: statSync(archive).size, protocolBytes: Buffer.byteLength(wire),
    generationMs: generated - start, verificationMs: verified - generated,
    clocks: { start, payloadReady, written, hashed, signed, receiptWritten, generated, archiveVerified, verified },
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [checkout, size, count] = process.argv.slice(2);
  const mib = Number(size), repetitions = Number(count);
  assert.ok(checkout && [1, 100].includes(mib) && Number.isSafeInteger(repetitions) && repetitions > 0,
    'Usage: node tests/apollo-a01-bench.mjs CHECKOUT 1|100 REPETITIONS');
  const root = realpathSync(checkout);
  const git = (...args) => execFileSync('git', ['-C', root, ...args], { encoding: 'utf8' }).trim();
  const head = git('rev-parse', 'HEAD');
  const files = ['fleet-report.mjs', 'signing.mjs', 'evolve-provenance.mjs'];
  const hashes = () => Object.fromEntries(files.map(name => [name, sha(readFileSync(join(root, name)))]));
  const source = hashes();
  assert.equal(git('status', '--porcelain', '--', ...files), '', 'Target modules have local changes');
  const target = await loadTarget(root);
  const samples = [];
  let identity;
  const cpu = process.cpuUsage();
  for (let i = 0; i < repetitions; i++) {
    const dir = mkdtempSync(join(tmpdir(), 'a01-'));
    try {
      const { archiveDigest, sampleDigest, bytes, protocolBytes, generationMs, verificationMs } =
        await generate(target, dir, mib);
      const current = { archiveDigest, sampleDigest, bytes, protocolBytes };
      identity ??= current;
      assert.deepEqual(current, identity);
      samples.push({ generationMs, verificationMs });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  const cpuMicros = process.cpuUsage(cpu);
  assert.equal(git('rev-parse', 'HEAD'), head);
  assert.deepEqual(hashes(), source);
  console.log(JSON.stringify({
    evidence: 'synthetic', head, source, node: process.version, driver: sha(readFileSync(new URL(import.meta.url))),
    ...identity, cpuMicros, maxRssKiB: process.resourceUsage().maxRSS, samples,
  }));
}
