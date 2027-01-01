import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { canonicalJson, verifyFleetReportSignature } from '../fleet-report.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { reconcileOnce } from '../spoke.mjs';
import { testRegistry } from './postgres.mjs';

const keyPair = () => generateKeyPairSync('ed25519', {
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
const publisher = keyPair();
const installationId = 'offline-site';
const oldDigest = 'a'.repeat(64);
const read = file => JSON.parse(readFileSync(file, 'utf8'));
const write = (file, value) => writeFileSync(file, JSON.stringify(value));

async function site(t) {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-offline-'));
  const requests = [];
  const reports = [];
  const reply = { status: 503, body: 'offline' };
  const server = createServer((req, res) => {
    requests.push(req.url);
    if (req.url === '/spoke/v1/heartbeat') {
      let body = '';
      req.on('data', chunk => { body += chunk; });
      req.on('end', () => reports.push(JSON.parse(body)));
    }
    req.resume();
    if (reply.handle) return reply.handle(req, res);
    res.writeHead(reply.status).end(reply.body);
  });
  t.after(() => {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const config = {
    installationId, customer: 'acme', solution: 'App', stage: 'production',
    hubUrl: `http://127.0.0.1:${server.address().port}`,
    privateKeyPem: keyPair().privateKey, publisherPublicKeys: { ci: publisher.publicKey },
    requirePublisherSignature: true, offlineReconcile: true,
    receiptFile: join(dir, 'receipt.json'), desiredStateCacheFile: join(dir, 'desired.json'),
    archiveCacheDir: join(dir, 'cache'), localAirgapDir: join(dir, 'local'),
    adapter: join(dir, 'adapter.cjs'), now: () => new Date('2026-01-04T01:30:00Z'),
  };
  mkdirSync(config.archiveCacheDir);
  mkdirSync(config.localAirgapDir);
  const log = join(dir, 'calls');
  writeFileSync(config.adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const [, , op, target, digest, archive] = process.argv;
const { MDN_PRODUCT_NAME: product, MDN_PRODUCT_VERSION: version, MDN_ROLLBACK: rollback } = process.env;
const sha = require('node:crypto').createHash('sha256').update(fs.readFileSync(archive)).digest('hex');
if (op !== 'apply' || sha !== digest) process.exit(2);
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify({ product, digest, rollback, entityId: process.env.MDN_ENTITY_ID }) + '\\n');
console.log(JSON.stringify({ target, digest, installation: { solution: product, solutionVersion: version, digest } }));
`, { mode: 0o755 });
  const calls = () => existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n').map(JSON.parse) : [];
  const installed = (digest, extra = {}) => write(config.receiptFile, {
    solution: 'App', solutionVersion: '1.0.0', digest, health: { status: 'healthy' }, ...extra,
  });
  installed(oldDigest);
  function release(product = 'App', mode = 'online', version = '1.0.0', directory = config.archiveCacheDir) {
    const bytes = Buffer.from(`${product} ${version} ${mode}`);
    const archiveDigest = createHash('sha256').update(bytes).digest('hex');
    const kind = ['App', 'Other'].includes(product) ? 'solution' : ['Pack', 'Pack2'].includes(product) ? 'overlay' : 'engine';
    const releaseSignature = signReleaseAttestation({
      solution: product, solutionVersion: version, archiveDigest, kind, channel: 'release',
      migration: { mode, reversible: true },
    }, publisher.privateKey, 'ci');
    writeFileSync(join(directory, `${archiveDigest}.tar.gz`), bytes);
    return { product, kind, toVersion: version, archiveDigest, migrationMode: mode, releaseSignature,
      artifactPath: `/spoke/v1/artifacts/${archiveDigest}` };
  }
  function bundle(expectedPreviousDigest) {
    const { archiveDigest, releaseSignature } = release('App', 'online', '0.9.0', dir);
    const manifest = {
      format: 'mdn-apollo-airgap-v1', installationId, solution: 'App', solutionVersion: '0.9.0',
      archiveDigest, expectedPreviousDigest, migrationMode: 'online',
    };
    const value = sign(null, Buffer.from(canonicalJson(manifest)), publisher.privateKey).toString('base64');
    write(join(config.localAirgapDir, 'bundle-manifest.json'), {
      ...manifest, signature: { algorithm: 'ed25519', keyId: 'ci', value },
    });
    write(join(config.localAirgapDir, 'release-signature.json'), releaseSignature);
    writeFileSync(join(config.localAirgapDir, 'archive.tar.gz'), readFileSync(join(dir, `${archiveDigest}.tar.gz`)));
    return archiveDigest;
  }
  const cache = (directive, extra = {}) => write(config.desiredStateCacheFile, {
    format: 'mdn-apollo-spoke-desired-cache-v1', installationId, directive, lastDirectiveAction: directive.action, ...extra,
  });
  async function tick(overrides = {}) {
    requests.length = 0;
    try {
      return await reconcileOnce({ ...config, ...overrides });
    } finally {
      if (reply.status !== 200) assert.deepEqual(requests, ['/spoke/v1/heartbeat']);
    }
  }
  function live(...answers) {
    reply.status = 200;
    reply.handle = (req, res) => {
      if (req.url.startsWith('/spoke/v1/artifacts/')) {
        const file = join(config.archiveCacheDir, req.url.split('/').at(-1) + '.tar.gz');
        return existsSync(file) ? res.end(readFileSync(file)) : res.writeHead(404).end();
      }
      res.end(JSON.stringify({ directive: answers.shift() ?? { action: 'noop' } }));
    };
  }
  function disconnect() {
    reply.status = 503;
    delete reply.handle;
  }
  async function reconnect() {
    live({ action: 'noop' });
    const { report } = await tick();
    const key = createPublicKey(config.privateKeyPem).export({ type: 'spki', format: 'pem' });
    assert.equal(verifyFleetReportSignature(report, key), true);
    return report.actual;
  }
  return { config, installed, release, bundle, reply, cache, tick, calls, live, disconnect, reconnect, reports, receipt: () => read(config.receiptFile) };
}

const apply = step => ({ action: 'apply', solution: step.product, solutionVersion: step.toVersion, ...step });

// Feed the signed heartbeat captured by the loopback server to the Hub's real breaker.
export async function reportingHub(t, s, desired) {
  const registry = await testRegistry(t);
  const target = step => ({ installationId, desiredSolutionVersion: step.toVersion, desiredArchiveDigest: step.archiveDigest });
  await registry.registerInstallation({
    ...target(desired), customer: s.config.customer, stage: s.config.stage, channel: 'release', desiredSolution: 'App',
    publicKeyPem: createPublicKey(s.config.privateKeyPem).export({ type: 'spki', format: 'pem' }),
  });
  return {
    desire: step => registry.setDesired(target(step)),
    resume: () => registry.resume(installationId),
    ingest: async report => (await registry.ingestReport(report, {
      requireSignature: true, nowMs: Date.parse(report.reportedAt),
    })).status,
  };
}

function plan(engine, app) {
  return { action: 'apply_plan', solution: 'App', solutionVersion: app.toVersion, archiveDigest: app.archiveDigest,
    steps: [{ order: 1, ...engine }, { order: 2, ...app }] };
}

const cli = fileURLToPath(new URL('../spoke.mjs', import.meta.url));
async function onceInNewProcess(config, preload) {
  const path = join(config.archiveCacheDir, 'spoke.json');
  write(path, config);
  try {
    const args = preload ? ['--import', `data:text/javascript,${encodeURIComponent(preload)}`] : [];
    const { stdout } = await promisify(execFile)(process.execPath, [...args, cli, '--once', '--config', path]);
    return { code: 0, ...JSON.parse(stdout) };
  } catch (error) {
    if (!error.stdout) throw error;
    return { code: error.code, ...JSON.parse(error.stdout) };
  }
}

function failOnDigest(s, digest) {
  return { commands: [{
    command: process.execPath,
    args: ['-e', `if (require(${JSON.stringify(s.config.receiptFile)}).digest === '${digest}') process.exit(1)`],
  }] };
}

export { apply, cli, keyPair, failOnDigest, oldDigest, onceInNewProcess, plan, publisher, read, site, write };
