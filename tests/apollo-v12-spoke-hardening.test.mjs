import { testDatabase, testRegistry } from './postgres.mjs';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  isFoundryEngineDir,
  parseFoundryEngineDescriptor,
  pollFoundryHealth,
} from '../adapters/foundry-descriptor.mjs';
import { runFoundryEngineRollout } from '../adapters/foundry/mdn-foundry-rollout.mjs';
import { runFoundryOntologyRollout } from '../adapters/foundry/mdn-ontology-rollout.mjs';
import {
  applyAirgapBundle,
  exportAirgapBundle,
  exportAirgapPlanBundle,
} from '../airgap.mjs';
import {
  generateRecipientKeyPair,
  sealBundle,
} from '../bundle-crypto.mjs';
import {
  extractFoundryBundleDeliveryProvenance,
  inspectReleaseArchiveProvenance,
  resolveActiveEvolveReadback,
} from '../evolve-provenance.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import {
  evaluateLocalRolloutPolicy,
  isSealedBundleFile,
  isWithinLocalWindow,
  readLocalState,
  reconcileOnce,
} from '../spoke.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = dirname(__dirname);
const spokeLauncher = join(repoRoot, 'deploy/apollo-spoke');

const sha = (data) => createHash('sha256').update(data).digest('hex');

function makeEd25519() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    pub: publicKey.export({ type: 'spki', format: 'pem' }),
    priv: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

function createTarGz(srcDir, outFile) {
  execFileSync('tar', ['-czf', outFile, '-C', srcDir, '.']);
  return sha(readFileSync(outFile));
}

function listenServer(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function closeServer(server) {
  if (!server) return Promise.resolve();
  return new Promise((resolve) => server.close(() => resolve()));
}

// =============================================================================
// 1. P0 #1: adapters/vm/mdn-rollout lock release & stage dir cleanup (no exec)
// =============================================================================
test('v1.2 P0 #1: adapters/vm/mdn-rollout releases .rollout-lock.d and cleans .stage.* on exit (no exec bypass)', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v12-rollout-lock-')));
  let srv;
  t.after(async () => {
    await closeServer(srv);
    rmSync(dir, { recursive: true, force: true });
  });

  const etcDir = join(dir, 'etc');
  const baseDir = join(dir, 'base');
  const stateDir = join(dir, 'state');
  const fBaseDir = join(dir, 'foundry-base');
  const fStateDir = join(dir, 'foundry-state');
  const binDir = join(dir, 'bin');
  mkdirSync(etcDir, { recursive: true });
  mkdirSync(baseDir, { recursive: true });
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(binDir, { recursive: true });
  writeFileSync(join(etcDir, 'deployment-target'), 'vm-lock-test\n');
  writeFileSync(join(binDir, 'restart-ok'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  chmodSync(join(binDir, 'restart-ok'), 0o755);

  const coreDigest = sha('mdn-rollout-lock-engine-core-1');
  srv = createServer((req, res) => {
    if (req.url === '/health') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ status: 'ok', foundryVersion: '0.14.0', engineCoreDigest: coreDigest, implementationDigest: coreDigest }));
    }
    res.writeHead(404);
    res.end();
  });
  const port = await listenServer(srv);

  // Build Foundry engine archive -> exercises mdn-rollout line 732 (`$tmp` .stage.* + `.rollout-lock.d`)
  const engSrc = join(dir, 'eng-src');
  mkdirSync(join(engSrc, 'dist/engine'), { recursive: true });
  writeFileSync(join(engSrc, 'package.json'), JSON.stringify({ name: '@mdn-foundry/engine', version: '0.14.0' }));
  writeFileSync(join(engSrc, 'dist/engine/implementation.json'), JSON.stringify({ digest: coreDigest, version: '0.14.0' }));
  const engTar = join(dir, 'eng.tar.gz');
  const engSha = createTarGz(engSrc, engTar);

  const env = {
    ...process.env,
    MDN_ETC_DIR: etcDir,
    MDN_BASE_DIR: baseDir,
    MDN_STATE_DIR: stateDir,
    MDN_FOUNDRY_BASE_DIR: fBaseDir,
    MDN_FOUNDRY_STATE_DIR: fStateDir,
    MDN_FOUNDRY_HEALTH_URL: `http://127.0.0.1:${port}/health`,
    MDN_FOUNDRY_RESTART_CMD: join(binDir, 'restart-ok'),
    MDN_FOUNDRY_HEALTH_TIMEOUT_MS: '1000',
    MDN_FOUNDRY_HEALTH_POLL_MS: '30',
    MDN_PRODUCT_KIND: 'engine',
    MDN_PRODUCT_NAME: 'mdn-foundry',
    MDN_PRODUCT_VERSION: '0.14.0',
    MDN_MIGRATION_MODE: 'online',
  };

  const rolloutAdapter = join(repoRoot, 'adapters/vm/mdn-rollout');
  // 1a. Dispatch via line 732 (without MDN_FOUNDRY_URL -> creates .stage.* dir THEN runs foundry engine adapter)
  const out1 = JSON.parse((await execFileAsync('bash', [rolloutAdapter, 'apply', 'vm-lock-test', engSha, engTar], {
    env,
    encoding: 'utf8',
  })).stdout);
  assert.equal(out1.target, 'vm-lock-test');
  assert.equal(out1.digest, engSha);

  // Lock directory and stage directories MUST be completely cleaned up!
  assert.equal(existsSync(join(baseDir, '.rollout-lock.d')), false, '.rollout-lock.d must be removed by trap cleanup EXIT');
  const leftStages = readdirSync(baseDir).filter(name => name.startsWith('.stage.'));
  assert.deepEqual(leftStages, [], 'No .stage.* directories may leak after exit');

  // 1b. Dispatch via line 196 (with MDN_FOUNDRY_URL set -> immediate engine adapter dispatch) MUST ALSO release lock!
  const out2 = JSON.parse((await execFileAsync('bash', [rolloutAdapter, 'apply', 'vm-lock-test', engSha, engTar], {
    env: { ...env, MDN_FOUNDRY_URL: `http://127.0.0.1:${port}` },
    encoding: 'utf8',
  })).stdout);
  assert.equal(out2.digest, engSha);
  assert.equal(existsSync(join(baseDir, '.rollout-lock.d')), false);

  // 1c. Failure exit path (corrupt archive) must ALSO release lock and clean .stage.*!
  const badTar = join(dir, 'bad.tar.gz');
  writeFileSync(badTar, 'not-a-valid-tar');
  await assert.rejects(() => execFileAsync('bash', [rolloutAdapter, 'apply', 'vm-lock-test', sha('not-a-valid-tar'), badTar], {
    env,
    encoding: 'utf8',
  }));
  assert.equal(existsSync(join(baseDir, '.rollout-lock.d')), false, '.rollout-lock.d must be removed even on error exit');
  assert.deepEqual(readdirSync(baseDir).filter(name => name.startsWith('.stage.')), []);
});

// =============================================================================
// 2. P0 #2: Irreversible recall rollback guard & Hub resumeGeneration unlock
// =============================================================================
test('v1.2 P0 #2: Spoke refuses irreversible recall rollback without force override and unlocks circuit breaker on Hub resumeGeneration', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v12-p0-2-')));
  let mockHub;
  t.after(async () => {
    await closeServer(mockHub);
    rmSync(dir, { recursive: true, force: true });
  });

  const pubKey = makeEd25519();
  const spokeKey = makeEd25519();
  const receiptFile = join(dir, 'receipt.json');
  const cacheDir = join(dir, 'cache');
  const adapterLog = join(dir, 'adapter.log');
  mkdirSync(cacheDir, { recursive: true });

  const pkgSrc = join(dir, 'pkg');
  mkdirSync(pkgSrc, { recursive: true });
  writeFileSync(join(pkgSrc, 'version.txt'), '1.0.0\n');
  const tarV1 = join(dir, 'v1.tar.gz');
  const dV1 = createTarGz(pkgSrc, tarV1);
  writeFileSync(join(pkgSrc, 'version.txt'), '2.0.0\n');
  const tarV2 = join(dir, 'v2.tar.gz');
  const dV2 = createTarGz(pkgSrc, tarV2);

  const sigV1Irrev = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '1.0.0',
    kind: 'solution',
    archiveDigest: dV1,
    channel: 'release',
    migration: { mode: 'maintenance', reversible: false },
  }, pubKey.priv, 'pub-1');
  const sigV2 = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '2.0.0',
    kind: 'solution',
    archiveDigest: dV2,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  }, pubKey.priv, 'pub-1');

  // Seed initial receipt with v2 running and failedTargetDigest = dV2
  writeFileSync(receiptFile, JSON.stringify({
    solution: 'eigos',
    solutionVersion: '2.0.0',
    digest: dV2,
    failedTargetDigest: dV2,
    lastResumeGeneration: 0,
    health: { status: 'healthy', lastVerifiedAt: '2026-01-01T00:00:00.000Z' },
  }));

  const adapter = join(dir, 'adapter.mjs');
  writeFileSync(adapter, `#!/usr/bin/env node
import { appendFileSync } from 'node:fs';
const [, , op, target, digest] = process.argv;
appendFileSync(${JSON.stringify(adapterLog)}, op + '|' + digest + '\\n');
console.log(JSON.stringify({
  target,
  digest,
  installation: { solution: 'eigos', solutionVersion: process.env.MDN_PRODUCT_VERSION || '1.0.0', digest },
}));
`, { mode: 0o755 });
  chmodSync(adapter, 0o755);

  let currentDirective = null;
  const heartbeats = [];
  const artifacts = new Map([[dV1, readFileSync(tarV1)], [dV2, readFileSync(tarV2)]]);

  mockHub = createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      if (req.method === 'POST' && req.url === '/spoke/v1/heartbeat') {
        heartbeats.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, directive: currentDirective }));
      }
      if (req.method === 'GET' && req.url.startsWith('/spoke/v1/artifacts/')) {
        const d = req.url.split('/').pop();
        const bytes = artifacts.get(d);
        if (!bytes) { res.writeHead(404); return res.end(); }
        res.writeHead(200, { 'content-type': 'application/octet-stream' });
        return res.end(bytes);
      }
      res.writeHead(404);
      res.end();
    });
  });
  const port = await listenServer(mockHub);
  const hubUrl = `http://127.0.0.1:${port}`;

  // 2a. Irreversible recall rollback WITHOUT force override MUST block BEFORE calling adapter!
  currentDirective = {
    action: 'rollback',
    solution: 'eigos',
    solutionVersion: '1.0.0',
    product: 'eigos',
    productVersion: '1.0.0',
    kind: 'solution',
    archiveDigest: dV1,
    artifactPath: `/spoke/v1/artifacts/${dV1}`,
    reversible: false,
    releaseSignature: sigV1Irrev,
    resumeGeneration: 0,
  };
  const blockedRes = await reconcileOnce({
    hubUrl,
    installationId: 'inst-irrev',
    customer: 'acme',
    stage: 'prod',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requirePublisherSignature: true,
  });
  assert.equal(blockedRes.action, 'blocked');
  assert.equal(blockedRes.reason, 'irreversible_migration_blocked');
  assert.equal(existsSync(adapterLog), false, 'Adapter MUST NOT run when irreversible recall rollback is refused');
  assert.match(heartbeats[heartbeats.length - 1].blockedReason, /^irreversible_migration_blocked:/);

  // 2b. Irreversible recall rollback WITH explicit `forceIrreversibleRollback: true` MUST proceed!
  currentDirective = { ...currentDirective, forceIrreversibleRollback: true };
  const forcedRes = await reconcileOnce({
    hubUrl,
    installationId: 'inst-irrev',
    customer: 'acme',
    stage: 'prod',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requirePublisherSignature: true,
  });
  assert.equal(forcedRes.action, 'rolled_back');
  assert.equal(readFileSync(adapterLog, 'utf8').trim().split('\n').length, 1);

  // 2b2. Safe reversible recall rollback (`directive.reversible === true` from current recalled release)
  //      targeting an older `safeTarget` whose own `releaseSignature.migration.reversible === false`
  //      MUST SUCCEED without force override and without failing assertStepMatchesReleaseSignature!
  currentDirective = {
    action: 'rollback',
    solution: 'eigos',
    solutionVersion: '1.0.0',
    product: 'eigos',
    productVersion: '1.0.0',
    kind: 'solution',
    archiveDigest: dV1,
    artifactPath: `/spoke/v1/artifacts/${dV1}`,
    reversible: true,
    releaseSignature: sigV1Irrev,
    resumeGeneration: 0,
  };
  const safeTargetIrrevRes = await reconcileOnce({
    hubUrl,
    installationId: 'inst-irrev',
    customer: 'acme',
    stage: 'prod',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requirePublisherSignature: true,
  });
  assert.equal(safeTargetIrrevRes.action, 'rolled_back');
  assert.equal(readFileSync(adapterLog, 'utf8').trim().split('\n').length, 2);

  // 2c. Circuit-breaker unlock via Hub `resumeGeneration` + `_resumeGeneration` check stamping & stale blockedReason cleanup:
  // Re-seed failedTargetDigest = dV2 with lastResumeGeneration = 0 and stale auto_rolled_back blockedReason
  writeFileSync(receiptFile, JSON.stringify({
    solution: 'eigos',
    solutionVersion: '1.0.0',
    digest: dV1,
    failedTargetDigest: dV2,
    lastResumeGeneration: 0,
    blockedReason: 'auto_rolled_back: previous_failure',
    health: { status: 'degraded', lastVerifiedAt: '2026-01-01T00:00:00.000Z' },
  }));
  currentDirective = {
    action: 'apply',
    solution: 'eigos',
    solutionVersion: '2.0.0',
    product: 'eigos',
    productVersion: '2.0.0',
    kind: 'solution',
    migrationMode: 'online',
    archiveDigest: dV2,
    artifactPath: `/spoke/v1/artifacts/${dV2}`,
    reversible: true,
    releaseSignature: sigV2,
    resumeGeneration: 0,
  };
  const hbCountBeforeCb = heartbeats.length;
  const cbBlocked = await reconcileOnce({
    hubUrl,
    installationId: 'inst-irrev',
    customer: 'acme',
    stage: 'prod',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requirePublisherSignature: true,
  });
  assert.equal(cbBlocked.action, 'blocked');
  assert.equal(cbBlocked.reason, 'circuit_breaker_failed_target_digest');
  assert.equal(readFileSync(adapterLog, 'utf8').trim().split('\n').length, 2);
  // Outgoing heartbeat with non-null blockedReason MUST carry health.checks._resumeGeneration === 0
  assert.equal(heartbeats[hbCountBeforeCb].health.checks._resumeGeneration, 0);
  assert.equal(cbBlocked.report.health.checks._resumeGeneration, 0);

  // Hub resumes installation during a maintenance-window `blocked` directive -> clears failedTargetDigest & stale auto_rolled_back!
  currentDirective = { action: 'blocked', reason: 'outside_maintenance_window', resumeGeneration: 1 };
  const resumedWhileBlocked = await reconcileOnce({
    hubUrl,
    installationId: 'inst-irrev',
    customer: 'acme',
    stage: 'prod',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requirePublisherSignature: true,
  });
  assert.equal(resumedWhileBlocked.action, 'blocked');
  const recAfterResumeBlocked = JSON.parse(readFileSync(receiptFile, 'utf8'));
  assert.equal(recAfterResumeBlocked.failedTargetDigest, undefined);
  assert.equal(recAfterResumeBlocked.lastResumeGeneration, 1);
  assert.equal(recAfterResumeBlocked.blockedReason, null, 'Unlock must clear stale resumable auto_rolled_back blockedReason');
  assert.equal(recAfterResumeBlocked.health?.checks?._resumeGeneration, undefined, '_resumeGeneration must not be persisted into receipt.json');

  // Next tick with apply directive now proceeds cleanly!
  currentDirective = {
    action: 'apply',
    solution: 'eigos',
    solutionVersion: '2.0.0',
    product: 'eigos',
    productVersion: '2.0.0',
    kind: 'solution',
    migrationMode: 'online',
    archiveDigest: dV2,
    artifactPath: `/spoke/v1/artifacts/${dV2}`,
    reversible: true,
    releaseSignature: sigV2,
    resumeGeneration: 1,
  };
  const cbUnlocked = await reconcileOnce({
    hubUrl,
    installationId: 'inst-irrev',
    customer: 'acme',
    stage: 'prod',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requirePublisherSignature: true,
  });
  assert.equal(cbUnlocked.action, 'applied');
  assert.equal(readFileSync(adapterLog, 'utf8').trim().split('\n').length, 3);
  const finalRec = JSON.parse(readFileSync(receiptFile, 'utf8'));
  assert.equal(finalRec.failedTargetDigest, undefined);
  assert.equal(finalRec.lastResumeGeneration, 1);
  assert.equal(finalRec.digest, dV2);
});

// =============================================================================
// 3. P0 #3: Foundry cross-repo contract (engineCoreDigest, @mdn-foundry/engine,
//    implementation.json, POST-only, 404 gate fail-closed, no fake candidate digest)
// =============================================================================
test('v1.2 P0 #3: Foundry engineCoreDigest / @mdn-foundry/engine / implementation.json, POST-only services, 404 gate fail-closed, no fake active_candidate_digest, and evolve_provenance contract', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v12-foundry-contract-')));
  let foundrySrv;
  t.after(async () => {
    await closeServer(foundrySrv);
    rmSync(dir, { recursive: true, force: true });
  });

  // 3a. @mdn-foundry/engine + implementation.json detection & parsing
  const engDir = join(dir, 'foundry-engine');
  mkdirSync(join(engDir, 'dist/engine'), { recursive: true });
  const coreDigest = sha('foundry-engine-core-0.14.0');
  const solutionPrimaryRuntimeId = sha('solution-primary-runtime-id-distinct');
  writeFileSync(join(engDir, 'package.json'), JSON.stringify({
    name: '@mdn-foundry/engine',
    version: '0.14.0',
  }));
  writeFileSync(join(engDir, 'dist/engine/implementation.json'), JSON.stringify({
    digest: coreDigest,
    version: '0.14.0',
  }));
  assert.equal(isFoundryEngineDir(engDir), true, 'isFoundryEngineDir must recognize @mdn-foundry/engine');
  const parsedEng = parseFoundryEngineDescriptor(engDir);
  assert.equal(parsedEng.engineCoreDigest, coreDigest);
  assert.equal(parsedEng.implementationDigest, coreDigest);
  assert.equal(parsedEng.version, '0.14.0');

  // 3b. /health with Solution-bound implementationDigest != engineCoreDigest MUST pass on engineCoreDigest match!
  let gateStatus = 200;
  let omitCandidateDigestInHealth = false;
  let liveOntologyRelease = 'MDNCompany-2.0.0';
  let liveDefDigest = sha('def-2.0.0');
  const calls = [];
  const appliedWasm = [];

  foundrySrv = createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
      calls.push({ method: req.method, url: req.url, body });

      if (req.method === 'GET' && req.url === '/health') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          status: 'ok',
          foundryVersion: '0.14.0',
          engineCoreDigest: coreDigest,
          implementationDigest: solutionPrimaryRuntimeId,
          ontologyRelease: liveOntologyRelease,
          definitionDigest: liveDefDigest,
          ...(omitCandidateDigestInHealth ? {} : { active_candidate_digest: sha('cand-live') }),
        }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/installed_solution_views') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ items: [] }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/list_applied_components') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ items: appliedWasm }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/prepare_solution_upgrade') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, installationId: 'inst-404', bundleDigest: sha('b-404') }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/evaluate_bundle_gate') {
        res.writeHead(gateStatus, { 'content-type': 'application/json' });
        return res.end(JSON.stringify(gateStatus === 200 ? { ok: true, passed: true } : { error: 'not found' }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/install_solution_package') {
        const pkg = body.package || body;
        if (pkg.ontologyRelease) liveOntologyRelease = pkg.ontologyRelease;
        if (pkg.definitionDigest) liveDefDigest = pkg.definitionDigest;
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/apply_component') {
        appliedWasm.push({
          componentId: body.manifest?.solution || 'fn-calc',
          kind: body.kind,
          archiveDigest: body.archiveDigest,
          wasmBase64: body.wasmBase64,
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true }));
      }
      res.writeHead(404);
      res.end();
    });
  });
  const port = await listenServer(foundrySrv);
  const baseUrl = `http://127.0.0.1:${port}`;

  const healthOk = await pollFoundryHealth(`${baseUrl}/health`, {
    expectedEngineCoreDigest: coreDigest,
    expectedImplementationDigest: coreDigest,
    timeoutMs: 1000,
    pollIntervalMs: 30,
  });
  assert.equal(healthOk.engineCoreDigest, coreDigest);
  assert.equal(healthOk.implementationDigest, solutionPrimaryRuntimeId);

  // 3c. evaluate_bundle_gate returning 404 MUST fail closed (never silently bypassed!)
  gateStatus = 404;
  const upgSrc = join(dir, 'upg-404');
  mkdirSync(upgSrc, { recursive: true });
  writeFileSync(join(upgSrc, 'bundle.json'), JSON.stringify({
    kind: 'solution',
    solution: 'MDNCompany',
    solutionVersion: '3.0.0',
    bundleDigest: sha('b-404'),
    ontologyRelease: 'MDNCompany-3.0.0',
    definitionDigest: sha('def-3.0.0'),
  }));
  const upgTar = join(dir, 'upg-404.tar.gz');
  const upgSha = createTarGz(upgSrc, upgTar);
  const env = {
    ...process.env,
    MDN_FOUNDRY_URL: baseUrl,
    MDN_FOUNDRY_STATE_DIR: join(dir, 'state'),
    MDN_FOUNDRY_BASE_DIR: join(dir, 'base'),
    MDN_FOUNDRY_HEALTH_TIMEOUT_MS: '600',
    MDN_FOUNDRY_HEALTH_POLL_MS: '30',
  };
  await assert.rejects(
    () => runFoundryOntologyRollout({ op: 'apply', target: 'host-1', digest: upgSha, archivePath: upgTar, productKind: 'solution', env }),
    /evaluate_bundle_gate failed.*HTTP 404/i,
  );

  // 3d. Stop fabricating active_candidate_digest: when MDN_EVOLVE_* is set and Foundry omits it in /health & views -> MUST FAIL CLOSED!
  omitCandidateDigestInHealth = true;
  const solSrc = join(dir, 'sol-nofake');
  mkdirSync(solSrc, { recursive: true });
  writeFileSync(join(solSrc, 'solution-package.json'), JSON.stringify({
    kind: 'solution',
    solution: 'MDNCompany',
    solutionVersion: '3.0.0',
    ontologyRelease: 'MDNCompany-3.0.0',
    definitionDigest: sha('def-3.0.0'),
  }));
  const solTar = join(dir, 'sol-nofake.tar.gz');
  const solSha = createTarGz(solSrc, solTar);
  await assert.rejects(
    () => runFoundryOntologyRollout({
      op: 'apply',
      target: 'host-1',
      digest: solSha,
      archivePath: solTar,
      productKind: 'solution',
      env: {
        ...env,
        MDN_EVOLVE_CANDIDATE_DIGEST: solSha,
        MDN_EVOLVE_PROPOSAL_ID: 'prop-nofake',
        MDN_EVOLVE_EVAL_RUN_ID: 'eval-nofake',
        MDN_EVOLVE_DELIVERY_MODE: 'artifact_backed',
      },
    }),
    /did not confirm solution/i,
  );

  // 3e. apply_component for kind: 'function' reads wasmFile and sends base64 to POST /ontology/services/apply_component
  const fnSrc = join(dir, 'fn-src');
  mkdirSync(fnSrc, { recursive: true });
  const fakeWasm = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  writeFileSync(join(fnSrc, 'calc.wasm'), fakeWasm);
  writeFileSync(join(fnSrc, 'function.json'), JSON.stringify({
    kind: 'function',
    solution: 'fn-calc',
    solutionVersion: '1.0.0',
    wasmFile: 'calc.wasm',
  }));
  const fnTar = join(dir, 'fn-calc.tar.gz');
  const fnSha = createTarGz(fnSrc, fnTar);
  const fnRes = await runFoundryOntologyRollout({
    op: 'apply',
    target: 'host-1',
    digest: fnSha,
    archivePath: fnTar,
    productKind: 'function',
    env,
  });
  assert.equal(fnRes.digest, fnSha);
  assert.equal(appliedWasm.length, 1);
  assert.equal(appliedWasm[0].wasmBase64, fakeWasm.toString('base64'));
  assert.equal(calls.filter(c => c.method === 'GET' && c.url.startsWith('/ontology/services/')).length, 0, 'NEVER issue GET to /ontology/services/*');

  // 3f. Foundry get_bundle_delivery_provenance / evaluate_bundle_gate strict provenance validation + corrupt tar fail-closed
  const validBundleProv = extractFoundryBundleDeliveryProvenance({
    bundleDigest: sha('b-1'),
    candidate_digest: sha('b-1'),
    passed: true,
    evolve_provenance: {
      candidate_digest: sha('b-1'),
      proposal_id: 'prop-1',
      eval_run_id: 'eval-1',
      delivery_mode: 'artifact_backed',
    },
    bundle_provenance: { foundryInternalTag: 'extra-ok-here' },
  });
  assert.equal(validBundleProv.candidate_digest, sha('b-1'));
  assert.equal(validBundleProv.bundle_provenance.foundryInternalTag, 'extra-ok-here');
  assert.throws(() => extractFoundryBundleDeliveryProvenance({
    bundleDigest: sha('b-1'),
    evolve_provenance: {
      candidate_digest: sha('b-1'),
      proposal_id: 'prop-1',
      eval_run_id: 'eval-1',
      delivery_mode: 'artifact_backed',
      unexpectedField: 'nope',
    },
  }), /Unknown evolve_provenance field/i);

  const badManifestSrc = join(dir, 'bad-manifest-src');
  mkdirSync(badManifestSrc, { recursive: true });
  writeFileSync(join(badManifestSrc, 'manifest.json'), '{not-valid-json');
  const badManifestTar = join(dir, 'bad-manifest.tar.gz');
  createTarGz(badManifestSrc, badManifestTar);
  await assert.rejects(() => inspectReleaseArchiveProvenance(badManifestTar), /Invalid JSON in release manifest/);
});

// =============================================================================
// 4. P1 #5 & #6: actual.ociImage heartbeat + stale ociImage clearing, mdn-ssh
//    safe env forwarding, and mdn-foundry-rollout failed-rollback prevTarget receipt
// =============================================================================
test('v1.2 P1 #5 & #6: actual.ociImage heartbeat + stale removal, mdn-ssh env forwarding, and mdn-foundry-rollout failed-rollback prevTarget receipt', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v12-p1-')));
  let mockHub;
  let foundrySrv;
  t.after(async () => {
    await closeServer(mockHub);
    await closeServer(foundrySrv);
    rmSync(dir, { recursive: true, force: true });
  });

  // 4a. actual.ociImage in heartbeats + stale ociImage clearing when switching to non-OCI archive
  const pubKey = makeEd25519();
  const spokeKey = makeEd25519();
  const receiptFile = join(dir, 'oci-receipt.json');
  const cacheDir = join(dir, 'oci-cache');
  mkdirSync(cacheDir, { recursive: true });

  const ociRef = `ghcr.io/mdn/app@sha256:${sha('oci-img-1')}`;
  const dOci = sha('oci-artifact-1');
  const sigOci = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '1.0.0',
    kind: 'solution',
    archiveDigest: dOci,
    ociImage: ociRef,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  }, pubKey.priv, 'pub-1');

  const pkgSrc = join(dir, 'archive-v2');
  mkdirSync(pkgSrc, { recursive: true });
  writeFileSync(join(pkgSrc, 'app.txt'), 'v2\n');
  const tarV2 = join(dir, 'v2.tar.gz');
  const dV2 = createTarGz(pkgSrc, tarV2);
  const sigV2 = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '2.0.0',
    kind: 'solution',
    archiveDigest: dV2,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  }, pubKey.priv, 'pub-1');

  const adapter = join(dir, 'oci-adapter.mjs');
  writeFileSync(adapter, `#!/usr/bin/env node
const [, , , target, digest] = process.argv;
console.log(JSON.stringify({
  target,
  digest,
  installation: {
    solution: 'eigos',
    solutionVersion: process.env.MDN_PRODUCT_VERSION || '1.0.0',
    digest,
    ...(process.env.MDN_OCI_IMAGE ? { ociImage: process.env.MDN_OCI_IMAGE } : {}),
  },
}));
`, { mode: 0o755 });
  chmodSync(adapter, 0o755);

  let directive = null;
  const heartbeats = [];
  mockHub = createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      if (req.method === 'POST' && req.url === '/spoke/v1/heartbeat') {
        heartbeats.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, directive }));
      }
      if (req.method === 'GET' && req.url === `/spoke/v1/artifacts/${dV2}`) {
        res.writeHead(200, { 'content-type': 'application/octet-stream' });
        return res.end(readFileSync(tarV2));
      }
      res.writeHead(404);
      res.end();
    });
  });
  const hubPort = await listenServer(mockHub);
  const hubUrl = `http://127.0.0.1:${hubPort}`;

  directive = {
    action: 'apply',
    solution: 'eigos',
    solutionVersion: '1.0.0',
    product: 'eigos',
    productVersion: '1.0.0',
    kind: 'solution',
    migrationMode: 'online',
    archiveDigest: dOci,
    ociImage: ociRef,
    releaseSignature: sigOci,
  };
  const applyOci = await reconcileOnce({
    hubUrl,
    installationId: 'inst-oci',
    customer: 'acme',
    stage: 'prod',
    solution: 'eigos',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requirePublisherSignature: true,
  });
  assert.equal(applyOci.postReport.actual.ociImage, ociRef, 'postReport.actual.ociImage must be reported');

  // Next noop heartbeat must also include actual.ociImage
  directive = { action: 'noop', reason: 'in_sync' };
  const noopOci = await reconcileOnce({
    hubUrl,
    installationId: 'inst-oci',
    customer: 'acme',
    stage: 'prod',
    solution: 'eigos',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requirePublisherSignature: true,
  });
  assert.equal(noopOci.report.actual.ociImage, ociRef, 'initialReport.actual.ociImage must be reported');

  // Switch to archive-only release (no ociImage) -> stale ociImage MUST be deleted!
  directive = {
    action: 'apply',
    solution: 'eigos',
    solutionVersion: '2.0.0',
    product: 'eigos',
    productVersion: '2.0.0',
    kind: 'solution',
    migrationMode: 'online',
    archiveDigest: dV2,
    artifactPath: `/spoke/v1/artifacts/${dV2}`,
    releaseSignature: sigV2,
  };
  const applyArch = await reconcileOnce({
    hubUrl,
    installationId: 'inst-oci',
    customer: 'acme',
    stage: 'prod',
    solution: 'eigos',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requirePublisherSignature: true,
  });
  assert.equal(applyArch.postReport.actual.ociImage, undefined, 'Transition to non-OCI archive must clear actual.ociImage');
  const persistedRec = JSON.parse(readFileSync(receiptFile, 'utf8'));
  assert.equal(persistedRec.ociImage, undefined, 'Persisted receipt must delete stale ociImage');

  // 4b. adapters/vm/mdn-ssh safe env forwarding + injection rejection
  const shimBin = join(dir, 'ssh-shim');
  mkdirSync(shimBin, { recursive: true });
  const sshLog = join(dir, 'ssh-args.log');
  writeFileSync(join(shimBin, 'ssh'), `#!/usr/bin/env bash
printf '%s\n' "$@" > ${JSON.stringify(sshLog)}
echo '{"target":"host1","digest":"${dV2}"}'
`, { mode: 0o755 });
  chmodSync(join(shimBin, 'ssh'), 0o755);

  const mdnSsh = join(repoRoot, 'adapters/vm/mdn-ssh');
  const sshOut = execFileSync('bash', [mdnSsh, 'apply', 'host1', dV2, tarV2], {
    env: {
      ...process.env,
      PATH: `${shimBin}:${process.env.PATH}`,
      MDN_MIGRATION_MODE: 'online',
      MDN_PRODUCT_KIND: 'solution',
      MDN_PRODUCT_NAME: 'mdn-agents',
      MDN_PRODUCT_VERSION: '2.0.0',
      MDN_OCI_IMAGE: ociRef,
      MDN_ROLLBACK: '1',
      MDN_EVOLVE_CANDIDATE_DIGEST: dV2,
      MDN_EVOLVE_PROPOSAL_ID: 'prop-ssh-1',
      MDN_EVOLVE_EVAL_RUN_ID: 'eval-ssh-1',
      MDN_EVOLVE_DELIVERY_MODE: 'artifact_backed',
      MDN_EVOLVE_PROVENANCE_JSON: JSON.stringify({ candidate_digest: dV2, proposal_id: 'prop-ssh-1', eval_run_id: 'eval-ssh-1', delivery_mode: 'artifact_backed' }),
    },
    encoding: 'utf8',
  });
  assert.equal(JSON.parse(sshOut).digest, dV2);
  const sshCaptured = readFileSync(sshLog, 'utf8');
  assert.match(sshCaptured, /MDN_OCI_IMAGE=/);
  assert.match(sshCaptured, /MDN_PRODUCT_NAME='mdn-agents'/);
  assert.match(sshCaptured, /MDN_ROLLBACK='1'/);
  assert.match(sshCaptured, /MDN_EVOLVE_CANDIDATE_DIGEST=/);
  assert.match(sshCaptured, /MDN_EVOLVE_PROVENANCE_JSON=/);

  // Shell injection in MDN_PRODUCT_NAME MUST fail closed!
  assert.throws(() => execFileSync('bash', [mdnSsh, 'apply', 'host1', dV2, tarV2], {
    env: {
      ...process.env,
      PATH: `${shimBin}:${process.env.PATH}`,
      MDN_PRODUCT_NAME: 'evil;rm -rf /',
    },
    stdio: 'pipe',
  }));

  // 4c. mdn-foundry-rollout failed-rollback receipt records prevTarget metadata (NOT failed target's cleanDigest!)
  const fBase = join(dir, 'f-base');
  const fState = join(dir, 'f-state');
  const fBin = join(dir, 'f-bin');
  mkdirSync(fBin, { recursive: true });
  let failAllHealth = false;
  foundrySrv = createServer((req, res) => {
    if (req.url === '/health') {
      if (failAllHealth) {
        res.writeHead(503, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ status: 'unhealthy' }));
      }
      const curLink = join(fBase, 'current');
      let impl = sha('init');
      if (existsSync(join(curLink, 'dist/engine/implementation.json'))) {
        impl = JSON.parse(readFileSync(join(curLink, 'dist/engine/implementation.json'), 'utf8')).digest;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ status: 'ok', foundryVersion: '0.14.0', engineCoreDigest: impl, implementationDigest: impl }));
    }
    res.writeHead(404);
    res.end();
  });
  const fPort = await listenServer(foundrySrv);
  // Fake systemctl / service restart command
  writeFileSync(join(fBin, 'restart-foundry'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  chmodSync(join(fBin, 'restart-foundry'), 0o755);

  const makeEngineTar = (version, implDigest) => {
    const eDir = join(dir, `eng-${version}`);
    mkdirSync(join(eDir, 'dist/engine'), { recursive: true });
    writeFileSync(join(eDir, 'package.json'), JSON.stringify({ name: '@mdn-foundry/engine', version }));
    writeFileSync(join(eDir, 'dist/engine/implementation.json'), JSON.stringify({ digest: implDigest, version }));
    const outTar = join(dir, `eng-${version}.tar.gz`);
    const digest = createTarGz(eDir, outTar);
    return { outTar, digest };
  };
  const eng1 = makeEngineTar('0.14.0', sha('eng-core-1'));
  const eng2 = makeEngineTar('0.15.0', sha('eng-core-2'));
  const fEnv = {
    ...process.env,
    MDN_FOUNDRY_BASE_DIR: fBase,
    MDN_FOUNDRY_STATE_DIR: fState,
    MDN_FOUNDRY_HEALTH_URL: `http://127.0.0.1:${fPort}/health`,
    MDN_FOUNDRY_RESTART_CMD: join(fBin, 'restart-foundry'),
    MDN_FOUNDRY_HEALTH_TIMEOUT_MS: '300',
    MDN_FOUNDRY_HEALTH_POLL_MS: '30',
  };
  // Install v1 cleanly
  const r1 = await runFoundryEngineRollout({ op: 'apply', target: 'f-host', digest: eng1.digest, archivePath: eng1.outTar, env: fEnv });
  assert.equal(r1.digest, eng1.digest);

  // Now fail ALL health checks so v2 fails AND rollback health verification fails
  failAllHealth = true;
  await assert.rejects(
    () => runFoundryEngineRollout({ op: 'apply', target: 'f-host', digest: eng2.digest, archivePath: eng2.outTar, env: fEnv }),
    /rollback failed:/i,
  );
  const brokenReceipt = JSON.parse(readFileSync(join(fState, 'installation.json'), 'utf8'));
  assert.equal(brokenReceipt.digest, eng1.digest, 'Failed-rollback receipt must record prevTarget (v1) digest, NOT failed v2 digest');
  assert.equal(brokenReceipt.foundryVersion, '0.14.0', 'Failed-rollback receipt must record prevTarget version');
  assert.equal(brokenReceipt.health.status, 'unhealthy');
});

// =============================================================================
// 5. P1 #7: airgap.mjs expectedPreviousDigest, keyring/revocation, --spoke-key-id,
//    no fabricated active_candidate_digest, and multi-step plan export/apply
// =============================================================================
test('v1.2 P1 #7: airgap.mjs enforces expectedPreviousDigest, keyring revocation, --spoke-key-id, no fake active_candidate_digest, and multi-step plan bundle', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v12-airgap-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const pub1 = makeEd25519();
  const pubRevoked = makeEd25519();
  const spokeKey = makeEd25519();
  const reg = await testRegistry(t, { publisherPublicKeys: { 'pub-1': pub1.pub } });

  // Build engine v1, solution v1 (installed), engine v2, solution v2 (depends on engine >= 2.0.0)
  const mkPkg = (name, ver) => {
    const p = join(dir, `${name}-${ver}`);
    mkdirSync(p, { recursive: true });
    writeFileSync(join(p, 'pkg.json'), JSON.stringify({ name, ver }));
    const tar = join(dir, `${name}-${ver}.tar.gz`);
    const digest = createTarGz(p, tar);
    return { tar, digest };
  };
  const engV1 = mkPkg('mdn-foundry', '1.0.0');
  const solV1 = mkPkg('eigos', '1.0.0');
  const engV2 = mkPkg('mdn-foundry', '2.0.0');
  const solV2 = mkPkg('eigos', '2.0.0');

  await reg.registerRelease({
    signatureEnvelope: signReleaseAttestation({
      solution: 'mdn-foundry', solutionVersion: '1.0.0', kind: 'engine', archiveDigest: engV1.digest, channel: 'release',
    }, pub1.priv, 'pub-1'),
  });
  await reg.registerRelease({
    signatureEnvelope: signReleaseAttestation({
      solution: 'eigos', solutionVersion: '1.0.0', kind: 'solution', archiveDigest: solV1.digest, channel: 'release',
      dependencies: { 'mdn-foundry': '>=1.0.0' },
    }, pub1.priv, 'pub-1'),
  });
  await reg.registerRelease({
    signatureEnvelope: signReleaseAttestation({
      solution: 'mdn-foundry', solutionVersion: '2.0.0', kind: 'engine', archiveDigest: engV2.digest, channel: 'release',
    }, pub1.priv, 'pub-1'),
  });
  await reg.registerRelease({
    signatureEnvelope: signReleaseAttestation({
      solution: 'eigos', solutionVersion: '2.0.0', kind: 'solution', archiveDigest: solV2.digest, channel: 'release',
      dependencies: { 'mdn-foundry': '>=2.0.0' },
      evolve_provenance: {
        candidate_digest: solV2.digest,
        proposal_id: 'prop-ag-200',
        eval_run_id: 'eval-ag-200',
        delivery_mode: 'artifact_backed',
      },
    }, pub1.priv, 'pub-1'),
  });

  await reg.registerInstallation({
    installationId: 'ag-inst-1',
    customer: 'acme',
    stage: 'prod',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '2.0.0',
    desiredArchiveDigest: solV2.digest,
    publicKeyPem: spokeKey.pub,
  });
  // Report v1 as currently installed so exported bundles carry expectedPreviousDigest = solV1.digest!
  const { buildFleetReport } = await import('../fleet-report.mjs');
  const nowIso = new Date().toISOString();
  await reg.ingestReport(buildFleetReport({
    installationId: 'ag-inst-1',
    customer: 'acme',
    stage: 'prod',
    solution: 'eigos',
    solutionVersion: '1.0.0',
    archiveDigest: solV1.digest,
    foundryVersion: '1.0.0',
    components: {
      'mdn-foundry': { version: '1.0.0', archiveDigest: engV1.digest, kind: 'engine' },
      eigos: { version: '1.0.0', archiveDigest: solV1.digest, kind: 'solution' },
    },
    healthStatus: 'healthy',
    reportedAt: nowIso,
    lastVerifiedAt: nowIso,
    privateKeyPem: spokeKey.priv,
    keyId: 'spoke-default',
  }));

  // Export single bundle (with expectedPreviousDigest = solV1.digest)
  const singleBundleDir = join(dir, 'bundle-single');
  const singleManifest = await exportAirgapBundle({
    registry: reg,
    installationId: 'ag-inst-1',
    archivePath: solV2.tar,
    archiveDigest: solV2.digest,
    outputDir: singleBundleDir,
    publisherPrivateKeyPem: pub1.priv,
    keyId: 'pub-1',
  });
  assert.equal(singleManifest.expectedPreviousDigest, solV1.digest);

  // Adapter that intentionally OMITS active_candidate_digest to verify airgap.mjs NEVER fabricates it!
  const appliedLog = join(dir, 'ag-applied.log');
  const adapter = join(dir, 'ag-adapter.mjs');
  writeFileSync(adapter, `#!/usr/bin/env node
import { appendFileSync } from 'node:fs';
const [, , , target, digest] = process.argv;
appendFileSync(${JSON.stringify(appliedLog)}, (process.env.MDN_PRODUCT_NAME || '') + '|' + (process.env.MDN_PRODUCT_KIND || '') + '|' + digest + '\\n');
console.log(JSON.stringify({
  target,
  digest,
  installation: {
    solution: 'eigos',
    solutionVersion: process.env.MDN_PRODUCT_VERSION || '2.0.0',
    digest,
    foundry: { version: '2.0.0' },
  },
}));
`, { mode: 0o755 });
  chmodSync(adapter, 0o755);

  // 5a. expectedPreviousDigest MUST fail closed when omitted or wrong!
  await assert.rejects(() => applyAirgapBundle({
    bundleDir: singleBundleDir,
    installationId: 'ag-inst-1',
    adapter,
    publisherPublicKeys: { keys: { 'pub-1': pub1.pub }, revokedKeyIds: [] },
    spokePrivateKeyPem: spokeKey.priv,
  }), /expectedPreviousDigest mismatch/i);

  await assert.rejects(() => applyAirgapBundle({
    bundleDir: singleBundleDir,
    installationId: 'ag-inst-1',
    adapter,
    currentArchiveDigest: sha('wrong-prev'),
    publisherPublicKeys: { keys: { 'pub-1': pub1.pub }, revokedKeyIds: [] },
    spokePrivateKeyPem: spokeKey.priv,
  }), /expectedPreviousDigest mismatch/i);

  // 5b. Revoked publisher key MUST fail closed!
  await assert.rejects(() => applyAirgapBundle({
    bundleDir: singleBundleDir,
    installationId: 'ag-inst-1',
    adapter,
    currentArchiveDigest: solV1.digest,
    publisherPublicKeys: { keys: { 'pub-1': pub1.pub }, revokedKeyIds: ['pub-1'] },
    spokePrivateKeyPem: spokeKey.priv,
  }), /revoked/i);

  // 5c. Matching currentArchiveDigest succeeds, and active_candidate_digest is NOT fabricated!
  const appliedSingle = await applyAirgapBundle({
    bundleDir: singleBundleDir,
    installationId: 'ag-inst-1',
    adapter,
    currentArchiveDigest: solV1.digest,
    publisherPublicKeys: { keys: { 'pub-1': pub1.pub, 'pub-old': pubRevoked.pub }, revokedKeyIds: ['pub-old'] },
    spokePrivateKeyPem: spokeKey.priv,
    spokeKeyId: 'spoke-key-7',
  });
  assert.equal(appliedSingle.signedReport.signature.keyId, 'spoke-key-7');
  assert.equal(appliedSingle.signedReport.actual.active_candidate_digest, undefined, 'airgap.mjs must NEVER fabricate active_candidate_digest');
  assert.equal(appliedSingle.signedReport.actual.evolve_provenance, undefined, 'airgap.mjs must NEVER fabricate evolve_provenance when adapter omits live readback');
  assert.equal(
    resolveActiveEvolveReadback(appliedSingle.signedReport.actual).active_candidate_digest,
    null,
    'Hub resolveActiveEvolveReadback must not derive a fabricated active_candidate_digest',
  );

  // 5d. CLI `--spoke-key-id`, `--current-digest`, `--publisher-keyring`
  const keyringPath = join(dir, 'keyring.json');
  const spokeKeyPath = join(dir, 'spoke.pem');
  const receiptOut = join(dir, 'cli-report.json');
  writeFileSync(keyringPath, JSON.stringify({ keys: { 'pub-1': pub1.pub }, revokedKeyIds: ['pub-old'] }));
  writeFileSync(spokeKeyPath, spokeKey.priv, { mode: 0o600 });
  execFileSync(process.execPath, [
    join(repoRoot, 'airgap.mjs'),
    'apply',
    `--bundle=${singleBundleDir}`,
    '--installation-id=ag-inst-1',
    `--adapter=${adapter}`,
    `--publisher-keyring=${keyringPath}`,
    `--spoke-sign-key=${spokeKeyPath}`,
    '--spoke-key-id=spoke-cli-42',
    `--current-digest=${solV1.digest}`,
    `--receipt-out=${receiptOut}`,
  ], { encoding: 'utf8' });
  const cliReport = JSON.parse(readFileSync(receiptOut, 'utf8'));
  assert.equal(cliReport.signature.keyId, 'spoke-cli-42');

  // 5e. Multi-step plan bundle export & apply (engine v2 -> solution v2)
  const planBundleDir = join(dir, 'bundle-plan');
  const planManifest = await exportAirgapPlanBundle({
    registry: reg,
    installationId: 'ag-inst-1',
    archivePaths: { [engV2.digest]: engV2.tar, [solV2.digest]: solV2.tar },
    outputDir: planBundleDir,
    publisherPrivateKeyPem: pub1.priv,
    keyId: 'pub-1',
  });
  assert.equal(planManifest.mode, 'plan');
  assert.equal(planManifest.steps.length, 2);
  assert.equal(planManifest.steps[0].product, 'mdn-foundry');
  assert.equal(planManifest.steps[1].product, 'eigos');

  writeFileSync(appliedLog, '');
  const appliedPlan = await applyAirgapBundle({
    bundleDir: planBundleDir,
    installationId: 'ag-inst-1',
    adapter,
    currentArchiveDigest: solV1.digest,
    publisherPublicKeys: { keys: { 'pub-1': pub1.pub }, revokedKeyIds: [] },
    spokePrivateKeyPem: spokeKey.priv,
    spokeKeyId: 'spoke-plan-1',
  });
  assert.equal(appliedPlan.appliedReceipts.length, 2);
  const planLines = readFileSync(appliedLog, 'utf8').trim().split('\n');
  assert.equal(planLines[0], `mdn-foundry|engine|${engV2.digest}`);
  assert.equal(planLines[1], `eigos|solution|${solV2.digest}`);
  assert.equal(appliedPlan.signedReport.actual.components['mdn-foundry'].archiveDigest, engV2.digest);
  assert.equal(appliedPlan.signedReport.actual.components.eigos.archiveDigest, solV2.digest);
});

// =============================================================================
// 6. P2 #8: Autonomous local Spoke desired-state cache & offline reconciliation
// =============================================================================
test('v1.2 P2 #8: Spoke caches verified Hub directive + local windows and reconciles/self-heals offline from cache or local airgap bundle', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v12-offline-')));
  let mockHub;
  t.after(async () => {
    await closeServer(mockHub);
    rmSync(dir, { recursive: true, force: true });
  });

  // Unit check for local window evaluator
  const sundayWindow = { daysOfWeek: [0], startHour: 2, startMinute: 0, durationMinutes: 120, timezoneOffsetMinutes: 0 };
  assert.equal(isWithinLocalWindow(sundayWindow, new Date('2026-01-04T02:30:00.000Z')), true);
  assert.equal(isWithinLocalWindow(sundayWindow, new Date('2026-01-04T05:00:00.000Z')), false);
  assert.equal(
    evaluateLocalRolloutPolicy({
      suppressionWindows: [{ name: 'black-friday', startsAt: '2026-11-27T00:00:00.000Z', endsAt: '2026-11-28T00:00:00.000Z' }],
      migrationMode: 'online',
      now: new Date('2026-11-27T12:00:00.000Z'),
    }).reason,
    'suppressed_by_local_window:black-friday',
  );

  const pubKey = makeEd25519();
  const spokeKey = makeEd25519();
  const receiptFile = join(dir, 'receipt.json');
  const desiredCacheFile = join(dir, 'desired-cache.json');
  const cacheDir = join(dir, 'cache');
  const adapterLog = join(dir, 'adapter.log');
  mkdirSync(cacheDir, { recursive: true });

  const pkgSrc = join(dir, 'pkg-v1');
  mkdirSync(pkgSrc, { recursive: true });
  writeFileSync(join(pkgSrc, 'app.txt'), 'v1\n');
  const tarV1 = join(dir, 'v1.tar.gz');
  const dV1 = createTarGz(pkgSrc, tarV1);
  const sigV1 = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '1.0.0',
    kind: 'solution',
    archiveDigest: dV1,
    channel: 'release',
    migration: { mode: 'maintenance', reversible: true },
    evolve_provenance: {
      candidate_digest: dV1,
      proposal_id: 'prop-off-v1',
      eval_run_id: 'eval-off-v1',
      delivery_mode: 'artifact_backed',
    },
  }, pubKey.priv, 'pub-1');

  const adapter = join(dir, 'offline-adapter.mjs');
  writeFileSync(adapter, `#!/usr/bin/env node
import { appendFileSync } from 'node:fs';
const [, , op, target, digest] = process.argv;
appendFileSync(${JSON.stringify(adapterLog)}, op + '|' + digest + '\\n');
console.log(JSON.stringify({
  target,
  digest,
  installation: { solution: 'eigos', solutionVersion: '1.0.0', digest },
}));
`, { mode: 0o755 });
  chmodSync(adapter, 0o755);

  mockHub = createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      if (req.method === 'POST' && req.url === '/spoke/v1/heartbeat') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          ok: true,
          directive: {
            action: 'apply',
            solution: 'eigos',
            solutionVersion: '1.0.0',
            product: 'eigos',
            productVersion: '1.0.0',
            kind: 'solution',
            archiveDigest: dV1,
            artifactPath: `/spoke/v1/artifacts/${dV1}`,
            migrationMode: 'maintenance',
            releaseSignature: sigV1,
            maintenanceWindow: sundayWindow,
            suppressionWindows: [{ name: 'freeze-1', startsAt: '2026-01-04T02:00:00.000Z', endsAt: '2026-01-04T02:20:00.000Z' }],
          },
        }));
      }
      if (req.method === 'GET' && req.url === `/spoke/v1/artifacts/${dV1}`) {
        res.writeHead(200, { 'content-type': 'application/octet-stream' });
        return res.end(readFileSync(tarV1));
      }
      res.writeHead(404);
      res.end();
    });
  });
  const port = await listenServer(mockHub);
  const hubUrl = `http://127.0.0.1:${port}`;

  // 6a. Online tick applies v1, caches verified archive + desired-state cache
  const onlineRes = await reconcileOnce({
    hubUrl,
    installationId: 'off-1',
    customer: 'acme',
    stage: 'prod',
    solution: 'eigos',
    adapter,
    receiptFile,
    desiredStateCacheFile: desiredCacheFile,
    offlineReconcile: true,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requirePublisherSignature: true,
    now: () => new Date('2026-01-04T02:30:00.000Z'),
  });
  assert.equal(onlineRes.action, 'applied');
  assert.equal(existsSync(desiredCacheFile), true);

  // Shut down Hub completely to simulate prolonged WAN disconnect!
  await closeServer(mockHub);
  mockHub = null;

  // 6b. Offline & in-sync -> offline_noop
  const offNoop = await reconcileOnce({
    hubUrl,
    installationId: 'off-1',
    customer: 'acme',
    stage: 'prod',
    adapter,
    receiptFile,
    desiredStateCacheFile: desiredCacheFile,
    offlineReconcile: true,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requirePublisherSignature: true,
    now: () => new Date('2026-01-04T02:35:00.000Z'),
  });
  assert.equal(offNoop.action, 'offline_noop');
  assert.equal(offNoop.offline, true);

  // Simulate local drift (corrupted/drifted receipt digest)
  writeFileSync(receiptFile, JSON.stringify({
    solution: 'eigos',
    solutionVersion: '0.9.0',
    digest: sha('drifted-digest'),
    health: { status: 'unhealthy', lastVerifiedAt: null },
  }));

  // 6c. Offline drift during active suppression window -> offline_deferred
  const offSuppressed = await reconcileOnce({
    hubUrl,
    installationId: 'off-1',
    customer: 'acme',
    stage: 'prod',
    adapter,
    receiptFile,
    desiredStateCacheFile: desiredCacheFile,
    offlineReconcile: true,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requirePublisherSignature: true,
    now: () => new Date('2026-01-04T02:10:00.000Z'),
  });
  assert.equal(offSuppressed.action, 'offline_deferred');
  assert.equal(offSuppressed.reason, 'suppressed_by_local_window:freeze-1');

  // 6d. Offline drift outside maintenance window -> offline_deferred
  const offOutside = await reconcileOnce({
    hubUrl,
    installationId: 'off-1',
    customer: 'acme',
    stage: 'prod',
    adapter,
    receiptFile,
    desiredStateCacheFile: desiredCacheFile,
    offlineReconcile: true,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requirePublisherSignature: true,
    now: () => new Date('2026-01-04T06:00:00.000Z'),
  });
  assert.equal(offOutside.action, 'offline_deferred');
  assert.equal(offOutside.reason, 'outside_local_maintenance_window');

  // 6e. Offline drift INSIDE maintenance window & unsuppressed -> offline_applied self-heal!
  const offHealed = await reconcileOnce({
    hubUrl,
    installationId: 'off-1',
    customer: 'acme',
    stage: 'prod',
    adapter,
    receiptFile,
    desiredStateCacheFile: desiredCacheFile,
    offlineReconcile: true,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requirePublisherSignature: true,
    now: () => new Date('2026-01-04T02:45:00.000Z'),
  });
  assert.equal(offHealed.action, 'offline_applied');
  assert.equal(offHealed.offline, true);
  assert.equal(offHealed.archiveDigest, dV1);
  assert.equal(readLocalState({ receiptFile }).archiveDigest, dV1);
  assert.equal(JSON.parse(readFileSync(receiptFile, 'utf8')).health.status, 'healthy');
  assert.equal(
    readLocalState({ receiptFile }).active_candidate_digest,
    null,
    'Offline reconcile must never fabricate active_candidate_digest when adapter omits live readback',
  );
  assert.equal(
    readLocalState({ receiptFile }).evolve_provenance,
    null,
    'Offline reconcile must never fabricate evolve_provenance when adapter omits live readback',
  );
});

// =============================================================================
// 7. P2 #9: Runtime sealed-bundle unsealing (`MDNSB1`) in spoke.mjs, airgap.mjs,
//    and the `apollo-spoke` launcher (fail-closed without decryption key!)
// =============================================================================
test('v1.2 P2 #9: Runtime sealed-bundle unsealing in spoke.mjs, airgap.mjs, and apollo-spoke launcher (fail-closed without key)', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v12-sealed-')));
  let hub;
  t.after(async () => {
    if (hub) await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const pubKey = makeEd25519();
  const spokeKey = makeEd25519();
  const recipientKey = generateRecipientKeyPair();
  const operatorToken = 'op-sealed-token-123456';

  // Build plaintext tar.gz & seal it for customer 'acme'
  const pkgSrc = join(dir, 'secret-pkg');
  mkdirSync(pkgSrc, { recursive: true });
  writeFileSync(join(pkgSrc, 'secret-weights.txt'), 'proprietary-customer-payload-v1\n');
  const plainTar = join(dir, 'plain.tar.gz');
  const plainSha = createTarGz(pkgSrc, plainTar);

  const sealed = sealBundle(readFileSync(plainTar), {
    publisherPrivateKeyPem: pubKey.priv,
    publisherKeyId: 'pub-sealed',
    recipients: [{ recipientId: 'acme-site-1', publicKeyPem: recipientKey.publicKeyPem }],
    customer: 'acme',
    tenantId: 'tenant-acme',
    product: 'eigos',
    version: '4.0.0',
  });
  const sealedPath = join(dir, 'release.mdn-sealed');
  writeFileSync(sealedPath, sealed.bundle);
  const sealedSha = sha(sealed.bundle);
  assert.equal(isSealedBundleFile(sealedPath), true);
  assert.equal(isSealedBundleFile(plainTar), false);

  const sigSealed = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '4.0.0',
    kind: 'solution',
    archiveDigest: sealedSha,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  }, pubKey.priv, 'pub-sealed');

  // Start real Apollo Hub and upload the .mdn-sealed artifact
  hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir: join(dir, 'artifacts'),
    operatorToken,
    publisherPublicKeys: { 'pub-sealed': pubKey.pub },
    requireSignature: true,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;
  const opApi = async (path, { method = 'GET', body = undefined } = {}) => {
    const res = await fetch(`${hubUrl}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${operatorToken}`,
        ...(body !== undefined && !(body instanceof Uint8Array) ? { 'content-type': 'application/json' } : {}),
      },
      body: body === undefined ? undefined : (body instanceof Uint8Array ? body : JSON.stringify(body)),
    });
    return { status: res.status, body: await res.json() };
  };

  assert.equal((await opApi(`/api/v1/artifacts/${sealedSha}`, { method: 'PUT', body: sealed.bundle })).status, 201);
  assert.equal((await opApi('/api/v1/releases', { method: 'POST', body: { signatureEnvelope: sigSealed } })).status, 201);
  assert.equal((await opApi('/api/v1/installations', {
    method: 'POST',
    body: {
      installationId: 'sealed-node-1',
      customer: 'acme',
      stage: 'prod',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '4.0.0',
      desiredArchiveDigest: sealedSha,
      publicKeyPem: spokeKey.pub,
    },
  })).status, 201);

  // Adapter verifies it received the UNSEALED plaintext tar.gz matching plainSha!
  const adapterVerifyLog = join(dir, 'sealed-adapter.log');
  const adapter = join(dir, 'sealed-adapter.mjs');
  writeFileSync(adapter, `#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { appendFileSync, readFileSync } from 'node:fs';
const [, , , target, digest, archivePath] = process.argv;
const actualSha = createHash('sha256').update(readFileSync(archivePath)).digest('hex');
if (actualSha !== ${JSON.stringify(plainSha)}) {
  console.error('Expected plaintext tar sha ' + ${JSON.stringify(plainSha)} + ' got ' + actualSha);
  process.exit(2);
}
appendFileSync(${JSON.stringify(adapterVerifyLog)}, JSON.stringify({ target, digest, actualSha, archivePath }) + '\\n');
console.log(JSON.stringify({
  target,
  digest,
  installation: { solution: 'eigos', solutionVersion: '4.0.0', digest },
}));
`, { mode: 0o755 });
  chmodSync(adapter, 0o755);

  const nodeReceipt = join(dir, 'node-sealed-receipt.json');
  const nodeCache = join(dir, 'node-sealed-cache');

  // 7a. Fail-closed WITHOUT decryption key!
  await assert.rejects(() => reconcileOnce({
    hubUrl,
    installationId: 'sealed-node-1',
    customer: 'acme',
    stage: 'prod',
    solution: 'eigos',
    adapter,
    receiptFile: nodeReceipt,
    archiveCacheDir: nodeCache,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-sealed': pubKey.pub },
    requirePublisherSignature: true,
  }), /no Spoke decryption key or KEK is configured/i);
  assert.equal(existsSync(adapterVerifyLog), false, 'Adapter MUST NOT be called when decryption key is missing');

  // 7b. Succeed WITH X25519 decryptionPrivateKeyPem (after Hub clears pull-fail blockedReason on resume/fresh report) -> Hub reaches in_sync!
  await opApi('/api/v1/installations/sealed-node-1/resume', { method: 'POST', body: { reason: 'configured_decryption_key' } });
  const nodeApplied = await reconcileOnce({
    hubUrl,
    installationId: 'sealed-node-1',
    customer: 'acme',
    stage: 'prod',
    solution: 'eigos',
    adapter,
    receiptFile: nodeReceipt,
    archiveCacheDir: nodeCache,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'pub-sealed': pubKey.pub },
    requirePublisherSignature: true,
    decryptionPrivateKeyPem: recipientKey.privateKeyPem,
    decryptionRecipientId: 'acme-site-1',
  });
  assert.equal(nodeApplied.action, 'applied', `Expected applied, got: ${JSON.stringify({ action: nodeApplied.action, reason: nodeApplied.reason, directive: nodeApplied.directive })}`);
  assert.equal(nodeApplied.postReport.actual.archiveDigest, sealedSha);
  const hubAfterNode = await opApi('/api/v1/installations/sealed-node-1');
  assert.equal(hubAfterNode.body.drift, 'in_sync');
  assert.equal(readLocalState({ receiptFile: nodeReceipt }).plaintextSha256, plainSha);
  const staged = JSON.parse(readFileSync(adapterVerifyLog, 'utf8'));
  assert.equal(staged.digest, plainSha);
  assert.equal(staged.actualSha, plainSha);
  assert.equal(existsSync(staged.archivePath), false, 'temporary plaintext must be gone after apply');

  // Rehearse the README rollback step with real encrypted bytes in the Node cache.
  const current = join(nodeCache, `${sealedSha}.mdn-sealed`);
  const previous = join(nodeCache, `${sealedSha}.tar.gz`);
  assert.equal(existsSync(previous), false);
  execFileSync('ln', [current, previous]);
  assert.deepEqual(readFileSync(previous), sealed.bundle);
  assert.equal(statSync(previous).mode & 0o777, 0o600);
  assert.ok(readFileSync(new URL('../README.md', import.meta.url), 'utf8')
    .includes('ln "$APOLLO_ARCHIVE_CACHE/$digest.mdn-sealed" "$APOLLO_ARCHIVE_CACHE/$digest.tar.gz"'));

  // 7c. Sealed airgap bundle export & apply (fail-closed without key, succeeds with key)
  const agReg = await testRegistry(t, { publisherPublicKeys: { 'pub-sealed': pubKey.pub } });
  await agReg.registerRelease({ signatureEnvelope: sigSealed });
  await agReg.registerInstallation({
    installationId: 'sealed-ag-1',
    customer: 'acme',
    stage: 'prod',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '4.0.0',
    desiredArchiveDigest: sealedSha,
    publicKeyPem: spokeKey.pub,
  });
  const agSealedDir = join(dir, 'ag-sealed-bundle');
  const agManifest = await exportAirgapBundle({
    registry: agReg,
    installationId: 'sealed-ag-1',
    archivePath: sealedPath,
    archiveDigest: sealedSha,
    plaintextSha256: plainSha,
    outputDir: agSealedDir,
    publisherPrivateKeyPem: pubKey.priv,
    keyId: 'pub-sealed',
  });
  assert.equal(agManifest.sealed, true);
  assert.equal(existsSync(join(agSealedDir, 'archive.mdn-sealed')), true);

  await assert.rejects(() => applyAirgapBundle({
    bundleDir: agSealedDir,
    installationId: 'sealed-ag-1',
    adapter,
    publisherPublicKeys: { 'pub-sealed': pubKey.pub },
    spokePrivateKeyPem: spokeKey.priv,
  }), /no Spoke decryption key or KEK is configured/i);

  const agApplied = await applyAirgapBundle({
    bundleDir: agSealedDir,
    installationId: 'sealed-ag-1',
    adapter,
    publisherPublicKeys: { 'pub-sealed': pubKey.pub },
    spokePrivateKeyPem: spokeKey.priv,
    decryptionPrivateKeyPem: recipientKey.privateKeyPem,
    decryptionRecipientId: 'acme-site-1',
  });
  assert.equal(agApplied.applied, true);
  assert.equal(agApplied.signedReport.actual.archiveDigest, sealedSha);

  // 7d. `apollo-spoke` launcher sealed-bundle parity
  {
    const launcherKey = makeEd25519();
    assert.equal((await opApi('/api/v1/installations', {
      method: 'POST',
      body: {
        installationId: 'sealed-launcher-1',
        customer: 'acme',
        stage: 'prod',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '4.0.0',
        desiredArchiveDigest: sealedSha,
        publicKeyPem: launcherKey.pub,
      },
    })).status, 201);

    const launcherPrivFile = join(dir, 'launcher-spoke.pem');
    const launcherPubFile = join(dir, 'launcher-pub.json');
    const launcherDecFile = join(dir, 'launcher-dec.pem');
    const launcherReceipt = join(dir, 'launcher-sealed-receipt.json');
    const launcherCache = join(dir, 'launcher-sealed-cache');
    writeFileSync(launcherPrivFile, launcherKey.priv, { mode: 0o600 });
    writeFileSync(launcherPubFile, JSON.stringify({ 'pub-sealed': pubKey.pub }));
    writeFileSync(launcherDecFile, recipientKey.privateKeyPem, { mode: 0o600 });

    const launcherCfgNoKey = join(dir, 'launcher-nokey.json');
    writeFileSync(launcherCfgNoKey, JSON.stringify({
      hubUrl,
      installationId: 'sealed-launcher-1',
      customer: 'acme',
      stage: 'prod',
      solution: 'eigos',
      adapter,
      receiptFile: launcherReceipt,
      archiveCacheDir: launcherCache,
      privateKeyFile: launcherPrivFile,
      publisherPublicKeyFile: launcherPubFile,
      requirePublisherSignature: true,
    }));
    await assert.rejects(() => execFileAsync(spokeLauncher, ['--config', launcherCfgNoKey, '--once'], { encoding: 'utf8' }));
    await opApi('/api/v1/installations/sealed-launcher-1/resume', { method: 'POST', body: { reason: 'configured_decryption_key' } });

    const launcherCfgWithKey = join(dir, 'launcher-withkey.json');
    writeFileSync(launcherCfgWithKey, JSON.stringify({
      hubUrl,
      installationId: 'sealed-launcher-1',
      customer: 'acme',
      stage: 'prod',
      solution: 'eigos',
      adapter,
      receiptFile: launcherReceipt,
      archiveCacheDir: launcherCache,
      privateKeyFile: launcherPrivFile,
      publisherPublicKeyFile: launcherPubFile,
      requirePublisherSignature: true,
      decryptionKeyFile: launcherDecFile,
      decryptionRecipientId: 'acme-site-1',
    }));
    const launcherOut = JSON.parse((await execFileAsync(spokeLauncher, ['--config', launcherCfgWithKey, '--once'], { encoding: 'utf8' })).stdout);
    assert.equal(launcherOut.action, 'applied');
    assert.equal(launcherOut.postReport.actual.archiveDigest, sealedSha);
    const hubAfterLauncher = await opApi('/api/v1/installations/sealed-launcher-1');
    assert.equal(hubAfterLauncher.body.drift, 'in_sync');
  }
});
