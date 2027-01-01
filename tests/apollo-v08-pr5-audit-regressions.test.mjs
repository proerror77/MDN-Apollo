import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import {
  assertNoSymlinksRecursive,
  buildSafeVerifyUrl,
  installPackVm,
  parsePackCatalog,
  parseReleaseDescriptor,
  parseSimpleYaml,
  prepareK8sOverlay,
  validatePackTargetDir,
  validateVerifyEndpoint,
} from '../adapters/agents-descriptor.mjs';
import { preparedRecoveryHold, preparedRecoveryProduct, recoveryFingerprint } from '../prepared-recovery.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { verifyFleetReportSignature } from '../fleet-report.mjs';
import { readLocalState, reconcileOnce } from '../spoke.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const rolloutAdapter = join(repoRoot, 'adapters/vm/mdn-rollout');
const k8sAdapter = join(repoRoot, 'kubernetes/mdn-kubernetes');
const spokeLauncher = join(repoRoot, 'deploy/apollo-spoke');

function sha256(bufOrStr) {
  return createHash('sha256').update(bufOrStr).digest('hex');
}

function makeEd25519() {
  const kp = generateKeyPairSync('ed25519');
  return {
    priv: kp.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    pub: kp.publicKey.export({ type: 'spki', format: 'pem' }),
  };
}

function signTestRelease({ solution, solutionVersion, kind, archiveDigest, ociImage = null, migrationMode = 'online', priv }) {
  return signReleaseAttestation(
    {
      solution,
      solutionVersion,
      kind,
      archiveDigest,
      ociImage,
      channel: 'release',
      foundryVersion: null,
      dependencies: {},
      compatibility: null,
      migration: { mode: migrationMode, reversible: true },
      signedAt: '2026-12-06T00:00:00.000Z',
    },
    priv,
    'audit-test-key',
  );
}

async function startMockHub(directive, artifacts = new Map()) {
  const heartbeats = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      if (req.method === 'POST' && req.url === '/spoke/v1/heartbeat') {
        const parsed = JSON.parse(body.toString('utf8'));
        const isFirst = heartbeats.length === 0;
        heartbeats.push(parsed);
        const resp = isFirst
          ? { ok: true, directive }
          : { ok: true, directive: { action: 'noop', reason: 'recorded' } };
        res.writeHead(200, { 'content-type': 'application/json', connection: 'close' });
        res.end(JSON.stringify(resp));
        return;
      }
      if (req.method === 'GET' && req.url?.startsWith('/spoke/v1/artifacts/')) {
        const digest = req.url.slice('/spoke/v1/artifacts/'.length);
        const data = artifacts.get(digest);
        if (data) {
          res.writeHead(200, { 'content-type': 'application/octet-stream', connection: 'close' });
          res.end(data);
          return;
        }
      }
      res.writeHead(404, { 'content-type': 'application/json', connection: 'close' });
      res.end(JSON.stringify({ error: 'not_found' }));
    });
  });
  await new Promise(resolvePromise => server.listen(0, '127.0.0.1', resolvePromise));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    heartbeats,
    close: () => new Promise(resolvePromise => server.close(resolvePromise)),
  };
}

function makeTarGz(srcDir, outTarGz) {
  execFileSync('tar', ['-czf', outTarGz, '-C', srcDir, '.']);
  return sha256(readFileSync(outTarGz));
}

function makeMinimalAgentReleaseDir(dir, {
  version = '1.0.0',
  targetDir = '/var/lib/mdn-agents/packs',
  verifyEndpoint = '/api/workflow-packs/marketplace',
  ociImage = `ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:${'a'.repeat(64)}`,
  k8sReplicas = 1,
} = {}) {
  mkdirSync(join(dir, 'deploy/apollo'), { recursive: true });
  mkdirSync(join(dir, 'deploy/k8s'), { recursive: true });
  writeFileSync(join(dir, 'release-descriptor.json'), JSON.stringify({
    solution: 'mdn-agents',
    solutionVersion: version,
    kind: 'agent',
    ociImage,
    rolloutDescriptor: 'deploy/apollo/rollout-descriptor.yaml',
  }));
  writeFileSync(join(dir, 'deploy/apollo/rollout-descriptor.yaml'), [
    'apiVersion: apollo.mdn.io/v1alpha1',
    'kind: AgentRolloutDescriptor',
    'spec:',
    '  products:',
    '    agent:',
    '      solution: mdn-agents',
    '      defaultRepository: ghcr.io/proerror77/mdn-agents/mdn-agents-api',
    '      vm:',
    '        systemdUnits:',
    '          - mdn-agents-api.service',
    '          - mdn-agents-worker.service',
    '      kubernetes:',
    '        kustomizeOverlay: deploy/k8s',
    '        deployments:',
    '          - name: mdn-agents-api',
    '            container: api',
    '    agentPack:',
    '      solution: mdn-agents-packs',
    '      hotReload:',
    '        extractSubdir: packs',
    `        targetDir: ${JSON.stringify(targetDir)}`,
    `        verifyEndpoint: ${JSON.stringify(verifyEndpoint)}`,
    '',
  ].join('\n'));
  writeFileSync(join(dir, 'deploy/k8s/kustomization.yaml'), [
    'apiVersion: kustomize.config.k8s.io/v1beta1',
    'kind: Kustomization',
    'namespace: agent-os',
    'resources:',
    '  - api.yaml',
    '',
  ].join('\n'));
  writeFileSync(join(dir, 'deploy/k8s/api.yaml'), [
    'apiVersion: apps/v1',
    'kind: Deployment',
    'metadata:',
    '  name: mdn-agents-api',
    'spec:',
    `  replicas: ${k8sReplicas}`,
    '  template:',
    '    spec:',
    '      containers:',
    '        - name: api',
    '          image: ghcr.io/proerror77/mdn-agents/mdn-agents-api:v1',
    '',
  ].join('\n'));
}

function makeMinimalPackDir(dir, { version = '1.0.0', packId = 'demo-pack' } = {}) {
  mkdirSync(join(dir, 'packs', packId), { recursive: true });
  writeFileSync(join(dir, 'packs', packId, 'pack.json'), JSON.stringify({ id: packId, version }));
  writeFileSync(join(dir, 'pack-catalog.json'), JSON.stringify({
    solution: 'mdn-agents-packs',
    solutionVersion: version,
    kind: 'agent-pack',
    packCount: 1,
    packs: [{ id: packId, path: `packs/${packId}` }],
  }));
}

// =============================================================================
// [P0-1] Strict validation of agentPack.hotReload.targetDir & verifyEndpoint
// =============================================================================
test('P0-1: parseReleaseDescriptor, validatePackTargetDir, and validateVerifyEndpoint reject unsafe paths and SSRF endpoints', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p0-1-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const badTargetDirs = [
    '/',
    '/etc',
    '/etc/cron.d',
    '/usr/local/bin',
    '/bin/sh',
    '/var',
    '/var/lib',
    '/root/.ssh',
    '/var/lib/mdn-agents', // root itself, not a subdir
    '/var/lib/mdn-agents/../etc/cron.d',
    '/var/lib/mdn-agents/./packs',
    '/var/lib/mdn-agents//packs',
    '/var/lib/mdn-agents/packs\n/etc',
    'relative/packs',
    join(dir, 'victim-etc-cron'), // arbitrary host /tmp path outside allowed roots
  ];
  for (const badTarget of badTargetDirs) {
    assert.throws(
      () => validatePackTargetDir(badTarget, { env: {} }),
      `Expected validatePackTargetDir to reject ${JSON.stringify(badTarget)}`,
    );
    const relDir = join(dir, `rel-bad-${sha256(badTarget).slice(0, 8)}`);
    makeMinimalAgentReleaseDir(relDir, { targetDir: badTarget });
    assert.throws(
      () => parseReleaseDescriptor(relDir, { env: {} }),
      `Expected parseReleaseDescriptor to reject targetDir=${JSON.stringify(badTarget)}`,
    );
  }

  // Valid default targetDir inside safe packs root passes.
  const okRelDir = join(dir, 'rel-ok');
  makeMinimalAgentReleaseDir(okRelDir, {
    targetDir: '/var/lib/mdn-agents/packs',
    verifyEndpoint: '/api/workflow-packs/marketplace',
  });
  const parsed = parseReleaseDescriptor(okRelDir, { env: {} });
  assert.equal(parsed.agentPack.targetDir, '/var/lib/mdn-agents/packs');
  assert.equal(parsed.agentPack.verifyEndpoint, '/api/workflow-packs/marketplace');

  // Respects explicit MDN_STATE_DIR override for subpaths, but still rejects paths outside it.
  const stateRoot = join(dir, 'custom-state');
  mkdirSync(stateRoot, { recursive: true });
  assert.equal(
    validatePackTargetDir(join(stateRoot, 'packs'), { env: { MDN_STATE_DIR: stateRoot } }),
    join(stateRoot, 'packs'),
  );
  assert.throws(() => validatePackTargetDir(join(dir, 'other/packs'), { env: { MDN_STATE_DIR: stateRoot } }));

  // SSRF verifyEndpoint vectors must be rejected fail-closed.
  const badEndpoints = [
    '@127.0.0.1:9999/ssrf-probe',
    '//127.0.0.1:9999/ssrf',
    'http://127.0.0.1:9999/ssrf',
    'https://attacker.invalid/x',
    '/api/@127.0.0.1:9999/x',
    '/api/packs/../../admin',
    '/api/packs?a=1 HTTP/1.1',
    '/api/packs\r\nX-Injected: 1',
    'api/no-leading-slash',
    '',
  ];
  for (const badEp of badEndpoints) {
    assert.throws(
      () => validateVerifyEndpoint(badEp),
      `Expected validateVerifyEndpoint to reject ${JSON.stringify(badEp)}`,
    );
    assert.throws(
      () => buildSafeVerifyUrl('http://127.0.0.1:8787', badEp),
      `Expected buildSafeVerifyUrl to reject ${JSON.stringify(badEp)}`,
    );
  }
  assert.equal(
    buildSafeVerifyUrl('http://127.0.0.1:8787', '/api/workflow-packs/marketplace'),
    'http://127.0.0.1:8787/api/workflow-packs/marketplace',
  );
});

// =============================================================================
// [P0-2] Recursive symlink rejection across pack/release/overlay installation
// =============================================================================
test('P0-2: recursive symlink rejection blocks leaks via packs/*, schemas/, pack-catalog.json, and K8s overlays', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p0-2-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const secretDir = join(dir, 'host-secrets');
  mkdirSync(secretDir, { recursive: true, mode: 0o700 });
  const secretFile = join(secretDir, 'db-password.txt');
  writeFileSync(secretFile, 'SUPER_SECRET_PASSWORD', { mode: 0o600 });

  const stateDir = join(dir, 'var-lib');
  mkdirSync(stateDir, { recursive: true });
  const packsDir = join(stateDir, 'packs');
  const digest = sha256('p0-2-pack');

  // Case 1: Symlink nested inside packs/<id>/leaked.txt
  const packNestedSym = join(dir, 'pack-nested-sym');
  makeMinimalPackDir(packNestedSym, { packId: 'legit-pack' });
  symlinkSync(secretFile, join(packNestedSym, 'packs/legit-pack/leaked.txt'));
  assert.throws(() => parsePackCatalog(packNestedSym), /Symlink is not allowed/i);
  assert.throws(
    () => installPackVm(packNestedSym, packsDir, digest, { env: { MDN_STATE_DIR: stateDir } }),
    /Symlink is not allowed/i,
  );
  assert.equal(existsSync(packsDir), false);

  // Case 2: schemas/ symlink pointing to host secret dir
  const packSchemasSym = join(dir, 'pack-schemas-sym');
  makeMinimalPackDir(packSchemasSym, { packId: 'legit-pack' });
  symlinkSync(secretDir, join(packSchemasSym, 'schemas'));
  assert.throws(() => parsePackCatalog(packSchemasSym), /Symlink is not allowed/i);
  assert.throws(
    () => installPackVm(packSchemasSym, packsDir, digest, { env: { MDN_STATE_DIR: stateDir } }),
    /Symlink is not allowed/i,
  );

  // Case 3: pack-catalog.json itself is a symlink
  const packCatalogSym = join(dir, 'pack-catalog-sym');
  makeMinimalPackDir(packCatalogSym, { packId: 'legit-pack' });
  rmSync(join(packCatalogSym, 'pack-catalog.json'));
  symlinkSync(secretFile, join(packCatalogSym, 'pack-catalog.json'));
  assert.throws(() => assertNoSymlinksRecursive(packCatalogSym), /Symlink is not allowed/i);
  assert.throws(() => parsePackCatalog(packCatalogSym), /Symlink is not allowed/i);

  // Case 4: K8s overlay containing a symlink
  const badOverlay = join(dir, 'bad-overlay');
  mkdirSync(badOverlay, { recursive: true });
  writeFileSync(join(badOverlay, 'kustomization.yaml'), 'kind: Kustomization\n');
  symlinkSync(secretFile, join(badOverlay, 'secret.yaml'));
  assert.throws(
    () => prepareK8sOverlay(badOverlay, join(dir, 'dst-overlay'), {
      targetNamespace: 'prod-1',
      ociImage: `ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:${'b'.repeat(64)}`,
      deployments: [{ name: 'mdn-agents-api', container: 'api' }],
    }),
    /Symlink is not allowed/i,
  );
});

// =============================================================================
// [P1-1] prepareK8sOverlay structural container image matching
// =============================================================================
test('P1-1: prepareK8sOverlay patches target container regardless of field order and never corrupts sidecar images', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p1-1-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const srcOverlay = join(dir, 'src');
  const dstOverlay = join(dir, 'dst');
  mkdirSync(srcOverlay, { recursive: true });
  writeFileSync(join(srcOverlay, 'kustomization.yaml'), [
    'apiVersion: kustomize.config.k8s.io/v1beta1',
    'kind: Kustomization',
    'namespace: agent-os',
    'resources:',
    '  - api.yaml',
    '  - worker.yaml',
    '',
  ].join('\n'));
  // `api` has ports: [{ name: http }] BEFORE image:, and sidecar has volumeMounts: [{ name: api }] BEFORE image:
  writeFileSync(join(srcOverlay, 'api.yaml'), [
    'apiVersion: apps/v1',
    'kind: Deployment',
    'metadata:',
    '  name: mdn-agents-api',
    'spec:',
    '  template:',
    '    spec:',
    '      containers:',
    '        - name: api',
    '          ports:',
    '            - name: http',
    '              containerPort: 8787',
    '          env:',
    '            - name: LOG_LEVEL',
    '              value: info',
    '          image: ghcr.io/proerror77/mdn-agents/mdn-agents-api:v1',
    '        - name: otel-sidecar',
    '          volumeMounts:',
    '            - name: api',
    '              mountPath: /var/run/api',
    '          image: otel/opentelemetry-collector-contrib:0.123.0',
    '',
  ].join('\n'));
  // `worker` puts `image:` BEFORE `name:`!
  writeFileSync(join(srcOverlay, 'worker.yaml'), [
    'apiVersion: apps/v1',
    'kind: Deployment',
    'metadata:',
    '  name: mdn-agents-worker',
    'spec:',
    '  template:',
    '    spec:',
    '      containers:',
    '        - image: ghcr.io/proerror77/mdn-agents/mdn-agents-api:v1',
    '          ports:',
    '            - name: metrics',
    '              containerPort: 9090',
    '          name: worker',
    '',
  ].join('\n'));

  const pinnedImg = `ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:${'b'.repeat(64)}`;
  prepareK8sOverlay(srcOverlay, dstOverlay, {
    targetNamespace: 'cust-p1-1',
    ociImage: pinnedImg,
    deployments: [
      { name: 'mdn-agents-api', container: 'api' },
      { name: 'mdn-agents-worker', container: 'worker' },
    ],
  });

  const apiOut = readFileSync(join(dstOverlay, 'api.yaml'), 'utf8');
  const workerOut = readFileSync(join(dstOverlay, 'worker.yaml'), 'utf8');
  const kustOut = readFileSync(join(dstOverlay, 'kustomization.yaml'), 'utf8');

  assert.match(apiOut, new RegExp(`image: ${pinnedImg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
  assert.match(apiOut, /image: otel\/opentelemetry-collector-contrib:0\.123\.0/);
  assert.match(workerOut, new RegExp(`- image: ${pinnedImg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
  assert.doesNotMatch(kustOut, /otel\/opentelemetry-collector-contrib/);
});

// =============================================================================
// [P1-2, P1-3, P1-5, P2-2] Module and launcher coverage & Rollback Invariants
// =============================================================================
test('P1-2: Multi-step same-product mutatesMain bridge rollback maintains digest invariant & disjoint product sets through the module and launcher', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p1-2-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const pubKey = makeEd25519();
  const spokeKey = makeEd25519();
  const b1 = Buffer.from('eigos-v1.0.0');
  const b15 = Buffer.from('eigos-v1.5.0');
  const b2 = Buffer.from('eigos-v2.0.0');
  const d1 = sha256(b1);
  const d15 = sha256(b15);
  const d2 = sha256(b2);

  const artifacts = new Map([[d15, b15], [d2, b2]]);
  const directive = {
    action: 'apply_plan',
    reason: 'bridge_upgrade',
    solution: 'eigos',
    solutionVersion: '2.0.0',
    archiveDigest: d2,
    steps: [
      {
        order: 1,
        product: 'eigos',
        kind: 'solution',
        toVersion: '1.5.0',
        archiveDigest: d15,
        artifactPath: `/spoke/v1/artifacts/${d15}`,
        migrationMode: 'online',
        releaseSignature: signTestRelease({ solution: 'eigos', solutionVersion: '1.5.0', kind: 'solution', archiveDigest: d15, priv: pubKey.priv }),
      },
      {
        order: 2,
        product: 'eigos',
        kind: 'solution',
        toVersion: '2.0.0',
        archiveDigest: d2,
        artifactPath: `/spoke/v1/artifacts/${d2}`,
        migrationMode: 'online',
        releaseSignature: signTestRelease({ solution: 'eigos', solutionVersion: '2.0.0', kind: 'solution', archiveDigest: d2, priv: pubKey.priv }),
      },
    ],
  };

  const runtimes = ['node', 'launcher'];
  for (const rt of runtimes) {
    const hub = await startMockHub(directive, artifacts);
    t.after(() => hub.close());

    const subDir = join(dir, rt);
    const cacheDir = join(subDir, 'cache');
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(join(cacheDir, `${d1}.tar.gz`), b1);

    const receiptFile = join(subDir, 'receipt.json');
    writeFileSync(receiptFile, JSON.stringify({
      solution: 'eigos',
      solutionVersion: '1.0.0',
      digest: d1,
      components: { eigos: { version: '1.0.0', archiveDigest: d1, kind: 'solution' } },
      health: { status: 'healthy', lastVerifiedAt: '2026-12-06T00:00:00.000Z' },
    }));

    const logFile = join(subDir, 'adapter.log');
    const adapterPath = join(subDir, 'adapter.sh');
    writeFileSync(adapterPath, `#!/bin/sh
set -eu
OP="$1"; TARGET="$2"; DIGEST="$3"; RB="\${MDN_ROLLBACK:-false}"
printf '%s|%s|%s\\n' "$OP" "$RB" "$DIGEST" >> ${JSON.stringify(logFile)}
if [ "$DIGEST" = ${JSON.stringify(d2)} ]; then echo "step2_fail" >&2; exit 1; fi
if [ "$DIGEST" = ${JSON.stringify(d1)} ] && [ "$RB" = "true" ]; then echo "rb_step1_fail" >&2; exit 1; fi
printf '{"target":"%s","digest":"%s","installation":{"instance":"%s"}}\\n' "$TARGET" "$DIGEST" "$TARGET"
`, { mode: 0o755 });

    let res;
    if (rt === 'node') {
      res = await reconcileOnce({
        hubUrl: hub.url,
        installationId: `cust-p12-${rt}`,
        customer: 'acme',
        target: `cust-p12-${rt}`,
        solution: 'eigos',
        adapter: adapterPath,
        receiptFile,
        archiveCacheDir: cacheDir,
        privateKeyPem: spokeKey.priv,
        publisherPublicKeys: pubKey.pub,
        requirePublisherSignature: true,
        rollbackOnFailure: true,
      });
    } else {
      const cfgPath = join(subDir, 'spoke.json');
      writeFileSync(cfgPath, JSON.stringify({
        hubUrl: hub.url,
        installationId: `cust-p12-${rt}`,
        customer: 'acme',
        target: `cust-p12-${rt}`,
        solution: 'eigos',
        adapter: adapterPath,
        receiptFile,
        archiveCacheDir: cacheDir,
        privateKeyPem: spokeKey.priv,
        publisherPublicKeys: pubKey.pub,
        requirePublisherSignature: true,
        rollbackOnFailure: true,
      }));
      const { stdout } = await execFileAsync(spokeLauncher, ['--config', cfgPath, '--once'], { encoding: 'utf8' });
      res = JSON.parse(stdout);
    }

    assert.equal(res.action, 'partial_rollback', `${rt}: expected partial_rollback`);
    assert.deepEqual(
      readFileSync(logFile, 'utf8').trim().split('\n'),
      [
        `apply|false|${d15}`,
        `apply|false|${d2}`,
        `apply|true|${d15}`,
        `apply|true|${d1}`,
      ],
      `${rt}: must not double-rollback to D1`,
    );
    const revSet = new Set(res.rollback.revertedProducts);
    const unrevSet = new Set(res.rollback.unrevertedProducts);
    for (const p of revSet) {
      assert.equal(unrevSet.has(p), false, `${rt}: revertedProducts and unrevertedProducts must be disjoint`);
    }
    assert.deepEqual(res.rollback.revertedProducts, []);
    assert.deepEqual(res.rollback.unrevertedProducts, ['eigos']);
    assert.equal(res.postReport.actual.solutionVersion, '1.5.0');
    assert.equal(res.postReport.actual.archiveDigest, d15);
    assert.equal(res.postReport.actual.components.eigos.archiveDigest, res.postReport.actual.archiveDigest);
    assert.equal(res.postReport.actual.components.eigos.version, res.postReport.actual.solutionVersion);
  }
});

test('P1-3: OCI-only auto-rollback succeeds without archiveCacheDir through the module and launcher', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p1-3-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const pubKey = makeEd25519();
  const spokeKey = makeEd25519();
  const d1 = sha256('oci-only-v1');
  const d2 = sha256('oci-only-v2');
  const ociV1 = `ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:${d1}`;
  const ociV2 = `ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:${d2}`;

  const directive = {
    action: 'apply',
    reason: 'oci_only_upgrade',
    solution: 'mdn-agents',
    solutionVersion: '2.0.0',
    kind: 'agent',
    archiveDigest: d2,
    artifactPath: null,
    ociImage: ociV2,
    migrationMode: 'online',
    releaseSignature: signTestRelease({
      solution: 'mdn-agents',
      solutionVersion: '2.0.0',
      kind: 'agent',
      archiveDigest: d2,
      ociImage: ociV2,
      migrationMode: 'online',
      priv: pubKey.priv,
    }),
  };

  const runtimes = ['node', 'launcher'];
  for (const rt of runtimes) {
    const hub = await startMockHub(directive, new Map());
    t.after(() => hub.close());

    const subDir = join(dir, rt);
    mkdirSync(subDir, { recursive: true });
    const receiptFile = join(subDir, 'receipt.json');
    writeFileSync(receiptFile, JSON.stringify({
      solution: 'mdn-agents',
      solutionVersion: '1.0.0',
      digest: d1,
      ociImage: ociV1,
      components: {
        'mdn-agents': { version: '1.0.0', archiveDigest: d1, kind: 'agent', ociImage: ociV1 },
      },
      health: { status: 'healthy', lastVerifiedAt: '2026-12-06T00:00:00.000Z' },
    }));

    const logFile = join(subDir, 'adapter.log');
    const activeDigestFile = join(subDir, 'active-digest');
    writeFileSync(activeDigestFile, d1);
    const adapterPath = join(subDir, 'adapter.sh');
    writeFileSync(adapterPath, `#!/bin/sh
set -eu
OP="$1"; TARGET="$2"; DIGEST="$3"; ARCHIVE="\${4:-}"; OCI="\${MDN_OCI_IMAGE:-}"; RB="\${MDN_ROLLBACK:-false}"
printf '%s' "$DIGEST" > ${JSON.stringify(activeDigestFile)}
printf '%s|%s|%s|%s|%s\\n' "$OP" "$RB" "$DIGEST" "$ARCHIVE" "$OCI" >> ${JSON.stringify(logFile)}
printf '{"target":"%s","digest":"%s","installation":{"instance":"%s","ociImage":"%s"}}\\n' "$TARGET" "$DIGEST" "$TARGET" "$OCI"
`, { mode: 0o755 });

    const probeScript = join(subDir, 'probe.sh');
    writeFileSync(probeScript, `#!/bin/sh
CUR="$(cat ${JSON.stringify(activeDigestFile)})"
if [ "$CUR" = ${JSON.stringify(d1)} ]; then exit 0; fi
echo "post_probe_unhealthy" >&2; exit 1
`, { mode: 0o755 });
    const healthProbes = { commands: [{ name: 'live', command: probeScript, timeoutMs: 2000 }] };

    let res;
    if (rt === 'node') {
      res = await reconcileOnce({
        hubUrl: hub.url,
        installationId: `cust-p13-${rt}`,
        customer: 'acme',
        target: `cust-p13-${rt}`,
        solution: 'mdn-agents',
        adapter: adapterPath,
        receiptFile,
        archiveCacheDir: null,
        privateKeyPem: spokeKey.priv,
        publisherPublicKeys: pubKey.pub,
        requirePublisherSignature: true,
        rollbackOnFailure: true,
        healthProbes,
      });
    } else {
      const cfgPath = join(subDir, 'spoke.json');
      writeFileSync(cfgPath, JSON.stringify({
        hubUrl: hub.url,
        installationId: `cust-p13-${rt}`,
        customer: 'acme',
        target: `cust-p13-${rt}`,
        solution: 'mdn-agents',
        adapter: adapterPath,
        receiptFile,
        archiveCacheDir: null,
        privateKeyPem: spokeKey.priv,
        publisherPublicKeys: pubKey.pub,
        requirePublisherSignature: true,
        rollbackOnFailure: true,
        healthProbes,
      }));
      const { stdout } = await execFileAsync(spokeLauncher, ['--config', cfgPath, '--once'], { encoding: 'utf8' });
      res = JSON.parse(stdout);
    }

    assert.equal(res.action, 'rolled_back', `${rt}: OCI-only rollback must succeed`);
    assert.equal(res.rollback.status, 'full');
    assert.equal(res.postReport.actual.archiveDigest, d1);
    assert.equal(res.postReport.actual.solutionVersion, '1.0.0');
    assert.deepEqual(
      readFileSync(logFile, 'utf8').trim().split('\n'),
      [
        `apply|false|${d2}||${ociV2}`,
        `apply|true|${d1}||${ociV1}`,
      ],
    );
  }
});

test('P1-5: Module and launcher agree on rollback keepalive stop, empty apply_plan.steps rejection, mid-plan SIGKILL receipt truth, and adapter timeout', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p1-5-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const pubKey = makeEd25519();
  const spokeKey = makeEd25519();
  const runtimes = ['node', 'launcher'];

  // (A) Empty apply_plan.steps rejected identically in the module and launcher.
  {
    const emptyPlanDir = {
      action: 'apply_plan',
      reason: 'empty_plan_test',
      solution: 'eigos',
      solutionVersion: '2.0.0',
      archiveDigest: sha256('empty'),
      steps: [],
    };
    const dummyAdapter = join(dir, 'dummy.sh');
    writeFileSync(dummyAdapter, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    for (const rt of runtimes) {
      const hub = await startMockHub(emptyPlanDir, new Map());
      t.after(() => hub.close());
      if (rt === 'node') {
        await assert.rejects(
          () => reconcileOnce({
            hubUrl: hub.url,
            installationId: `empty-${rt}`,
            customer: 'acme',
            solution: 'eigos',
            adapter: dummyAdapter,
            privateKeyPem: spokeKey.priv,
          }),
          /empty steps array/i,
        );
      } else {
        const cfgPath = join(dir, 'empty-cli.json');
        writeFileSync(cfgPath, JSON.stringify({
          hubUrl: hub.url,
          installationId: `empty-${rt}`,
          customer: 'acme',
          solution: 'eigos',
          adapter: dummyAdapter,
          privateKeyPem: spokeKey.priv,
        }));
        await assert.rejects(
          () => execFileAsync(spokeLauncher, ['--config', cfgPath, '--once'], { encoding: 'utf8' }),
          /empty steps array/i,
        );
      }
    }
  }

  // (B) Keepalive stops immediately on failure: ZERO healthy keepalive heartbeats during slow rollback through the module and launcher!
  {
    const b1 = Buffer.from('ka-rb-v1');
    const b2 = Buffer.from('ka-rb-v2');
    const d1 = sha256(b1);
    const d2 = sha256(b2);
    const artifacts = new Map([[d2, b2]]);
    const directive = {
      action: 'apply',
      reason: 'ka_rollback_parity',
      solution: 'eigos',
      solutionVersion: '2.0.0',
      kind: 'solution',
      archiveDigest: d2,
      artifactPath: `/spoke/v1/artifacts/${d2}`,
      migrationMode: 'online',
      releaseSignature: signTestRelease({ solution: 'eigos', solutionVersion: '2.0.0', kind: 'solution', archiveDigest: d2, priv: pubKey.priv }),
    };

    for (const rt of runtimes) {
      const hub = await startMockHub(directive, artifacts);
      t.after(() => hub.close());
      const subDir = join(dir, `ka-${rt}`);
      const cacheDir = join(subDir, 'cache');
      mkdirSync(cacheDir, { recursive: true });
      writeFileSync(join(cacheDir, `${d1}.tar.gz`), b1);
      const receiptFile = join(subDir, 'receipt.json');
      writeFileSync(receiptFile, JSON.stringify({
        solution: 'eigos',
        solutionVersion: '1.0.0',
        digest: d1,
        health: { status: 'healthy', lastVerifiedAt: '2026-12-06T00:00:00.000Z' },
      }));
      const adapterPath = join(subDir, 'slow-rb-adapter.sh');
      writeFileSync(adapterPath, `#!/bin/sh
set -eu
if [ "\${MDN_ROLLBACK:-false}" = "true" ]; then
  sleep 0.35
  printf '{"target":"%s","digest":"%s","installation":{"instance":"%s"}}\\n' "$2" "$3" "$2"
  exit 0
fi
echo "fast_apply_failure" >&2
exit 1
`, { mode: 0o755 });

      if (rt === 'node') {
        await reconcileOnce({
          hubUrl: hub.url,
          installationId: `ka-${rt}`,
          customer: 'acme',
          target: `ka-${rt}`,
          solution: 'eigos',
          adapter: adapterPath,
          receiptFile,
          archiveCacheDir: cacheDir,
          privateKeyPem: spokeKey.priv,
          publisherPublicKeys: pubKey.pub,
          requirePublisherSignature: true,
          rollbackOnFailure: true,
          heartbeatKeepaliveMs: 60,
        });
      } else {
        const cfgPath = join(subDir, 'spoke.json');
        writeFileSync(cfgPath, JSON.stringify({
          hubUrl: hub.url,
          installationId: `ka-${rt}`,
          customer: 'acme',
          target: `ka-${rt}`,
          solution: 'eigos',
          adapter: adapterPath,
          receiptFile,
          archiveCacheDir: cacheDir,
          privateKeyPem: spokeKey.priv,
          publisherPublicKeys: pubKey.pub,
          requirePublisherSignature: true,
          rollbackOnFailure: true,
          heartbeatKeepaliveMs: 60,
        }));
        await execFileAsync(spokeLauncher, ['--config', cfgPath, '--once'], { encoding: 'utf8' });
      }

      const healthyKeepalives = hub.heartbeats.filter(
        hb => hb.health?.checks?._rolloutInProgress && hb.health?.status === 'healthy',
      );
      assert.equal(
        healthyKeepalives.length,
        0,
        `${rt}: must send ZERO healthy keepalives during rollback, got ${healthyKeepalives.length}`,
      );
      assert.equal(hub.heartbeats[hub.heartbeats.length - 1].health.status, 'degraded');
    }
  }

  // (C) Mid-plan SIGKILL crash: receiptFile atomically reflects Step 1 truth with 0600 permissions through the module and launcher!
  {
    const bEng2 = Buffer.from('sigkill-foundry-2.0');
    const bApp2 = Buffer.from('sigkill-eigos-2.0');
    const dEng1 = sha256('sigkill-foundry-1.0');
    const dApp1 = sha256('sigkill-eigos-1.0');
    const dEng2 = sha256(bEng2);
    const dApp2 = sha256(bApp2);
    const artifacts = new Map([[dEng2, bEng2], [dApp2, bApp2]]);
    const directive = {
      action: 'apply_plan',
      reason: 'sigkill_mid_plan',
      solution: 'eigos',
      solutionVersion: '2.0.0',
      archiveDigest: dApp2,
      steps: [
        {
          order: 1,
          product: 'mdn-foundry',
          kind: 'engine',
          toVersion: '2.0.0',
          archiveDigest: dEng2,
          artifactPath: `/spoke/v1/artifacts/${dEng2}`,
          migrationMode: 'maintenance',
          releaseSignature: signTestRelease({ solution: 'mdn-foundry', solutionVersion: '2.0.0', kind: 'engine', archiveDigest: dEng2, migrationMode: 'maintenance', priv: pubKey.priv }),
        },
        {
          order: 2,
          product: 'eigos',
          kind: 'solution',
          toVersion: '2.0.0',
          archiveDigest: dApp2,
          artifactPath: `/spoke/v1/artifacts/${dApp2}`,
          migrationMode: 'online',
          releaseSignature: signTestRelease({ solution: 'eigos', solutionVersion: '2.0.0', kind: 'solution', archiveDigest: dApp2, migrationMode: 'online', priv: pubKey.priv }),
        },
      ],
    };

    for (const rt of runtimes) {
      const hub = await startMockHub(directive, artifacts);
      t.after(() => hub.close());
      const subDir = join(dir, `sigkill-${rt}`);
      mkdirSync(subDir, { recursive: true });
      const receiptFile = join(subDir, 'receipt.json');
      const step2Marker = join(subDir, 'in-step2');
      writeFileSync(receiptFile, JSON.stringify({
        solution: 'eigos',
        solutionVersion: '1.0.0',
        digest: dApp1,
        foundryVersion: '1.0.0',
        components: {
          'mdn-foundry': { version: '1.0.0', archiveDigest: dEng1, kind: 'engine' },
          eigos: { version: '1.0.0', archiveDigest: dApp1, kind: 'solution' },
        },
        health: { status: 'healthy', lastVerifiedAt: '2026-12-06T00:00:00.000Z' },
      }));

      const adapterPath = join(subDir, 'sigkill-adapter.sh');
      writeFileSync(adapterPath, `#!/bin/sh
set -eu
if [ "$3" = ${JSON.stringify(dApp2)} ]; then
  touch ${JSON.stringify(step2Marker)}
  sleep 20
fi
printf '{"target":"%s","digest":"%s","installation":{"instance":"%s","foundry":{"version":"2.0.0"}}}\\n' "$2" "$3" "$2"
`, { mode: 0o755 });

      const cfgPath = join(subDir, 'spoke.json');
      writeFileSync(cfgPath, JSON.stringify({
        hubUrl: hub.url,
        installationId: `sigkill-${rt}`,
        customer: 'acme',
        target: `sigkill-${rt}`,
        solution: 'eigos',
        adapter: adapterPath,
        receiptFile,
        privateKeyPem: spokeKey.priv,
        publisherPublicKeys: pubKey.pub,
        requirePublisherSignature: true,
        rollbackOnFailure: true,
      }));

      const child = rt === 'node'
        ? spawn(process.execPath, [join(repoRoot, 'spoke.mjs'), `--config=${cfgPath}`, '--once'], { stdio: 'ignore' })
        : spawn(spokeLauncher, ['--config', cfgPath, '--once'], { stdio: 'ignore' });

      const deadline = Date.now() + 10_000;
      while (!existsSync(step2Marker) && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 25));
      }
      assert.equal(existsSync(step2Marker), true, `${rt}: expected child to reach Step 2`);
      child.kill('SIGKILL');
      await new Promise(resolvePromise => child.on('close', resolvePromise));

      const mode = statSync(receiptFile).mode & 0o777;
      assert.equal(mode, 0o600, `${rt}: checkpointed receiptFile must have mode 0600`);
      const crashedReceipt = JSON.parse(readFileSync(receiptFile, 'utf8'));
      assert.equal(crashedReceipt.foundryVersion, '2.0.0', `${rt}: receipt must reflect Step 1 mdn-foundry upgrade`);
      assert.equal(crashedReceipt.components['mdn-foundry'].version, '2.0.0');
      assert.equal(crashedReceipt.components['mdn-foundry'].archiveDigest, dEng2);
      assert.equal(crashedReceipt.health.status, 'unknown', `${rt}: the interrupted step has no result`);
      assert.equal(crashedReceipt.blockedReason, null);
      const reloaded = readLocalState({ receiptFile, solution: 'eigos' });
      assert.equal(reloaded.foundryVersion, '2.0.0');
      assert.equal(reloaded.healthStatus, 'unknown');
      assert.equal(reloaded.blockedReason, null);
    }
  }

  // (D) Adapter timeout kills hung adapter through the module and launcher.
  {
    const bHang = Buffer.from('hung-release');
    const dHang = sha256(bHang);
    const artifacts = new Map([[dHang, bHang]]);
    const directive = {
      action: 'apply',
      reason: 'timeout_check',
      solution: 'eigos',
      solutionVersion: '2.0.0',
      kind: 'solution',
      archiveDigest: dHang,
      artifactPath: `/spoke/v1/artifacts/${dHang}`,
      migrationMode: 'online',
      releaseSignature: signTestRelease({ solution: 'eigos', solutionVersion: '2.0.0', kind: 'solution', archiveDigest: dHang, priv: pubKey.priv }),
    };
    const hangAdapter = join(dir, 'hang-adapter.sh');
    // Give a cold shell time to spawn its child before the timeout.
    const adapterTimeoutMs = 4000;
    const childSleepSeconds = 6;
    const survived = join(dir, 'orphaned-adapter-child');
    writeFileSync(hangAdapter, `#!/bin/sh
set -eu
( : > ${JSON.stringify(dir)}/"$2.started"; sleep ${childSleepSeconds}; : > ${JSON.stringify(survived)} ) &
wait
`, { mode: 0o755 });

    for (const rt of runtimes) {
      const hub = await startMockHub(directive, artifacts);
      t.after(() => hub.close());
      if (rt === 'node') {
        await assert.rejects(
          () => reconcileOnce({
            hubUrl: hub.url,
            installationId: `to-${rt}`,
            customer: 'acme',
            target: `to-${rt}`,
            solution: 'eigos',
            adapter: hangAdapter,
            privateKeyPem: spokeKey.priv,
            publisherPublicKeys: pubKey.pub,
            requirePublisherSignature: true,
            adapterTimeoutMs,
          }),
          /timed out/i,
        );
      } else {
        const cfgPath = join(dir, 'to-cli.json');
        writeFileSync(cfgPath, JSON.stringify({
          hubUrl: hub.url,
          installationId: `to-${rt}`,
          customer: 'acme',
          target: `to-${rt}`,
          solution: 'eigos',
          adapter: hangAdapter,
          privateKeyPem: spokeKey.priv,
          publisherPublicKeys: pubKey.pub,
          requirePublisherSignature: true,
          adapterTimeoutMs,
        }));
        await assert.rejects(
          () => execFileAsync(spokeLauncher, ['--config', cfgPath, '--once'], { encoding: 'utf8' }),
          /timed out/i,
        );
      }
      assert.equal(hub.heartbeats[hub.heartbeats.length - 1].health.status, 'unhealthy');
      assert.ok(existsSync(join(dir, `to-${rt}.started`)), 'adapter child started');
    }
    await new Promise(resolve => setTimeout(resolve, childSleepSeconds * 1000 + 100));
    assert.equal(existsSync(survived), false, 'adapter timeout must also stop its child');
  }
});

// =============================================================================
// [P2-2] Pin ALL active component digests in pruneArchiveCache (module and launcher)
// =============================================================================
test('P2-2: pruneArchiveCache pins active non-main component archives (mdn-foundry) through the module and launcher', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p2-2-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const pubKey = makeEd25519();
  const spokeKey = makeEd25519();
  const dFoundry = sha256('active-foundry-base');
  const dSol1 = sha256('sol-v1');
  const bSol2 = Buffer.from('sol-v2');
  const dSol2 = sha256(bSol2);
  const artifacts = new Map([[dSol2, bSol2]]);
  const directive = {
    action: 'apply',
    reason: 'pin_active_components',
    solution: 'eigos',
    solutionVersion: '2.0.0',
    kind: 'solution',
    archiveDigest: dSol2,
    artifactPath: `/spoke/v1/artifacts/${dSol2}`,
    migrationMode: 'online',
    releaseSignature: signTestRelease({ solution: 'eigos', solutionVersion: '2.0.0', kind: 'solution', archiveDigest: dSol2, priv: pubKey.priv }),
  };

  const okAdapter = join(dir, 'ok-adapter.sh');
  writeFileSync(okAdapter, '#!/bin/sh\nprintf \'{"target":"%s","digest":"%s","installation":{"instance":"%s"}}\\n\' "$2" "$3" "$2"\n', { mode: 0o755 });

  const runtimes = ['node', 'launcher'];
  for (const rt of runtimes) {
    const hub = await startMockHub(directive, artifacts);
    t.after(() => hub.close());
    const subDir = join(dir, rt);
    const cacheDir = join(subDir, 'cache');
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(join(cacheDir, `${dFoundry}.tar.gz`), 'foundry');
    writeFileSync(join(cacheDir, `${dSol1}.tar.gz`), 'sol1');
    for (let i = 0; i < 6; i++) {
      writeFileSync(join(cacheDir, `${sha256(`extra-stale-${rt}-${i}`)}.tar.gz`), 'stale');
    }

    const receiptFile = join(subDir, 'receipt.json');
    writeFileSync(receiptFile, JSON.stringify({
      solution: 'eigos',
      solutionVersion: '1.0.0',
      digest: dSol1,
      foundryVersion: '1.0.0',
      components: {
        'mdn-foundry': { version: '1.0.0', archiveDigest: dFoundry, kind: 'engine' },
        eigos: { version: '1.0.0', archiveDigest: dSol1, kind: 'solution' },
      },
      health: { status: 'healthy', lastVerifiedAt: '2026-12-06T00:00:00.000Z' },
    }));

    if (rt === 'node') {
      const res = await reconcileOnce({
        hubUrl: hub.url,
        installationId: `pin-${rt}`,
        customer: 'acme',
        target: `pin-${rt}`,
        solution: 'eigos',
        adapter: okAdapter,
        receiptFile,
        archiveCacheDir: cacheDir,
        maxCachedArchives: 3,
        privateKeyPem: spokeKey.priv,
        publisherPublicKeys: pubKey.pub,
        requirePublisherSignature: true,
      });
      assert.equal(res.action, 'applied');
    } else {
      const cfgPath = join(subDir, 'spoke.json');
      writeFileSync(cfgPath, JSON.stringify({
        hubUrl: hub.url,
        installationId: `pin-${rt}`,
        customer: 'acme',
        target: `pin-${rt}`,
        solution: 'eigos',
        adapter: okAdapter,
        receiptFile,
        archiveCacheDir: cacheDir,
        maxCachedArchives: 3,
        privateKeyPem: spokeKey.priv,
        publisherPublicKeys: pubKey.pub,
        requirePublisherSignature: true,
      }));
      const { stdout } = await execFileAsync(spokeLauncher, ['--config', cfgPath, '--once'], { encoding: 'utf8' });
      assert.equal(JSON.parse(stdout).action, 'applied');
    }

    assert.equal(existsSync(join(cacheDir, `${dFoundry}.tar.gz`)), true, `${rt}: active mdn-foundry archive must not be evicted`);
    assert.equal(existsSync(join(cacheDir, `${dSol1}.tar.gz`)), true);
    assert.equal(existsSync(join(cacheDir, `${dSol2}.tar.gz`)), true);
  }
});

// =============================================================================
// [P1-6 & P2-1 VM] mdn-rollout partial apply split-brain & env override validation
// =============================================================================
test('P1-6 & P2-1 (VM): mdn-rollout reverts $base/current on post-switch health-check failure and rejects invalid MDN_AGENTS_SYSTEMD_UNITS', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-vm-p16-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const target = 'vm-p16-target';
  const etcDir = join(dir, 'etc');
  const baseDir = join(dir, 'opt');
  const stateDir = join(dir, 'var-lib');
  const shimBin = join(dir, 'bin');
  const svcStateDir = join(dir, 'svc');
  mkdirSync(etcDir, { recursive: true });
  mkdirSync(baseDir, { recursive: true });
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(shimBin, { recursive: true });
  mkdirSync(svcStateDir, { recursive: true });
  writeFileSync(join(etcDir, 'deployment-target'), `${target}\n`);

  const healthFlag = join(dir, 'fail-health');
  writeFileSync(join(etcDir, 'health-check'), `#!/usr/bin/env bash
if [[ -f ${JSON.stringify(healthFlag)} ]]; then echo "health_failed" >&2; exit 1; fi
exit 0
`, { mode: 0o755 });
  writeFileSync(join(etcDir, 'before-upgrade'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  writeFileSync(join(etcDir, 'backup'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });

  writeFileSync(join(shimBin, 'flock'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  writeFileSync(join(shimBin, 'sha256sum'), `#!/usr/bin/env node
const fs = require('node:fs'); const crypto = require('node:crypto');
const [expected, file] = fs.readFileSync(0, 'utf8').trim().split(/\\s+/);
process.exit(crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex') === expected ? 0 : 1);
`, { mode: 0o755 });
  writeFileSync(join(shimBin, 'mv'), `#!/usr/bin/env node
const fs = require('node:fs');
const [src, dst] = process.argv.slice(2).filter(a => !a.startsWith('-'));
try { fs.rmSync(dst, { recursive: true, force: true }); } catch {}
fs.renameSync(src, dst);
`, { mode: 0o755 });
  writeFileSync(join(shimBin, 'readlink'), `#!/usr/bin/env node
const fs = require('node:fs');
const target = process.argv[process.argv.length - 1];
if (target.startsWith('/proc/') && target.endsWith('/cwd')) {
  const pid = target.split('/')[2];
  console.log(fs.readFileSync(${JSON.stringify(svcStateDir)} + '/cwd-' + pid, 'utf8').trim());
  process.exit(0);
}
console.log(fs.realpathSync(target));
`, { mode: 0o755 });
  const failRestartFlag = join(dir, 'fail-restart');
  writeFileSync(join(shimBin, 'systemctl'), `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2).filter(a => a !== '--quiet');
const cmd = args[0];
const stateDir = ${JSON.stringify(svcStateDir)};
const baseCurrent = ${JSON.stringify(join(baseDir, 'current'))};
const pidFile = stateDir + '/pid';
function nextPid() { const n = (fs.existsSync(pidFile) ? Number(fs.readFileSync(pidFile, 'utf8')) : 5000) + 1; fs.writeFileSync(pidFile, String(n)); return String(n); }
if (cmd === 'start' || cmd === 'restart') {
  if (cmd === 'restart' && fs.existsSync(${JSON.stringify(failRestartFlag)})) process.exit(1);
  const resolved = fs.existsSync(baseCurrent) ? fs.realpathSync(baseCurrent) : '';
  for (const unit of args.slice(1)) {
    const pid = nextPid();
    fs.writeFileSync(stateDir + '/active-' + unit, pid);
    fs.writeFileSync(stateDir + '/cwd-' + pid, resolved);
  }
  process.exit(0);
}
if (cmd === 'stop') { for (const u of args.slice(1)) { try { fs.rmSync(stateDir + '/active-' + u); } catch {} } process.exit(0); }
if (cmd === 'is-active') { process.exit(fs.existsSync(stateDir + '/active-' + args[1]) ? 0 : 1); }
if (cmd === 'show') {
  const u = args[args.length - 1];
  if (!fs.existsSync(stateDir + '/active-' + u)) process.exit(1);
  console.log(fs.readFileSync(stateDir + '/active-' + u, 'utf8').trim());
  process.exit(0);
}
`, { mode: 0o755 });

  const env = {
    ...process.env,
    PATH: `${shimBin}:${process.env.PATH}`,
    MDN_ETC_DIR: etcDir,
    MDN_BASE_DIR: baseDir,
    MDN_STATE_DIR: stateDir,
    MDN_NODE_BIN: process.execPath,
    MDN_PRODUCT_KIND: 'agent',
    MDN_MIGRATION_MODE: 'online',
  };

  const relV1Dir = join(dir, 'rel-v1');
  const relV2Dir = join(dir, 'rel-v2');
  makeMinimalAgentReleaseDir(relV1Dir, { version: '1.0.0' });
  makeMinimalAgentReleaseDir(relV2Dir, { version: '2.0.0' });
  const tarV1 = join(dir, 'v1.tar.gz');
  const tarV2 = join(dir, 'v2.tar.gz');
  const dV1 = makeTarGz(relV1Dir, tarV1);
  const dV2 = makeTarGz(relV2Dir, tarV2);

  // Install v1 cleanly.
  execFileSync('bash', [rolloutAdapter, 'apply', target, dV1, tarV1], { env, encoding: 'utf8' });
  assert.equal(realpathSync(join(baseDir, 'current')), join(baseDir, 'releases', dV1));

  // Fail health-check on v2 apply -> mdn-rollout MUST revert $base/current and units back to v1!
  writeFileSync(healthFlag, '1');
  assert.throws(() => execFileSync('bash', [rolloutAdapter, 'apply', target, dV2, tarV2], { env, stdio: 'pipe' }));
  assert.equal(
    realpathSync(join(baseDir, 'current')),
    join(baseDir, 'releases', dV1),
    '$base/current must be reverted to v1 on post-switch health-check failure',
  );
  const instAfterRevert = JSON.parse(readFileSync(join(stateDir, 'installation.json'), 'utf8'));
  assert.equal(instAfterRevert.solutionVersion, '1.0.0');
  assert.equal(instAfterRevert.digest, dV1);

  // If revert restart ALSO fails, installation.json must truthfully record unhealthy state matching live $base/current.
  rmSync(healthFlag);
  writeFileSync(failRestartFlag, '1');
  assert.throws(() => execFileSync('bash', [rolloutAdapter, 'apply', target, dV2, tarV2], { env, stdio: 'pipe' }));
  const liveAfterDoubleFail = realpathSync(join(baseDir, 'current'));
  const instAfterDoubleFail = JSON.parse(readFileSync(join(stateDir, 'installation.json'), 'utf8'));
  assert.equal(instAfterDoubleFail.installDir, liveAfterDoubleFail);
  assert.equal(instAfterDoubleFail.health.status, 'unhealthy');
  rmSync(failRestartFlag);

  // P2-1 (VM): Invalid MDN_AGENTS_SYSTEMD_UNITS override rejected fail-closed!
  assert.throws(
    () => execFileSync('bash', [rolloutAdapter, 'apply', target, dV1, tarV1], {
      env: { ...env, MDN_AGENTS_SYSTEMD_UNITS: 'mdn-agents-api.service;rm -rf /' },
      stdio: 'pipe',
    }),
  );
});

// =============================================================================
// [P1-4, P1-6, P2-1 K8s] mdn-kubernetes fail-closed verify, maintenance mode, & JSONPath injection
// =============================================================================
test('P1-4, P1-6, P2-1 (K8s): mdn-kubernetes fails closed on exec pack verify, drains pods & preserves/recovers replicas in maintenance mode, and rejects JSONPath injection', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-k8s-audit-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const target = 'k8s-audit-target';
  const siteRoot = join(dir, 'etc-k8s');
  const siteDir = join(siteRoot, target);
  const shimBin = join(dir, 'bin');
  const podFsRoot = join(dir, 'pod-fs');
  const stateFile = join(dir, 'cluster.json');
  const eventsLog = join(dir, 'events.log');
  mkdirSync(siteDir, { recursive: true });
  mkdirSync(shimBin, { recursive: true });
  mkdirSync(podFsRoot, { recursive: true });

  writeFileSync(join(siteDir, 'before-upgrade'), `#!/usr/bin/env bash\necho "hook:before-upgrade" >> ${JSON.stringify(eventsLog)}\nexit 0\n`, { mode: 0o755 });
  writeFileSync(join(siteDir, 'backup'), `#!/usr/bin/env bash\necho "hook:backup" >> ${JSON.stringify(eventsLog)}\nexit 0\n`, { mode: 0o755 });
  writeFileSync(join(siteDir, 'health-check'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });

  writeFileSync(join(shimBin, 'flock'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  writeFileSync(join(shimBin, 'sha256sum'), `#!/usr/bin/env node
const fs = require('node:fs'); const crypto = require('node:crypto');
const [expected, file] = fs.readFileSync(0, 'utf8').trim().split(/\\s+/);
process.exit(crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex') === expected ? 0 : 1);
`, { mode: 0o755 });

  const failApplyFlag = join(dir, 'fail-apply-k');
  const failExecCatFlag = join(dir, 'fail-exec-cat');

  writeFileSync(stateFile, JSON.stringify({
    deployments: {
      'mdn-agents-api': {
        replicas: 3,
        containers: { api: `ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:${'1'.repeat(64)}` },
        volumes: [],
        pods: ['pod/mdn-agents-api-abc1'],
      },
    },
    configMaps: {},
  }, null, 2));

  writeFileSync(join(shimBin, 'kubectl'), `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const rawArgs = process.argv.slice(2);
const args = [];
for (let i = 0; i < rawArgs.length; i++) {
  if (rawArgs[i] === '--context' || rawArgs[i] === '--namespace' || rawArgs[i] === '-n') { i++; continue; }
  args.push(rawArgs[i]);
}
const stateFile = ${JSON.stringify(stateFile)};
const eventsLog = ${JSON.stringify(eventsLog)};
const podFsRoot = ${JSON.stringify(podFsRoot)};
const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
const save = () => fs.writeFileSync(stateFile, JSON.stringify(state, null, 2));
const cmd = args[0];

if (cmd === 'get' && args[1] === 'namespace') { process.stdout.write(${JSON.stringify(target)}); process.exit(0); }
if (cmd === 'get' && args[1] === 'pods') {
  const lIdx = args.indexOf('-l');
  const sel = lIdx >= 0 ? args[lIdx + 1] : '';
  const depName = sel.replace(/^app=/, '');
  const pods = state.deployments[depName]?.pods || [];
  const outIdx = args.indexOf('-o');
  const fmt = outIdx >= 0 ? args[outIdx + 1] : '';
  if (fmt === 'json') {
    const dep = state.deployments[depName];
    const containerNames = dep ? Object.keys(dep.containers || {}) : ['api'];
    const items = pods.map(p => {
      const name = p.replace(/^pod\\//, '');
      return {
        metadata: { name },
        status: {
          phase: 'Running',
          conditions: [{ type: 'Ready', status: 'True' }],
          containerStatuses: containerNames.map(c => ({ name: c, ready: true })),
        },
      };
    });
    console.log(JSON.stringify({ apiVersion: 'v1', kind: 'List', items }));
  } else if (pods.length > 0) {
    process.stdout.write(pods.join('\\n') + '\\n');
  }
  process.exit(0);
}
if (cmd === 'wait') {
  fs.appendFileSync(eventsLog, 'kubectl:' + args.join(' ') + '\\n');
  const lIdx = args.indexOf('-l');
  const depName = (lIdx >= 0 ? args[lIdx + 1] : '').replace(/^app=/, '');
  if (state.deployments[depName]) { state.deployments[depName].pods = []; save(); }
  process.exit(0);
}
if (cmd === 'get' && (args[1] === 'deployment' || (args[1] && args[1].startsWith('deployment/')))) {
  const depName = args[1].startsWith('deployment/') ? args[1].slice(11) : args[2];
  const dep = state.deployments[depName];
  if (!dep) process.exit(1);
  const outIdx = args.indexOf('-o');
  const fmt = outIdx >= 0 ? args[outIdx + 1] : '';
  if (fmt === 'json') {
    console.log(JSON.stringify({
      apiVersion: 'apps/v1',
      kind: 'Deployment',
      metadata: { name: depName },
      spec: {
        replicas: dep.replicas,
        selector: { matchLabels: { app: depName } },
        template: {
          spec: {
            containers: Object.entries(dep.containers || {}).map(([name, image]) => ({ name, image })),
            volumes: (dep.volumes || []).map(v => ({ name: v, configMap: { name: v } })),
          },
        },
      },
    }));
  } else if (fmt.includes('.spec.replicas')) process.stdout.write(String(dep.replicas));
  else if (fmt.includes('.volumes')) process.stdout.write((dep.volumes || []).join(' '));
  else if (fmt.includes('.image')) {
    const m = fmt.match(/@\\.name=='([^']+)'/);
    process.stdout.write(m ? (dep.containers[m[1]] || '') : '');
  } else console.log('deployment.apps/' + depName);
  process.exit(0);
}
if (cmd === 'get' && args[1] === 'configmap') {
  const cm = state.configMaps[args[2]];
  if (!cm) process.exit(1);
  console.log(JSON.stringify(cm));
  process.exit(0);
}
if (cmd === 'scale') {
  const depName = args[1].replace(/^deployment\\//, '');
  const rep = Number(args.find(a => a.startsWith('--replicas=')).split('=')[1]);
  fs.appendFileSync(eventsLog, 'scale:' + depName + '=' + rep + '\\n');
  state.deployments[depName].replicas = rep;
  if (rep > 0) {
    state.deployments[depName].pods = Array.from({ length: rep }, (_, i) => 'pod/' + depName + '-' + i);
  }
  save();
  process.exit(0);
}
if (cmd === 'rollout' && args[1] === 'status') { process.exit(0); }
if (cmd === 'apply' && args[1] === '-k') {
  fs.appendFileSync(eventsLog, 'apply-k\\n');
  if (fs.existsSync(${JSON.stringify(failApplyFlag)})) { process.stderr.write('simulated_apply_k_failure\\n'); process.exit(1); }
  const overlayDir = args[2];
  const apiText = fs.readFileSync(path.join(overlayDir, 'api.yaml'), 'utf8');
  const repM = apiText.match(/replicas:\\s*(\\d+)/);
  const imgM = apiText.match(/image:\\s*(\\S+)/);
  state.deployments['mdn-agents-api'].replicas = repM ? Number(repM[1]) : 1;
  if (imgM) state.deployments['mdn-agents-api'].containers.api = imgM[1];
  save();
  process.exit(0);
}
if (cmd === 'apply' && args[1] === '-f') {
  const cm = JSON.parse(fs.readFileSync(args[2], 'utf8'));
  state.configMaps[cm.metadata.name] = cm;
  save();
  process.exit(0);
}
if (cmd === 'set' && args[1] === 'image') {
  const depName = args[2].replace(/^deployment\\//, '');
  const eq = args[3].indexOf('=');
  state.deployments[depName].containers[args[3].slice(0, eq)] = args[3].slice(eq + 1);
  save();
  process.exit(0);
}
if (cmd === 'exec') {
  const dash = args.indexOf('--');
  const execCmd = args.slice(dash + 1);
  if (execCmd[0] === 'cat') {
    if (fs.existsSync(${JSON.stringify(failExecCatFlag)})) { process.stderr.write('ENOENT\\n'); process.exit(1); }
    const mapped = path.join(podFsRoot, execCmd[1].replace(/^\\//, ''));
    if (!fs.existsSync(mapped)) { process.stderr.write('ENOENT\\n'); process.exit(1); }
    process.stdout.write(fs.readFileSync(mapped));
    process.exit(0);
  }
  if (execCmd[0] === 'sh' && execCmd[1] === '-ec') {
    const script = execCmd[2];
    if (script.includes('APOLLO_PACK_SECTION') && fs.existsSync(${JSON.stringify(failExecCatFlag)})) {
      process.stderr.write('ENOENT\\n');
      process.exit(1);
    }
    const sep = execCmd.indexOf('--', 3);
    const sArgs = sep >= 0 ? execCmd.slice(sep + 1) : [];
    if (sArgs[0] && sArgs[0].startsWith('/')) sArgs[0] = path.join(podFsRoot, sArgs[0].replace(/^\\//, ''));
    const hasStdin = args.includes('-i');
    const out = execFileSync('sh', ['-ec', script, '--', ...sArgs], {
      input: hasStdin ? fs.readFileSync(0) : undefined,
      stdio: [hasStdin ? 'pipe' : 'ignore', 'pipe', 'inherit'],
    });
    process.stdout.write(out);
    process.exit(0);
  }
}
process.stderr.write('Unexpected kubectl: ' + JSON.stringify(args) + '\\n');
process.exit(1);
`, { mode: 0o755 });

  const baseEnv = {
    ...process.env,
    PATH: `${shimBin}:${process.env.PATH}`,
    MDN_K8S_SITE_ROOT: siteRoot,
    MDN_NODE_BIN: process.execPath,
    MDN_AGENTS_ROLLOUT: '1',
  };

  // (1) P2-1: JSONPath injection in MDN_AGENTS_K8S_DEPLOYMENTS is rejected fail-closed!
  assert.throws(() => execFileSync('bash', [k8sAdapter, 'verify', target, '1'.repeat(64), ''], {
    env: {
      ...baseEnv,
      MDN_PRODUCT_KIND: 'agent',
      MDN_AGENTS_K8S_DEPLOYMENTS: "mdn-agents-api:api')].image}{.spec.template.spec.containers[?(@.name=='injected",
    },
    stdio: 'pipe',
  }));

  // (2) P1-6: Maintenance-mode upgrade waits for pod deletion before backup AND restores replicas=3 (not clobbered to 1)!
  const relDir = join(dir, 'rel-v2');
  const ociV2 = `ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:${'2'.repeat(64)}`;
  makeMinimalAgentReleaseDir(relDir, { version: '2.0.0', ociImage: ociV2, k8sReplicas: 1 });
  const relTar = join(dir, 'rel-v2.tar.gz');
  const dRelV2 = makeTarGz(relDir, relTar);

  const applyOut = JSON.parse(execFileSync('bash', [k8sAdapter, 'apply', target, dRelV2, relTar], {
    env: { ...baseEnv, MDN_PRODUCT_KIND: 'agent', MDN_MIGRATION_MODE: 'maintenance' },
    encoding: 'utf8',
  }));
  assert.equal(applyOut.installation.deployments['mdn-agents-api'].replicas, 3, 'Maintenance mode must restore original replicas=3 instead of clobbering to 1');
  const evs = readFileSync(eventsLog, 'utf8').trim().split('\n');
  const waitIdx = evs.findIndex(e => e.includes('wait --for=delete pod -l app=mdn-agents-api'));
  const backupIdx = evs.indexOf('hook:backup');
  assert.ok(waitIdx >= 0 && backupIdx > waitIdx, `Expected pod delete wait before backup hook, got: ${JSON.stringify(evs)}`);

  // (3) P1-6: On kubectl apply -k failure in maintenance mode, original replicas=3 are recovered (NOT left at 0)!
  writeFileSync(failApplyFlag, '1');
  assert.throws(() => execFileSync('bash', [k8sAdapter, 'apply', target, dRelV2, relTar], {
    env: { ...baseEnv, MDN_PRODUCT_KIND: 'agent', MDN_MIGRATION_MODE: 'maintenance' },
    stdio: 'pipe',
  }));
  const stateAfterFail = JSON.parse(readFileSync(stateFile, 'utf8'));
  assert.equal(stateAfterFail.deployments['mdn-agents-api'].replicas, 3, 'Failed apply -k must recover original replicas=3');
  rmSync(failApplyFlag);

  // (4) P1-4: Agent-pack exec verify fails CLOSED when live pod loses packs (NEVER falls back to ConfigMap!).
  const packDir = join(dir, 'pack-src');
  makeMinimalPackDir(packDir, { version: '1.0.0', packId: 'audit-pack' });
  const packTar = join(dir, 'pack.tar.gz');
  const dPack = makeTarGz(packDir, packTar);

  execFileSync('bash', [k8sAdapter, 'apply', target, dPack, packTar], {
    env: { ...baseEnv, MDN_PRODUCT_KIND: 'agent-pack', MDN_MIGRATION_MODE: 'online' },
    encoding: 'utf8',
  });
  // Verify succeeds when pod has live packs + matching digest.
  const verifyOk = JSON.parse(execFileSync('bash', [k8sAdapter, 'verify', target, dPack, ''], {
    env: { ...baseEnv, MDN_PRODUCT_KIND: 'agent-pack', MDN_AGENTS_K8S_PACKS_MODE: 'exec' },
    encoding: 'utf8',
  }));
  assert.equal(verifyOk.digest, dPack);

  // Simulate pod losing packs (kubectl exec cat ENOENT) while ConfigMap still exists -> MUST FAIL CLOSED!
  writeFileSync(failExecCatFlag, '1');
  assert.throws(() => execFileSync('bash', [k8sAdapter, 'verify', target, dPack, ''], {
    env: { ...baseEnv, MDN_PRODUCT_KIND: 'agent-pack', MDN_AGENTS_K8S_PACKS_MODE: 'exec' },
    stdio: 'pipe',
  }), 'exec verify must fail closed when live pod readback fails');
  rmSync(failExecCatFlag);

  // Tamper live pod .apollo-pack-digest -> MUST FAIL CLOSED!
  const podDigestFile = join(podFsRoot, 'var/lib/mdn-agents/packs/.apollo-pack-digest');
  writeFileSync(podDigestFile, 'f'.repeat(64) + '\n');
  assert.throws(() => execFileSync('bash', [k8sAdapter, 'verify', target, dPack, ''], {
    env: { ...baseEnv, MDN_PRODUCT_KIND: 'agent-pack', MDN_AGENTS_K8S_PACKS_MODE: 'exec' },
    stdio: 'pipe',
  }), 'exec verify must fail closed when live pod digest mismatches expected digest');

  // (5) P1-4 configmap mode: fails closed when ConfigMap is NOT mounted on deployment, succeeds when mounted!
  assert.throws(() => execFileSync('bash', [k8sAdapter, 'verify', target, dPack, ''], {
    env: { ...baseEnv, MDN_PRODUCT_KIND: 'agent-pack', MDN_AGENTS_K8S_PACKS_MODE: 'configmap' },
    stdio: 'pipe',
  }), 'configmap mode verify must fail closed if packs ConfigMap is not mounted on API deployment');

  const stMounted = JSON.parse(readFileSync(stateFile, 'utf8'));
  stMounted.deployments['mdn-agents-api'].volumes = ['mdn-agents-packs-catalog'];
  writeFileSync(stateFile, JSON.stringify(stMounted, null, 2));
  const verifyCmOk = JSON.parse(execFileSync('bash', [k8sAdapter, 'verify', target, dPack, ''], {
    env: { ...baseEnv, MDN_PRODUCT_KIND: 'agent-pack', MDN_AGENTS_K8S_PACKS_MODE: 'configmap' },
    encoding: 'utf8',
  }));
  assert.equal(verifyCmOk.digest, dPack);
});

// =============================================================================
// [P0-1-R1] Symlink-in-parent escape, broken symlinks, cycles, & override confinement
// =============================================================================
test('P0-1-R1: validatePackTargetDir and installPackVm reject parent-symlink escapes, broken symlinks, and symlink cycles', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p0-1-r1-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const safeRoot = join(dir, 'safe-root');
  const victimRoot = join(dir, 'victim-root');
  const victimData = join(victimRoot, 'important-data');
  mkdirSync(safeRoot, { recursive: true });
  mkdirSync(victimData, { recursive: true });
  const sentinelPath = join(victimData, 'sentinel.txt');
  writeFileSync(sentinelPath, 'DO_NOT_DELETE');

  // 1. Parent symlink under safeRoot escaping to victimRoot
  const escapeLink = join(safeRoot, 'escape-link');
  symlinkSync(victimRoot, escapeLink);
  const escapedTarget = join(escapeLink, 'important-data');

  assert.throws(
    () => validatePackTargetDir(escapedTarget, { allowedRoots: [safeRoot], env: {} }),
    /outside allowed safe packs roots/i,
  );
  assert.throws(
    () => validatePackTargetDir(escapedTarget, {
      allowedRoots: [],
      env: { MDN_AGENTS_PACKS_DIR: safeRoot },
      allowExplicitOverride: true,
    }),
    /outside allowed safe packs roots/i,
  );

  const packSrc = join(dir, 'pack-src');
  makeMinimalPackDir(packSrc, { version: '1.0.0', packId: 'r2-pack' });
  const d1 = sha256('r2-pack-v1');
  const d2 = sha256('r2-pack-v2');

  assert.throws(
    () => installPackVm(packSrc, escapedTarget, d1, { allowedRoots: [safeRoot], env: {} }),
    /outside allowed safe packs roots/i,
  );
  assert.equal(existsSync(sentinelPath), true, 'victim sentinel file must NOT be deleted');
  assert.equal(lstatSync(victimData).isSymbolicLink(), false, 'victim directory must NOT be replaced with symlink');

  // 2. Escape-and-bounce-back parent symlink (safeRoot/escape-link/bounce/packs -> safeRoot/real-packs)
  const realPacks = join(safeRoot, 'real-packs');
  mkdirSync(realPacks, { recursive: true });
  symlinkSync(realPacks, join(victimRoot, 'bounce'));
  assert.throws(
    () => validatePackTargetDir(join(escapeLink, 'bounce', 'packs'), { allowedRoots: [safeRoot], env: {} }),
    /outside allowed safe packs roots/i,
  );

  // 3. Broken symlink pointing into banned system dir (/etc/cron.d/nonexistent-subdir)
  const brokenEtc = join(safeRoot, 'broken-etc');
  symlinkSync('/etc/cron.d/nonexistent-subdir', brokenEtc);
  assert.throws(
    () => validatePackTargetDir(brokenEtc, { allowedRoots: [safeRoot], env: {} }),
    /system path/i,
  );
  assert.throws(
    () => validatePackTargetDir(brokenEtc, { env: {}, requireInsideRoot: false }),
    /system path/i,
  );

  // 4. Chained relative broken symlink escaping safeRoot
  const chainB = join(safeRoot, 'chain-b');
  const chainA = join(safeRoot, 'chain-a');
  symlinkSync('../victim-root/nonexistent-subdir', chainB);
  symlinkSync('chain-b', chainA);
  assert.throws(
    () => validatePackTargetDir(chainA, { allowedRoots: [safeRoot], env: {} }),
    /outside allowed safe packs roots/i,
  );

  // 5. Symlink cycle must fail closed instead of hanging or bypassing
  const loopA = join(safeRoot, 'loop-a');
  const loopB = join(safeRoot, 'loop-b');
  symlinkSync('loop-b', loopA);
  symlinkSync('loop-a', loopB);
  assert.throws(
    () => validatePackTargetDir(loopA, { allowedRoots: [safeRoot], env: {} }),
    /Too many levels of symbolic links/i,
  );

  // 6. Legitimate install + second upgrade (where packs is now a symlink to .packs-releases/<d1>) succeeds
  const legitPacks = join(safeRoot, 'packs');
  installPackVm(packSrc, legitPacks, d1, { allowedRoots: [safeRoot], env: {} });
  assert.equal(lstatSync(legitPacks).isSymbolicLink(), true);
  installPackVm(packSrc, legitPacks, d2, { allowedRoots: [safeRoot], env: {} });
  assert.equal(realpathSync(legitPacks), join(safeRoot, '.packs-releases', d2));

  // Explicit MDN_AGENTS_PACKS_DIR override also supports repeated installs to that exact path
  const overridePacks = join(dir, 'override-parent', 'packs');
  installPackVm(packSrc, overridePacks, d1, {
    allowedRoots: [safeRoot],
    env: { MDN_AGENTS_PACKS_DIR: overridePacks },
  });
  installPackVm(packSrc, overridePacks, d2, {
    allowedRoots: [safeRoot],
    env: { MDN_AGENTS_PACKS_DIR: overridePacks },
  });
  assert.equal(realpathSync(overridePacks), join(dir, 'override-parent', '.packs-releases', d2));
});

// =============================================================================
// [P2-R1] Reject percent-encoded dot/slash traversal in validateVerifyEndpoint
// =============================================================================
test('P2-R1: validateVerifyEndpoint rejects percent-encoded traversal and normalization mismatches', () => {
  const traversalVectors = [
    '/api/%2e%2e/admin',
    '/api/.%2e/admin',
    '/api/%2E./admin',
    '/api/%2E%2E/admin',
    '/api/%2f../admin',
    '/api/..%2fadmin',
    '/api/%2Fadmin',
    '/api/%5cadmin',
    '/api/%5C..%5Cadmin',
    '/api/./workflow-packs',
    '/api/%252e%252e/admin',
    '/api/%ZZ/admin',
  ];
  for (const vec of traversalVectors) {
    assert.throws(
      () => validateVerifyEndpoint(vec),
      `Expected validateVerifyEndpoint to reject ${JSON.stringify(vec)}`,
    );
    assert.throws(
      () => buildSafeVerifyUrl('http://127.0.0.1:8787', vec),
      `Expected buildSafeVerifyUrl to reject ${JSON.stringify(vec)}`,
    );
  }
  assert.equal(
    validateVerifyEndpoint('/api/workflow-packs/marketplace?limit=10'),
    '/api/workflow-packs/marketplace?limit=10',
  );
  assert.equal(
    buildSafeVerifyUrl('http://127.0.0.1:8787', '/api/workflow-packs/marketplace?limit=10'),
    'http://127.0.0.1:8787/api/workflow-packs/marketplace?limit=10',
  );
});

// =============================================================================
// [P1-1-R1] prepareK8sOverlay metadata.labels.name ordering & column-0 images: stripping
// =============================================================================
test('P1-1-R1: prepareK8sOverlay ignores metadata.labels.name and cleanly strips column-0 kustomization images:', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p1-1-r1-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const srcOverlay = join(dir, 'src');
  const dstOverlay = join(dir, 'dst');
  mkdirSync(srcOverlay, { recursive: true });

  // Column-0 `images:` sequence items BEFORE `resources:` (plus comment before resources)
  writeFileSync(join(srcOverlay, 'kustomization.yaml'), [
    'apiVersion: kustomize.config.k8s.io/v1beta1',
    'kind: Kustomization',
    'namespace: agent-os',
    'images:',
    '- name: ghcr.io/old/repo',
    '  newTag: v0',
    '- name: ghcr.io/old/repo2',
    '  newName: ghcr.io/stale/repo2',
    '',
    '# Keep resources intact',
    'resources:',
    '  - case-a.yaml',
    '  - case-b.yaml',
    '',
  ].join('\n'));

  // `metadata.labels.name` and `metadata.annotations.name` appear BEFORE `metadata.name`
  writeFileSync(join(srcOverlay, 'case-a.yaml'), [
    'apiVersion: apps/v1',
    'kind: Deployment',
    'metadata:',
    '  labels:',
    '    name: not-the-deployment-name',
    '    app: mdn-agents-api',
    '  annotations:',
    '    name: also-not-the-deployment-name',
    '  name: mdn-agents-api',
    'spec:',
    '  template:',
    '    spec:',
    '      containers:',
    '        - name: api',
    '          image: ghcr.io/proerror77/mdn-agents/mdn-agents-api:v1',
    '',
  ].join('\n'));

  writeFileSync(join(srcOverlay, 'case-b.yaml'), [
    'apiVersion: apps/v1',
    'kind: Deployment',
    'metadata:',
    '  name: mdn-agents-worker',
    'spec:',
    '  template:',
    '    spec:',
    '      containers:',
    '        - name: worker',
    '          image: ghcr.io/proerror77/mdn-agents/mdn-agents-api:v1',
    '',
  ].join('\n'));

  const pinnedImg = `ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:${'c'.repeat(64)}`;
  const res = prepareK8sOverlay(srcOverlay, dstOverlay, {
    targetNamespace: 'cust-p1-1-r1',
    ociImage: pinnedImg,
    deployments: [
      { name: 'mdn-agents-api', container: 'api' },
      { name: 'mdn-agents-worker', container: 'worker' },
    ],
  });

  assert.deepEqual(res.patchedFiles, ['case-a.yaml', 'case-b.yaml']);
  const caseAOut = readFileSync(join(dstOverlay, 'case-a.yaml'), 'utf8');
  const caseBOut = readFileSync(join(dstOverlay, 'case-b.yaml'), 'utf8');
  const kustOut = readFileSync(join(dstOverlay, 'kustomization.yaml'), 'utf8');

  assert.match(caseAOut, new RegExp(`image: ${pinnedImg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
  assert.doesNotMatch(caseAOut, /mdn-agents-api:v1/);
  assert.match(caseBOut, new RegExp(`image: ${pinnedImg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));

  assert.doesNotMatch(kustOut, /ghcr\.io\/old\/repo/);
  assert.doesNotMatch(kustOut, /newTag: v0/);
  const parsedKust = parseSimpleYaml(kustOut);
  assert.equal(parsedKust.namespace, 'cust-p1-1-r1');
  assert.deepEqual(parsedKust.resources, ['case-a.yaml', 'case-b.yaml']);
  assert.ok(Array.isArray(parsedKust.images) && parsedKust.images.length >= 1);
  assert.equal(parsedKust.images[0].digest, `sha256:${'c'.repeat(64)}`);

  // Also test column-0 `images:` at the end of kustomization.yaml (without trailing blank line)
  const srcOverlay2 = join(dir, 'src2');
  const dstOverlay2 = join(dir, 'dst2');
  mkdirSync(srcOverlay2, { recursive: true });
  writeFileSync(join(srcOverlay2, 'kustomization.yaml'), [
    'apiVersion: kustomize.config.k8s.io/v1beta1',
    'kind: Kustomization',
    'resources:',
    '  - case-a.yaml',
    'images:',
    '- name: ghcr.io/old/repo',
    '  newTag: v0',
  ].join('\n'));
  writeFileSync(join(srcOverlay2, 'case-a.yaml'), readFileSync(join(srcOverlay, 'case-a.yaml'), 'utf8'));
  prepareK8sOverlay(srcOverlay2, dstOverlay2, {
    targetNamespace: 'cust-p1-1-r1-b',
    ociImage: pinnedImg,
    deployments: [{ name: 'mdn-agents-api', container: 'api' }],
  });
  const kustOut2 = readFileSync(join(dstOverlay2, 'kustomization.yaml'), 'utf8');
  assert.doesNotMatch(kustOut2, /ghcr\.io\/old\/repo/);
  const parsedKust2 = parseSimpleYaml(kustOut2);
  assert.deepEqual(parsedKust2.resources, ['case-a.yaml']);
  assert.equal(parsedKust2.images[0].digest, `sha256:${'c'.repeat(64)}`);
});

// =============================================================================
// [P1-2-R1] mergeComponentsFromReceipt shallow-merge preserves version/ociImage
// =============================================================================
test('P1-2-R1: partial rollback preserves 1.5.0 solutionVersion & ociImage when step receipts omit version through the module and launcher', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p1-2-r1-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const pubKey = makeEd25519();
  const spokeKey = makeEd25519();
  const b1 = Buffer.from('eigos-r1-v1.0.0');
  const b15 = Buffer.from('eigos-r1-v1.5.0');
  const b2 = Buffer.from('eigos-r1-v2.0.0');
  const d1 = sha256(b1);
  const d15 = sha256(b15);
  const d2 = sha256(b2);
  const oci15 = `ghcr.io/proerror77/eigos@sha256:${d15}`;
  const oci2 = `ghcr.io/proerror77/eigos@sha256:${d2}`;

  const artifacts = new Map([[d15, b15], [d2, b2]]);
  const directive = {
    action: 'apply_plan',
    reason: 'r2_partial_rb_version_truth',
    solution: 'eigos',
    solutionVersion: '2.0.0',
    archiveDigest: d2,
    steps: [
      {
        order: 1,
        product: 'eigos',
        kind: 'solution',
        toVersion: '1.5.0',
        archiveDigest: d15,
        ociImage: oci15,
        artifactPath: `/spoke/v1/artifacts/${d15}`,
        migrationMode: 'online',
        releaseSignature: signTestRelease({
          solution: 'eigos',
          solutionVersion: '1.5.0',
          kind: 'solution',
          archiveDigest: d15,
          ociImage: oci15,
          priv: pubKey.priv,
        }),
      },
      {
        order: 2,
        product: 'eigos',
        kind: 'solution',
        toVersion: '2.0.0',
        archiveDigest: d2,
        ociImage: oci2,
        artifactPath: `/spoke/v1/artifacts/${d2}`,
        migrationMode: 'online',
        releaseSignature: signTestRelease({
          solution: 'eigos',
          solutionVersion: '2.0.0',
          kind: 'solution',
          archiveDigest: d2,
          ociImage: oci2,
          priv: pubKey.priv,
        }),
      },
    ],
  };

  const runtimes = ['node', 'launcher'];
  for (const rt of runtimes) {
    const hub = await startMockHub(directive, artifacts);
    t.after(() => hub.close());

    const subDir = join(dir, rt);
    const cacheDir = join(subDir, 'cache');
    mkdirSync(cacheDir, { recursive: true });
    // Intentionally omit d1 from cache so Step 2 rolls back to d15 (cached from Step 1 download),
    // while Step 1 rollback to d1 fails (missing prior archive) -> host remains at 1.5.0!

    const receiptFile = join(subDir, 'receipt.json');
    writeFileSync(receiptFile, JSON.stringify({
      solution: 'eigos',
      solutionVersion: '1.0.0',
      digest: d1,
      components: { eigos: { version: '1.0.0', archiveDigest: d1, kind: 'solution' } },
      health: { status: 'healthy', lastVerifiedAt: '2026-12-06T00:00:00.000Z' },
    }));

    // Adapter receipt returns `installation.components.eigos` WITHOUT `version` or `ociImage`
    // (and empty string for `kind`) plus a custom metadata field.
    const adapterPath = join(subDir, 'adapter.sh');
    writeFileSync(adapterPath, `#!/bin/sh
set -eu
TARGET="$2"; DIGEST="$3"
printf '{"target":"%s","digest":"%s","installation":{"instance":"%s","components":{"eigos":{"archiveDigest":"%s","kind":"","customMeta":"from-receipt"}}}}\\n' "$TARGET" "$DIGEST" "$TARGET" "$DIGEST"
`, { mode: 0o755 });

    // Post-apply probe fails (pre-probe succeeds once, post-probe exits 1).
    const probeFlag = join(subDir, 'probe-ran');
    const probeScript = join(subDir, 'probe.sh');
    writeFileSync(probeScript, `#!/bin/sh
if [ ! -f ${JSON.stringify(probeFlag)} ]; then touch ${JSON.stringify(probeFlag)}; exit 0; fi
echo "ready:HTTP_500" >&2
exit 1
`, { mode: 0o755 });
    const healthProbes = { commands: [{ name: 'ready', command: probeScript, timeoutMs: 10_000 }] };

    let res;
    if (rt === 'node') {
      res = await reconcileOnce({
        hubUrl: hub.url,
        installationId: `cust-p12-r1-${rt}`,
        customer: 'acme',
        target: `cust-p12-r1-${rt}`,
        solution: 'eigos',
        adapter: adapterPath,
        receiptFile,
        archiveCacheDir: cacheDir,
        privateKeyPem: spokeKey.priv,
        publisherPublicKeys: pubKey.pub,
        requirePublisherSignature: true,
        rollbackOnFailure: true,
        healthProbes,
      });
    } else {
      const cfgPath = join(subDir, 'spoke.json');
      writeFileSync(cfgPath, JSON.stringify({
        hubUrl: hub.url,
        installationId: `cust-p12-r1-${rt}`,
        customer: 'acme',
        target: `cust-p12-r1-${rt}`,
        solution: 'eigos',
        adapter: adapterPath,
        receiptFile,
        archiveCacheDir: cacheDir,
        privateKeyPem: spokeKey.priv,
        publisherPublicKeys: pubKey.pub,
        requirePublisherSignature: true,
        rollbackOnFailure: true,
        healthProbes,
      }));
      const { stdout } = await execFileAsync(spokeLauncher, ['--config', cfgPath, '--once'], { encoding: 'utf8' });
      res = JSON.parse(stdout);
    }

    assert.equal(res.action, 'partial_rollback', `${rt}: expected partial_rollback`);
    assert.equal(res.postReport.health.status, 'unhealthy', `${rt}: expected unhealthy`);
    assert.match(res.postReport.blockedReason, /^partial_rollback:.*eigos@1\.5\.0/, `${rt}: blockedReason must cite eigos@1.5.0`);
    assert.equal(res.postReport.actual.solutionVersion, '1.5.0', `${rt}: actual.solutionVersion must truthfully be 1.5.0`);
    assert.equal(res.postReport.actual.archiveDigest, d15, `${rt}: actual.archiveDigest must match 1.5.0 digest`);
    assert.equal(res.postReport.actual.components.eigos.version, '1.5.0', `${rt}: component version must be preserved as 1.5.0`);
    assert.equal(res.postReport.actual.components.eigos.archiveDigest, d15, `${rt}: component archiveDigest must match 1.5.0`);
    assert.equal(res.postReport.actual.components.eigos.kind, 'solution', `${rt}: empty kind in receipt must not overwrite spoke kind`);
    assert.equal(res.postReport.actual.components.eigos.ociImage, oci15, `${rt}: ociImage must be preserved across receipt merge`);
    assert.equal(res.postReport.actual.components.eigos.customMeta, 'from-receipt', `${rt}: extra receipt metadata must be retained`);

    const diskRec = JSON.parse(readFileSync(receiptFile, 'utf8'));
    assert.equal(diskRec.solutionVersion, '1.5.0', `${rt}: disk receipt solutionVersion must be 1.5.0`);
    assert.equal(diskRec.digest, d15, `${rt}: disk receipt digest must be d15`);
    assert.equal(diskRec.components.eigos.version, '1.5.0', `${rt}: disk receipt component version must be 1.5.0`);
    assert.equal(diskRec.components.eigos.archiveDigest, d15, `${rt}: disk receipt component archiveDigest must be d15`);
    assert.equal(diskRec.components.eigos.ociImage, oci15, `${rt}: disk receipt component ociImage must be oci15`);
  }
});

// =============================================================================
// [P1-R3] Outside leaf symlinks pointing into allowedRoots or MDN_AGENTS_PACKS_DIR
// =============================================================================
test('P1-R3: validatePackTargetDir and installPackVm reject outside leaf symlinks into allowedRoots or MDN_AGENTS_PACKS_DIR while preserving legitimate nested/alias paths', t => {
  const rawDir = mkdtempSync(join(tmpdir(), 'apollo-p1-r3-'));
  const dir = realpathSync(rawDir);
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const allowedRoot = join(dir, 'allowed');
  const outsideDir = join(dir, 'outside');
  const existingAllowedTarget = join(allowedRoot, 'lure-existing');
  const overrideParent = join(dir, 'override-parent');
  const overridePacks = join(overrideParent, 'packs');
  mkdirSync(existingAllowedTarget, { recursive: true });
  mkdirSync(outsideDir, { recursive: true });
  mkdirSync(overrideParent, { recursive: true });

  const packSrc = join(dir, 'pack-src');
  makeMinimalPackDir(packSrc, { version: '1.0.0', packId: 'r3-pack' });
  const d1 = sha256('r3-pack-v1');
  const d2 = sha256('r3-pack-v2');

  // 1. Outside leaf symlink pointing to an EXISTING directory inside allowedRoots -> REJECTED
  const lureExisting = join(outsideDir, 'lure-link');
  symlinkSync(existingAllowedTarget, lureExisting);
  assert.throws(
    () => validatePackTargetDir(lureExisting, { allowedRoots: [allowedRoot], env: {} }),
    /outside allowed safe packs roots/i,
  );
  assert.throws(
    () => installPackVm(packSrc, lureExisting, d1, { allowedRoots: [allowedRoot], env: {} }),
    /outside allowed safe packs roots/i,
  );
  assert.equal(existsSync(join(outsideDir, '.packs-releases')), false, 'installPackVm must never create .packs-releases outside allowedRoots');

  // 2. Outside leaf symlink pointing to a NONEXISTENT target inside allowedRoots -> REJECTED
  const lureMissing = join(outsideDir, 'lure-missing');
  symlinkSync(join(allowedRoot, 'nonexistent-target'), lureMissing);
  assert.throws(
    () => validatePackTargetDir(lureMissing, { allowedRoots: [allowedRoot], env: {} }),
    /outside allowed safe packs roots/i,
  );
  assert.throws(
    () => installPackVm(packSrc, lureMissing, d1, { allowedRoots: [allowedRoot], env: {} }),
    /outside allowed safe packs roots/i,
  );
  assert.equal(existsSync(join(outsideDir, '.packs-releases')), false, 'installPackVm must never create .packs-releases for broken outside lure symlink');

  // 3. Outside leaf symlink pointing to MDN_AGENTS_PACKS_DIR explicit override (before & after install) -> REJECTED
  const lureOverride = join(outsideDir, 'lure-ov');
  symlinkSync(overridePacks, lureOverride);
  const lureOverrideSameName = join(outsideDir, 'packs');
  symlinkSync(overridePacks, lureOverrideSameName);
  const siblingOverrideLure = join(overrideParent, 'lure-sibling');
  symlinkSync(overridePacks, siblingOverrideLure);

  for (const lure of [lureOverride, lureOverrideSameName, siblingOverrideLure]) {
    assert.throws(
      () => validatePackTargetDir(lure, {
        allowedRoots: [allowedRoot],
        env: { MDN_AGENTS_PACKS_DIR: overridePacks },
        allowExplicitOverride: true,
      }),
      /outside allowed safe packs roots/i,
      `Expected outside/sibling override lure ${lure} to be rejected`,
    );
    assert.throws(
      () => installPackVm(packSrc, lure, d1, {
        allowedRoots: [allowedRoot],
        env: { MDN_AGENTS_PACKS_DIR: overridePacks },
      }),
      /outside allowed safe packs roots/i,
    );
  }
  assert.equal(existsSync(join(outsideDir, '.packs-releases')), false, 'installPackVm must never write .packs-releases outside MDN_AGENTS_PACKS_DIR');

  // Outside leaf symlink pointing to a descendant of MDN_AGENTS_PACKS_DIR -> REJECTED
  const lureOverrideChild = join(outsideDir, 'lure-ov-child');
  symlinkSync(join(overridePacks, 'sub'), lureOverrideChild);
  assert.throws(
    () => validatePackTargetDir(lureOverrideChild, {
      allowedRoots: [allowedRoot],
      env: { MDN_AGENTS_PACKS_DIR: overridePacks },
      allowExplicitOverride: true,
    }),
    /outside allowed safe packs roots/i,
  );

  // 4. Legitimate exact MDN_AGENTS_PACKS_DIR override (install + upgrade) still PASSES
  installPackVm(packSrc, overridePacks, d1, {
    allowedRoots: [allowedRoot],
    env: { MDN_AGENTS_PACKS_DIR: overridePacks },
  });
  installPackVm(packSrc, overridePacks, d2, {
    allowedRoots: [allowedRoot],
    env: { MDN_AGENTS_PACKS_DIR: overridePacks },
  });
  assert.equal(realpathSync(overridePacks), join(overrideParent, '.packs-releases', d2));

  // Outside leaf symlink pointing to overridePacks AFTER it became a symlink to .packs-releases/<d2> -> STILL REJECTED
  assert.throws(
    () => validatePackTargetDir(lureOverride, {
      allowedRoots: [allowedRoot],
      env: { MDN_AGENTS_PACKS_DIR: overridePacks },
      allowExplicitOverride: true,
    }),
    /outside allowed safe packs roots/i,
  );
  assert.throws(
    () => validatePackTargetDir(lureOverrideSameName, {
      allowedRoots: [allowedRoot],
      env: { MDN_AGENTS_PACKS_DIR: overridePacks },
      allowExplicitOverride: true,
    }),
    /outside allowed safe packs roots/i,
  );
  assert.equal(existsSync(join(outsideDir, '.packs-releases')), false);

  // 5. Legitimate nonexistent nested subdirs under allowedRoots & canonical root aliases (incl. macOS /var vs /private/var) PASS
  assert.equal(
    validatePackTargetDir('/var/lib/mdn-agents/nested/deep/packs', { env: {} }),
    '/var/lib/mdn-agents/nested/deep/packs',
  );
  const nestedNonexistent = join(allowedRoot, 'nonexistent-a', 'nonexistent-b', 'packs');
  assert.equal(
    validatePackTargetDir(nestedNonexistent, { allowedRoots: [allowedRoot], env: {} }),
    nestedNonexistent,
  );

  // Portable symlink-prefix alias parity (models /var -> /private/var on all OSes)
  const aliasBase = join(dir, 'alias-prefix');
  symlinkSync(dir, aliasBase);
  const aliasAllowedRoot = join(aliasBase, 'allowed');
  const aliasNestedTarget = join(aliasAllowedRoot, 'sub1', 'sub2', 'packs');
  const realNestedTarget = join(allowedRoot, 'sub1', 'sub2', 'packs');
  assert.equal(
    validatePackTargetDir(aliasNestedTarget, { allowedRoots: [allowedRoot], env: {} }),
    aliasNestedTarget,
  );
  assert.equal(
    validatePackTargetDir(realNestedTarget, { allowedRoots: [aliasAllowedRoot], env: {} }),
    realNestedTarget,
  );

  // Exact MDN_AGENTS_PACKS_DIR override through canonical parent alias (both directions) PASSES
  const aliasOverridePacks = join(aliasBase, 'override-parent', 'packs');
  assert.equal(
    validatePackTargetDir(aliasOverridePacks, {
      allowedRoots: [allowedRoot],
      env: { MDN_AGENTS_PACKS_DIR: overridePacks },
      allowExplicitOverride: true,
    }),
    aliasOverridePacks,
  );
  assert.equal(
    validatePackTargetDir(overridePacks, {
      allowedRoots: [allowedRoot],
      env: { MDN_AGENTS_PACKS_DIR: aliasOverridePacks },
      allowExplicitOverride: true,
    }),
    overridePacks,
  );

  // macOS explicit /var <-> /private/var parity checks
  if (rawDir !== dir) {
    const rawAllowedRoot = join(rawDir, 'allowed');
    const rawNested = join(rawAllowedRoot, 'nested', 'packs');
    assert.equal(
      validatePackTargetDir(rawNested, { allowedRoots: [allowedRoot], env: {} }),
      rawNested,
    );
    assert.equal(
      validatePackTargetDir(join(allowedRoot, 'nested', 'packs'), { allowedRoots: [rawAllowedRoot], env: {} }),
      join(allowedRoot, 'nested', 'packs'),
    );
    const rawOverridePacks = join(rawDir, 'override-parent', 'packs');
    assert.equal(
      validatePackTargetDir(rawOverridePacks, {
        allowedRoots: [allowedRoot],
        env: { MDN_AGENTS_PACKS_DIR: overridePacks },
        allowExplicitOverride: true,
      }),
      rawOverridePacks,
    );
    assert.equal(
      validatePackTargetDir(overridePacks, {
        allowedRoots: [allowedRoot],
        env: { MDN_AGENTS_PACKS_DIR: rawOverridePacks },
        allowExplicitOverride: true,
      }),
      overridePacks,
    );
  }
  if (existsSync('/private/var') && lstatSync('/var').isSymbolicLink()) {
    assert.equal(
      validatePackTargetDir('/private/var/lib/mdn-agents/nested/packs', { env: {} }),
      '/private/var/lib/mdn-agents/nested/packs',
    );
  }
});

for (const rollback of [true, false]) {
  const scenario = rollback ? 'rolls back an unhealthy pack' : 'applies an agent and pack in one plan';
  test(`the launcher ${scenario} and reports the correct overlay`, async t => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-pack-')));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const publisher = makeEd25519();
    const oldAgent = sha256('agent-v1');
    const oldPack = sha256('pack-v1');
    const artifacts = new Map();
    function step(order, product, kind) {
      const bytes = Buffer.from(product + '-v2');
      const archiveDigest = sha256(bytes);
      artifacts.set(archiveDigest, bytes);
      return {
        order, product, kind, toVersion: '0.2.0', archiveDigest,
        artifactPath: '/spoke/v1/artifacts/' + archiveDigest, migrationMode: 'online',
        releaseSignature: signTestRelease({ solution: product, solutionVersion: '0.2.0', kind, archiveDigest, priv: publisher.priv }),
      };
    }
    const agent = step(1, 'mdn-agents', 'agent');
    const pack = step(2, 'mdn-agents-packs', 'agent-pack');
    const directive = rollback
      ? { ...pack, action: 'apply', reason: 'overlay_hot_update_permitted', productVersion: '0.2.0',
        solution: agent.product, solutionVersion: '0.1.0' }
      : { action: 'apply_plan', reason: 'multi_step_rollout_permitted', solution: agent.product,
        solutionVersion: '0.2.0', archiveDigest: agent.archiveDigest, steps: [agent, pack] };
    const hub = await startMockHub(directive, artifacts);
    t.after(() => hub.close());
    const receiptFile = join(dir, 'receipt.json');
    const archiveCacheDir = join(dir, 'cache');
    mkdirSync(archiveCacheDir);
    writeFileSync(join(archiveCacheDir, oldPack + '.tar.gz'), 'pack-v1');
    writeFileSync(receiptFile, JSON.stringify({
      solution: agent.product, solutionVersion: '0.1.0', digest: oldAgent, agentPackDigest: oldPack,
      components: {
        [agent.product]: { version: '0.1.0', archiveDigest: oldAgent, kind: agent.kind },
        [pack.product]: { version: '0.1.0', archiveDigest: oldPack, kind: pack.kind },
      },
      health: { status: 'healthy', lastVerifiedAt: new Date().toISOString() },
    }));
    const active = join(dir, 'active');
    writeFileSync(active, oldPack);
    const adapter = join(dir, 'adapter');
    const expectedAgent = rollback ? oldAgent : agent.archiveDigest;
    writeFileSync(adapter, `#!/usr/bin/env node
const [target, digest] = process.argv.slice(3);
const installation = { solution: 'mdn-agents', solutionVersion: '${rollback ? '0.1.0' : '0.2.0'}', digest: '${expectedAgent}' };
if (process.env.MDN_PRODUCT_KIND === 'agent-pack') {
  require('node:fs').writeFileSync(${JSON.stringify(active)}, digest);
  installation.agentPackDigest = digest;
}
console.log(JSON.stringify({ target, digest, installation }));
`, { mode: 0o700 });
    const probe = join(dir, 'probe');
    writeFileSync(probe, `#!/bin/sh\ntest "$(cat '${active}')" = '${oldPack}'\n`, { mode: 0o700 });
    const config = join(dir, 'config.json');
    writeFileSync(config, JSON.stringify({
      installationId: 'pack-site', customer: 'test', solution: agent.product, hubUrl: hub.url, adapter,
      receiptFile, archiveCacheDir, privateKeyPem: makeEd25519().priv, publisherPublicKeys: publisher.pub,
      rollbackOnFailure: true, ...(rollback && { healthProbes: { commands: [{ command: probe }] } }),
    }), { mode: 0o600 });
    const { stdout } = await execFileAsync(spokeLauncher, ['--config', config, '--once']);
    const result = JSON.parse(stdout);
    const expectedPack = rollback ? oldPack : pack.archiveDigest;
    assert.equal(result.action, rollback ? 'rolled_back' : 'applied_plan');
    if (rollback) {
      assert.equal(result.rollback.fullRollback, true);
      assert.equal(result.postReport.health.status, 'degraded');
    }
    const actual = hub.heartbeats.at(-1).actual;
    assert.equal(actual.archiveDigest, expectedAgent);
    assert.equal(actual.overlayDigest, expectedPack);
    assert.equal(actual.components[pack.product].archiveDigest, expectedPack);
    assert.equal(readFileSync(active, 'utf8'), expectedPack);
    const receipt = JSON.parse(readFileSync(receiptFile, 'utf8'));
    assert.equal(receipt.overlayDigest, expectedPack);
    assert.equal(receipt.agentPackDigest, expectedPack);
  });
}

test('one offline pass restores both the signed archive and missing entity configuration', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-offline-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const publisher = makeEd25519();
  const hub = createServer((_req, res) => {
    res.writeHead(503, { 'content-type': 'application/json' });
    res.end('{}');
  });
  await new Promise(resolve => hub.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => hub.close(resolve)));
  const installationId = 'offline-both';
  const receiptFile = join(dir, 'receipt.json');
  const desiredStateCacheFile = join(dir, 'desired.json');
  const configDir = join(dir, 'config');
  const archiveCacheDir = join(dir, 'cache');
  mkdirSync(archiveCacheDir);
  const bytes = Buffer.from('signed-release-v3');
  const archiveDigest = sha256(bytes);
  writeFileSync(join(archiveCacheDir, archiveDigest + '.tar.gz'), bytes);
  const configOverrides = { mode: 'strict', replicas: 3 };
  const configDigest = sha256(JSON.stringify(configOverrides));
  const release = { solution: 'eigos', solutionVersion: '3.0.0', kind: 'solution', archiveDigest };
  writeFileSync(receiptFile, JSON.stringify({ solution: release.solution, solutionVersion: '2.0.0', digest: sha256('prior') }));
  writeFileSync(desiredStateCacheFile, JSON.stringify({
    cachedAt: new Date().toISOString(), installationId,
    lastDirectiveAction: 'apply',
    directive: {
      ...release, action: 'apply', product: release.solution, productVersion: release.solutionVersion,
      migrationMode: 'online', releaseSignature: signTestRelease({ ...release, priv: publisher.priv }),
    },
    entities: {
      eigos: { entityId: 'eigos', product: 'eigos', kind: 'solution', archiveDigest, configOverrides, configDigest, migrationMode: 'online' },
    },
  }));
  const adapter = join(dir, 'adapter');
  writeFileSync(adapter, `#!/bin/sh
set -eu
test "$MDN_ENTITY_ID" = eigos
test "$MDN_CONFIG_DIGEST" = '${configDigest}'
test -f "$MDN_CONFIG_DIR/eigos/config.json"
printf '{"target":"%s","digest":"%s","installation":{"solution":"eigos","solutionVersion":"3.0.0","digest":"%s"}}\\n' "$2" "$3" "$3"
`, { mode: 0o700 });
  const result = await reconcileOnce({
    hubUrl: `http://127.0.0.1:${hub.address().port}`, installationId, customer: 'test', target: installationId,
    solution: release.solution, adapter, receiptFile, archiveCacheDir, configDir, desiredStateCacheFile,
    privateKeyPem: makeEd25519().priv, publisherPublicKeys: publisher.pub, requirePublisherSignature: true,
    offlineReconcile: true,
  });
  assert.equal(result.action, 'offline_applied');
  assert.equal(result.offline, true);
  assert.deepEqual(result.healedEntities, ['eigos']);
  const restored = join(configDir, 'eigos', 'config.json');
  assert.equal(sha256(readFileSync(restored)), configDigest);
  assert.equal(statSync(restored).mode & 0o777, 0o600);
  const receipt = JSON.parse(readFileSync(receiptFile, 'utf8'));
  assert.equal(receipt.digest, archiveDigest);
  assert.equal(receipt.configDigest, configDigest);
  assert.equal(receipt.entities.eigos.configDigest, configDigest);
});

test('the launcher reports each unavailable Foundry domain in a signed unhealthy heartbeat', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-domain-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const hub = await startMockHub({ action: 'noop', reason: 'in_sync' });
  t.after(() => hub.close());
  const key = makeEd25519();
  const config = join(dir, 'spoke.json');
  const domains = ['first', 'second'];
  writeFileSync(config, JSON.stringify({
    hubUrl: hub.url, customer: 'test', installationId: 'domains', solution: 'workshop',
    privateKeyPem: key.priv,
    healthProbes: { foundry: domains.map(name => ({ name, url: hub.url })) },
  }), { mode: 0o600 });
  await execFileAsync(spokeLauncher, ['--once', '--config', config]);
  assert.equal(hub.heartbeats.length, 1);
  const [report] = hub.heartbeats;
  assert.equal(verifyFleetReportSignature(report, key.pub), true);
  assert.equal(report.health.status, 'unhealthy');
  for (const name of domains) {
    assert.equal(report.health.checks[name].ok, false);
    assert.ok(report.blockedReason.includes(name));
  }
});

test('interrupted Foundry recovery records the approved signature fingerprint in the receipt and signed heartbeat', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-interrupted-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const publisher = makeEd25519();
  const key = makeEd25519();
  const archive = Buffer.from('workshop');
  const archiveDigest = sha256(archive);
  const release = {
    solution: preparedRecoveryProduct, solutionVersion: '1.0.0', kind: 'solution',
    archiveDigest, migrationMode: 'maintenance',
  };
  const releaseSignature = signTestRelease({ ...release, priv: publisher.priv });
  const hub = await startMockHub({
    ...release, action: 'apply', releaseSignature, artifactPath: `/spoke/v1/artifacts/${archiveDigest}`,
  }, new Map([[archiveDigest, archive]]));
  t.after(() => hub.close());
  const adapter = join(dir, 'hold.sh');
  writeFileSync(adapter, `#!/bin/sh
printf '{"protocol":"mdn-company-rollout-v1","target":"%s","digest":"%s","status":"recovery_required","reason":"FOUNDRY_RECOVERY_NOT_VERIFIED","installation":{}}\\n' "$2" "$3"
`, { mode: 0o755 });
  const receiptFile = join(dir, 'receipt.json');
  writeFileSync(receiptFile, JSON.stringify({ solution: preparedRecoveryProduct, solutionVersion: '0.0.0', digest: null }));
  const config = join(dir, 'spoke.json');
  writeFileSync(config, JSON.stringify({
    hubUrl: hub.url, installationId: 'interrupted', customer: 'test', target: 'interrupted',
    solution: preparedRecoveryProduct, adapter, receiptFile, privateKeyPem: key.priv,
    publisherPublicKeys: publisher.pub, requirePublisherSignature: true,
  }), { mode: 0o600 });
  const { stdout } = await execFileAsync(spokeLauncher, ['--once', '--config', config]);
  const result = JSON.parse(stdout);
  assert.equal(result.action, 'blocked');
  assert.equal(result.reason, preparedRecoveryHold);
  const report = hub.heartbeats.at(-1);
  assert.equal(verifyFleetReportSignature(report, key.pub), true);
  for (const record of [report, JSON.parse(readFileSync(receiptFile, 'utf8'))]) {
    assert.equal(record.blockedReason, preparedRecoveryHold);
    assert.equal(record.health.checks.interruptedPreparedSignature, recoveryFingerprint(releaseSignature));
  }
});
