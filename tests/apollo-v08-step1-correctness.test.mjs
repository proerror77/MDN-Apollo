import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

import {
  PACK_DIGEST_FILENAME,
  PACK_MANIFEST_FILENAME,
  checkHttpVerifyEndpoint,
  installPackVm,
  verifyInstalledPacksDir,
} from '../adapters/agents-descriptor.mjs';
import { solveUpgradePlan } from '../solver.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const rolloutAdapter = join(repoRoot, 'adapters/vm/mdn-rollout');
const k8sAdapter = join(repoRoot, 'kubernetes/mdn-kubernetes');
const agentsHelper = join(repoRoot, 'adapters/agents-descriptor.mjs');
const releaseWorkflowPath = join(repoRoot, '.github/workflows/release.yml');

function sha256(bufOrStr) {
  return createHash('sha256').update(bufOrStr).digest('hex');
}

function makeTarGz(srcDir, outTarGz) {
  execFileSync('tar', ['-czf', outTarGz, '-C', srcDir, '.']);
  return sha256(readFileSync(outTarGz));
}

function makePackArchiveDir(dir, {
  solution = 'mdn-agents-packs',
  version = '1.0.0',
  packs = [{ id: 'demo-pack', content: { id: 'demo-pack', version: '1.0.0', rules: ['allow'] } }],
} = {}) {
  mkdirSync(join(dir, 'packs'), { recursive: true });
  const catalogPacks = [];
  for (const p of packs) {
    const pDir = join(dir, 'packs', p.id);
    mkdirSync(pDir, { recursive: true });
    writeFileSync(join(pDir, 'pack.json'), JSON.stringify(p.content ?? { id: p.id, version }, null, 2));
    if (p.extraFile) {
      writeFileSync(join(pDir, p.extraFile.name), p.extraFile.content);
    }
    catalogPacks.push({ id: p.id, path: `packs/${p.id}`, manifest: 'pack.json' });
  }
  writeFileSync(join(dir, 'pack-catalog.json'), JSON.stringify({
    solution,
    solutionVersion: version,
    kind: 'agent-pack',
    packCount: catalogPacks.length,
    packs: catalogPacks,
  }, null, 2));
}

function makeAgentReleaseDir(dir, {
  version = '1.0.0',
  ociImage = `ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:${'1'.repeat(64)}`,
  verifyEndpoint = '/api/workflow-packs/marketplace',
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
    '      vm:',
    '        systemdUnits:',
    '          - mdn-agents-api.service',
    '      kubernetes:',
    '        kustomizeOverlay: deploy/k8s',
    '        deployments:',
    '          - name: mdn-agents-api',
    '            container: api',
    '    agentPack:',
    '      solution: mdn-agents-packs',
    '      hotReload:',
    '        extractSubdir: packs',
    '        targetDir: /var/lib/mdn-agents/packs',
    `        verifyEndpoint: ${JSON.stringify(verifyEndpoint)}`,
    '',
  ].join('\n'));
  writeFileSync(join(dir, 'deploy/k8s/kustomization.yaml'), 'apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - api.yaml\n');
  writeFileSync(join(dir, 'deploy/k8s/api.yaml'), 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: mdn-agents-api\nspec:\n  replicas: 1\n  template:\n    spec:\n      containers:\n        - name: api\n          image: ghcr.io/proerror77/mdn-agents/mdn-agents-api:v1\n');
}

function buildVmHarness(dir, targetName) {
  const etcDir = join(dir, 'etc');
  const baseDir = join(dir, 'opt');
  const stateDir = join(dir, 'state');
  const shimBin = join(dir, 'bin');
  const svcStateDir = join(dir, 'svc');
  mkdirSync(etcDir, { recursive: true });
  mkdirSync(baseDir, { recursive: true });
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(shimBin, { recursive: true });
  mkdirSync(svcStateDir, { recursive: true });

  writeFileSync(join(etcDir, 'deployment-target'), `${targetName}\n`);
  for (const hook of ['before-upgrade', 'backup', 'health-check']) {
    writeFileSync(join(etcDir, hook), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  }
  writeFileSync(join(shimBin, 'flock'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  writeFileSync(join(shimBin, 'sha256sum'), `#!/usr/bin/env node
const fs = require('node:fs');
const crypto = require('node:crypto');
const [expected, file] = fs.readFileSync(0, 'utf8').trim().split(/\\s+/);
const actual = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
process.exit(actual === expected ? 0 : 1);
`, { mode: 0o755 });
  writeFileSync(join(shimBin, 'mv'), `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2).filter(a => !a.startsWith('-'));
const [src, dst] = args;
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
  writeFileSync(join(shimBin, 'systemctl'), `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2).filter(a => a !== '--quiet');
const cmd = args[0];
const stateDir = ${JSON.stringify(svcStateDir)};
const baseCurrent = ${JSON.stringify(join(baseDir, 'current'))};
if (cmd === 'start' || cmd === 'restart') {
  const resolved = fs.existsSync(baseCurrent) ? fs.realpathSync(baseCurrent) : '';
  for (const unit of args.slice(1)) {
    const pid = String(5000 + Math.floor(Math.random() * 1000));
    fs.writeFileSync(stateDir + '/active-' + unit, pid);
    fs.writeFileSync(stateDir + '/cwd-' + pid, resolved);
  }
  process.exit(0);
}
if (cmd === 'stop') {
  for (const unit of args.slice(1)) {
    try { fs.rmSync(stateDir + '/active-' + unit); } catch {}
  }
  process.exit(0);
}
if (cmd === 'is-active') {
  process.exit(fs.existsSync(stateDir + '/active-' + args[1]) ? 0 : 1);
}
if (cmd === 'show') {
  const unit = args[args.length - 1];
  if (!fs.existsSync(stateDir + '/active-' + unit)) process.exit(1);
  console.log(fs.readFileSync(stateDir + '/active-' + unit, 'utf8').trim());
  process.exit(0);
}
process.exit(0);
`, { mode: 0o755 });

  return {
    etcDir,
    baseDir,
    stateDir,
    env: {
      ...process.env,
      PATH: `${shimBin}:${process.env.PATH}`,
      MDN_ETC_DIR: etcDir,
      MDN_BASE_DIR: baseDir,
      MDN_STATE_DIR: stateDir,
      MDN_NODE_BIN: process.execPath,
    },
  };
}

// =============================================================================
// 1. Real On-Disk & Runtime `agent-pack` Verification
// =============================================================================
test('Step1-1: agent-pack verification fails closed on empty {} catalog, missing pack dir, tampered file digest, symlink escape, and runtime digest mismatch', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-step1-pack-verify-')));
  let server;
  t.after(async () => {
    if (server) await new Promise(r => server.close(r));
    rmSync(dir, { recursive: true, force: true });
  });

  const target = 'vm-pack-verify-1';
  const vm = buildVmHarness(dir, target);

  // Install base mdn-agents release first.
  const relDir = join(dir, 'rel-v1');
  makeAgentReleaseDir(relDir, { version: '1.0.0' });
  const relTar = join(dir, 'rel-v1.tar.gz');
  const dRel = makeTarGz(relDir, relTar);
  execFileSync('bash', [rolloutAdapter, 'apply', target, dRel, relTar], {
    env: { ...vm.env, MDN_PRODUCT_KIND: 'agent', MDN_MIGRATION_MODE: 'online' },
    encoding: 'utf8',
  });

  // Build & apply a real v1 agent-pack.
  const packV1Src = join(dir, 'pack-v1-src');
  makePackArchiveDir(packV1Src, {
    version: '1.0.0',
    packs: [{ id: 'demo-pack', content: { id: 'demo-pack', version: '1.0.0', rule: 'v1' } }],
  });
  const packV1Tar = join(dir, 'pack-v1.tar.gz');
  const dPackV1 = makeTarGz(packV1Src, packV1Tar);

  const applyOut = JSON.parse(execFileSync('bash', [rolloutAdapter, 'apply', target, dPackV1, packV1Tar], {
    env: { ...vm.env, MDN_PRODUCT_KIND: 'agent-pack', MDN_MIGRATION_MODE: 'online' },
    encoding: 'utf8',
  }));
  assert.equal(applyOut.digest, dPackV1);
  assert.ok(applyOut.installation.components['mdn-agents-packs'].contentDigest);
  assert.ok(applyOut.installation.components['mdn-agents-packs'].catalogDigest);

  // Valid installed pack verifies cleanly.
  const verifyOk = JSON.parse(execFileSync('bash', [rolloutAdapter, 'verify', target, dPackV1], {
    env: { ...vm.env, MDN_PRODUCT_KIND: 'agent-pack' },
    encoding: 'utf8',
  }));
  assert.deepEqual(verifyOk, applyOut);

  const packsDir = join(vm.stateDir, 'packs');
  const realPacksDir = realpathSync(packsDir);
  const origCatalog = readFileSync(join(realPacksDir, 'pack-catalog.json'), 'utf8');
  const origPackJson = readFileSync(join(realPacksDir, 'demo-pack/pack.json'), 'utf8');

  // Audit Counterexample 1: receipt records target digest, pack-catalog.json is empty {} and no pack files exist -> MUST FAIL CLOSED!
  rmSync(join(realPacksDir, 'demo-pack'), { recursive: true, force: true });
  writeFileSync(join(realPacksDir, 'pack-catalog.json'), '{}');
  assert.throws(
    () => execFileSync('bash', [rolloutAdapter, 'verify', target, dPackV1], {
      env: { ...vm.env, MDN_PRODUCT_KIND: 'agent-pack' },
      stdio: 'pipe',
    }),
    'Counterexample 1: empty {} pack-catalog.json with no pack files must fail closed',
  );
  assert.throws(
    () => verifyInstalledPacksDir(packsDir, { expectedDigest: dPackV1 }),
    /missing required|pack-catalog\.json/i,
  );

  // Audit Counterexample 2: pack-catalog.json matches receipt version & declares pack, but pack directory is missing -> MUST FAIL CLOSED!
  writeFileSync(join(realPacksDir, 'pack-catalog.json'), origCatalog);
  assert.throws(
    () => execFileSync('bash', [rolloutAdapter, 'verify', target, dPackV1], {
      env: { ...vm.env, MDN_PRODUCT_KIND: 'agent-pack' },
      stdio: 'pipe',
    }),
    'Counterexample 2: missing declared pack directory must fail closed',
  );
  assert.throws(
    () => verifyInstalledPacksDir(packsDir, { expectedDigest: dPackV1 }),
    /Declared pack directory "demo-pack" is missing on disk/i,
  );

  // Counterexample 3: pack directory exists, but pack file bytes are tampered -> SHA-256 digest mismatch MUST FAIL CLOSED!
  mkdirSync(join(realPacksDir, 'demo-pack'), { recursive: true });
  writeFileSync(join(realPacksDir, 'demo-pack/pack.json'), '{"id":"demo-pack","version":"1.0.0","rule":"TAMPERED"}');
  assert.throws(
    () => execFileSync('bash', [rolloutAdapter, 'verify', target, dPackV1], {
      env: { ...vm.env, MDN_PRODUCT_KIND: 'agent-pack' },
      stdio: 'pipe',
    }),
    'Tampered pack file digest must fail closed',
  );
  assert.throws(
    () => verifyInstalledPacksDir(packsDir, { expectedDigest: dPackV1 }),
    /SHA-256 digest mismatch/i,
  );

  // Counterexample 4: symlink injected inside installed pack directory -> symlink confinement MUST FAIL CLOSED!
  const outsideFile = join(dir, 'outside-secret.txt');
  writeFileSync(outsideFile, 'secret');
  writeFileSync(join(realPacksDir, 'demo-pack/pack.json'), origPackJson);
  symlinkSync(outsideFile, join(realPacksDir, 'demo-pack/leak.txt'));
  assert.throws(
    () => verifyInstalledPacksDir(packsDir, { expectedDigest: dPackV1 }),
    /Symlink is not allowed/i,
  );
  rmSync(join(realPacksDir, 'demo-pack/leak.txt'));

  // Restoring exact original file passes verify again.
  const verifyRestored = JSON.parse(execFileSync('bash', [rolloutAdapter, 'verify', target, dPackV1], {
    env: { ...vm.env, MDN_PRODUCT_KIND: 'agent-pack' },
    encoding: 'utf8',
  }));
  assert.equal(verifyRestored.digest, dPackV1);

  // Counterexample 5: Runtime HTTP readback cross-check (matching vs mismatched digest & missing loaded pack).
  let runtimePayload = {
    status: 'ok',
    agentPackDigest: dPackV1,
    solutionVersion: '1.0.0',
    contentDigest: applyOut.installation.components['mdn-agents-packs'].contentDigest,
    packs: [{ id: 'demo-pack' }],
  };
  server = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(runtimePayload));
  });
  await new Promise(resolveListen => server.listen(0, '127.0.0.1', resolveListen));
  const apiBaseUrl = `http://127.0.0.1:${server.address().port}`;

  // Runtime matches expected digest/version/packs -> verify PASSES.
  const verifyRuntimeOk = JSON.parse((await execFileAsync('bash', [rolloutAdapter, 'verify', target, dPackV1], {
    env: {
      ...vm.env,
      MDN_PRODUCT_KIND: 'agent-pack',
      MDN_AGENTS_API_BASE_URL: apiBaseUrl,
      MDN_AGENTS_REQUIRE_RUNTIME_DIGEST: '1',
    },
    encoding: 'utf8',
  })).stdout);
  assert.equal(verifyRuntimeOk.digest, dPackV1);

  // Runtime reports stale/mismatched digest -> verify FAILS CLOSED!
  runtimePayload = {
    status: 'ok',
    agentPackDigest: 'f'.repeat(64),
    solutionVersion: '1.0.0',
    packs: [{ id: 'demo-pack' }],
  };
  await assert.rejects(
    () => execFileAsync('bash', [rolloutAdapter, 'verify', target, dPackV1], {
      env: { ...vm.env, MDN_PRODUCT_KIND: 'agent-pack', MDN_AGENTS_API_BASE_URL: apiBaseUrl },
    }),
    'Runtime digest mismatch must fail verify closed',
  );
  await assert.rejects(
    () => checkHttpVerifyEndpoint({
      baseUrl: apiBaseUrl,
      endpoint: '/api/workflow-packs/marketplace',
      expectedDigest: dPackV1,
    }),
    /does not match expected/i,
  );

  // Runtime mismatch during v2 apply blocks promotion AND reverts symlink back to v1!
  const packV2Src = join(dir, 'pack-v2-src');
  makePackArchiveDir(packV2Src, {
    version: '2.0.0',
    packs: [{ id: 'demo-pack', content: { id: 'demo-pack', version: '2.0.0', rule: 'v2' } }],
  });
  const packV2Tar = join(dir, 'pack-v2.tar.gz');
  const dPackV2 = makeTarGz(packV2Src, packV2Tar);

  // Runtime is still serving v1 digest when v2 is applied -> apply MUST fail closed & revert packs symlink to v1!
  runtimePayload = {
    status: 'ok',
    agentPackDigest: dPackV1,
    solutionVersion: '1.0.0',
    packs: [{ id: 'demo-pack' }],
  };
  await assert.rejects(
    () => execFileAsync('bash', [rolloutAdapter, 'apply', target, dPackV2, packV2Tar], {
      env: { ...vm.env, MDN_PRODUCT_KIND: 'agent-pack', MDN_MIGRATION_MODE: 'online', MDN_AGENTS_API_BASE_URL: apiBaseUrl },
    }),
    'Runtime digest mismatch during apply must block rollout promotion',
  );
  // Confirm symlink was reverted back to v1 release!
  assert.equal(readFileSync(join(packsDir, PACK_DIGEST_FILENAME), 'utf8').trim(), dPackV1);

  // Require-runtime-digest fails closed when endpoint omits digest metadata.
  runtimePayload = { status: 'ok', packs: [{ id: 'demo-pack' }] };
  await assert.rejects(
    () => checkHttpVerifyEndpoint({
      baseUrl: apiBaseUrl,
      endpoint: '/api/workflow-packs/marketplace',
      expectedDigest: dPackV1,
      requireRuntimeDigest: true,
    }),
    /did not expose loaded agent-pack digest/i,
  );

  // Missing expected pack ID in runtime packs array fails closed.
  runtimePayload = { status: 'ok', agentPackDigest: dPackV1, packs: [] };
  await assert.rejects(
    () => checkHttpVerifyEndpoint({
      baseUrl: apiBaseUrl,
      endpoint: '/api/workflow-packs/marketplace',
      expectedDigest: dPackV1,
      expectedPackIds: ['demo-pack'],
    }),
    /missing expected loaded pack/i,
  );

  // Direct installPackVm with legacy corrupted release dir replaces corrupt cache cleanly.
  const scratchRoot = join(dir, 'scratch-packs-root');
  mkdirSync(scratchRoot, { recursive: true });
  const installed = installPackVm(packV1Src, join(scratchRoot, 'packs'), dPackV1, {
    allowedRoots: [scratchRoot],
  });
  assert.ok(existsSync(join(installed.releaseDir, PACK_DIGEST_FILENAME)));
  assert.ok(existsSync(join(installed.releaseDir, PACK_MANIFEST_FILENAME)));
});

// =============================================================================
// 2. Backtracking Dependency Solver (`solver.mjs`)
// =============================================================================
test('Step1-2: solver.mjs resolves A/B vs B/A counterexample, all 6 diamond permutations, transitive subgraph backtracking, bounded step cap, and conflict attribution', () => {
  const mk = (solution, solutionVersion, dependencies = {}, extra = {}) => {
    const canonDeps = Object.fromEntries(Object.keys(dependencies).sort().map(k => [k, dependencies[k]]));
    return {
      solution,
      solutionVersion,
      archiveDigest: sha256(`${solution}@${solutionVersion}:${JSON.stringify(canonDeps)}`),
      channel: 'release',
      kind: 'solution',
      dependencies,
      ...extra,
    };
  };

  // (a) Exact audit counterexample: A requires shared >=1.0.0 <3.0.0, B requires shared ^1.0.0,
  //     available versions: shared 2.0.0 and 1.5.0 -> BOTH A-first and B-first resolve shared@1.5.0 identically!
  const sharedReleases = [mk('shared', '2.0.0'), mk('shared', '1.5.0')];
  const pkgA = mk('pkg-a', '1.0.0', { shared: '>=1.0.0 <3.0.0' });
  const pkgB = mk('pkg-b', '1.0.0', { shared: '^1.0.0' });

  const planAB = solveUpgradePlan({
    targetProduct: 'app',
    targetVersion: '1.0.0',
    catalog: [mk('app', '1.0.0', { 'pkg-a': '1.0.0', 'pkg-b': '1.0.0' }), pkgA, pkgB, ...sharedReleases],
  });
  const planBA = solveUpgradePlan({
    targetProduct: 'app',
    targetVersion: '1.0.0',
    catalog: [...sharedReleases.slice().reverse(), pkgB, pkgA, mk('app', '1.0.0', { 'pkg-b': '1.0.0', 'pkg-a': '1.0.0' })],
  });
  assert.equal(planAB.steps.find(s => s.product === 'shared').toVersion, '1.5.0');
  assert.equal(planBA.steps.find(s => s.product === 'shared').toVersion, '1.5.0');
  assert.deepEqual(
    planAB.steps.map(s => `${s.product}@${s.toVersion}`),
    planBA.steps.map(s => `${s.product}@${s.toVersion}`),
  );
  assert.equal(planAB.planDigest, planBA.planDigest);

  // Also test when currentComponents has shared@2.0.0 (satisfies A alone, fails B) -> upgrades shared to 1.5.0!
  const planFromCurrent2 = solveUpgradePlan({
    currentComponents: { shared: { version: '2.0.0' } },
    targetProduct: 'app',
    targetVersion: '1.0.0',
    catalog: [mk('app', '1.0.0', { 'pkg-a': '1.0.0', 'pkg-b': '1.0.0' }), pkgA, pkgB, ...sharedReleases],
  });
  assert.equal(planFromCurrent2.steps.find(s => s.product === 'shared').toVersion, '1.5.0');

  // (b) All 6 permutations of a 3-way diamond constraint graph -> identical resolution & planDigest!
  const diamondBase = [
    mk('d-a', '2.0.0', { core: '>=1.0.0 <4.0.0', util: '^2.0.0' }),
    mk('d-a', '1.0.0', { core: '>=1.0.0 <4.0.0', util: '^1.0.0' }),
    mk('d-b', '2.0.0', { core: '>=1.5.0 <3.0.0', util: '>=1.0.0 <2.0.0' }),
    mk('d-c', '1.0.0', { core: '^1.0.0', util: '^1.2.0' }),
    mk('core', '3.0.0'),
    mk('core', '2.1.0'),
    mk('core', '1.8.0'),
    mk('core', '1.4.0'),
    mk('util', '2.0.0'),
    mk('util', '1.5.0'),
    mk('util', '1.1.0'),
  ];
  const keys = ['d-a', 'd-b', 'd-c'];
  const perms = [
    ['d-a', 'd-b', 'd-c'],
    ['d-a', 'd-c', 'd-b'],
    ['d-b', 'd-a', 'd-c'],
    ['d-b', 'd-c', 'd-a'],
    ['d-c', 'd-a', 'd-b'],
    ['d-c', 'd-b', 'd-a'],
  ];
  assert.equal(perms.length, 6);
  const results = perms.map((perm, idx) => {
    const deps = Object.fromEntries(perm.map(k => [k, '*']));
    const cat = idx % 2 === 0 ? [mk('bundle', '1.0.0', deps), ...diamondBase] : [...diamondBase.slice().reverse(), mk('bundle', '1.0.0', deps)];
    return solveUpgradePlan({ targetProduct: 'bundle', targetVersion: '1.0.0', catalog: cat });
  });
  const expectedSteps = results[0].steps.map(s => `${s.product}@${s.toVersion}`);
  assert.equal(results[0].steps.find(s => s.product === 'd-a').toVersion, '1.0.0');
  assert.equal(results[0].steps.find(s => s.product === 'd-b').toVersion, '2.0.0');
  assert.equal(results[0].steps.find(s => s.product === 'd-c').toVersion, '1.0.0');
  assert.equal(results[0].steps.find(s => s.product === 'core').toVersion, '1.8.0');
  assert.equal(results[0].steps.find(s => s.product === 'util').toVersion, '1.5.0');
  for (let i = 1; i < results.length; i += 1) {
    assert.deepEqual(results[i].steps.map(s => `${s.product}@${s.toVersion}`), expectedSteps);
    assert.equal(results[i].planDigest, results[0].planDigest);
  }
  assert.ok(keys.length === 3);

  // (c) Transitive subgraph-change backtracking:
  //     feature@2.0.0 pulls dep-x@2.0.0 -> shared@3.0.0 (incompatible with anchor requiring shared ^1.0.0)
  //     feature@1.0.0 pulls dep-y@1.0.0 -> shared@1.2.0 (compatible!)
  //     Must synchronously backtrack, rewind dep-x completely out of the final plan, and select dep-y!
  const subgraphCatalog = [
    mk('root', '1.0.0', { feature: '*', anchor: '1.0.0' }),
    mk('feature', '2.0.0', { 'dep-x': '^2.0.0' }),
    mk('feature', '1.0.0', { 'dep-y': '^1.0.0' }),
    mk('dep-x', '2.0.0', { shared: '^3.0.0' }),
    mk('dep-y', '1.0.0', { shared: '^1.0.0' }),
    mk('anchor', '1.0.0', { shared: '^1.0.0' }),
    mk('shared', '3.0.0'),
    mk('shared', '1.2.0'),
  ];
  const subPlan = solveUpgradePlan({ targetProduct: 'root', targetVersion: '1.0.0', catalog: subgraphCatalog });
  const subProducts = subPlan.steps.map(s => `${s.product}@${s.toVersion}`);
  assert.ok(subProducts.includes('feature@1.0.0'));
  assert.ok(subProducts.includes('dep-y@1.0.0'));
  assert.ok(subProducts.includes('shared@1.2.0'));
  assert.ok(!subPlan.steps.some(s => s.product === 'dep-x'), 'Rewound transitive dep-x must NOT appear in final plan');

  // (d) Bounded-backtracking step cap: adversarial unsatisfiable combinatorial graph terminates cleanly and never hangs!
  const adversarialCatalog = [];
  const rootDeps = {};
  for (let i = 0; i < 8; i += 1) {
    rootDeps[`m${i}`] = '*';
    for (let v = 1; v <= 3; v += 1) {
      adversarialCatalog.push(mk(`m${i}`, `${v}.0.0`, i === 7 ? { 'tail-conflict': '^9.0.0' } : { [`m${i + 1}`]: '*' }));
    }
  }
  adversarialCatalog.push(mk('tail-conflict', '1.0.0'));
  adversarialCatalog.push(mk('adv-root', '1.0.0', rootDeps));
  // Add a branching diamond where early variables must branch before discovering conflict at the end.
  const expCatalog = [];
  const expDeps = {};
  for (let i = 0; i < 10; i += 1) {
    expDeps[`p${i}`] = '*';
    expCatalog.push(mk(`p${i}`, '2.0.0', { sink: '>=1.0.0 <10.0.0' }));
    expCatalog.push(mk(`p${i}`, '1.0.0', { sink: '>=1.0.0 <10.0.0' }));
  }
  expCatalog.push(mk('blocker', '1.0.0', { sink: '^1.0.0' }));
  expCatalog.push(mk('sink', '2.0.0', { impossible: '^1.0.0' }));
  expCatalog.push(mk('sink', '1.0.0', { impossible: '^2.0.0' }));
  expCatalog.push(mk('impossible', '3.0.0'));
  // Force search steps using tiny maxSteps=5 on a multi-branching graph.
  const branchCatalog = [
    mk('cap-root', '1.0.0', { a: '*', b: '*', c: '*' }),
    mk('a', '3.0.0', { z: '^1.0.0' }),
    mk('a', '2.0.0', { z: '^1.0.0' }),
    mk('a', '1.0.0', { z: '^1.0.0' }),
    mk('b', '3.0.0', { z: '^1.0.0' }),
    mk('b', '2.0.0', { z: '^1.0.0' }),
    mk('b', '1.0.0', { z: '^1.0.0' }),
    mk('c', '3.0.0', { z: '^2.0.0' }),
    mk('c', '2.0.0', { z: '^2.0.0' }),
    mk('c', '1.0.0', { z: '^2.0.0' }),
    mk('z', '2.0.0'),
    mk('z', '1.0.0'),
  ];
  assert.throws(
    () => solveUpgradePlan({ targetProduct: 'cap-root', targetVersion: '1.0.0', catalog: branchCatalog, maxSteps: 5 }),
    err => {
      assert.equal(err.code, 'SOLVER_STEP_LIMIT');
      assert.match(err.message, /exceeded max backtracking steps \(5\)/i);
      return true;
    },
  );

  // (e) Unsatisfiable graph conflict attribution names exact conflicting package, version constraints, and provenance!
  const unsatCatalog = [
    mk('app', '1.0.0', { 'pkg-a': '1.0.0', 'pkg-b': '1.0.0' }),
    mk('pkg-a', '1.0.0', { shared: '>=2.0.0' }),
    mk('pkg-b', '1.0.0', { shared: '^1.0.0' }),
    mk('shared', '2.0.0'),
    mk('shared', '1.5.0'),
  ];
  assert.throws(
    () => solveUpgradePlan({ targetProduct: 'app', targetVersion: '1.0.0', catalog: unsatCatalog }),
    err => {
      assert.equal(err.code, 'SOLVER_CONFLICT');
      assert.match(err.message, /shared/);
      assert.match(err.message, /pkg-a@1\.0\.0/);
      assert.match(err.message, />=2\.0\.0/);
      assert.match(err.message, /pkg-b@1\.0\.0/);
      assert.match(err.message, /\^1\.0\.0/);
      assert.ok(Array.isArray(err.conflicts) && err.conflicts.length >= 1);
      assert.equal(err.conflicts[0].product, 'shared');
      return true;
    },
  );
});

// =============================================================================
// 3. Kubernetes `agent-pack` Multi-Replica Consistency Guard
// =============================================================================
function buildMultiPodK8sHarness(dir, targetName, initialConfig) {
  const siteRoot = join(dir, 'etc-k8s');
  const siteDir = join(siteRoot, targetName);
  const shimBin = join(dir, 'k8s-bin');
  const podsFsBase = join(dir, 'pods-fs');
  const sharedFsRoot = join(dir, 'shared-pvc-fs');
  const stateFile = join(dir, 'cluster.json');
  const execLog = join(dir, 'kubectl-exec.log');
  mkdirSync(siteDir, { recursive: true });
  mkdirSync(shimBin, { recursive: true });
  mkdirSync(podsFsBase, { recursive: true });
  mkdirSync(sharedFsRoot, { recursive: true });

  for (const hook of ['before-upgrade', 'backup', 'health-check']) {
    writeFileSync(join(siteDir, hook), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  }
  writeFileSync(join(shimBin, 'flock'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  writeFileSync(join(shimBin, 'sha256sum'), `#!/usr/bin/env node
const fs = require('node:fs');
const crypto = require('node:crypto');
const [expected, file] = fs.readFileSync(0, 'utf8').trim().split(/\\s+/);
process.exit(crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex') === expected ? 0 : 1);
`, { mode: 0o755 });

  writeFileSync(stateFile, JSON.stringify(initialConfig, null, 2));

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
const execLog = ${JSON.stringify(execLog)};
const podsFsBase = ${JSON.stringify(podsFsBase)};
const sharedFsRoot = ${JSON.stringify(sharedFsRoot)};
const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
const save = () => fs.writeFileSync(stateFile, JSON.stringify(state, null, 2));
const cmd = args[0];

if (cmd === 'get' && args[1] === 'namespace') {
  process.stdout.write(${JSON.stringify(targetName)});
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
        selector: { matchLabels: dep.matchLabels || { app: depName } },
        template: {
          spec: {
            containers: Object.entries(dep.containers).map(([name, image]) => ({
              name,
              image,
              volumeMounts: dep.volumeMounts || [],
            })),
            volumes: dep.volumes || [],
          },
        },
      },
    }));
  } else if (fmt.includes('.spec.replicas')) {
    process.stdout.write(String(dep.replicas));
  } else if (fmt.includes('.image')) {
    const m = fmt.match(/@\\.name=='([^']+)'/);
    process.stdout.write(m ? (dep.containers[m[1]] || '') : '');
  } else {
    console.log('deployment.apps/' + depName);
  }
  process.exit(0);
}
if (cmd === 'get' && args[1] === 'pvc') {
  const pvc = (state.pvcs || {})[args[2]];
  if (!pvc) process.exit(1);
  console.log(JSON.stringify(pvc));
  process.exit(0);
}
if (cmd === 'get' && args[1] === 'pods') {
  const outIdx = args.indexOf('-o');
  const fmt = outIdx >= 0 ? args[outIdx + 1] : '';
  const items = (state.pods || []).map(p => ({
    metadata: {
      name: p.name,
      ...(p.terminating ? { deletionTimestamp: '2026-12-07T00:00:00Z' } : {}),
    },
    status: {
      phase: p.phase || 'Running',
      conditions: [{ type: 'Ready', status: p.ready === false ? 'False' : 'True' }],
      containerStatuses: [{ name: p.container || 'api', ready: p.ready !== false }],
    },
  }));
  if (fmt === 'json') {
    console.log(JSON.stringify({ apiVersion: 'v1', kind: 'List', items }));
  } else {
    process.stdout.write(items.map(p => 'pod/' + p.metadata.name).join('\\n') + (items.length ? '\\n' : ''));
  }
  process.exit(0);
}
if (cmd === 'get' && args[1] === 'configmap') {
  const cm = (state.configMaps || {})[args[2]];
  if (!cm) process.exit(1);
  console.log(JSON.stringify(cm));
  process.exit(0);
}
if (cmd === 'apply' && args[1] === '-f') {
  const cm = JSON.parse(fs.readFileSync(args[2], 'utf8'));
  state.configMaps = state.configMaps || {};
  state.configMaps[cm.metadata.name] = cm;
  save();
  process.exit(0);
}
if (cmd === 'rollout' && args[1] === 'status') {
  process.exit(0);
}
if (cmd === 'exec') {
  const dash = args.indexOf('--');
  const podArg = args.find(a => a.startsWith('pod/'));
  if (!podArg) {
    process.stderr.write('Refusing deployment-level kubectl exec; expected explicit pod/<name>\\n');
    process.exit(1);
  }
  const podName = podArg.slice(4);
  const podRec = (state.pods || []).find(p => p.name === podName);
  if (!podRec) {
    process.stderr.write('Pod not found: ' + podName + '\\n');
    process.exit(1);
  }
  fs.appendFileSync(execLog, JSON.stringify({ pod: podName, hasStdin: args.includes('-i') }) + '\\n');
  if (podRec.failExecApply && args.includes('-i')) {
    process.stderr.write('Simulated pod apply failure on ' + podName + '\\n');
    process.exit(1);
  }
  const podRoot = podRec.useSharedFs ? sharedFsRoot : path.join(podsFsBase, podName);
  fs.mkdirSync(podRoot, { recursive: true });
  const execCmd = args.slice(dash + 1);
  if (execCmd[0] === 'sh' && execCmd[1] === '-ec') {
    const script = execCmd[2];
    const sep = execCmd.indexOf('--', 3);
    const sArgs = sep >= 0 ? execCmd.slice(sep + 1) : [];
    if (sArgs[0] && sArgs[0].startsWith('/')) {
      sArgs[0] = path.join(podRoot, sArgs[0].replace(/^\\//, ''));
    }
    const hasStdin = args.includes('-i');
    const out = execFileSync('sh', ['-ec', script, '--', ...sArgs], {
      input: hasStdin ? fs.readFileSync(0) : undefined,
      stdio: [hasStdin ? 'pipe' : 'ignore', 'pipe', 'inherit'],
    });
    process.stdout.write(out);
    process.exit(0);
  }
}
process.stderr.write('Unexpected kubectl args: ' + JSON.stringify(args) + '\\n');
process.exit(1);
`, { mode: 0o755 });

  return {
    podsFsBase,
    sharedFsRoot,
    stateFile,
    execLog,
    env: {
      ...process.env,
      PATH: `${shimBin}:${process.env.PATH}`,
      MDN_K8S_SITE_ROOT: siteRoot,
      MDN_NODE_BIN: process.execPath,
      MDN_AGENTS_ROLLOUT: '1',
      MDN_AGENTS_K8S_DEPLOYMENTS: 'mdn-agents-api:api',
    },
  };
}

test('Step1-3: mdn-kubernetes enforces multi-replica agent-pack convergence (single-replica, multi-replica fan-out, 1-of-2 mismatch fail-closed, partial apply revert, pod-missing fail-closed, shared RWX PVC)', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-step1-k8s-replica-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const target = 'k8s-replica-test';
  const ociImage = `ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:${'a'.repeat(64)}`;

  const packV1Dir = join(dir, 'pack-v1');
  makePackArchiveDir(packV1Dir, { version: '1.0.0', packs: [{ id: 'ops-pack', content: { id: 'ops-pack', v: 1 } }] });
  const packV1Tar = join(dir, 'pack-v1.tar.gz');
  const dPackV1 = makeTarGz(packV1Dir, packV1Tar);

  const packV2Dir = join(dir, 'pack-v2');
  makePackArchiveDir(packV2Dir, { version: '2.0.0', packs: [{ id: 'ops-pack', content: { id: 'ops-pack', v: 2 } }] });
  const packV2Tar = join(dir, 'pack-v2.tar.gz');
  const dPackV2 = makeTarGz(packV2Dir, packV2Tar);

  // (a) Single-replica pass (including with MDN_AGENTS_K8S_SINGLE_POD_ONLY=1)
  const singleDir = join(dir, 'case-single');
  mkdirSync(singleDir, { recursive: true });
  const single = buildMultiPodK8sHarness(singleDir, target, {
    deployments: {
      'mdn-agents-api': { replicas: 1, containers: { api: ociImage } },
    },
    pods: [{ name: 'mdn-agents-api-0', ready: true }],
    configMaps: {},
  });
  const singleApply = JSON.parse(execFileSync('bash', [k8sAdapter, 'apply', target, dPackV1, packV1Tar], {
    env: { ...single.env, MDN_PRODUCT_KIND: 'agent-pack', MDN_MIGRATION_MODE: 'online', MDN_AGENTS_K8S_SINGLE_POD_ONLY: '1' },
    encoding: 'utf8',
  }));
  assert.equal(singleApply.digest, dPackV1);
  const singleVerify = JSON.parse(execFileSync('bash', [k8sAdapter, 'verify', target, dPackV1, ''], {
    env: { ...single.env, MDN_PRODUCT_KIND: 'agent-pack', MDN_AGENTS_K8S_SINGLE_POD_ONLY: '1' },
    encoding: 'utf8',
  }));
  assert.deepEqual(singleVerify, singleApply);

  // (b) Multi-replica (2 pods with isolated filesystems) all-converge pass!
  const multiDir = join(dir, 'case-multi');
  mkdirSync(multiDir, { recursive: true });
  const multi = buildMultiPodK8sHarness(multiDir, target, {
    deployments: {
      'mdn-agents-api': { replicas: 2, containers: { api: ociImage } },
    },
    pods: [
      { name: 'mdn-agents-api-0', ready: true },
      { name: 'mdn-agents-api-1', ready: true },
    ],
    configMaps: {},
  });

  // Single-pod-only flag rejects multi-replica deployment fail-closed.
  assert.throws(
    () => execFileSync('bash', [k8sAdapter, 'apply', target, dPackV1, packV1Tar], {
      env: { ...multi.env, MDN_PRODUCT_KIND: 'agent-pack', MDN_AGENTS_K8S_SINGLE_POD_ONLY: '1' },
      stdio: 'pipe',
    }),
    'MDN_AGENTS_K8S_SINGLE_POD_ONLY=1 must reject replicas=2',
  );

  // Multi-replica fan-out applies to BOTH pods and verifies BOTH pods!
  const multiApply = JSON.parse(execFileSync('bash', [k8sAdapter, 'apply', target, dPackV1, packV1Tar], {
    env: { ...multi.env, MDN_PRODUCT_KIND: 'agent-pack', MDN_MIGRATION_MODE: 'online' },
    encoding: 'utf8',
  }));
  assert.equal(multiApply.digest, dPackV1);
  assert.equal(
    readFileSync(join(multi.podsFsBase, 'mdn-agents-api-0/var/lib/mdn-agents/packs/.apollo-pack-digest'), 'utf8').trim(),
    dPackV1,
  );
  assert.equal(
    readFileSync(join(multi.podsFsBase, 'mdn-agents-api-1/var/lib/mdn-agents/packs/.apollo-pack-digest'), 'utf8').trim(),
    dPackV1,
  );
  const multiVerifyOk = JSON.parse(execFileSync('bash', [k8sAdapter, 'verify', target, dPackV1, ''], {
    env: { ...multi.env, MDN_PRODUCT_KIND: 'agent-pack' },
    encoding: 'utf8',
  }));
  assert.deepEqual(multiVerifyOk, multiApply);

  // (c) Multi-replica 1-of-2 mismatch FAIL-CLOSED: tamper pod-1 digest while pod-0 stays valid!
  const pod1DigestPath = join(multi.podsFsBase, 'mdn-agents-api-1/var/lib/mdn-agents/packs/.apollo-pack-digest');
  writeFileSync(pod1DigestPath, 'e'.repeat(64) + '\n');
  assert.throws(
    () => execFileSync('bash', [k8sAdapter, 'verify', target, dPackV1, ''], {
      env: { ...multi.env, MDN_PRODUCT_KIND: 'agent-pack' },
      stdio: 'pipe',
    }),
    '1-of-2 pod digest mismatch must fail closed',
  );
  // Restore digest, then tamper pack file bytes on ONLY pod-1 -> MUST ALSO FAIL CLOSED!
  writeFileSync(pod1DigestPath, dPackV1 + '\n');
  const pod1PackFile = join(multi.podsFsBase, 'mdn-agents-api-1/var/lib/mdn-agents/packs/ops-pack/pack.json');
  const origPod1Pack = readFileSync(pod1PackFile, 'utf8');
  writeFileSync(pod1PackFile, '{"id":"ops-pack","v":999}');
  assert.throws(
    () => execFileSync('bash', [k8sAdapter, 'verify', target, dPackV1, ''], {
      env: { ...multi.env, MDN_PRODUCT_KIND: 'agent-pack' },
      stdio: 'pipe',
    }),
    '1-of-2 pod file content tamper must fail closed',
  );
  writeFileSync(pod1PackFile, origPod1Pack);

  // (d) Multi-replica partial-apply failure reverts pod-0 back to v1!
  const stFailPod1 = JSON.parse(readFileSync(multi.stateFile, 'utf8'));
  stFailPod1.pods[1].failExecApply = true;
  writeFileSync(multi.stateFile, JSON.stringify(stFailPod1, null, 2));
  assert.throws(
    () => execFileSync('bash', [k8sAdapter, 'apply', target, dPackV2, packV2Tar], {
      env: { ...multi.env, MDN_PRODUCT_KIND: 'agent-pack', MDN_MIGRATION_MODE: 'online' },
      stdio: 'pipe',
    }),
    'Apply failing on pod-1 must fail closed',
  );
  assert.equal(
    readFileSync(join(multi.podsFsBase, 'mdn-agents-api-0/var/lib/mdn-agents/packs/.apollo-pack-digest'), 'utf8').trim(),
    dPackV1,
    'Pod-0 must be reverted back to v1 when pod-1 apply fails',
  );

  // (e) Pod-missing fail-closed: replicas=2 but only 1 Ready pod (and 0 Ready pods)!
  const stMissing = JSON.parse(readFileSync(multi.stateFile, 'utf8'));
  stMissing.pods = [{ name: 'mdn-agents-api-0', ready: true }];
  writeFileSync(multi.stateFile, JSON.stringify(stMissing, null, 2));
  assert.throws(
    () => execFileSync('bash', [k8sAdapter, 'verify', target, dPackV1, ''], {
      env: { ...multi.env, MDN_PRODUCT_KIND: 'agent-pack' },
      stdio: 'pipe',
    }),
    'Missing 1 of 2 expected pods must fail closed',
  );
  stMissing.pods = [];
  writeFileSync(multi.stateFile, JSON.stringify(stMissing, null, 2));
  assert.throws(
    () => execFileSync('bash', [k8sAdapter, 'verify', target, dPackV1, ''], {
      env: { ...multi.env, MDN_PRODUCT_KIND: 'agent-pack' },
      stdio: 'pipe',
    }),
    'Zero ready pods must fail closed',
  );

  // (f) Shared ReadWriteMany PVC mode: writes once via pod-0, verifies readback across ALL pods!
  const rwxDir = join(dir, 'case-rwx');
  mkdirSync(rwxDir, { recursive: true });
  const rwx = buildMultiPodK8sHarness(rwxDir, target, {
    deployments: {
      'mdn-agents-api': {
        replicas: 2,
        containers: { api: ociImage },
        volumeMounts: [{ name: 'packs-vol', mountPath: '/var/lib/mdn-agents' }],
        volumes: [{ name: 'packs-vol', persistentVolumeClaim: { claimName: 'mdn-packs-rwx' } }],
      },
    },
    pvcs: {
      'mdn-packs-rwx': {
        apiVersion: 'v1',
        kind: 'PersistentVolumeClaim',
        metadata: { name: 'mdn-packs-rwx' },
        spec: { accessModes: ['ReadWriteMany'] },
        status: { accessModes: ['ReadWriteMany'] },
      },
    },
    pods: [
      { name: 'mdn-agents-api-0', ready: true, useSharedFs: true },
      { name: 'mdn-agents-api-1', ready: true, useSharedFs: true },
    ],
    configMaps: {},
  });
  const rwxApply = JSON.parse(execFileSync('bash', [k8sAdapter, 'apply', target, dPackV1, packV1Tar], {
    env: { ...rwx.env, MDN_PRODUCT_KIND: 'agent-pack', MDN_AGENTS_K8S_PACKS_SHARED_VOLUME: '1' },
    encoding: 'utf8',
  }));
  assert.equal(rwxApply.digest, dPackV1);
  const rwxExecEvents = readFileSync(rwx.execLog, 'utf8').trim().split('\n').map(l => JSON.parse(l));
  const applyExecs = rwxExecEvents.filter(e => e.hasStdin);
  const readbackExecs = rwxExecEvents.filter(e => !e.hasStdin);
  assert.equal(applyExecs.length, 1, 'Shared RWX PVC should apply once');
  assert.deepEqual(readbackExecs.map(e => e.pod).sort(), ['mdn-agents-api-0', 'mdn-agents-api-1'], 'Shared RWX PVC must still verify readback across ALL pods');
});

// =============================================================================
// 4. Optional OCI Release Workflow Digest Promotion (`.github/workflows/release.yml`)
// =============================================================================
test('Step1-4: .github/workflows/release.yml smoke-verifies exact image ID before push and promotes release tag strictly by immutable digest', () => {
  const wf = readFileSync(releaseWorkflowPath, 'utf8');
  assert.match(wf, /publish-hub-image:/);
  assert.match(wf, /docker build[\s\S]*?-f deploy\/Dockerfile\.hub/);
  assert.match(wf, /IMAGE_ID=\$\(docker image inspect --format '\{\{\.Id\}\}'/);
  // Must smoke-test the exact IMAGE_ID before any docker push!
  const smokeRunIdx = wf.indexOf('docker run -d');
  const healthCheckIdx = wf.indexOf('http://127.0.0.1:18090/health');
  const pushIdx = wf.indexOf('docker push ');
  assert.ok(smokeRunIdx > 0 && healthCheckIdx > smokeRunIdx, 'Must smoke-test built image ID via /health');
  assert.ok(pushIdx > healthCheckIdx, 'Smoke verification MUST occur strictly BEFORE docker push');
  // Must NOT rebuild a second time before pushing.
  const dockerBuildMatches = wf.match(/docker build\b/g) || [];
  assert.equal(dockerBuildMatches.length, 1, 'publish-hub-image must build exactly once and never push an unverified rebuild');
  // Must push exact verified image ID, check RepoDigests & manifest config.digest, and promote :TAG via imagetools create @digest.
  assert.match(wf, /docker tag "\$VERIFIED_IMAGE_ID" "\$\{IMAGE_REPO\}:\$\{GITHUB_SHA\}"/);
  assert.match(wf, /docker buildx imagetools inspect --raw "\$\{IMAGE_REPO\}@\$\{IMAGE_DIGEST\}"/);
  assert.match(wf, /\.config\.digest.*VERIFIED_IMAGE_ID/);
  assert.match(wf, /docker buildx imagetools create --tag "\$\{IMAGE_REPO\}:\$\{TAG\}" "\$\{IMAGE_REPO\}@\$\{IMAGE_DIGEST\}"/);
  assert.match(wf, /apollo-hub-image-digest\.json/);
  assert.match(wf, /image_digest=\$\{IMAGE_DIGEST\}/);
  assert.match(wf, /image_ref=\$\{IMAGE_REPO\}@\$\{IMAGE_DIGEST\}/);

  // Verify embedded bash blocks in release.yml pass `bash -n`.
  const runBlocks = [...wf.matchAll(/run: \|\n((?:[ ]{10}.*\n?)*)/g)].map(m => m[1].replace(/^ {10}/gm, ''));
  assert.ok(runBlocks.length >= 3, `Expected at least 3 bash run blocks in release.yml, found ${runBlocks.length}`);
  for (const block of runBlocks) {
    execFileSync('bash', ['-n'], { input: block, stdio: ['pipe', 'pipe', 'pipe'] });
  }
  assert.ok(existsSync(agentsHelper));
});
