import { testDatabase } from './postgres.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

import { createApolloHubServer } from '../hub.mjs';
import { compareSemver, parseSemver, satisfiesRange } from '../semver.mjs';
import { solveUpgradePlan } from '../solver.mjs';
import { parseSimpleYaml, parseReleaseDescriptor, prepareK8sOverlay } from '../adapters/agents-descriptor.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const rolloutAdapter = join(repoRoot, 'adapters/vm/mdn-rollout');
const k8sAdapter = join(repoRoot, 'kubernetes/mdn-kubernetes');
const rustSpokeBin = join(repoRoot, 'spoke-rs/target/debug/apollo-spoke');

const mandoforgeDir = resolve(process.env.MDN_AGENTS_REPO || join(repoRoot, '../mandoforge'));
const packScriptPath = join(mandoforgeDir, 'scripts/pack-apollo-release.mjs');
const optionalLocalPacker = process.env.CI !== 'true' && process.env.MDN_AGENTS_REPO === undefined;

function nextPatch(version) {
  const parsed = parseSemver(version);
  assert.ok(parsed, `Expected a semver release from MDN-Agents, got ${version}`);
  return `${parsed.major}.${parsed.minor}.${parsed.patch + 1}`;
}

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

async function uploadAndRegisterCatalog(hubUrl, adminToken, outDir, catalog) {
  const authHeaders = { authorization: `Bearer ${adminToken}`, connection: 'close' };
  for (const rel of catalog.releases) {
    const archiveBytes = readFileSync(join(outDir, rel.archiveFile));
    const putRes = await fetch(`${hubUrl}${rel.artifactUploadPath}`, {
      method: 'PUT',
      headers: authHeaders,
      body: archiveBytes,
    });
    assert.ok(putRes.ok, `Artifact PUT failed for ${rel.solution}: ${await putRes.text()}`);

    const regRes = await fetch(`${hubUrl}/api/v1/releases`, {
      method: 'POST',
      headers: { ...authHeaders, 'content-type': 'application/json' },
      body: JSON.stringify(rel.hubRegistration),
    });
    assert.equal(regRes.status, 201, `Release POST failed for ${rel.solution}: ${await regRes.text()}`);
  }
}

function buildVmHarness(dir, targetName) {
  const etcDir = join(dir, 'etc-mdn-agents');
  const baseDir = join(dir, 'opt-mdn-agents');
  const stateDir = join(dir, 'var-lib-mdn-agents');
  const shimBin = join(dir, 'vm-shim-bin');
  const svcStateDir = join(dir, 'vm-svc-state');
  const systemctlLog = join(dir, 'systemctl.log');
  const hooksLog = join(dir, 'vm-hooks.log');
  mkdirSync(etcDir, { recursive: true });
  mkdirSync(baseDir, { recursive: true });
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(shimBin, { recursive: true });
  mkdirSync(svcStateDir, { recursive: true });

  writeFileSync(join(etcDir, 'deployment-target'), `${targetName}\n`);
  for (const hook of ['before-upgrade', 'backup', 'health-check']) {
    writeFileSync(
      join(etcDir, hook),
      `#!/usr/bin/env bash\necho "${hook}:$1" >> ${JSON.stringify(hooksLog)}\nexit 0\n`,
      { mode: 0o755 },
    );
  }

  writeFileSync(join(shimBin, 'flock'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  // Real MDN-Agents archives never invoke npm ci or EIGOS systemd-run!
  writeFileSync(
    join(shimBin, 'npm'),
    '#!/usr/bin/env bash\necho "ERR: npm must not be invoked for real MDN-Agents artifacts" >&2\nexit 99\n',
    { mode: 0o755 },
  );
  writeFileSync(
    join(shimBin, 'systemd-run'),
    '#!/usr/bin/env bash\necho "ERR: EIGOS systemd-run must not be invoked for real MDN-Agents artifacts" >&2\nexit 98\n',
    { mode: 0o755 },
  );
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
const logFile = ${JSON.stringify(systemctlLog)};
const baseCurrent = ${JSON.stringify(join(baseDir, 'current'))};
const pidCounterFile = stateDir + '/pid-seq';
function nextPid() {
  const cur = fs.existsSync(pidCounterFile) ? Number(fs.readFileSync(pidCounterFile, 'utf8')) : 4000;
  const nxt = cur + 1;
  fs.writeFileSync(pidCounterFile, String(nxt));
  return String(nxt);
}
if (cmd === 'start' || cmd === 'restart') {
  const resolved = fs.existsSync(baseCurrent) ? fs.realpathSync(baseCurrent) : '';
  for (const unit of args.slice(1)) {
    const pid = nextPid();
    fs.writeFileSync(stateDir + '/active-' + unit, pid);
    fs.writeFileSync(stateDir + '/cwd-' + pid, resolved);
    fs.appendFileSync(logFile, cmd + ':' + unit + ':' + pid + '\\n');
  }
  process.exit(0);
}
if (cmd === 'stop') {
  for (const unit of args.slice(1)) {
    try { fs.rmSync(stateDir + '/active-' + unit); } catch {}
    fs.appendFileSync(logFile, 'stop:' + unit + '\\n');
  }
  process.exit(0);
}
if (cmd === 'is-active') {
  const unit = args[1];
  process.exit(fs.existsSync(stateDir + '/active-' + unit) ? 0 : 1);
}
if (cmd === 'show') {
  const unit = args[args.length - 1];
  if (!fs.existsSync(stateDir + '/active-' + unit)) process.exit(1);
  console.log(fs.readFileSync(stateDir + '/active-' + unit, 'utf8').trim());
  process.exit(0);
}
process.exit(0);
`, { mode: 0o755 });

  const env = {
    ...process.env,
    PATH: `${shimBin}:${process.env.PATH}`,
    MDN_ETC_DIR: etcDir,
    MDN_BASE_DIR: baseDir,
    MDN_STATE_DIR: stateDir,
    MDN_NODE_BIN: process.execPath,
  };

  return { etcDir, baseDir, stateDir, shimBin, svcStateDir, systemctlLog, hooksLog, env };
}

function buildK8sHarness(dir, targetName) {
  const siteRoot = join(dir, 'etc-k8s');
  const siteDir = join(siteRoot, targetName);
  const shimBin = join(dir, 'k8s-shim-bin');
  const podFsRoot = join(dir, 'fake-pod-fs');
  const clusterStateFile = join(dir, 'k8s-cluster-state.json');
  const kubectlLog = join(dir, 'kubectl.log');
  const hooksLog = join(dir, 'k8s-hooks.log');
  mkdirSync(siteDir, { recursive: true });
  mkdirSync(shimBin, { recursive: true });
  mkdirSync(podFsRoot, { recursive: true });

  for (const hook of ['before-upgrade', 'backup', 'health-check']) {
    writeFileSync(
      join(siteDir, hook),
      `#!/usr/bin/env bash\necho "${hook}:$1" >> ${JSON.stringify(hooksLog)}\nexit 0\n`,
      { mode: 0o755 },
    );
  }

  writeFileSync(clusterStateFile, JSON.stringify({
    namespace: targetName,
    deployments: {},
    configMaps: {},
    appliedOverlays: [],
  }, null, 2));

  writeFileSync(join(shimBin, 'flock'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  // Real MDN-Agents K8s rollouts must NEVER invoke EIGOS Helm chart!
  writeFileSync(
    join(shimBin, 'helm'),
    '#!/usr/bin/env bash\necho "ERR: EIGOS helm must not be invoked for real MDN-Agents artifacts" >&2\nexit 97\n',
    { mode: 0o755 },
  );
  writeFileSync(join(shimBin, 'sha256sum'), `#!/usr/bin/env node
const fs = require('node:fs');
const crypto = require('node:crypto');
const [expected, file] = fs.readFileSync(0, 'utf8').trim().split(/\\s+/);
const actual = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
process.exit(actual === expected ? 0 : 1);
`, { mode: 0o755 });

  writeFileSync(join(shimBin, 'kubectl'), `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const rawArgs = process.argv.slice(2);
const stateFile = ${JSON.stringify(clusterStateFile)};
const logFile = ${JSON.stringify(kubectlLog)};
const podFsRoot = ${JSON.stringify(podFsRoot)};
const expectedTarget = ${JSON.stringify(targetName)};

// Strip global --context / --namespace flags to parse the kubectl subcommand cleanly.
const args = [];
let ctx = null;
let ns = null;
for (let i = 0; i < rawArgs.length; i++) {
  if (rawArgs[i] === '--context') { ctx = rawArgs[++i]; continue; }
  if (rawArgs[i] === '--namespace' || rawArgs[i] === '-n') { ns = rawArgs[++i]; continue; }
  args.push(rawArgs[i]);
}
if (ctx !== expectedTarget || ns !== expectedTarget) {
  process.stderr.write('Unexpected kubectl context/namespace: ' + ctx + '/' + ns + '\\n');
  process.exit(1);
}

const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
const save = () => fs.writeFileSync(stateFile, JSON.stringify(state, null, 2));
const cmd = args[0];
fs.appendFileSync(logFile, JSON.stringify({ cmd, args: args.slice(1) }) + '\\n');

if (cmd === 'get' && args[1] === 'namespace') {
  const outIdx = args.indexOf('-o');
  const outFmt = outIdx >= 0 ? args[outIdx + 1] : '';
  if (outFmt.includes('mdn-foundry-target')) {
    process.stdout.write(expectedTarget);
  }
  process.exit(0);
}

if (cmd === 'get' && (args[1] === 'deployment' || (args[1] && args[1].startsWith('deployment/')))) {
  const depName = args[1].startsWith('deployment/') ? args[1].slice('deployment/'.length) : args[2];
  const dep = state.deployments[depName];
  if (!dep) process.exit(1);
  const outIdx = args.indexOf('-o');
  const outFmt = outIdx >= 0 ? args[outIdx + 1] : '';
  if (outFmt === 'json') {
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
            volumes: [],
          },
        },
      },
    }));
  } else if (outFmt.includes('.spec.replicas')) {
    process.stdout.write(String(dep.replicas));
  } else if (outFmt.includes('.image')) {
    const m = outFmt.match(/@\\.name=='([^']+)'/);
    const containerName = m ? m[1] : null;
    const img = containerName ? (dep.containers[containerName] || '') : '';
    process.stdout.write(img);
  } else {
    console.log('deployment.apps/' + depName);
  }
  process.exit(0);
}

if (cmd === 'get' && args[1] === 'pods') {
  const lIdx = args.indexOf('-l');
  const sel = lIdx >= 0 ? args[lIdx + 1] : '';
  const depName = sel.replace(/^app=/, '');
  const dep = state.deployments[depName];
  const rep = dep ? dep.replicas : 0;
  const outIdx = args.indexOf('-o');
  const outFmt = outIdx >= 0 ? args[outIdx + 1] : '';
  const podNames = Array.from({ length: rep }, (_, i) => depName + '-' + i);
  if (outFmt === 'json') {
    const containerNames = dep ? Object.keys(dep.containers || {}) : ['api'];
    const items = podNames.map(name => ({
      metadata: { name },
      status: {
        phase: 'Running',
        conditions: [{ type: 'Ready', status: 'True' }],
        containerStatuses: containerNames.map(c => ({ name: c, ready: true })),
      },
    }));
    console.log(JSON.stringify({ apiVersion: 'v1', kind: 'List', items }));
  } else if (podNames.length > 0) {
    process.stdout.write(podNames.map(n => 'pod/' + n).join('\\n') + '\\n');
  }
  process.exit(0);
}

if (cmd === 'get' && args[1] === 'configmap') {
  const cmName = args[2];
  const cm = state.configMaps[cmName];
  if (!cm) process.exit(1);
  const outIdx = args.indexOf('-o');
  const outFmt = outIdx >= 0 ? args[outIdx + 1] : '';
  const keyMatch = outFmt.match(/\\.data\\.(.+)\\}/);
  if (keyMatch) {
    const key = keyMatch[1].replace(/\\\\\\./g, '.');
    process.stdout.write(String((cm.data && cm.data[key]) || ''));
  } else {
    console.log(JSON.stringify(cm));
  }
  process.exit(0);
}

if (cmd === 'apply' && args[1] === '-k') {
  const overlayDir = args[2];
  const kustText = fs.readFileSync(path.join(overlayDir, 'kustomization.yaml'), 'utf8');
  // Validate every resource entry maintains uniform 2-space YAML indentation (no broken stripping of namespace.yaml).
  const resBlock = kustText.match(/^resources:\\n((?:[ \\t]*- .+\\n)+)/m);
  const resourceLines = resBlock ? resBlock[1].trimEnd().split('\\n') : [];
  const uniformResourceIndent = resourceLines.length > 0 && resourceLines.every(l => l.startsWith('  - '));
  state.appliedOverlays.push({
    overlayDir,
    hasTargetNamespace: new RegExp('^namespace:\\\\s*' + expectedTarget + '$', 'm').test(kustText),
    removedNamespaceResource: !/namespace\\.yaml/.test(kustText),
    uniformResourceIndent,
    hasPinnedImagesBlock: /^images:/m.test(kustText) && /digest:\\s*sha256:[a-f0-9]{64}/.test(kustText),
  });
  for (const file of fs.readdirSync(overlayDir)) {
    if (!file.endsWith('.yaml') || file === 'kustomization.yaml') continue;
    const content = fs.readFileSync(path.join(overlayDir, file), 'utf8');
    for (const doc of content.split(/^---\\s*$/m)) {
      if (!/\\bkind:\\s*Deployment\\b/.test(doc)) continue;
      const nameM = doc.match(/^metadata:\\s*\\n(?:[ \\t]+.*\\n)*?[ \\t]+name:\\s*["']?([a-z0-9.-]+)["']?/m);
      if (!nameM) continue;
      const depName = nameM[1];
      const repM = doc.match(/^[ \\t]*replicas:\\s*(\\d+)/m);
      const replicas = repM ? Number(repM[1]) : 1;
      const containers = {};
      const lines = doc.split('\\n');
      let inContainers = false;
      let cIndent = -1;
      let curName = null;
      for (const line of lines) {
        const ind = line.match(/^ */)[0].length;
        const t = line.trim();
        if (!t || t.startsWith('#')) continue;
        if (t === 'containers:') { inContainers = true; cIndent = ind; curName = null; continue; }
        if (inContainers && ind <= cIndent && !t.startsWith('-')) { inContainers = false; curName = null; continue; }
        if (inContainers) {
          const nm = t.match(/^-\\s*name:\\s*["']?([a-z0-9-]+)["']?$/);
          if (nm) { curName = nm[1]; continue; }
          const im = t.match(/^image:\\s*(.+)$/);
          if (im && curName) {
            containers[curName] = im[1].trim().replace(/^["']|["']$/g, '');
          }
        }
      }
      const prev = state.deployments[depName];
      const gen = prev ? prev.generation + 1 : 1;
      state.deployments[depName] = { replicas, containers, generation: gen };
    }
  }
  save();
  process.exit(0);
}

if (cmd === 'apply' && args[1] === '-f') {
  const manifest = JSON.parse(fs.readFileSync(args[2], 'utf8'));
  if (manifest.kind === 'ConfigMap') {
    state.configMaps[manifest.metadata.name] = manifest;
    save();
    process.exit(0);
  }
  process.stderr.write('Unsupported apply -f kind: ' + manifest.kind + '\\n');
  process.exit(1);
}

if (cmd === 'set' && args[1] === 'image') {
  const depName = args[2].replace(/^deployment\\//, '');
  const eqIdx = args[3].indexOf('=');
  const container = args[3].slice(0, eqIdx);
  const image = args[3].slice(eqIdx + 1);
  const dep = state.deployments[depName];
  if (!dep) process.exit(1);
  dep.containers[container] = image;
  dep.generation += 1;
  save();
  process.exit(0);
}

if (cmd === 'scale') {
  const depName = args[1].replace(/^deployment\\//, '');
  const repArg = args.find(a => a.startsWith('--replicas='));
  const dep = state.deployments[depName];
  if (!dep) process.exit(1);
  dep.replicas = Number(repArg.split('=')[1]);
  dep.generation += 1;
  save();
  process.exit(0);
}

if (cmd === 'rollout' && args[1] === 'status') {
  const depName = args[2].replace(/^deployment\\//, '');
  const dep = state.deployments[depName];
  if (!dep) process.exit(1);
  process.exit(0);
}

if (cmd === 'exec') {
  const dashIdx = args.indexOf('--');
  if (dashIdx < 0) process.exit(1);
  const depArg = args.find(a => a.startsWith('deployment/'));
  const podArg = args.find(a => a.startsWith('pod/'));
  if (depArg) {
    const depName = depArg.slice('deployment/'.length);
    if (!state.deployments[depName]) process.exit(1);
  } else if (!podArg) {
    process.exit(1);
  }
  const execCmd = args.slice(dashIdx + 1);
  if (execCmd[0] === 'cat' && execCmd[1]) {
    const mapped = path.join(podFsRoot, execCmd[1].replace(/^\\//, ''));
    if (!fs.existsSync(mapped)) process.exit(1);
    process.stdout.write(fs.readFileSync(mapped));
    process.exit(0);
  }
  if (execCmd[0] === 'sh' && execCmd[1] === '-ec') {
    const script = execCmd[2];
    const sepIdx = execCmd.indexOf('--', 3);
    const scriptArgs = sepIdx >= 0 ? execCmd.slice(sepIdx + 1) : [];
    // Remap pod-absolute packsDir ($1) into our isolated fake pod filesystem root.
    if (scriptArgs[0] && scriptArgs[0].startsWith('/')) {
      scriptArgs[0] = path.join(podFsRoot, scriptArgs[0].replace(/^\\//, ''));
    }
    const hasStdin = args.includes('-i');
    const out = execFileSync('sh', ['-ec', script, '--', ...scriptArgs], {
      input: hasStdin ? fs.readFileSync(0) : undefined,
      stdio: [hasStdin ? 'pipe' : 'ignore', 'pipe', 'inherit'],
    });
    process.stdout.write(out);
    process.exit(0);
  }
  process.stderr.write('Unsupported kubectl exec command: ' + JSON.stringify(execCmd) + '\\n');
  process.exit(1);
}

process.stderr.write('Unsupported kubectl command: ' + JSON.stringify(args) + '\\n');
process.exit(1);
`, { mode: 0o755 });

  const env = {
    ...process.env,
    PATH: `${shimBin}:${process.env.PATH}`,
    MDN_K8S_SITE_ROOT: siteRoot,
    MDN_NODE_BIN: process.execPath,
  };

  return { siteRoot, siteDir, shimBin, podFsRoot, clusterStateFile, kubectlLog, hooksLog, env };
}

test('v0.8 Real MDN-Agents cross-repo E2E: pack-apollo-release.mjs -> Hub -> Spoke -> VM mdn-rollout & K8s mdn-kubernetes (agent + zero-downtime agent-pack + verify)', {
  skip: optionalLocalPacker && !existsSync(packScriptPath)
    ? `Sibling MDN-Agents packer not found at ${packScriptPath}`
    : false,
}, async t => {
  assert.ok(existsSync(packScriptPath), `Required MDN-Agents packer missing at ${packScriptPath}`);
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v08-real-agents-')));
  let hub;
  t.after(async () => {
    if (hub) await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  // 0. Check bash syntax of both default adapters.
  execFileSync('bash', ['-n', rolloutAdapter]);
  execFileSync('bash', ['-n', k8sAdapter]);

  // 1. Dynamically import and run the REAL MDN-Agents packager (`packApolloRelease`)!
  const { packApolloRelease } = await import(pathToFileURL(packScriptPath).href);
  const publisher = makeEd25519();
  const vmSpokeKey = makeEd25519();
  const k8sSpokeKey = makeEd25519();

  const ociImageV1 = `ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:${sha256('mdn-agents-real-oci-v1')}`;
  const ociImageV2 = `ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:${sha256('mdn-agents-real-oci-v2')}`;

  const outDirV1 = join(dir, 'dist-v1');
  const outDirV2 = join(dir, 'dist-v2');
  const catalogV1 = await packApolloRelease({
    repoRoot: mandoforgeDir,
    outDir: outDirV1,
    channel: 'release',
    ociImage: ociImageV1,
    signingKeyPem: publisher.priv,
    keyId: 'mdn-agents-ci-2026',
  });
  const baseVersion = catalogV1.releases.find(r => r.solution === 'mdn-agents').solutionVersion;
  const v2Version = nextPatch(baseVersion);
  const catalogV2 = await packApolloRelease({
    repoRoot: mandoforgeDir,
    outDir: outDirV2,
    version: v2Version,
    channel: 'release',
    ociImage: ociImageV2,
    signingKeyPem: publisher.priv,
    keyId: 'mdn-agents-ci-2026',
  });

  const agentV1 = catalogV1.releases.find(r => r.solution === 'mdn-agents');
  const packsV1 = catalogV1.releases.find(r => r.solution === 'mdn-agents-packs');
  const agentV2 = catalogV2.releases.find(r => r.solution === 'mdn-agents');
  const packsV2 = catalogV2.releases.find(r => r.solution === 'mdn-agents-packs');
  assert.ok(agentV1 && packsV1 && agentV2 && packsV2);
  assert.ok(compareSemver(agentV2.solutionVersion, agentV1.solutionVersion) > 0);
  assert.ok(packsV1.dependencies['mdn-agents'] && satisfiesRange(v2Version, packsV1.dependencies['mdn-agents']),
    'The runtime-only upgrade must remain compatible with the installed pack');
  assert.equal(agentV1.kind, 'agent');
  assert.equal(packsV1.kind, 'agent-pack');
  assert.equal(packsV2.kind, 'agent-pack');
  assert.notEqual(packsV2.archiveDigest, packsV1.archiveDigest);
  assert.equal(agentV1.ociImage, ociImageV1);

  // Confirm real archive structure (no EIGOS install.mjs or apps/eigos-vm.js!).
  const agentTarEntries = execFileSync('tar', ['-tzf', join(outDirV1, agentV1.archiveFile)], { encoding: 'utf8' })
    .split('\n').filter(Boolean);
  assert.ok(agentTarEntries.includes('release-descriptor.json'));
  assert.ok(agentTarEntries.includes('deploy/apollo/rollout-descriptor.yaml'));
  assert.ok(agentTarEntries.includes('deploy/k8s/kustomization.yaml'));
  assert.ok(!agentTarEntries.includes('install.mjs'));
  assert.ok(!agentTarEntries.includes('apps/eigos-vm.js'));

  const packsTarEntries = execFileSync('tar', ['-tzf', join(outDirV1, packsV1.archiveFile)], { encoding: 'utf8' })
    .split('\n').filter(Boolean);
  assert.ok(packsTarEntries.includes('pack-catalog.json'));
  assert.ok(packsTarEntries.some(e => e.startsWith('packs/')));
  assert.ok(!packsTarEntries.includes('apps/eigos-vm.js'));

  // 2. Stand up real loopback Apollo Hub with strict publisher signature enforcement and upload/register real artifacts.
  const adminToken = 'apollo-real-agents-admin-token-0123456789';
  const artifactDir = join(dir, 'hub-artifacts');
  mkdirSync(artifactDir, { recursive: true });
  hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir,
    operatorToken: adminToken,
    publisherPublicKeys: { 'mdn-agents-ci-2026': publisher.pub },
    requireSignature: true,
  });
  const { port: hubPort } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${hubPort}`;

  const opFetch = async (path, init = {}) => {
    const res = await fetch(`${hubUrl}${path}`, {
      ...init,
      headers: {
        authorization: `Bearer ${adminToken}`,
        'content-type': 'application/json',
        connection: 'close',
        ...(init.headers ?? {}),
      },
    });
    return { status: res.status, body: await res.json() };
  };

  await uploadAndRegisterCatalog(hubUrl, adminToken, outDirV1, catalogV1);
  await uploadAndRegisterCatalog(hubUrl, adminToken, outDirV2, catalogV2);

  // =========================================================================
  // (a) REAL VM ADAPTER (`adapters/vm/mdn-rollout`) VIA HUB + REAL SPOKE.MJS
  // =========================================================================
  const vmTarget = 'vm-agents-prod-1';
  const vm = buildVmHarness(dir, vmTarget);
  const vmReceiptFile = join(dir, 'vm-spoke-receipt.json');
  const vmCacheDir = join(dir, 'vm-spoke-cache');
  const vmKeyFile = join(dir, 'vm-spoke.key.pem');
  const pubKeyringFile = join(dir, 'publisher-keyring.json');
  writeFileSync(vmKeyFile, vmSpokeKey.priv, { mode: 0o600 });
  writeFileSync(pubKeyringFile, JSON.stringify({ 'mdn-agents-ci-2026': publisher.pub }));

  assert.equal((await opFetch('/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({
      installationId: vmTarget,
      customer: 'acme',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'mdn-agents',
      desiredSolutionVersion: baseVersion,
      desiredArchiveDigest: agentV1.archiveDigest,
      publicKeyPem: vmSpokeKey.pub,
    }),
  })).status, 201);

  const vmSpokeCfg = join(dir, 'vm-spoke.json');
  writeFileSync(vmSpokeCfg, JSON.stringify({
    hubUrl,
    installationId: vmTarget,
    customer: 'acme',
    stage: 'production',
    target: vmTarget,
    solution: 'mdn-agents',
    adapter: rolloutAdapter,
    receiptFile: vmReceiptFile,
    archiveCacheDir: vmCacheDir,
    privateKeyFile: vmKeyFile,
    publisherPublicKeyFile: pubKeyringFile,
    requirePublisherSignature: true,
  }, null, 2));

  // (a.1) Install real `mdn-agents` via real `spoke.mjs` CLI -> real `adapters/vm/mdn-rollout`!
  const { stdout: vmApplyStdout } = await execFileAsync(
    process.execPath,
    [join(repoRoot, 'spoke.mjs'), `--config=${vmSpokeCfg}`, '--once'],
    { env: vm.env, encoding: 'utf8' },
  );
  const vmApplyRes = JSON.parse(vmApplyStdout);
  assert.equal(vmApplyRes.action, 'applied');
  assert.equal(vmApplyRes.receipt.target, vmTarget);
  assert.equal(vmApplyRes.receipt.digest, agentV1.archiveDigest);
  assert.equal(vmApplyRes.receipt.installation.solution, 'mdn-agents');
  assert.equal(vmApplyRes.receipt.installation.solutionVersion, baseVersion);
  assert.equal(vmApplyRes.receipt.installation.kind, 'agent');
  assert.equal(vmApplyRes.receipt.installation.digest, agentV1.archiveDigest);
  assert.equal(vmApplyRes.receipt.installation.ociImage, ociImageV1);
  assert.equal(vmApplyRes.receipt.installation.gitRevision, catalogV1.gitRevision);
  assert.equal(vmApplyRes.receipt.installation.units['mdn-agents-api.service'].active, true);
  assert.equal(vmApplyRes.receipt.installation.units['mdn-agents-api.service'].version, baseVersion);
  assert.equal(vmApplyRes.receipt.installation.units['mdn-agents-worker.service'].active, true);
  assert.equal(vmApplyRes.receipt.installation.units['mdn-agents-worker.service'].version, baseVersion);
  assert.equal(vmApplyRes.receipt.installation.components['mdn-agents'].archiveDigest, agentV1.archiveDigest);
  assert.equal(vmApplyRes.receipt.installation.components['mdn-agents'].version, baseVersion);
  assert.equal(vmApplyRes.receipt.installation.components['mdn-agents'].kind, 'agent');

  // Verify Hub fleet readback reflects authoritative MDN-Agents state.
  const vmHubAfterAgent = (await opFetch('/api/v1/installations')).body.find(i => i.installationId === vmTarget);
  assert.equal(vmHubAfterAgent.drift, 'in_sync');
  assert.equal(vmHubAfterAgent.actual.solution, 'mdn-agents');
  assert.equal(vmHubAfterAgent.actual.solutionVersion, baseVersion);
  assert.equal(vmHubAfterAgent.actual.archiveDigest, agentV1.archiveDigest);
  assert.equal(vmHubAfterAgent.actual.components['mdn-agents'].archiveDigest, agentV1.archiveDigest);
  assert.equal(vmHubAfterAgent.actual.components['mdn-agents'].version, baseVersion);

  // Verify `mdn-rollout verify` (both with MDN_PRODUCT_KIND=agent and default verify without env) matches apply receipt!
  const vmVerifyAgentOut = JSON.parse(execFileSync(
    'bash',
    [rolloutAdapter, 'verify', vmTarget, agentV1.archiveDigest],
    { env: { ...vm.env, MDN_PRODUCT_KIND: 'agent' }, encoding: 'utf8' },
  ));
  assert.deepEqual(vmVerifyAgentOut, vmApplyRes.receipt);
  const vmVerifyDefaultOut = JSON.parse(execFileSync(
    'bash',
    [rolloutAdapter, 'verify', vmTarget, agentV1.archiveDigest],
    { env: vm.env, encoding: 'utf8' },
  ));
  assert.deepEqual(vmVerifyDefaultOut, vmApplyRes.receipt);
  assert.throws(() => execFileSync(
    'bash',
    [rolloutAdapter, 'verify', vmTarget, '0'.repeat(64)],
    { env: { ...vm.env, MDN_PRODUCT_KIND: 'agent' }, stdio: 'pipe' },
  ));

  // (a.2) Zero-downtime hot-apply real `mdn-agents-packs` via Hub -> `spoke.mjs` -> `adapters/vm/mdn-rollout`!
  const apiPidBefore = vmApplyRes.receipt.installation.units['mdn-agents-api.service'].mainPid;
  const workerPidBefore = vmApplyRes.receipt.installation.units['mdn-agents-worker.service'].mainPid;
  const systemctlBeforePacks = readFileSync(vm.systemctlLog, 'utf8');

  assert.equal((await opFetch(`/api/v1/installations/${vmTarget}/overlay`, {
    method: 'PUT',
    body: JSON.stringify({ overlayDigest: packsV1.archiveDigest }),
  })).status, 200);

  const { stdout: vmPackStdout } = await execFileAsync(
    process.execPath,
    [join(repoRoot, 'spoke.mjs'), `--config=${vmSpokeCfg}`, '--once'],
    { env: vm.env, encoding: 'utf8' },
  );
  const vmPackRes = JSON.parse(vmPackStdout);
  assert.equal(vmPackRes.action, 'applied');
  assert.equal(vmPackRes.directive.kind, 'agent-pack');
  assert.equal(vmPackRes.directive.product, 'mdn-agents-packs');
  assert.equal(vmPackRes.directive.migrationMode, 'online');

  // Assert ZERO unit stops/restarts during agent-pack hot-apply!
  assert.equal(readFileSync(vm.systemctlLog, 'utf8'), systemctlBeforePacks, 'agent-pack hot-apply must not stop or restart any VM systemd unit');
  assert.equal(vmPackRes.receipt.installation.units['mdn-agents-api.service'].mainPid, apiPidBefore);
  assert.equal(vmPackRes.receipt.installation.units['mdn-agents-worker.service'].mainPid, workerPidBefore);

  // Assert atomic packs dir & real pack catalog readback on disk!
  const vmPacksDir = join(vm.stateDir, 'packs');
  assert.equal(lstatSync(vmPacksDir).isSymbolicLink(), true, 'packs dir should be swapped atomically via symlink');
  const vmPackCatalog = JSON.parse(readFileSync(join(vmPacksDir, 'pack-catalog.json'), 'utf8'));
  assert.equal(vmPackCatalog.solution, 'mdn-agents-packs');
  assert.ok(vmPackCatalog.packCount >= 1);
  for (const p of vmPackCatalog.packs) {
    assert.ok(existsSync(join(vmPacksDir, p.id)), `Expected extracted pack dir ${p.id} in ${vmPacksDir}`);
  }

  // Assert receipt & Hub fleet state preserve base `mdn-agents` AND expose `mdn-agents-packs`!
  assert.equal(vmPackRes.receipt.digest, packsV1.archiveDigest);
  assert.equal(vmPackRes.receipt.installation.digest, agentV1.archiveDigest);
  assert.equal(vmPackRes.receipt.installation.agentPackDigest, packsV1.archiveDigest);
  assert.equal(vmPackRes.receipt.installation.components['mdn-agents'].archiveDigest, agentV1.archiveDigest);
  assert.equal(vmPackRes.receipt.installation.components['mdn-agents-packs'].archiveDigest, packsV1.archiveDigest);
  assert.equal(vmPackRes.receipt.installation.components['mdn-agents-packs'].kind, 'agent-pack');
  assert.equal(vmPackRes.receipt.installation.components['mdn-agents-packs'].packCount, vmPackCatalog.packCount);
  assert.equal(vmPackRes.receipt.installation.components['mdn-agents-packs'].packs.length, vmPackCatalog.packCount);

  const vmHubAfterPack = (await opFetch('/api/v1/installations')).body.find(i => i.installationId === vmTarget);
  assert.equal(vmHubAfterPack.drift, 'in_sync');
  assert.equal(vmHubAfterPack.actual.overlayDigest, packsV1.archiveDigest);
  assert.equal(vmHubAfterPack.actual.archiveDigest, agentV1.archiveDigest);
  assert.equal(vmHubAfterPack.actual.solutionVersion, baseVersion);
  assert.equal(vmHubAfterPack.actual.components['mdn-agents'].archiveDigest, agentV1.archiveDigest);
  assert.equal(vmHubAfterPack.actual.components['mdn-agents-packs'].archiveDigest, packsV1.archiveDigest);
  assert.equal(vmHubAfterPack.actual.components['mdn-agents-packs'].packCount, vmPackCatalog.packCount);

  const vmSavedReceiptAfterPack = JSON.parse(readFileSync(vmReceiptFile, 'utf8'));
  assert.equal(vmSavedReceiptAfterPack.overlayDigest, packsV1.archiveDigest);
  assert.equal(vmSavedReceiptAfterPack.agentPackDigest, packsV1.archiveDigest);

  // Subsequent heartbeat via Node spoke.mjs (and Rust apollo-spoke if built) MUST converge to noop with ZERO adapter calls!
  const vmHooksBeforeNoop = readFileSync(vm.hooksLog, 'utf8');
  const vmSystemctlBeforeNoop = readFileSync(vm.systemctlLog, 'utf8');
  const vmPackNoopNode = JSON.parse((await execFileAsync(
    process.execPath,
    [join(repoRoot, 'spoke.mjs'), `--config=${vmSpokeCfg}`, '--once'],
    { env: vm.env, encoding: 'utf8' },
  )).stdout);
  assert.equal(vmPackNoopNode.action, 'noop');
  assert.equal(vmPackNoopNode.reason, 'in_sync');
  assert.equal(vmPackNoopNode.report.actual.overlayDigest, packsV1.archiveDigest);
  assert.equal(readFileSync(vm.hooksLog, 'utf8'), vmHooksBeforeNoop, 'Post-pack Node noop must not re-invoke VM adapter');
  assert.equal(readFileSync(vm.systemctlLog, 'utf8'), vmSystemctlBeforeNoop);
  if (existsSync(rustSpokeBin)) {
    const vmPackNoopRust = JSON.parse((await execFileAsync(
      rustSpokeBin,
      ['--config', vmSpokeCfg, '--once'],
      { env: vm.env, encoding: 'utf8' },
    )).stdout);
    assert.equal(vmPackNoopRust.action, 'noop');
    assert.equal(vmPackNoopRust.reason, 'in_sync');
    assert.equal(vmPackNoopRust.report.actual.overlayDigest, packsV1.archiveDigest);
    assert.equal(readFileSync(vm.hooksLog, 'utf8'), vmHooksBeforeNoop, 'Post-pack Rust noop must not re-invoke VM adapter');
    assert.equal(readFileSync(vm.systemctlLog, 'utf8'), vmSystemctlBeforeNoop);
  }

  // Verify `mdn-rollout verify` for `agent-pack` matches apply receipt and fails closed on wrong digest!
  const vmVerifyPackOut = JSON.parse(execFileSync(
    'bash',
    [rolloutAdapter, 'verify', vmTarget, packsV1.archiveDigest],
    { env: { ...vm.env, MDN_PRODUCT_KIND: 'agent-pack' }, encoding: 'utf8' },
  ));
  assert.deepEqual(vmVerifyPackOut, vmPackRes.receipt);
  assert.throws(() => execFileSync(
    'bash',
    [rolloutAdapter, 'verify', vmTarget, '0'.repeat(64)],
    { env: { ...vm.env, MDN_PRODUCT_KIND: 'agent-pack' }, stdio: 'pipe' },
  ));

  // (a.3) Online rolling upgrade `mdn-agents` v1 -> v2 (driven by `spoke-rs` if compiled, else `spoke.mjs`)
  //       verifies units restart cleanly, `before-upgrade` runs, and installed `mdn-agents-packs` is preserved!
  assert.equal((await opFetch(`/api/v1/installations/${vmTarget}/desired`, {
    method: 'PUT',
    body: JSON.stringify({
      desiredSolutionVersion: v2Version,
      desiredArchiveDigest: agentV2.archiveDigest,
    }),
  })).status, 200);

  const vmUpgradeOut = existsSync(rustSpokeBin)
    ? JSON.parse((await execFileAsync(rustSpokeBin, ['--config', vmSpokeCfg, '--once'], {
      env: vm.env,
      encoding: 'utf8',
    })).stdout)
    : JSON.parse((await execFileAsync(process.execPath, [join(repoRoot, 'spoke.mjs'), `--config=${vmSpokeCfg}`, '--once'], {
      env: vm.env,
      encoding: 'utf8',
    })).stdout);

  assert.equal(vmUpgradeOut.action, 'applied');
  assert.equal(vmUpgradeOut.postReport.actual.solutionVersion, v2Version);
  assert.equal(vmUpgradeOut.postReport.actual.archiveDigest, agentV2.archiveDigest);
  assert.equal(vmUpgradeOut.postReport.actual.overlayDigest, packsV1.archiveDigest);
  assert.equal(vmUpgradeOut.postReport.actual.components['mdn-agents'].archiveDigest, agentV2.archiveDigest);
  assert.equal(vmUpgradeOut.postReport.actual.components['mdn-agents'].version, v2Version);
  assert.equal(vmUpgradeOut.postReport.actual.components['mdn-agents-packs'].archiveDigest, packsV1.archiveDigest, 'Upgrading base mdn-agents must preserve installed mdn-agents-packs');
  assert.match(readFileSync(vm.hooksLog, 'utf8'), new RegExp(`before-upgrade:${agentV2.archiveDigest}`));
  assert.match(readFileSync(vm.systemctlLog, 'utf8'), /restart:mdn-agents-api\.service:/);
  assert.match(readFileSync(vm.systemctlLog, 'utf8'), /restart:mdn-agents-worker\.service:/);

  const vmHubAfterV2 = (await opFetch('/api/v1/installations')).body.find(i => i.installationId === vmTarget);
  assert.equal(vmHubAfterV2.drift, 'in_sync');
  assert.equal(vmHubAfterV2.actual.archiveDigest, agentV2.archiveDigest);
  assert.equal(vmHubAfterV2.actual.overlayDigest, packsV1.archiveDigest);

  const vmVerifyV2Out = JSON.parse(execFileSync(
    'bash',
    [rolloutAdapter, 'verify', vmTarget, agentV2.archiveDigest],
    { env: { ...vm.env, MDN_PRODUCT_KIND: 'agent' }, encoding: 'utf8' },
  ));
  assert.equal(vmVerifyV2Out.digest, agentV2.archiveDigest);
  assert.equal(vmVerifyV2Out.installation.ociImage, ociImageV2);
  assert.equal(vmVerifyV2Out.installation.agentPackDigest, packsV1.archiveDigest);
  assert.equal(vmVerifyV2Out.installation.components['mdn-agents-packs'].archiveDigest, packsV1.archiveDigest);

  // (a.3b) Hot-apply real `mdn-agents-packs` v2 via compiled Rust `apollo-spoke` (or `spoke.mjs` fallback),
  //        verifying Hub reaches `in_sync` with `actual.overlayDigest === packsV2.archiveDigest` and subsequent poll is `noop`!
  const vmSystemctlBeforePacksV2 = readFileSync(vm.systemctlLog, 'utf8');
  assert.equal((await opFetch(`/api/v1/installations/${vmTarget}/overlay`, {
    method: 'PUT',
    body: JSON.stringify({ overlayDigest: packsV2.archiveDigest }),
  })).status, 200);

  const vmPackV2Res = existsSync(rustSpokeBin)
    ? JSON.parse((await execFileAsync(rustSpokeBin, ['--config', vmSpokeCfg, '--once'], {
      env: vm.env,
      encoding: 'utf8',
    })).stdout)
    : JSON.parse((await execFileAsync(process.execPath, [join(repoRoot, 'spoke.mjs'), `--config=${vmSpokeCfg}`, '--once'], {
      env: vm.env,
      encoding: 'utf8',
    })).stdout);
  assert.equal(vmPackV2Res.action, 'applied');
  assert.equal(vmPackV2Res.directive.kind, 'agent-pack');
  assert.equal(vmPackV2Res.directive.migrationMode, 'online');
  assert.equal(readFileSync(vm.systemctlLog, 'utf8'), vmSystemctlBeforePacksV2, 'Rust agent-pack hot-apply must not restart VM units');

  const vmHubAfterPackV2 = (await opFetch('/api/v1/installations')).body.find(i => i.installationId === vmTarget);
  assert.equal(vmHubAfterPackV2.drift, 'in_sync');
  assert.equal(vmHubAfterPackV2.actual.overlayDigest, packsV2.archiveDigest);
  assert.equal(vmHubAfterPackV2.actual.archiveDigest, agentV2.archiveDigest);
  assert.equal(vmHubAfterPackV2.actual.solutionVersion, v2Version);
  assert.equal(vmHubAfterPackV2.actual.components['mdn-agents'].archiveDigest, agentV2.archiveDigest);
  assert.equal(vmHubAfterPackV2.actual.components['mdn-agents-packs'].archiveDigest, packsV2.archiveDigest);

  const vmHooksBeforeV2Noop = readFileSync(vm.hooksLog, 'utf8');
  const vmPackV2Noop = existsSync(rustSpokeBin)
    ? JSON.parse((await execFileAsync(rustSpokeBin, ['--config', vmSpokeCfg, '--once'], {
      env: vm.env,
      encoding: 'utf8',
    })).stdout)
    : JSON.parse((await execFileAsync(process.execPath, [join(repoRoot, 'spoke.mjs'), `--config=${vmSpokeCfg}`, '--once'], {
      env: vm.env,
      encoding: 'utf8',
    })).stdout);
  assert.equal(vmPackV2Noop.action, 'noop');
  assert.equal(vmPackV2Noop.reason, 'in_sync');
  assert.equal(vmPackV2Noop.report.actual.overlayDigest, packsV2.archiveDigest);
  assert.equal(readFileSync(vm.hooksLog, 'utf8'), vmHooksBeforeV2Noop, 'Post-pack-v2 noop must not re-invoke VM adapter');
  assert.equal(readFileSync(vm.systemctlLog, 'utf8'), vmSystemctlBeforePacksV2);

  // (a.4) Custom MDN_AGENTS_PACKS_DIR override on VM apply + verify WITHOUT repeating MDN_AGENTS_PACKS_DIR!
  const customPacksDir = join(dir, 'custom-vm-packs');
  const vmCustomPackApply = JSON.parse(execFileSync(
    'bash',
    [rolloutAdapter, 'apply', vmTarget, packsV1.archiveDigest, join(outDirV1, packsV1.archiveFile)],
    {
      env: { ...vm.env, MDN_PRODUCT_KIND: 'agent-pack', MDN_MIGRATION_MODE: 'online', MDN_AGENTS_PACKS_DIR: customPacksDir },
      encoding: 'utf8',
    },
  ));
  assert.equal(vmCustomPackApply.installation.packsDir, customPacksDir);
  assert.ok(existsSync(join(customPacksDir, 'pack-catalog.json')));
  const vmCustomPackVerify = JSON.parse(execFileSync(
    'bash',
    [rolloutAdapter, 'verify', vmTarget, packsV1.archiveDigest],
    { env: { ...vm.env, MDN_PRODUCT_KIND: 'agent-pack' }, encoding: 'utf8' },
  ));
  assert.deepEqual(vmCustomPackVerify, vmCustomPackApply);

  // =========================================================================
  // (b) REAL K8S ADAPTER (`kubernetes/mdn-kubernetes`) VIA HUB + REAL SPOKE
  // =========================================================================
  const k8sTarget = 'k8s-agents-prod-1';
  const k8s = buildK8sHarness(dir, k8sTarget);
  const k8sReceiptFile = join(dir, 'k8s-spoke-receipt.json');
  const k8sCacheDir = join(dir, 'k8s-spoke-cache');
  const k8sKeyFile = join(dir, 'k8s-spoke.key.pem');
  writeFileSync(k8sKeyFile, k8sSpokeKey.priv, { mode: 0o600 });

  assert.equal((await opFetch('/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({
      installationId: k8sTarget,
      customer: 'acme',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'mdn-agents',
      desiredSolutionVersion: baseVersion,
      desiredArchiveDigest: agentV1.archiveDigest,
      publicKeyPem: k8sSpokeKey.pub,
    }),
  })).status, 201);

  const k8sSpokeCfg = join(dir, 'k8s-spoke.json');
  writeFileSync(k8sSpokeCfg, JSON.stringify({
    hubUrl,
    installationId: k8sTarget,
    customer: 'acme',
    stage: 'production',
    target: k8sTarget,
    solution: 'mdn-agents',
    adapter: k8sAdapter,
    receiptFile: k8sReceiptFile,
    archiveCacheDir: k8sCacheDir,
    privateKeyFile: k8sKeyFile,
    publisherPublicKeyFile: pubKeyringFile,
    requirePublisherSignature: true,
  }, null, 2));

  // (b.1) Install real `mdn-agents` via `Hub -> spoke.mjs -> kubernetes/mdn-kubernetes`!
  const { stdout: k8sApplyStdout } = await execFileAsync(
    process.execPath,
    [join(repoRoot, 'spoke.mjs'), `--config=${k8sSpokeCfg}`, '--once'],
    { env: k8s.env, encoding: 'utf8' },
  );
  const k8sApplyRes = JSON.parse(k8sApplyStdout);
  assert.equal(k8sApplyRes.action, 'applied');
  assert.equal(k8sApplyRes.receipt.target, k8sTarget);
  assert.equal(k8sApplyRes.receipt.digest, agentV1.archiveDigest);
  assert.equal(k8sApplyRes.receipt.installation.solution, 'mdn-agents');
  assert.equal(k8sApplyRes.receipt.installation.solutionVersion, baseVersion);
  assert.equal(k8sApplyRes.receipt.installation.ociImage, ociImageV1);
  assert.equal(k8sApplyRes.receipt.installation.images.api, ociImageV1);
  assert.equal(k8sApplyRes.receipt.installation.images.worker, ociImageV1);
  assert.equal(k8sApplyRes.receipt.installation.deployments['mdn-agents-api'].image, ociImageV1);
  assert.equal(k8sApplyRes.receipt.installation.deployments['mdn-agents-worker'].image, ociImageV1);
  assert.equal(k8sApplyRes.receipt.installation.deployments['mdn-agents-worker-isolated'].image, ociImageV1);
  assert.equal(k8sApplyRes.receipt.installation.components['mdn-agents'].archiveDigest, agentV1.archiveDigest);
  assert.equal(k8sApplyRes.receipt.installation.components['mdn-agents'].ociImage, ociImageV1);

  // Confirm kustomize overlay was properly prepared with target namespace and pinned digest image!
  const clusterAfterV1 = JSON.parse(readFileSync(k8s.clusterStateFile, 'utf8'));
  assert.equal(clusterAfterV1.appliedOverlays.length, 1);
  assert.equal(clusterAfterV1.appliedOverlays[0].hasTargetNamespace, true);
  assert.equal(clusterAfterV1.appliedOverlays[0].removedNamespaceResource, true);
  assert.equal(clusterAfterV1.appliedOverlays[0].uniformResourceIndent, true);
  assert.equal(clusterAfterV1.appliedOverlays[0].hasPinnedImagesBlock, true);
  assert.ok(clusterAfterV1.configMaps['mdn-agents-apollo-release'], 'Release metadata ConfigMap must be persisted');
  assert.match(readFileSync(k8s.hooksLog, 'utf8'), new RegExp(`health-check:${agentV1.archiveDigest}`));

  // Verify Hub fleet state for K8s target.
  const k8sHubAfterAgent = (await opFetch('/api/v1/installations')).body.find(i => i.installationId === k8sTarget);
  assert.equal(k8sHubAfterAgent.drift, 'in_sync');
  assert.equal(k8sHubAfterAgent.actual.archiveDigest, agentV1.archiveDigest);
  assert.equal(k8sHubAfterAgent.actual.solutionVersion, baseVersion);
  assert.equal(k8sHubAfterAgent.actual.components['mdn-agents'].archiveDigest, agentV1.archiveDigest);

  // Run `mdn-kubernetes verify` WITHOUT archive path -> must read ConfigMap & live deployment images and match!
  const k8sVerifyAgentOut = JSON.parse(execFileSync(
    'bash',
    [k8sAdapter, 'verify', k8sTarget, agentV1.archiveDigest, ''],
    { env: { ...k8s.env, MDN_PRODUCT_KIND: 'agent' }, encoding: 'utf8' },
  ));
  assert.deepEqual(k8sVerifyAgentOut, k8sApplyRes.receipt);
  const k8sVerifyDefaultOut = JSON.parse(execFileSync(
    'bash',
    [k8sAdapter, 'verify', k8sTarget, agentV1.archiveDigest, ''],
    { env: k8s.env, encoding: 'utf8' },
  ));
  assert.deepEqual(k8sVerifyDefaultOut, k8sApplyRes.receipt);
  assert.throws(() => execFileSync(
    'bash',
    [k8sAdapter, 'verify', k8sTarget, '0'.repeat(64), ''],
    { env: { ...k8s.env, MDN_PRODUCT_KIND: 'agent' }, stdio: 'pipe' },
  ));

  // (b.2) Zero-downtime hot-apply real `mdn-agents-packs` via `Hub -> spoke.mjs -> kubernetes/mdn-kubernetes`!
  const gensBeforePack = {
    api: clusterAfterV1.deployments['mdn-agents-api'].generation,
    worker: clusterAfterV1.deployments['mdn-agents-worker'].generation,
    isolated: clusterAfterV1.deployments['mdn-agents-worker-isolated'].generation,
  };

  assert.equal((await opFetch(`/api/v1/installations/${k8sTarget}/overlay`, {
    method: 'PUT',
    body: JSON.stringify({ overlayDigest: packsV1.archiveDigest }),
  })).status, 200);

  const { stdout: k8sPackStdout } = await execFileAsync(
    process.execPath,
    [join(repoRoot, 'spoke.mjs'), `--config=${k8sSpokeCfg}`, '--once'],
    { env: k8s.env, encoding: 'utf8' },
  );
  const k8sPackRes = JSON.parse(k8sPackStdout);
  assert.equal(k8sPackRes.action, 'applied');
  assert.equal(k8sPackRes.directive.kind, 'agent-pack');
  assert.equal(k8sPackRes.directive.migrationMode, 'online');

  // Assert ZERO deployment mutations/restarts!
  const clusterAfterPack = JSON.parse(readFileSync(k8s.clusterStateFile, 'utf8'));
  assert.equal(clusterAfterPack.deployments['mdn-agents-api'].generation, gensBeforePack.api);
  assert.equal(clusterAfterPack.deployments['mdn-agents-worker'].generation, gensBeforePack.worker);
  assert.equal(clusterAfterPack.deployments['mdn-agents-worker-isolated'].generation, gensBeforePack.isolated);
  assert.ok(clusterAfterPack.configMaps['mdn-agents-packs-catalog'], 'Packs catalog ConfigMap must be persisted');

  // Assert real packs were extracted inside the fake pod packs dir!
  const podPacksDir = join(k8s.podFsRoot, 'var/lib/mdn-agents/packs');
  const podPackCatalog = JSON.parse(readFileSync(join(podPacksDir, 'pack-catalog.json'), 'utf8'));
  assert.equal(podPackCatalog.solution, 'mdn-agents-packs');
  assert.ok(podPackCatalog.packCount >= 1);
  for (const p of podPackCatalog.packs) {
    assert.ok(existsSync(join(podPacksDir, p.id)), `Expected pod pack dir ${p.id}`);
  }

  // Assert receipt & Hub fleet readback preserve base `mdn-agents` and record `mdn-agents-packs`!
  assert.equal(k8sPackRes.receipt.digest, packsV1.archiveDigest);
  assert.equal(k8sPackRes.receipt.installation.digest, agentV1.archiveDigest);
  assert.equal(k8sPackRes.receipt.installation.agentPackDigest, packsV1.archiveDigest);
  assert.equal(k8sPackRes.receipt.installation.components['mdn-agents'].archiveDigest, agentV1.archiveDigest);
  assert.equal(k8sPackRes.receipt.installation.components['mdn-agents-packs'].archiveDigest, packsV1.archiveDigest);
  assert.equal(k8sPackRes.receipt.installation.components['mdn-agents-packs'].kind, 'agent-pack');
  assert.equal(k8sPackRes.receipt.installation.components['mdn-agents-packs'].packCount, podPackCatalog.packCount);

  const k8sHubAfterPack = (await opFetch('/api/v1/installations')).body.find(i => i.installationId === k8sTarget);
  assert.equal(k8sHubAfterPack.drift, 'in_sync');
  assert.equal(k8sHubAfterPack.actual.overlayDigest, packsV1.archiveDigest);
  assert.equal(k8sHubAfterPack.actual.archiveDigest, agentV1.archiveDigest);
  assert.equal(k8sHubAfterPack.actual.solutionVersion, baseVersion);
  assert.equal(k8sHubAfterPack.actual.components['mdn-agents'].archiveDigest, agentV1.archiveDigest);
  assert.equal(k8sHubAfterPack.actual.components['mdn-agents-packs'].archiveDigest, packsV1.archiveDigest);
  assert.equal(k8sHubAfterPack.actual.components['mdn-agents-packs'].packCount, podPackCatalog.packCount);

  // Subsequent K8s heartbeat MUST return noop with ZERO additional kubectl or hook calls!
  const k8sKubectlBeforeNoop = readFileSync(k8s.kubectlLog, 'utf8');
  const k8sHooksBeforeNoop = readFileSync(k8s.hooksLog, 'utf8');
  const k8sPackNoopNode = JSON.parse((await execFileAsync(
    process.execPath,
    [join(repoRoot, 'spoke.mjs'), `--config=${k8sSpokeCfg}`, '--once'],
    { env: k8s.env, encoding: 'utf8' },
  )).stdout);
  assert.equal(k8sPackNoopNode.action, 'noop');
  assert.equal(k8sPackNoopNode.reason, 'in_sync');
  assert.equal(k8sPackNoopNode.report.actual.overlayDigest, packsV1.archiveDigest);
  assert.equal(readFileSync(k8s.kubectlLog, 'utf8'), k8sKubectlBeforeNoop, 'Post-pack K8s Node noop must not re-invoke kubectl');
  assert.equal(readFileSync(k8s.hooksLog, 'utf8'), k8sHooksBeforeNoop);

  // Verify `mdn-kubernetes verify` for `agent-pack` matches apply receipt and fails closed on wrong digest!
  const k8sVerifyPackOut = JSON.parse(execFileSync(
    'bash',
    [k8sAdapter, 'verify', k8sTarget, packsV1.archiveDigest, ''],
    { env: { ...k8s.env, MDN_PRODUCT_KIND: 'agent-pack' }, encoding: 'utf8' },
  ));
  assert.deepEqual(k8sVerifyPackOut, k8sPackRes.receipt);
  assert.throws(() => execFileSync(
    'bash',
    [k8sAdapter, 'verify', k8sTarget, '0'.repeat(64), ''],
    { env: { ...k8s.env, MDN_PRODUCT_KIND: 'agent-pack' }, stdio: 'pipe' },
  ));

  // (b.3) Upgrade real `mdn-agents` v1 -> v2 on K8s (using `spoke-rs` if compiled, else `spoke.mjs`)
  //       confirming all 3 deployments roll to `ociImageV2` while preserving `mdn-agents-packs`!
  assert.equal((await opFetch(`/api/v1/installations/${k8sTarget}/desired`, {
    method: 'PUT',
    body: JSON.stringify({
      desiredSolutionVersion: v2Version,
      desiredArchiveDigest: agentV2.archiveDigest,
    }),
  })).status, 200);

  const k8sUpgradeOut = existsSync(rustSpokeBin)
    ? JSON.parse((await execFileAsync(rustSpokeBin, ['--config', k8sSpokeCfg, '--once'], {
      env: k8s.env,
      encoding: 'utf8',
    })).stdout)
    : JSON.parse((await execFileAsync(process.execPath, [join(repoRoot, 'spoke.mjs'), `--config=${k8sSpokeCfg}`, '--once'], {
      env: k8s.env,
      encoding: 'utf8',
    })).stdout);

  assert.equal(k8sUpgradeOut.action, 'applied');
  assert.equal(k8sUpgradeOut.postReport.actual.solutionVersion, v2Version);
  assert.equal(k8sUpgradeOut.postReport.actual.archiveDigest, agentV2.archiveDigest);
  assert.equal(k8sUpgradeOut.postReport.actual.overlayDigest, packsV1.archiveDigest);
  assert.equal(k8sUpgradeOut.postReport.actual.components['mdn-agents'].archiveDigest, agentV2.archiveDigest);
  assert.equal(k8sUpgradeOut.postReport.actual.components['mdn-agents-packs'].archiveDigest, packsV1.archiveDigest);

  const k8sHubAfterV2 = (await opFetch('/api/v1/installations')).body.find(i => i.installationId === k8sTarget);
  assert.equal(k8sHubAfterV2.drift, 'in_sync');
  assert.equal(k8sHubAfterV2.actual.archiveDigest, agentV2.archiveDigest);
  assert.equal(k8sHubAfterV2.actual.overlayDigest, packsV1.archiveDigest);

  const k8sVerifyV2Out = JSON.parse(execFileSync(
    'bash',
    [k8sAdapter, 'verify', k8sTarget, agentV2.archiveDigest, ''],
    { env: { ...k8s.env, MDN_PRODUCT_KIND: 'agent' }, encoding: 'utf8' },
  ));
  assert.equal(k8sVerifyV2Out.installation.ociImage, ociImageV2);
  assert.equal(k8sVerifyV2Out.installation.images.api, ociImageV2);
  assert.equal(k8sVerifyV2Out.installation.images.worker, ociImageV2);
  assert.equal(k8sVerifyV2Out.installation.deployments['mdn-agents-worker-isolated'].image, ociImageV2);
  assert.equal(k8sVerifyV2Out.installation.agentPackDigest, packsV1.archiveDigest);
  assert.equal(k8sVerifyV2Out.installation.components['mdn-agents-packs'].archiveDigest, packsV1.archiveDigest);
  assert.match(readFileSync(k8s.hooksLog, 'utf8'), new RegExp(`before-upgrade:${agentV2.archiveDigest}`));

  // (b.3b) Hot-apply real `mdn-agents-packs` v2 on K8s via compiled Rust `apollo-spoke` (or `spoke.mjs` fallback),
  //        verifying Hub `drift === 'in_sync'`, `actual.overlayDigest === packsV2.archiveDigest`, and subsequent `noop`!
  const clusterBeforePackV2 = JSON.parse(readFileSync(k8s.clusterStateFile, 'utf8'));
  assert.equal((await opFetch(`/api/v1/installations/${k8sTarget}/overlay`, {
    method: 'PUT',
    body: JSON.stringify({ overlayDigest: packsV2.archiveDigest }),
  })).status, 200);

  const k8sPackV2Res = existsSync(rustSpokeBin)
    ? JSON.parse((await execFileAsync(rustSpokeBin, ['--config', k8sSpokeCfg, '--once'], {
      env: k8s.env,
      encoding: 'utf8',
    })).stdout)
    : JSON.parse((await execFileAsync(process.execPath, [join(repoRoot, 'spoke.mjs'), `--config=${k8sSpokeCfg}`, '--once'], {
      env: k8s.env,
      encoding: 'utf8',
    })).stdout);
  assert.equal(k8sPackV2Res.action, 'applied');
  assert.equal(k8sPackV2Res.directive.kind, 'agent-pack');
  assert.equal(k8sPackV2Res.directive.migrationMode, 'online');

  const clusterAfterPackV2 = JSON.parse(readFileSync(k8s.clusterStateFile, 'utf8'));
  assert.equal(clusterAfterPackV2.deployments['mdn-agents-api'].generation, clusterBeforePackV2.deployments['mdn-agents-api'].generation);
  assert.equal(clusterAfterPackV2.deployments['mdn-agents-worker'].generation, clusterBeforePackV2.deployments['mdn-agents-worker'].generation);
  assert.equal(clusterAfterPackV2.deployments['mdn-agents-worker-isolated'].generation, clusterBeforePackV2.deployments['mdn-agents-worker-isolated'].generation);

  const k8sHubAfterPackV2 = (await opFetch('/api/v1/installations')).body.find(i => i.installationId === k8sTarget);
  assert.equal(k8sHubAfterPackV2.drift, 'in_sync');
  assert.equal(k8sHubAfterPackV2.actual.overlayDigest, packsV2.archiveDigest);
  assert.equal(k8sHubAfterPackV2.actual.archiveDigest, agentV2.archiveDigest);
  assert.equal(k8sHubAfterPackV2.actual.components['mdn-agents'].archiveDigest, agentV2.archiveDigest);
  assert.equal(k8sHubAfterPackV2.actual.components['mdn-agents-packs'].archiveDigest, packsV2.archiveDigest);

  const k8sKubectlBeforeV2Noop = readFileSync(k8s.kubectlLog, 'utf8');
  const k8sHooksBeforeV2Noop = readFileSync(k8s.hooksLog, 'utf8');
  const k8sPackV2Noop = existsSync(rustSpokeBin)
    ? JSON.parse((await execFileAsync(rustSpokeBin, ['--config', k8sSpokeCfg, '--once'], {
      env: k8s.env,
      encoding: 'utf8',
    })).stdout)
    : JSON.parse((await execFileAsync(process.execPath, [join(repoRoot, 'spoke.mjs'), `--config=${k8sSpokeCfg}`, '--once'], {
      env: k8s.env,
      encoding: 'utf8',
    })).stdout);
  assert.equal(k8sPackV2Noop.action, 'noop');
  assert.equal(k8sPackV2Noop.reason, 'in_sync');
  assert.equal(k8sPackV2Noop.report.actual.overlayDigest, packsV2.archiveDigest);
  assert.equal(readFileSync(k8s.kubectlLog, 'utf8'), k8sKubectlBeforeV2Noop, 'Post-pack-v2 K8s noop must not re-invoke kubectl');
  assert.equal(readFileSync(k8s.hooksLog, 'utf8'), k8sHooksBeforeV2Noop);

  // (b.4) OCI-only K8s maintenance-mode rollout (empty archive, MDN_OCI_IMAGE only) must scale down,
  //       invoke backup hook, update images via `kubectl set image`, scale replicas back up, and pass `verify`!
  const ociImageV3 = `ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:${sha256('mdn-agents-real-oci-v3')}`;
  const dOciV3 = sha256('mdn-agents-oci-only-v3');
  const k8sOciMaintOut = JSON.parse(execFileSync(
    'bash',
    [k8sAdapter, 'apply', k8sTarget, dOciV3, ''],
    {
      env: {
        ...k8s.env,
        MDN_PRODUCT_KIND: 'agent',
        MDN_MIGRATION_MODE: 'maintenance',
        MDN_OCI_IMAGE: ociImageV3,
        MDN_PRODUCT_VERSION: nextPatch(v2Version),
      },
      encoding: 'utf8',
    },
  ));
  assert.equal(k8sOciMaintOut.digest, dOciV3);
  assert.equal(k8sOciMaintOut.installation.ociImage, ociImageV3);
  assert.equal(k8sOciMaintOut.installation.migrationMode, 'maintenance');
  assert.equal(k8sOciMaintOut.installation.deployments['mdn-agents-api'].replicas, 1);
  assert.equal(k8sOciMaintOut.installation.deployments['mdn-agents-api'].image, ociImageV3);
  assert.equal(k8sOciMaintOut.installation.components['mdn-agents-packs'].archiveDigest, packsV2.archiveDigest);
  assert.match(readFileSync(k8s.hooksLog, 'utf8'), new RegExp(`backup:${dOciV3}`));

  const k8sVerifyV3Out = JSON.parse(execFileSync(
    'bash',
    [k8sAdapter, 'verify', k8sTarget, dOciV3, ''],
    { env: k8s.env, encoding: 'utf8' },
  ));
  assert.deepEqual(k8sVerifyV3Out, k8sOciMaintOut);
});

test('an incompatible runtime change requires a coordinated Agent Pack replacement', () => {
  const release = (kind, version) => ({
    kind, solution: kind === 'agent' ? 'mdn-agents' : 'mdn-agents-packs',
    solutionVersion: version, archiveDigest: sha256(kind + version), channel: 'release',
    dependencies: kind === 'agent' ? {} : { 'mdn-agents': `^${version}` },
  });
  const installed = [release('agent', '0.3.0'), release('agent-pack', '0.3.0')];
  const target = release('agent', '0.4.0');
  const replacement = release('agent-pack', '0.4.0');
  const options = {
    currentComponents: Object.fromEntries(installed.map(r => [r.solution, {
      version: r.solutionVersion, archiveDigest: r.archiveDigest,
    }])),
    targetProduct: target.solution, targetDigest: target.archiveDigest,
    catalog: [...installed, target],
  };
  assert.throws(() => solveUpgradePlan(options), { code: 'SOLVER_CONFLICT' });
  const plan = solveUpgradePlan({ ...options, catalog: [...options.catalog, replacement] });
  assert.deepEqual(plan.steps.map(step => step.archiveDigest), [target.archiveDigest, replacement.archiveDigest]);
});

test('v0.8 agents-descriptor.mjs fail-closed security validation (path traversal, mutable OCI tags, YAML parser)', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v08-agents-desc-sec-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  // Reject path traversal in rolloutDescriptor.
  const badRelDir = join(dir, 'bad-rel');
  mkdirSync(badRelDir, { recursive: true });
  writeFileSync(join(badRelDir, 'release-descriptor.json'), JSON.stringify({
    solution: 'mdn-agents',
    solutionVersion: '0.1.0',
    kind: 'agent',
    rolloutDescriptor: '../../etc/passwd',
  }));
  assert.throws(() => parseReleaseDescriptor(badRelDir), /Path traversal/i);

  // Reject mutable :latest image tags in prepareK8sOverlay.
  const srcOverlay = join(dir, 'src-k8s');
  mkdirSync(srcOverlay, { recursive: true });
  writeFileSync(join(srcOverlay, 'kustomization.yaml'), 'apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nnamespace: agent-os\nresources:\n  - namespace.yaml\n  - api.yaml\n');
  assert.throws(() => prepareK8sOverlay(srcOverlay, join(dir, 'dst-k8s'), {
    targetNamespace: 'prod-1',
    ociImage: 'ghcr.io/proerror77/mdn-agents/mdn-agents-api:latest',
    deployments: [{ name: 'mdn-agents-api', container: 'api' }],
  }), /Invalid pinned OCI image/i);

  // Verify valid kustomization.yaml output parses cleanly via parseSimpleYaml.
  const validImg = `ghcr.io/proerror77/mdn-agents/mdn-agents-api@sha256:${'a'.repeat(64)}`;
  prepareK8sOverlay(srcOverlay, join(dir, 'dst-k8s-ok'), {
    targetNamespace: 'prod-1',
    ociImage: validImg,
    deployments: [{ name: 'mdn-agents-api', container: 'api' }],
    defaultRepository: 'ghcr.io/proerror77/mdn-agents/mdn-agents-api',
  });
  const parsedKust = parseSimpleYaml(readFileSync(join(dir, 'dst-k8s-ok/kustomization.yaml'), 'utf8'));
  assert.equal(parsedKust.namespace, 'prod-1');
  assert.deepEqual(parsedKust.resources, ['api.yaml']);
  assert.equal(parsedKust.images[0].digest, `sha256:${'a'.repeat(64)}`);
});
