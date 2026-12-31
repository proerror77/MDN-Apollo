import { testDatabase, testRegistry } from './postgres.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
import { createHash, generateKeyPairSync } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  atomicSwapSymlink,
  backupEnvFile,
  bootoutLaunchdService,
  bootstrapLaunchdService,
  computeFileSha256,
  inspectLaunchdService,
  kickstartLaunchdService,
  parseLaunchctlPrint,
  restoreEnvFile,
  updateEnvFileAtomic,
  verifyFileSha256,
  waitForLaunchdService,
} from '../adapters/launchd/launchd-helper.mjs';
import { runFoundryEngineRollout } from '../adapters/foundry/mdn-foundry-rollout.mjs';
import { runFoundryOntologyRollout } from '../adapters/foundry/mdn-ontology-rollout.mjs';
import { applyAirgapBundle, exportAirgapBundle } from '../airgap.mjs';
import { buildFleetReport } from '../fleet-report.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';
import { signReleaseAttestation } from '../signing.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const execFileAsync = promisify(execFile);
const repoRoot = resolve(__dirname, '..');
const rolloutBin = join(repoRoot, 'adapters/vm/mdn-rollout');
const k8sBin = join(repoRoot, 'kubernetes/mdn-kubernetes');

const sha = s => createHash('sha256').update(s).digest('hex');

function makeEd25519() {
  const kp = generateKeyPairSync('ed25519');
  return {
    priv: kp.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    pub: kp.publicKey.export({ type: 'spki', format: 'pem' }),
  };
}

function listenServer(srv) {
  return new Promise((resolvePromise, rejectPromise) => {
    srv.once('error', rejectPromise);
    srv.listen(0, '127.0.0.1', () => resolvePromise(srv.address().port));
  });
}

function closeServer(srv) {
  return new Promise(resolvePromise => {
    if (!srv) return resolvePromise();
    srv.closeAllConnections?.();
    srv.close(() => resolvePromise());
  });
}

function createTarGz(srcDir, outFile) {
  execFileSync('tar', ['-czf', outFile, '-C', srcDir, '.'], { stdio: ['ignore', 'pipe', 'pipe'] });
  return createHash('sha256').update(readFileSync(outFile)).digest('hex');
}

/**
 * Creates a stateful mock `launchctl` executable backed by a JSON state file so tests
 * can exercise real `bootstrap`, `kickstart -k`, `bootout`, `print` PID/exit checks, and rollback
 * on both Linux and macOS without touching host launchd.
 */
function createMockLaunchctl(dir, { envFiles = {}, onKickstartHook = null } = {}) {
  const statePath = join(dir, 'launchctl-state.json');
  const logPath = join(dir, 'launchctl.log');
  writeFileSync(statePath, JSON.stringify({ services: {}, nextPid: 41000 }, null, 2));
  const scriptPath = join(dir, 'mock-launchctl');
  writeFileSync(scriptPath, `#!/usr/bin/env node
const fs = require('node:fs');
const statePath = ${JSON.stringify(statePath)};
const logPath = ${JSON.stringify(logPath)};
const envFiles = ${JSON.stringify(envFiles)};
const hookPath = ${JSON.stringify(onKickstartHook)};

const args = process.argv.slice(2);
fs.appendFileSync(logPath, args.join(' ') + '\\n');
const state = JSON.parse(fs.readFileSync(statePath, 'utf8'));
const cmd = args[0];

function save() {
  fs.writeFileSync(statePath, JSON.stringify(state, null, 2));
}

if (cmd === 'bootstrap') {
  const [domain, plist] = args.slice(1);
  if (!fs.existsSync(plist)) {
    console.error('Bootstrap failed: 5: Input/output error');
    process.exit(5);
  }
  const plistText = fs.readFileSync(plist, 'utf8');
  const m = /<key>Label<\\/key>\\s*<string>([^<]+)<\\/string>/.exec(plistText);
  const label = m ? m[1] : require('node:path').basename(plist, '.plist');
  const key = domain + '/' + label;
  state.services[key] = state.services[key] || { loaded: true, state: 'waiting', pid: null, lastExitCode: 0, workingDirectory: null };
  state.services[key].loaded = true;
  save();
  process.exit(0);
}

if (cmd === 'bootout') {
  const target = args[1];
  if (!state.services[target]) {
    console.error('Boot-out failed: 113: Could not find specified service');
    process.exit(113);
  }
  delete state.services[target];
  save();
  process.exit(0);
}

if (cmd === 'kickstart') {
  const target = args[args.length - 1];
  const svc = state.services[target];
  if (!svc || !svc.loaded) {
    console.error('Could not find service "' + target + '"');
    process.exit(113);
  }
  const label = target.split('/').pop();
  if (svc.failOnKickstart) {
    svc.state = 'waiting';
    svc.pid = null;
    svc.lastExitCode = 78;
    save();
    process.exit(0);
  }
  state.nextPid += 1;
  svc.state = 'running';
  svc.pid = state.nextPid;
  svc.lastExitCode = 0;
  if (envFiles[label] && fs.existsSync(envFiles[label])) {
    const txt = fs.readFileSync(envFiles[label], 'utf8');
    const em = /^MDN_FOUNDRY_ENGINE_DIR=(.+)$/m.exec(txt);
    if (em) svc.workingDirectory = em[1].replace(/^"|"$/g, '');
  }
  if (hookPath && fs.existsSync(hookPath)) {
    const hookFn = require(hookPath);
    hookFn(label, svc, state);
  }
  save();
  process.exit(0);
}

if (cmd === 'print') {
  const target = args[1];
  const svc = state.services[target];
  if (!svc || !svc.loaded) {
    console.error('Could not find service "' + target + '" in domain');
    process.exit(113);
  }
  const lines = [
    target + ' = {',
    '  state = ' + svc.state,
  ];
  if (svc.pid) lines.push('  pid = ' + svc.pid);
  lines.push('  last exit code = ' + (svc.lastExitCode === null ? '(never exited)' : svc.lastExitCode));
  if (svc.workingDirectory) lines.push('  working directory = ' + svc.workingDirectory);
  lines.push('}');
  console.log(lines.join('\\n'));
  process.exit(0);
}

console.error('Unsupported mock launchctl command: ' + cmd);
process.exit(2);
`, { mode: 0o755 });

  return {
    launchctlBin: scriptPath,
    statePath,
    logPath,
    readState: () => JSON.parse(readFileSync(statePath, 'utf8')),
    writeState: (next) => writeFileSync(statePath, JSON.stringify(next, null, 2)),
  };
}

// =============================================================================
// 1. Portable macOS `launchd` helper + Darwin `mdn-agents` VM rollout
// =============================================================================
test('Wave3 [P1-4C]: launchd-helper portable SHA-256, atomic symlink/env backup+restore, PID/exit verify, and mdn-agents launchd rollout', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-w3-launchd-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  // 1a. Portable SHA-256 + atomic symlink swap + env backup/update/restore
  const sampleFile = join(dir, 'sample.bin');
  writeFileSync(sampleFile, 'hello-darwin-launchd');
  const expectedSha = sha('hello-darwin-launchd');
  assert.equal(await computeFileSha256(sampleFile), expectedSha);
  assert.equal(await verifyFileSha256(sampleFile, expectedSha), expectedSha);
  await assert.rejects(() => verifyFileSha256(sampleFile, '0'.repeat(64)), /SHA-256 mismatch/);

  const v1Dir = join(dir, 'v1');
  const v2Dir = join(dir, 'v2');
  mkdirSync(v1Dir);
  mkdirSync(v2Dir);
  const curLink = join(dir, 'current');
  atomicSwapSymlink(v1Dir, curLink);
  assert.equal(realpathSync(curLink), v1Dir);
  atomicSwapSymlink(v2Dir, curLink);
  assert.equal(realpathSync(curLink), v2Dir);

  const envFile = join(dir, 'foundry.env');
  writeFileSync(envFile, '# comment\nPORT=4780\nMDN_FOUNDRY_ENGINE_DIR=/old/dir\n');
  const bak = backupEnvFile(envFile);
  updateEnvFileAtomic(envFile, { MDN_FOUNDRY_ENGINE_DIR: v2Dir, EXTRA_FLAG: 'hello world' });
  const updatedText = readFileSync(envFile, 'utf8');
  assert.match(updatedText, /^# comment$/m);
  assert.match(updatedText, /^PORT=4780$/m);
  assert.match(updatedText, new RegExp(`^MDN_FOUNDRY_ENGINE_DIR=${v2Dir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'm'));
  assert.match(updatedText, /^EXTRA_FLAG="hello world"$/m);
  restoreEnvFile(bak);
  assert.equal(readFileSync(envFile, 'utf8'), '# comment\nPORT=4780\nMDN_FOUNDRY_ENGINE_DIR=/old/dir\n');

  // 1b. parseLaunchctlPrint + bootstrap/kickstart/wait/crash detection/bootout
  const parsed = parseLaunchctlPrint(`
gui/501/com.mdn.foundry.company = {
  state = running
  pid = 51234
  last exit code = 0
  working directory = /opt/mdn-foundry/releases/abc
  program = /usr/local/bin/node
  runs = 2
}`);
  assert.equal(parsed.active, true);
  assert.equal(parsed.pid, 51234);
  assert.equal(parsed.lastExitCode, 0);
  assert.equal(parsed.workingDirectory, '/opt/mdn-foundry/releases/abc');

  const mock = createMockLaunchctl(dir);
  const plistPath = join(dir, 'com.mdn.test.plist');
  writeFileSync(plistPath, `<plist><dict><key>Label</key><string>com.mdn.test</string></dict></plist>`);

  assert.equal(inspectLaunchdService({ domain: 'gui/501', label: 'com.mdn.test', launchctlBin: mock.launchctlBin }).loaded, false);
  bootstrapLaunchdService({ domain: 'gui/501', label: 'com.mdn.test', plistPath, launchctlBin: mock.launchctlBin });
  const ks = kickstartLaunchdService({ domain: 'gui/501', label: 'com.mdn.test', plistPath, launchctlBin: mock.launchctlBin });
  assert.equal(ks.kickstarted, true);
  const verified = await waitForLaunchdService({
    domain: 'gui/501',
    label: 'com.mdn.test',
    launchctlBin: mock.launchctlBin,
    timeoutMs: 2000,
    pollIntervalMs: 30,
  });
  assert.equal(verified.active, true);
  assert.ok(verified.pid > 41000);

  // Crash loop (non-zero lastExitCode) fails fast!
  const st = mock.readState();
  st.services['gui/501/com.mdn.test'].failOnKickstart = true;
  mock.writeState(st);
  kickstartLaunchdService({ domain: 'gui/501', label: 'com.mdn.test', launchctlBin: mock.launchctlBin });
  await assert.rejects(() => waitForLaunchdService({
    domain: 'gui/501',
    label: 'com.mdn.test',
    launchctlBin: mock.launchctlBin,
    timeoutMs: 1000,
    pollIntervalMs: 30,
  }), /lastExitCode=78/);

  const bo = bootoutLaunchdService({ domain: 'gui/501', label: 'com.mdn.test', launchctlBin: mock.launchctlBin });
  assert.equal(bo.bootedOut, true);
  assert.equal(inspectLaunchdService({ domain: 'gui/501', label: 'com.mdn.test', launchctlBin: mock.launchctlBin }).loaded, false);

  // 1c. `adapters/vm/mdn-rollout` running `mdn-agents` (`kind: agent`) under `MDN_SERVICE_MANAGER=launchd`
  const etcDir = join(dir, 'etc-agents');
  const baseDir = join(dir, 'opt-agents');
  const stateDir = join(dir, 'var-agents');
  const plistDir = join(dir, 'plists');
  mkdirSync(etcDir, { recursive: true });
  mkdirSync(plistDir, { recursive: true });
  writeFileSync(join(etcDir, 'deployment-target'), 'mac-agents-1\n');
  writeFileSync(join(plistDir, 'com.mdn.agents.api.plist'), '<plist><dict><key>Label</key><string>com.mdn.agents.api</string></dict></plist>');

  const agentPkgDir = join(dir, 'agent-pkg-src');
  mkdirSync(join(agentPkgDir, 'deploy/apollo'), { recursive: true });
  writeFileSync(join(agentPkgDir, 'release-descriptor.json'), JSON.stringify({
    kind: 'agent',
    solution: 'mdn-agents',
    solutionVersion: '1.2.0',
    rolloutDescriptor: 'deploy/apollo/rollout-descriptor.yaml',
  }));
  writeFileSync(join(agentPkgDir, 'deploy/apollo/rollout-descriptor.yaml'), [
    'apiVersion: apollo.mdn/v1',
    'kind: AgentRolloutDescriptor',
    'spec:',
    '  products:',
    '    agent:',
    '      solution: mdn-agents',
    '      vm:',
    '        systemdUnits:',
    '          - mdn-agents-api.service',
    '        launchdLabels:',
    '          - com.mdn.agents.api',
  ].join('\n'));
  const agentTar = join(dir, 'mdn-agents-1.2.0.tar.gz');
  const agentSha = createTarGz(agentPkgDir, agentTar);

  const out = execFileSync('bash', [rolloutBin, 'apply', 'mac-agents-1', agentSha, agentTar, 'online', 'agent'], {
    encoding: 'utf8',
    env: {
      ...process.env,
      MDN_ETC_DIR: etcDir,
      MDN_BASE_DIR: baseDir,
      MDN_STATE_DIR: stateDir,
      MDN_SERVICE_MANAGER: 'launchd',
      MDN_LAUNCHD_DOMAIN: 'gui/501',
      MDN_LAUNCHCTL_BIN: mock.launchctlBin,
      MDN_LAUNCHD_PLIST_DIR: plistDir,
    },
  });
  const receipt = JSON.parse(out);
  assert.equal(receipt.target, 'mac-agents-1');
  assert.equal(receipt.digest, agentSha);
  assert.equal(receipt.installation.solutionVersion, '1.2.0');
  assert.equal(realpathSync(join(baseDir, 'current')), join(baseDir, 'releases', agentSha));
});

// =============================================================================
// 2. Native `mdn-foundry` Engine Adapter (apply, multi-instance health readback, rollback)
// =============================================================================
test('Wave3 [P1-4A]: mdn-foundry Engine adapter applies .tgz + prebuilt dir across multi-instance topology, reads live implementationDigest, and auto-rolls back on failure', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-w3-foundry-eng-')));
  const servers = [];
  t.after(async () => {
    for (const s of servers) await closeServer(s);
    rmSync(dir, { recursive: true, force: true });
  });

  const baseDir = join(dir, 'opt-foundry');
  const stateDir = join(dir, 'var-foundry');
  const envFileCompany = join(dir, 'company.env');
  const envFilePersonal = join(dir, 'personal.env');
  writeFileSync(envFileCompany, 'PORT=4780\nMDN_FOUNDRY_ENGINE_DIR=/initial\n');
  writeFileSync(envFilePersonal, 'PORT=4781\nMDN_FOUNDRY_ENGINE_DIR=/initial\n');

  const plistCompany = join(dir, 'com.mdn.foundry.company.plist');
  const plistPersonal = join(dir, 'com.mdn.foundry.personal.plist');
  const plistMcp = join(dir, 'com.mdn.mcp.plist');
  writeFileSync(plistCompany, '<plist><dict><key>Label</key><string>com.mdn.foundry.company</string></dict></plist>');
  writeFileSync(plistPersonal, '<plist><dict><key>Label</key><string>com.mdn.foundry.personal</string></dict></plist>');
  writeFileSync(plistMcp, '<plist><dict><key>Label</key><string>com.mdn.mcp</string></dict></plist>');

  // Dynamic mock Foundry HTTP servers that inspect the active `MDN_FOUNDRY_ENGINE_DIR` from their env file!
  const healthFailureMode = { personalFailForDigest: null };
  function makeInstanceServer(envPath, ontologyName) {
    const srv = createServer((req, res) => {
      if (req.url === '/health') {
        const envTxt = readFileSync(envPath, 'utf8');
        const m = /^MDN_FOUNDRY_ENGINE_DIR=(.+)$/m.exec(envTxt);
        const engDir = m ? m[1].replace(/^"|"$/g, '') : '';
        let manifest = {};
        if (engDir && existsSync(join(engDir, 'manifest.json'))) {
          manifest = JSON.parse(readFileSync(join(engDir, 'manifest.json'), 'utf8'));
        }
        if (ontologyName === 'PersonalLife' && healthFailureMode.personalFailForDigest && manifest.implementationDigest === healthFailureMode.personalFailForDigest) {
          res.writeHead(503, { 'content-type': 'application/json' });
          return res.end(JSON.stringify({ status: 'unhealthy', error: 'boot_migration_crash' }));
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          status: 'ok',
          foundryVersion: manifest.version || '0.12.0',
          ontologyRelease: `${ontologyName}-2026.12`,
          definitionDigest: sha(`${ontologyName}-def-v1`),
          implementationDigest: manifest.implementationDigest || sha('init'),
        }));
      }
      res.writeHead(404);
      res.end();
    });
    servers.push(srv);
    return srv;
  }

  const companyPort = await listenServer(makeInstanceServer(envFileCompany, 'MDNCompany'));
  const personalPort = await listenServer(makeInstanceServer(envFilePersonal, 'PersonalLife'));
  const mcpPort = await listenServer(makeInstanceServer(envFileCompany, 'mdn-mcp'));

  const mock = createMockLaunchctl(dir, {
    envFiles: {
      'com.mdn.foundry.company': envFileCompany,
      'com.mdn.foundry.personal': envFilePersonal,
      'com.mdn.mcp': envFileCompany,
    },
  });

  const migrationLog = join(dir, 'migrations.log');
  const migrationScript = join(dir, 'run-migration.mjs');
  writeFileSync(migrationScript, `import { appendFileSync } from 'node:fs';
appendFileSync(${JSON.stringify(migrationLog)}, [process.env.MDN_MIGRATION_MODE, process.env.MDN_ARCHIVE_DIGEST, process.env.MDN_FOUNDRY_ENGINE_DIR].join('|') + '\\n');
`);

  const configPath = join(dir, 'foundry-target.json');
  writeFileSync(configPath, JSON.stringify({
    target: 'local-mac-foundry',
    serviceManager: 'launchd',
    launchdDomain: 'gui/501',
    launchctlBin: mock.launchctlBin,
    baseDir,
    stateDir,
    envFile: envFileCompany,
    migrationCommand: [process.execPath, migrationScript],
    healthTimeoutMs: 2500,
    healthPollIntervalMs: 40,
    serviceTimeoutMs: 2500,
    instances: [
      {
        name: 'MDNCompany',
        role: 'gateway',
        service: 'com.mdn.foundry.company',
        plistPath: plistCompany,
        envFile: envFileCompany,
        healthUrl: `http://127.0.0.1:${companyPort}/health`,
      },
      {
        name: 'PersonalLife',
        role: 'gateway',
        service: 'com.mdn.foundry.personal',
        plistPath: plistPersonal,
        envFile: envFilePersonal,
        healthUrl: `http://127.0.0.1:${personalPort}/health`,
      },
      {
        name: 'mdn-mcp',
        role: 'mcp',
        service: 'com.mdn.mcp',
        plistPath: plistMcp,
        envFile: envFileCompany,
        healthUrl: `http://127.0.0.1:${mcpPort}/health`,
      },
    ],
  }, null, 2));

  // Build v0.13.0 standard `.tgz` engine archive (with `package/` npm-pack layout + `manifest.json`)
  const implV1 = sha('foundry-engine-impl-0.13.0');
  const pkgV1Src = join(dir, 'engine-v1-src');
  mkdirSync(join(pkgV1Src, 'package/dist'), { recursive: true });
  writeFileSync(join(pkgV1Src, 'package/manifest.json'), JSON.stringify({
    product: 'mdn-foundry',
    kind: 'engine',
    version: '0.13.0',
    implementationDigest: implV1,
    source: 'a'.repeat(40),
  }));
  writeFileSync(join(pkgV1Src, 'package/dist/index.js'), 'export const v = "0.13.0";\n');
  const tgzV1 = join(dir, 'mdn-foundry-engine-0.13.0.tgz');
  const digestV1 = createTarGz(pkgV1Src, tgzV1);

  // Apply v1 via `adapters/vm/mdn-rollout` delegation!
  const etcDir = join(dir, 'etc-foundry');
  mkdirSync(etcDir, { recursive: true });
  writeFileSync(join(etcDir, 'deployment-target'), 'local-mac-foundry\n');
  const { stdout: v1RawOut } = await execFileAsync('bash', [rolloutBin, 'apply', 'local-mac-foundry', digestV1, tgzV1, 'online', 'engine'], {
    encoding: 'utf8',
    env: {
      ...process.env,
      MDN_ETC_DIR: etcDir,
      MDN_BASE_DIR: baseDir,
      MDN_STATE_DIR: stateDir,
      MDN_FOUNDRY_CONFIG: configPath,
    },
  });
  const v1Receipt = JSON.parse(v1RawOut);
  assert.equal(v1Receipt.target, 'local-mac-foundry');
  assert.equal(v1Receipt.digest, digestV1);
  assert.equal(v1Receipt.installation.foundryVersion, '0.13.0');
  assert.equal(v1Receipt.installation.implementationDigest, implV1);
  assert.equal(v1Receipt.installation.ontologyRelease, 'MDNCompany-2026.12');
  assert.equal(v1Receipt.installation.definitionDigest, sha('MDNCompany-def-v1'));
  assert.equal(v1Receipt.installation.instances.PersonalLife.health.status, 'ok');
  assert.equal(v1Receipt.installation.instances['mdn-mcp'].health.status, 'ok');
  assert.match(readFileSync(envFileCompany, 'utf8'), new RegExp(`MDN_FOUNDRY_ENGINE_DIR=${join(baseDir, 'releases', digestV1)}`));
  assert.match(readFileSync(envFilePersonal, 'utf8'), new RegExp(`MDN_FOUNDRY_ENGINE_DIR=${join(baseDir, 'releases', digestV1)}`));
  assert.match(readFileSync(migrationLog, 'utf8'), new RegExp(`online\\|${digestV1}\\|`));

  // Verify v1 succeeds
  const verifyV1 = await runFoundryEngineRollout({
    op: 'verify',
    target: 'local-mac-foundry',
    digest: digestV1,
    configPath,
  });
  assert.equal(verifyV1.installation.implementationDigest, implV1);

  // Build v0.14.0 pre-built engine directory that fails `/health` on PersonalLife -> MUST auto-rollback to v1!
  const implV2Bad = sha('foundry-engine-impl-0.14.0-bad');
  const prebuiltV2Dir = join(dir, 'prebuilt-v2');
  mkdirSync(join(prebuiltV2Dir, 'dist'), { recursive: true });
  writeFileSync(join(prebuiltV2Dir, 'manifest.json'), JSON.stringify({
    product: 'mdn-foundry',
    kind: 'engine',
    version: '0.14.0',
    implementationDigest: implV2Bad,
  }));
  writeFileSync(join(prebuiltV2Dir, 'dist/index.js'), 'export const v = "0.14.0-bad";\n');
  const digestV2Bad = sha('prebuilt-v2-digest');
  healthFailureMode.personalFailForDigest = implV2Bad;

  await assert.rejects(
    () => runFoundryEngineRollout({
      op: 'apply',
      target: 'local-mac-foundry',
      digest: digestV2Bad,
      archivePath: prebuiltV2Dir,
      migrationMode: 'online',
      configPath,
    }),
    err => {
      assert.match(err.message, /cleanly rolled back/i);
      assert.equal(err.rolledBack, true);
      return true;
    },
  );

  // Confirm symlink AND BOTH env files were atomically restored back to v1!
  assert.equal(realpathSync(join(baseDir, 'current')), join(baseDir, 'releases', digestV1));
  assert.match(readFileSync(envFileCompany, 'utf8'), new RegExp(`MDN_FOUNDRY_ENGINE_DIR=${join(baseDir, 'releases', digestV1)}`));
  assert.match(readFileSync(envFilePersonal, 'utf8'), new RegExp(`MDN_FOUNDRY_ENGINE_DIR=${join(baseDir, 'releases', digestV1)}`));
  const verifyAfterRb = await runFoundryEngineRollout({
    op: 'verify',
    target: 'local-mac-foundry',
    digest: digestV1,
    configPath,
  });
  assert.equal(verifyAfterRb.installation.implementationDigest, implV1);
});

// =============================================================================
// 3. Foundry Ontology / Solution / Overlay / Function Adapter
// =============================================================================
test('Wave3 [P1-4B]: Foundry Ontology/Solution/Overlay adapter drives /ontology/services/* with idempotency and truthful live /health readback', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-w3-foundry-ont-')));
  let foundrySrv;
  t.after(async () => {
    await closeServer(foundrySrv);
    rmSync(dir, { recursive: true, force: true });
  });

  // Stateful mock Foundry HTTP control plane
  const liveState = {
    foundryVersion: '0.13.0',
    implementationDigest: sha('foundry-impl-0.13.0'),
    ontologyRelease: 'MDNCompany-1.0.0',
    definitionDigest: sha('def-1.0.0'),
    overlayDigest: null,
    overlayConfigDigest: null,
    installedSolutionViews: [],
    appliedComponents: [],
    calls: [],
  };

  foundrySrv = createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const bodyText = Buffer.concat(chunks).toString('utf8');
      const body = bodyText ? JSON.parse(bodyText) : {};
      liveState.calls.push({ method: req.method, url: req.url, auth: req.headers.authorization || null, idempotencyKey: req.headers['idempotency-key'] || null });

      if (req.method === 'GET' && req.url === '/health') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          status: 'ok',
          foundryVersion: liveState.foundryVersion,
          engineCoreDigest: liveState.implementationDigest,
          implementationDigest: liveState.implementationDigest,
          ontologyRelease: liveState.ontologyRelease,
          definitionDigest: liveState.definitionDigest,
          overlayDigest: liveState.overlayDigest,
          overlayConfigDigest: liveState.overlayConfigDigest,
        }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/installed_solution_views') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ items: liveState.installedSolutionViews }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/list_applied_components') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ items: liveState.appliedComponents }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/install_solution_package') {
        const pkg = body.package || body;
        liveState.ontologyRelease = pkg.ontologyRelease || `${pkg.solution}-${pkg.solutionVersion}`;
        liveState.definitionDigest = pkg.definitionDigest || sha(`def-${pkg.solutionVersion}`);
        liveState.installedSolutionViews = [{
          solution: pkg.solution,
          solutionVersion: pkg.solutionVersion,
          archiveDigest: pkg.archiveDigest || body.archiveDigest,
          definitionDigest: liveState.definitionDigest,
          ontologyRelease: liveState.ontologyRelease,
        }];
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, installed: true }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/prepare_solution_upgrade') {
        const pkg = body.package || body;
        liveState.preparedUpgrade = {
          installationId: 'inst-upgrade-210',
          solution: pkg.solution,
          solutionVersion: pkg.solutionVersion,
          archiveDigest: pkg.archiveDigest || body.archiveDigest,
          ontologyRelease: pkg.ontologyRelease,
          definitionDigest: pkg.definitionDigest,
          bundleDigest: pkg.bundleDigest || pkg.definitionDigest,
        };
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          ok: true,
          installationId: liveState.preparedUpgrade.installationId,
          bundleDigest: liveState.preparedUpgrade.bundleDigest,
        }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/evaluate_bundle_gate') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          ok: true,
          passed: true,
          allowed: true,
          bundleDigest: body.bundleDigest,
        }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/activate_solution_upgrade') {
        const prep = liveState.preparedUpgrade;
        if (!prep || body.installationId !== prep.installationId) {
          res.writeHead(400, { 'content-type': 'application/json' });
          return res.end(JSON.stringify({ error: 'unknown installationId' }));
        }
        liveState.ontologyRelease = prep.ontologyRelease;
        liveState.definitionDigest = prep.definitionDigest;
        liveState.installedSolutionViews = [{
          solution: prep.solution,
          solutionVersion: prep.solutionVersion,
          archiveDigest: prep.archiveDigest,
          definitionDigest: prep.definitionDigest,
          ontologyRelease: prep.ontologyRelease,
        }];
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, activated: prep.installationId }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/apply_component') {
        const manifest = body.manifest || body;
        const componentId = manifest.solution || manifest.componentId || body.componentId;
        if (body.kind === 'overlay') {
          liveState.overlayDigest = manifest.overlayDigest || body.archiveDigest;
          liveState.overlayConfigDigest = manifest.overlayConfigDigest || null;
        }
        liveState.appliedComponents = liveState.appliedComponents.filter(c => c.componentId !== componentId);
        liveState.appliedComponents.push({
          componentId,
          kind: body.kind,
          version: manifest.solutionVersion || body.solutionVersion,
          archiveDigest: body.archiveDigest,
          overlayDigest: manifest.overlayDigest ?? body.archiveDigest ?? null,
          overlayConfigDigest: manifest.overlayConfigDigest ?? null,
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, applied: componentId }));
      }
      res.writeHead(404);
      res.end();
    });
  });
  const port = await listenServer(foundrySrv);
  const stateDir = join(dir, 'state');

  const env = {
    ...process.env,
    MDN_FOUNDRY_URL: `http://127.0.0.1:${port}`,
    MDN_FOUNDRY_TOKEN: 'foundry-secret-token',
    MDN_FOUNDRY_STATE_DIR: stateDir,
    MDN_FOUNDRY_BASE_DIR: join(dir, 'base'),
  };

  // 3a. SolutionPackage install (`install_solution_package`)
  const solSrc = join(dir, 'sol-src');
  mkdirSync(solSrc, { recursive: true });
  const defDigestV2 = sha('mdn-company-def-2.0.0');
  writeFileSync(join(solSrc, 'solution-package.json'), JSON.stringify({
    kind: 'solution',
    solution: 'MDNCompany',
    solutionVersion: '2.0.0',
    ontologyRelease: 'MDNCompany-2.0.0',
    definitionDigest: defDigestV2,
    operation: 'install_solution_package',
  }));
  const solTar = join(dir, 'mdn-company-2.0.0.tar.gz');
  const solSha = createTarGz(solSrc, solTar);

  const solReceipt = await runFoundryOntologyRollout({
    op: 'apply',
    target: 'company-host',
    digest: solSha,
    archivePath: solTar,
    productKind: 'solution',
    env,
  });
  assert.equal(solReceipt.installation.ontologyRelease, 'MDNCompany-2.0.0');
  assert.equal(solReceipt.installation.definitionDigest, defDigestV2);
  assert.equal(solReceipt.installation.foundryVersion, '0.13.0');
  assert.equal(liveState.calls.filter(c => c.url === '/ontology/services/install_solution_package').length, 1);
  assert.equal(liveState.calls.filter(c => c.method === 'GET' && c.url.startsWith('/ontology/services/')).length, 0);

  // 3b. Idempotent re-apply MUST NOT POST `install_solution_package` a second time!
  const solReceiptAgain = await runFoundryOntologyRollout({
    op: 'apply',
    target: 'company-host',
    digest: solSha,
    archivePath: solTar,
    productKind: 'solution',
    env,
  });
  assert.equal(solReceiptAgain.installation.instances['company-host'].idempotent, true);
  assert.equal(liveState.calls.filter(c => c.url === '/ontology/services/install_solution_package').length, 1);

  // 3c. Solution upgrade flow (`prepare_solution_upgrade` + `evaluate_bundle_gate` + `activate_solution_upgrade`)
  const bundleSrc = join(dir, 'bundle-src');
  mkdirSync(bundleSrc, { recursive: true });
  const defDigestV21 = sha('mdn-company-def-2.1.0');
  writeFileSync(join(bundleSrc, 'bundle.json'), JSON.stringify({
    kind: 'solution',
    solution: 'MDNCompany',
    solutionVersion: '2.1.0',
    bundleDigest: defDigestV21,
    ontologyRelease: 'MDNCompany-2.1.0',
    definitionDigest: defDigestV21,
  }));
  const bundleTar = join(dir, 'cand-210.tar.gz');
  const bundleSha = createTarGz(bundleSrc, bundleTar);
  const bundleReceipt = await runFoundryOntologyRollout({
    op: 'apply',
    target: 'company-host',
    digest: bundleSha,
    archivePath: bundleTar,
    productKind: 'solution',
    env,
  });
  assert.equal(bundleReceipt.installation.ontologyRelease, 'MDNCompany-2.1.0');
  assert.equal(bundleReceipt.installation.definitionDigest, defDigestV21);
  assert.ok(liveState.calls.some(c => c.method === 'POST' && c.url === '/ontology/services/prepare_solution_upgrade'));
  assert.ok(liveState.calls.some(c => c.method === 'POST' && c.url === '/ontology/services/evaluate_bundle_gate'));
  assert.ok(liveState.calls.some(c => c.method === 'POST' && c.url === '/ontology/services/activate_solution_upgrade'));
  assert.equal(liveState.calls.filter(c => c.method === 'GET' && c.url.startsWith('/ontology/services/')).length, 0);

  // 3d. Overlay hot-apply (`apply_component`) + live overlayDigest/overlayConfigDigest readback
  const ovSrc = join(dir, 'ov-src');
  mkdirSync(ovSrc, { recursive: true });
  const ovCfgDigest = sha('overlay-cfg-v1');
  writeFileSync(join(ovSrc, 'overlay.json'), JSON.stringify({
    kind: 'overlay',
    solution: 'company-crm-overlay',
    solutionVersion: '1.1.0',
    overlayConfigDigest: ovCfgDigest,
  }));
  const ovTar = join(dir, 'overlay-1.1.0.tar.gz');
  const ovSha = createTarGz(ovSrc, ovTar);

  const ovReceipt = await runFoundryOntologyRollout({
    op: 'apply',
    target: 'company-host',
    digest: ovSha,
    archivePath: ovTar,
    productKind: 'overlay',
    env,
  });
  assert.equal(ovReceipt.installation.overlayDigest, ovSha);
  assert.equal(ovReceipt.installation.overlayConfigDigest, ovCfgDigest);
  assert.equal(ovReceipt.installation.components['company-crm-overlay'].archiveDigest, ovSha);

  // Verify succeeds on active overlay digest and fails closed on unknown digest
  const ovVerified = await runFoundryOntologyRollout({
    op: 'verify',
    target: 'company-host',
    digest: ovSha,
    productKind: 'overlay',
    env,
  });
  assert.equal(ovVerified.installation.overlayDigest, ovSha);
  await assert.rejects(() => runFoundryOntologyRollout({
    op: 'verify',
    target: 'company-host',
    digest: 'f'.repeat(64),
    productKind: 'overlay',
    env,
  }), /does not reflect expected overlay digest/);
});

// =============================================================================
// 4. Legacy EIGOS Failure-Path Recovery (VM mdn-rollout + K8s mdn-kubernetes)
// =============================================================================
test('Wave3 [P1-4D]: Legacy EIGOS VM mdn-rollout reverts $base/current on health-check failure & K8s mdn-kubernetes restores replicas on migration Job failure', t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-w3-eigos-rec-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  // 4a. VM EIGOS failure-path revert
  const vmDir = join(dir, 'vm');
  const etcDir = join(vmDir, 'etc');
  const baseDir = join(vmDir, 'opt');
  const stateDir = join(vmDir, 'var');
  const shimBin = join(vmDir, 'bin');
  mkdirSync(etcDir, { recursive: true });
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(shimBin, { recursive: true });
  writeFileSync(join(etcDir, 'deployment-target'), 'eigos-vm-1\n');
  writeFileSync(join(etcDir, 'before-upgrade'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  writeFileSync(join(etcDir, 'backup'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });

  const failMarker = join(vmDir, 'fail-health-on-digest');
  writeFileSync(join(etcDir, 'health-check'), `#!/usr/bin/env bash
if [[ -f ${JSON.stringify(failMarker)} && "$(cat ${JSON.stringify(failMarker)})" == "$1" ]]; then
  echo "simulated health-check failure for $1" >&2
  exit 1
fi
exit 0
`, { mode: 0o755 });

  const unitCwdFile = join(vmDir, 'unit-cwd.txt');
  writeFileSync(join(shimBin, 'systemctl'), `#!/usr/bin/env bash
case "$1" in
  start|restart)
    readlink -f "${baseDir}/current" > "${unitCwdFile}"
    exit 0 ;;
  stop|is-active) exit 0 ;;
  show) echo "99999"; exit 0 ;;
esac
exit 0
`, { mode: 0o755 });
  writeFileSync(join(shimBin, 'systemd-run'), `#!/usr/bin/env bash
workdir=""
while [[ $# -gt 0 ]]; do
  if [[ $1 == -p && $2 == WorkingDirectory=* ]]; then workdir="\${2#WorkingDirectory=}"; shift 2; continue; fi
  if [[ $1 == /usr/bin/env ]]; then shift; break; fi
  shift
done
while [[ $# -gt 0 && $1 == *=* ]]; do export "$1"; shift; done
cd "$workdir"
exec "$@"
`, { mode: 0o755 });
  writeFileSync(join(shimBin, 'readlink'), `#!/usr/bin/env bash
if [[ $1 == -f && $2 == /proc/*/cwd ]]; then
  cat "${unitCwdFile}"
  exit 0
fi
if [[ $1 == -f ]]; then
  ${JSON.stringify(process.execPath)} -e 'console.log(require("node:fs").realpathSync(process.argv[1]))' "$2"
  exit $?
fi
exec /usr/bin/readlink "$@"
`, { mode: 0o755 });

  const makeEigosBundle = (ver) => {
    const src = join(vmDir, `src-${ver}`);
    mkdirSync(join(src, 'apps'), { recursive: true });
    writeFileSync(join(src, 'install.mjs'), `import { cpSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
const dest = process.argv[2];
mkdirSync(dest, { recursive: true });
cpSync(dirname(fileURLToPath(import.meta.url)), dest, { recursive: true });
`);
    writeFileSync(join(src, 'apps/eigos-vm.js'), `const cmd = process.argv[2];
if (cmd === 'verify') {
  console.log(JSON.stringify({ instance: 'eigos-vm-1', storage: 'pg', release: 'eigos-${ver}', projection: 'p1', bindings: 'b1', runtime: 'r1' }));
}
`);
    const tar = join(vmDir, `eigos-${ver}.tar.gz`);
    return { tar, digest: createTarGz(src, tar) };
  };

  const b1 = makeEigosBundle('1.0.0');
  const b2 = makeEigosBundle('2.0.0');
  const vmEnv = {
    ...process.env,
    PATH: `${shimBin}:${process.env.PATH}`,
    MDN_ETC_DIR: etcDir,
    MDN_BASE_DIR: baseDir,
    MDN_STATE_DIR: stateDir,
    MDN_NODE_BIN: process.execPath,
  };

  // Install v1 cleanly
  const r1 = JSON.parse(execFileSync('bash', [rolloutBin, 'apply', 'eigos-vm-1', b1.digest, b1.tar, 'online', 'solution'], {
    encoding: 'utf8',
    env: vmEnv,
  }));
  assert.equal(r1.digest, b1.digest);
  assert.equal(realpathSync(join(baseDir, 'current')), join(baseDir, 'releases', b1.digest));

  // Upgrade to v2 with failing health-check -> MUST exit non-zero AND revert $base/current + services back to v1!
  writeFileSync(failMarker, b2.digest);
  assert.throws(() => execFileSync('bash', [rolloutBin, 'apply', 'eigos-vm-1', b2.digest, b2.tar, 'online', 'solution'], {
    encoding: 'utf8',
    env: vmEnv,
    stdio: ['ignore', 'pipe', 'pipe'],
  }));
  assert.equal(realpathSync(join(baseDir, 'current')), join(baseDir, 'releases', b1.digest), 'EIGOS VM must revert $base/current to v1 on health-check failure');
  assert.equal(readFileSync(unitCwdFile, 'utf8').trim(), join(baseDir, 'releases', b1.digest), 'EIGOS VM must restart units back on v1');

  // 4b. K8s EIGOS maintenance migration Job failure restores scaled-down replicas
  const k8sDir = join(dir, 'k8s');
  const siteRoot = join(k8sDir, 'sites');
  const siteDir = join(siteRoot, 'cust-k8s');
  const k8sBinDir = join(k8sDir, 'bin');
  mkdirSync(siteDir, { recursive: true });
  mkdirSync(k8sBinDir, { recursive: true });
  writeFileSync(join(siteDir, 'values.yaml'), 'replicaCount: 2\n');
  writeFileSync(join(siteDir, 'before-upgrade'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  writeFileSync(join(siteDir, 'backup'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  writeFileSync(join(siteDir, 'health-check'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });

  const imgDigest = `ghcr.io/mdn/eigos@sha256:${'a'.repeat(64)}`;
  const k8sStateFile = join(k8sDir, 'cluster-state.json');
  writeFileSync(k8sStateFile, JSON.stringify({
    replicas: { 'eigos-gateway': 2, 'eigos-worker': 3, 'eigos-indexer': 1 },
    scaleHistory: [],
  }));

  writeFileSync(join(k8sBinDir, 'flock'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  writeFileSync(join(k8sBinDir, 'helm'), `#!/usr/bin/env bash
if [[ $* == *" template "* ]]; then
  echo "kind: Job"
  exit 0
fi
exit 0
`, { mode: 0o755 });

  writeFileSync(join(k8sBinDir, 'kubectl'), `#!/usr/bin/env node
const fs = require('node:fs');
const stateFile = ${JSON.stringify(k8sStateFile)};
const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
const raw = process.argv.slice(2);
const args = [];
for (let i = 0; i < raw.length; i++) {
  if (raw[i] === '--context' || raw[i] === '--namespace' || raw[i] === '-n') { i++; continue; }
  args.push(raw[i]);
}
const cmd = args[0];
if (cmd === 'get' && args[1] === 'namespace') {
  console.log(args[2]);
  process.exit(0);
}
if (cmd === 'get' && args[1] === 'jobs') {
  console.log(JSON.stringify({ items: [] }));
  process.exit(0);
}
if (cmd === 'get' && args[1] === 'deployment') {
  const name = args[2];
  if (!(name in state.replicas)) process.exit(1);
  if (args.some(a => a.includes('.spec.replicas'))) {
    console.log(String(state.replicas[name]));
    process.exit(0);
  }
  console.log(name);
  process.exit(0);
}
if (cmd === 'get' && args[1] === 'pods') {
  console.log('');
  process.exit(0);
}
if (cmd === 'scale') {
  const dep = args[1].replace(/^deployment\\//, '');
  const repArg = args.find(a => a.startsWith('--replicas='));
  const rep = Number(repArg.split('=')[1]);
  state.replicas[dep] = rep;
  state.scaleHistory.push({ dep, rep });
  fs.writeFileSync(stateFile, JSON.stringify(state));
  process.exit(0);
}
if (cmd === 'rollout') {
  process.exit(0);
}
if (cmd === 'create') {
  console.log('job.batch/eigos-migration-fail');
  process.exit(0);
}
if (cmd === 'get' && args[1] === 'job.batch/eigos-migration-fail') {
  console.log('Failed ');
  process.exit(0);
}
process.exit(0);
`, { mode: 0o755 });

  const k8sDigest = sha('k8s-fail-mig');
  assert.throws(() => execFileSync('bash', [k8sBin, 'apply', 'cust-k8s', k8sDigest], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...process.env,
      PATH: `${k8sBinDir}:${process.env.PATH}`,
      MDN_K8S_SITE_ROOT: siteRoot,
      MDN_MIGRATION_MODE: 'maintenance',
      MDN_PRODUCT_KIND: 'solution',
      MDN_OCI_IMAGE: imgDigest,
      MDN_NODE_BIN: process.execPath,
    },
  }));

  const finalK8s = JSON.parse(readFileSync(k8sStateFile, 'utf8'));
  assert.deepEqual(finalK8s.replicas, { 'eigos-gateway': 2, 'eigos-worker': 3, 'eigos-indexer': 1 }, 'Failed K8s maintenance migration Job MUST restore all scaled-down replicas');
  assert.ok(finalK8s.scaleHistory.some(s => s.dep === 'eigos-gateway' && s.rep === 0), 'Should have scaled down to 0 before migration');
  assert.ok(finalK8s.scaleHistory.some(s => s.dep === 'eigos-gateway' && s.rep === 2), 'Should have scaled back up to 2 after migration failure');
});

// =============================================================================
// 5. Fleet Console UI v0.8 Contract & `/metrics` O(1) Non-Audit-Scan
// =============================================================================
test('Wave3 [P2-2]: Fleet Console UI v0.8 parity (strict CSP, zero innerHTML, live /health version, Logout, v0.8 telemetry) & /metrics O(1) non-audit-scan', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-w3-ui-metrics-')));
  let hub;
  t.after(async () => {
    if (hub) await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const pkgVersion = JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8')).version;
  const tokens = {
    viewer: 'viewer-w3-token-0123456789abcdef',
    operator: 'operator-w3-token-0123456789abcdef',
    approver: 'approver-w3-token-0123456789abcdef',
  };
  hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir: join(dir, 'artifacts'),
    principals: [
      { id: 'v1', role: 'viewer', token: tokens.viewer },
      { id: 'op1', role: 'operator', token: tokens.operator },
      { id: 'ap1', role: 'approver', token: tokens.approver },
    ],
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;

  // 5a. Static UI strict-CSP & v0.8 contract verification
  const htmlRes = await fetch(`${baseUrl}/`);
  assert.equal(htmlRes.status, 200);
  const csp = htmlRes.headers.get('content-security-policy') || '';
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /object-src 'none'/);
  assert.match(csp, /frame-ancestors 'none'/);
  const html = await htmlRes.text();
  assert.doesNotMatch(html, /v0\.4/, 'UI must no longer display stale v0.4 branding');
  assert.match(html, /id="hub-version-badge"/);
  assert.match(html, /id="logout-btn"/);
  assert.match(html, /id="verify-audit-btn"/);
  assert.doesNotMatch(html, /<script(?![^>]*src=)/i, 'Strict CSP: no inline scripts');
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i, 'Strict CSP: no inline event handlers');

  const jsRes = await fetch(`${baseUrl}/console/app.js`);
  assert.equal(jsRes.status, 200);
  const appJs = await jsRes.text();
  assert.doesNotMatch(appJs, /\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b/, 'UI must use zero innerHTML');
  assert.match(appJs, /fetch\(['"]\/health['"]/);
  assert.match(appJs, /sessionStorage\.removeItem\(['"]apollo_operator_token['"]\)/);
  assert.match(appJs, /blockedReason/);
  assert.match(appJs, /continuousHealthySince/);
  assert.match(appJs, /ociImage/);
  assert.match(appJs, /rollbackStatus|healthChecks/);
  assert.match(appJs, /\/api\/v1\/audit\/verify/);

  const healthRes = await (await fetch(`${baseUrl}/health`)).json();
  assert.equal(healthRes.version, pkgVersion);

  // 5b. Seed installation with v0.8 telemetry (ociImage, components, blockedReason, rollback checks, continuousHealthySince)
  const d1 = sha('ui-v08-rel-1');
  const oci1 = `ghcr.io/mdn/eigos@sha256:${'b'.repeat(64)}`;
  const spokeKp = makeEd25519();
  await hub.registry.registerRelease({
    archiveDigest: d1,
    solution: 'eigos',
    solutionVersion: '0.8.1',
    kind: 'solution',
    channel: 'release',
    ociImage: oci1,
  });
  await hub.registry.registerInstallation({
    installationId: 'ui-inst-1',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '0.8.1',
    desiredArchiveDigest: d1,
    publicKeyPem: spokeKp.pub,
  });
  const healthyReport = buildFleetReport({
    installationId: 'ui-inst-1',
    customer: 'acme',
    stage: 'production',
    solution: 'eigos',
    solutionVersion: '0.8.1',
    archiveDigest: d1,
    ociImage: oci1,
    components: { 'mdn-foundry': { kind: 'engine', version: '0.13.0', archiveDigest: sha('f-013') } },
    healthStatus: 'healthy',
    checks: { gateway: { ok: true }, rollback: { status: 'full', postRollbackProbeOk: true } },
    privateKeyPem: spokeKp.priv,
  });
  await hub.registry.ingestReport(healthyReport, { requireSignature: true });

  // Generate 30 more audit events
  for (let i = 0; i < 15; i++) {
    await hub.registry.pause('ui-inst-1', `reason-${i}`);
    await hub.registry.resume('ui-inst-1');
  }

  // 5c. Prove `/metrics` and `/api/v1/overview` NEVER call `verifyAuditChain()` synchronously (strictly O(1))!
  hub.registry._auditCheckpoint = null;
  hub.registry._auditRowsHashed = 0;
  let verifyCallCount = 0;
  const origVerify = hub.registry.verifyAuditChain.bind(hub.registry);
  hub.registry.verifyAuditChain = (...args) => {
    verifyCallCount += 1;
    return origVerify(...args);
  };

  for (let i = 0; i < 4; i++) {
    const mRes = await fetch(`${baseUrl}/metrics`, { headers: { authorization: `Bearer ${tokens.viewer}` } });
    assert.equal(mRes.status, 200);
    const mText = await mRes.text();
    assert.match(mText, /apollo_audit_chain_valid 1/);
    assert.match(mText, /apollo_audit_chain_verified 0/);
    assert.match(mText, /apollo_audit_chain_checked_events [1-9]\d*/);

    const oRes = await fetch(`${baseUrl}/api/v1/overview`, { headers: { authorization: `Bearer ${tokens.viewer}` } });
    assert.equal(oRes.status, 200);
    const ov = await oRes.json();
    assert.equal(ov.version, pkgVersion);
    assert.equal(ov.installations[0].desired.ociImage, oci1);
    assert.equal(ov.installations[0].actual.ociImage, oci1);
    assert.ok(ov.installations[0].continuousHealthySince);
    assert.equal(ov.installations[0].rollbackStatus.status, 'full');
    assert.equal(ov.installations[0].components['mdn-foundry'].version, '0.13.0');
  }
  // Append 2 more events and scrape again -> still ZERO verifyAuditChain calls and ZERO rows hashed!
  await hub.registry.pause('ui-inst-1', 'after-scrape');
  await hub.registry.resume('ui-inst-1');
  await fetch(`${baseUrl}/metrics`, { headers: { authorization: `Bearer ${tokens.viewer}` } });
  await fetch(`${baseUrl}/api/v1/overview`, { headers: { authorization: `Bearer ${tokens.viewer}` } });
  assert.equal(verifyCallCount, 0, '/metrics and /api/v1/overview MUST NOT call verifyAuditChain()');
  assert.equal(hub.registry._auditRowsHashed, 0, '/metrics and /api/v1/overview MUST hash 0 audit rows');

  // Explicit `/api/v1/audit/verify` runs verification and updates cached Prometheus metrics!
  const verRes = await (await fetch(`${baseUrl}/api/v1/audit/verify`, {
    headers: { authorization: `Bearer ${tokens.viewer}` },
  })).json();
  assert.equal(verRes.valid, true);
  assert.equal(verifyCallCount, 1);
  const mAfterVerify = await (await fetch(`${baseUrl}/metrics`, { headers: { authorization: `Bearer ${tokens.viewer}` } })).text();
  assert.match(mAfterVerify, /apollo_audit_chain_valid 1/);
  assert.match(mAfterVerify, /apollo_audit_chain_verified 1/);
  assert.equal(verifyCallCount, 1, 'Subsequent /metrics scrape must still be O(1)');

  // Tamper an audit row and call explicit `/api/v1/audit/verify` -> `/metrics` reflects `apollo_audit_chain_valid 0`!
  await hub.registry.pool.query(
    `UPDATE ${hub.registry._t('fleet_events')} SET detail=$1
     WHERE seq=(SELECT seq FROM ${hub.registry._t('fleet_events')} ORDER BY seq ASC LIMIT 1)`, [{ tampered: true }],
  );
  const brokenRes = await (await fetch(`${baseUrl}/api/v1/audit/verify`, {
    headers: { authorization: `Bearer ${tokens.viewer}` },
  })).json();
  assert.equal(brokenRes.valid, false);
  const mBroken = await (await fetch(`${baseUrl}/metrics`, { headers: { authorization: `Bearer ${tokens.viewer}` } })).text();
  assert.match(mBroken, /apollo_audit_chain_valid 0/);
});

// =============================================================================
// 6. Wave Abort Rollback Preservation (`pg-fleet.mjs`) & `airgap.mjs` Hardening
// =============================================================================
test('Wave3 [P2-1 & P2-3]: fleet_wave_targets preserves & restores prior desired state on halt/auto-halt, and airgap.mjs forwards env + runs health probes', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-w3-wave-airgap-')));
  let probeSrv;
  t.after(async () => {
    await closeServer(probeSrv);
    rmSync(dir, { recursive: true, force: true });
  });

  const reg = await testRegistry(t);

  const d1 = sha('wave-rel-1');
  const d2 = sha('wave-rel-2');
  const oci1 = `ghcr.io/mdn/eigos@sha256:${'1'.repeat(64)}`;
  const oci2 = `ghcr.io/mdn/eigos@sha256:${'2'.repeat(64)}`;
  await reg.registerRelease({ archiveDigest: d1, solution: 'eigos', solutionVersion: '1.0.0', channel: 'release', ociImage: oci1 });
  await reg.registerRelease({ archiveDigest: d2, solution: 'eigos', solutionVersion: '2.0.0', channel: 'release', ociImage: oci2 });

  const kpA = makeEd25519();
  const kpB = makeEd25519();
  for (const [id, kp] of [['inst-a', kpA], ['inst-b', kpB]]) {
    await reg.registerInstallation({
      installationId: id,
      customer: 'acme',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '1.0.0',
      desiredArchiveDigest: d1,
      publicKeyPem: kp.pub,
    });
    await reg.ingestReport(buildFleetReport({
      installationId: id,
      customer: 'acme',
      stage: 'production',
      solution: 'eigos',
      solutionVersion: '1.0.0',
      archiveDigest: d1,
      healthStatus: 'healthy',
      privateKeyPem: kp.priv,
    }), { requireSignature: true });
  }

  // 6a. Create wave -> verify previous_desired_* persisted on fleet_wave_targets
  const wave = await reg.createWave({
    solution: 'eigos',
    archiveDigest: d2,
    channel: 'release',
    stage: 'production',
    batchSizes: [1, 1],
    soakSeconds: 60,
  });
  assert.equal(wave.targets.length, 2);
  for (const wt of wave.targets) {
    assert.equal(wt.previousDesiredVersion, '1.0.0');
    assert.equal(wt.previousDesiredArchiveDigest, d1);
    assert.equal(wt.previousDesiredOciImage, oci1);
  }

  // Tick wave -> batch 0 (`inst-a`) advances desired to d2 (2.0.0)
  await reg.tickWave(wave.id);
  assert.equal((await reg.statusOne('inst-a')).desired.archiveDigest, d2);
  assert.equal((await reg.statusOne('inst-a')).desired.solutionVersion, '2.0.0');
  assert.equal((await reg.statusOne('inst-b')).desired.archiveDigest, d1);

  // Halt wave -> `inst-a` desired state is cleanly restored back to d1 (1.0.0)!
  const halted = await reg.haltWave(wave.id, 'operator_abort_test');
  assert.equal(halted.state, 'halted');
  assert.equal((await reg.statusOne('inst-a')).desired.archiveDigest, d1);
  assert.equal((await reg.statusOne('inst-a')).desired.solutionVersion, '1.0.0');
  assert.equal(halted.targets.find(x => x.installationId === 'inst-a').state, 'rolled_back');

  // 6b. Auto-halt on canary failure also restores prior desired state!
  const wave2 = await reg.createWave({
    solution: 'eigos',
    archiveDigest: d2,
    channel: 'release',
    stage: 'production',
    batchSizes: [1, 1],
    soakSeconds: 60,
    autoRecallOnCanaryFailure: false,
  });
  await reg.tickWave(wave2.id);
  assert.equal((await reg.statusOne('inst-a')).desired.archiveDigest, d2);
  await reg.ingestReport(buildFleetReport({
    installationId: 'inst-a',
    customer: 'acme',
    stage: 'production',
    solution: 'eigos',
    solutionVersion: '1.0.0',
    archiveDigest: d1,
    healthStatus: 'unhealthy',
    blockedReason: 'canary_boot_error',
    reportedAt: new Date(Date.now() + 2000).toISOString(),
    privateKeyPem: kpA.priv,
  }), { requireSignature: true });
  const autoHalted = await reg.tickWave(wave2.id);
  assert.equal(autoHalted.state, 'halted');
  assert.equal((await reg.statusOne('inst-a')).desired.archiveDigest, d1, 'Auto-halted wave must restore prior desired archiveDigest');
  assert.equal((await reg.statusOne('inst-a')).desired.solutionVersion, '1.0.0', 'Auto-halted wave must restore prior desired version');

  // 6c. `airgap.mjs`: env forwarding (`MDN_MIGRATION_MODE`, `MDN_PRODUCT_NAME`, `MDN_PRODUCT_KIND`) + live probe execution
  const pubKp = makeEd25519();
  const archiveFile = join(dir, 'overlay-airgap.tar.gz');
  writeFileSync(archiveFile, 'overlay-archive-payload-v1');
  const ovDigest = sha('overlay-archive-payload-v1');
  const ovSig = signReleaseAttestation({
    solution: 'acme-overlay',
    solutionVersion: '1.2.3',
    kind: 'overlay',
    archiveDigest: ovDigest,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  }, pubKp.priv, 'pub-w3');
  const regSigned = await testRegistry(t, {
    publisherPublicKeys: { 'pub-w3': pubKp.pub },
    requireSignature: true,
  });
  await regSigned.registerRelease({ signatureEnvelope: ovSig });
  await regSigned.registerInstallation({
    installationId: 'airgap-1',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: d1,
    publicKeyPem: kpA.pub,
  });

  const bundleOut = join(dir, 'airgap-bundle');
  const exported = await exportAirgapBundle({
    registry: regSigned,
    installationId: 'airgap-1',
    archivePath: archiveFile,
    archiveDigest: ovDigest,
    outputDir: bundleOut,
    publisherPrivateKeyPem: pubKp.priv,
    keyId: 'pub-w3',
  });
  assert.equal(exported.productKind, 'overlay');
  assert.equal(exported.productName, 'acme-overlay');
  assert.equal(exported.migrationMode, 'online');

  const capturedEnvPath = join(dir, 'airgap-adapter-env.json');
  const airgapAdapter = join(dir, 'airgap-adapter');
  writeFileSync(airgapAdapter, `#!/usr/bin/env node
const fs = require('node:fs');
const [op, target, digest] = process.argv.slice(2);
fs.writeFileSync(${JSON.stringify(capturedEnvPath)}, JSON.stringify({
  op,
  MDN_MIGRATION_MODE: process.env.MDN_MIGRATION_MODE,
  MDN_PRODUCT_NAME: process.env.MDN_PRODUCT_NAME,
  MDN_PRODUCT_KIND: process.env.MDN_PRODUCT_KIND,
}));
console.log(JSON.stringify({
  target,
  digest,
  installation: {
    instance: target,
    release: 'rel-1.2.3',
    projection: 'proj-1',
    overlayDigest: digest,
  },
}));
`, { mode: 0o755 });

  let probeHealthy = true;
  probeSrv = createServer((req, res) => {
    if (!probeHealthy) {
      res.writeHead(503, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: false, status: 'unhealthy' }));
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, status: 'ok', ontologyRelease: 'rel-1.2.3' }));
  });
  const probePort = await listenServer(probeSrv);

  // Passing health probe -> healthy report + verified env forwarding
  const okApply = await applyAirgapBundle({
    bundleDir: bundleOut,
    installationId: 'airgap-1',
    adapter: airgapAdapter,
    publisherPublicKeys: { 'pub-w3': pubKp.pub },
    spokePrivateKeyPem: kpA.priv,
    healthProbes: { http: [{ name: 'foundry', url: `http://127.0.0.1:${probePort}/health`, expectOntologyRelease: true }] },
  });
  assert.equal(okApply.probeOk, true);
  assert.equal(okApply.signedReport.health.status, 'healthy');
  assert.equal(okApply.signedReport.health.checks.foundry.ok, true);
  assert.equal(okApply.signedReport.blockedReason, null);
  const capturedEnv = JSON.parse(readFileSync(capturedEnvPath, 'utf8'));
  assert.equal(capturedEnv.MDN_MIGRATION_MODE, 'online');
  assert.equal(capturedEnv.MDN_PRODUCT_NAME, 'acme-overlay');
  assert.equal(capturedEnv.MDN_PRODUCT_KIND, 'overlay');

  // Failing health probe -> truthful UNHEALTHY report (never hardcoded 'healthy'!)
  probeHealthy = false;
  const badApply = await applyAirgapBundle({
    bundleDir: bundleOut,
    installationId: 'airgap-1',
    adapter: airgapAdapter,
    publisherPublicKeys: { 'pub-w3': pubKp.pub },
    spokePrivateKeyPem: kpA.priv,
    healthProbes: { http: [{ name: 'foundry', url: `http://127.0.0.1:${probePort}/health` }] },
  });
  assert.equal(badApply.probeOk, false);
  assert.equal(badApply.signedReport.health.status, 'unhealthy');
  assert.equal(badApply.signedReport.health.lastVerifiedAt, null);
  assert.match(badApply.signedReport.blockedReason, /health_probe_failed: foundry:HTTP_503/);
});

// =============================================================================
// 7. PostgreSQL 17 Parity (Wave Abort Rollback + Airgap Export via PgFleetRegistry)
// =============================================================================
const PG_TEST_URL = process.env.APOLLO_TEST_DATABASE_URL || null;
test('Wave3 [PG Parity]: PgFleetRegistry wave abort rollback preservation + airgap.mjs PostgreSQL export', {
  skip: !PG_TEST_URL ? 'APOLLO_TEST_DATABASE_URL not set (runs against postgres:17 in CI)' : false,
}, async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-w3-pg-')));
  const schema = `apollo_w3_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
  const pgReg = new PgFleetRegistry(PG_TEST_URL, { schema });
  await pgReg.initialize();
  t.after(async () => {
    try { await pgReg.pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`); } catch {}
    await pgReg.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const d1 = sha('pg-w3-v1');
  const d2 = sha('pg-w3-v2');
  const oci1 = `ghcr.io/mdn/eigos@sha256:${'3'.repeat(64)}`;
  await pgReg.registerRelease({ archiveDigest: d1, solution: 'eigos', solutionVersion: '1.0.0', channel: 'release', ociImage: oci1 });
  await pgReg.registerRelease({ archiveDigest: d2, solution: 'eigos', solutionVersion: '2.0.0', channel: 'release' });

  const kp = makeEd25519();
  await pgReg.registerInstallation({
    installationId: 'pg-inst-1',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: d1,
    publicKeyPem: kp.pub,
  });
  await pgReg.ingestReport(buildFleetReport({
    installationId: 'pg-inst-1',
    customer: 'acme',
    stage: 'production',
    solution: 'eigos',
    solutionVersion: '1.0.0',
    archiveDigest: d1,
    healthStatus: 'healthy',
    checks: { rollback: { status: 'full' } },
    privateKeyPem: kp.priv,
  }), { requireSignature: true });

  const st1 = await pgReg.statusOne('pg-inst-1');
  assert.equal(st1.desired.ociImage, oci1);
  assert.equal(st1.rollbackStatus.status, 'full');
  assert.ok(st1.continuousHealthySince);

  const wave = await pgReg.createWave({
    solution: 'eigos',
    archiveDigest: d2,
    channel: 'release',
    stage: 'production',
    batchSizes: [1],
    soakSeconds: 60,
  });
  assert.equal(wave.targets[0].previousDesiredVersion, '1.0.0');
  assert.equal(wave.targets[0].previousDesiredArchiveDigest, d1);
  assert.equal(wave.targets[0].previousDesiredOciImage, oci1);

  await pgReg.tickWave(wave.id);
  assert.equal((await pgReg.statusOne('pg-inst-1')).desired.archiveDigest, d2);
  await pgReg.haltWave(wave.id, 'pg_halt_restore');
  assert.equal((await pgReg.statusOne('pg-inst-1')).desired.archiveDigest, d1);
  assert.equal((await pgReg.statusOne('pg-inst-1')).desired.solutionVersion, '1.0.0');

  // Export airgap bundle directly from PostgreSQL 17 via `databaseUrl` + `pgSchema`!
  const pubKp = makeEd25519();
  const arc = join(dir, 'pg-arc.tar.gz');
  writeFileSync(arc, 'pg-airgap-bytes');
  const arcSha = sha('pg-airgap-bytes');
  await pgReg.registerRelease({
    archiveDigest: arcSha,
    solution: 'eigos',
    solutionVersion: '1.0.1',
    kind: 'solution',
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  });
  const manifest = await exportAirgapBundle({
    databaseUrl: PG_TEST_URL,
    pgSchema: schema,
    installationId: 'pg-inst-1',
    archivePath: arc,
    archiveDigest: arcSha,
    outputDir: join(dir, 'pg-bundle'),
    publisherPrivateKeyPem: pubKp.priv,
    keyId: 'pg-pub',
  });
  assert.equal(manifest.archiveDigest, arcSha);
  assert.equal(manifest.productKind, 'solution');
  assert.equal(manifest.migrationMode, 'online');
});
