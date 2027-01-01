import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile, spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createServer, request } from 'node:http';
import { connect } from 'node:net';
import { isDeepStrictEqual, promisify } from 'node:util';
import { verifyFleetReportSignature } from '../fleet-report.mjs';
import { loadSpokeRuntimeConfig, reconcileOnce } from '../spoke.mjs';
import { apply, site, write } from './spoke-fixture.mjs';

const launcher = fileURLToPath(new URL('../deploy/apollo-spoke', import.meta.url));

function fixture(t, overrides = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-config-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const config = join(dir, 'spoke.json');
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  writeFileSync(config, JSON.stringify({
    installationId: 'runtime', hubUrl: 'http://127.0.0.1:1', customer: 'test',
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    ...overrides,
  }), { mode: 0o600 });
  return { dir, config, pem: publicKey.export({ type: 'spki', format: 'pem' }) };
}

test('Spoke CLI accepts the decryption KEK flag before file and environment values', t => {
  const { config } = fixture(t, { decryptionKek: 'from-config' });
  const env = { APOLLO_DECRYPTION_KEK: 'from-env' };
  assert.equal(loadSpokeRuntimeConfig({ config, 'decryption-kek': 'from-cli' }, env).decryptionKek, 'from-cli');
  assert.equal(loadSpokeRuntimeConfig({ config }, env).decryptionKek, 'from-config');
  assert.throws(() => loadSpokeRuntimeConfig({ config, 'decryption-kek': true }, env), /--decryption-kek/);
});

test('inline decryption PEM and report key ID reach the Spoke with file precedence intact', t => {
  const { config } = fixture(t);
  const env = { APOLLO_DECRYPTION_PRIVATE_KEY_PEM: 'inline', APOLLO_SPOKE_KEY_ID: 'alternate' };
  const inline = loadSpokeRuntimeConfig({ config, 'decryption-key-file': 'unused' }, env);
  assert.equal(inline.decryptionPrivateKeyPem, 'inline');
  assert.equal(inline.keyId, 'alternate');
  const local = fixture(t, { keyId: 'local', decryptionPrivateKeyPem: 'configured' });
  const explicit = loadSpokeRuntimeConfig({ config: local.config }, env);
  assert.equal(explicit.keyId, 'local');
  assert.equal(explicit.decryptionPrivateKeyPem, 'configured');
  assert.equal(loadSpokeRuntimeConfig({ config }, { APOLLO_DECRYPTION_PRIVATE_KEY: 'original' }).decryptionPrivateKeyPem, 'original');
});

test('inline publisher PEM and structured keyrings require signatures and preserve revocations', t => {
  const { config, pem } = fixture(t);
  const ring = { keys: { current: pem }, revokedKeyIds: ['retired'] };
  for (const keys of [pem, ring]) {
    const cfg = loadSpokeRuntimeConfig({ config }, {
      APOLLO_PUBLISHER_PUBLIC_KEYS: typeof keys === 'string' ? keys : JSON.stringify(keys),
    });
    assert.equal(cfg.requirePublisherSignature, true);
    assert.ok(isDeepStrictEqual(cfg.publisherPublicKeys, typeof keys === 'string' ? keys.trim() : keys));
  }
  const file = config + '.pub';
  writeFileSync(file, pem);
  const env = { APOLLO_PUBLISHER_PUBLIC_KEY: file, APOLLO_PUBLISHER_PUBLIC_KEYS: 'unused' };
  assert.ok(loadSpokeRuntimeConfig({ config }, env).publisherPublicKeys === pem);
  const explicit = fixture(t, { publisherPublicKeys: ring });
  assert.ok(isDeepStrictEqual(loadSpokeRuntimeConfig({ config: explicit.config }, env).publisherPublicKeys, ring));
});

test('the launcher rejects a malformed inline publisher keyring without printing its contents', t => {
  const { config } = fixture(t);
  const result = spawnSync(launcher, ['--once', '--config', config], {
    encoding: 'utf8', env: { PATH: process.env.PATH, APOLLO_PUBLISHER_PUBLIC_KEYS: '{sensitive-test-value}' },
  });
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /publisher keyring/i);
  assert.doesNotMatch(result.stderr + result.stdout, /sensitive-test-value/);
});

test('an empty signature policy cannot disable verification of a configured keyring', t => {
  const { config, pem } = fixture(t);
  const env = { APOLLO_PUBLISHER_PUBLIC_KEYS: pem, APOLLO_REQUIRE_PUBLISHER_SIGNATURE: '' };
  assert.equal(loadSpokeRuntimeConfig({ config }, env).requirePublisherSignature, true);
  assert.equal(loadSpokeRuntimeConfig({ config }, { ...env, APOLLO_REQUIRE_PUBLISHER_SIGNATURE: 'false' }).requirePublisherSignature, false);
});

test('the image retains the Spoke entry point, account and state paths', () => {
  const image = readFileSync(new URL('../deploy/Dockerfile.spoke', import.meta.url), 'utf8');
  assert.match(image, /^USER 10001:10001$/m);
  assert.match(image, /^ENTRYPOINT \["\/usr\/local\/bin\/apollo-spoke"\]$/m);
  assert.ok(image.includes('APOLLO_ARCHIVE_CACHE=/var/lib/mdn-apollo/cache'));
  assert.ok(image.includes('APOLLO_RECEIPT_FILE=/var/lib/mdn-apollo/receipt.json'));
  assert.ok(image.includes('deploy/apollo-spoke'), 'install the Node launcher');
  assert.ok(image.includes('spoke.mjs'), 'include the Spoke entry module');
});

test('one-shot mode overrides the daemon environment and keeps the requested poll interval', t => {
  const { config } = fixture(t);
  const runtime = loadSpokeRuntimeConfig({ config, once: true, 'interval-ms': '250' }, { APOLLO_DAEMON: 'true' });
  assert.equal(runtime.daemon, false);
  assert.equal(runtime.intervalMs, 250);
});

test('boolean switches accept only explicit forms and an off switch overrides other sources', t => {
  const switches = [
    ['allow-irreversible-rollback', 'allowIrreversibleRollback', 'APOLLO_ALLOW_IRREVERSIBLE_ROLLBACK'],
    ['offline-reconcile', 'offlineReconcile', 'APOLLO_OFFLINE_RECONCILE'],
    ['daemon', 'daemon', 'APOLLO_DAEMON'],
    ['verbose', 'verbose', 'APOLLO_VERBOSE'],
  ];
  for (const [flag, field, name] of switches) {
    const { config } = fixture(t);
    const enabled = fixture(t, { [field]: true });
    const disabled = fixture(t, { [field]: false });
    for (const on of [true, 'true', '1']) {
      assert.equal(loadSpokeRuntimeConfig({ config: disabled.config, [flag]: on }, {})[field], true, flag);
    }
    for (const off of ['false', '0']) {
      assert.equal(loadSpokeRuntimeConfig({ config: enabled.config, [flag]: off }, { [name]: 'true' })[field], false, flag);
    }
    assert.equal(loadSpokeRuntimeConfig({ config: disabled.config }, { [name]: 'true' })[field], false, name);
    assert.equal(loadSpokeRuntimeConfig({ config }, { [name]: ' 1 ' })[field], true, name);
    for (const invalid of ['', 'yes', '2']) {
      assert.throws(() => loadSpokeRuntimeConfig({ config, [flag]: invalid }, {}), new RegExp('--' + flag));
    }
  }
  const { config } = fixture(t, { daemon: true });
  for (const once of [true, 'true', '1']) assert.equal(loadSpokeRuntimeConfig({ config, once }, {}).daemon, false);
  for (const once of ['false', '0']) assert.equal(loadSpokeRuntimeConfig({ config, once }, {}).daemon, true);
  assert.throws(() => loadSpokeRuntimeConfig({ config, once: 'unexpected' }, {}), /--once/);
  assert.throws(() => loadSpokeRuntimeConfig({ config, once: true, daemon: 'bad' }, {}), /--daemon/);
});

test('file switches reject quoted off values and name the setting to correct', t => {
  const { config } = fixture(t);
  const settings = JSON.parse(readFileSync(config));
  for (const field of ['requirePublisherSignature', 'rollbackOnFailure', 'allowIrreversibleRollback',
    'offlineReconcile', 'verbose', 'daemon']) {
    for (const value of [true, 'true', 1, '1', false, 0]) {
      write(config, { ...settings, [field]: value });
      assert.equal(loadSpokeRuntimeConfig({ config }, {})[field], Boolean(value), field);
    }
    for (const value of ['false', '0']) {
      write(config, { ...settings, [field]: value });
      assert.throws(() => loadSpokeRuntimeConfig({ config }, {}), new RegExp(field + '.*write false without quotes', 'i'));
    }
  }
});

for (const [field, variable] of [
  ['requirePublisherSignature', 'APOLLO_REQUIRE_PUBLISHER_SIGNATURE'],
  ['rollbackOnFailure', 'APOLLO_ROLLBACK_ON_FAILURE'],
  ['allowIrreversibleRollback', 'APOLLO_ALLOW_IRREVERSIBLE_ROLLBACK'],
  ['offlineReconcile', 'APOLLO_OFFLINE_RECONCILE'],
  ['verbose', 'APOLLO_VERBOSE'],
  ['daemon', 'APOLLO_DAEMON'],
]) {
  test(`null ${field} in the file cannot enable the switch from the environment`, t => {
    const { config } = fixture(t, { [field]: null });
    assert.throws(() => loadSpokeRuntimeConfig({ config }, { [variable]: 'true' }),
      new RegExp(field + '.*write false without quotes', 'i'));
  });
}

test('zero heartbeatKeepaliveMs keeps the interval-based default', t => {
  for (const [intervalMs, expected] of [[30000, 15000], [3200, 1600], [100, 100]]) {
    const { config } = fixture(t, { intervalMs, heartbeatKeepaliveMs: 0 });
    assert.equal(loadSpokeRuntimeConfig({ config }, {}).heartbeatKeepaliveMs, expected);
  }
});

test('trim environment inputs, retain the explicit signature policy and ignore blank overrides', t => {
  const { config, pem } = fixture(t);
  const runtime = loadSpokeRuntimeConfig({}, {
    APOLLO_SPOKE_CONFIG: ' ' + config + ' ', APOLLO_STAGE: '  ', APOLLO_TARGET: '',
    APOLLO_DAEMON: ' true ', APOLLO_RECEIPT_FILE: '  /state/receipt.json  ',
    APOLLO_POLL_INTERVAL_MS: ' ', APOLLO_HEALTH_PROBES: ' ', APOLLO_DECRYPTION_KEY_FILE: ' ',
    APOLLO_HEARTBEAT_KEEPALIVE_MS: ' ', APOLLO_OFFLINE_RECONCILE: ' ',
    APOLLO_PUBLISHER_PUBLIC_KEYS: '  ' + pem + '  ', APOLLO_REQUIRE_PUBLISHER_SIGNATURE: ' 1 ',
    APOLLO_ROLLBACK_ON_FAILURE: ' 1 ', APOLLO_SPOKE_KEY_ID: ' report-id ',
    APOLLO_DECRYPTION_PRIVATE_KEY_PEM: ' private-value ', APOLLO_DECRYPTION_KEK: ' example ',
    APOLLO_LOCAL_AIRGAP_DIR: ' /state/airgap ', APOLLO_MAINTENANCE_WINDOW: ' ',
    APOLLO_SUPPRESSION_WINDOWS: '  ', APOLLO_MAX_CACHED_ARCHIVES: ' ', MDN_ADAPTER_TIMEOUT_MS: ' ',
    APOLLO_ADAPTER_TIMEOUT_MS: ' 2100 ', APOLLO_CONFIG_DIR: ' /state/config ',
  });
  assert.equal(runtime.stage, 'production');
  assert.equal(runtime.target, 'runtime');
  assert.equal(runtime.daemon, true);
  assert.equal(runtime.receiptFile, '/state/receipt.json');
  assert.equal(runtime.intervalMs, 30000);
  assert.equal(runtime.heartbeatKeepaliveMs, 15000);
  assert.equal(runtime.maxCachedArchives, 5);
  assert.equal(runtime.adapterTimeoutMs, 2100);
  assert.equal(runtime.offlineReconcile, true);
  assert.equal(runtime.localAirgapDir, '/state/airgap');
  assert.equal(runtime.configDir, '/state/config');
  assert.equal(runtime.keyId, 'report-id');
  assert.equal(runtime.decryptionPrivateKeyPem, 'private-value');
  assert.equal(runtime.decryptionKek, 'example');
  assert.equal(runtime.requirePublisherSignature, true);
  assert.equal(runtime.rollbackOnFailure, true);
  assert.throws(() => loadSpokeRuntimeConfig({ config }, { APOLLO_REQUIRE_PUBLISHER_SIGNATURE: 'maybe' }), /APOLLO_REQUIRE_PUBLISHER_SIGNATURE/);
});

test('invalid numeric settings warn once by name and use bounded defaults without disclosing input', t => {
  const { config } = fixture(t);
  const warnings = [];
  t.mock.method(console, 'warn', (...args) => warnings.push(args.join(' ')));
  for (const [name, field, expected] of [
    ['APOLLO_POLL_INTERVAL_MS', 'intervalMs', 30000],
    ['APOLLO_HEARTBEAT_KEEPALIVE_MS', 'heartbeatKeepaliveMs', 15000],
    ['APOLLO_SHUTDOWN_GRACE_MS', 'shutdownGraceMs', 10000],
    ['MDN_ADAPTER_TIMEOUT_MS', 'adapterTimeoutMs', 300000],
    ['APOLLO_ADAPTER_TIMEOUT_MS', 'adapterTimeoutMs', 300000],
    ['APOLLO_METRICS_TIMEOUT_MS', 'metricsTimeoutMs', 5000],
    ['APOLLO_MAX_CACHED_ARCHIVES', 'maxCachedArchives', 5],
  ]) {
    for (const value of ['30s', '1.5', '-7', 'NaN', 'sensitive-number\nexample']) {
      warnings.length = 0;
      assert.equal(loadSpokeRuntimeConfig({ config }, { [name]: value })[field], expected, name);
      assert.equal(warnings.length, 1);
      assert.ok(warnings[0].includes(name));
      assert.ok(!warnings[0].includes(value) && !warnings[0].includes('\n'));
    }
  }
  warnings.length = 0;
  const runtime = loadSpokeRuntimeConfig({ config, 'interval-ms': '2147483648' }, {});
  assert.equal(runtime.intervalMs, 30000);
  assert.match(warnings[0], /--interval-ms/);
  const lower = loadSpokeRuntimeConfig({ config, 'interval-ms': '0', 'heartbeat-keepalive-ms': '1' }, {});
  assert.equal(lower.intervalMs, 100);
  assert.equal(lower.heartbeatKeepaliveMs, 50);
  const fromFile = fixture(t, { intervalMs: 'an-invalid-number' });
  assert.equal(loadSpokeRuntimeConfig({ config: fromFile.config }, {}).intervalMs, 30000);
  assert.match(warnings.at(-1), /intervalMs/);
});

test('config JSON errors do not echo private material and a blank keyring stops startup', t => {
  const { config } = fixture(t);
  const marker = 'fixture-private-material';
  writeFileSync(config, '{"privateKeyPem":"' + marker + '" invalid}');
  const result = spawnSync(launcher, ['--once', '--config', config], { encoding: 'utf8', env: { PATH: process.env.PATH } });
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /invalid.*config.*JSON/i);
  assert.doesNotMatch(result.stderr + result.stdout, /private-material|privateKeyPem/);
  const valid = fixture(t);
  assert.throws(() => loadSpokeRuntimeConfig({ config: valid.config }, { APOLLO_PUBLISHER_PUBLIC_KEYS: '  ' }), /empty publisher keyring/i);
  assert.throws(() => loadSpokeRuntimeConfig({ config: valid.config }, { APOLLO_HEALTH_PROBES: '{"token":"fixture-private-material" invalid}' }), err =>
    err.message.includes('APOLLO_HEALTH_PROBES') && !err.message.includes('private-material'));
});

async function listen(t, server) {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  return server.address().port;
}

test('explicit offline opt-out wins and a migrated desired-state cache restores the same entity', async t => {
  const port = await listen(t, createServer((_req, res) => { res.writeHead(503); res.end('{}'); }));
  const { dir, config } = fixture(t, { hubUrl: `http://127.0.0.1:${port}`, solution: 'workshop' });
  const receiptFile = join(dir, 'receipt.json');
  const desiredStateCacheFile = receiptFile + '.desired-state-cache.json';
  // Generated by the previous executable after a signed apply_config poll and a no-op.
  const cached = readFileSync(new URL('./fixtures/spoke-desired-state-cache.json', import.meta.url));
  writeFileSync(desiredStateCacheFile, cached);
  const { configDigest } = JSON.parse(cached).entities.worker;
  writeFileSync(receiptFile, JSON.stringify({ entities: { worker: { configDigest } } }));
  const configDir = join(dir, 'config');
  const restored = join(configDir, 'worker', 'config.json');
  const env = {
    APOLLO_RECEIPT_FILE: receiptFile, APOLLO_DESIRED_STATE_CACHE: desiredStateCacheFile,
    APOLLO_CONFIG_DIR: configDir, APOLLO_LOCAL_AIRGAP_DIR: join(dir, 'airgap'),
  };
  const base = loadSpokeRuntimeConfig({ config }, env);
  const disabled = loadSpokeRuntimeConfig({ config }, { ...env, APOLLO_OFFLINE_RECONCILE: 'false' });
  const flagOff = loadSpokeRuntimeConfig({ config, 'offline-reconcile': '0' }, env);
  for (const options of [disabled, flagOff, { ...base, offlineReconcile: false }]) {
    await assert.rejects(reconcileOnce(options), /Hub heartbeat failed \(503\)/);
    assert.equal(existsSync(restored), false);
    assert.deepEqual(readFileSync(desiredStateCacheFile), cached);
  }
  assert.equal(base.offlineReconcile, true);
  const result = await reconcileOnce(base);
  assert.equal(result.action, 'offline_config_applied');
  assert.deepEqual(result.healedEntities, ['worker']);
  assert.deepEqual(JSON.parse(readFileSync(restored)), { concurrency: 3 });
  assert.equal(existsSync(receiptFile + '.desired-cache.json'), false);
});

async function runLauncher(config) {
  const file = join(config.archiveCacheDir, 'spoke.json');
  write(file, config);
  try {
    const result = await promisify(execFile)(launcher, ['--config', file, '--once'], { timeout: 15000 });
    return { code: 0, ...result };
  } catch (error) {
    if (typeof error.code !== 'number') throw error;
    return error;
  }
}

function checkFailureOutput(s, result, expected) {
  const report = s.reports.at(-1);
  const key = createPublicKey(s.config.privateKeyPem).export({ type: 'spki', format: 'pem' });
  assert.ok(verifyFleetReportSignature(report, key));
  for (const text of [JSON.stringify(report), JSON.stringify(s.receipt()), result.stdout + result.stderr]) {
    assert.doesNotMatch(text, /MARKER49/);
    assert.match(text, expected);
  }
}

test('failed command probes report exit or signal and stderr without stdout', async t => {
  const s = await site(t);
  s.live({ action: 'noop', reason: 'in_sync' });
  const commands = [
    { name: 'worker', command: '/bin/sh', args: ['-c', 'echo MARKER49; exit 9'] },
    { name: 'other', command: '/bin/sh', args: ['-c', 'echo MARKER49; echo diagnostic >&2; kill -TERM $$'] },
  ];
  const result = await runLauncher({ ...s.config, healthProbes: { commands } });
  assert.equal(result.code, 0);
  checkFailureOutput(s, result, /exit code 9/);
  checkFailureOutput(s, result, /signal SIGTERM.*diagnostic/);
  assert.equal(s.reports[0].health.status, 'unhealthy');
});

test('malformed adapter JSON gives a fixed error without stdout in the report, receipt or CLI', async t => {
  const s = await site(t);
  s.live(apply(s.release('App', 'online', '2.0.0')));
  writeFileSync(s.config.adapter, '#!/bin/sh\necho MARKER49\n');
  const result = await runLauncher({ ...s.config, rollbackOnFailure: false });
  assert.equal(result.code, 1);
  assert.equal(s.reports.length, 2);
  checkFailureOutput(s, result, /Invalid adapter receipt JSON/);
  assert.equal(s.receipt().blockedReason, 'spoke_apply_failed: Invalid adapter receipt JSON');
});

test('null probe groups leave the configured checks active', async t => {
  const s = await site(t);
  s.live({ action: 'noop', reason: 'in_sync' });
  const port = await listen(t, createServer((_req, res) => res.end('{"ok":true}')));
  const healthProbes = { commands: null, foundry: null, http: [{ name: 'ready', url: `http://127.0.0.1:${port}` }] };
  const result = await runLauncher({ ...s.config, healthProbes });
  assert.equal(result.code, 0, result.stderr);
  assert.equal(s.reports[0].health.checks.ready.ok, true);
});

test('a migrated cache without a matching receipt waits for the Hub to confirm the settings', async t => {
  const cached = readFileSync(new URL('./fixtures/spoke-desired-state-cache.json', import.meta.url));
  const { worker } = JSON.parse(cached).entities;
  let online = false;
  const port = await listen(t, createServer((req, res) => {
    req.resume();
    if (!online) {
      res.writeHead(503);
      res.end('{}');
      return;
    }
    res.end(JSON.stringify({ ok: true, directive: { action: 'noop', reason: 'in_sync', entities: [worker] } }));
  }));
  const { dir, config } = fixture(t, { hubUrl: `http://127.0.0.1:${port}`, solution: 'workshop' });
  const receiptFile = join(dir, 'receipt.json');
  const desiredStateCacheFile = receiptFile + '.desired-state-cache.json';
  const restored = join(dir, 'config', 'worker', 'config.json');
  const receipt = JSON.stringify({ entities: {} });
  writeFileSync(receiptFile, receipt);
  writeFileSync(desiredStateCacheFile, cached);
  const options = loadSpokeRuntimeConfig({ config }, {
    APOLLO_RECEIPT_FILE: receiptFile, APOLLO_DESIRED_STATE_CACHE: desiredStateCacheFile,
  });
  assert.equal((await reconcileOnce(options)).action, 'offline_noop');
  assert.equal(existsSync(restored), false);
  assert.equal(readFileSync(receiptFile, 'utf8'), receipt);
  assert.deepEqual(readFileSync(desiredStateCacheFile), cached);

  online = true;
  assert.equal((await reconcileOnce(options)).action, 'noop');
  assert.equal(existsSync(restored), false);
  assert.equal(JSON.parse(readFileSync(desiredStateCacheFile)).lastDirectiveAction, 'noop');
  online = false;
  assert.equal((await reconcileOnce(options)).action, 'offline_config_applied');
  assert.deepEqual(JSON.parse(readFileSync(restored)), worker.configOverrides);
  assert.equal(JSON.parse(readFileSync(receiptFile)).entities.worker.configDigest, worker.configDigest);
});

test('the launcher proxies a signed poll, respects NO_PROXY for health, and preserves an explicit opt-out', async t => {
  const reports = [];
  let probes = 0;
  const port = await listen(t, createServer(async (req, res) => {
    if (req.url === '/health') {
      probes++;
      res.end('{"ok":true}');
      return;
    }
    assert.equal(req.url, '/spoke/v1/heartbeat');
    let body = '';
    for await (const chunk of req) body += chunk;
    reports.push(JSON.parse(body));
    res.end('{"ok":true,"directive":{"action":"noop","reason":"in_sync"}}');
  }));
  const poll = `localhost:${port}`;
  const health = `127.0.0.1:${port}`;
  const { targets, proxyPort } = await loopbackProxy(t, port);
  const { config, pem } = fixture(t, { hubUrl: 'http://' + poll, healthUrl: 'http://' + health + '/health', solution: 'workshop' });
  const run = async overrides => {
    targets.length = 0;
    await promisify(execFile)(launcher, ['--once=1', '--daemon=false', '--config', config], {
      timeout: 10000,
      env: { PATH: process.env.PATH, HTTP_PROXY: 'http://127.0.0.1:' + proxyPort, NO_PROXY: '127.0.0.1', ...overrides },
    });
    assert.ok(verifyFleetReportSignature(reports.at(-1), pem));
    assert.equal(reports.at(-1).health.status, 'healthy');
  };
  await run({});
  assert.deepEqual(targets, [poll]);
  await run({ NO_PROXY: '' });
  assert.deepEqual(targets, [health, poll]);
  await run({ NODE_USE_ENV_PROXY: '0' });
  assert.deepEqual(targets, []);
  assert.equal(probes, 3);
  assert.equal(reports.length, 3);
});

test('an empty suppression list retains environment windows and populated file settings win', t => {
  const env = {
    APOLLO_SUPPRESSION_WINDOWS: '[{"active":true}]', APOLLO_CONFIG_DIR: '/environment',
    APOLLO_SECRETS_DIR: '/environment', APOLLO_METRICS_URL: 'http://environment.invalid',
    APOLLO_POLL_INTERVAL_MS: '4000', APOLLO_ADAPTER_TIMEOUT_MS: '6000', MDN_ADAPTER_TIMEOUT_MS: '5000',
  };
  const empty = fixture(t, { suppressionWindows: [], metricsUrl: ' ', configDir: ' ', secretsDir: ' ' });
  const fallback = loadSpokeRuntimeConfig({ config: empty.config }, env);
  assert.deepEqual(fallback.suppressionWindows, [{ active: true, scope: 'global', startsAt: undefined, endsAt: undefined }]);
  assert.equal(fallback.configDir, '/environment');
  assert.equal(fallback.secretsDir, '/environment');
  assert.equal(fallback.metricsUrl, 'http://environment.invalid');
  assert.equal(fallback.adapterTimeoutMs, 5000);
  const { config } = fixture(t, { suppressionWindows: [{ active: false }], intervalMs: 3200, adapterTimeoutMs: 3100 });
  const file = loadSpokeRuntimeConfig({ config }, env);
  assert.deepEqual(file.suppressionWindows, [{ active: false, scope: 'global', startsAt: undefined, endsAt: undefined }]);
  assert.equal(file.intervalMs, 3200);
  assert.equal(file.heartbeatKeepaliveMs, 1600);
  assert.equal(file.adapterTimeoutMs, 3100);
  const flags = loadSpokeRuntimeConfig({ config, 'interval-ms': '2300', 'adapter-timeout-ms': '2400' }, env);
  assert.equal(flags.intervalMs, 2300);
  assert.equal(flags.adapterTimeoutMs, 2400);
});

test('the launcher rejects empty switch arguments and missing paths before a regular poll', t => {
  const { config } = fixture(t);
  const run = args => spawnSync(launcher, ['--config', config, ...args], {
    env: { PATH: process.env.PATH }, encoding: 'utf8', timeout: 3500,
  });
  for (const args of [['--once', ''], ['--once', '--forward-prepared='], ['--once', '--desired-state-cache']]) {
    const result = run(args);
    assert.ifError(result.error);
    assert.equal(result.status, 1);
    assert.ok(result.stderr.includes(args.at(-1) === '' ? '--once' : args.at(-1).replace(/=$/, '')));
    assert.doesNotMatch(result.stderr, /fetch failed/);
  }
  const result = run(['--once=true', '--daemon=0', '--unlock-prepared', config + '.missing', '--approval-token-file', config]);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /ENOENT/);
  assert.doesNotMatch(result.stderr, /requires its own --once/);
});

test('malformed lists cannot silently discard a publisher revocation, suppression or health check', t => {
  const { config, pem } = fixture(t);
  for (const [settings, expected] of [
    [{ publisherPublicKeys: false }, /publisher keyring/i],
    [{ publisherPublicKeys: { keys: { active: pem }, revokedKeyIds: 'active' } }, /publisher keyring/i],
    [{ suppressionWindows: {} }, /suppressionWindows/],
    [{ healthProbes: { http: {} } }, /healthProbes\.http/],
    [{ probes: [] }, /healthProbes/],
  ]) {
    const invalid = fixture(t, settings);
    assert.throws(() => loadSpokeRuntimeConfig({ config: invalid.config }, {}), expected);
  }
  for (const raw of ['{}', 'null']) {
    assert.throws(() => loadSpokeRuntimeConfig({ config }, { APOLLO_SUPPRESSION_WINDOWS: raw }), /APOLLO_SUPPRESSION_WINDOWS/);
  }
  assert.throws(() => loadSpokeRuntimeConfig({ config }, { APOLLO_HEALTH_PROBES: '{"commands":{}}' }), /APOLLO_HEALTH_PROBES/);
});

test('nested probe timers use the same bounded parsing and identify the offending field', t => {
  const { config } = fixture(t);
  const warnings = [];
  t.mock.method(console, 'warn', warning => warnings.push(warning));
  const runtime = loadSpokeRuntimeConfig({ config }, {
    APOLLO_HEALTH_PROBES: JSON.stringify({ http: [{ url: 'http://127.0.0.1:1', timeoutMs: 'private-example' }] }),
  });
  assert.equal(runtime.healthProbes.http[0].timeoutMs, 5000);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /APOLLO_HEALTH_PROBES\.http\[0\]\.timeoutMs/);
  assert.doesNotMatch(warnings[0], /private-example/);
});

async function loopbackProxy(t, port) {
  const targets = [];
  // Restrict both HTTP forwarding and CONNECT to this fixture's loopback server.
  const proxy = createServer((req, res) => {
    const url = new URL(req.url);
    targets.push(url.host);
    const upstream = request({ host: '127.0.0.1', port, method: req.method, path: url.pathname, headers: req.headers, agent: false },
      response => response.pipe(res));
    req.pipe(upstream);
  });
  proxy.on('connect', (req, socket, head) => {
    targets.push(req.url);
    const upstream = connect(port, '127.0.0.1', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) upstream.write(head);
      socket.pipe(upstream).pipe(socket);
    });
    socket.on('error', () => upstream.destroy());
    upstream.on('error', () => socket.destroy());
  });
  const proxyPort = await listen(t, proxy);
  return { targets, proxyPort };
}

test('only an operator-supplied proxy choice reaches a real adapter calling a local service', async t => {
  const bytes = Buffer.from('adapter-proxy-fixture');
  const archiveDigest = createHash('sha256').update(bytes).digest('hex');
  let polls = 0;
  const adapterSettings = [];
  const port = await listen(t, createServer(async (req, res) => {
    if (req.url === '/local') {
      adapterSettings.push(req.headers['x-proxy-choice']);
      res.end('ok');
      return;
    }
    if (req.url === '/spoke/v1/artifacts/' + archiveDigest) {
      res.end(bytes);
      return;
    }
    assert.equal(req.url, '/spoke/v1/heartbeat');
    let body = '';
    for await (const chunk of req) body += chunk;
    assert.ok(verifyFleetReportSignature(JSON.parse(body), pem));
    const directive = ++polls === 1 ? {
      action: 'apply', solution: 'workshop', solutionVersion: '2.0.0', kind: 'solution',
      archiveDigest, artifactPath: '/spoke/v1/artifacts/' + archiveDigest, migrationMode: 'online',
    } : { action: 'noop', reason: 'in_sync' };
    res.end(JSON.stringify({ ok: true, directive }));
  }));
  const { targets, proxyPort } = await loopbackProxy(t, port);
  const { config, dir, pem } = fixture(t, { hubUrl: `http://localhost:${port}`, solution: 'workshop' });
  const adapter = join(dir, 'adapter.mjs');
  writeFileSync(adapter, `#!/usr/bin/env node
import { get } from 'node:http';
const [, , , target, digest] = process.argv;
get('http://127.0.0.1:${port}/local', {
  headers: { 'x-proxy-choice': process.env.NODE_USE_ENV_PROXY ?? 'unset' },
}, res => {
  res.resume();
  res.on('end', () => console.log(JSON.stringify({ target, digest, installation: { instance: target } })));
});
`, { mode: 0o700 });
  for (const choice of [undefined, '1', '0']) {
    polls = 0;
    targets.length = 0;
    const env = { PATH: process.env.PATH, HTTP_PROXY: 'http://127.0.0.1:' + proxyPort, APOLLO_ADAPTER: adapter };
    if (choice !== undefined) env.NODE_USE_ENV_PROXY = choice;
    const { stdout } = await promisify(execFile)(launcher, ['--once', '--config', config], { env, timeout: 10000 });
    assert.equal(JSON.parse(stdout).action, 'applied');
    assert.equal(adapterSettings.at(-1), choice ?? 'unset');
    assert.equal(targets.includes(`127.0.0.1:${port}`), choice === '1');
    assert.equal(targets.includes(`localhost:${port}`), choice !== '0');
  }
  assert.equal(adapterSettings.length, 3);
});

test('offline opt-out keeps an explicit cache current for later recovery', async t => {
  const { dir, config } = fixture(t, { solution: 'workshop' });
  const desiredStateCacheFile = join(dir, 'desired.json');
  writeFileSync(desiredStateCacheFile, readFileSync(new URL('./fixtures/spoke-desired-state-cache.json', import.meta.url)));
  const cachedValue = () => JSON.parse(readFileSync(desiredStateCacheFile)).entities.worker.configOverrides.concurrency;
  let firstUpdate;
  let polls = 0;
  const port = await listen(t, createServer((req, res) => {
    req.resume();
    if (++polls > 2) { res.writeHead(503); res.end('{}'); return; }
    if (polls === 2) firstUpdate = cachedValue();
    const configOverrides = { concurrency: polls + 3 };
    const configDigest = createHash('sha256').update(JSON.stringify(configOverrides)).digest('hex');
    res.end(JSON.stringify({ ok: true, directive: {
      action: 'apply_config', product: 'workshop', kind: 'solution',
      entities: [{ entityId: 'worker', product: 'worker', kind: 'agent-pack', migrationMode: 'online', configOverrides, configDigest }],
    } }));
  }));
  const options = {
    ...loadSpokeRuntimeConfig({ config }, { APOLLO_OFFLINE_RECONCILE: 'false' }),
    hubUrl: `http://127.0.0.1:${port}`, receiptFile: join(dir, 'receipt.json'), desiredStateCacheFile,
  };
  assert.equal((await reconcileOnce(options)).action, 'applied_config');
  assert.equal(firstUpdate, 4);
  assert.equal(cachedValue(), 5);
  const current = () => JSON.parse(readFileSync(join(dir, 'config', 'worker', 'config.json'))).concurrency;
  await assert.rejects(reconcileOnce(options), /Hub heartbeat failed \(503\)/);
  assert.equal(current(), 4);
  assert.equal((await reconcileOnce({ ...options, offlineReconcile: true })).action, 'offline_config_applied');
  assert.equal(current(), 5);
});

test('both empty publisher key maps stop startup in the file and environment', t => {
  const plain = fixture(t);
  for (const publisherPublicKeys of [{}, { keys: {} }]) {
    const { config } = fixture(t, { publisherPublicKeys });
    assert.throws(() => loadSpokeRuntimeConfig({ config }, {}), /empty publisher keyring/i);
    assert.throws(() => loadSpokeRuntimeConfig({ config: plain.config }, {
      APOLLO_PUBLISHER_PUBLIC_KEYS: JSON.stringify(publisherPublicKeys),
    }), /empty publisher keyring/i);
  }
});

test('the image daemon setting respects an explicit false in a migrated file', t => {
  const { config } = fixture(t, { daemon: false });
  const env = { APOLLO_DAEMON: 'true' };
  assert.equal(loadSpokeRuntimeConfig({ config }, env).daemon, false);
  assert.equal(loadSpokeRuntimeConfig({ config, daemon: true }, env).daemon, true);
});

test('the Node image includes the Spoke window and product validators', () => {
  const image = readFileSync(new URL('../deploy/Dockerfile.spoke', import.meta.url), 'utf8');
  const files = image.split('\n').filter(line => line.startsWith('COPY ')).flatMap(line => line.split(/\s+/));
  for (const module of ['governance.mjs', 'fleet-store.mjs', 'solver.mjs']) {
    assert.ok(files.includes(module), `Missing ${module} in Spoke image`);
  }
});

test('two signed launcher polls retain the previous receipt pipelines and installation state', async t => {
  const received = [];
  const port = await listen(t, createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    received.push(JSON.parse(body));
    res.end(JSON.stringify({ directive: { action: 'noop', reason: 'in_sync' } }));
  }));
  const { dir, config, pem } = fixture(t, { hubUrl: `http://127.0.0.1:${port}` });
  const receipt = join(dir, 'receipt.json');
  const pipelineDigests = { indexing: 'a'.repeat(64) };
  const installation = {
    configDigest: 'b'.repeat(64), secretDigests: { token: 'c'.repeat(64) },
    entities: { worker: { product: 'Worker', version: '1.0.0', archiveDigest: 'd'.repeat(64) } },
  };
  const prior = { solution: 'App', solutionVersion: '1.0.0', digest: 'e'.repeat(64), pipelineDigests, installation };
  writeFileSync(receipt, JSON.stringify(prior), { mode: 0o600 });
  const tick = () => promisify(execFile)(launcher, ['--config', config, '--once'], {
    env: { PATH: process.env.PATH, APOLLO_RECEIPT_FILE: receipt }, timeout: 5000,
  });
  await tick();
  await tick();
  const newer = {
    configDigest: 'f'.repeat(64), secretDigests: { next: '1'.repeat(64) },
    entities: { second: { product: 'Other', version: '2.0.0' } },
  };
  writeFileSync(receipt, JSON.stringify({ ...prior, ...newer }));
  await tick();
  assert.equal(received.length, 3);
  for (const [i, report] of received.entries()) {
    assert.equal(verifyFleetReportSignature(report, pem), true);
    for (const [key, value] of Object.entries({ pipelineDigests, ...(i === 2 ? newer : installation) })) {
      assert.deepEqual(report.actual[key], value, `poll ${i + 1}: ${key}`);
    }
  }
});
