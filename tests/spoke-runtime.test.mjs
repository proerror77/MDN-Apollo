import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { loadSpokeRuntimeConfig } from '../spoke.mjs';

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
  return { config, pem: publicKey.export({ type: 'spki', format: 'pem' }) };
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
    assert.deepEqual(cfg.publisherPublicKeys, keys);
  }
  const file = config + '.pub';
  writeFileSync(file, pem);
  const env = { APOLLO_PUBLISHER_PUBLIC_KEY: file, APOLLO_PUBLISHER_PUBLIC_KEYS: 'unused' };
  assert.equal(loadSpokeRuntimeConfig({ config }, env).publisherPublicKeys, pem);
  const explicit = fixture(t, { publisherPublicKeys: ring });
  assert.deepEqual(loadSpokeRuntimeConfig({ config: explicit.config }, env).publisherPublicKeys, ring);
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
