import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createPrivateKey, randomBytes, sign as cryptoSign } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { canonicalJson } from '../fleet-report.mjs';
import {
  LICENSE_FORMAT,
  computeHostFingerprint,
  evaluateEntitlement,
  generateLicenseKeyPair,
  inspectLicense,
  issueLicense,
  verifyLicense,
} from '../license.mjs';
import {
  SEALED_BUNDLE_FORMAT,
  envelopePayload,
  generatePublisherKeyPair,
  generateRecipientKeyPair,
  inspectSealedBundle,
  parseSealedBundle,
  sealBundle,
  sealBundleToBuffer,
  serializeSealedBundle,
  unsealBundle,
  unsealBundleToBuffer,
  verifySealedBundle,
} from '../bundle-crypto.mjs';
import { listTarballEntries, packRelease } from '../scripts/pack-release.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const LICENSE_CLI = join(REPO_ROOT, 'bin/apollo-license.mjs');
const SEAL_CLI = join(REPO_ROOT, 'bin/apollo-seal.mjs');

function makeTempDir(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

// ============================================================================
// 1. Offline Ed25519 Commercial License (`license.mjs`)
// ============================================================================

test('license: valid issuance, offline verification, grace period, expiry read-only degradation, and entitlements', () => {
  const keys = generateLicenseKeyPair('license-2026-q4');
  const hostFp = computeHostFingerprint({
    machineId: 'machine-acme-01',
    hostname: 'acme-prod-01',
    platform: 'linux',
    arch: 'x64',
    macAddresses: ['aa:bb:cc:dd:ee:01'],
  });

  const license = issueLicense({
    customer: 'Acme Corp',
    tenantId: 'tenant-acme-prod',
    product: 'mdn-platform',
    edition: 'enterprise',
    issuedAt: '2026-12-01T00:00:00.000Z',
    notBefore: '2026-12-01T00:00:00.000Z',
    expiresAt: '2027-01-01T00:00:00.000Z',
    gracePeriodHours: 48,
    entitlements: {
      pipelineBuilder: true,
      aiFde: true,
      machinery: false,
      multiOrg: true,
      maxOntologies: 5,
      maxNodes: 3,
      regions: ['cn-east', 'eu-central'],
    },
    binding: {
      mode: 'strict',
      machineFingerprint: hostFp,
      clusterUid: 'cluster-acme-prod-uid',
    },
    keyId: keys.keyId,
  }, keys.privateKeyPem);

  assert.equal(license.format, LICENSE_FORMAT);
  assert.equal(license.keyId, 'license-2026-q4');
  assert.equal(typeof license.signature, 'string');

  // 1a. Active valid license
  const active = verifyLicense(license, keys.publicKeyPem, {
    now: '2026-12-15T12:00:00.000Z',
    machineFingerprint: hostFp,
    clusterUid: 'cluster-acme-prod-uid',
    expectedProduct: 'mdn-platform',
    expectedCustomer: 'Acme Corp',
    expectedTenantId: 'tenant-acme-prod',
  });
  assert.equal(active.valid, true);
  assert.equal(active.status, 'valid');
  assert.equal(active.readOnly, false);
  assert.equal(active.inGracePeriod, false);
  assert.equal(active.recommendedAccess, 'full');
  assert.equal(active.bindingMatched, true);
  assert.ok(active.remainingSeconds > 0);

  // Entitlement evaluations
  assert.equal(evaluateEntitlement(active, 'pipelineBuilder').allowed, true);
  assert.equal(evaluateEntitlement(active, 'aiFde').allowed, true);
  assert.equal(evaluateEntitlement(active, 'machinery').allowed, false);
  assert.equal(evaluateEntitlement(active, 'nonExistentFeature').allowed, false);
  const quotaOk = evaluateEntitlement(active, 'maxOntologies', 5);
  assert.equal(quotaOk.allowed, true);
  assert.equal(quotaOk.remaining, 0);
  const quotaExceeded = evaluateEntitlement(active, 'maxOntologies', 6);
  assert.equal(quotaExceeded.allowed, false);
  assert.equal(quotaExceeded.reason, 'entitlement_limit_exceeded');
  assert.equal(evaluateEntitlement(active, 'regions', 'cn-east').allowed, true);
  assert.equal(evaluateEntitlement(active, 'regions', 'us-west').allowed, false);

  // 1b. Grace period (24h past expiresAt, within 48h grace)
  const inGrace = verifyLicense(license, keys.publicKeyPem, {
    now: '2027-01-02T00:00:00.000Z',
    machineFingerprint: hostFp,
    clusterUid: 'cluster-acme-prod-uid',
  });
  assert.equal(inGrace.valid, true);
  assert.equal(inGrace.status, 'grace_period');
  assert.equal(inGrace.inGracePeriod, true);
  assert.equal(inGrace.readOnly, false);
  assert.equal(inGrace.recommendedAccess, 'grace_warning');
  assert.ok(inGrace.warnings.includes('license_in_grace_period'));
  assert.equal(inGrace.graceRemainingSeconds, 24 * 3600);
  assert.equal(evaluateEntitlement(inGrace, 'aiFde').allowed, true);

  // 1c. Expired past grace period -> signals read-only degradation, entitlements fail closed
  const expired = verifyLicense(license, keys.publicKeyPem, {
    now: '2027-01-03T00:00:01.000Z',
    machineFingerprint: hostFp,
    clusterUid: 'cluster-acme-prod-uid',
  });
  assert.equal(expired.valid, false);
  assert.equal(expired.status, 'expired');
  assert.equal(expired.readOnly, true);
  assert.equal(expired.recommendedAccess, 'read_only');
  const expiredEnt = evaluateEntitlement(expired, 'pipelineBuilder');
  assert.equal(expiredEnt.allowed, false);
  assert.equal(expiredEnt.readOnly, true);
});

test('license: multi-key rotation keyring, unknown keyId, and revoked keyId fail closed', () => {
  const keyV1 = generateLicenseKeyPair('license-v1');
  const keyV2 = generateLicenseKeyPair('license-v2');
  const keyUnknown = generateLicenseKeyPair('license-unknown');

  const licV1 = issueLicense({
    customer: 'Beta Ltd',
    tenantId: 'tenant-beta',
    issuedAt: '2026-12-01T00:00:00.000Z',
    expiresAt: '2027-12-01T00:00:00.000Z',
    keyId: keyV1.keyId,
  }, keyV1.privateKeyPem);

  const licV2 = issueLicense({
    customer: 'Beta Ltd',
    tenantId: 'tenant-beta',
    issuedAt: '2026-12-01T00:00:00.000Z',
    expiresAt: '2027-12-01T00:00:00.000Z',
    keyId: keyV2.keyId,
  }, keyV2.privateKeyPem);

  const licUnknown = issueLicense({
    customer: 'Beta Ltd',
    tenantId: 'tenant-beta',
    issuedAt: '2026-12-01T00:00:00.000Z',
    expiresAt: '2027-12-01T00:00:00.000Z',
    keyId: keyUnknown.keyId,
  }, keyUnknown.privateKeyPem);

  // Plain map keyring supports both v1 and v2 during rotation
  const mapKeyring = {
    [keyV1.keyId]: keyV1.publicKeyPem,
    [keyV2.keyId]: keyV2.publicKeyPem,
  };
  assert.equal(verifyLicense(licV1, mapKeyring, { now: '2026-12-10T00:00:00.000Z' }).status, 'valid');
  assert.equal(verifyLicense(licV2, mapKeyring, { now: '2026-12-10T00:00:00.000Z' }).status, 'valid');

  const unknownRes = verifyLicense(licUnknown, mapKeyring, { now: '2026-12-10T00:00:00.000Z' });
  assert.equal(unknownRes.valid, false);
  assert.equal(unknownRes.status, 'invalid_signature');
  assert.match(unknownRes.reason, /unknown_key_id:license-unknown/);

  // Structured keyring with revoked v1 rejects v1 while accepting v2
  const structuredKeyring = {
    keys: mapKeyring,
    revokedKeyIds: [keyV1.keyId],
  };
  const revokedRes = verifyLicense(licV1, structuredKeyring, { now: '2026-12-10T00:00:00.000Z' });
  assert.equal(revokedRes.valid, false);
  assert.equal(revokedRes.status, 'invalid_signature');
  assert.match(revokedRes.reason, /revoked_key_id:license-v1/);
  assert.equal(verifyLicense(licV2, structuredKeyring, { now: '2026-12-10T00:00:00.000Z' }).status, 'valid');
});

test('license: fail-closed tamper, wrong key, notBefore future, malformed JSON, and strict/advisory binding checks', () => {
  const keys = generateLicenseKeyPair('license-2026');
  const otherKeys = generateLicenseKeyPair('license-other');
  const fpA = computeHostFingerprint({ machineId: 'node-a', hostname: 'h-a', platform: 'linux', arch: 'x64', macAddresses: [] });
  const fpB = computeHostFingerprint({ machineId: 'node-b', hostname: 'h-b', platform: 'linux', arch: 'x64', macAddresses: [] });

  const base = issueLicense({
    customer: 'Gamma Inc',
    tenantId: 'tenant-gamma',
    issuedAt: '2026-12-01T00:00:00.000Z',
    notBefore: '2026-12-10T00:00:00.000Z',
    expiresAt: '2027-01-01T00:00:00.000Z',
    entitlements: { maxNodes: 3, aiFde: false },
    binding: { mode: 'strict', machineFingerprint: fpA, clusterUid: 'cluster-gamma-1' },
    keyId: keys.keyId,
  }, keys.privateKeyPem);

  // Tampered payload field
  const tamperedEntitlement = { ...base, entitlements: { ...base.entitlements, maxNodes: 999 } };
  const tamperedRes = verifyLicense(tamperedEntitlement, keys.publicKeyPem, {
    now: '2026-12-15T00:00:00.000Z',
    machineFingerprint: fpA,
    clusterUid: 'cluster-gamma-1',
  });
  assert.equal(tamperedRes.valid, false);
  assert.equal(tamperedRes.status, 'invalid_signature');
  assert.equal(tamperedRes.readOnly, false);

  // Tampered single signature byte
  const sigBuf = Buffer.from(base.signature, 'base64');
  sigBuf[0] ^= 0xff;
  const tamperedSig = { ...base, signature: sigBuf.toString('base64') };
  assert.equal(verifyLicense(tamperedSig, keys.publicKeyPem, {
    now: '2026-12-15T00:00:00.000Z',
    machineFingerprint: fpA,
    clusterUid: 'cluster-gamma-1',
  }).status, 'invalid_signature');

  // Injected unexpected field fails signature check
  const injectedField = { ...base, extraRole: 'superadmin' };
  assert.equal(verifyLicense(injectedField, keys.publicKeyPem, {
    now: '2026-12-15T00:00:00.000Z',
    machineFingerprint: fpA,
    clusterUid: 'cluster-gamma-1',
  }).status, 'invalid_signature');

  // Wrong public key
  assert.equal(verifyLicense(base, otherKeys.publicKeyPem, {
    now: '2026-12-15T00:00:00.000Z',
    machineFingerprint: fpA,
    clusterUid: 'cluster-gamma-1',
  }).status, 'invalid_signature');

  // Malformed JSON string
  const malformedRes = verifyLicense('{not valid json', keys.publicKeyPem);
  assert.equal(malformedRes.valid, false);
  assert.equal(malformedRes.status, 'malformed');

  // notBefore in the future (beyond 300s clock skew)
  const futureRes = verifyLicense(base, keys.publicKeyPem, {
    now: '2026-12-09T23:50:00.000Z',
    machineFingerprint: fpA,
    clusterUid: 'cluster-gamma-1',
  });
  assert.equal(futureRes.valid, false);
  assert.equal(futureRes.status, 'not_yet_valid');
  assert.equal(futureRes.recommendedAccess, 'deny');

  // Within clock skew (2 minutes before notBefore) succeeds
  const withinSkewRes = verifyLicense(base, keys.publicKeyPem, {
    now: '2026-12-09T23:58:00.000Z',
    machineFingerprint: fpA,
    clusterUid: 'cluster-gamma-1',
  });
  assert.equal(withinSkewRes.valid, true);
  assert.equal(withinSkewRes.status, 'valid');

  // Strict machineFingerprint mismatch
  const fpMismatch = verifyLicense(base, keys.publicKeyPem, {
    now: '2026-12-15T00:00:00.000Z',
    machineFingerprint: fpB,
    clusterUid: 'cluster-gamma-1',
  });
  assert.equal(fpMismatch.valid, false);
  assert.equal(fpMismatch.status, 'binding_mismatch');
  assert.equal(fpMismatch.reason, 'machine_fingerprint_mismatch');
  assert.equal(fpMismatch.readOnly, false);

  // Strict clusterUid mismatch
  const clusterMismatch = verifyLicense(base, keys.publicKeyPem, {
    now: '2026-12-15T00:00:00.000Z',
    machineFingerprint: fpA,
    clusterUid: 'cluster-other',
  });
  assert.equal(clusterMismatch.valid, false);
  assert.equal(clusterMismatch.status, 'binding_mismatch');
  assert.equal(clusterMismatch.reason, 'cluster_uid_mismatch');

  // Even when expired, strict binding mismatch returns binding_mismatch (deny), never read-only
  const stolenExpired = verifyLicense(base, keys.publicKeyPem, {
    now: '2028-01-01T00:00:00.000Z',
    machineFingerprint: fpB,
    clusterUid: 'cluster-gamma-1',
  });
  assert.equal(stolenExpired.valid, false);
  assert.equal(stolenExpired.status, 'binding_mismatch');
  assert.equal(stolenExpired.readOnly, false);

  // Advisory binding mismatch warns without failing verification
  const advisoryLic = issueLicense({
    customer: 'Gamma Inc',
    tenantId: 'tenant-gamma',
    issuedAt: '2026-12-01T00:00:00.000Z',
    expiresAt: '2027-01-01T00:00:00.000Z',
    binding: { mode: 'advisory', machineFingerprint: fpA },
    keyId: keys.keyId,
  }, keys.privateKeyPem);
  const advRes = verifyLicense(advisoryLic, keys.publicKeyPem, {
    now: '2026-12-15T00:00:00.000Z',
    machineFingerprint: fpB,
  });
  assert.equal(advRes.valid, true);
  assert.equal(advRes.status, 'valid');
  assert.equal(advRes.bindingMatched, false);
  assert.ok(advRes.warnings.includes('machine_fingerprint_mismatch_advisory'));
});

test('license CLI: keygen (0600, never leaks private key), fingerprint, issue, inspect, verify', () => {
  const dir = makeTempDir('mdn-apollo-lic-cli-');
  try {
    const keyOut = execFileSync(process.execPath, [
      LICENSE_CLI, 'keygen', '--out-dir', dir, '--key-id', 'cli-key-1',
    ], { encoding: 'utf8' });
    assert.ok(!keyOut.includes('BEGIN PRIVATE KEY'), 'keygen must never print private key to stdout');
    const keyInfo = JSON.parse(keyOut);
    assert.equal(keyInfo.keyId, 'cli-key-1');
    assert.equal(statSync(keyInfo.privateKeyPath).mode & 0o777, 0o600);

    const fpOut = JSON.parse(execFileSync(process.execPath, [
      LICENSE_CLI, 'fingerprint', '--machine-id', 'cli-host-1', '--hostname', 'cli-node',
    ], { encoding: 'utf8' }));
    assert.match(fpOut.machineFingerprint, /^[a-f0-9]{64}$/);

    const licensePath = join(dir, 'acme.license.json');
    execFileSync(process.execPath, [
      LICENSE_CLI, 'issue',
      '--sign-key', keyInfo.privateKeyPath,
      '--key-id', 'cli-key-1',
      '--customer', 'Acme CLI',
      '--tenant-id', 'tenant-cli',
      '--edition', 'commercial',
      '--issued-at', '2026-12-01T00:00:00.000Z',
      '--expires-at', '2027-12-01T00:00:00.000Z',
      '--entitlements', JSON.stringify({ aiFde: true, maxNodes: 4 }),
      '--binding-mode', 'strict',
      '--machine-fingerprint', fpOut.machineFingerprint,
      '--out', licensePath,
    ], { encoding: 'utf8' });

    const inspected = JSON.parse(execFileSync(process.execPath, [
      LICENSE_CLI, 'inspect', '--license', licensePath,
    ], { encoding: 'utf8' }));
    assert.equal(inspected.verified, false);
    assert.equal(inspected.customer, 'Acme CLI');
    assert.equal(inspected.hasSignature, true);
    assert.equal(inspectLicense(readFileSync(licensePath, 'utf8')).licenseId, inspected.licenseId);

    const verified = JSON.parse(execFileSync(process.execPath, [
      LICENSE_CLI, 'verify',
      '--license', licensePath,
      '--public-key', keyInfo.publicKeyPath,
      '--machine-fingerprint', fpOut.machineFingerprint,
      '--now', '2026-12-15T00:00:00.000Z',
      '--check-entitlement', 'maxNodes',
      '--usage', '4',
    ], { encoding: 'utf8' }));
    assert.equal(verified.valid, true);
    assert.equal(verified.status, 'valid');
    assert.equal(verified.entitlement.allowed, true);

    // Exceeding usage exits non-zero
    assert.throws(() => {
      execFileSync(process.execPath, [
        LICENSE_CLI, 'verify',
        '--license', licensePath,
        '--public-key', keyInfo.publicKeyPath,
        '--machine-fingerprint', fpOut.machineFingerprint,
        '--now', '2026-12-15T00:00:00.000Z',
        '--check-entitlement', 'maxNodes',
        '--usage', '5',
      ], { stdio: 'pipe' });
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 2. Per-Customer Envelope-Encrypted Release Bundles (`bundle-crypto.mjs`)
// ============================================================================

test('bundle-crypto: X25519 + Ed25519 end-to-end seal & in-memory unsealBundleToBuffer (multi-recipient + KEK)', () => {
  const publisher = generatePublisherKeyPair('pub-2026-q4');
  const sitePrimary = generateRecipientKeyPair('acme-primary');
  const siteDr = generateRecipientKeyPair('acme-dr');
  const unrelatedSite = generateRecipientKeyPair('beta-site');
  const airgapKek = randomBytes(32);

  // Synthetic binary payload (simulating a release tarball)
  const plaintext = Buffer.concat([
    Buffer.from('MDN-COMMERCIAL-BINARY-PAYLOAD-HEADER\n', 'utf8'),
    randomBytes(16384),
  ]);

  const sealedBuffer = sealBundleToBuffer(plaintext, {
    product: 'mdn-foundry',
    version: '0.12.0',
    customer: 'Acme Corp',
    tenantId: 'tenant-acme-prod',
    publisherPrivateKeyPem: publisher.privateKeyPem,
    publisherKeyId: publisher.keyId,
    recipients: [
      { recipientId: sitePrimary.recipientId, publicKeyPem: sitePrimary.publicKeyPem },
      { recipientId: siteDr.recipientId, publicKeyPem: siteDr.publicKeyPem },
      { recipientId: 'vault-kek-1', kek: airgapKek },
    ],
  });

  // Zero plaintext or KEK leakage in sealed container bytes
  assert.equal(sealedBuffer.indexOf(Buffer.from('MDN-COMMERCIAL-BINARY-PAYLOAD-HEADER')), -1);
  assert.equal(sealedBuffer.indexOf(airgapKek), -1);

  // Inspect metadata without decrypting
  const meta = inspectSealedBundle(sealedBuffer);
  assert.equal(meta.verified, false);
  assert.equal(meta.format, SEALED_BUNDLE_FORMAT);
  assert.equal(meta.customer, 'Acme Corp');
  assert.equal(meta.recipients.length, 3);

  // Verify signature + ciphertext digest without recipient private key
  const pubOnly = verifySealedBundle(sealedBuffer, {
    publisherPublicKeys: { [publisher.keyId]: publisher.publicKeyPem },
    expectedCustomer: 'Acme Corp',
    expectedProduct: 'mdn-foundry',
  });
  assert.equal(pubOnly.valid, true);
  assert.equal(pubOnly.publisherKeyId, 'pub-2026-q4');

  // Unseal in memory for primary site -> exact Buffer match
  const recoveredPrimary = unsealBundleToBuffer(sealedBuffer, {
    recipientPrivateKeyPem: sitePrimary.privateKeyPem,
    publisherPublicKeys: publisher.publicKeyPem,
    expectedCustomer: 'Acme Corp',
    expectedProduct: 'mdn-foundry',
  });
  assert.ok(Buffer.isBuffer(recoveredPrimary));
  assert.equal(Buffer.compare(recoveredPrimary, plaintext), 0);

  // Unseal in memory for DR site -> exact Buffer match
  const recoveredDr = unsealBundleToBuffer(sealedBuffer, {
    recipientPrivateKeyPem: siteDr.privateKeyPem,
    publisherPublicKeys: { [publisher.keyId]: publisher.publicKeyPem },
  });
  assert.equal(Buffer.compare(recoveredDr, plaintext), 0);

  // Unseal in memory using air-gapped KEK -> exact Buffer match
  const recoveredKek = unsealBundle(sealedBuffer, {
    kek: airgapKek.toString('hex'),
    recipientId: 'vault-kek-1',
    publisherPublicKeys: publisher.publicKeyPem,
  });
  assert.equal(recoveredKek.recipientId, 'vault-kek-1');
  assert.equal(Buffer.compare(recoveredKek.plaintext, plaintext), 0);

  // Unrelated customer site key is rejected fail-closed
  assert.throws(
    () => unsealBundleToBuffer(sealedBuffer, {
      recipientPrivateKeyPem: unrelatedSite.privateKeyPem,
      publisherPublicKeys: publisher.publicKeyPem,
    }),
    err => err.code === 'RECIPIENT_KEY_MISMATCH',
  );

  // Wrong KEK is rejected fail-closed
  assert.throws(
    () => unsealBundleToBuffer(sealedBuffer, {
      kek: randomBytes(32),
      publisherPublicKeys: publisher.publicKeyPem,
    }),
    err => err.code === 'DEK_UNWRAP_FAILED',
  );
});

test('bundle-crypto: fail-closed tamper tests (ciphertext, header/customer AAD, wrong keys, truncated auth tag)', () => {
  const publisher = generatePublisherKeyPair('pub-1');
  const wrongPublisher = generatePublisherKeyPair('pub-wrong');
  const recipient = generateRecipientKeyPair('site-1');
  const wrongRecipient = generateRecipientKeyPair('site-wrong');
  const plaintext = Buffer.from('top-secret-commercial-ontology-pack-v1', 'utf8');

  const sealed = sealBundle(plaintext, {
    product: 'mdn-solution-eigos',
    version: '1.2.3',
    customer: 'Customer Alpha',
    tenantId: 'tenant-alpha',
    publisherPrivateKeyPem: publisher.privateKeyPem,
    publisherKeyId: publisher.keyId,
    recipientPublicKeyPem: recipient.publicKeyPem,
    recipientId: recipient.recipientId,
  });

  // 1. Ciphertext single-bit tamper rejected BEFORE decryption via ciphertextSha256 check
  const tamperedCt = Buffer.from(sealed.ciphertext);
  tamperedCt[0] ^= 0x01;
  assert.throws(
    () => unsealBundleToBuffer(
      serializeSealedBundle({ envelope: sealed.envelope, ciphertext: tamperedCt }),
      { recipientPrivateKeyPem: recipient.privateKeyPem, publisherPublicKeys: publisher.publicKeyPem },
    ),
    err => err.code === 'CIPHERTEXT_DIGEST_MISMATCH',
  );

  // 2. Header/customer tamper without re-signing rejected at Ed25519 signature check
  const unsignedTamperedEnv = structuredClone(sealed.envelope);
  unsignedTamperedEnv.customer = 'Customer Evil';
  assert.throws(
    () => unsealBundleToBuffer(
      serializeSealedBundle({ envelope: unsignedTamperedEnv, ciphertext: sealed.ciphertext }),
      { recipientPrivateKeyPem: recipient.privateKeyPem, publisherPublicKeys: publisher.publicKeyPem },
    ),
    err => err.code === 'INVALID_SIGNATURE',
  );

  // 3. Defense-in-depth: EVEN IF header customer/version is altered AND re-signed with valid publisher key
  // without re-encrypting ciphertext, AES-256-GCM AAD & HKDF wrap info reject the transplant!
  const resignedTamperedEnv = structuredClone(sealed.envelope);
  resignedTamperedEnv.customer = 'Customer Transplant';
  const resignedHeader = envelopePayload(resignedTamperedEnv);
  resignedTamperedEnv.signature = {
    algorithm: 'ed25519',
    keyId: publisher.keyId,
    value: cryptoSign(null, Buffer.from(canonicalJson(resignedHeader), 'utf8'), createPrivateKey(publisher.privateKeyPem)).toString('base64'),
  };
  assert.throws(
    () => unsealBundleToBuffer(
      serializeSealedBundle({ envelope: resignedTamperedEnv, ciphertext: sealed.ciphertext }),
      { recipientPrivateKeyPem: recipient.privateKeyPem, publisherPublicKeys: publisher.publicKeyPem },
    ),
    err => err.code === 'DEK_UNWRAP_FAILED' || err.code === 'DECRYPTION_FAILED',
  );

  // 4. Wrong publisher public key rejected before decryption
  assert.throws(
    () => unsealBundleToBuffer(sealed.bundle, {
      recipientPrivateKeyPem: recipient.privateKeyPem,
      publisherPublicKeys: wrongPublisher.publicKeyPem,
    }),
    err => err.code === 'INVALID_SIGNATURE',
  );

  // 5. Revoked publisher key in keyring rejected
  assert.throws(
    () => unsealBundleToBuffer(sealed.bundle, {
      recipientPrivateKeyPem: recipient.privateKeyPem,
      publisherPublicKeys: { keys: { [publisher.keyId]: publisher.publicKeyPem }, revokedKeyIds: [publisher.keyId] },
    }),
    err => err.code === 'UNKNOWN_PUBLISHER_KEY',
  );

  // 6. Wrong recipient key rejected
  assert.throws(
    () => unsealBundleToBuffer(sealed.bundle, {
      recipientPrivateKeyPem: wrongRecipient.privateKeyPem,
      publisherPublicKeys: publisher.publicKeyPem,
    }),
    err => err.code === 'RECIPIENT_KEY_MISMATCH',
  );

  // 7. Truncated authTag rejected (even if re-signed with publisher key)
  const truncatedTagEnv = structuredClone(sealed.envelope);
  const fullTag = Buffer.from(truncatedTagEnv.cipher.authTag, 'base64');
  truncatedTagEnv.cipher.authTag = fullTag.subarray(0, 8).toString('base64');
  const truncHeader = envelopePayload(truncatedTagEnv);
  truncatedTagEnv.signature = {
    algorithm: 'ed25519',
    keyId: publisher.keyId,
    value: cryptoSign(null, Buffer.from(canonicalJson(truncHeader), 'utf8'), createPrivateKey(publisher.privateKeyPem)).toString('base64'),
  };
  assert.throws(
    () => unsealBundleToBuffer(
      serializeSealedBundle({ envelope: truncatedTagEnv, ciphertext: sealed.ciphertext }),
      { recipientPrivateKeyPem: recipient.privateKeyPem, publisherPublicKeys: publisher.publicKeyPem },
    ),
    err => err.code === 'INVALID_SCHEMA',
  );

  // 8. Flipped authTag byte (even if re-signed with publisher key) rejected by AES-256-GCM
  const badTagEnv = structuredClone(sealed.envelope);
  const flippedTag = Buffer.from(badTagEnv.cipher.authTag, 'base64');
  flippedTag[15] ^= 0x80;
  badTagEnv.cipher.authTag = flippedTag.toString('base64');
  const badTagHeader = envelopePayload(badTagEnv);
  badTagEnv.signature = {
    algorithm: 'ed25519',
    keyId: publisher.keyId,
    value: cryptoSign(null, Buffer.from(canonicalJson(badTagHeader), 'utf8'), createPrivateKey(publisher.privateKeyPem)).toString('base64'),
  };
  assert.throws(
    () => unsealBundleToBuffer(
      serializeSealedBundle({ envelope: badTagEnv, ciphertext: sealed.ciphertext }),
      { recipientPrivateKeyPem: recipient.privateKeyPem, publisherPublicKeys: publisher.publicKeyPem },
    ),
    err => err.code === 'DECRYPTION_FAILED',
  );

  // 9. Expected customer / product mismatch rejected
  assert.throws(
    () => unsealBundleToBuffer(sealed.bundle, {
      recipientPrivateKeyPem: recipient.privateKeyPem,
      publisherPublicKeys: publisher.publicKeyPem,
      expectedCustomer: 'Different Customer',
    }),
    err => err.code === 'CUSTOMER_MISMATCH',
  );
  assert.throws(
    () => unsealBundleToBuffer(sealed.bundle, {
      recipientPrivateKeyPem: recipient.privateKeyPem,
      publisherPublicKeys: publisher.publicKeyPem,
      expectedProduct: 'different-product',
    }),
    err => err.code === 'PRODUCT_MISMATCH',
  );
});

test('bundle-crypto CLI: keygen (0600), seal, inspect, verify, and in-memory / stdout unseal', () => {
  const dir = makeTempDir('mdn-apollo-seal-cli-');
  try {
    const recOut = execFileSync(process.execPath, [
      SEAL_CLI, 'keygen', '--type', 'x25519', '--id', 'site-cli', '--out-dir', dir,
    ], { encoding: 'utf8' });
    assert.ok(!recOut.includes('BEGIN PRIVATE KEY'));
    const recKey = JSON.parse(recOut);
    assert.equal(statSync(recKey.privateKeyPath).mode & 0o777, 0o600);

    const pubOut = execFileSync(process.execPath, [
      SEAL_CLI, 'keygen', '--type', 'ed25519', '--id', 'pub-cli', '--out-dir', dir,
    ], { encoding: 'utf8' });
    assert.ok(!pubOut.includes('BEGIN PRIVATE KEY'));
    const pubKey = JSON.parse(pubOut);
    assert.equal(statSync(pubKey.privateKeyPath).mode & 0o777, 0o600);

    const inputPath = join(dir, 'payload.bin');
    const payloadBytes = randomBytes(4096);
    writeFileSync(inputPath, payloadBytes);
    const sealedPath = join(dir, 'release.mdn-sealed');

    const sealRes = JSON.parse(execFileSync(process.execPath, [
      SEAL_CLI, 'seal',
      '--input', inputPath,
      '--output', sealedPath,
      '--product', 'mdn-apollo',
      '--version', '0.9.0',
      '--customer', 'Delta Corp',
      '--tenant-id', 'tenant-delta',
      '--publisher-key', pubKey.privateKeyPath,
      '--publisher-key-id', 'pub-cli',
      '--recipient-key', `site-cli=${recKey.publicKeyPath}`,
    ], { encoding: 'utf8' }));
    assert.equal(sealRes.plaintextSha256, createHash('sha256').update(payloadBytes).digest('hex'));

    const verifyRes = JSON.parse(execFileSync(process.execPath, [
      SEAL_CLI, 'verify',
      '--bundle', sealedPath,
      '--publisher-key', pubKey.publicKeyPath,
      '--expected-customer', 'Delta Corp',
    ], { encoding: 'utf8' }));
    assert.equal(verifyRes.valid, true);

    // In-memory unseal without writing plaintext to disk
    const unsealMeta = JSON.parse(execFileSync(process.execPath, [
      SEAL_CLI, 'unseal',
      '--bundle', sealedPath,
      '--recipient-key', recKey.privateKeyPath,
      '--publisher-key', pubKey.publicKeyPath,
      '--expected-customer', 'Delta Corp',
    ], { encoding: 'utf8' }));
    assert.equal(unsealMeta.unsealed, true);
    assert.equal(unsealMeta.inMemoryOnly, true);
    assert.equal(unsealMeta.plaintextSize, payloadBytes.length);

    // Streaming unseal to stdout matches original bytes bit-for-bit
    const stdoutBytes = execFileSync(process.execPath, [
      SEAL_CLI, 'unseal',
      '--bundle', sealedPath,
      '--recipient-key', recKey.privateKeyPath,
      '--publisher-key', pubKey.publicKeyPath,
      '--stdout',
    ]);
    assert.equal(Buffer.compare(stdoutBytes, payloadBytes), 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 3. Commercial Stripped Packaging & Rust Hardening
// ============================================================================

for (const commercial of [false, true]) {
  test(`${commercial ? 'commercial' : 'standard'} pack: extracted Hub and Spoke entry points load in isolation`, () => {
    const dir = makeTempDir('mdn-apollo-runtime-');
    try {
      const { tarballPath } = packRelease({ commercial, distRoot: join(dir, 'dist') });
      execFileSync('tar', ['-xzf', tarballPath, '-C', dir]);
      const cwd = join(dir, 'package');
      // Expose only the declared runtime dependency, never the checkout's source files.
      const pkg = JSON.parse(readFileSync(join(cwd, 'package.json'), 'utf8'));
      assert.ok(pkg.dependencies.pg);
      mkdirSync(join(cwd, 'node_modules'));
      symlinkSync(join(REPO_ROOT, 'node_modules/pg'), join(cwd, 'node_modules/pg'), 'junction');
      execFileSync(process.execPath, ['--input-type=module', '--eval', `
        import 'pg';
        import { createApolloHubServer } from './hub.mjs';
        import { startSpokeDaemon } from './spoke.mjs';
      `], { cwd, timeout: 15_000 });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

test('commercial pack: strips tests, .d.ts, .map, and dev docs, and supports optional envelope sealing', () => {
  const dir = makeTempDir('mdn-apollo-comm-pack-');
  const publisher = generatePublisherKeyPair('pub-comm');
  const recipient = generateRecipientKeyPair('site-comm');
  try {
    const outDir = join(dir, 'commercial-packs');
    const result = packRelease({
      commercial: true,
      distRoot: join(dir, 'dist'),
      outDir,
      // Inject synthetic forbidden artifacts into the staging tree to prove the commercial stripper removes them.
      beforeStrip(stageDir) {
        writeFileSync(join(stageDir, 'hub.mjs.map'), '{"version":3}');
        writeFileSync(join(stageDir, 'license.d.ts'), 'export declare const x: number;');
        writeFileSync(join(stageDir, 'ui/app.js.map'), '{"version":3}');
        writeFileSync(join(stageDir, 'ui/types.d.mts'), 'export type X = string;');
        writeFileSync(join(stageDir, 'adapters/smoke.test.mjs'), 'console.log("test");');
        mkdirSync(join(stageDir, 'tests'), { recursive: true });
        writeFileSync(join(stageDir, 'tests/leak.test.mjs'), 'console.log("leak");');
        mkdirSync(join(stageDir, 'docs'), { recursive: true });
        writeFileSync(join(stageDir, 'docs/dev-notes.md'), '# internal');
      },
      seal: {
        product: 'mdn-apollo',
        customer: 'Acme Corp',
        tenantId: 'tenant-acme',
        publisherPrivateKeyPem: publisher.privateKeyPem,
        publisherKeyId: publisher.keyId,
        recipientPublicKeyPem: recipient.publicKeyPem,
        recipientId: recipient.recipientId,
        sealOnly: false,
      },
    });

    assert.equal(result.manifest.commercial, true);
    assert.equal(result.manifest.stripped, true);
    assert.ok(result.strippedFiles.length >= 6);
    assert.ok(result.tarballPath && existsSync(result.tarballPath));

    const entries = listTarballEntries(result.tarballPath).map(e => e.replace(/^package\//, ''));
    // Confirm ZERO excluded artifacts exist in the commercial tarball
    for (const entry of entries) {
      assert.ok(!/\.map$/i.test(entry), `Unexpected .map file in commercial pack: ${entry}`);
      assert.ok(!/\.d\.[cm]?ts$/i.test(entry), `Unexpected .d.ts file in commercial pack: ${entry}`);
      assert.ok(!/\.test\.[^/]+$/i.test(entry), `Unexpected test file in commercial pack: ${entry}`);
      assert.ok(!/\.spec\.[^/]+$/i.test(entry), `Unexpected spec file in commercial pack: ${entry}`);
      assert.ok(!/^tests\//i.test(entry), `Unexpected tests/ entry in commercial pack: ${entry}`);
      assert.ok(!/^docs\//i.test(entry), `Unexpected docs/ entry in commercial pack: ${entry}`);
      assert.ok(!/^README\.md$/i.test(entry), `Unexpected README.md in commercial pack: ${entry}`);
    }

    // Confirm essential runtime modules & commercial CLIs ARE included
    for (const required of [
      'hub.mjs',
      'spoke.mjs',
      'license.mjs',
      'bundle-crypto.mjs',
      'bin/apollo-license.mjs',
      'bin/apollo-seal.mjs',
      'deploy/chart/apollo-hub/Chart.yaml',
    ]) {
      assert.ok(entries.includes(required), `Missing required runtime file in commercial pack: ${required}`);
    }

    // Verify optional sealed output unseals bit-for-bit to the commercial tarball
    assert.ok(result.sealed);
    const sealedBytes = readFileSync(join(outDir, result.sealed.filename));
    const parsedSealed = parseSealedBundle(sealedBytes);
    assert.equal(parsedSealed.envelope.customer, 'Acme Corp');
    const unsealedTarball = unsealBundleToBuffer(sealedBytes, {
      recipientPrivateKeyPem: recipient.privateKeyPem,
      publisherPublicKeys: publisher.publicKeyPem,
      expectedCustomer: 'Acme Corp',
      expectedProduct: 'mdn-apollo',
    });
    assert.equal(Buffer.compare(unsealedTarball, readFileSync(result.tarballPath)), 0);

    // Also verify sealOnly removes the unsealed tarball from packsDir
    const sealOnlyOut = join(dir, 'seal-only-packs');
    const sealOnlyRes = packRelease({
      commercial: true,
      distRoot: join(dir, 'dist-seal-only'),
      outDir: sealOnlyOut,
      seal: {
        product: 'mdn-apollo',
        customer: 'Acme Corp',
        tenantId: 'tenant-acme',
        publisherPrivateKeyPem: publisher.privateKeyPem,
        publisherKeyId: publisher.keyId,
        recipientPublicKeyPem: recipient.publicKeyPem,
        recipientId: recipient.recipientId,
        sealOnly: true,
      },
    });
    assert.equal(sealOnlyRes.tarballPath, null);
    assert.deepEqual(Object.keys(sealOnlyRes.manifest.artifacts), [sealOnlyRes.sealed.filename]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('spoke-rs release profile enforces symbol stripping, LTO, single codegen unit, and panic=abort', () => {
  const cargoToml = readFileSync(join(REPO_ROOT, 'spoke-rs/Cargo.toml'), 'utf8');
  const releaseIdx = cargoToml.indexOf('[profile.release]');
  assert.ok(releaseIdx >= 0, 'Missing [profile.release] section in spoke-rs/Cargo.toml');
  const releaseSection = cargoToml.slice(releaseIdx);
  assert.match(releaseSection, /strip\s*=\s*true/);
  assert.match(releaseSection, /lto\s*=\s*true/);
  assert.match(releaseSection, /codegen-units\s*=\s*1/);
  assert.match(releaseSection, /panic\s*=\s*"abort"/);
});
