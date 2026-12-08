#!/usr/bin/env node
// CLI for MDN Apollo Per-Customer Envelope-Encrypted Release Bundles (`mdn-sealed-bundle-v1`).
// Commands: keygen | seal | verify | inspect | unseal
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import {
  generatePublisherKeyPair,
  generateRecipientKeyPair,
  inspectSealedBundle,
  sealBundle,
  unsealBundle,
  verifySealedBundle,
} from '../bundle-crypto.mjs';

function parseFlags(argv) {
  const flags = {};
  const multiKeys = new Set(['recipient-key']);
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    let key;
    let val;
    if (eq > 0) {
      key = arg.slice(2, eq);
      val = arg.slice(eq + 1);
    } else if (argv[i + 1] !== undefined && !argv[i + 1].startsWith('--')) {
      key = arg.slice(2);
      val = argv[++i];
    } else {
      key = arg.slice(2);
      val = true;
    }
    if (multiKeys.has(key)) {
      if (!Array.isArray(flags[key])) flags[key] = [];
      flags[key].push(val);
    } else {
      flags[key] = val;
    }
  }
  return flags;
}

function usage() {
  return [
    'Usage: apollo-seal <command> [flags]',
    '',
    'Commands:',
    '  keygen   Generate an X25519 recipient keypair (default) or Ed25519 publisher keypair',
    '           --out-dir <dir> | (--private-key <path> --public-key <path>)',
    '           [--type x25519|ed25519] [--id <recipient-or-key-id>] [--force]',
    '  seal     Encrypt & Ed25519-sign a release archive for one or more customer/site keys or KEK',
    '           --input <archive> --output <sealedPath> --product <p> --version <v>',
    '           --customer <org> --tenant-id <tid> --publisher-key <ed25519PrivPem>',
    '           [--publisher-key-id <id>] [--content-type application/gzip]',
    '           (--recipient-key [id=]<x25519PubPem> ... | --kek-file <path> [--kek-id <id>])',
    '  verify   Verify Ed25519 publisher signature and ciphertext SHA-256 without decrypting',
    '           --bundle <sealedPath> (--publisher-key <ed25519PubPem> | --publisher-keyring <json>)',
    '           [--expected-customer <c>] [--expected-product <p>] [--expected-tenant-id <t>] [--expected-version <v>]',
    '  inspect  Inspect sealed bundle envelope metadata without verifying or decrypting',
    '           --bundle <sealedPath>',
    '  unseal   Verify & decrypt a sealed bundle in memory (never writes plaintext unless --output is set)',
    '           --bundle <sealedPath> (--recipient-key <x25519PrivPem> | --kek-file <path>)',
    '           (--publisher-key <ed25519PubPem> | --publisher-keyring <json>)',
    '           [--recipient-id <id>] [--expected-customer <c>] [--expected-product <p>]',
    '           [--expected-tenant-id <t>] [--expected-version <v>] [--output <path> | --stdout]',
  ].join('\n');
}

function runKeygen(flags) {
  const keyType = flags.type ? String(flags.type).toLowerCase() : 'x25519';
  if (keyType !== 'x25519' && keyType !== 'ed25519') {
    throw new Error(`Unsupported key type "${keyType}": expected x25519 or ed25519`);
  }
  const id = typeof flags.id === 'string' && flags.id.trim()
    ? flags.id.trim()
    : (keyType === 'x25519' ? 'site-default' : `publisher-${new Date().toISOString().slice(0, 10)}`);

  let privateKeyPath;
  let publicKeyPath;
  if (flags['out-dir']) {
    const outDir = resolve(String(flags['out-dir']));
    privateKeyPath = join(outDir, `${id}.${keyType}.private.pem`);
    publicKeyPath = join(outDir, `${id}.${keyType}.public.pem`);
  } else if (flags['private-key'] && flags['public-key']) {
    privateKeyPath = resolve(String(flags['private-key']));
    publicKeyPath = resolve(String(flags['public-key']));
  } else {
    throw new Error('keygen requires --out-dir <dir> or both --private-key <path> and --public-key <path> (private keys are never printed to stdout)');
  }

  const force = flags.force === true || flags.force === 'true';
  if (!force && (existsSync(privateKeyPath) || existsSync(publicKeyPath))) {
    throw new Error('Refusing to overwrite existing key file without --force');
  }

  const pair = keyType === 'x25519' ? generateRecipientKeyPair(id) : generatePublisherKeyPair(id);
  mkdirSync(dirname(privateKeyPath), { recursive: true, mode: 0o700 });
  mkdirSync(dirname(publicKeyPath), { recursive: true });
  writeFileSync(privateKeyPath, pair.privateKeyPem, { mode: 0o600 });
  chmodSync(privateKeyPath, 0o600);
  writeFileSync(publicKeyPath, pair.publicKeyPem, { mode: 0o644 });
  chmodSync(publicKeyPath, 0o644);

  console.log(JSON.stringify({
    id,
    algorithm: pair.algorithm,
    privateKeyPath,
    publicKeyPath,
    publicKeyFingerprint: pair.publicKeyFingerprint,
  }, null, 2));
}

function parseRecipientKeySpecs(specs) {
  const recipients = [];
  for (let i = 0; i < specs.length; i++) {
    const raw = String(specs[i]);
    const eqIdx = raw.indexOf('=');
    let recipientId;
    let keyPath;
    if (eqIdx > 0 && !existsSync(raw)) {
      recipientId = raw.slice(0, eqIdx).trim();
      keyPath = resolve(raw.slice(eqIdx + 1).trim());
    } else {
      recipientId = specs.length === 1 ? 'default' : `recipient-${i + 1}`;
      keyPath = resolve(raw);
    }
    recipients.push({
      recipientId,
      publicKeyPem: readFileSync(keyPath, 'utf8'),
    });
  }
  return recipients;
}

function loadPublisherKeys(flags) {
  if (flags['publisher-key'] && flags['publisher-keyring']) {
    throw new Error('Specify either --publisher-key or --publisher-keyring, not both');
  }
  if (flags['publisher-key']) {
    return readFileSync(resolve(String(flags['publisher-key'])), 'utf8');
  }
  if (flags['publisher-keyring']) {
    return JSON.parse(readFileSync(resolve(String(flags['publisher-keyring'])), 'utf8'));
  }
  throw new Error('Requires --publisher-key <ed25519PubPem> or --publisher-keyring <jsonPath>');
}

function runSeal(flags) {
  if (!flags.input) throw new Error('seal requires --input <archivePath>');
  if (!flags.output) throw new Error('seal requires --output <sealedPath>');
  if (!flags.product) throw new Error('seal requires --product <name>');
  if (!flags.version) throw new Error('seal requires --version <semver>');
  if (!flags.customer) throw new Error('seal requires --customer <org>');
  if (!flags['tenant-id']) throw new Error('seal requires --tenant-id <id>');
  if (!flags['publisher-key']) throw new Error('seal requires --publisher-key <ed25519PrivPem>');

  const recipients = [];
  if (Array.isArray(flags['recipient-key']) && flags['recipient-key'].length > 0) {
    recipients.push(...parseRecipientKeySpecs(flags['recipient-key']));
  }
  if (flags['kek-file']) {
    const rawKek = readFileSync(resolve(String(flags['kek-file'])), 'utf8').trim();
    recipients.push({
      recipientId: flags['kek-id'] ? String(flags['kek-id']) : 'kek-default',
      kek: rawKek,
    });
  }
  if (recipients.length === 0) {
    throw new Error('seal requires at least one --recipient-key or --kek-file');
  }

  const plaintext = readFileSync(resolve(String(flags.input)));
  const publisherPrivateKeyPem = readFileSync(resolve(String(flags['publisher-key'])), 'utf8');
  const sealed = sealBundle(plaintext, {
    product: String(flags.product),
    version: String(flags.version),
    customer: String(flags.customer),
    tenantId: String(flags['tenant-id']),
    contentType: flags['content-type'] ? String(flags['content-type']) : 'application/gzip',
    publisherPrivateKeyPem,
    publisherKeyId: flags['publisher-key-id'] ? String(flags['publisher-key-id']) : 'publisher-default',
    recipients,
  });

  const outPath = resolve(String(flags.output));
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, sealed.bundle, { mode: 0o644 });

  console.log(JSON.stringify({
    output: outPath,
    format: sealed.format,
    bundleId: sealed.envelope.bundleId,
    product: sealed.envelope.product,
    version: sealed.envelope.version,
    customer: sealed.envelope.customer,
    tenantId: sealed.envelope.tenantId,
    plaintextSize: sealed.envelope.plaintextSize,
    plaintextSha256: sealed.envelope.plaintextSha256,
    ciphertextSize: sealed.envelope.cipher.ciphertextSize,
    ciphertextSha256: sealed.envelope.cipher.ciphertextSha256,
    bundleSha256: createHash('sha256').update(sealed.bundle).digest('hex'),
    publisherKeyId: sealed.envelope.publisherKeyId,
    recipients: sealed.envelope.recipients.map(r => ({ recipientId: r.recipientId, algorithm: r.algorithm })),
  }, null, 2));
}

function runVerify(flags) {
  if (!flags.bundle) throw new Error('verify requires --bundle <sealedPath>');
  const publisherPublicKeys = loadPublisherKeys(flags);
  const raw = readFileSync(resolve(String(flags.bundle)));
  const result = verifySealedBundle(raw, {
    publisherPublicKeys,
    ...(flags['expected-customer'] !== undefined ? { expectedCustomer: String(flags['expected-customer']) } : {}),
    ...(flags['expected-product'] !== undefined ? { expectedProduct: String(flags['expected-product']) } : {}),
    ...(flags['expected-tenant-id'] !== undefined ? { expectedTenantId: String(flags['expected-tenant-id']) } : {}),
    ...(flags['expected-version'] !== undefined ? { expectedVersion: String(flags['expected-version']) } : {}),
  });
  if (!result.valid) {
    console.log(JSON.stringify({ valid: false, code: result.code, reason: result.reason }, null, 2));
    process.exit(1);
  }
  console.log(JSON.stringify({
    valid: true,
    publisherKeyId: result.publisherKeyId,
    format: result.envelope.format,
    bundleId: result.envelope.bundleId,
    product: result.envelope.product,
    version: result.envelope.version,
    customer: result.envelope.customer,
    tenantId: result.envelope.tenantId,
    plaintextSize: result.envelope.plaintextSize,
    plaintextSha256: result.envelope.plaintextSha256,
    ciphertextSha256: result.envelope.cipher.ciphertextSha256,
  }, null, 2));
}

function runInspect(flags) {
  if (!flags.bundle) throw new Error('inspect requires --bundle <sealedPath>');
  const raw = readFileSync(resolve(String(flags.bundle)));
  console.log(JSON.stringify(inspectSealedBundle(raw), null, 2));
}

function runUnseal(flags) {
  if (!flags.bundle) throw new Error('unseal requires --bundle <sealedPath>');
  if (flags.output && flags.stdout) {
    throw new Error('unseal accepts either --output or --stdout, not both');
  }
  const publisherPublicKeys = loadPublisherKeys(flags);
  const recipientKeyFlag = Array.isArray(flags['recipient-key']) ? flags['recipient-key'][0] : flags['recipient-key'];
  if (!recipientKeyFlag && !flags['kek-file']) {
    throw new Error('unseal requires --recipient-key <x25519PrivPem> or --kek-file <path>');
  }

  const raw = readFileSync(resolve(String(flags.bundle)));
  const unsealed = unsealBundle(raw, {
    publisherPublicKeys,
    ...(recipientKeyFlag ? { recipientPrivateKeyPem: readFileSync(resolve(String(recipientKeyFlag)), 'utf8') } : {}),
    ...(flags['kek-file'] ? { kek: readFileSync(resolve(String(flags['kek-file'])), 'utf8').trim() } : {}),
    ...(flags['recipient-id'] ? { recipientId: String(flags['recipient-id']) } : {}),
    ...(flags['expected-customer'] !== undefined ? { expectedCustomer: String(flags['expected-customer']) } : {}),
    ...(flags['expected-product'] !== undefined ? { expectedProduct: String(flags['expected-product']) } : {}),
    ...(flags['expected-tenant-id'] !== undefined ? { expectedTenantId: String(flags['expected-tenant-id']) } : {}),
    ...(flags['expected-version'] !== undefined ? { expectedVersion: String(flags['expected-version']) } : {}),
  });

  if (flags.stdout === true || flags.stdout === 'true') {
    process.stdout.write(unsealed.plaintext);
    return;
  }

  if (flags.output) {
    const outPath = resolve(String(flags.output));
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, unsealed.plaintext, { mode: 0o600 });
    chmodSync(outPath, 0o600);
  }

  console.log(JSON.stringify({
    unsealed: true,
    inMemoryOnly: !flags.output,
    ...(flags.output ? { output: resolve(String(flags.output)) } : {}),
    bundleId: unsealed.envelope.bundleId,
    product: unsealed.envelope.product,
    version: unsealed.envelope.version,
    customer: unsealed.envelope.customer,
    tenantId: unsealed.envelope.tenantId,
    publisherKeyId: unsealed.publisherKeyId,
    recipientId: unsealed.recipientId,
    plaintextSize: unsealed.plaintext.length,
    plaintextSha256: unsealed.envelope.plaintextSha256,
  }, null, 2));
}

process.umask(0o077);
const [command, ...rest] = process.argv.slice(2);
const flags = parseFlags(rest);

try {
  if (!command || command === '--help' || command === '-h' || command === 'help') {
    console.log(usage());
    process.exit(0);
  }
  switch (command) {
    case 'keygen':
      runKeygen(flags);
      break;
    case 'seal':
      runSeal(flags);
      break;
    case 'verify':
      runVerify(flags);
      break;
    case 'inspect':
      runInspect(flags);
      break;
    case 'unseal':
      runUnseal(flags);
      break;
    default:
      throw new Error(`Unknown command: ${command}\n\n${usage()}`);
  }
} catch (error) {
  console.error(JSON.stringify({ error: error.message, ...(error.code ? { code: error.code } : {}) }));
  process.exit(1);
}
