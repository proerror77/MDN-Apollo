#!/usr/bin/env node
// CLI for MDN Apollo Offline Ed25519 Commercial Licensing (`mdn-license-v1`).
// Commands: keygen | issue | verify | fingerprint | inspect
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import {
  collectHostFingerprintSignals,
  computeHostFingerprint,
  evaluateEntitlement,
  generateLicenseKeyPair,
  inspectLicense,
  issueLicense,
  verifyLicense,
} from '../license.mjs';

function parseFlags(argv) {
  const flags = {};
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
    flags[key] = val;
  }
  return flags;
}

function usage() {
  return [
    'Usage: apollo-license <command> [flags]',
    '',
    'Commands:',
    '  keygen      Generate an Ed25519 licensing keypair (writes 0600 private key; never prints private key)',
    '              --out-dir <dir> | (--private-key <path> --public-key <path>) [--key-id <id>] [--force]',
    '  issue       Issue and sign an offline mdn-license-v1 commercial license',
    '              --sign-key <pem> --customer <org> --tenant-id <id> --expires-at <iso>',
    '              [--product mdn-platform] [--edition commercial|enterprise|trial]',
    '              [--not-before <iso>] [--issued-at <iso>] [--grace-period-hours <n>]',
    '              [--entitlements <json> | --entitlements-file <path>]',
    '              [--binding-mode strict|advisory|unbound] [--machine-fingerprint <hex>] [--cluster-uid <uid>]',
    '              [--key-id <id>] [--license-id <uuid>] [--out <path>]',
    '  verify      Verify a license offline against a public key PEM or JSON keyring',
    '              --license <path> (--public-key <pem> | --keyring <json>)',
    '              [--machine-fingerprint <hex>] [--cluster-uid <uid>]',
    '              [--expected-product <p>] [--expected-customer <c>] [--expected-tenant-id <t>]',
    '              [--now <iso>] [--clock-skew-seconds <n>] [--check-entitlement <feature>] [--usage <val>]',
    '  fingerprint Compute deterministic host fingerprint for strict/advisory license binding',
    '              [--verbose]',
    '  inspect     Inspect license metadata without verifying signature',
    '              --license <path>',
  ].join('\n');
}

function runKeygen(flags) {
  const keyId = typeof flags['key-id'] === 'string' && flags['key-id'].trim()
    ? flags['key-id'].trim()
    : `license-${new Date().toISOString().slice(0, 10)}`;
  let privateKeyPath;
  let publicKeyPath;
  if (flags['out-dir']) {
    const outDir = resolve(String(flags['out-dir']));
    privateKeyPath = join(outDir, `${keyId}.private.pem`);
    publicKeyPath = join(outDir, `${keyId}.public.pem`);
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

  const pair = generateLicenseKeyPair(keyId);
  mkdirSync(dirname(privateKeyPath), { recursive: true, mode: 0o700 });
  mkdirSync(dirname(publicKeyPath), { recursive: true });
  writeFileSync(privateKeyPath, pair.privateKeyPem, { mode: 0o600 });
  chmodSync(privateKeyPath, 0o600);
  writeFileSync(publicKeyPath, pair.publicKeyPem, { mode: 0o644 });
  chmodSync(publicKeyPath, 0o644);

  console.log(JSON.stringify({
    keyId: pair.keyId,
    algorithm: pair.algorithm,
    privateKeyPath,
    publicKeyPath,
    publicKeyFingerprint: pair.publicKeyFingerprint,
  }, null, 2));
}

function runIssue(flags) {
  if (!flags['sign-key']) throw new Error('issue requires --sign-key <pemPath>');
  if (!flags.customer) throw new Error('issue requires --customer <org>');
  if (!flags['tenant-id']) throw new Error('issue requires --tenant-id <id>');
  if (!flags['expires-at']) throw new Error('issue requires --expires-at <iso>');

  let entitlements = {};
  if (flags['entitlements-file']) {
    entitlements = JSON.parse(readFileSync(resolve(String(flags['entitlements-file'])), 'utf8'));
  } else if (flags.entitlements) {
    entitlements = JSON.parse(String(flags.entitlements));
  }

  const binding = {
    mode: flags['binding-mode'] ? String(flags['binding-mode']) : 'unbound',
    ...(flags['machine-fingerprint'] ? { machineFingerprint: String(flags['machine-fingerprint']) } : {}),
    ...(flags['cluster-uid'] ? { clusterUid: String(flags['cluster-uid']) } : {}),
  };

  const gracePeriodHours = flags['grace-period-hours'] !== undefined
    ? Number(flags['grace-period-hours'])
    : 0;

  const privateKeyPem = readFileSync(resolve(String(flags['sign-key'])), 'utf8');
  const license = issueLicense(
    {
      ...(flags['license-id'] ? { licenseId: String(flags['license-id']) } : {}),
      customer: String(flags.customer),
      tenantId: String(flags['tenant-id']),
      product: flags.product ? String(flags.product) : 'mdn-platform',
      edition: flags.edition ? String(flags.edition) : 'commercial',
      ...(flags['issued-at'] ? { issuedAt: String(flags['issued-at']) } : {}),
      ...(flags['not-before'] ? { notBefore: String(flags['not-before']) } : {}),
      expiresAt: String(flags['expires-at']),
      gracePeriodHours,
      entitlements,
      binding,
      keyId: flags['key-id'] ? String(flags['key-id']) : 'license-default',
    },
    privateKeyPem,
  );

  const rendered = JSON.stringify(license, null, 2) + '\n';
  if (flags.out) {
    const outPath = resolve(String(flags.out));
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, rendered, { mode: 0o644 });
    console.log(JSON.stringify({
      written: outPath,
      format: license.format,
      licenseId: license.licenseId,
      customer: license.customer,
      tenantId: license.tenantId,
      product: license.product,
      edition: license.edition,
      expiresAt: license.expiresAt,
      keyId: license.keyId,
    }, null, 2));
  } else {
    process.stdout.write(rendered);
  }
}

function runVerify(flags) {
  if (!flags.license) throw new Error('verify requires --license <path>');
  if (!flags['public-key'] && !flags.keyring) {
    throw new Error('verify requires --public-key <pemPath> or --keyring <jsonPath>');
  }
  if (flags['public-key'] && flags.keyring) {
    throw new Error('verify accepts either --public-key or --keyring, not both');
  }

  const licenseRaw = readFileSync(resolve(String(flags.license)), 'utf8');
  const keyMaterial = flags['public-key']
    ? readFileSync(resolve(String(flags['public-key'])), 'utf8')
    : JSON.parse(readFileSync(resolve(String(flags.keyring)), 'utf8'));

  const options = {};
  if (flags['machine-fingerprint'] !== undefined) options.machineFingerprint = String(flags['machine-fingerprint']);
  if (flags['cluster-uid'] !== undefined) options.clusterUid = String(flags['cluster-uid']);
  if (flags['expected-product'] !== undefined) options.expectedProduct = String(flags['expected-product']);
  if (flags['expected-customer'] !== undefined) options.expectedCustomer = String(flags['expected-customer']);
  if (flags['expected-tenant-id'] !== undefined) options.expectedTenantId = String(flags['expected-tenant-id']);
  if (flags['expected-edition'] !== undefined) options.expectedEdition = String(flags['expected-edition']);
  if (flags.now !== undefined) options.now = String(flags.now);
  if (flags['clock-skew-seconds'] !== undefined) options.clockSkewSeconds = Number(flags['clock-skew-seconds']);

  const result = verifyLicense(licenseRaw, keyMaterial, options);
  let entitlementResult = null;
  if (flags['check-entitlement']) {
    let usageArg = null;
    if (flags.usage !== undefined) {
      const asNum = Number(flags.usage);
      usageArg = Number.isFinite(asNum) && String(flags.usage).trim() !== '' ? asNum : String(flags.usage);
    }
    entitlementResult = evaluateEntitlement(result, String(flags['check-entitlement']), usageArg);
  }

  const output = entitlementResult ? { ...result, entitlement: entitlementResult } : result;
  console.log(JSON.stringify(output, null, 2));
  if (!result.valid || (entitlementResult && !entitlementResult.allowed)) {
    process.exit(1);
  }
}

function runFingerprint(flags) {
  const overrides = {};
  if (flags['machine-id'] !== undefined) overrides.machineId = String(flags['machine-id']);
  if (flags.hostname !== undefined) overrides.hostname = String(flags.hostname);
  const signals = collectHostFingerprintSignals(overrides);
  const machineFingerprint = computeHostFingerprint(overrides);
  const verbose = flags.verbose === true || flags.verbose === 'true';
  console.log(JSON.stringify(
    verbose ? { format: signals.format, machineFingerprint, signals } : { format: signals.format, machineFingerprint },
    null,
    2,
  ));
}

function runInspect(flags) {
  if (!flags.license) throw new Error('inspect requires --license <path>');
  const raw = readFileSync(resolve(String(flags.license)), 'utf8');
  console.log(JSON.stringify(inspectLicense(raw), null, 2));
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
    case 'issue':
      runIssue(flags);
      break;
    case 'verify':
      runVerify(flags);
      break;
    case 'fingerprint':
      runFingerprint(flags);
      break;
    case 'inspect':
      runInspect(flags);
      break;
    default:
      throw new Error(`Unknown command: ${command}\n\n${usage()}`);
  }
} catch (error) {
  console.error(JSON.stringify({ error: error.message }));
  process.exit(1);
}
