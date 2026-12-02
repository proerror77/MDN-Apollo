#!/usr/bin/env node
// Air-Gapped / Disconnected Bundle Sync (`mdn-apollo-airgap-v1`).
// Exports a signed, tamper-evident offline rollout bundle from Apollo Hub (enforcing Fleet gates)
// and applies it on a zero-network target host, producing a signed `mdn-fleet-report-v1` receipt
// for sneakernet import back into Hub via `fleet.mjs ingest-report`.
import { createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { FleetRegistry } from './fleet.mjs';
import { buildFleetReport, canonicalJson } from './fleet-report.mjs';
import { fileSha256, signReleaseAttestation, verifySignedArchive } from './signing.mjs';

export const AIRGAP_BUNDLE_FORMAT = 'mdn-apollo-airgap-v1';

export async function exportAirgapBundle({
  fleetDbPath,
  installationId,
  archivePath,
  archiveDigest,
  outputDir,
  publisherPrivateKeyPem,
  keyId = 'publisher-default',
  now = new Date(),
}) {
  if (!isAbsolute(outputDir)) throw new Error('outputDir must be an absolute path');
  const actualSha = await fileSha256(archivePath);
  if (actualSha !== archiveDigest) {
    throw new Error(`Archive SHA-256 mismatch: expected ${archiveDigest}, got ${actualSha}`);
  }

  const registry = new FleetRegistry(fleetDbPath);
  try {
    const entry = registry.statusOne(installationId);
    const gate = registry.checkGate(installationId, { archiveDigest, solution: entry.desired.solution, now });
    const release = registry.getRelease(archiveDigest);
    const solutionVersion = release?.solutionVersion ?? entry.desired.solutionVersion;
    const releaseSignature = release?.signature ?? signReleaseAttestation({
      solution: entry.desired.solution,
      solutionVersion,
      kind: release?.kind ?? 'solution',
      archiveDigest,
      ...(release?.ociImage ? { ociImage: release.ociImage } : {}),
      channel: release?.channel ?? entry.channel,
      foundryVersion: release?.foundryVersion ?? null,
      dependencies: release?.dependencies ?? {},
      compatibility: release?.compatibility ?? null,
      migration: release?.migration ?? null,
      signedAt: now.toISOString(),
    }, publisherPrivateKeyPem, keyId);

    mkdirSync(outputDir, { recursive: true });
    copyFileSync(archivePath, join(outputDir, 'archive.tar.gz'));
    writeFileSync(join(outputDir, 'release-signature.json'), JSON.stringify(releaseSignature, null, 2) + '\n');

    const manifestPayload = {
      format: AIRGAP_BUNDLE_FORMAT,
      exportedAt: now.toISOString(),
      installationId,
      customer: entry.customer,
      stage: entry.stage,
      channel: entry.channel,
      solution: entry.desired.solution,
      solutionVersion,
      archiveDigest,
      ...(release?.ociImage ? { ociImage: release.ociImage } : {}),
      migrationMode: gate.migrationMode ?? 'maintenance',
      expectedPreviousDigest: entry.actual?.archiveDigest ?? null,
    };
    const sig = cryptoSign(null, Buffer.from(canonicalJson(manifestPayload), 'utf8'), createPrivateKey(publisherPrivateKeyPem)).toString('base64');
    const signedManifest = {
      ...manifestPayload,
      signature: { algorithm: 'ed25519', keyId, value: sig },
    };
    writeFileSync(join(outputDir, 'bundle-manifest.json'), JSON.stringify(signedManifest, null, 2) + '\n');
    return signedManifest;
  } finally {
    registry.close();
  }
}

export async function applyAirgapBundle({
  bundleDir,
  installationId,
  target = installationId,
  adapter,
  publisherPublicKeys,
  spokePrivateKeyPem,
  spokeKeyId = 'spoke-default',
  receiptOutPath = null,
  now = new Date(),
}) {
  if (!isAbsolute(adapter)) throw new Error('adapter must be an absolute path');
  const manifest = JSON.parse(readFileSync(join(bundleDir, 'bundle-manifest.json'), 'utf8'));
  if (manifest.format !== AIRGAP_BUNDLE_FORMAT) {
    throw new Error(`Unsupported airgap bundle format: ${manifest.format}`);
  }
  if (manifest.installationId !== installationId) {
    throw new Error(`Airgap bundle targets installation ${manifest.installationId}, not ${installationId}`);
  }
  const { signature, ...payload } = manifest;
  if (!signature || signature.algorithm !== 'ed25519') {
    throw new Error('Airgap bundle missing Ed25519 manifest signature');
  }
  const keyPem = typeof publisherPublicKeys === 'string' ? publisherPublicKeys : publisherPublicKeys?.[signature.keyId];
  if (!keyPem) throw new Error(`Unknown publisher keyId: ${signature.keyId}`);
  const manifestValid = cryptoVerify(null, Buffer.from(canonicalJson(payload), 'utf8'), createPublicKey(keyPem), Buffer.from(signature.value, 'base64'));
  if (!manifestValid) throw new Error('Airgap bundle manifest signature verification failed');

  const releaseSig = JSON.parse(readFileSync(join(bundleDir, 'release-signature.json'), 'utf8'));
  const archivePath = join(bundleDir, 'archive.tar.gz');
  const archiveCheck = await verifySignedArchive(archivePath, releaseSig, publisherPublicKeys);
  if (!archiveCheck.valid) {
    throw new Error(`Airgap archive verification failed: ${archiveCheck.reason}`);
  }
  if (archiveCheck.archiveDigest !== manifest.archiveDigest) {
    throw new Error('Airgap archive digest does not match signed bundle manifest');
  }

  const out = execFileSync(adapter, ['apply', target, manifest.archiveDigest, archivePath], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...process.env,
      ...(releaseSig.ociImage ? { MDN_OCI_IMAGE: releaseSig.ociImage } : {}),
    },
  });
  const receipt = JSON.parse(out);
  if (receipt.target !== target || receipt.digest !== manifest.archiveDigest) {
    throw new Error('Offline adapter receipt mismatch');
  }

  const signedReport = buildFleetReport({
    installationId: manifest.installationId,
    customer: manifest.customer,
    stage: manifest.stage,
    solution: manifest.solution,
    solutionVersion: manifest.solutionVersion,
    archiveDigest: manifest.archiveDigest,
    foundryVersion: receipt.installation?.foundry?.version ?? releaseSig.foundryVersion ?? null,
    ontologyRelease: receipt.installation?.release ?? null,
    projectionFingerprint: receipt.installation?.projection ?? null,
    healthStatus: 'healthy',
    blockedReason: null,
    reportedAt: now.toISOString(),
    lastVerifiedAt: now.toISOString(),
    privateKeyPem: spokePrivateKeyPem,
    keyId: spokeKeyId,
  });

  if (receiptOutPath) {
    writeFileSync(resolve(receiptOutPath), JSON.stringify(signedReport, null, 2) + '\n');
  }
  return { applied: true, receipt, signedReport };
}

function parseFlags(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    if (eq > 0) out[arg.slice(2, eq)] = arg.slice(eq + 1);
    else if (argv[i + 1] && !argv[i + 1].startsWith('--')) out[arg.slice(2)] = argv[++i];
    else out[arg.slice(2)] = true;
  }
  return out;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.umask(0o077);
  const [command, ...rest] = process.argv.slice(2);
  const flags = parseFlags(rest);
  if (command === 'export') {
    const out = await exportAirgapBundle({
      fleetDbPath: flags['fleet-db'],
      installationId: flags['installation-id'],
      archivePath: flags.archive,
      archiveDigest: flags.digest,
      outputDir: flags.output,
      publisherPrivateKeyPem: readFileSync(flags['sign-key'], 'utf8'),
      keyId: flags['key-id'] ?? 'publisher-default',
    });
    console.log(JSON.stringify(out, null, 2));
  } else if (command === 'apply') {
    const out = await applyAirgapBundle({
      bundleDir: flags.bundle,
      installationId: flags['installation-id'],
      target: flags.target ?? flags['installation-id'],
      adapter: flags.adapter,
      publisherPublicKeys: readFileSync(flags['publisher-public-key'], 'utf8'),
      spokePrivateKeyPem: readFileSync(flags['spoke-sign-key'], 'utf8'),
      receiptOutPath: flags['receipt-out'] ?? null,
    });
    console.log(JSON.stringify(out, null, 2));
  } else {
    throw new Error('Usage: airgap.mjs export|apply [flags]');
  }
}
