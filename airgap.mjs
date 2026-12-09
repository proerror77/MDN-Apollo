#!/usr/bin/env node
// Air-Gapped / Disconnected Bundle Sync (`mdn-apollo-airgap-v1`).
// Exports a signed, tamper-evident offline rollout bundle from Apollo Hub (SQLite or PostgreSQL 17,
// enforcing Fleet gates) and applies it on a zero-network target host, executing configured health
// probes and producing a signed `mdn-fleet-report-v1` receipt for sneakernet import back into Hub.
import { createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { FleetRegistry } from './fleet.mjs';
import { buildFleetReport, canonicalJson } from './fleet-report.mjs';
import { PgFleetRegistry } from './pg-fleet.mjs';
import { defaultMigrationMode, fileSha256, signReleaseAttestation, verifySignedArchive } from './signing.mjs';
import { runConfiguredProbes } from './spoke.mjs';

export const AIRGAP_BUNDLE_FORMAT = 'mdn-apollo-airgap-v1';

export async function exportAirgapBundle({
  fleetDbPath = null,
  databaseUrl = null,
  pgSchema = 'apollo',
  registry: injectedRegistry = null,
  installationId,
  archivePath,
  archiveDigest,
  outputDir,
  publisherPrivateKeyPem,
  keyId = 'publisher-default',
  now = new Date(),
}) {
  if (!isAbsolute(outputDir)) throw new Error('outputDir must be an absolute path');
  if (!injectedRegistry && !databaseUrl && !fleetDbPath) {
    throw new Error('exportAirgapBundle requires fleetDbPath (SQLite), databaseUrl (PostgreSQL), or a registry instance');
  }
  const actualSha = await fileSha256(archivePath);
  if (actualSha !== archiveDigest) {
    throw new Error(`Archive SHA-256 mismatch: expected ${archiveDigest}, got ${actualSha}`);
  }

  let registry = injectedRegistry;
  const ownsRegistry = !injectedRegistry;
  if (!registry) {
    if (databaseUrl) {
      registry = new PgFleetRegistry(databaseUrl, { schema: pgSchema });
      await registry.initialize();
    } else {
      registry = new FleetRegistry(fleetDbPath);
    }
  }

  try {
    const entry = await registry.statusOne(installationId);
    const release = await registry.getRelease(archiveDigest);
    const productKind = release?.kind ?? 'solution';
    const productName = release?.solution ?? entry.desired.solution;
    const gate = await registry.checkGate(installationId, {
      archiveDigest,
      kind: productKind,
      solution: entry.desired.solution,
      now,
    });
    const solutionVersion = release?.solutionVersion ?? entry.desired.solutionVersion;
    const releaseSignature = release?.signature ?? signReleaseAttestation({
      solution: productName,
      solutionVersion,
      kind: productKind,
      archiveDigest,
      ...(release?.ociImage ? { ociImage: release.ociImage } : {}),
      ...(release?.evolve_provenance ? { evolve_provenance: release.evolve_provenance } : {}),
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
      productName,
      productKind,
      archiveDigest,
      ...(release?.ociImage ? { ociImage: release.ociImage } : {}),
      ...(release?.evolve_provenance ? { evolve_provenance: release.evolve_provenance } : {}),
      migrationMode: gate.migrationMode ?? release?.migration?.mode ?? defaultMigrationMode(productKind),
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
    if (ownsRegistry && registry) {
      await registry.close();
    }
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
  healthProbes = null,
  probes = null,
  healthUrl = null,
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

  const productKind = manifest.productKind ?? releaseSig.kind ?? 'solution';
  const productName = manifest.productName ?? releaseSig.solution ?? manifest.solution;
  const migrationMode = manifest.migrationMode ?? releaseSig.migration?.mode ?? defaultMigrationMode(productKind);
  const ociImage = releaseSig.ociImage ?? manifest.ociImage ?? null;
  const evolveProvenance = releaseSig.evolve_provenance ?? manifest.evolve_provenance ?? null;

  const childEnv = {
    ...process.env,
    MDN_MIGRATION_MODE: migrationMode,
    MDN_PRODUCT_NAME: productName,
    MDN_PRODUCT_KIND: productKind,
    ...(ociImage ? { MDN_OCI_IMAGE: ociImage } : {}),
  };
  if (evolveProvenance) {
    childEnv.MDN_EVOLVE_CANDIDATE_DIGEST = evolveProvenance.candidate_digest;
    childEnv.MDN_EVOLVE_PROPOSAL_ID = evolveProvenance.proposal_id;
    childEnv.MDN_EVOLVE_EVAL_RUN_ID = evolveProvenance.eval_run_id;
    childEnv.MDN_EVOLVE_DELIVERY_MODE = evolveProvenance.delivery_mode;
    childEnv.MDN_EVOLVE_PROVENANCE_JSON = canonicalJson(evolveProvenance);
  } else {
    delete childEnv.MDN_EVOLVE_CANDIDATE_DIGEST;
    delete childEnv.MDN_EVOLVE_PROPOSAL_ID;
    delete childEnv.MDN_EVOLVE_EVAL_RUN_ID;
    delete childEnv.MDN_EVOLVE_DELIVERY_MODE;
    delete childEnv.MDN_EVOLVE_PROVENANCE_JSON;
  }

  const out = execFileSync(adapter, ['apply', target, manifest.archiveDigest, archivePath], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: childEnv,
  });
  const receipt = JSON.parse(out);
  if (receipt.target !== target || receipt.digest !== manifest.archiveDigest) {
    throw new Error('Offline adapter receipt mismatch');
  }
  const liveCandidateDigest = receipt.installation?.active_candidate_digest
    ?? receipt.installation?.evolve_provenance?.candidate_digest
    ?? null;
  if (evolveProvenance && liveCandidateDigest && liveCandidateDigest !== evolveProvenance.candidate_digest) {
    throw new Error(
      `Offline adapter live active_candidate_digest (${liveCandidateDigest}) diverges from signed evolve_provenance.candidate_digest (${evolveProvenance.candidate_digest})`,
    );
  }
  const activeCandidateDigest = liveCandidateDigest ?? evolveProvenance?.candidate_digest ?? null;
  const activeProposalId = receipt.installation?.active_proposal_id
    ?? receipt.installation?.evolve_provenance?.proposal_id
    ?? evolveProvenance?.proposal_id
    ?? null;
  const activeEvalRunId = receipt.installation?.active_eval_run_id
    ?? receipt.installation?.evolve_provenance?.eval_run_id
    ?? evolveProvenance?.eval_run_id
    ?? null;

  const ontologyRelease = receipt.installation?.release ?? receipt.installation?.ontologyRelease ?? null;
  const projectionFingerprint = receipt.installation?.projection ?? receipt.installation?.definitionDigest ?? null;
  const foundryVersion = receipt.installation?.foundry?.version
    ?? receipt.installation?.foundryVersion
    ?? releaseSig.foundryVersion
    ?? null;
  const overlayDigest = receipt.installation?.overlayDigest ?? undefined;
  const overlayConfigDigest = receipt.installation?.overlayConfigDigest ?? undefined;
  const components = receipt.installation?.components ?? undefined;

  const probeResult = await runConfiguredProbes(
    { healthProbes, probes, healthUrl },
    {
      archiveDigest: manifest.archiveDigest,
      ontologyRelease,
      lastVerifiedAt: null,
    },
    () => now,
  );

  let healthStatus;
  let lastVerifiedAt;
  let blockedReason;
  let checks;
  if (probeResult !== null) {
    healthStatus = probeResult.healthStatus;
    lastVerifiedAt = probeResult.lastVerifiedAt;
    blockedReason = probeResult.blockedReason;
    checks = probeResult.checks;
  } else {
    const receiptHealth = receipt.installation?.health?.status ?? null;
    const receiptBlocked = receipt.installation?.blockedReason ?? null;
    if (receiptHealth === 'unhealthy' || receiptHealth === 'degraded' || receiptBlocked) {
      healthStatus = receiptHealth === 'degraded' ? 'degraded' : 'unhealthy';
      lastVerifiedAt = null;
      blockedReason = receiptBlocked ?? `adapter_reported_${healthStatus}`;
      checks = receipt.installation?.health?.checks ?? {};
    } else {
      healthStatus = 'healthy';
      lastVerifiedAt = now.toISOString();
      blockedReason = null;
      checks = receipt.installation?.health?.checks ?? {};
    }
  }

  const signedReport = buildFleetReport({
    installationId: manifest.installationId,
    customer: manifest.customer,
    stage: manifest.stage,
    solution: manifest.solution,
    solutionVersion: manifest.solutionVersion,
    archiveDigest: manifest.archiveDigest,
    ...(ociImage ? { ociImage } : {}),
    foundryVersion,
    ontologyRelease,
    projectionFingerprint,
    ...(overlayDigest !== undefined ? { overlayDigest } : {}),
    ...(overlayConfigDigest !== undefined ? { overlayConfigDigest } : {}),
    ...(components !== undefined ? { components } : {}),
    ...(activeCandidateDigest ? { active_candidate_digest: activeCandidateDigest } : {}),
    ...(activeProposalId ? { active_proposal_id: activeProposalId } : {}),
    ...(activeEvalRunId ? { active_eval_run_id: activeEvalRunId } : {}),
    ...(evolveProvenance ? { evolve_provenance: evolveProvenance } : {}),
    healthStatus,
    checks,
    blockedReason,
    reportedAt: now.toISOString(),
    lastVerifiedAt,
    privateKeyPem: spokePrivateKeyPem,
    keyId: spokeKeyId,
  });

  if (receiptOutPath) {
    writeFileSync(resolve(receiptOutPath), JSON.stringify(signedReport, null, 2) + '\n');
  }
  return {
    applied: true,
    probeOk: probeResult ? probeResult.ok : healthStatus === 'healthy',
    probeResult,
    receipt,
    signedReport,
  };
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
      fleetDbPath: flags['fleet-db'] ?? process.env.APOLLO_HUB_DB ?? null,
      databaseUrl: flags['database-url'] ?? process.env.APOLLO_DATABASE_URL ?? null,
      pgSchema: flags['pg-schema'] ?? process.env.APOLLO_PG_SCHEMA ?? 'apollo',
      installationId: flags['installation-id'],
      archivePath: flags.archive,
      archiveDigest: flags.digest,
      outputDir: flags.output,
      publisherPrivateKeyPem: readFileSync(flags['sign-key'], 'utf8'),
      keyId: flags['key-id'] ?? 'publisher-default',
    });
    console.log(JSON.stringify(out, null, 2));
  } else if (command === 'apply') {
    const probesFile = flags['probes-file'] ?? flags['health-probes-file'] ?? null;
    const healthProbes = probesFile ? JSON.parse(readFileSync(probesFile, 'utf8')) : null;
    const out = await applyAirgapBundle({
      bundleDir: flags.bundle,
      installationId: flags['installation-id'],
      target: flags.target ?? flags['installation-id'],
      adapter: flags.adapter,
      publisherPublicKeys: readFileSync(flags['publisher-public-key'], 'utf8'),
      spokePrivateKeyPem: readFileSync(flags['spoke-sign-key'], 'utf8'),
      receiptOutPath: flags['receipt-out'] ?? null,
      healthUrl: flags['health-url'] ?? null,
      healthProbes,
    });
    console.log(JSON.stringify(out, null, 2));
  } else {
    throw new Error('Usage: airgap.mjs export|apply [flags]');
  }
}
