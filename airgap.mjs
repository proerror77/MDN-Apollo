#!/usr/bin/env node
// Air-Gapped / Disconnected Bundle Sync (`mdn-apollo-airgap-v1`).
// Exports a signed, tamper-evident offline rollout bundle (single-step or multi-step dependency plan,
// plaintext or sealed `mdn-sealed-bundle-v1`) from Apollo Hub (PostgreSQL 17, enforcing
// Fleet gates) and applies it on a zero-network target host, enforcing `expectedPreviousDigest`,
// publisher keyrings & revocations, sealed-bundle unsealing, configured health probes, and producing
// a signed `mdn-fleet-report-v1` receipt for sneakernet import back into Hub.
import { createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { unsealBundle } from './bundle-crypto.mjs';
import {
  assertEvolveProvenanceDigestIntegrity,
  extractEvolveProvenance,
  inspectReleaseArchiveProvenance,
  validateEvolveProvenance,
} from './evolve-provenance.mjs';
import { rejectLegacyFleetSettings } from './fleet-store.mjs';
import { buildFleetReport, canonicalJson } from './fleet-report.mjs';
import { PgFleetRegistry } from './pg-fleet.mjs';
import {
  defaultMigrationMode,
  fileSha256,
  signReleaseAttestation,
  verifyReleaseAttestation,
} from './signing.mjs';
import { isSealedBundleFile, runConfiguredProbes } from './spoke.mjs';

export const AIRGAP_BUNDLE_FORMAT = 'mdn-apollo-airgap-v1';

const sha256Regex = /^[a-f0-9]{64}$/;

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function validSha256(value) {
  return typeof value === 'string' && sha256Regex.test(value) ? value : null;
}

function nonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : null;
}

function isHotSmallPackageKind(kind) {
  return kind === 'overlay' || kind === 'function' || kind === 'agent-pack';
}

function extractHotPackageDigest(source, kind = null) {
  if (!isPlainObject(source)) return null;
  if (kind === 'agent-pack') {
    return nonEmptyString(source.agentPackDigest) ?? nonEmptyString(source.overlayDigest) ?? null;
  }
  if (kind === 'function') {
    return nonEmptyString(source.functionDigest) ?? nonEmptyString(source.overlayDigest) ?? null;
  }
  return nonEmptyString(source.overlayDigest)
    ?? nonEmptyString(source.agentPackDigest)
    ?? nonEmptyString(source.functionDigest)
    ?? null;
}

function assertPathWithinDir(rootDir, relPath, label) {
  if (typeof relPath !== 'string' || !relPath.trim() || isAbsolute(relPath)) {
    throw new Error(`Invalid relative bundle path for ${label}: ${relPath}`);
  }
  const resolvedRoot = resolve(rootDir);
  const resolvedTarget = resolve(resolvedRoot, relPath);
  const rel = relative(resolvedRoot, resolvedTarget);
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`Path traversal detected in bundle ${label}: ${relPath}`);
  }
  return resolvedTarget;
}

function normalizePublisherKeyring(publisherPublicKeys, extraRevokedKeyIds = []) {
  const revoked = new Set(
    (Array.isArray(extraRevokedKeyIds) ? extraRevokedKeyIds : [])
      .map(id => (typeof id === 'string' ? id.trim() : ''))
      .filter(Boolean),
  );
  if (typeof publisherPublicKeys === 'string') {
    return { singlePem: publisherPublicKeys, keys: null, revoked };
  }
  if (!isPlainObject(publisherPublicKeys)) {
    throw new Error('Invalid publisherPublicKeys: expected PEM string or keyring object');
  }
  if (Array.isArray(publisherPublicKeys.revokedKeyIds)) {
    for (const id of publisherPublicKeys.revokedKeyIds) {
      if (typeof id === 'string' && id.trim()) revoked.add(id.trim());
    }
  }
  const keys = isPlainObject(publisherPublicKeys.keys)
    ? publisherPublicKeys.keys
    : publisherPublicKeys;
  return { singlePem: null, keys, revoked };
}

export function resolvePublisherKeyFromKeyring(publisherPublicKeys, keyId, extraRevokedKeyIds = []) {
  if (!publisherPublicKeys) {
    throw new Error('publisherPublicKeys is required');
  }
  const { singlePem, keys, revoked } = normalizePublisherKeyring(publisherPublicKeys, extraRevokedKeyIds);
  if (keyId && revoked.has(keyId)) {
    throw new Error(`Publisher keyId is revoked: ${keyId}`);
  }
  if (singlePem) {
    return { keyPem: singlePem, keyringForCrypto: singlePem };
  }
  if (!keyId || !Object.prototype.hasOwnProperty.call(keys, keyId) || typeof keys[keyId] !== 'string') {
    throw new Error(`Unknown publisher keyId: ${keyId}`);
  }
  const keyringForCrypto = {
    keys: { ...keys },
    ...(revoked.size > 0 ? { revokedKeyIds: [...revoked] } : {}),
  };
  return { keyPem: keys[keyId], keyringForCrypto };
}

function parsePublisherKeysInput(raw) {
  const trimmed = String(raw ?? '').trim();
  if (trimmed.startsWith('{')) {
    return JSON.parse(trimmed);
  }
  return raw;
}

function resolveCurrentInstalledDigest(currentArchiveDigest, receiptFile) {
  if (currentArchiveDigest !== undefined && currentArchiveDigest !== null && currentArchiveDigest !== '') {
    const valid = validSha256(String(currentArchiveDigest).trim());
    if (!valid) {
      throw new Error(`Invalid currentArchiveDigest: ${currentArchiveDigest}`);
    }
    return valid;
  }
  if (receiptFile && existsSync(receiptFile)) {
    const rec = JSON.parse(readFileSync(receiptFile, 'utf8'));
    if (isPlainObject(rec)) {
      return validSha256(
        rec.digest ??
        rec.archiveDigest ??
        rec.actual?.archiveDigest ??
        rec.installation?.digest ??
        null,
      );
    }
  }
  return null;
}

function findArchiveForStep(digest, { archivePaths = null, artifactsDir = null } = {}) {
  if (isPlainObject(archivePaths) && typeof archivePaths[digest] === 'string' && existsSync(archivePaths[digest])) {
    return archivePaths[digest];
  }
  if (artifactsDir) {
    for (const suffix of ['.mdn-sealed', '.tar.gz']) {
      const candidate = join(artifactsDir, `${digest}${suffix}`);
      if (existsSync(candidate)) return candidate;
    }
  }
  return null;
}

export async function exportAirgapBundle({
  fleetDbPath,
  databaseUrl = null,
  pgSchema = 'apollo',
  registry: injectedRegistry = null,
  installationId,
  archivePath = null,
  archiveDigest = null,
  plaintextSha256 = null,
  includePlan = false,
  steps: explicitSteps = null,
  archivePaths = null,
  artifactsDir = null,
  targetProduct = undefined,
  targetVersion = '*',
  targetDigest = null,
  outputDir,
  publisherPrivateKeyPem,
  keyId = 'publisher-default',
  now = new Date(),
}) {
  rejectLegacyFleetSettings({ fleetDbPath });
  if (!isAbsolute(outputDir)) throw new Error('outputDir must be an absolute path');
  if (!injectedRegistry && !databaseUrl) {
    throw new Error('exportAirgapBundle requires a PostgreSQL databaseUrl or a registry instance');
  }
  const registry = injectedRegistry ?? new PgFleetRegistry(databaseUrl, { schema: pgSchema });
  const ownsRegistry = !injectedRegistry;
  try {
    if (ownsRegistry) await registry.initialize();
    const entry = await registry.statusOne(installationId);
    const isPlanMode = Boolean(includePlan || (Array.isArray(explicitSteps) && explicitSteps.length > 0));

    if (isPlanMode) {
      let planSteps;
      let solvedPlanDigest = null;
      if (Array.isArray(explicitSteps) && explicitSteps.length > 0) {
        // Apply executes explicit steps by order, regardless of file order.
        planSteps = explicitSteps.map((s, idx) => ({ ...s, order: Number.isInteger(s.order) ? s.order : idx + 1 }))
          .sort((a, b) => a.order - b.order);
      } else {
        const solved = await registry.solvePlan(installationId, {
          targetProduct: targetProduct ?? entry.desired.solution,
          targetVersion,
          targetDigest: targetDigest ?? archiveDigest ?? entry.desired.archiveDigest ?? null,
        });
        if (!Array.isArray(solved?.steps) || solved.steps.length === 0) {
          throw new Error(
            `Cannot export multi-step airgap plan: ${solved?.upToDate ? 'installation already up to date' : 'no executable upgrade steps solved'}`,
          );
        }
        planSteps = solved.steps;
        solvedPlanDigest = solved.planDigest ?? null;
      }

      // Compare each product's final target with its copies before writing
      // the first file. Other release checks still run per step below.
      const releases = new Map();
      const targets = new Map();
      for (const step of planSteps) {
        const archiveDigest = validSha256(step.archiveDigest);
        if (!archiveDigest) throw new Error(`Airgap plan step ${step.order} missing valid archiveDigest`);
        const release = await registry.getRelease(archiveDigest);
        releases.set(archiveDigest, release);
        const solution = release?.solution ?? step.product ?? entry.desired.solution;
        targets.set(solution, release ?? { solution, archiveDigest, solutionVersion: step.toVersion });
      }
      const blocker = await registry.orderBlocker(entry, targets, { activeFreezes: await registry.listFreezes(), now });
      if (blocker) throw blocker;

      const stepsDir = join(outputDir, 'steps');
      mkdirSync(stepsDir, { recursive: true });
      const exportedSteps = [];

      for (const step of planSteps) {
        const { order: stepOrder, archiveDigest: stepDigest } = step;
        const resolvedStepArchive = step.archivePath
          ?? findArchiveForStep(stepDigest, { archivePaths, artifactsDir });
        if (!resolvedStepArchive || !existsSync(resolvedStepArchive)) {
          throw new Error(`Airgap plan step ${stepOrder} (${step.product ?? stepDigest}) archive not found`);
        }
        const actualSha = await fileSha256(resolvedStepArchive);
        if (actualSha !== stepDigest) {
          throw new Error(
            `Airgap plan step ${stepOrder} archive SHA-256 mismatch: expected ${stepDigest}, got ${actualSha}`,
          );
        }
        const release = releases.get(stepDigest);
        if (release?.recalled) {
          throw new Error(`Cannot export multi-step airgap plan: step ${stepOrder} (${stepDigest}) is recalled`);
        }
        const stepKind = step.kind ?? release?.kind ?? 'solution';
        const stepProduct = release?.solution ?? step.product ?? entry.desired.solution;
        const stepVersion = step.toVersion ?? release?.solutionVersion ?? entry.desired.solutionVersion;
        let stepGateMigrationMode = null;
        if (stepProduct === entry.desired.solution || isHotSmallPackageKind(stepKind)) {
          const gate = await registry.checkGate(installationId, {
            archiveDigest: stepDigest,
            kind: stepKind,
            product: stepProduct,
            solution: entry.desired.solution,
            ...(solvedPlanDigest ? { planDigest: solvedPlanDigest } : {}),
            now,
          }, undefined, { checkedPlan: targets });
          stepGateMigrationMode = gate.migrationMode ?? null;
        }
        const releaseSignature = release?.signature ?? signReleaseAttestation({
          solution: stepProduct,
          solutionVersion: stepVersion,
          kind: stepKind,
          archiveDigest: stepDigest,
          ...(release?.ociImage ? { ociImage: release.ociImage } : {}),
          ...(release?.evolve_provenance ? { evolve_provenance: release.evolve_provenance } : {}),
          channel: release?.channel ?? entry.channel,
          foundryVersion: release?.foundryVersion ?? null,
          dependencies: release?.dependencies ?? {},
          compatibility: release?.compatibility ?? null,
          migration: release?.migration ?? null,
          signedAt: now.toISOString(),
        }, publisherPrivateKeyPem, keyId);

        const isSealed = Boolean(
          step.sealed ||
          resolvedStepArchive.endsWith('.mdn-sealed') ||
          isSealedBundleFile(resolvedStepArchive),
        );
        const ext = isSealed ? '.mdn-sealed' : '.tar.gz';
        const archiveRel = `steps/${String(stepOrder).padStart(2, '0')}-${stepDigest}${ext}`;
        const sigRel = `steps/${String(stepOrder).padStart(2, '0')}-${stepDigest}.release-signature.json`;
        copyFileSync(resolvedStepArchive, join(outputDir, archiveRel));
        writeFileSync(join(outputDir, sigRel), JSON.stringify(releaseSignature, null, 2) + '\n');

        const stepPlaintextSha = validSha256(step.plaintextSha256 ?? release?.plaintextSha256 ?? null);
        exportedSteps.push({
          order: stepOrder,
          product: stepProduct,
          kind: stepKind,
          toVersion: stepVersion,
          archiveDigest: stepDigest,
          archiveFile: archiveRel,
          releaseSignatureFile: sigRel,
          ...(isSealed ? { sealed: true } : {}),
          ...(stepPlaintextSha ? { plaintextSha256: stepPlaintextSha } : {}),
          ...(release?.ociImage ? { ociImage: release.ociImage } : {}),
          ...(release?.evolve_provenance ? { evolve_provenance: release.evolve_provenance } : {}),
          migrationMode: step.migrationMode ?? stepGateMigrationMode ?? release?.migration?.mode ?? defaultMigrationMode(stepKind),
        });
      }

      const finalStep = exportedSteps[exportedSteps.length - 1];
      const mainStep = [...exportedSteps].reverse().find(s => s.product === entry.desired.solution || s.kind === 'solution')
        ?? finalStep;
      const manifestPayload = {
        format: AIRGAP_BUNDLE_FORMAT,
        mode: 'plan',
        exportedAt: now.toISOString(),
        installationId,
        customer: entry.customer,
        stage: entry.stage,
        channel: entry.channel,
        solution: entry.desired.solution,
        solutionVersion: mainStep.toVersion,
        productName: mainStep.product,
        productKind: mainStep.kind,
        archiveDigest: mainStep.archiveDigest,
        migrationMode: mainStep.migrationMode,
        expectedPreviousDigest: entry.actual?.archiveDigest ?? null,
        steps: exportedSteps,
      };
      const sig = cryptoSign(
        null,
        Buffer.from(canonicalJson(manifestPayload), 'utf8'),
        createPrivateKey(publisherPrivateKeyPem),
      ).toString('base64');
      const signedManifest = {
        ...manifestPayload,
        signature: { algorithm: 'ed25519', keyId, value: sig },
      };
      writeFileSync(join(outputDir, 'bundle-manifest.json'), JSON.stringify(signedManifest, null, 2) + '\n');
      return signedManifest;
    }

    // Single-step export (backward-compatible default)
    if (!archivePath || !archiveDigest) {
      throw new Error('exportAirgapBundle requires archivePath and archiveDigest (or includePlan / steps)');
    }
    const actualSha = await fileSha256(archivePath);
    if (actualSha !== archiveDigest) {
      throw new Error(`Archive SHA-256 mismatch: expected ${archiveDigest}, got ${actualSha}`);
    }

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

    const isSealed = Boolean(archivePath.endsWith('.mdn-sealed') || isSealedBundleFile(archivePath));
    const archiveFilename = isSealed ? 'archive.mdn-sealed' : 'archive.tar.gz';
    mkdirSync(outputDir, { recursive: true });
    copyFileSync(archivePath, join(outputDir, archiveFilename));
    writeFileSync(join(outputDir, 'release-signature.json'), JSON.stringify(releaseSignature, null, 2) + '\n');

    const resolvedPlaintextSha = validSha256(plaintextSha256 ?? release?.plaintextSha256 ?? null);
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
      ...(isSealed ? { sealed: true, archiveFile: archiveFilename } : {}),
      ...(resolvedPlaintextSha ? { plaintextSha256: resolvedPlaintextSha } : {}),
      ...(release?.ociImage ? { ociImage: release.ociImage } : {}),
      ...(release?.evolve_provenance ? { evolve_provenance: release.evolve_provenance } : {}),
      migrationMode: gate.migrationMode ?? release?.migration?.mode ?? defaultMigrationMode(productKind),
      expectedPreviousDigest: entry.actual?.archiveDigest ?? null,
    };
    const sig = cryptoSign(
      null,
      Buffer.from(canonicalJson(manifestPayload), 'utf8'),
      createPrivateKey(publisherPrivateKeyPem),
    ).toString('base64');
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

export async function exportAirgapPlanBundle(options) {
  return exportAirgapBundle({ ...options, includePlan: true });
}

export async function applyAirgapBundle({
  bundleDir,
  installationId,
  target = installationId,
  adapter,
  publisherPublicKeys,
  revokedKeyIds = [],
  spokePrivateKeyPem,
  spokeKeyId = 'spoke-default',
  receiptOutPath = null,
  receiptFile = null,
  currentArchiveDigest = undefined,
  decryptionPrivateKeyPem = null,
  decryptionKek = null,
  decryptionRecipientId = null,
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
  const { keyPem: manifestKeyPem, keyringForCrypto } = resolvePublisherKeyFromKeyring(
    publisherPublicKeys,
    signature.keyId,
    revokedKeyIds,
  );
  const manifestValid = cryptoVerify(
    null,
    Buffer.from(canonicalJson(payload), 'utf8'),
    createPublicKey(manifestKeyPem),
    Buffer.from(signature.value, 'base64'),
  );
  if (!manifestValid) throw new Error('Airgap bundle manifest signature verification failed');

  // Enforce expectedPreviousDigest (fail closed if bundle requires a specific prior state).
  if (manifest.expectedPreviousDigest !== null && manifest.expectedPreviousDigest !== undefined) {
    const expectedPrev = validSha256(manifest.expectedPreviousDigest);
    if (!expectedPrev) {
      throw new Error(`Airgap bundle has invalid expectedPreviousDigest: ${manifest.expectedPreviousDigest}`);
    }
    const actualPrev = resolveCurrentInstalledDigest(currentArchiveDigest, receiptFile);
    if (!actualPrev || actualPrev !== expectedPrev) {
      throw new Error(
        `Airgap bundle expectedPreviousDigest mismatch: expected ${expectedPrev}, got ${actualPrev ?? 'none'}`,
      );
    }
  }

  const isMultiStep = Array.isArray(manifest.steps) && manifest.steps.length > 0;
  const rawSteps = isMultiStep
    ? [...manifest.steps].sort((a, b) => (a.order ?? 0) - (b.order ?? 0))
    : [{
      order: 1,
      product: manifest.productName ?? manifest.solution,
      kind: manifest.productKind ?? null,
      toVersion: manifest.solutionVersion,
      archiveDigest: manifest.archiveDigest,
      archiveFile: manifest.archiveFile
        ?? (existsSync(join(bundleDir, 'archive.mdn-sealed')) ? 'archive.mdn-sealed' : 'archive.tar.gz'),
      releaseSignatureFile: 'release-signature.json',
      sealed: Boolean(manifest.sealed),
      plaintextSha256: validSha256(manifest.plaintextSha256),
      ociImage: manifest.ociImage ?? null,
      evolve_provenance: manifest.evolve_provenance ?? null,
      migrationMode: manifest.migrationMode ?? null,
    }];

  const workDir = mkdtempSync(join(tmpdir(), 'mdn-apollo-airgap-'));
  try {
    // Stage, verify Ed25519 signatures, revocations, SHA-256, sealed-bundle decryption, and
    // evolve_provenance digest integrity for ALL steps BEFORE running any adapter command.
    const stagedSteps = [];
    for (const step of rawSteps) {
      const sigPath = assertPathWithinDir(bundleDir, step.releaseSignatureFile, 'releaseSignatureFile');
      const archivePath = assertPathWithinDir(bundleDir, step.archiveFile, 'archiveFile');
      const releaseSig = JSON.parse(readFileSync(sigPath, 'utf8'));
      const { keyPem: stepKeyPem } = resolvePublisherKeyFromKeyring(
        publisherPublicKeys,
        releaseSig?.signature?.keyId,
        revokedKeyIds,
      );
      const sigCheck = verifyReleaseAttestation(releaseSig, stepKeyPem);
      if (!sigCheck.valid) {
        throw new Error(`Airgap archive signature verification failed: ${sigCheck.reason}`);
      }
      const actualSha = await fileSha256(archivePath);
      if (actualSha !== releaseSig.archiveDigest) {
        throw new Error(
          `Airgap archive SHA-256 mismatch: expected ${releaseSig.archiveDigest}, got ${actualSha}`,
        );
      }
      if (actualSha !== step.archiveDigest) {
        throw new Error('Airgap archive digest does not match signed bundle manifest');
      }

      const productKind = step.kind ?? releaseSig.kind ?? 'solution';
      const productName = step.product ?? releaseSig.solution ?? manifest.solution;
      const productVersion = step.toVersion ?? releaseSig.solutionVersion ?? manifest.solutionVersion;
      const migrationMode = step.migrationMode ?? releaseSig.migration?.mode ?? defaultMigrationMode(productKind);
      const ociImage = releaseSig.ociImage ?? step.ociImage ?? null;
      const evolveProvenance = extractEvolveProvenance(releaseSig) ?? extractEvolveProvenance(step) ?? null;

      let adapterArchivePath = archivePath;
      let adapterDigest = step.archiveDigest;
      let plaintextSha256 = null;

      const isSealed = Boolean(
        step.sealed ||
        archivePath.endsWith('.mdn-sealed') ||
        isSealedBundleFile(archivePath),
      );
      if (isSealed) {
        if (!decryptionPrivateKeyPem && (decryptionKek === null || decryptionKek === undefined || decryptionKek === '')) {
          throw new Error(
            `Refusing sealed airgap bundle: artifact ${step.archiveDigest} is sealed (mdn-sealed-bundle-v1) but no Spoke decryption key or KEK is configured`,
          );
        }
        const sealedBytes = readFileSync(archivePath);
        const unsealed = unsealBundle(sealedBytes, {
          publisherPublicKeys: keyringForCrypto,
          ...(decryptionPrivateKeyPem ? { recipientPrivateKeyPem: decryptionPrivateKeyPem } : {}),
          ...(decryptionKek !== null && decryptionKek !== undefined && decryptionKek !== '' ? { kek: decryptionKek } : {}),
          ...(decryptionRecipientId ? { recipientId: decryptionRecipientId } : {}),
          expectedCustomer: manifest.customer,
          expectedProduct: productName,
        });
        const unsealedSha = unsealed.envelope.plaintextSha256;
        const expectedPlain = validSha256(step.plaintextSha256);
        if (expectedPlain && unsealedSha !== expectedPlain) {
          unsealed.plaintext.fill(0);
          throw new Error(
            `Sealed airgap bundle plaintextSha256 mismatch: expected ${expectedPlain}, got ${unsealedSha}`,
          );
        }
        const unsealedPath = join(workDir, `${step.order ?? stagedSteps.length + 1}-${unsealedSha}.unsealed.tar.gz`);
        try {
          writeFileSync(unsealedPath, unsealed.plaintext, { mode: 0o600 });
          chmodSync(unsealedPath, 0o600);
        } finally {
          unsealed.plaintext.fill(0);
        }
        adapterArchivePath = unsealedPath;
        adapterDigest = unsealedSha;
        plaintextSha256 = unsealedSha;
      }

      if (evolveProvenance) {
        const archiveManifestAttestation = await inspectReleaseArchiveProvenance(
          adapterArchivePath,
          plaintextSha256 ?? actualSha,
        );
        assertEvolveProvenanceDigestIntegrity({
          evolveProvenance,
          archiveDigest: actualSha,
          plaintextSha256,
          ociImage,
          archiveManifestAttestation,
        });
      }

      stagedSteps.push({
        order: step.order ?? (stagedSteps.length + 1),
        productName,
        productKind,
        productVersion,
        archiveDigest: actualSha,
        adapterDigest,
        adapterArchivePath,
        plaintextSha256,
        sealed: isSealed,
        migrationMode,
        ociImage,
        evolveProvenance,
        releaseSig,
      });
    }

    // Execute every staged step sequentially.
    const appliedReceipts = [];
    const mergedComponents = {};
    let finalReceipt = null;
    let liveMain = null;
    let liveOverlayDigest = undefined;
    let liveOverlayConfigDigest = undefined;
    let liveCandidateDigest = null;
    let liveProposalId = null;
    let liveEvalRunId = null;
    let liveEvolveProvenance = null;
    let foundryVersion = null;
    let ontologyRelease = null;
    let projectionFingerprint = null;
    let reportedOciImage = null;

    for (const step of stagedSteps) {
      const childEnv = {
        ...process.env,
        MDN_MIGRATION_MODE: step.migrationMode,
        MDN_PRODUCT_NAME: step.productName,
        MDN_PRODUCT_VERSION: step.productVersion,
        MDN_PRODUCT_KIND: step.productKind,
        ...(step.ociImage ? { MDN_OCI_IMAGE: step.ociImage } : {}),
      };
      if (step.evolveProvenance) {
        childEnv.MDN_EVOLVE_CANDIDATE_DIGEST = step.evolveProvenance.candidate_digest;
        childEnv.MDN_EVOLVE_PROPOSAL_ID = step.evolveProvenance.proposal_id;
        childEnv.MDN_EVOLVE_EVAL_RUN_ID = step.evolveProvenance.eval_run_id;
        childEnv.MDN_EVOLVE_DELIVERY_MODE = step.evolveProvenance.delivery_mode;
        childEnv.MDN_EVOLVE_PROVENANCE_JSON = canonicalJson(step.evolveProvenance);
      } else {
        delete childEnv.MDN_EVOLVE_CANDIDATE_DIGEST;
        delete childEnv.MDN_EVOLVE_PROPOSAL_ID;
        delete childEnv.MDN_EVOLVE_EVAL_RUN_ID;
        delete childEnv.MDN_EVOLVE_DELIVERY_MODE;
        delete childEnv.MDN_EVOLVE_PROVENANCE_JSON;
      }

      const out = execFileSync(adapter, ['apply', target, step.adapterDigest, step.adapterArchivePath], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        env: childEnv,
      });
      const receipt = JSON.parse(out);
      if (
        receipt.target !== target ||
        (receipt.digest !== step.adapterDigest && receipt.digest !== step.archiveDigest)
      ) {
        throw new Error(`Offline adapter receipt mismatch on step ${step.productName}@${step.productVersion}`);
      }

      // NEVER fabricate active_candidate_digest / proposal / eval run from signed evolveProvenance;
      // record ONLY what the live adapter receipt genuinely read back, and fail closed on mismatch.
      const stepLiveCandidateDigest = receipt.installation?.active_candidate_digest
        ?? receipt.installation?.evolve_provenance?.candidate_digest
        ?? null;
      if (
        step.evolveProvenance &&
        stepLiveCandidateDigest &&
        stepLiveCandidateDigest !== step.evolveProvenance.candidate_digest
      ) {
        throw new Error(
          `Offline adapter live active_candidate_digest (${stepLiveCandidateDigest}) diverges from signed evolve_provenance.candidate_digest (${step.evolveProvenance.candidate_digest})`,
        );
      }
      const stepLiveProposalId = receipt.installation?.active_proposal_id
        ?? receipt.installation?.evolve_provenance?.proposal_id
        ?? null;
      const stepLiveEvalRunId = receipt.installation?.active_eval_run_id
        ?? receipt.installation?.evolve_provenance?.eval_run_id
        ?? null;
      const stepLiveEvolveProv = receipt.installation?.evolve_provenance
        ? validateEvolveProvenance(receipt.installation.evolve_provenance)
        : (step.evolveProvenance && stepLiveCandidateDigest === step.evolveProvenance.candidate_digest
          ? step.evolveProvenance
          : null);

      mergedComponents[step.productName] = {
        version: step.productVersion,
        archiveDigest: step.archiveDigest,
        kind: step.productKind,
        ...(step.ociImage ? { ociImage: step.ociImage } : {}),
        ...(stepLiveCandidateDigest ? { active_candidate_digest: stepLiveCandidateDigest } : {}),
        ...(stepLiveProposalId ? { active_proposal_id: stepLiveProposalId } : {}),
        ...(stepLiveEvalRunId ? { active_eval_run_id: stepLiveEvalRunId } : {}),
        ...(stepLiveEvolveProv ? { evolve_provenance: stepLiveEvolveProv } : {}),
      };
      if (isPlainObject(receipt.installation?.components)) {
        for (const [k, v] of Object.entries(receipt.installation.components)) {
          if (isPlainObject(v)) {
            mergedComponents[k] = { ...(isPlainObject(mergedComponents[k]) ? mergedComponents[k] : {}), ...v };
          }
        }
      }

      if (isHotSmallPackageKind(step.productKind)) {
        liveOverlayDigest = extractHotPackageDigest(receipt.installation, step.productKind) ?? step.archiveDigest;
        if (nonEmptyString(receipt.installation?.overlayConfigDigest)) {
          liveOverlayConfigDigest = nonEmptyString(receipt.installation.overlayConfigDigest);
        }
      } else {
        const extractedOv = extractHotPackageDigest(receipt.installation);
        if (extractedOv) liveOverlayDigest = extractedOv;
        if (nonEmptyString(receipt.installation?.overlayConfigDigest)) {
          liveOverlayConfigDigest = nonEmptyString(receipt.installation.overlayConfigDigest);
        }
      }

      if (step.productName === manifest.solution || step.productKind === 'solution' || !isMultiStep) {
        liveMain = step;
        reportedOciImage = step.ociImage ?? receipt.installation?.ociImage ?? null;
        liveCandidateDigest = stepLiveCandidateDigest;
        liveProposalId = stepLiveProposalId;
        liveEvalRunId = stepLiveEvalRunId;
        liveEvolveProvenance = stepLiveEvolveProv;
      } else if (stepLiveCandidateDigest) {
        liveCandidateDigest = stepLiveCandidateDigest;
        liveProposalId = stepLiveProposalId;
        liveEvalRunId = stepLiveEvalRunId;
        liveEvolveProvenance = stepLiveEvolveProv;
      }

      foundryVersion = mergedComponents['mdn-foundry']?.version
        ?? receipt.installation?.foundry?.version
        ?? receipt.installation?.foundryVersion
        ?? step.releaseSig.foundryVersion
        ?? foundryVersion;
      ontologyRelease = receipt.installation?.release ?? receipt.installation?.ontologyRelease ?? ontologyRelease;
      projectionFingerprint = receipt.installation?.projection ?? receipt.installation?.definitionDigest ?? projectionFingerprint;

      appliedReceipts.push({
        order: step.order,
        product: step.productName,
        version: step.productVersion,
        kind: step.productKind,
        archiveDigest: step.archiveDigest,
        receipt,
      });
      finalReceipt = receipt;
    }

    const components = (isMultiStep || isPlainObject(finalReceipt?.installation?.components))
      ? mergedComponents
      : undefined;
    const reportedArchiveDigest = liveMain?.archiveDigest ?? manifest.archiveDigest;
    const reportedSolutionVersion = liveMain?.productVersion ?? manifest.solutionVersion;

    const probeResult = await runConfiguredProbes(
      { healthProbes, probes, healthUrl },
      {
        archiveDigest: reportedArchiveDigest,
        ontologyRelease,
        active_candidate_digest: liveCandidateDigest,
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
      const receiptHealth = finalReceipt?.installation?.health?.status ?? null;
      const receiptBlocked = finalReceipt?.installation?.blockedReason ?? null;
      if (receiptHealth === 'unhealthy' || receiptHealth === 'degraded' || receiptBlocked) {
        healthStatus = receiptHealth === 'degraded' ? 'degraded' : 'unhealthy';
        lastVerifiedAt = null;
        blockedReason = receiptBlocked ?? `adapter_reported_${healthStatus}`;
        checks = finalReceipt?.installation?.health?.checks ?? {};
      } else {
        healthStatus = 'healthy';
        lastVerifiedAt = now.toISOString();
        blockedReason = null;
        checks = finalReceipt?.installation?.health?.checks ?? {};
      }
    }

    const signedReport = buildFleetReport({
      installationId: manifest.installationId,
      customer: manifest.customer,
      stage: manifest.stage,
      solution: manifest.solution,
      solutionVersion: reportedSolutionVersion,
      archiveDigest: reportedArchiveDigest,
      ...(reportedOciImage ? { ociImage: reportedOciImage } : {}),
      foundryVersion,
      ontologyRelease,
      projectionFingerprint,
      ...(liveOverlayDigest !== undefined ? { overlayDigest: liveOverlayDigest } : {}),
      ...(liveOverlayConfigDigest !== undefined ? { overlayConfigDigest: liveOverlayConfigDigest } : {}),
      ...(components !== undefined ? { components } : {}),
      ...(liveCandidateDigest ? { active_candidate_digest: liveCandidateDigest } : {}),
      ...(liveProposalId ? { active_proposal_id: liveProposalId } : {}),
      ...(liveEvalRunId ? { active_eval_run_id: liveEvalRunId } : {}),
      ...(liveEvolveProvenance ? { evolve_provenance: liveEvolveProvenance } : {}),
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
      receipt: finalReceipt,
      appliedReceipts,
      signedReport,
    };
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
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
  rejectLegacyFleetSettings({ '--fleet-db': flags['fleet-db'] });
  if (command === 'export' || command === 'export-plan') {
    const includePlan = command === 'export-plan' || Boolean(flags.plan);
    const archivePaths = flags['archive-map'] ? JSON.parse(readFileSync(flags['archive-map'], 'utf8')) : null;
    const out = await exportAirgapBundle({
      databaseUrl: flags['database-url'] ?? process.env.APOLLO_DATABASE_URL ?? null,
      pgSchema: flags['pg-schema'] ?? process.env.APOLLO_PG_SCHEMA ?? 'apollo',
      installationId: flags['installation-id'],
      archivePath: flags.archive ?? null,
      archiveDigest: flags.digest ?? null,
      includePlan,
      artifactsDir: flags['artifacts-dir'] ?? null,
      archivePaths,
      targetProduct: flags['target-product'] ?? undefined,
      targetVersion: flags['target-version'] ?? '*',
      targetDigest: flags['target-digest'] ?? flags.digest ?? null,
      outputDir: flags.output,
      publisherPrivateKeyPem: readFileSync(flags['sign-key'], 'utf8'),
      keyId: flags['key-id'] ?? 'publisher-default',
    });
    console.log(JSON.stringify(out, null, 2));
  } else if (command === 'apply') {
    const probesFile = flags['probes-file'] ?? flags['health-probes-file'] ?? null;
    const healthProbes = probesFile ? JSON.parse(readFileSync(probesFile, 'utf8')) : null;
    const pubKeyPath = flags['publisher-keyring'] ?? flags['publisher-public-key'];
    const publisherPublicKeys = parsePublisherKeysInput(readFileSync(pubKeyPath, 'utf8'));
    const revokedKeyIds = typeof flags['revoked-key-ids'] === 'string'
      ? flags['revoked-key-ids'].split(',').map(s => s.trim()).filter(Boolean)
      : [];
    const decKeyFile = flags['decryption-key-file'] ?? process.env.APOLLO_DECRYPTION_KEY_FILE ?? null;
    const decryptionPrivateKeyPem = decKeyFile
      ? readFileSync(decKeyFile, 'utf8')
      : (process.env.APOLLO_DECRYPTION_PRIVATE_KEY ?? null);
    const decryptionKek = flags['decryption-kek'] ?? process.env.APOLLO_DECRYPTION_KEK ?? null;
    const decryptionRecipientId = flags['decryption-recipient-id'] ?? process.env.APOLLO_DECRYPTION_RECIPIENT_ID ?? null;
    const out = await applyAirgapBundle({
      bundleDir: flags.bundle,
      installationId: flags['installation-id'],
      target: flags.target ?? flags['installation-id'],
      adapter: flags.adapter,
      publisherPublicKeys,
      revokedKeyIds,
      spokePrivateKeyPem: readFileSync(flags['spoke-sign-key'], 'utf8'),
      spokeKeyId: flags['spoke-key-id'] ?? 'spoke-default',
      receiptOutPath: flags['receipt-out'] ?? null,
      receiptFile: flags['receipt-file'] ?? null,
      currentArchiveDigest: flags['current-digest'] ?? undefined,
      decryptionPrivateKeyPem,
      decryptionKek,
      decryptionRecipientId,
      healthUrl: flags['health-url'] ?? null,
      healthProbes,
    });
    console.log(JSON.stringify(out, null, 2));
  } else {
    throw new Error('Usage: airgap.mjs export|export-plan|apply [flags]');
  }
}
