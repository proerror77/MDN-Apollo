#!/usr/bin/env node
// MDN Apollo Spoke Pull Agent (v0.3.0).
// Runs outbound-only from customer VPC/NAT installations:
// 1. Collects read-only installation receipt, component versions & health status, signs `mdn-fleet-report-v1`.
// 2. Posts signed heartbeat to Apollo Hub and receives single (`apply`) or multi-step (`apply_plan`) directive.
// 3. Pulls verified archive bytes per step, verifies SHA-256 + Ed25519 publisher signature, passes MDN_MIGRATION_MODE
//    to the local adapter, and supports automatic local rollback to the last verified archive on failure.
import { createPrivateKey, sign as cryptoSign } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { buildFleetReport } from './fleet-report.mjs';
import { fileSha256, verifySignedArchive } from './signing.mjs';

function signArtifactHeaders(installationId, digest, privateKeyPem, now = new Date()) {
  const timestamp = now.toISOString();
  const payload = Buffer.from(`${installationId}\n${timestamp}\n${digest}`, 'utf8');
  const signature = cryptoSign(null, payload, createPrivateKey(privateKeyPem)).toString('base64');
  return {
    'x-apollo-installation': installationId,
    'x-apollo-timestamp': timestamp,
    'x-apollo-signature': signature,
  };
}

function readLocalState(config) {
  if (typeof config.readState === 'function') return config.readState();
  const receipt = config.receiptFile && existsSync(config.receiptFile)
    ? JSON.parse(readFileSync(config.receiptFile, 'utf8'))
    : {};
  const release = config.releaseFile && existsSync(config.releaseFile)
    ? JSON.parse(readFileSync(config.releaseFile, 'utf8'))
    : {};
  return {
    solution: config.solution ?? release.solutionId ?? receipt.solution,
    solutionVersion: receipt.solutionVersion ?? release.solutionVersion ?? '0.0.0',
    archiveDigest: receipt.digest ?? receipt.archiveDigest ?? null,
    foundryVersion: release.foundry?.version ?? receipt.foundry?.version ?? null,
    ontologyRelease: receipt.release ?? receipt.installation?.release ?? null,
    projectionFingerprint: receipt.projection ?? receipt.installation?.projection ?? null,
    overlayDigest: receipt.overlayDigest ?? null,
    overlayConfigDigest: receipt.overlayConfigDigest ?? null,
    components: receipt.components ?? null,
    healthStatus: config.healthStatus ?? 'healthy',
    blockedReason: null,
  };
}

async function pullAndVerifyArtifact({
  baseUrl,
  installationId,
  archiveDigest,
  artifactPath,
  releaseSignature,
  privateKeyPem,
  publisherPublicKeys,
  requirePublisherSignature,
  workDir,
  archiveCacheDir,
  now,
}) {
  const destPath = join(workDir, `${archiveDigest}.tar.gz`);
  const headers = signArtifactHeaders(installationId, archiveDigest, privateKeyPem, now());
  const dlRes = await fetch(`${baseUrl}${artifactPath}`, { headers });
  if (!dlRes.ok) {
    const errText = await dlRes.text();
    throw new Error(`Artifact pull failed (${dlRes.status}): ${errText}`);
  }
  const bytes = Buffer.from(await dlRes.arrayBuffer());
  writeFileSync(destPath, bytes, { mode: 0o600 });

  const downloadedSha = await fileSha256(destPath);
  if (downloadedSha !== archiveDigest) {
    throw new Error(`Downloaded archive SHA-256 mismatch: expected ${archiveDigest}, got ${downloadedSha}`);
  }

  if (publisherPublicKeys || requirePublisherSignature) {
    if (!releaseSignature) {
      throw new Error('Refusing rollout: Hub directive missing publisher Ed25519 release signature');
    }
    const verified = await verifySignedArchive(destPath, releaseSignature, publisherPublicKeys);
    if (!verified.valid) {
      throw new Error(`Refusing rollout: publisher signature invalid (${verified.reason})`);
    }
  }

  if (archiveCacheDir) {
    mkdirSync(archiveCacheDir, { recursive: true });
    const cached = join(archiveCacheDir, `${archiveDigest}.tar.gz`);
    if (!existsSync(cached)) copyFileSync(destPath, cached);
  }
  return destPath;
}

/**
 * Prunes older cached archives while preserving pinned digests (e.g. current + previous verified version).
 */
export function pruneArchiveCache(archiveCacheDir, keepDigests = [], maxCachedArchives = 5) {
  if (!archiveCacheDir || !existsSync(archiveCacheDir)) return [];
  const cap = Math.max(2, Number(maxCachedArchives) || 5);
  const keep = new Set(keepDigests.filter(Boolean).map(d => `${d}.tar.gz`));
  const files = readdirSync(archiveCacheDir)
    .filter(name => /^[a-f0-9]{64}\.tar\.gz$/.test(name))
    .map(name => ({ name, path: join(archiveCacheDir, name), mtimeMs: statSync(join(archiveCacheDir, name)).mtimeMs }))
    .sort((a, b) => b.mtimeMs - a.mtimeMs);
  const removed = [];
  const pinnedCount = files.filter(f => keep.has(f.name)).length;
  let unpinnedBudget = Math.max(0, cap - pinnedCount);
  for (const file of files) {
    if (keep.has(file.name)) continue;
    if (unpinnedBudget > 0) {
      unpinnedBudget -= 1;
      continue;
    }
    rmSync(file.path, { force: true });
    removed.push(file.name);
  }
  return removed;
}

export async function reconcileOnce(config) {
  const {
    hubUrl,
    installationId,
    customer,
    stage = 'production',
    target = installationId,
    adapter,
    privateKeyPem,
    publisherPublicKeys = null,
    requirePublisherSignature = false,
    rollbackOnFailure = false,
    archiveCacheDir = null,
    maxCachedArchives = 5,
    keyId = 'spoke-default',
    now = () => new Date(),
  } = config;

  if (!hubUrl || !installationId || !customer || !privateKeyPem) {
    throw new Error('Spoke config requires hubUrl, installationId, customer, and privateKeyPem');
  }

  const baseUrl = hubUrl.replace(/\/$/, '');
  const state = readLocalState(config);
  const initialReport = buildFleetReport({
    installationId,
    customer,
    stage,
    solution: state.solution,
    solutionVersion: state.solutionVersion,
    archiveDigest: state.archiveDigest,
    foundryVersion: state.foundryVersion,
    ontologyRelease: state.ontologyRelease,
    projectionFingerprint: state.projectionFingerprint,
    overlayDigest: state.overlayDigest ?? undefined,
    overlayConfigDigest: state.overlayConfigDigest ?? undefined,
    components: state.components ?? undefined,
    healthStatus: state.healthStatus ?? 'healthy',
    blockedReason: state.blockedReason ?? null,
    reportedAt: now().toISOString(),
    lastVerifiedAt: now().toISOString(),
    privateKeyPem,
    keyId,
  });

  const hbRes = await fetch(`${baseUrl}/spoke/v1/heartbeat`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(initialReport),
  });
  const hbBody = await hbRes.json();
  if (!hbRes.ok) {
    throw new Error(`Hub heartbeat failed (${hbRes.status}): ${hbBody.error ?? 'unknown'}`);
  }

  const directive = hbBody.directive;
  if (!directive || (directive.action !== 'apply' && directive.action !== 'apply_plan')) {
    return { action: directive?.action ?? 'noop', reason: directive?.reason ?? 'none', report: initialReport, directive };
  }

  if (!adapter || !isAbsolute(adapter)) {
    throw new Error('Spoke apply requires an absolute path to rollout adapter');
  }

  const isHotSmallPackage = directive.action === 'apply' && (directive.kind === 'overlay' || directive.kind === 'function');
  const steps = directive.action === 'apply_plan'
    ? directive.steps
    : [{
      order: 1,
      product: directive.product ?? directive.solution,
      kind: directive.kind ?? 'solution',
      toVersion: directive.productVersion ?? directive.solutionVersion,
      archiveDigest: directive.archiveDigest,
      artifactPath: directive.artifactPath,
      migrationMode: directive.migrationMode ?? (isHotSmallPackage ? 'online' : 'maintenance'),
      releaseSignature: directive.releaseSignature ?? null,
    }];

  const workDir = mkdtempSync(join(tmpdir(), 'mdn-apollo-spoke-'));
  try {
    // Stage and verify ALL step archives BEFORE mutating anything on the host.
    const stagedSteps = [];
    for (const step of steps) {
      const archivePath = await pullAndVerifyArtifact({
        baseUrl,
        installationId,
        archiveDigest: step.archiveDigest,
        artifactPath: step.artifactPath,
        releaseSignature: step.releaseSignature,
        privateKeyPem,
        publisherPublicKeys,
        requirePublisherSignature,
        workDir,
        archiveCacheDir,
        now,
      });
      stagedSteps.push({ ...step, archivePath });
    }

    const updatedComponents = { ...(state.components ?? {}) };
    const appliedReceipts = [];
    let finalReceipt = null;
    let postReport;

    try {
      for (const step of stagedSteps) {
        const out = execFileSync(adapter, ['apply', target, step.archiveDigest, step.archivePath], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
          env: {
            ...process.env,
            MDN_MIGRATION_MODE: step.migrationMode ?? 'maintenance',
            MDN_PRODUCT_NAME: step.product,
            MDN_PRODUCT_KIND: step.kind ?? 'solution',
          },
        });
        const receipt = JSON.parse(out);
        if (receipt.target !== target || receipt.digest !== step.archiveDigest) {
          throw new Error(`Local adapter receipt mismatch on step ${step.product}@${step.toVersion}`);
        }
        updatedComponents[step.product] = {
          version: step.toVersion,
          archiveDigest: step.archiveDigest,
          kind: step.kind ?? 'solution',
        };
        appliedReceipts.push({ product: step.product, version: step.toVersion, receipt });
        finalReceipt = receipt;
      }

      const reportedArchiveDigest = isHotSmallPackage
        ? (state.archiveDigest ?? finalReceipt?.installation?.digest ?? directive.archiveDigest)
        : directive.archiveDigest;
      const reportedSolutionVersion = isHotSmallPackage
        ? (state.solutionVersion ?? directive.solutionVersion)
        : directive.solutionVersion;
      const reportedOverlayDigest = finalReceipt?.installation?.overlayDigest
        ?? (directive.kind === 'overlay' ? directive.archiveDigest : state.overlayDigest ?? null);
      const reportedOverlayConfigDigest = finalReceipt?.installation?.overlayConfigDigest
        ?? state.overlayConfigDigest ?? null;
      const mergedComponents = {
        ...updatedComponents,
        ...(finalReceipt?.installation?.components ?? {}),
      };

      if (config.receiptFile && finalReceipt) {
        mkdirSync(join(config.receiptFile, '..'), { recursive: true });
        writeFileSync(config.receiptFile, JSON.stringify({
          ...finalReceipt.installation,
          solution: directive.solution,
          solutionVersion: reportedSolutionVersion,
          digest: reportedArchiveDigest,
          ...(reportedOverlayDigest ? { overlayDigest: reportedOverlayDigest } : {}),
          ...(reportedOverlayConfigDigest ? { overlayConfigDigest: reportedOverlayConfigDigest } : {}),
          components: mergedComponents,
        }, null, 2) + '\n');
      }

      const postTime = new Date(Math.max(Date.parse(initialReport.reportedAt) + 1000, now().getTime()));
      postReport = buildFleetReport({
        installationId,
        customer,
        stage,
        solution: directive.solution,
        solutionVersion: reportedSolutionVersion,
        archiveDigest: reportedArchiveDigest,
        foundryVersion: mergedComponents['mdn-foundry']?.version ?? finalReceipt?.installation?.foundry?.version ?? state.foundryVersion,
        ontologyRelease: finalReceipt?.installation?.release ?? state.ontologyRelease ?? null,
        projectionFingerprint: finalReceipt?.installation?.projection ?? state.projectionFingerprint ?? null,
        overlayDigest: reportedOverlayDigest ?? undefined,
        overlayConfigDigest: reportedOverlayConfigDigest ?? undefined,
        components: mergedComponents,
        healthStatus: 'healthy',
        blockedReason: null,
        reportedAt: postTime.toISOString(),
        lastVerifiedAt: postTime.toISOString(),
        privateKeyPem,
        keyId,
      });
    } catch (rolloutError) {
      let rolledBack = false;
      if (rollbackOnFailure && state.archiveDigest && archiveCacheDir) {
        const priorArchive = join(archiveCacheDir, `${state.archiveDigest}.tar.gz`);
        if (existsSync(priorArchive)) {
          try {
            const rbOut = execFileSync(adapter, ['apply', target, state.archiveDigest, priorArchive], {
              encoding: 'utf8',
              stdio: ['ignore', 'pipe', 'pipe'],
              env: { ...process.env, MDN_MIGRATION_MODE: 'maintenance', MDN_ROLLBACK: 'true' },
            });
            const rbReceipt = JSON.parse(rbOut);
            if (rbReceipt.target === target && rbReceipt.digest === state.archiveDigest) {
              rolledBack = true;
            }
          } catch {
            rolledBack = false;
          }
        }
      }

      const failTime = new Date(Math.max(Date.parse(initialReport.reportedAt) + 1000, now().getTime()));
      postReport = buildFleetReport({
        installationId,
        customer,
        stage,
        solution: state.solution,
        solutionVersion: state.solutionVersion,
        archiveDigest: state.archiveDigest,
        foundryVersion: state.foundryVersion,
        ontologyRelease: state.ontologyRelease,
        projectionFingerprint: state.projectionFingerprint,
        components: state.components ?? undefined,
        healthStatus: rolledBack ? 'degraded' : 'unhealthy',
        blockedReason: `${rolledBack ? 'auto_rolled_back' : 'spoke_apply_failed'}: ${rolloutError.message}`.slice(0, 480),
        reportedAt: failTime.toISOString(),
        lastVerifiedAt: failTime.toISOString(),
        privateKeyPem,
        keyId,
      });
      await fetch(`${baseUrl}/spoke/v1/heartbeat`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(postReport),
      }).catch(() => {});
      if (rolledBack) {
        return { action: 'rolled_back', error: rolloutError.message, postReport };
      }
      throw rolloutError;
    }

    const postRes = await fetch(`${baseUrl}/spoke/v1/heartbeat`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(postReport),
    });
    const postBody = await postRes.json();
    if (!postRes.ok) {
      throw new Error(`Post-rollout heartbeat failed (${postRes.status}): ${postBody.error ?? 'unknown'}`);
    }
    const prunedCacheFiles = archiveCacheDir
      ? pruneArchiveCache(archiveCacheDir, [directive.archiveDigest, state.archiveDigest], maxCachedArchives)
      : [];
    return {
      action: directive.action === 'apply_plan' ? 'applied_plan' : 'applied',
      directive,
      receipt: finalReceipt,
      appliedReceipts,
      prunedCacheFiles,
      postReport,
      hubResponse: postBody,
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
  const flags = parseFlags(process.argv.slice(2));
  if (!flags.config) throw new Error('Usage: spoke.mjs --config=/abs/spoke.json [--daemon] [--interval-ms=30000]');
  const cfg = JSON.parse(readFileSync(flags.config, 'utf8'));
  const runtimeCfg = {
    ...cfg,
    privateKeyPem: readFileSync(cfg.privateKeyFile, 'utf8'),
    publisherPublicKeys: cfg.publisherPublicKeyFile ? readFileSync(cfg.publisherPublicKeyFile, 'utf8') : null,
  };
  if (flags.daemon) {
    const intervalMs = Math.max(1000, Number(flags['interval-ms'] ?? cfg.intervalMs ?? 30000));
    const loop = async () => {
      try {
        console.log(JSON.stringify(await reconcileOnce(runtimeCfg)));
      } catch (err) {
        console.error(JSON.stringify({ error: err.message }));
      }
    };
    await loop();
    setInterval(loop, intervalMs);
  } else {
    console.log(JSON.stringify(await reconcileOnce(runtimeCfg), null, 2));
  }
}
