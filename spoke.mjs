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

export function readLocalState(config) {
  if (typeof config.readState === 'function') {
    const custom = config.readState();
    return {
      ...custom,
      lastVerifiedAt: custom.lastVerifiedAt !== undefined
        ? custom.lastVerifiedAt
        : (custom.healthStatus === 'healthy' ? undefined : null),
    };
  }
  const receipt = config.receiptFile && existsSync(config.receiptFile)
    ? JSON.parse(readFileSync(config.receiptFile, 'utf8'))
    : {};
  const release = config.releaseFile && existsSync(config.releaseFile)
    ? JSON.parse(readFileSync(config.releaseFile, 'utf8'))
    : {};
  const priorVerifiedAt = receipt.health?.lastVerifiedAt ?? receipt.lastVerifiedAt ?? null;
  const receiptHealth = receipt.health?.status ?? receipt.healthStatus ?? null;
  const receiptBlocked = receipt.blockedReason ?? null;

  let healthStatus = 'unknown';
  let lastVerifiedAt = priorVerifiedAt;
  let blockedReason = null;

  if (config.healthStatus !== undefined) {
    healthStatus = config.healthStatus;
    lastVerifiedAt = config.lastVerifiedAt !== undefined
      ? config.lastVerifiedAt
      : (healthStatus === 'healthy' ? undefined : priorVerifiedAt);
    blockedReason = config.blockedReason ?? receiptBlocked ?? null;
  } else if (receiptHealth === 'unhealthy' || receiptBlocked) {
    healthStatus = receiptHealth === 'degraded' ? 'degraded' : 'unhealthy';
    blockedReason = receiptBlocked;
  } else if (receiptHealth === 'degraded') {
    healthStatus = 'degraded';
    blockedReason = receiptBlocked;
  }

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
    healthStatus,
    lastVerifiedAt,
    checks: receipt.health?.checks ?? {},
    blockedReason,
  };
}

export async function runConfiguredProbes(config, state, now = () => new Date()) {
  const probeCfg = config.healthProbes
    ?? config.probes
    ?? (config.healthUrl ? { http: [{ name: 'default', url: config.healthUrl }] } : null);
  if (!probeCfg || typeof probeCfg !== 'object') return null;

  const httpProbes = Array.isArray(probeCfg.http) ? probeCfg.http : [];
  const commandProbes = Array.isArray(probeCfg.commands) ? probeCfg.commands : [];
  if (httpProbes.length === 0 && commandProbes.length === 0) return null;

  const checks = {};
  const failures = [];

  for (let i = 0; i < httpProbes.length; i++) {
    const p = httpProbes[i];
    const name = p.name ?? `http_${i}`;
    try {
      const res = await fetch(p.url, {
        method: 'GET',
        signal: AbortSignal.timeout(Math.max(100, Number(p.timeoutMs) || 5000)),
        headers: { accept: 'application/json' },
      });
      const text = await res.text();
      let parsed = null;
      try {
        parsed = text ? JSON.parse(text) : null;
      } catch {
        parsed = null;
      }
      if (!res.ok) {
        checks[name] = { ok: false, kind: 'http', statusCode: res.status, error: `HTTP ${res.status}` };
        failures.push(`${name}:HTTP_${res.status}`);
        continue;
      }
      if (parsed && typeof parsed === 'object' && (parsed.ok === false || parsed.status === 'error' || parsed.status === 'unhealthy')) {
        const reason = parsed.error ?? parsed.status ?? 'unhealthy_payload';
        checks[name] = { ok: false, kind: 'http', statusCode: res.status, error: String(reason) };
        failures.push(`${name}:${reason}`);
        continue;
      }
      if (p.expectOntologyRelease && state.ontologyRelease) {
        const observed = parsed?.ontologyRelease ?? parsed?.release ?? parsed?.ontology?.release ?? parsed?.ontology?.version ?? null;
        if (observed !== state.ontologyRelease) {
          checks[name] = {
            ok: false,
            kind: 'http',
            statusCode: res.status,
            error: `ontology_release_mismatch: expected ${state.ontologyRelease}, got ${observed ?? 'null'}`,
          };
          failures.push(`${name}:ontology_release_mismatch`);
          continue;
        }
      }
      checks[name] = { ok: true, kind: 'http', statusCode: res.status };
    } catch (err) {
      checks[name] = { ok: false, kind: 'http', error: err.message };
      failures.push(`${name}:${err.message}`);
    }
  }

  for (let i = 0; i < commandProbes.length; i++) {
    const c = commandProbes[i];
    const name = c.name ?? `command_${i}`;
    try {
      execFileSync(c.command, Array.isArray(c.args) ? c.args : [], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: Math.max(100, Number(c.timeoutMs) || 5000),
      });
      checks[name] = { ok: true, kind: 'command' };
    } catch (err) {
      checks[name] = { ok: false, kind: 'command', error: err.message };
      failures.push(`${name}:${err.message}`);
    }
  }

  const probeAt = now().toISOString();
  if (failures.length === 0) {
    checks._binding = {
      verifiedAt: probeAt,
      verifiedDigest: state.archiveDigest ?? null,
      verifiedRelease: state.ontologyRelease ?? null,
    };
    return {
      ok: true,
      healthStatus: 'healthy',
      lastVerifiedAt: probeAt,
      checks,
      blockedReason: null,
    };
  }

  return {
    ok: false,
    healthStatus: 'unhealthy',
    lastVerifiedAt: state.lastVerifiedAt ?? null,
    checks,
    blockedReason: `health_probe_failed: ${failures.join('; ')}`.slice(0, 480),
  };
}

function assertStepMatchesReleaseSignature(step, releaseSignature) {
  if (!releaseSignature) return;
  if (step.archiveDigest !== releaseSignature.archiveDigest) {
    throw new Error(
      `Refusing rollout: directive archiveDigest (${step.archiveDigest}) diverges from publisher signature (${releaseSignature.archiveDigest})`,
    );
  }
  if (step.product !== releaseSignature.solution) {
    throw new Error(
      `Refusing rollout: directive product (${step.product}) diverges from publisher signature solution (${releaseSignature.solution})`,
    );
  }
  if (String(step.toVersion ?? '').trim() !== String(releaseSignature.solutionVersion ?? '').trim()) {
    throw new Error(
      `Refusing rollout: directive version (${step.toVersion}) diverges from publisher signature solutionVersion (${releaseSignature.solutionVersion})`,
    );
  }
  const stepKind = step.kind ?? 'solution';
  const sigKind = releaseSignature.kind ?? 'solution';
  if (stepKind !== sigKind) {
    throw new Error(
      `Refusing rollout: directive kind (${stepKind}) diverges from publisher signature kind (${sigKind})`,
    );
  }
  const isHotAddon = sigKind === 'overlay' || sigKind === 'function';
  const expectedMigrationMode = releaseSignature.migration?.mode ?? (isHotAddon ? 'online' : 'maintenance');
  const actualMigrationMode = step.migrationMode ?? (isHotAddon ? 'online' : 'maintenance');
  if (actualMigrationMode !== expectedMigrationMode) {
    throw new Error(
      `Refusing rollout: directive migrationMode (${actualMigrationMode}) diverges from publisher signature migration mode (${expectedMigrationMode})`,
    );
  }
}

async function pullAndVerifyArtifact({
  baseUrl,
  installationId,
  step,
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
  if ((publisherPublicKeys || requirePublisherSignature) && !releaseSignature) {
    throw new Error('Refusing rollout: Hub directive missing publisher Ed25519 release signature');
  }
  if (releaseSignature && step) {
    assertStepMatchesReleaseSignature(step, releaseSignature);
  }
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
    const verified = await verifySignedArchive(destPath, releaseSignature, publisherPublicKeys);
    if (!verified.valid) {
      throw new Error(`Refusing rollout: publisher signature invalid (${verified.reason})`);
    }
    if (step) {
      assertStepMatchesReleaseSignature(step, releaseSignature);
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
  const probeResult = await runConfiguredProbes(config, state, now);
  const heartbeatAt = now().toISOString();

  let effectiveHealthStatus;
  let effectiveLastVerifiedAt;
  let effectiveChecks;
  let effectiveBlockedReason;

  if (probeResult) {
    effectiveHealthStatus = probeResult.healthStatus;
    effectiveLastVerifiedAt = probeResult.lastVerifiedAt;
    effectiveChecks = probeResult.checks;
    effectiveBlockedReason = probeResult.ok ? null : probeResult.blockedReason;
    if (config.receiptFile && existsSync(config.receiptFile)) {
      const prevReceipt = JSON.parse(readFileSync(config.receiptFile, 'utf8'));
      writeFileSync(config.receiptFile, JSON.stringify({
        ...prevReceipt,
        lastVerifiedAt: effectiveLastVerifiedAt,
        health: {
          status: effectiveHealthStatus,
          lastVerifiedAt: effectiveLastVerifiedAt,
          checks: effectiveChecks,
        },
        blockedReason: effectiveBlockedReason,
      }, null, 2) + '\n');
    }
  } else {
    effectiveHealthStatus = state.healthStatus ?? 'unknown';
    effectiveLastVerifiedAt = state.lastVerifiedAt !== undefined
      ? state.lastVerifiedAt
      : (effectiveHealthStatus === 'healthy' ? heartbeatAt : null);
    effectiveChecks = state.checks ?? {};
    effectiveBlockedReason = state.blockedReason ?? null;
  }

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
    healthStatus: effectiveHealthStatus,
    checks: effectiveChecks,
    blockedReason: effectiveBlockedReason,
    reportedAt: heartbeatAt,
    lastVerifiedAt: effectiveLastVerifiedAt,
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
        step,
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

      const postTime = new Date(Math.max(Date.parse(initialReport.reportedAt) + 1000, now().getTime()));
      const postOntologyRelease = finalReceipt?.installation?.release ?? state.ontologyRelease ?? null;
      const postProbe = await runConfiguredProbes(
        config,
        {
          ...state,
          archiveDigest: reportedArchiveDigest,
          ontologyRelease: postOntologyRelease,
          lastVerifiedAt: effectiveLastVerifiedAt ?? null,
        },
        () => postTime,
      );
      if (postProbe && !postProbe.ok) {
        throw new Error(postProbe.blockedReason ?? 'post_apply_health_probe_failed');
      }
      const verifiedAtIso = postProbe?.lastVerifiedAt ?? postTime.toISOString();
      const verifiedChecks = postProbe?.checks ?? { adapterApplyVerified: true };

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
          lastVerifiedAt: verifiedAtIso,
          health: {
            status: 'healthy',
            lastVerifiedAt: verifiedAtIso,
            checks: verifiedChecks,
          },
          blockedReason: null,
        }, null, 2) + '\n');
      }

      postReport = buildFleetReport({
        installationId,
        customer,
        stage,
        solution: directive.solution,
        solutionVersion: reportedSolutionVersion,
        archiveDigest: reportedArchiveDigest,
        foundryVersion: mergedComponents['mdn-foundry']?.version ?? finalReceipt?.installation?.foundry?.version ?? state.foundryVersion,
        ontologyRelease: postOntologyRelease,
        projectionFingerprint: finalReceipt?.installation?.projection ?? state.projectionFingerprint ?? null,
        overlayDigest: reportedOverlayDigest ?? undefined,
        overlayConfigDigest: reportedOverlayConfigDigest ?? undefined,
        components: mergedComponents,
        healthStatus: 'healthy',
        checks: verifiedChecks,
        blockedReason: null,
        reportedAt: postTime.toISOString(),
        lastVerifiedAt: verifiedAtIso,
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
      const failStatus = rolledBack ? 'degraded' : 'unhealthy';
      const failBlockedReason = `${rolledBack ? 'auto_rolled_back' : 'spoke_apply_failed'}: ${rolloutError.message}`.slice(0, 480);
      const failVerifiedAt = rolledBack ? failTime.toISOString() : (effectiveLastVerifiedAt ?? null);

      if (config.receiptFile && existsSync(config.receiptFile)) {
        try {
          const prevReceipt = JSON.parse(readFileSync(config.receiptFile, 'utf8'));
          writeFileSync(config.receiptFile, JSON.stringify({
            ...prevReceipt,
            lastVerifiedAt: failVerifiedAt,
            health: {
              status: failStatus,
              lastVerifiedAt: failVerifiedAt,
            },
            blockedReason: failBlockedReason,
          }, null, 2) + '\n');
        } catch {
          // Ignore receipt persistence errors during failure reporting
        }
      }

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
        healthStatus: failStatus,
        blockedReason: failBlockedReason,
        reportedAt: failTime.toISOString(),
        lastVerifiedAt: failVerifiedAt,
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

export function loadSpokeRuntimeConfig(flags = {}, env = process.env) {
  const configPath = flags.config ?? env.APOLLO_SPOKE_CONFIG ?? null;
  const cfg = configPath ? JSON.parse(readFileSync(configPath, 'utf8')) : {};
  const hubUrl = cfg.hubUrl ?? env.APOLLO_HUB_URL ?? null;
  const installationId = cfg.installationId ?? env.APOLLO_INSTALLATION_ID ?? null;
  const customer = cfg.customer ?? env.APOLLO_CUSTOMER ?? null;
  const stage = cfg.stage ?? env.APOLLO_STAGE ?? 'production';
  const target = cfg.target ?? env.APOLLO_TARGET ?? installationId;
  const solution = cfg.solution ?? env.APOLLO_SOLUTION ?? undefined;
  const adapter = cfg.adapter ?? env.APOLLO_ADAPTER ?? undefined;
  const receiptFile = cfg.receiptFile ?? env.APOLLO_RECEIPT_FILE ?? undefined;
  const releaseFile = cfg.releaseFile ?? env.APOLLO_RELEASE_FILE ?? undefined;
  const archiveCacheDir = cfg.archiveCacheDir ?? env.APOLLO_ARCHIVE_CACHE ?? null;
  const maxCachedArchives = cfg.maxCachedArchives ?? (env.APOLLO_MAX_CACHED_ARCHIVES ? Number(env.APOLLO_MAX_CACHED_ARCHIVES) : 5);
  const privateKeyFile = cfg.privateKeyFile ?? env.APOLLO_SPOKE_PRIVATE_KEY ?? null;
  const privateKeyPem = cfg.privateKeyPem ?? (privateKeyFile ? readFileSync(privateKeyFile, 'utf8') : null);
  const publisherPublicKeyFile = cfg.publisherPublicKeyFile ?? env.APOLLO_PUBLISHER_PUBLIC_KEY ?? null;
  const publisherPublicKeys = cfg.publisherPublicKeys ?? (publisherPublicKeyFile ? readFileSync(publisherPublicKeyFile, 'utf8') : null);
  const requirePublisherSignature = cfg.requirePublisherSignature !== undefined
    ? Boolean(cfg.requirePublisherSignature)
    : (env.APOLLO_REQUIRE_PUBLISHER_SIGNATURE !== undefined
      ? env.APOLLO_REQUIRE_PUBLISHER_SIGNATURE === 'true'
      : Boolean(publisherPublicKeys));
  const rollbackOnFailure = cfg.rollbackOnFailure !== undefined
    ? Boolean(cfg.rollbackOnFailure)
    : env.APOLLO_ROLLBACK_ON_FAILURE === 'true';
  const healthUrl = cfg.healthUrl ?? env.APOLLO_HEALTH_URL ?? null;
  const healthProbes = cfg.healthProbes ?? cfg.probes ?? (env.APOLLO_HEALTH_PROBES ? JSON.parse(env.APOLLO_HEALTH_PROBES) : undefined);
  const intervalMs = Math.max(100, Number(flags['interval-ms'] ?? cfg.intervalMs ?? env.APOLLO_POLL_INTERVAL_MS ?? 30000));
  const daemon = Boolean(flags.daemon || cfg.daemon || env.APOLLO_DAEMON === 'true');

  if (!hubUrl || !installationId || !customer || !privateKeyPem) {
    throw new Error(
      'Usage: spoke.mjs --config=/etc/mdn-apollo/spoke.json [--daemon] [--interval-ms=30000] (or set APOLLO_HUB_URL, APOLLO_INSTALLATION_ID, APOLLO_CUSTOMER, APOLLO_SPOKE_PRIVATE_KEY)',
    );
  }

  return {
    ...cfg,
    hubUrl,
    installationId,
    customer,
    stage,
    target,
    ...(solution !== undefined ? { solution } : {}),
    ...(adapter !== undefined ? { adapter } : {}),
    ...(receiptFile !== undefined ? { receiptFile } : {}),
    ...(releaseFile !== undefined ? { releaseFile } : {}),
    archiveCacheDir,
    maxCachedArchives,
    privateKeyPem,
    publisherPublicKeys,
    requirePublisherSignature,
    rollbackOnFailure,
    ...(healthUrl ? { healthUrl } : {}),
    ...(healthProbes !== undefined ? { healthProbes } : {}),
    intervalMs,
    daemon,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.umask(0o077);
  const flags = parseFlags(process.argv.slice(2));
  const runtimeCfg = loadSpokeRuntimeConfig(flags, process.env);
  if (runtimeCfg.daemon) {
    const loop = async () => {
      try {
        console.log(JSON.stringify(await reconcileOnce(runtimeCfg)));
      } catch (err) {
        console.error(JSON.stringify({ error: err.message }));
      }
    };
    await loop();
    const timer = setInterval(loop, runtimeCfg.intervalMs);
    const shutdown = () => {
      clearInterval(timer);
      process.exit(0);
    };
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);
  } else {
    console.log(JSON.stringify(await reconcileOnce(runtimeCfg), null, 2));
  }
}
