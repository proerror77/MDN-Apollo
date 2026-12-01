#!/usr/bin/env node
// MDN Apollo Spoke Pull Agent.
// Runs outbound-only from customer VPC/NAT installations:
// 1. Collects read-only installation receipt & health status, signs `mdn-fleet-report-v1` with Ed25519.
// 2. Posts signed heartbeat to Apollo Hub and receives desired rollout directive.
// 3. When permitted (`action === 'apply'`), pulls verified archive bytes, verifies SHA-256 + publisher Ed25519 signature,
//    executes local site adapter (`mdn-rollout` / `mdn-kubernetes`), and immediately reports post-rollout state.
import { createPrivateKey, sign as cryptoSign } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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
    healthStatus: config.healthStatus ?? 'healthy',
    blockedReason: null,
  };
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
  if (!directive || directive.action !== 'apply') {
    return { action: directive?.action ?? 'noop', reason: directive?.reason ?? 'none', report: initialReport, directive };
  }

  if (!adapter || !isAbsolute(adapter)) {
    throw new Error('Spoke apply requires an absolute path to rollout adapter');
  }

  const workDir = mkdtempSync(join(tmpdir(), 'mdn-apollo-spoke-'));
  try {
    const archivePath = join(workDir, `${directive.archiveDigest}.tar.gz`);
    const headers = signArtifactHeaders(installationId, directive.archiveDigest, privateKeyPem, now());
    const dlRes = await fetch(`${baseUrl}${directive.artifactPath}`, { headers });
    if (!dlRes.ok) {
      const errText = await dlRes.text();
      throw new Error(`Artifact pull failed (${dlRes.status}): ${errText}`);
    }
    const bytes = Buffer.from(await dlRes.arrayBuffer());
    writeFileSync(archivePath, bytes, { mode: 0o600 });

    const downloadedSha = await fileSha256(archivePath);
    if (downloadedSha !== directive.archiveDigest) {
      throw new Error(`Downloaded archive SHA-256 mismatch: expected ${directive.archiveDigest}, got ${downloadedSha}`);
    }

    if (publisherPublicKeys || requirePublisherSignature) {
      if (!directive.releaseSignature) {
        throw new Error('Refusing rollout: Hub directive missing publisher Ed25519 release signature');
      }
      const verified = await verifySignedArchive(archivePath, directive.releaseSignature, publisherPublicKeys);
      if (!verified.valid) {
        throw new Error(`Refusing rollout: publisher signature invalid (${verified.reason})`);
      }
    }

    let postReport;
    let appliedReceipt = null;
    try {
      const out = execFileSync(adapter, ['apply', target, directive.archiveDigest, archivePath], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      appliedReceipt = JSON.parse(out);
      if (appliedReceipt.target !== target || appliedReceipt.digest !== directive.archiveDigest) {
        throw new Error('Local adapter receipt does not match target/digest');
      }
      if (config.receiptFile) {
        mkdirSync(join(config.receiptFile, '..'), { recursive: true });
        writeFileSync(config.receiptFile, JSON.stringify({
          ...appliedReceipt.installation,
          solution: directive.solution,
          solutionVersion: directive.solutionVersion,
          digest: appliedReceipt.digest,
        }, null, 2) + '\n');
      }
      const postTime = new Date(Math.max(Date.parse(initialReport.reportedAt) + 1000, now().getTime()));
      postReport = buildFleetReport({
        installationId,
        customer,
        stage,
        solution: directive.solution,
        solutionVersion: directive.solutionVersion,
        archiveDigest: directive.archiveDigest,
        foundryVersion: appliedReceipt.installation?.foundry?.version ?? state.foundryVersion,
        ontologyRelease: appliedReceipt.installation?.release ?? null,
        projectionFingerprint: appliedReceipt.installation?.projection ?? null,
        healthStatus: 'healthy',
        blockedReason: null,
        reportedAt: postTime.toISOString(),
        lastVerifiedAt: postTime.toISOString(),
        privateKeyPem,
        keyId,
      });
    } catch (rolloutError) {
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
        healthStatus: 'unhealthy',
        blockedReason: `spoke_apply_failed: ${rolloutError.message}`.slice(0, 480),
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
    return { action: 'applied', receipt: appliedReceipt, postReport, hubResponse: postBody };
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
