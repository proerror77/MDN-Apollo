#!/usr/bin/env node
// First-class native MDN-Foundry Engine adapter (`kind: engine`) for MDN Apollo.
// Supports standard `mdn-foundry-engine-<version>.tgz` + `manifest.json` archives as well as
// pre-built engine directories, multi-instance topologies (e.g. MDNCompany :4780, PersonalLife :4781,
// mdn-mcp :4782, gateway/worker/indexer), portable macOS `launchd` and Linux `systemd` service
// backends, guarded online/maintenance storage migrations, live `/health` digest readback,
// and automatic in-adapter rollback on startup or probe failure.
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  chmodSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';
import { assertNoSymlinksRecursive } from '../agents-descriptor.mjs';
import {
  extractTarGzSafe,
  loadFoundryTargetConfig,
  parseFoundryEngineDescriptor,
  pollFoundryHealth,
  sortInstancesByRole,
  unwrapPackageRoot,
  validateSha256,
} from '../foundry-descriptor.mjs';
import {
  atomicPlaceDir,
  atomicSwapSymlink,
  backupEnvFile,
  bootoutLaunchdService,
  cleanupEnvBackup,
  inspectLaunchdService,
  kickstartLaunchdService,
  restoreEnvFile,
  updateEnvFileAtomic,
  verifyFileSha256,
  waitForLaunchdService,
} from '../launchd/launchd-helper.mjs';

function writeJsonAtomic(filePath, data) {
  mkdirSync(dirname(filePath), { recursive: true });
  const tmpPath = join(dirname(filePath), `.tmp.${process.pid}.${Date.now()}.${randomBytes(4).toString('hex')}`);
  writeFileSync(tmpPath, JSON.stringify(data, null, 2) + '\n', { mode: 0o644 });
  try {
    chmodSync(tmpPath, 0o644);
    renameSync(tmpPath, filePath);
  } catch (err) {
    try { rmSync(tmpPath, { force: true }); } catch {}
    throw err;
  }
}

function readJsonSafe(filePath) {
  if (!filePath || !existsSync(filePath)) return null;
  try {
    return JSON.parse(readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function runSystemctl(bin, args, { env = process.env, allowFailure = false } = {}) {
  try {
    const stdout = execFileSync(bin, args, {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      env,
    });
    return { ok: true, stdout, stderr: '' };
  } catch (err) {
    if (allowFailure) {
      return {
        ok: false,
        stdout: err.stdout ? String(err.stdout) : '',
        stderr: err.stderr ? String(err.stderr) : err.message,
      };
    }
    const detail = (err.stderr ? String(err.stderr) : '').trim() || err.message;
    throw new Error(`systemctl ${args.join(' ')} failed: ${detail}`);
  }
}

function stopService(inst, config, env) {
  if (!inst.service || config.serviceManager === 'none') return;
  if (config.serviceManager === 'launchd') {
    bootoutLaunchdService({
      domain: inst.launchdDomain ?? config.launchdDomain,
      label: inst.service,
      plistPath: inst.plistPath,
      launchctlBin: config.launchctlBin,
      env,
    });
    return;
  }
  if (config.serviceManager === 'systemd') {
    runSystemctl(config.systemctlBin, ['stop', inst.service], { env });
  }
}

function restartService(inst, config, env) {
  if (!inst.service || config.serviceManager === 'none') return { previousPid: null };
  if (config.serviceManager === 'launchd') {
    const res = kickstartLaunchdService({
      domain: inst.launchdDomain ?? config.launchdDomain,
      label: inst.service,
      plistPath: inst.plistPath,
      kill: true,
      launchctlBin: config.launchctlBin,
      env,
    });
    return { previousPid: res.previousPid ?? null };
  }
  if (config.serviceManager === 'systemd') {
    runSystemctl(config.systemctlBin, ['restart', inst.service], { env });
    return { previousPid: null };
  }
  return { previousPid: null };
}

async function verifyServiceRuntime(inst, config, env, { previousPid = null } = {}) {
  if (!inst.service || config.serviceManager === 'none') {
    return { active: true, state: 'unmanaged', pid: null };
  }
  if (config.serviceManager === 'launchd') {
    const info = await waitForLaunchdService({
      domain: inst.launchdDomain ?? config.launchdDomain,
      label: inst.service,
      launchctlBin: config.launchctlBin,
      env,
      timeoutMs: config.serviceTimeoutMs,
      pollIntervalMs: config.healthPollIntervalMs,
      previousPid,
    });
    return {
      active: true,
      state: info.state,
      pid: info.pid,
      lastExitCode: info.lastExitCode,
      workingDirectory: info.workingDirectory,
    };
  }
  if (config.serviceManager === 'systemd') {
    const active = runSystemctl(config.systemctlBin, ['is-active', '--quiet', inst.service], {
      env,
      allowFailure: true,
    });
    if (!active.ok) {
      throw new Error(`systemd unit ${inst.service} is not active`);
    }
    const pidRes = runSystemctl(config.systemctlBin, ['show', '--property=MainPID', '--value', inst.service], {
      env,
      allowFailure: true,
    });
    const pid = Number(pidRes.stdout.trim()) || null;
    if (!pid) {
      throw new Error(`systemd unit ${inst.service} has invalid MainPID`);
    }
    return { active: true, state: 'active', pid };
  }
  return { active: true, state: 'unknown', pid: null };
}

function discardBackups(backups) {
  for (const backup of backups) {
    try { cleanupEnvBackup(backup); }
    catch { console.warn('Foundry engine env backup cleanup failed:', backup.backupPath); }
  }
}

function verifyRestoredEnv(backup) {
  const { envPath, existed, backupPath, mode } = backup;
  if (existed
    ? (statSync(envPath).mode & 0o777) !== mode || !readFileSync(envPath).equals(readFileSync(backupPath))
    : existsSync(envPath)) {
    throw new Error(`Foundry engine env file was not restored: ${envPath}`);
  }
}

function collectUniqueEnvFiles(config) {
  const seen = new Set();
  const files = [];
  const add = (p) => {
    if (!p) return;
    const key = existsSync(p) ? realpathSync(p) : resolve(p);
    if (!seen.has(key)) {
      seen.add(key);
      files.push(p);
    }
  };
  add(config.envFile);
  for (const inst of config.instances) {
    add(inst.envFile);
  }
  return files;
}

function stageEngineRelease({ archivePath, digest, baseDir }) {
  const releasesDir = join(baseDir, 'releases');
  mkdirSync(releasesDir, { recursive: true });
  const dest = join(releasesDir, digest);
  if (existsSync(dest)) {
    const desc = parseFoundryEngineDescriptor(dest);
    return { dest, descriptor: desc, newlyInstalled: false };
  }

  if (!archivePath) {
    throw new Error(`Missing archive path or pre-built engine directory for digest ${digest}`);
  }
  if (!existsSync(archivePath)) {
    throw new Error(`Foundry engine archive/directory not found: ${archivePath}`);
  }

  const stageDir = join(baseDir, `.foundry-stage.${process.pid}.${Date.now()}.${randomBytes(4).toString('hex')}`);
  mkdirSync(stageDir, { recursive: true });
  try {
    const st = lstatSync(archivePath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing symlink as Foundry engine source: ${archivePath}`);
    }
    if (st.isDirectory()) {
      assertNoSymlinksRecursive(archivePath, 'pre-built foundry engine directory');
      cpSync(archivePath, join(stageDir, 'content'), { recursive: true });
    } else if (st.isFile()) {
      extractTarGzSafe(archivePath, join(stageDir, 'content'));
    } else {
      throw new Error(`Unsupported Foundry engine source type: ${archivePath}`);
    }

    const extractedRoot = unwrapPackageRoot(join(stageDir, 'content'));
    const desc = parseFoundryEngineDescriptor(extractedRoot);
    atomicPlaceDir(extractedRoot, dest);
    const finalDesc = parseFoundryEngineDescriptor(dest);
    return { dest, descriptor: finalDesc, newlyInstalled: true };
  } finally {
    rmSync(stageDir, { recursive: true, force: true });
  }
}

function runMigrationCommand(command, {
  engineDir,
  target,
  digest,
  migrationMode,
  config,
  env,
}) {
  if (!Array.isArray(command) || command.length === 0) return;
  const [cmd, ...args] = command;
  execFileSync(cmd, args, {
    cwd: engineDir,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...env,
      [config.engineDirVar]: engineDir,
      MDN_FOUNDRY_ENGINE_DIR: engineDir,
      MDN_TARGET: target,
      MDN_ARCHIVE_DIGEST: digest,
      MDN_MIGRATION_MODE: migrationMode,
      MDN_STATE_DIR: config.stateDir,
    },
  });
}

function buildEngineReceipt({
  target,
  digest,
  dest,
  descriptor,
  config,
  migrationMode,
  instanceResults,
  previousState,
  unhealthyReason = null,
}) {
  const gatewayResult = Object.values(instanceResults).find(r => r.role === 'gateway' && r.health)
    ?? Object.values(instanceResults).find(r => r.health)
    ?? null;
  const liveHealth = gatewayResult?.health ?? null;
  const engineCoreDigest = liveHealth?.engineCoreDigest
    ?? descriptor?.engineCoreDigest
    ?? descriptor?.implementationDigest
    ?? liveHealth?.implementationDigest
    ?? descriptor?.treeDigest
    ?? null;
  const implementationDigest = liveHealth?.implementationDigest
    ?? engineCoreDigest
    ?? null;
  const definitionDigest = liveHealth?.definitionDigest ?? null;
  const ontologyRelease = liveHealth?.ontologyRelease ?? null;
  const engineVersion = descriptor?.version ?? liveHealth?.foundryVersion ?? previousState?.foundryVersion ?? '0.0.0';

  const prevComponents = previousState?.components && typeof previousState.components === 'object'
    ? { ...previousState.components }
    : {};
  prevComponents['mdn-foundry'] = {
    kind: 'engine',
    version: engineVersion,
    archiveDigest: digest,
    ...(engineCoreDigest ? { engineCoreDigest } : {}),
    ...(implementationDigest ? { implementationDigest } : {}),
    engineDir: dest,
  };

  const installation = {
    ...(previousState && typeof previousState === 'object' ? previousState : {}),
    instance: target,
    storage: 'foundry',
    solution: previousState?.solution ?? 'mdn-foundry',
    solutionVersion: previousState?.solution === 'mdn-foundry' || !previousState?.solution
      ? engineVersion
      : previousState.solutionVersion,
    digest: previousState?.solution && previousState.solution !== 'mdn-foundry'
      ? (previousState.digest ?? digest)
      : digest,
    release: ontologyRelease ?? previousState?.release ?? `foundry-${engineVersion}`,
    projection: definitionDigest ?? previousState?.projection ?? null,
    bindings: implementationDigest ?? previousState?.bindings ?? null,
    runtime: config.serviceManager,
    foundryVersion: engineVersion,
    foundry: {
      version: engineVersion,
      ...(engineCoreDigest ? { engineCoreDigest } : {}),
      ...(implementationDigest ? { implementationDigest } : {}),
      engineDir: dest,
    },
    ...(engineCoreDigest ? { engineCoreDigest } : {}),
    ...(implementationDigest ? { implementationDigest } : {}),
    ...(definitionDigest ? { definitionDigest } : {}),
    ...(ontologyRelease ? { ontologyRelease } : {}),
    ...(liveHealth?.overlayDigest ? { overlayDigest: liveHealth.overlayDigest } : {}),
    ...(liveHealth?.overlayConfigDigest ? { overlayConfigDigest: liveHealth.overlayConfigDigest } : {}),
    migrationMode,
    instances: instanceResults,
    components: prevComponents,
  };

  if (unhealthyReason) {
    installation.health = { status: 'unhealthy', lastVerifiedAt: null };
    installation.blockedReason = unhealthyReason;
  } else {
    installation.health = { status: 'healthy', lastVerifiedAt: new Date().toISOString() };
    installation.blockedReason = null;
  }

  return {
    target,
    digest,
    installation,
  };
}

/**
 * Main programmatic entrypoint for `mdn-foundry` Engine rollout (`apply` | `verify`).
 */
export async function runFoundryEngineRollout({
  op,
  target,
  digest,
  archivePath = null,
  migrationMode = 'online',
  configPath = null,
  env = process.env,
}) {
  if (op !== 'apply' && op !== 'verify') {
    throw new Error(`Unsupported operation "${op}" (expected apply or verify)`);
  }
  const cleanDigest = validateSha256(digest, 'archiveDigest');
  if (!['online', 'maintenance'].includes(migrationMode)) {
    throw new Error(`Invalid migrationMode "${migrationMode}"`);
  }

  const config = loadFoundryTargetConfig({ configPath, target, env });
  if (config.target && target && config.target !== target) {
    throw new Error(`Target mismatch: config targets "${config.target}", got "${target}"`);
  }
  const effectiveTarget = target || config.target || 'mdn-foundry';
  const stateFile = join(config.stateDir, 'installation.json');
  const previousState = readJsonSafe(stateFile);
  const currentLink = join(config.baseDir, 'current');
  const orderedInstances = sortInstancesByRole(config.instances, config.rollingOrder);

  if (op === 'verify') {
    const dest = join(config.baseDir, 'releases', cleanDigest);
    if (!existsSync(dest)) {
      throw new Error(`Foundry engine release directory not found for digest ${cleanDigest}: ${dest}`);
    }
    if (existsSync(currentLink)) {
      const realCurrent = realpathSync(currentLink);
      const realDest = realpathSync(dest);
      if (realCurrent !== realDest) {
        throw new Error(`Active Foundry engine symlink (${realCurrent}) does not match digest ${cleanDigest} (${realDest})`);
      }
    }
    const descriptor = parseFoundryEngineDescriptor(dest);
    const instanceResults = {};
    for (const inst of orderedInstances) {
      const runtime = await verifyServiceRuntime(inst, config, env);
      let health = null;
      if (inst.healthUrl) {
        health = await pollFoundryHealth(inst.healthUrl, {
          authToken: inst.authToken ?? config.authToken,
          authHeader: config.authHeader,
          timeoutMs: config.healthTimeoutMs,
          pollIntervalMs: config.healthPollIntervalMs,
          expectedEngineCoreDigest:
            config.verifyImplementationDigest && inst.verifyImplementationDigest
              ? (descriptor.engineCoreDigest ?? descriptor.implementationDigest)
              : null,
        });
      }
      instanceResults[inst.name] = {
        role: inst.role,
        service: inst.service,
        ...runtime,
        ...(health ? { health } : {}),
      };
    }
    const receipt = buildEngineReceipt({
      target: effectiveTarget,
      digest: cleanDigest,
      dest,
      descriptor,
      config,
      migrationMode,
      instanceResults,
      previousState,
    });
    writeJsonAtomic(stateFile, receipt.installation);
    return receipt;
  }

  // --- op === 'apply' ---
  if (archivePath && existsSync(archivePath) && statSync(archivePath).isFile()) {
    await verifyFileSha256(archivePath, cleanDigest);
  }
  mkdirSync(config.baseDir, { recursive: true });
  mkdirSync(config.stateDir, { recursive: true });

  const { dest, descriptor } = stageEngineRelease({
    archivePath,
    digest: cleanDigest,
    baseDir: config.baseDir,
  });

  const prevTarget = existsSync(currentLink) ? realpathSync(currentLink) : null;
  const envFiles = collectUniqueEnvFiles(config);
  const envBackups = [];
  try {
    for (const path of envFiles) envBackups.push(backupEnvFile(path));
  } catch (error) {
    discardBackups(envBackups);
    throw error;
  }
  const engineDirValue = config.engineDirMode === 'symlink' ? currentLink : dest;
  const migrationCommand = config.migrationCommand ?? descriptor.migrationCommand ?? null;

  let switchedSymlink = false;
  let replaced = 0;

  try {
    if (migrationMode === 'maintenance') {
      for (const inst of [...orderedInstances].reverse()) {
        stopService(inst, config, env);
      }
    }

    // Run guarded storage migration before flipping live services (online or maintenance).
    if (migrationCommand) {
      runMigrationCommand(migrationCommand, {
        engineDir: dest,
        target: effectiveTarget,
        digest: cleanDigest,
        migrationMode,
        config,
        env,
      });
    }

    // Atomically swap $baseDir/current and update MDN_FOUNDRY_ENGINE_DIR in all env files.
    atomicSwapSymlink(dest, currentLink);
    switchedSymlink = true;

    for (const envPath of envFiles) {
      updateEnvFileAtomic(envPath, { [config.engineDirVar]: engineDirValue });
      replaced++;
    }

    const instanceResults = {};
    for (const inst of orderedInstances) {
      const { previousPid } = restartService(inst, config, env);
      const runtime = await verifyServiceRuntime(inst, config, env, { previousPid });
      let health = null;
      if (inst.healthUrl) {
        health = await pollFoundryHealth(inst.healthUrl, {
          authToken: inst.authToken ?? config.authToken,
          authHeader: config.authHeader,
          timeoutMs: config.healthTimeoutMs,
          pollIntervalMs: config.healthPollIntervalMs,
          expectedEngineCoreDigest:
            config.verifyImplementationDigest && inst.verifyImplementationDigest
              ? (descriptor.engineCoreDigest ?? descriptor.implementationDigest)
              : null,
        });
      }
      instanceResults[inst.name] = {
        role: inst.role,
        service: inst.service,
        ...runtime,
        ...(health ? { health } : {}),
      };
    }

    const receipt = buildEngineReceipt({
      target: effectiveTarget,
      digest: cleanDigest,
      dest,
      descriptor,
      config,
      migrationMode,
      instanceResults,
      previousState,
    });
    writeJsonAtomic(stateFile, receipt.installation);
    // Receipt rename commits the rollout. Cleanup errors cannot undo it.
    discardBackups(envBackups);
    return receipt;
  } catch (applyErr) {
    const failedFiles = new Set();
    let rollbackError = null;
    for (const [i, backup] of envBackups.entries()) {
      try {
        if (i < replaced) restoreEnvFile(backup, { keepBackup: true });
        verifyRestoredEnv(backup);
      } catch (error) {
        failedFiles.add(backup.envPath);
        rollbackError ??= error;
      }
    }

    // An individual file failure must not strand the current link or other services.
    let prevDesc;
    try {
      if (!prevTarget) {
        if (switchedSymlink) rmSync(currentLink, { force: true });
        throw new Error('No previous engine release');
      }
      if (!existsSync(prevTarget)) throw new Error('Previous engine directory unavailable');
      if (switchedSymlink) atomicSwapSymlink(prevTarget, currentLink);
      if (realpathSync(currentLink) !== prevTarget) throw new Error('Previous engine link was not restored');
      prevDesc = parseFoundryEngineDescriptor(prevTarget);
    } catch (error) {
      rollbackError ??= error;
    }

    for (const inst of orderedInstances) {
      try {
        // Never restart a service against a known bad engine or env file.
        if (!prevDesc || failedFiles.has(inst.envFile ?? config.envFile)) {
          if (switchedSymlink) stopService(inst, config, env);
          continue;
        }
        const { previousPid } = restartService(inst, config, env);
        await verifyServiceRuntime(inst, config, env, { previousPid });
        if (inst.healthUrl) {
          await pollFoundryHealth(inst.healthUrl, {
            authToken: inst.authToken ?? config.authToken,
            authHeader: config.authHeader,
            timeoutMs: config.healthTimeoutMs,
            pollIntervalMs: config.healthPollIntervalMs,
            expectedEngineCoreDigest: config.verifyImplementationDigest && inst.verifyImplementationDigest
              ? (prevDesc.engineCoreDigest ?? prevDesc.implementationDigest) : null,
          });
        }
      } catch (error) {
        rollbackError ??= error;
      }
    }
    // Check the final pointers after restarts, before dropping the recovery copies.
    try {
      if (!prevTarget || realpathSync(currentLink) !== prevTarget) throw new Error('Previous engine link changed');
      for (const backup of envBackups) verifyRestoredEnv(backup);
    } catch (error) {
      rollbackError ??= error;
    }
    const rollbackHealthy = !rollbackError;
    if (rollbackHealthy) discardBackups(envBackups);

    if (!rollbackHealthy) {
      const liveDir = existsSync(currentLink) ? realpathSync(currentLink) : dest;
      const revertedToPrevDir = Boolean(prevTarget && liveDir === prevTarget);
      let liveDescriptor = descriptor;
      let liveDigest = cleanDigest;
      if (revertedToPrevDir) {
        try {
          liveDescriptor = parseFoundryEngineDescriptor(prevTarget);
        } catch {
          liveDescriptor = null;
        }
        const prevBase = basename(prevTarget);
        liveDigest = /^[a-f0-9]{64}$/.test(prevBase)
          ? prevBase
          : (previousState?.components?.['mdn-foundry']?.archiveDigest ?? previousState?.digest ?? cleanDigest);
      }
      const unhealthyReceipt = buildEngineReceipt({
        target: effectiveTarget,
        digest: liveDigest,
        dest: liveDir,
        descriptor: liveDescriptor,
        config,
        migrationMode,
        instanceResults: {},
        previousState,
        unhealthyReason: `foundry_engine_apply_and_rollback_failed: ${applyErr.message}${rollbackError ? `; rollback: ${rollbackError.message}` : ''}`,
      });
      try { writeJsonAtomic(stateFile, unhealthyReceipt.installation); } catch {}
    }

    const msg = rollbackHealthy
      ? `Foundry engine rollout failed and cleanly rolled back to previous engine (${prevTarget ?? 'none'}): ${applyErr.message}`
      : `Foundry engine rollout failed (rollback failed: ${rollbackError?.message ?? 'no previous release'}): ${applyErr.message}`;
    const wrapped = new Error(msg);
    wrapped.cause = applyErr;
    wrapped.rolledBack = rollbackHealthy;
    wrapped.rollbackError = rollbackError;
    throw wrapped;
  }
}

async function runCli() {
  const args = process.argv.slice(2);
  let configPath = null;
  const positional = [];
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--config' && args[i + 1]) {
      configPath = args[++i];
    } else if (args[i].startsWith('--config=')) {
      configPath = args[i].slice('--config='.length);
    } else {
      positional.push(args[i]);
    }
  }
  const [op, target, digest, arg4, arg5] = positional;
  if (!op || !target || !digest) {
    throw new Error('Usage: mdn-foundry-rollout.mjs <apply|verify> <target> <archive-sha256> [archive-path-or-dir] [migration-mode] [--config path]');
  }
  let archivePath = null;
  let migrationMode = process.env.MDN_MIGRATION_MODE || 'online';
  if (arg4 === 'online' || arg4 === 'maintenance') {
    migrationMode = arg4;
  } else if (arg4) {
    archivePath = arg4;
    if (arg5 === 'online' || arg5 === 'maintenance') {
      migrationMode = arg5;
    }
  }
  const receipt = await runFoundryEngineRollout({
    op,
    target,
    digest,
    archivePath,
    migrationMode,
    configPath,
    env: process.env,
  });
  process.stdout.write(JSON.stringify(receipt) + '\n');
}

const isDirectEntry = Boolean(
  process.argv[1] &&
  import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href,
);
if (isDirectEntry) {
  runCli().catch(err => {
    process.stderr.write(`${err.message}\n`);
    process.exit(1);
  });
}
