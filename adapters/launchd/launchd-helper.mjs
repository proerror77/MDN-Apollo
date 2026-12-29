#!/usr/bin/env node
// Portable macOS Darwin `launchd` service control & BSD/POSIX atomic filesystem helper.
// Zero external dependencies. Usable by `mdn-foundry` (`kind: engine`), `mdn-agents` (`kind: agent`),
// and `adapters/vm/mdn-rollout` without GNU-only `mv -T`, `sha256sum`, or `/proc`.
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import {
  chmodSync,
  createReadStream,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';

const SHA256_REGEX = /^[a-f0-9]{64}$/;
const LAUNCHD_DOMAIN_REGEX = /^(?:system|gui\/\d+|user\/\d+)$/;
const LAUNCHD_LABEL_REGEX = /^[a-zA-Z0-9._-]{1,128}$/;
const ENV_KEY_REGEX = /^[A-Za-z_][A-Za-z0-9_]*$/;
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;

export function resolveLaunchctlBin(launchctlBin = null, env = process.env) {
  const bin = String(launchctlBin || env.MDN_LAUNCHCTL_BIN || '/bin/launchctl').trim();
  if (!bin || CONTROL_CHAR_REGEX.test(bin)) {
    throw new Error(`Invalid launchctl binary path: ${bin}`);
  }
  return bin;
}

export function resolveLaunchdDomain(domain = null, env = process.env) {
  const raw = domain !== null && domain !== undefined && String(domain).trim()
    ? String(domain).trim()
    : (env.MDN_LAUNCHD_DOMAIN && String(env.MDN_LAUNCHD_DOMAIN).trim()
      ? String(env.MDN_LAUNCHD_DOMAIN).trim()
      : (typeof process.getuid === 'function' ? `gui/${process.getuid()}` : 'system'));
  if (!LAUNCHD_DOMAIN_REGEX.test(raw)) {
    throw new Error(`Invalid launchd domain "${raw}" (expected system, gui/<uid>, or user/<uid>)`);
  }
  return raw;
}

export function validateLaunchdLabel(label) {
  const clean = String(label ?? '').trim();
  if (!LAUNCHD_LABEL_REGEX.test(clean)) {
    throw new Error(`Invalid launchd label "${clean}"`);
  }
  return clean;
}

export function serviceTarget(domain, label) {
  return `${resolveLaunchdDomain(domain)}/${validateLaunchdLabel(label)}`;
}

/**
 * Computes SHA-256 of a file using Node's native crypto stream (portable across macOS BSD & Linux).
 */
export function computeFileSha256(filePath) {
  return new Promise((resolvePromise, rejectPromise) => {
    const hash = createHash('sha256');
    const stream = createReadStream(filePath);
    stream.on('data', chunk => hash.update(chunk));
    stream.on('error', rejectPromise);
    stream.on('end', () => resolvePromise(hash.digest('hex')));
  });
}

export function computeFileSha256Sync(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

export async function verifyFileSha256(filePath, expectedDigest) {
  const expected = String(expectedDigest ?? '').trim().toLowerCase();
  if (!SHA256_REGEX.test(expected)) {
    throw new Error(`Invalid expected SHA-256 digest: ${expectedDigest}`);
  }
  const actual = await computeFileSha256(filePath);
  if (actual !== expected) {
    throw new Error(`SHA-256 mismatch for ${filePath}: expected ${expected}, got ${actual}`);
  }
  return actual;
}

/**
 * Portable POSIX atomic symlink swap (works on macOS APFS/BSD and Linux without GNU `mv -T`).
 * Creates a unique sibling symlink and atomically replaces `linkPath` via POSIX `rename(2)`.
 */
export function atomicSwapSymlink(targetPath, linkPath) {
  if (!targetPath || !linkPath || CONTROL_CHAR_REGEX.test(targetPath) || CONTROL_CHAR_REGEX.test(linkPath)) {
    throw new Error('atomicSwapSymlink requires valid targetPath and linkPath');
  }
  const parent = dirname(linkPath);
  mkdirSync(parent, { recursive: true });
  const tmpLink = join(parent, `.apollo-link.${process.pid}.${Date.now()}.${randomBytes(4).toString('hex')}`);
  symlinkSync(targetPath, tmpLink);
  try {
    renameSync(tmpLink, linkPath);
  } catch (err) {
    try { rmSync(tmpLink, { force: true }); } catch {}
    throw err;
  }
  return linkPath;
}

/**
 * Portable atomic directory placement (replaces GNU `mv -T` when destination does not yet exist).
 */
export function atomicPlaceDir(sourceDir, destDir) {
  if (existsSync(destDir)) {
    throw new Error(`Destination directory already exists: ${destDir}`);
  }
  mkdirSync(dirname(destDir), { recursive: true });
  renameSync(sourceDir, destDir);
  return destDir;
}

/**
 * Atomically backs up an env file before modification so rollback can restore exact bytes.
 */
export function backupEnvFile(envPath) {
  if (!envPath || !isAbsolute(envPath)) {
    throw new Error(`envPath must be an absolute path: ${envPath}`);
  }
  if (!existsSync(envPath)) {
    return { envPath, existed: false, backupPath: null, mode: 0o600 };
  }
  const st = statSync(envPath);
  const bytes = readFileSync(envPath);
  const backupPath = `${envPath}.apollo-bak.${process.pid}.${Date.now()}.${randomBytes(3).toString('hex')}`;
  writeFileSync(backupPath, bytes, { mode: st.mode & 0o777 });
  chmodSync(backupPath, st.mode & 0o777);
  return { envPath, existed: true, backupPath, mode: st.mode & 0o777 };
}

function formatEnvValue(value) {
  const str = String(value ?? '');
  if (CONTROL_CHAR_REGEX.test(str)) {
    throw new Error('Environment variable value cannot contain control characters or newlines');
  }
  if (/[\s"'$`\\#]/.test(str)) {
    return JSON.stringify(str);
  }
  return str;
}

/**
 * Updates or appends KEY=VALUE entries in an env file atomically (preserving comments & unrelated vars).
 */
export function updateEnvFileAtomic(envPath, updates) {
  if (!envPath || !isAbsolute(envPath)) {
    throw new Error(`envPath must be an absolute path: ${envPath}`);
  }
  if (!updates || typeof updates !== 'object' || Array.isArray(updates)) {
    throw new Error('updates must be a plain object');
  }
  const validated = new Map();
  for (const [key, value] of Object.entries(updates)) {
    if (!ENV_KEY_REGEX.test(key)) {
      throw new Error(`Invalid environment variable name: ${key}`);
    }
    validated.set(key, formatEnvValue(value));
  }

  let mode = 0o600;
  let existing = '';
  if (existsSync(envPath)) {
    const st = statSync(envPath);
    mode = st.mode & 0o777;
    existing = readFileSync(envPath, 'utf8');
  } else {
    mkdirSync(dirname(envPath), { recursive: true });
  }

  const lines = existing ? existing.replace(/\r\n/g, '\n').split('\n') : [];
  // Drop trailing empty string created by trailing newline so we preserve clean newline formatting.
  if (lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }

  const seen = new Set();
  const nextLines = lines.map(line => {
    const m = /^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line);
    if (!m) return line;
    const [, prefix, key] = m;
    if (!validated.has(key)) return line;
    seen.add(key);
    return `${prefix}${key}=${validated.get(key)}`;
  });

  for (const [key, formatted] of validated.entries()) {
    if (!seen.has(key)) {
      nextLines.push(`${key}=${formatted}`);
    }
  }

  const tmpPath = join(dirname(envPath), `.apollo-env.${process.pid}.${Date.now()}.${randomBytes(4).toString('hex')}`);
  writeFileSync(tmpPath, nextLines.join('\n') + '\n', { mode });
  chmodSync(tmpPath, mode);
  try {
    renameSync(tmpPath, envPath);
  } catch (err) {
    try { rmSync(tmpPath, { force: true }); } catch {}
    throw err;
  }
  return envPath;
}

export function restoreEnvFile(backupInfo, { keepBackup = false } = {}) {
  if (!backupInfo || !backupInfo.envPath) return;
  if (!backupInfo.existed) {
    rmSync(backupInfo.envPath, { force: true });
    return;
  }
  if (!backupInfo.backupPath || !existsSync(backupInfo.backupPath)) {
    throw new Error(`Missing env backup file for rollback: ${backupInfo.backupPath}`);
  }
  const bytes = readFileSync(backupInfo.backupPath);
  const mode = backupInfo.mode ?? 0o600;
  const tmpPath = join(
    dirname(backupInfo.envPath),
    `.apollo-env-restore.${process.pid}.${Date.now()}.${randomBytes(4).toString('hex')}`,
  );
  writeFileSync(tmpPath, bytes, { mode });
  chmodSync(tmpPath, mode);
  try {
    renameSync(tmpPath, backupInfo.envPath);
  } catch (err) {
    try { rmSync(tmpPath, { force: true }); } catch {}
    throw err;
  }
  if (!keepBackup) cleanupEnvBackup(backupInfo);
}

export function cleanupEnvBackup(backupInfo) {
  if (backupInfo?.backupPath) {
    rmSync(backupInfo.backupPath, { force: true });
  }
}

/**
 * Parses `launchctl print <domain>/<label>` stdout into structured service state.
 */
export function parseLaunchctlPrint(rawOutput) {
  const text = String(rawOutput ?? '');
  const stateMatch = /^\s*state\s*=\s*(.+)$/m.exec(text);
  const pidMatch = /^\s*pid\s*=\s*(\d+)\s*$/m.exec(text);
  const exitMatch = /^\s*last exit code\s*=\s*(.+)$/m.exec(text);
  const programMatch = /^\s*program\s*=\s*(.+)$/m.exec(text);
  const workDirMatch = /^\s*working directory\s*=\s*(.+)$/m.exec(text);
  const runsMatch = /^\s*runs\s*=\s*(\d+)\s*$/m.exec(text);

  const state = stateMatch ? stateMatch[1].trim().toLowerCase() : 'unknown';
  const pid = pidMatch ? Number(pidMatch[1]) : null;
  let lastExitCode = null;
  if (exitMatch) {
    const rawExit = exitMatch[1].trim();
    if (/^-?\d+$/.test(rawExit)) {
      lastExitCode = Number(rawExit);
    } else if (/^\(never exited\)$/i.test(rawExit)) {
      lastExitCode = null;
    } else {
      const codePrefix = /^(-?\d+)\b/.exec(rawExit);
      if (codePrefix) lastExitCode = Number(codePrefix[1]);
    }
  }
  const program = programMatch ? programMatch[1].trim() : null;
  const workingDirectory = workDirMatch ? workDirMatch[1].trim() : null;
  const runs = runsMatch ? Number(runsMatch[1]) : null;
  const active = state === 'running' && Number.isInteger(pid) && pid > 0;

  return {
    loaded: true,
    active,
    state,
    pid: Number.isInteger(pid) && pid > 0 ? pid : null,
    lastExitCode,
    program,
    workingDirectory,
    runs,
  };
}

function runLaunchctl(args, { launchctlBin = null, env = process.env, allowFailure = false } = {}) {
  const bin = resolveLaunchctlBin(launchctlBin, env);
  try {
    const stdout = execFileSync(bin, args, {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      env,
    });
    return { ok: true, status: 0, stdout, stderr: '' };
  } catch (err) {
    const stdout = err.stdout ? String(err.stdout) : '';
    const stderr = err.stderr ? String(err.stderr) : '';
    const status = typeof err.status === 'number' ? err.status : 1;
    if (allowFailure) {
      return { ok: false, status, stdout, stderr, error: err };
    }
    const detail = stderr.trim() || stdout.trim() || err.message;
    throw new Error(`launchctl ${args.join(' ')} failed (exit ${status}): ${detail}`);
  }
}

function isServiceNotFoundResult(res) {
  const combined = `${res.stderr}\n${res.stdout}`;
  return res.status === 113 || /Could not find service|No such process|not loaded|Input\/output error/i.test(combined);
}

export function inspectLaunchdService({ domain = null, label, launchctlBin = null, env = process.env }) {
  const target = serviceTarget(domain, label);
  const res = runLaunchctl(['print', target], { launchctlBin, env, allowFailure: true });
  if (!res.ok) {
    if (isServiceNotFoundResult(res)) {
      return {
        loaded: false,
        active: false,
        state: 'unloaded',
        pid: null,
        lastExitCode: null,
        program: null,
        workingDirectory: null,
        runs: null,
        target,
      };
    }
    const detail = res.stderr.trim() || res.stdout.trim() || `exit ${res.status}`;
    throw new Error(`launchctl print ${target} failed: ${detail}`);
  }
  return {
    ...parseLaunchctlPrint(res.stdout),
    target,
  };
}

export function bootstrapLaunchdService({ domain = null, label, plistPath, launchctlBin = null, env = process.env }) {
  const resolvedDomain = resolveLaunchdDomain(domain, env);
  const cleanLabel = validateLaunchdLabel(label);
  if (!plistPath || !isAbsolute(plistPath) || !existsSync(plistPath)) {
    throw new Error(`Missing launchd plist for ${cleanLabel}: ${plistPath}`);
  }
  const res = runLaunchctl(['bootstrap', resolvedDomain, plistPath], { launchctlBin, env, allowFailure: true });
  if (!res.ok) {
    const combined = `${res.stderr}\n${res.stdout}`;
    // If already bootstrapped, treat as idempotent when `print` confirms it is loaded.
    if (/already loaded|already bootstrapped|Bootstrap failed: 5/i.test(combined)) {
      const info = inspectLaunchdService({ domain: resolvedDomain, label: cleanLabel, launchctlBin, env });
      if (info.loaded) return { bootstrapped: false, alreadyLoaded: true, target: info.target };
    }
    throw new Error(`launchctl bootstrap ${resolvedDomain} ${plistPath} failed (exit ${res.status}): ${combined.trim()}`);
  }
  return { bootstrapped: true, alreadyLoaded: false, target: `${resolvedDomain}/${cleanLabel}` };
}

export function bootoutLaunchdService({ domain = null, label, plistPath = null, launchctlBin = null, env = process.env }) {
  const resolvedDomain = resolveLaunchdDomain(domain, env);
  const target = serviceTarget(resolvedDomain, label);
  const res = runLaunchctl(['bootout', target], { launchctlBin, env, allowFailure: true });
  if (res.ok) return { bootedOut: true, target };
  if (isServiceNotFoundResult(res)) {
    return { bootedOut: false, alreadyUnloaded: true, target };
  }
  if (plistPath && isAbsolute(plistPath) && existsSync(plistPath)) {
    const fallback = runLaunchctl(['bootout', resolvedDomain, plistPath], { launchctlBin, env, allowFailure: true });
    if (fallback.ok || isServiceNotFoundResult(fallback)) {
      return { bootedOut: fallback.ok, alreadyUnloaded: !fallback.ok, target };
    }
  }
  const detail = res.stderr.trim() || res.stdout.trim() || `exit ${res.status}`;
  throw new Error(`launchctl bootout ${target} failed: ${detail}`);
}

export function kickstartLaunchdService({
  domain = null,
  label,
  plistPath = null,
  kill = true,
  launchctlBin = null,
  env = process.env,
}) {
  const resolvedDomain = resolveLaunchdDomain(domain, env);
  const cleanLabel = validateLaunchdLabel(label);
  const target = `${resolvedDomain}/${cleanLabel}`;
  const current = inspectLaunchdService({ domain: resolvedDomain, label: cleanLabel, launchctlBin, env });
  if (!current.loaded) {
    if (!plistPath) {
      throw new Error(`launchd service ${target} is not loaded and no plistPath was provided to bootstrap it`);
    }
    bootstrapLaunchdService({ domain: resolvedDomain, label: cleanLabel, plistPath, launchctlBin, env });
  }
  const args = kill ? ['kickstart', '-k', target] : ['kickstart', target];
  runLaunchctl(args, { launchctlBin, env });
  return { kickstarted: true, target, previousPid: current.pid };
}

function sleep(ms) {
  return new Promise(resolvePromise => setTimeout(resolvePromise, ms));
}

export async function waitForLaunchdService({
  domain = null,
  label,
  launchctlBin = null,
  env = process.env,
  timeoutMs = 15_000,
  pollIntervalMs = 200,
  previousPid = null,
  requirePidChange = false,
  expectedWorkingDir = null,
}) {
  const resolvedDomain = resolveLaunchdDomain(domain, env);
  const cleanLabel = validateLaunchdLabel(label);
  const expectedRealDir = expectedWorkingDir && existsSync(expectedWorkingDir)
    ? realpathSync(expectedWorkingDir)
    : expectedWorkingDir;
  const deadline = Date.now() + Math.max(100, Number(timeoutMs) || 15_000);
  const interval = Math.max(25, Number(pollIntervalMs) || 200);
  let lastInfo = null;
  let consecutiveNonZeroExits = 0;

  while (Date.now() <= deadline) {
    const info = inspectLaunchdService({ domain: resolvedDomain, label: cleanLabel, launchctlBin, env });
    lastInfo = info;

    if (info.active && info.pid) {
      const pidOk = !requirePidChange || !previousPid || info.pid !== previousPid;
      let cwdOk = true;
      if (expectedRealDir && info.workingDirectory) {
        try {
          const observedReal = existsSync(info.workingDirectory)
            ? realpathSync(info.workingDirectory)
            : resolve(info.workingDirectory);
          cwdOk = observedReal === expectedRealDir;
        } catch {
          cwdOk = false;
        }
      }
      if (pidOk && cwdOk) {
        return info;
      }
    } else if (info.loaded && !info.active && info.lastExitCode !== null && info.lastExitCode !== 0) {
      consecutiveNonZeroExits += 1;
      if (consecutiveNonZeroExits >= 2) {
        throw new Error(
          `launchd service ${info.target} failed to stay running (state=${info.state}, lastExitCode=${info.lastExitCode})`,
        );
      }
    }

    if (Date.now() + interval > deadline) break;
    await sleep(interval);
  }

  const summary = lastInfo
    ? `loaded=${lastInfo.loaded}, state=${lastInfo.state}, pid=${lastInfo.pid ?? 'none'}, lastExitCode=${lastInfo.lastExitCode ?? 'none'}, cwd=${lastInfo.workingDirectory ?? 'unknown'}`
    : 'no_status';
  throw new Error(`Timed out waiting for launchd service ${resolvedDomain}/${cleanLabel}: ${summary}`);
}

function parseCliFlags(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) {
      positionals.push(arg);
      continue;
    }
    const eq = arg.indexOf('=');
    if (eq > 0) {
      flags[arg.slice(2, eq)] = arg.slice(eq + 1);
    } else if (argv[i + 1] && !argv[i + 1].startsWith('--')) {
      flags[arg.slice(2)] = argv[i + 1];
      i += 1;
    } else {
      flags[arg.slice(2)] = true;
    }
  }
  return { positionals, flags };
}

async function runCli() {
  const [cmd, ...rest] = process.argv.slice(2);
  const { positionals, flags } = parseCliFlags(rest);
  if (cmd === 'sha256') {
    const [filePath, expected] = positionals;
    if (!filePath) throw new Error('Usage: launchd-helper.mjs sha256 <file> [expected-digest]');
    if (expected) {
      const digest = await verifyFileSha256(filePath, expected);
      console.log(digest);
    } else {
      console.log(await computeFileSha256(filePath));
    }
    return;
  }
  if (cmd === 'swap-symlink') {
    const [targetPath, linkPath] = positionals;
    atomicSwapSymlink(targetPath, linkPath);
    return;
  }
  if (cmd === 'place-dir') {
    const [src, dest] = positionals;
    atomicPlaceDir(src, dest);
    return;
  }
  if (cmd === 'realpath') {
    const [p] = positionals;
    if (!p) throw new Error('Usage: launchd-helper.mjs realpath <path>');
    if (!existsSync(p) && !lstatSync(p, { throwIfNoEntry: false })) {
      process.exit(1);
    }
    console.log(realpathSync(p));
    return;
  }
  if (cmd === 'inspect') {
    const info = inspectLaunchdService({
      domain: flags.domain ?? null,
      label: flags.label ?? positionals[0],
      launchctlBin: flags.launchctl ?? null,
    });
    console.log(JSON.stringify(info));
    return;
  }
  if (cmd === 'bootstrap') {
    const out = bootstrapLaunchdService({
      domain: flags.domain ?? null,
      label: flags.label ?? positionals[0],
      plistPath: flags.plist ?? positionals[1],
      launchctlBin: flags.launchctl ?? null,
    });
    console.log(JSON.stringify(out));
    return;
  }
  if (cmd === 'bootout') {
    const out = bootoutLaunchdService({
      domain: flags.domain ?? null,
      label: flags.label ?? positionals[0],
      plistPath: flags.plist ?? null,
      launchctlBin: flags.launchctl ?? null,
    });
    console.log(JSON.stringify(out));
    return;
  }
  if (cmd === 'kickstart') {
    const out = kickstartLaunchdService({
      domain: flags.domain ?? null,
      label: flags.label ?? positionals[0],
      plistPath: flags.plist ?? null,
      kill: !flags['no-kill'],
      launchctlBin: flags.launchctl ?? null,
    });
    console.log(JSON.stringify(out));
    return;
  }
  if (cmd === 'verify') {
    const info = await waitForLaunchdService({
      domain: flags.domain ?? null,
      label: flags.label ?? positionals[0],
      launchctlBin: flags.launchctl ?? null,
      timeoutMs: flags['timeout-ms'] ? Number(flags['timeout-ms']) : 15_000,
      pollIntervalMs: flags['poll-interval-ms'] ? Number(flags['poll-interval-ms']) : 200,
      previousPid: flags['previous-pid'] ? Number(flags['previous-pid']) : null,
      requirePidChange: Boolean(flags['require-pid-change']),
      expectedWorkingDir: flags['expected-cwd'] ?? null,
    });
    console.log(JSON.stringify(info));
    return;
  }
  throw new Error(`Unknown launchd-helper command: ${cmd ?? '(none)'}`);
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
