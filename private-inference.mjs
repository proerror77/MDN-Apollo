// Private, local-only model slots. The deployment host supplies policy, trust
// anchor and an independent inference probe. No publisher-controlled commands.
import { execFileSync } from 'node:child_process';
import { createHash, sign, verify as verifySignature } from 'node:crypto';
import {
  chmodSync, closeSync, copyFileSync, lstatSync, mkdirSync, mkdtempSync,
  openSync, readFileSync, readlinkSync, readSync, renameSync, rmSync,
  statfsSync, symlinkSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { freemem, release } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { executePlatformHotCutover } from './platform-baseline.mjs';

const digestPattern = /^[a-f0-9]{64}$/;
const positive = n => Number.isFinite(n) && n > 0;
const size = n => Number.isSafeInteger(n) && n > 0;
function check(condition, message) {
  if (!condition) throw new Error(message);
}

function inventory(binary, args) {
  try {
    return execFileSync(binary, args, { encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] });
  } catch {
    return ''; // An absent driver never satisfies an accelerator requirement.
  }
}

export function parseNvidiaInventory(stdout, available) {
  const devices = [];
  for (const line of stdout.trim().split('\n')) {
    const [name, driver, free] = line.split(',').map(s => s.trim());
    if (!name || !/^\d+(\.\d+)+$/.test(driver)) continue;
    // GB10 has one coherent memory pool; NVML may report FB memory as N/A.
    const unified = /\bGB10\b/i.test(name);
    const memoryBytes = unified ? available : Number(free) * 1024 ** 2;
    if (size(memoryBytes)) devices.push({ accelerator: 'nvidia', name, driver, unified, memoryBytes });
  }
  return devices;
}

export function probeNode(root = '.') {
  const { bavail, bsize } = statfsSync(root);
  const memoryBytes = freemem();
  const observedAt = Date.now();
  const devices = parseNvidiaInventory(inventory('nvidia-smi', [
    '--query-gpu=name,driver_version,memory.free', '--format=csv,noheader,nounits',
  ]), memoryBytes);
  if (process.platform === 'darwin' && process.arch === 'arm64') {
    const info = inventory('/usr/sbin/system_profiler', ['SPDisplaysDataType', '-json']);
    for (const gpu of JSON.parse(info || '{}').SPDisplaysDataType ?? []) {
      if (gpu._name?.startsWith('Apple ') && gpu.spdisplays_mtlgpufamilysupport) {
        devices.push({ accelerator: 'apple', name: gpu._name, driver: release(), unified: true, memoryBytes });
      }
    }
  }
  return {
    arch: process.arch, platform: process.platform, observedAt, memoryBytes,
    diskBytes: bavail * bsize, devices, transport: 'local-process',
  };
}

export function admitNode(node, policy, now = Date.now()) {
  const { arch, accelerator, minMemoryBytes, minDiskBytes, driver, maxAgeMs = 30000 } = policy;
  check(size(maxAgeMs) && size(node.observedAt) && now >= node.observedAt &&
    now - node.observedAt <= maxAgeMs, 'stale node inventory');
  check(arch && node.arch === arch && node.transport === 'local-process', 'incompatible architecture or transport');
  check(size(minDiskBytes) && size(node.diskBytes) && node.diskBytes >= minDiskBytes, 'insufficient disk capacity');
  check(size(minMemoryBytes) && size(node.memoryBytes), 'invalid memory capacity');
  if (accelerator === 'cpu') {
    check(driver === undefined && node.memoryBytes >= minMemoryBytes, 'incompatible CPU or insufficient memory');
    return { accelerator, memoryBytes: node.memoryBytes };
  }
  check(['apple', 'nvidia'].includes(accelerator) && typeof driver === 'string' && driver, 'GPU driver pin required');
  const device = node.devices.find(d => d.accelerator === accelerator && d.driver === driver &&
    size(d.memoryBytes) && d.memoryBytes >= minMemoryBytes && (!d.unified || node.memoryBytes >= minMemoryBytes));
  check(device, 'incompatible accelerator, driver or memory');
  return device;
}

function regular(path) {
  const stat = lstatSync(path);
  check(stat.isFile() && stat.size > 0, 'expected nonempty regular file');
  return stat.size;
}

function hashFile(path) {
  regular(path);
  const hash = createHash('sha256');
  const chunk = Buffer.allocUnsafe(1024 * 1024);
  const fd = openSync(path, 'r');
  try {
    for (let count; (count = readSync(fd, chunk)) > 0;) hash.update(chunk.subarray(0, count));
    return hash.digest('hex');
  } finally {
    closeSync(fd);
  }
}

function manifest(directory) {
  check(lstatSync(directory).isDirectory(), 'invalid model directory');
  const path = join(directory, 'manifest.json');
  check(regular(path) <= 1024 ** 2, 'oversized manifest');
  const bytes = readFileSync(path);
  const data = JSON.parse(bytes);
  const validDigest = s => typeof s === 'string' && digestPattern.test(s);
  const identifier = s => typeof s === 'string' && s.trim().length > 0;
  check(data.version === 1 && data.quantization === 'f32' && identifier(data.orgId) && identifier(data.appId) &&
    validDigest(data.engineDigest) && validDigest(data.baseDigest) && validDigest(data.tokenizerDigest) &&
    Array.isArray(data.adapters) && data.adapters.length > 0, 'invalid model manifest');
  const files = new Map([['base.json', data.baseDigest], ['tokenizer.json', data.tokenizerDigest]]);
  const names = new Set(['manifest.json', ...files.keys()]);
  const tasks = new Set();
  const adapters = new Set();
  for (const row of data.adapters) {
    check(identifier(row.task) && /^[a-zA-Z0-9_-]+$/.test(row.task) && !tasks.has(row.task) &&
      identifier(row.file) && /^[a-zA-Z0-9_-]+\.json$/.test(row.file) && !names.has(row.file.toLowerCase()) &&
      row.baseDigest === data.baseDigest && validDigest(row.digest) && !adapters.has(row.digest) &&
      validDigest(row.datasetDigest) && validDigest(row.evaluationDigest) && identifier(row.authorizationId),
    'invalid or ambiguous adapter binding');
    tasks.add(row.task);
    names.add(row.file.toLowerCase());
    adapters.add(row.digest);
    files.set(row.file, row.digest);
  }
  const releaseDigest = createHash('sha256').update(bytes).digest('hex');
  return { bytes, data, files, releaseDigest, payload: Buffer.from('mdn-apollo-private-v1\0' + releaseDigest) };
}

function verifyFiles(directory, model) {
  for (const [file, digest] of model.files) {
    check(hashFile(join(directory, file)) === digest, 'model file digest mismatch');
  }
}

export function signBundle(directory, privateKey) {
  check(privateKey.type === 'private' && privateKey.asymmetricKeyType === 'ed25519', 'expected Ed25519 signing key');
  const model = manifest(directory);
  verifyFiles(directory, model);
  return sign(null, model.payload, privateKey).toString('base64');
}

function authenticate(model, signature, publicKey, policy) {
  check(publicKey.type === 'public' && publicKey.asymmetricKeyType === 'ed25519' &&
    typeof signature === 'string' && /^[A-Za-z0-9+/]{86}==$/.test(signature) &&
    verifySignature(null, model.payload, publicKey, Buffer.from(signature, 'base64')), 'invalid model signature');
  check(model.data.orgId === policy.orgId && model.data.appId === policy.appId, 'deployment scope mismatch');
}

function readSlot(path, publicKey, policy) {
  check(lstatSync(path).isDirectory(), 'invalid slot');
  const directory = join(path, 'bundle');
  const enginePath = join(path, 'engine');
  const model = manifest(directory);
  check(basename(path).startsWith('slot-' + model.releaseDigest + '-'), 'slot digest mismatch');
  const sig = join(path, 'signature');
  check(regular(sig) === 88, 'missing slot signature');
  authenticate(model, readFileSync(sig, 'utf8'), publicKey, policy);
  verifyFiles(directory, model);
  check(hashFile(enginePath) === model.data.engineDigest, 'engine digest mismatch');
  return { directory, enginePath, releaseDigest: model.releaseDigest, data: model.data };
}

function readPointer(root) {
  try {
    const name = readlinkSync(join(root, 'active'));
    check(/^slot-[a-f0-9]{64}-[a-zA-Z0-9]{6}$/.test(name), 'invalid active pointer');
    return join(root, name);
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

function activate(root, slot) {
  const next = join(root, '.installing', 'next');
  symlinkSync(basename(slot), next);
  renameSync(next, join(root, 'active'));
}

function validateReadback(report, slot, policy) {
  const expected = slot.data.adapters.map(row => row.digest);
  check(report?.releaseDigest === slot.releaseDigest && report.baseDigest === slot.data.baseDigest &&
    Array.isArray(report.adapterDigests) && report.adapterDigests.length === expected.length &&
    expected.every(d => report.adapterDigests.includes(d)), 'serving model mismatch');
  check(positive(report.latencyMs) && report.latencyMs <= policy.maxLatencyMs &&
    positive(report.throughput) && report.throughput >= policy.minThroughput, 'inference performance gate failed');
}

export async function deployBundle({ directory, signature, publicKey, root, requirements, enginePath, verify }) {
  const policy = { probeTimeoutMs: 30000, ...requirements };
  check(size(policy.probeTimeoutMs) && policy.probeTimeoutMs <= 2147483647, 'invalid probe timeout');
  check(typeof verify === 'function' && positive(policy.maxLatencyMs) && positive(policy.minThroughput),
    'missing inference probe or performance limits');
  root = resolve(root);
  mkdirSync(root, { recursive: true, mode: 0o700 });
  check(lstatSync(root).isDirectory(), 'invalid slot root');
  const lock = join(root, '.installing');
  mkdirSync(lock, { mode: 0o700 });
  try {
    const candidate = manifest(directory);
    authenticate(candidate, signature, publicKey, policy);
    const bytes = regular(enginePath) + candidate.bytes.length + 88 +
      [...candidate.files.keys()].reduce((n, file) => n + regular(join(directory, file)), 0);
    const node = probeNode(root);
    const device = admitNode(node, policy);
    check(bytes + policy.minDiskBytes <= node.diskBytes, 'insufficient staging space');
    const previous = readPointer(root);
    if (previous) readSlot(previous, publicKey, policy);
    const next = mkdtempSync(join(root, 'slot-' + candidate.releaseDigest + '-'));
    let installed;
    async function inspect(path, phase) {
      const { data, ...slot } = readSlot(path, publicKey, policy);
      const controller = new AbortController();
      const deadline = performance.now() + policy.probeTimeoutMs;
      const timeoutError = new Error('inference probe timed out');
      let timer;
      const timeout = new Promise((_, reject) => {
        timer = setTimeout(() => {
          reject(timeoutError);
          controller.abort();
        }, policy.probeTimeoutMs);
      });
      let report;
      try {
        report = await Promise.race([verify({ ...slot, phase, signal: controller.signal }), timeout]);
        // A synchronous probe can block the event loop until after the timer was due.
        if (performance.now() >= deadline) {
          controller.abort();
          throw timeoutError;
        }
      } finally {
        clearTimeout(timer);
      }
      validateReadback(report, { ...slot, data }, policy);
      readSlot(path, publicKey, policy);
      if (phase !== 'warmup') check(readPointer(root) === path, 'active slot changed during probe');
      return { ...slot, report };
    }
    const result = await executePlatformHotCutover({
      plan: { readyToExecute: true, phases: [{ id: 'inference' }] },
      steps: { inference: {
        async apply() {
          const bundle = join(next, 'bundle');
          mkdirSync(bundle, { mode: 0o700 });
          writeFileSync(join(bundle, 'manifest.json'), candidate.bytes);
          writeFileSync(join(next, 'signature'), signature);
          for (const file of candidate.files.keys()) copyFileSync(join(directory, file), join(bundle, file));
          copyFileSync(enginePath, join(next, 'engine'));
          chmodSync(join(next, 'engine'), 0o500);
          await inspect(next, 'warmup');
          admitNode(node, policy);
          activate(root, next);
        },
        async verify() {
          installed = await inspect(next, 'active');
          return true;
        },
        async rollback() {
          if (previous) {
            readSlot(previous, publicKey, policy);
            activate(root, previous);
            installed = await inspect(previous, 'rollback');
          } else if (readPointer(root) === next) {
            unlinkSync(join(root, 'active'));
          }
          return { restored: readPointer(root) === previous };
        },
      } },
    });
    if (!result.ok && result.status !== 'rolled_back') {
      throw new Error('inference rollback incomplete: ' + result.error, { cause: result });
    }
    if (!result.ok) {
      rmSync(next, { recursive: true });
      if (!previous) throw new Error(result.error);
    }
    return { status: result.ok ? 'active' : 'rolled_back', ...installed, node, device,
      ...(result.ok ? {} : { rejected: candidate.releaseDigest, reason: result.error }) };
  } finally {
    rmSync(lock, { recursive: true });
  }
}
