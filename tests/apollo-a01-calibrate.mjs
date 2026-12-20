// Keep the same generation implementation, disk and payload for both sides.
// Invocation and CPU affinity are fixed by a01-samples.yml.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PerformanceObserver } from 'node:perf_hooks';
import { setImmediate } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { generate, loadTarget } from './apollo-a01-bench.mjs';

const script = fileURLToPath(import.meta.url);
const digests = {
  1: '03c2e0b93480455f784c18688efec8ac6ac7169c7db04d7f5b3a284bc16a15ea',
  100: '599b6668e902e4702d3529117e8df09306faa6cc62121f7272932f4b7337656d',
};
const median = sorted => (sorted[Math.floor((sorted.length - 1) / 2)] + sorted[Math.floor(sorted.length / 2)]) / 2;
function stats(values) {
  const sorted = values.toSorted((a, b) => a - b);
  assert(sorted.length && sorted.every(v => Number.isFinite(v) && v > 0));
  return { median: median(sorted), p95: sorted[Math.ceil(sorted.length * .95) - 1], max: sorted.at(-1) };
}

function ioSnapshot() {
  return Object.fromEntries(readFileSync('/proc/self/io', 'utf8').trim().split('\n').map(line => {
    const [field, value] = line.split(': ');
    return [field, Number(value)];
  }));
}

function overlaps(gc, from, until) {
  return gc.filter(([start, duration]) => start < until && start + duration > from).length;
}

async function sample(root, mib, cold, allocation) {
  assert(['fresh', 'reuse'].includes(allocation));
  const engine = await loadTarget(realpathSync(root));
  const gc = [], samples = [];
  const observer = new PerformanceObserver(list => {
    for (const e of list.getEntries()) gc.push([e.startTime, e.duration, e.detail.kind]);
  });
  observer.observe({ entryTypes: ['gc'] });
  const preheat = cold ? 0 : mib === 1 ? 200 : 10;
  const measured = cold ? 1 : mib === 1 ? 500 : 100;
  // Keep the same immutable source private to this process. Every call writes a new file.
  const setupStarted = performance.now();
  const source = allocation === 'reuse' ? Buffer.alloc(mib * 1048576, 0x41) : undefined;
  const setupMs = performance.now() - setupStarted;
  let cpu, startMemory, startIo, identity;
  for (let i = -preheat; i < measured; i++) {
    if (i === 0) {
      startIo = ioSnapshot();
      startMemory = process.memoryUsage();
      cpu = process.cpuUsage();
    }
    const dir = mkdtempSync(join(tmpdir(), 'a01-cal-'));
    try {
      const startMs = performance.now();
      const { generationMs, verificationMs, bytes, protocolBytes, archiveDigest, sampleDigest, clocks } =
        await generate(engine, dir, mib, source);
      const endMs = performance.now();
      identity ??= { bytes: mib * 1048576, protocolBytes: 1291, archiveDigest, sampleDigest: digests[mib] };
      assert.deepEqual({ bytes, protocolBytes, archiveDigest, sampleDigest }, identity);
      samples.push({ i, startMs, endMs, generationMs, verificationMs, clocks });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  const cpuMicros = process.cpuUsage(cpu);
  const endMemory = process.memoryUsage(), peakKiB = process.resourceUsage().maxRSS;
  const endIo = ioSnapshot();
  await setImmediate();
  observer.disconnect();
  for (const row of samples) {
    const { start, generated, verified } = row.clocks;
    row.generationGC = overlaps(gc, start, generated);
    row.verificationGC = overlaps(gc, generated, verified);
  }
  const steady = samples.slice(preheat);
  return { identity, allocation, setupMs, preheat, measured, samples, gc, cpuMicros, startMemory, endMemory,
    startIo, endIo, peakKiB,
    generation: stats(steady.map(s => s.generationMs)), verification: stats(steady.map(s => s.verificationMs)) };
}

function assess(pairs, sameVersion) {
  const deltas = pairs.map(({ left, right }) => ['p95', 'max'].map(
    key => 100 * (right.generation[key] - left.generation[key]) / left.generation[key]));
  const passing = deltas.filter(row => row.every(change => change <= 5)).length;
  const medians = [0, 1].map(k => median(deltas.map(row => row[k]).sort((a,b) => a-b)));
  const noise = [0, 1].map(k => median(deltas.map(row => Math.abs(row[k])).sort((a,b) => a-b)));
  const passed = passing >= pairs.length * .8 && medians.every(v => v <= 5) &&
    (!sameVersion || noise.every(v => v <= 5));
  const borderline = passing < pairs.length || medians.some(v => v >= 4) ||
    (sameVersion && noise.some(v => v >= 4));
  return { deltas, passing, medians, noise, passed, borderline };
}

function experiment(phase, output) {
  const diagnostic = phase === 'allocation';
  const aa = phase !== 'bc';
  assert(['allocation', 'aa', 'bc'].includes(phase));
  const save = (name, data) => writeFileSync(join(output, phase + '-' + name + '.json'), JSON.stringify(data));
  const sha = file => createHash('sha256').update(readFileSync(file)).digest('hex');
  const pins = {};
  for (const side of ['base', 'head']) {
    const git = (...args) => execFileSync('git', ['-C', side, ...args], { encoding: 'utf8' }).trim();
    const revision = git('rev-parse', 'HEAD');
    assert.equal(revision, process.env[side.toUpperCase() + '_SHA']);
    assert.equal(git('status', '--porcelain', '--untracked-files=no'), '');
    const files = ['signing.mjs', 'fleet-report.mjs', 'evolve-provenance.mjs'];
    pins[side] = { revision, source: Object.fromEntries(files.map(f => [f, sha(join(side, f))])) };
  }
  const meta = { pins, node: process.version, driver: sha(script), generator: sha(new URL('./apollo-a01-bench.mjs', import.meta.url)),
    affinity: readFileSync('/proc/self/status', 'utf8').match(/^Cpus_allowed_list:\s*(.+)$/m)[1] };
  assert.match(meta.affinity, /^\d+$/);
  save('pins', meta);
  if (!diagnostic) {
    const prior = aa ? 'allocation' : 'aa';
    const gate = JSON.parse(readFileSync(join(output, prior + '-gate.json')));
    assert.equal(gate.passed, true, prior + ' has not passed');
    assert.deepEqual(gate.meta, meta);
  }
  const cells = {};
  for (const mib of diagnostic ? [1] : [1, 100]) {
    let identity;
    const invoke = (side, cold = false, allocation = 'reuse') => {
      const start = performance.now();
      const result = JSON.parse(execFileSync(process.execPath, [script, 'sample', side, String(mib), cold ? 'cold' : 'warm', allocation],
        { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 }));
      assert.equal(result.allocation, allocation);
      identity ??= result.identity;
      assert.deepEqual(result.identity, identity);
      return { side, processMs: performance.now() - start, ...result };
    };
    const other = aa ? 'base' : 'head';
    // Each cold measurement includes the new Node process, module loading, generation and verification.
    if (!diagnostic) {
      const cold = Array.from({ length: 100 }, () => invoke(other, true));
      save(mib + '-cold', { cold, processMs: stats(cold.map(r => r.processMs)) });
    }
    const pairs = [], control = [], contrast = [];
    for (let i = 1; i <= 10; i++) {
      const pair = {}, fresh = {};
      for (const label of i % 2 ? ['left', 'right'] : ['right', 'left']) {
        const order = label === 'left' ? ['fresh', 'reuse'] : ['reuse', 'fresh'];
        for (const allocation of diagnostic ? order : ['reuse']) {
          const arm = invoke(label === 'left' ? 'base' : other, false, allocation);
          const key = allocation === 'fresh' ? 'fresh-' + label : label;
          save(mib + '-' + i + '-' + key, arm);
          if (allocation === 'fresh') fresh[label] = arm;
          else pair[label] = arm;
        }
        if (diagnostic) contrast.push({ left: fresh[label], right: pair[label] });
      }
      if (diagnostic) control.push(fresh);
      pairs.push(pair);
      if (i === 5 || i === 10) {
        cells[mib] = assess(pairs, aa);
        if (diagnostic) save('control', {
          freshAA: assess(control, true),
          freshToReuseDeltas: assess(contrast, false).deltas,
        });
        console.log(phase, mib, i, cells[mib]);
        if (cells[mib].passed && !cells[mib].borderline) break;
      }
    }
    if (!aa) save(mib + '-rollback', invoke('base'));
  }
  const passed = Object.values(cells).every(cell => cell.passed);
  save('gate', { meta, cells, passed });
  if (!passed) process.exitCode = 1;
}

const [command, arg, size, kind, allocation] = process.argv.slice(2);
if (command === 'sample') console.log(JSON.stringify(await sample(arg, Number(size), kind === 'cold', allocation)));
else if (command === 'selftest') {
  assert.equal(overlaps([[1, 2], [2, 2], [3, 2], [5, 1]], 3, 5), 2);
  const pair = (p95, max) => ({ left: { generation: { p95: 100, max: 200 } },
    right: { generation: { p95, max: 2 * max } } });
  const stable = Array(5).fill(pair(101, 102));
  assert(assess(stable, true).passed);
  assert(assess(Array(5).fill(pair(105, 105)), true).passed);
  assert(!assess(Array(5).fill(pair(90, 99)), true).passed);
  assert(!assess([...stable.slice(0,3), pair(106,100), pair(100,110)], false).passed);
  assert(assess([...stable, ...stable.slice(0,3), pair(106,100), pair(100,110)], false).passed);
  assert.deepEqual(stats(Array.from({length:100}, (_, i) => i+1)), { median:50.5, p95:95, max:100 });
} else experiment(command, arg);
