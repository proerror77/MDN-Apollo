import assert from 'node:assert/strict';
import test from 'node:test';
import { cutover } from '../adapters/launchd/slot-cutover.mjs';

const digest = { blue: 'a'.repeat(64), green: 'b'.repeat(64) };
const ready = slot => ({ ready: true, digest: digest[slot] });
const worker = (slot, leases = 0) => ({ slot, digest: digest[slot], leases });

function fixture() {
  const events = [];
  const state = {
    active: 'blue',
    consumers: [worker('blue', 2)],
    gate: { authorized: true, hold: false, compatible: true, fromDigest: digest.blue, toDigest: digest.green },
  };
  const router = {
    active: () => state.active,
    async switchTo(slot, expected) {
      assert.equal(state.active, expected);
      events.push('route ' + slot);
      state.active = slot;
    },
    async drain(slot, ms) {
      assert.equal(ms, options.timeoutMs);
      events.push('drain ' + slot);
      return true;
    },
  };
  const ops = {
    async preflight(from, to) {
      assert.deepEqual([from, to], ['blue', 'green']);
      return { ...state.gate };
    },
    async probe(slot) { return ready(slot); },
    async readback() { return ready(state.active); },
    async workers() { return state.consumers.map(w => ({ ...w })); },
    async stop(slot, hash, ms) {
      assert.equal(ms, options.timeoutMs);
      assert.equal(hash, digest[slot]);
      assert.deepEqual(state.consumers, [worker(slot, state.consumers[0].leases)]);
      events.push('stop ' + slot);
      await Promise.resolve();
      events.push('finished ' + state.consumers[0].leases);
      state.consumers = [];
      return true;
    },
    async start(slot, hash, ms) {
      assert.equal(ms, options.timeoutMs);
      assert.equal(hash, digest[slot]);
      assert.deepEqual(state.consumers, []);
      events.push('start ' + slot);
      state.consumers = [worker(slot)];
      return true;
    },
  };
  const options = { router, from: 'blue', to: 'green', ops, timeoutMs: 1000 };
  return { state, events, router, ops, options };
}

test('drains leases before starting the candidate, then switches once and checks live traffic again after drain', async () => {
  const { ops, options, state, events } = fixture();
  const observed = [];
  ops.readback = async () => {
    observed.push([state.active, events.at(-1)]);
    return ready(state.active);
  };
  assert.deepEqual(await cutover(options), { status: 'switched', slot: 'green', digest: digest.green, drained: true });
  assert.deepEqual(events, ['stop blue', 'finished 2', 'start green', 'route green', 'drain blue']);
  assert.deepEqual(observed, [['blue', undefined], ['green', 'route green'], ['green', 'drain blue']]);
  assert.deepEqual(state.consumers, [worker('green')]);
  await assert.rejects(cutover(options), { code: 'CUTOVER_BLOCKED' });
  assert.equal(events.length, 5);
});

test('supports a subsequent fully authorized return to blue', async () => {
  const { options, state, ops } = fixture();
  await cutover(options);
  ops.preflight = async (from, to) => {
    assert.deepEqual([from, to], ['green', 'blue']);
    return { ...state.gate, fromDigest: digest.green, toDigest: digest.blue };
  };
  const result = await cutover({ ...options, from: 'green', to: 'blue' });
  assert.deepEqual(result, { status: 'switched', slot: 'blue', digest: digest.blue, drained: true });
  assert.deepEqual(state.consumers, [worker('blue')]);
});

test('slow HTTP requests can finish on the retained backend', async () => {
  const { options, router, state } = fixture();
  router.drain = async () => false;
  assert.equal((await cutover(options)).drained, false);
  assert.equal(state.active, 'green');
  assert.deepEqual(state.consumers, [worker('green')]);
});

test('invalid approval, hold, storage or release evidence blocks before the first mutation', async () => {
  for (const patch of [
    { authorized: false }, { authorized: 'true' }, { hold: true }, { hold: undefined },
    { compatible: false }, { fromDigest: 'latest' }, { toDigest: digest.blue }, { toDigest: 'c'.repeat(64) },
  ]) {
    const { state, events, options } = fixture();
    Object.assign(state.gate, patch);
    await assert.rejects(cutover(options), { code: 'CUTOVER_BLOCKED' });
    assert.deepEqual(events, []);
  }
});

test('stale route, unavailable backend, unexpected listener or unknown consumer blocks handoff', async () => {
  for (const change of [
    f => { f.state.active = 'green'; },
    f => { f.ops.probe = async slot => ({ ...ready(slot), ready: slot !== 'green' }); },
    f => { f.ops.readback = async () => ready('green'); },
    f => { f.ops.readback = async () => { f.state.gate.hold = true; return ready('blue'); }; },
    f => { f.state.consumers.push(worker('green')); },
    f => { f.state.consumers[0].leases = -1; },
    f => { f.options.timeoutMs = 0; },
    f => { f.options.to = 'blue'; },
  ]) {
    const f = fixture();
    change(f);
    await assert.rejects(cutover(f.options), { code: 'CUTOVER_BLOCKED' });
    assert.deepEqual(f.events, []);
  }
});

test('a busy consumer can decline without surrendering any leases', async () => {
  const { options, state, ops, events } = fixture();
  ops.stop = async () => false;
  await assert.rejects(cutover(options), { code: 'CUTOVER_BLOCKED' });
  assert.deepEqual(state.consumers, [worker('blue', 2)]);
  assert.deepEqual(events, []);
});

test('rechecks immutable approval after leases drain and restores on a definitive start refusal', async () => {
  for (const mode of ['drift', 'hold', 'refusal']) {
    const { ops, state, options, events } = fixture();
    const stop = ops.stop;
    ops.stop = async (...args) => {
      await stop(...args);
      if (mode === 'drift') state.gate.fromDigest = 'c'.repeat(64);
      if (mode === 'hold') state.gate.hold = true;
      return true;
    };
    const start = ops.start;
    ops.start = async (...args) => args[0] === 'green' ? false : start(...args);
    await assert.rejects(cutover(options), { code: 'CUTOVER_ROLLED_BACK' });
    assert.deepEqual(events, ['stop blue', 'finished 2', 'start blue']);
    assert.deepEqual(state.consumers, [worker('blue')]);
    assert.equal(state.active, 'blue');
  }
});

test('a hold raised by the last candidate worker check prevents route publication', async () => {
  const { state, options, events, ops } = fixture();
  const workers = ops.workers;
  ops.workers = async () => {
    const snapshot = await workers();
    if (snapshot[0]?.slot === 'green') state.gate.hold = true;
    return snapshot;
  };
  await assert.rejects(cutover(options), { code: 'CUTOVER_ROLLED_BACK' });
  assert.deepEqual(events, ['stop blue', 'finished 2', 'start green', 'stop green', 'finished 0', 'start blue']);
  assert.equal(state.active, 'blue');
  assert.deepEqual(state.consumers, [worker('blue')]);
});

test('revocation during routed readback or drain restores the approved source before reporting', async () => {
  for (const phase of ['readback', 'drain', 'final']) {
    const { state, options, events, ops, router } = fixture();
    const drain = router.drain;
    router.drain = async (...args) => {
      if (phase === 'drain') state.gate.hold = true;
      return drain(...args);
    };
    ops.readback = async () => {
      if (state.active === 'green') {
        if (phase === 'readback') state.gate.authorized = false;
        if (phase === 'final' && events.includes('drain blue')) state.gate.toDigest = 'c'.repeat(64);
      }
      return ready(state.active);
    };
    await assert.rejects(cutover(options), { code: 'CUTOVER_ROLLED_BACK' });
    assert.equal(events.includes('drain blue'), phase !== 'readback');
    assert.deepEqual(events.slice(-4), ['route blue', 'stop green', 'finished 0', 'start blue']);
    assert.equal(state.active, 'blue');
    assert.deepEqual(state.consumers, [worker('blue')]);
  }
});

test('readback mismatch restores routing and drains candidate leases before restarting the old worker', async () => {
  const { state, options, events, ops } = fixture();
  ops.readback = async () => {
    if (state.active === 'green') state.consumers[0].leases = 3;
    return ready('blue');
  };
  await assert.rejects(cutover(options), { code: 'CUTOVER_ROLLED_BACK' });
  assert.deepEqual(events, [
    'stop blue', 'finished 2', 'start green', 'route green',
    'route blue', 'stop green', 'finished 3', 'start blue',
  ]);
  assert.equal(state.active, 'blue');
  assert.deepEqual(state.consumers, [worker('blue')]);
});

test('a second call on the same router never overlaps a handoff', async () => {
  const { options, ops, events } = fixture();
  const wait = Promise.withResolvers();
  const preflight = ops.preflight;
  ops.preflight = async (...args) => { await wait.promise; return preflight(...args); };
  const first = cutover(options);
  await assert.rejects(cutover(options), { code: 'CUTOVER_BUSY' });
  assert.deepEqual(events, []);
  wait.resolve();
  assert.equal((await first).status, 'switched');
});

test('lost mutation replies, stale consumers and failed recovery lock further attempts without competing starts', async () => {
  for (const change of [
    f => { f.ops.stop = async () => true; }, // still reports two leased jobs
    f => { f.ops.start = async () => undefined; },
    f => { f.router.switchTo = async () => { throw new Error('CAS lost'); }; },
    f => { f.options.timeoutMs = 20; f.ops.stop = () => new Promise(() => {}); },
    f => {
      f.ops.readback = async () => ready('blue');
      const stop = f.ops.stop;
      f.ops.stop = async (...args) => args[0] === 'green' ? false : stop(...args);
    },
    f => {
      const start = f.ops.start;
      f.ops.start = async (...args) => {
        await start(...args);
        f.state.consumers.push(worker('green'));
        return true;
      };
    },
  ]) {
    const f = fixture();
    change(f);
    await assert.rejects(cutover(f.options), { code: 'CUTOVER_RECOVERY_REQUIRED' });
    const events = [...f.events];
    assert.equal(events.includes('start blue'), false);
    await assert.rejects(cutover(f.options), { code: 'CUTOVER_RECOVERY_REQUIRED' });
    assert.deepEqual(f.events, events);
  }
});
