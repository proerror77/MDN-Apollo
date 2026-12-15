// One local controller owns the router and both slots. The host adapter must
// enforce its installation lock and Apollo's signed recovery hold across restarts.
const busy = new WeakSet();
const held = new WeakSet();
const sha = /^[a-f0-9]{64}$/;
const slots = new Set(['blue', 'green']);

function error(code, message, cause) {
  return Object.assign(new Error(message, { cause }), { code });
}

function requireMatch(ok, message) {
  if (!ok) throw new Error(message);
}

function verifiedRelease(status, digest) {
  return status?.ready === true && status.digest === digest;
}

function oneWorker(workers, slot, digest) {
  return Array.isArray(workers) && workers.length === 1 &&
    workers[0]?.slot === slot && workers[0].digest === digest &&
    Number.isSafeInteger(workers[0].leases) && workers[0].leases >= 0;
}

// Bound one callback at a time. A lost reply to a mutation is ambiguous:
// never issue a competing start/stop on expiry, even if a probe looks healthy.
async function bounded(action, timeoutMs) {
  let timer;
  try {
    return await Promise.race([
      Promise.resolve().then(action),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('Slot operation timed out')), timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Opt-in handoff for already running HTTP backends sharing compatible storage.
 * ops.preflight(from,to) verifies signed immutable identities, authorization
 * (including restoration), hold status and compatibility in both directions.
 * probe(slot) is direct, readback(slot) must observe the public listener.
 * workers() enumerates ALL consumers including draining workers and their leases.
 * stop(slot,digest,timeoutMs) quiesces admissions and waits for all leases;
 * start(slot,digest,timeoutMs) must enforce exclusive consumption. Both return
 * true on completion, false ONLY on definitive refusal with no state change.
 * Both HTTP processes are retained, even after drain or failed readback.
 */
export async function cutover({ router, from, to, ops, timeoutMs = 10_000 }) {
  if (!router || !slots.has(from) || !slots.has(to) || from === to ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > 2_147_483_647 ||
      ['active', 'switchTo', 'drain'].some(name => typeof router[name] !== 'function') ||
      ['preflight', 'probe', 'workers', 'stop', 'start', 'readback'].some(name => typeof ops?.[name] !== 'function')) {
    throw error('CUTOVER_BLOCKED', 'Invalid handoff contract');
  }
  if (held.has(router)) throw error('CUTOVER_RECOVERY_REQUIRED', 'Reconcile the previous handoff before retrying');
  if (busy.has(router)) throw error('CUTOVER_BUSY', 'Another handoff is in progress');
  busy.add(router);
  try {
    return await transfer(router, from, to, ops, timeoutMs);
  } finally {
    busy.delete(router);
  }
}

async function transfer(router, from, to, ops, timeoutMs) {
  const call = action => bounded(action, timeoutMs);
  const workers = () => call(() => ops.workers());
  const checkRoute = slot => requireMatch(router.active() === slot, 'Unexpected active slot');
  const checkBackend = async (slot, digest) =>
    requireMatch(verifiedRelease(await call(() => ops.probe(slot)), digest), 'Backend identity or readiness changed');
  const checkLive = async (slot, digest) => {
    checkRoute(slot);
    requireMatch(verifiedRelease(await call(() => ops.readback(slot)), digest), 'Listener identity or readiness changed');
    requireMatch(oneWorker(await workers(), slot, digest), 'Consumer identity or exclusivity not verified');
    checkRoute(slot);
  };
  const gate = async () => {
    const state = await call(() => ops.preflight(from, to));
    requireMatch(state?.authorized === true && state.hold === false && state.compatible === true,
      'Signed approval, hold clearance and compatible storage are required');
    const { fromDigest, toDigest } = state;
    requireMatch(typeof fromDigest === 'string' && typeof toDigest === 'string' &&
      sha.test(fromDigest) && sha.test(toDigest) && fromDigest !== toDigest, 'Invalid release identities');
    return { fromDigest, toDigest };
  };
  let source, target;
  // Keep this as the last I/O before each forward mutation and success.
  // Probes, lease inspection and HTTP draining can outlive an approval.
  const confirm = async expectedSlot => {
    const state = await gate();
    requireMatch(state.fromDigest === source && state.toDigest === target, 'Approved release changed');
    checkRoute(expectedSlot);
  };
  const recovery = cause => {
    held.add(router);
    return error('CUTOVER_RECOVERY_REQUIRED', 'Handoff uncertain, preserve both slots for reconciliation', cause);
  };

  try {
    checkRoute(from);
    ({ fromDigest: source, toDigest: target } = await gate());
    await checkBackend(from, source);
    await checkLive(from, source);
    await checkBackend(to, target);
    await confirm(from);
  } catch (cause) {
    throw error('CUTOVER_BLOCKED', 'Preflight failed before handoff', cause);
  }

  let candidateStarted = false;
  let switched = false;
  let uncertain = false;
  const mutate = async (method, slot, digest) => {
    uncertain = true;
    const result = await call(() => ops[method](slot, digest, timeoutMs));
    requireMatch(typeof result === 'boolean', 'Unknown consumer transition');
    uncertain = false;
    return result;
  };
  const switchRoute = async (slot, expected) => {
    uncertain = true;
    await call(() => router.switchTo(slot, expected));
    checkRoute(slot);
    uncertain = false;
  };
  const drain = async slot => {
    // The old backend stays available for slow streams. Never kill a request.
    try {
      return await call(() => router.drain(slot, timeoutMs)) === true;
    } catch {
      return false;
    }
  };

  let stopped;
  try {
    stopped = await mutate('stop', from, source);
    if (!stopped) await checkLive(from, source);
  } catch (cause) {
    throw recovery(cause);
  }
  if (!stopped) throw error('CUTOVER_BLOCKED', 'Prior consumer did not drain');

  let drained;
  try {
    await checkBackend(to, target);
    const idle = await workers();
    requireMatch(Array.isArray(idle) && idle.length === 0, 'Prior consumer still present');
    await confirm(from);
    candidateStarted = await mutate('start', to, target);
    requireMatch(candidateStarted, 'Candidate start refused');
    await checkBackend(to, target);
    requireMatch(oneWorker(await workers(), to, target), 'Candidate is not the sole consumer');
    await confirm(from);
    await switchRoute(to, from);
    switched = true;
    await checkLive(to, target);
    await confirm(to);
    drained = await drain(from);
    await checkLive(to, target);
    await confirm(to);
  } catch (cause) {
    if (uncertain) throw recovery(cause);
    try {
      await checkBackend(from, source);
      checkRoute(switched ? to : from);
      if (switched) await switchRoute(from, to);
      if (candidateStarted) {
        requireMatch(oneWorker(await workers(), to, target), 'Unknown consumer before restoration');
        requireMatch(await mutate('stop', to, target), 'Candidate consumer did not drain');
      }
      const idle = await workers();
      requireMatch(Array.isArray(idle) && idle.length === 0, 'Unknown consumer remains');
      requireMatch(await mutate('start', from, source), 'Prior consumer restart refused');
      await checkLive(from, source);
    } catch (restoreError) {
      throw recovery(new AggregateError([cause, restoreError], 'Failed to verify prior release'));
    }
    throw error('CUTOVER_ROLLED_BACK', 'Handoff failed, prior listener and consumer verified', cause);
  }
  return { status: 'switched', slot: to, digest: target, drained };
}
