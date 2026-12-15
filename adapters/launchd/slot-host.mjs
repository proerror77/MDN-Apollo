// Run under a local supervisor with a private stdin pipe. The site module is
// trusted executable code, fixed at startup; it owns signed approvals, worker
// supervision, and Apollo's durable hold. Neither HTTP nor stdin supplies code.
import { lstatSync, mkdirSync, rmdirSync } from 'node:fs';
import { dirname, isAbsolute } from 'node:path';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import { cutover } from './slot-cutover.mjs';
import { startSlotRouter } from './slot-router.mjs';

// A supervisor may disconnect mid-transfer. The listener still owns the route.
process.stdout.on('error', () => process.stdin.pause());
const reply = result => {
  if (process.stdout.writable) process.stdout.write(JSON.stringify(result) + '\n');
};
const reject = code => reply({ status: 'error', code });

function checkPrivate(path, directory) {
  const stat = lstatSync(path);
  if (!isAbsolute(path) || !(directory ? stat.isDirectory() : stat.isFile()) ||
      stat.uid !== process.getuid() || (stat.mode & 0o077)) {
    throw new Error('Expected a private, owner-controlled path');
  }
}

async function host(config) {
  checkPrivate(dirname(config), true);
  checkPrivate(config, false);
  if (!config.endsWith('.mjs')) throw new Error('Expected a site module');
  const { routerOptions, createOps, timeoutMs = 10_000 } = await import(pathToFileURL(config));
  checkPrivate(dirname(routerOptions.statePath), true);
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > 2_147_483_647)
    throw new Error('Invalid deadline');

  // A crash or ambiguous worker mutation requires manual reconciliation.
  // Never reclaim a stale lock on a timer or by guessing process liveness.
  const lock = routerOptions.statePath + '.host-lock';
  mkdirSync(lock, { mode: 0o700 });
  let router, ops;
  try {
    ops = await createOps({ getOrigin: () => router.origin });
    for (const method of ['preflight', 'workers', 'probe', 'readback', 'stop', 'start']) {
      if (typeof ops?.[method] !== 'function') throw new Error('Missing site operation');
    }
    router = await startSlotRouter(routerOptions);
  } catch (error) {
    rmdirSync(lock);
    throw error;
  }

  let pending, closing = false, recoveryRequired = false;
  const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
  async function shutdown() {
    if (closing) return;
    closing = true;
    input.close();
    process.stdin.destroy();
    await pending;
    await router.close({ graceful: true });
    if (!recoveryRequired) rmdirSync(lock);
    reply({ status: 'closed', recoveryRequired });
  }
  function stop() {
    shutdown().catch(() => {
      process.exitCode = 1;
      reject('SHUTDOWN_FAILED');
    });
  }
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);

  // EOF disables commands, but losing a supervisor pipe alone must never
  // terminate the HTTP listener or discard an in-progress transfer.
  input.on('error', () => input.close());
  input.on('line', line => {
    if (closing) return;
    let command;
    try { command = JSON.parse(line); } catch { return reject('INVALID_COMMAND'); }
    if (command?.op === 'status' && Object.keys(command).length === 1) {
      let slot;
      try { slot = router.active(); } catch { return reject('CUTOVER_RECOVERY_REQUIRED'); }
      return reply({ status: 'status', slot, busy: !!pending, recoveryRequired });
    }
    if (command?.op === 'shutdown' && Object.keys(command).length === 1) return stop();
    if (command?.op !== 'switch' || Object.keys(command).length !== 3 ||
        !['blue', 'green'].includes(command.from) || !['blue', 'green'].includes(command.to) ||
        command.from === command.to) return reject('INVALID_COMMAND');
    if (pending) return reject('CUTOVER_BUSY');
    if (recoveryRequired) return reject('CUTOVER_RECOVERY_REQUIRED');
    pending = cutover({ router, ops, timeoutMs, from: command.from, to: command.to })
      .then(reply, error => {
        if (['CUTOVER_BLOCKED', 'CUTOVER_ROLLED_BACK', 'CUTOVER_BUSY'].includes(error.code))
          return reject(error.code);
        recoveryRequired = true;
        reject('CUTOVER_RECOVERY_REQUIRED');
      })
      .finally(() => { pending = undefined; });
  });
  reply({ status: 'listening', origin: router.origin, slot: router.active() });
}

try {
  if (process.argv.length !== 3) throw new Error('Expected one site module');
  await host(process.argv[2]);
} catch {
  process.exitCode = 1;
  reject('HOST_START_FAILED');
}
