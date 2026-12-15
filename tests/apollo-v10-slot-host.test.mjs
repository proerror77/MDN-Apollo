import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const host = fileURLToPath(new URL('../adapters/launchd/slot-host.mjs', import.meta.url));
const digest = { blue: 'b'.repeat(64), green: 'a'.repeat(64) };

function launch(t, file) {
  const child = spawn(process.execPath, [host, file], { stdio: ['pipe', 'pipe', 'inherit'] });
  const exit = once(child, 'exit');
  t.after(() => { if (child.exitCode === null) child.kill('SIGKILL'); });
  const output = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  return {
    exit,
    disconnect() { child.stdout.destroy(); child.stdin.end(); },
    terminate() { child.kill('SIGTERM'); },
    send(command) { child.stdin.write(JSON.stringify(command) + '\n'); },
    async next() { return JSON.parse((await output.next()).value); },
  };
}

async function site(t) {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-host-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'site.mjs');
  const statePath = join(dir, 'route');
  const slots = {};
  const seen = [];
  const finish = {};
  for (const slot of ['blue', 'green']) {
    const server = createServer((req, res) => {
      if (req.url === '/health') return res.end(JSON.stringify({ digest: digest[slot], ready: true }));
      seen.push(req.url);
      if (req.url === '/stream') {
        res.write(slot);
        return server.once('finish-stream', () => res.end('-done'));
      }
      res.end(slot);
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    slots[slot] = 'http://127.0.0.1:' + server.address().port;
    t.after(() => { server.close(); server.closeAllConnections(); });
    finish[slot] = () => server.emit('finish-stream');
  }

  // A disposable local supervisor. Each command records exclusive ownership
  // separately from HTTP identity, which is read back over real sockets.
  writeFileSync(file, `
    import { appendFileSync, readFileSync } from 'node:fs';
    export const routerOptions = ${JSON.stringify({ port: 0, statePath, slots })};
    const digest = ${JSON.stringify(digest)};
    const mode = () => readFileSync(new URL('./mode', import.meta.url), 'utf8');
    const event = text => appendFileSync(new URL('./events', import.meta.url), text + '\\n');
    const probe = async origin => (await fetch(origin + '/health')).json();
    export function createOps({ getOrigin }) {
      let current = 'blue';
      return {
        preflight: (from, to) => ({
          fromDigest: digest[from], toDigest: digest[to], authorized: true,
          compatible: true, hold: mode() === 'hold',
        }),
        probe: slot => probe(routerOptions.slots[slot]),
        readback: async slot => {
          const result = await probe(getOrigin());
          if (mode() === 'rollback' && slot === 'green') throw new Error('private site detail');
          return result;
        },
        workers: () => current ? [{ slot: current, digest: digest[current], leases: 0 }] : [],
        stop(slot) {
          if (current !== slot) throw new Error('not the owner');
          event('stop ' + slot);
          current = null;
          return true;
        },
        start(slot) {
          if (current) throw new Error('concurrent workers');
          event('start ' + slot);
          current = slot;
          if (mode() === 'uncertain') throw new Error('lost worker reply');
          return true;
        },
      };
    }
  `, { mode: 0o600 });
  return {
    file, seen, finish, lock: statePath + '.host-lock',
    mode: value => writeFileSync(join(dir, 'mode'), value),
    events: () => readFileSync(join(dir, 'events'), 'utf8').trim().split('\n'),
  };
}

const transfer = { op: 'switch', from: 'blue', to: 'green' };

test('private host gates handoff, restores the sole worker and drains real traffic', { timeout: 20_000 }, async t => {
  const backend = await site(t);
  backend.mode('hold');
  const child = launch(t, backend.file);
  const { status, origin, slot } = await child.next();
  assert.equal(status, 'listening');
  assert.equal(slot, 'blue');
  const other = launch(t, backend.file);
  assert.equal((await other.next()).code, 'HOST_START_FAILED');
  assert.equal((await other.exit)[0], 1);
  child.send({ ...transfer, authorized: true });
  assert.equal((await child.next()).code, 'INVALID_COMMAND');
  child.send(transfer);
  assert.equal((await child.next()).code, 'CUTOVER_BLOCKED');
  backend.mode('rollback');
  child.send(transfer);
  assert.deepEqual(await child.next(), { status: 'error', code: 'CUTOVER_ROLLED_BACK' });
  assert.equal(await (await fetch(origin)).text(), 'blue');
  assert.deepEqual(backend.events(), ['stop blue', 'start green', 'stop green', 'start blue']);

  backend.mode('normal');
  const pinned = await fetch(origin + '/stream');
  child.send(transfer);
  child.send(transfer);
  assert.equal((await child.next()).code, 'CUTOVER_BUSY');
  const ids = [];
  for (;;) {
    const id = '/action/' + ids.length;
    ids.push(id);
    const response = await fetch(origin + id, { method: 'POST', body: id });
    assert.equal(response.status, 200);
    const owner = await response.text();
    if (owner === 'green') break;
    assert.equal(owner, 'blue');
  }
  child.send({ op: 'status' });
  assert.deepEqual(await child.next(), { status: 'status', slot: 'green', busy: true, recoveryRequired: false });
  backend.finish.blue();
  assert.equal(await pinned.text(), 'blue-done');
  assert.deepEqual(await child.next(), { status: 'switched', digest: digest.green, slot: 'green', drained: true });
  assert.deepEqual(backend.seen.filter(url => url.startsWith('/action/')), ids);
  assert.deepEqual(backend.events().slice(4), ['stop blue', 'start green']);

  const last = await fetch(origin + '/stream', { headers: { connection: 'close' } });
  child.send({ op: 'shutdown' });
  // Wait until the listener refuses fresh connections before ending the old stream.
  for (;;) {
    try { await (await fetch(origin, { headers: { connection: 'close' } })).text(); }
    catch { break; }
  }
  backend.finish.green();
  assert.equal(await last.text(), 'green-done');
  assert.deepEqual(await child.next(), { status: 'closed', recoveryRequired: false });
  assert.equal((await child.exit)[0], 0);
  assert.equal(existsSync(backend.lock), false);
});

test('host rejects shared config and retains its lock on ambiguous mutation', { timeout: 10_000 }, async t => {
  const backend = await site(t);
  chmodSync(backend.file, 0o644);
  const invalid = launch(t, backend.file);
  assert.deepEqual(await invalid.next(), { status: 'error', code: 'HOST_START_FAILED' });
  assert.equal((await invalid.exit)[0], 1);
  chmodSync(backend.file, 0o600);
  backend.mode('uncertain');
  const child = launch(t, backend.file);
  assert.equal((await child.next()).status, 'listening');
  for (let i = 0; i < 2; i++) {
    child.send(transfer);
    assert.equal((await child.next()).code, 'CUTOVER_RECOVERY_REQUIRED');
  }
  assert.deepEqual(backend.events(), ['stop blue', 'start green']);
  child.send({ op: 'shutdown' });
  assert.deepEqual(await child.next(), { status: 'closed', recoveryRequired: true });
  assert.equal((await child.exit)[0], 0);
  assert.equal(existsSync(backend.lock), true);
});

test('lost control pipes during drain leave the HTTP listener and new worker alive', { timeout: 15_000 }, async t => {
  const backend = await site(t);
  backend.mode('normal');
  const child = launch(t, backend.file);
  const { origin } = await child.next();
  const stream = await fetch(origin + '/stream', { headers: { connection: 'close' } });
  child.send(transfer);
  while (await (await fetch(origin)).text() === 'blue') { /* wait for publication */ }
  child.disconnect();
  backend.finish.blue();
  assert.equal(await stream.text(), 'blue-done');
  for (let i = 0; i < 10; i++) assert.equal(await (await fetch(origin)).text(), 'green');
  assert.deepEqual(backend.events(), ['stop blue', 'start green']);
  child.terminate();
  assert.equal((await child.exit)[0], 0);
  assert.equal(existsSync(backend.lock), false);
});
