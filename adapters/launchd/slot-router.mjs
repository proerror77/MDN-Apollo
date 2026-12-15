// The controller owns this loopback listener and a private state path. No HTTP
// endpoint changes routing. Readiness and Worker ownership belong to the caller.
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { closeSync, fsyncSync, lstatSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { dirname, isAbsolute } from 'node:path';

function checkSlot(slot) {
  if (slot !== 'blue' && slot !== 'green') throw new Error('Expected blue or green slot');
  return slot;
}

function backendPort(value) {
  const match = typeof value === 'string' && /^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})\/?$/.exec(value);
  if (!match || Number(match[1]) > 65535) throw new Error('Expected an explicit HTTP loopback origin');
  return Number(match[1]);
}

function readState(path, ports) {
  const stat = lstatSync(path, { throwIfNoEntry: false });
  if (!stat) return null;
  if (!stat.isFile() || stat.size > 1024) throw new Error('Invalid slot state file');
  const state = JSON.parse(readFileSync(path, 'utf8'));
  if (state?.version !== 1 || state.blue !== ports.blue || state.green !== ports.green)
    throw new Error('Slot state does not match configured backends');
  return checkSlot(state.active);
}

// Keep compare, atomic publication and update of the in-process pointer in a
// single event-loop turn. A request can never observe a half-committed route.
function persist(path, ports, active) {
  const temp = path + '.' + randomUUID() + '.tmp';
  const fd = openSync(temp, 'wx', 0o600);
  try {
    try {
      writeFileSync(fd, JSON.stringify({ version: 1, ...ports, active }) + '\n');
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(temp, path);
  } catch (error) {
    unlinkSync(temp);
    throw error;
  }
  const dir = openSync(dirname(path), 'r');
  try { fsyncSync(dir); } finally { closeSync(dir); }
}

function endToEnd(headers) {
  const result = { ...headers };
  const tokens = (headers.connection ?? '').split(',').map(s => s.trim().toLowerCase());
  for (const name of ['connection', 'keep-alive', 'proxy-connection', 'proxy-authorization', 'proxy-authenticate',
    'upgrade', 'te', 'trailer', 'transfer-encoding', 'expect', ...tokens]) delete result[name];
  return result;
}

function proxy(req, res, port, timeoutMs, release) {
  let upstream;
  let reply;
  function fail(status) {
    if (res.destroyed || res.writableEnded) return;
    req.unpipe(upstream);
    req.resume();
    if (res.headersSent) res.destroy();
    else res.writeHead(status, { connection: 'close' }).end();
    upstream?.destroy();
  }

  // Count even slow uploads and responses until the downstream ends. On a
  // disconnected client tear down its backend stream, never replay the call.
  res.once('close', () => {
    reply?.destroy();
    upstream?.destroy();
    release();
  });
  req.once('error', () => res.destroy());
  const headers = endToEnd(req.headers);
  if (!req.url.startsWith('/') || !headers.host || headers.authorization !== req.headers.authorization)
    return fail(400);
  if (headers['content-length'] !== req.headers['content-length']) return fail(400);
  const coding = req.headers['transfer-encoding'];
  if (coding !== undefined) {
    if (coding.trim().toLowerCase() !== 'chunked' || headers['content-length'] !== undefined) return fail(400);
    // Node decodes incoming chunks but won't default to chunked output for
    // methods such as DELETE and OPTIONS. Frame the forwarded stream explicitly.
    headers['transfer-encoding'] = 'chunked';
  }
  try {
    upstream = request({
      hostname: '127.0.0.1', port, path: req.url, method: req.method, headers, agent: false,
    }, response => {
      reply = response;
      response.once('error', () => res.destroy());
      res.writeHead(response.statusCode, endToEnd(response.headers));
      res.flushHeaders();
      response.pipe(res);
    });
    upstream.once('error', () => fail(502));
    upstream.setTimeout(timeoutMs, () => fail(504));
    req.pipe(upstream);
  } catch {
    fail(502);
  }
}

function boundedMs(value) {
  return Number.isInteger(value) && value >= 0 && value <= 2_147_483_647;
}

export async function startSlotRouter({
  host = '127.0.0.1', port, slots, statePath, initial = 'blue', upstreamTimeoutMs = 120_000,
}) {
  if (host !== '127.0.0.1' || !Number.isInteger(port) || port < 0 || port > 65535)
    throw new Error('Expected a loopback listener and numeric port');
  if (!isAbsolute(statePath) || !boundedMs(upstreamTimeoutMs) || !upstreamTimeoutMs)
    throw new Error('Expected absolute state path and bounded positive timeout');
  const ports = { blue: backendPort(slots.blue), green: backendPort(slots.green) };
  if (ports.blue === ports.green || Object.values(ports).includes(port))
    throw new Error('Listener and backend ports must be distinct');

  checkSlot(initial);
  let current = readState(statePath, ports);
  const inFlight = { blue: 0, green: 0 };
  const waiters = { blue: new Set(), green: new Set() };
  let ready = false;
  const server = createServer((req, res) => {
    if (!ready) return res.writeHead(503, { connection: 'close' }).end();
    const slot = current;
    inFlight[slot]++;
    proxy(req, res, ports[slot], upstreamTimeoutMs, () => {
      if (--inFlight[slot] === 0) for (const finish of waiters[slot]) finish(true);
    });
  });
  server.listen(port, host);
  await once(server, 'listening');
  const bound = server.address().port;
  try {
    if (Object.values(ports).includes(bound)) throw new Error('Listener overlaps a backend');
    if (current === null) {
      persist(statePath, ports, initial);
      current = initial;
    }
    ready = true;
  } catch (error) {
    server.close();
    throw error;
  }

  return {
    origin: 'http://' + host + ':' + bound,
    active() {
      if (!ready) throw new Error('Slot router unavailable');
      return current;
    },
    async switchTo(slot, expectedCurrent) {
      checkSlot(slot);
      if (!ready || current !== checkSlot(expectedCurrent)) throw new Error('Slot changed or router unavailable');
      try {
        if (readState(statePath, ports) !== current) throw new Error('Slot state changed outside controller');
        if (slot !== current) persist(statePath, ports, slot);
        current = slot;
        return current;
      } catch (error) {
        // Including an uncertain directory sync after rename. Do not serve two
        // conflicting notions of the active slot. Restart from verified state.
        ready = false;
        throw error;
      }
    },
    async drain(slot, timeoutMs) {
      checkSlot(slot);
      if (!boundedMs(timeoutMs)) throw new Error('Invalid drain timeout');
      if (!inFlight[slot]) return true;
      if (!timeoutMs) return false;
      return new Promise(resolve => {
        const finish = result => {
          clearTimeout(timer);
          waiters[slot].delete(finish);
          resolve(result);
        };
        const timer = setTimeout(finish, timeoutMs, false);
        waiters[slot].add(finish);
      });
    },
    async close({ graceful = false } = {}) {
      if (!server.listening) return;
      ready = false;
      const closed = once(server, 'close');
      server.close();
      if (!graceful) server.closeAllConnections();
      await closed;
    },
  };
}
