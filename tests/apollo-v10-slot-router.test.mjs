import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { Agent, createServer, get, request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { text } from 'node:stream/consumers';
import { startSlotRouter } from '../adapters/launchd/slot-router.mjs';

async function setup(t, handler, options = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-slot-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const slots = {};
  for (const slot of ['blue', 'green']) {
    const server = createServer((req, res) => handler(slot, req, res));
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    slots[slot] = 'http://127.0.0.1:' + server.address().port;
    t.after(() => {
      server.close();
      server.closeAllConnections();
    });
  }
  const config = { port: 0, slots, statePath: join(dir, 'active.json'), ...options };
  const router = await startSlotRouter(config);
  t.after(() => router.close());
  return { config, router };
}

async function call(origin, path = '/', options = {}) {
  const req = request(origin + path, options);
  req.end(options.body);
  const [res] = await once(req, 'response');
  return { status: res.statusCode, body: await text(res), socket: req.socket };
}

test('SSE drains on its original slot, new requests switch, restart and rollback use durable state', { timeout: 8000 }, async t => {
  let stream;
  const { router, config } = await setup(t, (slot, req, res) => {
    if (req.url === '/events') {
      stream = res;
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write('data: ' + slot + '\n\n');
    } else res.end(slot);
  });
  const [events] = await once(get(router.origin + '/events'), 'response');
  assert.equal(events.headers['content-type'], 'text/event-stream');
  const chunks = events[Symbol.asyncIterator]();
  assert.equal((await chunks.next()).value.toString(), 'data: blue\n\n');
  const results = await Promise.allSettled([router.switchTo('green', 'blue'), router.switchTo('green', 'blue')]);
  assert.deepEqual(results.map(r => r.status), ['fulfilled', 'rejected']);
  assert.equal(router.active(), 'green');
  assert.equal((await call(router.origin)).body, 'green');
  assert.equal(await router.drain('blue', 20), false);
  const drain = router.drain('blue', 2000);
  stream.end('data: done\n\n');
  assert.equal((await chunks.next()).value.toString(), 'data: done\n\n');
  assert.equal((await chunks.next()).done, true);
  assert.equal(await drain, true);
  assert.equal(statSync(config.statePath).mode & 0o777, 0o600);
  await router.close();
  const restarted = await startSlotRouter(config);
  t.after(() => restarted.close());
  assert.equal((await call(restarted.origin)).body, 'green');
  await restarted.switchTo('blue', 'green');
  assert.equal((await call(restarted.origin)).body, 'blue');
  assert.equal(JSON.parse(readFileSync(config.statePath)).active, 'blue');
});

test('streaming POST stays pinned, preserves application headers and reuses the client socket across slots', { timeout: 8000 }, async t => {
  const first = Promise.withResolvers();
  const calls = [];
  const { router } = await setup(t, (slot, req, res) => {
    const record = { slot, url: req.url, headers: req.headers, body: '' };
    calls.push(record);
    req.on('data', chunk => {
      record.body += chunk;
      first.resolve();
    });
    req.on('end', () => res.end(slot));
  });
  const agent = new Agent({ keepAlive: true, maxSockets: 1 });
  t.after(() => agent.destroy());
  const headers = { host: 'application.internal', authorization: 'Bearer example', connection: 'keep-alive, x-hop', 'x-hop': 'omit' };
  const req = request(router.origin + '/actions?a=1%2F2', { method: 'POST', agent, headers });
  const response = once(req, 'response');
  req.write('first');
  await first.promise;
  await router.switchTo('green', 'blue');
  assert.equal(await router.drain('blue', 0), false);
  req.end(' second');
  const [res] = await response;
  assert.equal(await text(res), 'blue');
  const next = await call(router.origin, '/switchTo', { agent, method: 'POST', body: 'blue' });
  assert.equal(next.socket, req.socket);
  assert.equal(next.body, 'green');
  assert.equal(router.active(), 'green');
  assert.equal(calls[0].headers.host, headers.host);
  assert.equal(calls[0].headers.authorization, headers.authorization);
  assert.equal(calls[0].headers['x-hop'], undefined);
  assert.equal(calls[0].url, '/actions?a=1%2F2');
  assert.deepEqual(calls.map(c => [c.slot, c.body]), [['blue', 'first second'], ['green', 'blue']]);
});

test('backend errors and idle timeouts are bounded and never replay a write', { timeout: 8000 }, async t => {
  const calls = [];
  const { router } = await setup(t, (slot, req, res) => {
    calls.push([slot, req.url]);
    if (req.url === '/drop') req.socket.destroy();
    if (req.url === '/') res.end(slot);
  }, { upstreamTimeoutMs: 250 });
  const options = { method: 'POST', body: 'write' };
  assert.equal((await call(router.origin, '/drop', options)).status, 502);
  assert.equal((await call(router.origin, '/stall', options)).status, 504);
  assert.equal(await router.drain('blue', 1000), true);
  assert.equal(router.active(), 'blue');
  await router.switchTo('green', 'blue');
  assert.equal((await call(router.origin)).body, 'green');
  assert.deepEqual(calls, [['blue', '/drop'], ['blue', '/stall'], ['green', '/']]);
});

test('client disconnect tears down an open backend stream and releases the drain', { timeout: 8000 }, async t => {
  const closed = Promise.withResolvers();
  const { router } = await setup(t, (slot, req, res) => {
    res.once('close', closed.resolve);
    res.write(slot);
  });
  const [res] = await once(get(router.origin), 'response');
  await router.switchTo('green', 'blue');
  res.destroy();
  assert.equal(await router.drain('blue', 1000), true);
  await closed.promise;
});

test('invalid listeners, slot bindings and damaged state fail closed', { timeout: 8000 }, async t => {
  const { router, config } = await setup(t, (slot, req, res) => res.end(slot), { initial: 'green' });
  const { blue, green } = config.slots;
  assert.equal(router.active(), 'green');
  for (const invalid of ['https://127.0.0.1:81', 'http://localhost:81', 'http://127.0.0.1:81/api', 'http://127.0.0.1:65536', 'http://other.example:81']) {
    await assert.rejects(startSlotRouter({ ...config, slots: { blue, green: invalid } }), /loopback origin/);
  }
  await assert.rejects(startSlotRouter({ ...config, host: '0.0.0.0' }), /listener/);
  await assert.rejects(startSlotRouter({ ...config, slots: { blue, green: blue } }), /distinct/);
  await assert.rejects(startSlotRouter({ ...config, port: Number(new URL(blue).port) }), /distinct/);
  await assert.rejects(startSlotRouter({ ...config, slots: { blue: green, green: blue } }), /backends/);
  await assert.rejects(router.switchTo('blue', 'blue'), /changed/);
  await assert.rejects(router.switchTo('other', 'green'), /slot/);
  await assert.rejects(router.drain('green', -1), /timeout/);
  assert.equal((await call(router.origin)).body, 'green');
  writeFileSync(config.statePath, '{');
  await assert.rejects(router.switchTo('blue', 'green'), SyntaxError);
  assert.throws(() => router.active(), /unavailable/);
  assert.equal((await call(router.origin)).status, 503);
  await assert.rejects(startSlotRouter(config), SyntaxError);
});

test('a truncated stream terminates the response without substituting another slot', { timeout: 8000 }, async t => {
  const calls = [];
  let backend;
  const { router } = await setup(t, (slot, req, res) => {
    calls.push(slot);
    backend = res;
    res.write('partial');
  });
  const [res] = await once(get(router.origin), 'response');
  const body = text(res);
  await router.switchTo('green', 'blue');
  backend.destroy();
  await assert.rejects(body, { code: 'ECONNRESET' });
  assert.equal(await router.drain('blue', 1000), true);
  assert.deepEqual(calls, ['blue']);
});

for (const method of ['DELETE', 'OPTIONS']) {
  test('chunked ' + method + ' forwards the complete request exactly once', { timeout: 8000 }, async t => {
    const calls = [];
    const { router } = await setup(t, (slot, req, res) => {
      const record = { slot, method: req.method, body: '' };
      calls.push(record);
      req.on('data', chunk => { record.body += chunk; });
      req.on('end', () => res.end(record.body));
    });
    const req = request(router.origin + '/actions', { method, headers: { 'transfer-encoding': 'chunked' } });
    const response = once(req, 'response');
    req.write('normal ');
    req.end('action');
    const [res] = await response;
    const body = await text(res);
    assert.deepEqual(calls, [{ slot: 'blue', method, body: 'normal action' }]);
    assert.equal(res.statusCode, 200);
    assert.equal(body, 'normal action');
  });
}

test('unsupported transfer codings are refused before dispatch', { timeout: 8000 }, async t => {
  const calls = [];
  const { router } = await setup(t, (slot, req, res) => {
    calls.push(slot);
    res.end(slot);
  });
  const result = await call(router.origin, '/actions', {
    method: 'POST', headers: { 'transfer-encoding': 'gzip, chunked' }, body: 'action',
  });
  assert.equal(result.status, 400);
  assert.deepEqual(calls, []);
});

test('discarding the framing of a fixed-size body is refused before dispatch', { timeout: 8000 }, async t => {
  const calls = [];
  const { router } = await setup(t, (slot, req, res) => {
    calls.push(slot);
    res.end(slot);
  });
  const result = await call(router.origin, '/actions', {
    method: 'DELETE', headers: { 'content-length': '6', connection: 'content-length' }, body: 'action',
  });
  assert.equal(result.status, 400);
  assert.deepEqual(calls, []);
});
