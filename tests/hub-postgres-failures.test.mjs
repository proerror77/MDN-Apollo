import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { errorMonitor, once } from 'node:events';
import { createServer } from 'node:net';
import { test } from 'node:test';
import { setImmediate, setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { Client } from 'pg';
import { createApolloHubServer } from '../hub.mjs';
import { testDatabase, testRegistry } from './postgres.mjs';

const operatorToken = 'synthetic-hub-failure-test-token';
const run = promisify(execFile);

function testHub(t, db = testDatabase(t)) {
  const hub = createApolloHubServer({ ...db, operatorToken });
  t.after(async () => {
    if (hub.server.listening || hub.registry.pool) await hub.close();
  });
  return hub;
}

async function listen(t) {
  const sockets = new Set();
  const server = createServer(socket => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    socket.resume();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.close();
    for (const socket of sockets) socket.destroy();
  });
  return server.address().port;
}

for (const duringClose of [false, true]) {
  test(`a rejected webhook lookup ${duringClose ? 'during' : 'before'} shutdown preserves the event`, async t => {
    const db = testDatabase(t);
    const hub = testHub(t, db);
    const { port } = await hub.start(0);
    const pool = hub.registry.pool;
    const lookup = Promise.withResolvers();
    const messages = [];
    t.mock.method(console, 'error', (...args) => messages.push(args.join(' ')));
    t.mock.method(hub.registry, 'listWebhooks', () => lookup.promise);
    const freeze = await hub.registry.createFreeze({ reason: 'release review' });
    const closing = duringClose ? hub.close() : null;
    await setImmediate();
    lookup.reject(Object.assign(new Error('sensitive database details'), { code: 'ECONNRESET' }));
    if (closing) {
      await closing;
    } else {
      await setImmediate(); // A late flush must not be needed to handle a rejection.
      await hub.flushWebhooks();
      assert.equal((await fetch(`http://127.0.0.1:${port}/health`)).status, 200);
      const metrics = await fetch(`http://127.0.0.1:${port}/metrics`, {
        headers: { authorization: 'Bearer ' + operatorToken },
      });
      assert.match(await metrics.text(), /apollo_webhook_dispatch_errors_total 1\b/);
      await hub.close();
    }
    assert.equal(hub.counters.webhookDispatchErrors, 1);
    assert.equal(messages.length, 1);
    assert.match(messages[0], /webhook dispatch failed.*ECONNRESET/i);
    assert.doesNotMatch(messages[0], /sensitive database details/);
    assert.equal(hub.server.listening, false);
    assert.equal(pool.ended, true);
    const reader = await testRegistry(t, {}, db);
    const events = await reader.listEvents();
    assert.equal(events.length, 1);
    assert.equal(events[0].detail.id, freeze.id);
    assert.equal((await reader.verifyAuditChain({ full: true })).valid, true);
  });
}

test('the Hub replaces a terminated idle PostgreSQL connection', { timeout: 10_000 }, async t => {
  const db = testDatabase(t);
  const hub = testHub(t, db);
  const { port } = await hub.start(0);
  const pool = hub.registry.pool;
  const { rows: [{ pid }] } = await pool.query('SELECT pg_backend_pid() AS pid');
  assert.equal(pool.idleCount, 1);
  const messages = [];
  t.mock.method(console, 'error', (...args) => messages.push(args.join(' ')));
  const control = new Client({ connectionString: db.databaseUrl });
  await control.connect();
  try {
    // Only disconnect this test Hub's idle session, never any other test worker.
    const removed = new Promise(resolve => pool.once('remove', resolve));
    const { rows } = await control.query('SELECT pg_terminate_backend($1) AS ended', [pid]);
    assert.equal(rows[0].ended, true);
    await removed;
  } finally {
    await control.end();
  }
  assert.equal(messages.length, 1);
  assert.match(messages[0], /57P01/);
  assert.doesNotMatch(messages[0], /administrator command|terminating connection|\n/i);
  assert.equal((await fetch(`http://127.0.0.1:${port}/health`)).status, 200);
  const response = await fetch(`http://127.0.0.1:${port}/api/v1/freezes`, {
    headers: { authorization: 'Bearer ' + operatorToken },
  });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), []);
});

for (const runningQuery of [false, true]) {
  const timing = runningQuery ? 'during a blocked query' : 'between queries';
  test(`a terminated transaction ${timing} rejects without stopping the Hub`, { timeout: 15_000 }, async t => {
    const db = testDatabase(t);
    const hub = testHub(t, db);
    const { port } = await hub.start(0);
    const { registry } = hub;
    const messages = [];
    t.mock.method(console, 'error', (...args) => messages.push(args.join(' ')));
    const control = new Client({ connectionString: db.databaseUrl });
    await control.connect();
    let pid;
    try {
      const table = registry._t('fleet_freezes');
      if (runningQuery) {
        await control.query('BEGIN');
        await control.query(`LOCK TABLE ${table} IN ACCESS EXCLUSIVE MODE`);
      }
      const terminate = async () => {
        if (runningQuery) {
          // Wait for this session to block this specific query before terminating it.
          for (let i = 0; ; ++i) {
            const { rows } = await control.query(
              'SELECT pg_backend_pid() = ANY(pg_blocking_pids($1)) AS blocked', [pid]);
            if (rows[0].blocked) break;
            assert.ok(i < 200, 'transaction did not reach the lock');
            await delay(10);
          }
        }
        const { rows } = await control.query('SELECT pg_terminate_backend($1) AS ended', [pid]);
        assert.equal(rows[0].ended, true);
      };
      await assert.rejects(registry._withTx(async client => {
        pid = (await client.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;
        if (runningQuery) {
          await Promise.all([client.query(`SELECT * FROM ${table}`), terminate()]);
        } else {
          // Observe the disconnect without handling the client's error on its behalf.
          const disconnected = new Promise(resolve => client.once(errorMonitor, resolve));
          await terminate();
          await disconnected;
          await client.query('SELECT 1');
        }
      }), { code: '57P01' });
    } finally {
      await control.end();
    }
    assert.equal(messages.length, 1);
    assert.match(messages[0], /57P01/);
    assert.doesNotMatch(messages[0], /administrator command|terminating connection|\n/i);
    assert.equal((await fetch(`http://127.0.0.1:${port}/health`)).status, 200);
    assert.deepEqual(await registry.listFreezes(), []);
    assert.notEqual((await registry.pool.query('SELECT pg_backend_pid() AS pid')).rows[0].pid, pid);
  });
}

test('a failed rollback discards the connection and preserves the original error', async t => {
  const registry = await testRegistry(t);
  const original = new Error('original transaction error');
  const rollback = Object.assign(new Error('rollback details'), { code: 'ECONNRESET' });
  const messages = [];
  t.mock.method(console, 'error', (...args) => messages.push(args.join(' ')));
  let releasedWith;
  registry.pool.once('release', error => { releasedWith = error; });
  await assert.rejects(registry._withTx(async client => {
    const query = client.query.bind(client);
    t.mock.method(client, 'query', async (sql, ...args) => {
      if (sql === 'ROLLBACK') throw rollback;
      return query(sql, ...args);
    });
    throw original;
  }), error => error === original);
  assert.equal(releasedWith, rollback);
  assert.equal(registry.pool.idleCount, 0);
  assert.equal(await registry.ping(), true);
  assert.equal(messages.length, 1);
  assert.match(messages[0], /ECONNRESET/);
  assert.doesNotMatch(messages[0], /rollback details|original transaction error/);
});

test('a server error after listening logs only its code and keeps the Hub available', async t => {
  const hub = testHub(t);
  const { port } = await hub.start(0);
  const messages = [];
  t.mock.method(console, 'error', (...args) => messages.push(args.join(' ')));
  hub.server.emit('error', Object.assign(new Error('sensitive details'), { code: 'EMFILE' }));
  assert.equal(messages.length, 1);
  assert.match(messages[0], /EMFILE/);
  assert.doesNotMatch(messages[0], /sensitive details|\n/);
  hub.server.emit('error', Object.assign(new Error('sensitive details'), { code: 'ERR\nprivate' }));
  assert.equal(messages.length, 2);
  assert.match(messages[1], /UNKNOWN/);
  assert.doesNotMatch(messages[1], /sensitive details|private|\n/);
  assert.equal((await fetch(`http://127.0.0.1:${port}/health`)).status, 200);
});

test('shutdown releases listener and pool even if the reconciler fails to stop', async t => {
  const hub = testHub(t);
  await hub.start(0);
  const pool = hub.registry.pool;
  const stop = t.mock.method(hub.reconciler, 'stop', async () => { throw new Error('stop failed'); });
  await assert.rejects(hub.close(), /stop failed/);
  stop.mock.restore();
  assert.equal(hub.server.listening, false);
  assert.equal(pool.ended, true);
});

for (const bind of [false, true]) {
  test(`Hub releases the pool after a failed ${bind ? 'bind' : 'initialization'}`, async t => {
    const hub = testHub(t);
    const port = bind ? await listen(t) : 0;
    const initialize = hub.registry.initialize.bind(hub.registry);
    let pool;
    t.mock.method(hub.registry, 'initialize', async () => {
      await initialize();
      pool = hub.registry.pool;
      if (!bind) throw new Error('initialization failed');
    });
    await assert.rejects(hub.start(port), bind ? { code: 'EADDRINUSE' } : /initialization failed/);
    assert.equal(hub.server.listening, false);
    assert.equal(pool.ended, true);
    assert.equal(hub.registry.pool, null);
  });
}

async function failsWithinDeadline(args, databaseUrl, expected) {
  await assert.rejects(run(process.execPath, args, {
    env: { APOLLO_DATABASE_URL: databaseUrl, APOLLO_OPERATOR_TOKEN: operatorToken },
    timeout: 15_000,
  }), error => {
    assert.equal(error.killed, false, 'the CLI must time out without being killed');
    assert.equal(error.code, 1);
    assert.match(error.stderr, expected);
    assert.ok(!error.stderr.includes(databaseUrl));
    return true;
  });
}

test('the Hub exits when a PostgreSQL endpoint accepts TCP but never answers', async t => {
  const port = await listen(t);
  await failsWithinDeadline(['hub.mjs', '--port=0'], `postgres://postgres@127.0.0.1:${port}/test`,
    /PostgreSQL connection timed out/i);
});

test('fleet CLI exits when another session prevents a schema change', async t => {
  const db = testDatabase(t);
  const registry = await testRegistry(t, {}, db);
  const client = await registry.pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`LOCK TABLE ${registry._t('fleet_installations')} IN ACCESS SHARE MODE`);
    await failsWithinDeadline(['fleet.mjs', 'status', '--pg-schema', db.pgSchema], db.databaseUrl,
      /timed out waiting for a PostgreSQL schema lock/i);
  } finally {
    await client.query('ROLLBACK');
    client.release();
  }
  assert.equal(await registry.ping(), true);
});

test('pool waiters can outlast the connection deadline and schema lock limits stay local', async t => {
  const registry = await testRegistry(t, { poolMax: 2 });
  const first = await registry.pool.connect();
  const second = await registry.pool.connect();
  let result;
  try {
    assert.equal((await first.query('SHOW lock_timeout')).rows[0].lock_timeout,
      (await second.query('SHOW lock_timeout')).rows[0].lock_timeout);
    result = registry.ping().catch(error => error);
    await delay(5_250);
    assert.equal(registry.pool.waitingCount, 1);
  } finally {
    first.release();
    second.release();
  }
  assert.equal(await result, true);
});
