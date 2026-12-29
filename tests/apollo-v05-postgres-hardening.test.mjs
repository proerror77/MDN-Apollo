import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { FleetRegistry } from '../fleet.mjs';
import { buildFleetReport } from '../fleet-report.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { assertSafeWebhookUrl, isBlockedIp } from '../observability.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { pruneArchiveCache, reconcileOnce } from '../spoke.mjs';
import { migrateSqliteToPostgres } from '../scripts/migrate-sqlite-to-pg.mjs';

const sha = s => createHash('sha256').update(s).digest('hex');

test('Apollo v0.5.0: 100% hash-chained audit log coverage (zero unhashed fleet_events)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mdn-apollo-v05-audit-'));
  const dbPath = join(dir, 'fleet.sqlite');
  const reg = new FleetRegistry(dbPath);
  try {
    const pubKp = generateKeyPairSync('ed25519');
    const pubPub = pubKp.publicKey.export({ type: 'spki', format: 'pem' });
    const spokeKp = generateKeyPairSync('ed25519');
    const spokePub = spokeKp.publicKey.export({ type: 'spki', format: 'pem' });
    const spokePriv = spokeKp.privateKey.export({ type: 'pkcs8', format: 'pem' });
    const spokeKp2 = generateKeyPairSync('ed25519');
    const spokePub2 = spokeKp2.publicKey.export({ type: 'spki', format: 'pem' });

    const d1 = sha('audit-rel-1');
    const d2 = sha('audit-rel-2');

    reg.addPublisherKey({ keyId: 'k1', publicKeyPem: pubPub, actor: 'sec' });
    reg.registerRelease({ archiveDigest: d1, solution: 'eigos', solutionVersion: '0.1.0', channel: 'dev' });
    reg.registerRelease({ archiveDigest: d2, solution: 'eigos', solutionVersion: '0.2.0', channel: 'dev' });
    reg.registerInstallation({
      installationId: 'inst-1',
      customer: 'acme',
      stage: 'prod',
      channel: 'dev',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '0.1.0',
      desiredArchiveDigest: d1,
      publicKeyPem: spokePub,
    });
    reg.setDesired({ installationId: 'inst-1', desiredSolutionVersion: '0.2.0', desiredArchiveDigest: d2 });
    reg.setMaintenanceWindow('inst-1', { daysOfWeek: [0, 1, 2, 3, 4, 5, 6], startHour: 0, startMinute: 0, durationMinutes: 1440 });
    reg.setDesiredOverlay({ installationId: 'inst-1', overlayDigest: sha('ov-1'), overlayConfigDigest: sha('ov-cfg-1') });
    reg.pause('inst-1', 'maintenance');
    reg.resume('inst-1');
    const freeze = reg.createFreeze({ scope: 'customer:acme', reason: 'year end', createdBy: 'ops' });
    reg.liftFreeze(freeze.id);
    const cr = reg.createChangeRequest({ installationId: 'inst-1', archiveDigest: d2, reason: 'upgrade', requestedBy: 'alice' });
    reg.approveChangeRequest(cr.id, { approver: 'bob', comment: 'lgtm' });
    reg.recallRelease({ archiveDigest: d1, reason: 'bug', actor: 'sec' });
    reg.clearRecall(d1);
    reg.rotateSpokeKey('inst-1', { nextPublicKeyPem: spokePub2, actor: 'sec' });
    reg.rotateSpokeKey('inst-1', { promote: true, actor: 'sec' });
    const hook = reg.registerWebhook({ url: 'https://hooks.example.com/apollo', events: ['*'], secret: 's3cr3t-webhook-1234', actor: 'sec' });
    reg.deleteWebhook(hook.id, { actor: 'sec' });
    reg.revokePublisherKey('k1', { reason: 'rotated', actor: 'sec' });

    const report = buildFleetReport({
      installationId: 'inst-1',
      customer: 'acme',
      stage: 'prod',
      solution: 'eigos',
      solutionVersion: '0.2.0',
      archiveDigest: d2,
      healthStatus: 'healthy',
      privateKeyPem: spokeKp2.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    });
    reg.ingestReport(report);

    const d3 = sha('audit-rel-3');
    reg.registerRelease({ archiveDigest: d3, solution: 'eigos', solutionVersion: '0.3.0', channel: 'dev' });
    const wave = reg.createWave({ solution: 'eigos', solutionVersion: '0.3.0', archiveDigest: d3, channel: 'dev', batchSizes: [1] });
    reg.haltWave(wave.id, 'manual stop');

    // Assert literally ZERO unhashed rows exist in fleet_events!
    const unhashed = reg.db.prepare('SELECT COUNT(*) AS c FROM fleet_events WHERE event_hash IS NULL OR prev_hash IS NULL').get().c;
    assert.equal(unhashed, 0, 'Every single fleet_events row must carry prev_hash and event_hash');
    const total = reg.db.prepare('SELECT COUNT(*) AS c FROM fleet_events').get().c;
    assert.ok(total >= 18, `Expected >= 18 hashed audit events, got ${total}`);
    const verified = reg.verifyAuditChain();
    assert.equal(verified.valid, true);
    assert.equal(verified.checked, total);
    // Keep reference so unused warning never triggers
    assert.ok(spokePriv);
  } finally {
    reg.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Apollo v0.5.0: DNS-pinned SSRF protection blocks metadata, RFC1918, CGNAT, and IPv4-mapped IPv6 targets', async () => {
  // Direct IP classifier checks
  for (const blocked of [
    '127.0.0.1',
    '10.0.0.1',
    '172.16.4.5',
    '192.168.1.10',
    '169.254.169.254',
    '100.64.0.1',
    '0.0.0.0',
    '::1',
    'fe80::1',
    'fc00::1',
    'fd12:3456::1',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
    '::ffff:10.0.0.8',
  ]) {
    assert.equal(isBlockedIp(blocked), true, `Expected ${blocked} to be blocked`);
  }
  assert.equal(isBlockedIp('93.184.216.34'), false);
  assert.equal(isBlockedIp('2606:2800:220:1:248:1893:25c8:1946'), false);

  // DNS rebinding / metadata resolution blocked via custom lookupFn
  await assert.rejects(
    () => assertSafeWebhookUrl('https://evil-metadata.example.com/hook', {
      lookupFn: async () => [{ address: '169.254.169.254', family: 4 }],
    }),
    /blocked private\/metadata IP/i,
  );
  await assert.rejects(
    () => assertSafeWebhookUrl('https://dual-stack-sneak.example.com/hook', {
      lookupFn: async () => [
        { address: '93.184.216.34', family: 4 },
        { address: '::ffff:10.0.0.2', family: 6 },
      ],
    }),
    /blocked private\/metadata IP/i,
  );

  // Public DNS resolution succeeds
  const safe = await assertSafeWebhookUrl('https://hooks.example.com/apollo', {
    lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
  });
  assert.equal(safe, 'https://hooks.example.com/apollo');

  // Loopback blocked by default, permitted when allowLoopback: true
  await assert.rejects(
    () => assertSafeWebhookUrl('http://127.0.0.1:9999/hook'),
    /loopback|private|https/i,
  );
  const loop = await assertSafeWebhookUrl('http://127.0.0.1:9999/hook', { allowLoopback: true });
  assert.equal(loop, 'http://127.0.0.1:9999/hook');
});

test('Apollo v0.5.0: Zero-downtime Spoke dual-key rotation + Spoke archive cache GC', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'mdn-apollo-v05-rot-'));
  let hub;
  t.after(async () => {
    if (hub) await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  // 1. Archive cache GC test
  const cacheDir = join(dir, 'cache');
  mkdirSync(cacheDir, { recursive: true });
  const digests = [1, 2, 3, 4, 5].map(n => sha(`archive-${n}`));
  const baseMs = Date.now() - 60_000;
  for (let i = 0; i < digests.length; i++) {
    const fp = join(cacheDir, `${digests[i]}.tar.gz`);
    writeFileSync(fp, `archive-${i + 1}`);
    const ts = new Date(baseMs + i * 5_000);
    utimesSync(fp, ts, ts);
  }
  // Keep digest[0] (explicitly pinned even though oldest) + digest[4] (active), max 3 files total
  const removed = pruneArchiveCache(cacheDir, [digests[0], digests[4]], 3);
  assert.equal(removed.length, 2);
  assert.equal(existsSync(join(cacheDir, `${digests[0]}.tar.gz`)), true, 'Pinned older digest must be preserved');
  assert.equal(existsSync(join(cacheDir, `${digests[4]}.tar.gz`)), true, 'Active digest must be preserved');
  assert.equal(existsSync(join(cacheDir, `${digests[3]}.tar.gz`)), true, 'Newest non-pinned digest kept within cap');
  assert.equal(existsSync(join(cacheDir, `${digests[1]}.tar.gz`)), false, 'Oldest unpinned digest evicted');
  assert.equal(existsSync(join(cacheDir, `${digests[2]}.tar.gz`)), false, 'Second oldest unpinned digest evicted');

  // 2. Spoke dual-key rotation E2E over live Hub
  const dbPath = join(dir, 'fleet.sqlite');
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });
  const dRel = sha('eigos-0.5.0-payload');
  writeFileSync(join(artifactDir, `${dRel}.tar.gz`), 'eigos-0.5.0-payload');

  const kpOld = generateKeyPairSync('ed25519');
  const oldPriv = kpOld.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const oldPub = kpOld.publicKey.export({ type: 'spki', format: 'pem' });
  const kpNew = generateKeyPairSync('ed25519');
  const newPriv = kpNew.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const newPub = kpNew.publicKey.export({ type: 'spki', format: 'pem' });

  const adminToken = 'v05-admin-secret-token-0123456789';
  hub = createApolloHubServer({ dbPath, artifactDir, operatorToken: adminToken });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;
  const adminFetch = async (path, init = {}) => {
    const res = await fetch(`${hubUrl}${path}`, {
      ...init,
      headers: { authorization: `Bearer ${adminToken}`, 'content-type': 'application/json', ...(init.headers || {}) },
    });
    return { status: res.status, body: await res.json() };
  };

  await adminFetch('/api/v1/releases', {
    method: 'POST',
    body: JSON.stringify({ archiveDigest: dRel, solution: 'eigos', solutionVersion: '0.5.0', channel: 'release' }),
  });
  await adminFetch('/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'spoke-rot',
      customer: 'acme',
      stage: 'prod',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '0.5.0',
      desiredArchiveDigest: dRel,
      publicKeyPem: oldPub,
    }),
  });

  // Stage secondary key (rotation window open)
  const stageRes = await adminFetch('/api/v1/installations/spoke-rot/rotate-key', {
    method: 'POST',
    body: JSON.stringify({ nextPublicKeyPem: newPub }),
  });
  assert.equal(stageRes.status, 200);
  assert.equal(stageRes.body.spokeKeyRotationInProgress, true);

  const sendHeartbeat = async (privPem) => {
    const report = buildFleetReport({
      installationId: 'spoke-rot',
      customer: 'acme',
      stage: 'prod',
      solution: 'eigos',
      solutionVersion: '0.5.0',
      archiveDigest: dRel,
      healthStatus: 'healthy',
      privateKeyPem: privPem,
    });
    const res = await fetch(`${hubUrl}/spoke/v1/heartbeat`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(report),
    });
    return res.status;
  };

  // During dual-key window, BOTH old key and new key succeed!
  assert.equal(await sendHeartbeat(oldPriv), 200);
  assert.equal(await sendHeartbeat(newPriv), 200);

  // Promote new key and drop old key
  const promoteRes = await adminFetch('/api/v1/installations/spoke-rot/rotate-key', {
    method: 'POST',
    body: JSON.stringify({ promote: true }),
  });
  assert.equal(promoteRes.status, 200);
  assert.equal(promoteRes.body.spokeKeyRotationInProgress, false);

  // Old key is now rejected (401), new key continues working (200)
  assert.equal(await sendHeartbeat(oldPriv), 401);
  assert.equal(await sendHeartbeat(newPriv), 200);
});

const pgDatabaseUrl = process.env.APOLLO_TEST_DATABASE_URL ?? null;

test('Apollo v0.5.0: PostgreSQL 17 HA Multi-Hub (shared schema, lease failover, Spoke pull, webhooks, audit chain) + SQLite->PG migration', {
  skip: !pgDatabaseUrl ? 'APOLLO_TEST_DATABASE_URL not set (runs against postgres:17 in CI)' : false,
}, async t => {
  const dir = mkdtempSync(join(tmpdir(), 'mdn-apollo-v05-pg-'));
  const schemaHa = `apollo_ha_${randomUUID().slice(0, 8)}`;
  const schemaMig = `apollo_mig_${randomUUID().slice(0, 8)}`;
  let hubA;
  let hubB;
  let webhookSrv;
  let pgAdmin;

  t.after(async () => {
    if (hubA) await hubA.close();
    if (hubB) await hubB.close();
    if (webhookSrv) {
      webhookSrv.closeAllConnections?.();
      await new Promise(r => webhookSrv.close(r));
    }
    try {
      const { default: pg } = await import('pg');
      pgAdmin = new pg.Pool({ connectionString: pgDatabaseUrl });
      await pgAdmin.query(`DROP SCHEMA IF EXISTS "${schemaHa}" CASCADE`);
      await pgAdmin.query(`DROP SCHEMA IF EXISTS "${schemaMig}" CASCADE`);
      await pgAdmin.end();
    } catch {}
    rmSync(dir, { recursive: true, force: true });
  });

  const artifactDir = join(dir, 'artifacts');
  const cacheDir = join(dir, 'cache');
  mkdirSync(artifactDir, { recursive: true });
  mkdirSync(cacheDir, { recursive: true });

  const dRel = sha('pg-eigos-0.5.0');
  writeFileSync(join(artifactDir, `${dRel}.tar.gz`), 'pg-eigos-0.5.0');

  const pubKp = generateKeyPairSync('ed25519');
  const pubPriv = pubKp.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pubPub = pubKp.publicKey.export({ type: 'spki', format: 'pem' });
  const spokeKp = generateKeyPairSync('ed25519');
  const spokePriv = spokeKp.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const spokePub = spokeKp.publicKey.export({ type: 'spki', format: 'pem' });

  // Local webhook receiver
  const receivedHooks = [];
  webhookSrv = createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      receivedHooks.push({
        event: req.headers['x-apollo-event'],
        sig: req.headers['x-apollo-signature'],
        body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
      });
      res.writeHead(200);
      res.end('ok');
    });
  });
  await new Promise(r => webhookSrv.listen(0, '127.0.0.1', r));
  const hookUrl = `http://127.0.0.1:${webhookSrv.address().port}/hook`;

  let fakeNowMs = Date.parse('2026-12-01T10:00:00Z');
  const nowFn = () => new Date(fakeNowMs);
  const adminToken = 'pg-ha-admin-token-0123456789abcdef';

  // Start TWO concurrent Apollo Hub instances sharing one PostgreSQL 17 schema
  hubA = createApolloHubServer({
    databaseUrl: pgDatabaseUrl,
    pgSchema: schemaHa,
    hubId: 'hub-a',
    leaseTtlMs: 30_000,
    artifactDir,
    operatorToken: adminToken,
    publisherPublicKeys: pubPub,
    allowLoopbackWebhooks: true,
    nowFn,
  });
  hubB = createApolloHubServer({
    databaseUrl: pgDatabaseUrl,
    pgSchema: schemaHa,
    hubId: 'hub-b',
    leaseTtlMs: 30_000,
    artifactDir,
    operatorToken: adminToken,
    publisherPublicKeys: pubPub,
    allowLoopbackWebhooks: true,
    nowFn,
  });
  const addrA = await hubA.start(0, '127.0.0.1');
  const addrB = await hubB.start(0, '127.0.0.1');
  const urlA = `http://127.0.0.1:${addrA.port}`;
  const urlB = `http://127.0.0.1:${addrB.port}`;

  const fetchHub = async (base, path, init = {}) => {
    const res = await fetch(`${base}${path}`, {
      ...init,
      headers: { authorization: `Bearer ${adminToken}`, 'content-type': 'application/json', ...(init.headers || {}) },
    });
    return { status: res.status, body: await res.json() };
  };

  // Health confirms postgresql backend
  const healthA = await fetchHub(urlA, '/health');
  assert.equal(healthA.body.storageBackend, 'postgresql');
  assert.equal(healthA.body.hubId, 'hub-a');

  // Register webhook on Hub A, release on Hub A, read back on Hub B!
  const whRes = await fetchHub(urlA, '/api/v1/webhooks', {
    method: 'POST',
    body: JSON.stringify({ url: hookUrl, events: ['recall', 'registered'], secret: 'pg-webhook-secret-12345' }),
  });
  assert.equal(whRes.status, 201);

  const relMeta = { archiveDigest: dRel, solution: 'eigos', solutionVersion: '0.5.0', channel: 'release' };
  const relRes = await fetchHub(urlA, '/api/v1/releases', {
    method: 'POST',
    body: JSON.stringify({
      ...relMeta,
      signatureEnvelope: signReleaseAttestation({ ...relMeta, signedAt: nowFn().toISOString() }, pubPriv, 'ci'),
    }),
  });
  assert.equal(relRes.status, 201);

  const instRes = await fetchHub(urlA, '/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'pg-cust-1',
      customer: 'enterprise-1',
      stage: 'prod',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '0.5.0',
      desiredArchiveDigest: dRel,
      publicKeyPem: spokePub,
    }),
  });
  assert.equal(instRes.status, 201);
  await hubA.flushWebhooks();
  assert.ok(receivedHooks.some(h => h.event === 'registered'));

  // Verify Hub B immediately sees the installation & release written via Hub A
  const ovB = await fetchHub(urlB, '/api/v1/overview');
  assert.equal(ovB.status, 200);
  assert.equal(ovB.body.storageBackend, 'postgresql');
  assert.equal(ovB.body.installations.length, 1);
  assert.equal(ovB.body.releases.length, 1);
  assert.equal(ovB.body.auditChain.valid, true);

  // Multi-Hub Leader Election Lease Contention & Failover on PostgreSQL!
  const recA = await fetchHub(urlA, '/api/v1/reconcile', { method: 'POST', body: '{}' });
  assert.equal(recA.body.skipped, false);
  assert.equal(recA.body.hubId, 'hub-a');

  const recBBlocked = await fetchHub(urlB, '/api/v1/reconcile', { method: 'POST', body: '{}' });
  assert.equal(recBBlocked.body.skipped, true);
  assert.equal(recBBlocked.body.reason, 'lease_held_by_peer');

  // Advance clock past leaseTtlMs (30s) -> Hub B takes over leadership cleanly!
  fakeNowMs += 35_000;
  const recBFailover = await fetchHub(urlB, '/api/v1/reconcile', { method: 'POST', body: '{}' });
  assert.equal(recBFailover.body.skipped, false);
  assert.equal(recBFailover.body.hubId, 'hub-b');

  // Spoke Pull Agent reconciles against Hub B (while release was registered on Hub A!)
  const adapter = join(dir, 'adapter');
  writeFileSync(adapter, `#!/usr/bin/env node
const [op, target, digest] = process.argv.slice(2);
console.log(JSON.stringify({ target, digest, installation: { instance: target, storage: 'pg', release: 'r5', projection: 'p1', bindings: 'b1', runtime: 'rt1' } }));
`, { mode: 0o700 });
  const receiptFile = join(dir, 'receipt.json');
  writeFileSync(receiptFile, JSON.stringify({ solution: 'eigos', solutionVersion: '0.4.0', digest: sha('old'), release: 'r4', projection: 'p1' }));

  const spokeRes = await reconcileOnce({
    hubUrl: urlB,
    installationId: 'pg-cust-1',
    customer: 'enterprise-1',
    stage: 'prod',
    adapter,
    receiptFile,
    archiveCacheDir: cacheDir,
    privateKeyPem: spokePriv,
    publisherPublicKeys: pubPub,
    requirePublisherSignature: true,
    now: nowFn,
  });
  assert.equal(spokeRes.action, 'applied');

  // Audit chain on PostgreSQL must remain 100% valid across concurrent Hubs!
  const verifyRes = await fetchHub(urlA, '/api/v1/audit/verify');
  assert.equal(verifyRes.body.valid, true);
  assert.ok(verifyRes.body.checked >= 5);

  // --- SQLite -> PostgreSQL Migration E2E ---
  const sqlitePath = join(dir, 'legacy.sqlite');
  const sqReg = new FleetRegistry(sqlitePath);
  sqReg.registerRelease({ archiveDigest: dRel, solution: 'eigos', solutionVersion: '0.5.0', channel: 'release' });
  sqReg.registerInstallation({
    installationId: 'migrated-cust',
    customer: 'legacy-co',
    stage: 'prod',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '0.5.0',
    desiredArchiveDigest: dRel,
    publicKeyPem: spokePub,
  });
  sqReg.pause('migrated-cust', 'pre-migration snapshot');
  sqReg.close();

  const migResult = await migrateSqliteToPostgres({ sqlitePath, databaseUrl: pgDatabaseUrl, schema: schemaMig });
  assert.equal(migResult.migrated, true);
  assert.equal(migResult.counts.fleet_installations, 1);
  assert.equal(migResult.counts.fleet_releases, 1);
  assert.equal(migResult.auditChain.valid, true);

  // Open PgFleetRegistry on migrated schema and append a new event — hash chain & sequence must continue seamlessly!
  const pgMig = new PgFleetRegistry(pgDatabaseUrl, { schema: schemaMig });
  await pgMig.initialize();
  try {
    await pgMig.resume('migrated-cust');
    const postChain = await pgMig.verifyAuditChain();
    assert.equal(postChain.valid, true);
    assert.equal(postChain.checked, migResult.auditChain.checked + 1);
    const st = await pgMig.statusOne('migrated-cust');
    assert.equal(st.paused, false);
  } finally {
    await pgMig.close();
  }
});

test('PostgreSQL fleet status batches version metadata without changing per-entity resolution', {
  skip: !pgDatabaseUrl ? 'APOLLO_TEST_DATABASE_URL not set' : false,
}, async t => {
  const schema = `apollo_status_${randomUUID().slice(0, 8)}`;
  const reg = new PgFleetRegistry(pgDatabaseUrl, { schema });
  await reg.initialize();
  const query = reg.pool.query.bind(reg.pool);
  t.after(async () => {
    try { await query(`DROP SCHEMA "${schema}" CASCADE`); } finally { await reg.close(); }
  });

  // Same entity and reference names across installations must resolve independently.
  await query(`
    INSERT INTO ${schema}.fleet_installations
      (installation_id,customer,stage,channel,desired_solution,desired_solution_version)
    VALUES ('a','first','prod','release','sample','1'), ('b','second','prod','dev','sample','1');
    INSERT INTO ${schema}.fleet_entities (installation_id,entity_id,product)
      SELECT installation_id, 'svc-' || n, 'sample' FROM ${schema}.fleet_installations CROSS JOIN generate_series(1,2) n;
    INSERT INTO ${schema}.fleet_secrets (installation_id,entity_id,secret_name,current_version,deleted_at)
      SELECT installation_id, entity_id, name, 2, CASE WHEN name='retired' THEN now() END
      FROM ${schema}.fleet_entities CROSS JOIN unnest(ARRAY['latest','pinned','retired','no-version']) name;
    INSERT INTO ${schema}.fleet_secret_versions
      (installation_id,entity_id,secret_name,version,format,salt,iv,auth_tag,ciphertext,plaintext_sha256)
      SELECT installation_id,entity_id,secret_name,v,'synthetic','','','','not-for-status',
        encode(sha256(convert_to(installation_id || entity_id || secret_name || v, 'UTF8')), 'hex')
      FROM ${schema}.fleet_secrets CROSS JOIN generate_series(1,2) v WHERE secret_name <> 'no-version';
  `);
  const statements = [];
  reg.pool.query = (sql, ...args) => { statements.push(sql); return query(sql, ...args); };
  const withoutRefs = await reg.status();
  assert.equal(withoutRefs.length, 2);
  assert.equal(statements.length, 2);
  const refs = [
    { name: 'pinned', version: 1, mountPath: 'app/key' },
    { name: 'latest', envVar: 'TOKEN' },
    { name: 'unknown' },
    { name: 'retired' },
    { name: 'no-version' },
    { name: 'pinned', version: 9 },
  ];
  await query(`UPDATE ${schema}.fleet_entities SET secret_refs_json=$1,
    effective_config_digest=CASE WHEN entity_id='svc-2' THEN $2 END`, [JSON.stringify(refs), sha('stored')]);
  const expected = await Promise.all(['a', 'b'].map(id => reg.statusOne(id)));
  statements.length = 0;
  const actual = await reg.status();
  assert.deepEqual(actual, expected);
  assert.ok(statements.length <= 3, `Expected a bounded lookup, got ${statements.length} statements`);
  assert.doesNotMatch(statements.join(' '), /ciphertext|auth_tag|\bsalt\b|\biv\b/i);
  assert.doesNotMatch(JSON.stringify(actual), /not-for-status/);
  assert.deepEqual(actual[0].entities[0].secretDigests, {
    pinned: sha('asvc-1pinned1'), latest: sha('asvc-1latest2'),
  });
  assert.deepEqual(actual[0].entities[0].secretRefs.map(r => r.version), [1, 2, undefined, undefined, 2, 9]);
  assert.deepEqual(await reg.status({ customer: 'second', channel: 'dev' }), [expected[1]]);

  // 682 entities x 6 refs precede installation b. Its first entity straddles
  // the 4096-reference boundary and must keep its order and accumulated digests.
  await query(`INSERT INTO ${schema}.fleet_entities (installation_id,entity_id,product,secret_refs_json)
    SELECT 'a','extra-' || n,'sample',$1 FROM generate_series(1,680) n`, [JSON.stringify(refs)]);
  statements.length = 0;
  const multiBatch = await reg.status();
  assert.equal(statements.length, 4);
  assert.deepEqual(multiBatch[1], expected[1]);
});
