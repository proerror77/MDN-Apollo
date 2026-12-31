import { testDatabase, testRegistry } from './postgres.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
import { createHash, generateKeyPairSync } from 'node:crypto';
import { createServer } from 'node:http';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildFleetReport } from '../fleet-report.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';
import { ApolloReconciler } from '../reconciler.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { loadSpokeRuntimeConfig, readLocalState, reconcileOnce } from '../spoke.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const sha = s => createHash('sha256').update(s).digest('hex');

function makeEd25519() {
  const kp = generateKeyPairSync('ed25519');
  return {
    priv: kp.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    pub: kp.publicKey.export({ type: 'spki', format: 'pem' }),
  };
}

test('P1-2 (Catalog & Trust Root): release signature binds all execution fields and rejects untrusted caller keys or requireSignature bypass', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v07-p12-trust-'));
  let hub;
  t.after(async () => {
    if (hub) await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const trusted = makeEd25519();
  const attacker = makeEd25519();
  const adminToken = 'apollo-v07-admin-secret-token-0123456789';
  const db = testDatabase(t);
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });

  hub = createApolloHubServer({
    ...db,
    artifactDir,
    operatorToken: adminToken,
    publisherPublicKeys: trusted.pub,
    requireSignature: true,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;

  const postRelease = async (payload) => {
    const res = await fetch(`${hubUrl}/api/v1/releases`, {
      method: 'POST',
      headers: { authorization: `Bearer ${adminToken}`, 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return { status: res.status, body: await res.json() };
  };

  const dSigned = sha('eigos-0.7.0-archive');
  const baseMeta = {
    solution: 'eigos',
    solutionVersion: '0.7.0',
    kind: 'solution',
    archiveDigest: dSigned,
    channel: 'dev',
    foundryVersion: '0.12.0',
    dependencies: { 'mdn-foundry': '>=0.12.0 <1.0.0' },
    compatibility: { foundry: '>=0.12.0 <1.0.0', node: '>=22.13.0' },
    migration: { mode: 'maintenance', reversible: false, minFromVersion: '0.6.0' },
    signedAt: '2026-12-01T10:00:00.000Z',
  };
  const validEnvelope = signReleaseAttestation(baseMeta, trusted.priv, 'ci-trusted');

  // 1. Caller cannot bypass server requireSignature: true by passing requireSignature: false
  const unsignedAttempt = await postRelease({
    archiveDigest: dSigned,
    solution: 'eigos',
    solutionVersion: '0.7.0',
    channel: 'dev',
    requireSignature: false,
  });
  assert.equal(unsignedAttempt.status, 400);
  assert.match(unsignedAttempt.body.error, /requires a valid Ed25519 signature envelope/i);

  // 2. Caller cannot override Hub trust root by supplying their own publisherPublicKeys in HTTP body
  const attackerEnvelope = signReleaseAttestation(baseMeta, attacker.priv, 'attacker-key');
  const keyOverrideAttempt = await postRelease({
    ...baseMeta,
    signatureEnvelope: attackerEnvelope,
    publisherPublicKeys: attacker.pub,
  });
  assert.equal(keyOverrideAttempt.status, 401);
  assert.match(keyOverrideAttempt.body.error, /signature verification failed/i);

  // Direct JS call with publisherPublicKeys override is also strictly rejected
  await assert.rejects(
    () => hub.registry.registerRelease({
      ...baseMeta,
      signatureEnvelope: attackerEnvelope,
      publisherPublicKeys: attacker.pub,
    }),
    /Untrusted caller publisherPublicKeys override is not permitted/i,
  );

  // 3. Tampering with ANY execution field outside signatureEnvelope MUST fail closed
  const tamperCases = [
    [{ migration: { mode: 'online', reversible: true } }, /migration metadata does not match/i],
    [{ migration: null }, /migration metadata does not match/i],
    [{ dependencies: {} }, /dependencies do not match/i],
    [{ dependencies: { 'mdn-foundry': '>=0.10.0 <1.0.0' } }, /dependencies do not match/i],
    [{ kind: 'overlay' }, /kind .* does not match/i],
    [{ solutionVersion: '0.7.1' }, /solutionVersion/i],
    [{ foundryVersion: '0.11.0' }, /foundryVersion .* does not match/i],
    [{ compatibility: { foundry: '>=0.10.0' } }, /compatibility does not match/i],
  ];
  for (const [override, errRegex] of tamperCases) {
    const res = await postRelease({
      ...baseMeta,
      ...override,
      signatureEnvelope: validEnvelope,
    });
    assert.equal(res.status, 400);
    assert.match(res.body.error, errRegex);
  }

  // 4. Registering with ONLY signatureEnvelope derives all immutable execution fields from the signature
  const okReg = await postRelease({ signatureEnvelope: validEnvelope });
  assert.equal(okReg.status, 201);
  assert.equal(okReg.body.signed, true);
  assert.equal(okReg.body.kind, 'solution');
  assert.equal(okReg.body.foundryVersion, '0.12.0');
  assert.deepEqual(okReg.body.dependencies, { 'mdn-foundry': '>=0.12.0 <1.0.0' });
  assert.deepEqual(okReg.body.migration, { mode: 'maintenance', reversible: false, minFromVersion: '0.6.0' });

  // 5. Re-registering existing digest cannot mutate immutable execution fields or strip signature
  await assert.rejects(
    async () => {
      const regNonStrict = await testRegistry(t, { publisherPublicKeys: trusted.pub, requireSignature: false }, db);
      try {
        await regNonStrict.registerRelease({
          ...baseMeta,
          signatureEnvelope: null,
        });
      } finally {
        await regNonStrict.close();
      }
    },
    /Cannot downgrade signed release/i,
  );

  // Audited channel promotion works and preserves hash-chained audit integrity
  const promoted = await hub.registry.promoteReleaseChannel(dSigned, 'release', { reason: 'qa_verified' });
  assert.equal(promoted.channel, 'release');
  assert.equal((await hub.registry.verifyAuditChain()).valid, true);
});

test('P1-2 (PostgreSQL Parity): PgFleetRegistry enforces requireSignature, blocks caller key overrides, binds signed parameters, and gates full plans', async () => {
  const trusted = makeEd25519();
  const attacker = makeEd25519();

  // Lightweight stateful mock PG pool exercising PgFleetRegistry SQL queries & transactions directly
  const state = {
    releases: new Map(),
    recalls: new Map(),
    freezes: [],
    installations: new Map(),
    crs: [],
    reports: [],
    events: [],
    pubKeys: [],
  };

  const queryHandler = async (sql, params = []) => {
    const norm = sql.replace(/\s+/g, ' ').trim();
    if (/^(BEGIN|COMMIT|ROLLBACK|SELECT pg_advisory_xact_lock)/i.test(norm)) {
      return { rows: [], rowCount: 0 };
    }
    if (norm.includes('FROM "apollo"."fleet_publisher_keys" WHERE key_id=$1')) {
      const hit = state.pubKeys.find(k => k.key_id === params[0]);
      return { rows: hit ? [hit] : [], rowCount: hit ? 1 : 0 };
    }
    if (norm.includes('FROM "apollo"."fleet_publisher_keys" WHERE status IN')) {
      const rows = state.pubKeys.filter(k => k.status === 'active' || k.status === 'verify_only');
      return { rows, rowCount: rows.length };
    }
    if (norm.includes('SELECT event_hash FROM "apollo"."fleet_events"')) {
      const last = state.events[state.events.length - 1];
      return { rows: last ? [{ event_hash: last.event_hash }] : [], rowCount: last ? 1 : 0 };
    }
    if (norm.startsWith('INSERT INTO "apollo"."fleet_events"')) {
      const seq = state.events.length + 1;
      const at = new Date().toISOString();
      state.events.push({ seq, installation_id: params[0], kind: params[1], detail: params[2], actor: params[3], prev_hash: params[4], event_hash: params[5], at });
      return { rows: [{ seq, at }], rowCount: 1 };
    }
    if (norm.includes('FROM "apollo"."fleet_releases" WHERE solution=$1')) {
      const rows = [...state.releases.values()].filter(r => r.solution === params[0]);
      return { rows, rowCount: rows.length };
    }
    if (norm.includes('FROM "apollo"."fleet_releases" WHERE archive_digest=$1')) {
      const r = state.releases.get(params[0]);
      return { rows: r ? [r] : [], rowCount: r ? 1 : 0 };
    }
    if (norm.startsWith('INSERT INTO "apollo"."fleet_releases"')) {
      const existing = state.releases.get(params[0]);
      state.releases.set(params[0], {
        archive_digest: params[0],
        solution: params[1],
        solution_version: params[2],
        kind: existing ? existing.kind : params[3],
        channel: params[4],
        foundry_version: existing ? existing.foundry_version : params[5],
        dependencies_json: existing ? existing.dependencies_json : params[6],
        compatibility_json: existing ? existing.compatibility_json : params[7],
        migration_json: existing ? existing.migration_json : params[8],
        signature_json: params[9] ?? existing?.signature_json ?? null,
        registered_at: existing?.registered_at ?? new Date().toISOString(),
      });
      return { rows: [], rowCount: 1 };
    }
    if (norm.includes('FROM "apollo"."fleet_releases"') && norm.includes('ORDER BY registered_at')) {
      const rows = [...state.releases.values()];
      return { rows, rowCount: rows.length };
    }
    if (norm.includes('FROM "apollo"."fleet_recalls" WHERE archive_digest=$1 AND cleared_at IS NULL')) {
      const rec = state.recalls.get(params[0]);
      return { rows: rec ? [rec] : [], rowCount: rec ? 1 : 0 };
    }
    if (norm.includes('FROM unnest($1::text[]) AS seen(archive_digest)')) {
      const rows = params[0].map(digest => state.recalls.get(digest)).filter(Boolean);
      return { rows, rowCount: rows.length };
    }
    if (norm.includes('SELECT archive_digest FROM "apollo"."fleet_recalls" WHERE cleared_at IS NULL')) {
      const rows = [...state.recalls.values()];
      return { rows, rowCount: rows.length };
    }
    if (norm.includes('FROM "apollo"."fleet_freezes" WHERE active=TRUE')) {
      return { rows: state.freezes, rowCount: state.freezes.length };
    }
    if (norm.includes('FROM "apollo"."fleet_entities" WHERE installation_id=$1')) {
      return { rows: [], rowCount: 0 };
    }
    if (norm.includes('FROM "apollo"."fleet_installations" WHERE installation_id=$1')) {
      const inst = state.installations.get(params[0]);
      return { rows: inst ? [inst] : [], rowCount: inst ? 1 : 0 };
    }
    if (norm.includes('FROM "apollo"."fleet_reports"') && norm.includes('LIMIT 50')) {
      const rows = state.reports.filter(r => r.installation_id === params[0]).slice().reverse();
      return { rows, rowCount: rows.length };
    }
    if (norm.includes('FROM "apollo"."fleet_reports" WHERE installation_id=$1')) {
      const rows = state.reports.filter(r => r.installation_id === params[0]);
      const latest = rows[rows.length - 1];
      return { rows: latest ? [latest] : [], rowCount: latest ? 1 : 0 };
    }
    if (norm.includes('FROM "apollo"."fleet_change_requests" WHERE installation_id=$1 AND (archive_digest=$2 OR plan_digest=$3)')) {
      const rows = state.crs.filter(
        c => c.installation_id === params[0] && (c.archive_digest === params[1] || c.plan_digest === params[2]) && c.state === 'approved',
      );
      return { rows, rowCount: rows.length };
    }
    if (norm.includes('FROM "apollo"."fleet_change_requests" WHERE installation_id=$1 AND plan_digest=$2')) {
      const rows = state.crs.filter(c => c.installation_id === params[0] && c.plan_digest === params[1] && c.state === 'approved');
      return { rows, rowCount: rows.length };
    }
    if (norm.includes('FROM "apollo"."fleet_change_requests" WHERE installation_id=$1 AND archive_digest=$2')) {
      const rows = state.crs.filter(c => c.installation_id === params[0] && c.archive_digest === params[1] && c.state === 'approved');
      return { rows, rowCount: rows.length };
    }
    throw new Error(`Unhandled mock PG SQL: ${norm}`);
  };

  const pgReg = new PgFleetRegistry('postgres://mock:mock@127.0.0.1:5432/apollo', {
    publisherPublicKeys: trusted.pub,
    requireSignature: true,
  });
  pgReg._initialized = true;
  pgReg.pool = {
    query: queryHandler,
    connect: async () => Object.assign(new EventEmitter(), { query: queryHandler, release() {} }),
    end: async () => {},
  };

  const dEngine = sha('pg-foundry-0.12.0');
  const dSol = sha('pg-eigos-0.7.0');
  const sigEngine = signReleaseAttestation({
    solution: 'mdn-foundry',
    solutionVersion: '0.12.0',
    kind: 'engine',
    archiveDigest: dEngine,
    channel: 'release',
    migration: { mode: 'maintenance', reversible: false },
  }, trusted.priv, 'ci');
  const sigSol = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '0.7.0',
    kind: 'solution',
    archiveDigest: dSol,
    channel: 'release',
    dependencies: { 'mdn-foundry': '>=0.12.0 <1.0.0' },
    migration: { mode: 'online', reversible: true },
  }, trusted.priv, 'ci');

  await assert.rejects(
    () => pgReg.registerRelease({ archiveDigest: dSol, solution: 'eigos', solutionVersion: '0.7.0', requireSignature: false }),
    /requires a valid Ed25519 signature envelope/i,
  );
  await assert.rejects(
    () => pgReg.registerRelease({
      archiveDigest: dSol,
      solution: 'eigos',
      solutionVersion: '0.7.0',
      publisherPublicKeys: attacker.pub,
      signatureEnvelope: signReleaseAttestation({ solution: 'eigos', solutionVersion: '0.7.0', archiveDigest: dSol }, attacker.priv, 'att'),
    }),
    /Untrusted caller publisherPublicKeys override is not permitted/i,
  );
  await assert.rejects(
    () => pgReg.registerRelease({
      archiveDigest: dEngine,
      solution: 'mdn-foundry',
      solutionVersion: '0.12.0',
      kind: 'engine',
      migration: { mode: 'online', reversible: true },
      signatureEnvelope: sigEngine,
    }),
    /migration metadata does not match/i,
  );

  await pgReg.registerRelease({ signatureEnvelope: sigEngine });
  await pgReg.registerRelease({ signatureEnvelope: sigSol });

  state.installations.set('pg-inst-1', {
    installation_id: 'pg-inst-1',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desired_solution: 'eigos',
    desired_solution_version: '0.7.0',
    desired_archive_digest: dSol,
    paused: false,
    pause_reason: null,
    auto_pause_on_unhealthy: true,
    require_approval: true,
    min_approvals: 1,
    maintenance_window_json: { daysOfWeek: [6], startHour: 2, startMinute: 0, durationMinutes: 120, timezoneOffsetMinutes: 0, enforceForAll: false },
    components_json: { 'mdn-foundry': { version: '0.11.0' }, eigos: { version: '0.6.0' } },
  });
  state.reports.push({
    installation_id: 'pg-inst-1',
    reported_at: '2026-12-01T12:00:00.000Z',
    reported_at_ms: Date.parse('2026-12-01T12:00:00.000Z'),
    actual_json: { solution: 'eigos', solutionVersion: '0.6.0', archiveDigest: sha('old') },
    health_status: 'unknown',
    last_verified_at: null,
    blocked_reason: null,
    signature_valid: true,
  });

  const st = await pgReg.statusOne('pg-inst-1');
  assert.equal(st.lastHeartbeatAt, '2026-12-01T12:00:00.000Z');
  assert.equal(st.lastSuccessfulProbeAt, null);
  assert.equal(await pgReg.getContinuousHealthySinceMs('pg-inst-1', sha('old')), null);

  const solved = await pgReg.solvePlan('pg-inst-1', { targetProduct: 'eigos', targetDigest: dSol });
  assert.equal(solved.steps.length, 2);
  assert.match(solved.planDigest, /^[a-f0-9]{64}$/);

  // Outside window (Wednesday) -> blocked even if CR approved
  state.crs.push({ installation_id: 'pg-inst-1', archive_digest: dSol, plan_digest: solved.planDigest, state: 'approved' });
  await assert.rejects(
    () => pgReg.checkPlanGate('pg-inst-1', solved, { now: '2026-12-02T12:00:00Z' }),
    /multi-step plan requires maintenance window/i,
  );
  // Inside Saturday 02:30 UTC window with approved planDigest CR -> allowed!
  const allowed = await pgReg.checkPlanGate('pg-inst-1', solved, { now: '2026-12-05T02:30:00Z' });
  assert.equal(allowed.allowed, true);
  assert.equal(allowed.planDigest, solved.planDigest);

  // Dependency-free single-step release + signed overlay with null migration on PgFleetRegistry:
  const dNoDep = sha('pg-eigos-nodep-0.8.0');
  const dOvNullMig = sha('pg-ov-null-mig-1.0.0');
  await pgReg.registerRelease({
    signatureEnvelope: signReleaseAttestation({
      solution: 'eigos',
      solutionVersion: '0.8.0',
      kind: 'solution',
      archiveDigest: dNoDep,
      channel: 'release',
      migration: { mode: 'online', reversible: true },
    }, trusted.priv, 'ci'),
  });
  await pgReg.registerRelease({
    signatureEnvelope: signReleaseAttestation({
      solution: 'ov-acme',
      solutionVersion: '1.0.0',
      kind: 'overlay',
      archiveDigest: dOvNullMig,
      channel: 'release',
      migration: null,
    }, trusted.priv, 'ci'),
  });
  const solvedSingle = await pgReg.solvePlan('pg-inst-1', { targetProduct: 'eigos', targetDigest: dNoDep });
  assert.equal(solvedSingle.steps.length, 1);
  // Approve by planDigest ONLY (archive_digest set to planDigest, not dNoDep)
  state.crs.push({ installation_id: 'pg-inst-1', archive_digest: solvedSingle.planDigest, plan_digest: solvedSingle.planDigest, state: 'approved' });
  const singleGate = await pgReg.checkGate('pg-inst-1', { archiveDigest: dNoDep, now: '2026-12-02T12:00:00Z' });
  assert.equal(singleGate.allowed, true);
  assert.equal(singleGate.migrationMode, 'online');

  const solvedOv = await pgReg.solvePlan('pg-inst-1', { targetProduct: 'ov-acme', targetDigest: dOvNullMig });
  assert.equal(solvedOv.steps[0].migrationMode, 'online');
  assert.equal(solvedOv.requiresMaintenanceWindow, false);
});

test('P1-2 (Full-Plan Governance & Spoke Verification): online root + maintenance engine blocked outside window / without full-plan CR, and Spoke rejects mutated directive params', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v07-plan-spoke-'));
  let hub;
  let rogueHub;
  t.after(async () => {
    if (hub) await hub.close();
    if (rogueHub) {
      rogueHub.closeAllConnections?.();
      await new Promise(r => rogueHub.close(r));
    }
    rmSync(dir, { recursive: true, force: true });
  });

  const pub = makeEd25519();
  const spoke = makeEd25519();
  const adminToken = 'apollo-v07-plan-token-0123456789abcdef';
  const approverToken = 'apollo-v07-bob-approver-0123456789abcd';
  const db = testDatabase(t);
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });

  const dFoundry = sha('foundry-0.12.0-bytes');
  const dEigosV1 = sha('eigos-0.6.0-bytes');
  const dEigosV2 = sha('eigos-0.7.0-bytes');
  writeFileSync(join(artifactDir, `${dFoundry}.tar.gz`), 'foundry-0.12.0-bytes');
  writeFileSync(join(artifactDir, `${dEigosV1}.tar.gz`), 'eigos-0.6.0-bytes');
  writeFileSync(join(artifactDir, `${dEigosV2}.tar.gz`), 'eigos-0.7.0-bytes');

  // Start outside Saturday 02:00-05:00 UTC maintenance window (Wednesday 2026-12-02T12:00:00Z)
  let fakeNowMs = Date.parse('2026-12-02T12:00:00Z');
  const nowFn = () => new Date(fakeNowMs);

  hub = createApolloHubServer({
    ...db,
    artifactDir,
    operatorToken: adminToken,
    principals: [{ id: 'bob', role: 'approver', token: approverToken }],
    publisherPublicKeys: pub.pub,
    requireSignature: true,
    nowFn,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;

  const opFetch = async (path, init = {}, tok = adminToken) => {
    const res = await fetch(`${hubUrl}${path}`, {
      ...init,
      headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/json', ...(init.headers || {}) },
    });
    return { status: res.status, body: await res.json() };
  };

  const sigFoundry = signReleaseAttestation({
    solution: 'mdn-foundry',
    solutionVersion: '0.12.0',
    kind: 'engine',
    archiveDigest: dFoundry,
    channel: 'release',
    migration: { mode: 'maintenance', reversible: false },
    signedAt: nowFn().toISOString(),
  }, pub.priv, 'ci');
  const sigEigosV2 = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '0.7.0',
    kind: 'solution',
    archiveDigest: dEigosV2,
    channel: 'release',
    dependencies: { 'mdn-foundry': '>=0.12.0 <1.0.0' },
    migration: { mode: 'online', reversible: true },
    signedAt: nowFn().toISOString(),
  }, pub.priv, 'ci');

  assert.equal((await opFetch('/api/v1/releases', { method: 'POST', body: JSON.stringify({ signatureEnvelope: sigFoundry }) })).status, 201);
  assert.equal((await opFetch('/api/v1/releases', { method: 'POST', body: JSON.stringify({ signatureEnvelope: sigEigosV2 }) })).status, 201);

  assert.equal((await opFetch('/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'ent-prod-1',
      customer: 'enterprise',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '0.7.0',
      desiredArchiveDigest: dEigosV2,
      requireApproval: true,
      minApprovals: 1,
      maintenanceWindow: {
        daysOfWeek: [6], // Saturday 02:00..05:00 UTC
        startHour: 2,
        startMinute: 0,
        durationMinutes: 180,
        timezoneOffsetMinutes: 0,
        enforceForAll: false,
      },
      components: { 'mdn-foundry': { version: '0.11.0' }, eigos: { version: '0.6.0' } },
      publicKeyPem: spoke.pub,
    }),
  })).status, 201);

  const solved = (await opFetch('/api/v1/solve', {
    method: 'POST',
    body: JSON.stringify({ installationId: 'ent-prod-1', targetProduct: 'eigos', targetDigest: dEigosV2 }),
  })).body;
  assert.equal(solved.steps.length, 2);
  assert.equal(solved.requiresMaintenanceWindow, true);
  assert.match(solved.planDigest, /^[a-f0-9]{64}$/);

  const adapterLog = join(dir, 'adapter.log');
  const adapter = join(dir, 'adapter');
  writeFileSync(adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const [op, target, digest] = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(adapterLog)}, [op, process.env.MDN_PRODUCT_NAME, process.env.MDN_MIGRATION_MODE, digest].join('|') + '\\n');
console.log(JSON.stringify({ target, digest, installation: { instance: target, storage: 'pg', release: 'rel-' + digest.slice(0, 8), projection: 'p1', bindings: 'b1', runtime: 'rt1' } }));
`, { mode: 0o700 });

  const receiptFile = join(dir, 'receipt.json');
  writeFileSync(receiptFile, JSON.stringify({
    solution: 'eigos',
    solutionVersion: '0.6.0',
    digest: dEigosV1,
    release: 'rel-v060',
    projection: 'p1',
    components: { 'mdn-foundry': { version: '0.11.0' }, eigos: { version: '0.6.0' } },
  }));

  const runSpoke = () => reconcileOnce({
    hubUrl,
    installationId: 'ent-prod-1',
    customer: 'enterprise',
    stage: 'production',
    adapter,
    receiptFile,
    privateKeyPem: spoke.priv,
    publisherPublicKeys: pub.pub,
    requirePublisherSignature: true,
    now: nowFn,
  });

  // 1. Root-only CR (approving eigos@0.7.0 WITHOUT mdn-foundry or planDigest) MUST NOT unlock the multi-step plan even inside window!
  const rootOnlyCr = (await opFetch('/api/v1/change-requests', {
    method: 'POST',
    body: JSON.stringify({ installationId: 'ent-prod-1', archiveDigest: dEigosV2, reason: 'root only' }),
  })).body;
  const rootOnlyApp = await opFetch(`/api/v1/change-requests/${rootOnlyCr.id}/approve`, { method: 'POST', body: '{}' }, approverToken);
  assert.equal(rootOnlyApp.status, 200);

  fakeNowMs = Date.parse('2026-12-05T02:30:00Z'); // Saturday inside window
  const blockedUnapprovedDep = await runSpoke();
  assert.equal(blockedUnapprovedDep.action, 'blocked');
  assert.match(blockedUnapprovedDep.reason, /requires an approved change request for plan/i);
  assert.equal(existsSync(adapterLog), false);

  // 2. Approve full deployment plan via planDigest, then test OUTSIDE maintenance window -> MUST BLOCK!
  const planCr = (await opFetch('/api/v1/change-requests', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'ent-prod-1',
      archiveDigest: dEigosV2,
      planDigest: solved.planDigest,
      reason: 'Approve full 2-step upgrade plan',
    }),
  })).body;
  assert.equal(planCr.planDigest, solved.planDigest);
  const planApp = await opFetch(`/api/v1/change-requests/${planCr.id}/approve`, { method: 'POST', body: '{}' }, approverToken);
  assert.equal(planApp.status, 200);

  fakeNowMs = Date.parse('2026-12-05T08:00:00Z'); // Saturday 08:00 UTC -> OUTSIDE 02:00..05:00 window!
  const blockedOutsideWindow = await runSpoke();
  assert.equal(blockedOutsideWindow.action, 'blocked');
  assert.match(blockedOutsideWindow.reason, /multi-step plan requires maintenance window/i);
  assert.equal(existsSync(adapterLog), false);

  // 3. Advance into next Saturday maintenance window (2026-12-12T03:00:00Z) -> permitted and applied!
  fakeNowMs = Date.parse('2026-12-12T03:00:00Z');
  const applied = await runSpoke();
  assert.equal(applied.action, 'applied_plan');
  assert.equal(applied.directive.planDigest, solved.planDigest);
  assert.equal(readFileSync(adapterLog, 'utf8').trim().split('\n').length, 2);

  // 4. Spoke-side defense-in-depth: compromised Hub mutating migrationMode or kind away from Publisher signature is REFUSED before adapter runs!
  let rogueDirectiveMutation = { migrationMode: 'online' };
  rogueHub = createServer(async (req, res) => {
    if (req.method === 'POST' && req.url === '/spoke/v1/heartbeat') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        ingested: { duplicate: false },
        directive: {
          action: 'apply',
          kind: 'solution',
          product: 'mdn-foundry',
          solution: 'mdn-foundry',
          solutionVersion: '0.12.0',
          archiveDigest: dFoundry,
          artifactPath: `/spoke/v1/artifacts/${dFoundry}`,
          migrationMode: 'maintenance',
          releaseSignature: sigFoundry, // signed as kind='engine', migration.mode='maintenance'
          ...rogueDirectiveMutation,
        },
      }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/gzip' });
    res.end('foundry-0.12.0-bytes');
  });
  await new Promise(r => rogueHub.listen(0, '127.0.0.1', r));
  const rogueUrl = `http://127.0.0.1:${rogueHub.address().port}`;

  const rogueLog = join(dir, 'rogue-adapter.log');
  const rogueAdapter = join(dir, 'rogue-adapter');
  writeFileSync(rogueAdapter, `#!/usr/bin/env node\nrequire('node:fs').appendFileSync(${JSON.stringify(rogueLog)}, 'ran\\n');\n`, { mode: 0o700 });

  // Mutated kind ('solution' vs signed 'engine') -> refused!
  rogueDirectiveMutation = { kind: 'solution', migrationMode: 'maintenance' };
  await assert.rejects(
    () => reconcileOnce({
      hubUrl: rogueUrl,
      installationId: 'ent-prod-1',
      customer: 'enterprise',
      stage: 'production',
      adapter: rogueAdapter,
      receiptFile,
      privateKeyPem: spoke.priv,
      publisherPublicKeys: pub.pub,
      requirePublisherSignature: true,
    }),
    /diverges from publisher signature kind/i,
  );

  // Mutated migrationMode ('online' vs signed 'maintenance') -> refused!
  rogueDirectiveMutation = { kind: 'engine', migrationMode: 'online' };
  await assert.rejects(
    () => reconcileOnce({
      hubUrl: rogueUrl,
      installationId: 'ent-prod-1',
      customer: 'enterprise',
      stage: 'production',
      adapter: rogueAdapter,
      receiptFile,
      privateKeyPem: spoke.priv,
      publisherPublicKeys: pub.pub,
      requirePublisherSignature: true,
    }),
    /diverges from publisher signature migration mode/i,
  );
  assert.equal(existsSync(rogueLog), false, 'Rollout adapter must never execute when directive diverges from publisher signature');
});

test('P1-5: Separates heartbeatAt vs lastSuccessfulProbeAt, preserves unhealthy receipts, defaults unprobed spokes to unknown/null, and halts wave/promotion when Gateway stops', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v07-probes-'));
  let hub;
  let gatewaySrv;
  t.after(async () => {
    if (hub) await hub.close();
    if (gatewaySrv) {
      gatewaySrv.closeAllConnections?.();
      await new Promise(r => gatewaySrv.close(r));
    }
    rmSync(dir, { recursive: true, force: true });
  });

  const pub = makeEd25519();
  const spokeUnprobed = makeEd25519();
  const spokeProbed = makeEd25519();
  const adminToken = 'apollo-v07-probes-token-0123456789abcdef';
  const db = testDatabase(t);
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });

  const dV1 = sha('eigos-probe-v1');
  const dV2 = sha('eigos-probe-v2');
  writeFileSync(join(artifactDir, `${dV1}.tar.gz`), 'eigos-probe-v1');
  writeFileSync(join(artifactDir, `${dV2}.tar.gz`), 'eigos-probe-v2');

  let fakeNowMs = Date.parse('2026-12-01T15:00:00Z');
  const nowFn = () => new Date(fakeNowMs);

  hub = createApolloHubServer({
    ...db,
    artifactDir,
    operatorToken: adminToken,
    publisherPublicKeys: pub.pub,
    nowFn,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;

  for (const [ver, dig] of [['0.6.0', dV1], ['0.7.0', dV2]]) {
    const sig = signReleaseAttestation({
      solution: 'eigos',
      solutionVersion: ver,
      archiveDigest: dig,
      channel: 'dev',
      migration: { mode: 'online', reversible: true },
      signedAt: nowFn().toISOString(),
    }, pub.priv, 'ci');
    await hub.registry.registerRelease({ signatureEnvelope: sig });
  }

  await hub.registry.registerInstallation({
    installationId: 'spoke-unprobed',
    customer: 'cust-u',
    stage: 'dev',
    channel: 'dev',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '0.6.0',
    desiredArchiveDigest: dV1,
    publicKeyPem: spokeUnprobed.pub,
  });
  await hub.registry.registerInstallation({
    installationId: 'spoke-probed',
    customer: 'cust-p',
    stage: 'dev',
    channel: 'dev',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '0.6.0',
    desiredArchiveDigest: dV1,
    publicKeyPem: spokeProbed.pub,
  });

  // 1. Stale receipt with unhealthy status & old lastVerifiedAt MUST be preserved (never overwritten with healthy + now)
  const staleReceiptPath = join(dir, 'stale-unhealthy.json');
  writeFileSync(staleReceiptPath, JSON.stringify({
    solution: 'eigos',
    solutionVersion: '0.6.0',
    digest: dV1,
    health: { status: 'unhealthy', lastVerifiedAt: '2026-11-30T00:00:00.000Z' },
    blockedReason: 'postgres_connection_refused',
  }));
  const localStale = readLocalState({ receiptFile: staleReceiptPath });
  assert.equal(localStale.healthStatus, 'unhealthy');
  assert.equal(localStale.lastVerifiedAt, '2026-11-30T00:00:00.000Z');
  assert.equal(localStale.blockedReason, 'postgres_connection_refused');

  // 2. Unprobed Spoke with normal receipt reports health.status='unknown' and lastVerifiedAt=null
  const unprobedReceipt = join(dir, 'unprobed-receipt.json');
  writeFileSync(unprobedReceipt, JSON.stringify({
    solution: 'eigos',
    solutionVersion: '0.6.0',
    digest: dV1,
    release: 'rel-060',
  }));
  const hbUnprobed = await reconcileOnce({
    hubUrl,
    installationId: 'spoke-unprobed',
    customer: 'cust-u',
    stage: 'dev',
    receiptFile: unprobedReceipt,
    privateKeyPem: spokeUnprobed.priv,
    now: nowFn,
  });
  assert.equal(hbUnprobed.report.health.status, 'unknown');
  assert.equal(hbUnprobed.report.health.lastVerifiedAt, null);

  const stUnprobed = await hub.registry.statusOne('spoke-unprobed');
  assert.equal(stUnprobed.healthStatus, 'unknown');
  assert.equal(stUnprobed.lastHeartbeatAt, '2026-12-01T15:00:00.000Z');
  assert.equal(stUnprobed.lastVerifiedAt, null);
  assert.equal(stUnprobed.lastSuccessfulProbeAt, null);
  assert.equal(stUnprobed.drift, 'unknown');

  // Channel auto-promotion rule MUST NOT promote based on unprobed 'unknown' spoke even after soak time!
  await hub.registry.setChannelRule({ solution: 'eigos', fromChannel: 'dev', toChannel: 'rc', minHealthyInstallations: 1, soakSeconds: 30 });
  fakeNowMs += 60_000;
  const reconciler = new ApolloReconciler({ registry: hub.registry, hubId: 'hub-probe-test', nowFn });
  const tickUnprobed = await reconciler.reconcileTick({ now: nowFn() });
  assert.equal(tickUnprobed.autoPromotedReleases.length, 0);
  assert.equal((await hub.registry.getRelease(dV1)).channel, 'dev');

  // 3. Live HTTP + Command probes on spoke-probed:
  let currentReleaseLabel = 'rel-060';
  gatewaySrv = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, ontologyRelease: currentReleaseLabel }));
  });
  await new Promise(r => gatewaySrv.listen(0, '127.0.0.1', r));
  const gatewayHealthUrl = `http://127.0.0.1:${gatewaySrv.address().port}/health`;

  const probedReceipt = join(dir, 'probed-receipt.json');
  writeFileSync(probedReceipt, JSON.stringify({
    solution: 'eigos',
    solutionVersion: '0.6.0',
    digest: dV1,
    release: 'rel-060',
  }));
  const adapter = join(dir, 'probe-adapter');
  writeFileSync(adapter, `#!/usr/bin/env node
const [op, target, digest] = process.argv.slice(2);
console.log(JSON.stringify({ target, digest, installation: { instance: target, storage: 'pg', release: 'rel-070', projection: 'p1', bindings: 'b1', runtime: 'rt1' } }));
`, { mode: 0o700 });

  const healthProbes = {
    http: [{ name: 'gateway', url: gatewayHealthUrl, timeoutMs: 2000, expectOntologyRelease: true }],
    commands: [{ name: 'proc', command: process.execPath, args: ['-e', 'process.exit(0)'], timeoutMs: 2000 }],
  };

  // Initial probed heartbeat succeeds -> healthy + lastSuccessfulProbeAt populated + verifiedDigest bound
  const hbProbed1 = await reconcileOnce({
    hubUrl,
    installationId: 'spoke-probed',
    customer: 'cust-p',
    stage: 'dev',
    adapter,
    receiptFile: probedReceipt,
    healthProbes,
    privateKeyPem: spokeProbed.priv,
    publisherPublicKeys: pub.pub,
    requirePublisherSignature: true,
    now: nowFn,
  });
  assert.equal(hbProbed1.report.health.status, 'healthy');
  assert.equal(hbProbed1.report.health.checks._binding.verifiedDigest, dV1);
  assert.equal(hbProbed1.report.health.checks._binding.verifiedRelease, 'rel-060');
  const firstVerifiedIso = hbProbed1.report.health.lastVerifiedAt;
  assert.equal(firstVerifiedIso, nowFn().toISOString());

  // Start a wave to roll dV2 to spoke-probed (pause spoke-unprobed so wave targets spoke-probed)
  await hub.registry.pause('spoke-unprobed', 'isolated');
  const wave = await hub.registry.createWave({
    solution: 'eigos',
    archiveDigest: dV2,
    channel: 'dev',
    stage: 'dev',
    batchSizes: [1],
    soakSeconds: 60,
    now: nowFn(),
  });
  await hub.registry.tickWave(wave.id, { now: nowFn() });

  // Rollout dV2 (update mock gateway's ontologyRelease to 'rel-070')
  currentReleaseLabel = 'rel-070';
  fakeNowMs += 5_000;
  const appliedV2 = await reconcileOnce({
    hubUrl,
    installationId: 'spoke-probed',
    customer: 'cust-p',
    stage: 'dev',
    adapter,
    receiptFile: probedReceipt,
    healthProbes,
    privateKeyPem: spokeProbed.priv,
    publisherPublicKeys: pub.pub,
    requirePublisherSignature: true,
    now: nowFn,
  });
  assert.equal(appliedV2.action, 'applied');
  const v2VerifiedAt = appliedV2.postReport.health.lastVerifiedAt;
  assert.ok(v2VerifiedAt);

  // Wave enters soaking at +20s (< 60s soak)
  fakeNowMs += 20_000;
  const soakingWave = await hub.registry.tickWave(wave.id, { now: nowFn() });
  assert.equal(soakingWave.state, 'soaking');

  // NOW STOP THE GATEWAY HTTP SERVER while Spoke keeps sending heartbeats!
  gatewaySrv.closeAllConnections?.();
  await new Promise(r => gatewaySrv.close(r));
  gatewaySrv = null;

  fakeNowMs += 10_000;
  const hbGatewayDead = await reconcileOnce({
    hubUrl,
    installationId: 'spoke-probed',
    customer: 'cust-p',
    stage: 'dev',
    adapter,
    receiptFile: probedReceipt,
    healthProbes,
    privateKeyPem: spokeProbed.priv,
    publisherPublicKeys: pub.pub,
    requirePublisherSignature: true,
    now: nowFn,
  });
  assert.equal(hbGatewayDead.report.health.status, 'unhealthy');
  assert.match(hbGatewayDead.report.blockedReason, /health_probe_failed: gateway/);
  // Heartbeat timestamp advanced, while lastSuccessfulProbeAt stayed at v2VerifiedAt!
  const stDead = await hub.registry.statusOne('spoke-probed');
  assert.equal(stDead.lastHeartbeatAt, nowFn().toISOString());
  assert.equal(stDead.lastSuccessfulProbeAt, v2VerifiedAt);
  assert.notEqual(stDead.lastHeartbeatAt, stDead.lastSuccessfulProbeAt);

  // Wave MUST immediately halt and auto-recall canary dV2; channel auto-promotion MUST NOT promote dV2!
  fakeNowMs += 60_000;
  const recAfterCrash = await reconciler.reconcileTick({ now: nowFn() });
  const haltedWave = await hub.registry.getWave(wave.id);
  assert.equal(haltedWave.state, 'halted');
  assert.match(haltedWave.haltReason, /health_probe_failed: gateway/);
  assert.equal((await hub.registry.getRelease(dV2)).recalled, true);
  assert.equal(recAfterCrash.autoPromotedReleases.some(p => p.archiveDigest === dV2), false);
});

test('P2-7 & P1-4: Spoke service/config templates + real adapters/vm/mdn-rollout ($4 & stdin) + APOLLO_* daemon CLI + deploy.mjs recover reconciliation', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-v07-e2e-rollout-')));
  let hub;
  let healthSrv;
  let daemonProc;
  t.after(async () => {
    if (daemonProc && daemonProc.exitCode === null && daemonProc.signalCode === null) {
      daemonProc.kill('SIGTERM');
      await new Promise(r => daemonProc.once('exit', r));
    }
    if (hub) await hub.close();
    if (healthSrv) {
      healthSrv.closeAllConnections?.();
      await new Promise(r => healthSrv.close(r));
    }
    rmSync(dir, { recursive: true, force: true });
  });

  // 1. Validate deploy/apollo-spoke.service and deploy/spoke.json.example contracts
  const serviceText = readFileSync(join(repoRoot, 'deploy/apollo-spoke.service'), 'utf8');
  assert.match(serviceText, /^ExecStart=\/usr\/bin\/node \/opt\/mdn-apollo\/spoke\.mjs --config=\/etc\/mdn-apollo\/spoke\.json --daemon$/m);
  const exampleCfg = JSON.parse(readFileSync(join(repoRoot, 'deploy/spoke.json.example'), 'utf8'));
  assert.equal(typeof exampleCfg.hubUrl, 'string');
  assert.equal(typeof exampleCfg.adapter, 'string');
  assert.ok(Array.isArray(exampleCfg.healthProbes?.http));

  // Verify bash syntax of adapters/vm/mdn-rollout
  execFileSync('bash', ['-n', join(repoRoot, 'adapters/vm/mdn-rollout')]);

  // 2. Build a realistic isolated rootless VM environment so the REAL adapters/vm/mdn-rollout script executes end-to-end!
  const etcDir = join(dir, 'etc-eigos');
  const baseDir = join(dir, 'opt-eigos');
  const stateDir = join(dir, 'var-lib-eigos');
  const shimBin = join(dir, 'shim-bin');
  const svcStateDir = join(dir, 'svc-state');
  mkdirSync(etcDir, { recursive: true });
  mkdirSync(baseDir, { recursive: true });
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(shimBin, { recursive: true });
  mkdirSync(svcStateDir, { recursive: true });

  writeFileSync(join(etcDir, 'deployment-target'), 'vm-cust-1\n');
  writeFileSync(join(etcDir, 'administration.env'), '');
  writeFileSync(join(etcDir, 'installation.env'), '');
  for (const hook of ['before-upgrade', 'backup', 'health-check']) {
    const hp = join(etcDir, hook);
    writeFileSync(hp, '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  }

  // Portable shims for flock, systemctl, systemd-run, mv (-T/-Tf), readlink (-f), sha256sum, and npm
  writeFileSync(join(shimBin, 'flock'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  writeFileSync(join(shimBin, 'npm'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });
  writeFileSync(join(shimBin, 'sha256sum'), `#!/usr/bin/env node
const fs = require('node:fs');
const crypto = require('node:crypto');
if (process.argv.includes('--check')) {
  const line = fs.readFileSync(0, 'utf8').trim();
  const [expected, file] = line.split(/\\s+/);
  const actual = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  process.exit(actual === expected ? 0 : 1);
}
`, { mode: 0o755 });
  writeFileSync(join(shimBin, 'mv'), `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2).filter(a => a !== '-T' && a !== '-Tf' && a !== '-f');
const [src, dst] = args;
try { fs.rmSync(dst, { recursive: true, force: true }); } catch {}
fs.renameSync(src, dst);
`, { mode: 0o755 });
  writeFileSync(join(shimBin, 'readlink'), `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2).filter(a => a !== '-f');
const target = args[0];
if (target.startsWith('/proc/') && target.endsWith('/cwd')) {
  const pid = target.split('/')[2];
  console.log(fs.readFileSync(${JSON.stringify(svcStateDir)} + '/cwd-' + pid, 'utf8').trim());
  process.exit(0);
}
console.log(fs.realpathSync(target));
`, { mode: 0o755 });
  writeFileSync(join(shimBin, 'systemctl'), `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2).filter(a => a !== '--quiet');
const cmd = args[0];
const stateDir = ${JSON.stringify(svcStateDir)};
const baseCurrent = ${JSON.stringify(join(baseDir, 'current'))};
if (cmd === 'start' || cmd === 'restart') {
  const resolved = fs.existsSync(baseCurrent) ? fs.realpathSync(baseCurrent) : '';
  for (const unit of args.slice(1)) {
    const pid = String(1000 + Math.floor(Math.random() * 8000));
    fs.writeFileSync(stateDir + '/active-' + unit, pid);
    fs.writeFileSync(stateDir + '/cwd-' + pid, resolved);
  }
  process.exit(0);
}
if (cmd === 'stop') {
  for (const unit of args.slice(1)) {
    try { fs.rmSync(stateDir + '/active-' + unit); } catch {}
  }
  process.exit(0);
}
if (cmd === 'is-active') {
  const unit = args[1];
  process.exit(fs.existsSync(stateDir + '/active-' + unit) ? 0 : 1);
}
if (cmd === 'show') {
  const unit = args[args.length - 1];
  console.log(fs.readFileSync(stateDir + '/active-' + unit, 'utf8').trim());
  process.exit(0);
}
process.exit(0);
`, { mode: 0o755 });
  writeFileSync(join(shimBin, 'systemd-run'), `#!/usr/bin/env node
const { execFileSync } = require('node:child_process');
const args = process.argv.slice(2);
let workdir = process.cwd();
let i = 0;
while (i < args.length) {
  if (args[i] === '--quiet' || args[i] === '--pipe' || args[i] === '--wait' || args[i] === '--collect') { i++; continue; }
  if (args[i] === '-p') {
    const prop = args[i + 1] || '';
    if (prop.startsWith('WorkingDirectory=')) workdir = prop.slice('WorkingDirectory='.length);
    i += 2;
    continue;
  }
  break;
}
const cmdArgs = args.slice(i);
const envVars = { ...process.env };
let cmdIdx = 0;
if (cmdArgs[0] === '/usr/bin/env') {
  cmdIdx = 1;
  while (cmdIdx < cmdArgs.length && cmdArgs[cmdIdx].includes('=') && !cmdArgs[cmdIdx].startsWith('/')) {
    const eq = cmdArgs[cmdIdx].indexOf('=');
    envVars[cmdArgs[cmdIdx].slice(0, eq)] = cmdArgs[cmdIdx].slice(eq + 1);
    cmdIdx++;
  }
}
const out = execFileSync(cmdArgs[cmdIdx], cmdArgs.slice(cmdIdx + 1), { cwd: workdir, env: envVars, stdio: ['inherit', 'pipe', 'inherit'] });
process.stdout.write(out);
`, { mode: 0o755 });

  // Helper to build a real tar.gz Solution bundle for mdn-rollout
  const makeBundleTarGz = (versionLabel, outTarPath) => {
    const pkgSrc = join(dir, `pkg-${versionLabel}`);
    mkdirSync(pkgSrc, { recursive: true });
    writeFileSync(join(pkgSrc, 'install.mjs'), `
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const dest = process.argv[2];
mkdirSync(join(dest, 'apps'), { recursive: true });
writeFileSync(join(dest, 'package.json'), JSON.stringify({ name: 'eigos-vm', version: ${JSON.stringify(versionLabel)} }));
writeFileSync(join(dest, 'apps/eigos-vm.js'), \`
const fs = require('node:fs');
const file = process.env.EIGOS_STATE_DIR + '/installation.json';
const action = process.argv[2];
if (action === 'verify') {
  console.log(fs.readFileSync(file, 'utf8'));
} else {
  fs.writeFileSync(file, JSON.stringify({
    instance: 'vm-cust-1',
    storage: 'pg',
    release: 'rel-' + ${JSON.stringify(versionLabel)},
    projection: 'proj-1',
    bindings: 'bind-1',
    runtime: 'rt-1',
    migrationMode: process.env.MDN_MIGRATION_MODE || 'maintenance',
  }));
}
\`);
`);
    execFileSync('tar', ['-czf', outTarPath, '-C', pkgSrc, '.']);
    return createHash('sha256').update(readFileSync(outTarPath)).digest('hex');
  };

  const bundleV1 = join(dir, 'bundle-0.6.0.tar.gz');
  const bundleV2 = join(dir, 'bundle-0.7.0.tar.gz');
  const bundleV3 = join(dir, 'bundle-0.7.1.tar.gz');
  const d1 = makeBundleTarGz('0.6.0', bundleV1);
  const d2 = makeBundleTarGz('0.7.0', bundleV2);
  const d3 = makeBundleTarGz('0.7.1', bundleV3);

  const vmEnv = {
    ...process.env,
    PATH: `${shimBin}:${process.env.PATH}`,
    MDN_ETC_DIR: etcDir,
    MDN_BASE_DIR: baseDir,
    MDN_STATE_DIR: stateDir,
    MDN_NODE_BIN: process.execPath,
  };
  const rolloutScript = join(repoRoot, 'adapters/vm/mdn-rollout');

  // Verify backward-compatible stdin push mode (as used by adapters/vm/mdn-ssh) still works 100%!
  const stdinOut = JSON.parse(execFileSync(rolloutScript, ['apply', 'vm-cust-1', d1, 'maintenance', 'solution'], {
    input: readFileSync(bundleV1),
    encoding: 'utf8',
    env: vmEnv,
  }));
  assert.equal(stdinOut.digest, d1);
  assert.equal(stdinOut.installation.release, 'rel-0.6.0');

  // Stand up Hub + mock health endpoint for Spoke E2E (--config mode AND APOLLO_* daemon mode)
  const pub = makeEd25519();
  const spoke = makeEd25519();
  const privFile = join(dir, 'spoke.key.pem');
  const pubFile = join(dir, 'publisher.pub.pem');
  writeFileSync(privFile, spoke.priv, { mode: 0o600 });
  writeFileSync(pubFile, pub.pub);
  chmodSync(privFile, 0o600);

  healthSrv = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  await new Promise(r => healthSrv.listen(0, '127.0.0.1', r));
  const healthUrl = `http://127.0.0.1:${healthSrv.address().port}/health`;

  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });
  writeFileSync(join(artifactDir, `${d2}.tar.gz`), readFileSync(bundleV2));
  writeFileSync(join(artifactDir, `${d3}.tar.gz`), readFileSync(bundleV3));

  const adminToken = 'apollo-v07-vm-e2e-token-0123456789';
  hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir,
    operatorToken: adminToken,
    publisherPublicKeys: pub.pub,
    requireSignature: true,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;

  for (const [ver, dig, mode] of [['0.7.0', d2, 'online'], ['0.7.1', d3, 'online']]) {
    await hub.registry.registerRelease({
      signatureEnvelope: signReleaseAttestation({
        solution: 'eigos',
        solutionVersion: ver,
        kind: 'solution',
        archiveDigest: dig,
        channel: 'release',
        migration: { mode, reversible: true },
      }, pub.priv, 'ci'),
    });
  }
  await hub.registry.registerInstallation({
    installationId: 'vm-cust-1',
    customer: 'customer-a',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '0.7.0',
    desiredArchiveDigest: d2,
    publicKeyPem: spoke.pub,
  });

  const receiptFile = join(dir, 'receipt.json');
  writeFileSync(receiptFile, JSON.stringify({
    solution: 'eigos',
    solutionVersion: '0.6.0',
    digest: d1,
    release: 'rel-0.6.0',
  }));

  // Mode A: Run spoke.mjs CLI using config derived from deploy/spoke.json.example -> invokes real mdn-rollout with $4 archivePath!
  const spokeCfgPath = join(dir, 'spoke.json');
  writeFileSync(spokeCfgPath, JSON.stringify({
    ...exampleCfg,
    hubUrl,
    installationId: 'vm-cust-1',
    customer: 'customer-a',
    stage: 'production',
    target: 'vm-cust-1',
    solution: 'eigos',
    adapter: rolloutScript,
    receiptFile,
    archiveCacheDir: join(dir, 'cache'),
    privateKeyFile: privFile,
    publisherPublicKeyFile: pubFile,
    healthProbes: { http: [{ name: 'gateway', url: healthUrl, timeoutMs: 2000 }], commands: [] },
  }, null, 2));

  const { stdout: cliStdout } = await execFileAsync(process.execPath, [join(repoRoot, 'spoke.mjs'), `--config=${spokeCfgPath}`], {
    encoding: 'utf8',
    env: vmEnv,
  });
  const cliOut = JSON.parse(cliStdout);
  assert.equal(cliOut.action, 'applied');
  assert.equal(cliOut.receipt.digest, d2);
  assert.equal(cliOut.receipt.installation.release, 'rel-0.7.0');
  assert.equal(cliOut.receipt.installation.migrationMode, 'online');
  assert.equal((await hub.registry.statusOne('vm-cust-1')).drift, 'in_sync');

  // Mode B: Run spoke.mjs CLI WITHOUT --config using APOLLO_* env vars + APOLLO_DAEMON=true to roll out d3!
  const envLoaded = loadSpokeRuntimeConfig({}, {
    APOLLO_HUB_URL: hubUrl,
    APOLLO_INSTALLATION_ID: 'vm-cust-1',
    APOLLO_CUSTOMER: 'customer-a',
    APOLLO_STAGE: 'production',
    APOLLO_ADAPTER: rolloutScript,
    APOLLO_RECEIPT_FILE: receiptFile,
    APOLLO_ARCHIVE_CACHE: join(dir, 'cache'),
    APOLLO_SPOKE_PRIVATE_KEY: privFile,
    APOLLO_PUBLISHER_PUBLIC_KEY: pubFile,
    APOLLO_POLL_INTERVAL_MS: '150',
    APOLLO_HEALTH_URL: healthUrl,
    APOLLO_DAEMON: 'true',
  });
  assert.equal(envLoaded.daemon, true);
  assert.equal(envLoaded.healthUrl, healthUrl);

  await hub.registry.setDesired({ installationId: 'vm-cust-1', desiredSolutionVersion: '0.7.1', desiredArchiveDigest: d3 });
  daemonProc = spawn(process.execPath, [join(repoRoot, 'spoke.mjs')], {
    env: {
      ...vmEnv,
      APOLLO_HUB_URL: hubUrl,
      APOLLO_INSTALLATION_ID: 'vm-cust-1',
      APOLLO_CUSTOMER: 'customer-a',
      APOLLO_STAGE: 'production',
      APOLLO_ADAPTER: rolloutScript,
      APOLLO_RECEIPT_FILE: receiptFile,
      APOLLO_ARCHIVE_CACHE: join(dir, 'cache'),
      APOLLO_SPOKE_PRIVATE_KEY: privFile,
      APOLLO_PUBLISHER_PUBLIC_KEY: pubFile,
      APOLLO_POLL_INTERVAL_MS: '150',
      APOLLO_HEALTH_URL: healthUrl,
      APOLLO_DAEMON: 'true',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  // The adapter starts multiple real processes. Wait for the Hub to confirm the
  // rollout and probe, allowing for contention on a busy development host.
  daemonProc.stdout.resume();
  daemonProc.stderr.resume();
  const deadline = Date.now() + 60_000;
  let finalVmStatus;
  for (;;) {
    const { exitCode, signalCode } = daemonProc;
    if (exitCode !== null || signalCode !== null) {
      assert.fail(`Spoke exited before confirming the rollout (code=${exitCode}, signal=${signalCode})`);
    }
    finalVmStatus = await hub.registry.statusOne('vm-cust-1');
    if (finalVmStatus.actual?.archiveDigest === d3 && finalVmStatus.drift === 'in_sync' &&
        finalVmStatus.lastSuccessfulProbeAt) break;
    if (Date.now() >= deadline) {
      assert.fail(`Spoke did not converge to ${d3} within 60s (actual=${finalVmStatus.actual?.archiveDigest}, drift=${finalVmStatus.drift}, probe=${finalVmStatus.lastSuccessfulProbeAt})`);
    }
    await new Promise(r => setTimeout(r, 100));
  }
  assert.equal(finalVmStatus.actual?.archiveDigest, d3);
  assert.equal(finalVmStatus.drift, 'in_sync');
  assert.ok(finalVmStatus.lastSuccessfulProbeAt);

  daemonProc.kill('SIGTERM');
  const exitCode = await new Promise(r => daemonProc.once('exit', r));
  assert.equal(exitCode, 0);
  daemonProc = null;

  // 3. P1-4: deploy.mjs recover reconciles a half-corrupted target when verify fails and prior verified archive is present
  const deployDir = join(dir, 'deploy-recover');
  mkdirSync(deployDir, { recursive: true });
  const recAdapter = join(deployDir, 'adapter');
  writeFileSync(recAdapter, `#!/usr/bin/env node
const fs = require('node:fs');
const [op, target, digest] = process.argv.slice(2);
const statePath = __dirname + '/target-' + target;
if (op === 'apply') {
  if (fs.existsSync(__dirname + '/crash-mid-apply')) {
    // Corrupt target state mid-upgrade before crashing!
    fs.writeFileSync(statePath, 'CORRUPTED_PARTIAL_STATE');
    process.exit(1);
  }
  fs.writeFileSync(statePath, digest);
}
const current = fs.existsSync(statePath) ? fs.readFileSync(statePath, 'utf8') : '';
if (current !== digest) {
  console.error('verify_mismatch: expected ' + digest + ', got ' + current);
  process.exit(1);
}
console.log(JSON.stringify({
  target,
  digest: current,
  installation: {
    instance: target,
    storage: 'pg',
    release: 'rel-' + current.slice(0, 8),
    projection: 'p1',
    bindings: 'b1',
    runtime: 'rt1',
  },
}));
`, { mode: 0o700 });

  const deployCfg = join(deployDir, 'config.json');
  writeFileSync(deployCfg, JSON.stringify({
    solution: 'eigos',
    database: join(deployDir, 'journal.sqlite'),
    adapter: recAdapter,
    targets: { dev: 'rec-dev', staging: 'rec-stage', production: 'rec-prod' },
  }));
  const runDeploy = (...args) => JSON.parse(execFileSync(process.execPath, [
    join(repoRoot, 'deploy.mjs'),
    args[0],
    deployCfg,
    ...args.slice(1),
  ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }));

  const archA = join(deployDir, 'a.tgz');
  const archB = join(deployDir, 'b.tgz');
  writeFileSync(archA, 'verified-v1-bytes');
  writeFileSync(archB, 'broken-v2-bytes');
  const shaA = sha('verified-v1-bytes');
  const shaB = sha('broken-v2-bytes');

  const planA = runDeploy('plan', 'dev', archA, shaA);
  runDeploy('apply', planA.id);
  assert.equal(runDeploy('status', 'dev').digest, shaA);

  const planB = runDeploy('plan', 'dev', archB, shaB);
  writeFileSync(join(deployDir, 'crash-mid-apply'), '');
  assert.throws(() => runDeploy('apply', planB.id));
  rmSync(join(deployDir, 'crash-mid-apply'));

  // Target now has 'CORRUPTED_PARTIAL_STATE': verify(planB) fails, AND recover's initial verify(planA) ALSO fails -> recover re-applies planA!
  assert.throws(() => runDeploy('verify', planB.id));
  const recovered = runDeploy('recover', planB.id);
  assert.equal(recovered.digest, shaA);
  assert.equal(runDeploy('status', 'dev').digest, shaA);
  const hist = runDeploy('history');
  assert.equal(hist.find(r => r.id === planB.id).state, 'recovered');
});

test('PR #2 Review Regressions: (1) null-migration function/overlay solver+spoke parity, (2) post-probe failure preserves appliedState, (3) dependency-free planDigest CR, (4) deploy.mjs recover recall gate, (5) keep-alive timeout resilience across sync adapter', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v07-pr2-review-'));
  let hub;
  let gatewaySrv;
  t.after(async () => {
    if (hub) await hub.close();
    if (gatewaySrv) {
      gatewaySrv.closeAllConnections?.();
      await new Promise(r => gatewaySrv.close(r));
    }
    rmSync(dir, { recursive: true, force: true });
  });

  const pub = makeEd25519();
  const spoke = makeEd25519();
  const adminToken = 'apollo-v07-pr2-review-token-0123456789';
  const approverToken = 'apollo-v07-pr2-bob-approver-0123456789';
  const db = testDatabase(t);
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });

  const dBase060 = sha('pr2-eigos-0.6.0');
  const dFnNullMig = sha('pr2-fn-tax-1.0.0-null-mig');
  const dBase070 = sha('pr2-eigos-0.7.0-postprobe-fail');
  const dBase071 = sha('pr2-eigos-0.7.1-nodep-plandigest-slow');
  writeFileSync(join(artifactDir, `${dBase060}.tar.gz`), 'pr2-eigos-0.6.0');
  writeFileSync(join(artifactDir, `${dFnNullMig}.tar.gz`), 'pr2-fn-tax-1.0.0-null-mig');
  writeFileSync(join(artifactDir, `${dBase070}.tar.gz`), 'pr2-eigos-0.7.0-postprobe-fail');
  writeFileSync(join(artifactDir, `${dBase071}.tar.gz`), 'pr2-eigos-0.7.1-nodep-plandigest-slow');

  let fakeNowMs = Date.parse('2026-12-03T10:00:00Z');
  const nowFn = () => new Date(fakeNowMs);

  let gatewayHealthy = true;
  let failWhenTargetHasDigest = null;
  const targetDigestFile = join(dir, 'live-target-digest.txt');

  gatewaySrv = createServer((req, res) => {
    const installed = existsSync(targetDigestFile) ? readFileSync(targetDigestFile, 'utf8').trim() : '';
    if (!gatewayHealthy || (failWhenTargetHasDigest && installed === failWhenTargetHasDigest)) {
      res.writeHead(503, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'boot_migration_degraded' }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  // Aggressive 200ms keepAliveTimeout to exercise stale socket expiry during synchronous adapter execution!
  gatewaySrv.keepAliveTimeout = 200;
  gatewaySrv.headersTimeout = 5000;
  await new Promise(r => gatewaySrv.listen(0, '127.0.0.1', r));
  const gatewayUrl = `http://127.0.0.1:${gatewaySrv.address().port}/health`;

  hub = createApolloHubServer({
    ...db,
    artifactDir,
    operatorToken: adminToken,
    principals: [{ id: 'bob', role: 'approver', token: approverToken }],
    publisherPublicKeys: pub.pub,
    requireSignature: true,
    nowFn,
  });
  hub.server.keepAliveTimeout = 200;
  hub.server.headersTimeout = 5000;
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;

  const opFetch = async (path, init = {}, tok = adminToken) => {
    const res = await fetch(`${hubUrl}${path}`, {
      ...init,
      headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/json', ...(init.headers || {}) },
    });
    return { status: res.status, body: await res.json() };
  };

  // Register releases:
  // - eigos@0.6.0 (online)
  // - fn-tax@1.0.0 (kind='function', migration: null -> omitted! Depends on eigos >=0.6.0)
  // - eigos@0.7.0 (online, no dependencies)
  // - eigos@0.7.1 (online, no dependencies)
  for (const meta of [
    { solution: 'eigos', solutionVersion: '0.6.0', kind: 'solution', archiveDigest: dBase060, channel: 'release', migration: { mode: 'online', reversible: true } },
    { solution: 'fn-tax', solutionVersion: '1.0.0', kind: 'function', archiveDigest: dFnNullMig, channel: 'release', dependencies: { eigos: '>=0.6.0 <1.0.0' }, migration: null },
    { solution: 'eigos', solutionVersion: '0.7.0', kind: 'solution', archiveDigest: dBase070, channel: 'release', migration: { mode: 'online', reversible: true } },
    { solution: 'eigos', solutionVersion: '0.7.1', kind: 'solution', archiveDigest: dBase071, channel: 'release', migration: { mode: 'online', reversible: true } },
  ]) {
    const sig = signReleaseAttestation({ ...meta, signedAt: nowFn().toISOString() }, pub.priv, 'ci');
    const reg = await opFetch('/api/v1/releases', { method: 'POST', body: JSON.stringify({ signatureEnvelope: sig }) });
    assert.equal(reg.status, 201);
  }

  const applyCounterFile = join(dir, 'apply-counter.log');
  const adapter = join(dir, 'adapter');
  writeFileSync(adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const [op, target, digest] = process.argv.slice(2);
if (op === 'apply') {
  fs.appendFileSync(${JSON.stringify(applyCounterFile)}, digest + '|' + (process.env.MDN_MIGRATION_MODE || '') + '\\n');
  fs.writeFileSync(${JSON.stringify(targetDigestFile)}, digest);
  if (digest === ${JSON.stringify(dBase071)}) {
    // Synchronously block event loop for 500ms (> 200ms keepAliveTimeout on both Hub and Gateway!)
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 500);
  }
}
console.log(JSON.stringify({
  target,
  digest,
  installation: { instance: target, storage: 'pg', release: 'rel-' + digest.slice(0, 8), projection: 'p1', bindings: 'b1', runtime: 'rt1' },
}));
`, { mode: 0o700 });

  // --- Item (1): Signed function release with omitted migration (migration: null) in a 2-step plan ---
  await opFetch('/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'fn-plan-inst',
      customer: 'acme',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'fn-tax',
      desiredSolutionVersion: '1.0.0',
      desiredArchiveDigest: dFnNullMig,
      // Outside Saturday window -> proves solver + checkPlanGate + Spoke all agree fn-tax defaults to 'online'!
      maintenanceWindow: { daysOfWeek: [6], startHour: 2, startMinute: 0, durationMinutes: 60, timezoneOffsetMinutes: 0, enforceForAll: false },
      publicKeyPem: spoke.pub,
    }),
  });
  const fnReceiptFile = join(dir, 'fn-receipt.json');
  writeFileSync(fnReceiptFile, JSON.stringify({ solution: 'fn-tax', solutionVersion: '0.0.1', digest: sha('init-fn') }));

  const fnApplied = await reconcileOnce({
    hubUrl,
    installationId: 'fn-plan-inst',
    customer: 'acme',
    stage: 'production',
    adapter,
    receiptFile: fnReceiptFile,
    healthProbes: { http: [{ name: 'gateway', url: gatewayUrl, timeoutMs: 2000 }] },
    privateKeyPem: spoke.priv,
    publisherPublicKeys: pub.pub,
    requirePublisherSignature: true,
    now: nowFn,
  });
  assert.equal(fnApplied.action, 'applied_plan');
  assert.equal(fnApplied.appliedReceipts.length, 2);
  assert.equal(fnApplied.directive.requiresMaintenanceWindow, false);

  // --- Item (2): Post-probe failure preserves appliedState (when rollbackOnFailure: false) & prevents re-apply loop ---
  await opFetch('/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'sol-inst',
      customer: 'acme',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '0.7.0',
      desiredArchiveDigest: dBase070,
      requireApproval: false,
      publicKeyPem: spoke.pub,
    }),
  });
  const solReceiptFile = join(dir, 'sol-receipt.json');
  writeFileSync(solReceiptFile, JSON.stringify({ solution: 'eigos', solutionVersion: '0.6.0', digest: dBase060, release: 'rel-060' }));
  writeFileSync(targetDigestFile, dBase060);
  rmSync(applyCounterFile, { force: true });

  // Pre-apply probe sees dBase060 (200 OK); as soon as adapter installs dBase070, postProbe gets 503!
  failWhenTargetHasDigest = dBase070;
  fakeNowMs += 5_000;
  await assert.rejects(
    () => reconcileOnce({
      hubUrl,
      installationId: 'sol-inst',
      customer: 'acme',
      stage: 'production',
      adapter,
      receiptFile: solReceiptFile,
      rollbackOnFailure: false,
      healthProbes: { http: [{ name: 'gateway', url: gatewayUrl, timeoutMs: 2000 }] },
      privateKeyPem: spoke.priv,
      publisherPublicKeys: pub.pub,
      requirePublisherSignature: true,
      now: nowFn,
    }),
    /health_probe_failed: gateway:HTTP_503/,
  );

  // Local receipt AND Hub actual state MUST reflect the newly applied 0.7.0 digest (unhealthy), NOT stale 0.6.0!
  const diskAfterPostProbeFail = JSON.parse(readFileSync(solReceiptFile, 'utf8'));
  assert.equal(diskAfterPostProbeFail.digest, dBase070);
  assert.equal(diskAfterPostProbeFail.solutionVersion, '0.7.0');
  assert.equal(diskAfterPostProbeFail.health.status, 'unhealthy');

  const hubAfterPostProbeFail = await hub.registry.statusOne('sol-inst');
  assert.equal(hubAfterPostProbeFail.actual.archiveDigest, dBase070);
  assert.equal(hubAfterPostProbeFail.actual.solutionVersion, '0.7.0');
  assert.equal(hubAfterPostProbeFail.healthStatus, 'unhealthy');
  assert.equal(readFileSync(applyCounterFile, 'utf8').trim().split('\n').length, 1);

  // Next poll while still unhealthy MUST noop (zero repeated re-application of dBase070)!
  fakeNowMs += 5_000;
  const secondPollWhileBroken = await reconcileOnce({
    hubUrl,
    installationId: 'sol-inst',
    customer: 'acme',
    stage: 'production',
    adapter,
    receiptFile: solReceiptFile,
    rollbackOnFailure: false,
    healthProbes: { http: [{ name: 'gateway', url: gatewayUrl, timeoutMs: 2000 }] },
    privateKeyPem: spoke.priv,
    publisherPublicKeys: pub.pub,
    requirePublisherSignature: true,
    now: nowFn,
  });
  assert.equal(secondPollWhileBroken.action, 'noop');
  assert.equal(secondPollWhileBroken.reason, 'unhealthy_on_desired_digest');
  assert.equal(readFileSync(applyCounterFile, 'utf8').trim().split('\n').length, 1, 'Must not re-apply already installed digest');

  // Once Gateway recovers, next poll heals to in_sync!
  failWhenTargetHasDigest = null;
  fakeNowMs += 5_000;
  const healedPoll = await reconcileOnce({
    hubUrl,
    installationId: 'sol-inst',
    customer: 'acme',
    stage: 'production',
    adapter,
    receiptFile: solReceiptFile,
    healthProbes: { http: [{ name: 'gateway', url: gatewayUrl, timeoutMs: 2000 }] },
    privateKeyPem: spoke.priv,
    publisherPublicKeys: pub.pub,
    requirePublisherSignature: true,
    now: nowFn,
  });
  assert.equal(healedPoll.action, 'noop');
  assert.equal((await hub.registry.statusOne('sol-inst')).drift, 'in_sync');

  // --- Items (3) & (5): Dependency-free single-step release approved by planDigest ONLY + 500ms sync adapter (>200ms keepAliveTimeout) ---
  await opFetch('/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'sol-inst',
      customer: 'acme',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '0.7.1',
      desiredArchiveDigest: dBase071,
      requireApproval: true,
      minApprovals: 1,
      publicKeyPem: spoke.pub,
    }),
  });

  const singleSolved = (await opFetch('/api/v1/solve', {
    method: 'POST',
    body: JSON.stringify({ installationId: 'sol-inst', targetProduct: 'eigos', targetDigest: dBase071 }),
  })).body;
  assert.equal(singleSolved.steps.length, 1);

  // Create CR with planDigest ONLY (no archiveDigest -> archive_digest column gets planDigest, NOT dBase071!)
  const planOnlyCr = (await opFetch('/api/v1/change-requests', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'sol-inst',
      planDigest: singleSolved.planDigest,
      reason: 'Approve single-step release by planDigest',
    }),
  })).body;
  assert.notEqual(planOnlyCr.archiveDigest, dBase071);
  assert.equal(planOnlyCr.planDigest, singleSolved.planDigest);
  const planOnlyApp = await opFetch(`/api/v1/change-requests/${planOnlyCr.id}/approve`, {
    method: 'POST',
    body: '{}',
  }, approverToken);
  assert.equal(planOnlyApp.status, 200);

  // Trigger rollout: pre-apply probe opens HTTP socket -> adapter blocks synchronously 500ms (>200ms keepAliveTimeout) -> postProbe + postReport succeed!
  fakeNowMs += 5_000;
  const slowApplied = await reconcileOnce({
    hubUrl,
    installationId: 'sol-inst',
    customer: 'acme',
    stage: 'production',
    adapter,
    receiptFile: solReceiptFile,
    healthProbes: { http: [{ name: 'gateway', url: gatewayUrl, timeoutMs: 2000 }] },
    privateKeyPem: spoke.priv,
    publisherPublicKeys: pub.pub,
    requirePublisherSignature: true,
    now: nowFn,
  });
  assert.equal(slowApplied.action, 'applied');
  assert.equal(slowApplied.postReport.health.status, 'healthy');
  assert.equal((await hub.registry.statusOne('sol-inst')).drift, 'in_sync');

  // --- Item (4): deploy.mjs recover rechecks Fleet recall & pause gates before re-applying an archive ---
  const recDir = join(dir, 'deploy-gate-recover');
  mkdirSync(recDir, { recursive: true });
  const recFleetDb = testDatabase(t);
  const recDeployDb = join(recDir, 'deploy.sqlite');
  const recAdapter = join(recDir, 'adapter');
  writeFileSync(recAdapter, `#!/usr/bin/env node
const fs = require('node:fs');
const [op, target, digest] = process.argv.slice(2);
const f = __dirname + '/state-' + target;
if (op === 'apply') {
  if (fs.existsSync(__dirname + '/corrupt-next')) {
    fs.writeFileSync(f, 'CORRUPTED');
    process.exit(1);
  }
  fs.writeFileSync(f, digest);
}
const cur = fs.existsSync(f) ? fs.readFileSync(f, 'utf8') : '';
if (cur !== digest) process.exit(1);
console.log(JSON.stringify({ target, digest: cur, installation: { instance: target, storage: 'pg', release: 'r-' + cur.slice(0, 6), projection: 'p', bindings: 'b', runtime: 'rt' } }));
`, { mode: 0o700 });

  const recCfg = join(recDir, 'config.json');
  writeFileSync(recCfg, JSON.stringify({
    solution: 'eigos',
    database: recDeployDb,
    adapter: recAdapter,
    targets: { dev: 'g-dev', staging: 'g-stage', production: 'g-prod' },
    fleet: {
      ...recFleetDb,
      installations: { dev: 'g-dev', staging: 'g-stage', production: 'g-prod' },
    },
  }));

  const archInit = join(recDir, 'init.tgz');
  writeFileSync(archInit, 'initial-bytes');
  const shaInit = sha('initial-bytes');

  const recReg = await testRegistry(t, {}, recFleetDb);
  await recReg.registerInstallation({
    installationId: 'g-dev',
    customer: 'acme',
    stage: 'dev',
    channel: 'dev',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '0.1.0',
    desiredArchiveDigest: shaInit,
  });
  await recReg.close();

  const runDep = (...args) => JSON.parse(execFileSync(process.execPath, [
    join(repoRoot, 'deploy.mjs'),
    args[0],
    recCfg,
    ...args.slice(1),
  ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }));

  // Plan initial rollout, fail mid-apply, then recall shaInit BEFORE recover -> recover MUST refuse to apply recalled archive!
  const pInit = runDep('plan', 'dev', archInit, shaInit);
  writeFileSync(join(recDir, 'corrupt-next'), '');
  assert.throws(() => runDep('apply', pInit.id));
  rmSync(join(recDir, 'corrupt-next'));

  const recReg2 = await testRegistry(t, {}, recFleetDb);
  await recReg2.recallRelease({ archiveDigest: shaInit, reason: 'critical_cve_during_initial_rollout' });
  await recReg2.close();

  assert.throws(() => runDep('recover', pInit.id), /recalled/i);

  // Clear recall -> recover now succeeds cleanly!
  const recReg3 = await testRegistry(t, {}, recFleetDb);
  await recReg3.clearRecall(shaInit);
  await recReg3.close();
  assert.equal(runDep('recover', pInit.id).digest, shaInit);
});
