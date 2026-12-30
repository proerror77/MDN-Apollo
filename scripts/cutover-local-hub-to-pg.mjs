#!/usr/bin/env node
// Idempotent Local Hub SQLite -> PostgreSQL 17 Cutover, Write-Quiescence & Snapshot Proof,
// Deep Post-Migration State Parity Verification, Native Per-Domain Foundry Spoke Probe Config Generator,
// and Staggered 02:45 Compaction Plist Builder.
//
// Defaults strictly to `--dry-run` so invoking without `--apply` never mutates PostgreSQL,
// configuration files, or running launchd services.
import { createHash } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { createConnection } from 'node:net';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { updateEnvFileAtomic, validateLaunchdLabel } from '../adapters/launchd/launchd-helper.mjs';
import { canonicalJson } from '../fleet-report.mjs';
import { verifyAuditRows } from '../fleet-store.mjs';
import { FleetRegistry } from '../fleet.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';
import { isValidFoundryDegradedChecks, isValidFoundryWarningException } from '../spoke.mjs';
import { migrateSqliteToPostgres } from './migrate-sqlite-to-pg.mjs';

const SHA256_REGEX = /^[a-f0-9]{64}$/;

export const DEFAULT_SITE_SPOKE_CONFIG_PATH = join(
  homedir(),
  '.local',
  'share',
  'mdn-apollo-company',
  'spoke-config.json',
);
export const DEFAULT_SITE_COMPACT_PLIST_PATH = join(
  homedir(),
  'Library',
  'LaunchAgents',
  'com.mandonothing.mdn-platform.storage-compact.plist',
);
export const DEFAULT_SITE_COMPACT_SCRIPT_PATH = join(
  homedir(),
  '.local',
  'share',
  'mdn-apollo-local',
  'bin',
  'apollo-compact-storage.mjs',
);
export const DEFAULT_SITE_COMPACT_STDOUT_PATH = join(
  homedir(),
  '.local',
  'share',
  'mdn-apollo-local',
  'logs',
  'storage-compact.out.log',
);
export const DEFAULT_SITE_COMPACT_STDERR_PATH = join(
  homedir(),
  '.local',
  'share',
  'mdn-apollo-local',
  'logs',
  'storage-compact.err.log',
);

function isPlainObject(val) {
  return Boolean(val && typeof val === 'object' && !Array.isArray(val));
}

function xmlEscape(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function xmlUnescape(value) {
  return String(value ?? '')
    .replace(/&apos;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&gt;/g, '>')
    .replace(/&lt;/g, '<')
    .replace(/&amp;/g, '&');
}

function toCanonicalIso(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  if (raw instanceof Date) return raw.toISOString();
  const str = String(raw).trim();
  if (!str) return null;
  const ms = Date.parse(str.includes('T') ? str : `${str.replace(' ', 'T')}Z`);
  if (Number.isNaN(ms)) return str;
  return new Date(ms).toISOString();
}

function sha256FileIfExists(filePath) {
  if (!filePath || !existsSync(filePath)) return null;
  try {
    const st = statSync(filePath);
    if (!st.isFile()) return null;
    return createHash('sha256').update(readFileSync(filePath)).digest('hex');
  } catch {
    return null;
  }
}

function writeFileAtomic(filePath, content, mode = 0o600) {
  if (!filePath || !isAbsolute(filePath)) {
    throw new Error(`Target file path must be absolute: ${filePath}`);
  }
  const parent = dirname(filePath);
  mkdirSync(parent, { recursive: true });
  if (existsSync(filePath) && lstatSync(filePath).isSymbolicLink()) {
    throw new Error(`Refusing atomic write to symlink target: ${filePath}`);
  }
  const tmpPath = join(parent, `.tmp.${basename(filePath)}.${process.pid}.${Date.now()}`);
  writeFileSync(tmpPath, content, { mode });
  chmodSync(tmpPath, mode);
  try {
    renameSync(tmpPath, filePath);
  } catch (err) {
    try { rmSync(tmpPath, { force: true }); } catch {}
    throw err;
  }
  return filePath;
}

function validateOptionalDigest(value, label) {
  if (value === undefined || value === null || value === '') return null;
  const clean = String(value).trim();
  if (!SHA256_REGEX.test(clean)) {
    throw new Error(`Invalid ${label} (expected 64-hex SHA-256): ${value}`);
  }
  return clean;
}

// ---------------------------------------------------------------------------
// 1. Write-Quiescence Proof & Consistent SQLite Source Snapshot
// ---------------------------------------------------------------------------

/**
 * Verifies that the local Apollo Hub is stopped / unreachable (`ECONNREFUSED`) on `hubUrl`
 * before snapshotting SQLite so no active Hub process can continue writing to `fleet.sqlite`.
 */
export async function assertHubWriteQuiesced(hubUrl, { timeoutMs = 1500 } = {}) {
  if (typeof hubUrl !== 'string' || !hubUrl.trim()) {
    throw new Error('Write-quiescence check requires a valid hubUrl');
  }
  let parsed;
  try {
    parsed = new URL(hubUrl.trim());
  } catch (err) {
    throw new Error(`Invalid hubUrl "${hubUrl}" for write-quiescence check: ${err.message}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported hubUrl protocol for write-quiescence check: ${parsed.protocol}`);
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  const port = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80);
  if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) {
    throw new Error(`Invalid host/port in hubUrl: ${hubUrl}`);
  }

  const probeOutcome = await new Promise((resolvePromise) => {
    let settled = false;
    const finish = (outcome) => {
      if (settled) return;
      settled = true;
      try { socket.destroy(); } catch {}
      resolvePromise(outcome);
    };
    const socket = createConnection({ host, port });
    socket.setTimeout(Math.max(200, Number(timeoutMs) || 1500));
    socket.once('connect', () => finish({ reachable: true, code: 'CONNECTED' }));
    socket.once('timeout', () => finish({ reachable: null, code: 'ETIMEDOUT' }));
    socket.once('error', (err) => finish({ reachable: false, code: err?.code ?? 'UNKNOWN', message: err?.message }));
  });

  if (probeOutcome.reachable === true) {
    throw new Error(
      `Refusing cutover: Apollo Hub is still active and listening at ${hubUrl}; stop the Hub service to guarantee SQLite write-quiescence before cutover`,
    );
  }
  if (probeOutcome.code !== 'ECONNREFUSED') {
    throw new Error(
      `Refusing cutover: unable to prove Apollo Hub write-quiescence at ${hubUrl} (expected ECONNREFUSED, got ${probeOutcome.code}${probeOutcome.message ? `: ${probeOutcome.message}` : ''})`,
    );
  }

  return {
    quiesced: true,
    hubUrl: parsed.origin,
    host,
    port,
    code: probeOutcome.code,
  };
}

function captureSqliteFingerprintWithHandle(sqlitePath, dbHandle) {
  const dataVersionRow = dbHandle.prepare('PRAGMA data_version').get();
  let maxEventSeq = 0;
  let headEventHash = null;
  try {
    const headRow = dbHandle.prepare(
      'SELECT seq, event_hash FROM fleet_events ORDER BY seq DESC LIMIT 1',
    ).get();
    if (headRow) {
      maxEventSeq = Number(headRow.seq ?? 0);
      headEventHash = headRow.event_hash ?? null;
    }
  } catch {
    maxEventSeq = 0;
    headEventHash = null;
  }

  return {
    sqliteFileSha256: sha256FileIfExists(sqlitePath),
    walFileSha256: sha256FileIfExists(`${sqlitePath}-wal`),
    shmFileSha256: sha256FileIfExists(`${sqlitePath}-shm`),
    dataVersion: Number(dataVersionRow?.data_version ?? 0),
    maxEventSeq,
    headEventHash,
  };
}

function assertSqliteFingerprintsEqual(baseline, current, stageLabel, { ignoreShm = false } = {}) {
  const fields = [
    'dataVersion',
    'maxEventSeq',
    'headEventHash',
    'sqliteFileSha256',
    'walFileSha256',
    ...(ignoreShm ? [] : ['shmFileSha256']),
  ];
  const diffs = [];
  for (const field of fields) {
    if (baseline[field] !== current[field]) {
      diffs.push(`${field}: before=${JSON.stringify(baseline[field])}, now=${JSON.stringify(current[field])}`);
    }
  }
  if (diffs.length > 0) {
    throw new Error(
      `Live SQLite source mutated during cutover (${stageLabel}); aborting before finalizing cutover: ${diffs.join('; ')}`,
    );
  }
}

/**
 * Fingerprints the SQLite source (`sqliteFileSha256`, `walFileSha256`, `shmFileSha256`,
 * `PRAGMA data_version`, and `MAX(seq)` / `headEventHash` of `fleet_events`), materializes
 * a transactionally consistent immutable point-in-time snapshot via `VACUUM INTO`,
 * acquires and holds an open `BEGIN IMMEDIATE` write-guard transaction on the live SQLite
 * database (blocking all concurrent writers with `SQLITE_BUSY` across PG migration, parity
 * verification, AND atomic config switch!), and rolls back cleanly with zero bytes mutated in `close()`.
 */
export function snapshotQuiescedSqliteSource(sqlitePath, { lockTimeoutMs = 1000 } = {}) {
  if (!sqlitePath || !isAbsolute(sqlitePath) || !existsSync(sqlitePath)) {
    throw new Error(`SQLite source file must exist at an absolute path: ${sqlitePath}`);
  }
  const tempDir = mkdtempSync(join(tmpdir(), 'apollo-sqlite-cutover-snap-'));
  const snapshotPath = join(tempDir, 'fleet-snapshot.sqlite');
  const guardDb = new DatabaseSync(sqlitePath);
  let holdingWriteLock = false;

  try {
    guardDb.exec(`PRAGMA busy_timeout = ${Math.max(50, Number(lockTimeoutMs) || 1000)}`);
    const initialFingerprint = captureSqliteFingerprintWithHandle(sqlitePath, guardDb);
    const escapedSnapPath = snapshotPath.replace(/'/g, "''");
    guardDb.exec(`VACUUM INTO '${escapedSnapPath}'`);
    chmodSync(snapshotPath, 0o600);

    // Acquire and hold `BEGIN IMMEDIATE` write lock on live SQLite continuously until config files switch.
    // (`BEGIN IMMEDIATE` updates the WAL-index `-shm` lock byte in memory without touching `.sqlite` or `-wal`.)
    guardDb.exec('BEGIN IMMEDIATE');
    holdingWriteLock = true;

    const postSnapshotFingerprint = captureSqliteFingerprintWithHandle(sqlitePath, guardDb);
    assertSqliteFingerprintsEqual(
      initialFingerprint,
      postSnapshotFingerprint,
      'acquiring_begin_immediate_write_lock',
      { ignoreShm: true },
    );

    let closed = false;
    return {
      snapshotPath,
      holdingWriteLock: () => holdingWriteLock && !closed,
      initialFingerprint,
      postSnapshotFingerprint,
      verifyUnchanged(stageLabel = 'post_migration') {
        if (closed) throw new Error('Snapshot guard lock already closed');
        const latest = captureSqliteFingerprintWithHandle(sqlitePath, guardDb);
        assertSqliteFingerprintsEqual(postSnapshotFingerprint, latest, stageLabel);
        return latest;
      },
      close() {
        if (closed) return;
        closed = true;
        if (holdingWriteLock) {
          try { guardDb.exec('ROLLBACK'); } catch {}
          holdingWriteLock = false;
        }
        try { guardDb.close(); } catch {}
        try { rmSync(tempDir, { recursive: true, force: true }); } catch {}
      },
    };
  } catch (err) {
    if (holdingWriteLock) {
      try { guardDb.exec('ROLLBACK'); } catch {}
    }
    try { guardDb.close(); } catch {}
    try { rmSync(tempDir, { recursive: true, force: true }); } catch {}
    throw err;
  }
}

// ---------------------------------------------------------------------------
// 2. Deep Canonical State Parity Verification (SQLite <-> PostgreSQL 17)
// ---------------------------------------------------------------------------

function normalizeInstallationState(raw, publicKeyPemOverride = undefined) {
  const installationId = raw?.installationId ?? raw?.installation_id ?? null;
  return {
    installationId,
    customer: raw?.customer ?? null,
    stage: raw?.stage ?? null,
    channel: raw?.channel ?? null,
    desiredSolution: raw?.desired?.solution ?? raw?.desiredSolution ?? raw?.desired_solution ?? null,
    desiredSolutionVersion:
      raw?.desired?.solutionVersion ?? raw?.desiredSolutionVersion ?? raw?.desired_solution_version ?? null,
    desiredArchiveDigest:
      raw?.desired?.archiveDigest ?? raw?.desiredArchiveDigest ?? raw?.desired_archive_digest ?? null,
    paused: Boolean(raw?.paused ?? false),
    pauseReason: raw?.pauseReason ?? raw?.pause_reason ?? null,
    failedTargetDigest: raw?.failedTargetDigest ?? raw?.failed_target_digest ?? null,
    resumeGeneration: Number(raw?.resumeGeneration ?? raw?.resume_generation ?? 0),
    autoTrackChannel: Boolean(raw?.autoTrackChannel ?? raw?.auto_track_channel ?? false),
    publicKeyPem: publicKeyPemOverride !== undefined
      ? (publicKeyPemOverride ?? null)
      : (raw?.publicKeyPem ?? raw?.public_key_pem ?? null),
    componentsCanonical: canonicalJson(raw?.components ?? null),
    healthStatus: raw?.healthStatus ?? raw?.health_status ?? 'unknown',
  };
}

function normalizeReleaseState(raw) {
  if (typeof raw === 'string') {
    return {
      archiveDigest: raw,
      solution: null,
      solutionVersion: null,
      kind: 'solution',
      channel: null,
      sealed: false,
    };
  }
  return {
    archiveDigest: raw?.archiveDigest ?? raw?.archive_digest ?? null,
    solution: raw?.solution ?? null,
    solutionVersion: raw?.solutionVersion ?? raw?.solution_version ?? null,
    kind: raw?.kind ?? 'solution',
    channel: raw?.channel ?? null,
    sealed: Boolean(raw?.sealed ?? false),
  };
}

function normalizeWaveState(raw) {
  return {
    id: raw?.id ?? null,
    status: raw?.state ?? raw?.status ?? null,
    solution: raw?.solution ?? null,
    solutionVersion: raw?.solutionVersion ?? raw?.solution_version ?? null,
    archiveDigest: raw?.archiveDigest ?? raw?.archive_digest ?? null,
    currentStageIndex: Number(raw?.currentBatch ?? raw?.currentStageIndex ?? raw?.current_batch ?? 0),
  };
}

function normalizeChangeRequestState(raw) {
  const planDigest = raw?.planDigest ?? raw?.plan_digest ?? null;
  return {
    id: raw?.id ?? null,
    status: raw?.state ?? raw?.status ?? null,
    kind: raw?.kind ?? (planDigest ? 'plan' : 'release'),
    installationId: raw?.installationId ?? raw?.installation_id ?? null,
    solution: raw?.solution ?? null,
    archiveDigest: raw?.archiveDigest ?? raw?.archive_digest ?? null,
    planDigest,
  };
}

function normalizeRecallState(raw) {
  const clearedAt = toCanonicalIso(raw?.clearedAt ?? raw?.cleared_at ?? null);
  return {
    archiveDigest: raw?.archiveDigest ?? raw?.archive_digest ?? null,
    active: raw?.active !== undefined ? Boolean(raw.active) : clearedAt === null,
    clearedAt,
  };
}

async function readStoreInstallations(store, label) {
  if (typeof store?.status === 'function') {
    return (await store.status()) ?? [];
  }
  if (typeof store?.listInstallations === 'function') {
    return (await store.listInstallations()) ?? [];
  }
  throw new Error(`${label} store must expose status() or listInstallations()`);
}

async function readStoreCollection(store, methodName, args, label) {
  if (typeof store?.[methodName] !== 'function') {
    throw new Error(`${label} store must expose ${methodName}()`);
  }
  return (await store[methodName](...args)) ?? [];
}

async function readReportSummariesIfSupported(store) {
  if (typeof store?.summarizeInstallationReports === 'function') {
    return await store.summarizeInstallationReports();
  }
  // Real SQLite FleetRegistry (`store.db`)
  if (store?.db && typeof store.db.prepare === 'function') {
    const out = new Map();
    const counts = store.db.prepare(
      'SELECT installation_id, COUNT(*) AS n FROM fleet_reports GROUP BY installation_id',
    ).all();
    const latestStmt = store.db.prepare(
      'SELECT report_digest, health_status FROM fleet_reports WHERE installation_id=? ORDER BY reported_at_ms DESC, received_at DESC, rowid DESC LIMIT 1',
    );
    for (const row of counts) {
      const latest = latestStmt.get(row.installation_id);
      out.set(row.installation_id, {
        count: Number(row.n ?? 0),
        latestReportDigest: latest?.report_digest ?? null,
        latestHealthStatus: latest?.health_status ?? null,
      });
    }
    return out;
  }
  // Real PostgreSQL PgFleetRegistry (`store.pool` + `store._t`)
  if (store?.pool && typeof store.pool.query === 'function' && typeof store._t === 'function') {
    const out = new Map();
    const table = store._t('fleet_reports');
    const res = await store.pool.query(`
      SELECT
        c.installation_id,
        c.report_count,
        l.report_digest,
        l.health_status
      FROM (
        SELECT installation_id, COUNT(*)::INT AS report_count
        FROM ${table}
        GROUP BY installation_id
      ) c
      LEFT JOIN LATERAL (
        SELECT report_digest, health_status
        FROM ${table} fr
        WHERE fr.installation_id = c.installation_id
        ORDER BY fr.reported_at_ms DESC, fr.received_at DESC, fr.id DESC
        LIMIT 1
      ) l ON TRUE
    `);
    for (const row of res.rows) {
      out.set(row.installation_id, {
        count: Number(row.report_count ?? 0),
        latestReportDigest: row.report_digest ?? null,
        latestHealthStatus: row.health_status ?? null,
      });
    }
    return out;
  }
  return null;
}

/**
 * Strictly verifies deep field-level post-migration parity between an Apollo SQLite FleetRegistry
 * and a PostgreSQL 17 PgFleetRegistry (or compatible store interface):
 *   - `installations`: `customer`, `stage`, `channel`, `desiredSolution`, `desiredSolutionVersion`,
 *     `desiredArchiveDigest`, `paused`, `pauseReason`, `failedTargetDigest`, `resumeGeneration`,
 *     `autoTrackChannel`, `publicKeyPem`, `components`
 *   - `releases`: `archiveDigest`, `solution`, `solutionVersion`, `kind`, `channel`, `sealed`
 *   - `waves`: `id`, `status`, `solution`, `solutionVersion`, `archiveDigest`, `currentStageIndex`
 *   - `changeRequests`: `id`, `status`, `kind`, `installationId`, `solution`, `archiveDigest`
 *   - `recalls`: `archiveDigest`, `active`, `clearedAt`
 *   - `reports`: report count per installation & latest `reportDigest` / `healthStatus`
 *   - `fleet_events`: `valid === true`, exact `checked` count, and exact `headHash`
 */
export async function verifySqliteToPgParity(arg1, arg2 = null, arg3 = {}) {
  let sqliteStore = null;
  let pgStore = null;
  let ownsSqlite = false;
  let ownsPg = false;
  let throwOnMismatch = false;

  if (arg2 !== null && typeof arg2 === 'object') {
    sqliteStore = arg1;
    pgStore = arg2;
    throwOnMismatch = Boolean(arg3?.throwOnMismatch);
  } else if (arg1 && typeof arg1 === 'object') {
    sqliteStore = arg1.sqliteRegistry ?? arg1.sqliteStore ?? arg1.sqlite ?? null;
    pgStore = arg1.pgRegistry ?? arg1.pgStore ?? arg1.pg ?? null;
    throwOnMismatch = Boolean(arg1.throwOnMismatch);
    if (!sqliteStore && arg1.sqlitePath) {
      sqliteStore = new FleetRegistry(arg1.sqlitePath);
      ownsSqlite = true;
    }
    if (!pgStore && arg1.databaseUrl) {
      pgStore = new PgFleetRegistry(arg1.databaseUrl, { schema: arg1.schema ?? 'apollo' });
      await pgStore.initialize();
      ownsPg = true;
    }
  }

  if (!sqliteStore || !pgStore) {
    throw new Error(
      'verifySqliteToPgParity requires sqlite and postgres registry instances (or sqlitePath + databaseUrl)',
    );
  }

  try {
    const [
      sqliteRawInsts,
      pgRawInsts,
      sqliteRawReleases,
      pgRawReleases,
      sqliteRawWaves,
      pgRawWaves,
      sqliteRawChangeRequests,
      pgRawChangeRequests,
      sqliteRawRecalls,
      pgRawRecalls,
      sqliteAudit,
      pgAudit,
      sqliteReportMap,
      pgReportMap,
    ] = await Promise.all([
      readStoreInstallations(sqliteStore, 'SQLite'),
      readStoreInstallations(pgStore, 'PostgreSQL'),
      readStoreCollection(sqliteStore, 'listReleases', [], 'SQLite'),
      readStoreCollection(pgStore, 'listReleases', [], 'PostgreSQL'),
      readStoreCollection(sqliteStore, 'listWaves', [], 'SQLite'),
      readStoreCollection(pgStore, 'listWaves', [], 'PostgreSQL'),
      readStoreCollection(sqliteStore, 'listChangeRequests', [], 'SQLite'),
      readStoreCollection(pgStore, 'listChangeRequests', [], 'PostgreSQL'),
      readStoreCollection(sqliteStore, 'listRecalls', [{ includeCleared: true }], 'SQLite'),
      readStoreCollection(pgStore, 'listRecalls', [{ includeCleared: true }], 'PostgreSQL'),
      readStoreCollection(sqliteStore, 'verifyAuditChain', [{ full: true }], 'SQLite'),
      readStoreCollection(pgStore, 'verifyAuditChain', [{ full: true }], 'PostgreSQL'),
      readReportSummariesIfSupported(sqliteStore),
      readReportSummariesIfSupported(pgStore),
    ]);

    const bothSupportPubKeyLookup =
      typeof sqliteStore.getInstallationPublicKey === 'function' &&
      typeof pgStore.getInstallationPublicKey === 'function';

    const mismatches = [];

    // 1. Installations deep field comparison
    const sqliteInstMap = new Map();
    for (const raw of sqliteRawInsts) {
      const id = raw?.installationId ?? raw?.installation_id ?? null;
      if (!id) continue;
      const pubKey = bothSupportPubKeyLookup
        ? await sqliteStore.getInstallationPublicKey(id)
        : undefined;
      sqliteInstMap.set(id, normalizeInstallationState(raw, pubKey));
    }
    const pgInstMap = new Map();
    for (const raw of pgRawInsts) {
      const id = raw?.installationId ?? raw?.installation_id ?? null;
      if (!id) continue;
      const pubKey = bothSupportPubKeyLookup
        ? await pgStore.getInstallationPublicKey(id)
        : undefined;
      pgInstMap.set(id, normalizeInstallationState(raw, pubKey));
    }

    if (sqliteInstMap.size !== pgInstMap.size) {
      mismatches.push(`installation_count_mismatch: sqlite=${sqliteInstMap.size}, postgres=${pgInstMap.size}`);
    }
    for (const [instId, sqInst] of sqliteInstMap.entries()) {
      const pgInst = pgInstMap.get(instId);
      if (!pgInst) {
        mismatches.push(`missing_installation_in_postgres:${instId}`);
        continue;
      }
      const fieldChecks = [
        ['desiredArchiveDigest', 'installation_desired_digest_mismatch'],
        ['desiredSolution', 'installation_desired_solution_mismatch'],
        ['desiredSolutionVersion', 'installation_desired_version_mismatch'],
        ['customer', 'installation_customer_mismatch'],
        ['stage', 'installation_stage_mismatch'],
        ['channel', 'installation_channel_mismatch'],
        ['paused', 'installation_paused_mismatch'],
        ['pauseReason', 'installation_pause_reason_mismatch'],
        ['failedTargetDigest', 'installation_failed_target_digest_mismatch'],
        ['resumeGeneration', 'installation_resume_generation_mismatch'],
        ['autoTrackChannel', 'installation_auto_track_channel_mismatch'],
        ['publicKeyPem', 'installation_public_key_mismatch'],
        ['componentsCanonical', 'installation_components_mismatch'],
        ['healthStatus', 'installation_health_status_mismatch'],
      ];
      for (const [prop, code] of fieldChecks) {
        if (sqInst[prop] !== pgInst[prop]) {
          mismatches.push(
            `${code}:${instId}: sqlite=${JSON.stringify(sqInst[prop])}, postgres=${JSON.stringify(pgInst[prop])}`,
          );
        }
      }
    }
    for (const instId of pgInstMap.keys()) {
      if (!sqliteInstMap.has(instId)) {
        mismatches.push(`unexpected_installation_in_postgres:${instId}`);
      }
    }

    // 2. Releases deep field comparison (`solution`, `solutionVersion`, `kind`, `channel`, `sealed`)
    const sqReleasesByDigest = new Map();
    for (const r of sqliteRawReleases) {
      const norm = normalizeReleaseState(r);
      if (norm.archiveDigest) sqReleasesByDigest.set(norm.archiveDigest, norm);
    }
    const pgReleasesByDigest = new Map();
    for (const r of pgRawReleases) {
      const norm = normalizeReleaseState(r);
      if (norm.archiveDigest) pgReleasesByDigest.set(norm.archiveDigest, norm);
    }

    if (sqliteRawReleases.length !== pgRawReleases.length) {
      mismatches.push(`release_count_mismatch: sqlite=${sqliteRawReleases.length}, postgres=${pgRawReleases.length}`);
    }
    for (const [digest, sqRel] of sqReleasesByDigest.entries()) {
      const pgRel = pgReleasesByDigest.get(digest);
      if (!pgRel) {
        mismatches.push(`missing_release_digest_in_postgres:${digest}`);
        continue;
      }
      for (const prop of ['solution', 'solutionVersion', 'kind', 'channel', 'sealed']) {
        if (sqRel[prop] !== pgRel[prop]) {
          mismatches.push(
            `release_${prop}_mismatch:${digest}: sqlite=${JSON.stringify(sqRel[prop])}, postgres=${JSON.stringify(pgRel[prop])}`,
          );
        }
      }
    }
    for (const digest of pgReleasesByDigest.keys()) {
      if (!sqReleasesByDigest.has(digest)) {
        mismatches.push(`unexpected_release_digest_in_postgres:${digest}`);
      }
    }

    // 3. Waves deep field comparison (`status`, `solution`, `solutionVersion`, `archiveDigest`, `currentStageIndex`)
    if (sqliteRawWaves.length !== pgRawWaves.length) {
      mismatches.push(`wave_count_mismatch: sqlite=${sqliteRawWaves.length}, postgres=${pgRawWaves.length}`);
    }
    const sqWavesById = new Map(sqliteRawWaves.map(normalizeWaveState).filter(w => w.id).map(w => [w.id, w]));
    const pgWavesById = new Map(pgRawWaves.map(normalizeWaveState).filter(w => w.id).map(w => [w.id, w]));
    for (const [waveId, sqWave] of sqWavesById.entries()) {
      const pgWave = pgWavesById.get(waveId);
      if (!pgWave) {
        mismatches.push(`missing_wave_in_postgres:${waveId}`);
        continue;
      }
      for (const prop of ['status', 'solution', 'solutionVersion', 'archiveDigest', 'currentStageIndex']) {
        if (sqWave[prop] !== pgWave[prop]) {
          mismatches.push(
            `wave_${prop}_mismatch:${waveId}: sqlite=${JSON.stringify(sqWave[prop])}, postgres=${JSON.stringify(pgWave[prop])}`,
          );
        }
      }
    }
    for (const waveId of pgWavesById.keys()) {
      if (!sqWavesById.has(waveId)) {
        mismatches.push(`unexpected_wave_in_postgres:${waveId}`);
      }
    }

    // 4. Change requests deep field comparison (`status`, `kind`, `installationId`, `solution`, `archiveDigest`)
    if (sqliteRawChangeRequests.length !== pgRawChangeRequests.length) {
      mismatches.push(
        `change_request_count_mismatch: sqlite=${sqliteRawChangeRequests.length}, postgres=${pgRawChangeRequests.length}`,
      );
    }
    const sqCrsById = new Map(
      sqliteRawChangeRequests.map(normalizeChangeRequestState).filter(cr => cr.id).map(cr => [cr.id, cr]),
    );
    const pgCrsById = new Map(
      pgRawChangeRequests.map(normalizeChangeRequestState).filter(cr => cr.id).map(cr => [cr.id, cr]),
    );
    for (const [crId, sqCr] of sqCrsById.entries()) {
      const pgCr = pgCrsById.get(crId);
      if (!pgCr) {
        mismatches.push(`missing_change_request_in_postgres:${crId}`);
        continue;
      }
      for (const prop of ['status', 'kind', 'installationId', 'solution', 'archiveDigest', 'planDigest']) {
        if (sqCr[prop] !== pgCr[prop]) {
          mismatches.push(
            `change_request_${prop}_mismatch:${crId}: sqlite=${JSON.stringify(sqCr[prop])}, postgres=${JSON.stringify(pgCr[prop])}`,
          );
        }
      }
    }
    for (const crId of pgCrsById.keys()) {
      if (!sqCrsById.has(crId)) {
        mismatches.push(`unexpected_change_request_in_postgres:${crId}`);
      }
    }

    // 5. Recalls deep field comparison (`archiveDigest`, `active`, `clearedAt`)
    if (sqliteRawRecalls.length !== pgRawRecalls.length) {
      mismatches.push(`recall_count_mismatch: sqlite=${sqliteRawRecalls.length}, postgres=${pgRawRecalls.length}`);
    }
    const sqRecallsByDigest = new Map(
      sqliteRawRecalls.map(normalizeRecallState).filter(r => r.archiveDigest).map(r => [r.archiveDigest, r]),
    );
    const pgRecallsByDigest = new Map(
      pgRawRecalls.map(normalizeRecallState).filter(r => r.archiveDigest).map(r => [r.archiveDigest, r]),
    );
    for (const [digest, sqRec] of sqRecallsByDigest.entries()) {
      const pgRec = pgRecallsByDigest.get(digest);
      if (!pgRec) {
        mismatches.push(`missing_recall_in_postgres:${digest}`);
        continue;
      }
      for (const prop of ['active', 'clearedAt']) {
        if (sqRec[prop] !== pgRec[prop]) {
          mismatches.push(
            `recall_${prop}_mismatch:${digest}: sqlite=${JSON.stringify(sqRec[prop])}, postgres=${JSON.stringify(pgRec[prop])}`,
          );
        }
      }
    }
    for (const digest of pgRecallsByDigest.keys()) {
      if (!sqRecallsByDigest.has(digest)) {
        mismatches.push(`unexpected_recall_in_postgres:${digest}`);
      }
    }

    // 6. Reports count per installation & latest `reportDigest` / `healthStatus`
    let totalSqliteReports = null;
    let totalPgReports = null;
    if (sqliteReportMap && pgReportMap) {
      totalSqliteReports = 0;
      totalPgReports = 0;
      for (const s of sqliteReportMap.values()) totalSqliteReports += s.count;
      for (const p of pgReportMap.values()) totalPgReports += p.count;

      const allReportInstIds = new Set([
        ...sqliteInstMap.keys(),
        ...sqliteReportMap.keys(),
        ...pgReportMap.keys(),
      ]);
      for (const instId of allReportInstIds) {
        const sqRep = sqliteReportMap.get(instId) ?? { count: 0, latestReportDigest: null, latestHealthStatus: null };
        const pgRep = pgReportMap.get(instId) ?? { count: 0, latestReportDigest: null, latestHealthStatus: null };
        if (sqRep.count !== pgRep.count) {
          mismatches.push(`report_count_mismatch:${instId}: sqlite=${sqRep.count}, postgres=${pgRep.count}`);
        }
        if (sqRep.latestReportDigest !== pgRep.latestReportDigest) {
          mismatches.push(
            `latest_report_digest_mismatch:${instId}: sqlite=${sqRep.latestReportDigest ?? 'null'}, postgres=${pgRep.latestReportDigest ?? 'null'}`,
          );
        }
        if (sqRep.latestHealthStatus !== pgRep.latestHealthStatus) {
          mismatches.push(
            `latest_report_health_status_mismatch:${instId}: sqlite=${sqRep.latestHealthStatus ?? 'null'}, postgres=${pgRep.latestHealthStatus ?? 'null'}`,
          );
        }
      }
    }

    // 7. Hash-chained `fleet_events` audit chain integrity (`valid === true`, `checked`, `headHash`)
    if (!sqliteAudit || sqliteAudit.valid !== true) {
      mismatches.push(`sqlite_audit_chain_invalid:${sqliteAudit?.reason ?? 'invalid'}`);
    }
    if (!pgAudit || pgAudit.valid !== true) {
      mismatches.push(`postgres_audit_chain_invalid:${pgAudit?.reason ?? 'invalid'}`);
    }
    if (sqliteAudit?.valid === true && pgAudit?.valid === true) {
      if (sqliteAudit.checked !== pgAudit.checked) {
        mismatches.push(
          `audit_chain_checked_count_mismatch: sqlite=${sqliteAudit.checked}, postgres=${pgAudit.checked}`,
        );
      }
      if ((sqliteAudit.headHash ?? null) !== (pgAudit.headHash ?? null)) {
        mismatches.push(
          `audit_chain_head_hash_mismatch: sqlite=${sqliteAudit.headHash ?? 'null'}, postgres=${pgAudit.headHash ?? 'null'}`,
        );
      }
    }

    const report = {
      ok: mismatches.length === 0,
      mismatches,
      summary: {
        installations: {
          sqlite: sqliteInstMap.size,
          postgres: pgInstMap.size,
          ids: [...sqliteInstMap.keys()].sort(),
        },
        releases: {
          sqlite: sqliteRawReleases.length,
          postgres: pgRawReleases.length,
          digests: [...sqReleasesByDigest.keys()].sort(),
        },
        waves: {
          sqlite: sqliteRawWaves.length,
          postgres: pgRawWaves.length,
        },
        changeRequests: {
          sqlite: sqliteRawChangeRequests.length,
          postgres: pgRawChangeRequests.length,
        },
        recalls: {
          sqlite: sqliteRawRecalls.length,
          postgres: pgRawRecalls.length,
        },
        reports: {
          sqlite: totalSqliteReports,
          postgres: totalPgReports,
        },
        auditChain: {
          sqliteValid: Boolean(sqliteAudit?.valid),
          postgresValid: Boolean(pgAudit?.valid),
          sqliteChecked: sqliteAudit?.checked ?? null,
          postgresChecked: pgAudit?.checked ?? null,
          sqliteHeadHash: sqliteAudit?.headHash ?? null,
          postgresHeadHash: pgAudit?.headHash ?? null,
        },
      },
    };

    if (throwOnMismatch && !report.ok) {
      throw new Error(`SQLite -> PostgreSQL 17 parity verification failed: ${mismatches.join('; ')}`);
    }
    return report;
  } finally {
    if (ownsSqlite) sqliteStore.close();
    if (ownsPg) await pgStore.close();
  }
}

// ---------------------------------------------------------------------------
// 3. Live Foundry Domain Discovery, Real Site Spoke Config & Fail-Closed Guard
// ---------------------------------------------------------------------------

async function fetchFoundryStrictHealth(baseUrl, { token = null, timeoutMs = 5000, fetchImpl = fetch } = {}) {
  const cleanUrl = String(baseUrl ?? '').trim().replace(/\/+$/, '');
  const parsed = new URL(cleanUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported Foundry URL protocol: ${parsed.protocol}`);
  }
  const res = await fetchImpl(`${cleanUrl}/health?strict=1`, {
    method: 'GET',
    redirect: 'error',
    signal: AbortSignal.timeout(Math.max(100, Number(timeoutMs) || 5000)),
    headers: {
      accept: 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
  });
  if (res.status !== 200) {
    throw new Error(`Live Foundry health discovery failed at ${cleanUrl}/health?strict=1 (HTTP ${res.status})`);
  }
  const payload = await res.json();
  if (!isPlainObject(payload) || payload.status !== 'ok' || payload.ok === false) {
    throw new Error(`Live Foundry gateway at ${cleanUrl} is not healthy (status=${payload?.status ?? 'invalid'})`);
  }
  if (isPlainObject(payload.extraSolutionsParity)) {
    const drifted = payload.extraSolutionsParity.driftedCount ?? 0;
    if (payload.extraSolutionsParity.ok !== true || drifted !== 0) {
      throw new Error(
        `Refusing to pin drifted live Foundry domain at ${cleanUrl}: extraSolutionsParity ok=${payload.extraSolutionsParity.ok}, driftedCount=${drifted}`,
      );
    }
  }
  const activeCandidate =
    payload.active_candidate_digest ??
    payload.activeCandidateDigest ??
    payload.evolve_provenance?.candidate_digest ??
    payload.evolveProvenance?.candidateDigest ??
    null;

  return {
    foundryVersion: payload.foundryVersion ? String(payload.foundryVersion).trim() : null,
    ontologyRelease: validateOptionalDigest(payload.ontologyRelease ?? payload.release, `${cleanUrl} ontologyRelease`),
    definitionDigest: validateOptionalDigest(payload.definitionDigest, `${cleanUrl} definitionDigest`),
    implementationDigest: validateOptionalDigest(payload.implementationDigest, `${cleanUrl} implementationDigest`),
    engineCoreDigest: validateOptionalDigest(payload.engineCoreDigest, `${cleanUrl} engineCoreDigest`),
    activeCandidateDigest: validateOptionalDigest(activeCandidate, `${cleanUrl} activeCandidateDigest`),
    hasExtraSolutionsParity: isPlainObject(payload.extraSolutionsParity),
  };
}

/**
 * Read-only discovery helper that queries `GET <companyUrl>/health?strict=1` and
 * `GET <personalUrl>/health?strict=1` and returns exact per-domain digest & parity pins
 * ready to pass directly into `buildFoundrySpokeConfig(...)`.
 */
export async function discoverLiveFoundryDomainPins({
  companyUrl = 'http://127.0.0.1:4780',
  personalUrl = 'http://127.0.0.1:4781',
  companyToken = null,
  personalToken = null,
  timeoutMs = 5000,
  fetchImpl = fetch,
} = {}) {
  const [company, personal] = await Promise.all([
    fetchFoundryStrictHealth(companyUrl, { token: companyToken, timeoutMs, fetchImpl }),
    fetchFoundryStrictHealth(personalUrl, { token: personalToken, timeoutMs, fetchImpl }),
  ]);

  return {
    ...(company.foundryVersion ? { companyFoundryVersion: company.foundryVersion } : {}),
    ...(company.ontologyRelease ? { companyExpectOntologyRelease: company.ontologyRelease } : {}),
    ...(company.definitionDigest ? { companyDefinitionDigest: company.definitionDigest } : {}),
    ...(company.implementationDigest ? { companyImplementationDigest: company.implementationDigest } : {}),
    ...(company.engineCoreDigest ? { companyEngineCoreDigest: company.engineCoreDigest } : {}),
    ...(company.activeCandidateDigest ? { companyActiveCandidateDigest: company.activeCandidateDigest } : {}),
    companyExtraSolutionsParity: company.hasExtraSolutionsParity,
    ...(personal.foundryVersion ? { personalFoundryVersion: personal.foundryVersion } : {}),
    ...(personal.ontologyRelease ? { personalExpectOntologyRelease: personal.ontologyRelease } : {}),
    ...(personal.definitionDigest ? { personalDefinitionDigest: personal.definitionDigest } : {}),
    ...(personal.implementationDigest ? { personalImplementationDigest: personal.implementationDigest } : {}),
    ...(personal.engineCoreDigest ? { personalEngineCoreDigest: personal.engineCoreDigest } : {}),
    ...(personal.activeCandidateDigest ? { personalActiveCandidateDigest: personal.activeCandidateDigest } : {}),
    personalExtraSolutionsParity: personal.hasExtraSolutionsParity,
  };
}

function resolveBaseSpokeConfig(options = {}) {
  if (isPlainObject(options.baseSpokeConfig)) {
    return structuredClone(options.baseSpokeConfig);
  }
  if (options.baseSpokeConfigPath) {
    const resolvedPath = resolve(options.baseSpokeConfigPath);
    if (!existsSync(resolvedPath)) {
      throw new Error(`baseSpokeConfigPath does not exist: ${resolvedPath}`);
    }
    return JSON.parse(readFileSync(resolvedPath, 'utf8'));
  }
  if (options.useDefaultSiteConfig !== false && existsSync(DEFAULT_SITE_SPOKE_CONFIG_PATH)) {
    return JSON.parse(readFileSync(DEFAULT_SITE_SPOKE_CONFIG_PATH, 'utf8'));
  }
  return {};
}

function uniqueDomainProbe(probes, name) {
  const matches = probes.filter(probe => probe?.name === name);
  if (matches.length > 1) throw new Error(`Duplicate healthProbes.foundry[${name}]`);
  if (probes.some(probe => probe?.name !== name && probe?.dataHealthChecks?.ontology === name)) {
    throw new Error(`Unexpected healthProbes.foundry alias for dataHealthChecks.ontology=${name}`);
  }
  return matches[0] ?? null;
}

/**
 * Generates a declarative `apollo-spoke` JSON configuration using first-class read-only
 * `healthProbes.foundry` for `MDNCompany` (`:4780`) and `PersonalLife` (`:4781`), preserving
 * all real site properties from `baseSpokeConfig` / `baseSpokeConfigPath` (or
 * `~/.local/share/mdn-apollo-company/spoke-config.json` if present) and setting `commands: []`.
 */
export function buildFoundrySpokeConfig(options = {}) {
  const baseCfg = resolveBaseSpokeConfig(options);
  const {
    healthUrl: _legacyHealthUrl,
    probes: _legacyProbes,
    healthProbes: _legacyHealthProbes,
    ...preservedSiteProps
  } = baseCfg;

  const hubUrl = String(options.hubUrl ?? baseCfg.hubUrl ?? 'http://127.0.0.1:8090').trim();
  const installationId = String(options.installationId ?? baseCfg.installationId ?? 'mdn-company-local').trim();
  const customer = String(options.customer ?? baseCfg.customer ?? 'mdn-company').trim();
  const stage = String(options.stage ?? baseCfg.stage ?? 'production').trim();
  const target = String(
    options.target ?? (options.installationId ? options.installationId : (baseCfg.target ?? installationId)),
  ).trim();
  const solution = String(options.solution ?? baseCfg.solution ?? 'mdn-company-workshop').trim();

  const existingFoundryProbes = Array.isArray(baseCfg?.healthProbes?.foundry) ? baseCfg.healthProbes.foundry : [];
  const baseCompanyProbe = uniqueDomainProbe(existingFoundryProbes, 'MDNCompany');
  const basePersonalProbe = uniqueDomainProbe(existingFoundryProbes, 'PersonalLife');

  const companyUrl = String(options.companyUrl ?? baseCompanyProbe?.url ?? 'http://127.0.0.1:4780').trim();
  const personalUrl = String(options.personalUrl ?? basePersonalProbe?.url ?? 'http://127.0.0.1:4781').trim();
  const companyTimeoutMs = Math.max(
    100,
    Number(options.companyTimeoutMs ?? options.timeoutMs ?? baseCompanyProbe?.timeoutMs) || 5000,
  );
  const personalTimeoutMs = Math.max(
    100,
    Number(options.personalTimeoutMs ?? options.timeoutMs ?? basePersonalProbe?.timeoutMs) || 5000,
  );
  const companyExpectBackend = String(
    options.companyExpectBackend ?? options.expectBackend ?? baseCompanyProbe?.expectBackend ?? 'postgres',
  ).trim();
  const personalExpectBackend = String(
    options.personalExpectBackend ?? options.expectBackend ?? basePersonalProbe?.expectBackend ?? 'postgres',
  ).trim();

  const companyTokenFile = options.companyTokenFile ?? options.tokenFile ?? baseCompanyProbe?.tokenFile ?? null;
  const personalTokenFile = options.personalTokenFile ?? options.tokenFile ?? basePersonalProbe?.tokenFile ?? null;

  const sharedFoundryVersion = options.foundryVersion ? String(options.foundryVersion).trim() : null;
  const companyFoundryVersion = options.companyFoundryVersion !== undefined
    ? (options.companyFoundryVersion ? String(options.companyFoundryVersion).trim() : null)
    : (sharedFoundryVersion ?? (baseCompanyProbe?.expectFoundryVersion ? String(baseCompanyProbe.expectFoundryVersion).trim() : null));
  const personalFoundryVersion = options.personalFoundryVersion !== undefined
    ? (options.personalFoundryVersion ? String(options.personalFoundryVersion).trim() : null)
    : (sharedFoundryVersion ?? (basePersonalProbe?.expectFoundryVersion ? String(basePersonalProbe.expectFoundryVersion).trim() : null));

  const sharedEngineCoreDigest = validateOptionalDigest(options.engineCoreDigest, 'engineCoreDigest');
  const companyEngineCoreDigest =
    validateOptionalDigest(options.companyEngineCoreDigest, 'companyEngineCoreDigest')
    ?? sharedEngineCoreDigest
    ?? validateOptionalDigest(baseCompanyProbe?.expectEngineCoreDigest, 'baseCompanyProbe.expectEngineCoreDigest');
  const personalEngineCoreDigest =
    validateOptionalDigest(options.personalEngineCoreDigest, 'personalEngineCoreDigest')
    ?? sharedEngineCoreDigest
    ?? validateOptionalDigest(basePersonalProbe?.expectEngineCoreDigest, 'basePersonalProbe.expectEngineCoreDigest');

  const companyDefinitionDigest =
    validateOptionalDigest(options.companyDefinitionDigest, 'companyDefinitionDigest')
    ?? validateOptionalDigest(baseCompanyProbe?.expectDefinitionDigest, 'baseCompanyProbe.expectDefinitionDigest');
  const personalDefinitionDigest =
    validateOptionalDigest(options.personalDefinitionDigest, 'personalDefinitionDigest')
    ?? validateOptionalDigest(basePersonalProbe?.expectDefinitionDigest, 'basePersonalProbe.expectDefinitionDigest');
  const companyImplementationDigest =
    validateOptionalDigest(options.companyImplementationDigest, 'companyImplementationDigest')
    ?? validateOptionalDigest(baseCompanyProbe?.expectImplementationDigest, 'baseCompanyProbe.expectImplementationDigest');
  const personalImplementationDigest =
    validateOptionalDigest(options.personalImplementationDigest, 'personalImplementationDigest')
    ?? validateOptionalDigest(basePersonalProbe?.expectImplementationDigest, 'basePersonalProbe.expectImplementationDigest');
  const companyActiveCandidateDigest =
    validateOptionalDigest(options.companyActiveCandidateDigest, 'companyActiveCandidateDigest')
    ?? validateOptionalDigest(baseCompanyProbe?.expectActiveCandidateDigest, 'baseCompanyProbe.expectActiveCandidateDigest');
  const personalActiveCandidateDigest =
    validateOptionalDigest(options.personalActiveCandidateDigest, 'personalActiveCandidateDigest')
    ?? validateOptionalDigest(basePersonalProbe?.expectActiveCandidateDigest, 'basePersonalProbe.expectActiveCandidateDigest');

  const resolveOntologyReleasePin = (explicitVal, baseVal, label) => {
    if (explicitVal !== undefined) {
      return typeof explicitVal === 'string'
        ? validateOptionalDigest(explicitVal, label)
        : Boolean(explicitVal);
    }
    if (baseVal !== undefined) {
      return typeof baseVal === 'string'
        ? validateOptionalDigest(baseVal, `base.${label}`)
        : Boolean(baseVal);
    }
    return true;
  };

  const companyExpectOntologyRelease = resolveOntologyReleasePin(
    options.companyExpectOntologyRelease,
    baseCompanyProbe?.expectOntologyRelease,
    'companyExpectOntologyRelease',
  );
  const personalExpectOntologyRelease = resolveOntologyReleasePin(
    options.personalExpectOntologyRelease,
    basePersonalProbe?.expectOntologyRelease,
    'personalExpectOntologyRelease',
  );

  const buildDomainDataHealthChecks = (explicitCfg, baseDhCfg, ontologyName, explicitCount, defaultCount, explicitAllowedDegradedChecks) => {
    if (explicitCfg !== undefined) return explicitCfg;
    const baseObj = isPlainObject(baseDhCfg) ? structuredClone(baseDhCfg) : null;
    if (baseObj) {
      delete baseObj.degradeOnReasonCodes;
    }
    const maxStalenessMs = options.maxStalenessMs !== undefined
      ? Math.max(1000, Number(options.maxStalenessMs))
      : (baseObj?.maxStalenessMs !== undefined ? Math.max(1000, Number(baseObj.maxStalenessMs)) : 900_000);
    const allowWarning = options.allowWarning ?? baseObj?.allowWarning ?? false;
    const expectCount = Number.isInteger(explicitCount)
      ? explicitCount
      : (Number.isInteger(baseObj?.expectCount) ? baseObj.expectCount : defaultCount);
    const allowedDegradedChecks = ontologyName === 'MDNCompany'
      ? (explicitAllowedDegradedChecks !== undefined ? explicitAllowedDegradedChecks : baseObj?.allowedDegradedChecks)
      : undefined;
    const nextChecks = {
      ...(baseObj ?? {}),
      enabled: baseObj?.enabled !== undefined ? Boolean(baseObj.enabled) : true,
      ontology: baseObj?.ontology ?? ontologyName,
      expectCount,
      allowWarning,
      maxStalenessMs,
    };
    if (allowedDegradedChecks !== undefined) {
      nextChecks.allowedDegradedChecks = structuredClone(allowedDegradedChecks);
    } else {
      delete nextChecks.allowedDegradedChecks;
    }
    return nextChecks;
  };

  const companyDataHealthChecks = buildDomainDataHealthChecks(
    options.companyDataHealthChecks,
    baseCompanyProbe?.dataHealthChecks,
    'MDNCompany',
    options.companyExpectDataHealthCount,
    15,
    options.companyAllowedDegradedChecks,
  );
  const personalDataHealthChecks = buildDomainDataHealthChecks(
    options.personalDataHealthChecks,
    basePersonalProbe?.dataHealthChecks,
    'PersonalLife',
    options.personalExpectDataHealthCount,
    8,
    undefined,
  );

  const companyPreferReceiptBindings = options.companyPreferReceiptBindings !== undefined
    ? Boolean(options.companyPreferReceiptBindings)
    : (options.preferReceiptBindings !== undefined
      ? Boolean(options.preferReceiptBindings)
      : (baseCompanyProbe?.preferReceiptBindings !== undefined
        ? Boolean(baseCompanyProbe.preferReceiptBindings)
        : true));
  const personalPreferReceiptBindings = options.personalPreferReceiptBindings !== undefined
    ? Boolean(options.personalPreferReceiptBindings)
    : (options.preferReceiptBindings !== undefined
      ? Boolean(options.preferReceiptBindings)
      : (basePersonalProbe?.preferReceiptBindings !== undefined
        ? Boolean(basePersonalProbe.preferReceiptBindings)
        : true));

  const companyProbe = {
    name: 'MDNCompany',
    url: companyUrl,
    timeoutMs: companyTimeoutMs,
    ...(companyTokenFile ? { tokenFile: companyTokenFile } : {}),
    expectBackend: companyExpectBackend,
    ...(companyFoundryVersion ? { expectFoundryVersion: companyFoundryVersion } : {}),
    ...(companyExpectOntologyRelease ? { expectOntologyRelease: companyExpectOntologyRelease } : {}),
    ...(companyDefinitionDigest ? { expectDefinitionDigest: companyDefinitionDigest } : {}),
    ...(companyImplementationDigest ? { expectImplementationDigest: companyImplementationDigest } : {}),
    ...(companyEngineCoreDigest ? { expectEngineCoreDigest: companyEngineCoreDigest } : {}),
    ...(companyActiveCandidateDigest ? { expectActiveCandidateDigest: companyActiveCandidateDigest } : {}),
    expectExtraSolutionsParity: options.companyExtraSolutionsParity !== undefined
      ? Boolean(options.companyExtraSolutionsParity)
      : (baseCompanyProbe?.expectExtraSolutionsParity !== undefined
        ? Boolean(baseCompanyProbe.expectExtraSolutionsParity)
        : true),
    preferReceiptBindings: companyPreferReceiptBindings,
    dataHealthChecks: companyDataHealthChecks,
  };

  const personalProbe = {
    name: 'PersonalLife',
    url: personalUrl,
    timeoutMs: personalTimeoutMs,
    ...(personalTokenFile ? { tokenFile: personalTokenFile } : {}),
    expectBackend: personalExpectBackend,
    ...(personalFoundryVersion ? { expectFoundryVersion: personalFoundryVersion } : {}),
    ...(personalExpectOntologyRelease
      ? {
        expectOntologyRelease: personalExpectOntologyRelease,
        ...(personalExpectOntologyRelease === true ? { bindStateOntologyRelease: false } : {}),
      }
      : {}),
    ...(personalDefinitionDigest ? { expectDefinitionDigest: personalDefinitionDigest } : {}),
    ...(personalImplementationDigest ? { expectImplementationDigest: personalImplementationDigest } : {}),
    ...(personalEngineCoreDigest ? { expectEngineCoreDigest: personalEngineCoreDigest } : {}),
    ...(personalActiveCandidateDigest ? { expectActiveCandidateDigest: personalActiveCandidateDigest } : {}),
    expectExtraSolutionsParity: options.personalExtraSolutionsParity !== undefined
      ? Boolean(options.personalExtraSolutionsParity)
      : (basePersonalProbe?.expectExtraSolutionsParity !== undefined
        ? Boolean(basePersonalProbe.expectExtraSolutionsParity)
        : false),
    preferReceiptBindings: personalPreferReceiptBindings,
    dataHealthChecks: personalDataHealthChecks,
  };

  const resolvedAdapter = options.adapter ?? preservedSiteProps.adapter;
  const resolvedReceiptFile = options.receiptFile ?? preservedSiteProps.receiptFile;
  const resolvedArchiveCacheDir = options.archiveCacheDir ?? preservedSiteProps.archiveCacheDir;
  const resolvedPrivateKeyFile = options.privateKeyFile ?? preservedSiteProps.privateKeyFile;
  const resolvedPublisherPublicKeyFile =
    options.publisherPublicKeyFile ?? preservedSiteProps.publisherPublicKeyFile;
  const resolvedAdapterTimeoutMs = options.adapterTimeoutMs ?? preservedSiteProps.adapterTimeoutMs;

  return {
    ...preservedSiteProps,
    hubUrl,
    installationId,
    customer,
    stage,
    target,
    solution,
    ...(resolvedAdapter ? { adapter: resolvedAdapter } : {}),
    ...(resolvedReceiptFile ? { receiptFile: resolvedReceiptFile } : {}),
    ...(resolvedArchiveCacheDir ? { archiveCacheDir: resolvedArchiveCacheDir } : {}),
    ...(options.maxCachedArchives !== undefined || preservedSiteProps.maxCachedArchives !== undefined
      ? { maxCachedArchives: Math.max(1, Number(options.maxCachedArchives ?? preservedSiteProps.maxCachedArchives) || 5) }
      : {}),
    ...(resolvedPrivateKeyFile ? { privateKeyFile: resolvedPrivateKeyFile } : {}),
    ...(resolvedPublisherPublicKeyFile ? { publisherPublicKeyFile: resolvedPublisherPublicKeyFile } : {}),
    requirePublisherSignature: options.requirePublisherSignature !== undefined
      ? Boolean(options.requirePublisherSignature)
      : (preservedSiteProps.requirePublisherSignature !== undefined
        ? Boolean(preservedSiteProps.requirePublisherSignature)
        : true),
    rollbackOnFailure: options.rollbackOnFailure !== undefined
      ? Boolean(options.rollbackOnFailure)
      : (preservedSiteProps.rollbackOnFailure !== undefined
        ? Boolean(preservedSiteProps.rollbackOnFailure)
        : true),
    ...(resolvedAdapterTimeoutMs !== undefined
      ? { adapterTimeoutMs: Math.max(100, Number(resolvedAdapterTimeoutMs)) }
      : {}),
    intervalMs: Math.max(1000, Number(options.intervalMs ?? preservedSiteProps.intervalMs) || 30_000),
    healthProbes: {
      foundry: [companyProbe, personalProbe],
      http: Array.isArray(options.extraHttpProbes)
        ? options.extraHttpProbes
        : (Array.isArray(baseCfg?.healthProbes?.http) ? baseCfg.healthProbes.http : []),
      commands: [],
    },
  };
}

/**
 * Fail-closed validator invoked before writing `spokeConfigOut` under `--apply`:
 *   1. Rejects any config missing on-disk absolute paths for `adapter`, `receiptFile`,
 *      `privateKeyFile`, `publisherPublicKeyFile`, and both domain `tokenFile`s.
 *   2. Rejects any config where `MDNCompany` or `PersonalLife` lacks complete per-domain bindings:
 *      64-hex `expectOntologyRelease` (boolean `true` is rejected), 64-hex `expectDefinitionDigest`,
 *      64-hex `expectImplementationDigest`, 64-hex `expectEngineCoreDigest`,
 *      64-hex `expectActiveCandidateDigest`, and non-empty `expectFoundryVersion`.
 */
export function assertProductionSpokeConfigReady(spokeConfig) {
  if (!isPlainObject(spokeConfig)) {
    throw new Error('Invalid spokeConfig: expected JSON object');
  }
  const foundryProbes = Array.isArray(spokeConfig?.healthProbes?.foundry)
    ? spokeConfig.healthProbes.foundry
    : [];
  const companyProbe = uniqueDomainProbe(foundryProbes, 'MDNCompany');
  const personalProbe = uniqueDomainProbe(foundryProbes, 'PersonalLife');

  const requiredPaths = [
    ['spokeConfig.adapter', spokeConfig.adapter],
    ['spokeConfig.receiptFile', spokeConfig.receiptFile],
    ['spokeConfig.privateKeyFile', spokeConfig.privateKeyFile],
    ['spokeConfig.publisherPublicKeyFile', spokeConfig.publisherPublicKeyFile],
    ['healthProbes.foundry[MDNCompany].tokenFile', companyProbe?.tokenFile],
    ['healthProbes.foundry[PersonalLife].tokenFile', personalProbe?.tokenFile],
  ];

  const violations = [];
  for (const [label, val] of requiredPaths) {
    if (typeof val !== 'string' || !val.trim() || !isAbsolute(val) || !existsSync(val)) {
      violations.push(`${label}=${val ?? 'null'} (must be an existing absolute path)`);
    }
  }

  for (const [domainName, probe] of [['MDNCompany', companyProbe], ['PersonalLife', personalProbe]]) {
    if (!isPlainObject(probe)) {
      violations.push(`healthProbes.foundry[${domainName}] missing`);
      continue;
    }
    const checks = probe.dataHealthChecks;
    const rule = checks?.allowedWarning;
    if (checks?.enabled !== true || checks.ontology !== domainName ||
        (checks.allowWarning !== undefined && checks.allowWarning !== false)) {
      violations.push(`healthProbes.foundry[${domainName}].dataHealthChecks requires enabled, domain-bound checks without blanket warning approval`);
    }
    if (rule !== undefined && (domainName !== 'MDNCompany' || !isValidFoundryWarningException(checks) ||
        rule.name !== 'freshness-comm-intake-pipeline' || rule.kind !== 'freshness' || rule.lastReasonCode !== 'STALE_DATA')) {
      violations.push(`healthProbes.foundry[${domainName}].dataHealthChecks.allowedWarning is not the company communication freshness exception`);
    }
    if (checks?.degradeOnReasonCodes !== undefined) {
      violations.push(
        `healthProbes.foundry[${domainName}].dataHealthChecks.degradeOnReasonCodes is forbidden in production; use pinned allowedDegradedChecks on MDNCompany only`,
      );
    }
    if (checks?.allowedDegradedChecks !== undefined) {
      if (domainName !== 'MDNCompany') {
        violations.push(
          `healthProbes.foundry[${domainName}].dataHealthChecks.allowedDegradedChecks is forbidden on ${domainName}`,
        );
      } else if (!isValidFoundryDegradedChecks(checks)) {
        violations.push(
          `healthProbes.foundry[${domainName}].dataHealthChecks.allowedDegradedChecks requires pinned freshness pipeline rules with lastReasonCode="STALE_DATA"`,
        );
      }
    }
    for (const digestField of [
      'expectOntologyRelease',
      'expectDefinitionDigest',
      'expectImplementationDigest',
      'expectEngineCoreDigest',
      'expectActiveCandidateDigest',
    ]) {
      const val = probe[digestField];
      if (typeof val !== 'string' || !SHA256_REGEX.test(val)) {
        violations.push(
          `healthProbes.foundry[${domainName}].${digestField}=${JSON.stringify(val ?? null)} (expected 64-hex SHA-256 pin)`,
        );
      }
    }
    if (typeof probe.expectFoundryVersion !== 'string' || !probe.expectFoundryVersion.trim()) {
      violations.push(
        `healthProbes.foundry[${domainName}].expectFoundryVersion=${JSON.stringify(probe.expectFoundryVersion ?? null)} (expected non-empty version string)`,
      );
    }
  }

  if (violations.length > 0) {
    throw new Error(
      `Refusing to write incomplete/placeholder Spoke config under --apply: ${violations.join('; ')}`,
    );
  }
  return true;
}

// ---------------------------------------------------------------------------
// 4. Staggered 02:45 `storage-compact` LaunchAgent Plist Builder
// ---------------------------------------------------------------------------

function parseExistingCompactPlistXml(xmlText) {
  if (typeof xmlText !== 'string' || !xmlText.trim()) return {};
  const readSingleString = (key) => {
    const re = new RegExp(`<key>\\s*${key}\\s*<\\/key>\\s*<string>([\\s\\S]*?)<\\/string>`);
    const m = re.exec(xmlText);
    return m ? xmlUnescape(m[1].trim()) : undefined;
  };
  const readSingleInteger = (key) => {
    const re = new RegExp(`<key>\\s*${key}\\s*<\\/key>\\s*<integer>\\s*(-?\\d+)\\s*<\\/integer>`);
    const m = re.exec(xmlText);
    return m ? Number(m[1]) : undefined;
  };
  const readSingleBool = (key) => {
    const re = new RegExp(`<key>\\s*${key}\\s*<\\/key>\\s*<(true|false)\\s*\\/>`);
    const m = re.exec(xmlText);
    return m ? m[1] === 'true' : undefined;
  };

  let programArguments;
  const progMatch = /<key>\s*ProgramArguments\s*<\/key>\s*<array>([\s\S]*?)<\/array>/.exec(xmlText);
  if (progMatch) {
    const args = [];
    const itemRe = /<string>([\s\S]*?)<\/string>/g;
    let m;
    while ((m = itemRe.exec(progMatch[1])) !== null) {
      args.push(xmlUnescape(m[1]));
    }
    if (args.length > 0) programArguments = args;
  }

  let environmentVariables;
  const envMatch = /<key>\s*EnvironmentVariables\s*<\/key>\s*<dict>([\s\S]*?)<\/dict>/.exec(xmlText);
  if (envMatch) {
    const envObj = {};
    const pairRe = /<key>([\s\S]*?)<\/key>\s*<string>([\s\S]*?)<\/string>/g;
    let m;
    while ((m = pairRe.exec(envMatch[1])) !== null) {
      envObj[xmlUnescape(m[1].trim())] = xmlUnescape(m[2]);
    }
    if (Object.keys(envObj).length > 0) environmentVariables = envObj;
  }

  return {
    label: readSingleString('Label'),
    programArguments,
    workingDirectory: readSingleString('WorkingDirectory'),
    environmentVariables,
    standardOutPath: readSingleString('StandardOutPath'),
    standardErrorPath: readSingleString('StandardErrorPath'),
    processType: readSingleString('ProcessType'),
    nice: readSingleInteger('Nice'),
    runAtLoad: readSingleBool('RunAtLoad'),
  };
}

function resolveBaseCompactPlist(options = {}) {
  if (typeof options.basePlistXml === 'string' && options.basePlistXml.trim()) {
    return parseExistingCompactPlistXml(options.basePlistXml);
  }
  if (options.basePlistPath) {
    const resolvedPath = resolve(options.basePlistPath);
    if (!existsSync(resolvedPath)) {
      throw new Error(`basePlistPath does not exist: ${resolvedPath}`);
    }
    return parseExistingCompactPlistXml(readFileSync(resolvedPath, 'utf8'));
  }
  if (options.useDefaultSitePlist !== false && existsSync(DEFAULT_SITE_COMPACT_PLIST_PATH)) {
    return parseExistingCompactPlistXml(readFileSync(DEFAULT_SITE_COMPACT_PLIST_PATH, 'utf8'));
  }
  return {};
}

/**
 * Generates a macOS `launchd` XML plist scheduling `storage-compact` at `02:45` local time
 * (staggered away from `03:30` `evolve-schedule` and `04:15` `eval-schedule`), preserving
 * the real compaction `Label`, `ProgramArguments` (`[nodePath, apollo-compact-storage.mjs, '--apply', '--vacuum']`),
 * `StandardOutPath`, and `StandardErrorPath` from `basePlistPath` (or live site defaults).
 */
export function buildStaggeredCompactPlist(options = {}) {
  const basePlist = resolveBaseCompactPlist(options);
  const label = validateLaunchdLabel(
    options.label ?? basePlist.label ?? 'com.mandonothing.mdn-platform.storage-compact',
  );
  const hour = options.hour !== undefined ? Number(options.hour) : 2;
  const minute = options.minute !== undefined ? Number(options.minute) : 45;

  if (!Number.isInteger(hour) || hour < 0 || hour > 23 || !Number.isInteger(minute) || minute < 0 || minute > 59) {
    throw new Error(`Invalid StartCalendarInterval time: hour=${hour}, minute=${minute}`);
  }
  if ((hour === 3 && minute === 30) || (hour === 4 && minute === 15)) {
    throw new Error(
      `Refusing storage-compact schedule at ${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}: collides with evolve-schedule (03:30) or eval-schedule (04:15)`,
    );
  }

  let programArguments;
  if (Array.isArray(options.programArguments) && options.programArguments.length > 0) {
    programArguments = options.programArguments.map(String);
  } else if (options.nodeBin || options.scriptPath || options.extraArgs) {
    const baseArgs = Array.isArray(basePlist.programArguments) ? basePlist.programArguments : [];
    const nodeBin = String(options.nodeBin ?? baseArgs[0] ?? process.execPath);
    const scriptPath = String(options.scriptPath ?? baseArgs[1] ?? DEFAULT_SITE_COMPACT_SCRIPT_PATH);
    const tailArgs = Array.isArray(options.extraArgs)
      ? options.extraArgs.map(String)
      : (baseArgs.length > 2 ? baseArgs.slice(2) : ['--apply', '--vacuum']);
    programArguments = [nodeBin, scriptPath, ...tailArgs];
  } else if (Array.isArray(basePlist.programArguments) && basePlist.programArguments.length > 0) {
    programArguments = [...basePlist.programArguments];
  } else {
    programArguments = [
      String(process.execPath),
      DEFAULT_SITE_COMPACT_SCRIPT_PATH,
      '--apply',
      '--vacuum',
    ];
  }

  const workingDirectory = options.workingDirectory ?? basePlist.workingDirectory ?? null;
  const environmentVariables = options.environmentVariables ?? basePlist.environmentVariables ?? null;
  const standardOutPath = options.standardOutPath !== undefined
    ? options.standardOutPath
    : (basePlist.standardOutPath ?? DEFAULT_SITE_COMPACT_STDOUT_PATH);
  const standardErrorPath = options.standardErrorPath !== undefined
    ? options.standardErrorPath
    : (basePlist.standardErrorPath ?? DEFAULT_SITE_COMPACT_STDERR_PATH);
  const runAtLoad = options.runAtLoad !== undefined
    ? Boolean(options.runAtLoad)
    : Boolean(basePlist.runAtLoad ?? false);
  const processType = options.processType ?? basePlist.processType ?? null;
  const nice = options.nice !== undefined ? options.nice : (basePlist.nice ?? null);

  const envEntries = isPlainObject(environmentVariables) ? Object.entries(environmentVariables) : [];

  const lines = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    '  <key>Label</key>',
    `  <string>${xmlEscape(label)}</string>`,
    '  <key>ProgramArguments</key>',
    '  <array>',
    ...programArguments.map(arg => `    <string>${xmlEscape(arg)}</string>`),
    '  </array>',
  ];

  if (workingDirectory) {
    lines.push('  <key>WorkingDirectory</key>');
    lines.push(`  <string>${xmlEscape(workingDirectory)}</string>`);
  }

  if (envEntries.length > 0) {
    lines.push('  <key>EnvironmentVariables</key>');
    lines.push('  <dict>');
    for (const [k, v] of envEntries) {
      lines.push(`    <key>${xmlEscape(k)}</key>`);
      lines.push(`    <string>${xmlEscape(v)}</string>`);
    }
    lines.push('  </dict>');
  }

  if (processType) {
    lines.push('  <key>ProcessType</key>');
    lines.push(`  <string>${xmlEscape(processType)}</string>`);
  }
  if (Number.isInteger(nice)) {
    lines.push('  <key>Nice</key>');
    lines.push(`  <integer>${nice}</integer>`);
  }

  lines.push(
    '  <key>StartCalendarInterval</key>',
    '  <dict>',
    '    <key>Hour</key>',
    `    <integer>${hour}</integer>',`.replace("',", ''),
    '    <key>Minute</key>',
    `    <integer>${minute}</integer>`,
    '  </dict>',
  );

  if (standardOutPath) {
    lines.push('  <key>StandardOutPath</key>');
    lines.push(`  <string>${xmlEscape(standardOutPath)}</string>`);
  }
  if (standardErrorPath) {
    lines.push('  <key>StandardErrorPath</key>');
    lines.push(`  <string>${xmlEscape(standardErrorPath)}</string>`);
  }

  lines.push(
    '  <key>RunAtLoad</key>',
    runAtLoad ? '  <true/>' : '  <false/>',
    '</dict>',
    '</plist>',
    '',
  );
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// 5. Cutover Orchestrator & CLI
// ---------------------------------------------------------------------------

function inspectSqliteReadOnlySummary(sqlitePath) {
  const db = new DatabaseSync(sqlitePath, { readOnly: true });
  try {
    const countTable = (table) => {
      try {
        const row = db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get();
        return Number(row?.n ?? 0);
      } catch {
        return 0;
      }
    };
    let auditChain = { valid: true, checked: 0, headHash: null };
    try {
      const rows = db.prepare(
        'SELECT seq, installation_id, kind, detail, actor, prev_hash, event_hash FROM fleet_events WHERE event_hash IS NOT NULL ORDER BY seq ASC',
      ).all();
      const verified = verifyAuditRows(rows, 'GENESIS', 0);
      auditChain = verified.valid
        ? { valid: true, checked: verified.checked, headHash: verified.headHash }
        : { valid: false, checked: verified.checked, brokenAtSeq: verified.brokenAtSeq, reason: verified.reason };
    } catch (err) {
      auditChain = { valid: false, checked: 0, reason: err.message };
    }
    return {
      installations: countTable('fleet_installations'),
      releases: countTable('fleet_releases'),
      waves: countTable('fleet_waves'),
      changeRequests: countTable('fleet_change_requests'),
      recalls: countTable('fleet_recalls'),
      reports: countTable('fleet_reports'),
      events: countTable('fleet_events'),
      auditChain,
    };
  } finally {
    db.close();
  }
}

export async function runLocalHubPgCutover({
  sqlitePath = null,
  databaseUrl = null,
  schema = 'apollo',
  apply = false,
  reconcileTarget = false,
  discoverLivePins = false,
  fetchImpl = fetch,
  hubUrl = null,
  quiescenceTimeoutMs = 1500,
  spokeConfigOptions = {},
  spokeConfigOut = null,
  compactPlistOptions = {},
  compactPlistOut = null,
  hubEnvFile = null,
  snapshotSourceFn = snapshotQuiescedSqliteSource,
  createPgRegistry = (dbUrl, opts) => new PgFleetRegistry(dbUrl, opts),
  onWhileHoldingCutoverLock = null,
  onBeforeFinalQuiescenceVerify = null,
} = {}) {
  const resolvedSqlitePath = sqlitePath ? resolve(sqlitePath) : null;

  let discoveredPins = {};
  if (discoverLivePins) {
    discoveredPins = await discoverLiveFoundryDomainPins({
      companyUrl: spokeConfigOptions.companyUrl ?? 'http://127.0.0.1:4780',
      personalUrl: spokeConfigOptions.personalUrl ?? 'http://127.0.0.1:4781',
      timeoutMs: spokeConfigOptions.timeoutMs ?? 5000,
      fetchImpl,
    });
  }

  const mergedSpokeOptions = {
    ...discoveredPins,
    ...spokeConfigOptions,
    ...(hubUrl && !spokeConfigOptions.hubUrl ? { hubUrl } : {}),
  };
  const spokeConfig = buildFoundrySpokeConfig(mergedSpokeOptions);
  const compactPlist = buildStaggeredCompactPlist(compactPlistOptions);

  if (!apply) {
    const sqliteSummary = resolvedSqlitePath && existsSync(resolvedSqlitePath)
      ? inspectSqliteReadOnlySummary(resolvedSqlitePath)
      : null;
    return {
      mode: 'dry-run',
      applied: false,
      schema,
      targetMode: reconcileTarget ? 'reconcile' : 'clean_or_identical',
      sqlitePath: resolvedSqlitePath,
      databaseConfigured: Boolean(databaseUrl),
      discoveredLivePins: discoverLivePins ? discoveredPins : null,
      sqliteSummary,
      plannedCompactSchedule: '02:45',
      staggeredAwayFrom: { evolveSchedule: '03:30', evalSchedule: '04:15' },
      plannedOutputs: {
        spokeConfigOut: spokeConfigOut ? resolve(spokeConfigOut) : null,
        compactPlistOut: compactPlistOut ? resolve(compactPlistOut) : null,
        hubEnvFile: hubEnvFile ? resolve(hubEnvFile) : null,
      },
      spokeConfig,
      compactPlist,
    };
  }

  if (!resolvedSqlitePath || !existsSync(resolvedSqlitePath)) {
    throw new Error(`--apply requires an existing --sqlite-path (got ${resolvedSqlitePath ?? 'null'})`);
  }
  if (!databaseUrl) {
    throw new Error('--apply requires --database-url (or APOLLO_DATABASE_URL)');
  }
  if (spokeConfigOut) {
    assertProductionSpokeConfigReady(spokeConfig);
  }

  const effectiveHubUrl = hubUrl ?? spokeConfig.hubUrl;

  // 1. Verify Hub is quiesced, snapshot SQLite via `VACUUM INTO`, and acquire + hold an open
  //    `BEGIN IMMEDIATE` write-guard transaction on the live SQLite source continuously across
  //    PG migration, deep parity verification, AND atomic config file cutover!
  const quiescence = await assertHubWriteQuiesced(effectiveHubUrl, { timeoutMs: quiescenceTimeoutMs });
  const snapshot = snapshotSourceFn(resolvedSqlitePath);
  try {
    const pgRegistry = createPgRegistry(databaseUrl, { schema });
    try {
      await pgRegistry.initialize();

      const fileTargets = [
        spokeConfigOut ? { key: 'spokeConfigOut', path: resolve(spokeConfigOut), mode: 0o600 } : null,
        compactPlistOut ? { key: 'compactPlistOut', path: resolve(compactPlistOut), mode: 0o644 } : null,
        hubEnvFile ? { key: 'hubEnvFile', path: resolve(hubEnvFile), mode: 0o600 } : null,
      ].filter(Boolean);

      const fileBackups = fileTargets.map(t => {
        if (!existsSync(t.path)) {
          return { ...t, existed: false, bytes: null, origMode: t.mode };
        }
        const st = statSync(t.path);
        if (!st.isFile()) {
          throw new Error(`Refusing cutover output target (not a regular file): ${t.path}`);
        }
        return { ...t, existed: true, bytes: readFileSync(t.path), origMode: st.mode & 0o777 };
      });

      const restoreWrittenFiles = () => {
        for (const bak of fileBackups) {
          try {
            if (!bak.existed) {
              rmSync(bak.path, { force: true });
            } else if (bak.bytes !== null) {
              writeFileAtomic(bak.path, bak.bytes, bak.origMode);
            }
          } catch {}
        }
      };

      let wroteAnyFiles = false;
      try {
        // Re-verify Hub quiescence AFTER acquiring the SQLite `BEGIN IMMEDIATE` write lock
        // so no active Hub started between our first probe and acquiring the SQLite lock.
        await assertHubWriteQuiesced(effectiveHubUrl, { timeoutMs: quiescenceTimeoutMs });

        const targetMode = reconcileTarget ? 'reconcile' : 'clean_or_identical';
        const migration = await migrateSqliteToPostgres({
          sqlitePath: snapshot.snapshotPath,
          databaseUrl,
          schema,
          pgRegistry,
          targetMode,
        });
        const parity = await verifySqliteToPgParity({
          sqlitePath: snapshot.snapshotPath,
          pgRegistry,
          throwOnMismatch: true,
        });

        if (typeof onWhileHoldingCutoverLock === 'function') {
          await onWhileHoldingCutoverLock({ sqlitePath: resolvedSqlitePath, snapshot });
        }
        if (typeof onBeforeFinalQuiescenceVerify === 'function') {
          await onBeforeFinalQuiescenceVerify();
        }

        // Re-verify Hub quiescence + source SQLite fingerprint while STILL holding `BEGIN IMMEDIATE`.
        await assertHubWriteQuiesced(effectiveHubUrl, { timeoutMs: quiescenceTimeoutMs });
        snapshot.verifyUnchanged('pre_config_switch');

        const writtenFiles = {};
        wroteAnyFiles = fileTargets.length > 0;
        if (spokeConfigOut) {
          const targetSpokeOut = resolve(spokeConfigOut);
          writeFileAtomic(targetSpokeOut, JSON.stringify(spokeConfig, null, 2) + '\n', 0o600);
          writtenFiles.spokeConfigOut = targetSpokeOut;
        }
        if (compactPlistOut) {
          const targetPlistOut = resolve(compactPlistOut);
          writeFileAtomic(targetPlistOut, compactPlist, 0o644);
          writtenFiles.compactPlistOut = targetPlistOut;
        }
        if (hubEnvFile) {
          const targetEnvOut = resolve(hubEnvFile);
          updateEnvFileAtomic(targetEnvOut, {
            APOLLO_DATABASE_URL: databaseUrl,
            APOLLO_PG_SCHEMA: schema,
          });
          writtenFiles.hubEnvFile = targetEnvOut;
        }

        // Final quiescence & fingerprint proof AFTER all config/env files have switched, while STILL holding `BEGIN IMMEDIATE`!
        await assertHubWriteQuiesced(effectiveHubUrl, { timeoutMs: quiescenceTimeoutMs });
        const finalFingerprint = snapshot.verifyUnchanged('post_config_switch');

        return {
          mode: 'apply',
          applied: true,
          schema,
          targetMode,
          quiescence,
          sourceFingerprints: {
            initial: snapshot.initialFingerprint,
            postSnapshot: snapshot.postSnapshotFingerprint,
            final: finalFingerprint,
          },
          discoveredLivePins: discoverLivePins ? discoveredPins : null,
          migration,
          parity,
          writtenFiles,
          plannedCompactSchedule: '02:45',
        };
      } catch (err) {
        if (wroteAnyFiles) {
          restoreWrittenFiles();
        }
        throw err;
      }
    } finally {
      await pgRegistry.close();
    }
  } finally {
    snapshot.close();
  }
}

function parseCliFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    if (eq > 0) {
      flags[arg.slice(2, eq)] = arg.slice(eq + 1);
    } else if (argv[i + 1] && !argv[i + 1].startsWith('--')) {
      flags[arg.slice(2)] = argv[++i];
    } else {
      flags[arg.slice(2)] = true;
    }
  }
  return flags;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const flags = parseCliFlags(process.argv.slice(2));
  if (flags.help || flags.h) {
    console.log(
      [
        'Usage: cutover-local-hub-to-pg.mjs [--dry-run|--apply] [--reconcile-target] [--discover-live-pins]',
        '  --sqlite-path=/abs/path/fleet.sqlite',
        '  --database-url=postgres://... (or APOLLO_DATABASE_URL)',
        '  --schema=apollo',
        '  --base-spoke-config=/abs/path/spoke-config.json (defaults to ~/.local/share/mdn-apollo-company/spoke-config.json if present)',
        '  --base-plist=/abs/path/com.mandonothing.mdn-platform.storage-compact.plist',
        '  --spoke-config-out=/abs/path/spoke.json',
        '  --compact-plist-out=/abs/path/com.mandonothing.mdn-platform.storage-compact.plist',
        '  --hub-env-file=/abs/path/apollo-hub.env',
        '  --hub-url=http://127.0.0.1:8090',
        '  --company-url=http://127.0.0.1:4780 --personal-url=http://127.0.0.1:4781',
        '  --company-token-file=/abs/path/company.token --personal-token-file=/abs/path/personal.token',
      ].join('\n'),
    );
    process.exit(0);
  }
  if (flags.apply && flags['dry-run']) {
    throw new Error('Cannot specify both --apply and --dry-run');
  }
  const apply = flags.apply === true || flags.apply === 'true';
  const reconcileTarget = flags['reconcile-target'] === true || flags['reconcile-target'] === 'true';
  const discoverLivePins = flags['discover-live-pins'] === true || flags['discover-live-pins'] === 'true';

  const result = await runLocalHubPgCutover({
    sqlitePath: flags['sqlite-path'] ?? flags.db ?? process.env.APOLLO_HUB_DB ?? null,
    databaseUrl: flags['database-url'] ?? process.env.APOLLO_DATABASE_URL ?? null,
    schema: flags.schema ?? process.env.APOLLO_PG_SCHEMA ?? 'apollo',
    apply,
    reconcileTarget,
    discoverLivePins,
    hubUrl: flags['hub-url'] ?? null,
    spokeConfigOut: flags['spoke-config-out'] ?? null,
    compactPlistOut: flags['compact-plist-out'] ?? null,
    hubEnvFile: flags['hub-env-file'] ?? null,
    spokeConfigOptions: {
      ...(flags['base-spoke-config'] ? { baseSpokeConfigPath: flags['base-spoke-config'] } : {}),
      ...(flags['hub-url'] ? { hubUrl: flags['hub-url'] } : {}),
      ...(flags['installation-id'] ? { installationId: flags['installation-id'] } : {}),
      ...(flags.customer ? { customer: flags.customer } : {}),
      ...(flags.stage ? { stage: flags.stage } : {}),
      ...(flags.solution ? { solution: flags.solution } : {}),
      ...(flags['company-url'] ? { companyUrl: flags['company-url'] } : {}),
      ...(flags['personal-url'] ? { personalUrl: flags['personal-url'] } : {}),
      ...(flags['company-token-file'] ? { companyTokenFile: flags['company-token-file'] } : {}),
      ...(flags['personal-token-file'] ? { personalTokenFile: flags['personal-token-file'] } : {}),
    },
    compactPlistOptions: {
      ...(flags['base-plist'] ? { basePlistPath: flags['base-plist'] } : {}),
      ...(flags['compact-label'] ? { label: flags['compact-label'] } : {}),
      ...(flags['compact-script'] ? { scriptPath: flags['compact-script'] } : {}),
    },
  });
  console.log(JSON.stringify(result, null, 2));
}
