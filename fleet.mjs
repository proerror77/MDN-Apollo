#!/usr/bin/env node
// Hub Fleet Registry for multi-customer MDN Apollo control plane (D1 + D2).
// Tracks desired vs actual versions, release catalog, recall blocklists, release channels,
// compatibility gates, health auto-pause, and canary/wave rollout plans without coupling
// independent customer rollout controllers (`deploy.mjs`).
import { DatabaseSync } from 'node:sqlite';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { reportDigest, validateFleetReport, verifyFleetReportSignature } from './fleet-report.mjs';
import { compareSemver, parseSemver, satisfiesRange } from './semver.mjs';

export const CHANNEL_ORDER = { dev: 0, rc: 1, release: 2 };
const channels = new Set(Object.keys(CHANNEL_ORDER));
const idRegex = /^[a-z0-9][a-z0-9_.:-]{0,127}$/i;
const sha256Regex = /^[a-f0-9]{64}$/;
const migrationModes = new Set(['online', 'maintenance']);

function openFleetDb(dbPath) {
  if (!dbPath || !isAbsolute(dbPath)) throw new Error('Fleet registry database path must be absolute');
  const db = new DatabaseSync(dbPath);
  db.exec(`PRAGMA busy_timeout=5000;
    PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS fleet_installations (
      installation_id TEXT PRIMARY KEY,
      customer TEXT NOT NULL,
      stage TEXT NOT NULL,
      channel TEXT NOT NULL,
      desired_solution TEXT NOT NULL,
      desired_solution_version TEXT NOT NULL,
      desired_archive_digest TEXT,
      paused INTEGER NOT NULL DEFAULT 0,
      pause_reason TEXT,
      auto_pause_on_unhealthy INTEGER NOT NULL DEFAULT 0,
      public_key_pem TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS fleet_reports (
      id TEXT PRIMARY KEY,
      installation_id TEXT NOT NULL REFERENCES fleet_installations(installation_id) ON DELETE CASCADE,
      reported_at TEXT NOT NULL,
      reported_at_ms INTEGER NOT NULL,
      actual_json TEXT NOT NULL,
      health_status TEXT NOT NULL,
      last_verified_at TEXT,
      blocked_reason TEXT,
      report_digest TEXT NOT NULL,
      signature_valid INTEGER NOT NULL,
      received_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS fleet_reports_latest ON fleet_reports(installation_id, reported_at_ms DESC, received_at DESC);
    CREATE TABLE IF NOT EXISTS fleet_releases (
      archive_digest TEXT PRIMARY KEY,
      solution TEXT NOT NULL,
      solution_version TEXT NOT NULL,
      channel TEXT NOT NULL,
      foundry_version TEXT,
      compatibility_json TEXT,
      migration_json TEXT,
      registered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS fleet_releases_solution ON fleet_releases(solution, channel, registered_at DESC);
    CREATE TABLE IF NOT EXISTS fleet_recalls (
      archive_digest TEXT PRIMARY KEY,
      solution TEXT,
      solution_version TEXT,
      reason TEXT NOT NULL,
      recalled_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      cleared_at TEXT
    );
    CREATE TABLE IF NOT EXISTS fleet_events (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      installation_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      detail TEXT,
      at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );`);

  // Non-destructive upgrade for pre-existing Apollo D1 SQLite databases.
  const columns = new Set(db.prepare('PRAGMA table_info(fleet_installations)').all().map(col => col.name));
  if (!columns.has('auto_pause_on_unhealthy')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN auto_pause_on_unhealthy INTEGER NOT NULL DEFAULT 0');
  }
  return db;
}

function transaction(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const out = fn();
    db.exec('COMMIT');
    return out;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

function requireId(value, label) {
  if (typeof value !== 'string' || !idRegex.test(value)) throw new Error(`Invalid ${label}`);
  return value;
}

function requireDigest(value, label = 'archiveDigest') {
  if (typeof value !== 'string' || !sha256Regex.test(value)) throw new Error(`Invalid ${label} SHA-256 digest`);
  return value;
}

function requireChannel(value) {
  const ch = value ?? 'release';
  if (!channels.has(ch)) throw new Error(`Invalid channel: ${ch} (expected dev, rc, or release)`);
  return ch;
}

function optionalDigest(value) {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string' || !sha256Regex.test(value)) throw new Error('Invalid desired archive SHA-256 digest');
  return value;
}

function validateCompatibility(compat) {
  if (compat === undefined || compat === null) return null;
  if (typeof compat !== 'object' || Array.isArray(compat)) throw new Error('Invalid compatibility object');
  const out = {};
  for (const key of ['foundry', 'node', 'postgres', 'apollo']) {
    if (compat[key] !== undefined && compat[key] !== null) {
      if (typeof compat[key] !== 'string' || !compat[key].trim()) throw new Error(`Invalid compatibility.${key}`);
      out[key] = compat[key].trim();
    }
  }
  return out;
}

function validateMigration(migration) {
  if (migration === undefined || migration === null) return null;
  if (typeof migration !== 'object' || Array.isArray(migration)) throw new Error('Invalid migration object');
  const mode = migration.mode ?? 'maintenance';
  if (!migrationModes.has(mode)) throw new Error(`Invalid migration.mode: ${mode}`);
  const out = { mode, reversible: Boolean(migration.reversible) };
  if (migration.minFromVersion !== undefined && migration.minFromVersion !== null) {
    if (typeof migration.minFromVersion !== 'string' || !parseSemver(migration.minFromVersion)) {
      throw new Error(`Invalid migration.minFromVersion: ${migration.minFromVersion}`);
    }
    out.minFromVersion = migration.minFromVersion.trim();
  }
  return out;
}

function computeDrift(installation, latestReport, activeRecalls) {
  if (installation.paused) return 'paused';
  if (!latestReport) return 'unreported';
  if (latestReport.blocked_reason) return 'blocked';
  const actual = JSON.parse(latestReport.actual_json);
  if (actual.archiveDigest && activeRecalls.has(actual.archiveDigest)) return 'recalled';
  if (actual.solution !== installation.desired_solution) return 'solution_mismatch';
  if (installation.desired_archive_digest && actual.archiveDigest !== installation.desired_archive_digest) {
    return 'outdated';
  }
  if (actual.solutionVersion !== installation.desired_solution_version) return 'outdated';
  if (latestReport.health_status !== 'healthy') return 'unhealthy';
  return 'in_sync';
}

function evaluateCompatibility(entry, releaseMeta) {
  if (!releaseMeta) return null;
  if (releaseMeta.solution && releaseMeta.solution !== entry.desired.solution) {
    return `Release solution ${releaseMeta.solution} does not match installation solution ${entry.desired.solution}`;
  }
  if (releaseMeta.channel && CHANNEL_ORDER[releaseMeta.channel] < CHANNEL_ORDER[entry.channel]) {
    return `Release channel ${releaseMeta.channel} cannot promote to ${entry.channel} channel installation`;
  }
  if (releaseMeta.compatibility?.foundry && releaseMeta.foundryVersion) {
    if (!satisfiesRange(releaseMeta.foundryVersion, releaseMeta.compatibility.foundry)) {
      return `Release foundryVersion ${releaseMeta.foundryVersion} does not satisfy compatibility.foundry ${releaseMeta.compatibility.foundry}`;
    }
  }
  if (releaseMeta.migration?.minFromVersion && entry.actual?.solutionVersion) {
    const actualVer = parseSemver(entry.actual.solutionVersion);
    if (actualVer && compareSemver(actualVer, releaseMeta.migration.minFromVersion) < 0) {
      return `Actual solutionVersion ${entry.actual.solutionVersion} is below migration.minFromVersion ${releaseMeta.migration.minFromVersion}`;
    }
  }
  return null;
}

export class FleetRegistry {
  constructor(dbPath) {
    this.db = openFleetDb(dbPath);
  }

  close() {
    this.db.close();
  }

  _activeRecallsSet() {
    return new Set(
      this.db.prepare('SELECT archive_digest FROM fleet_recalls WHERE cleared_at IS NULL').all().map(r => r.archive_digest),
    );
  }

  _getActiveRecall(archiveDigest) {
    if (!archiveDigest) return null;
    const row = this.db.prepare('SELECT * FROM fleet_recalls WHERE archive_digest=? AND cleared_at IS NULL').get(archiveDigest);
    if (!row) return null;
    return {
      archiveDigest: row.archive_digest,
      solution: row.solution,
      solutionVersion: row.solution_version,
      reason: row.reason,
      recalledAt: row.recalled_at,
    };
  }

  _formatRelease(row) {
    if (!row) return null;
    const recall = this._getActiveRecall(row.archive_digest);
    return {
      archiveDigest: row.archive_digest,
      solution: row.solution,
      solutionVersion: row.solution_version,
      channel: row.channel,
      foundryVersion: row.foundry_version,
      compatibility: row.compatibility_json ? JSON.parse(row.compatibility_json) : null,
      migration: row.migration_json ? JSON.parse(row.migration_json) : null,
      registeredAt: row.registered_at,
      recalled: Boolean(recall),
      recallReason: recall ? recall.reason : null,
    };
  }

  registerRelease(input) {
    const archiveDigest = requireDigest(input.archiveDigest);
    const solution = requireId(input.solution, 'solution');
    if (typeof input.solutionVersion !== 'string' || !input.solutionVersion.trim()) {
      throw new Error('Invalid solutionVersion');
    }
    const channel = requireChannel(input.channel);
    const foundryVersion = input.foundryVersion ? String(input.foundryVersion).trim() : null;
    const compatibility = validateCompatibility(input.compatibility);
    const migration = validateMigration(input.migration);

    return transaction(this.db, () => {
      const existing = this.db.prepare('SELECT * FROM fleet_releases WHERE archive_digest=?').get(archiveDigest);
      if (existing && (existing.solution !== solution || existing.solution_version !== input.solutionVersion.trim())) {
        throw new Error(`Archive digest ${archiveDigest} is already registered for ${existing.solution}@${existing.solution_version}`);
      }
      this.db.prepare(`
        INSERT INTO fleet_releases (
          archive_digest, solution, solution_version, channel, foundry_version, compatibility_json, migration_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(archive_digest) DO UPDATE SET
          channel = excluded.channel,
          foundry_version = COALESCE(excluded.foundry_version, fleet_releases.foundry_version),
          compatibility_json = COALESCE(excluded.compatibility_json, fleet_releases.compatibility_json),
          migration_json = COALESCE(excluded.migration_json, fleet_releases.migration_json)
      `).run(
        archiveDigest,
        solution,
        input.solutionVersion.trim(),
        channel,
        foundryVersion,
        compatibility ? JSON.stringify(compatibility) : null,
        migration ? JSON.stringify(migration) : null,
      );
      this.db.prepare(`INSERT INTO fleet_events(installation_id, kind, detail) VALUES ('__catalog__', 'release_registered', ?)`)
        .run(JSON.stringify({ archiveDigest, solution, solutionVersion: input.solutionVersion.trim(), channel, foundryVersion }));
      return this.getRelease(archiveDigest);
    });
  }

  getRelease(archiveDigest) {
    requireDigest(archiveDigest);
    return this._formatRelease(this.db.prepare('SELECT * FROM fleet_releases WHERE archive_digest=?').get(archiveDigest));
  }

  listReleases(filter = {}) {
    let sql = 'SELECT * FROM fleet_releases';
    const params = [];
    const clauses = [];
    if (filter.solution) {
      clauses.push('solution = ?');
      params.push(filter.solution);
    }
    if (filter.channel) {
      clauses.push('channel = ?');
      params.push(requireChannel(filter.channel));
    }
    if (clauses.length) sql += ' WHERE ' + clauses.join(' AND ');
    sql += ' ORDER BY registered_at DESC, archive_digest';
    return this.db.prepare(sql).all(...params).map(row => this._formatRelease(row));
  }

  recallRelease(input) {
    const archiveDigest = requireDigest(input.archiveDigest);
    if (typeof input.reason !== 'string' || !input.reason.trim()) {
      throw new Error('Recall requires a non-empty reason');
    }
    return transaction(this.db, () => {
      const catalog = this.db.prepare('SELECT solution, solution_version FROM fleet_releases WHERE archive_digest=?').get(archiveDigest);
      const solution = input.solution ?? catalog?.solution ?? null;
      const solutionVersion = input.solutionVersion ?? catalog?.solution_version ?? null;
      this.db.prepare(`
        INSERT INTO fleet_recalls (archive_digest, solution, solution_version, reason, recalled_at, cleared_at)
        VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, NULL)
        ON CONFLICT(archive_digest) DO UPDATE SET
          solution = COALESCE(excluded.solution, fleet_recalls.solution),
          solution_version = COALESCE(excluded.solution_version, fleet_recalls.solution_version),
          reason = excluded.reason,
          recalled_at = CURRENT_TIMESTAMP,
          cleared_at = NULL
      `).run(archiveDigest, solution, solutionVersion, input.reason.trim());
      this.db.prepare(`INSERT INTO fleet_events(installation_id, kind, detail) VALUES ('__catalog__', 'release_recalled', ?)`)
        .run(JSON.stringify({ archiveDigest, solution, solutionVersion, reason: input.reason.trim() }));
      return this._getActiveRecall(archiveDigest);
    });
  }

  clearRecall(archiveDigest) {
    requireDigest(archiveDigest);
    return transaction(this.db, () => {
      const res = this.db.prepare('UPDATE fleet_recalls SET cleared_at=CURRENT_TIMESTAMP WHERE archive_digest=? AND cleared_at IS NULL')
        .run(archiveDigest);
      if (!res.changes) throw new Error(`No active recall for archive digest: ${archiveDigest}`);
      this.db.prepare(`INSERT INTO fleet_events(installation_id, kind, detail) VALUES ('__catalog__', 'recall_cleared', ?)`)
        .run(JSON.stringify({ archiveDigest }));
      return { archiveDigest, cleared: true };
    });
  }

  listRecalls({ includeCleared = false } = {}) {
    const sql = includeCleared
      ? 'SELECT * FROM fleet_recalls ORDER BY recalled_at DESC'
      : 'SELECT * FROM fleet_recalls WHERE cleared_at IS NULL ORDER BY recalled_at DESC';
    return this.db.prepare(sql).all().map(row => ({
      archiveDigest: row.archive_digest,
      solution: row.solution,
      solutionVersion: row.solution_version,
      reason: row.reason,
      recalledAt: row.recalled_at,
      clearedAt: row.cleared_at,
      active: row.cleared_at === null,
    }));
  }

  registerInstallation(input) {
    const installationId = requireId(input.installationId, 'installationId');
    const customer = requireId(input.customer, 'customer');
    const stage = requireId(input.stage ?? 'production', 'stage');
    const channel = requireChannel(input.channel);
    const desiredSolution = requireId(input.desiredSolution, 'desiredSolution');
    if (typeof input.desiredSolutionVersion !== 'string' || !input.desiredSolutionVersion.trim()) {
      throw new Error('Invalid desiredSolutionVersion');
    }
    const desiredArchiveDigest = optionalDigest(input.desiredArchiveDigest);
    const publicKeyPem = input.publicKeyPem ?? null;
    const autoPause = input.autoPauseOnUnhealthy ? 1 : 0;

    return transaction(this.db, () => {
      const existing = this.db.prepare('SELECT customer, stage FROM fleet_installations WHERE installation_id=?').get(installationId);
      if (existing && (existing.customer !== customer || existing.stage !== stage)) {
        throw new Error(`Cannot change immutable identity (customer/stage) for existing installation ${installationId}`);
      }
      this.db.prepare(`
        INSERT INTO fleet_installations (
          installation_id, customer, stage, channel, desired_solution, desired_solution_version, desired_archive_digest, auto_pause_on_unhealthy, public_key_pem
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(installation_id) DO UPDATE SET
          channel = excluded.channel,
          desired_solution = excluded.desired_solution,
          desired_solution_version = excluded.desired_solution_version,
          desired_archive_digest = excluded.desired_archive_digest,
          auto_pause_on_unhealthy = excluded.auto_pause_on_unhealthy,
          public_key_pem = COALESCE(excluded.public_key_pem, fleet_installations.public_key_pem),
          updated_at = CURRENT_TIMESTAMP
      `).run(installationId, customer, stage, channel, desiredSolution, input.desiredSolutionVersion.trim(), desiredArchiveDigest, autoPause, publicKeyPem);

      this.db.prepare(`INSERT INTO fleet_events(installation_id, kind, detail) VALUES (?, 'registered', ?)`)
        .run(installationId, JSON.stringify({
          customer,
          stage,
          channel,
          desiredSolution,
          desiredSolutionVersion: input.desiredSolutionVersion.trim(),
          desiredArchiveDigest,
          autoPauseOnUnhealthy: Boolean(autoPause),
        }));

      return this.statusOne(installationId);
    });
  }

  setDesired(input) {
    const installationId = requireId(input.installationId, 'installationId');
    if (typeof input.desiredSolutionVersion !== 'string' || !input.desiredSolutionVersion.trim()) {
      throw new Error('Invalid desiredSolutionVersion');
    }
    const desiredArchiveDigest = optionalDigest(input.desiredArchiveDigest);
    return transaction(this.db, () => {
      const existing = this.db.prepare('SELECT installation_id FROM fleet_installations WHERE installation_id=?').get(installationId);
      if (!existing) throw new Error(`Unknown installation: ${installationId}`);
      if (desiredArchiveDigest) {
        const recall = this._getActiveRecall(desiredArchiveDigest);
        if (recall) {
          throw new Error(`Cannot set desired digest ${desiredArchiveDigest}: release is recalled (${recall.reason})`);
        }
      }
      this.db.prepare(`
        UPDATE fleet_installations
        SET desired_solution_version = ?, desired_archive_digest = ?, updated_at = CURRENT_TIMESTAMP
        WHERE installation_id = ?
      `).run(input.desiredSolutionVersion.trim(), desiredArchiveDigest, installationId);
      this.db.prepare(`INSERT INTO fleet_events(installation_id, kind, detail) VALUES (?, 'desired_updated', ?)`)
        .run(installationId, JSON.stringify({ desiredSolutionVersion: input.desiredSolutionVersion.trim(), desiredArchiveDigest }));
      return this.statusOne(installationId);
    });
  }

  ingestReport(rawReport) {
    const report = validateFleetReport(rawReport);
    return transaction(this.db, () => {
      const inst = this.db.prepare('SELECT * FROM fleet_installations WHERE installation_id=?').get(report.installationId);
      if (!inst) throw new Error(`Unregistered installation: ${report.installationId}`);
      if (inst.customer !== report.customer) {
        throw new Error(`Report customer mismatch: expected ${inst.customer}, got ${report.customer}`);
      }
      if (inst.stage !== report.stage) {
        throw new Error(`Report stage mismatch: expected ${inst.stage}, got ${report.stage}`);
      }
      let signatureValid = 0;
      if (inst.public_key_pem) {
        if (!verifyFleetReportSignature(report, inst.public_key_pem)) {
          throw new Error('Fleet report signature verification failed');
        }
        signatureValid = 1;
      } else if (report.signature) {
        throw new Error('Signed report received for installation without a registered public key');
      }

      const prev = this.db.prepare(
        'SELECT reported_at, reported_at_ms, report_digest FROM fleet_reports WHERE installation_id=? ORDER BY reported_at_ms DESC, rowid DESC LIMIT 1',
      ).get(report.installationId);
      const digest = reportDigest(report);
      const reportedAtMs = Date.parse(report.reportedAt);
      const normalizedReportedAt = new Date(reportedAtMs).toISOString();
      if (prev && reportedAtMs < prev.reported_at_ms) {
        throw new Error(`Stale fleet report rejected (${normalizedReportedAt} < ${prev.reported_at})`);
      }
      if (prev && prev.report_digest === digest && prev.reported_at_ms === reportedAtMs) {
        return { duplicate: true, digest, status: this.statusOne(report.installationId) };
      }

      const id = randomUUID();
      this.db.prepare(`
        INSERT INTO fleet_reports (
          id, installation_id, reported_at, reported_at_ms, actual_json, health_status, last_verified_at, blocked_reason, report_digest, signature_valid
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        id,
        report.installationId,
        normalizedReportedAt,
        reportedAtMs,
        JSON.stringify(report.actual),
        report.health.status,
        report.health.lastVerifiedAt ? new Date(Date.parse(report.health.lastVerifiedAt)).toISOString() : null,
        report.blockedReason ?? null,
        digest,
        signatureValid,
      );
      this.db.prepare(`INSERT INTO fleet_events(installation_id, kind, detail) VALUES (?, 'report_ingested', ?)`)
        .run(report.installationId, JSON.stringify({ id, digest, healthStatus: report.health.status, blockedReason: report.blockedReason ?? null }));

      let autoPaused = false;
      if (inst.auto_pause_on_unhealthy && !inst.paused && (report.health.status === 'unhealthy' || report.blockedReason)) {
        const autoReason = `auto_paused: ${report.blockedReason ?? `health=${report.health.status}`}`;
        this.db.prepare(`
          UPDATE fleet_installations SET paused=1, pause_reason=?, updated_at=CURRENT_TIMESTAMP WHERE installation_id=?
        `).run(autoReason, report.installationId);
        this.db.prepare(`INSERT INTO fleet_events(installation_id, kind, detail) VALUES (?, 'auto_paused', ?)`)
          .run(report.installationId, JSON.stringify({ reason: autoReason, reportId: id }));
        autoPaused = true;
      }

      return { duplicate: false, id, digest, autoPaused, status: this.statusOne(report.installationId) };
    });
  }

  pause(installationId, reason) {
    requireId(installationId, 'installationId');
    if (typeof reason !== 'string' || !reason.trim()) throw new Error('Pause requires a non-empty reason');
    return transaction(this.db, () => {
      const res = this.db.prepare(`
        UPDATE fleet_installations SET paused=1, pause_reason=?, updated_at=CURRENT_TIMESTAMP WHERE installation_id=?
      `).run(reason.trim(), installationId);
      if (!res.changes) throw new Error(`Unknown installation: ${installationId}`);
      this.db.prepare(`INSERT INTO fleet_events(installation_id, kind, detail) VALUES (?, 'paused', ?)`)
        .run(installationId, JSON.stringify({ reason: reason.trim() }));
      return this.statusOne(installationId);
    });
  }

  resume(installationId) {
    requireId(installationId, 'installationId');
    return transaction(this.db, () => {
      const res = this.db.prepare(`
        UPDATE fleet_installations SET paused=0, pause_reason=NULL, updated_at=CURRENT_TIMESTAMP WHERE installation_id=?
      `).run(installationId);
      if (!res.changes) throw new Error(`Unknown installation: ${installationId}`);
      this.db.prepare(`INSERT INTO fleet_events(installation_id, kind, detail) VALUES (?, 'resumed', '{}')`)
        .run(installationId);
      return this.statusOne(installationId);
    });
  }

  checkGate(installationId, options = {}) {
    const entry = this.statusOne(installationId);
    if (entry.paused) {
      throw new Error(`Promotion blocked: installation ${installationId} is paused (${entry.pauseReason})`);
    }
    const digest = options.archiveDigest ?? entry.desired.archiveDigest ?? null;
    if (digest) {
      requireDigest(digest);
      const recall = this._getActiveRecall(digest);
      if (recall) {
        throw new Error(`Promotion blocked: archive ${digest} is recalled (${recall.reason})`);
      }
      const catalogRelease = this.getRelease(digest);
      const releaseMeta = catalogRelease ?? (options.releaseManifest ? {
        solution: options.solution ?? options.releaseManifest.solution ?? entry.desired.solution,
        solutionVersion: options.releaseManifest.solutionVersion,
        channel: options.releaseManifest.channel ?? null,
        foundryVersion: options.releaseManifest.foundry?.version ?? null,
        compatibility: options.releaseManifest.compatibility ?? null,
        migration: options.releaseManifest.migration ?? null,
      } : null);
      if (options.solution && options.solution !== entry.desired.solution) {
        throw new Error(`Promotion blocked: solution ${options.solution} does not match installation solution ${entry.desired.solution}`);
      }
      const compatError = evaluateCompatibility(entry, releaseMeta);
      if (compatError) {
        throw new Error(`Promotion blocked: ${compatError}`);
      }
      return {
        allowed: true,
        installationId,
        channel: entry.channel,
        drift: entry.drift,
        archiveDigest: digest,
        migrationMode: releaseMeta?.migration?.mode ?? null,
      };
    }
    return { allowed: true, installationId, channel: entry.channel, drift: entry.drift };
  }

  planWave(options) {
    const solution = requireId(options.solution, 'solution');
    const archiveDigest = requireDigest(options.archiveDigest);
    const recall = this._getActiveRecall(archiveDigest);
    if (recall) {
      throw new Error(`Cannot plan wave for recalled archive ${archiveDigest} (${recall.reason})`);
    }
    const releaseMeta = this.getRelease(archiveDigest);
    const channelFilter = options.channel ? requireChannel(options.channel) : null;
    const stageFilter = options.stage ? requireId(options.stage, 'stage') : null;
    const canaryLimit = Number.isInteger(options.canaryLimit) && options.canaryLimit >= 0 ? options.canaryLimit : 1;

    const all = this.status({ channel: channelFilter ?? undefined }).filter(entry =>
      entry.desired.solution === solution && (!stageFilter || entry.stage === stageFilter),
    );
    const eligible = [];
    const skipped = [];
    for (const entry of all) {
      if (entry.paused) {
        skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: `paused: ${entry.pauseReason}` });
        continue;
      }
      if (entry.blockedReason) {
        skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: `blocked: ${entry.blockedReason}` });
        continue;
      }
      if (entry.actual?.archiveDigest === archiveDigest && entry.healthStatus === 'healthy') {
        skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: 'already_in_sync' });
        continue;
      }
      const compatError = evaluateCompatibility(entry, releaseMeta);
      if (compatError) {
        skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: compatError });
        continue;
      }
      eligible.push({
        installationId: entry.installationId,
        customer: entry.customer,
        stage: entry.stage,
        channel: entry.channel,
        currentVersion: entry.actual?.solutionVersion ?? null,
        currentDigest: entry.actual?.archiveDigest ?? null,
      });
    }
    return {
      solution,
      archiveDigest,
      release: releaseMeta,
      canary: eligible.slice(0, canaryLimit),
      remaining: eligible.slice(canaryLimit),
      skipped,
    };
  }

  statusOne(installationId) {
    const inst = this.db.prepare('SELECT * FROM fleet_installations WHERE installation_id=?').get(installationId);
    if (!inst) throw new Error(`Unknown installation: ${installationId}`);
    const latest = this.db.prepare(
      'SELECT * FROM fleet_reports WHERE installation_id=? ORDER BY reported_at_ms DESC, rowid DESC LIMIT 1',
    ).get(installationId);
    const recalls = this._activeRecallsSet();
    const desiredRecall = inst.desired_archive_digest ? this._getActiveRecall(inst.desired_archive_digest) : null;
    return {
      installationId: inst.installation_id,
      customer: inst.customer,
      stage: inst.stage,
      channel: inst.channel,
      desired: {
        solution: inst.desired_solution,
        solutionVersion: inst.desired_solution_version,
        archiveDigest: inst.desired_archive_digest,
        recalled: Boolean(desiredRecall),
      },
      actual: latest ? JSON.parse(latest.actual_json) : null,
      healthStatus: latest ? latest.health_status : 'unknown',
      lastReportedAt: latest ? latest.reported_at : null,
      lastVerifiedAt: latest ? latest.last_verified_at : null,
      blockedReason: latest ? latest.blocked_reason : null,
      signatureVerified: latest ? Boolean(latest.signature_valid) : false,
      paused: Boolean(inst.paused),
      pauseReason: inst.pause_reason,
      autoPauseOnUnhealthy: Boolean(inst.auto_pause_on_unhealthy),
      drift: computeDrift(inst, latest, recalls),
    };
  }

  status(filter = {}) {
    let sql = 'SELECT installation_id FROM fleet_installations';
    const params = [];
    const clauses = [];
    if (filter.customer) {
      clauses.push('customer = ?');
      params.push(filter.customer);
    }
    if (filter.channel) {
      clauses.push('channel = ?');
      params.push(filter.channel);
    }
    if (clauses.length) sql += ' WHERE ' + clauses.join(' AND ');
    sql += ' ORDER BY customer, stage, installation_id';
    return this.db.prepare(sql).all(...params).map(row => this.statusOne(row.installation_id));
  }

  history(installationId) {
    requireId(installationId, 'installationId');
    return this.db.prepare('SELECT seq, installation_id, kind, detail, at FROM fleet_events WHERE installation_id=? ORDER BY seq').all(installationId)
      .map(row => ({ seq: row.seq, installationId: row.installation_id, kind: row.kind, detail: row.detail ? JSON.parse(row.detail) : null, at: row.at }));
  }
}

function parseFlags(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    if (eq > 0) out[arg.slice(2, eq)] = arg.slice(eq + 1);
    else if (argv[i + 1] && !argv[i + 1].startsWith('--')) out[arg.slice(2)] = argv[++i];
    else out[arg.slice(2)] = true;
  }
  return out;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.umask(0o077);
  const [command, dbPath, ...rest] = process.argv.slice(2);
  if (!command || !dbPath) {
    throw new Error(
      'Usage: fleet.mjs register-installation|set-desired|ingest-report|status|pause|resume|check-gate|history|register-release|list-releases|recall-release|clear-recall|list-recalls|plan-wave DB_PATH [flags]',
    );
  }
  const flags = parseFlags(rest);
  const registry = new FleetRegistry(dbPath);
  try {
    switch (command) {
      case 'register-installation': {
        const publicKeyPem = flags['public-key'] ? readFileSync(flags['public-key'], 'utf8') : undefined;
        console.log(JSON.stringify(registry.registerInstallation({
          installationId: flags['installation-id'],
          customer: flags.customer,
          stage: flags.stage,
          channel: flags.channel,
          desiredSolution: flags.solution,
          desiredSolutionVersion: flags['desired-version'],
          desiredArchiveDigest: flags['desired-digest'],
          autoPauseOnUnhealthy: Boolean(flags['auto-pause']),
          publicKeyPem,
        }), null, 2));
        break;
      }
      case 'set-desired':
        console.log(JSON.stringify(registry.setDesired({
          installationId: flags['installation-id'],
          desiredSolutionVersion: flags['desired-version'],
          desiredArchiveDigest: flags['desired-digest'],
        }), null, 2));
        break;
      case 'ingest-report': {
        const file = flags.report ?? rest.find(arg => !arg.startsWith('--'));
        if (!file) throw new Error('ingest-report requires a report JSON file path');
        console.log(JSON.stringify(registry.ingestReport(JSON.parse(readFileSync(file, 'utf8'))), null, 2));
        break;
      }
      case 'status':
        console.log(JSON.stringify(
          flags['installation-id']
            ? registry.statusOne(flags['installation-id'])
            : registry.status({ customer: flags.customer, channel: flags.channel }),
          null,
          2,
        ));
        break;
      case 'pause':
        console.log(JSON.stringify(registry.pause(flags['installation-id'], flags.reason), null, 2));
        break;
      case 'resume':
        console.log(JSON.stringify(registry.resume(flags['installation-id']), null, 2));
        break;
      case 'check-gate': {
        const releaseManifest = flags['release-manifest'] ? JSON.parse(readFileSync(flags['release-manifest'], 'utf8')) : undefined;
        console.log(JSON.stringify(registry.checkGate(flags['installation-id'], {
          archiveDigest: flags.digest,
          solution: flags.solution,
          releaseManifest,
        }), null, 2));
        break;
      }
      case 'register-release': {
        const manifest = flags['release-manifest'] ? JSON.parse(readFileSync(flags['release-manifest'], 'utf8')) : null;
        console.log(JSON.stringify(registry.registerRelease({
          archiveDigest: flags.digest,
          solution: flags.solution ?? manifest?.solution,
          solutionVersion: flags.version ?? manifest?.solutionVersion,
          channel: flags.channel ?? manifest?.channel ?? 'dev',
          foundryVersion: flags['foundry-version'] ?? manifest?.foundry?.version ?? null,
          compatibility: flags.compatibility ? JSON.parse(flags.compatibility) : (manifest?.compatibility ?? null),
          migration: flags.migration ? JSON.parse(flags.migration) : (manifest?.migration ?? null),
        }), null, 2));
        break;
      }
      case 'list-releases':
        console.log(JSON.stringify(registry.listReleases({ solution: flags.solution, channel: flags.channel }), null, 2));
        break;
      case 'recall-release':
        console.log(JSON.stringify(registry.recallRelease({
          archiveDigest: flags.digest,
          solution: flags.solution,
          solutionVersion: flags.version,
          reason: flags.reason,
        }), null, 2));
        break;
      case 'clear-recall':
        console.log(JSON.stringify(registry.clearRecall(flags.digest), null, 2));
        break;
      case 'list-recalls':
        console.log(JSON.stringify(registry.listRecalls({ includeCleared: Boolean(flags.all) }), null, 2));
        break;
      case 'plan-wave':
        console.log(JSON.stringify(registry.planWave({
          solution: flags.solution,
          archiveDigest: flags.digest,
          channel: flags.channel,
          stage: flags.stage,
          canaryLimit: flags['canary-limit'] !== undefined ? Number(flags['canary-limit']) : 1,
        }), null, 2));
        break;
      case 'history':
        console.log(JSON.stringify(registry.history(flags['installation-id']), null, 2));
        break;
      default:
        throw new Error(`Unknown command: ${command}`);
    }
  } finally {
    registry.close();
  }
}
