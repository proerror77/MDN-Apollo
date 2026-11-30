#!/usr/bin/env node
// Hub Fleet Registry for multi-customer Apollo state tracking (D1 PR-4).
// Tracks desired vs actual versions, health status, blocked reasons, and per-installation promotion pause gates
// without coupling independent customer deployment controllers (`deploy.mjs`).
import { DatabaseSync } from 'node:sqlite';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { reportDigest, validateFleetReport, verifyFleetReportSignature } from './fleet-report.mjs';

const channels = new Set(['dev', 'rc', 'release']);
const idRegex = /^[a-z0-9][a-z0-9_.:-]{0,127}$/i;
const sha256Regex = /^[a-f0-9]{64}$/;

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
    CREATE TABLE IF NOT EXISTS fleet_events (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      installation_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      detail TEXT,
      at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );`);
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

function computeDrift(installation, latestReport) {
  if (installation.paused) return 'paused';
  if (!latestReport) return 'unreported';
  if (latestReport.blocked_reason) return 'blocked';
  const actual = JSON.parse(latestReport.actual_json);
  if (actual.solution !== installation.desired_solution) return 'solution_mismatch';
  if (installation.desired_archive_digest && actual.archiveDigest !== installation.desired_archive_digest) {
    return 'outdated';
  }
  if (actual.solutionVersion !== installation.desired_solution_version) return 'outdated';
  if (latestReport.health_status !== 'healthy') return 'unhealthy';
  return 'in_sync';
}

export class FleetRegistry {
  constructor(dbPath) {
    this.db = openFleetDb(dbPath);
  }

  close() {
    this.db.close();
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

    return transaction(this.db, () => {
      const existing = this.db.prepare('SELECT customer, stage FROM fleet_installations WHERE installation_id=?').get(installationId);
      if (existing && (existing.customer !== customer || existing.stage !== stage)) {
        throw new Error(`Cannot change immutable identity (customer/stage) for existing installation ${installationId}`);
      }
      this.db.prepare(`
        INSERT INTO fleet_installations (
          installation_id, customer, stage, channel, desired_solution, desired_solution_version, desired_archive_digest, public_key_pem
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(installation_id) DO UPDATE SET
          channel = excluded.channel,
          desired_solution = excluded.desired_solution,
          desired_solution_version = excluded.desired_solution_version,
          desired_archive_digest = excluded.desired_archive_digest,
          public_key_pem = COALESCE(excluded.public_key_pem, fleet_installations.public_key_pem),
          updated_at = CURRENT_TIMESTAMP
      `).run(installationId, customer, stage, channel, desiredSolution, input.desiredSolutionVersion.trim(), desiredArchiveDigest, publicKeyPem);

      this.db.prepare(`INSERT INTO fleet_events(installation_id, kind, detail) VALUES (?, 'registered', ?)`)
        .run(installationId, JSON.stringify({ customer, stage, channel, desiredSolution, desiredSolutionVersion: input.desiredSolutionVersion.trim(), desiredArchiveDigest }));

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

      return { duplicate: false, id, digest, status: this.statusOne(report.installationId) };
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

  checkGate(installationId) {
    const entry = this.statusOne(installationId);
    if (entry.paused) {
      throw new Error(`Promotion blocked: installation ${installationId} is paused (${entry.pauseReason})`);
    }
    return { allowed: true, installationId, channel: entry.channel, drift: entry.drift };
  }

  statusOne(installationId) {
    const inst = this.db.prepare('SELECT * FROM fleet_installations WHERE installation_id=?').get(installationId);
    if (!inst) throw new Error(`Unknown installation: ${installationId}`);
    const latest = this.db.prepare(
      'SELECT * FROM fleet_reports WHERE installation_id=? ORDER BY reported_at_ms DESC, rowid DESC LIMIT 1',
    ).get(installationId);
    return {
      installationId: inst.installation_id,
      customer: inst.customer,
      stage: inst.stage,
      channel: inst.channel,
      desired: {
        solution: inst.desired_solution,
        solutionVersion: inst.desired_solution_version,
        archiveDigest: inst.desired_archive_digest,
      },
      actual: latest ? JSON.parse(latest.actual_json) : null,
      healthStatus: latest ? latest.health_status : 'unknown',
      lastReportedAt: latest ? latest.reported_at : null,
      lastVerifiedAt: latest ? latest.last_verified_at : null,
      blockedReason: latest ? latest.blocked_reason : null,
      signatureVerified: latest ? Boolean(latest.signature_valid) : false,
      paused: Boolean(inst.paused),
      pauseReason: inst.pause_reason,
      drift: computeDrift(inst, latest),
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
    throw new Error('Usage: fleet.mjs register-installation|set-desired|ingest-report|status|pause|resume|check-gate|history DB_PATH [flags]');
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
      case 'check-gate':
        console.log(JSON.stringify(registry.checkGate(flags['installation-id']), null, 2));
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
