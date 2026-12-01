#!/usr/bin/env node
// Hub Fleet Registry for multi-customer MDN Apollo control plane (D1–D4).
// Tracks desired vs actual versions, multi-product release catalog & Ed25519 signatures,
// recall blocklists, release channels, compatibility & dependency solving, maintenance windows,
// release freezes, multi-approver change requests, health auto-pause, and autonomous waves.
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { canonicalJson, reportDigest, validateFleetReport, verifyFleetReportSignature } from './fleet-report.mjs';
import { compareSemver, parseSemver, satisfiesRange } from './semver.mjs';
import { isFreezeActiveFor, isWithinMaintenanceWindow, validateMaintenanceWindow } from './governance.mjs';
import { verifyReleaseAttestation } from './signing.mjs';
import { computePlanDigest, defaultMigrationMode, PRODUCT_KINDS, solveUpgradePlan } from './solver.mjs';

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
      require_approval INTEGER NOT NULL DEFAULT 0,
      min_approvals INTEGER NOT NULL DEFAULT 1,
      maintenance_window_json TEXT,
      components_json TEXT,
      desired_overlay_digest TEXT,
      desired_overlay_config_digest TEXT,
      heartbeat_timeout_seconds INTEGER,
      stale_notified_at TEXT,
      public_key_pem TEXT,
      secondary_public_key_pem TEXT,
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
      kind TEXT NOT NULL DEFAULT 'solution',
      channel TEXT NOT NULL,
      foundry_version TEXT,
      dependencies_json TEXT,
      compatibility_json TEXT,
      migration_json TEXT,
      signature_json TEXT,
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
    CREATE TABLE IF NOT EXISTS fleet_freezes (
      id TEXT PRIMARY KEY,
      scope TEXT NOT NULL,
      reason TEXT NOT NULL,
      created_by TEXT NOT NULL DEFAULT 'operator',
      starts_at TEXT,
      ends_at TEXT,
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      lifted_at TEXT
    );
    CREATE TABLE IF NOT EXISTS fleet_change_requests (
      id TEXT PRIMARY KEY,
      installation_id TEXT NOT NULL REFERENCES fleet_installations(installation_id) ON DELETE CASCADE,
      solution TEXT NOT NULL,
      archive_digest TEXT NOT NULL,
      plan_digest TEXT,
      reason TEXT NOT NULL,
      requested_by TEXT NOT NULL,
      min_approvals INTEGER NOT NULL DEFAULT 1,
      prevent_self_approval INTEGER NOT NULL DEFAULT 1,
      state TEXT NOT NULL DEFAULT 'pending',
      rejected_by TEXT,
      rejection_reason TEXT,
      expires_at TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS fleet_change_approvals (
      change_request_id TEXT NOT NULL REFERENCES fleet_change_requests(id) ON DELETE CASCADE,
      approver TEXT NOT NULL,
      comment TEXT,
      approved_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (change_request_id, approver)
    );
    CREATE TABLE IF NOT EXISTS fleet_waves (
      id TEXT PRIMARY KEY,
      solution TEXT NOT NULL,
      solution_version TEXT NOT NULL,
      archive_digest TEXT NOT NULL,
      channel TEXT,
      stage TEXT,
      batch_sizes_json TEXT NOT NULL,
      soak_seconds INTEGER NOT NULL DEFAULT 300,
      auto_recall_on_canary_failure INTEGER NOT NULL DEFAULT 1,
      current_batch INTEGER NOT NULL DEFAULT 0,
      state TEXT NOT NULL DEFAULT 'pending',
      halt_reason TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS fleet_wave_targets (
      wave_id TEXT NOT NULL REFERENCES fleet_waves(id) ON DELETE CASCADE,
      installation_id TEXT NOT NULL REFERENCES fleet_installations(installation_id) ON DELETE CASCADE,
      batch_index INTEGER NOT NULL,
      state TEXT NOT NULL DEFAULT 'pending',
      healthy_since_ms INTEGER,
      detail TEXT,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (wave_id, installation_id)
    );
    CREATE TABLE IF NOT EXISTS fleet_hub_leases (
      lease_key TEXT PRIMARY KEY,
      holder_id TEXT NOT NULL,
      expires_at_ms INTEGER NOT NULL,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS fleet_channel_rules (
      id TEXT PRIMARY KEY,
      solution TEXT NOT NULL,
      from_channel TEXT NOT NULL,
      to_channel TEXT NOT NULL,
      min_healthy_installations INTEGER NOT NULL DEFAULT 1,
      soak_seconds INTEGER NOT NULL DEFAULT 300,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE (solution, from_channel, to_channel)
    );
    CREATE TABLE IF NOT EXISTS fleet_publisher_keys (
      key_id TEXT PRIMARY KEY,
      public_key_pem TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'verify_only', 'revoked')),
      revoke_reason TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      revoked_at TEXT
    );
    CREATE TABLE IF NOT EXISTS fleet_webhooks (
      id TEXT PRIMARY KEY,
      url TEXT NOT NULL,
      events_json TEXT NOT NULL,
      secret TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS fleet_webhook_deliveries (
      id TEXT PRIMARY KEY,
      webhook_id TEXT NOT NULL REFERENCES fleet_webhooks(id) ON DELETE CASCADE,
      event_seq INTEGER,
      event_kind TEXT NOT NULL,
      status_code INTEGER,
      ok INTEGER NOT NULL,
      error TEXT,
      delivered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS fleet_events (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      installation_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      detail TEXT,
      actor TEXT NOT NULL DEFAULT 'system',
      prev_hash TEXT,
      event_hash TEXT,
      at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );`);

  // Non-destructive upgrade for pre-existing Apollo D1/D2/D3 SQLite databases.
  const evCols = new Set(db.prepare('PRAGMA table_info(fleet_events)').all().map(col => col.name));
  if (!evCols.has('actor')) db.exec("ALTER TABLE fleet_events ADD COLUMN actor TEXT NOT NULL DEFAULT 'system'");
  if (!evCols.has('prev_hash')) db.exec('ALTER TABLE fleet_events ADD COLUMN prev_hash TEXT');
  if (!evCols.has('event_hash')) db.exec('ALTER TABLE fleet_events ADD COLUMN event_hash TEXT');
  const instCols = new Set(db.prepare('PRAGMA table_info(fleet_installations)').all().map(col => col.name));
  if (!instCols.has('auto_pause_on_unhealthy')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN auto_pause_on_unhealthy INTEGER NOT NULL DEFAULT 0');
  }
  if (!instCols.has('require_approval')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN require_approval INTEGER NOT NULL DEFAULT 0');
  }
  if (!instCols.has('min_approvals')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN min_approvals INTEGER NOT NULL DEFAULT 1');
  }
  if (!instCols.has('maintenance_window_json')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN maintenance_window_json TEXT');
  }
  if (!instCols.has('components_json')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN components_json TEXT');
  }
  if (!instCols.has('desired_overlay_digest')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN desired_overlay_digest TEXT');
  }
  if (!instCols.has('desired_overlay_config_digest')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN desired_overlay_config_digest TEXT');
  }
  if (!instCols.has('heartbeat_timeout_seconds')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN heartbeat_timeout_seconds INTEGER');
  }
  if (!instCols.has('stale_notified_at')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN stale_notified_at TEXT');
  }
  if (!instCols.has('secondary_public_key_pem')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN secondary_public_key_pem TEXT');
  }

  const crCols = new Set(db.prepare('PRAGMA table_info(fleet_change_requests)').all().map(col => col.name));
  if (!crCols.has('expires_at')) {
    db.exec('ALTER TABLE fleet_change_requests ADD COLUMN expires_at TEXT');
  }
  if (!crCols.has('plan_digest')) {
    db.exec('ALTER TABLE fleet_change_requests ADD COLUMN plan_digest TEXT');
  }

  const relCols = new Set(db.prepare('PRAGMA table_info(fleet_releases)').all().map(col => col.name));
  if (!relCols.has('kind')) {
    db.exec("ALTER TABLE fleet_releases ADD COLUMN kind TEXT NOT NULL DEFAULT 'solution'");
  }
  if (!relCols.has('dependencies_json')) {
    db.exec('ALTER TABLE fleet_releases ADD COLUMN dependencies_json TEXT');
  }
  if (!relCols.has('signature_json')) {
    db.exec('ALTER TABLE fleet_releases ADD COLUMN signature_json TEXT');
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

function optionalDigest(value, label = 'desired archive') {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string' || !sha256Regex.test(value)) throw new Error(`Invalid ${label} SHA-256 digest`);
  return value;
}

function validateDependencies(deps) {
  if (deps === undefined || deps === null) return null;
  if (typeof deps !== 'object' || Array.isArray(deps)) throw new Error('Invalid dependencies map');
  const out = {};
  for (const [k, v] of Object.entries(deps)) {
    requireId(k, 'dependency product');
    if (typeof v !== 'string' || !v.trim()) throw new Error(`Invalid dependency version range for ${k}`);
    out[k] = v.trim();
  }
  return out;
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
  if (installation.desired_overlay_digest && actual.overlayDigest !== installation.desired_overlay_digest) {
    return 'overlay_outdated';
  }
  if (installation.desired_overlay_config_digest && actual.overlayConfigDigest !== installation.desired_overlay_config_digest) {
    return 'overlay_outdated';
  }
  if (latestReport.health_status === 'unknown') return 'unknown';
  if (latestReport.health_status !== 'healthy') return 'unhealthy';
  if (!latestReport.last_verified_at) return 'unknown';
  return 'in_sync';
}

function evaluateCompatibility(entry, releaseMeta) {
  if (!releaseMeta) return null;
  const isAddonProduct = releaseMeta.kind === 'overlay' || releaseMeta.kind === 'function';
  if (!isAddonProduct && releaseMeta.solution && releaseMeta.solution !== entry.desired.solution) {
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
  constructor(dbPath, options = {}) {
    this.db = openFleetDb(dbPath);
    this.publisherPublicKeys = options.publisherPublicKeys ?? null;
    this.requireSignature = Boolean(options.requireSignature);
    this.onEvent = typeof options.onEvent === 'function' ? options.onEvent : null;
  }

  close() {
    this.db.close();
  }

  _emitEvent(installationId, kind, detailObj = {}, actor = 'system') {
    const detailJson = JSON.stringify(detailObj ?? {});
    const prev = this.db.prepare('SELECT event_hash FROM fleet_events WHERE event_hash IS NOT NULL ORDER BY seq DESC LIMIT 1').get();
    const prevHash = prev?.event_hash ?? 'GENESIS';
    const eventHash = createHash('sha256')
      .update(`${prevHash}|${installationId}|${kind}|${canonicalJson(detailObj ?? {})}|${actor}`, 'utf8')
      .digest('hex');
    const info = this.db.prepare(
      'INSERT INTO fleet_events(installation_id, kind, detail, actor, prev_hash, event_hash) VALUES (?, ?, ?, ?, ?, ?)',
    ).run(installationId, kind, detailJson, actor, prevHash, eventHash);
    const seq = Number(info.lastInsertRowid);
    const event = {
      seq,
      installationId,
      kind,
      detail: detailObj ?? {},
      actor,
      prevHash,
      eventHash,
      at: new Date().toISOString(),
    };
    if (this.onEvent) {
      try {
        this.onEvent(event);
      } catch {
        // Non-fatal listener error
      }
    }
    return event;
  }

  // --- Publisher Keyring & Rotation (v0.4.0) ---

  addPublisherKey({ keyId, publicKeyPem, status = 'active', actor = 'admin' }) {
    requireId(keyId, 'keyId');
    if (typeof publicKeyPem !== 'string' || !publicKeyPem.includes('BEGIN PUBLIC KEY')) {
      throw new Error('Invalid Ed25519 SPKI publicKeyPem');
    }
    if (!['active', 'verify_only'].includes(status)) {
      throw new Error(`Invalid publisher key status: ${status}`);
    }
    return transaction(this.db, () => {
      const existing = this.db.prepare('SELECT status FROM fleet_publisher_keys WHERE key_id=?').get(keyId);
      if (existing && existing.status === 'revoked') {
        throw new Error(`Publisher key ${keyId} was revoked and cannot be reactivated; generate a new keyId`);
      }
      this.db.prepare(`
        INSERT INTO fleet_publisher_keys (key_id, public_key_pem, status)
        VALUES (?, ?, ?)
        ON CONFLICT(key_id) DO UPDATE SET
          public_key_pem = excluded.public_key_pem,
          status = excluded.status
      `).run(keyId, publicKeyPem, status);
      this._emitEvent('__security__', 'publisher_key_registered', { keyId, status }, actor);
      return this.listPublisherKeys().find(k => k.keyId === keyId);
    });
  }

  revokePublisherKey(keyId, { reason = 'key_compromised_or_rotated', actor = 'admin' } = {}) {
    requireId(keyId, 'keyId');
    if (typeof reason !== 'string' || !reason.trim()) throw new Error('Revocation requires a non-empty reason');
    return transaction(this.db, () => {
      const res = this.db.prepare(`
        UPDATE fleet_publisher_keys SET status='revoked', revoke_reason=?, revoked_at=CURRENT_TIMESTAMP
        WHERE key_id=? AND status != 'revoked'
      `).run(reason.trim(), keyId);
      if (!res.changes) throw new Error(`Unknown or already revoked publisher key: ${keyId}`);
      this._emitEvent('__security__', 'publisher_key_revoked', { keyId, reason: reason.trim() }, actor);
      return this.listPublisherKeys().find(k => k.keyId === keyId);
    });
  }

  listPublisherKeys() {
    return this.db.prepare('SELECT * FROM fleet_publisher_keys ORDER BY created_at DESC, key_id').all().map(r => ({
      keyId: r.key_id,
      publicKeyPem: r.public_key_pem,
      status: r.status,
      revokeReason: r.revoke_reason,
      createdAt: r.created_at,
      revokedAt: r.revoked_at,
    }));
  }

  getActivePublisherKeyring() {
    const keyring = {};
    if (this.publisherPublicKeys && typeof this.publisherPublicKeys === 'object') {
      Object.assign(keyring, this.publisherPublicKeys);
    }
    for (const row of this.db.prepare("SELECT key_id, public_key_pem FROM fleet_publisher_keys WHERE status IN ('active', 'verify_only')").all()) {
      keyring[row.key_id] = row.public_key_pem;
    }
    return keyring;
  }

  _isPublisherKeyRevoked(keyId) {
    if (!keyId) return false;
    const row = this.db.prepare("SELECT status, revoke_reason FROM fleet_publisher_keys WHERE key_id=?").get(keyId);
    return row?.status === 'revoked' ? (row.revoke_reason ?? 'revoked') : false;
  }

  // --- Alerting Webhooks (v0.4.0) ---

  registerWebhook({ url, events = ['*'], secret, enabled = true, actor = 'admin' }) {
    if (typeof url !== 'string' || !url.trim()) throw new Error('Webhook requires url');
    if (typeof secret !== 'string' || secret.length < 12) throw new Error('Webhook requires secret (>=12 chars)');
    if (!Array.isArray(events) || events.length === 0) throw new Error('Webhook requires non-empty events array');
    const id = randomUUID();
    return transaction(this.db, () => {
      this.db.prepare(`
        INSERT INTO fleet_webhooks (id, url, events_json, secret, enabled) VALUES (?, ?, ?, ?, ?)
      `).run(id, url.trim(), JSON.stringify(events), secret, enabled ? 1 : 0);
      this._emitEvent('__observability__', 'webhook_registered', { id, url: url.trim(), events }, actor);
      return this.listWebhooks({ redactSecret: true }).find(w => w.id === id);
    });
  }

  listWebhooks({ enabledOnly = false, redactSecret = false } = {}) {
    const sql = enabledOnly ? 'SELECT * FROM fleet_webhooks WHERE enabled=1 ORDER BY created_at DESC' : 'SELECT * FROM fleet_webhooks ORDER BY created_at DESC';
    return this.db.prepare(sql).all().map(r => ({
      id: r.id,
      url: r.url,
      events: JSON.parse(r.events_json),
      ...(redactSecret ? { secretConfigured: true } : { secret: r.secret }),
      enabled: Boolean(r.enabled),
      createdAt: r.created_at,
    }));
  }

  deleteWebhook(id, { actor = 'admin' } = {}) {
    return transaction(this.db, () => {
      const res = this.db.prepare('DELETE FROM fleet_webhooks WHERE id=?').run(id);
      if (!res.changes) throw new Error(`Unknown webhook: ${id}`);
      this._emitEvent('__observability__', 'webhook_deleted', { id }, actor);
      return { id, deleted: true };
    });
  }

  recordWebhookDelivery({ webhookId, eventSeq, eventKind, statusCode, ok, error }) {
    const id = randomUUID();
    this.db.prepare(`
      INSERT INTO fleet_webhook_deliveries (id, webhook_id, event_seq, event_kind, status_code, ok, error)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(id, webhookId, eventSeq ?? null, eventKind, statusCode ?? null, ok ? 1 : 0, error ?? null);
    return { id, webhookId, eventSeq: eventSeq ?? null, eventKind, statusCode: statusCode ?? null, ok: Boolean(ok), error: error ?? null };
  }

  listWebhookDeliveries({ limit = 50 } = {}) {
    const cap = Math.max(1, Math.min(500, Number(limit) || 50));
    return this.db.prepare('SELECT * FROM fleet_webhook_deliveries ORDER BY delivered_at DESC, rowid DESC LIMIT ?').all(cap).map(r => ({
      id: r.id,
      webhookId: r.webhook_id,
      eventSeq: r.event_seq,
      eventKind: r.event_kind,
      statusCode: r.status_code,
      ok: Boolean(r.ok),
      error: r.error,
      deliveredAt: r.delivered_at,
    }));
  }

  // --- Tamper-Evident Audit Chain Verification & Export (v0.4.0) ---

  verifyAuditChain() {
    const rows = this.db.prepare('SELECT seq, installation_id, kind, detail, actor, prev_hash, event_hash FROM fleet_events WHERE event_hash IS NOT NULL ORDER BY seq ASC').all();
    let expectedPrev = 'GENESIS';
    for (const row of rows) {
      if (row.prev_hash !== expectedPrev) {
        return { valid: false, checked: rows.length, brokenAtSeq: row.seq, reason: 'prev_hash_mismatch' };
      }
      const parsedDetail = row.detail ? JSON.parse(row.detail) : {};
      const recomputed = createHash('sha256')
        .update(`${row.prev_hash}|${row.installation_id}|${row.kind}|${canonicalJson(parsedDetail)}|${row.actor ?? 'system'}`, 'utf8')
        .digest('hex');
      if (recomputed !== row.event_hash) {
        return { valid: false, checked: rows.length, brokenAtSeq: row.seq, reason: 'event_hash_tampered' };
      }
      expectedPrev = row.event_hash;
    }
    return { valid: true, checked: rows.length, headHash: expectedPrev };
  }

  exportAuditBundle({ fromSeq = 0, limit = 1000 } = {}) {
    const cap = Math.max(1, Math.min(5000, Number(limit) || 1000));
    const events = this.db.prepare(
      'SELECT seq, installation_id, kind, detail, actor, prev_hash, event_hash, at FROM fleet_events WHERE seq >= ? ORDER BY seq ASC LIMIT ?',
    ).all(Number(fromSeq) || 0, cap).map(r => ({
      seq: r.seq,
      installationId: r.installation_id,
      kind: r.kind,
      detail: r.detail ? JSON.parse(r.detail) : null,
      actor: r.actor ?? 'system',
      prevHash: r.prev_hash ?? null,
      eventHash: r.event_hash ?? null,
      at: r.at,
    }));
    return {
      format: 'mdn-apollo-audit-export-v1',
      exportedAt: new Date().toISOString(),
      chainVerification: this.verifyAuditChain(),
      events,
    };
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
    const signature = row.signature_json ? JSON.parse(row.signature_json) : null;
    return {
      archiveDigest: row.archive_digest,
      solution: row.solution,
      solutionVersion: row.solution_version,
      kind: row.kind ?? 'solution',
      channel: row.channel,
      foundryVersion: row.foundry_version,
      dependencies: row.dependencies_json ? JSON.parse(row.dependencies_json) : {},
      compatibility: row.compatibility_json ? JSON.parse(row.compatibility_json) : null,
      migration: row.migration_json ? JSON.parse(row.migration_json) : null,
      signature,
      signed: Boolean(signature?.signature?.value),
      registeredAt: row.registered_at,
      recalled: Boolean(recall),
      recallReason: recall ? recall.reason : null,
    };
  }

  registerRelease(input) {
    if (input.publisherPublicKeys !== undefined && input.publisherPublicKeys !== null) {
      throw new Error('Untrusted caller publisherPublicKeys override is not permitted; configure publisher keys on FleetRegistry');
    }
    const mustSign = Boolean(this.requireSignature || input.requireSignature);
    const signatureEnvelope = input.signatureEnvelope ?? null;
    if (mustSign && !signatureEnvelope) {
      throw new Error('Release registration requires a valid Ed25519 signature envelope');
    }

    let archiveDigest;
    let solution;
    let solutionVersion;
    let kind;
    let channel;
    let foundryVersion;
    let dependencies;
    let compatibility;
    let migration;

    if (signatureEnvelope) {
      const keyId = signatureEnvelope?.signature?.keyId;
      const revokedReason = this._isPublisherKeyRevoked(keyId);
      if (revokedReason) {
        throw new Error(`Release signature rejected: publisher key ${keyId} is revoked (${revokedReason})`);
      }
      const dbKeyring = this.getActivePublisherKeyring();
      const hasDbKeys = Object.keys(dbKeyring).length > 0;
      const verifierKey = hasDbKeys
        ? (dbKeyring[keyId] ? dbKeyring : (typeof this.publisherPublicKeys === 'string' ? this.publisherPublicKeys : dbKeyring))
        : this.publisherPublicKeys;
      if (!verifierKey) {
        throw new Error('Release signature verification failed: no trusted publisher public keys configured');
      }
      const res = verifyReleaseAttestation(signatureEnvelope, verifierKey);
      if (!res.valid) throw new Error(`Release signature verification failed: ${res.reason}`);

      const sigDigest = requireDigest(signatureEnvelope.archiveDigest);
      if (input.archiveDigest !== undefined && input.archiveDigest !== sigDigest) {
        throw new Error('Release signature envelope does not match release archiveDigest');
      }
      const sigSolution = requireId(signatureEnvelope.solution, 'solution');
      if (input.solution !== undefined && input.solution !== sigSolution) {
        throw new Error('Release signature envelope does not match release solution');
      }
      const sigVersion = String(signatureEnvelope.solutionVersion ?? '').trim();
      if (!sigVersion) throw new Error('Invalid solutionVersion');
      if (input.solutionVersion !== undefined && String(input.solutionVersion).trim() !== sigVersion) {
        throw new Error('Release signature envelope does not match release solutionVersion');
      }
      const sigKind = signatureEnvelope.kind ?? 'solution';
      if (!PRODUCT_KINDS.has(sigKind)) throw new Error(`Invalid product kind: ${sigKind}`);
      if (input.kind !== undefined && input.kind !== sigKind) {
        throw new Error(`Release kind (${input.kind}) does not match signed attestation kind (${sigKind})`);
      }
      const sigFoundry = signatureEnvelope.foundryVersion ? String(signatureEnvelope.foundryVersion).trim() : null;
      if (input.foundryVersion !== undefined) {
        const inFoundry = input.foundryVersion ? String(input.foundryVersion).trim() : null;
        if (inFoundry !== sigFoundry) {
          throw new Error(`Release foundryVersion (${inFoundry}) does not match signed attestation foundryVersion (${sigFoundry})`);
        }
      }
      const sigDepsObj = validateDependencies(signatureEnvelope.dependencies) ?? {};
      if (input.dependencies !== undefined) {
        const inDepsObj = validateDependencies(input.dependencies) ?? {};
        if (canonicalJson(inDepsObj) !== canonicalJson(sigDepsObj)) {
          throw new Error('Release dependencies do not match signed attestation dependencies');
        }
      }
      const sigCompat = validateCompatibility(signatureEnvelope.compatibility);
      if (input.compatibility !== undefined) {
        const inCompat = validateCompatibility(input.compatibility);
        if (canonicalJson(inCompat) !== canonicalJson(sigCompat)) {
          throw new Error('Release compatibility does not match signed attestation compatibility');
        }
      }
      const sigMig = validateMigration(signatureEnvelope.migration);
      if (input.migration !== undefined) {
        const inMig = validateMigration(input.migration);
        if (canonicalJson(inMig) !== canonicalJson(sigMig)) {
          throw new Error('Release migration metadata does not match signed attestation migration');
        }
      }

      archiveDigest = sigDigest;
      solution = sigSolution;
      solutionVersion = sigVersion;
      kind = sigKind;
      channel = requireChannel(input.channel ?? signatureEnvelope.channel);
      foundryVersion = sigFoundry;
      dependencies = Object.keys(sigDepsObj).length > 0 ? sigDepsObj : null;
      compatibility = sigCompat;
      migration = sigMig;
    } else {
      archiveDigest = requireDigest(input.archiveDigest);
      solution = requireId(input.solution, 'solution');
      if (typeof input.solutionVersion !== 'string' || !input.solutionVersion.trim()) {
        throw new Error('Invalid solutionVersion');
      }
      solutionVersion = input.solutionVersion.trim();
      kind = input.kind ?? 'solution';
      if (!PRODUCT_KINDS.has(kind)) throw new Error(`Invalid product kind: ${kind}`);
      channel = requireChannel(input.channel);
      foundryVersion = input.foundryVersion ? String(input.foundryVersion).trim() : null;
      const validDeps = validateDependencies(input.dependencies);
      dependencies = validDeps && Object.keys(validDeps).length > 0 ? validDeps : null;
      compatibility = validateCompatibility(input.compatibility);
      migration = validateMigration(input.migration);
    }

    return transaction(this.db, () => {
      const existing = this.db.prepare('SELECT * FROM fleet_releases WHERE archive_digest=?').get(archiveDigest);
      if (existing) {
        if (existing.solution !== solution || existing.solution_version !== solutionVersion) {
          throw new Error(`Archive digest ${archiveDigest} is already registered for ${existing.solution}@${existing.solution_version}`);
        }
        if ((existing.kind ?? 'solution') !== kind) {
          throw new Error(`Cannot mutate immutable release kind for ${archiveDigest}`);
        }
        if ((existing.foundry_version ?? null) !== (foundryVersion ?? null)) {
          throw new Error(`Cannot mutate immutable release foundryVersion for ${archiveDigest}`);
        }
        const exDeps = existing.dependencies_json ? JSON.parse(existing.dependencies_json) : {};
        if (canonicalJson(exDeps ?? {}) !== canonicalJson(dependencies ?? {})) {
          throw new Error(`Cannot mutate immutable release dependencies for ${archiveDigest}`);
        }
        const exCompat = existing.compatibility_json ? JSON.parse(existing.compatibility_json) : null;
        if (canonicalJson(exCompat) !== canonicalJson(compatibility ?? null)) {
          throw new Error(`Cannot mutate immutable release compatibility for ${archiveDigest}`);
        }
        const exMig = existing.migration_json ? JSON.parse(existing.migration_json) : null;
        if (canonicalJson(exMig) !== canonicalJson(migration ?? null)) {
          throw new Error(`Cannot mutate immutable release migration for ${archiveDigest}`);
        }
        if (existing.signature_json && !signatureEnvelope) {
          throw new Error(`Cannot downgrade signed release ${archiveDigest} to unsigned`);
        }
      }
      this.db.prepare(`
        INSERT INTO fleet_releases (
          archive_digest, solution, solution_version, kind, channel, foundry_version, dependencies_json, compatibility_json, migration_json, signature_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(archive_digest) DO UPDATE SET
          channel = excluded.channel,
          signature_json = COALESCE(excluded.signature_json, fleet_releases.signature_json)
      `).run(
        archiveDigest,
        solution,
        solutionVersion,
        kind,
        channel,
        foundryVersion,
        dependencies ? JSON.stringify(dependencies) : null,
        compatibility ? JSON.stringify(compatibility) : null,
        migration ? JSON.stringify(migration) : null,
        signatureEnvelope ? JSON.stringify(signatureEnvelope) : null,
      );
      this._emitEvent('__catalog__', 'release_registered', { archiveDigest, solution, solutionVersion, kind, channel, foundryVersion, signed: Boolean(signatureEnvelope) }, input.actor ?? 'operator');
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
    if (filter.kind) {
      clauses.push('kind = ?');
      params.push(filter.kind);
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
      this._emitEvent('__catalog__', 'release_recalled', { archiveDigest, solution, solutionVersion, reason: input.reason.trim() }, input.actor ?? 'operator');
      return this._getActiveRecall(archiveDigest);
    });
  }

  clearRecall(archiveDigest) {
    requireDigest(archiveDigest);
    return transaction(this.db, () => {
      const res = this.db.prepare('UPDATE fleet_recalls SET cleared_at=CURRENT_TIMESTAMP WHERE archive_digest=? AND cleared_at IS NULL')
        .run(archiveDigest);
      if (!res.changes) throw new Error(`No active recall for archive digest: ${archiveDigest}`);
      this._emitEvent('__catalog__', 'recall_cleared', { archiveDigest }, 'approver');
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

  // --- Governance: Maintenance Windows, Release Freezes, Change Requests ---

  setMaintenanceWindow(installationId, windowConfig) {
    requireId(installationId, 'installationId');
    const validated = windowConfig === null ? null : validateMaintenanceWindow(windowConfig);
    return transaction(this.db, () => {
      const res = this.db.prepare(`
        UPDATE fleet_installations SET maintenance_window_json=?, updated_at=CURRENT_TIMESTAMP WHERE installation_id=?
      `).run(validated ? JSON.stringify(validated) : null, installationId);
      if (!res.changes) throw new Error(`Unknown installation: ${installationId}`);
      this._emitEvent(installationId, 'window_updated', { window: validated }, 'operator');
      return this.statusOne(installationId);
    });
  }

  createFreeze(input) {
    const scope = input.scope ?? 'global';
    if (scope !== 'global' && !scope.startsWith('customer:') && !scope.startsWith('installation:')) {
      throw new Error(`Invalid freeze scope: ${scope} (expected global, customer:<id>, or installation:<id>)`);
    }
    if (typeof input.reason !== 'string' || !input.reason.trim()) {
      throw new Error('Freeze requires a non-empty reason');
    }
    const startsAt = input.startsAt ? new Date(Date.parse(input.startsAt)).toISOString() : null;
    const endsAt = input.endsAt ? new Date(Date.parse(input.endsAt)).toISOString() : null;
    const id = randomUUID();
    const createdBy = input.createdBy ?? 'operator';
    return transaction(this.db, () => {
      this.db.prepare(`
        INSERT INTO fleet_freezes (id, scope, reason, created_by, starts_at, ends_at, active)
        VALUES (?, ?, ?, ?, ?, ?, 1)
      `).run(id, scope, input.reason.trim(), createdBy, startsAt, endsAt);
      this._emitEvent('__governance__', 'freeze_created', { id, scope, reason: input.reason.trim(), createdBy, startsAt, endsAt }, createdBy);
      return this.listFreezes({ includeInactive: true }).find(f => f.id === id);
    });
  }

  liftFreeze(freezeId) {
    if (typeof freezeId !== 'string' || !freezeId.trim()) throw new Error('Invalid freezeId');
    return transaction(this.db, () => {
      const res = this.db.prepare(`
        UPDATE fleet_freezes SET active=0, lifted_at=CURRENT_TIMESTAMP WHERE id=? AND active=1
      `).run(freezeId);
      if (!res.changes) throw new Error(`No active freeze found with id: ${freezeId}`);
      this._emitEvent('__governance__', 'freeze_lifted', { id: freezeId }, 'approver');
      return { id: freezeId, active: false };
    });
  }

  listFreezes({ includeInactive = false } = {}) {
    const sql = includeInactive
      ? 'SELECT * FROM fleet_freezes ORDER BY created_at DESC'
      : 'SELECT * FROM fleet_freezes WHERE active=1 ORDER BY created_at DESC';
    return this.db.prepare(sql).all().map(row => ({
      id: row.id,
      scope: row.scope,
      reason: row.reason,
      createdBy: row.created_by,
      startsAt: row.starts_at,
      endsAt: row.ends_at,
      active: Boolean(row.active),
      createdAt: row.created_at,
      liftedAt: row.lifted_at,
    }));
  }

  _formatChangeRequest(row) {
    if (!row) return null;
    const approvals = this.db.prepare(
      'SELECT approver, comment, approved_at FROM fleet_change_approvals WHERE change_request_id=? ORDER BY approved_at',
    ).all(row.id).map(a => ({ approver: a.approver, comment: a.comment, approvedAt: a.approved_at }));
    return {
      id: row.id,
      installationId: row.installation_id,
      solution: row.solution,
      archiveDigest: row.archive_digest,
      planDigest: row.plan_digest ?? null,
      reason: row.reason,
      requestedBy: row.requested_by,
      minApprovals: row.min_approvals,
      preventSelfApproval: Boolean(row.prevent_self_approval),
      state: row.state,
      approvals,
      rejectedBy: row.rejected_by,
      rejectionReason: row.rejection_reason,
      expiresAt: row.expires_at ?? null,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  createChangeRequest(input) {
    const installationId = requireId(input.installationId, 'installationId');
    const planDigest = optionalDigest(input.planDigest, 'planDigest');
    const archiveDigest = input.archiveDigest ? requireDigest(input.archiveDigest) : (planDigest ?? requireDigest(input.archiveDigest));
    if (typeof input.reason !== 'string' || !input.reason.trim()) throw new Error('Change request requires a non-empty reason');
    const requestedBy = requireId(input.requestedBy ?? 'operator', 'requestedBy');
    return transaction(this.db, () => {
      const inst = this.db.prepare('SELECT * FROM fleet_installations WHERE installation_id=?').get(installationId);
      if (!inst) throw new Error(`Unknown installation: ${installationId}`);
      const recall = this._getActiveRecall(archiveDigest);
      if (recall) throw new Error(`Cannot request change for recalled archive ${archiveDigest} (${recall.reason})`);
      const minApprovals = Math.max(1, Number(input.minApprovals ?? inst.min_approvals ?? 1));
      const preventSelf = input.preventSelfApproval === undefined ? 1 : (input.preventSelfApproval ? 1 : 0);
      const expiresAt = input.expiresAt ? new Date(Date.parse(input.expiresAt)).toISOString() : null;
      const id = randomUUID();
      this.db.prepare(`
        INSERT INTO fleet_change_requests (
          id, installation_id, solution, archive_digest, plan_digest, reason, requested_by, min_approvals, prevent_self_approval, state, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
      `).run(id, installationId, input.solution ?? inst.desired_solution, archiveDigest, planDigest, input.reason.trim(), requestedBy, minApprovals, preventSelf, expiresAt);
      this._emitEvent(
        installationId,
        'change_request_created',
        { id, archiveDigest, ...(planDigest ? { planDigest } : {}), requestedBy, minApprovals },
        requestedBy,
      );
      return this.getChangeRequest(id);
    });
  }

  getChangeRequest(id) {
    return this._formatChangeRequest(this.db.prepare('SELECT * FROM fleet_change_requests WHERE id=?').get(id));
  }

  listChangeRequests(filter = {}) {
    let sql = 'SELECT * FROM fleet_change_requests';
    const params = [];
    const clauses = [];
    if (filter.installationId) {
      clauses.push('installation_id = ?');
      params.push(filter.installationId);
    }
    if (filter.state) {
      clauses.push('state = ?');
      params.push(filter.state);
    }
    if (filter.planDigest) {
      clauses.push('plan_digest = ?');
      params.push(filter.planDigest);
    }
    if (clauses.length) sql += ' WHERE ' + clauses.join(' AND ');
    sql += ' ORDER BY created_at DESC';
    return this.db.prepare(sql).all(...params).map(row => this._formatChangeRequest(row));
  }

  approveChangeRequest(id, { approver, comment = null }) {
    const actor = requireId(approver, 'approver');
    return transaction(this.db, () => {
      const cr = this.db.prepare('SELECT * FROM fleet_change_requests WHERE id=?').get(id);
      if (!cr) throw new Error(`Unknown change request: ${id}`);
      if (cr.state !== 'pending') throw new Error(`Change request ${id} is ${cr.state}, cannot approve`);
      if (cr.prevent_self_approval && cr.requested_by === actor) {
        throw new Error(`Self-approval prohibited: ${actor} requested change ${id}`);
      }
      const dup = this.db.prepare('SELECT 1 FROM fleet_change_approvals WHERE change_request_id=? AND approver=?').get(id, actor);
      if (dup) throw new Error(`Approver ${actor} already approved change request ${id}`);
      this.db.prepare('INSERT INTO fleet_change_approvals (change_request_id, approver, comment) VALUES (?, ?, ?)').run(id, actor, comment);
      const count = this.db.prepare('SELECT COUNT(*) AS n FROM fleet_change_approvals WHERE change_request_id=?').get(id).n;
      const nextState = count >= cr.min_approvals ? 'approved' : 'pending';
      this.db.prepare('UPDATE fleet_change_requests SET state=?, updated_at=CURRENT_TIMESTAMP WHERE id=?').run(nextState, id);
      this._emitEvent(cr.installation_id, 'change_request_approved', { id, approver: actor, approvals: count, minApprovals: cr.min_approvals, state: nextState }, actor);
      return this.getChangeRequest(id);
    });
  }

  rejectChangeRequest(id, { approver, reason }) {
    const actor = requireId(approver, 'approver');
    if (typeof reason !== 'string' || !reason.trim()) throw new Error('Rejection requires a non-empty reason');
    return transaction(this.db, () => {
      const cr = this.db.prepare('SELECT * FROM fleet_change_requests WHERE id=?').get(id);
      if (!cr) throw new Error(`Unknown change request: ${id}`);
      if (cr.state !== 'pending') throw new Error(`Change request ${id} is ${cr.state}, cannot reject`);
      this.db.prepare(`
        UPDATE fleet_change_requests SET state='rejected', rejected_by=?, rejection_reason=?, updated_at=CURRENT_TIMESTAMP WHERE id=?
      `).run(actor, reason.trim(), id);
      this._emitEvent(cr.installation_id, 'change_request_rejected', { id, approver: actor, reason: reason.trim() }, actor);
      return this.getChangeRequest(id);
    });
  }

  // --- Installations & Telemetry ---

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
    const requireApproval = input.requireApproval ? 1 : 0;
    const minApprovals = Math.max(1, Number(input.minApprovals ?? 1));
    const maintenanceWindow = input.maintenanceWindow ? validateMaintenanceWindow(input.maintenanceWindow) : null;
    const componentsJson = input.components ? JSON.stringify(input.components) : null;
    const desiredOverlayDigest = optionalDigest(input.desiredOverlayDigest);
    const desiredOverlayConfigDigest = optionalDigest(input.desiredOverlayConfigDigest);
    const heartbeatTimeoutSeconds = input.heartbeatTimeoutSeconds !== undefined && input.heartbeatTimeoutSeconds !== null
      ? Math.max(0, Number(input.heartbeatTimeoutSeconds))
      : null;

    return transaction(this.db, () => {
      const existing = this.db.prepare('SELECT customer, stage FROM fleet_installations WHERE installation_id=?').get(installationId);
      if (existing && (existing.customer !== customer || existing.stage !== stage)) {
        throw new Error(`Cannot change immutable identity (customer/stage) for existing installation ${installationId}`);
      }
      this.db.prepare(`
        INSERT INTO fleet_installations (
          installation_id, customer, stage, channel, desired_solution, desired_solution_version, desired_archive_digest,
          auto_pause_on_unhealthy, require_approval, min_approvals, maintenance_window_json, components_json,
          desired_overlay_digest, desired_overlay_config_digest, heartbeat_timeout_seconds, public_key_pem
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(installation_id) DO UPDATE SET
          channel = excluded.channel,
          desired_solution = excluded.desired_solution,
          desired_solution_version = excluded.desired_solution_version,
          desired_archive_digest = excluded.desired_archive_digest,
          auto_pause_on_unhealthy = excluded.auto_pause_on_unhealthy,
          require_approval = excluded.require_approval,
          min_approvals = excluded.min_approvals,
          maintenance_window_json = COALESCE(excluded.maintenance_window_json, fleet_installations.maintenance_window_json),
          components_json = COALESCE(excluded.components_json, fleet_installations.components_json),
          desired_overlay_digest = COALESCE(excluded.desired_overlay_digest, fleet_installations.desired_overlay_digest),
          desired_overlay_config_digest = COALESCE(excluded.desired_overlay_config_digest, fleet_installations.desired_overlay_config_digest),
          heartbeat_timeout_seconds = COALESCE(excluded.heartbeat_timeout_seconds, fleet_installations.heartbeat_timeout_seconds),
          public_key_pem = COALESCE(excluded.public_key_pem, fleet_installations.public_key_pem),
          updated_at = CURRENT_TIMESTAMP
      `).run(
        installationId,
        customer,
        stage,
        channel,
        desiredSolution,
        input.desiredSolutionVersion.trim(),
        desiredArchiveDigest,
        autoPause,
        requireApproval,
        minApprovals,
        maintenanceWindow ? JSON.stringify(maintenanceWindow) : null,
        componentsJson,
        desiredOverlayDigest,
        desiredOverlayConfigDigest,
        heartbeatTimeoutSeconds,
        publicKeyPem,
      );

      this._emitEvent(installationId, 'registered', {
        customer,
        stage,
        channel,
        desiredSolution,
        desiredSolutionVersion: input.desiredSolutionVersion.trim(),
        desiredArchiveDigest,
        autoPauseOnUnhealthy: Boolean(autoPause),
        requireApproval: Boolean(requireApproval),
        minApprovals,
      }, input.actor ?? 'operator');

      return this.statusOne(installationId);
    });
  }

  getInstallationPublicKey(installationId) {
    requireId(installationId, 'installationId');
    const row = this.db.prepare('SELECT public_key_pem FROM fleet_installations WHERE installation_id=?').get(installationId);
    return row?.public_key_pem ?? null;
  }

  getInstallationPublicKeys(installationId) {
    requireId(installationId, 'installationId');
    const row = this.db.prepare('SELECT public_key_pem, secondary_public_key_pem FROM fleet_installations WHERE installation_id=?').get(installationId);
    if (!row) return [];
    return [row.public_key_pem, row.secondary_public_key_pem].filter(Boolean);
  }

  rotateSpokeKey(installationId, { nextPublicKeyPem = null, promote = false, actor = 'admin' } = {}) {
    requireId(installationId, 'installationId');
    return transaction(this.db, () => {
      const inst = this.db.prepare('SELECT public_key_pem, secondary_public_key_pem FROM fleet_installations WHERE installation_id=?').get(installationId);
      if (!inst) throw new Error(`Unknown installation: ${installationId}`);
      if (promote) {
        if (!inst.secondary_public_key_pem) {
          throw new Error(`No staged secondary public key to promote for installation ${installationId}`);
        }
        this.db.prepare(`
          UPDATE fleet_installations SET public_key_pem = secondary_public_key_pem, secondary_public_key_pem = NULL, updated_at = CURRENT_TIMESTAMP
          WHERE installation_id = ?
        `).run(installationId);
        this._emitEvent(installationId, 'spoke_key_promoted', { installationId }, actor);
      } else {
        if (typeof nextPublicKeyPem !== 'string' || !nextPublicKeyPem.includes('BEGIN PUBLIC KEY')) {
          throw new Error('Invalid nextPublicKeyPem for spoke key rotation');
        }
        this.db.prepare(`
          UPDATE fleet_installations SET secondary_public_key_pem = ?, updated_at = CURRENT_TIMESTAMP WHERE installation_id = ?
        `).run(nextPublicKeyPem, installationId);
        this._emitEvent(installationId, 'spoke_key_staged', { installationId }, actor);
      }
      return this.statusOne(installationId);
    });
  }

  acquireReconcilerLease(hubId, leaseTtlMs, nowMs) {
    return transaction(this.db, () => {
      const existing = this.db.prepare("SELECT holder_id, expires_at_ms FROM fleet_hub_leases WHERE lease_key='reconciler'").get();
      if (existing && existing.holder_id !== hubId && existing.expires_at_ms > nowMs) {
        return false;
      }
      this.db.prepare(`
        INSERT INTO fleet_hub_leases (lease_key, holder_id, expires_at_ms, updated_at)
        VALUES ('reconciler', ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(lease_key) DO UPDATE SET
          holder_id = excluded.holder_id,
          expires_at_ms = excluded.expires_at_ms,
          updated_at = CURRENT_TIMESTAMP
      `).run(hubId, nowMs + leaseTtlMs);
      return true;
    });
  }

  releaseReconcilerLease(hubId) {
    try {
      this.db.prepare("DELETE FROM fleet_hub_leases WHERE lease_key='reconciler' AND holder_id=?").run(hubId);
    } catch {
      // Ignore if DB is already closed or unlinked during teardown.
    }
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
      this._emitEvent(installationId, 'desired_updated', { desiredSolutionVersion: input.desiredSolutionVersion.trim(), desiredArchiveDigest }, input.actor ?? 'operator');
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
      const candidateKeys = [inst.public_key_pem, inst.secondary_public_key_pem].filter(Boolean);
      if (candidateKeys.length > 0) {
        const matched = candidateKeys.some(pem => verifyFleetReportSignature(report, pem));
        if (!matched) {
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
      this._emitEvent(report.installationId, 'report_ingested', { id, digest, healthStatus: report.health.status, blockedReason: report.blockedReason ?? null }, 'spoke');

      // Merge reported component versions & clear stale marker
      const mergedComponents = {
        ...(inst.components_json ? JSON.parse(inst.components_json) : {}),
        ...(report.actual.components ?? {}),
      };
      const hasMergedComponents = Object.keys(mergedComponents).length > 0;
      this.db.prepare(`
        UPDATE fleet_installations
        SET stale_notified_at = NULL,
            components_json = COALESCE(?, components_json),
            updated_at = CURRENT_TIMESTAMP
        WHERE installation_id = ?
      `).run(hasMergedComponents ? JSON.stringify(mergedComponents) : null, report.installationId);

      let autoPaused = false;
      if (inst.auto_pause_on_unhealthy && !inst.paused && (report.health.status === 'unhealthy' || report.blockedReason)) {
        const autoReason = `auto_paused: ${report.blockedReason ?? `health=${report.health.status}`}`;
        this.db.prepare(`
          UPDATE fleet_installations SET paused=1, pause_reason=?, updated_at=CURRENT_TIMESTAMP WHERE installation_id=?
        `).run(autoReason, report.installationId);
        this._emitEvent(report.installationId, 'auto_paused', { reason: autoReason, reportId: id }, 'system');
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
      this._emitEvent(installationId, 'paused', { reason: reason.trim() }, 'operator');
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
      this._emitEvent(installationId, 'resumed', {}, 'operator');
      return this.statusOne(installationId);
    });
  }

  checkGate(installationId, options = {}) {
    const now = options.now ?? new Date();
    const entry = this.statusOne(installationId);
    if (entry.paused) {
      throw new Error(`Promotion blocked: installation ${installationId} is paused (${entry.pauseReason})`);
    }
    // Check active freezes (global / customer / installation)
    const activeFreezes = this.listFreezes();
    const hitFreeze = activeFreezes.find(f => isFreezeActiveFor(f, entry, now));
    if (hitFreeze) {
      throw new Error(`Promotion blocked: active ${hitFreeze.scope} freeze (${hitFreeze.reason})`);
    }

    const digest = options.archiveDigest ?? entry.desired.archiveDigest ?? null;
    if (digest) {
      requireDigest(digest);
      const recall = this._getActiveRecall(digest);
      if (recall) {
        throw new Error(`Promotion blocked: archive ${digest} is recalled (${recall.reason})`);
      }
      const catalogRelease = this.getRelease(digest);
      if (this.requireSignature && (!catalogRelease || !catalogRelease.signed)) {
        throw new Error(`Promotion blocked: archive ${digest} lacks required publisher signature`);
      }
      if (catalogRelease?.signature?.signature?.keyId) {
        const rev = this._isPublisherKeyRevoked(catalogRelease.signature.signature.keyId);
        if (rev) {
          throw new Error(`Promotion blocked: archive ${digest} was signed by revoked publisher key ${catalogRelease.signature.signature.keyId} (${rev})`);
        }
      }
      const releaseMeta = catalogRelease ?? (options.releaseManifest ? {
        solution: options.solution ?? options.releaseManifest.solutionId ?? options.releaseManifest.solution ?? entry.desired.solution,
        solutionVersion: options.releaseManifest.solutionVersion,
        kind: options.releaseManifest.kind ?? options.kind ?? 'solution',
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

      const effectiveKind = releaseMeta?.kind ?? options.kind ?? 'solution';
      const migrationMode = releaseMeta?.migration?.mode ?? defaultMigrationMode(effectiveKind);
      if (entry.maintenanceWindow && !options.bypassWindow) {
        const mustCheckWindow = entry.maintenanceWindow.enforceForAll || migrationMode === 'maintenance';
        if (mustCheckWindow && !isWithinMaintenanceWindow(entry.maintenanceWindow, now)) {
          throw new Error(`Promotion blocked: outside maintenance window for installation ${installationId}`);
        }
      }

      if (entry.requireApproval && !options.bypassApproval) {
        const effectivePlanDigest = options.planDigest
          ?? (releaseMeta?.solution && releaseMeta?.solutionVersion
            ? computePlanDigest([{
              order: 1,
              product: releaseMeta.solution,
              kind: effectiveKind,
              toVersion: releaseMeta.solutionVersion,
              archiveDigest: digest,
              migrationMode,
            }])
            : null);
        const approvedCr = effectivePlanDigest
          ? this.db.prepare(
            "SELECT id FROM fleet_change_requests WHERE installation_id=? AND (archive_digest=? OR plan_digest=?) AND state='approved' ORDER BY updated_at DESC LIMIT 1",
          ).get(installationId, digest, effectivePlanDigest)
          : this.db.prepare(
            "SELECT id FROM fleet_change_requests WHERE installation_id=? AND archive_digest=? AND state='approved' ORDER BY updated_at DESC LIMIT 1",
          ).get(installationId, digest);
        if (!approvedCr) {
          throw new Error(`Promotion blocked: installation ${installationId} requires an approved change request for archive ${digest}`);
        }
      }

      return {
        allowed: true,
        installationId,
        channel: entry.channel,
        drift: entry.drift,
        archiveDigest: digest,
        migrationMode,
      };
    }
    return { allowed: true, installationId, channel: entry.channel, drift: entry.drift };
  }

  checkPlanGate(installationId, solved, options = {}) {
    const now = options.now ?? new Date();
    const entry = this.statusOne(installationId);
    if (entry.paused) {
      throw new Error(`Promotion blocked: installation ${installationId} is paused (${entry.pauseReason})`);
    }
    const activeFreezes = this.listFreezes();
    const hitFreeze = activeFreezes.find(f => isFreezeActiveFor(f, entry, now));
    if (hitFreeze) {
      throw new Error(`Promotion blocked: active ${hitFreeze.scope} freeze (${hitFreeze.reason})`);
    }
    if (!solved || !Array.isArray(solved.steps) || solved.steps.length === 0) {
      return { allowed: true, installationId, channel: entry.channel, drift: entry.drift, planDigest: solved?.planDigest ?? null };
    }

    let anyStepRequiresWindow = Boolean(solved.requiresMaintenanceWindow);
    for (const step of solved.steps) {
      requireDigest(step.archiveDigest);
      const recall = this._getActiveRecall(step.archiveDigest);
      if (recall) {
        throw new Error(`Promotion blocked: plan step ${step.product}@${step.toVersion} (${step.archiveDigest}) is recalled (${recall.reason})`);
      }
      const stepRel = this.getRelease(step.archiveDigest);
      if (!stepRel) {
        throw new Error(`Promotion blocked: plan step ${step.product}@${step.toVersion} (${step.archiveDigest}) is not registered in catalog`);
      }
      if (this.requireSignature && !stepRel.signed) {
        throw new Error(`Promotion blocked: plan step ${step.product}@${step.toVersion} (${step.archiveDigest}) lacks required publisher signature`);
      }
      if (stepRel.signature?.signature?.keyId) {
        const rev = this._isPublisherKeyRevoked(stepRel.signature.signature.keyId);
        if (rev) {
          throw new Error(`Promotion blocked: plan step ${step.product}@${step.toVersion} (${step.archiveDigest}) was signed by revoked publisher key ${stepRel.signature.signature.keyId} (${rev})`);
        }
      }
      if (stepRel.channel && CHANNEL_ORDER[stepRel.channel] < CHANNEL_ORDER[entry.channel]) {
        throw new Error(`Promotion blocked: plan step ${step.product} channel ${stepRel.channel} cannot promote to ${entry.channel} channel installation`);
      }
      if (stepRel.compatibility?.foundry && stepRel.foundryVersion) {
        if (!satisfiesRange(stepRel.foundryVersion, stepRel.compatibility.foundry)) {
          throw new Error(`Promotion blocked: plan step ${step.product} foundryVersion ${stepRel.foundryVersion} does not satisfy compatibility.foundry ${stepRel.compatibility.foundry}`);
        }
      }
      const currentCompVer = step.fromVersion
        ?? entry.components?.[step.product]?.version
        ?? (step.product === entry.actual?.solution ? entry.actual?.solutionVersion : null);
      if (stepRel.migration?.minFromVersion && currentCompVer && parseSemver(currentCompVer)) {
        if (compareSemver(currentCompVer, stepRel.migration.minFromVersion) < 0) {
          throw new Error(`Promotion blocked: plan step ${step.product} current version ${currentCompVer} is below migration.minFromVersion ${stepRel.migration.minFromVersion}`);
        }
      }
      const stepKind = stepRel.kind ?? step.kind ?? 'solution';
      const stepMode = stepRel.migration?.mode ?? step.migrationMode ?? defaultMigrationMode(stepKind);
      if (stepMode === 'maintenance') anyStepRequiresWindow = true;
    }

    if (entry.maintenanceWindow && !options.bypassWindow) {
      const mustCheckWindow = Boolean(entry.maintenanceWindow.enforceForAll || anyStepRequiresWindow);
      if (mustCheckWindow && !isWithinMaintenanceWindow(entry.maintenanceWindow, now)) {
        throw new Error(`Promotion blocked: multi-step plan requires maintenance window for installation ${installationId}`);
      }
    }

    if (entry.requireApproval && !options.bypassApproval) {
      const approvedPlanCr = solved.planDigest
        ? this.db.prepare(
          "SELECT id FROM fleet_change_requests WHERE installation_id=? AND plan_digest=? AND state='approved' ORDER BY updated_at DESC LIMIT 1",
        ).get(installationId, solved.planDigest)
        : null;
      if (!approvedPlanCr) {
        for (const step of solved.steps) {
          const stepCr = this.db.prepare(
            "SELECT id FROM fleet_change_requests WHERE installation_id=? AND archive_digest=? AND state='approved' ORDER BY updated_at DESC LIMIT 1",
          ).get(installationId, step.archiveDigest);
          if (!stepCr) {
            throw new Error(
              `Promotion blocked: installation ${installationId} requires an approved change request for plan ${solved.planDigest} or step ${step.product}@${step.toVersion} (${step.archiveDigest})`,
            );
          }
        }
      }
    }

    return {
      allowed: true,
      installationId,
      channel: entry.channel,
      drift: entry.drift,
      planDigest: solved.planDigest,
      requiresMaintenanceWindow: anyStepRequiresWindow,
    };
  }

  // --- Multi-Component Dependency Constraint Solver ---

  solvePlan(installationId, { targetProduct, targetVersion = '*', targetDigest = null } = {}) {
    const entry = this.statusOne(installationId);
    const currentComponents = { ...(entry.components ?? {}) };
    if (entry.actual?.solution && entry.actual?.solutionVersion) {
      currentComponents[entry.actual.solution] = {
        version: entry.actual.solutionVersion,
        archiveDigest: entry.actual.archiveDigest ?? undefined,
      };
    }
    if (entry.actual?.foundryVersion && !currentComponents['mdn-foundry']) {
      currentComponents['mdn-foundry'] = { version: entry.actual.foundryVersion };
    }
    const catalog = this.listReleases();
    const recalls = this._activeRecallsSet();
    return solveUpgradePlan({
      currentComponents,
      targetProduct: targetProduct ?? entry.desired.solution,
      targetVersion,
      targetDigest,
      catalog,
      channel: entry.channel,
      recalls,
    });
  }

  // --- Wave Planning (Stateless) & Autonomous Waves (Persisted State Machine) ---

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
    const now = options.now ?? new Date();
    const activeFreezes = this.listFreezes();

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
      const freeze = activeFreezes.find(f => isFreezeActiveFor(f, entry, now));
      if (freeze) {
        skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: `frozen: ${freeze.scope} (${freeze.reason})` });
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

  _formatWave(row) {
    if (!row) return null;
    const targets = this.db.prepare(
      'SELECT * FROM fleet_wave_targets WHERE wave_id=? ORDER BY batch_index, installation_id',
    ).all(row.id).map(t => ({
      installationId: t.installation_id,
      batchIndex: t.batch_index,
      state: t.state,
      healthySince: t.healthy_since_ms ? new Date(t.healthy_since_ms).toISOString() : null,
      detail: t.detail,
    }));
    return {
      id: row.id,
      solution: row.solution,
      solutionVersion: row.solution_version,
      archiveDigest: row.archive_digest,
      channel: row.channel,
      stage: row.stage,
      batchSizes: JSON.parse(row.batch_sizes_json),
      soakSeconds: row.soak_seconds,
      autoRecallOnCanaryFailure: Boolean(row.auto_recall_on_canary_failure),
      currentBatch: row.current_batch,
      state: row.state,
      haltReason: row.halt_reason,
      targets,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  createWave(options) {
    const solution = requireId(options.solution, 'solution');
    const archiveDigest = requireDigest(options.archiveDigest);
    const rel = this.getRelease(archiveDigest);
    const solutionVersion = options.solutionVersion ?? rel?.solutionVersion;
    if (!solutionVersion) throw new Error('createWave requires a registered release or explicit solutionVersion');
    const batchSizes = Array.isArray(options.batchSizes) && options.batchSizes.length
      ? options.batchSizes.map(n => Math.max(1, Number(n)))
      : [1, 100];
    const soakSeconds = Math.max(0, Number(options.soakSeconds ?? 300));
    const autoRecall = options.autoRecallOnCanaryFailure === undefined ? 1 : (options.autoRecallOnCanaryFailure ? 1 : 0);

    const plan = this.planWave({
      solution,
      archiveDigest,
      channel: options.channel,
      stage: options.stage,
      canaryLimit: batchSizes[0],
      now: options.now,
    });
    const ordered = [...plan.canary, ...plan.remaining];
    if (ordered.length === 0) {
      throw new Error(`No eligible installations to roll out ${solution}@${solutionVersion}`);
    }

    return transaction(this.db, () => {
      const id = randomUUID();
      this.db.prepare(`
        INSERT INTO fleet_waves (
          id, solution, solution_version, archive_digest, channel, stage, batch_sizes_json, soak_seconds, auto_recall_on_canary_failure, current_batch, state
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'pending')
      `).run(id, solution, solutionVersion, archiveDigest, options.channel ?? null, options.stage ?? null, JSON.stringify(batchSizes), soakSeconds, autoRecall);

      let cursor = 0;
      let batchIndex = 0;
      while (cursor < ordered.length) {
        const size = batchSizes[Math.min(batchIndex, batchSizes.length - 1)];
        const slice = ordered.slice(cursor, cursor + size);
        for (const item of slice) {
          this.db.prepare(`
            INSERT INTO fleet_wave_targets (wave_id, installation_id, batch_index, state)
            VALUES (?, ?, ?, 'pending')
          `).run(id, item.installationId, batchIndex);
        }
        cursor += slice.length;
        batchIndex += 1;
      }

      this._emitEvent('__wave__', 'wave_created', { id, solution, solutionVersion, archiveDigest, targetCount: ordered.length, batches: batchIndex }, 'operator');
      return this.getWave(id);
    });
  }

  getWave(waveId) {
    return this._formatWave(this.db.prepare('SELECT * FROM fleet_waves WHERE id=?').get(waveId));
  }

  listWaves(filter = {}) {
    let sql = 'SELECT * FROM fleet_waves';
    const params = [];
    if (filter.state) {
      sql += ' WHERE state = ?';
      params.push(filter.state);
    }
    sql += ' ORDER BY created_at DESC';
    return this.db.prepare(sql).all(...params).map(row => this._formatWave(row));
  }

  haltWave(waveId, reason) {
    if (typeof reason !== 'string' || !reason.trim()) throw new Error('haltWave requires a non-empty reason');
    return transaction(this.db, () => {
      const res = this.db.prepare(`
        UPDATE fleet_waves SET state='halted', halt_reason=?, updated_at=CURRENT_TIMESTAMP WHERE id=? AND state IN ('pending','rolling','soaking')
      `).run(reason.trim(), waveId);
      if (!res.changes) throw new Error(`Wave ${waveId} cannot be halted (not active)`);
      this._emitEvent('__wave__', 'wave_halted', { id: waveId, reason: reason.trim() }, 'operator');
      return this.getWave(waveId);
    });
  }

  /**
   * Advances an autonomous wave by one reconciliation tick:
   * - Halts immediately if the target archive was recalled or if any active target is unhealthy/blocked/paused.
   * - Optionally auto-recalls the archive if the canary batch (batch 0) fails health observation.
   * - Promotes the next batch once every target in the active batch has reached desired digest & soaked healthy for soakSeconds.
   */
  tickWave(waveId, { now = new Date() } = {}) {
    const nowMs = now instanceof Date ? now.getTime() : Date.parse(now);
    const wave = this.db.prepare('SELECT * FROM fleet_waves WHERE id=?').get(waveId);
    if (!wave) throw new Error(`Unknown wave: ${waveId}`);
    if (wave.state === 'completed' || wave.state === 'halted') {
      return this.getWave(waveId);
    }

    const recall = this._getActiveRecall(wave.archive_digest);
    if (recall) {
      return this.haltWave(waveId, `archive_recalled: ${recall.reason}`);
    }

    return transaction(this.db, () => {
      const targets = this.db.prepare('SELECT * FROM fleet_wave_targets WHERE wave_id=? ORDER BY batch_index, installation_id').all(waveId);
      const maxBatch = Math.max(...targets.map(t => t.batch_index));
      const activeBatch = wave.current_batch;
      const batchTargets = targets.filter(t => t.batch_index === activeBatch);

      // Activate pending targets in the current batch by assigning desired version/digest
      if (wave.state === 'pending' || batchTargets.some(t => t.state === 'pending')) {
        for (const t of batchTargets) {
          if (t.state === 'pending') {
            this.db.prepare(`
              UPDATE fleet_installations SET desired_solution_version=?, desired_archive_digest=?, updated_at=CURRENT_TIMESTAMP WHERE installation_id=?
            `).run(wave.solution_version, wave.archive_digest, t.installation_id);
            this.db.prepare(`
              UPDATE fleet_wave_targets SET state='rolling', updated_at=CURRENT_TIMESTAMP WHERE wave_id=? AND installation_id=?
            `).run(waveId, t.installation_id);
          }
        }
        this.db.prepare(`UPDATE fleet_waves SET state='rolling', updated_at=CURRENT_TIMESTAMP WHERE id=?`).run(waveId);
      }

      // Re-read statuses for active batch targets
      let allSoaked = true;
      let anySoaking = false;
      for (const t of batchTargets) {
        const status = this.statusOne(t.installation_id);
        const failed = status.healthStatus === 'unhealthy' || Boolean(status.blockedReason) || status.drift === 'recalled';
        if (failed) {
          const reason = `batch_${activeBatch}_failure:${t.installation_id}:${status.blockedReason ?? status.healthStatus}`;
          this.db.prepare(`
            UPDATE fleet_wave_targets SET state='failed', detail=?, updated_at=CURRENT_TIMESTAMP WHERE wave_id=? AND installation_id=?
          `).run(reason, waveId, t.installation_id);
          this.db.prepare(`
            UPDATE fleet_waves SET state='halted', halt_reason=?, updated_at=CURRENT_TIMESTAMP WHERE id=?
          `).run(reason, waveId);
          if (!status.paused) {
            this.db.prepare(`
              UPDATE fleet_installations SET paused=1, pause_reason=?, updated_at=CURRENT_TIMESTAMP WHERE installation_id=?
            `).run(`wave_halted: ${reason}`, t.installation_id);
          }
          this._emitEvent('__wave__', 'wave_auto_halted', { id: waveId, batch: activeBatch, installationId: t.installation_id, reason }, 'reconciler');
          if (activeBatch === 0 && wave.auto_recall_on_canary_failure) {
            this.db.prepare(`
              INSERT INTO fleet_recalls (archive_digest, solution, solution_version, reason, recalled_at, cleared_at)
              VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, NULL)
              ON CONFLICT(archive_digest) DO UPDATE SET reason=excluded.reason, recalled_at=CURRENT_TIMESTAMP, cleared_at=NULL
            `).run(wave.archive_digest, wave.solution, wave.solution_version, `canary_auto_recall: ${reason}`);
            this._emitEvent('__catalog__', 'canary_auto_recalled', { waveId, archiveDigest: wave.archive_digest, reason }, 'reconciler');
          }
          return this.getWave(waveId);
        }

        const reachedTarget =
          status.actual?.archiveDigest === wave.archive_digest &&
          status.healthStatus === 'healthy' &&
          Boolean(status.lastVerifiedAt);
        if (!reachedTarget) {
          if (t.healthy_since_ms) {
            this.db.prepare(`
              UPDATE fleet_wave_targets SET state='rolling', healthy_since_ms=NULL, updated_at=CURRENT_TIMESTAMP WHERE wave_id=? AND installation_id=?
            `).run(waveId, t.installation_id);
          }
          allSoaked = false;
          continue;
        }

        const verifiedAtMs = Date.parse(status.lastVerifiedAt);
        const healthySinceMs = t.healthy_since_ms ?? (!Number.isNaN(verifiedAtMs) ? verifiedAtMs : nowMs);
        if (!t.healthy_since_ms) {
          this.db.prepare(`
            UPDATE fleet_wave_targets SET state='soaking', healthy_since_ms=?, updated_at=CURRENT_TIMESTAMP WHERE wave_id=? AND installation_id=?
          `).run(healthySinceMs, waveId, t.installation_id);
        }
        anySoaking = true;
        const elapsedSeconds = (nowMs - healthySinceMs) / 1000;
        if (elapsedSeconds >= wave.soak_seconds) {
          this.db.prepare(`
            UPDATE fleet_wave_targets SET state='completed', updated_at=CURRENT_TIMESTAMP WHERE wave_id=? AND installation_id=?
          `).run(waveId, t.installation_id);
        } else {
          allSoaked = false;
        }
      }

      if (allSoaked) {
        if (activeBatch >= maxBatch) {
          this.db.prepare(`UPDATE fleet_waves SET state='completed', updated_at=CURRENT_TIMESTAMP WHERE id=?`).run(waveId);
          this._emitEvent('__wave__', 'wave_completed', { id: waveId, archiveDigest: wave.archive_digest }, 'reconciler');
        } else {
          const nextBatch = activeBatch + 1;
          const nextTargets = targets.filter(t => t.batch_index === nextBatch);
          for (const nt of nextTargets) {
            this.db.prepare(`
              UPDATE fleet_installations SET desired_solution_version=?, desired_archive_digest=?, updated_at=CURRENT_TIMESTAMP WHERE installation_id=?
            `).run(wave.solution_version, wave.archive_digest, nt.installation_id);
            this.db.prepare(`
              UPDATE fleet_wave_targets SET state='rolling', updated_at=CURRENT_TIMESTAMP WHERE wave_id=? AND installation_id=?
            `).run(waveId, nt.installation_id);
          }
          this.db.prepare(`
            UPDATE fleet_waves SET current_batch=?, state='rolling', updated_at=CURRENT_TIMESTAMP WHERE id=?
          `).run(nextBatch, waveId);
          this._emitEvent('__wave__', 'wave_batch_promoted', { id: waveId, nextBatch, targets: nextTargets.map(n => n.installation_id) }, 'reconciler');
        }
      } else if (anySoaking) {
        this.db.prepare(`UPDATE fleet_waves SET state='soaking', updated_at=CURRENT_TIMESTAMP WHERE id=?`).run(waveId);
      }

      return this.getWave(waveId);
    });
  }

  // --- Channel Auto-Promotion, Overlay Desired State, Stale & CR Expiry ---

  setDesiredOverlay({ installationId, overlayDigest = null, overlayConfigDigest = null }) {
    requireId(installationId, 'installationId');
    const od = optionalDigest(overlayDigest);
    const ocd = optionalDigest(overlayConfigDigest);
    return transaction(this.db, () => {
      const res = this.db.prepare(`
        UPDATE fleet_installations
        SET desired_overlay_digest = ?, desired_overlay_config_digest = ?, updated_at = CURRENT_TIMESTAMP
        WHERE installation_id = ?
      `).run(od, ocd, installationId);
      if (!res.changes) throw new Error(`Unknown installation: ${installationId}`);
      this._emitEvent(installationId, 'desired_overlay_updated', { overlayDigest: od, overlayConfigDigest: ocd }, 'operator');
      return this.statusOne(installationId);
    });
  }

  setChannelRule({ solution, fromChannel, toChannel, minHealthyInstallations = 1, soakSeconds = 300, enabled = true }) {
    requireId(solution, 'solution');
    const from = requireChannel(fromChannel);
    const to = requireChannel(toChannel);
    if (CHANNEL_ORDER[to] <= CHANNEL_ORDER[from]) {
      throw new Error(`toChannel (${to}) must be higher than fromChannel (${from})`);
    }
    const minHealthy = Math.max(1, Number(minHealthyInstallations));
    const soak = Math.max(0, Number(soakSeconds));
    const id = randomUUID();
    return transaction(this.db, () => {
      this.db.prepare(`
        INSERT INTO fleet_channel_rules (id, solution, from_channel, to_channel, min_healthy_installations, soak_seconds, enabled)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(solution, from_channel, to_channel) DO UPDATE SET
          min_healthy_installations = excluded.min_healthy_installations,
          soak_seconds = excluded.soak_seconds,
          enabled = excluded.enabled
      `).run(id, solution, from, to, minHealthy, soak, enabled ? 1 : 0);
      const row = this.db.prepare(
        'SELECT * FROM fleet_channel_rules WHERE solution=? AND from_channel=? AND to_channel=?',
      ).get(solution, from, to);
      this._emitEvent('__catalog__', 'channel_rule_saved', { id: row.id, solution, fromChannel: from, toChannel: to, minHealthyInstallations: minHealthy, soakSeconds: soak, enabled: Boolean(enabled) }, 'operator');
      return {
        id: row.id,
        solution: row.solution,
        fromChannel: row.from_channel,
        toChannel: row.to_channel,
        minHealthyInstallations: row.min_healthy_installations,
        soakSeconds: row.soak_seconds,
        enabled: Boolean(row.enabled),
        createdAt: row.created_at,
      };
    });
  }

  listChannelRules({ enabledOnly = false } = {}) {
    const sql = enabledOnly
      ? 'SELECT * FROM fleet_channel_rules WHERE enabled=1 ORDER BY solution, from_channel'
      : 'SELECT * FROM fleet_channel_rules ORDER BY solution, from_channel';
    return this.db.prepare(sql).all().map(row => ({
      id: row.id,
      solution: row.solution,
      fromChannel: row.from_channel,
      toChannel: row.to_channel,
      minHealthyInstallations: row.min_healthy_installations,
      soakSeconds: row.soak_seconds,
      enabled: Boolean(row.enabled),
      createdAt: row.created_at,
    }));
  }

  deleteChannelRule(id) {
    return transaction(this.db, () => {
      const res = this.db.prepare('DELETE FROM fleet_channel_rules WHERE id=?').run(id);
      if (!res.changes) throw new Error(`Unknown channel rule: ${id}`);
      return { id, deleted: true };
    });
  }

  promoteReleaseChannel(archiveDigest, toChannel, { reason = 'operator_promotion' } = {}) {
    requireDigest(archiveDigest);
    const target = requireChannel(toChannel);
    return transaction(this.db, () => {
      const existing = this.db.prepare('SELECT * FROM fleet_releases WHERE archive_digest=?').get(archiveDigest);
      if (!existing) throw new Error(`Unknown release: ${archiveDigest}`);
      const recall = this._getActiveRecall(archiveDigest);
      if (recall) throw new Error(`Cannot promote recalled release ${archiveDigest} (${recall.reason})`);
      if (CHANNEL_ORDER[target] <= CHANNEL_ORDER[existing.channel]) {
        throw new Error(`Target channel ${target} is not higher than current channel ${existing.channel}`);
      }
      this.db.prepare('UPDATE fleet_releases SET channel=? WHERE archive_digest=?').run(target, archiveDigest);
      this._emitEvent('__catalog__', 'channel_auto_promoted', { archiveDigest, solution: existing.solution, solutionVersion: existing.solution_version, fromChannel: existing.channel, toChannel: target, reason }, 'reconciler');
      return this.getRelease(archiveDigest);
    });
  }

  getContinuousHealthySinceMs(installationId, archiveDigest) {
    const rows = this.db.prepare(
      'SELECT reported_at_ms, actual_json, health_status, last_verified_at, blocked_reason FROM fleet_reports WHERE installation_id=? ORDER BY reported_at_ms DESC, rowid DESC LIMIT 50',
    ).all(installationId);
    let earliest = null;
    for (const r of rows) {
      const actual = JSON.parse(r.actual_json);
      if (actual.archiveDigest === archiveDigest && r.health_status === 'healthy' && Boolean(r.last_verified_at) && !r.blocked_reason) {
        earliest = r.reported_at_ms;
      } else {
        break;
      }
    }
    return earliest;
  }

  recordStaleObservation(installationId, ageSeconds, timeoutSeconds) {
    return transaction(this.db, () => {
      const inst = this.db.prepare('SELECT stale_notified_at FROM fleet_installations WHERE installation_id=?').get(installationId);
      if (!inst || inst.stale_notified_at) return false;
      this.db.prepare('UPDATE fleet_installations SET stale_notified_at=CURRENT_TIMESTAMP WHERE installation_id=?').run(installationId);
      this._emitEvent(installationId, 'spoke_stale', { ageSeconds, timeoutSeconds }, 'reconciler');
      return true;
    });
  }

  expirePendingChangeRequests(nowDate = new Date()) {
    const nowMs = nowDate instanceof Date ? nowDate.getTime() : Date.parse(nowDate);
    return transaction(this.db, () => {
      const pending = this.db.prepare("SELECT id, installation_id, expires_at FROM fleet_change_requests WHERE state='pending' AND expires_at IS NOT NULL").all();
      const expired = [];
      for (const cr of pending) {
        if (Date.parse(cr.expires_at) <= nowMs) {
          this.db.prepare("UPDATE fleet_change_requests SET state='expired', updated_at=CURRENT_TIMESTAMP WHERE id=?").run(cr.id);
          this._emitEvent(cr.installation_id, 'change_request_expired', { id: cr.id, expiresAt: cr.expires_at }, 'reconciler');
          expired.push(cr.id);
        }
      }
      return expired;
    });
  }

  // --- Status & Audit Views ---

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
        overlayDigest: inst.desired_overlay_digest ?? null,
        overlayConfigDigest: inst.desired_overlay_config_digest ?? null,
        recalled: Boolean(desiredRecall),
      },
      actual: latest ? JSON.parse(latest.actual_json) : null,
      healthStatus: latest ? latest.health_status : 'unknown',
      lastReportedAt: latest ? latest.reported_at : null,
      lastHeartbeatAt: latest ? latest.reported_at : null,
      lastVerifiedAt: latest ? latest.last_verified_at : null,
      lastSuccessfulProbeAt: latest ? latest.last_verified_at : null,
      blockedReason: latest ? latest.blocked_reason : null,
      signatureVerified: latest ? Boolean(latest.signature_valid) : false,
      paused: Boolean(inst.paused),
      pauseReason: inst.pause_reason,
      autoPauseOnUnhealthy: Boolean(inst.auto_pause_on_unhealthy),
      requireApproval: Boolean(inst.require_approval),
      minApprovals: inst.min_approvals ?? 1,
      maintenanceWindow: inst.maintenance_window_json ? JSON.parse(inst.maintenance_window_json) : null,
      components: inst.components_json ? JSON.parse(inst.components_json) : null,
      heartbeatTimeoutSeconds: inst.heartbeat_timeout_seconds ?? null,
      staleNotifiedAt: inst.stale_notified_at ?? null,
      spokeKeyRotationInProgress: Boolean(inst.secondary_public_key_pem),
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

  listEvents({ installationId = null, limit = 100 } = {}) {
    const cap = Math.max(1, Math.min(500, Number(limit) || 100));
    const rows = installationId
      ? this.db.prepare('SELECT seq, installation_id, kind, detail, actor, event_hash, at FROM fleet_events WHERE installation_id=? ORDER BY seq DESC LIMIT ?').all(installationId, cap)
      : this.db.prepare('SELECT seq, installation_id, kind, detail, actor, event_hash, at FROM fleet_events ORDER BY seq DESC LIMIT ?').all(cap);
    return rows.map(row => ({
      seq: row.seq,
      installationId: row.installation_id,
      kind: row.kind,
      detail: row.detail ? JSON.parse(row.detail) : null,
      actor: row.actor ?? 'system',
      eventHash: row.event_hash ?? null,
      at: row.at,
    }));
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
      'Usage: fleet.mjs register-installation|set-desired|ingest-report|status|pause|resume|check-gate|history|register-release|list-releases|recall-release|clear-recall|list-recalls|plan-wave|create-wave|tick-wave|halt-wave|list-waves|set-window|create-freeze|lift-freeze|list-freezes|create-cr|approve-cr|reject-cr|list-crs|solve-plan DB_PATH [flags]',
    );
  }
  const flags = parseFlags(rest);
  const registry = new FleetRegistry(dbPath, {
    publisherPublicKeys: flags['publisher-public-key'] ? readFileSync(flags['publisher-public-key'], 'utf8') : null,
    requireSignature: Boolean(flags['require-signature']),
  });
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
          requireApproval: Boolean(flags['require-approval']),
          minApprovals: flags['min-approvals'] ? Number(flags['min-approvals']) : undefined,
          maintenanceWindow: flags.window ? JSON.parse(flags.window) : undefined,
          components: flags.components ? JSON.parse(flags.components) : undefined,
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
          now: flags.now,
          bypassWindow: Boolean(flags['bypass-window']),
        }), null, 2));
        break;
      }
      case 'register-release': {
        const manifest = flags['release-manifest'] ? JSON.parse(readFileSync(flags['release-manifest'], 'utf8')) : null;
        const signatureEnvelope = flags['signature-file'] ? JSON.parse(readFileSync(flags['signature-file'], 'utf8')) : null;
        console.log(JSON.stringify(registry.registerRelease({
          archiveDigest: flags.digest ?? signatureEnvelope?.archiveDigest,
          solution: flags.solution ?? manifest?.solutionId ?? manifest?.solution ?? signatureEnvelope?.solution,
          solutionVersion: flags.version ?? manifest?.solutionVersion ?? signatureEnvelope?.solutionVersion,
          kind: flags.kind ?? manifest?.kind,
          channel: flags.channel ?? manifest?.channel ?? signatureEnvelope?.channel ?? 'dev',
          foundryVersion: flags['foundry-version'] ?? manifest?.foundry?.version,
          dependencies: flags.dependencies ? JSON.parse(flags.dependencies) : manifest?.dependencies,
          compatibility: flags.compatibility ? JSON.parse(flags.compatibility) : manifest?.compatibility,
          migration: flags.migration ? JSON.parse(flags.migration) : manifest?.migration,
          signatureEnvelope,
        }), null, 2));
        break;
      }
      case 'list-releases':
        console.log(JSON.stringify(registry.listReleases({ solution: flags.solution, kind: flags.kind, channel: flags.channel }), null, 2));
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
      case 'set-window':
        console.log(JSON.stringify(registry.setMaintenanceWindow(
          flags['installation-id'],
          flags.clear ? null : JSON.parse(flags.window),
        ), null, 2));
        break;
      case 'create-freeze':
        console.log(JSON.stringify(registry.createFreeze({
          scope: flags.scope ?? 'global',
          reason: flags.reason,
          createdBy: flags.by ?? 'operator',
          startsAt: flags['starts-at'],
          endsAt: flags['ends-at'],
        }), null, 2));
        break;
      case 'lift-freeze':
        console.log(JSON.stringify(registry.liftFreeze(flags.id), null, 2));
        break;
      case 'list-freezes':
        console.log(JSON.stringify(registry.listFreezes({ includeInactive: Boolean(flags.all) }), null, 2));
        break;
      case 'create-cr':
        console.log(JSON.stringify(registry.createChangeRequest({
          installationId: flags['installation-id'],
          solution: flags.solution,
          archiveDigest: flags.digest,
          planDigest: flags['plan-digest'],
          reason: flags.reason,
          requestedBy: flags.by ?? 'operator',
          minApprovals: flags['min-approvals'] ? Number(flags['min-approvals']) : undefined,
        }), null, 2));
        break;
      case 'approve-cr':
        console.log(JSON.stringify(registry.approveChangeRequest(flags.id, {
          approver: flags.approver,
          comment: flags.comment ?? null,
        }), null, 2));
        break;
      case 'reject-cr':
        console.log(JSON.stringify(registry.rejectChangeRequest(flags.id, {
          approver: flags.approver,
          reason: flags.reason,
        }), null, 2));
        break;
      case 'list-crs':
        console.log(JSON.stringify(registry.listChangeRequests({
          installationId: flags['installation-id'],
          state: flags.state,
        }), null, 2));
        break;
      case 'solve-plan':
        console.log(JSON.stringify(registry.solvePlan(flags['installation-id'], {
          targetProduct: flags.product,
          targetVersion: flags.version ?? '*',
          targetDigest: flags.digest ?? null,
        }), null, 2));
        break;
      case 'plan-wave':
        console.log(JSON.stringify(registry.planWave({
          solution: flags.solution,
          archiveDigest: flags.digest,
          channel: flags.channel,
          stage: flags.stage,
          canaryLimit: flags['canary-limit'] !== undefined ? Number(flags['canary-limit']) : 1,
          now: flags.now,
        }), null, 2));
        break;
      case 'create-wave':
        console.log(JSON.stringify(registry.createWave({
          solution: flags.solution,
          solutionVersion: flags.version,
          archiveDigest: flags.digest,
          channel: flags.channel,
          stage: flags.stage,
          batchSizes: flags['batch-sizes'] ? flags['batch-sizes'].split(',').map(Number) : undefined,
          soakSeconds: flags['soak-seconds'] !== undefined ? Number(flags['soak-seconds']) : 300,
          autoRecallOnCanaryFailure: flags['no-auto-recall'] ? false : true,
        }), null, 2));
        break;
      case 'tick-wave':
        console.log(JSON.stringify(registry.tickWave(flags.id, { now: flags.now }), null, 2));
        break;
      case 'halt-wave':
        console.log(JSON.stringify(registry.haltWave(flags.id, flags.reason), null, 2));
        break;
      case 'list-waves':
        console.log(JSON.stringify(registry.listWaves({ state: flags.state }), null, 2));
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
