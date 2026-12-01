// PostgreSQL 17 High-Availability Storage Backend for MDN Apollo Hub (v0.5.0).
// Implements the full FleetRegistry contract asynchronously over `pg.Pool`, enabling
// multi-Hub active-standby deployments with atomic leader leases and advisory-locked
// linearizable SHA-256 audit hash chains.
import { createHash, randomUUID } from 'node:crypto';
import { canonicalJson, reportDigest, validateFleetReport, verifyFleetReportSignature } from './fleet-report.mjs';
import { CHANNEL_ORDER } from './fleet.mjs';
import { isFreezeActiveFor, isWithinMaintenanceWindow, validateMaintenanceWindow } from './governance.mjs';
import { compareSemver, parseSemver, satisfiesRange } from './semver.mjs';
import { verifyReleaseAttestation } from './signing.mjs';
import { computePlanDigest, defaultMigrationMode, PRODUCT_KINDS, solveUpgradePlan } from './solver.mjs';

const channels = new Set(Object.keys(CHANNEL_ORDER));
const idRegex = /^[a-z0-9][a-z0-9_.:-]{0,127}$/i;
const sha256Regex = /^[a-f0-9]{64}$/;
const schemaRegex = /^[a-z_][a-z0-9_]{0,62}$/;
const migrationModes = new Set(['online', 'maintenance']);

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

function optionalDigest(value, label = 'archive') {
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
    if (typeof v !== 'string' || !v.trim()) throw new Error(`Invalid dependency range for ${k}`);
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
  const actual = typeof latestReport.actual_json === 'string' ? JSON.parse(latestReport.actual_json) : latestReport.actual_json;
  if (actual.archiveDigest && activeRecalls.has(actual.archiveDigest)) return 'recalled';
  if (actual.solution !== installation.desired_solution) return 'solution_mismatch';
  if (installation.desired_archive_digest && actual.archiveDigest !== installation.desired_archive_digest) return 'outdated';
  if (actual.solutionVersion !== installation.desired_solution_version) return 'outdated';
  if (installation.desired_overlay_digest && actual.overlayDigest !== installation.desired_overlay_digest) return 'overlay_outdated';
  if (installation.desired_overlay_config_digest && actual.overlayConfigDigest !== installation.desired_overlay_config_digest) return 'overlay_outdated';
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

function parseMaybeJson(val, fallback = null) {
  if (val === null || val === undefined) return fallback;
  return typeof val === 'string' ? JSON.parse(val) : val;
}

export class PgFleetRegistry {
  constructor(databaseUrl, options = {}) {
    if (typeof databaseUrl !== 'string' || !/^postgres(?:ql)?:\/\//i.test(databaseUrl)) {
      throw new Error('PgFleetRegistry requires a valid postgres:// or postgresql:// connection URL');
    }
    const schema = options.schema ?? 'apollo';
    if (!schemaRegex.test(schema)) throw new Error(`Invalid PostgreSQL schema name: ${schema}`);
    this.databaseUrl = databaseUrl;
    this.schema = schema;
    this.poolMax = Math.max(2, Number(options.poolMax ?? 10));
    this.publisherPublicKeys = options.publisherPublicKeys ?? null;
    this.requireSignature = Boolean(options.requireSignature);
    this.onEvent = typeof options.onEvent === 'function' ? options.onEvent : null;
    this.pool = null;
    this._initialized = false;
  }

  _t(table) {
    return `"${this.schema}"."${table}"`;
  }

  async initialize() {
    if (this._initialized) return;
    let pg;
    try {
      pg = await import('pg');
    } catch (err) {
      throw new Error(`PostgreSQL backend requires the "pg" package installed: ${err.message}`);
    }
    const Pool = pg.Pool ?? pg.default?.Pool;
    this.pool = new Pool({ connectionString: this.databaseUrl, max: this.poolMax });
    const s = this.schema;
    await this.pool.query(`
      CREATE SCHEMA IF NOT EXISTS "${s}";
      CREATE TABLE IF NOT EXISTS "${s}".fleet_installations (
        installation_id TEXT PRIMARY KEY,
        customer TEXT NOT NULL,
        stage TEXT NOT NULL,
        channel TEXT NOT NULL,
        desired_solution TEXT NOT NULL,
        desired_solution_version TEXT NOT NULL,
        desired_archive_digest TEXT,
        paused BOOLEAN NOT NULL DEFAULT FALSE,
        pause_reason TEXT,
        auto_pause_on_unhealthy BOOLEAN NOT NULL DEFAULT FALSE,
        require_approval BOOLEAN NOT NULL DEFAULT FALSE,
        min_approvals INTEGER NOT NULL DEFAULT 1,
        maintenance_window_json JSONB,
        components_json JSONB,
        desired_overlay_digest TEXT,
        desired_overlay_config_digest TEXT,
        heartbeat_timeout_seconds INTEGER,
        stale_notified_at TIMESTAMPTZ,
        public_key_pem TEXT,
        secondary_public_key_pem TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS "${s}".fleet_reports (
        id TEXT PRIMARY KEY,
        installation_id TEXT NOT NULL REFERENCES "${s}".fleet_installations(installation_id) ON DELETE CASCADE,
        reported_at TIMESTAMPTZ NOT NULL,
        reported_at_ms BIGINT NOT NULL,
        actual_json JSONB NOT NULL,
        health_status TEXT NOT NULL,
        last_verified_at TIMESTAMPTZ,
        blocked_reason TEXT,
        report_digest TEXT NOT NULL,
        signature_valid BOOLEAN NOT NULL,
        received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS fleet_reports_latest_idx ON "${s}".fleet_reports(installation_id, reported_at_ms DESC, received_at DESC);
      CREATE TABLE IF NOT EXISTS "${s}".fleet_releases (
        archive_digest TEXT PRIMARY KEY,
        solution TEXT NOT NULL,
        solution_version TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT 'solution',
        channel TEXT NOT NULL,
        foundry_version TEXT,
        dependencies_json JSONB,
        compatibility_json JSONB,
        migration_json JSONB,
        signature_json JSONB,
        registered_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS fleet_releases_solution_idx ON "${s}".fleet_releases(solution, channel, registered_at DESC);
      CREATE TABLE IF NOT EXISTS "${s}".fleet_recalls (
        archive_digest TEXT PRIMARY KEY,
        solution TEXT,
        solution_version TEXT,
        reason TEXT NOT NULL,
        recalled_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        cleared_at TIMESTAMPTZ
      );
      CREATE TABLE IF NOT EXISTS "${s}".fleet_freezes (
        id TEXT PRIMARY KEY,
        scope TEXT NOT NULL,
        reason TEXT NOT NULL,
        created_by TEXT NOT NULL DEFAULT 'operator',
        starts_at TIMESTAMPTZ,
        ends_at TIMESTAMPTZ,
        active BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        lifted_at TIMESTAMPTZ
      );
      CREATE TABLE IF NOT EXISTS "${s}".fleet_change_requests (
        id TEXT PRIMARY KEY,
        installation_id TEXT NOT NULL REFERENCES "${s}".fleet_installations(installation_id) ON DELETE CASCADE,
        solution TEXT NOT NULL,
        archive_digest TEXT NOT NULL,
        plan_digest TEXT,
        reason TEXT NOT NULL,
        requested_by TEXT NOT NULL,
        min_approvals INTEGER NOT NULL DEFAULT 1,
        prevent_self_approval BOOLEAN NOT NULL DEFAULT TRUE,
        state TEXT NOT NULL DEFAULT 'pending',
        rejected_by TEXT,
        rejection_reason TEXT,
        expires_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS "${s}".fleet_change_approvals (
        change_request_id TEXT NOT NULL REFERENCES "${s}".fleet_change_requests(id) ON DELETE CASCADE,
        approver TEXT NOT NULL,
        comment TEXT,
        approved_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (change_request_id, approver)
      );
      CREATE TABLE IF NOT EXISTS "${s}".fleet_waves (
        id TEXT PRIMARY KEY,
        solution TEXT NOT NULL,
        solution_version TEXT NOT NULL,
        archive_digest TEXT NOT NULL,
        channel TEXT,
        stage TEXT,
        batch_sizes_json JSONB NOT NULL,
        soak_seconds INTEGER NOT NULL DEFAULT 300,
        auto_recall_on_canary_failure BOOLEAN NOT NULL DEFAULT TRUE,
        current_batch INTEGER NOT NULL DEFAULT 0,
        state TEXT NOT NULL DEFAULT 'pending',
        halt_reason TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS "${s}".fleet_wave_targets (
        wave_id TEXT NOT NULL REFERENCES "${s}".fleet_waves(id) ON DELETE CASCADE,
        installation_id TEXT NOT NULL REFERENCES "${s}".fleet_installations(installation_id) ON DELETE CASCADE,
        batch_index INTEGER NOT NULL,
        state TEXT NOT NULL DEFAULT 'pending',
        healthy_since_ms BIGINT,
        detail TEXT,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (wave_id, installation_id)
      );
      CREATE TABLE IF NOT EXISTS "${s}".fleet_hub_leases (
        lease_key TEXT PRIMARY KEY,
        holder_id TEXT NOT NULL,
        expires_at_ms BIGINT NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS "${s}".fleet_channel_rules (
        id TEXT PRIMARY KEY,
        solution TEXT NOT NULL,
        from_channel TEXT NOT NULL,
        to_channel TEXT NOT NULL,
        min_healthy_installations INTEGER NOT NULL DEFAULT 1,
        soak_seconds INTEGER NOT NULL DEFAULT 300,
        enabled BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        UNIQUE (solution, from_channel, to_channel)
      );
      CREATE TABLE IF NOT EXISTS "${s}".fleet_publisher_keys (
        key_id TEXT PRIMARY KEY,
        public_key_pem TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'verify_only', 'revoked')),
        revoke_reason TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        revoked_at TIMESTAMPTZ
      );
      CREATE TABLE IF NOT EXISTS "${s}".fleet_webhooks (
        id TEXT PRIMARY KEY,
        url TEXT NOT NULL,
        events_json JSONB NOT NULL,
        secret TEXT NOT NULL,
        enabled BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS "${s}".fleet_webhook_deliveries (
        id TEXT PRIMARY KEY,
        webhook_id TEXT NOT NULL REFERENCES "${s}".fleet_webhooks(id) ON DELETE CASCADE,
        event_seq BIGINT,
        event_kind TEXT NOT NULL,
        status_code INTEGER,
        ok BOOLEAN NOT NULL,
        error TEXT,
        delivered_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS "${s}".fleet_events (
        seq BIGSERIAL PRIMARY KEY,
        installation_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        detail JSONB,
        actor TEXT NOT NULL DEFAULT 'system',
        prev_hash TEXT,
        event_hash TEXT,
        at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      ALTER TABLE "${s}".fleet_change_requests ADD COLUMN IF NOT EXISTS plan_digest TEXT;
    `);
    this._initialized = true;
  }

  async close() {
    if (this.pool) {
      await this.pool.end();
      this.pool = null;
      this._initialized = false;
    }
  }

  async _withTx(fn) {
    const client = await this.pool.connect();
    const emittedEvents = [];
    try {
      await client.query('BEGIN');
      const result = await fn(client, emittedEvents);
      await client.query('COMMIT');
      if (this.onEvent) {
        for (const ev of emittedEvents) {
          try { this.onEvent(ev); } catch {}
        }
      }
      return result;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  async _emitEvent(client, emittedEvents, installationId, kind, detailObj = {}, actor = 'system') {
    // Advisory lock serializes concurrent Hub audit-chain appends so prev_hash never forks.
    await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`apollo_audit_chain:${this.schema}`]);
    const prevRes = await client.query(
      `SELECT event_hash FROM ${this._t('fleet_events')} WHERE event_hash IS NOT NULL ORDER BY seq DESC LIMIT 1`,
    );
    const prevHash = prevRes.rows[0]?.event_hash ?? 'GENESIS';
    const detail = detailObj ?? {};
    const eventHash = createHash('sha256')
      .update(`${prevHash}|${installationId}|${kind}|${canonicalJson(detail)}|${actor}`, 'utf8')
      .digest('hex');
    const ins = await client.query(
      `INSERT INTO ${this._t('fleet_events')} (installation_id, kind, detail, actor, prev_hash, event_hash)
       VALUES ($1, $2, $3::jsonb, $4, $5, $6) RETURNING seq, at`,
      [installationId, kind, JSON.stringify(detail), actor, prevHash, eventHash],
    );
    const row = ins.rows[0];
    const event = {
      seq: Number(row.seq),
      installationId,
      kind,
      detail,
      actor,
      prevHash,
      eventHash,
      at: new Date(row.at).toISOString(),
    };
    emittedEvents.push(event);
    return event;
  }

  // --- Multi-Hub Leader Election Lease ---

  async acquireReconcilerLease(hubId, leaseTtlMs, nowMs) {
    return this._withTx(async (client) => {
      const res = await client.query(
        `INSERT INTO ${this._t('fleet_hub_leases')} (lease_key, holder_id, expires_at_ms, updated_at)
         VALUES ('reconciler', $1, $2, NOW())
         ON CONFLICT (lease_key) DO UPDATE SET
           holder_id = EXCLUDED.holder_id,
           expires_at_ms = EXCLUDED.expires_at_ms,
           updated_at = NOW()
         WHERE ${this._t('fleet_hub_leases')}.holder_id = $1
            OR ${this._t('fleet_hub_leases')}.expires_at_ms <= $3
         RETURNING holder_id`,
        [hubId, nowMs + leaseTtlMs, nowMs],
      );
      return res.rowCount === 1;
    });
  }

  async releaseReconcilerLease(hubId) {
    if (!this.pool) return;
    try {
      await this.pool.query(
        `DELETE FROM ${this._t('fleet_hub_leases')} WHERE lease_key='reconciler' AND holder_id=$1`,
        [hubId],
      );
    } catch {}
  }

  // --- Publisher Keyring ---

  async addPublisherKey({ keyId, publicKeyPem, status = 'active', actor = 'admin' }) {
    requireId(keyId, 'keyId');
    if (typeof publicKeyPem !== 'string' || !publicKeyPem.includes('BEGIN PUBLIC KEY')) {
      throw new Error('Invalid Ed25519 SPKI publicKeyPem');
    }
    if (!['active', 'verify_only'].includes(status)) throw new Error(`Invalid publisher key status: ${status}`);
    await this._withTx(async (client, events) => {
      const ex = await client.query(`SELECT status FROM ${this._t('fleet_publisher_keys')} WHERE key_id=$1`, [keyId]);
      if (ex.rows[0]?.status === 'revoked') {
        throw new Error(`Publisher key ${keyId} was revoked and cannot be reactivated; generate a new keyId`);
      }
      await client.query(
        `INSERT INTO ${this._t('fleet_publisher_keys')} (key_id, public_key_pem, status)
         VALUES ($1, $2, $3)
         ON CONFLICT (key_id) DO UPDATE SET public_key_pem = EXCLUDED.public_key_pem, status = EXCLUDED.status`,
        [keyId, publicKeyPem, status],
      );
      await this._emitEvent(client, events, '__security__', 'publisher_key_registered', { keyId, status }, actor);
    });
    return (await this.listPublisherKeys()).find(k => k.keyId === keyId);
  }

  async revokePublisherKey(keyId, { reason = 'key_compromised_or_rotated', actor = 'admin' } = {}) {
    requireId(keyId, 'keyId');
    if (typeof reason !== 'string' || !reason.trim()) throw new Error('Revocation requires a non-empty reason');
    await this._withTx(async (client, events) => {
      const res = await client.query(
        `UPDATE ${this._t('fleet_publisher_keys')}
         SET status='revoked', revoke_reason=$1, revoked_at=NOW()
         WHERE key_id=$2 AND status != 'revoked'`,
        [reason.trim(), keyId],
      );
      if (res.rowCount === 0) throw new Error(`Unknown or already revoked publisher key: ${keyId}`);
      await this._emitEvent(client, events, '__security__', 'publisher_key_revoked', { keyId, reason: reason.trim() }, actor);
    });
    return (await this.listPublisherKeys()).find(k => k.keyId === keyId);
  }

  async listPublisherKeys() {
    const res = await this.pool.query(`SELECT * FROM ${this._t('fleet_publisher_keys')} ORDER BY created_at DESC, key_id`);
    return res.rows.map(r => ({
      keyId: r.key_id,
      publicKeyPem: r.public_key_pem,
      status: r.status,
      revokeReason: r.revoke_reason,
      createdAt: new Date(r.created_at).toISOString(),
      revokedAt: r.revoked_at ? new Date(r.revoked_at).toISOString() : null,
    }));
  }

  async getActivePublisherKeyring() {
    const keyring = {};
    if (this.publisherPublicKeys && typeof this.publisherPublicKeys === 'object') {
      Object.assign(keyring, this.publisherPublicKeys);
    }
    const res = await this.pool.query(
      `SELECT key_id, public_key_pem FROM ${this._t('fleet_publisher_keys')} WHERE status IN ('active', 'verify_only')`,
    );
    for (const r of res.rows) keyring[r.key_id] = r.public_key_pem;
    return keyring;
  }

  async _isPublisherKeyRevoked(keyId, client = this.pool) {
    if (!keyId) return false;
    const res = await client.query(`SELECT status, revoke_reason FROM ${this._t('fleet_publisher_keys')} WHERE key_id=$1`, [keyId]);
    return res.rows[0]?.status === 'revoked' ? (res.rows[0].revoke_reason ?? 'revoked') : false;
  }

  // --- Webhooks ---

  async registerWebhook({ url, events = ['*'], secret, enabled = true, actor = 'admin' }) {
    if (typeof url !== 'string' || !url.trim()) throw new Error('Webhook requires url');
    if (typeof secret !== 'string' || secret.length < 12) throw new Error('Webhook requires secret (>=12 chars)');
    if (!Array.isArray(events) || events.length === 0) throw new Error('Webhook requires non-empty events array');
    const id = randomUUID();
    await this._withTx(async (client, evs) => {
      await client.query(
        `INSERT INTO ${this._t('fleet_webhooks')} (id, url, events_json, secret, enabled) VALUES ($1, $2, $3::jsonb, $4, $5)`,
        [id, url.trim(), JSON.stringify(events), secret, Boolean(enabled)],
      );
      await this._emitEvent(client, evs, '__observability__', 'webhook_registered', { id, url: url.trim(), events }, actor);
    });
    return (await this.listWebhooks({ redactSecret: true })).find(w => w.id === id);
  }

  async listWebhooks({ enabledOnly = false, redactSecret = false } = {}) {
    const sql = enabledOnly
      ? `SELECT * FROM ${this._t('fleet_webhooks')} WHERE enabled=TRUE ORDER BY created_at DESC`
      : `SELECT * FROM ${this._t('fleet_webhooks')} ORDER BY created_at DESC`;
    const res = await this.pool.query(sql);
    return res.rows.map(r => ({
      id: r.id,
      url: r.url,
      events: parseMaybeJson(r.events_json, []),
      ...(redactSecret ? { secretConfigured: true } : { secret: r.secret }),
      enabled: Boolean(r.enabled),
      createdAt: new Date(r.created_at).toISOString(),
    }));
  }

  async deleteWebhook(id, { actor = 'admin' } = {}) {
    await this._withTx(async (client, evs) => {
      const res = await client.query(`DELETE FROM ${this._t('fleet_webhooks')} WHERE id=$1`, [id]);
      if (res.rowCount === 0) throw new Error(`Unknown webhook: ${id}`);
      await this._emitEvent(client, evs, '__observability__', 'webhook_deleted', { id }, actor);
    });
    return { id, deleted: true };
  }

  async recordWebhookDelivery({ webhookId, eventSeq, eventKind, statusCode, ok, error }) {
    const id = randomUUID();
    await this.pool.query(
      `INSERT INTO ${this._t('fleet_webhook_deliveries')} (id, webhook_id, event_seq, event_kind, status_code, ok, error)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [id, webhookId, eventSeq ?? null, eventKind, statusCode ?? null, Boolean(ok), error ?? null],
    );
    return { id, webhookId, eventSeq: eventSeq ?? null, eventKind, statusCode: statusCode ?? null, ok: Boolean(ok), error: error ?? null };
  }

  async listWebhookDeliveries({ limit = 50 } = {}) {
    const cap = Math.max(1, Math.min(500, Number(limit) || 50));
    const res = await this.pool.query(
      `SELECT * FROM ${this._t('fleet_webhook_deliveries')} ORDER BY delivered_at DESC LIMIT $1`,
      [cap],
    );
    return res.rows.map(r => ({
      id: r.id,
      webhookId: r.webhook_id,
      eventSeq: r.event_seq !== null ? Number(r.event_seq) : null,
      eventKind: r.event_kind,
      statusCode: r.status_code,
      ok: Boolean(r.ok),
      error: r.error,
      deliveredAt: new Date(r.delivered_at).toISOString(),
    }));
  }

  // --- Audit Chain ---

  async verifyAuditChain() {
    const res = await this.pool.query(
      `SELECT seq, installation_id, kind, detail, actor, prev_hash, event_hash
       FROM ${this._t('fleet_events')} WHERE event_hash IS NOT NULL ORDER BY seq ASC`,
    );
    let expectedPrev = 'GENESIS';
    for (const row of res.rows) {
      if (row.prev_hash !== expectedPrev) {
        return { valid: false, checked: res.rows.length, brokenAtSeq: Number(row.seq), reason: 'prev_hash_mismatch' };
      }
      const parsedDetail = parseMaybeJson(row.detail, {});
      const recomputed = createHash('sha256')
        .update(`${row.prev_hash}|${row.installation_id}|${row.kind}|${canonicalJson(parsedDetail)}|${row.actor ?? 'system'}`, 'utf8')
        .digest('hex');
      if (recomputed !== row.event_hash) {
        return { valid: false, checked: res.rows.length, brokenAtSeq: Number(row.seq), reason: 'event_hash_tampered' };
      }
      expectedPrev = row.event_hash;
    }
    return { valid: true, checked: res.rows.length, headHash: expectedPrev };
  }

  async exportAuditBundle({ fromSeq = 0, limit = 1000 } = {}) {
    const cap = Math.max(1, Math.min(5000, Number(limit) || 1000));
    const res = await this.pool.query(
      `SELECT seq, installation_id, kind, detail, actor, prev_hash, event_hash, at
       FROM ${this._t('fleet_events')} WHERE seq >= $1 ORDER BY seq ASC LIMIT $2`,
      [Number(fromSeq) || 0, cap],
    );
    return {
      format: 'mdn-apollo-audit-export-v1',
      exportedAt: new Date().toISOString(),
      chainVerification: await this.verifyAuditChain(),
      events: res.rows.map(r => ({
        seq: Number(r.seq),
        installationId: r.installation_id,
        kind: r.kind,
        detail: parseMaybeJson(r.detail, null),
        actor: r.actor ?? 'system',
        prevHash: r.prev_hash ?? null,
        eventHash: r.event_hash ?? null,
        at: new Date(r.at).toISOString(),
      })),
    };
  }

  // --- Releases & Recalls ---

  async _getActiveRecall(archiveDigest, client = this.pool) {
    if (!archiveDigest) return null;
    const res = await client.query(
      `SELECT * FROM ${this._t('fleet_recalls')} WHERE archive_digest=$1 AND cleared_at IS NULL`,
      [archiveDigest],
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      archiveDigest: row.archive_digest,
      solution: row.solution,
      solutionVersion: row.solution_version,
      reason: row.reason,
      recalledAt: new Date(row.recalled_at).toISOString(),
    };
  }

  async _activeRecallsSet(client = this.pool) {
    const res = await client.query(`SELECT archive_digest FROM ${this._t('fleet_recalls')} WHERE cleared_at IS NULL`);
    return new Set(res.rows.map(r => r.archive_digest));
  }

  async _formatRelease(row, client = this.pool) {
    if (!row) return null;
    const recall = await this._getActiveRecall(row.archive_digest, client);
    const signature = parseMaybeJson(row.signature_json, null);
    return {
      archiveDigest: row.archive_digest,
      solution: row.solution,
      solutionVersion: row.solution_version,
      kind: row.kind ?? 'solution',
      channel: row.channel,
      foundryVersion: row.foundry_version,
      dependencies: parseMaybeJson(row.dependencies_json, {}),
      compatibility: parseMaybeJson(row.compatibility_json, null),
      migration: parseMaybeJson(row.migration_json, null),
      signature,
      signed: Boolean(signature?.signature?.value),
      registeredAt: new Date(row.registered_at).toISOString(),
      recalled: Boolean(recall),
      recallReason: recall ? recall.reason : null,
    };
  }

  async registerRelease(input) {
    if (input.publisherPublicKeys !== undefined && input.publisherPublicKeys !== null) {
      throw new Error('Untrusted caller publisherPublicKeys override is not permitted; configure publisher keys on PgFleetRegistry');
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
      const rev = await this._isPublisherKeyRevoked(keyId);
      if (rev) throw new Error(`Release signature rejected: publisher key ${keyId} is revoked (${rev})`);
      const dbKeyring = await this.getActivePublisherKeyring();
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
      if (typeof input.solutionVersion !== 'string' || !input.solutionVersion.trim()) throw new Error('Invalid solutionVersion');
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

    await this._withTx(async (client, events) => {
      const exRes = await client.query(`SELECT * FROM ${this._t('fleet_releases')} WHERE archive_digest=$1 FOR UPDATE`, [archiveDigest]);
      const existing = exRes.rows[0];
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
        const exDeps = parseMaybeJson(existing.dependencies_json, {});
        if (canonicalJson(exDeps ?? {}) !== canonicalJson(dependencies ?? {})) {
          throw new Error(`Cannot mutate immutable release dependencies for ${archiveDigest}`);
        }
        const exCompat = parseMaybeJson(existing.compatibility_json, null);
        if (canonicalJson(exCompat) !== canonicalJson(compatibility ?? null)) {
          throw new Error(`Cannot mutate immutable release compatibility for ${archiveDigest}`);
        }
        const exMig = parseMaybeJson(existing.migration_json, null);
        if (canonicalJson(exMig) !== canonicalJson(migration ?? null)) {
          throw new Error(`Cannot mutate immutable release migration for ${archiveDigest}`);
        }
        if (existing.signature_json && !signatureEnvelope) {
          throw new Error(`Cannot downgrade signed release ${archiveDigest} to unsigned`);
        }
      }
      await client.query(
        `INSERT INTO ${this._t('fleet_releases')} (
           archive_digest, solution, solution_version, kind, channel, foundry_version, dependencies_json, compatibility_json, migration_json, signature_json
         ) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9::jsonb,$10::jsonb)
         ON CONFLICT (archive_digest) DO UPDATE SET
           channel = EXCLUDED.channel,
           signature_json = COALESCE(EXCLUDED.signature_json, ${this._t('fleet_releases')}.signature_json)`,
        [
          archiveDigest, solution, solutionVersion, kind, channel, foundryVersion,
          dependencies ? JSON.stringify(dependencies) : null,
          compatibility ? JSON.stringify(compatibility) : null,
          migration ? JSON.stringify(migration) : null,
          signatureEnvelope ? JSON.stringify(signatureEnvelope) : null,
        ],
      );
      await this._emitEvent(client, events, '__catalog__', 'release_registered', {
        archiveDigest, solution, solutionVersion, kind, channel, foundryVersion, signed: Boolean(signatureEnvelope),
      }, input.actor ?? 'operator');
    });
    return this.getRelease(archiveDigest);
  }

  async getRelease(archiveDigest) {
    requireDigest(archiveDigest);
    const res = await this.pool.query(`SELECT * FROM ${this._t('fleet_releases')} WHERE archive_digest=$1`, [archiveDigest]);
    return this._formatRelease(res.rows[0]);
  }

  async listReleases(filter = {}) {
    const clauses = [];
    const params = [];
    if (filter.solution) { params.push(filter.solution); clauses.push(`solution=$${params.length}`); }
    if (filter.kind) { params.push(filter.kind); clauses.push(`kind=$${params.length}`); }
    if (filter.channel) { params.push(requireChannel(filter.channel)); clauses.push(`channel=$${params.length}`); }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const res = await this.pool.query(`SELECT * FROM ${this._t('fleet_releases')} ${where} ORDER BY registered_at DESC, archive_digest`, params);
    const out = [];
    for (const row of res.rows) out.push(await this._formatRelease(row));
    return out;
  }

  async recallRelease(input) {
    const archiveDigest = requireDigest(input.archiveDigest);
    if (typeof input.reason !== 'string' || !input.reason.trim()) throw new Error('Recall requires a non-empty reason');
    await this._withTx(async (client, events) => {
      const cat = await client.query(`SELECT solution, solution_version FROM ${this._t('fleet_releases')} WHERE archive_digest=$1`, [archiveDigest]);
      const solution = input.solution ?? cat.rows[0]?.solution ?? null;
      const solutionVersion = input.solutionVersion ?? cat.rows[0]?.solution_version ?? null;
      await client.query(
        `INSERT INTO ${this._t('fleet_recalls')} (archive_digest, solution, solution_version, reason, recalled_at, cleared_at)
         VALUES ($1,$2,$3,$4,NOW(),NULL)
         ON CONFLICT (archive_digest) DO UPDATE SET
           solution = COALESCE(EXCLUDED.solution, ${this._t('fleet_recalls')}.solution),
           solution_version = COALESCE(EXCLUDED.solution_version, ${this._t('fleet_recalls')}.solution_version),
           reason = EXCLUDED.reason,
           recalled_at = NOW(),
           cleared_at = NULL`,
        [archiveDigest, solution, solutionVersion, input.reason.trim()],
      );
      await this._emitEvent(client, events, '__catalog__', 'release_recalled', { archiveDigest, solution, solutionVersion, reason: input.reason.trim() }, input.actor ?? 'approver');
    });
    return this._getActiveRecall(archiveDigest);
  }

  async clearRecall(archiveDigest, { actor = 'approver' } = {}) {
    requireDigest(archiveDigest);
    await this._withTx(async (client, events) => {
      const res = await client.query(
        `UPDATE ${this._t('fleet_recalls')} SET cleared_at=NOW() WHERE archive_digest=$1 AND cleared_at IS NULL`,
        [archiveDigest],
      );
      if (res.rowCount === 0) throw new Error(`No active recall for archive digest: ${archiveDigest}`);
      await this._emitEvent(client, events, '__catalog__', 'recall_cleared', { archiveDigest }, actor);
    });
    return { archiveDigest, cleared: true };
  }

  async listRecalls({ includeCleared = false } = {}) {
    const sql = includeCleared
      ? `SELECT * FROM ${this._t('fleet_recalls')} ORDER BY recalled_at DESC`
      : `SELECT * FROM ${this._t('fleet_recalls')} WHERE cleared_at IS NULL ORDER BY recalled_at DESC`;
    const res = await this.pool.query(sql);
    return res.rows.map(row => ({
      archiveDigest: row.archive_digest,
      solution: row.solution,
      solutionVersion: row.solution_version,
      reason: row.reason,
      recalledAt: new Date(row.recalled_at).toISOString(),
      clearedAt: row.cleared_at ? new Date(row.cleared_at).toISOString() : null,
      active: row.cleared_at === null,
    }));
  }

  // --- Governance: Windows, Freezes, Change Requests ---

  async setMaintenanceWindow(installationId, windowConfig) {
    requireId(installationId, 'installationId');
    const validated = windowConfig === null ? null : validateMaintenanceWindow(windowConfig);
    await this._withTx(async (client, events) => {
      const res = await client.query(
        `UPDATE ${this._t('fleet_installations')} SET maintenance_window_json=$1::jsonb, updated_at=NOW() WHERE installation_id=$2`,
        [validated ? JSON.stringify(validated) : null, installationId],
      );
      if (res.rowCount === 0) throw new Error(`Unknown installation: ${installationId}`);
      await this._emitEvent(client, events, installationId, 'window_updated', { window: validated }, 'operator');
    });
    return this.statusOne(installationId);
  }

  async createFreeze(input) {
    const scope = input.scope ?? 'global';
    if (scope !== 'global' && !scope.startsWith('customer:') && !scope.startsWith('installation:')) {
      throw new Error(`Invalid freeze scope: ${scope}`);
    }
    if (typeof input.reason !== 'string' || !input.reason.trim()) throw new Error('Freeze requires a non-empty reason');
    const startsAt = input.startsAt ? new Date(Date.parse(input.startsAt)).toISOString() : null;
    const endsAt = input.endsAt ? new Date(Date.parse(input.endsAt)).toISOString() : null;
    const id = randomUUID();
    const createdBy = input.createdBy ?? 'operator';
    await this._withTx(async (client, events) => {
      await client.query(
        `INSERT INTO ${this._t('fleet_freezes')} (id, scope, reason, created_by, starts_at, ends_at, active)
         VALUES ($1,$2,$3,$4,$5,$6,TRUE)`,
        [id, scope, input.reason.trim(), createdBy, startsAt, endsAt],
      );
      await this._emitEvent(client, events, '__governance__', 'freeze_created', { id, scope, reason: input.reason.trim(), createdBy, startsAt, endsAt }, createdBy);
    });
    return (await this.listFreezes({ includeInactive: true })).find(f => f.id === id);
  }

  async liftFreeze(freezeId, { actor = 'approver' } = {}) {
    await this._withTx(async (client, events) => {
      const res = await client.query(
        `UPDATE ${this._t('fleet_freezes')} SET active=FALSE, lifted_at=NOW() WHERE id=$1 AND active=TRUE`,
        [freezeId],
      );
      if (res.rowCount === 0) throw new Error(`No active freeze found with id: ${freezeId}`);
      await this._emitEvent(client, events, '__governance__', 'freeze_lifted', { id: freezeId }, actor);
    });
    return { id: freezeId, active: false };
  }

  async listFreezes({ includeInactive = false } = {}) {
    const sql = includeInactive
      ? `SELECT * FROM ${this._t('fleet_freezes')} ORDER BY created_at DESC`
      : `SELECT * FROM ${this._t('fleet_freezes')} WHERE active=TRUE ORDER BY created_at DESC`;
    const res = await this.pool.query(sql);
    return res.rows.map(row => ({
      id: row.id,
      scope: row.scope,
      reason: row.reason,
      createdBy: row.created_by,
      startsAt: row.starts_at ? new Date(row.starts_at).toISOString() : null,
      endsAt: row.ends_at ? new Date(row.ends_at).toISOString() : null,
      active: Boolean(row.active),
      createdAt: new Date(row.created_at).toISOString(),
      liftedAt: row.lifted_at ? new Date(row.lifted_at).toISOString() : null,
    }));
  }

  async _formatChangeRequest(row, client = this.pool) {
    if (!row) return null;
    const appRes = await client.query(
      `SELECT approver, comment, approved_at FROM ${this._t('fleet_change_approvals')} WHERE change_request_id=$1 ORDER BY approved_at`,
      [row.id],
    );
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
      approvals: appRes.rows.map(a => ({ approver: a.approver, comment: a.comment, approvedAt: new Date(a.approved_at).toISOString() })),
      rejectedBy: row.rejected_by,
      rejectionReason: row.rejection_reason,
      expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : null,
      createdAt: new Date(row.created_at).toISOString(),
      updatedAt: new Date(row.updated_at).toISOString(),
    };
  }

  async createChangeRequest(input) {
    const installationId = requireId(input.installationId, 'installationId');
    const planDigest = optionalDigest(input.planDigest, 'planDigest');
    const archiveDigest = input.archiveDigest ? requireDigest(input.archiveDigest) : (planDigest ?? requireDigest(input.archiveDigest));
    if (typeof input.reason !== 'string' || !input.reason.trim()) throw new Error('Change request requires a non-empty reason');
    const requestedBy = requireId(input.requestedBy ?? 'operator', 'requestedBy');
    const id = randomUUID();
    await this._withTx(async (client, events) => {
      const instRes = await client.query(`SELECT * FROM ${this._t('fleet_installations')} WHERE installation_id=$1`, [installationId]);
      const inst = instRes.rows[0];
      if (!inst) throw new Error(`Unknown installation: ${installationId}`);
      const recall = await this._getActiveRecall(archiveDigest, client);
      if (recall) throw new Error(`Cannot request change for recalled archive ${archiveDigest} (${recall.reason})`);
      const minApprovals = Math.max(1, Number(input.minApprovals ?? inst.min_approvals ?? 1));
      const preventSelf = input.preventSelfApproval === undefined ? true : Boolean(input.preventSelfApproval);
      const expiresAt = input.expiresAt ? new Date(Date.parse(input.expiresAt)).toISOString() : null;
      await client.query(
        `INSERT INTO ${this._t('fleet_change_requests')} (
           id, installation_id, solution, archive_digest, plan_digest, reason, requested_by, min_approvals, prevent_self_approval, state, expires_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'pending',$10)`,
        [id, installationId, input.solution ?? inst.desired_solution, archiveDigest, planDigest, input.reason.trim(), requestedBy, minApprovals, preventSelf, expiresAt],
      );
      await this._emitEvent(
        client,
        events,
        installationId,
        'change_request_created',
        { id, archiveDigest, ...(planDigest ? { planDigest } : {}), requestedBy, minApprovals },
        requestedBy,
      );
    });
    return this.getChangeRequest(id);
  }

  async getChangeRequest(id) {
    const res = await this.pool.query(`SELECT * FROM ${this._t('fleet_change_requests')} WHERE id=$1`, [id]);
    return this._formatChangeRequest(res.rows[0]);
  }

  async listChangeRequests(filter = {}) {
    const clauses = [];
    const params = [];
    if (filter.installationId) { params.push(filter.installationId); clauses.push(`installation_id=$${params.length}`); }
    if (filter.state) { params.push(filter.state); clauses.push(`state=$${params.length}`); }
    if (filter.planDigest) { params.push(filter.planDigest); clauses.push(`plan_digest=$${params.length}`); }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const res = await this.pool.query(`SELECT * FROM ${this._t('fleet_change_requests')} ${where} ORDER BY created_at DESC`, params);
    const out = [];
    for (const r of res.rows) out.push(await this._formatChangeRequest(r));
    return out;
  }

  async approveChangeRequest(id, { approver, comment = null }) {
    const actor = requireId(approver, 'approver');
    await this._withTx(async (client, events) => {
      const crRes = await client.query(`SELECT * FROM ${this._t('fleet_change_requests')} WHERE id=$1 FOR UPDATE`, [id]);
      const cr = crRes.rows[0];
      if (!cr) throw new Error(`Unknown change request: ${id}`);
      if (cr.state !== 'pending') throw new Error(`Change request ${id} is ${cr.state}, cannot approve`);
      if (cr.prevent_self_approval && cr.requested_by === actor) {
        throw new Error(`Self-approval prohibited: ${actor} requested change ${id}`);
      }
      const dup = await client.query(
        `SELECT 1 FROM ${this._t('fleet_change_approvals')} WHERE change_request_id=$1 AND approver=$2`,
        [id, actor],
      );
      if (dup.rowCount > 0) throw new Error(`Approver ${actor} already approved change request ${id}`);
      await client.query(
        `INSERT INTO ${this._t('fleet_change_approvals')} (change_request_id, approver, comment) VALUES ($1,$2,$3)`,
        [id, actor, comment],
      );
      const cnt = await client.query(`SELECT COUNT(*)::int AS n FROM ${this._t('fleet_change_approvals')} WHERE change_request_id=$1`, [id]);
      const count = cnt.rows[0].n;
      const nextState = count >= cr.min_approvals ? 'approved' : 'pending';
      await client.query(`UPDATE ${this._t('fleet_change_requests')} SET state=$1, updated_at=NOW() WHERE id=$2`, [nextState, id]);
      await this._emitEvent(client, events, cr.installation_id, 'change_request_approved', { id, approver: actor, approvals: count, minApprovals: cr.min_approvals, state: nextState }, actor);
    });
    return this.getChangeRequest(id);
  }

  async rejectChangeRequest(id, { approver, reason }) {
    const actor = requireId(approver, 'approver');
    if (typeof reason !== 'string' || !reason.trim()) throw new Error('Rejection requires a non-empty reason');
    await this._withTx(async (client, events) => {
      const crRes = await client.query(`SELECT * FROM ${this._t('fleet_change_requests')} WHERE id=$1 FOR UPDATE`, [id]);
      const cr = crRes.rows[0];
      if (!cr) throw new Error(`Unknown change request: ${id}`);
      if (cr.state !== 'pending') throw new Error(`Change request ${id} is ${cr.state}, cannot reject`);
      await client.query(
        `UPDATE ${this._t('fleet_change_requests')} SET state='rejected', rejected_by=$1, rejection_reason=$2, updated_at=NOW() WHERE id=$3`,
        [actor, reason.trim(), id],
      );
      await this._emitEvent(client, events, cr.installation_id, 'change_request_rejected', { id, approver: actor, reason: reason.trim() }, actor);
    });
    return this.getChangeRequest(id);
  }

  // --- Installations, Spoke Dual-Key Rotation & Telemetry ---

  async registerInstallation(input) {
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
    const autoPause = Boolean(input.autoPauseOnUnhealthy);
    const requireApproval = Boolean(input.requireApproval);
    const minApprovals = Math.max(1, Number(input.minApprovals ?? 1));
    const maintenanceWindow = input.maintenanceWindow ? validateMaintenanceWindow(input.maintenanceWindow) : null;
    const componentsJson = input.components ? JSON.stringify(input.components) : null;
    const desiredOverlayDigest = optionalDigest(input.desiredOverlayDigest);
    const desiredOverlayConfigDigest = optionalDigest(input.desiredOverlayConfigDigest);
    const heartbeatTimeoutSeconds = input.heartbeatTimeoutSeconds !== undefined && input.heartbeatTimeoutSeconds !== null
      ? Math.max(0, Number(input.heartbeatTimeoutSeconds))
      : null;

    await this._withTx(async (client, events) => {
      const ex = await client.query(`SELECT customer, stage FROM ${this._t('fleet_installations')} WHERE installation_id=$1`, [installationId]);
      if (ex.rows[0] && (ex.rows[0].customer !== customer || ex.rows[0].stage !== stage)) {
        throw new Error(`Cannot change immutable identity (customer/stage) for existing installation ${installationId}`);
      }
      await client.query(
        `INSERT INTO ${this._t('fleet_installations')} (
           installation_id, customer, stage, channel, desired_solution, desired_solution_version, desired_archive_digest,
           auto_pause_on_unhealthy, require_approval, min_approvals, maintenance_window_json, components_json,
           desired_overlay_digest, desired_overlay_config_digest, heartbeat_timeout_seconds, public_key_pem
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,$13,$14,$15,$16)
         ON CONFLICT (installation_id) DO UPDATE SET
           channel = EXCLUDED.channel,
           desired_solution = EXCLUDED.desired_solution,
           desired_solution_version = EXCLUDED.desired_solution_version,
           desired_archive_digest = EXCLUDED.desired_archive_digest,
           auto_pause_on_unhealthy = EXCLUDED.auto_pause_on_unhealthy,
           require_approval = EXCLUDED.require_approval,
           min_approvals = EXCLUDED.min_approvals,
           maintenance_window_json = COALESCE(EXCLUDED.maintenance_window_json, ${this._t('fleet_installations')}.maintenance_window_json),
           components_json = COALESCE(EXCLUDED.components_json, ${this._t('fleet_installations')}.components_json),
           desired_overlay_digest = COALESCE(EXCLUDED.desired_overlay_digest, ${this._t('fleet_installations')}.desired_overlay_digest),
           desired_overlay_config_digest = COALESCE(EXCLUDED.desired_overlay_config_digest, ${this._t('fleet_installations')}.desired_overlay_config_digest),
           heartbeat_timeout_seconds = COALESCE(EXCLUDED.heartbeat_timeout_seconds, ${this._t('fleet_installations')}.heartbeat_timeout_seconds),
           public_key_pem = COALESCE(EXCLUDED.public_key_pem, ${this._t('fleet_installations')}.public_key_pem),
           updated_at = NOW()`,
        [
          installationId, customer, stage, channel, desiredSolution, input.desiredSolutionVersion.trim(), desiredArchiveDigest,
          autoPause, requireApproval, minApprovals, maintenanceWindow ? JSON.stringify(maintenanceWindow) : null,
          componentsJson, desiredOverlayDigest, desiredOverlayConfigDigest, heartbeatTimeoutSeconds, publicKeyPem,
        ],
      );
      await this._emitEvent(client, events, installationId, 'registered', {
        customer, stage, channel, desiredSolution, desiredSolutionVersion: input.desiredSolutionVersion.trim(),
        desiredArchiveDigest, autoPauseOnUnhealthy: autoPause, requireApproval, minApprovals,
      }, input.actor ?? 'operator');
    });
    return this.statusOne(installationId);
  }

  async getInstallationPublicKey(installationId) {
    requireId(installationId, 'installationId');
    const res = await this.pool.query(`SELECT public_key_pem FROM ${this._t('fleet_installations')} WHERE installation_id=$1`, [installationId]);
    return res.rows[0]?.public_key_pem ?? null;
  }

  async getInstallationPublicKeys(installationId) {
    requireId(installationId, 'installationId');
    const res = await this.pool.query(
      `SELECT public_key_pem, secondary_public_key_pem FROM ${this._t('fleet_installations')} WHERE installation_id=$1`,
      [installationId],
    );
    const row = res.rows[0];
    return row ? [row.public_key_pem, row.secondary_public_key_pem].filter(Boolean) : [];
  }

  async rotateSpokeKey(installationId, { nextPublicKeyPem = null, promote = false, actor = 'admin' } = {}) {
    requireId(installationId, 'installationId');
    await this._withTx(async (client, events) => {
      const res = await client.query(
        `SELECT public_key_pem, secondary_public_key_pem FROM ${this._t('fleet_installations')} WHERE installation_id=$1 FOR UPDATE`,
        [installationId],
      );
      const inst = res.rows[0];
      if (!inst) throw new Error(`Unknown installation: ${installationId}`);
      if (promote) {
        if (!inst.secondary_public_key_pem) throw new Error(`No staged secondary public key to promote for installation ${installationId}`);
        await client.query(
          `UPDATE ${this._t('fleet_installations')} SET public_key_pem=secondary_public_key_pem, secondary_public_key_pem=NULL, updated_at=NOW() WHERE installation_id=$1`,
          [installationId],
        );
        await this._emitEvent(client, events, installationId, 'spoke_key_promoted', { installationId }, actor);
      } else {
        if (typeof nextPublicKeyPem !== 'string' || !nextPublicKeyPem.includes('BEGIN PUBLIC KEY')) {
          throw new Error('Invalid nextPublicKeyPem for spoke key rotation');
        }
        await client.query(
          `UPDATE ${this._t('fleet_installations')} SET secondary_public_key_pem=$1, updated_at=NOW() WHERE installation_id=$2`,
          [nextPublicKeyPem, installationId],
        );
        await this._emitEvent(client, events, installationId, 'spoke_key_staged', { installationId }, actor);
      }
    });
    return this.statusOne(installationId);
  }

  async setDesired(input) {
    const installationId = requireId(input.installationId, 'installationId');
    if (typeof input.desiredSolutionVersion !== 'string' || !input.desiredSolutionVersion.trim()) {
      throw new Error('Invalid desiredSolutionVersion');
    }
    const desiredArchiveDigest = optionalDigest(input.desiredArchiveDigest);
    await this._withTx(async (client, events) => {
      const ex = await client.query(`SELECT installation_id FROM ${this._t('fleet_installations')} WHERE installation_id=$1`, [installationId]);
      if (ex.rowCount === 0) throw new Error(`Unknown installation: ${installationId}`);
      if (desiredArchiveDigest) {
        const recall = await this._getActiveRecall(desiredArchiveDigest, client);
        if (recall) throw new Error(`Cannot set desired digest ${desiredArchiveDigest}: release is recalled (${recall.reason})`);
      }
      await client.query(
        `UPDATE ${this._t('fleet_installations')} SET desired_solution_version=$1, desired_archive_digest=$2, updated_at=NOW() WHERE installation_id=$3`,
        [input.desiredSolutionVersion.trim(), desiredArchiveDigest, installationId],
      );
      await this._emitEvent(client, events, installationId, 'desired_updated', { desiredSolutionVersion: input.desiredSolutionVersion.trim(), desiredArchiveDigest }, input.actor ?? 'operator');
    });
    return this.statusOne(installationId);
  }

  async setDesiredOverlay({ installationId, overlayDigest = null, overlayConfigDigest = null }) {
    requireId(installationId, 'installationId');
    const od = optionalDigest(overlayDigest);
    const ocd = optionalDigest(overlayConfigDigest);
    await this._withTx(async (client, events) => {
      const res = await client.query(
        `UPDATE ${this._t('fleet_installations')} SET desired_overlay_digest=$1, desired_overlay_config_digest=$2, updated_at=NOW() WHERE installation_id=$3`,
        [od, ocd, installationId],
      );
      if (res.rowCount === 0) throw new Error(`Unknown installation: ${installationId}`);
      await this._emitEvent(client, events, installationId, 'desired_overlay_updated', { overlayDigest: od, overlayConfigDigest: ocd }, 'operator');
    });
    return this.statusOne(installationId);
  }

  async ingestReport(rawReport) {
    const report = validateFleetReport(rawReport);
    const txOut = await this._withTx(async (client, events) => {
      const instRes = await client.query(
        `SELECT * FROM ${this._t('fleet_installations')} WHERE installation_id=$1 FOR UPDATE`,
        [report.installationId],
      );
      const inst = instRes.rows[0];
      if (!inst) throw new Error(`Unregistered installation: ${report.installationId}`);
      if (inst.customer !== report.customer) throw new Error(`Report customer mismatch: expected ${inst.customer}, got ${report.customer}`);
      if (inst.stage !== report.stage) throw new Error(`Report stage mismatch: expected ${inst.stage}, got ${report.stage}`);

      let signatureValid = false;
      const candidateKeys = [inst.public_key_pem, inst.secondary_public_key_pem].filter(Boolean);
      if (candidateKeys.length > 0) {
        if (!candidateKeys.some(pem => verifyFleetReportSignature(report, pem))) {
          throw new Error('Fleet report signature verification failed');
        }
        signatureValid = true;
      } else if (report.signature) {
        throw new Error('Signed report received for installation without a registered public key');
      }

      const prevRes = await client.query(
        `SELECT reported_at, reported_at_ms, report_digest FROM ${this._t('fleet_reports')}
         WHERE installation_id=$1 ORDER BY reported_at_ms DESC, received_at DESC LIMIT 1`,
        [report.installationId],
      );
      const prev = prevRes.rows[0];
      const digest = reportDigest(report);
      const reportedAtMs = Date.parse(report.reportedAt);
      const normalizedReportedAt = new Date(reportedAtMs).toISOString();
      if (prev && reportedAtMs < Number(prev.reported_at_ms)) {
        throw new Error(`Stale fleet report rejected (${normalizedReportedAt} < ${new Date(prev.reported_at).toISOString()})`);
      }
      if (prev && prev.report_digest === digest && Number(prev.reported_at_ms) === reportedAtMs) {
        return { duplicate: true, digest };
      }

      const id = randomUUID();
      await client.query(
        `INSERT INTO ${this._t('fleet_reports')} (
           id, installation_id, reported_at, reported_at_ms, actual_json, health_status, last_verified_at, blocked_reason, report_digest, signature_valid
         ) VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8,$9,$10)`,
        [
          id, report.installationId, normalizedReportedAt, reportedAtMs, JSON.stringify(report.actual),
          report.health.status, report.health.lastVerifiedAt ? new Date(Date.parse(report.health.lastVerifiedAt)).toISOString() : null,
          report.blockedReason ?? null, digest, signatureValid,
        ],
      );
      await this._emitEvent(client, events, report.installationId, 'report_ingested', {
        id, digest, healthStatus: report.health.status, blockedReason: report.blockedReason ?? null,
      }, 'spoke');

      const mergedComponents = {
        ...parseMaybeJson(inst.components_json, {}),
        ...(report.actual.components ?? {}),
      };
      const hasMerged = Object.keys(mergedComponents).length > 0;
      await client.query(
        `UPDATE ${this._t('fleet_installations')}
         SET stale_notified_at = NULL,
             components_json = COALESCE($1::jsonb, components_json),
             updated_at = NOW()
         WHERE installation_id = $2`,
        [hasMerged ? JSON.stringify(mergedComponents) : null, report.installationId],
      );

      let autoPaused = false;
      if (inst.auto_pause_on_unhealthy && !inst.paused && (report.health.status === 'unhealthy' || report.blockedReason)) {
        const autoReason = `auto_paused: ${report.blockedReason ?? `health=${report.health.status}`}`;
        await client.query(
          `UPDATE ${this._t('fleet_installations')} SET paused=TRUE, pause_reason=$1, updated_at=NOW() WHERE installation_id=$2`,
          [autoReason, report.installationId],
        );
        await this._emitEvent(client, events, report.installationId, 'auto_paused', { reason: autoReason, reportId: id }, 'system');
        autoPaused = true;
      }
      return { duplicate: false, id, digest, autoPaused };
    });
    return { ...txOut, status: await this.statusOne(report.installationId) };
  }

  async pause(installationId, reason, { actor = 'operator' } = {}) {
    requireId(installationId, 'installationId');
    if (typeof reason !== 'string' || !reason.trim()) throw new Error('Pause requires a non-empty reason');
    await this._withTx(async (client, events) => {
      const res = await client.query(
        `UPDATE ${this._t('fleet_installations')} SET paused=TRUE, pause_reason=$1, updated_at=NOW() WHERE installation_id=$2`,
        [reason.trim(), installationId],
      );
      if (res.rowCount === 0) throw new Error(`Unknown installation: ${installationId}`);
      await this._emitEvent(client, events, installationId, 'paused', { reason: reason.trim() }, actor);
    });
    return this.statusOne(installationId);
  }

  async resume(installationId, { actor = 'operator' } = {}) {
    requireId(installationId, 'installationId');
    await this._withTx(async (client, events) => {
      const res = await client.query(
        `UPDATE ${this._t('fleet_installations')} SET paused=FALSE, pause_reason=NULL, updated_at=NOW() WHERE installation_id=$1`,
        [installationId],
      );
      if (res.rowCount === 0) throw new Error(`Unknown installation: ${installationId}`);
      await this._emitEvent(client, events, installationId, 'resumed', {}, actor);
    });
    return this.statusOne(installationId);
  }

  async checkGate(installationId, options = {}) {
    const now = options.now ?? new Date();
    const entry = await this.statusOne(installationId);
    if (entry.paused) throw new Error(`Promotion blocked: installation ${installationId} is paused (${entry.pauseReason})`);
    const activeFreezes = await this.listFreezes();
    const hitFreeze = activeFreezes.find(f => isFreezeActiveFor(f, entry, now));
    if (hitFreeze) throw new Error(`Promotion blocked: active ${hitFreeze.scope} freeze (${hitFreeze.reason})`);

    const digest = options.archiveDigest ?? entry.desired.archiveDigest ?? null;
    if (digest) {
      requireDigest(digest);
      const recall = await this._getActiveRecall(digest);
      if (recall) throw new Error(`Promotion blocked: archive ${digest} is recalled (${recall.reason})`);
      const catalogRelease = await this.getRelease(digest);
      if (this.requireSignature && (!catalogRelease || !catalogRelease.signed)) {
        throw new Error(`Promotion blocked: archive ${digest} lacks required publisher signature`);
      }
      if (catalogRelease?.signature?.signature?.keyId) {
        const rev = await this._isPublisherKeyRevoked(catalogRelease.signature.signature.keyId);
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
      if (compatError) throw new Error(`Promotion blocked: ${compatError}`);
      const effectiveKind = releaseMeta?.kind ?? options.kind ?? 'solution';
      const migrationMode = releaseMeta?.migration?.mode ?? defaultMigrationMode(effectiveKind);
      if (entry.maintenanceWindow && !options.bypassWindow) {
        const mustCheck = entry.maintenanceWindow.enforceForAll || migrationMode === 'maintenance';
        if (mustCheck && !isWithinMaintenanceWindow(entry.maintenanceWindow, now)) {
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
        const crRes = effectivePlanDigest
          ? await this.pool.query(
            `SELECT id FROM ${this._t('fleet_change_requests')} WHERE installation_id=$1 AND (archive_digest=$2 OR plan_digest=$3) AND state='approved' ORDER BY updated_at DESC LIMIT 1`,
            [installationId, digest, effectivePlanDigest],
          )
          : await this.pool.query(
            `SELECT id FROM ${this._t('fleet_change_requests')} WHERE installation_id=$1 AND archive_digest=$2 AND state='approved' ORDER BY updated_at DESC LIMIT 1`,
            [installationId, digest],
          );
        if (crRes.rowCount === 0) {
          throw new Error(`Promotion blocked: installation ${installationId} requires an approved change request for archive ${digest}`);
        }
      }
      return { allowed: true, installationId, channel: entry.channel, drift: entry.drift, archiveDigest: digest, migrationMode };
    }
    return { allowed: true, installationId, channel: entry.channel, drift: entry.drift };
  }

  async checkPlanGate(installationId, solved, options = {}) {
    const now = options.now ?? new Date();
    const entry = await this.statusOne(installationId);
    if (entry.paused) {
      throw new Error(`Promotion blocked: installation ${installationId} is paused (${entry.pauseReason})`);
    }
    const activeFreezes = await this.listFreezes();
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
      const recall = await this._getActiveRecall(step.archiveDigest);
      if (recall) {
        throw new Error(`Promotion blocked: plan step ${step.product}@${step.toVersion} (${step.archiveDigest}) is recalled (${recall.reason})`);
      }
      const stepRel = await this.getRelease(step.archiveDigest);
      if (!stepRel) {
        throw new Error(`Promotion blocked: plan step ${step.product}@${step.toVersion} (${step.archiveDigest}) is not registered in catalog`);
      }
      if (this.requireSignature && !stepRel.signed) {
        throw new Error(`Promotion blocked: plan step ${step.product}@${step.toVersion} (${step.archiveDigest}) lacks required publisher signature`);
      }
      if (stepRel.signature?.signature?.keyId) {
        const rev = await this._isPublisherKeyRevoked(stepRel.signature.signature.keyId);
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
      let planApproved = false;
      if (solved.planDigest) {
        const planCr = await this.pool.query(
          `SELECT id FROM ${this._t('fleet_change_requests')} WHERE installation_id=$1 AND plan_digest=$2 AND state='approved' ORDER BY updated_at DESC LIMIT 1`,
          [installationId, solved.planDigest],
        );
        planApproved = planCr.rowCount > 0;
      }
      if (!planApproved) {
        for (const step of solved.steps) {
          const stepCr = await this.pool.query(
            `SELECT id FROM ${this._t('fleet_change_requests')} WHERE installation_id=$1 AND archive_digest=$2 AND state='approved' ORDER BY updated_at DESC LIMIT 1`,
            [installationId, step.archiveDigest],
          );
          if (stepCr.rowCount === 0) {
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

  async solvePlan(installationId, { targetProduct, targetVersion = '*', targetDigest = null } = {}) {
    const entry = await this.statusOne(installationId);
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
    return solveUpgradePlan({
      currentComponents,
      targetProduct: targetProduct ?? entry.desired.solution,
      targetVersion,
      targetDigest,
      catalog: await this.listReleases(),
      channel: entry.channel,
      recalls: await this._activeRecallsSet(),
    });
  }

  // --- Waves & Channel Rules ---

  async planWave(options) {
    const solution = requireId(options.solution, 'solution');
    const archiveDigest = requireDigest(options.archiveDigest);
    const recall = await this._getActiveRecall(archiveDigest);
    if (recall) throw new Error(`Cannot plan wave for recalled archive ${archiveDigest} (${recall.reason})`);
    const releaseMeta = await this.getRelease(archiveDigest);
    const channelFilter = options.channel ? requireChannel(options.channel) : null;
    const stageFilter = options.stage ? requireId(options.stage, 'stage') : null;
    const canaryLimit = Number.isInteger(options.canaryLimit) && options.canaryLimit >= 0 ? options.canaryLimit : 1;
    const now = options.now ?? new Date();
    const activeFreezes = await this.listFreezes();
    const all = (await this.status({ channel: channelFilter ?? undefined })).filter(entry =>
      entry.desired.solution === solution && (!stageFilter || entry.stage === stageFilter),
    );
    const eligible = [];
    const skipped = [];
    for (const entry of all) {
      if (entry.paused) { skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: `paused: ${entry.pauseReason}` }); continue; }
      const freeze = activeFreezes.find(f => isFreezeActiveFor(f, entry, now));
      if (freeze) { skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: `frozen: ${freeze.scope} (${freeze.reason})` }); continue; }
      if (entry.blockedReason) { skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: `blocked: ${entry.blockedReason}` }); continue; }
      if (entry.actual?.archiveDigest === archiveDigest && entry.healthStatus === 'healthy') { skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: 'already_in_sync' }); continue; }
      const compatError = evaluateCompatibility(entry, releaseMeta);
      if (compatError) { skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: compatError }); continue; }
      eligible.push({
        installationId: entry.installationId,
        customer: entry.customer,
        stage: entry.stage,
        channel: entry.channel,
        currentVersion: entry.actual?.solutionVersion ?? null,
        currentDigest: entry.actual?.archiveDigest ?? null,
      });
    }
    return { solution, archiveDigest, release: releaseMeta, canary: eligible.slice(0, canaryLimit), remaining: eligible.slice(canaryLimit), skipped };
  }

  async _formatWave(row, client = this.pool) {
    if (!row) return null;
    const tRes = await client.query(
      `SELECT * FROM ${this._t('fleet_wave_targets')} WHERE wave_id=$1 ORDER BY batch_index, installation_id`,
      [row.id],
    );
    return {
      id: row.id,
      solution: row.solution,
      solutionVersion: row.solution_version,
      archiveDigest: row.archive_digest,
      channel: row.channel,
      stage: row.stage,
      batchSizes: parseMaybeJson(row.batch_sizes_json, [1, 100]),
      soakSeconds: row.soak_seconds,
      autoRecallOnCanaryFailure: Boolean(row.auto_recall_on_canary_failure),
      currentBatch: row.current_batch,
      state: row.state,
      haltReason: row.halt_reason,
      targets: tRes.rows.map(t => ({
        installationId: t.installation_id,
        batchIndex: t.batch_index,
        state: t.state,
        healthySince: t.healthy_since_ms ? new Date(Number(t.healthy_since_ms)).toISOString() : null,
        detail: t.detail,
      })),
      createdAt: new Date(row.created_at).toISOString(),
      updatedAt: new Date(row.updated_at).toISOString(),
    };
  }

  async createWave(options) {
    const solution = requireId(options.solution, 'solution');
    const archiveDigest = requireDigest(options.archiveDigest);
    const rel = await this.getRelease(archiveDigest);
    const solutionVersion = options.solutionVersion ?? rel?.solutionVersion;
    if (!solutionVersion) throw new Error('createWave requires a registered release or explicit solutionVersion');
    const batchSizes = Array.isArray(options.batchSizes) && options.batchSizes.length
      ? options.batchSizes.map(n => Math.max(1, Number(n)))
      : [1, 100];
    const soakSeconds = Math.max(0, Number(options.soakSeconds ?? 300));
    const autoRecall = options.autoRecallOnCanaryFailure === undefined ? true : Boolean(options.autoRecallOnCanaryFailure);
    const plan = await this.planWave({ solution, archiveDigest, channel: options.channel, stage: options.stage, canaryLimit: batchSizes[0], now: options.now });
    const ordered = [...plan.canary, ...plan.remaining];
    if (ordered.length === 0) throw new Error(`No eligible installations to roll out ${solution}@${solutionVersion}`);

    const id = randomUUID();
    await this._withTx(async (client, events) => {
      await client.query(
        `INSERT INTO ${this._t('fleet_waves')} (
           id, solution, solution_version, archive_digest, channel, stage, batch_sizes_json, soak_seconds, auto_recall_on_canary_failure, current_batch, state
         ) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,0,'pending')`,
        [id, solution, solutionVersion, archiveDigest, options.channel ?? null, options.stage ?? null, JSON.stringify(batchSizes), soakSeconds, autoRecall],
      );
      let cursor = 0;
      let batchIndex = 0;
      while (cursor < ordered.length) {
        const size = batchSizes[Math.min(batchIndex, batchSizes.length - 1)];
        const slice = ordered.slice(cursor, cursor + size);
        for (const item of slice) {
          await client.query(
            `INSERT INTO ${this._t('fleet_wave_targets')} (wave_id, installation_id, batch_index, state) VALUES ($1,$2,$3,'pending')`,
            [id, item.installationId, batchIndex],
          );
        }
        cursor += slice.length;
        batchIndex += 1;
      }
      await this._emitEvent(client, events, '__wave__', 'wave_created', { id, solution, solutionVersion, archiveDigest, targetCount: ordered.length, batches: batchIndex }, 'operator');
    });
    return this.getWave(id);
  }

  async getWave(waveId) {
    const res = await this.pool.query(`SELECT * FROM ${this._t('fleet_waves')} WHERE id=$1`, [waveId]);
    return this._formatWave(res.rows[0]);
  }

  async listWaves(filter = {}) {
    const params = [];
    let sql = `SELECT * FROM ${this._t('fleet_waves')}`;
    if (filter.state) { params.push(filter.state); sql += ' WHERE state=$1'; }
    sql += ' ORDER BY created_at DESC';
    const res = await this.pool.query(sql, params);
    const out = [];
    for (const r of res.rows) out.push(await this._formatWave(r));
    return out;
  }

  async haltWave(waveId, reason) {
    if (typeof reason !== 'string' || !reason.trim()) throw new Error('haltWave requires a non-empty reason');
    await this._withTx(async (client, events) => {
      const res = await client.query(
        `UPDATE ${this._t('fleet_waves')} SET state='halted', halt_reason=$1, updated_at=NOW()
         WHERE id=$2 AND state IN ('pending','rolling','soaking')`,
        [reason.trim(), waveId],
      );
      if (res.rowCount === 0) throw new Error(`Wave ${waveId} cannot be halted (not active)`);
      await this._emitEvent(client, events, '__wave__', 'wave_halted', { id: waveId, reason: reason.trim() }, 'operator');
    });
    return this.getWave(waveId);
  }

  async tickWave(waveId, { now = new Date() } = {}) {
    const nowMs = now instanceof Date ? now.getTime() : Date.parse(now);
    const waveRow = (await this.pool.query(`SELECT * FROM ${this._t('fleet_waves')} WHERE id=$1`, [waveId])).rows[0];
    if (!waveRow) throw new Error(`Unknown wave: ${waveId}`);
    if (waveRow.state === 'completed' || waveRow.state === 'halted') return this.getWave(waveId);
    const recall = await this._getActiveRecall(waveRow.archive_digest);
    if (recall) return this.haltWave(waveId, `archive_recalled: ${recall.reason}`);

    await this._withTx(async (client, events) => {
      const w = (await client.query(`SELECT * FROM ${this._t('fleet_waves')} WHERE id=$1 FOR UPDATE`, [waveId])).rows[0];
      if (w.state === 'completed' || w.state === 'halted') return;
      const targets = (await client.query(
        `SELECT * FROM ${this._t('fleet_wave_targets')} WHERE wave_id=$1 ORDER BY batch_index, installation_id`,
        [waveId],
      )).rows;
      const maxBatch = Math.max(...targets.map(t => t.batch_index));
      const activeBatch = w.current_batch;
      const batchTargets = targets.filter(t => t.batch_index === activeBatch);

      if (w.state === 'pending' || batchTargets.some(t => t.state === 'pending')) {
        for (const t of batchTargets) {
          if (t.state === 'pending') {
            await client.query(
              `UPDATE ${this._t('fleet_installations')} SET desired_solution_version=$1, desired_archive_digest=$2, updated_at=NOW() WHERE installation_id=$3`,
              [w.solution_version, w.archive_digest, t.installation_id],
            );
            await client.query(
              `UPDATE ${this._t('fleet_wave_targets')} SET state='rolling', updated_at=NOW() WHERE wave_id=$1 AND installation_id=$2`,
              [waveId, t.installation_id],
            );
          }
        }
        await client.query(`UPDATE ${this._t('fleet_waves')} SET state='rolling', updated_at=NOW() WHERE id=$1`, [waveId]);
      }

      let allSoaked = true;
      let anySoaking = false;
      for (const t of batchTargets) {
        const status = await this.statusOne(t.installation_id, client);
        const failed = status.healthStatus === 'unhealthy' || Boolean(status.blockedReason) || status.drift === 'recalled';
        if (failed) {
          const reason = `batch_${activeBatch}_failure:${t.installation_id}:${status.blockedReason ?? status.healthStatus}`;
          await client.query(
            `UPDATE ${this._t('fleet_wave_targets')} SET state='failed', detail=$1, updated_at=NOW() WHERE wave_id=$2 AND installation_id=$3`,
            [reason, waveId, t.installation_id],
          );
          await client.query(`UPDATE ${this._t('fleet_waves')} SET state='halted', halt_reason=$1, updated_at=NOW() WHERE id=$2`, [reason, waveId]);
          if (!status.paused) {
            await client.query(
              `UPDATE ${this._t('fleet_installations')} SET paused=TRUE, pause_reason=$1, updated_at=NOW() WHERE installation_id=$2`,
              [`wave_halted: ${reason}`, t.installation_id],
            );
          }
          await this._emitEvent(client, events, '__wave__', 'wave_auto_halted', { id: waveId, batch: activeBatch, installationId: t.installation_id, reason }, 'reconciler');
          if (activeBatch === 0 && w.auto_recall_on_canary_failure) {
            await client.query(
              `INSERT INTO ${this._t('fleet_recalls')} (archive_digest, solution, solution_version, reason, recalled_at, cleared_at)
               VALUES ($1,$2,$3,$4,NOW(),NULL)
               ON CONFLICT (archive_digest) DO UPDATE SET reason=EXCLUDED.reason, recalled_at=NOW(), cleared_at=NULL`,
              [w.archive_digest, w.solution, w.solution_version, `canary_auto_recall: ${reason}`],
            );
            await this._emitEvent(client, events, '__catalog__', 'canary_auto_recalled', { waveId, archiveDigest: w.archive_digest, reason }, 'reconciler');
          }
          return;
        }
        const reached =
          status.actual?.archiveDigest === w.archive_digest &&
          status.healthStatus === 'healthy' &&
          Boolean(status.lastVerifiedAt);
        if (!reached) {
          if (t.healthy_since_ms) {
            await client.query(
              `UPDATE ${this._t('fleet_wave_targets')} SET state='rolling', healthy_since_ms=NULL, updated_at=NOW() WHERE wave_id=$1 AND installation_id=$2`,
              [waveId, t.installation_id],
            );
          }
          allSoaked = false;
          continue;
        }
        const verifiedAtMs = Date.parse(status.lastVerifiedAt);
        const healthySinceMs = t.healthy_since_ms ? Number(t.healthy_since_ms) : (!Number.isNaN(verifiedAtMs) ? verifiedAtMs : nowMs);
        if (!t.healthy_since_ms) {
          await client.query(
            `UPDATE ${this._t('fleet_wave_targets')} SET state='soaking', healthy_since_ms=$1, updated_at=NOW() WHERE wave_id=$2 AND installation_id=$3`,
            [healthySinceMs, waveId, t.installation_id],
          );
        }
        anySoaking = true;
        if ((nowMs - healthySinceMs) / 1000 >= w.soak_seconds) {
          await client.query(
            `UPDATE ${this._t('fleet_wave_targets')} SET state='completed', updated_at=NOW() WHERE wave_id=$1 AND installation_id=$2`,
            [waveId, t.installation_id],
          );
        } else {
          allSoaked = false;
        }
      }

      if (allSoaked) {
        if (activeBatch >= maxBatch) {
          await client.query(`UPDATE ${this._t('fleet_waves')} SET state='completed', updated_at=NOW() WHERE id=$1`, [waveId]);
          await this._emitEvent(client, events, '__wave__', 'wave_completed', { id: waveId, archiveDigest: w.archive_digest }, 'reconciler');
        } else {
          const nextBatch = activeBatch + 1;
          const nextTargets = targets.filter(t => t.batch_index === nextBatch);
          for (const nt of nextTargets) {
            await client.query(
              `UPDATE ${this._t('fleet_installations')} SET desired_solution_version=$1, desired_archive_digest=$2, updated_at=NOW() WHERE installation_id=$3`,
              [w.solution_version, w.archive_digest, nt.installation_id],
            );
            await client.query(
              `UPDATE ${this._t('fleet_wave_targets')} SET state='rolling', updated_at=NOW() WHERE wave_id=$1 AND installation_id=$2`,
              [waveId, nt.installation_id],
            );
          }
          await client.query(`UPDATE ${this._t('fleet_waves')} SET current_batch=$1, state='rolling', updated_at=NOW() WHERE id=$2`, [nextBatch, waveId]);
          await this._emitEvent(client, events, '__wave__', 'wave_batch_promoted', { id: waveId, nextBatch, targets: nextTargets.map(n => n.installation_id) }, 'reconciler');
        }
      } else if (anySoaking) {
        await client.query(`UPDATE ${this._t('fleet_waves')} SET state='soaking', updated_at=NOW() WHERE id=$1`, [waveId]);
      }
    });
    return this.getWave(waveId);
  }

  async setChannelRule({ solution, fromChannel, toChannel, minHealthyInstallations = 1, soakSeconds = 300, enabled = true }) {
    requireId(solution, 'solution');
    const from = requireChannel(fromChannel);
    const to = requireChannel(toChannel);
    if (CHANNEL_ORDER[to] <= CHANNEL_ORDER[from]) throw new Error(`toChannel (${to}) must be higher than fromChannel (${from})`);
    const minHealthy = Math.max(1, Number(minHealthyInstallations));
    const soak = Math.max(0, Number(soakSeconds));
    const id = randomUUID();
    return this._withTx(async (client, events) => {
      const res = await client.query(
        `INSERT INTO ${this._t('fleet_channel_rules')} (id, solution, from_channel, to_channel, min_healthy_installations, soak_seconds, enabled)
         VALUES ($1,$2,$3,$4,$5,$6,$7)
         ON CONFLICT (solution, from_channel, to_channel) DO UPDATE SET
           min_healthy_installations = EXCLUDED.min_healthy_installations,
           soak_seconds = EXCLUDED.soak_seconds,
           enabled = EXCLUDED.enabled
         RETURNING *`,
        [id, solution, from, to, minHealthy, soak, Boolean(enabled)],
      );
      const row = res.rows[0];
      await this._emitEvent(client, events, '__catalog__', 'channel_rule_saved', {
        id: row.id, solution, fromChannel: from, toChannel: to, minHealthyInstallations: minHealthy, soakSeconds: soak, enabled: Boolean(enabled),
      }, 'operator');
      return {
        id: row.id, solution: row.solution, fromChannel: row.from_channel, toChannel: row.to_channel,
        minHealthyInstallations: row.min_healthy_installations, soakSeconds: row.soak_seconds,
        enabled: Boolean(row.enabled), createdAt: new Date(row.created_at).toISOString(),
      };
    });
  }

  async listChannelRules({ enabledOnly = false } = {}) {
    const sql = enabledOnly
      ? `SELECT * FROM ${this._t('fleet_channel_rules')} WHERE enabled=TRUE ORDER BY solution, from_channel`
      : `SELECT * FROM ${this._t('fleet_channel_rules')} ORDER BY solution, from_channel`;
    const res = await this.pool.query(sql);
    return res.rows.map(row => ({
      id: row.id, solution: row.solution, fromChannel: row.from_channel, toChannel: row.to_channel,
      minHealthyInstallations: row.min_healthy_installations, soakSeconds: row.soak_seconds,
      enabled: Boolean(row.enabled), createdAt: new Date(row.created_at).toISOString(),
    }));
  }

  async deleteChannelRule(id) {
    const res = await this.pool.query(`DELETE FROM ${this._t('fleet_channel_rules')} WHERE id=$1`, [id]);
    if (res.rowCount === 0) throw new Error(`Unknown channel rule: ${id}`);
    return { id, deleted: true };
  }

  async promoteReleaseChannel(archiveDigest, toChannel, { reason = 'operator_promotion' } = {}) {
    requireDigest(archiveDigest);
    const target = requireChannel(toChannel);
    await this._withTx(async (client, events) => {
      const ex = (await client.query(`SELECT * FROM ${this._t('fleet_releases')} WHERE archive_digest=$1 FOR UPDATE`, [archiveDigest])).rows[0];
      if (!ex) throw new Error(`Unknown release: ${archiveDigest}`);
      const recall = await this._getActiveRecall(archiveDigest, client);
      if (recall) throw new Error(`Cannot promote recalled release ${archiveDigest} (${recall.reason})`);
      if (CHANNEL_ORDER[target] <= CHANNEL_ORDER[ex.channel]) {
        throw new Error(`Target channel ${target} is not higher than current channel ${ex.channel}`);
      }
      await client.query(`UPDATE ${this._t('fleet_releases')} SET channel=$1 WHERE archive_digest=$2`, [target, archiveDigest]);
      await this._emitEvent(client, events, '__catalog__', 'channel_auto_promoted', {
        archiveDigest, solution: ex.solution, solutionVersion: ex.solution_version, fromChannel: ex.channel, toChannel: target, reason,
      }, 'reconciler');
    });
    return this.getRelease(archiveDigest);
  }

  async getContinuousHealthySinceMs(installationId, archiveDigest) {
    const res = await this.pool.query(
      `SELECT reported_at_ms, actual_json, health_status, last_verified_at, blocked_reason FROM ${this._t('fleet_reports')}
       WHERE installation_id=$1 ORDER BY reported_at_ms DESC, received_at DESC LIMIT 50`,
      [installationId],
    );
    let earliest = null;
    for (const r of res.rows) {
      const actual = parseMaybeJson(r.actual_json, {});
      if (actual.archiveDigest === archiveDigest && r.health_status === 'healthy' && Boolean(r.last_verified_at) && !r.blocked_reason) {
        earliest = Number(r.reported_at_ms);
      } else break;
    }
    return earliest;
  }

  async recordStaleObservation(installationId, ageSeconds, timeoutSeconds) {
    return this._withTx(async (client, events) => {
      const res = await client.query(`SELECT stale_notified_at FROM ${this._t('fleet_installations')} WHERE installation_id=$1 FOR UPDATE`, [installationId]);
      if (!res.rows[0] || res.rows[0].stale_notified_at) return false;
      await client.query(`UPDATE ${this._t('fleet_installations')} SET stale_notified_at=NOW() WHERE installation_id=$1`, [installationId]);
      await this._emitEvent(client, events, installationId, 'spoke_stale', { ageSeconds, timeoutSeconds }, 'reconciler');
      return true;
    });
  }

  async expirePendingChangeRequests(nowDate = new Date()) {
    const nowMs = nowDate instanceof Date ? nowDate.getTime() : Date.parse(nowDate);
    return this._withTx(async (client, events) => {
      const res = await client.query(
        `SELECT id, installation_id, expires_at FROM ${this._t('fleet_change_requests')} WHERE state='pending' AND expires_at IS NOT NULL FOR UPDATE`,
      );
      const expired = [];
      for (const cr of res.rows) {
        if (Date.parse(cr.expires_at) <= nowMs) {
          await client.query(`UPDATE ${this._t('fleet_change_requests')} SET state='expired', updated_at=NOW() WHERE id=$1`, [cr.id]);
          await this._emitEvent(client, events, cr.installation_id, 'change_request_expired', { id: cr.id, expiresAt: new Date(cr.expires_at).toISOString() }, 'reconciler');
          expired.push(cr.id);
        }
      }
      return expired;
    });
  }

  // --- Status & Audit Views ---

  async statusOne(installationId, client = this.pool) {
    const instRes = await client.query(`SELECT * FROM ${this._t('fleet_installations')} WHERE installation_id=$1`, [installationId]);
    const inst = instRes.rows[0];
    if (!inst) throw new Error(`Unknown installation: ${installationId}`);
    const latestRes = await client.query(
      `SELECT * FROM ${this._t('fleet_reports')} WHERE installation_id=$1 ORDER BY reported_at_ms DESC, received_at DESC LIMIT 1`,
      [installationId],
    );
    const latest = latestRes.rows[0] ?? null;
    const recalls = await this._activeRecallsSet(client);
    const desiredRecall = inst.desired_archive_digest ? await this._getActiveRecall(inst.desired_archive_digest, client) : null;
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
      actual: latest ? parseMaybeJson(latest.actual_json, null) : null,
      healthStatus: latest ? latest.health_status : 'unknown',
      lastReportedAt: latest ? new Date(latest.reported_at).toISOString() : null,
      lastHeartbeatAt: latest ? new Date(latest.reported_at).toISOString() : null,
      lastVerifiedAt: latest?.last_verified_at ? new Date(latest.last_verified_at).toISOString() : null,
      lastSuccessfulProbeAt: latest?.last_verified_at ? new Date(latest.last_verified_at).toISOString() : null,
      blockedReason: latest ? latest.blocked_reason : null,
      signatureVerified: latest ? Boolean(latest.signature_valid) : false,
      paused: Boolean(inst.paused),
      pauseReason: inst.pause_reason,
      autoPauseOnUnhealthy: Boolean(inst.auto_pause_on_unhealthy),
      requireApproval: Boolean(inst.require_approval),
      minApprovals: inst.min_approvals ?? 1,
      maintenanceWindow: parseMaybeJson(inst.maintenance_window_json, null),
      components: parseMaybeJson(inst.components_json, null),
      heartbeatTimeoutSeconds: inst.heartbeat_timeout_seconds ?? null,
      staleNotifiedAt: inst.stale_notified_at ? new Date(inst.stale_notified_at).toISOString() : null,
      spokeKeyRotationInProgress: Boolean(inst.secondary_public_key_pem),
      drift: computeDrift(inst, latest, recalls),
    };
  }

  async status(filter = {}) {
    const clauses = [];
    const params = [];
    if (filter.customer) { params.push(filter.customer); clauses.push(`customer=$${params.length}`); }
    if (filter.channel) { params.push(filter.channel); clauses.push(`channel=$${params.length}`); }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const res = await this.pool.query(
      `SELECT installation_id FROM ${this._t('fleet_installations')} ${where} ORDER BY customer, stage, installation_id`,
      params,
    );
    const out = [];
    for (const r of res.rows) out.push(await this.statusOne(r.installation_id));
    return out;
  }

  async history(installationId) {
    requireId(installationId, 'installationId');
    const res = await this.pool.query(
      `SELECT seq, installation_id, kind, detail, actor, event_hash, at FROM ${this._t('fleet_events')} WHERE installation_id=$1 ORDER BY seq ASC`,
      [installationId],
    );
    return res.rows.map(r => ({
      seq: Number(r.seq),
      installationId: r.installation_id,
      kind: r.kind,
      detail: parseMaybeJson(r.detail, null),
      actor: r.actor ?? 'system',
      eventHash: r.event_hash ?? null,
      at: new Date(r.at).toISOString(),
    }));
  }

  async listEvents({ installationId = null, limit = 100 } = {}) {
    const cap = Math.max(1, Math.min(500, Number(limit) || 100));
    const res = installationId
      ? await this.pool.query(
        `SELECT seq, installation_id, kind, detail, actor, event_hash, at FROM ${this._t('fleet_events')} WHERE installation_id=$1 ORDER BY seq DESC LIMIT $2`,
        [installationId, cap],
      )
      : await this.pool.query(
        `SELECT seq, installation_id, kind, detail, actor, event_hash, at FROM ${this._t('fleet_events')} ORDER BY seq DESC LIMIT $1`,
        [cap],
      );
    return res.rows.map(r => ({
      seq: Number(r.seq),
      installationId: r.installation_id,
      kind: r.kind,
      detail: parseMaybeJson(r.detail, null),
      actor: r.actor ?? 'system',
      eventHash: r.event_hash ?? null,
      at: new Date(r.at).toISOString(),
    }));
  }
}
