#!/usr/bin/env node
import { assertHeldPreparedRecovery, assertOrdinaryResume, assertPreparedRelease, assertPreparedResume, assertPreparedUnlock,
  preparedRecoveryHold, preparedResumeAuthorization, preparedResumeRequest, requireNamedPreparedActor, recoveryFingerprint,
  samePreparedUnlock, successorTarget, validatePreparedForward, validatePreparedRecovery, validatePreparedRejection, validatePreparedUnlock } from './prepared-recovery.mjs';
import { isNamedApprovalActor } from './auth.mjs';
// Hub Fleet Registry for multi-customer MDN Apollo control plane (D1–v0.8).
// Tracks desired vs actual versions, multi-product release catalog (including MDN-Agents & OCI images)
// & Ed25519 signatures, recall blocklists, release channels, compatibility & dependency solving,
// maintenance windows, release freezes, multi-approver change requests, health auto-pause, and autonomous waves.
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { canonicalJson, reportDigest, validateFleetReport, verifyFleetReportSignature } from './fleet-report.mjs';
import {
  evaluateCanarySlo,
  formatRollingDigestMetricsRow,
  mergeRollingDigestMetrics,
  validateHealthMetrics,
  validateSloPolicy,
} from './canary-slo.mjs';
import {
  assertExpectedCandidateDigestPrecondition,
  assertImmutableReleaseMetadata,
  CHANNEL_ORDER,
  computeAuditEventHash,
  computeDrift,
  DEFAULT_APOLLO_VERSION,
  evaluateCompatibility,
  extractExpectedCandidateDigest,
  freezeTargetFromEntry,
  inspectReleaseArchiveProvenanceSync,
  normalizeReleaseRegistrationInput,
  optionalDigest,
  optionalIsoTimestamp,
  requireChannel,
  requireDigest,
  requireId,
  requireSpokeSignatureError,
  resolveActiveEvolveReadback,
  resolveApolloVersion,
  resolveInstalledAgentsVersion,
  resolveInstalledFoundryVersion,
  resolveInstalledNodeVersion,
  resolveInstalledPostgresVersion,
  validateEncryptionPublicKeyPem,
  validateFreezeScope,
  verifyAuditRows,
} from './fleet-store.mjs';
import {
  isFreezeActiveFor,
  isWithinMaintenanceWindow,
  isWithinSuppressionWindow,
  validateMaintenanceWindow,
  validateSuppressionWindow,
} from './governance.mjs';
import {
  computeEffectiveConfigDigest,
  decryptSecretAtRest,
  diffEntityConfigAndSecrets,
  encryptSecretAtRest,
  requireSecretName,
  sealSecretEnvelope,
  SECRET_ENVELOPE_FORMAT,
  SecretVaultError,
  validateSecretRefs,
} from './secrets-vault.mjs';
import { compareSemver, parseSemver, satisfiesRange } from './semver.mjs';
import { computePlanDigest, defaultMigrationMode, PRODUCT_KINDS, solveJointEntityPlan, solveUpgradePlan } from './solver.mjs';
import {
  checkPlatformBaseline,
  evaluateAcceptanceSubmission,
  planPlatformHotUpgrade,
  promotionGateForRule,
  validateBusinessGate,
  validatePlatformBaseline,
  verifyStoredPromotion,
} from './platform-baseline.mjs';

export { CHANNEL_ORDER };

function openFleetDb(dbPath) {
  if (!dbPath || !isAbsolute(dbPath)) throw new Error('Fleet registry database path must be absolute');
  const db = new DatabaseSync(dbPath);
  db.exec(`PRAGMA journal_mode=WAL;
    PRAGMA synchronous=NORMAL;
    PRAGMA busy_timeout=5000;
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
      continuous_healthy_digest TEXT,
      continuous_healthy_since_ms INTEGER,
      last_heartbeat_at TEXT,
      last_heartbeat_at_ms INTEGER,
      last_audit_event_at_ms INTEGER,
      failed_target_digest TEXT,
      resume_generation INTEGER NOT NULL DEFAULT 0,
      cleared_failed_target_digest TEXT,
      suppression_windows_json TEXT,
      auto_track_channel INTEGER NOT NULL DEFAULT 0,
      business_gate_json TEXT,
      encryption_public_key_pem TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS fleet_entities (
      installation_id TEXT NOT NULL REFERENCES fleet_installations(installation_id) ON DELETE CASCADE,
      entity_id TEXT NOT NULL,
      product TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'solution',
      channel TEXT NOT NULL DEFAULT 'release',
      desired_version TEXT,
      desired_digest TEXT,
      config_overrides_json TEXT,
      config_digest TEXT,
      secret_refs_json TEXT,
      effective_config_digest TEXT,
      auto_track_channel INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (installation_id, entity_id)
    );
    CREATE INDEX IF NOT EXISTS fleet_entities_inst_idx ON fleet_entities(installation_id);
    CREATE TABLE IF NOT EXISTS fleet_secrets (
      installation_id TEXT NOT NULL,
      entity_id TEXT NOT NULL,
      secret_name TEXT NOT NULL,
      current_version INTEGER NOT NULL DEFAULT 1,
      description TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      deleted_at TEXT,
      PRIMARY KEY (installation_id, entity_id, secret_name),
      FOREIGN KEY (installation_id, entity_id) REFERENCES fleet_entities(installation_id, entity_id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS fleet_secret_versions (
      installation_id TEXT NOT NULL,
      entity_id TEXT NOT NULL,
      secret_name TEXT NOT NULL,
      version INTEGER NOT NULL,
      format TEXT NOT NULL,
      salt TEXT NOT NULL,
      iv TEXT NOT NULL,
      auth_tag TEXT NOT NULL,
      ciphertext TEXT NOT NULL,
      plaintext_sha256 TEXT NOT NULL,
      created_by TEXT NOT NULL DEFAULT 'operator',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (installation_id, entity_id, secret_name, version),
      FOREIGN KEY (installation_id, entity_id, secret_name) REFERENCES fleet_secrets(installation_id, entity_id, secret_name) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS fleet_secrets_inst_idx ON fleet_secrets(installation_id, entity_id);
    CREATE TABLE IF NOT EXISTS fleet_reports (
      id TEXT PRIMARY KEY,
      installation_id TEXT NOT NULL REFERENCES fleet_installations(installation_id) ON DELETE CASCADE,
      reported_at TEXT NOT NULL,
      reported_at_ms INTEGER NOT NULL,
      actual_json TEXT NOT NULL,
      health_status TEXT NOT NULL,
      last_verified_at TEXT,
      blocked_reason TEXT,
      health_checks_json TEXT,
      health_metrics_json TEXT,
      report_digest TEXT NOT NULL,
      signature_valid INTEGER NOT NULL,
      received_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS fleet_reports_latest ON fleet_reports(installation_id, reported_at_ms DESC, received_at DESC);
    CREATE TABLE IF NOT EXISTS fleet_digest_metrics (
      installation_id TEXT NOT NULL REFERENCES fleet_installations(installation_id) ON DELETE CASCADE,
      archive_digest TEXT NOT NULL,
      sample_count INTEGER NOT NULL DEFAULT 0,
      error_rate_sum REAL NOT NULL DEFAULT 0,
      error_rate_max REAL,
      error_rate_count INTEGER NOT NULL DEFAULT 0,
      latency_p95_sum REAL NOT NULL DEFAULT 0,
      latency_p95_max REAL,
      latency_p95_count INTEGER NOT NULL DEFAULT 0,
      latency_p99_sum REAL NOT NULL DEFAULT 0,
      latency_p99_max REAL,
      latency_p99_count INTEGER NOT NULL DEFAULT 0,
      throughput_rps_sum REAL NOT NULL DEFAULT 0,
      throughput_rps_count INTEGER NOT NULL DEFAULT 0,
      memory_mb_sum REAL NOT NULL DEFAULT 0,
      memory_mb_max REAL,
      memory_mb_count INTEGER NOT NULL DEFAULT 0,
      cpu_pct_sum REAL NOT NULL DEFAULT 0,
      cpu_pct_max REAL,
      cpu_pct_count INTEGER NOT NULL DEFAULT 0,
      latest_metrics_json TEXT,
      first_reported_at TEXT,
      last_reported_at TEXT,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (installation_id, archive_digest)
    );
    CREATE INDEX IF NOT EXISTS fleet_digest_metrics_digest_idx ON fleet_digest_metrics(archive_digest);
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
      oci_image TEXT,
      evolve_provenance_json TEXT,
      sealed INTEGER NOT NULL DEFAULT 0,
      sealed_metadata_json TEXT,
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
      expected_candidate_digest TEXT,
      channel TEXT,
      stage TEXT,
      batch_sizes_json TEXT NOT NULL,
      soak_seconds INTEGER NOT NULL DEFAULT 300,
      auto_recall_on_canary_failure INTEGER NOT NULL DEFAULT 1,
      current_batch INTEGER NOT NULL DEFAULT 0,
      state TEXT NOT NULL DEFAULT 'pending',
      halt_reason TEXT,
      slo_policy_json TEXT,
      slo_evaluation_json TEXT,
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
      previous_desired_version TEXT,
      previous_desired_archive_digest TEXT,
      previous_desired_oci_image TEXT,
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
      business_gate_json TEXT,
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
    );
    CREATE TABLE IF NOT EXISTS fleet_platform_baselines (
      baseline_id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      stage TEXT NOT NULL DEFAULT 'production',
      channel TEXT NOT NULL DEFAULT 'release',
      baseline_digest TEXT NOT NULL,
      manifest_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'registered',
      actor TEXT NOT NULL DEFAULT 'operator',
      latest_acceptance_id TEXT,
      readback_watermark_ms INTEGER,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS fleet_platform_acceptances (
      id TEXT PRIMARY KEY,
      baseline_id TEXT NOT NULL REFERENCES fleet_platform_baselines(baseline_id) ON DELETE CASCADE,
      baseline_digest TEXT NOT NULL,
      acceptance_digest TEXT NOT NULL,
      scope TEXT NOT NULL DEFAULT 'production_isolated_acceptance',
      acceptance_json TEXT NOT NULL,
      actor TEXT NOT NULL DEFAULT 'operator',
      recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );`);

  // Non-destructive upgrade for pre-existing Apollo SQLite databases.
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
  if (!instCols.has('continuous_healthy_digest')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN continuous_healthy_digest TEXT');
  }
  if (!instCols.has('continuous_healthy_since_ms')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN continuous_healthy_since_ms INTEGER');
  }
  if (!instCols.has('last_heartbeat_at')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN last_heartbeat_at TEXT');
  }
  if (!instCols.has('last_heartbeat_at_ms')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN last_heartbeat_at_ms INTEGER');
  }
  if (!instCols.has('last_audit_event_at_ms')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN last_audit_event_at_ms INTEGER');
  }
  if (!instCols.has('failed_target_digest')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN failed_target_digest TEXT');
  }
  if (!instCols.has('resume_generation')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN resume_generation INTEGER NOT NULL DEFAULT 0');
  }
  if (!instCols.has('cleared_failed_target_digest')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN cleared_failed_target_digest TEXT');
  }
  if (!instCols.has('suppression_windows_json')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN suppression_windows_json TEXT');
  }
  if (!instCols.has('auto_track_channel')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN auto_track_channel INTEGER NOT NULL DEFAULT 0');
  }
  if (!instCols.has('business_gate_json')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN business_gate_json TEXT');
  }
  if (!instCols.has('encryption_public_key_pem')) {
    db.exec('ALTER TABLE fleet_installations ADD COLUMN encryption_public_key_pem TEXT');
  }

  const entCols = new Set(db.prepare('PRAGMA table_info(fleet_entities)').all().map(col => col.name));
  if (!entCols.has('secret_refs_json')) {
    db.exec('ALTER TABLE fleet_entities ADD COLUMN secret_refs_json TEXT');
  }
  if (!entCols.has('effective_config_digest')) {
    db.exec('ALTER TABLE fleet_entities ADD COLUMN effective_config_digest TEXT');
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
  if (!relCols.has('oci_image')) {
    db.exec('ALTER TABLE fleet_releases ADD COLUMN oci_image TEXT');
  }
  if (!relCols.has('evolve_provenance_json')) {
    db.exec('ALTER TABLE fleet_releases ADD COLUMN evolve_provenance_json TEXT');
  }
  if (!relCols.has('sealed')) {
    db.exec('ALTER TABLE fleet_releases ADD COLUMN sealed INTEGER NOT NULL DEFAULT 0');
  }
  if (!relCols.has('sealed_metadata_json')) {
    db.exec('ALTER TABLE fleet_releases ADD COLUMN sealed_metadata_json TEXT');
  }

  const ruleCols = new Set(db.prepare('PRAGMA table_info(fleet_channel_rules)').all().map(col => col.name));
  if (!ruleCols.has('business_gate_json')) {
    db.exec('ALTER TABLE fleet_channel_rules ADD COLUMN business_gate_json TEXT');
  }

  const pbCols = new Set(db.prepare('PRAGMA table_info(fleet_platform_baselines)').all().map(col => col.name));
  if (!pbCols.has('latest_acceptance_id')) {
    db.exec('ALTER TABLE fleet_platform_baselines ADD COLUMN latest_acceptance_id TEXT');
  }
  if (!pbCols.has('readback_watermark_ms')) {
    // Pre-watermark stores cannot reconstruct rejected observations. Keep
    // history but require a new readback before authorizing promotion.
    transaction(db, () => db.exec(`
      ALTER TABLE fleet_platform_baselines ADD COLUMN readback_watermark_ms INTEGER;
      UPDATE fleet_platform_baselines SET readback_watermark_ms=CAST(unixepoch('subsec') * 1000 AS INTEGER),
        latest_acceptance_id=NULL, status='registered';
    `));
  }

  const waveCols = new Set(db.prepare('PRAGMA table_info(fleet_waves)').all().map(col => col.name));
  if (!waveCols.has('expected_candidate_digest')) {
    db.exec('ALTER TABLE fleet_waves ADD COLUMN expected_candidate_digest TEXT');
  }
  if (!waveCols.has('slo_policy_json')) {
    db.exec('ALTER TABLE fleet_waves ADD COLUMN slo_policy_json TEXT');
  }
  if (!waveCols.has('slo_evaluation_json')) {
    db.exec('ALTER TABLE fleet_waves ADD COLUMN slo_evaluation_json TEXT');
  }

  const repCols = new Set(db.prepare('PRAGMA table_info(fleet_reports)').all().map(col => col.name));
  if (!repCols.has('health_checks_json')) {
    db.exec('ALTER TABLE fleet_reports ADD COLUMN health_checks_json TEXT');
  }
  if (!repCols.has('health_metrics_json')) {
    db.exec('ALTER TABLE fleet_reports ADD COLUMN health_metrics_json TEXT');
  }

  const wtCols = new Set(db.prepare('PRAGMA table_info(fleet_wave_targets)').all().map(col => col.name));
  if (!wtCols.has('previous_desired_version')) {
    db.exec('ALTER TABLE fleet_wave_targets ADD COLUMN previous_desired_version TEXT');
  }
  if (!wtCols.has('previous_desired_archive_digest')) {
    db.exec('ALTER TABLE fleet_wave_targets ADD COLUMN previous_desired_archive_digest TEXT');
  }
  if (!wtCols.has('previous_desired_oci_image')) {
    db.exec('ALTER TABLE fleet_wave_targets ADD COLUMN previous_desired_oci_image TEXT');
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

export class FleetRegistry {
  constructor(dbPath, options = {}) {
    this.db = openFleetDb(dbPath);
    this.publisherPublicKeys = options.publisherPublicKeys ?? null;
    this.requireSignature = Boolean(options.requireSignature);
    this.onEvent = typeof options.onEvent === 'function' ? options.onEvent : null;
    this.nowFn = typeof options.nowFn === 'function' ? options.nowFn : () => new Date();
    this.apolloVersion = options.apolloVersion ?? DEFAULT_APOLLO_VERSION;
    this.vaultKek = options.vaultKek !== undefined ? options.vaultKek : (process.env.APOLLO_VAULT_KEK ?? null);
    this.spokeSecretKek = options.spokeSecretKek !== undefined ? options.spokeSecretKek : (process.env.APOLLO_SPOKE_SECRET_KEK ?? null);
    this.allowLoopbackWebhooks = Boolean(options.allowLoopbackWebhooks);
    const rawCheckpoint = options.heartbeatAuditCheckpointMs ?? process.env.APOLLO_HEARTBEAT_AUDIT_CHECKPOINT_MS;
    this.heartbeatAuditCheckpointMs = rawCheckpoint !== undefined && rawCheckpoint !== null && rawCheckpoint !== ''
      ? Math.max(0, Number(rawCheckpoint) || 0)
      : 3_600_000;
    const rawMaxReports = options.maxReportsPerInstallation ?? process.env.APOLLO_MAX_REPORTS_PER_INSTALLATION;
    this.maxReportsPerInstallation = rawMaxReports !== undefined && rawMaxReports !== null && rawMaxReports !== ''
      ? Math.max(0, Number(rawMaxReports) || 0)
      : 200;
    const rawRetention = options.reportRetentionMs ?? process.env.APOLLO_REPORT_RETENTION_MS;
    this.reportRetentionMs = rawRetention !== undefined && rawRetention !== null && rawRetention !== ''
      ? Math.max(0, Number(rawRetention) || 0)
      : 0;
    this._auditCheckpoint = null;
    this._auditRowsHashed = 0;
    this._pendingTxEvents = null;
  }

  _transaction(fn, lease) {
    // BEGIN IMMEDIATE prevents takeover until the write and this final check commit.
    if (lease) {
      const write = fn;
      fn = () => {
        lease.check();
        const result = write();
        lease.assertCurrent(this.db.prepare(
          "SELECT holder_id, expires_at_ms FROM fleet_hub_leases WHERE lease_key='reconciler'",
        ).get());
        return result;
      };
    }
    if (this._pendingTxEvents !== null) {
      return fn();
    }
    const buffered = [];
    this._pendingTxEvents = buffered;
    let result;
    try {
      result = transaction(this.db, fn);
    } catch (error) {
      this._pendingTxEvents = null;
      throw error;
    }
    this._pendingTxEvents = null;
    if (this.onEvent) {
      for (const ev of buffered) {
        try {
          this.onEvent(ev);
        } catch {
          // Non-fatal listener error
        }
      }
    }
    return result;
  }

  ping() {
    this.db.prepare('SELECT 1 AS ok').get();
    return true;
  }

  close() {
    this.db.close();
  }

  _emitEvent(installationId, kind, detailObj = {}, actor = 'system') {
    const detail = detailObj ?? {};
    const detailJson = JSON.stringify(detail);
    const prev = this.db.prepare('SELECT event_hash FROM fleet_events WHERE event_hash IS NOT NULL ORDER BY seq DESC LIMIT 1').get();
    const prevHash = prev?.event_hash ?? 'GENESIS';
    const eventHash = computeAuditEventHash({ prevHash, installationId, kind, detail, actor });
    const info = this.db.prepare(
      'INSERT INTO fleet_events(installation_id, kind, detail, actor, prev_hash, event_hash) VALUES (?, ?, ?, ?, ?, ?)',
    ).run(installationId, kind, detailJson, actor, prevHash, eventHash);
    const seq = Number(info.lastInsertRowid);
    const event = {
      seq,
      installationId,
      kind,
      detail,
      actor,
      prevHash,
      eventHash,
      at: new Date().toISOString(),
    };
    if (this._pendingTxEvents !== null) {
      this._pendingTxEvents.push(event);
    } else if (this.onEvent) {
      try {
        this.onEvent(event);
      } catch {
        // Non-fatal listener error
      }
    }
    return event;
  }

  // --- Publisher Keyring & Rotation ---

  addPublisherKey({ keyId, publicKeyPem, status = 'active', actor = 'admin' }) {
    requireId(keyId, 'keyId');
    if (typeof publicKeyPem !== 'string' || !publicKeyPem.includes('BEGIN PUBLIC KEY')) {
      throw new Error('Invalid Ed25519 SPKI publicKeyPem');
    }
    if (!['active', 'verify_only'].includes(status)) {
      throw new Error(`Invalid publisher key status: ${status}`);
    }
    return this._transaction(() => {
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
    return this._transaction(() => {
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

  // --- Alerting Webhooks ---

  registerWebhook({ url, events = ['*'], secret, enabled = true, actor = 'admin' }) {
    if (typeof url !== 'string' || !url.trim()) throw new Error('Webhook requires url');
    if (typeof secret !== 'string' || secret.length < 12) throw new Error('Webhook requires secret (>=12 chars)');
    if (!Array.isArray(events) || events.length === 0) throw new Error('Webhook requires non-empty events array');
    const id = randomUUID();
    return this._transaction(() => {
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
    return this._transaction(() => {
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

  // --- Tamper-Evident Audit Chain Verification & Export (Incremental O(Δ) Checkpoint) ---

  verifyAuditChain({ full = false } = {}) {
    const cp = !full ? this._auditCheckpoint : null;
    if (cp && cp.lastSeq > 0) {
      const deltaRows = this.db.prepare(
        'SELECT seq, installation_id, kind, detail, actor, prev_hash, event_hash FROM fleet_events WHERE event_hash IS NOT NULL AND seq >= ? ORDER BY seq ASC',
      ).all(cp.lastSeq);
      const anchor = deltaRows[0];
      if (
        anchor &&
        Number(anchor.seq) === cp.lastSeq &&
        anchor.event_hash === cp.headHash &&
        anchor.prev_hash === cp.lastPrevHash
      ) {
        const tailRows = deltaRows.slice(1);
        this._auditRowsHashed += tailRows.length;
        if (tailRows.length === 0) {
          return { valid: true, checked: cp.checkedCount, headHash: cp.headHash };
        }
        const deltaRes = verifyAuditRows(tailRows, cp.headHash, cp.checkedCount);
        if (!deltaRes.valid) {
          return {
            valid: false,
            checked: deltaRes.checked,
            brokenAtSeq: deltaRes.brokenAtSeq,
            reason: deltaRes.reason,
          };
        }
        this._auditCheckpoint = {
          lastSeq: deltaRes.lastSeq,
          headHash: deltaRes.headHash,
          lastPrevHash: deltaRes.lastPrevHash,
          checkedCount: deltaRes.checked,
        };
        return { valid: true, checked: deltaRes.checked, headHash: deltaRes.headHash };
      }
      // Anchor missing or altered — fall back to full verification from GENESIS.
      this._auditCheckpoint = null;
    }

    const rows = this.db.prepare(
      'SELECT seq, installation_id, kind, detail, actor, prev_hash, event_hash FROM fleet_events WHERE event_hash IS NOT NULL ORDER BY seq ASC',
    ).all();
    this._auditRowsHashed += rows.length;
    const res = verifyAuditRows(rows, 'GENESIS', 0);
    if (!res.valid) {
      this._auditCheckpoint = null;
      return { valid: false, checked: res.checked, brokenAtSeq: res.brokenAtSeq, reason: res.reason };
    }
    if (res.lastSeq > 0) {
      this._auditCheckpoint = {
        lastSeq: res.lastSeq,
        headHash: res.headHash,
        lastPrevHash: res.lastPrevHash,
        checkedCount: res.checked,
      };
    }
    return { valid: true, checked: res.checked, headHash: res.headHash };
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
      chainVerification: this.verifyAuditChain({ full: true }),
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

  _formatRelease(row, recallReasonOverride = undefined) {
    if (!row) return null;
    const recallReason = recallReasonOverride !== undefined
      ? recallReasonOverride
      : (this._getActiveRecall(row.archive_digest)?.reason ?? null);
    const signature = row.signature_json ? JSON.parse(row.signature_json) : null;
    const ociImage = row.oci_image ?? signature?.ociImage ?? null;
    const evolveProvenance = row.evolve_provenance_json
      ? JSON.parse(row.evolve_provenance_json)
      : (signature?.evolve_provenance ?? null);
    const sealedMetadata = row.sealed_metadata_json ? JSON.parse(row.sealed_metadata_json) : null;
    return {
      archiveDigest: row.archive_digest,
      solution: row.solution,
      solutionVersion: row.solution_version,
      kind: row.kind ?? 'solution',
      ociImage,
      channel: row.channel,
      foundryVersion: row.foundry_version,
      dependencies: row.dependencies_json ? JSON.parse(row.dependencies_json) : {},
      compatibility: row.compatibility_json ? JSON.parse(row.compatibility_json) : null,
      migration: row.migration_json ? JSON.parse(row.migration_json) : null,
      evolve_provenance: evolveProvenance,
      signature,
      signed: Boolean(signature?.signature?.value),
      sealed: Boolean(row.sealed || sealedMetadata),
      sealedMetadata,
      registeredAt: row.registered_at,
      recalled: Boolean(recallReason),
      recallReason: recallReason ?? null,
    };
  }

  registerRelease(input) {
    if (input.publisherPublicKeys !== undefined && input.publisherPublicKeys !== null) {
      throw new Error('Untrusted caller publisherPublicKeys override is not permitted; configure publisher keys on FleetRegistry');
    }
    const mustSign = Boolean(this.requireSignature || input.requireSignature);
    const signatureEnvelope = input.signatureEnvelope ?? null;
    let verifierKey = null;
    if (signatureEnvelope) {
      const keyId = signatureEnvelope?.signature?.keyId;
      const revokedReason = this._isPublisherKeyRevoked(keyId);
      if (revokedReason) {
        throw new Error(`Release signature rejected: publisher key ${keyId} is revoked (${revokedReason})`);
      }
      const dbKeyring = this.getActivePublisherKeyring();
      const hasDbKeys = Object.keys(dbKeyring).length > 0;
      verifierKey = hasDbKeys
        ? (dbKeyring[keyId] ? dbKeyring : (typeof this.publisherPublicKeys === 'string' ? this.publisherPublicKeys : dbKeyring))
        : this.publisherPublicKeys;
    }

    const expectedDigestForInspect = signatureEnvelope?.archiveDigest ?? input.archiveDigest ?? null;
    const archiveManifestAttestation = input._verifiedArchiveManifestAttestation
      ?? (input.archivePath && expectedDigestForInspect && !input.sealed
        ? inspectReleaseArchiveProvenanceSync(input.archivePath, expectedDigestForInspect)
        : null);

    const normalized = normalizeReleaseRegistrationInput(input, {
      mustSign,
      verifierKey,
      archiveManifestAttestation,
    });
    const {
      archiveDigest,
      solution,
      solutionVersion,
      kind,
      ociImage,
      channel,
      foundryVersion,
      dependencies,
      compatibility,
      migration,
      evolveProvenance,
      sealed,
      sealedMetadata,
    } = normalized;

    return this._transaction(() => {
      const existing = this.db.prepare('SELECT * FROM fleet_releases WHERE archive_digest=?').get(archiveDigest);
      assertImmutableReleaseMetadata(existing, normalized);
      this.db.prepare(`
        INSERT INTO fleet_releases (
          archive_digest, solution, solution_version, kind, channel, foundry_version,
          dependencies_json, compatibility_json, migration_json, signature_json, oci_image, evolve_provenance_json,
          sealed, sealed_metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(archive_digest) DO UPDATE SET
          signature_json = COALESCE(excluded.signature_json, fleet_releases.signature_json),
          oci_image = COALESCE(excluded.oci_image, fleet_releases.oci_image),
          evolve_provenance_json = COALESCE(excluded.evolve_provenance_json, fleet_releases.evolve_provenance_json),
          sealed = CASE WHEN excluded.sealed = 1 THEN 1 ELSE fleet_releases.sealed END,
          sealed_metadata_json = COALESCE(excluded.sealed_metadata_json, fleet_releases.sealed_metadata_json)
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
        ociImage,
        evolveProvenance ? JSON.stringify(evolveProvenance) : null,
        sealed ? 1 : 0,
        sealedMetadata ? JSON.stringify(sealedMetadata) : null,
      );
      const effectiveChannel = existing ? existing.channel : channel;
      this._emitEvent(
        '__catalog__',
        'release_registered',
        {
          archiveDigest,
          solution,
          solutionVersion,
          kind,
          ...(ociImage ? { ociImage } : {}),
          ...(evolveProvenance ? { evolve_provenance: evolveProvenance } : {}),
          ...(sealed ? { sealed: true } : {}),
          channel: effectiveChannel,
          foundryVersion,
          signed: Boolean(signatureEnvelope),
        },
        input.actor ?? 'operator',
      );
      return this.getRelease(archiveDigest);
    });
  }

  getRelease(archiveDigest) {
    requireDigest(archiveDigest);
    return this._formatRelease(this.db.prepare('SELECT * FROM fleet_releases WHERE archive_digest=?').get(archiveDigest));
  }

  listReleases(filter = {}) {
    let sql = `
      SELECT rel.*, rec.reason AS active_recall_reason
      FROM fleet_releases rel
      LEFT JOIN fleet_recalls rec ON rec.archive_digest = rel.archive_digest AND rec.cleared_at IS NULL
    `;
    const params = [];
    const clauses = [];
    if (filter.solution) {
      clauses.push('rel.solution = ?');
      params.push(filter.solution);
    }
    if (filter.kind) {
      clauses.push('rel.kind = ?');
      params.push(filter.kind);
    }
    if (filter.channel) {
      clauses.push('rel.channel = ?');
      params.push(requireChannel(filter.channel));
    }
    if (clauses.length) sql += ' WHERE ' + clauses.join(' AND ');
    sql += ' ORDER BY rel.registered_at DESC, rel.archive_digest';
    let results = this.db.prepare(sql).all(...params).map(row => this._formatRelease(row, row.active_recall_reason ?? null));
    const candFilter = filter.candidate_digest ?? filter.candidateDigest ?? null;
    const propFilter = filter.proposal_id ?? filter.proposalId ?? null;
    const evalFilter = filter.eval_run_id ?? filter.evalRunId ?? null;
    if (candFilter) results = results.filter(r => r.evolve_provenance?.candidate_digest === candFilter);
    if (propFilter) results = results.filter(r => r.evolve_provenance?.proposal_id === propFilter);
    if (evalFilter) results = results.filter(r => r.evolve_provenance?.eval_run_id === evalFilter);
    return results;
  }

  recallRelease(input) {
    const archiveDigest = requireDigest(input.archiveDigest);
    if (typeof input.reason !== 'string' || !input.reason.trim()) {
      throw new Error('Recall requires a non-empty reason');
    }
    return this._transaction(() => {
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
      this._emitEvent('__catalog__', 'release_recalled', { archiveDigest, solution, solutionVersion, reason: input.reason.trim() }, input.actor ?? 'approver');
      return this._getActiveRecall(archiveDigest);
    });
  }

  clearRecall(archiveDigest, { actor = 'approver' } = {}) {
    requireDigest(archiveDigest);
    return this._transaction(() => {
      const res = this.db.prepare('UPDATE fleet_recalls SET cleared_at=CURRENT_TIMESTAMP WHERE archive_digest=? AND cleared_at IS NULL')
        .run(archiveDigest);
      if (!res.changes) throw new Error(`No active recall for archive digest: ${archiveDigest}`);
      this._emitEvent('__catalog__', 'recall_cleared', { archiveDigest }, actor);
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

  // --- Governance: Maintenance Windows, Suppression Windows, Business Gates, Release Freezes, Change Requests ---

  setMaintenanceWindow(installationId, windowConfig, { actor = 'operator' } = {}) {
    requireId(installationId, 'installationId');
    const validated = windowConfig === null ? null : validateMaintenanceWindow(windowConfig);
    return this._transaction(() => {
      const res = this.db.prepare(`
        UPDATE fleet_installations SET maintenance_window_json=?, updated_at=CURRENT_TIMESTAMP WHERE installation_id=?
      `).run(validated ? JSON.stringify(validated) : null, installationId);
      if (!res.changes) throw new Error(`Unknown installation: ${installationId}`);
      this._emitEvent(installationId, 'window_updated', { window: validated }, actor);
      return this.statusOne(installationId);
    });
  }

  setSuppressionWindows(installationId, windows, { actor = 'operator' } = {}) {
    requireId(installationId, 'installationId');
    let validated = null;
    if (windows !== null && windows !== undefined) {
      if (!Array.isArray(windows)) throw new Error('suppressionWindows must be an array or null');
      validated = windows.map(w => validateSuppressionWindow(w));
    }
    return this._transaction(() => {
      const res = this.db.prepare(`
        UPDATE fleet_installations SET suppression_windows_json=?, updated_at=CURRENT_TIMESTAMP WHERE installation_id=?
      `).run(validated && validated.length > 0 ? JSON.stringify(validated) : null, installationId);
      if (!res.changes) throw new Error(`Unknown installation: ${installationId}`);
      this._emitEvent(installationId, 'suppression_windows_updated', { suppressionWindows: validated ?? [] }, actor);
      return this.statusOne(installationId);
    });
  }

  setBusinessGate(installationId, businessGate, { actor = 'operator' } = {}) {
    requireId(installationId, 'installationId');
    const validated = businessGate === null || businessGate === undefined ? null : validateBusinessGate(businessGate);
    return this._transaction(() => {
      const res = this.db.prepare(`
        UPDATE fleet_installations SET business_gate_json=?, updated_at=CURRENT_TIMESTAMP WHERE installation_id=?
      `).run(validated ? JSON.stringify(validated) : null, installationId);
      if (!res.changes) throw new Error(`Unknown installation: ${installationId}`);
      this._emitEvent(installationId, 'business_gate_updated', { businessGate: validated }, actor);
      return this.statusOne(installationId);
    });
  }

  createFreeze(input) {
    const scope = validateFreezeScope(input.scope ?? 'global');
    if (typeof input.reason !== 'string' || !input.reason.trim()) {
      throw new Error('Freeze requires a non-empty reason');
    }
    const startsAt = optionalIsoTimestamp(input.startsAt, 'startsAt');
    const endsAt = optionalIsoTimestamp(input.endsAt, 'endsAt');
    if (startsAt && endsAt && Date.parse(endsAt) <= Date.parse(startsAt)) {
      const err = new Error('Freeze endsAt must be strictly after startsAt');
      err.statusCode = 400;
      throw err;
    }
    const id = randomUUID();
    const createdBy = input.createdBy ?? 'operator';
    return this._transaction(() => {
      this.db.prepare(`
        INSERT INTO fleet_freezes (id, scope, reason, created_by, starts_at, ends_at, active)
        VALUES (?, ?, ?, ?, ?, ?, 1)
      `).run(id, scope, input.reason.trim(), createdBy, startsAt, endsAt);
      this._emitEvent('__governance__', 'freeze_created', { id, scope, reason: input.reason.trim(), createdBy, startsAt, endsAt }, createdBy);
      return this.listFreezes({ includeInactive: true }).find(f => f.id === id);
    });
  }

  liftFreeze(freezeId, { actor = 'approver' } = {}) {
    if (typeof freezeId !== 'string' || !freezeId.trim()) throw new Error('Invalid freezeId');
    return this._transaction(() => {
      const res = this.db.prepare(`
        UPDATE fleet_freezes SET active=0, lifted_at=CURRENT_TIMESTAMP WHERE id=? AND active=1
      `).run(freezeId);
      if (!res.changes) throw new Error(`No active freeze found with id: ${freezeId}`);
      this._emitEvent('__governance__', 'freeze_lifted', { id: freezeId }, actor);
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

  createChangeRequest(input, lease) {
    const installationId = requireId(input.installationId, 'installationId');
    const planDigest = optionalDigest(input.planDigest, 'planDigest');
    const archiveDigest = input.archiveDigest ? requireDigest(input.archiveDigest) : (planDigest ?? requireDigest(input.archiveDigest));
    if (typeof input.reason !== 'string' || !input.reason.trim()) throw new Error('Change request requires a non-empty reason');
    const requestedBy = requireId(input.requestedBy ?? 'operator', 'requestedBy');
    return this._transaction(() => {
      const inst = this.db.prepare('SELECT * FROM fleet_installations WHERE installation_id=?').get(installationId);
      if (!inst) throw new Error(`Unknown installation: ${installationId}`);
      const recall = this._getActiveRecall(archiveDigest);
      if (recall) throw new Error(`Cannot request change for recalled archive ${archiveDigest} (${recall.reason})`);
      const instMinApprovals = Number(inst.min_approvals ?? 1);
      const requestedMinApprovals = input.minApprovals !== undefined && input.minApprovals !== null
        ? Number(input.minApprovals)
        : 1;
      const minApprovals = Math.max(
        1,
        Number.isFinite(instMinApprovals) ? Math.floor(instMinApprovals) : 1,
        Number.isFinite(requestedMinApprovals) ? Math.floor(requestedMinApprovals) : 1,
      );
      const preventSelf = inst.require_approval
        ? 1
        : (input.preventSelfApproval === undefined ? 1 : (input.preventSelfApproval ? 1 : 0));
      const expiresAt = optionalIsoTimestamp(input.expiresAt, 'expiresAt');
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
    }, lease);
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

  approveChangeRequest(id, { approver, comment = null, now = this.nowFn() }) {
    const actor = requireId(approver, 'approver');
    const nowMs = now instanceof Date ? now.getTime() : Date.parse(now);
    const out = this._transaction(() => {
      const cr = this.db.prepare('SELECT * FROM fleet_change_requests WHERE id=?').get(id);
      if (!cr) throw new Error(`Unknown change request: ${id}`);
      if (cr.state !== 'pending') throw new Error(`Change request ${id} is ${cr.state}, cannot approve`);
      if (cr.expires_at) {
        const expMs = Date.parse(cr.expires_at);
        if (!Number.isNaN(expMs) && expMs <= nowMs) {
          this.db.prepare("UPDATE fleet_change_requests SET state='expired', updated_at=CURRENT_TIMESTAMP WHERE id=?").run(id);
          this._emitEvent(cr.installation_id, 'change_request_expired', { id, expiresAt: cr.expires_at }, 'system');
          return { __expired: true, expiresAt: cr.expires_at };
        }
      }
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
    if (out?.__expired) {
      throw new Error(`Change request ${id} is expired (expired at ${out.expiresAt}), cannot approve`);
    }
    return out;
  }

  rejectChangeRequest(id, { approver, reason }) {
    const actor = requireId(approver, 'approver');
    if (typeof reason !== 'string' || !reason.trim()) throw new Error('Rejection requires a non-empty reason');
    return this._transaction(() => {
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
    const encryptionPublicKeyPem = validateEncryptionPublicKeyPem(input.encryptionPublicKeyPem);
    const autoPause = input.autoPauseOnUnhealthy ? 1 : 0;
    const requireApproval = input.requireApproval ? 1 : 0;
    const minApprovals = Math.max(1, Number(input.minApprovals ?? 1));
    const maintenanceWindow = input.maintenanceWindow ? validateMaintenanceWindow(input.maintenanceWindow) : null;
    const suppressionWindows = input.suppressionWindows !== undefined && input.suppressionWindows !== null
      ? (() => {
        if (!Array.isArray(input.suppressionWindows)) throw new Error('suppressionWindows must be an array');
        return input.suppressionWindows.map(w => validateSuppressionWindow(w));
      })()
      : null;
    const autoTrackChannel = input.autoTrackChannel !== undefined ? (input.autoTrackChannel ? 1 : 0) : null;
    const businessGate = input.businessGate !== undefined && input.businessGate !== null
      ? validateBusinessGate(input.businessGate)
      : null;
    const componentsJson = input.components ? JSON.stringify(input.components) : null;
    const desiredOverlayDigest = optionalDigest(input.desiredOverlayDigest);
    const desiredOverlayConfigDigest = optionalDigest(input.desiredOverlayConfigDigest);
    const heartbeatTimeoutSeconds = input.heartbeatTimeoutSeconds !== undefined && input.heartbeatTimeoutSeconds !== null
      ? Math.max(0, Number(input.heartbeatTimeoutSeconds))
      : null;

    return this._transaction(() => {
      const existing = this.db.prepare('SELECT customer, stage FROM fleet_installations WHERE installation_id=?').get(installationId);
      if (existing && (existing.customer !== customer || existing.stage !== stage)) {
        throw new Error(`Cannot change immutable identity (customer/stage) for existing installation ${installationId}`);
      }
      this.db.prepare(`
        INSERT INTO fleet_installations (
          installation_id, customer, stage, channel, desired_solution, desired_solution_version, desired_archive_digest,
          auto_pause_on_unhealthy, require_approval, min_approvals, maintenance_window_json, suppression_windows_json,
          auto_track_channel, business_gate_json, components_json,
          desired_overlay_digest, desired_overlay_config_digest, heartbeat_timeout_seconds, public_key_pem, encryption_public_key_pem
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(installation_id) DO UPDATE SET
          channel = excluded.channel,
          desired_solution = excluded.desired_solution,
          desired_solution_version = excluded.desired_solution_version,
          desired_archive_digest = excluded.desired_archive_digest,
          auto_pause_on_unhealthy = excluded.auto_pause_on_unhealthy,
          require_approval = excluded.require_approval,
          min_approvals = excluded.min_approvals,
          maintenance_window_json = COALESCE(excluded.maintenance_window_json, fleet_installations.maintenance_window_json),
          suppression_windows_json = COALESCE(excluded.suppression_windows_json, fleet_installations.suppression_windows_json),
          auto_track_channel = CASE WHEN ? IS NOT NULL THEN excluded.auto_track_channel ELSE fleet_installations.auto_track_channel END,
          business_gate_json = COALESCE(excluded.business_gate_json, fleet_installations.business_gate_json),
          components_json = COALESCE(excluded.components_json, fleet_installations.components_json),
          desired_overlay_digest = COALESCE(excluded.desired_overlay_digest, fleet_installations.desired_overlay_digest),
          desired_overlay_config_digest = COALESCE(excluded.desired_overlay_config_digest, fleet_installations.desired_overlay_config_digest),
          heartbeat_timeout_seconds = COALESCE(excluded.heartbeat_timeout_seconds, fleet_installations.heartbeat_timeout_seconds),
          public_key_pem = COALESCE(excluded.public_key_pem, fleet_installations.public_key_pem),
          encryption_public_key_pem = COALESCE(excluded.encryption_public_key_pem, fleet_installations.encryption_public_key_pem),
          failed_target_digest = CASE
            WHEN excluded.desired_archive_digest IS NOT fleet_installations.desired_archive_digest THEN NULL
            ELSE fleet_installations.failed_target_digest
          END,
          cleared_failed_target_digest = CASE
            WHEN excluded.desired_archive_digest IS NOT fleet_installations.desired_archive_digest THEN NULL
            ELSE fleet_installations.cleared_failed_target_digest
          END,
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
        suppressionWindows ? JSON.stringify(suppressionWindows) : null,
        autoTrackChannel ?? 0,
        businessGate ? JSON.stringify(businessGate) : null,
        componentsJson,
        desiredOverlayDigest,
        desiredOverlayConfigDigest,
        heartbeatTimeoutSeconds,
        publicKeyPem,
        encryptionPublicKeyPem,
        autoTrackChannel,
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
        ...(autoTrackChannel !== null ? { autoTrackChannel: Boolean(autoTrackChannel) } : {}),
      }, input.actor ?? 'operator');

      return this.statusOne(installationId);
    });
  }

  // --- Multi-Entity per Environment + Config Overrides + Secret Vault ---

  _resolveSecretDigestsForRefs(installationId, entityId, secretRefs, { strict = false } = {}) {
    const normalized = Array.isArray(secretRefs) ? secretRefs : [];
    const resolvedRefs = [];
    const secretDigests = {};
    if (normalized.length === 0) {
      return { resolvedRefs, secretDigests };
    }
    const secretStmt = this.db.prepare(
      'SELECT current_version, deleted_at FROM fleet_secrets WHERE installation_id=? AND entity_id=? AND secret_name=?',
    );
    const verStmt = this.db.prepare(
      'SELECT version, plaintext_sha256 FROM fleet_secret_versions WHERE installation_id=? AND entity_id=? AND secret_name=? AND version=?',
    );
    for (const ref of normalized) {
      const secretRow = secretStmt.get(installationId, entityId, ref.name);
      if (!secretRow || secretRow.deleted_at) {
        if (strict) {
          throw new SecretVaultError(
            `Unknown or deleted secret ${ref.name} for installation ${installationId} entity ${entityId}`,
            { code: 'secret_not_found', statusCode: 404 },
          );
        }
        resolvedRefs.push({ ...ref });
        continue;
      }
      const targetVersion = ref.version ?? secretRow.current_version;
      const verRow = verStmt.get(installationId, entityId, ref.name, targetVersion);
      if (!verRow) {
        if (strict) {
          throw new SecretVaultError(
            `Unknown version ${targetVersion} for secret ${ref.name} on installation ${installationId} entity ${entityId}`,
            { code: 'secret_version_not_found', statusCode: 404 },
          );
        }
        resolvedRefs.push({ ...ref, version: targetVersion });
        continue;
      }
      resolvedRefs.push({
        name: ref.name,
        version: verRow.version,
        ...(ref.envVar ? { envVar: ref.envVar } : {}),
        ...(ref.mountPath ? { mountPath: ref.mountPath } : {}),
      });
      secretDigests[ref.name] = verRow.plaintext_sha256;
    }
    return { resolvedRefs, secretDigests };
  }

  _formatEntityRow(row) {
    if (!row) return null;
    const configOverrides = row.config_overrides_json ? JSON.parse(row.config_overrides_json) : null;
    const rawSecretRefs = row.secret_refs_json ? JSON.parse(row.secret_refs_json) : [];
    const { resolvedRefs, secretDigests } = this._resolveSecretDigestsForRefs(
      row.installation_id,
      row.entity_id,
      rawSecretRefs,
      { strict: false },
    );
    const effectiveConfigDigest = row.effective_config_digest
      ?? computeEffectiveConfigDigest({
        configOverrides,
        configDigest: row.config_digest ?? null,
        secretDigests,
      });
    return {
      installationId: row.installation_id,
      entityId: row.entity_id,
      product: row.product,
      kind: row.kind ?? 'solution',
      channel: row.channel,
      desiredVersion: row.desired_version ?? null,
      desiredDigest: row.desired_digest ?? null,
      configOverrides,
      configOverridesJson: row.config_overrides_json ?? null,
      configDigest: row.config_digest ?? null,
      secretRefs: resolvedRefs,
      secretDigests,
      effectiveConfigDigest,
      autoTrackChannel: Boolean(row.auto_track_channel),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  putSecret(installationId, entityId, { name, value, description = null, actor = 'operator', vaultKek = null } = {}) {
    requireId(installationId, 'installationId');
    requireId(entityId, 'entityId');
    const secretName = requireSecretName(name);
    if (typeof value !== 'string') {
      throw new SecretVaultError('Secret value must be a string', { code: 'invalid_secret_value', statusCode: 400 });
    }
    const kek = vaultKek ?? this.vaultKek;
    if (!kek) {
      throw new SecretVaultError('Vault KEK is not configured (set APOLLO_VAULT_KEK)', {
        code: 'vault_kek_required',
        statusCode: 400,
      });
    }
    const desc = typeof description === 'string' && description.trim() ? description.trim() : null;
    return this._transaction(() => {
      const inst = this.db.prepare('SELECT 1 FROM fleet_installations WHERE installation_id=?').get(installationId);
      if (!inst) throw new Error(`Unknown installation: ${installationId}`);
      const ent = this.db.prepare('SELECT 1 FROM fleet_entities WHERE installation_id=? AND entity_id=?').get(installationId, entityId);
      if (!ent) throw new Error(`Unknown entity ${entityId} for installation ${installationId}`);

      const existing = this.db.prepare(
        'SELECT current_version FROM fleet_secrets WHERE installation_id=? AND entity_id=? AND secret_name=?',
      ).get(installationId, entityId, secretName);
      const nextVersion = existing ? Number(existing.current_version) + 1 : 1;
      const encrypted = encryptSecretAtRest({
        installationId,
        entityId,
        secretName,
        version: nextVersion,
        plaintext: value,
        vaultKek: kek,
      });
      this.db.prepare(`
        INSERT INTO fleet_secrets (installation_id, entity_id, secret_name, current_version, description, deleted_at)
        VALUES (?, ?, ?, ?, ?, NULL)
        ON CONFLICT(installation_id, entity_id, secret_name) DO UPDATE SET
          current_version = excluded.current_version,
          description = COALESCE(excluded.description, fleet_secrets.description),
          deleted_at = NULL,
          updated_at = CURRENT_TIMESTAMP
      `).run(installationId, entityId, secretName, nextVersion, desc);
      this.db.prepare(`
        INSERT INTO fleet_secret_versions (
          installation_id, entity_id, secret_name, version, format, salt, iv, auth_tag, ciphertext, plaintext_sha256, created_by
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        installationId,
        entityId,
        secretName,
        nextVersion,
        encrypted.format,
        encrypted.salt,
        encrypted.iv,
        encrypted.authTag,
        encrypted.ciphertext,
        encrypted.plaintextSha256,
        actor,
      );
      this._emitEvent(installationId, 'secret_version_created', {
        entityId,
        secretName,
        version: nextVersion,
        digest: encrypted.plaintextSha256,
      }, actor);
      return {
        installationId,
        entityId,
        name: secretName,
        version: nextVersion,
        digest: encrypted.plaintextSha256,
        description: desc,
        createdBy: actor,
      };
    });
  }

  listSecrets(installationId, { entityId = null, includeDeleted = false } = {}) {
    requireId(installationId, 'installationId');
    const exists = this.db.prepare('SELECT 1 FROM fleet_installations WHERE installation_id=?').get(installationId);
    if (!exists) throw new Error(`Unknown installation: ${installationId}`);
    const clauses = ['installation_id = ?'];
    const params = [installationId];
    if (entityId) {
      clauses.push('entity_id = ?');
      params.push(requireId(entityId, 'entityId'));
    }
    if (!includeDeleted) {
      clauses.push('deleted_at IS NULL');
    }
    const rows = this.db.prepare(
      `SELECT installation_id, entity_id, secret_name, current_version, description, created_at, updated_at, deleted_at
       FROM fleet_secrets WHERE ${clauses.join(' AND ')} ORDER BY entity_id, secret_name`,
    ).all(...params);
    const verStmt = this.db.prepare(
      `SELECT version, plaintext_sha256, created_by, created_at
       FROM fleet_secret_versions WHERE installation_id=? AND entity_id=? AND secret_name=? ORDER BY version ASC`,
    );
    return rows.map(row => {
      const versions = verStmt.all(row.installation_id, row.entity_id, row.secret_name).map(v => ({
        version: v.version,
        digest: v.plaintext_sha256,
        createdBy: v.created_by,
        createdAt: v.created_at,
      }));
      const latest = versions.find(v => v.version === row.current_version) ?? versions[versions.length - 1] ?? null;
      return {
        installationId: row.installation_id,
        entityId: row.entity_id,
        name: row.secret_name,
        currentVersion: row.current_version,
        digest: latest?.digest ?? null,
        description: row.description ?? null,
        deleted: Boolean(row.deleted_at),
        deletedAt: row.deleted_at ?? null,
        versions,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
      };
    });
  }

  deleteSecret(installationId, entityId, secretName, { actor = 'operator' } = {}) {
    requireId(installationId, 'installationId');
    requireId(entityId, 'entityId');
    const name = requireSecretName(secretName);
    return this._transaction(() => {
      const res = this.db.prepare(`
        UPDATE fleet_secrets SET deleted_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP
        WHERE installation_id=? AND entity_id=? AND secret_name=? AND deleted_at IS NULL
      `).run(installationId, entityId, name);
      if (!res.changes) {
        throw new SecretVaultError(
          `Unknown secret ${name} for installation ${installationId} entity ${entityId}`,
          { code: 'secret_not_found', statusCode: 404 },
        );
      }
      this._emitEvent(installationId, 'secret_deleted', { entityId, secretName: name }, actor);
      return { installationId, entityId, name, deleted: true };
    });
  }

  checkEntityConfigGate(installationId, entityId, {
    effectiveConfigDigest = null,
    configDigest = null,
    product = null,
    channel = null,
    migrationMode = 'online',
    now = this.nowFn(),
    bypassWindow = false,
    bypassApproval = false,
  } = {}) {
    requireId(installationId, 'installationId');
    requireId(entityId, 'entityId');
    const entry = this.statusOne(installationId);
    const entity = this.getEntity(installationId, entityId);
    if (entry.paused) {
      throw new Error(`Config update blocked: installation ${installationId} is paused (${entry.pauseReason})`);
    }
    const target = freezeTargetFromEntry(entry, {
      product: product ?? entity?.product ?? entry.desired.solution,
      channel: channel ?? entity?.channel ?? entry.channel,
    });
    const activeFreezes = this.listFreezes();
    const hitFreeze = activeFreezes.find(f => isFreezeActiveFor(f, target, now));
    if (hitFreeze) {
      throw new Error(`Config update blocked: active ${hitFreeze.scope} freeze (${hitFreeze.reason})`);
    }
    if (entry.maintenanceWindow && !bypassWindow) {
      const mustCheckWindow = entry.maintenanceWindow.enforceForAll || migrationMode === 'maintenance';
      if (mustCheckWindow && !isWithinMaintenanceWindow(entry.maintenanceWindow, now)) {
        throw new Error(`Config update blocked: outside maintenance window for installation ${installationId}`);
      }
    }
    if (Array.isArray(entry.suppressionWindows) && entry.suppressionWindows.length > 0 && !bypassWindow) {
      const hitSup = entry.suppressionWindows.find(sw =>
        (sw.enforceForAll !== false || migrationMode === 'maintenance') && isWithinSuppressionWindow(sw, now),
      );
      if (hitSup) {
        throw new Error(`Config update blocked: within suppression window for installation ${installationId}${hitSup.reason ? ` (${hitSup.reason})` : ''}`);
      }
    }
    const targetDigest = effectiveConfigDigest ?? configDigest ?? entity?.effectiveConfigDigest ?? entity?.configDigest ?? null;
    if (entry.requireApproval && !bypassApproval && targetDigest) {
      const approvedCr = this.db.prepare(
        "SELECT id FROM fleet_change_requests WHERE installation_id=? AND (archive_digest=? OR plan_digest=?) AND state='approved' ORDER BY updated_at DESC LIMIT 1",
      ).get(installationId, targetDigest, targetDigest);
      if (!approvedCr) {
        throw new Error(
          `Config update blocked: installation ${installationId} entity ${entityId} requires an approved change request for effectiveConfigDigest ${targetDigest}`,
        );
      }
    }
    return {
      allowed: true,
      installationId,
      entityId,
      effectiveConfigDigest: targetDigest,
    };
  }

  upsertEntity(installationId, input, {
    actor = 'operator',
    enforceGates = false,
    now = this.nowFn(),
    bypassWindow = false,
    bypassApproval = false,
  } = {}, lease) {
    requireId(installationId, 'installationId');
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      throw new Error('Entity payload must be a JSON object');
    }
    const product = requireId(input.product, 'product');
    const entityId = requireId(input.entityId ?? input.id ?? product, 'entityId');
    const kind = input.kind ?? 'solution';
    if (!PRODUCT_KINDS.has(kind)) throw new Error(`Invalid entity kind: ${kind}`);
    const desiredDigest = optionalDigest(input.desiredDigest, 'desiredDigest');
    let configOverrides = null;
    if (input.configOverrides !== undefined && input.configOverrides !== null) {
      if (typeof input.configOverrides !== 'object' || Array.isArray(input.configOverrides)) {
        throw new Error('configOverrides must be a JSON object or null');
      }
      configOverrides = input.configOverrides;
    } else if (typeof input.configOverridesJson === 'string' && input.configOverridesJson.trim()) {
      const parsed = JSON.parse(input.configOverridesJson);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('configOverridesJson must decode to a JSON object');
      }
      configOverrides = parsed;
    }
    const configOverridesJson = configOverrides !== null ? canonicalJson(configOverrides) : null;
    const computedConfigDigest = configOverridesJson !== null
      ? createHash('sha256').update(configOverridesJson, 'utf8').digest('hex')
      : null;
    const explicitConfigDigest = optionalDigest(input.configDigest, 'configDigest');
    if (computedConfigDigest && explicitConfigDigest && computedConfigDigest !== explicitConfigDigest) {
      throw new Error('configDigest does not match canonical SHA-256 of configOverrides');
    }
    const configDigest = computedConfigDigest ?? explicitConfigDigest;
    const validatedSecretRefs = input.secretRefs !== undefined
      ? validateSecretRefs(input.secretRefs)
      : null;
    const autoTrackChannel = Boolean(input.autoTrackChannel);

    return this._transaction(() => {
      const inst = this.db.prepare('SELECT channel FROM fleet_installations WHERE installation_id=?').get(installationId);
      if (!inst) throw new Error(`Unknown installation: ${installationId}`);
      const existingRow = this.db.prepare(
        'SELECT secret_refs_json FROM fleet_entities WHERE installation_id=? AND entity_id=?',
      ).get(installationId, entityId);
      const channel = requireChannel(input.channel ?? inst.channel);
      if (desiredDigest) {
        const recall = this._getActiveRecall(desiredDigest);
        if (recall) {
          throw new Error(`Cannot set entity desiredDigest ${desiredDigest}: release is recalled (${recall.reason})`);
        }
      }
      let desiredVersion = typeof input.desiredVersion === 'string' && input.desiredVersion.trim()
        ? input.desiredVersion.trim()
        : null;
      if (!desiredVersion && desiredDigest) {
        const rel = this.getRelease(desiredDigest);
        desiredVersion = rel?.solutionVersion ?? null;
      }
      const rawRefsToResolve = validatedSecretRefs !== null
        ? validatedSecretRefs
        : (existingRow?.secret_refs_json ? JSON.parse(existingRow.secret_refs_json) : []);
      const { resolvedRefs, secretDigests } = this._resolveSecretDigestsForRefs(
        installationId,
        entityId,
        rawRefsToResolve,
        { strict: validatedSecretRefs !== null },
      );
      const effectiveConfigDigest = computeEffectiveConfigDigest({
        configOverrides,
        configDigest,
        secretDigests,
      });
      if (enforceGates) {
        this.checkEntityConfigGate(installationId, entityId, {
          effectiveConfigDigest,
          configDigest,
          product,
          channel,
          migrationMode: input.migrationMode ?? 'online',
          now,
          bypassWindow,
          bypassApproval,
        });
      }
      const secretRefsJson = resolvedRefs.length > 0 ? canonicalJson(resolvedRefs) : null;
      this.db.prepare(`
        INSERT INTO fleet_entities (
          installation_id, entity_id, product, kind, channel, desired_version, desired_digest,
          config_overrides_json, config_digest, secret_refs_json, effective_config_digest, auto_track_channel
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(installation_id, entity_id) DO UPDATE SET
          product = excluded.product,
          kind = excluded.kind,
          channel = excluded.channel,
          desired_version = excluded.desired_version,
          desired_digest = excluded.desired_digest,
          config_overrides_json = excluded.config_overrides_json,
          config_digest = excluded.config_digest,
          secret_refs_json = excluded.secret_refs_json,
          effective_config_digest = excluded.effective_config_digest,
          auto_track_channel = excluded.auto_track_channel,
          updated_at = CURRENT_TIMESTAMP
      `).run(
        installationId,
        entityId,
        product,
        kind,
        channel,
        desiredVersion,
        desiredDigest,
        configOverridesJson,
        configDigest,
        secretRefsJson,
        effectiveConfigDigest,
        autoTrackChannel ? 1 : 0,
      );
      this._emitEvent(installationId, 'entity_upserted', {
        entityId,
        product,
        kind,
        channel,
        desiredVersion,
        desiredDigest,
        configDigest,
        secretRefNames: resolvedRefs.map(r => r.name),
        effectiveConfigDigest,
        autoTrackChannel,
      }, actor);
      return this.getEntity(installationId, entityId);
    }, lease);
  }

  updateEntityConfig(installationId, entityId, input = {}, {
    actor = 'operator',
    enforceGates = true,
    now = this.nowFn(),
    bypassWindow = false,
    bypassApproval = false,
  } = {}) {
    requireId(installationId, 'installationId');
    requireId(entityId, 'entityId');
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      throw new Error('Config update payload must be a JSON object');
    }
    return this._transaction(() => {
      const existing = this.getEntity(installationId, entityId);
      if (!existing) {
        throw new Error(`Unknown entity ${entityId} for installation ${installationId}`);
      }
      const nextConfigOverrides = input.configOverrides !== undefined
        ? input.configOverrides
        : (input.configOverridesJson !== undefined
          ? (input.configOverridesJson ? JSON.parse(input.configOverridesJson) : null)
          : existing.configOverrides);
      if (nextConfigOverrides !== null && (typeof nextConfigOverrides !== 'object' || Array.isArray(nextConfigOverrides))) {
        throw new Error('configOverrides must be a JSON object or null');
      }
      const nextConfigOverridesJson = nextConfigOverrides !== null ? canonicalJson(nextConfigOverrides) : null;
      const computedConfigDigest = nextConfigOverridesJson !== null
        ? createHash('sha256').update(nextConfigOverridesJson, 'utf8').digest('hex')
        : null;
      const explicitConfigDigest = optionalDigest(input.configDigest, 'configDigest');
      if (computedConfigDigest && explicitConfigDigest && computedConfigDigest !== explicitConfigDigest) {
        throw new Error('configDigest does not match canonical SHA-256 of configOverrides');
      }
      const nextConfigDigest = computedConfigDigest ?? explicitConfigDigest;
      const rawNextSecretRefs = input.secretRefs !== undefined
        ? validateSecretRefs(input.secretRefs)
        : existing.secretRefs;
      const { resolvedRefs, secretDigests } = this._resolveSecretDigestsForRefs(
        installationId,
        entityId,
        rawNextSecretRefs,
        { strict: true },
      );
      const effectiveConfigDigest = computeEffectiveConfigDigest({
        configOverrides: nextConfigOverrides,
        configDigest: nextConfigDigest,
        secretDigests,
      });
      if (enforceGates) {
        this.checkEntityConfigGate(installationId, entityId, {
          effectiveConfigDigest,
          configDigest: nextConfigDigest,
          product: existing.product,
          channel: existing.channel,
          migrationMode: input.migrationMode ?? 'online',
          now,
          bypassWindow,
          bypassApproval,
        });
      }
      const secretRefsJson = resolvedRefs.length > 0 ? canonicalJson(resolvedRefs) : null;
      this.db.prepare(`
        UPDATE fleet_entities
        SET config_overrides_json = ?,
            config_digest = ?,
            secret_refs_json = ?,
            effective_config_digest = ?,
            updated_at = CURRENT_TIMESTAMP
        WHERE installation_id = ? AND entity_id = ?
      `).run(
        nextConfigOverridesJson,
        nextConfigDigest,
        secretRefsJson,
        effectiveConfigDigest,
        installationId,
        entityId,
      );
      this._emitEvent(installationId, 'entity_config_updated', {
        entityId,
        product: existing.product,
        previousEffectiveConfigDigest: existing.effectiveConfigDigest,
        configDigest: nextConfigDigest,
        secretRefNames: resolvedRefs.map(r => r.name),
        effectiveConfigDigest,
      }, actor);
      return this.getEntity(installationId, entityId);
    });
  }

  diffEntityConfig(installationId, entityId, proposed = {}) {
    requireId(installationId, 'installationId');
    requireId(entityId, 'entityId');
    const existing = this.getEntity(installationId, entityId);
    if (!existing) {
      throw new Error(`Unknown entity ${entityId} for installation ${installationId}`);
    }
    const nextConfigOverrides = proposed.configOverrides !== undefined
      ? proposed.configOverrides
      : (proposed.configOverridesJson !== undefined
        ? (proposed.configOverridesJson ? JSON.parse(proposed.configOverridesJson) : null)
        : existing.configOverrides);
    if (nextConfigOverrides !== null && (typeof nextConfigOverrides !== 'object' || Array.isArray(nextConfigOverrides))) {
      throw new Error('configOverrides must be a JSON object or null');
    }
    const nextConfigDigest = nextConfigOverrides !== null
      ? createHash('sha256').update(canonicalJson(nextConfigOverrides), 'utf8').digest('hex')
      : optionalDigest(proposed.configDigest, 'configDigest');
    const rawNextSecretRefs = proposed.secretRefs !== undefined
      ? validateSecretRefs(proposed.secretRefs)
      : existing.secretRefs;
    const { resolvedRefs, secretDigests } = this._resolveSecretDigestsForRefs(
      installationId,
      entityId,
      rawNextSecretRefs,
      { strict: true },
    );
    const diff = diffEntityConfigAndSecrets({
      current: {
        configOverrides: existing.configOverrides,
        configDigest: existing.configDigest,
        secretRefs: existing.secretRefs,
        secretDigests: existing.secretDigests,
      },
      proposed: {
        configOverrides: nextConfigOverrides,
        configDigest: nextConfigDigest,
        secretRefs: resolvedRefs,
        secretDigests,
      },
    });
    return {
      installationId,
      entityId,
      product: existing.product,
      ...diff,
    };
  }

  resolveSecretsForSpoke({
    installationId,
    entityId = null,
    secretRefs = null,
    recipientId = null,
    recipientPublicKeyPem = null,
    spokeSecretKek = null,
    vaultKek = null,
    now = this.nowFn(),
  } = {}) {
    requireId(installationId, 'installationId');
    const inst = this.db.prepare(
      'SELECT installation_id, encryption_public_key_pem FROM fleet_installations WHERE installation_id=?',
    ).get(installationId);
    if (!inst) throw new Error(`Unknown installation: ${installationId}`);

    let resolvedEntityId = entityId ? requireId(entityId, 'entityId') : null;
    let entityRow = null;
    if (resolvedEntityId) {
      entityRow = this.db.prepare(
        'SELECT * FROM fleet_entities WHERE installation_id=? AND entity_id=?',
      ).get(installationId, resolvedEntityId);
      if (!entityRow) {
        throw new SecretVaultError(
          `Entity ${resolvedEntityId} is not authorized for installation ${installationId}`,
          { code: 'secret_forbidden', statusCode: 403 },
        );
      }
    } else {
      const entities = this.db.prepare(
        'SELECT * FROM fleet_entities WHERE installation_id=? ORDER BY entity_id',
      ).all(installationId);
      if (entities.length === 0) {
        throw new SecretVaultError(
          `No entity secret bindings found for installation ${installationId}`,
          { code: 'secret_forbidden', statusCode: 403 },
        );
      }
      if (entities.length > 1) {
        throw new SecretVaultError(
          `entityId is required when installation ${installationId} has multiple entities`,
          { code: 'entity_id_required', statusCode: 400 },
        );
      }
      entityRow = entities[0];
      resolvedEntityId = entityRow.entity_id;
    }

    const boundRefs = entityRow.secret_refs_json ? JSON.parse(entityRow.secret_refs_json) : [];
    const boundByName = new Map(boundRefs.map(r => [r.name, r]));
    let refsToResolve;
    if (secretRefs !== null && secretRefs !== undefined) {
      const requested = validateSecretRefs(secretRefs);
      refsToResolve = [];
      for (const reqRef of requested) {
        const bound = boundByName.get(reqRef.name);
        if (!bound) {
          throw new SecretVaultError(
            `Secret ${reqRef.name} is not bound to installation ${installationId} entity ${resolvedEntityId}`,
            { code: 'secret_forbidden', statusCode: 403 },
          );
        }
        if (bound.version !== null && bound.version !== undefined && reqRef.version !== null && reqRef.version !== undefined && reqRef.version !== bound.version) {
          throw new SecretVaultError(
            `Secret ${reqRef.name} version ${reqRef.version} does not match bound version ${bound.version}`,
            { code: 'secret_forbidden', statusCode: 403 },
          );
        }
        refsToResolve.push({
          name: bound.name,
          version: reqRef.version ?? bound.version ?? null,
          ...(bound.envVar ? { envVar: bound.envVar } : {}),
          ...(bound.mountPath ? { mountPath: bound.mountPath } : {}),
        });
      }
    } else {
      refsToResolve = boundRefs;
    }

    const reqPubKey = validateEncryptionPublicKeyPem(recipientPublicKeyPem);
    const registeredPubKey = inst.encryption_public_key_pem ?? null;
    if (registeredPubKey && reqPubKey && registeredPubKey.trim() !== reqPubKey.trim()) {
      throw new SecretVaultError(
        'Provided recipientPublicKeyPem does not match registered installation encryption key',
        { code: 'recipient_key_mismatch', statusCode: 403 },
      );
    }
    const effectivePubKey = registeredPubKey ?? reqPubKey ?? null;
    const effectiveSpokeKek = effectivePubKey ? null : (spokeSecretKek ?? this.spokeSecretKek ?? null);
    if (!effectivePubKey && !effectiveSpokeKek) {
      throw new SecretVaultError(
        'Secret resolution requires a recipient X25519 public key or configured spokeSecretKek',
        { code: 'recipient_key_required', statusCode: 400 },
      );
    }

    const kek = vaultKek ?? this.vaultKek;
    if (!kek) {
      throw new SecretVaultError('Vault KEK is not configured (set APOLLO_VAULT_KEK)', {
        code: 'vault_kek_required',
        statusCode: 500,
      });
    }

    const decryptedSecrets = [];
    const secretDigests = {};
    for (const ref of refsToResolve) {
      const secretRow = this.db.prepare(
        'SELECT current_version, deleted_at FROM fleet_secrets WHERE installation_id=? AND entity_id=? AND secret_name=?',
      ).get(installationId, resolvedEntityId, ref.name);
      if (!secretRow || secretRow.deleted_at) {
        throw new SecretVaultError(
          `Bound secret ${ref.name} is missing or deleted`,
          { code: 'secret_forbidden', statusCode: 403 },
        );
      }
      const version = ref.version ?? secretRow.current_version;
      const verRow = this.db.prepare(
        'SELECT * FROM fleet_secret_versions WHERE installation_id=? AND entity_id=? AND secret_name=? AND version=?',
      ).get(installationId, resolvedEntityId, ref.name, version);
      if (!verRow) {
        throw new SecretVaultError(
          `Bound secret ${ref.name} version ${version} not found`,
          { code: 'secret_forbidden', statusCode: 403 },
        );
      }
      const dec = decryptSecretAtRest({
        installationId,
        entityId: resolvedEntityId,
        secretName: ref.name,
        version,
        record: verRow,
        vaultKek: kek,
      });
      secretDigests[ref.name] = verRow.plaintext_sha256;
      decryptedSecrets.push({
        name: ref.name,
        version,
        digest: verRow.plaintext_sha256,
        value: dec.plaintext,
        ...(ref.envVar ? { envVar: ref.envVar } : {}),
        ...(ref.mountPath ? { mountPath: ref.mountPath } : {}),
      });
    }

    const envelope = sealSecretEnvelope({
      installationId,
      entityId: resolvedEntityId,
      secrets: decryptedSecrets,
      recipientId: recipientId ?? installationId,
      recipientPublicKeyPem: effectivePubKey,
      kek: effectiveSpokeKek,
      now,
    });
    const configOverrides = entityRow.config_overrides_json ? JSON.parse(entityRow.config_overrides_json) : null;
    const effectiveConfigDigest = entityRow.effective_config_digest ?? computeEffectiveConfigDigest({
      configOverrides,
      configDigest: entityRow.config_digest ?? null,
      secretDigests,
    });

    this._transaction(() => {
      this._emitEvent(installationId, 'secrets_resolved', {
        entityId: resolvedEntityId,
        secretNames: decryptedSecrets.map(s => s.name),
        count: decryptedSecrets.length,
        algorithm: envelope.recipient.algorithm,
        effectiveConfigDigest,
      }, 'spoke');
    });

    return {
      format: SECRET_ENVELOPE_FORMAT,
      installationId,
      entityId: resolvedEntityId,
      effectiveConfigDigest,
      secretDigests,
      envelope,
    };
  }

  getEntity(installationId, entityId) {
    requireId(installationId, 'installationId');
    requireId(entityId, 'entityId');
    const row = this.db.prepare(
      'SELECT * FROM fleet_entities WHERE installation_id=? AND entity_id=?',
    ).get(installationId, entityId);
    return this._formatEntityRow(row);
  }

  listEntities(installationId) {
    requireId(installationId, 'installationId');
    const exists = this.db.prepare('SELECT 1 FROM fleet_installations WHERE installation_id=?').get(installationId);
    if (!exists) throw new Error(`Unknown installation: ${installationId}`);
    return this.db.prepare(
      'SELECT * FROM fleet_entities WHERE installation_id=? ORDER BY entity_id',
    ).all(installationId).map(r => this._formatEntityRow(r));
  }

  deleteEntity(installationId, entityId, { actor = 'operator' } = {}) {
    requireId(installationId, 'installationId');
    requireId(entityId, 'entityId');
    return this._transaction(() => {
      const res = this.db.prepare(
        'DELETE FROM fleet_entities WHERE installation_id=? AND entity_id=?',
      ).run(installationId, entityId);
      if (!res.changes) throw new Error(`Unknown entity ${entityId} for installation ${installationId}`);
      this._emitEvent(installationId, 'entity_deleted', { entityId }, actor);
      return { installationId, entityId, deleted: true };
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
    return this._transaction(() => {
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

  acquireReconcilerLease(hubId, leaseTtlMs, nowMs, previousHolder = hubId) {
    return this._transaction(() => {
      const existing = this.db.prepare("SELECT holder_id, expires_at_ms FROM fleet_hub_leases WHERE lease_key='reconciler'").get();
      if (existing && existing.holder_id !== previousHolder && existing.expires_at_ms > nowMs) {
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

  renewReconcilerLease(lease, nowMs, until) {
    return this._transaction(() => this.db.prepare(`
      UPDATE fleet_hub_leases SET expires_at_ms=?, updated_at=CURRENT_TIMESTAMP
      WHERE lease_key='reconciler' AND holder_id=? AND expires_at_ms>?
    `).run(until, lease.holder, nowMs).changes === 1, lease);
  }

  releaseReconcilerLease(hubId) {
    try {
      this.db.prepare("DELETE FROM fleet_hub_leases WHERE lease_key='reconciler' AND holder_id=?").run(hubId);
    } catch {
      // Ignore if DB is already closed or unlinked during teardown.
    }
  }

  setDesired(input, lease) {
    const installationId = requireId(input.installationId, 'installationId');
    if (typeof input.desiredSolutionVersion !== 'string' || !input.desiredSolutionVersion.trim()) {
      throw new Error('Invalid desiredSolutionVersion');
    }
    const desiredArchiveDigest = optionalDigest(input.desiredArchiveDigest);
    const expectedCandidateDigest = extractExpectedCandidateDigest(input);
    return this._transaction(() => {
      const existing = this.db.prepare('SELECT installation_id FROM fleet_installations WHERE installation_id=?').get(installationId);
      if (!existing) throw new Error(`Unknown installation: ${installationId}`);
      if (desiredArchiveDigest) {
        const recall = this._getActiveRecall(desiredArchiveDigest);
        if (recall) {
          throw new Error(`Cannot set desired digest ${desiredArchiveDigest}: release is recalled (${recall.reason})`);
        }
      }
      if (expectedCandidateDigest) {
        const rel = desiredArchiveDigest ? this.getRelease(desiredArchiveDigest) : null;
        assertExpectedCandidateDigestPrecondition(expectedCandidateDigest, rel, desiredArchiveDigest);
      }
      this.db.prepare(`
        UPDATE fleet_installations
        SET desired_solution_version = ?, desired_archive_digest = ?, failed_target_digest = NULL, cleared_failed_target_digest = NULL, updated_at = CURRENT_TIMESTAMP
        WHERE installation_id = ?
      `).run(input.desiredSolutionVersion.trim(), desiredArchiveDigest, installationId);
      this._emitEvent(
        installationId,
        'desired_updated',
        {
          desiredSolutionVersion: input.desiredSolutionVersion.trim(),
          desiredArchiveDigest,
          ...(expectedCandidateDigest ? { expected_candidate_digest: expectedCandidateDigest } : {}),
        },
        input.actor ?? 'operator',
      );
      return this.statusOne(installationId);
    }, lease);
  }

  _pruneInstallationReports(installationId, nowMs) {
    if (this.maxReportsPerInstallation > 0) {
      this.db.prepare(`
        DELETE FROM fleet_reports
        WHERE installation_id = ?
          AND id NOT IN (
            SELECT id FROM fleet_reports
            WHERE installation_id = ?
            ORDER BY reported_at_ms DESC, rowid DESC
            LIMIT ?
          )
      `).run(installationId, installationId, this.maxReportsPerInstallation);
    }
    if (this.reportRetentionMs > 0) {
      const cutoffMs = nowMs - this.reportRetentionMs;
      this.db.prepare(`
        DELETE FROM fleet_reports
        WHERE installation_id = ?
          AND reported_at_ms < ?
          AND id NOT IN (
            SELECT id FROM fleet_reports
            WHERE installation_id = ?
            ORDER BY reported_at_ms DESC, rowid DESC
            LIMIT 1
          )
      `).run(installationId, cutoffMs, installationId);
    }
  }

  pruneReports({ installationId = null, maxPerInstallation = this.maxReportsPerInstallation, olderThanMs = this.reportRetentionMs, nowMs = this.nowFn().getTime() } = {}) {
    return this._transaction(() => {
      const ids = installationId
        ? [requireId(installationId, 'installationId')]
        : this.db.prepare('SELECT installation_id FROM fleet_installations').all().map(r => r.installation_id);
      let deleted = 0;
      for (const id of ids) {
        if (maxPerInstallation > 0) {
          const res = this.db.prepare(`
            DELETE FROM fleet_reports
            WHERE installation_id = ?
              AND id NOT IN (
                SELECT id FROM fleet_reports
                WHERE installation_id = ?
                ORDER BY reported_at_ms DESC, rowid DESC
                LIMIT ?
              )
          `).run(id, id, Math.max(1, Math.floor(maxPerInstallation)));
          deleted += Number(res.changes ?? 0);
        }
        if (olderThanMs > 0) {
          const cutoffMs = nowMs - olderThanMs;
          const res = this.db.prepare(`
            DELETE FROM fleet_reports
            WHERE installation_id = ?
              AND reported_at_ms < ?
              AND id NOT IN (
                SELECT id FROM fleet_reports
                WHERE installation_id = ?
                ORDER BY reported_at_ms DESC, rowid DESC
                LIMIT 1
              )
          `).run(id, cutoffMs, id);
          deleted += Number(res.changes ?? 0);
        }
      }
      return { deleted };
    });
  }

  ingestReport(rawReport, { requireSignature = false, nowMs = undefined, maxClockSkewMs = 5 * 60 * 1000 } = {}) {
    const report = validateFleetReport(rawReport);
    return this._transaction(() => {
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
        if (requireSignature && !report.signature) {
          throw requireSpokeSignatureError(report.installationId, 'missing Ed25519 signature');
        }
        const matched = candidateKeys.some(pem => verifyFleetReportSignature(report, pem));
        if (!matched) {
          throw new Error('Fleet report signature verification failed');
        }
        signatureValid = 1;
      } else if (requireSignature) {
        throw requireSpokeSignatureError(report.installationId, 'no registered publicKeyPem');
      } else if (report.signature) {
        throw new Error('Signed report received for installation without a registered public key');
      }

      const prev = this.db.prepare(
        'SELECT reported_at, reported_at_ms, report_digest, actual_json, health_status, last_verified_at, blocked_reason FROM fleet_reports WHERE installation_id=? ORDER BY reported_at_ms DESC, rowid DESC LIMIT 1',
      ).get(report.installationId);
      const digest = reportDigest(report);
      const reportedAtMs = Date.parse(report.reportedAt);
      const normalizedReportedAt = new Date(reportedAtMs).toISOString();
      const refNowMs = nowMs !== undefined && nowMs !== null ? Number(nowMs) : this.nowFn().getTime();
      if (maxClockSkewMs !== null && maxClockSkewMs !== undefined && Number.isFinite(Number(maxClockSkewMs)) && Number(maxClockSkewMs) >= 0) {
        if (Math.abs(reportedAtMs - refNowMs) > Number(maxClockSkewMs)) {
          const err = new Error(
            `Fleet report reportedAt (${normalizedReportedAt}) outside allowed clock skew window (±${Math.round(Number(maxClockSkewMs) / 1000)}s)`,
          );
          err.statusCode = 400;
          err.code = 'clock_skew';
          throw err;
        }
      }
      if (prev && reportedAtMs < prev.reported_at_ms) {
        throw new Error(`Stale fleet report rejected (${normalizedReportedAt} < ${prev.reported_at})`);
      }
      if (prev && prev.report_digest === digest && prev.reported_at_ms === reportedAtMs) {
        return { duplicate: true, digest, status: this.statusOne(report.installationId) };
      }

      const activeRecalls = this._activeRecallsSet();
      const normalizedLastVerifiedAt = report.health.lastVerifiedAt
        ? new Date(Date.parse(report.health.lastVerifiedAt)).toISOString()
        : null;
      const actualJson = JSON.stringify(report.actual);
      const nextReportRow = {
        actual_json: actualJson,
        health_status: report.health.status,
        last_verified_at: normalizedLastVerifiedAt,
        blocked_reason: report.blockedReason ?? null,
      };
      const prevActual = prev ? JSON.parse(prev.actual_json) : null;
      const prevDrift = prev ? computeDrift(inst, prev, activeRecalls) : null;
      const nextDrift = computeDrift(inst, nextReportRow, activeRecalls);
      const isSteadyStateInSync = Boolean(
        prev &&
        prevDrift === 'in_sync' &&
        nextDrift === 'in_sync' &&
        !inst.stale_notified_at &&
        prev.health_status === report.health.status &&
        (prev.blocked_reason ?? null) === (report.blockedReason ?? null) &&
        (prevActual?.solution ?? null) === (report.actual.solution ?? null) &&
        (prevActual?.solutionVersion ?? null) === (report.actual.solutionVersion ?? null) &&
        (prevActual?.archiveDigest ?? null) === (report.actual.archiveDigest ?? null) &&
        (prevActual?.overlayDigest ?? null) === (report.actual.overlayDigest ?? null) &&
        (prevActual?.overlayConfigDigest ?? null) === (report.actual.overlayConfigDigest ?? null) &&
        (prevActual?.active_candidate_digest ?? null) === (report.actual.active_candidate_digest ?? null) &&
        (prevActual?.active_proposal_id ?? null) === (report.actual.active_proposal_id ?? null) &&
        (prevActual?.active_eval_run_id ?? null) === (report.actual.active_eval_run_id ?? null) &&
        !report.health.checks?._rolloutInProgress,
      );
      const lastAuditMs = inst.last_audit_event_at_ms !== null && inst.last_audit_event_at_ms !== undefined
        ? Number(inst.last_audit_event_at_ms)
        : null;
      const checkpointDue = this.heartbeatAuditCheckpointMs > 0 &&
        (lastAuditMs === null || (reportedAtMs - lastAuditMs) >= this.heartbeatAuditCheckpointMs);
      const shouldAudit = !isSteadyStateInSync || checkpointDue;

      const id = randomUUID();
      const healthChecksJson = report.health?.checks && typeof report.health.checks === 'object'
        ? JSON.stringify(report.health.checks)
        : null;
      const healthMetrics = validateHealthMetrics(report.health?.metrics);
      const healthMetricsJson = healthMetrics ? JSON.stringify(healthMetrics) : null;
      this.db.prepare(`
        INSERT INTO fleet_reports (
          id, installation_id, reported_at, reported_at_ms, actual_json, health_status, last_verified_at, blocked_reason, health_checks_json, health_metrics_json, report_digest, signature_valid
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        id,
        report.installationId,
        normalizedReportedAt,
        reportedAtMs,
        actualJson,
        report.health.status,
        normalizedLastVerifiedAt,
        report.blockedReason ?? null,
        healthChecksJson,
        healthMetricsJson,
        digest,
        signatureValid,
      );
      if (healthMetrics && report.actual?.archiveDigest) {
        const existingRoll = this.db.prepare(
          'SELECT * FROM fleet_digest_metrics WHERE installation_id=? AND archive_digest=?',
        ).get(report.installationId, report.actual.archiveDigest);
        const merged = mergeRollingDigestMetrics(existingRoll, healthMetrics, normalizedReportedAt);
        this.db.prepare(`
          INSERT INTO fleet_digest_metrics (
            installation_id, archive_digest, sample_count,
            error_rate_sum, error_rate_max, error_rate_count,
            latency_p95_sum, latency_p95_max, latency_p95_count,
            latency_p99_sum, latency_p99_max, latency_p99_count,
            throughput_rps_sum, throughput_rps_count,
            memory_mb_sum, memory_mb_max, memory_mb_count,
            cpu_pct_sum, cpu_pct_max, cpu_pct_count,
            latest_metrics_json, first_reported_at, last_reported_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
          ON CONFLICT(installation_id, archive_digest) DO UPDATE SET
            sample_count = excluded.sample_count,
            error_rate_sum = excluded.error_rate_sum,
            error_rate_max = excluded.error_rate_max,
            error_rate_count = excluded.error_rate_count,
            latency_p95_sum = excluded.latency_p95_sum,
            latency_p95_max = excluded.latency_p95_max,
            latency_p95_count = excluded.latency_p95_count,
            latency_p99_sum = excluded.latency_p99_sum,
            latency_p99_max = excluded.latency_p99_max,
            latency_p99_count = excluded.latency_p99_count,
            throughput_rps_sum = excluded.throughput_rps_sum,
            throughput_rps_count = excluded.throughput_rps_count,
            memory_mb_sum = excluded.memory_mb_sum,
            memory_mb_max = excluded.memory_mb_max,
            memory_mb_count = excluded.memory_mb_count,
            cpu_pct_sum = excluded.cpu_pct_sum,
            cpu_pct_max = excluded.cpu_pct_max,
            cpu_pct_count = excluded.cpu_pct_count,
            latest_metrics_json = excluded.latest_metrics_json,
            last_reported_at = excluded.last_reported_at,
            updated_at = CURRENT_TIMESTAMP
        `).run(
          report.installationId,
          report.actual.archiveDigest,
          merged.sample_count,
          merged.error_rate_sum,
          merged.error_rate_max,
          merged.error_rate_count,
          merged.latency_p95_sum,
          merged.latency_p95_max,
          merged.latency_p95_count,
          merged.latency_p99_sum,
          merged.latency_p99_max,
          merged.latency_p99_count,
          merged.throughput_rps_sum,
          merged.throughput_rps_count,
          merged.memory_mb_sum,
          merged.memory_mb_max,
          merged.memory_mb_count,
          merged.cpu_pct_sum,
          merged.cpu_pct_max,
          merged.cpu_pct_count,
          merged.latest_metrics_json,
          merged.first_reported_at,
          merged.last_reported_at,
        );
      }
      let auditRecorded = false;
      if (shouldAudit) {
        this._emitEvent(
          report.installationId,
          'report_ingested',
          {
            id,
            digest,
            healthStatus: report.health.status,
            blockedReason: report.blockedReason ?? null,
            ...(isSteadyStateInSync ? { checkpoint: true } : {}),
          },
          'spoke',
        );
        auditRecorded = true;
      }

      // Persist continuous healthy soak tracking directly on fleet_installations (no LIMIT 50 cap).
      const isHealthyVerified =
        report.health.status === 'healthy' &&
        Boolean(normalizedLastVerifiedAt) &&
        !report.blockedReason &&
        Boolean(report.actual.archiveDigest);
      let nextContinuousDigest = null;
      let nextContinuousSinceMs = null;
      if (isHealthyVerified) {
        if (
          inst.continuous_healthy_digest === report.actual.archiveDigest &&
          inst.continuous_healthy_since_ms !== null &&
          inst.continuous_healthy_since_ms !== undefined
        ) {
          nextContinuousDigest = inst.continuous_healthy_digest;
          nextContinuousSinceMs = Number(inst.continuous_healthy_since_ms);
        } else {
          nextContinuousDigest = report.actual.archiveDigest;
          nextContinuousSinceMs = reportedAtMs;
        }
      }

      const blockedStr = report.blockedReason ?? '';
      const rawReportedGen = report.health?.checks?._resumeGeneration;
      const reportedGen = Number.isInteger(rawReportedGen) && rawReportedGen >= 0 ? rawReportedGen : null;
      const isFoundryRecoveryHold = /^foundry_recovery_hold:/.test(blockedStr);
      const isStalePreResumeFailure = Boolean(
        !isFoundryRecoveryHold &&
        reportedGen !== null &&
        reportedGen < Number(inst.resume_generation ?? 0) &&
        !inst.failed_target_digest &&
        inst.cleared_failed_target_digest &&
        inst.cleared_failed_target_digest === inst.desired_archive_digest,
      );
      const isRollbackCircuitBreak = !isStalePreResumeFailure &&
        /^(auto_rolled_back|partial_rollback|rollback_probe_failed|irreversible_migration_blocked|foundry_recovery_hold):/.test(blockedStr);
      const isFailedDesiredTarget = Boolean(
        !isStalePreResumeFailure &&
        inst.desired_archive_digest &&
        report.actual.archiveDigest !== inst.desired_archive_digest &&
        (isRollbackCircuitBreak || /^(spoke_apply_failed|artifact_pull_failed):/.test(blockedStr)),
      );
      const nextFailedTargetDigest = isFailedDesiredTarget
        ? inst.desired_archive_digest
        : (inst.desired_archive_digest && report.actual.archiveDigest === inst.desired_archive_digest && report.health.status === 'healthy' && !report.blockedReason
          ? null
          : (inst.failed_target_digest ?? null));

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
            continuous_healthy_digest = ?,
            continuous_healthy_since_ms = ?,
            last_heartbeat_at = ?,
            last_heartbeat_at_ms = ?,
            last_audit_event_at_ms = COALESCE(?, last_audit_event_at_ms),
            failed_target_digest = ?,
            cleared_failed_target_digest = CASE WHEN ? IS NOT NULL THEN NULL ELSE cleared_failed_target_digest END,
            updated_at = CURRENT_TIMESTAMP
        WHERE installation_id = ?
      `).run(
        hasMergedComponents ? JSON.stringify(mergedComponents) : null,
        nextContinuousDigest,
        nextContinuousSinceMs,
        normalizedReportedAt,
        reportedAtMs,
        auditRecorded ? reportedAtMs : null,
        nextFailedTargetDigest,
        isFailedDesiredTarget ? nextFailedTargetDigest : null,
        report.installationId,
      );

      this._pruneInstallationReports(report.installationId, refNowMs);

      let autoPaused = false;
      if (
        !isStalePreResumeFailure &&
        !inst.paused &&
        (isRollbackCircuitBreak || (inst.auto_pause_on_unhealthy && (report.health.status === 'unhealthy' || report.blockedReason)))
      ) {
        const autoReason = isRollbackCircuitBreak && !inst.auto_pause_on_unhealthy
          ? `circuit_breaker: ${blockedStr}`
          : `auto_paused: ${report.blockedReason ?? `health=${report.health.status}`}`;
        this.db.prepare(`
          UPDATE fleet_installations SET paused=1, pause_reason=?, updated_at=CURRENT_TIMESTAMP WHERE installation_id=?
        `).run(autoReason, report.installationId);
        this._emitEvent(report.installationId, 'auto_paused', { reason: autoReason, reportId: id }, 'system');
        autoPaused = true;
      }

      return { duplicate: false, id, digest, autoPaused, auditRecorded, status: this.statusOne(report.installationId) };
    });
  }

  pause(installationId, reason, { actor = 'operator' } = {}) {
    requireId(installationId, 'installationId');
    if (typeof reason !== 'string' || !reason.trim()) throw new Error('Pause requires a non-empty reason');
    return this._transaction(() => {
      const res = this.db.prepare(`
        UPDATE fleet_installations SET paused=1, pause_reason=?, updated_at=CURRENT_TIMESTAMP WHERE installation_id=?
      `).run(reason.trim(), installationId);
      if (!res.changes) throw new Error(`Unknown installation: ${installationId}`);
      this._emitEvent(installationId, 'paused', { reason: reason.trim() }, actor);
      return this.statusOne(installationId);
    });
  }

  findPreparedEvent(installationId, kind, id) {
    const event = this.db.prepare("SELECT detail, actor FROM fleet_events WHERE installation_id=? AND kind=? AND json_extract(detail,'$.requestId')=?")
      .get(installationId, kind, id);
    return event && { ...event, detail: JSON.parse(event.detail) };
  }

  hasAuthorizedPreparedDigest(installationId, digest) {
    const row = this.db.prepare(`
      SELECT 1 FROM fleet_events
      WHERE installation_id=?
        AND kind IN ('prepared_recovery_authorized', 'prepared_forward_authorized', 'prepared_recovery_unlock_authorized')
        AND (json_extract(detail, '$.digest')=? OR json_extract(detail, '$.successor.previousDigest')=?)
      LIMIT 1
    `).get(installationId, digest, digest);
    return Boolean(row);
  }

  recordPreparedRecovery(request, actor, { forward = false, now = new Date() } = {}) {
    requireNamedPreparedActor(actor);
    return this._transaction(() => {
      (forward ? validatePreparedForward : validatePreparedRecovery)(request, now.getTime());
      this.checkGate(request.installationId, { archiveDigest: request.digest, preparedRecovery: request, forward, now });
      const kind = forward ? 'prepared_forward_authorized' : 'prepared_recovery_authorized';
      const existing = this.findPreparedEvent(request.installationId, kind, request.requestId);
      if (existing) {
        if (forward && existing.actor === actor && recoveryFingerprint(existing.detail) === recoveryFingerprint(request)) return;
        throw Object.assign(new Error('Prepared recovery request was already authorized'), { statusCode: 409 });
      }
      const otherKind = forward ? 'prepared_recovery_authorized' : 'prepared_forward_authorized';
      if (this.findPreparedEvent(request.installationId, otherKind, request.requestId)) {
        throw Object.assign(new Error('Prepared request ID belongs to a different approval'), { statusCode: 409 });
      }
      this._emitEvent(request.installationId, kind, request, actor);
    });
  }

  recordPreparedRejection(installationId, payload, actor) {
    requireNamedPreparedActor(actor);
    return this._transaction(() => {
      const validated = validatePreparedRejection(payload);
      const status = this.statusOne(installationId);
      if (!status.paused || !status.signatureVerified || status.blockedReason !== preparedRecoveryHold) {
        throw Object.assign(new Error('Installation is not in a held prepared recovery state'), { statusCode: 409 });
      }
      const authKind = validated.forward ? 'prepared_forward_authorized' : 'prepared_recovery_authorized';
      const auth = this.findPreparedEvent(installationId, authKind, validated.requestId);
      if (!auth || !isNamedApprovalActor(auth.actor) || auth.actor !== actor) {
        throw Object.assign(new Error('Unknown or mismatched prepared recovery authorization'), { statusCode: 409 });
      }
      const kind = validated.forward ? 'prepared_forward_rejected' : 'prepared_recovery_rejected';
      const detail = {
        requestId: validated.requestId,
        digest: auth.detail.digest,
        baselineRelease: auth.detail.baselineRelease,
        prepared: auth.detail.prepared,
        ...(auth.detail.anchorInstallationId && { anchorInstallationId: auth.detail.anchorInstallationId }),
        ...(auth.detail.firstOnboarding === true && { firstOnboarding: true }),
        rejection: validated.rejection,
        ...(Object.keys(validated.diagnostics).length > 0 && { diagnostics: validated.diagnostics }),
      };
      this._emitEvent(installationId, kind, detail, actor);
      return { kind, detail };
    });
  }

  recordPreparedUnlock(request, actor, now = new Date()) {
    requireNamedPreparedActor(actor);
    return this._transaction(() => {
      validatePreparedUnlock(request, now.getTime());
      const { installationId, recoveryId, requestId } = request;
      const prior = this.findPreparedEvent(installationId, 'prepared_recovery_authorized', recoveryId)
        ?? this.findPreparedEvent(installationId, 'prepared_forward_authorized', recoveryId);
      this.checkGate(installationId, { archiveDigest: request.digest, preparedUnlock: request, priorRecovery: isNamedApprovalActor(prior?.actor) ? prior.detail : null, now });
      const holdPauseReason = this.statusOne(installationId).pauseReason;
      const kind = 'prepared_recovery_unlock_authorized';
      const existing = this.findPreparedEvent(installationId, kind, requestId);
      if (existing) {
        if (existing.actor === actor && (existing.detail.holdPauseReason ?? holdPauseReason) === holdPauseReason &&
            recoveryFingerprint(preparedResumeRequest(existing)) === recoveryFingerprint(request)) return;
        throw Object.assign(new Error('Prepared unlock authorization changed'), { statusCode: 409 });
      }
      if (request.successor) {
        const { previousVersion, previousDigest, version } = request.successor;
        const changed = this.db.prepare(`UPDATE fleet_installations
          SET desired_solution_version=?, desired_archive_digest=?, updated_at=CURRENT_TIMESTAMP
          WHERE installation_id=? AND paused=1 AND desired_solution_version=?
            AND desired_archive_digest=? AND failed_target_digest=?`)
          .run(version, request.digest, installationId, previousVersion, previousDigest, previousDigest).changes;
        if (changed !== 1) throw Object.assign(new Error('Held predecessor changed before unlock'), { statusCode: 409 });
      }
      this._emitEvent(installationId, kind, { ...request, holdPauseReason }, actor);
    });
  }

  recordPreparedResume(installationId, requestId, actor, now = new Date(), confirmationId = null) {
    requireNamedPreparedActor(actor);
    return this._transaction(() => {
      const unlock = this.findPreparedEvent(installationId, 'prepared_recovery_unlock_authorized', requestId);
      const request = preparedResumeRequest(unlock);
      const status = this.statusOne(installationId);
      const kind = 'prepared_recovery_resume_authorized';
      const existing = this.findPreparedEvent(installationId, kind, requestId);
      this.checkGate(installationId, { archiveDigest: request.digest, preparedResume: request, now });
      const detail = preparedResumeAuthorization(status, unlock, request, existing, actor, confirmationId, now);
      if (!detail) return;
      if (confirmationId) {
        if (this.findPreparedEvent(installationId, 'prepared_recovery_resume_reconfirmed', confirmationId)) {
          throw Object.assign(new Error('Prepared resume confirmation ID already used'), { statusCode: 409 });
        }
        this._emitEvent(installationId, 'prepared_recovery_resume_reconfirmed',
          { ...detail, requestId: confirmationId, unlockRequestId: requestId }, actor);
      }
      this._emitEvent(installationId, kind, detail, actor);
    });
  }

  completePreparedResume(installationId, request, now) {
    return this._transaction(() => {
      const status = this.statusOne(installationId);
      const named = this.findPreparedEvent(installationId, 'prepared_recovery_resume_authorized', request.requestId);
      if (!status.paused || !status.signatureVerified || status.healthStatus !== 'healthy' || !status.lastVerifiedAt || status.blockedReason ||
          !isNamedApprovalActor(named?.actor) || named.detail.pauseReason !== status.pauseReason ||
          recoveryFingerprint(named.detail.request) !== recoveryFingerprint(request) || !samePreparedUnlock(status, request)) return false;
      const { confirmationId } = named.detail;
      if (confirmationId) {
        const confirmation = this.findPreparedEvent(installationId, 'prepared_recovery_resume_reconfirmed', confirmationId);
        const { requestId, ...scope } = named.detail;
        if (confirmation?.actor !== named.actor || recoveryFingerprint(confirmation.detail) !==
            recoveryFingerprint({ ...scope, requestId: confirmationId, unlockRequestId: requestId })) return false;
      }
      this.checkGate(installationId, { archiveDigest: request.digest, preparedCompletion: request, now });
      this.db.prepare(`
        UPDATE fleet_installations
        SET paused=0,
            pause_reason=NULL,
            cleared_failed_target_digest=COALESCE(failed_target_digest, cleared_failed_target_digest),
            failed_target_digest=NULL,
            resume_generation=COALESCE(resume_generation, 0) + 1,
            updated_at=CURRENT_TIMESTAMP
        WHERE installation_id=?
      `).run(installationId);
      this._emitEvent(installationId, 'prepared_recovery_resumed', request, named.actor);
      return true;
    });
  }

  resume(installationId, { actor = 'operator' } = {}) {
    requireId(installationId, 'installationId');
    return this._transaction(() => {
      const before = this.statusOne(installationId);
      assertOrdinaryResume(before);
      const res = this.db.prepare(`
        UPDATE fleet_installations
        SET paused=0,
            pause_reason=NULL,
            cleared_failed_target_digest=COALESCE(failed_target_digest, cleared_failed_target_digest),
            failed_target_digest=NULL,
            resume_generation=COALESCE(resume_generation, 0) + 1,
            updated_at=CURRENT_TIMESTAMP
        WHERE installation_id=?
      `).run(installationId);
      if (!res.changes) throw new Error(`Unknown installation: ${installationId}`);
      const after = this.statusOne(installationId);
      this._emitEvent(installationId, 'resumed', {
        resumeGeneration: after.resumeGeneration,
        ...(before.failedTargetDigest ? { clearedFailedTargetDigest: before.failedTargetDigest } : {}),
      }, actor);
      return after;
    });
  }

  listSafeFallbackReleases(installationId, { excludeDigest = null } = {}) {
    const entry = this.statusOne(installationId);
    const recalls = this._activeRecallsSet();
    const compatCtx = { apolloVersion: this.apolloVersion };
    const isSafe = (rel) => {
      if (!rel || !rel.archiveDigest) return false;
      if (excludeDigest && rel.archiveDigest === excludeDigest) return false;
      if (recalls.has(rel.archiveDigest) || rel.recalled) return false;
      if (rel.solution !== entry.desired.solution) return false;
      if (CHANNEL_ORDER[rel.channel] < CHANNEL_ORDER[entry.channel]) return false;
      if (this.requireSignature && !rel.signed) return false;
      if (rel.signature?.signature?.keyId && this._isPublisherKeyRevoked(rel.signature.signature.keyId)) {
        return false;
      }
      if (evaluateCompatibility(entry, rel, null, compatCtx)) {
        return false;
      }
      return true;
    };

    const ordered = [];
    const seen = new Set();
    const addCandidate = (rel) => {
      if (!isSafe(rel) || seen.has(rel.archiveDigest)) return;
      seen.add(rel.archiveDigest);
      ordered.push(rel);
    };

    // 1. Prefer previously verified healthy releases actually observed on this installation.
    const priorReports = this.db.prepare(
      'SELECT actual_json, health_status, last_verified_at FROM fleet_reports WHERE installation_id=? ORDER BY reported_at_ms DESC, rowid DESC LIMIT 100',
    ).all(installationId);
    for (const row of priorReports) {
      if (row.health_status !== 'healthy' || !row.last_verified_at) continue;
      const actual = JSON.parse(row.actual_json);
      if (!actual?.archiveDigest || actual.archiveDigest === excludeDigest) continue;
      const rel = this.getRelease(actual.archiveDigest);
      if (rel) addCandidate(rel);
    }

    // 2. Fall back ONLY to strictly older non-recalled, non-revoked, compatible catalog releases
    //    for the installation's solution & channel (never append newer versions as rollback targets).
    const catalog = this.listReleases({ solution: entry.desired.solution })
      .filter(isSafe)
      .sort((a, b) => {
        const sa = parseSemver(a.solutionVersion);
        const sb = parseSemver(b.solutionVersion);
        if (sa && sb) return compareSemver(sb, sa);
        return String(b.registeredAt ?? '').localeCompare(String(a.registeredAt ?? ''));
      });
    const curVer = entry.actual?.solutionVersion ? parseSemver(entry.actual.solutionVersion) : null;
    if (curVer) {
      for (const rel of catalog) {
        const sv = parseSemver(rel.solutionVersion);
        if (sv && compareSemver(sv, curVer) < 0) addCandidate(rel);
      }
    }

    return ordered;
  }

  checkGate(installationId, options = {}) {
    const now = options.now ?? new Date();
    const entry = this.statusOne(installationId);
    const prepared = options.preparedRecovery ?? options.preparedUnlock ?? options.preparedResume ?? options.preparedCompletion;
    if (options.preparedRecovery) assertHeldPreparedRecovery(entry, options.preparedRecovery, { forward: options.forward });
    else if (options.preparedUnlock) {
      const projected = prepared.successor && entry.desired.archiveDigest !== prepared.digest
        ? successorTarget(entry, prepared) : entry;
      assertPreparedUnlock(projected, options.preparedUnlock, options.priorRecovery);
    }
    else if (options.preparedResume) assertPreparedResume(entry, options.preparedResume);
    else if (options.preparedCompletion && !samePreparedUnlock(entry, options.preparedCompletion)) {
      throw Object.assign(new Error('Prepared completion scope changed'), { statusCode: 409 });
    }
    else if (!options.preparedCompletion && entry.paused) {
      throw new Error(`Promotion blocked: installation ${installationId} is paused (${entry.pauseReason})`);
    }
    const activeFreezes = this.listFreezes();
    const freezeTarget = freezeTargetFromEntry(entry, {
      product: options.entityProduct ?? options.solution ?? entry.desired.solution,
      channel: options.channel ?? entry.channel,
    });
    const hitFreeze = activeFreezes.find(f => isFreezeActiveFor(f, freezeTarget, now));
    if (hitFreeze) {
      throw new Error(`Promotion blocked: active ${hitFreeze.scope} freeze (${hitFreeze.reason})`);
    }

    const expectedCandidateDigest = extractExpectedCandidateDigest(options);
    const digest = options.archiveDigest ?? entry.desired.archiveDigest ?? null;
    if (expectedCandidateDigest && !digest) {
      assertExpectedCandidateDigestPrecondition(expectedCandidateDigest, null, null);
    }
    if (digest) {
      requireDigest(digest);
      const recall = this._getActiveRecall(digest);
      if (recall) {
        throw new Error(`Promotion blocked: archive ${digest} is recalled (${recall.reason})`);
      }
      const catalogRelease = this.getRelease(digest);
      if (prepared) {
        const keys = this.getActivePublisherKeyring();
        const successor = prepared.successor;
        if (successor) {
          const previous = this.getRelease(successor.previousDigest);
          if (!previous || this._getActiveRecall(successor.previousDigest) ||
              (previous.signature?.signature?.keyId && this._isPublisherKeyRevoked(previous.signature.signature.keyId))) {
            throw new Error('Signed predecessor is missing, recalled or revoked');
          }
          assertPreparedRelease({ ...entry, desired: { ...entry.desired, solutionVersion: successor.previousVersion } },
            previous, { digest: successor.previousDigest, signatureSha256: successor.previousSignatureSha256 },
            keys[previous.signature?.signature?.keyId] ? keys : this.publisherPublicKeys);
        }
        const target = options.preparedRecovery ? successorTarget(entry, prepared) :
          (options.preparedUnlock && successor && entry.desired.archiveDigest !== prepared.digest
            ? successorTarget(entry, prepared) : entry);
        assertPreparedRelease(target, catalogRelease, prepared, keys[catalogRelease?.signature?.signature?.keyId]
          ? keys : this.publisherPublicKeys);
      }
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
        ociImage: options.releaseManifest.ociImage ?? null,
        channel: options.releaseManifest.channel ?? null,
        foundryVersion: options.releaseManifest.foundry?.version ?? null,
        compatibility: options.releaseManifest.compatibility ?? null,
        migration: options.releaseManifest.migration ?? null,
        evolve_provenance: options.releaseManifest.evolve_provenance ?? null,
      } : null);
      if (expectedCandidateDigest) {
        assertExpectedCandidateDigestPrecondition(expectedCandidateDigest, releaseMeta, digest);
      }
      const expectedSolution = options.entityProduct ?? entry.desired.solution;
      if (options.solution && options.solution !== expectedSolution) {
        throw new Error(`Promotion blocked: solution ${options.solution} does not match installation solution ${expectedSolution}`);
      }
      const compatError = evaluateCompatibility(entry, releaseMeta, null, {
        apolloVersion: this.apolloVersion,
        ...(options.entityProduct ? { expectedSolution: options.entityProduct } : {}),
        ...(options.channel ? { channel: options.channel } : {}),
      });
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
      if (Array.isArray(entry.suppressionWindows) && entry.suppressionWindows.length > 0 && !options.bypassWindow) {
        const hitSup = entry.suppressionWindows.find(sw =>
          (sw.enforceForAll !== false || migrationMode === 'maintenance') && isWithinSuppressionWindow(sw, now),
        );
        if (hitSup) {
          throw new Error(`Promotion blocked: within suppression window for installation ${installationId}${hitSup.reason ? ` (${hitSup.reason})` : ''}`);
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
              ...(releaseMeta.ociImage ? { ociImage: releaseMeta.ociImage } : {}),
              ...(releaseMeta.evolve_provenance ? { evolve_provenance: releaseMeta.evolve_provenance } : {}),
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
    const hitFreeze = activeFreezes.find(f => isFreezeActiveFor(f, freezeTargetFromEntry(entry), now));
    if (hitFreeze) {
      throw new Error(`Promotion blocked: active ${hitFreeze.scope} freeze (${hitFreeze.reason})`);
    }
    if (!solved || !Array.isArray(solved.steps) || solved.steps.length === 0) {
      return { allowed: true, installationId, channel: entry.channel, drift: entry.drift, planDigest: solved?.planDigest ?? null };
    }

    let anyStepRequiresWindow = Boolean(solved.requiresMaintenanceWindow);
    const plannedVersions = new Map();
    for (const step of solved.steps) {
      const stepFreezeTarget = freezeTargetFromEntry(entry, {
        product: step.product,
        channel: step.channel ?? entry.channel,
      });
      const stepFreeze = activeFreezes.find(f => isFreezeActiveFor(f, stepFreezeTarget, now));
      if (stepFreeze) {
        throw new Error(`Promotion blocked: active ${stepFreeze.scope} freeze for plan step ${step.product} (${stepFreeze.reason})`);
      }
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
      if (stepRel.compatibility?.foundry) {
        const fVer = resolveInstalledFoundryVersion(entry, plannedVersions);
        if (!fVer) {
          throw new Error(
            `Promotion blocked: plan step ${step.product} lacks installed or planned mdn-foundry version required by compatibility.foundry ${stepRel.compatibility.foundry}`,
          );
        }
        if (!satisfiesRange(fVer, stepRel.compatibility.foundry)) {
          throw new Error(
            `Promotion blocked: plan step ${step.product} foundryVersion ${fVer} does not satisfy compatibility.foundry ${stepRel.compatibility.foundry}`,
          );
        }
      }
      const stepKind = stepRel.kind ?? step.kind ?? 'solution';
      if (stepRel.compatibility?.agents && stepKind !== 'agent') {
        const aVer = resolveInstalledAgentsVersion(entry, plannedVersions);
        if (!aVer || !satisfiesRange(aVer, stepRel.compatibility.agents)) {
          throw new Error(
            `Promotion blocked: plan step ${step.product} agents version ${aVer ?? 'none'} does not satisfy compatibility.agents ${stepRel.compatibility.agents}`,
          );
        }
      }
      if (stepRel.compatibility?.node) {
        const nVer = resolveInstalledNodeVersion(entry, plannedVersions);
        if (nVer && !satisfiesRange(nVer, stepRel.compatibility.node)) {
          throw new Error(
            `Promotion blocked: plan step ${step.product} node version ${nVer} does not satisfy compatibility.node ${stepRel.compatibility.node}`,
          );
        }
      }
      if (stepRel.compatibility?.postgres) {
        const pgVer = resolveInstalledPostgresVersion(entry, plannedVersions);
        if (pgVer && !satisfiesRange(pgVer, stepRel.compatibility.postgres)) {
          throw new Error(
            `Promotion blocked: plan step ${step.product} postgres version ${pgVer} does not satisfy compatibility.postgres ${stepRel.compatibility.postgres}`,
          );
        }
      }
      if (stepRel.compatibility?.apollo) {
        const apVer = resolveApolloVersion(entry, plannedVersions, { apolloVersion: this.apolloVersion });
        if (apVer && !satisfiesRange(apVer, stepRel.compatibility.apollo)) {
          throw new Error(
            `Promotion blocked: plan step ${step.product} apollo version ${apVer} does not satisfy compatibility.apollo ${stepRel.compatibility.apollo}`,
          );
        }
      }
      const currentCompVer = plannedVersions.get(step.product)
        ?? entry.components?.[step.product]?.version
        ?? (step.product === entry.actual?.solution ? entry.actual?.solutionVersion : null)
        ?? step.fromVersion;
      if (stepRel.migration?.minFromVersion && currentCompVer && parseSemver(currentCompVer)) {
        if (compareSemver(currentCompVer, stepRel.migration.minFromVersion) < 0) {
          throw new Error(`Promotion blocked: plan step ${step.product} current version ${currentCompVer} is below migration.minFromVersion ${stepRel.migration.minFromVersion}`);
        }
      }
      const stepMode = stepRel.migration?.mode ?? step.migrationMode ?? defaultMigrationMode(stepKind);
      if (stepMode === 'maintenance') anyStepRequiresWindow = true;
      plannedVersions.set(step.product, step.toVersion);
      if (stepKind === 'agent') plannedVersions.set('__kind:agent__', step.toVersion);
    }

    if (entry.maintenanceWindow && !options.bypassWindow) {
      const mustCheckWindow = Boolean(entry.maintenanceWindow.enforceForAll || anyStepRequiresWindow);
      if (mustCheckWindow && !isWithinMaintenanceWindow(entry.maintenanceWindow, now)) {
        throw new Error(`Promotion blocked: multi-step plan requires maintenance window for installation ${installationId}`);
      }
    }
    if (Array.isArray(entry.suppressionWindows) && entry.suppressionWindows.length > 0 && !options.bypassWindow) {
      const hitSup = entry.suppressionWindows.find(sw =>
        (sw.enforceForAll !== false || anyStepRequiresWindow) && isWithinSuppressionWindow(sw, now),
      );
      if (hitSup) {
        throw new Error(`Promotion blocked: multi-step plan blocked by suppression window for installation ${installationId}${hitSup.reason ? ` (${hitSup.reason})` : ''}`);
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

  verifyInstallationBusinessGate(installationId, release, { now = this.nowFn(), gateOverride = null } = {}) {
    const entry = this.statusOne(installationId);
    const gate = gateOverride ?? entry.businessGate ?? null;
    if (!gate) return null;
    if (!release) {
      return verifyStoredPromotion(gate, null, { solution: entry.desired.solution, solutionVersion: entry.desired.solutionVersion, archiveDigest: entry.desired.archiveDigest }, entry.channel, now instanceof Date ? now.getTime() : Date.parse(now));
    }
    const record = this.db.prepare(`
      SELECT b.*, a.acceptance_json, a.acceptance_digest FROM fleet_platform_baselines b
      JOIN fleet_platform_acceptances a ON a.baseline_id=b.baseline_id AND a.id=b.latest_acceptance_id
      WHERE b.baseline_id=?
    `).get(gate.baselineId);
    const nowMs = now instanceof Date ? now.getTime() : Date.parse(now);
    return verifyStoredPromotion(gate, record, release, entry.channel, nowMs);
  }

  // --- Multi-Component Dependency Constraint Solver ---

  solvePlan(installationId, { targetProduct, targetVersion = '*', targetDigest = null, channel = null } = {}) {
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
      entities: entry.entities ?? [],
      targetProduct: targetProduct ?? entry.desired.solution,
      targetVersion,
      targetDigest,
      catalog,
      channel: channel ?? entry.channel,
      recalls,
    });
  }

  computeJointReconcilePlan(installationId, { targets = null, now = this.nowFn(), bypassWindow = false, bypassApproval = false } = {}) {
    requireId(installationId, 'installationId');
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
    if (entry.actual?.entities && typeof entry.actual.entities === 'object') {
      for (const entState of Object.values(entry.actual.entities)) {
        if (entState?.product && entState?.version && !currentComponents[entState.product]) {
          currentComponents[entState.product] = {
            version: entState.version,
            ...(entState.archiveDigest ? { archiveDigest: entState.archiveDigest } : {}),
          };
        }
      }
    }
    const catalog = this.listReleases();
    const recalls = this._activeRecallsSet();
    const solved = solveJointEntityPlan({
      currentComponents,
      entities: entry.entities ?? [],
      baseTarget: {
        product: entry.desired.solution,
        version: entry.desired.solutionVersion,
        digest: entry.desired.archiveDigest,
        channel: entry.channel,
      },
      targetOverrides: targets,
      catalog,
      recalls,
    });

    const activeFreezes = this.listFreezes();
    const entitiesPlan = (entry.entities ?? []).map(ent => {
      const actualEnt = entry.actual?.entities?.[ent.entityId] ?? null;
      const actualComp = entry.actual?.components?.[ent.product] ?? entry.components?.[ent.product] ?? null;
      const actualDigest = actualEnt?.archiveDigest
        ?? actualComp?.archiveDigest
        ?? (ent.product === entry.actual?.solution ? entry.actual?.archiveDigest : null)
        ?? null;
      const actualConfigDigest = actualEnt?.configDigest ?? null;
      const actualSecretDigests = actualEnt?.secretDigests ?? {};
      const actualEffectiveConfigDigest = actualEnt?.effectiveConfigDigest
        ?? computeEffectiveConfigDigest({ configDigest: actualConfigDigest, secretDigests: actualSecretDigests });
      const resolvedProd = solved.resolved?.[ent.product] ?? null;
      const desiredDigest = resolvedProd?.archiveDigest ?? ent.desiredDigest ?? null;
      const digestDrifted = Boolean(desiredDigest && actualDigest !== desiredDigest);
      const configDrifted = Boolean(ent.configDigest && actualConfigDigest !== ent.configDigest);
      const secretDrifted = Boolean(
        ent.secretRefs.length > 0 &&
        canonicalJson(actualSecretDigests) !== canonicalJson(ent.secretDigests),
      );
      const effectiveDrifted = Boolean(
        ent.effectiveConfigDigest && actualEffectiveConfigDigest !== ent.effectiveConfigDigest,
      );
      const configDiff = diffEntityConfigAndSecrets({
        current: {
          configOverrides: null,
          configDigest: actualConfigDigest,
          secretRefs: Object.keys(actualSecretDigests).map(name => ({ name, version: null })),
          secretDigests: actualSecretDigests,
        },
        proposed: {
          configOverrides: ent.configOverrides,
          configDigest: ent.configDigest,
          secretRefs: ent.secretRefs,
          secretDigests: ent.secretDigests,
        },
      });
      const entFreeze = activeFreezes.find(f => isFreezeActiveFor(f, freezeTargetFromEntry(entry, {
        product: ent.product,
        channel: ent.channel,
      }), now));
      return {
        entityId: ent.entityId,
        product: ent.product,
        kind: ent.kind,
        channel: ent.channel,
        currentDigest: actualDigest,
        desiredVersion: resolvedProd?.version ?? ent.desiredVersion,
        desiredDigest,
        configDigest: ent.configDigest,
        secretRefs: ent.secretRefs,
        secretDigests: ent.secretDigests,
        effectiveConfigDigest: ent.effectiveConfigDigest,
        actualEffectiveConfigDigest,
        digestDrifted,
        configDrifted,
        secretDrifted,
        effectiveDrifted,
        configDiff,
        frozenBy: entFreeze ? { id: entFreeze.id, scope: entFreeze.scope, reason: entFreeze.reason } : null,
      };
    });

    const gateReasons = [];
    let gateAllowed = true;
    try {
      if (solved.steps.length > 0) {
        this.checkPlanGate(installationId, solved, { now, bypassWindow, bypassApproval });
      } else {
        if (entry.paused) throw new Error(`Promotion blocked: installation ${installationId} is paused (${entry.pauseReason})`);
        const hitFreeze = activeFreezes.find(f => isFreezeActiveFor(f, freezeTargetFromEntry(entry), now));
        if (hitFreeze) throw new Error(`Promotion blocked: active ${hitFreeze.scope} freeze (${hitFreeze.reason})`);
      }
    } catch (err) {
      gateAllowed = false;
      gateReasons.push(err.message);
    }
    for (const ep of entitiesPlan) {
      if (ep.effectiveDrifted && !ep.digestDrifted) {
        try {
          this.checkEntityConfigGate(installationId, ep.entityId, {
            effectiveConfigDigest: ep.effectiveConfigDigest,
            configDigest: ep.configDigest,
            product: ep.product,
            channel: ep.channel,
            now,
            bypassWindow,
            bypassApproval,
          });
        } catch (err) {
          gateAllowed = false;
          gateReasons.push(err.message);
        }
      }
    }

    return {
      installationId,
      channel: entry.channel,
      planDigest: solved.planDigest,
      steps: solved.steps,
      resolved: solved.resolved ?? {},
      requiresMaintenanceWindow: Boolean(solved.requiresMaintenanceWindow),
      entities: entitiesPlan,
      gates: {
        allowed: gateAllowed,
        reasons: gateReasons,
      },
    };
  }

  // --- Wave Planning & Autonomous Waves ---

  planWave(options) {
    const solution = requireId(options.solution, 'solution');
    const archiveDigest = requireDigest(options.archiveDigest);
    const expectedCandidateDigest = extractExpectedCandidateDigest(options);
    const recall = this._getActiveRecall(archiveDigest);
    if (recall) {
      throw new Error(`Cannot plan wave for recalled archive ${archiveDigest} (${recall.reason})`);
    }
    const releaseMeta = this.getRelease(archiveDigest);
    if (expectedCandidateDigest) {
      assertExpectedCandidateDigestPrecondition(expectedCandidateDigest, releaseMeta, archiveDigest);
    }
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
      const freeze = activeFreezes.find(f => isFreezeActiveFor(f, freezeTargetFromEntry(entry, { product: solution, channel: entry.channel }), now));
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
      const compatError = evaluateCompatibility(entry, releaseMeta, null, { apolloVersion: this.apolloVersion });
      if (compatError) {
        skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: compatError });
        continue;
      }
      if (Array.isArray(entry.suppressionWindows) && entry.suppressionWindows.length > 0) {
        const migMode = releaseMeta?.migration?.mode ?? defaultMigrationMode(releaseMeta?.kind ?? 'solution');
        const hitSup = entry.suppressionWindows.find(sw =>
          (sw.enforceForAll !== false || migMode === 'maintenance') && isWithinSuppressionWindow(sw, now),
        );
        if (hitSup) {
          skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: `suppressed: ${hitSup.reason ?? 'suppression_window'}` });
          continue;
        }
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

  _snapshotInstallationDesired(installationId) {
    const row = this.db.prepare(`
      SELECT i.desired_solution_version, i.desired_archive_digest, r.oci_image AS desired_oci_image
      FROM fleet_installations i
      LEFT JOIN fleet_releases r ON r.archive_digest = i.desired_archive_digest
      WHERE i.installation_id = ?
    `).get(installationId);
    return {
      version: row?.desired_solution_version ?? null,
      archiveDigest: row?.desired_archive_digest ?? null,
      ociImage: row?.desired_oci_image ?? null,
    };
  }

  _restoreWaveTargetDesiredStates(waveRow, { includeCompleted = false } = {}) {
    const targets = this.db.prepare(
      'SELECT * FROM fleet_wave_targets WHERE wave_id=? ORDER BY batch_index, installation_id',
    ).all(waveRow.id);
    const eligibleStates = includeCompleted
      ? new Set(['rolling', 'soaking', 'failed', 'completed'])
      : new Set(['rolling', 'soaking', 'failed']);
    const restored = [];
    for (const t of targets) {
      if (!eligibleStates.has(t.state)) continue;
      if (!t.previous_desired_version) continue;
      const upd = this.db.prepare(`
        UPDATE fleet_installations
        SET desired_solution_version = ?,
            desired_archive_digest = ?,
            updated_at = CURRENT_TIMESTAMP
        WHERE installation_id = ?
          AND desired_archive_digest = ?
      `).run(
        t.previous_desired_version,
        t.previous_desired_archive_digest ?? null,
        t.installation_id,
        waveRow.archive_digest,
      );
      if (upd.changes > 0) {
        if (t.state !== 'failed') {
          this.db.prepare(`
            UPDATE fleet_wave_targets
            SET state = 'rolled_back', detail = COALESCE(detail, 'restored_previous_desired'), updated_at = CURRENT_TIMESTAMP
            WHERE wave_id = ? AND installation_id = ?
          `).run(waveRow.id, t.installation_id);
        }
        restored.push({
          installationId: t.installation_id,
          restoredVersion: t.previous_desired_version,
          restoredArchiveDigest: t.previous_desired_archive_digest ?? null,
          restoredOciImage: t.previous_desired_oci_image ?? null,
        });
      }
    }
    return restored;
  }

  _formatWave(row) {
    if (!row) return null;
    const targets = this.db.prepare(
      'SELECT * FROM fleet_wave_targets WHERE wave_id=? ORDER BY batch_index, installation_id',
    ).all(row.id).map(t => ({
      installationId: t.installation_id,
      batchIndex: t.batch_index,
      state: t.state,
      healthySinceMs: t.healthy_since_ms ?? null,
      detail: t.detail,
      previousDesiredVersion: t.previous_desired_version ?? null,
      previousDesiredArchiveDigest: t.previous_desired_archive_digest ?? null,
      previousDesiredOciImage: t.previous_desired_oci_image ?? null,
      updatedAt: t.updated_at,
    }));
    return {
      id: row.id,
      solution: row.solution,
      solutionVersion: row.solution_version,
      archiveDigest: row.archive_digest,
      expected_candidate_digest: row.expected_candidate_digest ?? null,
      channel: row.channel,
      stage: row.stage,
      batchSizes: JSON.parse(row.batch_sizes_json),
      soakSeconds: row.soak_seconds,
      autoRecallOnCanaryFailure: Boolean(row.auto_recall_on_canary_failure),
      sloPolicy: row.slo_policy_json ? JSON.parse(row.slo_policy_json) : null,
      sloEvaluation: row.slo_evaluation_json ? JSON.parse(row.slo_evaluation_json) : null,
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
    const expectedCandidateDigest = extractExpectedCandidateDigest(options);
    const rel = this.getRelease(archiveDigest);
    if (expectedCandidateDigest) {
      assertExpectedCandidateDigestPrecondition(expectedCandidateDigest, rel, archiveDigest);
    }
    const solutionVersion = options.solutionVersion ?? rel?.solutionVersion;
    if (!solutionVersion) throw new Error('createWave requires a registered release or explicit solutionVersion');
    const batchSizes = Array.isArray(options.batchSizes) && options.batchSizes.length
      ? options.batchSizes.map(n => Math.max(1, Number(n)))
      : [1, 100];
    const soakSeconds = Math.max(0, Number(options.soakSeconds ?? 300));
    const autoRecall = options.autoRecallOnCanaryFailure === undefined ? 1 : (options.autoRecallOnCanaryFailure ? 1 : 0);
    const sloPolicy = validateSloPolicy(options.sloPolicy, { allowLoopback: this.allowLoopbackWebhooks });
    const sloPolicyJson = sloPolicy ? JSON.stringify(sloPolicy) : null;

    const plan = this.planWave({
      solution,
      archiveDigest,
      expected_candidate_digest: expectedCandidateDigest,
      channel: options.channel,
      stage: options.stage,
      canaryLimit: batchSizes[0],
      now: options.now,
    });
    const ordered = [...plan.canary, ...plan.remaining];
    if (ordered.length === 0) {
      throw new Error(`No eligible installations to roll out ${solution}@${solutionVersion}`);
    }

    return this._transaction(() => {
      const id = randomUUID();
      this.db.prepare(`
        INSERT INTO fleet_waves (
          id, solution, solution_version, archive_digest, expected_candidate_digest, channel, stage, batch_sizes_json, soak_seconds, auto_recall_on_canary_failure, slo_policy_json, current_batch, state
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'pending')
      `).run(id, solution, solutionVersion, archiveDigest, expectedCandidateDigest, options.channel ?? null, options.stage ?? null, JSON.stringify(batchSizes), soakSeconds, autoRecall, sloPolicyJson);

      let cursor = 0;
      let batchIndex = 0;
      while (cursor < ordered.length) {
        const size = batchSizes[Math.min(batchIndex, batchSizes.length - 1)];
        const slice = ordered.slice(cursor, cursor + size);
        for (const item of slice) {
          const prevDesired = this._snapshotInstallationDesired(item.installationId);
          this.db.prepare(`
            INSERT INTO fleet_wave_targets (
              wave_id, installation_id, batch_index, state,
              previous_desired_version, previous_desired_archive_digest, previous_desired_oci_image
            )
            VALUES (?, ?, ?, 'pending', ?, ?, ?)
          `).run(
            id,
            item.installationId,
            batchIndex,
            prevDesired.version,
            prevDesired.archiveDigest,
            prevDesired.ociImage,
          );
        }
        cursor += slice.length;
        batchIndex += 1;
      }

      this._emitEvent(
        '__wave__',
        'wave_created',
        {
          id,
          solution,
          solutionVersion,
          archiveDigest,
          ...(expectedCandidateDigest ? { expected_candidate_digest: expectedCandidateDigest } : {}),
          targetCount: ordered.length,
          batches: batchIndex,
        },
        options.actor ?? 'operator',
      );
      return this.getWave(id);
    });
  }

  getWave(waveId) {
    return this._formatWave(this.db.prepare('SELECT * FROM fleet_waves WHERE id=?').get(waveId));
  }

  listWaves(filter = {}) {
    let sql = 'SELECT * FROM fleet_waves';
    const params = [];
    if (Array.isArray(filter.states) && filter.states.length > 0) {
      sql += ` WHERE state IN (${filter.states.map(() => '?').join(',')})`;
      params.push(...filter.states);
    } else if (filter.state) {
      sql += ' WHERE state = ?';
      params.push(filter.state);
    }
    sql += ' ORDER BY created_at DESC';
    return this.db.prepare(sql).all(...params).map(row => this._formatWave(row));
  }

  haltWave(waveId, reason, { restoreDesired = true, includeCompleted = false, actor = 'operator' } = {}, lease) {
    if (typeof reason !== 'string' || !reason.trim()) throw new Error('haltWave requires a non-empty reason');
    return this._transaction(() => {
      const waveRow = this.db.prepare('SELECT * FROM fleet_waves WHERE id=?').get(waveId);
      const res = this.db.prepare(`
        UPDATE fleet_waves SET state='halted', halt_reason=?, updated_at=CURRENT_TIMESTAMP WHERE id=? AND state IN ('pending','rolling','soaking')
      `).run(reason.trim(), waveId);
      if (!res.changes) throw new Error(`Wave ${waveId} cannot be halted (not active)`);
      const restoredTargets = restoreDesired && waveRow
        ? this._restoreWaveTargetDesiredStates(waveRow, { includeCompleted })
        : [];
      this._emitEvent(
        '__wave__',
        'wave_halted',
        { id: waveId, reason: reason.trim(), restoreDesired: Boolean(restoreDesired), restoredTargets },
        actor,
      );
      return this.getWave(waveId);
    }, lease);
  }

  _evaluateWaveTargetEligibility(installationId, releaseMeta, activeFreezes, nowDate) {
    const status = this.statusOne(installationId);
    if (status.paused) {
      return { ok: false, kind: 'skip', reason: `paused: ${status.pauseReason ?? 'paused'}` };
    }
    const freezeTarget = freezeTargetFromEntry(status, {
      product: releaseMeta?.solution ?? status.desired.solution,
      channel: status.channel,
    });
    const hitFreeze = activeFreezes.find(f => isFreezeActiveFor(f, freezeTarget, nowDate));
    if (hitFreeze) {
      return { ok: false, kind: 'defer', reason: `frozen: ${hitFreeze.scope} (${hitFreeze.reason})` };
    }
    const compatErr = evaluateCompatibility(status, releaseMeta, null, { apolloVersion: this.apolloVersion });
    if (compatErr) {
      return { ok: false, kind: 'skip', reason: `incompatible: ${compatErr}` };
    }
    if (Array.isArray(status.suppressionWindows) && status.suppressionWindows.length > 0) {
      const migMode = releaseMeta?.migration?.mode ?? defaultMigrationMode(releaseMeta?.kind ?? 'solution');
      const hitSup = status.suppressionWindows.find(sw =>
        (sw.enforceForAll !== false || migMode === 'maintenance') && isWithinSuppressionWindow(sw, nowDate),
      );
      if (hitSup) {
        return { ok: false, kind: 'defer', reason: `suppressed: ${hitSup.reason ?? 'suppression_window'}` };
      }
    }
    return { ok: true, status };
  }

  _launchWaveTarget(wave, target) {
    const snap = this._snapshotInstallationDesired(target.installation_id);
    const keepPrevVersion = snap.archiveDigest !== wave.archive_digest
      ? (snap.version ?? target.previous_desired_version ?? null)
      : (target.previous_desired_version ?? null);
    const keepPrevDigest = snap.archiveDigest !== wave.archive_digest
      ? (snap.archiveDigest ?? target.previous_desired_archive_digest ?? null)
      : (target.previous_desired_archive_digest ?? null);
    const keepPrevOci = snap.archiveDigest !== wave.archive_digest
      ? (snap.ociImage ?? target.previous_desired_oci_image ?? null)
      : (target.previous_desired_oci_image ?? null);
    this.db.prepare(`
      UPDATE fleet_installations
      SET desired_solution_version=?,
          desired_archive_digest=?,
          cleared_failed_target_digest=CASE WHEN failed_target_digest IS NOT NULL THEN failed_target_digest ELSE cleared_failed_target_digest END,
          resume_generation=CASE WHEN failed_target_digest IS NOT NULL THEN COALESCE(resume_generation, 0) + 1 ELSE COALESCE(resume_generation, 0) END,
          failed_target_digest=NULL,
          updated_at=CURRENT_TIMESTAMP
      WHERE installation_id=?
    `).run(wave.solution_version, wave.archive_digest, target.installation_id);
    this.db.prepare(`
      UPDATE fleet_wave_targets
      SET state='rolling',
          detail=NULL,
          previous_desired_version=?,
          previous_desired_archive_digest=?,
          previous_desired_oci_image=?,
          updated_at=CURRENT_TIMESTAMP
      WHERE wave_id=? AND installation_id=?
    `).run(keepPrevVersion, keepPrevDigest, keepPrevOci, wave.id, target.installation_id);
  }

  _collectWaveSloEvaluation(wave, batchTargets, { prometheusMetrics = null, nowDate = new Date() } = {}) {
    const sloPolicy = wave.slo_policy_json ? JSON.parse(wave.slo_policy_json) : null;
    if (!sloPolicy) return null;

    const canaryIds = batchTargets
      .filter(t => t.state !== 'skipped' && t.state !== 'pending')
      .map(t => t.installation_id);
    const canaryIdSet = new Set(canaryIds);

    const canarySamples = [];
    const reportStmt = this.db.prepare(
      `SELECT actual_json, health_metrics_json, reported_at_ms
       FROM fleet_reports
       WHERE installation_id = ? AND health_metrics_json IS NOT NULL
       ORDER BY reported_at_ms DESC, rowid DESC LIMIT 100`,
    );
    const rollingStmt = this.db.prepare(
      'SELECT * FROM fleet_digest_metrics WHERE installation_id=? AND archive_digest=?',
    );
    for (const t of batchTargets) {
      if (!canaryIdSet.has(t.installation_id)) continue;
      const sinceMs = t.healthy_since_ms !== null && t.healthy_since_ms !== undefined
        ? Number(t.healthy_since_ms)
        : null;
      const rows = reportStmt.all(t.installation_id);
      let foundForTarget = 0;
      for (const r of rows) {
        const actual = r.actual_json ? JSON.parse(r.actual_json) : null;
        if (actual?.archiveDigest !== wave.archive_digest) continue;
        if (sinceMs !== null && Number(r.reported_at_ms) < sinceMs) continue;
        const m = r.health_metrics_json ? JSON.parse(r.health_metrics_json) : null;
        if (m) {
          canarySamples.push(m);
          foundForTarget += 1;
        }
      }
      if (foundForTarget === 0) {
        const roll = rollingStmt.get(t.installation_id, wave.archive_digest);
        if (roll?.latest_metrics_json) {
          canarySamples.push(JSON.parse(roll.latest_metrics_json));
        }
      }
    }

    const recalls = this._activeRecallsSet();
    const allInsts = this.status();
    const baselineIds = [];
    const baselineSamples = [];
    for (const inst of allInsts) {
      if (canaryIdSet.has(inst.installationId)) continue;
      if (inst.desired.solution !== wave.solution) continue;
      if (wave.stage && inst.stage !== wave.stage) continue;
      if (inst.healthStatus !== 'healthy' || inst.blockedReason) continue;
      const actualDigest = inst.actual?.archiveDigest;
      if (!actualDigest || actualDigest === wave.archive_digest || recalls.has(actualDigest)) continue;
      const rows = reportStmt.all(inst.installationId);
      let found = 0;
      for (const r of rows) {
        if (found >= 50) break;
        const actual = r.actual_json ? JSON.parse(r.actual_json) : null;
        if (actual?.archiveDigest !== actualDigest) continue;
        const m = r.health_metrics_json ? JSON.parse(r.health_metrics_json) : null;
        if (m) {
          baselineSamples.push(m);
          found += 1;
        }
      }
      if (found === 0) {
        const roll = rollingStmt.get(inst.installationId, actualDigest);
        if (roll?.latest_metrics_json) {
          baselineSamples.push(JSON.parse(roll.latest_metrics_json));
          found += 1;
        }
      }
      if (found > 0) baselineIds.push(inst.installationId);
    }

    const evaluation = evaluateCanarySlo({
      policy: sloPolicy,
      canarySamples,
      baselineSamples,
      prometheusMetrics,
      evaluatedAt: nowDate.toISOString(),
    });
    return {
      ...evaluation,
      batchIndex: wave.current_batch,
      canaryInstallations: canaryIds,
      baselineInstallations: baselineIds,
    };
  }

  getWaveSloReport(waveId, { prometheusMetrics = null, now = this.nowFn() } = {}) {
    const waveRow = this.db.prepare('SELECT * FROM fleet_waves WHERE id=?').get(waveId);
    if (!waveRow) throw new Error(`Unknown wave: ${waveId}`);
    const nowDate = now instanceof Date ? now : new Date(Date.parse(now));
    const wave = this._formatWave(waveRow);
    const targets = this.db.prepare(
      'SELECT * FROM fleet_wave_targets WHERE wave_id=? ORDER BY batch_index, installation_id',
    ).all(waveId);
    const batchTargets = targets.filter(t => t.batch_index === waveRow.current_batch);
    const liveEvaluation = waveRow.slo_policy_json
      ? this._collectWaveSloEvaluation(waveRow, batchTargets, { prometheusMetrics, nowDate })
      : null;
    const digestMetrics = batchTargets.map(t => {
      const row = this.db.prepare(
        'SELECT * FROM fleet_digest_metrics WHERE installation_id=? AND archive_digest=?',
      ).get(t.installation_id, waveRow.archive_digest);
      return {
        installationId: t.installation_id,
        state: t.state,
        rollingMetrics: formatRollingDigestMetricsRow(row),
      };
    });
    return {
      waveId: wave.id,
      solution: wave.solution,
      solutionVersion: wave.solutionVersion,
      archiveDigest: wave.archiveDigest,
      state: wave.state,
      haltReason: wave.haltReason,
      currentBatch: wave.currentBatch,
      sloPolicy: wave.sloPolicy,
      persistedEvaluation: wave.sloEvaluation,
      liveEvaluation,
      canaryDigestMetrics: digestMetrics,
    };
  }

  tickWave(waveId, { now = new Date(), prometheusMetrics = null } = {}, lease) {
    const nowDate = now instanceof Date ? now : new Date(Date.parse(now));
    const nowMs = nowDate.getTime();
    if (Number.isNaN(nowMs)) throw new Error(`Invalid tickWave timestamp: ${now}`);

    return this._transaction(() => {
      const wave = this.db.prepare('SELECT * FROM fleet_waves WHERE id=?').get(waveId);
      if (!wave) throw new Error(`Unknown wave: ${waveId}`);
      if (wave.state === 'completed' || wave.state === 'halted') {
        return this.getWave(waveId);
      }

      const recall = this._getActiveRecall(wave.archive_digest);
      if (recall) {
        const reason = `archive_recalled: ${recall.reason}`;
        this.db.prepare(`
          UPDATE fleet_waves SET state='halted', halt_reason=?, updated_at=CURRENT_TIMESTAMP WHERE id=?
        `).run(reason, waveId);
        const restoredTargets = this._restoreWaveTargetDesiredStates(wave, { includeCompleted: false });
        this._emitEvent(
          '__wave__',
          'wave_halted',
          { id: waveId, reason, restoreDesired: true, restoredTargets },
          'reconciler',
        );
        return this.getWave(waveId);
      }

      const releaseMeta = this.getRelease(wave.archive_digest);
      const activeFreezes = this.listFreezes();
      let targets = this.db.prepare('SELECT * FROM fleet_wave_targets WHERE wave_id=? ORDER BY batch_index, installation_id').all(waveId);
      const maxBatch = Math.max(...targets.map(t => t.batch_index));
      const activeBatch = wave.current_batch;
      let batchTargets = targets.filter(t => t.batch_index === activeBatch);

      if (wave.state === 'pending' || batchTargets.some(t => t.state === 'pending')) {
        let launchedAny = false;
        let deferredAny = false;
        const skippedReasons = [];
        for (const t of batchTargets) {
          if (t.state !== 'pending') continue;
          const elig = this._evaluateWaveTargetEligibility(t.installation_id, releaseMeta, activeFreezes, nowDate);
          if (elig.ok) {
            this._launchWaveTarget(wave, t);
            launchedAny = true;
          } else if (elig.kind === 'skip') {
            this.db.prepare(`
              UPDATE fleet_wave_targets SET state='skipped', detail=?, updated_at=CURRENT_TIMESTAMP WHERE wave_id=? AND installation_id=?
            `).run(elig.reason, waveId, t.installation_id);
            this._emitEvent('__wave__', 'wave_target_skipped', { id: waveId, batch: activeBatch, installationId: t.installation_id, reason: elig.reason }, 'reconciler');
            skippedReasons.push(`${t.installation_id}:${elig.reason}`);
          } else {
            this.db.prepare(`
              UPDATE fleet_wave_targets SET detail=?, updated_at=CURRENT_TIMESTAMP WHERE wave_id=? AND installation_id=?
            `).run(elig.reason, waveId, t.installation_id);
            deferredAny = true;
          }
        }
        if (launchedAny) {
          this.db.prepare(`UPDATE fleet_waves SET state='rolling', updated_at=CURRENT_TIMESTAMP WHERE id=?`).run(waveId);
        } else if (wave.state === 'pending' && !deferredAny && skippedReasons.length > 0) {
          const reason = `batch_${activeBatch}_no_eligible_targets:${skippedReasons.join(',')}`;
          this.db.prepare(`UPDATE fleet_waves SET state='halted', halt_reason=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`).run(reason, waveId);
          this._emitEvent('__wave__', 'wave_auto_halted', { id: waveId, batch: activeBatch, reason, restoredTargets: [] }, 'reconciler');
          return this.getWave(waveId);
        }
        targets = this.db.prepare('SELECT * FROM fleet_wave_targets WHERE wave_id=? ORDER BY batch_index, installation_id').all(waveId);
        batchTargets = targets.filter(t => t.batch_index === activeBatch);
      }

      let allSoaked = true;
      let anySoaking = false;
      const readyToComplete = [];
      for (const t of batchTargets) {
        if (t.state === 'skipped') continue;
        if (t.state === 'pending') {
          allSoaked = false;
          continue;
        }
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
          const restoredTargets = this._restoreWaveTargetDesiredStates(wave, { includeCompleted: false });
          if (!status.paused) {
            this.db.prepare(`
              UPDATE fleet_installations SET paused=1, pause_reason=?, updated_at=CURRENT_TIMESTAMP WHERE installation_id=?
            `).run(`wave_halted: ${reason}`, t.installation_id);
          }
          this._emitEvent(
            '__wave__',
            'wave_auto_halted',
            { id: waveId, batch: activeBatch, installationId: t.installation_id, reason, restoredTargets },
            'reconciler',
          );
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
          Boolean(status.lastVerifiedAt) &&
          (!wave.expected_candidate_digest || status.active_candidate_digest === wave.expected_candidate_digest);
        if (!reachedTarget) {
          if (t.healthy_since_ms) {
            this.db.prepare(`
              UPDATE fleet_wave_targets SET state='rolling', healthy_since_ms=NULL, updated_at=CURRENT_TIMESTAMP WHERE wave_id=? AND installation_id=?
            `).run(waveId, t.installation_id);
          }
          allSoaked = false;
          continue;
        }

        // Anchor soak strictly to Hub-observed continuous_healthy_since_ms (never client-supplied lastVerifiedAt).
        const continuousSinceMs = this.getContinuousHealthySinceMs(t.installation_id, wave.archive_digest);
        const prevSinceMs = t.healthy_since_ms !== null && t.healthy_since_ms !== undefined ? Number(t.healthy_since_ms) : null;
        const healthySinceMs = continuousSinceMs !== null
          ? (prevSinceMs !== null ? Math.max(prevSinceMs, continuousSinceMs) : continuousSinceMs)
          : (prevSinceMs ?? nowMs);
        if (prevSinceMs === null || prevSinceMs !== healthySinceMs) {
          this.db.prepare(`
            UPDATE fleet_wave_targets SET state='soaking', healthy_since_ms=?, updated_at=CURRENT_TIMESTAMP WHERE wave_id=? AND installation_id=?
          `).run(healthySinceMs, waveId, t.installation_id);
          t.healthy_since_ms = healthySinceMs;
        }
        anySoaking = true;
        const elapsedSeconds = (nowMs - healthySinceMs) / 1000;
        if (elapsedSeconds >= wave.soak_seconds) {
          readyToComplete.push(t);
        } else {
          allSoaked = false;
        }
      }

      // Evaluate declarative Canary SLO policy against structured metrics & healthy baseline.
      let sloEval = null;
      if (wave.slo_policy_json && (anySoaking || readyToComplete.length > 0)) {
        sloEval = this._collectWaveSloEvaluation(wave, batchTargets, { prometheusMetrics, nowDate });
        const sloEvalJson = JSON.stringify(sloEval);
        this.db.prepare(
          'UPDATE fleet_waves SET slo_evaluation_json=?, updated_at=CURRENT_TIMESTAMP WHERE id=?',
        ).run(sloEvalJson, waveId);

        if (sloEval.verdict === 'breach') {
          const breachCodes = sloEval.breaches.map(b => b.code).join(',');
          const reason = `batch_${activeBatch}_slo_breach:${breachCodes}`;
          for (const t of batchTargets) {
            if (t.state === 'skipped' || t.state === 'pending') continue;
            this.db.prepare(`
              UPDATE fleet_wave_targets SET state='failed', detail=?, updated_at=CURRENT_TIMESTAMP WHERE wave_id=? AND installation_id=?
            `).run(reason, waveId, t.installation_id);
            const st = this.statusOne(t.installation_id);
            if (!st.paused) {
              this.db.prepare(`
                UPDATE fleet_installations SET paused=1, pause_reason=?, updated_at=CURRENT_TIMESTAMP WHERE installation_id=?
              `).run(`wave_halted: ${reason}`, t.installation_id);
            }
          }
          this.db.prepare(`
            UPDATE fleet_waves SET state='halted', halt_reason=?, slo_evaluation_json=?, updated_at=CURRENT_TIMESTAMP WHERE id=?
          `).run(reason, sloEvalJson, waveId);
          const restoredTargets = this._restoreWaveTargetDesiredStates(wave, { includeCompleted: false });
          this._emitEvent(
            '__wave__',
            'wave_slo_breached',
            { id: waveId, batch: activeBatch, reason, breaches: sloEval.breaches, canary: sloEval.canary, baseline: sloEval.baseline },
            'reconciler',
          );
          this._emitEvent(
            '__wave__',
            'wave_auto_halted',
            { id: waveId, batch: activeBatch, reason, restoredTargets, sloBreaches: sloEval.breaches },
            'reconciler',
          );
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
        if (sloEval.verdict === 'insufficient_data') {
          allSoaked = false;
        }
      }

      if (!sloEval || sloEval.verdict === 'pass') {
        for (const t of readyToComplete) {
          this.db.prepare(`
            UPDATE fleet_wave_targets SET state='completed', updated_at=CURRENT_TIMESTAMP WHERE wave_id=? AND installation_id=?
          `).run(waveId, t.installation_id);
        }
        if (sloEval && allSoaked) {
          this._emitEvent(
            '__wave__',
            'wave_slo_passed',
            { id: waveId, batch: activeBatch, canary: sloEval.canary, baseline: sloEval.baseline },
            'reconciler',
          );
        }
      }

      if (allSoaked) {
        if (activeBatch >= maxBatch) {
          this.db.prepare(`UPDATE fleet_waves SET state='completed', updated_at=CURRENT_TIMESTAMP WHERE id=?`).run(waveId);
          this._emitEvent('__wave__', 'wave_completed', { id: waveId, archiveDigest: wave.archive_digest }, 'reconciler');
        } else {
          const nextBatch = activeBatch + 1;
          const nextTargets = targets.filter(t => t.batch_index === nextBatch);
          const launchedIds = [];
          const deferredIds = [];
          const skippedReasons = [];
          for (const nt of nextTargets) {
            const elig = this._evaluateWaveTargetEligibility(nt.installation_id, releaseMeta, activeFreezes, nowDate);
            if (elig.ok) {
              this._launchWaveTarget(wave, nt);
              launchedIds.push(nt.installation_id);
            } else if (elig.kind === 'skip') {
              this.db.prepare(`
                UPDATE fleet_wave_targets SET state='skipped', detail=?, updated_at=CURRENT_TIMESTAMP WHERE wave_id=? AND installation_id=?
              `).run(elig.reason, waveId, nt.installation_id);
              this._emitEvent('__wave__', 'wave_target_skipped', { id: waveId, batch: nextBatch, installationId: nt.installation_id, reason: elig.reason }, 'reconciler');
              skippedReasons.push(`${nt.installation_id}:${elig.reason}`);
            } else {
              this.db.prepare(`
                UPDATE fleet_wave_targets SET detail=?, updated_at=CURRENT_TIMESTAMP WHERE wave_id=? AND installation_id=?
              `).run(elig.reason, waveId, nt.installation_id);
              deferredIds.push(nt.installation_id);
            }
          }
          if (launchedIds.length > 0) {
            this.db.prepare(`
              UPDATE fleet_waves SET current_batch=?, state='rolling', updated_at=CURRENT_TIMESTAMP WHERE id=?
            `).run(nextBatch, waveId);
            this._emitEvent('__wave__', 'wave_batch_promoted', { id: waveId, nextBatch, targets: launchedIds, ...(skippedReasons.length ? { skipped: skippedReasons } : {}) }, 'reconciler');
          } else if (deferredIds.length > 0) {
            this.db.prepare(`UPDATE fleet_waves SET state='soaking', updated_at=CURRENT_TIMESTAMP WHERE id=?`).run(waveId);
          } else {
            const reason = `batch_${nextBatch}_no_eligible_targets:${skippedReasons.join(',')}`;
            this.db.prepare(`UPDATE fleet_waves SET state='halted', halt_reason=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`).run(reason, waveId);
            this._emitEvent('__wave__', 'wave_auto_halted', { id: waveId, batch: nextBatch, reason, restoredTargets: [] }, 'reconciler');
          }
        }
      } else if (anySoaking) {
        this.db.prepare(`UPDATE fleet_waves SET state='soaking', updated_at=CURRENT_TIMESTAMP WHERE id=?`).run(waveId);
      }

      return this.getWave(waveId);
    }, lease);
  }

  // --- Channel Auto-Promotion, Overlay Desired State, Stale & CR Expiry ---

  setDesiredOverlay({ installationId, overlayDigest = null, overlayConfigDigest = null, actor = 'operator' }) {
    requireId(installationId, 'installationId');
    const od = optionalDigest(overlayDigest);
    const ocd = optionalDigest(overlayConfigDigest);
    return this._transaction(() => {
      const res = this.db.prepare(`
        UPDATE fleet_installations
        SET desired_overlay_digest = ?, desired_overlay_config_digest = ?, updated_at = CURRENT_TIMESTAMP
        WHERE installation_id = ?
      `).run(od, ocd, installationId);
      if (!res.changes) throw new Error(`Unknown installation: ${installationId}`);
      this._emitEvent(installationId, 'desired_overlay_updated', { overlayDigest: od, overlayConfigDigest: ocd }, actor);
      return this.statusOne(installationId);
    });
  }

  setChannelRule({ solution, fromChannel, toChannel, minHealthyInstallations = 1, soakSeconds = 300, enabled = true, businessGate, actor = 'operator' }) {
    requireId(solution, 'solution');
    const from = requireChannel(fromChannel);
    const to = requireChannel(toChannel);
    if (CHANNEL_ORDER[to] <= CHANNEL_ORDER[from]) {
      throw new Error(`toChannel (${to}) must be higher than fromChannel (${from})`);
    }
    const gateJson = businessGate === undefined ? null : JSON.stringify(validateBusinessGate(businessGate));
    const minHealthy = Math.max(1, Number(minHealthyInstallations));
    const soak = Math.max(0, Number(soakSeconds));
    const id = randomUUID();
    return this._transaction(() => {
      this.db.prepare(`
        INSERT INTO fleet_channel_rules (id, solution, from_channel, to_channel, min_healthy_installations, soak_seconds, enabled, business_gate_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(solution, from_channel, to_channel) DO UPDATE SET
          min_healthy_installations = excluded.min_healthy_installations,
          soak_seconds = excluded.soak_seconds,
          business_gate_json = COALESCE(excluded.business_gate_json, fleet_channel_rules.business_gate_json),
          enabled = excluded.enabled
      `).run(id, solution, from, to, minHealthy, soak, enabled ? 1 : 0, gateJson);
      const row = this.db.prepare(
        'SELECT * FROM fleet_channel_rules WHERE solution=? AND from_channel=? AND to_channel=?',
      ).get(solution, from, to);
      const effectiveGate = promotionGateForRule(row);
      this._emitEvent('__catalog__', 'channel_rule_saved', {
        id: row.id,
        solution,
        fromChannel: from,
        toChannel: to,
        minHealthyInstallations: minHealthy,
        soakSeconds: soak,
        businessGate: effectiveGate,
        enabled: Boolean(enabled),
      }, actor);
      return {
        id: row.id,
        solution: row.solution,
        fromChannel: row.from_channel,
        toChannel: row.to_channel,
        minHealthyInstallations: row.min_healthy_installations,
        soakSeconds: row.soak_seconds,
        businessGate: effectiveGate,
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
      businessGate: promotionGateForRule(row),
      enabled: Boolean(row.enabled),
      createdAt: row.created_at,
    }));
  }

  deleteChannelRule(id, { actor = 'operator' } = {}) {
    return this._transaction(() => {
      const res = this.db.prepare('DELETE FROM fleet_channel_rules WHERE id=?').run(id);
      if (!res.changes) throw new Error(`Unknown channel rule: ${id}`);
      this._emitEvent('__catalog__', 'channel_rule_deleted', { id }, actor);
      return { id, deleted: true };
    });
  }

  promoteReleaseChannel(archiveDigest, toChannel, { reason = 'operator_promotion', actor = undefined, autoRule } = {}, lease) {
    requireDigest(archiveDigest);
    const target = requireChannel(toChannel);
    const effectiveActor = actor ?? (autoRule ? 'reconciler' : 'operator');
    return this._transaction(() => {
      const existing = this.db.prepare('SELECT * FROM fleet_releases WHERE archive_digest=?').get(archiveDigest);
      if (!existing) throw new Error(`Unknown release: ${archiveDigest}`);
      const recall = this._getActiveRecall(archiveDigest);
      if (recall) throw new Error(`Cannot promote recalled release ${archiveDigest} (${recall.reason})`);
      const sig = existing.signature_json ? JSON.parse(existing.signature_json) : null;
      if (this.requireSignature && !sig?.signature?.value) {
        throw new Error(`Cannot promote unsigned release ${archiveDigest} when signature verification is required`);
      }
      if (sig?.signature?.keyId) {
        const rev = this._isPublisherKeyRevoked(sig.signature.keyId);
        if (rev) {
          throw new Error(`Cannot promote release ${archiveDigest}: signed by revoked publisher key ${sig.signature.keyId} (${rev})`);
        }
      }
      if (CHANNEL_ORDER[target] <= CHANNEL_ORDER[existing.channel]) {
        throw new Error(`Target channel ${target} is not higher than current channel ${existing.channel}`);
      }
      const rule = this.db.prepare(
        'SELECT * FROM fleet_channel_rules WHERE solution=? AND from_channel=? AND to_channel=?',
      ).get(existing.solution, existing.channel, target);
      const gate = promotionGateForRule(rule, autoRule);
      let evidence = null;
      if (gate) {
        const record = this.db.prepare(`
          SELECT b.*, a.acceptance_json, a.acceptance_digest FROM fleet_platform_baselines b
          JOIN fleet_platform_acceptances a ON a.baseline_id=b.baseline_id AND a.id=b.latest_acceptance_id
          WHERE b.baseline_id=?
        `).get(gate.baselineId);
        evidence = verifyStoredPromotion(gate, record, existing, target, this.nowFn().getTime());
      }
      this.db.prepare('UPDATE fleet_releases SET channel=? WHERE archive_digest=?').run(target, archiveDigest);
      this._emitEvent(
        '__catalog__',
        'channel_auto_promoted',
        {
          archiveDigest,
          solution: existing.solution,
          solutionVersion: existing.solution_version,
          fromChannel: existing.channel,
          toChannel: target,
          evidence,
          reason,
        },
        effectiveActor,
      );
      return this.getRelease(archiveDigest);
    }, lease);
  }

  getContinuousHealthySinceMs(installationId, archiveDigest) {
    const inst = this.db.prepare(
      'SELECT continuous_healthy_digest, continuous_healthy_since_ms FROM fleet_installations WHERE installation_id=?',
    ).get(installationId);
    if (!inst) return null;
    if (
      inst.continuous_healthy_digest === archiveDigest &&
      inst.continuous_healthy_since_ms !== null &&
      inst.continuous_healthy_since_ms !== undefined
    ) {
      return Number(inst.continuous_healthy_since_ms);
    }
    return null;
  }

  recordStaleObservation(installationId, ageSeconds, timeoutSeconds, lease) {
    return this._transaction(() => {
      const inst = this.db.prepare('SELECT stale_notified_at FROM fleet_installations WHERE installation_id=?').get(installationId);
      if (!inst || inst.stale_notified_at) return false;
      this.db.prepare('UPDATE fleet_installations SET stale_notified_at=CURRENT_TIMESTAMP WHERE installation_id=?').run(installationId);
      this._emitEvent(installationId, 'spoke_stale', { ageSeconds, timeoutSeconds }, 'reconciler');
      return true;
    }, lease);
  }

  expirePendingChangeRequests(nowDate = new Date(), lease) {
    const nowMs = nowDate instanceof Date ? nowDate.getTime() : Date.parse(nowDate);
    return this._transaction(() => {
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
    }, lease);
  }

  // --- Status & Audit Views ---

  _formatInstallationStatus(inst, latest, recalls, desiredReleaseMeta = null, actualReleaseMeta = null, entities = []) {
    const healthChecks = latest?.health_checks_json ? JSON.parse(latest.health_checks_json) : null;
    const healthMetrics = latest?.health_metrics_json ? JSON.parse(latest.health_metrics_json) : null;
    const continuousHealthySinceMs = inst.continuous_healthy_since_ms !== null && inst.continuous_healthy_since_ms !== undefined
      ? Number(inst.continuous_healthy_since_ms)
      : null;
    const actual = latest ? JSON.parse(latest.actual_json) : null;
    const desiredOciImage = typeof desiredReleaseMeta === 'string'
      ? desiredReleaseMeta
      : (desiredReleaseMeta?.ociImage ?? null);
    const desiredEvolveProvenance = typeof desiredReleaseMeta === 'object' && desiredReleaseMeta !== null
      ? (desiredReleaseMeta.evolve_provenance ?? null)
      : null;
    const activeReadback = resolveActiveEvolveReadback(actual, actualReleaseMeta);
    return {
      installationId: inst.installation_id,
      customer: inst.customer,
      stage: inst.stage,
      channel: inst.channel,
      desired: {
        solution: inst.desired_solution,
        solutionVersion: inst.desired_solution_version,
        archiveDigest: inst.desired_archive_digest,
        ociImage: desiredOciImage ?? null,
        overlayDigest: inst.desired_overlay_digest ?? null,
        overlayConfigDigest: inst.desired_overlay_config_digest ?? null,
        evolve_provenance: desiredEvolveProvenance,
        candidate_digest: desiredEvolveProvenance?.candidate_digest ?? null,
        recalled: Boolean(inst.desired_archive_digest && recalls.has(inst.desired_archive_digest)),
      },
      actual,
      active_candidate_digest: activeReadback.active_candidate_digest,
      active_proposal_id: activeReadback.active_proposal_id,
      active_eval_run_id: activeReadback.active_eval_run_id,
      healthStatus: latest ? latest.health_status : 'unknown',
      healthChecks,
      healthMetrics,
      rollbackStatus: healthChecks?.rollback ?? null,
      lastReportedAt: latest ? latest.reported_at : null,
      lastHeartbeatAt: latest ? latest.reported_at : null,
      lastVerifiedAt: latest ? latest.last_verified_at : null,
      lastSuccessfulProbeAt: latest ? latest.last_verified_at : null,
      blockedReason: latest ? latest.blocked_reason : null,
      signatureVerified: latest ? Boolean(latest.signature_valid) : false,
      paused: Boolean(inst.paused),
      pauseReason: inst.pause_reason,
      autoPauseOnUnhealthy: Boolean(inst.auto_pause_on_unhealthy),
      autoTrackChannel: Boolean(inst.auto_track_channel),
      requireApproval: Boolean(inst.require_approval),
      minApprovals: inst.min_approvals ?? 1,
      maintenanceWindow: inst.maintenance_window_json ? JSON.parse(inst.maintenance_window_json) : null,
      suppressionWindows: inst.suppression_windows_json ? JSON.parse(inst.suppression_windows_json) : [],
      businessGate: inst.business_gate_json ? JSON.parse(inst.business_gate_json) : null,
      components: inst.components_json ? JSON.parse(inst.components_json) : null,
      entities,
      heartbeatTimeoutSeconds: inst.heartbeat_timeout_seconds ?? null,
      staleNotifiedAt: inst.stale_notified_at ?? null,
      continuousHealthySinceMs,
      continuousHealthySince: continuousHealthySinceMs !== null ? new Date(continuousHealthySinceMs).toISOString() : null,
      failedTargetDigest: inst.failed_target_digest ?? null,
      resumeGeneration: Number(inst.resume_generation ?? 0),
      clearedFailedTargetDigest: inst.cleared_failed_target_digest ?? null,
      spokeKeyRotationInProgress: Boolean(inst.secondary_public_key_pem),
      encryptionPublicKeyPem: inst.encryption_public_key_pem ?? null,
      drift: computeDrift(inst, latest, recalls),
    };
  }

  _extractCompactReleaseMeta(row) {
    if (!row) return null;
    const sig = row.signature_json ? JSON.parse(row.signature_json) : null;
    const evolveProv = row.evolve_provenance_json
      ? JSON.parse(row.evolve_provenance_json)
      : (sig?.evolve_provenance ?? null);
    return {
      ociImage: row.oci_image ?? sig?.ociImage ?? null,
      evolve_provenance: evolveProv,
    };
  }

  statusOne(installationId) {
    const inst = this.db.prepare('SELECT * FROM fleet_installations WHERE installation_id=?').get(installationId);
    if (!inst) throw new Error(`Unknown installation: ${installationId}`);
    const latest = this.db.prepare(
      'SELECT * FROM fleet_reports WHERE installation_id=? ORDER BY reported_at_ms DESC, rowid DESC LIMIT 1',
    ).get(installationId);
    const desiredRelRow = inst.desired_archive_digest
      ? this.db.prepare('SELECT oci_image, evolve_provenance_json, signature_json FROM fleet_releases WHERE archive_digest=?').get(inst.desired_archive_digest)
      : null;
    const actualDigest = latest ? (JSON.parse(latest.actual_json)?.archiveDigest ?? null) : null;
    const actualRelRow = actualDigest
      ? (actualDigest === inst.desired_archive_digest
        ? desiredRelRow
        : this.db.prepare('SELECT oci_image, evolve_provenance_json, signature_json FROM fleet_releases WHERE archive_digest=?').get(actualDigest))
      : null;
    const entities = this.db.prepare('SELECT * FROM fleet_entities WHERE installation_id=? ORDER BY entity_id')
      .all(installationId)
      .map(r => this._formatEntityRow(r));
    const recalls = this._activeRecallsSet();
    return this._formatInstallationStatus(
      inst,
      latest,
      recalls,
      this._extractCompactReleaseMeta(desiredRelRow),
      this._extractCompactReleaseMeta(actualRelRow),
      entities,
    );
  }

  status(filter = {}) {
    let sql = 'SELECT * FROM fleet_installations';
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
    const recalls = this._activeRecallsSet();
    const latestStmt = this.db.prepare(
      'SELECT * FROM fleet_reports WHERE installation_id=? ORDER BY reported_at_ms DESC, rowid DESC LIMIT 1',
    );
    const releaseMetaByDigest = new Map(
      this.db.prepare('SELECT archive_digest, oci_image, evolve_provenance_json, signature_json FROM fleet_releases')
        .all()
        .map(r => [r.archive_digest, this._extractCompactReleaseMeta(r)]),
    );
    const entitiesByInst = new Map();
    for (const row of this.db.prepare('SELECT * FROM fleet_entities ORDER BY installation_id, entity_id').all()) {
      let arr = entitiesByInst.get(row.installation_id);
      if (!arr) {
        arr = [];
        entitiesByInst.set(row.installation_id, arr);
      }
      arr.push(this._formatEntityRow(row));
    }
    return this.db.prepare(sql).all(...params).map(inst => {
      const latest = latestStmt.get(inst.installation_id);
      const actualDigest = latest ? (JSON.parse(latest.actual_json)?.archiveDigest ?? null) : null;
      return this._formatInstallationStatus(
        inst,
        latest,
        recalls,
        inst.desired_archive_digest ? (releaseMetaByDigest.get(inst.desired_archive_digest) ?? null) : null,
        actualDigest ? (releaseMetaByDigest.get(actualDigest) ?? null) : null,
        entitiesByInst.get(inst.installation_id) ?? [],
      );
    });
  }

  history(installationId) {
    requireId(installationId, 'installationId');
    return this.db.prepare(
      'SELECT seq, installation_id, kind, detail, actor, event_hash, at FROM fleet_events WHERE installation_id=? ORDER BY seq',
    ).all(installationId).map(row => ({
      seq: row.seq,
      installationId: row.installation_id,
      kind: row.kind,
      detail: row.detail ? JSON.parse(row.detail) : null,
      actor: row.actor ?? 'system',
      eventHash: row.event_hash ?? null,
      at: row.at,
    }));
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

  // --- Unified Platform Baseline Manifests, Dependency Checks, Hot-Upgrade Plans & Business Acceptances ---

  registerPlatformBaseline(input, { actor = 'operator' } = {}) {
    const normalized = validatePlatformBaseline(input);
    return this._transaction(() => {
      const existing = this.db.prepare('SELECT baseline_digest, status FROM fleet_platform_baselines WHERE baseline_id=?').get(normalized.baselineId);
      const nextStatus = existing?.baseline_digest === normalized.baselineDigest ? existing.status : 'registered';
      this.db.prepare(`
        INSERT INTO fleet_platform_baselines (baseline_id, name, stage, channel, baseline_digest, manifest_json, status, actor)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(baseline_id) DO UPDATE SET
          name = excluded.name,
          stage = excluded.stage,
          channel = excluded.channel,
          baseline_digest = excluded.baseline_digest,
          manifest_json = excluded.manifest_json,
          latest_acceptance_id = CASE WHEN fleet_platform_baselines.baseline_digest = excluded.baseline_digest
            THEN fleet_platform_baselines.latest_acceptance_id END,
          status = excluded.status,
          actor = excluded.actor,
          updated_at = CURRENT_TIMESTAMP
      `).run(
        normalized.baselineId,
        normalized.name,
        normalized.stage,
        normalized.channel,
        normalized.baselineDigest,
        JSON.stringify(normalized),
        nextStatus,
        actor,
      );
      this._emitEvent('__platform__', 'platform_baseline_registered', {
        baselineId: normalized.baselineId,
        baselineDigest: normalized.baselineDigest,
        stage: normalized.stage,
        channel: normalized.channel,
        foundryEngineDigest: normalized.foundry.engineDigest,
        solutions: normalized.solutions.map(s => `${s.ontology}@${s.version}`),
        agentsVersion: normalized.agents?.version ?? null,
        workflowCount: normalized.workflows.length,
      }, actor);
      return this.getPlatformBaseline(normalized.baselineId);
    });
  }

  listPlatformBaselines({ stage = null, limit = 50 } = {}) {
    const cap = Math.max(1, Math.min(200, Number(limit) || 50));
    const rows = stage
      ? this.db.prepare('SELECT * FROM fleet_platform_baselines WHERE stage=? ORDER BY updated_at DESC, baseline_id DESC LIMIT ?').all(stage, cap)
      : this.db.prepare('SELECT * FROM fleet_platform_baselines ORDER BY updated_at DESC, baseline_id DESC LIMIT ?').all(cap);
    return rows.map(row => {
      const manifest = JSON.parse(row.manifest_json);
      const latestAcc = row.latest_acceptance_id
        ? this.db.prepare(
          'SELECT id, acceptance_digest, scope, actor, recorded_at FROM fleet_platform_acceptances WHERE baseline_id=? AND id=?',
        ).get(row.baseline_id, row.latest_acceptance_id)
        : null;
      return {
        baselineId: row.baseline_id,
        name: row.name,
        stage: row.stage,
        channel: row.channel,
        baselineDigest: row.baseline_digest,
        status: row.status,
        actor: row.actor,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
        manifest,
        latestAcceptanceId: row.latest_acceptance_id ?? null,
        latestAcceptance: latestAcc ? {
          id: latestAcc.id,
          acceptanceDigest: latestAcc.acceptance_digest,
          scope: latestAcc.scope,
          actor: latestAcc.actor,
          recordedAt: latestAcc.recorded_at,
        } : null,
      };
    });
  }

  getPlatformBaseline(baselineId) {
    const row = this.db.prepare('SELECT * FROM fleet_platform_baselines WHERE baseline_id=?').get(baselineId);
    if (!row) throw new Error(`Unknown platform baseline: ${baselineId}`);
    const acceptances = this.db.prepare(
      'SELECT * FROM fleet_platform_acceptances WHERE baseline_id=? ORDER BY (id=?) DESC, recorded_at DESC, rowid DESC',
    ).all(baselineId, row.latest_acceptance_id ?? '').map(a => ({
      id: a.id,
      baselineId: a.baseline_id,
      baselineDigest: a.baseline_digest,
      acceptanceDigest: a.acceptance_digest,
      scope: a.scope,
      actor: a.actor,
      recordedAt: a.recorded_at,
      acceptance: JSON.parse(a.acceptance_json),
    }));
    return {
      baselineId: row.baseline_id,
      name: row.name,
      stage: row.stage,
      channel: row.channel,
      baselineDigest: row.baseline_digest,
      status: row.status,
      actor: row.actor,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      manifest: JSON.parse(row.manifest_json),
      latestAcceptanceId: row.latest_acceptance_id ?? null,
      acceptances,
    };
  }

  _buildPlatformCheckContext(runtimeContext = {}) {
    return {
      installations: runtimeContext.installations ?? this.status(),
      releases: runtimeContext.releases ?? this.listReleases(),
      recalls: runtimeContext.recalls ?? new Set(this.listRecalls().map(r => r.archiveDigest)),
      queueHealth: runtimeContext.queueHealth ?? null,
      runtimeCapabilities: runtimeContext.runtimeCapabilities ?? null,
    };
  }

  checkPlatformBaseline(baseline, { runtimeContext = {} } = {}) {
    return checkPlatformBaseline(baseline, this._buildPlatformCheckContext(runtimeContext));
  }

  planPlatformUpgrade({ currentBaseline = null, targetBaseline, runtimeContext = {} }) {
    return planPlatformHotUpgrade({
      currentBaseline,
      targetBaseline,
      context: this._buildPlatformCheckContext(runtimeContext),
    });
  }

  recordPlatformAcceptance(baselineId, input, { actor = 'operator' } = {}) {
    const result = this._transaction(() => {
      const row = this.db.prepare('SELECT * FROM fleet_platform_baselines WHERE baseline_id=?').get(baselineId);
      if (!row) throw new Error(`Unknown platform baseline: ${baselineId}`);
      const { validated, invalidation, error, watermarkMs } = evaluateAcceptanceSubmission(
        input,
        JSON.parse(row.manifest_json),
        row,
        this.nowFn().getTime(),
      );
      if (invalidation) {
        this.db.prepare(`
          UPDATE fleet_platform_baselines SET status='registered', latest_acceptance_id=NULL, readback_watermark_ms=?, updated_at=CURRENT_TIMESTAMP
          WHERE baseline_id=?
        `).run(watermarkMs, baselineId);
        this._emitEvent('__platform__', 'platform_acceptance_invalidated', invalidation, actor);
        return { error };
      }
      const id = randomUUID();
      this.db.prepare(`
        INSERT INTO fleet_platform_acceptances (id, baseline_id, baseline_digest, acceptance_digest, scope, acceptance_json, actor)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).run(
        id,
        validated.baselineId,
        validated.baselineDigest,
        validated.acceptanceDigest,
        validated.scope,
        JSON.stringify(validated),
        actor,
      );
      this.db.prepare(
        "UPDATE fleet_platform_baselines SET status='accepted', latest_acceptance_id=?, readback_watermark_ms=?, updated_at=CURRENT_TIMESTAMP WHERE baseline_id=?",
      ).run(id, watermarkMs, baselineId);
      this._emitEvent('__platform__', 'platform_acceptance_recorded', {
        acceptanceId: id,
        baselineId: validated.baselineId,
        baselineDigest: validated.baselineDigest,
        acceptanceDigest: validated.acceptanceDigest,
        scope: validated.scope,
        executedCount: validated.realExecution.executedCount,
        passedCount: validated.realExecution.passedCount,
        estimatedUsd: validated.consumptionAndCost.estimatedUsd,
        ledgerDigest: validated.consumptionAndCost.ledgerDigest,
      }, actor);
      return {
        id,
        ...validated,
        actor,
        status: 'accepted',
      };
    });
    if (result.error) throw result.error;
    return result;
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
      'Usage: fleet.mjs register-installation|set-desired|ingest-report|status|pause|resume|check-gate|history|register-release|promote-release|list-releases|recall-release|clear-recall|list-recalls|plan-wave|create-wave|tick-wave|halt-wave|list-waves|set-window|create-freeze|lift-freeze|list-freezes|create-cr|approve-cr|reject-cr|list-crs|solve-plan DB_PATH [flags]',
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
          expected_candidate_digest: flags['expected-candidate-digest'],
        }), null, 2));
        break;
      case 'ingest-report': {
        const file = flags.report ?? rest.find(arg => !arg.startsWith('--'));
        if (!file) throw new Error('ingest-report requires a report JSON file path');
        const maxClockSkewMs = flags['max-clock-skew-ms'] !== undefined
          ? Number(flags['max-clock-skew-ms'])
          : null;
        console.log(JSON.stringify(registry.ingestReport(JSON.parse(readFileSync(file, 'utf8')), { maxClockSkewMs }), null, 2));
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
          expected_candidate_digest: flags['expected-candidate-digest'],
          now: flags.now,
          bypassWindow: Boolean(flags['bypass-window']),
        }), null, 2));
        break;
      }
      case 'register-release': {
        const manifest = flags['release-manifest'] ? JSON.parse(readFileSync(flags['release-manifest'], 'utf8')) : null;
        const signatureEnvelope = flags['signature-file'] ? JSON.parse(readFileSync(flags['signature-file'], 'utf8')) : null;
        const evolveProvenance = flags['evolve-provenance']
          ? JSON.parse(flags['evolve-provenance'])
          : (manifest?.evolve_provenance ?? signatureEnvelope?.evolve_provenance ?? undefined);
        console.log(JSON.stringify(registry.registerRelease({
          archiveDigest: flags.digest ?? signatureEnvelope?.archiveDigest,
          archivePath: flags.archive,
          solution: flags.solution ?? manifest?.solutionId ?? manifest?.solution ?? signatureEnvelope?.solution,
          solutionVersion: flags.version ?? manifest?.solutionVersion ?? signatureEnvelope?.solutionVersion,
          kind: flags.kind ?? manifest?.kind,
          ociImage: flags['oci-image'] ?? manifest?.ociImage ?? signatureEnvelope?.ociImage,
          channel: flags.channel ?? manifest?.channel ?? signatureEnvelope?.channel ?? 'dev',
          foundryVersion: flags['foundry-version'] ?? manifest?.foundry?.version,
          dependencies: flags.dependencies ? JSON.parse(flags.dependencies) : manifest?.dependencies,
          compatibility: flags.compatibility ? JSON.parse(flags.compatibility) : manifest?.compatibility,
          migration: flags.migration ? JSON.parse(flags.migration) : manifest?.migration,
          ...(evolveProvenance !== undefined ? { evolve_provenance: evolveProvenance } : {}),
          releaseManifest: manifest ?? undefined,
          signatureEnvelope,
        }), null, 2));
        break;
      }
      case 'list-releases':
        console.log(JSON.stringify(registry.listReleases({ solution: flags.solution, kind: flags.kind, channel: flags.channel }), null, 2));
        break;
      case 'promote-release':
        console.log(JSON.stringify(registry.promoteReleaseChannel(
          flags.digest,
          flags['to-channel'] ?? flags.channel,
          {
            reason: flags.reason ?? 'operator_promotion',
            actor: flags.actor ?? 'operator',
          },
        ), null, 2));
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
          expected_candidate_digest: flags['expected-candidate-digest'],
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
          expected_candidate_digest: flags['expected-candidate-digest'],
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
