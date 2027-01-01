import { isDeepStrictEqual } from 'node:util';
import { assertHeldPreparedRecovery, assertOrdinaryResume, assertPreparedRelease, assertPreparedResume, assertPreparedUnlock,
  preparedRecoveryHold, preparedResumeAuthorization, preparedResumeRequest, requireNamedPreparedActor, recoveryFingerprint,
  samePreparedUnlock, successorTarget, validatePreparedForward, validatePreparedRecovery, validatePreparedRejection, validatePreparedUnlock } from './prepared-recovery.mjs';
import { isNamedApprovalActor } from './auth.mjs';
import { logErrorCode } from './observability.mjs';
// PostgreSQL 17 High-Availability Storage Backend for MDN Apollo Hub (v0.8.0).
// Implements the full FleetRegistry contract asynchronously over `pg.Pool`, enabling
// multi-Hub active-standby deployments with atomic leader leases, batched read queries,
// O(Δ) incremental audit checkpointing, and advisory-locked linearizable SHA-256 audit hash chains.
import { createHash, randomUUID } from 'node:crypto';
import { canonicalJson, reportDigest, validateFleetReport, verifyFleetReportSignature } from './fleet-report.mjs';
import {
  assertExpectedCandidateDigestPrecondition,
  assertImmutableReleaseMetadata,
  assertReleaseVersionAvailable,
  CHANNEL_ORDER,
  computeAuditEventHash,
  computeDrift,
  ADDON_PRODUCT_KINDS,
  installedReleaseDigest,
  installedReleaseRecord,
  reportedReleases,
  interruptedRollout,
  reportedOpenCopies,
  isSameControlHealthChecks,
  isSameReportedActual,
  DEFAULT_APOLLO_VERSION,
  evaluateCompatibility,
  extractExpectedCandidateDigest,
  freezeTargetFromEntry,
  inspectReleaseArchiveProvenance,
  normalizeReleaseRegistrationInput,
  optionalDigest,
  optionalIsoTimestamp,
  parseMaybeJson,
  reportedEntityLookup,
  requireChannel,
  requireDigest,
  requireId,
  requireSpokeSignatureError,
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
  evaluateCanarySlo,
  formatRollingDigestMetricsRow,
  mergeRollingDigestMetrics,
  missingPrometheusMetrics,
  validateHealthMetrics,
  validateSloPolicy,
} from './canary-slo.mjs';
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
import {
  isFreezeActiveFor,
  isWithinMaintenanceWindow,
  isWithinSuppressionWindow,
  validateMaintenanceWindow,
  validateSuppressionWindow,
} from './governance.mjs';
import { compareSemver, parseSemver, satisfiesRange } from './semver.mjs';
import { computePlanDigest, defaultMigrationMode, PRODUCT_KINDS, solveJointEntityPlan, solveUpgradePlan, stepMigrationMode } from './solver.mjs';
import {
  checkPlatformBaseline,
  evaluateAcceptanceSubmission,
  planPlatformHotUpgrade,
  PromotionBlocked,
  promotionGateForRule,
  validateBusinessGate,
  validatePlatformBaseline,
  verifyStoredPromotion,
} from './platform-baseline.mjs';

const schemaRegex = /^[a-z_][a-z0-9_]{0,62}$/;

// A disconnected site can report a failed rollout after a promotion.
// Keep its signed report and audit event without failing the new target.
// Reports without a usable target digest retain the old breaker behavior.
function failedRolloutDigest(reason, checks) {
  const pull = /^artifact_pull_failed:/.test(reason);
  if (!pull && !/^(auto_rolled_back|partial_rollback|rollback_probe_failed|irreversible_migration_blocked|spoke_apply_failed|foundry_recovery_hold):/.test(reason)) return null;
  // Older Spokes list only the steps they attempted. The target may never
  // have been reached, so a step digest cannot identify the failed rollout.
  const digest = pull ? checks?.pullError?.targetDigest : checks?.rollback?.targetArchiveDigest;
  return typeof digest === 'string' && /^[a-f0-9]{64}$/.test(digest) ? digest : null;
}

// An older Hub can accept a heartbeat without advancing the add-on clock.
function addonClockCurrent(inst, latestReportId) {
  return latestReportId != null && inst.addon_healthy_report_id === latestReportId;
}

function resolvedSecretRef(ref, version) {
  return {
    name: ref.name,
    version: Number(version),
    ...(ref.envVar ? { envVar: ref.envVar } : {}),
    ...(ref.mountPath ? { mountPath: ref.mountPath } : {}),
  };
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
    this.nowFn = typeof options.nowFn === 'function' ? options.nowFn : () => new Date();
    this.apolloVersion = options.apolloVersion ?? DEFAULT_APOLLO_VERSION;
    this.vaultKek = options.vaultKek ?? process.env.APOLLO_VAULT_KEK ?? null;
    this.spokeSecretKek = options.spokeSecretKek ?? process.env.APOLLO_SPOKE_SECRET_KEK ?? null;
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
    this.pool = null;
    this._initialized = false;
    this._auditCheckpoint = null;
    this._auditRowsHashed = 0;
  }

  async ping() {
    if (!this.pool) throw new Error('PostgreSQL pool not initialized');
    await this.pool.query('SELECT 1 AS ok');
    return true;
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
    const Client = pg.Client ?? pg.default?.Client;
    // A pool-level connectionTimeoutMillis also expires requests waiting for a
    // checked-out client. Only time the handshake on a new physical connection.
    class FleetClient extends Client {
      constructor(config) {
        super({ ...config, connectionTimeoutMillis: 5_000 });
      }
    }
    this.pool = new Pool({ connectionString: this.databaseUrl, max: this.poolMax, Client: FleetClient });
    // pg-pool evicts a disconnected idle client before emitting this error.
    this.pool.on('error', error => logErrorCode('Apollo idle PostgreSQL connection lost.', error));
    try {
      await this._initializeSchema();
      this._initialized = true;
    } catch (error) {
      await this.close();
      if (error.code === '55P03') {
        throw new Error('Timed out waiting for a PostgreSQL schema lock. Retry after the conflicting transaction finishes.');
      }
      if (error.code === 'ETIMEDOUT' || error.message === 'timeout expired') {
        throw new Error('PostgreSQL connection timed out. Check database availability.');
      }
      throw error;
    }
  }

  async _initializeSchema() {
    const s = this.schema;
    await this.pool.query(`
      BEGIN;
      SET LOCAL lock_timeout = '5s';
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
        encryption_public_key_pem TEXT,
        continuous_healthy_digest TEXT,
        continuous_healthy_since_ms BIGINT,
        addon_healthy_digest TEXT,
        addon_healthy_since_ms BIGINT,
        addon_healthy_report_id TEXT,
        last_heartbeat_at TIMESTAMPTZ,
        last_heartbeat_at_ms BIGINT,
        last_audit_event_at_ms BIGINT,
        failed_target_digest TEXT,
        resume_generation INTEGER NOT NULL DEFAULT 0,
        cleared_failed_target_digest TEXT,
        suppression_windows_json JSONB,
        auto_track_channel BOOLEAN NOT NULL DEFAULT FALSE,
        business_gate_json JSONB,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS "${s}".fleet_entities (
        installation_id TEXT NOT NULL REFERENCES "${s}".fleet_installations(installation_id) ON DELETE CASCADE,
        entity_id TEXT NOT NULL,
        product TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT 'solution',
        channel TEXT NOT NULL DEFAULT 'release',
        desired_version TEXT,
        desired_digest TEXT,
        config_overrides_json JSONB,
        config_digest TEXT,
        secret_refs_json JSONB,
        effective_config_digest TEXT,
        auto_track_channel BOOLEAN NOT NULL DEFAULT FALSE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (installation_id, entity_id)
      );
      CREATE INDEX IF NOT EXISTS fleet_entities_inst_idx ON "${s}".fleet_entities(installation_id);
      CREATE TABLE IF NOT EXISTS "${s}".fleet_secrets (
        installation_id TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        secret_name TEXT NOT NULL,
        current_version INTEGER NOT NULL DEFAULT 1,
        description TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        deleted_at TIMESTAMPTZ,
        PRIMARY KEY (installation_id, entity_id, secret_name),
        FOREIGN KEY (installation_id, entity_id) REFERENCES "${s}".fleet_entities(installation_id, entity_id) ON DELETE CASCADE
      );
      CREATE TABLE IF NOT EXISTS "${s}".fleet_secret_versions (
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
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (installation_id, entity_id, secret_name, version),
        FOREIGN KEY (installation_id, entity_id, secret_name) REFERENCES "${s}".fleet_secrets(installation_id, entity_id, secret_name) ON DELETE CASCADE
      );
      CREATE INDEX IF NOT EXISTS fleet_secrets_inst_idx ON "${s}".fleet_secrets(installation_id, entity_id);
      CREATE TABLE IF NOT EXISTS "${s}".fleet_reports (
        id TEXT PRIMARY KEY,
        installation_id TEXT NOT NULL REFERENCES "${s}".fleet_installations(installation_id) ON DELETE CASCADE,
        reported_at TIMESTAMPTZ NOT NULL,
        reported_at_ms BIGINT NOT NULL,
        actual_json JSONB NOT NULL,
        health_status TEXT NOT NULL,
        last_verified_at TIMESTAMPTZ,
        blocked_reason TEXT,
        health_checks_json JSONB,
        health_metrics_json JSONB,
        report_digest TEXT NOT NULL,
        signature_valid BOOLEAN NOT NULL,
        received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS fleet_reports_latest_idx ON "${s}".fleet_reports(installation_id, reported_at_ms DESC, received_at DESC);
      CREATE TABLE IF NOT EXISTS "${s}".fleet_digest_metrics (
        installation_id TEXT NOT NULL REFERENCES "${s}".fleet_installations(installation_id) ON DELETE CASCADE,
        archive_digest TEXT NOT NULL,
        sample_count INTEGER NOT NULL DEFAULT 0,
        error_rate_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
        error_rate_max DOUBLE PRECISION,
        error_rate_count INTEGER NOT NULL DEFAULT 0,
        latency_p95_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
        latency_p95_max DOUBLE PRECISION,
        latency_p95_count INTEGER NOT NULL DEFAULT 0,
        latency_p99_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
        latency_p99_max DOUBLE PRECISION,
        latency_p99_count INTEGER NOT NULL DEFAULT 0,
        throughput_rps_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
        throughput_rps_count INTEGER NOT NULL DEFAULT 0,
        memory_mb_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
        memory_mb_max DOUBLE PRECISION,
        memory_mb_count INTEGER NOT NULL DEFAULT 0,
        cpu_pct_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
        cpu_pct_max DOUBLE PRECISION,
        cpu_pct_count INTEGER NOT NULL DEFAULT 0,
        latest_metrics_json JSONB,
        first_reported_at TIMESTAMPTZ,
        last_reported_at TIMESTAMPTZ,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (installation_id, archive_digest)
      );
      CREATE INDEX IF NOT EXISTS fleet_digest_metrics_digest_idx ON "${s}".fleet_digest_metrics(archive_digest);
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
        oci_image TEXT,
        evolve_provenance_json JSONB,
        sealed BOOLEAN NOT NULL DEFAULT FALSE,
        sealed_metadata_json JSONB,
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
        expected_candidate_digest TEXT,
        channel TEXT,
        stage TEXT,
        batch_sizes_json JSONB NOT NULL,
        soak_seconds INTEGER NOT NULL DEFAULT 300,
        auto_recall_on_canary_failure BOOLEAN NOT NULL DEFAULT TRUE,
        slo_policy_json JSONB,
        slo_evaluation_json JSONB,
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
        previous_desired_version TEXT,
        previous_desired_archive_digest TEXT,
        previous_desired_oci_image TEXT,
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
        business_gate_json JSONB,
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
      CREATE TABLE IF NOT EXISTS "${s}".fleet_platform_baselines (
        baseline_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        stage TEXT NOT NULL DEFAULT 'production',
        channel TEXT NOT NULL DEFAULT 'release',
        baseline_digest TEXT NOT NULL,
        manifest_json JSONB NOT NULL,
        status TEXT NOT NULL DEFAULT 'registered',
        actor TEXT NOT NULL DEFAULT 'operator',
        latest_acceptance_id TEXT,
        readback_watermark_ms BIGINT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS "${s}".fleet_platform_acceptances (
        id TEXT PRIMARY KEY,
        baseline_id TEXT NOT NULL REFERENCES "${s}".fleet_platform_baselines(baseline_id) ON DELETE CASCADE,
        baseline_digest TEXT NOT NULL,
        acceptance_digest TEXT NOT NULL,
        scope TEXT NOT NULL DEFAULT 'production_isolated_acceptance',
        acceptance_json JSONB NOT NULL,
        actor TEXT NOT NULL DEFAULT 'operator',
        recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      ALTER TABLE "${s}".fleet_channel_rules ADD COLUMN IF NOT EXISTS business_gate_json JSONB;
      ALTER TABLE "${s}".fleet_platform_baselines ADD COLUMN IF NOT EXISTS latest_acceptance_id TEXT;
      DO $migration$
      BEGIN
        IF NOT EXISTS (
          SELECT 1 FROM information_schema.columns
          WHERE table_schema = '${s}' AND table_name = 'fleet_platform_baselines' AND column_name = 'readback_watermark_ms'
        ) THEN
          ALTER TABLE "${s}".fleet_platform_baselines ADD COLUMN readback_watermark_ms BIGINT;
          UPDATE "${s}".fleet_platform_baselines
          SET readback_watermark_ms = floor(extract(epoch FROM clock_timestamp()) * 1000)::BIGINT,
              latest_acceptance_id = NULL,
              status = 'registered';
        END IF;
      END $migration$;
      ALTER TABLE "${s}".fleet_change_requests ADD COLUMN IF NOT EXISTS plan_digest TEXT;
      ALTER TABLE "${s}".fleet_releases ADD COLUMN IF NOT EXISTS oci_image TEXT;
      ALTER TABLE "${s}".fleet_releases ADD COLUMN IF NOT EXISTS evolve_provenance_json JSONB;
      ALTER TABLE "${s}".fleet_releases ADD COLUMN IF NOT EXISTS sealed BOOLEAN NOT NULL DEFAULT FALSE;
      ALTER TABLE "${s}".fleet_releases ADD COLUMN IF NOT EXISTS sealed_metadata_json JSONB;
      ALTER TABLE "${s}".fleet_waves ADD COLUMN IF NOT EXISTS expected_candidate_digest TEXT;
      ALTER TABLE "${s}".fleet_waves ADD COLUMN IF NOT EXISTS slo_policy_json JSONB;
      ALTER TABLE "${s}".fleet_waves ADD COLUMN IF NOT EXISTS slo_evaluation_json JSONB;
      ALTER TABLE "${s}".fleet_installations ADD COLUMN IF NOT EXISTS encryption_public_key_pem TEXT;
      ALTER TABLE "${s}".fleet_installations ADD COLUMN IF NOT EXISTS continuous_healthy_digest TEXT;
      ALTER TABLE "${s}".fleet_installations ADD COLUMN IF NOT EXISTS continuous_healthy_since_ms BIGINT;
      ALTER TABLE "${s}".fleet_installations ADD COLUMN IF NOT EXISTS addon_healthy_digest TEXT;
      ALTER TABLE "${s}".fleet_installations ADD COLUMN IF NOT EXISTS addon_healthy_since_ms BIGINT;
      ALTER TABLE "${s}".fleet_installations ADD COLUMN IF NOT EXISTS addon_healthy_report_id TEXT;
      ALTER TABLE "${s}".fleet_installations ADD COLUMN IF NOT EXISTS last_heartbeat_at TIMESTAMPTZ;
      ALTER TABLE "${s}".fleet_installations ADD COLUMN IF NOT EXISTS last_heartbeat_at_ms BIGINT;
      ALTER TABLE "${s}".fleet_installations ADD COLUMN IF NOT EXISTS last_audit_event_at_ms BIGINT;
      ALTER TABLE "${s}".fleet_installations ADD COLUMN IF NOT EXISTS failed_target_digest TEXT;
      ALTER TABLE "${s}".fleet_installations ADD COLUMN IF NOT EXISTS resume_generation INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE "${s}".fleet_installations ADD COLUMN IF NOT EXISTS cleared_failed_target_digest TEXT;
      ALTER TABLE "${s}".fleet_installations ADD COLUMN IF NOT EXISTS suppression_windows_json JSONB;
      ALTER TABLE "${s}".fleet_installations ADD COLUMN IF NOT EXISTS auto_track_channel BOOLEAN NOT NULL DEFAULT FALSE;
      ALTER TABLE "${s}".fleet_installations ADD COLUMN IF NOT EXISTS business_gate_json JSONB;
      ALTER TABLE "${s}".fleet_entities ADD COLUMN IF NOT EXISTS secret_refs_json JSONB;
      ALTER TABLE "${s}".fleet_entities ADD COLUMN IF NOT EXISTS effective_config_digest TEXT;
      ALTER TABLE "${s}".fleet_reports ADD COLUMN IF NOT EXISTS health_checks_json JSONB;
      ALTER TABLE "${s}".fleet_reports ADD COLUMN IF NOT EXISTS health_metrics_json JSONB;
      ALTER TABLE "${s}".fleet_wave_targets ADD COLUMN IF NOT EXISTS previous_desired_version TEXT;
      ALTER TABLE "${s}".fleet_wave_targets ADD COLUMN IF NOT EXISTS previous_desired_archive_digest TEXT;
      ALTER TABLE "${s}".fleet_wave_targets ADD COLUMN IF NOT EXISTS previous_desired_oci_image TEXT;
      COMMIT;
    `);
  }

  async close() {
    if (this.pool) {
      await this.pool.end();
      this.pool = null;
      this._initialized = false;
    }
  }

  async _withTx(fn, lease) {
    const client = await this.pool.connect();
    // pg-pool removes its idle error listener for the duration of a checkout.
    // A backend termination can emit both a server error and a socket error.
    let connectionError;
    const rememberError = error => { connectionError ??= error; };
    client.on('error', rememberError);
    const emittedEvents = [];
    try {
      await client.query('BEGIN');
      lease?.check();
      const result = await fn(client, emittedEvents);
      // Serialize only the commit with takeover. A stalled writer must roll back
      // its edits and buffered events even if it once held a valid lease.
      if (lease) {
        const { rows } = await client.query(
          `SELECT holder_id, expires_at_ms FROM ${this._t('fleet_hub_leases')} WHERE lease_key='reconciler' FOR UPDATE`,
        );
        lease.assertCurrent(rows[0]);
      }
      await client.query('COMMIT');
      if (this.onEvent) {
        for (const ev of emittedEvents) {
          try { this.onEvent(ev); } catch {}
        }
      }
      return result;
    } catch (error) {
      const original = connectionError ?? error;
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        connectionError ??= rollbackError;
      }
      if (connectionError) {
        // A running query gets the FATAL SQLSTATE before the socket closes.
        logErrorCode('Apollo PostgreSQL transaction connection failed.',
          original?.severity === 'FATAL' ? original : connectionError);
      }
      throw original;
    } finally {
      client.off('error', rememberError);
      client.release(connectionError);
    }
  }

  async _lockAuditChain(client) {
    // Serialize audited changes so authorization checks and audit appends share an order.
    await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`apollo_audit_chain:${this.schema}`]);
  }

  async _emitEvent(client, emittedEvents, installationId, kind, detailObj = {}, actor = 'system') {
    await this._lockAuditChain(client);
    const prevRes = await client.query(
      `SELECT event_hash FROM ${this._t('fleet_events')} WHERE event_hash IS NOT NULL ORDER BY seq DESC LIMIT 1`,
    );
    const prevHash = prevRes.rows[0]?.event_hash ?? 'GENESIS';
    const detail = detailObj ?? {};
    const eventHash = computeAuditEventHash({ prevHash, installationId, kind, detail, actor });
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

  async acquireReconcilerLease(hubId, leaseTtlMs, nowMs, previousHolder = hubId) {
    return this._withTx(async (client) => {
      const res = await client.query(
        `INSERT INTO ${this._t('fleet_hub_leases')} (lease_key, holder_id, expires_at_ms, updated_at)
         VALUES ('reconciler', $1, $2, NOW())
         ON CONFLICT (lease_key) DO UPDATE SET
           holder_id = EXCLUDED.holder_id,
           expires_at_ms = EXCLUDED.expires_at_ms,
           updated_at = NOW()
         WHERE ${this._t('fleet_hub_leases')}.holder_id = $4
            OR ${this._t('fleet_hub_leases')}.expires_at_ms <= $3
         RETURNING holder_id`,
        [hubId, nowMs + leaseTtlMs, nowMs, previousHolder],
      );
      return res.rowCount === 1;
    });
  }

  async renewReconcilerLease(lease, nowMs, until) {
    return this._withTx(async client => {
      const res = await client.query(
        `UPDATE ${this._t('fleet_hub_leases')} SET expires_at_ms=$1, updated_at=NOW()
         WHERE lease_key='reconciler' AND holder_id=$2 AND expires_at_ms>$3`,
        [until, lease.holder, nowMs],
      );
      return res.rowCount === 1;
    }, lease);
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

  async getActivePublisherKeyring(client = this.pool) {
    const keyring = {};
    if (this.publisherPublicKeys && typeof this.publisherPublicKeys === 'object') {
      Object.assign(keyring, this.publisherPublicKeys);
    }
    const res = await client.query(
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

  // --- Audit Chain (Incremental O(Δ) Checkpoint) ---

  async verifyAuditChain({ full = false } = {}) {
    const cp = !full ? this._auditCheckpoint : null;
    if (cp && cp.lastSeq > 0) {
      const deltaResQuery = await this.pool.query(
        `SELECT seq, installation_id, kind, detail, actor, prev_hash, event_hash
         FROM ${this._t('fleet_events')}
         WHERE event_hash IS NOT NULL AND seq >= $1
         ORDER BY seq ASC`,
        [cp.lastSeq],
      );
      const anchor = deltaResQuery.rows[0];
      if (
        anchor &&
        Number(anchor.seq) === cp.lastSeq &&
        anchor.event_hash === cp.headHash &&
        anchor.prev_hash === cp.lastPrevHash
      ) {
        const tailRows = deltaResQuery.rows.slice(1);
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
      this._auditCheckpoint = null;
    }

    const res = await this.pool.query(
      `SELECT seq, installation_id, kind, detail, actor, prev_hash, event_hash
       FROM ${this._t('fleet_events')} WHERE event_hash IS NOT NULL ORDER BY seq ASC`,
    );
    this._auditRowsHashed += res.rows.length;
    const verified = verifyAuditRows(res.rows, 'GENESIS', 0);
    if (!verified.valid) {
      this._auditCheckpoint = null;
      return { valid: false, checked: verified.checked, brokenAtSeq: verified.brokenAtSeq, reason: verified.reason };
    }
    if (verified.lastSeq > 0) {
      this._auditCheckpoint = {
        lastSeq: verified.lastSeq,
        headHash: verified.headHash,
        lastPrevHash: verified.lastPrevHash,
        checkedCount: verified.checked,
      };
    }
    return { valid: true, checked: verified.checked, headHash: verified.headHash };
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
      chainVerification: await this.verifyAuditChain({ full: true }),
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

  // Read recall and signing-key state in one batch, including recalls for
  // uninstalled targets used by the desired.recalled status field.
  async releaseAlerts(installed, client = this.pool, desired = []) {
    const digests = [...new Set([...installed.map(r => r.archiveDigest), ...desired.filter(Boolean)])];
    const { rows } = await client.query(
      `SELECT seen.archive_digest, COALESCE(r.solution, c.solution) AS product,
              COALESCE(r.solution_version, c.solution_version) AS version,
              c.reason, pk.key_id, pk.revoke_reason
       FROM unnest($1::text[]) AS seen(archive_digest)
       LEFT JOIN ${this._t('fleet_recalls')} c ON c.archive_digest=seen.archive_digest AND c.cleared_at IS NULL
       LEFT JOIN ${this._t('fleet_releases')} r ON r.archive_digest=seen.archive_digest
       LEFT JOIN ${this._t('fleet_publisher_keys')} pk
         ON pk.key_id = r.signature_json #>> '{signature,keyId}' AND pk.status='revoked'
       WHERE c.archive_digest IS NOT NULL OR pk.key_id IS NOT NULL`,
      [digests],
    );
    return new Map(rows.map(row => [row.archive_digest, {
      product: row.product, version: row.version, recalled: Boolean(row.reason),
      reason: row.reason
        ? `running_release_recalled: ${row.reason}`
        : `running_release_revoked_key: ${row.key_id} (${row.revoke_reason ?? 'revoked'})`,
    }]));
  }

  _formatReleaseSync(row, recallReason = null) {
    if (!row) return null;
    const signature = parseMaybeJson(row.signature_json, null);
    const ociImage = row.oci_image ?? signature?.ociImage ?? null;
    const evolveProvenance = parseMaybeJson(row.evolve_provenance_json, null)
      ?? signature?.evolve_provenance
      ?? null;
    const sealedMetadata = parseMaybeJson(row.sealed_metadata_json, null);
    return {
      archiveDigest: row.archive_digest,
      solution: row.solution,
      solutionVersion: row.solution_version,
      kind: row.kind ?? 'solution',
      ociImage,
      channel: row.channel,
      foundryVersion: row.foundry_version,
      dependencies: parseMaybeJson(row.dependencies_json, {}),
      compatibility: parseMaybeJson(row.compatibility_json, null),
      migration: parseMaybeJson(row.migration_json, null),
      evolve_provenance: evolveProvenance,
      signature,
      signed: Boolean(signature?.signature?.value),
      sealed: Boolean(row.sealed || sealedMetadata),
      sealedMetadata,
      registeredAt: new Date(row.registered_at).toISOString(),
      recalled: Boolean(recallReason),
      recallReason: recallReason ?? null,
    };
  }

  async _formatRelease(row, client = this.pool) {
    if (!row) return null;
    const recall = await this._getActiveRecall(row.archive_digest, client);
    return this._formatReleaseSync(row, recall ? recall.reason : null);
  }

  async registerRelease(input) {
    if (input.publisherPublicKeys !== undefined && input.publisherPublicKeys !== null) {
      throw new Error('Untrusted caller publisherPublicKeys override is not permitted; configure publisher keys on PgFleetRegistry');
    }
    const mustSign = Boolean(this.requireSignature || input.requireSignature);
    const signatureEnvelope = input.signatureEnvelope ?? null;
    let verifierKey = null;
    if (signatureEnvelope) {
      const keyId = signatureEnvelope?.signature?.keyId;
      const rev = await this._isPublisherKeyRevoked(keyId);
      if (rev) throw new Error(`Release signature rejected: publisher key ${keyId} is revoked (${rev})`);
      const dbKeyring = await this.getActivePublisherKeyring();
      const hasDbKeys = Object.keys(dbKeyring).length > 0;
      verifierKey = hasDbKeys
        ? (dbKeyring[keyId] ? dbKeyring : (typeof this.publisherPublicKeys === 'string' ? this.publisherPublicKeys : dbKeyring))
        : this.publisherPublicKeys;
    }

    const expectedDigestForInspect = signatureEnvelope?.archiveDigest ?? input.archiveDigest ?? null;
    const archiveManifestAttestation = input._verifiedArchiveManifestAttestation
      ?? (input.archivePath && expectedDigestForInspect && !input.sealed
        ? await inspectReleaseArchiveProvenance(input.archivePath, expectedDigestForInspect)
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

    await this._withTx(async (client, events) => {
      // Serialize new claims per product. Recall and promotion lock the row before
      // the audit chain, so taking the audit lock here would invert that order.
      await client.query('SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))', [this.schema, solution]);
      const exRes = await client.query(`SELECT * FROM ${this._t('fleet_releases')} WHERE archive_digest=$1 FOR UPDATE`, [archiveDigest]);
      const existing = exRes.rows[0] ?? null;
      assertImmutableReleaseMetadata(existing, normalized);
      if (!existing) {
        const { rows } = await client.query(
          `SELECT archive_digest, solution_version, sealed, sealed_metadata_json
           FROM ${this._t('fleet_releases')} WHERE solution=$1`, [solution],
        );
        assertReleaseVersionAvailable(rows, normalized);
      }
      await client.query(
        `INSERT INTO ${this._t('fleet_releases')} (
           archive_digest, solution, solution_version, kind, channel, foundry_version,
           dependencies_json, compatibility_json, migration_json, signature_json, oci_image, evolve_provenance_json,
           sealed, sealed_metadata_json
         ) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9::jsonb,$10::jsonb,$11,$12::jsonb,$13,$14::jsonb)
         ON CONFLICT (archive_digest) DO UPDATE SET
           signature_json = COALESCE(EXCLUDED.signature_json, ${this._t('fleet_releases')}.signature_json),
           oci_image = COALESCE(EXCLUDED.oci_image, ${this._t('fleet_releases')}.oci_image),
           evolve_provenance_json = COALESCE(EXCLUDED.evolve_provenance_json, ${this._t('fleet_releases')}.evolve_provenance_json),
           sealed = CASE WHEN EXCLUDED.sealed THEN TRUE ELSE ${this._t('fleet_releases')}.sealed END,
           sealed_metadata_json = COALESCE(EXCLUDED.sealed_metadata_json, ${this._t('fleet_releases')}.sealed_metadata_json)`,
        [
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
          Boolean(sealed),
          sealedMetadata ? JSON.stringify(sealedMetadata) : null,
        ],
      );
      const effectiveChannel = existing ? existing.channel : channel;
      await this._emitEvent(client, events, '__catalog__', 'release_registered', {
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
      }, input.actor ?? 'operator');
    });
    return this.getRelease(archiveDigest);
  }

  async getRelease(archiveDigest, client = this.pool) {
    requireDigest(archiveDigest);
    const res = await client.query(`SELECT * FROM ${this._t('fleet_releases')} WHERE archive_digest=$1`, [archiveDigest]);
    return this._formatRelease(res.rows[0], client);
  }

  async listReleases(filter = {}) {
    const clauses = [];
    const params = [];
    if (filter.solution) { params.push(filter.solution); clauses.push(`rel.solution=$${params.length}`); }
    if (filter.kind) { params.push(filter.kind); clauses.push(`rel.kind=$${params.length}`); }
    if (filter.channel) { params.push(requireChannel(filter.channel)); clauses.push(`rel.channel=$${params.length}`); }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const res = await this.pool.query(
      `SELECT rel.*, rec.reason AS active_recall_reason
       FROM ${this._t('fleet_releases')} rel
       LEFT JOIN ${this._t('fleet_recalls')} rec
         ON rec.archive_digest = rel.archive_digest AND rec.cleared_at IS NULL
       ${where}
       ORDER BY registered_at DESC, rel.archive_digest`,
      params,
    );
    let results = res.rows.map(row => this._formatReleaseSync(row, row.active_recall_reason ?? null));
    const candFilter = filter.candidate_digest ?? filter.candidateDigest ?? null;
    const propFilter = filter.proposal_id ?? filter.proposalId ?? null;
    const evalFilter = filter.eval_run_id ?? filter.evalRunId ?? null;
    if (candFilter) results = results.filter(r => r.evolve_provenance?.candidate_digest === candFilter);
    if (propFilter) results = results.filter(r => r.evolve_provenance?.proposal_id === propFilter);
    if (evalFilter) results = results.filter(r => r.evolve_provenance?.eval_run_id === evalFilter);
    return results;
  }

  async recallRelease(input) {
    const archiveDigest = requireDigest(input.archiveDigest);
    if (typeof input.reason !== 'string' || !input.reason.trim()) throw new Error('Recall requires a non-empty reason');
    await this._withTx(async (client, events) => {
      const cat = await client.query(`SELECT solution, solution_version FROM ${this._t('fleet_releases')} WHERE archive_digest=$1 FOR UPDATE`, [archiveDigest]);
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

  // --- Governance: Windows, Suppression Windows, Business Gates, Freezes, Change Requests ---

  async setMaintenanceWindow(installationId, windowConfig, { actor = 'operator' } = {}) {
    requireId(installationId, 'installationId');
    const validated = windowConfig === null ? null : validateMaintenanceWindow(windowConfig);
    await this._withTx(async (client, events) => {
      const res = await client.query(
        `UPDATE ${this._t('fleet_installations')} SET maintenance_window_json=$1::jsonb, updated_at=NOW() WHERE installation_id=$2`,
        [validated ? JSON.stringify(validated) : null, installationId],
      );
      if (res.rowCount === 0) throw new Error(`Unknown installation: ${installationId}`);
      await this._emitEvent(client, events, installationId, 'window_updated', { window: validated }, actor);
    });
    return this.statusOne(installationId);
  }

  async setSuppressionWindows(installationId, windows, { actor = 'operator' } = {}) {
    requireId(installationId, 'installationId');
    let validated = null;
    if (windows !== null && windows !== undefined) {
      if (!Array.isArray(windows)) throw new Error('suppressionWindows must be an array or null');
      validated = windows.map(w => validateSuppressionWindow(w));
    }
    await this._withTx(async (client, events) => {
      const res = await client.query(
        `UPDATE ${this._t('fleet_installations')} SET suppression_windows_json=$1::jsonb, updated_at=NOW() WHERE installation_id=$2`,
        [validated && validated.length > 0 ? JSON.stringify(validated) : null, installationId],
      );
      if (res.rowCount === 0) throw new Error(`Unknown installation: ${installationId}`);
      await this._emitEvent(client, events, installationId, 'suppression_windows_updated', { suppressionWindows: validated ?? [] }, actor);
    });
    return this.statusOne(installationId);
  }

  async setBusinessGate(installationId, businessGate, { actor = 'operator' } = {}) {
    requireId(installationId, 'installationId');
    const validated = businessGate === null || businessGate === undefined ? null : validateBusinessGate(businessGate);
    await this._withTx(async (client, events) => {
      const res = await client.query(
        `UPDATE ${this._t('fleet_installations')} SET business_gate_json=$1::jsonb, updated_at=NOW() WHERE installation_id=$2`,
        [validated ? JSON.stringify(validated) : null, installationId],
      );
      if (res.rowCount === 0) throw new Error(`Unknown installation: ${installationId}`);
      await this._emitEvent(client, events, installationId, 'business_gate_updated', { businessGate: validated }, actor);
    });
    return this.statusOne(installationId);
  }

  async createFreeze(input) {
    const scope = validateFreezeScope(input.scope ?? 'global');
    if (typeof input.reason !== 'string' || !input.reason.trim()) throw new Error('Freeze requires a non-empty reason');
    const startsAt = optionalIsoTimestamp(input.startsAt, 'startsAt');
    const endsAt = optionalIsoTimestamp(input.endsAt, 'endsAt');
    if (startsAt && endsAt && Date.parse(endsAt) <= Date.parse(startsAt)) {
      const err = new Error('Freeze endsAt must be strictly after startsAt');
      err.statusCode = 400;
      throw err;
    }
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
    if (typeof freezeId !== 'string' || !freezeId.trim()) throw new Error('Invalid freezeId');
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

  async listFreezes({ includeInactive = false } = {}, client = this.pool) {
    const sql = includeInactive
      ? `SELECT * FROM ${this._t('fleet_freezes')} ORDER BY created_at DESC`
      : `SELECT * FROM ${this._t('fleet_freezes')} WHERE active=TRUE ORDER BY created_at DESC`;
    const res = await client.query(sql);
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

  _formatChangeRequestSync(row, approvals = []) {
    if (!row) return null;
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
      expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : null,
      createdAt: new Date(row.created_at).toISOString(),
      updatedAt: new Date(row.updated_at).toISOString(),
    };
  }

  async _formatChangeRequest(row, client = this.pool) {
    if (!row) return null;
    const appRes = await client.query(
      `SELECT approver, comment, approved_at FROM ${this._t('fleet_change_approvals')} WHERE change_request_id=$1 ORDER BY approved_at`,
      [row.id],
    );
    const approvals = appRes.rows.map(a => ({
      approver: a.approver,
      comment: a.comment,
      approvedAt: new Date(a.approved_at).toISOString(),
    }));
    return this._formatChangeRequestSync(row, approvals);
  }

  async createChangeRequest(input, lease) {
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
        ? true
        : (input.preventSelfApproval === undefined ? true : Boolean(input.preventSelfApproval));
      const expiresAt = optionalIsoTimestamp(input.expiresAt, 'expiresAt');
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
    }, lease);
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
    if (res.rows.length === 0) return [];

    const crIds = res.rows.map(r => r.id);
    const appRes = await this.pool.query(
      `SELECT change_request_id, approver, comment, approved_at
       FROM ${this._t('fleet_change_approvals')}
       WHERE change_request_id = ANY($1::text[])
       ORDER BY approved_at ASC`,
      [crIds],
    );
    const approvalsByCr = new Map();
    for (const a of appRes.rows) {
      let arr = approvalsByCr.get(a.change_request_id);
      if (!arr) {
        arr = [];
        approvalsByCr.set(a.change_request_id, arr);
      }
      arr.push({
        approver: a.approver,
        comment: a.comment,
        approvedAt: new Date(a.approved_at).toISOString(),
      });
    }
    return res.rows.map(r => this._formatChangeRequestSync(r, approvalsByCr.get(r.id) ?? []));
  }

  async approveChangeRequest(id, { approver, comment = null, now = this.nowFn() }) {
    const actor = requireId(approver, 'approver');
    const nowMs = now instanceof Date ? now.getTime() : Date.parse(now);
    const txOut = await this._withTx(async (client, events) => {
      const crRes = await client.query(`SELECT * FROM ${this._t('fleet_change_requests')} WHERE id=$1 FOR UPDATE`, [id]);
      const cr = crRes.rows[0];
      if (!cr) throw new Error(`Unknown change request: ${id}`);
      if (cr.state !== 'pending') throw new Error(`Change request ${id} is ${cr.state}, cannot approve`);
      if (cr.expires_at) {
        const expMs = cr.expires_at instanceof Date ? cr.expires_at.getTime() : Date.parse(cr.expires_at);
        if (!Number.isNaN(expMs) && expMs <= nowMs) {
          const expIso = new Date(expMs).toISOString();
          await client.query(`UPDATE ${this._t('fleet_change_requests')} SET state='expired', updated_at=NOW() WHERE id=$1`, [id]);
          await this._emitEvent(client, events, cr.installation_id, 'change_request_expired', { id, expiresAt: expIso }, 'system');
          return { __expired: true, expiresAt: expIso };
        }
      }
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
      return null;
    });
    if (txOut?.__expired) {
      throw new Error(`Change request ${id} is expired (expired at ${txOut.expiresAt}), cannot approve`);
    }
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
    const encryptionPublicKeyPem = validateEncryptionPublicKeyPem(input.encryptionPublicKeyPem);
    const autoPause = Boolean(input.autoPauseOnUnhealthy);
    const requireApproval = Boolean(input.requireApproval);
    const minApprovals = Math.max(1, Number(input.minApprovals ?? 1));
    const maintenanceWindow = input.maintenanceWindow ? validateMaintenanceWindow(input.maintenanceWindow) : null;
    const suppressionWindows = input.suppressionWindows !== undefined && input.suppressionWindows !== null
      ? (() => {
        if (!Array.isArray(input.suppressionWindows)) throw new Error('suppressionWindows must be an array');
        return input.suppressionWindows.map(w => validateSuppressionWindow(w));
      })()
      : null;
    const autoTrackChannel = input.autoTrackChannel !== undefined ? Boolean(input.autoTrackChannel) : null;
    const businessGate = input.businessGate !== undefined && input.businessGate !== null
      ? validateBusinessGate(input.businessGate)
      : null;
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
           auto_pause_on_unhealthy, require_approval, min_approvals, maintenance_window_json, suppression_windows_json,
           auto_track_channel, business_gate_json, components_json,
           desired_overlay_digest, desired_overlay_config_digest, heartbeat_timeout_seconds, public_key_pem, encryption_public_key_pem
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,$13,$14::jsonb,$15::jsonb,$16,$17,$18,$19,$21)
         ON CONFLICT (installation_id) DO UPDATE SET
           channel = EXCLUDED.channel,
           desired_solution = EXCLUDED.desired_solution,
           desired_solution_version = EXCLUDED.desired_solution_version,
           desired_archive_digest = EXCLUDED.desired_archive_digest,
           auto_pause_on_unhealthy = EXCLUDED.auto_pause_on_unhealthy,
           require_approval = EXCLUDED.require_approval,
           min_approvals = EXCLUDED.min_approvals,
           maintenance_window_json = COALESCE(EXCLUDED.maintenance_window_json, ${this._t('fleet_installations')}.maintenance_window_json),
           suppression_windows_json = COALESCE(EXCLUDED.suppression_windows_json, ${this._t('fleet_installations')}.suppression_windows_json),
           auto_track_channel = CASE WHEN $20::boolean IS NOT NULL THEN EXCLUDED.auto_track_channel ELSE ${this._t('fleet_installations')}.auto_track_channel END,
           business_gate_json = COALESCE(EXCLUDED.business_gate_json, ${this._t('fleet_installations')}.business_gate_json),
           components_json = COALESCE(EXCLUDED.components_json, ${this._t('fleet_installations')}.components_json),
           desired_overlay_digest = COALESCE(EXCLUDED.desired_overlay_digest, ${this._t('fleet_installations')}.desired_overlay_digest),
           desired_overlay_config_digest = COALESCE(EXCLUDED.desired_overlay_config_digest, ${this._t('fleet_installations')}.desired_overlay_config_digest),
           heartbeat_timeout_seconds = COALESCE(EXCLUDED.heartbeat_timeout_seconds, ${this._t('fleet_installations')}.heartbeat_timeout_seconds),
           public_key_pem = COALESCE(EXCLUDED.public_key_pem, ${this._t('fleet_installations')}.public_key_pem),
           encryption_public_key_pem = COALESCE(EXCLUDED.encryption_public_key_pem, ${this._t('fleet_installations')}.encryption_public_key_pem),
           failed_target_digest = CASE
             WHEN EXCLUDED.desired_archive_digest IS DISTINCT FROM ${this._t('fleet_installations')}.desired_archive_digest THEN NULL
             ELSE ${this._t('fleet_installations')}.failed_target_digest
           END,
           cleared_failed_target_digest = CASE
             WHEN EXCLUDED.desired_archive_digest IS DISTINCT FROM ${this._t('fleet_installations')}.desired_archive_digest THEN NULL
             ELSE ${this._t('fleet_installations')}.cleared_failed_target_digest
           END,
           updated_at = NOW()`,
        [
          installationId, customer, stage, channel, desiredSolution, input.desiredSolutionVersion.trim(), desiredArchiveDigest,
          autoPause, requireApproval, minApprovals,
          maintenanceWindow ? JSON.stringify(maintenanceWindow) : null,
          suppressionWindows ? JSON.stringify(suppressionWindows) : null,
          autoTrackChannel ?? false,
          businessGate ? JSON.stringify(businessGate) : null,
          componentsJson, desiredOverlayDigest, desiredOverlayConfigDigest, heartbeatTimeoutSeconds, publicKeyPem,
          autoTrackChannel,
          encryptionPublicKeyPem,
        ],
      );
      await this._emitEvent(client, events, installationId, 'registered', {
        customer, stage, channel, desiredSolution, desiredSolutionVersion: input.desiredSolutionVersion.trim(),
        desiredArchiveDigest, autoPauseOnUnhealthy: autoPause, requireApproval, minApprovals,
        ...(autoTrackChannel !== null ? { autoTrackChannel } : {}),
      }, input.actor ?? 'operator');
    });
    return this.statusOne(installationId);
  }

  // --- Multi-Entity per Environment + Config Overrides + Secret Vault ---

  async _resolveSecretDigestsForRefs(client, installationId, entityId, secretRefs, { strict = false } = {}) {
    const normalized = Array.isArray(secretRefs) ? secretRefs : [];
    const resolvedRefs = [];
    const secretDigests = {};
    if (normalized.length === 0) {
      return { resolvedRefs, secretDigests };
    }
    for (const ref of normalized) {
      const sRes = await client.query(
        `SELECT current_version, deleted_at FROM ${this._t('fleet_secrets')} WHERE installation_id=$1 AND entity_id=$2 AND secret_name=$3`,
        [installationId, entityId, ref.name],
      );
      const secretRow = sRes.rows[0];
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
      const targetVersion = ref.version ?? Number(secretRow.current_version);
      const vRes = await client.query(
        `SELECT version, plaintext_sha256 FROM ${this._t('fleet_secret_versions')}
         WHERE installation_id=$1 AND entity_id=$2 AND secret_name=$3 AND version=$4`,
        [installationId, entityId, ref.name, targetVersion],
      );
      const verRow = vRes.rows[0];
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
      resolvedRefs.push(resolvedSecretRef(ref, verRow.version));
      secretDigests[ref.name] = verRow.plaintext_sha256;
    }
    return { resolvedRefs, secretDigests };
  }

  _formatEntityRowSync(row, { resolvedRefs = null, secretDigests = null } = {}) {
    if (!row) return null;
    const configOverrides = parseMaybeJson(row.config_overrides_json, null);
    const configOverridesJson = configOverrides !== null ? canonicalJson(configOverrides) : null;
    const rawSecretRefs = parseMaybeJson(row.secret_refs_json, []) ?? [];
    const finalRefs = resolvedRefs ?? (Array.isArray(rawSecretRefs) ? rawSecretRefs : []);
    const finalDigests = secretDigests ?? {};
    const effectiveConfigDigest = row.effective_config_digest
      ?? computeEffectiveConfigDigest({
        configOverrides,
        configDigest: row.config_digest ?? null,
        secretDigests: finalDigests,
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
      configOverridesJson,
      configDigest: row.config_digest ?? null,
      secretRefs: finalRefs,
      secretDigests: finalDigests,
      effectiveConfigDigest,
      autoTrackChannel: Boolean(row.auto_track_channel),
      createdAt: new Date(row.created_at).toISOString(),
      updatedAt: new Date(row.updated_at).toISOString(),
    };
  }

  async _formatEntityRow(row, client = this.pool) {
    if (!row) return null;
    const rawSecretRefs = parseMaybeJson(row.secret_refs_json, []) ?? [];
    if (!Array.isArray(rawSecretRefs) || rawSecretRefs.length === 0) {
      return this._formatEntityRowSync(row);
    }
    const { resolvedRefs, secretDigests } = await this._resolveSecretDigestsForRefs(
      client,
      row.installation_id,
      row.entity_id,
      rawSecretRefs,
      { strict: false },
    );
    return this._formatEntityRowSync(row, { resolvedRefs, secretDigests });
  }

  async _formatEntityRows(rawRows, client = this.pool) {
    if (!Array.isArray(rawRows) || rawRows.length === 0) return [];
    const out = [];
    for (const row of rawRows) {
      if (!row) continue;
      out.push(await this._formatEntityRow(row, client));
    }
    return out;
  }

  async putSecret(installationId, entityId, { name, value, description = null, actor = 'operator', vaultKek = null } = {}) {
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
    return this._withTx(async (client, events) => {
      const inst = await client.query(`SELECT 1 FROM ${this._t('fleet_installations')} WHERE installation_id=$1`, [installationId]);
      if (inst.rowCount === 0) throw new Error(`Unknown installation: ${installationId}`);
      const ent = await client.query(
        `SELECT 1 FROM ${this._t('fleet_entities')} WHERE installation_id=$1 AND entity_id=$2`,
        [installationId, entityId],
      );
      if (ent.rowCount === 0) throw new Error(`Unknown entity ${entityId} for installation ${installationId}`);

      const exRes = await client.query(
        `SELECT current_version FROM ${this._t('fleet_secrets')} WHERE installation_id=$1 AND entity_id=$2 AND secret_name=$3 FOR UPDATE`,
        [installationId, entityId, secretName],
      );
      const nextVersion = exRes.rows[0] ? Number(exRes.rows[0].current_version) + 1 : 1;
      const encrypted = encryptSecretAtRest({
        installationId,
        entityId,
        secretName,
        version: nextVersion,
        plaintext: value,
        vaultKek: kek,
      });
      await client.query(
        `INSERT INTO ${this._t('fleet_secrets')} (installation_id, entity_id, secret_name, current_version, description, deleted_at)
         VALUES ($1,$2,$3,$4,$5,NULL)
         ON CONFLICT (installation_id, entity_id, secret_name) DO UPDATE SET
           current_version = EXCLUDED.current_version,
           description = COALESCE(EXCLUDED.description, ${this._t('fleet_secrets')}.description),
           deleted_at = NULL,
           updated_at = NOW()`,
        [installationId, entityId, secretName, nextVersion, desc],
      );
      await client.query(
        `INSERT INTO ${this._t('fleet_secret_versions')} (
           installation_id, entity_id, secret_name, version, format, salt, iv, auth_tag, ciphertext, plaintext_sha256, created_by
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
        [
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
        ],
      );
      await this._emitEvent(client, events, installationId, 'secret_version_created', {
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

  async listSecrets(installationId, { entityId = null, includeDeleted = false } = {}) {
    requireId(installationId, 'installationId');
    const ex = await this.pool.query(`SELECT 1 FROM ${this._t('fleet_installations')} WHERE installation_id=$1`, [installationId]);
    if (ex.rowCount === 0) throw new Error(`Unknown installation: ${installationId}`);
    const clauses = ['installation_id = $1'];
    const params = [installationId];
    if (entityId) {
      params.push(requireId(entityId, 'entityId'));
      clauses.push(`entity_id = $${params.length}`);
    }
    if (!includeDeleted) {
      clauses.push('deleted_at IS NULL');
    }
    const sRes = await this.pool.query(
      `SELECT installation_id, entity_id, secret_name, current_version, description, created_at, updated_at, deleted_at
       FROM ${this._t('fleet_secrets')} WHERE ${clauses.join(' AND ')} ORDER BY entity_id, secret_name`,
      params,
    );
    if (sRes.rows.length === 0) return [];
    const vRes = await this.pool.query(
      `SELECT entity_id, secret_name, version, plaintext_sha256, created_by, created_at
       FROM ${this._t('fleet_secret_versions')}
       WHERE installation_id = $1${entityId ? ' AND entity_id = $2' : ''}
       ORDER BY version ASC`,
      entityId ? [installationId, entityId] : [installationId],
    );
    const verByKey = new Map();
    for (const v of vRes.rows) {
      const k = `${v.entity_id}\0${v.secret_name}`;
      let arr = verByKey.get(k);
      if (!arr) {
        arr = [];
        verByKey.set(k, arr);
      }
      arr.push({
        version: Number(v.version),
        digest: v.plaintext_sha256,
        createdBy: v.created_by,
        createdAt: new Date(v.created_at).toISOString(),
      });
    }
    return sRes.rows.map(row => {
      const versions = verByKey.get(`${row.entity_id}\0${row.secret_name}`) ?? [];
      const latest = versions.find(v => v.version === Number(row.current_version)) ?? versions[versions.length - 1] ?? null;
      return {
        installationId: row.installation_id,
        entityId: row.entity_id,
        name: row.secret_name,
        currentVersion: Number(row.current_version),
        digest: latest?.digest ?? null,
        description: row.description ?? null,
        deleted: Boolean(row.deleted_at),
        deletedAt: row.deleted_at ? new Date(row.deleted_at).toISOString() : null,
        versions,
        createdAt: new Date(row.created_at).toISOString(),
        updatedAt: new Date(row.updated_at).toISOString(),
      };
    });
  }

  async deleteSecret(installationId, entityId, secretName, { actor = 'operator' } = {}) {
    requireId(installationId, 'installationId');
    requireId(entityId, 'entityId');
    const name = requireSecretName(secretName);
    await this._withTx(async (client, events) => {
      const res = await client.query(
        `UPDATE ${this._t('fleet_secrets')} SET deleted_at=NOW(), updated_at=NOW()
         WHERE installation_id=$1 AND entity_id=$2 AND secret_name=$3 AND deleted_at IS NULL`,
        [installationId, entityId, name],
      );
      if (res.rowCount === 0) {
        throw new SecretVaultError(
          `Unknown secret ${name} for installation ${installationId} entity ${entityId}`,
          { code: 'secret_not_found', statusCode: 404 },
        );
      }
      await this._emitEvent(client, events, installationId, 'secret_deleted', { entityId, secretName: name }, actor);
    });
    return { installationId, entityId, name, deleted: true };
  }

  async checkEntityConfigGate(installationId, entityId, {
    effectiveConfigDigest = null,
    configDigest = null,
    product = null,
    channel = null,
    migrationMode = 'online',
    now = this.nowFn(),
    bypassWindow = false,
    bypassApproval = false,
  } = {}, client = this.pool) {
    requireId(installationId, 'installationId');
    requireId(entityId, 'entityId');
    const entry = await this.statusOne(installationId, client);
    const entity = await this.getEntity(installationId, entityId, client);
    if (entry.paused) {
      throw new Error(`Config update blocked: installation ${installationId} is paused (${entry.pauseReason})`);
    }
    const target = freezeTargetFromEntry(entry, {
      product: product ?? entity?.product ?? entry.desired.solution,
      channel: channel ?? entity?.channel ?? entry.channel,
    });
    const activeFreezes = await this.listFreezes({}, client);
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
      const crRes = await client.query(
        `SELECT id FROM ${this._t('fleet_change_requests')}
         WHERE installation_id=$1 AND (archive_digest=$2 OR plan_digest=$2) AND state='approved'
         ORDER BY updated_at DESC LIMIT 1`,
        [installationId, targetDigest],
      );
      if (crRes.rowCount === 0) {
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

  async upsertEntity(installationId, input, {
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

    await this._withTx(async (client, events) => {
      const instRes = await client.query(`SELECT channel FROM ${this._t('fleet_installations')} WHERE installation_id=$1`, [installationId]);
      const inst = instRes.rows[0];
      if (!inst) throw new Error(`Unknown installation: ${installationId}`);
      const exEntRes = await client.query(
        `SELECT secret_refs_json FROM ${this._t('fleet_entities')} WHERE installation_id=$1 AND entity_id=$2`,
        [installationId, entityId],
      );
      const channel = requireChannel(input.channel ?? inst.channel);
      if (desiredDigest) {
        const recall = await this._getActiveRecall(desiredDigest, client);
        if (recall) {
          throw new Error(`Cannot set entity desiredDigest ${desiredDigest}: release is recalled (${recall.reason})`);
        }
      }
      let desiredVersion = typeof input.desiredVersion === 'string' && input.desiredVersion.trim()
        ? input.desiredVersion.trim()
        : null;
      if (!desiredVersion && desiredDigest) {
        const rel = await this.getRelease(desiredDigest, client);
        desiredVersion = rel?.solutionVersion ?? null;
      }
      const rawRefsToResolve = validatedSecretRefs !== null
        ? validatedSecretRefs
        : (parseMaybeJson(exEntRes.rows[0]?.secret_refs_json, []) ?? []);
      const { resolvedRefs, secretDigests } = await this._resolveSecretDigestsForRefs(
        client,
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
        await this.checkEntityConfigGate(installationId, entityId, {
          effectiveConfigDigest,
          configDigest,
          product,
          channel,
          migrationMode: input.migrationMode ?? 'online',
          now,
          bypassWindow,
          bypassApproval,
        }, client);
      }
      const secretRefsJson = resolvedRefs.length > 0 ? canonicalJson(resolvedRefs) : null;
      await client.query(
        `INSERT INTO ${this._t('fleet_entities')} (
           installation_id, entity_id, product, kind, channel, desired_version, desired_digest,
           config_overrides_json, config_digest, secret_refs_json, effective_config_digest, auto_track_channel
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10::jsonb,$11,$12)
         ON CONFLICT (installation_id, entity_id) DO UPDATE SET
           product = EXCLUDED.product,
           kind = EXCLUDED.kind,
           channel = EXCLUDED.channel,
           desired_version = EXCLUDED.desired_version,
           desired_digest = EXCLUDED.desired_digest,
           config_overrides_json = EXCLUDED.config_overrides_json,
           config_digest = EXCLUDED.config_digest,
           secret_refs_json = EXCLUDED.secret_refs_json,
           effective_config_digest = EXCLUDED.effective_config_digest,
           auto_track_channel = EXCLUDED.auto_track_channel,
           updated_at = NOW()`,
        [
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
          autoTrackChannel,
        ],
      );
      await this._emitEvent(client, events, installationId, 'entity_upserted', {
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
    }, lease);
    return this.getEntity(installationId, entityId);
  }

  async updateEntityConfig(installationId, entityId, input = {}, {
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
    await this._withTx(async (client, events) => {
      const existing = await this.getEntity(installationId, entityId, client);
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
      const { resolvedRefs, secretDigests } = await this._resolveSecretDigestsForRefs(
        client,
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
        await this.checkEntityConfigGate(installationId, entityId, {
          effectiveConfigDigest,
          configDigest: nextConfigDigest,
          product: existing.product,
          channel: existing.channel,
          migrationMode: input.migrationMode ?? 'online',
          now,
          bypassWindow,
          bypassApproval,
        }, client);
      }
      const secretRefsJson = resolvedRefs.length > 0 ? canonicalJson(resolvedRefs) : null;
      await client.query(
        `UPDATE ${this._t('fleet_entities')}
         SET config_overrides_json = $1::jsonb,
             config_digest = $2,
             secret_refs_json = $3::jsonb,
             effective_config_digest = $4,
             updated_at = NOW()
         WHERE installation_id = $5 AND entity_id = $6`,
        [nextConfigOverridesJson, nextConfigDigest, secretRefsJson, effectiveConfigDigest, installationId, entityId],
      );
      await this._emitEvent(client, events, installationId, 'entity_config_updated', {
        entityId,
        product: existing.product,
        previousEffectiveConfigDigest: existing.effectiveConfigDigest,
        configDigest: nextConfigDigest,
        secretRefNames: resolvedRefs.map(r => r.name),
        effectiveConfigDigest,
      }, actor);
    });
    return this.getEntity(installationId, entityId);
  }

  async diffEntityConfig(installationId, entityId, proposed = {}) {
    requireId(installationId, 'installationId');
    requireId(entityId, 'entityId');
    const existing = await this.getEntity(installationId, entityId);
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
    const { resolvedRefs, secretDigests } = await this._resolveSecretDigestsForRefs(
      this.pool,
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

  async resolveSecretsForSpoke({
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
    const instRes = await this.pool.query(
      `SELECT installation_id, encryption_public_key_pem FROM ${this._t('fleet_installations')} WHERE installation_id=$1`,
      [installationId],
    );
    const inst = instRes.rows[0];
    if (!inst) throw new Error(`Unknown installation: ${installationId}`);

    let resolvedEntityId = entityId ? requireId(entityId, 'entityId') : null;
    let entityRow = null;
    if (resolvedEntityId) {
      const eRes = await this.pool.query(
        `SELECT * FROM ${this._t('fleet_entities')} WHERE installation_id=$1 AND entity_id=$2`,
        [installationId, resolvedEntityId],
      );
      entityRow = eRes.rows[0] ?? null;
      if (!entityRow) {
        throw new SecretVaultError(
          `Entity ${resolvedEntityId} is not authorized for installation ${installationId}`,
          { code: 'secret_forbidden', statusCode: 403 },
        );
      }
    } else {
      const eRes = await this.pool.query(
        `SELECT * FROM ${this._t('fleet_entities')} WHERE installation_id=$1 ORDER BY entity_id`,
        [installationId],
      );
      if (eRes.rows.length === 0) {
        throw new SecretVaultError(
          `No entity secret bindings found for installation ${installationId}`,
          { code: 'secret_forbidden', statusCode: 403 },
        );
      }
      if (eRes.rows.length > 1) {
        throw new SecretVaultError(
          `entityId is required when installation ${installationId} has multiple entities`,
          { code: 'entity_id_required', statusCode: 400 },
        );
      }
      entityRow = eRes.rows[0];
      resolvedEntityId = entityRow.entity_id;
    }

    const boundRefs = parseMaybeJson(entityRow.secret_refs_json, []) ?? [];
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
      const sRes = await this.pool.query(
        `SELECT current_version, deleted_at FROM ${this._t('fleet_secrets')} WHERE installation_id=$1 AND entity_id=$2 AND secret_name=$3`,
        [installationId, resolvedEntityId, ref.name],
      );
      const secretRow = sRes.rows[0];
      if (!secretRow || secretRow.deleted_at) {
        throw new SecretVaultError(
          `Bound secret ${ref.name} is missing or deleted`,
          { code: 'secret_forbidden', statusCode: 403 },
        );
      }
      const version = ref.version ?? Number(secretRow.current_version);
      const vRes = await this.pool.query(
        `SELECT * FROM ${this._t('fleet_secret_versions')} WHERE installation_id=$1 AND entity_id=$2 AND secret_name=$3 AND version=$4`,
        [installationId, resolvedEntityId, ref.name, version],
      );
      const verRow = vRes.rows[0];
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
    const configOverrides = parseMaybeJson(entityRow.config_overrides_json, null);
    const effectiveConfigDigest = entityRow.effective_config_digest ?? computeEffectiveConfigDigest({
      configOverrides,
      configDigest: entityRow.config_digest ?? null,
      secretDigests,
    });

    await this._withTx(async (client, events) => {
      await this._emitEvent(client, events, installationId, 'secrets_resolved', {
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

  async getEntity(installationId, entityId, client = this.pool) {
    requireId(installationId, 'installationId');
    requireId(entityId, 'entityId');
    const res = await client.query(
      `SELECT * FROM ${this._t('fleet_entities')} WHERE installation_id=$1 AND entity_id=$2`,
      [installationId, entityId],
    );
    return this._formatEntityRow(res.rows[0] ?? null, client);
  }

  async listEntities(installationId, client = this.pool) {
    requireId(installationId, 'installationId');
    const ex = await client.query(`SELECT 1 FROM ${this._t('fleet_installations')} WHERE installation_id=$1`, [installationId]);
    if (ex.rowCount === 0) throw new Error(`Unknown installation: ${installationId}`);
    const res = await client.query(
      `SELECT * FROM ${this._t('fleet_entities')} WHERE installation_id=$1 ORDER BY entity_id`,
      [installationId],
    );
    return this._formatEntityRows(res.rows, client);
  }

  async deleteEntity(installationId, entityId, { actor = 'operator' } = {}) {
    requireId(installationId, 'installationId');
    requireId(entityId, 'entityId');
    await this._withTx(async (client, events) => {
      const res = await client.query(
        `DELETE FROM ${this._t('fleet_entities')} WHERE installation_id=$1 AND entity_id=$2`,
        [installationId, entityId],
      );
      if (res.rowCount === 0) throw new Error(`Unknown entity ${entityId} for installation ${installationId}`);
      await this._emitEvent(client, events, installationId, 'entity_deleted', { entityId }, actor);
    });
    return { installationId, entityId, deleted: true };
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

  async setDesired(input, lease) {
    const installationId = requireId(input.installationId, 'installationId');
    if (typeof input.desiredSolutionVersion !== 'string' || !input.desiredSolutionVersion.trim()) {
      throw new Error('Invalid desiredSolutionVersion');
    }
    const desiredArchiveDigest = optionalDigest(input.desiredArchiveDigest);
    const expectedCandidateDigest = extractExpectedCandidateDigest(input);
    await this._withTx(async (client, events) => {
      const ex = await client.query(`SELECT installation_id FROM ${this._t('fleet_installations')} WHERE installation_id=$1`, [installationId]);
      if (ex.rowCount === 0) throw new Error(`Unknown installation: ${installationId}`);
      if (desiredArchiveDigest) {
        const recall = await this._getActiveRecall(desiredArchiveDigest, client);
        if (recall) throw new Error(`Cannot set desired digest ${desiredArchiveDigest}: release is recalled (${recall.reason})`);
      }
      if (expectedCandidateDigest) {
        let rel = null;
        if (desiredArchiveDigest) {
          const rRes = await client.query(`SELECT * FROM ${this._t('fleet_releases')} WHERE archive_digest=$1`, [desiredArchiveDigest]);
          rel = rRes.rows[0] ? this._formatReleaseSync(rRes.rows[0], null) : null;
        }
        assertExpectedCandidateDigestPrecondition(expectedCandidateDigest, rel, desiredArchiveDigest);
      }
      await client.query(
        `UPDATE ${this._t('fleet_installations')} SET desired_solution_version=$1, desired_archive_digest=$2, failed_target_digest=NULL, cleared_failed_target_digest=NULL, updated_at=NOW() WHERE installation_id=$3`,
        [input.desiredSolutionVersion.trim(), desiredArchiveDigest, installationId],
      );
      await this._emitEvent(client, events, installationId, 'desired_updated', {
        desiredSolutionVersion: input.desiredSolutionVersion.trim(),
        desiredArchiveDigest,
        ...(expectedCandidateDigest ? { expected_candidate_digest: expectedCandidateDigest } : {}),
      }, input.actor ?? 'operator');
    }, lease);
    return this.statusOne(installationId);
  }

  async setDesiredOverlay({ installationId, overlayDigest = null, overlayConfigDigest = null, actor = 'operator' }) {
    requireId(installationId, 'installationId');
    const od = optionalDigest(overlayDigest);
    const ocd = optionalDigest(overlayConfigDigest);
    await this._withTx(async (client, events) => {
      const res = await client.query(
        `UPDATE ${this._t('fleet_installations')} SET desired_overlay_digest=$1, desired_overlay_config_digest=$2, updated_at=NOW() WHERE installation_id=$3`,
        [od, ocd, installationId],
      );
      if (res.rowCount === 0) throw new Error(`Unknown installation: ${installationId}`);
      await this._emitEvent(client, events, installationId, 'desired_overlay_updated', { overlayDigest: od, overlayConfigDigest: ocd }, actor);
    });
    return this.statusOne(installationId);
  }

  async _pruneInstallationReports(client, installationId, nowMs, maxPerInstallation = this.maxReportsPerInstallation, olderThanMs = this.reportRetentionMs) {
    let deleted = 0;
    if (maxPerInstallation > 0) {
      const result = await client.query(
        `DELETE FROM ${this._t('fleet_reports')}
         WHERE installation_id = $1
           AND id IN (
             SELECT id FROM ${this._t('fleet_reports')}
             WHERE installation_id = $1
             ORDER BY reported_at_ms DESC, received_at DESC
             OFFSET $2
           )`,
        [installationId, Math.max(1, Math.floor(maxPerInstallation))],
      );
      deleted += result.rowCount;
    }
    if (olderThanMs > 0) {
      const cutoffMs = nowMs - olderThanMs;
      const result = await client.query(
        `DELETE FROM ${this._t('fleet_reports')}
         WHERE installation_id = $1
           AND reported_at_ms < $2
           AND id <> (
             SELECT id FROM ${this._t('fleet_reports')}
             WHERE installation_id = $1
             ORDER BY reported_at_ms DESC, received_at DESC
             LIMIT 1
           )`,
        [installationId, cutoffMs],
      );
      deleted += result.rowCount;
    }
    return deleted;
  }

  async pruneReports({ installationId = null, maxPerInstallation = this.maxReportsPerInstallation, olderThanMs = this.reportRetentionMs, nowMs = this.nowFn().getTime() } = {}) {
    return this._withTx(async (client) => {
      const ids = installationId
        ? [requireId(installationId, 'installationId')]
        : (await client.query(`SELECT installation_id FROM ${this._t('fleet_installations')}`)).rows.map(r => r.installation_id);
      let deleted = 0;
      for (const id of ids) {
        deleted += await this._pruneInstallationReports(client, id, nowMs, maxPerInstallation, olderThanMs);
      }
      return { deleted };
    });
  }

  async ingestReport(rawReport, { requireSignature = false, nowMs = undefined, maxClockSkewMs = 5 * 60 * 1000 } = {}) {
    const report = validateFleetReport(rawReport);
    const txOut = await this._withTx(async (client, events) => {
      const instRes = await client.query(
        `SELECT i.*, rel.kind AS desired_kind, rel.solution AS desired_product
         FROM ${this._t('fleet_installations')} i
         LEFT JOIN ${this._t('fleet_releases')} rel ON rel.archive_digest = i.desired_archive_digest
         WHERE i.installation_id=$1 FOR UPDATE OF i`,
        [report.installationId],
      );
      const inst = instRes.rows[0];
      if (!inst) throw new Error(`Unregistered installation: ${report.installationId}`);
      if (inst.customer !== report.customer) throw new Error(`Report customer mismatch: expected ${inst.customer}, got ${report.customer}`);
      if (inst.stage !== report.stage) throw new Error(`Report stage mismatch: expected ${inst.stage}, got ${report.stage}`);

      let signatureValid = false;
      const candidateKeys = [inst.public_key_pem, inst.secondary_public_key_pem].filter(Boolean);
      if (candidateKeys.length > 0) {
        if (requireSignature && !report.signature) {
          throw requireSpokeSignatureError(report.installationId, 'missing Ed25519 signature');
        }
        if (!candidateKeys.some(pem => verifyFleetReportSignature(report, pem))) {
          throw new Error('Fleet report signature verification failed');
        }
        signatureValid = true;
      } else if (requireSignature) {
        throw requireSpokeSignatureError(report.installationId, 'no registered publicKeyPem');
      } else if (report.signature) {
        throw new Error('Signed report received for installation without a registered public key');
      }

      const prevRes = await client.query(
        `SELECT id, reported_at, reported_at_ms, report_digest, actual_json, health_status, last_verified_at, blocked_reason, health_checks_json FROM ${this._t('fleet_reports')}
         WHERE installation_id=$1 ORDER BY reported_at_ms DESC, received_at DESC LIMIT 1`,
        [report.installationId],
      );
      const prev = prevRes.rows[0];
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
      if (prev && reportedAtMs < Number(prev.reported_at_ms)) {
        throw new Error(`Stale fleet report rejected (${normalizedReportedAt} < ${new Date(prev.reported_at).toISOString()})`);
      }
      if (prev && prev.report_digest === digest && Number(prev.reported_at_ms) === reportedAtMs) {
        return { duplicate: true, digest };
      }

      const normalizedLastVerifiedAt = report.health.lastVerifiedAt
        ? new Date(Date.parse(report.health.lastVerifiedAt)).toISOString()
        : null;
      const actualJson = JSON.stringify(report.actual);
      const nextReportRow = {
        actual_json: report.actual,
        health_status: report.health.status,
        last_verified_at: normalizedLastVerifiedAt,
        blocked_reason: report.blockedReason ?? null,
      };
      const prevActual = prev ? parseMaybeJson(prev.actual_json, {}) : null;
      const prevChecks = prev ? parseMaybeJson(prev.health_checks_json, null) : null;
      const reported = reportedReleases(report.actual);
      const activeRecalls = await this.releaseAlerts([
        ...reportedReleases(prevActual), ...reported,
      ], client);
      const release = { kind: inst.desired_kind, solution: inst.desired_product };
      const installed = installedReleaseDigest(report.actual, release);
      const mainDigest = report.actual.archiveDigest;
      // A wave can still be soaking after the operator retargets the site to App.
      // Keep watching its last add-on while the signed report still names it.
      const targetsAddon = ADDON_PRODUCT_KINDS.has(release.kind);
      const addonDigest = targetsAddon ? installed
        : reported.find(r => r.archiveDigest === inst.addon_healthy_digest)?.archiveDigest ?? null;
      const prevDrift = prev ? computeDrift(inst, prev, activeRecalls, release) : null;
      const nextDrift = computeDrift(inst, nextReportRow, activeRecalls, release);
      const isSteadyStateUnchanged = Boolean(
        prev &&
        !inst.stale_notified_at &&
        prevDrift === nextDrift &&
        prev.health_status === report.health.status &&
        (prev.blocked_reason ?? null) === (report.blockedReason ?? null) &&
        isSameReportedActual(prevActual, report.actual) &&
        isSameControlHealthChecks(prevChecks, report.health?.checks),
      );
      const lastAuditMs = inst.last_audit_event_at_ms !== null && inst.last_audit_event_at_ms !== undefined
        ? Number(inst.last_audit_event_at_ms)
        : null;
      const checkpointDue = this.heartbeatAuditCheckpointMs > 0 &&
        (lastAuditMs === null || (reportedAtMs - lastAuditMs) >= this.heartbeatAuditCheckpointMs);
      const shouldAudit = !isSteadyStateUnchanged || checkpointDue;

      const id = randomUUID();
      const healthChecksJson = report.health?.checks && typeof report.health.checks === 'object'
        ? JSON.stringify(report.health.checks)
        : null;
      const healthMetrics = validateHealthMetrics(report.health?.metrics);
      const healthMetricsJson = healthMetrics ? JSON.stringify(healthMetrics) : null;
      await client.query(
        `INSERT INTO ${this._t('fleet_reports')} (
           id, installation_id, reported_at, reported_at_ms, actual_json, health_status, last_verified_at, blocked_reason, report_digest, signature_valid, health_checks_json, health_metrics_json
         ) VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb)`,
        [
          id, report.installationId, normalizedReportedAt, reportedAtMs, actualJson,
          report.health.status, normalizedLastVerifiedAt,
          report.blockedReason ?? null, digest, signatureValid, healthChecksJson, healthMetricsJson,
        ],
      );
      // The site's metrics continue to feed the main baseline during add-on waves.
      const metricDigests = healthMetrics ? new Set([mainDigest, targetsAddon && addonDigest].filter(Boolean)) : [];
      for (const metricDigest of metricDigests) {
        const rollRes = await client.query(
          `SELECT * FROM ${this._t('fleet_digest_metrics')} WHERE installation_id=$1 AND archive_digest=$2 FOR UPDATE`,
          [report.installationId, metricDigest],
        );
        const merged = mergeRollingDigestMetrics(rollRes.rows[0] ?? null, healthMetrics, normalizedReportedAt);
        await client.query(
          `INSERT INTO ${this._t('fleet_digest_metrics')} (
             installation_id, archive_digest, sample_count,
             error_rate_sum, error_rate_max, error_rate_count,
             latency_p95_sum, latency_p95_max, latency_p95_count,
             latency_p99_sum, latency_p99_max, latency_p99_count,
             throughput_rps_sum, throughput_rps_count,
             memory_mb_sum, memory_mb_max, memory_mb_count,
             cpu_pct_sum, cpu_pct_max, cpu_pct_count,
             latest_metrics_json, first_reported_at, last_reported_at, updated_at
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21::jsonb,$22,$23,NOW())
           ON CONFLICT (installation_id, archive_digest) DO UPDATE SET
             sample_count = EXCLUDED.sample_count,
             error_rate_sum = EXCLUDED.error_rate_sum,
             error_rate_max = EXCLUDED.error_rate_max,
             error_rate_count = EXCLUDED.error_rate_count,
             latency_p95_sum = EXCLUDED.latency_p95_sum,
             latency_p95_max = EXCLUDED.latency_p95_max,
             latency_p95_count = EXCLUDED.latency_p95_count,
             latency_p99_sum = EXCLUDED.latency_p99_sum,
             latency_p99_max = EXCLUDED.latency_p99_max,
             latency_p99_count = EXCLUDED.latency_p99_count,
             throughput_rps_sum = EXCLUDED.throughput_rps_sum,
             throughput_rps_count = EXCLUDED.throughput_rps_count,
             memory_mb_sum = EXCLUDED.memory_mb_sum,
             memory_mb_max = EXCLUDED.memory_mb_max,
             memory_mb_count = EXCLUDED.memory_mb_count,
             cpu_pct_sum = EXCLUDED.cpu_pct_sum,
             cpu_pct_max = EXCLUDED.cpu_pct_max,
             cpu_pct_count = EXCLUDED.cpu_pct_count,
             latest_metrics_json = EXCLUDED.latest_metrics_json,
             last_reported_at = EXCLUDED.last_reported_at,
             updated_at = NOW()`,
          [
            report.installationId,
            metricDigest,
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
          ],
        );
      }
      let auditRecorded = false;
      if (shouldAudit) {
        await this._emitEvent(client, events, report.installationId, 'report_ingested', {
          id,
          digest,
          healthStatus: report.health.status,
          blockedReason: report.blockedReason ?? null,
          ...(isSteadyStateUnchanged ? { checkpoint: true } : {}),
        }, 'spoke');
        auditRecorded = true;
      }

      const healthyVerified = report.health.status === 'healthy' && normalizedLastVerifiedAt && !report.blockedReason;
      function healthySince(digest, previousDigest, previousSince) {
        if (!healthyVerified || !digest) return null;
        return digest === previousDigest && previousSince != null ? Number(previousSince) : reportedAtMs;
      }
      const mainSince = healthySince(mainDigest, inst.continuous_healthy_digest, inst.continuous_healthy_since_ms);
      const addonSince = healthySince(addonDigest,
        addonClockCurrent(inst, prev?.id) ? inst.addon_healthy_digest : null, inst.addon_healthy_since_ms);

      const blockedStr = report.blockedReason ?? '';
      const rawReportedGen = report.health?.checks?._resumeGeneration;
      const reportedGen = Number.isInteger(rawReportedGen) && rawReportedGen >= 0 ? rawReportedGen : null;
      const isFoundryRecoveryHold = /^foundry_recovery_hold:/.test(blockedStr);
      const pullFailure = blockedStr.startsWith('artifact_pull_failed:');
      const failedDigest = failedRolloutDigest(blockedStr, report.health?.checks);
      const reportedEntityId = report.health?.checks?.rollback?.targetEntityId;
      const entityId = typeof reportedEntityId === 'string' && reportedEntityId ? reportedEntityId : null;
      let failureTarget = inst.desired_archive_digest;
      let failureInstalled = installed;
      // A download failure can pause the site regardless of the order, but only refuse the main target.
      if (!pullFailure && failedDigest && failedDigest !== failureTarget) {
        // A main or overlay rollout can also carry an entity ID for settings.
        // Only look for an independent entity target after checking both.
        const overlay = inst.desired_overlay_digest ?? inst.desired_overlay_config_digest;
        if (failedDigest === overlay) {
          failureTarget = overlay;
          failureInstalled = inst.desired_overlay_digest ? report.actual.overlayDigest : report.actual.overlayConfigDigest;
        } else {
          const { rows: [entity] } = await client.query(
            `SELECT entity_id, product, desired_digest FROM ${this._t('fleet_entities')}
              WHERE installation_id=$1 AND desired_digest=$2
                AND ($3::text IS NULL OR entity_id=$3) ORDER BY entity_id LIMIT 1`,
            [report.installationId, failedDigest, entityId],
          );
          failureTarget = entity?.desired_digest;
          failureInstalled = entity && reportedEntityLookup({ actual: report.actual }, report.actual.solution)({
            entityId: entity.entity_id, product: entity.product,
          }).archiveDigest;
        }
      }
      const isStalePreResumeFailure = Boolean(
        reportedGen !== null &&
        reportedGen < Number(inst.resume_generation ?? 0) &&
        !inst.failed_target_digest &&
        inst.cleared_failed_target_digest &&
        inst.cleared_failed_target_digest === failureTarget,
      );
      // A recovery hold always pauses the site, even when its target is no longer wanted.
      const ignoreFailure = !isFoundryRecoveryHold &&
        (isStalePreResumeFailure || (!pullFailure && failedDigest !== null && !failureTarget));
      const isRollbackCircuitBreak = !ignoreFailure &&
        /^(auto_rolled_back|partial_rollback|rollback_probe_failed|irreversible_migration_blocked|foundry_recovery_hold):/.test(blockedStr);
      const isFailedDesiredTarget = Boolean(
        !ignoreFailure &&
        failureTarget &&
        (!failedDigest || failedDigest === failureTarget) &&
        (failureInstalled !== failureTarget || (failedDigest && signatureValid && reportedOpenCopies(report.health.checks).length)) &&
        (isRollbackCircuitBreak || /^(spoke_apply_failed|artifact_pull_failed):/.test(blockedStr)),
      );
      const nextFailedTargetDigest = isFailedDesiredTarget
        ? failureTarget
        : (inst.desired_archive_digest && installed === inst.desired_archive_digest && (report.health.status === 'healthy' || report.health.status === 'degraded') && !report.blockedReason
          ? null
          : (inst.failed_target_digest ?? null));

      const currentComponents = parseMaybeJson(inst.components_json, {});
      const reportedComponents = report.actual.components;
      const componentsChanged = reportedComponents && Object.keys(reportedComponents)
        .some(key => !isDeepStrictEqual(currentComponents[key], reportedComponents[key]));
      await client.query(
        `UPDATE ${this._t('fleet_installations')}
         SET stale_notified_at = NULL,
             components_json = COALESCE($1::jsonb, components_json),
             continuous_healthy_digest = $2,
             continuous_healthy_since_ms = $3,
             addon_healthy_digest = $9,
             addon_healthy_since_ms = $10,
             addon_healthy_report_id = $11,
             last_heartbeat_at = $4,
             last_heartbeat_at_ms = $5,
             last_audit_event_at_ms = COALESCE($6, last_audit_event_at_ms),
             failed_target_digest = $7::text,
             cleared_failed_target_digest = CASE WHEN $7::text IS NOT NULL THEN NULL ELSE cleared_failed_target_digest END,
             updated_at = NOW()
         WHERE installation_id = $8`,
        [
          componentsChanged ? JSON.stringify({ ...currentComponents, ...reportedComponents }) : null,
          mainSince == null ? null : mainDigest,
          mainSince,
          normalizedReportedAt,
          reportedAtMs,
          auditRecorded ? reportedAtMs : null,
          nextFailedTargetDigest,
          report.installationId,
          addonDigest,
          addonSince,
          id,
        ],
      );

      await this._pruneInstallationReports(client, report.installationId, refNowMs);

      let autoPaused = false;
      if (
        !ignoreFailure &&
        !inst.paused &&
        (isRollbackCircuitBreak || (inst.auto_pause_on_unhealthy && (report.health.status === 'unhealthy' || report.blockedReason)))
      ) {
        const autoReason = isRollbackCircuitBreak && !inst.auto_pause_on_unhealthy
          ? `circuit_breaker: ${blockedStr}`
          : `auto_paused: ${report.blockedReason ?? `health=${report.health.status}`}`;
        await client.query(
          `UPDATE ${this._t('fleet_installations')} SET paused=TRUE, pause_reason=$1, updated_at=NOW() WHERE installation_id=$2`,
          [autoReason, report.installationId],
        );
        await this._emitEvent(client, events, report.installationId, 'auto_paused', { reason: autoReason, reportId: id }, 'system');
        autoPaused = true;
      }
      return { duplicate: false, id, digest, autoPaused, auditRecorded };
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

  async findPreparedEvent(installationId, kind, id, client = this.pool) {
    const event = (await client.query(`SELECT detail, actor FROM ${this._t('fleet_events')}
      WHERE installation_id=$1 AND kind=$2 AND detail::jsonb->>'requestId'=$3`, [installationId, kind, id])).rows[0];
    return event && { ...event, detail: parseMaybeJson(event.detail, null) };
  }

  async hasAuthorizedPreparedDigest(installationId, digest, client = this.pool) {
    const res = await client.query(
      `SELECT 1 FROM ${this._t('fleet_events')}
       WHERE installation_id=$1
         AND kind IN ('prepared_recovery_authorized', 'prepared_forward_authorized', 'prepared_recovery_unlock_authorized')
         AND (detail::jsonb->>'digest'=$2 OR detail::jsonb->'successor'->>'previousDigest'=$2)
       LIMIT 1`,
      [installationId, digest],
    );
    return res.rowCount > 0;
  }

  async _lockPreparedInstallation(installationId, client) {
    await client.query(`SELECT installation_id FROM ${this._t('fleet_installations')} WHERE installation_id=$1 FOR UPDATE`, [installationId]);
  }

  async recordPreparedRecovery(request, actor, { forward = false, now = new Date() } = {}) {
    requireNamedPreparedActor(actor);
    await this._withTx(async (client, events) => {
      await this._lockPreparedInstallation(request.installationId, client);
      await this._lockAuditChain(client);
      (forward ? validatePreparedForward : validatePreparedRecovery)(request, now.getTime());
      await this.checkGate(request.installationId, { archiveDigest: request.digest, preparedRecovery: request, forward, now }, client);
      const kind = forward ? 'prepared_forward_authorized' : 'prepared_recovery_authorized';
      const existing = await this.findPreparedEvent(request.installationId, kind, request.requestId, client);
      if (existing) {
        if (forward && existing.actor === actor && recoveryFingerprint(existing.detail) === recoveryFingerprint(request)) return;
        throw Object.assign(new Error('Prepared recovery request was already authorized'), { statusCode: 409 });
      }
      const otherKind = forward ? 'prepared_recovery_authorized' : 'prepared_forward_authorized';
      if (await this.findPreparedEvent(request.installationId, otherKind, request.requestId, client)) {
        throw Object.assign(new Error('Prepared request ID belongs to a different approval'), { statusCode: 409 });
      }
      await this._emitEvent(client, events, request.installationId, kind, request, actor);
    });
  }

  async recordPreparedRejection(installationId, payload, actor) {
    requireNamedPreparedActor(actor);
    return this._withTx(async (client, events) => {
      await this._lockPreparedInstallation(installationId, client);
      await this._lockAuditChain(client);
      const validated = validatePreparedRejection(payload);
      const status = await this.statusOne(installationId, client);
      if (!status.paused || !status.signatureVerified || status.blockedReason !== preparedRecoveryHold) {
        throw Object.assign(new Error('Installation is not in a held prepared recovery state'), { statusCode: 409 });
      }
      const authKind = validated.forward ? 'prepared_forward_authorized' : 'prepared_recovery_authorized';
      const auth = await this.findPreparedEvent(installationId, authKind, validated.requestId, client);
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
      await this._emitEvent(client, events, installationId, kind, detail, actor);
      return { kind, detail };
    });
  }

  async recordPreparedUnlock(request, actor, now = new Date()) {
    requireNamedPreparedActor(actor);
    await this._withTx(async (client, events) => {
      const { installationId, recoveryId, requestId } = request;
      await this._lockPreparedInstallation(installationId, client);
      await this._lockAuditChain(client);
      validatePreparedUnlock(request, now.getTime());
      const prior = await this.findPreparedEvent(installationId, 'prepared_recovery_authorized', recoveryId, client)
        ?? await this.findPreparedEvent(installationId, 'prepared_forward_authorized', recoveryId, client);
      await this.checkGate(installationId, { archiveDigest: request.digest, preparedUnlock: request, priorRecovery: isNamedApprovalActor(prior?.actor) ? prior.detail : null, now }, client);
      const holdPauseReason = (await this.statusOne(installationId, client)).pauseReason;
      const kind = 'prepared_recovery_unlock_authorized';
      const existing = await this.findPreparedEvent(installationId, kind, requestId, client);
      if (existing) {
        if (existing.actor === actor && (existing.detail.holdPauseReason ?? holdPauseReason) === holdPauseReason &&
            recoveryFingerprint(preparedResumeRequest(existing)) === recoveryFingerprint(request)) return;
        throw Object.assign(new Error('Prepared unlock authorization changed'), { statusCode: 409 });
      }
      if (request.successor) {
        const { previousVersion, previousDigest, version } = request.successor;
        const changed = (await client.query(`UPDATE ${this._t('fleet_installations')}
          SET desired_solution_version=$1, desired_archive_digest=$2, updated_at=NOW()
          WHERE installation_id=$3 AND paused=TRUE AND desired_solution_version=$4
            AND desired_archive_digest=$5 AND failed_target_digest=$5`,
          [version, request.digest, installationId, previousVersion, previousDigest])).rowCount;
        if (changed !== 1) throw Object.assign(new Error('Held predecessor changed before unlock'), { statusCode: 409 });
      }
      await this._emitEvent(client, events, installationId, kind, { ...request, holdPauseReason }, actor);
    });
  }

  async recordPreparedResume(installationId, requestId, actor, now = new Date(), confirmationId = null) {
    requireNamedPreparedActor(actor);
    await this._withTx(async (client, events) => {
      await this._lockPreparedInstallation(installationId, client);
      await this._lockAuditChain(client);
      const unlock = await this.findPreparedEvent(installationId, 'prepared_recovery_unlock_authorized', requestId, client);
      const request = preparedResumeRequest(unlock);
      const status = await this.statusOne(installationId, client);
      const kind = 'prepared_recovery_resume_authorized';
      const existing = await this.findPreparedEvent(installationId, kind, requestId, client);
      await this.checkGate(installationId, { archiveDigest: request.digest, preparedResume: request, now }, client);
      const detail = preparedResumeAuthorization(status, unlock, request, existing, actor, confirmationId, now);
      if (!detail) return;
      if (confirmationId) {
        if (await this.findPreparedEvent(installationId, 'prepared_recovery_resume_reconfirmed', confirmationId, client)) {
          throw Object.assign(new Error('Prepared resume confirmation ID already used'), { statusCode: 409 });
        }
        await this._emitEvent(client, events, installationId, 'prepared_recovery_resume_reconfirmed',
          { ...detail, requestId: confirmationId, unlockRequestId: requestId }, actor);
      }
      await this._emitEvent(client, events, installationId, kind, detail, actor);
    });
  }

  async completePreparedResume(installationId, request, now) {
    return this._withTx(async (client, events) => {
      await this._lockPreparedInstallation(installationId, client);
      await this._lockAuditChain(client);
      const status = await this.statusOne(installationId, client);
      const named = await this.findPreparedEvent(installationId, 'prepared_recovery_resume_authorized', request.requestId, client);
      if (!status.paused || !status.signatureVerified || status.healthStatus !== 'healthy' || !status.lastVerifiedAt || status.blockedReason ||
          !isNamedApprovalActor(named?.actor) || named.detail.pauseReason !== status.pauseReason ||
          recoveryFingerprint(named.detail.request) !== recoveryFingerprint(request) || !samePreparedUnlock(status, request)) return false;
      const { confirmationId } = named.detail;
      if (confirmationId) {
        const confirmation = await this.findPreparedEvent(installationId, 'prepared_recovery_resume_reconfirmed', confirmationId, client);
        const { requestId, ...scope } = named.detail;
        if (confirmation?.actor !== named.actor || recoveryFingerprint(confirmation.detail) !==
            recoveryFingerprint({ ...scope, requestId: confirmationId, unlockRequestId: requestId })) return false;
      }
      await this.checkGate(installationId, { archiveDigest: request.digest, preparedCompletion: request, now }, client);
      await client.query(
        `UPDATE ${this._t('fleet_installations')}
         SET paused=FALSE,
             pause_reason=NULL,
             cleared_failed_target_digest=COALESCE(failed_target_digest, cleared_failed_target_digest),
             failed_target_digest=NULL,
             resume_generation=COALESCE(resume_generation, 0) + 1,
             updated_at=NOW()
         WHERE installation_id=$1`,
        [installationId],
      );
      await this._emitEvent(client, events, installationId, 'prepared_recovery_resumed', request, named.actor);
      return true;
    });
  }

  async resume(installationId, { actor = 'operator' } = {}) {
    requireId(installationId, 'installationId');
    await this._withTx(async (client, events) => {
      await this._lockPreparedInstallation(installationId, client);
      const before = await this.statusOne(installationId, client);
      assertOrdinaryResume(before);
      const res = await client.query(
        `UPDATE ${this._t('fleet_installations')}
         SET paused=FALSE,
             pause_reason=NULL,
             cleared_failed_target_digest=COALESCE(failed_target_digest, cleared_failed_target_digest),
             failed_target_digest=NULL,
             resume_generation=COALESCE(resume_generation, 0) + 1,
             updated_at=NOW()
         WHERE installation_id=$1
         RETURNING resume_generation`,
        [installationId],
      );
      if (res.rowCount === 0) throw new Error(`Unknown installation: ${installationId}`);
      await this._emitEvent(client, events, installationId, 'resumed', {
        resumeGeneration: Number(res.rows[0]?.resume_generation ?? 0),
        ...(before.failedTargetDigest ? { clearedFailedTargetDigest: before.failedTargetDigest } : {}),
      }, actor);
    });
    return this.statusOne(installationId);
  }

  async listSafeFallbackReleases(installationId, { excludeDigest = null } = {}) {
    const entry = await this.statusOne(installationId);
    const recalls = await this._activeRecallsSet();
    const compatCtx = { apolloVersion: this.apolloVersion };
    const revokedKeys = new Set(
      (await this.listPublisherKeys()).filter(k => k.status === 'revoked').map(k => k.keyId),
    );
    const isSafe = (rel) => {
      if (!rel || !rel.archiveDigest) return false;
      if (excludeDigest && rel.archiveDigest === excludeDigest) return false;
      if (recalls.has(rel.archiveDigest) || rel.recalled) return false;
      if (rel.solution !== entry.desired.solution) return false;
      if (CHANNEL_ORDER[rel.channel] < CHANNEL_ORDER[entry.channel]) return false;
      if (this.requireSignature && !rel.signed) return false;
      if (rel.signature?.signature?.keyId && revokedKeys.has(rel.signature.signature.keyId)) {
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

    const priorRes = await this.pool.query(
      `SELECT actual_json, health_status, last_verified_at FROM ${this._t('fleet_reports')}
       WHERE installation_id=$1 ORDER BY reported_at_ms DESC, received_at DESC LIMIT 100`,
      [installationId],
    );
    for (const row of priorRes.rows) {
      if (row.health_status !== 'healthy' || !row.last_verified_at) continue;
      const actual = parseMaybeJson(row.actual_json, {});
      if (!actual?.archiveDigest || actual.archiveDigest === excludeDigest) continue;
      const rel = await this.getRelease(actual.archiveDigest);
      if (rel) addCandidate(rel);
    }

    const catalog = (await this.listReleases({ solution: entry.desired.solution }))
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

  // A product order reaches every registered copy. Only an explicit entity
  // order is independent of its siblings, and it must still fit both site targets.
  async orderBlocker(entry, targets, { activeFreezes, now, entityId, alerts }, client = this.pool) {
    const blocked = (reason, freezeReason) => Object.assign(new Error(`Promotion blocked: ${reason}`), {
      code: 'ORDER_BLOCKED', kind: freezeReason ? 'defer' : 'skip', waveReason: freezeReason ?? reason,
    });
    const conflict = (id, product, version, requirement) => blocked(
      `entity ${id} targets ${product}@${version} but ${requirement}. ` +
      'Remove the entity target or use a separate installation for a copy with its own version.',
    );
    if (entityId) {
      const [order] = targets.values();
      const siteDigests = [entry.desired.archiveDigest, entry.desired.overlayDigest].filter(Boolean);
      const unavailable = await this.releaseAlerts([], client, siteDigests);
      for (const digest of siteDigests) {
        if (unavailable.has(digest)) continue;
        const target = await this.getRelease(digest, client) ?? (digest === entry.desired.archiveDigest ? entry.desired : null);
        if (target?.solution === order.solution && digest !== order.archiveDigest) {
          return conflict(entityId, order.solution, order.solutionVersion, `the site targets ${target.solution}@${target.solutionVersion}`);
        }
        const range = target?.dependencies?.[order.solution];
        if (typeof range === 'string' && !satisfiesRange(order.solutionVersion, range)) {
          return conflict(entityId, order.solution, order.solutionVersion,
            `${target.solution}@${target.solutionVersion} requires ${order.solution}@${range}`);
        }
      }
      return null;
    }

    const conflicts = [];
    for (const copy of entry.entities) {
      const target = targets.get(copy.product);
      if (!target) continue;
      const recipient = freezeTargetFromEntry(entry, { product: copy.product, channel: copy.channel });
      const freeze = activeFreezes.find(f => isFreezeActiveFor(f, recipient, now));
      if (freeze) {
        return blocked(`active ${freeze.scope} freeze for entity ${copy.entityId} (${freeze.reason})`,
          `frozen: ${freeze.scope} (${freeze.reason}) for entity ${copy.entityId}`);
      }
      if (copy.desiredDigest && copy.desiredDigest !== target.archiveDigest) conflicts.push(copy);
    }
    if (!conflicts.length) return null;
    const unavailable = alerts ?? await this.releaseAlerts([], client, conflicts.map(copy => copy.desiredDigest));
    const copy = conflicts.find(copy => !unavailable.has(copy.desiredDigest));
    if (!copy) return null;
    const target = targets.get(copy.product);
    return conflict(copy.entityId, copy.product, copy.desiredVersion ?? copy.desiredDigest,
      `the order ends at ${copy.product}@${target.solutionVersion ?? target.archiveDigest}`);
  }

  async checkGate(installationId, options = {}, client = this.pool, { controllerRecovery } = {}) {
    const now = options.now ?? new Date();
    const entry = await this.statusOne(installationId, client);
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
    // The Spoke needs the recall to roll back an apply already in progress.
    const digest = options.archiveDigest ?? entry.desired.archiveDigest ?? null;
    if (digest) {
      requireDigest(digest);
      const recall = await this._getActiveRecall(digest, client);
      if (recall) {
        throw Object.assign(new Error(`Promotion blocked: archive ${digest} is recalled (${recall.reason})`), { recalled: true });
      }
    }
    if (!prepared && entry.paused) throw new Error(`Promotion blocked: installation ${installationId} is paused (${entry.pauseReason})`);
    const activeFreezes = await this.listFreezes({}, client);
    const freezeTarget = freezeTargetFromEntry(entry, {
      product: options.entityProduct ?? options.solution ?? entry.desired.solution,
      channel: options.channel ?? entry.channel,
    });
    const hitFreeze = activeFreezes.find(f => isFreezeActiveFor(f, freezeTarget, now));
    if (hitFreeze) throw new Error(`Promotion blocked: active ${hitFreeze.scope} freeze (${hitFreeze.reason})`);

    const expectedCandidateDigest = extractExpectedCandidateDigest(options);
    if (expectedCandidateDigest && !digest) {
      assertExpectedCandidateDigestPrecondition(expectedCandidateDigest, null, null);
    }
    if (digest) {
      const catalogRelease = await this.getRelease(digest, client);
      if (prepared) {
        const keys = await this.getActivePublisherKeyring(client);
        const successor = prepared.successor;
        if (successor) {
          const previous = await this.getRelease(successor.previousDigest, client);
          if (!previous || await this._getActiveRecall(successor.previousDigest, client) ||
              (previous.signature?.signature?.keyId && await this._isPublisherKeyRevoked(previous.signature.signature.keyId, client))) {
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
        const rev = await this._isPublisherKeyRevoked(catalogRelease.signature.signature.keyId, client);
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
      const product = releaseMeta?.solution ?? options.entityProduct ?? options.product ?? options.solution ?? entry.desired.solution;
      // A new overlay must clear both the site's product freeze above and its own.
      if (!controllerRecovery && !options.entityProduct && product !== freezeTarget.product) {
        const freeze = activeFreezes.find(f => isFreezeActiveFor(f, { ...freezeTarget, product }, now));
        if (freeze) throw new Error(`Promotion blocked: active ${freeze.scope} freeze (${freeze.reason})`);
      }
      if (!prepared && !controllerRecovery) {
        const order = catalogRelease ?? {
          solution: product,
          archiveDigest: digest,
          solutionVersion: releaseMeta?.solutionVersion ?? (options.entityId
            ? entry.entities.find(e => e.entityId === options.entityId)?.desiredVersion ?? 'unknown'
            : entry.desired.solutionVersion),
        };
        const blocker = await this.orderBlocker(entry, new Map([[product, order]]),
          { activeFreezes, now, entityId: options.entityId }, client);
        if (blocker) throw blocker;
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
      if (compatError) throw new Error(`Promotion blocked: ${compatError}`);
      const effectiveKind = releaseMeta?.kind ?? options.kind ?? 'solution';
      const migrationMode = releaseMeta?.migration?.mode ?? defaultMigrationMode(effectiveKind);
      if (entry.maintenanceWindow && !options.bypassWindow) {
        const mustCheck = entry.maintenanceWindow.enforceForAll || migrationMode === 'maintenance';
        if (mustCheck && !isWithinMaintenanceWindow(entry.maintenanceWindow, now)) {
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
        const crRes = effectivePlanDigest
          ? await client.query(
            `SELECT id FROM ${this._t('fleet_change_requests')} WHERE installation_id=$1 AND (archive_digest=$2 OR plan_digest=$3) AND state='approved' ORDER BY updated_at DESC LIMIT 1`,
            [installationId, digest, effectivePlanDigest],
          )
          : await client.query(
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
    const hitFreeze = activeFreezes.find(f => isFreezeActiveFor(f, freezeTargetFromEntry(entry), now));
    if (hitFreeze) {
      throw new Error(`Promotion blocked: active ${hitFreeze.scope} freeze (${hitFreeze.reason})`);
    }
    if (!solved || !Array.isArray(solved.steps) || solved.steps.length === 0) {
      return { allowed: true, installationId, channel: entry.channel, drift: entry.drift, planDigest: solved?.planDigest ?? null };
    }

    let anyStepRequiresWindow = Boolean(solved.requiresMaintenanceWindow);
    const plannedVersions = new Map();
    const targets = new Map();
    for (const step of solved.steps) {
      const stepFreeze = activeFreezes.find(f => isFreezeActiveFor(f, freezeTargetFromEntry(entry, {
        product: step.product,
        channel: step.channel ?? entry.channel,
      }), now));
      if (stepFreeze) {
        throw new Error(`Promotion blocked: active ${stepFreeze.scope} freeze for plan step ${step.product} (${stepFreeze.reason})`);
      }
      requireDigest(step.archiveDigest);
      const recall = await this._getActiveRecall(step.archiveDigest);
      if (recall) {
        const error = new Error(`Promotion blocked: plan step ${step.product}@${step.toVersion} (${step.archiveDigest}) is recalled (${recall.reason})`);
        throw Object.assign(error, { recalled: true });
      }
      const catalogRelease = await this.getRelease(step.archiveDigest);
      const stepRel = catalogRelease ?? (options.explicitAirgap && !this.requireSignature ? {
        solution: step.product, solutionVersion: step.toVersion, archiveDigest: step.archiveDigest,
      } : null);
      if (!stepRel) {
        throw new Error(`Promotion blocked: plan step ${step.product}@${step.toVersion} (${step.archiveDigest}) is not registered in catalog`);
      }
      targets.set(stepRel.solution, stepRel);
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
        ?? (step.product === entry.actual?.solution ? entry.actual?.solutionVersion : null)
        ?? entry.components?.[step.product]?.version
        ?? step.fromVersion;
      if (stepRel.migration?.minFromVersion && currentCompVer && parseSemver(currentCompVer)) {
        if (compareSemver(currentCompVer, stepRel.migration.minFromVersion) < 0) {
          throw new Error(`Promotion blocked: plan step ${step.product} current version ${currentCompVer} is below migration.minFromVersion ${stepRel.migration.minFromVersion}`);
        }
      }
      if (stepMigrationMode(step, catalogRelease) === 'maintenance') anyStepRequiresWindow = true;
      plannedVersions.set(step.product, step.toVersion);
      if (stepKind === 'agent') plannedVersions.set('__kind:agent__', step.toVersion);
    }
    const blocker = await this.orderBlocker(entry, targets, { activeFreezes, now });
    if (blocker) throw blocker;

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

  async verifyInstallationBusinessGate(installationId, release, { now = this.nowFn(), gateOverride = null } = {}, client = this.pool) {
    const entry = await this.statusOne(installationId, client);
    const gate = gateOverride ?? entry.businessGate ?? null;
    if (!gate) return null;
    const nowMs = now instanceof Date ? now.getTime() : Date.parse(now);
    if (!release) {
      return verifyStoredPromotion(gate, null, { solution: entry.desired.solution, solutionVersion: entry.desired.solutionVersion, archiveDigest: entry.desired.archiveDigest }, entry.channel, nowMs);
    }
    const baseline = (await client.query(
      `SELECT * FROM ${this._t('fleet_platform_baselines')} WHERE baseline_id=$1`,
      [gate.baselineId],
    )).rows[0];
    const receipt = baseline?.latest_acceptance_id
      ? (await client.query(
        `SELECT acceptance_json, acceptance_digest FROM ${this._t('fleet_platform_acceptances')} WHERE id=$1 AND baseline_id=$2`,
        [baseline.latest_acceptance_id, gate.baselineId],
      )).rows[0]
      : null;
    const record = baseline && receipt ? { ...baseline, ...receipt } : null;
    return verifyStoredPromotion(gate, record, release, entry.channel, nowMs);
  }

  async solvePlan(installationId, { targetProduct, targetVersion = '*', targetDigest = null, channel = null } = {}, status) {
    const entry = status ?? await this.statusOne(installationId);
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
      uncertainProducts: interruptedRollout(entry).uncertainProducts,
      entities: entry.entities ?? [],
      targetProduct: targetProduct ?? entry.desired.solution,
      targetVersion,
      targetDigest,
      catalog: await this.listReleases(),
      channel: channel ?? entry.channel,
      recalls: await this._activeRecallsSet(),
    });
  }

  async computeJointReconcilePlan(installationId, { targets = null, now = this.nowFn(), bypassWindow = false, bypassApproval = false } = {}) {
    requireId(installationId, 'installationId');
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
    const [catalog, recalls, activeFreezes] = await Promise.all([
      this.listReleases(),
      this._activeRecallsSet(),
      this.listFreezes(),
    ]);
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

    const readEntity = reportedEntityLookup(entry, entry.actual?.solution);
    const entitiesPlan = (entry.entities ?? []).map(ent => {
      const actualEnt = readEntity(ent);
      const actualDigest = actualEnt.archiveDigest ?? null;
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
        await this.checkPlanGate(installationId, solved, { now, bypassWindow, bypassApproval });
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
          await this.checkEntityConfigGate(installationId, ep.entityId, {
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

  // --- Waves & Channel Rules ---

  async planWave(options) {
    const solution = requireId(options.solution, 'solution');
    const archiveDigest = requireDigest(options.archiveDigest);
    const expectedCandidateDigest = extractExpectedCandidateDigest(options);
    const recall = await this._getActiveRecall(archiveDigest);
    if (recall) throw new Error(`Cannot plan wave for recalled archive ${archiveDigest} (${recall.reason})`);
    const releaseMeta = await this.getRelease(archiveDigest);
    if (expectedCandidateDigest) {
      assertExpectedCandidateDigestPrecondition(expectedCandidateDigest, releaseMeta, archiveDigest);
    }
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
    const target = releaseMeta ?? { solution, archiveDigest, solutionVersion: options.solutionVersion };
    const targets = new Map([[target.solution, target]]);
    const pins = all.flatMap(entry => entry.entities
      .filter(copy => copy.product === target.solution && copy.desiredDigest && copy.desiredDigest !== archiveDigest)
      .map(copy => copy.desiredDigest));
    const alerts = pins.length ? await this.releaseAlerts([], this.pool, pins) : null;
    for (const entry of all) {
      if (entry.paused) { skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: `paused: ${entry.pauseReason}` }); continue; }
      const freeze = activeFreezes.find(f => isFreezeActiveFor(f, freezeTargetFromEntry(entry, { product: solution, channel: entry.channel }), now));
      if (freeze) { skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: `frozen: ${freeze.scope} (${freeze.reason})` }); continue; }
      const blocker = await this.orderBlocker(entry, targets, { activeFreezes, now, alerts });
      if (blocker) {
        skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: blocker.waveReason });
        continue;
      }
      if (entry.blockedReason) { skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: `blocked: ${entry.blockedReason}` }); continue; }
      const installed = installedReleaseRecord(entry.actual, releaseMeta).actual;
      if (installed?.archiveDigest === archiveDigest && entry.healthStatus === 'healthy') { skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: 'already_in_sync' }); continue; }
      const compatError = evaluateCompatibility(entry, releaseMeta, null, { apolloVersion: this.apolloVersion });
      if (compatError) { skipped.push({ installationId: entry.installationId, customer: entry.customer, reason: compatError }); continue; }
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
        currentVersion: installed?.solutionVersion ?? null,
        currentDigest: installed?.archiveDigest ?? null,
      });
    }
    return { solution, archiveDigest, release: releaseMeta, canary: eligible.slice(0, canaryLimit), remaining: eligible.slice(canaryLimit), skipped };
  }

  async _snapshotInstallationDesired(installationId, client = this.pool) {
    const res = await client.query(
      `SELECT i.desired_solution_version, i.desired_archive_digest, r.oci_image AS desired_oci_image
       FROM ${this._t('fleet_installations')} i
       LEFT JOIN ${this._t('fleet_releases')} r ON r.archive_digest = i.desired_archive_digest
       WHERE i.installation_id = $1`,
      [installationId],
    );
    const row = res.rows[0];
    return {
      version: row?.desired_solution_version ?? null,
      archiveDigest: row?.desired_archive_digest ?? null,
      ociImage: row?.desired_oci_image ?? null,
    };
  }

  async _restoreWaveTargetDesiredStates(client, waveRow, { includeCompleted = false } = {}) {
    const tRes = await client.query(
      `SELECT * FROM ${this._t('fleet_wave_targets')} WHERE wave_id=$1 ORDER BY batch_index, installation_id`,
      [waveRow.id],
    );
    const eligibleStates = includeCompleted
      ? new Set(['rolling', 'soaking', 'failed', 'completed'])
      : new Set(['rolling', 'soaking', 'failed']);
    const restored = [];
    for (const t of tRes.rows) {
      if (!eligibleStates.has(t.state)) continue;
      if (!t.previous_desired_version) continue;
      const upd = await client.query(
        `UPDATE ${this._t('fleet_installations')}
         SET desired_solution_version=$1,
             desired_archive_digest=$2,
             updated_at=NOW()
         WHERE installation_id=$3
           AND desired_archive_digest=$4`,
        [
          t.previous_desired_version,
          t.previous_desired_archive_digest ?? null,
          t.installation_id,
          waveRow.archive_digest,
        ],
      );
      if (upd.rowCount > 0) {
        if (t.state !== 'failed') {
          await client.query(
            `UPDATE ${this._t('fleet_wave_targets')}
             SET state='rolled_back', detail=COALESCE(detail, 'restored_previous_desired'), updated_at=NOW()
             WHERE wave_id=$1 AND installation_id=$2`,
            [waveRow.id, t.installation_id],
          );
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

  _formatWaveSync(row, targetRows = []) {
    if (!row) return null;
    return {
      id: row.id,
      solution: row.solution,
      solutionVersion: row.solution_version,
      archiveDigest: row.archive_digest,
      expected_candidate_digest: row.expected_candidate_digest ?? null,
      channel: row.channel,
      stage: row.stage,
      batchSizes: parseMaybeJson(row.batch_sizes_json, [1, 100]),
      soakSeconds: row.soak_seconds,
      autoRecallOnCanaryFailure: Boolean(row.auto_recall_on_canary_failure),
      sloPolicy: parseMaybeJson(row.slo_policy_json, null),
      sloEvaluation: parseMaybeJson(row.slo_evaluation_json, null),
      currentBatch: row.current_batch,
      state: row.state,
      haltReason: row.halt_reason,
      targets: targetRows.map(t => ({
        installationId: t.installation_id,
        batchIndex: t.batch_index,
        state: t.state,
        healthySinceMs: t.healthy_since_ms !== null ? Number(t.healthy_since_ms) : null,
        detail: t.detail,
        previousDesiredVersion: t.previous_desired_version ?? null,
        previousDesiredArchiveDigest: t.previous_desired_archive_digest ?? null,
        previousDesiredOciImage: t.previous_desired_oci_image ?? null,
        updatedAt: new Date(t.updated_at).toISOString(),
      })),
      createdAt: new Date(row.created_at).toISOString(),
      updatedAt: new Date(row.updated_at).toISOString(),
    };
  }

  async _formatWave(row, client = this.pool) {
    if (!row) return null;
    const tRes = await client.query(
      `SELECT * FROM ${this._t('fleet_wave_targets')} WHERE wave_id=$1 ORDER BY batch_index, installation_id`,
      [row.id],
    );
    return this._formatWaveSync(row, tRes.rows);
  }

  async createWave(options) {
    const solution = requireId(options.solution, 'solution');
    const archiveDigest = requireDigest(options.archiveDigest);
    const expectedCandidateDigest = extractExpectedCandidateDigest(options);
    const rel = await this.getRelease(archiveDigest);
    if (expectedCandidateDigest) {
      assertExpectedCandidateDigestPrecondition(expectedCandidateDigest, rel, archiveDigest);
    }
    const solutionVersion = options.solutionVersion ?? rel?.solutionVersion;
    if (!solutionVersion) throw new Error('createWave requires a registered release or explicit solutionVersion');
    const batchSizes = Array.isArray(options.batchSizes) && options.batchSizes.length
      ? options.batchSizes.map(n => Math.max(1, Number(n)))
      : [1, 100];
    const soakSeconds = Math.max(0, Number(options.soakSeconds ?? 300));
    const autoRecall = options.autoRecallOnCanaryFailure === undefined ? true : Boolean(options.autoRecallOnCanaryFailure);
    const sloPolicy = validateSloPolicy(options.sloPolicy, { allowLoopback: this.allowLoopbackWebhooks });
    const sloPolicyJson = sloPolicy ? JSON.stringify(sloPolicy) : null;

    const plan = await this.planWave({
      solution, archiveDigest, expected_candidate_digest: expectedCandidateDigest, channel: options.channel, stage: options.stage, canaryLimit: batchSizes[0], now: options.now,
    });
    const ordered = [...plan.canary, ...plan.remaining];
    if (ordered.length === 0) throw new Error(`No eligible installations to roll out ${solution}@${solutionVersion}`);

    const id = randomUUID();
    await this._withTx(async (client, events) => {
      await client.query(
        `INSERT INTO ${this._t('fleet_waves')} (
           id, solution, solution_version, archive_digest, expected_candidate_digest, channel, stage, batch_sizes_json, soak_seconds, auto_recall_on_canary_failure, slo_policy_json, current_batch, state
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11::jsonb,0,'pending')`,
        [id, solution, solutionVersion, archiveDigest, expectedCandidateDigest, options.channel ?? null, options.stage ?? null, JSON.stringify(batchSizes), soakSeconds, autoRecall, sloPolicyJson],
      );
      let cursor = 0;
      let batchIndex = 0;
      while (cursor < ordered.length) {
        const size = batchSizes[Math.min(batchIndex, batchSizes.length - 1)];
        const slice = ordered.slice(cursor, cursor + size);
        for (const item of slice) {
          const prevDesired = await this._snapshotInstallationDesired(item.installationId, client);
          await client.query(
            `INSERT INTO ${this._t('fleet_wave_targets')} (
               wave_id, installation_id, batch_index, state,
               previous_desired_version, previous_desired_archive_digest, previous_desired_oci_image
             ) VALUES ($1,$2,$3,'pending',$4,$5,$6)`,
            [id, item.installationId, batchIndex, prevDesired.version, prevDesired.archiveDigest, prevDesired.ociImage],
          );
        }
        cursor += slice.length;
        batchIndex += 1;
      }
      await this._emitEvent(client, events, '__wave__', 'wave_created', {
        id,
        solution,
        solutionVersion,
        archiveDigest,
        ...(expectedCandidateDigest ? { expected_candidate_digest: expectedCandidateDigest } : {}),
        targetCount: ordered.length,
        batches: batchIndex,
      }, options.actor ?? 'operator');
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
    if (Array.isArray(filter.states) && filter.states.length > 0) {
      params.push(filter.states);
      sql += ' WHERE state = ANY($1::text[])';
    } else if (filter.state) {
      params.push(filter.state);
      sql += ' WHERE state=$1';
    }
    sql += ' ORDER BY created_at DESC';
    const res = await this.pool.query(sql, params);
    if (res.rows.length === 0) return [];

    const waveIds = res.rows.map(r => r.id);
    const tRes = await this.pool.query(
      `SELECT * FROM ${this._t('fleet_wave_targets')}
       WHERE wave_id = ANY($1::text[])
       ORDER BY batch_index, installation_id`,
      [waveIds],
    );
    const targetsByWave = new Map();
    for (const t of tRes.rows) {
      let arr = targetsByWave.get(t.wave_id);
      if (!arr) {
        arr = [];
        targetsByWave.set(t.wave_id, arr);
      }
      arr.push(t);
    }
    return res.rows.map(r => this._formatWaveSync(r, targetsByWave.get(r.id) ?? []));
  }

  async haltWave(waveId, reason, { restoreDesired = true, includeCompleted = false, actor = 'operator' } = {}, lease) {
    if (typeof reason !== 'string' || !reason.trim()) throw new Error('haltWave requires a non-empty reason');
    await this._withTx(async (client, events) => {
      const waveRow = (await client.query(`SELECT * FROM ${this._t('fleet_waves')} WHERE id=$1 FOR UPDATE`, [waveId])).rows[0];
      const res = await client.query(
        `UPDATE ${this._t('fleet_waves')} SET state='halted', halt_reason=$1, updated_at=NOW()
         WHERE id=$2 AND state IN ('pending','rolling','soaking')`,
        [reason.trim(), waveId],
      );
      if (res.rowCount === 0) throw new Error(`Wave ${waveId} cannot be halted (not active)`);
      const restoredTargets = restoreDesired && waveRow
        ? await this._restoreWaveTargetDesiredStates(client, waveRow, { includeCompleted })
        : [];
      await this._emitEvent(
        client,
        events,
        '__wave__',
        'wave_halted',
        { id: waveId, reason: reason.trim(), restoreDesired: Boolean(restoreDesired), restoredTargets },
        actor,
      );
    }, lease);
    return this.getWave(waveId);
  }

  async _evaluateWaveTargetEligibility(client, installationId, releaseMeta, activeFreezes, nowDate) {
    const status = await this.statusOne(installationId, client);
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
    const blocker = await this.orderBlocker(status, new Map([[releaseMeta.solution, releaseMeta]]),
      { activeFreezes, now: nowDate }, client);
    if (blocker) return { ok: false, kind: blocker.kind, reason: blocker.waveReason };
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

  async _launchWaveTarget(client, w, target) {
    const snap = await this._snapshotInstallationDesired(target.installation_id, client);
    const keepPrevVersion = snap.archiveDigest !== w.archive_digest
      ? (snap.version ?? target.previous_desired_version ?? null)
      : (target.previous_desired_version ?? null);
    const keepPrevDigest = snap.archiveDigest !== w.archive_digest
      ? (snap.archiveDigest ?? target.previous_desired_archive_digest ?? null)
      : (target.previous_desired_archive_digest ?? null);
    const keepPrevOci = snap.archiveDigest !== w.archive_digest
      ? (snap.ociImage ?? target.previous_desired_oci_image ?? null)
      : (target.previous_desired_oci_image ?? null);
    await client.query(
      `UPDATE ${this._t('fleet_installations')}
       SET desired_solution_version=$1,
           desired_archive_digest=$2,
           cleared_failed_target_digest=CASE WHEN failed_target_digest IS NOT NULL THEN failed_target_digest ELSE cleared_failed_target_digest END,
           resume_generation=CASE WHEN failed_target_digest IS NOT NULL THEN COALESCE(resume_generation, 0) + 1 ELSE COALESCE(resume_generation, 0) END,
           failed_target_digest=NULL,
           updated_at=NOW()
       WHERE installation_id=$3`,
      [w.solution_version, w.archive_digest, target.installation_id],
    );
    await client.query(
      `UPDATE ${this._t('fleet_wave_targets')}
       SET state='rolling',
           detail=NULL,
           previous_desired_version=$1,
           previous_desired_archive_digest=$2,
           previous_desired_oci_image=$3,
           updated_at=NOW()
       WHERE wave_id=$4 AND installation_id=$5`,
      [keepPrevVersion, keepPrevDigest, keepPrevOci, w.id, target.installation_id],
    );
  }

  async _waveArchiveHealthySinceMs(client, target, release, nowMs, status) {
    status ??= await this.statusOne(target.installation_id, client);
    if (status.healthStatus !== 'healthy' || status.blockedReason || !status.lastVerifiedAt ||
        installedReleaseDigest(status.actual, release) !== release.archiveDigest) return null;

    // Use the Hub's clock. A missing add-on clock cannot prove continuity after retargeting.
    const current = await this.getContinuousHealthySinceMs(target.installation_id, release.archiveDigest, client);
    const previous = target.healthy_since_ms == null ? null : Number(target.healthy_since_ms);
    if (current != null) return Math.max(previous ?? current, current);
    return ADDON_PRODUCT_KINDS.has(release.kind) ? nowMs : previous ?? nowMs;
  }

  async _collectWaveSloEvaluation(client, wave, batchTargets, { prometheusMetrics = null, nowDate = new Date(), releaseMeta, archiveStarts } = {}) {
    const sloPolicy = parseMaybeJson(wave.slo_policy_json, null);
    if (!sloPolicy) return null;
    releaseMeta ??= await this.getRelease(wave.archive_digest, client) ?? { archiveDigest: wave.archive_digest };

    const canaryIds = batchTargets
      .filter(t => t.state !== 'skipped' && t.state !== 'pending')
      .map(t => t.installation_id);
    const canaryIdSet = new Set(canaryIds);

    const canarySamples = [];
    for (const t of batchTargets) {
      if (!canaryIdSet.has(t.installation_id)) continue;
      const sinceMs = archiveStarts
        ? archiveStarts.get(t.installation_id)
        : await this._waveArchiveHealthySinceMs(client, t, releaseMeta, nowDate.getTime());
      if (sinceMs == null) continue;
      const rRes = await client.query(
        `SELECT actual_json, health_metrics_json, reported_at_ms
         FROM ${this._t('fleet_reports')}
         WHERE installation_id=$1 AND health_metrics_json IS NOT NULL
         ORDER BY reported_at_ms DESC, received_at DESC LIMIT 100`,
        [t.installation_id],
      );
      let found = 0;
      for (const r of rRes.rows) {
        const actual = parseMaybeJson(r.actual_json, null);
        if (installedReleaseDigest(actual, releaseMeta) !== wave.archive_digest) continue;
        if (Number(r.reported_at_ms) < sinceMs) continue;
        const m = parseMaybeJson(r.health_metrics_json, null);
        if (m) {
          canarySamples.push(m);
          found += 1;
        }
      }
      if (found === 0) {
        const rollRes = await client.query(
          `SELECT latest_metrics_json FROM ${this._t('fleet_digest_metrics')}
           WHERE installation_id=$1 AND archive_digest=$2 AND last_reported_at >= $3`,
          [t.installation_id, wave.archive_digest, new Date(sinceMs)],
        );
        const latestM = parseMaybeJson(rollRes.rows[0]?.latest_metrics_json, null);
        if (latestM) canarySamples.push(latestM);
      }
    }

    const recalls = await this._activeRecallsSet(client);
    const allInstsRes = await client.query(
      `SELECT i.installation_id, i.desired_solution, i.stage,
              r.actual_json, r.health_status, r.blocked_reason
       FROM ${this._t('fleet_installations')} i
       LEFT JOIN LATERAL (
         SELECT actual_json, health_status, blocked_reason
         FROM ${this._t('fleet_reports')} fr
         WHERE fr.installation_id = i.installation_id
         ORDER BY fr.reported_at_ms DESC, fr.received_at DESC
         LIMIT 1
       ) r ON TRUE
       WHERE i.desired_solution = $1`,
      [wave.solution],
    );
    const baselineIds = [];
    const baselineSamples = [];
    for (const row of allInstsRes.rows) {
      if (canaryIdSet.has(row.installation_id)) continue;
      if (wave.stage && row.stage !== wave.stage) continue;
      if (row.health_status !== 'healthy' || row.blocked_reason) continue;
      const actual = parseMaybeJson(row.actual_json, null);
      const actualDigest = installedReleaseDigest(actual, releaseMeta);
      if (!actualDigest || actualDigest === wave.archive_digest || recalls.has(actualDigest)) continue;
      const rRes = await client.query(
        `SELECT actual_json, health_metrics_json
         FROM ${this._t('fleet_reports')}
         WHERE installation_id=$1 AND health_metrics_json IS NOT NULL
         ORDER BY reported_at_ms DESC, received_at DESC LIMIT 50`,
        [row.installation_id],
      );
      let found = 0;
      for (const r of rRes.rows) {
        const ra = parseMaybeJson(r.actual_json, null);
        if (installedReleaseDigest(ra, releaseMeta) !== actualDigest) continue;
        const m = parseMaybeJson(r.health_metrics_json, null);
        if (m) {
          baselineSamples.push(m);
          found += 1;
        }
      }
      if (found === 0) {
        const rollRes = await client.query(
          `SELECT latest_metrics_json FROM ${this._t('fleet_digest_metrics')} WHERE installation_id=$1 AND archive_digest=$2`,
          [row.installation_id, actualDigest],
        );
        const latestM = parseMaybeJson(rollRes.rows[0]?.latest_metrics_json, null);
        if (latestM) {
          baselineSamples.push(latestM);
          found += 1;
        }
      }
      if (found > 0) baselineIds.push(row.installation_id);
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

  async getWaveSloReport(waveId, { prometheusMetrics = null, now = this.nowFn() } = {}) {
    const wRes = await this.pool.query(`SELECT * FROM ${this._t('fleet_waves')} WHERE id=$1`, [waveId]);
    const waveRow = wRes.rows[0];
    if (!waveRow) throw new Error(`Unknown wave: ${waveId}`);
    const nowDate = now instanceof Date ? now : new Date(Date.parse(now));
    const tRes = await this.pool.query(
      `SELECT * FROM ${this._t('fleet_wave_targets')} WHERE wave_id=$1 ORDER BY batch_index, installation_id`,
      [waveId],
    );
    const wave = this._formatWaveSync(waveRow, tRes.rows);
    const batchTargets = tRes.rows.filter(t => t.batch_index === waveRow.current_batch);
    const liveEvaluation = waveRow.slo_policy_json
      ? await this._collectWaveSloEvaluation(this.pool, waveRow, batchTargets, { prometheusMetrics, nowDate })
      : null;
    const digestMetrics = [];
    for (const t of batchTargets) {
      const dRes = await this.pool.query(
        `SELECT * FROM ${this._t('fleet_digest_metrics')} WHERE installation_id=$1 AND archive_digest=$2`,
        [t.installation_id, waveRow.archive_digest],
      );
      digestMetrics.push({
        installationId: t.installation_id,
        state: t.state,
        rollingMetrics: formatRollingDigestMetricsRow(dRes.rows[0] ?? null),
      });
    }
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

  async tickWave(waveId, { now = new Date(), prometheusMetrics = null } = {}, lease) {
    const nowDate = now instanceof Date ? now : new Date(Date.parse(now));
    const nowMs = nowDate.getTime();
    if (Number.isNaN(nowMs)) throw new Error(`Invalid tickWave timestamp: ${now}`);

    await this._withTx(async (client, events) => {
      const w = (await client.query(`SELECT * FROM ${this._t('fleet_waves')} WHERE id=$1 FOR UPDATE`, [waveId])).rows[0];
      if (!w) throw new Error(`Unknown wave: ${waveId}`);
      if (w.state === 'completed' || w.state === 'halted') return;

      const recall = await this._getActiveRecall(w.archive_digest, client);
      if (recall) {
        const reason = `archive_recalled: ${recall.reason}`;
        await client.query(`UPDATE ${this._t('fleet_waves')} SET state='halted', halt_reason=$1, updated_at=NOW() WHERE id=$2`, [reason, waveId]);
        const restoredTargets = await this._restoreWaveTargetDesiredStates(client, w, { includeCompleted: false });
        await this._emitEvent(client, events, '__wave__', 'wave_halted', { id: waveId, reason, restoreDesired: true, restoredTargets }, 'reconciler');
        return;
      }

      const releaseMeta = await this.getRelease(w.archive_digest, client)
        ?? { solution: w.solution, solutionVersion: w.solution_version, archiveDigest: w.archive_digest };
      const activeFreezes = await this.listFreezes({}, client);
      let targets = (await client.query(
        `SELECT * FROM ${this._t('fleet_wave_targets')} WHERE wave_id=$1 ORDER BY batch_index, installation_id`,
        [waveId],
      )).rows;
      const maxBatch = Math.max(...targets.map(t => t.batch_index));
      const activeBatch = w.current_batch;
      let batchTargets = targets.filter(t => t.batch_index === activeBatch);

      const missingPrometheus = missingPrometheusMetrics(parseMaybeJson(w.slo_policy_json), prometheusMetrics);
      if (!missingPrometheus && (w.state === 'pending' || batchTargets.some(t => t.state === 'pending'))) {
        let launchedAny = false;
        let deferredAny = false;
        const skippedReasons = [];
        for (const t of batchTargets) {
          if (t.state !== 'pending') continue;
          const elig = await this._evaluateWaveTargetEligibility(client, t.installation_id, releaseMeta, activeFreezes, nowDate);
          if (elig.ok) {
            await this._launchWaveTarget(client, w, t);
            launchedAny = true;
          } else if (elig.kind === 'skip') {
            await client.query(
              `UPDATE ${this._t('fleet_wave_targets')} SET state='skipped', detail=$1, updated_at=NOW() WHERE wave_id=$2 AND installation_id=$3`,
              [elig.reason, waveId, t.installation_id],
            );
            await this._emitEvent(client, events, '__wave__', 'wave_target_skipped', { id: waveId, batch: activeBatch, installationId: t.installation_id, reason: elig.reason }, 'reconciler');
            skippedReasons.push(`${t.installation_id}:${elig.reason}`);
          } else {
            await client.query(
              `UPDATE ${this._t('fleet_wave_targets')} SET detail=$1, updated_at=NOW() WHERE wave_id=$2 AND installation_id=$3`,
              [elig.reason, waveId, t.installation_id],
            );
            deferredAny = true;
          }
        }
        if (launchedAny) {
          await client.query(`UPDATE ${this._t('fleet_waves')} SET state='rolling', updated_at=NOW() WHERE id=$1`, [waveId]);
        } else if (w.state === 'pending' && !deferredAny && skippedReasons.length > 0) {
          const reason = `batch_${activeBatch}_no_eligible_targets:${skippedReasons.join(',')}`;
          await client.query(`UPDATE ${this._t('fleet_waves')} SET state='halted', halt_reason=$1, updated_at=NOW() WHERE id=$2`, [reason, waveId]);
          await this._emitEvent(client, events, '__wave__', 'wave_auto_halted', { id: waveId, batch: activeBatch, reason, restoredTargets: [] }, 'reconciler');
          return;
        }
        targets = (await client.query(
          `SELECT * FROM ${this._t('fleet_wave_targets')} WHERE wave_id=$1 ORDER BY batch_index, installation_id`,
          [waveId],
        )).rows;
        batchTargets = targets.filter(t => t.batch_index === activeBatch);
      }

      let allSoaked = !missingPrometheus;
      let anySoaking = false;
      let failure = null;
      const archiveStarts = new Map();
      const readyToComplete = [];
      for (const t of batchTargets) {
        if (t.state === 'skipped') continue;
        if (t.state === 'pending') {
          allSoaked = false;
          continue;
        }
        const status = await this.statusOne(t.installation_id, client);
        // A recall of this wave's release is handled above. A replacement
        // can still be rolling while the previous release is under recall.
        const failedDigest = failedRolloutDigest(status.blockedReason, status.healthChecks);
        const earlierFailure = failedDigest !== null && failedDigest !== w.archive_digest;
        // A healthy fallback can replace the failure report before the next wave tick.
        const recordedFailure = status.failedTargetDigest === w.archive_digest;
        const reportFailed = !earlierFailure && (status.healthStatus === 'unhealthy' || Boolean(status.blockedReason));
        if (recordedFailure || reportFailed) {
          const tried = recordedFailure || failedDigest === w.archive_digest ||
            reportedReleases(status.actual).some(release => release.archiveDigest === w.archive_digest) ||
            reportedOpenCopies(status.healthChecks).some(copy => copy.archiveDigest === w.archive_digest);
          // Keep the first failure unless another site implicates the wave release.
          if (!failure || tried) {
            const detail = reportFailed ? status.blockedReason || status.healthStatus : `failed_wave_release:${w.archive_digest}`;
            failure = { t, status, tried, reason: `batch_${activeBatch}_failure:${t.installation_id}:${detail}` };
          }
          if (tried) break;
        }
        // Candidate identity gates soak and completion. SLO samples belong to the archive.
        const healthySinceMs = await this._waveArchiveHealthySinceMs(client, t, releaseMeta, nowMs, status);
        if (healthySinceMs != null) archiveStarts.set(t.installation_id, healthySinceMs);
        const reached = healthySinceMs != null && (!w.expected_candidate_digest ||
          installedReleaseRecord(status.actual, releaseMeta).active_candidate_digest === w.expected_candidate_digest);
        if (!reached) {
          if (t.healthy_since_ms != null) {
            await client.query(
              `UPDATE ${this._t('fleet_wave_targets')} SET state='rolling', healthy_since_ms=NULL, updated_at=NOW() WHERE wave_id=$1 AND installation_id=$2`,
              [waveId, t.installation_id],
            );
          }
          allSoaked = false;
          continue;
        }
        if (t.healthy_since_ms == null || Number(t.healthy_since_ms) !== healthySinceMs) {
          await client.query(
            `UPDATE ${this._t('fleet_wave_targets')} SET state='soaking', healthy_since_ms=$1, updated_at=NOW() WHERE wave_id=$2 AND installation_id=$3`,
            [healthySinceMs, waveId, t.installation_id],
          );
        }
        anySoaking = true;
        if ((nowMs - healthySinceMs) / 1000 >= w.soak_seconds) {
          readyToComplete.push(t);
        } else {
          allSoaked = false;
        }
      }

      let sloEval = null;
      // A failure on an old release must not mask a breach on the wave release.
      if (!failure?.tried && w.slo_policy_json && archiveStarts.size > 0) {
        sloEval = await this._collectWaveSloEvaluation(client, w, batchTargets, { prometheusMetrics, nowDate, releaseMeta, archiveStarts });
        const sloEvalJson = JSON.stringify(sloEval);
        await client.query(
          `UPDATE ${this._t('fleet_waves')} SET slo_evaluation_json=$1::jsonb, updated_at=NOW() WHERE id=$2`,
          [sloEvalJson, waveId],
        );

        if (sloEval.verdict === 'breach') {
          const breachCodes = sloEval.breaches.map(b => b.code).join(',');
          const reason = `batch_${activeBatch}_slo_breach:${breachCodes}`;
          for (const t of batchTargets) {
            if (t.state === 'skipped' || t.state === 'pending') continue;
            await client.query(
              `UPDATE ${this._t('fleet_wave_targets')} SET state='failed', detail=$1, updated_at=NOW() WHERE wave_id=$2 AND installation_id=$3`,
              [reason, waveId, t.installation_id],
            );
            const st = await this.statusOne(t.installation_id, client);
            if (!st.paused) {
              await client.query(
                `UPDATE ${this._t('fleet_installations')} SET paused=TRUE, pause_reason=$1, updated_at=NOW() WHERE installation_id=$2`,
                [`wave_halted: ${reason}`, t.installation_id],
              );
            }
          }
          await client.query(
            `UPDATE ${this._t('fleet_waves')} SET state='halted', halt_reason=$1, slo_evaluation_json=$2::jsonb, updated_at=NOW() WHERE id=$3`,
            [reason, sloEvalJson, waveId],
          );
          const restoredTargets = await this._restoreWaveTargetDesiredStates(client, w, { includeCompleted: false });
          await this._emitEvent(
            client,
            events,
            '__wave__',
            'wave_slo_breached',
            { id: waveId, batch: activeBatch, reason, breaches: sloEval.breaches, canary: sloEval.canary, baseline: sloEval.baseline },
            'reconciler',
          );
          await this._emitEvent(
            client,
            events,
            '__wave__',
            'wave_auto_halted',
            { id: waveId, batch: activeBatch, reason, restoredTargets, sloBreaches: sloEval.breaches },
            'reconciler',
          );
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
        if (sloEval.verdict === 'insufficient_data') {
          allSoaked = false;
        }
      }

      if (failure) {
        const { t, status, tried, reason } = failure;
        await client.query(
          `UPDATE ${this._t('fleet_wave_targets')} SET state='failed', detail=$1, updated_at=NOW() WHERE wave_id=$2 AND installation_id=$3`,
          [reason, waveId, t.installation_id],
        );
        await client.query(`UPDATE ${this._t('fleet_waves')} SET state='halted', halt_reason=$1, updated_at=NOW() WHERE id=$2`, [reason, waveId]);
        const restoredTargets = await this._restoreWaveTargetDesiredStates(client, w, { includeCompleted: false });
        if (!status.paused) {
          await client.query(
            `UPDATE ${this._t('fleet_installations')} SET paused=TRUE, pause_reason=$1, updated_at=NOW() WHERE installation_id=$2`,
            [`wave_halted: ${reason}`, t.installation_id],
          );
        }
        await this._emitEvent(
          client,
          events,
          '__wave__',
          'wave_auto_halted',
          { id: waveId, batch: activeBatch, installationId: t.installation_id, reason, restoredTargets },
          'reconciler',
        );
        if (activeBatch === 0 && w.auto_recall_on_canary_failure && tried) {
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

      if (!sloEval || sloEval.verdict === 'pass') {
        for (const t of readyToComplete) {
          await client.query(
            `UPDATE ${this._t('fleet_wave_targets')} SET state='completed', updated_at=NOW() WHERE wave_id=$1 AND installation_id=$2`,
            [waveId, t.installation_id],
          );
        }
        if (sloEval && allSoaked) {
          await this._emitEvent(
            client,
            events,
            '__wave__',
            'wave_slo_passed',
            { id: waveId, batch: activeBatch, canary: sloEval.canary, baseline: sloEval.baseline },
            'reconciler',
          );
        }
      }

      if (allSoaked) {
        if (activeBatch >= maxBatch) {
          await client.query(`UPDATE ${this._t('fleet_waves')} SET state='completed', updated_at=NOW() WHERE id=$1`, [waveId]);
          await this._emitEvent(client, events, '__wave__', 'wave_completed', { id: waveId, archiveDigest: w.archive_digest }, 'reconciler');
        } else {
          const nextBatch = activeBatch + 1;
          const nextTargets = targets.filter(t => t.batch_index === nextBatch);
          const launchedIds = [];
          const deferredIds = [];
          const skippedReasons = [];
          for (const nt of nextTargets) {
            const elig = await this._evaluateWaveTargetEligibility(client, nt.installation_id, releaseMeta, activeFreezes, nowDate);
            if (elig.ok) {
              await this._launchWaveTarget(client, w, nt);
              launchedIds.push(nt.installation_id);
            } else if (elig.kind === 'skip') {
              await client.query(
                `UPDATE ${this._t('fleet_wave_targets')} SET state='skipped', detail=$1, updated_at=NOW() WHERE wave_id=$2 AND installation_id=$3`,
                [elig.reason, waveId, nt.installation_id],
              );
              await this._emitEvent(client, events, '__wave__', 'wave_target_skipped', { id: waveId, batch: nextBatch, installationId: nt.installation_id, reason: elig.reason }, 'reconciler');
              skippedReasons.push(`${nt.installation_id}:${elig.reason}`);
            } else {
              await client.query(
                `UPDATE ${this._t('fleet_wave_targets')} SET detail=$1, updated_at=NOW() WHERE wave_id=$2 AND installation_id=$3`,
                [elig.reason, waveId, nt.installation_id],
              );
              deferredIds.push(nt.installation_id);
            }
          }
          if (launchedIds.length > 0) {
            await client.query(`UPDATE ${this._t('fleet_waves')} SET current_batch=$1, state='rolling', updated_at=NOW() WHERE id=$2`, [nextBatch, waveId]);
            await this._emitEvent(client, events, '__wave__', 'wave_batch_promoted', { id: waveId, nextBatch, targets: launchedIds, ...(skippedReasons.length ? { skipped: skippedReasons } : {}) }, 'reconciler');
          } else if (deferredIds.length > 0) {
            await client.query(`UPDATE ${this._t('fleet_waves')} SET state='soaking', updated_at=NOW() WHERE id=$1`, [waveId]);
          } else {
            const reason = `batch_${nextBatch}_no_eligible_targets:${skippedReasons.join(',')}`;
            await client.query(`UPDATE ${this._t('fleet_waves')} SET state='halted', halt_reason=$1, updated_at=NOW() WHERE id=$2`, [reason, waveId]);
            await this._emitEvent(client, events, '__wave__', 'wave_auto_halted', { id: waveId, batch: nextBatch, reason, restoredTargets: [] }, 'reconciler');
          }
        }
      } else if (anySoaking) {
        await client.query(`UPDATE ${this._t('fleet_waves')} SET state='soaking', updated_at=NOW() WHERE id=$1`, [waveId]);
      }
    }, lease);
    return this.getWave(waveId);
  }

  async setChannelRule({ solution, fromChannel, toChannel, minHealthyInstallations = 1, soakSeconds = 300, enabled = true, businessGate, actor = 'operator' }) {
    requireId(solution, 'solution');
    const from = requireChannel(fromChannel);
    const to = requireChannel(toChannel);
    if (CHANNEL_ORDER[to] <= CHANNEL_ORDER[from]) throw new Error(`toChannel (${to}) must be higher than fromChannel (${from})`);
    const gateJson = businessGate === undefined ? null : JSON.stringify(validateBusinessGate(businessGate));
    const minHealthy = Math.max(1, Number(minHealthyInstallations));
    const soak = Math.max(0, Number(soakSeconds));
    const id = randomUUID();
    return this._withTx(async (client, events) => {
      const res = await client.query(
        `INSERT INTO ${this._t('fleet_channel_rules')} (id, solution, from_channel, to_channel, min_healthy_installations, soak_seconds, enabled, business_gate_json)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb)
         ON CONFLICT (solution, from_channel, to_channel) DO UPDATE SET
           min_healthy_installations = EXCLUDED.min_healthy_installations,
           soak_seconds = EXCLUDED.soak_seconds,
           business_gate_json = COALESCE(EXCLUDED.business_gate_json, ${this._t('fleet_channel_rules')}.business_gate_json),
           enabled = EXCLUDED.enabled
         RETURNING *`,
        [id, solution, from, to, minHealthy, soak, Boolean(enabled), gateJson],
      );
      const row = res.rows[0];
      const effectiveGate = promotionGateForRule(row);
      await this._emitEvent(client, events, '__catalog__', 'channel_rule_saved', {
        id: row.id, solution, fromChannel: from, toChannel: to, minHealthyInstallations: minHealthy, soakSeconds: soak, businessGate: effectiveGate, enabled: Boolean(enabled),
      }, actor);
      return {
        id: row.id, solution: row.solution, fromChannel: row.from_channel, toChannel: row.to_channel,
        minHealthyInstallations: row.min_healthy_installations, soakSeconds: row.soak_seconds,
        businessGate: effectiveGate, enabled: Boolean(row.enabled), createdAt: new Date(row.created_at).toISOString(),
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
      businessGate: promotionGateForRule(row), enabled: Boolean(row.enabled), createdAt: new Date(row.created_at).toISOString(),
    }));
  }

  async deleteChannelRule(id, { actor = 'operator' } = {}) {
    await this._withTx(async (client, events) => {
      const res = await client.query(`DELETE FROM ${this._t('fleet_channel_rules')} WHERE id=$1`, [id]);
      if (res.rowCount === 0) throw new Error(`Unknown channel rule: ${id}`);
      await this._emitEvent(client, events, '__catalog__', 'channel_rule_deleted', { id }, actor);
    });
    return { id, deleted: true };
  }

  async promoteReleaseChannel(archiveDigest, toChannel, { reason = 'operator_promotion', actor = undefined, autoRule } = {}, lease) {
    requireDigest(archiveDigest);
    const target = requireChannel(toChannel);
    const effectiveActor = actor ?? (autoRule ? 'reconciler' : 'operator');
    // Only a refusal for this release is local to an automatic promotion.
    // Keep the operator route's errors and let lease and storage errors escape.
    const refusal = message => autoRule ? new PromotionBlocked(message) : new Error(message);
    await this._withTx(async (client, events) => {
      const ex = (await client.query(`SELECT * FROM ${this._t('fleet_releases')} WHERE archive_digest=$1 FOR UPDATE`, [archiveDigest])).rows[0];
      if (!ex) throw new Error(`Unknown release: ${archiveDigest}`);
      const recall = await this._getActiveRecall(archiveDigest, client);
      if (recall) throw refusal(`Cannot promote recalled release ${archiveDigest} (${recall.reason})`);
      const sig = parseMaybeJson(ex.signature_json, null);
      if (this.requireSignature && !sig?.signature?.value) {
        throw refusal(`Cannot promote unsigned release ${archiveDigest} when signature verification is required`);
      }
      if (sig?.signature?.keyId) {
        const rev = await this._isPublisherKeyRevoked(sig.signature.keyId, client);
        if (rev) {
          throw refusal(`Cannot promote release ${archiveDigest}: signed by revoked publisher key ${sig.signature.keyId} (${rev})`);
        }
      }
      if (autoRule && ex.channel !== autoRule.fromChannel) throw new PromotionBlocked('Release channel changed during reconciliation');
      if (CHANNEL_ORDER[target] <= CHANNEL_ORDER[ex.channel]) {
        throw new Error(`Target channel ${target} is not higher than current channel ${ex.channel}`);
      }
      const rule = (await client.query(
        `SELECT * FROM ${this._t('fleet_channel_rules')} WHERE solution=$1 AND from_channel=$2 AND to_channel=$3 FOR SHARE`,
        [ex.solution, ex.channel, target],
      )).rows[0];
      const gate = promotionGateForRule(rule, autoRule);
      let evidence = null;
      if (gate) {
        // Serialize with acceptance insertion and manifest replacement, then
        // read the receipt selected by that exact baseline update.
        const baseline = (await client.query(
          `SELECT * FROM ${this._t('fleet_platform_baselines')} WHERE baseline_id=$1 FOR SHARE`,
          [gate.baselineId],
        )).rows[0];
        const receipt = baseline?.latest_acceptance_id
          ? (await client.query(
            `SELECT acceptance_json, acceptance_digest FROM ${this._t('fleet_platform_acceptances')} WHERE id=$1 AND baseline_id=$2`,
            [baseline.latest_acceptance_id, gate.baselineId],
          )).rows[0]
          : null;
        evidence = verifyStoredPromotion(gate, baseline && receipt ? { ...baseline, ...receipt } : null, ex, target, this.nowFn().getTime());
      }
      await client.query(`UPDATE ${this._t('fleet_releases')} SET channel=$1 WHERE archive_digest=$2`, [target, archiveDigest]);
      await this._emitEvent(client, events, '__catalog__', 'channel_auto_promoted', {
        archiveDigest,
        solution: ex.solution,
        solutionVersion: ex.solution_version,
        fromChannel: ex.channel,
        toChannel: target,
        evidence,
        reason,
      }, effectiveActor);
    }, lease);
    return this.getRelease(archiveDigest);
  }

  async getContinuousHealthySinceMs(installationId, archiveDigest, client = this.pool) {
    const res = await client.query(
      `SELECT continuous_healthy_digest, continuous_healthy_since_ms, addon_healthy_digest, addon_healthy_since_ms,
              addon_healthy_report_id,
              (SELECT id FROM ${this._t('fleet_reports')} WHERE installation_id=$1
               ORDER BY reported_at_ms DESC, received_at DESC LIMIT 1) AS latest_report_id
       FROM ${this._t('fleet_installations')} WHERE installation_id=$1`,
      [installationId],
    );
    const inst = res.rows[0];
    if (!inst) return null;
    if (inst.continuous_healthy_digest === archiveDigest && inst.continuous_healthy_since_ms != null) {
      return Number(inst.continuous_healthy_since_ms);
    }
    if (addonClockCurrent(inst, inst.latest_report_id) && inst.addon_healthy_digest === archiveDigest && inst.addon_healthy_since_ms != null) {
      return Number(inst.addon_healthy_since_ms);
    }
    return null;
  }

  async recordStaleObservation(installationId, ageSeconds, timeoutSeconds, lease) {
    return this._withTx(async (client, events) => {
      const res = await client.query(`SELECT stale_notified_at FROM ${this._t('fleet_installations')} WHERE installation_id=$1 FOR UPDATE`, [installationId]);
      if (!res.rows[0] || res.rows[0].stale_notified_at) return false;
      await client.query(`UPDATE ${this._t('fleet_installations')} SET stale_notified_at=NOW() WHERE installation_id=$1`, [installationId]);
      await this._emitEvent(client, events, installationId, 'spoke_stale', { ageSeconds, timeoutSeconds }, 'reconciler');
      return true;
    }, lease);
  }

  async expirePendingChangeRequests(nowDate = new Date(), lease) {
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
    }, lease);
  }

  // --- Status & Audit Views (Batched Lateral Join, Zero N+1 Loops) ---

  _formatInstallationStatusRow(inst, latest, recalls, desiredReleaseMeta = null, actualReleaseMeta = null, entities = []) {
    const healthChecks = latest?.health_checks_json ? parseMaybeJson(latest.health_checks_json, null) : null;
    const healthMetrics = latest?.health_metrics_json ? parseMaybeJson(latest.health_metrics_json, null) : null;
    const continuousHealthySinceMs = inst.continuous_healthy_since_ms !== null && inst.continuous_healthy_since_ms !== undefined
      ? Number(inst.continuous_healthy_since_ms)
      : null;
    const actual = latest ? parseMaybeJson(latest.actual_json, null) : null;
    const desiredOciImage = typeof desiredReleaseMeta === 'string'
      ? desiredReleaseMeta
      : (desiredReleaseMeta?.ociImage ?? inst.desired_oci_image ?? null);
    const desiredEvolveProvenance = typeof desiredReleaseMeta === 'object' && desiredReleaseMeta !== null
      ? (desiredReleaseMeta.evolve_provenance ?? null)
      : (parseMaybeJson(inst.desired_evolve_provenance_json, null) ?? null);
    const resolvedActualMeta = actualReleaseMeta ?? (
      inst.actual_evolve_provenance_json !== undefined
        ? { evolve_provenance: parseMaybeJson(inst.actual_evolve_provenance_json, null) }
        : null
    );
    const mainCatalog = actual?.archiveDigest && actual.archiveDigest === inst.desired_archive_digest
      ? desiredReleaseMeta : resolvedActualMeta;
    const activeReadback = installedReleaseRecord(actual, desiredReleaseMeta, mainCatalog);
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
        recalled: Boolean(recalls.get(inst.desired_archive_digest)?.recalled),
      },
      actual,
      active_product: activeReadback.active_product ?? inst.desired_solution,
      active_candidate_digest: activeReadback.active_candidate_digest,
      active_proposal_id: activeReadback.active_proposal_id,
      active_eval_run_id: activeReadback.active_eval_run_id,
      healthStatus: latest ? latest.health_status : 'unknown',
      healthChecks,
      healthMetrics,
      rollbackStatus: healthChecks?.rollback ?? null,
      lastReportedAt: latest ? new Date(latest.reported_at).toISOString() : null,
      lastHeartbeatAt: latest ? new Date(latest.reported_at).toISOString() : null,
      lastVerifiedAt: latest?.last_verified_at ? new Date(latest.last_verified_at).toISOString() : null,
      lastSuccessfulProbeAt: latest?.last_verified_at ? new Date(latest.last_verified_at).toISOString() : null,
      blockedReason: latest ? latest.blocked_reason : null,
      signatureVerified: latest ? Boolean(latest.signature_valid) : false,
      paused: Boolean(inst.paused),
      pauseReason: inst.pause_reason,
      autoPauseOnUnhealthy: Boolean(inst.auto_pause_on_unhealthy),
      autoTrackChannel: Boolean(inst.auto_track_channel),
      requireApproval: Boolean(inst.require_approval),
      minApprovals: inst.min_approvals ?? 1,
      maintenanceWindow: parseMaybeJson(inst.maintenance_window_json, null),
      suppressionWindows: parseMaybeJson(inst.suppression_windows_json, []) ?? [],
      businessGate: parseMaybeJson(inst.business_gate_json, null),
      components: parseMaybeJson(inst.components_json, null),
      entities,
      heartbeatTimeoutSeconds: inst.heartbeat_timeout_seconds ?? null,
      staleNotifiedAt: inst.stale_notified_at ? new Date(inst.stale_notified_at).toISOString() : null,
      continuousHealthySinceMs,
      continuousHealthySince: continuousHealthySinceMs !== null ? new Date(continuousHealthySinceMs).toISOString() : null,
      failedTargetDigest: inst.failed_target_digest ?? null,
      resumeGeneration: Number(inst.resume_generation ?? 0),
      clearedFailedTargetDigest: inst.cleared_failed_target_digest ?? null,
      spokeKeyRotationInProgress: Boolean(inst.secondary_public_key_pem),
      encryptionPublicKeyPem: inst.encryption_public_key_pem ?? null,
      drift: computeDrift(inst, latest, recalls, desiredReleaseMeta),
    };
  }

  _extractCompactReleaseMeta(relRow) {
    if (!relRow) return null;
    const sig = parseMaybeJson(relRow.signature_json, null);
    const evolveProv = parseMaybeJson(relRow.evolve_provenance_json, null) ?? sig?.evolve_provenance ?? null;
    return {
      kind: relRow.kind,
      solution: relRow.solution,
      ociImage: relRow.oci_image ?? sig?.ociImage ?? null,
      evolve_provenance: evolveProv,
    };
  }

  async statusOne(installationId, client = this.pool) {
    const instRes = await client.query(
      `SELECT fleet_installations.*,
              COALESCE(
                (SELECT jsonb_agg(e ORDER BY e.entity_id)
                 FROM ${this._t('fleet_entities')} e
                 WHERE e.installation_id = fleet_installations.installation_id),
                '[]'::jsonb
              ) AS entities_json
       FROM ${this._t('fleet_installations')} WHERE installation_id=$1`,
      [installationId],
    );
    const inst = instRes.rows[0];
    if (!inst) throw new Error(`Unknown installation: ${installationId}`);
    const latestRes = await client.query(
      `SELECT * FROM ${this._t('fleet_reports')} WHERE installation_id=$1 ORDER BY reported_at_ms DESC, received_at DESC LIMIT 1`,
      [installationId],
    );
    const latest = latestRes.rows[0] ?? null;
    let desiredRelMeta = null;
    if (inst.desired_archive_digest) {
      const relRes = await client.query(
        `SELECT * FROM ${this._t('fleet_releases')} WHERE archive_digest=$1`,
        [inst.desired_archive_digest],
      );
      desiredRelMeta = this._extractCompactReleaseMeta(relRes.rows[0] ?? null);
    }
    let actualRelMeta = null;
    const actualObj = latest ? parseMaybeJson(latest.actual_json, null) : null;
    const actualDigest = actualObj?.archiveDigest;
    if (actualDigest && actualDigest !== inst.desired_archive_digest && !ADDON_PRODUCT_KINDS.has(desiredRelMeta?.kind)) {
      const arelRes = await client.query(
        `SELECT * FROM ${this._t('fleet_releases')} WHERE archive_digest=$1`,
        [actualDigest],
      );
      actualRelMeta = this._extractCompactReleaseMeta(arelRes.rows[0] ?? null);
    }
    const rawEntities = parseMaybeJson(inst.entities_json, []);
    const entities = await this._formatEntityRows(Array.isArray(rawEntities) ? rawEntities : [], client);
    const recalls = await this.releaseAlerts(reportedReleases(actualObj), client, [inst.desired_archive_digest]);
    return this._formatInstallationStatusRow(inst, latest, recalls, desiredRelMeta, actualRelMeta, entities);
  }

  // Only look up references from the filtered installations. Bound both the
  // payload size and the number of queries in flight, even for very large fleets.
  async _statusEntityDetails(installations) {
    const details = new Map();
    const batch = [];
    const flush = async () => {
      const { rows } = await this.pool.query(
        `SELECT r.idx, s.current_version, v.version, v.plaintext_sha256
         FROM jsonb_to_recordset($1::jsonb) AS r(idx int, installation text, entity text, name text, version int)
         LEFT JOIN ${this._t('fleet_secrets')} s
           ON s.installation_id=r.installation AND s.entity_id=r.entity AND s.secret_name=r.name
           AND s.deleted_at IS NULL
         LEFT JOIN ${this._t('fleet_secret_versions')} v
           ON v.installation_id=s.installation_id AND v.entity_id=s.entity_id AND v.secret_name=s.secret_name
           AND v.version=COALESCE(r.version, s.current_version)
         ORDER BY r.idx`,
        [JSON.stringify(batch.map(({ entity, ref }, idx) => ({
          idx, installation: entity.installation_id, entity: entity.entity_id, name: ref.name, version: ref.version,
        })))],
      );
      // Preserve input order (including repeated names) and the same fallback
      // for deleted secrets or missing versions as the single-installation read.
      for (const row of rows) {
        const { entity, ref } = batch[row.idx];
        const { resolvedRefs, secretDigests } = details.get(entity);
        if (row.current_version == null) resolvedRefs.push({ ...ref });
        else if (row.version == null) resolvedRefs.push({ ...ref, version: ref.version ?? row.current_version });
        else {
          resolvedRefs.push(resolvedSecretRef(ref, row.version));
          secretDigests[ref.name] = row.plaintext_sha256;
        }
      }
      batch.length = 0;
    };
    for (const entities of installations) {
      for (const entity of entities) {
        const refs = parseMaybeJson(entity.secret_refs_json, []);
        if (!Array.isArray(refs) || !refs.length) continue;
        details.set(entity, { resolvedRefs: [], secretDigests: {} });
        for (const ref of refs) {
          batch.push({ entity, ref });
          if (batch.length === 4096) await flush();
        }
      }
    }
    if (batch.length) await flush();
    return details;
  }

  async status(filter = {}) {
    const clauses = [];
    const params = [];
    if (filter.customer) { params.push(filter.customer); clauses.push(`i.customer=$${params.length}`); }
    if (filter.channel) { params.push(filter.channel); clauses.push(`i.channel=$${params.length}`); }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const res = await this.pool.query(
        `SELECT
           i.*,
           rel.kind AS desired_kind, rel.solution AS desired_product,
           rel.oci_image AS desired_oci_image,
           rel.evolve_provenance_json AS desired_evolve_provenance_json,
           rel.signature_json AS desired_signature_json,
           arel.evolve_provenance_json AS actual_evolve_provenance_json,
           arel.signature_json AS actual_signature_json,
           r.id AS latest_report_id,
           r.actual_json AS latest_actual_json,
           r.health_status AS latest_health_status,
           r.reported_at AS latest_reported_at,
           r.last_verified_at AS latest_last_verified_at,
           r.blocked_reason AS latest_blocked_reason,
           r.health_checks_json AS latest_health_checks_json,
           r.health_metrics_json AS latest_health_metrics_json,
           r.signature_valid AS latest_signature_valid,
           COALESCE(ent.entities_json, '[]'::jsonb) AS entities_json
         FROM ${this._t('fleet_installations')} i
         LEFT JOIN ${this._t('fleet_releases')} rel ON rel.archive_digest = i.desired_archive_digest
         LEFT JOIN LATERAL (
           SELECT id, actual_json, health_status, reported_at, last_verified_at, blocked_reason, health_checks_json, health_metrics_json, signature_valid
           FROM ${this._t('fleet_reports')} fr
           WHERE fr.installation_id = i.installation_id
           ORDER BY fr.reported_at_ms DESC, fr.received_at DESC
           LIMIT 1
         ) r ON TRUE
         LEFT JOIN ${this._t('fleet_releases')} arel ON arel.archive_digest = (r.actual_json->>'archiveDigest')
         LEFT JOIN LATERAL (
           SELECT COALESCE(jsonb_agg(e ORDER BY e.entity_id), '[]'::jsonb) AS entities_json
           FROM ${this._t('fleet_entities')} e
           WHERE e.installation_id = i.installation_id
         ) ent ON TRUE
         ${where}
         ORDER BY i.customer, i.stage, i.installation_id`,
        params,
    );
    const groups = res.rows.map(row => {
      const raw = parseMaybeJson(row.entities_json, []);
      return Array.isArray(raw) ? raw : [];
    });
    const [details, recalls] = await Promise.all([
      this._statusEntityDetails(groups),
      this.releaseAlerts(
        res.rows.flatMap(row => reportedReleases(parseMaybeJson(row.latest_actual_json, null))),
        this.pool, res.rows.map(row => row.desired_archive_digest),
      ),
    ]);
    return res.rows.map((row, index) => {
      const latest = row.latest_report_id
        ? {
          actual_json: row.latest_actual_json,
          health_status: row.latest_health_status,
          reported_at: row.latest_reported_at,
          last_verified_at: row.latest_last_verified_at,
          blocked_reason: row.latest_blocked_reason,
          health_checks_json: row.latest_health_checks_json,
          health_metrics_json: row.latest_health_metrics_json,
          signature_valid: row.latest_signature_valid,
        }
        : null;
      const desiredMeta = row.desired_product
        ? this._extractCompactReleaseMeta({
          kind: row.desired_kind,
          solution: row.desired_product,
          oci_image: row.desired_oci_image,
          evolve_provenance_json: row.desired_evolve_provenance_json,
          signature_json: row.desired_signature_json,
        })
        : null;
      const actualMeta = (row.actual_evolve_provenance_json || row.actual_signature_json)
        ? this._extractCompactReleaseMeta({
          evolve_provenance_json: row.actual_evolve_provenance_json,
          signature_json: row.actual_signature_json,
        })
        : null;
      const entities = groups[index].map(entity => this._formatEntityRowSync(entity, details.get(entity)));
      return this._formatInstallationStatusRow(row, latest, recalls, desiredMeta, actualMeta, entities);
    });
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

  // --- Unified Platform Baseline Manifests, Dependency Checks, Hot-Upgrade Plans & Business Acceptances ---

  async registerPlatformBaseline(input, { actor = 'operator' } = {}) {
    const normalized = validatePlatformBaseline(input);
    await this._withTx(async (client, emitted) => {
      const existing = (await client.query(
        `SELECT baseline_digest, status FROM ${this._t('fleet_platform_baselines')} WHERE baseline_id=$1`,
        [normalized.baselineId],
      )).rows[0];
      const nextStatus = existing?.baseline_digest === normalized.baselineDigest ? existing.status : 'registered';
      await client.query(`
        INSERT INTO ${this._t('fleet_platform_baselines')} (baseline_id, name, stage, channel, baseline_digest, manifest_json, status, actor)
        VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)
        ON CONFLICT (baseline_id) DO UPDATE SET
          name = EXCLUDED.name,
          stage = EXCLUDED.stage,
          channel = EXCLUDED.channel,
          baseline_digest = EXCLUDED.baseline_digest,
          manifest_json = EXCLUDED.manifest_json,
          latest_acceptance_id = CASE WHEN ${this._t('fleet_platform_baselines')}.baseline_digest = EXCLUDED.baseline_digest
            THEN ${this._t('fleet_platform_baselines')}.latest_acceptance_id END,
          status = EXCLUDED.status,
          actor = EXCLUDED.actor,
          updated_at = NOW()
      `, [
        normalized.baselineId,
        normalized.name,
        normalized.stage,
        normalized.channel,
        normalized.baselineDigest,
        JSON.stringify(normalized),
        nextStatus,
        actor,
      ]);
      await this._emitEvent(client, emitted, '__platform__', 'platform_baseline_registered', {
        baselineId: normalized.baselineId,
        baselineDigest: normalized.baselineDigest,
        stage: normalized.stage,
        channel: normalized.channel,
        foundryEngineDigest: normalized.foundry.engineDigest,
        solutions: normalized.solutions.map(s => `${s.ontology}@${s.version}`),
        agentsVersion: normalized.agents?.version ?? null,
        workflowCount: normalized.workflows.length,
      }, actor);
    });
    return this.getPlatformBaseline(normalized.baselineId);
  }

  async listPlatformBaselines({ stage = null, limit = 50 } = {}) {
    const cap = Math.max(1, Math.min(200, Number(limit) || 50));
    const res = stage
      ? await this.pool.query(
        `SELECT * FROM ${this._t('fleet_platform_baselines')} WHERE stage=$1 ORDER BY updated_at DESC, baseline_id DESC LIMIT $2`,
        [stage, cap],
      )
      : await this.pool.query(
        `SELECT * FROM ${this._t('fleet_platform_baselines')} ORDER BY updated_at DESC, baseline_id DESC LIMIT $1`,
        [cap],
      );
    const out = [];
    for (const row of res.rows) {
      const latestAcc = row.latest_acceptance_id
        ? (await this.pool.query(
          `SELECT id, acceptance_digest, scope, actor, recorded_at FROM ${this._t('fleet_platform_acceptances')} WHERE baseline_id=$1 AND id=$2`,
          [row.baseline_id, row.latest_acceptance_id],
        )).rows[0] ?? null
        : null;
      out.push({
        baselineId: row.baseline_id,
        name: row.name,
        stage: row.stage,
        channel: row.channel,
        baselineDigest: row.baseline_digest,
        status: row.status,
        actor: row.actor,
        createdAt: new Date(row.created_at).toISOString(),
        updatedAt: new Date(row.updated_at).toISOString(),
        manifest: parseMaybeJson(row.manifest_json, null),
        latestAcceptanceId: row.latest_acceptance_id ?? null,
        latestAcceptance: latestAcc ? {
          id: latestAcc.id,
          acceptanceDigest: latestAcc.acceptance_digest,
          scope: latestAcc.scope,
          actor: latestAcc.actor,
          recordedAt: new Date(latestAcc.recorded_at).toISOString(),
        } : null,
      });
    }
    return out;
  }

  async getPlatformBaseline(baselineId) {
    const res = await this.pool.query(
      `SELECT * FROM ${this._t('fleet_platform_baselines')} WHERE baseline_id=$1`,
      [baselineId],
    );
    const row = res.rows[0];
    if (!row) throw new Error(`Unknown platform baseline: ${baselineId}`);
    const accRes = await this.pool.query(
      `SELECT * FROM ${this._t('fleet_platform_acceptances')} WHERE baseline_id=$1 ORDER BY (id=$2) DESC, recorded_at DESC, id DESC`,
      [baselineId, row.latest_acceptance_id ?? ''],
    );
    return {
      baselineId: row.baseline_id,
      name: row.name,
      stage: row.stage,
      channel: row.channel,
      baselineDigest: row.baseline_digest,
      status: row.status,
      actor: row.actor,
      createdAt: new Date(row.created_at).toISOString(),
      updatedAt: new Date(row.updated_at).toISOString(),
      manifest: parseMaybeJson(row.manifest_json, null),
      latestAcceptanceId: row.latest_acceptance_id ?? null,
      acceptances: accRes.rows.map(a => ({
        id: a.id,
        baselineId: a.baseline_id,
        baselineDigest: a.baseline_digest,
        acceptanceDigest: a.acceptance_digest,
        scope: a.scope,
        actor: a.actor,
        recordedAt: new Date(a.recorded_at).toISOString(),
        acceptance: parseMaybeJson(a.acceptance_json, null),
      })),
    };
  }

  async _buildPlatformCheckContext(runtimeContext = {}) {
    const [installations, releases, recalls] = await Promise.all([
      runtimeContext.installations ? Promise.resolve(runtimeContext.installations) : this.status(),
      runtimeContext.releases ? Promise.resolve(runtimeContext.releases) : this.listReleases(),
      runtimeContext.recalls ? Promise.resolve(runtimeContext.recalls) : this.listRecalls().then(list => new Set(list.map(r => r.archiveDigest))),
    ]);
    return {
      installations,
      releases,
      recalls,
      queueHealth: runtimeContext.queueHealth ?? null,
      runtimeCapabilities: runtimeContext.runtimeCapabilities ?? null,
    };
  }

  async checkPlatformBaseline(baseline, { runtimeContext = {} } = {}) {
    return checkPlatformBaseline(baseline, await this._buildPlatformCheckContext(runtimeContext));
  }

  async planPlatformUpgrade({ currentBaseline = null, targetBaseline, runtimeContext = {} }) {
    return planPlatformHotUpgrade({
      currentBaseline,
      targetBaseline,
      context: await this._buildPlatformCheckContext(runtimeContext),
    });
  }

  async recordPlatformAcceptance(baselineId, input, { actor = 'operator' } = {}) {
    const id = randomUUID();
    const result = await this._withTx(async (client, emitted) => {
      const row = (await client.query(
        `SELECT manifest_json, latest_acceptance_id, readback_watermark_ms FROM ${this._t('fleet_platform_baselines')} WHERE baseline_id=$1 FOR UPDATE`,
        [baselineId],
      )).rows[0];
      if (!row) throw new Error(`Unknown platform baseline: ${baselineId}`);
      const { validated, invalidation, error, watermarkMs } = evaluateAcceptanceSubmission(
        input,
        parseMaybeJson(row.manifest_json, null),
        row,
        this.nowFn().getTime(),
      );
      if (invalidation) {
        await client.query(
          `UPDATE ${this._t('fleet_platform_baselines')}
           SET status='registered', latest_acceptance_id=NULL, readback_watermark_ms=$2, updated_at=NOW()
           WHERE baseline_id=$1`,
          [baselineId, watermarkMs],
        );
        await this._emitEvent(client, emitted, '__platform__', 'platform_acceptance_invalidated', invalidation, actor);
        return { error };
      }
      await client.query(`
        INSERT INTO ${this._t('fleet_platform_acceptances')} (id, baseline_id, baseline_digest, acceptance_digest, scope, acceptance_json, actor)
        VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)
      `, [
        id,
        validated.baselineId,
        validated.baselineDigest,
        validated.acceptanceDigest,
        validated.scope,
        JSON.stringify(validated),
        actor,
      ]);
      const updated = await client.query(
        `UPDATE ${this._t('fleet_platform_baselines')}
         SET status='accepted', latest_acceptance_id=$3, readback_watermark_ms=$4, updated_at=NOW()
         WHERE baseline_id=$1 AND baseline_digest=$2`,
        [baselineId, validated.baselineDigest, id, watermarkMs],
      );
      if (updated.rowCount !== 1) throw new Error('Registered baseline changed during acceptance');
      await this._emitEvent(client, emitted, '__platform__', 'platform_acceptance_recorded', {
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
