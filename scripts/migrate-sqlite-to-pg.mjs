#!/usr/bin/env node
// Migrates an existing single-host SQLite Apollo Fleet Registry (`fleet.sqlite`) into
// a PostgreSQL HA Apollo Hub schema atomically and verifies audit chain integrity post-migration.
import { DatabaseSync } from 'node:sqlite';
import { isAbsolute } from 'node:path';
import { PgFleetRegistry } from '../pg-fleet.mjs';

export async function migrateSqliteToPostgres({ sqlitePath, databaseUrl, schema = 'apollo', pgRegistry = null }) {
  if (!sqlitePath || !isAbsolute(sqlitePath)) throw new Error('sqlitePath must be an absolute path');
  const sqlite = new DatabaseSync(sqlitePath, { readOnly: true });
  const ownsPgRegistry = !pgRegistry;
  const pgReg = pgRegistry ?? new PgFleetRegistry(databaseUrl, { schema });
  await pgReg.initialize();
  const s = pgReg.schema;

  const counts = {};
  try {
    await pgReg._withTx(async (client) => {
      const copy = async (table, cols, transformRow = r => cols.map(c => r[c] ?? null), conflictCol = null) => {
        let rows;
        try {
          rows = sqlite.prepare(`SELECT * FROM ${table}`).all();
        } catch {
          counts[table] = 0;
          return;
        }
        const placeholders = cols.map((_, i) => `$${i + 1}`).join(',');
        const onConflict = conflictCol ? `ON CONFLICT (${conflictCol}) DO NOTHING` : 'ON CONFLICT DO NOTHING';
        for (const row of rows) {
          await client.query(
            `INSERT INTO "${s}".${table} (${cols.join(',')}) VALUES (${placeholders}) ${onConflict}`,
            transformRow(row),
          );
        }
        counts[table] = rows.length;
      };

      const toBool = v => Boolean(v);
      const toIso = v => (v ? new Date(Date.parse(v.includes('T') ? v : v.replace(' ', 'T') + 'Z')).toISOString() : null);

      await copy('fleet_installations', [
        'installation_id', 'customer', 'stage', 'channel', 'desired_solution', 'desired_solution_version', 'desired_archive_digest',
        'paused', 'pause_reason', 'auto_pause_on_unhealthy', 'require_approval', 'min_approvals',
        'maintenance_window_json', 'components_json', 'desired_overlay_digest', 'desired_overlay_config_digest',
        'heartbeat_timeout_seconds', 'stale_notified_at', 'public_key_pem', 'secondary_public_key_pem', 'encryption_public_key_pem',
        'continuous_healthy_digest', 'continuous_healthy_since_ms', 'last_heartbeat_at', 'last_heartbeat_at_ms',
        'last_audit_event_at_ms', 'failed_target_digest', 'resume_generation', 'cleared_failed_target_digest',
        'suppression_windows_json', 'auto_track_channel', 'business_gate_json', 'created_at', 'updated_at',
      ], r => [
        r.installation_id, r.customer, r.stage, r.channel, r.desired_solution, r.desired_solution_version, r.desired_archive_digest,
        toBool(r.paused), r.pause_reason ?? null, toBool(r.auto_pause_on_unhealthy), toBool(r.require_approval), r.min_approvals ?? 1,
        r.maintenance_window_json ?? null, r.components_json ?? null, r.desired_overlay_digest ?? null, r.desired_overlay_config_digest ?? null,
        r.heartbeat_timeout_seconds ?? null, toIso(r.stale_notified_at), r.public_key_pem ?? null, r.secondary_public_key_pem ?? null, r.encryption_public_key_pem ?? null,
        r.continuous_healthy_digest ?? null, r.continuous_healthy_since_ms ?? null, toIso(r.last_heartbeat_at), r.last_heartbeat_at_ms ?? null,
        r.last_audit_event_at_ms ?? null, r.failed_target_digest ?? null, r.resume_generation ?? 0, r.cleared_failed_target_digest ?? null,
        r.suppression_windows_json ?? null, toBool(r.auto_track_channel), r.business_gate_json ?? null,
        toIso(r.created_at), toIso(r.updated_at),
      ], 'installation_id');

      await copy('fleet_entities', [
        'installation_id', 'entity_id', 'product', 'kind', 'channel', 'desired_version', 'desired_digest',
        'config_overrides_json', 'config_digest', 'secret_refs_json', 'effective_config_digest', 'auto_track_channel', 'created_at', 'updated_at',
      ], r => [
        r.installation_id, r.entity_id, r.product, r.kind ?? 'solution', r.channel ?? 'release',
        r.desired_version ?? null, r.desired_digest ?? null, r.config_overrides_json ?? null,
        r.config_digest ?? null, r.secret_refs_json ?? null, r.effective_config_digest ?? null,
        toBool(r.auto_track_channel), toIso(r.created_at), toIso(r.updated_at),
      ], 'installation_id, entity_id');

      await copy('fleet_secrets', [
        'installation_id', 'entity_id', 'secret_name', 'current_version', 'description', 'created_at', 'updated_at', 'deleted_at',
      ], r => [
        r.installation_id, r.entity_id, r.secret_name, r.current_version ?? 1, r.description ?? null,
        toIso(r.created_at), toIso(r.updated_at), toIso(r.deleted_at),
      ], 'installation_id, entity_id, secret_name');

      await copy('fleet_secret_versions', [
        'installation_id', 'entity_id', 'secret_name', 'version', 'format', 'salt', 'iv', 'auth_tag', 'ciphertext', 'plaintext_sha256', 'created_by', 'created_at',
      ], r => [
        r.installation_id, r.entity_id, r.secret_name, r.version, r.format, r.salt, r.iv, r.auth_tag, r.ciphertext, r.plaintext_sha256,
        r.created_by ?? 'operator', toIso(r.created_at),
      ], 'installation_id, entity_id, secret_name, version');

      await copy('fleet_reports', [
        'id', 'installation_id', 'reported_at', 'reported_at_ms', 'actual_json', 'health_status',
        'last_verified_at', 'blocked_reason', 'health_checks_json', 'health_metrics_json', 'report_digest', 'signature_valid', 'received_at',
      ], r => [
        r.id, r.installation_id, toIso(r.reported_at), r.reported_at_ms, r.actual_json, r.health_status,
        toIso(r.last_verified_at), r.blocked_reason ?? null, r.health_checks_json ?? null, r.health_metrics_json ?? null,
        r.report_digest, toBool(r.signature_valid), toIso(r.received_at),
      ], 'id');

      await copy('fleet_digest_metrics', [
        'installation_id', 'archive_digest', 'sample_count',
        'error_rate_sum', 'error_rate_max', 'error_rate_count',
        'latency_p95_sum', 'latency_p95_max', 'latency_p95_count',
        'latency_p99_sum', 'latency_p99_max', 'latency_p99_count',
        'throughput_rps_sum', 'throughput_rps_count',
        'memory_mb_sum', 'memory_mb_max', 'memory_mb_count',
        'cpu_pct_sum', 'cpu_pct_max', 'cpu_pct_count',
        'latest_metrics_json', 'first_reported_at', 'last_reported_at', 'updated_at',
      ], r => [
        r.installation_id, r.archive_digest, r.sample_count ?? 0,
        r.error_rate_sum ?? 0, r.error_rate_max ?? null, r.error_rate_count ?? 0,
        r.latency_p95_sum ?? 0, r.latency_p95_max ?? null, r.latency_p95_count ?? 0,
        r.latency_p99_sum ?? 0, r.latency_p99_max ?? null, r.latency_p99_count ?? 0,
        r.throughput_rps_sum ?? 0, r.throughput_rps_count ?? 0,
        r.memory_mb_sum ?? 0, r.memory_mb_max ?? null, r.memory_mb_count ?? 0,
        r.cpu_pct_sum ?? 0, r.cpu_pct_max ?? null, r.cpu_pct_count ?? 0,
        r.latest_metrics_json ?? null, toIso(r.first_reported_at), toIso(r.last_reported_at), toIso(r.updated_at),
      ], 'installation_id, archive_digest');

      await copy('fleet_releases', [
        'archive_digest', 'solution', 'solution_version', 'kind', 'channel', 'foundry_version',
        'dependencies_json', 'compatibility_json', 'migration_json', 'signature_json', 'oci_image', 'evolve_provenance_json',
        'sealed', 'sealed_metadata_json', 'registered_at',
      ], r => [
        r.archive_digest, r.solution, r.solution_version, r.kind ?? 'solution', r.channel, r.foundry_version ?? null,
        r.dependencies_json ?? null, r.compatibility_json ?? null, r.migration_json ?? null, r.signature_json ?? null,
        r.oci_image ?? null, r.evolve_provenance_json ?? null, toBool(r.sealed), r.sealed_metadata_json ?? null, toIso(r.registered_at),
      ], 'archive_digest');

      await copy('fleet_recalls', [
        'archive_digest', 'solution', 'solution_version', 'reason', 'recalled_at', 'cleared_at',
      ], r => [
        r.archive_digest, r.solution ?? null, r.solution_version ?? null, r.reason, toIso(r.recalled_at), toIso(r.cleared_at),
      ], 'archive_digest');

      await copy('fleet_freezes', [
        'id', 'scope', 'reason', 'created_by', 'starts_at', 'ends_at', 'active', 'created_at', 'lifted_at',
      ], r => [
        r.id, r.scope, r.reason, r.created_by ?? 'operator', toIso(r.starts_at), toIso(r.ends_at), toBool(r.active), toIso(r.created_at), toIso(r.lifted_at),
      ], 'id');

      await copy('fleet_change_requests', [
        'id', 'installation_id', 'solution', 'archive_digest', 'plan_digest', 'reason', 'requested_by',
        'min_approvals', 'prevent_self_approval', 'state', 'rejected_by', 'rejection_reason', 'expires_at', 'created_at', 'updated_at',
      ], r => [
        r.id, r.installation_id, r.solution, r.archive_digest, r.plan_digest ?? null, r.reason, r.requested_by,
        r.min_approvals ?? 1, toBool(r.prevent_self_approval ?? 1), r.state, r.rejected_by ?? null,
        r.rejection_reason ?? null, toIso(r.expires_at), toIso(r.created_at), toIso(r.updated_at),
      ], 'id');

      await copy('fleet_change_approvals', ['change_request_id', 'approver', 'comment', 'approved_at'], r => [
        r.change_request_id, r.approver, r.comment ?? null, toIso(r.approved_at),
      ]);

      await copy('fleet_waves', [
        'id', 'solution', 'solution_version', 'archive_digest', 'expected_candidate_digest', 'channel', 'stage',
        'batch_sizes_json', 'soak_seconds', 'auto_recall_on_canary_failure', 'slo_policy_json', 'slo_evaluation_json', 'current_batch', 'state', 'halt_reason', 'created_at', 'updated_at',
      ], r => [
        r.id, r.solution, r.solution_version, r.archive_digest, r.expected_candidate_digest ?? null, r.channel ?? null, r.stage ?? null,
        r.batch_sizes_json, r.soak_seconds, toBool(r.auto_recall_on_canary_failure), r.slo_policy_json ?? null, r.slo_evaluation_json ?? null,
        r.current_batch, r.state, r.halt_reason ?? null,
        toIso(r.created_at), toIso(r.updated_at),
      ], 'id');

      await copy('fleet_wave_targets', [
        'wave_id', 'installation_id', 'batch_index', 'state', 'healthy_since_ms', 'detail',
        'previous_desired_version', 'previous_desired_archive_digest', 'previous_desired_oci_image', 'updated_at',
      ], r => [
        r.wave_id, r.installation_id, r.batch_index, r.state, r.healthy_since_ms ?? null, r.detail ?? null,
        r.previous_desired_version ?? null, r.previous_desired_archive_digest ?? null, r.previous_desired_oci_image ?? null, toIso(r.updated_at),
      ]);

      await copy('fleet_channel_rules', [
        'id', 'solution', 'from_channel', 'to_channel', 'min_healthy_installations', 'soak_seconds', 'business_gate_json', 'enabled', 'created_at',
      ], r => [
        r.id, r.solution, r.from_channel, r.to_channel, r.min_healthy_installations, r.soak_seconds, r.business_gate_json ?? null, toBool(r.enabled), toIso(r.created_at),
      ], 'id');

      await copy('fleet_publisher_keys', ['key_id', 'public_key_pem', 'status', 'revoke_reason', 'created_at', 'revoked_at'], r => [
        r.key_id, r.public_key_pem, r.status, r.revoke_reason ?? null, toIso(r.created_at), toIso(r.revoked_at),
      ], 'key_id');

      await copy('fleet_webhooks', ['id', 'url', 'events_json', 'secret', 'enabled', 'created_at'], r => [
        r.id, r.url, r.events_json, r.secret, toBool(r.enabled), toIso(r.created_at),
      ], 'id');

      await copy('fleet_webhook_deliveries', ['id', 'webhook_id', 'event_seq', 'event_kind', 'status_code', 'ok', 'error', 'delivered_at'], r => [
        r.id, r.webhook_id, r.event_seq ?? null, r.event_kind, r.status_code ?? null, toBool(r.ok), r.error ?? null, toIso(r.delivered_at),
      ], 'id');

      await copy('fleet_platform_baselines', [
        'baseline_id', 'name', 'stage', 'channel', 'baseline_digest', 'manifest_json', 'status', 'actor',
        'latest_acceptance_id', 'readback_watermark_ms', 'created_at', 'updated_at',
      ], r => [
        r.baseline_id, r.name, r.stage ?? 'production', r.channel ?? 'release', r.baseline_digest, r.manifest_json,
        ('readback_watermark_ms' in r ? r.status : 'registered') ?? 'registered',
        r.actor ?? 'operator',
        'readback_watermark_ms' in r ? (r.latest_acceptance_id ?? null) : null,
        'readback_watermark_ms' in r ? (r.readback_watermark_ms ?? null) : Date.now(),
        toIso(r.created_at), toIso(r.updated_at),
      ], 'baseline_id');

      await copy('fleet_platform_acceptances', [
        'id', 'baseline_id', 'baseline_digest', 'acceptance_digest', 'scope', 'acceptance_json', 'actor', 'recorded_at',
      ], r => [
        r.id, r.baseline_id, r.baseline_digest, r.acceptance_digest, r.scope ?? 'production_isolated_acceptance',
        r.acceptance_json, r.actor ?? 'operator', toIso(r.recorded_at),
      ], 'id');

      await copy('fleet_events', ['seq', 'installation_id', 'kind', 'detail', 'actor', 'prev_hash', 'event_hash', 'at'], r => [
        r.seq, r.installation_id, r.kind, r.detail ?? null, r.actor ?? 'system', r.prev_hash ?? null, r.event_hash ?? null, toIso(r.at),
      ], 'seq');

      await client.query(`
        SELECT setval(
          pg_get_serial_sequence('"${s}".fleet_events', 'seq'),
          GREATEST(COALESCE((SELECT MAX(seq) FROM "${s}".fleet_events), 1), 1),
          (SELECT COUNT(*) > 0 FROM "${s}".fleet_events)
        )
      `);
    });

    const auditChain = await pgReg.verifyAuditChain();
    if (!auditChain.valid) {
      throw new Error(`Post-migration audit chain verification failed at seq ${auditChain.brokenAtSeq}: ${auditChain.reason}`);
    }
    return { migrated: true, schema: s, counts, auditChain };
  } finally {
    sqlite.close();
    if (ownsPgRegistry) await pgReg.close();
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [sqlitePath, databaseUrl, schema] = process.argv.slice(2);
  if (!sqlitePath || !databaseUrl) {
    throw new Error('Usage: migrate-sqlite-to-pg.mjs /abs/path/fleet.sqlite postgres://... [schema]');
  }
  console.log(JSON.stringify(await migrateSqliteToPostgres({ sqlitePath, databaseUrl, schema: schema ?? 'apollo' }), null, 2));
}
