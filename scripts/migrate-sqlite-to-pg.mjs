#!/usr/bin/env node
// Migrates an existing single-host SQLite Apollo Fleet Registry (`fleet.sqlite`) into
// a PostgreSQL 17 HA Apollo Hub schema atomically within a single PG transaction:
//   - Inspects `sqlite_master` up front, requires all core tables, and NEVER swallows SQLite SELECT errors.
//   - Never issues DELETEs in `reconcile` mode for optional tables absent from `sqlite_master`.
//   - Fails closed on divergent/orphan target rows by default (`targetMode: 'clean_or_identical'`)
//     or reconciles atomically when `targetMode: 'reconcile'` (`--reconcile-target`) is explicitly requested.
//   - Verifies the PostgreSQL `fleet_events` SHA-256 audit hash chain INSIDE the transaction BEFORE COMMIT.
import { DatabaseSync } from 'node:sqlite';
import { isAbsolute } from 'node:path';
import { canonicalJson } from '../fleet-report.mjs';
import { verifyAuditRows } from '../fleet-store.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';

const VALID_TARGET_MODES = new Set(['clean_or_identical', 'reconcile']);
export const REQUIRED_SQLITE_CORE_TABLES = [
  'fleet_installations',
  'fleet_releases',
  'fleet_events',
  'fleet_reports',
  'fleet_waves',
  'fleet_change_requests',
  'fleet_recalls',
];

function toBool(v) {
  return Boolean(v);
}

function toIso(v) {
  if (v === undefined || v === null || v === '') return null;
  if (v instanceof Date) return v.toISOString();
  const str = String(v);
  const parsed = Date.parse(str.includes('T') ? str : `${str.replace(' ', 'T')}Z`);
  if (Number.isNaN(parsed)) return str;
  return new Date(parsed).toISOString();
}

function canonicalCellValue(val, colName) {
  if (val === undefined || val === null) return null;
  if (val instanceof Date) return val.toISOString();
  if (typeof val === 'boolean') return val;
  if (typeof val === 'bigint') return Number(val);
  if (typeof val === 'number') return Number.isFinite(val) ? val : String(val);
  if (typeof val === 'object') {
    return canonicalJson(val);
  }
  if (typeof val === 'string') {
    if (colName.endsWith('_json') || colName === 'detail') {
      try {
        return canonicalJson(JSON.parse(val));
      } catch {
        return val;
      }
    }
    if ((colName.endsWith('_ms') || colName === 'seq' || colName === 'event_seq') && /^-?\d+$/.test(val)) {
      return Number(val);
    }
    if ((colName.endsWith('_at') || colName === 'at') && !Number.isNaN(Date.parse(val))) {
      return new Date(Date.parse(val)).toISOString();
    }
    return val;
  }
  return String(val);
}

function pkKeyFromValues(pkValues) {
  return canonicalJson(pkValues);
}

function buildTableSpecs(migrationNowMs) {
  return [
    {
      table: 'fleet_installations',
      pkCols: ['installation_id'],
      cols: [
        'installation_id', 'customer', 'stage', 'channel', 'desired_solution', 'desired_solution_version', 'desired_archive_digest',
        'paused', 'pause_reason', 'auto_pause_on_unhealthy', 'require_approval', 'min_approvals',
        'maintenance_window_json', 'components_json', 'desired_overlay_digest', 'desired_overlay_config_digest',
        'heartbeat_timeout_seconds', 'stale_notified_at', 'public_key_pem', 'secondary_public_key_pem', 'encryption_public_key_pem',
        'continuous_healthy_digest', 'continuous_healthy_since_ms', 'last_heartbeat_at', 'last_heartbeat_at_ms',
        'last_audit_event_at_ms', 'failed_target_digest', 'resume_generation', 'cleared_failed_target_digest',
        'suppression_windows_json', 'auto_track_channel', 'business_gate_json', 'created_at', 'updated_at',
      ],
      transformRow: r => [
        r.installation_id, r.customer, r.stage, r.channel, r.desired_solution, r.desired_solution_version, r.desired_archive_digest ?? null,
        toBool(r.paused), r.pause_reason ?? null, toBool(r.auto_pause_on_unhealthy), toBool(r.require_approval), r.min_approvals ?? 1,
        r.maintenance_window_json ?? null, r.components_json ?? null, r.desired_overlay_digest ?? null, r.desired_overlay_config_digest ?? null,
        r.heartbeat_timeout_seconds ?? null, toIso(r.stale_notified_at), r.public_key_pem ?? null, r.secondary_public_key_pem ?? null, r.encryption_public_key_pem ?? null,
        r.continuous_healthy_digest ?? null, r.continuous_healthy_since_ms ?? null, toIso(r.last_heartbeat_at), r.last_heartbeat_at_ms ?? null,
        r.last_audit_event_at_ms ?? null, r.failed_target_digest ?? null, r.resume_generation ?? 0, r.cleared_failed_target_digest ?? null,
        r.suppression_windows_json ?? null, toBool(r.auto_track_channel), r.business_gate_json ?? null,
        toIso(r.created_at), toIso(r.updated_at),
      ],
    },
    {
      table: 'fleet_entities',
      pkCols: ['installation_id', 'entity_id'],
      cols: [
        'installation_id', 'entity_id', 'product', 'kind', 'channel', 'desired_version', 'desired_digest',
        'config_overrides_json', 'config_digest', 'secret_refs_json', 'effective_config_digest', 'auto_track_channel', 'created_at', 'updated_at',
      ],
      transformRow: r => [
        r.installation_id, r.entity_id, r.product, r.kind ?? 'solution', r.channel ?? 'release',
        r.desired_version ?? null, r.desired_digest ?? null, r.config_overrides_json ?? null,
        r.config_digest ?? null, r.secret_refs_json ?? null, r.effective_config_digest ?? null,
        toBool(r.auto_track_channel), toIso(r.created_at), toIso(r.updated_at),
      ],
    },
    {
      table: 'fleet_secrets',
      pkCols: ['installation_id', 'entity_id', 'secret_name'],
      cols: [
        'installation_id', 'entity_id', 'secret_name', 'current_version', 'description', 'created_at', 'updated_at', 'deleted_at',
      ],
      transformRow: r => [
        r.installation_id, r.entity_id, r.secret_name, r.current_version ?? 1, r.description ?? null,
        toIso(r.created_at), toIso(r.updated_at), toIso(r.deleted_at),
      ],
    },
    {
      table: 'fleet_secret_versions',
      pkCols: ['installation_id', 'entity_id', 'secret_name', 'version'],
      cols: [
        'installation_id', 'entity_id', 'secret_name', 'version', 'format', 'salt', 'iv', 'auth_tag', 'ciphertext', 'plaintext_sha256', 'created_by', 'created_at',
      ],
      transformRow: r => [
        r.installation_id, r.entity_id, r.secret_name, r.version, r.format, r.salt, r.iv, r.auth_tag, r.ciphertext, r.plaintext_sha256,
        r.created_by ?? 'operator', toIso(r.created_at),
      ],
    },
    {
      table: 'fleet_reports',
      pkCols: ['id'],
      cols: [
        'id', 'installation_id', 'reported_at', 'reported_at_ms', 'actual_json', 'health_status',
        'last_verified_at', 'blocked_reason', 'health_checks_json', 'health_metrics_json', 'report_digest', 'signature_valid', 'received_at',
      ],
      transformRow: r => [
        r.id, r.installation_id, toIso(r.reported_at), r.reported_at_ms, r.actual_json, r.health_status,
        toIso(r.last_verified_at), r.blocked_reason ?? null, r.health_checks_json ?? null, r.health_metrics_json ?? null,
        r.report_digest, toBool(r.signature_valid), toIso(r.received_at),
      ],
    },
    {
      table: 'fleet_digest_metrics',
      pkCols: ['installation_id', 'archive_digest'],
      cols: [
        'installation_id', 'archive_digest', 'sample_count',
        'error_rate_sum', 'error_rate_max', 'error_rate_count',
        'latency_p95_sum', 'latency_p95_max', 'latency_p95_count',
        'latency_p99_sum', 'latency_p99_max', 'latency_p99_count',
        'throughput_rps_sum', 'throughput_rps_count',
        'memory_mb_sum', 'memory_mb_max', 'memory_mb_count',
        'cpu_pct_sum', 'cpu_pct_max', 'cpu_pct_count',
        'latest_metrics_json', 'first_reported_at', 'last_reported_at', 'updated_at',
      ],
      transformRow: r => [
        r.installation_id, r.archive_digest, r.sample_count ?? 0,
        r.error_rate_sum ?? 0, r.error_rate_max ?? null, r.error_rate_count ?? 0,
        r.latency_p95_sum ?? 0, r.latency_p95_max ?? null, r.latency_p95_count ?? 0,
        r.latency_p99_sum ?? 0, r.latency_p99_max ?? null, r.latency_p99_count ?? 0,
        r.throughput_rps_sum ?? 0, r.throughput_rps_count ?? 0,
        r.memory_mb_sum ?? 0, r.memory_mb_max ?? null, r.memory_mb_count ?? 0,
        r.cpu_pct_sum ?? 0, r.cpu_pct_max ?? null, r.cpu_pct_count ?? 0,
        r.latest_metrics_json ?? null, toIso(r.first_reported_at), toIso(r.last_reported_at), toIso(r.updated_at),
      ],
    },
    {
      table: 'fleet_releases',
      pkCols: ['archive_digest'],
      cols: [
        'archive_digest', 'solution', 'solution_version', 'kind', 'channel', 'foundry_version',
        'dependencies_json', 'compatibility_json', 'migration_json', 'signature_json', 'oci_image', 'evolve_provenance_json',
        'sealed', 'sealed_metadata_json', 'registered_at',
      ],
      transformRow: r => [
        r.archive_digest, r.solution, r.solution_version, r.kind ?? 'solution', r.channel, r.foundry_version ?? null,
        r.dependencies_json ?? null, r.compatibility_json ?? null, r.migration_json ?? null, r.signature_json ?? null,
        r.oci_image ?? null, r.evolve_provenance_json ?? null, toBool(r.sealed), r.sealed_metadata_json ?? null, toIso(r.registered_at),
      ],
    },
    {
      table: 'fleet_recalls',
      pkCols: ['archive_digest'],
      cols: [
        'archive_digest', 'solution', 'solution_version', 'reason', 'recalled_at', 'cleared_at',
      ],
      transformRow: r => [
        r.archive_digest, r.solution ?? null, r.solution_version ?? null, r.reason, toIso(r.recalled_at), toIso(r.cleared_at),
      ],
    },
    {
      table: 'fleet_freezes',
      pkCols: ['id'],
      cols: [
        'id', 'scope', 'reason', 'created_by', 'starts_at', 'ends_at', 'active', 'created_at', 'lifted_at',
      ],
      transformRow: r => [
        r.id, r.scope, r.reason, r.created_by ?? 'operator', toIso(r.starts_at), toIso(r.ends_at), toBool(r.active), toIso(r.created_at), toIso(r.lifted_at),
      ],
    },
    {
      table: 'fleet_change_requests',
      pkCols: ['id'],
      cols: [
        'id', 'installation_id', 'solution', 'archive_digest', 'plan_digest', 'reason', 'requested_by',
        'min_approvals', 'prevent_self_approval', 'state', 'rejected_by', 'rejection_reason', 'expires_at', 'created_at', 'updated_at',
      ],
      transformRow: r => [
        r.id, r.installation_id, r.solution, r.archive_digest, r.plan_digest ?? null, r.reason, r.requested_by,
        r.min_approvals ?? 1, toBool(r.prevent_self_approval ?? 1), r.state, r.rejected_by ?? null,
        r.rejection_reason ?? null, toIso(r.expires_at), toIso(r.created_at), toIso(r.updated_at),
      ],
    },
    {
      table: 'fleet_change_approvals',
      pkCols: ['change_request_id', 'approver'],
      cols: ['change_request_id', 'approver', 'comment', 'approved_at'],
      transformRow: r => [
        r.change_request_id, r.approver, r.comment ?? null, toIso(r.approved_at),
      ],
    },
    {
      table: 'fleet_waves',
      pkCols: ['id'],
      cols: [
        'id', 'solution', 'solution_version', 'archive_digest', 'expected_candidate_digest', 'channel', 'stage',
        'batch_sizes_json', 'soak_seconds', 'auto_recall_on_canary_failure', 'slo_policy_json', 'slo_evaluation_json', 'current_batch', 'state', 'halt_reason', 'created_at', 'updated_at',
      ],
      transformRow: r => [
        r.id, r.solution, r.solution_version, r.archive_digest, r.expected_candidate_digest ?? null, r.channel ?? null, r.stage ?? null,
        r.batch_sizes_json, r.soak_seconds, toBool(r.auto_recall_on_canary_failure), r.slo_policy_json ?? null, r.slo_evaluation_json ?? null,
        r.current_batch, r.state, r.halt_reason ?? null,
        toIso(r.created_at), toIso(r.updated_at),
      ],
    },
    {
      table: 'fleet_wave_targets',
      pkCols: ['wave_id', 'installation_id'],
      cols: [
        'wave_id', 'installation_id', 'batch_index', 'state', 'healthy_since_ms', 'detail',
        'previous_desired_version', 'previous_desired_archive_digest', 'previous_desired_oci_image', 'updated_at',
      ],
      transformRow: r => [
        r.wave_id, r.installation_id, r.batch_index, r.state, r.healthy_since_ms ?? null, r.detail ?? null,
        r.previous_desired_version ?? null, r.previous_desired_archive_digest ?? null, r.previous_desired_oci_image ?? null, toIso(r.updated_at),
      ],
    },
    {
      table: 'fleet_hub_leases',
      pkCols: ['lease_key'],
      cols: ['lease_key', 'holder_id', 'expires_at_ms', 'updated_at'],
      transformRow: r => [
        r.lease_key, r.holder_id, r.expires_at_ms, toIso(r.updated_at),
      ],
    },
    {
      table: 'fleet_channel_rules',
      pkCols: ['id'],
      uniqueCols: ['solution', 'from_channel', 'to_channel'],
      cols: [
        'id', 'solution', 'from_channel', 'to_channel', 'min_healthy_installations', 'soak_seconds', 'business_gate_json', 'enabled', 'created_at',
      ],
      transformRow: r => [
        r.id, r.solution, r.from_channel, r.to_channel, r.min_healthy_installations, r.soak_seconds, r.business_gate_json ?? null, toBool(r.enabled), toIso(r.created_at),
      ],
    },
    {
      table: 'fleet_publisher_keys',
      pkCols: ['key_id'],
      cols: ['key_id', 'public_key_pem', 'status', 'revoke_reason', 'created_at', 'revoked_at'],
      transformRow: r => [
        r.key_id, r.public_key_pem, r.status, r.revoke_reason ?? null, toIso(r.created_at), toIso(r.revoked_at),
      ],
    },
    {
      table: 'fleet_webhooks',
      pkCols: ['id'],
      cols: ['id', 'url', 'events_json', 'secret', 'enabled', 'created_at'],
      transformRow: r => [
        r.id, r.url, r.events_json, r.secret, toBool(r.enabled), toIso(r.created_at),
      ],
    },
    {
      table: 'fleet_webhook_deliveries',
      pkCols: ['id'],
      cols: ['id', 'webhook_id', 'event_seq', 'event_kind', 'status_code', 'ok', 'error', 'delivered_at'],
      transformRow: r => [
        r.id, r.webhook_id, r.event_seq ?? null, r.event_kind, r.status_code ?? null, toBool(r.ok), r.error ?? null, toIso(r.delivered_at),
      ],
    },
    {
      table: 'fleet_platform_baselines',
      pkCols: ['baseline_id'],
      cols: [
        'baseline_id', 'name', 'stage', 'channel', 'baseline_digest', 'manifest_json', 'status', 'actor',
        'latest_acceptance_id', 'readback_watermark_ms', 'created_at', 'updated_at',
      ],
      transformRow: r => [
        r.baseline_id, r.name, r.stage ?? 'production', r.channel ?? 'release', r.baseline_digest, r.manifest_json,
        ('readback_watermark_ms' in r ? r.status : 'registered') ?? 'registered',
        r.actor ?? 'operator',
        'readback_watermark_ms' in r ? (r.latest_acceptance_id ?? null) : null,
        'readback_watermark_ms' in r ? (r.readback_watermark_ms ?? null) : migrationNowMs,
        toIso(r.created_at), toIso(r.updated_at),
      ],
    },
    {
      table: 'fleet_platform_acceptances',
      pkCols: ['id'],
      cols: [
        'id', 'baseline_id', 'baseline_digest', 'acceptance_digest', 'scope', 'acceptance_json', 'actor', 'recorded_at',
      ],
      transformRow: r => [
        r.id, r.baseline_id, r.baseline_digest, r.acceptance_digest, r.scope ?? 'production_isolated_acceptance',
        r.acceptance_json, r.actor ?? 'operator', toIso(r.recorded_at),
      ],
    },
    {
      table: 'fleet_events',
      pkCols: ['seq'],
      orderBy: 'ORDER BY seq ASC',
      cols: ['seq', 'installation_id', 'kind', 'detail', 'actor', 'prev_hash', 'event_hash', 'at'],
      transformRow: r => [
        r.seq, r.installation_id, r.kind, r.detail ?? null, r.actor ?? 'system', r.prev_hash ?? null, r.event_hash ?? null, toIso(r.at),
      ],
    },
  ];
}

export async function migrateSqliteToPostgres({
  sqlitePath,
  databaseUrl,
  schema = 'apollo',
  pgRegistry = null,
  targetMode = 'clean_or_identical',
  onAfterTableCopied = null,
}) {
  if (!sqlitePath || !isAbsolute(sqlitePath)) throw new Error('sqlitePath must be an absolute path');
  if (!VALID_TARGET_MODES.has(targetMode)) {
    throw new Error(`Invalid targetMode "${targetMode}" (expected "clean_or_identical" or "reconcile")`);
  }

  const migrationNowMs = Date.now();
  const specs = buildTableSpecs(migrationNowMs);
  const preparedByTable = new Map();

  // 1. Read and validate ALL SQLite tables up front BEFORE opening or mutating PostgreSQL!
  //    Never swallow SQLite SELECT errors, and require all core tables in sqlite_master.
  const sqlite = new DatabaseSync(sqlitePath, { readOnly: true });
  try {
    const masterRows = sqlite
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
      .all();
    const existingTables = new Set(masterRows.map(r => r.name));

    const missingCore = REQUIRED_SQLITE_CORE_TABLES.filter(t => !existingTables.has(t));
    if (missingCore.length > 0) {
      throw new Error(
        `Refusing SQLite -> PostgreSQL migration: missing required core SQLite table(s): ${missingCore.join(', ')}`,
      );
    }

    for (const spec of specs) {
      const presentInSource = existingTables.has(spec.table);
      if (!presentInSource) {
        preparedByTable.set(spec.table, {
          spec,
          presentInSource: false,
          rows: [],
          byPk: new Map(),
          byUnique: null,
        });
        continue;
      }

      // Execute SELECT * without swallowing errors: any corrupt/locked/failing table aborts before touching PG.
      const rawRows = sqlite.prepare(`SELECT * FROM ${spec.table} ${spec.orderBy ?? ''}`).all();
      const pkIndices = spec.pkCols.map(pk => spec.cols.indexOf(pk));
      const uniqueIndices = spec.uniqueCols ? spec.uniqueCols.map(uk => spec.cols.indexOf(uk)) : null;
      const rows = rawRows.map(raw => {
        const values = spec.transformRow(raw);
        const pkValues = pkIndices.map(i => canonicalCellValue(values[i], spec.cols[i]));
        const uniqueValues = uniqueIndices ? uniqueIndices.map(i => canonicalCellValue(values[i], spec.cols[i])) : null;
        return {
          values,
          pkKey: pkKeyFromValues(pkValues),
          uniqueKey: uniqueValues ? pkKeyFromValues(uniqueValues) : null,
        };
      });
      preparedByTable.set(spec.table, {
        spec,
        presentInSource: true,
        rows,
        byPk: new Map(rows.map(r => [r.pkKey, r])),
        byUnique: uniqueIndices ? new Map(rows.map(r => [r.uniqueKey, r])) : null,
      });
    }
  } finally {
    sqlite.close();
  }

  // 2. Open/initialize PostgreSQL and apply migration inside a single atomic PG transaction.
  const ownsPgRegistry = !pgRegistry;
  const pgReg = pgRegistry ?? new PgFleetRegistry(databaseUrl, { schema });
  await pgReg.initialize();
  const s = pgReg.schema;

  const counts = {};
  const reconciled = { deletedOrphans: {}, updatedConflicts: {}, inserted: {}, skippedAbsentOptionalTables: [] };
  let auditChain = null;

  try {
    await pgReg._withTx(async (client) => {
      await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`apollo_pg_migration:${s}`]);

      if (targetMode === 'reconcile') {
        // Delete orphan rows in reverse FK dependency order ONLY for tables present in sqlite_master.
        for (const spec of [...specs].reverse()) {
          const entry = preparedByTable.get(spec.table);
          if (!entry.presentInSource) {
            continue;
          }

          const existingRes = await client.query(`SELECT * FROM "${s}".${spec.table}`);
          let deletedCount = 0;
          for (const pgRow of existingRes.rows) {
            const pgPkValues = spec.pkCols.map(pk => canonicalCellValue(pgRow[pk], pk));
            const pgPkKey = pkKeyFromValues(pgPkValues);
            const matchingSq = entry.byPk.get(pgPkKey);

            let shouldDelete = !matchingSq;
            if (!shouldDelete && spec.uniqueCols && entry.byUnique) {
              const pgUniqueVals = spec.uniqueCols.map(uk => canonicalCellValue(pgRow[uk], uk));
              const uniqOwner = entry.byUnique.get(pkKeyFromValues(pgUniqueVals));
              if (uniqOwner && uniqOwner.pkKey !== pgPkKey) {
                shouldDelete = true;
              }
            }
            if (!shouldDelete) continue;

            const whereClause = spec.pkCols.map((pk, idx) => `${pk} = $${idx + 1}`).join(' AND ');
            await client.query(
              `DELETE FROM "${s}".${spec.table} WHERE ${whereClause}`,
              spec.pkCols.map(pk => pgRow[pk]),
            );
            deletedCount += 1;
          }
          if (spec.uniqueCols && entry.byUnique) {
            const remRes = await client.query(`SELECT * FROM "${s}".${spec.table}`);
            for (const pgRow of remRes.rows) {
              const pgPkKey = pkKeyFromValues(spec.pkCols.map(pk => canonicalCellValue(pgRow[pk], pk)));
              const pgUniqueKey = pkKeyFromValues(spec.uniqueCols.map(uk => canonicalCellValue(pgRow[uk], uk)));
              const wantOwner = entry.byUnique.get(pgUniqueKey);
              if (wantOwner && wantOwner.pkKey !== pgPkKey) {
                const whereClause = spec.pkCols.map((pk, idx) => `${pk} = $${idx + 1}`).join(' AND ');
                await client.query(
                  `DELETE FROM "${s}".${spec.table} WHERE ${whereClause}`,
                  spec.pkCols.map(pk => pgRow[pk]),
                );
                deletedCount += 1;
              }
            }
          }
          if (deletedCount > 0) {
            reconciled.deletedOrphans[spec.table] = deletedCount;
          }
        }
      }

      for (const spec of specs) {
        const entry = preparedByTable.get(spec.table);
        if (!entry.presentInSource) {
          counts[spec.table] = 0;
          reconciled.skippedAbsentOptionalTables.push(spec.table);
          continue;
        }

        const existingRes = await client.query(`SELECT * FROM "${s}".${spec.table}`);
        const existingByPk = new Map();
        for (const pgRow of existingRes.rows) {
          const pgPkValues = spec.pkCols.map(pk => canonicalCellValue(pgRow[pk], pk));
          existingByPk.set(pkKeyFromValues(pgPkValues), pgRow);
        }

        if (targetMode === 'clean_or_identical') {
          for (const pgPkKey of existingByPk.keys()) {
            if (!entry.byPk.has(pgPkKey)) {
              throw new Error(
                `Target PostgreSQL table "${s}".${spec.table} contains pre-existing orphan row (pk=${pgPkKey}) not present in SQLite; pass --reconcile-target to reconcile`,
              );
            }
          }

          let insertedCount = 0;
          const placeholders = spec.cols.map((_, i) => `$${i + 1}`).join(',');
          for (const sqRow of entry.rows) {
            const pgRow = existingByPk.get(sqRow.pkKey);
            if (pgRow) {
              for (let cIdx = 0; cIdx < spec.cols.length; cIdx += 1) {
                const col = spec.cols[cIdx];
                const expVal = canonicalCellValue(sqRow.values[cIdx], col);
                const actVal = canonicalCellValue(pgRow[col], col);
                if (expVal !== actVal) {
                  throw new Error(
                    `Target PostgreSQL table "${s}".${spec.table} has divergent pre-existing row (pk=${sqRow.pkKey}) on column "${col}": sqlite=${JSON.stringify(expVal)}, postgres=${JSON.stringify(actVal)}`,
                  );
                }
              }
              continue;
            }
            await client.query(
              `INSERT INTO "${s}".${spec.table} (${spec.cols.join(',')}) VALUES (${placeholders})`,
              sqRow.values,
            );
            insertedCount += 1;
          }
          if (insertedCount > 0) reconciled.inserted[spec.table] = insertedCount;
        } else {
          // targetMode === 'reconcile'
          const nonPkCols = spec.cols.filter(c => !spec.pkCols.includes(c));
          const placeholders = spec.cols.map((_, i) => `$${i + 1}`).join(',');
          const onConflict = nonPkCols.length > 0
            ? `ON CONFLICT (${spec.pkCols.join(', ')}) DO UPDATE SET ${nonPkCols.map(c => `${c} = EXCLUDED.${c}`).join(', ')}`
            : `ON CONFLICT (${spec.pkCols.join(', ')}) DO NOTHING`;
          let updatedCount = 0;
          let insertedCount = 0;
          for (const sqRow of entry.rows) {
            const pgRow = existingByPk.get(sqRow.pkKey);
            if (pgRow) {
              let differs = false;
              for (let cIdx = 0; cIdx < spec.cols.length; cIdx += 1) {
                const col = spec.cols[cIdx];
                if (canonicalCellValue(sqRow.values[cIdx], col) !== canonicalCellValue(pgRow[col], col)) {
                  differs = true;
                  break;
                }
              }
              if (!differs) continue;
              updatedCount += 1;
            } else {
              insertedCount += 1;
            }
            await client.query(
              `INSERT INTO "${s}".${spec.table} (${spec.cols.join(',')}) VALUES (${placeholders}) ${onConflict}`,
              sqRow.values,
            );
          }
          if (updatedCount > 0) reconciled.updatedConflicts[spec.table] = updatedCount;
          if (insertedCount > 0) reconciled.inserted[spec.table] = insertedCount;
        }

        counts[spec.table] = entry.rows.length;
        if (typeof onAfterTableCopied === 'function') {
          await onAfterTableCopied(spec.table, counts[spec.table], client);
        }
      }

      // Verify PostgreSQL `fleet_events` SHA-256 hash chain INSIDE `_withTx` BEFORE COMMIT
      // so any broken/unhashed audit chain triggers an immediate PostgreSQL ROLLBACK.
      const unhashedRes = await client.query(
        `SELECT COUNT(*)::INT AS n FROM "${s}".fleet_events WHERE event_hash IS NULL OR prev_hash IS NULL`,
      );
      const unhashedCount = Number(unhashedRes.rows[0]?.n ?? 0);
      if (unhashedCount > 0) {
        throw new Error(
          `Post-migration audit chain verification failed: ${unhashedCount} unhashed fleet_events row(s)`,
        );
      }
      const auditRowsRes = await client.query(
        `SELECT seq, installation_id, kind, detail, actor, prev_hash, event_hash
         FROM "${s}".fleet_events WHERE event_hash IS NOT NULL ORDER BY seq ASC`,
      );
      const verifiedChain = verifyAuditRows(auditRowsRes.rows, 'GENESIS', 0);
      if (!verifiedChain.valid) {
        throw new Error(
          `Post-migration audit chain verification failed at seq ${verifiedChain.brokenAtSeq}: ${verifiedChain.reason}`,
        );
      }
      auditChain = {
        valid: true,
        checked: verifiedChain.checked,
        headHash: verifiedChain.headHash ?? null,
      };

      // Reset sequence strictly AFTER audit chain verification succeeds using transactional
      // PostgreSQL 17 `ALTER SEQUENCE ... RESTART WITH ...` (never non-transactional `setval`).
      const maxSeqRes = await client.query(
        `SELECT COALESCE(MAX(seq), 0)::BIGINT AS max_seq FROM "${s}".fleet_events`,
      );
      const maxSeq = Number(maxSeqRes.rows[0]?.max_seq ?? 0);
      if (!Number.isSafeInteger(maxSeq) || maxSeq < 0) {
        throw new Error(`Invalid fleet_events max(seq) value: ${maxSeqRes.rows[0]?.max_seq}`);
      }
      const nextSeq = maxSeq + 1;
      await client.query(`ALTER SEQUENCE "${s}".fleet_events_seq_seq RESTART WITH ${nextSeq}`);
    });

    return { migrated: true, schema: s, targetMode, counts, reconciled, auditChain };
  } finally {
    if (ownsPgRegistry) await pgReg.close();
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const rawArgs = process.argv.slice(2);
  const reconcileTarget = rawArgs.includes('--reconcile-target');
  const positionals = rawArgs.filter(a => !a.startsWith('--'));
  const [sqlitePath, databaseUrl, schema] = positionals;
  if (!sqlitePath || !databaseUrl) {
    throw new Error('Usage: migrate-sqlite-to-pg.mjs [--reconcile-target] /abs/path/fleet.sqlite postgres://... [schema]');
  }
  console.log(
    JSON.stringify(
      await migrateSqliteToPostgres({
        sqlitePath,
        databaseUrl,
        schema: schema ?? 'apollo',
        targetMode: reconcileTarget ? 'reconcile' : 'clean_or_identical',
      }),
      null,
      2,
    ),
  );
}
