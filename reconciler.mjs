// Autonomous Hub Reconciler Loop for MDN Apollo (v0.3.0).
// Lease-fenced leader execution across 4 reconciliation passes:
// 1. Stale/silent spoke detection (halts rolling waves waiting on vanished targets)
// 2. Pending Change Request TTL expiration
// 3. Active autonomous wave advancement (canary soak & batch promotion / auto-halt)
// 4. Release Channel auto-promotion rules (dev -> rc -> release after healthy soak)
import { randomUUID } from 'node:crypto';

export class ApolloReconciler {
  constructor({
    registry,
    hubId = `hub-${randomUUID().slice(0, 8)}`,
    leaseTtlMs = 30_000,
    defaultHeartbeatTimeoutSeconds = 0,
    nowFn = () => new Date(),
  }) {
    this.registry = registry;
    this.hubId = hubId;
    this.leaseTtlMs = leaseTtlMs;
    this.defaultHeartbeatTimeoutSeconds = defaultHeartbeatTimeoutSeconds;
    this.nowFn = nowFn;
    this._timer = null;
  }

  acquireLease(nowMs) {
    const db = this.registry.db;
    db.exec('BEGIN IMMEDIATE');
    try {
      const existing = db.prepare("SELECT holder_id, expires_at_ms FROM fleet_hub_leases WHERE lease_key='reconciler'").get();
      if (existing && existing.holder_id !== this.hubId && existing.expires_at_ms > nowMs) {
        db.exec('COMMIT');
        return false;
      }
      db.prepare(`
        INSERT INTO fleet_hub_leases (lease_key, holder_id, expires_at_ms, updated_at)
        VALUES ('reconciler', ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(lease_key) DO UPDATE SET
          holder_id = excluded.holder_id,
          expires_at_ms = excluded.expires_at_ms,
          updated_at = CURRENT_TIMESTAMP
      `).run(this.hubId, nowMs + this.leaseTtlMs);
      db.exec('COMMIT');
      return true;
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  releaseLease() {
    try {
      this.registry.db.prepare("DELETE FROM fleet_hub_leases WHERE lease_key='reconciler' AND holder_id=?").run(this.hubId);
    } catch {
      // Ignore if DB is already closed or unlinked during teardown.
    }
  }

  reconcileTick({ now = this.nowFn() } = {}) {
    const nowDate = now instanceof Date ? now : new Date(Date.parse(now));
    const nowMs = nowDate.getTime();
    if (!this.acquireLease(nowMs)) {
      return { skipped: true, reason: 'lease_held_by_peer', hubId: this.hubId };
    }

    const summary = {
      skipped: false,
      hubId: this.hubId,
      at: nowDate.toISOString(),
      staleInstallations: [],
      expiredChangeRequests: [],
      advancedWaves: [],
      autoPromotedReleases: [],
    };

    // 1. Stale Spoke Detection
    const installations = this.registry.status();
    const staleSet = new Set();
    for (const inst of installations) {
      const timeoutSec = inst.heartbeatTimeoutSeconds ?? this.defaultHeartbeatTimeoutSeconds;
      if (!timeoutSec || timeoutSec <= 0 || !inst.lastReportedAt) continue;
      const ageSec = (nowMs - Date.parse(inst.lastReportedAt)) / 1000;
      if (ageSec > timeoutSec) {
        staleSet.add(inst.installationId);
        summary.staleInstallations.push({
          installationId: inst.installationId,
          customer: inst.customer,
          lastReportedAt: inst.lastReportedAt,
          ageSeconds: Math.round(ageSec),
          timeoutSeconds: timeoutSec,
        });
        this.registry.recordStaleObservation(inst.installationId, Math.round(ageSec), timeoutSec);
      }
    }

    // 2. Expire overdue pending Change Requests
    summary.expiredChangeRequests = this.registry.expirePendingChangeRequests(nowDate);

    // 3. Advance active waves (and halt any rolling wave whose active target went stale)
    const activeWaves = [
      ...this.registry.listWaves({ state: 'pending' }),
      ...this.registry.listWaves({ state: 'rolling' }),
      ...this.registry.listWaves({ state: 'soaking' }),
    ];
    for (const wave of activeWaves) {
      const staleActiveTarget = wave.targets.find(
        t => t.batchIndex === wave.currentBatch && ['rolling', 'soaking'].includes(t.state) && staleSet.has(t.installationId),
      );
      if (staleActiveTarget) {
        const halted = this.registry.haltWave(wave.id, `stale_spoke:${staleActiveTarget.installationId}`);
        summary.advancedWaves.push({ id: wave.id, state: halted.state, haltReason: halted.haltReason });
        continue;
      }
      const next = this.registry.tickWave(wave.id, { now: nowDate });
      summary.advancedWaves.push({ id: wave.id, state: next.state, currentBatch: next.currentBatch });
    }

    // 4. Evaluate Release Channel Auto-Promotion Rules
    const rules = this.registry.listChannelRules({ enabledOnly: true });
    const allReleases = this.registry.listReleases();
    for (const rule of rules) {
      const candidates = allReleases.filter(
        r => r.solution === rule.solution && r.channel === rule.fromChannel && !r.recalled,
      );
      for (const rel of candidates) {
        const healthyOnChannel = installations.filter(inst => {
          if (inst.desired.solution !== rule.solution || inst.channel !== rule.fromChannel) return false;
          if (inst.paused || staleSet.has(inst.installationId)) return false;
          if (inst.actual?.archiveDigest !== rel.archiveDigest || inst.healthStatus !== 'healthy') return false;
          const verifiedAt = inst.lastVerifiedAt ?? inst.lastReportedAt;
          if (!verifiedAt) return false;
          // Check earliest continuous healthy report for this archive digest on this installation
          const healthySinceMs = this.registry.getContinuousHealthySinceMs(inst.installationId, rel.archiveDigest);
          if (!healthySinceMs) return false;
          return (nowMs - healthySinceMs) / 1000 >= rule.soakSeconds;
        });
        if (healthyOnChannel.length >= rule.minHealthyInstallations) {
          const promoted = this.registry.promoteReleaseChannel(rel.archiveDigest, rule.toChannel, {
            reason: `auto_promoted_by_rule:${rule.id} (${healthyOnChannel.length} healthy on ${rule.fromChannel} for >=${rule.soakSeconds}s)`,
          });
          summary.autoPromotedReleases.push({
            ruleId: rule.id,
            solution: rel.solution,
            solutionVersion: rel.solutionVersion,
            archiveDigest: rel.archiveDigest,
            fromChannel: rule.fromChannel,
            toChannel: promoted.channel,
          });
        }
      }
    }

    return summary;
  }

  start(intervalMs = 15_000) {
    if (this._timer) return;
    this._timer = setInterval(() => {
      try {
        this.reconcileTick();
      } catch {
        // Reconciler errors are non-fatal to the Hub process; next tick retries.
      }
    }, Math.max(250, intervalMs));
    this._timer.unref?.();
  }

  stop() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
    this.releaseLease();
  }
}
