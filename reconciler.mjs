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

  async acquireLease(nowMs) {
    return await this.registry.acquireReconcilerLease(this.hubId, this.leaseTtlMs, nowMs);
  }

  async releaseLease() {
    try {
      await this.registry.releaseReconcilerLease(this.hubId);
    } catch {
      // Ignore if DB is already closed or unlinked during teardown.
    }
  }

  async reconcileTick({ now = this.nowFn() } = {}) {
    const nowDate = now instanceof Date ? now : new Date(Date.parse(now));
    const nowMs = nowDate.getTime();
    if (!(await this.acquireLease(nowMs))) {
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
    const installations = await this.registry.status();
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
        await this.registry.recordStaleObservation(inst.installationId, Math.round(ageSec), timeoutSec);
      }
    }

    // 2. Expire overdue pending Change Requests
    summary.expiredChangeRequests = await this.registry.expirePendingChangeRequests(nowDate);

    // 3. Advance active waves (and halt any rolling wave whose active target went stale)
    const activeWaves = [
      ...(await this.registry.listWaves({ state: 'pending' })),
      ...(await this.registry.listWaves({ state: 'rolling' })),
      ...(await this.registry.listWaves({ state: 'soaking' })),
    ];
    for (const wave of activeWaves) {
      const staleActiveTarget = wave.targets.find(
        t => t.batchIndex === wave.currentBatch && ['rolling', 'soaking'].includes(t.state) && staleSet.has(t.installationId),
      );
      if (staleActiveTarget) {
        const halted = await this.registry.haltWave(wave.id, `stale_spoke:${staleActiveTarget.installationId}`);
        summary.advancedWaves.push({ id: wave.id, state: halted.state, haltReason: halted.haltReason });
        continue;
      }
      const next = await this.registry.tickWave(wave.id, { now: nowDate });
      summary.advancedWaves.push({ id: wave.id, state: next.state, currentBatch: next.currentBatch });
    }

    // 4. Evaluate Release Channel Auto-Promotion Rules
    const rules = await this.registry.listChannelRules({ enabledOnly: true });
    const allReleases = await this.registry.listReleases();
    for (const rule of rules) {
      const candidates = allReleases.filter(
        r => r.solution === rule.solution && r.channel === rule.fromChannel && !r.recalled,
      );
      for (const rel of candidates) {
        const healthyOnChannel = [];
        for (const inst of installations) {
          if (inst.desired.solution !== rule.solution || inst.channel !== rule.fromChannel) continue;
          if (inst.paused || staleSet.has(inst.installationId)) continue;
          if (inst.actual?.archiveDigest !== rel.archiveDigest || inst.healthStatus !== 'healthy') continue;
          const verifiedAt = inst.lastVerifiedAt ?? inst.lastReportedAt;
          if (!verifiedAt) continue;
          // Check earliest continuous healthy report for this archive digest on this installation
          const healthySinceMs = await this.registry.getContinuousHealthySinceMs(inst.installationId, rel.archiveDigest);
          if (!healthySinceMs) continue;
          if ((nowMs - healthySinceMs) / 1000 >= rule.soakSeconds) {
            healthyOnChannel.push(inst);
          }
        }
        if (healthyOnChannel.length >= rule.minHealthyInstallations) {
          const promoted = await this.registry.promoteReleaseChannel(rel.archiveDigest, rule.toChannel, {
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
      void this.reconcileTick().catch(() => {
        // Reconciler errors are non-fatal to the Hub process; next tick retries.
      });
    }, Math.max(250, intervalMs));
    this._timer.unref?.();
  }

  async stop() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
    await this.releaseLease();
  }
}
