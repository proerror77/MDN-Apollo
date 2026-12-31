// Autonomous Hub Reconciler Loop for MDN Apollo (v0.10.0).
// Lease-fenced leader execution with re-entrancy protection (`inFlight` mutex) across 5 passes:
// 1. Stale/silent spoke detection (halts rolling waves waiting on vanished targets)
// 2. Pending Change Request TTL expiration
// 3. Active autonomous wave advancement (canary soak & batch promotion / auto-halt)
// 4. Release Channel auto-promotion rules (dev -> rc -> release after healthy soak & optional pinned business gate)
// 5. Autonomous Channel Auto-Planning for autoTrackChannel installations & entities
import { randomUUID } from 'node:crypto';
import { missingPrometheusMetrics, queryPrometheusMetrics } from './canary-slo.mjs';
import {
  ADDON_PRODUCT_KINDS,
  CHANNEL_ORDER,
  installedReleaseDigest,
  evaluateCompatibility,
  freezeTargetFromEntry,
} from './fleet-store.mjs';
import {
  isFreezeActiveFor,
  isWithinMaintenanceWindow,
  isWithinSuppressionWindow,
} from './governance.mjs';
import { PromotionBlocked } from './platform-baseline.mjs';
import { compareSemver, parseSemver } from './semver.mjs';
import { defaultMigrationMode, TargetUnavailable } from './solver.mjs';

// Exhausting the search budget does not establish that a candidate is infeasible.
const planningRefusals = new Set(['SOLVER_CONFLICT', 'SOLVER_CYCLE', 'SOLVER_MIGRATION_BLOCKED']);

function failureDetails(error) {
  const errorName = typeof error?.name === 'string' && /^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(error.name) ? error.name : 'Error';
  const message = typeof error?.message === 'string' ? error.message : '';
  // Drop the whole message for URLs, connection parameters, credentials and
  // quoted payloads. Never serialize the error, its cause or the request.
  const sensitive = /[:=@'"\r\n]|password|passwd|secret|token|bearer|authorization|basic\s|api[_ -]?key|private key/i;
  return { errorName, message: !message || sensitive.test(message) ? '[redacted]' : message.slice(0, 512) };
}

class LeaseLost extends Error {
  constructor() { super('Reconciler lease lost'); }
}

export class ApolloReconciler {
  constructor({
    registry,
    hubId = `hub-${randomUUID().slice(0, 8)}`,
    leaseTtlMs = 30_000,
    defaultHeartbeatTimeoutSeconds = 0,
    allowLoopbackWebhooks = false,
    nowFn = () => new Date(),
  }) {
    this.registry = registry;
    this.hubId = hubId;
    this.leaseTtlMs = leaseTtlMs;
    this.defaultHeartbeatTimeoutSeconds = defaultHeartbeatTimeoutSeconds;
    this.allowLoopbackWebhooks = Boolean(allowLoopbackWebhooks);
    this.nowFn = nowFn;
    this._timer = null;
    this._holder = null;
    this._inFlight = null;
    this.metrics = { ticks: { ok: 0, skipped: 0, error: 0 }, consecutiveFailures: 0, lastSuccessTimestampSeconds: 0 };
  }

  get inFlight() {
    return Boolean(this._inFlight);
  }

  async acquireLease(nowMs) {
    // A hub name can be reused after a restart. Rotate on every successful
    // acquisition so a delayed write cannot ride a later tick's lease.
    const holder = `${this.hubId}:${randomUUID()}`;
    const acquired = await this.registry.acquireReconcilerLease(holder, this.leaseTtlMs, nowMs, this._holder);
    if (acquired) this._holder = holder;
    return acquired;
  }

  async releaseLease() {
    try {
      const holder = this._holder;
      this._holder = null;
      if (holder) await this.registry.releaseReconcilerLease(holder);
    } catch {
      // Ignore if DB is already closed or unlinked during teardown.
    }
  }

  async reconcileTick({ now } = {}) {
    if (this._inFlight) {
      this.metrics.ticks.skipped++;
      return { skipped: true, reason: 'tick_in_flight', hubId: this.hubId };
    }
    const failures = [];
    this._inFlight = this._executeReconcileTick({ now, failures });
    try {
      const result = await this._inFlight;
      if (!failures.length) {
        if (result.skipped) {
          this.metrics.ticks.skipped++;
        } else {
          this.metrics.lastSuccessTimestampSeconds = this.nowFn().getTime() / 1000;
          this.metrics.ticks.ok++;
          this.metrics.consecutiveFailures = 0;
        }
      }
      return result;
    } catch (error) {
      failures.push(failureDetails(error));
      throw error;
    } finally {
      this._inFlight = null;
      if (failures.length) {
        this.metrics.ticks.error++;
        const consecutiveFailures = ++this.metrics.consecutiveFailures;
        for (const failure of failures) {
          console.error(JSON.stringify({ event: 'reconciler_failure', hubId: this.hubId, ...failure, consecutiveFailures }));
        }
      }
    }
  }

  async _executeReconcileTick({ now = this.nowFn(), failures }) {
    const nowDate = now instanceof Date ? now : new Date(Date.parse(now));
    const nowMs = nowDate.getTime();
    // The operator-supplied evaluation timestamp must never control leadership.
    const started = this.nowFn().getTime();
    if (!(await this.acquireLease(started))) {
      return { skipped: true, reason: 'lease_held_by_peer', hubId: this.hubId };
    }

    const holder = this._holder;
    let expires = started + this.leaseTtlMs;
    let active = true;
    const lease = {
      holder,
      check: () => {
        if (!active || !(this.nowFn().getTime() < expires)) throw new LeaseLost();
        return lease;
      },
      assertCurrent: row => {
        lease.check();
        if (row?.holder_id !== holder || !(this.nowFn().getTime() < Number(row.expires_at_ms))) throw new LeaseLost();
      },
    };
    let renewal;
    const timer = setInterval(() => {
      if (renewal || !active) return;
      const time = this.nowFn().getTime();
      if (time >= expires) { active = false; return; }
      const until = time + this.leaseTtlMs;
      renewal = Promise.resolve().then(() => this.registry.renewReconcilerLease(lease, time, until))
        .then(ok => { if (ok) expires = until; else active = false; })
        .catch(() => { active = false; })
        .finally(() => { renewal = null; });
    }, Math.max(1, Math.floor(this.leaseTtlMs / 3)));
    timer.unref();
    try {
      const result = await this._runPasses(nowDate, nowMs, lease.check, failures);
      lease.check();
      return result;
    } catch (error) {
      if (error instanceof LeaseLost) return { skipped: true, reason: 'lease_lost', hubId: this.hubId };
      throw error;
    } finally {
      clearInterval(timer);
      active = false;
      await renewal;
    }
  }

  async _runPasses(nowDate, nowMs, fence, failures) {
    const summary = {
      skipped: false,
      hubId: this.hubId,
      at: nowDate.toISOString(),
      staleInstallations: [],
      expiredChangeRequests: [],
      advancedWaves: [],
      prometheusFailures: [],
      planningFailures: [],
      autoPromotedReleases: [],
      blockedPromotions: [],
      autoPlannedUpgrades: [],
      autoCreatedChangeRequests: [],
    };
    const recordFailure = (entries, context, error) => {
      const failure = { ...context, ...failureDetails(error) };
      entries.push(failure);
      failures.push(failure);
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
        await this.registry.recordStaleObservation(inst.installationId, Math.round(ageSec), timeoutSec, fence());
      }
    }

    // 2. Expire overdue pending Change Requests
    summary.expiredChangeRequests = await this.registry.expirePendingChangeRequests(nowDate, fence());

    // 3. Advance active waves (and halt any rolling wave whose active target went stale)
    const activeWaves = await this.registry.listWaves({ states: ['pending', 'rolling', 'soaking'] });
    for (const wave of activeWaves) {
      const staleActiveTarget = wave.targets.find(
        t => t.batchIndex === wave.currentBatch && ['rolling', 'soaking'].includes(t.state) && staleSet.has(t.installationId),
      );
      if (staleActiveTarget) {
        const halted = await this.registry.haltWave(wave.id, `stale_spoke:${staleActiveTarget.installationId}`, {}, fence());
        summary.advancedWaves.push({ id: wave.id, state: halted.state, haltReason: halted.haltReason });
        continue;
      }
      let prometheusMetrics = null;
      if (wave.sloPolicy?.prometheusUrl && wave.sloPolicy?.promqlQueries) {
        try {
          prometheusMetrics = await queryPrometheusMetrics(
            wave.sloPolicy.prometheusUrl,
            wave.sloPolicy.promqlQueries,
            { allowLoopback: this.allowLoopbackWebhooks || Boolean(this.registry?.allowLoopbackWebhooks) },
          );
        } catch (error) {
          prometheusMetrics = error.partialMetrics ?? null;
          recordFailure(summary.prometheusFailures, { waveId: wave.id }, error);
        }
      }
      const next = await this.registry.tickWave(wave.id, { now: nowDate, prometheusMetrics }, fence());
      if (next.state !== 'halted' && missingPrometheusMetrics(wave.sloPolicy, prometheusMetrics)) continue;
      summary.advancedWaves.push({ id: wave.id, state: next.state, currentBatch: next.currentBatch });
    }

    // 4. Evaluate Release Channel Auto-Promotion Rules (with optional pinned business acceptance gate)
    const rules = await this.registry.listChannelRules({ enabledOnly: true });
    let allReleases = (rules.length > 0 || installations.some(i => i.autoTrackChannel || (i.entities ?? []).some(e => e.autoTrackChannel)))
      ? await this.registry.listReleases()
      : [];
    for (const rule of rules) {
      const candidates = allReleases.filter(
        r => r.solution === rule.solution && r.channel === rule.fromChannel && !r.recalled,
      );
      for (const rel of candidates) {
        const healthyOnChannel = [];
        for (const inst of installations) {
          const targeted = ADDON_PRODUCT_KINDS.has(rel.kind)
            ? inst.desired.archiveDigest === rel.archiveDigest
            : inst.desired.solution === rule.solution;
          if (!targeted || inst.channel !== rule.fromChannel) continue;
          if (inst.paused || staleSet.has(inst.installationId)) continue;
          if (installedReleaseDigest(inst.actual, rel) !== rel.archiveDigest || inst.healthStatus !== 'healthy' ||
              inst.drift === 'recalled') continue;
          if (!inst.lastVerifiedAt) continue;
          const healthySinceMs = await this.registry.getContinuousHealthySinceMs(inst.installationId, rel.archiveDigest);
          if (!healthySinceMs) continue;
          if ((nowMs - healthySinceMs) / 1000 >= rule.soakSeconds) {
            healthyOnChannel.push(inst);
          }
        }
        if (healthyOnChannel.length >= rule.minHealthyInstallations) {
          let promoted;
          try {
            promoted = await this.registry.promoteReleaseChannel(rel.archiveDigest, rule.toChannel, {
              autoRule: rule,
              actor: 'reconciler',
              reason: `auto_promoted_by_rule:${rule.id} (${healthyOnChannel.length} healthy on ${rule.fromChannel} for >=${rule.soakSeconds}s)`,
            }, fence());
          } catch (error) {
            if (!(error instanceof PromotionBlocked)) throw error;
            summary.blockedPromotions.push({
              ruleId: rule.id,
              archiveDigest: rel.archiveDigest,
              reason: error.message,
            });
            continue;
          }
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

    // 5. Autonomous Channel Auto-Planning for installations & entities with autoTrackChannel=true
    const autoTrackTargets = installations.filter(
      inst => inst.autoTrackChannel || (inst.entities ?? []).some(e => e.autoTrackChannel),
    );
    if (autoTrackTargets.length > 0) {
      if (summary.autoPromotedReleases.length > 0) {
        allReleases = await this.registry.listReleases();
      }
      const activeFreezes = await this.registry.listFreezes();
      const activeRecalls = new Set((await this.registry.listRecalls()).map(r => r.archiveDigest));
      const compatCtx = { apolloVersion: this.registry.apolloVersion };

      const planTarget = async ({ inst, product, subscribedChannel, currentDesiredVer, currentDesiredDigest, currentActualVer, entity = null }) => {
        const minRank = CHANNEL_ORDER[subscribedChannel] ?? 0;
        const baselineVer = parseSemver(currentDesiredVer ?? '') ?? parseSemver(currentActualVer ?? '');

        const candidates = [];
        for (const r of allReleases) {
          if (r.solution !== product) continue;
          if (r.recalled || activeRecalls.has(r.archiveDigest)) continue;
          if ((CHANNEL_ORDER[r.channel] ?? 0) < minRank) continue;
          if (this.registry.requireSignature && !r.signed) continue;
          if (r.signature?.signature?.keyId && (await this.registry._isPublisherKeyRevoked(r.signature.signature.keyId))) {
            continue;
          }
          const sv = parseSemver(r.solutionVersion);
          if (!sv) continue;
          if (r.archiveDigest === currentDesiredDigest) continue;
          if (!entity && inst.failedTargetDigest && r.archiveDigest === inst.failedTargetDigest) continue;
          if (baselineVer && compareSemver(sv, baselineVer) <= 0) continue;
          candidates.push(r);
        }
        candidates.sort((a, b) => {
          const sem = compareSemver(b.solutionVersion, a.solutionVersion);
          if (sem !== 0) return sem;
          const chDiff = (CHANNEL_ORDER[b.channel] ?? 0) - (CHANNEL_ORDER[a.channel] ?? 0);
          if (chDiff !== 0) return chDiff;
          return String(a.archiveDigest).localeCompare(String(b.archiveDigest));
        });

        for (const cand of candidates) {
          let solved;
          try {
            solved = await this.registry.solvePlan(inst.installationId, {
              targetProduct: product,
              targetDigest: cand.archiveDigest,
              channel: subscribedChannel,
            });
          } catch (error) {
            if (error instanceof LeaseLost) throw error;
            fence();
            if (error instanceof TargetUnavailable || planningRefusals.has(error?.code)) continue;
            // Feasibility is unknown. Leave this target unchanged and plan the next one.
            recordFailure(summary.planningFailures, {
              installationId: inst.installationId,
              ...(entity ? { entityId: entity.entityId } : {}),
            }, error);
            return;
          }
          // Verify runtime compatibility (foundry/agents/node/postgres/apollo) across the solved plan.
          const plannedVersions = new Map();
          let compatOk = true;
          const stepsToCheck = solved.steps.length > 0
            ? solved.steps
            : [{ product: cand.solution, kind: cand.kind ?? 'solution', toVersion: cand.solutionVersion, archiveDigest: cand.archiveDigest }];
          for (const step of stepsToCheck) {
            const stepRel = allReleases.find(r => r.archiveDigest === step.archiveDigest) ?? cand;
            // Temporarily omit minFromVersion here because solvePlan already validated/stepped minFromVersion per hop.
            const stepRelNoMin = stepRel.migration
              ? { ...stepRel, migration: { ...stepRel.migration, minFromVersion: undefined } }
              : stepRel;
            const entryForCompat = {
              ...inst,
              channel: subscribedChannel,
              desired: { ...inst.desired, solution: stepRel.solution },
            };
            const err = evaluateCompatibility(entryForCompat, stepRelNoMin, plannedVersions, compatCtx);
            if (err) {
              compatOk = false;
              break;
            }
            plannedVersions.set(step.product, step.toVersion);
            if ((stepRel.kind ?? step.kind) === 'agent') {
              plannedVersions.set('__kind:agent__', step.toVersion);
            }
          }
          if (!compatOk) continue;

          // Respect optional pinned business gate on the installation.
          if (inst.businessGate && typeof this.registry.verifyInstallationBusinessGate === 'function') {
            try {
              await this.registry.verifyInstallationBusinessGate(inst.installationId, cand, { now: nowDate });
            } catch (error) {
              if (error instanceof PromotionBlocked) continue;
              throw error;
            }
          }

          const migrationMode = solved.requiresMaintenanceWindow
            ? 'maintenance'
            : (cand.migration?.mode ?? defaultMigrationMode(cand.kind ?? 'solution'));

          // Respect suppression windows & maintenance windows.
          if (Array.isArray(inst.suppressionWindows) && inst.suppressionWindows.length > 0) {
            const hitSup = inst.suppressionWindows.find(sw =>
              (sw.enforceForAll !== false || migrationMode === 'maintenance') && isWithinSuppressionWindow(sw, nowDate),
            );
            if (hitSup) return;
          }
          if (inst.maintenanceWindow) {
            const mustCheckWindow = Boolean(inst.maintenanceWindow.enforceForAll || migrationMode === 'maintenance');
            if (mustCheckWindow && !isWithinMaintenanceWindow(inst.maintenanceWindow, nowDate)) {
              return;
            }
          }

          if (inst.requireApproval) {
            const existingCrs = await this.registry.listChangeRequests({ installationId: inst.installationId });
            const matchingApproved = existingCrs.find(
              cr => cr.state === 'approved' && (cr.archiveDigest === cand.archiveDigest || (solved.planDigest && cr.planDigest === solved.planDigest)),
            );
            if (!matchingApproved) {
              const matchingPending = existingCrs.find(
                cr => cr.state === 'pending' && (cr.archiveDigest === cand.archiveDigest || (solved.planDigest && cr.planDigest === solved.planDigest)),
              );
              if (matchingPending) return;
              const createdCr = await this.registry.createChangeRequest({
                installationId: inst.installationId,
                solution: cand.solution,
                archiveDigest: cand.archiveDigest,
                planDigest: solved.planDigest ?? null,
                reason: `auto_track_channel:${subscribedChannel} (${cand.solution}@${cand.solutionVersion})`,
                requestedBy: 'reconciler',
              }, fence());
              summary.autoCreatedChangeRequests.push({
                changeRequestId: createdCr.id,
                installationId: inst.installationId,
                ...(entity ? { entityId: entity.entityId } : {}),
                product: cand.solution,
                version: cand.solutionVersion,
                archiveDigest: cand.archiveDigest,
                channel: subscribedChannel,
              });
              return;
            }
          }

          if (entity) {
            await this.registry.upsertEntity(inst.installationId, {
              entityId: entity.entityId,
              product: entity.product,
              kind: entity.kind,
              channel: entity.channel,
              desiredVersion: cand.solutionVersion,
              desiredDigest: cand.archiveDigest,
              configOverrides: entity.configOverrides,
              ...(entity.configOverrides ? {} : { configDigest: entity.configDigest }),
              autoTrackChannel: true,
            }, { actor: 'reconciler' }, fence());
          } else {
            await this.registry.setDesired({
              installationId: inst.installationId,
              desiredSolutionVersion: cand.solutionVersion,
              desiredArchiveDigest: cand.archiveDigest,
              actor: 'reconciler',
            }, fence());
          }
          summary.autoPlannedUpgrades.push({
            installationId: inst.installationId,
            ...(entity ? { entityId: entity.entityId } : {}),
            product: cand.solution,
            fromVersion: currentDesiredVer ?? currentActualVer ?? null,
            toVersion: cand.solutionVersion,
            archiveDigest: cand.archiveDigest,
            channel: subscribedChannel,
          });
          return;
        }
      };

      for (const inst of autoTrackTargets) {
        if (inst.paused || staleSet.has(inst.installationId) || inst.blockedReason || inst.drift === 'recalled') {
          continue;
        }
        if (activeFreezes.some(f => isFreezeActiveFor(f, { installationId: inst.installationId, customer: inst.customer }, nowDate))) {
          continue;
        }
        if (inst.autoTrackChannel) {
          const baseFreezeTarget = freezeTargetFromEntry(inst, { product: inst.desired.solution, channel: inst.channel });
          if (!activeFreezes.some(f => isFreezeActiveFor(f, baseFreezeTarget, nowDate))) {
            await planTarget({
              inst,
              product: inst.desired.solution,
              subscribedChannel: inst.channel,
              currentDesiredVer: inst.desired.solutionVersion,
              currentDesiredDigest: inst.desired.archiveDigest,
              currentActualVer: inst.actual?.solutionVersion ?? null,
            });
          }
        }
        for (const entity of inst.entities ?? []) {
          if (!entity.autoTrackChannel) continue;
          const entityFreezeTarget = freezeTargetFromEntry(inst, { product: entity.product, channel: entity.channel });
          if (activeFreezes.some(f => isFreezeActiveFor(f, entityFreezeTarget, nowDate))) {
            continue;
          }
          await planTarget({
            inst,
            product: entity.product,
            subscribedChannel: entity.channel,
            currentDesiredVer: entity.desiredVersion,
            currentDesiredDigest: entity.desiredDigest,
            currentActualVer: inst.components?.[entity.product]?.version ?? inst.actual?.components?.[entity.product]?.version ?? null,
            entity,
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
        // reconcileTick already counted and logged this failure. Retry on the next interval.
      });
    }, Math.max(50, intervalMs));
    this._timer.unref?.();
  }

  async stop() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
    if (this._inFlight) {
      try {
        await this._inFlight;
      } catch {
        // Ignore in-flight tick failure during teardown.
      }
    }
    await this.releaseLease();
  }
}
