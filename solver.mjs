// Multi-component product dependency graph & bounded backtracking constraint solver for MDN Apollo.
// Supports engine, solution, agent, overlay, function (WASM), agent-pack, and bundle products.
import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { canonicalJson } from './fleet-report.mjs';
import { compareSemver, parseSemver, satisfiesRange } from './semver.mjs';
import { defaultMigrationMode } from './signing.mjs';

export { defaultMigrationMode };

export const PRODUCT_KIND_ORDER = [
  'engine',
  'solution',
  'agent',
  'overlay',
  'function',
  'agent-pack',
  'bundle',
];
export const PRODUCT_KINDS = new Set(PRODUCT_KIND_ORDER);
export const DEFAULT_MAX_SOLVER_STEPS = 10000;
export class TargetUnavailable extends Error {}
const KIND_RANK = Object.fromEntries(PRODUCT_KIND_ORDER.map((kind, idx) => [kind, idx]));
const CHANNEL_RANK = { dev: 0, rc: 1, release: 2 };

// An explicit step may tighten a catalog release's migration policy.
export function stepMigrationMode(step, release) {
  const fallback = defaultMigrationMode(release?.kind ?? step.kind);
  if (!release) return step.migrationMode ?? fallback;
  if (step.migrationMode === 'maintenance') return 'maintenance';
  return release.migration?.mode ?? fallback;
}

export function computePlanDigest(steps) {
  return createHash('sha256')
    .update(
      canonicalJson(
        steps.map(s => {
          const kind = s.kind ?? 'solution';
          return {
            order: s.order,
            product: s.product,
            kind,
            toVersion: s.toVersion,
            archiveDigest: s.archiveDigest,
            ...(s.ociImage ? { ociImage: s.ociImage } : {}),
            ...(s.evolve_provenance ? { evolve_provenance: s.evolve_provenance } : {}),
            migrationMode: s.migrationMode ?? defaultMigrationMode(kind),
          };
        }),
      ),
      'utf8',
    )
    .digest('hex');
}

function compareCandidatesDesc(a, b) {
  const sem = compareSemver(b.solutionVersion, a.solutionVersion);
  if (sem !== 0) return sem;
  const chDiff = (CHANNEL_RANK[b.channel] ?? 0) - (CHANNEL_RANK[a.channel] ?? 0);
  if (chDiff !== 0) return chDiff;
  return String(a.archiveDigest ?? '').localeCompare(String(b.archiveDigest ?? ''));
}

function getEligibleCandidates(product, ranges, catalog, minRank, recalls) {
  return catalog
    .filter(r =>
      r.solution === product &&
      !r.recalled &&
      !recalls.has(r.archiveDigest) &&
      (CHANNEL_RANK[r.channel] ?? 0) >= minRank &&
      parseSemver(r.solutionVersion) !== null &&
      ranges.every(rng => satisfiesRange(r.solutionVersion, rng)),
    )
    .sort(compareCandidatesDesc);
}

function detectAssignmentCycle(assignment, rootProduct) {
  const WHITE = 0;
  const GRAY = 1;
  const BLACK = 2;
  const color = new Map();
  const stack = [];

  const dfs = (product) => {
    color.set(product, GRAY);
    stack.push(product);
    const cand = assignment.get(product);
    const deps = cand ? Object.keys(cand.dependencies ?? {}).sort() : [];
    for (const dep of deps) {
      if (!assignment.has(dep)) continue;
      const st = color.get(dep) ?? WHITE;
      if (st === GRAY) {
        const startIdx = stack.indexOf(dep);
        return [...stack.slice(startIdx), dep];
      }
      if (st === WHITE) {
        const found = dfs(dep);
        if (found) return found;
      }
    }
    stack.pop();
    color.set(product, BLACK);
    return null;
  };

  if (assignment.has(rootProduct)) {
    const cycle = dfs(rootProduct);
    if (cycle) return cycle;
  }
  for (const prod of [...assignment.keys()].sort()) {
    if ((color.get(prod) ?? WHITE) === WHITE) {
      const cycle = dfs(prod);
      if (cycle) return cycle;
    }
  }
  return null;
}

function computeActiveConstraints(assignment) {
  const active = new Map(); // depProduct -> Array<{ by, byProduct, byVersion, range }>
  for (const product of [...assignment.keys()].sort()) {
    const cand = assignment.get(product);
    if (!cand) continue;
    const deps = cand.dependencies ?? {};
    for (const depProduct of Object.keys(deps).sort()) {
      const range = deps[depProduct];
      if (!active.has(depProduct)) active.set(depProduct, []);
      active.get(depProduct).push({
        by: `${product}@${cand.solutionVersion}`,
        byProduct: product,
        byVersion: cand.solutionVersion,
        range,
      });
    }
  }
  return active;
}

function describeCandidateRejections(product, constraints, catalog, channel, minRank, recalls) {
  const allForProduct = catalog
    .filter(r => r.solution === product && parseSemver(r.solutionVersion) !== null)
    .sort(compareCandidatesDesc);

  if (allForProduct.length === 0) {
    return {
      recalled: false,
      summary: `no versions of ${product} exist in catalog`,
    };
  }

  let recalled = false;
  const details = allForProduct.slice(0, 6).map(r => {
    if (r.recalled || recalls.has(r.archiveDigest)) {
      recalled = true;
      return `${product}@${r.solutionVersion} (recalled)`;
    }
    if ((CHANNEL_RANK[r.channel] ?? 0) < minRank) {
      return `${product}@${r.solutionVersion} (channel ${r.channel} < ${channel})`;
    }
    const failing = constraints.filter(c => !satisfiesRange(r.solutionVersion, c.range));
    if (failing.length > 0) {
      const reasons = failing.map(c => `"${c.range}" from ${c.by}`).join(', ');
      return `${product}@${r.solutionVersion} fails ${reasons}`;
    }
    return `${product}@${r.solutionVersion} (excluded by transitive conflict)`;
  });

  return {
    recalled,
    summary: `available candidates: ${details.join('; ')}`,
  };
}

function formatConflictAttribution(conflict, catalog, channel, minRank, recalls) {
  const reqSummary = conflict.constraints
    .map(c => `${c.by} requires "${c.range}"`)
    .join(' AND ');
  const { summary, recalled } = describeCandidateRejections(
    conflict.product,
    conflict.constraints,
    catalog,
    channel,
    minRank,
    recalls,
  );
  const message = conflict.kind === 'assigned_conflict'
    ? `Dependency conflict for ${conflict.product} on ${channel} channel: ` +
      `${conflict.product}@${conflict.assignedVersion} conflicts with ${reqSummary} (${summary})`
    : `Unsatisfiable dependency conflict for ${conflict.product} on ${channel} channel: ` +
      `${reqSummary} (${summary})`;
  return { message, recalled };
}

/**
 * Resolves a topologically ordered multi-component upgrade plan from the release catalog
 * using deterministic, order-independent, bounded backtracking constraint resolution.
 * Independent stages are deterministically ordered:
 * engine -> solution -> agent -> overlay -> function -> agent-pack -> bundle.
 *
 * @param {object} params
 * @param {Record<string, { version: string, archiveDigest?: string }>} params.currentComponents
 * @param {Map<string, { reversible?: boolean }>} [params.uncertainProducts]
 * @param {string} params.targetProduct
 * @param {string} [params.targetVersion] - semver or range (defaults to '*')
 * @param {string} [params.targetDigest] - optional exact archiveDigest pin
 * @param {Array<object>} params.catalog - list of release objects from the fleet registry
 * @param {'dev'|'rc'|'release'} [params.channel='release']
 * @param {Set<string>} [params.recalls]
 * @param {number} [params.maxSteps=10000] - bounded backtracking step cap
 */
export function solveUpgradePlan({
  currentComponents = {},
  uncertainProducts = new Map(),
  entities = [],
  additionalTargets = [],
  targetProduct,
  targetVersion = '*',
  targetDigest = null,
  catalog = [],
  channel = 'release',
  recalls = new Set(),
  maxSteps = DEFAULT_MAX_SOLVER_STEPS,
}) {
  if (!targetProduct) throw new Error('targetProduct is required');
  const minRank = CHANNEL_RANK[channel];
  if (minRank === undefined) throw new Error(`Invalid channel: ${channel}`);
  if (!Number.isInteger(maxSteps) || maxSteps < 1) {
    throw new Error(`Invalid maxSteps: ${maxSteps}`);
  }

  let rootCandidates = [];
  if (targetDigest) {
    const exact = catalog.find(r => r.archiveDigest === targetDigest && r.solution === targetProduct) ?? null;
    if (!exact) throw new TargetUnavailable(`Target release ${targetProduct}@${targetDigest} not found in catalog`);
    if (exact.recalled || recalls.has(exact.archiveDigest)) {
      throw Object.assign(new TargetUnavailable(`Target release ${targetProduct}@${exact.solutionVersion} is recalled`), { recalled: true });
    }
    if ((CHANNEL_RANK[exact.channel] ?? 0) < minRank) {
      throw new TargetUnavailable(`Target release channel ${exact.channel} cannot promote to ${channel} channel`);
    }
    if (parseSemver(exact.solutionVersion) === null) {
      throw new Error(`Target release ${targetProduct}@${targetDigest} has invalid semantic version`);
    }
    rootCandidates = [exact];
  } else {
    rootCandidates = getEligibleCandidates(targetProduct, [targetVersion], catalog, minRank, recalls);
    if (rootCandidates.length === 0) {
      throw new Error(`No eligible ${channel}-channel release found for ${targetProduct} matching "${targetVersion}"`);
    }
  }

  // Resolve optional additional multi-entity targets to solve jointly alongside `targetProduct`.
  const pinnedTargetSpecs = new Map();
  if (Array.isArray(additionalTargets)) {
    for (const rawTarget of additionalTargets) {
      if (!rawTarget?.product) continue;
      const prod = rawTarget.product;
      const tChannel = rawTarget.channel ?? channel;
      const tMinRank = CHANNEL_RANK[tChannel];
      if (tMinRank === undefined) throw new Error(`Invalid target channel for ${prod}: ${tChannel}`);
      if (prod === targetProduct) {
        if (rawTarget.digest && targetDigest && rawTarget.digest !== targetDigest) {
          const err = new Error(`Conflicting target digests for ${prod}: ${targetDigest} vs ${rawTarget.digest}`);
          err.code = 'SOLVER_CONFLICT';
          throw err;
        }
        continue;
      }
      if (pinnedTargetSpecs.has(prod)) {
        const prev = pinnedTargetSpecs.get(prod);
        if (rawTarget.digest && prev.targetDigest && rawTarget.digest !== prev.targetDigest) {
          const err = new Error(`Conflicting entity target digests for ${prod}: ${prev.targetDigest} vs ${rawTarget.digest}`);
          err.code = 'SOLVER_CONFLICT';
          throw err;
        }
        continue;
      }
      let cands = [];
      if (rawTarget.digest) {
        const exact = catalog.find(r => r.archiveDigest === rawTarget.digest && r.solution === prod) ?? null;
        if (!exact) throw new Error(`Target release ${prod}@${rawTarget.digest} not found in catalog`);
        if (exact.recalled || recalls.has(exact.archiveDigest)) {
          throw Object.assign(new Error(`Target release ${prod}@${exact.solutionVersion} is recalled`), { recalled: true });
        }
        if ((CHANNEL_RANK[exact.channel] ?? 0) < tMinRank) {
          throw new Error(`Target release channel ${exact.channel} cannot promote to ${tChannel} channel`);
        }
        if (parseSemver(exact.solutionVersion) === null) {
          throw new Error(`Target release ${prod}@${rawTarget.digest} has invalid semantic version`);
        }
        cands = [exact];
      } else {
        const tVer = rawTarget.version ?? '*';
        cands = getEligibleCandidates(prod, [tVer], catalog, tMinRank, recalls);
        if (cands.length === 0) {
          throw new Error(`No eligible ${tChannel}-channel release found for ${prod} matching "${tVer}"`);
        }
      }
      pinnedTargetSpecs.set(prod, { candidates: cands, minRank: tMinRank, targetDigest: rawTarget.digest ?? null });
    }
  }

  // Build effective installed-component map including any co-located entity pins (if provided).
  const effectiveComponents = { ...currentComponents };
  if (Array.isArray(entities)) {
    for (const ent of entities) {
      if (!ent?.product || ent.product === targetProduct || pinnedTargetSpecs.has(ent.product)) continue;
      if (effectiveComponents[ent.product]?.version) continue;
      const entRel = ent.desiredDigest
        ? catalog.find(r => r.archiveDigest === ent.desiredDigest && r.solution === ent.product)
        : null;
      const entVer = ent.desiredVersion ?? entRel?.solutionVersion ?? null;
      if (entVer && parseSemver(entVer)) {
        effectiveComponents[ent.product] = {
          version: entVer,
          ...(ent.desiredDigest ? { archiveDigest: ent.desiredDigest } : {}),
          ...(entRel?.kind ? { kind: entRel.kind } : ent.kind ? { kind: ent.kind } : {}),
        };
      }
    }
  }

  // All installed sibling products (outside targetProduct) must remain mutually satisfied
  // so upgrading a shared dependency can never break a sibling product in the environment.
  const installedSiblings = Object.keys(effectiveComponents)
    .filter(p => p !== targetProduct && effectiveComponents[p]?.version && parseSemver(effectiveComponents[p].version))
    .sort();

  const migrationBlocks = [];
  const seenMigrationBlockKeys = new Set();
  function recordMigrationBlock(block) {
    const key = `${block.product}:${block.fromVersion}->${block.toVersion}:${block.minFromVersion}`;
    if (seenMigrationBlockKeys.has(key)) return;
    seenMigrationBlockKeys.add(key);
    migrationBlocks.push(block);
  }

  // Deterministic BFS finding the shortest valid stepped upgrade path for `product` from its
  // currently installed version to `cand`, honoring `migration.minFromVersion` on every hop.
  const upgradePathCache = new Map();
  function findUpgradePath(product, cand) {
    if (!cand || cand.__keepCurrent) return [];
    const cacheKey = `${product}:${cand.archiveDigest ?? cand.solutionVersion}`;
    if (upgradePathCache.has(cacheKey)) return upgradePathCache.get(cacheKey);

    const current = effectiveComponents[product] ?? null;
    if (current?.archiveDigest && current.archiveDigest === cand.archiveDigest) {
      upgradePathCache.set(cacheKey, []);
      return [];
    }
    if (!current?.archiveDigest && current?.version === cand.solutionVersion && !(product === targetProduct && targetDigest === cand.archiveDigest)) {
      upgradePathCache.set(cacheKey, []);
      return [];
    }

    const fromVer = current?.version && parseSemver(current.version) ? current.version : null;
    if (!fromVer || !cand.migration?.minFromVersion) {
      const direct = [cand];
      upgradePathCache.set(cacheKey, direct);
      return direct;
    }
    if (compareSemver(fromVer, cand.migration.minFromVersion) >= 0) {
      const direct = [cand];
      upgradePathCache.set(cacheKey, direct);
      return direct;
    }

    // Direct jump blocked by minFromVersion — search for shortest multi-hop stepping path
    // through intermediate non-recalled, channel-eligible catalog releases of `product`.
    const intermediates = catalog
      .filter(r =>
        r.solution === product &&
        !r.recalled &&
        !recalls.has(r.archiveDigest) &&
        (CHANNEL_RANK[r.channel] ?? 0) >= minRank &&
        parseSemver(r.solutionVersion) !== null &&
        compareSemver(r.solutionVersion, fromVer) > 0 &&
        compareSemver(r.solutionVersion, cand.solutionVersion) < 0,
      )
      .sort(compareCandidatesDesc);

    const queue = [{ version: fromVer, path: [] }];
    const visited = new Set();
    let explored = 0;
    let found = null;
    while (queue.length > 0 && explored < 512) {
      explored += 1;
      const { version, path } = queue.shift();
      if (compareSemver(version, cand.migration.minFromVersion) >= 0) {
        found = [...path, cand];
        break;
      }
      for (const mid of intermediates) {
        const midKey = mid.archiveDigest ?? `${mid.solution}@${mid.solutionVersion}`;
        if (visited.has(midKey)) continue;
        if (compareSemver(mid.solutionVersion, version) <= 0) continue;
        if (mid.migration?.minFromVersion && compareSemver(version, mid.migration.minFromVersion) < 0) continue;
        visited.add(midKey);
        queue.push({ version: mid.solutionVersion, path: [...path, mid] });
      }
    }

    if (!found) {
      recordMigrationBlock({
        product,
        fromVersion: fromVer,
        toVersion: cand.solutionVersion,
        minFromVersion: cand.migration.minFromVersion,
      });
    }
    upgradePathCache.set(cacheKey, found);
    return found;
  }

  function makeKeepCurrentCandidate(product, ranges) {
    if (product === targetProduct) return null;
    const current = effectiveComponents[product];
    if (!current?.version || !parseSemver(current.version)) return null;
    if (!ranges.every(rng => satisfiesRange(current.version, rng))) return null;

    let catalogEntry = null;
    if (current.archiveDigest) {
      if (recalls.has(current.archiveDigest)) return null;
      catalogEntry = catalog.find(r => r.solution === product && r.archiveDigest === current.archiveDigest) ?? null;
      if (catalogEntry && (catalogEntry.recalled === true || recalls.has(catalogEntry.archiveDigest))) {
        return null;
      }
    } else {
      const matching = catalog
        .filter(r => r.solution === product && r.solutionVersion === current.version)
        .sort(compareCandidatesDesc);
      if (matching.length > 0) {
        // Reject if any matching catalog entry at this version is recalled (fail-closed when digest unknown)
        if (matching.some(r => r.recalled === true || recalls.has(r.archiveDigest))) {
          return null;
        }
        catalogEntry = matching[0];
      }
    }

    const dependencies = current.dependencies ?? catalogEntry?.dependencies ?? {};
    return {
      __keepCurrent: true,
      solution: product,
      solutionVersion: current.version,
      archiveDigest: current.archiveDigest ?? catalogEntry?.archiveDigest ?? null,
      kind: current.kind ?? catalogEntry?.kind ?? 'solution',
      dependencies,
    };
  }

  let stepsUsed = 0;
  let budgetExceeded = false;
  const recordedConflicts = [];
  const seenConflictKeys = new Set();
  const cyclePaths = [];

  function recordConflict(conflict) {
    const sig = `${conflict.kind}:${conflict.product}:${conflict.constraints.map(c => `${c.by}=${c.range}`).join('|')}`;
    if (seenConflictKeys.has(sig)) return;
    seenConflictKeys.add(sig);
    recordedConflicts.push(conflict);
  }

  function backtrack(assignment) {
    stepsUsed += 1;
    if (stepsUsed > maxSteps) {
      budgetExceeded = true;
      return null;
    }

    const cycle = detectAssignmentCycle(assignment, targetProduct);
    if (cycle) {
      cyclePaths.push(cycle);
      return null;
    }

    const activeConstraints = computeActiveConstraints(assignment);

    // Verify every already-assigned product satisfies ALL currently active constraints.
    for (const product of [...assignment.keys()].sort()) {
      const cand = assignment.get(product);
      const reqs = activeConstraints.get(product);
      if (!reqs || reqs.length === 0) continue;
      const failing = reqs.find(c => !satisfiesRange(cand.solutionVersion, c.range));
      if (failing) {
        recordConflict({
          kind: 'assigned_conflict',
          depth: assignment.size,
          product,
          assignedVersion: cand.solutionVersion,
          constraints: reqs,
          failingConstraint: failing,
        });
        return null;
      }
    }

    // Identify all unassigned required products (from active constraints, additional targets,
    // AND installed environment siblings) in canonical sorted order.
    const requiredSet = new Set(activeConstraints.keys());
    for (const pinnedProd of pinnedTargetSpecs.keys()) requiredSet.add(pinnedProd);
    for (const sib of installedSiblings) requiredSet.add(sib);
    const unassigned = [...requiredSet]
      .filter(p => !assignment.has(p))
      .sort();

    if (unassigned.length === 0) {
      return new Map(assignment);
    }

    // Forward checking + deterministic Minimum Remaining Values (MRV) with lexicographical tie-break.
    let nextProduct = null;
    let nextCandidates = null;
    for (const product of unassigned) {
      const reqs = activeConstraints.get(product) ?? [];
      const ranges = reqs.map(c => c.range);
      const cands = [];
      const pinnedSpec = pinnedTargetSpecs.get(product) ?? null;
      if (pinnedSpec) {
        for (const cand of pinnedSpec.candidates) {
          if (!ranges.every(rng => satisfiesRange(cand.solutionVersion, rng))) continue;
          if (findUpgradePath(product, cand) !== null) {
            cands.push(cand);
          }
        }
      } else {
        const keep = makeKeepCurrentCandidate(product, ranges);
        if (keep) cands.push(keep);
        const eligible = getEligibleCandidates(product, ranges, catalog, minRank, recalls);
        for (const cand of eligible) {
          if (keep && (
            (keep.archiveDigest && cand.archiveDigest === keep.archiveDigest) ||
            (!keep.archiveDigest && cand.solutionVersion === keep.solutionVersion)
          )) {
            continue;
          }
          if (findUpgradePath(product, cand) !== null) {
            cands.push(cand);
          }
        }
      }

      if (cands.length === 0) {
        if (reqs.length > 0) {
          recordConflict({
            kind: 'unsatisfiable',
            depth: assignment.size,
            product,
            constraints: reqs,
          });
        }
        return null;
      }

      if (nextCandidates === null || cands.length < nextCandidates.length) {
        nextProduct = product;
        nextCandidates = cands;
      }
    }

    // Try candidates in deterministic highest-compatible-first order (with keep-current first for siblings),
    // synchronously rewinding on failure.
    for (const cand of nextCandidates) {
      assignment.set(nextProduct, cand);
      const solved = backtrack(assignment);
      if (solved !== null) {
        return solved;
      }
      assignment.delete(nextProduct);
      if (budgetExceeded) {
        return null;
      }
    }

    return null;
  }

  let solvedAssignment = null;
  let chosenRoot = null;
  for (const rootCand of rootCandidates) {
    if (findUpgradePath(targetProduct, rootCand) === null) {
      continue;
    }
    const initial = new Map([[targetProduct, rootCand]]);
    const result = backtrack(initial);
    if (result !== null) {
      solvedAssignment = result;
      chosenRoot = rootCand;
      break;
    }
    if (budgetExceeded) {
      break;
    }
  }

  if (!solvedAssignment) {
    if (budgetExceeded) {
      const primary = recordedConflicts.length > 0
        ? recordedConflicts.sort((a, b) => (b.constraints.length - a.constraints.length) || (b.depth - a.depth))[0]
        : null;
      const conflict = primary && formatConflictAttribution(primary, catalog, channel, minRank, recalls);
      const detail = conflict ? ` Last conflict: ${conflict.message}` : '';
      const err = new Error(
        `Dependency solver exceeded max backtracking steps (${maxSteps}) while resolving ${targetProduct} on ${channel} channel.${detail}`,
      );
      err.code = 'SOLVER_STEP_LIMIT';
      if (conflict?.recalled) err.recalled = true;
      err.maxSteps = maxSteps;
      err.conflicts = recordedConflicts;
      throw err;
    }

    if (recordedConflicts.length === 0 && cyclePaths.length > 0) {
      const err = new Error(`Cyclic product dependency detected: ${cyclePaths[0].join(' -> ')}`);
      err.code = 'SOLVER_CYCLE';
      err.cycle = cyclePaths[0];
      throw err;
    }

    if (recordedConflicts.length === 0 && migrationBlocks.length > 0) {
      const b = migrationBlocks[0];
      const err = new Error(
        `Migration step blocked for ${b.product}: current version ${b.fromVersion} is below migration.minFromVersion ${b.minFromVersion} (no valid stepped upgrade path to ${b.product}@${b.toVersion})`,
      );
      err.code = 'SOLVER_MIGRATION_BLOCKED';
      err.migrationBlocks = migrationBlocks;
      throw err;
    }

    // Sort conflicts so the most specific multi-constraint / deepest conflict leads the error message.
    const rankedConflicts = [...recordedConflicts].sort(
      (a, b) =>
        (b.constraints.length - a.constraints.length) ||
        (b.depth - a.depth) ||
        a.product.localeCompare(b.product),
    );
    const primary = rankedConflicts[0];
    const conflict = primary && formatConflictAttribution(primary, catalog, channel, minRank, recalls);
    const err = new Error(conflict?.message ?? `Unsatisfiable dependency graph for ${targetProduct} on ${channel} channel`);
    if (conflict?.recalled) err.recalled = true;
    err.code = 'SOLVER_CONFLICT';
    err.conflicts = rankedConflicts.map(c => ({
      product: c.product,
      kind: c.kind,
      ...(c.assignedVersion ? { assignedVersion: c.assignedVersion } : {}),
      constraints: c.constraints.map(x => ({ by: x.by, product: x.byProduct, version: x.byVersion, range: x.range })),
    }));
    throw err;
  }

  // Extract only catalog-backed releases (kept current components require no upgrade step).
  const chosen = new Map();
  for (const [product, cand] of solvedAssignment.entries()) {
    if (!cand.__keepCurrent) {
      chosen.set(product, cand);
    }
  }

  // Repeat only releases whose dependencies the search already checked.
  const repeats = new Set();
  if (uncertainProducts.size) {
    const needed = new Set([targetProduct]);
    for (const [product, cand] of solvedAssignment) {
      if (!uncertainProducts.has(product) || findUpgradePath(product, cand).length) needed.add(product);
    }
    for (const product of needed) {
      const cand = solvedAssignment.get(product);
      for (const dep of Object.keys(cand.dependencies ?? {})) needed.add(dep);
      const attempt = uncertainProducts.get(product);
      if (!attempt || (product !== targetProduct && attempt.reversible === false)) continue;
      if (findUpgradePath(product, cand).length) continue;
      const current = currentComponents[product];
      if (!cand.archiveDigest || cand.archiveDigest !== current?.archiveDigest) continue;
      const recorded = getEligibleCandidates(product, [], catalog, minRank, recalls)
        .find(r => r.archiveDigest === cand.archiveDigest);
      if (!recorded) continue;
      if (current.dependencies !== undefined && !isDeepStrictEqual(current.dependencies, recorded.dependencies ?? {})) continue;
      chosen.set(product, recorded);
      repeats.add(product);
    }
  }

  // Deterministic topological sort (Kahn's algorithm) breaking independent-branch ties strictly by
  // (PRODUCT_KIND_ORDER, productName) so output ordering is 100% input-order-independent.
  const indegree = new Map();
  const dependents = new Map();
  for (const product of chosen.keys()) {
    indegree.set(product, 0);
    dependents.set(product, new Set());
  }
  for (const [product, rel] of chosen.entries()) {
    for (const depProduct of Object.keys(rel.dependencies ?? {}).sort()) {
      if (chosen.has(depProduct) && !dependents.get(depProduct).has(product)) {
        dependents.get(depProduct).add(product);
        indegree.set(product, indegree.get(product) + 1);
      }
    }
  }

  const compareProducts = (a, b) => {
    const relA = chosen.get(a);
    const relB = chosen.get(b);
    const rankA = KIND_RANK[relA.kind ?? 'solution'] ?? 99;
    const rankB = KIND_RANK[relB.kind ?? 'solution'] ?? 99;
    if (rankA !== rankB) return rankA - rankB;
    return a.localeCompare(b);
  };

  const ready = [...chosen.keys()].filter(p => indegree.get(p) === 0).sort(compareProducts);
  const topoOrder = [];
  while (ready.length > 0) {
    const nextProduct = ready.shift();
    topoOrder.push(chosen.get(nextProduct));
    for (const depOfNext of [...dependents.get(nextProduct)].sort()) {
      const nextDeg = indegree.get(depOfNext) - 1;
      indegree.set(depOfNext, nextDeg);
      if (nextDeg === 0) {
        ready.push(depOfNext);
        ready.sort(compareProducts);
      }
    }
  }
  if (topoOrder.length !== chosen.size) {
    throw new Error('Cyclic product dependency detected');
  }

  // Emit ordered steps, expanding multi-hop migration paths (e.g. 1.0 -> 2.0 -> 3.0) when
  // direct jumps were blocked by migration.minFromVersion.
  const steps = [];
  for (const rel of topoOrder) {
    const hopPath = repeats.has(rel.solution) ? [rel] : findUpgradePath(rel.solution, rel);
    if (!hopPath || hopPath.length === 0) continue;
    let runningFromVer = effectiveComponents[rel.solution]?.version ?? null;
    for (const hop of hopPath) {
      const stepKind = hop.kind ?? 'solution';
      steps.push({
        order: steps.length + 1,
        product: hop.solution,
        kind: stepKind,
        fromVersion: runningFromVer,
        toVersion: hop.solutionVersion,
        archiveDigest: hop.archiveDigest,
        ...(hop.ociImage ? { ociImage: hop.ociImage } : {}),
        ...(hop.evolve_provenance ? { evolve_provenance: hop.evolve_provenance } : {}),
        channel: hop.channel,
        migrationMode: hop.migration?.mode ?? defaultMigrationMode(stepKind),
        reversible: hop.migration ? Boolean(hop.migration.reversible) : true,
        dependencies: hop.dependencies ?? {},
      });
      runningFromVer = hop.solutionVersion;
    }
  }

  const planDigest = computePlanDigest(steps);
  const resolved = {};
  for (const [prod, cand] of [...solvedAssignment.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    resolved[prod] = {
      product: prod,
      version: cand.solutionVersion,
      archiveDigest: cand.archiveDigest ?? null,
      kind: cand.kind ?? 'solution',
      channel: cand.channel ?? channel,
    };
  }

  return {
    target: {
      product: chosenRoot.solution,
      version: chosenRoot.solutionVersion,
      archiveDigest: chosenRoot.archiveDigest,
      kind: chosenRoot.kind ?? 'solution',
      ...(chosenRoot.ociImage ? { ociImage: chosenRoot.ociImage } : {}),
      ...(chosenRoot.evolve_provenance ? { evolve_provenance: chosenRoot.evolve_provenance } : {}),
    },
    channel,
    planDigest,
    upToDate: steps.length === 0,
    requiresMaintenanceWindow: steps.some(s => s.migrationMode === 'maintenance'),
    steps,
    resolved,
  };
}

/**
 * Convenience wrapper solving a joint multi-entity deployment plan across a base product and
 * all co-located entity targets simultaneously.
 */
export function solveJointEntityPlan({
  currentComponents = {},
  entities = [],
  baseTarget,
  targetOverrides = null,
  catalog = [],
  channel = 'release',
  recalls = new Set(),
  maxSteps = DEFAULT_MAX_SOLVER_STEPS,
}) {
  if (!baseTarget?.product) {
    throw new Error('solveJointEntityPlan requires baseTarget.product');
  }
  let effectiveBase = {
    product: baseTarget.product,
    version: baseTarget.version ?? '*',
    digest: baseTarget.digest ?? null,
    channel: baseTarget.channel ?? channel,
  };
  const targetsByProduct = new Map();
  for (const e of entities ?? []) {
    if (!e?.product || (!e.desiredDigest && !e.desiredVersion)) continue;
    targetsByProduct.set(e.product, {
      product: e.product,
      version: e.desiredVersion ?? '*',
      digest: e.desiredDigest ?? null,
      channel: e.channel ?? channel,
    });
  }
  if (Array.isArray(targetOverrides)) {
    for (const ov of targetOverrides) {
      if (!ov?.product) continue;
      if (ov.product === effectiveBase.product) {
        effectiveBase = {
          product: ov.product,
          version: ov.version ?? ov.targetVersion ?? '*',
          digest: ov.digest ?? ov.targetDigest ?? null,
          channel: ov.channel ?? effectiveBase.channel,
        };
      } else {
        targetsByProduct.set(ov.product, {
          product: ov.product,
          version: ov.version ?? ov.targetVersion ?? '*',
          digest: ov.digest ?? ov.targetDigest ?? null,
          channel: ov.channel ?? channel,
        });
      }
    }
  }
  const additionalTargets = [...targetsByProduct.values()];
  return solveUpgradePlan({
    currentComponents,
    entities,
    additionalTargets,
    targetProduct: effectiveBase.product,
    targetVersion: effectiveBase.version,
    targetDigest: effectiveBase.digest,
    catalog,
    channel: effectiveBase.channel,
    recalls,
    maxSteps,
  });
}
