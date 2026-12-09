// Multi-component product dependency graph & bounded backtracking constraint solver for MDN Apollo.
// Supports engine, solution, agent, overlay, function (WASM), agent-pack, and bundle products.
import { createHash } from 'node:crypto';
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
const KIND_RANK = Object.fromEntries(PRODUCT_KIND_ORDER.map((kind, idx) => [kind, idx]));
const CHANNEL_RANK = { dev: 0, rc: 1, release: 2 };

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
    const deps = cand && !cand.__keepCurrent ? Object.keys(cand.dependencies ?? {}).sort() : [];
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
    if (!cand || cand.__keepCurrent) continue;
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
      candidates: [],
      summary: `no versions of ${product} exist in catalog`,
    };
  }

  const details = allForProduct.slice(0, 6).map(r => {
    if (r.recalled || recalls.has(r.archiveDigest)) {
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
    candidates: allForProduct.map(r => r.solutionVersion),
    summary: `available candidates: ${details.join('; ')}`,
  };
}

function formatConflictAttribution(conflict, catalog, channel, minRank, recalls) {
  const reqSummary = conflict.constraints
    .map(c => `${c.by} requires "${c.range}"`)
    .join(' AND ');
  const { summary } = describeCandidateRejections(
    conflict.product,
    conflict.constraints,
    catalog,
    channel,
    minRank,
    recalls,
  );
  if (conflict.kind === 'assigned_conflict') {
    return (
      `Dependency conflict for ${conflict.product} on ${channel} channel: ` +
      `${conflict.product}@${conflict.assignedVersion} conflicts with ${reqSummary} (${summary})`
    );
  }
  return (
    `Unsatisfiable dependency conflict for ${conflict.product} on ${channel} channel: ` +
    `${reqSummary} (${summary})`
  );
}

/**
 * Resolves a topologically ordered multi-component upgrade plan from the release catalog
 * using deterministic, order-independent, bounded backtracking constraint resolution.
 * Independent stages are deterministically ordered:
 * engine -> solution -> agent -> overlay -> function -> agent-pack -> bundle.
 *
 * @param {object} params
 * @param {Record<string, { version: string, archiveDigest?: string }>} params.currentComponents
 * @param {string} params.targetProduct
 * @param {string} [params.targetVersion] - semver or range (defaults to '*')
 * @param {string} [params.targetDigest] - optional exact archiveDigest pin
 * @param {Array<object>} params.catalog - list of release objects from FleetRegistry
 * @param {'dev'|'rc'|'release'} [params.channel='release']
 * @param {Set<string>} [params.recalls]
 * @param {number} [params.maxSteps=10000] - bounded backtracking step cap
 */
export function solveUpgradePlan({
  currentComponents = {},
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
    if (!exact) throw new Error(`Target release ${targetProduct}@${targetDigest} not found in catalog`);
    if (exact.recalled || recalls.has(exact.archiveDigest)) {
      throw new Error(`Target release ${targetProduct}@${exact.solutionVersion} is recalled`);
    }
    if ((CHANNEL_RANK[exact.channel] ?? 0) < minRank) {
      throw new Error(`Target release channel ${exact.channel} cannot promote to ${channel} channel`);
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

  function makeKeepCurrentCandidate(product, ranges) {
    if (product === targetProduct) return null;
    const current = currentComponents[product];
    if (
      current?.version &&
      parseSemver(current.version) &&
      (!current.archiveDigest || !recalls.has(current.archiveDigest)) &&
      ranges.every(rng => satisfiesRange(current.version, rng))
    ) {
      return {
        __keepCurrent: true,
        solution: product,
        solutionVersion: current.version,
        archiveDigest: current.archiveDigest ?? null,
        dependencies: {},
      };
    }
    return null;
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

    // Identify all unassigned required products in canonical sorted order.
    const unassigned = [...activeConstraints.keys()]
      .filter(p => !assignment.has(p))
      .sort();

    if (unassigned.length === 0) {
      return new Map(assignment);
    }

    // Forward checking + deterministic Minimum Remaining Values (MRV) with lexicographical tie-break.
    let nextProduct = null;
    let nextCandidates = null;
    for (const product of unassigned) {
      const reqs = activeConstraints.get(product);
      const ranges = reqs.map(c => c.range);
      const cands = [];
      const keep = makeKeepCurrentCandidate(product, ranges);
      if (keep) cands.push(keep);
      cands.push(...getEligibleCandidates(product, ranges, catalog, minRank, recalls));

      if (cands.length === 0) {
        recordConflict({
          kind: 'unsatisfiable',
          depth: assignment.size,
          product,
          constraints: reqs,
        });
        return null;
      }

      if (nextCandidates === null || cands.length < nextCandidates.length) {
        nextProduct = product;
        nextCandidates = cands;
      }
    }

    // Try candidates in deterministic highest-compatible-first order, synchronously rewinding on failure.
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
      const detail = primary
        ? ` Last conflict: ${formatConflictAttribution(primary, catalog, channel, minRank, recalls)}`
        : '';
      const err = new Error(
        `Dependency solver exceeded max backtracking steps (${maxSteps}) while resolving ${targetProduct} on ${channel} channel.${detail}`,
      );
      err.code = 'SOLVER_STEP_LIMIT';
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

    // Sort conflicts so the most specific multi-constraint / deepest conflict leads the error message.
    const rankedConflicts = [...recordedConflicts].sort(
      (a, b) =>
        (b.constraints.length - a.constraints.length) ||
        (b.depth - a.depth) ||
        a.product.localeCompare(b.product),
    );
    const primary = rankedConflicts[0];
    const message = primary
      ? formatConflictAttribution(primary, catalog, channel, minRank, recalls)
      : `Unsatisfiable dependency graph for ${targetProduct} on ${channel} channel`;
    const err = new Error(message);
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

  // Verify migration.minFromVersion on every step we plan to apply
  const steps = [];
  for (const rel of topoOrder) {
    const current = currentComponents[rel.solution] ?? null;
    if (current?.archiveDigest && current.archiveDigest === rel.archiveDigest) {
      continue;
    }
    if (!current?.archiveDigest && current?.version === rel.solutionVersion && targetDigest !== rel.archiveDigest) {
      continue;
    }
    if (rel.migration?.minFromVersion && current?.version && parseSemver(current.version)) {
      if (compareSemver(current.version, rel.migration.minFromVersion) < 0) {
        throw new Error(
          `Migration step blocked for ${rel.solution}: current version ${current.version} is below migration.minFromVersion ${rel.migration.minFromVersion}`,
        );
      }
    }
    const stepKind = rel.kind ?? 'solution';
    steps.push({
      order: steps.length + 1,
      product: rel.solution,
      kind: stepKind,
      fromVersion: current?.version ?? null,
      toVersion: rel.solutionVersion,
      archiveDigest: rel.archiveDigest,
      ...(rel.ociImage ? { ociImage: rel.ociImage } : {}),
      ...(rel.evolve_provenance ? { evolve_provenance: rel.evolve_provenance } : {}),
      channel: rel.channel,
      migrationMode: rel.migration?.mode ?? defaultMigrationMode(stepKind),
      reversible: rel.migration ? Boolean(rel.migration.reversible) : true,
      dependencies: rel.dependencies ?? {},
    });
  }

  const planDigest = computePlanDigest(steps);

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
  };
}
