// Multi-component product dependency graph & constraint solver for MDN Apollo.
// Supports engine, solution, overlay, function (WASM), and bundle (CandidateBundle) products.
import { createHash } from 'node:crypto';
import { canonicalJson } from './fleet-report.mjs';
import { compareSemver, parseSemver, satisfiesRange } from './semver.mjs';
import { defaultMigrationMode } from './signing.mjs';

export { defaultMigrationMode };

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
            migrationMode: s.migrationMode ?? defaultMigrationMode(kind),
          };
        }),
      ),
      'utf8',
    )
    .digest('hex');
}

export const PRODUCT_KINDS = new Set(['engine', 'solution', 'overlay', 'function', 'bundle']);
const CHANNEL_RANK = { dev: 0, rc: 1, release: 2 };

function selectBestCandidate(product, range, catalog, channel, recalls) {
  const minRank = CHANNEL_RANK[channel] ?? 2;
  const candidates = catalog
    .filter(r =>
      r.solution === product &&
      !r.recalled &&
      !recalls.has(r.archiveDigest) &&
      (CHANNEL_RANK[r.channel] ?? 0) >= minRank &&
      parseSemver(r.solutionVersion) !== null &&
      satisfiesRange(r.solutionVersion, range),
    )
    .sort((a, b) => compareSemver(b.solutionVersion, a.solutionVersion));
  return candidates[0] ?? null;
}

/**
 * Resolves a topologically ordered multi-component upgrade plan from the release catalog.
 *
 * @param {object} params
 * @param {Record<string, { version: string, archiveDigest?: string }>} params.currentComponents
 * @param {string} params.targetProduct
 * @param {string} [params.targetVersion] - semver or range (defaults to '*')
 * @param {string} [params.targetDigest] - optional exact archiveDigest pin
 * @param {Array<object>} params.catalog - list of release objects from FleetRegistry
 * @param {'dev'|'rc'|'release'} [params.channel='release']
 * @param {Set<string>} [params.recalls]
 */
export function solveUpgradePlan({
  currentComponents = {},
  targetProduct,
  targetVersion = '*',
  targetDigest = null,
  catalog = [],
  channel = 'release',
  recalls = new Set(),
}) {
  if (!targetProduct) throw new Error('targetProduct is required');
  const minRank = CHANNEL_RANK[channel];
  if (minRank === undefined) throw new Error(`Invalid channel: ${channel}`);

  let rootRelease = null;
  if (targetDigest) {
    rootRelease = catalog.find(r => r.archiveDigest === targetDigest && r.solution === targetProduct) ?? null;
    if (!rootRelease) throw new Error(`Target release ${targetProduct}@${targetDigest} not found in catalog`);
    if (rootRelease.recalled || recalls.has(rootRelease.archiveDigest)) {
      throw new Error(`Target release ${targetProduct}@${rootRelease.solutionVersion} is recalled`);
    }
    if ((CHANNEL_RANK[rootRelease.channel] ?? 0) < minRank) {
      throw new Error(`Target release channel ${rootRelease.channel} cannot promote to ${channel} channel`);
    }
  } else {
    rootRelease = selectBestCandidate(targetProduct, targetVersion, catalog, channel, recalls);
    if (!rootRelease) {
      throw new Error(`No eligible ${channel}-channel release found for ${targetProduct} matching "${targetVersion}"`);
    }
  }

  // Track chosen release per product and accumulated constraints to detect conflicts.
  const chosen = new Map(); // product -> release
  const constraints = new Map(); // product -> Array<{ by, range }>
  const visiting = new Set();
  const visited = new Set();
  const topoOrder = [];

  function recordConstraint(product, range, by) {
    if (!constraints.has(product)) constraints.set(product, []);
    constraints.get(product).push({ by, range });
  }

  function resolveNode(release, pathStack) {
    const product = release.solution;
    if (visiting.has(product)) {
      throw new Error(`Cyclic product dependency detected: ${[...pathStack, product].join(' -> ')}`);
    }
    if (chosen.has(product)) {
      const existing = chosen.get(product);
      if (existing.archiveDigest !== release.archiveDigest) {
        throw new Error(
          `Dependency conflict for ${product}: resolved ${existing.solutionVersion} vs ${release.solutionVersion}`,
        );
      }
      if (visited.has(product)) return;
    }

    visiting.add(product);
    chosen.set(product, release);

    const deps = release.dependencies ?? {};
    for (const [depProduct, depRange] of Object.entries(deps)) {
      if (visiting.has(depProduct)) {
        throw new Error(`Cyclic product dependency detected: ${[...pathStack, product, depProduct].join(' -> ')}`);
      }
      recordConstraint(depProduct, depRange, `${product}@${release.solutionVersion}`);
      const alreadyChosen = chosen.get(depProduct);
      if (alreadyChosen) {
        if (!satisfiesRange(alreadyChosen.solutionVersion, depRange)) {
          throw new Error(
            `Dependency conflict for ${depProduct}: ${alreadyChosen.solutionVersion} does not satisfy "${depRange}" required by ${product}@${release.solutionVersion}`,
          );
        }
        continue;
      }

      // Check if current installed component already satisfies the dependency and is not recalled.
      const current = currentComponents[depProduct];
      if (
        current?.version &&
        parseSemver(current.version) &&
        satisfiesRange(current.version, depRange) &&
        (!current.archiveDigest || !recalls.has(current.archiveDigest))
      ) {
        continue;
      }

      // Otherwise find best eligible release in catalog that satisfies ALL constraints so far.
      const allRanges = constraints.get(depProduct).map(c => c.range);
      const minChannelRank = CHANNEL_RANK[channel];
      const eligible = catalog
        .filter(r =>
          r.solution === depProduct &&
          !r.recalled &&
          !recalls.has(r.archiveDigest) &&
          (CHANNEL_RANK[r.channel] ?? 0) >= minChannelRank &&
          parseSemver(r.solutionVersion) !== null &&
          allRanges.every(rng => satisfiesRange(r.solutionVersion, rng)),
        )
        .sort((a, b) => compareSemver(b.solutionVersion, a.solutionVersion));

      const best = eligible[0];
      if (!best) {
        throw new Error(
          `Unsatisfiable dependency: ${depProduct} (${allRanges.join(' AND ')}) required by ${product}@${release.solutionVersion} on ${channel} channel`,
        );
      }
      resolveNode(best, [...pathStack, product]);
    }

    visiting.delete(product);
    visited.add(product);
    topoOrder.push(release);
  }

  resolveNode(rootRelease, []);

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
      channel: rel.channel,
      migrationMode: rel.migration?.mode ?? defaultMigrationMode(stepKind),
      reversible: Boolean(rel.migration?.reversible),
      dependencies: rel.dependencies ?? {},
    });
  }

  const planDigest = computePlanDigest(steps);

  return {
    target: {
      product: rootRelease.solution,
      version: rootRelease.solutionVersion,
      archiveDigest: rootRelease.archiveDigest,
      kind: rootRelease.kind ?? 'solution',
    },
    channel,
    planDigest,
    upToDate: steps.length === 0,
    requiresMaintenanceWindow: steps.some(s => s.migrationMode === 'maintenance'),
    steps,
  };
}
