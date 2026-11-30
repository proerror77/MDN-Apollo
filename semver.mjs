// Minimal zero-dependency semver comparator and range matcher for Apollo compatibility gates.
const SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

export function parseSemver(raw) {
  if (typeof raw !== 'string') return null;
  const match = SEMVER_RE.exec(raw.trim());
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] ? match[4].split('.') : [],
  };
}

export function compareSemver(aRaw, bRaw) {
  const a = typeof aRaw === 'string' ? parseSemver(aRaw) : aRaw;
  const b = typeof bRaw === 'string' ? parseSemver(bRaw) : bRaw;
  if (!a || !b) throw new Error(`Invalid semantic version: ${!a ? aRaw : bRaw}`);
  for (const key of ['major', 'minor', 'patch']) {
    if (a[key] !== b[key]) return a[key] < b[key] ? -1 : 1;
  }
  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;
  const len = Math.max(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < len; i++) {
    const ai = a.prerelease[i];
    const bi = b.prerelease[i];
    if (ai === undefined) return -1;
    if (bi === undefined) return 1;
    const aNum = /^\d+$/.test(ai);
    const bNum = /^\d+$/.test(bi);
    if (aNum && bNum) {
      const diff = Number(ai) - Number(bi);
      if (diff !== 0) return diff < 0 ? -1 : 1;
    } else if (aNum !== bNum) {
      return aNum ? -1 : 1;
    } else if (ai !== bi) {
      return ai < bi ? -1 : 1;
    }
  }
  return 0;
}

function matchesClause(version, clause) {
  const trimmed = clause.trim();
  if (!trimmed || trimmed === '*') return true;
  if (trimmed.startsWith('>=')) return compareSemver(version, trimmed.slice(2)) >= 0;
  if (trimmed.startsWith('<=')) return compareSemver(version, trimmed.slice(2)) <= 0;
  if (trimmed.startsWith('>')) return compareSemver(version, trimmed.slice(1)) > 0;
  if (trimmed.startsWith('<')) return compareSemver(version, trimmed.slice(1)) < 0;
  if (trimmed.startsWith('=')) return compareSemver(version, trimmed.slice(1)) === 0;
  if (trimmed.startsWith('^')) {
    const base = parseSemver(trimmed.slice(1));
    if (!base) throw new Error(`Invalid semver range clause: ${trimmed}`);
    const upper = base.major > 0
      ? { major: base.major + 1, minor: 0, patch: 0, prerelease: [] }
      : base.minor > 0
        ? { major: 0, minor: base.minor + 1, patch: 0, prerelease: [] }
        : { major: 0, minor: 0, patch: base.patch + 1, prerelease: [] };
    return compareSemver(version, base) >= 0 && compareSemver(version, upper) < 0;
  }
  if (trimmed.startsWith('~')) {
    const base = parseSemver(trimmed.slice(1));
    if (!base) throw new Error(`Invalid semver range clause: ${trimmed}`);
    const upper = { major: base.major, minor: base.minor + 1, patch: 0, prerelease: [] };
    return compareSemver(version, base) >= 0 && compareSemver(version, upper) < 0;
  }
  return compareSemver(version, trimmed) === 0;
}

/**
 * Evaluates a version against a space/comma-separated comparator range (e.g. ">=0.11.0 <1.0.0", "^0.11.0").
 * Supports `||` OR branches.
 */
export function satisfiesRange(versionRaw, rangeRaw) {
  const version = parseSemver(versionRaw);
  if (!version) return false;
  if (typeof rangeRaw !== 'string' || !rangeRaw.trim()) return true;
  return rangeRaw.split('||').some(branch => {
    const clauses = branch.trim().split(/[\s,]+/).filter(Boolean);
    return clauses.length > 0 && clauses.every(clause => matchesClause(version, clause));
  });
}
