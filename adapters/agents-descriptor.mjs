#!/usr/bin/env node
// Shared zero-dependency helper for native MDN-Agents (`kind: "agent"`) and
// MDN-Agents Packs (`kind: "agent-pack"`) rollouts in `adapters/vm/mdn-rollout`
// and `kubernetes/mdn-kubernetes`.
import {
  chmodSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, join, posix, relative, resolve } from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';

const SHA256_REGEX = /^[a-f0-9]{64}$/;
const OCI_IMAGE_REGEX = /^[^\s@]+@sha256:[a-f0-9]{64}$/i;
const UNIT_NAME_REGEX = /^[a-zA-Z0-9@_][a-zA-Z0-9@_.:-]{0,127}$/;
const K8S_NAME_REGEX = /^[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?$/;
const K8S_CONTAINER_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;
const DEFAULT_SAFE_PACKS_ROOTS = [
  '/var/lib/mdn-agents',
  '/opt/mdn-agents',
  '/var/lib/eigos',
  '/opt/eigos',
];
const BANNED_SYSTEM_PREFIXES = [
  '/etc',
  '/usr',
  '/bin',
  '/sbin',
  '/lib',
  '/lib64',
  '/boot',
  '/dev',
  '/proc',
  '/sys',
  '/root',
  '/run',
  '/System',
  '/Library',
  '/Applications',
  '/private/etc',
];
const BANNED_EXACT_DIRS = new Set([
  '/',
  '/var',
  '/var/lib',
  '/var/tmp',
  '/opt',
  '/tmp',
  '/home',
  '/Users',
  '/private',
  '/private/var',
  '/private/tmp',
]);

export const DEFAULT_VM_UNITS = ['mdn-agents-api.service', 'mdn-agents-worker.service'];
export const DEFAULT_K8S_DEPLOYMENTS = [
  { name: 'mdn-agents-api', container: 'api' },
  { name: 'mdn-agents-worker', container: 'worker' },
  { name: 'mdn-agents-worker-isolated', container: 'worker' },
];
export const DEFAULT_AGENT_PACK_CONFIG = {
  solution: 'mdn-agents-packs',
  extractSubdir: 'packs',
  targetDir: '/var/lib/mdn-agents/packs',
  verifyEndpoint: '/api/workflow-packs/marketplace',
};

function isPlainObject(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function cloneJson(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

export function normalizeOciImage(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return null;
  const trimmed = String(raw).trim();
  if (!OCI_IMAGE_REGEX.test(trimmed)) {
    throw new Error(`Invalid pinned OCI image digest reference: ${trimmed}`);
  }
  const atIdx = trimmed.lastIndexOf('@sha256:');
  return `${trimmed.slice(0, atIdx)}@sha256:${trimmed.slice(atIdx + 8).toLowerCase()}`;
}

export function splitOciImage(ociImage) {
  const normalized = normalizeOciImage(ociImage);
  if (!normalized) throw new Error('OCI image is required');
  const atIdx = normalized.lastIndexOf('@sha256:');
  const nameWithOptionalTag = normalized.slice(0, atIdx);
  const digest = normalized.slice(atIdx + 1); // sha256:<64hex>
  const lastSlash = nameWithOptionalTag.lastIndexOf('/');
  const lastColon = nameWithOptionalTag.lastIndexOf(':');
  const repository = lastColon > lastSlash ? nameWithOptionalTag.slice(0, lastColon) : nameWithOptionalTag;
  return { normalized, repository, digest };
}

export function resolveSafeRelativePath(rootDir, relPath, label = 'path') {
  if (typeof relPath !== 'string' || !relPath.trim() || relPath.includes('\0')) {
    throw new Error(`Invalid relative ${label}: ${relPath}`);
  }
  const trimmed = relPath.trim();
  if (isAbsolute(trimmed)) {
    throw new Error(`Absolute ${label} is not allowed: ${trimmed}`);
  }
  const segments = trimmed.split(/[\\/]+/);
  if (segments.some(seg => seg === '..')) {
    throw new Error(`Path traversal in ${label} is not allowed: ${trimmed}`);
  }
  const realRoot = realpathSync(rootDir);
  const candidate = resolve(realRoot, trimmed);
  const rel = relative(realRoot, candidate);
  if (rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`${label} escapes root directory: ${trimmed}`);
  }
  if (existsSync(candidate)) {
    const realCandidate = realpathSync(candidate);
    const realRel = relative(realRoot, realCandidate);
    if (realRel.startsWith('..') || isAbsolute(realRel)) {
      throw new Error(`Symlink in ${label} escapes root directory: ${trimmed}`);
    }
  }
  return candidate;
}

function normalizeCanonicalAbsPosixPath(rawPath, label = 'path') {
  if (typeof rawPath !== 'string') {
    throw new Error(`Invalid ${label}: must be a non-empty string`);
  }
  if (CONTROL_CHAR_REGEX.test(rawPath)) {
    throw new Error(`Invalid ${label}: control characters are not allowed`);
  }
  const trimmed = rawPath.trim();
  if (!trimmed || trimmed !== rawPath) {
    throw new Error(`Invalid ${label}: empty or padded path is not allowed`);
  }
  if (!trimmed.startsWith('/')) {
    throw new Error(`Invalid ${label}: must be an absolute path (${trimmed})`);
  }
  if (trimmed.includes('\\') || trimmed.includes('//')) {
    throw new Error(`Invalid ${label}: non-canonical separators are not allowed (${trimmed})`);
  }
  const segments = trimmed.split('/').slice(1);
  if (segments.some(seg => seg === '..' || seg === '.')) {
    throw new Error(`Invalid ${label}: path traversal or dot segments are not allowed (${trimmed})`);
  }
  const withoutTrailing = trimmed.length > 1 ? trimmed.replace(/\/+$/, '') : trimmed;
  const canonical = posix.normalize(withoutTrailing);
  if (canonical !== withoutTrailing) {
    throw new Error(`Invalid ${label}: path is not canonical (${trimmed})`);
  }
  if (BANNED_EXACT_DIRS.has(canonical)) {
    throw new Error(`Invalid ${label}: system directory "${canonical}" is not allowed`);
  }
  if (BANNED_SYSTEM_PREFIXES.some(prefix => canonical === prefix || canonical.startsWith(`${prefix}/`))) {
    throw new Error(`Invalid ${label}: system path "${canonical}" is not allowed`);
  }
  return canonical;
}

const MAX_SYMLINK_HOPS = 40;

function isBannedTargetPath(absPath) {
  return (
    BANNED_EXACT_DIRS.has(absPath) ||
    BANNED_SYSTEM_PREFIXES.some(prefix => absPath === prefix || absPath.startsWith(`${prefix}/`))
  );
}

function resolveDeepestExistingRealPath(absPath) {
  const queue = absPath.split('/').filter(Boolean);
  let resolved = '/';
  let hops = 0;

  while (queue.length > 0) {
    const seg = queue.shift();
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      resolved = posix.dirname(resolved);
      continue;
    }
    const next = resolved === '/' ? `/${seg}` : `${resolved}/${seg}`;
    let st;
    try {
      st = lstatSync(next);
    } catch (err) {
      if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
        resolved = next;
        continue;
      }
      throw new Error(`Unable to inspect path component "${next}": ${err.message}`);
    }

    if (st.isSymbolicLink()) {
      hops += 1;
      if (hops > MAX_SYMLINK_HOPS) {
        throw new Error(`Too many levels of symbolic links while resolving path: ${absPath}`);
      }
      let linkTarget;
      try {
        linkTarget = readlinkSync(next);
      } catch (err) {
        throw new Error(`Unable to read symbolic link "${next}": ${err.message}`);
      }
      if (!linkTarget) {
        throw new Error(`Empty symbolic link target at "${next}"`);
      }
      const targetSegs = linkTarget.split('/').filter(Boolean);
      if (linkTarget.startsWith('/')) {
        resolved = '/';
      }
      queue.unshift(...targetSegs);
    } else {
      resolved = next;
    }
  }

  return resolved;
}

function pathIsWithinRoot(resolvedPath, realRoot, { allowExact = false } = {}) {
  if (allowExact && resolvedPath === realRoot) return true;
  return resolvedPath.startsWith(`${realRoot}/`);
}

function allParentPrefixesStayWithinRoot(canonical, realRoot) {
  const segs = canonical.split('/').filter(Boolean);
  let prefix = '';
  let enteredRoot = false;
  for (let i = 0; i < segs.length - 1; i += 1) {
    prefix = `${prefix}/${segs[i]}`;
    const resolvedPrefix = resolveDeepestExistingRealPath(prefix);
    if (!enteredRoot) {
      if (pathIsWithinRoot(resolvedPrefix, realRoot, { allowExact: true })) {
        enteredRoot = true;
      }
    } else if (!pathIsWithinRoot(resolvedPrefix, realRoot, { allowExact: true })) {
      return false;
    }
  }
  return enteredRoot;
}

export function validatePackTargetDir(
  rawDir,
  {
    allowedRoots = null,
    env = process.env,
    allowExplicitOverride = true,
    requireInsideRoot = true,
  } = {},
) {
  const canonical = normalizeCanonicalAbsPosixPath(rawDir, 'agentPack.hotReload.targetDir');
  const resolvedCandidate = resolveDeepestExistingRealPath(canonical);
  if (isBannedTargetPath(resolvedCandidate)) {
    throw new Error(`Invalid agentPack.hotReload.targetDir: resolves into system path (${resolvedCandidate})`);
  }

  if (!requireInsideRoot) {
    return canonical;
  }

  const rootPool = new Set();
  const addSafeRoot = (rawRoot, label) => {
    const normRoot = normalizeCanonicalAbsPosixPath(rawRoot, label);
    const realRoot = resolveDeepestExistingRealPath(normRoot);
    if (!isBannedTargetPath(realRoot)) {
      rootPool.add(realRoot);
    }
  };

  const baseRoots = Array.isArray(allowedRoots) ? allowedRoots : DEFAULT_SAFE_PACKS_ROOTS;
  for (const r of baseRoots) {
    addSafeRoot(r, 'allowedPacksRoot');
  }
  if (env?.MDN_AGENTS_PACKS_ROOT && String(env.MDN_AGENTS_PACKS_ROOT).trim()) {
    addSafeRoot(String(env.MDN_AGENTS_PACKS_ROOT).trim(), 'MDN_AGENTS_PACKS_ROOT');
  }
  if (env?.MDN_STATE_DIR && String(env.MDN_STATE_DIR).trim()) {
    addSafeRoot(String(env.MDN_STATE_DIR).trim(), 'MDN_STATE_DIR');
  }

  for (const realRoot of rootPool) {
    if (
      pathIsWithinRoot(resolvedCandidate, realRoot, { allowExact: false }) &&
      allParentPrefixesStayWithinRoot(canonical, realRoot)
    ) {
      return canonical;
    }
  }

  if (allowExplicitOverride && env?.MDN_AGENTS_PACKS_DIR && String(env.MDN_AGENTS_PACKS_DIR).trim()) {
    const normOverride = normalizeCanonicalAbsPosixPath(String(env.MDN_AGENTS_PACKS_DIR).trim(), 'MDN_AGENTS_PACKS_DIR');
    const overrideReal = resolveDeepestExistingRealPath(normOverride);
    if (isBannedTargetPath(overrideReal)) {
      throw new Error(`Invalid MDN_AGENTS_PACKS_DIR: resolves into system path (${overrideReal})`);
    }
    if (
      pathIsWithinRoot(resolvedCandidate, overrideReal, { allowExact: false }) &&
      allParentPrefixesStayWithinRoot(canonical, overrideReal)
    ) {
      return canonical;
    }
    if (resolvedCandidate === overrideReal) {
      const overrideParentReal = resolveDeepestExistingRealPath(posix.dirname(normOverride));
      const candidateParentReal = resolveDeepestExistingRealPath(posix.dirname(canonical));
      const parentPrefixesAligned = overrideParentReal === '/'
        ? canonical === normOverride
        : allParentPrefixesStayWithinRoot(canonical, overrideParentReal);
      if (
        candidateParentReal === overrideParentReal &&
        parentPrefixesAligned &&
        posix.basename(canonical) === posix.basename(normOverride)
      ) {
        return canonical;
      }
    }
  }

  throw new Error(
    `Invalid agentPack.hotReload.targetDir: "${canonical}" (resolved: "${resolvedCandidate}") is outside allowed safe packs roots`,
  );
}

export function validateVerifyEndpoint(rawEndpoint) {
  if (typeof rawEndpoint !== 'string' || !rawEndpoint) {
    throw new Error('Invalid agentPack.hotReload.verifyEndpoint: must be a non-empty string');
  }
  if (CONTROL_CHAR_REGEX.test(rawEndpoint) || /\s/.test(rawEndpoint)) {
    throw new Error(`Invalid agentPack.hotReload.verifyEndpoint: whitespace or control characters are not allowed`);
  }
  if (!rawEndpoint.startsWith('/') || rawEndpoint.startsWith('//')) {
    throw new Error(`Invalid agentPack.hotReload.verifyEndpoint: must start with a single "/" (${rawEndpoint})`);
  }
  if (rawEndpoint.includes('@') || rawEndpoint.includes('\\') || rawEndpoint.includes('://')) {
    throw new Error(`Invalid agentPack.hotReload.verifyEndpoint: forbidden authority or scheme token (${rawEndpoint})`);
  }
  const pathOnly = rawEndpoint.split(/[?#]/, 1)[0];
  if (/%(?:2e|2f|5c)/i.test(pathOnly)) {
    throw new Error(`Invalid agentPack.hotReload.verifyEndpoint: percent-encoded path traversal is not allowed (${rawEndpoint})`);
  }
  if (pathOnly.split('/').some(seg => seg === '.' || seg === '..')) {
    throw new Error(`Invalid agentPack.hotReload.verifyEndpoint: path traversal is not allowed (${rawEndpoint})`);
  }
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(pathOnly);
  } catch (err) {
    throw new Error(`Invalid agentPack.hotReload.verifyEndpoint: malformed percent-encoding (${rawEndpoint}): ${err.message}`);
  }
  if (
    CONTROL_CHAR_REGEX.test(decodedPath) ||
    decodedPath.includes('\\') ||
    /%(?:2e|2f|5c)/i.test(decodedPath) ||
    decodedPath.split('/').some(seg => seg === '.' || seg === '..')
  ) {
    throw new Error(`Invalid agentPack.hotReload.verifyEndpoint: decoded path traversal is not allowed (${rawEndpoint})`);
  }
  const sentinelBase = 'http://127.0.0.1:8787';
  let parsed;
  try {
    parsed = new URL(rawEndpoint, sentinelBase);
  } catch (err) {
    throw new Error(`Invalid agentPack.hotReload.verifyEndpoint: ${err.message}`);
  }
  if (
    parsed.origin !== sentinelBase ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    !parsed.pathname.startsWith('/') ||
    parsed.pathname !== pathOnly
  ) {
    throw new Error(`Invalid agentPack.hotReload.verifyEndpoint: origin or path normalization mismatch (${rawEndpoint})`);
  }
  return rawEndpoint;
}

export function buildSafeVerifyUrl(baseUrl, endpoint) {
  const safeEndpoint = validateVerifyEndpoint(endpoint);
  if (typeof baseUrl !== 'string' || !baseUrl.trim() || CONTROL_CHAR_REGEX.test(baseUrl)) {
    throw new Error(`Invalid API base URL: ${baseUrl}`);
  }
  let base;
  try {
    base = new URL(baseUrl.trim());
  } catch (err) {
    throw new Error(`Invalid API base URL "${baseUrl}": ${err.message}`);
  }
  if (base.protocol !== 'http:' && base.protocol !== 'https:') {
    throw new Error(`Unsupported API base URL protocol: ${base.protocol}`);
  }
  const resolvedAgainstOrigin = new URL(safeEndpoint, base);
  if (resolvedAgainstOrigin.origin !== base.origin) {
    throw new Error(`Verify endpoint "${safeEndpoint}" escapes API base origin ${base.origin}`);
  }
  const combined = new URL(`${base.href.replace(/\/+$/, '')}${safeEndpoint}`);
  if (combined.origin !== base.origin) {
    throw new Error(`Combined verify URL escapes API base origin ${base.origin}`);
  }
  return combined.href;
}

export function assertNoSymlinksRecursive(rootDir, label = 'directory') {
  if (!rootDir || !existsSync(rootDir)) {
    throw new Error(`Missing ${label}: ${rootDir}`);
  }
  const rootStat = lstatSync(rootDir);
  if (rootStat.isSymbolicLink()) {
    throw new Error(`Symlink is not allowed as ${label} root: ${rootDir}`);
  }
  if (!rootStat.isDirectory()) {
    throw new Error(`Expected directory for ${label}: ${rootDir}`);
  }
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const entryPath = join(dir, name);
      const st = lstatSync(entryPath);
      if (st.isSymbolicLink()) {
        throw new Error(`Symlink is not allowed in ${label}: ${relative(rootDir, entryPath)}`);
      }
      if (st.isDirectory()) {
        walk(entryPath);
      } else if (!st.isFile()) {
        throw new Error(`Unsupported special file in ${label}: ${relative(rootDir, entryPath)}`);
      }
    }
  };
  walk(rootDir);
}

function stripYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && line[i - 1] !== '\\') {
      inDouble = !inDouble;
    } else if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(line[i - 1])) {
        return line.slice(0, i);
      }
    }
  }
  return line;
}

function parseYamlScalar(raw) {
  const s = raw.trim();
  if (s === '' || s === 'null' || s === '~') return null;
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(s)) return Number(s);
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    try {
      return JSON.parse(s);
    } catch {
      return s.slice(1, -1);
    }
  }
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return inner.split(',').map(part => parseYamlScalar(part));
  }
  if (s.startsWith('{') && s.endsWith('}')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return {};
    const out = {};
    for (const part of inner.split(',')) {
      const idx = part.indexOf(':');
      if (idx > 0) {
        const k = part.slice(0, idx).trim();
        const v = part.slice(idx + 1).trim();
        out[k] = parseYamlScalar(v);
      }
    }
    return out;
  }
  return s;
}

function splitKeyValue(text) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && text[i - 1] !== '\\') inDouble = !inDouble;
    else if (ch === ':' && !inSingle && !inDouble) {
      if (i + 1 === text.length || /\s/.test(text[i + 1])) {
        const key = text.slice(0, i).trim();
        if (!key) return null;
        const cleanKey = (key.startsWith('"') && key.endsWith('"')) || (key.startsWith("'") && key.endsWith("'"))
          ? key.slice(1, -1)
          : key;
        return { key: cleanKey, rest: text.slice(i + 1).trim() };
      }
    }
  }
  return null;
}

/**
 * Deterministic zero-dependency YAML subset parser covering Kubernetes manifests
 * and `AgentRolloutDescriptor` (`mappings`, `sequences`, `sequences of mappings`,
 * scalars, comments, and inline flow arrays/objects).
 */
export function parseSimpleYaml(text) {
  const rawLines = String(text ?? '').replace(/\r\n/g, '\n').split('\n');
  const lines = [];
  for (const raw of rawLines) {
    const noComment = stripYamlComment(raw);
    if (!noComment.trim()) continue;
    const trimmed = noComment.trim();
    if (trimmed === '---' || trimmed === '...') continue;
    const indent = noComment.match(/^ */)[0].length;
    lines.push({ indent, text: trimmed });
  }
  if (lines.length === 0) return {};

  let idx = 0;

  function parseBlock(minIndent) {
    if (idx >= lines.length || lines[idx].indent < minIndent) return null;
    if (lines[idx].text.startsWith('- ') || lines[idx].text === '-') {
      return parseSequence(lines[idx].indent);
    }
    return parseMapping(lines[idx].indent);
  }

  function parseSequence(seqIndent) {
    const arr = [];
    while (idx < lines.length) {
      const line = lines[idx];
      if (line.indent < seqIndent) break;
      if (line.indent > seqIndent) {
        throw new Error(`Unexpected indentation in YAML sequence near: ${line.text}`);
      }
      if (!(line.text.startsWith('- ') || line.text === '-')) break;

      const afterDash = line.text === '-' ? '' : line.text.slice(2).trim();
      idx += 1;

      if (afterDash === '') {
        arr.push(idx < lines.length && lines[idx].indent > seqIndent ? parseBlock(seqIndent + 1) : null);
        continue;
      }

      const kv = splitKeyValue(afterDash);
      if (kv) {
        const obj = {};
        const itemIndent = seqIndent + 2;
        if (kv.rest === '') {
          obj[kv.key] = idx < lines.length && lines[idx].indent > itemIndent
            ? parseBlock(itemIndent + 1)
            : (idx < lines.length && lines[idx].indent > seqIndent && (lines[idx].text.startsWith('- ') || lines[idx].text === '-')
              ? parseSequence(lines[idx].indent)
              : null);
        } else {
          obj[kv.key] = parseYamlScalar(kv.rest);
        }
        while (idx < lines.length && lines[idx].indent > seqIndent) {
          if (lines[idx].text.startsWith('- ') || lines[idx].text === '-') break;
          const fieldIndent = lines[idx].indent;
          const fieldKv = splitKeyValue(lines[idx].text);
          if (!fieldKv) break;
          idx += 1;
          if (fieldKv.rest === '') {
            obj[fieldKv.key] = idx < lines.length && lines[idx].indent > fieldIndent
              ? parseBlock(fieldIndent + 1)
              : null;
          } else {
            obj[fieldKv.key] = parseYamlScalar(fieldKv.rest);
          }
        }
        arr.push(obj);
      } else {
        arr.push(parseYamlScalar(afterDash));
      }
    }
    return arr;
  }

  function parseMapping(mapIndent) {
    const obj = {};
    while (idx < lines.length) {
      const line = lines[idx];
      if (line.indent < mapIndent) break;
      if (line.indent > mapIndent) {
        throw new Error(`Unexpected indentation in YAML mapping near: ${line.text}`);
      }
      if (line.text.startsWith('- ') || line.text === '-') break;
      const kv = splitKeyValue(line.text);
      if (!kv) {
        throw new Error(`Expected key: value in YAML mapping near: ${line.text}`);
      }
      idx += 1;
      if (kv.rest === '') {
        if (idx < lines.length && lines[idx].indent > mapIndent) {
          obj[kv.key] = parseBlock(mapIndent + 1);
        } else if (
          idx < lines.length &&
          lines[idx].indent === mapIndent &&
          (lines[idx].text.startsWith('- ') || lines[idx].text === '-')
        ) {
          obj[kv.key] = parseSequence(mapIndent);
        } else {
          obj[kv.key] = null;
        }
      } else {
        obj[kv.key] = parseYamlScalar(kv.rest);
      }
    }
    return obj;
  }

  return parseBlock(lines[0].indent);
}

export function validateSystemdUnits(units) {
  if (!Array.isArray(units) || units.length === 0) {
    throw new Error('At least one systemd unit is required');
  }
  return units.map(raw => {
    const u = String(raw ?? '').trim();
    if (!UNIT_NAME_REGEX.test(u)) {
      throw new Error(`Invalid systemd unit name: ${u}`);
    }
    return u;
  });
}

export function parseSystemdUnitsOverride(raw) {
  if (!raw || !String(raw).trim()) return null;
  const parts = String(raw).trim().split(/[\s,]+/).filter(Boolean);
  return validateSystemdUnits(parts);
}

export function validateK8sDeployments(deployments) {
  if (!Array.isArray(deployments) || deployments.length === 0) {
    throw new Error('At least one Kubernetes deployment is required');
  }
  return deployments.map(entry => {
    if (!isPlainObject(entry)) throw new Error('Invalid Kubernetes deployment entry');
    const name = String(entry.name ?? '').trim();
    const container = String(entry.container ?? '').trim();
    if (!K8S_NAME_REGEX.test(name)) {
      throw new Error(`Invalid Kubernetes deployment name: ${name}`);
    }
    if (!K8S_CONTAINER_REGEX.test(container)) {
      throw new Error(`Invalid Kubernetes container name for ${name}: ${container}`);
    }
    return { name, container };
  });
}

export function parseK8sDeploymentsOverride(raw) {
  if (!raw || !String(raw).trim()) return null;
  const entries = String(raw).trim().split(/[\s,]+/).filter(Boolean).map(item => {
    const idx = item.indexOf(':');
    if (idx <= 0 || idx === item.length - 1) {
      throw new Error(`Invalid MDN_AGENTS_K8S_DEPLOYMENTS entry "${item}" (expected deployment:container)`);
    }
    return { name: item.slice(0, idx), container: item.slice(idx + 1) };
  });
  return validateK8sDeployments(entries);
}

export function parseReleaseDescriptor(releaseDir, { env = process.env } = {}) {
  assertNoSymlinksRecursive(releaseDir, 'agent release archive');
  const descPath = join(releaseDir, 'release-descriptor.json');
  if (!existsSync(descPath)) {
    throw new Error(`Missing release-descriptor.json in ${releaseDir}`);
  }
  const relDesc = JSON.parse(readFileSync(descPath, 'utf8'));
  if (!isPlainObject(relDesc)) {
    throw new Error('release-descriptor.json must be a JSON object');
  }
  if (relDesc.kind !== 'agent') {
    throw new Error(`Unsupported release-descriptor.json kind: ${relDesc.kind} (expected "agent")`);
  }
  const rolloutRelPath = typeof relDesc.rolloutDescriptor === 'string' && relDesc.rolloutDescriptor.trim()
    ? relDesc.rolloutDescriptor.trim()
    : 'deploy/apollo/rollout-descriptor.yaml';
  const rolloutAbsPath = resolveSafeRelativePath(releaseDir, rolloutRelPath, 'rolloutDescriptor');
  if (!existsSync(rolloutAbsPath)) {
    throw new Error(`Missing AgentRolloutDescriptor file: ${rolloutRelPath}`);
  }
  const rolloutYaml = parseSimpleYaml(readFileSync(rolloutAbsPath, 'utf8'));
  if (!isPlainObject(rolloutYaml) || rolloutYaml.kind !== 'AgentRolloutDescriptor') {
    throw new Error(`Invalid rollout descriptor kind in ${rolloutRelPath}: expected AgentRolloutDescriptor`);
  }

  const agentSpec = rolloutYaml.spec?.products?.agent ?? {};
  const packSpec = rolloutYaml.spec?.products?.agentPack ?? {};
  const vmSpec = agentSpec.vm ?? {};
  const k8sSpec = agentSpec.kubernetes ?? {};
  const hotReload = packSpec.hotReload ?? {};

  const solution = String(relDesc.solution || agentSpec.solution || 'mdn-agents').trim();
  const solutionVersion = String(relDesc.solutionVersion || '').trim();
  if (!solution || !solutionVersion) {
    throw new Error('release-descriptor.json requires non-empty solution and solutionVersion');
  }

  const ociEnvName = typeof agentSpec.ociImageEnv === 'string' && agentSpec.ociImageEnv.trim()
    ? agentSpec.ociImageEnv.trim()
    : 'MDN_OCI_IMAGE';
  const envOci = normalizeOciImage(env.MDN_OCI_IMAGE || env[ociEnvName]);
  const descOci = normalizeOciImage(relDesc.ociImage);
  const ociImage = envOci || descOci || null;

  const vmUnitsOverride = parseSystemdUnitsOverride(env.MDN_AGENTS_SYSTEMD_UNITS);
  const systemdUnits = vmUnitsOverride ?? validateSystemdUnits(
    Array.isArray(vmSpec.systemdUnits) && vmSpec.systemdUnits.length > 0
      ? vmSpec.systemdUnits
      : DEFAULT_VM_UNITS,
  );

  const k8sDepsOverride = parseK8sDeploymentsOverride(env.MDN_AGENTS_K8S_DEPLOYMENTS);
  const deployments = k8sDepsOverride ?? validateK8sDeployments(
    Array.isArray(k8sSpec.deployments) && k8sSpec.deployments.length > 0
      ? k8sSpec.deployments
      : DEFAULT_K8S_DEPLOYMENTS,
  );

  const kustomizeOverlay = typeof k8sSpec.kustomizeOverlay === 'string' && k8sSpec.kustomizeOverlay.trim()
    ? k8sSpec.kustomizeOverlay.trim()
    : 'deploy/k8s';
  // Validate overlay path does not traverse outside releaseDir.
  resolveSafeRelativePath(releaseDir, kustomizeOverlay, 'kustomizeOverlay');

  const extractSubdir = typeof hotReload.extractSubdir === 'string' && hotReload.extractSubdir.trim()
    ? hotReload.extractSubdir.trim()
    : DEFAULT_AGENT_PACK_CONFIG.extractSubdir;
  if (isAbsolute(extractSubdir) || extractSubdir.split(/[\\/]+/).includes('..')) {
    throw new Error(`Invalid agentPack.hotReload.extractSubdir: ${extractSubdir}`);
  }

  const rawTargetDir = typeof hotReload.targetDir === 'string' && hotReload.targetDir.trim()
    ? hotReload.targetDir.trim()
    : DEFAULT_AGENT_PACK_CONFIG.targetDir;
  const validatedTargetDir = validatePackTargetDir(rawTargetDir, {
    env,
    allowExplicitOverride: false,
    requireInsideRoot: true,
  });

  const rawVerifyEndpoint = typeof hotReload.verifyEndpoint === 'string' && hotReload.verifyEndpoint.trim()
    ? hotReload.verifyEndpoint.trim()
    : DEFAULT_AGENT_PACK_CONFIG.verifyEndpoint;
  const validatedVerifyEndpoint = validateVerifyEndpoint(rawVerifyEndpoint);

  return {
    solution,
    solutionVersion,
    kind: 'agent',
    gitRevision: relDesc.gitRevision ?? null,
    ociImage,
    defaultRepository: typeof agentSpec.defaultRepository === 'string' ? agentSpec.defaultRepository.trim() : null,
    defaultMigrationMode: relDesc.migration?.mode || agentSpec.defaultMigrationMode || 'online',
    rolloutDescriptor: rolloutRelPath,
    vm: {
      systemdUnits,
      shellRunner: vmSpec.shellRunner ?? null,
      installRoot: vmSpec.installRoot ?? '/opt/mdn-agents',
    },
    kubernetes: {
      kustomizeOverlay,
      namespace: k8sSpec.namespace ?? null,
      deployments,
      probes: isPlainObject(k8sSpec.probes)
        ? {
          livenessPath: k8sSpec.probes.livenessPath ?? '/healthz',
          readinessPath: k8sSpec.probes.readinessPath ?? '/readyz',
          port: Number(k8sSpec.probes.port) || 8787,
        }
        : { livenessPath: '/healthz', readinessPath: '/readyz', port: 8787 },
    },
    agentPack: {
      solution: String(packSpec.solution || DEFAULT_AGENT_PACK_CONFIG.solution).trim(),
      extractSubdir,
      targetDir: validatedTargetDir,
      verifyEndpoint: validatedVerifyEndpoint,
    },
  };
}

export function parsePackCatalog(extractedDir, { extractSubdir = 'packs', productName = null } = {}) {
  assertNoSymlinksRecursive(extractedDir, 'agent-pack archive');
  const catalogPath = join(extractedDir, 'pack-catalog.json');
  if (!existsSync(catalogPath)) {
    throw new Error(`Missing pack-catalog.json in ${extractedDir}`);
  }
  const catalog = JSON.parse(readFileSync(catalogPath, 'utf8'));
  if (!isPlainObject(catalog)) {
    throw new Error('pack-catalog.json must be a JSON object');
  }
  if (catalog.kind && catalog.kind !== 'agent-pack') {
    throw new Error(`Unsupported pack-catalog.json kind: ${catalog.kind} (expected "agent-pack")`);
  }
  const packs = Array.isArray(catalog.packs) ? catalog.packs : [];
  const subdirAbs = resolveSafeRelativePath(extractedDir, extractSubdir, 'extractSubdir');
  if (!existsSync(subdirAbs) || !statSync(subdirAbs).isDirectory()) {
    throw new Error(`Agent-pack archive missing extractSubdir directory: ${extractSubdir}`);
  }
  for (const entry of packs) {
    if (!isPlainObject(entry) || typeof entry.id !== 'string' || !entry.id.trim()) {
      throw new Error('Invalid pack entry in pack-catalog.json');
    }
    if (entry.path) {
      const packAbs = resolveSafeRelativePath(extractedDir, entry.path, `pack[${entry.id}].path`);
      if (!existsSync(packAbs) || !statSync(packAbs).isDirectory()) {
        throw new Error(`Pack directory declared in pack-catalog.json is missing: ${entry.path}`);
      }
    }
  }
  return {
    solution: String(catalog.solution || productName || DEFAULT_AGENT_PACK_CONFIG.solution).trim(),
    solutionVersion: String(catalog.solutionVersion || '0.0.0').trim(),
    kind: 'agent-pack',
    gitRevision: catalog.gitRevision ?? null,
    packCount: Number.isInteger(catalog.packCount) ? catalog.packCount : packs.length,
    packs,
    extractSubdir,
  };
}

function chmodTreeReadable(rootPath) {
  const st = lstatSync(rootPath);
  if (st.isSymbolicLink()) return;
  if (st.isDirectory()) {
    chmodSync(rootPath, 0o755);
    for (const entry of readdirSync(rootPath)) {
      chmodTreeReadable(join(rootPath, entry));
    }
  } else if (st.isFile()) {
    const mode = (st.mode & 0o111) !== 0 ? 0o755 : 0o644;
    chmodSync(rootPath, mode);
  }
}

function writeJsonAtomic(filePath, data) {
  const parent = dirname(filePath);
  mkdirSync(parent, { recursive: true });
  const tmpPath = join(parent, `.tmp.${process.pid}.${Date.now()}.json`);
  writeFileSync(tmpPath, JSON.stringify(data, null, 2) + '\n', { mode: 0o644 });
  renameSync(tmpPath, filePath);
}

export function installPackVm(
  extractedDir,
  packsDir,
  digest,
  { extractSubdir = 'packs', productName = null, allowedRoots = null, env = process.env } = {},
) {
  if (!SHA256_REGEX.test(digest)) {
    throw new Error(`Invalid agent-pack digest: ${digest}`);
  }
  assertNoSymlinksRecursive(extractedDir, 'agent-pack archive');
  const validatedPacksDir = validatePackTargetDir(packsDir, {
    allowedRoots,
    env,
    allowExplicitOverride: true,
    requireInsideRoot: true,
  });
  const catalog = parsePackCatalog(extractedDir, { extractSubdir, productName });
  const absPacksDir = resolve(validatedPacksDir);
  const parentDir = dirname(absPacksDir);
  const releasesDir = join(parentDir, '.packs-releases');
  mkdirSync(releasesDir, { recursive: true, mode: 0o755 });

  const stageDir = join(releasesDir, `.stage.${digest}.${process.pid}.${Date.now()}`);
  const finalReleaseDir = join(releasesDir, digest);
  mkdirSync(stageDir, { recursive: true, mode: 0o755 });
  try {
    const srcPacks = resolveSafeRelativePath(extractedDir, extractSubdir, 'extractSubdir');
    cpSync(srcPacks, stageDir, { recursive: true });
    cpSync(join(extractedDir, 'pack-catalog.json'), join(stageDir, 'pack-catalog.json'));
    const schemasSrc = join(extractedDir, 'schemas');
    if (existsSync(schemasSrc)) {
      const schemasStat = lstatSync(schemasSrc);
      if (schemasStat.isSymbolicLink()) {
        throw new Error('Symlink is not allowed for agent-pack schemas/');
      }
      if (schemasStat.isDirectory()) {
        cpSync(schemasSrc, join(stageDir, 'schemas'), { recursive: true });
      }
    }
    assertNoSymlinksRecursive(stageDir, 'staged agent-pack');
    chmodTreeReadable(stageDir);

    if (existsSync(finalReleaseDir)) {
      rmSync(stageDir, { recursive: true, force: true });
    } else {
      renameSync(stageDir, finalReleaseDir);
    }
  } catch (err) {
    rmSync(stageDir, { recursive: true, force: true });
    throw err;
  }

  // Atomically point `absPacksDir` at `finalReleaseDir`.
  let needsDirReplace = false;
  if (existsSync(absPacksDir)) {
    const st = lstatSync(absPacksDir);
    if (st.isDirectory() && !st.isSymbolicLink()) {
      needsDirReplace = true;
    }
  }

  const tmpLink = join(parentDir, `.packs-link.${process.pid}.${Date.now()}`);
  symlinkSync(finalReleaseDir, tmpLink);
  try {
    if (needsDirReplace) {
      const backupDir = join(parentDir, `.packs-prev.${process.pid}.${Date.now()}`);
      renameSync(absPacksDir, backupDir);
      try {
        renameSync(tmpLink, absPacksDir);
      } catch (swapErr) {
        renameSync(backupDir, absPacksDir);
        throw swapErr;
      }
      rmSync(backupDir, { recursive: true, force: true });
    } else {
      renameSync(tmpLink, absPacksDir);
    }
  } catch (err) {
    rmSync(tmpLink, { force: true });
    throw err;
  }

  return {
    ...catalog,
    packsDir: absPacksDir,
    releaseDir: finalReleaseDir,
  };
}

function extractK8sDocKindAndName(doc) {
  const lines = String(doc ?? '').replace(/\r\n/g, '\n').split('\n');
  let kind = null;
  let name = null;
  let docBaseIndent = null;

  for (let i = 0; i < lines.length; i += 1) {
    const clean = stripYamlComment(lines[i]);
    const trimmed = clean.trim();
    if (!trimmed || trimmed === '---' || trimmed === '...') continue;
    const indent = clean.match(/^ */)[0].length;
    if (docBaseIndent === null) docBaseIndent = indent;
    if (indent !== docBaseIndent) continue;
    if (trimmed === '-' || trimmed.startsWith('- ')) continue;
    const kv = splitKeyValue(trimmed);
    if (!kv) continue;

    if (kv.key === 'kind' && kv.rest) {
      kind = String(parseYamlScalar(kv.rest) ?? '').trim();
    } else if (kv.key === 'metadata') {
      if (kv.rest) {
        const parsed = parseYamlScalar(kv.rest);
        if (isPlainObject(parsed) && parsed.name !== undefined && parsed.name !== null) {
          name = String(parsed.name).trim();
        }
      } else {
        let childIndent = -1;
        for (let j = i + 1; j < lines.length; j += 1) {
          const childClean = stripYamlComment(lines[j]);
          const childTrimmed = childClean.trim();
          if (!childTrimmed) continue;
          const ind = childClean.match(/^ */)[0].length;
          if (ind <= docBaseIndent) break;
          if (childIndent < 0) childIndent = ind;
          if (ind !== childIndent) continue;
          if (childTrimmed === '-' || childTrimmed.startsWith('- ')) continue;
          const childKv = splitKeyValue(childTrimmed);
          if (childKv && childKv.key === 'name' && childKv.rest) {
            name = String(parseYamlScalar(childKv.rest) ?? '').trim();
            break;
          }
        }
      }
    }
  }
  return { kind, name };
}

function stripTopLevelYamlBlock(yamlText, targetKey) {
  const lines = String(yamlText ?? '').replace(/\r\n/g, '\n').split('\n');
  const out = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const clean = stripYamlComment(line);
    const trimmed = clean.trim();
    const indent = clean.match(/^ */)[0].length;
    const kv = indent === 0 && trimmed && !trimmed.startsWith('-') ? splitKeyValue(trimmed) : null;
    if (kv && kv.key === targetKey) {
      i += 1;
      if (kv.rest !== '') {
        continue;
      }
      while (i < lines.length) {
        const nextLine = lines[i];
        const nextClean = stripYamlComment(nextLine);
        const nextTrimmed = nextClean.trim();
        if (!nextTrimmed) {
          let look = i + 1;
          while (look < lines.length && !stripYamlComment(lines[look]).trim()) {
            look += 1;
          }
          if (look < lines.length) {
            const aheadClean = stripYamlComment(lines[look]);
            const aheadTrimmed = aheadClean.trim();
            const aheadIndent = aheadClean.match(/^ */)[0].length;
            if (aheadIndent > 0 || aheadTrimmed === '-' || aheadTrimmed.startsWith('- ')) {
              i += 1;
              continue;
            }
          }
          break;
        }
        const nextIndent = nextClean.match(/^ */)[0].length;
        if (nextIndent > 0 || nextTrimmed === '-' || nextTrimmed.startsWith('- ')) {
          i += 1;
          continue;
        }
        break;
      }
      continue;
    }
    out.push(line);
    i += 1;
  }
  return out.join('\n');
}

export function prepareK8sOverlay(sourceOverlayDir, destOverlayDir, {
  targetNamespace,
  ociImage,
  deployments,
  defaultRepository = null,
}) {
  assertNoSymlinksRecursive(sourceOverlayDir, 'kustomize overlay');
  const { normalized, repository, digest } = splitOciImage(ociImage);
  const validDeps = validateK8sDeployments(deployments);
  const depMap = new Map(validDeps.map(d => [d.name, d.container]));

  rmSync(destOverlayDir, { recursive: true, force: true });
  mkdirSync(dirname(destOverlayDir), { recursive: true });
  cpSync(sourceOverlayDir, destOverlayDir, { recursive: true });

  const discoveredRepos = new Set();
  if (defaultRepository) discoveredRepos.add(defaultRepository);
  discoveredRepos.add(repository);

  const patchedFiles = [];

  // Patch Deployment manifests directly with pinned digest image so both
  // `kubectl apply -k` and raw manifest consumers see the signed digest.
  for (const entry of readdirSync(destOverlayDir).sort()) {
    if (!entry.endsWith('.yaml') && !entry.endsWith('.yml')) continue;
    if (entry === 'kustomization.yaml' || entry === 'kustomization.yml') continue;
    const filePath = join(destOverlayDir, entry);
    if (!lstatSync(filePath).isFile()) continue;
    const original = readFileSync(filePath, 'utf8');
    const docs = original.split(/^---\s*$/m);
    let fileChanged = false;
    const updatedDocs = docs.map(doc => {
      const { kind, name: depName } = extractK8sDocKindAndName(doc);
      if (kind !== 'Deployment' || !depName) return doc;
      const expectedContainer = depMap.get(depName);
      if (!expectedContainer) return doc;

      const lines = doc.split('\n');
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        const indent = line.match(/^ */)[0].length;
        const trimmed = stripYamlComment(line).trim();
        if (trimmed !== 'containers:') continue;

        const containersIndent = indent;
        let blockEnd = i + 1;
        while (blockEnd < lines.length) {
          const t = stripYamlComment(lines[blockEnd]).trim();
          if (t) {
            const ind = lines[blockEnd].match(/^ */)[0].length;
            if (ind < containersIndent || (ind === containersIndent && !t.startsWith('-') && t !== '-')) {
              break;
            }
          }
          blockEnd += 1;
        }

        // Determine the exact indentation level of list items directly under `containers:`.
        let itemDashIndent = -1;
        for (let j = i + 1; j < blockEnd; j += 1) {
          const t = stripYamlComment(lines[j]).trim();
          if (!t) continue;
          if (t === '-' || t.startsWith('- ')) {
            itemDashIndent = lines[j].match(/^ */)[0].length;
            break;
          }
        }
        if (itemDashIndent < 0) {
          i = blockEnd - 1;
          continue;
        }

        const itemStarts = [];
        for (let j = i + 1; j < blockEnd; j += 1) {
          const t = stripYamlComment(lines[j]).trim();
          if (!t) continue;
          const ind = lines[j].match(/^ */)[0].length;
          if (ind === itemDashIndent && (t === '-' || t.startsWith('- '))) {
            itemStarts.push(j);
          }
        }

        for (let s = 0; s < itemStarts.length; s += 1) {
          const startIdx = itemStarts[s];
          const endIdx = s + 1 < itemStarts.length ? itemStarts[s + 1] : blockEnd;

          const startLine = lines[startIdx];
          const dashPrefixMatch = startLine.slice(itemDashIndent).match(/^-[ \t]*/);
          const afterDashRaw = startLine.slice(itemDashIndent + (dashPrefixMatch ? dashPrefixMatch[0].length : 1));
          const afterDashClean = stripYamlComment(afterDashRaw).trim();

          let directFieldIndent = -1;
          if (afterDashClean) {
            directFieldIndent = itemDashIndent + (dashPrefixMatch ? dashPrefixMatch[0].length : 2);
          } else {
            for (let k = startIdx + 1; k < endIdx; k += 1) {
              const t = stripYamlComment(lines[k]).trim();
              if (!t) continue;
              const ind = lines[k].match(/^ */)[0].length;
              if (ind > itemDashIndent) {
                directFieldIndent = ind;
                break;
              }
            }
          }

          let containerName = null;
          let imageLineIdx = -1;

          if (afterDashClean) {
            const firstKv = splitKeyValue(afterDashClean);
            if (firstKv) {
              if (firstKv.key === 'name') {
                containerName = String(parseYamlScalar(firstKv.rest) ?? '').trim();
              } else if (firstKv.key === 'image') {
                imageLineIdx = startIdx;
              }
            }
          }

          if (directFieldIndent >= 0) {
            for (let k = startIdx + 1; k < endIdx; k += 1) {
              const t = stripYamlComment(lines[k]).trim();
              if (!t) continue;
              const ind = lines[k].match(/^ */)[0].length;
              if (ind !== directFieldIndent) continue;
              if (t === '-' || t.startsWith('- ')) continue;
              const kv = splitKeyValue(t);
              if (!kv) continue;
              if (kv.key === 'name') {
                containerName = String(parseYamlScalar(kv.rest) ?? '').trim();
              } else if (kv.key === 'image') {
                imageLineIdx = k;
              }
            }
          }

          if (containerName === expectedContainer && imageLineIdx >= 0) {
            const imgLine = lines[imageLineIdx];
            const imgMatch = imgLine.match(/^([ \t]*(?:-[ \t]+)?image:[ \t]*)([^#\n]+?)([ \t]*#.*)?$/);
            if (imgMatch) {
              const rawImg = imgMatch[2].trim().replace(/^["']|["']$/g, '');
              const rawRepo = rawImg.includes('@')
                ? rawImg.slice(0, rawImg.indexOf('@'))
                : (rawImg.lastIndexOf(':') > rawImg.lastIndexOf('/') ? rawImg.slice(0, rawImg.lastIndexOf(':')) : rawImg);
              if (rawRepo) discoveredRepos.add(rawRepo);
              lines[imageLineIdx] = `${imgMatch[1]}${normalized}${imgMatch[3] || ''}`;
              fileChanged = true;
            }
          }
        }

        i = blockEnd - 1;
      }
      return lines.join('\n');
    });

    if (fileChanged) {
      writeFileSync(filePath, updatedDocs.join('---'));
      patchedFiles.push(entry);
    }
  }

  // Update kustomization.yaml: align namespace to targetNamespace, strip
  // namespace.yaml resource creation, and pin Kustomize `images:` entries.
  const kustFile = existsSync(join(destOverlayDir, 'kustomization.yaml'))
    ? join(destOverlayDir, 'kustomization.yaml')
    : (existsSync(join(destOverlayDir, 'kustomization.yml')) ? join(destOverlayDir, 'kustomization.yml') : null);
  if (kustFile) {
    let kust = readFileSync(kustFile, 'utf8');
    if (/^namespace:\s*.+$/m.test(kust)) {
      kust = kust.replace(/^namespace:\s*.+$/m, `namespace: ${targetNamespace}`);
    } else {
      kust = `${kust.trimEnd()}\nnamespace: ${targetNamespace}\n`;
    }
    kust = kust.replace(/^[ \t]*-[ \t]*namespace\.yaml[ \t]*\r?\n?/gm, '');
    // Strip any existing top-level images: block (including column-0 sequence items) before appending pinned digest mappings.
    kust = stripTopLevelYamlBlock(kust, 'images');
    const imageLines = ['images:'];
    for (const repo of [...discoveredRepos].sort()) {
      imageLines.push(`  - name: ${repo}`);
      imageLines.push(`    newName: ${repository}`);
      imageLines.push(`    digest: ${digest}`);
    }
    kust = `${kust.trimEnd()}\n${imageLines.join('\n')}\n`;
    writeFileSync(kustFile, kust);
  }

  return {
    overlayDir: destOverlayDir,
    namespace: targetNamespace,
    image: normalized,
    deployments: validDeps,
    patchedFiles,
  };
}

function buildVmReceipt({
  mode,
  op,
  target,
  digest,
  stateFile,
  releaseDir,
  migrationMode,
  units,
  packsDir,
  packInfo,
  ociImage,
  unhealthyReason = null,
}) {
  const existing = stateFile && existsSync(stateFile)
    ? JSON.parse(readFileSync(stateFile, 'utf8'))
    : null;

  if (mode === 'agent') {
    const desc = parseReleaseDescriptor(releaseDir, {
      env: { ...process.env, ...(ociImage ? { MDN_OCI_IMAGE: ociImage } : {}) },
    });
    const requestedOci = normalizeOciImage(ociImage);
    if (op === 'verify') {
      if (!isPlainObject(existing)) {
        throw new Error(`Missing persisted VM installation receipt at ${stateFile}`);
      }
      if (existing.digest !== digest) {
        throw new Error(`Persisted installation digest (${existing.digest}) does not match expected ${digest}`);
      }
      if (requestedOci && existing.ociImage && requestedOci !== existing.ociImage) {
        throw new Error(`Expected ociImage (${requestedOci}) does not match persisted installation ociImage (${existing.ociImage})`);
      }
    }

    const preservedComponents = {};
    if (isPlainObject(existing?.components)) {
      for (const [k, v] of Object.entries(existing.components)) {
        if (k !== desc.solution && isPlainObject(v)) {
          preservedComponents[k] = cloneJson(v);
        }
      }
    }

    const resolvedOci = requestedOci || desc.ociImage || existing?.ociImage || null;
    const baseComponent = {
      version: desc.solutionVersion,
      archiveDigest: digest,
      kind: 'agent',
      ...(desc.gitRevision ? { gitRevision: desc.gitRevision } : {}),
      ...(resolvedOci ? { ociImage: resolvedOci } : {}),
    };

    const installation = {
      instance: target,
      solution: desc.solution,
      solutionVersion: desc.solutionVersion,
      kind: 'agent',
      digest,
      gitRevision: desc.gitRevision,
      ociImage: resolvedOci,
      migrationMode: op === 'verify'
        ? (existing?.migrationMode || migrationMode || desc.defaultMigrationMode)
        : (migrationMode || desc.defaultMigrationMode || existing?.migrationMode),
      rolloutDescriptor: desc.rolloutDescriptor,
      installDir: releaseDir,
      units,
      ...(existing?.agentPackDigest ? { agentPackDigest: existing.agentPackDigest } : {}),
      ...(existing?.packsDir ? { packsDir: existing.packsDir } : {}),
      components: {
        [desc.solution]: baseComponent,
        ...preservedComponents,
      },
      ...(unhealthyReason
        ? {
          health: { status: 'unhealthy', lastVerifiedAt: null },
          blockedReason: unhealthyReason,
        }
        : {}),
    };

    if (op === 'apply' && stateFile) {
      writeJsonAtomic(stateFile, installation);
    }
    return { target, digest, installation };
  }

  if (mode === 'agent-pack') {
    const desc = releaseDir && existsSync(join(releaseDir, 'release-descriptor.json'))
      ? parseReleaseDescriptor(releaseDir)
      : null;

    if (op === 'verify') {
      if (!isPlainObject(existing)) {
        throw new Error(`Missing persisted VM installation receipt at ${stateFile}`);
      }
      const comps = isPlainObject(existing.components) ? Object.values(existing.components) : [];
      const matched = existing.agentPackDigest === digest ||
        comps.some(c => isPlainObject(c) && c.kind === 'agent-pack' && c.archiveDigest === digest);
      if (!matched) {
        throw new Error(`Active installation receipt does not contain agent-pack digest ${digest}`);
      }
      const effectivePacksDir = packsDir || existing.packsDir;
      if (effectivePacksDir) {
        const liveCatalogPath = join(effectivePacksDir, 'pack-catalog.json');
        if (!existsSync(liveCatalogPath)) {
          throw new Error(`Missing live pack-catalog.json at ${liveCatalogPath}`);
        }
        const liveCatalog = JSON.parse(readFileSync(liveCatalogPath, 'utf8'));
        const recordedComp = existing.components?.[liveCatalog.solution || 'mdn-agents-packs'];
        if (recordedComp && liveCatalog.solutionVersion && recordedComp.version !== liveCatalog.solutionVersion) {
          throw new Error(
            `Live pack-catalog.json version (${liveCatalog.solutionVersion}) diverges from receipt (${recordedComp.version})`,
          );
        }
      }
      const installation = {
        ...cloneJson(existing),
        units,
      };
      return { target, digest, installation };
    }

    if (!isPlainObject(packInfo)) {
      throw new Error('agent-pack apply requires parsed pack catalog info');
    }
    const baseSolution = existing?.solution || desc?.solution || 'mdn-agents';
    const baseVersion = existing?.solutionVersion || desc?.solutionVersion || '0.0.0';
    const baseDigest = existing?.digest || null;
    const baseComponents = isPlainObject(existing?.components) ? cloneJson(existing.components) : {};
    if (!baseComponents[baseSolution] && (baseDigest || desc)) {
      baseComponents[baseSolution] = {
        version: baseVersion,
        ...(baseDigest ? { archiveDigest: baseDigest } : {}),
        kind: 'agent',
        ...(desc?.gitRevision ? { gitRevision: desc.gitRevision } : {}),
        ...(desc?.ociImage ? { ociImage: desc.ociImage } : {}),
      };
    }

    const packComp = {
      version: packInfo.solutionVersion,
      archiveDigest: digest,
      kind: 'agent-pack',
      ...(packInfo.gitRevision ? { gitRevision: packInfo.gitRevision } : {}),
      packCount: packInfo.packCount,
      packs: packInfo.packs,
      packsDir: packInfo.packsDir || packsDir,
    };
    baseComponents[packInfo.solution] = packComp;

    const installation = {
      ...(isPlainObject(existing) ? cloneJson(existing) : {}),
      instance: target,
      solution: baseSolution,
      solutionVersion: baseVersion,
      kind: 'agent',
      digest: baseDigest,
      gitRevision: existing?.gitRevision ?? desc?.gitRevision ?? null,
      ociImage: existing?.ociImage ?? desc?.ociImage ?? null,
      migrationMode: existing?.migrationMode ?? desc?.defaultMigrationMode ?? 'online',
      rolloutDescriptor: existing?.rolloutDescriptor ?? desc?.rolloutDescriptor ?? 'deploy/apollo/rollout-descriptor.yaml',
      ...(releaseDir ? { installDir: releaseDir } : {}),
      units,
      agentPackDigest: digest,
      packsDir: packInfo.packsDir || packsDir,
      components: baseComponents,
    };

    if (stateFile) {
      writeJsonAtomic(stateFile, installation);
    }
    return { target, digest, installation };
  }

  throw new Error(`Unsupported VM receipt mode: ${mode}`);
}

function buildImagesMap(deploymentsReadback) {
  const images = {};
  for (const [depName, info] of Object.entries(deploymentsReadback)) {
    if (!isPlainObject(info) || !info.image) continue;
    images[depName] = info.image;
    if (info.container && !images[info.container]) {
      images[info.container] = info.image;
    }
  }
  return images;
}

function buildConfigMapManifest(name, namespace, labels, annotations, data) {
  return {
    apiVersion: 'v1',
    kind: 'ConfigMap',
    metadata: {
      name,
      namespace,
      labels,
      annotations,
    },
    data,
  };
}

function buildK8sReceipt({
  mode,
  op,
  target,
  digest,
  existingRecord,
  descriptor,
  migrationMode,
  ociImage,
  deploymentsReadback,
  packInfo,
  livePackCatalog,
  livePackDigest = null,
  packsMode = 'exec',
  packsDir,
  packsConfigMap,
  releaseConfigMap,
  outReleaseCmFile,
  outPacksCmFile,
}) {
  const existingInst = isPlainObject(existingRecord?.installation)
    ? existingRecord.installation
    : (isPlainObject(existingRecord) && existingRecord.solution ? existingRecord : null);
  const existingDesc = isPlainObject(existingRecord?.descriptor) ? existingRecord.descriptor : null;

  const images = buildImagesMap(deploymentsReadback);

  if (mode === 'agent') {
    const requestedOci = normalizeOciImage(ociImage);
    if (op === 'verify') {
      if (!isPlainObject(existingInst)) {
        throw new Error(`Missing persisted Kubernetes release metadata ConfigMap "${releaseConfigMap}"`);
      }
      if (existingInst.digest !== digest) {
        throw new Error(`Active cluster release digest (${existingInst.digest}) does not match expected ${digest}`);
      }
      if (requestedOci && existingInst.ociImage && requestedOci !== existingInst.ociImage) {
        throw new Error(`Expected ociImage (${requestedOci}) does not match active cluster ociImage (${existingInst.ociImage})`);
      }
    }

    const solution = descriptor?.solution || existingInst?.solution || process.env.MDN_PRODUCT_NAME || 'mdn-agents';
    const solutionVersion = descriptor?.solutionVersion || process.env.MDN_PRODUCT_VERSION || existingInst?.solutionVersion || '0.0.0';
    const gitRevision = descriptor?.gitRevision ?? existingInst?.gitRevision ?? null;
    const resolvedOci = requestedOci || descriptor?.ociImage || existingInst?.ociImage || null;
    const rolloutDescriptor = descriptor?.rolloutDescriptor || existingInst?.rolloutDescriptor || 'deploy/apollo/rollout-descriptor.yaml';
    const kustomizeOverlay = descriptor?.kubernetes?.kustomizeOverlay || existingInst?.kustomizeOverlay || 'deploy/k8s';
    const probes = descriptor?.kubernetes?.probes || existingInst?.probes || {
      livenessPath: '/healthz',
      readinessPath: '/readyz',
      port: 8787,
    };

    const preservedComponents = {};
    if (isPlainObject(existingInst?.components)) {
      for (const [k, v] of Object.entries(existingInst.components)) {
        if (k !== solution && isPlainObject(v)) {
          preservedComponents[k] = cloneJson(v);
        }
      }
    }

    const baseComponent = {
      version: solutionVersion,
      archiveDigest: digest,
      kind: 'agent',
      ...(gitRevision ? { gitRevision } : {}),
      ...(resolvedOci ? { ociImage: resolvedOci } : {}),
    };

    const installation = {
      instance: target,
      solution,
      solutionVersion,
      kind: 'agent',
      digest,
      gitRevision,
      ociImage: resolvedOci,
      migrationMode: op === 'verify'
        ? (existingInst?.migrationMode || migrationMode || descriptor?.defaultMigrationMode || 'online')
        : (migrationMode || descriptor?.defaultMigrationMode || existingInst?.migrationMode || 'online'),
      rolloutDescriptor,
      kustomizeOverlay,
      namespace: target,
      deployments: deploymentsReadback,
      images,
      probes,
      ...(existingInst?.agentPackDigest ? { agentPackDigest: existingInst.agentPackDigest } : {}),
      ...(existingInst?.packsDir ? { packsDir: existingInst.packsDir } : {}),
      ...(existingInst?.packsConfigMap ? { packsConfigMap: existingInst.packsConfigMap } : {}),
      components: {
        [solution]: baseComponent,
        ...preservedComponents,
      },
    };

    const persistedDescriptor = {
      deployments: descriptor?.kubernetes?.deployments ?? existingDesc?.deployments ?? DEFAULT_K8S_DEPLOYMENTS,
      agentPack: descriptor?.agentPack ?? existingDesc?.agentPack ?? DEFAULT_AGENT_PACK_CONFIG,
    };

    if (op === 'apply' && outReleaseCmFile) {
      const cm = buildConfigMapManifest(
        releaseConfigMap,
        target,
        {
          'app.kubernetes.io/managed-by': 'mdn-apollo',
          'app.kubernetes.io/name': solution,
          'apollo.mdn.io/product-kind': 'agent',
        },
        {
          'apollo.mdn.io/solution': solution,
          'apollo.mdn.io/solution-version': solutionVersion,
          'apollo.mdn.io/archive-digest': digest,
          ...(resolvedOci ? { 'apollo.mdn.io/oci-image': resolvedOci } : {}),
          ...(installation.agentPackDigest ? { 'apollo.mdn.io/agent-pack-digest': installation.agentPackDigest } : {}),
        },
        {
          'release.json': JSON.stringify({ installation, descriptor: persistedDescriptor }),
        },
      );
      writeFileSync(outReleaseCmFile, JSON.stringify(cm, null, 2) + '\n');
    }

    return { target, digest, installation };
  }

  if (mode === 'agent-pack') {
    if (op === 'verify') {
      if (!isPlainObject(existingInst)) {
        throw new Error(`Missing persisted Kubernetes release metadata ConfigMap "${releaseConfigMap}"`);
      }
      const comps = isPlainObject(existingInst.components) ? Object.values(existingInst.components) : [];
      const matched = existingInst.agentPackDigest === digest ||
        comps.some(c => isPlainObject(c) && c.kind === 'agent-pack' && c.archiveDigest === digest);
      if (!matched) {
        throw new Error(`Active cluster release metadata does not contain agent-pack digest ${digest}`);
      }
      if (!isPlainObject(livePackCatalog)) {
        throw new Error(
          `Missing live cluster pack-catalog.json readback (mode=${packsMode}) for agent-pack digest ${digest}`,
        );
      }
      const trimmedLiveDigest = livePackDigest !== null && livePackDigest !== undefined
        ? String(livePackDigest).trim()
        : '';
      if (!trimmedLiveDigest) {
        throw new Error(
          `Missing live cluster agent-pack digest readback (mode=${packsMode}) for expected ${digest}`,
        );
      }
      if (trimmedLiveDigest !== digest) {
        throw new Error(
          `Live cluster agent-pack digest (${trimmedLiveDigest}) does not match expected ${digest}`,
        );
      }
      const packSol = livePackCatalog.solution || 'mdn-agents-packs';
      const recorded = existingInst.components?.[packSol];
      if (!isPlainObject(recorded) || recorded.archiveDigest !== digest) {
        throw new Error(
          `Live cluster pack-catalog.json solution (${packSol}) does not match active agent-pack digest ${digest}`,
        );
      }
      if (livePackCatalog.solutionVersion && recorded.version !== livePackCatalog.solutionVersion) {
        throw new Error(
          `Live cluster pack-catalog.json version (${livePackCatalog.solutionVersion}) diverges from metadata (${recorded.version})`,
        );
      }
      if (Number.isInteger(livePackCatalog.packCount) && recorded.packCount !== livePackCatalog.packCount) {
        throw new Error(
          `Live cluster pack-catalog.json packCount (${livePackCatalog.packCount}) diverges from metadata (${recorded.packCount})`,
        );
      }
      const installation = {
        ...cloneJson(existingInst),
        deployments: deploymentsReadback,
        images,
      };
      return { target, digest, installation };
    }

    if (!isPlainObject(packInfo)) {
      throw new Error('agent-pack K8s apply requires parsed pack catalog info');
    }
    const baseSolution = existingInst?.solution || 'mdn-agents';
    const baseVersion = existingInst?.solutionVersion || '0.0.0';
    const baseDigest = existingInst?.digest || null;
    const baseOci = existingInst?.ociImage || images.api || Object.values(images)[0] || null;
    const baseComponents = isPlainObject(existingInst?.components) ? cloneJson(existingInst.components) : {};
    if (!baseComponents[baseSolution]) {
      baseComponents[baseSolution] = {
        version: baseVersion,
        ...(baseDigest ? { archiveDigest: baseDigest } : {}),
        kind: 'agent',
        ...(baseOci ? { ociImage: baseOci } : {}),
      };
    }

    baseComponents[packInfo.solution] = {
      version: packInfo.solutionVersion,
      archiveDigest: digest,
      kind: 'agent-pack',
      ...(packInfo.gitRevision ? { gitRevision: packInfo.gitRevision } : {}),
      packCount: packInfo.packCount,
      packs: packInfo.packs,
      packsDir,
    };

    const installation = {
      ...(isPlainObject(existingInst) ? cloneJson(existingInst) : {}),
      instance: target,
      solution: baseSolution,
      solutionVersion: baseVersion,
      kind: 'agent',
      digest: baseDigest,
      gitRevision: existingInst?.gitRevision ?? null,
      ociImage: baseOci,
      migrationMode: existingInst?.migrationMode ?? 'online',
      rolloutDescriptor: existingInst?.rolloutDescriptor ?? 'deploy/apollo/rollout-descriptor.yaml',
      kustomizeOverlay: existingInst?.kustomizeOverlay ?? 'deploy/k8s',
      namespace: target,
      deployments: deploymentsReadback,
      images,
      probes: existingInst?.probes ?? { livenessPath: '/healthz', readinessPath: '/readyz', port: 8787 },
      agentPackDigest: digest,
      packsDir,
      packsConfigMap,
      components: baseComponents,
    };

    const persistedDescriptor = existingDesc ?? {
      deployments: DEFAULT_K8S_DEPLOYMENTS,
      agentPack: DEFAULT_AGENT_PACK_CONFIG,
    };

    if (outPacksCmFile) {
      const packsCm = buildConfigMapManifest(
        packsConfigMap,
        target,
        {
          'app.kubernetes.io/managed-by': 'mdn-apollo',
          'app.kubernetes.io/name': packInfo.solution,
          'apollo.mdn.io/product-kind': 'agent-pack',
        },
        {
          'apollo.mdn.io/solution': packInfo.solution,
          'apollo.mdn.io/solution-version': packInfo.solutionVersion,
          'apollo.mdn.io/archive-digest': digest,
        },
        {
          'pack-catalog.json': JSON.stringify({
            solution: packInfo.solution,
            solutionVersion: packInfo.solutionVersion,
            kind: 'agent-pack',
            gitRevision: packInfo.gitRevision,
            packCount: packInfo.packCount,
            packs: packInfo.packs,
          }),
        },
      );
      writeFileSync(outPacksCmFile, JSON.stringify(packsCm, null, 2) + '\n');
    }

    if (outReleaseCmFile) {
      const releaseCm = buildConfigMapManifest(
        releaseConfigMap,
        target,
        {
          'app.kubernetes.io/managed-by': 'mdn-apollo',
          'app.kubernetes.io/name': baseSolution,
          'apollo.mdn.io/product-kind': 'agent',
        },
        {
          'apollo.mdn.io/solution': baseSolution,
          'apollo.mdn.io/solution-version': baseVersion,
          ...(baseDigest ? { 'apollo.mdn.io/archive-digest': baseDigest } : {}),
          ...(baseOci ? { 'apollo.mdn.io/oci-image': baseOci } : {}),
          'apollo.mdn.io/agent-pack-digest': digest,
        },
        {
          'release.json': JSON.stringify({ installation, descriptor: persistedDescriptor }),
        },
      );
      writeFileSync(outReleaseCmFile, JSON.stringify(releaseCm, null, 2) + '\n');
    }

    return { target, digest, installation };
  }

  throw new Error(`Unsupported K8s receipt mode: ${mode}`);
}

function parseCliFlags(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq > 0) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
        flags[arg.slice(2)] = argv[++i];
      } else {
        flags[arg.slice(2)] = 'true';
      }
    } else {
      positional.push(arg);
    }
  }
  return { flags, positional };
}

function readJsonFileIfPresent(filePath) {
  if (!filePath || !existsSync(filePath)) return null;
  const raw = readFileSync(filePath, 'utf8').trim();
  if (!raw) return null;
  return JSON.parse(raw);
}

async function runCli(argv) {
  const [cmd, ...rest] = argv;
  const { flags, positional } = parseCliFlags(rest);

  if (cmd === 'parse-release') {
    const releaseDir = positional[0];
    if (!releaseDir) throw new Error('Usage: agents-descriptor.mjs parse-release <releaseDir>');
    const parsed = parseReleaseDescriptor(releaseDir);
    console.log(JSON.stringify(parsed));
    return;
  }

  if (cmd === 'parse-pack') {
    const extractedDir = positional[0];
    if (!extractedDir) throw new Error('Usage: agents-descriptor.mjs parse-pack <extractedDir>');
    const parsed = parsePackCatalog(extractedDir, {
      extractSubdir: flags['extract-subdir'] || 'packs',
      productName: flags['product-name'] || process.env.MDN_PRODUCT_NAME || null,
    });
    console.log(JSON.stringify(parsed));
    return;
  }

  if (cmd === 'install-pack-vm') {
    const [extractedDir, packsDir, digest] = positional;
    if (!extractedDir || !packsDir || !digest) {
      throw new Error('Usage: agents-descriptor.mjs install-pack-vm <extractedDir> <packsDir> <digest>');
    }
    const res = installPackVm(extractedDir, packsDir, digest, {
      extractSubdir: flags['extract-subdir'] || 'packs',
      productName: flags['product-name'] || process.env.MDN_PRODUCT_NAME || null,
    });
    console.log(JSON.stringify(res));
    return;
  }

  if (cmd === 'validate-pack-target-dir') {
    const rawDir = positional[0];
    if (!rawDir) throw new Error('Usage: agents-descriptor.mjs validate-pack-target-dir <dir> [--op apply|verify]');
    const canonical = validatePackTargetDir(rawDir, {
      env: process.env,
      allowExplicitOverride: true,
      requireInsideRoot: flags.op !== 'verify',
    });
    console.log(canonical);
    return;
  }

  if (cmd === 'parse-systemd-units') {
    const raw = flags.units !== undefined ? flags.units : process.env.MDN_AGENTS_SYSTEMD_UNITS;
    const units = parseSystemdUnitsOverride(raw) ?? DEFAULT_VM_UNITS;
    for (const u of units) console.log(u);
    return;
  }

  if (cmd === 'resolve-k8s-deployments') {
    const desc = readJsonFileIfPresent(flags['desc-file']);
    const existing = readJsonFileIfPresent(flags['existing-file']);
    const envRaw = flags['env-override'] !== undefined
      ? flags['env-override']
      : process.env.MDN_AGENTS_K8S_DEPLOYMENTS;
    const deps = parseK8sDeploymentsOverride(envRaw)
      ?? (Array.isArray(desc?.kubernetes?.deployments) && desc.kubernetes.deployments.length > 0
        ? validateK8sDeployments(desc.kubernetes.deployments)
        : null)
      ?? (Array.isArray(existing?.descriptor?.deployments) && existing.descriptor.deployments.length > 0
        ? validateK8sDeployments(existing.descriptor.deployments)
        : null)
      ?? DEFAULT_K8S_DEPLOYMENTS;
    if (flags['out-json']) {
      writeFileSync(flags['out-json'], JSON.stringify(deps));
    }
    for (const d of deps) {
      console.log(`${d.name}\t${d.container}`);
    }
    return;
  }

  if (cmd === 'check-http-endpoint') {
    const timeoutMs = Math.max(500, Number(flags['timeout-ms']) || 5000);
    let url;
    if (flags['base-url'] !== undefined || flags.endpoint !== undefined) {
      url = buildSafeVerifyUrl(flags['base-url'], flags.endpoint);
    } else {
      url = positional[0];
      if (!url) throw new Error('Usage: agents-descriptor.mjs check-http-endpoint <url> | --base-url <base> --endpoint <path>');
      const parsed = new URL(url);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error(`Unsupported verify endpoint protocol: ${parsed.protocol}`);
      }
    }
    const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) {
      throw new Error(`Verify endpoint ${url} failed with HTTP ${res.status}`);
    }
    return;
  }

  if (cmd === 'build-vm-receipt') {
    const units = flags['units-file']
      ? readJsonFileIfPresent(flags['units-file']) ?? {}
      : (flags['units-json'] ? JSON.parse(flags['units-json']) : {});
    const packInfo = flags['pack-file']
      ? readJsonFileIfPresent(flags['pack-file'])
      : (flags['pack-json'] ? JSON.parse(flags['pack-json']) : null);
    const out = buildVmReceipt({
      mode: flags.mode,
      op: flags.op,
      target: flags.target,
      digest: flags.digest,
      stateFile: flags['state-file'],
      releaseDir: flags['release-dir'] || null,
      migrationMode: flags['migration-mode'] || null,
      units,
      packsDir: flags['packs-dir'] || null,
      packInfo,
      ociImage: flags['oci-image'] || null,
      unhealthyReason: flags['unhealthy-reason'] || null,
    });
    console.log(JSON.stringify(out));
    return;
  }

  if (cmd === 'prepare-k8s-overlay') {
    const [sourceOverlayDir, destOverlayDir] = positional;
    const deployments = flags['deployments-file']
      ? readJsonFileIfPresent(flags['deployments-file'])
      : JSON.parse(flags['deployments-json'] || '[]');
    const out = prepareK8sOverlay(sourceOverlayDir, destOverlayDir, {
      targetNamespace: flags.namespace,
      ociImage: flags['oci-image'],
      deployments,
      defaultRepository: flags['default-repo'] || null,
    });
    console.log(JSON.stringify(out));
    return;
  }

  if (cmd === 'build-k8s-receipt') {
    const existingRecord = readJsonFileIfPresent(flags['existing-file']);
    const descriptor = readJsonFileIfPresent(flags['descriptor-file']);
    const deploymentsReadback = flags['deployments-readback-file']
      ? readJsonFileIfPresent(flags['deployments-readback-file']) ?? {}
      : JSON.parse(flags['deployments-readback-json'] || '{}');
    const packInfo = readJsonFileIfPresent(flags['pack-file']);
    const livePackCatalog = readJsonFileIfPresent(flags['live-pack-catalog-file']);
    const out = buildK8sReceipt({
      mode: flags.mode,
      op: flags.op,
      target: flags.target,
      digest: flags.digest,
      existingRecord,
      descriptor,
      migrationMode: flags['migration-mode'] || null,
      ociImage: flags['oci-image'] || null,
      deploymentsReadback,
      packInfo,
      livePackCatalog,
      livePackDigest: flags['live-pack-digest'] || null,
      packsMode: flags['packs-mode'] || 'exec',
      packsDir: flags['packs-dir'] || DEFAULT_AGENT_PACK_CONFIG.targetDir,
      packsConfigMap: flags['packs-cm'] || 'mdn-agents-packs-catalog',
      releaseConfigMap: flags['release-cm'] || 'mdn-agents-apollo-release',
      outReleaseCmFile: flags['out-release-cm-file'] || null,
      outPacksCmFile: flags['out-packs-cm-file'] || null,
    });
    console.log(JSON.stringify(out));
    return;
  }

  throw new Error(`Unknown command: ${cmd ?? '(none)'}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  runCli(process.argv.slice(2)).catch(err => {
    process.stderr.write(`${err?.message || String(err)}\n`);
    process.exit(1);
  });
}
