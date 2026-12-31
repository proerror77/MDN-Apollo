// SLO-Metric Automated Canary Analysis for MDN Apollo Wave Rollouts.
// Supports structured Spoke `health.metrics` telemetry, rolling digest summaries,
// canary-vs-baseline regression checks, and SSRF-protected Prometheus PromQL queries.
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { resolvePinnedWebhookAddresses, validateWebhookUrl } from './observability.mjs';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_CUSTOM_METRICS = 64;
const MAX_PROMQL_QUERIES = 16;
const MAX_PROMQL_LENGTH = 1024;
const MAX_PROM_RESPONSE_BYTES = 256 * 1024;

export const STANDARD_METRIC_KEYS = Object.freeze([
  'errorRate',
  'latencyP95Ms',
  'latencyP99Ms',
  'throughputRps',
  'memoryMb',
  'cpuPct',
]);

const ALLOWED_SLO_POLICY_KEYS = new Set([
  'maxErrorRate',
  'maxErrorRateDelta',
  'maxLatencyP95Ms',
  'maxLatencyP95Ratio',
  'maxLatencyP99Ms',
  'maxLatencyP99Ratio',
  'maxMemoryMb',
  'maxCpuPct',
  'minSampleCount',
  'prometheusUrl',
  'promqlQueries',
]);

function badRequest(message, code = 'invalid_slo_input') {
  const err = new Error(message);
  err.statusCode = 400;
  err.code = code;
  return err;
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function optionalFiniteNumber(value, label, { min = -Infinity, max = Infinity, gt = null } = {}) {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw badRequest(`Invalid ${label}: expected finite number`);
  }
  if (gt !== null && !(value > gt)) {
    throw badRequest(`Invalid ${label}: must be strictly greater than ${gt}`);
  }
  if (value < min || value > max) {
    throw badRequest(`Invalid ${label}: must be between ${min} and ${max}`);
  }
  return value;
}

/**
 * Validates and normalizes structured `health.metrics` telemetry reported by Spokes.
 * Returns `null` when undefined/null or empty.
 */
const ALLOWED_HEALTH_METRIC_KEYS = new Set([...STANDARD_METRIC_KEYS, 'custom']);

export function validateHealthMetrics(raw) {
  if (raw === undefined || raw === null) return null;
  if (!isPlainObject(raw)) {
    throw badRequest('Invalid health.metrics: expected JSON object', 'invalid_health_metrics');
  }
  for (const key of Object.keys(raw)) {
    if (FORBIDDEN_KEYS.has(key) || !ALLOWED_HEALTH_METRIC_KEYS.has(key)) {
      throw badRequest(`Unknown health.metrics field: ${key}`, 'invalid_health_metrics');
    }
  }
  const out = {};
  const errorRate = optionalFiniteNumber(raw.errorRate, 'health.metrics.errorRate', { min: 0, max: 1 });
  if (errorRate !== undefined) out.errorRate = errorRate;
  const latencyP95Ms = optionalFiniteNumber(raw.latencyP95Ms, 'health.metrics.latencyP95Ms', { min: 0 });
  if (latencyP95Ms !== undefined) out.latencyP95Ms = latencyP95Ms;
  const latencyP99Ms = optionalFiniteNumber(raw.latencyP99Ms, 'health.metrics.latencyP99Ms', { min: 0 });
  if (latencyP99Ms !== undefined) out.latencyP99Ms = latencyP99Ms;
  const throughputRps = optionalFiniteNumber(raw.throughputRps, 'health.metrics.throughputRps', { min: 0 });
  if (throughputRps !== undefined) out.throughputRps = throughputRps;
  const memoryMb = optionalFiniteNumber(raw.memoryMb, 'health.metrics.memoryMb', { min: 0 });
  if (memoryMb !== undefined) out.memoryMb = memoryMb;
  const cpuPct = optionalFiniteNumber(raw.cpuPct, 'health.metrics.cpuPct', { min: 0, max: 100_000 });
  if (cpuPct !== undefined) out.cpuPct = cpuPct;

  if (raw.custom !== undefined && raw.custom !== null) {
    if (!isPlainObject(raw.custom)) {
      throw badRequest('Invalid health.metrics.custom: expected plain object', 'invalid_health_metrics');
    }
    const keys = Object.keys(raw.custom);
    if (keys.length > MAX_CUSTOM_METRICS) {
      throw badRequest(`health.metrics.custom exceeds maximum of ${MAX_CUSTOM_METRICS} keys`, 'invalid_health_metrics');
    }
    const custom = {};
    for (const key of keys) {
      if (FORBIDDEN_KEYS.has(key) || !/^[a-zA-Z0-9_.:-]{1,64}$/.test(key)) {
        throw badRequest(`Invalid custom metric key: ${key}`, 'invalid_health_metrics');
      }
      const val = raw.custom[key];
      if (typeof val !== 'number' || !Number.isFinite(val)) {
        throw badRequest(`Invalid health.metrics.custom.${key}: expected finite number`, 'invalid_health_metrics');
      }
      custom[key] = val;
    }
    if (Object.keys(custom).length > 0) out.custom = custom;
  }

  return Object.keys(out).length > 0 ? out : null;
}

/**
 * Validates a declarative Wave `sloPolicy` object (with SSRF validation on optional `prometheusUrl`).
 */
export function validateSloPolicy(raw, { allowLoopback = false } = {}) {
  if (raw === undefined || raw === null) return null;
  if (!isPlainObject(raw)) {
    throw badRequest('sloPolicy must be a JSON object', 'invalid_slo_policy');
  }
  for (const key of Object.keys(raw)) {
    if (FORBIDDEN_KEYS.has(key) || !ALLOWED_SLO_POLICY_KEYS.has(key)) {
      throw badRequest(`Unknown sloPolicy field: ${key}`, 'invalid_slo_policy');
    }
  }

  const out = {};
  const maxErrorRate = optionalFiniteNumber(raw.maxErrorRate, 'sloPolicy.maxErrorRate', { min: 0, max: 1 });
  if (maxErrorRate !== undefined) out.maxErrorRate = maxErrorRate;
  const maxErrorRateDelta = optionalFiniteNumber(raw.maxErrorRateDelta, 'sloPolicy.maxErrorRateDelta', { min: 0, max: 1 });
  if (maxErrorRateDelta !== undefined) out.maxErrorRateDelta = maxErrorRateDelta;
  const maxLatencyP95Ms = optionalFiniteNumber(raw.maxLatencyP95Ms, 'sloPolicy.maxLatencyP95Ms', { gt: 0 });
  if (maxLatencyP95Ms !== undefined) out.maxLatencyP95Ms = maxLatencyP95Ms;
  const maxLatencyP95Ratio = optionalFiniteNumber(raw.maxLatencyP95Ratio, 'sloPolicy.maxLatencyP95Ratio', { min: 1 });
  if (maxLatencyP95Ratio !== undefined) out.maxLatencyP95Ratio = maxLatencyP95Ratio;
  const maxLatencyP99Ms = optionalFiniteNumber(raw.maxLatencyP99Ms, 'sloPolicy.maxLatencyP99Ms', { gt: 0 });
  if (maxLatencyP99Ms !== undefined) out.maxLatencyP99Ms = maxLatencyP99Ms;
  const maxLatencyP99Ratio = optionalFiniteNumber(raw.maxLatencyP99Ratio, 'sloPolicy.maxLatencyP99Ratio', { min: 1 });
  if (maxLatencyP99Ratio !== undefined) out.maxLatencyP99Ratio = maxLatencyP99Ratio;
  const maxMemoryMb = optionalFiniteNumber(raw.maxMemoryMb, 'sloPolicy.maxMemoryMb', { gt: 0 });
  if (maxMemoryMb !== undefined) out.maxMemoryMb = maxMemoryMb;
  const maxCpuPct = optionalFiniteNumber(raw.maxCpuPct, 'sloPolicy.maxCpuPct', { gt: 0 });
  if (maxCpuPct !== undefined) out.maxCpuPct = maxCpuPct;

  if (raw.minSampleCount !== undefined && raw.minSampleCount !== null) {
    const n = Number(raw.minSampleCount);
    if (!Number.isSafeInteger(n) || n < 1 || n > 10_000) {
      throw badRequest('sloPolicy.minSampleCount must be an integer between 1 and 10000', 'invalid_slo_policy');
    }
    out.minSampleCount = n;
  } else {
    out.minSampleCount = 1;
  }

  if (raw.prometheusUrl !== undefined && raw.prometheusUrl !== null && raw.prometheusUrl !== '') {
    if (typeof raw.prometheusUrl !== 'string') {
      throw badRequest('sloPolicy.prometheusUrl must be a URL string', 'invalid_slo_policy');
    }
    try {
      out.prometheusUrl = validateWebhookUrl(raw.prometheusUrl.trim(), { allowLoopback }).replace(/\/+$/, '');
    } catch (err) {
      throw badRequest(`Invalid sloPolicy.prometheusUrl: ${err.message}`, 'invalid_slo_policy');
    }
  }

  if (raw.promqlQueries !== undefined && raw.promqlQueries !== null) {
    if (!isPlainObject(raw.promqlQueries)) {
      throw badRequest('sloPolicy.promqlQueries must be an object mapping metric names to PromQL strings', 'invalid_slo_policy');
    }
    const keys = Object.keys(raw.promqlQueries);
    if (keys.length > MAX_PROMQL_QUERIES) {
      throw badRequest(`sloPolicy.promqlQueries exceeds maximum of ${MAX_PROMQL_QUERIES} queries`, 'invalid_slo_policy');
    }
    const queries = {};
    for (const k of keys) {
      if (FORBIDDEN_KEYS.has(k) || !/^[a-zA-Z0-9_.:-]{1,64}$/.test(k)) {
        throw badRequest(`Invalid sloPolicy.promqlQueries key: ${k}`, 'invalid_slo_policy');
      }
      const q = raw.promqlQueries[k];
      if (typeof q !== 'string' || !q.trim() || q.length > MAX_PROMQL_LENGTH) {
        throw badRequest(`Invalid PromQL query for ${k}`, 'invalid_slo_policy');
      }
      queries[k] = q.trim();
    }
    if (Object.keys(queries).length > 0) out.promqlQueries = queries;
  }

  const hasThreshold = [
    'maxErrorRate',
    'maxErrorRateDelta',
    'maxLatencyP95Ms',
    'maxLatencyP95Ratio',
    'maxLatencyP99Ms',
    'maxLatencyP99Ratio',
    'maxMemoryMb',
    'maxCpuPct',
  ].some(k => out[k] !== undefined);
  if (!hasThreshold) {
    throw badRequest('sloPolicy requires at least one threshold (maxErrorRate, maxLatencyP95Ms, etc.)', 'invalid_slo_policy');
  }
  return out;
}

/**
 * Aggregates an array of structured `health.metrics` samples into rolling mean/max/latest statistics.
 */
export function aggregateMetricsSamples(samples = []) {
  const valid = [];
  for (const s of samples ?? []) {
    if (!s || typeof s !== 'object') continue;
    valid.push(s);
  }
  const metrics = {};
  for (const key of STANDARD_METRIC_KEYS) {
    let sum = 0;
    let max = -Infinity;
    let min = Infinity;
    let latest = null;
    let count = 0;
    for (const s of valid) {
      const v = s[key];
      if (typeof v !== 'number' || !Number.isFinite(v)) continue;
      sum += v;
      if (v > max) max = v;
      if (v < min) min = v;
      latest = v;
      count += 1;
    }
    if (count > 0) {
      metrics[key] = {
        count,
        mean: sum / count,
        min,
        max,
        latest,
      };
    }
  }
  const customBuckets = new Map();
  for (const s of valid) {
    if (!isPlainObject(s.custom)) continue;
    for (const [k, v] of Object.entries(s.custom)) {
      if (typeof v !== 'number' || !Number.isFinite(v)) continue;
      let acc = customBuckets.get(k);
      if (!acc) {
        acc = { count: 0, sum: 0, min: Infinity, max: -Infinity, latest: v };
        customBuckets.set(k, acc);
      }
      acc.count += 1;
      acc.sum += v;
      if (v < acc.min) acc.min = v;
      if (v > acc.max) acc.max = v;
      acc.latest = v;
    }
  }
  const custom = {};
  for (const [k, acc] of customBuckets) {
    custom[k] = {
      count: acc.count,
      mean: acc.sum / acc.count,
      min: acc.min,
      max: acc.max,
      latest: acc.latest,
    };
  }
  return {
    sampleCount: valid.length,
    ...metrics,
    ...(Object.keys(custom).length > 0 ? { custom } : {}),
  };
}

/**
 * Updates a persisted rolling digest metrics accumulator row (`fleet_digest_metrics`)
 * with one validated structured `health.metrics` sample.
 */
export function mergeRollingDigestMetrics(prevRow, sample, reportedAtIso = new Date().toISOString()) {
  const num = (v, fb = 0) => (v !== null && v !== undefined && Number.isFinite(Number(v)) ? Number(v) : fb);
  const optMax = (prevMax, nextVal) => {
    if (nextVal === undefined || nextVal === null || !Number.isFinite(nextVal)) {
      return prevMax !== undefined && prevMax !== null && Number.isFinite(Number(prevMax)) ? Number(prevMax) : null;
    }
    if (prevMax === undefined || prevMax === null || !Number.isFinite(Number(prevMax))) return nextVal;
    return Math.max(Number(prevMax), nextVal);
  };
  const addStat = (prevSum, prevMax, prevCnt, nextVal) => {
    if (typeof nextVal !== 'number' || !Number.isFinite(nextVal)) {
      return { sum: num(prevSum, 0), max: optMax(prevMax, null), count: num(prevCnt, 0) };
    }
    return {
      sum: num(prevSum, 0) + nextVal,
      max: optMax(prevMax, nextVal),
      count: num(prevCnt, 0) + 1,
    };
  };

  const err = addStat(prevRow?.error_rate_sum, prevRow?.error_rate_max, prevRow?.error_rate_count, sample.errorRate);
  const p95 = addStat(prevRow?.latency_p95_sum, prevRow?.latency_p95_max, prevRow?.latency_p95_count, sample.latencyP95Ms);
  const p99 = addStat(prevRow?.latency_p99_sum, prevRow?.latency_p99_max, prevRow?.latency_p99_count, sample.latencyP99Ms);
  const rps = addStat(prevRow?.throughput_rps_sum, null, prevRow?.throughput_rps_count, sample.throughputRps);
  const mem = addStat(prevRow?.memory_mb_sum, prevRow?.memory_mb_max, prevRow?.memory_mb_count, sample.memoryMb);
  const cpu = addStat(prevRow?.cpu_pct_sum, prevRow?.cpu_pct_max, prevRow?.cpu_pct_count, sample.cpuPct);
  const firstAt = prevRow?.first_reported_at
    ? (prevRow.first_reported_at instanceof Date ? prevRow.first_reported_at.toISOString() : prevRow.first_reported_at)
    : reportedAtIso;

  return {
    sample_count: num(prevRow?.sample_count, 0) + 1,
    error_rate_sum: err.sum,
    error_rate_max: err.max,
    error_rate_count: err.count,
    latency_p95_sum: p95.sum,
    latency_p95_max: p95.max,
    latency_p95_count: p95.count,
    latency_p99_sum: p99.sum,
    latency_p99_max: p99.max,
    latency_p99_count: p99.count,
    throughput_rps_sum: rps.sum,
    throughput_rps_count: rps.count,
    memory_mb_sum: mem.sum,
    memory_mb_max: mem.max,
    memory_mb_count: mem.count,
    cpu_pct_sum: cpu.sum,
    cpu_pct_max: cpu.max,
    cpu_pct_count: cpu.count,
    latest_metrics_json: JSON.stringify(sample),
    first_reported_at: firstAt,
    last_reported_at: reportedAtIso,
  };
}

export function formatRollingDigestMetricsRow(row) {
  if (!row) return null;
  const avg = (sum, cnt) => (Number(cnt) > 0 ? Number(sum) / Number(cnt) : null);
  const optNum = v => (v !== null && v !== undefined && Number.isFinite(Number(v)) ? Number(v) : null);
  const parseJson = v => {
    if (v === null || v === undefined) return null;
    return typeof v === 'string' ? JSON.parse(v) : v;
  };
  const iso = v => (v instanceof Date ? v.toISOString() : (v ?? null));
  return {
    installationId: row.installation_id,
    archiveDigest: row.archive_digest,
    sampleCount: Number(row.sample_count ?? 0),
    means: {
      ...(Number(row.error_rate_count) > 0 ? { errorRate: avg(row.error_rate_sum, row.error_rate_count) } : {}),
      ...(Number(row.latency_p95_count) > 0 ? { latencyP95Ms: avg(row.latency_p95_sum, row.latency_p95_count) } : {}),
      ...(Number(row.latency_p99_count) > 0 ? { latencyP99Ms: avg(row.latency_p99_sum, row.latency_p99_count) } : {}),
      ...(Number(row.throughput_rps_count) > 0 ? { throughputRps: avg(row.throughput_rps_sum, row.throughput_rps_count) } : {}),
      ...(Number(row.memory_mb_count) > 0 ? { memoryMb: avg(row.memory_mb_sum, row.memory_mb_count) } : {}),
      ...(Number(row.cpu_pct_count) > 0 ? { cpuPct: avg(row.cpu_pct_sum, row.cpu_pct_count) } : {}),
    },
    max: {
      ...(optNum(row.error_rate_max) !== null ? { errorRate: optNum(row.error_rate_max) } : {}),
      ...(optNum(row.latency_p95_max) !== null ? { latencyP95Ms: optNum(row.latency_p95_max) } : {}),
      ...(optNum(row.latency_p99_max) !== null ? { latencyP99Ms: optNum(row.latency_p99_max) } : {}),
      ...(optNum(row.memory_mb_max) !== null ? { memoryMb: optNum(row.memory_mb_max) } : {}),
      ...(optNum(row.cpu_pct_max) !== null ? { cpuPct: optNum(row.cpu_pct_max) } : {}),
    },
    latest: parseJson(row.latest_metrics_json),
    firstReportedAt: iso(row.first_reported_at),
    lastReportedAt: iso(row.last_reported_at),
    updatedAt: iso(row.updated_at),
  };
}

function pinnedHttpGetJson(urlObj, pinnedRecords, timeoutMs = 3000) {
  return new Promise((resolvePromise, rejectPromise) => {
    const reqFn = urlObj.protocol === 'https:' ? httpsRequest : httpRequest;
    const pinned = pinnedRecords[0];
    const req = reqFn(
      {
        protocol: urlObj.protocol,
        hostname: urlObj.hostname,
        port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80),
        path: `${urlObj.pathname}${urlObj.search}`,
        method: 'GET',
        headers: {
          accept: 'application/json',
          'user-agent': 'mdn-apollo-canary-slo/1',
        },
        lookup: (_hostname, opts, cb) => {
          const all = typeof opts === 'object' && opts && opts.all;
          if (all) return cb(null, pinnedRecords.map(r => ({ address: r.address, family: r.family })));
          return cb(null, pinned.address, pinned.family);
        },
      },
      (res) => {
        if (res.statusCode && res.statusCode >= 300 && res.statusCode < 400) {
          res.resume();
          return rejectPromise(new Error(`Prometheus redirect (${res.statusCode}) blocked by SSRF policy`));
        }
        const chunks = [];
        let total = 0;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total > MAX_PROM_RESPONSE_BYTES) {
            req.destroy();
            return rejectPromise(new Error('Prometheus response exceeded 256 KiB limit'));
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if (res.statusCode !== 200) {
            return rejectPromise(new Error(`Prometheus HTTP ${res.statusCode}`));
          }
          try {
            resolvePromise(JSON.parse(Buffer.concat(chunks).toString('utf8')));
          } catch (err) {
            rejectPromise(new Error(`Invalid Prometheus JSON response: ${err.message}`));
          }
        });
        res.on('error', rejectPromise);
      },
    );
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`Prometheus query timed out after ${timeoutMs}ms`));
    });
    req.on('error', rejectPromise);
    req.end();
  });
}

function numericSample(value) {
  if (typeof value === 'number') return value;
  return typeof value === 'string' && value.trim() ? Number(value) : NaN;
}

function extractPrometheusNumericValue(payload) {
  if (!isPlainObject(payload) || payload.status !== 'success' || !isPlainObject(payload.data)) {
    return null;
  }
  const { resultType, result } = payload.data;
  if (resultType === 'scalar' && Array.isArray(result) && result.length >= 2) {
    const n = numericSample(result[1]);
    return Number.isFinite(n) ? n : null;
  }
  if (resultType === 'vector' && Array.isArray(result) && result.length > 0) {
    const vals = [];
    for (const item of result) {
      const rawVal = Array.isArray(item?.value) ? numericSample(item.value[1]) : NaN;
      if (Number.isFinite(rawVal)) vals.push(rawVal);
    }
    if (vals.length === 0) return null;
    return vals.reduce((a, b) => a + b, 0) / vals.length;
  }
  return null;
}

/**
 * Executes optional PromQL queries against an SSRF-protected Prometheus endpoint.
 * Uses socket-level DNS pinning (`resolvePinnedWebhookAddresses`) and blocks redirects.
 */
export async function queryPrometheusMetrics(
  prometheusUrl,
  promqlQueries,
  { allowLoopback = false, timeoutMs = 3000, lookupFn } = {},
) {
  if (!prometheusUrl || !isPlainObject(promqlQueries) || Object.keys(promqlQueries).length === 0) {
    return null;
  }
  const resolved = await resolvePinnedWebhookAddresses(prometheusUrl, { allowLoopback, lookupFn });
  const baseStr = resolved.url.toString().replace(/\/+$/, '');
  const out = {};
  const custom = {};
  let firstError;
  for (const [metricKey, queryStr] of Object.entries(promqlQueries)) {
    try {
      const qUrl = new URL(`${baseStr}/api/v1/query`);
      qUrl.searchParams.set('query', queryStr);
      const body = await pinnedHttpGetJson(qUrl, resolved.pinnedRecords, timeoutMs);
      const val = extractPrometheusNumericValue(body);
      if (val === null) throw new Error('Prometheus query returned no numeric value');
      if (STANDARD_METRIC_KEYS.includes(metricKey)) {
        Object.assign(out, validateHealthMetrics({ [metricKey]: val }));
      } else {
        custom[metricKey] = val;
      }
    } catch (error) {
      // Another query may still prove a breach. Collect all usable results.
      firstError ??= error;
    }
  }
  if (Object.keys(custom).length > 0) out.custom = custom;
  const metrics = validateHealthMetrics(out);
  if (firstError) throw Object.assign(firstError, { partialMetrics: metrics });
  return metrics;
}

export function missingPrometheusMetrics(policy, metrics) {
  if (!policy?.prometheusUrl || !policy.promqlQueries) return false;
  return Object.keys(policy.promqlQueries).some(key =>
    !Number.isFinite(STANDARD_METRIC_KEYS.includes(key) ? metrics?.[key] : metrics?.custom?.[key]),
  );
}

/**
 * Evaluates canary SLO telemetry against declarative absolute thresholds and healthy baseline metrics.
 */
export function evaluateCanarySlo({
  policy,
  canarySamples = [],
  baselineSamples = [],
  prometheusMetrics = null,
  now = new Date(),
  evaluatedAt: evaluatedAtInput = null,
}) {
  const validatedProm = prometheusMetrics !== null && prometheusMetrics !== undefined
    ? validateHealthMetrics(prometheusMetrics)
    : null;
  const effectiveCanarySamples = [...(canarySamples ?? [])];
  if (validatedProm) {
    effectiveCanarySamples.push(validatedProm);
  }
  const canary = aggregateMetricsSamples(effectiveCanarySamples);
  const baseline = aggregateMetricsSamples(baselineSamples ?? []);
  const minSampleCount = Number(policy?.minSampleCount ?? 1);
  const evaluatedAt = evaluatedAtInput ?? (now instanceof Date ? now : new Date(now)).toISOString();

  const missingPrometheus = missingPrometheusMetrics(policy, validatedProm);
  if (canary.sampleCount < minSampleCount) {
    return {
      verdict: 'insufficient_data',
      status: 'insufficient_samples',
      ...(missingPrometheus ? { reason: 'missing_prometheus_metrics' } : {}),
      passed: false,
      breached: false,
      ready: false,
      sampleCount: canary.sampleCount,
      minSampleCount,
      baselineSampleCount: baseline.sampleCount,
      canary,
      baseline,
      ...(validatedProm ? { prometheusMetrics: validatedProm } : {}),
      checks: [],
      breaches: [],
      breachDetails: [],
      evaluatedAt,
    };
  }

  const checks = [];
  const breaches = [];

  const toSnakeCode = kind => kind.replace(/([A-Z])/g, '_$1').replace(/([a-z])(\d)/g, '$1_$2').toLowerCase();

  const recordCheck = (metric, kind, observed, threshold, passed, detail) => {
    const code = toSnakeCode(kind);
    const entry = { code, metric, kind, observed, threshold, passed, detail };
    checks.push(entry);
    if (!passed) breaches.push(entry);
  };

  if (policy.maxErrorRate !== undefined && canary.errorRate) {
    const obs = canary.errorRate.mean;
    const ok = obs <= policy.maxErrorRate;
    recordCheck(
      'errorRate',
      'maxErrorRate',
      obs,
      policy.maxErrorRate,
      ok,
      `errorRate ${obs.toFixed(4)} ${ok ? '<=' : '>'} maxErrorRate ${policy.maxErrorRate.toFixed(4)}`,
    );
  }

  if (policy.maxErrorRateDelta !== undefined && canary.errorRate && baseline.errorRate) {
    const delta = canary.errorRate.mean - baseline.errorRate.mean;
    const ok = delta <= policy.maxErrorRateDelta;
    recordCheck(
      'errorRate',
      'maxErrorRateDelta',
      delta,
      policy.maxErrorRateDelta,
      ok,
      `errorRate delta ${delta.toFixed(4)} (canary=${canary.errorRate.mean.toFixed(4)}, baseline=${baseline.errorRate.mean.toFixed(4)}) ${ok ? '<=' : '>'} maxErrorRateDelta ${policy.maxErrorRateDelta.toFixed(4)}`,
    );
  }

  if (policy.maxLatencyP95Ms !== undefined && canary.latencyP95Ms) {
    const obs = canary.latencyP95Ms.mean;
    const ok = obs <= policy.maxLatencyP95Ms;
    recordCheck(
      'latencyP95Ms',
      'maxLatencyP95Ms',
      obs,
      policy.maxLatencyP95Ms,
      ok,
      `latencyP95Ms ${obs.toFixed(2)} ${ok ? '<=' : '>'} maxLatencyP95Ms ${policy.maxLatencyP95Ms.toFixed(2)}`,
    );
  }

  if (policy.maxLatencyP95Ratio !== undefined && canary.latencyP95Ms && baseline.latencyP95Ms && baseline.latencyP95Ms.mean > 0) {
    const ratio = canary.latencyP95Ms.mean / baseline.latencyP95Ms.mean;
    const ok = ratio <= policy.maxLatencyP95Ratio;
    recordCheck(
      'latencyP95Ms',
      'maxLatencyP95Ratio',
      ratio,
      policy.maxLatencyP95Ratio,
      ok,
      `latencyP95Ms ratio ${ratio.toFixed(3)}x (canary=${canary.latencyP95Ms.mean.toFixed(2)}ms, baseline=${baseline.latencyP95Ms.mean.toFixed(2)}ms) ${ok ? '<=' : '>'} maxLatencyP95Ratio ${policy.maxLatencyP95Ratio.toFixed(3)}x`,
    );
  }

  if (policy.maxLatencyP99Ms !== undefined && canary.latencyP99Ms) {
    const obs = canary.latencyP99Ms.mean;
    const ok = obs <= policy.maxLatencyP99Ms;
    recordCheck(
      'latencyP99Ms',
      'maxLatencyP99Ms',
      obs,
      policy.maxLatencyP99Ms,
      ok,
      `latencyP99Ms ${obs.toFixed(2)} ${ok ? '<=' : '>'} maxLatencyP99Ms ${policy.maxLatencyP99Ms.toFixed(2)}`,
    );
  }

  if (policy.maxLatencyP99Ratio !== undefined && canary.latencyP99Ms && baseline.latencyP99Ms && baseline.latencyP99Ms.mean > 0) {
    const ratio = canary.latencyP99Ms.mean / baseline.latencyP99Ms.mean;
    const ok = ratio <= policy.maxLatencyP99Ratio;
    recordCheck(
      'latencyP99Ms',
      'maxLatencyP99Ratio',
      ratio,
      policy.maxLatencyP99Ratio,
      ok,
      `latencyP99Ms ratio ${ratio.toFixed(3)}x (canary=${canary.latencyP99Ms.mean.toFixed(2)}ms, baseline=${baseline.latencyP99Ms.mean.toFixed(2)}ms) ${ok ? '<=' : '>'} maxLatencyP99Ratio ${policy.maxLatencyP99Ratio.toFixed(3)}x`,
    );
  }

  if (policy.maxMemoryMb !== undefined && canary.memoryMb) {
    const obs = canary.memoryMb.mean;
    const ok = obs <= policy.maxMemoryMb;
    recordCheck(
      'memoryMb',
      'maxMemoryMb',
      obs,
      policy.maxMemoryMb,
      ok,
      `memoryMb ${obs.toFixed(2)} ${ok ? '<=' : '>'} maxMemoryMb ${policy.maxMemoryMb.toFixed(2)}`,
    );
  }

  if (policy.maxCpuPct !== undefined && canary.cpuPct) {
    const obs = canary.cpuPct.mean;
    const ok = obs <= policy.maxCpuPct;
    recordCheck(
      'cpuPct',
      'maxCpuPct',
      obs,
      policy.maxCpuPct,
      ok,
      `cpuPct ${obs.toFixed(2)} ${ok ? '<=' : '>'} maxCpuPct ${policy.maxCpuPct.toFixed(2)}`,
    );
  }

  // Never substitute a healthy Spoke sample for a configured external check.
  // A breach we already observed must still halt the wave.
  if (checks.length === 0 || (missingPrometheus && breaches.length === 0)) {
    return {
      verdict: 'insufficient_data',
      status: 'insufficient_samples',
      reason: missingPrometheus ? 'missing_prometheus_metrics' : 'no_slo_checks_evaluated',
      passed: false,
      breached: false,
      ready: false,
      sampleCount: canary.sampleCount,
      minSampleCount,
      baselineSampleCount: baseline.sampleCount,
      canary,
      baseline,
      ...(validatedProm ? { prometheusMetrics: validatedProm } : {}),
      checks: [],
      breaches: [],
      breachDetails: [],
      evaluatedAt,
    };
  }

  const breached = breaches.length > 0;
  return {
    verdict: breached ? 'breach' : 'pass',
    status: breached ? 'breach' : 'pass',
    passed: !breached,
    breached,
    ready: true,
    sampleCount: canary.sampleCount,
    minSampleCount,
    baselineSampleCount: baseline.sampleCount,
    canary,
    baseline,
    ...(validatedProm ? { prometheusMetrics: validatedProm } : {}),
    checks,
    breaches,
    breachDetails: breaches.map(b => b.detail),
    evaluatedAt,
  };
}
