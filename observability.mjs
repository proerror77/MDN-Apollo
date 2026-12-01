// Observability for MDN Apollo Hub (v0.5.0):
// 1. Prometheus text exposition renderer (/metrics)
// 2. Signed outbound alerting webhook dispatcher (HMAC-SHA256 X-Apollo-Signature-256 + DNS-pinned SSRF guard)
import { createHmac } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { canonicalJson } from './fleet-report.mjs';

function escLabel(val) {
  return String(val ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

export function renderPrometheusMetrics(overview, counters = {}) {
  const lines = [];
  lines.push('# HELP apollo_installations_total Number of registered customer installations by drift, channel, and health.');
  lines.push('# TYPE apollo_installations_total gauge');
  const buckets = new Map();
  for (const inst of overview.installations) {
    const key = `${inst.drift}|${inst.channel}|${inst.healthStatus}`;
    buckets.set(key, (buckets.get(key) ?? 0) + 1);
  }
  for (const [key, count] of buckets) {
    const [drift, channel, health] = key.split('|');
    lines.push(`apollo_installations_total{drift="${escLabel(drift)}",channel="${escLabel(channel)}",health="${escLabel(health)}"} ${count}`);
  }

  lines.push('# HELP apollo_active_recalls Number of active release recalls.');
  lines.push('# TYPE apollo_active_recalls gauge');
  lines.push(`apollo_active_recalls ${overview.summary.activeRecalls}`);

  lines.push('# HELP apollo_active_freezes Number of active release freezes.');
  lines.push('# TYPE apollo_active_freezes gauge');
  lines.push(`apollo_active_freezes ${overview.summary.activeFreezes}`);

  lines.push('# HELP apollo_stale_installations Number of installations currently flagged stale.');
  lines.push('# TYPE apollo_stale_installations gauge');
  const staleCount = overview.installations.filter(i => Boolean(i.staleNotifiedAt)).length;
  lines.push(`apollo_stale_installations ${staleCount}`);

  lines.push('# HELP apollo_waves_total Number of autonomous waves by state.');
  lines.push('# TYPE apollo_waves_total gauge');
  const waveStates = new Map();
  for (const w of overview.waves) waveStates.set(w.state, (waveStates.get(w.state) ?? 0) + 1);
  for (const [state, count] of waveStates) {
    lines.push(`apollo_waves_total{state="${escLabel(state)}"} ${count}`);
  }

  lines.push('# HELP apollo_change_requests_total Number of change requests by state.');
  lines.push('# TYPE apollo_change_requests_total gauge');
  const crStates = new Map();
  for (const cr of overview.changeRequests) crStates.set(cr.state, (crStates.get(cr.state) ?? 0) + 1);
  for (const [state, count] of crStates) {
    lines.push(`apollo_change_requests_total{state="${escLabel(state)}"} ${count}`);
  }

  lines.push('# HELP apollo_heartbeats_total Total spoke heartbeats received by this Hub process.');
  lines.push('# TYPE apollo_heartbeats_total counter');
  lines.push(`apollo_heartbeats_total ${counters.heartbeats ?? 0}`);

  lines.push('# HELP apollo_webhook_deliveries_total Total webhook deliveries attempted by outcome.');
  lines.push('# TYPE apollo_webhook_deliveries_total counter');
  lines.push(`apollo_webhook_deliveries_total{outcome="ok"} ${counters.webhooksOk ?? 0}`);
  lines.push(`apollo_webhook_deliveries_total{outcome="error"} ${counters.webhooksErr ?? 0}`);

  return lines.join('\n') + '\n';
}

export function isBlockedIp(address, { allowLoopback = false } = {}) {
  let ip = String(address).trim().toLowerCase();
  // Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:169.254.169.254)
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice(7);
    if (isIP(mapped) === 4) ip = mapped;
  }
  const version = isIP(ip);
  if (version === 4) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 127) return !allowLoopback;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 Link-local & Cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a >= 224) return true; // Multicast & reserved
    return false;
  }
  if (version === 6) {
    if (ip === '::1') return !allowLoopback;
    if (ip === '::' || ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb') || ip.startsWith('ff')) {
      return true;
    }
    return false;
  }
  return true;
}

export function validateWebhookUrl(rawUrl, { allowLoopback = false } = {}) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid webhook URL: ${rawUrl}`);
  }
  if (parsed.username || parsed.password) throw new Error('Webhook URL must not contain embedded credentials');
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  const isLoopbackHost = host === '127.0.0.1' || host === 'localhost' || host === '::1';
  if (parsed.protocol !== 'https:' && !(allowLoopback && parsed.protocol === 'http:' && isLoopbackHost)) {
    throw new Error('Webhook URL must use https:// (http:// loopback allowed only when explicitly enabled)');
  }
  if (!allowLoopback && isLoopbackHost) {
    throw new Error('Loopback webhook URLs are blocked by default SSRF policy');
  }
  if (isIP(host) && isBlockedIp(host, { allowLoopback })) {
    throw new Error(`Webhook IP address ${host} is blocked by SSRF policy`);
  }
  return parsed.toString();
}

export async function assertSafeWebhookUrl(rawUrl, { allowLoopback = false, lookupFn = lookup } = {}) {
  const normalized = validateWebhookUrl(rawUrl, { allowLoopback });
  const parsed = new URL(normalized);
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  if (!isIP(host)) {
    const records = await lookupFn(host, { all: true });
    if (!Array.isArray(records) || records.length === 0) {
      throw new Error(`Webhook host ${host} failed DNS resolution`);
    }
    for (const rec of records) {
      if (isBlockedIp(rec.address, { allowLoopback })) {
        throw new Error(`Webhook host ${host} resolved to blocked private/metadata IP ${rec.address}`);
      }
    }
  }
  return normalized;
}

export function signWebhookPayload(bodyText, secret) {
  return 'sha256=' + createHmac('sha256', secret).update(bodyText, 'utf8').digest('hex');
}

export async function dispatchEventWebhooks({ registry, event, allowLoopback = false, counters = null }) {
  const allHooks = await registry.listWebhooks({ enabledOnly: true });
  const hooks = allHooks.filter(
    h => h.events.includes('*') || h.events.includes(event.kind),
  );
  if (hooks.length === 0) return [];
  const results = [];
  const payload = {
    format: 'mdn-apollo-webhook-v1',
    seq: event.seq,
    at: event.at,
    installationId: event.installationId,
    kind: event.kind,
    actor: event.actor ?? 'system',
    detail: event.detail,
    eventHash: event.eventHash ?? null,
  };
  const body = canonicalJson(payload);

  for (const hook of hooks) {
    let statusCode = null;
    let ok = false;
    let errorMsg = null;
    try {
      await assertSafeWebhookUrl(hook.url, { allowLoopback });
      const signature = signWebhookPayload(body, hook.secret);
      const res = await fetch(hook.url, {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
        headers: {
          'content-type': 'application/json',
          'x-apollo-event': event.kind,
          'x-apollo-signature-256': signature,
        },
        body,
      });
      statusCode = res.status;
      ok = res.ok;
      if (!ok) errorMsg = `HTTP ${res.status}`;
    } catch (err) {
      errorMsg = err.message;
    }
    if (counters) {
      if (ok) counters.webhooksOk = (counters.webhooksOk ?? 0) + 1;
      else counters.webhooksErr = (counters.webhooksErr ?? 0) + 1;
    }
    const delivery = await registry.recordWebhookDelivery({
      webhookId: hook.id,
      eventSeq: event.seq,
      eventKind: event.kind,
      statusCode,
      ok,
      error: errorMsg,
    });
    results.push(delivery);
  }
  return results;
}
