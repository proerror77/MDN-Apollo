// Observability for MDN Apollo Hub (v0.4.0):
// 1. Prometheus text exposition renderer (/metrics)
// 2. Signed outbound alerting webhook dispatcher (HMAC-SHA256 X-Apollo-Signature-256 + SSRF host guard)
import { createHmac } from 'node:crypto';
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

export function validateWebhookUrl(rawUrl, { allowLoopback = false } = {}) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid webhook URL: ${rawUrl}`);
  }
  if (parsed.username || parsed.password) throw new Error('Webhook URL must not contain embedded credentials');
  const isLoopback = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost' || parsed.hostname === '::1';
  if (parsed.protocol !== 'https:' && !(allowLoopback && parsed.protocol === 'http:' && isLoopback)) {
    throw new Error('Webhook URL must use https:// (http:// loopback allowed only when explicitly enabled)');
  }
  if (!allowLoopback && isLoopback) {
    throw new Error('Loopback webhook URLs are blocked by default SSRF policy');
  }
  return parsed.toString();
}

export function signWebhookPayload(bodyText, secret) {
  return 'sha256=' + createHmac('sha256', secret).update(bodyText, 'utf8').digest('hex');
}

export async function dispatchEventWebhooks({ registry, event, allowLoopback = false, counters = null }) {
  const hooks = registry.listWebhooks({ enabledOnly: true }).filter(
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
      validateWebhookUrl(hook.url, { allowLoopback });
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
    const delivery = registry.recordWebhookDelivery({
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
