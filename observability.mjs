// Observability for MDN Apollo Hub (v0.8.0):
// 1. Prometheus text exposition renderer (/metrics)
// 2. Signed outbound alerting webhook dispatcher (HMAC-SHA256 X-Apollo-Signature-256 + socket-level DNS-pinned SSRF guard)
import { createHmac } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import { canonicalJson } from './fleet-report.mjs';

const MAX_WEBHOOK_RESPONSE_BYTES = 64 * 1024;

// Error messages can contain connection details or webhook payloads.
export function logErrorCode(context, error) {
  const code = error?.code;
  console.error(context, typeof code === 'string' && /^[A-Z0-9_]{1,64}$/.test(code) ? code : 'UNKNOWN');
}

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

  const reconciler = overview.reconciler;
  lines.push('# HELP apollo_reconciler_ticks_total Reconciler ticks by outcome on this Hub process.');
  lines.push('# TYPE apollo_reconciler_ticks_total counter');
  for (const outcome of ['ok', 'skipped', 'error']) {
    lines.push(`apollo_reconciler_ticks_total{outcome="${outcome}"} ${reconciler?.ticks?.[outcome] ?? 0}`);
  }
  lines.push('# HELP apollo_reconciler_consecutive_failures Failed ticks since the last success, ignoring skipped ticks.');
  lines.push('# TYPE apollo_reconciler_consecutive_failures gauge');
  lines.push(`apollo_reconciler_consecutive_failures ${reconciler?.consecutiveFailures ?? 0}`);
  lines.push('# HELP apollo_reconciler_last_success_timestamp_seconds Unix time of the last successful tick, or zero before the first success.');
  lines.push('# TYPE apollo_reconciler_last_success_timestamp_seconds gauge');
  lines.push(`apollo_reconciler_last_success_timestamp_seconds ${reconciler?.lastSuccessTimestampSeconds ?? 0}`);

  lines.push('# HELP apollo_webhook_deliveries_total Total webhook deliveries attempted by outcome.');
  lines.push('# TYPE apollo_webhook_deliveries_total counter');
  lines.push(`apollo_webhook_deliveries_total{outcome="ok"} ${counters.webhooksOk ?? 0}`);
  lines.push(`apollo_webhook_deliveries_total{outcome="error"} ${counters.webhooksErr ?? 0}`);

  lines.push('# HELP apollo_webhook_dispatch_errors_total Webhook dispatch failures outside individual delivery attempts.');
  lines.push('# TYPE apollo_webhook_dispatch_errors_total counter');
  lines.push(`apollo_webhook_dispatch_errors_total ${counters.webhookDispatchErrors ?? 0}`);

  const auditChain = overview.auditChain ?? null;
  const auditValidVal = auditChain ? (auditChain.valid === false ? 0 : 1) : 1;
  const auditVerifiedVal = auditChain?.verified ? 1 : 0;
  const auditCheckedVal = Number(auditChain?.checked) || 0;
  lines.push('# HELP apollo_audit_chain_valid Cached tamper-evident audit chain validity (1=valid, 0=broken).');
  lines.push('# TYPE apollo_audit_chain_valid gauge');
  lines.push(`apollo_audit_chain_valid ${auditValidVal}`);
  lines.push('# HELP apollo_audit_chain_verified Whether audit chain has been explicitly verified (1=verified, 0=tracked).');
  lines.push('# TYPE apollo_audit_chain_verified gauge');
  lines.push(`apollo_audit_chain_verified ${auditVerifiedVal}`);
  lines.push('# HELP apollo_audit_chain_checked_events Cached number of audit events tracked or verified.');
  lines.push('# TYPE apollo_audit_chain_checked_events gauge');
  lines.push(`apollo_audit_chain_checked_events ${auditCheckedVal}`);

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

export async function resolvePinnedWebhookAddresses(rawUrl, { allowLoopback = false, lookupFn = lookup } = {}) {
  const normalized = validateWebhookUrl(rawUrl, { allowLoopback });
  const parsed = new URL(normalized);
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  const literalFamily = isIP(host);
  if (literalFamily) {
    if (isBlockedIp(host, { allowLoopback })) {
      throw new Error(`Webhook IP address ${host} is blocked by SSRF policy`);
    }
    return {
      url: parsed,
      host,
      isLiteralIp: true,
      pinnedRecords: [{ address: host, family: literalFamily }],
    };
  }
  const records = await lookupFn(host, { all: true });
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error(`Webhook host ${host} failed DNS resolution`);
  }
  const pinnedRecords = [];
  for (const rec of records) {
    const addr = String(rec?.address ?? '').trim();
    const family = rec?.family || isIP(addr);
    if (!family || isBlockedIp(addr, { allowLoopback })) {
      throw new Error(`Webhook host ${host} resolved to blocked private/metadata IP ${addr}`);
    }
    pinnedRecords.push({ address: addr, family });
  }
  return {
    url: parsed,
    host,
    isLiteralIp: false,
    pinnedRecords,
  };
}

export async function assertSafeWebhookUrl(rawUrl, { allowLoopback = false, lookupFn = lookup } = {}) {
  const resolved = await resolvePinnedWebhookAddresses(rawUrl, { allowLoopback, lookupFn });
  return resolved.url.toString();
}

export function signWebhookPayload(bodyText, secret) {
  return 'sha256=' + createHmac('sha256', secret).update(bodyText, 'utf8').digest('hex');
}

/**
 * Delivers a signed webhook HTTP(S) POST using a socket-level custom `lookup` callback
 * pinned strictly to the pre-validated non-private IP address(es), eliminating DNS-rebinding TOCTOU.
 */
export async function deliverWebhook(
  rawUrl,
  {
    method = 'POST',
    headers = {},
    body = '',
    timeoutMs = 5000,
    allowLoopback = false,
    lookupFn = lookup,
  } = {},
) {
  const { url: parsedUrl, host, isLiteralIp, pinnedRecords } = await resolvePinnedWebhookAddresses(rawUrl, {
    allowLoopback,
    lookupFn,
  });
  const bodyBuf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
  const transport = parsedUrl.protocol === 'https:' ? httpsRequest : httpRequest;

  const pinnedLookup = (_hostname, opts, cb) => {
    const callback = typeof opts === 'function' ? opts : cb;
    const wantAll = typeof opts === 'object' && opts !== null && Boolean(opts.all);
    for (const rec of pinnedRecords) {
      if (isBlockedIp(rec.address, { allowLoopback })) {
        process.nextTick(callback, new Error(`Pinned IP ${rec.address} blocked by SSRF policy`));
        return;
      }
    }
    if (wantAll) {
      process.nextTick(callback, null, pinnedRecords);
    } else {
      process.nextTick(callback, null, pinnedRecords[0].address, pinnedRecords[0].family);
    }
  };

  return await new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    const finish = (err, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) rejectPromise(err);
      else resolvePromise(result);
    };

    const req = transport(
      parsedUrl,
      {
        method,
        agent: false,
        lookup: pinnedLookup,
        ...(parsedUrl.protocol === 'https:' && !isLiteralIp ? { servername: host } : {}),
        headers: {
          ...headers,
          'content-length': String(bodyBuf.length),
          connection: 'close',
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        if (status >= 300 && status < 400) {
          res.destroy();
          req.destroy();
          finish(new Error(`Webhook redirect blocked (HTTP ${status})`));
          return;
        }
        let received = 0;
        const chunks = [];
        res.on('data', chunk => {
          received += chunk.length;
          if (received <= MAX_WEBHOOK_RESPONSE_BYTES) {
            chunks.push(chunk);
          } else {
            res.destroy();
            req.destroy();
            finish(null, {
              status,
              ok: status >= 200 && status < 300,
              pinnedAddress: pinnedRecords[0].address,
              body: Buffer.concat(chunks).toString('utf8'),
            });
          }
        });
        res.on('end', () => {
          finish(null, {
            status,
            ok: status >= 200 && status < 300,
            pinnedAddress: pinnedRecords[0].address,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
        res.on('error', err => finish(err));
      },
    );

    const timer = setTimeout(() => {
      req.destroy(new Error(`Webhook delivery timeout after ${timeoutMs}ms`));
    }, Math.max(100, Number(timeoutMs) || 5000));

    req.on('error', err => finish(err));
    req.end(bodyBuf);
  });
}

export async function dispatchEventWebhooks({
  registry,
  event,
  allowLoopback = false,
  counters = null,
  lookupFn = lookup,
  timeoutMs = 5000,
}) {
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
      const signature = signWebhookPayload(body, hook.secret);
      const res = await deliverWebhook(hook.url, {
        method: 'POST',
        timeoutMs,
        allowLoopback,
        lookupFn,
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
