import { testDatabase } from './postgres.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApolloHubServer } from '../hub.mjs';
import { signWebhookPayload } from '../observability.mjs';
import { signReleaseAttestation } from '../signing.mjs';

const sha = s => createHash('sha256').update(s).digest('hex');

test('Apollo v0.4.0: Multi-principal RBAC, Publisher Keyring rotation & revocation, signed alerting webhooks, Prometheus /metrics, and tamper-evident audit chain', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'mdn-apollo-v04-'));
  let hub;
  let webhookReceiver;
  t.after(async () => {
    if (hub) await hub.close();
    if (webhookReceiver) {
      webhookReceiver.closeAllConnections?.();
      await new Promise(resolve => webhookReceiver.close(resolve));
    }
    rmSync(dir, { recursive: true, force: true });
  });

  const db = testDatabase(t);
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });

  // Local webhook receiver to verify signed HMAC-SHA256 outbound alert deliveries
  const receivedHooks = [];
  const webhookSecret = 'super-secret-hmac-key-2026';
  webhookReceiver = createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      receivedHooks.push({
        event: req.headers['x-apollo-event'],
        signature: req.headers['x-apollo-signature-256'],
        body,
        parsed: JSON.parse(body),
      });
      res.writeHead(200);
      res.end('ok');
    });
  });
  await new Promise(resolve => webhookReceiver.listen(0, '127.0.0.1', resolve));
  const hookPort = webhookReceiver.address().port;

  const tokens = {
    viewer: 'viewer-token-abcdef1234567890',
    operator: 'operator-token-abcdef1234567890',
    approver1: 'approver1-token-abcdef1234567890',
    approver2: 'approver2-token-abcdef1234567890',
    admin: 'admin-token-abcdef1234567890',
  };

  hub = createApolloHubServer({
    ...db,
    artifactDir,
    allowLoopbackWebhooks: true,
    principals: [
      { id: 'auditor-1', role: 'viewer', token: tokens.viewer },
      { id: 'ops-alice', role: 'operator', token: tokens.operator },
      { id: 'rev-bob', role: 'approver', token: tokens.approver1 },
      { id: 'rev-carol', role: 'approver', token: tokens.approver2 },
      { id: 'sec-admin', role: 'admin', token: tokens.admin },
    ],
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;

  const call = async (role, path, init = {}) => {
    const res = await fetch(`${hubUrl}${path}`, {
      ...init,
      headers: {
        authorization: `Bearer ${tokens[role]}`,
        'content-type': 'application/json',
        ...(init.headers || {}),
      },
    });
    const text = await res.text();
    let body = text;
    try { body = JSON.parse(text); } catch {}
    return { status: res.status, body, contentType: res.headers.get('content-type') };
  };

  // 1. RBAC identity & permission enforcement
  assert.equal((await call('viewer', '/api/v1/whoami')).body.role, 'viewer');
  assert.equal((await call('viewer', '/api/v1/overview')).status, 200);
  // Viewer cannot register installations, approve CRs, recall, or add keys
  assert.equal((await call('viewer', '/api/v1/installations', { method: 'POST', body: '{}' })).status, 403);
  assert.equal((await call('viewer', '/api/v1/recalls', { method: 'POST', body: '{}' })).status, 403);
  assert.equal((await call('viewer', '/api/v1/publisher-keys', { method: 'POST', body: '{}' })).status, 403);

  // Operator cannot approve, recall, freeze, or register publisher keys/webhooks
  assert.equal((await call('operator', '/api/v1/recalls', { method: 'POST', body: '{}' })).status, 403);
  assert.equal((await call('operator', '/api/v1/freezes', { method: 'POST', body: '{}' })).status, 403);
  assert.equal((await call('operator', '/api/v1/publisher-keys', { method: 'POST', body: '{}' })).status, 403);
  assert.equal((await call('operator', '/api/v1/webhooks', { method: 'POST', body: '{}' })).status, 403);

  // 2. Admin registers two publisher keys (key-a, key-b) and an alerting webhook
  const keyA = generateKeyPairSync('ed25519');
  const keyB = generateKeyPairSync('ed25519');
  const privA = keyA.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pubA = keyA.publicKey.export({ type: 'spki', format: 'pem' });
  const privB = keyB.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pubB = keyB.publicKey.export({ type: 'spki', format: 'pem' });

  assert.equal((await call('admin', '/api/v1/publisher-keys', {
    method: 'POST',
    body: JSON.stringify({ keyId: 'key-a', publicKeyPem: pubA, status: 'active' }),
  })).status, 201);
  assert.equal((await call('admin', '/api/v1/publisher-keys', {
    method: 'POST',
    body: JSON.stringify({ keyId: 'key-b', publicKeyPem: pubB, status: 'active' }),
  })).status, 201);

  assert.equal((await call('admin', '/api/v1/webhooks', {
    method: 'POST',
    body: JSON.stringify({
      url: `http://127.0.0.1:${hookPort}/alerts`,
      events: ['release_recalled', 'publisher_key_revoked', 'change_request_approved'],
      secret: webhookSecret,
    }),
  })).status, 201);

  // 3. Operator registers signed releases (dA signed by key-a, dB signed by key-b) & installation
  const dA = sha('eigos-signed-by-a');
  const dB = sha('eigos-signed-by-b');
  writeFileSync(join(artifactDir, `${dA}.tar.gz`), 'eigos-signed-by-a');
  writeFileSync(join(artifactDir, `${dB}.tar.gz`), 'eigos-signed-by-b');

  const sigA = signReleaseAttestation({ solution: 'eigos', solutionVersion: '0.4.0', archiveDigest: dA, channel: 'release' }, privA, 'key-a');
  const sigB = signReleaseAttestation({ solution: 'eigos', solutionVersion: '0.4.1', archiveDigest: dB, channel: 'release' }, privB, 'key-b');

  assert.equal((await call('operator', '/api/v1/releases', {
    method: 'POST',
    body: JSON.stringify({ archiveDigest: dA, solution: 'eigos', solutionVersion: '0.4.0', channel: 'release', signatureEnvelope: sigA }),
  })).status, 201);
  assert.equal((await call('operator', '/api/v1/releases', {
    method: 'POST',
    body: JSON.stringify({ archiveDigest: dB, solution: 'eigos', solutionVersion: '0.4.1', channel: 'release', signatureEnvelope: sigB }),
  })).status, 201);

  assert.equal((await call('operator', '/api/v1/installations', {
    method: 'POST',
    body: JSON.stringify({
      installationId: 'ent-1',
      customer: 'ent',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '0.4.1',
      desiredArchiveDigest: dB,
      requireApproval: true,
      minApprovals: 2,
    }),
  })).status, 201);

  // 4. Server-enforced principal identity on Change Requests:
  // Operator creates CR -> requestedBy is forced to 'ops-alice'; Approver 1 & Approver 2 approve -> cannot spoof approver name!
  const crRes = await call('operator', '/api/v1/change-requests', {
    method: 'POST',
    body: JSON.stringify({ installationId: 'ent-1', archiveDigest: dB, reason: 'Prod rollout', requestedBy: 'spoofed' }),
  });
  assert.equal(crRes.status, 201);
  assert.equal(crRes.body.requestedBy, 'ops-alice');

  // Operator cannot approve
  assert.equal((await call('operator', `/api/v1/change-requests/${crRes.body.id}/approve`, { method: 'POST', body: '{}' })).status, 403);

  // Approver 1 tries to spoof approver='rev-carol' -> server enforces 'rev-bob'
  const app1 = await call('approver1', `/api/v1/change-requests/${crRes.body.id}/approve`, {
    method: 'POST',
    body: JSON.stringify({ approver: 'rev-carol' }),
  });
  assert.equal(app1.status, 200);
  assert.equal(app1.body.approvals[0].approver, 'rev-bob');
  assert.equal(app1.body.state, 'pending');

  // Approver 1 cannot approve twice
  assert.equal((await call('approver1', `/api/v1/change-requests/${crRes.body.id}/approve`, { method: 'POST', body: '{}' })).status, 400);

  // Approver 2 completes dual approval
  const app2 = await call('approver2', `/api/v1/change-requests/${crRes.body.id}/approve`, { method: 'POST', body: '{}' });
  assert.equal(app2.status, 200);
  assert.equal(app2.body.state, 'approved');

  // 5. Revoke publisher key-a -> immediately blocks dA in checkGate AND rejects new releases signed by key-a, while key-b stays valid!
  assert.equal((await call('admin', '/api/v1/publisher-keys/key-a/revoke', {
    method: 'POST',
    body: JSON.stringify({ reason: 'ci_runner_compromised' }),
  })).status, 200);

  await assert.rejects(() => hub.registry.checkGate('ent-1', { archiveDigest: dA, bypassApproval: true }), /revoked publisher key key-a/);
  assert.equal((await hub.registry.checkGate('ent-1', { archiveDigest: dB })).allowed, true);

  const dA2 = sha('eigos-new-signed-by-revoked-a');
  const sigA2 = signReleaseAttestation({ solution: 'eigos', solutionVersion: '0.4.2', archiveDigest: dA2, channel: 'release' }, privA, 'key-a');
  assert.equal((await call('operator', '/api/v1/releases', {
    method: 'POST',
    body: JSON.stringify({ archiveDigest: dA2, solution: 'eigos', solutionVersion: '0.4.2', channel: 'release', signatureEnvelope: sigA2 }),
  })).status, 400);

  // 6. Approver triggers recall -> fires signed HMAC-SHA256 webhook!
  assert.equal((await call('approver1', '/api/v1/recalls', {
    method: 'POST',
    body: JSON.stringify({ archiveDigest: dA, reason: 'signed_by_revoked_key' }),
  })).status, 201);

  await hub.flushWebhooks();
  const recallHook = receivedHooks.find(h => h.event === 'release_recalled');
  assert.ok(recallHook, 'Expected release_recalled webhook delivery');
  assert.equal(recallHook.signature, signWebhookPayload(recallHook.body, webhookSecret));
  assert.equal(recallHook.parsed.actor, 'rev-bob');

  const deliveries = await call('viewer', '/api/v1/webhooks/deliveries');
  assert.equal(deliveries.status, 200);
  assert.ok(deliveries.body.some(d => d.eventKind === 'release_recalled' && d.ok === true));

  // 7. Prometheus /metrics endpoint
  const metricsRes = await call('viewer', '/metrics');
  assert.equal(metricsRes.status, 200);
  assert.match(metricsRes.contentType, /text\/plain/);
  assert.match(metricsRes.body, /apollo_active_recalls 1/);
  assert.match(metricsRes.body, /apollo_webhook_deliveries_total\{outcome="ok"\} [1-9]/);

  // 8. Tamper-evident Audit Chain verification & compliance export (JSON + NDJSON)
  const verifyOk = await call('viewer', '/api/v1/audit/verify');
  assert.equal(verifyOk.status, 200);
  assert.equal(verifyOk.body.valid, true);
  assert.ok(verifyOk.body.checked >= 4);

  const exportJson = await call('viewer', '/api/v1/audit/export');
  assert.equal(exportJson.status, 200);
  assert.equal(exportJson.body.format, 'mdn-apollo-audit-export-v1');
  assert.equal(exportJson.body.chainVerification.valid, true);

  const exportNdjson = await call('viewer', '/api/v1/audit/export?format=ndjson');
  assert.equal(exportNdjson.status, 200);
  assert.ok(exportNdjson.body.trim().split('\n').length >= 4);

  // Directly tamper a hashed audit row in PostgreSQL -> verifyAuditChain MUST detect tampering immediately!
  const { rows: [firstHashed] } = await hub.registry.pool.query(
    `UPDATE ${hub.registry._t('fleet_events')} SET detail=$1
     WHERE seq=(SELECT seq FROM ${hub.registry._t('fleet_events')} WHERE event_hash IS NOT NULL ORDER BY seq ASC LIMIT 1) RETURNING seq::int`, [{ tampered: true }],
  );
  const verifyBroken = await call('viewer', '/api/v1/audit/verify');
  assert.equal(verifyBroken.body.valid, false);
  assert.equal(verifyBroken.body.brokenAtSeq, firstHashed.seq);
  assert.equal(verifyBroken.body.reason, 'event_hash_tampered');
});
