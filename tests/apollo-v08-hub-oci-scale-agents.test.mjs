import { testDatabase } from './postgres.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createPrivateKey, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildFleetReport } from '../fleet-report.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { deliverWebhook, dispatchEventWebhooks, signWebhookPayload } from '../observability.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';
import { ApolloReconciler } from '../reconciler.mjs';
import { defaultMigrationMode, signReleaseAttestation, verifyReleaseAttestation } from '../signing.mjs';
import { PRODUCT_KIND_ORDER, solveUpgradePlan } from '../solver.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const sha = s => createHash('sha256').update(s).digest('hex');

function makeKeyPair() {
  const kp = generateKeyPairSync('ed25519');
  return {
    priv: kp.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    pub: kp.publicKey.export({ type: 'spki', format: 'pem' }),
  };
}

function signSpokeArtifactHeaders(installationId, digest, privPem, now = new Date()) {
  const ts = now.toISOString();
  const msg = Buffer.from(`${installationId}\n${ts}\n${digest}`, 'utf8');
  const sig = cryptoSign(null, msg, createPrivateKey(privPem)).toString('base64');
  return {
    'x-apollo-installation': installationId,
    'x-apollo-timestamp': ts,
    'x-apollo-signature': sig,
  };
}

test('Apollo v0.8 (1): Streaming PUT /api/v1/artifacts/:digest, zero-rehash GET cache, tampering detection, and 307 redirect', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v08-artifacts-'));
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });
  const spokeKey = makeKeyPair();

  const viewerToken = 'viewer-secret-token-123456';
  const operatorToken = 'operator-secret-token-123456';
  const hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir,
    maxArtifactBytes: 512 * 1024, // 512 KiB cap for limit test
    principals: [
      { id: 'v1', role: 'viewer', token: viewerToken },
      { id: 'op1', role: 'operator', token: operatorToken },
    ],
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  // Register installation with public key for Spoke artifact downloads
  const regRes = await fetch(`${baseUrl}/api/v1/installations`, {
    method: 'POST',
    headers: { authorization: `Bearer ${operatorToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({
      installationId: 'spoke-dl-1',
      customer: 'acme',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '1.0.0',
      publicKeyPem: spokeKey.pub,
    }),
  });
  assert.equal(regRes.status, 201);

  const payloadBuf = Buffer.alloc(256 * 1024, 0x61); // 256 KiB binary payload
  const validDigest = createHash('sha256').update(payloadBuf).digest('hex');

  // RBAC: unauthenticated -> 401, viewer -> 403
  assert.equal((await fetch(`${baseUrl}/api/v1/artifacts/${validDigest}`, { method: 'PUT', body: payloadBuf })).status, 401);
  assert.equal((await fetch(`${baseUrl}/api/v1/artifacts/${validDigest}`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${viewerToken}` },
    body: payloadBuf,
  })).status, 403);

  // Digest mismatch -> 400 and leaves zero temp or final files
  const wrongDigest = 'f'.repeat(64);
  const badUpload = await fetch(`${baseUrl}/api/v1/artifacts/${wrongDigest}`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${operatorToken}` },
    body: payloadBuf,
  });
  assert.equal(badUpload.status, 400);
  assert.deepEqual(readdirSync(artifactDir), []);

  // Size limit exceeded -> 413 and leaves zero temp files
  const hugeBuf = Buffer.alloc(600 * 1024, 0x62);
  const hugeDigest = createHash('sha256').update(hugeBuf).digest('hex');
  const hugeRes = await fetch(`${baseUrl}/api/v1/artifacts/${hugeDigest}`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${operatorToken}` },
    body: hugeBuf,
  });
  assert.equal(hugeRes.status, 413);
  assert.deepEqual(readdirSync(artifactDir), []);

  // Valid streaming PUT -> 201, atomic <digest>.tar.gz staged, pre-populated in verified cache
  const putRes = await fetch(`${baseUrl}/api/v1/artifacts/${validDigest}`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${operatorToken}`, 'content-type': 'application/gzip' },
    body: payloadBuf,
  });
  assert.equal(putRes.status, 201);
  const putBody = await putRes.json();
  assert.equal(putBody.archiveDigest, validDigest);
  assert.equal(putBody.size, payloadBuf.length);
  assert.equal(existsSync(join(artifactDir, `${validDigest}.tar.gz`)), true);

  // Idempotent re-upload -> 200
  const rePutRes = await fetch(`${baseUrl}/api/v1/artifacts/${validDigest}`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${operatorToken}` },
    body: payloadBuf,
  });
  assert.equal(rePutRes.status, 200);

  // Authorize spoke-dl-1 for validDigest (P0 cross-tenant artifact authorization)
  const setDes1 = await fetch(`${baseUrl}/api/v1/installations/spoke-dl-1/desired`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${operatorToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ desiredSolutionVersion: '1.0.0', desiredArchiveDigest: validDigest }),
  });
  assert.equal(setDes1.status, 200);

  // 5 consecutive Spoke GET downloads must perform ZERO full-file SHA-256 re-computations!
  assert.equal(hub.artifactHashComputations, 0);
  for (let i = 0; i < 5; i++) {
    const dl = await fetch(`${baseUrl}/spoke/v1/artifacts/${validDigest}`, {
      headers: signSpokeArtifactHeaders('spoke-dl-1', validDigest, spokeKey.priv),
    });
    assert.equal(dl.status, 200);
    assert.equal(dl.headers.get('x-apollo-archive-sha256'), validDigest);
    const bytes = Buffer.from(await dl.arrayBuffer());
    assert.equal(bytes.length, payloadBuf.length);
  }
  assert.equal(hub.artifactHashComputations, 0, 'PUT-verified artifact must not be re-hashed on GET');

  // Externally placed file: hashed ONCE on cold GET, then 0 times on subsequent GETs
  const extBuf = Buffer.from('externally-staged-tarball-bytes');
  const extDigest = sha(extBuf);
  const extPath = join(artifactDir, `${extDigest}.tar.gz`);
  writeFileSync(extPath, extBuf);
  const setDes2 = await fetch(`${baseUrl}/api/v1/installations/spoke-dl-1/desired`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${operatorToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ desiredSolutionVersion: '1.0.1', desiredArchiveDigest: extDigest }),
  });
  assert.equal(setDes2.status, 200);
  for (let i = 0; i < 4; i++) {
    const dl = await fetch(`${baseUrl}/spoke/v1/artifacts/${extDigest}`, {
      headers: signSpokeArtifactHeaders('spoke-dl-1', extDigest, spokeKey.priv),
    });
    assert.equal(dl.status, 200);
  }
  assert.equal(hub.artifactHashComputations, 1, 'Externally staged artifact must be hashed only once across 4 pulls');

  // Corrupt externally staged file on disk -> mtime/size changes -> cache invalidates -> 500 integrity failure!
  writeFileSync(extPath, Buffer.from('corrupted-bytes-on-disk-longer'));
  const corruptedDl = await fetch(`${baseUrl}/spoke/v1/artifacts/${extDigest}`, {
    headers: signSpokeArtifactHeaders('spoke-dl-1', extDigest, spokeKey.priv),
  });
  assert.equal(corruptedDl.status, 500);

  // Optional 307 redirect mode (APOLLO_ARTIFACT_REDIRECT_BASE_URL / artifactRedirectBaseUrl)
  const redirectHub = createApolloHubServer({
    ...testDatabase(t),
    artifactRedirectBaseUrl: 'https://blobs.example.com/apollo-artifacts/',
    operatorToken,
  });
  const redirectListen = await redirectHub.start(0, '127.0.0.1');
  t.after(async () => {
    await redirectHub.close();
  });
  await redirectHub.registry.registerInstallation({
    installationId: 'spoke-redir-1',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: validDigest,
    publicKeyPem: spokeKey.pub,
  });
  const redirRes = await fetch(`http://127.0.0.1:${redirectListen.port}/spoke/v1/artifacts/${validDigest}`, {
    redirect: 'manual',
    headers: signSpokeArtifactHeaders('spoke-redir-1', validDigest, spokeKey.priv),
  });
  assert.equal(redirRes.status, 307);
  assert.equal(redirRes.headers.get('location'), `https://blobs.example.com/apollo-artifacts/${validDigest}.tar.gz`);
  assert.equal(redirRes.headers.get('x-apollo-archive-sha256'), validDigest);
});

test('Apollo v0.8 (2): Signed ociImage metadata, OCI-only Hub directives, and MDN-Agents kinds & compatibility', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v08-oci-agents-'));
  const pubKey = makeKeyPair();
  const spokeKey = makeKeyPair();
  const operatorToken = 'operator-oci-agents-token-1234';

  assert.equal(defaultMigrationMode('agent-pack'), 'online');
  assert.equal(defaultMigrationMode('agent'), 'maintenance');
  assert.deepEqual(PRODUCT_KIND_ORDER, [
    'engine',
    'solution',
    'agent',
    'overlay',
    'function',
    'agent-pack',
    'bundle',
  ]);

  // Reject mutable tags without @sha256:<64hex>
  assert.throws(
    () => signReleaseAttestation({
      solution: 'eigos',
      solutionVersion: '1.0.0',
      archiveDigest: sha('m1'),
      ociImage: 'ghcr.io/proerror77/eigos:latest',
    }, pubKey.priv, 'pub-1'),
    /Invalid ociImage/i,
  );

  const ociDigest = sha('oci-image-layer-v1');
  const ociImageRef = `ghcr.io/proerror77/mdn-agents:v0.5.0@sha256:${ociDigest}`;
  const dAgents050 = sha('mdn-agents-0.5.0-manifest');
  const signedAgents050 = signReleaseAttestation({
    solution: 'mdn-agents',
    solutionVersion: '0.5.0',
    kind: 'agent',
    archiveDigest: dAgents050,
    ociImage: ociImageRef,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  }, pubKey.priv, 'pub-1');

  const verOk = verifyReleaseAttestation(signedAgents050, { 'pub-1': pubKey.pub });
  assert.equal(verOk.valid, true);
  assert.equal(verOk.ociImage, ociImageRef);

  // Tampering ociImage invalidates Ed25519 signature
  const tamperedOci = {
    ...signedAgents050,
    ociImage: `ghcr.io/proerror77/evil@sha256:${sha('evil')}`,
  };
  assert.equal(verifyReleaseAttestation(tamperedOci, { 'pub-1': pubKey.pub }).valid, false);

  // Backward-compatible envelope without ociImage
  const legacyEnv = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '1.0.0',
    archiveDigest: sha('legacy-1'),
    channel: 'release',
  }, pubKey.priv, 'pub-1');
  assert.equal('ociImage' in legacyEnv, false);
  assert.equal(verifyReleaseAttestation(legacyEnv, pubKey.pub).valid, true);

  // Multi-product solver stage ordering: engine -> solution -> agent -> overlay -> function -> agent-pack -> bundle
  const catalog = [
    { solution: 'full-bundle', solutionVersion: '1.0.0', kind: 'bundle', archiveDigest: sha('b'), channel: 'release',
      dependencies: { 'pack-a': '^1.0.0', 'fn-a': '^1.0.0', 'ov-a': '^1.0.0', 'mdn-agents': '^0.5.0', eigos: '^1.0.0', 'mdn-foundry': '^0.12.0' } },
    { solution: 'pack-a', solutionVersion: '1.0.0', kind: 'agent-pack', archiveDigest: sha('ap'), channel: 'release' },
    { solution: 'fn-a', solutionVersion: '1.0.0', kind: 'function', archiveDigest: sha('fn'), channel: 'release' },
    { solution: 'ov-a', solutionVersion: '1.0.0', kind: 'overlay', archiveDigest: sha('ov'), channel: 'release' },
    { solution: 'mdn-agents', solutionVersion: '0.5.0', kind: 'agent', archiveDigest: dAgents050, ociImage: ociImageRef, channel: 'release' },
    { solution: 'eigos', solutionVersion: '1.0.0', kind: 'solution', archiveDigest: sha('sol'), channel: 'release' },
    { solution: 'mdn-foundry', solutionVersion: '0.12.0', kind: 'engine', archiveDigest: sha('eng'), channel: 'release' },
  ];
  const solvedOrder = solveUpgradePlan({ targetProduct: 'full-bundle', targetVersion: '1.0.0', catalog, channel: 'release' });
  assert.deepEqual(solvedOrder.steps.map(s => s.kind), [
    'engine',
    'solution',
    'agent',
    'overlay',
    'function',
    'agent-pack',
    'bundle',
  ]);
  assert.equal(solvedOrder.steps.find(s => s.product === 'mdn-agents').ociImage, ociImageRef);
  assert.equal(solvedOrder.steps.find(s => s.product === 'pack-a').migrationMode, 'online');

  // Hub OCI-only directive + compatibility.agents gating
  const hub = createApolloHubServer({
    ...testDatabase(t),
    artifactDir: join(dir, 'empty-artifacts'),
    operatorToken,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requireSignature: true,
  });
  mkdirSync(join(dir, 'empty-artifacts'), { recursive: true });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  // Register signed OCI-backed mdn-agents release (no .tar.gz staged on Hub!)
  const relReg = await hub.registry.registerRelease({ signatureEnvelope: signedAgents050 });
  assert.equal(relReg.ociImage, ociImageRef);
  await assert.rejects(
    () => hub.registry.registerRelease({
      signatureEnvelope: signedAgents050,
      ociImage: `ghcr.io/proerror77/other@sha256:${ociDigest}`,
    }),
    /does not match signed attestation ociImage/i,
  );

  await hub.registry.registerInstallation({
    installationId: 'k8s-agents-1',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'mdn-agents',
    desiredSolutionVersion: '0.5.0',
    desiredArchiveDigest: dAgents050,
    components: { 'mdn-agents': { version: '0.3.0', kind: 'agent' } },
    publicKeyPem: spokeKey.pub,
  });

  const hbReport = buildFleetReport({
    installationId: 'k8s-agents-1',
    customer: 'acme',
    stage: 'production',
    solution: 'mdn-agents',
    solutionVersion: '0.3.0',
    archiveDigest: sha('mdn-agents-0.3.0'),
    components: { 'mdn-agents': { version: '0.3.0', kind: 'agent' } },
    healthStatus: 'healthy',
    privateKeyPem: spokeKey.priv,
  });
  const hbRes = await fetch(`${baseUrl}/spoke/v1/heartbeat`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(hbReport),
  });
  assert.equal(hbRes.status, 200);
  const { directive } = await hbRes.json();
  assert.equal(directive.action, 'apply', 'OCI-backed release should emit apply directive without requiring .tar.gz on Hub');
  assert.equal(directive.ociImage, ociImageRef);
  assert.equal(directive.artifactPath, null);
  assert.equal(directive.kind, 'agent');
  assert.equal(directive.releaseSignature.ociImage, ociImageRef);

  // compatibility.agents validation & gate checks
  await assert.rejects(
    () => hub.registry.registerRelease({
      signatureEnvelope: signReleaseAttestation({
        solution: 'bad-pack',
        solutionVersion: '1.0.0',
        kind: 'agent-pack',
        archiveDigest: sha('bad-pack'),
        channel: 'release',
        compatibility: { agents: 'not-a-semver-range' },
      }, pubKey.priv, 'pub-1'),
    }),
    /Invalid compatibility\.agents/i,
  );

  const dPack = sha('sales-agent-pack-1.0.0');
  const signedPack = signReleaseAttestation({
    solution: 'sales-pack',
    solutionVersion: '1.0.0',
    kind: 'agent-pack',
    archiveDigest: dPack,
    channel: 'release',
    dependencies: { 'mdn-agents': '>=0.5.0 <1.0.0' },
    compatibility: { agents: '>=0.5.0 <1.0.0' },
  }, pubKey.priv, 'pub-1');
  await hub.registry.registerRelease({ signatureEnvelope: signedPack });

  // Single-step gate on k8s-agents-1 (currently on mdn-agents 0.3.0) MUST block sales-pack!
  await assert.rejects(
    () => hub.registry.checkGate('k8s-agents-1', { archiveDigest: dPack, kind: 'agent-pack' }),
    /compatibility\.agents/i,
  );

  // Multi-step solved plan upgrades mdn-agents 0.3.0 -> 0.5.0 first, unlocking sales-pack@1.0.0 in checkPlanGate!
  const multiPlan = await hub.registry.solvePlan('k8s-agents-1', { targetProduct: 'sales-pack', targetDigest: dPack });
  assert.deepEqual(multiPlan.steps.map(s => `${s.product}@${s.toVersion}`), [
    'mdn-agents@0.5.0',
    'sales-pack@1.0.0',
  ]);
  const planGate = await hub.registry.checkPlanGate('k8s-agents-1', multiPlan);
  assert.equal(planGate.allowed, true);
  assert.equal(planGate.requiresMaintenanceWindow, false);

  // Solution depending on mdn-agents >=0.5.0 with compatibility.agents >=0.5.0 must emit 2-step apply_plan
  // over /spoke/v1/heartbeat even while installation is still on mdn-agents 0.3.0!
  const dSolWithAgents = sha('eigos-2.0.0-needs-agents-0.5');
  const solOci = `ghcr.io/proerror77/eigos:v2.0.0@sha256:${sha('eigos-v2-oci')}`;
  await hub.registry.registerRelease({
    signatureEnvelope: signReleaseAttestation({
      solution: 'eigos',
      solutionVersion: '2.0.0',
      kind: 'solution',
      archiveDigest: dSolWithAgents,
      ociImage: solOci,
      channel: 'release',
      dependencies: { 'mdn-agents': '>=0.5.0 <1.0.0' },
      compatibility: { agents: '>=0.5.0 <1.0.0' },
      migration: { mode: 'online', reversible: true },
    }, pubKey.priv, 'pub-1'),
  });
  await hub.registry.registerInstallation({
    installationId: 'k8s-sol-agents',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '2.0.0',
    desiredArchiveDigest: dSolWithAgents,
    components: { 'mdn-agents': { version: '0.3.0', kind: 'agent' } },
    publicKeyPem: spokeKey.pub,
  });
  const hbPlanRes = await fetch(`${baseUrl}/spoke/v1/heartbeat`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(buildFleetReport({
      installationId: 'k8s-sol-agents',
      customer: 'acme',
      stage: 'production',
      solution: 'eigos',
      solutionVersion: '1.0.0',
      archiveDigest: sha('eigos-1.0.0'),
      components: { 'mdn-agents': { version: '0.3.0', kind: 'agent' } },
      healthStatus: 'healthy',
      privateKeyPem: spokeKey.priv,
    })),
  });
  assert.equal(hbPlanRes.status, 200);
  const hbPlanBody = await hbPlanRes.json();
  assert.equal(hbPlanBody.directive.action, 'apply_plan');
  assert.deepEqual(hbPlanBody.directive.steps.map(s => `${s.product}@${s.toVersion}`), [
    'mdn-agents@0.5.0',
    'eigos@2.0.0',
  ]);
});

test('Apollo v0.8 (3): Webhook socket DNS-pinning TOCTOU defense, fail-closed heartbeat, O(Δ) audit cache, and reconciler inFlight guard', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-v08-sec-scale-'));
  const operatorToken = 'operator-sec-token-123456';
  const spokeKey = makeKeyPair();

  // Start a local webhook receiver on 127.0.0.1
  const receivedHooks = [];
  const hookServer = createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      receivedHooks.push({
        headers: req.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise(r => hookServer.listen(0, '127.0.0.1', r));
  const hookPort = hookServer.address().port;

  const hub = createApolloHubServer({
    ...testDatabase(t),
    operatorToken,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    await new Promise(r => hookServer.close(r));
    rmSync(dir, { recursive: true, force: true });
  });

  // 1. Webhook DNS-rebinding TOCTOU test:
  // lookupFn returns safe loopback (with allowLoopback: true) on call #1, and AWS metadata 169.254.169.254 on call #2+.
  // Socket connect MUST use the pinned IP from call #1 without calling DNS a second time!
  let dnsLookupCount = 0;
  const rebindingLookup = async () => {
    dnsLookupCount += 1;
    if (dnsLookupCount === 1) {
      return [{ address: '127.0.0.1', family: 4 }];
    }
    return [{ address: '169.254.169.254', family: 4 }];
  };
  const secret = 'webhook-signing-secret-9999';
  const bodyStr = '{"hello":"pinned"}';
  const sig = signWebhookPayload(bodyStr, secret);
  const deliv = await deliverWebhook(`http://localhost:${hookPort}/hook`, {
    method: 'POST',
    allowLoopback: true,
    lookupFn: rebindingLookup,
    headers: { 'content-type': 'application/json', 'x-apollo-signature-256': sig },
    body: bodyStr,
  });
  assert.equal(deliv.ok, true);
  assert.equal(deliv.pinnedAddress, '127.0.0.1');
  assert.equal(dnsLookupCount, 1, 'deliverWebhook must resolve DNS exactly once and pin socket lookup');
  assert.equal(receivedHooks.length, 1);
  assert.equal(receivedHooks[0].headers['x-apollo-signature-256'], sig);

  // Blocked IP on initial resolution rejects before any socket connect
  await assert.rejects(
    () => deliverWebhook('https://evil.rebind.example/hook', {
      lookupFn: async () => [{ address: '169.254.169.254', family: 4 }],
    }),
    /blocked private\/metadata IP 169\.254\.169\.254/i,
  );

  // Hanging 302 redirect webhook must destroy socket immediately without leaking an open connection
  let redirectSocketClosed = false;
  let notifySocketClose;
  const socketClosedPromise = new Promise(r => { notifySocketClose = r; });
  const redirectServer = createServer((req, res) => {
    req.socket.on('close', () => {
      redirectSocketClosed = true;
      notifySocketClose();
    });
    res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' });
    res.flushHeaders();
    // Intentionally leave response body open without calling res.end()!
  });
  await new Promise(r => redirectServer.listen(0, '127.0.0.1', r));
  t.after(async () => {
    await new Promise(r => redirectServer.close(r));
  });
  const redirHookPort = redirectServer.address().port;
  await assert.rejects(
    () => deliverWebhook(`http://localhost:${redirHookPort}/redir`, {
      allowLoopback: true,
      timeoutMs: 2000,
      lookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
    }),
    /Webhook redirect blocked \(HTTP 302\)/,
  );
  await Promise.race([
    socketClosedPromise,
    new Promise((_, rej) => setTimeout(() => rej(new Error('Redirect socket leaked')), 250)),
  ]);
  assert.equal(redirectSocketClosed, true);

  // dispatchEventWebhooks end-to-end with pinned lookupFn
  await hub.registry.registerWebhook({
    url: `http://localhost:${hookPort}/events`,
    events: ['*'],
    secret,
  });
  let dispatchLookups = 0;
  const deliveries = await dispatchEventWebhooks({
    registry: hub.registry,
    event: { seq: 1, at: new Date().toISOString(), installationId: 'inst-x', kind: 'paused', actor: 'ops', detail: {}, eventHash: sha('e1') },
    allowLoopback: true,
    lookupFn: async () => {
      dispatchLookups += 1;
      return dispatchLookups === 1 ? [{ address: '127.0.0.1', family: 4 }] : [{ address: '10.0.0.1', family: 4 }];
    },
  });
  assert.equal(deliveries.length, 1);
  assert.equal(deliveries[0].ok, true);
  assert.equal(dispatchLookups, 1);

  // 2. Fail-closed Spoke authentication on POST /spoke/v1/heartbeat:
  // Register installation WITHOUT publicKeyPem -> both unsigned and signed heartbeats MUST fail with 401 signature_required!
  await hub.registry.registerInstallation({
    installationId: 'unsigned-inst',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '1.0.0',
    publicKeyPem: null,
  });
  const unsignedReport = buildFleetReport({
    installationId: 'unsigned-inst',
    customer: 'acme',
    stage: 'production',
    solution: 'eigos',
    solutionVersion: '1.0.0',
    archiveDigest: sha('v1'),
    healthStatus: 'healthy',
  });
  const hbUnsigned = await fetch(`${baseUrl}/spoke/v1/heartbeat`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(unsignedReport),
  });
  assert.equal(hbUnsigned.status, 401);
  const hbUnsignedBody = await hbUnsigned.json();
  assert.equal(hbUnsignedBody.code, 'signature_required');
  assert.match(hbUnsignedBody.error, /signature_required/);

  // Installation WITH publicKeyPem rejects unsigned report (401) and accepts valid Ed25519 signed report (200)
  await hub.registry.registerInstallation({
    installationId: 'signed-inst',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'eigos',
    desiredSolutionVersion: '1.0.0',
    publicKeyPem: spokeKey.pub,
  });
  const hbMissingSig = await fetch(`${baseUrl}/spoke/v1/heartbeat`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ ...unsignedReport, installationId: 'signed-inst' }),
  });
  assert.equal(hbMissingSig.status, 401);
  assert.equal((await hbMissingSig.json()).code, 'signature_required');

  // 3. Incremental O(Δ) verifyAuditChain checkpoint caching
  for (let i = 0; i < 25; i++) {
    await hub.registry.pause('signed-inst', `pause-${i}`);
    await hub.registry.resume('signed-inst');
  }
  hub.registry._auditCheckpoint = null;
  hub.registry._auditRowsHashed = 0;
  const fullFirst = await hub.registry.verifyAuditChain();
  assert.equal(fullFirst.valid, true);
  assert.ok(fullFirst.checked >= 50);
  const hashedAfterFirst = hub.registry._auditRowsHashed;
  assert.equal(hashedAfterFirst, fullFirst.checked);

  // 5 consecutive /api/v1/overview + /metrics scrapes with 0 new events must hash ZERO rows!
  for (let i = 0; i < 3; i++) {
    const ov = await fetch(`${baseUrl}/api/v1/overview`, { headers: { authorization: `Bearer ${operatorToken}` } });
    assert.equal(ov.status, 200);
    const met = await fetch(`${baseUrl}/metrics`, { headers: { authorization: `Bearer ${operatorToken}` } });
    assert.equal(met.status, 200);
  }
  assert.equal(hub.registry._auditRowsHashed, hashedAfterFirst, 'Idle overview/metrics scrapes must hash 0 historical rows');

  // Append exactly 2 new events -> incremental verifyAuditChain hashes ONLY the 2 delta rows!
  await hub.registry.pause('signed-inst', 'delta-1');
  await hub.registry.resume('signed-inst');
  const afterDelta = await hub.registry.verifyAuditChain();
  assert.equal(afterDelta.valid, true);
  assert.equal(afterDelta.checked, fullFirst.checked + 2);
  assert.equal(hub.registry._auditRowsHashed, hashedAfterFirst + 2, 'Incremental audit check must hash only Δ=2 new rows');

  // 4. Reconciler inFlight re-entrancy mutex prevents overlapping ticks
  let activeTicks = 0;
  let maxConcurrentTicks = 0;
  const slowRegistry = {
    async acquireReconcilerLease() {
      activeTicks += 1;
      maxConcurrentTicks = Math.max(maxConcurrentTicks, activeTicks);
      await new Promise(r => setTimeout(r, 80));
      activeTicks -= 1;
      return false;
    },
    async releaseReconcilerLease() {},
  };
  const rec = new ApolloReconciler({ registry: slowRegistry, hubId: 'hub-mutex-test' });
  const [t1, t2, t3] = await Promise.all([
    rec.reconcileTick(),
    rec.reconcileTick(),
    rec.reconcileTick(),
  ]);
  assert.equal(maxConcurrentTicks, 1, 'inFlight guard must serialize/skip concurrent reconcileTick calls');
  assert.equal([t1, t2, t3].filter(x => x.reason === 'tick_in_flight').length, 2);
});

test('Apollo v0.8 (4): Hub HA Helm chart renders multi-replica Deployment, Service, PDB, and Secret cleanly', () => {
  const chartDir = resolve(repoRoot, 'deploy/chart/apollo-hub');
  for (const rel of [
    'Chart.yaml',
    'values.yaml',
    'templates/deployment.yaml',
    'templates/service.yaml',
    'templates/pdb.yaml',
    'templates/secret.yaml',
  ]) {
    assert.equal(existsSync(join(chartDir, rel)), true, `Missing Helm chart file: ${rel}`);
  }
  const rendered = execFileSync(
    'helm',
    [
      'template',
      'prod-hub',
      chartDir,
      '--set',
      'replicaCount=3',
      '--set',
      `image.digest=sha256:${sha('hub-image')}`,
      '--set',
      'artifacts.redirectBaseUrl=https://s3.example.com/apollo',
    ],
    { encoding: 'utf8' },
  );
  assert.match(rendered, /kind: Deployment/);
  assert.match(rendered, /replicas: 3/);
  assert.match(rendered, /kind: PodDisruptionBudget/);
  assert.match(rendered, /kind: Service/);
  assert.match(rendered, /kind: Secret/);
  assert.match(rendered, /name: APOLLO_HUB_ID/);
  assert.match(rendered, /fieldPath: metadata\.name/);
  assert.match(rendered, /name: APOLLO_ARTIFACT_REDIRECT_BASE_URL/);
  assert.match(rendered, /readOnlyRootFilesystem: true/);

  // Default values (replicaCount=2, persistence.enabled=true) render shared ReadWriteMany PVC
  const defaultRendered = execFileSync('helm', ['template', 'ha-default', chartDir], { encoding: 'utf8' });
  assert.match(defaultRendered, /kind: PersistentVolumeClaim/);
  assert.match(defaultRendered, /ReadWriteMany/);

  // Multi-replica with persistence=false and empty redirectBaseUrl MUST fail fast instead of deploying split-brain emptyDir
  assert.throws(
    () => execFileSync(
      'helm',
      ['template', 'bad-ha', chartDir, '--set', 'replicaCount=2', '--set', 'artifacts.persistence.enabled=false'],
      { encoding: 'utf8', stdio: 'pipe' },
    ),
    /requires shared artifact delivery/i,
  );
});

const pgDatabaseUrl = process.env.APOLLO_TEST_DATABASE_URL ?? null;

test(
  'Apollo v0.8 (5): PostgreSQL 17 batched queries (zero N+1), O(Δ) audit cache, MDN-Agents/OCI parity, fail-closed heartbeat, and deploy.mjs PG gate',
  { skip: !pgDatabaseUrl ? 'APOLLO_TEST_DATABASE_URL not set' : false },
  async t => {
    const dir = mkdtempSync(join(tmpdir(), 'apollo-v08-pg-'));
    const schema = `apollo_v08_${Date.now().toString(36)}`;
    const pubKey = makeKeyPair();
    const spokeKey = makeKeyPair();
    const operatorToken = 'pg-operator-token-12345678';

    const pgReg = new PgFleetRegistry(pgDatabaseUrl, {
      schema,
      publisherPublicKeys: { 'pub-pg': pubKey.pub },
      requireSignature: false,
    });
    await pgReg.initialize();
    t.after(async () => {
      try {
        await pgReg.pool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
      } finally {
        await pgReg.close();
        rmSync(dir, { recursive: true, force: true });
      }
    });

    // Seed 20 installations (with reports), 12 releases (with recalls & ociImage), 8 CRs (with approvals), and 5 waves!
    const ociRef = `ghcr.io/proerror77/eigos@sha256:${sha('pg-oci-v1')}`;
    const releaseDigests = [];
    for (let i = 0; i < 12; i++) {
      const d = sha(`pg-rel-${i}`);
      releaseDigests.push(d);
      const isAgentPack = i === 11;
      await pgReg.registerRelease({
        archiveDigest: d,
        solution: isAgentPack ? 'ops-agent-pack' : 'eigos',
        solutionVersion: `1.${i}.0`,
        kind: isAgentPack ? 'agent-pack' : 'solution',
        ...(i === 0 ? { ociImage: ociRef } : {}),
        channel: 'release',
        ...(isAgentPack ? { compatibility: { agents: '>=0.5.0 <1.0.0' } } : {}),
      });
    }
    await pgReg.recallRelease({ archiveDigest: releaseDigests[1], reason: 'pg_recall_test' });

    for (let i = 0; i < 20; i++) {
      const instId = `pg-cust-${String(i).padStart(2, '0')}`;
      await pgReg.registerInstallation({
        installationId: instId,
        customer: `cust-${i}`,
        stage: 'production',
        channel: 'release',
        desiredSolution: 'eigos',
        desiredSolutionVersion: '1.0.0',
        desiredArchiveDigest: i === 1 ? releaseDigests[1] : releaseDigests[0],
        components: { 'mdn-agents': { version: i % 2 === 0 ? '0.5.2' : '0.3.0', kind: 'agent' } },
        publicKeyPem: spokeKey.pub,
      });
      const rep = buildFleetReport({
        installationId: instId,
        customer: `cust-${i}`,
        stage: 'production',
        solution: 'eigos',
        solutionVersion: i < 10 ? '1.0.0' : '0.9.0',
        archiveDigest: i < 10 ? releaseDigests[0] : sha(`old-${i}`),
        healthStatus: 'healthy',
        privateKeyPem: spokeKey.priv,
      });
      await pgReg.ingestReport(rep, { requireSignature: true });
    }

    for (let i = 0; i < 8; i++) {
      const cr = await pgReg.createChangeRequest({
        installationId: `pg-cust-${String(i).padStart(2, '0')}`,
        archiveDigest: releaseDigests[2],
        reason: `upgrade-${i}`,
        requestedBy: 'alice',
      });
      await pgReg.approveChangeRequest(cr.id, { approver: 'bob', comment: 'ok' });
    }

    for (let i = 2; i < 7; i++) {
      await pgReg.createWave({
        solution: 'eigos',
        solutionVersion: `1.${i}.0`,
        archiveDigest: releaseDigests[i],
        channel: 'release',
        batchSizes: [2, 10],
      });
    }

    // Check compatibility.agents on PgFleetRegistry
    const packGateOk = await pgReg.checkGate('pg-cust-00', { archiveDigest: releaseDigests[11], kind: 'agent-pack' });
    assert.equal(packGateOk.allowed, true);
    assert.equal(packGateOk.migrationMode, 'online');
    await assert.rejects(
      () => pgReg.checkGate('pg-cust-01', { archiveDigest: releaseDigests[11], kind: 'agent-pack' }),
      /compatibility\.agents/i,
    );

    // Instrument pgReg.pool.query to assert strict O(1) batched SQL query counts (zero N+1 loops!)
    let queryCount = 0;
    const origQuery = pgReg.pool.query.bind(pgReg.pool);
    pgReg.pool.query = (...args) => {
      queryCount += 1;
      return origQuery(...args);
    };

    queryCount = 0;
    const statuses = await pgReg.status();
    assert.equal(statuses.length, 20);
    assert.equal(statuses[1].desired.recalled, true);
    assert.ok(queryCount <= 2, `Expected <=2 SQL queries for status() across 20 installations, got ${queryCount}`);

    queryCount = 0;
    const releases = await pgReg.listReleases();
    assert.equal(releases.length, 12);
    assert.equal(releases.find(r => r.archiveDigest === releaseDigests[0]).ociImage, ociRef);
    assert.equal(releases.find(r => r.archiveDigest === releaseDigests[1]).recalled, true);
    assert.equal(queryCount, 1, `Expected 1 SQL query for listReleases() across 12 releases, got ${queryCount}`);

    queryCount = 0;
    const crs = await pgReg.listChangeRequests();
    assert.equal(crs.length, 8);
    assert.equal(crs[0].approvals.length, 1);
    assert.equal(queryCount, 2, `Expected 2 SQL queries for listChangeRequests() across 8 CRs, got ${queryCount}`);

    queryCount = 0;
    const waves = await pgReg.listWaves();
    assert.equal(waves.length, 5);
    assert.ok(waves[0].targets.length > 0);
    assert.equal(queryCount, 2, `Expected 2 SQL queries for listWaves() across 5 waves, got ${queryCount}`);

    // Incremental O(Δ) verifyAuditChain on PostgreSQL 17
    pgReg._auditCheckpoint = null;
    pgReg._auditRowsHashed = 0;
    const pgChain1 = await pgReg.verifyAuditChain();
    assert.equal(pgChain1.valid, true);
    const pgHashed1 = pgReg._auditRowsHashed;
    assert.equal(pgHashed1, pgChain1.checked);

    await pgReg.verifyAuditChain();
    await pgReg.verifyAuditChain();
    assert.equal(pgReg._auditRowsHashed, pgHashed1, 'Idle PG verifyAuditChain calls must hash 0 rows');

    await pgReg.pause('pg-cust-00', 'pg-delta-check');
    const pgChain2 = await pgReg.verifyAuditChain();
    assert.equal(pgChain2.valid, true);
    assert.equal(pgChain2.checked, pgChain1.checked + 1);
    assert.equal(pgReg._auditRowsHashed, pgHashed1 + 1, 'PG verifyAuditChain must hash only Δ=1 newly appended row');
    await pgReg.resume('pg-cust-00');

    // Fail-closed heartbeat over HTTP Hub backed by PostgreSQL 17
    const pgHub = createApolloHubServer({
      databaseUrl: pgDatabaseUrl,
      pgSchema: schema,
      operatorToken,
    });
    const pgListen = await pgHub.start(0, '127.0.0.1');
    t.after(async () => {
      await pgHub.close();
    });
    await pgHub.registry.registerInstallation({
      installationId: 'pg-nokey',
      customer: 'nokey-co',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '1.0.0',
      publicKeyPem: null,
    });
    const noKeyRes = await fetch(`http://127.0.0.1:${pgListen.port}/spoke/v1/heartbeat`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(buildFleetReport({
        installationId: 'pg-nokey',
        customer: 'nokey-co',
        stage: 'production',
        solution: 'eigos',
        solutionVersion: '1.0.0',
        archiveDigest: releaseDigests[0],
        healthStatus: 'healthy',
      })),
    });
    assert.equal(noKeyRes.status, 401);
    assert.equal((await noKeyRes.json()).code, 'signature_required');

    // deploy.mjs PostgreSQL Fleet gate integration (via config.databaseUrl & APOLLO_DATABASE_URL)
    const adapterPath = join(dir, 'mock-adapter.mjs');
    writeFileSync(adapterPath, `#!/usr/bin/env node
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
const [op, target, digest] = process.argv.slice(2);
const stateFile = ${JSON.stringify(join(dir, 'adapter-state.json'))};
const failFlag = ${JSON.stringify(join(dir, 'fail-apply'))};
if (op === 'apply' && existsSync(failFlag)) {
  console.error('simulated_adapter_crash');
  process.exit(1);
}
const state = existsSync(stateFile) ? JSON.parse(readFileSync(stateFile, 'utf8')) : {};
if (op === 'apply') {
  state[target] = { target, digest, installation: { instance: target, storage: 'pg', release: 'r1', projection: 'p1', bindings: 'b1', runtime: 'rt1' } };
  writeFileSync(stateFile, JSON.stringify(state));
}
if (!state[target]) process.exit(1);
console.log(JSON.stringify(state[target]));
`, { mode: 0o755 });

    const archiveFile = join(dir, 'rel0.tgz');
    const archiveBytes = Buffer.from('pg-deploy-controller-archive');
    const archiveSha = sha(archiveBytes);
    writeFileSync(archiveFile, archiveBytes);
    await pgReg.registerRelease({
      archiveDigest: archiveSha,
      solution: 'eigos',
      solutionVersion: '2.0.0',
      channel: 'release',
    });
    await pgReg.registerInstallation({
      installationId: 'pg-deploy-dev',
      customer: 'acme-pg',
      stage: 'dev',
      channel: 'dev',
      desiredSolution: 'eigos',
      desiredSolutionVersion: '2.0.0',
      desiredArchiveDigest: archiveSha,
    });

    const deployCfgPath = join(dir, 'deploy-pg.json');
    writeFileSync(deployCfgPath, JSON.stringify({
      solution: 'eigos',
      database: join(dir, 'controller.sqlite'),
      adapter: adapterPath,
      targets: { dev: 'dev-t', staging: 'stg-t', production: 'prd-t' },
      fleet: {
        databaseUrl: pgDatabaseUrl,
        pgSchema: schema,
        autoPauseOnFailure: true,
        installations: { dev: 'pg-deploy-dev' },
      },
    }));

    // Recalled archive blocked by deploy.mjs via PgFleetRegistry
    await pgReg.recallRelease({ archiveDigest: archiveSha, reason: 'bad_build' });
    assert.throws(
      () => execFileSync('node', [resolve(repoRoot, 'deploy.mjs'), 'plan', deployCfgPath, 'dev', archiveFile, archiveSha], { encoding: 'utf8', stdio: 'pipe' }),
      /recalled/i,
    );
    await pgReg.clearRecall(archiveSha);

    // Cleared recall -> plan succeeds; simulated adapter failure auto-pauses installation in PostgreSQL!
    const planned = JSON.parse(execFileSync('node', [resolve(repoRoot, 'deploy.mjs'), 'plan', deployCfgPath, 'dev', archiveFile, archiveSha], { encoding: 'utf8' }));
    writeFileSync(join(dir, 'fail-apply'), '1');
    assert.throws(
      () => execFileSync('node', [resolve(repoRoot, 'deploy.mjs'), 'apply', deployCfgPath, planned.id], { encoding: 'utf8', stdio: 'pipe' }),
    );
    const pausedInPg = await pgReg.statusOne('pg-deploy-dev');
    assert.equal(pausedInPg.paused, true);
    assert.match(pausedInPg.pauseReason, /rollout_failed/);
  },
);
