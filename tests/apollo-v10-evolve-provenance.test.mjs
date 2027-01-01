import { testDatabase, testRegistry } from './postgres.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
import { createHash, generateKeyPairSync } from 'node:crypto';
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  runFoundryOntologyRollout,
  verifyCandidateDeliveryConvergence as verifyFoundryCandidateConvergence,
} from '../adapters/foundry/mdn-ontology-rollout.mjs';
import { applyAirgapBundle, exportAirgapBundle } from '../airgap.mjs';
import {
  assertEvolveProvenanceDigestIntegrity,
  assertExpectedCandidateDigestPrecondition,
  extractEvolveProvenance,
  inspectReleaseArchiveProvenance,
  validateEvolveProvenance,
  verifyCandidateDeliveryConvergence,
} from '../evolve-provenance.mjs';
import { buildFleetReport } from '../fleet-report.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';
import { signReleaseAttestation, verifyReleaseAttestation, verifySignedArchive } from '../signing.mjs';
import { reconcileOnce } from '../spoke.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const spokeLauncher = join(repoRoot, 'deploy/apollo-spoke');

const sha = s => createHash('sha256').update(s).digest('hex');

function makeEd25519() {
  const kp = generateKeyPairSync('ed25519');
  return {
    priv: kp.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    pub: kp.publicKey.export({ type: 'spki', format: 'pem' }),
  };
}

function listenServer(srv) {
  return new Promise((resolvePromise, rejectPromise) => {
    srv.once('error', rejectPromise);
    srv.listen(0, '127.0.0.1', () => resolvePromise(srv.address().port));
  });
}

function closeServer(srv) {
  return new Promise(resolvePromise => {
    if (!srv) return resolvePromise();
    srv.closeAllConnections?.();
    srv.close(() => resolvePromise());
  });
}

function createTarGz(srcDir, outFile) {
  execFileSync('tar', ['-czf', outFile, '-C', srcDir, '.'], { stdio: ['ignore', 'pipe', 'pipe'] });
  return createHash('sha256').update(readFileSync(outFile)).digest('hex');
}

// =============================================================================
// 1. Unit tests: strict schema validation, signing attestation, & digest integrity
// =============================================================================
test('Item #91 (1): evolve_provenance strict validation, Ed25519 signature binding, and backward compatibility', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-evolve-unit-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const pubKey = makeEd25519();
  const candDigest = sha('evaluated-candidate-v1');

  // Valid canonical snake_case and camelCase input normalization
  const norm = validateEvolveProvenance({
    candidateDigest: candDigest,
    proposalId: 'prop-550e8400-e29b-41d4-a716-446655440000',
    evalRunId: 'eval-run-001',
    holdoutEvalRunId: 'holdout-run-001',
    agentVersionId: 'agent-ver-001',
    deliveryMode: 'artifact_backed',
  });
  assert.deepEqual(norm, {
    candidate_digest: candDigest,
    proposal_id: 'prop-550e8400-e29b-41d4-a716-446655440000',
    eval_run_id: 'eval-run-001',
    holdout_eval_run_id: 'holdout-run-001',
    agent_version_id: 'agent-ver-001',
    delivery_mode: 'artifact_backed',
  });

  // candidate_provenance alias works; conflicting aliases rejected
  assert.deepEqual(extractEvolveProvenance({ candidate_provenance: norm }), norm);
  assert.throws(
    () => extractEvolveProvenance({
      evolve_provenance: norm,
      candidate_provenance: { ...norm, proposal_id: 'other-prop' },
    }),
    /Conflicting Evolve provenance/i,
  );

  // Strict schema rejections
  assert.throws(() => validateEvolveProvenance('not-an-object'), /must be a JSON object/i);
  assert.throws(() => validateEvolveProvenance({ ...norm, extra_key: 'bad' }), /Unknown evolve_provenance field/i);
  assert.throws(() => validateEvolveProvenance({ ...norm, candidate_digest: 'A'.repeat(64) }), /candidate_digest/i);
  assert.throws(() => validateEvolveProvenance({ ...norm, candidate_digest: 'short' }), /candidate_digest/i);
  assert.throws(() => validateEvolveProvenance({ ...norm, proposal_id: '' }), /proposal_id/i);
  assert.throws(() => validateEvolveProvenance({ ...norm, eval_run_id: 'bad space' }), /eval_run_id/i);
  assert.throws(() => validateEvolveProvenance({ ...norm, delivery_mode: 'magic' }), /delivery_mode/i);

  // Backward compatibility: non-Evolve signature envelope omits evolve_provenance entirely
  const legacyEnv = signReleaseAttestation({
    solution: 'eigos',
    solutionVersion: '1.0.0',
    archiveDigest: candDigest,
    channel: 'release',
  }, pubKey.priv, 'pub-1');
  assert.equal('evolve_provenance' in legacyEnv, false);
  const legacyVer = verifyReleaseAttestation(legacyEnv, pubKey.pub);
  assert.equal(legacyVer.valid, true);
  assert.equal(legacyVer.evolve_provenance, null);

  // Signed Evolve attestation verifies cleanly and rejects post-sign tampering
  const evolveEnv = signReleaseAttestation({
    solution: 'MDNCompany',
    solutionVersion: '2.0.0',
    archiveDigest: candDigest,
    channel: 'release',
    evolve_provenance: norm,
  }, pubKey.priv, 'pub-1');
  const evolveVer = verifyReleaseAttestation(evolveEnv, pubKey.pub);
  assert.equal(evolveVer.valid, true);
  assert.deepEqual(evolveVer.evolve_provenance, norm);

  const tamperedEnv = {
    ...evolveEnv,
    evolve_provenance: { ...norm, candidate_digest: sha('evil-candidate') },
  };
  assert.equal(verifyReleaseAttestation(tamperedEnv, pubKey.pub).valid, false);

  // verifySignedArchive enforces fail-closed digest integrity against archive bytes & manifest
  const srcDir = join(dir, 'pkg');
  mkdirSync(srcDir, { recursive: true });
  const innerCandDigest = sha('inner-ontology-candidate-payload');
  writeFileSync(join(srcDir, 'solution-package.json'), JSON.stringify({
    kind: 'solution',
    solution: 'MDNCompany',
    solutionVersion: '2.1.0',
    definitionDigest: innerCandDigest,
    evolve_provenance: {
      candidate_digest: innerCandDigest,
      proposal_id: 'prop-inner-1',
      eval_run_id: 'eval-inner-1',
      delivery_mode: 'artifact_backed',
    },
  }));
  const tarPath = join(dir, 'wrapped.tar.gz');
  const tarSha = createTarGz(srcDir, tarPath);
  assert.notEqual(tarSha, innerCandDigest);

  // Wrapped archive attested by inner manifest passes verifySignedArchive
  const wrappedEnv = signReleaseAttestation({
    solution: 'MDNCompany',
    solutionVersion: '2.1.0',
    archiveDigest: tarSha,
    channel: 'release',
    evolve_provenance: {
      candidate_digest: innerCandDigest,
      proposal_id: 'prop-inner-1',
      eval_run_id: 'eval-inner-1',
      delivery_mode: 'artifact_backed',
    },
  }, pubKey.priv, 'pub-1');
  const okWrapped = await verifySignedArchive(tarPath, wrappedEnv, pubKey.pub);
  assert.equal(okWrapped.valid, true);

  // Tampered candidate_digest in signed envelope fails verifySignedArchive fail-closed
  const wrongCandEnv = signReleaseAttestation({
    solution: 'MDNCompany',
    solutionVersion: '2.1.0',
    archiveDigest: tarSha,
    channel: 'release',
    evolve_provenance: {
      candidate_digest: sha('unrelated-candidate'),
      proposal_id: 'prop-inner-1',
      eval_run_id: 'eval-inner-1',
      delivery_mode: 'artifact_backed',
    },
  }, pubKey.priv, 'pub-1');
  const badWrapped = await verifySignedArchive(tarPath, wrongCandEnv, pubKey.pub);
  assert.equal(badWrapped.valid, false);
  assert.match(badWrapped.reason, /candidate_digest_mismatch/i);

  // Direct assertion helpers reject tampered digest & wrong expected_candidate_digest with 409
  assert.throws(
    () => assertEvolveProvenanceDigestIntegrity({
      evolveProvenance: { ...norm, candidate_digest: sha('wrong') },
      archiveDigest: candDigest,
    }),
    err => err.statusCode === 409 && err.code === 'candidate_digest_mismatch',
  );
  assert.throws(
    () => assertExpectedCandidateDigestPrecondition(
      sha('expected-other'),
      { archiveDigest: candDigest, evolve_provenance: norm },
      candDigest,
    ),
    err => err.statusCode === 409 && err.code === 'expected_candidate_digest_mismatch',
  );
});

// =============================================================================
// 2. Hub Publish Fail-Closed Integrity, Wave Preconditions, & Readback Convergence
// =============================================================================
test('Item #91 (2): Hub publish rejects tampered/mismatched candidate_digest (400/409), wave expected_candidate_digest fails closed (409), and wrapped/behavior_config_only/OCI releases work', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-evolve-hub-')));
  const db = testDatabase(t);
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });

  const pubKey = makeEd25519();
  const spokeKey = makeEd25519();
  const operatorToken = 'op-secret-token-evolve-91';

  const hub = createApolloHubServer({
    ...db,
    artifactDir,
    operatorToken,
    publisherPublicKeys: { 'pub-1': pubKey.pub },
    requireSignature: true,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const api = async (path, { method = 'GET', body = undefined, headers = {} } = {}) => {
    const res = await fetch(`${hubUrl}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${operatorToken}`,
        ...(body !== undefined && !(body instanceof Uint8Array) ? { 'content-type': 'application/json' } : {}),
        ...headers,
      },
      body: body === undefined ? undefined : (body instanceof Uint8Array ? body : JSON.stringify(body)),
    });
    return { status: res.status, body: await res.json() };
  };

  // Register installation
  const instRes = await api('/api/v1/installations', {
    method: 'POST',
    body: {
      installationId: 'inst-evolve-1',
      customer: 'acme',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'MDNCompany',
      desiredSolutionVersion: '1.0.0',
      publicKeyPem: spokeKey.pub,
    },
  });
  assert.equal(instRes.status, 201);
  assert.equal(instRes.body.active_candidate_digest, null);
  assert.equal(instRes.body.active_proposal_id, null);
  assert.equal(instRes.body.active_eval_run_id, null);

  // 2a. Artifact-backed release with mismatched candidate_digest (no staged manifest) -> 409 Conflict
  const rawTarSrc = join(dir, 'v1-src');
  mkdirSync(rawTarSrc, { recursive: true });
  writeFileSync(join(rawTarSrc, 'solution-package.json'), JSON.stringify({
    kind: 'solution',
    solution: 'MDNCompany',
    solutionVersion: '1.0.0',
    ontologyRelease: 'MDNCompany-1.0.0',
  }));
  const v1Tar = join(dir, 'v1.tar.gz');
  const v1Sha = createTarGz(rawTarSrc, v1Tar);

  const mismatchedSig = signReleaseAttestation({
    solution: 'MDNCompany',
    solutionVersion: '1.0.0',
    archiveDigest: v1Sha,
    channel: 'release',
    evolve_provenance: {
      candidate_digest: sha('completely-different-candidate'),
      proposal_id: 'prop-bad-1',
      eval_run_id: 'eval-bad-1',
      delivery_mode: 'artifact_backed',
    },
  }, pubKey.priv, 'pub-1');
  const badPub = await api('/api/v1/releases', {
    method: 'POST',
    body: { signatureEnvelope: mismatchedSig },
  });
  assert.equal(badPub.status, 409);
  assert.equal(badPub.body.code, 'candidate_digest_mismatch');

  // 2b. Spoofing _verifiedArchiveManifestAttestation or caller releaseManifest MUST NOT bypass 409!
  const spoofPub = await api('/api/v1/releases', {
    method: 'POST',
    body: {
      signatureEnvelope: mismatchedSig,
      _verifiedArchiveManifestAttestation: {
        manifestFile: 'spoof.json',
        explicitCandidateDigest: sha('completely-different-candidate'),
        contentDigests: [sha('completely-different-candidate')],
      },
      releaseManifest: {
        candidate_digest: sha('completely-different-candidate'),
      },
    },
  });
  assert.equal(spoofPub.status, 409);

  // 2c. Direct artifact_backed release (candidate_digest === archiveDigest) succeeds -> 201
  const provV1 = {
    candidate_digest: v1Sha,
    proposal_id: 'prop-v1-1111',
    eval_run_id: 'eval-v1-1111',
    holdout_eval_run_id: 'holdout-v1-1111',
    agent_version_id: 'av-v1-1111',
    delivery_mode: 'artifact_backed',
  };
  const sigV1 = signReleaseAttestation({
    solution: 'MDNCompany',
    solutionVersion: '1.0.0',
    archiveDigest: v1Sha,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
    evolve_provenance: provV1,
  }, pubKey.priv, 'pub-1');

  const putV1 = await api(`/api/v1/artifacts/${v1Sha}`, { method: 'PUT', body: readFileSync(v1Tar) });
  assert.equal(putV1.status, 201);

  // Trying to register sigV1 with altered input.evolve_provenance -> 409
  const alteredInput = await api('/api/v1/releases', {
    method: 'POST',
    body: {
      signatureEnvelope: sigV1,
      evolve_provenance: { ...provV1, proposal_id: 'prop-forged' },
    },
  });
  assert.equal(alteredInput.status, 409);
  assert.equal(alteredInput.body.code, 'evolve_provenance_mismatch');

  // Valid publish succeeds
  const okV1 = await api('/api/v1/releases', {
    method: 'POST',
    body: { signatureEnvelope: sigV1 },
  });
  assert.equal(okV1.status, 201);
  assert.deepEqual(okV1.body.evolve_provenance, provV1);

  // Filter releases by candidate_digest / proposal_id / eval_run_id
  const filtered = await api(`/api/v1/releases?candidate_digest=${v1Sha}&proposal_id=prop-v1-1111`);
  assert.equal(filtered.status, 200);
  assert.equal(filtered.body.length, 1);
  assert.equal(filtered.body[0].archiveDigest, v1Sha);

  // 2d. Wrapped artifact_backed release (inner manifest attests candidate_digest !== archiveDigest)
  const wrappedCandDigest = sha('wrapped-evaluated-ontology-def');
  const wrappedSrc = join(dir, 'v1-wrapped-src');
  mkdirSync(wrappedSrc, { recursive: true });
  writeFileSync(join(wrappedSrc, 'solution-package.json'), JSON.stringify({
    kind: 'solution',
    solution: 'MDNCompany',
    solutionVersion: '1.1.0',
    ontologyRelease: 'MDNCompany-1.1.0',
    definitionDigest: wrappedCandDigest,
    evolve_provenance: {
      candidate_digest: wrappedCandDigest,
      proposal_id: 'prop-wrapped-11',
      eval_run_id: 'eval-wrapped-11',
      delivery_mode: 'artifact_backed',
    },
  }));
  const wrappedTar = join(dir, 'v1.1.0.tar.gz');
  const wrappedSha = createTarGz(wrappedSrc, wrappedTar);
  assert.notEqual(wrappedSha, wrappedCandDigest);
  const putWrapped = await api(`/api/v1/artifacts/${wrappedSha}`, { method: 'PUT', body: readFileSync(wrappedTar) });
  assert.equal(putWrapped.status, 201);

  // Registering wrapped archive with matching attested inner candidate_digest succeeds!
  const sigWrapped = signReleaseAttestation({
    solution: 'MDNCompany',
    solutionVersion: '1.1.0',
    archiveDigest: wrappedSha,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
    evolve_provenance: {
      candidate_digest: wrappedCandDigest,
      proposal_id: 'prop-wrapped-11',
      eval_run_id: 'eval-wrapped-11',
      delivery_mode: 'artifact_backed',
    },
  }, pubKey.priv, 'pub-1');
  const okWrapped = await api('/api/v1/releases', { method: 'POST', body: { signatureEnvelope: sigWrapped } });
  assert.equal(okWrapped.status, 201);
  assert.equal(okWrapped.body.evolve_provenance.candidate_digest, wrappedCandDigest);

  // Registering wrapped archive with outer archiveDigest when inner manifest explicitly declares a different candidate_digest -> 409!
  const sigConflictInner = signReleaseAttestation({
    solution: 'MDNCompany',
    solutionVersion: '1.1.0',
    archiveDigest: wrappedSha,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
    evolve_provenance: {
      candidate_digest: wrappedSha,
      proposal_id: 'prop-wrapped-11',
      eval_run_id: 'eval-wrapped-11',
      delivery_mode: 'artifact_backed',
    },
  }, pubKey.priv, 'pub-1');
  const conflictInner = await api('/api/v1/releases', { method: 'POST', body: { signatureEnvelope: sigConflictInner } });
  assert.equal(conflictInner.status, 409);

  // 2e. behavior_config_only release (candidate_digest hashes behavior config, distinct from archiveDigest)
  const cfgTarSha = sha('config-release-archive');
  const cfgCandDigest = sha('evaluated-behavior-prompt-config-v1');
  const sigCfg = signReleaseAttestation({
    solution: 'MDNCompany',
    solutionVersion: '1.2.0',
    archiveDigest: cfgTarSha,
    channel: 'release',
    evolve_provenance: {
      candidate_digest: cfgCandDigest,
      proposal_id: 'prop-cfg-12',
      eval_run_id: 'eval-cfg-12',
      delivery_mode: 'behavior_config_only',
    },
  }, pubKey.priv, 'pub-1');
  const okCfg = await api('/api/v1/releases', { method: 'POST', body: { signatureEnvelope: sigCfg } });
  assert.equal(okCfg.status, 201);
  assert.equal(okCfg.body.evolve_provenance.delivery_mode, 'behavior_config_only');

  // 2f. Non-Evolve release registered cleanly (backward compatibility)
  const legacySha = sha('non-evolve-release');
  const sigLegacy = signReleaseAttestation({
    solution: 'MDNCompany',
    solutionVersion: '0.9.0',
    archiveDigest: legacySha,
    channel: 'release',
  }, pubKey.priv, 'pub-1');
  const okLegacy = await api('/api/v1/releases', { method: 'POST', body: { signatureEnvelope: sigLegacy } });
  assert.equal(okLegacy.status, 201);
  assert.equal(okLegacy.body.evolve_provenance, null);

  // 2g. Wave creation `expected_candidate_digest` precondition fails closed with 409 on mismatch or missing provenance!
  const wrongWave = await api('/api/v1/waves', {
    method: 'POST',
    body: {
      solution: 'MDNCompany',
      archiveDigest: v1Sha,
      expected_candidate_digest: sha('wrong-expected-candidate'),
      soakSeconds: 0,
    },
  });
  assert.equal(wrongWave.status, 409);
  assert.equal(wrongWave.body.code, 'expected_candidate_digest_mismatch');

  const legacyWaveWithExpect = await api('/api/v1/waves', {
    method: 'POST',
    body: {
      solution: 'MDNCompany',
      archiveDigest: legacySha,
      expected_candidate_digest: v1Sha,
      soakSeconds: 0,
    },
  });
  assert.equal(legacyWaveWithExpect.status, 409);
  assert.equal(legacyWaveWithExpect.body.code, 'expected_candidate_digest_mismatch');

  const badDesired = await api('/api/v1/installations/inst-evolve-1/desired', {
    method: 'PUT',
    body: {
      desiredSolutionVersion: '1.0.0',
      desiredArchiveDigest: v1Sha,
      expected_candidate_digest: sha('wrong-expected-candidate'),
    },
  });
  assert.equal(badDesired.status, 409);
  assert.equal(badDesired.body.code, 'expected_candidate_digest_mismatch');

  // Matching expected_candidate_digest on wave creation succeeds -> 201!
  const okWave = await api('/api/v1/waves', {
    method: 'POST',
    body: {
      solution: 'MDNCompany',
      archiveDigest: v1Sha,
      expected_candidate_digest: v1Sha,
      soakSeconds: 0,
    },
  });
  assert.equal(okWave.status, 201);
  assert.equal(okWave.body.expected_candidate_digest, v1Sha);

  // Tick wave to set desired on inst-evolve-1, check verify-convergence BEFORE live Spoke converges -> matched: false!
  const tick1 = await api(`/api/v1/waves/${okWave.body.id}/tick`, { method: 'POST', body: {} });
  assert.equal(tick1.status, 200);
  assert.equal(tick1.body.state, 'rolling');

  const preConv = await api('/api/v1/installations/inst-evolve-1/verify-convergence', {
    method: 'POST',
    body: { expectedCandidateDigest: v1Sha, expectedReleaseVersion: '1.0.0' },
  });
  assert.equal(preConv.status, 200);
  assert.equal(preConv.body.matched, false);
  assert.ok(preConv.body.reasons.includes('no_live_report'));
});

// =============================================================================
// 3. End-to-End Hub + Node/Spoke launcher + Foundry Ontology Adapter Rollout, Live Readback, & Full Rollback
// =============================================================================
test('Item #91 (3): End-to-end Evolve rollout over Hub + Spoke (module and launcher) + Foundry Ontology adapter echoes exact active_* readback and full rollback cleanly restores prior active_candidate_digest', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-evolve-e2e-')));
  let foundrySrv;
  let hub;
  t.after(async () => {
    if (hub) await hub.close();
    await closeServer(foundrySrv);
    rmSync(dir, { recursive: true, force: true });
  });

  const pubKey = makeEd25519();
  const spokeNodeKey = makeEd25519();
  const spokeLauncherKey = makeEd25519();
  const operatorToken = 'op-secret-e2e-91';

  // Stateful mock Foundry control plane that persists & echoes active_candidate_digest, active_proposal_id, active_eval_run_id
  const foundryState = {
    healthy: true,
    failOnCandidateDigest: null,
    foundryVersion: '0.13.0',
    ontologyRelease: 'MDNCompany-0.0.0',
    definitionDigest: sha('init-def'),
    active_candidate_digest: null,
    active_proposal_id: null,
    active_eval_run_id: null,
    installedSolutionViews: [],
    appliedComponents: [],
    installCalls: [],
  };
  foundrySrv = createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
      if (req.method === 'GET' && req.url === '/health') {
        if (!foundryState.healthy || (foundryState.failOnCandidateDigest && foundryState.active_candidate_digest === foundryState.failOnCandidateDigest)) {
          res.writeHead(503, { 'content-type': 'application/json' });
          return res.end(JSON.stringify({ status: 'unhealthy', error: 'simulated_post_rollout_regression' }));
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          status: 'ok',
          foundryVersion: foundryState.foundryVersion,
          ontologyRelease: foundryState.ontologyRelease,
          definitionDigest: foundryState.definitionDigest,
          active_candidate_digest: foundryState.active_candidate_digest,
          active_proposal_id: foundryState.active_proposal_id,
          active_eval_run_id: foundryState.active_eval_run_id,
        }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/installed_solution_views') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ items: foundryState.installedSolutionViews }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/list_applied_components') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ items: foundryState.appliedComponents }));
      }
      if (req.method === 'POST' && req.url === '/ontology/services/install_solution_package') {
        foundryState.installCalls.push(body);
        const pkg = body.package || body;
        foundryState.ontologyRelease = pkg.ontologyRelease || `${pkg.solution}-${pkg.solutionVersion}`;
        foundryState.definitionDigest = pkg.definitionDigest || sha(`def-${pkg.solutionVersion}`);
        foundryState.active_candidate_digest =
          pkg.candidate_digest ?? pkg.evolve_provenance?.candidate_digest ?? req.headers['x-apollo-evolve-candidate-digest'] ?? null;
        foundryState.active_proposal_id =
          pkg.proposal_id ?? pkg.evolve_provenance?.proposal_id ?? req.headers['x-apollo-evolve-proposal-id'] ?? null;
        foundryState.active_eval_run_id =
          pkg.eval_run_id ?? pkg.evolve_provenance?.eval_run_id ?? req.headers['x-apollo-evolve-eval-run-id'] ?? null;
        foundryState.installedSolutionViews = [{
          solution: pkg.solution,
          solutionVersion: pkg.solutionVersion,
          archiveDigest: pkg.archiveDigest || body.archiveDigest,
          definitionDigest: foundryState.definitionDigest,
          ontologyRelease: foundryState.ontologyRelease,
          active_candidate_digest: foundryState.active_candidate_digest,
          active_proposal_id: foundryState.active_proposal_id,
          active_eval_run_id: foundryState.active_eval_run_id,
        }];
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true }));
      }
      res.writeHead(404);
      res.end();
    });
  });
  const foundryPort = await listenServer(foundrySrv);
  const foundryUrl = `http://127.0.0.1:${foundryPort}`;

  // Start Hub
  const db = testDatabase(t);
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });
  hub = createApolloHubServer({
    ...db,
    artifactDir,
    operatorToken,
    publisherPublicKeys: { 'pub-e2e': pubKey.pub },
    requireSignature: true,
  });
  const { port: hubPort } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${hubPort}`;

  const api = async (path, { method = 'GET', body = undefined } = {}) => {
    const res = await fetch(`${hubUrl}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${operatorToken}`,
        ...(body !== undefined && !(body instanceof Uint8Array) ? { 'content-type': 'application/json' } : {}),
      },
      body: body === undefined ? undefined : (body instanceof Uint8Array ? body : JSON.stringify(body)),
    });
    return { status: res.status, body: await res.json() };
  };

  // Build Evolve v1 & v2 Foundry ontology packages (direct artifact_backed where candidate_digest === archiveDigest)
  const v1Src = join(dir, 'pkg-v1');
  mkdirSync(v1Src, { recursive: true });
  writeFileSync(join(v1Src, 'solution-package.json'), JSON.stringify({
    kind: 'solution',
    solution: 'MDNCompany',
    solutionVersion: '2.0.0',
    ontologyRelease: 'MDNCompany-2.0.0',
    definitionDigest: sha('def-2.0.0'),
    operation: 'install_solution_package',
  }));
  const v1Tar = join(dir, 'mdn-company-2.0.0.tar.gz');
  const v1Sha = createTarGz(v1Src, v1Tar);

  const v2Src = join(dir, 'pkg-v2');
  mkdirSync(v2Src, { recursive: true });
  writeFileSync(join(v2Src, 'solution-package.json'), JSON.stringify({
    kind: 'solution',
    solution: 'MDNCompany',
    solutionVersion: '2.1.0',
    ontologyRelease: 'MDNCompany-2.1.0',
    definitionDigest: sha('def-2.1.0'),
    operation: 'install_solution_package',
  }));
  const v2Tar = join(dir, 'mdn-company-2.1.0.tar.gz');
  const v2Sha = createTarGz(v2Src, v2Tar);

  const provV1 = {
    candidate_digest: v1Sha,
    proposal_id: 'prop-evolve-200',
    eval_run_id: 'eval-evolve-200',
    holdout_eval_run_id: 'holdout-evolve-200',
    agent_version_id: 'agent-ver-200',
    delivery_mode: 'artifact_backed',
  };
  const provV2 = {
    candidate_digest: v2Sha,
    proposal_id: 'prop-evolve-210',
    eval_run_id: 'eval-evolve-210',
    delivery_mode: 'artifact_backed',
  };

  const sigV1 = signReleaseAttestation({
    solution: 'MDNCompany',
    solutionVersion: '2.0.0',
    kind: 'solution',
    archiveDigest: v1Sha,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
    evolve_provenance: provV1,
  }, pubKey.priv, 'pub-e2e');
  const sigV2 = signReleaseAttestation({
    solution: 'MDNCompany',
    solutionVersion: '2.1.0',
    kind: 'solution',
    archiveDigest: v2Sha,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
    evolve_provenance: provV2,
  }, pubKey.priv, 'pub-e2e');

  assert.equal((await api(`/api/v1/artifacts/${v1Sha}`, { method: 'PUT', body: readFileSync(v1Tar) })).status, 201);
  assert.equal((await api(`/api/v1/artifacts/${v2Sha}`, { method: 'PUT', body: readFileSync(v2Tar) })).status, 201);
  assert.equal((await api('/api/v1/releases', { method: 'POST', body: { signatureEnvelope: sigV1 } })).status, 201);
  assert.equal((await api('/api/v1/releases', { method: 'POST', body: { signatureEnvelope: sigV2 } })).status, 201);

  // Wrapper adapter invoking real `adapters/foundry/mdn-ontology-rollout.mjs` against mock Foundry!
  const foundryStateDir = join(dir, 'foundry-state');
  const adapterScript = join(dir, 'run-foundry-adapter.sh');
  const ontScript = join(repoRoot, 'adapters/foundry/mdn-ontology-rollout.mjs');
  writeFileSync(adapterScript, `#!/usr/bin/env bash
set -euo pipefail
export MDN_FOUNDRY_URL=${JSON.stringify(foundryUrl)}
export MDN_FOUNDRY_STATE_DIR=${JSON.stringify(foundryStateDir)}
export MDN_FOUNDRY_BASE_DIR=${JSON.stringify(join(dir, 'foundry-base'))}
export MDN_FOUNDRY_HEALTH_TIMEOUT_MS=800
export MDN_FOUNDRY_HEALTH_POLL_MS=30
exec ${JSON.stringify(process.execPath)} ${JSON.stringify(ontScript)} "$@"
`, { mode: 0o755 });
  chmodSync(adapterScript, 0o755);

  // Register Node Spoke installation
  assert.equal((await api('/api/v1/installations', {
    method: 'POST',
    body: {
      installationId: 'company-node-1',
      customer: 'acme',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'MDNCompany',
      desiredSolutionVersion: '2.0.0',
      desiredArchiveDigest: v1Sha,
      publicKeyPem: spokeNodeKey.pub,
    },
  })).status, 201);

  const nodeReceiptFile = join(dir, 'node-receipt.json');
  const nodeCacheDir = join(dir, 'node-cache');

  // 3a. Roll out Evolve v1 via Node Spoke + real mdn-ontology-rollout.mjs!
  const applyV1 = await reconcileOnce({
    hubUrl,
    installationId: 'company-node-1',
    customer: 'acme',
    stage: 'production',
    target: 'company-node-1',
    solution: 'MDNCompany',
    adapter: adapterScript,
    receiptFile: nodeReceiptFile,
    archiveCacheDir: nodeCacheDir,
    privateKeyPem: spokeNodeKey.priv,
    publisherPublicKeys: { 'pub-e2e': pubKey.pub },
    requirePublisherSignature: true,
    rollbackOnFailure: true,
    healthProbes: {
      http: [{ name: 'foundry', url: `${foundryUrl}/health`, expectOntologyRelease: true, expectCandidateDigest: true }],
    },
  });
  assert.equal(applyV1.action, 'applied');
  assert.equal(applyV1.postReport.actual.active_candidate_digest, v1Sha);
  assert.equal(applyV1.postReport.actual.active_proposal_id, 'prop-evolve-200');
  assert.equal(applyV1.postReport.actual.active_eval_run_id, 'eval-evolve-200');

  // Verify persisted receiptFile echoes exact active_* fields
  const persistedV1 = JSON.parse(readFileSync(nodeReceiptFile, 'utf8'));
  assert.equal(persistedV1.active_candidate_digest, v1Sha);
  assert.equal(persistedV1.active_proposal_id, 'prop-evolve-200');
  assert.equal(persistedV1.active_eval_run_id, 'eval-evolve-200');

  // Verify Hub installation readback echoes exact active_* fields
  const hubInstV1 = await api('/api/v1/installations/company-node-1');
  assert.equal(hubInstV1.status, 200);
  assert.equal(hubInstV1.body.drift, 'in_sync');
  assert.equal(hubInstV1.body.active_candidate_digest, v1Sha);
  assert.equal(hubInstV1.body.active_proposal_id, 'prop-evolve-200');
  assert.equal(hubInstV1.body.active_eval_run_id, 'eval-evolve-200');

  // Verify verifyCandidateDeliveryConvergence across ALL surfaces:
  // (i) Direct helper on Hub status
  const convHubOk = verifyCandidateDeliveryConvergence({
    expectedCandidateDigest: v1Sha,
    expectedReleaseVersion: '2.0.0',
    expectedProposalId: 'prop-evolve-200',
    expectedEvalRunId: 'eval-evolve-200',
    installationStatus: hubInstV1.body,
  });
  assert.equal(convHubOk.matched, true);
  assert.deepEqual(convHubOk.reasons, []);

  // (ii) Hub HTTP endpoint
  const convApiOk = await api('/api/v1/installations/company-node-1/verify-convergence', {
    method: 'POST',
    body: { expectedCandidateDigest: v1Sha, expectedReleaseVersion: '2.0.0' },
  });
  assert.equal(convApiOk.status, 200);
  assert.equal(convApiOk.body.matched, true);

  // (iii) Wrong candidate digest or wrong version MUST return matched: false
  const convWrongDigest = verifyCandidateDeliveryConvergence({
    expectedCandidateDigest: v2Sha,
    expectedReleaseVersion: '2.0.0',
    installationStatus: hubInstV1.body,
  });
  assert.equal(convWrongDigest.matched, false);
  assert.ok(convWrongDigest.reasons.includes('candidate_digest_mismatch'));

  const convWrongVer = verifyCandidateDeliveryConvergence({
    expectedCandidateDigest: v1Sha,
    expectedReleaseVersion: '2.1.0',
    installationStatus: hubInstV1.body,
  });
  assert.equal(convWrongVer.matched, false);
  assert.ok(convWrongVer.reasons.includes('release_version_mismatch'));

  // (iv) Live Foundry adapter helper `verifyFoundryCandidateConvergence` hits real mock Foundry HTTP endpoints!
  const liveOptions = {
    expectedCandidateDigest: v1Sha,
    expectedReleaseVersion: '2.0.0',
    expectedProposalId: 'prop-evolve-200',
    expectedEvalRunId: 'eval-evolve-200',
    target: 'company-node-1',
    env: {
      ...process.env,
      MDN_FOUNDRY_URL: foundryUrl,
      MDN_FOUNDRY_STATE_DIR: foundryStateDir,
      MDN_FOUNDRY_BASE_DIR: join(dir, 'foundry-base'),
    },
  };
  const convLiveFoundryOk = await verifyFoundryCandidateConvergence(liveOptions);
  assert.equal(convLiveFoundryOk.matched, true);
  assert.equal(convLiveFoundryOk.observed.active_candidate_digest, v1Sha);
  assert.equal(convLiveFoundryOk.observed.active_proposal_id, 'prop-evolve-200');
  assert.equal(convLiveFoundryOk.observed.active_eval_run_id, 'eval-evolve-200');
  const blank = await verifyFoundryCandidateConvergence({
    ...liveOptions, expectedArchiveDigest: '', expectedReleaseVersion: '', expectedProposalId: '', expectedEvalRunId: '',
  });
  assert.equal(blank.matched, false);
  for (const field of ['archive_digest', 'release_version', 'proposal_id', 'eval_run_id']) {
    assert.ok(blank.reasons.some(reason => reason.endsWith(field + '_mismatch')));
  }

  const convLiveFoundryWrong = await verifyFoundryCandidateConvergence({
    expectedCandidateDigest: v2Sha,
    expectedReleaseVersion: '2.1.0',
    target: 'company-node-1',
    env: {
      ...process.env,
      MDN_FOUNDRY_URL: foundryUrl,
      MDN_FOUNDRY_STATE_DIR: foundryStateDir,
      MDN_FOUNDRY_BASE_DIR: join(dir, 'foundry-base'),
    },
  });
  assert.equal(convLiveFoundryWrong.matched, false);
  assert.ok(convLiveFoundryWrong.reasons.some(r => r.includes('candidate_digest_mismatch')));

  // 3b. Promote desired to Evolve v2 with matching expected_candidate_digest, simulate v2 unhealthy failure -> FULL ROLLBACK restores v1's active_candidate_digest!
  const setV2 = await api('/api/v1/installations/company-node-1/desired', {
    method: 'PUT',
    body: {
      desiredSolutionVersion: '2.1.0',
      desiredArchiveDigest: v2Sha,
      expected_candidate_digest: v2Sha,
    },
  });
  assert.equal(setV2.status, 200);

  // Trigger Foundry /health 503 whenever v2Sha is active -> v2 apply fails post-apply health check,
  // Spoke auto-rolls back to cached v1 archive, and v1 passes post-rollback probe!
  foundryState.failOnCandidateDigest = v2Sha;

  const rbRes = await reconcileOnce({
    hubUrl,
    installationId: 'company-node-1',
    customer: 'acme',
    stage: 'production',
    target: 'company-node-1',
    solution: 'MDNCompany',
    adapter: adapterScript,
    receiptFile: nodeReceiptFile,
    archiveCacheDir: nodeCacheDir,
    privateKeyPem: spokeNodeKey.priv,
    publisherPublicKeys: { 'pub-e2e': pubKey.pub },
    requirePublisherSignature: true,
    rollbackOnFailure: true,
    healthProbes: {
      http: [{ name: 'foundry', url: `${foundryUrl}/health`, expectOntologyRelease: true, expectCandidateDigest: true }],
    },
  });
  assert.equal(rbRes.action, 'rolled_back');
  assert.equal(rbRes.rollback.fullRollback, true);
  assert.equal(rbRes.postReport.actual.archiveDigest, v1Sha);
  assert.equal(rbRes.postReport.actual.active_candidate_digest, v1Sha);
  assert.equal(rbRes.postReport.actual.active_proposal_id, 'prop-evolve-200');
  assert.equal(rbRes.postReport.actual.active_eval_run_id, 'eval-evolve-200');

  // Local receiptFile, live Foundry runtime, AND Hub installation readback ALL restored to v1!
  const persistedAfterRb = JSON.parse(readFileSync(nodeReceiptFile, 'utf8'));
  assert.equal(persistedAfterRb.active_candidate_digest, v1Sha);
  assert.equal(persistedAfterRb.active_proposal_id, 'prop-evolve-200');
  assert.equal(persistedAfterRb.active_eval_run_id, 'eval-evolve-200');
  assert.equal(foundryState.active_candidate_digest, v1Sha);

  const hubAfterRb = await api('/api/v1/installations/company-node-1');
  assert.equal(hubAfterRb.body.active_candidate_digest, v1Sha);
  assert.equal(hubAfterRb.body.active_proposal_id, 'prop-evolve-200');
  assert.equal(hubAfterRb.body.active_eval_run_id, 'eval-evolve-200');

  // Convergence check for v2 MUST be false after rollback!
  const convV2AfterRb = verifyCandidateDeliveryConvergence({
    expectedCandidateDigest: v2Sha,
    expectedReleaseVersion: '2.1.0',
    installationStatus: hubAfterRb.body,
  });
  assert.equal(convV2AfterRb.matched, false);
  assert.ok(convV2AfterRb.reasons.includes('candidate_digest_mismatch'));

  // 3c. Verify `apollo-spoke` launcher parity: apply v1, fail v2 -> full rollback restores v1 active_candidate_digest!
  foundryState.failOnCandidateDigest = null;
  foundryState.active_candidate_digest = null;
  foundryState.active_proposal_id = null;
  foundryState.active_eval_run_id = null;
  foundryState.installedSolutionViews = [];

  assert.equal((await api('/api/v1/installations', {
    method: 'POST',
    body: {
      installationId: 'company-launcher-1',
      customer: 'acme',
      stage: 'staging',
      channel: 'release',
      desiredSolution: 'MDNCompany',
      desiredSolutionVersion: '2.0.0',
      desiredArchiveDigest: v1Sha,
      publicKeyPem: spokeLauncherKey.pub,
    },
  })).status, 201);

  const launcherReceiptFile = join(dir, 'launcher-receipt.json');
  const launcherCacheDir = join(dir, 'launcher-cache');
  const launcherKeyPath = join(dir, 'launcher-spoke.pem');
  const launcherCfgPath = join(dir, 'launcher-spoke.json');
  writeFileSync(launcherKeyPath, spokeLauncherKey.priv, { mode: 0o600 });
  writeFileSync(launcherCfgPath, JSON.stringify({
    hubUrl,
    installationId: 'company-launcher-1',
    customer: 'acme',
    stage: 'staging',
    target: 'company-launcher-1',
    solution: 'MDNCompany',
    adapter: adapterScript,
    receiptFile: launcherReceiptFile,
    archiveCacheDir: launcherCacheDir,
    privateKeyFile: launcherKeyPath,
    publisherPublicKeys: { 'pub-e2e': pubKey.pub },
    requirePublisherSignature: true,
    rollbackOnFailure: true,
    healthProbes: {
      http: [{ name: 'foundry', url: `${foundryUrl}/health`, expectOntologyRelease: true, expectCandidateDigest: true }],
    },
  }, null, 2));

  const { stdout: launcherV1Stdout } = await execFileAsync(spokeLauncher, ['--config', launcherCfgPath, '--once'], { encoding: 'utf8' });
  const launcherV1Out = JSON.parse(launcherV1Stdout);
  assert.equal(launcherV1Out.action, 'applied');
  assert.equal(launcherV1Out.postReport.actual.active_candidate_digest, v1Sha);
  assert.equal(launcherV1Out.postReport.actual.active_proposal_id, 'prop-evolve-200');
  assert.equal(launcherV1Out.postReport.actual.active_eval_run_id, 'eval-evolve-200');

  const hubLauncherV1 = await api('/api/v1/installations/company-launcher-1');
  assert.equal(hubLauncherV1.body.active_candidate_digest, v1Sha);
  assert.equal(hubLauncherV1.body.drift, 'in_sync');
  assert.equal(
    verifyCandidateDeliveryConvergence({
      expectedCandidateDigest: v1Sha,
      expectedReleaseVersion: '2.0.0',
      installationStatus: hubLauncherV1.body,
    }).matched,
    true,
  );

  // Trigger v2 failure on Spoke launcher -> full rollback restores v1 active_candidate_digest!
  assert.equal((await api('/api/v1/installations/company-launcher-1/desired', {
    method: 'PUT',
    body: { desiredSolutionVersion: '2.1.0', desiredArchiveDigest: v2Sha, expected_candidate_digest: v2Sha },
  })).status, 200);
  foundryState.failOnCandidateDigest = v2Sha;

  const { stdout: launcherRbStdout } = await execFileAsync(spokeLauncher, ['--config', launcherCfgPath, '--once'], { encoding: 'utf8' });
  const launcherRbOut = JSON.parse(launcherRbStdout);
  assert.equal(launcherRbOut.action, 'rolled_back');
  assert.equal(launcherRbOut.rollback.fullRollback, true);
  assert.equal(launcherRbOut.postReport.actual.active_candidate_digest, v1Sha);
  assert.equal(launcherRbOut.postReport.actual.active_proposal_id, 'prop-evolve-200');
  assert.equal(launcherRbOut.postReport.actual.active_eval_run_id, 'eval-evolve-200');

  const hubLauncherAfterRb = await api('/api/v1/installations/company-launcher-1');
  assert.equal(hubLauncherAfterRb.body.active_candidate_digest, v1Sha);
  assert.equal(hubLauncherAfterRb.body.active_proposal_id, 'prop-evolve-200');
  assert.equal(hubLauncherAfterRb.body.active_eval_run_id, 'eval-evolve-200');

  // 3d. Rollback from Evolve v2 back to a non-Evolve v0 cleanly clears active_candidate_digest to null
  const v0Src = join(dir, 'pkg-v0');
  mkdirSync(v0Src, { recursive: true });
  writeFileSync(join(v0Src, 'solution-package.json'), JSON.stringify({
    kind: 'solution',
    solution: 'MDNCompany',
    solutionVersion: '1.9.0',
    ontologyRelease: 'MDNCompany-1.9.0',
    definitionDigest: sha('def-1.9.0'),
    operation: 'install_solution_package',
  }));
  const v0Tar = join(dir, 'mdn-company-1.9.0.tar.gz');
  const v0Sha = createTarGz(v0Src, v0Tar);
  const sigV0 = signReleaseAttestation({
    solution: 'MDNCompany',
    solutionVersion: '1.9.0',
    kind: 'solution',
    archiveDigest: v0Sha,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
  }, pubKey.priv, 'pub-e2e');
  assert.equal((await api(`/api/v1/artifacts/${v0Sha}`, { method: 'PUT', body: readFileSync(v0Tar) })).status, 201);
  assert.equal((await api('/api/v1/releases', { method: 'POST', body: { signatureEnvelope: sigV0 } })).status, 201);

  const spokePlainKey = makeEd25519();
  assert.equal((await api('/api/v1/installations', {
    method: 'POST',
    body: {
      installationId: 'company-plain-rb',
      customer: 'acme',
      stage: 'staging',
      channel: 'release',
      desiredSolution: 'MDNCompany',
      desiredSolutionVersion: '1.9.0',
      desiredArchiveDigest: v0Sha,
      publicKeyPem: spokePlainKey.pub,
    },
  })).status, 201);

  foundryState.failOnCandidateDigest = null;
  const plainReceiptFile = join(dir, 'plain-receipt.json');
  const plainCacheDir = join(dir, 'plain-cache');
  const applyV0 = await reconcileOnce({
    hubUrl,
    installationId: 'company-plain-rb',
    customer: 'acme',
    stage: 'staging',
    target: 'company-plain-rb',
    solution: 'MDNCompany',
    adapter: adapterScript,
    receiptFile: plainReceiptFile,
    archiveCacheDir: plainCacheDir,
    privateKeyPem: spokePlainKey.priv,
    publisherPublicKeys: { 'pub-e2e': pubKey.pub },
    requirePublisherSignature: true,
    rollbackOnFailure: true,
    healthProbes: { http: [{ name: 'foundry', url: `${foundryUrl}/health`, expectOntologyRelease: true }] },
  });
  assert.equal(applyV0.action, 'applied');
  assert.equal(applyV0.postReport.actual.active_candidate_digest, undefined);

  assert.equal((await api('/api/v1/installations/company-plain-rb/desired', {
    method: 'PUT',
    body: { desiredSolutionVersion: '2.1.0', desiredArchiveDigest: v2Sha, expected_candidate_digest: v2Sha },
  })).status, 200);
  foundryState.failOnCandidateDigest = v2Sha;
  const rbToPlain = await reconcileOnce({
    hubUrl,
    installationId: 'company-plain-rb',
    customer: 'acme',
    stage: 'staging',
    target: 'company-plain-rb',
    solution: 'MDNCompany',
    adapter: adapterScript,
    receiptFile: plainReceiptFile,
    archiveCacheDir: plainCacheDir,
    privateKeyPem: spokePlainKey.priv,
    publisherPublicKeys: { 'pub-e2e': pubKey.pub },
    requirePublisherSignature: true,
    rollbackOnFailure: true,
    healthProbes: { http: [{ name: 'foundry', url: `${foundryUrl}/health`, expectOntologyRelease: true }] },
  });
  assert.equal(rbToPlain.action, 'rolled_back');
  assert.equal(rbToPlain.rollback.fullRollback, true);
  assert.equal(rbToPlain.postReport.actual.archiveDigest, v0Sha);
  assert.equal(rbToPlain.postReport.actual.active_candidate_digest, undefined);

  const hubPlainAfterRb = await api('/api/v1/installations/company-plain-rb');
  assert.equal(hubPlainAfterRb.body.active_candidate_digest, null);
  assert.equal(hubPlainAfterRb.body.active_proposal_id, null);
  assert.equal(hubPlainAfterRb.body.active_eval_run_id, null);
});

// =============================================================================
// 4. Spoke & Foundry Adapter Fail-Closed Tamper Tests + Airgap Provenance Continuity
// =============================================================================
test('Item #91 (4): Spoke rejects tampered directive evolve_provenance & contradicting adapter readback; airgap bundle preserves evolve_provenance end-to-end', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-evolve-tamper-')));
  let rogueHub;
  t.after(async () => {
    await closeServer(rogueHub);
    rmSync(dir, { recursive: true, force: true });
  });

  const pubKey = makeEd25519();
  const spokeKey = makeEd25519();
  const pkgSrc = join(dir, 'pkg');
  mkdirSync(pkgSrc, { recursive: true });
  writeFileSync(join(pkgSrc, 'solution-package.json'), JSON.stringify({
    kind: 'solution',
    solution: 'MDNCompany',
    solutionVersion: '3.0.0',
    ontologyRelease: 'MDNCompany-3.0.0',
  }));
  const tarPath = join(dir, 'v3.tar.gz');
  const tarSha = createTarGz(pkgSrc, tarPath);
  const provV3 = {
    candidate_digest: tarSha,
    proposal_id: 'prop-v3-300',
    eval_run_id: 'eval-v3-300',
    delivery_mode: 'artifact_backed',
  };
  const sigV3 = signReleaseAttestation({
    solution: 'MDNCompany',
    solutionVersion: '3.0.0',
    archiveDigest: tarSha,
    channel: 'release',
    migration: { mode: 'online', reversible: true },
    evolve_provenance: provV3,
  }, pubKey.priv, 'pub-tamper');

  // 4a. Compromised Hub mutates directive evolve_provenance -> Spoke rejects BEFORE running adapter!
  let hubMode = 'tamper_directive';
  rogueHub = createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      if (req.method === 'POST' && req.url === '/spoke/v1/heartbeat') {
        res.writeHead(200, { 'content-type': 'application/json' });
        const directiveProv = hubMode === 'tamper_directive'
          ? { ...provV3, candidate_digest: sha('rogue-candidate') }
          : provV3;
        return res.end(JSON.stringify({
          ingested: { duplicate: false },
          directive: {
            action: 'apply',
            kind: 'solution',
            product: 'MDNCompany',
            productVersion: '3.0.0',
            solution: 'MDNCompany',
            solutionVersion: '3.0.0',
            archiveDigest: tarSha,
            artifactPath: `/spoke/v1/artifacts/${tarSha}`,
            migrationMode: 'online',
            reversible: true,
            evolve_provenance: directiveProv,
            releaseSignature: sigV3,
          },
        }));
      }
      if (req.method === 'GET' && req.url === `/spoke/v1/artifacts/${tarSha}`) {
        res.writeHead(200, { 'content-type': 'application/gzip' });
        return res.end(readFileSync(tarPath));
      }
      res.writeHead(404);
      res.end();
    });
  });
  const roguePort = await listenServer(rogueHub);
  const rogueUrl = `http://127.0.0.1:${roguePort}`;

  // Adapter that returns a contradicting live active_candidate_digest
  const badReadbackAdapter = join(dir, 'bad-readback-adapter.mjs');
  writeFileSync(badReadbackAdapter, `#!/usr/bin/env node
const [, , , target, digest] = process.argv;
console.log(JSON.stringify({
  target,
  digest,
  installation: {
    instance: target,
    solution: 'MDNCompany',
    solutionVersion: '3.0.0',
    digest,
    release: 'MDNCompany-3.0.0',
    active_candidate_digest: ${JSON.stringify(sha('wrong-live-candidate'))},
    active_proposal_id: 'prop-wrong',
    active_eval_run_id: 'eval-wrong',
  },
}));
`, { mode: 0o755 });
  chmodSync(badReadbackAdapter, 0o755);

  await assert.rejects(
    () => reconcileOnce({
      hubUrl: rogueUrl,
      installationId: 'inst-tamper-1',
      customer: 'acme',
      stage: 'production',
      target: 'inst-tamper-1',
      solution: 'MDNCompany',
      adapter: badReadbackAdapter,
      privateKeyPem: spokeKey.priv,
      publisherPublicKeys: { 'pub-tamper': pubKey.pub },
      requirePublisherSignature: true,
    }),
    /directive evolve_provenance diverges from publisher signature/i,
  );

  // 4b. Honest directive, but adapter live readback returns wrong active_candidate_digest -> Spoke fails closed!
  hubMode = 'honest';
  await assert.rejects(
    () => reconcileOnce({
      hubUrl: rogueUrl,
      installationId: 'inst-tamper-1',
      customer: 'acme',
      stage: 'production',
      target: 'inst-tamper-1',
      solution: 'MDNCompany',
      adapter: badReadbackAdapter,
      privateKeyPem: spokeKey.priv,
      publisherPublicKeys: { 'pub-tamper': pubKey.pub },
      requirePublisherSignature: true,
    }),
    /active_candidate_digest.*does not match expected candidate_digest/i,
  );

  // 4c. Airgap bundle export & offline apply preserves evolve_provenance into signed fleet report!
  const reg = await testRegistry(t, { publisherPublicKeys: { 'pub-tamper': pubKey.pub }, requireSignature: true });
  await reg.registerInstallation({
    installationId: 'airgap-1',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'MDNCompany',
    desiredSolutionVersion: '3.0.0',
    desiredArchiveDigest: tarSha,
    publicKeyPem: spokeKey.pub,
  });
  await reg.registerRelease({ signatureEnvelope: sigV3 });

  const bundleDir = join(dir, 'airgap-bundle');
  const exported = await exportAirgapBundle({
    registry: reg,
    installationId: 'airgap-1',
    archivePath: tarPath,
    archiveDigest: tarSha,
    outputDir: bundleDir,
    publisherPrivateKeyPem: pubKey.priv,
    keyId: 'pub-tamper',
  });
  assert.deepEqual(exported.evolve_provenance, provV3);

  const okAirgapAdapter = join(dir, 'ok-airgap-adapter.mjs');
  writeFileSync(okAirgapAdapter, `#!/usr/bin/env node
const [, , , target, digest] = process.argv;
console.log(JSON.stringify({
  target,
  digest,
  installation: {
    instance: target,
    solution: 'MDNCompany',
    solutionVersion: '3.0.0',
    digest,
    release: 'MDNCompany-3.0.0',
    active_candidate_digest: process.env.MDN_EVOLVE_CANDIDATE_DIGEST,
    active_proposal_id: process.env.MDN_EVOLVE_PROPOSAL_ID,
    active_eval_run_id: process.env.MDN_EVOLVE_EVAL_RUN_ID,
  },
}));
`, { mode: 0o755 });
  chmodSync(okAirgapAdapter, 0o755);

  const applied = await applyAirgapBundle({
    bundleDir,
    installationId: 'airgap-1',
    target: 'airgap-1',
    adapter: okAirgapAdapter,
    publisherPublicKeys: { 'pub-tamper': pubKey.pub },
    spokePrivateKeyPem: spokeKey.priv,
  });
  assert.equal(applied.signedReport.actual.active_candidate_digest, tarSha);
  assert.equal(applied.signedReport.actual.active_proposal_id, 'prop-v3-300');
  assert.equal(applied.signedReport.actual.active_eval_run_id, 'eval-v3-300');
  assert.equal(
    verifyCandidateDeliveryConvergence({
      expectedCandidateDigest: tarSha,
      expectedReleaseVersion: '3.0.0',
      report: applied.signedReport,
    }).matched,
    true,
  );
});

// =============================================================================
// 5. PostgreSQL Parity, Migration Script, & Release Pack Static Contracts
// =============================================================================
test('Item #91 (5): PgFleetRegistry parity for evolve_provenance + expected_candidate_digest + active_* readback, and pack-release', async () => {
  // Static checks on migration & commercial pack scripts
  const packScript = readFileSync(join(repoRoot, 'scripts/pack-release.mjs'), 'utf8');
  assert.match(packScript, /'evolve-provenance\.mjs'/);

  // Mock PG pool exercising PgFleetRegistry directly
  const pubKey = makeEd25519();
  const spokeKey = makeEd25519();
  const pgState = {
    releases: new Map(),
    installations: new Map(),
    reports: [],
    waves: new Map(),
    waveTargets: [],
    events: [],
  };

  const pgQuery = async (sql, params = []) => {
    const norm = sql.replace(/\s+/g, ' ').trim();
    if (/^(BEGIN|COMMIT|ROLLBACK|SELECT pg_advisory_xact_lock)/i.test(norm)) return { rows: [], rowCount: 0 };
    if (norm.includes('FROM "apollo"."fleet_publisher_keys"')) return { rows: [], rowCount: 0 };
    if (norm.includes('FROM unnest($1::text[]) AS seen(archive_digest)')) return { rows: [], rowCount: 0 };
    if (norm.includes('FROM "apollo"."fleet_recalls"')) return { rows: [], rowCount: 0 };
    if (norm.includes('FROM "apollo"."fleet_freezes"')) return { rows: [], rowCount: 0 };
    if (norm.includes('SELECT event_hash FROM "apollo"."fleet_events"')) {
      const last = pgState.events[pgState.events.length - 1];
      return { rows: last ? [{ event_hash: last.event_hash }] : [], rowCount: last ? 1 : 0 };
    }
    if (norm.startsWith('INSERT INTO "apollo"."fleet_events"')) {
      const seq = pgState.events.length + 1;
      const at = new Date().toISOString();
      pgState.events.push({ seq, installation_id: params[0], kind: params[1], detail: params[2], actor: params[3], prev_hash: params[4], event_hash: params[5], at });
      return { rows: [{ seq, at }], rowCount: 1 };
    }
    if (norm.includes('FROM "apollo"."fleet_releases" WHERE solution=$1')) {
      const rows = [...pgState.releases.values()].filter(r => r.solution === params[0]);
      return { rows, rowCount: rows.length };
    }
    if (norm.includes('FROM "apollo"."fleet_releases" WHERE archive_digest=$1')) {
      const r = pgState.releases.get(params[0]);
      return { rows: r ? [r] : [], rowCount: r ? 1 : 0 };
    }
    if (norm.startsWith('INSERT INTO "apollo"."fleet_releases"')) {
      const existing = pgState.releases.get(params[0]);
      pgState.releases.set(params[0], {
        archive_digest: params[0],
        solution: params[1],
        solution_version: params[2],
        kind: existing ? existing.kind : params[3],
        channel: existing ? existing.channel : params[4],
        foundry_version: params[5],
        dependencies_json: params[6],
        compatibility_json: params[7],
        migration_json: params[8],
        signature_json: params[9] ?? existing?.signature_json ?? null,
        oci_image: params[10] ?? existing?.oci_image ?? null,
        evolve_provenance_json: params[11] ?? existing?.evolve_provenance_json ?? null,
        registered_at: existing?.registered_at ?? new Date().toISOString(),
      });
      return { rows: [], rowCount: 1 };
    }
    if (norm.includes('FROM "apollo"."fleet_installations" WHERE installation_id=$1')) {
      const i = pgState.installations.get(params[0]);
      return { rows: i ? [i] : [], rowCount: i ? 1 : 0 };
    }
    if (norm.startsWith('UPDATE "apollo"."fleet_installations" SET desired_solution_version=$1')) {
      const inst = pgState.installations.get(params[2]);
      if (!inst) return { rows: [], rowCount: 0 };
      inst.desired_solution_version = params[0];
      inst.desired_archive_digest = params[1];
      return { rows: [], rowCount: 1 };
    }
    if (norm.includes('FROM "apollo"."fleet_reports" WHERE installation_id=$1 ORDER BY')) {
      const rows = pgState.reports.filter(r => r.installation_id === params[0]);
      const latest = rows[rows.length - 1];
      return { rows: latest ? [latest] : [], rowCount: latest ? 1 : 0 };
    }
    if (norm.includes('LEFT JOIN LATERAL') && norm.includes('FROM "apollo"."fleet_installations" i')) {
      const rows = [...pgState.installations.values()].map(inst => {
        const latest = pgState.reports.filter(r => r.installation_id === inst.installation_id).slice(-1)[0] ?? null;
        const dRel = inst.desired_archive_digest ? pgState.releases.get(inst.desired_archive_digest) : null;
        const aRel = latest?.actual_json?.archiveDigest ? pgState.releases.get(latest.actual_json.archiveDigest) : null;
        return {
          ...inst,
          desired_oci_image: dRel?.oci_image ?? null,
          desired_evolve_provenance_json: dRel?.evolve_provenance_json ?? null,
          desired_signature_json: dRel?.signature_json ?? null,
          actual_evolve_provenance_json: aRel?.evolve_provenance_json ?? null,
          actual_signature_json: aRel?.signature_json ?? null,
          latest_report_id: latest?.id ?? null,
          latest_actual_json: latest?.actual_json ?? null,
          latest_health_status: latest?.health_status ?? null,
          latest_reported_at: latest?.reported_at ?? null,
          latest_last_verified_at: latest?.last_verified_at ?? null,
          latest_blocked_reason: latest?.blocked_reason ?? null,
          latest_health_checks_json: latest?.health_checks_json ?? null,
          latest_signature_valid: latest?.signature_valid ?? false,
        };
      });
      return { rows, rowCount: rows.length };
    }
    if (norm.includes('SELECT i.desired_solution_version, i.desired_archive_digest')) {
      const inst = pgState.installations.get(params[0]);
      const rel = inst?.desired_archive_digest ? pgState.releases.get(inst.desired_archive_digest) : null;
      return {
        rows: inst ? [{ desired_solution_version: inst.desired_solution_version, desired_archive_digest: inst.desired_archive_digest, desired_oci_image: rel?.oci_image ?? null }] : [],
        rowCount: inst ? 1 : 0,
      };
    }
    if (norm.startsWith('INSERT INTO "apollo"."fleet_waves"')) {
      pgState.waves.set(params[0], {
        id: params[0],
        solution: params[1],
        solution_version: params[2],
        archive_digest: params[3],
        expected_candidate_digest: params[4],
        channel: params[5],
        stage: params[6],
        batch_sizes_json: params[7],
        soak_seconds: params[8],
        auto_recall_on_canary_failure: params[9],
        current_batch: 0,
        state: 'pending',
        halt_reason: null,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      });
      return { rows: [], rowCount: 1 };
    }
    if (norm.startsWith('INSERT INTO "apollo"."fleet_wave_targets"')) {
      pgState.waveTargets.push({
        wave_id: params[0],
        installation_id: params[1],
        batch_index: params[2],
        state: 'pending',
        healthy_since_ms: null,
        detail: null,
        previous_desired_version: params[3],
        previous_desired_archive_digest: params[4],
        previous_desired_oci_image: params[5],
        updated_at: new Date().toISOString(),
      });
      return { rows: [], rowCount: 1 };
    }
    if (norm.includes('FROM "apollo"."fleet_waves" WHERE id=$1')) {
      const w = pgState.waves.get(params[0]);
      return { rows: w ? [w] : [], rowCount: w ? 1 : 0 };
    }
    if (norm.includes('FROM "apollo"."fleet_wave_targets" WHERE wave_id=$1')) {
      const rows = pgState.waveTargets.filter(t => t.wave_id === params[0]);
      return { rows, rowCount: rows.length };
    }
    throw new Error(`Unhandled mock PG SQL: ${norm}`);
  };

  const pgReg = new PgFleetRegistry('postgres://mock:mock@127.0.0.1:5432/apollo', {
    publisherPublicKeys: { 'pub-pg': pubKey.pub },
    requireSignature: true,
  });
  pgReg._initialized = true;
  pgReg.pool = {
    query: pgQuery,
    connect: async () => Object.assign(new EventEmitter(), { query: pgQuery, release() {} }),
    end: async () => {},
  };

  const d1 = sha('pg-evolve-v1');
  const prov1 = {
    candidate_digest: d1,
    proposal_id: 'prop-pg-1',
    eval_run_id: 'eval-pg-1',
    delivery_mode: 'artifact_backed',
  };
  const sigBad = signReleaseAttestation({
    solution: 'MDNCompany',
    solutionVersion: '1.0.0',
    archiveDigest: d1,
    channel: 'release',
    evolve_provenance: { ...prov1, candidate_digest: sha('pg-tampered') },
  }, pubKey.priv, 'pub-pg');
  await assert.rejects(
    () => pgReg.registerRelease({ signatureEnvelope: sigBad }),
    err => err.statusCode === 409 && err.code === 'candidate_digest_mismatch',
  );

  const sigOk = signReleaseAttestation({
    solution: 'MDNCompany',
    solutionVersion: '1.0.0',
    archiveDigest: d1,
    channel: 'release',
    evolve_provenance: prov1,
  }, pubKey.priv, 'pub-pg');
  const regRel = await pgReg.registerRelease({ signatureEnvelope: sigOk });
  assert.deepEqual(regRel.evolve_provenance, prov1);

  pgState.installations.set('pg-inst-1', {
    installation_id: 'pg-inst-1',
    customer: 'acme',
    stage: 'production',
    channel: 'release',
    desired_solution: 'MDNCompany',
    desired_solution_version: '0.9.0',
    desired_archive_digest: null,
    paused: false,
    pause_reason: null,
    auto_pause_on_unhealthy: false,
    require_approval: false,
    min_approvals: 1,
    public_key_pem: spokeKey.pub,
  });

  // Wrong expected_candidate_digest on PG createWave & setDesired -> 409 Conflict
  await assert.rejects(
    () => pgReg.createWave({ solution: 'MDNCompany', archiveDigest: d1, expected_candidate_digest: sha('wrong') }),
    err => err.statusCode === 409 && err.code === 'expected_candidate_digest_mismatch',
  );
  await assert.rejects(
    () => pgReg.setDesired({
      installationId: 'pg-inst-1',
      desiredSolutionVersion: '1.0.0',
      desiredArchiveDigest: d1,
      expected_candidate_digest: sha('wrong'),
    }),
    err => err.statusCode === 409 && err.code === 'expected_candidate_digest_mismatch',
  );

  // Matching expected_candidate_digest succeeds
  const wave = await pgReg.createWave({ solution: 'MDNCompany', archiveDigest: d1, expected_candidate_digest: d1 });
  assert.equal(wave.expected_candidate_digest, d1);

  await pgReg.setDesired({
    installationId: 'pg-inst-1',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: d1,
    expected_candidate_digest: d1,
  });
  const nowIso = new Date().toISOString();
  const report = buildFleetReport({
    installationId: 'pg-inst-1',
    customer: 'acme',
    stage: 'production',
    solution: 'MDNCompany',
    solutionVersion: '1.0.0',
    archiveDigest: d1,
    active_candidate_digest: d1,
    active_proposal_id: 'prop-pg-1',
    active_eval_run_id: 'eval-pg-1',
    healthStatus: 'healthy',
    reportedAt: nowIso,
    lastVerifiedAt: nowIso,
    privateKeyPem: spokeKey.priv,
  });
  pgState.reports.push({
    id: 'rep-1',
    installation_id: 'pg-inst-1',
    reported_at: nowIso,
    reported_at_ms: Date.parse(nowIso),
    actual_json: report.actual,
    health_status: 'healthy',
    last_verified_at: nowIso,
    blocked_reason: null,
    health_checks_json: {},
    signature_valid: true,
  });

  const pgStatus = await pgReg.statusOne('pg-inst-1');
  assert.equal(pgStatus.active_candidate_digest, d1);
  assert.equal(pgStatus.active_proposal_id, 'prop-pg-1');
  assert.equal(pgStatus.active_eval_run_id, 'eval-pg-1');
  assert.equal(
    verifyCandidateDeliveryConvergence({
      expectedCandidateDigest: d1,
      expectedReleaseVersion: '1.0.0',
      installationStatus: pgStatus,
    }).matched,
    true,
  );
});

test('archive inspection rejects malformed, inconsistent and oversized release manifests', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-manifest-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const src = join(dir, 'src');
  const archive = join(dir, 'release.tar.gz');
  mkdirSync(src);
  const inconsistent = {
    evolveProvenance: {
      candidateDigest: sha('first'), proposalId: 'prop-2', evalRunId: 'eval-2', deliveryMode: 'artifact_backed',
    },
    candidateDigest: sha('second'),
  };
  for (const [content, expected] of [
    ['{bad json', /Invalid JSON/],
    [JSON.stringify(inconsistent), /Conflicting candidate_digest/],
    [JSON.stringify({ pad: 'x'.repeat(1024 * 1024 + 32) }), /exceeds 1 MiB/],
  ]) {
    writeFileSync(join(src, 'release.json'), content);
    const digest = createTarGz(src, archive);
    await assert.rejects(inspectReleaseArchiveProvenance(archive, digest), expected);
  }
});

test('blank expectations never match a verified delivery', async () => {
  const expectedCandidateDigest = sha('candidate');
  const status = {
    drift: 'in_sync', healthStatus: 'healthy', lastVerifiedAt: '2026-01-01T00:00:00Z',
    actual: { solutionVersion: '1.0.0', archiveDigest: sha('release'), active_candidate_digest: expectedCandidateDigest,
      active_proposal_id: 'proposal', active_eval_run_id: 'evaluation' },
  };
  assert.equal(verifyCandidateDeliveryConvergence({ status, expectedCandidateDigest }).matched, true);
  for (const [field, reason] of [
    ['expectedArchiveDigest', 'archive_digest_mismatch'], ['expectedReleaseVersion', 'release_version_mismatch'],
    ['expectedProposalId', 'proposal_id_mismatch'], ['expectedEvalRunId', 'eval_run_id_mismatch'],
  ]) {
    for (const blank of ['', '   ']) {
      const input = { status, expectedCandidateDigest, [field]: blank };
      const result = verifyCandidateDeliveryConvergence(input);
      assert.equal(result.matched, false, field);
      assert.deepEqual(result.reasons, [reason]);
      assert.deepEqual(await verifyFoundryCandidateConvergence(input), result);
    }
  }
});

test('Hub and Foundry convergence use the same product for every status field', async () => {
  const app = {
    solution: 'App', solutionVersion: '1.0.0', archiveDigest: sha('app'), ontologyRelease: 'app-1',
    active_candidate_digest: sha('app-candidate'), active_proposal_id: 'app-p', active_eval_run_id: 'app-e',
  };
  const pack = {
    version: '2.0.0', archiveDigest: sha('pack'), ontologyRelease: 'pack-2',
    active_candidate_digest: sha('pack-candidate'), active_proposal_id: 'pack-p', active_eval_run_id: 'pack-e',
  };
  const legacy = {
    digest: pack.archiveDigest, solutionVersion: pack.version, ontologyRelease: pack.ontologyRelease,
    evolve_provenance: { candidate_digest: pack.active_candidate_digest, proposal_id: ' pack-p ', eval_run_id: ' pack-e ' },
  };
  const status = {
    drift: 'in_sync', healthStatus: 'healthy', lastVerifiedAt: '2026-01-01T00:00:00Z',
    active_product: 'Pack', active_candidate_digest: pack.active_candidate_digest,
    active_proposal_id: pack.active_proposal_id, active_eval_run_id: pack.active_eval_run_id,
    actual: { ...app, components: { Pack: pack } },
  };
  const appStatus = {
    ...status, active_product: 'App', active_candidate_digest: app.active_candidate_digest,
    active_proposal_id: app.active_proposal_id, active_eval_run_id: app.active_eval_run_id,
  };
  const { active_product, ...olderStatus } = appStatus;
  const check = async (installationStatus, candidate, version, archive, matched) => {
    const input = {
      installationStatus, expectedCandidateDigest: candidate.active_candidate_digest,
      expectedProposalId: candidate.active_proposal_id, expectedEvalRunId: candidate.active_eval_run_id,
      expectedReleaseVersion: version, expectedArchiveDigest: archive,
    };
    const hub = verifyCandidateDeliveryConvergence(input);
    assert.equal(hub.matched, matched);
    assert.deepEqual(await verifyFoundryCandidateConvergence(input), hub);
  };
  await check(status, pack, pack.version, pack.archiveDigest, true);
  await check(status, pack, app.solutionVersion, app.archiveDigest, false);
  await check(appStatus, app, app.solutionVersion, app.archiveDigest, true);
  await check(olderStatus, app, app.solutionVersion, app.archiveDigest, true);
  await check({ ...status, actual: app }, pack, app.solutionVersion, app.archiveDigest, false);
  // The selected component supplies the identity even if the top-level fields disagree.
  const oldPack = { ...appStatus, active_product: 'Pack', actual: { ...app, components: { Pack: legacy } } };
  await check(oldPack, pack, pack.ontologyRelease, pack.archiveDigest, true);
  const alias = { status, expectedCandidateDigest: pack.active_candidate_digest, expectedSolutionVersion: app.solutionVersion };
  const expected = verifyCandidateDeliveryConvergence(alias);
  assert.deepEqual(expected.reasons, ['release_version_mismatch']);
  assert.deepEqual(await verifyFoundryCandidateConvergence(alias), expected);
});
