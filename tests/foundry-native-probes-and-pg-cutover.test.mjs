import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import { copyFileSync, mkdirSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { buildFleetReport } from '../fleet-report.mjs';
import { FleetRegistry } from '../fleet.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';
import {
  assertHubWriteQuiesced,
  assertProductionSpokeConfigReady,
  buildFoundrySpokeConfig,
  buildStaggeredCompactPlist,
  discoverLiveFoundryDomainPins,
  runLocalHubPgCutover,
  snapshotQuiescedSqliteSource,
  verifySqliteToPgParity,
} from '../scripts/cutover-local-hub-to-pg.mjs';
import { migrateSqliteToPostgres } from '../scripts/migrate-sqlite-to-pg.mjs';
import { runConfiguredProbes, runFoundryDomainProbe } from '../spoke.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = dirname(__dirname);
const cutoverScriptPath = join(repoRoot, 'scripts', 'cutover-local-hub-to-pg.mjs');

const sha = (label) => createHash('sha256').update(label).digest('hex');
const warningRule = Object.freeze({
  ontology: 'MDNCompany', id: 'comm-check', name: 'freshness-comm-intake-pipeline',
  kind: 'freshness', lastReasonCode: 'STALE_DATA',
  target: { kind: 'pipeline', pipelineId: '11111111-2222-4333-8444-555555555555' },
});

function hex64WithPrefix(prefix8, label) {
  const full = sha(label);
  return `${prefix8}${full.slice(prefix8.length)}`;
}

function makeEd25519() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    pub: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    priv: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

function listenEphemeral(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function closeServer(server) {
  if (!server) return Promise.resolve();
  return new Promise((resolve) => {
    server.closeAllConnections?.();
    server.close(() => resolve());
  });
}

async function allocateClosedLoopbackPort() {
  const srv = createServer();
  const port = await listenEphemeral(srv);
  await closeServer(srv);
  return port;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function makeFreshChecks(ontology, count, evaluatedAtIso, overrides = {}) {
  return Array.from({ length: count }, (_, idx) => ({
    id: `${ontology.toLowerCase()}-check-${idx + 1}`,
    apiName: `${ontology}HealthCheck${idx + 1}`,
    ontology,
    enabled: true,
    lastStatus: overrides[idx]?.lastStatus ?? 'healthy',
    lastEvaluatedAt:
      overrides[idx] && Object.prototype.hasOwnProperty.call(overrides[idx], 'lastEvaluatedAt')
        ? overrides[idx].lastEvaluatedAt
        : evaluatedAtIso,
  }));
}

async function startMockFoundryGateway(stateRef) {
  const requests = [];
  const server = createServer(async (req, res) => {
    const rawBody = req.method === 'POST' ? await readBody(req) : '';
    let parsedBody = null;
    if (rawBody) {
      try {
        parsedBody = JSON.parse(rawBody);
      } catch {
        parsedBody = null;
      }
    }
    requests.push({
      method: req.method,
      url: req.url,
      authorization: req.headers.authorization ?? null,
      body: parsedBody,
    });

    if (stateRef.redirectAll) {
      res.writeHead(302, { location: 'http://127.0.0.1:9/health' });
      res.end();
      return;
    }

    if (req.method === 'GET' && req.url === '/health?strict=1') {
      res.writeHead(stateRef.healthStatusCode ?? 200, {
        'content-type': 'application/json; charset=utf-8',
      });
      res.end(JSON.stringify(stateRef.health));
      return;
    }

    if (req.method === 'POST' && req.url === '/ontology/services/list_data_health_checks') {
      if (stateRef.expectedToken && req.headers.authorization !== `Bearer ${stateRef.expectedToken}`) {
        res.writeHead(401, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      res.writeHead(stateRef.dataHealthStatusCode ?? 200, {
        'content-type': 'application/json; charset=utf-8',
      });
      res.end(JSON.stringify(stateRef.page ? await stateRef.page(parsedBody) : { items: stateRef.checks }));
      return;
    }

    if (req.url?.includes('evaluate_data_health_checks')) {
      stateRef.calledMutatingEvaluate = true;
      res.writeHead(500, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'mutating_evaluate_forbidden_in_read_only_probe' }));
      return;
    }

    res.writeHead(404, { 'content-type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'not_found', url: req.url }));
  });

  const port = await listenEphemeral(server);
  return {
    server,
    port,
    baseUrl: `http://127.0.0.1:${port}`,
    requests,
  };
}

test('A scoped warning permits one exact, fresh check and preserves the reported counts', async (t) => {
  const now = () => new Date('2026-12-29T03:00:00.000Z');
  const warning = { ...warningRule, enabled: true, lastStatus: 'warning', lastEvaluatedAt: now().toISOString() };
  const other = { ...warning, id: 'other', name: 'other', lastReasonCode: 'OK', lastStatus: 'healthy' };
  const state = { expectedToken: 'synthetic-test-token', health: { status: 'ok' } };
  const mock = await startMockFoundryGateway(state);
  t.after(() => closeServer(mock.server));
  const checks = {
    enabled: true, ontology: warningRule.ontology, expectCount: 2, maxStalenessMs: 10000,
    allowWarning: false, allowedWarning: warningRule,
  };
  const probe = (first = warning, second = other, config = checks) => {
    state.checks = [first, second];
    return runFoundryDomainProbe({
      name: warningRule.ontology, url: mock.baseUrl, bearerToken: state.expectedToken, dataHealthChecks: config,
    }, {}, { now });
  };
  const accepted = await probe();
  assert.equal(accepted.ok, true, JSON.stringify(accepted));
  assert.deepEqual(accepted.dataHealthCounts, { total: 2, healthy: 1, warning: 1, critical: 0, error: 0 });
  assert.equal((await probe({ ...warning, lastStatus: 'healthy', lastReasonCode: 'OK' })).ok, true);
  for (const field of Object.keys(warningRule)) {
    assert.equal((await probe({ ...warning, [field]: 'different' })).ok, false, field);
  }
  for (const target of [
    undefined, { kind: 'pipeline' }, { ...warning.target, kind: 'dataset' },
    { ...warning.target, pipelineId: '11111111-2222-4333-8444-666666666666' },
  ]) {
    assert.equal((await probe({ ...warning, target })).ok, false);
  }
  for (const lastStatus of ['critical', 'error']) {
    assert.equal((await probe({ ...warning, lastStatus })).ok, false, lastStatus);
  }
  assert.equal((await probe({ ...warning, lastEvaluatedAt: '2026-12-29T02:00:00Z' })).ok, false);
  assert.equal((await probe(warning, { ...other, lastStatus: 'warning' })).ok, false);
  assert.equal((await probe(warning, warning)).ok, false);
  assert.equal((await probe(warning, { ...other, id: warning.id })).ok, false);
  assert.equal((await probe(warning, other, { ...checks, allowWarning: true })).ok, false);
  const strict = { ...checks, allowedWarning: undefined };
  assert.equal((await probe(warning, other, strict)).ok, false);
  assert.equal((await probe(warning, other, { ...strict, allowWarning: true })).ok, true);

  state.page = ({ cursor }) => cursor
    ? { items: [state.checks[1]], cursor: null }
    : { items: [state.checks[0]], cursor: 'next' };
  const paged = await probe(other, warning);
  assert.equal(paged.ok, true);
  assert.deepEqual(paged.dataHealthCounts, accepted.dataHealthCounts);
  assert.equal((await probe(warning, { ...other, lastStatus: 'warning' })).ok, false);
});

test('a) Healthy multi-domain (:4780 MDNCompany + :4781 PersonalLife live shapes) pass with distinct activeCandidateDigests, asymmetric extraSolutionsParity, 15+8 read-only checks, and SLO telemetry', async (t) => {
  const workDir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-foundry-probes-ok-')));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));

  const fixedNowIso = '2026-12-29T03:00:00.000Z';
  const freshEvalIso = '2026-12-29T02:55:00.000Z';
  const nowFn = () => new Date(fixedNowIso);

  // Mirror exact live :4780 vs :4781 payload shapes & digest prefixes
  const engineCoreDigest = hex64WithPrefix('65ccbce8', 'foundry-engine-0.20.2');
  const companyRelease = hex64WithPrefix('db8a508f', 'mdn-company-release');
  const companyDefDigest = hex64WithPrefix('c7c0badc', 'mdn-company-definition');
  const companyImplDigest = hex64WithPrefix('09501b0a', 'mdn-company-impl');
  const companyCandidateDigest = hex64WithPrefix('df717977', 'mdn-company-candidate');

  const personalRelease = hex64WithPrefix('f21e8ac0', 'personal-life-release');
  const personalDefDigest = hex64WithPrefix('121c47cd', 'personal-life-definition');
  const personalImplDigest = hex64WithPrefix('6fb79a93', 'personal-life-impl');
  const personalCandidateDigest = hex64WithPrefix('488da191', 'personal-life-candidate');

  const companyToken = 'company-readonly-probe-token-0123456789';
  const personalToken = 'personal-readonly-probe-token-9876543210';
  const companyTokenFile = join(workDir, 'company.token');
  const personalTokenFile = join(workDir, 'personal.token');
  writeFileSync(companyTokenFile, `${companyToken}\n`, { mode: 0o600 });
  chmodSync(companyTokenFile, 0o600);
  writeFileSync(personalTokenFile, `${personalToken}\n`, { mode: 0o400 });
  chmodSync(personalTokenFile, 0o400);

  const companyState = {
    expectedToken: companyToken,
    calledMutatingEvaluate: false,
    health: {
      status: 'ok',
      backend: 'postgres',
      foundryVersion: '0.20.2',
      engineCoreDigest,
      ontologyRelease: companyRelease,
      definitionDigest: companyDefDigest,
      implementationDigest: companyImplDigest,
      activeCandidateDigest: companyCandidateDigest,
      active_candidate_digest: companyCandidateDigest,
      extraSolutions: [],
      extraSolutionsParity: { ok: true, count: 0, driftedCount: 0, driftedOntologies: [] },
    },
    checks: [
      ...makeFreshChecks('MDNCompany', 15, freshEvalIso),
      ...makeFreshChecks('OtherDomain', 2, freshEvalIso, { 0: { lastStatus: 'critical' } }),
    ],
  };

  // NOTE: PersonalLife (:4781) intentionally has NO `extraSolutionsParity` field and a DIFFERENT `activeCandidateDigest`!
  const personalState = {
    expectedToken: personalToken,
    calledMutatingEvaluate: false,
    health: {
      status: 'ok',
      backend: 'postgres',
      foundryVersion: '0.20.2',
      engineCoreDigest,
      ontologyRelease: personalRelease,
      definitionDigest: personalDefDigest,
      implementationDigest: personalImplDigest,
      activeCandidateDigest: personalCandidateDigest,
      active_candidate_digest: personalCandidateDigest,
    },
    checks: makeFreshChecks('PersonalLife', 8, freshEvalIso),
  };

  const companyMock = await startMockFoundryGateway(companyState);
  const personalMock = await startMockFoundryGateway(personalState);
  t.after(async () => {
    await closeServer(companyMock.server);
    await closeServer(personalMock.server);
  });

  // Discover live pins from mock gateways and generate native Spoke config
  const discoveredPins = await discoverLiveFoundryDomainPins({
    companyUrl: companyMock.baseUrl,
    personalUrl: personalMock.baseUrl,
  });
  assert.equal(discoveredPins.companyExtraSolutionsParity, true);
  assert.equal(discoveredPins.personalExtraSolutionsParity, false);
  assert.equal(discoveredPins.companyActiveCandidateDigest, companyCandidateDigest);
  assert.equal(discoveredPins.personalActiveCandidateDigest, personalCandidateDigest);

  const config = buildFoundrySpokeConfig({
    useDefaultSiteConfig: false,
    companyUrl: companyMock.baseUrl,
    personalUrl: personalMock.baseUrl,
    companyTokenFile,
    personalTokenFile,
    ...discoveredPins,
  });

  // Even when Spoke receipt `state` carries MDNCompany's ontologyRelease and active_candidate_digest,
  // PersonalLife MUST pass with its own independent release & activeCandidateDigest and no extraSolutionsParity!
  const localState = {
    archiveDigest: sha('company-solution-archive'),
    ontologyRelease: companyRelease,
    active_candidate_digest: companyCandidateDigest,
  };

  const probeRes = await runConfiguredProbes(config, localState, nowFn);
  assert.ok(probeRes);
  assert.equal(probeRes.ok, true);
  assert.equal(probeRes.healthStatus, 'healthy');
  assert.equal(probeRes.blockedReason, null);
  assert.equal(probeRes.lastVerifiedAt, fixedNowIso);

  const companyCheck = probeRes.checks.MDNCompany;
  assert.equal(companyCheck.ok, true);
  assert.equal(companyCheck.kind, 'foundry');
  assert.equal(companyCheck.statusCode, 200);
  assert.equal(companyCheck.foundryVersion, '0.20.2');
  assert.equal(companyCheck.ontologyRelease, companyRelease);
  assert.equal(companyCheck.definitionDigest, companyDefDigest);
  assert.equal(companyCheck.implementationDigest, companyImplDigest);
  assert.equal(companyCheck.engineCoreDigest, engineCoreDigest);
  assert.equal(companyCheck.activeCandidateDigest, companyCandidateDigest);
  assert.deepEqual(companyCheck.dataHealthCounts, {
    total: 15,
    healthy: 15,
    warning: 0,
    critical: 0,
    error: 0,
  });

  const personalCheck = probeRes.checks.PersonalLife;
  assert.equal(personalCheck.ok, true);
  assert.equal(personalCheck.kind, 'foundry');
  assert.equal(personalCheck.statusCode, 200);
  assert.equal(personalCheck.foundryVersion, '0.20.2');
  assert.equal(personalCheck.ontologyRelease, personalRelease);
  assert.equal(personalCheck.definitionDigest, personalDefDigest);
  assert.equal(personalCheck.implementationDigest, personalImplDigest);
  assert.equal(personalCheck.engineCoreDigest, engineCoreDigest);
  assert.equal(personalCheck.activeCandidateDigest, personalCandidateDigest);
  assert.equal(personalCheck.extraSolutionsParity, undefined);
  assert.deepEqual(personalCheck.dataHealthCounts, {
    total: 8,
    healthy: 8,
    warning: 0,
    critical: 0,
    error: 0,
  });

  assert.equal(probeRes.metrics.errorRate, 0);
  assert.equal(typeof probeRes.metrics.latencyP95Ms, 'number');
  assert.equal(companyState.calledMutatingEvaluate, false);
  assert.equal(personalState.calledMutatingEvaluate, false);
  assert.deepEqual(
    companyMock.requests.map((r) => `${r.method} ${r.url}`),
    [
      'GET /health?strict=1', // discoverLiveFoundryDomainPins
      'GET /health?strict=1', // runConfiguredProbes
      'POST /ontology/services/list_data_health_checks',
    ],
  );
  assert.deepEqual(companyMock.requests[2].body, { enabled: true, limit: 200 });
  assert.deepEqual(personalMock.requests[2].body, { enabled: true, limit: 200 });
});

test('b) Drift & security fail-closed detection: definitionDigest, activeCandidateDigest, foundryVersion, extraSolutionsParity, critical/stale checks, unsafe 0644/symlink tokenFile, and redirect rejection', async (t) => {
  const workDir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-foundry-probes-drift-')));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));

  const fixedNowIso = '2026-12-29T03:00:00.000Z';
  const freshEvalIso = '2026-12-29T02:56:00.000Z';
  const nowFn = () => new Date(fixedNowIso);

  const token = 'drift-test-bearer-token';
  const coreDigest = sha('core');
  const expectedDefDigest = sha('expected-def');
  const driftedDefDigest = sha('drifted-def');
  const implDigest = sha('impl');
  const relDigest = sha('release');
  const candDigest = sha('candidate-1');

  const gatewayState = {
    expectedToken: token,
    redirectAll: false,
    health: {
      status: 'ok',
      backend: 'postgres',
      foundryVersion: '0.20.2',
      ontologyRelease: relDigest,
      definitionDigest: expectedDefDigest,
      implementationDigest: implDigest,
      engineCoreDigest: coreDigest,
      activeCandidateDigest: candDigest,
      extraSolutionsParity: { ok: true, driftedCount: 0 },
    },
    checks: makeFreshChecks('MDNCompany', 15, freshEvalIso),
  };

  const mock = await startMockFoundryGateway(gatewayState);
  t.after(() => closeServer(mock.server));

  const baseProbe = {
    name: 'MDNCompany',
    url: mock.baseUrl,
    bearerToken: token,
    expectBackend: 'postgres',
    expectFoundryVersion: '0.20.2',
    expectOntologyRelease: relDigest,
    expectDefinitionDigest: expectedDefDigest,
    expectImplementationDigest: implDigest,
    expectEngineCoreDigest: coreDigest,
    expectActiveCandidateDigest: candDigest,
    expectExtraSolutionsParity: true,
    dataHealthChecks: {
      enabled: true,
      ontology: 'MDNCompany',
      expectCount: 15,
      allowWarning: false,
      maxStalenessMs: 900_000,
    },
  };

  // 1. definitionDigest mismatch
  gatewayState.health.definitionDigest = driftedDefDigest;
  const defDriftRes = await runConfiguredProbes(
    { healthProbes: { foundry: [baseProbe] } },
    { ontologyRelease: relDigest },
    nowFn,
  );
  assert.equal(defDriftRes.ok, false);
  assert.equal(defDriftRes.checks.MDNCompany.failureCode, 'definition_digest_mismatch');
  assert.equal(defDriftRes.metrics.errorRate, 1);
  gatewayState.health.definitionDigest = expectedDefDigest;

  // 2. expectFoundryVersion & expectActiveCandidateDigest mismatch
  const verDriftRes = await runFoundryDomainProbe(
    { ...baseProbe, expectFoundryVersion: '0.19.0' },
    {},
    { now: nowFn },
  );
  assert.equal(verDriftRes.ok, false);
  assert.equal(verDriftRes.failureCode, 'foundry_version_mismatch');

  const candDriftRes = await runFoundryDomainProbe(
    { ...baseProbe, expectActiveCandidateDigest: sha('other-cand') },
    {},
    { now: nowFn },
  );
  assert.equal(candDriftRes.ok, false);
  assert.equal(candDriftRes.failureCode, 'active_candidate_digest_mismatch');

  // Opt-in bindStateActiveCandidate checks state.active_candidate_digest only on opted-in domain
  const stateCandDrift = await runFoundryDomainProbe(
    { ...baseProbe, expectActiveCandidateDigest: undefined, bindStateActiveCandidate: true },
    { active_candidate_digest: sha('state-cand-mismatch') },
    { now: nowFn },
  );
  assert.equal(stateCandDrift.ok, false);
  assert.equal(stateCandDrift.failureCode, 'candidate_digest_mismatch');

  // 3. extraSolutionsParity drift when expected, vs omitted when not expected
  gatewayState.health.extraSolutionsParity = { ok: false, driftedCount: 2 };
  const parityDriftRes = await runFoundryDomainProbe(baseProbe, {}, { now: nowFn });
  assert.equal(parityDriftRes.ok, false);
  assert.equal(parityDriftRes.failureCode, 'extra_solutions_parity_drift');

  delete gatewayState.health.extraSolutionsParity;
  const noParityNotExpected = await runFoundryDomainProbe(
    { ...baseProbe, expectExtraSolutionsParity: undefined },
    {},
    { now: nowFn },
  );
  assert.equal(noParityNotExpected.ok, true);
  gatewayState.health.extraSolutionsParity = { ok: true, driftedCount: 0 };

  // 4. critical & stale data health checks
  gatewayState.checks = makeFreshChecks('MDNCompany', 15, freshEvalIso, {
    4: { lastStatus: 'critical' },
  });
  const critRes = await runFoundryDomainProbe(baseProbe, {}, { now: nowFn });
  assert.equal(critRes.ok, false);
  assert.equal(critRes.failureCode, 'data_health_unhealthy');

  gatewayState.checks = makeFreshChecks('MDNCompany', 15, freshEvalIso, {
    7: { lastEvaluatedAt: '2026-12-29T02:30:00.000Z' },
  });
  const staleRes = await runFoundryDomainProbe(baseProbe, {}, { now: nowFn });
  assert.equal(staleRes.ok, false);
  assert.equal(staleRes.failureCode, 'data_health_stale');
  gatewayState.checks = makeFreshChecks('MDNCompany', 15, freshEvalIso);

  // 5. Unsafe 0644 & symlink tokenFile rejection
  const unsafeTokenFile = join(workDir, 'unsafe-0644.token');
  writeFileSync(unsafeTokenFile, `${token}\n`, { mode: 0o644 });
  chmodSync(unsafeTokenFile, 0o644);
  const { bearerToken: _omitted, ...probeWithUnsafeFile } = baseProbe;
  probeWithUnsafeFile.tokenFile = unsafeTokenFile;

  const unsafeRes = await runFoundryDomainProbe(probeWithUnsafeFile, {}, { now: nowFn });
  assert.equal(unsafeRes.ok, false);
  assert.equal(unsafeRes.failureCode, 'token_file_unsafe_permissions');

  const symlinkTokenFile = join(workDir, 'symlink.token');
  symlinkSync(unsafeTokenFile, symlinkTokenFile);
  const symlinkRes = await runFoundryDomainProbe(
    { ...probeWithUnsafeFile, tokenFile: symlinkTokenFile },
    {},
    { now: nowFn, allowRelaxedTokenFilePermissions: true },
  );
  assert.equal(symlinkRes.ok, false);
  assert.equal(symlinkRes.failureCode, 'token_file_symlink');

  // 6. Redirect rejection (redirect: 'error')
  gatewayState.redirectAll = true;
  const redirectRes = await runFoundryDomainProbe(baseProbe, {}, { now: nowFn });
  assert.equal(redirectRes.ok, false);
});

test('c) Real site Spoke config & fail-closed validation, real base plist preservation (02:45), deep mock parity, and dry-run CLI safety', async (t) => {
  const workDir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-pg-cutover-unit-')));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));

  // 1. buildFoundrySpokeConfig preserves real site properties from baseSpokeConfigPath
  const adapterFile = join(workDir, 'adapter');
  const receiptFile = join(workDir, 'spoke-receipt.json');
  const privateKeyFile = join(workDir, 'spoke-private.pem');
  const publisherPublicKeyFile = join(workDir, 'publisher-public.pem');
  const companyTokenFile = join(workDir, 'company.token');
  const personalTokenFile = join(workDir, 'personal.token');
  for (const fp of [adapterFile, receiptFile, privateKeyFile, publisherPublicKeyFile, companyTokenFile, personalTokenFile]) {
    writeFileSync(fp, 'test-fixture\n', { mode: 0o600 });
  }

  const baseSpokeConfigPath = join(workDir, 'base-spoke-config.json');
  writeFileSync(
    baseSpokeConfigPath,
    JSON.stringify(
      {
        hubUrl: 'http://127.0.0.1:8090',
        installationId: 'mdn-company-local',
        customer: 'mdn-company',
        stage: 'production',
        target: 'mdn-company-local',
        solution: 'mdn-company-workshop',
        adapter: adapterFile,
        receiptFile,
        archiveCacheDir: join(workDir, 'cache'),
        privateKeyFile,
        publisherPublicKeyFile,
        requirePublisherSignature: true,
        rollbackOnFailure: true,
        adapterTimeoutMs: 550000,
        intervalMs: 30000,
      },
      null,
      2,
    ),
  );

  const companyCand = sha('company-cand');
  const personalCand = sha('personal-cand');
  const companyRel = sha('company-rel');
  const personalRel = sha('personal-rel');
  const companyDef = sha('company-def');
  const personalDef = sha('personal-def');
  const companyImpl = sha('company-impl');
  const personalImpl = sha('personal-impl');
  const engineCore = sha('shared-engine-core');

  const spokeCfg = buildFoundrySpokeConfig({
    baseSpokeConfigPath,
    companyTokenFile,
    personalTokenFile,
    companyFoundryVersion: '0.20.2',
    personalFoundryVersion: '0.20.2',
    companyExpectOntologyRelease: companyRel,
    personalExpectOntologyRelease: personalRel,
    companyDefinitionDigest: companyDef,
    personalDefinitionDigest: personalDef,
    companyImplementationDigest: companyImpl,
    personalImplementationDigest: personalImpl,
    engineCoreDigest: engineCore,
    companyActiveCandidateDigest: companyCand,
    personalActiveCandidateDigest: personalCand,
  });

  assert.equal(spokeCfg.hubUrl, 'http://127.0.0.1:8090');
  assert.equal(spokeCfg.installationId, 'mdn-company-local');
  assert.equal(spokeCfg.customer, 'mdn-company');
  assert.equal(spokeCfg.solution, 'mdn-company-workshop');
  assert.equal(spokeCfg.adapter, adapterFile);
  assert.equal(spokeCfg.receiptFile, receiptFile);
  assert.equal(spokeCfg.privateKeyFile, privateKeyFile);
  assert.equal(spokeCfg.publisherPublicKeyFile, publisherPublicKeyFile);
  assert.equal(spokeCfg.adapterTimeoutMs, 550000);
  assert.deepEqual(spokeCfg.healthProbes.commands, []);

  const [companyProbe, personalProbe] = spokeCfg.healthProbes.foundry;
  assert.equal(companyProbe.expectExtraSolutionsParity, true);
  assert.equal(personalProbe.expectExtraSolutionsParity, false);
  assert.equal(companyProbe.expectOntologyRelease, companyRel);
  assert.equal(personalProbe.expectOntologyRelease, personalRel);
  assert.equal(companyProbe.expectFoundryVersion, '0.20.2');
  assert.equal(personalProbe.expectFoundryVersion, '0.20.2');
  assert.equal(companyProbe.expectActiveCandidateDigest, companyCand);
  assert.equal(personalProbe.expectActiveCandidateDigest, personalCand);
  assert.equal(assertProductionSpokeConfigReady(spokeCfg), true);
  companyProbe.dataHealthChecks.allowedWarning = warningRule;

  // Round-trip preservation test: pass existing fully-pinned `spokeCfg` as `baseSpokeConfig` WITHOUT `discoverLivePins`
  // or per-field overrides -> every per-domain 64-hex pin & version MUST survive byte-for-byte!
  const roundTrippedCfg = buildFoundrySpokeConfig({
    baseSpokeConfig: spokeCfg,
  });
  assert.deepEqual(roundTrippedCfg, spokeCfg);
  assert.equal(assertProductionSpokeConfigReady(roundTrippedCfg), true);
  assert.equal(roundTrippedCfg.healthProbes.foundry[0].dataHealthChecks.allowWarning, false);
  for (const [idx, change] of [
    [0, { allowWarning: true, allowedWarning: undefined }],
    [1, { allowWarning: true }],
    [0, { allowWarning: true }],
    [0, { allowedWarning: null }],
    [0, { allowedWarning: { ...warningRule, kind: ' ' } }],
    [0, { allowedWarning: { ...warningRule, target: undefined } }],
    [0, { allowedWarning: { ...warningRule, target: { kind: 'pipeline', pipelineId: ' ' } } }],
    [0, { allowedWarning: { ...warningRule, target: { ...warningRule.target, kind: 'dataset' } } }],
    [0, { allowedWarning: { ...warningRule, name: 'freshness-other-pipeline' } }],
    [0, { allowedWarning: { ...warningRule, kind: 'volume' } }],
    [0, { allowedWarning: { ...warningRule, lastReasonCode: 'OTHER' } }],
    [1, { allowedWarning: warningRule }],
    [1, { allowedWarning: { ...warningRule, ontology: 'PersonalLife' } }],
    [1, { ontology: 'MDNCompany', allowedWarning: warningRule }],
  ]) {
    const invalid = structuredClone(spokeCfg);
    Object.assign(invalid.healthProbes.foundry[idx].dataHealthChecks, change);
    assert.throws(() => assertProductionSpokeConfigReady(invalid), /dataHealthChecks/);
  }
  for (const probe of [companyProbe, personalProbe]) {
    const duplicate = structuredClone(spokeCfg);
    duplicate.healthProbes.foundry.push(structuredClone(probe));
    assert.throws(() => assertProductionSpokeConfigReady(duplicate), /Duplicate healthProbes/);
    assert.throws(() => buildFoundrySpokeConfig({ baseSpokeConfig: duplicate }), /Duplicate healthProbes/);
    duplicate.healthProbes.foundry.at(-1).name = 'alias';
    assert.throws(() => assertProductionSpokeConfigReady(duplicate), /alias/);
    assert.throws(() => buildFoundrySpokeConfig({ baseSpokeConfig: duplicate }), /alias/);
  }

  // Negative production validation tests:
  // (a) Missing expectActiveCandidateDigest on either domain -> MUST reject
  const missingCandCfg = structuredClone(spokeCfg);
  delete missingCandCfg.healthProbes.foundry[1].expectActiveCandidateDigest;
  assert.throws(
    () => assertProductionSpokeConfigReady(missingCandCfg),
    /PersonalLife\]\.expectActiveCandidateDigest/,
  );

  // (b) Degraded boolean `expectOntologyRelease: true` on either domain -> MUST reject
  const booleanRelCfg = structuredClone(spokeCfg);
  booleanRelCfg.healthProbes.foundry[0].expectOntologyRelease = true;
  assert.throws(
    () => assertProductionSpokeConfigReady(booleanRelCfg),
    /MDNCompany\]\.expectOntologyRelease=true \(expected 64-hex SHA-256 pin\)/,
  );

  // (c) Missing expectFoundryVersion -> MUST reject
  const missingVerCfg = structuredClone(spokeCfg);
  delete missingVerCfg.healthProbes.foundry[0].expectFoundryVersion;
  assert.throws(
    () => assertProductionSpokeConfigReady(missingVerCfg),
    /MDNCompany\]\.expectFoundryVersion/,
  );

  // (d) Missing on-disk paths -> MUST reject
  const incompleteCfg = buildFoundrySpokeConfig({
    useDefaultSiteConfig: false,
    companyTokenFile: '/nonexistent/company.token',
    personalTokenFile: '/nonexistent/personal.token',
  });
  assert.throws(
    () => assertProductionSpokeConfigReady(incompleteCfg),
    /Refusing to write incomplete\/placeholder Spoke config under --apply/,
  );

  // 2. buildStaggeredCompactPlist preserves exact real compaction command while moving 03:30 -> 02:45
  const realBasePlistPath = join(workDir, 'com.mandonothing.mdn-platform.storage-compact.plist');
  writeFileSync(
    realBasePlistPath,
    [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      '<plist version="1.0">',
      '<dict>',
      '  <key>Label</key>',
      '  <string>com.mandonothing.mdn-platform.storage-compact</string>',
      '  <key>ProgramArguments</key>',
      '  <array>',
      '    <string>/Users/proerror/.hermes/node/bin/node</string>',
      '    <string>/Users/proerror/.local/share/mdn-apollo-local/bin/apollo-compact-storage.mjs</string>',
      '    <string>--apply</string>',
      '    <string>--vacuum</string>',
      '  </array>',
      '  <key>StartCalendarInterval</key>',
      '  <dict>',
      '    <key>Hour</key>',
      '    <integer>3</integer>',
      '    <key>Minute</key>',
      '    <integer>30</integer>',
      '  </dict>',
      '  <key>StandardOutPath</key>',
      '  <string>/Users/proerror/.local/share/mdn-apollo-local/logs/storage-compact.out.log</string>',
      '  <key>StandardErrorPath</key>',
      '  <string>/Users/proerror/.local/share/mdn-apollo-local/logs/storage-compact.err.log</string>',
      '  <key>RunAtLoad</key>',
      '  <false/>',
      '</dict>',
      '</plist>',
    ].join('\n'),
  );

  const plistXml = buildStaggeredCompactPlist({ basePlistPath: realBasePlistPath });
  assert.match(plistXml, /<string>com\.mandonothing\.mdn-platform\.storage-compact<\/string>/);
  assert.match(plistXml, /<string>\/Users\/proerror\/\.hermes\/node\/bin\/node<\/string>/);
  assert.match(plistXml, /<string>\/Users\/proerror\/\.local\/share\/mdn-apollo-local\/bin\/apollo-compact-storage\.mjs<\/string>/);
  assert.match(plistXml, /<string>--apply<\/string>\s*<string>--vacuum<\/string>/);
  assert.match(plistXml, /<string>\/Users\/proerror\/\.local\/share\/mdn-apollo-local\/logs\/storage-compact\.out\.log<\/string>/);
  assert.match(
    plistXml,
    /<key>StartCalendarInterval<\/key>\s*<dict>\s*<key>Hour<\/key>\s*<integer>2<\/integer>\s*<key>Minute<\/key>\s*<integer>45<\/integer>\s*<\/dict>/,
  );
  assert.throws(() => buildStaggeredCompactPlist({ hour: 3, minute: 30 }), /collides with evolve-schedule/);
  assert.throws(() => buildStaggeredCompactPlist({ hour: 4, minute: 15 }), /collides with .*eval-schedule/);

  // 3. Deep verifySqliteToPgParity against temp SQLite FleetRegistry + mock PG store
  const sqlitePath = join(workDir, 'fleet.sqlite');
  const sqliteReg = new FleetRegistry(sqlitePath);
  t.after(() => {
    try { sqliteReg.close(); } catch {}
  });

  const rel1 = sha('release-1.0.0');
  const rel2 = sha('release-1.1.0');
  sqliteReg.registerRelease({
    solution: 'MDNCompany',
    solutionVersion: '1.0.0',
    archiveDigest: rel1,
    channel: 'release',
  });
  sqliteReg.registerRelease({
    solution: 'MDNCompany',
    solutionVersion: '1.1.0',
    archiveDigest: rel2,
    channel: 'release',
  });
  sqliteReg.registerInstallation({
    installationId: 'mdn-company-local',
    customer: 'mdn-company',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'MDNCompany',
    desiredSolutionVersion: '1.0.0',
    desiredArchiveDigest: rel1,
  });

  const sqliteAudit = sqliteReg.verifyAuditChain({ full: true });
  const createMockPgStore = (overrides = {}) => ({
    async status() {
      return overrides.status ?? structuredClone(sqliteReg.status());
    },
    async listReleases() {
      return overrides.releases ?? structuredClone(sqliteReg.listReleases());
    },
    async listWaves() {
      return overrides.waves ?? structuredClone(sqliteReg.listWaves());
    },
    async listChangeRequests() {
      return overrides.changeRequests ?? structuredClone(sqliteReg.listChangeRequests());
    },
    async listRecalls(opts) {
      return overrides.recalls ?? structuredClone(sqliteReg.listRecalls(opts));
    },
    async verifyAuditChain() {
      return overrides.auditChain ?? structuredClone(sqliteAudit);
    },
  });

  const parityOk = await verifySqliteToPgParity(sqliteReg, createMockPgStore());
  assert.equal(parityOk.ok, true);

  // Same installation count & IDs, but paused: true vs false -> MUST fail deep parity!
  const pausedDriftInsts = structuredClone(sqliteReg.status());
  pausedDriftInsts[0].paused = true;
  pausedDriftInsts[0].pauseReason = 'unexpected_pg_pause';
  const pausedDriftRes = await verifySqliteToPgParity(sqliteReg, createMockPgStore({ status: pausedDriftInsts }));
  assert.equal(pausedDriftRes.ok, false);
  assert.ok(pausedDriftRes.mismatches.some(m => m.startsWith('installation_paused_mismatch:')));

  // 4. CLI dry-run default never writes files
  const plannedSpokeOut = join(workDir, 'should-not-write-spoke.json');
  const { stdout } = await execFileAsync(process.execPath, [
    cutoverScriptPath,
    `--sqlite-path=${sqlitePath}`,
    `--base-spoke-config=${baseSpokeConfigPath}`,
    `--spoke-config-out=${plannedSpokeOut}`,
  ]);
  const cliResult = JSON.parse(stdout);
  assert.equal(cliResult.mode, 'dry-run');
  assert.equal(cliResult.applied, false);
  assert.equal(existsSync(plannedSpokeOut), false);
});

// This test creates and drops schemas. Only use an explicitly supplied test database.
const localTestPgUrl = process.env.APOLLO_TEST_DATABASE_URL || process.env.APOLLO_TEST_PG_URL;

test(
  'd) Real PostgreSQL 17 integration (isolated test database, ephemeral schemas): write-quiescence, snapshot immutability, rollback, divergent-row fail-closed, --reconcile-target, and deep parity',
  {
    skip: !localTestPgUrl
      ? 'Set APOLLO_TEST_DATABASE_URL or APOLLO_TEST_PG_URL for the PostgreSQL 17 cutover test'
      : false,
  },
  async (t) => {
    const workDir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-real-pg17-cutover-')));
    const schemaMain = `apollo_cutover_verify_${randomBytes(6).toString('hex')}`;
    const schemaRollback = `apollo_cutover_rb_${randomBytes(6).toString('hex')}`;
    const schemaBadAudit = `apollo_cutover_badaudit_${randomBytes(6).toString('hex')}`;
    const schemaSeqSafety = `apollo_cutover_seq_${randomBytes(6).toString('hex')}`;

    const pgMod = await import('pg');
    const Pool = pgMod.Pool ?? pgMod.default?.Pool;
    const adminPool = new Pool({ connectionString: localTestPgUrl, max: 2 });

    t.after(async () => {
      try {
        await adminPool.query(`DROP SCHEMA IF EXISTS "${schemaMain}" CASCADE`);
        await adminPool.query(`DROP SCHEMA IF EXISTS "${schemaRollback}" CASCADE`);
        await adminPool.query(`DROP SCHEMA IF EXISTS "${schemaBadAudit}" CASCADE`);
        await adminPool.query(`DROP SCHEMA IF EXISTS "${schemaSeqSafety}" CASCADE`);
      } finally {
        await adminPool.end();
        rmSync(workDir, { recursive: true, force: true });
      }
    });

    // Populate a realistic SQLite FleetRegistry with keys, signed report, pause state, releases, recalls, CRs, waves & audit chain
    const sqlitePath = join(workDir, 'fleet.sqlite');
    const spokeKeys = makeEd25519();
    const sqliteReg = new FleetRegistry(sqlitePath);

    const relV1 = sha('pg-cutover-rel-1.0.0');
    const relV2 = sha('pg-cutover-rel-1.1.0');
    const relRecalled = sha('pg-cutover-rel-1.0.1-recalled');
    const legacyBuild = sha('pg-cutover-rel-1.0.0+git.legacy');

    sqliteReg.registerRelease({
      solution: 'mdn-company-workshop',
      solutionVersion: '1.0.0',
      archiveDigest: relV1,
      channel: 'release',
    });
    sqliteReg.registerRelease({
      solution: 'mdn-company-workshop',
      solutionVersion: '1.1.0',
      archiveDigest: relV2,
      channel: 'release',
    });
    // A pre-guard catalog can contain distinct archives at the same precedence.
    sqliteReg.db.prepare(`INSERT INTO fleet_releases (archive_digest, solution, solution_version, channel)
      VALUES (?, 'mdn-company-workshop', '1.0.0+git.legacy', 'release')`).run(legacyBuild);
    sqliteReg.registerRelease(sqliteReg.getRelease(relV1));
    sqliteReg.registerRelease({
      solution: 'mdn-company-workshop',
      solutionVersion: '1.0.1',
      archiveDigest: relRecalled,
      channel: 'rc',
    });
    sqliteReg.recallRelease({
      archiveDigest: relRecalled,
      solution: 'mdn-company-workshop',
      solutionVersion: '1.0.1',
      reason: 'canary_slo_regression',
    });

    sqliteReg.registerInstallation({
      installationId: 'mdn-company-local',
      customer: 'mdn-company',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'mdn-company-workshop',
      desiredSolutionVersion: '1.0.0',
      desiredArchiveDigest: relV1,
      publicKeyPem: spokeKeys.pub,
      requireApproval: true,
      minApprovals: 1,
      autoTrackChannel: true,
      components: { 'mdn-foundry': { kind: 'engine', version: '0.20.2' } },
    });
    sqliteReg.registerInstallation({
      installationId: 'mdn-personal-local',
      customer: 'mdn-company',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'mdn-company-workshop',
      desiredSolutionVersion: '1.0.0',
      desiredArchiveDigest: relV1,
    });
    sqliteReg.pause('mdn-personal-local', 'scheduled_maintenance_hold');

    const signedReport = buildFleetReport({
      installationId: 'mdn-company-local',
      customer: 'mdn-company',
      stage: 'production',
      solution: 'mdn-company-workshop',
      solutionVersion: '1.0.0',
      archiveDigest: relV1,
      foundryVersion: '0.20.2',
      ontologyRelease: sha('live-company-ontology-release'),
      healthStatus: 'healthy',
      reportedAt: '2026-12-29T03:00:00.000Z',
      lastVerifiedAt: '2026-12-29T03:00:00.000Z',
      checks: { MDNCompany: { ok: true, kind: 'foundry', statusCode: 200 } },
      privateKeyPem: spokeKeys.priv,
      keyId: 'spoke-default',
    });
    sqliteReg.ingestReport(signedReport, {
      requireSignature: true,
      nowMs: Date.parse('2026-12-29T03:00:05.000Z'),
    });

    sqliteReg.createChangeRequest({
      installationId: 'mdn-company-local',
      solution: 'mdn-company-workshop',
      archiveDigest: relV2,
      reason: 'Upgrade to 1.1.0',
      requestedBy: 'alice',
    });
    sqliteReg.createWave({
      solution: 'mdn-company-workshop',
      solutionVersion: '1.1.0',
      archiveDigest: relV2,
      channel: 'release',
      stage: 'production',
      batchSizes: [1, 1],
      soakSeconds: 120,
    });
    sqliteReg.acquireReconcilerLease('hub-sqlite-1', 60_000, Date.now());
    sqliteReg.close();

    // Prepare real fixture files for Spoke production config validation
    const adapterFile = join(workDir, 'adapter');
    const receiptFile = join(workDir, 'spoke-receipt.json');
    const privateKeyFile = join(workDir, 'spoke-private.pem');
    const publisherPublicKeyFile = join(workDir, 'publisher-public.pem');
    const companyTokenFile = join(workDir, 'company.token');
    const personalTokenFile = join(workDir, 'personal.token');
    for (const fp of [adapterFile, receiptFile, privateKeyFile, publisherPublicKeyFile, companyTokenFile, personalTokenFile]) {
      writeFileSync(fp, 'fixture\n', { mode: 0o600 });
    }
    const baseSpokeConfig = {
      installationId: 'mdn-company-local',
      customer: 'mdn-company',
      stage: 'production',
      target: 'mdn-company-local',
      solution: 'mdn-company-workshop',
      adapter: adapterFile,
      receiptFile,
      archiveCacheDir: join(workDir, 'cache'),
      privateKeyFile,
      publisherPublicKeyFile,
      requirePublisherSignature: true,
      rollbackOnFailure: true,
      adapterTimeoutMs: 550000,
      intervalMs: 30000,
    };

    // (iii) Active HTTP server listening on `hubUrl` MUST FAIL write-quiescence check before cutover!
    const activeHubServer = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    const activeHubPort = await listenEphemeral(activeHubServer);
    const activeHubUrl = `http://127.0.0.1:${activeHubPort}`;
    try {
      await assert.rejects(
        () => assertHubWriteQuiesced(activeHubUrl),
        /Apollo Hub is still active and listening/,
      );
      await assert.rejects(
        () =>
          runLocalHubPgCutover({
            sqlitePath,
            databaseUrl: localTestPgUrl,
            schema: schemaMain,
            apply: true,
            hubUrl: activeHubUrl,
            spokeConfigOptions: { baseSpokeConfig, companyTokenFile, personalTokenFile },
          }),
        /Apollo Hub is still active and listening/,
      );
    } finally {
      await closeServer(activeHubServer);
    }

    // Now activeHubServer is closed -> port refuses connections -> quiescence check passes!
    const quiescedHubUrl = `http://127.0.0.1:${await allocateClosedLoopbackPort()}`;

    // (iv-a) Mid-migration error MUST roll back the entire PG transaction cleanly (0 partial rows committed)
    await assert.rejects(
      () =>
        migrateSqliteToPostgres({
          sqlitePath,
          databaseUrl: localTestPgUrl,
          schema: schemaRollback,
          onAfterTableCopied(table) {
            if (table === 'fleet_releases') {
              throw new Error('simulated_mid_migration_fault');
            }
          },
        }),
      /simulated_mid_migration_fault/,
    );
    const rbInstCount = await adminPool.query(`SELECT COUNT(*)::INT AS n FROM "${schemaRollback}".fleet_installations`);
    const rbRelCount = await adminPool.query(`SELECT COUNT(*)::INT AS n FROM "${schemaRollback}".fleet_releases`);
    assert.equal(rbInstCount.rows[0].n, 0, 'Rolled-back migration must leave 0 rows in fleet_installations');
    assert.equal(rbRelCount.rows[0].n, 0, 'Rolled-back migration must leave 0 rows in fleet_releases');

    const fullDomainPins = {
      companyFoundryVersion: '0.20.2',
      personalFoundryVersion: '0.20.2',
      companyExpectOntologyRelease: sha('live-company-rel'),
      personalExpectOntologyRelease: sha('live-personal-rel'),
      companyDefinitionDigest: sha('live-company-def'),
      personalDefinitionDigest: sha('live-personal-def'),
      companyImplementationDigest: sha('live-company-impl'),
      personalImplementationDigest: sha('live-personal-impl'),
      engineCoreDigest: sha('live-engine-core'),
      companyActiveCandidateDigest: sha('live-company-cand'),
      personalActiveCandidateDigest: sha('live-personal-cand'),
      companyTokenFile,
      personalTokenFile,
    };

    // (i) Full cutover apply: consistent snapshot + continuous `BEGIN IMMEDIATE` write-guard lock -> PG 17 migration -> deep parity -> atomic config/plist/env outputs
    const spokeConfigOut = join(workDir, 'out-spoke.json');
    const compactPlistOut = join(workDir, 'out-compact.plist');
    const hubEnvOut = join(workDir, 'out-hub.env');

    let concurrentWriteBlockedWithBusy = false;
    const cutoverRes = await runLocalHubPgCutover({
      sqlitePath,
      databaseUrl: localTestPgUrl,
      schema: schemaMain,
      apply: true,
      hubUrl: quiescedHubUrl,
      spokeConfigOut,
      compactPlistOut,
      hubEnvFile: hubEnvOut,
      spokeConfigOptions: {
        baseSpokeConfig: { ...baseSpokeConfig, hubUrl: quiescedHubUrl },
        ...fullDomainPins,
      },
      compactPlistOptions: {
        useDefaultSitePlist: false,
      },
      onWhileHoldingCutoverLock({ sqlitePath: lockedPath, snapshot }) {
        assert.equal(snapshot.holdingWriteLock(), true, 'Snapshot guard must hold BEGIN IMMEDIATE across cutover');
        const sneakyWriter = new DatabaseSync(lockedPath);
        sneakyWriter.exec('PRAGMA busy_timeout = 50;');
        try {
          sneakyWriter.exec(
            "INSERT INTO fleet_events (installation_id, kind, detail, actor, prev_hash, event_hash) VALUES ('x', 'sneak', '{}', 'sneak', 'GENESIS', 'bad')",
          );
        } catch (err) {
          concurrentWriteBlockedWithBusy = /locked|busy/i.test(err.message);
        } finally {
          sneakyWriter.close();
        }
      },
    });
    assert.equal(
      concurrentWriteBlockedWithBusy,
      true,
      'Concurrent SQLite writer must be blocked with SQLITE_BUSY while BEGIN IMMEDIATE guard lock is held through config switch',
    );

    assert.equal(cutoverRes.applied, true);
    assert.equal(cutoverRes.quiescence.quiesced, true);
    assert.equal(cutoverRes.parity.ok, true);
    assert.equal(cutoverRes.parity.summary.installations.postgres, 2);
    assert.equal(cutoverRes.parity.summary.releases.postgres, 4);
    assert.equal(cutoverRes.parity.summary.waves.postgres, 1);
    assert.equal(cutoverRes.parity.summary.changeRequests.postgres, 1);
    assert.equal(cutoverRes.parity.summary.recalls.postgres, 1);
    assert.equal(cutoverRes.parity.summary.reports.postgres, 1);
    assert.equal(cutoverRes.parity.summary.auditChain.postgresValid, true);
    assert.equal(
      cutoverRes.parity.summary.auditChain.sqliteHeadHash,
      cutoverRes.parity.summary.auditChain.postgresHeadHash,
    );
    assert.equal(existsSync(spokeConfigOut), true);
    assert.equal(existsSync(compactPlistOut), true);
    assert.equal(existsSync(hubEnvOut), true);

    // Idempotent re-run on identical SQLite -> PG state succeeds cleanly in default `clean_or_identical` mode
    const idempotentRes = await migrateSqliteToPostgres({
      sqlitePath,
      databaseUrl: localTestPgUrl,
      schema: schemaMain,
    });
    assert.equal(idempotentRes.migrated, true);

    // (ii) Mutate PG to have a divergent row (`paused = TRUE` on `mdn-company-local` & different `desired_archive_digest`)
    // AND an extra orphan installation -> default migration & deep parity MUST BOTH FAIL CLOSED!
    await adminPool.query(
      `UPDATE "${schemaMain}".fleet_installations
       SET paused = TRUE, pause_reason = 'divergent_pg_mutation', desired_archive_digest = $1
       WHERE installation_id = 'mdn-company-local'`,
      [relV2],
    );
    await adminPool.query(
      `INSERT INTO "${schemaMain}".fleet_installations (
         installation_id, customer, stage, channel, desired_solution, desired_solution_version, desired_archive_digest
       ) VALUES ('orphan-pg-inst', 'mdn-company', 'staging', 'rc', 'mdn-company-workshop', '1.0.0', $1)`,
      [relV1],
    );

    const pgRegCheck = new PgFleetRegistry(localTestPgUrl, { schema: schemaMain });
    await pgRegCheck.initialize();
    try {
      for (const targetDigest of [relV1, legacyBuild]) {
        const plan = await pgRegCheck.solvePlan('mdn-company-local', { targetDigest });
        assert.equal(plan.target.archiveDigest, targetDigest);
      }
      await assert.rejects(pgRegCheck.registerRelease({
        solution: 'mdn-company-workshop', solutionVersion: '1.0.0+git.new', archiveDigest: sha('new-build'),
      }), { code: 'release_version_conflict' });
      const parityOnDivergent = await verifySqliteToPgParity({
        sqlitePath,
        pgRegistry: pgRegCheck,
      });
      assert.equal(parityOnDivergent.ok, false);
      assert.ok(parityOnDivergent.mismatches.some(m => m.startsWith('installation_paused_mismatch:mdn-company-local')));
      assert.ok(
        parityOnDivergent.mismatches.some(m => m.startsWith('installation_desired_digest_mismatch:mdn-company-local')),
      );
      assert.ok(parityOnDivergent.mismatches.some(m => m === 'unexpected_installation_in_postgres:orphan-pg-inst'));
    } finally {
      await pgRegCheck.close();
    }

    await assert.rejects(
      () =>
        migrateSqliteToPostgres({
          sqlitePath,
          databaseUrl: localTestPgUrl,
          schema: schemaMain,
          targetMode: 'clean_or_identical',
        }),
      /orphan row|divergent pre-existing row/,
    );

    // (iv-b) `--reconcile-target` (`reconcileTarget: true`) atomically removes orphan rows + updates divergent rows
    // in a single PG transaction and restores 100% deep field parity!
    const reconciledCutover = await runLocalHubPgCutover({
      sqlitePath,
      databaseUrl: localTestPgUrl,
      schema: schemaMain,
      apply: true,
      reconcileTarget: true,
      hubUrl: quiescedHubUrl,
      spokeConfigOptions: {
        baseSpokeConfig: { ...baseSpokeConfig, hubUrl: quiescedHubUrl },
        companyTokenFile,
        personalTokenFile,
      },
    });
    assert.equal(reconciledCutover.applied, true);
    assert.equal(reconciledCutover.parity.ok, true);
    assert.deepEqual(reconciledCutover.parity.mismatches, []);

    // (v-a) Round 2 Item 1: Simulate `fleet_installations` throwing a SQLite SELECT error while target PG
    // already has rows in `fleet_installations`, and run `migrateSqliteToPostgres(..., { targetMode: 'reconcile' })`
    // -> MUST throw before opening/mutating PG, execute 0 DELETE statements, and leave PG rows 100% unchanged!
    const brokenReadSqlitePath = join(workDir, 'broken-read.sqlite');
    const brokenDb = new DatabaseSync(brokenReadSqlitePath);
    brokenDb.exec(`
      CREATE TABLE fleet_installations (
        installation_id TEXT PRIMARY KEY,
        customer TEXT NOT NULL
      );
      INSERT INTO fleet_installations (installation_id, customer) VALUES ('broken-inst', 'not-valid-json{{{');
      ALTER TABLE fleet_installations ADD COLUMN corrupt_virtual TEXT GENERATED ALWAYS AS (json_extract(customer, '$.must_be_valid_json')) VIRTUAL;
      CREATE TABLE fleet_releases (archive_digest TEXT PRIMARY KEY);
      CREATE TABLE fleet_events (seq INTEGER PRIMARY KEY, installation_id TEXT, kind TEXT);
      CREATE TABLE fleet_reports (id TEXT PRIMARY KEY);
      CREATE TABLE fleet_waves (id TEXT PRIMARY KEY);
      CREATE TABLE fleet_change_requests (id TEXT PRIMARY KEY);
      CREATE TABLE fleet_recalls (archive_digest TEXT PRIMARY KEY);
    `);
    brokenDb.close();

    let executedPgQueries = 0;
    let executedPgDeletes = 0;
    const spyPgReg = new PgFleetRegistry(localTestPgUrl, { schema: schemaMain });
    await spyPgReg.initialize();
    const origWithTx = spyPgReg._withTx.bind(spyPgReg);
    spyPgReg._withTx = async (fn) =>
      origWithTx(async (client, evs) => {
        const origQuery = client.query.bind(client);
        client.query = async (sqlText, ...rest) => {
          executedPgQueries += 1;
          if (/^\s*DELETE\b/i.test(String(sqlText))) executedPgDeletes += 1;
          return origQuery(sqlText, ...rest);
        };
        return fn(client, evs);
      });

    try {
      const beforeRows = await adminPool.query(
        `SELECT installation_id, desired_archive_digest, paused FROM "${schemaMain}".fleet_installations ORDER BY installation_id`,
      );
      assert.equal(beforeRows.rows.length, 2);

      await assert.rejects(
        () =>
          migrateSqliteToPostgres({
            sqlitePath: brokenReadSqlitePath,
            databaseUrl: localTestPgUrl,
            schema: schemaMain,
            pgRegistry: spyPgReg,
            targetMode: 'reconcile',
          }),
        /malformed JSON/i,
      );
      assert.equal(executedPgDeletes, 0, 'SQLite SELECT failure must execute 0 DELETE statements against PostgreSQL');
      assert.equal(executedPgQueries, 0, 'SQLite SELECT failure must abort before starting PostgreSQL transaction');

      const afterRows = await adminPool.query(
        `SELECT installation_id, desired_archive_digest, paused FROM "${schemaMain}".fleet_installations ORDER BY installation_id`,
      );
      assert.deepEqual(afterRows.rows, beforeRows.rows, 'Existing PostgreSQL rows must remain 100% unchanged');
    } finally {
      await spyPgReg.close();
    }

    // (v-b) Absent optional table in `sqlite_master` (`fleet_hub_leases` dropped in legacy SQLite copy)
    // MUST NOT delete pre-existing rows in PG's `fleet_hub_leases` during `reconcile` mode!
    const noLeasesSqlitePath = join(workDir, 'legacy-no-leases.sqlite');
    copyFileSync(sqlitePath, noLeasesSqlitePath);
    const legacyDb = new DatabaseSync(noLeasesSqlitePath);
    legacyDb.exec('DROP TABLE fleet_hub_leases;');
    legacyDb.close();

    const leasesBefore = await adminPool.query(`SELECT COUNT(*)::INT AS n FROM "${schemaMain}".fleet_hub_leases`);
    assert.equal(leasesBefore.rows[0].n, 1);

    const noLeaseMig = await migrateSqliteToPostgres({
      sqlitePath: noLeasesSqlitePath,
      databaseUrl: localTestPgUrl,
      schema: schemaMain,
      targetMode: 'reconcile',
    });
    assert.ok(noLeaseMig.reconciled.skippedAbsentOptionalTables.includes('fleet_hub_leases'));
    const leasesAfter = await adminPool.query(`SELECT COUNT(*)::INT AS n FROM "${schemaMain}".fleet_hub_leases`);
    assert.equal(leasesAfter.rows[0].n, 1, 'Reconcile mode must never delete PG rows for optional tables absent from sqlite_master');

    // (v-c) Tampered `fleet_events` hash chain in SQLite MUST fail audit verification INSIDE `_withTx` BEFORE COMMIT,
    // leaving 0 committed rows in PostgreSQL!
    const tamperedSqlitePath = join(workDir, 'tampered-audit.sqlite');
    copyFileSync(sqlitePath, tamperedSqlitePath);
    const tamperedDb = new DatabaseSync(tamperedSqlitePath);
    tamperedDb.exec("UPDATE fleet_events SET event_hash = '0000000000000000000000000000000000000000000000000000000000000000' WHERE seq = 1;");
    tamperedDb.close();

    await assert.rejects(
      () =>
        migrateSqliteToPostgres({
          sqlitePath: tamperedSqlitePath,
          databaseUrl: localTestPgUrl,
          schema: schemaBadAudit,
        }),
      /Post-migration audit chain verification failed/,
    );
    const badAuditInsts = await adminPool.query(`SELECT COUNT(*)::INT AS n FROM "${schemaBadAudit}".fleet_installations`);
    const badAuditEvents = await adminPool.query(`SELECT COUNT(*)::INT AS n FROM "${schemaBadAudit}".fleet_events`);
    assert.equal(badAuditInsts.rows[0].n, 0, 'Audit chain failure inside _withTx must roll back fleet_installations');
    assert.equal(badAuditEvents.rows[0].n, 0, 'Audit chain failure inside _withTx must roll back fleet_events');

    // (vi) Round 3 Item 2: Resource cleanup guarantee (`snapshot.close()` + `pgRegistry.close()`) when
    //      (a) `pgRegistry.initialize()` throws, or (b) target config backup reading throws (directory at `hubEnvFile`).
    let trackedSnap1 = null;
    let pgCloseCalls1 = 0;
    await assert.rejects(
      () =>
        runLocalHubPgCutover({
          sqlitePath,
          databaseUrl: localTestPgUrl,
          schema: schemaMain,
          apply: true,
          hubUrl: quiescedHubUrl,
          spokeConfigOptions: {
            baseSpokeConfig: { ...baseSpokeConfig, hubUrl: quiescedHubUrl },
            ...fullDomainPins,
          },
          snapshotSourceFn(srcPath) {
            trackedSnap1 = snapshotQuiescedSqliteSource(srcPath);
            return trackedSnap1;
          },
          createPgRegistry() {
            return {
              async initialize() {
                throw new Error('simulated_pg_initialize_failure');
              },
              async close() {
                pgCloseCalls1 += 1;
              },
            };
          },
        }),
      /simulated_pg_initialize_failure/,
    );
    assert.ok(trackedSnap1, 'Snapshot must have been acquired before pgRegistry.initialize()');
    assert.equal(trackedSnap1.holdingWriteLock(), false, 'snapshot.close() must release BEGIN IMMEDIATE on initialize() failure');
    assert.equal(existsSync(trackedSnap1.snapshotPath), false, 'Temp snapshot file must be cleaned up on initialize() failure');
    assert.equal(pgCloseCalls1, 1, 'pgRegistry.close() must run on initialize() failure');

    // Verify SQLite write lock is genuinely released on disk (a writer succeeds immediately without SQLITE_BUSY)
    const verifyUnlocked1 = new DatabaseSync(sqlitePath);
    verifyUnlocked1.exec('PRAGMA busy_timeout = 50; BEGIN IMMEDIATE; ROLLBACK;');
    verifyUnlocked1.close();

    // (vi-b) Failing config backup read (`hubEnvFile` points to a directory instead of a regular file)
    const dirAsEnvPath = join(workDir, 'dir-not-a-file.env');
    mkdirSync(dirAsEnvPath, { recursive: true });
    let trackedSnap2 = null;
    let pgCloseCalls2 = 0;
    await assert.rejects(
      () =>
        runLocalHubPgCutover({
          sqlitePath,
          databaseUrl: localTestPgUrl,
          schema: schemaMain,
          apply: true,
          hubUrl: quiescedHubUrl,
          hubEnvFile: dirAsEnvPath,
          spokeConfigOptions: {
            baseSpokeConfig: { ...baseSpokeConfig, hubUrl: quiescedHubUrl },
            ...fullDomainPins,
          },
          snapshotSourceFn(srcPath) {
            trackedSnap2 = snapshotQuiescedSqliteSource(srcPath);
            return trackedSnap2;
          },
          createPgRegistry(dbUrl, opts) {
            const realPg = new PgFleetRegistry(dbUrl, opts);
            const origClose = realPg.close.bind(realPg);
            realPg.close = async () => {
              pgCloseCalls2 += 1;
              return origClose();
            };
            return realPg;
          },
        }),
      /not a regular file/,
    );
    assert.ok(trackedSnap2);
    assert.equal(trackedSnap2.holdingWriteLock(), false, 'snapshot.close() must release BEGIN IMMEDIATE on backup failure');
    assert.equal(existsSync(trackedSnap2.snapshotPath), false, 'Temp snapshot file must be cleaned up on backup failure');
    assert.equal(pgCloseCalls2, 1, 'pgRegistry.close() must run on backup failure');

    // (vii) Round 3 Item 3: Transactional `ALTER SEQUENCE` placed AFTER in-transaction audit verification!
    //       Pre-populate target PG with 10 valid audit events (`seq = 1..10`), attempt `reconcile` from a
    //       2-event SQLite DB whose 2nd `event_hash` is tampered -> rolls back cleanly, keeps all 10 events,
    //       and the next audited operation on PG allocates `seq = 11` (never colliding at `seq = 3`!).
    const pgSeqReg = new PgFleetRegistry(localTestPgUrl, { schema: schemaSeqSafety });
    await pgSeqReg.initialize();
    try {
      for (let i = 1; i <= 10; i += 1) {
        await pgSeqReg.registerRelease({
          solution: 'seq-test-sol',
          solutionVersion: `1.0.${i}`,
          archiveDigest: sha(`seq-test-rel-${i}`),
          channel: 'release',
        });
      }
      const initialChain = await pgSeqReg.verifyAuditChain({ full: true });
      assert.equal(initialChain.valid, true);
      assert.equal(initialChain.checked, 10);

      // Build a 2-event SQLite DB and tamper event #2's `event_hash`
      const twoEventSqlitePath = join(workDir, 'two-event-tampered.sqlite');
      const twoEvSq = new FleetRegistry(twoEventSqlitePath);
      twoEvSq.registerRelease({
        solution: 'seq-test-sol',
        solutionVersion: '2.0.1',
        archiveDigest: sha('two-ev-1'),
        channel: 'release',
      });
      twoEvSq.registerRelease({
        solution: 'seq-test-sol',
        solutionVersion: '2.0.2',
        archiveDigest: sha('two-ev-2'),
        channel: 'release',
      });
      twoEvSq.close();

      const tamperTwoDb = new DatabaseSync(twoEventSqlitePath);
      tamperTwoDb.exec(
        "UPDATE fleet_events SET event_hash = 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff' WHERE seq = 2;",
      );
      tamperTwoDb.close();

      await assert.rejects(
        () =>
          migrateSqliteToPostgres({
            sqlitePath: twoEventSqlitePath,
            databaseUrl: localTestPgUrl,
            schema: schemaSeqSafety,
            pgRegistry: pgSeqReg,
            targetMode: 'reconcile',
          }),
        /Post-migration audit chain verification failed at seq 2/,
      );

      // All 10 original events (`seq = 1..10`) must still be intact, AND appending event #11 must allocate `seq = 11`!
      const preservedEvents = await adminPool.query(
        `SELECT seq::INT AS seq FROM "${schemaSeqSafety}".fleet_events ORDER BY seq ASC`,
      );
      assert.deepEqual(
        preservedEvents.rows.map(r => r.seq),
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
      );

      await pgSeqReg.registerRelease({
        solution: 'seq-test-sol',
        solutionVersion: '1.0.11',
        archiveDigest: sha('seq-test-rel-11'),
        channel: 'release',
      });

      const afterAppendEvents = await adminPool.query(
        `SELECT seq::INT AS seq FROM "${schemaSeqSafety}".fleet_events ORDER BY seq ASC`,
      );
      assert.deepEqual(
        afterAppendEvents.rows.map(r => r.seq),
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        'Next appended PG audit event after rolled-back 2-event reconcile must allocate seq = 11',
      );
      const postAppendChain = await pgSeqReg.verifyAuditChain({ full: true });
      assert.equal(postAppendChain.valid, true);
      assert.equal(postAppendChain.checked, 11);
    } finally {
      await pgSeqReg.close();
    }
  },
);

test('Foundry probes require complete authorized data health pages, including the 201st check', async t => {
  const now = () => new Date('2026-12-29T03:00:00Z');
  const rows = makeFreshChecks('MDNCompany', 401, now().toISOString());
  const state = { health: { status: 'ok', backend: 'postgres' }, expectedToken: 'test-token' };
  const mock = await startMockFoundryGateway(state);
  t.after(() => closeServer(mock.server));
  const run = (overrides = {}, timeoutMs = 5000) => runFoundryDomainProbe({
    name: 'paged', url: mock.baseUrl, bearerToken: state.expectedToken, timeoutMs,
    dataHealthChecks: { enabled: true, ontology: 'MDNCompany', maxStalenessMs: 60_000, ...overrides },
  }, {}, { now });

  let count = 201;
  state.page = ({ cursor }) => {
    const start = Number(cursor ?? 0);
    return { items: rows.slice(start, Math.min(start + 200, count)), cursor: start + 200 < count ? String(start + 200) : null };
  };
  rows[200].lastStatus = 'critical';
  const critical = await run();
  assert.equal(critical.failureCode, 'data_health_unhealthy');
  assert.deepEqual(critical.dataHealthCounts, { total: 201, healthy: 200, warning: 0, critical: 1, error: 0 });
  assert.deepEqual(mock.requests.slice(1).map(r => r.body), [
    { enabled: true, limit: 200 },
    { enabled: true, limit: 200, cursor: '200' },
  ]);
  rows[200].lastStatus = 'warning';
  assert.equal((await run()).failureCode, 'data_health_unhealthy');
  assert.equal((await run({ allowWarning: true })).ok, true);
  rows[200].lastStatus = 'healthy';
  rows[200].lastEvaluatedAt = '2026-12-29T02:58:00Z';
  assert.equal((await run()).failureCode, 'data_health_stale');
  rows[200].lastEvaluatedAt = now().toISOString();
  for (count of [200, 400, 401]) {
    const result = await run({ expectCount: count });
    assert.equal(result.ok, true);
    assert.equal(result.dataHealthCounts.total, count);
  }
  assert.equal((await run({ expectCount: 400 })).failureCode, 'data_health_count_mismatch');

  const full = rows.slice(0, 200);
  state.page = () => ({ items: full });
  assert.equal((await run({ expectCount: 200 })).failureCode, 'data_health_incomplete');
  state.page = () => rows.slice(0, 15);
  assert.equal((await run({ expectCount: 15 })).ok, true);
  for (const bad of [
    { items: [rows[200]], cursor: 'again' },
    { items: [rows[0]], cursor: null },
    { items: [rows[200]] },
    { items: [rows[200]], cursor: '' },
    { items: [null], cursor: null },
    { items: [], cursor: null },
    { items: rows, cursor: null },
  ]) {
    state.page = ({ cursor }) => cursor ? bad : { items: full, cursor: 'again' };
    assert.equal((await run()).ok, false);
  }
  state.page = async ({ cursor }) => {
    if (!cursor) return { items: full, cursor: 'last' };
    await new Promise(resolve => setTimeout(resolve, 250));
    return { items: [rows[200]], cursor: null };
  };
  assert.equal((await run({}, 100)).ok, false);
});

test('Foundry probe checks freshness when the final page arrives', async t => {
  const start = Date.parse('2026-12-29T03:00:00Z');
  let clock = start;
  const rows = makeFreshChecks('MDNCompany', 201, new Date(start).toISOString(), {
    0: { lastEvaluatedAt: new Date(start - 600).toISOString() },
  });
  const mock = await startMockFoundryGateway({
    health: { status: 'ok', backend: 'postgres' },
    page({ cursor }) {
      clock += 400;
      return cursor ? { items: rows.slice(200), cursor: null } : { items: rows.slice(0, 200), cursor: 'last' };
    },
  });
  t.after(() => closeServer(mock.server));
  const run = maxStalenessMs => runFoundryDomainProbe({
    name: 'freshness', url: mock.baseUrl, bearerToken: 'test-token',
    dataHealthChecks: { enabled: true, maxStalenessMs },
  }, {}, { now: () => new Date(clock) });

  const stale = await run(1000);
  assert.equal(stale.failureCode, 'data_health_stale');
  assert.equal(stale.maxStalenessObservedMs, 1400);
  assert.match(stale.error, /MDNCompanyHealthCheck1:stale_1400ms/);
  clock = start;
  const observed = await run();
  assert.equal(observed.ok, true);
  assert.equal(observed.maxStalenessObservedMs, 1400);
});

test('Independent Foundry reads overlap but failures and metrics follow configuration order', async t => {
  const release = Promise.withResolvers();
  const first = createServer(async (_req, res) => {
    await release.promise;
    res.writeHead(503);
    res.end(JSON.stringify({ metrics: { cpuPct: 11, custom: { first: 1, common: 1 } } }));
  });
  const firstPort = await listenEphemeral(first);
  t.after(() => { release.resolve(); return closeServer(first); });
  const second = await startMockFoundryGateway({
    health: { status: 'ok', metrics: { cpuPct: 22, custom: { second: 2, common: 2 } } },
    page() {
      // The second domain has consumed its strict health response before the first can finish.
      release.resolve();
      return { items: makeFreshChecks('PersonalLife', 1, new Date().toISOString(), { 0: { lastStatus: 'critical' } }) };
    },
  });
  t.after(() => closeServer(second.server));
  const foundry = [
    { name: 'MDNCompany', url: 'http://127.0.0.1:' + firstPort, timeoutMs: 1500 },
    { name: 'PersonalLife', url: second.baseUrl, bearerToken: 'test-token', dataHealthChecks: { enabled: true } },
  ];
  const result = await runConfiguredProbes({ healthProbes: { foundry } }, {});
  assert.equal(result.ok, false);
  assert.equal(result.blockedReason, 'health_probe_failed: MDNCompany:HTTP_503; PersonalLife:data_health_unhealthy');
  assert.deepEqual(Object.keys(result.checks), ['MDNCompany', 'PersonalLife']);
  assert.equal(result.metrics.errorRate, 1);
  assert.equal(result.metrics.cpuPct, 22);
  assert.deepEqual(result.metrics.custom, { first: 1, second: 2, common: 2 });
});

test('Foundry reads sharing an origin stay serial, including the data health page', async t => {
  const mock = await startMockFoundryGateway({
    health: { status: 'ok' },
    checks: makeFreshChecks('MDNCompany', 1, new Date().toISOString()),
  });
  t.after(() => closeServer(mock.server));
  const foundry = [mock.baseUrl, mock.baseUrl + '/'].map(url => ({
    url, bearerToken: 'test-token', dataHealthChecks: { enabled: true },
  }));
  const result = await runConfiguredProbes({ healthProbes: { foundry } }, {});
  assert.equal(result.ok, true, result.blockedReason);
  assert.deepEqual(mock.requests.map(r => r.method), ['GET', 'POST', 'GET', 'POST']);
});

test('A fast Foundry response must still be fresh when its peer completes', async t => {
  const start = Date.parse('2026-12-29T03:00:00Z');
  const fastRead = Promise.withResolvers();
  const health = { status: 'ok' };
  const checks = makeFreshChecks('MDNCompany', 1, new Date(start).toISOString());
  const fast = await startMockFoundryGateway({ health, checks });
  t.after(() => closeServer(fast.server));
  let clock = start;
  const slow = await startMockFoundryGateway({
    health,
    async page() {
      await fastRead.promise;
      clock += 1200;
      return { items: makeFreshChecks('PersonalLife', 1, new Date(clock).toISOString()) };
    },
  });
  t.after(() => { fastRead.resolve(); return closeServer(slow.server); });
  const foundry = [fast, slow].map(mock => ({
    url: mock.baseUrl, bearerToken: 'test-token', dataHealthChecks: { enabled: true, maxStalenessMs: 1000 },
  }));
  const result = await runConfiguredProbes({ healthProbes: { foundry } }, {}, () => {
    fastRead.resolve();
    return new Date(clock);
  });
  assert.equal(result.ok, false);
  assert.equal(result.checks.foundry_0.failureCode, 'data_health_stale');
  assert.equal(result.checks.foundry_0.maxStalenessObservedMs, 1200);
  assert.equal(result.checks.foundry_1.ok, true);
  assert.equal(result.lastVerifiedAt, null);
});

test('An evaluation that expires during metrics collection cannot renew the verified binding', async t => {
  let clock = Date.parse('2026-12-29T03:00:00Z');
  const mock = await startMockFoundryGateway({
    health: { status: 'ok' },
    checks: makeFreshChecks('MDNCompany', 1, new Date(clock).toISOString()),
  });
  t.after(() => closeServer(mock.server));
  const metrics = createServer((_req, res) => {
    clock += 1200;
    res.end(JSON.stringify({ cpuPct: 16 }));
  });
  const port = await listenEphemeral(metrics);
  t.after(() => closeServer(metrics));
  const foundry = [{
    url: mock.baseUrl, bearerToken: 'test-token', dataHealthChecks: { enabled: true, maxStalenessMs: 1000 },
  }];
  const result = await runConfiguredProbes({
    healthProbes: { foundry }, metricsUrl: 'http://127.0.0.1:' + port,
  }, {}, () => new Date(clock));
  assert.equal(result.ok, false);
  assert.equal(result.checks.foundry_0.failureCode, 'data_health_stale');
  assert.equal(result.checks._binding, undefined);
  assert.equal(result.lastVerifiedAt, null);
  assert.equal(result.metrics.errorRate, 1);
  assert.equal(result.metrics.cpuPct, 16);
});
