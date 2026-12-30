import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { isAllowedCompanyRuntimeFilePath } from '../adapters/foundry/mdn-company-rollout.mjs';
import { buildFleetReport } from '../fleet-report.mjs';
import { FleetRegistry } from '../fleet.mjs';
import { createApolloHubServer } from '../hub.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';
import {
  preparedRecoveryHold,
  preparedUnlockFence,
  preparedVerifiedHold,
  recoveryFingerprint,
} from '../prepared-recovery.mjs';
import {
  assertProductionSpokeConfigReady,
  buildFoundrySpokeConfig,
} from '../scripts/cutover-local-hub-to-pg.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import {
  recoverPreparedOnce,
  reconcileOnce,
  runConfiguredProbes,
  runFoundryDomainProbe,
  unlockPreparedOnce,
} from '../spoke.mjs';

const sha = (input) => createHash('sha256').update(input).digest('hex');

const warningRule = Object.freeze({
  ontology: 'MDNCompany',
  id: 'bf653f92-5385-4a84-9d19-cf9ac540d40f',
  name: 'freshness-comm-intake-pipeline',
  kind: 'freshness',
  lastReasonCode: 'STALE_DATA',
  target: { kind: 'pipeline', pipelineId: 'ca743d39-4db8-42da-9bc1-2a11b2d184cb' },
});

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

function makeFreshChecks(ontology, count, evaluatedAtIso, overrides = {}) {
  return Array.from({ length: count }, (_, idx) => ({
    id: overrides[idx]?.id ?? `${ontology.toLowerCase()}-check-${idx + 1}`,
    name: overrides[idx]?.name ?? `${ontology}HealthCheck${idx + 1}`,
    kind: overrides[idx]?.kind ?? 'freshness',
    ontology,
    enabled: true,
    lastStatus: overrides[idx]?.lastStatus ?? 'healthy',
    lastReasonCode: overrides[idx]?.lastReasonCode ?? 'OK',
    target: overrides[idx]?.target ?? { kind: 'pipeline', pipelineId: `pipe-${idx + 1}` },
    lastEvaluatedAt:
      overrides[idx] && Object.prototype.hasOwnProperty.call(overrides[idx], 'lastEvaluatedAt')
        ? overrides[idx].lastEvaluatedAt
        : evaluatedAtIso,
  }));
}

async function startMockFoundryGateway(stateRef) {
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    if (req.method === 'GET' && req.url === '/health?strict=1') {
      res.writeHead(stateRef.healthStatusCode ?? 200, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(stateRef.health));
      return;
    }
    if (req.method === 'POST' && req.url === '/ontology/services/list_data_health_checks') {
      if (stateRef.expectedToken && req.headers.authorization !== `Bearer ${stateRef.expectedToken}`) {
        res.writeHead(401, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      res.writeHead(stateRef.dataHealthStatusCode ?? 200, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(stateRef.payload ?? { items: stateRef.checks, cursor: null }));
      return;
    }
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'not_found' }));
  });
  const port = await listenEphemeral(server);
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

test('[P0-1 / Item 3A] Foundry dataHealthChecks.allowedDegradedChecks: pinned MDNCompany freshness STALE_DATA degrades cleanly while unpinned/PersonalLife/hard/build/evaluator failures stay unhealthy', async (t) => {
  const workDir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p01-degrade-')));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));

  const fixedNowIso = '2026-12-30T03:00:00.000Z';
  const freshEvalIso = '2026-12-30T02:58:00.000Z';
  const nowFn = () => new Date(fixedNowIso);

  const companyToken = 'tok-company-degrade-test';
  const personalToken = 'tok-personal-degrade-test';
  const companyTokenFile = join(workDir, 'company.token');
  const personalTokenFile = join(workDir, 'personal.token');
  writeFileSync(companyTokenFile, `${companyToken}\n`, { mode: 0o600 });
  writeFileSync(personalTokenFile, `${personalToken}\n`, { mode: 0o600 });

  const engineCore = sha('engine-core-90aaa7a');
  const companyRel = sha('company-rel-1');
  const companyDef = sha('company-def-1');
  const companyImpl = sha('company-impl-1');
  const companyCand = sha('company-cand-1');
  const personalRel = sha('personal-rel-1');
  const personalDef = sha('personal-def-1');
  const personalImpl = sha('personal-impl-1');
  const personalCand = sha('personal-cand-1');

  const companyState = {
    expectedToken: companyToken,
    health: {
      status: 'ok',
      backend: 'postgres',
      foundryVersion: '0.20.2',
      engineCoreDigest: engineCore,
      ontologyRelease: companyRel,
      definitionDigest: companyDef,
      implementationDigest: companyImpl,
      activeCandidateDigest: companyCand,
      extraSolutionsParity: { ok: true, count: 0, driftedCount: 0, driftedOntologies: [] },
    },
    checks: makeFreshChecks('MDNCompany', 15, freshEvalIso, {
      0: {
        ...warningRule,
        lastStatus: 'critical',
        lastReasonCode: 'STALE_DATA',
      },
    }),
  };
  const personalState = {
    expectedToken: personalToken,
    health: {
      status: 'ok',
      backend: 'postgres',
      foundryVersion: '0.20.2',
      engineCoreDigest: engineCore,
      ontologyRelease: personalRel,
      definitionDigest: personalDef,
      implementationDigest: personalImpl,
      activeCandidateDigest: personalCand,
    },
    checks: makeFreshChecks('PersonalLife', 8, freshEvalIso),
  };

  const companyMock = await startMockFoundryGateway(companyState);
  const personalMock = await startMockFoundryGateway(personalState);
  t.after(async () => {
    await closeServer(companyMock.server);
    await closeServer(personalMock.server);
  });

  // buildFoundrySpokeConfig defaults degradation to OFF on BOTH domains (no degradeOnReasonCodes, no allowedDegradedChecks)
  const cfg = buildFoundrySpokeConfig({
    useDefaultSiteConfig: false,
    companyUrl: companyMock.baseUrl,
    personalUrl: personalMock.baseUrl,
    companyTokenFile,
    personalTokenFile,
    foundryVersion: '0.20.2',
    engineCoreDigest: engineCore,
    companyExpectOntologyRelease: companyRel,
    companyDefinitionDigest: companyDef,
    companyImplementationDigest: companyImpl,
    companyActiveCandidateDigest: companyCand,
    personalExpectOntologyRelease: personalRel,
    personalDefinitionDigest: personalDef,
    personalImplementationDigest: personalImpl,
    personalActiveCandidateDigest: personalCand,
  });
  assert.equal(cfg.healthProbes.foundry[0].dataHealthChecks.degradeOnReasonCodes, undefined);
  assert.equal(cfg.healthProbes.foundry[1].dataHealthChecks.degradeOnReasonCodes, undefined);
  assert.equal(cfg.healthProbes.foundry[0].dataHealthChecks.allowedDegradedChecks, undefined);
  assert.equal(cfg.healthProbes.foundry[1].dataHealthChecks.allowedDegradedChecks, undefined);
  assert.equal(cfg.healthProbes.foundry[0].preferReceiptBindings, true);
  assert.equal(cfg.healthProbes.foundry[1].preferReceiptBindings, true);

  // Without pinned allowedDegradedChecks, even MDNCompany critical STALE_DATA fails closed!
  const archiveV1 = sha('workshop-archive-v1');
  const defaultClosedRes = await runConfiguredProbes(
    cfg,
    { archiveDigest: archiveV1, ontologyRelease: companyRel, lastVerifiedAt: null },
    nowFn,
  );
  assert.equal(defaultClosedRes.ok, false);
  assert.equal(defaultClosedRes.healthStatus, 'unhealthy');
  assert.equal(defaultClosedRes.checks.MDNCompany.failureCode, 'data_health_unhealthy');

  // Opting MDNCompany into exact pinned allowedDegradedChecks + PR #37 allowedWarning:
  cfg.healthProbes.foundry[0].dataHealthChecks.allowedWarning = warningRule;
  cfg.healthProbes.foundry[0].dataHealthChecks.allowedDegradedChecks = [warningRule];

  // 1. Pinned MDNCompany critical STALE_DATA -> degraded (ok: true, healthStatus: 'degraded', blockedReason: null, errorRate: 0)
  const degradedRes = await runConfiguredProbes(
    cfg,
    { archiveDigest: archiveV1, ontologyRelease: companyRel, lastVerifiedAt: null },
    nowFn,
  );
  assert.equal(degradedRes.ok, true);
  assert.equal(degradedRes.healthStatus, 'degraded');
  assert.equal(degradedRes.blockedReason, null);
  assert.equal(degradedRes.lastVerifiedAt, null);
  assert.equal(degradedRes.metrics.errorRate, 0);
  assert.equal(degradedRes.checks.MDNCompany.ok, true);
  assert.equal(degradedRes.checks.MDNCompany.degraded, true);
  assert.match(degradedRes.checks.MDNCompany.degradedReason, /^data_health_degraded: .*STALE_DATA/);
  assert.equal(degradedRes.checks.PersonalLife.ok, true);
  assert.equal(degradedRes.checks.PersonalLife.degraded, undefined);

  // 1b. PersonalLife expired critical STALE_DATA MUST fail closed (unhealthy) — no degradation allowed on PersonalLife!
  personalState.checks = makeFreshChecks('PersonalLife', 8, freshEvalIso, {
    0: {
      ontology: 'PersonalLife',
      id: 'personal-freshness-0',
      name: 'freshness-personal-billing',
      kind: 'freshness',
      target: { kind: 'pipeline', pipelineId: '22222222-2222-4333-8444-555555555555' },
      lastStatus: 'critical',
      lastReasonCode: 'STALE_DATA',
    },
  });
  const personalStaleFail = await runConfiguredProbes(
    cfg,
    { archiveDigest: archiveV1, ontologyRelease: companyRel, lastVerifiedAt: null },
    nowFn,
  );
  assert.equal(personalStaleFail.ok, false);
  assert.equal(personalStaleFail.healthStatus, 'unhealthy');
  assert.equal(personalStaleFail.checks.PersonalLife.failureCode, 'data_health_unhealthy');
  personalState.checks = makeFreshChecks('PersonalLife', 8, freshEvalIso);

  // Prior verified timestamp on the SAME (archiveDigest, ontologyRelease) is preserved, never fabricated on a new release
  const priorVerifiedIso = '2026-12-29T21:05:26.026Z';
  const preservedVerifiedRes = await runConfiguredProbes(
    cfg,
    {
      archiveDigest: archiveV1,
      ontologyRelease: companyRel,
      lastVerifiedAt: priorVerifiedIso,
      checks: { _binding: { verifiedAt: priorVerifiedIso, verifiedDigest: archiveV1, verifiedRelease: companyRel } },
    },
    nowFn,
  );
  assert.equal(preservedVerifiedRes.healthStatus, 'degraded');
  assert.equal(preservedVerifiedRes.lastVerifiedAt, priorVerifiedIso);

  const differentReleaseRes = await runConfiguredProbes(
    cfg,
    {
      archiveDigest: sha('workshop-archive-v2'),
      ontologyRelease: companyRel,
      lastVerifiedAt: priorVerifiedIso,
      checks: { _binding: { verifiedAt: priorVerifiedIso, verifiedDigest: archiveV1, verifiedRelease: companyRel } },
    },
    nowFn,
  );
  assert.equal(differentReleaseRes.healthStatus, 'degraded');
  assert.equal(differentReleaseRes.lastVerifiedAt, null);

  // 2. Backward compatibility with PR #37 allowedWarning: when comm-intake-pipeline is merely warning, probe is healthy!
  companyState.checks = makeFreshChecks('MDNCompany', 15, freshEvalIso, {
    0: {
      ...warningRule,
      lastStatus: 'warning',
      lastReasonCode: 'STALE_DATA',
    },
  });
  const allowedWarnRes = await runConfiguredProbes(cfg, { archiveDigest: archiveV1, ontologyRelease: companyRel }, nowFn);
  assert.equal(allowedWarnRes.ok, true);
  assert.equal(allowedWarnRes.healthStatus, 'healthy');
  assert.equal(allowedWarnRes.checks.MDNCompany.degraded, undefined);

  // 3. Another UNPINNED pipeline warning or critical with STALE_DATA MUST fail closed (NOT degrade)!
  for (const unpinnedStatus of ['warning', 'critical']) {
    companyState.checks = makeFreshChecks('MDNCompany', 15, freshEvalIso, {
      0: { ...warningRule, lastStatus: 'warning', lastReasonCode: 'STALE_DATA' },
      3: { lastStatus: unpinnedStatus, lastReasonCode: 'STALE_DATA' },
    });
    const unpinnedStaleFail = await runConfiguredProbes(cfg, { archiveDigest: archiveV1, ontologyRelease: companyRel }, nowFn);
    assert.equal(unpinnedStaleFail.ok, false);
    assert.equal(unpinnedStaleFail.healthStatus, 'unhealthy');
    assert.equal(unpinnedStaleFail.checks.MDNCompany.failureCode, 'data_health_unhealthy');
  }

  // 3b. Pipeline split / target.pipelineId or id/name drift on the pinned check MUST fail closed!
  for (const driftedField of [
    { target: { kind: 'pipeline', pipelineId: '99999999-2222-4333-8444-555555555555' } },
    { id: 'comm-check-split-v2' },
    { name: 'freshness-comm-intake-wechat-pipeline' },
    { kind: 'volume' },
  ]) {
    companyState.checks = makeFreshChecks('MDNCompany', 15, freshEvalIso, {
      0: { ...warningRule, ...driftedField, lastStatus: 'critical', lastReasonCode: 'STALE_DATA' },
    });
    const splitFail = await runConfiguredProbes(cfg, { archiveDigest: archiveV1, ontologyRelease: companyRel }, nowFn);
    assert.equal(splitFail.ok, false, `Expected fail-closed for drifted field ${JSON.stringify(driftedField)}`);
    assert.equal(splitFail.healthStatus, 'unhealthy');
    assert.equal(splitFail.checks.MDNCompany.failureCode, 'data_health_unhealthy');
  }

  // 4. Hard reason codes MUST STILL fail closed (ok: false, healthStatus: 'unhealthy') even on the pinned check ID
  for (const hardReasonCode of [
    'LAST_BUILD_FAILED',
    'STUCK_BUILD',
    'COLLECTOR_RECEIPT_INVALID',
    'EXPECTATION_FAILED',
    'QUARANTINE_THRESHOLD_EXCEEDED',
    'SCHEDULE_PAUSED',
    'NEVER_SYNCED',
    '',
  ]) {
    for (const status of ['critical', 'warning']) {
      companyState.checks = makeFreshChecks('MDNCompany', 15, freshEvalIso, {
        0: { ...warningRule, lastStatus: status, lastReasonCode: hardReasonCode },
      });
      const hardFail = await runConfiguredProbes(cfg, { archiveDigest: archiveV1, ontologyRelease: companyRel }, nowFn);
      assert.equal(hardFail.ok, false, `Expected ok=false for ${status}:${hardReasonCode}`);
      assert.equal(hardFail.healthStatus, 'unhealthy');
      assert.equal(hardFail.checks.MDNCompany.failureCode, 'data_health_unhealthy');
    }
  }

  // 5. counts.error > 0 MUST fail closed even if lastReasonCode === 'STALE_DATA' on the pinned check
  companyState.checks = makeFreshChecks('MDNCompany', 15, freshEvalIso, {
    0: { ...warningRule, lastStatus: 'error', lastReasonCode: 'STALE_DATA' },
  });
  const errStatusRes = await runConfiguredProbes(cfg, { archiveDigest: archiveV1, ontologyRelease: companyRel }, nowFn);
  assert.equal(errStatusRes.ok, false);
  assert.equal(errStatusRes.healthStatus, 'unhealthy');
  assert.equal(errStatusRes.checks.MDNCompany.failureCode, 'data_health_unhealthy');

  // 6. Evaluator staleness (lastEvaluatedAt stopped advancing > maxStalenessMs) MUST fail closed even when STALE_DATA
  companyState.checks = makeFreshChecks('MDNCompany', 15, freshEvalIso, {
    0: {
      ...warningRule,
      lastStatus: 'critical',
      lastReasonCode: 'STALE_DATA',
      lastEvaluatedAt: '2026-12-30T02:00:00.000Z',
    },
  });
  const staleEvalRes = await runConfiguredProbes(cfg, { archiveDigest: archiveV1, ontologyRelease: companyRel }, nowFn);
  assert.equal(staleEvalRes.ok, false);
  assert.equal(staleEvalRes.healthStatus, 'unhealthy');
  assert.equal(staleEvalRes.checks.MDNCompany.failureCode, 'data_health_stale');

  // 7. Unpinned degradeOnReasonCodes (even ['STALE_DATA']) and malformed allowedDegradedChecks fail closed in BOTH
  //    runFoundryDomainProbe AND assertProductionSpokeConfigReady!
  companyState.checks = makeFreshChecks('MDNCompany', 15, freshEvalIso);
  for (const badDhOverride of [
    { degradeOnReasonCodes: ['STALE_DATA'] },
    { degradeOnReasonCodes: [] },
    { allowedDegradedChecks: [{ ...warningRule, lastReasonCode: 'STUCK_BUILD' }] },
    { allowedDegradedChecks: [{ ...warningRule, lastReasonCode: 'LAST_BUILD_FAILED' }] },
    { allowedDegradedChecks: [{ ...warningRule, lastReasonCode: 'COLLECTOR_RECEIPT_INVALID' }] },
    { allowedDegradedChecks: [{ ...warningRule, lastReasonCode: 'EXPECTATION_FAILED' }] },
    { allowedDegradedChecks: [{ ...warningRule, lastReasonCode: 'SCHEDULE_PAUSED' }] },
    { allowedDegradedChecks: [{ ...warningRule, kind: 'volume' }] },
    { allowedDegradedChecks: [{ ...warningRule, target: { kind: 'dataset', pipelineId: 'x' } }] },
    { allowedDegradedChecks: [{ ...warningRule, id: '' }] },
  ]) {
    const badDegradeProbe = await runFoundryDomainProbe(
      {
        ...cfg.healthProbes.foundry[0],
        dataHealthChecks: { ...cfg.healthProbes.foundry[0].dataHealthChecks, ...badDhOverride },
      },
      {},
      { now: nowFn },
    );
    assert.equal(badDegradeProbe.ok, false, `Expected probe fail-closed for ${JSON.stringify(badDhOverride)}`);
    assert.equal(badDegradeProbe.failureCode, 'invalid_probe_config');
  }

  const dummyFiles = ['adapter', 'receipt.json', 'priv.pem', 'pub.pem'].map((f) => {
    const p = join(workDir, f);
    writeFileSync(p, 'x\n', { mode: 0o600 });
    return p;
  });
  const prodCfg = buildFoundrySpokeConfig({
    baseSpokeConfig: {
      ...cfg,
      adapter: dummyFiles[0],
      receiptFile: dummyFiles[1],
      privateKeyFile: dummyFiles[2],
      publisherPublicKeyFile: dummyFiles[3],
    },
  });
  assert.equal(assertProductionSpokeConfigReady(prodCfg), true);

  for (const [domainIdx, badOverride] of [
    [0, { degradeOnReasonCodes: ['STALE_DATA'] }],
    [1, { degradeOnReasonCodes: ['STALE_DATA'] }],
    [1, { allowedDegradedChecks: [{ ...warningRule, ontology: 'PersonalLife' }] }],
    [1, { allowedDegradedChecks: [] }],
    [0, { allowedDegradedChecks: [{ ...warningRule, lastReasonCode: 'STUCK_BUILD' }] }],
    [0, { allowedDegradedChecks: [{ ...warningRule, lastReasonCode: 'LAST_BUILD_FAILED' }] }],
    [0, { allowedDegradedChecks: [{ ...warningRule, lastReasonCode: 'COLLECTOR_RECEIPT_INVALID' }] }],
    [0, { allowedDegradedChecks: [{ ...warningRule, lastReasonCode: 'EXPECTATION_FAILED' }] }],
    [0, { allowedDegradedChecks: [{ ...warningRule, lastReasonCode: 'SCHEDULE_PAUSED' }] }],
    [0, { allowedDegradedChecks: [{ ...warningRule, kind: 'expectation' }] }],
    [0, { allowedDegradedChecks: [{ ...warningRule, target: { kind: 'pipeline', pipelineId: '' } }] }],
  ]) {
    const badProdCfg = structuredClone(prodCfg);
    Object.assign(badProdCfg.healthProbes.foundry[domainIdx].dataHealthChecks, badOverride);
    assert.throws(
      () => assertProductionSpokeConfigReady(badProdCfg),
      /dataHealthChecks|allowedDegradedChecks|degradeOnReasonCodes/,
      `Expected assertProductionSpokeConfigReady to reject domain[${domainIdx}] ${JSON.stringify(badOverride)}`,
    );
  }
});

test('[P0-1] Hub + Spoke E2E under STALE_DATA degraded health: permits apply_config, overlay, base rollout with dynamic receipt-bound pins, and safe rollback without circuit-breaker lock', async (t) => {
  const workDir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p01-e2e-')));
  let hub = null;
  t.after(async () => {
    if (hub) await hub.close();
    rmSync(workDir, { recursive: true, force: true });
  });

  let simulatedLagMs = 0;
  const fixedEvalNow = () => new Date(Date.now() + simulatedLagMs);
  const spokeKey = makeEd25519();
  const pubKey = makeEd25519();
  const opToken = 'op-tok-p01-e2e-1234567890';
  const artifactDir = join(workDir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });

  const companyToken = 'tok-co-e2e';
  const personalToken = 'tok-pe-e2e';
  const companyTokenFile = join(workDir, 'company.token');
  const personalTokenFile = join(workDir, 'personal.token');
  writeFileSync(companyTokenFile, `${companyToken}\n`, { mode: 0o600 });
  writeFileSync(personalTokenFile, `${personalToken}\n`, { mode: 0o600 });

  const pinsV1 = {
    engineCore: sha('engine-v1'),
    companyRel: sha('co-rel-v1'),
    companyDef: sha('co-def-v1'),
    companyImpl: sha('co-impl-v1'),
    companyCand: sha('co-cand-v1'),
    personalRel: sha('pe-rel-v1'),
    personalDef: sha('pe-def-v1'),
    personalImpl: sha('pe-impl-v1'),
    personalCand: sha('pe-cand-v1'),
  };
  const pinsV2 = {
    engineCore: sha('engine-v2'),
    companyRel: sha('co-rel-v2'),
    companyDef: sha('co-def-v2'),
    companyImpl: sha('co-impl-v2'),
    companyCand: sha('co-cand-v2'),
    personalRel: sha('pe-rel-v2'),
    personalDef: sha('pe-def-v2'),
    personalImpl: sha('pe-impl-v2'),
    personalCand: sha('pe-cand-v2'),
  };

  const companyState = {
    expectedToken: companyToken,
    health: {
      status: 'ok',
      backend: 'postgres',
      foundryVersion: '0.20.2',
      engineCoreDigest: pinsV1.engineCore,
      ontologyRelease: pinsV1.companyRel,
      definitionDigest: pinsV1.companyDef,
      implementationDigest: pinsV1.companyImpl,
      activeCandidateDigest: pinsV1.companyCand,
      extraSolutionsParity: { ok: true, count: 0, driftedCount: 0, driftedOntologies: [] },
    },
    get checks() {
      const evaluatedAt = fixedEvalNow().toISOString();
      simulatedLagMs += 100; // The response arrives after the evaluation, including post-apply probes.
      return makeFreshChecks('MDNCompany', 15, evaluatedAt, {
        0: { ...warningRule, lastStatus: 'critical', lastReasonCode: 'STALE_DATA' },
      });
    },
  };
  const personalState = {
    expectedToken: personalToken,
    health: {
      status: 'ok',
      backend: 'postgres',
      foundryVersion: '0.20.2',
      engineCoreDigest: pinsV1.engineCore,
      ontologyRelease: pinsV1.personalRel,
      definitionDigest: pinsV1.personalDef,
      implementationDigest: pinsV1.personalImpl,
      activeCandidateDigest: pinsV1.personalCand,
    },
    get checks() {
      return makeFreshChecks('PersonalLife', 8, new Date().toISOString());
    },
  };

  const companyMock = await startMockFoundryGateway(companyState);
  const personalMock = await startMockFoundryGateway(personalState);
  t.after(async () => {
    await closeServer(companyMock.server);
    await closeServer(personalMock.server);
  });

  hub = createApolloHubServer({
    dbPath: join(workDir, 'hub.sqlite'),
    artifactDir,
    operatorToken: opToken,
    requireSignature: true,
    publisherPublicKeys: { 'publisher-default': pubKey.pub },
  });
  const listened = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${listened.port}`;
  const hubApi = async (path, method = 'GET', body = undefined) => {
    const res = await fetch(`${hubUrl}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${opToken}`,
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    return { status: res.status, body: await res.json() };
  };

  const makeSignedTar = (name, meta) => {
    const stageDir = mkdtempSync(join(workDir, `tar-${name}-`));
    writeFileSync(join(stageDir, 'payload.json'), JSON.stringify({ name, ...meta }));
    const tarPath = join(artifactDir, `${name}.tmp.tar.gz`);
    execFileSync('tar', ['-czf', tarPath, '-C', stageDir, 'payload.json']);
    const digest = sha(readFileSync(tarPath));
    const finalPath = join(artifactDir, `${digest}.tar.gz`);
    writeFileSync(finalPath, readFileSync(tarPath));
    rmSync(tarPath, { force: true });
    const releaseMeta = {
      solution: meta.solution,
      solutionVersion: meta.solutionVersion,
      kind: meta.kind ?? 'solution',
      archiveDigest: digest,
      channel: 'release',
      migration: { mode: 'online', reversible: true },
    };
    const signatureEnvelope = signReleaseAttestation(releaseMeta, pubKey.priv, 'publisher-default');
    return { digest, releaseMeta, signatureEnvelope };
  };

  const v1Pkg = makeSignedTar('v1', { solution: 'mdn-company-workshop', solutionVersion: '0.10.8' });
  const v2Pkg = makeSignedTar('v2', { solution: 'mdn-company-workshop', solutionVersion: '0.10.9' });
  const v3FailPkg = makeSignedTar('v3-fail', { solution: 'mdn-company-workshop', solutionVersion: '0.10.10' });
  const ovPkg = makeSignedTar('ov1', { solution: 'mdn-company-overlay', solutionVersion: '1.0.0', kind: 'overlay' });

  for (const pkg of [v1Pkg, v2Pkg, v3FailPkg, ovPkg]) {
    const r = await hubApi('/api/v1/releases', 'POST', {
      ...pkg.releaseMeta,
      signatureEnvelope: pkg.signatureEnvelope,
    });
    assert.equal(r.status, 201);
  }

  const regInst = await hubApi('/api/v1/installations', 'POST', {
    installationId: 'mdn-company-local',
    customer: 'mdn-company',
    stage: 'production',
    channel: 'release',
    desiredSolution: 'mdn-company-workshop',
    desiredSolutionVersion: '0.10.8',
    desiredArchiveDigest: v1Pkg.digest,
    publicKeyPem: spokeKey.pub,
    autoPauseOnUnhealthy: true,
  });
  assert.equal(regInst.status, 201);

  // Adapter simulator: switches mock Foundry gateways between v1 and v2 pins (and fails on v3FailPkg!)
  const stateMarkerPath = join(workDir, 'adapter-mode.json');
  writeFileSync(
    stateMarkerPath,
    JSON.stringify({ v1Digest: v1Pkg.digest, v2Digest: v2Pkg.digest, v3Digest: v3FailPkg.digest, ovDigest: ovPkg.digest, pinsV1, pinsV2 }),
  );
  const gatewayControlServer = createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
    const p = body.version === 'v2' ? pinsV2 : pinsV1;
    Object.assign(companyState.health, {
      engineCoreDigest: p.engineCore,
      ontologyRelease: p.companyRel,
      definitionDigest: p.companyDef,
      implementationDigest: p.companyImpl,
      activeCandidateDigest: p.companyCand,
    });
    Object.assign(personalState.health, {
      engineCoreDigest: p.engineCore,
      ontologyRelease: p.personalRel,
      definitionDigest: p.personalDef,
      implementationDigest: p.personalImpl,
      activeCandidateDigest: p.personalCand,
    });
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  const ctlPort = await listenEphemeral(gatewayControlServer);
  t.after(() => closeServer(gatewayControlServer));

  const adapterPath = join(workDir, 'adapter.mjs');
  writeFileSync(
    adapterPath,
    `#!/usr/bin/env node
import { readFileSync } from 'node:fs';
const [op, target, digest] = process.argv.slice(2);
const ctx = JSON.parse(readFileSync(${JSON.stringify(stateMarkerPath)}, 'utf8'));
if (op === 'apply' && digest === ctx.v3Digest) {
  console.error('simulated_v3_apply_failure');
  process.exit(1);
}
if (op === 'apply' && (digest === ctx.v2Digest || digest === ctx.v1Digest)) {
  const isV2 = digest === ctx.v2Digest;
  const p = isV2 ? ctx.pinsV2 : ctx.pinsV1;
  await fetch('http://127.0.0.1:${ctlPort}', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ version: isV2 ? 'v2' : 'v1' }),
  });
  console.log(JSON.stringify({
    target,
    digest,
    status: 'applied',
    installation: {
      release: p.companyRel,
      definitionDigest: p.companyDef,
      runtimeId: p.companyImpl,
      active_candidate_digest: p.companyCand,
      foundry: { version: '0.20.2+git.' + (isV2 ? '2222222' : '1111111'), engineDigest: p.engineCore },
      domains: {
        MDNCompany: {
          foundryVersion: '0.20.2',
          ontologyRelease: p.companyRel,
          definitionDigest: p.companyDef,
          implementationDigest: p.companyImpl,
          engineCoreDigest: p.engineCore,
          activeCandidateDigest: p.companyCand,
        },
        PersonalLife: {
          foundryVersion: '0.20.2',
          ontologyRelease: p.personalRel,
          definitionDigest: p.personalDef,
          implementationDigest: p.personalImpl,
          engineCoreDigest: p.engineCore,
          activeCandidateDigest: p.personalCand,
        },
      },
    },
  }));
  process.exit(0);
}
if (op === 'apply' && digest === ctx.ovDigest) {
  console.log(JSON.stringify({
    target,
    digest,
    status: 'applied',
    installation: { overlayDigest: digest },
  }));
  process.exit(0);
}
console.log(JSON.stringify({ target, digest, status: 'ok' }));
`,
    { mode: 0o755 },
  );
  chmodSync(adapterPath, 0o755);

  const receiptFile = join(workDir, 'spoke-receipt.json');
  writeFileSync(
    receiptFile,
    JSON.stringify({
      solution: 'mdn-company-workshop',
      solutionVersion: '0.10.8',
      digest: v1Pkg.digest,
      release: pinsV1.companyRel,
      definitionDigest: pinsV1.companyDef,
      runtimeId: pinsV1.companyImpl,
      active_candidate_digest: pinsV1.companyCand,
      foundry: { version: '0.20.2+git.1111111', engineDigest: pinsV1.engineCore },
    }),
    { mode: 0o600 },
  );

  // Static spokeConfig stays pinned to V1 digests throughout the entire test!
  const spokeCfg = {
    ...buildFoundrySpokeConfig({
      useDefaultSiteConfig: false,
      hubUrl,
      installationId: 'mdn-company-local',
      customer: 'mdn-company',
      stage: 'production',
      solution: 'mdn-company-workshop',
      adapter: adapterPath,
      receiptFile,
      archiveCacheDir: join(workDir, 'cache'),
      companyUrl: companyMock.baseUrl,
      personalUrl: personalMock.baseUrl,
      companyTokenFile,
      personalTokenFile,
      foundryVersion: '0.20.2',
      engineCoreDigest: pinsV1.engineCore,
      companyExpectOntologyRelease: pinsV1.companyRel,
      companyDefinitionDigest: pinsV1.companyDef,
      companyImplementationDigest: pinsV1.companyImpl,
      companyActiveCandidateDigest: pinsV1.companyCand,
      personalExpectOntologyRelease: pinsV1.personalRel,
      personalDefinitionDigest: pinsV1.personalDef,
      personalImplementationDigest: pinsV1.personalImpl,
      personalActiveCandidateDigest: pinsV1.personalCand,
      companyAllowedDegradedChecks: [warningRule],
      rollbackOnFailure: true,
    }),
    configDir: join(workDir, 'spoke-etc'),
    secretsDir: join(workDir, 'spoke-secrets'),
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'publisher-default': pubKey.pub },
    requirePublisherSignature: true,
    now: fixedEvalNow,
  };
  spokeCfg.healthProbes.foundry[0].dataHealthChecks.allowedWarning = warningRule;

  // Step 1: Steady heartbeat while STALE_DATA critical -> degraded, drift='degraded', NOT paused, NOT blocked!
  const tick1 = await reconcileOnce(spokeCfg);
  assert.equal(tick1.action, 'noop');
  assert.equal(tick1.reason, 'in_sync');
  const st1 = (await hubApi('/api/v1/installations/mdn-company-local')).body;
  assert.equal(st1.healthStatus, 'degraded');
  assert.equal(st1.blockedReason, null);
  assert.equal(st1.drift, 'degraded');
  assert.equal(st1.paused, false);

  // Step 2: Config update (apply_config) MUST be permitted while healthStatus === 'degraded'
  const entRes = await hubApi('/api/v1/installations/mdn-company-local/entities', 'POST', {
    entityId: 'mdn-omcp-config',
    product: 'mdn-omcp',
    kind: 'solution',
    configOverrides: { logLevel: 'info', watermarkCacheTtlMs: 5000 },
  });
  assert.ok(entRes.status === 200 || entRes.status === 201);
  const tickCfg = await reconcileOnce(spokeCfg);
  assert.equal(tickCfg.action, 'applied_config');
  assert.equal(tickCfg.postReport.health.status, 'degraded');
  assert.ok(tickCfg.postReport.health.checks.MDNCompany.maxStalenessObservedMs >= 100);
  assert.equal(tickCfg.postReport.blockedReason, null);

  // Step 3: Overlay hot update MUST be permitted while healthStatus === 'degraded'
  const ovRes = await hubApi('/api/v1/installations/mdn-company-local/overlay', 'PUT', {
    overlayDigest: ovPkg.digest,
  });
  assert.equal(ovRes.status, 200);
  const tickOv = await reconcileOnce(spokeCfg);
  assert.equal(tickOv.action, 'applied');
  const stOv = (await hubApi('/api/v1/installations/mdn-company-local')).body;
  assert.equal(stOv.actual.overlayDigest, ovPkg.digest);
  assert.equal(stOv.healthStatus, 'degraded');
  assert.equal(stOv.blockedReason, null);
  assert.equal(stOv.paused, false);

  // Step 4: Base Solution upgrade (v1 -> v2) while STALE_DATA is critical AND spokeCfg still holds static v1 expect* pins!
  const setV2 = await hubApi('/api/v1/installations/mdn-company-local/desired', 'PUT', {
    desiredSolutionVersion: '0.10.9',
    desiredArchiveDigest: v2Pkg.digest,
  });
  assert.equal(setV2.status, 200);
  const tickV2 = await reconcileOnce(spokeCfg);
  assert.equal(tickV2.action, 'applied');
  const stV2 = (await hubApi('/api/v1/installations/mdn-company-local')).body;
  assert.equal(stV2.actual.solutionVersion, '0.10.9');
  assert.equal(stV2.actual.archiveDigest, v2Pkg.digest);
  assert.equal(stV2.actual.ontologyRelease, pinsV2.companyRel);
  assert.equal(stV2.healthStatus, 'degraded');
  assert.equal(stV2.blockedReason, null);
  assert.equal(stV2.paused, false);
  assert.equal(stV2.failedTargetDigest, null);

  // Subsequent steady tick reads receipt-updated v2 pins from spoke-receipt.json and stays converged!
  const tickV2Steady = await reconcileOnce(spokeCfg);
  assert.equal(tickV2Steady.action, 'noop');
  assert.equal(tickV2Steady.reason, 'in_sync');

  // Verify dynamic receipt pins are STILL strictly enforced (live drift from v2 receipt fails closed!)
  companyState.health.implementationDigest = sha('rogue-unapproved-runtime');
  const tickRogue = await reconcileOnce(spokeCfg);
  assert.equal(tickRogue.report.health.status, 'unhealthy');
  assert.match(tickRogue.report.blockedReason, /MDNCompany:implementation_digest_mismatch/);
  companyState.health.implementationDigest = pinsV2.companyImpl;
  await hubApi('/api/v1/installations/mdn-company-local/resume', 'POST', {});
  const tickRecoveredToDegraded = await reconcileOnce(spokeCfg);
  assert.equal(tickRecoveredToDegraded.report.health.status, 'degraded');
  assert.equal(tickRecoveredToDegraded.report.blockedReason, null);

  // Step 5: Failed v3 apply rolls back to v2; rollbackProbe sees STALE_DATA degraded (ok: true) -> auto_rolled_back, NEVER rollback_probe_failed!
  await hubApi('/api/v1/installations/mdn-company-local/desired', 'PUT', {
    desiredSolutionVersion: '0.10.10',
    desiredArchiveDigest: v3FailPkg.digest,
  });
  const tickV3Fail = await reconcileOnce(spokeCfg);
  assert.equal(tickV3Fail.action, 'rolled_back');
  const stAfterRollback = (await hubApi('/api/v1/installations/mdn-company-local')).body;
  assert.equal(stAfterRollback.actual.archiveDigest, v2Pkg.digest);
  assert.match(stAfterRollback.blockedReason, /^auto_rolled_back:/);
  assert.doesNotMatch(stAfterRollback.blockedReason, /^rollback_probe_failed:/);
});

async function runSteadyStateAuditSuite(reg, isAsync) {
  const call = (val) => (isAsync ? val : Promise.resolve(val));
  const sk = makeEd25519();
  const d1 = sha('audit-dedup-v1');
  const d2 = sha('audit-dedup-v2');

  await call(reg.registerRelease({ archiveDigest: d1, solution: 'workshop', solutionVersion: '1.0.0', channel: 'release' }));
  await call(reg.registerRelease({ archiveDigest: d2, solution: 'workshop', solutionVersion: '2.0.0', channel: 'release' }));
  await call(
    reg.registerInstallation({
      installationId: 'inst-audit-1',
      customer: 'mdn',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'workshop',
      desiredSolutionVersion: '1.0.0',
      desiredArchiveDigest: d1,
      publicKeyPem: sk.pub,
    }),
  );

  let tMs = Date.parse('2026-12-30T00:00:00.000Z');
  const ingest = async (overrides = {}) => {
    const rep = buildFleetReport({
      installationId: 'inst-audit-1',
      customer: 'mdn',
      stage: 'production',
      solution: 'workshop',
      solutionVersion: overrides.solutionVersion ?? '1.0.0',
      archiveDigest: overrides.archiveDigest ?? d1,
      components: overrides.components,
      entities: overrides.entities,
      healthStatus: overrides.healthStatus ?? 'healthy',
      blockedReason: overrides.blockedReason ?? null,
      checks: overrides.checks ?? {},
      reportedAt: new Date(tMs).toISOString(),
      lastVerifiedAt:
        overrides.lastVerifiedAt !== undefined
          ? overrides.lastVerifiedAt
          : ((overrides.healthStatus ?? 'healthy') === 'healthy' ? new Date(tMs).toISOString() : null),
      privateKeyPem: sk.priv,
    });
    return call(reg.ingestReport(rep, { requireSignature: true, nowMs: tMs }));
  };

  // 1. Initial healthy report -> audited immediately
  const r0 = await ingest({ healthStatus: 'healthy' });
  assert.equal(r0.auditRecorded, true);

  // 2. Steady healthy -> suppressed
  tMs += 30_000;
  assert.equal((await ingest({ healthStatus: 'healthy' })).auditRecorded, false);

  // 3. Transition healthy -> degraded (blockedReason: null) -> audited immediately!
  tMs += 30_000;
  const rDeg0 = await ingest({ healthStatus: 'degraded', blockedReason: null });
  assert.equal(rDeg0.auditRecorded, true);

  // 4. 40 steady degraded heartbeats every 30s (20 min < 1h checkpoint) -> ALL 40 suppressed!
  for (let i = 0; i < 40; i++) {
    tMs += 30_000;
    const r = await ingest({ healthStatus: 'degraded', blockedReason: null });
    assert.equal(r.auditRecorded, false, `Expected degraded steady tick #${i} suppressed`);
  }

  // 5. Advance past 1h checkpoint while still degraded -> emits 1 checkpoint report_ingested!
  tMs += 45 * 60_000;
  const rDegCp = await ingest({ healthStatus: 'degraded', blockedReason: null });
  assert.equal(rDegCp.auditRecorded, true);

  // 6. Transition degraded -> unhealthy -> audited immediately!
  tMs += 30_000;
  const rUnh0 = await ingest({
    healthStatus: 'unhealthy',
    blockedReason: 'health_probe_failed: MDNCompany:data_health_unhealthy',
  });
  assert.equal(rUnh0.auditRecorded, true);

  // 7. 40 steady unhealthy/blocked heartbeats every 30s -> ALL 40 suppressed!
  for (let i = 0; i < 40; i++) {
    tMs += 30_000;
    const r = await ingest({
      healthStatus: 'unhealthy',
      blockedReason: 'health_probe_failed: MDNCompany:data_health_unhealthy',
    });
    assert.equal(r.auditRecorded, false, `Expected unhealthy steady tick #${i} suppressed`);
  }

  // 8. Advance past 1h checkpoint while still unhealthy -> emits 1 checkpoint report_ingested!
  tMs += 45 * 60_000;
  const rUnhCp = await ingest({
    healthStatus: 'unhealthy',
    blockedReason: 'health_probe_failed: MDNCompany:data_health_unhealthy',
  });
  assert.equal(rUnhCp.auditRecorded, true);

  // 9. blockedReason change while still unhealthy -> audited immediately!
  tMs += 30_000;
  const rUnhDiffReason = await ingest({
    healthStatus: 'unhealthy',
    blockedReason: 'health_probe_failed: MDNCompany:HTTP_503',
  });
  assert.equal(rUnhDiffReason.auditRecorded, true);

  // 10. components change while still unhealthy -> audited immediately!
  tMs += 30_000;
  const rCompChange = await ingest({
    healthStatus: 'unhealthy',
    blockedReason: 'health_probe_failed: MDNCompany:HTTP_503',
    components: { 'mdn-foundry': { kind: 'engine', version: '0.20.2+git.90aaa7a' } },
  });
  assert.equal(rCompChange.auditRecorded, true);

  // 11. Transition unhealthy -> healthy -> audited immediately!
  tMs += 30_000;
  const rRec = await ingest({
    healthStatus: 'healthy',
    components: { 'mdn-foundry': { kind: 'engine', version: '0.20.2+git.90aaa7a' } },
  });
  assert.equal(rRec.auditRecorded, true);

  // 12. _rolloutInProgress false -> true and true -> false -> audited immediately!
  tMs += 30_000;
  const rRollStart = await ingest({
    healthStatus: 'healthy',
    components: { 'mdn-foundry': { kind: 'engine', version: '0.20.2+git.90aaa7a' } },
    checks: { _rolloutInProgress: { targetDigest: d2 } },
  });
  assert.equal(rRollStart.auditRecorded, true);

  tMs += 30_000;
  const rRollEnd = await ingest({
    healthStatus: 'healthy',
    solutionVersion: '2.0.0',
    archiveDigest: d2,
    components: { 'mdn-foundry': { kind: 'engine', version: '0.20.2+git.90aaa7a' } },
    checks: {},
  });
  assert.equal(rRollEnd.auditRecorded, true);

  // 13. Post-resume() retry failure (_resumeGeneration: 0 -> 1 with identical blockedReason & drift='blocked')
  // MUST emit report_ingested immediately so auto_paused reportId always exists in fleet_events!
  tMs += 30_000;
  const rFailGen0 = await ingest({
    healthStatus: 'degraded',
    solutionVersion: '1.0.0',
    archiveDigest: d1,
    blockedReason: 'auto_rolled_back: post_apply_probe_failed',
    checks: { _resumeGeneration: 0 },
  });
  assert.equal(rFailGen0.auditRecorded, true);

  // Steady retry tick still at _resumeGeneration: 0 -> suppressed
  tMs += 30_000;
  assert.equal(
    (await ingest({
      healthStatus: 'degraded',
      solutionVersion: '1.0.0',
      archiveDigest: d1,
      blockedReason: 'auto_rolled_back: post_apply_probe_failed',
      checks: { _resumeGeneration: 0 },
    })).auditRecorded,
    false,
  );

  // Operator calls resume() -> Spoke retries at _resumeGeneration: 1 and fails with IDENTICAL blockedReason -> MUST audit!
  await call(reg.resume('inst-audit-1', { actor: 'operator' }));
  tMs += 30_000;
  const rFailGen1 = await ingest({
    healthStatus: 'degraded',
    solutionVersion: '1.0.0',
    archiveDigest: d1,
    blockedReason: 'auto_rolled_back: post_apply_probe_failed',
    checks: { _resumeGeneration: 1 },
  });
  assert.equal(rFailGen1.auditRecorded, true);

  // 14. preparedRecovery / preparedUnlock / preparedUnlockAuditClosed transitions MUST emit report_ingested immediately!
  await call(reg.resume('inst-audit-1', { actor: 'operator' }));
  tMs += 30_000;
  const rPrepRec = await ingest({
    healthStatus: 'unhealthy',
    solutionVersion: '1.0.0',
    archiveDigest: d1,
    blockedReason: 'foundry_recovery_hold: prepared',
    checks: { _resumeGeneration: 2, preparedRecovery: { id: 'rec-1', applied: true } },
  });
  assert.equal(rPrepRec.auditRecorded, true);

  tMs += 30_000;
  const rPrepUnlock = await ingest({
    healthStatus: 'unhealthy',
    solutionVersion: '1.0.0',
    archiveDigest: d1,
    blockedReason: 'foundry_recovery_hold: prepared',
    checks: {
      _resumeGeneration: 2,
      preparedRecovery: { id: 'rec-1', applied: true },
      preparedUnlock: { id: 'unl-1', digest: d1 },
    },
  });
  assert.equal(rPrepUnlock.auditRecorded, true);

  tMs += 30_000;
  const rPrepClosed = await ingest({
    healthStatus: 'unhealthy',
    solutionVersion: '1.0.0',
    archiveDigest: d1,
    blockedReason: 'foundry_recovery_hold: prepared',
    checks: {
      _resumeGeneration: 2,
      preparedRecovery: { id: 'rec-1', applied: true },
      preparedUnlock: { id: 'unl-1', digest: d1 },
      preparedUnlockAuditClosed: sha('closed-approval'),
    },
  });
  assert.equal(rPrepClosed.auditRecorded, true);

  const events = await call(reg.listEvents({ installationId: 'inst-audit-1', limit: 100 }));
  const reportEvents = events.filter((e) => e.kind === 'report_ingested');
  assert.equal(reportEvents.length, 15);
  const checkpointEvents = reportEvents.filter((e) => e.detail?.checkpoint === true);
  assert.equal(checkpointEvents.length, 2);

  // Verify every auto_paused event's reportId exists in report_ingested events
  const ingestedIds = new Set(reportEvents.map((e) => e.detail?.id));
  for (const ev of events.filter((e) => e.kind === 'auto_paused')) {
    assert.ok(ingestedIds.has(ev.detail?.reportId), `auto_paused reportId ${ev.detail?.reportId} must be audited in report_ingested`);
  }

  // Every heartbeat is retained up to the cap, even when its audit event is suppressed.
  const installationId = 'inst-audit-1';
  reg.maxReportsPerInstallation = 3;
  for (const components of [
    { collector: { version: '2', active: true } },
    { collector: { active: true, version: '2' } },
    { collector: { version: '3' } },
    undefined,
  ]) {
    tMs += 1000;
    await ingest({ components });
  }
  const before = await reg.statusOne(installationId);
  assert.equal(before.components.collector.version, '3');
  assert.equal(before.components['mdn-foundry'].version, '0.20.2+git.90aaa7a');
  assert.equal(before.lastHeartbeatAt, new Date(tMs).toISOString());
  assert.deepEqual(await reg.pruneReports({ installationId, maxPerInstallation: 2, olderThanMs: 0 }), { deleted: 1 });
  assert.deepEqual(await reg.pruneReports({
    installationId, maxPerInstallation: 0, olderThanMs: 1000, nowMs: tMs,
  }), { deleted: 0 }, 'the cutoff timestamp is inclusive for retention');
  // An expired installation must still expose its latest report for drift and recovery.
  const expire = { installationId, maxPerInstallation: 0, olderThanMs: 1, nowMs: tMs + 5000 };
  assert.deepEqual(await reg.pruneReports(expire), { deleted: 1 });
  assert.deepEqual(await reg.pruneReports(expire), { deleted: 0 });
  assert.equal((await reg.statusOne(installationId)).lastHeartbeatAt, before.lastHeartbeatAt);

  const chain = await call(reg.verifyAuditChain({ full: true }));
  assert.equal(chain.valid, true);
}

test('[P1-3] SQLite FleetRegistry isSteadyStateUnchanged suppresses steady degraded/unhealthy/blocked heartbeats and audits all transitions + 1h checkpoints', async (t) => {
  const workDir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p13-sqlite-')));
  const reg = new FleetRegistry(join(workDir, 'fleet.sqlite'), {
    heartbeatAuditCheckpointMs: 3_600_000,
  });
  t.after(() => {
    reg.close();
    rmSync(workDir, { recursive: true, force: true });
  });
  await runSteadyStateAuditSuite(reg, false);
});

// This test creates and drops a schema. Only use a deliberately configured test database.
const testPgUrl = process.env.APOLLO_TEST_DATABASE_URL || process.env.APOLLO_TEST_PG_URL;

test(
  '[P1-3] PostgreSQL 17 PgFleetRegistry isSteadyStateUnchanged suppresses steady degraded/unhealthy/blocked heartbeats and audits all transitions + 1h checkpoints',
  { skip: !testPgUrl ? 'PostgreSQL 17 test URL not configured' : false },
  async () => {
    const schema = `apollo_test_w1_${process.pid}`;
    const pgMod = await import('pg');
    const Pool = pgMod.Pool ?? pgMod.default?.Pool;
    const adminPool = new Pool({ connectionString: testPgUrl, max: 1 });
    const reg = new PgFleetRegistry(testPgUrl, {
      schema,
      heartbeatAuditCheckpointMs: 3_600_000,
    });
    try {
      await reg.initialize();
      await runSteadyStateAuditSuite(reg, true);
    } finally {
      await reg.close().catch(() => {});
      try {
        await adminPool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
      } finally {
        await adminPool.end();
      }
    }
  },
);

test('[P0-1 / P0-5] Company runtime file path validator permits runtime/lib/*.mjs, runtime/sync/*.swift, and comm-intake-archive.required.json alongside runtime/sync/*.mjs', () => {
  assert.equal(isAllowedCompanyRuntimeFilePath('runtime/lib/atomic-store.mjs'), true);
  assert.equal(isAllowedCompanyRuntimeFilePath('runtime/lib/contact-routing-vault.mjs'), true);
  assert.equal(isAllowedCompanyRuntimeFilePath('runtime/sync/extract-pipeline-inputs.mjs'), true);
  assert.equal(isAllowedCompanyRuntimeFilePath('runtime/sync/comm-intake-archive.required.json'), true);
  assert.equal(isAllowedCompanyRuntimeFilePath('runtime/sync/wechat-ocr.swift'), true);
  assert.equal(isAllowedCompanyRuntimeFilePath('runtime/mcp-permissions-matrix.json'), true);
  assert.equal(isAllowedCompanyRuntimeFilePath('omcp/runtime/gateway.mjs'), true);
  assert.equal(isAllowedCompanyRuntimeFilePath('omcp/runtime/app-scopes.json'), true);
  assert.equal(isAllowedCompanyRuntimeFilePath('omcp/runtime/oauth21.mjs'), true);

  assert.equal(isAllowedCompanyRuntimeFilePath('runtime/sync/other-unapproved.json'), false);
  assert.equal(isAllowedCompanyRuntimeFilePath('runtime/lib/not-allowed.swift'), false);
  assert.equal(isAllowedCompanyRuntimeFilePath('runtime/lib/../evil.mjs'), false);
  assert.equal(isAllowedCompanyRuntimeFilePath('runtime/sync/..'), false);
  assert.equal(isAllowedCompanyRuntimeFilePath('runtime/lib/sub/nested.mjs'), false);
  assert.equal(isAllowedCompanyRuntimeFilePath('runtime/lib/script.sh'), false);
  assert.equal(isAllowedCompanyRuntimeFilePath('runtime/other/foo.mjs'), false);
  assert.equal(isAllowedCompanyRuntimeFilePath('/etc/passwd'), false);
});

test('[P1 Review Regressions] preferReceiptBindings handles live startup without domains, real mdn-company-rollout.mjs receipts (online, offline, rollback) preserving sibling PersonalLife pins, and corrupted receipt fail-closed safety', async (t) => {
  const workDir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p1-review-reg-')));
  let hub = null;
  t.after(async () => {
    if (hub) await hub.close();
    rmSync(workDir, { recursive: true, force: true });
  });

  const spokeKey = makeEd25519();
  const pubKey = makeEd25519();
  const opToken = 'op-tok-p1-review-regressions';
  const artifactDir = join(workDir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });

  const companyToken = 'tok-co-review';
  const personalToken = 'tok-pe-review';
  const companyTokenFile = join(workDir, 'company.token');
  const personalTokenFile = join(workDir, 'personal.token');
  writeFileSync(companyTokenFile, `${companyToken}\n`, { mode: 0o600 });
  writeFileSync(personalTokenFile, `${personalToken}\n`, { mode: 0o600 });

  const engineCore = sha('shared-engine-core-review');
  const coV0 = { rel: sha('co-rel-0'), def: sha('co-def-0'), impl: sha('co-impl-0'), cand: sha('co-cand-0') };
  const peV0 = { rel: sha('pe-rel-0'), def: sha('pe-def-0'), impl: sha('pe-impl-0'), cand: sha('pe-cand-0') };
  const coV1 = { rel: sha('co-rel-1'), def: sha('co-def-1'), impl: sha('co-impl-1'), cand: sha('co-cand-1') };
  const peV1 = { rel: sha('pe-rel-1'), def: sha('pe-def-1'), impl: sha('pe-impl-1'), cand: sha('pe-cand-1') };
  const coV2 = { rel: sha('co-rel-2'), def: sha('co-def-2'), impl: sha('co-impl-2'), cand: sha('co-cand-2') };
  const coV3 = { rel: sha('co-rel-3'), def: sha('co-def-3'), impl: sha('co-impl-3'), cand: sha('co-cand-3') };

  const companyState = {
    expectedToken: companyToken,
    healthStatusCode: 200,
    health: {
      status: 'ok',
      backend: 'postgres',
      foundryVersion: '0.20.2',
      engineCoreDigest: engineCore,
      ontologyRelease: coV1.rel,
      definitionDigest: coV1.def,
      implementationDigest: coV1.impl,
      activeCandidateDigest: coV1.cand,
      extraSolutionsParity: { ok: true, count: 0, driftedCount: 0, driftedOntologies: [] },
    },
    get checks() {
      return makeFreshChecks('MDNCompany', 15, new Date().toISOString());
    },
  };
  const personalState = {
    expectedToken: personalToken,
    health: {
      status: 'ok',
      backend: 'postgres',
      foundryVersion: '0.20.2',
      engineCoreDigest: engineCore,
      ontologyRelease: peV1.rel,
      definitionDigest: peV1.def,
      implementationDigest: peV1.impl,
      activeCandidateDigest: peV1.cand,
    },
    get checks() {
      return makeFreshChecks('PersonalLife', 8, new Date().toISOString());
    },
  };

  const companyMock = await startMockFoundryGateway(companyState);
  const personalMock = await startMockFoundryGateway(personalState);
  t.after(async () => {
    await closeServer(companyMock.server);
    await closeServer(personalMock.server);
  });

  // --- Regression 2: Corrupted receipt values ("   ", false, 0, {}, []) NEVER disable 64-hex expect* pin checks! ---
  const strictCoProbe = {
    name: 'MDNCompany',
    url: companyMock.baseUrl,
    tokenFile: companyTokenFile,
    expectBackend: 'postgres',
    expectFoundryVersion: '0.20.2',
    expectOntologyRelease: coV1.rel,
    expectDefinitionDigest: coV1.def,
    expectImplementationDigest: coV1.impl,
    expectEngineCoreDigest: engineCore,
    expectActiveCandidateDigest: coV1.cand,
    preferReceiptBindings: true,
  };
  for (const corruptVal of ['   ', '', false, 0, {}, [], null]) {
    const corruptedState = {
      foundryVersion: corruptVal,
      foundryEngineDigest: corruptVal,
      ontologyRelease: corruptVal,
      definitionDigest: corruptVal,
      implementationDigest: corruptVal,
      foundryCandidateDigest: corruptVal,
      active_candidate_digest: corruptVal,
      domains: {
        MDNCompany: {
          foundryVersion: corruptVal,
          ontologyRelease: corruptVal,
          definitionDigest: corruptVal,
          implementationDigest: corruptVal,
          engineCoreDigest: corruptVal,
          activeCandidateDigest: corruptVal,
        },
      },
    };
    // Matching live gateway still passes via configuredVal fallback
    const okRes = await runFoundryDomainProbe(strictCoProbe, corruptedState);
    assert.equal(okRes.ok, true, `Expected fallback to configured pins for corruptVal=${JSON.stringify(corruptVal)}`);

    // Mismatched live gateway MUST FAIL CLOSED (proving configured 64-hex pins were NOT bypassed!)
    companyState.health.ontologyRelease = sha('tampered-live-release');
    const mismatchRel = await runFoundryDomainProbe(strictCoProbe, corruptedState);
    assert.equal(mismatchRel.ok, false);
    assert.equal(mismatchRel.failureCode, 'ontology_release_mismatch');
    companyState.health.ontologyRelease = coV1.rel;

    companyState.health.activeCandidateDigest = sha('tampered-live-cand');
    const mismatchCand = await runFoundryDomainProbe(strictCoProbe, corruptedState);
    assert.equal(mismatchCand.ok, false);
    assert.equal(mismatchCand.failureCode, 'active_candidate_digest_mismatch');
    companyState.health.activeCandidateDigest = coV1.cand;
  }

  // Malformed expect* values directly in probe config MUST fail closed instead of silently skipping verification!
  for (const [badField, expectedCode] of [
    ['expectOntologyRelease', 'invalid_expect_ontology_release'],
    ['expectDefinitionDigest', 'invalid_expect_definition_digest'],
    ['expectImplementationDigest', 'invalid_expect_implementation_digest'],
    ['expectEngineCoreDigest', 'invalid_expect_engine_core_digest'],
    ['expectActiveCandidateDigest', 'invalid_expect_active_candidate_digest'],
    ['expectFoundryVersion', 'invalid_expect_foundry_version'],
    ['expectBackend', 'invalid_expect_backend'],
  ]) {
    for (const badConfigVal of ['   ', 0, {}, []]) {
      const badRes = await runFoundryDomainProbe({ ...strictCoProbe, [badField]: badConfigVal }, {});
      assert.equal(badRes.ok, false, `Expected fail-closed for ${badField}=${JSON.stringify(badConfigVal)}`);
      assert.equal(badRes.failureCode, expectedCode);
    }
  }

  // --- Regression 1A: Live startup case — spoke-receipt.json has NO `domains` object, only top-level MDNCompany fields,
  //     while PersonalLife has distinct expect* pins in spoke-config.json and preferReceiptBindings: true! ---
  const liveStartupCfg = buildFoundrySpokeConfig({
    useDefaultSiteConfig: false,
    companyUrl: companyMock.baseUrl,
    personalUrl: personalMock.baseUrl,
    companyTokenFile,
    personalTokenFile,
    foundryVersion: '0.20.2',
    engineCoreDigest: engineCore,
    companyExpectOntologyRelease: coV1.rel,
    companyDefinitionDigest: coV1.def,
    companyImplementationDigest: coV1.impl,
    companyActiveCandidateDigest: coV1.cand,
    personalExpectOntologyRelease: peV1.rel,
    personalDefinitionDigest: peV1.def,
    personalImplementationDigest: peV1.impl,
    personalActiveCandidateDigest: peV1.cand,
  });
  const liveStartupReceiptFile = join(workDir, 'live-startup-receipt.json');
  writeFileSync(
    liveStartupReceiptFile,
    JSON.stringify({
      solution: 'mdn-company-workshop',
      solutionVersion: '0.10.8',
      digest: sha('startup-v1'),
      release: coV1.rel,
      definitionDigest: coV1.def,
      resident: { version: '0.10.8', release: coV1.rel, definitionDigest: coV1.def, runtimeId: coV1.impl },
      workshop: { id: 'b61bd48b-f2b8-4ed1-a605-63e06f70aa4c', version: '0.10.8', release: coV1.rel, bundleDigest: coV1.cand },
      foundry: { version: '0.20.2+git.90aaa7a', engineDigest: engineCore },
    }),
    { mode: 0o600 },
  );
  const { readLocalState } = await import('../spoke.mjs');
  const startupState = readLocalState({ ...liveStartupCfg, receiptFile: liveStartupReceiptFile });
  assert.equal(startupState.implementationDigest, coV1.impl);
  assert.equal(startupState.foundryCandidateDigest, coV1.cand);
  assert.equal(startupState.domains, null);
  const startupProbes = await runConfiguredProbes(liveStartupCfg, startupState);
  assert.equal(startupProbes.ok, true, JSON.stringify(startupProbes));
  assert.equal(startupProbes.healthStatus, 'healthy');

  // --- Regression 1A-bis: Exact live-host aligned split receipt shape ---
  // spoke-receipt.json has `release: coV1.rel`, `resident: { release: coV1.rel, runtimeId: coV1.impl }`,
  // `alignment: { bundleDigest: DRAFT_ALIGN }` (draft lineage bundle NEVER served by /health?strict=1),
  // `workshop: { version: '0.8.4', release: coV0.rel, bundleDigest: coV0.cand }` (`coV0.rel !== coV1.rel`),
  // NO `domains`, and NO `active_candidate_digest`, while spoke-config.json pins `expectActiveCandidateDigest: coV1.cand`.
  const draftAlignBundle = sha('draft-alignment-lineage-bundle-never-served');
  const liveSplitReceiptFile = join(workDir, 'live-split-receipt.json');
  writeFileSync(
    liveSplitReceiptFile,
    JSON.stringify({
      solution: 'mdn-company-workshop',
      solutionVersion: '0.10.8',
      digest: sha('startup-split-v1'),
      release: coV1.rel,
      definitionDigest: coV1.def,
      runtimeId: coV1.impl,
      resident: { version: '0.10.8', release: coV1.rel, definitionDigest: coV1.def, runtimeId: coV1.impl },
      alignment: {
        owner: 'sonic',
        version: '0.10.8',
        ontology: 'MDNCompany',
        runtimeId: coV1.impl,
        ontologyRelease: coV1.rel,
        originalRelease: coV0.rel,
        definitionDigest: coV1.def,
        bundleDigest: draftAlignBundle,
        originalBundleDigest: coV0.cand,
      },
      workshop: { id: 'b61bd48b-f2b8-4ed1-a605-63e06f70aa4c', version: '0.8.4', release: coV0.rel, bundleDigest: coV0.cand },
      foundry: { version: '0.20.2+git.90aaa7a', engineDigest: engineCore },
    }),
    { mode: 0o600 },
  );
  const splitStartupState = readLocalState({ ...liveStartupCfg, receiptFile: liveSplitReceiptFile });
  assert.equal(splitStartupState.ontologyRelease, coV1.rel);
  assert.equal(splitStartupState.implementationDigest, coV1.impl);
  // MUST be null (ignoring both draft alignment.bundleDigest and mismatched workshop.bundleDigest)!
  assert.equal(splitStartupState.foundryCandidateDigest, null);
  const splitStartupProbes = await runConfiguredProbes(liveStartupCfg, splitStartupState);
  assert.equal(splitStartupProbes.ok, true, JSON.stringify(splitStartupProbes));
  assert.equal(splitStartupProbes.healthStatus, 'healthy');
  assert.equal(splitStartupProbes.checks.MDNCompany.activeCandidateDigest, coV1.cand);

  // --- Regression 1B: Post-engine-promotion (spoke-receipt.json has domains.{MDNCompany: V1, PersonalLife: V1},
  //     spoke-config.json still has older static V0 pins!), followed by REAL mdn-company-rollout.mjs upgrade (online, rollback, & offline)! ---
  hub = createApolloHubServer({
    dbPath: join(workDir, 'hub.sqlite'),
    artifactDir,
    operatorToken: opToken,
    requireSignature: true,
    publisherPublicKeys: { 'publisher-default': pubKey.pub },
  });
  const listened = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${listened.port}`;
  const hubApi = async (path, method = 'GET', body = undefined) => {
    const res = await fetch(`${hubUrl}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${opToken}`,
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    return { status: res.status, body: await res.json() };
  };

  const makeSignedTar = (name, version) => {
    const stageDir = mkdtempSync(join(workDir, `tar-${name}-`));
    writeFileSync(join(stageDir, 'payload.json'), JSON.stringify({ name, version }));
    const tarPath = join(artifactDir, `${name}.tmp.tar.gz`);
    execFileSync('tar', ['-czf', tarPath, '-C', stageDir, 'payload.json']);
    const digest = sha(readFileSync(tarPath));
    writeFileSync(join(artifactDir, `${digest}.tar.gz`), readFileSync(tarPath));
    rmSync(tarPath, { force: true });
    const releaseMeta = {
      solution: 'mdn-company-workshop',
      solutionVersion: version,
      kind: 'solution',
      archiveDigest: digest,
      channel: 'release',
      migration: { mode: 'online', reversible: true },
    };
    const signatureEnvelope = signReleaseAttestation(releaseMeta, pubKey.priv, 'publisher-default');
    return { digest, releaseMeta, signatureEnvelope };
  };

  const pkgV1 = makeSignedTar('real-v1', '0.10.8');
  const pkgV2 = makeSignedTar('real-v2', '0.10.9');
  const pkgV3BadProbe = makeSignedTar('real-v3-badprobe', '0.10.10');
  for (const pkg of [pkgV1, pkgV2, pkgV3BadProbe]) {
    assert.equal((await hubApi('/api/v1/releases', 'POST', { ...pkg.releaseMeta, signatureEnvelope: pkg.signatureEnvelope })).status, 201);
  }
  assert.equal(
    (await hubApi('/api/v1/installations', 'POST', {
      installationId: 'mdn-company-local',
      customer: 'mdn-company',
      stage: 'production',
      channel: 'release',
      desiredSolution: 'mdn-company-workshop',
      desiredSolutionVersion: '0.10.9',
      desiredArchiveDigest: pkgV2.digest,
      publicKeyPem: spokeKey.pub,
    })).status,
    201,
  );

  const ctlServer = createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const { ver } = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
    const p = ver === 'v3' ? coV3 : (ver === 'v2' ? coV2 : coV1);
    companyState.healthStatusCode = ver === 'v3' ? 503 : 200;
    Object.assign(companyState.health, {
      ontologyRelease: p.rel,
      definitionDigest: p.def,
      implementationDigest: p.impl,
      activeCandidateDigest: p.cand,
    });
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  const ctlPort = await listenEphemeral(ctlServer);
  t.after(() => closeServer(ctlServer));

  const realRolloutAdapter = join(workDir, 'real-company-adapter.mjs');
  const adapterCtxFile = join(workDir, 'real-adapter-ctx.json');
  writeFileSync(
    adapterCtxFile,
    JSON.stringify({ v1: pkgV1.digest, v2: pkgV2.digest, v3: pkgV3BadProbe.digest, coV1, coV2, coV3, draftAlignBundle }),
  );
  // Emits the EXACT aligned `adapters/foundry/mdn-company-rollout.mjs` receipt shape (NO installation.domains,
  // nested resident.runtimeId, draft `alignment.bundleDigest` from superseded parent, AND activated `workshop.bundleDigest` matching `release`)!
  writeFileSync(
    realRolloutAdapter,
    `#!/usr/bin/env node
import { readFileSync } from 'node:fs';
const [op, target, digest] = process.argv.slice(2);
const ctx = JSON.parse(readFileSync(${JSON.stringify(adapterCtxFile)}, 'utf8'));
const ver = digest === ctx.v3 ? 'v3' : (digest === ctx.v2 ? 'v2' : 'v1');
const p = ver === 'v3' ? ctx.coV3 : (ver === 'v2' ? ctx.coV2 : ctx.coV1);
const solVer = ver === 'v3' ? '0.10.10' : (ver === 'v2' ? '0.10.9' : '0.10.8');
if (op === 'apply') {
  await fetch('http://127.0.0.1:${ctlPort}', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ ver }),
  });
}
console.log(JSON.stringify({
  protocol: 'mdn-company-rollout-v1',
  target,
  digest,
  status: 'verified',
  installation: {
    release: p.rel,
    definitionDigest: p.def,
    anchorInstallationId: 'b61bd48b-f2b8-4ed1-a605-63e06f70aa4c',
    resident: { version: solVer, release: p.rel, definitionDigest: p.def, runtimeId: p.impl },
    alignment: { ontology: 'MDNCompany', ontologyRelease: p.rel, definitionDigest: p.def, runtimeId: p.impl, bundleDigest: ctx.draftAlignBundle },
    workshop: { id: 'b61bd48b-f2b8-4ed1-a605-63e06f70aa4c', version: solVer, release: p.rel, bundleDigest: p.cand },
  },
}));
`,
    { mode: 0o755 },
  );
  chmodSync(realRolloutAdapter, 0o755);

  const cacheDir = join(workDir, 'cache');
  mkdirSync(cacheDir, { recursive: true });
  writeFileSync(join(cacheDir, `${pkgV1.digest}.tar.gz`), readFileSync(join(artifactDir, `${pkgV1.digest}.tar.gz`)));

  const receiptFile = join(workDir, 'promoted-spoke-receipt.json');
  const desiredCacheFile = join(workDir, 'desired-cache.json');
  const seedPromotedV1Receipt = () => {
    writeFileSync(
      receiptFile,
      JSON.stringify({
        solution: 'mdn-company-workshop',
        solutionVersion: '0.10.8',
        digest: pkgV1.digest,
        release: coV1.rel,
        definitionDigest: coV1.def,
        runtimeId: coV1.impl,
        active_candidate_digest: coV1.cand,
        foundry: { version: '0.20.2+git.90aaa7a', engineDigest: engineCore },
        domains: {
          MDNCompany: {
            foundryVersion: '0.20.2',
            ontologyRelease: coV1.rel,
            definitionDigest: coV1.def,
            implementationDigest: coV1.impl,
            engineCoreDigest: engineCore,
            activeCandidateDigest: coV1.cand,
          },
          PersonalLife: {
            foundryVersion: '0.20.2',
            ontologyRelease: peV1.rel,
            definitionDigest: peV1.def,
            implementationDigest: peV1.impl,
            engineCoreDigest: engineCore,
            activeCandidateDigest: peV1.cand,
          },
        },
      }),
      { mode: 0o600 },
    );
  };
  seedPromotedV1Receipt();

  // Notice spoke-config.json holds OLDER V0 pins for BOTH domains (`coV0` and `peV0`), so BOTH domains rely on receipt bindings!
  const realSpokeCfg = {
    ...buildFoundrySpokeConfig({
      useDefaultSiteConfig: false,
      hubUrl,
      installationId: 'mdn-company-local',
      customer: 'mdn-company',
      stage: 'production',
      solution: 'mdn-company-workshop',
      adapter: realRolloutAdapter,
      receiptFile,
      archiveCacheDir: cacheDir,
      companyUrl: companyMock.baseUrl,
      personalUrl: personalMock.baseUrl,
      companyTokenFile,
      personalTokenFile,
      foundryVersion: '0.20.1',
      engineCoreDigest: sha('old-engine-v0'),
      companyExpectOntologyRelease: coV0.rel,
      companyDefinitionDigest: coV0.def,
      companyImplementationDigest: coV0.impl,
      companyActiveCandidateDigest: coV0.cand,
      personalExpectOntologyRelease: peV0.rel,
      personalDefinitionDigest: peV0.def,
      personalImplementationDigest: peV0.impl,
      personalActiveCandidateDigest: peV0.cand,
      rollbackOnFailure: true,
    }),
    desiredStateCacheFile: desiredCacheFile,
    offlineReconcile: true,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { 'publisher-default': pubKey.pub },
    requirePublisherSignature: true,
  };

  // (i) Online upgrade V1 -> V2 via mdn-company-rollout.mjs shape:
  const onlineApplyV2 = await reconcileOnce(realSpokeCfg);
  assert.equal(onlineApplyV2.action, 'applied', JSON.stringify(onlineApplyV2));
  const v2DesiredCacheBytes = readFileSync(desiredCacheFile);
  assert.equal(onlineApplyV2.postReport.health.status, 'healthy');
  assert.equal(onlineApplyV2.postReport.actual.active_candidate_digest, undefined);
  const persistedAfterV2 = JSON.parse(readFileSync(receiptFile, 'utf8'));
  assert.equal(persistedAfterV2.domains.MDNCompany.ontologyRelease, coV2.rel);
  assert.equal(persistedAfterV2.domains.MDNCompany.definitionDigest, coV2.def);
  assert.equal(persistedAfterV2.domains.MDNCompany.implementationDigest, coV2.impl);
  assert.equal(persistedAfterV2.domains.MDNCompany.activeCandidateDigest, coV2.cand);
  // PersonalLife domain entry MUST survive intact!
  assert.deepEqual(persistedAfterV2.domains.PersonalLife, {
    foundryVersion: '0.20.2',
    ontologyRelease: peV1.rel,
    definitionDigest: peV1.def,
    implementationDigest: peV1.impl,
    engineCoreDigest: engineCore,
    activeCandidateDigest: peV1.cand,
  });

  // Subsequent steady tick passes both probes cleanly!
  const steadyAfterV2 = await reconcileOnce(realSpokeCfg);
  assert.equal(steadyAfterV2.action, 'noop');
  assert.equal(steadyAfterV2.report.health.status, 'healthy');

  // (ii) Failed V3 upgrade (V3 applies, postProbe hits 503 -> auto-rolls back to V2 via mdn-company-rollout.mjs shape):
  // rollbackProbe MUST succeed using V2's nested receipt pins + preserved PersonalLife pins!
  await hubApi('/api/v1/installations/mdn-company-local/desired', 'PUT', {
    desiredSolutionVersion: '0.10.10',
    desiredArchiveDigest: pkgV3BadProbe.digest,
  });
  const rbFromV3 = await reconcileOnce(realSpokeCfg);
  assert.equal(rbFromV3.action, 'rolled_back', JSON.stringify(rbFromV3));
  const persistedAfterRb = JSON.parse(readFileSync(receiptFile, 'utf8'));
  assert.match(persistedAfterRb.blockedReason, /^auto_rolled_back:/);
  assert.equal(persistedAfterRb.domains.MDNCompany.ontologyRelease, coV2.rel);
  assert.equal(persistedAfterRb.domains.MDNCompany.implementationDigest, coV2.impl);
  assert.equal(persistedAfterRb.domains.MDNCompany.activeCandidateDigest, coV2.cand);
  assert.equal(persistedAfterRb.domains.PersonalLife.ontologyRelease, peV1.rel);

  // (iii) Offline reconcile V1 -> V2 when Hub is unreachable (using real cached signed V2 directive + cached V2 archive):
  await hub.close();
  hub = null;
  writeFileSync(desiredCacheFile, v2DesiredCacheBytes, { mode: 0o600 });

  // Reset live MDNCompany gateway & receipt back to V1 while Hub is offline, then run reconcileOnce -> offline_applied to V2!
  Object.assign(companyState.health, {
    ontologyRelease: coV1.rel,
    definitionDigest: coV1.def,
    implementationDigest: coV1.impl,
    activeCandidateDigest: coV1.cand,
  });
  seedPromotedV1Receipt();

  const offlineApplyV2 = await reconcileOnce(realSpokeCfg);
  assert.equal(offlineApplyV2.action, 'offline_applied', JSON.stringify(offlineApplyV2));
  const persistedOffline = JSON.parse(readFileSync(receiptFile, 'utf8'));
  assert.equal(persistedOffline.health.status, 'healthy');
  assert.equal(persistedOffline.domains.MDNCompany.ontologyRelease, coV2.rel);
  assert.equal(persistedOffline.domains.MDNCompany.implementationDigest, coV2.impl);
  assert.equal(persistedOffline.domains.MDNCompany.activeCandidateDigest, coV2.cand);
  assert.equal(persistedOffline.domains.PersonalLife.ontologyRelease, peV1.rel);
});

test('[Item 3B] preparedRecovery / preparedUnlock refuses degraded probes (null lastVerifiedAt), reports truthful degraded health, and unlocks only on healthy verified tick', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-prepared-degraded-')));
  let hub = null;
  t.after(async () => {
    if (hub) await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const publisher = makeEd25519();
  const spokeKey = makeEd25519();
  const adminToken = 'prep-admin-tok-123456';
  const approverToken = 'prep-approver-tok-123456';
  const confirmerToken = 'prep-confirmer-tok-123456';
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });

  hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    artifactDir,
    requireSignature: true,
    operatorToken: adminToken,
    publisherPublicKeys: { publisher: publisher.pub },
    principals: [
      { id: 'reviewer', role: 'approver', token: approverToken },
      { id: 'confirmer', role: 'approver', token: confirmerToken },
    ],
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;
  const call = async (path, method = 'GET', body = undefined, token = adminToken) => {
    const res = await fetch(`${hubUrl}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${token}`,
        ...(body !== undefined && !Buffer.isBuffer(body) ? { 'content-type': 'application/json' } : {}),
      },
      body: body === undefined ? undefined : (Buffer.isBuffer(body) ? body : JSON.stringify(body)),
    });
    return { status: res.status, data: await res.json() };
  };

  const coToken = 'tok-prep-foundry';
  const coTokenFile = join(dir, 'co.token');
  writeFileSync(coTokenFile, `${coToken}\n`, { mode: 0o600 });

  const oldDigest = sha('prep-old-archive');
  const baselineRelease = sha('prep-old-release');
  const candidateRelease = sha('prep-new-release');
  const candidateBundle = sha('prep-new-bundle');
  const defDigest = sha('prep-def');
  const implDigest = sha('prep-impl');
  const coreDigest = sha('prep-core');
  const anchorInstallationId = randomUUID();
  const preparedInstId = randomUUID();

  let staleDegraded = true;
  const companyState = {
    expectedToken: coToken,
    health: {
      status: 'ok',
      backend: 'postgres',
      foundryVersion: '0.20.2',
      engineCoreDigest: coreDigest,
      ontologyRelease: candidateRelease,
      definitionDigest: defDigest,
      implementationDigest: implDigest,
      activeCandidateDigest: candidateBundle,
    },
    get checks() {
      return makeFreshChecks(
        'MDNCompany',
        15,
        new Date().toISOString(),
        staleDegraded ? { 0: { ...warningRule, lastStatus: 'critical', lastReasonCode: 'STALE_DATA' } } : {},
      );
    },
  };
  const companyMock = await startMockFoundryGateway(companyState);
  t.after(() => closeServer(companyMock.server));

  const bytes = Buffer.from('prepared-signed-solution-bytes');
  const digest = sha(bytes);
  assert.equal((await call(`/api/v1/artifacts/${digest}`, 'PUT', bytes)).status, 201);
  const signatureEnvelope = signReleaseAttestation(
    {
      solution: 'mdn-company-workshop',
      solutionVersion: '0.10.9',
      archiveDigest: digest,
      channel: 'release',
      kind: 'solution',
      migration: { mode: 'maintenance', reversible: true },
    },
    publisher.priv,
    'publisher',
  );
  assert.equal((await call('/api/v1/releases', 'POST', { signatureEnvelope })).status, 201);

  const installationId = 'mdn-company-local';
  const customer = 'mdn-company';
  const stage = 'production';
  const target = 'mdn-company-local';
  assert.equal(
    (await call('/api/v1/installations', 'POST', {
      installationId,
      customer,
      stage,
      channel: 'release',
      desiredSolution: 'mdn-company-workshop',
      desiredSolutionVersion: '0.10.9',
      desiredArchiveDigest: digest,
      publicKeyPem: spokeKey.pub,
    })).status,
    201,
  );

  const checks = { foundryDiagnostics: { apply: { phase: 'apply', reason: 'FORGE_PROCESS_FAILED' } } };
  const receiptFile = join(dir, 'spoke-receipt.json');
  writeFileSync(
    receiptFile,
    JSON.stringify({
      solution: 'mdn-company-workshop',
      solutionVersion: '0.10.8',
      digest: oldDigest,
      release: baselineRelease,
      failedTargetDigest: digest,
      health: { status: 'unhealthy', checks },
      blockedReason: preparedRecoveryHold,
    }),
    { mode: 0o600 },
  );
  const heldBytes = readFileSync(receiptFile);
  const heldReport = buildFleetReport({
    installationId,
    stage,
    customer,
    solution: 'mdn-company-workshop',
    solutionVersion: '0.10.8',
    archiveDigest: oldDigest,
    ontologyRelease: baselineRelease,
    healthStatus: 'unhealthy',
    checks,
    blockedReason: preparedRecoveryHold,
    privateKeyPem: spokeKey.priv,
  });
  assert.equal((await call('/spoke/v1/heartbeat', 'POST', heldReport)).status, 200);

  const adapter = join(dir, 'prepared-adapter.mjs');
  const installationPayload = {
    anchorInstallationId,
    release: candidateRelease,
    resident: { version: '0.10.9', release: candidateRelease, definitionDigest: defDigest, runtimeId: implDigest },
    workshop: { id: preparedInstId, version: '0.10.9', release: candidateRelease, bundleDigest: candidateBundle },
  };
  writeFileSync(
    adapter,
    `#!/usr/bin/env node
const [, , op, target, digest] = process.argv;
console.log(JSON.stringify({
  protocol: 'mdn-company-rollout-v1',
  status: 'verified',
  target,
  digest,
  recovery: ${JSON.stringify({ installationId: preparedInstId, release: candidateRelease, bundleDigest: candidateBundle })},
  installation: ${JSON.stringify(installationPayload)},
}));
`,
    { mode: 0o700 },
  );

  const spokeConfig = {
    hubUrl,
    installationId,
    customer,
    stage,
    target,
    solution: 'mdn-company-workshop',
    receiptFile,
    adapter,
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { publisher: publisher.pub },
    requirePublisherSignature: true,
    healthProbes: {
      foundry: [
        {
          name: 'MDNCompany',
          url: companyMock.baseUrl,
          tokenFile: coTokenFile,
          expectBackend: 'postgres',
          expectFoundryVersion: '0.20.2',
          expectOntologyRelease: candidateRelease,
          expectDefinitionDigest: defDigest,
          expectImplementationDigest: implDigest,
          expectEngineCoreDigest: coreDigest,
          expectActiveCandidateDigest: candidateBundle,
          dataHealthChecks: {
            enabled: true,
            ontology: 'MDNCompany',
            expectCount: 15,
            allowWarning: false,
            maxStalenessMs: 900_000,
            allowedDegradedChecks: [warningRule],
          },
        },
      ],
    },
  };

  const forwardRequest = {
    requestId: randomUUID(),
    approvalName: 'Prepared forward under degraded check test',
    customer,
    stage,
    anchorInstallationId,
    installationId,
    target,
    digest,
    receiptSha256: sha(heldBytes),
    baselineRelease,
    prepared: { installationId: preparedInstId, release: candidateRelease, bundleDigest: candidateBundle },
    signatureSha256: recoveryFingerprint(signatureEnvelope),
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  };
  assert.equal(
    (await call(`/api/v1/installations/${installationId}/authorize-prepared-forward`, 'POST', forwardRequest, approverToken)).status,
    201,
  );
  const forwardReqFile = join(dir, 'forward-req.json');
  const approverTokFile = join(dir, 'approver.tok');
  writeFileSync(forwardReqFile, JSON.stringify(forwardRequest), { mode: 0o600 });
  writeFileSync(approverTokFile, approverToken, { mode: 0o600 });

  const recovered = await recoverPreparedOnce(spokeConfig, {
    requestFile: forwardReqFile,
    approvalTokenFile: approverTokFile,
    forward: true,
  });
  assert.equal(recovered.action, 'recovered_prepared');
  const postRecoverBytes = readFileSync(receiptFile);
  const postRecoverDoc = JSON.parse(postRecoverBytes.toString('utf8'));
  assert.equal(postRecoverDoc.lastVerifiedAt, null);
  assert.equal(postRecoverDoc.blockedReason, preparedVerifiedHold);

  const unlockRequest = {
    ...forwardRequest,
    requestId: randomUUID(),
    recoveryId: forwardRequest.requestId,
    receiptSha256: sha(postRecoverBytes),
    installationSha256: recoveryFingerprint(installationPayload),
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  };
  const unlockReqFile = join(dir, 'unlock-req.json');
  const confirmerTokFile = join(dir, 'confirmer.tok');
  writeFileSync(unlockReqFile, JSON.stringify(unlockRequest), { mode: 0o600 });
  writeFileSync(confirmerTokFile, confirmerToken, { mode: 0o600 });

  // 1. While probe is DEGRADED (`lastVerifiedAt === null`), unlockPreparedOnce MUST reject and write NO audit or null verifiedAt!
  staleDegraded = true;
  await assert.rejects(
    () => unlockPreparedOnce(spokeConfig, { requestFile: unlockReqFile, approvalTokenFile: confirmerTokFile }),
    /healthy/i,
  );
  const afterBlockedUnlockDoc = JSON.parse(readFileSync(receiptFile, 'utf8'));
  assert.equal(afterBlockedUnlockDoc.blockedReason, preparedVerifiedHold);
  assert.equal(afterBlockedUnlockDoc.preparedUnlockPending, undefined);
  assert.equal(existsSync(`${receiptFile}.prepared-unlock-${unlockRequest.requestId}.json`), false);

  // 2. When probe becomes HEALTHY, unlockPreparedOnce succeeds with a valid ISO verifiedAt!
  staleDegraded = false;
  const unlocked = await unlockPreparedOnce(spokeConfig, {
    requestFile: unlockReqFile,
    approvalTokenFile: confirmerTokFile,
  });
  assert.equal(unlocked.action, 'prepared_unlock_verified');
  const unlockAudit = JSON.parse(readFileSync(`${receiptFile}.prepared-unlock-${unlockRequest.requestId}.json`, 'utf8'));
  assert.equal(Number.isFinite(Date.parse(unlockAudit.verifiedAt)), true);

  // 3. Before & after Hub named resume, if probe drops back to DEGRADED during pollPreparedUnlock:
  //    - MUST report truthful health.status === 'degraded' (NOT coerced to 'healthy'!)
  //    - MUST stay fenced/blocked across ticks without Date.parse(null) corruption!
  staleDegraded = true;
  const degradedTick1 = await reconcileOnce(spokeConfig);
  assert.equal(degradedTick1.action, 'blocked');
  assert.equal(degradedTick1.report.health.status, 'degraded');
  assert.equal(degradedTick1.report.blockedReason, preparedUnlockFence);

  assert.equal(
    (await call(
      `/api/v1/installations/${installationId}/resume-prepared`,
      'POST',
      { requestId: unlockRequest.requestId },
      confirmerToken,
    )).status,
    201,
  );
  const degradedTick2 = await reconcileOnce(spokeConfig);
  assert.equal(degradedTick2.action, 'blocked');
  assert.equal(degradedTick2.report.health.status, 'degraded');
  assert.equal(degradedTick2.report.blockedReason, preparedUnlockFence);
  assert.equal(JSON.parse(readFileSync(receiptFile, 'utf8')).blockedReason, preparedUnlockFence);

  // 4. Once probe returns to HEALTHY with valid lastVerifiedAt, pollPreparedUnlock completes cleanly!
  staleDegraded = false;
  const healthyUnlockTick = await reconcileOnce(spokeConfig);
  assert.equal(healthyUnlockTick.action, 'noop');
  assert.equal(healthyUnlockTick.reason, 'in_sync');
  assert.equal(healthyUnlockTick.report.health.status, 'healthy');
  const finalReceipt = JSON.parse(readFileSync(receiptFile, 'utf8'));
  assert.equal(finalReceipt.blockedReason, null);
  assert.equal(finalReceipt.health.status, 'healthy');
  assert.equal(Number.isFinite(Date.parse(finalReceipt.lastVerifiedAt)), true);
});

test('[Item 4 & 5] recoverPreparedOnce refreshes MDNCompany receipt pins while preserving PersonalLife and clearing stale Evolve candidate digest, and preparedUnlock rejects non-string audit.verifiedAt', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-prepared-prefer-receipt-')));
  let hub = null;
  t.after(async () => {
    if (hub) await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const publisher = makeEd25519();
  const spokeKey = makeEd25519();
  const adminToken = 'prep4-admin-tok-123456';
  const approverToken = 'prep4-approver-tok-123456';
  const confirmerToken = 'prep4-confirmer-tok-123456';
  const artifactDir = join(dir, 'artifacts');
  mkdirSync(artifactDir, { recursive: true });

  hub = createApolloHubServer({
    dbPath: join(dir, 'hub.sqlite'),
    artifactDir,
    requireSignature: true,
    operatorToken: adminToken,
    publisherPublicKeys: { publisher: publisher.pub },
    principals: [
      { id: 'reviewer', role: 'approver', token: approverToken },
      { id: 'confirmer', role: 'approver', token: confirmerToken },
    ],
  });
  const { port } = await hub.start(0, '127.0.0.1');
  const hubUrl = `http://127.0.0.1:${port}`;
  const call = async (path, method = 'GET', body = undefined, token = adminToken) => {
    const res = await fetch(`${hubUrl}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${token}`,
        ...(body !== undefined && !Buffer.isBuffer(body) ? { 'content-type': 'application/json' } : {}),
      },
      body: body === undefined ? undefined : (Buffer.isBuffer(body) ? body : JSON.stringify(body)),
    });
    return { status: res.status, data: await res.json() };
  };

  const coToken = 'tok-prep4-co';
  const peToken = 'tok-prep4-pe';
  const coTokenFile = join(dir, 'co.token');
  const peTokenFile = join(dir, 'pe.token');
  writeFileSync(coTokenFile, `${coToken}\n`, { mode: 0o600 });
  writeFileSync(peTokenFile, `${peToken}\n`, { mode: 0o600 });

  const coreDigest = sha('prep4-shared-core');
  const oldCo = {
    digest: sha('prep4-old-co-archive'),
    rel: sha('prep4-old-co-rel'),
    def: sha('prep4-old-co-def'),
    impl: sha('prep4-old-co-impl'),
    cand: sha('prep4-old-co-cand'),
  };
  const newCo = {
    rel: sha('prep4-new-co-rel'),
    def: sha('prep4-new-co-def'),
    impl: sha('prep4-new-co-impl'),
    cand: sha('prep4-new-co-cand'),
  };
  const plPins = {
    rel: sha('prep4-pl-rel'),
    def: sha('prep4-pl-def'),
    impl: sha('prep4-pl-impl'),
    cand: sha('prep4-pl-cand'),
  };
  const cfgStalePl = {
    rel: sha('prep4-cfg-stale-pl-rel'),
    def: sha('prep4-cfg-stale-pl-def'),
    impl: sha('prep4-cfg-stale-pl-impl'),
    cand: sha('prep4-cfg-stale-pl-cand'),
  };

  const companyMock = await startMockFoundryGateway({
    expectedToken: coToken,
    health: {
      status: 'ok',
      backend: 'postgres',
      foundryVersion: '0.20.2',
      engineCoreDigest: coreDigest,
      ontologyRelease: newCo.rel,
      definitionDigest: newCo.def,
      implementationDigest: newCo.impl,
      activeCandidateDigest: newCo.cand,
      extraSolutionsParity: { ok: true, count: 0, driftedCount: 0, driftedOntologies: [] },
    },
    get checks() {
      return makeFreshChecks('MDNCompany', 15, new Date().toISOString());
    },
  });
  const personalMock = await startMockFoundryGateway({
    expectedToken: peToken,
    health: {
      status: 'ok',
      backend: 'postgres',
      foundryVersion: '0.20.2',
      engineCoreDigest: coreDigest,
      ontologyRelease: plPins.rel,
      definitionDigest: plPins.def,
      implementationDigest: plPins.impl,
      activeCandidateDigest: plPins.cand,
    },
    get checks() {
      return makeFreshChecks('PersonalLife', 8, new Date().toISOString());
    },
  });
  t.after(async () => {
    await closeServer(companyMock.server);
    await closeServer(personalMock.server);
  });

  const bytes = Buffer.from('prep4-new-solution-archive');
  const digest = sha(bytes);
  assert.equal((await call(`/api/v1/artifacts/${digest}`, 'PUT', bytes)).status, 201);
  const signatureEnvelope = signReleaseAttestation(
    {
      solution: 'mdn-company-workshop',
      solutionVersion: '0.10.9',
      archiveDigest: digest,
      channel: 'release',
      kind: 'solution',
      migration: { mode: 'maintenance', reversible: true },
    },
    publisher.priv,
    'publisher',
  );
  assert.equal((await call('/api/v1/releases', 'POST', { signatureEnvelope })).status, 201);

  const installationId = 'mdn-company-local';
  const customer = 'mdn-company';
  const stage = 'production';
  const target = 'mdn-company-local';
  assert.equal(
    (await call('/api/v1/installations', 'POST', {
      installationId,
      customer,
      stage,
      channel: 'release',
      desiredSolution: 'mdn-company-workshop',
      desiredSolutionVersion: '0.10.9',
      desiredArchiveDigest: digest,
      publicKeyPem: spokeKey.pub,
    })).status,
    201,
  );

  const anchorInstallationId = randomUUID();
  const preparedInstId = randomUUID();
  const checks = { foundryDiagnostics: { apply: { phase: 'apply', reason: 'FORGE_PROCESS_FAILED' } } };
  const receiptFile = join(dir, 'spoke-receipt.json');

  // Seed heldReceipt with OLD_CO pins + top-level active_candidate_digest + domains.{MDNCompany: OLD_CO, PersonalLife: PL}!
  writeFileSync(
    receiptFile,
    JSON.stringify({
      solution: 'mdn-company-workshop',
      solutionVersion: '0.10.8',
      digest: oldCo.digest,
      release: oldCo.rel,
      definitionDigest: oldCo.def,
      runtimeId: oldCo.impl,
      active_candidate_digest: oldCo.cand,
      foundry: { version: '0.20.2+git.90aaa7a', engineDigest: coreDigest },
      domains: {
        MDNCompany: {
          foundryVersion: '0.20.2',
          ontologyRelease: oldCo.rel,
          definitionDigest: oldCo.def,
          implementationDigest: oldCo.impl,
          engineCoreDigest: coreDigest,
          activeCandidateDigest: oldCo.cand,
        },
        PersonalLife: {
          foundryVersion: '0.20.2',
          ontologyRelease: plPins.rel,
          definitionDigest: plPins.def,
          implementationDigest: plPins.impl,
          engineCoreDigest: coreDigest,
          activeCandidateDigest: plPins.cand,
        },
      },
      failedTargetDigest: digest,
      health: { status: 'unhealthy', checks },
      blockedReason: preparedRecoveryHold,
    }),
    { mode: 0o600 },
  );
  const heldBytes = readFileSync(receiptFile);
  const heldReport = buildFleetReport({
    installationId,
    stage,
    customer,
    solution: 'mdn-company-workshop',
    solutionVersion: '0.10.8',
    archiveDigest: oldCo.digest,
    ontologyRelease: oldCo.rel,
    active_candidate_digest: oldCo.cand,
    healthStatus: 'unhealthy',
    checks,
    blockedReason: preparedRecoveryHold,
    privateKeyPem: spokeKey.priv,
  });
  assert.equal((await call('/spoke/v1/heartbeat', 'POST', heldReport)).status, 200);

  // Real mdn-company-rollout.mjs installation shape (NO installation.domains, nested resident.runtimeId & workshop.bundleDigest)!
  const installationPayload = {
    anchorInstallationId,
    release: newCo.rel,
    definitionDigest: newCo.def,
    resident: { version: '0.10.9', release: newCo.rel, definitionDigest: newCo.def, runtimeId: newCo.impl },
    workshop: { id: preparedInstId, version: '0.10.9', release: newCo.rel, bundleDigest: newCo.cand },
  };
  const adapter = join(dir, 'prepared4-adapter.mjs');
  writeFileSync(
    adapter,
    `#!/usr/bin/env node
const [, , , target, digest] = process.argv;
console.log(JSON.stringify({
  protocol: 'mdn-company-rollout-v1',
  status: 'verified',
  target,
  digest,
  recovery: ${JSON.stringify({ installationId: preparedInstId, release: newCo.rel, bundleDigest: newCo.cand })},
  installation: ${JSON.stringify(installationPayload)},
}));
`,
    { mode: 0o700 },
  );

  // Static spokeConfig holds OLD_CO pins and older cfgStalePl pins with preferReceiptBindings: true on BOTH domains!
  const spokeConfig = {
    ...buildFoundrySpokeConfig({
      useDefaultSiteConfig: false,
      hubUrl,
      installationId,
      customer,
      stage,
      target,
      solution: 'mdn-company-workshop',
      receiptFile,
      adapter,
      companyUrl: companyMock.baseUrl,
      personalUrl: personalMock.baseUrl,
      companyTokenFile: coTokenFile,
      personalTokenFile: peTokenFile,
      foundryVersion: '0.20.2',
      engineCoreDigest: coreDigest,
      companyExpectOntologyRelease: oldCo.rel,
      companyDefinitionDigest: oldCo.def,
      companyImplementationDigest: oldCo.impl,
      companyActiveCandidateDigest: oldCo.cand,
      personalExpectOntologyRelease: cfgStalePl.rel,
      personalDefinitionDigest: cfgStalePl.def,
      personalImplementationDigest: cfgStalePl.impl,
      personalActiveCandidateDigest: cfgStalePl.cand,
    }),
    privateKeyPem: spokeKey.priv,
    publisherPublicKeys: { publisher: publisher.pub },
    requirePublisherSignature: true,
  };

  const forwardRequest = {
    requestId: randomUUID(),
    approvalName: 'Prepared forward preferReceiptBindings pin refresh',
    customer,
    stage,
    anchorInstallationId,
    installationId,
    target,
    digest,
    receiptSha256: sha(heldBytes),
    baselineRelease: oldCo.rel,
    prepared: { installationId: preparedInstId, release: newCo.rel, bundleDigest: newCo.cand },
    signatureSha256: recoveryFingerprint(signatureEnvelope),
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  };
  assert.equal(
    (await call(`/api/v1/installations/${installationId}/authorize-prepared-forward`, 'POST', forwardRequest, approverToken)).status,
    201,
  );
  const forwardReqFile = join(dir, 'forward4.json');
  const approverTokFile = join(dir, 'approver4.tok');
  writeFileSync(forwardReqFile, JSON.stringify(forwardRequest), { mode: 0o600 });
  writeFileSync(approverTokFile, approverToken, { mode: 0o600 });

  const recovered = await recoverPreparedOnce(spokeConfig, {
    requestFile: forwardReqFile,
    approvalTokenFile: approverTokFile,
    forward: true,
  });
  assert.equal(recovered.action, 'recovered_prepared');

  const postRecoverBytes = readFileSync(receiptFile);
  const postRecoverDoc = JSON.parse(postRecoverBytes.toString('utf8'));
  assert.equal(postRecoverDoc.release, newCo.rel);
  assert.equal(postRecoverDoc.definitionDigest, newCo.def);
  assert.equal(postRecoverDoc.runtimeId, newCo.impl);
  assert.equal(postRecoverDoc.active_candidate_digest, undefined);
  assert.equal(postRecoverDoc.domains.MDNCompany.ontologyRelease, newCo.rel);
  assert.equal(postRecoverDoc.domains.MDNCompany.definitionDigest, newCo.def);
  assert.equal(postRecoverDoc.domains.MDNCompany.implementationDigest, newCo.impl);
  assert.equal(postRecoverDoc.domains.MDNCompany.activeCandidateDigest, newCo.cand);
  assert.deepEqual(postRecoverDoc.domains.PersonalLife, {
    foundryVersion: '0.20.2',
    ontologyRelease: plPins.rel,
    definitionDigest: plPins.def,
    implementationDigest: plPins.impl,
    engineCoreDigest: coreDigest,
    activeCandidateDigest: plPins.cand,
  });

  const unlockRequest = {
    ...forwardRequest,
    requestId: randomUUID(),
    recoveryId: forwardRequest.requestId,
    receiptSha256: sha(postRecoverBytes),
    installationSha256: recoveryFingerprint(installationPayload),
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  };
  const unlockReqFile = join(dir, 'unlock4.json');
  const confirmerTokFile = join(dir, 'confirmer4.tok');
  writeFileSync(unlockReqFile, JSON.stringify(unlockRequest), { mode: 0o600 });
  writeFileSync(confirmerTokFile, confirmerToken, { mode: 0o600 });

  // unlockPreparedOnce MUST pass both MDNCompany (NEW_*) and PersonalLife (PL_*) probes via refreshed receipt bindings!
  const unlocked = await unlockPreparedOnce(spokeConfig, {
    requestFile: unlockReqFile,
    approvalTokenFile: confirmerTokFile,
  });
  assert.equal(unlocked.action, 'prepared_unlock_verified');

  // [Item 5 / P2]: Non-string verifiedAt (e.g. numeric 0 or array [1], where V8 Date.parse(0) is finite!) MUST be rejected!
  const unlockAuditPath = `${receiptFile}.prepared-unlock-${unlockRequest.requestId}.json`;
  const validAuditRaw = readFileSync(unlockAuditPath, 'utf8');
  const validAuditDoc = JSON.parse(validAuditRaw);
  for (const badVerifiedAt of [0, [1], '', '   ', null]) {
    writeFileSync(unlockAuditPath, JSON.stringify({ ...validAuditDoc, verifiedAt: badVerifiedAt }), { mode: 0o600 });
    await assert.rejects(
      () => unlockPreparedOnce(spokeConfig, { requestFile: unlockReqFile, approvalTokenFile: confirmerTokFile }),
      /audit does not match|verifiedAt/i,
    );
    const badPoll = await reconcileOnce(spokeConfig);
    assert.equal(badPoll.action, 'blocked');
    assert.match(badPoll.reason, /prepared unlock audit/);
  }

  // Restore valid audit, send fenced preparedUnlock heartbeat, authorize resume, and complete unlock cleanly!
  writeFileSync(unlockAuditPath, validAuditRaw, { mode: 0o600 });
  const preResumeTick = await reconcileOnce(spokeConfig);
  assert.equal(preResumeTick.action, 'blocked');
  assert.equal(
    (await call(`/api/v1/installations/${installationId}/resume-prepared`, 'POST', { requestId: unlockRequest.requestId }, confirmerToken)).status,
    201,
  );
  const doneTick = await reconcileOnce(spokeConfig);
  assert.equal(doneTick.action, 'noop');
  assert.equal(doneTick.reason, 'in_sync');
  assert.equal(doneTick.report.health.status, 'healthy');
});
