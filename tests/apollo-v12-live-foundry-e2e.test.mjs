import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';

import {
  DEFAULT_CONTROL_PLANE_ENDPOINTS,
  foundryHttpJson,
  isFoundryEngineDir,
  parseFoundryEngineDescriptor,
  pollFoundryHealth,
} from '../adapters/foundry-descriptor.mjs';
import { runFoundryOntologyRollout } from '../adapters/foundry/mdn-ontology-rollout.mjs';
import {
  extractFoundryBundleDeliveryProvenance,
  validateEvolveProvenance,
} from '../evolve-provenance.mjs';

const foundryDir = process.env.APOLLO_TEST_FOUNDRY_DIR
  ? resolve(process.env.APOLLO_TEST_FOUNDRY_DIR)
  : null;
const databaseUrl = process.env.EIGOS_TEST_DATABASE_URL || process.env.APOLLO_TEST_DATABASE_URL || null;

const sha = (data) => createHash('sha256').update(data).digest('hex');

function createTarGz(srcDir, outFile) {
  execFileSync('tar', ['-czf', outFile, '-C', srcDir, '.']);
  return sha(readFileSync(outFile));
}

function buildCrmOntologyDoc(version, withHealthScore = false) {
  const properties = {
    id: { description: 'Account ID', schema: { type: 'string' }, required: true },
    name: { description: 'Company name', schema: { type: 'string' }, required: true },
    arrUsd: { description: 'Annual recurring revenue (USD)', schema: { type: 'number' }, required: true },
    tier: { description: 'Customer tier', schema: { type: 'string' }, required: false },
    ...(withHealthScore
      ? { healthScore: { description: 'Account health score (0-100)', schema: { type: 'number' }, required: false } }
      : {}),
  };
  const dsProps = {
    id: 'id',
    name: 'name',
    arrUsd: 'arrUsd',
    tier: 'tier',
    ...(withHealthScore ? { healthScore: 'healthScore' } : {}),
  };
  return {
    id: 'CrmLiveE2E',
    version,
    objectTypes: [
      {
        apiName: 'CustomerAccount',
        displayName: 'Customer Account',
        description: 'Live E2E CRM customer account',
        primaryKey: 'id',
        titleProperty: 'name',
        properties,
        interfaces: {},
      },
    ],
    interfaceTypes: [],
    linkTypes: [],
    actionTypes: [],
    functionTypes: [
      {
        apiName: 'ReadCrmFeed',
        description: 'Live CRM feed source',
        parameters: { type: 'object' },
        returns: { type: 'object' },
        source: 'CrmSource',
      },
    ],
    dataSources: [
      {
        apiName: 'CrmFeed',
        objectType: 'CustomerAccount',
        function: 'ReadCrmFeed',
        properties: dsProps,
      },
    ],
  };
}

test(
  'Phase 2B Live Cross-Repo E2E (ZERO MOCKS): Real merged Apollo adapters drive real merged Foundry HTTP Gateway + PostgreSQL 17',
  {
    skip: (!foundryDir || !databaseUrl)
      ? 'Set APOLLO_TEST_FOUNDRY_DIR and EIGOS_TEST_DATABASE_URL (or APOLLO_TEST_DATABASE_URL) to run live cross-repo E2E'
      : false,
  },
  async (t) => {
    const engineDir = join(foundryDir, 'dist', 'engine');
    assert.equal(
      existsSync(join(engineDir, 'implementation.json')),
      true,
      `Expected built Foundry engine at ${engineDir} (run npm run build in Foundry first)`,
    );

    // -------------------------------------------------------------------------
    // 1. Verify Apollo engine descriptor against real built @mdn-foundry/engine
    // -------------------------------------------------------------------------
    assert.equal(isFoundryEngineDir(engineDir), true, 'Apollo must recognize real built @mdn-foundry/engine dir');
    const engineDesc = parseFoundryEngineDescriptor(engineDir);
    const enginePkgJson = JSON.parse(readFileSync(join(engineDir, 'package.json'), 'utf8'));
    const implJson = JSON.parse(readFileSync(join(engineDir, 'implementation.json'), 'utf8'));
    assert.equal(engineDesc.product, '@mdn-foundry/engine');
    assert.equal(engineDesc.version, enginePkgJson.version);
    assert.equal(engineDesc.engineCoreDigest, implJson.digest);

    // Dynamically import real compiled Foundry Gateway & runtime modules from dist/engine
    const imp = (rel) => import(pathToFileURL(join(engineDir, rel)).href);
    const [
      { createHostApp },
      { readConfig },
      { Database },
      { assembleRuntime },
      { Access, businessGrants, setGrants },
      { Metadata },
      { createOverlayPackageManifest },
      { packageSolution },
      { Ontology },
    ] = await Promise.all([
      imp('apps/gateway/host.js'),
      imp('packages/core/config.js'),
      imp('packages/runtime/database.js'),
      imp('packages/runtime/assembly.js'),
      imp('packages/runtime/access.js'),
      imp('packages/runtime/metadata.js'),
      imp('packages/runtime/component-packages.js'),
      imp('packages/runtime/solution-packages.js'),
      imp('packages/ontology/model.js'),
    ]);

    const workDir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-foundry-live-e2e-')));
    const schema = `eigos_apollo_e2e_${randomUUID().replaceAll('-', '').slice(0, 12)}`;
    const authToken = 'apollo-foundry-live-e2e-token-0123456789';
    const operatorOwner = 'apollo-e2e-operator';

    const db = new Database(databaseUrl, schema);
    let server = null;
    t.after(async () => {
      if (server) {
        await new Promise((resolveClose) => {
          server.closeAllConnections?.();
          server.close(() => resolveClose());
        });
      }
      try {
        await db.query(`DROP SCHEMA IF EXISTS ${db.schema} CASCADE`);
      } finally {
        await db.close();
      }
      rmSync(workDir, { recursive: true, force: true });
    });

    await db.initialize();
    const docV1 = buildCrmOntologyDoc('1.0.0', false);
    const modelV1 = new Ontology(docV1);
    const capabilities = assembleRuntime(
      db,
      docV1.functionTypes,
      new Map([['ReadCrmFeed', async () => ({})]]),
      new Map([['CrmFeed', { async assertCurrent() {}, async apply() { throw new Error('Unexpected'); } }]]),
    );
    await setGrants(db, operatorOwner, [
      ...businessGrants(modelV1),
      { resource: docV1.id, permission: 'view_definition' },
      { resource: docV1.id, permission: 'edit_definition' },
      { resource: docV1.id, permission: 'manage_definition' },
    ]);

    // Reserve an ephemeral loopback port and start REAL Foundry Gateway HTTP server
    const probe = createServer();
    probe.listen(0, '127.0.0.1');
    await once(probe, 'listening');
    const port = probe.address().port;
    await new Promise((resolveClose) => probe.close(() => resolveClose()));
    const baseUrl = `http://127.0.0.1:${port}`;

    const config = readConfig({
      DATABASE_URL: databaseUrl,
      EIGOS_PG_SCHEMA: schema,
      EIGOS_AUTH_MODE: 'development',
      EIGOS_DEV_TOKEN: authToken,
      HOST: '127.0.0.1',
      PORT: String(port),
      PUBLIC_URL: baseUrl,
    });
    const verifyToken = async (token) => {
      if (token !== authToken) {
        throw Object.assign(new Error('Invalid bearer token'), { status: 401 });
      }
      return { owner: operatorOwner, scopes: ['ontology:read', 'ontology:write', 'tasks:read', 'tasks:write'] };
    };

    const host = createHostApp(
      config,
      db,
      { ...capabilities, projectTaskResult: (v) => v },
      docV1.id,
      verifyToken,
      undefined,
      {
        dataConnections: {
          allowedInputRoots: [workDir],
          snapshotStorageRoot: join(workDir, 'snapshots'),
        },
      },
    );
    server = host.app.listen(port, '127.0.0.1');
    await once(server, 'listening');

    const callFoundryService = async (opPath, body = {}) => {
      const res = await foundryHttpJson(`${baseUrl}${opPath}`, {
        method: 'POST',
        body,
        authToken,
        timeoutMs: 15_000,
      });
      return res;
    };

    const stateDir = join(workDir, 'apollo-state');
    const adapterEnv = {
      MDN_FOUNDRY_URL: baseUrl,
      MDN_FOUNDRY_TOKEN: authToken,
      MDN_FOUNDRY_BASE_DIR: join(workDir, 'foundry-base'),
      MDN_FOUNDRY_STATE_DIR: stateDir,
      MDN_FOUNDRY_HEALTH_TIMEOUT_MS: '15000',
      MDN_FOUNDRY_HEALTH_POLL_MS: '50',
    };

    // -------------------------------------------------------------------------
    // 2. Real parameterized install_solution_package over live HTTP + GET /health
    //    readback & Apollo mdn-ontology-rollout convergence (no fabricated digest!)
    // -------------------------------------------------------------------------
    const buildSolPkg = (version, { withHealthScore = false, requiredPolicies = [] } = {}) => {
      const doc = buildCrmOntologyDoc(version, withHealthScore);
      const compiled = new Ontology(doc);
      return {
        doc,
        compiled,
        pkg: packageSolution({
          solutionId: 'crm-live-e2e',
          version,
          description: 'Live cross-repo parameterized CRM solution ({{currency}})',
          ontologyPackage: {
            format: 'eigos-ontology-package-v1',
            ontology: doc.id,
            version: doc.version,
            digest: compiled.digest,
            document: doc,
          },
          parameters: [
            { name: 'currency', kind: 'string', required: true, description: 'Reporting currency code' },
            { name: 'minArrAlert', kind: 'number', required: false, default: 10000, description: 'Alert threshold' },
          ],
          requiredPolicies,
          views: [
            {
              id: 'crm-accounts-view',
              title: 'CRM Accounts ({{currency}})',
              kind: 'list',
              objectType: 'CustomerAccount',
              columns: ['id', 'name', 'arrUsd', 'tier'],
            },
          ],
        }),
      };
    };

    const solV1 = buildSolPkg('1.0.0', { withHealthScore: false, requiredPolicies: [] });
    const customerOverlay = {
      format: 'mdn-solution-overlay-v1',
      customerId: 'acme-live',
      parameters: {
        currency: 'USD',
        minArrAlert: 25000,
      },
    };

    // Initial install via real POST /ontology/services/install_solution_package on fresh PG schema
    const installHttpRes = await callFoundryService(DEFAULT_CONTROL_PLANE_ENDPOINTS.installSolutionPackage, {
      package: solV1.pkg,
      overlay: customerOverlay,
    });
    assert.equal(installHttpRes.ok, true, `install_solution_package HTTP failed: ${installHttpRes.text}`);
    assert.ok(installHttpRes.json.ontologyRelease, 'install_solution_package must return ontologyRelease');

    // Live GET /health readback via Apollo pollFoundryHealth()
    const initialHealth = await pollFoundryHealth(`${baseUrl}/health`, {
      authToken,
      timeoutMs: 10_000,
      pollIntervalMs: 50,
    });
    assert.equal(initialHealth.ok, true);
    assert.equal(initialHealth.foundryVersion, enginePkgJson.version);
    assert.equal(initialHealth.engineCoreDigest, engineDesc.engineCoreDigest, 'Live /health engineCoreDigest must match built dist/engine/implementation.json');
    assert.ok(initialHealth.implementationDigest, 'Live /health must expose implementationDigest (runtime ID)');
    assert.equal(initialHealth.ontologyRelease, installHttpRes.json.ontologyRelease);
    assert.equal(initialHealth.definitionDigest, solV1.compiled.digest);
    assert.equal(initialHealth.activeCandidateDigest, null, 'Initial /health must not fabricate activeCandidateDigest');

    // Verify POST-only service discovery endpoints work live
    const preCompsRes = await callFoundryService(DEFAULT_CONTROL_PLANE_ENDPOINTS.listAppliedComponents, {});
    assert.equal(preCompsRes.ok, true, `list_applied_components failed: ${preCompsRes.text}`);
    assert.deepEqual(preCompsRes.json.items, []);

    const solV1Dir = join(workDir, 'sol-v1-src');
    mkdirSync(solV1Dir, { recursive: true });
    writeFileSync(join(solV1Dir, 'solution-package.json'), JSON.stringify({
      kind: 'solution',
      solution: 'crm-live-e2e',
      solutionVersion: '1.0.0',
      operation: 'install_solution_package',
      definitionDigest: solV1.compiled.digest,
      package: solV1.pkg,
      overlay: customerOverlay,
    }, null, 2));
    const solV1Tar = join(workDir, 'sol-v1.tar.gz');
    const solV1Digest = createTarGz(solV1Dir, solV1Tar);

    // Drive Apollo runFoundryOntologyRollout -> idempotent convergence against live /health + installed_solution_views
    const installReceipt = await runFoundryOntologyRollout({
      op: 'apply',
      target: 'foundry-live-e2e',
      digest: solV1Digest,
      archivePath: solV1Tar,
      productKind: 'solution',
      productName: 'crm-live-e2e',
      productVersion: '1.0.0',
      env: adapterEnv,
    });
    assert.equal(installReceipt.target, 'foundry-live-e2e');
    assert.equal(installReceipt.digest, solV1Digest);
    assert.equal(installReceipt.installation.foundry.version, enginePkgJson.version);
    assert.equal(installReceipt.installation.foundry.implementationDigest, initialHealth.implementationDigest);
    assert.equal(installReceipt.installation.definitionDigest, solV1.compiled.digest);
    assert.equal(
      installReceipt.installation.active_candidate_digest,
      null,
      'Plain solution install without Evolve provenance MUST NOT fabricate active_candidate_digest',
    );

    const viewsAfterInstall = await callFoundryService(DEFAULT_CONTROL_PLANE_ENDPOINTS.installedSolutionViews, {});
    assert.equal(viewsAfterInstall.ok, true);
    const viewsList = Array.isArray(viewsAfterInstall.json)
      ? viewsAfterInstall.json
      : (viewsAfterInstall.json.items ?? viewsAfterInstall.json.views ?? []);
    assert.ok(
      viewsList.some(
        (sol) => sol.solution === 'crm-live-e2e'
          && sol.version === '1.0.0'
          && Array.isArray(sol.views)
          && sol.views.some((v) => v.id === 'crm-accounts-view' && v.title === 'CRM Accounts (USD)'),
      ),
      `Expected resolved parameterized view 'CRM Accounts (USD)', got: ${JSON.stringify(viewsList)}`,
    );

    // -------------------------------------------------------------------------
    // 3. Real prepare_solution_upgrade -> evaluate_bundle_gate (fail-closed, then pass)
    //    -> get_bundle_delivery_provenance -> Apollo strict validateEvolveProvenance
    //    -> activate_solution_upgrade via Apollo mdn-ontology-rollout
    // -------------------------------------------------------------------------
    const solV2 = buildSolPkg('2.0.0', {
      withHealthScore: true,
      requiredPolicies: [{ policy: 'release_signoff', evaluatorKind: 'human_signoff' }],
    });

    const prepRes = await callFoundryService(DEFAULT_CONTROL_PLANE_ENDPOINTS.prepareSolutionUpgrade, {
      package: solV2.pkg,
      overlay: customerOverlay,
    });
    assert.equal(prepRes.ok, true, `prepare_solution_upgrade failed: ${prepRes.text}`);
    const upgradeInstallationId = prepRes.json.installation.id;
    const upgradeBundleDigest = prepRes.json.bundleDigest;
    assert.ok(upgradeInstallationId, 'prepare_solution_upgrade must return installation.id');
    assert.match(upgradeBundleDigest, /^[a-f0-9]{64}$/);

    // Before evaluation attestation: evaluate_bundle_gate MUST return passed: false (fail-closed)
    const gateBefore = await callFoundryService(DEFAULT_CONTROL_PLANE_ENDPOINTS.evaluateBundleGate, {
      bundleDigest: upgradeBundleDigest,
    });
    assert.equal(gateBefore.ok, true);
    assert.equal(gateBefore.json.passed, false, 'Gate MUST fail closed before release_signoff attestation');

    // Attempting Apollo activate_solution_upgrade before gate passes MUST reject!
    const actV2Dir = join(workDir, 'act-v2-src');
    mkdirSync(actV2Dir, { recursive: true });
    writeFileSync(join(actV2Dir, 'solution-package.json'), JSON.stringify({
      kind: 'solution',
      solution: 'crm-live-e2e',
      solutionVersion: '2.0.0',
      operation: 'activate_solution_upgrade',
      installationId: upgradeInstallationId,
      bundleDigest: upgradeBundleDigest,
      definitionDigest: solV2.compiled.digest,
    }, null, 2));
    const actV2Tar = join(workDir, 'act-v2.tar.gz');
    const actV2Digest = createTarGz(actV2Dir, actV2Tar);

    await assert.rejects(
      () => runFoundryOntologyRollout({
        op: 'apply',
        target: 'foundry-live-e2e',
        digest: actV2Digest,
        archivePath: actV2Tar,
        productKind: 'solution',
        productName: 'crm-live-e2e',
        productVersion: '2.0.0',
        env: adapterEnv,
      }),
      /bundle gate rejected|gate_denied/i,
    );

    // Record real evaluation attestation on live Foundry Gateway
    const evalRec = await callFoundryService('/ontology/services/record_bundle_evaluation', {
      bundleDigest: upgradeBundleDigest,
      policy: 'release_signoff',
      evaluatorKind: 'human_signoff',
      passed: true,
      checks: [{ name: 'release_signoff', passed: true }],
      summary: { ticket: 'LIVE-E2E-1' },
    });
    assert.equal(evalRec.ok, true, `record_bundle_evaluation failed: ${evalRec.text}`);

    // Now evaluate_bundle_gate MUST pass!
    const gateAfter = await callFoundryService(DEFAULT_CONTROL_PLANE_ENDPOINTS.evaluateBundleGate, {
      bundleDigest: upgradeBundleDigest,
    });
    assert.equal(gateAfter.ok, true);
    assert.equal(gateAfter.json.passed, true);

    // Live get_bundle_delivery_provenance MUST satisfy Apollo's strict 6-field validateEvolveProvenance with ZERO unknown fields!
    const provRes = await callFoundryService(DEFAULT_CONTROL_PLANE_ENDPOINTS.getBundleDeliveryProvenance, {
      bundleDigest: upgradeBundleDigest,
    });
    assert.equal(provRes.ok, true, `get_bundle_delivery_provenance failed: ${provRes.text}`);
    assert.ok(provRes.json.evolve_provenance, 'Expected evolve_provenance in get_bundle_delivery_provenance response');
    const strictEvolveProv = validateEvolveProvenance(provRes.json.evolve_provenance);
    assert.equal(strictEvolveProv.candidate_digest, upgradeBundleDigest);
    assert.ok(provRes.json.bundle_provenance, 'Foundry extra bundle metadata must live in sibling bundle_provenance');
    const extractedBundleProv = extractFoundryBundleDeliveryProvenance(provRes.json);
    assert.deepEqual(extractedBundleProv.evolve_provenance, strictEvolveProv);

    // Now Apollo activate_solution_upgrade succeeds and converges live /health to v2.0.0!
    const actReceipt = await runFoundryOntologyRollout({
      op: 'apply',
      target: 'foundry-live-e2e',
      digest: actV2Digest,
      archivePath: actV2Tar,
      productKind: 'solution',
      productName: 'crm-live-e2e',
      productVersion: '2.0.0',
      env: adapterEnv,
    });
    assert.equal(actReceipt.target, 'foundry-live-e2e');
    assert.equal(actReceipt.digest, actV2Digest);
    assert.equal(actReceipt.installation.definitionDigest, solV2.compiled.digest);
    assert.notEqual(actReceipt.installation.release, installReceipt.installation.release);

    const healthAfterV2 = await pollFoundryHealth(`${baseUrl}/health`, {
      authToken,
      timeoutMs: 10_000,
      pollIntervalMs: 50,
    });
    assert.equal(healthAfterV2.ok, true);
    assert.equal(healthAfterV2.definitionDigest, solV2.compiled.digest);
    assert.equal(healthAfterV2.ontologyRelease, actReceipt.installation.release);
    assert.equal(healthAfterV2.engineCoreDigest, engineDesc.engineCoreDigest);
    assert.equal(healthAfterV2.activeCandidateDigest, upgradeBundleDigest, 'Live /health after upgrade must expose bundle_activation_receipts bundle_digest');

    // -------------------------------------------------------------------------
    // 4. Real apply_component (overlay) + strict evolve_provenance via Apollo
    //    on top of active v2.0.0 -> live GET /health + list_applied_components
    // -------------------------------------------------------------------------
    // Clear bundle policy so independent overlay hot-apply succeeds cleanly without extra bundle ceremony
    const clearPolRes = await callFoundryService('/ontology/services/set_bundle_policy', {
      requiredPolicies: [],
    });
    assert.equal(clearPolRes.ok, true, `set_bundle_policy failed: ${clearPolRes.text}`);

    const evolveProv = {
      candidate_digest: sha('live-e2e-evolve-candidate-v1'),
      proposal_id: 'prop-live-e2e-1',
      eval_run_id: 'eval-live-e2e-1',
      holdout_eval_run_id: 'holdout-live-e2e-1',
      agent_version_id: 'agent-live-e2e-v1',
      delivery_mode: 'artifact_backed',
    };
    const overlayManifest = createOverlayPackageManifest({
      product: 'acme-crm-overlay',
      version: '1.0.1',
      solutionId: 'crm-live-e2e',
      ontology: docV1.id,
      overlay: {
        format: 'mdn-solution-overlay-v1',
        customerId: 'acme-live',
        datasourcePropertyOverrides: { CrmFeed: { name: 'display_name' } },
      },
      compatibility: { foundry: `^${enginePkgJson.version.split('.').slice(0, 2).join('.')}.0` },
    });

    const ovDir = join(workDir, 'ov-src');
    mkdirSync(ovDir, { recursive: true });
    writeFileSync(join(ovDir, 'overlay.json'), JSON.stringify({
      kind: 'overlay',
      product: 'acme-crm-overlay',
      solution: 'acme-crm-overlay',
      solutionVersion: '1.0.1',
      operation: 'apply_component',
      manifest: overlayManifest,
      evolve_provenance: evolveProv,
    }, null, 2));
    const ovTar = join(workDir, 'ov.tar.gz');
    const ovDigest = createTarGz(ovDir, ovTar);

    const ovReceipt = await runFoundryOntologyRollout({
      op: 'apply',
      target: 'foundry-live-e2e',
      digest: ovDigest,
      archivePath: ovTar,
      productKind: 'overlay',
      productName: 'acme-crm-overlay',
      productVersion: '1.0.1',
      evolveProvenance: evolveProv,
      env: adapterEnv,
    });
    assert.equal(ovReceipt.target, 'foundry-live-e2e');
    assert.equal(ovReceipt.digest, ovDigest);
    assert.equal(ovReceipt.installation.active_candidate_digest, evolveProv.candidate_digest);
    assert.equal(ovReceipt.installation.active_proposal_id, evolveProv.proposal_id);
    assert.equal(ovReceipt.installation.active_eval_run_id, evolveProv.eval_run_id);

    // Live GET /health AND POST list_applied_components MUST reflect the applied overlay & provenance!
    const finalHealth = await pollFoundryHealth(`${baseUrl}/health`, {
      authToken,
      timeoutMs: 10_000,
      pollIntervalMs: 50,
    });
    assert.equal(finalHealth.ok, true);
    assert.equal(finalHealth.engineCoreDigest, engineDesc.engineCoreDigest);
    assert.equal(finalHealth.activeCandidateDigest, evolveProv.candidate_digest);
    assert.ok(
      Array.isArray(finalHealth.appliedComponents) &&
      finalHealth.appliedComponents.some((c) => c.product === 'acme-crm-overlay' && c.archiveDigest === ovDigest),
      `Live /health appliedComponents missing acme-crm-overlay: ${JSON.stringify(finalHealth.appliedComponents)}`,
    );

    const compsAfterOv = await callFoundryService(DEFAULT_CONTROL_PLANE_ENDPOINTS.listAppliedComponents, {
      kind: 'overlay',
    });
    assert.equal(compsAfterOv.ok, true);
    assert.equal(compsAfterOv.json.items.length, 1);
    assert.equal(compsAfterOv.json.items[0].product, 'acme-crm-overlay');
    assert.equal(compsAfterOv.json.items[0].archiveDigest, ovDigest);
    assert.deepEqual(validateEvolveProvenance(compsAfterOv.json.items[0].evolve_provenance), evolveProv);
  },
);
