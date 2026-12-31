import { testDatabase } from './postgres.mjs';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { createApolloHubServer } from '../hub.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { reconcileOnce } from '../spoke.mjs';

const exec = promisify(execFile);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const protocol = 'mdn-company-rollout-v1';
const product = 'mdn-company-workshop';
const ontology = 'MDNCompany';
const target = 'company-test';
const owner = 'test-company';
const customerId = 'test-customer';
const adapter = fileURLToPath(new URL('../adapters/vm/mdn-rollout', import.meta.url));

test('MDNCompany VM adapter pins the signed inputs and verifies the scoped Workshop, resident and OMCP', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-mdn-company-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  function save(name, data, mode = 0o600) {
    const path = join(dir, name);
    writeFileSync(path, typeof data === 'string' ? data : JSON.stringify(data), { mode });
    return path;
  }
  const installation = (version, baseInstallationId = undefined) => ({
    id: randomUUID(), owner, customerId, ontology, solutionId: product, solutionVersion: version,
    packageDigest: sha('package' + version), solutionConfigDigest: sha('config' + version),
    ontologyRelease: sha('release' + version), bundleDigest: sha('bundle' + version),
    state: 'installed', details: { baseInstallationId },
  });
  const prior = installation('0.8.1');
  const upgrade = installation('0.8.3', prior.id);
  const def = row => sha('definition' + row.solutionVersion);
  const runtimeId = row => sha('runtime' + row.solutionVersion);
  const implementationDigest = sha('synthetic implementation');
  const phases = [];
  let active = prior;
  let split = false;
  let wrongGateway = false;
  let wrongImplementation = false;
  let failApply = true;
  let blocked = false;
  let modern;
  async function listen(handler) {
    const server = createServer(async (req, res) => {
      try {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const body = chunks.length ? JSON.parse(Buffer.concat(chunks)) : undefined;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify(await handler(req, body)));
      } catch (error) {
        res.statusCode = 400;
        res.end(JSON.stringify({ error: String(error) }));
      }
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => new Promise(resolve => server.close(resolve)));
    return 'http://127.0.0.1:' + server.address().port;
  }

  const published = () => modern && active === modern.historical ? prior : (split ? upgrade : active);
  const foundryHandler = (req, body) => {
    const live = published();
    if (req.url === '/health') {
      return { status: 'ok', ontologyRelease: live.ontologyRelease, definitionDigest: def(live), implementationDigest: live.runtimeId ?? runtimeId(live) };
    }
    assert.equal(req.method, 'POST');
    assert.equal(req.headers.authorization, 'Bearer test-foundry-token');
    assert.equal(body._ontology, ontology);
    const service = req.url.split('/').at(-1);
    if (service === 'workbench_access') return { ontology, version: live.solutionVersion, release: live.ontologyRelease };
    if (service === 'resolve_solution_for_customer') {
      if (modern && body.package?.packageDigest === modern.proof.packageDigest) {
        return {
          solutionId: product, customerId, organizationId: null, resolvedDocument: { id: ontology },
          solutionVersion: prior.solutionVersion, packageDigest: modern.proof.packageDigest, resolvedOntologyDigest: def(prior),
          overlayDigest: modern.wrongOverlay ? sha('wrong overlay') : modern.historical.overlayDigest, requiredPolicies: [],
          solutionConfigDigest: modern.validAlignment.solutionConfigDigest,
        };
      }
      return {
        solutionId: product, customerId, organizationId: null, resolvedDocument: { id: ontology },
        solutionVersion: upgrade.solutionVersion, packageDigest: upgrade.packageDigest,
        resolvedOntologyDigest: def(upgrade), solutionConfigDigest: upgrade.solutionConfigDigest,
      };
    }
    if (service === 'list_solution_installations') return { items: [active, ...(modern?.pending ?? [])] };
    if (service === 'get_solution_installation') {
      if (body.installationId === active.id) return active;
      if (modern) {
        const row = [modern.historical, upgrade].find(item => item.id === body.installationId);
        assert.ok(row);
        return { ...row, state: 'superseded' };
      }
      assert.equal(body.installationId, prior.id);
      return { ...prior, state: 'superseded' };
    }
    if (service === 'installed_solution_views') {
      return { items: [{ id: active.id, solution: product, version: active.solutionVersion, views: [{ id: 'test' }] }] };
    }
    if (service === 'get_solution_installation_alignment') {
      if (modern.missingMigration) throw Error('schema expansion missing');
      return { alignment: body.installationId === modern.historical.id ? modern.alignment : null };
    }
    if (service === 'get_candidate_bundle') {
      const rows = [
        [modern.alignment, modern.historical.bundleDigest, modern.historical.solutionConfigDigest],
        [upgrade, modern.alignment.bundleDigest, upgrade.solutionConfigDigest],
        [modern.recovered, upgrade.bundleDigest, modern.recovered.solutionConfigDigest],
      ];
      const [row, parent, configDigest] = rows.find(([item]) => item.bundleDigest === body.bundleDigest);
      return {
        owner, ontology, bundleDigest: row.bundleDigest, baseBundleDigest: modern.wrongBundle ? sha('unrelated bundle') : parent,
        ontologyRelease: row.ontologyRelease, manifest: { solutionConfigDigest: modern.wrongOriginalConfig ? sha('forged Workshop config') : configDigest },
      };
    }
    assert.equal(service, 'evaluate_bundle_gate');
    return { passed: true, bundleDigest: body.bundleDigest, policies: modern?.policies };
  };
  const foundry = await listen(foundryHandler);
  const maintenance = await listen((req, body) => {
    const result = foundryHandler(req, body);
    return modern?.wrongMaintenanceConfig && req.url.endsWith('/get_solution_installation')
      ? { ...result, solutionConfigDigest: sha('forged original install config') }
      : result;
  });

  const gateway = await listen(req => {
    assert.equal(req.url, '/health?fresh=1');
    assert.equal(req.headers.authorization, 'Bearer test-omcp-token');
    const live = published();
    return { ok: true, service: 'mdn-mcp', ontologies: { company: {
      ok: true, ontology, endpoint: foundry + '/mcp', version: wrongGateway ? '0.8.0' : live.solutionVersion,
      releaseId: live.ontologyRelease, definitionDigest: def(live),
    } } };
  });
  const controller = await listen((req, input) => {
    const phase = req.url.slice(1);
    phases.push(phase);
    assert.equal(input.identity.installationId, modern?.historical.id ?? prior.id);
    assert.equal(input.expected.runtimeId, runtimeId(upgrade));
    const common = { protocol, phase, digest: input.digest, target, identity: input.identity };
    if (modern) {
      if (phase === 'preflight') {
        assert.equal(input.alignmentProof.packageDigest, modern.proof.packageDigest);
        assert.equal(input.maintenance.origin, maintenance);
        assert.equal(input.baseline.workshop.id, modern.historical.id);
        assert.equal(input.baseline.effective.release, prior.ontologyRelease);
        assert.equal(input.baseline.effective.solutionConfigDigest, modern.historical.solutionConfigDigest);
        assert.equal(input.baseline.alignment?.solutionConfigDigest, modern.alignment?.solutionConfigDigest);
        return { ...common, status: 'ready', maintenance: { origin: maintenance, storageMigrationApplied: !modern.noMaintenance },
          ...(modern.supportsRecovery && { recovery: input.recovery }) };
      }
      if (phase === 'apply') {
        if (modern.prepareTransportError) {
          return { ...common, status: 'blocked', reason: 'FOUNDRY_PREPARE_TRANSPORT_ERROR',
            failedStage: 'prepare_solution_upgrade' };
        }
        active = upgrade;
        modern.alignment ??= modern.validAlignment;
        if (modern.fail) throw Error('synthetic runtime restart failure after activation');
        return { ...common, status: 'applied', alignment: modern.alignment, installationId: upgrade.id,
          bundleDigest: upgrade.bundleDigest, ...(modern.supportsRecovery && { recovery: input.recovery }) };
      }
      if (phase === 'verify') {
        assert.equal(input.recovery, undefined);
        return { ...common, status: 'verified', installationId: upgrade.id, bundleDigest: upgrade.bundleDigest,
          implementationDigest };
      }
      assert.equal(phase, 'restore');
      if (modern.prepareTransportError) return { ...common, status: 'blocked', reason: 'NO_APPLIED_CANDIDATE' };
      if (modern.conflict) {
        return { ...common, status: 'blocked', reason: 'FOUNDRY_ROLLBACK_CONFLICT', foundryStatus: 409,
          source: { installationId: modern.forgedSource ? randomUUID() : upgrade.id,
            release: upgrade.ontologyRelease, bundleDigest: upgrade.bundleDigest } };
      }
      active = modern.recovered;
      return { ...common, status: 'restored', installationId: active.id, release: active.ontologyRelease,
        targetRelease: prior.ontologyRelease, bundleDigest: active.bundleDigest, alignment: modern.alignment,
        implementationDigest: modern.forgedImplementation ? sha('fake file') : modern.oldImplementation,
        rollback: active.details.rollback };
    }
    if (phase === 'preflight') {
      return blocked ? { ...common, status: 'blocked', reason: 'WRITER_UNAVAILABLE' } : { ...common, status: 'ready' };
    }
    if (phase === 'restore') {
      active = prior;
      return { ...common, status: 'restored' };
    }
    const receipt = { ...common, installationId: upgrade.id, bundleDigest: upgrade.bundleDigest };
    if (phase === 'apply') {
      active = upgrade;
      if (failApply) throw Error('simulated interrupted activation');
      return { ...receipt, status: 'applied' };
    }
    assert.equal(phase, 'verify');
    return { ...receipt, status: 'verified', implementationDigest: wrongImplementation ? sha('other') : implementationDigest };
  });

  const settings = {
    protocol, target, product, owner, customerId, foundryUrl: foundry, omcpUrl: gateway, workshopInstallationId: prior.id,
    overlayPath: save('overlay.json', { format: 'mdn-solution-overlay-v1', customerId }),
    foundryTokenFile: save('foundry-token', 'test-foundry-token'), omcpTokenFile: save('omcp-token', 'test-omcp-token'),
    runtimeCommand: save('runtime', `#!${process.execPath}
let body = '';
for await (const chunk of process.stdin) body += chunk;
const res = await fetch(${JSON.stringify(controller)} + '/' + process.argv[2], { method: 'POST', body });
if (!res.ok) process.exit(1);
const data = await res.json();
console.log(JSON.stringify(data));
if (data.status === 'blocked') process.exitCode = 2;
`, 0o700),
  };
  const config = save('config.json', settings);
  mkdirSync(join(dir, 'artifact'));
  save('artifact/payload.json', {
    format: 'mdn-solution-package-v1', solutionId: product, version: upgrade.solutionVersion, packageDigest: upgrade.packageDigest,
    ontologyPackage: { ontology, version: upgrade.solutionVersion, digest: def(upgrade) },
  });
  save('artifact/implementation.mjs', 'synthetic implementation');
  save('artifact/runtime.tgz', 'synthetic runtime');
  const descriptor = {
    protocol, kind: 'solution', solution: product, operation: 'install_solution', solutionVersion: upgrade.solutionVersion,
    packageDigest: upgrade.packageDigest, definitionDigest: def(upgrade), runtimeId: runtimeId(upgrade),
    payloadFile: 'payload.json', implementation: { file: 'implementation.mjs', sha256: implementationDigest },
    runtimeFile: 'runtime.tgz', runtimeSha256: sha('synthetic runtime'),
  };
  save('artifact/release-descriptor.json', descriptor);
  const archive = join(dir, 'release.tgz');
  execFileSync('tar', ['-czf', archive, '-C', join(dir, 'artifact'), '.']);
  const digest = sha(readFileSync(archive));
  save('deployment-target', target);
  const env = {
    ...process.env, MDN_ETC_DIR: dir, MDN_BASE_DIR: join(dir, 'releases'), MDN_NODE_BIN: process.execPath,
    MDN_COMPANY_ROLLOUT_CONFIG: config, MDN_PRODUCT_KIND: 'solution', MDN_PRODUCT_NAME: product,
    MDN_PRODUCT_VERSION: upgrade.solutionVersion,
  };
  const run = async (operation, { id = target, sha256 = digest, version = env.MDN_PRODUCT_VERSION, recovery, forward } = {}) => {
    const { stdout } = await exec(adapter, [operation, id, sha256, archive], { env: { ...env, MDN_PRODUCT_VERSION: version, ...(recovery && { MDN_PREPARED_RECOVERY: JSON.stringify(recovery) }), ...(forward && { MDN_PREPARED_FORWARD: JSON.stringify(forward) }) } });
    return JSON.parse(stdout);
  };

  await assert.rejects(run('preflight', { id: 'wrong-installation' }));
  await assert.rejects(run('apply', { sha256: sha('wrong-digest') }), /archive digest mismatch/);
  await assert.rejects(run('apply', { version: '0.8.4' }), /signed release version/);
  wrongGateway = true;
  await assert.rejects(run('apply'), /readbacks disagree/);
  wrongGateway = false;
  split = true;
  assert.equal((await run('preflight')).status, 'blocked');
  await assert.rejects(run('apply'), /differs from its existing Workshop installation/);
  split = false;
  assert.deepEqual(phases, []);
  blocked = true;
  assert.equal((await run('preflight')).reason, 'WRITER_UNAVAILABLE');
  await assert.rejects(run('apply'), /preflight blocked: WRITER_UNAVAILABLE/);
  blocked = false;
  assert.equal((await run('preflight')).status, 'ready');
  assert.equal(active.id, prior.id);
  await assert.rejects(run('apply'), /prior state verified/);
  assert.equal(active.id, prior.id);
  failApply = false;
  wrongImplementation = true;
  await assert.rejects(run('apply'), /prior state verified: Forge implementation/);
  assert.equal(active.id, prior.id);
  wrongImplementation = false;
  const accepted = await run('apply');
  assert.equal(accepted.installation.workshop.id, upgrade.id);
  assert.equal(accepted.installation.resident.runtimeId, runtimeId(upgrade));
  assert.deepEqual(await run('verify'), accepted);
  assert.deepEqual(await run('apply'), accepted);
  assert.deepEqual(phases, [
    'preflight', 'preflight', 'preflight', 'preflight', 'apply', 'restore',
    'preflight', 'apply', 'verify', 'restore',
    'preflight', 'apply', 'verify', 'verify', 'verify',
  ]);

  const historical = { ...installation('0.7.2'), overlayDigest: sha('original overlay') };
  const recovered = { ...installation('0.8.1', upgrade.id), ontologyRelease: sha('new release of old definition'),
    runtimeId: sha('old definitions under the upgraded engine'), bundleDigest: sha('recovery bundle'),
    solutionConfigDigest: sha('definition-only proof config'), packageDigest: sha('prior definition-only proof') };
  upgrade.details.baseInstallationId = historical.id;
  const alignment = {
    installationId: historical.id, owner, ontology, customerId, solutionId: product,
    originalRelease: historical.ontologyRelease, originalBundleDigest: historical.bundleDigest,
    ontologyRelease: prior.ontologyRelease, bundleDigest: sha('alignment bundle'),
    definitionDigest: def(prior), runtimeId: runtimeId(prior), version: prior.solutionVersion,
    packageDigest: recovered.packageDigest, solutionConfigDigest: recovered.solutionConfigDigest,
  };
  upgrade.details.alignmentBundleDigest = alignment.bundleDigest;
  recovered.details.rollback = {
    request: { installationId: upgrade.id, expectedRelease: upgrade.ontologyRelease,
      expectedBundleDigest: upgrade.bundleDigest, targetRelease: prior.ontologyRelease, expectedRuntimeId: recovered.runtimeId },
    targetInstallationId: historical.id, targetBundleDigest: alignment.bundleDigest, targetDefinitionDigest: def(prior),
    targetPackageDigest: alignment.packageDigest, historicalRuntimeId: runtimeId(prior),
    sourceDefinitionDigest: def(upgrade), sourceRuntimeId: runtimeId(upgrade), sourcePackageDigest: upgrade.packageDigest,
  };
  modern = {
    historical, recovered, validAlignment: alignment, alignment: null,
    proof: { file: 'proof.json', packageDigest: alignment.packageDigest, rollbackRuntimeId: recovered.runtimeId },
    oldImplementation: sha('prior implementation'),
  };
  save('artifact/proof.json', {
    format: 'mdn-solution-package-v1', solutionId: product, packageDigest: alignment.packageDigest,
    version: prior.solutionVersion, ontologyPackage: { ontology, version: prior.solutionVersion, digest: def(prior) },
    views: [], requiredPolicies: [], pipelineTemplates: [],
  });
  save('config.json', { ...settings, workshopInstallationId: historical.id, maintenanceUrl: maintenance });
  const runtimeInput = save('artifact/runtime.tgz', {
    format: 'mdn-company-runtime-files-v1', overlaySha256: sha(readFileSync(settings.overlayPath)), files: {},
  });
  const controlProof = { ...modern.proof, sha256: sha(readFileSync(join(dir, 'artifact/proof.json'))),
    implementationSha256: modern.oldImplementation };
  const repack = proof => {
    save('artifact/release-descriptor.json', {
      ...descriptor, alignmentProof: proof, runtimeSha256: sha(readFileSync(runtimeInput)),
    });
    execFileSync('tar', ['-czf', archive, '-C', join(dir, 'artifact'), '.']);
    return sha(readFileSync(archive));
  };
  active = historical;
  const badDigest = repack({ ...controlProof, sha256: sha('wrong proof file') });
  await assert.rejects(run('apply', { sha256: badDigest }), /alignment proof digest mismatch/);
  const modernRelease = { sha256: repack(controlProof) };
  const apply = () => run('apply', modernRelease);
  save('overlay.json', { format: 'mdn-solution-overlay-v1', customerId, parameters: { unapproved: 'change' } });
  await assert.rejects(apply(), /overlay does not match the signed runtime input/);
  save('overlay.json', { format: 'mdn-solution-overlay-v1', customerId });
  modern.wrongOverlay = true;
  await assert.rejects(apply(), /proof or overlay does not match/);
  modern.wrongOverlay = false;
  modern.missingMigration = true;
  await assert.rejects(apply(), /get_solution_installation_alignment read failed/);
  modern.missingMigration = false;
  modern.noMaintenance = true;
  await assert.rejects(apply(), /did not confirm the configured maintenance host and storage migration/);
  modern.noMaintenance = false;
  modern.alignment = { ...alignment, solutionConfigDigest: historical.solutionConfigDigest };
  const callsBeforeTampering = phases.length;
  await assert.rejects(run('preflight', modernRelease), /does not bind the original installation and verified proof/);
  modern.alignment = alignment;
  modern.wrongOriginalConfig = true;
  await assert.rejects(apply(), /bundle differs from the expected installation lineage/);
  modern.wrongOriginalConfig = false;
  modern.wrongMaintenanceConfig = true;
  await assert.rejects(apply(), /proof or overlay does not match the exact live baseline/);
  modern.wrongMaintenanceConfig = false;
  assert.equal(phases.length, callsBeforeTampering);
  const resumed = await run('preflight', modernRelease);
  assert.equal(resumed.status, 'ready');
  assert.equal(resumed.baseline.alignment.solutionConfigDigest, alignment.solutionConfigDigest);
  assert.equal(resumed.baseline.effective.solutionConfigDigest, historical.solutionConfigDigest);
  assert.equal(resumed.baseline.effective.bundleDigest, alignment.bundleDigest);
  assert.equal(active.id, historical.id);
  modern.wrongBundle = true;
  await assert.rejects(apply(), /bundle differs from the expected installation lineage/);
  modern.wrongBundle = false;
  modern.alignment = null;
  modern.fail = true;
  assert.equal((await apply()).status, 'recovered');
  assert.equal(active.id, recovered.id);
  active = historical;
  modern.forgedImplementation = true;
  assert.equal((await apply()).status, 'recovery_required');
  modern.forgedImplementation = false;
  active = historical;
  modern.conflict = true;
  const hold = await apply();
  assert.equal(hold.status, 'recovery_blocked');
  assert.equal(hold.installation.release, upgrade.ontologyRelease);
  assert.equal(active.id, upgrade.id);
  active = historical;
  modern.forgedSource = true;
  assert.equal((await apply()).status, 'recovery_required');
  modern.forgedSource = false;
  active = historical;
  modern.fail = false;
  const callsBeforeResume = phases.length;
  const aligned = await apply();
  assert.deepEqual(phases.slice(callsBeforeResume), ['preflight', 'apply', 'verify']);
  assert.deepEqual(modern.alignment, alignment);
  assert.equal(aligned.status, 'verified');
  assert.equal(aligned.installation.alignment.bundleDigest, alignment.bundleDigest);
  assert.deepEqual(await run('verify', modernRelease), aligned);

  active = historical;
  modern.prepareTransportError = true;
  const interrupted = await apply();
  assert.equal(interrupted.status, 'recovery_required');
  assert.deepEqual(interrupted.diagnostics, {
    apply: { phase: 'apply', reason: 'FOUNDRY_PREPARE_TRANSPORT_ERROR', failedStage: 'prepare_solution_upgrade' },
    restore: { phase: 'restore', reason: 'NO_APPLIED_CANDIDATE' },
  });
  modern.prepareTransportError = false;
  modern.pending = [{ ...upgrade, state: 'upgrade_prepared' }];
  const recovery = {
    target, digest: modernRelease.sha256, baselineRelease: prior.ontologyRelease,
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
    prepared: { installationId: upgrade.id, release: upgrade.ontologyRelease, bundleDigest: upgrade.bundleDigest },
  };
  const forward = { ...recovery, anchorInstallationId: historical.id };
  await assert.rejects(run('apply', { ...modernRelease, forward: { ...forward, anchorInstallationId: randomUUID() } }),
    /does not match the Workshop installation anchor/);
  const authorized = () => run('apply', { ...modernRelease, forward });
  const beforeOldForge = phases.length;
  await assert.rejects(authorized(), /Forge does not support the approved prepared recovery/);
  assert.deepEqual(phases.slice(beforeOldForge), ['preflight']);
  assert.equal(active.id, historical.id);
  modern.supportsRecovery = true;
  modern.pending.push({ ...modern.pending[0], id: randomUUID() });
  await assert.rejects(authorized(), /exactly one prepared installation/);
  modern.pending.pop();
  const successor = {
    previousVersion: '0.8.1', version: upgrade.solutionVersion, previousDigest: sha('old'),
    previousSignatureSha256: sha('old signature'), evaluationPlanDigest: sha('successor plan'),
    staticEvaluationId: randomUUID(), scenarioEvaluationId: randomUUID(),
  };
  const handoff = { ...modernRelease, forward: { ...forward, firstOnboarding:true, successor } };
  await assert.rejects(run('preflight', handoff), /requires its own evaluated preparation/);
  modern.pending[0].details = { ...modern.pending[0].details,
    evaluationGuard: { evaluationPlanDigest: successor.evaluationPlanDigest } };
  modern.policies = [
    ['mdn-company-release-gate-v1', 'static_check', successor.staticEvaluationId],
    ['mdn-company-scenario-eval-suite-v1', 'agent_eval', successor.scenarioEvaluationId],
  ].map(([policy,evaluatorKind,id]) => ({ policy,status:'passed',evaluation:{
    policy, evaluatorKind, id, passed:true, bundleDigest: upgrade.bundleDigest, owner, ontology,
    summary:{planDigest:successor.evaluationPlanDigest}, checks:[{passed:true}],
  } }));
  const confirmed = await run('preflight', handoff);
  assert.deepEqual(confirmed.successor, successor);
  assert.deepEqual(confirmed.recovery, recovery.prepared);
  for (const change of [{id:randomUUID()},{bundleDigest:sha('different bundle')},
    {summary:{planDigest:sha('stale')}},{checks:[{passed:false}]},{owner:'other'}]) {
    const receipt = modern.policies[1].evaluation;
    modern.policies[1].evaluation = {...receipt,...change};
    await assert.rejects(run('apply', handoff), /receipt does not match/);
    modern.policies[1].evaluation = receipt;
    assert.equal(active.id, historical.id);
  }
  const beforeRecovery = phases.length;
  const recoveredPrepared = await authorized();
  assert.equal(recoveredPrepared.status, 'verified');
  assert.deepEqual(recoveredPrepared.recovery, recovery.prepared);
  assert.equal(recoveredPrepared.installation.anchorInstallationId, historical.id);
  assert.deepEqual(phases.slice(beforeRecovery), ['preflight', 'apply', 'verify']);
  await assert.rejects(authorized(), /unchanged old publication/);
});

test('signed Spokes preserve a reported Foundry recovery conflict and the Hub holds the installation', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-mdn-company-hold-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const keyPair = () => generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const publisher = keyPair();
  const operator = 'synthetic-hold-test-operator';
  const hub = createApolloHubServer({
    ...testDatabase(t), artifactDir: join(dir, 'artifacts'), requireSignature: true,
    operatorToken: operator, publisherPublicKeys: { test: publisher.publicKey },
  });
  const { port } = await hub.start(0, '127.0.0.1');
  t.after(() => hub.close());
  const hubUrl = 'http://127.0.0.1:' + port;
  const call = async (path, method = 'GET', body = undefined) => {
    const res = await fetch(hubUrl + path, {
      method,
      headers: { authorization: 'Bearer ' + operator, ...(body && !Buffer.isBuffer(body) && { 'content-type': 'application/json' }) },
      body: Buffer.isBuffer(body) ? body : JSON.stringify(body),
    });
    return { status: res.status, data: await res.json() };
  };
  const digests = {};
  for (const version of ['0.8.0', '0.8.1', '0.8.3', '0.20.1', '0.20.2']) {
    const engine = version.startsWith('0.20.');
    const dependencies = engine || version === '0.8.0' ? {} : { 'mdn-foundry': version === '0.8.1' ? '0.20.1' : '0.20.2' };
    const bytes = Buffer.from('isolated test archive ' + version);
    const digest = sha(bytes);
    digests[version] = digest;
    assert.equal((await call('/api/v1/artifacts/' + digest, 'PUT', bytes)).status, 201);
    const signatureEnvelope = signReleaseAttestation({
      solution: engine ? 'mdn-foundry' : product, solutionVersion: version, archiveDigest: digest,
      kind: engine ? 'engine' : 'solution', channel: 'release', dependencies,
      migration: { mode: 'maintenance', reversible: true },
    }, publisher.privateKey, 'test');
    assert.equal((await call('/api/v1/releases', 'POST', { signatureEnvelope })).status, 201);
  }
  const candidateRelease = sha('candidate publication retained after 409');
  const recoveredRelease = sha('independently verified recovery successor');
  const held = [];
  for (const [flavor, scenario] of ['node', 'launcher'].flatMap(flavor => [
    [flavor, 'forward'], [flavor, 'rollback'], [flavor, 'required'], [flavor, 'recovered'],
  ])) {
    const key = keyPair();
    const name = flavor + '-' + scenario;
    const installationId = target + '-' + name;
    const receiptFile = join(dir, name + '.json');
    const journal = join(dir, name + '.txt');
    const dataFile = join(dir, name + '-data');
    const adapterPath = join(dir, name + '-adapter');
    writeFileSync(adapterPath, `#!${process.execPath}
const [op,target,digest] = process.argv.slice(2);
const { appendFileSync, writeFileSync } = require('node:fs');
const version = process.env.MDN_PRODUCT_VERSION;
const isRollback = process.env.MDN_ROLLBACK === 'true';
appendFileSync(${JSON.stringify(journal)}, (isRollback?'rollback ':'apply ')+version+'\\n');
const upgraded=digest===${JSON.stringify(digests['0.8.3'])};
const engine=process.env.MDN_PRODUCT_KIND==='engine';
const guardDuringRollback=${scenario !== 'forward'};
const requiresReview=${scenario === 'required'};
const restored=guardDuringRollback && isRollback && ${scenario === 'recovered'};
if (upgraded) writeFileSync(${JSON.stringify(dataFile)}, 'candidate-only data');
const blocked=guardDuringRollback ? isRollback && !engine : upgraded;
if (engine) console.log(JSON.stringify({target,digest,installation:{foundry:{version}}}));
else console.log(JSON.stringify({protocol:${JSON.stringify(protocol)},target,digest,status:blocked?(restored?'recovered':requiresReview?'recovery_required':'recovery_blocked'):'verified',
  reason:blocked?(restored?'PRIOR_STATE_VERIFIED':requiresReview?'FOUNDRY_ROLLBACK_CONFLICT_UNVERIFIED':'FOUNDRY_ROLLBACK_CONFLICT'):undefined,
  diagnostics:blocked ? {apply:{phase:'apply',reason:'FOUNDRY_PREPARE_TRANSPORT_ERROR',failedStage:'prepare_solution_upgrade',extra:'untrusted'},
    restore:{phase:'restore',reason:'UNVERIFIED',failedStage:'untrusted'}} : undefined,
  installation:{release:restored?${JSON.stringify(recoveredRelease)}:blocked&&requiresReview?${JSON.stringify(sha('unverified release'))}:upgraded||blocked?${JSON.stringify(candidateRelease)}:${JSON.stringify(sha('previous publication'))},
    workshop:{version:restored?'0.8.1':upgraded||blocked?'0.8.3':version}}}));
`, { mode: 0o700 });
    const probePath = join(dir, name + '-probe');
    writeFileSync(probePath, `#!${process.execPath}
const { existsSync } = require('node:fs');
process.exit(existsSync(${JSON.stringify(dataFile)}) ? 1 : 0);
`, { mode: 0o700 });
    const settings = {
      ...(scenario !== 'forward' && { healthProbes: { commands: [{ name: 'live', command: probePath }] } }),
      hubUrl, installationId, customer: customerId, stage: 'dev', target: installationId, solution: product, adapter: adapterPath,
      receiptFile, archiveCacheDir: join(dir, 'cache-' + name), privateKeyPem: key.privateKey,
      publisherPublicKeys: { test: publisher.publicKey }, requirePublisherSignature: true, rollbackOnFailure: true,
    };
    const endpoint = '/api/v1/installations/' + installationId;
    assert.equal((await call('/api/v1/installations', 'POST', {
      installationId, customer: customerId, stage: 'dev', channel: 'release', desiredSolution: product,
      desiredSolutionVersion: '0.8.1', desiredArchiveDigest: digests['0.8.1'], publicKeyPem: key.publicKey,
    })).status, 201);
    const configFile = join(dir, name + '-config.json');
    writeFileSync(configFile, JSON.stringify(settings), { mode: 0o600 });
    const launcher = fileURLToPath(new URL('../deploy/apollo-spoke', import.meta.url));
    const reconcile = flavor === 'node' ? () => reconcileOnce(settings) :
      async () => JSON.parse((await exec(launcher, ['--once', '--config=' + configFile])).stdout);
    assert.equal((await reconcile()).action, 'applied_plan');
    assert.equal((await call(endpoint + '/desired', 'PUT', {
      desiredSolutionVersion: '0.8.3', desiredArchiveDigest: digests['0.8.3'],
    })).status, 200);
    const failed = await reconcile();
    assert.equal(failed.action, 'blocked');
    const recovered = scenario === 'recovered';
    const expectedStatus = recovered ? 'recovered' : scenario === 'required' ? 'recovery_required' : 'recovery_blocked';
    const expectedRelease = recovered ? recoveredRelease : candidateRelease;
    assert.equal(failed.rollback.status, expectedStatus);
    assert.equal(failed.postReport.actual.archiveDigest, recovered ? null : digests['0.8.3']);
    assert.equal(failed.postReport.actual.solutionVersion, recovered ? '0.8.1' : '0.8.3');
    assert.equal(failed.postReport.actual.ontologyRelease, expectedRelease);
    assert.equal(failed.postReport.health.lastVerifiedAt, null);
    assert.ok(failed.postReport.blockedReason.includes(recovered ? 'PRIOR_STATE_VERIFIED' : 'FOUNDRY_ROLLBACK_CONFLICT'));
    const status = (await call(endpoint)).data;
    assert.equal(status.paused, true);
    assert.equal(status.healthStatus, 'unhealthy');
    const expected = 'apply 0.20.1\napply 0.8.1\napply 0.20.2\napply 0.8.3\n' +
      (scenario !== 'forward' ? 'rollback 0.8.1\n' : '');
    assert.equal(readFileSync(dataFile, 'utf8'), 'candidate-only data');
    const persisted = JSON.parse(readFileSync(receiptFile, 'utf8'));
    assert.match(persisted.blockedReason, /^foundry_recovery_hold:/);
    assert.equal(persisted.release, expectedRelease);
    assert.deepEqual(persisted.health.checks.foundryDiagnostics, {
      apply: { phase: 'apply', reason: 'FOUNDRY_PREPARE_TRANSPORT_ERROR', failedStage: 'prepare_solution_upgrade' },
      restore: { phase: 'restore', reason: 'UNVERIFIED' },
    });
    if (scenario !== 'forward') {
      assert.ok(failed.rollback.unrevertedProducts.includes('mdn-foundry'));
      assert.equal(failed.rollback.steps[0].status, failed.rollback.status);
    }
    const node = fileURLToPath(new URL('../spoke.mjs', import.meta.url));
    const restart = async () => JSON.parse((await (flavor === 'node'
      ? exec(process.execPath, [node, '--once', '--config=' + configFile])
      : exec(launcher, ['--once', '--config=' + configFile]))).stdout);
    assert.equal((await restart()).action, 'blocked');
    assert.equal(readFileSync(journal, 'utf8'), expected);
    held.push({ restart, journal, expected, endpoint, receiptFile });
  }
  assert.equal((await call('/api/v1/recalls', 'POST', {
    archiveDigest: digests['0.8.3'], reason: 'synthetic recall during guarded recovery hold',
  })).status, 201);
  for (const { restart, journal, expected, endpoint, receiptFile } of held) {
    const result = await restart();
    assert.equal(result.action, 'blocked');
    assert.match(result.reason, /foundry_recovery_hold/);
    const status = (await call(endpoint)).data;
    assert.equal(status.paused, true);
    assert.match(JSON.parse(readFileSync(receiptFile, 'utf8')).blockedReason, /^foundry_recovery_hold:/);
    assert.match(result.report.blockedReason, /^foundry_recovery_hold:/);
    assert.equal(readFileSync(journal, 'utf8'), expected);
  }
});
