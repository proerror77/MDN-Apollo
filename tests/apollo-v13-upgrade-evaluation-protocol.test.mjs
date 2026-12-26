import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { parseFoundryOntologyPackage } from '../adapters/foundry-descriptor.mjs';
import { runFoundryOntologyRollout } from '../adapters/foundry/mdn-ontology-rollout.mjs';

const sha = (s) => createHash('sha256').update(s).digest('hex');

function createTarGz(srcDir, outFile) {
  execFileSync('tar', ['-czf', outFile, '-C', srcDir, '.']);
  return sha(readFileSync(outFile));
}

test('P1-02 / P1-03: Apollo guarded upgrade forwards evaluationGuard on prepare and checks effectivePolicyDigest on gate+activate', async (t) => {
  const workDir = realpathSync(mkdtempSync(join(tmpdir(), 'apollo-p102-')));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));

  const suiteId = randomUUID();
  const evidenceId = randomUUID();
  const installationId = randomUUID();
  const bundleDigest = sha('forge-bundle-v2');
  const planDigest = sha('forge-eval-plan-v2');
  const evalPolicyDigest = sha('forge-eval-policy-v2');
  const trialDigest = sha('forge-trial-v2');
  const effectivePolicyDigest = sha('forge-effective-policy-v2');
  const defDigestV2 = sha('forge-def-v2');

  const calls = [];
  let activeDefDigest = sha('forge-def-v1');
  let activeRelease = 'rel-v1';
  let activatedPolicyDigest = effectivePolicyDigest;

  const srv = createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const bodyText = Buffer.concat(chunks).toString('utf8');
    const body = bodyText ? JSON.parse(bodyText) : {};
    calls.push({ method: req.method, url: req.url, body });

    if (req.method === 'GET' && req.url === '/health') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        foundryVersion: '0.20.2',
        definitionDigest: activeDefDigest,
        ontologyRelease: activeRelease,
        activeCandidateDigest: activeRelease === 'rel-v2' ? bundleDigest : null,
      }));
      return;
    }
    if (req.url === '/ontology/services/installed_solution_views') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        items: [{
          solution: 'forge-delivery',
          version: activeRelease === 'rel-v2' ? '2.0.0' : '1.0.0',
          definitionDigest: activeDefDigest,
          ontologyRelease: activeRelease,
        }],
      }));
      return;
    }
    if (req.url === '/ontology/services/list_applied_components') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ items: [] }));
      return;
    }
    if (req.url === '/ontology/services/prepare_solution_upgrade') {
      assert.equal(body.evaluationPlanDigest, planDigest, 'prepare must carry evaluationPlanDigest');
      assert.equal(body.evaluationPolicyDigest, evalPolicyDigest, 'prepare must carry evaluationPolicyDigest');
      assert.equal(Array.isArray(body.evaluationSuites), true, 'prepare must carry evaluationSuites');
      assert.equal(body.evaluationSuites[0].id, suiteId);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        installation: { id: installationId, state: 'upgrade_prepared' },
        preparedRelease: 'rel-v2',
        bundleDigest,
      }));
      return;
    }
    if (req.url === '/ontology/services/evaluate_bundle_gate') {
      assert.equal(body.bundleDigest, bundleDigest);
      assert.deepEqual(body.requiredPolicies, ['delivery_signoff']);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        bundleDigest,
        passed: true,
        allowed: true,
        effectivePolicyDigest,
      }));
      return;
    }
    if (req.url === '/ontology/services/activate_solution_upgrade') {
      assert.equal(body.installationId, installationId);
      assert.deepEqual(body.evaluationEvidenceIds, [evidenceId]);
      assert.deepEqual(body.requiredPolicies, ['delivery_signoff']);
      assert.equal(body.expectedEffectivePolicyDigest, effectivePolicyDigest);
      activeDefDigest = defDigestV2;
      activeRelease = 'rel-v2';
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        installation: { id: installationId, state: 'installed' },
        ontologyRelease: 'rel-v2',
        effectivePolicyDigest: activatedPolicyDigest,
      }));
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  t.after(() => srv.close());
  const baseUrl = `http://127.0.0.1:${srv.address().port}`;
  const env = {
    MDN_FOUNDRY_URL: baseUrl,
    MDN_FOUNDRY_TOKEN: 'test-token',
    MDN_FOUNDRY_BASE_DIR: join(workDir, 'base'),
    MDN_FOUNDRY_STATE_DIR: join(workDir, 'state'),
    MDN_FOUNDRY_HEALTH_TIMEOUT_MS: '5000',
    MDN_FOUNDRY_HEALTH_POLL_MS: '25',
  };

  // 1. Standard mode rejects evaluationEvidenceIds fail-closed before HTTP calls.
  const badStdDir = join(workDir, 'bad-std');
  mkdirSync(badStdDir, { recursive: true });
  writeFileSync(join(badStdDir, 'solution-package.json'), JSON.stringify({
    kind: 'solution',
    solution: 'forge-delivery',
    solutionVersion: '2.0.0',
    operation: 'upgrade_solution_package',
    upgradeMode: 'standard',
    package: { format: 'mdn-solution-package-v1' },
    overlay: { format: 'mdn-solution-overlay-v1' },
    evaluationEvidenceIds: [evidenceId],
  }));
  assert.throws(
    () => parseFoundryOntologyPackage(badStdDir),
    /Conflicting upgradeMode="standard"/,
  );

  // 2. Guarded prepare/upgrade without evaluationGuard fails closed before HTTP calls.
  const badGuardedDir = join(workDir, 'bad-guarded');
  mkdirSync(badGuardedDir, { recursive: true });
  writeFileSync(join(badGuardedDir, 'solution-package.json'), JSON.stringify({
    kind: 'solution',
    solution: 'forge-delivery',
    solutionVersion: '2.0.0',
    operation: 'upgrade_solution_package',
    package: { format: 'mdn-solution-package-v1' },
    overlay: { format: 'mdn-solution-overlay-v1' },
    evaluationEvidenceIds: [evidenceId],
  }));
  assert.throws(
    () => parseFoundryOntologyPackage(badGuardedDir),
    /requires evaluationPlanDigest, evaluationPolicyDigest, and evaluationSuites/,
  );

  // 3. Full guarded upgrade passes prepare (with evaluationGuard) -> gate -> activate (with evidence + policy digest)!
  const okDir = join(workDir, 'ok-guarded');
  mkdirSync(okDir, { recursive: true });
  writeFileSync(join(okDir, 'solution-package.json'), JSON.stringify({
    kind: 'solution',
    solution: 'forge-delivery',
    solutionVersion: '2.0.0',
    operation: 'upgrade_solution_package',
    upgradeMode: 'guarded',
    definitionDigest: defDigestV2,
    ontologyRelease: 'rel-v2',
    package: { format: 'mdn-solution-package-v1' },
    overlay: { format: 'mdn-solution-overlay-v1' },
    requiredPolicies: ['delivery_signoff'],
    evaluationPlanDigest: planDigest,
    evaluationPolicyDigest: evalPolicyDigest,
    evaluationSuites: [{ id: suiteId, revision: 1, trialDigest }],
    evaluationEvidenceIds: [evidenceId],
  }));
  const okTar = join(workDir, 'ok.tar.gz');
  const okDigest = createTarGz(okDir, okTar);

  const receipt = await runFoundryOntologyRollout({
    op: 'apply',
    target: 'forge-prod',
    digest: okDigest,
    archivePath: okTar,
    productKind: 'solution',
    env,
  });
  assert.equal(receipt.installation.upgradeMode, 'guarded');
  assert.equal(receipt.installation.evaluationPlanDigest, planDigest);
  assert.equal(receipt.installation.evaluationPolicyDigest, evalPolicyDigest);
  assert.equal(receipt.installation.effectivePolicyDigest, effectivePolicyDigest);
  assert.deepEqual(receipt.installation.evaluationEvidenceIds, [evidenceId]);
  assert.equal(calls.some(c => c.url === '/ontology/services/prepare_solution_upgrade'), true);
  assert.equal(calls.some(c => c.url === '/ontology/services/evaluate_bundle_gate'), true);
  assert.equal(calls.some(c => c.url === '/ontology/services/activate_solution_upgrade'), true);

  // 4. Mismatched effectivePolicyDigest between gate and activation fails closed!
  activeDefDigest = sha('forge-def-v1');
  activeRelease = 'rel-v1';
  activatedPolicyDigest = sha('drifted-policy-digest');
  await assert.rejects(
    () => runFoundryOntologyRollout({
      op: 'apply',
      target: 'forge-prod',
      digest: okDigest,
      archivePath: okTar,
      productKind: 'solution',
      env,
    }),
    /effectivePolicyDigest mismatch/,
  );

  // 5. P1 regression: prepare_solution_upgrade (without autoActivate) preserves active v1 state
  //    and subsequent verify without archive rejects the unactivated prepared v2 digest.
  activeDefDigest = sha('forge-def-v1');
  activeRelease = 'rel-v1';
  activatedPolicyDigest = effectivePolicyDigest;
  const prepEnv = {
    ...env,
    MDN_FOUNDRY_BASE_DIR: join(workDir, 'base-prep'),
    MDN_FOUNDRY_STATE_DIR: join(workDir, 'state-prep'),
  };
  mkdirSync(prepEnv.MDN_FOUNDRY_STATE_DIR, { recursive: true });
  const v1Digest = sha('forge-archive-v1');
  writeFileSync(join(prepEnv.MDN_FOUNDRY_STATE_DIR, 'installation.json'), JSON.stringify({
    instance: 'forge-prod',
    storage: 'foundry',
    solution: 'forge-delivery',
    solutionVersion: '1.0.0',
    digest: v1Digest,
    release: 'rel-v1',
    ontologyRelease: 'rel-v1',
    components: {
      'forge-delivery': { kind: 'solution', version: '1.0.0', archiveDigest: v1Digest },
    },
  }));
  const prepDir = join(workDir, 'prep-only');
  mkdirSync(prepDir, { recursive: true });
  writeFileSync(join(prepDir, 'solution-package.json'), JSON.stringify({
    kind: 'solution',
    solution: 'forge-delivery',
    solutionVersion: '2.0.0',
    operation: 'prepare_solution_upgrade',
    upgradeMode: 'guarded',
    definitionDigest: defDigestV2,
    ontologyRelease: 'rel-v2',
    package: { format: 'mdn-solution-package-v1' },
    overlay: { format: 'mdn-solution-overlay-v1' },
    requiredPolicies: ['delivery_signoff'],
    evaluationPlanDigest: planDigest,
    evaluationPolicyDigest: evalPolicyDigest,
    evaluationSuites: [{ id: suiteId, revision: 1, trialDigest }],
  }));
  const prepTar = join(workDir, 'prep.tar.gz');
  const prepDigest = createTarGz(prepDir, prepTar);

  const prepReceipt = await runFoundryOntologyRollout({
    op: 'apply',
    target: 'forge-prod',
    digest: prepDigest,
    archivePath: prepTar,
    productKind: 'solution',
    env: prepEnv,
  });
  assert.equal(prepReceipt.installation.solutionVersion, '1.0.0', 'prepare-only must keep active v1 solutionVersion');
  assert.equal(prepReceipt.installation.digest, v1Digest, 'prepare-only must keep active v1 digest');
  assert.equal(prepReceipt.installation.components['forge-delivery']?.archiveDigest, v1Digest);
  assert.equal(prepReceipt.installation.preparedInstallation?.solutionVersion, '2.0.0');
  assert.equal(prepReceipt.installation.preparedInstallation?.archiveDigest, prepDigest);
  assert.equal(prepReceipt.installation.preparedInstallation?.bundleDigest, bundleDigest);

  await assert.rejects(
    () => runFoundryOntologyRollout({
      op: 'verify',
      target: 'forge-prod',
      digest: prepDigest,
      productKind: 'solution',
      env: prepEnv,
    }),
    /does not reflect expected solution digest/,
    'verify without archive must reject unactivated prepared v2 digest',
  );
});
