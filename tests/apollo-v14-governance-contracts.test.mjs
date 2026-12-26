import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import {
  parseFoundryEvaluationGuard,
  validateEvaluationEvidenceIds,
} from '../adapters/foundry-descriptor.mjs';

const contract = JSON.parse(
  readFileSync(
    new URL('../contracts/ontology-governance/mdn-governance-contracts-v1.json', import.meta.url),
    'utf8',
  ),
);

test('P2-01: MDN-Apollo conforms to shared mdn-governance-contracts-v1 solutionEvaluationGuard fixtures', () => {
  assert.equal(contract.contract, 'mdn-governance-contracts-v1');
  assert.equal(contract.owner, 'MDN-Foundry');
  assert.equal(contract.limits.maxChangedComputeEndpoints, 100);
  assert.equal(contract.limits.maxEvaluationSuites, 8);
  assert.equal(contract.limits.maxEvaluationEvidenceIds, 8);

  for (const validCase of contract.fixtures.solutionEvaluationGuard.valid) {
    const parsed = parseFoundryEvaluationGuard(validCase.payload, null, validCase.name);
    assert.ok(parsed, `expected valid fixture ${validCase.name} to parse`);
    assert.equal(parsed.evaluationPlanDigest, validCase.payload.evaluationPlanDigest);
    assert.equal(parsed.evaluationPolicyDigest, validCase.payload.evaluationPolicyDigest);
    assert.equal(parsed.evaluationSuites.length, validCase.payload.evaluationSuites.length);
  }

  for (const invalidCase of contract.fixtures.solutionEvaluationGuard.invalid) {
    assert.throws(
      () => parseFoundryEvaluationGuard(invalidCase.payload, null, invalidCase.name),
      `expected invalid fixture ${invalidCase.name} (${invalidCase.reason}) to throw`,
    );
  }

  // Also verify evaluationEvidenceIds enforces distinct UUIDs and max=8
  const validIds = Array.from(
    { length: contract.limits.maxEvaluationEvidenceIds },
    (_, i) => `00000000-0000-4000-8000-${(i + 1).toString(16).padStart(12, '0')}`,
  );
  assert.deepEqual(validateEvaluationEvidenceIds(validIds), validIds);
  assert.throws(() => validateEvaluationEvidenceIds([...validIds, '00000000-0000-4000-8000-000000000099']));
  assert.throws(() => validateEvaluationEvidenceIds([validIds[0], validIds[0]]));
  assert.throws(() => validateEvaluationEvidenceIds(['not-a-uuid']));
});
