import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { canonicalJsonString, computeContentDigest } from '../adapters/agents-descriptor.mjs';
import { canonicalJson } from '../fleet-report.mjs';

const vectors = JSON.parse(
  readFileSync(new URL('../contracts/canonical-json/mdn-jcs-v1.json', import.meta.url), 'utf8'),
);
const sha256 = (text) => createHash('sha256').update(text, 'utf8').digest('hex');

test('the shared mdn-jcs-v1 vector file is intact', () => {
  assert.equal(vectors.contract, 'mdn-jcs-v1');
  assert.ok(vectors.cases.length >= 20, `vector file lost cases: ${vectors.cases.length}`);
});

for (const [label, canonicalize] of [
  ['fleet-report canonicalJson', canonicalJson],
  ['agents-descriptor canonicalJsonString', canonicalJsonString],
]) {
  test(`${label} conforms to every mdn-jcs-v1 vector`, () => {
    for (const vector of vectors.cases) {
      const canonical = canonicalize(JSON.parse(vector.input));
      assert.equal(canonical, vector.canonical, vector.name);
      assert.equal(sha256(canonical), vector.sha256, vector.name);
    }
  });
}

test('agent-pack content digest hashes the JCS form of the sorted file map', () => {
  const fileDigests = { 'b/10.yaml': 'b'.repeat(64), 'a/9.yaml': 'a'.repeat(64), 'a/10.yaml': 'c'.repeat(64) };
  assert.equal(computeContentDigest(fileDigests), sha256(canonicalJson({ files: fileDigests })));
});

test('canonical JSON orders nested keys, escapes strings and preserves ECMAScript number boundaries', () => {
  const value = {
    z: 1,
    nums: [0, -0, 1, 0.000001, 0.0000001, 1e20, 1e21, 123.45],
    a: { d: true, b: null, c: [3, 'hello\n"world"'] },
  };
  assert.equal(canonicalJson(value),
    String.raw`{"a":{"b":null,"c":[3,"hello\n\"world\""],"d":true},"nums":[0,0,1,0.000001,1e-7,100000000000000000000,1e+21,123.45],"z":1}`);
});
