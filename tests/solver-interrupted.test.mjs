import assert from 'node:assert/strict';
import test from 'node:test';
import { solveUpgradePlan } from '../solver.mjs';

const app = { solution: 'App', solutionVersion: '1.0.0', archiveDigest: 'app', channel: 'release' };
const engines = [1, 2, 3].map(n => ({
  solution: 'Engine', solutionVersion: n + '.0.0', archiveDigest: 'e' + n, channel: 'release', kind: 'engine',
}));
const currentComponents = {
  App: { version: '1.0.0', archiveDigest: 'app' },
  Engine: { version: '1.0.0', archiveDigest: 'e1' },
};
const uncertain = (attempt = {}) => new Map([['Engine', { archiveDigest: 'e2', ...attempt }]]);
const solve = (range, options = {}) => solveUpgradePlan({
  targetProduct: 'App', targetDigest: 'app', currentComponents, uncertainProducts: uncertain(),
  catalog: [{ ...app, dependencies: range ? { Engine: range } : {} }, ...engines], ...options,
});
const digests = plan => plan.steps.map(s => s.archiveDigest);

test('uncertain roots and dependencies are steps even when the digest or version matches', () => {
  assert.deepEqual(digests(solve('*', { uncertainProducts: new Map([['App', {}], ...uncertain()]) })), ['e1', 'app']);
  assert.deepEqual(digests(solve('*', { currentComponents: { ...currentComponents, Engine: { version: '1.0.0' } } })), ['e1']);
});

test('uncertain dependencies prefer the recorded, attempted and highest eligible releases in order', () => {
  assert.deepEqual(digests(solve('*')), ['e1']);
  assert.deepEqual(digests(solve('>=2.0.0')), ['e2']);
  assert.deepEqual(digests(solve('*', { recalls: new Set(['e1', 'e2']) })), ['e3']);
  assert.deepEqual(digests(solve('*', { catalog: [{ ...app, dependencies: { Engine: '*' } }] })), []);
});

test('uncertain dependencies still backtrack across transitive constraints', () => {
  const catalog = [{ ...app, dependencies: { Engine: '*' } },
    ...engines.map((e, i) => i < 2 ? { ...e, dependencies: { Missing: '*' } } : e)];
  assert.deepEqual(digests(solve('*', { catalog })), ['e3']);
});

test('an irreversible attempt prefers its digest, then no step, then other eligible releases', () => {
  const options = { uncertainProducts: uncertain({ reversible: false }) };
  assert.deepEqual(digests(solve('*', options)), ['e2']);
  assert.deepEqual(digests(solve('<2.0.0', options)), []);
  assert.deepEqual(digests(solve('>=3.0.0', options)), ['e3']);
});

test('an unneeded uncertain product adds no step even if its recorded release was recalled', () => {
  assert.deepEqual(digests(solve(null)), []);
  assert.deepEqual(digests(solve(null, { recalls: new Set(['e1']) })), []);
});

test('an empty set of uncertain products preserves the plan and digest', () => {
  const ordinary = solve('>=2.0.0', { uncertainProducts: undefined });
  const empty = solve('>=2.0.0', { uncertainProducts: new Map() });
  assert.deepEqual(digests(ordinary), ['e3']);
  assert.equal(empty.planDigest, ordinary.planDigest);
  assert.deepEqual(empty, ordinary);
});
