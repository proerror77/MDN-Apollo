import assert from 'node:assert/strict';
import test from 'node:test';
import { satisfiesRange } from '../semver.mjs';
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

test('an unneeded uncertain product waits unless its recorded release was recalled', () => {
  assert.deepEqual(digests(solve(null)), []);
  assert.deepEqual(digests(solve(null, { recalls: new Set(['e1']) })), ['e2']);
});

test('an empty set of uncertain products preserves the plan and digest', () => {
  const ordinary = solve('>=2.0.0', { uncertainProducts: undefined });
  const empty = solve('>=2.0.0', { uncertainProducts: new Map() });
  assert.deepEqual(digests(ordinary), ['e3']);
  assert.equal(empty.planDigest, ordinary.planDigest);
  assert.deepEqual(empty, ordinary);
});

function release(solution, major, dependencies = {}) {
  return { solution, solutionVersion: major + '.0.0', archiveDigest: solution + major,
    kind: solution === 'Engine' ? 'engine' : 'solution', channel: 'release', dependencies };
}

function scenario(installed, target, available, attempts) {
  return {
    currentComponents: Object.fromEntries(installed.map(r =>
      [r.solution, { version: r.solutionVersion, archiveDigest: r.archiveDigest }])),
    catalog: [...installed, target, ...available], targetProduct: 'App', targetDigest: target.archiveDigest,
    uncertainProducts: new Map(attempts.map(r => [r.solution, { archiveDigest: r.archiveDigest }])),
  };
}

const engine1 = release('Engine', 1);
const engine2 = release('Engine', 2);
const tool1 = release('Tool', 1, { Engine: '^1.0.0' });
const app2 = release('App', 2, { Engine: '^2.0.0' });
const installed = [app, engine1, tool1];

test('an Engine upgrade moves an open Tool that requires the old Engine', () => {
  const tool2 = release('Tool', 2, { Engine: '^2.0.0' });
  const options = scenario(installed, app2, [engine2, tool2], [tool2]);
  assert.deepEqual(digests(solveUpgradePlan(options)), ['Engine2', 'App2', 'Tool2']);
});

for (const recalled of [false, true]) {
  test(`an open Tool still blocks an incompatible Engine upgrade (Tool 1 recalled: ${recalled})`, () => {
    const tool2 = release('Tool', 2, tool1.dependencies);
    const options = scenario(installed, app2, [engine2, tool2], [tool2]);
    if (recalled) options.recalls = new Set(['Tool1']);
    assert.throws(() => solveUpgradePlan({ ...options, uncertainProducts: undefined }), ordinary => {
      assert.equal(ordinary.code, 'SOLVER_CONFLICT');
      assert.throws(() => solveUpgradePlan(options), { code: ordinary.code, message: ordinary.message });
      return true;
    });
  });
}

test('a recalled open sibling takes its attempted release before a higher version', () => {
  const tool2 = release('Tool', 2);
  const options = scenario([app, release('Tool', 1)], release('App', 2), [tool2, release('Tool', 3)], [tool2]);
  assert.deepEqual(digests(solveUpgradePlan({ ...options, recalls: new Set(['Tool1']) })), ['App2', 'Tool2']);
});

test('a waiting Tool does not order a repair of its open Engine dependency', () => {
  const tool2 = release('Tool', 2);
  const options = scenario(installed, release('App', 3), [engine2, tool2], [tool2, engine2]);
  assert.deepEqual(digests(solveUpgradePlan(options)), ['App3']);
});

const lib = release('Lib', 1);

test('a closed sibling requires its open dependency even when the new App does not', () => {
  const tool = release('Tool', 2, { Lib: '*' });
  const options = scenario([release('App', 3), tool, engine1, lib], app, [], [lib]);
  assert.deepEqual(digests(solveUpgradePlan(options)), ['app', 'Lib1']);
});

test('a late requirement repairs Lib without downgrading the Tool that needs it', () => {
  const tool = release('Tool', 3, { Lib: '^1.0.0' });
  const options = scenario([release('App', 2), tool, lib], release('App', 3, { Tool: '*' }), [release('Tool', 2)], [lib]);
  assert.deepEqual(digests(solveUpgradePlan(options)), ['App3', 'Lib1']);
});

test('open products preserve solvability, all dependency ranges and repairs in seeded catalogs', () => {
  let seed = 233;
  const random = () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed / 2 ** 32;
  };
  const pick = values => values[Math.floor(random() * values.length)];
  const deps = { Lib: [], Engine: ['Lib'], Tool: ['Engine', 'Lib'], App: ['Tool', 'Engine', 'Lib'] };
  function plan(options) {
    try {
      return solveUpgradePlan(options);
    } catch (err) {
      if (err.code !== 'SOLVER_CONFLICT') throw err;
      return null;
    }
  }
  for (let i = 0; i < 4000; ++i) {
    const label = 'seed ' + seed;
    const current = [], available = [], attempts = [];
    let target;
    for (const [product, dependencies] of Object.entries(deps)) {
      const versions = [1, 2, 3].map(n => {
        const ranges = {};
        for (const dep of dependencies) {
          // All recorded releases are version 1 and fit together before the update.
          if (random() < 0.5) ranges[dep] = pick(n === 1 ? ['*', '^1.0.0'] : ['*', '^1.0.0', '^2.0.0', '>=2.0.0']);
        }
        const r = release(product, n, ranges);
        if (product !== 'App' && random() < 0.125) r.recalled = true;
        return r;
      });
      current.push(versions[0]);
      if (product === 'App') target = versions[2];
      else {
        available.push(versions[1], versions[2]);
        if (random() < 0.5) attempts.push(pick(versions));
      }
    }
    if (!attempts.length) continue;
    const options = scenario(current, target, available, attempts);
    const ordinary = plan({ ...options, uncertainProducts: undefined });
    const result = plan(options);
    assert.equal(Boolean(result), Boolean(ordinary), label);
    if (!result) continue;

    const end = new Map(current.map(r => [r.solution, r]));
    const steps = new Set();
    for (const step of result.steps) {
      steps.add(step.product);
      end.set(step.product, options.catalog.find(r => r.archiveDigest === step.archiveDigest));
    }
    const open = options.uncertainProducts;
    const roots = new Set([...end.keys()].filter(p => !open.has(p) || steps.has(p)));
    const needed = new Set();
    for (const p of roots) {
      for (const dep of Object.keys(end.get(p).dependencies)) {
        needed.add(dep);
        roots.add(dep);
      }
    }
    const fits = r => Object.entries(r.dependencies).every(([dep, range]) => satisfiesRange(end.get(dep).solutionVersion, range));
    for (const recorded of current) {
      const p = recorded.solution;
      const r = end.get(p);
      assert.equal(result.resolved[p]?.archiveDigest, r.archiveDigest, label);
      assert.ok(!r.recalled && fits(r), label);
      if (open.has(p)) assert.equal(steps.has(p), needed.has(p) || recorded.recalled === true || !fits(recorded), label);
    }
  }
});
