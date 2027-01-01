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

test('repeats require a recorded archive digest even when the version matches', () => {
  assert.deepEqual(digests(solve('*', { uncertainProducts: new Map([['App', {}], ...uncertain()]) })), ['e1', 'app']);
  assert.deepEqual(digests(solve('*', { currentComponents: { ...currentComponents, Engine: { version: '1.0.0' } } })), []);
});

test('a needed open dependency repeats the recorded release or takes the ordinary upgrade', () => {
  assert.deepEqual(digests(solve('*')), ['e1']);
  assert.deepEqual(digests(solve('>=2.0.0')), ['e3']);
  assert.deepEqual(digests(solve('*', { recalls: new Set(['e1', 'e2']) })), ['e3']);
  const target = { ...app, dependencies: { Engine: '*' } };
  assert.deepEqual(digests(solve('*', { catalog: [target] })), []);
  assert.deepEqual(digests(solve('*', { catalog: [target, { ...engines[0], channel: 'dev' }] })), []);
});

test('uncertain dependencies still backtrack across transitive constraints', () => {
  const catalog = [{ ...app, dependencies: { Engine: '*' } },
    ...engines.map((e, i) => i < 2 ? { ...e, dependencies: { Missing: '*' } } : e)];
  assert.deepEqual(digests(solve('*', { catalog })), ['e3']);
});

test('an irreversible dependency attempt waits unless the ordinary plan changes it', () => {
  const options = { uncertainProducts: uncertain({ reversible: false }) };
  assert.deepEqual(digests(solve('*', options)), []);
  assert.deepEqual(digests(solve('<2.0.0', options)), []);
  assert.deepEqual(digests(solve('>=3.0.0', options)), ['e3']);
  const catalog = [{ ...app, dependencies: { Engine: '3.0.0' } }, engines[0], engines[1],
    { ...engines[2], migration: { minFromVersion: '2.0.0' } }];
  assert.deepEqual(solve(null, { catalog, ...options }), solve(null, { catalog, uncertainProducts: undefined }));
});

test('an unneeded uncertain product waits unless its recorded release was recalled', () => {
  assert.deepEqual(digests(solve(null)), []);
  assert.deepEqual(digests(solve(null, { recalls: new Set(['e1']) })), ['e3']);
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

test('a cycle introduced by a repeat leaves the ordinary plan and digest intact', () => {
  const engine = release('Engine', 1, { App: '*' });
  const options = scenario([app, engine], release('App', 2, { Engine: '*' }), [], [engine2]);
  options.currentComponents.Engine.dependencies = {};
  const ordinary = solveUpgradePlan({ ...options, uncertainProducts: undefined });
  assert.deepEqual(digests(ordinary), ['App2']);
  assert.deepEqual(solveUpgradePlan(options), ordinary);
});

test('reported dependency ranges must match the catalog for a repeat regardless of key order', () => {
  const engine = release('Engine', 1, { Tool: '1.0.0', Lib: '*' });
  const options = scenario([app, engine, release('Tool', 1), release('Lib', 1)],
    release('App', 2, { Engine: '*' }), [], [engine2]);
  options.currentComponents.Engine.dependencies = { Lib: '*', Tool: '*' };
  assert.deepEqual(digests(solveUpgradePlan(options)), ['App2']);
  options.currentComponents.Engine.dependencies.Tool = '1.0.0';
  assert.deepEqual(digests(solveUpgradePlan(options)), ['Engine1', 'App2']);
});

test('a cycle in the ordinary plan remains an error with an open Engine', () => {
  const engine = release('Engine', 1, { App: '*' });
  const options = scenario([app, engine], release('App', 2, { Engine: '*' }), [], [engine2]);
  assert.throws(() => solveUpgradePlan({ ...options, uncertainProducts: undefined }), { code: 'SOLVER_CYCLE' });
  assert.throws(() => solveUpgradePlan(options), { code: 'SOLVER_CYCLE' });
});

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

test('a recalled open sibling takes the ordinary replacement', () => {
  const tool2 = release('Tool', 2);
  const options = scenario([app, release('Tool', 1)], release('App', 2), [tool2, release('Tool', 3)], [tool2]);
  assert.deepEqual(digests(solveUpgradePlan({ ...options, recalls: new Set(['Tool1']) })), ['App2', 'Tool3']);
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

test('repeating Tool puts its Lib upgrade before Tool and App', () => {
  const tool = release('Tool', 1, { Lib: '*' });
  const options = scenario([app, tool, lib], release('App', 2, { Tool: '*' }), [release('Lib', 2)], [tool]);
  options.recalls = new Set(['Lib1']);
  const ordinary = solveUpgradePlan({ ...options, uncertainProducts: undefined });
  assert.deepEqual(digests(ordinary), ['App2', 'Lib2']);
  assert.equal(ordinary.planDigest, '12b2e245cb6b2cf087691e1d2001f079d9ecfd1673ef62f0a5adada994e2da8e');
  const result = solveUpgradePlan(options);
  assert.deepEqual(digests(result), ['Lib2', 'Tool1', 'App2']);
  assert.deepEqual(result.resolved, ordinary.resolved);
});

for (const count of [1, 11]) {
  test(`the default search budget suffices with ${count} open C products`, () => {
    const names = Array.from({ length: 11 }, (_, i) => 'C' + i);
    const dependencies = Object.fromEntries(['B', ...names].map(p => [p, '*']));
    const current = ['App', 'B', ...names, 'D'].map(p => release(p, 1));
    const attempts = names.map(p => release(p, 2));
    const options = scenario(current, release('App', 2, { ...dependencies, D: '>=2.0.0' }), [
      release('App', 3, { C0: '2.0.0' }), release('B', 2), ...attempts,
      release('D', 2, { B: '2.0.0' }), release('D', 3, { B: '2.0.0' }),
    ], attempts.slice(0, count));
    const ordinary = solveUpgradePlan({ ...options, uncertainProducts: undefined });
    assert.deepEqual(digests(ordinary), ['B2', 'D3', 'App2']);
    const result = solveUpgradePlan(options);
    assert.deepEqual(digests(result), ['B2', ...names.slice(0, count).sort().map(p => p + 1), 'D3', 'App2']);
    assert.deepEqual(result.resolved, ordinary.resolved);
  });
}

test('seeded plans keep every ordinary hop and repeat exactly the needed reversible products', () => {
  let seed = 233;
  const random = () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed / 2 ** 32;
  };
  const pick = values => values[Math.floor(random() * values.length)];
  const deps = { Lib: [], Engine: ['Lib'], Tool: ['Engine', 'Lib'], App: ['Tool', 'Engine', 'Lib'] };
  const byProduct = steps => steps.map(({ order, ...step }) => step)
    .sort((a, b) => a.product.localeCompare(b.product));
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
    const open = options.uncertainProducts;
    for (const attempt of open.values()) if (random() < 0.25) attempt.reversible = false;
    let ordinary;
    try {
      ordinary = solveUpgradePlan({ ...options, uncertainProducts: undefined });
    } catch (err) {
      assert.equal(err.code, 'SOLVER_CONFLICT', label);
      assert.throws(() => solveUpgradePlan(options), { code: err.code, message: err.message }, label);
      continue;
    }

    const result = solveUpgradePlan(options);
    assert.deepEqual(result.resolved, ordinary.resolved, label);
    const changed = new Set(ordinary.steps.map(step => step.product));
    const needed = new Set(['App', ...changed, ...current.map(r => r.solution).filter(p => !open.has(p))]);
    for (const product of needed) {
      const chosen = options.catalog.find(r => r.archiveDigest === ordinary.resolved[product].archiveDigest);
      for (const dep of Object.keys(chosen.dependencies)) needed.add(dep);
    }
    const repeats = current.filter(r => open.has(r.solution) && !changed.has(r.solution) &&
      needed.has(r.solution) && open.get(r.solution).reversible !== false && !r.recalled);
    const added = result.steps.filter(step => !changed.has(step.product));
    assert.deepEqual(added.map(step => step.archiveDigest).sort(), repeats.map(r => r.archiveDigest).sort(), label);
    assert.deepEqual(byProduct(result.steps.filter(step => changed.has(step.product))), byProduct(ordinary.steps), label);
    for (const [i, step] of result.steps.entries()) {
      assert.equal(step.order, i + 1, label);
      for (const dep of Object.keys(step.dependencies)) {
        assert.ok(result.steps.findLastIndex(s => s.product === dep) < i, label);
      }
    }
  }
});
