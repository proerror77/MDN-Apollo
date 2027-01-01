import assert from 'node:assert/strict';
import { sign } from 'node:crypto';
import test from 'node:test';
import { buildFleetReport } from '../fleet-report.mjs';
import { rolloutSite } from './rollout-site.mjs';
import { write } from './spoke-fixture.mjs';

async function heartbeat(s, open, actual = {}, progress = {}) {
  const report = buildFleetReport({
    ...s.config, components: s.initial.components, ...actual,
    checks: open ? { _rolloutInProgress: { open, ...progress } } : {},
  });
  const response = await fetch(s.config.hubUrl + '/spoke/v1/heartbeat', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(report),
  });
  assert.equal(response.status, 200);
  return (await response.json()).directive;
}

const engine = { product: 'Engine', archiveDigest: 'f'.repeat(64) };

test('a download failure without a usable digest still counts against the main target', async t => {
  const s = await rolloutSite(t, { autoPause: true });
  await s.want('App2');
  await s.registry.ingestReport(buildFleetReport({
    ...s.config, blockedReason: 'artifact_pull_failed: missing archive',
    checks: { pullError: { targetDigest: 'invalid' } },
  }));
  const status = await s.status();
  assert.equal(status.paused, true);
  assert.equal(status.failedTargetDigest, s.digest('App2'));
});

test('a reported copy outside the desired plan grants no order or download right', async t => {
  const s = await rolloutSite(t);
  const digest = s.digest('Engine1');
  async function download() {
    const timestamp = new Date().toISOString();
    const signature = sign(null, Buffer.from(`site\n${timestamp}\n${digest}`), s.config.privateKeyPem);
    const res = await fetch(s.config.hubUrl + '/spoke/v1/artifacts/' + digest, { headers: {
      'x-apollo-installation': 'site', 'x-apollo-timestamp': timestamp, 'x-apollo-signature': signature.toString('base64'),
    } });
    assert.equal(res.status, 403);
    assert.equal((await res.json()).code, 'artifact_forbidden');
  }
  await download();
  const order = await heartbeat(s, [null, 'wrong', { product: 7 }, {
    ...engine, configOverrides: { ports: 3 }, secretRefs: ['wrong'], channel: 'dev', desiredDigest: s.digest('Engine3'),
  }]);
  await download();
  assert.equal(order.action, 'noop');
  assert.equal(order.reason, 'in_sync');
  assert.equal(order.configOverrides, undefined);
  assert.equal(order.secretRefs, undefined);
  assert.equal(order.channel, undefined);
});

test('an unknown entity waits even when it has a signed checkpoint', async t => {
  const s = await rolloutSite(t);
  const open = [{ ...engine, entityId: 'ghost' }];
  assert.equal((await heartbeat(s, open)).action, 'noop');
  const order = await heartbeat(s, open, { entities: { ghost: s.releases.Engine1 } });
  assert.equal(order.action, 'noop');
  await s.entity('ghost', 'Engine1');
  const target = await heartbeat(s, open, { entities: { ghost: s.releases.Engine1 } });
  assert.equal(target.entityId, 'ghost');
  assert.equal(target.archiveDigest, s.digest('Engine1'));
});

test('the installed App leaves a recalled open Engine it does not need to the operator', async t => {
  const s = await rolloutSite(t);
  await s.recall('Engine1');
  const order = await heartbeat(s, [{ ...engine, archiveDigest: s.digest('Engine2') }]);
  assert.equal(order.action, 'recalled');
  assert.equal(order.product, 'Engine');
  assert.equal(order.steps, undefined);
});

test('the open sibling alone needs its desired digest reissued with its own settings', async t => {
  const s = await rolloutSite(t, { entities: { ea: 'Engine1', eb: 'Engine1' } });
  await s.entity('eb', 'Engine1', { replicas: 3 });
  const order = await heartbeat(s, [{ ...engine, entityId: 'eb', configOverrides: { replicas: 99 } }]);
  assert.equal(order.reason, 'entity_rollout_permitted');
  assert.equal(order.entityId, 'eb');
  assert.deepEqual(order.configOverrides, { replicas: 3 });
  const broad = await heartbeat(s, [engine]);
  assert.equal(broad.reason, 'entity_rollout_permitted');
  assert.equal(broad.entityId, 'ea');
});

test('revocation blocks a desired App and leaves a revoked component for the operator', async t => {
  const s = await rolloutSite(t, { initialDependency: '*' });
  await s.want('App2');
  await s.registry.addPublisherKey({ keyId: 'next', publicKeyPem: s.config.publisherPublicKeys.next });
  await s.registry.revokePublisherKey('next');
  const order = await heartbeat(s, [{ product: 'App', archiveDigest: s.digest('App2') }]);
  assert.equal(order.action, 'blocked');
  assert.match(order.reason, /revoked publisher key/);
  await s.want('App1');
  const held = await heartbeat(s, [engine], { components: { Engine: s.releases.Engine2 } });
  assert.equal(held.action, 'recalled');
});

test('a product freeze gates a dependency step even on an installed App', async t => {
  const s = await rolloutSite(t, { initialDependency: '*' });
  await s.registry.createFreeze({ scope: 'product:Engine', reason: 'investigation' });
  const order = await heartbeat(s, [engine]);
  assert.equal(order.action, 'blocked');
  assert.match(order.reason, /product:Engine freeze/);
});

test('an irreversible dependency waits even when the desired plan accepts its attempt', async t => {
  const s = await rolloutSite(t, { initialDependency: '>=1.0.0' });
  const copy = { ...engine, reversible: false };
  assert.equal((await heartbeat(s, [copy])).action, 'noop');
  copy.archiveDigest = s.digest('Engine2');
  assert.equal((await heartbeat(s, [copy])).action, 'noop');
  await s.registry.setDesired({ installationId: 'site', desiredSolutionVersion: '1.0.0', desiredArchiveDigest: null });
  assert.equal((await heartbeat(s, [copy])).reason, 'no_desired_archive_digest');
});

test('identical waiting heartbeats share an audit event while running keepalives still emit events', async t => {
  const s = await rolloutSite(t);
  const count = async () => (await s.registry.listEvents({ installationId: 'site' }))
    .filter(event => event.kind === 'report_ingested').length;
  const open = [{ ...engine, reversible: false }];
  await heartbeat(s, open);
  await heartbeat(s, open);
  assert.equal(await count(), 1);
  open[0].archiveDigest = s.digest('Engine2');
  await heartbeat(s, open);
  assert.equal(await count(), 2);
  const running = { action: 'apply', targetDigest: s.digest('App2') };
  await heartbeat(s, open, {}, running);
  await heartbeat(s, open, {}, running);
  assert.equal(await count(), 4);
  assert.equal((await heartbeat(s)).reason, 'in_sync');
  assert.equal(await count(), 5);
});

async function solve(s, name) {
  const res = await fetch(s.config.hubUrl + '/api/v1/solve', {
    method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + 'test'.repeat(10) },
    // A caller cannot replace the signed status used by the Hub.
    body: JSON.stringify({ installationId: 'site', targetDigest: s.digest(name), entry: { components: {} } }),
  });
  assert.equal(res.status, 200);
  return res.json();
}

test('the signed open copy gives the order and the solve API the same dependency step', async t => {
  const s = await rolloutSite(t, { initialDependency: '>=1.0.0' });
  const order = await heartbeat(s, [{ ...engine, archiveDigest: s.digest('Engine2') }]);
  const plan = await solve(s, 'App1');
  assert.deepEqual(plan.steps.map(step => step.archiveDigest), [s.digest('Engine1')]);
  assert.equal(order.action, 'apply_plan');
  assert.equal(order.planDigest, plan.planDigest);
});

test('an open Engine cannot add a cycle through an installed Tool with no step', async t => {
  const s = await rolloutSite(t, {
    initialDependency: '*', dependency: '1.0.0', toolDependency: '*',
    metadata: {
      Engine1: { dependencies: { Tool: '1.0.0' } }, Tool1: { dependencies: { App: '*' } },
      App3: { dependencies: { Engine: '2.0.0' } },
    },
  });
  s.initial.components.Engine.dependencies = {};
  write(s.config.receiptFile, s.initial);
  await s.want('App3');
  await s.cut(['cut-before']);
  assert.deepEqual(s.calls(), ['Engine2']);
  await s.want('App2');
  await s.tick();
  assert.deepEqual((await solve(s, 'App2')).steps, []);
  assert.deepEqual(s.calls(), ['App2']);
  assert.equal(s.installed().App, 'App2');
  assert.equal((await s.status()).healthStatus, 'unknown');
});

test('a settings-only entity still inherits the product digest for a repeat', async t => {
  const s = await rolloutSite(t, { initialDependency: '*' });
  await s.entity('ea', null);
  const actual = { entities: { ea: { product: 'Engine', configDigest: 'a'.repeat(64) } } };
  const order = await heartbeat(s, [{ ...engine, entityId: 'ea' }], actual);
  assert.equal(order.action, 'apply_plan');
  assert.equal(order.steps[0].entityId, 'ea');
  assert.equal(order.steps[0].archiveDigest, s.digest('Engine1'));
});

test('a sole registered sibling cannot take the order for a different open copy', async t => {
  const s = await rolloutSite(t, { initialDependency: '*' });
  await s.entity('ea', null);
  const open = [{ ...engine, entityId: 'eb' }];
  const actual = { entities: { eb: s.releases.Engine1 } };
  assert.equal((await heartbeat(s, open, actual)).action, 'noop');
  await s.registry.deleteEntity('site', 'ea');
  const order = await heartbeat(s, open, actual);
  assert.equal(order.action, 'apply_plan');
  assert.equal(order.steps[0].archiveDigest, s.digest('Engine1'));
});

test('a known sibling prevents a broad repair with no registered entities or several', async t => {
  const s = await rolloutSite(t, { initialDependency: '*' });
  const open = [{ ...engine, entityId: 'ea' }];
  const actual = { entities: { ea: s.releases.Engine1, eb: s.releases['Engine1.5'] } };
  assert.equal((await heartbeat(s, open, actual)).action, 'noop');
  await s.entity('ea', null);
  await s.entity('eb', null);
  assert.equal((await heartbeat(s, open, actual)).action, 'noop');
  open.push({ ...engine, entityId: 'eb' });
  assert.equal((await heartbeat(s, open, actual)).action, 'noop');
  actual.entities.eb = s.releases.Engine1;
  const both = await heartbeat(s, open, actual);
  assert.equal(both.action, 'apply_plan');
  assert.deepEqual(both.steps.map(step => step.archiveDigest), [s.digest('Engine1')]);
  assert.equal(both.steps[0].entityId, undefined);
});

test('every registered copy must be open even when it inherits the product checkpoint', async t => {
  const s = await rolloutSite(t, { initialDependency: '*' });
  await s.entity('ea', null);
  await s.entity('eb', null);
  const open = [{ ...engine, entityId: 'ea' }];
  assert.equal((await heartbeat(s, open)).action, 'noop');
  open.push({ ...engine, entityId: 'eb' });
  assert.equal((await heartbeat(s, open)).action, 'apply_plan');
  open[0].reversible = false;
  assert.equal((await heartbeat(s, open)).action, 'noop');
});

test('an unsolvable dependency of an installed App leaves its open copy waiting', async t => {
  const s = await rolloutSite(t, { initialDependency: '>=9.0.0' });
  assert.equal((await heartbeat(s, [engine])).reason, 'in_sync');
});
