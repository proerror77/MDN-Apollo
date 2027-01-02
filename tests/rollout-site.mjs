import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApolloHubServer } from '../hub.mjs';
import { signReleaseAttestation } from '../signing.mjs';
import { testDatabase } from './postgres.mjs';
import { keyPair, onceInNewProcess, publisher, read, write } from './spoke-fixture.mjs';

// One PostgreSQL schema, a real Hub and a new CLI process for each tick.
// The adapter logs the installed versions independently of receipt publication.
export async function rolloutSite(t, {
  dependency, initialDependency, toolDependency, irreversible, entities = {}, autoPause = false, metadata = {}, hubOptions,
  requireApproval = false, nextKeyVersion = 2,
} = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'apollo-restart-'));
  const archiveCacheDir = join(dir, 'cache');
  mkdirSync(archiveCacheDir);
  const key = keyPair();
  const second = keyPair();
  const publisherPublicKeys = { ci: publisher.publicKey, next: second.publicKey };
  const hub = createApolloHubServer({
    ...hubOptions, ...testDatabase(t), artifactDir: dir, operatorToken: 'test'.repeat(10), publisherPublicKeys, requireSignature: true,
  });
  const { port } = await hub.start(0, '127.0.0.1');
  t.after(async () => {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const { registry } = hub;
  const ingest = t.mock.method(registry, 'ingestReport').mock;
  const installationId = 'site';
  const config = {
    installationId, customer: 'acme', stage: 'production', solution: 'App', privateKeyPem: key.privateKey,
    hubUrl: `http://127.0.0.1:${port}`, publisherPublicKeys, requirePublisherSignature: true,
    archiveCacheDir, receiptFile: join(dir, 'receipt.json'), desiredStateCacheFile: join(dir, 'desired.json'),
    adapter: join(dir, 'adapter.cjs'), configDir: join(dir, 'config'), rollbackOnFailure: true, offlineReconcile: true,
  };
  const releases = {};
  async function release(product, version, kind, dependencies) {
    const name = product + version;
    const archiveDigest = createHash('sha256').update(name).digest('hex');
    const solutionVersion = version.toString().split('.').concat('0', '0').slice(0, 3).join('.');
    const useNextKey = version === nextKeyVersion;
    const signatureEnvelope = signReleaseAttestation({
      solution: product, solutionVersion, archiveDigest, kind, channel: 'release',
      migration: { mode: 'online', reversible: name !== irreversible },
      ...(dependencies && { dependencies }),
      ...metadata[name],
    }, useNextKey ? second.privateKey : publisher.privateKey, useNextKey ? 'next' : 'ci');
    writeFileSync(join(dir, archiveDigest + '.tar.gz'), name);
    if (version < 2) writeFileSync(join(archiveCacheDir, archiveDigest + '.tar.gz'), name);
    await registry.registerRelease({ signatureEnvelope });
    releases[name] = { product, version: solutionVersion, archiveDigest, kind };
  }
  await release('App', 0.9, 'solution');
  await release('App', 1, 'solution', initialDependency && { Engine: initialDependency });
  await release('App', 2, 'solution', dependency && { Engine: dependency });
  await release('App', 3, 'solution', toolDependency && { Engine: initialDependency });
  if (toolDependency) {
    await release('App', 1.5, 'solution', { Engine: initialDependency, Tool: '2.0.0' });
    await release('Tool', 1, 'function', { Engine: initialDependency });
    await release('Tool', 2, 'function', { Engine: toolDependency });
  }
  for (const v of [1, 1.5, 2, 3]) await release('Engine', v, 'engine');
  await release('Pack', 1, 'agent-pack');
  await release('Pack', 2, 'agent-pack');
  await release('Extra', 2, 'agent-pack');
  const digest = name => releases[name].archiveDigest;
  const target = name => ({ installationId, desiredSolutionVersion: releases[name].version, desiredArchiveDigest: digest(name) });
  await registry.registerInstallation({
    ...target('App1'), customer: 'acme', stage: config.stage, channel: 'release', desiredSolution: 'App',
    publicKeyPem: key.publicKey, autoPauseOnUnhealthy: autoPause, requireApproval,
  });
  const entity = (entityId, name, configOverrides) => registry.upsertEntity(installationId, {
    entityId, product: releases[name]?.product ?? initial.entities[entityId]?.product ?? 'Engine',
    kind: releases[name]?.kind ?? initial.entities[entityId]?.kind ?? 'engine', desiredDigest: name ? digest(name) : null,
    desiredVersion: releases[name]?.version ?? null, configOverrides,
  });
  const lastVerifiedAt = '2026-01-01T00:00:00.000Z';
  const initial = { solution: 'App', solutionVersion: '1.0.0', digest: digest('App1'),
    components: { App: releases.App1, Engine: releases.Engine1 }, entities: {},
    lastVerifiedAt, health: { status: 'healthy', lastVerifiedAt } };
  if (toolDependency) initial.components.Tool = releases.Tool1;
  for (const [id, name] of Object.entries(entities)) {
    initial.entities[id] = { ...releases[name], status: 'converged' };
    await entity(id, name);
    writeFileSync(join(archiveCacheDir, digest(name) + '.tar.gz'), name);
  }
  write(config.receiptFile, initial);
  const log = join(dir, 'calls.json');
  const faults = join(dir, 'faults.json');
  const live = join(dir, 'installed.json');
  write(live, toolDependency ? { App: 'App1', Engine: 'Engine1', Tool: 'Tool1', ...entities } : entities);
  write(log, []);
  writeFileSync(config.adapter, `#!/usr/bin/env node
const fs = require('node:fs');
const [, , op, target, digest, archive] = process.argv;
const { MDN_PRODUCT_NAME: solution, MDN_PRODUCT_VERSION: solutionVersion, MDN_ENTITY_ID: id, MDN_ROLLBACK: undo } = process.env;
if (op !== 'apply') process.exit(2);
const calls = require(${JSON.stringify(log)});
const name = fs.readFileSync(archive, 'utf8');
calls.push(name + (id && id !== solution ? '/' + id : '') + (undo ? ' back' : ''));
fs.writeFileSync(${JSON.stringify(log)}, JSON.stringify(calls));
const fault = require(${JSON.stringify(faults)})[calls.length - 1];
if (fault === 'fail-before') process.exit(3);
if (fault === 'cut-before') process.kill(process.ppid, 'SIGKILL');
else {
  const installed = require(${JSON.stringify(live)});
  installed[id || solution] = name;
  fs.writeFileSync(${JSON.stringify(live)}, JSON.stringify(installed));
}
if (fault === 'cut') process.kill(process.ppid, 'SIGKILL');
if (fault === 'fail') process.exit(3);
console.log(JSON.stringify({ target, digest, installation: { solution, solutionVersion, digest } }));
`, { mode: 0o755 });
  let offset = 0;
  async function tick(actions = [], extra = {}, preload) {
    offset = read(log).length;
    ingest.resetCalls();
    write(faults, [...Array(offset), ...actions]);
    return onceInNewProcess({ ...config, ...extra }, preload);
  }
  return {
    config, registry, initial, releases, release, digest, entity, tick, log, artifactDir: dir, live, installed: () => read(live),
    cut: (actions = ['cut']) => assert.rejects(tick(actions), e => e.signal === 'SIGKILL'),
    calls: () => read(log).slice(offset), receipt: () => read(config.receiptFile),
    reports: () => ingest.calls.map(c => c.arguments[0]),
    want: name => registry.setDesired(target(name)), status: () => registry.statusOne(installationId),
    overlay: name => registry.setDesiredOverlay({ installationId, overlayDigest: name ? digest(name) : null }),
    recall: name => registry.recallRelease({ archiveDigest: digest(name), reason: 'withdrawn' }),
    resume: () => registry.resume(installationId),
  };
}
