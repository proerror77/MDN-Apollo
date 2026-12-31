import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { FleetRegistry } from '../fleet.mjs';
import { PgFleetRegistry } from '../pg-fleet.mjs';

const url = process.env.APOLLO_TEST_DATABASE_URL;
const sha = text => createHash('sha256').update(text).digest('hex');
const first = { solution: 'example', solutionVersion: '0.20.2+git.a', archiveDigest: sha('a'), channel: 'dev' };
const second = { ...first, solutionVersion: '0.20.2+git.b', archiveDigest: sha('b'), channel: 'release' };
const conflict = { statusCode: 409, code: 'release_version_conflict' };

async function registryFor(t, backend) {
  if (backend === 'sqlite') {
    const dir = mkdtempSync(join(tmpdir(), 'apollo-precedence-'));
    const registry = new FleetRegistry(join(dir, 'fleet.sqlite'));
    t.after(() => { registry.close(); rmSync(dir, { recursive: true, force: true }); });
    return registry;
  }
  const schema = 'precedence_' + randomUUID().replaceAll('-', '');
  const registry = new PgFleetRegistry(url, { schema });
  await registry.initialize();
  t.after(async () => {
    try { await registry.pool.query(`DROP SCHEMA "${schema}" CASCADE`); } finally { await registry.close(); }
  });
  return registry;
}

for (const backend of ['sqlite', 'postgres']) {
  const options = { skip: backend === 'postgres' && !url };
  test(backend + ': a product keeps its version across channels, build labels and recall', options, async t => {
    const registry = await registryFor(t, backend);
    const register = async input => registry.registerRelease(input);
    await register(first);
    await assert.rejects(register(second), error => {
      assert.equal(error.statusCode, 409);
      assert.equal(error.code, 'release_version_conflict');
      for (const part of [first.solution, first.solutionVersion, second.solutionVersion, first.archiveDigest]) {
        assert.ok(error.message.includes(part), error.message);
      }
      assert.match(error.message, /publish a higher version/i);
      assert.match(error.message, /build metadata does not order releases/i);
      return true;
    });
    await registry.recallRelease({ archiveDigest: first.archiveDigest, reason: 'withdrawn' });
    await assert.rejects(register({ ...second, solutionVersion: first.solutionVersion, channel: 'rc' }), conflict);
    assert.equal((await register(first)).recalled, true);
    assert.equal((await registry.listReleases()).length, 1);
    await register({ ...second, solution: 'other' });
    await register({ ...second, archiveDigest: sha('patch'), solutionVersion: '0.20.3+git.b' });
    await register({ ...second, archiveDigest: sha('rc'), solutionVersion: '0.20.2-rc.1' });
    await assert.rejects(register({ ...second, archiveDigest: sha('rc2'), solutionVersion: '0.20.2-rc.1+git.b' }), conflict);
  });

  test(backend + ': seals share precedence only with the same known plaintext', options, async t => {
    const registry = await registryFor(t, backend);
    const register = async input => registry.registerRelease(input);
    const sealedMetadata = { plaintextSha256: first.archiveDigest };
    await register({ ...second, sealedMetadata });
    await register(first);
    await register({ ...second, archiveDigest: sha('re-sealed'), sealedMetadata });
    await assert.rejects(register({ ...second, archiveDigest: sha('unknown'), sealed: true }), conflict);
    await assert.rejects(register({
      ...second, archiveDigest: sha('different'), sealedMetadata: { plaintextSha256: sha('other') },
    }), conflict);
    const opaque = { ...first, solution: 'opaque', archiveDigest: sha('opaque'), sealed: true };
    await register(opaque);
    await register(opaque);
    await assert.rejects(register({
      ...opaque, archiveDigest: sha('another'), sealedMetadata: { plaintextSha256: opaque.archiveDigest },
    }), conflict);
  });
}

test('postgres: only one concurrent registration can claim a version', { skip: !url }, async t => {
  const registry = await registryFor(t, 'postgres');
  const results = await Promise.allSettled([first, second].map(input => registry.registerRelease(input)));
  assert.equal(results.filter(r => r.status === 'fulfilled').length, 1);
  const error = results.find(r => r.status === 'rejected').reason;
  assert.equal(error.code, conflict.code);
  assert.equal(error.statusCode, 409);
  assert.equal((await registry.listReleases()).length, 1);
});
