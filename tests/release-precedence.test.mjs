import { testRegistry } from './postgres.mjs';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

const sha = text => createHash('sha256').update(text).digest('hex');
const first = { solution: 'example', solutionVersion: '0.20.2+git.a', archiveDigest: sha('a'), channel: 'dev' };
const second = { ...first, solutionVersion: '0.20.2+git.b', archiveDigest: sha('b'), channel: 'release' };
const conflict = { statusCode: 409, code: 'release_version_conflict' };

describe('PostgreSQL', () => {
  test('a product keeps its version across channels, build labels and recall', async t => {
    const registry = await testRegistry(t);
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

  test('seals share precedence only with the same known plaintext', async t => {
    const registry = await testRegistry(t);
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
});

test('postgres: only one concurrent registration can claim a version', async t => {
  const registry = await testRegistry(t);
  const results = await Promise.allSettled([first, second].map(input => registry.registerRelease(input)));
  assert.equal(results.filter(r => r.status === 'fulfilled').length, 1);
  const error = results.find(r => r.status === 'rejected').reason;
  assert.equal(error.code, conflict.code);
  assert.equal(error.statusCode, 409);
  assert.equal((await registry.listReleases()).length, 1);
});

test('legacy equal-precedence releases stay selectable by digest but cannot gain a third build', async t => {
  const registry = await testRegistry(t);
  const release = { solution: 'example', solutionVersion: '1.0.0', archiveDigest: sha('original'), channel: 'release' };
  await registry.registerRelease(release);
  // Older catalogs could contain two different archives at the same precedence.
  const legacy = sha('legacy');
  await registry.pool.query(`INSERT INTO ${registry._t('fleet_releases')}
    (archive_digest, solution, solution_version, channel)
    VALUES ($1, $2, '1.0.0+git.legacy', 'release')`, [legacy, release.solution]);
  await registry.registerInstallation({
    installationId: 'site', customer: 'demo', stage: 'production',
    desiredSolution: release.solution, desiredSolutionVersion: '0.9.0',
  });
  for (const targetDigest of [release.archiveDigest, legacy]) {
    const plan = await registry.solvePlan('site', { targetDigest });
    assert.equal(plan.target.archiveDigest, targetDigest);
  }
  await assert.rejects(registry.registerRelease({
    ...release, solutionVersion: '1.0.0+git.new', archiveDigest: sha('new'),
  }), conflict);
});
