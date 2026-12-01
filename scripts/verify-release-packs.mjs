import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import assert from 'node:assert/strict';

const pkg = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
const [
  dir = resolve('dist/packs'),
  version = pkg.version,
  source = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
] = process.argv.slice(2);
assert.match(version, /^\d+\.\d+\.\d+$/);
assert.match(source, /^[a-f0-9]{40}$/);
const manifest = JSON.parse(await readFile(join(dir, 'manifest.json'), 'utf8'));
assert.equal(manifest.version, version);
assert.equal(manifest.source, source);
const files = [`mdn-apollo-${version}.tgz`];
assert.deepEqual(Object.keys(manifest.artifacts).sort(), files);
assert.deepEqual((await readdir(dir)).sort(), ['manifest.json', ...files]);
for (const file of files) {
  const bytes = await readFile(join(dir, file));
  assert.equal(createHash('sha256').update(bytes).digest('hex'), manifest.artifacts[file], file);
}
console.log(JSON.stringify({ verified: true, version, source, artifacts: manifest.artifacts }, null, 2));
