import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const distRoot = resolve('dist');
const stage = resolve(distRoot, 'apollo-pkg');
const packsDir = resolve(distRoot, 'packs');
rmSync(stage, { recursive: true, force: true });
rmSync(packsDir, { recursive: true, force: true });
mkdirSync(stage, { recursive: true });
mkdirSync(packsDir, { recursive: true });

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const { version, engines, dependencies } = pkg;
writeFileSync(
  resolve(stage, 'package.json'),
  JSON.stringify({ name: 'mdn-apollo', version, type: 'module', engines, dependencies }, null, 2) + '\n',
);

const files = [
  'LICENSE',
  'README.md',
  'config.example.json',
  'deploy.mjs',
  'fleet-store.mjs',
  'fleet.mjs',
  'pg-fleet.mjs',
  'fleet-report.mjs',
  'semver.mjs',
  'signing.mjs',
  'solver.mjs',
  'governance.mjs',
  'auth.mjs',
  'observability.mjs',
  'hub.mjs',
  'reconciler.mjs',
  'spoke.mjs',
  'airgap.mjs',
  'eigos-rollout',
  'eigos-ssh',
];
for (const file of files) {
  cpSync(file, resolve(stage, file));
}
mkdirSync(resolve(stage, 'scripts'), { recursive: true });
cpSync('scripts/migrate-sqlite-to-pg.mjs', resolve(stage, 'scripts/migrate-sqlite-to-pg.mjs'));
cpSync('adapters', resolve(stage, 'adapters'), { recursive: true });
cpSync('kubernetes', resolve(stage, 'kubernetes'), { recursive: true });
cpSync('deploy', resolve(stage, 'deploy'), { recursive: true });
cpSync('ui', resolve(stage, 'ui'), { recursive: true });
cpSync('docs', resolve(stage, 'docs'), { recursive: true });

if (!existsSync(resolve(stage, 'deploy/chart/apollo-hub/Chart.yaml'))) {
  throw new Error('Expected deploy/chart/apollo-hub/Chart.yaml in staged release package');
}

const tarball = execFileSync(
  'npm',
  ['pack', '--silent', '--ignore-scripts', '--pack-destination', packsDir],
  { cwd: stage, encoding: 'utf8' },
).trim();
const expectedTarball = `mdn-apollo-${version}.tgz`;
if (tarball !== expectedTarball) {
  throw new Error(`Unexpected tarball name: got ${tarball}, expected ${expectedTarball}`);
}
const digest = createHash('sha256').update(readFileSync(resolve(packsDir, tarball))).digest('hex');
const source = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
const manifest = {
  version,
  source,
  artifacts: {
    [tarball]: digest,
  },
};
writeFileSync(resolve(packsDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
console.log(JSON.stringify(manifest, null, 2));
