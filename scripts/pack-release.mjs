import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sealBundle } from '../bundle-crypto.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

const COMMERCIAL_EXCLUDED_PATTERNS = [
  /(^|\/)tests(\/|$)/i,
  /(^|\/)__tests__(\/|$)/i,
  /(^|\/)docs(\/|$)/i,
  /(^|\/)README\.md$/i,
  /(^|\/)CHANGELOG\.md$/i,
  /(^|\/)CONTRIBUTING\.md$/i,
  /(^|\/)config\.example\.json$/i,
  /\.test\.[^/]+$/i,
  /\.spec\.[^/]+$/i,
  /\.d\.[cm]?ts$/i,
  /\.map$/i,
];

export function isCommercialExcludedPath(relPath) {
  const normalized = String(relPath).replace(/\\/g, '/').replace(/^\.\//, '');
  return COMMERCIAL_EXCLUDED_PATTERNS.some(pattern => pattern.test(normalized));
}

export function stripCommercialExcludedFiles(rootDir, currentDir = rootDir) {
  const removed = [];
  for (const entry of readdirSync(currentDir, { withFileTypes: true })) {
    const fullPath = join(currentDir, entry.name);
    const relPath = relative(rootDir, fullPath).replace(/\\/g, '/');
    if (isCommercialExcludedPath(relPath)) {
      rmSync(fullPath, { recursive: true, force: true });
      removed.push(relPath);
      continue;
    }
    if (entry.isDirectory()) {
      removed.push(...stripCommercialExcludedFiles(rootDir, fullPath));
    }
  }
  return removed;
}

export function listTarballEntries(tarballPath) {
  const out = execFileSync('tar', ['-tzf', tarballPath], { encoding: 'utf8' });
  return out.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
}

function sanitizeFilenameSegment(value) {
  return String(value).trim().replace(/[^a-zA-Z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'customer';
}

export function packRelease(options = {}) {
  const commercial = Boolean(options.commercial);
  const rootDir = options.rootDir ? resolve(options.rootDir) : REPO_ROOT;
  const distRoot = options.distRoot ? resolve(options.distRoot) : resolve(rootDir, 'dist');
  const stage = resolve(distRoot, commercial ? 'apollo-pkg-commercial' : 'apollo-pkg');
  const packsDir = options.outDir ? resolve(options.outDir) : resolve(distRoot, commercial ? 'commercial-packs' : 'packs');

  rmSync(stage, { recursive: true, force: true });
  rmSync(packsDir, { recursive: true, force: true });
  mkdirSync(stage, { recursive: true });
  mkdirSync(packsDir, { recursive: true });

  const pkg = JSON.parse(readFileSync(resolve(rootDir, 'package.json'), 'utf8'));
  const { version, engines, dependencies, bin } = pkg;
  const stagedPkg = {
    name: 'mdn-apollo',
    version,
    type: 'module',
    engines,
    ...(bin ? { bin } : {}),
    dependencies,
  };
  writeFileSync(resolve(stage, 'package.json'), JSON.stringify(stagedPkg, null, 2) + '\n');

  const coreFiles = [
    'LICENSE',
    'deploy.mjs',
    'evolve-provenance.mjs',
    'fleet-store.mjs',
    'fleet.mjs',
    'pg-fleet.mjs',
    'fleet-report.mjs',
    'semver.mjs',
    'signing.mjs',
    'license.mjs',
    'bundle-crypto.mjs',
    'solver.mjs',
    'governance.mjs',
    'auth.mjs',
    'observability.mjs',
    'canary-slo.mjs',
    'secrets-vault.mjs',
    'hub.mjs',
    'reconciler.mjs',
    'spoke.mjs',
    'prepared-recovery.mjs',
    'platform-baseline.mjs',
    'private-inference.mjs',
    'airgap.mjs',
    'eigos-rollout',
    'eigos-ssh',
  ];
  const devDocFiles = ['README.md', 'config.example.json'];
  const filesToCopy = commercial ? coreFiles : [...coreFiles, ...devDocFiles];

  for (const file of filesToCopy) {
    cpSync(resolve(rootDir, file), resolve(stage, file));
  }
  mkdirSync(resolve(stage, 'scripts'), { recursive: true });
  cpSync(resolve(rootDir, 'scripts/migrate-sqlite-to-pg.mjs'), resolve(stage, 'scripts/migrate-sqlite-to-pg.mjs'));
  cpSync(resolve(rootDir, 'bin'), resolve(stage, 'bin'), { recursive: true });
  cpSync(resolve(rootDir, 'adapters'), resolve(stage, 'adapters'), { recursive: true });
  cpSync(resolve(rootDir, 'infrastructure'), resolve(stage, 'infrastructure'), { recursive: true });
  cpSync(resolve(rootDir, 'kubernetes'), resolve(stage, 'kubernetes'), { recursive: true });
  cpSync(resolve(rootDir, 'deploy'), resolve(stage, 'deploy'), { recursive: true });
  cpSync(resolve(rootDir, 'ui'), resolve(stage, 'ui'), { recursive: true });
  if (!commercial) {
    cpSync(resolve(rootDir, 'docs'), resolve(stage, 'docs'), { recursive: true });
  }

  // Optional hook for extra files staged prior to commercial strip (used by tests and custom builds).
  if (typeof options.beforeStrip === 'function') {
    options.beforeStrip(stage);
  }

  if (!existsSync(resolve(stage, 'deploy/chart/apollo-hub/Chart.yaml'))) {
    throw new Error('Expected deploy/chart/apollo-hub/Chart.yaml in staged release package');
  }

  let strippedFiles = [];
  if (commercial) {
    strippedFiles = stripCommercialExcludedFiles(stage);
  }

  const packedName = execFileSync(
    'npm',
    ['pack', '--silent', '--ignore-scripts', '--pack-destination', packsDir],
    { cwd: stage, encoding: 'utf8' },
  ).trim();
  const expectedPackedName = `mdn-apollo-${version}.tgz`;
  if (packedName !== expectedPackedName) {
    throw new Error(`Unexpected tarball name: got ${packedName}, expected ${expectedPackedName}`);
  }

  let tarballName = packedName;
  let tarballPath = resolve(packsDir, packedName);
  if (commercial) {
    tarballName = `mdn-apollo-${version}-commercial.tgz`;
    const commercialTarballPath = resolve(packsDir, tarballName);
    renameSync(tarballPath, commercialTarballPath);
    tarballPath = commercialTarballPath;

    // Post-pack verification: guarantee zero excluded files leaked into the commercial archive.
    const entries = listTarballEntries(tarballPath);
    const leaked = entries
      .map(e => e.replace(/^package\//, ''))
      .filter(rel => isCommercialExcludedPath(rel));
    if (leaked.length > 0) {
      rmSync(tarballPath, { force: true });
      throw new Error(`Commercial archive leaked excluded files: ${leaked.join(', ')}`);
    }
  }

  const tarballBytes = readFileSync(tarballPath);
  const digest = createHash('sha256').update(tarballBytes).digest('hex');
  const source = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: rootDir, encoding: 'utf8' }).trim();
  const artifacts = {
    [tarballName]: digest,
  };

  let sealedMeta = null;
  if (options.seal) {
    const sealOpts = options.seal;
    const sealed = sealBundle(tarballBytes, {
      product: sealOpts.product ?? 'mdn-apollo',
      version,
      customer: sealOpts.customer,
      tenantId: sealOpts.tenantId,
      contentType: 'application/gzip',
      publisherPrivateKeyPem: sealOpts.publisherPrivateKeyPem,
      publisherKeyId: sealOpts.publisherKeyId ?? 'publisher-default',
      recipients: sealOpts.recipients,
      recipientPublicKeyPem: sealOpts.recipientPublicKeyPem,
      recipientId: sealOpts.recipientId,
      kek: sealOpts.kek,
      kekId: sealOpts.kekId,
    });
    const customerSlug = sanitizeFilenameSegment(sealOpts.customer);
    const sealedFilename = `mdn-apollo-${version}${commercial ? '-commercial' : ''}-${customerSlug}.mdn-sealed`;
    const sealedPath = resolve(packsDir, sealedFilename);
    writeFileSync(sealedPath, sealed.bundle, { mode: 0o644 });
    const sealedSha256 = createHash('sha256').update(sealed.bundle).digest('hex');

    if (sealOpts.sealOnly) {
      rmSync(tarballPath, { force: true });
      delete artifacts[tarballName];
    }
    artifacts[sealedFilename] = sealedSha256;
    sealedMeta = {
      filename: sealedFilename,
      format: sealed.format,
      bundleId: sealed.envelope.bundleId,
      customer: sealed.envelope.customer,
      tenantId: sealed.envelope.tenantId,
      plaintextSha256: sealed.envelope.plaintextSha256,
      ciphertextSha256: sealed.envelope.cipher.ciphertextSha256,
      bundleSha256: sealedSha256,
      publisherKeyId: sealed.envelope.publisherKeyId,
      recipients: sealed.envelope.recipients.map(r => ({ recipientId: r.recipientId, algorithm: r.algorithm })),
    };
  }

  const manifest = commercial
    ? {
        version,
        source,
        commercial: true,
        stripped: true,
        strippedCount: strippedFiles.length,
        artifacts,
        ...(sealedMeta ? { sealed: sealedMeta } : {}),
      }
    : {
        version,
        source,
        artifacts,
        ...(sealedMeta ? { sealed: sealedMeta } : {}),
      };

  writeFileSync(resolve(packsDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  return {
    manifest,
    packsDir,
    tarballPath: options.seal?.sealOnly ? null : tarballPath,
    strippedFiles,
    sealed: sealedMeta,
  };
}

function parseFlags(argv) {
  const flags = {};
  const multiKeys = new Set(['recipient-key']);
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    let key;
    let val;
    if (eq > 0) {
      key = arg.slice(2, eq);
      val = arg.slice(eq + 1);
    } else if (argv[i + 1] !== undefined && !argv[i + 1].startsWith('--')) {
      key = arg.slice(2);
      val = argv[++i];
    } else {
      key = arg.slice(2);
      val = true;
    }
    if (multiKeys.has(key)) {
      if (!Array.isArray(flags[key])) flags[key] = [];
      flags[key].push(val);
    } else {
      flags[key] = val;
    }
  }
  return flags;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const flags = parseFlags(process.argv.slice(2));
  const commercial = flags.commercial === true || flags.commercial === 'true';
  let seal = null;
  if (flags.seal === true || flags.seal === 'true') {
    if (!flags.customer) throw new Error('--seal requires --customer <org>');
    if (!flags['tenant-id']) throw new Error('--seal requires --tenant-id <id>');
    if (!flags['publisher-key']) throw new Error('--seal requires --publisher-key <ed25519PrivPem>');

    const recipients = [];
    if (Array.isArray(flags['recipient-key'])) {
      for (let i = 0; i < flags['recipient-key'].length; i++) {
        const raw = String(flags['recipient-key'][i]);
        const eqIdx = raw.indexOf('=');
        let recipientId;
        let keyPath;
        if (eqIdx > 0 && !existsSync(raw)) {
          recipientId = raw.slice(0, eqIdx).trim();
          keyPath = resolve(raw.slice(eqIdx + 1).trim());
        } else {
          recipientId = flags['recipient-key'].length === 1 ? 'default' : `recipient-${i + 1}`;
          keyPath = resolve(raw);
        }
        recipients.push({ recipientId, publicKeyPem: readFileSync(keyPath, 'utf8') });
      }
    }
    if (flags['kek-file']) {
      recipients.push({
        recipientId: flags['kek-id'] ? String(flags['kek-id']) : 'kek-default',
        kek: readFileSync(resolve(String(flags['kek-file'])), 'utf8').trim(),
      });
    }
    if (recipients.length === 0) {
      throw new Error('--seal requires at least one --recipient-key or --kek-file');
    }

    seal = {
      product: flags.product ? String(flags.product) : 'mdn-apollo',
      customer: String(flags.customer),
      tenantId: String(flags['tenant-id']),
      publisherPrivateKeyPem: readFileSync(resolve(String(flags['publisher-key'])), 'utf8'),
      publisherKeyId: flags['publisher-key-id'] ? String(flags['publisher-key-id']) : 'publisher-default',
      recipients,
      sealOnly: flags['seal-only'] === true || flags['seal-only'] === 'true',
    };
  }

  const result = packRelease({
    commercial,
    outDir: flags['out-dir'] ? resolve(String(flags['out-dir'])) : undefined,
    seal,
  });
  // Sanity-check manifest exists on disk before printing.
  statSync(resolve(result.packsDir, 'manifest.json'));
  console.log(JSON.stringify(result.manifest, null, 2));
}
