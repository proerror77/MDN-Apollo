#!/usr/bin/env node
// Local evidence only. Never invoke the deployment adapter or load its credentials.
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { get } from 'node:http';
import { isAbsolute, join } from 'node:path';

const json = async path => JSON.parse(await readFile(path, 'utf8'));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const id = value => typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(value);
class Mismatch extends Error {}
function check(condition, message) {
  if (!condition) throw new Mismatch(message);
}

// Foundry core/identity canonical JSON for an already packaged ontology document.
function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value)
    .sort(([a], [b]) => a.localeCompare(b, 'en')).map(([key, child]) => [key, canonical(child)]));
  return value;
}

async function health(origin) {
  check(typeof origin === 'string' && /^http:\/\/(127\.0\.0\.1|\[::1\]):[1-9][0-9]{0,4}\/?$/.test(origin),
    'Expected a loopback Foundry origin');
  try {
    const response = await new Promise((resolve, reject) => {
      get(new URL('/health', origin), { agent: false, signal: AbortSignal.timeout(10000) }, resolve)
        .on('error', reject);
    });
    if (response.statusCode !== 200) {
      response.destroy();
      throw Error();
    }
    const chunks = [];
    let size = 0;
    for await (const chunk of response) {
      size += chunk.length;
      if (size > 1024 * 1024) throw Error();
      chunks.push(chunk);
    }
    return JSON.parse(Buffer.concat(chunks));
  } catch {
    throw new Mismatch('Loopback Foundry health unavailable');
  }
}

async function verify(args) {
  const [spokeFile, adapterFile, dir, expected] = args;
  check(args.length === 4 && digest(expected),
    'Usage: resident.mjs SPOKE_CONFIG ADAPTER_CONFIG INSTALLATION_DIR EXPECTED_ARCHIVE_DIGEST');
  const spoke = await json(spokeFile);
  const adapter = await json(adapterFile);
  check(id(spoke.target) && spoke.target === adapter.target && id(spoke.solution) &&
    spoke.solution === adapter.product && id(spoke.customer) && spoke.customer === adapter.customerId &&
    id(spoke.installationId) && id(spoke.stage) && isAbsolute(spoke.receiptFile), 'Spoke configuration mismatch');
  const receipt = await json(spoke.receiptFile);
  check(receipt.digest === expected && receipt.solution === spoke.solution && !receipt.blockedReason &&
    id(receipt.anchorInstallationId) && receipt.anchorInstallationId === adapter.workshopInstallationId,
  'Spoke receipt mismatch or blocked');
  const { resident, alignment } = receipt;
  check(digest(resident.release) && resident.release === receipt.release &&
    digest(resident.runtimeId) && resident.runtimeId === receipt.runtimeId &&
    digest(resident.definitionDigest) && resident.definitionDigest === receipt.definitionDigest &&
    id(resident.version) && resident.version === receipt.solutionVersion, 'Resident identity mismatch');
  const manifest = await json(join(dir, 'installation.json'));
  check(manifest.format === 'ontology-installation-v1' && manifest.definition === 'ontology.json' &&
    manifest.definitionDigest === resident.definitionDigest && manifest.implementation.file === 'implementation.mjs',
  'Installation manifest mismatch');
  const pkg = await json(join(dir, 'ontology.json'));
  check(pkg.format === 'eigos-ontology-package-v1' && id(pkg.ontology) && pkg.document.id === pkg.ontology &&
    pkg.version === resident.version && pkg.document.version === pkg.version && pkg.digest === resident.definitionDigest &&
    sha(JSON.stringify(canonical(pkg.document))) === pkg.digest, 'Ontology package mismatch');
  if (alignment != null) check(alignment.ontology === pkg.ontology && alignment.customerId === spoke.customer &&
    alignment.solutionId === spoke.solution && alignment.version === resident.version &&
    alignment.ontologyRelease === resident.release && alignment.runtimeId === resident.runtimeId &&
    alignment.definitionDigest === resident.definitionDigest, 'Resident alignment mismatch');
  const implementationSha256 = sha(await readFile(join(dir, 'implementation.mjs')));
  check(implementationSha256 === manifest.implementation.sha256, 'Implementation checksum mismatch');

  const live = await health(adapter.foundryUrl);
  const runtime = live.ontologyRuntimeIds === undefined ? live.implementationDigest : live.ontologyRuntimeIds?.[pkg.ontology];
  check(live.status === 'ok' && live.ontologyRelease === resident.release && runtime === resident.runtimeId &&
    live.definitionDigest === resident.definitionDigest && (live.extraSolutionsParity == null || live.extraSolutionsParity.ok === true),
  'Live Foundry identity or health mismatch');
  const prior = receipt.health?.status;
  return {
    scope: 'resident-loopback', identityMatched: true, observedAt: new Date().toISOString(),
    target: spoke.target, solution: spoke.solution, stage: spoke.stage, installationId: spoke.installationId,
    digest: expected, ontology: pkg.ontology, version: resident.version, release: resident.release,
    definitionDigest: resident.definitionDigest, runtimeId: runtime, implementationSha256,
    receiptHealth: ['ok', 'healthy', 'degraded', 'unhealthy', 'failed'].includes(prior) ? prior : 'unknown',
    cloudVerified: false, deploymentAuthorized: false,
  };
}

try {
  console.log(JSON.stringify(await verify(process.argv.slice(2))));
} catch (error) {
  console.error(error instanceof Mismatch ? error.message : 'Invalid or unavailable resident evidence');
  process.exitCode = 1;
}
