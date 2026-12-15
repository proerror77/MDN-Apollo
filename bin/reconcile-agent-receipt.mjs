#!/usr/bin/env node
// One operator, offline Spoke. The Hub remains online and evaluates its normal rollout gates.
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  closeSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync,
  renameSync, rmdirSync, writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, join } from 'node:path';
import { parseArgs, promisify } from 'node:util';
import { buildFleetReport, canonicalJson } from '../fleet-report.mjs';
import { verifySignedArchive } from '../signing.mjs';
import { loadSpokeRuntimeConfig, runConfiguredProbes } from '../spoke.mjs';

const digest = /^[a-f0-9]{64}$/;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const exclusive = { flag: 'wx', mode: 0o600, flush: true };
function requireState(ok, why) {
  if (!ok) throw new Error(why);
}

function owned(path, directory = false) {
  const stat = lstatSync(path);
  requireState(isAbsolute(path) && realpathSync(path) === path && stat.uid === process.getuid()
    && (directory ? stat.isDirectory() : stat.isFile()) && !(stat.mode & 0o077), 'Expected private canonical path');
  return path;
}

function syncDirectory(path) {
  const fd = openSync(path, 'r');
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

function checkIdentity(doc, version, archive, target) {
  const agent = doc.components?.['mdn-agents'];
  requireState(doc.instance === target && doc.release === version && agent?.version === version
    && agent.kind === 'agent' && agent.archiveDigest === archive && Object.keys(doc.components).length === 1
    && /^[a-f0-9]{40}$/.test(doc.projection) && version.endsWith('+git.' + doc.projection.slice(0, 12))
    && digest.test(doc.runtime?.binarySha256) && doc.runtime.queueJobId
    && [doc.runtime.apiPid, doc.runtime.workerPid].every(pid => Number.isSafeInteger(pid) && pid > 0)
    && doc.runtime.apiPid !== doc.runtime.workerPid, 'Native agent identity mismatch');
}

function checkEvents(events, resumeHash, breakerReason) {
  const offset = events.findIndex(e => e.kind === 'resumed' && e.eventHash === resumeHash);
  requireState(offset >= 0 && events[offset].actor && events.slice(0, offset).every(e => e.kind === 'report_ingested'),
    'No matching current Hub resume');
  for (const event of events) {
    if (event.eventHash === resumeHash) continue;
    requireState(event.kind === 'report_ingested', 'Another transition intervened');
    const reason = event.detail?.blockedReason ?? '';
    if (/^spoke_apply_failed: Command timed out after [0-9]+ms$/.test(reason)) {
      requireState(event.seq < events[offset].seq, 'Timeout requires a new resume');
      return { timeout: event, resume: events[offset] };
    }
    requireState(!reason || reason === breakerReason || reason.startsWith('health_probe_failed: '), 'Unrelated rollout failure');
  }
  throw new Error('Missing Hub timeout evidence');
}

export async function reconcileAgentReceipt(config, { previous, desired, resume, token, commit = false }) {
  const { receiptFile, installationId, target, solution, customer, stage, adapter, archiveCacheDir } = config;
  requireState(config.requirePublisherSignature === true && config.publisherPublicKeys && config.privateKeyPem
    && !config.daemon && solution === 'mdn-agents' && target === installationId && isAbsolute(adapter)
    && isAbsolute(archiveCacheDir) && [previous, desired, resume].every(x => digest.test(x)) && previous !== desired,
  'Expected signed native agent configuration and pinned digests');
  const hub = new URL(config.hubUrl);
  requireState(!hub.username && !hub.password && hub.href === hub.origin + '/'
    && (hub.protocol === 'https:' || (hub.protocol === 'http:' && ['127.0.0.1','[::1]'].includes(hub.hostname))),
  'Expected HTTPS or loopback Hub');
  const auth = 'Bearer ' + readFileSync(owned(token), 'utf8').trim();
  async function request(path, heartbeat) {
    const response = await fetch(hub.origin + path, {
      redirect: 'error', signal: AbortSignal.timeout(15000),
      ...(heartbeat ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(heartbeat) }
        : { headers: { authorization: auth } }),
    });
    requireState(response.status === 200, 'Hub refused request ' + response.status);
    return response.json();
  }

  const parent = owned(dirname(receiptFile), true);
  const lock = receiptFile + '.reconcile.lock';
  mkdirSync(lock, { mode: 0o700 });
  try {
    const original = readFileSync(owned(receiptFile));
    const receipt = JSON.parse(original);
    requireState(receipt.digest === previous && receipt.failedTargetDigest === desired && receipt.solution === solution
      && !receipt.blockedReason && !receipt.preparedUnlockPending && !receipt.preparedUnlockReady
      && !receipt.installation && !receipt.archiveDigest && !receipt.health?.checks?.preparedUnlock
      && !receipt.overlayDigest && !receipt.overlayConfigDigest && !receipt.ociImage && !receipt.evolve_provenance
      && !receipt.active_candidate_digest && !receipt.active_proposal_id && !receipt.active_eval_run_id
      && receipt.health?.status === 'healthy', 'Receipt drift or recovery hold');
    checkIdentity(receipt, receipt.solutionVersion, previous, target);
    const id = encodeURIComponent(installationId);
    const archive = join(archiveCacheDir, desired + '.tar.gz');
    const reason = 'circuit_breaker: refusing to retry failed target digest ' + desired;
    const assertStatus = status => {
      const { actual, desired: want } = status;
      requireState(status.installationId === installationId && status.customer === customer && status.stage === stage
        && status.signatureVerified === true && status.paused === false && !status.pauseReason && !status.failedTargetDigest
        && status.requireApproval === false && !status.maintenanceWindow && !status.spokeKeyRotationInProgress
        && status.healthChecks?.circuitBreaker?.failedTargetDigest === desired && !status.healthChecks?._rolloutInProgress
        && status.healthStatus === 'healthy' && status.blockedReason === reason && !status.healthChecks?.preparedUnlock
        && !status.rollbackStatus && !status.active_candidate_digest && !status.active_proposal_id && !status.active_eval_run_id
        && actual?.solution === solution && actual.archiveDigest === previous && actual.solutionVersion === receipt.solutionVersion
        && actual.projectionFingerprint === receipt.projection && actual.ontologyRelease === receipt.release
        && actual.foundryVersion === receipt.foundryVersion && canonicalJson(actual.components) === canonicalJson(receipt.components)
        && want?.solution === solution && want.archiveDigest === desired && want.recalled === false
        && [actual, want].every(x => !x.overlayDigest && !x.overlayConfigDigest && !x.ociImage && !x.evolve_provenance),
      'Hub drift, pending approval or recovery hold');
    };
    async function permit() {
      const operator = await request('/api/v1/whoami');
      requireState(operator.permissions?.includes('operate'), 'Operator required');
      const status = await request('/api/v1/installations/' + id);
      assertStatus(status);
      const pending = await request('/api/v1/change-requests?installationId=' + id + '&state=pending');
      requireState(pending.length === 0, 'Pending approval');
      const events = checkEvents(await request('/api/v1/events?installationId=' + id + '&limit=500'), resume, reason);
      const heartbeat = buildFleetReport({
        installationId, customer, stage, privateKeyPem: config.privateKeyPem, keyId: config.keyId ?? 'spoke-default',
        solution, solutionVersion: receipt.solutionVersion, archiveDigest: previous, foundryVersion: receipt.foundryVersion,
        components: receipt.components, ontologyRelease: receipt.release, projectionFingerprint: receipt.projection,
        healthStatus: status.healthStatus, lastVerifiedAt: status.lastVerifiedAt,
        checks: status.healthChecks, blockedReason: reason,
      });
      const { ingested, directive: d } = await request('/spoke/v1/heartbeat', heartbeat);
      assertStatus(ingested.status);
      const sig = d.releaseSignature;
      const version = status.desired.solutionVersion;
      requireState(d.action === 'apply' && d.reason === 'rollout_permitted' && d.archiveDigest === desired
        && d.product === solution && d.productVersion === version && d.kind === 'agent' && d.solution === solution && d.solutionVersion === version && !d.ociImage
        && !d.evolve_provenance && d.reversible === true && d.migrationMode === 'online'
        && sig?.kind === 'agent' && sig.solution === solution && sig.solutionVersion === version
        && sig.archiveDigest === desired && sig.channel === status.channel && !sig.ociImage && !sig.evolve_provenance
        && sig.migration?.mode === 'online' && sig.migration.reversible === true
        && (await verifySignedArchive(archive, sig, config.publisherPublicKeys)).valid, 'Signed rollout permission required');
      return { operator: operator.id, events, version, signature: sig };
    }
    const proof = await permit();
    const { stdout } = await promisify(execFile)(adapter, ['verify', target, desired, archive], {
      timeout: config.adapterTimeoutMs, env: { PATH: process.env.PATH, HOME: process.env.HOME,
        MDN_PRODUCT_KIND: 'agent', MDN_PRODUCT_NAME: solution, MDN_PRODUCT_VERSION: proof.version, MDN_MIGRATION_MODE: 'online' },
    }).catch(() => { throw new Error('Native adapter verification failed'); });
    let result;
    try { result = JSON.parse(stdout); } catch { throw new Error('Invalid adapter response'); }
    requireState(result.target === target && result.digest === desired, 'Wrong adapter target');
    const installed = result.installation;
    checkIdentity(installed, proof.version, desired, target);
    requireState(installed.runtime.queueJobId !== receipt.runtime.queueJobId
      && installed.storage === receipt.storage && canonicalJson(installed.bindings) === canonicalJson(receipt.bindings)
      && installed.runtime.platform === receipt.runtime.platform, 'Installation bindings changed');
    const health = await runConfiguredProbes(config, { archiveDigest: desired, ontologyRelease: proof.version });
    requireState(health?.ok, 'Fresh probes required');
    requireState(canonicalJson(await permit()) === canonicalJson(proof), 'Hub changed during verification');
    const { failedTargetDigest, ...prior } = receipt;
    const next = {
      ...prior, digest: desired, release: installed.release, solutionVersion: proof.version, projection: installed.projection,
      components: installed.components, runtime: installed.runtime, lastVerifiedAt: health.lastVerifiedAt,
      health: { status: health.healthStatus, checks: health.checks, lastVerifiedAt: health.lastVerifiedAt },
    };
    const assertUnchanged = () => requireState(readFileSync(owned(receiptFile)).equals(original), 'Receipt changed during verification');
    assertUnchanged();
    if (!commit) return { verified: desired, committed: false };
    const audit = receiptFile + '.reconcile-' + resume;
    mkdirSync(audit, { mode: 0o700 });
    writeFileSync(join(audit, 'original.json'), original, exclusive);
    const bytes = JSON.stringify(next, null, 2) + '\n';
    writeFileSync(join(audit, 'proof.json'), JSON.stringify({ ...proof, target, previous, desired,
      before: hash(original), after: hash(bytes), result, health }, null, 2), exclusive);
    const staged = join(audit, 'pending.json');
    writeFileSync(staged, bytes, exclusive);
    syncDirectory(audit);
    syncDirectory(parent);
    assertUnchanged();
    renameSync(staged, receiptFile);
    syncDirectory(parent);
    return { verified: desired, committed: true, audit };
  } finally { rmdirSync(lock); }
}

if (import.meta.url === 'file://' + process.argv[1]) {
  process.umask(0o077);
  const { values } = parseArgs({ options: {
    config: { type: 'string' }, token: { type: 'string' }, previous: { type: 'string' },
    desired: { type: 'string' }, resume: { type: 'string' }, commit: { type: 'boolean' },
  } });
  const config = loadSpokeRuntimeConfig({ config: owned(values.config), once: true }, {});
  console.log(JSON.stringify(await reconcileAgentReceipt(config, values)));
}
