#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { rejectLegacyFleetSettings } from './fleet-store.mjs';
import { PgFleetRegistry } from './pg-fleet.mjs';

export { CHANNEL_ORDER } from './fleet-store.mjs';

const options = {};
for (const flag of [
  'all', 'auto-pause', 'bypass-window', 'clear', 'no-auto-recall', 'require-approval', 'require-signature',
]) options[flag] = { type: 'boolean' };
for (const flag of [
  'actor', 'approver', 'archive', 'batch-sizes', 'by', 'canary-limit', 'channel', 'comment', 'compatibility',
  'components', 'customer', 'database-url', 'dependencies', 'desired-digest', 'desired-version', 'digest',
  'ends-at', 'evolve-provenance', 'expected-candidate-digest', 'foundry-version', 'id', 'installation-id',
  'kind', 'max-clock-skew-ms', 'migration', 'min-approvals', 'now', 'oci-image', 'pg-schema', 'plan-digest',
  'product', 'public-key', 'publisher-public-key', 'reason', 'release-manifest', 'report', 'scope',
  'signature-file', 'soak-seconds', 'solution', 'stage', 'starts-at', 'state', 'to-channel', 'version', 'window',
]) options[flag] = { type: 'string' };

if (import.meta.url === `file://${process.argv[1]}`) {
  process.umask(0o077);
  const [command, ...args] = process.argv.slice(2);
  const legacy = args.find(arg => /^--(?:db|fleet-db)(?:=|$)/.test(arg));
  rejectLegacyFleetSettings(legacy ? { [legacy.split('=')[0]]: true } : {});
  const { values: flags, positionals } = parseArgs({ args, options, allowPositionals: true });
  rejectLegacyFleetSettings({ DB_PATH: positionals[0] });
  const databaseUrl = flags['database-url'] ?? process.env.APOLLO_DATABASE_URL;
  if (!command || !databaseUrl) {
    throw new Error(
      'Usage: fleet.mjs register-installation|set-desired|ingest-report|status|pause|resume|check-gate|history|register-release|promote-release|list-releases|recall-release|clear-recall|list-recalls|plan-wave|create-wave|tick-wave|halt-wave|list-waves|set-window|create-freeze|lift-freeze|list-freezes|create-cr|approve-cr|reject-cr|list-crs|solve-plan --database-url URL [--pg-schema SCHEMA] [flags] (or set APOLLO_DATABASE_URL)',
    );
  }
  const registry = new PgFleetRegistry(databaseUrl, {
    schema: flags['pg-schema'] ?? process.env.APOLLO_PG_SCHEMA ?? 'apollo',
    publisherPublicKeys: flags['publisher-public-key'] ? readFileSync(flags['publisher-public-key'], 'utf8') : null,
    requireSignature: Boolean(flags['require-signature']),
  });
  // Parse the command and its files before initializing a fleet schema.
  async function run(method, ...params) {
    await registry.initialize();
    console.log(JSON.stringify(await registry[method](...params), null, 2));
  }
  try {
    switch (command) {
      case 'register-installation': {
        const publicKeyPem = flags['public-key'] ? readFileSync(flags['public-key'], 'utf8') : undefined;
        await run('registerInstallation', {
          installationId: flags['installation-id'],
          customer: flags.customer,
          stage: flags.stage,
          channel: flags.channel,
          desiredSolution: flags.solution,
          desiredSolutionVersion: flags['desired-version'],
          desiredArchiveDigest: flags['desired-digest'],
          autoPauseOnUnhealthy: Boolean(flags['auto-pause']),
          requireApproval: Boolean(flags['require-approval']),
          minApprovals: flags['min-approvals'] ? Number(flags['min-approvals']) : undefined,
          maintenanceWindow: flags.window ? JSON.parse(flags.window) : undefined,
          components: flags.components ? JSON.parse(flags.components) : undefined,
          publicKeyPem,
        });
        break;
      }
      case 'set-desired':
        await run('setDesired', {
          installationId: flags['installation-id'],
          desiredSolutionVersion: flags['desired-version'],
          desiredArchiveDigest: flags['desired-digest'],
          expected_candidate_digest: flags['expected-candidate-digest'],
        });
        break;
      case 'ingest-report': {
        const file = flags.report;
        if (!file) throw new Error('ingest-report requires --report FILE');
        const maxClockSkewMs = flags['max-clock-skew-ms'] !== undefined
          ? Number(flags['max-clock-skew-ms'])
          : null;
        await run('ingestReport', JSON.parse(readFileSync(file, 'utf8')), { maxClockSkewMs });
        break;
      }
      case 'status':
        if (flags['installation-id']) await run('statusOne', flags['installation-id']);
        else await run('status', { customer: flags.customer, channel: flags.channel });
        break;
      case 'pause':
        await run('pause', flags['installation-id'], flags.reason);
        break;
      case 'resume':
        await run('resume', flags['installation-id']);
        break;
      case 'check-gate': {
        const releaseManifest = flags['release-manifest'] ? JSON.parse(readFileSync(flags['release-manifest'], 'utf8')) : undefined;
        await run('checkGate', flags['installation-id'], {
          archiveDigest: flags.digest,
          solution: flags.solution,
          releaseManifest,
          expected_candidate_digest: flags['expected-candidate-digest'],
          now: flags.now,
          bypassWindow: Boolean(flags['bypass-window']),
        });
        break;
      }
      case 'register-release': {
        const manifest = flags['release-manifest'] ? JSON.parse(readFileSync(flags['release-manifest'], 'utf8')) : null;
        const signatureEnvelope = flags['signature-file'] ? JSON.parse(readFileSync(flags['signature-file'], 'utf8')) : null;
        const evolveProvenance = flags['evolve-provenance']
          ? JSON.parse(flags['evolve-provenance'])
          : (manifest?.evolve_provenance ?? signatureEnvelope?.evolve_provenance ?? undefined);
        await run('registerRelease', {
          archiveDigest: flags.digest ?? signatureEnvelope?.archiveDigest,
          archivePath: flags.archive,
          solution: flags.solution ?? manifest?.solutionId ?? manifest?.solution ?? signatureEnvelope?.solution,
          solutionVersion: flags.version ?? manifest?.solutionVersion ?? signatureEnvelope?.solutionVersion,
          kind: flags.kind ?? manifest?.kind,
          ociImage: flags['oci-image'] ?? manifest?.ociImage ?? signatureEnvelope?.ociImage,
          channel: flags.channel ?? manifest?.channel ?? signatureEnvelope?.channel ?? 'dev',
          foundryVersion: flags['foundry-version'] ?? manifest?.foundry?.version,
          dependencies: flags.dependencies ? JSON.parse(flags.dependencies) : manifest?.dependencies,
          compatibility: flags.compatibility ? JSON.parse(flags.compatibility) : manifest?.compatibility,
          migration: flags.migration ? JSON.parse(flags.migration) : manifest?.migration,
          ...(evolveProvenance !== undefined ? { evolve_provenance: evolveProvenance } : {}),
          releaseManifest: manifest ?? undefined,
          signatureEnvelope,
        });
        break;
      }
      case 'list-releases':
        await run('listReleases', { solution: flags.solution, kind: flags.kind, channel: flags.channel });
        break;
      case 'promote-release':
        await run('promoteReleaseChannel',
          flags.digest,
          flags['to-channel'] ?? flags.channel,
          {
            reason: flags.reason ?? 'operator_promotion',
            actor: flags.actor ?? 'operator',
          },
        );
        break;
      case 'recall-release':
        await run('recallRelease', {
          archiveDigest: flags.digest,
          solution: flags.solution,
          solutionVersion: flags.version,
          reason: flags.reason,
        });
        break;
      case 'clear-recall':
        await run('clearRecall', flags.digest);
        break;
      case 'list-recalls':
        await run('listRecalls', { includeCleared: Boolean(flags.all) });
        break;
      case 'set-window':
        await run('setMaintenanceWindow',
          flags['installation-id'],
          flags.clear ? null : JSON.parse(flags.window),
        );
        break;
      case 'create-freeze':
        await run('createFreeze', {
          scope: flags.scope ?? 'global',
          reason: flags.reason,
          createdBy: flags.by ?? 'operator',
          startsAt: flags['starts-at'],
          endsAt: flags['ends-at'],
        });
        break;
      case 'lift-freeze':
        await run('liftFreeze', flags.id);
        break;
      case 'list-freezes':
        await run('listFreezes', { includeInactive: Boolean(flags.all) });
        break;
      case 'create-cr':
        await run('createChangeRequest', {
          installationId: flags['installation-id'],
          solution: flags.solution,
          archiveDigest: flags.digest,
          planDigest: flags['plan-digest'],
          reason: flags.reason,
          requestedBy: flags.by ?? 'operator',
          minApprovals: flags['min-approvals'] ? Number(flags['min-approvals']) : undefined,
        });
        break;
      case 'approve-cr':
        await run('approveChangeRequest', flags.id, {
          approver: flags.approver,
          comment: flags.comment ?? null,
        });
        break;
      case 'reject-cr':
        await run('rejectChangeRequest', flags.id, {
          approver: flags.approver,
          reason: flags.reason,
        });
        break;
      case 'list-crs':
        await run('listChangeRequests', {
          installationId: flags['installation-id'],
          state: flags.state,
        });
        break;
      case 'solve-plan':
        await run('solvePlan', flags['installation-id'], {
          targetProduct: flags.product,
          targetVersion: flags.version ?? '*',
          targetDigest: flags.digest ?? null,
        });
        break;
      case 'plan-wave':
        await run('planWave', {
          solution: flags.solution,
          archiveDigest: flags.digest,
          expected_candidate_digest: flags['expected-candidate-digest'],
          channel: flags.channel,
          stage: flags.stage,
          canaryLimit: flags['canary-limit'] !== undefined ? Number(flags['canary-limit']) : 1,
          now: flags.now,
        });
        break;
      case 'create-wave':
        await run('createWave', {
          solution: flags.solution,
          solutionVersion: flags.version,
          archiveDigest: flags.digest,
          expected_candidate_digest: flags['expected-candidate-digest'],
          channel: flags.channel,
          stage: flags.stage,
          batchSizes: flags['batch-sizes'] ? flags['batch-sizes'].split(',').map(Number) : undefined,
          soakSeconds: flags['soak-seconds'] !== undefined ? Number(flags['soak-seconds']) : 300,
          autoRecallOnCanaryFailure: flags['no-auto-recall'] ? false : true,
        });
        break;
      case 'tick-wave':
        await run('tickWave', flags.id, { now: flags.now });
        break;
      case 'halt-wave':
        await run('haltWave', flags.id, flags.reason);
        break;
      case 'list-waves':
        await run('listWaves', { state: flags.state });
        break;
      case 'history':
        await run('history', flags['installation-id']);
        break;
      default:
        throw new Error(`Unknown command: ${command}`);
    }
  } finally {
    await registry.close();
  }
}
