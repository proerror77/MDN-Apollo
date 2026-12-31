#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { rejectLegacyFleetSettings } from './fleet-store.mjs';
import { PgFleetRegistry } from './pg-fleet.mjs';

export { CHANNEL_ORDER } from './fleet-store.mjs';

function parseFlags(argv) {
  const out = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) {
      positional.push(arg);
      continue;
    }
    const eq = arg.indexOf('=');
    if (eq > 0) out[arg.slice(2, eq)] = arg.slice(eq + 1);
    else if (argv[i + 1] && !argv[i + 1].startsWith('--')) out[arg.slice(2)] = argv[++i];
    else out[arg.slice(2)] = true;
  }
  return { flags: out, positional };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.umask(0o077);
  const [command, ...rest] = process.argv.slice(2);
  const { flags, positional } = parseFlags(rest);
  const databaseUrl = flags['database-url'] ?? process.env.APOLLO_DATABASE_URL;
  const hasReport = command === 'ingest-report' && flags.report === undefined &&
    positional.length === 1 && databaseUrl && !/\.(sqlite3?|db)$/i.test(positional[0]);
  rejectLegacyFleetSettings({
    '--db': flags.db,
    '--fleet-db': flags['fleet-db'],
    DB_PATH: hasReport ? undefined : positional[0],
  });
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
  try {
    await registry.initialize();
    switch (command) {
      case 'register-installation': {
        const publicKeyPem = flags['public-key'] ? readFileSync(flags['public-key'], 'utf8') : undefined;
        console.log(JSON.stringify(await registry.registerInstallation({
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
        }), null, 2));
        break;
      }
      case 'set-desired':
        console.log(JSON.stringify(await registry.setDesired({
          installationId: flags['installation-id'],
          desiredSolutionVersion: flags['desired-version'],
          desiredArchiveDigest: flags['desired-digest'],
          expected_candidate_digest: flags['expected-candidate-digest'],
        }), null, 2));
        break;
      case 'ingest-report': {
        const file = flags.report ?? positional[0];
        if (!file) throw new Error('ingest-report requires a report JSON file path');
        const maxClockSkewMs = flags['max-clock-skew-ms'] !== undefined
          ? Number(flags['max-clock-skew-ms'])
          : null;
        console.log(JSON.stringify(await registry.ingestReport(JSON.parse(readFileSync(file, 'utf8')), { maxClockSkewMs }), null, 2));
        break;
      }
      case 'status':
        console.log(JSON.stringify(
          flags['installation-id']
            ? await registry.statusOne(flags['installation-id'])
            : await registry.status({ customer: flags.customer, channel: flags.channel }),
          null,
          2,
        ));
        break;
      case 'pause':
        console.log(JSON.stringify(await registry.pause(flags['installation-id'], flags.reason), null, 2));
        break;
      case 'resume':
        console.log(JSON.stringify(await registry.resume(flags['installation-id']), null, 2));
        break;
      case 'check-gate': {
        const releaseManifest = flags['release-manifest'] ? JSON.parse(readFileSync(flags['release-manifest'], 'utf8')) : undefined;
        console.log(JSON.stringify(await registry.checkGate(flags['installation-id'], {
          archiveDigest: flags.digest,
          solution: flags.solution,
          releaseManifest,
          expected_candidate_digest: flags['expected-candidate-digest'],
          now: flags.now,
          bypassWindow: Boolean(flags['bypass-window']),
        }), null, 2));
        break;
      }
      case 'register-release': {
        const manifest = flags['release-manifest'] ? JSON.parse(readFileSync(flags['release-manifest'], 'utf8')) : null;
        const signatureEnvelope = flags['signature-file'] ? JSON.parse(readFileSync(flags['signature-file'], 'utf8')) : null;
        const evolveProvenance = flags['evolve-provenance']
          ? JSON.parse(flags['evolve-provenance'])
          : (manifest?.evolve_provenance ?? signatureEnvelope?.evolve_provenance ?? undefined);
        console.log(JSON.stringify(await registry.registerRelease({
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
        }), null, 2));
        break;
      }
      case 'list-releases':
        console.log(JSON.stringify(await registry.listReleases({ solution: flags.solution, kind: flags.kind, channel: flags.channel }), null, 2));
        break;
      case 'promote-release':
        console.log(JSON.stringify(await registry.promoteReleaseChannel(
          flags.digest,
          flags['to-channel'] ?? flags.channel,
          {
            reason: flags.reason ?? 'operator_promotion',
            actor: flags.actor ?? 'operator',
          },
        ), null, 2));
        break;
      case 'recall-release':
        console.log(JSON.stringify(await registry.recallRelease({
          archiveDigest: flags.digest,
          solution: flags.solution,
          solutionVersion: flags.version,
          reason: flags.reason,
        }), null, 2));
        break;
      case 'clear-recall':
        console.log(JSON.stringify(await registry.clearRecall(flags.digest), null, 2));
        break;
      case 'list-recalls':
        console.log(JSON.stringify(await registry.listRecalls({ includeCleared: Boolean(flags.all) }), null, 2));
        break;
      case 'set-window':
        console.log(JSON.stringify(await registry.setMaintenanceWindow(
          flags['installation-id'],
          flags.clear ? null : JSON.parse(flags.window),
        ), null, 2));
        break;
      case 'create-freeze':
        console.log(JSON.stringify(await registry.createFreeze({
          scope: flags.scope ?? 'global',
          reason: flags.reason,
          createdBy: flags.by ?? 'operator',
          startsAt: flags['starts-at'],
          endsAt: flags['ends-at'],
        }), null, 2));
        break;
      case 'lift-freeze':
        console.log(JSON.stringify(await registry.liftFreeze(flags.id), null, 2));
        break;
      case 'list-freezes':
        console.log(JSON.stringify(await registry.listFreezes({ includeInactive: Boolean(flags.all) }), null, 2));
        break;
      case 'create-cr':
        console.log(JSON.stringify(await registry.createChangeRequest({
          installationId: flags['installation-id'],
          solution: flags.solution,
          archiveDigest: flags.digest,
          planDigest: flags['plan-digest'],
          reason: flags.reason,
          requestedBy: flags.by ?? 'operator',
          minApprovals: flags['min-approvals'] ? Number(flags['min-approvals']) : undefined,
        }), null, 2));
        break;
      case 'approve-cr':
        console.log(JSON.stringify(await registry.approveChangeRequest(flags.id, {
          approver: flags.approver,
          comment: flags.comment ?? null,
        }), null, 2));
        break;
      case 'reject-cr':
        console.log(JSON.stringify(await registry.rejectChangeRequest(flags.id, {
          approver: flags.approver,
          reason: flags.reason,
        }), null, 2));
        break;
      case 'list-crs':
        console.log(JSON.stringify(await registry.listChangeRequests({
          installationId: flags['installation-id'],
          state: flags.state,
        }), null, 2));
        break;
      case 'solve-plan':
        console.log(JSON.stringify(await registry.solvePlan(flags['installation-id'], {
          targetProduct: flags.product,
          targetVersion: flags.version ?? '*',
          targetDigest: flags.digest ?? null,
        }), null, 2));
        break;
      case 'plan-wave':
        console.log(JSON.stringify(await registry.planWave({
          solution: flags.solution,
          archiveDigest: flags.digest,
          expected_candidate_digest: flags['expected-candidate-digest'],
          channel: flags.channel,
          stage: flags.stage,
          canaryLimit: flags['canary-limit'] !== undefined ? Number(flags['canary-limit']) : 1,
          now: flags.now,
        }), null, 2));
        break;
      case 'create-wave':
        console.log(JSON.stringify(await registry.createWave({
          solution: flags.solution,
          solutionVersion: flags.version,
          archiveDigest: flags.digest,
          expected_candidate_digest: flags['expected-candidate-digest'],
          channel: flags.channel,
          stage: flags.stage,
          batchSizes: flags['batch-sizes'] ? flags['batch-sizes'].split(',').map(Number) : undefined,
          soakSeconds: flags['soak-seconds'] !== undefined ? Number(flags['soak-seconds']) : 300,
          autoRecallOnCanaryFailure: flags['no-auto-recall'] ? false : true,
        }), null, 2));
        break;
      case 'tick-wave':
        console.log(JSON.stringify(await registry.tickWave(flags.id, { now: flags.now }), null, 2));
        break;
      case 'halt-wave':
        console.log(JSON.stringify(await registry.haltWave(flags.id, flags.reason), null, 2));
        break;
      case 'list-waves':
        console.log(JSON.stringify(await registry.listWaves({ state: flags.state }), null, 2));
        break;
      case 'history':
        console.log(JSON.stringify(await registry.history(flags['installation-id']), null, 2));
        break;
      default:
        throw new Error(`Unknown command: ${command}`);
    }
  } finally {
    await registry.close();
  }
}
