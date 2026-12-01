#!/usr/bin/env node
// MDN Apollo Hub HTTP Control Plane Service & Fleet Console Host.
// Zero third-party dependencies (Node.js >=22.13.0 built-ins only).
// - /api/v1/* : Operator control plane APIs authenticated via Bearer token (timing-safe).
// - /spoke/v1/* : Spoke Pull Agent APIs authenticated via Ed25519 signatures bound to each installation's registered public key.
// - / & /console/* : Strict-CSP Fleet Console Web UI.
import { createServer } from 'node:http';
import { createPublicKey, timingSafeEqual, verify as cryptoVerify } from 'node:crypto';
import { createReadStream, existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, extname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { FleetRegistry } from './fleet.mjs';
import { ApolloReconciler } from './reconciler.mjs';
import { fileSha256 } from './signing.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const sha256Regex = /^[a-f0-9]{64}$/;
const MAX_JSON_BYTES = 1024 * 1024;
const SPOKE_AUTH_MAX_SKEW_MS = 5 * 60 * 1000;

const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
].join('; ');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolvePromise, rejectPromise) => {
    const chunks = [];
    let total = 0;
    req.on('data', chunk => {
      total += chunk.length;
      if (total > MAX_JSON_BYTES) {
        rejectPromise(Object.assign(new Error('Request body exceeds 1 MiB limit'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolvePromise({});
      try {
        resolvePromise(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        rejectPromise(Object.assign(new Error('Invalid JSON request body'), { statusCode: 400 }));
      }
    });
    req.on('error', rejectPromise);
  });
}

function verifyBearerToken(req, expectedToken) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return false;
  const provided = Buffer.from(header.slice(7), 'utf8');
  const expected = Buffer.from(expectedToken, 'utf8');
  if (provided.length !== expected.length) return false;
  return timingSafeEqual(provided, expected);
}

export function verifySpokeArtifactRequest(req, digest, registry, nowMs = Date.now()) {
  const installationId = req.headers['x-apollo-installation'];
  const timestamp = req.headers['x-apollo-timestamp'];
  const signature = req.headers['x-apollo-signature'];
  if (typeof installationId !== 'string' || typeof timestamp !== 'string' || typeof signature !== 'string') {
    return { ok: false, reason: 'missing_spoke_auth_headers' };
  }
  const tsMs = Date.parse(timestamp);
  if (Number.isNaN(tsMs) || Math.abs(nowMs - tsMs) > SPOKE_AUTH_MAX_SKEW_MS) {
    return { ok: false, reason: 'expired_or_invalid_timestamp' };
  }
  const pubPem = registry.getInstallationPublicKey(installationId);
  if (!pubPem) return { ok: false, reason: 'unregistered_spoke_public_key' };
  const message = Buffer.from(`${installationId}\n${timestamp}\n${digest}`, 'utf8');
  try {
    const valid = cryptoVerify(null, message, createPublicKey(pubPem), Buffer.from(signature, 'base64'));
    return valid ? { ok: true, installationId } : { ok: false, reason: 'invalid_spoke_signature' };
  } catch {
    return { ok: false, reason: 'invalid_spoke_signature' };
  }
}

export function createApolloHubServer({
  dbPath,
  artifactDir = null,
  operatorToken,
  publisherPublicKeys = null,
  uiDir = join(__dirname, 'ui'),
  reconcileIntervalMs = 0,
  defaultHeartbeatTimeoutSeconds = 0,
  nowFn = () => new Date(),
}) {
  if (!operatorToken || typeof operatorToken !== 'string' || operatorToken.length < 16) {
    throw new Error('Apollo Hub requires an operatorToken of at least 16 characters');
  }
  if (artifactDir && !isAbsolute(artifactDir)) {
    throw new Error('artifactDir must be an absolute path');
  }

  const registry = new FleetRegistry(dbPath, { publisherPublicKeys });
  const reconciler = new ApolloReconciler({
    registry,
    defaultHeartbeatTimeoutSeconds,
    nowFn,
  });

  function resolveArtifactPath(digest) {
    if (!artifactDir || !sha256Regex.test(digest)) return null;
    for (const candidate of [
      join(artifactDir, `${digest}.tar.gz`),
      join(artifactDir, `${digest}.tgz`),
      join(artifactDir, digest),
    ]) {
      if (existsSync(candidate) && statSync(candidate).isFile()) return candidate;
    }
    return null;
  }

  function evaluateSpokeDirective(installationId, now) {
    const entry = registry.statusOne(installationId);
    const desiredDigest = entry.desired.archiveDigest;
    if (!desiredDigest) {
      return { action: 'noop', reason: 'no_desired_archive_digest' };
    }
    if (entry.actual?.archiveDigest === desiredDigest && entry.healthStatus === 'healthy') {
      return { action: 'noop', reason: 'in_sync', archiveDigest: desiredDigest };
    }
    try {
      const gate = registry.checkGate(installationId, {
        archiveDigest: desiredDigest,
        solution: entry.desired.solution,
        now,
      });
      const release = registry.getRelease(desiredDigest);
      // If release declares dependencies, compute a multi-step topological plan when >1 step is needed.
      if (release && release.dependencies && Object.keys(release.dependencies).length > 0) {
        const solved = registry.solvePlan(installationId, {
          targetProduct: entry.desired.solution,
          targetDigest: desiredDigest,
        });
        if (solved.steps.length > 1) {
          const allStaged = solved.steps.every(s => Boolean(resolveArtifactPath(s.archiveDigest)));
          return {
            action: allStaged ? 'apply_plan' : 'blocked',
            reason: allStaged ? 'multi_step_rollout_permitted' : 'dependency_artifact_not_staged_on_hub',
            solution: entry.desired.solution,
            solutionVersion: entry.desired.solutionVersion,
            archiveDigest: desiredDigest,
            requiresMaintenanceWindow: solved.requiresMaintenanceWindow,
            steps: solved.steps.map(s => {
              const stepRel = registry.getRelease(s.archiveDigest);
              return {
                ...s,
                artifactPath: `/spoke/v1/artifacts/${s.archiveDigest}`,
                releaseSignature: stepRel?.signature ?? null,
              };
            }),
          };
        }
      }
      const hasArtifact = Boolean(resolveArtifactPath(desiredDigest));
      return {
        action: hasArtifact ? 'apply' : 'blocked',
        reason: hasArtifact ? 'rollout_permitted' : 'artifact_not_staged_on_hub',
        solution: entry.desired.solution,
        solutionVersion: entry.desired.solutionVersion,
        archiveDigest: desiredDigest,
        artifactPath: hasArtifact ? `/spoke/v1/artifacts/${desiredDigest}` : null,
        migrationMode: gate.migrationMode ?? 'maintenance',
        releaseSignature: release?.signature ?? null,
      };
    } catch (error) {
      const isRecalled = /recalled/i.test(error.message);
      return {
        action: isRecalled ? 'recalled' : 'blocked',
        reason: error.message,
        archiveDigest: desiredDigest,
      };
    }
  }

  function buildOverview() {
    const installations = registry.status();
    const releases = registry.listReleases();
    const recalls = registry.listRecalls();
    const freezes = registry.listFreezes();
    const changeRequests = registry.listChangeRequests();
    const waves = registry.listWaves();
    const events = registry.listEvents({ limit: 50 });
    const summary = {
      totalInstallations: installations.length,
      inSync: installations.filter(i => i.drift === 'in_sync').length,
      outdated: installations.filter(i => i.drift === 'outdated').length,
      paused: installations.filter(i => i.paused).length,
      unhealthyOrBlocked: installations.filter(i => i.drift === 'unhealthy' || i.drift === 'blocked' || i.drift === 'recalled').length,
      activeRecalls: recalls.length,
      activeFreezes: freezes.length,
      pendingChangeRequests: changeRequests.filter(cr => cr.state === 'pending').length,
      activeWaves: waves.filter(w => ['pending', 'rolling', 'soaking'].includes(w.state)).length,
    };
    return { summary, installations, releases, recalls, freezes, changeRequests, waves, events };
  }

  function serveUi(pathname, res) {
    let rel = pathname === '/' || pathname === '/console' || pathname === '/console/' ? 'index.html' : pathname.replace(/^\/console\//, '').replace(/^\//, '');
    if (rel.includes('..') || rel.includes('\0')) {
      res.writeHead(400);
      return res.end('Bad path');
    }
    const filePath = resolve(uiDir, rel);
    if (!filePath.startsWith(resolve(uiDir))) {
      res.writeHead(403);
      return res.end('Forbidden');
    }
    if (!existsSync(filePath) || !statSync(filePath).isFile()) {
      res.writeHead(404);
      return res.end('Not found');
    }
    const ext = extname(filePath);
    res.writeHead(200, {
      'content-type': MIME_TYPES[ext] ?? 'application/octet-stream',
      'content-security-policy': CSP_HEADER,
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'cache-control': 'no-cache',
    });
    createReadStream(filePath).pipe(res);
  }

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const path = url.pathname;
      const method = req.method ?? 'GET';

      if (method === 'GET' && path === '/health') {
        return sendJson(res, 200, { ok: true, service: 'mdn-apollo-hub', now: nowFn().toISOString() });
      }

      // --- Spoke Pull Agent Endpoints (Ed25519 authenticated) ---
      if (method === 'POST' && path === '/spoke/v1/heartbeat') {
        const report = await readJsonBody(req);
        const ingested = registry.ingestReport(report);
        const directive = evaluateSpokeDirective(report.installationId, nowFn());
        return sendJson(res, 200, { ingested, directive });
      }

      const artifactMatch = /^\/spoke\/v1\/artifacts\/([a-f0-9]{64})$/.exec(path);
      if (method === 'GET' && artifactMatch) {
        const digest = artifactMatch[1];
        const auth = verifySpokeArtifactRequest(req, digest, registry, nowFn().getTime());
        if (!auth.ok) return sendJson(res, 401, { error: auth.reason });
        const recall = registry.listRecalls().find(r => r.archiveDigest === digest);
        if (recall) return sendJson(res, 409, { error: `Archive ${digest} is recalled (${recall.reason})` });
        const filePath = resolveArtifactPath(digest);
        if (!filePath) return sendJson(res, 404, { error: 'Artifact not found' });
        const actualSha = await fileSha256(filePath);
        if (actualSha !== digest) return sendJson(res, 500, { error: 'Staged artifact integrity failure' });
        const stat = statSync(filePath);
        res.writeHead(200, {
          'content-type': 'application/gzip',
          'content-length': String(stat.size),
          'x-apollo-archive-sha256': digest,
          'cache-control': 'no-store',
        });
        return createReadStream(filePath).pipe(res);
      }

      // --- Fleet Console Static UI ---
      if (method === 'GET' && (path === '/' || path === '/console' || path.startsWith('/console/') || path === '/app.js' || path === '/styles.css')) {
        return serveUi(path, res);
      }

      // --- Operator Control Plane APIs (Bearer token authenticated) ---
      if (path.startsWith('/api/v1/')) {
        if (!verifyBearerToken(req, operatorToken)) {
          return sendJson(res, 401, { error: 'Unauthorized: invalid operator bearer token' });
        }

        if (method === 'GET' && path === '/api/v1/overview') {
          return sendJson(res, 200, buildOverview());
        }
        if (method === 'GET' && path === '/api/v1/installations') {
          return sendJson(res, 200, registry.status({
            customer: url.searchParams.get('customer') ?? undefined,
            channel: url.searchParams.get('channel') ?? undefined,
          }));
        }
        if (method === 'POST' && path === '/api/v1/installations') {
          const body = await readJsonBody(req);
          return sendJson(res, 201, registry.registerInstallation(body));
        }

        const instPause = /^\/api\/v1\/installations\/([^/]+)\/pause$/.exec(path);
        if (method === 'POST' && instPause) {
          const body = await readJsonBody(req);
          return sendJson(res, 200, registry.pause(decodeURIComponent(instPause[1]), body.reason));
        }
        const instResume = /^\/api\/v1\/installations\/([^/]+)\/resume$/.exec(path);
        if (method === 'POST' && instResume) {
          return sendJson(res, 200, registry.resume(decodeURIComponent(instResume[1])));
        }
        const instDesired = /^\/api\/v1\/installations\/([^/]+)\/desired$/.exec(path);
        if (method === 'PUT' && instDesired) {
          const body = await readJsonBody(req);
          return sendJson(res, 200, registry.setDesired({
            installationId: decodeURIComponent(instDesired[1]),
            desiredSolutionVersion: body.desiredSolutionVersion,
            desiredArchiveDigest: body.desiredArchiveDigest,
          }));
        }
        const instWindow = /^\/api\/v1\/installations\/([^/]+)\/window$/.exec(path);
        if (method === 'PUT' && instWindow) {
          const body = await readJsonBody(req);
          return sendJson(res, 200, registry.setMaintenanceWindow(decodeURIComponent(instWindow[1]), body.window ?? null));
        }
        const instOverlay = /^\/api\/v1\/installations\/([^/]+)\/overlay$/.exec(path);
        if (method === 'PUT' && instOverlay) {
          const body = await readJsonBody(req);
          return sendJson(res, 200, registry.setDesiredOverlay({
            installationId: decodeURIComponent(instOverlay[1]),
            overlayDigest: body.overlayDigest ?? null,
            overlayConfigDigest: body.overlayConfigDigest ?? null,
          }));
        }

        if (method === 'GET' && path === '/api/v1/channel-rules') {
          return sendJson(res, 200, registry.listChannelRules());
        }
        if (method === 'POST' && path === '/api/v1/channel-rules') {
          const body = await readJsonBody(req);
          return sendJson(res, 201, registry.setChannelRule(body));
        }
        const ruleDel = /^\/api\/v1\/channel-rules\/([^/]+)$/.exec(path);
        if (method === 'DELETE' && ruleDel) {
          return sendJson(res, 200, registry.deleteChannelRule(decodeURIComponent(ruleDel[1])));
        }

        if (method === 'POST' && path === '/api/v1/reconcile') {
          const body = await readJsonBody(req);
          return sendJson(res, 200, reconciler.reconcileTick({ now: body.now ?? nowFn() }));
        }

        if (method === 'GET' && path === '/api/v1/releases') {
          return sendJson(res, 200, registry.listReleases({
            solution: url.searchParams.get('solution') ?? undefined,
            kind: url.searchParams.get('kind') ?? undefined,
            channel: url.searchParams.get('channel') ?? undefined,
          }));
        }
        if (method === 'POST' && path === '/api/v1/releases') {
          const body = await readJsonBody(req);
          return sendJson(res, 201, registry.registerRelease(body));
        }

        if (method === 'GET' && path === '/api/v1/recalls') {
          return sendJson(res, 200, registry.listRecalls({ includeCleared: url.searchParams.get('all') === 'true' }));
        }
        if (method === 'POST' && path === '/api/v1/recalls') {
          const body = await readJsonBody(req);
          return sendJson(res, 201, registry.recallRelease(body));
        }
        const recallDel = /^\/api\/v1\/recalls\/([a-f0-9]{64})$/.exec(path);
        if (method === 'DELETE' && recallDel) {
          return sendJson(res, 200, registry.clearRecall(recallDel[1]));
        }

        if (method === 'GET' && path === '/api/v1/freezes') {
          return sendJson(res, 200, registry.listFreezes({ includeInactive: url.searchParams.get('all') === 'true' }));
        }
        if (method === 'POST' && path === '/api/v1/freezes') {
          const body = await readJsonBody(req);
          return sendJson(res, 201, registry.createFreeze(body));
        }
        const freezeDel = /^\/api\/v1\/freezes\/([^/]+)$/.exec(path);
        if (method === 'DELETE' && freezeDel) {
          return sendJson(res, 200, registry.liftFreeze(decodeURIComponent(freezeDel[1])));
        }

        if (method === 'GET' && path === '/api/v1/change-requests') {
          return sendJson(res, 200, registry.listChangeRequests({
            installationId: url.searchParams.get('installationId') ?? undefined,
            state: url.searchParams.get('state') ?? undefined,
          }));
        }
        if (method === 'POST' && path === '/api/v1/change-requests') {
          const body = await readJsonBody(req);
          return sendJson(res, 201, registry.createChangeRequest(body));
        }
        const crApprove = /^\/api\/v1\/change-requests\/([^/]+)\/approve$/.exec(path);
        if (method === 'POST' && crApprove) {
          const body = await readJsonBody(req);
          return sendJson(res, 200, registry.approveChangeRequest(decodeURIComponent(crApprove[1]), body));
        }
        const crReject = /^\/api\/v1\/change-requests\/([^/]+)\/reject$/.exec(path);
        if (method === 'POST' && crReject) {
          const body = await readJsonBody(req);
          return sendJson(res, 200, registry.rejectChangeRequest(decodeURIComponent(crReject[1]), body));
        }

        if (method === 'GET' && path === '/api/v1/waves') {
          return sendJson(res, 200, registry.listWaves({ state: url.searchParams.get('state') ?? undefined }));
        }
        if (method === 'POST' && path === '/api/v1/waves') {
          const body = await readJsonBody(req);
          return sendJson(res, 201, registry.createWave({ ...body, now: body.now ?? nowFn() }));
        }
        const waveTick = /^\/api\/v1\/waves\/([^/]+)\/tick$/.exec(path);
        if (method === 'POST' && waveTick) {
          const body = await readJsonBody(req);
          return sendJson(res, 200, registry.tickWave(decodeURIComponent(waveTick[1]), { now: body.now ?? nowFn() }));
        }
        const waveHalt = /^\/api\/v1\/waves\/([^/]+)\/halt$/.exec(path);
        if (method === 'POST' && waveHalt) {
          const body = await readJsonBody(req);
          return sendJson(res, 200, registry.haltWave(decodeURIComponent(waveHalt[1]), body.reason));
        }

        if (method === 'POST' && path === '/api/v1/solve') {
          const body = await readJsonBody(req);
          return sendJson(res, 200, registry.solvePlan(body.installationId, {
            targetProduct: body.targetProduct,
            targetVersion: body.targetVersion ?? '*',
            targetDigest: body.targetDigest ?? null,
          }));
        }

        if (method === 'GET' && path === '/api/v1/events') {
          return sendJson(res, 200, registry.listEvents({
            installationId: url.searchParams.get('installationId') ?? undefined,
            limit: url.searchParams.get('limit') ? Number(url.searchParams.get('limit')) : 100,
          }));
        }

        return sendJson(res, 404, { error: `Unknown API route: ${method} ${path}` });
      }

      return sendJson(res, 404, { error: 'Not found' });
    } catch (error) {
      const code = error.statusCode ?? (/signature verification failed/i.test(error.message) ? 401 : 400);
      return sendJson(res, code, { error: error.message });
    }
  });

  return {
    server,
    registry,
    reconciler,
    start(port = 8090, host = '127.0.0.1') {
      return new Promise((resolvePromise, rejectPromise) => {
        server.once('error', rejectPromise);
        server.listen(port, host, () => {
          if (reconcileIntervalMs > 0) reconciler.start(reconcileIntervalMs);
          const addr = server.address();
          resolvePromise({ host, port: typeof addr === 'object' && addr ? addr.port : port });
        });
      });
    },
    close() {
      reconciler.stop();
      server.closeAllConnections?.();
      return new Promise(resolvePromise => {
        server.close(() => {
          registry.close();
          resolvePromise();
        });
      });
    },
  };
}

function parseFlags(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    if (eq > 0) out[arg.slice(2, eq)] = arg.slice(eq + 1);
    else if (argv[i + 1] && !argv[i + 1].startsWith('--')) out[arg.slice(2)] = argv[++i];
    else out[arg.slice(2)] = true;
  }
  return out;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.umask(0o077);
  const flags = parseFlags(process.argv.slice(2));
  const dbPath = flags.db ?? process.env.APOLLO_HUB_DB;
  const artifactDir = flags.artifacts ?? process.env.APOLLO_ARTIFACT_DIR ?? null;
  const operatorToken = process.env.APOLLO_OPERATOR_TOKEN;
  const host = flags.host ?? process.env.APOLLO_HUB_HOST ?? '127.0.0.1';
  const port = Number(flags.port ?? process.env.APOLLO_HUB_PORT ?? 8090);
  const publisherKeyFile = flags['publisher-public-key'] ?? process.env.APOLLO_PUBLISHER_PUBLIC_KEY;
  const publisherPublicKeys = publisherKeyFile ? readFileSync(publisherKeyFile, 'utf8') : null;
  if (!dbPath) throw new Error('Apollo Hub requires --db=/abs/path/fleet.sqlite or APOLLO_HUB_DB');
  const hub = createApolloHubServer({ dbPath, artifactDir, operatorToken, publisherPublicKeys });
  const listening = await hub.start(port, host);
  console.log(JSON.stringify({ service: 'mdn-apollo-hub', listening, dbPath, artifactDir }));
}
