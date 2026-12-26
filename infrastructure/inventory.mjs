#!/usr/bin/env node
// Precise read-only discovery for an operator-provided scope. No enrollment.
import { spawnSync } from 'node:child_process';
import { validateSpec } from './providers.mjs';

class InventoryError extends Error {}
function check(ok, message = 'Incomplete or inconsistent inventory response') {
  if (!ok) throw new InventoryError(message);
}

function query(binary, args) {
  const result = spawnSync(binary, args, {
    encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 30000, killSignal: 'SIGKILL', maxBuffer: 4 * 1024 * 1024,
    env: { ...process.env, CLOUDSDK_CORE_DISABLE_PROMPTS: '1', CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK: 'true' },
  });
  // Collection APIs may exit successfully with partial data and warnings.
  if (result.error || result.status !== 0 || result.stderr?.trim()) {
    throw new InventoryError(/SERVICE_DISABLED|API has not been used/i.test(result.stderr ?? '')
      ? 'Cloud API disabled' : 'Cloud inventory unavailable or incomplete');
  }
  return JSON.parse(result.stdout);
}

function aliyun(scope, add) {
  const { kind, account, location, name } = scope;
  check(query('aliyun', ['sts', 'GetCallerIdentity'])?.AccountId === account, 'Cloud account mismatch');
  const vm = kind === 'vm';
  const seen = new Set();
  const size = 20;
  let total;
  for (let page = 1; page <= 10; page++) {
    const reply = query('aliyun', vm
      ? ['ecs', 'DescribeInstances', '--RegionId', location, '--InstanceName', name,
        '--PageSize', String(size), '--PageNumber', String(page)]
      : ['cs', 'GET', '/api/v1/clusters', '--region_id', location, '--name', name,
        '--region', location, '--page_size', String(size), '--page_number', String(page)]);
    const rows = vm ? reply.Instances?.Instance : reply.clusters;
    const count = vm ? reply.TotalCount : reply.page_info?.total_count;
    const number = vm ? reply.PageNumber : reply.page_info?.page_number;
    const capacity = vm ? reply.PageSize : reply.page_info?.page_size;
    check(Array.isArray(rows) && Number.isSafeInteger(count) && count >= 0 &&
      number === page && capacity === size && !reply.NextToken);
    if (page === 1) total = count;
    check(total === count && rows.length === Math.min(size, total - seen.size));
    for (const row of rows) {
      const uid = vm ? row.InstanceId : row.cluster_id;
      const resourceName = vm ? row.InstanceName : row.name;
      check(typeof uid === 'string' && !seen.has(uid) && typeof resourceName === 'string' &&
        (vm ? row.RegionId : row.region_id) === location);
      seen.add(uid);
      // ACK can return partial name matches.
      if (resourceName === name) add(location, uid, uid, vm ? row.Status : row.state);
    }
    if (seen.size === total) return;
  }
  throw new InventoryError('Inventory exceeds discovery limit');
}

function gcp(scope, add) {
  const { kind, account, location, name } = scope;
  const vm = kind === 'vm';
  const args = vm ? ['compute', 'instances'] : ['container', 'clusters'];
  args.push('list', '--project=' + account, '--filter=name=' + name,
    '--format=json(name,id,' + (vm ? 'zone' : 'location') + ',selfLink,status)', '--quiet');
  if (location !== 'all') args.push((vm ? '--zones=' : '--location=') + location);
  const rows = query('gcloud', args);
  check(Array.isArray(rows));
  for (const row of rows) {
    const loc = vm ? row.zone.split('/').at(-1) : row.location;
    check(row.name === name && (location === 'all' || loc === location));
    if (vm) {
      const zone = 'https://www.googleapis.com/compute/v1/projects/' + account + '/zones/' + loc;
      check(row.zone === zone && row.selfLink === zone + '/instances/' + name);
    } else {
      const root = 'https://container.googleapis.com/v1/projects/' + account;
      check(['zones', 'locations'].some(type => row.selfLink === [root, type, loc, 'clusters', name].join('/')));
    }
    add(loc, name, row.id, row.status);
  }
}

function inventory([provider, kind, account, location, name, ...extra]) {
  const ali = provider === 'aliyun';
  const segment = /^[a-z][a-z0-9-]{0,61}[a-z0-9]$/;
  check([provider, kind, account, location, name].every(Boolean) && !extra.length &&
    (ali || provider === 'gcp') && ['vm', 'kubernetes'].includes(kind) &&
    (ali ? /^\d{8,20}$/ : /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/).test(account) &&
    segment.test(location) && !(ali && location === 'all') &&
    (ali ? /^[A-Za-z][A-Za-z0-9_-]{1,62}$/ : segment).test(name),
  'Usage: inventory.mjs aliyun|gcp vm|kubernetes ACCOUNT LOCATION EXACT_NAME');
  const resources = [];
  const ids = new Set();
  const add = (loc, resourceId, uid, status) => {
    const spec = validateSpec({ provider, kind, account, location: loc, resourceId, uid });
    check(loc !== 'all' && !ids.has(uid) && typeof status === 'string' && /^[a-zA-Z_]{1,48}$/.test(status));
    ids.add(uid);
    resources.push({ spec, status });
  };
  (ali ? aliyun : gcp)({ kind, account, location, name }, add);
  return { scope: { provider, kind, location, name }, count: resources.length, resources };
}

try {
  console.log(JSON.stringify(inventory(process.argv.slice(2))));
} catch (error) {
  console.error(error instanceof InventoryError ? error.message : 'Invalid inventory response');
  process.exitCode = 1;
}
