// Deploy targets are operator-owned references to existing resources. No writes,
// IAM changes, credential export, endpoint discovery or shell evaluation here.
import { execFileSync } from 'node:child_process';
import { basename } from 'node:path';
import { isIP } from 'node:net';

const fields = ['provider', 'kind', 'account', 'location', 'resourceId', 'uid'];
const segment = /^[a-z][a-z0-9-]{0,61}[a-z0-9]$/;
const isObject = x => x && typeof x === 'object' && !Array.isArray(x);
function requireMatch(ok, message = 'Cloud resource identity mismatch') {
  if (!ok) throw new Error(message);
}

export function validateSpec(spec) {
  const invalid = 'Invalid infrastructure target';
  requireMatch(isObject(spec) && Object.keys(spec).length === fields.length &&
    fields.every(k => Object.hasOwn(spec, k) && typeof spec[k] === 'string'), invalid);
  const { provider, kind, account, location, resourceId, uid } = spec;
  requireMatch(['vm', 'kubernetes'].includes(kind) && segment.test(location), invalid);
  if (provider === 'aliyun') {
    requireMatch(/^\d{8,20}$/.test(account) && uid === resourceId &&
      (kind === 'vm' ? /^i-[a-zA-Z0-9-]{1,62}$/ : /^c[a-zA-Z0-9-]{1,62}$/).test(resourceId), invalid);
  } else {
    requireMatch(provider === 'gcp' && /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(account) &&
      segment.test(resourceId) &&
      (kind === 'vm' ? /^\d{1,20}$/ : /^[A-Za-z0-9_-]{1,128}$/).test(uid), invalid);
  }
  return Object.fromEntries(fields.map(k => [k, spec[k]]));
}

export function validateTargets(infrastructure, aliases) {
  requireMatch(isObject(infrastructure) && Object.keys(infrastructure).length === aliases.length,
    'Configure all infrastructure targets');
  const entries = aliases.map(alias => [alias, validateSpec(infrastructure[alias])]);
  const unique = new Set(entries.map(([, s]) => [s.provider, s.account, s.kind, s.uid].join('/')));
  requireMatch(unique.size === aliases.length, 'Duplicate cloud resource across stages');
  return Object.fromEntries(entries);
}

function describe(cli, args, json = true) {
  try {
    const output = execFileSync(cli, args, {
      stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8', timeout: 20000, killSignal: 'SIGKILL',
      maxBuffer: 4 * 1024 * 1024,
    });
    return json ? JSON.parse(output) : output.trim();
  } catch {
    // CLI stderr, partial stdout and inherited SDK errors may contain secrets.
    throw new Error(cli + ' cloud probe failed');
  }
}

function aliyun({ kind, account, location, resourceId }) {
  requireMatch(describe('aliyun', ['sts', 'GetCallerIdentity'])?.AccountId === account,
    'Aliyun account mismatch');
  if (kind === 'vm') {
    const reply = describe('aliyun', ['ecs', 'DescribeInstances', '--RegionId', location,
      '--InstanceIds', JSON.stringify([resourceId])]);
    const rows = reply?.Instances?.Instance;
    requireMatch(reply?.TotalCount === 1 && Array.isArray(rows) && rows.length === 1 &&
      rows[0]?.InstanceId === resourceId && rows[0]?.RegionId === location);
    const vm = rows[0];
    const endpoints = [vm.EipAddress?.IpAddress];
    for (const list of [vm.PublicIpAddress?.IpAddress, vm.InnerIpAddress?.IpAddress,
      vm.VpcAttributes?.PrivateIpAddress?.IpAddress]) if (Array.isArray(list)) endpoints.push(...list);
    return { status: vm.Status, endpoints };
  }
  const cluster = describe('aliyun', ['cs', 'GET', '/clusters/' + resourceId, '--region', location]);
  requireMatch(cluster?.cluster_id === resourceId && cluster.region_id === location);
  let urls = cluster.master_url;
  if (typeof urls === 'string') {
    try { urls = JSON.parse(urls); } catch { urls = { api_server_endpoint: urls }; }
  }
  return { status: cluster.state, endpoints: [urls?.api_server_endpoint, urls?.intranet_api_server_endpoint] };
}

function gcp({ kind, account, location, resourceId, uid }) {
  const vm = kind === 'vm';
  const args = vm ? ['compute', 'instances'] : ['container', 'clusters'];
  const item = describe('gcloud', [...args, 'describe', resourceId, '--project=' + account,
    (vm ? '--zone=' : '--location=') + location, '--format=json', '--quiet']);
  requireMatch(item?.name === resourceId && item.id === uid);
  if (vm) {
    const zone = 'https://www.googleapis.com/compute/v1/projects/' + account + '/zones/' + location;
    requireMatch(item.zone === zone && item.selfLink === zone + '/instances/' + resourceId);
  } else {
    const project = 'https://container.googleapis.com/v1/projects/' + account;
    requireMatch(item.location === location && ['locations', 'zones'].some(scope =>
      item.selfLink === [project, scope, location, 'clusters', resourceId].join('/')));
  }
  if (vm) {
    const endpoints = [];
    for (const nic of item.networkInterfaces ?? []) {
      endpoints.push(nic.networkIP);
      for (const access of nic.accessConfigs ?? []) endpoints.push(access.natIP);
    }
    return { status: item.status, endpoints };
  }
  const ips = [item.endpoint, item.privateClusterConfig?.privateEndpoint, item.privateClusterConfig?.publicEndpoint];
  return { status: item.status, endpoints: ips.filter(Boolean).map(ip => 'https://' + ip) };
}

// Match built-in transport aliases to the resource, not just its friendly
// name. Never persist addresses, full kubeconfigs or SSH configuration.
function checkTransport({ adapter, target }, kind, endpoints) {
  const name = basename(adapter);
  if (['mdn-ssh', 'eigos-ssh'].includes(name)) {
    requireMatch(kind === 'vm', 'Wrong adapter for cloud target');
    const ssh = describe('ssh', ['-G', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', target], false);
    const host = /^hostname (\S+)$/m.exec(ssh)?.[1];
    requireMatch(host && isIP(host) && endpoints.includes(host), 'SSH target mismatch');
    return 'ssh';
  }
  if (['mdn-kubernetes', 'eigos-kubernetes'].includes(name)) {
    requireMatch(kind === 'kubernetes', 'Wrong adapter for cloud target');
    const server = describe('kubectl', ['--context', target, 'config', 'view', '--minify',
      '-o', 'jsonpath={.clusters[0].cluster.server}'], false);
    requireMatch(server.startsWith('https://') && endpoints.includes(server), 'Kubernetes target mismatch');
    return 'kubernetes';
  }
  return 'operator-managed';
}

export function observeResource(input, route) {
  const spec = validateSpec(input);
  const { status, endpoints } = spec.provider === 'aliyun' ? aliyun(spec) : gcp(spec);
  requireMatch(typeof status === 'string' && /^[A-Za-z_]{1,48}$/.test(status), 'Invalid cloud resource status');
  const transport = route && checkTransport(route, spec.kind, endpoints);
  return { ...spec, status, observedAt: new Date().toISOString(), ...(transport && { transport }) };
}

export function probeResource(input, route) {
  const observation = observeResource(input, route);
  const ready = observation.provider === 'gcp' ? 'RUNNING' : observation.kind === 'vm' ? 'Running' : 'running';
  requireMatch(observation.status === ready, 'Cloud resource is not running');
  return observation;
}
