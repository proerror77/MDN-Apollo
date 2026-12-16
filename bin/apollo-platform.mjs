#!/usr/bin/env node
// Unified MDN Platform Baseline & Hot-Upgrade Governance CLI (`apollo-platform`).
// Supports offline manifest validation/planning and live Apollo Hub API operations.
import { readFileSync } from 'node:fs';
import {
  checkPlatformBaseline,
  computeOntologyRuntimeId,
  planPlatformHotUpgrade,
  validateBusinessAcceptance,
  validatePlatformBaseline,
} from '../platform-baseline.mjs';

function parseArgs(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq !== -1) {
        flags[a.slice(2, eq)] = a.slice(eq + 1);
      } else if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
        flags[a.slice(2)] = argv[++i];
      } else {
        flags[a.slice(2)] = true;
      }
    } else {
      positional.push(a);
    }
  }
  return { command: positional[0] ?? null, positional: positional.slice(1), flags };
}

function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

async function hubRequest(hubUrl, token, method, path, body = undefined) {
  const url = `${hubUrl.replace(/\/+$/, '')}${path}`;
  const res = await fetch(url, {
    method,
    headers: {
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
    redirect: 'error',
    signal: AbortSignal.timeout(30_000),
  });
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  if (!res.ok) {
    throw new Error(`Hub ${method} ${path} failed (${res.status}): ${json.error || text.slice(0, 200)}`);
  }
  return json;
}

async function main() {
  const { command, flags } = parseArgs(process.argv.slice(2));
  const hubUrl = flags.hub ?? process.env.APOLLO_HUB_URL ?? null;
  const token = flags['token-file']
    ? readFileSync(flags['token-file'], 'utf8').trim()
    : (process.env.APOLLO_OPERATOR_TOKEN ?? null);

  if (!command || command === 'help' || flags.help) {
    console.log([
      'Usage: apollo-platform <command> [options]',
      'Commands:',
      '  runtime-id --engine-digest=<sha256> [--impl-sha256=<sha256>]',
      '  check --manifest=<file.json> [--context=<file.json>] [--hub=<url> --token-file=<path>]',
      '  plan --target=<file.json> [--current=<file.json>] [--context=<file.json>] [--hub=<url> --token-file=<path>]',
      '  register --manifest=<file.json> --hub=<url> --token-file=<path>',
      '  accept --baseline-id=<id> --acceptance=<file.json> --hub=<url> --token-file=<path>',
      '  list --hub=<url> --token-file=<path>',
      '  inspect --baseline-id=<id> --hub=<url> --token-file=<path>',
    ].join('\n'));
    return;
  }

  if (command === 'runtime-id') {
    const rt = computeOntologyRuntimeId(flags['engine-digest'], flags['impl-sha256'] ?? null);
    console.log(JSON.stringify({ runtimeId: rt }, null, 2));
    return;
  }

  if (command === 'check') {
    const manifest = readJson(flags.manifest);
    const context = flags.context ? readJson(flags.context) : {};
    const result = hubUrl
      ? await hubRequest(hubUrl, token, 'POST', '/api/v1/platform/baselines/check', { baseline: manifest, runtimeContext: context })
      : checkPlatformBaseline(manifest, context);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ok) process.exitCode = 2;
    return;
  }

  if (command === 'plan') {
    const target = readJson(flags.target);
    const current = flags.current ? readJson(flags.current) : null;
    const context = flags.context ? readJson(flags.context) : {};
    const result = hubUrl
      ? await hubRequest(hubUrl, token, 'POST', '/api/v1/platform/baselines/plan', {
          currentBaseline: current,
          targetBaseline: target,
          runtimeContext: context,
        })
      : planPlatformHotUpgrade({ currentBaseline: current, targetBaseline: target, context });
    console.log(JSON.stringify(result, null, 2));
    if (!result.readyToExecute) process.exitCode = 2;
    return;
  }

  if (command === 'register') {
    const manifest = validatePlatformBaseline(readJson(flags.manifest));
    if (!hubUrl) throw new Error('--hub is required for register');
    const result = await hubRequest(hubUrl, token, 'POST', '/api/v1/platform/baselines', manifest);
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (command === 'accept') {
    const acceptance = validateBusinessAcceptance(readJson(flags.acceptance));
    const baselineId = flags['baseline-id'] ?? acceptance.baselineId;
    if (!hubUrl) throw new Error('--hub is required for accept');
    const result = await hubRequest(hubUrl, token, 'POST', `/api/v1/platform/baselines/${encodeURIComponent(baselineId)}/acceptance`, acceptance);
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (command === 'list') {
    if (!hubUrl) throw new Error('--hub is required for list');
    const result = await hubRequest(hubUrl, token, 'GET', '/api/v1/platform/baselines');
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (command === 'inspect') {
    if (!hubUrl || !flags['baseline-id']) throw new Error('--hub and --baseline-id are required');
    const result = await hubRequest(hubUrl, token, 'GET', `/api/v1/platform/baselines/${encodeURIComponent(flags['baseline-id'])}`);
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  throw new Error(`Unknown command: ${command}`);
}

main().catch(err => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
