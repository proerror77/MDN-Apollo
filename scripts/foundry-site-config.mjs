// Foundry domain discovery and site configuration builders. No Hub database is needed.
import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';
import { validateLaunchdLabel } from '../adapters/launchd/launchd-helper.mjs';
import { isValidFoundryDegradedChecks, isValidFoundryWarningException } from '../spoke.mjs';

const SHA256_REGEX = /^[a-f0-9]{64}$/;

export const DEFAULT_SITE_SPOKE_CONFIG_PATH = join(
  homedir(),
  '.local',
  'share',
  'mdn-apollo-company',
  'spoke-config.json',
);
export const DEFAULT_SITE_COMPACT_PLIST_PATH = join(
  homedir(),
  'Library',
  'LaunchAgents',
  'com.mandonothing.mdn-platform.storage-compact.plist',
);
export const DEFAULT_SITE_COMPACT_SCRIPT_PATH = join(
  homedir(),
  '.local',
  'share',
  'mdn-apollo-local',
  'bin',
  'apollo-compact-storage.mjs',
);
export const DEFAULT_SITE_COMPACT_STDOUT_PATH = join(
  homedir(),
  '.local',
  'share',
  'mdn-apollo-local',
  'logs',
  'storage-compact.out.log',
);
export const DEFAULT_SITE_COMPACT_STDERR_PATH = join(
  homedir(),
  '.local',
  'share',
  'mdn-apollo-local',
  'logs',
  'storage-compact.err.log',
);

function isPlainObject(val) {
  return Boolean(val && typeof val === 'object' && !Array.isArray(val));
}

function xmlEscape(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function xmlUnescape(value) {
  return String(value ?? '')
    .replace(/&apos;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&gt;/g, '>')
    .replace(/&lt;/g, '<')
    .replace(/&amp;/g, '&');
}

function validateOptionalDigest(value, label) {
  if (value === undefined || value === null || value === '') return null;
  const clean = String(value).trim();
  if (!SHA256_REGEX.test(clean)) {
    throw new Error(`Invalid ${label} (expected 64-hex SHA-256): ${value}`);
  }
  return clean;
}

async function fetchFoundryStrictHealth(baseUrl, { token = null, timeoutMs = 5000, fetchImpl = fetch } = {}) {
  const cleanUrl = String(baseUrl ?? '').trim().replace(/\/+$/, '');
  const parsed = new URL(cleanUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported Foundry URL protocol: ${parsed.protocol}`);
  }
  const res = await fetchImpl(`${cleanUrl}/health?strict=1`, {
    method: 'GET',
    redirect: 'error',
    signal: AbortSignal.timeout(Math.max(100, Number(timeoutMs) || 5000)),
    headers: {
      accept: 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
  });
  if (res.status !== 200) {
    throw new Error(`Live Foundry health discovery failed at ${cleanUrl}/health?strict=1 (HTTP ${res.status})`);
  }
  const payload = await res.json();
  if (!isPlainObject(payload) || payload.status !== 'ok' || payload.ok === false) {
    throw new Error(`Live Foundry gateway at ${cleanUrl} is not healthy (status=${payload?.status ?? 'invalid'})`);
  }
  if (isPlainObject(payload.extraSolutionsParity)) {
    const drifted = payload.extraSolutionsParity.driftedCount ?? 0;
    if (payload.extraSolutionsParity.ok !== true || drifted !== 0) {
      throw new Error(
        `Refusing to pin drifted live Foundry domain at ${cleanUrl}: extraSolutionsParity ok=${payload.extraSolutionsParity.ok}, driftedCount=${drifted}`,
      );
    }
  }
  const activeCandidate =
    payload.active_candidate_digest ??
    payload.activeCandidateDigest ??
    payload.evolve_provenance?.candidate_digest ??
    payload.evolveProvenance?.candidateDigest ??
    null;

  return {
    foundryVersion: payload.foundryVersion ? String(payload.foundryVersion).trim() : null,
    ontologyRelease: validateOptionalDigest(payload.ontologyRelease ?? payload.release, `${cleanUrl} ontologyRelease`),
    definitionDigest: validateOptionalDigest(payload.definitionDigest, `${cleanUrl} definitionDigest`),
    implementationDigest: validateOptionalDigest(payload.implementationDigest, `${cleanUrl} implementationDigest`),
    engineCoreDigest: validateOptionalDigest(payload.engineCoreDigest, `${cleanUrl} engineCoreDigest`),
    activeCandidateDigest: validateOptionalDigest(activeCandidate, `${cleanUrl} activeCandidateDigest`),
    hasExtraSolutionsParity: isPlainObject(payload.extraSolutionsParity),
  };
}

/**
 * Read-only discovery helper that queries `GET <companyUrl>/health?strict=1` and
 * `GET <personalUrl>/health?strict=1` and returns exact per-domain digest & parity pins
 * ready to pass directly into `buildFoundrySpokeConfig(...)`.
 */
export async function discoverLiveFoundryDomainPins({
  companyUrl = 'http://127.0.0.1:4780',
  personalUrl = 'http://127.0.0.1:4781',
  companyToken = null,
  personalToken = null,
  timeoutMs = 5000,
  fetchImpl = fetch,
} = {}) {
  const [company, personal] = await Promise.all([
    fetchFoundryStrictHealth(companyUrl, { token: companyToken, timeoutMs, fetchImpl }),
    fetchFoundryStrictHealth(personalUrl, { token: personalToken, timeoutMs, fetchImpl }),
  ]);

  return {
    ...(company.foundryVersion ? { companyFoundryVersion: company.foundryVersion } : {}),
    ...(company.ontologyRelease ? { companyExpectOntologyRelease: company.ontologyRelease } : {}),
    ...(company.definitionDigest ? { companyDefinitionDigest: company.definitionDigest } : {}),
    ...(company.implementationDigest ? { companyImplementationDigest: company.implementationDigest } : {}),
    ...(company.engineCoreDigest ? { companyEngineCoreDigest: company.engineCoreDigest } : {}),
    ...(company.activeCandidateDigest ? { companyActiveCandidateDigest: company.activeCandidateDigest } : {}),
    companyExtraSolutionsParity: company.hasExtraSolutionsParity,
    ...(personal.foundryVersion ? { personalFoundryVersion: personal.foundryVersion } : {}),
    ...(personal.ontologyRelease ? { personalExpectOntologyRelease: personal.ontologyRelease } : {}),
    ...(personal.definitionDigest ? { personalDefinitionDigest: personal.definitionDigest } : {}),
    ...(personal.implementationDigest ? { personalImplementationDigest: personal.implementationDigest } : {}),
    ...(personal.engineCoreDigest ? { personalEngineCoreDigest: personal.engineCoreDigest } : {}),
    ...(personal.activeCandidateDigest ? { personalActiveCandidateDigest: personal.activeCandidateDigest } : {}),
    personalExtraSolutionsParity: personal.hasExtraSolutionsParity,
  };
}

function resolveBaseSpokeConfig(options = {}) {
  if (isPlainObject(options.baseSpokeConfig)) {
    return structuredClone(options.baseSpokeConfig);
  }
  if (options.baseSpokeConfigPath) {
    const resolvedPath = resolve(options.baseSpokeConfigPath);
    if (!existsSync(resolvedPath)) {
      throw new Error(`baseSpokeConfigPath does not exist: ${resolvedPath}`);
    }
    return JSON.parse(readFileSync(resolvedPath, 'utf8'));
  }
  if (options.useDefaultSiteConfig !== false && existsSync(DEFAULT_SITE_SPOKE_CONFIG_PATH)) {
    return JSON.parse(readFileSync(DEFAULT_SITE_SPOKE_CONFIG_PATH, 'utf8'));
  }
  return {};
}

function uniqueDomainProbe(probes, name) {
  const matches = probes.filter(probe => probe?.name === name);
  if (matches.length > 1) throw new Error(`Duplicate healthProbes.foundry[${name}]`);
  if (probes.some(probe => probe?.name !== name && probe?.dataHealthChecks?.ontology === name)) {
    throw new Error(`Unexpected healthProbes.foundry alias for dataHealthChecks.ontology=${name}`);
  }
  return matches[0] ?? null;
}

/**
 * Generates a declarative `apollo-spoke` JSON configuration using first-class read-only
 * `healthProbes.foundry` for `MDNCompany` (`:4780`) and `PersonalLife` (`:4781`), preserving
 * all real site properties from `baseSpokeConfig` / `baseSpokeConfigPath` (or
 * `~/.local/share/mdn-apollo-company/spoke-config.json` if present) and setting `commands: []`.
 */
export function buildFoundrySpokeConfig(options = {}) {
  const baseCfg = resolveBaseSpokeConfig(options);
  const {
    healthUrl: _legacyHealthUrl,
    probes: _legacyProbes,
    healthProbes: _legacyHealthProbes,
    ...preservedSiteProps
  } = baseCfg;

  const hubUrl = String(options.hubUrl ?? baseCfg.hubUrl ?? 'http://127.0.0.1:8090').trim();
  const installationId = String(options.installationId ?? baseCfg.installationId ?? 'mdn-company-local').trim();
  const customer = String(options.customer ?? baseCfg.customer ?? 'mdn-company').trim();
  const stage = String(options.stage ?? baseCfg.stage ?? 'production').trim();
  const target = String(
    options.target ?? (options.installationId ? options.installationId : (baseCfg.target ?? installationId)),
  ).trim();
  const solution = String(options.solution ?? baseCfg.solution ?? 'mdn-company-workshop').trim();

  const existingFoundryProbes = Array.isArray(baseCfg?.healthProbes?.foundry) ? baseCfg.healthProbes.foundry : [];
  const baseCompanyProbe = uniqueDomainProbe(existingFoundryProbes, 'MDNCompany');
  const basePersonalProbe = uniqueDomainProbe(existingFoundryProbes, 'PersonalLife');

  const companyUrl = String(options.companyUrl ?? baseCompanyProbe?.url ?? 'http://127.0.0.1:4780').trim();
  const personalUrl = String(options.personalUrl ?? basePersonalProbe?.url ?? 'http://127.0.0.1:4781').trim();
  const companyTimeoutMs = Math.max(
    100,
    Number(options.companyTimeoutMs ?? options.timeoutMs ?? baseCompanyProbe?.timeoutMs) || 5000,
  );
  const personalTimeoutMs = Math.max(
    100,
    Number(options.personalTimeoutMs ?? options.timeoutMs ?? basePersonalProbe?.timeoutMs) || 5000,
  );
  const companyExpectBackend = String(
    options.companyExpectBackend ?? options.expectBackend ?? baseCompanyProbe?.expectBackend ?? 'postgres',
  ).trim();
  const personalExpectBackend = String(
    options.personalExpectBackend ?? options.expectBackend ?? basePersonalProbe?.expectBackend ?? 'postgres',
  ).trim();

  const companyTokenFile = options.companyTokenFile ?? options.tokenFile ?? baseCompanyProbe?.tokenFile ?? null;
  const personalTokenFile = options.personalTokenFile ?? options.tokenFile ?? basePersonalProbe?.tokenFile ?? null;

  const sharedFoundryVersion = options.foundryVersion ? String(options.foundryVersion).trim() : null;
  const companyFoundryVersion = options.companyFoundryVersion !== undefined
    ? (options.companyFoundryVersion ? String(options.companyFoundryVersion).trim() : null)
    : (sharedFoundryVersion ?? (baseCompanyProbe?.expectFoundryVersion ? String(baseCompanyProbe.expectFoundryVersion).trim() : null));
  const personalFoundryVersion = options.personalFoundryVersion !== undefined
    ? (options.personalFoundryVersion ? String(options.personalFoundryVersion).trim() : null)
    : (sharedFoundryVersion ?? (basePersonalProbe?.expectFoundryVersion ? String(basePersonalProbe.expectFoundryVersion).trim() : null));

  const sharedEngineCoreDigest = validateOptionalDigest(options.engineCoreDigest, 'engineCoreDigest');
  const companyEngineCoreDigest =
    validateOptionalDigest(options.companyEngineCoreDigest, 'companyEngineCoreDigest')
    ?? sharedEngineCoreDigest
    ?? validateOptionalDigest(baseCompanyProbe?.expectEngineCoreDigest, 'baseCompanyProbe.expectEngineCoreDigest');
  const personalEngineCoreDigest =
    validateOptionalDigest(options.personalEngineCoreDigest, 'personalEngineCoreDigest')
    ?? sharedEngineCoreDigest
    ?? validateOptionalDigest(basePersonalProbe?.expectEngineCoreDigest, 'basePersonalProbe.expectEngineCoreDigest');

  const companyDefinitionDigest =
    validateOptionalDigest(options.companyDefinitionDigest, 'companyDefinitionDigest')
    ?? validateOptionalDigest(baseCompanyProbe?.expectDefinitionDigest, 'baseCompanyProbe.expectDefinitionDigest');
  const personalDefinitionDigest =
    validateOptionalDigest(options.personalDefinitionDigest, 'personalDefinitionDigest')
    ?? validateOptionalDigest(basePersonalProbe?.expectDefinitionDigest, 'basePersonalProbe.expectDefinitionDigest');
  const companyImplementationDigest =
    validateOptionalDigest(options.companyImplementationDigest, 'companyImplementationDigest')
    ?? validateOptionalDigest(baseCompanyProbe?.expectImplementationDigest, 'baseCompanyProbe.expectImplementationDigest');
  const personalImplementationDigest =
    validateOptionalDigest(options.personalImplementationDigest, 'personalImplementationDigest')
    ?? validateOptionalDigest(basePersonalProbe?.expectImplementationDigest, 'basePersonalProbe.expectImplementationDigest');
  const companyActiveCandidateDigest =
    validateOptionalDigest(options.companyActiveCandidateDigest, 'companyActiveCandidateDigest')
    ?? validateOptionalDigest(baseCompanyProbe?.expectActiveCandidateDigest, 'baseCompanyProbe.expectActiveCandidateDigest');
  const personalActiveCandidateDigest =
    validateOptionalDigest(options.personalActiveCandidateDigest, 'personalActiveCandidateDigest')
    ?? validateOptionalDigest(basePersonalProbe?.expectActiveCandidateDigest, 'basePersonalProbe.expectActiveCandidateDigest');

  const resolveOntologyReleasePin = (explicitVal, baseVal, label) => {
    if (explicitVal !== undefined) {
      return typeof explicitVal === 'string'
        ? validateOptionalDigest(explicitVal, label)
        : Boolean(explicitVal);
    }
    if (baseVal !== undefined) {
      return typeof baseVal === 'string'
        ? validateOptionalDigest(baseVal, `base.${label}`)
        : Boolean(baseVal);
    }
    return true;
  };

  const companyExpectOntologyRelease = resolveOntologyReleasePin(
    options.companyExpectOntologyRelease,
    baseCompanyProbe?.expectOntologyRelease,
    'companyExpectOntologyRelease',
  );
  const personalExpectOntologyRelease = resolveOntologyReleasePin(
    options.personalExpectOntologyRelease,
    basePersonalProbe?.expectOntologyRelease,
    'personalExpectOntologyRelease',
  );

  const buildDomainDataHealthChecks = (explicitCfg, baseDhCfg, ontologyName, explicitCount, defaultCount, explicitAllowedDegradedChecks) => {
    if (explicitCfg !== undefined) return explicitCfg;
    const baseObj = isPlainObject(baseDhCfg) ? structuredClone(baseDhCfg) : null;
    if (baseObj) {
      delete baseObj.degradeOnReasonCodes;
    }
    const maxStalenessMs = options.maxStalenessMs !== undefined
      ? Math.max(1000, Number(options.maxStalenessMs))
      : (baseObj?.maxStalenessMs !== undefined ? Math.max(1000, Number(baseObj.maxStalenessMs)) : 900_000);
    const allowWarning = options.allowWarning ?? baseObj?.allowWarning ?? false;
    const expectCount = Number.isInteger(explicitCount)
      ? explicitCount
      : (Number.isInteger(baseObj?.expectCount) ? baseObj.expectCount : defaultCount);
    const allowedDegradedChecks = ontologyName === 'MDNCompany'
      ? (explicitAllowedDegradedChecks !== undefined ? explicitAllowedDegradedChecks : baseObj?.allowedDegradedChecks)
      : undefined;
    const nextChecks = {
      ...(baseObj ?? {}),
      enabled: baseObj?.enabled !== undefined ? Boolean(baseObj.enabled) : true,
      ontology: baseObj?.ontology ?? ontologyName,
      expectCount,
      allowWarning,
      maxStalenessMs,
    };
    if (allowedDegradedChecks !== undefined) {
      nextChecks.allowedDegradedChecks = structuredClone(allowedDegradedChecks);
    } else {
      delete nextChecks.allowedDegradedChecks;
    }
    return nextChecks;
  };

  const companyDataHealthChecks = buildDomainDataHealthChecks(
    options.companyDataHealthChecks,
    baseCompanyProbe?.dataHealthChecks,
    'MDNCompany',
    options.companyExpectDataHealthCount,
    15,
    options.companyAllowedDegradedChecks,
  );
  const personalDataHealthChecks = buildDomainDataHealthChecks(
    options.personalDataHealthChecks,
    basePersonalProbe?.dataHealthChecks,
    'PersonalLife',
    options.personalExpectDataHealthCount,
    8,
    undefined,
  );

  const companyPreferReceiptBindings = options.companyPreferReceiptBindings !== undefined
    ? Boolean(options.companyPreferReceiptBindings)
    : (options.preferReceiptBindings !== undefined
      ? Boolean(options.preferReceiptBindings)
      : (baseCompanyProbe?.preferReceiptBindings !== undefined
        ? Boolean(baseCompanyProbe.preferReceiptBindings)
        : true));
  const personalPreferReceiptBindings = options.personalPreferReceiptBindings !== undefined
    ? Boolean(options.personalPreferReceiptBindings)
    : (options.preferReceiptBindings !== undefined
      ? Boolean(options.preferReceiptBindings)
      : (basePersonalProbe?.preferReceiptBindings !== undefined
        ? Boolean(basePersonalProbe.preferReceiptBindings)
        : true));

  const companyProbe = {
    name: 'MDNCompany',
    url: companyUrl,
    timeoutMs: companyTimeoutMs,
    ...(companyTokenFile ? { tokenFile: companyTokenFile } : {}),
    expectBackend: companyExpectBackend,
    ...(companyFoundryVersion ? { expectFoundryVersion: companyFoundryVersion } : {}),
    ...(companyExpectOntologyRelease ? { expectOntologyRelease: companyExpectOntologyRelease } : {}),
    ...(companyDefinitionDigest ? { expectDefinitionDigest: companyDefinitionDigest } : {}),
    ...(companyImplementationDigest ? { expectImplementationDigest: companyImplementationDigest } : {}),
    ...(companyEngineCoreDigest ? { expectEngineCoreDigest: companyEngineCoreDigest } : {}),
    ...(companyActiveCandidateDigest ? { expectActiveCandidateDigest: companyActiveCandidateDigest } : {}),
    expectExtraSolutionsParity: options.companyExtraSolutionsParity !== undefined
      ? Boolean(options.companyExtraSolutionsParity)
      : (baseCompanyProbe?.expectExtraSolutionsParity !== undefined
        ? Boolean(baseCompanyProbe.expectExtraSolutionsParity)
        : true),
    preferReceiptBindings: companyPreferReceiptBindings,
    dataHealthChecks: companyDataHealthChecks,
  };

  const personalProbe = {
    name: 'PersonalLife',
    url: personalUrl,
    timeoutMs: personalTimeoutMs,
    ...(personalTokenFile ? { tokenFile: personalTokenFile } : {}),
    expectBackend: personalExpectBackend,
    ...(personalFoundryVersion ? { expectFoundryVersion: personalFoundryVersion } : {}),
    ...(personalExpectOntologyRelease
      ? {
        expectOntologyRelease: personalExpectOntologyRelease,
        ...(personalExpectOntologyRelease === true ? { bindStateOntologyRelease: false } : {}),
      }
      : {}),
    ...(personalDefinitionDigest ? { expectDefinitionDigest: personalDefinitionDigest } : {}),
    ...(personalImplementationDigest ? { expectImplementationDigest: personalImplementationDigest } : {}),
    ...(personalEngineCoreDigest ? { expectEngineCoreDigest: personalEngineCoreDigest } : {}),
    ...(personalActiveCandidateDigest ? { expectActiveCandidateDigest: personalActiveCandidateDigest } : {}),
    expectExtraSolutionsParity: options.personalExtraSolutionsParity !== undefined
      ? Boolean(options.personalExtraSolutionsParity)
      : (basePersonalProbe?.expectExtraSolutionsParity !== undefined
        ? Boolean(basePersonalProbe.expectExtraSolutionsParity)
        : false),
    preferReceiptBindings: personalPreferReceiptBindings,
    dataHealthChecks: personalDataHealthChecks,
  };

  const resolvedAdapter = options.adapter ?? preservedSiteProps.adapter;
  const resolvedReceiptFile = options.receiptFile ?? preservedSiteProps.receiptFile;
  const resolvedArchiveCacheDir = options.archiveCacheDir ?? preservedSiteProps.archiveCacheDir;
  const resolvedPrivateKeyFile = options.privateKeyFile ?? preservedSiteProps.privateKeyFile;
  const resolvedPublisherPublicKeyFile =
    options.publisherPublicKeyFile ?? preservedSiteProps.publisherPublicKeyFile;
  const resolvedAdapterTimeoutMs = options.adapterTimeoutMs ?? preservedSiteProps.adapterTimeoutMs;

  return {
    ...preservedSiteProps,
    hubUrl,
    installationId,
    customer,
    stage,
    target,
    solution,
    ...(resolvedAdapter ? { adapter: resolvedAdapter } : {}),
    ...(resolvedReceiptFile ? { receiptFile: resolvedReceiptFile } : {}),
    ...(resolvedArchiveCacheDir ? { archiveCacheDir: resolvedArchiveCacheDir } : {}),
    ...(options.maxCachedArchives !== undefined || preservedSiteProps.maxCachedArchives !== undefined
      ? { maxCachedArchives: Math.max(1, Number(options.maxCachedArchives ?? preservedSiteProps.maxCachedArchives) || 5) }
      : {}),
    ...(resolvedPrivateKeyFile ? { privateKeyFile: resolvedPrivateKeyFile } : {}),
    ...(resolvedPublisherPublicKeyFile ? { publisherPublicKeyFile: resolvedPublisherPublicKeyFile } : {}),
    requirePublisherSignature: options.requirePublisherSignature !== undefined
      ? Boolean(options.requirePublisherSignature)
      : (preservedSiteProps.requirePublisherSignature !== undefined
        ? Boolean(preservedSiteProps.requirePublisherSignature)
        : true),
    rollbackOnFailure: options.rollbackOnFailure !== undefined
      ? Boolean(options.rollbackOnFailure)
      : (preservedSiteProps.rollbackOnFailure !== undefined
        ? Boolean(preservedSiteProps.rollbackOnFailure)
        : true),
    ...(resolvedAdapterTimeoutMs !== undefined
      ? { adapterTimeoutMs: Math.max(100, Number(resolvedAdapterTimeoutMs)) }
      : {}),
    intervalMs: Math.max(1000, Number(options.intervalMs ?? preservedSiteProps.intervalMs) || 30_000),
    healthProbes: {
      foundry: [companyProbe, personalProbe],
      http: Array.isArray(options.extraHttpProbes)
        ? options.extraHttpProbes
        : (Array.isArray(baseCfg?.healthProbes?.http) ? baseCfg.healthProbes.http : []),
      commands: [],
    },
  };
}

/**
 * Fail-closed validator invoked before writing `spokeConfigOut` under `--apply`:
 *   1. Rejects any config missing on-disk absolute paths for `adapter`, `receiptFile`,
 *      `privateKeyFile`, `publisherPublicKeyFile`, and both domain `tokenFile`s.
 *   2. Rejects any config where `MDNCompany` or `PersonalLife` lacks complete per-domain bindings:
 *      64-hex `expectOntologyRelease` (boolean `true` is rejected), 64-hex `expectDefinitionDigest`,
 *      64-hex `expectImplementationDigest`, 64-hex `expectEngineCoreDigest`,
 *      64-hex `expectActiveCandidateDigest`, and non-empty `expectFoundryVersion`.
 */
export function assertProductionSpokeConfigReady(spokeConfig) {
  if (!isPlainObject(spokeConfig)) {
    throw new Error('Invalid spokeConfig: expected JSON object');
  }
  const foundryProbes = Array.isArray(spokeConfig?.healthProbes?.foundry)
    ? spokeConfig.healthProbes.foundry
    : [];
  const companyProbe = uniqueDomainProbe(foundryProbes, 'MDNCompany');
  const personalProbe = uniqueDomainProbe(foundryProbes, 'PersonalLife');

  const requiredPaths = [
    ['spokeConfig.adapter', spokeConfig.adapter],
    ['spokeConfig.receiptFile', spokeConfig.receiptFile],
    ['spokeConfig.privateKeyFile', spokeConfig.privateKeyFile],
    ['spokeConfig.publisherPublicKeyFile', spokeConfig.publisherPublicKeyFile],
    ['healthProbes.foundry[MDNCompany].tokenFile', companyProbe?.tokenFile],
    ['healthProbes.foundry[PersonalLife].tokenFile', personalProbe?.tokenFile],
  ];

  const violations = [];
  for (const [label, val] of requiredPaths) {
    if (typeof val !== 'string' || !val.trim() || !isAbsolute(val) || !existsSync(val)) {
      violations.push(`${label}=${val ?? 'null'} (must be an existing absolute path)`);
    }
  }

  for (const [domainName, probe] of [['MDNCompany', companyProbe], ['PersonalLife', personalProbe]]) {
    if (!isPlainObject(probe)) {
      violations.push(`healthProbes.foundry[${domainName}] missing`);
      continue;
    }
    const checks = probe.dataHealthChecks;
    const rule = checks?.allowedWarning;
    if (checks?.enabled !== true || checks.ontology !== domainName ||
        (checks.allowWarning !== undefined && checks.allowWarning !== false)) {
      violations.push(`healthProbes.foundry[${domainName}].dataHealthChecks requires enabled, domain-bound checks without blanket warning approval`);
    }
    if (rule !== undefined && (domainName !== 'MDNCompany' || !isValidFoundryWarningException(checks) ||
        rule.name !== 'freshness-comm-intake-pipeline' || rule.kind !== 'freshness' || rule.lastReasonCode !== 'STALE_DATA')) {
      violations.push(`healthProbes.foundry[${domainName}].dataHealthChecks.allowedWarning is not the company communication freshness exception`);
    }
    if (checks?.degradeOnReasonCodes !== undefined) {
      violations.push(
        `healthProbes.foundry[${domainName}].dataHealthChecks.degradeOnReasonCodes is forbidden in production; use pinned allowedDegradedChecks on MDNCompany only`,
      );
    }
    if (checks?.allowedDegradedChecks !== undefined) {
      if (domainName !== 'MDNCompany') {
        violations.push(
          `healthProbes.foundry[${domainName}].dataHealthChecks.allowedDegradedChecks is forbidden on ${domainName}`,
        );
      } else if (!isValidFoundryDegradedChecks(checks)) {
        violations.push(
          `healthProbes.foundry[${domainName}].dataHealthChecks.allowedDegradedChecks requires pinned freshness pipeline rules with lastReasonCode="STALE_DATA"`,
        );
      }
    }
    for (const digestField of [
      'expectOntologyRelease',
      'expectDefinitionDigest',
      'expectImplementationDigest',
      'expectEngineCoreDigest',
      'expectActiveCandidateDigest',
    ]) {
      const val = probe[digestField];
      if (typeof val !== 'string' || !SHA256_REGEX.test(val)) {
        violations.push(
          `healthProbes.foundry[${domainName}].${digestField}=${JSON.stringify(val ?? null)} (expected 64-hex SHA-256 pin)`,
        );
      }
    }
    if (typeof probe.expectFoundryVersion !== 'string' || !probe.expectFoundryVersion.trim()) {
      violations.push(
        `healthProbes.foundry[${domainName}].expectFoundryVersion=${JSON.stringify(probe.expectFoundryVersion ?? null)} (expected non-empty version string)`,
      );
    }
  }

  if (violations.length > 0) {
    throw new Error(
      `Refusing to write incomplete/placeholder Spoke config under --apply: ${violations.join('; ')}`,
    );
  }
  return true;
}

// ---------------------------------------------------------------------------
// 4. Staggered 02:45 `storage-compact` LaunchAgent Plist Builder
// ---------------------------------------------------------------------------

function parseExistingCompactPlistXml(xmlText) {
  if (typeof xmlText !== 'string' || !xmlText.trim()) return {};
  const readSingleString = (key) => {
    const re = new RegExp(`<key>\\s*${key}\\s*<\\/key>\\s*<string>([\\s\\S]*?)<\\/string>`);
    const m = re.exec(xmlText);
    return m ? xmlUnescape(m[1].trim()) : undefined;
  };
  const readSingleInteger = (key) => {
    const re = new RegExp(`<key>\\s*${key}\\s*<\\/key>\\s*<integer>\\s*(-?\\d+)\\s*<\\/integer>`);
    const m = re.exec(xmlText);
    return m ? Number(m[1]) : undefined;
  };
  const readSingleBool = (key) => {
    const re = new RegExp(`<key>\\s*${key}\\s*<\\/key>\\s*<(true|false)\\s*\\/>`);
    const m = re.exec(xmlText);
    return m ? m[1] === 'true' : undefined;
  };

  let programArguments;
  const progMatch = /<key>\s*ProgramArguments\s*<\/key>\s*<array>([\s\S]*?)<\/array>/.exec(xmlText);
  if (progMatch) {
    const args = [];
    const itemRe = /<string>([\s\S]*?)<\/string>/g;
    let m;
    while ((m = itemRe.exec(progMatch[1])) !== null) {
      args.push(xmlUnescape(m[1]));
    }
    if (args.length > 0) programArguments = args;
  }

  let environmentVariables;
  const envMatch = /<key>\s*EnvironmentVariables\s*<\/key>\s*<dict>([\s\S]*?)<\/dict>/.exec(xmlText);
  if (envMatch) {
    const envObj = {};
    const pairRe = /<key>([\s\S]*?)<\/key>\s*<string>([\s\S]*?)<\/string>/g;
    let m;
    while ((m = pairRe.exec(envMatch[1])) !== null) {
      envObj[xmlUnescape(m[1].trim())] = xmlUnescape(m[2]);
    }
    if (Object.keys(envObj).length > 0) environmentVariables = envObj;
  }

  return {
    label: readSingleString('Label'),
    programArguments,
    workingDirectory: readSingleString('WorkingDirectory'),
    environmentVariables,
    standardOutPath: readSingleString('StandardOutPath'),
    standardErrorPath: readSingleString('StandardErrorPath'),
    processType: readSingleString('ProcessType'),
    nice: readSingleInteger('Nice'),
    runAtLoad: readSingleBool('RunAtLoad'),
  };
}

function resolveBaseCompactPlist(options = {}) {
  if (typeof options.basePlistXml === 'string' && options.basePlistXml.trim()) {
    return parseExistingCompactPlistXml(options.basePlistXml);
  }
  if (options.basePlistPath) {
    const resolvedPath = resolve(options.basePlistPath);
    if (!existsSync(resolvedPath)) {
      throw new Error(`basePlistPath does not exist: ${resolvedPath}`);
    }
    return parseExistingCompactPlistXml(readFileSync(resolvedPath, 'utf8'));
  }
  if (options.useDefaultSitePlist !== false && existsSync(DEFAULT_SITE_COMPACT_PLIST_PATH)) {
    return parseExistingCompactPlistXml(readFileSync(DEFAULT_SITE_COMPACT_PLIST_PATH, 'utf8'));
  }
  return {};
}

/**
 * Generates a macOS `launchd` XML plist scheduling `storage-compact` at `02:45` local time
 * (staggered away from `03:30` `evolve-schedule` and `04:15` `eval-schedule`), preserving
 * the real compaction `Label`, `ProgramArguments` (`[nodePath, apollo-compact-storage.mjs, '--apply', '--vacuum']`),
 * `StandardOutPath`, and `StandardErrorPath` from `basePlistPath` (or live site defaults).
 */
export function buildStaggeredCompactPlist(options = {}) {
  const basePlist = resolveBaseCompactPlist(options);
  const label = validateLaunchdLabel(
    options.label ?? basePlist.label ?? 'com.mandonothing.mdn-platform.storage-compact',
  );
  const hour = options.hour !== undefined ? Number(options.hour) : 2;
  const minute = options.minute !== undefined ? Number(options.minute) : 45;

  if (!Number.isInteger(hour) || hour < 0 || hour > 23 || !Number.isInteger(minute) || minute < 0 || minute > 59) {
    throw new Error(`Invalid StartCalendarInterval time: hour=${hour}, minute=${minute}`);
  }
  if ((hour === 3 && minute === 30) || (hour === 4 && minute === 15)) {
    throw new Error(
      `Refusing storage-compact schedule at ${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}: collides with evolve-schedule (03:30) or eval-schedule (04:15)`,
    );
  }

  let programArguments;
  if (Array.isArray(options.programArguments) && options.programArguments.length > 0) {
    programArguments = options.programArguments.map(String);
  } else if (options.nodeBin || options.scriptPath || options.extraArgs) {
    const baseArgs = Array.isArray(basePlist.programArguments) ? basePlist.programArguments : [];
    const nodeBin = String(options.nodeBin ?? baseArgs[0] ?? process.execPath);
    const scriptPath = String(options.scriptPath ?? baseArgs[1] ?? DEFAULT_SITE_COMPACT_SCRIPT_PATH);
    const tailArgs = Array.isArray(options.extraArgs)
      ? options.extraArgs.map(String)
      : (baseArgs.length > 2 ? baseArgs.slice(2) : ['--apply', '--vacuum']);
    programArguments = [nodeBin, scriptPath, ...tailArgs];
  } else if (Array.isArray(basePlist.programArguments) && basePlist.programArguments.length > 0) {
    programArguments = [...basePlist.programArguments];
  } else {
    programArguments = [
      String(process.execPath),
      DEFAULT_SITE_COMPACT_SCRIPT_PATH,
      '--apply',
      '--vacuum',
    ];
  }

  const workingDirectory = options.workingDirectory ?? basePlist.workingDirectory ?? null;
  const environmentVariables = options.environmentVariables ?? basePlist.environmentVariables ?? null;
  const standardOutPath = options.standardOutPath !== undefined
    ? options.standardOutPath
    : (basePlist.standardOutPath ?? DEFAULT_SITE_COMPACT_STDOUT_PATH);
  const standardErrorPath = options.standardErrorPath !== undefined
    ? options.standardErrorPath
    : (basePlist.standardErrorPath ?? DEFAULT_SITE_COMPACT_STDERR_PATH);
  const runAtLoad = options.runAtLoad !== undefined
    ? Boolean(options.runAtLoad)
    : Boolean(basePlist.runAtLoad ?? false);
  const processType = options.processType ?? basePlist.processType ?? null;
  const nice = options.nice !== undefined ? options.nice : (basePlist.nice ?? null);

  const envEntries = isPlainObject(environmentVariables) ? Object.entries(environmentVariables) : [];

  const lines = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    '  <key>Label</key>',
    `  <string>${xmlEscape(label)}</string>`,
    '  <key>ProgramArguments</key>',
    '  <array>',
    ...programArguments.map(arg => `    <string>${xmlEscape(arg)}</string>`),
    '  </array>',
  ];

  if (workingDirectory) {
    lines.push('  <key>WorkingDirectory</key>');
    lines.push(`  <string>${xmlEscape(workingDirectory)}</string>`);
  }

  if (envEntries.length > 0) {
    lines.push('  <key>EnvironmentVariables</key>');
    lines.push('  <dict>');
    for (const [k, v] of envEntries) {
      lines.push(`    <key>${xmlEscape(k)}</key>`);
      lines.push(`    <string>${xmlEscape(v)}</string>`);
    }
    lines.push('  </dict>');
  }

  if (processType) {
    lines.push('  <key>ProcessType</key>');
    lines.push(`  <string>${xmlEscape(processType)}</string>`);
  }
  if (Number.isInteger(nice)) {
    lines.push('  <key>Nice</key>');
    lines.push(`  <integer>${nice}</integer>`);
  }

  lines.push(
    '  <key>StartCalendarInterval</key>',
    '  <dict>',
    '    <key>Hour</key>',
    `    <integer>${hour}</integer>',`.replace("',", ''),
    '    <key>Minute</key>',
    `    <integer>${minute}</integer>`,
    '  </dict>',
  );

  if (standardOutPath) {
    lines.push('  <key>StandardOutPath</key>');
    lines.push(`  <string>${xmlEscape(standardOutPath)}</string>`);
  }
  if (standardErrorPath) {
    lines.push('  <key>StandardErrorPath</key>');
    lines.push(`  <string>${xmlEscape(standardErrorPath)}</string>`);
  }

  lines.push(
    '  <key>RunAtLoad</key>',
    runAtLoad ? '  <true/>' : '  <false/>',
    '</dict>',
    '</plist>',
    '',
  );
  return lines.join('\n');
}
