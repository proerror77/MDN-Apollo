#!/usr/bin/env node
// Generates and verifies canonical `mdn-fleet-report-v1` installation status snapshots for Apollo Fleet Registry.
// Read-only on the installation host; never mutates services, databases, or release directories.
import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { validateEvolveProvenance } from './evolve-provenance.mjs';

export const FLEET_REPORT_FORMAT = 'mdn-fleet-report-v1';
const idRegex = /^[a-z0-9][a-z0-9_.:-]{0,127}$/i;
const sha256Regex = /^[a-f0-9]{64}$/;
const healthStatuses = new Set(['healthy', 'degraded', 'unhealthy', 'unknown']);

/**
 * RFC 8785 (JCS) canonical JSON (contract `mdn-jcs-v1`): keys sorted by UTF-16 code units, numbers and
 * strings as `JSON.stringify` writes them. `contracts/canonical-json/mdn-jcs-v1.json` holds the vectors shared
 * byte-for-byte with MDN-Agents and MDN-Foundry; signatures and digests verified across repositories rely on it.
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).filter(k => value[k] !== undefined).sort();
  return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

export function reportPayload(report) {
  const { signature: _sig, ...payload } = report;
  return payload;
}

export function reportDigest(report) {
  return createHash('sha256').update(canonicalJson(reportPayload(report))).digest('hex');
}

export function validateFleetReport(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('Fleet report must be a JSON object');
  if (raw.format !== FLEET_REPORT_FORMAT) throw new Error(`Unsupported report format: ${raw.format}`);
  if (typeof raw.installationId !== 'string' || !idRegex.test(raw.installationId)) {
    throw new Error('Invalid installationId');
  }
  if (typeof raw.customer !== 'string' || !idRegex.test(raw.customer)) {
    throw new Error('Invalid customer');
  }
  if (typeof raw.stage !== 'string' || !idRegex.test(raw.stage)) {
    throw new Error('Invalid stage');
  }
  if (typeof raw.reportedAt !== 'string' || Number.isNaN(Date.parse(raw.reportedAt))) {
    throw new Error('Invalid reportedAt ISO timestamp');
  }
  if (!raw.actual || typeof raw.actual !== 'object' || Array.isArray(raw.actual)) {
    throw new Error('Missing actual state object');
  }
  const {
    solution,
    solutionVersion,
    archiveDigest,
    foundryVersion,
    ontologyRelease,
    pipelineDigests,
    projectionFingerprint,
    overlayDigest,
    overlayConfigDigest,
    components,
    active_candidate_digest,
    active_proposal_id,
    active_eval_run_id,
    evolve_provenance,
  } = raw.actual;
  if (typeof solution !== 'string' || !idRegex.test(solution)) throw new Error('Invalid actual.solution');
  if (typeof solutionVersion !== 'string' || !solutionVersion.trim() || solutionVersion.length > 128) {
    throw new Error('Invalid actual.solutionVersion');
  }
  if (archiveDigest !== null && archiveDigest !== undefined && (typeof archiveDigest !== 'string' || !sha256Regex.test(archiveDigest))) {
    throw new Error('Invalid actual.archiveDigest');
  }
  if (foundryVersion !== null && foundryVersion !== undefined && (typeof foundryVersion !== 'string' || foundryVersion.length > 64)) {
    throw new Error('Invalid actual.foundryVersion');
  }
  if (ontologyRelease !== null && ontologyRelease !== undefined && (typeof ontologyRelease !== 'string' || ontologyRelease.length > 128)) {
    throw new Error('Invalid actual.ontologyRelease');
  }
  if (pipelineDigests !== undefined && (typeof pipelineDigests !== 'object' || pipelineDigests === null || Array.isArray(pipelineDigests))) {
    throw new Error('Invalid actual.pipelineDigests');
  }
  if (projectionFingerprint !== null && projectionFingerprint !== undefined && (typeof projectionFingerprint !== 'string' || projectionFingerprint.length > 128)) {
    throw new Error('Invalid actual.projectionFingerprint');
  }
  if (overlayDigest !== null && overlayDigest !== undefined && (typeof overlayDigest !== 'string' || !sha256Regex.test(overlayDigest))) {
    throw new Error('Invalid actual.overlayDigest');
  }
  if (overlayConfigDigest !== null && overlayConfigDigest !== undefined && (typeof overlayConfigDigest !== 'string' || !sha256Regex.test(overlayConfigDigest))) {
    throw new Error('Invalid actual.overlayConfigDigest');
  }
  if (components !== undefined && components !== null && (typeof components !== 'object' || Array.isArray(components))) {
    throw new Error('Invalid actual.components');
  }
  if (active_candidate_digest !== null && active_candidate_digest !== undefined && (typeof active_candidate_digest !== 'string' || !sha256Regex.test(active_candidate_digest))) {
    throw new Error('Invalid actual.active_candidate_digest');
  }
  if (active_proposal_id !== null && active_proposal_id !== undefined && (typeof active_proposal_id !== 'string' || !idRegex.test(active_proposal_id))) {
    throw new Error('Invalid actual.active_proposal_id');
  }
  if (active_eval_run_id !== null && active_eval_run_id !== undefined && (typeof active_eval_run_id !== 'string' || !idRegex.test(active_eval_run_id))) {
    throw new Error('Invalid actual.active_eval_run_id');
  }
  if (evolve_provenance !== undefined && evolve_provenance !== null) {
    validateEvolveProvenance(evolve_provenance);
  }
  if (!raw.health || typeof raw.health !== 'object' || Array.isArray(raw.health)) {
    throw new Error('Missing health object');
  }
  if (!healthStatuses.has(raw.health.status)) {
    throw new Error(`Invalid health.status: ${raw.health.status}`);
  }
  if (raw.health.lastVerifiedAt !== null && raw.health.lastVerifiedAt !== undefined &&
    (typeof raw.health.lastVerifiedAt !== 'string' || Number.isNaN(Date.parse(raw.health.lastVerifiedAt)))) {
    throw new Error('Invalid health.lastVerifiedAt');
  }
  if (raw.blockedReason !== null && raw.blockedReason !== undefined &&
    (typeof raw.blockedReason !== 'string' || raw.blockedReason.length > 500)) {
    throw new Error('Invalid blockedReason');
  }
  if (raw.signature !== undefined && raw.signature !== null) {
    if (typeof raw.signature !== 'object' || raw.signature.algorithm !== 'ed25519' || typeof raw.signature.value !== 'string') {
      throw new Error('Invalid signature envelope');
    }
  }
  return raw;
}

export function signFleetReport(report, privateKeyPem, keyId = 'default') {
  const valid = validateFleetReport(report);
  const payload = reportPayload(valid);
  const data = Buffer.from(canonicalJson(payload), 'utf8');
  const sig = cryptoSign(null, data, createPrivateKey(privateKeyPem)).toString('base64');
  return {
    ...payload,
    signature: {
      algorithm: 'ed25519',
      keyId,
      value: sig,
    },
  };
}

export function verifyFleetReportSignature(report, publicKeyPem) {
  const valid = validateFleetReport(report);
  if (!valid.signature || valid.signature.algorithm !== 'ed25519' || typeof valid.signature.value !== 'string') {
    return false;
  }
  const data = Buffer.from(canonicalJson(reportPayload(valid)), 'utf8');
  try {
    return cryptoVerify(null, data, createPublicKey(publicKeyPem), Buffer.from(valid.signature.value, 'base64'));
  } catch {
    return false;
  }
}

export function buildFleetReport(options) {
  const receipt = options.receiptFile ? JSON.parse(readFileSync(options.receiptFile, 'utf8')) : {};
  const release = options.releaseFile ? JSON.parse(readFileSync(options.releaseFile, 'utf8')) : {};
  const checks = options.healthFile ? JSON.parse(readFileSync(options.healthFile, 'utf8')) : (options.checks ?? {});
  const reportedAt = options.reportedAt ?? new Date().toISOString();
  const healthStatus = options.healthStatus ?? 'unknown';
  const lastVerifiedAt = options.lastVerifiedAt !== undefined
    ? options.lastVerifiedAt
    : (healthStatus === 'healthy' ? reportedAt : null);
  const activeCandidateDigest = options.active_candidate_digest !== undefined
    ? options.active_candidate_digest
    : (options.activeCandidateDigest !== undefined
      ? options.activeCandidateDigest
      : (receipt.active_candidate_digest ?? receipt.evolve_provenance?.candidate_digest ?? release.evolve_provenance?.candidate_digest ?? null));
  const activeProposalId = options.active_proposal_id !== undefined
    ? options.active_proposal_id
    : (options.activeProposalId !== undefined
      ? options.activeProposalId
      : (receipt.active_proposal_id ?? receipt.evolve_provenance?.proposal_id ?? release.evolve_provenance?.proposal_id ?? null));
  const activeEvalRunId = options.active_eval_run_id !== undefined
    ? options.active_eval_run_id
    : (options.activeEvalRunId !== undefined
      ? options.activeEvalRunId
      : (receipt.active_eval_run_id ?? receipt.evolve_provenance?.eval_run_id ?? release.evolve_provenance?.eval_run_id ?? null));
  const rawEvolveProv = options.evolve_provenance !== undefined
    ? options.evolve_provenance
    : (options.evolveProvenance !== undefined
      ? options.evolveProvenance
      : (receipt.evolve_provenance ?? release.evolve_provenance ?? null));
  const evolveProvenance = rawEvolveProv ? validateEvolveProvenance(rawEvolveProv) : null;
  const report = {
    format: FLEET_REPORT_FORMAT,
    installationId: options.installationId ?? receipt.instance ?? receipt.installationId,
    customer: options.customer,
    stage: options.stage ?? 'production',
    reportedAt,
    actual: {
      solution: options.solution ?? release.solution ?? receipt.solution,
      solutionVersion: options.solutionVersion ?? release.solutionVersion ?? receipt.solutionVersion ?? 'unknown',
      archiveDigest: options.archiveDigest ?? release.archiveDigest ?? receipt.digest ?? null,
      foundryVersion: options.foundryVersion ?? release.foundry?.version ?? receipt.foundry?.version ?? null,
      ontologyRelease: options.ontologyRelease ?? receipt.release ?? null,
      pipelineDigests: options.pipelineDigests ?? receipt.pipelineDigests ?? {},
      projectionFingerprint: options.projectionFingerprint ?? receipt.projection ?? null,
      ...(options.ociImage !== undefined && options.ociImage !== null ? { ociImage: options.ociImage } : {}),
      ...(options.overlayDigest !== undefined ? { overlayDigest: options.overlayDigest } : {}),
      ...(options.overlayConfigDigest !== undefined ? { overlayConfigDigest: options.overlayConfigDigest } : {}),
      ...(options.components !== undefined ? { components: options.components } : {}),
      ...(activeCandidateDigest ? { active_candidate_digest: activeCandidateDigest } : {}),
      ...(activeProposalId ? { active_proposal_id: activeProposalId } : {}),
      ...(activeEvalRunId ? { active_eval_run_id: activeEvalRunId } : {}),
      ...(evolveProvenance ? { evolve_provenance: evolveProvenance } : {}),
    },
    health: {
      status: healthStatus,
      lastVerifiedAt,
      checks,
    },
    blockedReason: options.blockedReason ?? null,
  };
  validateFleetReport(report);
  if (options.privateKeyPem) {
    return signFleetReport(report, options.privateKeyPem, options.keyId ?? 'default');
  }
  return report;
}

function parseFlags(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    if (eq > 0) {
      out[arg.slice(2, eq)] = arg.slice(eq + 1);
    } else if (argv[i + 1] && !argv[i + 1].startsWith('--')) {
      out[arg.slice(2)] = argv[++i];
    } else {
      out[arg.slice(2)] = true;
    }
  }
  return out;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const flags = parseFlags(process.argv.slice(2));
  if (flags.verify) {
    const reportPath = flags.report;
    const pubKeyPath = flags['public-key'];
    if (!reportPath || !pubKeyPath) throw new Error('Usage: fleet-report.mjs --verify --report=FILE --public-key=PEM');
    const report = JSON.parse(readFileSync(reportPath, 'utf8'));
    const ok = verifyFleetReportSignature(report, readFileSync(pubKeyPath, 'utf8'));
    console.log(JSON.stringify({ valid: ok, digest: reportDigest(report) }));
    if (!ok) process.exit(1);
    process.exit(0);
  }
  if (flags['sign-key'] && !isAbsolute(flags['sign-key'])) {
    throw new Error('--sign-key must be an absolute path');
  }
  const privateKeyPem = flags['sign-key'] ? readFileSync(flags['sign-key'], 'utf8') : undefined;
  const report = buildFleetReport({
    installationId: flags['installation-id'],
    customer: flags.customer,
    stage: flags.stage,
    solution: flags.solution,
    solutionVersion: flags['solution-version'],
    archiveDigest: flags['archive-digest'],
    foundryVersion: flags['foundry-version'],
    ontologyRelease: flags['ontology-release'],
    projectionFingerprint: flags['projection-fingerprint'],
    pipelineDigests: flags['pipeline-digests'] ? JSON.parse(flags['pipeline-digests']) : undefined,
    active_candidate_digest: flags['active-candidate-digest'],
    active_proposal_id: flags['active-proposal-id'],
    active_eval_run_id: flags['active-eval-run-id'],
    receiptFile: flags['receipt-file'],
    releaseFile: flags['release-file'],
    healthFile: flags['health-file'],
    healthStatus: flags['health-status'] ?? 'unknown',
    lastVerifiedAt: flags['last-verified-at'],
    blockedReason: flags['blocked-reason'] ?? null,
    reportedAt: flags['reported-at'],
    privateKeyPem,
    keyId: flags['key-id'],
  });
  console.log(JSON.stringify(report, null, 2));
}
