#!/usr/bin/env node
// Supply-chain Ed25519 release signing and verification (`mdn-apollo-release-signature-v1`).
// Covers release metadata + immutable archive SHA-256 digest (and optional OCI image digest) using deterministic canonical JSON.
import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { createReadStream, readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import {
  assertEvolveProvenanceDigestIntegrity,
  extractEvolveProvenance,
  inspectReleaseArchiveProvenance,
  validateEvolveProvenance,
} from './evolve-provenance.mjs';
import { canonicalJson } from './fleet-report.mjs';

export {
  assertEvolveProvenanceDigestIntegrity,
  extractEvolveProvenance,
  inspectReleaseArchiveProvenance,
  validateEvolveProvenance,
};

export const RELEASE_SIGNATURE_FORMAT = 'mdn-apollo-release-signature-v1';
export const OCI_IMAGE_DIGEST_REGEX =
  /^[a-zA-Z0-9]+(?:[._-]+[a-zA-Z0-9]+)*(?::[0-9]{1,5})?(?:\/[a-zA-Z0-9]+(?:[._-]+[a-zA-Z0-9]+)*)*(?::[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127})?@sha256:[a-f0-9]{64}$/;
const sha256Regex = /^[a-f0-9]{64}$/;

export function defaultMigrationMode(kind = 'solution') {
  return kind === 'overlay' || kind === 'function' || kind === 'agent-pack' ? 'online' : 'maintenance';
}

export function validateOciImage(value) {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string') {
    throw new Error('Invalid ociImage: expected string matching repo@sha256:<64hex>');
  }
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 512 || !OCI_IMAGE_DIGEST_REGEX.test(trimmed)) {
    throw new Error(`Invalid ociImage "${trimmed.slice(0, 120)}": expected immutable digest reference repo@sha256:<64hex>`);
  }
  return trimmed;
}

export async function fileSha256(filePath) {
  const digest = createHash('sha256');
  for await (const chunk of createReadStream(filePath)) digest.update(chunk);
  return digest.digest('hex');
}

export function signaturePayload(envelope) {
  const { signature: _sig, ...payload } = envelope;
  return payload;
}

export function validateReleaseSignatureEnvelope(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Release signature envelope must be a JSON object');
  }
  if (raw.format !== RELEASE_SIGNATURE_FORMAT) {
    throw new Error(`Unsupported release signature format: ${raw.format}`);
  }
  if (typeof raw.solution !== 'string' || !raw.solution.trim()) throw new Error('Invalid release signature solution');
  if (typeof raw.solutionVersion !== 'string' || !raw.solutionVersion.trim()) {
    throw new Error('Invalid release signature solutionVersion');
  }
  if (typeof raw.archiveDigest !== 'string' || !sha256Regex.test(raw.archiveDigest)) {
    throw new Error('Invalid release signature archiveDigest');
  }
  if (raw.ociImage !== undefined && raw.ociImage !== null) {
    if (typeof raw.ociImage !== 'string' || !raw.ociImage.trim()) {
      throw new Error('Invalid release signature ociImage');
    }
    validateOciImage(raw.ociImage);
  }
  if (raw.evolve_provenance !== undefined && raw.evolve_provenance !== null) {
    validateEvolveProvenance(raw.evolve_provenance);
  }
  if (typeof raw.signedAt !== 'string' || Number.isNaN(Date.parse(raw.signedAt))) {
    throw new Error('Invalid release signature signedAt');
  }
  if (raw.signature !== undefined && raw.signature !== null) {
    if (
      typeof raw.signature !== 'object' ||
      raw.signature.algorithm !== 'ed25519' ||
      typeof raw.signature.value !== 'string' ||
      typeof raw.signature.keyId !== 'string'
    ) {
      throw new Error('Invalid release signature block');
    }
  }
  return raw;
}

export function signReleaseAttestation(metadata, privateKeyPem, keyId = 'publisher-default') {
  const ociImage = validateOciImage(metadata.ociImage);
  const evolveProvenance = extractEvolveProvenance(metadata);
  const payload = {
    format: RELEASE_SIGNATURE_FORMAT,
    solution: metadata.solution,
    solutionVersion: metadata.solutionVersion,
    kind: metadata.kind ?? 'solution',
    archiveDigest: metadata.archiveDigest,
    ...(ociImage ? { ociImage } : {}),
    channel: metadata.channel ?? 'dev',
    foundryVersion: metadata.foundryVersion ?? null,
    dependencies: metadata.dependencies ?? {},
    compatibility: metadata.compatibility ?? null,
    migration: metadata.migration ?? null,
    ...(evolveProvenance ? { evolve_provenance: evolveProvenance } : {}),
    signedAt: metadata.signedAt ?? new Date().toISOString(),
  };
  validateReleaseSignatureEnvelope(payload);
  const bytes = Buffer.from(canonicalJson(payload), 'utf8');
  const sig = cryptoSign(null, bytes, createPrivateKey(privateKeyPem)).toString('base64');
  return {
    ...payload,
    signature: {
      algorithm: 'ed25519',
      keyId,
      value: sig,
    },
  };
}

/**
 * Verifies an Ed25519 release signature envelope against a single PEM key or a keyring map ({ keyId: pem }).
 */
export function verifyReleaseAttestation(envelope, publicKeyOrKeyring) {
  const valid = validateReleaseSignatureEnvelope(envelope);
  if (!valid.signature) return { valid: false, reason: 'missing_signature' };
  const keyPem = typeof publicKeyOrKeyring === 'string'
    ? publicKeyOrKeyring
    : publicKeyOrKeyring?.[valid.signature.keyId];
  if (!keyPem) return { valid: false, reason: `unknown_key_id:${valid.signature.keyId}` };
  const bytes = Buffer.from(canonicalJson(signaturePayload(valid)), 'utf8');
  try {
    const ok = cryptoVerify(null, bytes, createPublicKey(keyPem), Buffer.from(valid.signature.value, 'base64'));
    return ok
      ? {
        valid: true,
        keyId: valid.signature.keyId,
        archiveDigest: valid.archiveDigest,
        ociImage: valid.ociImage ?? null,
        evolve_provenance: valid.evolve_provenance ?? null,
      }
      : { valid: false, reason: 'invalid_signature' };
  } catch (error) {
    return { valid: false, reason: error.message };
  }
}

export async function verifySignedArchive(archivePath, envelope, publicKeyOrKeyring) {
  const sigResult = verifyReleaseAttestation(envelope, publicKeyOrKeyring);
  if (!sigResult.valid) return sigResult;
  const actualDigest = await fileSha256(archivePath);
  if (actualDigest !== envelope.archiveDigest) {
    return { valid: false, reason: `archive_digest_mismatch: expected ${envelope.archiveDigest}, got ${actualDigest}` };
  }
  if (sigResult.evolve_provenance) {
    try {
      const archiveManifestAttestation = await inspectReleaseArchiveProvenance(archivePath, actualDigest);
      assertEvolveProvenanceDigestIntegrity({
        evolveProvenance: sigResult.evolve_provenance,
        archiveDigest: actualDigest,
        ociImage: sigResult.ociImage ?? null,
        archiveManifestAttestation,
      });
    } catch (error) {
      return { valid: false, reason: `${error.code ?? 'candidate_digest_mismatch'}: ${error.message}` };
    }
  }
  return {
    valid: true,
    keyId: sigResult.keyId,
    archiveDigest: actualDigest,
    ociImage: sigResult.ociImage ?? null,
    evolve_provenance: sigResult.evolve_provenance ?? null,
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
  const [command, ...rest] = process.argv.slice(2);
  const flags = parseFlags(rest);
  if (command === 'sign') {
    if (!flags['sign-key'] || !isAbsolute(flags['sign-key'])) {
      throw new Error('sign requires --sign-key with an absolute path');
    }
    const digest = flags.digest ?? (flags.archive ? await fileSha256(flags.archive) : null);
    if (!digest) throw new Error('sign requires --digest or --archive');
    const evolveProvenanceFromFlags = flags['evolve-provenance']
      ? JSON.parse(flags['evolve-provenance'])
      : (flags['candidate-digest']
        ? {
          candidate_digest: flags['candidate-digest'],
          proposal_id: flags['proposal-id'],
          eval_run_id: flags['eval-run-id'],
          ...(flags['holdout-eval-run-id'] ? { holdout_eval_run_id: flags['holdout-eval-run-id'] } : {}),
          ...(flags['agent-version-id'] ? { agent_version_id: flags['agent-version-id'] } : {}),
          delivery_mode: flags['delivery-mode'] ?? 'artifact_backed',
        }
        : null);
    const envelope = signReleaseAttestation(
      {
        solution: flags.solution,
        solutionVersion: flags.version,
        kind: flags.kind ?? 'solution',
        archiveDigest: digest,
        ociImage: flags['oci-image'] ?? null,
        channel: flags.channel ?? 'dev',
        foundryVersion: flags['foundry-version'] ?? null,
        dependencies: flags.dependencies ? JSON.parse(flags.dependencies) : {},
        compatibility: flags.compatibility ? JSON.parse(flags.compatibility) : null,
        migration: flags.migration ? JSON.parse(flags.migration) : null,
        ...(evolveProvenanceFromFlags ? { evolve_provenance: evolveProvenanceFromFlags } : {}),
        signedAt: flags['signed-at'],
      },
      readFileSync(flags['sign-key'], 'utf8'),
      flags['key-id'] ?? 'publisher-default',
    );
    console.log(JSON.stringify(envelope, null, 2));
  } else if (command === 'verify') {
    if (!flags.signature || !flags['public-key']) {
      throw new Error('Usage: signing.mjs verify --signature=FILE --public-key=PEM [--archive=FILE]');
    }
    const envelope = JSON.parse(readFileSync(flags.signature, 'utf8'));
    const pubPem = readFileSync(flags['public-key'], 'utf8');
    const result = flags.archive
      ? await verifySignedArchive(flags.archive, envelope, pubPem)
      : verifyReleaseAttestation(envelope, pubPem);
    console.log(JSON.stringify(result, null, 2));
    if (!result.valid) process.exit(1);
  } else {
    throw new Error('Usage: signing.mjs sign|verify [flags]');
  }
}
