# MDN Apollo Commercial Distribution Protection (Layer 3)

MDN Apollo provides **Layer 3** of the MDN on-premises IP and commercial distribution protection stack, building directly on Apollo's existing Ed25519 release signing (`signing.mjs`) and air-gap bundle machinery (`airgap.mjs`) with **zero third-party cryptographic dependencies** (100% Node.js built-in `node:crypto`).

Layer 3 consists of three integrated capabilities:

1. **Offline Ed25519 Commercial Licensing (`license.mjs`, `bin/apollo-license.mjs`)** — canonical JSON licenses (`mdn-license-v1`) with fail-closed verification, host/cluster binding, grace periods, read-only degradation signaling, entitlement checks, and multi-key rotation/revocation.
2. **Per-Customer Envelope-Encrypted Release Bundles (`bundle-crypto.mjs`, `bin/apollo-seal.mjs`)** — AES-256-GCM authenticated encryption bound to canonical customer/product/version AAD, X25519 ephemeral-static ECDH + HKDF-SHA256 + AES-256-GCM DEK wrapping (or explicit KEK for air-gapped KMS/vaults), Ed25519 encrypt-then-sign publisher attestation, and zero-disk-write in-memory unsealing (`unsealBundleToBuffer`).
3. **Commercial Stripped Packaging & Rust Spoke Hardening (`scripts/pack-release.mjs --commercial`, `spoke-rs/Cargo.toml`)** — commercial release tarballs stripped of tests, `.d.ts` declarations, `.map` source maps, and dev docs, optionally sealed per customer, plus stripped/LTO/abort-on-panic Rust Spoke release binaries.

---

## 1. Offline Ed25519 Commercial License (`mdn-license-v1`)

### Schema

Every license is serialized using deterministic canonical JSON (`canonicalJson` from `fleet-report.mjs`) over the unsigned payload (which includes `keyId` so key substitution is prevented) and signed with the vendor's Ed25519 private key:

```json
{
  "format": "mdn-license-v1",
  "licenseId": "8b7d42c0-1d4e-4b3b-9c8a-0f1c6e8e1234",
  "customer": "Acme Corp",
  "tenantId": "tenant-acme-prod",
  "product": "mdn-platform",
  "edition": "enterprise",
  "issuedAt": "2026-12-01T00:00:00.000Z",
  "notBefore": "2026-12-01T00:00:00.000Z",
  "expiresAt": "2027-12-01T00:00:00.000Z",
  "gracePeriodHours": 72,
  "entitlements": {
    "pipelineBuilder": true,
    "aiFde": true,
    "machinery": true,
    "multiOrg": true,
    "maxOntologies": 5,
    "maxNodes": 3
  },
  "binding": {
    "mode": "strict",
    "machineFingerprint": "<64-hex-sha256>",
    "clusterUid": "k8s-kube-system-uid"
  },
  "keyId": "license-2026-q4",
  "signature": "<base64-64-byte-ed25519-signature>"
}
```

- `edition`: `"commercial"` | `"enterprise"` | `"trial"`.
- `gracePeriodHours`: non-negative finite number (default `0`, max `8760`).
- `binding.mode`: `"strict"` | `"advisory"` | `"unbound"`. In `"strict"` mode, at least one of `machineFingerprint` or `clusterUid` must be set.
- `machineFingerprint`: computed deterministically by `computeHostFingerprint()` as SHA-256 over canonical `mdn-host-fingerprint-v1` signals (`machineId`, `hostname`, `platform`, `arch`, sorted non-internal MAC addresses).

### Fail-Closed Verification & Read-Only Degradation

`verifyLicense(licenseInput, publicKeyOrKeyring, options)` evaluates checks in strict fail-closed order:

1. **JSON & Schema validation** — rejects malformed JSON or invalid schema (`status: "malformed"`).
2. **Ed25519 signature verification FIRST** — verifies `signature` over the raw payload (excluding `signature`) using a single PEM key, a `{ [keyId]: publicKeyPem }` map, or a structured keyring `{ keys: { ... }, revokedKeyIds: [...] }`. Unknown `keyId`, revoked `keyId`, wrong key type, extra tampered fields, or invalid signature fail immediately (`status: "invalid_signature"`) before timestamps or bindings are consulted.
3. **Caller scope expectations** — optionally enforces `expectedProduct`, `expectedCustomer`, `expectedTenantId`, and `expectedEdition` (`status: "binding_mismatch"`).
4. **Host / Cluster binding** — in `"strict"` mode, rejects missing or mismatched `machineFingerprint` / `clusterUid` using constant-time comparison (`status: "binding_mismatch"`). In `"advisory"` mode, records warnings without denying access. Binding checks run *before* expiry so transplanted or stolen licenses cannot enter read-only degradation.
5. **Validity window & grace period** (with configurable `clockSkewSeconds`, default `300`):
   - `now < notBefore - clockSkew` → `status: "not_yet_valid"`, `valid: false`, `recommendedAccess: "deny"`.
   - `now > expiresAt + gracePeriod` → `status: "expired"`, `valid: false`, `readOnly: true`, `recommendedAccess: "read_only"`.
   - `expiresAt < now <= expiresAt + gracePeriod` → `status: "grace_period"`, `valid: true`, `inGracePeriod: true`, `recommendedAccess: "grace_warning"`.
   - Otherwise → `status: "valid"`, `valid: true`, `readOnly: false`, `recommendedAccess: "full"`.

| `status` | `valid` | `readOnly` | `recommendedAccess` | Gateway Action |
|---|---|---|---|---|
| `valid` | `true` | `false` | `full` | Normal operation |
| `grace_period` | `true` | `false` | `grace_warning` | Operate with prominent renewal warnings |
| `expired` | `false` | `true` | `read_only` | Enter read-only degradation or refuse startup per policy |
| `not_yet_valid` | `false` | `false` | `deny` | Refuse startup |
| `binding_mismatch` | `false` | `false` | `deny` | Refuse startup (do not degrade to read-only) |
| `invalid_signature` | `false` | `false` | `deny` | Refuse startup (tampered/forged/revoked key) |
| `malformed` | `false` | `false` | `deny` | Refuse startup |

### Entitlement Evaluation

```js
import { verifyLicense, evaluateEntitlement } from './license.mjs';

const verification = verifyLicense(licenseJson, keyring, {
  expectedProduct: 'mdn-platform',
  clusterUid: process.env.MDN_CLUSTER_UID,
});
const canUseAiFde = evaluateEntitlement(verification, 'aiFde');
const ontologyQuota = evaluateEntitlement(verification, 'maxOntologies', currentCount);
```

`evaluateEntitlement` fails closed whenever `!verification.valid`, a feature flag is missing/false, or numeric `usage > limit`.

### `apollo-license` CLI

```sh
# 1. Generate an Ed25519 licensing keypair (private key written 0600; never printed to stdout)
node bin/apollo-license.mjs keygen --out-dir ./keys --key-id license-2026-q4

# 2. Collect target host fingerprint on the customer host
node bin/apollo-license.mjs fingerprint --verbose

# 3. Issue a signed license
node bin/apollo-license.mjs issue \
  --sign-key ./keys/license-2026-q4.private.pem \
  --key-id license-2026-q4 \
  --customer "Acme Corp" \
  --tenant-id tenant-acme-prod \
  --product mdn-platform \
  --edition enterprise \
  --expires-at 2027-12-01T00:00:00Z \
  --grace-period-hours 72 \
  --entitlements '{"pipelineBuilder":true,"aiFde":true,"maxOntologies":5,"maxNodes":3}' \
  --binding-mode strict \
  --machine-fingerprint <64-hex> \
  --out ./acme-license.json

# 4. Verify offline (with single public key or multi-key rotation keyring JSON)
node bin/apollo-license.mjs verify \
  --license ./acme-license.json \
  --keyring ./public-keyring.json \
  --machine-fingerprint <64-hex> \
  --check-entitlement maxOntologies --usage 3

# 5. Inspect metadata without verifying signature
node bin/apollo-license.mjs inspect --license ./acme-license.json
```

---

## 2. Per-Customer Envelope-Encrypted Release Bundles (`mdn-sealed-bundle-v1`)

### Cryptographic Construction

1. **Fresh Per-Bundle Keys**: generates a CSPRNG 256-bit DEK (`32` bytes) and 96-bit IV (`12` bytes) for every sealed bundle.
2. **Authenticated Payload Encryption (`AES-256-GCM`)**: encrypts the release archive with `AES-256-GCM` (128-bit auth tag) using canonical AAD:
   ```json
   {
     "customer": "Acme Corp",
     "format": "mdn-sealed-bundle-v1",
     "plaintextSha256": "<64-hex>",
     "product": "mdn-apollo",
     "tenantId": "tenant-acme-prod",
     "version": "0.10.0"
   }
   ```
   Because customer, tenant, product, version, and plaintext SHA-256 are authenticated as AAD, ciphertext cannot be transplanted across customers, tenants, or versions even if an attacker re-wraps or alters envelope metadata.
3. **Zero-Plaintext-Key DEK Wrapping** (supports one or more recipients per bundle):
   - **X25519 Ephemeral-Static ECDH (`x25519-hkdf-sha256-aes-256-gcm`)**: generates a fresh ephemeral X25519 keypair per recipient, computes the X25519 shared secret, derives a 256-bit wrap key with `HKDF-SHA256` (32-byte random salt + canonical `info` binding ephemeral/recipient public key fingerprints, `recipientId`, `product`, `version`, `customer`, `tenantId`), and wraps the DEK with `AES-256-GCM` using the same `info` as AAD.
   - **Explicit KEK (`aes-256-gcm-kek`)**: for air-gapped HSM/KMS/Vault workflows, derives a domain-separated 256-bit wrap key from a 32-byte pre-shared KEK via `HKDF-SHA256` with a fresh 32-byte random salt and wraps the DEK with `AES-256-GCM`. Zero KEK or DEK plaintext ever appears in the bundle.
   - All DEKs, ECDH shared secrets, KEK copies, and derived wrap keys are explicitly zeroized (`buf.fill(0)`) in `finally` blocks.
4. **Encrypt-then-Sign (`Ed25519`)**: signs the canonical JSON envelope header (containing `cipher.ciphertextSha256`, `cipher.iv`, `cipher.authTag`, `cipher.ciphertextSize`, `plaintextSha256`, `recipients`, and customer/product metadata) with the vendor's Ed25519 publisher key. Any tampering with header or ciphertext is rejected **before decryption or key unwrapping is attempted**.

### Binary Container Format (`MDNSB1\x00\x01`)

```text
+--------------------+------------------------+--------------------------+-----------------------+
| Magic (8 bytes)    | Envelope Len (4B BE)   | Envelope JSON (UTF-8)    | Ciphertext (raw)      |
| "MDNSB1\x00\x01"   | uint32 <= 1 MiB        | { ...header, signature } | exact ciphertextSize  |
+--------------------+------------------------+--------------------------+-----------------------+
```

### In-Memory-Only Unsealing

```js
import { unsealBundleToBuffer } from './bundle-crypto.mjs';

const plaintextBuffer = unsealBundleToBuffer(sealedBytes, {
  recipientPrivateKeyPem,
  publisherPublicKeys: publisherKeyring,
  expectedCustomer: 'Acme Corp',
  expectedProduct: 'mdn-apollo',
});
// plaintextBuffer is verified and decrypted strictly in RAM — never written to disk.
```

`unsealBundleToBuffer` performs:
1. Container & schema validation (exact IV/tag/ciphertext sizes).
2. Ed25519 publisher signature verification against `publisherPublicKeys` (supports key rotation & `revokedKeyIds`).
3. Constant-time `ciphertextSha256` verification.
4. Optional `expectedCustomer` / `expectedProduct` / `expectedTenantId` / `expectedVersion` checks.
5. DEK unwrap via X25519 ECDH + HKDF-SHA256 + AES-256-GCM (or KEK).
6. In-memory AES-256-GCM decryption with reconstructed canonical AAD.
7. Constant-time `plaintextSize` and `plaintextSha256` verification.
8. Returns `Buffer`.

### `apollo-seal` CLI

```sh
# Generate customer site X25519 keypair (0600 private key) and vendor Ed25519 keypair
node bin/apollo-seal.mjs keygen --type x25519 --id acme-prod --out-dir ./site-keys
node bin/apollo-seal.mjs keygen --type ed25519 --id pub-2026 --out-dir ./pub-keys

# Seal a commercial release archive for customer site(s)
node bin/apollo-seal.mjs seal \
  --input ./dist/commercial-packs/mdn-apollo-0.10.0-commercial.tgz \
  --output ./dist/acme-apollo-0.10.0.mdn-sealed \
  --product mdn-apollo \
  --version 0.10.0 \
  --customer "Acme Corp" \
  --tenant-id tenant-acme-prod \
  --publisher-key ./pub-keys/pub-2026.ed25519.private.pem \
  --publisher-key-id pub-2026 \
  --recipient-key acme-prod=./site-keys/acme-prod.x25519.public.pem

# Verify publisher signature & ciphertext integrity without decrypting
node bin/apollo-seal.mjs verify \
  --bundle ./dist/acme-apollo-0.10.0.mdn-sealed \
  --publisher-key ./pub-keys/pub-2026.ed25519.public.pem \
  --expected-customer "Acme Corp"

# Unseal and verify strictly in memory (omit --output to avoid writing plaintext to disk)
node bin/apollo-seal.mjs unseal \
  --bundle ./dist/acme-apollo-0.10.0.mdn-sealed \
  --recipient-key ./site-keys/acme-prod.x25519.private.pem \
  --publisher-key ./pub-keys/pub-2026.ed25519.public.pem \
  --expected-customer "Acme Corp"
```

---

## 3. Commercial Stripped Packaging & Rust Spoke Hardening

### Stripped Commercial Tarballs

Run `npm run pack:commercial` (or `node scripts/pack-release.mjs --commercial`) to produce a commercial release package stripped of non-runtime development artifacts:

- Excludes all test directories and test files (`tests/`, `__tests__/`, `*.test.*`, `*.spec.*`).
- Excludes all TypeScript declaration files (`*.d.ts`, `*.d.mts`, `*.d.cts`).
- Excludes all source maps (`*.map`).
- Excludes development documentation and example configs (`docs/`, `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `config.example.json`).
- Runs a post-pack `tar -tzf` audit that fails closed if any excluded file leaks into the archive.
- Optionally seals the resulting archive directly for a customer via `--seal --customer ... --tenant-id ... --publisher-key ... --recipient-key ... [--seal-only]`.

### Rust Spoke Release Hardening (`spoke-rs/Cargo.toml`)

```toml
[profile.release]
opt-level = "s"
lto = true
codegen-units = 1
strip = true
panic = "abort"
```

Commercial `apollo-spoke` release binaries strip all debug symbols and symbol tables (`strip = true`), enable link-time optimization (`lto = true`, `codegen-units = 1`), and abort cleanly without unwind tables (`panic = "abort"`).

---

## 4. Security Boundaries & Threat Model

Layer 3 is designed to be **cryptographically sound and honest about its threat boundary**:

| Threat / Scenario | Protected by Layer 3? | Mechanism & Notes |
|---|---|---|
| Release artifact stolen in transit, from an OCI/object mirror, or from sneakernet media | **Yes** | AES-256-GCM envelope encryption; ciphertext is unusable without the customer site's X25519 private key or KEK. |
| Copying Customer A's sealed bundle onto Customer B's site or downgrading/replaying across versions | **Yes** | Per-customer X25519/KEK DEK wrapping + canonical AAD binding `format + product + version + customer + tenantId + plaintextSha256` + Ed25519 publisher signature. |
| Modifying license entitlements, expiry date, or binding fields offline | **Yes** | Ed25519 signature over deterministic canonical JSON; verified before any time/binding checks. |
| Running an unentitled module or copying a strict-bound license to an unauthorized host/cluster | **Yes** | Fail-closed `verifyLicense` (`strict` host fingerprint / `clusterUid` binding) + `evaluateEntitlement`. |
| Leaking unit tests, source maps, `.d.ts` files, dev docs, or Rust debug symbols in commercial builds | **Yes** | `pack-release.mjs --commercial` post-pack audit + `spoke-rs` `strip = true`, `lto = true`, `panic = "abort"`. |
| **Hostile customer root user** inspecting live RAM, attaching a debugger, or patching runtime binaries on an untrusted host | **No (not alone)** | Once software executes on a CPU controlled by a hostile root user, decrypted memory or JavaScript/binary license checks can be inspected or patched. Pair Layer 3 with **Foundry Layer 1–2** compiled native/WASM execution boundaries and optional **Confidential Computing / TEEs** (AMD SEV-SNP, Intel TDX, AWS Nitro Enclaves) with remote attestation when defending against hostile-root threat models. |
