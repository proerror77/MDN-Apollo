# Signed rollout for an existing MDNCompany installation

Use a dedicated Hub installation and Spoke for the existing `MDNCompany` Foundry resident and `mdn-company-workshop` Solution. Both Hub and Spoke must require publisher signature verification. The launcher uses the existing VM adapter contract on launchd or systemd. Provide a dedicated adapter state directory and set `MDN_COMPANY_ROLLOUT_CONFIG` to an absolute path in that Spoke’s environment. The existing `MDN_ETC_DIR/deployment-target` and the rollout configuration must name the same installation. The Spoke supplies the signed product, kind, and version. Configure its adapter timeout and service shutdown budget to allow the Forge command to complete and restore after a failure. The adapter can budget up to four minutes each for apply and restore, up to fifteen seconds each for runtime preflight and verify, and up to ten seconds per HTTP read.

## Host configuration

Provision the JSON configuration, overlay, token files, and runtime executable on the host under the operator’s control. Configure `organizationId` only for an organization overlay and set `owner` to the exact Foundry receipt owner (for example, `org:<organizationId>` for organization scope). The Foundry token needs read access to both runtime surfaces. Forge owns the separate authorization used for mutation. The OMCP token needs the company scope.

```json
{
  "protocol": "mdn-company-rollout-v1",
  "target": "company-spoke",
  "product": "mdn-company-workshop",
  "owner": "example-receipt-owner",
  "customerId": "example-customer",
  "workshopInstallationId": "ac4ef9cd-227b-4b5e-8600-9d5a7925242c",
  "foundryUrl": "http://127.0.0.1:8001",
  "omcpUrl": "http://127.0.0.1:8002",
  "overlayPath": "/etc/company-rollout/overlay.json",
  "foundryTokenFile": "/etc/company-rollout/foundry-token",
  "omcpTokenFile": "/etc/company-rollout/omcp-token",
  "runtimeCommand": "/usr/local/libexec/company-rollout"
}
```

By default OMCP must point at the resident’s `/mcp`. Supply `replicaUrl` if OMCP uses a separate Foundry endpoint. The resident and replica must then independently return matching version, release, definition digest, and MDNCompany runtime ID. In either case Apollo checks authenticated, fresh OMCP health for the company entry, the expected upstream endpoint, catalog version, release and definition digest. Origins are HTTPS or loopback HTTP.

Pin `workshopInstallationId` to the existing receipt. Apollo follows Foundry's `details.baseInstallationId` chain back to this receipt. The ordinary aligned upgrade path works with Foundry v0.20.2. For a split Workshop and resident baseline, use a Foundry build that provides `align_solution_installation`, `get_solution_installation_alignment` and `prepare_solution_rollback`. Run its online storage expansion before enabling apply.

Set `maintenanceUrl` to the separately provisioned loopback Foundry read endpoint for the same database and tenant. Use `maintenanceTokenFile` if this endpoint has its own read credential. The read endpoint must stay available while Forge stages or restarts the official resident and OMCP. Forge provisions restricted maintenance endpoints with the previous and candidate bindings and the catalog permissions required for publication. Keep the ordinary runtime binding check on the official resident.

A split baseline requires the signed proof of the running resident definition and the original overlay. Apollo asks Foundry to resolve the sealed proof read-only, compares its overlay digest to the original Workshop receipt, and checks the active definition and version. A missing proof still blocks apply. After Forge aligns the baseline, Apollo reads the stored alignment and bundle directly. It checks the original installation and bundle, the effective live release, definition, runtime and proof package, and the candidate's base installation and alignment bundle. Foundry's alignment receipt records the proof configuration digest, and its alignment bundle preserves the original Workshop configuration digest. Apollo checks each against its own source.

## Signed artifact

The Apollo release uses `kind: solution` and the ordinary Ed25519 envelope over the outer archive digest. Include `release-descriptor.json` with the following fields.

| Field | Value |
| --- | --- |
| `protocol` | `mdn-company-rollout-v1` |
| `kind`, `operation` | `solution`, `install_solution` (the descriptor’s package type) |
| `solution` | `mdn-company-workshop` |
| `solutionVersion` | Exact signed release version |
| `payloadFile`, `packageDigest` | Archive-relative path to the sealed Foundry Solution package and its Foundry package digest |
| `definitionDigest` | Sealed MDNCompany definition digest, which must also match Foundry’s read-only overlay resolution |
| `implementation.file`, `implementation.sha256` | Archive-relative implementation file and SHA-256 of those bytes |
| `runtimeId` | Expected Foundry runtime ID for MDNCompany, derived by Forge from the engine and implementation |
| `runtimeFile`, `runtimeSha256` | Archive-relative Forge runtime payload and SHA-256 of its bytes |
| `alignmentProof` | Optional for the legacy aligned path. Supply `file`, `sha256`, and `packageDigest` for a sealed definition-only Solution proving the prior resident. Supply `rollbackRuntimeId` computed for the prior implementation under the target engine, and `implementationSha256` for those prior implementation bytes. |

For the proof-enabled path, the signed runtime payload is a `mdn-company-runtime-files-v1` JSON object containing `overlaySha256` and a `files` map of host-allowlisted relative paths to base64 content. The digest binds the bytes of the original operator overlay. Keep the sealed proof free of Workshop views, pipelines and gate policies.

The executable comes from the host configuration. The archive is passed as input after digest verification. Keep customer overlays, authentication material, and private release artifacts outside public repositories.

## Forge host executable

Apollo calls the executable with one argument, `preflight`, `apply`, `verify`, or `restore`. Each call reads one JSON object from stdin and returns a JSON object on stdout. Use host configuration for credentials and runtime paths.

The request supplies `protocol`, `target`, `digest`, and `identity` (`solutionId`, `ontologyId`, `customerId`, `owner`, `organizationId`, and the pinned `installationId`). It includes `expected` (`version`, `packageDigest`, `definitionDigest`, `implementationDigest`, `runtimeId`, `runtimeSha256`), absolute `packagePath`, `implementationPath`, `runtimePath`, `overlayPath`, and a `rollback` flag for an Apollo rollback directive. The observed `baseline` contains:

- `workshop` with `id`, `version`, `release`, `packageDigest`, `solutionConfigDigest` and `bundleDigest`.
- `resident` and `replica` with `version`, `release`, `definitionDigest`, and `runtimeId`. With a shared upstream, these contain the same observation.
- `omcp` with `endpoint`, `version`, and `release`.
- `effective` with `installationId`, `version`, `release`, `bundleDigest`, `definitionDigest`, `runtimeId`, `packageDigest`, and `solutionConfigDigest`. Its configuration digest comes from the original Workshop installation and must match the independently read alignment bundle once aligned. Before the first alignment of a split baseline, its effective bundle and package digests are null.
- `alignment` with the exact Foundry alignment receipt if one exists, or null. Its configuration digest identifies the verified proof package. Foundry uses this proof configuration for a rollback successor when alignment exists.

The proof-enabled request also supplies `maintenance: { origin }` and `alignmentProof: { path, sha256, packageDigest, rollbackRuntimeId, implementationDigest }`. Preflight confirms the same maintenance origin and returns `storageMigrationApplied: true` inside `maintenance`.

Each response echoes `protocol`, `phase`, `target`, `digest`, and `identity` along with the following status and evidence.

| Phase | Status | Required behavior and evidence |
| --- | --- | --- |
| `preflight` | `ready` | Read-only check of host identity, current baseline, runtime artifact, and ability to restore. |
| `apply` | `applied` | Recheck the baseline before writes. Stage the runtime and use Foundry’s `prepare_solution_upgrade` with `{package, overlay}`, evaluate the bound Candidate Bundle, then use `activate_solution_upgrade` with `{installationId}`. Freshly bind the Forge resident and OMCP runtime/catalog copy. Return the activated `installationId` and `bundleDigest`, and the persisted `alignment` if one was used. |
| `verify` | `verified` | Read the activated `installationId`, `bundleDigest`, and `implementationDigest` from the active installation. Verify active runtime files and the OMCP path. |
| `restore` | `restored` | Recover only writes owned by this attempt. After guarded activation of a successor, return `installationId`, `release`, `bundleDigest`, `targetRelease`, `implementationDigest`, and the native `alignment` and `rollback` receipts. |

A blocked command may exit 2 with the echoed envelope, `status: blocked`, and an uppercase machine-readable `reason`. Forge owns serialized mutation, durable recovery, and idempotent replay keyed by installation and archive digest. If runtime repair fails after activation, Forge can stage and activate a lossless successor through `prepare_solution_rollback` and the normal Foundry gate. Apollo verifies the candidate and successor bundles, Foundry's native rollback lineage, the effective baseline, the prior implementation digest, and the live resident and OMCP versions and digests. The successor has its own installation, release and bundle IDs. Its runtime ID can differ from the historical runtime ID when the engine changed.

If Foundry rejects guarded recovery with HTTP 409, Forge returns `reason: FOUNDRY_ROLLBACK_CONFLICT`, `foundryStatus: 409`, and `source: { installationId, release, bundleDigest }`. Apollo independently verifies the source installation, active publication and bundle. The Spoke reports the retained candidate and blocked health, and Hub pauses the installation. An unverifiable source produces a recovery hold without claiming the candidate converged. A terminal Foundry recovery receipt also stops an automatic rollback plan. The Spoke preserves its local hold across restarts and sends it to Hub before considering any directive. The Spoke keeps a verified successor held for operator review. Use the named workflow below for completed prepared recovery holds.

Apollo only returns an apply receipt after read-only Foundry resolution, the scoped active installation and visible installed Workshop views, the exact Foundry bundle gate, the Forge implementation evidence, and the resident and OMCP readbacks all agree. Keep the installation held while you verify recovery and obtain a named prepared resume. For a recovery conflict, preserve the active release and arrange a governed data migration or repair the candidate runtime before any new rollout. Retries for an already-active candidate repeat the verification without another mutation. For operator preflight or verify, invoke the dedicated VM adapter with the expected product, kind and version from the separately verified release and the digest and path of that archive. The supported signing entry point for apply is the Hub/Spoke pull flow.

### Recover an existing prepare after loss of the response

A normal Spoke tick and Hub resume honor the local Foundry recovery hold. The
Node Spoke has a one-shot operator command for the exact
`foundry_recovery_hold: FOUNDRY_RECOVERY_NOT_VERIFIED` state. Use it only after
independent readback establishes that the old publication, runtime and slot are
intact and that Foundry has exactly one prepared installation for the still
desired signed release. The explicit command keeps the deployment paused,
including after successful activation and readback.

Keep the normal Spoke config and signing keys. Create a private JSON request
owned by the Spoke account in a path with no symlinks. Include these fields:

- `requestId` is a fresh UUID. `installationId` and `target` match the Spoke configuration.
- `digest` is the desired Apollo archive SHA-256. `signatureSha256` is the canonical SHA-256 of the
  publisher signature envelope recorded by the held Spoke when the signed apply failed.
  The Hub must have the same fingerprint in its signed heartbeat and current release catalog.
  Older holds may use the separate named forward path described below. `receiptSha256` is the SHA-256
  of the exact local held receipt file, including its original formatting.
- `baselineRelease` is the old ontology publication independently read back
  and reported by the held Spoke.
- `prepared` contains the native `installationId`, `release`, and
  `bundleDigest` of the existing prepared installation.
- `expiresAt` is an ISO timestamp at most ten minutes ahead.

Run the command as the Spoke account. The private token file must contain a
configured named Hub principal's token with the `approve` permission. The shared
`default-admin` credential is ineligible. The Hub records the
actor and exact request and applies the existing release gates. Request, token,
and receipt must be private files. The receipt directory must be an owned
private directory so the Spoke can durably record and lock the attempt.

```sh
node spoke.mjs --once --config "$SPOKE_CONFIG" --recover-prepared "$REQUEST_FILE" \
  --approval-token-file "$APPROVAL_TOKEN_FILE"
```

For the separately approved forward release, use `--forward-prepared` instead
of `--recover-prepared` (supported by both Node `spoke.mjs` and Rust `apollo-spoke`).
Include `approvalName`, `customer`, `stage` and `anchorInstallationId`. Bind
`signatureSha256` to the current trusted publisher envelope and keep the original
archive digest, Workshop anchor and native prepare. If the old hold already records
a publisher envelope fingerprint, the request must also match it. For a first-time
Apollo onboarding hold where neither Hub nor Spoke has any prior Apollo release
(`solutionVersion: "0.0.0"`, `digest: null` / `archiveDigest: null`,
`ontologyRelease: null`), explicitly set `"firstOnboarding": true` in the forward
approval request while keeping `baselineRelease` as the 64-hex SHA-256 of the
authoritative live Foundry resident release; both Hub and Spoke verify the exact
first-onboarding state and reject one-sided or non-first-onboarding mismatches
fail-closed with zero writes, while the adapter independently verifies the live
resident release, anchor installation, storage identity, and unique prepared receipt.
The Hub audits the forward authorization (and any sanitized preflight/apply rejection
reason via `record-prepared-rejection`) independently while keeping the installation
paused and preserving the original held receipt bytes.

The Spoke pulls and verifies the signed artifact again. Forge must support the
explicit recovery contract. Its read-only preflight must echo the exact
prepared receipt, and its apply must independently recheck the old state under
its lock and reuse that existing prepare. Apollo verifies the resulting live
publication and reports the verified hold to the Hub. An older Forge runner
without this preflight echo is rejected before apply. A guarded conflict,
previous activation, uncertain readback, or changed receipt keeps the hold in
place. The recovery command returns `blocked` for an unverified outcome and
retains the prior receipt. Local audit captures any available sanitized original
apply and independent restore diagnostics, along with this attempt's outcome.
If the process stops after persisting the verified hold, repeat the exact same
request as the original approver. The command repairs its audit checkpoint
without calling apply. Run the ordinary Spoke once to send the held heartbeat
if the Hub did not receive it. The normal Node and Rust Spoke loops preserve
recovery holds.

### Signed successor for an uninstalled, held first onboarding

Use the Node Spoke and matching updated Hub and Foundry adapter. The original
first-onboarding constraints still apply. Publish both signed Solution artifacts
to the same trusted catalog and keep the failed version as the paused desired
target. Never rewrite the original held receipt. Archive the previous preparation
through its independently authorized maintenance workflow and prepare exactly
one successor against the approved baseline. Run fresh static and scenario
evaluations for that bundle before requesting forward approval.

Use the existing named `--forward-prepared` command with `firstOnboarding: true`.
The outer `digest`, `signatureSha256` and `prepared` refer to the new artifact.
Include this additional object in both the forward request and the separate
`--unlock-prepared` request, replacing the placeholders with actual evidence.

```json
{
  "successor": {
    "previousDigest": "<held archive SHA-256>",
    "previousSignatureSha256": "<original canonical envelope SHA-256>",
    "previousVersion": "0.8.3",
    "version": "0.8.4",
    "evaluationPlanDigest": "<successor evaluation plan SHA-256>",
    "staticEvaluationId": "<new static_check UUID>",
    "scenarioEvaluationId": "<new agent_eval UUID>"
  }
}
```

The version must increase. Both envelopes must pass publisher trust, recall,
and identity checks. The Spoke downloads and verifies both archives. Its
read-only adapter preflight must echo the exact preparation and successor
scope after reading both passing gate receipts from the maintenance endpoint.
Missing evidence or an older adapter blocks activation. A failure before apply
can retry the same unexpired request. After apply starts, retries only verify
the result. Preserve the local forward audit with the original receipt bytes.

After successful activation the signed verified hold reports the new actual
release while desired remains unchanged. The separate named unlock checks the
recovery and health evidence again and atomically advances desired within the
unlock authorization transaction. The installation remains paused through the
usual fenced tick and named resume. Never substitute an ordinary resume.

### Verify and release a completed recovery hold

Use a separate Node command after the local recovery audit is finalized and
the Hub shows the signed verified recovery hold for the actual new release. Copy the original recovery's installation,
target, digest, signature fingerprint, baseline release, and prepared triple
into a new private request. For a named forward release, also copy the original
customer, stage and Workshop anchor. Set `recoveryId` to the original request ID,
`requestId` to a fresh UUID, `receiptSha256` to the exact **verified-hold**
receipt SHA-256, `installationSha256` to the fingerprint in its
`health.checks.preparedRecovery` marker, and `expiresAt` as above.

```sh
node spoke.mjs --once --config "$SPOKE_CONFIG" --unlock-prepared "$UNLOCK_REQUEST_FILE" \
  --approval-token-file "$APPROVAL_TOKEN_FILE"
```

The existing named Hub `approve` principal authorizes this request. The
command downloads and checks the original signed archive and calls the
read-only adapter `verify`, which checks Workshop lineage, Foundry, the active
gateway and the original installation anchor. Configure at least one
read-only HTTP health probe in the regular Spoke configuration. The unlock
checks those HTTP probes before requesting Hub authorization. If the Hub
committed authorization but the response was lost, retry the exact same
unexpired request with the same principal. The Hub rechecks the held state
and returns the existing authorization.

The command persists the verified unlock audit and sets a local guard. After
`prepared_unlock_verified`, run a normal Node or Rust Spoke tick to report
the guard and the closed-audit binding. Submit `POST /api/v1/installations/{installationId}/resume-prepared`
with the unlock `requestId` using an authenticated named `approve` principal.

If the unlock expired **before the first named resume**, submit
`POST /api/v1/installations/{installationId}/reconfirm-prepared-resume` with the
original unlock `requestId` and a fresh UUID `confirmationId`. The Hub
requires the paused installation's signed guard, the original recovery and
unlock bindings, the same current trusted envelope, and the existing release
gates. The reconfirmation records the named actor and a fingerprint of the
original unlock audit, and authorizes completion of that same resume. It
does not grant apply or replace the original request. Repeat the same
confirmation ID with the same named principal if its response is lost.

Normal Node or Rust polling checks the durable local audits and verifies the
Hub's response for the same release. A healthy signed poll lets the Hub
commit the resume and completion audit together. The Spoke clears its local
guard after reading back that completed authorization. The same polling
continues after a restart and never invokes apply or rollback during the
transition.
