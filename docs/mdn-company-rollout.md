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

Pin `workshopInstallationId` to the existing receipt. On later rollouts, Apollo follows Foundry’s `details.baseInstallationId` chain back to this receipt. Foundry v0.20.2 requires the active ontology release to match the installed Workshop receipt before it can prepare an upgrade. When the live resident and Workshop baseline are split, the preflight output includes both and reports `blocked`. Apply refuses before calling the Forge executable. Have the owner reconcile and independently verify the existing Workshop baseline before enabling apply. This integration preserves the existing install and uses Foundry’s upgrade path.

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
| `runtimeFile`, `runtimeSha256` | Archive-relative Forge installation archive and SHA-256 of its bytes |

The executable comes from the host configuration. The archive is passed as input after digest verification. Keep customer overlays, authentication material, and private release artifacts outside public repositories.

## Forge host executable

Apollo calls the executable with one argument, `preflight`, `apply`, `verify`, or `restore`. Each call reads one JSON object from stdin and returns a JSON object on stdout. Use host configuration for credentials and runtime paths.

The request supplies `protocol`, `target`, `digest`, and `identity` (`solutionId`, `ontologyId`, `customerId`, `owner`, `organizationId`, and the pinned `installationId`). It includes `expected` (`version`, `packageDigest`, `definitionDigest`, `implementationDigest`, `runtimeId`, `runtimeSha256`), absolute `packagePath`, `implementationPath`, `runtimePath`, `overlayPath`, and a `rollback` flag for an Apollo rollback directive. The observed `baseline` contains:

- `workshop` with `id`, `version`, `release`, `packageDigest`, `solutionConfigDigest` and `bundleDigest`.
- `resident` and `replica` with `version`, `release`, `definitionDigest`, and `runtimeId`. With a shared upstream, these contain the same observation.
- `omcp` with `endpoint`, `version`, and `release`.

Each response echoes `protocol`, `phase`, `target`, `digest`, and `identity` along with the following status and evidence.

| Phase | Status | Required behavior and evidence |
| --- | --- | --- |
| `preflight` | `ready` | Read-only check of host identity, current baseline, runtime artifact, and ability to restore. |
| `apply` | `applied` | Recheck the baseline before writes. Stage the runtime and use Foundry’s `prepare_solution_upgrade` with `{package, overlay}`, evaluate the bound Candidate Bundle, then use `activate_solution_upgrade` with `{installationId}`. Freshly bind the Forge resident and OMCP runtime/catalog copy. Return the activated `installationId` and `bundleDigest`. |
| `verify` | `verified` | Read the activated `installationId`, `bundleDigest`, and `implementationDigest` from the active installation. Verify active runtime files and the OMCP path. |
| `restore` | `restored` | Recover only writes owned by this rollout attempt, including resident and OMCP changes. Verify the original installation and live runtime. Safe to call after a partial apply or one that never wrote. |

A blocked command may exit 2 with the echoed envelope, `status: blocked`, and an uppercase machine-readable `reason`. The executable owns serialized mutation, durable recovery after process loss, compare-and-swap against the observed baseline, and digest-keyed idempotency. Apollo asks it to restore if apply fails or the post-apply evidence disagrees, then independently rereads the original Workshop receipt, resident and OMCP. The executable must support any governed compensation needed after Foundry activation. Before an actual rollout, exercise its interruption recovery for the target topology. An Apollo rollback directive for a prior signed artifact follows the same bound apply and verification path.

Apollo only returns an apply receipt after read-only Foundry resolution, the scoped active installation and visible installed Workshop views, the exact Foundry bundle gate, the Forge implementation evidence, and the resident and OMCP readbacks all agree. After a failed apply, resolve the cause and use the Hub installation resume operation to clear the digest’s circuit breaker. Retries for an already-active candidate repeat the verification without another mutation. For operator preflight or verify, invoke the dedicated VM adapter with the expected product, kind and version from the separately verified release and the digest and path of that archive. The supported signing entry point for apply is the Hub/Spoke pull flow.
