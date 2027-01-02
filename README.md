# MDN Apollo

**MDN Apollo** (`v0.11.0`) is the standalone autonomous continuous delivery control plane, Hub/Spoke pull engine, multi-product dependency constraint solver, hardened release governance engine, autonomous wave orchestrator, air-gapped sync toolkit, commercial IP protection & licensing layer, and strict-CSP Fleet Console UI for the **MDN Platform** ([MDN Foundry](https://github.com/proerror77/MDN-Foundry) + **MDN Apollo** + [MDN Agents](https://github.com/proerror77/MDN-Agents)) and downstream domain Solutions (such as [EIGOS](https://github.com/proerror77/eigos)).

## MDN Platform Architecture (3-Repo Core + Solutions)

MDN Apollo operates strictly through versioned, content-addressed JSON, HTTP, and CLI contracts ([`docs/contracts.md`](docs/contracts.md)) and never imports runtime code from other repositories:

- **MDN Foundry (`proerror77/MDN-Foundry`)** — Generic data-plane, storage, and Ontology runtime engine (`kind: engine`) plus HTTP Ontology/Solution control plane.
- **MDN Apollo (`proerror77/MDN-Apollo`)** — Enterprise autonomous continuous delivery & fleet control plane (`v0.11.0`), governing releases, recalls, rollouts, health verification, commercial licensing/sealing, and auditability across VMs, macOS hosts, Kubernetes clusters, and air-gapped sites.
- **MDN Agents (`proerror77/MDN-Agents`)** — Agent OS runtime (`kind: agent`), workflow/skill packs (`kind: agent-pack`), harness, Evals/Evolve, and proposal-only AI FDE platform.
- **Solution Repositories (e.g. `proerror77/eigos`)** — Domain Ontologies, overlays, WASM functions, external connectors, Workbench extensions, and verified VM/OCI bundles conforming to [`docs/contracts.md`](docs/contracts.md).

## Core Capabilities (`v0.11.0`)

### 1. High-Scale Hub Control Plane & Storage (`hub.mjs`, `fleet.mjs`, `pg-fleet.mjs`, `reconciler.mjs`, `auth.mjs`)
- **PostgreSQL 17 fleet storage**. A single Hub and a high-availability fleet use the same registry. Hubs share a schema, serialize audit writes with advisory locks, and elect a reconciler through a lease.
- **High-Scale Heartbeat & Soak Architecture**:
  - Steady-state `in_sync` heartbeats are decoupled from the hash-chained `fleet_events` table, eliminating global advisory-lock contention while preserving every state transition and configurable periodic audit checkpoints, alongside configurable `fleet_reports` retention pruning.
  - Persists `continuous_healthy_digest` and `continuous_healthy_since_ms` on `fleet_installations`, enabling accurate channel auto-promotion and wave soak evaluation well beyond 12.5 minutes without bounded report-history scans.
  - Rejects heartbeat `reportedAt` outside `±5 min` of Hub clock and classifies `4xx` domain validation errors separately from `500`/`503` storage failures.
- **O(1) `/metrics` & Health Endpoints**: `/metrics` and `/api/v1/overview` run in strictly O(1) time without synchronous audit-table scans, exposing incremental/cached Prometheus gauges (`apollo_audit_chain_valid`, `apollo_audit_chain_verified`, `apollo_audit_chain_checked_events`) refreshed on audit writes and explicit `GET /api/v1/audit/verify`. `/livez` provides lightweight liveness and `/readyz` verifies live storage connectivity (`SELECT 1`).
- **Multi-Principal RBAC, Streaming Artifacts & OCI Support**: Bearer token RBAC (`viewer` / `operator` / `approver` / `admin`), streaming `PUT /api/v1/artifacts/:digest`, zero-rehash verified `GET` cache, optional stateless `307` S3/OSS/CDN redirects, and signed immutable `ociImage` (`repo@sha256:...`) directives.
- **Hub HA Helm Chart**: [`deploy/chart/apollo-hub`](deploy/chart/apollo-hub) deploys multi-replica Hub Pods with PDB, non-root read-only rootfs security contexts, `/livez`/`/readyz` probes, and optional external artifact redirect or RWX persistence.

### 2. Hardened Governance, Solver & Autonomous Waves (`governance.mjs`, `solver.mjs`, `fleet-store.mjs`)
- **Server-Clamped Change Requests**: `createChangeRequest` enforces `minApprovals = Math.max(1, installation.min_approvals, input.minApprovals)` and forces `preventSelfApproval = true` whenever `require_approval` is enabled on the target installation.
- **Signed-Channel Locking**: `registerRelease` rejects any mismatch between `input.channel` and the signed `signatureEnvelope.channel` (`400`) and prevents channel escalation on upsert (`ON CONFLICT`), requiring explicit `promoteReleaseChannel` for all `dev -> rc -> release` promotion.
- **Fail-Closed Compatibility Gates**: Evaluates `compatibility` (`foundry`, `agents`, `node`, `postgres`, `apollo`) strictly against planned or reported installation component versions (never trusting `releaseMeta.foundryVersion` self-attestation) and fails closed whenever a declared constraint lacks a known or planned version.
- **Bounded Backtracking Dependency Solver**: Topologically solves upgrades across `engine`, `solution`, `agent`, `overlay`, `function`, `agent-pack`, and `bundle` products while honoring channels, skipping recalls, and detecting cycles/conflicts.
- **Autonomous waves** roll out in batches. A site failure halts the wave and restores prior targets unless an operator has since changed them. Automatic recall is on by default. A first-batch failure triggers recall only if the Hub or a failing site names the wave digest as a failed target, or a failing site reports it installed or in an open copy. A healthy fallback preserves the Hub's failure record. A first-batch SLO breach also triggers recall. Canary metrics must come from the current healthy interval.
- **Maintenance Windows & Scoped Freezes** support local time zones, windows across midnight and separate rules for `online` and `maintenance` migrations. Freezes can be time-bound and scoped to `global`, `customer:<id>`, `installation:<id>`, `product:<name>` or `channel:<name>`. A product freeze holds an overlay if it covers the site's main product or the overlay's own product. Without a catalog record the Hub uses `overlay:<customer>` as the product, so `product:overlay:acme` holds an uncatalogued overlay for `acme`.

### 3. Recall, rollback and the Spoke pull agent (`spoke.mjs`)
- **Node.js pull agent**. `spoke.mjs` makes outbound connections from customer networks. It authenticates with Ed25519 and supports dual-key rotation. Background heartbeats continue during rollout. The Spoke bounds the archive cache, suppresses repeated `noop` messages unless verbose, strips `x-apollo-*` headers on redirects and drains on `SIGTERM` or `SIGINT`.
- **Recalls and revoked publisher keys** apply to every installed digest in the latest signed report. For the main release, the Hub first checks an explicit target for the same product with a higher SemVer version. If all normal gates pass, the Hub orders the update or its dependency plan. Otherwise it orders a rollback to a verified fallback. Without a fallback it quarantines and pauses the site. To leave quarantine, set a permitted newer target, then `resume` the installation. Confirm the next signed report shows the new digest and healthy status.
- For a component, entity or independent overlay, the Hub sends any permitted update first. When the site would otherwise be in sync, the Hub reports `component_recalled` and each poll returns `recalled` with the affected product and digest. A health problem takes priority. MDN-Agents waits for `in_sync` to confirm an Evolve candidate. A secondary recall holds back this confirmation while delivery can continue. The Spoke leaves the main receipt in place. The Hub does not pause the site or automatically roll back a secondary product. Set a permitted replacement target and confirm the next signed report shows its digest.
- If a recalled component appears in a plan, the solver must replace it. It can update the main solution and that component together. Without an eligible replacement, the main update can be blocked. Check the product, version and digest in the reason. An overlay reported only in `overlayDigest` is outside the component plan. The main update can proceed and the Hub reports the overlay recall on the next poll.
- **Entity settings** — An automatic or Hub-ordered rollback restores only the previous release binary or archive. The Hub tracks settings per entity, so rollback leaves `configOverrides`, `config.json` and secrets unchanged. If you change settings with a release, you must explicitly restore each affected entity's previous settings when you roll back.
- **Rollback Verification, Cache Integrity & Irreversible Migration Guard**:
  - Re-verifies cached rollback archive SHA-256 before passing to the adapter (refuses corrupted cache entries).
  - Refuses automatic binary rollback for steps marked `reversible: false` once `apply` has executed, reporting `irreversible_migration_blocked` for manual/forward remediation.
  - The Node Spoke runs configured probes after a full rollback when no copies remain open. A failed probe reports `unhealthy` and `rollback_probe_failed` without advancing `lastVerifiedAt`.
- **Retry Circuit-Breaker** — The Hub and the Spoke receipt each hold one `failedTargetDigest` per site. A failed download can pause the site but can only refuse the main target.
- **Pinned Spoke Container**: [`deploy/Dockerfile.spoke`](deploy/Dockerfile.spoke) runs `spoke.mjs` through `/usr/local/bin/apollo-spoke` on `node:22.22.3-bookworm-slim` and SHA-256-verified `kubectl` (`v1.32.2`) / `helm` (`v3.17.1`) when `INSTALL_K8S_TOOLS=true`.

### 4. First-Class Native Adapters & macOS `launchd` Support (`adapters/`, `kubernetes/`)
- **Native `mdn-foundry` Engine Adapter (`kind: engine`)**: [`adapters/foundry/mdn-foundry-rollout.mjs`](adapters/foundry/mdn-foundry-rollout.mjs) (with shared [`adapters/foundry-descriptor.mjs`](adapters/foundry-descriptor.mjs), also routed via [`adapters/vm/mdn-rollout`](adapters/vm/mdn-rollout)) supports `mdn-foundry-engine-<version>.tgz` + `manifest.json` (including `package/` unwrap) and pre-built directories, declarative multi-instance host topologies (e.g. `MDNCompany :4780`, `PersonalLife :4781`, `mdn-mcp :4782`, `indexer`/`worker`/`gateway`/`mcp`/`engine` roles), atomic staging, `MDN_FOUNDRY_ENGINE_DIR` env backup & atomic swap, guarded migrations, ordered restarts, live `/health` readback, and automatic in-adapter rollback.
- **Native Foundry Ontology / Solution / Overlay / Function Adapter (`kind: solution | overlay | function`)**: [`adapters/foundry/mdn-ontology-rollout.mjs`](adapters/foundry/mdn-ontology-rollout.mjs) drives Foundry's HTTP control plane (`/ontology/services/install_solution`, `evaluate_bundle_gate`, `activate_candidate_bundle`, `apply_component`, `publish_ontology`) with preflight checks, idempotency, and live `/health` + `installed_solution_views` / `applied_components` telemetry readback.
- **Portable macOS Darwin `launchd` Helper**: [`adapters/launchd/launchd-helper.mjs`](adapters/launchd/launchd-helper.mjs) implements zero-dependency `launchctl bootstrap`, `kickstart -k`, `bootout`, `print` PID/exit verification, streaming SHA-256, POSIX `rename(2)` atomic symlink swap, and atomic env backup/update/restore — usable by both `mdn-foundry` and `mdn-agents` on macOS without GNU-only `mv -T`, `sha256sum`, or `/proc`.
- **Native `mdn-agents` & `agent-pack` Adapters + EIGOS Recovery**: [`adapters/agents-descriptor.mjs`](adapters/agents-descriptor.mjs), [`adapters/vm/mdn-rollout`](adapters/vm/mdn-rollout), and [`kubernetes/mdn-kubernetes`](kubernetes/mdn-kubernetes) support real `MDN-Agents` (`kind: agent`, pinned `MDN_OCI_IMAGE`) and zero-downtime `agent-pack` hot-apply (`kind: agent-pack`), plus EIGOS failure-path recovery (`$base/current` revert + unit restart on VM; saved replica preservation & restoration on failed K8s maintenance migration Jobs).

### 5. Fleet Console Web UI, Supply-Chain Security & Air-Gap Sync (`ui/`, `signing.mjs`, `observability.mjs`, `airgap.mjs`)
- **Strict-CSP Fleet Console UI (`/console/`)**: Zero inline scripts and zero `innerHTML`, live Hub version badge from `/health`, full installation telemetry (`blockedReason`, `components`, `ociImage`, `continuousHealthySince`, `rollbackStatus`, `healthChecks`, `failedTargetDigest`), and RBAC-aware operator actions (Logout, Pause/Resume, Approve/Reject CR, Halt & Restore wave, on-demand Audit Chain verification).
- **Publisher Keyring, DNS-Pinned Webhooks & Tamper-Evident Audit Log**: Ed25519 key rotation & instant revocation, HMAC-SHA256 signed outbound webhooks with socket-level DNS-pinned SSRF protection blocking private/metadata/CGNAT/IPv4-mapped IPv6 targets, SHA-256 hash-chained `fleet_events`, and JSON/NDJSON compliance export.
- **Air-Gapped Offline Sync (`airgap.mjs`)**: Supports PostgreSQL 17 (`--database-url` / `--pg-schema`) exports, forwards `MDN_MIGRATION_MODE`, `MDN_PRODUCT_NAME`, `MDN_PRODUCT_KIND`, and `MDN_OCI_IMAGE` to local adapters, verifies publisher signatures + SHA-256 offline, executes configured live health probes (`--probes-file` / `--health-url`), and produces signed `mdn-fleet-report-v1` receipts for sneakernet Hub ingestion.

### 6. Commercial Distribution & IP Protection (Layer 3) (`license.mjs`, `bundle-crypto.mjs`, `bin/apollo-license.mjs`, `bin/apollo-seal.mjs`, `scripts/pack-release.mjs`)
- **Offline Ed25519 Commercial Licensing (`mdn-license-v1`)**: Zero-dependency (`node:crypto`) canonical-JSON customer licenses with fail-closed verification (schema -> Ed25519 signature & multi-key rotation/revocation -> scope expectations -> strict/advisory/unbound host `machineFingerprint` or `clusterUid` binding -> validity window & grace period), read-only degradation signaling (`full` / `grace_warning` / `read_only` / `deny`), feature and numeric quota entitlement evaluation (`evaluateEntitlement`), and the `apollo-license` CLI (`keygen`, `fingerprint`, `issue`, `verify`, `inspect`).
- **Per-Customer Envelope-Encrypted Release Bundles (`mdn-sealed-bundle-v1`)**: Binary container (`MDNSB1\x00\x01`) with AES-256-GCM authenticated encryption bound to canonical customer/tenant/product/version/`plaintextSha256` AAD, X25519 ephemeral-static ECDH + HKDF-SHA256 + AES-256-GCM DEK wrapping (or explicit KEK for air-gapped KMS/vaults) with explicit key-material zeroization, Ed25519 encrypt-then-sign publisher attestation verified before any unwrap or decryption, strict zero-disk-write in-memory unsealing (`unsealBundleToBuffer`), and the `apollo-seal` CLI (`keygen`, `seal`, `verify`, `unseal`).
- **Commercial packaging**. `npm run pack:commercial` excludes tests, declarations, source maps and development docs. The post-pack audit checks the archive. Use `--seal` or `--seal-only` for per-customer sealing. See [commercial protection](docs/commercial-protection.md).

## Palantir Apollo Alignment

- [Apollo Core Overview](https://www.palantir.com/docs/apollo/core/overview)
- [Apollo Products & Dependencies](https://www.palantir.com/docs/apollo/core/product-dependencies)
- [Apollo Release Channels](https://www.palantir.com/docs/apollo/release-management/release-channels)
- [Apollo Recalls](https://www.palantir.com/docs/apollo/release-management/recalls)
- [Apollo Change Requests & Maintenance Windows](https://www.palantir.com/docs/apollo/change-management/change-requests)

## Quickstart

### Start one Hub with one PostgreSQL 17 container

Run these commands in the repository root with Docker, Node.js 22.13+ and npm.
Keep the generated PostgreSQL password for reuse with this volume.

```sh
npm ci
export POSTGRES_PASSWORD="$(node -p "require('node:crypto').randomBytes(24).toString('hex')")"
export APOLLO_OPERATOR_TOKEN="$(node -p "require('node:crypto').randomBytes(32).toString('hex')")"
docker run -d --name apollo-postgres -p 127.0.0.1:55432:5432 \
  -v apollo-data:/var/lib/postgresql/data -e POSTGRES_PASSWORD -e POSTGRES_DB=apollo postgres:17
until docker exec apollo-postgres pg_isready -h 127.0.0.1 -U postgres -d apollo; do sleep 1; done
export APOLLO_DATABASE_URL="postgres://postgres:${POSTGRES_PASSWORD}@127.0.0.1:55432/apollo"
node hub.mjs --host=127.0.0.1 --port=8090 --artifacts="$PWD/artifacts"
```

Open [Fleet Console](http://127.0.0.1:8090/console/) and use the operator token.
The Hub creates the `apollo` schema on first start. To share a different schema,
set `APOLLO_PG_SCHEMA` consistently across Hubs, fleet commands and exports.
For production use a dedicated PostgreSQL role and managed credentials.

All `fleet.mjs` commands accept `--database-url` and `--pg-schema` or the same
environment variables as the Hub. For example, run `node fleet.mjs status` in
a shell with those variables. The optional `deploy.mjs` fleet gate uses
`fleet.databaseUrl` or `APOLLO_DATABASE_URL`. The example configuration
expects the environment variable.

### Upgrade a fleet

PostgreSQL fleets can upgrade in place. Back up the fleet schema first.
Upgrade the Hub before the Spokes. When an add-on is the installation target,
the Hub checks that product in the signed component report. Older Hubs compare
the target with the main archive and can repeatedly send the same update.
At startup the Hub adds three nullable columns for the add-on's healthy interval
and the ID of the last report it processed. The main release keeps its own interval and
metrics. An older Hub ignores the new columns. If it accepts a report during
a rollback, the add-on starts a fresh interval on the next upgrade.

Apollo 0.11.0 rejects old SQLite fleet settings, including mixed configurations.
If you use `deploy.mjs`, **settle interrupted deployments before editing any
controller configuration**. The journal records a hash of the exact file bytes.
Even a formatting change prevents verification and recovery of an old plan.

1. Pause new rollouts. With the old build, original configuration and old fleet,
   run `node deploy.mjs history CONFIG` for each controller. If you already edited
   the file, restore the old build and the original file first.
2. Settle every row in `applying`, `uncertain` or `verifying`. Use
   `node deploy.mjs verify CONFIG PLAN_ID` to verify the attempted deployment or
   `node deploy.mjs recover CONFIG PLAN_ID` to reconcile the prior state. Recovery
   may reapply an archive. An add-on's own product freeze holds a new
   deployment but allows recovery. A main product freeze still holds
   recovery. Keep the old fleet authoritative until this is done.
3. Run `history` again. Stop if any of those rows remain open. **Before editing
   the configuration**, compare the latest verified digest of each stage with
   its predecessor. If you need `status` immediately for every stage, use the
   old controller to promote all stages to the same archive first. Recheck
   `history` and settle any interrupted work before proceeding.
4. Stop all writers and take the final backup of the fleet, controller journal
   and configuration. Preserve the verified archives and their digests.

For a Hub without controllers, stop all fleet writers and take a final backup
before migration.
[v0.10.0](https://github.com/proerror77/MDN-Apollo/tree/v0.10.0) is the last
tag with `scripts/migrate-sqlite-to-pg.mjs`. For a fleet that ran newer
development builds, the tagged script omits later tables such as secrets and
platform acceptances. Use the [last pre-removal checkout](https://github.com/proerror77/MDN-Apollo/tree/14ad526cc9ee110b61e4e5193a89f5df9a2e3d4b)
with its matching migration script. Verify counts, desired states and the audit
chain in a fresh PostgreSQL schema before switching writers. Remove the old
fleet settings only after verification. Keep the source backup for rollback.

After changing the file, **restore status before recreating pending plans**.
The old verified rows remain in `history`.

1. Start with dev. For staging and production, this procedure works only if
   the previous stage's latest verified archive has the same digest. All normal
   rollout gates still apply. Run `node deploy.mjs plan CONFIG STAGE ARCHIVE SHA256`
   for the stage's last verified archive, then `node deploy.mjs apply CONFIG NEW_PLAN_ID`.
   With the digest unchanged, the adapter verifies without a deployment write.
   Confirm with `node deploy.mjs status CONFIG STAGE`.
2. If a stage is behind, defer its status check. For example, if dev has B
   and staging still has A, the controller rejects a new staging plan for A.
   Use `node deploy.mjs history CONFIG` to see staging's last verified digest
   until the next successful promotion of B restores staging's `status`.
3. Now recreate the pending plans you still need, in promotion order. Each
   status restoration records a new verified row, so plans made before that
   restoration become stale.

A target needs no database server. Leave its local SQLite files in place.
The top-level `config.database` holds deployment history, locks, infrastructure
lifecycle state and bindings. The Spoke locks prepared recovery through
`<receipt>.prepared-recovery.sqlite`. None of these files contains the fleet.

### Run the Spoke

Use Node.js 22.13 or newer and the complete release directory. Keep the
adapter and its tools installed. The image includes Node.js and uses the
same arguments through `/usr/local/bin/apollo-spoke`.

```sh
node spoke.mjs --config=/etc/mdn-apollo/spoke.json --once
node spoke.mjs --config=/etc/mdn-apollo/spoke.json --daemon
```

The Node Spoke now validates `maintenanceWindow` at startup with the Hub's
recurring schedule rules. Replace absolute start and end dates before upgrading.
For example, this window allows maintenance every Sunday from 01:00 to 02:00 UTC.

```json
{
  "maintenanceWindow": {
    "daysOfWeek": [0], "startHour": 1, "durationMinutes": 60, "timezone": "UTC"
  }
}
```

### Stopping and restarting the Node Spoke

Send SIGTERM or SIGINT to stop polling. The Node Spoke gives the current
tick 10 seconds by default. Allow time after `shutdownGraceMs` for the
adapter group to stop, including two seconds between SIGTERM and SIGKILL.
Keep the total below the service manager's deadline (20 seconds for launchd
by default).

**Upgrade the Hub first.** Older Spokes can still report without an open
list. After an interruption, a new Spoke with an older Hub can wait at
`unknown` because the Hub cannot see which copies need repair.

Keep the receipt and archive cache across restarts. With a receipt file,
the Spoke records each product or entity before calling the adapter.
A copy is open if the result of that call is unknown. Look for it in
`rolloutProgress.open` in the receipt and
`healthChecks._rolloutInProgress.open` on the Hub.

While a copy is open, ordinary polling reports `unknown`, skips probes
and leaves `lastVerifiedAt` unchanged. Failures and recovery holds can
still report their own status and reason. `--unlock-prepared` runs its
required probes even with an open copy.

The Hub checks the main plan first, then the overlay and entity targets.
The solver checks updates against one recorded version per product.
An entity at a different version is outside that check, open or closed.
The open list does not change which versions the solver selects.

The Hub can repeat the selected main release even after an irreversible
attempt. It can also repeat a needed dependency if the plan keeps its
recorded release and the attempt was reversible. A repeat requires the
recorded `archiveDigest` and a catalog release on an allowed channel with
no recall. If the solver receives `dependencies` in the product record,
they must match the catalog exactly. If the field is absent, the solver
uses the catalog.

A product order reaches the sole registered entity if there is one.
Otherwise it reaches all registered or reported entities of the product,
or the product itself if there are none. A freeze on any registered
copy's channel holds the order. Each copy's target digest must match
the last step for that product. An order for one entity must match the
site's main and overlay targets for its product and satisfy their
dependency ranges. When comparing targets, the Hub ignores recalled
releases and releases signed by revoked keys. If targets conflict,
remove the entity target or use a separate installation for that copy.

The Hub checks the main release and its plan first, then the overlay,
then individual entities. For an entity order, only a product freeze on
that entity's product applies. The Hub checks every pending entity
before it answers. A refused archive holds related orders along the
dependency chain in both directions, regardless of entity ID order.
A refused settings change holds no other entity.

A poll gets the first order that can run or, if none can, the first
gate refusal. A keepalive gets the decision for the active order.
With an older Spoke that sends only a digest, pending copies with that
digest wait together. If that order is gone, an archive refusal can
still stop the download before the first adapter call.

The Hub lists every held entity in `refusedEntities`, including in
keepalive replies. Upgrade the Spoke to cancel pending offline settings for
those entities while keeping other grants and repairs of applied settings.

For a repeat, every copy reached must be open, have no target of its
own and match the product's recorded release. An entity with a version
needs its own `archiveDigest`. A settings-only record can still inherit
the product digest. If a repeat fails these checks, the ordinary plan
runs and the copy waits for an operator. The Hub can still order a
separate entity target. A report alone grants no download rights.

The main release, installed products and planned steps need their direct
and indirect dependencies. An open product that passes the copy checks
above requests no repairs if nothing needs it. If it fails those checks,
the solver counts it as installed and can still repair its dependencies.

A pause, freeze, maintenance window, missing approval, license restriction
or missing main target can hold a repair. For a recalled target, select
another release or lift the recall. The usual recall fallback can still
run if both main releases are recalled. A `noop` never starts an adapter.
While a copy is open, offline work requires an eligible cached order or
local bundle covering an open copy. Otherwise the Spoke can defer work
with `interrupted_rollout`. Without offline autonomy an unreachable Hub
makes `--once` exit with status 1.

To settle a waiting copy, select a release whose plan has a step for the
product, set a target for the entity or overlay, or repair it by hand.
Register a removed entity again before setting its target. Check the
migration before selecting an older release. An explicit selection can
replace a completed irreversible step.

For manual repair, stop the Spoke and check migration limits. Repair
the open copies. Verify that every installed version matches the receipt
before removing `rolloutProgress`. Restart the Spoke. Without probes the
site can stay `unknown` until the next order.

Verified prepared recovery closes only the product it installed. If the
Hub reports `prepared_unlock_awaiting_healthy_tick` because another copy
is open, repair that copy by hand.

With automatic pause enabled, a failed download pauses the site even
if the target has changed. Once `resume` clears a refusal, the Hub ignores
failures for that target from an earlier resume generation.

Only the main target can be refused. The report must name its exact
digest or lack a usable digest. When a copy is open, a signed failure
naming the main target can block it even if the receipt already records
it. Overlay and entity downloads retry on the next permitted tick.
A download failure naming another release does not fail the wave.

Automatic rollback can try the same version again after a failed repair.
Fix the cause and run `resume` to retry a refused target. A site holds
one refused digest. A later failure of a different order can replace it
and let the earlier repair run again.

Before returning to an older Spoke, confirm **both** that the site is
healthy and that the receipt has no `rolloutProgress`. A missing field
alone does not establish that the installation is healthy.

### Move from the Rust Spoke

1. Save the old binary or image for rollback. Wait for the active rollout or
   recovery to finish and stop the old Spoke. Never run both on the same installation.
2. Preserve the installation ID, keys, receipt, `<receipt>.prepared-recovery.sqlite`,
   recovery audits, cached desired state and archives. Keep the same paths,
   ownership, permissions and volume mounts.
3. If offline mode used the default cache, set `desiredStateCacheFile` to the
   existing `<receipt>.desired-state-cache.json` before switching. Node defaults
   to `<receipt>.desired-cache.json` and never searches for the old name.
   Unset a blank `APOLLO_PUBLISHER_PUBLIC_KEYS` or supply the intended keys.
   An empty keyring now stops startup. With revocations, change
   `{"<id>":"<pem>","revokedKeyIds":[...]}` to
   `{"keys":{"<id>":"<pem>"},"revokedKeyIds":[...]}` before starting.
   Check the file for `"daemon": false`. It overrides the image default
   `APOLLO_DAEMON=true`, so the container exits after one poll. Remove the
   setting or change it to `true` for continuous operation.
   Top-level `metricsTimeoutMs` now takes priority over the timeout in
   `healthProbes`. Remove conflicting values and verify the signed metrics.
   With `maxCachedArchives: 0`, Node keeps five archives. Set it to `2`
   to retain the old limit.
4. For a proxy, use Node 22.21.0 or later in the 22.x line, or Node 24.5.0
   or newer. The launcher sets `NODE_USE_ENV_PROXY=1` unless already set.
   For direct `node spoke.mjs` runs, set it before starting Node. Include
   local probe destinations in `NO_PROXY`. For an `http://` Hub, check that the
   proxy permits `CONNECT` to its port. Some allow only port 443.
5. Run the Node Spoke with `--once` and the same configuration while the Hub
   is reachable. The first Hub reply refreshes the old cache. Until then,
   the Node Spoke can only repair settings whose digest the receipt records
   as applied. Before relying on offline work, read the desired-state file
   and confirm its installation ID, fresh `cachedAt` and `lastDirectiveAction`
   against the Hub reply. A failed write logs the path and the online tick
   continues.
   Check the signed report, actual digest and health in the Hub.
   Respect any existing hold. Start the daemon only after verifying the result.
6. To roll back, finish any rollout or recovery, confirm the site is healthy
   and stop Node. Check that the receipt has no `rolloutProgress` field.
   Before starting the old image, make each new sealed archive available
   under its old name. Set
   `APOLLO_ARCHIVE_CACHE` to the cache directory and `digest` to the archive
   SHA-256. Run this for each sealed digest while both Spokes are stopped.

   ```sh
   ln "$APOLLO_ARCHIVE_CACHE/$digest.mdn-sealed" "$APOLLO_ARCHIVE_CACHE/$digest.tar.gz"
   ```

   The hard link keeps the encrypted bytes and permissions. If the old name
   exists, compare both files with `cmp` and stop if they differ. Never
   replace a different archive.

   The old program can treat a delivery retained in the new cache as
   permission to install it after the Hub has withdrawn it. Start the saved
   binary or image with `--offline-reconcile=false` and set
   `desiredStateCacheFile` explicitly so a live reply can refresh it.
   Keep offline work disabled until the Hub has answered, the cache is
   newly written and readable, and its delivery matches the current Hub
   decision. Check the signed report, installed digest and health. Only then
   remove the flag to resume offline work.

The launcher accepts `--decryption-kek`, `APOLLO_DECRYPTION_PRIVATE_KEY_PEM`,
`APOLLO_PUBLISHER_PUBLIC_KEYS` and `APOLLO_SPOKE_KEY_ID`. Prefer protected
configuration or key files to command-line secrets. See the [Spoke configuration
rules](docs/contracts.md#spoke-settings).

### Native `mdn-foundry` Engine & Ontology Rollouts (Linux `systemd` or macOS `launchd`)

The Node Spoke keeps the main archive separate from installed components.
A step for the main solution or `mdn-foundry` can update the receipt pins used
by Foundry probes. Each field follows the latest adapter readback, including
during rollback. An engine step preserves omitted pins. A new solution clears
an omitted definition or implementation digest. Other components keep their
own versions and digests without changing the Foundry pins.

```sh
# Engine rollout (kind: engine) against a declarative multi-instance host config:
node adapters/foundry/mdn-foundry-rollout.mjs apply local-mac "$ARCHIVE_SHA256" /path/to/mdn-foundry-engine.tgz online --config /etc/mdn-foundry/topology.json

# Ontology / Solution / Overlay / Function rollout (kind: solution|overlay|function) via Foundry HTTP control plane:
node adapters/foundry/mdn-ontology-rollout.mjs apply local-mac "$ARCHIVE_SHA256" /path/to/solution-pack.tgz online solution --config /etc/mdn-foundry/topology.json
```

### Air-gapped transfer

Before writing any files, `airgap.mjs export` checks every step of a solved
or explicit plan for freezes, maintenance windows and approvals. Both
single-archive and plan exports check the site's platform baseline for
the main release. An overlay on its own needs no baseline check.

The gate and signed bundle use `maintenance` if either the explicit step
or the catalog release requires it, including the release kind's default.
Without a catalog record, the explicit mode wins, then the kind's default.
For `minFromVersion`, the gate uses the preceding step for that product,
then the running version for the main product, then the retained component
version and finally the step's `fromVersion`.

Use `airgap.mjs apply` to install a signed bundle while the Hub is unavailable.
During automatic offline reconciliation, the Node Spoke gives the cached Hub
target priority, even when it is already installed. A local bundle is a fallback
only when there is no cached target. A recall keeps the installation quarantined.
If the target offers both an archive and an immutable OCI image, the Spoke
checks the local archive first. It uses the image only when the archive is
absent. A corrupt archive stops the rollout.

For a new offline installation, the last Hub reply must request that rollout.
Any later reply cancels permission for both the version and its pending settings.
If the Hub closes a maintenance window before the first adapter starts, the
Spoke waits for fresh permission even after the local window reopens.
It can still repair an installed release from its signed delivery details
unless the Hub recalls it or blocks that version. A block for the next
version leaves repair of the installed release available.
After an upgrade, the Spoke needs one fresh Hub reply to restore full
offline installation and repair because older caches may omit which product
a block or setting belongs to.

Once the first adapter starts, a closed window, a freeze or another
`blocked` reply lets the full plan finish. Mentioning a recall in a pause
or freeze reason does not trigger rollback. A dependency can be incompatible
with the old application until its next step runs. A `recalled` reply for
any step stops further installs and requests rollback in reverse order.
Entity settings stay at the values requested by the Hub.
Check the reported remaining steps if rollback is disabled or incomplete.
A revoked publisher key can produce `blocked` during a rollout. The plan
then finishes and the next poll checks the installed release for recovery.

At a site with a Spoke, stop it before applying the bundle. Pass the path of
its existing receipt in `--receipt-file` so the installer can check the previous
digest. The installer writes a separate signed report and leaves the Spoke's
receipt and cache unchanged. Restart the Spoke only when the Hub is reachable
and its target is the bundled release. The Spoke applies that release once more
and updates its receipt.

```sh
# Export on the Hub side with APOLLO_DATABASE_URL set.
node airgap.mjs export \
  --installation-id=cust-airgap --archive=/registry/eigos.tar.gz --digest="$SHA256" \
  --output=/mnt/transfer/bundle --sign-key=/etc/apollo/publisher.priv.pem

# Apply at the disconnected site with the Spoke stopped.
node airgap.mjs apply --bundle=/mnt/transfer/bundle --installation-id=cust-airgap \
  --receipt-file=/var/lib/mdn-apollo/receipt.json \
  --adapter=/usr/local/sbin/mdn-rollout --publisher-public-key=/etc/apollo/publisher.pub.pem \
  --spoke-sign-key=/etc/apollo/spoke.priv.pem --probes-file=/etc/mdn-apollo/probes.json \
  --receipt-out=/mnt/transfer/receipt.json

# Return the signed receipt to the same PostgreSQL fleet.
node fleet.mjs ingest-report --report=/mnt/transfer/receipt.json
```

### Commercial Licensing, Envelope Sealing & Stripped Packaging

```sh
# Issue & verify an offline Ed25519 customer license (mdn-license-v1):
node bin/apollo-license.mjs keygen --out-dir ./keys --key-id license-2026-q4
node bin/apollo-license.mjs fingerprint --verbose
node bin/apollo-license.mjs verify --license ./acme-license.json --keyring ./public-keyring.json

# Build a stripped commercial tarball (and optionally seal per customer via mdn-sealed-bundle-v1):
npm run pack:commercial
node bin/apollo-seal.mjs verify --bundle ./dist/acme-apollo-0.11.0.mdn-sealed --publisher-key ./pub-keys/pub-2026.ed25519.public.pem
```

### Verification & Release Packaging

Fleet tests require `APOLLO_TEST_DATABASE_URL` pointing to a disposable PostgreSQL 17
database with permission to create and drop schemas. Each test isolates its
fleet in a new schema. Keep this database separate from your Hub.

CI checks out the upstream MDN Agents main branch alongside Apollo and tests
signed archives through both VM and Kubernetes adapter harnesses. The test log
records the Agents commit. The image builds and smoke test run in parallel
with the integration and Kubernetes jobs. All three jobs must pass before CI
builds and verifies the release candidate in a fresh Apollo-only checkout.
For local runs, set `MDN_AGENTS_REPO` to a trusted Agents checkout. The test imports its packer.
A missing packer fails CI and any explicitly configured run. Local runs without
this variable check `../mandoforge` and skip the integration test if absent.

CI builds the Foundry commit pinned in `.github/workflows/check.yml` for the
live rollout test. To run it locally, build that checkout with `npm ci && npm run build`,
set `APOLLO_TEST_FOUNDRY_DIR` to its root and point `APOLLO_TEST_DATABASE_URL`
at a disposable PostgreSQL 17 database. Unset `EIGOS_TEST_DATABASE_URL` because
it takes precedence in this test.

```sh
MDN_AGENTS_REPO=/path/to/MDN-Agents npm test
helm lint deploy/chart/apollo-hub
npm run pack:release
npm run pack:commercial
node scripts/verify-release-packs.mjs dist/packs "$(node -p "require('./package.json').version")" "$(git rev-parse HEAD)"
```
