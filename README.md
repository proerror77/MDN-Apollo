# MDN Apollo

**MDN Apollo** is the standalone autonomous continuous delivery, Hub/Spoke pull control plane, multi-product dependency solver, release governance, autonomous wave rollout, air-gapped sync, and Fleet Console UI for solutions built on [MDN Foundry](https://github.com/proerror77/MDN-Foundry) and [MDN Agents](https://github.com/proerror77/MDN-Agents) (such as [EIGOS](https://github.com/proerror77/eigos)).

## Four-Repository Architecture Boundary

- **MDN Apollo (`proerror77/MDN-Apollo`)** — Enterprise operator control plane (`v0.5.0`):
  - **PostgreSQL 17 HA Storage & SQLite Fallback** (`pg-fleet.mjs`, `fleet.mjs`, `scripts/migrate-sqlite-to-pg.mjs`) — Multi-Hub High-Availability PostgreSQL 17 backend (`--database-url` / `APOLLO_DATABASE_URL`) with transactional `pg_advisory_xact_lock` audit-chain serialization and atomic leader-election leases, plus one-shot SQLite→PostgreSQL migration and zero-dependency SQLite CLI/airgap support.
  - **Hub HTTP Control Plane & Fleet Console UI** (`hub.mjs`, `auth.mjs`, `ui/`) — Multi-principal RBAC (`viewer`/`operator`/`approver`/`admin`), Ed25519-authenticated Spoke pull/heartbeat APIs with zero-downtime dual-key rotation (`POST /api/v1/installations/:id/rotate-key`), Prometheus `/metrics`, and strict-CSP Web Console (`/console/`).
  - **Autonomous Reconciler** (`reconciler.mjs`) — Lease-fenced leader loop for wave advancement, stale-spoke detection & wave protection, CR TTL expiration, and `dev -> rc -> release` channel auto-promotion rules across single-node SQLite or multi-Hub PostgreSQL clusters.
  - **Spoke Pull Agent** (`spoke.mjs`) — Outbound-only customer-side agent supporting single (`apply`) and multi-step topological plans (`apply_plan`), `MDN_MIGRATION_MODE=online|maintenance`, live component telemetry, bounded archive cache GC (`pruneArchiveCache`), and automatic local rollback (`rollbackOnFailure`).
  - **Publisher Keyring, DNS-Pinned SSRF Guard & 100% Hash-Chained Audit Log** (`signing.mjs`, `observability.mjs`, `fleet.mjs`, `pg-fleet.mjs`) — Ed25519 key rotation & instant revocation, HMAC-SHA256 signed outbound webhooks with DNS-resolved private/metadata/CGNAT IP blocking, 100% SHA-256 hash-chained `fleet_events` (`verifyAuditChain`), and JSON/NDJSON compliance export.
  - **Fleet Registry, Release Catalog & Recalls** (`fleet.mjs`, `pg-fleet.mjs`, `fleet-report.mjs`) — Multi-customer installation tracking, Ed25519-signed `mdn-fleet-report-v1` telemetry, `dev < rc < release` channels, instant global Recall blocklists, and health auto-pause.
  - **Declarative Governance** (`governance.mjs`) — Timezone-aware Maintenance Windows (including cross-midnight wrap and `online` vs `maintenance` migration differentiation), scoped Release Freezes (`global`, `customer:<id>`, `installation:<id>`), and multi-approver Change Requests (self-approval prevention & distinct-approver enforcement).
  - **Multi-Product Dependency Constraint Solver** (`solver.mjs`, `semver.mjs`) — Topologically orders upgrades across `engine`, `solution`, `overlay`, `function` (WASM), and `bundle` (`CandidateBundle`) products while skipping recalled releases and detecting cycles/conflicts.
  - **Autonomous Canary & Wave Rollouts** (`fleet.mjs`, `pg-fleet.mjs`) — Persisted multi-batch rollout state machine (`pending -> rolling -> soaking -> completed | halted`) with configurable bake/soak duration, automatic next-batch promotion, automatic halt on unhealthy/blocked targets, and automatic canary Recall.
  - **Supply-Chain Signing & Air-Gapped Bundle Sync** (`signing.mjs`, `airgap.mjs`) — Ed25519 release attestations (`mdn-apollo-release-signature-v1`) and tamper-evident offline transfer bundles (`mdn-apollo-airgap-v1`) with sneakernet signed receipts.
  - **Push Rollout Controller, Site Adapters & Deploy Templates** (`deploy.mjs`, `adapters/vm/mdn-rollout`, `adapters/vm/mdn-ssh`, `kubernetes/mdn-kubernetes` with `MDN_MIGRATION_MODE=online|maintenance`, `deploy/*.service`, `deploy/Dockerfile.*`, plus `eigos-*` compatibility wrappers).
- **MDN Foundry (`proerror77/MDN-Foundry`)** — Generic data-plane & Ontology runtime engine.
- **MDN Agents (`proerror77/MDN-Agents`)** — Agent OS runtime, harness, Evals/Evolve, and proposal-only AI FDE platform.
- **Solutions (e.g. `proerror77/eigos`)** — Domain Ontologies, external connectors, business Workbench extensions, and verified VM/container bundles conforming to [`docs/contracts.md`](docs/contracts.md).

## Palantir Apollo Alignment

- [Apollo Core Overview](https://www.palantir.com/docs/apollo/core/overview)
- [Apollo Products & Dependencies](https://www.palantir.com/docs/apollo/core/product-dependencies)
- [Apollo Release Channels](https://www.palantir.com/docs/apollo/release-management/release-channels)
- [Apollo Recalls](https://www.palantir.com/docs/apollo/release-management/recalls)
- [Apollo Change Requests & Maintenance Windows](https://www.palantir.com/docs/apollo/change-management/change-requests)

## Quickstart

### Start Apollo Hub & Fleet Console UI (PostgreSQL HA or SQLite)

```sh
export APOLLO_OPERATOR_TOKEN="<min-16-char-secret>"
# Production HA (multi-Hub sharing PostgreSQL 17):
node hub.mjs --database-url="postgres://apollo:secret@127.0.0.1:5432/apollo" --pg-schema=apollo --artifacts=/var/lib/mdn-apollo/artifacts --host=0.0.0.0 --port=8090
# Single-host / dev SQLite:
node hub.mjs --db=/var/lib/mdn-apollo/fleet.sqlite --artifacts=/var/lib/mdn-apollo/artifacts --host=127.0.0.1 --port=8090
# Migrate an existing SQLite registry to PostgreSQL:
node scripts/migrate-sqlite-to-pg.mjs /var/lib/mdn-apollo/fleet.sqlite "postgres://apollo:secret@127.0.0.1:5432/apollo" apollo
# Open http://127.0.0.1:8090/console/
```

### Run Spoke Pull Agent (Customer VPC / NAT)

```sh
node spoke.mjs --config=/etc/mdn-apollo/spoke.json          # single reconciliation pass
node spoke.mjs --config=/etc/mdn-apollo/spoke.json --daemon # continuous pull loop
```

### Air-Gapped / Disconnected Transfer

```sh
node airgap.mjs export --fleet-db=/var/lib/mdn-apollo/fleet.sqlite --installation-id=cust-airgap \
  --archive=/registry/eigos.tar.gz --digest="$SHA256" --output=/mnt/transfer/bundle --sign-key=/etc/apollo/publisher.priv.pem

# On disconnected target host:
node airgap.mjs apply --bundle=/mnt/transfer/bundle --installation-id=cust-airgap \
  --adapter=/usr/local/sbin/mdn-rollout --publisher-public-key=/etc/apollo/publisher.pub.pem \
  --spoke-sign-key=/etc/apollo/spoke.priv.pem --receipt-out=/mnt/transfer/receipt.json

# Back on Hub:
node fleet.mjs ingest-report /var/lib/mdn-apollo/fleet.sqlite --report=/mnt/transfer/receipt.json
```

### Verification & Packaging

```sh
npm test
npm run pack:release
node scripts/verify-release-packs.mjs dist/packs "$(node -p "require('./package.json').version")" "$(git rev-parse HEAD)"
```
