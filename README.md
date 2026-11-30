# MDN Apollo

**MDN Apollo** is the independent continuous delivery, release channel governance, recall gate, and multi-customer fleet control plane for solutions built on [MDN Man Do Nothing Foundry](https://github.com/proerror77/MDN-Man-Do-Nothing-Foundry) (such as [EIGOS](https://github.com/proerror77/eigos)).

## Three-Repository Architecture Boundary

- **MDN Apollo (`proerror77/MDN-Apollo`)** — Operator control plane: immutable archive promotion (`deploy.mjs`), multi-customer Fleet Registry (`fleet.mjs`), release catalog & recall blocklists, release channel & compatibility gates, canary/wave planning, signed spoke telemetry (`fleet-report.mjs`), and VM/Kubernetes rollout adapters. **Zero runtime dependency on Foundry source code.**
- **MDN Foundry (`proerror77/MDN-Man-Do-Nothing-Foundry`)** — Generic data-plane & Ontology runtime engine (PostgreSQL RLS, DataFusion Query Kernel, Wasmtime Function Host, D1 Pipelines, D2 CandidateBundle activation gates, D4a Solution Installer, SDK, Workbench).
- **Solutions (e.g. `proerror77/eigos`)** — Domain Ontologies, external connectors, business Workbench extensions, and verified VM/container release bundles conforming to Apollo's [cross-repo contracts](docs/contracts.md).

## Palantir Apollo Alignment

- [Apollo Core Overview](https://www.palantir.com/docs/apollo/core/overview)
- [Apollo Products & Releases](https://www.palantir.com/docs/apollo/core/products)
- [Apollo Release Channels](https://www.palantir.com/docs/apollo/release-management/release-channels)
- [Apollo Recalls](https://www.palantir.com/docs/apollo/release-management/recalls)

## Quickstart

Requires Node.js >= 22.13.0 (uses built-in `node:sqlite` and `node:crypto`; zero third-party runtime dependencies).

### 1. Hub Fleet Registry, Release Catalog & Recalls (`fleet.mjs`)

```sh
# Register a verified solution archive in the catalog
node fleet.mjs register-release /var/lib/mdn-apollo/fleet.sqlite \
  --solution=eigos --version=0.2.0 --digest="$SHA256" \
  --channel=release --foundry-version=0.11.1 \
  --compatibility='{"foundry":">=0.11.0 <1.0.0","node":">=22.13.0"}' \
  --migration='{"mode":"maintenance","reversible":false,"minFromVersion":"0.1.0"}'

# Register isolated customer installations
node fleet.mjs register-installation /var/lib/mdn-apollo/fleet.sqlite \
  --installation-id=cust-a-prod --customer=customer-a --stage=production --channel=release \
  --solution=eigos --desired-version=0.2.0 --desired-digest="$SHA256" \
  --public-key=/etc/mdn-apollo/cust-a.pub.pem --auto-pause

# Generate & sign read-only spoke report on installation host
node fleet-report.mjs --installation-id=cust-a-prod --customer=customer-a --stage=production \
  --solution=eigos --solution-version=0.2.0 --archive-digest="$SHA256" \
  --foundry-version=0.11.1 --ontology-release="$REL" --health-status=healthy \
  --sign-key=/etc/eigos/fleet-report.key.pem > report.json

# Ingest report, inspect drift, plan canary waves, or recall a faulty archive
node fleet.mjs ingest-report /var/lib/mdn-apollo/fleet.sqlite --report=report.json
node fleet.mjs status /var/lib/mdn-apollo/fleet.sqlite
node fleet.mjs plan-wave /var/lib/mdn-apollo/fleet.sqlite --solution=eigos --digest="$SHA256" --canary-limit=1
node fleet.mjs recall-release /var/lib/mdn-apollo/fleet.sqlite --digest="$BAD_SHA" --reason="regression"
```

### 2. Single-Customer Promotion Controller (`deploy.mjs`)

```sh
node deploy.mjs plan config.json dev /registry/eigos-vm-linux-x64.tar.gz "$SHA256"
node deploy.mjs apply config.json "$PLAN_ID"
node deploy.mjs status config.json dev
node deploy.mjs events config.json "$PLAN_ID"
node deploy.mjs history config.json
```

When `config.json` includes a `fleet` section (`database`, `installations`, optional `autoPauseOnFailure`), `deploy.mjs plan` and `deploy.mjs apply` automatically enforce the Hub Fleet gate: paused installations, recalled archive digests, release-channel mismatches, and compatibility violations are blocked before any target mutation occurs.

If an interrupted rollout leaves a target `uncertain`, inspect the host and run `verify` (if healthy) or restore backups and run `recover` to reconcile against the previous verified receipt.

## Adapters

- **VM / systemd**: `adapters/vm/mdn-rollout` and `adapters/vm/mdn-ssh` (backward-compatible wrappers at `eigos-rollout` and `eigos-ssh`).
- **Kubernetes / ACK**: `kubernetes/mdn-kubernetes`, `kubernetes/Dockerfile`, and `kubernetes/chart/` (backward-compatible wrapper at `kubernetes/eigos-kubernetes`).

## Verification & Packaging

```sh
npm test
npm run pack:release
node scripts/verify-release-packs.mjs dist/packs "$(node -p "require('./package.json').version")" "$(git rev-parse HEAD)"
```
