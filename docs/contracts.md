# MDN Apollo Cross-Repository Contracts

MDN Apollo operates strictly through versioned, content-addressed JSON and CLI contracts. It never imports runtime code from `MDN-Man-Do-Nothing-Foundry` or any Solution repository.

---

## 1. Release Bundle Manifest (`release.json`)

Produced by a Solution packager (e.g., EIGOS `scripts/package-vm.mjs`) inside an immutable tar.gz archive identified by its outer archive SHA-256.

```json
{
  "format": "eigos-vm-v1",
  "solution": "eigos",
  "solutionVersion": "0.2.0",
  "foundry": { "version": "0.11.1", "source": "<40-hex>", "artifacts": {} },
  "source": "<40-hex>",
  "platform": "linux-x64",
  "native": { "kernel": { "sha256": "...", "protocol": 2 }, "function-host": { "sha256": "...", "protocol": 2, "world": "..." } },
  "engine": "<tree-digest>",
  "solutionDigest": "<tree-digest>",
  "ontology": { "id": "Eigos", "version": "...", "digest": "..." },
  "compatibility": {
    "foundry": ">=0.11.0 <1.0.0",
    "node": ">=22.13.0",
    "postgres": ">=17.0.0",
    "apollo": ">=0.1.0 <1.0.0"
  },
  "migration": {
    "mode": "maintenance",
    "reversible": false,
    "minFromVersion": "0.1.0"
  }
}
```

- `compatibility` (optional, recommended): semver range constraints checked by `FleetRegistry.checkGate` and `planWave`.
- `migration` (optional, recommended): `mode` (`"online"` | `"maintenance"`), `reversible` (boolean), and optional `minFromVersion` semver lower bound.

---

## 2. Signed Spoke Telemetry (`mdn-fleet-report-v1`)

Generated read-only on each customer installation by `fleet-report.mjs` and signed with the installation's Ed25519 private key over deterministic recursive-key-sorted canonical JSON (`reportPayload`).

- Required top-level fields: `format: "mdn-fleet-report-v1"`, `installationId`, `customer`, `stage`, `reportedAt` (ISO-8601), `actual`, `health`, `blockedReason` (`string | null`), optional `signature: { algorithm: "ed25519", keyId, value }`.
- `actual`: `{ solution, solutionVersion, archiveDigest, foundryVersion, ontologyRelease, pipelineDigests, projectionFingerprint }`.
- `health`: `{ status: "healthy" | "degraded" | "unhealthy" | "unknown", lastVerifiedAt, checks }`.
- Monotonicity: `FleetRegistry.ingestReport` rejects reports with `reportedAt` earlier than the latest accepted report for the same `installationId`, and treats identical `(reportedAt, reportDigest)` submissions as idempotent duplicates.

---

## 3. Site Rollout Adapter CLI Contract

Adapters (`adapters/vm/mdn-ssh`, `kubernetes/mdn-kubernetes`, or custom site executables) are invoked by `deploy.mjs` as:

```sh
<adapter> <apply|verify> <target> <archive-sha256> <archive-path>
```

- **stdout**: Reserved exclusively for a single JSON receipt object:
  ```json
  {
    "target": "<target>",
    "digest": "<64-hex-archive-sha256>",
    "installation": {
      "instance": "<installation-uuid>",
      "storage": "<db-identity>",
      "release": "<active-ontology-release>",
      "projection": "<projection-id>",
      "bindings": "<bindings-digest>",
      "runtime": "<runtime-digest>"
    }
  }
  ```
- **stderr**: All human/operator diagnostics. Secrets must never appear in stdout or stderr.
- **Atomicity & Fencing**: `apply` must verify archive SHA-256 on the target, serialize mutations with an exclusive lock, run site hooks (`before-upgrade`, `backup`, `health-check`), and fail non-zero without emitting a receipt if any check fails.

---

## 4. Release Channels, Recall & Gate Enforcement

- **Channels**: Ordered promotion tiers `dev (0) < rc (1) < release (2)`. An archive registered on a lower channel cannot be promoted to an installation subscribed to a higher channel.
- **Recalls**: `recall-release --digest=<sha256> --reason=...` immediately blocks `set-desired`, `check-gate`, `plan-wave`, and `deploy.mjs plan/apply` across all customers and stages, and marks any installation currently running that digest as `drift: "recalled"`.
- **Health Auto-Pause**: Installations registered with `--auto-pause` automatically enter `paused` state when ingesting an `unhealthy` or `blockedReason` report, isolating blast radius to that installation only.
