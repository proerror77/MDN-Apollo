# Unified Platform Baseline Manifest & Hot-Upgrade Governance (`mdn-platform-baseline-v1`)

MDN Apollo governs multi-layer MDN Platform upgrades across Apollo, shared MDN Foundry engines, Solutions (`MDNCompany`, `MondayV2`, `PersonalLife`), published Workflows, MDN Agents, and scheduled Evolve/sync jobs through a single content-addressed baseline contract.

## Capabilities

1. **Unified Version Manifest (`mdn-platform-baseline-v1`)** — Records Apollo, shared Foundry engine digest, every Solution's Ontology release / definition digest / implementation SHA-256 / `runtimeId`, MDN Agents release & Ontology dependency pins, published Workflow pins, and scheduled job release pins.
2. **Automated Dependency & Drift Check (`POST /api/v1/platform/baselines/check`, `apollo-platform check`)** — Detects engine/solution `runtimeId` mismatches, stale workflow `publishedRelease` pins, Apollo desired/actual/health drift, Agents dependency drift, schedule pin drift, blocking failed/in-flight workflow runs, index errors, missing role grants, and missing loopback compute `allowLocalHttp` forwarding before cutover.
3. **Unified Hot-Upgrade Planning & Fail-Closed Cutover (`POST /api/v1/platform/baselines/plan`, `executePlatformHotCutover`)** — Produces deterministic topologically ordered cutover phases (`P0`–`P6`) with a rollback checkpoint preserving prior binaries/engines, pending approvals, and in-flight tasks (`canceledTasksPolicy: "audit_only_no_replay"`). Automatically executes reverse rollback hooks if any post-switch verification fails.
4. **Business-Level Acceptance (`mdn-platform-acceptance-v1`, `POST /api/v1/platform/baselines/:id/acceptance`)** — Rejects health-only acceptance. Requires verified workflow release alignment, real workflow execution before/after metrics, metered model consumption & cost ledger digest, preserved approvals/no-replay/rollback invariants, and independent live service readback.

## Cutover evidence

Each phase must have a unique ID and an adapter with apply, verify and rollback
callbacks. The executor checks the complete handler map before any apply.
An optional preflight and the required verification must return true or
`{ ok: true }`. An explicit negative apply result also fails the phase.

The rollback callback must be idempotent and independently read back the
previous state before returning `{ restored: true }`. An acknowledgement alone,
a missing confirmation or an explicit negative result produces
`rollback_incomplete`. The executor attempts all earlier compensations in
reverse order even if one fails. The callback receives the original apply
result, or null when apply threw before returning. A rejected preflight does
not register a compensation for the unstarted phase. Failure before the first
apply returns `preflight_failed`.

## New acceptance records

Both registries compare the claimed coverage count with every workflow in the
registered manifest. Pins must be distinct and match the listed solution
releases. This verifies the submitted totals against that manifest. The
operator must still reconcile it with live inventory and retain independent
readbacks. Every execution must pass, with zero failures and no skips.
Metrics must be nonempty, token counts must be nonnegative integers with a
positive total, and readback service names cannot be blank. Existing receipts
remain readable without rewriting their stored evidence or digests.

## Business-gated channel promotions

Configure each governed channel transition via POST /api/v1/channel-rules.
Add a businessGate object with baselineId, baselineDigest, requiredServices
(nonempty list), scope, maxAgeSeconds (positive integer), and maxP95Ratio
(positive number). The manifest channel is the destination. A solution or
Agents pin must match the exact product, version and archive. Existing
ungoverned transitions keep their behavior. Configure every allowed path.
Omitting the policy during updates preserves it. Removing a policy requires
deleting its rule.

Add p95Ms to both realExecution metric objects and a realExecution.runs
array with one entry per execution. Each entry contains ontology, workflowId,
publishedRelease, publishedRevision (positive safe integer), generation
(positive decimal string), runId and consumerReceiptDigest (SHA-256).
Cover every published pin.
Run IDs and consumption receipt digests must each be unique. The trusted
operator must independently collect and retain the underlying evidence.
Apollo validates reported fields and bindings without fetching external
receipts.

Recording an observation and authorizing a promotion are separate.
The latest receipt recorded under this manifest wins, including regressions.
Re-registering a changed manifest clears eligibility. Legacy receipts stay
readable but cannot authorize a gated promotion by themselves. A blocked
tick reports blockedPromotions. Successful promotions audit the evidence ID
and digests. See tests/apollo-v10-promotion-gate.test.mjs for both stores.

For the same baseline ID and digest, an operator report of failed or skipped
work, incomplete pass counts, or violated invariants invalidates the current
receipt. The same applies to zero executions, fewer verified workflows or
executions than registered pins, and an explicit run list with missing or
mismatched coverage. Apollo checks each distinct ontology and workflow ID
even when a version field, metric or receipt is missing. A duplicate cannot
stand in for an omitted workflow. Repeating a workflow is allowed when all
pins are covered. A malformed version field alone rejects the report without
revoking the prior receipt. Any other valid version field that contradicts
the registered pin still revokes it. If part of an identity is missing,
Apollo rejects the report and checks which workflows its known fields could
represent. The prior receipt is revoked if a row has no compatible pin or if
the rows cannot cover all workflows with a separate row for each.
Each manifest has a single current receipt across scopes. Submit only formal
observations here and keep partial sampling outside the acceptance endpoint.
A malformed counter alone or a report for another digest does not invalidate
the current receipt. Even if a total is missing or invalid, the matched
workflow count and pass count must each cover the registered workflows.
When an explicit list includes retries, the pass count must also cover
every listed run.

The API still rejects the negative submission. The invalidation
and its audit event commit together before the error is returned. A fresh
passing receipt is required to promote again. Use latestAcceptanceId in
baseline detail or latestAcceptance in the list to identify the current
receipt. The acceptances array also includes ineligible historical records.

Each baseline ID has a persisted verification time watermark in milliseconds.
Readback times must be non-negative ISO-8601 timestamps with an explicit Z or
±HH:MM offset. New acceptance records must have a strictly later independent
readback than the watermark and cannot be future dated. Replacing and
restoring a manifest under the same ID preserves the watermark. Matching
negative reports revoke eligibility and never lower the watermark. If their
readback time is missing, invalid or in the future, Apollo uses the registry
clock. An upgrade from a store without this watermark retains all historical
receipts and requires a fresh independent readback after upgrade.
