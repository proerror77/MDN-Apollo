# A01 · Apollo Spoke migration baseline

## Versions and scope

The comparison starts at Apollo 0.10.0, eac207b (#24). The planning
snapshot was c2f178a. A read-only observation on 2026-12-20 identified
Node Hub and Node Spoke processes using a release labelled c2f178a,
version 0.10.0. SHA-256 of the entry files matched eac207b.

| Entry | Observed SHA-256 |
| --- | --- |
| hub.mjs | `f51a087b0bc2cad829899e1116d7e2804f560ceaf6c81d468d584334184bdcac` |
| spoke.mjs | `32606c2ec8cbf28bdfb77300c00684f6e8643c9d1e8bd78ad114be695ab6dd83` |

This identifies two on-disk entries only. The installed bundle, dependencies,
fleet distribution and actual traffic mix require separate evidence. In
particular, #24 changed platform cutover and acceptance checks in imported
modules. Do not infer that the observed installation includes those changes.

## Compatibility matrix

“A01” marks an executable check in [the contract suite](../tests/apollo-a01-contracts.test.mjs).
Source and prior test pointers describe the available implementation. They
do not certify full parity or a production switch.

| Surface | Node | Rust | Evidence and remaining work |
| --- | --- | --- | --- |
| Installation receipt, signed heartbeat, no-op | `spoke.mjs` | `spoke-rs/src/reconcile.rs` | A01 invokes each CLI against a loopback responder. Both must report the same installation, customer, stage, solution, version, digest, unknown health and key ID with a valid signature. A03 still needs rotation and rejection evidence. |
| CLI configuration | `--config FILE --once`, `--daemon` | Same flags | A01 checks one-shot and rejects recovery in daemon mode. Use bare boolean flags only. Node treats a nonempty `--daemon=false` string as true while Rust FlagValue::is_truthy accepts only “true” and “1” for strings. See both config loaders in [Node](../spoke.mjs) and [Rust](../spoke-rs/src/config.rs). |
| Key selection | `keyId` in config, default spoke-default | Also reads APOLLO_SPOKE_KEY_ID | Use an explicit config keyId for both. Environment-only configuration needs A03 parity testing. |
| Polling and shutdown | interval-ms, heartbeat-keepalive-ms, adapter-timeout-ms, shutdown-grace-ms | Same options | Rust clamps parsed keepalive to at least 50 ms in config. The Node config loader returns the numeric input. Compare effective timing separately in A02. |
| Release and cache | `reconcileOnce`, publisher keyring, rollbackOnFailure | `reconcile_once`, same configuration keys | A01 generates a signed release and checks changed bytes are rejected. [Existing staged apply tests](../tests/apollo-v08-rust-spoke-and-k8s.test.mjs) cover multi-step delivery. A04 must measure cold/warm cache, recall and partial rollback. |
| Prepared operations | recover-prepared, forward-prepared, unlock-prepared | [Same CLI operations](../spoke-rs/src/main.rs) | A05 must compare original receipt, signature, hold, named approval and post-recovery state. A01 never performs a recovery. |
| VM / Kubernetes | External adapter subprocess | External adapter subprocess | [VM](../adapters/vm/mdn-rollout) and [Kubernetes](../kubernetes/mdn-kubernetes) still require their toolchains. The [Spoke image](../deploy/Dockerfile.spoke) includes Node. Native-only delivery is unverified. |
| Foundry / launchd | JS adapter and slot controllers | Can invoke an external adapter | [Foundry rollout](../adapters/foundry/mdn-company-rollout.mjs) and [slot host](../adapters/launchd/slot-host.mjs) remain JavaScript. Rust ownership handoff and single-worker guarantees need A06 and subsequent adapter tests. |
| Platform cutover | Hub owns validation | Spoke consumes directives | A01 checks #24 rejects an incomplete handler map before mutation. [Platform tests](../tests/apollo-v10-platform-baseline.test.mjs) cover compensation and workflow acceptance. A heartbeat alone never establishes business acceptance. |

## Reproduce

Use Node 22.22.3. The focused contract test builds the locked Rust CLI before invoking it.

```sh
npm ci --no-audit --no-fund
node --test tests/apollo-a01-contracts.test.mjs
npm test
```

Run the **same candidate driver** on each clean checkout, substituting
the pinned absolute path for CHECKOUT. Capture stdout outside either tree.

```sh
node tests/apollo-a01-bench.mjs CHECKOUT 1 100
node tests/apollo-a01-bench.mjs CHECKOUT 100 100
```

The first number selects 1 or 100 MiB of opaque bytes. The second counts
independent temporary directories within one process. Each generation
timer includes payload creation, file hashing, release signing, receipt
write/read, report signing and canonical sample digest. Verification
measures archive and report checks separately. Module loading, key setup
and cleanup are outside both timers. CPU covers the full sample loop.
Peak RSS is the process high-water mark including setup. Samples share
a process and OS cache. Cold process startup requires a separate run.

| MiB | Bytes | Canonical envelope + receipt + report bytes | Expected sample SHA-256 |
| --- | ---: | ---: | --- |
| 1 | 1048576 | 1291 | `03c2e0b93480455f784c18688efec8ac6ac7169c7db04d7f5b3a284bc16a15ea` |
| 100 | 104857600 | 1291 | `599b6668e902e4702d3529117e8df09306faa6cc62121f7272932f4b7337656d` |

Keep raw JSON for each base/candidate pair and rollback run. Compare
generation median, P95 and maximum per size and report verification
separately. Stop on any identity, size, source pin or verification mismatch.
Recheck noise on matching code. This PR adds test infrastructure only.
The common measurement is the existing signing/report path under a new
synthetic driver. There is no prior version of that driver or runtime
speedup claim. A02 must measure actual distribution through the Hub,
Spoke and adapter with independent readback. Test seeds are public and
must never be enrolled in a real installation.

## Calibration before comparing revisions

[The initial 856b212 run](https://github.com/proerror77/MDN-Apollo/actions/runs/50579315843)
did not establish stable 1 MiB generation. No pair out of the first five
passed both P95 and maximum limits. Preserve these results, including
outliers. Do not pool them with new measurements.

The calibration job pins a fresh Node subprocess per arm to one allowed
logical CPU on the same runner and uses its ordinary temporary filesystem.
The CPU mask restricts affinity but does not guarantee exclusive CPU access.
Every operation creates a fresh directory, writes the entire payload and
receipt to disk, streams the file for hashing, signs and verifies. No
forced GC, in-memory filesystem, fastest-run selection or outlier removal
is used.

### Isolating synthetic input allocation

[The 3539449 baseline](https://github.com/proerror77/MDN-Apollo/actions/runs/50580158375)
failed the 1 MiB A/A check. Six of ten pairs passed and maximum-time
noise was 20.51%. Sixteen of twenty generation peaks overlapped GC.
These observations motivate a paired diagnostic and remain in the record.

First run the same base code on 1 MiB samples with one change to fixture
setup. The fresh control fills a new buffer inside every timed operation.
The reuse arm fills the same bytes once per process before warm-up and
records that cost in `setupMs`. The source is read-only by convention
and stays inside the test driver. Each file is independently hashed
and the expected signed sample digest is checked on every iteration.
Cold process wall time always includes setup.

Each diagnostic pair has four independent warm processes. The left side
runs fresh then reuse and the right side runs reuse then fresh. Side
order alternates by pair. `allocation-control.json` reports the fresh A/A
check and paired fresh-to-reuse changes in execution order. They are
diagnostic only. `allocation-gate.json` applies steps 2 and 3 below to
the two reuse arms. A failure stops the experiment. A pass allows a new
two-size A/A and, if successful, B/C using the same reused source policy
throughout. No control sample enters another series or replaces a failed
gate. The original CLI continues to allocate on every operation.

### Comparison protocol

1. Measure the base against itself (A/A) in alternating order. For each
   size capture 100 independent cold launches separately. Cold process
   time includes startup, the complete sample and exit. It is diagnostic.
2. Each warm arm preheats with 200 small or 10 large generations, then
   keeps five blocks of 100 small operations or one block of 100 large
   operations. Every sample uses a fresh directory. Negative indices are
   the retained warm-up. Compute median, nearest-rank P95 and maximum
   directly over all measured samples per arm. No block averaging.
3. Compare generation P95 and maximum for every pair. Both must increase
   by at most 5% together for at least 4 of 5 pairs. Both signed median
   changes must pass the same cap. A/A additionally requires both medians
   of absolute changes to stay within 5%. A failure, any missed pair or
   a median within one percentage point of the ceiling triggers exactly
   five further pairs. Count all ten, requiring at least eight joint passes.
4. If either size fails A/A, stop before loading the candidate runtime.
   Otherwise use the same CPU and protocol for base versus candidate and
   remeasure the base. Keep the original unpinned, mixed-cache series
   separate. It cannot replace a failed calibration or comparison.

The artifact includes separate generation and verification timings, process
CPU, RSS and array buffer memory, GC entries in milliseconds from the same
process time origin (start, duration, kind), source pins and raw samples.
Each sample records monotonic boundaries for source preparation, file
write, hash, signing, receipt write, report encoding, archive validation
and report validation. GC overlap counts use the generation and verification
windows separately and show correlation only. Per-process `startIo` and
`endIo` bracket the measured loop using Linux `/proc/self/io`. Kernel
counters can reflect page caching and need not equal physical disk traffic.
The gate
files report paired percentage changes in P95, maximum order. Verification
timing and resource stability remain separate A0 checks. The A01 sample
gate does not certify rollout, recovery, fleet capacity or Rust speedup.
