# Reconcile a timed-out native agent installation

Use this procedure only when an ordinary online `mdn-agents` apply timed out after installing the new binary.
The installed adapter must verify the current release, both running binaries and durable queue evidence.
The command never invokes `apply`. It cannot authorize a rollout, resume a Hub or release a recovery hold.

1. Verify the physical installation independently. Record the previous receipt digest and desired archive digest.
2. Confirm the authorized operator resumed this installation after the timeout. Record that `resumed` event hash.
3. Confirm the next signed heartbeat still reports the exact target circuit breaker. Stop this Spoke and exclude other receipt writers.
4. Keep Hub online. Use canonical absolute paths and private operator-owned files.
5. Check the installation without replacing the receipt.

```sh
node bin/reconcile-agent-receipt.mjs \
  --config "$SPOKE_CONFIG" --token "$OPERATOR_TOKEN_FILE" \
  --previous "$PREVIOUS_DIGEST" --desired "$DESIRED_DIGEST" --resume "$RESUME_EVENT_HASH"
```

Both modes submit signed heartbeats carrying the existing blocked state. They invoke the configured adapter's `verify` operation.
The adapter may update verification evidence or run its own diagnostic job.
The Hub must permit the same signed release before and after verification.
The command checks cached archive bytes, the publisher signature, the adapter identity and fresh probes.
The timeout and resume must remain in the latest 500 installation events.
Pending approvals, prepared holds, maintenance windows, overlays, multi-step plans and recalled targets prevent recovery.

6. Repeat with `--commit` under the same exclusive ownership. The command repeats all checks.
7. Keep `<receipt>.reconcile-<resume-event-hash>/original.json` and `proof.json`. The proof binds the original and proposed receipt hashes.
8. Restart the normal Spoke. Verify its next signed heartbeat, the actual digest, component identity, healthy probes and `in_sync` on Hub.

A committed local receipt alone does not establish Hub convergence.
The command locks competing reconciliation attempts and compares receipt bytes immediately before atomic replacement.
The daemon does not participate in that lock. Keep it stopped throughout.
If recovery fails, preserve the receipt and audit directory. Investigate any lock, pending file or changed evidence before continuing.
