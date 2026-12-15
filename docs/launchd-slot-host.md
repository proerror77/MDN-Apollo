# Local HTTP handoff on launchd sites

This opt-in host is for a site with two running, compatible HTTP backends and one
queue consumer. Existing adapters remain unchanged. Installing the package does
not change an installation, resolve a recovery hold, or transfer a listening
socket.

## Before taking traffic

1. Reserve a stable loopback listener. A process already bound to that port
   needs a separate ingress handoff or a maintenance window for first adoption.
   Do not unload a serving LaunchAgent to simulate an online transfer.
2. Stage both verified releases in separate immutable directories on distinct
   fixed loopback ports. Keep old process paths for outstanding jobs. Verify
   schema, queue payload, pinned workflows, authorization and receipts in both
   directions. Include every solution sharing storage. Block on incompatibility.
3. Give a single supervisor exclusive ownership of the installation, worker
   lifecycle and private control pipes. Disable competing automatic restarts
   of slot workers within that supervisor's authority. Use the same private
   state path across restarts. Do not reuse a slot port for a different build
   while it is active or draining.
4. Start the host from the verified package under that supervisor.

~~~sh
node adapters/launchd/slot-host.mjs /absolute/private/site.mjs
~~~

The site module is trusted executable code. Use a private owner-only file in a
private directory, with a separate private state directory and trusted ancestors.
Keep secrets outside the module. It exports:

- `routerOptions` with `port`, `slots` (blue and green HTTP origins on
  127.0.0.1), absolute `statePath`, and optional `initial` (default blue).
  Persisted state takes precedence. HTTP/1.x only. Size `upstreamTimeoutMs`
  for the longest valid idle stream (default 120000). No Upgrade tunnelling.
- Optional `timeoutMs` bounds each operation separately (default 10000).
- `createOps({getOrigin})` must reconcile the initial persisted route,
  approved deployment and actual worker before returning. Throw on disagreement.
  Use `getOrigin()` only after listener startup. Implement all six operations
  documented in [the controller](../adapters/launchd/slot-cutover.mjs).
  Verify signed release digests, live hold state, authority for both directions
  and storage compatibility on every preflight. Enforce these at mutation time
  too. Use direct probes and independent routed readback. Count all consumers
  and real leases. Stop new claims and wait for outstanding jobs to finish
  before reporting a successful stop. Enforce singleton consumption on start.
  A timeout or lost acknowledgement must never be reported as a clean refusal.

The site owns durable audit and recovery. The host cannot supply installation
credentials or establish approval from a command. Never use test callbacks
for a real site.

## Supervisor protocol

Wait for the listening reply. Send one JSON object per line over private stdin,
waiting for each reply on stdout. There are no HTTP control routes.

~~~json
{"op":"status"}
{"op":"switch","from":"blue","to":"green"}
{"op":"switch","from":"green","to":"blue"}
{"op":"shutdown"}
~~~

The reverse command is a separate governed transfer. After a switch, verify
the public entry point, worker ownership, a real business receipt and its
independent readback. Retain both backends. A false drained flag means the old
slot may still be serving requests. The router never retries failed writes.
Shutdown ends serving and is not part of a normal switch.

On CUTOVER_BLOCKED inspect approval and state before retrying. On
CUTOVER_ROLLED_BACK verify the restored service and preserve candidate evidence.
On CUTOVER_RECOVERY_REQUIRED or a retained .host-lock, freeze automation and
reconcile the route file, both processes, every lease, release identities, and
Hub/Spoke audit with a named operator. Never clear a lock by age. Follow the
[company recovery procedure](mdn-company-rollout.md) for a held installation.
