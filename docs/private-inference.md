# Local private inference slots

The internal Node module `private-inference.mjs` runs on the installation host.
The publisher calls `signBundle(directory, privateKey)` with an Ed25519 KeyObject
after Foundry has authorized the bundle. Transfer the returned detached signature,
the bundle and the matching engine to the host. Pin the publisher's public key
independently in host configuration. Keep signing keys off the installation host.

Each version 1 manifest binds the organization, application, exact f32 base,
tokenizer, engine and adapter files by SHA-256. It records the base, dataset and
evaluation digests and authorization ID for each task. The release digest is the
SHA-256 of the original manifest bytes. The signature covers the domain tag
`mdn-apollo-private-v1`, one zero byte and the lowercase hex release digest.

## Installation host

Use a dedicated, access-controlled local POSIX directory per organization and
application. The installer must have exclusive write permission on its root,
the parent directories, input files and executable search path. Use a trusted
host policy and a separate local probe implemented by the Agent Stack caller.

```js
const result = await deployBundle({
  directory, enginePath, signature, publicKey, root,
  requirements: {
    orgId, appId, arch: process.arch, accelerator: 'cpu',
    minMemoryBytes: 64 * 1024 ** 2, minDiskBytes: 256 * 1024 ** 2,
    maxLatencyMs: 500, minThroughput: 1, probeTimeoutMs: 30000,
  },
  verify: probeLoadedModel,
});
```

The policy bounds above are examples. `probeNode(root)` observes architecture,
platform, disk and free memory on the target filesystem. GPU policies require
`accelerator` equal to `nvidia` or `apple` and an exact `driver` from inventory.
Apple uses the Darwin release for its OS-bundled driver. A discrete GPU must fit
on one device. GB10 and Apple use the available shared pool once. Admission
checks the age of this snapshot before switching (default 30 s). Capacity is
a point-in-time check, with no reservation. A CPU engine still executes on CPU.
Host placement and resource policy must match the authorized engine.

The probe receives `{directory, enginePath, releaseDigest, phase, signal}`.
It must run the supplied engine against the supplied directory, bound its
child processes to the abort signal, exercise every adapter and return observed
`{releaseDigest, baseDigest, adapterDigests, latencyMs, throughput}` from real
requests. Use the same latency definition and requests per second across slots.
Use OS network restrictions for isolation. A local process transport by itself
does not provide an egress firewall. The host separately enforces revocation,
allowed releases and deployment authorization, including rollback eligibility.

## Recovery

The installer validates and copies files to a fresh slot, checks them again
before execution, warms it up and atomically replaces the `active` symlink.
Readers should resolve the symlink once before opening both engine and bundle.
A new process must start from that resolved path to use the new release.
The host probes again after switching. A failed candidate triggers prior
slot revalidation, pointer restoration and a fresh serving probe. Only a
verified restoration returns `rolled_back`. A failed initial install or
unconfirmed recovery throws. Stop routing and investigate an incomplete rollback.

Retain old slots while readers are using them. After a host crash a leftover
`.installing` directory blocks another writer. Confirm the writer has exited,
inspect the active slot and revalidate the serving release before clearing
the lock under operator control. This module does not manage fleet-wide
scheduling, process supervision or forced failover after a power loss.
