# Apollo Infrastructure for Alibaba Cloud and GCP

Apollo uses the operator's existing cloud account to check where a release will
run. Foundry owns data permissions, compute queues and lineage. Agent Stack
executes business tasks within those permissions. Neither needs a cloud CLI
credential for the checks below. A running VM or cluster says nothing about
customer acceptance, workload capacity, or the cost of an individual task.

## Installation and target registration

Use a trusted controller with a protected PATH and a single, stable cloud
identity per CLI. Configure the SDKs externally. For the read path grant
GetCallerIdentity and DescribeInstances or DescribeClusterDetail on Alibaba
Cloud, and compute.instances.get or container.clusters.get in the intended
Google project. Do not store provider secrets or API addresses in Apollo.
Protect controller configuration, the SQLite journal and adapter executable
together. Use one shared journal and lock path per control domain.

The following example adds an optional infrastructure map to the existing
deployment JSON. Use verified account IDs, region or zone, and immutable
identifiers from the resource owner. Replace every example value. Use one
target per distinct resource. The supplied single adapter must support all
configured stages, or the operator must supply a trusted dispatch adapter.

```json
{
  "solution": "example",
  "database": "/var/lib/mdn-apollo/example.sqlite",
  "adapter": "/opt/mdn-apollo/adapters/vm/mdn-ssh",
  "targets": { "dev": "dev-vm", "staging": "staging-vm", "production": "prod-vm" },
  "infrastructure": {
    "dev-vm": { "provider": "aliyun", "kind": "vm", "account": "1234567890123456", "location": "cn-hangzhou", "resourceId": "i-development", "uid": "i-development" },
    "staging-vm": { "provider": "gcp", "kind": "vm", "account": "sales-demo", "location": "us-central1-a", "resourceId": "sales-staging", "uid": "1234567890123456789" },
    "prod-vm": { "provider": "gcp", "kind": "vm", "account": "sales-demo", "location": "us-central1-b", "resourceId": "sales-prod", "uid": "2345678901234567890" }
  }
}
```

For ACK and GKE use kind `kubernetes` and the built-in
`kubernetes/mdn-kubernetes` adapter. ACK uses the cluster ID for both resourceId
and uid. GKE uses the cluster name, location (region or zone) and the immutable
cluster id. All fields including numeric IDs are strings. Inspect a single
specification before planning, including resources that may be stopped.

```sh
node bin/apollo-infrastructure.mjs inspect resource.json
node deploy.mjs plan config.json dev /path/to/archive.tar.gz "$SHA256"
```

The first command performs an identity and state read without deployment.
Planning also checks readiness and records a binding in the local journal.
A previously used alias cannot be rebound, upgraded from an unscoped history,
or silently downgraded by removing the infrastructure map. Use new aliases
when migrating or replacing resources. Unbound legacy configs continue to work.

## Register and check an existing installation

Use the three-stage map above, or supply only the existing stage and matching
resource for a standalone installation. For example, a production-only site
uses `"targets": { "production": "prod-vm" }` and only the `prod-vm` entry in
`infrastructure`. This smaller configuration works only for `register` and
`attest`. Obtain the expected archive SHA-256 from an independently trusted
release record. Confirm the configured adapter can verify a running
installation without receiving archive bytes.

```sh
node deploy.mjs register config.json production
node deploy.mjs attest config.json production "$SHA256"
```

Under the shared target lock, `register` checks the selected resource identity,
running state and transport before saving any bindings. It reserves every
configured assignment in the local journal and records the selected stage and
adapter path as registered. Standalone registration pins that resource to the
specified stage, including when a full three-stage configuration is added
later. Repeat registration rechecks the live target. Register
each other stage separately before attesting it. Protect the executable at
the registered path and its runtime configuration against replacement.

`attest` opens the journal read-only and uses the shared target lock. It rejects
unresolved deployments and VM operations. It checks the registered resource
before and after calling the adapter. The adapter time limit defaults to
60 seconds. Set `attestTimeoutMs` to an integer from 1 through 120000 to
change it. A failed or timed-out check cannot initiate a rollout.

- Built-in `mdn-ssh` and `eigos-ssh` use `attest TARGET SHA256 SOLUTION`.
  Install the updated helper and adapters on the VM with their package layout.
  The remote request uses two arguments so legacy helpers that require three
  reject it before initialization. Only Foundry solutions are supported.
  Set the target alias in `$MDN_ETC_DIR/deployment-target` (default directory
  `/etc/eigos`). For current Foundry Spoke installations, provide the trusted
  [resident verification config](resident-verification.md) `resident-attest.json`
  there. An invalid resident config blocks attestation.
- Without that file, the remote helper requires `foundry-target.json` or
  `MDN_FOUNDRY_CONFIG`. This mode is only compatible with control planes that
  expose exactly one installed solution view for the requested solution with
  its `archiveDigest` and an `ontologyRelease` matching live health on every
  configured control plane. Current Foundry views can omit the archive digest.
  Cached receipts and healthy endpoints alone cannot qualify.
- Kubernetes and custom adapters receive `ADAPTER verify TARGET SHA256 ""`.
  They must independently read back the active digest and release and keep
  verify free of workload mutations.

A successful result includes the matching target,
archive digest, nonempty installation release and the final cloud observation.
Save this output separately for operational evidence.

These commands do not issue apply, recovery, promotion or fleet operations.
They create no deployment plan or verified deployment history and cannot
satisfy a promotion prerequisite. A matching installation still needs separate
business-level acceptance.

## Verification and recovery

- The Alibaba CLI checks the STS account and exact ECS instance in the region,
  or the ACK cluster and region. Google Cloud CLI receives an explicit project
  and location. Both GCE and GKE must return matching resource names, IDs and
  canonical project links. Unrecognized API output fails closed.
- For built-in SSH adapters the hostname resolved by ssh -G must be a listed
  instance IP. Use strict host keys and a dedicated, unambiguous operator
  alias. For built-in Kubernetes adapters the minified context server must
  equal an advertised HTTPS API address. TLS trust and namespace permissions
  remain mandatory. Custom adapter paths are operator-managed. They must
  independently bind the transport destination to the configured resource.
  Never rely on a private IP alone to distinguish overlapping networks.
- The controller repeats checks immediately before and after adapter calls.
  The receipt carries cloud identity, observation time, state and transport
  mode. Cloud CLI output is discarded. A resource observation is a point-in-time
  check and provides no lease on the remote host.
- On failure, inspect history before recovery. A failed cloud probe during
  recovery cannot initiate a fallback write. Preserve the previous archive,
  resolve any uncertain VM lifecycle command and restore the verified
  resource identity before invoking the existing recover flow. The controller
  still checks original installation invariants and applicable fleet gates.

Run `node --test tests/deploy.test.mjs tests/apollo-v10-infra*.test.mjs`.
The CLI fixtures are synthetic. They exercise retries, mismatches, redaction
and local recovery without accessing cloud accounts. These probes do not
purchase resources, change network configuration or issue scheduling requests.

## Shared journal boundaries

For a full configuration, registration, the first cloud deployment plan or
the first signed VM operation pins all three stage assignments in the same
SQLite transaction. Each alias belongs to one solution and stage. The provider,
account, resource kind and immutable resource ID identify one resource across
configurations, even if the alias changes. This reserves production before
the first development rollout. Reusing a production alias or its resource
under a development policy is rejected. All operators of these resources
must use the same trusted journal. Separate databases cannot coordinate
ownership or locks.

A failed resource check under the target lock before dispatch leaves a
planned deployment unchanged. For example, a stopped development VM can be
started using the signed lifecycle procedure, then the deployment plan can
be retried. A failed post-dispatch check remains uncertain and requires
reconciliation. Legacy deployments without a cloud mapping continue to use
their original configuration and must use fresh aliases to enroll.
