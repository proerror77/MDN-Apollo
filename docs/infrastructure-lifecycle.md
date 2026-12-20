# Operator-managed VM power transitions

The lifecycle CLI supports existing Alibaba Cloud ECS and Google Compute Engine VMs in dev and staging. Deployment never starts or stops a machine. Production, cluster operations, deletion, provisioning and automatic scaling are outside this command. No action is enabled by default. Starting a machine can incur charges. An ECS stop requests KeepCharging and a graceful shutdown. A stopped machine may still incur costs.

Use the same trusted local configuration, aliases, SQLite database and three infrastructure bindings as the deployment controller. One operator owns this configuration, the CLI executables on PATH, credentials and controller database. Use dedicated, fixed cloud profiles with narrowly scoped permissions. Do not change credentials, recreate or rename instances, or allow another controller to manage them during a transition. GCE commands address an instance by name after checking its pinned numeric ID. The provider call and identity checks cannot form a single atomic transaction.

Opt in a dedicated VM alias only when the operator has independently verified ownership. Set owner to the exact configured solution. Pin the named approver's Ed25519 public key in the trusted configuration. The private key stays with the independent approver. Changes to this configuration also invalidate existing deployment plans.

```json
{
  "lifecycle": {
    "company-dev": {
      "owner": "mdn-company",
      "enabled": true,
      "start": true,
      "stop": false,
      "approver": "infrastructure-operator",
      "publicKey": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
    }
  }
}
```

## Preview and approval

Generate a read-only preview. Replace start with stop only when separately enabled and authorized. An already satisfied preview needs no further action.

```sh
node infrastructure/lifecycle.mjs plan CONFIG dev start > plan.json
```

The approver must inspect the entire plan object, including target, owner, account, region or zone, immutable ID, prior and desired state, expiry and configuration digest. Recompute the SHA-256 lowercase hexadecimal digest of this object using Apollo canonicalJson from fleet-report.mjs. Ignore any unsigned display hints. Sign the UTF-8 bytes of the domain tag `apollo-vm-approval-v1`, one zero byte and that hexadecimal digest with Ed25519. Supply a separate JSON file containing approver, digest and base64 signature. The five-minute lifetime starts when the preview is created.

Only an authenticated operator on the trusted host may invoke the following commands.

```sh
node infrastructure/lifecycle.mjs apply CONFIG dev start plan.json approval.json
node infrastructure/lifecycle.mjs reconcile CONFIG dev start plan.json
```

## Recovery and audit

Apply locks the deployment target, checks the current VM identity and state again, checks deployment and approval gates, and commits the signed request to vm_lifecycle before issuing at most one mutation. Plans are single-use. A fresh no-op returns unchanged. A verified receipt records the observed state, even if the dispatch reply was lost. This check only covers VM power, not application readiness.

An ambiguous delivery or a crash leaves an uncertain row. Up to five independent observations are made, each using the bounded provider CLI. Exit 2 means the requested state remains unconfirmed. A provider identity or authorization error may also fail with exit 1. Inspect the journal before retrying anything. Reconcile reads the same scoped resource again without dispatching or requiring a new mutation signature. If the desired state is still absent, the target remains blocked. Escalate for operator investigation of the provider operation and journal. Never delete an uncertain record to retry. Store the journal with restricted access and retain the signed request and final receipt for audit.
