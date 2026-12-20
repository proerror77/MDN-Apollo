# Read-only resident Foundry identity check

Run on the machine hosting the existing Foundry installation. Use trusted,
operator-owned local configuration, receipt and installation files. Obtain the
expected lowercase SHA-256 of the solution archive independently from the
approved release record. Copying the digest out of the receipt being checked
would hide archive drift.

```sh
node infrastructure/resident.mjs "$SPOKE_CONFIG" "$ADAPTER_CONFIG" \
  "$INSTALLATION_DIR" "$EXPECTED_ARCHIVE_DIGEST"
```

This check supports a Foundry workshop spoke with an absolute receipt path,
a matching adapter target, product, customer and workshop installation anchor,
and a resident receipt containing the archive digest, release, version,
definition digest and runtime ID. It checks alignment fields when present.
The installation directory contains installation.json, ontology.json and
implementation.mjs. The verifier recalculates the packaged ontology document
digest using Foundry canonical JSON and checks the implementation file hash
against its manifest. Foundry's runtime ID is a separate value.

The only network operation is an unauthenticated GET to /health at the
adapter's HTTP origin on literal 127.0.0.1 or [::1] with an explicit port.
Redirects are rejected. The request has a ten-second deadline and a one MiB
response limit. No adapter command, credential file, cloud CLI, registry write
or deployment operation is needed.

Exit zero and identityMatched indicate a point-in-time match with the running
endpoint's release, definition and runtime. Version comes from the local
package and receipt. receiptHealth records a previous observation and may
still be degraded even if this identity check succeeds. Mismatches, blocked
receipts and unavailable evidence exit nonzero. Preserve the independent
release reference and the JSON output together.

This check trusts the local evidence and endpoint. It does not validate a
publisher signature or recompute the archive digest from an archive. It gives
no assurance of cloud placement, deployment authorization, fleet readiness,
data integrity, or business acceptance. Verify those independently.

## Existing Spoke installations over SSH

Use the updated Apollo VM helper in the packaged directory layout. For a
Foundry service whose installed views omit the archive digest, place
`resident-attest.json` beside the VM's `deployment-target` file. Keep this
file and the referenced evidence under trusted local control. Supply only
these three absolute paths.

```json
{
  "spokeConfig": "/etc/apollo/spoke-config.json",
  "adapterConfig": "/etc/apollo/adapter-config.json",
  "installationDir": "/opt/company/installation"
}
```

The VM helper runs the following command on the target host.

```sh
node infrastructure/resident-ssh.mjs /etc/eigos/resident-attest.json \
  "$TARGET" "$EXPECTED_ARCHIVE_DIGEST" "$SOLUTION"
```

The wrapper allows 20 seconds for the local verifier. It checks the target,
solution, archive digest and live release before returning the minimal
deployment receipt. A missing referenced file, failed check or timeout ends
the request without falling back to cached installation state. The controller
checks the cloud resource and SSH route separately. The receipt establishes
identity only. A degraded service can still have the expected release.
