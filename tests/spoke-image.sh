#!/usr/bin/env bash
# Exercise the image's real entry point as its configured user. The fixture and
# the Spoke share only an ephemeral volume and a loopback-only network.
set -euo pipefail
image=${1:?expected a local Spoke image}
state=$(docker volume create)
fixture=
oneshot=
daemon=
cleanup() {
  if [[ -n $oneshot ]]; then docker rm -f "$oneshot" >/dev/null; fi
  if [[ -n $daemon ]]; then docker rm -f "$daemon" >/dev/null; fi
  if [[ -n $fixture ]]; then docker rm -f "$fixture" >/dev/null; fi
  docker volume rm "$state" >/dev/null
}
trap cleanup EXIT
mount="$state:/var/lib/mdn-apollo"
fixture=$(docker run -d --network none -v "$mount" --entrypoint node "$image" --input-type=module -e '
  import assert from "node:assert/strict";
  import { generateKeyPairSync } from "node:crypto";
  import { writeFileSync } from "node:fs";
  import { createServer } from "node:http";
  import { verifyFleetReportSignature } from "./fleet-report.mjs";
  assert.equal(process.getuid(), 10001);
  assert.equal(process.getgid(), 10001);
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({type: "spki", format: "pem"});
  writeFileSync(process.env.APOLLO_ARCHIVE_CACHE + "/writable", "");
  writeFileSync("/var/lib/mdn-apollo/spoke.json", JSON.stringify({
    hubUrl: "http://127.0.0.1:8090", installationId: "image-test", customer: "test", solution: "fixture",
    privateKeyPem: privateKey.export({type: "pkcs8", format: "pem"})
  }), { mode: 0o600 });
  createServer(async (req, res) => {
    assert.equal(req.url, "/spoke/v1/heartbeat");
    let body = "";
    for await (const chunk of req) body += chunk;
    const report = JSON.parse(body);
    assert.equal(report.signature.keyId, "image-key");
    assert.ok(verifyFleetReportSignature(report, pub));
    console.log("signed heartbeat");
    res.end(JSON.stringify({ ingested: true, directive: { action: "noop", reason: "in_sync" } }));
  }).listen(8090, "127.0.0.1", () => console.log("ready"));
')

wait_for_log() {
  for i in {1..100}; do
    if docker logs "$1" 2>&1 | grep -qF "$2"; then return; fi
    [[ $(docker inspect --format '{{.State.Running}}' "$1") == true ]] || break
    sleep 0.1
  done
  echo "Missing expected Spoke image output: $2" >&2
  return 1
}
wait_for_log "$fixture" ready
common=(--network "container:$fixture" -v "$mount" -e APOLLO_SPOKE_KEY_ID=image-key)
config=--config=/var/lib/mdn-apollo/spoke.json
oneshot=$(docker run -d "${common[@]}" "$image" "$config" --once)
for i in {1..100}; do
  [[ $(docker inspect --format '{{.State.Running}}' "$oneshot") == false ]] && break
  sleep 0.1
done
[[ $(docker inspect --format '{{.State.Status}}:{{.State.ExitCode}}' "$oneshot") == exited:0 ]]
docker logs "$oneshot" 2>&1 | grep -F '"action": "noop"' >/dev/null
daemon=$(docker run -d "${common[@]}" "$image" "$config" --daemon)
wait_for_log "$daemon" '"action":"noop"'
docker stop --signal TERM --timeout 10 "$daemon" >/dev/null
[[ $(docker inspect --format '{{.State.ExitCode}}' "$daemon") == 0 ]]
[[ $(docker logs "$fixture" | grep -cF 'signed heartbeat') == 2 ]]
echo 'Spoke image passed as 10001:10001 with signed one-shot and daemon heartbeats and clean SIGTERM.'
