#!/usr/bin/env bash
# Uses a disposable GitHub-hosted Linux runner and a local registry only.
set -euo pipefail
root=$PWD
dir=$(mktemp -d)
cd "$dir"
trap 'kubectl -n kind-mdn-test get pods,jobs,events || true' ERR
trap 'kind delete cluster --name mdn-test; docker rm -f mdn-test-registry; rm -rf "$dir"' EXIT
docker run -d -p 127.0.0.1:5100:5000 --name mdn-test-registry registry:2
kind create cluster --name mdn-test --wait 120s
docker network connect kind mdn-test-registry
docker exec mdn-test-control-plane mkdir -p /etc/containerd/certs.d/localhost:5100
printf '[host."http://mdn-test-registry:5000"]\n  capabilities = ["pull","resolve"]\n' |
  docker exec -i mdn-test-control-plane tee /etc/containerd/certs.d/localhost:5100/hosts.toml
target=kind-mdn-test
kubectl create namespace "$target"
kubectl label namespace "$target" mdn-foundry-target="$target"
k=(kubectl --namespace "$target")
"${k[@]}" create secret generic eigos-runtime --from-literal=PROFILE=runtime
"${k[@]}" create secret generic eigos-administration --from-literal=PROFILE=admin
"${k[@]}" apply -f - <<'YAML'
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: eigos-state
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 1Gi
YAML
site=/etc/mdn-deploy/kubernetes/$target
sudo install -d -o "$USER" "$site"
sudo install -d -o "$USER" "$site/../images"
echo '{}' >"$site/values.yaml"
for hook in health-check before-upgrade backup; do
  printf '#!/bin/sh\nexit 0\n' >"$site/$hook"
  chmod +x "$site/$hook"
done
docker pull node:22.22.3-bookworm-slim
base=$(docker inspect node:22.22.3-bookworm-slim --format '{{index .RepoDigests 0}}')
mkdir fixture
cat >fixture/install.mjs <<'JS'
import {cpSync,mkdirSync,writeFileSync} from 'node:fs';
const d=process.argv[2];
// The EIGOS installer renames a private mkdtemp directory into place.
mkdirSync(d,{mode:0o700});
mkdirSync(d+'/apps',{recursive:true});
cpSync(new URL('./app.cjs',import.meta.url),d+'/apps/eigos-vm.js');
writeFileSync(d+'/package.json','{"name":"fixture","version":"1.0.0"}');
writeFileSync(d+'/package-lock.json','{"name":"fixture","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"fixture","version":"1.0.0"}}}');
JS
cat >fixture/app.cjs <<'JS'
const fs=require('node:fs');
const crypto=require('node:crypto');
const file=process.env.EIGOS_STATE_DIR+'/installation.json',cmd=process.argv[2];
if (['install','upgrade'].includes(cmd)) {
  if(process.env.PROFILE!=='admin'||(cmd==='upgrade')!==fs.existsSync(file)) process.exit(2);
  fs.writeFileSync(file,JSON.stringify({release:cmd,migrationMode:process.env.MDN_MIGRATION_MODE||'maintenance'}));
} else if (cmd==='apply-overlay'||cmd==='apply-function') {
  if(process.env.PROFILE!=='admin'||!fs.existsSync(file)) process.exit(2);
  const cur=JSON.parse(fs.readFileSync(file,'utf8'));
  const sha=crypto.createHash('sha256').update(fs.readFileSync(process.argv[3])).digest('hex');
  if(cmd==='apply-overlay') cur.overlayDigest=sha;
  else cur.functionDigest=sha;
  fs.writeFileSync(file,JSON.stringify(cur));
} else if (process.env.PROFILE!=='runtime') process.exit(3);
else if(cmd==='verify') console.log(fs.readFileSync(file,'utf8'));
else if(cmd==='gateway') require('http').createServer((req,res)=>res.end('ok')).listen(3000);
else setInterval(()=>{},60000);
JS
bundle=eigos-vm-linux-x64.tar.gz
for step in install upgrade online-upgrade; do
  echo "$step" > fixture/version
  tar czf "$bundle" -C fixture .
  digest=$(sha256sum "$bundle" | cut -d' ' -f1)
  tag=localhost:5100/eigos:$step
  docker build -t "$tag" --build-arg NODE_IMAGE="$base" --build-arg ARCHIVE_SHA256="$digest" -f "$root/kubernetes/Dockerfile" .
  docker push "$tag"
  docker inspect "$tag" --format '{{index .RepoDigests 0}}' >"$site/../images/$digest"
  adapter=$root/kubernetes/eigos-kubernetes
  expected_cmd=$step
  mode=maintenance
  if [[ $step == online-upgrade ]]; then
    expected_cmd=upgrade
    mode=online
  fi
  MDN_MIGRATION_MODE="$mode" "$adapter" apply "$target" "$digest" "$bundle" >result
  jq -e --arg cmd "$expected_cmd" --arg mode "$mode" '.installation.release==$cmd and .installation.migrationMode==$mode' result
  if [[ $step == online-upgrade ]]; then
    for role in gateway worker indexer; do
      [[ $("${k[@]}" get deployment "eigos-$role" -o 'jsonpath={.spec.strategy.type}') == RollingUpdate ]]
    done
  fi
  "$adapter" verify "$target" "$digest" "$bundle" >observed
  cmp result observed
done
# Verify migration Jobs carry ttlSecondsAfterFinished so completed Jobs do not accumulate infinitely.
[[ $("${k[@]}" get jobs -l app=eigos-migration -o 'jsonpath={.items[0].spec.ttlSecondsAfterFinished}') == "3600" ]]

# Verify zero-downtime hot-apply for Overlay and WASM Function small packages WITHOUT restarting any split runtime Pod!
pod_uid_before=$("${k[@]}" get pods -l app=eigos-runtime --sort-by=.metadata.name -o 'jsonpath={.items[*].metadata.uid}')
echo '{"format":"mdn-solution-overlay-v1","customerId":"acme"}' >overlay.json
tar czf overlay.tar.gz overlay.json
ov_sha=$(sha256sum overlay.tar.gz | cut -d' ' -f1)
MDN_PRODUCT_KIND=overlay "$adapter" apply "$target" "$ov_sha" overlay.tar.gz >ov_result
jq -e --arg sha "$ov_sha" '.installation.overlayDigest==$sha and .digest==$sha' ov_result
MDN_PRODUCT_KIND=overlay "$adapter" verify "$target" "$ov_sha" overlay.tar.gz >ov_verified
cmp ov_result ov_verified
! MDN_PRODUCT_KIND=overlay "$adapter" verify "$target" "0000000000000000000000000000000000000000000000000000000000000000" overlay.tar.gz >/dev/null 2>&1
pod_uid_after_ov=$("${k[@]}" get pods -l app=eigos-runtime --sort-by=.metadata.name -o 'jsonpath={.items[*].metadata.uid}')
[[ $pod_uid_before == "$pod_uid_after_ov" ]]

printf '\0asm\x01\x00\x00\x00' >component.wasm
tar czf fn.tar.gz component.wasm
fn_sha=$(sha256sum fn.tar.gz | cut -d' ' -f1)
MDN_PRODUCT_KIND=function "$adapter" apply "$target" "$fn_sha" fn.tar.gz >fn_result
jq -e --arg sha "$fn_sha" '.installation.functionDigest==$sha and .digest==$sha' fn_result
MDN_PRODUCT_KIND=function "$adapter" verify "$target" "$fn_sha" fn.tar.gz >fn_verified
cmp fn_result fn_verified
! MDN_PRODUCT_KIND=function "$adapter" verify "$target" "0000000000000000000000000000000000000000000000000000000000000000" fn.tar.gz >/dev/null 2>&1
pod_uid_after_fn=$("${k[@]}" get pods -l app=eigos-runtime --sort-by=.metadata.name -o 'jsonpath={.items[*].metadata.uid}')
[[ $pod_uid_before == "$pod_uid_after_fn" ]]

# Verify direct MDN_OCI_IMAGE rollout without requiring /etc/mdn-deploy/kubernetes/images/$digest or a .tar.gz download!
echo "oci-direct-upgrade" > fixture/version
tar czf "$bundle" -C fixture .
oci_digest=$(sha256sum "$bundle" | cut -d' ' -f1)
oci_tag=localhost:5100/eigos:oci-direct
docker build -t "$oci_tag" --build-arg NODE_IMAGE="$base" --build-arg ARCHIVE_SHA256="$oci_digest" -f "$root/kubernetes/Dockerfile" .
docker push "$oci_tag"
oci_ref=$(docker inspect "$oci_tag" --format '{{index .RepoDigests 0}}')
rm -f "$bundle"
MDN_MIGRATION_MODE=online MDN_PRODUCT_KIND=agent MDN_OCI_IMAGE="$oci_ref" "$adapter" apply "$target" "$oci_digest" "" >oci_result
jq -e --arg sha "$oci_digest" '.digest==$sha and .installation.migrationMode=="online"' oci_result
MDN_OCI_IMAGE="$oci_ref" "$adapter" verify "$target" "$oci_digest" "" >oci_verified
cmp oci_result oci_verified
