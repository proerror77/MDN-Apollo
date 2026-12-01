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
const file=process.env.EIGOS_STATE_DIR+'/installation.json',cmd=process.argv[2];
if (['install','upgrade'].includes(cmd)) {
  if(process.env.PROFILE!=='admin'||(cmd==='upgrade')!==fs.existsSync(file)) process.exit(2);
  fs.writeFileSync(file,JSON.stringify({release:cmd}));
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
  jq -e --arg cmd "$expected_cmd" '.installation.release==$cmd' result
  if [[ $step == online-upgrade ]]; then
    [[ $("${k[@]}" get deployment eigos -o 'jsonpath={.spec.strategy.type}') == RollingUpdate ]]
  fi
  "$adapter" verify "$target" "$digest" "$bundle" >observed
  cmp result observed
done
