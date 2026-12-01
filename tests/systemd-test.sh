#!/usr/bin/env bash
# Disposable Ubuntu CI runner only.
set -euo pipefail
runner=$(cd "$(dirname "$0")/.." && pwd)/eigos-rollout
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
[[ -x /usr/bin/node ]] || ln -s "$1" /usr/bin/node
export PATH="$(dirname "$2"):$PATH"
useradd --system --no-create-home eigos
mkdir /etc/eigos
printf 'fixture-dev\n' >/etc/eigos/deployment-target
touch /etc/eigos/{administration,installation}.env
for hook in before-upgrade backup health-check; do
  printf '#!/bin/sh\nexit 0\n' >"/etc/eigos/$hook"
  chmod +x "/etc/eigos/$hook"
done
cat >/etc/systemd/system/eigos@.service <<'UNIT'
[Service]
User=eigos
WorkingDirectory=/opt/eigos/current
ExecStart=/usr/bin/sleep infinity
UNIT
systemctl daemon-reload
cd "$dir"
mkdir fixture
cat >fixture/install.mjs <<'JS'
import {mkdirSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
const dir=process.argv[2];
mkdirSync(join(dir,'apps'),{recursive:true});
writeFileSync(join(dir,'package.json'),'{"name":"fixture","version":"1.0.0"}');
writeFileSync(join(dir,'package-lock.json'),JSON.stringify({name:'fixture',version:'1.0.0',lockfileVersion:3,packages:{'':{name:'fixture',version:'1.0.0'}}}));
writeFileSync(join(dir,'apps/eigos-vm.js'),`
const {existsSync,readFileSync,writeFileSync}=require('fs');
const {createHash}=require('crypto');
const file=process.env.EIGOS_STATE_DIR+'/installation.json';
const action=process.argv[2];
if(action==='verify') console.log(readFileSync(file,'utf8'));
else if(action==='apply-overlay'||action==='apply-function') {
  const pkgPath=process.argv[3];
  const cur=JSON.parse(readFileSync(file,'utf8'));
  const pkgSha=createHash('sha256').update(readFileSync(pkgPath)).digest('hex');
  if(action==='apply-overlay') cur.overlayDigest=pkgSha;
  else cur.functionDigest=pkgSha;
  writeFileSync(file,JSON.stringify(cur));
} else {
  if ((action==='upgrade')!==existsSync(file)) process.exit(2);
  writeFileSync(file,JSON.stringify({release:action,migrationMode:process.env.MDN_MIGRATION_MODE||'maintenance'}));
}
`);
JS
for action in install upgrade; do
  echo "$action" >fixture/version
  tar czf bundle -C fixture .
  sha=$(sha256sum bundle | cut -d' ' -f1)
  "$runner" apply fixture-dev "$sha" <bundle >result
  "$runner" verify fixture-dev "$sha" >observed
  cmp result observed
  node -e 'const r=JSON.parse(require("fs").readFileSync("result"));if (r.installation.release!==process.argv[1] || r.digest!==process.argv[2]) process.exit(1)' "$action" "$sha"
done
# Also verify zero-downtime online rolling upgrade mode (MDN_MIGRATION_MODE=online).
echo "upgrade-online" >fixture/version
tar czf bundle -C fixture .
sha=$(sha256sum bundle | cut -d' ' -f1)
MDN_MIGRATION_MODE=online "$runner" apply fixture-dev "$sha" <bundle >result
"$runner" verify fixture-dev "$sha" >observed
cmp result observed
node -e 'const r=JSON.parse(require("fs").readFileSync("result"));if (r.installation.release!=="upgrade" || r.installation.migrationMode!=="online" || r.digest!==process.argv[1]) process.exit(1)' "$sha"

# Verify Spoke-compatible positional $4 archive path contract (stdio stdin ignored).
echo "upgrade-spoke-arg4" >fixture/version
tar czf bundle-arg4.tar.gz -C fixture .
arg4_sha=$(sha256sum bundle-arg4.tar.gz | cut -d' ' -f1)
MDN_MIGRATION_MODE=online "$runner" apply fixture-dev "$arg4_sha" "$PWD/bundle-arg4.tar.gz" </dev/null >arg4_result
"$runner" verify fixture-dev "$arg4_sha" "$PWD/bundle-arg4.tar.gz" </dev/null >arg4_observed
cmp arg4_result arg4_observed
node -e 'const r=JSON.parse(require("fs").readFileSync("arg4_result"));if (r.installation.migrationMode!=="online" || r.digest!==process.argv[1]) process.exit(1)' "$arg4_sha"

# Verify zero-downtime hot-apply for Overlay and WASM Function small packages WITHOUT restarting any service PID!
pid_before=$(systemctl show --property=MainPID --value eigos@gateway.service)
echo '{"format":"mdn-solution-overlay-v1","customerId":"acme"}' >overlay.json
tar czf overlay.tar.gz overlay.json
ov_sha=$(sha256sum overlay.tar.gz | cut -d' ' -f1)
MDN_PRODUCT_KIND=overlay "$runner" apply fixture-dev "$ov_sha" <overlay.tar.gz >ov_result
pid_after_ov=$(systemctl show --property=MainPID --value eigos@gateway.service)
[[ $pid_before == "$pid_after_ov" ]]
node -e 'const r=JSON.parse(require("fs").readFileSync("ov_result"));if (r.installation.overlayDigest!==process.argv[1] || r.digest!==process.argv[1]) process.exit(1)' "$ov_sha"
MDN_PRODUCT_KIND=overlay "$runner" verify fixture-dev "$ov_sha" >ov_verified
cmp ov_result ov_verified
! MDN_PRODUCT_KIND=overlay "$runner" verify fixture-dev "0000000000000000000000000000000000000000000000000000000000000000" >/dev/null 2>&1

printf '\0asm\x01\x00\x00\x00' >component.wasm
tar czf fn.tar.gz component.wasm
fn_sha=$(sha256sum fn.tar.gz | cut -d' ' -f1)
MDN_PRODUCT_KIND=function "$runner" apply fixture-dev "$fn_sha" <fn.tar.gz >fn_result
pid_after_fn=$(systemctl show --property=MainPID --value eigos@gateway.service)
[[ $pid_before == "$pid_after_fn" ]]
node -e 'const r=JSON.parse(require("fs").readFileSync("fn_result"));if (r.installation.functionDigest!==process.argv[1] || r.digest!==process.argv[1]) process.exit(1)' "$fn_sha"
MDN_PRODUCT_KIND=function "$runner" verify fixture-dev "$fn_sha" >fn_verified
cmp fn_result fn_verified
! MDN_PRODUCT_KIND=function "$runner" verify fixture-dev "0000000000000000000000000000000000000000000000000000000000000000" >/dev/null 2>&1
