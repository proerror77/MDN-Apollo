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
const file=process.env.EIGOS_STATE_DIR+'/installation.json';
const action=process.argv[2];
if(action==='verify') console.log(readFileSync(file,'utf8'));
else {
  if ((action==='upgrade')!==existsSync(file)) process.exit(2);
  writeFileSync(file,JSON.stringify({release:action}));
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
node -e 'const r=JSON.parse(require("fs").readFileSync("result"));if (r.installation.release!=="upgrade" || r.digest!==process.argv[1]) process.exit(1)' "$sha"
