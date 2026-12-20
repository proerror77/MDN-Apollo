#!/usr/bin/env node
// The trusted VM helper supplies the site configuration, never the SSH client.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';

const verifier = fileURLToPath(new URL('./resident.mjs', import.meta.url));
const name = /^[a-z][a-z0-9-]{0,62}$/;
const sha = /^[a-f0-9]{64}$/;

function attest(args) {
  const [file, target, digest, solution] = args;
  if (args.length !== 4 || !isAbsolute(file) || !name.test(target) || !sha.test(digest) || !name.test(solution))
    throw Error();
  const config = JSON.parse(readFileSync(file, 'utf8'));
  const fields = ['spokeConfig', 'adapterConfig', 'installationDir'];
  if (Object.keys(config).length !== fields.length ||
      !fields.every(key => Object.hasOwn(config, key) && isAbsolute(config[key]))) throw Error();

  const evidence = JSON.parse(execFileSync(process.execPath,
    [verifier, config.spokeConfig, config.adapterConfig, config.installationDir, digest], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], env: {},
      timeout: 20000, killSignal: 'SIGKILL', maxBuffer: 65536,
    }));
  if (evidence.scope !== 'resident-loopback' || evidence.identityMatched !== true ||
      evidence.target !== target || evidence.solution !== solution || evidence.digest !== digest ||
      typeof evidence.release !== 'string' || !sha.test(evidence.release)) throw Error();
  return { target, digest, installation: { release: evidence.release } };
}

try {
  console.log(JSON.stringify(attest(process.argv.slice(2))));
} catch {
  console.error('Resident deployment evidence unavailable or mismatched');
  process.exitCode = 1;
}
