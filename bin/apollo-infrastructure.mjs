#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { observeResource } from '../infrastructure/providers.mjs';

const [command, file, ...extra] = process.argv.slice(2);
if (command !== 'inspect' || !file || extra.length) throw Error('Usage: apollo-infrastructure inspect SPEC.json');
let input;
try { input = JSON.parse(readFileSync(file, 'utf8')); }
catch { throw Error('Cannot read infrastructure specification'); }
console.log(JSON.stringify(observeResource(input)));
