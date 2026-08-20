/**
 * Example: verify a Beacon File completely offline.
 *
 * Run with:  npm run example:verify
 *
 * This is what BEYOND does with a Beacon it receives: no node, no network, no
 * blockchain access - only the file and the SDK. The second half shows what a
 * tampered file looks like in the validation result.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { decodeBeaconFile, validateBeaconFile } from '../dist/esm/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const vectorFile = JSON.parse(
  readFileSync(join(here, '..', 'test', 'vectors', 'beacon-v1.json'), 'utf8'),
);
const beaconFile = vectorFile.cases[0].beaconFile;

// --- genuine beacon --------------------------------------------------------
const result = validateBeaconFile(beaconFile);
console.log('valid                 :', result.valid);
console.log('formatValid           :', result.formatValid);
console.log('payloadHashValid      :', result.payloadHashValid);
console.log('signatureValid        :', result.signatureValid);
console.log('metadataMatchesPayload:', result.metadataMatchesPayload);

const beacon = decodeBeaconFile(beaconFile);
console.log();
console.log('node endpoint     :', beacon.payload.endpoint);
console.log('transport key     :', beacon.payload.transportPublicKey);
console.log('operator main key :', beacon.payload.mainPublicKey);
console.log('observed height   :', beacon.payload.height.toString());

// --- tampered beacon: only the readable JSON was edited --------------------
const tampered = JSON.parse(JSON.stringify(beaconFile));
tampered.node.endpoint = 'attacker.example:7900';

const tamperedResult = validateBeaconFile(tampered);
console.log();
console.log('tampered valid                 :', tamperedResult.valid);
console.log('tampered signatureValid        :', tamperedResult.signatureValid);
console.log('tampered metadataMatchesPayload:', tamperedResult.metadataMatchesPayload);
for (const error of tamperedResult.errors) {
  console.log(`  [${error.code}] ${error.field ?? '-'}: ${error.message}`);
}
