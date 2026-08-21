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

import {
  beaconApiUrl,
  beaconP2pEndpoint,
  decodeBeaconFile,
  validateBeaconFile,
} from '../dist/esm/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const vectorFile = JSON.parse(
  readFileSync(join(here, '..', 'test', 'vectors', 'beacon-v1.json'), 'utf8'),
);
const beaconFile = vectorFile.cases[0].beaconFile;
const httpsBeaconFile = vectorFile.cases.find((c) => c.name === 'https-api').beaconFile;

// --- genuine beacon --------------------------------------------------------
const result = validateBeaconFile(beaconFile);
console.log('valid                 :', result.valid);
console.log('formatValid           :', result.formatValid);
console.log('payloadHashValid      :', result.payloadHashValid);
console.log('signatureValid        :', result.signatureValid);
console.log('metadataMatchesPayload:', result.metadataMatchesPayload);

const beacon = decodeBeaconFile(beaconFile);
console.log();
// Built from the signed apiHost / apiPort / apiScheme - never assembled by hand, so the
// verifier cannot guess a scheme or forget IPv6 brackets.
console.log('p2p endpoint      :', beaconP2pEndpoint(beacon.payload));
console.log('api base url      :', beaconApiUrl(beacon.payload));
console.log('transport key     :', beacon.payload.transportPublicKey);
console.log('main public key   :', beacon.payload.mainPublicKey);
console.log('observed height   :', beacon.payload.height.toString());

// --- tampered beacon: only the readable JSON was edited --------------------
// A scheme downgrade (https -> http) is the mismatch apiScheme exists to stop.
// The signature still verifies - the signed bytes are untouched - but the
// readable metadata no longer agrees with them, so the beacon is invalid.
const tampered = JSON.parse(JSON.stringify(httpsBeaconFile));
tampered.node.apiScheme = 'http';

const tamperedResult = validateBeaconFile(tampered);
console.log();
console.log('tampered valid                 :', tamperedResult.valid);
console.log('tampered signatureValid        :', tamperedResult.signatureValid);
console.log('tampered metadataMatchesPayload:', tamperedResult.metadataMatchesPayload);
for (const error of tamperedResult.errors) {
  console.log(`  [${error.code}] ${error.field ?? '-'}: ${error.message}`);
}
