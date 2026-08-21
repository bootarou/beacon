import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import type { BeaconFileV1, BeaconPayloadV1 } from '../src/index.js';

const here = dirname(fileURLToPath(import.meta.url));

export interface VectorCase {
  name: string;
  description: string;
  payload: {
    generationHash: string;
    transportPublicKey: string;
    mainPublicKey: string;
    height: string;
    blockHash: string;
    blockTimestamp: string;
    p2pHost: string;
    p2pPort: number;
    apiHost: string;
    apiPort: number;
    apiScheme: 'http' | 'https';
  };
  p2pHostByteLength: number;
  apiHostByteLength: number;
  payloadByteLength: number;
  expected: {
    payloadHex: string;
    payloadHash: string;
    signature: string;
  };
  beaconFile: BeaconFileV1;
}

export interface VectorFile {
  protocol: string;
  protocolVersion: number;
  magic: string;
  hashAlgorithm: string;
  signatureAlgorithm: string;
  keys: {
    transportPrivateKey: string;
    transportPublicKey: string;
    mainPrivateKey: string;
    mainPublicKey: string;
  };
  cases: VectorCase[];
}

/** The committed, fixed test vectors. Never regenerate these from the SDK. */
export const vectors: VectorFile = JSON.parse(
  readFileSync(join(here, 'vectors', 'beacon-v1.json'), 'utf8'),
) as VectorFile;

export function vectorCase(name: string): VectorCase {
  const found = vectors.cases.find((entry) => entry.name === name);
  if (!found) throw new Error(`unknown test vector: ${name}`);
  return found;
}

/** Converts a vector's JSON payload into a canonical in-memory payload. */
export function toPayload(testCase: VectorCase): BeaconPayloadV1 {
  return {
    generationHash: testCase.payload.generationHash,
    transportPublicKey: testCase.payload.transportPublicKey,
    mainPublicKey: testCase.payload.mainPublicKey,
    height: BigInt(testCase.payload.height),
    blockHash: testCase.payload.blockHash,
    blockTimestamp: BigInt(testCase.payload.blockTimestamp),
    p2pHost: testCase.payload.p2pHost,
    p2pPort: testCase.payload.p2pPort,
    apiHost: testCase.payload.apiHost,
    apiPort: testCase.payload.apiPort,
    apiScheme: testCase.payload.apiScheme,
  };
}

/** The reference vector used by most tests. */
export const primary = vectorCase('primary');

/** Deep clone helper that keeps JSON files independent between tests. */
export function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

/** Flips one bit in the byte at `index` of a hex string. */
export function tamperHexByte(hex: string, index: number, xor = 0x01): string {
  const bytes = Buffer.from(hex, 'hex');
  const original = bytes[index];
  if (original === undefined) throw new Error(`index ${index} out of range`);
  bytes[index] = original ^ xor;
  return bytes.toString('hex').toUpperCase();
}
