/**
 * Regenerates test/vectors/beacon-v1.json from the built SDK.
 *
 * The generated file is committed and is treated as FIXED: the test-suite
 * compares against it byte for byte, so any future change to the canonical
 * format shows up as a failing test rather than a silently updated vector.
 * Only run this when the protocol version is intentionally changed.
 *
 * Every key here is a throw-away test key. Never use them anywhere real.
 *
 * Usage: npm run vectors:generate
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  createBeaconPackage,
  createPrivateKeySigner,
  deriveTransportPublicKey,
  encodeBeaconFile,
} from '../dist/esm/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const outputPath = join(here, '..', 'test', 'vectors', 'beacon-v1.json');

// --- fixed, publicly known TEST keys ---------------------------------------
const TRANSPORT_PRIVATE_KEY = '0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A69788796A5B4C3D2E1F0';
const MAIN_PRIVATE_KEY = '1122334455667788990AABBCCDDEEFF01122334455667788990AABBCCDDEEFF0';

const TRANSPORT_PUBLIC_KEY = deriveTransportPublicKey(TRANSPORT_PRIVATE_KEY);
const MAIN_PUBLIC_KEY = deriveTransportPublicKey(MAIN_PRIVATE_KEY);

// Symbol mainnet generation hash - a realistic, publicly known value.
const GENERATION_HASH = '57F7DA205008026C776CB6AED843393F04CD458E0AA2D9F1D5F31A402072B2D6';
const BLOCK_HASH = '6E9E8B2A1C4D5F70819293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8';

const cases = [
  {
    name: 'primary',
    description: 'Reference vector: FQDN host, ordinary height and timestamp.',
    payload: {
      generationHash: GENERATION_HASH,
      transportPublicKey: TRANSPORT_PUBLIC_KEY,
      mainPublicKey: MAIN_PUBLIC_KEY,
      height: 12345678n,
      blockHash: BLOCK_HASH,
      blockTimestamp: 1234567890123n,
      p2pHost: 'node.example.com',
      apiHost: 'node.example.com',
      p2pPort: 7900,
      apiPort: 3000,
      apiScheme: 'http',
    },
  },
  {
    name: 'ipv4-host',
    description: 'IPv4 literal host.',
    payload: {
      generationHash: GENERATION_HASH,
      transportPublicKey: TRANSPORT_PUBLIC_KEY,
      mainPublicKey: MAIN_PUBLIC_KEY,
      height: 1n,
      blockHash: BLOCK_HASH,
      blockTimestamp: 0n,
      p2pHost: '203.0.113.10',
      apiHost: '203.0.113.10',
      p2pPort: 7900,
      apiPort: 3000,
      apiScheme: 'http',
    },
  },
  {
    name: 'ipv6-host',
    description: 'Bare IPv6 literal host - no brackets, because the port is a separate field.',
    payload: {
      generationHash: GENERATION_HASH,
      transportPublicKey: TRANSPORT_PUBLIC_KEY,
      mainPublicKey: MAIN_PUBLIC_KEY,
      height: 999999999n,
      blockHash: BLOCK_HASH,
      blockTimestamp: 1700000000000n,
      p2pHost: '2001:db8::1',
      apiHost: '2001:db8::1',
      p2pPort: 7900,
      apiPort: 3000,
      apiScheme: 'http',
    },
  },
  {
    name: 'boundary',
    description:
      'Boundary vector: both uint64 fields at 2^64-1, 1-byte hosts, lowest and highest port.',
    payload: {
      generationHash: GENERATION_HASH,
      transportPublicKey: TRANSPORT_PUBLIC_KEY,
      mainPublicKey: MAIN_PUBLIC_KEY,
      height: 18446744073709551615n,
      blockHash: BLOCK_HASH,
      blockTimestamp: 18446744073709551615n,
      p2pHost: 'a',
      apiHost: 'a',
      p2pPort: 1,
      apiPort: 65535,
      apiScheme: 'http',
    },
  },
  {
    name: 'multibyte-host',
    description:
      'Non-ASCII host: the length prefixes count UTF-8 bytes (17), not characters (11).',
    payload: {
      generationHash: GENERATION_HASH,
      transportPublicKey: TRANSPORT_PUBLIC_KEY,
      mainPublicKey: MAIN_PUBLIC_KEY,
      height: 42n,
      blockHash: BLOCK_HASH,
      blockTimestamp: 42n,
      p2pHost: 'ノード.example',
      apiHost: 'ノード.example',
      p2pPort: 7900,
      apiPort: 3000,
      apiScheme: 'http',
    },
  },
  {
    name: 'https-api',
    description: 'REST API behind TLS: apiScheme https on the conventional 3001.',
    payload: {
      generationHash: GENERATION_HASH,
      transportPublicKey: TRANSPORT_PUBLIC_KEY,
      mainPublicKey: MAIN_PUBLIC_KEY,
      height: 5000000n,
      blockHash: BLOCK_HASH,
      blockTimestamp: 1700000000000n,
      p2pHost: 'secure.example.com',
      apiHost: 'secure.example.com',
      p2pPort: 7900,
      apiPort: 3001,
      apiScheme: 'https',
    },
  },
  {
    name: 'split-endpoints',
    description:
      'P2P and REST on different hosts: the node is reached directly on its IPv4 address, '
      + 'while the REST API is published through a proxy on a separate FQDN and TLS port. '
      + 'This is the case the two-host layout exists for.',
    payload: {
      generationHash: GENERATION_HASH,
      transportPublicKey: TRANSPORT_PUBLIC_KEY,
      mainPublicKey: MAIN_PUBLIC_KEY,
      height: 987654n,
      blockHash: BLOCK_HASH,
      blockTimestamp: 1700000000000n,
      p2pHost: '203.0.113.10',
      p2pPort: 7900,
      apiHost: 'node.example.com',
      apiPort: 443,
      apiScheme: 'https',
    },
  },
];

const signer = createPrivateKeySigner(TRANSPORT_PRIVATE_KEY);

const vectors = {
  protocol: 'BNL_BEACON',
  protocolVersion: 1,
  magic: 'BNLB',
  hashAlgorithm: 'SHA3-256',
  signatureAlgorithm: 'Ed25519 (RFC 8032, SHA-512) - Symbol/Catapult compatible',
  signedData: 'SHA3-256 of the canonical payload binary (32 bytes)',
  apiSchemeCodes: { http: 0, https: 1 },
  warning: 'TEST KEYS ONLY. These private keys are public; never use them for anything real.',
  keys: {
    transportPrivateKey: TRANSPORT_PRIVATE_KEY,
    transportPublicKey: TRANSPORT_PUBLIC_KEY,
    mainPrivateKey: MAIN_PRIVATE_KEY,
    mainPublicKey: MAIN_PUBLIC_KEY,
  },
  cases: [],
};

for (const testCase of cases) {
  const pkg = await createBeaconPackage(testCase.payload, signer);
  vectors.cases.push({
    name: testCase.name,
    description: testCase.description,
    payload: {
      generationHash: testCase.payload.generationHash,
      transportPublicKey: testCase.payload.transportPublicKey,
      mainPublicKey: testCase.payload.mainPublicKey,
      height: testCase.payload.height.toString(),
      blockHash: testCase.payload.blockHash,
      blockTimestamp: testCase.payload.blockTimestamp.toString(),
      p2pHost: testCase.payload.p2pHost,
      p2pPort: testCase.payload.p2pPort,
      apiHost: testCase.payload.apiHost,
      apiPort: testCase.payload.apiPort,
      apiScheme: testCase.payload.apiScheme,
    },
    p2pHostByteLength: Buffer.byteLength(testCase.payload.p2pHost, 'utf8'),
    apiHostByteLength: Buffer.byteLength(testCase.payload.apiHost, 'utf8'),
    payloadByteLength: pkg.payloadHex.length / 2,
    expected: {
      payloadHex: pkg.payloadHex,
      payloadHash: pkg.payloadHash,
      signature: pkg.signature,
    },
    beaconFile: encodeBeaconFile(pkg),
  });
}

mkdirSync(dirname(outputPath), { recursive: true });
writeFileSync(outputPath, `${JSON.stringify(vectors, null, 2)}\n`, 'utf8');
console.log(`wrote ${vectors.cases.length} vectors to ${outputPath}`);
