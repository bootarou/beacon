/**
 * Regenerates test/vectors/metadata-v1.json from the built SDK.
 *
 * Like the payload vectors, this file is committed and treated as FIXED. The
 * scoped metadata keys are the whole point: a Beacon Registry is found by
 * searching a chain for one specific key, so if that number ever changed,
 * every registry already on chain would become invisible. The test-suite
 * compares against these values, so a change shows up as a failing test.
 *
 * Only run this when the metadata protocol is intentionally changed.
 *
 * Usage: npm run vectors:generate:metadata
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  BEACON_ANCHOR_LOGICAL_KEY_PREFIX,
  BEACON_ANCHOR_PROTOCOL,
  BEACON_ANCHOR_VERSION_V1,
  BEACON_DISCOVERY_LOGICAL_KEY,
  BEACON_DISCOVERY_PROTOCOL,
  BEACON_DISCOVERY_VERSION_V1,
  SYMBOL_METADATA_VALUE_MAX_BYTES,
  beaconAnchorLogicalKey,
  encodeBeaconAnchorValue,
  encodeBeaconDiscoveryValue,
  getBeaconAnchorMetadataKey,
  getBeaconAnchorMetadataKeyHex,
  getBeaconDiscoveryMetadataKey,
  getBeaconDiscoveryMetadataKeyHex,
} from '../dist/esm/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const payloadVectors = JSON.parse(
  readFileSync(join(here, '..', 'test', 'vectors', 'beacon-v1.json'), 'utf8'),
);
const outputPath = join(here, '..', 'test', 'vectors', 'metadata-v1.json');

const anchors = payloadVectors.cases.map((testCase) => {
  const parts = {
    payloadHash: testCase.expected.payloadHash,
    payloadHex: testCase.expected.payloadHex,
    signature: testCase.expected.signature,
  };
  const value = encodeBeaconAnchorValue(parts);
  return {
    name: testCase.name,
    payloadHash: parts.payloadHash,
    logicalKey: beaconAnchorLogicalKey(parts.payloadHash),
    scopedMetadataKey: getBeaconAnchorMetadataKey(parts.payloadHash).toString(),
    scopedMetadataKeyHex: getBeaconAnchorMetadataKeyHex(parts.payloadHash),
    value,
    valueByteLength: Buffer.byteLength(value, 'utf8'),
  };
});

const vectors = {
  protocol: 'BNL_BEACON_DISCOVERY_ANCHOR',
  protocolVersion: 1,
  keyDerivation:
    'symbol-sdk metadataGenerateKey(logicalKey): SHA3-256(utf8), first 8 bytes, ' +
    'high bit of byte 7 set, read as little-endian uint64',
  metadataValueMaxBytes: SYMBOL_METADATA_VALUE_MAX_BYTES,
  discovery: {
    logicalKey: BEACON_DISCOVERY_LOGICAL_KEY,
    scopedMetadataKey: getBeaconDiscoveryMetadataKey().toString(),
    scopedMetadataKeyHex: getBeaconDiscoveryMetadataKeyHex(),
    protocol: BEACON_DISCOVERY_PROTOCOL,
    version: BEACON_DISCOVERY_VERSION_V1,
    value: encodeBeaconDiscoveryValue(),
    valueByteLength: Buffer.byteLength(encodeBeaconDiscoveryValue(), 'utf8'),
    sourceEqualsTarget: true,
  },
  anchor: {
    logicalKeyPrefix: BEACON_ANCHOR_LOGICAL_KEY_PREFIX,
    protocol: BEACON_ANCHOR_PROTOCOL,
    version: BEACON_ANCHOR_VERSION_V1,
    cases: anchors,
  },
};

writeFileSync(outputPath, `${JSON.stringify(vectors, null, 2)}\n`, 'utf8');
console.log(`wrote metadata vectors to ${outputPath}`);
console.log(`  discovery scoped key: ${vectors.discovery.scopedMetadataKeyHex}`);
console.log(`  anchor cases: ${anchors.length}`);
