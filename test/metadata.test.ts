import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import {
  BEACON_ANCHOR_LOGICAL_KEY_PREFIX,
  BEACON_DISCOVERY_LOGICAL_KEY,
  SYMBOL_METADATA_VALUE_MAX_BYTES,
  beaconAnchorLogicalKey,
  beaconAnchorValueSize,
  beaconMetadataKeyToHex,
  encodeBeaconAnchorValue,
  encodeBeaconDiscoveryValue,
  getBeaconAnchorMetadataKey,
  getBeaconAnchorMetadataKeyHex,
  getBeaconDiscoveryMetadataKey,
  getBeaconDiscoveryMetadataKeyHex,
  looksLikeBeaconAnchorValue,
  normalizeScopedMetadataKey,
  validateBeaconAnchorMetadata,
  validateBeaconDiscoveryMetadata,
} from '../src/index.js';
import { clone, primary, vectors } from './helpers.js';

const here = dirname(fileURLToPath(import.meta.url));

interface MetadataVectors {
  discovery: {
    logicalKey: string;
    scopedMetadataKey: string;
    scopedMetadataKeyHex: string;
    value: string;
    valueByteLength: number;
  };
  anchor: {
    logicalKeyPrefix: string;
    cases: Array<{
      name: string;
      payloadHash: string;
      logicalKey: string;
      scopedMetadataKey: string;
      scopedMetadataKeyHex: string;
      value: string;
      valueByteLength: number;
    }>;
  };
}

/** Committed, fixed metadata vectors. Never regenerate these to fix a test. */
const metadataVectors: MetadataVectors = JSON.parse(
  readFileSync(join(here, 'vectors', 'metadata-v1.json'), 'utf8'),
) as MetadataVectors;

const REGISTRY = 'TDMWQY3ZI6QIVCXOMV7BOLXDBHTJ3IMBPFYIUJQ';
const OTHER = 'TCVGWYU2YYD4SFRIRIYZCE6WFRMSYQ4CIGCDVIQ';

const anchorParts = {
  payloadHash: primary.expected.payloadHash,
  payloadHex: primary.expected.payloadHex,
  signature: primary.expected.signature,
};

describe('metadata keys', () => {
  /**
   * The discovery key is how a Beacon Registry is found on a chain nobody has
   * described in advance. If this number ever moved, every registry already
   * on chain would become invisible - so it is pinned here, not derived.
   */
  it('derives the fixed discovery scoped key', () => {
    expect(BEACON_DISCOVERY_LOGICAL_KEY).toBe('BNL_BEACON_DISCOVERY_V1');
    expect(getBeaconDiscoveryMetadataKeyHex()).toBe('8F285C8B3C63E040');
    expect(getBeaconDiscoveryMetadataKey().toString()).toBe(
      metadataVectors.discovery.scopedMetadataKey,
    );
    expect(getBeaconDiscoveryMetadataKeyHex()).toBe(
      metadataVectors.discovery.scopedMetadataKeyHex,
    );
  });

  it('derives anchor keys from the payload hash alone', () => {
    for (const testCase of metadataVectors.anchor.cases) {
      expect(beaconAnchorLogicalKey(testCase.payloadHash)).toBe(testCase.logicalKey);
      expect(getBeaconAnchorMetadataKey(testCase.payloadHash).toString()).toBe(
        testCase.scopedMetadataKey,
      );
      expect(getBeaconAnchorMetadataKeyHex(testCase.payloadHash)).toBe(
        testCase.scopedMetadataKeyHex,
      );
    }
  });

  it('uses the stated logical key format', () => {
    expect(BEACON_ANCHOR_LOGICAL_KEY_PREFIX).toBe('BNL_BEACON_ANCHOR_V1:');
    expect(beaconAnchorLogicalKey(anchorParts.payloadHash)).toBe(
      `BNL_BEACON_ANCHOR_V1:${anchorParts.payloadHash}`,
    );
  });

  /**
   * Same Beacon, same key - that is what makes a duplicate anchor detectable
   * at all. Nothing time-based or random may enter the derivation.
   */
  it('gives the same key whether the hash was written upper or lower case', () => {
    const upper = anchorParts.payloadHash.toUpperCase();
    const lower = anchorParts.payloadHash.toLowerCase();
    expect(getBeaconAnchorMetadataKey(lower)).toBe(getBeaconAnchorMetadataKey(upper));
    expect(beaconAnchorLogicalKey(lower)).toBe(beaconAnchorLogicalKey(upper));
    // The logical key always carries the upper-case form, so two callers
    // spelling the hash differently still derive one key.
    expect(beaconAnchorLogicalKey(lower)).toContain(upper);
  });

  /** Hex is hex everywhere in this SDK: no `0x`, no whitespace, no padding. */
  it('does not quietly accept a decorated hash', () => {
    expect(() => getBeaconAnchorMetadataKey(`0x${anchorParts.payloadHash}`)).toThrow();
    expect(() => getBeaconAnchorMetadataKey(` ${anchorParts.payloadHash}`)).toThrow();
  });

  it('gives different keys for different Beacons', () => {
    const keys = new Set(
      metadataVectors.anchor.cases.map((testCase) => testCase.scopedMetadataKeyHex),
    );
    expect(keys.size).toBe(metadataVectors.anchor.cases.length);
    expect(keys.has(getBeaconDiscoveryMetadataKeyHex())).toBe(false);
  });

  it('rejects a payload hash that is not a 32-byte hash', () => {
    expect(() => getBeaconAnchorMetadataKey('not-a-hash')).toThrow();
    expect(() => getBeaconAnchorMetadataKey('AABB')).toThrow();
    expect(() => getBeaconAnchorMetadataKey('')).toThrow();
  });

  it('renders and reads back the key in the shape REST uses', () => {
    const key = getBeaconDiscoveryMetadataKey();
    const hex = beaconMetadataKeyToHex(key);
    expect(hex).toHaveLength(16);
    expect(normalizeScopedMetadataKey(hex)).toBe(key);
    expect(normalizeScopedMetadataKey(key)).toBe(key);
    expect(normalizeScopedMetadataKey(key.toString())).toBe(key);
  });
});

describe('discovery metadata', () => {
  const value = encodeBeaconDiscoveryValue();

  it('encodes the two v1 fields and nothing else', () => {
    expect(JSON.parse(value)).toEqual({ protocol: 'BNL_BEACON_DISCOVERY', version: 1 });
    expect(value).toBe(metadataVectors.discovery.value);
    // The registry address is the source and target of the transaction; a copy
    // inside the value could only ever disagree with it.
    expect(value).not.toContain('address');
    expect(value).not.toContain('registry');
  });

  it('accepts a well-formed self-declaration', () => {
    const result = validateBeaconDiscoveryMetadata(value, {
      scopedMetadataKey: getBeaconDiscoveryMetadataKey(),
      sourceAddress: REGISTRY,
      targetAddress: REGISTRY,
    });
    expect(result.valid).toBe(true);
    expect(result.protocolValid).toBe(true);
    expect(result.versionValid).toBe(true);
    expect(result.keyValid).toBe(true);
    expect(result.selfDeclared).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('validates the value alone when no placement is supplied', () => {
    const result = validateBeaconDiscoveryMetadata(value);
    expect(result.valid).toBe(true);
    expect(result.keyValid).toBeNull();
    expect(result.selfDeclared).toBeNull();
  });

  /** The JSON is not signed, so its byte layout carries no meaning. */
  it('ignores whitespace, indentation and key order', () => {
    const reordered = JSON.stringify({ version: 1, protocol: 'BNL_BEACON_DISCOVERY' });
    const indented = JSON.stringify({ protocol: 'BNL_BEACON_DISCOVERY', version: 1 }, null, 4);
    expect(validateBeaconDiscoveryMetadata(reordered).valid).toBe(true);
    expect(validateBeaconDiscoveryMetadata(indented).valid).toBe(true);
    expect(validateBeaconDiscoveryMetadata(`  ${indented}  `).valid).toBe(true);
  });

  /** Otherwise every future field would be a breaking change. */
  it('accepts unknown fields as long as protocol and version hold', () => {
    const withExtra = JSON.stringify({
      protocol: 'BNL_BEACON_DISCOVERY',
      version: 1,
      futureField: 'something a later version added',
    });
    expect(validateBeaconDiscoveryMetadata(withExtra).valid).toBe(true);
  });

  it('rejects a record attached by someone else', () => {
    const result = validateBeaconDiscoveryMetadata(value, {
      sourceAddress: OTHER,
      targetAddress: REGISTRY,
    });
    expect(result.valid).toBe(false);
    expect(result.selfDeclared).toBe(false);
    expect(result.errors.map((error) => error.code)).toContain('METADATA_NOT_SELF_DECLARED');
  });

  it('rejects a record under the wrong scoped key', () => {
    const result = validateBeaconDiscoveryMetadata(value, {
      scopedMetadataKey: getBeaconAnchorMetadataKey(anchorParts.payloadHash),
      sourceAddress: REGISTRY,
      targetAddress: REGISTRY,
    });
    expect(result.valid).toBe(false);
    expect(result.keyValid).toBe(false);
    expect(result.errors.map((error) => error.code)).toContain('METADATA_KEY_MISMATCH');
  });

  it('rejects a wrong protocol, a wrong version and broken JSON', () => {
    const wrongProtocol = validateBeaconDiscoveryMetadata(
      JSON.stringify({ protocol: 'SOMETHING_ELSE', version: 1 }),
    );
    expect(wrongProtocol.valid).toBe(false);
    expect(wrongProtocol.errors.map((error) => error.code)).toContain('INVALID_METADATA_PROTOCOL');

    const wrongVersion = validateBeaconDiscoveryMetadata(
      JSON.stringify({ protocol: 'BNL_BEACON_DISCOVERY', version: 2 }),
    );
    expect(wrongVersion.valid).toBe(false);
    expect(wrongVersion.errors.map((error) => error.code)).toContain(
      'UNSUPPORTED_METADATA_VERSION',
    );

    // "1" is a different statement from 1, and accepting both would make the
    // version check meaningless.
    const stringVersion = validateBeaconDiscoveryMetadata(
      JSON.stringify({ protocol: 'BNL_BEACON_DISCOVERY', version: '1' }),
    );
    expect(stringVersion.valid).toBe(false);

    const brokenJson = validateBeaconDiscoveryMetadata('{ not json');
    expect(brokenJson.valid).toBe(false);
    expect(brokenJson.formatValid).toBe(false);

    expect(validateBeaconDiscoveryMetadata('[]').valid).toBe(false);
    expect(validateBeaconDiscoveryMetadata('null').valid).toBe(false);
    expect(validateBeaconDiscoveryMetadata('"BNL_BEACON_DISCOVERY"').valid).toBe(false);
  });

  it('never throws on hostile input', () => {
    const huge = `{"protocol":"BNL_BEACON_DISCOVERY","version":1,"pad":"${'A'.repeat(200000)}"}`;
    const result = validateBeaconDiscoveryMetadata(huge);
    expect(result.valid).toBe(false);
    expect(result.errors.map((error) => error.code)).toContain('METADATA_VALUE_TOO_LARGE');
  });
});

describe('anchor metadata', () => {
  const value = encodeBeaconAnchorValue(anchorParts);
  const key = getBeaconAnchorMetadataKey(anchorParts.payloadHash);

  it('encodes exactly the five v1 fields, in a fixed order', () => {
    expect(Object.keys(JSON.parse(value))).toEqual([
      'protocol',
      'version',
      'payloadHash',
      'payloadHex',
      'signature',
    ]);
    expect(value).toBe(metadataVectors.anchor.cases[0]?.value);
  });

  /** Everything else is decodable from payloadHex; a copy could disagree. */
  it('does not repeat anything the payload already carries', () => {
    const parsed = JSON.parse(value) as Record<string, unknown>;
    for (const field of [
      'generationHash',
      'transportPublicKey',
      'mainPublicKey',
      'p2pHost',
      'p2pPort',
      'apiHost',
      'apiPort',
      'apiScheme',
      'height',
      'blockHash',
      'blockTimestamp',
    ]) {
      expect(parsed[field]).toBeUndefined();
    }
  });

  it('accepts a well-formed anchor under its own key', () => {
    const result = validateBeaconAnchorMetadata(value, { scopedMetadataKey: key });
    expect(result.valid).toBe(true);
    expect(result.payloadValid).toBe(true);
    expect(result.signatureValid).toBe(true);
    expect(result.keyValid).toBe(true);
    expect(result.errors).toHaveLength(0);

    // The Beacon comes back out of the record, decoded from payloadHex.
    expect(result.payload?.transportPublicKey).toBe(primary.payload.transportPublicKey);
    expect(result.payload?.apiHost).toBe(primary.payload.apiHost);
    expect(result.payload?.height.toString()).toBe(primary.payload.height);
  });

  it('accepts the hex rendering of the key that REST returns', () => {
    const result = validateBeaconAnchorMetadata(value, {
      scopedMetadataKey: getBeaconAnchorMetadataKeyHex(anchorParts.payloadHash),
    });
    expect(result.valid).toBe(true);
    expect(result.keyValid).toBe(true);
  });

  it('rejects a Beacon filed under another Beacon key', () => {
    const otherCase = metadataVectors.anchor.cases[1];
    const result = validateBeaconAnchorMetadata(value, {
      scopedMetadataKey: otherCase?.scopedMetadataKeyHex,
    });
    expect(result.valid).toBe(false);
    expect(result.keyValid).toBe(false);
    expect(result.errors.map((error) => error.code)).toContain('METADATA_KEY_MISMATCH');
  });

  it('rejects every tampered field', () => {
    const cases: Array<[string, (record: Record<string, unknown>) => void, string]> = [
      [
        'payloadHash',
        (record) => {
          record['payloadHash'] = `FF${String(record['payloadHash']).slice(2)}`;
        },
        'PAYLOAD_HASH_MISMATCH',
      ],
      [
        'payloadHex',
        (record) => {
          const hex = String(record['payloadHex']);
          record['payloadHex'] = `${hex.slice(0, -2)}${hex.slice(-2) === '00' ? '01' : '00'}`;
        },
        'PAYLOAD_HASH_MISMATCH',
      ],
      [
        'signature',
        (record) => {
          const signature = String(record['signature']);
          record['signature'] = `${signature[0] === 'A' ? 'B' : 'A'}${signature.slice(1)}`;
        },
        'SIGNATURE_INVALID',
      ],
      [
        'protocol',
        (record) => {
          record['protocol'] = 'BNL_BEACON_ANCHOR_X';
        },
        'INVALID_METADATA_PROTOCOL',
      ],
      [
        'version',
        (record) => {
          record['version'] = 2;
        },
        'UNSUPPORTED_METADATA_VERSION',
      ],
      [
        'payloadHex is not hex',
        (record) => {
          record['payloadHex'] = 'ZZZZ';
        },
        'INVALID_HEX',
      ],
      [
        'signature is truncated',
        (record) => {
          record['signature'] = String(record['signature']).slice(0, 32);
        },
        'INVALID_SIGNATURE_FORMAT',
      ],
    ];

    for (const [name, mutate, expectedCode] of cases) {
      const record = clone(JSON.parse(value) as Record<string, unknown>);
      mutate(record);
      const result = validateBeaconAnchorMetadata(JSON.stringify(record), {
        scopedMetadataKey: key,
      });
      expect(result.valid, name).toBe(false);
      expect(result.errors.map((error) => error.code), name).toContain(expectedCode);
    }
  });

  it('rejects broken JSON and non-objects without throwing', () => {
    expect(validateBeaconAnchorMetadata('{ not json').valid).toBe(false);
    expect(validateBeaconAnchorMetadata('[]').valid).toBe(false);
    expect(validateBeaconAnchorMetadata('null').valid).toBe(false);
    expect(validateBeaconAnchorMetadata(12345).valid).toBe(false);
  });

  it('caps the JSON it will even look at', () => {
    const huge = `{"protocol":"BNL_BEACON_ANCHOR","version":1,"pad":"${'A'.repeat(200000)}"}`;
    const result = validateBeaconAnchorMetadata(huge);
    expect(result.valid).toBe(false);
    expect(result.errors.map((error) => error.code)).toContain('METADATA_VALUE_TOO_LARGE');
  });

  it('measures the value in bytes against the network ceiling', () => {
    const size = beaconAnchorValueSize(anchorParts);
    expect(size.bytes).toBe(metadataVectors.anchor.cases[0]?.valueByteLength);
    expect(size.maxBytes).toBe(SYMBOL_METADATA_VALUE_MAX_BYTES);
    expect(size.fits).toBe(true);

    // A network configured lower must be reported as not fitting.
    expect(beaconAnchorValueSize(anchorParts, 128).fits).toBe(false);
  });

  it('measures every vector against the ceiling', () => {
    for (const testCase of metadataVectors.anchor.cases) {
      expect(testCase.valueByteLength).toBeLessThanOrEqual(SYMBOL_METADATA_VALUE_MAX_BYTES);
    }
  });

  /** A registry may hold unrelated metadata; the filter must be cheap. */
  it('pre-filters candidates without verifying them', () => {
    expect(looksLikeBeaconAnchorValue(value)).toBe(true);
    expect(looksLikeBeaconAnchorValue('{"protocol":"SOMETHING","version":1}')).toBe(false);
    expect(looksLikeBeaconAnchorValue('{ not json')).toBe(false);
    expect(looksLikeBeaconAnchorValue(encodeBeaconDiscoveryValue())).toBe(false);

    // A candidate that looks right but does not verify still has to fail the
    // real validation.
    const forged = JSON.stringify({
      protocol: 'BNL_BEACON_ANCHOR',
      version: 1,
      payloadHash: anchorParts.payloadHash,
      payloadHex: anchorParts.payloadHex,
      signature: '00'.repeat(64),
    });
    expect(looksLikeBeaconAnchorValue(forged)).toBe(true);
    expect(validateBeaconAnchorMetadata(forged).valid).toBe(false);
  });

  it('builds the same record for every committed vector', () => {
    for (const [index, testCase] of metadataVectors.anchor.cases.entries()) {
      const source = vectors.cases[index];
      expect(source).toBeDefined();
      const encoded = encodeBeaconAnchorValue({
        payloadHash: source!.expected.payloadHash,
        payloadHex: source!.expected.payloadHex,
        signature: source!.expected.signature,
      });
      expect(encoded).toBe(testCase.value);
      const result = validateBeaconAnchorMetadata(encoded, {
        scopedMetadataKey: testCase.scopedMetadataKeyHex,
      });
      expect(result.valid, testCase.name).toBe(true);
    }
  });
});

describe('duplicate anchors', () => {
  /**
   * The same Beacon on the same registry lands on the same key, so a second
   * attempt is visible as a duplicate instead of quietly creating a second
   * record - or overwriting an unrelated one.
   */
  it('collides on source, target and key for the same Beacon', () => {
    const first = {
      source: REGISTRY,
      target: REGISTRY,
      key: getBeaconAnchorMetadataKey(anchorParts.payloadHash),
    };
    const second = {
      source: REGISTRY,
      target: REGISTRY,
      key: getBeaconAnchorMetadataKey(anchorParts.payloadHash.toLowerCase()),
    };
    expect(second).toEqual(first);
  });

  it('does not collide for a different Beacon on the same registry', () => {
    const other = metadataVectors.anchor.cases[1];
    expect(getBeaconAnchorMetadataKeyHex(anchorParts.payloadHash)).not.toBe(
      other?.scopedMetadataKeyHex,
    );
  });
});
