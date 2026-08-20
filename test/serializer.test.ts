import { describe, expect, it } from 'vitest';

import {
  BEACON_HEADER_SIZE,
  BeaconError,
  BeaconErrorCode,
  MAX_ENDPOINT_BYTE_LENGTH,
  OFFSET_BLOCK_HASH,
  OFFSET_BLOCK_TIMESTAMP,
  OFFSET_ENDPOINT,
  OFFSET_ENDPOINT_LENGTH,
  OFFSET_GENERATION_HASH,
  OFFSET_HEIGHT,
  OFFSET_MAIN_PUBLIC_KEY,
  OFFSET_TRANSPORT_PUBLIC_KEY,
  bytesToHex,
  deserializeBeaconPayload,
  serializeBeaconPayload,
  serializeBeaconPayloadToHex,
  type BeaconPayloadV1,
} from '../src/index.js';
import { primary, toPayload, vectors } from './helpers.js';

const payload = toPayload(primary);

/**
 * Builds the canonical binary by hand, without touching the serializer, so a
 * mistake in the serializer's offsets or endianness cannot be self-confirming.
 */
function buildExpectedHex(input: BeaconPayloadV1): string {
  const uint64le = (value: bigint): string => {
    let out = '';
    let remaining = value;
    for (let i = 0; i < 8; i += 1) {
      out += (remaining & 0xffn).toString(16).padStart(2, '0');
      remaining >>= 8n;
    }
    return out.toUpperCase();
  };
  const endpointBytes = Buffer.from(input.endpoint, 'utf8');
  const endpointLength = endpointBytes.length;
  const uint16le = `${(endpointLength & 0xff).toString(16).padStart(2, '0')}${((endpointLength >> 8) & 0xff)
    .toString(16)
    .padStart(2, '0')}`.toUpperCase();

  return [
    '424E4C42', // magic "BNLB"
    '01', // version
    input.generationHash,
    input.transportPublicKey,
    input.mainPublicKey,
    uint64le(input.height),
    input.blockHash,
    uint64le(input.blockTimestamp),
    uint16le,
    endpointBytes.toString('hex').toUpperCase(),
  ].join('');
}

describe('serializeBeaconPayload', () => {
  it('matches an independently constructed canonical binary', () => {
    expect(serializeBeaconPayloadToHex(payload)).toBe(buildExpectedHex(payload));
  });

  it('reproduces every committed test vector', () => {
    for (const testCase of vectors.cases) {
      const hex = serializeBeaconPayloadToHex(toPayload(testCase));
      expect(hex, testCase.name).toBe(testCase.expected.payloadHex);
      expect(hex, testCase.name).toBe(buildExpectedHex(toPayload(testCase)));
    }
  });

  it('places every field at the offset the specification requires', () => {
    const bytes = serializeBeaconPayload(payload);

    expect(bytesToHex(bytes.subarray(0, 4))).toBe('424E4C42');
    expect(bytes[4]).toBe(0x01);
    expect(bytesToHex(bytes.subarray(OFFSET_GENERATION_HASH, OFFSET_GENERATION_HASH + 32))).toBe(
      payload.generationHash,
    );
    expect(
      bytesToHex(bytes.subarray(OFFSET_TRANSPORT_PUBLIC_KEY, OFFSET_TRANSPORT_PUBLIC_KEY + 32)),
    ).toBe(payload.transportPublicKey);
    expect(bytesToHex(bytes.subarray(OFFSET_MAIN_PUBLIC_KEY, OFFSET_MAIN_PUBLIC_KEY + 32))).toBe(
      payload.mainPublicKey,
    );
    expect(bytesToHex(bytes.subarray(OFFSET_BLOCK_HASH, OFFSET_BLOCK_HASH + 32))).toBe(
      payload.blockHash,
    );
    expect(bytes.length).toBe(BEACON_HEADER_SIZE + Buffer.byteLength(payload.endpoint, 'utf8'));
  });

  it('writes uint64 fields little-endian', () => {
    const bytes = serializeBeaconPayload({ ...payload, height: 1n, blockTimestamp: 258n });
    expect(Array.from(bytes.subarray(OFFSET_HEIGHT, OFFSET_HEIGHT + 8))).toEqual([
      1, 0, 0, 0, 0, 0, 0, 0,
    ]);
    expect(Array.from(bytes.subarray(OFFSET_BLOCK_TIMESTAMP, OFFSET_BLOCK_TIMESTAMP + 8))).toEqual([
      2, 1, 0, 0, 0, 0, 0, 0,
    ]);
  });

  it('supports the full uint64 range', () => {
    const max = 18446744073709551615n;
    const bytes = serializeBeaconPayload({ ...payload, height: max, blockTimestamp: max });
    expect(Array.from(bytes.subarray(OFFSET_HEIGHT, OFFSET_HEIGHT + 8))).toEqual(
      new Array(8).fill(255),
    );
    expect(deserializeBeaconPayload(bytes).height).toBe(max);
  });

  it('writes endpointLength as a UTF-8 byte count, not a character count', () => {
    const endpoint = 'ノード.example:7900';
    const bytes = serializeBeaconPayload({ ...payload, endpoint });
    const declared =
      (bytes[OFFSET_ENDPOINT_LENGTH] as number) | ((bytes[OFFSET_ENDPOINT_LENGTH + 1] as number) << 8);

    expect(endpoint.length).toBe(16);
    expect(declared).toBe(22);
    expect(Buffer.from(bytes.subarray(OFFSET_ENDPOINT)).toString('utf8')).toBe(endpoint);
  });

  it('accepts lower-case hex and decimal-string uint64 input', () => {
    const lenient = serializeBeaconPayloadToHex({
      generationHash: primary.payload.generationHash.toLowerCase(),
      transportPublicKey: primary.payload.transportPublicKey.toLowerCase(),
      mainPublicKey: primary.payload.mainPublicKey.toLowerCase(),
      height: primary.payload.height,
      blockHash: primary.payload.blockHash.toLowerCase(),
      blockTimestamp: primary.payload.blockTimestamp,
      endpoint: primary.payload.endpoint,
    });
    expect(lenient).toBe(primary.expected.payloadHex);
  });

  it('rejects an endpoint longer than the protocol maximum', () => {
    expect(() =>
      serializeBeaconPayload({ ...payload, endpoint: 'a'.repeat(MAX_ENDPOINT_BYTE_LENGTH + 1) }),
    ).toThrowError(
      expect.objectContaining({ code: BeaconErrorCode.INVALID_ENDPOINT }) as unknown as Error,
    );
  });

  it('accepts an endpoint of exactly the maximum length', () => {
    const endpoint = 'a'.repeat(MAX_ENDPOINT_BYTE_LENGTH);
    const bytes = serializeBeaconPayload({ ...payload, endpoint });
    expect(bytes.length).toBe(BEACON_HEADER_SIZE + MAX_ENDPOINT_BYTE_LENGTH);
    expect(deserializeBeaconPayload(bytes).endpoint).toBe(endpoint);
  });
});

describe('deserializeBeaconPayload', () => {
  it('round-trips every committed vector without loss', () => {
    for (const testCase of vectors.cases) {
      const original = toPayload(testCase);
      const decoded = deserializeBeaconPayload(serializeBeaconPayload(original));
      expect(decoded, testCase.name).toEqual(original);
      expect(serializeBeaconPayloadToHex(decoded), testCase.name).toBe(
        testCase.expected.payloadHex,
      );
    }
  });

  it('decodes to canonical upper-case hex regardless of input casing', () => {
    const decoded = deserializeBeaconPayload(
      serializeBeaconPayload({ ...payload, blockHash: payload.blockHash.toLowerCase() }),
    );
    expect(decoded.blockHash).toBe(payload.blockHash.toUpperCase());
  });

  it('returns bigint for uint64 fields', () => {
    const decoded = deserializeBeaconPayload(serializeBeaconPayload(payload));
    expect(typeof decoded.height).toBe('bigint');
    expect(typeof decoded.blockTimestamp).toBe('bigint');
  });

  it('throws BeaconError instances', () => {
    try {
      deserializeBeaconPayload(new Uint8Array(10));
      expect.unreachable('should have thrown');
    } catch (error) {
      expect(error).toBeInstanceOf(BeaconError);
      expect((error as BeaconError).code).toBe(BeaconErrorCode.INVALID_PAYLOAD_LENGTH);
    }
  });
});
