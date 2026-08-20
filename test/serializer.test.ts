import { describe, expect, it } from 'vitest';

import {
  BEACON_FIXED_SIZE,
  BeaconError,
  BeaconErrorCode,
  API_SCHEME_CODES,
  MAX_HOST_BYTE_LENGTH,
  OFFSET_BLOCK_HASH,
  OFFSET_BLOCK_TIMESTAMP,
  OFFSET_GENERATION_HASH,
  OFFSET_HEIGHT,
  OFFSET_HOST,
  OFFSET_HOST_LENGTH,
  OFFSET_MAIN_PUBLIC_KEY,
  OFFSET_TRANSPORT_PUBLIC_KEY,
  bytesToHex,
  deserializeBeaconPayload,
  offsetOfApiPort,
  offsetOfApiScheme,
  offsetOfP2pPort,
  readUint16LE,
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
  const uint16le = (value: number): string =>
    `${(value & 0xff).toString(16).padStart(2, '0')}${((value >> 8) & 0xff)
      .toString(16)
      .padStart(2, '0')}`.toUpperCase();

  const hostBytes = Buffer.from(input.host, 'utf8');

  return [
    '424E4C42', // magic "BNLB"
    '01', // version
    input.generationHash,
    input.transportPublicKey,
    input.mainPublicKey,
    uint64le(input.height),
    input.blockHash,
    uint64le(input.blockTimestamp),
    uint16le(hostBytes.length),
    hostBytes.toString('hex').toUpperCase(),
    uint16le(input.p2pPort),
    uint16le(input.apiPort),
    API_SCHEME_CODES[input.apiScheme].toString(16).padStart(2, '0').toUpperCase(),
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
    const hostLength = Buffer.byteLength(payload.host, 'utf8');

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
    expect(readUint16LE(bytes, OFFSET_HOST_LENGTH)).toBe(hostLength);
    expect(Buffer.from(bytes.subarray(OFFSET_HOST, OFFSET_HOST + hostLength)).toString('utf8')).toBe(
      payload.host,
    );
    expect(readUint16LE(bytes, offsetOfP2pPort(hostLength))).toBe(payload.p2pPort);
    expect(readUint16LE(bytes, offsetOfApiPort(hostLength))).toBe(payload.apiPort);
    expect(bytes[offsetOfApiScheme(hostLength)]).toBe(API_SCHEME_CODES[payload.apiScheme]);
    expect(bytes.length).toBe(BEACON_FIXED_SIZE + hostLength);
  });

  it('places the trailer immediately after the host', () => {
    const hostLength = Buffer.byteLength(payload.host, 'utf8');
    expect(offsetOfP2pPort(hostLength)).toBe(OFFSET_HOST + hostLength);
    expect(offsetOfApiPort(hostLength)).toBe(OFFSET_HOST + hostLength + 2);
    expect(offsetOfApiScheme(hostLength)).toBe(OFFSET_HOST + hostLength + 4);
    expect(serializeBeaconPayload(payload).length).toBe(offsetOfApiScheme(hostLength) + 1);
  });

  it('encodes apiScheme as a single byte', () => {
    const httpBytes = serializeBeaconPayload({ ...payload, host: 'a', apiScheme: 'http' });
    const httpsBytes = serializeBeaconPayload({ ...payload, host: 'a', apiScheme: 'https' });

    expect(httpBytes[offsetOfApiScheme(1)]).toBe(0x00);
    expect(httpsBytes[offsetOfApiScheme(1)]).toBe(0x01);
    expect(httpBytes.length).toBe(httpsBytes.length);
    expect(deserializeBeaconPayload(httpsBytes).apiScheme).toBe('https');
  });

  it('normalizes apiScheme casing', () => {
    expect(
      serializeBeaconPayloadToHex({ ...payload, apiScheme: 'HTTPS' }),
    ).toBe(serializeBeaconPayloadToHex({ ...payload, apiScheme: 'https' }));
    expect(deserializeBeaconPayload(
      serializeBeaconPayload({ ...payload, apiScheme: 'HtTp' }),
    ).apiScheme).toBe('http');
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

  it('writes uint16 fields little-endian', () => {
    const bytes = serializeBeaconPayload({ ...payload, host: 'a', p2pPort: 7900, apiPort: 3000 });
    // 7900 = 0x1EDC -> DC 1E ; 3000 = 0x0BB8 -> B8 0B
    expect(Array.from(bytes.subarray(offsetOfP2pPort(1), offsetOfP2pPort(1) + 2))).toEqual([
      0xdc, 0x1e,
    ]);
    expect(Array.from(bytes.subarray(offsetOfApiPort(1), offsetOfApiPort(1) + 2))).toEqual([
      0xb8, 0x0b,
    ]);
    expect(Array.from(bytes.subarray(OFFSET_HOST_LENGTH, OFFSET_HOST_LENGTH + 2))).toEqual([1, 0]);
  });

  it('supports the full uint64 range and the full port range', () => {
    const max = 18446744073709551615n;
    const bytes = serializeBeaconPayload({
      ...payload,
      height: max,
      blockTimestamp: max,
      p2pPort: 1,
      apiPort: 65535,
    });
    expect(Array.from(bytes.subarray(OFFSET_HEIGHT, OFFSET_HEIGHT + 8))).toEqual(
      new Array(8).fill(255),
    );

    const decoded = deserializeBeaconPayload(bytes);
    expect(decoded.height).toBe(max);
    expect(decoded.p2pPort).toBe(1);
    expect(decoded.apiPort).toBe(65535);
  });

  it('writes hostLength as a UTF-8 byte count, not a character count', () => {
    const host = 'ノード.example';
    const bytes = serializeBeaconPayload({ ...payload, host });

    expect(host.length).toBe(11);
    expect(readUint16LE(bytes, OFFSET_HOST_LENGTH)).toBe(17);
    expect(Buffer.from(bytes.subarray(OFFSET_HOST, OFFSET_HOST + 17)).toString('utf8')).toBe(host);
  });

  it('accepts lower-case hex, decimal-string uint64 and decimal-string ports', () => {
    const lenient = serializeBeaconPayloadToHex({
      generationHash: primary.payload.generationHash.toLowerCase(),
      transportPublicKey: primary.payload.transportPublicKey.toLowerCase(),
      mainPublicKey: primary.payload.mainPublicKey.toLowerCase(),
      height: primary.payload.height,
      blockHash: primary.payload.blockHash.toLowerCase(),
      blockTimestamp: primary.payload.blockTimestamp,
      host: primary.payload.host,
      p2pPort: String(primary.payload.p2pPort),
      apiPort: String(primary.payload.apiPort),
      apiScheme: primary.payload.apiScheme.toUpperCase(),
    });
    expect(lenient).toBe(primary.expected.payloadHex);
  });

  it('rejects a host longer than the protocol maximum', () => {
    expect(() =>
      serializeBeaconPayload({ ...payload, host: 'a'.repeat(MAX_HOST_BYTE_LENGTH + 1) }),
    ).toThrowError(
      expect.objectContaining({ code: BeaconErrorCode.INVALID_HOST }) as unknown as Error,
    );
  });

  it('accepts a host of exactly the maximum length', () => {
    const host = 'a'.repeat(MAX_HOST_BYTE_LENGTH);
    const bytes = serializeBeaconPayload({ ...payload, host });
    expect(bytes.length).toBe(BEACON_FIXED_SIZE + MAX_HOST_BYTE_LENGTH);
    expect(deserializeBeaconPayload(bytes).host).toBe(host);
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

  it('returns bigint for uint64 fields, number for ports and a lower-case scheme', () => {
    const decoded = deserializeBeaconPayload(serializeBeaconPayload(payload));
    expect(typeof decoded.height).toBe('bigint');
    expect(typeof decoded.blockTimestamp).toBe('bigint');
    expect(typeof decoded.p2pPort).toBe('number');
    expect(typeof decoded.apiPort).toBe('number');
    expect(decoded.apiScheme).toBe(payload.apiScheme);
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
