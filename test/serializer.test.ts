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
  OFFSET_P2P_HOST,
  OFFSET_P2P_HOST_LENGTH,
  OFFSET_MAIN_PUBLIC_KEY,
  OFFSET_TRANSPORT_PUBLIC_KEY,
  bytesToHex,
  deserializeBeaconPayload,
  offsetOfApiHost,
  offsetOfApiHostLength,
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

  const p2pHostBytes = Buffer.from(input.p2pHost, 'utf8');
  const apiHostBytes = Buffer.from(input.apiHost, 'utf8');

  return [
    '424E4C42', // magic "BNLB"
    '01', // version
    input.generationHash,
    input.transportPublicKey,
    input.mainPublicKey,
    uint64le(input.height),
    input.blockHash,
    uint64le(input.blockTimestamp),
    uint16le(p2pHostBytes.length),
    p2pHostBytes.toString('hex').toUpperCase(),
    uint16le(input.p2pPort),
    uint16le(apiHostBytes.length),
    apiHostBytes.toString('hex').toUpperCase(),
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
    const p = Buffer.byteLength(payload.p2pHost, 'utf8');
    const a = Buffer.byteLength(payload.apiHost, 'utf8');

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
    expect(readUint16LE(bytes, OFFSET_P2P_HOST_LENGTH)).toBe(p);
    expect(Buffer.from(bytes.subarray(OFFSET_P2P_HOST, OFFSET_P2P_HOST + p)).toString('utf8')).toBe(
      payload.p2pHost,
    );
    expect(readUint16LE(bytes, offsetOfP2pPort(p))).toBe(payload.p2pPort);
    expect(readUint16LE(bytes, offsetOfApiHostLength(p))).toBe(a);
    expect(
      Buffer.from(bytes.subarray(offsetOfApiHost(p), offsetOfApiHost(p) + a)).toString('utf8'),
    ).toBe(payload.apiHost);
    expect(readUint16LE(bytes, offsetOfApiPort(p, a))).toBe(payload.apiPort);
    expect(bytes[offsetOfApiScheme(p, a)]).toBe(API_SCHEME_CODES[payload.apiScheme]);
    expect(bytes.length).toBe(BEACON_FIXED_SIZE + p + a);
  });

  it('lays each endpoint out as one contiguous run', () => {
    const p = Buffer.byteLength(payload.p2pHost, 'utf8');
    const a = Buffer.byteLength(payload.apiHost, 'utf8');
    // p2pHostLength | p2pHost | p2pPort | apiHostLength | apiHost | apiPort | apiScheme
    expect(offsetOfP2pPort(p)).toBe(OFFSET_P2P_HOST + p);
    expect(offsetOfApiHostLength(p)).toBe(OFFSET_P2P_HOST + p + 2);
    expect(offsetOfApiHost(p)).toBe(OFFSET_P2P_HOST + p + 4);
    expect(offsetOfApiPort(p, a)).toBe(OFFSET_P2P_HOST + p + 4 + a);
    expect(offsetOfApiScheme(p, a)).toBe(OFFSET_P2P_HOST + p + 6 + a);
    expect(serializeBeaconPayload(payload).length).toBe(offsetOfApiScheme(p, a) + 1);
  });

  it('encodes apiScheme as a single byte', () => {
    const httpBytes = serializeBeaconPayload({
      ...payload,
      p2pHost: 'a',
      apiHost: 'a',
      apiScheme: 'http',
    });
    const httpsBytes = serializeBeaconPayload({
      ...payload,
      p2pHost: 'a',
      apiHost: 'a',
      apiScheme: 'https',
    });

    expect(httpBytes[offsetOfApiScheme(1, 1)]).toBe(0x00);
    expect(httpsBytes[offsetOfApiScheme(1, 1)]).toBe(0x01);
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
    const bytes = serializeBeaconPayload({
      ...payload,
      p2pHost: 'a',
      apiHost: 'a',
      p2pPort: 7900,
      apiPort: 3000,
    });
    // 7900 = 0x1EDC -> DC 1E ; 3000 = 0x0BB8 -> B8 0B
    expect(Array.from(bytes.subarray(offsetOfP2pPort(1), offsetOfP2pPort(1) + 2))).toEqual([
      0xdc, 0x1e,
    ]);
    expect(
      Array.from(bytes.subarray(offsetOfApiPort(1, 1), offsetOfApiPort(1, 1) + 2)),
    ).toEqual([0xb8, 0x0b]);
    expect(Array.from(bytes.subarray(OFFSET_P2P_HOST_LENGTH, OFFSET_P2P_HOST_LENGTH + 2))).toEqual([
      1, 0,
    ]);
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

  it('writes each host length as a UTF-8 byte count, not a character count', () => {
    const host = 'ノード.example';
    const bytes = serializeBeaconPayload({ ...payload, p2pHost: host, apiHost: host });

    expect(host.length).toBe(11);
    expect(readUint16LE(bytes, OFFSET_P2P_HOST_LENGTH)).toBe(17);
    expect(Buffer.from(bytes.subarray(OFFSET_P2P_HOST, OFFSET_P2P_HOST + 17)).toString('utf8')).toBe(
      host,
    );
    expect(readUint16LE(bytes, offsetOfApiHostLength(17))).toBe(17);
  });

  it('accepts lower-case hex, decimal-string uint64 and decimal-string ports', () => {
    const lenient = serializeBeaconPayloadToHex({
      generationHash: primary.payload.generationHash.toLowerCase(),
      transportPublicKey: primary.payload.transportPublicKey.toLowerCase(),
      mainPublicKey: primary.payload.mainPublicKey.toLowerCase(),
      height: primary.payload.height,
      blockHash: primary.payload.blockHash.toLowerCase(),
      blockTimestamp: primary.payload.blockTimestamp,
      p2pHost: primary.payload.p2pHost,
      apiHost: primary.payload.apiHost,
      p2pPort: String(primary.payload.p2pPort),
      apiPort: String(primary.payload.apiPort),
      apiScheme: primary.payload.apiScheme.toUpperCase(),
    });
    expect(lenient).toBe(primary.expected.payloadHex);
  });

  it('rejects a p2pHost longer than the protocol maximum', () => {
    expect(() =>
      serializeBeaconPayload({ ...payload, p2pHost: 'a'.repeat(MAX_HOST_BYTE_LENGTH + 1) }),
    ).toThrowError(
      expect.objectContaining({ code: BeaconErrorCode.INVALID_P2P_HOST }) as unknown as Error,
    );
  });

  it('rejects an apiHost longer than the protocol maximum', () => {
    expect(() =>
      serializeBeaconPayload({ ...payload, apiHost: 'a'.repeat(MAX_HOST_BYTE_LENGTH + 1) }),
    ).toThrowError(
      expect.objectContaining({ code: BeaconErrorCode.INVALID_API_HOST }) as unknown as Error,
    );
  });

  it('accepts both hosts at exactly the maximum length', () => {
    const host = 'a'.repeat(MAX_HOST_BYTE_LENGTH);
    const bytes = serializeBeaconPayload({ ...payload, p2pHost: host, apiHost: host });
    expect(bytes.length).toBe(BEACON_FIXED_SIZE + MAX_HOST_BYTE_LENGTH * 2);
    const decoded = deserializeBeaconPayload(bytes);
    expect(decoded.p2pHost).toBe(host);
    expect(decoded.apiHost).toBe(host);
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
