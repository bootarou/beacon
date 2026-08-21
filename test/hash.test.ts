import { describe, expect, it } from 'vitest';

import {
  bytesToHex,
  createBeaconHash,
  createBeaconHashHex,
  hashPayloadBytes,
  serializeBeaconPayload,
  sha3_256,
  sha3_256Hex,
} from '../src/index.js';
import { toPayload, vectors } from './helpers.js';

describe('sha3_256', () => {
  it('is FIPS 202 SHA3-256, not Keccak-256', () => {
    // Known SHA3-256 digests. Keccak-256 of "" would be C5D2460186F7...
    expect(sha3_256Hex(new Uint8Array())).toBe(
      'A7FFC6F8BF1ED76651C14756A061D662F580FF4DE43B49FA82D80A4B80F8434A',
    );
    expect(sha3_256Hex(new TextEncoder().encode('abc'))).toBe(
      '3A985DA74FE225B2045C172D6BD390BD855F086E3E9D525B46BFE24511431532',
    );
  });

  it('produces 32 bytes', () => {
    expect(sha3_256(new Uint8Array([1, 2, 3])).length).toBe(32);
  });
});

describe('createBeaconHash', () => {
  it('hashes exactly the canonical payload binary', () => {
    for (const testCase of vectors.cases) {
      const payload = toPayload(testCase);
      const bytes = serializeBeaconPayload(payload);

      expect(bytesToHex(createBeaconHash(payload)), testCase.name).toBe(
        bytesToHex(sha3_256(bytes)),
      );
      expect(bytesToHex(hashPayloadBytes(bytes)), testCase.name).toBe(bytesToHex(sha3_256(bytes)));
    }
  });

  it('reproduces every committed payload hash', () => {
    for (const testCase of vectors.cases) {
      expect(createBeaconHashHex(toPayload(testCase)), testCase.name).toBe(
        testCase.expected.payloadHash,
      );
    }
  });

  it('covers the magic and version bytes', () => {
    const payload = toPayload(vectors.cases[0]!);
    const bytes = serializeBeaconPayload(payload);
    const tampered = Uint8Array.from(bytes);
    tampered[4] = 0x02; // version byte

    expect(bytesToHex(sha3_256(tampered))).not.toBe(createBeaconHashHex(payload));
  });

  it('changes when any single field changes', () => {
    const payload = toPayload(vectors.cases[0]!);
    const baseline = createBeaconHashHex(payload);

    const mutations = [
      { ...payload, height: payload.height + 1n },
      { ...payload, blockTimestamp: payload.blockTimestamp + 1n },
      { ...payload, p2pHost: `beacon-${payload.p2pHost}` },
      { ...payload, p2pPort: payload.p2pPort + 1 },
      { ...payload, apiPort: payload.apiPort + 1 },
      { ...payload, apiScheme: payload.apiScheme === 'http' ? 'https' : 'http' },
      {
        ...payload,
        blockHash: `${payload.blockHash.slice(0, 63)}${payload.blockHash.endsWith('8') ? '9' : '8'}`,
      },
      {
        ...payload,
        generationHash: `${payload.generationHash.slice(0, 63)}${
          payload.generationHash.endsWith('6') ? '7' : '6'
        }`,
      },
    ];

    for (const mutation of mutations) {
      expect(createBeaconHashHex(mutation)).not.toBe(baseline);
    }
  });
});
