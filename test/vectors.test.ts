import { describe, expect, it } from 'vitest';

import {
  BEACON_FIXED_SIZE,
  createBeaconHashHex,
  createBeaconPackage,
  createPrivateKeySigner,
  decodeBeaconFile,
  deriveTransportPublicKey,
  encodeBeaconFile,
  serializeBeaconPayloadToHex,
  validateBeaconFile,
  validateBeaconPackage,
} from '../src/index.js';
import { toPayload, vectors } from './helpers.js';

/**
 * These vectors are the contract between BNL and BEYOND: two independent
 * implementations must produce the same bytes, hash and signature from the
 * same input. They are committed and must never be regenerated to make a
 * failing test pass.
 */
describe('fixed test vectors', () => {
  const signer = createPrivateKeySigner(vectors.keys.transportPrivateKey);

  it('declares the protocol parameters it was generated with', () => {
    expect(vectors.protocol).toBe('BNL_BEACON');
    expect(vectors.protocolVersion).toBe(1);
    expect(vectors.magic).toBe('BNLB');
    expect(vectors.hashAlgorithm).toBe('SHA3-256');
    expect(vectors.cases.length).toBeGreaterThanOrEqual(5);
  });

  it('derives the documented public keys from the documented private keys', () => {
    expect(deriveTransportPublicKey(vectors.keys.transportPrivateKey)).toBe(
      vectors.keys.transportPublicKey,
    );
    expect(deriveTransportPublicKey(vectors.keys.mainPrivateKey)).toBe(vectors.keys.mainPublicKey);
  });

  for (const testCase of vectors.cases) {
    describe(testCase.name, () => {
      const payload = toPayload(testCase);

      it('serializes to the fixed payloadHex', () => {
        expect(serializeBeaconPayloadToHex(payload)).toBe(testCase.expected.payloadHex);
        expect(testCase.expected.payloadHex.length / 2).toBe(
          BEACON_FIXED_SIZE + testCase.p2pHostByteLength + testCase.apiHostByteLength,
        );
        expect(testCase.expected.payloadHex.length / 2).toBe(testCase.payloadByteLength);
      });

      it('hashes to the fixed payloadHash', () => {
        expect(createBeaconHashHex(payload)).toBe(testCase.expected.payloadHash);
      });

      it('signs to the fixed signature', async () => {
        const pkg = await createBeaconPackage(payload, signer);
        expect(pkg.signature).toBe(testCase.expected.signature);
      });

      it('encodes to the fixed beacon file', async () => {
        const pkg = await createBeaconPackage(payload, signer);
        expect(encodeBeaconFile(pkg)).toEqual(testCase.beaconFile);
      });

      it('validates offline, end to end', () => {
        expect(validateBeaconFile(testCase.beaconFile).valid).toBe(true);

        const decoded = decodeBeaconFile(testCase.beaconFile);
        expect(decoded.payload).toEqual(payload);
        expect(validateBeaconPackage(decoded).valid).toBe(true);
      });
    });
  }
});
