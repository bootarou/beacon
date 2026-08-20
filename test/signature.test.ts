import { describe, expect, it } from 'vitest';

import {
  BeaconError,
  BeaconErrorCode,
  bytesToHex,
  createBeaconHash,
  createPrivateKeySigner,
  deriveTransportPublicKey,
  hexToBytes,
  isBeaconSigner,
  signBeacon,
  signBeaconToHex,
  verifyBeaconSignature,
  verifySignature,
  type BeaconSigner,
} from '../src/index.js';
import { toPayload, vectors } from './helpers.js';

const payload = toPayload(vectors.cases[0]!);
const signer = createPrivateKeySigner(vectors.keys.transportPrivateKey);

describe('Symbol / Catapult compatibility', () => {
  it('derives public keys the way Symbol does', () => {
    // Official Symbol test-keys vector (ed25519, SHA-512 based key derivation).
    expect(
      deriveTransportPublicKey('575DBB3062267EFF57C970A336EBBC8FBCFE12C5BD3ED7BC11EB0481D7704CED'),
    ).toBe('2E834140FD66CF87B254A693A2C7862C819217B676D3943267156625E816EC6F');
  });

  it('derives public keys the way RFC 8032 specifies', () => {
    // RFC 8032 section 7.1, TEST 1 key pair. Beacon only ever signs a 32-byte
    // hash, so the RFC's empty-message signature is not directly applicable;
    // the shared key derivation is what proves the same curve and hash.
    expect(
      deriveTransportPublicKey('9D61B19DEFFD5A60BA844AF492EC2CC44449C5697B326919703BAC031CAE7F60'),
    ).toBe('D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A');
  });

  it('produces deterministic signatures (no per-signature randomness)', async () => {
    const first = await signBeaconToHex(payload, signer);
    const second = await signBeaconToHex(payload, signer);
    expect(first).toBe(second);
    expect(first).toBe(vectors.cases[0]!.expected.signature);
  });
});

describe('LocalBeaconSigner', () => {
  it('implements the BeaconSigner interface', () => {
    expect(isBeaconSigner(signer)).toBe(true);
    expect(signer.getPublicKey()).toBe(vectors.keys.transportPublicKey);
  });

  it('never exposes the private key through string conversion', () => {
    const text = `${String(signer)} ${JSON.stringify(signer)} ${JSON.stringify({ signer })}`;
    expect(text).not.toContain(vectors.keys.transportPrivateKey);
    expect(text).toContain(vectors.keys.transportPublicKey);
  });

  it('rejects malformed private keys without echoing them', () => {
    try {
      createPrivateKeySigner('NOTHEX');
      expect.unreachable('should have thrown');
    } catch (error) {
      expect(error).toBeInstanceOf(BeaconError);
      expect((error as BeaconError).code).toBe(BeaconErrorCode.INVALID_PRIVATE_KEY);
      expect((error as BeaconError).message).not.toContain('NOTHEX');
    }
  });

  it('refuses to sign anything that is not a 32-byte hash', () => {
    expect(() => signer.sign(new Uint8Array(31))).toThrowError(BeaconError);
    expect(() => signer.sign(new Uint8Array(64))).toThrowError(BeaconError);
  });

  it('stops working once destroyed', () => {
    const throwaway = createPrivateKeySigner(vectors.keys.mainPrivateKey);
    throwaway.destroy();
    expect(() => throwaway.sign(new Uint8Array(32))).toThrowError(BeaconError);
  });
});

describe('signBeacon', () => {
  it('reproduces every committed signature (deterministic Ed25519)', async () => {
    for (const testCase of vectors.cases) {
      expect(await signBeaconToHex(toPayload(testCase), signer), testCase.name).toBe(
        testCase.expected.signature,
      );
    }
  });

  it('signs the payload hash, not the payload bytes', async () => {
    const signature = await signBeacon(payload, signer);
    const hash = createBeaconHash(payload);
    expect(verifySignature(hash, signature, vectors.keys.transportPublicKey)).toBe(true);
  });

  it('works with an arbitrary async signer implementation', async () => {
    const external: BeaconSigner = {
      getPublicKey: async () => vectors.keys.transportPublicKey,
      sign: async (hash) => signer.sign(hash),
    };
    expect(bytesToHex(await signBeacon(payload, external))).toBe(vectors.cases[0]!.expected.signature);
  });

  it('rejects a signer that returns a malformed signature', async () => {
    const broken: BeaconSigner = {
      getPublicKey: () => vectors.keys.transportPublicKey,
      sign: () => new Uint8Array(10),
    };
    await expect(signBeacon(payload, broken)).rejects.toThrowError(BeaconError);
  });

  it('rejects a value that is not a signer', async () => {
    await expect(signBeacon(payload, {} as BeaconSigner)).rejects.toThrowError(BeaconError);
  });
});

describe('verifyBeaconSignature', () => {
  it('accepts a genuine signature', () => {
    for (const testCase of vectors.cases) {
      expect(
        verifyBeaconSignature(toPayload(testCase), hexToBytes(testCase.expected.signature)),
        testCase.name,
      ).toBe(true);
    }
  });

  it('accepts a hex signature as well as bytes', () => {
    expect(verifyBeaconSignature(payload, vectors.cases[0]!.expected.signature)).toBe(true);
  });

  it('uses the transport public key carried by the payload', () => {
    const foreign = { ...payload, transportPublicKey: vectors.keys.mainPublicKey };
    expect(verifyBeaconSignature(foreign, vectors.cases[0]!.expected.signature)).toBe(false);
  });

  it('rejects a signature over a different payload', () => {
    const other = { ...payload, height: payload.height + 1n };
    expect(verifyBeaconSignature(other, vectors.cases[0]!.expected.signature)).toBe(false);
  });

  it('returns false instead of throwing for malformed input', () => {
    expect(verifyBeaconSignature(payload, 'ZZ')).toBe(false);
    expect(verifyBeaconSignature(payload, new Uint8Array(63))).toBe(false);
    expect(verifySignature(new Uint8Array(31), new Uint8Array(64), new Uint8Array(32))).toBe(false);
  });
});
