import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

// Imported directly, as an *independent* reference implementation: these tests
// must fail if the Beacon SDK ever drifts from what symbol-sdk produces.
import { PrivateKey, PublicKey, Signature } from 'symbol-sdk';
import { KeyPair, Verifier } from 'symbol-sdk/symbol';

import {
  createBeaconHash,
  createBeaconPackage,
  createPrivateKeySigner,
  deriveTransportPublicKey,
  hexToBytes,
  bytesToHex,
  signBeacon,
  validateBeaconPackage,
  verifyBeaconSignature,
  verifySignature,
  SymbolSdkBeaconSigner,
  type BeaconSigner,
} from '../src/index.js';
import { toPayload, vectors } from './helpers.js';

const here = dirname(fileURLToPath(import.meta.url));
const bootstrapFixture = JSON.parse(
  readFileSync(join(here, 'fixtures', 'symbol-bootstrap-transport-key.json'), 'utf8'),
) as { transport: { privateKey: string; publicKey: string } };

const TRANSPORT_PRIVATE_KEY = vectors.keys.transportPrivateKey;
const primaryCase = vectors.cases[0]!;
const payload = toPayload(primaryCase);

/** Signs with symbol-sdk only - no Beacon SDK code involved. */
function symbolSignDirect(privateKeyHex: string, message: Uint8Array): Uint8Array {
  const keyPair = new KeyPair(new PrivateKey(privateKeyHex));
  return new Uint8Array(keyPair.sign(message).bytes);
}

/** Verifies with symbol-sdk only - no Beacon SDK code involved. */
function symbolVerifyDirect(
  publicKeyHex: string,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  const verifier = new Verifier(new PublicKey(publicKeyHex));
  return verifier.verify(message, new Signature(signature));
}

describe('Test A: public key derivation matches symbol-sdk', () => {
  it('derives the same public key symbol-sdk does', () => {
    const symbolPublicKey = new KeyPair(new PrivateKey(TRANSPORT_PRIVATE_KEY)).publicKey.toString();

    expect(deriveTransportPublicKey(TRANSPORT_PRIVATE_KEY)).toBe(symbolPublicKey);
    expect(createPrivateKeySigner(TRANSPORT_PRIVATE_KEY).getPublicKey()).toBe(symbolPublicKey);
    expect(vectors.keys.transportPublicKey).toBe(symbolPublicKey);
  });

  it('matches on the official Symbol test-keys vector', () => {
    const privateKey = '575DBB3062267EFF57C970A336EBBC8FBCFE12C5BD3ED7BC11EB0481D7704CED';
    const expected = '2E834140FD66CF87B254A693A2C7862C819217B676D3943267156625E816EC6F';

    expect(new KeyPair(new PrivateKey(privateKey)).publicKey.toString()).toBe(expected);
    expect(deriveTransportPublicKey(privateKey)).toBe(expected);
  });

  it('matches for every key in the committed vectors', () => {
    for (const [privateKeyHex, publicKeyHex] of [
      [vectors.keys.transportPrivateKey, vectors.keys.transportPublicKey],
      [vectors.keys.mainPrivateKey, vectors.keys.mainPublicKey],
    ] as const) {
      expect(new KeyPair(new PrivateKey(privateKeyHex)).publicKey.toString()).toBe(publicKeyHex);
      expect(deriveTransportPublicKey(privateKeyHex)).toBe(publicKeyHex);
    }
  });
});

describe('Test B: symbol-sdk signature verifies in the Beacon SDK', () => {
  it('accepts a signature produced directly by symbol-sdk', () => {
    const hash = createBeaconHash(payload);
    const signature = symbolSignDirect(TRANSPORT_PRIVATE_KEY, hash);

    expect(verifyBeaconSignature(payload, signature)).toBe(true);
    expect(verifySignature(hash, signature, payload.transportPublicKey)).toBe(true);
  });

  it('accepts a whole package assembled around a symbol-sdk signature', () => {
    const hash = createBeaconHash(payload);
    const result = validateBeaconPackage({
      version: 1,
      payload: primaryCase.payload,
      payloadHex: primaryCase.expected.payloadHex,
      payloadHash: primaryCase.expected.payloadHash,
      signature: bytesToHex(symbolSignDirect(TRANSPORT_PRIVATE_KEY, hash)),
    });

    expect(result.valid).toBe(true);
    expect(result.signatureValid).toBe(true);
  });

  it('rejects a symbol-sdk signature made with a different key', () => {
    const hash = createBeaconHash(payload);
    const foreign = symbolSignDirect(vectors.keys.mainPrivateKey, hash);
    expect(verifyBeaconSignature(payload, foreign)).toBe(false);
  });

  it('works for every committed vector', () => {
    for (const testCase of vectors.cases) {
      const hash = createBeaconHash(toPayload(testCase));
      const signature = symbolSignDirect(TRANSPORT_PRIVATE_KEY, hash);
      expect(verifyBeaconSignature(toPayload(testCase), signature), testCase.name).toBe(true);
    }
  });
});

describe('Test C: Beacon SDK signature verifies in symbol-sdk', () => {
  it('produces a signature symbol-sdk accepts', async () => {
    const signer = createPrivateKeySigner(TRANSPORT_PRIVATE_KEY);
    const signature = await signBeacon(payload, signer);

    expect(
      symbolVerifyDirect(vectors.keys.transportPublicKey, createBeaconHash(payload), signature),
    ).toBe(true);
  });

  it('produces the same bytes symbol-sdk would produce', async () => {
    // Ed25519 is deterministic, so the two implementations must agree exactly.
    const signer = createPrivateKeySigner(TRANSPORT_PRIVATE_KEY);
    for (const testCase of vectors.cases) {
      const hash = createBeaconHash(toPayload(testCase));
      expect(bytesToHex(await signBeacon(toPayload(testCase), signer)), testCase.name).toBe(
        bytesToHex(symbolSignDirect(TRANSPORT_PRIVATE_KEY, hash)),
      );
    }
  });

  it('has every committed vector signature verify under symbol-sdk', () => {
    for (const testCase of vectors.cases) {
      const hash = createBeaconHash(toPayload(testCase));
      expect(
        symbolVerifyDirect(
          vectors.keys.transportPublicKey,
          hash,
          hexToBytes(testCase.expected.signature),
        ),
        testCase.name,
      ).toBe(true);
    }
  });

  it('has a package built by createBeaconPackage verify under symbol-sdk', async () => {
    const signer = createPrivateKeySigner(TRANSPORT_PRIVATE_KEY);
    const pkg = await createBeaconPackage(payload, signer);

    expect(
      symbolVerifyDirect(
        pkg.payload.transportPublicKey,
        hexToBytes(pkg.payloadHash),
        hexToBytes(pkg.signature),
      ),
    ).toBe(true);
  });

  it('has symbol-sdk reject a Beacon signature over different bytes', async () => {
    const signer = createPrivateKeySigner(TRANSPORT_PRIVATE_KEY);
    const signature = await signBeacon(payload, signer);
    const otherHash = createBeaconHash({ ...payload, height: payload.height + 1n });

    expect(symbolVerifyDirect(vectors.keys.transportPublicKey, otherHash, signature)).toBe(false);
  });
});

describe('Test D: symbol-bootstrap transport key format', () => {
  const { privateKey, publicKey } = bootstrapFixture.transport;

  it('accepts the 64-hex private key symbol-bootstrap writes', () => {
    expect(privateKey).toMatch(/^[0-9A-F]{64}$/);
    expect(publicKey).toMatch(/^[0-9A-F]{64}$/);
    expect(deriveTransportPublicKey(privateKey)).toBe(publicKey);
    expect(new KeyPair(new PrivateKey(privateKey)).publicKey.toString()).toBe(publicKey);
  });

  it('accepts the same key as 32 raw bytes', () => {
    expect(deriveTransportPublicKey(hexToBytes(privateKey))).toBe(publicKey);
    expect(createPrivateKeySigner(hexToBytes(privateKey)).getPublicKey()).toBe(publicKey);
  });

  it('accepts a lower-case private key', () => {
    expect(deriveTransportPublicKey(privateKey.toLowerCase())).toBe(publicKey);
  });

  it('signs a full Beacon with that key, end to end', async () => {
    const signer = createPrivateKeySigner(privateKey);
    const nodePayload = { ...payload, transportPublicKey: signer.getPublicKey() };
    const pkg = await createBeaconPackage(nodePayload, signer);

    expect(validateBeaconPackage(pkg).valid).toBe(true);
    expect(
      symbolVerifyDirect(publicKey, hexToBytes(pkg.payloadHash), hexToBytes(pkg.signature)),
    ).toBe(true);
  });
});

describe('signer abstraction still holds', () => {
  it('is the Symbol SDK implementation behind the interface', () => {
    const signer = createPrivateKeySigner(TRANSPORT_PRIVATE_KEY);
    expect(signer).toBeInstanceOf(SymbolSdkBeaconSigner);
  });

  it('still accepts a foreign signer implementation', async () => {
    // An external/hardware signer only has to satisfy the interface; it does
    // not have to use symbol-sdk, or even be synchronous.
    const external: BeaconSigner = {
      getPublicKey: async () => vectors.keys.transportPublicKey,
      sign: async (hash) => symbolSignDirect(TRANSPORT_PRIVATE_KEY, hash),
    };
    const pkg = await createBeaconPackage(payload, external);

    expect(pkg.signature).toBe(primaryCase.expected.signature);
    expect(validateBeaconPackage(pkg).valid).toBe(true);
  });

  it('never leaks the private key through the signer', () => {
    const signer = createPrivateKeySigner(TRANSPORT_PRIVATE_KEY);
    const rendered = `${String(signer)} ${JSON.stringify(signer)}`;

    expect(rendered).not.toContain(TRANSPORT_PRIVATE_KEY);
    expect(rendered).toContain(vectors.keys.transportPublicKey);
  });

  it('cannot sign once destroyed', () => {
    const signer = createPrivateKeySigner(bootstrapFixture.transport.privateKey);
    signer.destroy();
    expect(() => signer.sign(createBeaconHash(payload))).toThrowError();
  });
});
