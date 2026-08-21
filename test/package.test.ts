import { describe, expect, it } from 'vitest';

import {
  BEACON_FILE_PROTOCOL,
  BeaconError,
  BeaconErrorCode,
  beaconPackageFromParts,
  createBeaconPackage,
  assertValidBeaconPackage,
  createPrivateKeySigner,
  decodeBeaconFile,
  encodeBeaconFile,
  encodeBeaconFileJson,
  isValidBeaconPayload,
  parseBeaconFileJson,
  parseBeaconPackage,
  prepareBeaconSigning,
  readBeaconVersion,
  serializeBeaconPayload,
  validateBeaconFile,
  validateBeaconPackage,
  verifyBeacon,
  type BeaconSigner,
} from '../src/index.js';
import { clone, toPayload, vectors } from './helpers.js';

const signer = createPrivateKeySigner(vectors.keys.transportPrivateKey);
const primaryCase = vectors.cases[0]!;
const payload = toPayload(primaryCase);
const goodPackageInput = {
  version: 1,
  payload: primaryCase.payload,
  payloadHex: primaryCase.expected.payloadHex,
  payloadHash: primaryCase.expected.payloadHash,
  signature: primaryCase.expected.signature,
};

describe('createBeaconPackage', () => {
  it('reproduces every committed vector', async () => {
    for (const testCase of vectors.cases) {
      const pkg = await createBeaconPackage(toPayload(testCase), signer);
      expect(pkg.version, testCase.name).toBe(1);
      expect(pkg.payloadHex, testCase.name).toBe(testCase.expected.payloadHex);
      expect(pkg.payloadHash, testCase.name).toBe(testCase.expected.payloadHash);
      expect(pkg.signature, testCase.name).toBe(testCase.expected.signature);
    }
  });

  it('freezes the signed package so it cannot be edited afterwards', async () => {
    const pkg = await createBeaconPackage(payload, signer);
    expect(Object.isFrozen(pkg)).toBe(true);
    expect(Object.isFrozen(pkg.payload)).toBe(true);
    expect(() => {
      (pkg as { payloadHex: string }).payloadHex = 'DEADBEEF';
    }).toThrowError();
  });

  it('refuses to sign a payload that claims a different transport key', async () => {
    const foreign = { ...payload, transportPublicKey: vectors.keys.mainPublicKey };
    await expect(createBeaconPackage(foreign, signer)).rejects.toMatchObject({
      code: BeaconErrorCode.TRANSPORT_PUBLIC_KEY_MISMATCH,
    });
  });

  it('detects a signer that produces a signature it cannot verify', async () => {
    const broken: BeaconSigner = {
      getPublicKey: () => vectors.keys.transportPublicKey,
      sign: () => new Uint8Array(64),
    };
    await expect(createBeaconPackage(payload, broken)).rejects.toMatchObject({
      code: BeaconErrorCode.SIGNATURE_INVALID,
    });
  });

  it('normalizes lenient input into a canonical package', async () => {
    const pkg = await createBeaconPackage(
      {
        generationHash: primaryCase.payload.generationHash.toLowerCase(),
        transportPublicKey: primaryCase.payload.transportPublicKey.toLowerCase(),
        mainPublicKey: primaryCase.payload.mainPublicKey.toLowerCase(),
        height: primaryCase.payload.height,
        blockHash: primaryCase.payload.blockHash.toLowerCase(),
        blockTimestamp: Number(primaryCase.payload.blockTimestamp),
        p2pHost: primaryCase.payload.p2pHost,
        apiHost: primaryCase.payload.apiHost,
        p2pPort: String(primaryCase.payload.p2pPort),
        apiPort: String(primaryCase.payload.apiPort),
        apiScheme: primaryCase.payload.apiScheme.toUpperCase(),
      },
      signer,
    );
    expect(pkg.payloadHex).toBe(primaryCase.expected.payloadHex);
    expect(pkg.payload.height).toBe(BigInt(primaryCase.payload.height));
  });
});

describe('prepareBeaconSigning + beaconPackageFromParts', () => {
  it('supports two-step signing with an external signer', async () => {
    const prepared = prepareBeaconSigning(payload);
    expect(prepared.payloadHex).toBe(primaryCase.expected.payloadHex);
    expect(prepared.payloadHashHex).toBe(primaryCase.expected.payloadHash);

    const signature = signer.sign(prepared.payloadHash);
    const pkg = beaconPackageFromParts(prepared.payloadHex, signature);

    expect(pkg.signature).toBe(primaryCase.expected.signature);
    expect(validateBeaconPackage(pkg).valid).toBe(true);
  });
});

describe('validateBeaconPackage', () => {
  it('validates a genuine package entirely offline', async () => {
    const pkg = await createBeaconPackage(payload, signer);
    const result = validateBeaconPackage(pkg);

    expect(result).toMatchObject({
      valid: true,
      formatValid: true,
      payloadHashValid: true,
      signatureValid: true,
      metadataMatchesPayload: true,
    });
    expect(result.errors).toEqual([]);
    expect(result.payload).toEqual(payload);
    expect(result.computedPayloadHash).toBe(primaryCase.expected.payloadHash);
  });

  it('is exposed as verifyBeacon too', async () => {
    const pkg = await createBeaconPackage(payload, signer);
    expect(verifyBeacon(pkg).valid).toBe(true);
  });

  it('accepts decimal-string metadata (as produced by JSON)', () => {
    expect(
      validateBeaconPackage({
        version: 1,
        payload: primaryCase.payload,
        payloadHex: primaryCase.expected.payloadHex,
        payloadHash: primaryCase.expected.payloadHash,
        signature: primaryCase.expected.signature,
      }).valid,
    ).toBe(true);
  });

  it('accepts lower-case hex in the proof fields', () => {
    expect(
      validateBeaconPackage({
        version: 1,
        payload: primaryCase.payload,
        payloadHex: primaryCase.expected.payloadHex.toLowerCase(),
        payloadHash: primaryCase.expected.payloadHash.toLowerCase(),
        signature: primaryCase.expected.signature.toLowerCase(),
      }).valid,
    ).toBe(true);
  });
});

describe('parseBeaconPackage', () => {
  it('rebuilds the payload from payloadHex, ignoring supplied metadata', () => {
    const pkg = parseBeaconPackage({
      version: 1,
      payload: {
        p2pHost: 'lies.example',
        apiHost: 'lies.example',
        p2pPort: 1,
        apiPort: 2,
        apiScheme: 'https',
      },
      payloadHex: primaryCase.expected.payloadHex,
      payloadHash: primaryCase.expected.payloadHash,
      signature: primaryCase.expected.signature,
    });
    expect(pkg.payload.p2pHost).toBe(primaryCase.payload.p2pHost);
    expect(pkg.payload.apiHost).toBe(primaryCase.payload.apiHost);
    expect(pkg.payload.p2pPort).toBe(primaryCase.payload.p2pPort);
    expect(pkg.payload.apiPort).toBe(primaryCase.payload.apiPort);
    expect(pkg.payload.apiScheme).toBe(primaryCase.payload.apiScheme);
    expect(pkg.payloadHash).toBe(primaryCase.expected.payloadHash);
  });

  it('rejects a declared payloadHash that disagrees with the bytes', () => {
    expect(() =>
      parseBeaconPackage({
        payloadHex: primaryCase.expected.payloadHex,
        payloadHash: vectors.cases[1]!.expected.payloadHash,
        signature: primaryCase.expected.signature,
      }),
    ).toThrowError(
      expect.objectContaining({ code: BeaconErrorCode.PAYLOAD_HASH_MISMATCH }) as unknown as Error,
    );
  });
});

describe('Beacon File', () => {
  it('encodes the envelope described by the specification', async () => {
    const pkg = await createBeaconPackage(payload, signer);
    const file = encodeBeaconFile(pkg);

    expect(file).toEqual(primaryCase.beaconFile);
    expect(file.protocol).toBe(BEACON_FILE_PROTOCOL);
    expect(file.version).toBe(1);
    expect(file.block.height).toBe(primaryCase.payload.height);
    expect(file.block.timestamp).toBe(primaryCase.payload.blockTimestamp);
    expect(file.node.p2pHost).toBe(primaryCase.payload.p2pHost);
    expect(file.node.apiHost).toBe(primaryCase.payload.apiHost);
    expect(file.node.p2pPort).toBe(primaryCase.payload.p2pPort);
    expect(file.node.apiPort).toBe(primaryCase.payload.apiPort);
    expect(file.node.apiScheme).toBe(primaryCase.payload.apiScheme);
    expect(typeof file.block.height).toBe('string');
    expect(typeof file.block.timestamp).toBe('string');
    expect(typeof file.node.p2pPort).toBe('number');
    expect(typeof file.node.apiPort).toBe('number');
  });

  it('round-trips through JSON text', async () => {
    const pkg = await createBeaconPackage(payload, signer);
    const json = encodeBeaconFileJson(pkg);
    const decoded = decodeBeaconFile(json);

    expect(decoded.payloadHex).toBe(pkg.payloadHex);
    expect(decoded.payloadHash).toBe(pkg.payloadHash);
    expect(decoded.signature).toBe(pkg.signature);
    expect(decoded.payload).toEqual(pkg.payload);
  });

  it('validates every committed beacon file', () => {
    for (const testCase of vectors.cases) {
      expect(validateBeaconFile(testCase.beaconFile).valid, testCase.name).toBe(true);
      expect(validateBeaconFile(JSON.stringify(testCase.beaconFile)).valid, testCase.name).toBe(
        true,
      );
    }
  });

  it('regenerates readable sections from payloadHex, never from the object', async () => {
    const pkg = await createBeaconPackage(payload, signer);
    const forged = {
      ...pkg,
      payload: {
        ...pkg.payload,
        p2pHost: 'attacker.example',
        apiHost: 'attacker.example',
        p2pPort: 1,
        apiScheme: 'https' as const,
        height: 1n,
      },
    };
    const file = encodeBeaconFile(forged);

    expect(file.node.p2pHost).toBe(primaryCase.payload.p2pHost);
    expect(file.node.apiHost).toBe(primaryCase.payload.apiHost);
    expect(file.node.p2pPort).toBe(primaryCase.payload.p2pPort);
    expect(file.node.apiScheme).toBe(primaryCase.payload.apiScheme);
    expect(file.block.height).toBe(primaryCase.payload.height);
    expect(validateBeaconFile(file).valid).toBe(true);
  });

  it('refuses to encode a package whose payloadHash is corrupt', async () => {
    const pkg = await createBeaconPackage(payload, signer);
    expect(() =>
      encodeBeaconFile({ ...pkg, payloadHash: vectors.cases[1]!.expected.payloadHash }),
    ).toThrowError(
      expect.objectContaining({ code: BeaconErrorCode.PAYLOAD_HASH_MISMATCH }) as unknown as Error,
    );
  });

  it('decodes to the payload carried by payloadHex', () => {
    const file = clone(primaryCase.beaconFile);
    const pkg = decodeBeaconFile(file);
    expect(pkg.payload).toEqual(payload);
    expect(Object.isFrozen(pkg)).toBe(true);
  });

  it('can skip validation only when explicitly asked', () => {
    const file = clone(primaryCase.beaconFile);
    file.node.p2pHost = 'tampered.example';

    expect(() => decodeBeaconFile(file)).toThrowError(BeaconError);
    const pkg = decodeBeaconFile(file, { validate: false });
    expect(pkg.payload.p2pHost).toBe(primaryCase.payload.p2pHost);
    expect(pkg.payload.apiHost).toBe(primaryCase.payload.apiHost);
  });
});

describe('strict helpers', () => {
  it('assertValidBeaconPackage returns a canonical frozen package', async () => {
    const pkg = await createBeaconPackage(payload, signer);
    const asserted = assertValidBeaconPackage({
      ...pkg,
      payloadHex: pkg.payloadHex.toLowerCase(),
      signature: pkg.signature.toLowerCase(),
    });

    expect(asserted.payloadHex).toBe(pkg.payloadHex);
    expect(asserted.signature).toBe(pkg.signature);
    expect(asserted.payload).toEqual(payload);
    expect(Object.isFrozen(asserted)).toBe(true);
  });

  it('assertValidBeaconPackage throws the first coded error', () => {
    try {
      assertValidBeaconPackage({ ...goodPackageInput, signature: 'AB' });
      expect.unreachable('should have thrown');
    } catch (error) {
      expect(error).toBeInstanceOf(BeaconError);
      expect((error as BeaconError).code).toBe(BeaconErrorCode.INVALID_SIGNATURE_FORMAT);
    }
  });

  it('readBeaconVersion reports the version byte', () => {
    const bytes = serializeBeaconPayload(payload);
    expect(readBeaconVersion(bytes)).toBe(1);
    bytes[4] = 0x09;
    expect(readBeaconVersion(bytes)).toBe(9); // reading is not validating
  });

  it('isValidBeaconPayload answers without throwing', () => {
    expect(isValidBeaconPayload(payload)).toBe(true);
    expect(isValidBeaconPayload({ ...payload, p2pHost: '' })).toBe(false);
    expect(isValidBeaconPayload({ ...payload, apiHost: '' })).toBe(false);
    expect(isValidBeaconPayload({ ...payload, p2pPort: 0 })).toBe(false);
    expect(isValidBeaconPayload({ ...payload, apiScheme: 'ftp' })).toBe(false);
    expect(isValidBeaconPayload(null)).toBe(false);
  });

  it('parseBeaconFileJson surfaces JSON errors as BeaconError', () => {
    expect(() => parseBeaconFileJson('{')).toThrowError(BeaconError);
  });
});
