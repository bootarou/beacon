import { describe, expect, it } from 'vitest';

import {
  BEACON_HEADER_SIZE,
  BeaconError,
  BeaconErrorCode,
  MAX_ENDPOINT_BYTE_LENGTH,
  OFFSET_ENDPOINT_LENGTH,
  bytesToHex,
  decodeBeaconFile,
  deserializeBeaconPayload,
  deserializeBeaconPayloadFromHex,
  hexToBytes,
  serializeBeaconPayload,
  validateBeaconFile,
  validateBeaconPackage,
} from '../src/index.js';
import { clone, tamperHexByte, toPayload, vectors } from './helpers.js';

const primaryCase = vectors.cases[0]!;
const payload = toPayload(primaryCase);
const goodPackage = {
  version: 1,
  payload: primaryCase.payload,
  payloadHex: primaryCase.expected.payloadHex,
  payloadHash: primaryCase.expected.payloadHash,
  signature: primaryCase.expected.signature,
};

function expectCode(fn: () => unknown, code: BeaconErrorCode): void {
  try {
    fn();
    expect.unreachable(`expected ${code}`);
  } catch (error) {
    expect(error).toBeInstanceOf(BeaconError);
    expect((error as BeaconError).code).toBe(code);
  }
}

describe('canonical binary rejection', () => {
  it('rejects a bad magic', () => {
    const bytes = serializeBeaconPayload(payload);
    bytes[0] = 0x41;
    expectCode(() => deserializeBeaconPayload(bytes), BeaconErrorCode.INVALID_MAGIC);
  });

  it('rejects an unsupported version instead of guessing v1', () => {
    for (const version of [0x00, 0x02, 0x7f, 0xff]) {
      const bytes = serializeBeaconPayload(payload);
      bytes[4] = version;
      expectCode(() => deserializeBeaconPayload(bytes), BeaconErrorCode.UNSUPPORTED_VERSION);
    }
  });

  it('rejects a truncated payload', () => {
    const bytes = serializeBeaconPayload(payload);
    expectCode(
      () => deserializeBeaconPayload(bytes.subarray(0, bytes.length - 1)),
      BeaconErrorCode.INVALID_PAYLOAD_LENGTH,
    );
    expectCode(
      () => deserializeBeaconPayload(bytes.subarray(0, BEACON_HEADER_SIZE)),
      BeaconErrorCode.INVALID_PAYLOAD_LENGTH,
    );
    expectCode(() => deserializeBeaconPayload(new Uint8Array(0)), BeaconErrorCode.INVALID_PAYLOAD_LENGTH);
  });

  it('rejects trailing bytes appended after the endpoint', () => {
    const bytes = serializeBeaconPayload(payload);
    const extended = new Uint8Array(bytes.length + 1);
    extended.set(bytes, 0);
    extended[bytes.length] = 0x41;
    expectCode(() => deserializeBeaconPayload(extended), BeaconErrorCode.TRAILING_BYTES);
  });

  it('rejects a zero endpointLength', () => {
    const bytes = serializeBeaconPayload(payload);
    bytes[OFFSET_ENDPOINT_LENGTH] = 0;
    bytes[OFFSET_ENDPOINT_LENGTH + 1] = 0;
    expectCode(() => deserializeBeaconPayload(bytes), BeaconErrorCode.INVALID_ENDPOINT);
  });

  it('rejects an endpointLength beyond the protocol maximum', () => {
    const bytes = serializeBeaconPayload(payload);
    bytes[OFFSET_ENDPOINT_LENGTH] = 0xff;
    bytes[OFFSET_ENDPOINT_LENGTH + 1] = 0xff;
    expectCode(() => deserializeBeaconPayload(bytes), BeaconErrorCode.INVALID_ENDPOINT);
  });

  it('rejects an endpointLength that lies about the payload size', () => {
    const bytes = serializeBeaconPayload(payload);
    bytes[OFFSET_ENDPOINT_LENGTH] = 0x14; // one byte short of the real length
    expectCode(() => deserializeBeaconPayload(bytes), BeaconErrorCode.TRAILING_BYTES);

    const longer = serializeBeaconPayload(payload);
    longer[OFFSET_ENDPOINT_LENGTH] = 0x16; // one byte more than is present
    expectCode(() => deserializeBeaconPayload(longer), BeaconErrorCode.INVALID_PAYLOAD_LENGTH);
  });

  it('rejects invalid UTF-8 in the endpoint', () => {
    const bytes = serializeBeaconPayload(payload);
    bytes[BEACON_HEADER_SIZE] = 0xff; // never valid as a UTF-8 lead byte
    expectCode(() => deserializeBeaconPayload(bytes), BeaconErrorCode.INVALID_ENDPOINT);
  });

  it('rejects control characters in the endpoint', () => {
    const bytes = serializeBeaconPayload(payload);
    bytes[BEACON_HEADER_SIZE] = 0x0a; // newline
    expectCode(() => deserializeBeaconPayload(bytes), BeaconErrorCode.INVALID_ENDPOINT);
  });

  it('rejects malformed hex input', () => {
    expectCode(() => deserializeBeaconPayloadFromHex('XYZ'), BeaconErrorCode.INVALID_HEX);
    expectCode(
      () => deserializeBeaconPayloadFromHex(primaryCase.expected.payloadHex.slice(1)),
      BeaconErrorCode.INVALID_HEX,
    );
  });
});

describe('payload field rejection', () => {
  const badHex = ['', 'ZZ', '00', `${primaryCase.payload.blockHash}00`, 123, null, undefined];

  it('rejects malformed generationHash', () => {
    for (const value of badHex) {
      expectCode(
        () => serializeBeaconPayload({ ...payload, generationHash: value as string }),
        BeaconErrorCode.INVALID_GENERATION_HASH,
      );
    }
  });

  it('rejects malformed transportPublicKey', () => {
    for (const value of badHex) {
      expectCode(
        () => serializeBeaconPayload({ ...payload, transportPublicKey: value as string }),
        BeaconErrorCode.INVALID_TRANSPORT_PUBLIC_KEY,
      );
    }
  });

  it('rejects malformed mainPublicKey', () => {
    for (const value of badHex) {
      expectCode(
        () => serializeBeaconPayload({ ...payload, mainPublicKey: value as string }),
        BeaconErrorCode.INVALID_MAIN_PUBLIC_KEY,
      );
    }
  });

  it('rejects malformed blockHash', () => {
    for (const value of badHex) {
      expectCode(
        () => serializeBeaconPayload({ ...payload, blockHash: value as string }),
        BeaconErrorCode.INVALID_BLOCK_HASH,
      );
    }
  });

  it('rejects out-of-range or non-integer height', () => {
    for (const value of [-1n, 18446744073709551616n, 1.5, '0x10', '007', 'abc', null, {}]) {
      expectCode(
        () => serializeBeaconPayload({ ...payload, height: value as bigint }),
        BeaconErrorCode.INVALID_HEIGHT,
      );
    }
  });

  it('rejects out-of-range blockTimestamp', () => {
    for (const value of [-1n, 18446744073709551616n, Number.MAX_SAFE_INTEGER + 2]) {
      expectCode(
        () => serializeBeaconPayload({ ...payload, blockTimestamp: value as bigint }),
        BeaconErrorCode.INVALID_TIMESTAMP,
      );
    }
  });

  it('rejects malformed endpoints', () => {
    for (const value of ['', 'has space:7900', 'line\nbreak:7900', 'a'.repeat(MAX_ENDPOINT_BYTE_LENGTH + 1), 42, null]) {
      expectCode(
        () => serializeBeaconPayload({ ...payload, endpoint: value as string }),
        BeaconErrorCode.INVALID_ENDPOINT,
      );
    }
  });
});

describe('package validation rejection', () => {
  it('detects a single flipped bit anywhere in the payload', () => {
    const totalBytes = primaryCase.expected.payloadHex.length / 2;
    for (let index = 0; index < totalBytes; index += 1) {
      const payloadHex = tamperHexByte(primaryCase.expected.payloadHex, index);
      const result = validateBeaconPackage({ ...goodPackage, payloadHex });
      expect(result.valid, `byte ${index}`).toBe(false);
    }
  });

  it('reports the right failure for each tampered field', () => {
    const cases: Array<[string, number, BeaconErrorCode]> = [
      ['magic', 0, BeaconErrorCode.INVALID_MAGIC],
      ['version', 4, BeaconErrorCode.UNSUPPORTED_VERSION],
      ['generationHash', 5, BeaconErrorCode.METADATA_PAYLOAD_MISMATCH],
      ['transportPublicKey', 37, BeaconErrorCode.METADATA_PAYLOAD_MISMATCH],
      ['mainPublicKey', 69, BeaconErrorCode.METADATA_PAYLOAD_MISMATCH],
      ['height', 101, BeaconErrorCode.METADATA_PAYLOAD_MISMATCH],
      ['blockHash', 109, BeaconErrorCode.METADATA_PAYLOAD_MISMATCH],
      ['blockTimestamp', 141, BeaconErrorCode.METADATA_PAYLOAD_MISMATCH],
      ['endpoint', 151, BeaconErrorCode.METADATA_PAYLOAD_MISMATCH],
    ];

    for (const [name, offset, code] of cases) {
      const payloadHex = tamperHexByte(primaryCase.expected.payloadHex, offset);
      const result = validateBeaconPackage({ ...goodPackage, payloadHex });
      expect(result.valid, name).toBe(false);
      expect(
        result.errors.map((error) => error.code),
        name,
      ).toContain(code);
    }
  });

  it('detects a tampered payloadHash', () => {
    const result = validateBeaconPackage({
      ...goodPackage,
      payloadHash: tamperHexByte(primaryCase.expected.payloadHash, 3),
    });
    expect(result.valid).toBe(false);
    expect(result.payloadHashValid).toBe(false);
    expect(result.signatureValid).toBe(true); // signature is checked against the recomputed hash
    expect(result.errors.map((error) => error.code)).toContain(
      BeaconErrorCode.PAYLOAD_HASH_MISMATCH,
    );
  });

  it('detects a tampered signature', () => {
    const result = validateBeaconPackage({
      ...goodPackage,
      signature: tamperHexByte(primaryCase.expected.signature, 10),
    });
    expect(result.valid).toBe(false);
    expect(result.signatureValid).toBe(false);
    expect(result.errors.map((error) => error.code)).toContain(BeaconErrorCode.SIGNATURE_INVALID);
  });

  it('detects a signature borrowed from another beacon', () => {
    const result = validateBeaconPackage({
      ...goodPackage,
      signature: vectors.cases[1]!.expected.signature,
    });
    expect(result.signatureValid).toBe(false);
  });

  it('rejects malformed proof fields', () => {
    expect(validateBeaconPackage({ ...goodPackage, signature: 'AB' }).valid).toBe(false);
    expect(validateBeaconPackage({ ...goodPackage, payloadHash: 'AB' }).valid).toBe(false);
    expect(validateBeaconPackage({ ...goodPackage, payloadHex: undefined }).valid).toBe(false);
    expect(validateBeaconPackage(null).valid).toBe(false);
    expect(validateBeaconPackage('nope').valid).toBe(false);
    expect(validateBeaconPackage({ ...goodPackage, version: 2 }).valid).toBe(false);
  });

  it('detects metadata edited without touching the signed payload', () => {
    const mutations: Array<Record<string, unknown>> = [
      { endpoint: 'attacker.example:7900' },
      { height: '999' },
      { blockTimestamp: '0' },
      { blockHash: tamperHexByte(primaryCase.payload.blockHash, 0) },
      { generationHash: tamperHexByte(primaryCase.payload.generationHash, 0) },
      { transportPublicKey: vectors.keys.mainPublicKey },
      { mainPublicKey: vectors.keys.transportPublicKey },
    ];

    for (const mutation of mutations) {
      const result = validateBeaconPackage({
        ...goodPackage,
        payload: { ...primaryCase.payload, ...mutation },
      });
      const field = Object.keys(mutation)[0]!;
      expect(result.valid, field).toBe(false);
      expect(result.metadataMatchesPayload, field).toBe(false);
      expect(result.signatureValid, field).toBe(true); // the signed bytes are untouched
      expect(result.errors.map((error) => error.code), field).toContain(
        BeaconErrorCode.METADATA_PAYLOAD_MISMATCH,
      );
    }
  });

  it('detects a missing readable payload', () => {
    const result = validateBeaconPackage({ ...goodPackage, payload: undefined });
    expect(result.metadataMatchesPayload).toBe(false);
    expect(result.signatureValid).toBe(true);
  });
});

describe('beacon file rejection', () => {
  it('rejects a foreign protocol tag', () => {
    const file = clone(primaryCase.beaconFile);
    (file as { protocol: string }).protocol = 'SOMETHING_ELSE';
    const result = validateBeaconFile(file);
    expect(result.valid).toBe(false);
    expect(result.errors[0]?.code).toBe(BeaconErrorCode.INVALID_FILE_PROTOCOL);
  });

  it('rejects an unsupported file version', () => {
    const file = clone(primaryCase.beaconFile);
    (file as { version: number }).version = 2;
    expect(validateBeaconFile(file).errors[0]?.code).toBe(BeaconErrorCode.UNSUPPORTED_VERSION);
  });

  it('rejects invalid JSON', () => {
    const result = validateBeaconFile('{ not json');
    expect(result.valid).toBe(false);
    expect(result.errors[0]?.code).toBe(BeaconErrorCode.INVALID_FILE_FORMAT);
  });

  it('rejects numeric height and timestamp (they must be decimal strings)', () => {
    const file = clone(primaryCase.beaconFile) as unknown as {
      block: { height: unknown; timestamp: unknown };
    };
    file.block.height = 12345678;
    const result = validateBeaconFile(file);
    expect(result.valid).toBe(false);
    expect(result.errors.map((error) => error.code)).toContain(BeaconErrorCode.INVALID_HEIGHT);
  });

  it('detects every readable section edited on its own', () => {
    const mutations: Array<[string, (file: typeof primaryCase.beaconFile) => void]> = [
      ['network.generationHash', (file) => {
        file.network.generationHash = tamperHexByte(file.network.generationHash, 0);
      }],
      ['operator.mainPublicKey', (file) => {
        file.operator.mainPublicKey = tamperHexByte(file.operator.mainPublicKey, 0);
      }],
      ['node.endpoint', (file) => {
        file.node.endpoint = 'attacker.example:7900';
      }],
      ['node.transportPublicKey', (file) => {
        file.node.transportPublicKey = tamperHexByte(file.node.transportPublicKey, 0);
      }],
      ['block.height', (file) => {
        file.block.height = '1';
      }],
      ['block.hash', (file) => {
        file.block.hash = tamperHexByte(file.block.hash, 0);
      }],
      ['block.timestamp', (file) => {
        file.block.timestamp = '1';
      }],
    ];

    for (const [name, mutate] of mutations) {
      const file = clone(primaryCase.beaconFile);
      mutate(file);
      const result = validateBeaconFile(file);
      expect(result.valid, name).toBe(false);
      expect(result.metadataMatchesPayload, name).toBe(false);
      expect(result.signatureValid, name).toBe(true);
      expect(() => decodeBeaconFile(file)).toThrowError(BeaconError);
    }
  });

  it('detects a tampered proof section', () => {
    const withBadSignature = clone(primaryCase.beaconFile);
    withBadSignature.proof.signature = tamperHexByte(withBadSignature.proof.signature, 0);
    expect(validateBeaconFile(withBadSignature).signatureValid).toBe(false);

    const withBadHash = clone(primaryCase.beaconFile);
    withBadHash.proof.payloadHash = tamperHexByte(withBadHash.proof.payloadHash, 0);
    expect(validateBeaconFile(withBadHash).payloadHashValid).toBe(false);
  });

  it('detects a payloadHex swapped for another valid beacon', () => {
    const file = clone(primaryCase.beaconFile);
    file.payloadHex = vectors.cases[1]!.expected.payloadHex;
    const result = validateBeaconFile(file);

    expect(result.valid).toBe(false);
    expect(result.metadataMatchesPayload).toBe(false);
    expect(result.payloadHashValid).toBe(false);
  });

  it('rejects a beacon file whose payloadHex is missing', () => {
    const file = clone(primaryCase.beaconFile) as { payloadHex?: string };
    delete file.payloadHex;
    const result = validateBeaconFile(file);
    expect(result.valid).toBe(false);
    expect(result.formatValid).toBe(false);
  });

  it('never accepts a package rebuilt from metadata alone', () => {
    // Regenerating payloadHex from edited metadata must not launder a beacon:
    // the signature no longer matches the new bytes.
    const file = clone(primaryCase.beaconFile);
    file.node.endpoint = 'attacker.example:7900';
    const forgedHex = bytesToHex(
      serializeBeaconPayload({
        generationHash: file.network.generationHash,
        transportPublicKey: file.node.transportPublicKey,
        mainPublicKey: file.operator.mainPublicKey,
        height: file.block.height,
        blockHash: file.block.hash,
        blockTimestamp: file.block.timestamp,
        endpoint: file.node.endpoint,
      }),
    );
    file.payloadHex = forgedHex;
    file.proof.payloadHash = bytesToHex(
      hexToBytes(primaryCase.expected.payloadHash), // stale hash kept on purpose
    );

    const result = validateBeaconFile(file);
    expect(result.valid).toBe(false);
    expect(result.signatureValid).toBe(false);
    expect(result.metadataMatchesPayload).toBe(true); // metadata agrees, proof does not
  });
});
