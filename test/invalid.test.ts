import { describe, expect, it } from 'vitest';

import {
  BEACON_FIXED_SIZE,
  BeaconError,
  BeaconErrorCode,
  MAX_HOST_BYTE_LENGTH,
  OFFSET_P2P_HOST,
  OFFSET_P2P_HOST_LENGTH,
  bytesToHex,
  decodeBeaconFile,
  deserializeBeaconPayload,
  deserializeBeaconPayloadFromHex,
  hexToBytes,
  offsetOfApiHost,
  offsetOfApiHostLength,
  offsetOfApiPort,
  offsetOfApiScheme,
  offsetOfP2pPort,
  serializeBeaconPayload,
  validateBeaconFile,
  validateBeaconPackage,
  writeUint16LE,
} from '../src/index.js';
import { clone, tamperHexByte, toPayload, vectors } from './helpers.js';

const primaryCase = vectors.cases[0]!;
const payload = toPayload(primaryCase);
const p2pHostLength = primaryCase.p2pHostByteLength;
const apiHostLength = primaryCase.apiHostByteLength;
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
      () => deserializeBeaconPayload(bytes.subarray(0, BEACON_FIXED_SIZE)),
      BeaconErrorCode.INVALID_PAYLOAD_LENGTH,
    );
    expectCode(
      () => deserializeBeaconPayload(new Uint8Array(0)),
      BeaconErrorCode.INVALID_PAYLOAD_LENGTH,
    );
  });

  it('rejects a payload cut off inside the trailer', () => {
    const bytes = serializeBeaconPayload(payload);
    // Cut at the start of each field that follows p2pHost. Every one of these
    // is short of the length the declared hosts require.
    const cuts = [
      offsetOfP2pPort(p2pHostLength),
      offsetOfApiHostLength(p2pHostLength),
      offsetOfApiHost(p2pHostLength),
      offsetOfApiPort(p2pHostLength, apiHostLength),
      offsetOfApiScheme(p2pHostLength, apiHostLength),
    ];
    for (const cut of cuts) {
      expectCode(
        () => deserializeBeaconPayload(bytes.subarray(0, cut)),
        BeaconErrorCode.INVALID_PAYLOAD_LENGTH,
      );
    }
  });

  it('rejects an unknown apiScheme code', () => {
    for (const code of [0x02, 0x7f, 0xff]) {
      const bytes = serializeBeaconPayload(payload);
      bytes[offsetOfApiScheme(p2pHostLength, apiHostLength)] = code;
      expectCode(() => deserializeBeaconPayload(bytes), BeaconErrorCode.INVALID_API_SCHEME);
    }
  });

  it('rejects trailing bytes appended after apiScheme', () => {
    const bytes = serializeBeaconPayload(payload);
    const extended = new Uint8Array(bytes.length + 1);
    extended.set(bytes, 0);
    extended[bytes.length] = 0x41;
    expectCode(() => deserializeBeaconPayload(extended), BeaconErrorCode.TRAILING_BYTES);
  });

  it('rejects a zero p2pHostLength', () => {
    const bytes = serializeBeaconPayload(payload);
    writeUint16LE(bytes, OFFSET_P2P_HOST_LENGTH, 0);
    expectCode(() => deserializeBeaconPayload(bytes), BeaconErrorCode.INVALID_P2P_HOST);
  });

  it('rejects a p2pHostLength beyond the protocol maximum', () => {
    const bytes = serializeBeaconPayload(payload);
    writeUint16LE(bytes, OFFSET_P2P_HOST_LENGTH, 65535);
    expectCode(() => deserializeBeaconPayload(bytes), BeaconErrorCode.INVALID_P2P_HOST);
  });

  it('rejects a p2pHostLength that lies about the payload size', () => {
    // p2pHostLength positions everything after it, so a lie shifts the
    // apiHostLength read onto unrelated bytes and is caught there. The point is
    // that the payload is rejected and never parsed, whichever field reports it.
    for (const delta of [-1, 1]) {
      const bytes = serializeBeaconPayload(payload);
      writeUint16LE(bytes, OFFSET_P2P_HOST_LENGTH, p2pHostLength + delta);
      expectCode(() => deserializeBeaconPayload(bytes), BeaconErrorCode.INVALID_API_HOST);
    }
  });

  it('rejects an apiHostLength that lies about the payload size', () => {
    const longer = serializeBeaconPayload(payload);
    writeUint16LE(longer, offsetOfApiHostLength(p2pHostLength), apiHostLength + 1);
    expectCode(() => deserializeBeaconPayload(longer), BeaconErrorCode.INVALID_PAYLOAD_LENGTH);

    const shorter = serializeBeaconPayload(payload);
    writeUint16LE(shorter, offsetOfApiHostLength(p2pHostLength), apiHostLength - 1);
    expectCode(() => deserializeBeaconPayload(shorter), BeaconErrorCode.TRAILING_BYTES);
  });

  it('rejects a zero apiHostLength', () => {
    const bytes = serializeBeaconPayload(payload);
    writeUint16LE(bytes, offsetOfApiHostLength(p2pHostLength), 0);
    expectCode(() => deserializeBeaconPayload(bytes), BeaconErrorCode.INVALID_API_HOST);
  });

  it('rejects trailing bytes after apiScheme', () => {
    const bytes = serializeBeaconPayload(payload);
    const padded = new Uint8Array(bytes.length + 1);
    padded.set(bytes);
    expectCode(() => deserializeBeaconPayload(padded), BeaconErrorCode.TRAILING_BYTES);
  });

  it('rejects a zero port encoded in the binary', () => {
    const withZeroP2p = serializeBeaconPayload(payload);
    writeUint16LE(withZeroP2p, offsetOfP2pPort(p2pHostLength), 0);
    expectCode(() => deserializeBeaconPayload(withZeroP2p), BeaconErrorCode.INVALID_P2P_PORT);

    const withZeroApi = serializeBeaconPayload(payload);
    writeUint16LE(withZeroApi, offsetOfApiPort(p2pHostLength, apiHostLength), 0);
    expectCode(() => deserializeBeaconPayload(withZeroApi), BeaconErrorCode.INVALID_API_PORT);
  });

  it('rejects invalid UTF-8 in p2pHost', () => {
    const bytes = serializeBeaconPayload(payload);
    bytes[OFFSET_P2P_HOST] = 0xff; // never valid as a UTF-8 lead byte
    expectCode(() => deserializeBeaconPayload(bytes), BeaconErrorCode.INVALID_P2P_HOST);
  });

  it('rejects control characters in p2pHost', () => {
    const bytes = serializeBeaconPayload(payload);
    bytes[OFFSET_P2P_HOST] = 0x0a; // newline
    expectCode(() => deserializeBeaconPayload(bytes), BeaconErrorCode.INVALID_P2P_HOST);
  });

  it('rejects a p2pHost carrying a port once decoded', () => {
    // "node.example.com" -> "node.example:com" : a single colon means host:port
    const bytes = serializeBeaconPayload(payload);
    bytes[OFFSET_P2P_HOST + 12] = 0x3a;
    expectCode(() => deserializeBeaconPayload(bytes), BeaconErrorCode.INVALID_P2P_HOST);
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
});

describe('host validation', () => {
  const accepted: Array<[string, string]> = [
    ['IPv4', '203.0.113.10'],
    ['FQDN', 'node.example.com'],
    ['single label', 'localhost'],
    ['IPv6 compressed', '2001:db8::1'],
    ['IPv6 loopback', '::1'],
    ['IPv6 full', '2001:0db8:0000:0000:0000:0000:0000:0001'],
    ['IPv6 zone id', 'fe80::1%eth0'],
    ['non-ASCII UTF-8', 'ノード.example'],
    ['punycode', 'xn--eckwd4c7c.example'],
    ['single character', 'a'],
    ['max length', 'a'.repeat(MAX_HOST_BYTE_LENGTH)],
  ];

  // Both hosts are validated by the same rules, but each reports its own error
  // code so a verifier can tell which endpoint the operator got wrong.
  const hostFields = [
    ['p2pHost', BeaconErrorCode.INVALID_P2P_HOST],
    ['apiHost', BeaconErrorCode.INVALID_API_HOST],
  ] as const;

  it('accepts every shape of host the protocol allows, on both fields', () => {
    for (const [field] of hostFields) {
      for (const [name, host] of accepted) {
        const decoded = deserializeBeaconPayload(
          serializeBeaconPayload({ ...payload, [field]: host }),
        );
        expect(decoded[field], `${field}: ${name}`).toBe(host);
      }
    }
  });

  it('rejects a host that carries a port', () => {
    for (const [field, code] of hostFields) {
      for (const host of ['node.example.com:7900', '203.0.113.10:7900', 'localhost:3000']) {
        expectCode(() => serializeBeaconPayload({ ...payload, [field]: host }), code);
      }
    }
  });

  it('rejects a bracketed IPv6 host', () => {
    for (const [field, code] of hostFields) {
      for (const host of ['[2001:db8::1]', '[2001:db8::1]:7900']) {
        expectCode(() => serializeBeaconPayload({ ...payload, [field]: host }), code);
      }
    }
  });

  it('rejects an empty host', () => {
    for (const [field, code] of hostFields) {
      expectCode(() => serializeBeaconPayload({ ...payload, [field]: '' }), code);
    }
  });

  it('rejects other malformed hosts', () => {
    for (const [field, code] of hostFields) {
      for (const host of [
        'has space',
        'line\nbreak',
        'http://node.example.com',
        'node.example.com/path',
        'a'.repeat(MAX_HOST_BYTE_LENGTH + 1),
        42,
        null,
        undefined,
      ]) {
        expectCode(
          () => serializeBeaconPayload({ ...payload, [field]: host as string }),
          code,
        );
      }
    }
  });

  it('keeps the two hosts independent', () => {
    // A malformed apiHost must not be masked by a well-formed p2pHost.
    expectCode(
      () => serializeBeaconPayload({ ...payload, p2pHost: 'ok.example', apiHost: 'bad:host' }),
      BeaconErrorCode.INVALID_API_HOST,
    );
    const decoded = deserializeBeaconPayload(
      serializeBeaconPayload({ ...payload, p2pHost: '203.0.113.10', apiHost: 'api.example.com' }),
    );
    expect(decoded.p2pHost).toBe('203.0.113.10');
    expect(decoded.apiHost).toBe('api.example.com');
  });
});

describe('port validation', () => {
  it('accepts the full 1..65535 range', () => {
    for (const port of [1, 80, 3000, 7900, 65535]) {
      const decoded = deserializeBeaconPayload(
        serializeBeaconPayload({ ...payload, p2pPort: port, apiPort: port }),
      );
      expect(decoded.p2pPort).toBe(port);
      expect(decoded.apiPort).toBe(port);
    }
  });

  it('rejects p2pPort outside the uint16 range', () => {
    for (const port of [-1, 0, 65536, 70000, 1.5, '7900.0', '007', 'abc', null, undefined, {}]) {
      expectCode(
        () => serializeBeaconPayload({ ...payload, p2pPort: port as number }),
        BeaconErrorCode.INVALID_P2P_PORT,
      );
    }
  });

  it('rejects apiPort outside the uint16 range', () => {
    for (const port of [-1, 0, 65536, 70000, 1.5, 'abc', null, undefined]) {
      expectCode(
        () => serializeBeaconPayload({ ...payload, apiPort: port as number }),
        BeaconErrorCode.INVALID_API_PORT,
      );
    }
  });
});

describe('apiScheme validation', () => {
  it('accepts http and https in any casing', () => {
    for (const [input, expected] of [
      ['http', 'http'],
      ['https', 'https'],
      ['HTTP', 'http'],
      ['HTTPS', 'https'],
      ['HtTpS', 'https'],
    ] as const) {
      const decoded = deserializeBeaconPayload(
        serializeBeaconPayload({ ...payload, apiScheme: input }),
      );
      expect(decoded.apiScheme, input).toBe(expected);
    }
  });

  it('rejects any other scheme', () => {
    for (const scheme of [
      '',
      'ftp',
      'ws',
      'wss',
      'http:',
      'http://',
      'https ',
      ' https',
      'grpc',
      0,
      1,
      true,
      null,
      undefined,
      {},
    ]) {
      expectCode(
        () => serializeBeaconPayload({ ...payload, apiScheme: scheme as string }),
        BeaconErrorCode.INVALID_API_SCHEME,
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
      // Shifts the apiHostLength read; see the deserializer notes above.
      ['p2pHostLength', OFFSET_P2P_HOST_LENGTH, BeaconErrorCode.INVALID_API_HOST],
      ['p2pHost', OFFSET_P2P_HOST, BeaconErrorCode.METADATA_PAYLOAD_MISMATCH],
      [
        'p2pPort',
        offsetOfP2pPort(p2pHostLength),
        BeaconErrorCode.METADATA_PAYLOAD_MISMATCH,
      ],
      [
        'apiHost',
        offsetOfApiHost(p2pHostLength),
        BeaconErrorCode.METADATA_PAYLOAD_MISMATCH,
      ],
      [
        'apiPort',
        offsetOfApiPort(p2pHostLength, apiHostLength),
        BeaconErrorCode.METADATA_PAYLOAD_MISMATCH,
      ],
      [
        'apiScheme',
        offsetOfApiScheme(p2pHostLength, apiHostLength),
        BeaconErrorCode.METADATA_PAYLOAD_MISMATCH,
      ],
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
      { p2pHost: 'attacker.example' },
      { apiHost: 'attacker.example' },
      { p2pPort: 7901 },
      { apiPort: 3001 },
      { apiScheme: 'https' },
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

  it('rejects a non-string apiScheme in a beacon file', () => {
    const file = clone(primaryCase.beaconFile) as unknown as { node: { apiScheme: unknown } };
    file.node.apiScheme = 1;
    const result = validateBeaconFile(file);
    expect(result.valid).toBe(false);
    expect(result.errors.map((error) => error.code)).toContain(BeaconErrorCode.INVALID_API_SCHEME);
  });

  it('rejects string ports (they must be JSON numbers)', () => {
    const file = clone(primaryCase.beaconFile) as unknown as {
      node: { p2pPort: unknown; apiPort: unknown };
    };
    file.node.p2pPort = '7900';
    const result = validateBeaconFile(file);
    expect(result.valid).toBe(false);
    expect(result.errors.map((error) => error.code)).toContain(BeaconErrorCode.INVALID_P2P_PORT);
  });

  it('detects every readable section edited on its own', () => {
    const mutations: Array<[string, (file: typeof primaryCase.beaconFile) => void]> = [
      ['network.generationHash', (file) => {
        file.network.generationHash = tamperHexByte(file.network.generationHash, 0);
      }],
      ['operator.mainPublicKey', (file) => {
        file.operator.mainPublicKey = tamperHexByte(file.operator.mainPublicKey, 0);
      }],
      ['node.p2pHost', (file) => {
        file.node.p2pHost = 'attacker.example';
      }],
      ['node.apiHost', (file) => {
        file.node.apiHost = 'attacker.example';
      }],
      ['node.p2pPort', (file) => {
        file.node.p2pPort = 7901;
      }],
      ['node.apiPort', (file) => {
        file.node.apiPort = 3001;
      }],
      ['node.apiScheme', (file) => {
        file.node.apiScheme = 'https';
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
    file.node.p2pHost = 'attacker.example';
    file.payloadHex = bytesToHex(
      serializeBeaconPayload({
        generationHash: file.network.generationHash,
        transportPublicKey: file.node.transportPublicKey,
        mainPublicKey: file.operator.mainPublicKey,
        height: file.block.height,
        blockHash: file.block.hash,
        blockTimestamp: file.block.timestamp,
        p2pHost: file.node.p2pHost,
        apiHost: file.node.apiHost,
        p2pPort: file.node.p2pPort,
        apiPort: file.node.apiPort,
        apiScheme: file.node.apiScheme,
      }),
    );
    file.proof.payloadHash = bytesToHex(
      hexToBytes(primaryCase.expected.payloadHash), // stale hash kept on purpose
    );

    const result = validateBeaconFile(file);
    expect(result.valid).toBe(false);
    expect(result.signatureValid).toBe(false);
    expect(result.metadataMatchesPayload).toBe(true); // metadata agrees, proof does not
  });
});
