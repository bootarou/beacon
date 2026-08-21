import { BeaconError, BeaconErrorCode } from '../errors.js';
import { bytesToHex, hexToBytes } from '../utils/hex.js';
import { bytesEqual, readUint16LE, readUint64LE, utf8Decode } from '../utils/bytes.js';
import {
  API_SCHEME_BY_CODE,
  BEACON_HEADER_SIZE,
  BEACON_MAGIC,
  BEACON_MAGIC_ASCII,
  BEACON_VERSION_V1,
  HASH_SIZE,
  HOST_LENGTH_SIZE,
  MAX_HOST_BYTE_LENGTH,
  MAX_PAYLOAD_SIZE,
  MIN_PAYLOAD_SIZE,
  OFFSET_BLOCK_HASH,
  OFFSET_BLOCK_TIMESTAMP,
  OFFSET_GENERATION_HASH,
  OFFSET_HEIGHT,
  OFFSET_MAGIC,
  OFFSET_MAIN_PUBLIC_KEY,
  OFFSET_P2P_HOST,
  OFFSET_P2P_HOST_LENGTH,
  OFFSET_TRANSPORT_PUBLIC_KEY,
  OFFSET_VERSION,
  PUBLIC_KEY_SIZE,
  SUPPORTED_API_SCHEMES,
  SUPPORTED_BEACON_VERSIONS,
  beaconPayloadSize,
  offsetOfApiHost,
  offsetOfApiHostLength,
  offsetOfApiPort,
  offsetOfApiScheme,
  offsetOfP2pPort,
} from './constants.js';
import { normalizeHost, normalizePort } from './validator.js';
import type { BeaconPayloadV1 } from './types.js';

/** Reads the version byte without decoding the rest. Useful for dispatching. */
export function readBeaconVersion(bytes: Uint8Array): number {
  if (bytes.length < BEACON_HEADER_SIZE) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_PAYLOAD_LENGTH,
      `payload is shorter than the ${BEACON_HEADER_SIZE}-byte header (received ${bytes.length})`,
      { expected: BEACON_HEADER_SIZE, actual: bytes.length },
    );
  }
  assertMagic(bytes);
  return bytes[OFFSET_VERSION] as number;
}

function assertMagic(bytes: Uint8Array): void {
  const magic = bytes.subarray(OFFSET_MAGIC, OFFSET_MAGIC + BEACON_MAGIC.length);
  if (!bytesEqual(magic, BEACON_MAGIC)) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_MAGIC,
      `invalid magic: expected ${BEACON_MAGIC_ASCII} (${bytesToHex(BEACON_MAGIC)}), received ${bytesToHex(magic)}`,
      {
        field: 'magic',
        offset: OFFSET_MAGIC,
        expected: bytesToHex(BEACON_MAGIC),
        actual: bytesToHex(magic),
      },
    );
  }
}

/**
 * Parses the canonical Beacon Payload v1 binary.
 *
 * Every structural rule is enforced before any field is trusted: length
 * bounds, magic, supported version, the declared host length, UTF-8 validity,
 * port ranges, the API scheme code, and the absence of trailing bytes.
 */
export function deserializeBeaconPayload(bytes: Uint8Array): BeaconPayloadV1 {
  if (!(bytes instanceof Uint8Array)) {
    throw new BeaconError(BeaconErrorCode.INVALID_PAYLOAD_LENGTH, 'payload must be a Uint8Array');
  }
  if (bytes.length < MIN_PAYLOAD_SIZE) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_PAYLOAD_LENGTH,
      `payload must be at least ${MIN_PAYLOAD_SIZE} bytes, received ${bytes.length}`,
      { expected: MIN_PAYLOAD_SIZE, actual: bytes.length },
    );
  }
  if (bytes.length > MAX_PAYLOAD_SIZE) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_PAYLOAD_LENGTH,
      `payload must be at most ${MAX_PAYLOAD_SIZE} bytes, received ${bytes.length}`,
      { expected: MAX_PAYLOAD_SIZE, actual: bytes.length },
    );
  }

  assertMagic(bytes);

  const version = bytes[OFFSET_VERSION] as number;
  if (!SUPPORTED_BEACON_VERSIONS.includes(version)) {
    throw new BeaconError(
      BeaconErrorCode.UNSUPPORTED_VERSION,
      `unsupported Beacon version 0x${version.toString(16).padStart(2, '0')}; this build supports ${SUPPORTED_BEACON_VERSIONS.map((v) => `0x${v.toString(16).padStart(2, '0')}`).join(', ')}`,
      { field: 'version', offset: OFFSET_VERSION, expected: BEACON_VERSION_V1, actual: version },
    );
  }

  // Both hosts are variable length, so each declared length is bounds-checked
  // before it is used to locate the next field. A payload that declares a host
  // longer than the buffer must fail as truncated, never read out of range.
  const readHostLength = (
    offset: number,
    field: 'p2pHostLength' | 'apiHostLength',
    code: typeof BeaconErrorCode.INVALID_P2P_HOST | typeof BeaconErrorCode.INVALID_API_HOST,
  ): number => {
    if (bytes.length < offset + HOST_LENGTH_SIZE) {
      throw new BeaconError(
        BeaconErrorCode.INVALID_PAYLOAD_LENGTH,
        `truncated payload: ${field} would start at offset ${offset} but only ${bytes.length} bytes are present`,
        { field, offset, expected: offset + HOST_LENGTH_SIZE, actual: bytes.length },
      );
    }
    const length = readUint16LE(bytes, offset);
    if (length === 0) {
      throw new BeaconError(code, `${field} must not be zero`, { field, offset });
    }
    if (length > MAX_HOST_BYTE_LENGTH) {
      throw new BeaconError(
        code,
        `${field} ${length} exceeds the protocol maximum of ${MAX_HOST_BYTE_LENGTH}`,
        { field, offset, expected: MAX_HOST_BYTE_LENGTH, actual: length },
      );
    }
    return length;
  };

  const p2pHostLength = readHostLength(
    OFFSET_P2P_HOST_LENGTH,
    'p2pHostLength',
    BeaconErrorCode.INVALID_P2P_HOST,
  );
  const apiHostLength = readHostLength(
    offsetOfApiHostLength(p2pHostLength),
    'apiHostLength',
    BeaconErrorCode.INVALID_API_HOST,
  );

  const expectedLength = beaconPayloadSize(p2pHostLength, apiHostLength);
  if (bytes.length < expectedLength) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_PAYLOAD_LENGTH,
      `truncated payload: the declared host lengths (${p2pHostLength}, ${apiHostLength}) require ${expectedLength} bytes but only ${bytes.length} are present`,
      { expected: expectedLength, actual: bytes.length },
    );
  }
  if (bytes.length > expectedLength) {
    throw new BeaconError(
      BeaconErrorCode.TRAILING_BYTES,
      `payload carries ${bytes.length - expectedLength} unexpected trailing byte(s) after apiScheme`,
      { expected: expectedLength, actual: bytes.length, offset: expectedLength },
    );
  }

  const p2pHost = normalizeHost(
    utf8Decode(
      bytes.subarray(OFFSET_P2P_HOST, OFFSET_P2P_HOST + p2pHostLength),
      'p2pHost',
      BeaconErrorCode.INVALID_P2P_HOST,
    ),
    'p2pHost',
    BeaconErrorCode.INVALID_P2P_HOST,
  );
  const p2pPort = normalizePort(
    readUint16LE(bytes, offsetOfP2pPort(p2pHostLength)),
    'p2pPort',
    BeaconErrorCode.INVALID_P2P_PORT,
  );

  const apiHostStart = offsetOfApiHost(p2pHostLength);
  const apiHost = normalizeHost(
    utf8Decode(
      bytes.subarray(apiHostStart, apiHostStart + apiHostLength),
      'apiHost',
      BeaconErrorCode.INVALID_API_HOST,
    ),
    'apiHost',
    BeaconErrorCode.INVALID_API_HOST,
  );
  const apiPort = normalizePort(
    readUint16LE(bytes, offsetOfApiPort(p2pHostLength, apiHostLength)),
    'apiPort',
    BeaconErrorCode.INVALID_API_PORT,
  );

  const apiSchemeOffset = offsetOfApiScheme(p2pHostLength, apiHostLength);
  const apiSchemeCode = bytes[apiSchemeOffset] as number;
  const apiScheme = API_SCHEME_BY_CODE[apiSchemeCode];
  if (apiScheme === undefined) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_API_SCHEME,
      `unknown apiScheme code 0x${apiSchemeCode.toString(16).padStart(2, '0')}; this build supports ${SUPPORTED_API_SCHEMES.join(', ')}`,
      {
        field: 'apiScheme',
        offset: apiSchemeOffset,
        expected: SUPPORTED_API_SCHEMES.join('|'),
        actual: apiSchemeCode,
      },
    );
  }

  return {
    generationHash: bytesToHex(
      bytes.subarray(OFFSET_GENERATION_HASH, OFFSET_GENERATION_HASH + HASH_SIZE),
    ),
    transportPublicKey: bytesToHex(
      bytes.subarray(OFFSET_TRANSPORT_PUBLIC_KEY, OFFSET_TRANSPORT_PUBLIC_KEY + PUBLIC_KEY_SIZE),
    ),
    mainPublicKey: bytesToHex(
      bytes.subarray(OFFSET_MAIN_PUBLIC_KEY, OFFSET_MAIN_PUBLIC_KEY + PUBLIC_KEY_SIZE),
    ),
    height: readUint64LE(bytes, OFFSET_HEIGHT),
    blockHash: bytesToHex(bytes.subarray(OFFSET_BLOCK_HASH, OFFSET_BLOCK_HASH + HASH_SIZE)),
    blockTimestamp: readUint64LE(bytes, OFFSET_BLOCK_TIMESTAMP),
    p2pHost,
    p2pPort,
    apiHost,
    apiPort,
    apiScheme,
  };
}

/** Parses a canonical payload given as hex. */
export function deserializeBeaconPayloadFromHex(payloadHex: unknown): BeaconPayloadV1 {
  return deserializeBeaconPayload(
    hexToBytes(payloadHex, { field: 'payloadHex', code: BeaconErrorCode.INVALID_HEX }),
  );
}
