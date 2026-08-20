import { BeaconError, BeaconErrorCode } from '../errors.js';
import { bytesToHex, hexToBytes } from '../utils/hex.js';
import { bytesEqual, readUint64LE, utf8Decode } from '../utils/bytes.js';
import {
  BEACON_HEADER_SIZE,
  BEACON_MAGIC,
  BEACON_MAGIC_ASCII,
  BEACON_VERSION_V1,
  HASH_SIZE,
  MAX_ENDPOINT_BYTE_LENGTH,
  MAX_PAYLOAD_SIZE,
  MIN_PAYLOAD_SIZE,
  OFFSET_BLOCK_HASH,
  OFFSET_BLOCK_TIMESTAMP,
  OFFSET_ENDPOINT,
  OFFSET_ENDPOINT_LENGTH,
  OFFSET_GENERATION_HASH,
  OFFSET_HEIGHT,
  OFFSET_MAGIC,
  OFFSET_MAIN_PUBLIC_KEY,
  OFFSET_TRANSPORT_PUBLIC_KEY,
  OFFSET_VERSION,
  PUBLIC_KEY_SIZE,
  SUPPORTED_BEACON_VERSIONS,
} from './constants.js';
import { normalizeEndpoint } from './validator.js';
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
 * bounds, magic, supported version, the declared endpoint length, UTF-8
 * validity, and the absence of trailing bytes.
 */
export function deserializeBeaconPayload(bytes: Uint8Array): BeaconPayloadV1 {
  if (!(bytes instanceof Uint8Array)) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_PAYLOAD_LENGTH,
      'payload must be a Uint8Array',
    );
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

  const endpointLength =
    (bytes[OFFSET_ENDPOINT_LENGTH] as number) | ((bytes[OFFSET_ENDPOINT_LENGTH + 1] as number) << 8);

  if (endpointLength === 0) {
    throw new BeaconError(BeaconErrorCode.INVALID_ENDPOINT, 'endpointLength must not be zero', {
      field: 'endpointLength',
      offset: OFFSET_ENDPOINT_LENGTH,
    });
  }
  if (endpointLength > MAX_ENDPOINT_BYTE_LENGTH) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_ENDPOINT,
      `endpointLength ${endpointLength} exceeds the protocol maximum of ${MAX_ENDPOINT_BYTE_LENGTH}`,
      {
        field: 'endpointLength',
        offset: OFFSET_ENDPOINT_LENGTH,
        expected: MAX_ENDPOINT_BYTE_LENGTH,
        actual: endpointLength,
      },
    );
  }

  const expectedLength = BEACON_HEADER_SIZE + endpointLength;
  if (bytes.length < expectedLength) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_PAYLOAD_LENGTH,
      `truncated payload: endpointLength declares ${endpointLength} bytes, so ${expectedLength} bytes were expected but only ${bytes.length} are present`,
      { expected: expectedLength, actual: bytes.length },
    );
  }
  if (bytes.length > expectedLength) {
    throw new BeaconError(
      BeaconErrorCode.TRAILING_BYTES,
      `payload carries ${bytes.length - expectedLength} unexpected trailing byte(s) after the endpoint`,
      { expected: expectedLength, actual: bytes.length, offset: expectedLength },
    );
  }

  const endpoint = normalizeEndpoint(
    utf8Decode(bytes.subarray(OFFSET_ENDPOINT, OFFSET_ENDPOINT + endpointLength)),
  );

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
    endpoint,
  };
}

/** Parses a canonical payload given as hex. */
export function deserializeBeaconPayloadFromHex(payloadHex: unknown): BeaconPayloadV1 {
  return deserializeBeaconPayload(
    hexToBytes(payloadHex, { field: 'payloadHex', code: BeaconErrorCode.INVALID_HEX }),
  );
}
