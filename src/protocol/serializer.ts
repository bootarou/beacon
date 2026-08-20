import { hexToBytes, bytesToHex } from '../utils/hex.js';
import { utf8Encode, writeUint64LE } from '../utils/bytes.js';
import { BeaconErrorCode } from '../errors.js';
import {
  BEACON_HEADER_SIZE,
  BEACON_MAGIC,
  BEACON_VERSION_V1,
  HASH_SIZE,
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
} from './constants.js';
import { normalizeBeaconPayload } from './validator.js';
import type { BeaconPayloadV1, BeaconPayloadV1Input } from './types.js';

/**
 * Produces the canonical Beacon Payload v1 binary.
 *
 * Layout (little-endian uint64, UTF-8 endpoint):
 *
 * ```text
 * 0    4   magic "BNLB"
 * 4    1   version (0x01)
 * 5    32  generationHash
 * 37   32  transportPublicKey
 * 69   32  mainPublicKey
 * 101  8   height              (uint64 LE)
 * 109  32  blockHash
 * 141  8   blockTimestamp      (uint64 LE)
 * 149  2   endpointLength      (uint16 LE, UTF-8 byte length)
 * 151  N   endpoint            (UTF-8)
 * ```
 *
 * This byte string is the only thing that is hashed and signed.
 */
export function serializeBeaconPayload(
  payload: BeaconPayloadV1 | BeaconPayloadV1Input,
): Uint8Array {
  const canonical = normalizeBeaconPayload(payload);
  const endpointBytes = utf8Encode(canonical.endpoint);
  const buffer = new Uint8Array(BEACON_HEADER_SIZE + endpointBytes.length);

  buffer.set(BEACON_MAGIC, OFFSET_MAGIC);
  buffer[OFFSET_VERSION] = BEACON_VERSION_V1;

  buffer.set(
    hexToBytes(canonical.generationHash, {
      field: 'generationHash',
      code: BeaconErrorCode.INVALID_GENERATION_HASH,
      byteLength: HASH_SIZE,
    }),
    OFFSET_GENERATION_HASH,
  );
  buffer.set(
    hexToBytes(canonical.transportPublicKey, {
      field: 'transportPublicKey',
      code: BeaconErrorCode.INVALID_TRANSPORT_PUBLIC_KEY,
      byteLength: PUBLIC_KEY_SIZE,
    }),
    OFFSET_TRANSPORT_PUBLIC_KEY,
  );
  buffer.set(
    hexToBytes(canonical.mainPublicKey, {
      field: 'mainPublicKey',
      code: BeaconErrorCode.INVALID_MAIN_PUBLIC_KEY,
      byteLength: PUBLIC_KEY_SIZE,
    }),
    OFFSET_MAIN_PUBLIC_KEY,
  );

  writeUint64LE(buffer, OFFSET_HEIGHT, canonical.height);

  buffer.set(
    hexToBytes(canonical.blockHash, {
      field: 'blockHash',
      code: BeaconErrorCode.INVALID_BLOCK_HASH,
      byteLength: HASH_SIZE,
    }),
    OFFSET_BLOCK_HASH,
  );

  writeUint64LE(buffer, OFFSET_BLOCK_TIMESTAMP, canonical.blockTimestamp);

  // endpointLength: uint16 little-endian
  buffer[OFFSET_ENDPOINT_LENGTH] = endpointBytes.length & 0xff;
  buffer[OFFSET_ENDPOINT_LENGTH + 1] = (endpointBytes.length >>> 8) & 0xff;

  buffer.set(endpointBytes, OFFSET_ENDPOINT);

  return buffer;
}

/** Convenience wrapper returning the canonical payload as upper-case hex. */
export function serializeBeaconPayloadToHex(
  payload: BeaconPayloadV1 | BeaconPayloadV1Input,
): string {
  return bytesToHex(serializeBeaconPayload(payload));
}
