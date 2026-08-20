import { hexToBytes, bytesToHex } from '../utils/hex.js';
import { utf8Encode, writeUint16LE, writeUint64LE } from '../utils/bytes.js';
import { BeaconErrorCode } from '../errors.js';
import {
  API_SCHEME_CODES,
  BEACON_FIXED_SIZE,
  BEACON_MAGIC,
  BEACON_VERSION_V1,
  HASH_SIZE,
  OFFSET_BLOCK_HASH,
  OFFSET_BLOCK_TIMESTAMP,
  OFFSET_GENERATION_HASH,
  OFFSET_HEIGHT,
  OFFSET_HOST,
  OFFSET_HOST_LENGTH,
  OFFSET_MAGIC,
  OFFSET_MAIN_PUBLIC_KEY,
  OFFSET_TRANSPORT_PUBLIC_KEY,
  OFFSET_VERSION,
  PUBLIC_KEY_SIZE,
  offsetOfApiPort,
  offsetOfApiScheme,
  offsetOfP2pPort,
} from './constants.js';
import { normalizeBeaconPayload } from './validator.js';
import type { BeaconPayloadV1, BeaconPayloadV1Input } from './types.js';

/**
 * Produces the canonical Beacon Payload v1 binary.
 *
 * Layout (little-endian integers, UTF-8 host):
 *
 * ```text
 * 0      4   magic "BNLB"
 * 4      1   version (0x01)
 * 5      32  generationHash
 * 37     32  transportPublicKey
 * 69     32  mainPublicKey
 * 101    8   height              (uint64 LE)
 * 109    32  blockHash
 * 141    8   blockTimestamp      (uint64 LE)
 * 149    2   hostLength          (uint16 LE, UTF-8 byte length = N)
 * 151    N   host                (UTF-8, no port)
 * 151+N  2   p2pPort             (uint16 LE)
 * 153+N  2   apiPort             (uint16 LE)
 * 155+N  1   apiScheme           (uint8: 0x00 http, 0x01 https)
 * total = 156 + N
 * ```
 *
 * This byte string is the only thing that is hashed and signed, so `host`,
 * `p2pPort`, `apiPort` and `apiScheme` are all covered by the signature.
 */
export function serializeBeaconPayload(
  payload: BeaconPayloadV1 | BeaconPayloadV1Input,
): Uint8Array {
  const canonical = normalizeBeaconPayload(payload);
  const hostBytes = utf8Encode(canonical.host);
  const buffer = new Uint8Array(BEACON_FIXED_SIZE + hostBytes.length);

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

  writeUint16LE(buffer, OFFSET_HOST_LENGTH, hostBytes.length);
  buffer.set(hostBytes, OFFSET_HOST);
  writeUint16LE(buffer, offsetOfP2pPort(hostBytes.length), canonical.p2pPort);
  writeUint16LE(buffer, offsetOfApiPort(hostBytes.length), canonical.apiPort);
  buffer[offsetOfApiScheme(hostBytes.length)] = API_SCHEME_CODES[canonical.apiScheme];

  return buffer;
}

/** Convenience wrapper returning the canonical payload as upper-case hex. */
export function serializeBeaconPayloadToHex(
  payload: BeaconPayloadV1 | BeaconPayloadV1Input,
): string {
  return bytesToHex(serializeBeaconPayload(payload));
}
