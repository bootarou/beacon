import { hexToBytes, bytesToHex } from '../utils/hex.js';
import { utf8Encode, writeUint16LE, writeUint64LE } from '../utils/bytes.js';
import { BeaconErrorCode } from '../errors.js';
import {
  API_SCHEME_CODES,
  BEACON_MAGIC,
  BEACON_VERSION_V1,
  HASH_SIZE,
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
  beaconPayloadSize,
  offsetOfApiHost,
  offsetOfApiHostLength,
  offsetOfApiPort,
  offsetOfApiScheme,
  offsetOfP2pPort,
} from './constants.js';
import { normalizeBeaconPayload } from './validator.js';
import type { BeaconPayloadV1, BeaconPayloadV1Input } from './types.js';

/**
 * Produces the canonical Beacon Payload v1 binary.
 *
 * Layout (little-endian integers, UTF-8 hosts):
 *
 * ```text
 * 0         4   magic "BNLB"
 * 4         1   version (0x01)
 * 5         32  generationHash
 * 37        32  transportPublicKey
 * 69        32  mainPublicKey
 * 101       8   height              (uint64 LE)
 * 109       32  blockHash
 * 141       8   blockTimestamp      (uint64 LE)
 * 149       2   p2pHostLength       (uint16 LE, UTF-8 byte length = P)
 * 151       P   p2pHost             (UTF-8, no port)
 * 151+P     2   p2pPort             (uint16 LE)
 * 153+P     2   apiHostLength       (uint16 LE, UTF-8 byte length = A)
 * 155+P     A   apiHost             (UTF-8, no port)
 * 155+P+A   2   apiPort             (uint16 LE)
 * 157+P+A   1   apiScheme           (uint8: 0x00 http, 0x01 https)
 * total = 158 + P + A
 * ```
 *
 * Each endpoint is one contiguous run - host length, host, port - so the two
 * are never interleaved and a reader walks them in order.
 *
 * This byte string is the only thing that is hashed and signed, so both hosts,
 * both ports and `apiScheme` are all covered by the signature.
 */
export function serializeBeaconPayload(
  payload: BeaconPayloadV1 | BeaconPayloadV1Input,
): Uint8Array {
  const canonical = normalizeBeaconPayload(payload);
  const p2pHostBytes = utf8Encode(canonical.p2pHost);
  const apiHostBytes = utf8Encode(canonical.apiHost);
  const buffer = new Uint8Array(beaconPayloadSize(p2pHostBytes.length, apiHostBytes.length));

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

  const p = p2pHostBytes.length;
  const a = apiHostBytes.length;

  writeUint16LE(buffer, OFFSET_P2P_HOST_LENGTH, p);
  buffer.set(p2pHostBytes, OFFSET_P2P_HOST);
  writeUint16LE(buffer, offsetOfP2pPort(p), canonical.p2pPort);

  writeUint16LE(buffer, offsetOfApiHostLength(p), a);
  buffer.set(apiHostBytes, offsetOfApiHost(p));
  writeUint16LE(buffer, offsetOfApiPort(p, a), canonical.apiPort);
  buffer[offsetOfApiScheme(p, a)] = API_SCHEME_CODES[canonical.apiScheme];

  return buffer;
}

/** Convenience wrapper returning the canonical payload as upper-case hex. */
export function serializeBeaconPayloadToHex(
  payload: BeaconPayloadV1 | BeaconPayloadV1Input,
): string {
  return bytesToHex(serializeBeaconPayload(payload));
}
