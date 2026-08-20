import { sha3_256 as nobleSha3_256 } from '@noble/hashes/sha3';
import { serializeBeaconPayload } from '../protocol/serializer.js';
import { bytesToHex } from '../utils/hex.js';
import type { BeaconPayloadV1, BeaconPayloadV1Input } from '../protocol/types.js';

/**
 * SHA3-256 (FIPS 202), the hash used by Beacon and by Symbol/Catapult.
 *
 * Note this is NOT Keccak-256: `sha3_256(empty)` is
 * `A7FFC6F8BF1ED76651C14756A061D662F580FF4DE43B49FA82D80A4B80F8434A`.
 */
export function sha3_256(data: Uint8Array): Uint8Array {
  return nobleSha3_256(data);
}

/** SHA3-256 of arbitrary bytes, rendered as upper-case hex. */
export function sha3_256Hex(data: Uint8Array): string {
  return bytesToHex(nobleSha3_256(data));
}

/**
 * Beacon payload hash: SHA3-256 over the whole canonical payload binary
 * (magic and version included). 32 bytes.
 */
export function createBeaconHash(payload: BeaconPayloadV1 | BeaconPayloadV1Input): Uint8Array {
  return nobleSha3_256(serializeBeaconPayload(payload));
}

/** {@link createBeaconHash} rendered as upper-case hex. */
export function createBeaconHashHex(payload: BeaconPayloadV1 | BeaconPayloadV1Input): string {
  return bytesToHex(createBeaconHash(payload));
}

/** Hashes an already-serialized canonical payload. */
export function hashPayloadBytes(payloadBytes: Uint8Array): Uint8Array {
  return nobleSha3_256(payloadBytes);
}
