import { BeaconErrorCode } from '../errors.js';
import { hexToBytes } from '../utils/hex.js';
import { HASH_SIZE, PUBLIC_KEY_SIZE, SIGNATURE_SIZE } from '../protocol/constants.js';
import { createBeaconHash } from './hash.js';
import { symbolVerify } from './symbol-crypto.js';
import type { BeaconPayloadV1, BeaconPayloadV1Input } from '../protocol/types.js';

function toBytes(
  value: Uint8Array | string,
  byteLength: number,
  field: string,
  code: BeaconErrorCode,
): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.length !== byteLength) {
      throw new Error(`${field} must be ${byteLength} bytes, received ${value.length}`);
    }
    return value;
  }
  return hexToBytes(value, { field, code, byteLength });
}

/**
 * Verification of a 32-byte hash, delegated to symbol-sdk.
 *
 * What counts as a valid signature is Symbol's decision: this SDK adds no
 * verification policy of its own, so a Beacon verifies here exactly when a
 * Symbol/Catapult node would accept the same signature. Never throws: any
 * malformed input verifies as `false`.
 */
export function verifySignature(
  hash: Uint8Array | string,
  signature: Uint8Array | string,
  publicKey: Uint8Array | string,
): boolean {
  try {
    const hashBytes = toBytes(
      hash,
      HASH_SIZE,
      'payloadHash',
      BeaconErrorCode.INVALID_PAYLOAD_HASH_FORMAT,
    );
    const signatureBytes = toBytes(
      signature,
      SIGNATURE_SIZE,
      'signature',
      BeaconErrorCode.INVALID_SIGNATURE_FORMAT,
    );
    const publicKeyBytes = toBytes(
      publicKey,
      PUBLIC_KEY_SIZE,
      'transportPublicKey',
      BeaconErrorCode.INVALID_TRANSPORT_PUBLIC_KEY,
    );
    return symbolVerify(publicKeyBytes, hashBytes, signatureBytes);
  } catch {
    return false;
  }
}

/**
 * Verifies a Beacon signature against the payload itself.
 *
 * The payload is re-serialized and re-hashed here, so a signature can only
 * verify for the exact bytes it was produced over. The verification key is
 * `payload.transportPublicKey` unless `publicKey` is given explicitly.
 *
 * Returns `false` (never throws) for malformed payloads, keys or signatures;
 * use `validateBeaconPackage` when you need the reason.
 */
export function verifyBeaconSignature(
  payload: BeaconPayloadV1 | BeaconPayloadV1Input,
  signature: Uint8Array | string,
  publicKey?: Uint8Array | string,
): boolean {
  try {
    const hash = createBeaconHash(payload);
    return verifySignature(hash, signature, publicKey ?? payload.transportPublicKey);
  } catch {
    return false;
  }
}
