import { PrivateKey, PublicKey, Signature } from 'symbol-sdk';
import { KeyPair, Verifier } from 'symbol-sdk/symbol';

import { BeaconError, BeaconErrorCode } from '../errors.js';
import { PRIVATE_KEY_SIZE, PUBLIC_KEY_SIZE, SIGNATURE_SIZE } from '../protocol/constants.js';

/**
 * The one place this SDK talks to Symbol's cryptography.
 *
 * Every transport-key operation - key derivation, signing, verification - goes
 * through the official `symbol-sdk` types (`PrivateKey`, `PublicKey`,
 * `Signature`, `KeyPair`, `Verifier`), so a Beacon signature is by construction
 * whatever a Symbol/Catapult node would consider valid. This SDK deliberately
 * carries no Ed25519 implementation of its own and adds no verification policy
 * on top of Symbol's.
 *
 * Symbol's `KeyPair` uses hash mode `Sha2_512`, i.e. Ed25519 as specified in
 * RFC 8032. (NEM/NIS1's Keccak-based variant lives behind a different facade
 * and is not used here.)
 */

/** Byte sizes, re-stated from Symbol's own types as a build-time cross-check. */
export const SYMBOL_PRIVATE_KEY_SIZE: number = PrivateKey.SIZE;
export const SYMBOL_PUBLIC_KEY_SIZE: number = PublicKey.SIZE;
export const SYMBOL_SIGNATURE_SIZE: number = Signature.SIZE;

if (
  SYMBOL_PRIVATE_KEY_SIZE !== PRIVATE_KEY_SIZE ||
  SYMBOL_PUBLIC_KEY_SIZE !== PUBLIC_KEY_SIZE ||
  SYMBOL_SIGNATURE_SIZE !== SIGNATURE_SIZE
) {
  throw new BeaconError(
    BeaconErrorCode.INVALID_PACKAGE_FORMAT,
    'symbol-sdk key sizes do not match the Beacon protocol constants',
  );
}

/**
 * Runs `fn` with a Symbol `KeyPair` built from `seed`, then wipes the copy of
 * the seed that was handed to symbol-sdk.
 *
 * The key pair is built per call rather than held: nothing in this SDK keeps
 * Symbol key material alive between operations.
 */
function withKeyPair<T>(seed: Uint8Array, fn: (keyPair: KeyPair) => T): T {
  const privateKey = new PrivateKey(seed);
  try {
    return fn(new KeyPair(privateKey));
  } finally {
    // symbol-sdk copies the bytes into the PrivateKey, so this wipes that copy.
    privateKey.bytes.fill(0);
  }
}

/** Derives the Symbol public key of a 32-byte private key seed. */
export function symbolDerivePublicKey(seed: Uint8Array): Uint8Array {
  return withKeyPair(seed, (keyPair) => new Uint8Array(keyPair.publicKey.bytes));
}

/** Signs `message` with a 32-byte private key seed, Symbol-style. */
export function symbolSign(seed: Uint8Array, message: Uint8Array): Uint8Array {
  return withKeyPair(seed, (keyPair) => new Uint8Array(keyPair.sign(message).bytes));
}

/**
 * Verifies a signature exactly as Symbol does.
 *
 * Whether a signature is acceptable - canonical encodings, rejected keys - is
 * Symbol's decision, not this SDK's. Malformed input returns `false` rather
 * than throwing, so a caller can never mistake an error for a valid Beacon.
 */
export function symbolVerify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  try {
    const verifier = new Verifier(new PublicKey(publicKey));
    return verifier.verify(message, new Signature(signature));
  } catch {
    return false;
  }
}
