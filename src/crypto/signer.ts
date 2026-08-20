import { ed25519 } from '@noble/curves/ed25519';
import { BeaconError, BeaconErrorCode } from '../errors.js';
import { bytesToHex, hexToBytes } from '../utils/hex.js';
import { HASH_SIZE, PRIVATE_KEY_SIZE, SIGNATURE_SIZE } from '../protocol/constants.js';
import { createBeaconHash } from './hash.js';
import type { BeaconPayloadV1, BeaconPayloadV1Input, BeaconSigner } from '../protocol/types.js';

export type { BeaconSigner };

function toPrivateKeyBytes(privateKey: string | Uint8Array): Uint8Array {
  if (privateKey instanceof Uint8Array) {
    if (privateKey.length !== PRIVATE_KEY_SIZE) {
      throw new BeaconError(
        BeaconErrorCode.INVALID_PRIVATE_KEY,
        `transport private key must be ${PRIVATE_KEY_SIZE} bytes`,
        { field: 'transportPrivateKey', expected: PRIVATE_KEY_SIZE, actual: privateKey.length },
      );
    }
    return Uint8Array.prototype.slice.call(privateKey);
  }
  try {
    return hexToBytes(privateKey, {
      field: 'transportPrivateKey',
      code: BeaconErrorCode.INVALID_PRIVATE_KEY,
      byteLength: PRIVATE_KEY_SIZE,
    });
  } catch {
    // Re-thrown without the original message so a malformed key is never echoed back.
    throw new BeaconError(
      BeaconErrorCode.INVALID_PRIVATE_KEY,
      `transport private key must be ${PRIVATE_KEY_SIZE * 2} hexadecimal characters`,
      { field: 'transportPrivateKey' },
    );
  }
}

/**
 * In-memory signer around a Symbol/Catapult transport private key.
 *
 * The key lives only inside this object for its lifetime: it is never
 * serialized, logged, written to a Beacon File, or persisted by the SDK.
 * `toString`/`toJSON`/`util.inspect` are overridden so an accidental
 * `console.log(signer)` cannot leak it. Call {@link LocalBeaconSigner.destroy}
 * when done to zero the buffer.
 */
export class LocalBeaconSigner implements BeaconSigner {
  readonly #privateKey: Uint8Array;
  readonly #publicKey: string;
  #destroyed = false;

  constructor(privateKey: string | Uint8Array) {
    this.#privateKey = toPrivateKeyBytes(privateKey);
    this.#publicKey = bytesToHex(ed25519.getPublicKey(this.#privateKey));
  }

  /** Transport public key derived from the private key, upper-case hex. */
  getPublicKey(): string {
    return this.#publicKey;
  }

  /** Signs a 32-byte Beacon payload hash. */
  sign(hash: Uint8Array): Uint8Array {
    if (this.#destroyed) {
      throw new BeaconError(
        BeaconErrorCode.INVALID_PRIVATE_KEY,
        'signer has been destroyed',
        { field: 'signer' },
      );
    }
    if (!(hash instanceof Uint8Array) || hash.length !== HASH_SIZE) {
      throw new BeaconError(
        BeaconErrorCode.INVALID_PAYLOAD_HASH_FORMAT,
        `the value to sign must be a ${HASH_SIZE}-byte payload hash`,
        { field: 'payloadHash', expected: HASH_SIZE },
      );
    }
    return ed25519.sign(hash, this.#privateKey);
  }

  /** Zeroes the private key buffer. The signer cannot be used afterwards. */
  destroy(): void {
    this.#privateKey.fill(0);
    this.#destroyed = true;
  }

  toString(): string {
    return `LocalBeaconSigner(${this.#publicKey})`;
  }

  toJSON(): { type: string; publicKey: string } {
    return { type: 'LocalBeaconSigner', publicKey: this.#publicKey };
  }

  /** node:util.inspect hook - keeps the key out of console output. */
  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return this.toString();
  }
}

/** Creates a {@link LocalBeaconSigner} from a transport private key. */
export function createPrivateKeySigner(privateKey: string | Uint8Array): LocalBeaconSigner {
  return new LocalBeaconSigner(privateKey);
}

/**
 * Derives the Symbol-compatible Ed25519 public key of a private key.
 * Provided so BNL can check which transport key it is about to advertise.
 */
export function deriveTransportPublicKey(privateKey: string | Uint8Array): string {
  const bytes = toPrivateKeyBytes(privateKey);
  try {
    return bytesToHex(ed25519.getPublicKey(bytes));
  } finally {
    bytes.fill(0);
  }
}

/** Runtime check that a value implements {@link BeaconSigner}. */
export function isBeaconSigner(value: unknown): value is BeaconSigner {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as BeaconSigner).sign === 'function' &&
    typeof (value as BeaconSigner).getPublicKey === 'function'
  );
}

/**
 * Hashes the payload and asks the signer for a signature over that hash.
 * The returned signature is length-checked but not otherwise trusted.
 */
export async function signBeacon(
  payload: BeaconPayloadV1 | BeaconPayloadV1Input,
  signer: BeaconSigner,
): Promise<Uint8Array> {
  if (!isBeaconSigner(signer)) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_PACKAGE_FORMAT,
      'signer must implement getPublicKey() and sign()',
      { field: 'signer' },
    );
  }
  const hash = createBeaconHash(payload);
  const signature = await signer.sign(hash);
  if (!(signature instanceof Uint8Array) || signature.length !== SIGNATURE_SIZE) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_SIGNATURE_FORMAT,
      `signer returned ${signature instanceof Uint8Array ? `${signature.length} bytes` : typeof signature}, expected a ${SIGNATURE_SIZE}-byte Uint8Array`,
      { field: 'signature', expected: SIGNATURE_SIZE },
    );
  }
  return signature;
}

/** {@link signBeacon} rendered as upper-case hex. */
export async function signBeaconToHex(
  payload: BeaconPayloadV1 | BeaconPayloadV1Input,
  signer: BeaconSigner,
): Promise<string> {
  return bytesToHex(await signBeacon(payload, signer));
}
