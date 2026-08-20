import { BeaconError, BeaconErrorCode } from '../errors.js';
import { BEACON_VERSION_V1 } from '../protocol/constants.js';
import { serializeBeaconPayload } from '../protocol/serializer.js';
import { normalizeBeaconPayload } from '../protocol/validator.js';
import { bytesToHex } from '../utils/hex.js';
import { hashPayloadBytes } from '../crypto/hash.js';
import { signBeacon } from '../crypto/signer.js';
import { verifySignature } from '../crypto/verify.js';
import type {
  BeaconPackageV1,
  BeaconPayloadV1,
  BeaconPayloadV1Input,
  BeaconSigner,
} from '../protocol/types.js';

export interface CreateBeaconPackageOptions {
  /**
   * Require `signer.getPublicKey()` to equal `payload.transportPublicKey`.
   * Default `true`: signing a Beacon that claims a different transport key
   * would produce a package that can never verify.
   */
  requireMatchingPublicKey?: boolean;
  /**
   * Verify the signature before returning. Default `true` - it costs one
   * verification and turns a broken external signer into an immediate error
   * instead of an invalid Beacon in the field.
   */
  verifyAfterSigning?: boolean;
}

/**
 * Builds a complete, signed Beacon Package.
 *
 * ```text
 * payload -> canonical binary -> SHA3-256 -> signer.sign(hash) -> package
 * ```
 *
 * The returned object is frozen: once signed, the payload must never change.
 */
export async function createBeaconPackage(
  payload: BeaconPayloadV1 | BeaconPayloadV1Input,
  signer: BeaconSigner,
  options: CreateBeaconPackageOptions = {},
): Promise<BeaconPackageV1> {
  const { requireMatchingPublicKey = true, verifyAfterSigning = true } = options;

  const canonical: BeaconPayloadV1 = normalizeBeaconPayload(payload);
  const payloadBytes = serializeBeaconPayload(canonical);
  const payloadHashBytes = hashPayloadBytes(payloadBytes);

  if (requireMatchingPublicKey) {
    const signerPublicKey = (await signer.getPublicKey()).toUpperCase();
    if (signerPublicKey !== canonical.transportPublicKey) {
      throw new BeaconError(
        BeaconErrorCode.TRANSPORT_PUBLIC_KEY_MISMATCH,
        'signer public key does not match payload.transportPublicKey',
        {
          field: 'transportPublicKey',
          expected: canonical.transportPublicKey,
          actual: signerPublicKey,
        },
      );
    }
  }

  const signature = await signBeacon(canonical, signer);

  if (verifyAfterSigning) {
    const ok = verifySignature(payloadHashBytes, signature, canonical.transportPublicKey);
    if (!ok) {
      throw new BeaconError(
        BeaconErrorCode.SIGNATURE_INVALID,
        'the produced signature does not verify against the transport public key',
        { field: 'signature' },
      );
    }
  }

  return Object.freeze({
    version: BEACON_VERSION_V1 as 1,
    payload: Object.freeze(canonical),
    payloadHex: bytesToHex(payloadBytes),
    payloadHash: bytesToHex(payloadHashBytes),
    signature: bytesToHex(signature),
  });
}

/**
 * Two-step signing for external signers: hand the caller the exact bytes that
 * must be signed, then assemble the package with `beaconPackageFromParts`.
 */
export function prepareBeaconSigning(payload: BeaconPayloadV1 | BeaconPayloadV1Input): {
  payload: BeaconPayloadV1;
  payloadBytes: Uint8Array;
  payloadHex: string;
  payloadHash: Uint8Array;
  payloadHashHex: string;
} {
  const canonical = normalizeBeaconPayload(payload);
  const payloadBytes = serializeBeaconPayload(canonical);
  const payloadHash = hashPayloadBytes(payloadBytes);
  return {
    payload: canonical,
    payloadBytes,
    payloadHex: bytesToHex(payloadBytes),
    payloadHash,
    payloadHashHex: bytesToHex(payloadHash),
  };
}
