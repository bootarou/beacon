import { BeaconError, BeaconErrorCode } from '../errors.js';
import { BEACON_VERSION_V1, SIGNATURE_SIZE } from '../protocol/constants.js';
import { deserializeBeaconPayload } from '../protocol/deserializer.js';
import { normalizeHash32 } from '../protocol/validator.js';
import { bytesToHex, hexToBytes } from '../utils/hex.js';
import { hashPayloadBytes } from '../crypto/hash.js';
import type { BeaconPackageV1 } from '../protocol/types.js';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Structurally parses a Beacon Package.
 *
 * `payloadHex` is decoded and becomes the package's `payload`; any readable
 * payload present in the input is ignored here (use `validateBeaconPackage`
 * to check that it agrees). The payload hash is recomputed, and a declared
 * `payloadHash` that disagrees is rejected outright.
 *
 * This function performs no signature verification - it only guarantees that
 * what you hold is a well-formed v1 package.
 */
export function parseBeaconPackage(input: unknown): BeaconPackageV1 {
  if (!isRecord(input)) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_PACKAGE_FORMAT,
      `beacon package must be an object, received ${input === null ? 'null' : typeof input}`,
    );
  }

  const declaredVersion = input['version'];
  if (declaredVersion !== undefined && declaredVersion !== BEACON_VERSION_V1) {
    throw new BeaconError(
      BeaconErrorCode.UNSUPPORTED_VERSION,
      `unsupported package version ${String(declaredVersion)}; expected ${BEACON_VERSION_V1}`,
      { field: 'version', expected: BEACON_VERSION_V1, actual: String(declaredVersion) },
    );
  }

  const payloadBytes = hexToBytes(input['payloadHex'], {
    field: 'payloadHex',
    code: BeaconErrorCode.INVALID_HEX,
  });
  const payload = deserializeBeaconPayload(payloadBytes);
  const payloadHash = bytesToHex(hashPayloadBytes(payloadBytes));

  if (input['payloadHash'] !== undefined) {
    const declaredHash = normalizeHash32(
      input['payloadHash'],
      'payloadHash',
      BeaconErrorCode.INVALID_PAYLOAD_HASH_FORMAT,
    );
    if (declaredHash !== payloadHash) {
      throw new BeaconError(
        BeaconErrorCode.PAYLOAD_HASH_MISMATCH,
        'payloadHash does not match SHA3-256 of the canonical payload',
        { field: 'payloadHash', expected: payloadHash, actual: declaredHash },
      );
    }
  }

  const signatureHex = bytesToHex(
    hexToBytes(input['signature'], {
      field: 'signature',
      code: BeaconErrorCode.INVALID_SIGNATURE_FORMAT,
      byteLength: SIGNATURE_SIZE,
    }),
  );

  return Object.freeze({
    version: BEACON_VERSION_V1 as 1,
    payload: Object.freeze(payload),
    payloadHex: bytesToHex(payloadBytes),
    payloadHash,
    signature: signatureHex,
  });
}

/**
 * Assembles a package from a canonical payload and a signature produced
 * elsewhere (e.g. by an external signing service).
 */
export function beaconPackageFromParts(
  payloadHex: string,
  signature: string | Uint8Array,
): BeaconPackageV1 {
  return parseBeaconPackage({
    version: BEACON_VERSION_V1,
    payloadHex,
    signature: typeof signature === 'string' ? signature : bytesToHex(signature),
  });
}
