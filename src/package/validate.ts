import {
  BeaconError,
  BeaconErrorCode,
  toValidationError,
  type BeaconValidationError,
} from '../errors.js';
import { BEACON_VERSION_V1, SIGNATURE_SIZE } from '../protocol/constants.js';
import { deserializeBeaconPayload } from '../protocol/deserializer.js';
import {
  normalizeApiScheme,
  normalizeHash32,
  normalizePort,
  normalizePublicKey,
  normalizeUint64,
} from '../protocol/validator.js';
import { bytesToHex, hexToBytes } from '../utils/hex.js';
import { hashPayloadBytes } from '../crypto/hash.js';
import { verifySignature } from '../crypto/verify.js';
import type {
  BeaconPackageV1,
  BeaconPayloadV1,
  BeaconValidationResult,
} from '../protocol/types.js';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function mismatch(field: string, expected: string, actual: string): BeaconValidationError {
  return {
    code: BeaconErrorCode.METADATA_PAYLOAD_MISMATCH,
    message: `${field} in the readable metadata does not match the signed payload`,
    field,
    details: { field, expected, actual },
  };
}

/**
 * Compares a human-readable payload representation against the payload
 * decoded from `payloadHex` (the source of truth).
 *
 * Hex casing and uint64 representation (bigint / number / decimal string) are
 * normalized before comparison; everything else must match exactly.
 */
export function compareReadablePayload(
  decoded: BeaconPayloadV1,
  readable: unknown,
): BeaconValidationError[] {
  if (!isRecord(readable)) {
    return [
      {
        code: BeaconErrorCode.METADATA_PAYLOAD_MISMATCH,
        message: 'readable payload metadata is missing or is not an object',
        field: 'payload',
      },
    ];
  }

  const errors: BeaconValidationError[] = [];

  const hexFields = [
    ['generationHash', BeaconErrorCode.INVALID_GENERATION_HASH, normalizeHash32],
    ['transportPublicKey', BeaconErrorCode.INVALID_TRANSPORT_PUBLIC_KEY, normalizePublicKey],
    ['mainPublicKey', BeaconErrorCode.INVALID_MAIN_PUBLIC_KEY, normalizePublicKey],
    ['blockHash', BeaconErrorCode.INVALID_BLOCK_HASH, normalizeHash32],
  ] as const;

  for (const [field, code, normalizer] of hexFields) {
    try {
      const value = normalizer(readable[field], field, code);
      const expected = decoded[field];
      if (value !== expected) errors.push(mismatch(field, expected, value));
    } catch (error) {
      errors.push(toValidationError(error, field));
    }
  }

  const uintFields = [
    ['height', BeaconErrorCode.INVALID_HEIGHT],
    ['blockTimestamp', BeaconErrorCode.INVALID_TIMESTAMP],
  ] as const;

  for (const [field, code] of uintFields) {
    try {
      const value = normalizeUint64(readable[field], field, code);
      const expected = decoded[field];
      if (value !== expected) {
        errors.push(mismatch(field, expected.toString(), value.toString()));
      }
    } catch (error) {
      errors.push(toValidationError(error, field));
    }
  }

  const portFields = [
    ['p2pPort', BeaconErrorCode.INVALID_P2P_PORT],
    ['apiPort', BeaconErrorCode.INVALID_API_PORT],
  ] as const;

  for (const [field, code] of portFields) {
    try {
      const value = normalizePort(readable[field], field, code);
      const expected = decoded[field];
      if (value !== expected) {
        errors.push(mismatch(field, expected.toString(), value.toString()));
      }
    } catch (error) {
      errors.push(toValidationError(error, field));
    }
  }

  try {
    const value = normalizeApiScheme(readable['apiScheme']);
    if (value !== decoded.apiScheme) {
      errors.push(mismatch('apiScheme', decoded.apiScheme, value));
    }
  } catch (error) {
    errors.push(toValidationError(error, 'apiScheme'));
  }

  const hostFields = [
    ['p2pHost', BeaconErrorCode.INVALID_P2P_HOST],
    ['apiHost', BeaconErrorCode.INVALID_API_HOST],
  ] as const;

  for (const [field, code] of hostFields) {
    const value = readable[field];
    if (typeof value !== 'string') {
      errors.push({
        code,
        message: `${field} in the readable metadata must be a string`,
        field,
      });
    } else if (value !== decoded[field]) {
      errors.push(mismatch(field, decoded[field], value));
    }
  }

  return errors;
}

/**
 * Full offline validation of a Beacon Package.
 *
 * Never throws and never touches the network. The pipeline is:
 *
 *   payloadHex -> decode -> SHA3-256 -> compare with the declared payloadHash
 *              -> Ed25519 verify against the payload's transportPublicKey
 *              -> compare the readable metadata with the decoded payload
 *
 * The signature is always checked against the *recomputed* hash, never
 * against the `payloadHash` field supplied by the file, so a forged hash
 * field cannot make an unrelated signature verify.
 */
export function validateBeaconPackage(input: unknown): BeaconValidationResult {
  const errors: BeaconValidationError[] = [];
  const result: BeaconValidationResult = {
    valid: false,
    formatValid: false,
    payloadHashValid: false,
    signatureValid: false,
    metadataMatchesPayload: false,
    errors,
  };

  if (!isRecord(input)) {
    errors.push({
      code: BeaconErrorCode.INVALID_PACKAGE_FORMAT,
      message: `beacon package must be an object, received ${input === null ? 'null' : typeof input}`,
    });
    return result;
  }

  const declaredVersion = input['version'];
  if (declaredVersion !== undefined && declaredVersion !== BEACON_VERSION_V1) {
    errors.push({
      code: BeaconErrorCode.UNSUPPORTED_VERSION,
      message: `unsupported package version ${String(declaredVersion)}; expected ${BEACON_VERSION_V1}`,
      field: 'version',
      details: { field: 'version', expected: BEACON_VERSION_V1, actual: String(declaredVersion) },
    });
    return result;
  }

  // --- stage 1: payloadHex is the source of truth --------------------------
  let payloadBytes: Uint8Array;
  let payload: BeaconPayloadV1;
  try {
    payloadBytes = hexToBytes(input['payloadHex'], {
      field: 'payloadHex',
      code: BeaconErrorCode.INVALID_HEX,
    });
    payload = deserializeBeaconPayload(payloadBytes);
  } catch (error) {
    errors.push(toValidationError(error, 'payloadHex'));
    return result;
  }

  result.formatValid = true;
  result.payload = payload;

  // --- stage 2: payload hash ----------------------------------------------
  const computedHashBytes = hashPayloadBytes(payloadBytes);
  const computedHash = bytesToHex(computedHashBytes);
  result.computedPayloadHash = computedHash;

  try {
    const declaredHash = normalizeHash32(
      input['payloadHash'],
      'payloadHash',
      BeaconErrorCode.INVALID_PAYLOAD_HASH_FORMAT,
    );
    if (declaredHash === computedHash) {
      result.payloadHashValid = true;
    } else {
      errors.push({
        code: BeaconErrorCode.PAYLOAD_HASH_MISMATCH,
        message: 'payloadHash does not match SHA3-256 of the canonical payload',
        field: 'payloadHash',
        details: { field: 'payloadHash', expected: computedHash, actual: declaredHash },
      });
    }
  } catch (error) {
    errors.push(toValidationError(error, 'payloadHash'));
  }

  // --- stage 3: signature over the recomputed hash -------------------------
  try {
    const signatureBytes = hexToBytes(input['signature'], {
      field: 'signature',
      code: BeaconErrorCode.INVALID_SIGNATURE_FORMAT,
      byteLength: SIGNATURE_SIZE,
    });
    if (verifySignature(computedHashBytes, signatureBytes, payload.transportPublicKey)) {
      result.signatureValid = true;
    } else {
      errors.push({
        code: BeaconErrorCode.SIGNATURE_INVALID,
        message: 'signature does not verify against the transport public key in the payload',
        field: 'signature',
        details: { field: 'signature' },
      });
    }
  } catch (error) {
    errors.push(toValidationError(error, 'signature'));
  }

  // --- stage 4: readable metadata ------------------------------------------
  const metadataErrors = compareReadablePayload(payload, input['payload']);
  if (metadataErrors.length === 0) {
    result.metadataMatchesPayload = true;
  } else {
    errors.push(...metadataErrors);
  }

  result.valid =
    result.formatValid &&
    result.payloadHashValid &&
    result.signatureValid &&
    result.metadataMatchesPayload;

  return result;
}

/** High-level alias: verify a Beacon Package fully offline. */
export const verifyBeacon = validateBeaconPackage;

/**
 * Throwing variant of {@link validateBeaconPackage}.
 *
 * Returns a frozen, canonical package whose `payload` is the one decoded from
 * `payloadHex` - never the readable metadata that was passed in.
 */
export function assertValidBeaconPackage(input: unknown): BeaconPackageV1 {
  const result = validateBeaconPackage(input);
  if (!result.valid || !result.payload) {
    const first = result.errors[0];
    throw new BeaconError(
      first?.code ?? BeaconErrorCode.INVALID_PACKAGE_FORMAT,
      first?.message ?? 'invalid beacon package',
      first?.details ?? {},
    );
  }

  const record = input as Record<string, unknown>;
  return Object.freeze({
    version: BEACON_VERSION_V1 as 1,
    payload: Object.freeze(result.payload),
    payloadHex: (record['payloadHex'] as string).toUpperCase(),
    payloadHash: result.computedPayloadHash as string,
    signature: (record['signature'] as string).toUpperCase(),
  });
}
