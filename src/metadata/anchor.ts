import { BeaconErrorCode, toValidationError, type BeaconValidationError } from '../errors.js';
import { HASH_SIZE, SIGNATURE_SIZE } from '../protocol/constants.js';
import { parseBeaconPackage } from '../package/parse.js';
import { verifyBeaconSignature } from '../crypto/verify.js';
import { normalizeHex } from '../utils/hex.js';
import { utf8Encode } from '../utils/bytes.js';
import type { BeaconPackageV1 } from '../protocol/types.js';
import {
  BEACON_ANCHOR_PROTOCOL,
  BEACON_ANCHOR_VERSION_V1,
  MAX_METADATA_JSON_BYTES,
  SYMBOL_METADATA_VALUE_MAX_BYTES,
} from './constants.js';
import { getBeaconAnchorMetadataKey, normalizeScopedMetadataKey } from './keys.js';
import type {
  BeaconAnchorValidationResult,
  BeaconAnchorValueV1,
  BeaconMetadataPlacement,
} from './types.js';

/**
 * Anchor Metadata v1 - one verified Beacon, stored on a registry account.
 *
 * The value carries the Beacon and nothing derived from it. `payloadHex` is
 * the source of truth; generation hash, keys, endpoints and block state are
 * decoded from it rather than repeated beside it, so there is no second copy
 * that could disagree.
 *
 * The signature in the value is the node's transport signature, taken from the
 * Beacon File unchanged. It is not the signature of the account that submits
 * the anchor transaction - those two answer different questions.
 */

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Builds the anchor value from a verified Beacon.
 *
 * Takes the package (or its three parts) as they came out of the Beacon File.
 * Never re-derives a payload from readable metadata: an anchor records the
 * bytes that were signed, not a reconstruction of them.
 */
export function beaconAnchorValue(
  input: BeaconPackageV1 | Pick<BeaconAnchorValueV1, 'payloadHash' | 'payloadHex' | 'signature'>,
): BeaconAnchorValueV1 {
  const payloadHex = normalizeHex(input.payloadHex, {
    field: 'payloadHex',
    code: BeaconErrorCode.INVALID_HEX,
  });
  const payloadHash = normalizeHex(input.payloadHash, {
    field: 'payloadHash',
    code: BeaconErrorCode.INVALID_PAYLOAD_HASH_FORMAT,
    byteLength: HASH_SIZE,
  });
  const signature = normalizeHex(input.signature, {
    field: 'signature',
    code: BeaconErrorCode.INVALID_SIGNATURE_FORMAT,
    byteLength: SIGNATURE_SIZE,
  });

  return {
    protocol: BEACON_ANCHOR_PROTOCOL,
    version: BEACON_ANCHOR_VERSION_V1,
    payloadHash,
    payloadHex,
    signature,
  };
}

/**
 * The anchor value as compact UTF-8 JSON, ready to be a metadata value.
 *
 * Key order is fixed and no indentation is emitted. The JSON is not signed, so
 * this changes no meaning - it keeps the byte count down and makes two
 * encodings of the same Beacon comparable.
 */
export function encodeBeaconAnchorValue(
  input: BeaconPackageV1 | Pick<BeaconAnchorValueV1, 'payloadHash' | 'payloadHex' | 'signature'>,
): string {
  const value = beaconAnchorValue(input);
  return JSON.stringify({
    protocol: value.protocol,
    version: value.version,
    payloadHash: value.payloadHash,
    payloadHex: value.payloadHex,
    signature: value.signature,
  });
}

/** The encoded anchor value as bytes - what the transaction actually carries. */
export function encodeBeaconAnchorValueBytes(
  input: BeaconPackageV1 | Pick<BeaconAnchorValueV1, 'payloadHash' | 'payloadHex' | 'signature'>,
): Uint8Array {
  return utf8Encode(encodeBeaconAnchorValue(input));
}

/**
 * Byte size of the encoded anchor value, and whether a network will take it.
 *
 * Counted in bytes, not characters: the limit a node enforces is a byte limit.
 */
export function beaconAnchorValueSize(
  input: BeaconPackageV1 | Pick<BeaconAnchorValueV1, 'payloadHash' | 'payloadHex' | 'signature'>,
  maxBytes: number = SYMBOL_METADATA_VALUE_MAX_BYTES,
): { bytes: number; maxBytes: number; fits: boolean } {
  const bytes = encodeBeaconAnchorValueBytes(input).length;
  return { bytes, maxBytes, fits: bytes <= maxBytes };
}

/**
 * Validates one anchor record.
 *
 * Value-only when called with just the value; supply `placement.scopedMetadataKey`
 * to also check that the record sits under the key its own payload hash derives.
 * That last check is what stops a valid Beacon from being filed under someone
 * else's key.
 *
 * Never throws. Anchor values come off a public chain and anyone can write
 * one, so every failure is a result, not an exception.
 */
export function validateBeaconAnchorMetadata(
  input: string | unknown,
  placement: BeaconMetadataPlacement = {},
): BeaconAnchorValidationResult {
  const errors: BeaconValidationError[] = [];
  const result: BeaconAnchorValidationResult = {
    valid: false,
    formatValid: false,
    protocolValid: false,
    versionValid: false,
    payloadValid: false,
    signatureValid: false,
    keyValid: placement.scopedMetadataKey === undefined ? null : false,
    errors,
  };

  // --- format ---
  let parsed: unknown = input;
  if (typeof input === 'string') {
    if (utf8Encode(input).length > MAX_METADATA_JSON_BYTES) {
      errors.push({
        code: BeaconErrorCode.METADATA_VALUE_TOO_LARGE,
        message: `anchor value exceeds ${MAX_METADATA_JSON_BYTES} bytes`,
        field: 'value',
      });
      return result;
    }
    try {
      parsed = JSON.parse(input);
    } catch (error) {
      errors.push(toValidationError(error, 'value'));
      return result;
    }
  }

  if (!isRecord(parsed)) {
    errors.push({
      code: BeaconErrorCode.INVALID_METADATA_FORMAT,
      message: 'anchor value must be a JSON object',
      field: 'value',
    });
    return result;
  }
  result.formatValid = true;

  // --- protocol / version, both exact ---
  if (parsed['protocol'] === BEACON_ANCHOR_PROTOCOL) {
    result.protocolValid = true;
  } else {
    errors.push({
      code: BeaconErrorCode.INVALID_METADATA_PROTOCOL,
      message: `protocol must be "${BEACON_ANCHOR_PROTOCOL}"`,
      field: 'protocol',
      details: { field: 'protocol', expected: BEACON_ANCHOR_PROTOCOL, actual: String(parsed['protocol']) },
    });
  }

  if (parsed['version'] === BEACON_ANCHOR_VERSION_V1) {
    result.versionValid = true;
  } else {
    errors.push({
      code: BeaconErrorCode.UNSUPPORTED_METADATA_VERSION,
      message: `unsupported anchor version ${JSON.stringify(parsed['version'])}`,
      field: 'version',
      details: { field: 'version', expected: BEACON_ANCHOR_VERSION_V1, actual: String(parsed['version']) },
    });
  }

  // --- the Beacon itself ---
  // parseBeaconPackage decodes payloadHex, recomputes SHA3-256 and rejects a
  // declared payloadHash that disagrees. The hash check is not repeated here.
  let pkg: BeaconPackageV1 | undefined;
  try {
    pkg = parseBeaconPackage({
      version: BEACON_ANCHOR_VERSION_V1,
      payloadHex: parsed['payloadHex'],
      payloadHash: parsed['payloadHash'],
      signature: parsed['signature'],
    });
    result.payloadValid = true;
    result.payload = pkg.payload;
    result.package = pkg;
  } catch (error) {
    errors.push(toValidationError(error, 'payloadHex'));
  }

  if (pkg) {
    // The transport key comes out of the payload, never out of the JSON: a
    // record that names its own verifying key proves nothing.
    result.signatureValid = verifyBeaconSignature(
      pkg.payload,
      pkg.signature,
      pkg.payload.transportPublicKey,
    );
    if (!result.signatureValid) {
      errors.push({
        code: BeaconErrorCode.SIGNATURE_INVALID,
        message: 'transport signature does not verify against the payload transport key',
        field: 'signature',
      });
    }

    if (result.protocolValid && result.versionValid) {
      result.value = {
        protocol: BEACON_ANCHOR_PROTOCOL,
        version: BEACON_ANCHOR_VERSION_V1,
        payloadHash: pkg.payloadHash,
        payloadHex: pkg.payloadHex,
        signature: pkg.signature,
      };
    }
  }

  // --- placement ---
  if (placement.scopedMetadataKey !== undefined) {
    if (!pkg) {
      // Without a payload hash there is nothing to derive a key from.
      result.keyValid = false;
    } else {
      try {
        const actual = normalizeScopedMetadataKey(placement.scopedMetadataKey);
        const expected = getBeaconAnchorMetadataKey(pkg.payloadHash);
        result.keyValid = actual === expected;
        if (!result.keyValid) {
          errors.push({
            code: BeaconErrorCode.METADATA_KEY_MISMATCH,
            message: 'scoped metadata key is not the key derived from this payload hash',
            field: 'scopedMetadataKey',
            details: {
              field: 'scopedMetadataKey',
              expected: expected.toString(16).toUpperCase(),
              actual: actual.toString(16).toUpperCase(),
            },
          });
        }
      } catch (error) {
        result.keyValid = false;
        errors.push(toValidationError(error, 'scopedMetadataKey'));
      }
    }
  }

  result.valid =
    result.formatValid &&
    result.protocolValid &&
    result.versionValid &&
    result.payloadValid &&
    result.signatureValid &&
    result.keyValid !== false;

  return result;
}

/** Convenience predicate over {@link validateBeaconAnchorMetadata}. */
export function isBeaconAnchorMetadata(
  input: string | unknown,
  placement: BeaconMetadataPlacement = {},
): boolean {
  return validateBeaconAnchorMetadata(input, placement).valid;
}

/**
 * Cheap pre-filter for a list of metadata entries read off a chain.
 *
 * A registry account may carry unrelated metadata. This says only "looks like
 * an anchor record of a version we handle" - it verifies nothing. Run
 * {@link validateBeaconAnchorMetadata} on whatever survives.
 */
export function looksLikeBeaconAnchorValue(input: string | unknown): boolean {
  let parsed: unknown = input;
  if (typeof input === 'string') {
    if (input.length > MAX_METADATA_JSON_BYTES) return false;
    try {
      parsed = JSON.parse(input);
    } catch {
      return false;
    }
  }
  if (!isRecord(parsed)) return false;
  return (
    parsed['protocol'] === BEACON_ANCHOR_PROTOCOL && parsed['version'] === BEACON_ANCHOR_VERSION_V1
  );
}
