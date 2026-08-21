import { BeaconErrorCode, toValidationError, type BeaconValidationError } from '../errors.js';
import { utf8Encode } from '../utils/bytes.js';
import {
  BEACON_DISCOVERY_PROTOCOL,
  BEACON_DISCOVERY_VERSION_V1,
  MAX_METADATA_JSON_BYTES,
} from './constants.js';
import { getBeaconDiscoveryMetadataKey, normalizeScopedMetadataKey } from './keys.js';
import type {
  BeaconDiscoveryValidationResult,
  BeaconDiscoveryValueV1,
  BeaconMetadataPlacement,
} from './types.js';

/**
 * Discovery Metadata v1 - a registry account saying, about itself, that it is
 * a Beacon Registry.
 *
 * The value carries two fields and nothing else. Which account the statement
 * is about is not written inside it: that is the source and the target of the
 * metadata transaction, and a copy in the value could only ever disagree.
 *
 * The JSON is not signed, so whitespace, indentation and key order carry no
 * meaning. Validation reads field values, never the byte layout.
 */

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** The canonical discovery value. */
export function beaconDiscoveryValue(): BeaconDiscoveryValueV1 {
  return { protocol: BEACON_DISCOVERY_PROTOCOL, version: BEACON_DISCOVERY_VERSION_V1 };
}

/**
 * The discovery value as compact UTF-8 JSON, ready to be a metadata value.
 *
 * Compact because a metadata value is capped in bytes; there is nothing to
 * gain from pretty printing something no human reads on chain.
 */
export function encodeBeaconDiscoveryValue(): string {
  return JSON.stringify(beaconDiscoveryValue());
}

/** The encoded discovery value as bytes. */
export function encodeBeaconDiscoveryValueBytes(): Uint8Array {
  return utf8Encode(encodeBeaconDiscoveryValue());
}

/**
 * Validates a discovery record.
 *
 * Value-only when called with just the value; supply `placement` to also check
 * that the record sits where a discovery record has to sit - under the fixed
 * scoped key, with source and target being the same account.
 *
 * Never throws: metadata read from a chain is external input, and a malformed
 * value is an answer ("not a registry"), not an exception.
 *
 * Unknown fields are accepted on purpose. `protocol` and `version` are what
 * pins the meaning of the record; rejecting a record that carries an extra
 * field would make every future addition a breaking change.
 */
export function validateBeaconDiscoveryMetadata(
  input: string | unknown,
  placement: BeaconMetadataPlacement = {},
): BeaconDiscoveryValidationResult {
  const errors: BeaconValidationError[] = [];
  const result: BeaconDiscoveryValidationResult = {
    valid: false,
    formatValid: false,
    protocolValid: false,
    versionValid: false,
    keyValid: placement.scopedMetadataKey === undefined ? null : false,
    selfDeclared:
      placement.sourceAddress === undefined || placement.targetAddress === undefined ? null : false,
    errors,
  };

  // --- format ---
  let parsed: unknown = input;
  if (typeof input === 'string') {
    if (utf8Encode(input).length > MAX_METADATA_JSON_BYTES) {
      errors.push({
        code: BeaconErrorCode.METADATA_VALUE_TOO_LARGE,
        message: `discovery value exceeds ${MAX_METADATA_JSON_BYTES} bytes`,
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
      message: 'discovery value must be a JSON object',
      field: 'value',
    });
    return result;
  }
  result.formatValid = true;

  // --- protocol / version, both exact ---
  if (parsed['protocol'] === BEACON_DISCOVERY_PROTOCOL) {
    result.protocolValid = true;
  } else {
    errors.push({
      code: BeaconErrorCode.INVALID_METADATA_PROTOCOL,
      message: `protocol must be "${BEACON_DISCOVERY_PROTOCOL}"`,
      field: 'protocol',
      details: { field: 'protocol', expected: BEACON_DISCOVERY_PROTOCOL, actual: String(parsed['protocol']) },
    });
  }

  // The number 1, not the string "1": a version that changes type is a
  // different statement, and accepting both makes the check meaningless.
  if (parsed['version'] === BEACON_DISCOVERY_VERSION_V1) {
    result.versionValid = true;
  } else {
    errors.push({
      code: BeaconErrorCode.UNSUPPORTED_METADATA_VERSION,
      message: `unsupported discovery version ${JSON.stringify(parsed['version'])}`,
      field: 'version',
      details: { field: 'version', expected: BEACON_DISCOVERY_VERSION_V1, actual: String(parsed['version']) },
    });
  }

  if (result.protocolValid && result.versionValid) {
    result.value = beaconDiscoveryValue();
  }

  // --- placement ---
  if (placement.scopedMetadataKey !== undefined) {
    try {
      const actual = normalizeScopedMetadataKey(placement.scopedMetadataKey);
      const expected = getBeaconDiscoveryMetadataKey();
      result.keyValid = actual === expected;
      if (!result.keyValid) {
        errors.push({
          code: BeaconErrorCode.METADATA_KEY_MISMATCH,
          message: 'scoped metadata key is not the discovery key',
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

  if (placement.sourceAddress !== undefined && placement.targetAddress !== undefined) {
    // Plain string comparison after trimming and case folding. Address
    // formats belong to the chain client, not to this SDK; callers pass
    // whatever their client produced, consistently for both sides.
    const source = String(placement.sourceAddress).trim().toUpperCase();
    const target = String(placement.targetAddress).trim().toUpperCase();
    result.selfDeclared = source.length > 0 && source === target;
    if (!result.selfDeclared) {
      errors.push({
        code: BeaconErrorCode.METADATA_NOT_SELF_DECLARED,
        message: 'a discovery record must be attached by the registry to itself',
        field: 'sourceAddress',
        details: { field: 'sourceAddress', expected: target, actual: source },
      });
    }
  }

  result.valid =
    result.formatValid &&
    result.protocolValid &&
    result.versionValid &&
    result.keyValid !== false &&
    result.selfDeclared !== false;

  return result;
}

/** Convenience predicate over {@link validateBeaconDiscoveryMetadata}. */
export function isBeaconDiscoveryMetadata(
  input: string | unknown,
  placement: BeaconMetadataPlacement = {},
): boolean {
  return validateBeaconDiscoveryMetadata(input, placement).valid;
}
