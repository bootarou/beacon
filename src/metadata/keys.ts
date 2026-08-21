import { metadataGenerateKey } from 'symbol-sdk/symbol';

import { BeaconError, BeaconErrorCode } from '../errors.js';
import { HASH_SIZE } from '../protocol/constants.js';
import { normalizeHex } from '../utils/hex.js';
import {
  BEACON_ANCHOR_LOGICAL_KEY_PREFIX,
  BEACON_DISCOVERY_LOGICAL_KEY,
  SCOPED_METADATA_KEY_HEX_LENGTH,
} from './constants.js';

/**
 * Scoped metadata keys, derived the way Symbol derives them.
 *
 * Every key here goes through `metadataGenerateKey` from the official
 * `symbol-sdk`. This SDK carries no truncation or hashing rule of its own:
 * a key produced here is by construction the key a Symbol node indexes, and
 * an SDK-local variant would only be a second, disagreeing definition.
 *
 * The logical keys are plain strings, so anyone can re-derive them without
 * this package.
 */

/**
 * Renders a scoped metadata key the way REST returns it: 16 upper-case hex
 * characters, most significant nibble first.
 */
export function beaconMetadataKeyToHex(key: bigint): string {
  if (typeof key !== 'bigint' || key < 0n) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_METADATA_KEY,
      'scoped metadata key must be a non-negative bigint',
      { field: 'scopedMetadataKey', actual: String(key) },
    );
  }
  return key.toString(16).toUpperCase().padStart(SCOPED_METADATA_KEY_HEX_LENGTH, '0');
}

/**
 * Accepts a scoped metadata key in either of the forms a chain client hands
 * out - the uint64 itself, or its hex rendering - and returns the number.
 */
export function normalizeScopedMetadataKey(
  value: bigint | string | number,
  field = 'scopedMetadataKey',
): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
    return BigInt(value);
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    // Decimal strings are what some REST clients produce for uint64.
    if (/^[0-9]+$/.test(trimmed) && !/^[0-9A-Fa-f]{16}$/.test(trimmed)) {
      return BigInt(trimmed);
    }
    if (/^[0-9A-Fa-f]{1,16}$/.test(trimmed)) {
      return BigInt(`0x${trimmed}`);
    }
  }
  throw new BeaconError(
    BeaconErrorCode.INVALID_METADATA_KEY,
    `${field} is not a scoped metadata key`,
    { field, actual: typeof value === 'string' ? value.slice(0, 32) : String(value) },
  );
}

/** The one logical key every Beacon Registry declares itself under. */
export function beaconDiscoveryLogicalKey(): string {
  return BEACON_DISCOVERY_LOGICAL_KEY;
}

/**
 * Scoped metadata key of the discovery record.
 *
 * The same value on every network - that is the point. A verifier searching a
 * chain for this key finds the registries without knowing any address first.
 */
export function getBeaconDiscoveryMetadataKey(): bigint {
  return metadataGenerateKey(BEACON_DISCOVERY_LOGICAL_KEY);
}

/** Hex rendering of {@link getBeaconDiscoveryMetadataKey}. */
export function getBeaconDiscoveryMetadataKeyHex(): string {
  return beaconMetadataKeyToHex(getBeaconDiscoveryMetadataKey());
}

/**
 * Logical metadata key of one anchored Beacon.
 *
 * The payload hash is normalized to upper-case hex first: the same Beacon must
 * derive the same key no matter how the caller spelled its hash, otherwise the
 * duplicate check silently stops working.
 */
export function beaconAnchorLogicalKey(payloadHash: string): string {
  const normalized = normalizeHex(payloadHash, {
    field: 'payloadHash',
    code: BeaconErrorCode.INVALID_PAYLOAD_HASH_FORMAT,
    byteLength: HASH_SIZE,
  });
  return `${BEACON_ANCHOR_LOGICAL_KEY_PREFIX}${normalized}`;
}

/**
 * Scoped metadata key of one anchored Beacon.
 *
 * Derived from the payload hash alone. Nothing time-based or random goes into
 * it: re-anchoring the same Beacon to the same registry has to collide, or
 * duplicates could not be detected at all.
 */
export function getBeaconAnchorMetadataKey(payloadHash: string): bigint {
  return metadataGenerateKey(beaconAnchorLogicalKey(payloadHash));
}

/** Hex rendering of {@link getBeaconAnchorMetadataKey}. */
export function getBeaconAnchorMetadataKeyHex(payloadHash: string): string {
  return beaconMetadataKeyToHex(getBeaconAnchorMetadataKey(payloadHash));
}
