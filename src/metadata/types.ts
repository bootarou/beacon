import type { BeaconValidationError } from '../errors.js';
import type { BeaconPackageV1, BeaconPayloadV1 } from '../protocol/types.js';

/**
 * Discovery Metadata value v1.
 *
 * Deliberately tiny. The registry address is not repeated inside the value:
 * it is already the source and the target of the metadata transaction that
 * carries it, and a second copy could only ever disagree with the first.
 */
export interface BeaconDiscoveryValueV1 {
  protocol: 'BNL_BEACON_DISCOVERY';
  version: 1;
}

/**
 * Anchor Metadata value v1.
 *
 * Carries the Beacon itself: the canonical payload and the node's signature
 * over its hash. Nothing that can be decoded from `payloadHex` is repeated
 * here - generation hash, keys, endpoints and block state all come back out
 * of the payload, and a duplicate could only disagree with it.
 */
export interface BeaconAnchorValueV1 {
  protocol: 'BNL_BEACON_ANCHOR';
  version: 1;
  /** SHA3-256 of the canonical payload, 32 bytes upper-case hex. */
  payloadHash: string;
  /** Canonical payload binary, upper-case hex. THE SOURCE OF TRUTH. */
  payloadHex: string;
  /** Transport-key signature over `payloadHash`, 64 bytes upper-case hex. */
  signature: string;
}

/** Where a metadata record sits on chain, as strings the SDK only compares. */
export interface BeaconMetadataPlacement {
  /**
   * Scoped metadata key as read from the chain. Accepts the uint64 or its
   * 16-character hex rendering; both are compared numerically.
   */
  scopedMetadataKey?: bigint | string;
  /** Address that signed the metadata transaction. */
  sourceAddress?: string;
  /** Address the metadata is attached to. */
  targetAddress?: string;
}

/**
 * Result of validating a discovery record. Not a boolean: BEYOND shows which
 * condition failed rather than "not a registry".
 */
export interface BeaconDiscoveryValidationResult {
  /** True only when every other flag is true. */
  valid: boolean;
  /** The value parsed as JSON and is an object. */
  formatValid: boolean;
  /** `protocol` is exactly `BNL_BEACON_DISCOVERY`. */
  protocolValid: boolean;
  /** `version` is the number 1. */
  versionValid: boolean;
  /**
   * The scoped key equals the one derived from the fixed logical key.
   * `null` when no key was supplied to compare against.
   */
  keyValid: boolean | null;
  /**
   * Source and target are the same account - a registry declares itself.
   * `null` when no addresses were supplied.
   */
  selfDeclared: boolean | null;
  errors: BeaconValidationError[];
  value?: BeaconDiscoveryValueV1;
}

/** Result of validating one anchor record. */
export interface BeaconAnchorValidationResult {
  /** True only when every other flag is true. */
  valid: boolean;
  /** The value parsed as JSON and is an object. */
  formatValid: boolean;
  /** `protocol` is exactly `BNL_BEACON_ANCHOR`. */
  protocolValid: boolean;
  /** `version` is the number 1. */
  versionValid: boolean;
  /** `payloadHex` decodes and the declared `payloadHash` matches SHA3-256. */
  payloadValid: boolean;
  /** The transport signature verifies against the payload's transport key. */
  signatureValid: boolean;
  /**
   * The scoped key equals the one derived from `payloadHash`.
   * `null` when no key was supplied to compare against.
   */
  keyValid: boolean | null;
  errors: BeaconValidationError[];
  /** Present once `payloadValid` is true. */
  payload?: BeaconPayloadV1;
  /** Present once `payloadValid` is true. */
  package?: BeaconPackageV1;
  /** Present once `formatValid` is true. */
  value?: BeaconAnchorValueV1;
}
