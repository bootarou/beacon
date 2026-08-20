import type { BeaconValidationError } from '../errors.js';

/**
 * Transport scheme of the node's REST API.
 *
 * Stated explicitly so a verifier never has to guess between http and https -
 * guessing is exactly what produces a scheme mismatch.
 */
export type BeaconApiScheme = 'http' | 'https';

/**
 * Beacon Payload v1 - the canonical, signed statement made by a node.
 *
 * This is the decoded ("object") form. Its byte-exact counterpart is produced
 * by `serializeBeaconPayload` and is the only thing that is ever hashed or
 * signed. Hex fields are canonically UPPER CASE 64-character strings.
 *
 * `magic` and `version` are not members of this object: they exist only in the
 * canonical binary (offsets 0..4) and, in decoded form, on
 * {@link BeaconPackageV1.version}.
 */
export interface BeaconPayloadV1 {
  /** Network generation hash, 32 bytes hex. Identifies the chain. */
  generationHash: string;
  /** Node transport public key, 32 bytes hex. The Beacon signer identity. */
  transportPublicKey: string;
  /**
   * Node main public key, 32 bytes hex.
   *
   * Association information: it links the node to the party running it and
   * lets several nodes be grouped under one identity. It is not by itself
   * proof of any legal or organizational operator, and it is never used to
   * sign a Beacon - that is always the transport key.
   */
  mainPublicKey: string;
  /** Observed block height, unsigned 64-bit. */
  height: bigint;
  /** Observed block hash, 32 bytes hex. */
  blockHash: string;
  /** Observed block timestamp, unsigned 64-bit (chain time). */
  blockTimestamp: bigint;
  /**
   * Host the node declares, without a port: an IPv4 literal, a bare IPv6
   * literal (no brackets), or a DNS name. UTF-8, 1..512 bytes.
   */
  host: string;
  /**
   * P2P / transport port. Together with `host` this is the endpoint at which
   * the identity in `transportPublicKey` claims to operate. 1..65535.
   */
  p2pPort: number;
  /**
   * REST API port. Together with `host` and `apiScheme` this is where a
   * verifier can read the node's chain state to check the block fields above.
   * 1..65535.
   */
  apiPort: number;
  /**
   * Scheme the REST API must be reached with: `http` or `https`. Use
   * `beaconApiUrl` to build the base URL rather than concatenating by hand.
   */
  apiScheme: BeaconApiScheme;
}

/**
 * Lenient input form accepted by the SDK's entry points.
 *
 * REST payloads and JSON files carry uint64 values as decimal strings and hex
 * in either case; `normalizeBeaconPayload` converts such input into a
 * canonical {@link BeaconPayloadV1}.
 */
export interface BeaconPayloadV1Input {
  generationHash: string;
  transportPublicKey: string;
  mainPublicKey: string;
  height: bigint | number | string;
  blockHash: string;
  blockTimestamp: bigint | number | string;
  host: string;
  p2pPort: number | string;
  apiPort: number | string;
  /** Case-insensitive: `HTTPS` is accepted and normalized to `https`. */
  apiScheme: BeaconApiScheme | string;
}

/**
 * A serialized Beacon plus its proof.
 *
 * `payloadHex` is the source of truth. `payload` is a decoded representation
 * for humans and UIs, and is only trustworthy once
 * `validateBeaconPackage` reports `metadataMatchesPayload`.
 */
export interface BeaconPackageV1 {
  version: 1;
  payload: BeaconPayloadV1;
  /** Canonical payload binary, upper-case hex. THE SOURCE OF TRUTH. */
  payloadHex: string;
  /** SHA3-256 of the canonical payload binary, upper-case hex (32 bytes). */
  payloadHash: string;
  /** Ed25519 signature over `payloadHash`, upper-case hex (64 bytes). */
  signature: string;
}

/** JSON envelope used to hand a Beacon from BNL to BEYOND. */
export interface BeaconFileV1 {
  protocol: 'BNL_BEACON';
  version: 1;
  network: {
    generationHash: string;
  };
  operator: {
    mainPublicKey: string;
  };
  node: {
    /** Host without a port. */
    host: string;
    /** P2P / transport port, JSON number. */
    p2pPort: number;
    /** REST API port, JSON number. */
    apiPort: number;
    /** REST API scheme, lower-case `http` or `https`. */
    apiScheme: BeaconApiScheme;
    transportPublicKey: string;
  };
  block: {
    /** Decimal string: JSON cannot represent uint64 losslessly. */
    height: string;
    hash: string;
    /** Decimal string. */
    timestamp: string;
  };
  proof: {
    payloadHash: string;
    signature: string;
  };
  /** Canonical payload binary, upper-case hex. THE SOURCE OF TRUTH. */
  payloadHex: string;
}

/**
 * Signing abstraction.
 *
 * The SDK never stores private keys. Implementations may wrap a local key, a
 * node-internal signer, or an external/hardware signer.
 */
export interface BeaconSigner {
  /** Transport public key of this signer, 32 bytes hex. */
  getPublicKey(): Promise<string> | string;
  /** Signs the 32-byte Beacon payload hash, returning a 64-byte signature. */
  sign(hash: Uint8Array): Promise<Uint8Array> | Uint8Array;
}

/**
 * Result of a full offline verification. Deliberately not a boolean: BEYOND
 * renders each flag separately so an operator can see *what* failed.
 */
export interface BeaconValidationResult {
  /** True only when every other flag is true. */
  valid: boolean;
  /** `payloadHex` is well-formed and decodes into a valid v1 payload. */
  formatValid: boolean;
  /** The declared `payloadHash` equals SHA3-256 of the decoded payload bytes. */
  payloadHashValid: boolean;
  /** The signature verifies against the payload's transport public key. */
  signatureValid: boolean;
  /** The human-readable metadata equals the decoded `payloadHex`. */
  metadataMatchesPayload: boolean;
  /** Machine-readable failures, ordered by the stage that produced them. */
  errors: BeaconValidationError[];
  /** Payload decoded from `payloadHex`, present whenever `formatValid` is true. */
  payload?: BeaconPayloadV1;
  /** Recomputed SHA3-256 of `payloadHex`, present whenever `formatValid` is true. */
  computedPayloadHash?: string;
}
