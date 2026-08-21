/**
 * Beacon Protocol v1 - canonical constants.
 *
 * The authoritative specification lives in `docs/beacon-protocol-v1.md`.
 * Every offset below is a byte offset into the canonical payload binary.
 */

/**
 * Magic bytes: ASCII "BNLB" (0x42 0x4E 0x4C 0x42).
 *
 * Treat as read-only; use {@link beaconMagicBytes} when you need a copy you
 * are allowed to mutate. (TypedArrays cannot be frozen at runtime.)
 */
export const BEACON_MAGIC: Uint8Array = new Uint8Array([0x42, 0x4e, 0x4c, 0x42]);

/** A fresh, mutable copy of {@link BEACON_MAGIC}. */
export function beaconMagicBytes(): Uint8Array {
  return new Uint8Array(BEACON_MAGIC);
}

/** ASCII rendering of {@link BEACON_MAGIC}. */
export const BEACON_MAGIC_ASCII = 'BNLB';

/** Protocol version handled by this parser. */
export const BEACON_VERSION_V1 = 1;

/** Versions this build is able to deserialize. */
export const SUPPORTED_BEACON_VERSIONS: readonly number[] = Object.freeze([BEACON_VERSION_V1]);

/** `protocol` discriminator used by the Beacon File JSON envelope. */
export const BEACON_FILE_PROTOCOL = 'BNL_BEACON';

// --- field sizes -----------------------------------------------------------

export const MAGIC_SIZE = 4;
export const VERSION_SIZE = 1;
export const HASH_SIZE = 32;
export const PUBLIC_KEY_SIZE = 32;
export const PRIVATE_KEY_SIZE = 32;
export const UINT64_SIZE = 8;
export const UINT16_SIZE = 2;
export const HOST_LENGTH_SIZE = 2;
export const PORT_SIZE = 2;
export const API_SCHEME_SIZE = 1;
export const SIGNATURE_SIZE = 64;

// --- canonical offsets -----------------------------------------------------
//
// A Beacon carries two endpoints, and each one is laid out as its own
// contiguous run so that reading it never requires jumping over the other:
//
//   p2pHostLength | p2pHost | p2pPort
//   apiHostLength | apiHost | apiPort | apiScheme
//
// Both hosts are variable length, so everything after `p2pHostLength` has to be
// located by walking forward. The `offsetOf*` helpers below are the only
// supported way to do that; do not hand-compute these offsets.

export const OFFSET_MAGIC = 0;
export const OFFSET_VERSION = 4;
export const OFFSET_GENERATION_HASH = 5;
export const OFFSET_TRANSPORT_PUBLIC_KEY = 37;
export const OFFSET_MAIN_PUBLIC_KEY = 69;
export const OFFSET_HEIGHT = 101;
export const OFFSET_BLOCK_HASH = 109;
export const OFFSET_BLOCK_TIMESTAMP = 141;
export const OFFSET_P2P_HOST_LENGTH = 149;
export const OFFSET_P2P_HOST = 151;

/** Fixed-size part that precedes the first variable-length field. */
export const BEACON_HEADER_SIZE = OFFSET_P2P_HOST; // 151

/**
 * Every byte that is not one of the two host strings:
 * header + p2pPort + apiHostLength + apiPort + apiScheme.
 *
 * Total payload = this + p2pHostLength + apiHostLength.
 */
export const BEACON_FIXED_SIZE =
  BEACON_HEADER_SIZE + PORT_SIZE + HOST_LENGTH_SIZE + PORT_SIZE + API_SCHEME_SIZE; // 158

/** Absolute offset of `p2pPort`. */
export function offsetOfP2pPort(p2pHostLength: number): number {
  return OFFSET_P2P_HOST + p2pHostLength;
}

/** Absolute offset of `apiHostLength`. */
export function offsetOfApiHostLength(p2pHostLength: number): number {
  return offsetOfP2pPort(p2pHostLength) + PORT_SIZE;
}

/** Absolute offset of `apiHost`. */
export function offsetOfApiHost(p2pHostLength: number): number {
  return offsetOfApiHostLength(p2pHostLength) + HOST_LENGTH_SIZE;
}

/** Absolute offset of `apiPort`. */
export function offsetOfApiPort(p2pHostLength: number, apiHostLength: number): number {
  return offsetOfApiHost(p2pHostLength) + apiHostLength;
}

/** Absolute offset of `apiScheme`. */
export function offsetOfApiScheme(p2pHostLength: number, apiHostLength: number): number {
  return offsetOfApiPort(p2pHostLength, apiHostLength) + PORT_SIZE;
}

/** Total canonical payload size for the two declared host lengths. */
export function beaconPayloadSize(p2pHostLength: number, apiHostLength: number): number {
  return BEACON_FIXED_SIZE + p2pHostLength + apiHostLength;
}

// --- value limits ----------------------------------------------------------

/** Largest value representable by an unsigned 64-bit integer. */
export const UINT64_MAX = 18446744073709551615n; // 2n ** 64n - 1n

/** Largest value representable by an unsigned 16-bit integer. */
export const UINT16_MAX = 65535;

/**
 * Protocol limit for the UTF-8 byte length of `p2pHost` and of `apiHost`.
 * The limit applies to each host independently.
 *
 * A DNS name is at most 253 bytes and an IPv6 literal at most 45; 512 leaves
 * head-room for internationalized names and future transports while keeping a
 * Beacon comfortably small. Serializer and parser share the limit, so both
 * sides agree on the maximum payload size.
 */
export const MAX_HOST_BYTE_LENGTH = 512;

/** Neither host may be empty. */
export const MIN_HOST_BYTE_LENGTH = 1;

/**
 * Lowest port number a Beacon may declare.
 *
 * Port 0 is the "any port" wildcard: it is never something a node actually
 * listens on, so a Beacon declaring it is malformed rather than merely
 * unusual. Both ports are therefore 1..65535.
 */
export const MIN_PORT = 1;

/** Highest port number a Beacon may declare. */
export const MAX_PORT = UINT16_MAX;

/** Smallest legal canonical payload (both hosts 1 byte). */
export const MIN_PAYLOAD_SIZE = BEACON_FIXED_SIZE + MIN_HOST_BYTE_LENGTH * 2; // 160

/** Largest legal canonical payload (both hosts at the limit). */
export const MAX_PAYLOAD_SIZE = BEACON_FIXED_SIZE + MAX_HOST_BYTE_LENGTH * 2; // 1182

/**
 * Wire codes for `apiScheme`.
 *
 * A Beacon states how its REST API must be reached, so a verifier never has to
 * guess between http and https - guessing is what produces a mismatch. The
 * value is a single byte; unknown codes are rejected rather than defaulted, so
 * a future scheme can be added without a v1 parser silently mis-reading it.
 */
export const API_SCHEME_CODES = Object.freeze({
  http: 0x00,
  https: 0x01,
} as const);

/** Reverse lookup for {@link API_SCHEME_CODES}. */
export const API_SCHEME_BY_CODE: Readonly<Record<number, 'http' | 'https'>> = Object.freeze({
  0x00: 'http',
  0x01: 'https',
} as const);

/** Every scheme name a v1 Beacon may declare. */
export const SUPPORTED_API_SCHEMES: readonly ('http' | 'https')[] = Object.freeze([
  'http',
  'https',
]);

/** Hash algorithm applied to the canonical payload binary. */
export const BEACON_HASH_ALGORITHM = 'SHA3-256';

/** Signature algorithm applied to the payload hash. */
export const BEACON_SIGNATURE_ALGORITHM = 'Ed25519';
