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
export const ENDPOINT_LENGTH_SIZE = 2;
export const SIGNATURE_SIZE = 64;

// --- canonical offsets -----------------------------------------------------

export const OFFSET_MAGIC = 0;
export const OFFSET_VERSION = 4;
export const OFFSET_GENERATION_HASH = 5;
export const OFFSET_TRANSPORT_PUBLIC_KEY = 37;
export const OFFSET_MAIN_PUBLIC_KEY = 69;
export const OFFSET_HEIGHT = 101;
export const OFFSET_BLOCK_HASH = 109;
export const OFFSET_BLOCK_TIMESTAMP = 141;
export const OFFSET_ENDPOINT_LENGTH = 149;
export const OFFSET_ENDPOINT = 151;

/** Fixed-size part of the payload; the endpoint bytes follow it. */
export const BEACON_HEADER_SIZE = OFFSET_ENDPOINT; // 151

// --- value limits ----------------------------------------------------------

/** Largest value representable by an unsigned 64-bit integer. */
export const UINT64_MAX = 18446744073709551615n; // 2n ** 64n - 1n

/** Largest value representable by the uint16 endpoint length prefix. */
export const UINT16_MAX = 65535;

/**
 * Protocol limit for the UTF-8 byte length of `endpoint`.
 *
 * A DNS name is at most 253 bytes, plus ':' and a port; 512 leaves head-room
 * for bracketed IPv6 literals and future transports while keeping a Beacon
 * comfortably small. Values above this are rejected by serializer and parser
 * alike, so both sides agree on the maximum payload size.
 */
export const MAX_ENDPOINT_BYTE_LENGTH = 512;

/** Endpoint must not be empty. */
export const MIN_ENDPOINT_BYTE_LENGTH = 1;

/** Smallest legal canonical payload (1-byte endpoint). */
export const MIN_PAYLOAD_SIZE = BEACON_HEADER_SIZE + MIN_ENDPOINT_BYTE_LENGTH; // 152

/** Largest legal canonical payload. */
export const MAX_PAYLOAD_SIZE = BEACON_HEADER_SIZE + MAX_ENDPOINT_BYTE_LENGTH; // 663

/** Hash algorithm applied to the canonical payload binary. */
export const BEACON_HASH_ALGORITHM = 'SHA3-256';

/** Signature algorithm applied to the payload hash. */
export const BEACON_SIGNATURE_ALGORITHM = 'Ed25519';
