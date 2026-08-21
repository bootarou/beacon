/**
 * Discovery / Anchor Metadata v1 - constants.
 *
 * The authoritative specification lives in
 * `docs/beacon-discovery-anchor-v1.md`.
 *
 * Two kinds of Account Metadata carry Beacons on chain:
 *
 *   Discovery Metadata  a registry account states, about itself, that it is a
 *                       Beacon Registry (source == target).
 *   Anchor Metadata     one verified Beacon, stored under a key derived from
 *                       its payload hash, on a registry account.
 *
 * Both values are UTF-8 JSON. Neither is signed: the JSON is a container, and
 * every security claim still rests on the Beacon's own transport signature
 * over `payloadHex`.
 */

// --- discovery -------------------------------------------------------------

/**
 * Logical metadata key of the discovery record.
 *
 * Fixed across every network so that a verifier can find registries on a chain
 * it has never seen before without being told an address first.
 */
export const BEACON_DISCOVERY_LOGICAL_KEY = 'BNL_BEACON_DISCOVERY_V1';

/** `protocol` discriminator of the discovery value. */
export const BEACON_DISCOVERY_PROTOCOL = 'BNL_BEACON_DISCOVERY';

/** Discovery value version handled by this build. */
export const BEACON_DISCOVERY_VERSION_V1 = 1;

// --- anchor ----------------------------------------------------------------

/**
 * Prefix of an anchor's logical metadata key. The payload hash follows.
 *
 * One entry per Beacon: the key carries the identity of the Beacon, so the
 * same Beacon always lands on the same key and a second attempt is visible as
 * a duplicate rather than silently overwriting an unrelated record.
 */
export const BEACON_ANCHOR_LOGICAL_KEY_PREFIX = 'BNL_BEACON_ANCHOR_V1:';

/** `protocol` discriminator of the anchor value. */
export const BEACON_ANCHOR_PROTOCOL = 'BNL_BEACON_ANCHOR';

/** Anchor value version handled by this build. */
export const BEACON_ANCHOR_VERSION_V1 = 1;

// --- limits ----------------------------------------------------------------

/**
 * Largest metadata value a Symbol network accepts, in bytes.
 *
 * Stated here so a caller can check the encoded value before building a
 * transaction. Networks may configure less; treat this as the ceiling, not a
 * promise.
 */
export const SYMBOL_METADATA_VALUE_MAX_BYTES = 1024;

/**
 * Largest JSON this SDK will even look at, in bytes.
 *
 * Metadata read back from a chain is external input. An anchor value is a few
 * hundred bytes; anything far beyond the network ceiling is rejected before
 * parsing rather than after.
 */
export const MAX_METADATA_JSON_BYTES = 4096;

/** Hex length of a scoped metadata key (uint64, 8 bytes). */
export const SCOPED_METADATA_KEY_HEX_LENGTH = 16;
