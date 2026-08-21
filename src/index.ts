/**
 * Beacon SDK - Beacon Protocol v1.
 *
 * A transport-free implementation of the Beacon protocol: canonical binary
 * serialization, SHA3-256 payload hashing, transport-key signing and
 * verification performed by the official `symbol-sdk`, and fully offline
 * verification.
 *
 * The SDK is intentionally unaware of BNL, BEYOND, Electron, React, REST and
 * any blockchain client. Fetching node data and submitting transactions belong
 * to adapters built on top of this package.
 */

// --- errors ---------------------------------------------------------------
export {
  BeaconError,
  BeaconErrorCode,
  isBeaconError,
  toValidationError,
  type BeaconErrorDetails,
  type BeaconValidationError,
} from './errors.js';

// --- protocol constants ---------------------------------------------------
export {
  API_SCHEME_BY_CODE,
  API_SCHEME_CODES,
  API_SCHEME_SIZE,
  BEACON_FILE_PROTOCOL,
  BEACON_HASH_ALGORITHM,
  BEACON_HEADER_SIZE,
  BEACON_MAGIC,
  BEACON_MAGIC_ASCII,
  beaconMagicBytes,
  BEACON_SIGNATURE_ALGORITHM,
  BEACON_VERSION_V1,
  BEACON_FIXED_SIZE,
  HASH_SIZE,
  HOST_LENGTH_SIZE,
  MAGIC_SIZE,
  MAX_HOST_BYTE_LENGTH,
  MAX_PAYLOAD_SIZE,
  MAX_PORT,
  MIN_HOST_BYTE_LENGTH,
  MIN_PAYLOAD_SIZE,
  MIN_PORT,
  OFFSET_BLOCK_HASH,
  OFFSET_BLOCK_TIMESTAMP,
  OFFSET_GENERATION_HASH,
  OFFSET_HEIGHT,
  OFFSET_P2P_HOST,
  OFFSET_P2P_HOST_LENGTH,
  OFFSET_MAGIC,
  OFFSET_MAIN_PUBLIC_KEY,
  OFFSET_TRANSPORT_PUBLIC_KEY,
  OFFSET_VERSION,
  PORT_SIZE,
  PRIVATE_KEY_SIZE,
  PUBLIC_KEY_SIZE,
  SIGNATURE_SIZE,
  SUPPORTED_API_SCHEMES,
  SUPPORTED_BEACON_VERSIONS,
  UINT16_MAX,
  UINT16_SIZE,
  UINT64_MAX,
  UINT64_SIZE,
  VERSION_SIZE,
  beaconPayloadSize,
  offsetOfApiHost,
  offsetOfApiHostLength,
  offsetOfApiPort,
  offsetOfApiScheme,
  offsetOfP2pPort,
} from './protocol/constants.js';

// --- types ----------------------------------------------------------------
export type {
  BeaconApiScheme,
  BeaconFileV1,
  BeaconPackageV1,
  BeaconPayloadV1,
  BeaconPayloadV1Input,
  BeaconSigner,
  BeaconValidationResult,
} from './protocol/types.js';

// --- serialization --------------------------------------------------------
export {
  serializeBeaconPayload,
  serializeBeaconPayloadToHex,
} from './protocol/serializer.js';
export {
  deserializeBeaconPayload,
  deserializeBeaconPayloadFromHex,
  readBeaconVersion,
} from './protocol/deserializer.js';
export { beaconApiUrl, beaconP2pEndpoint, formatHostPort } from './protocol/endpoints.js';
export {
  assertValidBeaconPayload,
  isValidBeaconPayload,
  normalizeApiScheme,
  normalizeBeaconPayload,
  normalizeHash32,
  normalizeHost,
  normalizePort,
  normalizePublicKey,
  normalizeSignatureHex,
  normalizeUint64,
} from './protocol/validator.js';

// --- crypto ---------------------------------------------------------------
export {
  createBeaconHash,
  createBeaconHashHex,
  hashPayloadBytes,
  sha3_256,
  sha3_256Hex,
} from './crypto/hash.js';
export {
  LocalBeaconSigner,
  SymbolSdkBeaconSigner,
  createPrivateKeySigner,
  deriveTransportPublicKey,
  isBeaconSigner,
  signBeacon,
  signBeaconToHex,
} from './crypto/signer.js';
export {
  SYMBOL_PRIVATE_KEY_SIZE,
  SYMBOL_PUBLIC_KEY_SIZE,
  SYMBOL_SIGNATURE_SIZE,
  symbolDerivePublicKey,
  symbolSign,
  symbolVerify,
} from './crypto/symbol-crypto.js';
export { verifyBeaconSignature, verifySignature } from './crypto/verify.js';

// --- package --------------------------------------------------------------
export {
  createBeaconPackage,
  prepareBeaconSigning,
  type CreateBeaconPackageOptions,
} from './package/create.js';
export { beaconPackageFromParts, parseBeaconPackage } from './package/parse.js';
export {
  assertValidBeaconPackage,
  compareReadablePayload,
  validateBeaconPackage,
  verifyBeacon,
} from './package/validate.js';

// --- file -----------------------------------------------------------------
export {
  encodeBeaconFile,
  encodeBeaconFileJson,
  type EncodeBeaconFileOptions,
} from './file/encode.js';
export {
  decodeBeaconFile,
  parseBeaconFileJson,
  validateBeaconFile,
  type DecodeBeaconFileOptions,
} from './file/decode.js';

// --- utilities ------------------------------------------------------------
// --- discovery / anchor metadata (v1) --------------------------------------
// How Beacons are placed on a chain: a registry declares itself with a
// discovery record, and each verified Beacon becomes one anchor record under
// a key derived from its payload hash. See docs/beacon-discovery-anchor-v1.md.
export {
  BEACON_ANCHOR_LOGICAL_KEY_PREFIX,
  BEACON_ANCHOR_PROTOCOL,
  BEACON_ANCHOR_VERSION_V1,
  BEACON_DISCOVERY_LOGICAL_KEY,
  BEACON_DISCOVERY_PROTOCOL,
  BEACON_DISCOVERY_VERSION_V1,
  MAX_METADATA_JSON_BYTES,
  SCOPED_METADATA_KEY_HEX_LENGTH,
  SYMBOL_METADATA_VALUE_MAX_BYTES,
} from './metadata/constants.js';
export type {
  BeaconAnchorValidationResult,
  BeaconAnchorValueV1,
  BeaconDiscoveryValidationResult,
  BeaconDiscoveryValueV1,
  BeaconMetadataPlacement,
} from './metadata/types.js';
export {
  beaconAnchorLogicalKey,
  beaconDiscoveryLogicalKey,
  beaconMetadataKeyToHex,
  getBeaconAnchorMetadataKey,
  getBeaconAnchorMetadataKeyHex,
  getBeaconDiscoveryMetadataKey,
  getBeaconDiscoveryMetadataKeyHex,
  normalizeScopedMetadataKey,
} from './metadata/keys.js';
export {
  beaconDiscoveryValue,
  encodeBeaconDiscoveryValue,
  encodeBeaconDiscoveryValueBytes,
  isBeaconDiscoveryMetadata,
  validateBeaconDiscoveryMetadata,
} from './metadata/discovery.js';
export {
  beaconAnchorValue,
  beaconAnchorValueSize,
  encodeBeaconAnchorValue,
  encodeBeaconAnchorValueBytes,
  isBeaconAnchorMetadata,
  looksLikeBeaconAnchorValue,
  validateBeaconAnchorMetadata,
} from './metadata/anchor.js';

export { bytesToHex, hexToBytes, isHexString, normalizeHex } from './utils/hex.js';
export {
  bytesEqual,
  readUint16LE,
  readUint64LE,
  utf8Decode,
  utf8Encode,
  writeUint16LE,
  writeUint64LE,
} from './utils/bytes.js';

// --- short aliases --------------------------------------------------------
// Convenience names matching the SDK's public documentation.
export { serializeBeaconPayload as serializeBeacon } from './protocol/serializer.js';
export { deserializeBeaconPayload as deserializeBeacon } from './protocol/deserializer.js';
