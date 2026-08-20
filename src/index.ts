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
  BEACON_TRAILER_SIZE,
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
  OFFSET_HOST,
  OFFSET_HOST_LENGTH,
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
  TRAILER_OFFSET_API_PORT,
  TRAILER_OFFSET_API_SCHEME,
  TRAILER_OFFSET_P2P_PORT,
  UINT16_MAX,
  UINT16_SIZE,
  UINT64_MAX,
  UINT64_SIZE,
  VERSION_SIZE,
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
