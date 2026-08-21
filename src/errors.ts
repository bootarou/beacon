/**
 * Machine-readable error model.
 *
 * Every failure raised by this SDK - and every entry in a
 * {@link BeaconValidationResult} - carries one of these codes so that a UI
 * (BEYOND) can branch on the code instead of parsing English messages.
 */
export const BeaconErrorCode = {
  // --- canonical binary structure ---
  INVALID_MAGIC: 'INVALID_MAGIC',
  UNSUPPORTED_VERSION: 'UNSUPPORTED_VERSION',
  INVALID_PAYLOAD_LENGTH: 'INVALID_PAYLOAD_LENGTH',
  TRAILING_BYTES: 'TRAILING_BYTES',

  // --- field level ---
  INVALID_GENERATION_HASH: 'INVALID_GENERATION_HASH',
  INVALID_TRANSPORT_PUBLIC_KEY: 'INVALID_TRANSPORT_PUBLIC_KEY',
  INVALID_MAIN_PUBLIC_KEY: 'INVALID_MAIN_PUBLIC_KEY',
  INVALID_HEIGHT: 'INVALID_HEIGHT',
  INVALID_BLOCK_HASH: 'INVALID_BLOCK_HASH',
  INVALID_TIMESTAMP: 'INVALID_TIMESTAMP',
  INVALID_P2P_HOST: 'INVALID_P2P_HOST',
  INVALID_API_HOST: 'INVALID_API_HOST',
  INVALID_P2P_PORT: 'INVALID_P2P_PORT',
  INVALID_API_PORT: 'INVALID_API_PORT',
  INVALID_API_SCHEME: 'INVALID_API_SCHEME',
  INVALID_HEX: 'INVALID_HEX',

  // --- package / proof level ---
  INVALID_PACKAGE_FORMAT: 'INVALID_PACKAGE_FORMAT',
  INVALID_SIGNATURE_FORMAT: 'INVALID_SIGNATURE_FORMAT',
  INVALID_PAYLOAD_HASH_FORMAT: 'INVALID_PAYLOAD_HASH_FORMAT',
  PAYLOAD_HASH_MISMATCH: 'PAYLOAD_HASH_MISMATCH',
  SIGNATURE_INVALID: 'SIGNATURE_INVALID',
  METADATA_PAYLOAD_MISMATCH: 'METADATA_PAYLOAD_MISMATCH',
  TRANSPORT_PUBLIC_KEY_MISMATCH: 'TRANSPORT_PUBLIC_KEY_MISMATCH',

  // --- file envelope ---
  INVALID_FILE_FORMAT: 'INVALID_FILE_FORMAT',
  INVALID_FILE_PROTOCOL: 'INVALID_FILE_PROTOCOL',

  // --- key material ---
  INVALID_PRIVATE_KEY: 'INVALID_PRIVATE_KEY',

  // --- discovery / anchor metadata ---
  INVALID_METADATA_FORMAT: 'INVALID_METADATA_FORMAT',
  INVALID_METADATA_PROTOCOL: 'INVALID_METADATA_PROTOCOL',
  UNSUPPORTED_METADATA_VERSION: 'UNSUPPORTED_METADATA_VERSION',
  INVALID_METADATA_KEY: 'INVALID_METADATA_KEY',
  METADATA_KEY_MISMATCH: 'METADATA_KEY_MISMATCH',
  METADATA_NOT_SELF_DECLARED: 'METADATA_NOT_SELF_DECLARED',
  METADATA_VALUE_TOO_LARGE: 'METADATA_VALUE_TOO_LARGE',
} as const;

export type BeaconErrorCode = (typeof BeaconErrorCode)[keyof typeof BeaconErrorCode];

/** Extra machine-readable context attached to an error. */
export interface BeaconErrorDetails {
  /** Logical field the failure belongs to, e.g. `blockHash`, `payload.height`. */
  field?: string;
  /** Expected value / length, when meaningful. Never contains secret material. */
  expected?: string | number;
  /** Actual value / length, when meaningful. Never contains secret material. */
  actual?: string | number;
  /** Byte offset inside the canonical payload, when meaningful. */
  offset?: number;
}

/** Error thrown by every strict (throwing) entry point of the SDK. */
export class BeaconError extends Error {
  readonly code: BeaconErrorCode;
  readonly details: BeaconErrorDetails;

  constructor(code: BeaconErrorCode, message: string, details: BeaconErrorDetails = {}) {
    super(message);
    this.name = 'BeaconError';
    this.code = code;
    this.details = details;
    // Keeps `instanceof` working when the SDK is consumed from compiled ES5/CJS.
    Object.setPrototypeOf(this, BeaconError.prototype);
  }

  /** Structured form, safe to log or return over an API boundary. */
  toJSON(): { name: string; code: BeaconErrorCode; message: string; details: BeaconErrorDetails } {
    return { name: this.name, code: this.code, message: this.message, details: this.details };
  }
}

/** Type guard for {@link BeaconError}. */
export function isBeaconError(value: unknown): value is BeaconError {
  return value instanceof BeaconError;
}

/** Non-throwing counterpart of {@link BeaconError}, used inside validation results. */
export interface BeaconValidationError {
  code: BeaconErrorCode;
  message: string;
  field?: string;
  details?: BeaconErrorDetails;
}

/** Converts any thrown value into a {@link BeaconValidationError}. */
export function toValidationError(error: unknown, fallbackField?: string): BeaconValidationError {
  if (isBeaconError(error)) {
    const field = error.details.field ?? fallbackField;
    return {
      code: error.code,
      message: error.message,
      ...(field ? { field } : {}),
      details: error.details,
    };
  }
  return {
    code: BeaconErrorCode.INVALID_PACKAGE_FORMAT,
    message: error instanceof Error ? error.message : String(error),
    ...(fallbackField ? { field: fallbackField } : {}),
  };
}
