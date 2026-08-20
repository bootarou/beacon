import { BeaconError, BeaconErrorCode } from '../errors.js';
import { normalizeHex } from '../utils/hex.js';
import { utf8Encode } from '../utils/bytes.js';
import {
  HASH_SIZE,
  MAX_ENDPOINT_BYTE_LENGTH,
  MIN_ENDPOINT_BYTE_LENGTH,
  PUBLIC_KEY_SIZE,
  SIGNATURE_SIZE,
  UINT64_MAX,
} from './constants.js';
import type { BeaconPayloadV1, BeaconPayloadV1Input } from './types.js';

/** Canonical decimal: no sign, no leading zeros, no separators. */
const DECIMAL_UINT64 = /^(0|[1-9][0-9]*)$/;

/** True when the string contains a C0 control character or DEL. */
function hasControlCharacter(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

/** Validates a 32-byte hex field and returns its canonical upper-case form. */
export function normalizeHash32(value: unknown, field: string, code: BeaconErrorCode): string {
  return normalizeHex(value, { field, code, byteLength: HASH_SIZE });
}

/** Validates a 32-byte public key and returns its canonical upper-case form. */
export function normalizePublicKey(value: unknown, field: string, code: BeaconErrorCode): string {
  return normalizeHex(value, { field, code, byteLength: PUBLIC_KEY_SIZE });
}

/** Validates a 64-byte signature and returns its canonical upper-case form. */
export function normalizeSignatureHex(value: unknown, field = 'signature'): string {
  return normalizeHex(value, {
    field,
    code: BeaconErrorCode.INVALID_SIGNATURE_FORMAT,
    byteLength: SIGNATURE_SIZE,
  });
}

/**
 * Accepts `bigint`, a safe integer `number`, or a canonical decimal string,
 * and returns a `bigint` guaranteed to fit in an unsigned 64-bit integer.
 */
export function normalizeUint64(value: unknown, field: string, code: BeaconErrorCode): bigint {
  let result: bigint;

  if (typeof value === 'bigint') {
    result = value;
  } else if (typeof value === 'number') {
    if (!Number.isInteger(value)) {
      throw new BeaconError(code, `${field} must be an integer, received ${value}`, { field });
    }
    if (!Number.isSafeInteger(value)) {
      throw new BeaconError(
        code,
        `${field} exceeds the safe integer range; pass a bigint or a decimal string`,
        { field },
      );
    }
    result = BigInt(value);
  } else if (typeof value === 'string') {
    if (!DECIMAL_UINT64.test(value)) {
      throw new BeaconError(
        code,
        `${field} must be a canonical decimal string (no sign, no leading zeros)`,
        { field, actual: value },
      );
    }
    result = BigInt(value);
  } else {
    throw new BeaconError(code, `${field} must be a bigint, number or decimal string`, {
      field,
      actual: typeof value,
    });
  }

  if (result < 0n || result > UINT64_MAX) {
    throw new BeaconError(code, `${field} is outside the unsigned 64-bit range`, {
      field,
      actual: result.toString(),
    });
  }
  return result;
}

/**
 * Validates the endpoint string.
 *
 * The endpoint is free-form UTF-8 (IPv4, IPv6, FQDN, future transports), but
 * it must be a single printable token: control characters and whitespace are
 * rejected so a Beacon cannot smuggle line breaks into a log or a UI.
 */
export function normalizeEndpoint(value: unknown): string {
  if (typeof value !== 'string') {
    throw new BeaconError(
      BeaconErrorCode.INVALID_ENDPOINT,
      `endpoint must be a string, received ${typeof value}`,
      { field: 'endpoint', actual: typeof value },
    );
  }
  if (hasControlCharacter(value)) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_ENDPOINT,
      'endpoint must not contain control characters',
      { field: 'endpoint' },
    );
  }
  if (/\s/.test(value)) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_ENDPOINT,
      'endpoint must not contain whitespace',
      { field: 'endpoint' },
    );
  }

  const byteLength = utf8Encode(value).length;
  if (byteLength < MIN_ENDPOINT_BYTE_LENGTH) {
    throw new BeaconError(BeaconErrorCode.INVALID_ENDPOINT, 'endpoint must not be empty', {
      field: 'endpoint',
      expected: MIN_ENDPOINT_BYTE_LENGTH,
      actual: byteLength,
    });
  }
  if (byteLength > MAX_ENDPOINT_BYTE_LENGTH) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_ENDPOINT,
      `endpoint exceeds ${MAX_ENDPOINT_BYTE_LENGTH} UTF-8 bytes (received ${byteLength})`,
      { field: 'endpoint', expected: MAX_ENDPOINT_BYTE_LENGTH, actual: byteLength },
    );
  }
  return value;
}

/**
 * Validates every field and returns a canonical payload object
 * (upper-case hex, `bigint` heights). Throws {@link BeaconError} on any
 * violation - the serializer never sees unvalidated data.
 */
export function normalizeBeaconPayload(
  input: BeaconPayloadV1Input | BeaconPayloadV1,
): BeaconPayloadV1 {
  if (input === null || typeof input !== 'object') {
    throw new BeaconError(
      BeaconErrorCode.INVALID_PACKAGE_FORMAT,
      `beacon payload must be an object, received ${input === null ? 'null' : typeof input}`,
    );
  }

  return {
    generationHash: normalizeHash32(
      input.generationHash,
      'generationHash',
      BeaconErrorCode.INVALID_GENERATION_HASH,
    ),
    transportPublicKey: normalizePublicKey(
      input.transportPublicKey,
      'transportPublicKey',
      BeaconErrorCode.INVALID_TRANSPORT_PUBLIC_KEY,
    ),
    mainPublicKey: normalizePublicKey(
      input.mainPublicKey,
      'mainPublicKey',
      BeaconErrorCode.INVALID_MAIN_PUBLIC_KEY,
    ),
    height: normalizeUint64(input.height, 'height', BeaconErrorCode.INVALID_HEIGHT),
    blockHash: normalizeHash32(input.blockHash, 'blockHash', BeaconErrorCode.INVALID_BLOCK_HASH),
    blockTimestamp: normalizeUint64(
      input.blockTimestamp,
      'blockTimestamp',
      BeaconErrorCode.INVALID_TIMESTAMP,
    ),
    endpoint: normalizeEndpoint(input.endpoint),
  };
}

/** Throws unless `payload` is a fully valid canonical payload. */
export function assertValidBeaconPayload(payload: unknown): asserts payload is BeaconPayloadV1 {
  normalizeBeaconPayload(payload as BeaconPayloadV1Input);
}

/** Non-throwing check used by UIs before attempting a serialize. */
export function isValidBeaconPayload(payload: unknown): payload is BeaconPayloadV1 {
  try {
    normalizeBeaconPayload(payload as BeaconPayloadV1Input);
    return true;
  } catch {
    return false;
  }
}
