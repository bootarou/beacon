import { BeaconError, BeaconErrorCode } from '../errors.js';
import { normalizeHex } from '../utils/hex.js';
import { utf8Encode } from '../utils/bytes.js';
import {
  API_SCHEME_CODES,
  HASH_SIZE,
  MAX_HOST_BYTE_LENGTH,
  MAX_PORT,
  MIN_HOST_BYTE_LENGTH,
  MIN_PORT,
  PUBLIC_KEY_SIZE,
  SIGNATURE_SIZE,
  SUPPORTED_API_SCHEMES,
  UINT64_MAX,
} from './constants.js';
import type { BeaconApiScheme, BeaconPayloadV1, BeaconPayloadV1Input } from './types.js';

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
 * Validates a port number.
 *
 * Accepts an integer `number` or a canonical decimal string, and returns a
 * `number` in 1..65535. Port 0 is rejected: it is the "any port" wildcard, so
 * a node can never actually be reached there.
 */
export function normalizePort(value: unknown, field: string, code: BeaconErrorCode): number {
  let result: number;

  if (typeof value === 'number') {
    if (!Number.isInteger(value)) {
      throw new BeaconError(code, `${field} must be an integer, received ${value}`, { field });
    }
    result = value;
  } else if (typeof value === 'string') {
    if (!DECIMAL_UINT64.test(value)) {
      throw new BeaconError(
        code,
        `${field} must be a canonical decimal string (no sign, no leading zeros)`,
        { field, actual: value },
      );
    }
    result = Number(value);
  } else if (typeof value === 'bigint') {
    if (value < 0n || value > BigInt(MAX_PORT)) {
      throw new BeaconError(code, `${field} must be between ${MIN_PORT} and ${MAX_PORT}`, {
        field,
        actual: value.toString(),
      });
    }
    result = Number(value);
  } else {
    throw new BeaconError(code, `${field} must be a number or a decimal string`, {
      field,
      actual: typeof value,
    });
  }

  if (result < MIN_PORT || result > MAX_PORT) {
    throw new BeaconError(
      code,
      `${field} must be between ${MIN_PORT} and ${MAX_PORT}, received ${result}`,
      { field, expected: `${MIN_PORT}..${MAX_PORT}`, actual: result },
    );
  }
  return result;
}

/**
 * Validates the REST API scheme.
 *
 * Accepts `http` / `https` in any casing and returns the canonical lower-case
 * form. Anything else - including a bare `//`, a URL, or an empty string - is
 * rejected: a Beacon states its scheme, it never leaves it to be guessed.
 */
export function normalizeApiScheme(value: unknown): BeaconApiScheme {
  if (typeof value !== 'string') {
    throw new BeaconError(
      BeaconErrorCode.INVALID_API_SCHEME,
      `apiScheme must be a string, received ${typeof value}`,
      { field: 'apiScheme', actual: typeof value },
    );
  }
  const normalized = value.toLowerCase();
  if (!(normalized in API_SCHEME_CODES)) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_API_SCHEME,
      `apiScheme must be one of ${SUPPORTED_API_SCHEMES.join(', ')}, received ${JSON.stringify(value)}`,
      { field: 'apiScheme', expected: SUPPORTED_API_SCHEMES.join('|'), actual: value },
    );
  }
  return normalized as BeaconApiScheme;
}

/**
 * Validates one of the two host strings.
 *
 * A host is free-form UTF-8: the protocol does not resolve, parse or
 * canonicalize it, so IPv4 literals, bare IPv6 literals, DNS names and
 * internationalized names all pass through unchanged. Only the structural
 * rules below are enforced.
 *
 * - 1..512 UTF-8 bytes;
 * - no whitespace and no control characters (a host must not be able to inject
 *   line breaks into a log or a UI);
 * - no `[` or `]`: an IPv6 host is written bare (`2001:db8::1`), because the
 *   brackets exist only to separate an address from a port in an endpoint;
 * - no `/` (a URL or CIDR notation is not a host);
 * - exactly one `:` is rejected, because that is `host:port` and the port
 *   belongs in `p2pPort` / `apiPort`. Two or more colons is an IPv6 literal
 *   and is allowed - a valid IPv6 address always has at least two.
 *
 * `field` and `code` are passed in so a failure names the host that actually
 * broke the rule instead of a generic "host".
 */
export function normalizeHost(
  value: unknown,
  field: 'p2pHost' | 'apiHost',
  code: BeaconErrorCode,
): string {
  if (typeof value !== 'string') {
    throw new BeaconError(code, `${field} must be a string, received ${typeof value}`, {
      field,
      actual: typeof value,
    });
  }
  if (hasControlCharacter(value)) {
    throw new BeaconError(code, `${field} must not contain control characters`, { field });
  }
  if (/\s/.test(value)) {
    throw new BeaconError(code, `${field} must not contain whitespace`, { field });
  }
  if (value.includes('[') || value.includes(']')) {
    throw new BeaconError(
      code,
      `${field} must not be bracketed; write an IPv6 address bare, e.g. 2001:db8::1`,
      { field },
    );
  }
  if (value.includes('/')) {
    throw new BeaconError(code, `${field} must not contain "/"`, { field });
  }

  const colons = value.split(':').length - 1;
  if (colons === 1) {
    throw new BeaconError(
      code,
      `${field} must not include a port; use p2pPort and apiPort`,
      { field, actual: value },
    );
  }

  const byteLength = utf8Encode(value).length;
  if (byteLength < MIN_HOST_BYTE_LENGTH) {
    throw new BeaconError(code, `${field} must not be empty`, {
      field,
      expected: MIN_HOST_BYTE_LENGTH,
      actual: byteLength,
    });
  }
  if (byteLength > MAX_HOST_BYTE_LENGTH) {
    throw new BeaconError(
      code,
      `${field} exceeds ${MAX_HOST_BYTE_LENGTH} UTF-8 bytes (received ${byteLength})`,
      { field, expected: MAX_HOST_BYTE_LENGTH, actual: byteLength },
    );
  }
  return value;
}

/**
 * Validates every field and returns a canonical payload object
 * (upper-case hex, `bigint` heights, `number` ports). Throws
 * {@link BeaconError} on any violation - the serializer never sees
 * unvalidated data.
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
    p2pHost: normalizeHost(input.p2pHost, 'p2pHost', BeaconErrorCode.INVALID_P2P_HOST),
    p2pPort: normalizePort(input.p2pPort, 'p2pPort', BeaconErrorCode.INVALID_P2P_PORT),
    apiHost: normalizeHost(input.apiHost, 'apiHost', BeaconErrorCode.INVALID_API_HOST),
    apiPort: normalizePort(input.apiPort, 'apiPort', BeaconErrorCode.INVALID_API_PORT),
    apiScheme: normalizeApiScheme(input.apiScheme),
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
