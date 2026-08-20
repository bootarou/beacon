import { BeaconError, BeaconErrorCode } from '../errors.js';

const HEX_ALPHABET = '0123456789ABCDEF';

/** Options controlling how a hex parse failure is reported. */
export interface HexParseOptions {
  /** Logical field name reported in the error details. */
  field?: string;
  /** Error code raised on failure. Defaults to `INVALID_HEX`. */
  code?: BeaconErrorCode;
  /** Exact expected byte length. When set, other lengths are rejected. */
  byteLength?: number;
}

function fail(options: HexParseOptions, message: string, extra: Record<string, unknown> = {}): never {
  throw new BeaconError(options.code ?? BeaconErrorCode.INVALID_HEX, message, {
    ...(options.field ? { field: options.field } : {}),
    ...extra,
  });
}

/** True when `value` is a hex string of the given byte length (case-insensitive). */
export function isHexString(value: unknown, byteLength?: number): value is string {
  if (typeof value !== 'string') return false;
  if (value.length % 2 !== 0) return false;
  if (byteLength !== undefined && value.length !== byteLength * 2) return false;
  return /^[0-9a-fA-F]*$/.test(value);
}

/**
 * Strictly converts a hex string to bytes.
 *
 * Accepts upper or lower case, rejects everything else: odd length, non-hex
 * characters, `0x` prefixes, whitespace, and (when `byteLength` is given) any
 * other length.
 */
export function hexToBytes(value: unknown, options: HexParseOptions = {}): Uint8Array {
  if (typeof value !== 'string') {
    fail(options, `expected a hex string, received ${typeof value}`, { actual: typeof value });
  }
  if (value.length % 2 !== 0) {
    fail(options, `hex string must have an even length, received ${value.length}`, {
      actual: value.length,
    });
  }
  if (!/^[0-9a-fA-F]*$/.test(value)) {
    fail(options, 'hex string contains non-hexadecimal characters');
  }
  if (options.byteLength !== undefined && value.length !== options.byteLength * 2) {
    fail(
      options,
      `expected ${options.byteLength} bytes (${options.byteLength * 2} hex characters), received ${value.length / 2}`,
      { expected: options.byteLength, actual: value.length / 2 },
    );
  }

  const out = new Uint8Array(value.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Converts bytes to an upper-case hex string (the canonical Beacon rendering). */
export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    const byte = bytes[i] as number;
    out += HEX_ALPHABET[byte >>> 4];
    out += HEX_ALPHABET[byte & 0x0f];
  }
  return out;
}

/**
 * Validates a hex string and returns its canonical (upper-case) form.
 *
 * Used for every 32-byte field so that comparisons never depend on casing.
 */
export function normalizeHex(value: unknown, options: HexParseOptions = {}): string {
  hexToBytes(value, options);
  return (value as string).toUpperCase();
}
