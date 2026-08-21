import { BeaconError, BeaconErrorCode } from '../errors.js';
import { UINT16_MAX, UINT64_MAX } from '../protocol/constants.js';

const utf8Encoder = new TextEncoder();
/** `fatal: true` makes malformed UTF-8 throw instead of silently producing U+FFFD. */
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

/** Encodes a string as UTF-8 bytes. */
export function utf8Encode(value: string): Uint8Array {
  return utf8Encoder.encode(value);
}

/**
 * Decodes UTF-8 bytes, rejecting malformed sequences.
 *
 * `code` is supplied by the caller so a bad byte sequence is reported against
 * the field it came from - `p2pHost` and `apiHost` have separate error codes.
 */
export function utf8Decode(
  bytes: Uint8Array,
  field = 'host',
  code: BeaconErrorCode = BeaconErrorCode.INVALID_PACKAGE_FORMAT,
): string {
  try {
    return utf8Decoder.decode(bytes);
  } catch {
    throw new BeaconError(code, `${field} is not valid UTF-8`, { field });
  }
}

/** Constant-time-ish byte comparison (no early exit on content). */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= (a[i] as number) ^ (b[i] as number);
  }
  return diff === 0;
}

/** Writes an unsigned 64-bit integer in little-endian order. */
export function writeUint64LE(target: Uint8Array, offset: number, value: bigint): void {
  if (value < 0n || value > UINT64_MAX) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_PAYLOAD_LENGTH,
      `value ${value} is outside the unsigned 64-bit range`,
      { offset },
    );
  }
  let remaining = value;
  for (let i = 0; i < 8; i += 1) {
    target[offset + i] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
}

/** Writes an unsigned 16-bit integer in little-endian order. */
export function writeUint16LE(target: Uint8Array, offset: number, value: number): void {
  if (!Number.isInteger(value) || value < 0 || value > UINT16_MAX) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_PAYLOAD_LENGTH,
      `value ${value} is outside the unsigned 16-bit range`,
      { offset },
    );
  }
  target[offset] = value & 0xff;
  target[offset + 1] = (value >>> 8) & 0xff;
}

/** Reads an unsigned 16-bit integer written in little-endian order. */
export function readUint16LE(source: Uint8Array, offset: number): number {
  return (source[offset] as number) | ((source[offset + 1] as number) << 8);
}

/** Reads an unsigned 64-bit integer written in little-endian order. */
export function readUint64LE(source: Uint8Array, offset: number): bigint {
  let value = 0n;
  for (let i = 7; i >= 0; i -= 1) {
    value = (value << 8n) | BigInt(source[offset + i] as number);
  }
  return value;
}
