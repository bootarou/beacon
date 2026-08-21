import {
  BeaconError,
  BeaconErrorCode,
  type BeaconValidationError,
} from '../errors.js';
import { BEACON_FILE_PROTOCOL, BEACON_VERSION_V1 } from '../protocol/constants.js';
import { validateBeaconPackage } from '../package/validate.js';
import { parseBeaconPackage } from '../package/parse.js';
import type {
  BeaconFileV1,
  BeaconPackageV1,
  BeaconValidationResult,
} from '../protocol/types.js';

export interface DecodeBeaconFileOptions {
  /**
   * Run the full offline validation (hash, signature, metadata) and throw on
   * failure. Default `true` - a Beacon File must never be treated as trusted
   * data before its signature has been checked.
   */
  validate?: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function section(file: Record<string, unknown>, name: string): Record<string, unknown> {
  const value = file[name];
  return isRecord(value) ? value : {};
}

/** Parses JSON text into a raw object, mapping syntax errors to BeaconError. */
export function parseBeaconFileJson(json: string): unknown {
  try {
    return JSON.parse(json);
  } catch (error) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_FILE_FORMAT,
      `beacon file is not valid JSON: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

interface FileCandidate {
  candidate: Record<string, unknown>;
  errors: BeaconValidationError[];
}

/**
 * Maps the file envelope onto the package shape used by the validator.
 *
 * The readable sections are passed through verbatim (no coercion) so that any
 * disagreement with `payloadHex` surfaces as a metadata mismatch instead of
 * being silently normalized away.
 */
function toPackageCandidate(file: Record<string, unknown>): FileCandidate {
  const errors: BeaconValidationError[] = [];
  const network = section(file, 'network');
  const operator = section(file, 'operator');
  const node = section(file, 'node');
  const block = section(file, 'block');
  const proof = section(file, 'proof');

  // The file format stores uint64 values as decimal strings; anything else is
  // a malformed file even when the numeric value would happen to match.
  for (const [field, code] of [
    ['height', BeaconErrorCode.INVALID_HEIGHT],
    ['timestamp', BeaconErrorCode.INVALID_TIMESTAMP],
  ] as const) {
    if (block[field] !== undefined && typeof block[field] !== 'string') {
      errors.push({
        code,
        message: `block.${field} must be a decimal string in a Beacon File, received ${typeof block[field]}`,
        field: `block.${field}`,
      });
    }
  }

  // Ports are small enough for JSON numbers, and the format requires them to
  // be numbers so that a file cannot express the same port two ways.
  for (const [field, code] of [
    ['p2pPort', BeaconErrorCode.INVALID_P2P_PORT],
    ['apiPort', BeaconErrorCode.INVALID_API_PORT],
  ] as const) {
    if (node[field] !== undefined && typeof node[field] !== 'number') {
      errors.push({
        code,
        message: `node.${field} must be a JSON number in a Beacon File, received ${typeof node[field]}`,
        field: `node.${field}`,
      });
    }
  }

  if (node['apiScheme'] !== undefined && typeof node['apiScheme'] !== 'string') {
    errors.push({
      code: BeaconErrorCode.INVALID_API_SCHEME,
      message: `node.apiScheme must be a string in a Beacon File, received ${typeof node['apiScheme']}`,
      field: 'node.apiScheme',
    });
  }

  return {
    candidate: {
      version: file['version'],
      payloadHex: file['payloadHex'],
      payloadHash: proof['payloadHash'],
      signature: proof['signature'],
      payload: {
        generationHash: network['generationHash'],
        transportPublicKey: node['transportPublicKey'],
        mainPublicKey: operator['mainPublicKey'],
        height: block['height'],
        blockHash: block['hash'],
        blockTimestamp: block['timestamp'],
        p2pHost: node['p2pHost'],
        p2pPort: node['p2pPort'],
        apiHost: node['apiHost'],
        apiPort: node['apiPort'],
        apiScheme: node['apiScheme'],
      },
    },
    errors,
  };
}

/**
 * Fully offline validation of a Beacon File.
 *
 * Accepts either JSON text or an already-parsed object, and never throws.
 * `payloadHex` is the source of truth: the readable `network` / `operator` /
 * `node` / `block` sections are compared against it and any disagreement is
 * reported as `METADATA_PAYLOAD_MISMATCH`.
 */
export function validateBeaconFile(input: string | BeaconFileV1 | unknown): BeaconValidationResult {
  const errors: BeaconValidationError[] = [];
  const invalid = (error: BeaconValidationError): BeaconValidationResult => ({
    valid: false,
    formatValid: false,
    payloadHashValid: false,
    signatureValid: false,
    metadataMatchesPayload: false,
    errors: [error],
  });

  let file: unknown = input;
  if (typeof input === 'string') {
    try {
      file = parseBeaconFileJson(input);
    } catch (error) {
      return invalid({
        code: BeaconErrorCode.INVALID_FILE_FORMAT,
        message: error instanceof Error ? error.message : String(error),
      });
    }
  }

  if (!isRecord(file)) {
    return invalid({
      code: BeaconErrorCode.INVALID_FILE_FORMAT,
      message: `beacon file must be an object, received ${file === null ? 'null' : typeof file}`,
    });
  }

  if (file['protocol'] !== BEACON_FILE_PROTOCOL) {
    return invalid({
      code: BeaconErrorCode.INVALID_FILE_PROTOCOL,
      message: `beacon file protocol must be "${BEACON_FILE_PROTOCOL}", received ${JSON.stringify(file['protocol'])}`,
      field: 'protocol',
    });
  }

  if (file['version'] !== BEACON_VERSION_V1) {
    return invalid({
      code: BeaconErrorCode.UNSUPPORTED_VERSION,
      message: `unsupported beacon file version ${String(file['version'])}; expected ${BEACON_VERSION_V1}`,
      field: 'version',
    });
  }

  const { candidate, errors: envelopeErrors } = toPackageCandidate(file);
  errors.push(...envelopeErrors);

  const result = validateBeaconPackage(candidate);
  if (errors.length > 0) {
    result.errors.unshift(...errors);
    result.metadataMatchesPayload = false;
    result.valid = false;
  }
  return result;
}

/**
 * Reads a Beacon File and returns the package it contains.
 *
 * By default the file is fully validated first and a {@link BeaconError} is
 * thrown if anything fails. The returned package always carries the payload
 * decoded from `payloadHex`, never the readable JSON metadata.
 */
export function decodeBeaconFile(
  input: string | BeaconFileV1 | unknown,
  options: DecodeBeaconFileOptions = {},
): BeaconPackageV1 {
  const { validate = true } = options;

  if (validate) {
    const result = validateBeaconFile(input);
    if (!result.valid) {
      const first = result.errors[0];
      throw new BeaconError(
        first?.code ?? BeaconErrorCode.INVALID_FILE_FORMAT,
        first?.message ?? 'invalid beacon file',
        first?.details ?? {},
      );
    }
  }

  const file: unknown = typeof input === 'string' ? parseBeaconFileJson(input) : input;
  if (!isRecord(file)) {
    throw new BeaconError(
      BeaconErrorCode.INVALID_FILE_FORMAT,
      `beacon file must be an object, received ${file === null ? 'null' : typeof file}`,
    );
  }
  const { candidate } = toPackageCandidate(file);
  return parseBeaconPackage(candidate);
}
