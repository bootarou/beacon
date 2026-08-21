import { BeaconError, BeaconErrorCode } from '../errors.js';
import { BEACON_FILE_PROTOCOL, BEACON_VERSION_V1 } from '../protocol/constants.js';
import { deserializeBeaconPayload } from '../protocol/deserializer.js';
import { normalizeHash32, normalizeSignatureHex } from '../protocol/validator.js';
import { bytesToHex, hexToBytes } from '../utils/hex.js';
import { hashPayloadBytes } from '../crypto/hash.js';
import type { BeaconFileV1, BeaconPackageV1 } from '../protocol/types.js';

export interface EncodeBeaconFileOptions {
  /** JSON indentation used by {@link encodeBeaconFileJson}. Default 2. */
  indent?: number;
}

/**
 * Renders a Beacon Package as the JSON envelope exchanged between BNL and
 * BEYOND.
 *
 * The readable sections are regenerated from `payloadHex`, never copied from
 * `package.payload`, so an encoded file can never disagree with the bytes that
 * were signed. uint64 values become canonical decimal strings because JSON has
 * no lossless 64-bit integer type.
 */
export function encodeBeaconFile(pkg: BeaconPackageV1): BeaconFileV1 {
  const payloadBytes = hexToBytes(pkg?.payloadHex, {
    field: 'payloadHex',
    code: BeaconErrorCode.INVALID_HEX,
  });
  const payload = deserializeBeaconPayload(payloadBytes);
  const payloadHex = bytesToHex(payloadBytes);
  const signature = normalizeSignatureHex(pkg?.signature);

  // Derived from the bytes, like every other field. A package carrying a hash
  // that disagrees with its own payload is corrupt and must not be exported.
  const payloadHash = bytesToHex(hashPayloadBytes(payloadBytes));
  if (pkg?.payloadHash !== undefined) {
    const declared = normalizeHash32(
      pkg.payloadHash,
      'payloadHash',
      BeaconErrorCode.INVALID_PAYLOAD_HASH_FORMAT,
    );
    if (declared !== payloadHash) {
      throw new BeaconError(
        BeaconErrorCode.PAYLOAD_HASH_MISMATCH,
        'payloadHash does not match SHA3-256 of payloadHex; refusing to encode',
        { field: 'payloadHash', expected: payloadHash, actual: declared },
      );
    }
  }

  return {
    protocol: BEACON_FILE_PROTOCOL,
    version: BEACON_VERSION_V1 as 1,
    network: {
      generationHash: payload.generationHash,
    },
    operator: {
      mainPublicKey: payload.mainPublicKey,
    },
    node: {
      p2pHost: payload.p2pHost,
      p2pPort: payload.p2pPort,
      apiHost: payload.apiHost,
      apiPort: payload.apiPort,
      apiScheme: payload.apiScheme,
      transportPublicKey: payload.transportPublicKey,
    },
    block: {
      height: payload.height.toString(),
      hash: payload.blockHash,
      timestamp: payload.blockTimestamp.toString(),
    },
    proof: {
      payloadHash,
      signature,
    },
    payloadHex,
  };
}

/** {@link encodeBeaconFile} serialized to a JSON string. */
export function encodeBeaconFileJson(
  pkg: BeaconPackageV1,
  options: EncodeBeaconFileOptions = {},
): string {
  const { indent = 2 } = options;
  return JSON.stringify(encodeBeaconFile(pkg), null, indent);
}
