import { normalizeHost, normalizeApiScheme, normalizePort } from './validator.js';
import { BeaconErrorCode } from '../errors.js';
import type { BeaconPayloadV1 } from './types.js';

/**
 * Formats `host:port`, bracketing an IPv6 literal.
 *
 * Beacon stores the host bare, but a URL authority needs brackets around an
 * IPv6 address - forgetting them is the other half of the endpoint-mismatch
 * problem `apiScheme` solves, so the SDK does it for you.
 */
export function formatHostPort(host: string, port: number): string {
  const safeHost = normalizeHost(host, 'p2pHost', BeaconErrorCode.INVALID_P2P_HOST);
  const safePort = normalizePort(port, 'port', BeaconErrorCode.INVALID_P2P_PORT);
  // A bare host containing ':' can only be an IPv6 literal (see normalizeHost).
  return safeHost.includes(':') ? `[${safeHost}]:${safePort}` : `${safeHost}:${safePort}`;
}

/**
 * The node's P2P endpoint as `host:port`.
 *
 * Not a URL: Catapult's P2P transport is a binary protocol with its own
 * handshake, not something addressed by a URL scheme.
 */
export function beaconP2pEndpoint(
  payload: Pick<BeaconPayloadV1, 'p2pHost' | 'p2pPort'>,
): string {
  return formatHostPort(payload.p2pHost, payload.p2pPort);
}

/**
 * The node's REST API base URL, e.g. `https://node.example.com:3001`.
 *
 * Built from the three signed fields `apiScheme`, `apiHost` and `apiPort`, so a
 * verifier never has to assume a scheme or remember IPv6 bracketing. Note this
 * uses `apiHost`, which may differ from `p2pHost`. No trailing slash.
 */
export function beaconApiUrl(
  payload: Pick<BeaconPayloadV1, 'apiHost' | 'apiPort' | 'apiScheme'>,
): string {
  const scheme = normalizeApiScheme(payload.apiScheme);
  const authority = formatHostPort(
    payload.apiHost,
    normalizePort(payload.apiPort, 'apiPort', BeaconErrorCode.INVALID_API_PORT),
  );
  return `${scheme}://${authority}`;
}
