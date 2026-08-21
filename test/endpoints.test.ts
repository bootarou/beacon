import { describe, expect, it } from 'vitest';

import {
  BeaconError,
  BeaconErrorCode,
  beaconApiUrl,
  beaconP2pEndpoint,
  decodeBeaconFile,
  formatHostPort,
} from '../src/index.js';
import { toPayload, vectorCase, vectors } from './helpers.js';

/**
 * These helpers exist so a verifier never hand-assembles an endpoint: guessing
 * the scheme, or forgetting IPv6 brackets, are the two ways a caller ends up
 * contacting the wrong address.
 */
describe('beaconApiUrl', () => {
  it('uses the scheme the beacon declares', () => {
    expect(beaconApiUrl(toPayload(vectorCase('primary')))).toBe('http://node.example.com:3000');
    expect(beaconApiUrl(toPayload(vectorCase('https-api')))).toBe('https://secure.example.com:3001');
  });

  it('brackets an IPv6 host', () => {
    expect(beaconApiUrl(toPayload(vectorCase('ipv6-host')))).toBe('http://[2001:db8::1]:3000');
  });

  it('does not bracket an IPv4 host or a DNS name', () => {
    expect(beaconApiUrl(toPayload(vectorCase('ipv4-host')))).toBe('http://203.0.113.10:3000');
  });

  it('emits no trailing slash', () => {
    for (const testCase of vectors.cases) {
      expect(beaconApiUrl(toPayload(testCase)).endsWith('/'), testCase.name).toBe(false);
    }
  });

  it('parses as a URL whose parts match the beacon', () => {
    for (const testCase of vectors.cases) {
      const payload = toPayload(testCase);
      const url = new URL(beaconApiUrl(payload));
      expect(url.protocol, testCase.name).toBe(`${payload.apiScheme}:`);
      // WHATWG URL omits the port when it is the scheme's default (443/https,
      // 80/http), so compare against that rule rather than the raw number.
      const isDefaultPort =
        (payload.apiScheme === 'https' && payload.apiPort === 443) ||
        (payload.apiScheme === 'http' && payload.apiPort === 80);
      expect(url.port, testCase.name).toBe(isDefaultPort ? '' : String(payload.apiPort));
    }
  });

  it('works on a payload decoded from a beacon file', () => {
    const pkg = decodeBeaconFile(vectorCase('https-api').beaconFile);
    expect(beaconApiUrl(pkg.payload)).toBe('https://secure.example.com:3001');
  });

  it('rejects a payload the protocol would not accept', () => {
    expect(() => beaconApiUrl({ apiHost: 'a', apiPort: 0, apiScheme: 'http' })).toThrowError(
      BeaconError,
    );
    expect(() =>
      beaconApiUrl({ apiHost: 'a', apiPort: 3000, apiScheme: 'ftp' as 'http' }),
    ).toThrowError(
      expect.objectContaining({ code: BeaconErrorCode.INVALID_API_SCHEME }) as unknown as Error,
    );
    expect(() =>
      beaconApiUrl({ apiHost: 'node.example.com:3000', apiPort: 3000, apiScheme: 'http' }),
    ).toThrowError(BeaconError);
  });
});

describe('beaconP2pEndpoint', () => {
  it('uses apiHost for the REST URL and p2pHost for the P2P endpoint', () => {
    // The whole point of the two-host layout: a Beacon whose REST API is
    // published on a different FQDN from the P2P port must not mix them up.
    const split = toPayload(vectorCase('split-endpoints'));
    expect(beaconApiUrl(split)).toBe('https://node.example.com:443');
    expect(beaconP2pEndpoint(split)).toBe('203.0.113.10:7900');
  });

  it('formats host:port without a scheme', () => {
    expect(beaconP2pEndpoint(toPayload(vectorCase('primary')))).toBe('node.example.com:7900');
    expect(beaconP2pEndpoint(toPayload(vectorCase('ipv6-host')))).toBe('[2001:db8::1]:7900');
  });
});

describe('formatHostPort', () => {
  it('brackets only when the host is an IPv6 literal', () => {
    expect(formatHostPort('example.com', 443)).toBe('example.com:443');
    expect(formatHostPort('::1', 443)).toBe('[::1]:443');
    expect(formatHostPort('fe80::1%eth0', 7900)).toBe('[fe80::1%eth0]:7900');
  });

  it('rejects an out-of-range port', () => {
    expect(() => formatHostPort('example.com', 0)).toThrowError(BeaconError);
    expect(() => formatHostPort('example.com', 65536)).toThrowError(BeaconError);
  });
});
