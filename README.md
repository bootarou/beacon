# Beacon SDK

A standalone TypeScript implementation of **Beacon Protocol v1**: canonical
binary serialization, SHA3-256 payload hashing, Symbol-compatible Ed25519
signing, and fully offline verification.

*日本語版: [README.ja.md](README.ja.md)*

This repository is the shared base library. It has **no dependency on BNL,
BEYOND, Electron, React, any UI, any REST client or any blockchain client**, and
it never opens a socket. BNL will use it to *produce* Beacons; BEYOND will use
it to *verify* them. Neither integration lives here.

- Protocol specification: [`docs/beacon-protocol-v1.md`](docs/beacon-protocol-v1.md) — normative.
- Fixed test vectors: [`test/vectors/beacon-v1.json`](test/vectors/beacon-v1.json) — frozen.

---

## What is a Beacon?

A Beacon is a signed statement made by a running Symbol/Catapult node:

| Question | Field |
| --- | --- |
| Which network is it on? | `generationHash` |
| Which node identity is it? | `transportPublicKey` |
| Which main key is it associated with? | `mainPublicKey` |
| Where does it claim to run? | `host`, `p2pPort` |
| Where can its chain state be read? | `host`, `apiPort`, `apiScheme` |
| What chain state did it observe? | `height`, `blockHash`, `blockTimestamp` |

A Beacon names **two** endpoints on one host: `host:p2pPort` is where the
identity in `transportPublicKey` claims to operate, and
`apiScheme://host:apiPort` is where a verifier can read the node's chain state
to check the block fields. The scheme is part of the statement so a verifier
never has to guess between http and https - guessing is what produces a
mismatch. `mainPublicKey` is association information - it links the node to the
party running it - and never signs anything.

Those ten fields are packed into a fixed binary layout, hashed with SHA3-256,
and signed with the node's **transport private key**. The result is a small,
self-contained package that anyone can verify without a network connection.

A valid Beacon proves exactly one thing: *the holder of this transport private
key signed exactly this statement.* It does not prove the node is reachable on
either port, that the host is honest, or that the block exists — those need
online checks that belong to BNL/BEYOND adapters, not to this SDK.

---

## What this SDK does

```text
Beacon Object
    -> Canonical Binary Serialization
    -> SHA3-256
    -> Transport Key Signature
    -> Beacon Package
```

and the reverse:

```text
Beacon Package
    -> Parse
    -> Hash recomputation
    -> Signature verification
    -> Decoded Beacon
```

---

## Install

```bash
npm install @nftdrive/beacon-sdk
```

Ships ESM and CommonJS builds plus full type declarations:

```ts
import { createBeaconPackage } from '@nftdrive/beacon-sdk';       // ESM
const { createBeaconPackage } = require('@nftdrive/beacon-sdk');  // CommonJS
```

Runtime dependencies are [`@noble/curves`](https://github.com/paulmillr/noble-curves)
and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) — see
[Cryptography](#cryptography).

---

## Beacon Package structure

```ts
interface BeaconPackageV1 {
  version: 1;
  payload: BeaconPayloadV1; // decoded, for humans and UIs
  payloadHex: string;       // canonical binary — THE SOURCE OF TRUTH
  payloadHash: string;      // SHA3-256 of payloadHex, 32 bytes
  signature: string;        // Ed25519 over payloadHash, 64 bytes
}

interface BeaconPayloadV1 {
  generationHash: string;     // 64 hex chars
  transportPublicKey: string; // 64 hex chars - signs the Beacon
  mainPublicKey: string;      // 64 hex chars - association info, never signs
  height: bigint;             // uint64
  blockHash: string;          // 64 hex chars
  blockTimestamp: bigint;     // uint64
  host: string;               // UTF-8, 1..512 bytes, no port
  p2pPort: number;            // uint16, 1..65535
  apiPort: number;            // uint16, 1..65535
  apiScheme: 'http' | 'https';
}
```

`protocol` and `version` are not payload members: they live in the canonical
binary as the magic bytes and the version byte.

---

## Canonical binary format

Little-endian, no padding. Full details in
[`docs/beacon-protocol-v1.md`](docs/beacon-protocol-v1.md).

```text
Offset   Size   Field
--------------------------------------
0        4      magic  "BNLB"
4        1      version 0x01
5        32     generationHash
37       32     transportPublicKey
69       32     mainPublicKey
101      8      height           (uint64 LE)
109      32     blockHash
141      8      blockTimestamp   (uint64 LE)
149      2      hostLength       (uint16 LE, UTF-8 bytes = N)
151      N      host             (UTF-8, no port)
151+N    2      p2pPort          (uint16 LE)
153+N    2      apiPort          (uint16 LE)
155+N    1      apiScheme        (uint8: 00 http, 01 https)
--------------------------------------
Total = 156 + N
```

`hostLength` counts UTF-8 **bytes**, not characters. The hash covers the whole
binary including magic, version, both ports and the scheme, so editing any of
them - a `https` — `http` downgrade included - invalidates the signature.

---

## Creating a Beacon

```ts
import {
  createBeaconPackage,
  createPrivateKeySigner,
  encodeBeaconFileJson,
} from '@nftdrive/beacon-sdk';

const signer = createPrivateKeySigner(transportPrivateKey); // never stored by the SDK

const beacon = await createBeaconPackage(
  {
    generationHash: '57F7DA...B2D6',
    transportPublicKey: signer.getPublicKey(),
    mainPublicKey: '86B114...CF71',
    height: 12345678n,
    blockHash: '6E9E8B...D7E8',
    blockTimestamp: 1234567890123n,
    host: 'node.example.com',
    p2pPort: 7900,
    apiPort: 3000,
    apiScheme: 'https',
  },
  signer,
);

beacon.payloadHex;  // canonical binary, hex
beacon.payloadHash; // SHA3-256
beacon.signature;   // Ed25519

const json = encodeBeaconFileJson(beacon); // ready to hand to BEYOND
```

`createBeaconPackage` refuses to sign a payload whose `transportPublicKey`
disagrees with the signer, and verifies its own output before returning. The
returned package is frozen.

### External / hardware signers

Any object implementing `BeaconSigner` works — the SDK never needs the key
itself:

```ts
interface BeaconSigner {
  getPublicKey(): Promise<string> | string;
  sign(hash: Uint8Array): Promise<Uint8Array> | Uint8Array; // 32-byte hash in, 64-byte signature out
}
```

For signers that cannot be wrapped in an interface, sign in two steps:

```ts
const prepared = prepareBeaconSigning(payload); // gives you payloadHash to sign
const signature = await yourSigner(prepared.payloadHash);
const beacon = beaconPackageFromParts(prepared.payloadHex, signature);
```

---

## Verifying a Beacon (offline)

```ts
import { validateBeaconFile, decodeBeaconFile } from '@nftdrive/beacon-sdk';

const result = validateBeaconFile(jsonTextOrObject);

result.valid;                  // all four checks passed
result.formatValid;            // payloadHex decodes as a v1 payload
result.payloadHashValid;       // declared hash === recomputed hash
result.signatureValid;         // signature verifies over the recomputed hash
result.metadataMatchesPayload; // readable JSON === decoded payloadHex
result.errors;                 // [{ code, message, field, details }, ...]

if (result.valid) {
  const beacon = decodeBeaconFile(jsonTextOrObject); // throws if invalid
  beaconApiUrl(beacon.payload);      // "https://node.example.com:3001"
  beaconP2pEndpoint(beacon.payload); // "node.example.com:7900"
}
```

Build endpoints with `beaconApiUrl` / `beaconP2pEndpoint` rather than
concatenating by hand: they apply the signed scheme and bracket an IPv6 host
(`https://[2001:db8::1]:3001`), which are the two ways a caller ends up
contacting the wrong address.

Every flag is reported separately so a UI can say *what* failed rather than just
"invalid". No network access is involved at any point.

There is also a minimal boolean API:

```ts
verifyBeaconSignature(payload, signature); // uses payload.transportPublicKey
```

---

## Source of truth

**`payloadHex` is the Beacon.** The readable JSON sections are a projection of
it, never the other way round.

When reading a Beacon File the SDK decodes `payloadHex`, recomputes the hash,
verifies the signature against that recomputed hash, and only then compares the
readable metadata. Any disagreement yields `METADATA_PAYLOAD_MISMATCH` and an
invalid result. `payloadHex` is never regenerated from the readable sections —
doing so would let an editor of the JSON rewrite the Beacon.

Editing the JSON is caught by the metadata comparison; rewriting `payloadHex` to
match the edited JSON is caught by the signature.

---

## Beacon File format

```json
{
  "protocol": "BNL_BEACON",
  "version": 1,
  "network":  { "generationHash": "57F7DA...B2D6" },
  "operator": { "mainPublicKey": "86B114...CF71" },
  "node": {
    "host": "node.example.com",
    "p2pPort": 7900,
    "apiPort": 3000,
    "apiScheme": "http",
    "transportPublicKey": "298748...CFB7"
  },
  "block":    { "height": "12345678", "hash": "6E9E8B...D7E8", "timestamp": "1234567890123" },
  "proof":    { "payloadHash": "E62244...5125", "signature": "BCAF82...610B" },
  "payloadHex": "424E4C4201..."
}
```

`height` and `timestamp` are decimal **strings** (JSON has no lossless uint64);
`p2pPort` and `apiPort` are JSON **numbers**; `apiScheme` is `"http"` or
`"https"`. `host` never carries a port or a scheme: an IPv6 host is written
bare, as `2001:db8::1`.

---

## Public API

**Serialization** — `serializeBeaconPayload` (alias `serializeBeacon`),
`serializeBeaconPayloadToHex`, `deserializeBeaconPayload` (alias
`deserializeBeacon`), `deserializeBeaconPayloadFromHex`, `readBeaconVersion`

**Hashing** — `createBeaconHash`, `createBeaconHashHex`, `hashPayloadBytes`,
`sha3_256`, `sha3_256Hex`

**Signing** — `createPrivateKeySigner`, `LocalBeaconSigner`,
`deriveTransportPublicKey`, `signBeacon`, `signBeaconToHex`, `isBeaconSigner`

**Verification** — `verifyBeaconSignature`, `verifySignature`

**Endpoints** — `beaconApiUrl`, `beaconP2pEndpoint`, `formatHostPort`

**Package** — `createBeaconPackage`, `prepareBeaconSigning`,
`beaconPackageFromParts`, `parseBeaconPackage`, `validateBeaconPackage`
(alias `verifyBeacon`), `assertValidBeaconPackage`, `compareReadablePayload`

**File** — `encodeBeaconFile`, `encodeBeaconFileJson`, `decodeBeaconFile`,
`validateBeaconFile`, `parseBeaconFileJson`

**Validation helpers** — `normalizeBeaconPayload`, `assertValidBeaconPayload`,
`isValidBeaconPayload`, `normalizeHost`, `normalizePort`, `normalizeApiScheme`,
`normalizeHash32`,
`normalizePublicKey`, `normalizeUint64`, `normalizeSignatureHex`

**Errors** — `BeaconError`, `BeaconErrorCode`, `isBeaconError`,
`toValidationError`

**Utilities** — `hexToBytes`, `bytesToHex`, `isHexString`, `normalizeHex`,
`utf8Encode`, `utf8Decode`, `bytesEqual`, `readUint16LE`, `writeUint16LE`,
`readUint64LE`, `writeUint64LE`

**Constants** — magic, version, every field offset and size, `offsetOfP2pPort`,
`offsetOfApiPort`, `offsetOfApiScheme`, `API_SCHEME_CODES`, `UINT64_MAX`,
`MAX_HOST_BYTE_LENGTH`, `MIN_PORT`, `MAX_PORT`,
`MIN_PAYLOAD_SIZE`, `MAX_PAYLOAD_SIZE`, …

---

## Cryptography

| Purpose | Algorithm | Library |
| --- | --- | --- |
| Payload hash | SHA3-256 (FIPS 202) | `@noble/hashes/sha3` |
| Signature | Ed25519 (RFC 8032, SHA-512) | `@noble/curves/ed25519` |

Symbol/Catapult signs with standard Ed25519 and hashes with SHA3-256, so a
Symbol transport key pair works unchanged. The test suite pins this: the
official Symbol test key `575DBB…04CED` derives to `2E8341…6EC6F`, and the
RFC 8032 test key derives to the RFC's public key.

Why these libraries: they are audited, dependency-free (`@noble/curves` pulls
only `@noble/hashes`), ship both ESM and CJS, run identically in Node, Electron
and browsers, and expose exactly the two primitives needed — no key management,
no address formats, no node client. `symbol-sdk` was not used: it would bring a
WASM binary, a mnemonic library and a REST client into a package whose whole
point is to have none of those. NIS1's Keccak-based variant is deliberately not
supported.

---

## Tests

```bash
npm test          # vitest, 156 tests
npm run typecheck # tsc --noEmit over src, test and scripts
npm run build     # dist/esm + dist/cjs + dist/types
npm run verify:all
```

Coverage includes:

- the canonical binary built **by hand** in the test and compared to the
  serializer, so an offset or endianness bug cannot be self-confirming;
- round-trip identity for every vector;
- reproduction of the frozen test vectors (hex, hash, signature, file);
- a **single-bit flip at every byte of the payload**, each of which must invalidate;
- tampering with magic, version, each field (`host`, `p2pPort`, `apiPort` and
  `apiScheme` included), the hash, the signature, the JSON metadata alone,
  truncated payloads and payloads with appended bytes;
- host shapes that must be accepted (IPv4, FQDN, bare IPv6, IPv6 with a zone id,
  non-ASCII, punycode) and rejected (carrying a port, bracketed, empty, too long);
- the port range boundaries, including the rejection of port 0;
- `apiScheme` casing, every rejected scheme, and unknown scheme codes on the wire;
- Symbol and RFC 8032 key-derivation vectors.

### Test vectors

[`test/vectors/beacon-v1.json`](test/vectors/beacon-v1.json) contains five fixed
cases (FQDN host, IPv4, bare IPv6, uint64/port boundary, multibyte host, https
API), each with its
expected `payloadHex`, `payloadHash`, `signature` and Beacon File. They are the
contract between implementations: BNL and BEYOND must reproduce them exactly.

They are **frozen**. `npm run vectors:generate` exists only for an intentional
protocol change — never to make a failing test pass.

The private keys in that file are published test keys. Never use them for
anything real.

---

## Examples

```bash
npm run example:create   # build a Beacon and print its Beacon File
npm run example:verify   # verify a Beacon File offline, then a tampered one
```

---

## Relationship to BNL (future)

BNL is the Beacon **producer**. Integration points:

1. Read `generationHash`, `height`, `blockHash`, `blockTimestamp` from its own
   node (`/chain/info`, `/blocks/{height}`, `/node/info`), and `host`,
   `p2pPort`, `apiPort`, `apiScheme` from the node configuration — BNL's
   adapter, not this SDK.
2. Wrap the node's transport key in a `BeaconSigner` — either
   `createPrivateKeySigner` or a custom implementation backed by BNL's key
   store. The SDK never persists or logs the key.
3. Call `createBeaconPackage(payload, signer)`, then `encodeBeaconFileJson` to
   export.

Nothing in this repository knows about BNL, and nothing needs to be copied into
it: depend on the built package.

## Relationship to BEYOND (future)

BEYOND is the Beacon **verifier**. Integration points:

1. `validateBeaconFile(json)` for the offline verdict; render the four flags and
   the coded `errors` array directly in the UI.
2. `decodeBeaconFile(json)` to obtain the trusted payload once valid.
3. Online checks go in a BEYOND-side adapter layered on top of the offline
   result: challenge `host:p2pPort` for the transport identity, then read
   `beaconApiUrl(payload)` to compare `generationHash`, `height`, `blockHash` and
   `blockTimestamp` with the live chain. The SDK's API is designed to be that
   lower layer: it returns the decoded payload for you to cross-check, and never
   performs I/O itself. The intended flow is drawn out in section 12.1 of the
   protocol document.

## Not in scope

No BNL/BEYOND integration, no UI, no Electron, no node discovery, no automatic
beaconing, no daily anchor, no blockchain transactions, no metadata
transactions, no REST API, no database, no explorer, no IP or reachability
verification.
