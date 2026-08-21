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
- On-chain placement: [`docs/beacon-discovery-anchor-v1.md`](docs/beacon-discovery-anchor-v1.md)
  — how a Beacon Registry declares itself and how one verified Beacon is
  recorded against it (Discovery / Anchor Metadata v1).
- Fixed test vectors: [`test/vectors/beacon-v1.json`](test/vectors/beacon-v1.json) — frozen.

---

## What is a Beacon?

A Beacon is a signed statement made by a running Symbol/Catapult node:

| Question | Field |
| --- | --- |
| Which network is it on? | `generationHash` |
| Which node identity is it? | `transportPublicKey` |
| Which main key is it associated with? | `mainPublicKey` |
| Where does it claim to run? | `p2pHost`, `p2pPort` |
| Where can its chain state be read? | `apiHost`, `apiPort`, `apiScheme` |
| What chain state did it observe? | `height`, `blockHash`, `blockTimestamp` |

A Beacon names **two independent endpoints**: `p2pHost:p2pPort` is where the
identity in `transportPublicKey` claims to operate, and
`apiScheme://apiHost:apiPort` is where a verifier can read the node's chain
state to check the block fields. The hosts are separate fields because a
Cloudflare tunnel, reverse proxy or gateway routinely publishes the REST API on
a different FQDN from the P2P port; setting both to the same string is the
ordinary case. The scheme is part of the statement so a verifier
never has to guess between http and https - guessing is what produces a
mismatch. `mainPublicKey` is association information - it links the node to the
party running it - and never signs anything.

Those eleven fields are packed into a fixed binary layout, hashed with SHA3-256,
and signed with the node's **transport private key**. The result is a small,
self-contained package that anyone can verify without a network connection.

A valid Beacon proves exactly one thing: *the holder of this transport private
key signed exactly this statement.* It does not prove the node is reachable on
either port, that either host is honest, or that the block exists — those need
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

**ESM only**, with full type declarations:

```ts
import { createBeaconPackage } from '@nftdrive/beacon-sdk';
```

There is no CommonJS build. Transport-key cryptography is delegated to
[`symbol-sdk`](https://www.npmjs.com/package/symbol-sdk), which ships ESM only
and cannot be `require()`d on Node below 22.12 — so a CJS build could not offer
the synchronous verification API this package exposes. From CommonJS, load it
with a dynamic `import()`, or run on Node >= 22.12 where `require()` of an ESM
package works.

`symbol-sdk` is a **peer dependency** (npm 7+ installs it for you). It is a peer
rather than a regular dependency because it pulls in `bitcore-lib`, which throws
on load if two copies are present — so an application that also depends on
`symbol-sdk` directly, as BNL and BEYOND will, must end up with exactly one.
The only regular dependency is
[`@noble/hashes`](https://github.com/paulmillr/noble-hashes), used for SHA3-256.
See [Cryptography](#cryptography).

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
  p2pHost: string;            // UTF-8, 1..512 bytes, no port
  p2pPort: number;            // uint16, 1..65535
  apiHost: string;            // UTF-8, 1..512 bytes, no port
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
149      2      p2pHostLength    (uint16 LE, UTF-8 bytes = P)
151      P      p2pHost          (UTF-8, no port)
151+P    2      p2pPort          (uint16 LE)
153+P    2      apiHostLength    (uint16 LE, UTF-8 bytes = A)
155+P    A      apiHost          (UTF-8, no port)
155+P+A  2      apiPort          (uint16 LE)
157+P+A  1      apiScheme        (uint8: 00 http, 01 https)
--------------------------------------
Total = 158 + P + A
```

Each endpoint is one contiguous run - length, host, port - so a parser walks
them in order. The length prefixes count UTF-8 **bytes**, not characters. The hash covers the whole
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

// Symbol-backed signer; takes the same 32-byte transport key symbol-bootstrap
// writes for a node. The SDK never stores or logs it.
const signer = createPrivateKeySigner(transportPrivateKey);

const beacon = await createBeaconPackage(
  {
    generationHash: '57F7DA...B2D6',
    transportPublicKey: signer.getPublicKey(),
    mainPublicKey: '86B114...CF71',
    height: 12345678n,
    blockHash: '6E9E8B...D7E8',
    blockTimestamp: 1234567890123n,
    p2pHost: 'node.example.com',
    apiHost: 'node.example.com',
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

`createPrivateKeySigner` returns a `SymbolSdkBeaconSigner`, the standard
implementation. It is only ever reached through the `BeaconSigner` interface, so
any object implementing it works — node-local, remote or hardware signers
included, and the SDK never needs the key itself:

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
concatenating by hand: they use `apiHost` for the URL, apply the signed scheme, and bracket an IPv6 host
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
    "p2pHost": "node.example.com",
    "apiHost": "node.example.com",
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
`"https"`. Neither host carries a port or a scheme: an IPv6 host is written
bare, as `2001:db8::1`.

---

## Public API

**Serialization** — `serializeBeaconPayload` (alias `serializeBeacon`),
`serializeBeaconPayloadToHex`, `deserializeBeaconPayload` (alias
`deserializeBeacon`), `deserializeBeaconPayloadFromHex`, `readBeaconVersion`

**Hashing** — `createBeaconHash`, `createBeaconHashHex`, `hashPayloadBytes`,
`sha3_256`, `sha3_256Hex`

**Signing** — `createPrivateKeySigner`, `SymbolSdkBeaconSigner`,
`deriveTransportPublicKey`, `signBeacon`, `signBeaconToHex`, `isBeaconSigner`
(`LocalBeaconSigner` remains as an alias)

**Symbol crypto** — `symbolDerivePublicKey`, `symbolSign`, `symbolVerify`,
`SYMBOL_PRIVATE_KEY_SIZE`, `SYMBOL_PUBLIC_KEY_SIZE`, `SYMBOL_SIGNATURE_SIZE`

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
| Transport key derivation, signing, verification | Ed25519 (RFC 8032, SHA-512) | `symbol-sdk` (`KeyPair`, `Verifier`) |

**Beacon transport signatures use `symbol-sdk`'s own key-pair signing and
verification, so they stay compatible with Symbol/Catapult node transport keys
by construction.** This SDK carries no Ed25519 implementation of its own and
adds no verification policy on top of Symbol's: whether a signature is
acceptable is Symbol's decision. All of it goes through one adapter,
[`src/crypto/symbol-crypto.ts`](src/crypto/symbol-crypto.ts), which uses
`PrivateKey`, `PublicKey`, `Signature`, `KeyPair` and `Verifier`.

The interoperability is tested against `symbol-sdk` used directly as an
independent implementation
([`test/symbol-interop.test.ts`](test/symbol-interop.test.ts)): same public key
from the same private key, `symbol-sdk` signatures verifying through the Beacon
API, Beacon signatures verifying through `symbol-sdk` and being byte-identical
to what it produces, and a symbol-bootstrap-shaped transport key accepted as
signer input. The official Symbol test key `575DBB…04CED` deriving to
`2E8341…6EC6F` is pinned as well.

SHA3-256 stays on `@noble/hashes`: it is a protocol concern rather than a Symbol
one, the library is audited and dependency-free, and keeping it means the
committed payload hashes cannot move. Note what SHA3-256 is not —
`SHA3-256("") = A7FFC6F8…8434A`, whereas Keccak-256 of the empty string is
`C5D24601…`. NIS1's Keccak-based signature variant is deliberately not
supported.

Two consequences of depending on `symbol-sdk` are worth knowing before you
integrate:

- it is **ESM only**, which is why this package is too (see [Install](#install));
- it pulls in `bitcore-mnemonic` -> `bitcore-lib` -> `elliptic`, none of which
  Beacon uses, and `npm audit` currently reports advisories against that
  sub-tree. The signing path itself is `symbol-crypto-wasm-node`, or a tweetnacl
  fallback where WebAssembly is unavailable.

---

## Tests

```bash
npm test          # vitest, 176 tests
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
- tampering with magic, version, each field (both hosts, `p2pPort`, `apiPort` and
  `apiScheme` included), the hash, the signature, the JSON metadata alone,
  truncated payloads and payloads with appended bytes;
- host shapes that must be accepted (IPv4, FQDN, bare IPv6, IPv6 with a zone id,
  non-ASCII, punycode) and rejected (carrying a port, bracketed, empty, too long);
- the port range boundaries, including the rejection of port 0;
- `apiScheme` casing, every rejected scheme, and unknown scheme codes on the wire;
- Symbol and RFC 8032 key-derivation vectors;
- full interoperability with `symbol-sdk` used directly (see
  [Cryptography](#cryptography)).

### Test vectors

[`test/vectors/beacon-v1.json`](test/vectors/beacon-v1.json) contains seven fixed
cases: FQDN host, IPv4, bare IPv6, uint64/port boundary, multibyte host, https
API, and one where the P2P and REST endpoints sit on different hosts. Each
carries its expected `payloadHex`, `payloadHash`, `signature` and Beacon File.
They are the contract between implementations: BNL and BEYOND must reproduce
them exactly.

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
   node (`/chain/info`, `/blocks/{height}`, `/node/info`), and the hosts,
   `p2pPort`, `apiPort`, `apiScheme` from the node configuration — BNL's
   adapter, not this SDK.
2. Wrap the node's transport key in a `BeaconSigner` — either
   `createPrivateKeySigner`, which takes the 32-byte key symbol-bootstrap writes
   into `addresses.yml` (hex string or raw bytes), or a custom implementation
   backed by BNL's key store. The SDK never persists or logs the key.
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
   result: challenge `p2pHost:p2pPort` for the transport identity, then read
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
