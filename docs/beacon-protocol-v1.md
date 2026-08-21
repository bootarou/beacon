# Beacon Protocol v1 — Specification

Status: **Final for v1** (Symbol SDK interoperability gate of §6.2 passed)
Document version: 1.3.0
Applies to: `@nftdrive/beacon-sdk` 1.x

This document is the normative specification of the Beacon canonical binary
format, hashing, signing and validation rules. Where this document and any
implementation disagree, **this document wins** — with one exception: the
committed test vectors in [`test/vectors/beacon-v1.json`](../test/vectors/beacon-v1.json)
are the executable form of this specification, and an implementation that
reproduces them byte for byte is conformant.

The key words MUST, MUST NOT, SHOULD and MAY are used in the RFC 2119 sense.

> **Changes while v1 was still a draft.** Two revisions were made before v1 was
> declared final; the version byte stayed `0x01` throughout, because no draft
> layout can be confused with the final one (§11.1) and none was published as
> final. All test vectors were regenerated each time.
>
> - **1.1.0** - the single `endpoint` string became `host` + `p2pPort` +
>   `apiPort`. A Beacon has to name two different endpoints: the P2P port that
>   carries the transport identity, and the REST API port a verifier reads chain
>   state from.
> - **1.2.0** - added `apiScheme`. Knowing `host:apiPort` is not enough to reach
>   a REST API: a verifier still has to choose between `http` and `https`, and
>   choosing wrong is a mismatch the Beacon can simply prevent by stating it.
> - **1.4.0** - the single `host` became `p2pHost` + `apiHost`. One host cannot
>   describe a node whose REST API is published through a Cloudflare tunnel,
>   reverse proxy or gateway on a different FQDN from its P2P port, and that is
>   an ordinary deployment rather than an exotic one. The two endpoints are now
>   independent: `p2pHost:p2pPort` for the transport identity, and
>   `apiScheme://apiHost:apiPort` for chain state.
> - **1.3.0** - no format change. The reference implementation's transport-key
>   cryptography moved to the official `symbol-sdk`, and §6.1 was added to
>   separate the protocol's algorithm from that implementation. Signatures are
>   byte-identical, so every test vector is unchanged.

---

## 1. Purpose

A Beacon is a signed statement made by a running Symbol/Catapult node. It binds,
in a single verifiable package:

| Question | Field |
| --- | --- |
| Which network? | `generationHash` |
| Which node identity? | `transportPublicKey` |
| Which main key is it associated with? | `mainPublicKey` |
| Where does it claim to run? | `p2pHost`, `p2pPort` |
| Where can its chain state be read? | `apiHost`, `apiPort`, `apiScheme` |
| What chain state did it observe? | `height`, `blockHash`, `blockTimestamp` |

The statement is signed with the node's **transport private key**, so anyone
holding the Beacon can check — offline — that the holder of that transport key
produced exactly these bytes.

A Beacon proves authorship and integrity. It does **not**, by itself, prove that
the node is reachable at either port, that either host is truthful, or that the
block it reports exists. Those are online checks, out of scope for v1 (§12).

---

## 2. Terminology

| Term | Meaning |
| --- | --- |
| **Payload** | The ten fields listed above, in decoded form. |
| **Canonical payload binary** | The exact byte string defined in §4. The only thing that is hashed or signed. |
| **Payload hash** | SHA3-256 of the canonical payload binary. 32 bytes. |
| **Signature** | Ed25519 signature over the payload hash. 64 bytes. |
| **Beacon Package** | Payload + `payloadHex` + `payloadHash` + `signature`. |
| **Beacon File** | The JSON envelope used to transfer a package between systems (§8). |

---

## 3. Constants

| Name | Value |
| --- | --- |
| Magic | ASCII `BNLB` = `42 4E 4C 42` |
| Version | `0x01` |
| Hash algorithm | SHA3-256 (FIPS 202) |
| Signature algorithm | Ed25519 (RFC 8032, SHA-512), as used by Symbol/Catapult |
| Hash / public key size | 32 bytes |
| Signature size | 64 bytes |
| Host length prefixes | uint16, little-endian, UTF-8 **byte** count (one per host) |
| Maximum host length | 512 bytes, per host |
| Minimum host length | 1 byte, per host |
| Port range | 1 – 65535 (uint16, 0 rejected) |
| API scheme codes | `0x00` = http, `0x01` = https |
| Fixed size (everything but the two hosts) | 158 bytes |
| Minimum payload size | 160 bytes |
| Maximum payload size | 1182 bytes |
| Beacon File `protocol` | `BNL_BEACON` |

---

## 4. Canonical binary format

All multi-byte integers are **little-endian**. There is no padding and no
alignment: fields are packed back to back exactly as listed.

```text
Offset   Size   Field                Type / encoding
------------------------------------------------------------------
0        4      magic                ASCII "BNLB" (42 4E 4C 42)
4        1      version              uint8, 0x01 for v1
5        32     generationHash       raw bytes
37       32     transportPublicKey   raw bytes (Ed25519 public key)
69       32     mainPublicKey        raw bytes (Ed25519 public key)
101      8      height               uint64, little-endian
109      32     blockHash            raw bytes
141      8      blockTimestamp       uint64, little-endian
149      2      p2pHostLength        uint16, little-endian (P)
151      P      p2pHost              UTF-8 bytes, no port, no terminator
151+P    2      p2pPort              uint16, little-endian
153+P    2      apiHostLength        uint16, little-endian (A)
155+P    A      apiHost              UTF-8 bytes, no port, no terminator
155+P+A  2      apiPort              uint16, little-endian
157+P+A  1      apiScheme            uint8 enum (0x00 http, 0x01 https)
------------------------------------------------------------------
Total = 158 + P + A bytes
```

Notes:

1. `magic` and `version` are part of the hashed range. A v1 Beacon and a
   hypothetical v2 Beacon carrying identical field values therefore have
   different hashes and signatures by construction.
2. Each host length counts **UTF-8 bytes**, never characters or code points.
   `ノード.example` is 11 characters and **17 bytes**; the prefix is 17.
3. Each endpoint is one contiguous run - length, host, port - so a parser walks
   them in order and never interleaves the two. Because both hosts are variable
   length, every offset after `p2pHostLength` depends on the lengths that
   precede it; a parser MUST NOT hand-compute them from a fixed table.
4. A parser MUST bounds-check `p2pHostLength` before using it to locate
   `apiHostLength`, and MUST reject a payload whose declared lengths would read
   past the end. Note that a lie in `p2pHostLength` shifts the `apiHostLength`
   read onto unrelated bytes, so such a payload is normally rejected as an
   invalid `apiHost` - it is rejected either way, and MUST never be parsed.
5. There is no length field for the payload as a whole. The total length is
   fully determined by the two host lengths, and any byte beyond
   `158 + P + A` makes the payload invalid (§7).

### 4.1 Worked example

Reference vector `primary`, with both hosts set to `node.example.com` (16 bytes
each), `p2pPort = 7900`, `apiPort = 3000`, `apiScheme = http`:

```text
424E4C42                                                          magic
01                                                                version
57F7DA205008026C776CB6AED843393F04CD458E0AA2D9F1D5F31A402072B2D6  generationHash
29874879008795F7BCCDB52E5323513BB928042B01BC8ED2DBF4FADE0F68CFB7  transportPublicKey
86B114EFDCF47C055EDB7AA319646CD9EC8FA83E49D52F211ABCC8D627F0CF71  mainPublicKey
4E61BC0000000000                                                  height = 12345678
6E9E8B2A1C4D5F70819293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8  blockHash
CB04FB711F010000                                                  blockTimestamp = 1234567890123
1000                                                              p2pHostLength = 16
6E6F64652E6578616D706C652E636F6D                                  "node.example.com"
DC1E                                                              p2pPort = 7900  (0x1EDC)
1000                                                              apiHostLength = 16
6E6F64652E6578616D706C652E636F6D                                  "node.example.com"
B80B                                                              apiPort = 3000  (0x0BB8)
00                                                                apiScheme = http
```

Total: 158 + 16 + 16 = **190 bytes**.

```text
payloadHash = 467E2EA49771C4C425A50F45BF8FDBBA036FAD2F9ECB99A03C36445BA13A7EB5
signature   = CC88F2A0FD62E2669A5B83D14630F5D98E2C2A9A3C5B8BBCA8149AB7E571154B
              D81D0029E3C481197C6F76542B9937E3FCB5D2C5EE6378E93C2602BDECFAB002
```

---

## 5. Field rules

### 5.1 32-byte hex fields

`generationHash`, `transportPublicKey`, `mainPublicKey`, `blockHash`.

* In decoded (object / JSON) form they are hex strings of exactly 64 characters.
* Input MAY be upper or lower case. Output MUST be **upper case** — this is the
  canonical rendering used for every comparison and for the test vectors.
* Any other length, any non-hex character, an `0x` prefix or surrounding
  whitespace MUST be rejected.
* The SDK does **not** check that a public key is a valid curve point at parse
  time; an invalid point simply fails signature verification.

#### 5.1.1 transportPublicKey

The node's transport key. This is the identity that signs the Beacon, and the
key a verifier MUST use to check the signature (§6). Together with `p2pHost` and
`p2pPort` it is the claim *"this node identity operates at this P2P endpoint."*

#### 5.1.2 mainPublicKey

The node's main public key. It is **association information**: it links the node
to the party running it, and lets several nodes be grouped under one identity.

It is deliberately not called an operator identity. A public key does not by
itself establish any legal or organizational operator — proving that requires
evidence outside this protocol (on-chain links, registries, or an agreement
between the parties involved). A verifier MAY use `mainPublicKey` to group or
look up nodes, but MUST NOT treat it as proof of who runs one.

`mainPublicKey` is never used to sign a Beacon.

### 5.2 uint64 fields

`height`, `blockTimestamp`.

* Range `0 .. 18446744073709551615` (2^64 − 1), inclusive.
* Serialized little-endian over 8 bytes.
* In memory they MUST be handled as `bigint`. IEEE-754 doubles lose precision
  above 2^53 and MUST NOT be used as the internal representation.
* In JSON they MUST be canonical decimal strings: no sign, no leading zeros, no
  separators, no exponent (`"0"`, `"12345678"`; not `"007"`, not `12345678`).
* `blockTimestamp` is the chain timestamp as reported by the node. Its epoch is
  a property of the network, not of this protocol; Beacon stores it verbatim.

### 5.3 p2pHost, apiHost

The two hosts the node declares, **each without a port**. The rules below apply
to both, independently.

* `p2pHost` is where the identity in `transportPublicKey` claims to operate;
  `apiHost` is where a verifier reads chain state. They are usually the same
  string, and the protocol keeps them separate anyway: a Cloudflare tunnel,
  reverse proxy or gateway routinely publishes the REST API on a different FQDN
  from the P2P port.
* Neither is proof of address ownership. A Beacon states a connection point and
  signs that statement with the transport key; whether the node actually answers
  there is something a verifier checks by connecting (§9).
* Free-form UTF-8. IPv4 literals, bare IPv6 literals, DNS names and
  internationalized names are all permitted: **the protocol does not parse,
  resolve or canonicalize the host.**
* Length: 1 to 512 UTF-8 bytes, measured per host.
* An IPv6 host MUST be written bare — `2001:db8::1`, not `[2001:db8::1]`. The
  brackets exist only to separate an address from a port inside an endpoint
  string, and Beacon carries the ports as separate fields.
* MUST NOT contain whitespace or C0 control characters (`U+0000`–`U+001F`) or
  `U+007F`. This keeps a host from injecting line breaks into logs or UIs.
* MUST NOT contain `[`, `]` or `/`.
* MUST NOT contain exactly one `:`. One colon means `host:port`, and the port
  belongs in `p2pPort` / `apiPort`. Two or more colons is an IPv6 literal and is
  allowed — every valid IPv6 address contains at least two.
* No Unicode normalization is applied. The bytes are stored and compared
  verbatim, so two visually identical hosts in different normal forms are
  different Beacons.
* A verifier MUST build the REST base URL from `apiHost`, never from `p2pHost`.
  `beaconApiUrl` and `beaconP2pEndpoint` in the reference implementation exist
  so this cannot be got wrong by hand.
* Comparison is byte-exact and case-sensitive.

The colon rule is the only host "parsing" a conformant implementation performs.
It exists to catch the specific mistake of pasting an endpoint into a host
field, not to validate addresses.

### 5.4 p2pPort

The node's P2P / transport port. Together with `p2pHost`, this is where the
identity in `transportPublicKey` claims to be operating. It is the endpoint a
verifier would use to challenge the node's transport key.

* uint16, little-endian on the wire.
* Range **1 – 65535**. Port 0 MUST be rejected: it is the "any port" wildcard in
  every socket API, so a node can never actually be reached there, and a Beacon
  declaring it is malformed rather than merely unusual.
* In JSON it is a **number**, not a string (§8).

### 5.5 apiPort

The node's REST API port. Together with `apiHost` and `apiScheme`, this is where a
verifier reads node information, network information and blocks in order to
check the chain fields in this payload.

* Same encoding and range rules as `p2pPort`.
* `apiPort` MAY equal `p2pPort`; the protocol does not require them to differ.

### 5.6 apiScheme

The scheme the REST API must be reached with.

* Encoded as a single byte: `0x00` = `http`, `0x01` = `https`.
* In decoded form it is the lower-case string `http` or `https`. Input MAY be
  in any casing; output MUST be lower case.
* Any other byte value MUST be rejected with `INVALID_API_SCHEME`. A parser MUST
  NOT default an unknown code to `http` or `https` - silently guessing is the
  failure this field exists to remove.
* A verifier MUST use the declared scheme as given. It MUST NOT retry the other
  scheme on connection failure: a Beacon that says `https` and answers only on
  `http` is a misconfigured or hostile node, not an invitation to downgrade.
* There is deliberately **no** scheme field for the P2P port. Catapult's P2P
  transport is a binary protocol with its own handshake and its own encryption;
  it is not addressed by a URL scheme, so there is nothing to choose between.
* Building the base URL from `apiScheme`, `apiHost` and `apiPort` requires
  bracketing an IPv6 host (`https://[2001:db8::1]:3001`). The bracketing belongs
  to the URL, not to the stored host (§5.3).

---

## 6. Hashing and signing

```text
payload
  -> canonical binary  (§4)
  -> SHA3-256          -> payloadHash (32 bytes)
  -> Ed25519 sign      -> signature   (64 bytes)
```

* The hash covers the **entire** canonical binary, from offset 0 (magic) to the
  `apiScheme` byte, inclusive. Nothing else is included: no length prefix, no
  domain separator, no JSON. Both hosts, both ports and `apiScheme` are
  therefore all covered by the signature, and changing any of them invalidates
  it - a scheme downgrade included.
* SHA3-256 means FIPS 202 SHA3, **not** Keccak-256. Check:
  `SHA3-256("") = A7FFC6F8BF1ED76651C14756A061D662F580FF4DE43B49FA82D80A4B80F8434A`.
* The signature is computed over the 32-byte payload hash — **not** over the
  payload bytes, and not over a hex rendering of the hash.
* The signing key is the node's **transport private key** — the same key a
  Symbol/Catapult node uses for its transport identity, and the same 32-byte
  value symbol-bootstrap writes for a node. The corresponding public key MUST
  equal the `transportPublicKey` field inside the payload. `mainPublicKey` is
  never used for signing or verification.
* Ed25519 as specified in RFC 8032 (curve25519 in Edwards form, SHA-512). This
  is the same scheme Symbol/Catapult uses for its transport and account keys, so
  a Symbol key pair works unchanged. (NIS1's Keccak-based variant is **not**
  compatible and MUST NOT be used.)
* Ed25519 signing is deterministic: the same payload and key always produce the
  same signature. Implementations MUST NOT add randomization.
* Verification MUST apply the same acceptance rules Symbol/Catapult applies:
  canonical encodings, a non-canonical `S` rejected, and a zero public key
  rejected. Permissive batch-verification semantics (ZIP-215) MUST NOT be used.
  An implementation MUST NOT accept a signature Symbol would reject, and MUST
  NOT reject one Symbol would accept.

### 6.1 Protocol algorithm vs reference implementation

The protocol specifies an **algorithm**: Ed25519 over the 32-byte payload hash,
with the acceptance rules above. Any language and any library that implements
that algorithm correctly is conformant, and this document has no dependency on
any particular SDK.

Separately, this repository's implementation resolves the question *"what
exactly does Symbol accept?"* by not answering it itself: it delegates key
derivation, signing and verification to the official
[`symbol-sdk`](https://www.npmjs.com/package/symbol-sdk) (`PrivateKey`,
`PublicKey`, `Signature`, `KeyPair`, `Verifier`), whose `KeyPair` uses hash mode
`Sha2_512`. The SDK carries no Ed25519 code of its own and adds no verification
policy on top of Symbol's, so implementation drift against a real Symbol node is
structurally impossible rather than merely tested for.

Other implementations of this protocol are free to use a different Ed25519
library. They MUST reproduce the committed test vectors, which is what makes
the choice safe: since Ed25519 signing is deterministic, a correct library
produces byte-identical signatures.

### 6.2 Interoperability gate

Before this document may return to `Final for v1`, the reference implementation
MUST demonstrate, in its test-suite and against `symbol-sdk` used directly as an
independent implementation:

1. the same public key derived from the same private key;
2. a signature produced by `symbol-sdk` verifying through the Beacon API;
3. a signature produced by the Beacon API verifying through `symbol-sdk`, and
   being byte-identical to what `symbol-sdk` produces;
4. a symbol-bootstrap-shaped transport key (32 bytes, hex or raw) accepted as
   signer input.

---

## 7. Deserialization and validation rules

A parser MUST reject a payload unless **all** of the following hold. The order
below is the order in which a conformant parser reports the first failure.

| # | Rule | Error code |
| --- | --- | --- |
| 1 | Length ≥ 157 and ≤ 668 | `INVALID_PAYLOAD_LENGTH` |
| 2 | Bytes 0..3 equal `42 4E 4C 42` | `INVALID_MAGIC` |
| 3 | Byte 4 is a supported version (v1 parser: exactly `0x01`) | `UNSUPPORTED_VERSION` |
| 4 | `hostLength` ≥ 1 | `INVALID_HOST` |
| 5 | `hostLength` ≤ 512 | `INVALID_HOST` |
| 6 | Total length ≥ `156 + hostLength` | `INVALID_PAYLOAD_LENGTH` |
| 7 | Total length ≤ `156 + hostLength` (no trailing bytes) | `TRAILING_BYTES` |
| 8 | Host bytes are well-formed UTF-8 | `INVALID_HOST` |
| 9 | Host satisfies §5.3 (no whitespace, controls, brackets, `/`, single `:`) | `INVALID_HOST` |
| 10 | `p2pPort` in 1..65535 | `INVALID_P2P_PORT` |
| 11 | `apiPort` in 1..65535 | `INVALID_API_PORT` |
| 12 | `apiScheme` is a known code (`0x00` or `0x01`) | `INVALID_API_SCHEME` |

A v1 parser MUST NOT interpret a payload whose version byte is not `0x01`, not
even when the remaining bytes look valid. Unknown versions are an error, never a
best-effort parse.

Serialization is subject to the same rules plus the field rules in §5; a
serializer MUST refuse to emit a payload it would not accept back.

Round-trip guarantee: for any payload `p` accepted by the serializer,

```text
deserialize(serialize(p)) == normalize(p)
serialize(deserialize(b))  == b
```

where `normalize` upper-cases hex fields, converts uint64 input to `bigint`,
port input to `number`, and `apiScheme` to lower case.

---

## 8. Beacon File (JSON envelope)

```json
{
  "protocol": "BNL_BEACON",
  "version": 1,
  "network":  { "generationHash": "…" },
  "operator": { "mainPublicKey": "…" },
  "node": {
    "p2pHost": "node.example.com",
    "apiHost": "node.example.com",
    "p2pPort": 7900,
    "apiPort": 3000,
    "apiScheme": "http",
    "transportPublicKey": "…"
  },
  "block":    { "height": "12345678", "hash": "…", "timestamp": "1234567890123" },
  "proof":    { "payloadHash": "…", "signature": "…" },
  "payloadHex": "…"
}
```

Rules:

* `protocol` MUST be exactly `BNL_BEACON`; `version` MUST be the number `1`.
* `block.height` and `block.timestamp` MUST be canonical decimal **strings**
  (§5.2). A JSON number is invalid even when its value is correct.
* `node.p2pPort` and `node.apiPort` MUST be JSON **numbers**. A string is
  invalid even when its value is correct — a port fits in a JSON number
  losslessly, so there is only one correct representation.
* `node.apiScheme` MUST be the lower-case string `http` or `https`.
* `node.p2pHost` and `node.apiHost` MUST NOT include a port, and MUST NOT
  include a scheme.
* All hex values SHOULD be upper case; a reader MUST accept either case.
* Field order is not significant. Unknown top-level members MUST be ignored by
  readers (this is the forward-compatibility hook for v2) and MUST NOT be
  produced by v1 writers.
* The `operator` section name is historical. It carries `mainPublicKey`, which
  is association information and not proof of an operator (§5.1.2).

### 8.1 Source of truth

**`payloadHex` is the only authoritative content of a Beacon File.**

The `network`, `operator`, `node` and `block` sections are a human-readable
projection. A reader MUST:

1. decode `payloadHex` into a payload;
2. recompute SHA3-256 over those bytes;
3. compare the result with `proof.payloadHash`;
4. verify `proof.signature` against the **recomputed** hash, using the
   `transportPublicKey` taken from the decoded payload;
5. compare every readable field — including both hosts, `p2pPort`, `apiPort` and
   `apiScheme` — against the decoded payload.

If step 5 disagrees, the file is **invalid** (`METADATA_PAYLOAD_MISMATCH`).
Editing `node.p2pHost`, `node.apiHost`, `node.p2pPort`, `node.apiPort` or
`node.apiScheme` on its
own is exactly the case this step exists to catch: a `https` — `http`
downgrade in the readable JSON is detected here.

A reader MUST NOT regenerate `payloadHex` from the readable sections, and MUST
NOT display readable values that it has not compared against the decoded
payload. A writer MUST derive the readable sections from `payloadHex`.

Note the asymmetry that makes this safe: editing the readable JSON is detected
by step 5, and editing `payloadHex` to match the edited JSON is detected by
step 4, because the signature covers the payload bytes.

---

## 9. Validation result

Offline validation produces four independent flags plus a list of coded errors:

| Flag | Meaning |
| --- | --- |
| `formatValid` | `payloadHex` decodes into a structurally valid v1 payload. |
| `payloadHashValid` | The declared `payloadHash` equals the recomputed hash. |
| `signatureValid` | The signature verifies over the recomputed hash. |
| `metadataMatchesPayload` | Every readable field equals the decoded payload. |

`valid` is the conjunction of all four. When `formatValid` is false the other
flags are false, because nothing downstream can be evaluated.

---

## 10. Error codes

| Code | Raised when |
| --- | --- |
| `INVALID_MAGIC` | Bytes 0..3 are not `BNLB`. |
| `UNSUPPORTED_VERSION` | Version byte or envelope version is not 1. |
| `INVALID_PAYLOAD_LENGTH` | Payload too short, too long, or truncated. |
| `TRAILING_BYTES` | Extra bytes after `apiScheme`. |
| `INVALID_GENERATION_HASH` | Malformed `generationHash`. |
| `INVALID_TRANSPORT_PUBLIC_KEY` | Malformed `transportPublicKey`. |
| `INVALID_MAIN_PUBLIC_KEY` | Malformed `mainPublicKey`. |
| `INVALID_BLOCK_HASH` | Malformed `blockHash`. |
| `INVALID_HEIGHT` | `height` not a uint64 / not a canonical decimal string. |
| `INVALID_TIMESTAMP` | `blockTimestamp` not a uint64 / not a canonical decimal string. |
| `INVALID_HOST` | Host empty, too long, malformed UTF-8, or violating §5.3. |
| `INVALID_P2P_PORT` | `p2pPort` outside 1..65535, or wrongly typed. |
| `INVALID_API_PORT` | `apiPort` outside 1..65535, or wrongly typed. |
| `INVALID_API_SCHEME` | `apiScheme` is not a known scheme / code. |
| `INVALID_HEX` | A hex string is malformed. |
| `INVALID_PACKAGE_FORMAT` | Package is not an object / required member missing. |
| `INVALID_SIGNATURE_FORMAT` | Signature is not 64 bytes of hex. |
| `INVALID_PAYLOAD_HASH_FORMAT` | Payload hash is not 32 bytes of hex. |
| `PAYLOAD_HASH_MISMATCH` | Declared hash ≠ recomputed hash. |
| `SIGNATURE_INVALID` | Signature does not verify. |
| `METADATA_PAYLOAD_MISMATCH` | Readable metadata disagrees with `payloadHex`. |
| `TRANSPORT_PUBLIC_KEY_MISMATCH` | Signer key ≠ `payload.transportPublicKey`. |
| `INVALID_FILE_FORMAT` | Beacon File is not an object / not valid JSON. |
| `INVALID_FILE_PROTOCOL` | `protocol` is not `BNL_BEACON`. |
| `INVALID_PRIVATE_KEY` | Private key is not 32 bytes of hex. |

---

## 11. Versioning

* The version byte at offset 4 selects the payload layout. A parser MUST
  dispatch on it and MUST refuse versions it does not implement.
* v2 MAY change the field list, sizes or order. It MUST keep magic `BNLB` at
  offset 0 and the version byte at offset 4, so that a v1 parser can always
  recognise a Beacon and report `UNSUPPORTED_VERSION` rather than misparsing it.
* The Beacon File `version` member mirrors the payload version. A file whose
  envelope version disagrees with the version byte inside `payloadHex` is
  invalid.
* Test vectors are versioned with the protocol. v1 vectors are frozen as of this
  document version: they MUST NOT be regenerated to accommodate a change in
  behaviour.

### 11.1 Relationship to the v1 drafts

Two draft layouts existed before this one:

| Layout | Total | Two length-prefixed hosts, each followed by its port |
| --- | --- | --- |
| draft A (doc 1.0.0) | `151 + N` | none; the field was `endpoint`, port included |
| draft B (doc 1.1.0) | `155 + N` | `p2pPort`, `apiPort` |
| **final (doc 1.2.0)** | `156 + N` | `p2pPort`, `apiPort`, `apiScheme` |

Neither draft can be misread as the final layout. The total length is derived
from the declared `hostLength`, so a draft payload is always exactly 5 bytes
(draft A) or 1 byte (draft B) shorter than rule 6 of §7 requires, and is
rejected with `INVALID_PAYLOAD_LENGTH`. The reverse holds too: a draft parser
sees unexpected trailing bytes. This is a property of the layout, not of any
particular value — it holds for every `N`.

No Beacon produced by either draft was ever published as final, so the version
byte was kept at `0x01` rather than being burned on a pre-release format. An
implementation still on a draft must be regenerated against the current test
vectors; there is no migration path and none is needed.

---

## 12. Out of scope for v1

The following are deliberately **not** part of this specification, and are not
implemented by the base SDK. They belong to adapters:

* contacting `apiScheme://apiHost:apiPort` for the node's transport key,
  generation hash or blocks;
* challenging `host:p2pPort` to confirm the transport identity;
* checking that `blockHash` / `blockTimestamp` match the real chain;
* checking that the node is reachable at either port, or that the host resolves
  to a particular IP;
* any blockchain transaction, metadata write, anchoring or fee handling;
* key storage, key rotation and operator authorization policy;
* freshness policy (how old a Beacon may be before it is treated as stale).

A Beacon that validates offline says: *"the holder of this transport private key
signed exactly this statement."* Everything beyond that requires an online check
and its own policy layer.

### 12.1 Intended verifier flow (informative)

A verifier such as BEYOND is expected to layer online checks on top of the
offline result. This SDK implements only the first stage.

```text
Beacon File
   ↓
Offline verification            <- this SDK
   ↓
FILE VALID
   ↓
host:p2pPort                    <- adapter
   ↓
transport node identity check
   ↓
apiScheme://host:apiPort        <- adapter
   ↓
REST API
   ↓
generationHash / height / blockHash / blockTimestamp
   ↓
NODE VERIFIED
```

The split between `p2pPort` and `apiPort` exists precisely so that this flow is
expressible: the P2P port is where the transport identity lives, the API port is
where the chain state can be read, and a Beacon states both - along with the
scheme the API port speaks, so the verifier never has to guess.

An implementation of this flow MUST treat a Beacon whose offline verification
failed as untrusted input and MUST NOT contact anything it named.

### 12.2 Intended producer flow (informative)

```text
node config / runtime
   ↓
host / p2pPort / apiPort / apiScheme / transportPublicKey / mainPublicKey
   ↓
observed block: height / hash / timestamp
   ↓
Beacon SDK                      <- this SDK
   ↓
signed Beacon File
```

---

## 13. Security considerations

* A Beacon is not a proof of node liveness. Anyone holding the transport private
  key can produce a Beacon claiming any host, any ports and any block state.
* Declaring an `apiPort` is a claim, not a capability. A verifier that connects
  to it is contacting an address chosen by the Beacon's author, and MUST treat
  the connection as it would any other untrusted remote host — including when
  the host is a private or loopback address.
* `apiScheme` binds the transport choice to the signature, so an intermediary
  cannot strip `https` from a Beacon in transit without breaking it. It does
  **not** make the connection itself trustworthy: `https` here means only that
  the node's own signed statement says https. Certificate validation remains the
  verifier's responsibility, and a verifier MUST NOT silently fall back to
  `http` when a declared `https` endpoint fails.
* The payload contains no nonce and no expiry. Replay protection, if needed, is
  the verifier's responsibility — for example by requiring a recent `height` or
  by tracking `payloadHash` values already seen.
* Data from a Beacon MUST NOT be treated as trusted until `valid` is true. In
  particular, `host` is attacker-controlled input until then.
* Implementations MUST bounds-check every read while deserializing and MUST NOT
  trust `hostLength` before validating it against the actual buffer length —
  note that the port offsets are derived from it.
* Private keys MUST NOT be written into a Beacon File, a log, or a test
  snapshot. The fixed test keys in this repository are published on purpose and
  MUST NOT be used for anything real.
