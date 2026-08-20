# Beacon Protocol v1 — Specification

Status: **Final for v1**
Document version: 1.0.0
Applies to: `@nftdrive/beacon-sdk` 1.x

This document is the normative specification of the Beacon canonical binary
format, hashing, signing and validation rules. Where this document and any
implementation disagree, **this document wins** — with one exception: the
committed test vectors in [`test/vectors/beacon-v1.json`](../test/vectors/beacon-v1.json)
are the executable form of this specification, and an implementation that
reproduces them byte for byte is conformant.

The key words MUST, MUST NOT, SHOULD and MAY are used in the RFC 2119 sense.

---

## 1. Purpose

A Beacon is a signed statement made by a running Symbol/Catapult node. It binds,
in a single verifiable package:

| Question | Field |
| --- | --- |
| Which network? | `generationHash` |
| Which node identity? | `transportPublicKey` |
| Which operator? | `mainPublicKey` |
| Which endpoint does it claim? | `endpoint` |
| What chain state did it observe? | `height`, `blockHash`, `blockTimestamp` |

The statement is signed with the node's **transport private key**, so anyone
holding the Beacon can check — offline — that the holder of that transport key
produced exactly these bytes.

A Beacon proves authorship and integrity. It does **not**, by itself, prove that
the node is reachable, that the endpoint is truthful, or that the block it
reports exists. Those are online checks, out of scope for v1 (see §12).

---

## 2. Terminology

| Term | Meaning |
| --- | --- |
| **Payload** | The seven fields listed above, in decoded form. |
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
| Signature algorithm | Ed25519 (RFC 8032, SHA-512) |
| Hash / public key size | 32 bytes |
| Signature size | 64 bytes |
| Endpoint length prefix | uint16, little-endian, UTF-8 **byte** count |
| Maximum endpoint length | 512 bytes |
| Minimum endpoint length | 1 byte |
| Minimum payload size | 152 bytes |
| Maximum payload size | 663 bytes |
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
149      2      endpointLength       uint16, little-endian (N)
151      N      endpoint             UTF-8 bytes, no terminator
------------------------------------------------------------------
Total = 151 + N bytes
```

Notes:

1. `magic` and `version` are part of the hashed range. A v1 Beacon and a
   hypothetical v2 Beacon carrying identical field values therefore have
   different hashes and signatures by construction.
2. `endpointLength` counts **UTF-8 bytes**, never characters or code points.
   `ノード.example:7900` is 16 characters and **22 bytes**; the prefix is 22.
3. There is no length field for the payload as a whole. The total length is
   fully determined by `endpointLength`, and any byte beyond `151 + N` makes the
   payload invalid (§7).

### 4.1 Worked example

Reference vector `primary`, with `endpoint = "node.example.com:7900"` (21 bytes):

```text
424E4C42                                                          magic
01                                                                version
57F7DA205008026C776CB6AED843393F04CD458E0AA2D9F1D5F31A402072B2D6  generationHash
29874879008795F7BCCDB52E5323513BB928042B01BC8ED2DBF4FADE0F68CFB7  transportPublicKey
86B114EFDCF47C055EDB7AA319646CD9EC8FA83E49D52F211ABCC8D627F0CF71  mainPublicKey
4E61BC0000000000                                                  height = 12345678
6E9E8B2A1C4D5F70819293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8  blockHash
CB04FB711F010000                                                  blockTimestamp = 1234567890123
1500                                                              endpointLength = 21
6E6F64652E6578616D706C652E636F6D3A37393030                        "node.example.com:7900"
```

Total: 151 + 21 = **172 bytes**.

```text
payloadHash = E62244E4593559AF440E58F9375DB8ED94B464553433AEEE712C48351D8C5125
signature   = BCAF826E607311CAEC2A70BE4839EE3E53ABE36F5E1BD405973D1C75F8C6D2C7
              0F2E18DE073686418A96695C3EADB9B98C9A287D498C5733AC418AAA2F6D610B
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

### 5.3 endpoint

* Free-form UTF-8. IPv4 literals, bracketed IPv6 literals, FQDNs and future
  transports are all permitted: **the protocol does not parse the endpoint.**
* Length: 1 to 512 UTF-8 bytes.
* MUST NOT contain whitespace or C0 control characters (`U+0000`–`U+001F`) or
  `U+007F`. This keeps an endpoint from injecting line breaks into logs or UIs.
* No Unicode normalization is applied. The bytes are stored and compared
  verbatim, so two visually identical endpoints in different normal forms are
  different Beacons.
* Comparison is byte-exact and case-sensitive.

---

## 6. Hashing and signing

```text
payload
  -> canonical binary  (§4)
  -> SHA3-256          -> payloadHash (32 bytes)
  -> Ed25519 sign      -> signature   (64 bytes)
```

* The hash covers the **entire** canonical binary, from offset 0 (magic) to the
  last endpoint byte, inclusive. Nothing else is included: no length prefix, no
  domain separator, no JSON.
* SHA3-256 means FIPS 202 SHA3, **not** Keccak-256. Check:
  `SHA3-256("") = A7FFC6F8BF1ED76651C14756A061D662F580FF4DE43B49FA82D80A4B80F8434A`.
* The signature is computed over the 32-byte payload hash — **not** over the
  payload bytes, and not over a hex rendering of the hash.
* The signing key is the node's **transport private key**. The corresponding
  public key MUST equal the `transportPublicKey` field inside the payload.
* Ed25519 as specified in RFC 8032 (curve25519 in Edwards form, SHA-512). This
  is the same scheme Symbol/Catapult uses for its transport and account keys, so
  a Symbol key pair works unchanged. (NIS1's Keccak-based variant is **not**
  compatible and MUST NOT be used.)
* Ed25519 signing is deterministic: the same payload and key always produce the
  same signature. Implementations MUST NOT add randomization.
* Verification MUST use strict RFC 8032 semantics (canonical scalar and point
  encodings; small-order public keys rejected). ZIP-215 permissiveness MUST NOT
  be enabled.

---

## 7. Deserialization and validation rules

A parser MUST reject a payload unless **all** of the following hold. The order
below is the order in which a conformant parser reports the first failure.

| # | Rule | Error code |
| --- | --- | --- |
| 1 | Length ≥ 152 and ≤ 663 | `INVALID_PAYLOAD_LENGTH` |
| 2 | Bytes 0..3 equal `42 4E 4C 42` | `INVALID_MAGIC` |
| 3 | Byte 4 is a supported version (v1 parser: exactly `0x01`) | `UNSUPPORTED_VERSION` |
| 4 | `endpointLength` ≥ 1 | `INVALID_ENDPOINT` |
| 5 | `endpointLength` ≤ 512 | `INVALID_ENDPOINT` |
| 6 | Total length ≥ `151 + endpointLength` | `INVALID_PAYLOAD_LENGTH` |
| 7 | Total length ≤ `151 + endpointLength` (no trailing bytes) | `TRAILING_BYTES` |
| 8 | Endpoint bytes are well-formed UTF-8 | `INVALID_ENDPOINT` |
| 9 | Endpoint contains no whitespace or control characters | `INVALID_ENDPOINT` |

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

where `normalize` upper-cases hex fields and converts uint64 input to `bigint`.

---

## 8. Beacon File (JSON envelope)

```json
{
  "protocol": "BNL_BEACON",
  "version": 1,
  "network":  { "generationHash": "…" },
  "operator": { "mainPublicKey": "…" },
  "node":     { "endpoint": "…", "transportPublicKey": "…" },
  "block":    { "height": "12345678", "hash": "…", "timestamp": "1234567890123" },
  "proof":    { "payloadHash": "…", "signature": "…" },
  "payloadHex": "…"
}
```

Rules:

* `protocol` MUST be exactly `BNL_BEACON`; `version` MUST be the number `1`.
* `block.height` and `block.timestamp` MUST be canonical decimal **strings**
  (§5.2). A JSON number is invalid even when its value is correct.
* All hex values SHOULD be upper case; a reader MUST accept either case.
* Field order is not significant. Unknown top-level members MUST be ignored by
  readers (this is the forward-compatibility hook for v2) and MUST NOT be
  produced by v1 writers.

### 8.1 Source of truth

**`payloadHex` is the only authoritative content of a Beacon File.**

The `network`, `operator`, `node` and `block` sections are a human-readable
projection. A reader MUST:

1. decode `payloadHex` into a payload;
2. recompute SHA3-256 over those bytes;
3. compare the result with `proof.payloadHash`;
4. verify `proof.signature` against the **recomputed** hash, using the
   `transportPublicKey` taken from the decoded payload;
5. compare every readable field against the decoded payload.

If step 5 disagrees, the file is **invalid** (`METADATA_PAYLOAD_MISMATCH`).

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
| `TRAILING_BYTES` | Extra bytes after the declared endpoint. |
| `INVALID_GENERATION_HASH` | Malformed `generationHash`. |
| `INVALID_TRANSPORT_PUBLIC_KEY` | Malformed `transportPublicKey`. |
| `INVALID_MAIN_PUBLIC_KEY` | Malformed `mainPublicKey`. |
| `INVALID_BLOCK_HASH` | Malformed `blockHash`. |
| `INVALID_HEIGHT` | `height` not a uint64 / not a canonical decimal string. |
| `INVALID_TIMESTAMP` | `blockTimestamp` not a uint64 / not a canonical decimal string. |
| `INVALID_ENDPOINT` | Endpoint empty, too long, malformed UTF-8, or contains whitespace/controls. |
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
* Test vectors are versioned with the protocol. v1 vectors are frozen: they
  MUST NOT be regenerated to accommodate a change in behaviour.

---

## 12. Out of scope for v1

The following are deliberately **not** part of this specification, and are not
implemented by the base SDK. They belong to adapters:

* contacting the node's REST API for its transport key, generation hash or blocks;
* checking that `blockHash` / `blockTimestamp` match the real chain;
* checking that the node is reachable at `endpoint`, or that the IP matches;
* any blockchain transaction, metadata write, anchoring or fee handling;
* key storage, key rotation and operator authorization policy;
* freshness policy (how old a Beacon may be before it is treated as stale).

A Beacon that validates offline says: *"the holder of this transport private key
signed exactly this statement."* Everything beyond that requires an online check
and its own policy layer.

---

## 13. Security considerations

* A Beacon is not a proof of node liveness. Anyone holding the transport private
  key can produce a Beacon claiming any endpoint and any block state.
* The payload contains no nonce and no expiry. Replay protection, if needed, is
  the verifier's responsibility — for example by requiring a recent `height` or
  by tracking `payloadHash` values already seen.
* Data from a Beacon MUST NOT be treated as trusted until `valid` is true. In
  particular, `endpoint` is attacker-controlled input until then.
* Implementations MUST bounds-check every read while deserializing and MUST NOT
  trust `endpointLength` before validating it against the actual buffer length.
* Private keys MUST NOT be written into a Beacon File, a log, or a test
  snapshot. The fixed test keys in this repository are published on purpose and
  MUST NOT be used for anything real.
