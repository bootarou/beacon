# Beacon Discovery / Anchor Metadata v1 — Specification

Status: **Final for v1**
Document version: 1.0.0
Applies to: `@nftdrive/beacon-sdk` 1.x

This document is the normative specification of how Beacons are placed on a
Symbol-compatible chain: how a **Beacon Registry** declares itself, and how a
single verified Beacon is recorded against it. It sits on top of
[Beacon Protocol v1](./beacon-protocol-v1.md), which defines the Beacon itself
and does not change here.

Where this document and any implementation disagree, **this document wins** —
with one exception: the committed vectors in
[`test/vectors/metadata-v1.json`](../test/vectors/metadata-v1.json) are the
executable form of this specification, and an implementation that reproduces
them is conformant.

The key words MUST, MUST NOT, SHOULD and MAY are used in the RFC 2119 sense.

---

## 1. What this layer is for

Beacon Protocol v1 answers *"is this Beacon genuine?"* entirely offline. It says
nothing about *where you find Beacons in the first place.*

This layer answers that with two kinds of Symbol **Account Metadata**:

```
Blockchain
  │
  └─ Registry Account
       ├─ Discovery Metadata     "I am a Beacon Registry"   (source == target)
       ├─ Anchor Metadata #1     one verified Beacon
       ├─ Anchor Metadata #2
       └─ …
```

A verifier that knows nothing but the chain can search for one fixed scoped
metadata key, find every registry on it, and read the Beacons each registry
holds.

### 1.1 Roles

| Component | Responsibility |
| --- | --- |
| BNL | produces Beacon Files. **Unchanged by this document** |
| Beacon SDK | this protocol: key derivation, encoding, validation |
| BEYOND | registry registration, anchoring, discovery, verification, transactions |
| Blockchain | durable record of discovery and anchor entries |

The SDK stays free of any chain client: it derives keys, builds values and
validates them. Reading metadata, building transactions, fees and confirmation
belong to the application.

### 1.2 What these records do not prove

An anchor record proves that **someone published a Beacon**, and the Beacon's
own transport signature proves that **the node signed it**. Neither proves that
the anchoring account is related to the node, nor that the node is currently
running. Anyone may anchor any valid Beacon to any registry they can write to.

---

## 2. Discovery Metadata v1

### 2.1 Placement

| | |
| --- | --- |
| Logical key | `BNL_BEACON_DISCOVERY_V1` |
| Scoped key | `8F285C8B3C63E040` (uint64 `10315596699575509056`) |
| Source | the registry account |
| Target | the same registry account |

Source and target MUST be the same account: a discovery record is a
**self-declaration**. A record attached by a third party MUST be ignored,
otherwise anyone could declare anyone else's account a registry.

The scoped key is the same on every network. That is what makes discovery
possible without prior knowledge of an address.

### 2.2 Value

UTF-8 JSON:

```json
{ "protocol": "BNL_BEACON_DISCOVERY", "version": 1 }
```

`protocol` and `version` are the only v1 fields, and both MUST be checked
exactly — `version` is the number `1`, never the string `"1"`.

The registry address MUST NOT appear inside the value. It is already the source
and the target of the transaction that carries the record; a second copy could
only ever disagree with the first. For the same reason the value carries no
network, operator, name or category.

### 2.3 Recognition rules

An account is a Beacon Registry on a given chain when **all** hold:

1. a metadata entry exists under the discovery scoped key;
2. its source address equals its target address;
3. its value parses as JSON and is an object;
4. `protocol === "BNL_BEACON_DISCOVERY"`;
5. `version === 1`.

### 2.4 Unknown fields

A value carrying fields beyond `protocol` and `version` MUST still be accepted
as long as those two hold. A later version may add fields, and rejecting them
now would make every future addition a breaking change.

### 2.5 The JSON is not signed

Whitespace, indentation and key order carry no meaning. Implementations MUST
compare field values, never bytes. Producers SHOULD emit compact JSON to save
metadata value space.

---

## 3. Anchor Metadata v1

### 3.1 Placement

| | |
| --- | --- |
| Logical key | `BNL_BEACON_ANCHOR_V1:{payloadHash}` |
| Scoped key | `metadataGenerateKey(logical key)` |
| Source | the account that submits the anchor transaction |
| Target | the Beacon Registry account |

`{payloadHash}` is the Beacon's payload hash, normalized to **upper-case
64-character hex** before the key is derived. The source MAY be the registry
account itself.

One Beacon is one entry. Implementations MUST NOT keep updating a single key,
and MUST NOT add timestamps, counters or random values to the key: the key
carries the identity of the Beacon, and anything else in it would make a
duplicate undetectable.

### 3.2 Value

UTF-8 JSON, five fields:

```json
{
  "protocol": "BNL_BEACON_ANCHOR",
  "version": 1,
  "payloadHash": "…",
  "payloadHex": "…",
  "signature": "…"
}
```

| Field | Meaning |
| --- | --- |
| `protocol` | exactly `BNL_BEACON_ANCHOR` |
| `version` | the number `1` |
| `payloadHash` | SHA3-256 of the canonical payload, 32 bytes upper-case hex |
| `payloadHex` | the canonical payload binary, upper-case hex — **the source of truth** |
| `signature` | the node's transport signature over `payloadHash`, 64 bytes upper-case hex |

`payloadHex` and `signature` MUST be taken verbatim from a verified Beacon.
An anchoring application MUST NOT rebuild a payload from readable metadata, and
MUST NOT re-sign anything: the record exists to carry the bytes the node signed.

### 3.3 What the value MUST NOT repeat

`generationHash`, `transportPublicKey`, `mainPublicKey`, `p2pHost`, `p2pPort`,
`apiHost`, `apiPort`, `apiScheme`, `height`, `blockHash` and `blockTimestamp`
all decode out of `payloadHex`. They MUST NOT be duplicated in the value: a
second copy adds bytes to a size-capped value and can only ever disagree with
the payload.

### 3.4 Two different signatures

| | |
| --- | --- |
| Transport signature (inside the value) | the node signed this Beacon |
| Transaction signature (on the metadata transaction) | this account recorded it on chain |

They answer different questions and MUST NOT be conflated. A valid anchor from
an unrelated account is normal.

### 3.5 Validation

An anchor record is valid when **all** hold:

1. the value parses as JSON and is an object;
2. `protocol === "BNL_BEACON_ANCHOR"`;
3. `version === 1`;
4. `payloadHash`, `payloadHex` and `signature` are hex of the right lengths;
5. `payloadHex` decodes as a Beacon Protocol v1 payload;
6. `SHA3-256(payloadHex) === payloadHash`;
7. the transport signature verifies against the transport key **decoded from
   the payload** — never against a key named elsewhere in the record;
8. the scoped key the record sits under equals the key derived from
   `payloadHash`.

Rule 8 is what stops a genuine Beacon from being filed under another Beacon's
key.

### 3.6 Size

The encoded value MUST fit the target network's metadata value limit, measured
in **bytes**, not characters. Symbol's ceiling is 1024 bytes; a network may
configure less. An anchor of a Beacon with two 16-character hosts encodes to
**664 bytes**. If the value does not fit, no transaction is built.

---

## 4. Key derivation

Both keys go through Symbol's own `metadataGenerateKey(seed)`:

```
SHA3-256(utf8(seed)) → first 8 bytes → set the high bit of byte 7
                     → read as a little-endian uint64
```

Implementations MUST use the official Symbol SDK routine rather than
re-implementing hashing or truncation. The logical keys are plain strings, so
the derivation is reproducible by anyone.

REST returns a scoped key as 16 upper-case hex characters, most significant
nibble first — `beaconMetadataKeyToHex` renders that form, and
`normalizeScopedMetadataKey` accepts either form back.

Fixed values, pinned in the vectors:

| Logical key | Scoped key (hex) |
| --- | --- |
| `BNL_BEACON_DISCOVERY_V1` | `8F285C8B3C63E040` |
| `BNL_BEACON_ANCHOR_V1:467E2EA4…A13A7EB5` (vector `primary`) | `B287496D2F4AA698` |

---

## 5. Discovery flow

```
chain
  ↓  search metadata for the fixed discovery scoped key
candidate registries
  ↓  source == target, protocol, version
Beacon Registries
  ↓  read metadata attached to the registry address
entries
  ↓  cheap filter: parses as JSON, protocol, version
anchor candidates
  ↓  full SDK validation (§3.5)
Beacons
```

Several registries MAY exist on one network, and an application MUST NOT
hard-code a privileged one. A registry account MAY carry unrelated metadata;
entries that are not anchor candidates are skipped, and candidates that fail
validation are reported as invalid records rather than hidden.

### 5.1 Discovery is not node verification

Finding a valid anchor on chain means the Beacon is genuine and was published.
It does **not** mean the node is reachable now. These states MUST stay separate:

```
DISCOVERED → ANCHOR VALID → NODE VERIFYING → NODE VERIFIED
```

A node that has since gone offline does not invalidate a past anchor: the record
remains a verifiable statement about the block it observed. An application MUST
NOT downgrade a valid anchor because online verification failed.

---

## 6. Versioning

`version` is the version of the **metadata value**, independent of the Beacon
payload version inside `payloadHex`.

A future version MUST either keep `protocol` and add fields (readers of v1
continue to work, per §2.4), or use a new `protocol` string and a new logical
key. Changing the meaning of an existing field under `version: 1` is not
permitted.

The discovery scoped key MUST NOT change within v1: registries already on chain
would become unfindable.

---

## 7. Security

Metadata read off a chain is external input, written by anyone able to send a
transaction. Implementations MUST:

- cap the size of a value before parsing it (`MAX_METADATA_JSON_BYTES`, 4096);
- treat a JSON parse failure as "not a Beacon record", not an error to surface;
- validate hex lengths before decoding;
- check `protocol` and `version` exactly, and ignore unknown protocols;
- verify the transport signature against the key decoded from the payload;
- check the scoped key against the one derived from the payload hash;
- never treat a record as trusted before the signature has verified.

---

## 8. API

```ts
// keys
beaconDiscoveryLogicalKey(): string
getBeaconDiscoveryMetadataKey(): bigint
getBeaconDiscoveryMetadataKeyHex(): string
beaconAnchorLogicalKey(payloadHash: string): string
getBeaconAnchorMetadataKey(payloadHash: string): bigint
getBeaconAnchorMetadataKeyHex(payloadHash: string): string
beaconMetadataKeyToHex(key: bigint): string
normalizeScopedMetadataKey(value: bigint | string | number): bigint

// discovery
beaconDiscoveryValue(): BeaconDiscoveryValueV1
encodeBeaconDiscoveryValue(): string
encodeBeaconDiscoveryValueBytes(): Uint8Array
validateBeaconDiscoveryMetadata(value, placement?): BeaconDiscoveryValidationResult
isBeaconDiscoveryMetadata(value, placement?): boolean

// anchor
beaconAnchorValue(pkgOrParts): BeaconAnchorValueV1
encodeBeaconAnchorValue(pkgOrParts): string
encodeBeaconAnchorValueBytes(pkgOrParts): Uint8Array
beaconAnchorValueSize(pkgOrParts, maxBytes?): { bytes, maxBytes, fits }
validateBeaconAnchorMetadata(value, placement?): BeaconAnchorValidationResult
isBeaconAnchorMetadata(value, placement?): boolean
looksLikeBeaconAnchorValue(value): boolean
```

`placement` is `{ scopedMetadataKey?, sourceAddress?, targetAddress? }`. The
validators never throw, and report each condition separately so an application
can show *what* failed. Addresses are compared as trimmed, case-folded strings:
address formats belong to the chain client, and the SDK only checks that the
two sides agree.
