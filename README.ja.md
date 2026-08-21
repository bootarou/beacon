# Beacon SDK

**Beacon Protocol v1** の独立した TypeScript 実装です。Canonical Binary
Serialization、SHA3-256 による Payload Hash、Symbol 互換の Ed25519 署名、そして
完全オフラインでの検証を提供します。

*English version: [README.md](README.md)*

このリポジトリは共通のベースライブラリです。**BNL、BEYOND、Electron、React、UI、
REST クライアント、Blockchain クライアントのいずれにも依存しません**。ソケットを
開くこともありません。BNL は Beacon の *生成* に、BEYOND は Beacon の *検証* に
使用しますが、どちらの統合コードもここには含まれません。

- プロトコル仕様: [`docs/beacon-protocol-v1.md`](docs/beacon-protocol-v1.md) — 正式仕様
- オンチェーンへの置き方: [`docs/beacon-discovery-anchor-v1.md`](docs/beacon-discovery-anchor-v1.md)
  — Beacon Registry の自己宣言と、検証済み Beacon 1件の記録方法
  （Discovery / Anchor Metadata v1）
- 固定 Test Vector: [`test/vectors/beacon-v1.json`](test/vectors/beacon-v1.json) — 凍結済み

---

## Beacon とは

Beacon は、稼働している Symbol/Catapult 系ノードが署名した宣言です。

| 問い | フィールド |
| --- | --- |
| どの Network に属しているか | `generationHash` |
| どの Node Identity を持つか | `transportPublicKey` |
| どの Main Key に関連付いているか | `mainPublicKey` |
| どこで動作すると宣言しているか | `p2pHost`, `p2pPort` |
| どこでチェーン状態を確認できるか | `apiHost`, `apiPort`, `apiScheme` |
| どの Block State を観測したか | `height`, `blockHash`, `blockTimestamp` |

Beacon は **独立した 2 つの接続先** を宣言します。`p2pHost:p2pPort` は
`transportPublicKey` の Node Identity が動作していると主張する P2P 接続先、
`apiScheme://apiHost:apiPort` は検証者がそのノードのチェーン状態（Block 情報）を
読み取るための REST API 接続先です。host を 2 つに分けているのは、Cloudflare
トンネル・リバースプロキシ・ゲートウェイ経由で REST API だけ別 FQDN になる構成が
珍しくないためです。両方に同じ値を入れるのが通常のケースです。scheme を宣言に含めることで、検証者が http と
https を推測する必要がなくなります — 推測こそがミスマッチの原因です。
`mainPublicKey` は関連情報 — ノードとその運営に関わる主体を結び付け、複数ノードを
まとめるための Identity 情報 — であり、署名には使いません。

この 10 個のフィールドを固定バイナリ形式にまとめ、SHA3-256 でハッシュし、ノードの
**Transport Private Key** で署名します。結果は小さく自己完結したパッケージとなり、
ネットワーク接続なしで誰でも検証できます。

有効な Beacon が証明するのは次の 1 点だけです。*「この Transport Private Key の
保持者が、まさにこの内容に署名した」*。いずれかの Port でノードが到達可能である
こと、いずれかの host の申告が正しいこと、その Block が実在することは証明しません。それらは
オンライン検証であり、この SDK ではなく BNL / BEYOND 側のアダプタの担当です。

---

## この SDK が行うこと

```text
Beacon Object
    -> Canonical Binary Serialization
    -> SHA3-256
    -> Transport Key Signature
    -> Beacon Package
```

および逆方向:

```text
Beacon Package
    -> Parse
    -> Hash 再計算
    -> Signature 検証
    -> Decoded Beacon
```

---

## インストール

```bash
npm install @nftdrive/beacon-sdk
```

**ESM 専用**です。完全な型定義を同梱しています。

```ts
import { createBeaconPackage } from '@nftdrive/beacon-sdk';
```

CommonJS ビルドはありません。Transport Key の暗号処理を委譲している
[`symbol-sdk`](https://www.npmjs.com/package/symbol-sdk) が ESM 専用で、
Node 22.12 未満では `require()` できないためです — CJS ビルドを残すと、この
パッケージが提供する同期 API での検証が成立しません。CommonJS から使う場合は
動的 `import()` を使うか、`require()` で ESM を読める Node 22.12 以降を使用して
ください。

`symbol-sdk` は **peerDependency** です（npm 7 以降は自動インストールされます）。
通常の dependency にしていないのは、symbol-sdk が引き込む `bitcore-lib` が
「複数インスタンスを検出すると throw する」実装だからです — BNL / BEYOND のように
アプリ側も symbol-sdk に直接依存する場合、コピーを 1 つに統一する必要があります。
通常の dependency は SHA3-256 用の
[`@noble/hashes`](https://github.com/paulmillr/noble-hashes) のみです
（[Crypto について](#crypto-について)を参照）。

---

## Beacon Package 構造

```ts
interface BeaconPackageV1 {
  version: 1;
  payload: BeaconPayloadV1; // 人間 / UI 向けの decoded representation
  payloadHex: string;       // Canonical Binary — これが正本 (Source of Truth)
  payloadHash: string;      // payloadHex の SHA3-256、32 bytes
  signature: string;        // payloadHash への Ed25519 署名、64 bytes
}

interface BeaconPayloadV1 {
  generationHash: string;     // 64 桁 HEX
  transportPublicKey: string; // 64 桁 HEX — Beacon に署名する鍵
  mainPublicKey: string;      // 64 桁 HEX — 関連情報。署名には使わない
  height: bigint;             // uint64
  blockHash: string;          // 64 桁 HEX
  blockTimestamp: bigint;     // uint64
  p2pHost: string;            // UTF-8、1〜512 bytes、port を含まない
  p2pPort: number;            // uint16、1〜65535
  apiHost: string;            // UTF-8、1〜512 bytes、port を含まない
  apiPort: number;            // uint16、1〜65535
  apiScheme: 'http' | 'https';
}
```

`protocol` と `version` は Payload のメンバーではありません。Canonical Binary 上の
magic bytes と version byte として表現されます。

---

## Canonical Binary Format

Little-endian、パディングなし。詳細は
[`docs/beacon-protocol-v1.md`](docs/beacon-protocol-v1.md) を参照してください。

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
149      2      p2pHostLength    (uint16 LE、UTF-8 byte 数 = P)
151      P      p2pHost          (UTF-8、port を含まない)
151+P    2      p2pPort          (uint16 LE)
153+P    2      apiHostLength    (uint16 LE、UTF-8 byte 数 = A)
155+P    A      apiHost          (UTF-8、port を含まない)
155+P+A  2      apiPort          (uint16 LE)
157+P+A  1      apiScheme        (uint8: 00 http, 01 https)
--------------------------------------
Total = 158 + P + A
```

各接続先は「長さ・host・port」が連続した 1 つのまとまりとして並ぶため、パーサは前から
順に読み進めます。長さ prefix は文字数ではなく **UTF-8 の byte 数** です。Hash は magic、version、
両方の Port、そして scheme を含むバイナリ全体を対象とするため、いずれかを書き換えれば
— `https` から `http` への降格を含めて — 署名検証は失敗します。

---

## Beacon の生成

```ts
import {
  createBeaconPackage,
  createPrivateKeySigner,
  encodeBeaconFileJson,
} from '@nftdrive/beacon-sdk';

// Symbol ベースの Signer。symbol-bootstrap がノード用に書き出す 32 byte の
// Transport Key をそのまま渡せます。SDK は鍵を保存もログ出力もしません。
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

beacon.payloadHex;  // Canonical Binary の HEX
beacon.payloadHash; // SHA3-256
beacon.signature;   // Ed25519

const json = encodeBeaconFileJson(beacon); // BEYOND へ渡せる形式
```

`createBeaconPackage` は、`transportPublicKey` が Signer の公開鍵と一致しない
Payload への署名を拒否し、返す前に自身の署名を検証します。返される Package は
freeze されています。

### 外部 Signer / ハードウェア Signer

`createPrivateKeySigner` は標準実装である `SymbolSdkBeaconSigner` を返します。
これも `BeaconSigner` interface 越しにしか使われないため、Node-local / Remote /
Hardware signer など、interface を実装したオブジェクトであれば何でも差し替え可能
です。SDK が秘密鍵そのものを必要とすることはありません。

```ts
interface BeaconSigner {
  getPublicKey(): Promise<string> | string;
  sign(hash: Uint8Array): Promise<Uint8Array> | Uint8Array; // 32 bytes hash → 64 bytes signature
}
```

interface でラップできない Signer 向けには、2 段階の署名フローを用意しています。

```ts
const prepared = prepareBeaconSigning(payload); // 署名対象の payloadHash が得られる
const signature = await yourSigner(prepared.payloadHash);
const beacon = beaconPackageFromParts(prepared.payloadHex, signature);
```

---

## Beacon の検証（オフライン）

```ts
import { validateBeaconFile, decodeBeaconFile } from '@nftdrive/beacon-sdk';

const result = validateBeaconFile(jsonTextOrObject);

result.valid;                  // 4 つの検査すべてに合格
result.formatValid;            // payloadHex が v1 payload として decode できた
result.payloadHashValid;       // 宣言された hash === 再計算した hash
result.signatureValid;         // 再計算した hash に対して署名が検証できた
result.metadataMatchesPayload; // 可読 JSON === decode した payloadHex
result.errors;                 // [{ code, message, field, details }, ...]

if (result.valid) {
  const beacon = decodeBeaconFile(jsonTextOrObject); // 不正なら throw
  beaconApiUrl(beacon.payload);      // "https://node.example.com:3001"
  beaconP2pEndpoint(beacon.payload); // "node.example.com:7900"
}
```

接続先は手で連結せず `beaconApiUrl` / `beaconP2pEndpoint` で組み立ててください。
URL には `apiHost` を使い、署名済みの scheme を適用し、IPv6 host にブラケットを付けます
（`https://[2001:db8::1]:3001`）。この 2 点が、誤った宛先へ接続してしまう典型的な
原因だからです。

各フラグは独立して返されるため、UI では単に「無効」ではなく *何が* 失敗したかを
表示できます。処理のどの段階でもネットワークアクセスは発生しません。

最小限の boolean API も用意しています。

```ts
verifyBeaconSignature(payload, signature); // payload.transportPublicKey を使用
```

---

## Source of Truth（正本）

**`payloadHex` が Beacon そのものです。** 可読 JSON 部分はその射影であり、逆では
ありません。

Beacon File を読み込む際、SDK は `payloadHex` を decode し、hash を再計算し、その
再計算した hash に対して署名を検証し、そのうえで可読メタデータを比較します。相違が
あれば `METADATA_PAYLOAD_MISMATCH` となり結果は無効です。可読部から `payloadHex`
を再生成することは決してありません。それを許せば、JSON を編集した者が Beacon を
書き換えられてしまうためです。

JSON の編集はメタデータ比較で検出され、編集後の JSON に合わせて `payloadHex` を
書き換える行為は署名検証で検出されます。

---

## Beacon File 形式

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

`height` と `timestamp` は decimal **string** です（JSON では uint64 を欠損なく
表現できないため）。`p2pPort` と `apiPort` は JSON の **number**、`apiScheme` は
`"http"` または `"https"` です。いずれの host にも port と scheme は含めません。IPv6 は
ブラケットなしの `2001:db8::1` 形式で記述します。

---

## Public API

**Serialization** — `serializeBeaconPayload`（別名 `serializeBeacon`）、
`serializeBeaconPayloadToHex`、`deserializeBeaconPayload`（別名
`deserializeBeacon`）、`deserializeBeaconPayloadFromHex`、`readBeaconVersion`

**Hashing** — `createBeaconHash`、`createBeaconHashHex`、`hashPayloadBytes`、
`sha3_256`、`sha3_256Hex`

**Signing** — `createPrivateKeySigner`、`SymbolSdkBeaconSigner`、
`deriveTransportPublicKey`、`signBeacon`、`signBeaconToHex`、`isBeaconSigner`
（`LocalBeaconSigner` は別名として維持）

**Symbol crypto** — `symbolDerivePublicKey`、`symbolSign`、`symbolVerify`、
`SYMBOL_PRIVATE_KEY_SIZE`、`SYMBOL_PUBLIC_KEY_SIZE`、`SYMBOL_SIGNATURE_SIZE`

**Verification** — `verifyBeaconSignature`、`verifySignature`

**Endpoints** — `beaconApiUrl`、`beaconP2pEndpoint`、`formatHostPort`

**Package** — `createBeaconPackage`、`prepareBeaconSigning`、
`beaconPackageFromParts`、`parseBeaconPackage`、`validateBeaconPackage`
（別名 `verifyBeacon`）、`assertValidBeaconPackage`、`compareReadablePayload`

**File** — `encodeBeaconFile`、`encodeBeaconFileJson`、`decodeBeaconFile`、
`validateBeaconFile`、`parseBeaconFileJson`

**Validation helpers** — `normalizeBeaconPayload`、`assertValidBeaconPayload`、
`isValidBeaconPayload`、`normalizeHost`、`normalizePort`、`normalizeApiScheme`、
`normalizeHash32`、
`normalizePublicKey`、`normalizeUint64`、`normalizeSignatureHex`

**Errors** — `BeaconError`、`BeaconErrorCode`、`isBeaconError`、
`toValidationError`

**Utilities** — `hexToBytes`、`bytesToHex`、`isHexString`、`normalizeHex`、
`utf8Encode`、`utf8Decode`、`bytesEqual`、`readUint16LE`、`writeUint16LE`、
`readUint64LE`、`writeUint64LE`

**Constants** — magic、version、全フィールドの offset と size、`offsetOfP2pPort`、
`offsetOfApiPort`、`offsetOfApiScheme`、`API_SCHEME_CODES`、`UINT64_MAX`、
`MAX_HOST_BYTE_LENGTH`、`MIN_PORT`、`MAX_PORT`、
`MIN_PAYLOAD_SIZE`、`MAX_PAYLOAD_SIZE` など

---

## Crypto について

| 用途 | アルゴリズム | ライブラリ |
| --- | --- | --- |
| Payload Hash | SHA3-256 (FIPS 202) | `@noble/hashes/sha3` |
| Transport Key の導出・署名・検証 | Ed25519 (RFC 8032, SHA-512) | `symbol-sdk`（`KeyPair` / `Verifier`） |

**Beacon の Transport 署名は `symbol-sdk` の Key Pair 署名・検証をそのまま使用し、
Symbol/Catapult の Node Transport Key との互換性を構造的に保証します。** 本 SDK は
独自の Ed25519 実装を持たず、Symbol の判定に独自の検証ポリシーを重ねません。署名が
有効かどうかは Symbol 側の判断です。該当処理は
[`src/crypto/symbol-crypto.ts`](src/crypto/symbol-crypto.ts) の 1 ファイルに集約し、
`PrivateKey`・`PublicKey`・`Signature`・`KeyPair`・`Verifier` を使用しています。

相互互換性は、`symbol-sdk` を独立した実装として直接呼び出すテスト
[`test/symbol-interop.test.ts`](test/symbol-interop.test.ts) で検証しています。
同一秘密鍵からの公開鍵一致、`symbol-sdk` 生成署名の Beacon API での検証成功、
Beacon API 生成署名の `symbol-sdk` での検証成功かつバイト列完全一致、
symbol-bootstrap 形式 Transport Key の受理を確認します。Symbol 公式テスト鍵
`575DBB…04CED` → `2E8341…6EC6F` の導出も固定しています。

SHA3-256 は `@noble/hashes` のまま残しました。Symbol 固有ではなく Protocol 側の
関心事であること、監査済みかつ依存を持たないこと、そして固定済み payloadHash を
動かさないためです。SHA3-256 は Keccak-256 ではない点に注意してください —
`SHA3-256("") = A7FFC6F8…8434A` であるのに対し、空文字列の Keccak-256 は
`C5D24601…` です。NIS1 の Keccak ベースの署名方式は意図的にサポートしていません。

`symbol-sdk` に依存することの影響として、統合前に把握しておくべき点が 2 つあります。

- **ESM 専用**であること。本パッケージが ESM 専用になった理由です（[インストール](#インストール)参照）
- Beacon が使用しない `bitcore-mnemonic` → `bitcore-lib` → `elliptic` を引き込み、
  `npm audit` がその sub-tree に対する脆弱性を報告すること。署名処理そのものは
  `symbol-crypto-wasm-node`（WebAssembly 不可の環境では tweetnacl フォールバック）です

---

## テスト

```bash
npm test          # vitest、176 tests
npm run typecheck # src / test / scripts に対する tsc --noEmit
npm run build     # dist/esm + dist/cjs + dist/types
npm run verify:all
```

テストの対象:

- Canonical Binary をテスト側で **手組み** して Serializer と突き合わせる
  （offset や endianness のバグが自己証明にならないようにするため）
- 全 Vector の round-trip 一致
- 凍結された Test Vector の再現（hex、hash、signature、file）
- **Payload の全バイトに対する 1 ビット反転**。そのすべてが無効になること
- magic、version、各フィールド（両方の host・`p2pPort`・`apiPort`・`apiScheme` を含む）、
  hash、signature、JSON メタデータ単独、切断した Payload、末尾にデータを追加した
  Payload の改変
- 受理すべき host の形（IPv4、FQDN、ブラケットなし IPv6、zone id 付き IPv6、
  非 ASCII、punycode）と、拒否すべき host（port 付き、ブラケット付き、空、超過長）
- Port の境界値。port 0 を拒否することを含む
- `apiScheme` の大文字小文字、拒否すべき scheme 全般、バイナリ上の未知 scheme code
- Symbol および RFC 8032 の鍵導出 Vector
- `symbol-sdk` を直接使用した相互互換性（[Crypto について](#crypto-について)参照）

### Test Vector

[`test/vectors/beacon-v1.json`](test/vectors/beacon-v1.json) には 7 つの固定ケース
が含まれます。FQDN host、IPv4、ブラケットなし IPv6、uint64 と Port の境界値、
マルチバイト host、https API、そして P2P と REST を別ホストに分けた構成です。
各ケースは期待値として `payloadHex`、`payloadHash`、`signature`、Beacon File を
持ちます。これは実装間の契約です。BNL と BEYOND はこれを完全に再現できなければ
なりません。

Vector は **凍結** されています。`npm run vectors:generate` は意図的なプロトコル
変更のためだけに存在します。失敗するテストを通すために実行してはいけません。

このファイル内の秘密鍵は公開されたテスト鍵です。実運用には絶対に使用しないで
ください。

---

## サンプル

```bash
npm run example:create   # Beacon を生成し Beacon File を出力する
npm run example:verify   # Beacon File をオフライン検証し、続けて改竄版を検証する
```

---

## BNL との将来的な関係

BNL は Beacon の **生成側** です。接続ポイント:

1. 自ノードから `generationHash`、`height`、`blockHash`、`blockTimestamp` を取得
   （`/chain/info`、`/blocks/{height}`、`/node/info`）し、`p2pHost`・`apiHost`・`p2pPort`・
   `apiPort`・`apiScheme` をノード設定から読み取る。これは BNL 側のアダプタの
   担当であり、この SDK は行いません。
2. ノードの Transport Key を `BeaconSigner` でラップする。symbol-bootstrap が
   `addresses.yml` に書き出す 32 byte の鍵（HEX 文字列でも生バイトでも可）を
   `createPrivateKeySigner` に渡すか、BNL の鍵ストアを背後に持つ独自実装を用意する。
   SDK は鍵を永続化もログ出力もしません。
3. `createBeaconPackage(payload, signer)` を呼び、`encodeBeaconFileJson` で出力する。

このリポジトリは BNL について何も知りませんし、BNL へコードをコピーする必要も
ありません。ビルド済みパッケージに依存してください。

## BEYOND との将来的な関係

BEYOND は Beacon の **検証側** です。接続ポイント:

1. オフライン判定には `validateBeaconFile(json)` を使用し、4 つのフラグと `errors`
   配列の code をそのまま UI に描画する。
2. 有効と判定された後に `decodeBeaconFile(json)` で信頼できる Payload を取得する。
3. オンライン検証はオフライン結果の上に積む BEYOND 側のアダプタで行う。
   `p2pHost:p2pPort` に対して Transport Node Identity を確認し、
   `beaconApiUrl(payload)` の REST API から
   `generationHash`・`height`・`blockHash`・`blockTimestamp` を取得
   して照合する、という流れです。この SDK の API はその下層となるよう設計されており、
   照合用に decode 済み Payload を返すだけで、自身では I/O を一切行いません。
   想定フローは Protocol 仕様書の 12.1 節に図示しています。

## スコープ外

BNL / BEYOND への統合、UI、Electron、Node discovery、Beacon の自動発信、Daily
Anchor、Blockchain transaction、Metadata transaction、REST API、Database、Beacon
Explorer、IP 検証、到達性検証は含みません。
