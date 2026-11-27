# Native spot execution fixture (private regtest only)

A second patch layers onto the ordered-transcript gate. It uses exactly the v1
compact JSON **Ed25519-signed QCSO** envelope on a deliberately narrow
descriptor: a fixed synthetic market G/BTC, two publicly known test keys,
no fees, 9 base lots and 999 quote units per account. It is not intended for
additional assets, real wallets, or public consensus. Ed25519 uses OpenSSL
3's EVP, not new or translated crypto.

This fixture goes beyond admission: it independently computes permissible
order execution and checks its **new QCSM v1 state root**. The old QCSC
application commitment hashed the wider SQLite history and is deliberately
not accepted in this fixture mode. Neither the existing UI relay's QCSC
assembler nor its sidecar projection is a native fixture client. Do not call
this a production migration, status-API release or generalized market engine.

## Versioned execution

- Build opt-in `ENABLE_ASTRA_NATIVE_MATCH=ON`, default OFF. Runtime opt-in
  `-astramatch=HEIGHT:ANCHOR`, regtest only, off when omitted. Cannot
  coexist with `-astraspot`. Do not point this fixture at any existing node.
- The state descriptor hashes the actual native genesis, pinned
  height-minus-one anchor, two fixture keys, assets and opening synthetic
  balances using the existing v1 domain format. Orders have signed domain,
  expiry height, operation, account and consecutive nonce. Nonces are read
  from the active branch; malformed/auth-invalid/out-of-scope commands are
  block-invalid. Deterministic book/collateral rejections consume the
  authenticated nonce but do not enter the order book.
- Allowed: place (GTC, IOC, FOK and GTC post-only), partial fills, exact-limit
  integer check, equal-price native inclusion priority, maker-price
  execution, cancel-incoming self-trade prevention, client-ID reuse
  protection, and single cancel. No amend, mass cancellation,
  offchain-style clock/dead-man, credit, settlement, fee, withdrawal,
  minting, margin, or derivatives. Neither side can spend pending proceeds.
- Tagged outputs must sit in the regtest window from `HEIGHT` to
  `HEIGHT+7`. Any later tagged fixture block fails; ordinary Bitcoin
  blocks continue. The bound is 16 commands/block, 128 commands/epoch;
  price <= 1,000,000 and lots <= 64. The node replays at most seven prior
  native blocks **of the candidate's ancestry** from disk before checking the
  new tagged block. It uses no API gateway, sidecar process/shared DB,
  external prices, clock, or wallet code. The root binds nonce, book,
  reserves, pending inventory and fill tuples. It is a different hash from
  the original Python Engine's persistence hash. The independent test
  program derives the same expected projection from the earlier Engine.
- Tagged outputs must have a single trailing QCSM commitment in native tx/vout
  order. QCSM uses the transcript marker field layout and transaction root,
  but uses the versioned native synthetic state root (SHA-256 tag
  `QWEN/SPOT/NATIVE-FIXTURE/STATE/V1` + a zero byte + normalized projection).
  The marker's textual application parent is checked for shape, not used
  in fork choice: native fork history is the actual block predecessor
  and pinned ancestor.
- Fresh private datadirs only. No implementation of historical migration,
  permanent UTXO/undo accounting, long history or permanent activation.
  Competing proposers can choose order and inclusion. Native root accepted
  on a live active tip is still reversible on reorg.

## Reproduce

Use the pinned upstream checkout and prerequisites described in
`../README.md`. Apply the transcript patch first, followed by:

```sh
git -C "$INQ" apply --check "$PWD/native_spot/match/v29.4-inq-regtest-match-fixture.patch"
git -C "$INQ" apply "$PWD/native_spot/match/v29.4-inq-regtest-match-fixture.patch"
python -m native_spot.match.differential --source "$INQ"

cmake -S "$INQ" -B "$INQ/build-native" -DENABLE_ASTRA_NATIVE_MATCH=ON
cmake --build "$INQ/build-native" --target bitcoind bitcoin-cli -j4
python -m native_spot.match.regtest --bitcoin-bin "$INQ/build-native/bin"
```

The CMake change requires OpenSSL 3 development headers and Crypto library
only in the opt-in build; with a custom depends toolchain they may need
`OPENSSL_INCLUDE_DIR` and `OPENSSL_CRYPTO_LIBRARY` set to explicit host
paths for a same-architecture private test. This is not a reproducible
cross-platform or release prescription. The linked runtime fixture uses
two disconnected regtest nodes with wallet code disabled at launch, and
constructs temporary test carriers from OP_TRUE script outputs itself.

`replay-inquisition.json` and `replay-qwencoin.json` record the independent
compiled C++ differential test: 16 positive histories (including randomized
deterministic histories) and 11 negative cases under each SHA backend.
`native-node-result.json` records the actually linked Inquisition daemon
test. Native ConnectBlock accepted the canonical three-lot execution at
100 (the root was computed independently from the Python book), rejected
wrong root, bad Ed25519 signature, ancestral nonce replay and legacy marker,
and accepted a same-height replacement after reorg with no fill, then a
signed cancellation. A native peer with the runtime switch omitted was
the test block producer. The switch is refused outside regtest. The
Qwencoin overlay patch applies and its SHA backend matches the differential
cases; a linked Qwencoin daemon's end-to-end match run is not claimed.

## Before any real exchange

Replace fixed keys and opening inventory with a reviewed consensus registry
and funded/provable balances, design persistent branch undo and resource
metering, unify the wire/client format, port all remaining operation semantics,
define miner inclusion/fee and risk rules, fuzz signature/codec/rollback
behavior across supported independent builds and ship audit-grade vectors.
Separately implement custody or exit paths, cross-chain verified settlement,
margin, liquidation and regulatory review as applicable. No synthetic
pending claim in these tests is real settlement.
