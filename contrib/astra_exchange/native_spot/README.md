# Native ordered-transcript gate, private regtest only

This patch adds **native admission for the ordered QCSO/QCSC transcript only**.
It applies to Bitcoin Inquisition `v29.4-inq` commit
`3db09a1b5821b049af295091055c39e0f80846c7` and also after the pinned Qwencoin
overlay from Hugging Face source revision `33f3f426b4` (verify against the exact
reviewed overlay bytes, not a moving branch). Stock Bitcoin Core/stock
Inquisition do not enforce this patch. The existing Python application state
machine remains necessary for matching; this is not a public activation,
production node replacement, or real-order venue.

The default is off. `-astraspot=HEIGHT:DOMAIN` is accepted only on regtest;
it selects a positive activation height and a 64-character lowercase hex
domain from the fixture's exact policy. Run only on fresh, disposable private
datadirs with peers disconnected. Do not alter this flag in an existing
datadir: cached chainstate is not an activation migration, and a protocol
deployment needs explicit versioning and replay/upgrade tooling.

## What is native

`Chainstate::ConnectBlock`, before updating UTXO state, walks native
transactions and outputs in their committed order. Starting at the opt-in
height it:

- Accepts ordinary blocks without tagged outputs.
- Recognizes one zero-value, minimally pushed `OP_RETURN` record per tagged
  output, in a non-coinbase transaction. `QCSO\x01` holds exact envelope
  bytes. `QCSC\x01` holds one trailing marker. Rejects a marker with the
  wrong height, native parent, domain, ordered-envelope digest, or grammar.
  Rejects missing, duplicate, misplaced, malformed, or oversized records.
- Computes SHA-256 over `QWEN/SPOT/ORDER-LIST/V1`, a zero byte and the
  ordered JSON list assembled from the exact envelope bytes, matching the
  application prototype's commitment. The upstream SHA implementation is
  used in the base build; Qwencoin's SHA routing is preserved after overlay.
- Has limits on tagged byte lengths and count and uses incremental hashing.
  It does not spawn a subprocess or call an RPC, public feed or web service.
  Native failure reason: `bad-astra-spot-transcript`.

The marker's application parent and state root receive **shape checks only**.
This stateless rule does **not** authenticate Ed25519 transaction intents,
validate general canonical order JSON, track per-account nonces,
apply reserves or match orders, verify balances or margin, or settle anything.
It does not promise fair sequencing or stop a proposer choosing an alternate
order and committing to it. Native validity therefore still does not imply
a valid match or state root. One deliberately partial test demonstrates the
scope: correct transcript plus a wrong, well-formed application state root
passes this native transcript rule and fails the separate app verifier.

## Reproduce

In a fresh private checkout with a pinned base, apply the patch **after**
any verified Qwencoin overlay. On the Qwencoin path also copy the overlay's
`exec/qsha.c` as `src/crypto/qsha.cpp`, copy `qsha.h` and
`qsha_circuit.h`, copy `qwork.c` as `src/crypto/qwork.cpp` and its
header, per that overlay's documented build. None of these are necessary
for the unmodified Inquisition hash path.

```sh
# INQ is a clean, isolated checkout at 3db09a1b5821b049af295091055c39e0f80846c7.
PATCH="$PWD/native_spot/v29.4-inq-regtest-transcript.patch"
git -C "$INQ" apply --check "$PATCH"
git -C "$INQ" apply "$PATCH"
python -m native_spot.harness --source "$INQ"

make -C "$INQ/depends" -j4 NO_QT=1 NO_QR=1 NO_ZMQ=1 NO_BDB=1 NO_USDT=1
TC="$(find "$INQ/depends" -name toolchain.cmake | head -1)"
cmake -S "$INQ" -B "$INQ/build-native" -G Ninja --toolchain "$TC" \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_GUI=OFF -DBUILD_TESTS=OFF \
  -DBUILD_BENCH=OFF -DBUILD_FUZZ_BINARY=OFF -DWITH_ZMQ=OFF \
  -DENABLE_WALLET=ON -DBUILD_TX=OFF -DBUILD_UTIL=OFF -DBUILD_WALLET_TOOL=OFF
cmake --build "$INQ/build-native" --target bitcoind bitcoin-cli -j4
python -m native_spot.regtest --bitcoin-bin "$INQ/build-native/bin"
```

If the overlay renames output files to `qwencoind` and `qwencoin-cli`,
present private symlink aliases named `bitcoind` and `bitcoin-cli` in a
temporary directory for the fixture; don't replace installed binaries.
The C++ harness links the exact rule and checkout's configured SHA path,
covers 19 cases, and is not the native-node acceptance test. The separate
`regtest` harness checks the actual native RPC accepts a correctly committed
carrier, rejects reorder and omission on the opt-in node while a default
node permits it, and disallows the flag outside regtest. Fixtures use
explicit test block construction, not normal non-standard carrier relay.

## Recorded results

- `harness-result.json` and `harness-qwencoin-result.json`: the exact rule
  passed 19 vectors under both Inquisition SHA and the pinned Qwencoin executor.
- `native-node-result.json`: built patched Inquisition daemon and ran the
  two-node native fixture. Deliberately reordered and uncommitted carrier
  blocks were rejected in the opt-in node itself; good and ordinary blocks
  were accepted. The switch was refused outside regtest.
- `overlay-compile-result.json`: the patch layered cleanly and compiled the
  native validator and chain-parameter objects with the pinned Qwencoin
  overlay. A linked Qwencoin daemon's end-to-end run is not claimed.

## Exact remaining activation work

A complete match rule requires a fixed consensus registry and canonical
wire, a reviewed native signature implementation preserving the current
scheme (or an explicit signed format version change), deterministic price/lot
execution and nonce/reserve transitions, a branch-aware native state/undo
store, resource ceilings and cross-implementation replay vectors. Native
validation must enforce the resulting transition root, not trust what a
marker claims. Separately specify mempool acceptance/block construction,
funding, custody and settlement proofs without an external operator
authorizing final balances. No live node, peer network or production build
should use this intermediate policy.
