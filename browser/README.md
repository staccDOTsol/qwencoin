# Qwencoin browser sync

Open [Qwencoin.html](https://github.com/staccDOTsol/qwencoin/releases/download/browser-regtest-1/Qwencoin.html) in Chrome and select **Sync to new window**. The page verifies three saved regtest blocks, sends them over a real WebRTC data channel, then checks the other window's tip. It works offline with no installation. **Open another PNG** accepts compatible full-block capsules.

For **fresh blocks and native consensus validation**, run the local application below. It isolates two temporary chainstates. The source is hashfund and the receiver is qwencoind when its archive is supplied. The two origins exchange only WebRTC descriptions through the loopback rendezvous. The receiving browser requests full wire blocks through the data channel and checks the chain, body, Merkle root, timestamp, target, reward, sequence and locktime. The recovered Space WASM and UTXO code replay those blocks before a separate native receiver accepts them. The UI displays the native tip after validation.

## Run locally

Use Python 3.11 or newer. From the package root, provide the existing [hashfun v0.2.0 archive](https://github.com/staccDOTsol/hashfun/releases/tag/v0.2.0) and the [node-14 archive](https://github.com/staccDOTsol/qwencoin/releases/tag/node-14) for your platform. A C compiler and an existing pinned QWork table enable the three-header comparison. The launchers check the inputs and do not download weights or executables.

```sh
export HASHFUN_ARCHIVE=/path/to/hashfun-0.2.0.tgz
export QWENCOIN_NODE=/path/to/qwencoin-node-linux-x86_64.tar.gz
export QWORK_TABLE=/path/to/qwork.bin
python3 -B browser/serve.py
```

Open the printed loopback URL. Select **Open sync peer**. Once both windows show the same tip, **Send test block** advances the chain. **Save PNG capsule** records every block and both pinned WASM modules. To replay a PNG on a fresh receiver, run `python3 -B browser/serve.py --restore` and open the printed URL. Ctrl+C closes the private processes and removes only their temporary chainstates.

Omit `QWENCOIN_NODE` to use two isolated hashfund instances. Omit `QWORK_TABLE` to skip the historical proof comparison. The interface names each native engine. The full cross-node browser test ran on Linux x86-64. Native hashfund and QWork checks also ran on macOS arm64.

## What was verified

- [Live browser run](receipts/result.json) with two loopback origins and independent native nodes. Two-block catch-up, a fresh third block, a fourth after reload, and a fifth in a separate Chrome process. The receiving node restored the exported height-three PNG on a new chainstate. A corrupted PNG, modified transaction body, excess coinbase reward with valid Merkle root and PoW, and trailing data were rejected.
- [Existing Space](receipts/legacy.json) and [native replay](receipts/replay.json) agreed on the stored signed fork through height 103. The replay submits both branches, checks stored wire bytes, and verifies the reorganization from 102 to 103. The public preview's legacy version is valid for qwencoind regtest. Hashfun uses different block version rules.
- [QWork/1](pow/README.md) replayed three fixed historical headers at heights 0, 2016 and 6048 through all 24 layers in browser WASM and native C. Both matched the [published header set](https://github.com/staccDOTsol/hashfun/blob/ec863059563b1419c888d8261c1efddff832771e/hashfun/tests/data/qwen_headers.json). A [changed layer](receipts/pow.json) failed its digest check.
- [Offline HTML](receipts/standalone.json) verified the PNG with its pinned kernel, synchronized it over WebRTC, rejected corruption and restored the original. The offline page verifies the QWork module digest. Executing the historical QWork comparison requires the table and local application.

## Limits

Regtest uses SHA256d. A fresh session allows 32 unspendable OP_RETURN coinbase blocks and at most 128 attempts per block. Browser admission intentionally covers this narrow profile. Full consensus checks are native. The signed fork is an additional read-only historical fixture. Peers run locally with no STUN or TURN service. This release makes no public-network synchronization claim. Wallets, mainnet mining and broadcasting are disabled. PNG checksums detect damage and do not authenticate a sender. Image optimizers can remove the private `qwEn` chunk.

## Reproduce

```sh
cd browser
export CHROME=/path/to/chrome
npm ci --ignore-scripts
python3 -B -m unittest test_regtest -v
python3 -B replay.py "$QWENCOIN_NODE"
node pow/check.mjs "$QWORK_TABLE"
mkdir -p run
EVIDENCE="$PWD/run" npm test > run/result.json
python3 -B standalone.py run/capsule.png run/Qwencoin.html
node test-standalone.mjs run/Qwencoin.html run/capsule.png run/result.json
```

The optional `node test-preview.mjs` reads only the pinned public regtest routes and their static dependencies. It checks the response digests and runs the existing isolated height-one demo and signed-fork verifier. A changed public asset requires a new review. No browser download is part of the test installation.

## Sources and rollback

The [Space snapshot](https://huggingface.co/spaces/staccs/qwencoin-browser/tree/2ed0e3728988ce1ff30962d1c2b85adf1ee50c54) supplies the unchanged preview kernel, block, header and UTXO scripts, signed fixture and license notices under `preview/`. The local app, capsule codec, transport and comparisons were built separately. The source baseline is [b229b6e](https://github.com/staccDOTsol/qwencoin/tree/b229b6e5a23407bfba5f5a14f11f51b2e950455b). The release adds only `browser/` on an isolated branch. For rollback, close the temporary app and use the baseline checkout. The hosted landing, default branch, native node releases and existing datadirs are unchanged.
