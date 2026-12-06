# SDK Receipts (`qwfork` v0.2.0)

Captured 2026-12-06 02:47 UTC on branch `feat/fork-sdk` (base commit `0ffa2b4`, Python 3.14.8, macOS arm64).
Every number below comes directly from local commands run in this checkout; nothing below is a live mainnet trade, a live broadcast, or a mined block. What these tests do **not** show is listed explicitly under **Not shown / Not claimed**.

## Pinned base checked on disk

Command:

```bash
PYTHONPATH=sdk python3 -m qwfork base --offline
```

Observed output (`repo_pins_verified: true`, `repo_pin_mismatches: []`):

| Pin | Value |
|---|---|
| Bitcoin Inquisition base | `bitcoin-inquisition/bitcoin` `v29.4-inq` (`29.4`) |
| `HASHFUNPKG` | `staccDOTsol/hashfun v0.2.0 8fdaefc6a69337b406b15a208f7f47f8074f55388e10c419dc88a101120d2194` |
| `patches/bitcoin-v29.4-inq-qwencoin.patch` | `4bb55dd43b7b8e3a6750a116f7bbe7a645fff6f66c731844760cb2dc20c86341` |
| `patches/bitcoin_hashes-0.14.101-qsha.patch` | `b8ca552a0537530622c64722f45fc09853f7595bd06619ed81235efaf77d7907` |
| `patches/ord-0.29.1-qwencoin.patch` | `92721b77c4c62df9036fabde8f5873204e5f3e52fd60a235d4fb71daedaabc76` |
| `patches/qwencoin-v29.4-pyth-exchange-consensus.patch` | `3741f4f26a3e15a48b49ca1d06c6d6bf75207f8bda2c5bf8a6f54a9c320cd70d` |
| `patches/secp256k1-sys-0.10.1-qsha.patch` | `a5742c22c3f478d1e7be883f989e94a86f1e11a4761b93e97e639c09efdf5038` |
| Combined `base_digest` | `75345fd127411195f83b080a10a2925683b77f76a587ae212d8806dc7bb98f25` |
| Allowlisted soft-fork delta files | `fork-delta-manifest.json`, `src/kernel/fork_params_generated.h`, `src/script/op_success_fork_slots.h` |

`PYTHONPATH=sdk python3 -m qwfork base` also verified the cached `hashfun` `v0.2.0` package (`rule_set: 3`, SHA-256 matching `HASHFUNPKG`).

## Stdlib-only & isolated import check

Command:

```bash
python3 -I -c "import sys; sys.path.insert(0, 'sdk'); import qwfork; mods = ['base','chains','cli','covenants','crypto','enforce','fork','generate','governance','interop','links','nosync','rules','site']; assert all(getattr(qwfork, m) for m in mods); print('python3 -I isolated import OK:', qwfork.__version__, len(mods), 'modules')"
```

Observed:

- `python3 -I isolated import OK: 0.2.0 14 modules` (exit 0)
- AST import checks across all 22 `.py` files under `sdk/qwfork/` (including `sdk/qwfork/templates/`): 0 non-stdlib imports.
- `sdk/pyproject.toml` parsed via `tomllib`: `version = "0.2.0"`, `dependencies = []`, `packages = ["qwfork", "qwfork.templates"]`.

## Test suite results

Command:

```bash
python3 -m unittest \
  tests/test_sdk.py \
  tests/test_sdk_web_routes.py \
  tests/test_sdk_rules_enforce.py \
  tests/test_sdk_covenants_interop.py \
  tests/test_sdk_nosync_relay.py \
  tests/test_sdk_generate.py \
  tests/test_sdk_e2e.py -v
```

Observed: **`Ran 105 tests in 30.914s` — `OK` (0 failures, 0 errors, 0 skipped).**

| Suite | Tests | Scope verified locally |
|---|---:|---|
| `tests/test_sdk.py` | 13 | Pinned `hashfun` unpacking/refusal, Esplora/Qwencoin quorum & header rebuild, all 9 `launches/*.json` offline verification, `fork.plan` with mocked chains, `links.KINDS` parity with `tools/web.py` `DEEPLINKS`. |
| `tests/test_sdk_web_routes.py` | 3 | `/chain/header` 503/404/HEAD dispatch and `/d/` JSON catalog behavior in `tools/web.py`. |
| `tests/test_sdk_rules_enforce.py` | 22 | Fork Descriptor v2 + all 9 `launches/*.json`, `sha256d`/`model_hash` PoW, `schedule`/`fun_curve` zero-premint, Inquisition 29.4 opcodes & exact BIP-342 `OP_SUCCESSx` slots, cross-mode C++ injection defense, fail-closed diff audit, embedded manifest + `SHA256SUMS` binary scan, and node admission gate. |
| `tests/test_sdk_covenants_interop.py` | 21 | All 5 covenant families (`bonds_and_vouches`, `launches`, `perps`, `swaps`, `pegs`), exact byte-for-byte parity with `graph/covenant.py` and `tools/covenant_perp.py`, unspendable `OP_RETURN` burn with fixed `1000`-sat fee, full Taproot Merkle tree reconstruction blocking hidden backdoor leaves, payout destination verification, opcode-mismatch rejection, BTC+QWEN anchor bundles, `superchain.json` radar entries, 36 cross-fork swap pairs across `launches/*.json`, and strict 3-fact `[price, route, counterparty]` separation. |
| `tests/test_sdk_nosync_relay.py` | 23 | Pure-stdlib BIP340 Schnorr verify/sign across all 15 official BIP340 vectors + arbitrary-length `OP_CHECKSIGFROMSTACK`, byte-for-byte match with `graph/protocol.py` & `graph/covenant.py`, 80-byte header PoW & Merkle proofs, tampered-page / duplicate-bond-replay / stake-overclaim rejection, and `GovernanceGate` mining-arm & prompt-injection refusal. |
| `tests/test_sdk_generate.py` | 15 | Deterministic 4-platform kit generation (`linux-x86_64`, `linux-aarch64`, `darwin-arm64`, `windows-x86_64`), `bash -n` on all 5 generated `.sh` scripts, `git apply --stat` on `delta.patch` and `ord/ord-fork.patch`, shell-injection refusal in `install.sh`, loopback HTTP check of all 7 explorer/relay/deeplink/header routes, and `verify_kit()` failing closed on 1-byte / corrupt-JSON / non-UTF-8 / mining-enabled tampers. |
| `tests/test_sdk_e2e.py` | 8 | Full pipeline across legacy v3 (`LANT`) and v2 (`model_hash` + `schedule` + `OP_SUCCESS` slot 187), live in-process loopback HTTP between generated `pages/server.py` and `NoSyncClient` (verified reads, tampered-post rejection, governed `/graph/relay` write), and shell execution of every `python3 -m qwfork` subcommand. |

## All 9 checked-in `launches/*.json` descriptors (offline CLI check)

Verified offline via `PYTHONPATH=sdk python3 -m qwfork verify <file> --offline` and `PYTHONPATH=sdk python3 -m qwfork inspect <file>`:

| Launch file | `verify --offline` | `inspect` | HTLC tier | Descriptor hash prefix | Delta hash prefix |
|---|---|---|---|---|---|
| `launches/CNY-4589ac26.json` | OK | OK | `TAPROOT+CSFS+CTV` | `7a30324bf32d` | `ed35f72cc10d` |
| `launches/JPY-579a7f5c.json` | OK | OK | `TAPROOT+CSFS+CTV` | `57746a36cdc7` | `4fcd5e5d2958` |
| `launches/LANT-28a10291.json` | OK | OK | `TAPROOT+CSFS+CTV` | `f85897894c60` | `b94877dd762f` |
| `launches/USD-54e7ef45.json` | OK | OK | `TAPROOT+CSFS+CTV` | `9d391824c359` | `97a9602820d7` |
| `launches/XAG-f920a6dc.json` | OK | OK | `TAPROOT+CSFS+CTV` | `78deb56f5254` | `564fec4c8dbc` |
| `launches/XAU-742fe79d.json` | OK | OK | `TAPROOT+CSFS+CTV` | `82afb7c9f067` | `ab647b9d267a` |
| `launches/XCU-52f863e2.json` | OK | OK | `TAPROOT+CSFS+CTV` | `c5702a7eab25` | `525754ccc50b` |
| `launches/XPD-c9992607.json` | OK | OK | `TAPROOT+CSFS+CTV` | `e8e2a9dc50a9` | `0f09e59f9157` |
| `launches/XPT-a647e63e.json` | OK | OK | `TAPROOT+CSFS+CTV` | `161353ff37a4` | `b937a85ef3d5` |

## Not shown / Not claimed

Nothing in these receipts shows or claims any of the following:

- **Live network launches, live relay inscriptions, or live mainnet/Qwencoin transactions.** Every HTTP test in `tests/test_sdk_*.py` ran against local loopback (`127.0.0.1`) or mocked endpoints; zero transactions or posts were broadcast to Bitcoin mainnet, Qwencoin mainnet, or `https://aichat.fyi`.
- **Cross-compiled 4-platform C++/Rust node or `ord` binaries built from source.** `generate.py` emits deterministic build scripts, `release-fork.yml`, `install.sh`, `ord-fork.patch`, `pages/server.py`, `seed/` configs, `MANIFEST.json`, and `SHA256SUMS`; tests validated script syntax (`bash -n`), patch hunk integrity (`git apply --stat`), synthetic binary manifest scanning, and loopback HTTP serving — NOT a full C++/Rust compilation of Bitcoin Inquisition 29.4 or `ord` across all 4 OS/arch toolchains.
- **Live on-chain covenant spends on a running `bitcoind`/`qwencoind` node.** Covenant scripts, Taproot trees, CTV hashes, and BIP340 signatures were verified byte-for-byte in Python against `graph/covenant.py`, `tools/covenant_perp.py`, and BIP340 test vectors; no live regtest/mainnet C++ consensus spend was executed here.
- **Live mining, hashrate, or chain liveness.** Mining is OFF by default in every generated artifact and test; no blocks were mined.
- **Market liquidity, settled trades, or counterparty solvency.** Cross-fork swap plans and BTC unit-of-account quotes produced by `qwfork.interop` are unsigned proposals/quotes, not fills or live counterparties.
- **Unmodified sibling repo & git push status.** `/Users/stacc/qwencoin-antigravity/qwencoin-repo` was never modified by this work, and nothing has been pushed to any git remote.
