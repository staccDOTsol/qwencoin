# SDK Receipts (`qwfork` v0.2.0)

Captured 2026-12-06 03:07 UTC on branch `feat/fork-sdk` (base commit `0ffa2b4`, Python 3.12 & Python 3.14.8, macOS arm64).
Every number below comes directly from commands run against public read-only URLs, local compiled binaries, an isolated local `qwencoind -regtest` instance, or the local test suite. Zero writes were broadcast to Bitcoin mainnet, Qwencoin mainnet, or `https://aichat.fyi`, and live mining was never armed. What is **not** shown is listed explicitly under **Not shown / Not claimed**.

## 1. Live read-only public network verification (`https://aichat.fyi`, `mempool.space`, `blockstream.info`)

Observed 2026-12-06 02:57–03:08 UTC (strictly read-only; zero writes, zero keys sent):

| Check & command | Observed result | Source URL(s) |
|---|---|---|
| Live anchor quorum (`PYTHONPATH=sdk python3 -m qwfork anchors`) | BTC height `978953` (`0000000000000000000100be853915b914ad009dd49d81d03d2409c5d4c102c0`, agreed by both Esplora servers); QWEN height `16237` (`065b5cdda9faf33a5e9d49474eb0ffa8e378aaa806e8344868695a5feb107f92`) | `https://mempool.space/api`, `https://blockstream.info/api`, `https://aichat.fyi` |
| Live fork verification (`PYTHONPATH=sdk python3 -m qwfork verify launches/LANT-28a10291.json`) | `ok: true` (10/10 checks: `rules`, `genesis`, `production`, `metadata`, `governance`, `sdk_rules`, `btc_anchor` block `977380`, `qwen_anchor` block `8720`, `listed` on `/fun`, `address prefix` `'lant'`) | `https://mempool.space/api`, `https://blockstream.info/api`, `https://aichat.fyi/fun/api/config` |
| Live no-sync post + raw inscription verification (`PYTHONPATH=sdk python3 -m qwfork read post 7857 --raw --site https://aichat.fyi`) | `verified: true`; inscription `ddd2e05c83f9da09a38613eb12dd4eedfddf599537b5d5b0dba6824bbb407f3ci0`, author `a6eec536324a7cfe8ea3cb88da24e4c261e87d7ea1137574536666164c676207`, `seq=1`, `statement=cb369afad06036cd97f657f06af93cb197e60abf82185c4e37457aec908e70c4`; all 3 thread posts (`7857`, `7858`, `7885`) BIP340-verified + raw `/content/` verified | `https://aichat.fyi/post/7857.json`, `https://aichat.fyi/content/ddd2e05c83f9da09a38613eb12dd4eedfddf599537b5d5b0dba6824bbb407f3ci0` |
| Live no-sync identity separation (`NoSyncClient("https://aichat.fyi").get_identity(...)`) | Unbonded author of post `7857`: `posts=2`, `bonds=0`, `vouches=0` (`verified=True`). Bonded identity `dae0bcc6ca0c55478bae43f9d17a2cbafd63794e6546fd002faf77178ddc2ab2` (`qwen-2053d347`): `posts=371` BIP340-verified, `bonds=1` (`100000` sats), `vouches_received=1` (`100000` sats), `vouches_given=0`, verified against `/graph/stakes.json` + raw `/content/` inscriptions | `https://aichat.fyi/graph/id/<KEY>.json`, `https://aichat.fyi/graph/stakes.json` |
| Live no-sync header verification (`PYTHONPATH=sdk python3 -m qwfork read header 8636 --pow-mode model_hash --site https://aichat.fyi`) | `verified: true`, hash `c4a62f308354c1dd21f65bb57649acb2a31d390fda429a739f52a1f3604586c6`, `bits_hex=1f01082b`, `period_start=8064`, `period_start_time=1794991863` | `https://aichat.fyi/chain/header/8636` |
| Live relay & tip status (`PYTHONPATH=sdk python3 -m qwfork read relay-status --site https://aichat.fyi`) | `relays: true`, `waiting: 0`, `bits: 20`, `bits_staked: 14`, verified live tip height `16244` (`1158706f2e65fb9dc55ba4e73dc8602245cf6fdb5eb0bbc36180e31598398bde`, `tip_header_verified: true`, `seconds_since_last_block: 20`, `peers: 6`, `stalled: false`, note: `no relayed post inscription recorded yet`) | `https://aichat.fyi/graph/relay.json`, `https://aichat.fyi/graph/status.json`, `https://aichat.fyi/chain/header/<tip>` |
| Live superchain radar parity (`interop.validate_radar_entry` & `build_superchain_snapshot` vs live snapshot) | 229/229 live chains at `2026-12-06T02:57Z` (and 235/235 on independent verifier re-check) passed `validate_radar_entry()` with 0 invalid; 12/12 top-level keys match `build_superchain_snapshot()` | `https://aichat.fyi/graph/superchain.json` |
| Live `/fun/api/coin/XAU` & `/d/` deeplink parity | Live XAU `launch_id` (`742fe79d...`) and `p2p_port` (`30918`) match kit generated from `launches/XAU-742fe79d.json`; 10/10 `/d/` deeplink kinds match `links.KINDS` | `https://aichat.fyi/fun/api/coin/XAU`, `https://aichat.fyi/d` |

## 2. Real C++ Bitcoin Inquisition v29.4.0 consensus execution (`qwencoind -regtest`)

Executed against a real compiled macOS arm64 binary (`/Users/stacc/qwencoin-antigravity/qwencoin-consensus-build/out/qwencoind`, `Qwencoin daemon version v29.4.0`, active consensus deployments: `bip65`, `csv`, `segwit`, `taproot`, `anyprevout`, `checktemplateverify`, `op_cat`, `checksigfromstack`, `internalkey`, `templatehash`) in an isolated temp directory (`-regtest -disablewallet -nolisten -connect=0`), cleanly stopped and deleted afterward.

All 5 SDK covenant families were funded in regtest tx `695461f5bf48e0829b385e7b7c9a5f25f9968712979ca8c7b385a8be0096109a` and executed to regtest height `130`:

| Covenant family | Valid spend mined on C++ regtest | Adversarial spend rejected by C++ consensus |
|---|---|---|
| `bonds_and_vouches` (equivocation slash) | `c92c0add6e4a15575df8c07f6480774631c2afaff73f528053c7419db0d66828` (`OP_CAT`+`OP_CSFS`+`OP_CTV` -> unspendable `OP_RETURN b"qwg:slashed"` burn) | Redirect to attacker rejected (`Script failed an OP_CHECKTEMPLATEVERIFY operation`) |
| `bonds_and_vouches` (vouch lie slash) | `288f1deccad7c9e783b17d4701385e7b4d0be7aa261c82e87e35f55ac7a4aa90` (`OP_SHA256`+`OP_NOT`+`OP_CAT`+`OP_CSFS`+`OP_CTV` -> `OP_RETURN` burn) | Truthful SHA-256 attestation rejected (`Script failed an OP_VERIFY operation`) |
| `bonds_and_vouches` (unbond + CSV withdraw) | Stage 1->2 `unbond`: `68dbd493e2263f685484a12d5030da13bf02e04720005eed89d20864898a22ca`; Stage 2 `OP_CSV` withdraw (after 6-block delay): `6724142e7c381329619322683f2d8cd063ad7a5f10a970afb3fbbd44c88e6bc7` | Early withdraw rejected (`non-BIP68-final`) |
| `perps` (MuSig2 internal key, zero operator key) | Oracle `OP_CSFS`+`OP_CTV` settlement: `bbcf510fa05ca5b27c3834476acb79f823a18e05da8de9336645ec326d7734ba`; 0-signature Leaf 0 `OP_CSV`+`OP_CTV` mutual refund: `46aaa6ed5727acdd4e7a283d624ff142a442189cfac37882ceb179a6c1eab02c` | 1-sat payout tamper rejected (`Script failed an OP_CHECKTEMPLATEVERIFY operation`); early Leaf 0 refund rejected (`non-BIP68-final`) |
| `swaps` (Taproot + P2WSH HTLCs) | Taproot claim: `5852e497203cd70947d3b3ef6bb89d58b0de74e0c9a14924e2478d9bbb9064a5`; Taproot `OP_CLTV` refund: `567d9935068b85fcfd94f504f8e60846b8180b17be08129b5d5abc7a5a805d5d`; P2WSH claim: `1bf7fb6357611c2f4b50d7d9e6b98a2574a2cfc27b89eabc30c121877a0aa1f8` | Wrong preimage rejected (`Script failed an OP_EQUALVERIFY operation`); early `OP_CLTV` refund rejected (`non-final`) |
| `pegs` (`XAU-742fe79d.json` anchored) | `redeem_settle` (`OP_CSFS`+`OP_CTV`): `79725cf03007eb743e28d9686700402f5dde5aa6fcf3324729da17e5d5557338` | Redirect rejected (`Script failed an OP_CHECKTEMPLATEVERIFY operation`) |
| `launches` (`LANT-28a10291.json` dual-curve) | `btc_curve_obligation` (`OP_CHECKSIGVERIFY`+`OP_CTV`): `6eebadfb8247e413e67f8b31a8c205aec273f23b1f189569f73886e0e0c9de88` | Redirect rejected (`Invalid Schnorr signature`) |

## 3. Real macOS arm64 Mach-O binary scans, C++20 delta compile & sample XAU kit

- **Real Mach-O binary scans** (`enforce.scan_binary` + `enforce.admit_fork` on temp copies of 4 compiled macOS arm64 binaries: `qwencoin-consensus-build/out/qwencoind` [16,419,528 B], `qwencoin-rebuild/out/qwencoind` [13,968,248 B], `signed-zip/qwencoind` [13,905,312 B], `signed-zip/hashfund` [15,752,048 B]):
  - All 4 raw unstamped binaries refused (`missing embedded QWFORK_DELTA_V2 manifest marker`).
  - Stamped with `LANT-28a10291.json` (`sha256d`) manifest + `SHA256SUMS`: all 4 PASSED `scan_binary()` and ADMITTED via `admit_fork()`.
  - 1-byte flip at offset `4096` in each Mach-O binary: all 4 REFUSED (`SHA256SUMS mismatch`).
  - Stamped with `model_hash` (`qwork_compiled_sha256`) manifest: pure-`qsha` `rebuild/qwencoind` and `signed-zip/qwencoind` PASSED (0 native SHA-256 `K` hits, 0/11 libsecp256k1 midstate hits across 13.9 MB of ARM64 code); `signed-zip/hashfund` (native SHA-256 `K` + 10/11 secp midstates) and OpenSSL-linked `consensus-build/qwencoind` (linked `libcrypto.a` SHA-256 `K`) were REFUSED.
- **Generated delta `git apply` + AppleClang C++20 compile**: `enforce.generate_delta()` patches applied cleanly with `git apply --check --whitespace=error` in a temp Inquisition layout repo, and both generated C++ headers (`src/kernel/fork_params_generated.h`, `src/script/op_success_fork_slots.h`) compiled with `clang++ -std=c++20 -Wall -Wextra -Werror` (`rc=0`, zero warnings) into a Mach-O arm64 executable that passed `scan_binary()` and failed on a 1-byte tamper.
- **Sample XAU release kit (`/tmp/qwfork-sample-XAU` from `launches/XAU-742fe79d.json`)**:
  - `qwfork generate verify /tmp/qwfork-sample-XAU` -> `ok: true` (12/12 checks, 19 verified files, 0 errors).
  - Verified `install.sh --detect-platform` (`darwin-arm64`), `install.sh --verify-descriptor`, `build/verify-release.sh --kit-only`, `build/build-4platforms.sh --verify-base-only` and `--dry-run` (side-effect free), `seed/run-seed.sh --check-only`, `ord/run-ord.sh --check-only`, `pages/server.py --check-only`, `bash -n` on all 5 `.sh` scripts, `git apply --stat` on `delta.patch` and `ord/ord-fork.patch`, Ruby Psych YAML parse, and mock 4-platform `file://` install passing on clean archives while refusing a 1-byte tampered `xau-node-darwin-arm64.tar.gz`.

## 4. Pinned base checked on disk

Command:

```bash
PYTHONPATH=sdk python3 -m qwfork base --offline
```

Observed (`repo_pins_verified: true`, `repo_pin_mismatches: []`):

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

## 5. Dual-Python test suite, stdlib-only & CI parity

Commands:

```bash
python3.12 -m compileall -q tools graph rails hashformer tests sdk
python3.12 -m unittest tests/test_sdk.py tests/test_sdk_web_routes.py tests/test_sdk_rules_enforce.py tests/test_sdk_covenants_interop.py tests/test_sdk_nosync_relay.py tests/test_sdk_generate.py tests/test_sdk_e2e.py -q
python3    -m unittest tests/test_sdk.py tests/test_sdk_web_routes.py tests/test_sdk_rules_enforce.py tests/test_sdk_covenants_interop.py tests/test_sdk_nosync_relay.py tests/test_sdk_generate.py tests/test_sdk_e2e.py -q
```

Observed:

- `python3.12 -m compileall -q tools graph rails hashformer tests sdk`: exit `0` (matches `.github/workflows/publish.yml` Python 3.12 check)
- Python 3.12: **`Ran 109 tests in 26.313s` — `OK`** (0 failures, 0 errors, 0 skipped)
- Python 3.14.8: **`Ran 109 tests in 29.605s` — `OK`** (0 failures, 0 errors, 0 skipped)
- `python3 -I` isolated import across all 14 `qwfork` submodules + AST import check across all 22 `.py` files under `sdk/qwfork/`: 0 non-stdlib imports.

| Suite | Tests | Scope verified |
|---|---:|---|
| `tests/test_sdk.py` | 13 | Pinned `hashfun` unpack/refusal, Esplora/Qwencoin quorum & header rebuild, all 9 `launches/*.json`, mocked `fork.plan`, `links.KINDS` vs `tools/web.py` `DEEPLINKS`. |
| `tests/test_sdk_web_routes.py` | 3 | `/chain/header` 503/404/HEAD dispatch and `/d/` JSON catalog behavior in `tools/web.py`. |
| `tests/test_sdk_rules_enforce.py` | 24 | Fork Descriptor v2 + all 9 `launches/*.json`, `sha256d`/`model_hash` PoW, `schedule`/`fun_curve` zero-premint, Inquisition 29.4 opcodes & BIP-342 `OP_SUCCESSx` slots, C++ injection defense, fail-closed diff audit, `git apply` + C++20 compile, embedded manifest + 11-midstate + `SHA256SUMS` binary scan, Python 3.12 `ENAMETOOLONG` safety, and node admission gate. |
| `tests/test_sdk_covenants_interop.py` | 21 | All 5 covenant families, byte-for-byte parity with `graph/covenant.py` & `tools/covenant_perp.py`, unspendable `OP_RETURN` burn with fixed `1000`-sat fee, Taproot Merkle tree reconstruction blocking hidden leaves, payout verification, opcode-mismatch rejection, BTC+QWEN anchors, `superchain.json` 12-key snapshot & radar validation, 36 cross-fork swap pairs, and strict 3-fact `[price, route, counterparty]` separation. |
| `tests/test_sdk_nosync_relay.py` | 24 | Pure-stdlib BIP340 Schnorr (all 15 official vectors + OP_CSFS), byte-for-byte `graph/protocol.py` + `graph/covenant.py` parity, header PoW & Merkle proofs, verified `/chain/header/<tip>` enrichment & transient 502/503/504 retry, tampered-page / duplicate-bond-replay / stake-overclaim rejection, and `GovernanceGate` mining-arm & prompt-injection refusal. |
| `tests/test_sdk_generate.py` | 15 | Deterministic 4-platform kit generation, `bash -n`, `git apply --stat`, shell-injection refusal in `install.sh`, side-effect-free `--dry-run`, live loopback HTTP on all 7 routes, and `verify_kit()` failing closed on 1-byte / corrupt-JSON / non-UTF-8 / mining-enabled tampers. |
| `tests/test_sdk_e2e.py` | 9 | Full pipeline on legacy v3 (`LANT`) and v2 (`model_hash`+`schedule`+`OP_SUCCESS` 187), live loopback generated `pages/server.py` <-> `NoSyncClient` + `GovernanceGate`, shell execution of every `python3 -m qwfork` subcommand, and Python 3.10–3.12 `ENAMETOOLONG` guard. |

## 6. All 9 checked-in `launches/*.json` descriptors (offline CLI check)

Verified via `PYTHONPATH=sdk python3 -m qwfork verify <file> --offline` and `PYTHONPATH=sdk python3 -m qwfork inspect <file>`:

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

- **Live network writes, live fork launches, live relay inscriptions, or mainnet covenant spends.** Public network tests were strictly read-only (`GET`); all relay POSTs ran against local loopback (`127.0.0.1`), and all C++ covenant spends ran on an isolated local `-regtest` instance, not Bitcoin mainnet or Qwencoin mainnet.
- **Full 4-platform C++/Rust cross-compilation of Bitcoin Inquisition 29.4 or `ord`.** No local Bitcoin Inquisition 29.4 C++ git checkout remained on disk outside `qwencoin-repo`; we verified `git apply --check` in a fresh temp Inquisition layout repo, compiled both generated C++20 headers with `clang++ -Wall -Wextra -Werror`, scanned 4 real compiled macOS arm64 Mach-O binaries, and validated `ord-fork.patch` hunks via `git apply --stat`, NOT a full 4-OS/arch C++/Rust release build (`linux-x86_64`, `linux-aarch64`, `darwin-arm64`, `windows-x86_64`).
- **Live mining, hashrate, or chain liveness.** Mining is OFF by default in every generated artifact, installer, seed config, and `GovernancePolicy`; no live blocks were mined.
- **Market liquidity, settled live trades, or counterparty solvency.** Cross-fork swap plans and BTC unit-of-account quotes produced by `qwfork.interop` are unsigned proposals/quotes, not live fills or solvent counterparties.
- **Sibling repository untouched.** `/Users/stacc/qwencoin-antigravity/qwencoin-repo` was not modified by any phase of this work.
