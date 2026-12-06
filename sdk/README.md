# qwfork — Qwencoin Fork SDK

Ship a Bitcoin fork for a purpose, a la Qwencoin, without changing the base or syncing a node first.

Python 3.10+, standard library only (`dependencies = []`).

```bash
pip install "git+https://github.com/staccDOTsol/qwencoin#subdirectory=sdk"
# or directly from a checkout:
PYTHONPATH=sdk python3 -m qwfork --help
```

## Quick start

```bash
# 1. Inspect the pinned base (Bitcoin Inquisition v29.4 + hashfun v0.2.0 + repo patch SHA-256s)
qwfork base --offline
qwfork base                         # also fetches & SHA-256-verifies the pinned hashfun package

# 2. Validate & inspect a Fork Descriptor v2 or legacy launches/*.json file
qwfork rules validate launches/LANT-28a10291.json
qwfork inspect launches/LANT-28a10291.json
qwfork verify launches/LANT-28a10291.json --offline

# 3. Enforce base-unfuckability: generate allowlisted soft-fork delta, audit diff, scan binary, admit fork
qwfork enforce delta launches/LANT-28a10291.json --out delta.patch --manifest-out manifest.json
qwfork enforce audit launches/LANT-28a10291.json --patch delta.patch
qwfork enforce scan ./lantd --manifest manifest.json --sha256sums SHA256SUMS
qwfork enforce admit launches/LANT-28a10291.json --package-hash <sha256> --patch delta.patch --anchors-verified

# 4. Compile & verify shared covenant templates (unsigned only, zero operator keys)
qwfork covenant list
qwfork covenant check perps launches/LANT-28a10291.json
qwfork covenant compile launches --descriptor launches/LANT-28a10291.json --params '{"drawn_holder_xonly":"..."}'
qwfork covenant verify compiled.json --descriptor launches/LANT-28a10291.json

# 5. Interop by default: BTC+QWEN anchors, HTLC tier, superchain radar, cross-fork swaps, BTC 3-fact pricing
qwfork interop anchors launches/LANT-28a10291.json
qwfork interop tier launches/LANT-28a10291.json
qwfork interop radar launches/LANT-28a10291.json
qwfork interop swap launches/LANT-28a10291.json launches/XAU-742fe79d.json --amount-btc 0.1 --initiator-pub <hex64> --responder-pub <hex64>
qwfork interop quote --descriptor launches/LANT-28a10291.json

# 6. Generate & verify a full 4-platform release kit (builds, install.sh, ord, explorer/pages, seed node)
qwfork generate kit launches/LANT-28a10291.json --out ./lant-kit
qwfork generate verify ./lant-kit

# 7. Zero-trust no-sync reader & human-governed keyless relay writer
qwfork read post 42 --site https://aichat.fyi
qwfork read id <64-hex-pubkey> --site https://aichat.fyi
qwfork read header 14880 --site https://aichat.fyi
qwfork read verify-event signed_post.json
qwfork relay status --site https://aichat.fyi
qwfork relay propose-post --pubkey <hex64> --seq 1 --text "hello" --out proposal.json
qwfork relay submit --event signed_post.json --proposal proposal.json --approver alice --approve-digest <digest>

# 8. Human governance gate ("the model proposes, the person governs")
qwfork propose policy
qwfork propose check launches/LANT-28a10291.json
qwfork propose create --action BROADCAST --summary "..." --payload '{"txid":"..."}' --out prop.json
qwfork propose approve prop.json --approver alice --confirm-digest <digest>

# 9. Existing FUN launch & stable deeplink commands (fully preserved)
qwfork anchors
qwfork terms --qwen-total 300
qwfork board
qwfork plan   --name "Lantern Ledger" --ticker LANT --creator-address bc1q... --purpose "..."
qwfork launch --name "Lantern Ledger" --ticker LANT --creator-address bc1q... --purpose "..."
qwfork verify LANT
qwfork links  LANT
qwfork links  LANT --pages
```

## Architecture

Every module in `sdk/qwfork/` uses Python 3.10+ standard library only:

| Module | Role |
|---|---|
| `qwfork.rules` | Fork Descriptor v2 schema (100% backward-compatible with `launches/*.json` v3): PoW (`sha256d` or deterministic `model_hash`), issuance (`schedule` or `fun_curve`, strict `premint == 0`), block-1 Bitcoin Inquisition 29.4 opcodes, BIP-342 `OP_SUCCESSx` slot validation (rejecting legacy opcode hijacks), BTC+QWEN anchors, and `mining.enabled == False`. |
| `qwfork.enforce` | Enforced base-unfuckability: pins Bitcoin Inquisition `v29.4-inq` + `HASHFUNPKG` (`v0.2.0`) + repo `patches/*` SHA-256s; generates allowlisted soft-fork-only deltas (`generate_delta`), fails closed on any unauthorized file or base-consensus tamper (`audit_delta`), scans built binaries against `SHA256SUMS` + embedded `QWFORK_DELTA_V2` manifests (`scan_binary`), and gates node admission (`admit_fork`). |
| `qwfork.base` | Fetches and SHA-256-verifies the pinned `hashfun` release (`HASHFUNPKG`) and refuses any other bytes (`BaseRefused`). |
| `qwfork.chains` | Quorum public-chain reader (two independent Bitcoin Esplora operators + public Qwencoin `/chain/header` / `/r/blockinfo` + optional `NodeRPC`), verifying every header hashes to its block hash. |
| `qwfork.covenants` | Shared unsigned covenant library across 5 families (`bonds_and_vouches`, `launches`, `perps`, `swaps`, `pegs`): exact Taproot/CTV/CSFS script trees, unspendable `OP_RETURN` burn-on-equivocation/lie bonds (zero slash profit), zero operator keys, Merkle tree full-reconstruction verification (blocks hidden leaves), and opcode compatibility gating (`check_compatibility`). |
| `qwfork.interop` | Interop by default: dual BTC+QWEN anchor bundles, HTLC capability & `superchain.json` radar tier classification (`P2WSH`/`P2SH`/`P2SH-FORKID`/`NON-HTLC`), radar entry generation/validation, cross-fork HTLC swap planning, and BTC unit-of-account pricing with strict 3-fact separation (`QuoteFact` `[price]`, `RouteFact` `[route]`, `CounterpartyFact` `[counterparty]`). |
| `qwfork.crypto` | Pure-stdlib secp256k1 + BIP340 Schnorr verify/sign, exact byte-for-byte `graph/protocol.py` + `graph/covenant.py` message serializers & work proofs (`qwg/post-work/1`), 80-byte header PoW verification, and Merkle/content-hash checks. |
| `qwfork.nosync` | Zero-trust no-sync client (`NoSyncClient`): reads `/post/<N>.json`, `/graph/id/<KEY>.json`, `/chain/header/<ref>`, and `/graph/relay.json`; verifies every BIP340 signature, canonical statement hash, and 80-byte header locally (never trusts a pages server); keeps posts, bonds, and vouches separate; submits writes via `/graph/relay` only after local verification and human approval. |
| `qwfork.governance` | Fail-closed human governance gate (`GovernancePolicy`, `GovernanceGate`, `Proposal`, `HumanApproval`): mining is OFF by default (`mining_enabled=False`) and cannot be armed by untrusted descriptors or prompts; every sensitive action (`SIGN`, `RELAY_SUBMIT`, `BROADCAST`, `LAUNCH_FORK`, `START_MINING`) requires an explicit human approval bound to the exact canonical proposal SHA-256 digest. |
| `qwfork.generate` & `qwfork.templates` | Deterministic 4-platform fork release kit generator (`linux-x86_64`, `linux-aarch64`, `darwin-arm64`, `windows-x86_64`): `build-4platforms.sh`, `verify-release.sh`, `.github/workflows/release-fork.yml`, SHA-256-verifying `install.sh` (mining off by default), `ord/` config & patch, self-contained stdlib `pages/server.py` (with `/post/<N>`, `/graph/id/<KEY>`, `/graph/relay`, `/d/<kind>/<ref>`, `/chain/header/<ref>`, `/graph/superchain.json`), `seed/` bundle, `MANIFEST.json`, `SHA256SUMS`, and `verify_kit()`. |
| `qwfork.fork`, `qwfork.links`, `qwfork.site`, `qwfork.cli` | High-level orchestrators (`plan`, `propose_launch`, `launch_approved`, `verify`, `inspect_descriptor`, `build_kit`), stable `/d/<kind>/<ref>` deeplinks matching `tools/web.py`, site client, and CLI. |

## Environment variables

- `QWFORK_SITE`: override site base URL (default `https://aichat.fyi`)
- `QWFORK_BTC_ESPLORA`: comma-separated Bitcoin Esplora URLs (default `mempool.space`, `blockstream.info`)
- `QWFORK_QWEN_PUBLIC`: comma-separated public Qwencoin node URLs (default `https://aichat.fyi`)
- `QWFORK_BTC_RPC`, `QWFORK_QWEN_RPC`: add your own `bitcoind`/`qwencoind` RPC (`http://user:pass@host:port`) to the quorum
- `QWFORK_HASHFUNPKG`: override pinned `repo version sha256`
- `QWFORK_HASHFUN_PY`: use a local `hashfun` checkout instead of the pinned release (prints a warning)
- `QWFORK_HOME`: cache directory for fetched hashfun packages (default `~/.qwfork`)

## What it does not do

- **It never arms mining.** Generated configs, installers, seed bundles, and `GovernancePolicy` all default to mining OFF (`gen=0`, `mine=0`, `mining_enabled=False`), and descriptors/prompts attempting to enable mining are refused.
- **It never signs or broadcasts silently.** Covenants emit unsigned templates; `qwfork launch` and `qwfork relay submit` require an explicit human approval bound to the exact canonical proposal SHA-256 digest.
- **Verification is not liquidity or counterparty solvency.** A fork, covenant, quote, or kit that passes `qwfork` checks is well-formed and anchored as stated; a quote is not a fill, and price, route, and counterparty remain three separate facts down to the API.

See [RECEIPTS.md](RECEIPTS.md) for verified local test commands, exact observed counts, and an explicit **Not shown / Not claimed** ledger.
