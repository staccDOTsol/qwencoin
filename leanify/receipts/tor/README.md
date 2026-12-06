# Leanify/1 Tor Onion Seed Listener and Tor-by-Default Stack Receipts (`leanify/receipts/tor/`)

<!-- LEANIFY_BOOKEND_TOP_START -->
> **A notary inside the forward pass.**
> **The model proposes. The shard disposes.**
> **Self-trust becomes a token, not a tone. The non-claims are the product.**

Weight-resident **Qwencoin** consensus circuits (`SHA-256` + `QWork/1`) paired by default with the **Leanify/1** Lean 4 warrant shard alongside any unmodified open-weights Hugging Face model (`0` base bits modified). The model may still talk freely, but it cannot promote a step (mathematical, logical, protocol, or philosophical) unless a compiled Lean 4 kernel in that same stream has typed it. Every circuit weight is an exact coefficient times a power of two; nothing in the checker is learned.

| Product Capability | What Ships in the Weights & Stream |
|---|---|
| **Quoted assistants** | A chat you can cite, because a citation is a kernel verdict (`derived[]` or `derived[S]`), never a fluent paragraph. Unchecked speech stays unchecked, never promoted by tone. |
| **Axiom packages** | Philosophy, policy, statutes, and protocol rules enter as named, hashed axiom sets. `derived[S]` keeps `S` on the label; dropping `S` in later tokens is a broken trace. |
| **Actions with the judgment attached** | Spending, custody signing, vote gossip, and game-theoretic position acts require a matching prior `derived` warrant in the same stream. The shard holds no keys; the node refuses to move without the warrant. |
| **Insurance-grade split** | The proposer is an ordinary open-weights model and is not insurable. The checker is a compiled Lean 4 kernel, dual-oracled against pinned Lean `v4.36.0` and `nanoda 0.4.17`, replayable without the weights that guessed the term. **You insure the warrant, not the personality.** |

*The metric is fewer held claims. The demo is a model withdrawing a step it would have kept.*
<!-- LEANIFY_BOOKEND_TOP_END -->

Machine-verifiable receipts for the Tor v3 Onion Seed Listener infrastructure and Tor-by-Default channel stack specified in `leanify/spec/05-channels.md` and `leanify/spec/06-transport-types-and-directive.md`.

## Receipts

| File | Summary |
|---|---|
| [`tor-seed-verification.json`](tor-seed-verification.json) | End-to-end verification of `tools/tor_seed.py`, `tools/net.py`, `tools/seed.sh`, `tools/runpod.py`, and `ONION_SEEDS` (`7/7` tests in `tests/test_tor_seed.py`, real local TCP Tor ControlPort + SOCKS5h proxy round-trip, `10/10` spec/05+06 certificate matrix checks across both `leanify.games` and `leanify.rails.gates`, all `9/9` spec/05 channels, `compileall`, and `bash -n tools/seed.sh`). |

## Claims Verified Here

1. **Persistent Tor v3 onion seed listener (`tools/tor_seed.py`):** Provisions a detached or managed Tor v3 hidden service exposing both P2P (`8733 -> 127.0.0.1:8733`) and public pages / Graph relay (`8080 -> 127.0.0.1:8080` for `/graph`, `/graph/relay`, `/graph/onion-inbox`, `/ord`), supporting Tor ControlPort `PROTOCOLINFO` discovery, Cookie authentication, Password authentication, `ADD_ONION NEW:ED25519-V3`, persistent `ED25519-V3` key storage (`0o600` in `run/tor/seed_ed25519_v3.key`, never serialized into JSON state or descriptors), and `DEL_ONION` teardown.
2. **Signed seed descriptors (`QWG-ONION-SEED1:`):** Emits canonical `QWG-ONION-SEED1:` descriptors signed with the node's BIP340 secp256k1 identity key when available, writes `<onion>:8733` to `run/ONION_SEED`, and rejects forged descriptors.
3. **`qwencoind` Tor-by-default flags (`qwencoind_tor_args`):** Emits `-proxy=127.0.0.1:9050`, `-onion=127.0.0.1:9050`, `-onlynet=onion` (when onion seeds exist and clearnet is not opted in), `-listenonion=1`, `-torcontrol=127.0.0.1:9051`, `-dnsseed=0`, and `-discover=0`. Rejects omitted or `unspecified` transport (`unspecified != tor`).
4. **Tor-by-default channel dialer (`tor_http_fetch`):** Routes HTTP/Graph/Relay/Mailbox fetches over Tor SOCKS5h (`127.0.0.1:9050`, RFC 1928 `ATYP=0x03`, zero local DNS leaks) by default and emits channel certificates validated verbatim by both `leanify.games.validate_position_certificate` and `leanify.rails.gates.check_position_gate`.
5. **Transport honesty and identity collapse across all 9 channels (`spec/05`, `spec/06`):** `.onion` seeds accept `transport=tor`; clearnet seed `157.157.221.29:56877` is rejected under `transport=tor` and accepted under `transport=clearnet`; omitted transport yields `unspecified` and is rejected; `addr_gossip` requires `clearnet`; `relay_queue` (`queued != inscribed`) and `mempool` (`mempool != spent`) broken traces are rejected; `mailbox_room` Ed25519/X25519 seats stay unlinked from `wallet_bip340` unless explicitly named in `Collapse`.
6. **Node and seed deployment wiring (`tools/net.py`, `tools/seed.sh`, `tools/runpod.py`, `ONION_SEEDS`):** `tools/net.py` supports `ONION_SEEDS` / `QWEN_ONION_SEEDS` while recording explicit `clearnet` metadata on clearnet fallback and keeping regtest backward compatibility (`QWEN_SEEDS=none`); `tools/seed.sh` stands up the onion seed listener alongside ports `8733` and `8080` and prints both Tor and clearnet addresses with explicit transport labels; `tools/runpod.py` installs and launches `tor` with `QWEN_ONION_SEED=1` in pod bootstrap without starting any paid pod.

## Reproduce Commands

```bash
# 1. Run the Tor onion seed & Tor-by-default channel test suite
PYTHONPATH=. python3 -m unittest -v tests/test_tor_seed.py

# 2. Syntax and bytecode verification
python3 -m compileall -q tools tests
bash -n tools/seed.sh

# 3. Inspect CLI dial plan and certificate validation
PYTHONPATH=. python3 tools/tor_seed.py dial-plan
PYTHONPATH=. python3 tools/tor_seed.py cert \
  --channel block_relay --endpoint 157.157.221.29:56877 --transport clearnet
```

## Non-Claims

- Standing up a live remote RunPod GPU seed pod is not performed by local verification (`paid_pods_started: 0`); `ONION_SEEDS` ships as a documented template until a public Tor v3 seed is live, and clearnet fallback to `157.157.221.29:56877` is always recorded explicitly as `transport=clearnet`.
- Where the host lacks a system `tor` binary, verification exercises real local TCP Tor ControlPort (`PROTOCOLINFO`, cookie/password `AUTHENTICATE`, `ADD_ONION`, `DEL_ONION`, `GETINFO`) and real local TCP RFC 1928 SOCKS5h (`ATYP=0x03`) sockets rather than claiming a live Tor circuit.
- Tor covers the network path only; it does not hide BIP340 signatures, reused mailbox keys, bond labels, or packet timing and sizes at a relay (`leanify/spec/05-channels.md`).

<!-- LEANIFY_BOOKEND_BOTTOM_START -->
---

> *"You don't get a wiser model. You get a model whose reasons can be replayed by someone who does not trust it, and whose philosophical conclusions cannot forget which axioms they rented."*

- **Leanify HF Collection:** [staccs/leanify](https://huggingface.co/collections/staccs/leanify-6b14afe133d79537dcc10c04)
- **Canonical Warrant Shard & Receipts:** [staccs/Leanify-1-Kernel](https://huggingface.co/staccs/Leanify-1-Kernel)
- **8-Category Kernel-Checked Samples Dataset:** [staccs/leanify-1-samples](https://huggingface.co/datasets/staccs/leanify-1-samples)
- **Source Code, Formal Specs & Universal Bakers:** [staccdotsol/qwencoin](https://github.com/staccdotsol/qwencoin)
<!-- LEANIFY_BOOKEND_BOTTOM_END -->
