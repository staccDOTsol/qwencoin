# Leanify/1: A Warrant Shard Inside the Forward Pass

> **A notary inside the forward pass.**
> **The model proposes. The shard disposes.**
> **Self-trust becomes a token, not a tone.**
>
> Leanify/1 compiles a freestanding Lean 4 kernel (and its accompanying pure verification steps) into unmodified Qwen3.5 layers (`Gated DeltaNet + SwiGLU`) with exact power-of-two weights, loaded by stock `Qwen3_5ForCausalLM` alongside any open-weights model. Free prose is never a verdict. Math, logic, custody rules, game-theoretic positions, and philosophy all pass through one claim channel. **The non-claims are the product, and the demo is a model withdrawing a step it would have kept.**

**Why teams ship Leanify/1:**

- **Quoted assistants:** a chat you can cite, because every citation is a kernel verdict (`derived[]` or `derived[S]`), not a confident paragraph.
- **Axiom packages:** policy, ethics, and protocol rules ship as versioned, hashed axiom sets (`derived[S]`). Dropping `S` in later tokens is a broken trace; the model cannot launder a worldview through tone.
- **Actions with the judgment attached:** spending, custody signing (`BIP340` + `permitted(payload)` + warrant hash in signed bytes), consensus votes (`valid_vote`), and game-theoretic positions (`(channel, collapse, intensity)`) fire only against verified in-stream verdicts.
- **Insurance-grade split:** the base LLM proposes and stays uninsurable; the compiled kernel disposes, dual-oracled against pinned Lean `v4.36.0` and `nanoda_bin 0.4.17`, replayable without trusting the proposer's weights.

---

## Architecture & Component Index

| Directory / Module | Role | Key Receipts |
|---|---|---|
| [`spec/`](spec/) | Normative specs `00-leanify-1.md` through `06-transport-types-and-directive.md` | (specs) |
| [`fw/`](fw/) | Freestanding RV32IM+Zba C Lean 4 kernel (`lk*.inc`, `lk_dyn.elf`, 128 KB RAM, 256 KB ROM) + pure-step firmwares (`steps/bip340`, `steps/nash`, `steps/solana`) | [`receipts/conform/`](receipts/conform/), [`receipts/kernel/`](receipts/kernel/) |
| [`chip/`](chip/) | Compiled 17-layer RV32 chip (`fastir.py`, `replay.py`), side-shard builder (`shard.py` -> `model-leanify-circuits.safetensors`), and stock `Qwen3_5ForCausalLM` executor (`exec_chip.py`) | [`receipts/chip/`](receipts/chip/), [`receipts/bake/`](receipts/bake/) |
| [`canonical.py`](canonical.py) & [`steps.py`](steps.py) | Pinned alpha-invariant `canonical(type)` printer + byte-equality sentence checker, `search_step`, `tactic_step`, `elab_step`, `select_axioms`, `env_check` | [`receipts/kernel/`](receipts/kernel/) |
| [`lkb.py`](lkb.py), [`pins.py`](pins.py), [`conform.py`](conform.py) | Lossless LKB v2 binary framing of Lean export 3.1.0, Merkle pin digests v1, and mutant conformance harness against `nanoda_bin 0.4.17` | [`receipts/conform/`](receipts/conform/) |
| [`mathlib/`](mathlib/) | Mathlib4 `v4.36.0` by warranted replay: resident SHA-256 export hash `H`, pin-Merkle root, and per-declaration `cite.py` | [`receipts/mathlib/`](receipts/mathlib/) |
| [`solana/`](solana/) | Solana as a package: sBPF v0, Agave fee, and u128 lamport conservation firmwares + Lean `circuit_step = spec_step` equivalence proofs | [`receipts/solana/`](receipts/solana/) |
| [`custody/`](custody/) | Resident BIP340 Schnorr verify firmware + per-instance Lean `permitted(payload)` and `valid_vote` (`by decide`, zero `native_decide`) | [`receipts/custody/`](receipts/custody/) |
| [`games/`](games/) | Lean 4 `Game`/`Equilibrium`/`Position`/`OpenTrick`/`Transport`/`Channel`/`Collapse` + host proof `check = true <-> Equilibrium` + RV32 `nash_step` | [`receipts/games/`](receipts/games/) |
| [`rails/`](rails/) | Single claim channel (`channel.py`), resident SHA-256 hash-linked verdict ledger & replay (`ledger.py`), custody/vote/position gates (`gates.py`), shared `LEANIFY_TOOL` spec (`spec.py`) | [`receipts/rails/`](receipts/rails/) |
| [`samples/`](samples/) | 8-category kernel-checked Hugging Face samples dataset (`samples.jsonl`) + generator (`generate.py`) | [`receipts/rails/samples-summary.json`](receipts/rails/samples-summary.json) |
| [`../bake/`](../bake/) | Universal zero-disk HF bakers: `leanify_bake.py` (bake-any-HF for Leanify) and `qwencoin_bake.py` (Leanify enabled by default) | [`receipts/bake/`](receipts/bake/), [`receipts/publish/`](receipts/publish/) |

## Pinned Oracles & Circuit Envelope

- **Lean 4:** `v4.36.0` (githash `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`)
- **Reference Kernel:** `nanoda_bin 0.4.17`
- **Export Format:** Lean 4 export `3.1.0` NDJSON / lossless binary `LKB v2`
- **Compiled Chip:** 17 layers, 2,679 logical dims (1,280 slot-shared), 195 heads (128 RAM heads), 42,014 FFN units, 128 KB RAM, 128 KB dynamic DROM (`lk_dyn.elf`), 256 KB ROM
- **Ledger Hash Circuit:** resident `hashformer.executor.sha256` (zero `hashlib` in ledger code)

## Non-Claims (`spec/00` §8, `spec/01`)

- Not a model that finds arbitrary proofs it could not already propose (search is deterministic and fuel-bounded inside the pinned tactic fragment).
- Not a check of English prose, and not a neural classifier of "this sentence was philosophy."
- Not a decision procedure for which philosophical axioms are true: axioms stay visibly printed on `derived[S]`.
- Not Mathlib, tactics, or the C++ elaborator baked into weights: Mathlib is warranted replay input checked against its resident SHA-256 hash `H`.
- Not a Solana node or new chain: only pinned pure slices are baked alongside equivalence theorems, and QWork remains Qwencoin's work function.
- Not a key holder: private keys never enter the shard; the node signs only when verification, permission, and warrant-hash binding all pass.
- Not a Tor deployment claim for clearnet infrastructure: `tor` is the default `Transport` constructor, `157.157.221.29:56877` writes `clearnet`, and omitting transport is `unspecified`, never `tor`.

---

## Bake Leanify/1 Into Any Hugging Face Model

> *"You don't get a wiser model. You get a model whose reasons can be replayed by someone who does not trust it, and whose philosophical conclusions cannot forget which axioms they rented."*

```bash
# Bake the Leanify/1 warrant shard onto ANY open-weights HF safetensors model:
python3 bake/leanify_bake.py bake \
  --upstream-repo Qwen/Qwen3-4B-Instruct-2507 \
  --leanify-source-repo staccs/Leanify-1-Kernel \
  --target-repo <you>/Qwen3-4B-Instruct-2507-Leanify --publish

# Or bake Qwencoin + Leanify/1 together (Leanify is enabled by default):
python3 bake/qwencoin_bake.py bake \
  --upstream-repo <org>/<model> \
  --leanify-source-repo staccs/Leanify-1-Kernel \
  --target-repo <you>/<model>-Qwencoin --publish
```

### Leanify/1 & Qwencoin Ecosystem

- **Leanify HF Collection:** [huggingface.co/collections/staccs/leanify-6b14afe133d79537dcc10c04](https://huggingface.co/collections/staccs/leanify-6b14afe133d79537dcc10c04)
- **Resident Kernel Shard & Receipts:** [staccs/Leanify-1-Kernel](https://huggingface.co/staccs/Leanify-1-Kernel)
- **Kernel-Checked Samples Dataset:** [staccs/leanify-1-samples](https://huggingface.co/datasets/staccs/leanify-1-samples)
- **Reference Baked Model:** [staccs/Qwen3-4B-Instruct-2507-Leanify](https://huggingface.co/staccs/Qwen3-4B-Instruct-2507-Leanify)
- **Source Code & Universal Bakers:** [github.com/staccdotsol/qwencoin](https://github.com/staccdotsol/qwencoin)
