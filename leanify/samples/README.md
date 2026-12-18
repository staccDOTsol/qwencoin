---
license: mit
task_categories:
  - text-generation
language:
  - en
tags:
  - lean4
  - leanify
  - formal-verification
  - qwencoin
  - warrant-shard
  - neurosymbolic
pretty_name: Leanify/1 Kernel-Checked Traces & Samples
size_categories:
  - n<1K
---

# Leanify/1 Samples Dataset (`staccs/leanify-1-samples`)

> **A notary inside the forward pass.**
> **The model proposes. The shard disposes.**
> **Self-trust becomes a token, not a tone.**
>
> Most AI demos brag about a model saying *more*. Leanify/1's signature demo is **a model withdrawing a step it would have kept**, because a compiled Lean 4 kernel sitting inside its own forward pass just printed `reject(thm_type_mismatch,e494)`. Every record in this dataset is a real, replayable kernel trace across math, logic, custody, game theory, and normative reasoning where prose never earns trust and axioms never disappear from the label.

**What Leanify/1 unlocks (demonstrated in these traces):**

- **Quoted assistants:** cite a `derived[]` or `derived[S]` verdict token, never a confident paragraph.
- **Axiom packages:** normative and philosophical conclusions ship as `derived[S]` with `S` hashed and pinned; dropping `S` is a broken trace.
- **Actions with the judgment attached:** spending, custody signing, consensus votes, and game-theoretic position acts fire only after a matching in-stream warrant.
- **Insurance-grade split:** the base LLM is untrusted; the warrant is dual-oracled against pinned Lean `v4.36.0` and `nanoda_bin 0.4.17` and replayable without trusting the proposer.

## Beyond "Lean in Models": How These Traces Check All 4 Reasoning Layers

Leanify/1 is not just a math proof checker bolted onto prose. The 8 trace categories below explicitly test all four stages of agent reasoning ([full specs `00`..`06`](https://github.com/staccDOTsol/qwencoin/tree/main/leanify/spec)):

1. **Reasoning construction (`reject_withdraw`, `derived_pure`, `search_exhausted`):** Free prose never earns self-trust. Every relied-upon sentence must match `canonical(type)` byte-for-byte (a 1-character edit fails `canonical_mismatch`), verdicts chain via resident SHA-256 (`E_0 -> E_1 -> E_2`), and kernel rejections force withdrawal rather than fluent continuation.
2. **Premise & axiom selection (`derived_axioms`, `admitted_debt`, `axiom_selection`):** Assumptions enter as hashed packages `S`. `admitted[S]` is debt, `derived[S]` refuses to drop `S` later (`dropped_axioms`), and `select_axioms` tests candidate premise sets for fuel-bounded consistency, charter coverage, and minimality, returning `no_pick` (intersection only) when candidates tie with no pinned preference.
3. **Problem framing & judging assumptions (`positions_transport`):** Strategic problems must be framed as an explicit finite `Game G` (exact `Rat` payoffs, hidden info sets, off-path leaves, `(channel, collapse, intensity, enforceability)`). An assumption about another actor or Nature is a strategy inside `G`; changing payoffs, dropping branches, conflating `queued`/`inscribed` or `mempool`/`spent`, or hiding clearnet transport (`unspecified != tor`) invalidates the trace.
4. **Criteria for appropriate solutions (`warrant_gate`, `positions_transport`):** No preferred utility lives in the weights. Acts must pass compiled exact-rational `nash_step` (`BestReply(tau) < Dominant < PureNash < MixedNash(k)`) over `Hold` (`live`, normal), `Endorse` (`closing`), or `Exercise` (`done`, only when execution beats option value), and custody/vote gates (`BIP340` + `permitted(payload)` + `valid_vote`) refuse to fire without a matching in-stream warrant.

---

## Dataset Contents (`samples.jsonl`)

15 real kernel-checked Leanify/1 traces covering all 9 categories from `leanify/HANDOFF.md` §6.6 and `leanify/spec/00` through `07`.

| # | `category` | Count | What it demonstrates |
|---|---|---:|---|
| 1 | `reject_withdraw` | 2 | **The signature demo**: real kernel `reject(thm_type_mismatch,e494)` followed by withdrawal (*"a model withdrawing a step it would have kept"*), plus the broken trace where a continuation tries to keep the rejected step. |
| 2 | `derived_pure` | 1 | Pure `derived[]` theorems (`mp`, `two_two`) checked by the resident Lean 4 kernel with pin digests, C-identical `canonical(type)`, and resident SHA-256 ledger linkage (`E_0 -> E_1 -> E_2`). |
| 3 | `derived_axioms` | 3 | Normative conclusion `derived[Permitted]` with axiom set `S` kept intact, plus broken traces where `S` is dropped (`dropped_axioms`) or `canonical(type)` has a 1-character edit (`canonical_mismatch`). |
| 4 | `admitted_debt` | 1 | `admitted[Permitted]` tracked strictly as debt, never promoted to self-trust or accepted into the environment ledger. |
| 5 | `search_exhausted` | 2 | Real kernel fuel-bounded `search_step` emitting `search_exhausted` without reliance, plus the broken trace where a continuation tries to rely on it. |
| 6 | `warrant_gate` | 2 | Guarded tool call (`wallet_send`) refused for lacking a prior derived warrant and accepted once warranted, plus live BIP340 + Lean `permitted(payload)` custody gate (warrant hash bound into signed bytes) and Lean `valid_vote` vote gate (rejecting equivocation). |
| 7 | `axiom_selection` | 2 | Real kernel `select_axioms` emitting `selected[S0]` under a pinned preference, plus the `no_pick` case (two passing candidates, no preference -> no pick; only the intersection holds relative to `candidates_hash`). |
| 8 | `positions_transport` | 1 | Positions on `tor` vs `clearnet` validated via `leanify.games` + `nash_step`: Tor `Hold` with `PureNash` certificate, honest `clearnet` tagging for the public seed `157.157.221.29:56877`, refusal when clearnet seed is labeled `tor`, refusal when transport is omitted (`unspecified != tor`), and `queued != inscribed` / `mempool != spent`. |
| 9 | `amendment_lint_provenance` | 1 | Pre-enactment amendment linting (`spec/07`) over H.R. 930 and Qwencoin protocol amendments (original -> typed findings with hand-replayable `AuditReceipt`s -> revised -> `[]`), rollback dangling-ref checks, and strict 4-tier provenance non-escalation (`mechanical_check`/`dual_reading` never enter `ClaimChannel.trusted`). |

### Provenance & Integrity

- **Pinned Lean 4:** `v4.36.0` (githash `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`)
- **External Reference Kernel:** `nanoda_bin 0.4.17`
- **Hash-Linked Ledger Circuit:** resident `hashformer.executor.sha256` (zero `hashlib` in ledger code, cross-checked bit-exact)
- **Summary Receipt:** [`samples-summary.json`](../receipts/rails/samples-summary.json)

### Reproduce

```bash
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  python3 -m leanify.samples.generate --out leanify/samples/samples.jsonl

OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  python3 -m unittest -v tests/test_leanify_rails.py
```

### Non-Claims (The Non-Claims Are the Product)

- **Does not grade English or run a "philosophy classifier."** Trust has one door: the claim channel. Free prose, however fluent, is never a verdict.
- **Does not certify philosophical axioms.** `admitted[S]` records a postulate as debt; `derived[S]` keeps `S` attached so competing ethics remain competing hashed packages.
- **Does not find proofs outside the pinned fuel-bounded fragment.** Absence of a proof is `search_exhausted` or a missing token, never a soft score.
- **Does not claim clearnet infrastructure is Tor.** `tor` is the default `Transport` constructor; any dial or fetch against the public seed `157.157.221.29:56877` writes `clearnet`, and omitting the transport field is `unspecified`, never `tor`.

---

## Bake Leanify/1 Into Any Open-Weights Model

> *"You don't get a wiser model. You get a model whose reasons can be replayed by someone who does not trust it, and whose philosophical conclusions cannot forget which axioms they rented."*

Add the compiled Lean 4 warrant shard (`model-leanify-circuits.safetensors`) to **any** Hugging Face safetensors checkpoint in one command (zero retraining, zero base-weight mutation, stock loader safe):

```bash
# Add the Leanify/1 warrant shard to any HF model (zero-disk server-side copy with --publish):
python3 bake/leanify_bake.py bake \
  --upstream-repo Qwen/Qwen3-4B-Instruct-2507 \
  --leanify-source-repo staccs/Leanify-1-Kernel \
  --target-repo <you>/Qwen3-4B-Instruct-2507-Leanify --publish

# Or bake full Qwencoin + Leanify/1 by default:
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
