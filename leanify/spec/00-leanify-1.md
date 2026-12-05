


Leanify/1. The checker is a Lean 4 kernel baked the way Qwencoin baked SHA-256. Self-trust is not prose. Philosophy goes through the same gate as math.

## 1. Rule

A claim is available to the model's own later steps only as a kernel verdict, emitted earlier in the same `generate()` stream (or stored in the node environment from an earlier verdict).

One claim channel. Logic, mathematics, and philosophy all use it. No second channel where a philosophical conclusion counts because it was well written.

Three verdicts:

| Verdict | Meaning | Later steps may |
|---|---|---|
| `derived[]` | Term checks in the pinned kernel theory (no extra axioms) | Use it as a premise |
| `derived[S]` | Term checks only given axiom set `S` | Use it, and must keep `S` attached |
| `admitted[S]` | `S` was added, not proved | Not self-trust. `S` is a debt |
| `reject` | Kernel error at a named rule and expr index | Not a premise. The error stays in context |

Free prose is never a verdict. A draft may precede a check. Trust starts at the verdict token, not at the draft.

"Any proof it could do, it does in Lean, before trusting itself" means: if a justification is expressible in the pinned fragment, relying on an unchecked version is a broken trace. It does not mean the model must settle every question Lean cannot express. What it cannot discharge, it may still say, marked unchecked. It may not treat that as held.

An axiom set is never promoted by fluency. `admitted[S]` does not become `derived[]` by arguing for `S` in prose. A philosophical theory enters as named, hashed axioms plus derivations. The circuit accepting an axiom means "this postulate was added," the same way the kernel admits `propext`, `Classical.choice`, and `Quot.sound`. It does not mean the postulate is true of the world, the good, or the mind.

## 2. What "philosophical proof" is, here

A philosophical proof is a typing derivation whose statement is not restricted to arithmetic or code: an entailment, an equivalence of definitions, a contradiction, a "this does not follow from these descriptive axioms."

Inclusive means there is no subject exemption. A syllogism, a conservation lemma, and "this action is permitted by these rules" are the same shape: premises, a term, a type. If the model is about to rely on that shape, the span has to be Lean.

The kernel does not certify the axioms. `derived[S]` is trust relative to `S`, and the verdict prints `S`. Dropping `S` in later tokens is a broken trace.

Non-derivability ("this cannot be proved") is not one accept bit. It is trusted only when the model supplies a further Lean term that is itself a countermodel or a syntactic argument, and that term checks. Otherwise "unprovable" stays unchecked.

## 3. Process

Same process as Qwencoin. Not a fine-tune.

- Compiled into extra layers of unmodified Qwen3.5 (Gated DeltaNet + SwiGLU), loaded by stock `Qwen3_5ForCausalLM`.
- Every circuit weight is a coefficient times a power of two. Nothing in the checker is learned.
- The kernel's execution is the token trace, as SHA-256's IV, padding, 64 rounds, and digest are the token trace.
- Base weights stay put. Text outside a span is not retargeted. Side shard, same dual-index rule as `model-qwencoin-circuits.safetensors`. Baker sits next to `bake/qwencoin_bake.py`.
- Invocation is the native tool-call slot already used for `sha256(hex)`: the model emits the call and the trace answers it inside the same `generate()`. No second model, no host thread computing the typing judgment.

The obligation to call the checker is not itself a weight. A baked circuit runs when invoked; it does not notice that a thought was philosophical. Enforcement is a trace invariant on the node, the same place Qwencoin already keeps action approval:

- Only the claim channel can carry trust.
- A claim-channel item that is not `derived[]` or `derived[S]` is dropped.
- A tool payload whose justification is a math, logic, or rule-following statement must match a prior `derived` span in that stream. The node checks the match. The circuit does not sign, spend, or hold keys.
- Skipping the call and asserting the claim anyway is a rejected trace, not a weaker proof.

## 4. Machine

Baked object is the Lean 4 kernel step on export format 3.1.0 (newline-delimited JSON, `lean4export`), not surface Lean, not tactics, not Lake, not the C compiler.

That is the whole stack, in Lean's own split. The elaborator and Mathlib are untrusted input. The kernel is the machine. Mathlib is a replay corpus, not a pile of weights.

Working set for one span is one declaration, or one definitional-equality obligation. DeltaNet holds that fragment. It does not hold Mathlib. Bodies needed for δ-reduction are fed in the trace by the node; the circuit checks them against the environment hash the node committed. The node stores accepted declarations the way it stores chain state.

References, both required, neither replaced by the weights:

- Pinned `lean` githash, the one recorded in the export `meta` object.
- One external kernel that already exists: `lean4lean` or `nanoda`.

Conformance is agreement with both, teacher-forced, full vocabulary, 0 wrong on the span language. A span the pinned fragment cannot parse is `reject`, never a silent fallthrough into prose.

`con-leche` is not the baked target. It is the external reminder of the right theorem: a checker earns trust by what it refuses, not by what it can say.

## 5. Mid-thought

```text
…draft tokens, untrusted…
leanify(fragment)          # one export declaration, or one defeq
  trace                    # kernel steps as tokens
  derived[] | derived[S] | admitted[S] | reject(rule, idx)
…later tokens…
```

Later tokens may cite a name only with the verdict class still attached. A `reject` stays in context so the continuation can repair the term or withdraw. It cannot continue as if the type had checked.

The base model is the proposer. It is untrusted, the way the elaborator is untrusted. The baked layers are the kernel. The unlock is not that the model becomes a prover. The unlock is that it is not allowed to be its own kernel.

## 6. What that unlocks

Self-trust becomes a token, not a tone. "I think this follows" and "this follows" are different states. Only the second is a verdict.

Philosophy loses the side door. An ought, a permission, a definitional sleight, a "therefore this concept applies" is either a derivation under a printed axiom set or it is not a premise. The model can still discuss it. It cannot promote it by staying in prose.

A wrong proof fails in front of the next sentence. The failing rule and index are in the context. Withdrawal and repair are ordinary continuations. Quietly keeping the conclusion is a broken trace.

Checks compose. The node keeps the environment. A later thought may use an earlier theorem without re-narrating it, and it inherits `[]` or `[S]`. Absolute and relative trust do not mix.

Finding and checking stay apart. The model may search, guess, and draft with the ordinary weights. None of that is a premise until the compiled kernel accepts a term. Exactness is the SHA-256 bar: the trace matches a reference kernel, or the span did not happen.

On Qwencoin, the first corpus is the six modules already proved on the host (`qwork-fp32`, `p4i-escrow`, `cartel-game`, `bisection`, `slot-fee`, `bft-quorum`). They are not in the weights today. The resident kernel re-checks their exports. A protocol tool call that depends on one of them, or on a permission derived from them, has to be preceded by that verdict. The host Lean proof that the circuit matches the kernel stays outside the span. The weights do not notarize themselves.

## 7. Phases

**P0.** The claim channel and the four verdicts exist. Any span the fragment cannot read is `reject`. Math and philosophy share the channel. Nothing philosophical is trusted by prose.

**P1.** Kernel fragment large enough to re-check the six host modules: names, levels, expressions, axioms, definitions, theorems, βζδι, `Nat` and `Eq`. The three standard axioms are admissions, not results. Conformance traps: a small equality and a small entailment used as premises without a prior verdict; both must be rejected by the node.

**P2.** One declaration per span against the node environment. Philosophical theories show up as versioned axiom modules. A pure implication chain can be `derived[]`. A normative conclusion is `derived[S]` and the stream is illegal if a later token drops `S`.

**P3.** Export 3.1.0, including inductives and quotient reduction. Replay target is agreement with the pinned `lean` and with `lean4lean` or `nanoda` on real exports, Mathlib included as replay, not as weights.

## 8. Non-claims

- Not a model that finds proofs it could not already propose.
- Not a check of English, and not a neural classifier of "this sentence was philosophy."
- Not a decision procedure for which philosophical axioms are the right ones.
- Not Mathlib, tactics, or the elaborator compiled into weights.
- Not Solana. A Solana program would be one more export, if it were Lean. It is not the machine.
- Not custody, consensus, or a new chain. QWork stays the work function unless a later spec says otherwise.
- Not "the model trusts itself more." It trusts itself on a narrower set: kernel-accepted terms, axioms still showing.


yo do this: first a bake-any-hf for leanifyand then also I want it bydefault in all our qwencoins; push, update hfs, redeploy nething u need, ser. new hf collection w samples.