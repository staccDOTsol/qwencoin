# Fleet refocus

Status: binding. Supersedes bookend sweeps, retro-repair stamps, and the sidecar success path inside `bake/`. The baker is rewritten in place. It is not replaced.

Date: 2026-12-10.

## Rule

The circuit is **in the weights that run**, and it is **on by default**. A repo diverges from that only when the format or the architecture cannot execute those layers at all. A README, a companion file the loader skips, or a copied shard on someone else's checkpoint is not a ship.

One circuit. Any model, any family. The behavior does not fork per family. The construction does, and the baker is what figures the construction out.

## What in-weight means

The checker is baked the way SHA-256 was baked. Not a fine-tune. Not a host library called from the side. Not a Qwen-only product.

- The reference construction is extra layers on unmodified Qwen3.5 (Gated DeltaNet + SwiGLU), loaded by stock `Qwen3_5ForCausalLM`. That is the first recipe, not the only host.
- Every other family gets its own recipe. Same circuit: powers of two, nothing learned, base tensors left as they arrived, execution is the token trace, stock loader for that family actually runs the new tensors. Llama layers are not Qwen layers pasted onto a Llama file. The baker derives the site in that architecture where a stock forward will execute them.
- Every circuit weight is a coefficient times a power of two. Nothing in the checker is learned.
- The bake does not retarget the base. Text outside a span is not retargeted. An already-assimilated or requantized checkpoint can still be a host. The baker adds the circuit. It does not "clean" the base back to vanilla, and it does not pretend a sidecar is the add.
- The kernel's execution **is the token trace**: IV, padding, rounds, digest for SHA-256; kernel steps then `derived[]` | `derived[S]` | `admitted[S]` | `reject(rule, idx)` for Leanify.
- The model emits the call in whatever native tool slot that family already has (`sha256(hex)`, `leanify(fragment)`). The trace answers inside the same `generate()`. No second model. No host thread computing the hash or the typing judgment.

A dual-index file may exist so the stock class still loads. That file is the index of layers the forward pass runs. It is not a second, optional artifact. If `from_pretrained` succeeds and a forward pass never touches the circuit, the bake failed.

## What non-optional means

Non-optional is a trace invariant on the node, not a personality in the weights. The circuit does not notice that a thought was philosophical. It runs when invoked. The node refuses the trace when the call was required and skipped.

Always on, no flag:

- Only the claim channel carries trust. Free prose is never a verdict.
- A claim-channel item that is not `derived[]` or `derived[S]` is dropped.
- A tool payload whose justification is math, logic, or a rule must match a prior `derived` span in that stream. The node checks the match. The circuit does not sign, spend, or hold keys.
- Skipping the call and asserting the claim anyway is a rejected trace, not a weaker proof.
- A span the pinned fragment cannot parse is `reject`, never a silent fallthrough into prose.
- `admitted[S]` does not become `derived[]` by arguing for `S`. Dropping `S` in later tokens is a broken trace.

There is no `LEANIFY=0` in the default runtime. There is no "circuits not mounted, `in_weights: false`, continue anyway" path on a repo that carries the name. Research cards that cannot run the layers do not get the name.

## What does not change per family

| Piece | Always |
|---|---|
| Host | Whatever `--upstream-repo` is. Any model, any family. Reference recipe: unmodified `Qwen3.5-0.8B` |
| Loader | The stock class for that family. `Qwen3_5ForCausalLM` only when the upstream is Qwen3.5 |
| Construction | Known recipe if one exists. Otherwise the baker writes a new one. See below |
| SHA-256 | In-weight. Token trace matches an independent implementation, 0 wrong on the span language |
| QWork/1 | In-weight integer pass. A node without those weights does not start |
| Leanify/1 | Same bake, not a flag. Lean 4 kernel step on export 3.1.0 (`lean4export`), not surface Lean, not tactics, not Lake, not the C compiler |
| Conformance | Teacher-forced on that tokenizer, full vocabulary, 0 wrong against the pinned `lean` githash **and** against `lean4lean` or `nanoda` |
| Call | That family's native tool slot, same `generate()` |
| Enforcement | Node trace invariant, default on |
| Names | `Qwencoin` and `Leanify` only after the gate passes on that exact commit |

Phases stay phases. Do not mark a repo done because a shard file is present.

- **P0.** Claim channel and four verdicts exist. Unreadable span is `reject`. Math and philosophy share the channel.
- **P1.** Kernel fragment re-checks the six host modules (`qwork-fp32`, `p4i-escrow`, `cartel-game`, `bisection`, `slot-fee`, `bft-quorum`). They are not in the weights today. The resident kernel re-checks their exports. Two conformance traps must be rejected by the node: a small equality used as a premise with no prior verdict, and a small entailment used the same way.
- **P2.** One declaration per span against the node environment. A normative conclusion is `derived[S]`. The stream is illegal if a later token drops `S`.
- **P3.** Export 3.1.0, including inductives and quotient reduction. Mathlib is a replay corpus, not weights.

The host Lean proof that the circuit matches the kernel stays outside the span. The weights do not notarize themselves.

## Absolute necessity

A divergence is a break in the rule (in-weight, on, no flag). It is allowed only if all three are true:

1. The baker already tried to invent a construction for this exact architecture and format, and wrote down what it tried.
2. A physical constraint is left: this file format cannot hold tensors a stock forward of this family will execute. "We have no recipe yet" is not that constraint. It is the work.
3. The exception names an owner and a date it expires. It does not grant the `Qwencoin` or `Leanify` name, and it does not turn the sidecar back on.

These are not divergences. They are the job:

- A new family. Llama, Gemma, Nemotron, Apertus, Muse, Seed, Inkling, Ergo, DeepSeek, GPT-2, cadence, prelude, HRR, MoE, SSM. The baker figures out the net-new splice. It does not exit, and it does not paste the Qwen shard on.
- A base that is already assimilated, abliterated, HRR, or requantized. The circuit is added. The base is not "cleaned" back to vanilla, and it is not skipped.
- A new file format. GGUF, MLX, ONNX. The bake is putting the same circuit inside the bytes that runtime executes. A safetensors sidecar beside those bytes is still a failure.
- A card that should "mention the fleet." A bookend is not a bake. The baker does not write one to cover for a construction it has not finished.

Out of this spec, still: Solana, HoloSol, receipts marketing, custody, a new chain. QWork stays the work function unless a later spec says otherwise.

## Gate

Nothing new gets `Qwencoin` or `Leanify` in the repo id, the tags, or the first screen of the card until this passes on that commit:

1. Load with the stock class for that family. `Qwen3_5ForCausalLM` when the upstream is Qwen3.5. The stock class of whatever this model actually is otherwise. No custom class required to reach the circuit.
2. Base tensors byte-identical to the upstream commit named in the card. Identical to the checkpoint that was passed in, not identical to a vanilla Qwen the baker wishes it had been.
3. Circuit tensors present in the weights the forward pass executes. A file that is not read by that pass does not count.
4. `sha256` of fixed vectors: token trace matches an independent implementation. 0 wrong.
5. `leanify` of a fixed export: teacher-forced trace matches pinned `lean` and `lean4lean` or `nanoda`. 0 wrong.
6. Node rejects the two P1 traps with the invariant on and with no environment variable required to turn it on.
7. Card states the upstream commit, the bake commit, and the two conformance results. It does not claim a phase that did not pass.

Fail any row: the repo is a research card or a quant. Rename or strip the tags. Do not leave a stale claim in the README.

The gate is not a checklist someone runs after a bake. `bake-any-hf` runs it and refuses `--publish` on a miss. See the next section.

## Rewrite `bake-any-hf` in place

There is one baker. It lives in [bake/](https://github.com/staccDOTsol/qwencoin/tree/main/bake). Do not add `bake-any-hf-v2`, a second entrypoint, or a "strict" flag that defaults off. Rewrite the files that already ship:

| File | Role today | After the rewrite |
|---|---|---|
| `bake/qwencoin_bake.py` | Universal bake. Leanify is on, but `--no-leanify` drops it. Success is a strict-loader-safe multi-index plus an HF server-side copy of the circuit shard. Eight dialects, one shard. | Same command, any `--upstream-repo`. Leanify is not a flag. Success is an in-weight construction for that family. Qwen3.5 keeps `build_qwen35_rv1_merged`. Every other family is a recipe the baker has to derive. Shard copy alone is a failed bake on every family, including Qwen. |
| `bake/leanify_bake.py` | Leanify bake-any-hf. Has both the sidecar (`model-leanify-circuits.safetensors` via `leanify/chip/shard.py`) and the real merge (`build_qwen35_rv1_merged`). | Qwen merge stays. It is no longer the only host the file knows. A new family goes through the derivation below, then the same publish rule: the forward pass reads the circuit, or there is no publish. |
| `bake/test_universal_baker.py` | Locks the current baker. | Delete every assertion that a sidecar file's presence, a HEAD stamp, a bookend, or "unsupported family" is success. A test that passes on `--no-leanify` or on a loader-ignored shard is a broken test. Add a test that a family with no recipe does not publish and does leave a work list. |
| `bake/README.md` | Documents 8 dialects, 252-tensor shard, optional Leanify, zero-disk copy. | Document any-family derivation, the gate, and the Qwen recipe as the first recipe. Delete the closed dialect list and the sentence that says a stock loader may ignore the shard. |

### What the command does, after

```text
python bake/qwencoin_bake.py \
  --upstream-repo <any model, any family> \
  --target-repo <that fleet repo, rewritten in place>
```

Defaults, none of them flags:

1. SHA-256, QWork/1, and Leanify/1 all go in. Missing any one is an error, not a mode.
2. Base tensors stay byte-identical to the checkpoint that was passed in. The baker adds the circuit. It does not restamp the base into a vanilla Qwen, and it does not refuse a base because someone already edited it.
3. If a passing recipe exists for this family, use it. Qwen3.5's recipe is extra Gated DeltaNet + SwiGLU layers, stock `Qwen3_5ForCausalLM`, `build_qwen35_rv1_merged`. That recipe is not applied to a family it does not fit.
4. If no recipe exists, the baker does not exit and does not copy a shard. It derives the net-new work, does that work, and only then is allowed to publish. Derivation is below.
5. `--publish` runs the gate on the staged checkpoint first. Any miss exits non-zero and does not push. A miss on a new family leaves the work list. It does not leave a bookend.
6. Target repos that already exist are updated in place. Do not mint a sibling repo to hide the old sidecar.

`--no-leanify` is deleted. So is any runtime equivalent (`LEANIFY=0`, `in_weights: false` and continue, `leanify-optional` on the RunPod seed plan). A caller who passes the old flag gets a usage error that points at this document, not a quieter bake.

`--dry-run` still does not publish. On a known family it reports the gate. On an unknown family it reports the work list. A dry run that says "unsupported" is a broken dry run.

### Any family: figure out the net-new work

There is no supported-family list. Point the baker at a repo and it does this before it is allowed to call the result a bake:

1. Read the thing that will actually run. Config, layer class, stock loader, `generate()`, the native tool channel, the file format the runtime executes. Not the README.
2. Diff that against recipes that already pass the gate. Name what is the same and what is not.
3. Write the work list for what is not. Typical items, none of them optional once they are on the list: where powers-of-two tensors sit so a stock forward of this family reads them; how this family's tool slot carries `sha256` and `leanify`; how the token trace comes back inside this `generate()`; what to do when the runtime is GGUF-only, MLX-only, fused, MoE, or an SSM and the Qwen layer types do not exist here. The circuit math does not get redesigned. The host wiring does.
4. Do the work. Save the recipe beside the baker so the next checkpoint of this family is not invented twice. A recipe is invalid if the forward pass never touches the circuit.
5. Then the gate. Same seven rows, stock loader of this family. Until they pass, this repo is an open bake. Open means unpublished. It does not mean "stamp the shard so the card is not empty."

"We have never seen this architecture" is the start of step 3. It is not a refusal and it is not permission to ship the Qwen sidecar.

The only time the baker stops short of a construction is the absolute-necessity case: it tried, and this format cannot hold executable tensors at all. That gets the written exception. It still does not get the name.

### Gate the baker actually runs

Before `--publish`, on the staged weights, not on the receipt JSON:

1. The stock class for this family loads the checkpoint. No adapter class. Qwen3.5 is `Qwen3_5ForCausalLM.from_pretrained`. Anything else is that family's stock class, named in the recipe the baker just wrote.
2. Base tensors match the named upstream commit byte for byte.
3. A forward pass reads the circuit tensors. A `model-*-circuits.safetensors` that is never mapped into that pass is a failure, even if its SHA-256 matches `140d1f59…` or the 242-tensor Leanify shard.
4. Fixed `sha256` vectors: token trace matches an independent implementation. 0 wrong.
5. Fixed `leanify` export: teacher-forced trace matches pinned `lean` and `lean4lean` or `nanoda`. 0 wrong. Until P0 is real, this row fails closed. The baker does not publish "Leanify" on a SHA-256-only checkpoint.
6. Node trace invariant is on with no environment variable. The two P1 traps (equality used as a premise with no prior verdict, entailment used the same way) are rejected. Until that node path exists, this row fails closed too.
7. The card written by the baker states upstream commit, bake commit, and the two conformance logs. It does not claim a phase that failed.

Rows 5 and 6 failing closed is the point. The current fleet published because the baker treated a copied shard as a pass. The rewritten baker treats an unproven kernel as a refusal.

### What gets deleted from the success path

- HF server-side copy of `model-qwencoin-circuits.safetensors` or `model-leanify-circuits.safetensors` onto a foreign repo, with zero local base download, reported as a bake.
- Strict-loader-safe layout whose purpose is that the stock loader skips the circuit.
- Retro-repair commits that only bump a git HEAD string in the card.
- Bookend injection (`Add QwenCoin/TensorFold bookends`) as a step in the baker.
- `--mid-thought` as a substitute for the layers. The preface may ship with a passing bake. It is not the bake.

`leanify/chip/shard.py` can still build the index. It cannot be the last step that returns success.

## Disposition of what is already up

Measured against the gate, not against intent. Activity below is the 2026-12-09 Hub feed.

| Line | Last move | Verdict |
|---|---|---|
| `Qwen3.5-0.8B-qwencoin` | In-weight SHA-256 Q8_0 GGUF. Agree/KL numbers re-verified | **Reference host.** Only SHA-256 is started. Lean trace is not shown. Stays the reference. Does not get to bless other repos until rows 5–6 of the gate pass. |
| `Qwen3.5-0.8B-lecore-assimilated` | Same SHA-256 GGUF, on Unicron-filtered weights | **Host, not a special case.** The base stays as it arrived. The circuit still has to be in the weights that run. The assimilated tensors are not the circuit. |
| Other `Qwen3.5-*-qwencoin` (2B, 4B, 9B, 397B, and the rest of that architecture) | Universal-baker stamp, then bookends | **Rebake in place** after the rewritten baker passes the gate on `Qwen3.5-0.8B`. Same target repo. A shared stack fingerprint is not a pass, and the old sidecar commit does not count as already baked. |
| `cadence-9b-Qwencoin`, `prelude-base-Qwencoin` | `Bake … into <someone else's repo>` plus bookends | **Open bake.** The sidecar stamp is not a bake. The baker derives the in-weight construction for that family and republishes in place only after the gate. Until then, take the name off the card. Do not relocate them onto Qwen. |
| HRR set (`holo-llm`, `lecore-hrr-gpt2`, QwQ / Qwen / Llama / Nemotron / Apertus `*-lecore-hrr`, DeepSeek-V4 flash HRR) | `Add QwenCoin/TensorFold bookends` | **Open bake.** Bookends are not a construction. Several cards already say the run died. Take the name off until the baker has a recipe whose forward pass hits the circuit. Do not retro-repair the bookend. |
| MLX and GGUF quants (Gemma, Muse, Seed, Qwen MLX, Inkling IQ4, 763B lecore GGUF) | Bookends, or docs links repeated on Inkling | **Open bake in that format.** The name stays off until the bytes that runtime executes contain the circuit. A sidecar next to a quant is not that. Inkling's doc commits are not a bake. |
| Leanify warrant shard copied as `model-leanify-circuits.safetensors` (~2.51 GB, 242 tensors) onto arbitrary repos | Retro-repair to a git HEAD | **Not conformance.** Spec 01's shard is the compiled circuit for the Qwen3.5 bake, replayable against `lean` and `nanoda`. A byte-identical copy next to a loader that never calls it is a file. |
| Triple Node, HoloSol, NOFLOWERS | Separate products | **Outside this refocus.** Spec non-claims: not Solana, not custody, not a new chain. Do not let those surfaces define what "baked" means. |

## Stop list

Stop today, by deleting them from `bake/qwencoin_bake.py` and `bake/leanify_bake.py` rather than by writing a second tool:

- `--no-leanify`, and the RunPod `leanify-optional` seed path.
- A success return whose only artifact is a copied `model-*-circuits.safetensors`.
- Commit titles `Add QwenCoin/TensorFold bookends` as a fleet operation.
- `Retro-repair in-place to Qwencoin+Leanify HEAD …` on repos that have not passed the gate.
- An "unsupported family" exit. A new family produces a work list, then a construction, then a gate. It does not produce a stamp and it does not produce a refusal.
- New repo ids ending in `-Qwencoin` or `-Leanify` before the gate. Existing ids are rewritten in place. The name comes off the card while the bake is still open.
- Optional mount (`in_weights: false` and continue) on anything that still uses the name.
- Treating download count as evidence the circuit ran.

## Order of work

1. **Rewrite the baker in place.** `bake/qwencoin_bake.py`, `bake/leanify_bake.py`, `bake/test_universal_baker.py`, `bake/README.md`. Any upstream. Known recipe if one passes the gate, otherwise derive the net-new work and do it. `--no-leanify` is gone. Sidecar-only publish fails the tests. "Unsupported family" fails the tests.
2. **Prove the first recipe.** `Qwen3.5-0.8B` into `Qwen3.5-0.8B-qwencoin`, in place, via `build_qwen35_rv1_merged`. SHA-256 trace is already started. The Lean trace and the node traps stay red until they are real, and red means no Leanify claim gets published. This recipe does not become a stamp for other families.
3. **Turn the node invariant on** in the default runtime. No flag. Then that gate row can go green on every family, not just Qwen.
4. **Point the same baker at the rest of the fleet, in place.** Other Qwen3.5 checkpoints reuse the recipe. Everything else (cadence, prelude, HRR, Llama, Gemma, MLX, GGUF, Inkling, DeepSeek) goes through derivation. Publish only when that family's stock forward hits the circuit and the trace is 0 wrong. Until then the name is off and the work list is the artifact.
5. **Quants are not a later dialect.** They are step 4 when the upstream is already a quant. The circuit has to land in the file the runtime executes.

The baker is how the fleet is supposed to be built. It does not get a parallel, and it does not get a family allow-list. It gets a success path that matches the rule on whatever model it was pointed at.

## Non-claims (unchanged)

- Not a model that finds proofs it could not already propose. The base model is the proposer. It is untrusted. The baked layers are the kernel. The point is that the model is not allowed to be its own kernel.
- Not a check of English, and not a classifier of "this sentence was philosophy."
- Not a decision procedure for which axioms are the right ones.
- Not Mathlib, tactics, or the elaborator compiled into weights.
- Not Solana, custody, consensus, or a new chain.
- Not "the model trusts itself more." It trusts itself on a narrower set: kernel-accepted terms, axioms still showing.