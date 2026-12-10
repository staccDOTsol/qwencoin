# The Baker (`qwencoin_bake.py`, `leanify_bake.py`)

Binding contract: [`FLEET-REFOCUS.md`](FLEET-REFOCUS.md). Read it before changing the success path.

One circuit, any model. The circuit has to be in the weights a stock forward pass of that family
actually executes, and it is on by default. There is no supported-family list, no optional mount, no
sidecar success path, and no bookend that covers for a construction that is not finished.

## The rule, in one table

| Piece | Always |
|---|---|
| Host | Whatever `--upstream-repo` is. Any model, any family. Reference recipe: `Qwen3.5-0.8B` |
| Loader | The stock class for that family. `Qwen3_5ForCausalLM` only when the upstream is Qwen3.5 |
| Construction | Known recipe if one passes the gate, otherwise the baker derives the net-new work |
| SHA-256 | In-weight. Token trace matches an independent implementation, 0 wrong |
| QWork/1 | In-weight integer pass |
| Leanify/1 | Same bake, not a flag. Lean 4 kernel step on export 3.1.0 |
| Call | That family's native tool slot, inside the same `generate()` |
| Enforcement | Node trace invariant, default on |
| Names | `Qwencoin` and `Leanify` only after the seven gate rows pass on that commit |

## The seven gate rows

Every row runs on the staged checkpoint, and `--publish` refuses on any miss. Rows 5 and 6 fail
closed until the kernel trace and the node invariant actually exist.

1. The stock class for this family loads the checkpoint. No adapter class.
2. Base tensors byte-identical to the checkpoint that was passed in. No rename, no widening, no
   rescale, no mute.
3. A forward pass reads the circuit tensors: they are added to the loader weight map, for every
   required component (`sha256`, `qwork`, `leanify`). A `model-*-circuits.safetensors` that the
   loader index never maps is a failure.
4. Fixed `sha256` vectors: token trace matches an independent implementation, 0 wrong.
5. Fixed `leanify` export: teacher-forced trace matches pinned `lean` and `lean4lean` or `nanoda`,
   0 wrong.
6. Node rejects the two P1 traps with the invariant on and no environment variable.
7. The card states upstream commit, bake commit, and the two conformance results, and claims no
   phase that failed.

Conformance receipts are plain JSON files read from the staged directory or `--conformance-dir`:

| File | What it must say |
|---|---|
| `SHA256-CONFORMANCE.json` | `{"vectors": N, "wrong": 0, "implementation": "..."}` |
| `LEANIFY-CONFORMANCE.json` | `{"export_version": "3.1.0", "teacher_forced": true, "full_vocabulary": true, "wrong": 0, "checkers": ["lean4lean" or "nanoda"], "lean_githash": "..."}` |
| `NODE-CONFORMANCE.json` | `{"env_required": false, "traps": [{"id": "equality_premise", "verdict": "reject"}, {"id": "entailment_premise", "verdict": "reject"}]}` |

A missing receipt is a pending row, and a pending row is not a pass. Every receipt must also carry
a `subject` block (`weights_sha256` over the staged config, tokenizer and weight shards). The gate
recomputes it, so a hand-written JSON does not count. Write receipts with `bake/conformance.py`:

```bash
python bake/conformance.py sha256 --model-dir <staged> --out <staged>
python bake/conformance.py node   --repo <staged> --out <staged>
python bake/conformance.py leanify --model-dir <staged> --out <staged>   # exits 2 until the token trace exists
```

`bake/P1-CONFORMANCE-FINDINGS.md` records what exists and what does not. The node's two P1 traps
are not wired into the node today, so the `node` receipt cannot be produced and row 6 stays red.

## One command

```bash
python bake/qwencoin_bake.py bake \
  --upstream-repo Qwen/Qwen3.5-0.8B \
  --target-repo staccs/Qwen3.5-0.8B-qwencoin \
  --out-dir ./staged/Qwen3.5-0.8B-qwencoin
```

Defaults, none of them flags:

1. SHA-256, QWork/1 and Leanify/1 all go in. Missing any one is an error, not a mode.
2. Base tensors stay byte-identical to the checkpoint that was passed in.
3. A passing recipe for that family is used. Qwen3.5's recipe is `bake/recipes/qwen3_5.json`
   (Gated DeltaNet + SwiGLU layers executed by stock `Qwen3_5ForCausalLM`).
4. No recipe: the baker writes `BAKE-WORKLIST.json` and does not publish. It does not copy a shard
   and it does not exit with "unsupported family".
5. `--publish` runs the gate on the staged checkpoint first. A miss exits non-zero and pushes nothing.
6. Existing target repos are rewritten in place. No sibling repo, no `-v2` entrypoint.

`--no-leanify` is deleted. Passing it is a usage error that points at `FLEET-REFOCUS.md`.

## Any family: the derivation

Point the baker at a repository and it reads what will actually run: config, layer classes, the
stock loader, `generate()`, the native tool channel, and the file format. It then diffs that
against recipes that already pass the gate, writes the blocking work list for what is not, and
does the work. Typical work items, none optional once listed:

- where powers-of-two tensors sit so a stock forward of this family reads them;
- how this family's tool slot carries `sha256(hex)` and `leanify(fragment)`;
- how the token trace comes back inside the same `generate()`;
- what to do when the runtime is GGUF-only, MLX-only, fused, MoE, or an SSM;
- how the base stays byte-identical while the circuit is added.

The circuit math does not get redesigned. The host wiring does. A new recipe is saved in
`bake/recipes/` beside the baker so the next checkpoint of that family is not invented twice.
Until the gate passes, the repo is an open bake: the name is off the card and the work list is the
artifact.

The only time the baker stops short is the absolute-necessity case in the spec: the construction
was tried, and the format physically cannot hold tensors that a stock forward executes. That gets
a written exception with an owner and an expiry, and it still does not get the name.

## What a staged bake contains

- The constructed checkpoint: `config.json`, tokenizer files, and the safetensors shards that the
  stock loader reads. The circuit is in those shards, not in a file beside them.
- `BAKE-GATE.json`: the seven rows with status and evidence.
- `BAKE-WORKLIST.json`: present whenever the gate is open.
- `QWENCOIN-BAKE-MANIFEST.json` (or `LEANIFY-BAKE-MANIFEST.json`): commits, family, construction,
  staged file hashes, publish plan, and the gate.
- The upstream license files, byte for byte.
- A model card generated from the gate, not from marketing copy.

## Subcommands

| Subcommand | What it does |
|---|---|
| `bake-shard` | Build or validate the canonical `model-qwencoin-circuits.safetensors` component |
| `bake-template` | Detect the native tool slot and bake the claim-channel preface (the call, not the circuit) |
| `bake-repo` | Stage an in-place bake and run the gate |
| `bake` | `bake-shard` when inputs are given, then the construction, then the gate, then optional publish |
| `gate` | Re-run the seven rows on an already staged checkpoint (exit 0 only on a full pass) |

## Tests

```bash
python bake/test_universal_baker.py
python bake/fleet_audit.py --author staccs --out-dir fleet-audit   # every repo, work list per host
```

Covered: the 61-tool catalog, template baking across all dialects with explicit-`tools` parity,
shard validation, and the fleet contract: unknown family writes a work list and does not publish,
sidecar-only layouts fail row 3, a metadata-only host is an open bake, `--no-leanify` is a usage
error, and a green gate is reachable only with added tensors in the loader map plus all three
conformance receipts.

## Non-claims

Unchanged. Not a model that finds proofs it could not already propose, not an English checker, not
a decision procedure for axioms, not Mathlib or tactics in weights, not Solana or custody or a new
chain, and not "the model trusts itself more". It trusts itself on a narrower set: kernel-accepted
terms, axioms still showing.
