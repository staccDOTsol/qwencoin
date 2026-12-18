# Leanify/1 — handoff

Written 2026-12-05 for the next agent (Antigravity / Neon). Read this file first, then the spec texts in [`spec/`](spec/).

## 0. The ask

The user's request, verbatim:

> yo do this: first a bake-any-hf for leanifyand then also I want it bydefault in all our qwencoins; push, update hfs, redeploy nething u need, ser. new hf collection w samples.

The user's standing instruction, verbatim:

> CLAUDE: DO NOT LIMIT MY SPEC BY IMAGINING YOU HAVE THE CAPACITY TO SAY 'too much infra to change this session.' JUST DO IT AS SPECIFIFED

- **Scope.** Implement everything the spec texts say. The only deferral is the Tor onion seed listener infrastructure. The `Transport` / `Channel` / `Collapse` types go in now.
- **Authorized:** pushing to GitHub, updating the Qwencoin Hugging Face repos, creating a new HF collection with samples, and redeploying.
- **Not authorized without asking:** starting paid GPU pods (runpod).

### Spec texts (verbatim copies of the user's pastes)

| File | Content |
|---|---|
| [`spec/00-leanify-1.md`](spec/00-leanify-1.md) | The core spec, §1–§8, plus the request line |
| [`spec/01-warrant-shard.md`](spec/01-warrant-shard.md) | Product framing: "the non-claims are the product"; the demo is "a model withdrawing a step it would have kept" |
| [`spec/02-pure-steps.md`](spec/02-pure-steps.md) | §1 search, §2 sentence check, §3 axiom-set selection, §4 tactics / elaborator / Mathlib, §5 Solana, §6 custody / consensus / ledger, §7 self-trust |
| [`spec/03-nash-agency.md`](spec/03-nash-agency.md) | `Act`, `Game` / `Strategy` / `Match` / `Equilibrium`, strengths, the baked checker, the host proof |
| [`spec/04-positions.md`](spec/04-positions.md) | `Position`, Hold / Endorse / Exercise, `OpenTrick`, teams, information sets, `offchain` |
| [`spec/05-channels.md`](spec/05-channels.md) | Channels, Tor by default, identity collapse |
| [`spec/06-transport-types-and-directive.md`](spec/06-transport-types-and-directive.md) | `Transport := tor \| clearnet` (default tor), `Channel`, `Collapse`, and the directive above |

## 1. Status at a glance

| # | Workstream | State |
|---|---|---|
| 1 | RV32 chip, toolchains, Lean references | **Done** |
| 2 | Resident Lean 4 kernel (C) and its conformance | **Done.** 407/407 files agree with nanoda (exports plus mutants); default mode rejects nothing on t1, PinRef or the six host modules |
| 3 | Kernel trace on the chip, teacher-forced, 0 wrong | **Half done.** The fast evaluator is validated bit-exact. The full t1 replay has **not** been run. See §5 |
| 4 | Pure steps §1–§7 (search, printer, selection, elaborator, Mathlib, Solana, custody / ledger) | Not started; briefs in §6 |
| 5 | Games package (Nash, Positions, Channels), nash_step, host proof | Not started. An agent was launched and stopped before it wrote anything. Brief in §6.5 |
| 6 | `bake/leanify_bake.py`, side shard, default in `qwencoin_bake.py` | Not started; design in §6.7 |
| 7 | Node rails: claim channel, ledger, gates | Not started; design in §6.6 |
| 8 | Push to GitHub | Not done |
| 9 | Update all Qwencoin HF repos | Not done |
| 10 | Publish kernel repo, new HF collection, samples dataset | Not done |
| 11 | Redeploy | Not done |

### Repository state

- **Where:** `C:\Users\User\qwencoin` (WSL: `/mnt/c/Users/User/qwencoin`), GitHub `staccdotsol/qwencoin`, branch `main` at `0ffa2b4`.
- **Untracked:** `leanify/` and `vendor/qwenputer/`.
- **Nothing has been published:** no commit, no push, no HF change, no deploy.
- **First step:** create a branch, e.g. `leanify-1`, and commit `leanify/` and `vendor/qwenputer/` as they are.

## 2. Environment

### Windows host

All building and running happens in WSL:

```
wsl -d Ubuntu-24.04 -e bash -lc '...'
```

- **Machine:** root, 32 cores, 98 GB RAM, about 500 GB free.
- **WSL background jobs:** a job started inside one `wsl ... -lc` call dies when that call returns. Either keep the call alive (a tracked background command that `wait`s), or use `setsid nohup ... > log 2>&1 &`.

### Lean

- **Toolchain:**
  ```
  T=$HOME/.elan/toolchains/leanprover--lean4---v4.36.0
  export PATH=$T/bin:$PATH
  ```
  - The pinned githash is `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`.
  - Core Lean has `Rat` (`Init/Data/Rat`), `omega`, `decide`, `grind` and `simp`. There is no Mathlib.
- **Binaries in `$T/bin`:**
  - `lean`, `lake`.
  - `leanexport` (export format 3.1.0 NDJSON).
  - `nanoda_bin` 0.4.17 (the external reference kernel).
  - `con-leche` / `con-ron` (verified checkers that refuse non-standard axioms).
  - `leanchecker`.
  - `lean4lean` exists but is **broken** ("incompatible header" on oleans). nanoda is the external reference.

### RISC-V

- **Compiler:** `riscv64-unknown-elf-gcc -march=rv32im_zba -mabi=ilp32`. Its libc is picolibc, which only defines `_exit`; our firmware has its own `_start`.
- **Emulator:** `qemu-riscv32 -cpu rv32,zba=true`.
- **Instruction count:**
  ```
  qemu-riscv32 -cpu rv32,zba=true -one-insn-per-tb -d nochain,exec -D /dev/stderr X.qemu.elf 2>&1 >/dev/null | grep -c ^Trace
  ```

### Python and Rust

- **venv:** `~/leanify-work/venv`, installed during this work: numpy 1.26.4, scipy, safetensors, torch (CPU), transformers (`Qwen3_5ForCausalLM` imports).
- **System `python3`:** runs `leanify.lkb`, `leanify.pins` and `leanify.conform` (stdlib only).
- **Rust:** `~/.cargo/bin` (cargo, rustc).

### `~/leanify-work`

| Path | What |
|---|---|
| `bin/lk` | Native kernel, built with the default (large) capacities |
| `bin/lk-small` | Native kernel with the chip's capacities |
| `t1/` | `T1.lean`, `t1.ndjson`, `t1.lkb`, `nanoda.json` (example nanoda config) |
| `six/` | The six host modules: `.lean`, `.olean`, `.names`, minimal-closure `.ndjson`, `.safe.ndjson`, `.lkb`, lk outputs, and `ListDecls.lean` (lists a module's own constants) |
| `pins/` | `PinRef.ndjson` (the 27 pinned builtins Nat…List.cons) |
| `rv/` | `t1.elf` (chip map), `t1.qemu.elf`, `t1trust{,.qemu}.elf` (built with `-DLK_FLAGS=1u`), `t1.ref.txt`, `t1.elf.toks.pkl` (cached t1 trace), scratch artifacts |
| `conform/` | Conformance run outputs |
| `qwenputer/` | Upstream clone of divagr18/qwenputer. It carries the same local RAM patch, uncommitted; never push it upstream. Upstream modules not yet vendored live in `experimental/riscv/chipformer/{rv,q35}/` |
| `lean4export/`, `nanoda_lib/` | Sources, for reference (nanoda's `tc.rs`, `inductive.rs`, `pretty_printer.rs`, …) |

### WSL `~/qwencoin`

- This is the node install (not git): `.venv`, `local.env`, `seed-pod.json`. The runpod pod at `157.157.221.29:56877` is the public **clearnet** seed.
- A `watcher.py` process (royalbtc-settlement-review) runs there. It is not part of this work; leave it alone.

### Exporting a Lean module

```
cd DIR
LEAN_PATH=$T/lib/lean:. lean -o Foo.olean Foo.lean
LEAN_PATH=$T/lib/lean:. lean --run ~/leanify-work/six/ListDecls.lean Foo > Foo.names
LEAN_PATH=$T/lib/lean:. leanexport Foo -- $(cat Foo.names) > Foo.ndjson     # the closure of Foo's own constants
```

Do not export a whole module without the name list: that pulls in all of Init (about 350 MB).

## 3. What exists (`leanify/`, `vendor/qwenputer/`)

### The resident kernel, `leanify/fw/`

- **Shape.** A Lean 4 kernel in freestanding C: one translation unit, no libc, no allocation. The caller hands over the LKB words and one block of working memory and supplies `lk_putc`.
  - `lk.h` holds the API and `lk_config`.
  - `lk.c` includes `lk_base.h` (capacities, overridable with `-D`) and the `.inc` files.
  - The `.inc` files:
    - `lk_core.inc`: levels, expression construction, substitution, natural numbers.
    - `lk_tc.inc`: type inference, whnf, definitional equality. It follows the Lean 4 kernel, with nanoda's choices where the two differ.
    - `lk_ind.inc`: inductives (nested ones included), recursors, quotients.
    - `lk_load.inc`: LKB validation, the working-memory layout and the hash-consing check.
    - `lk_pin.inc`: SHA-256 and declaration pins, which guard the built-in Nat and String arithmetic.
    - `lk_main.inc`: the declaration driver and the verdicts.
- **Verdict lines:**
  - Per declaration: `<record> <name> derived[A,...] | admitted[A,...] | reject(<rule>,e<expr>|-)`.
  - Summary: `decls=N derived=N admitted=N rejected=N [assumed=N]`.
  - The brackets list the axioms the declaration rests on, transitively.
  - An axiom, and an unsafe or partial definition (accepted without a derivation), is `admitted[...]` and lists itself.
- **Flags:**
  - `LKF_TRUST_PRIMS=1` trusts the Nat / String primitives without their pins (nanoda's model).
  - `LKF_PRINT_PINS=2`.
  - `LKF_QUIET=4`.
  - The default mode verifies the 27 pinned builtins by pin digest.
- **Platform files:**
  - `main_native.c` is the host CLI: `lk FILE.lkb [--trust-prims] [--quiet] [--pins] [--first N] [--count N] [--fuel N] [--mem-mb N|--mem-kb N] [--cache-bits N] [--hc-bits N] [--memo-bits N]`. Records before `--first` are assumed, not checked. Run with `ulimit -s unlimited`.
  - `main_rv.c` is the RV32 entry: putchar through `ecall a7=1`, or `write` under `-DQEMU`; exit through `a7=93`.
  - `lkb_blob.S` links the LKB into DROM.
  - `lk_rom.ld` is the chip map: RAM `0x100..0x20000` with a 16 KB stack on top, DROM `0x20000` (128 KB), ROM `0x40000` (256 KB). `lk_qemu.ld` is the same program for qemu.
  - `build_rv.sh FILE.lkb OUT [-D...]` writes `OUT.elf` and `OUT.qemu.elf`.
- **Pins.** `lk_pins.h` is generated (§4). Pin digests v1 are SHA-256 Merkle and alpha-invariant.

### `leanify/` Python and receipts

- `lkb.py`: LKB v2, a lossless binary reframing of export 3.1.0. Commands: `pack`, `unpack`, `check`. It rejects exports that are not hash-consed and checks stream order.
- `pins.py`: the Python twin of the pin digests. Commands: `digests`, `table PinRef.ndjson OUT.h`, `compare EXPORT LK_OUTPUT`. `pins/PinRef.lean` is the pinned builtins' source.
- `conform.py`: lk against nanoda with mutants. It also drops unsafe and partial defs for nanoda, which refuses them.
- `receipts/conform/{t1,slot,cartel,qwork,bft,p4i,bis}.txt`: conformance outputs (all agree).
- `receipts/chip/fastir-validate-t1.json`: fastir equals `ir.evaluate` on every dim at every position. It covers a 3000-token prefix, the same prefix in 3 carried pieces, and 3 mid-run snapshots, with all predictions right.

### The chip, `leanify/chip/`

- `__init__.py`: `modules()` puts the vendored chipformer on the path and sets the RAM to 2^15 words (128 KB).
- `fastir.py`: the same function as `chipformer.q35.ir.evaluate` with every exactness check, restructured for speed. It uses a column-major residual, compiled linear forms, a token-feature cache and vectorised key decoding.
- `replay.py`: the chunked, parallel, teacher-forced replay of a firmware's whole trace, plus `--validate`.
- **Circuit size:** 17 layers, 2679 dims, 195 heads (128 RAM heads in 8 sublayers), 42,014 FFN units.

### `vendor/qwenputer/`

- **Source:** a subset of divagr18/qwenputer (MIT), commit `0cab570`, `experimental/riscv/chipformer`.
- **Local change:** `leanify-ram.patch` makes the RAM size a parameter. See `NOTICE.md`.
- **Missing:** `rv/hf.py`, which `rv/firmware.py` imports. Vendor it, together with the merge / bridge / mute modules (§6.7), from the upstream clone.

## 4. Reproduce what is done

```
# native kernel
cd /mnt/c/Users/User/qwencoin/leanify/fw && gcc -O2 -g -std=gnu11 -Wall -Wextra -Wno-unused-function -o ~/leanify-work/bin/lk lk.c main_native.c
#   small variant: add -DAUXN=64u -DUNDO_CAP=512u -DMAXT=16u -DMAXC=64u -DMAXIX=64u, output ~/leanify-work/bin/lk-small

# pack and check (expect: mp, two_two derived[]; Permitted admitted[Permitted]; perm_mono derived[Permitted])
cd /mnt/c/Users/User/qwencoin && ulimit -s unlimited
python3 -m leanify.lkb pack ~/leanify-work/t1/t1.ndjson /tmp/t1.lkb && ~/leanify-work/bin/lk /tmp/t1.lkb

# conformance against nanoda, with mutants (repeat for the six: ~/leanify-work/six/*.ndjson)
python3 -m leanify.conform ~/leanify-work/t1/t1.ndjson --mutants 50

# pins table (rerun whenever PinRef or the digest rules change)
python3 -m leanify.pins table ~/leanify-work/pins/PinRef.ndjson leanify/fw/lk_pins.h

# RV32 firmware for one LKB; qemu output must equal native output
leanify/fw/build_rv.sh ~/leanify-work/t1/t1.lkb ~/leanify-work/rv/t1          # add -DLK_FLAGS=1u for trust-prims
qemu-riscv32 -cpu rv32,zba=true ~/leanify-work/rv/t1.qemu.elf

# fastir against the IR evaluator (took 10.5 min with unconstrained BLAS threads; pin them to 1)
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.chip.replay ~/leanify-work/rv/t1.elf --validate
```

### Measured

| Measurement | Value |
|---|---|
| t1, default mode, reference machine (128 KB) | 5,514,052 instructions, the same as qemu |
| t1 trace | 10,633,724 tokens |
| t1, trust-prims | about 1.33M instructions (pin SHA-256 hashing is about 4.2M of the 5.5M) |
| `ir.evaluate` | about 66 tokens/s |
| fastir | throughput not yet measured |

## 5. Next action: the full t1 replay (step 3)

```
cd /mnt/c/Users/User/qwencoin
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 setsid nohup \
  ~/leanify-work/venv/bin/python -m leanify.chip.replay ~/leanify-work/rv/t1.elf \
  --workers 30 --chunk 100000 --sub 16384 --out leanify/receipts/chip/replay-t1.json \
  > ~/leanify-work/rv/replay-t1.log 2>&1 &
```

- **Expected result:** about 56 chunks, `tokens` ≈ 10.63M, `"wrong": 0`.
- **Progress:** each chunk prints one line to stderr.
- **Bottleneck to watch:** the parent process runs the Python reference machine through all 5.5M instructions while it hands out chunks, so that may dominate the wall time. If it does, cache the per-chunk snapshots, or run `t1trust.elf` (1.33M instructions) as an extra, faster receipt.
- **If a chunk reports wrong > 0:** its `first_wrong` entries give the chunk, the position and the wanted / got tokens. Reproduce with `validate()`-style code on that snapshot.

## 6. Remaining work: scope and acceptance

A "pure step baked like SHA-256" is freestanding C firmware for the chip. It counts as baked when all three hold:

1. Native and qemu builds agree with a reference implementation on vectors, 0 wrong.
2. The chip's teacher-forced replay of its trace reports 0 wrong.
3. Where a Lean statement is involved, the theorem is checked by both lk and nanoda: `derived[...]` with standard axioms at most. No `native_decide`, `bv_decide` or `ofReduceBool`, which add `Lean.ofReduceBool` / `Lean.trustCompiler`.

Put JSON receipts in `leanify/receipts/<area>/` and a README per area with claims, reproduce commands and non-claims.

Workstreams 6.1–6.5 are independent and can run in parallel. 6.1 owns the kernel translation unit; nobody else edits `leanify/fw/lk*.inc`.

### 6.1 Kernel steps — §1, §2, §3, §4 tactic / elab, and the §7 check

These live in the kernel translation unit, `leanify/fw/`. Add mode switches to `lk_config` and to both platform mains.

- **§2 `canonical(type)`.** The pinned printer applied to the kernel normal form. The trusted sentence is byte-equal to the print. A one-character edit fails.
  - Define the normal form. Suggested: instantiated, β/ζ-normal, mdata stripped, no δ.
  - Binder names in the print **must be alpha-invariant**, e.g. depth-indexed. lean4export dedups expressions with `Expr.eqv`, which ignores binder names, so names in an export are not reliable.
  - Write a Python twin. Prints must agree on every type in t1, PinRef and the six.
  - Round trip: the print is explicit Lean syntax that pinned `lean` elaborates back to the same kernel term (export it and compare).
- **§1 `search_step(agenda, goal, fuel) → goal'` and `tactic_step`.**
  - A deterministic enumerator over intro, apply, exact, rfl, constructor, cases on Nat / Eq, and rewrite by a named lemma.
  - The agenda order comes from the proposer and is untrusted. A fair agenda is complete under the pinned fuel.
  - Every candidate is kernel-checked.
  - It emits either the found term with its verdict, or `search_exhausted`, which is never a premise.
  - Suite: every theorem with a derivation under the fuel is found, and the emitted terms check on nanoda and re-elaborate in pinned lean.
- **§4 `elab_step`.**
  - A pinned surface fragment: name resolution against the node environment, fuel-bounded unification for implicit arguments, and universe constraints as a small unification step.
  - Acceptance: on a corpus, the surface terms elaborate to the same kernel terms as pinned lean (compare exports).
- **§3 axiom-set selection.** Inputs are candidates S₀…Sₙ (hashed), a charter C and an optional preference.
  - `consistent[F](S)`: the search does not derive False within fuel F.
  - `covers(S,C)`: every item of C is `derived[S]`.
  - `minimal`: dropping an axiom loses a charter item (shown by a checked countermodel term), or the axiom is not required.
  - With a preference, the least passing S is `selected[S]`. With none, there is no pick.
  - A type derived under every admissible S becomes `derived[]` relative to the candidate-list hash.
  - Tests are the spec's "Holds when" clauses verbatim.
- **§7 check.** A new span that, together with the environment, searches to False within fuel is `reject`.
- **Must still hold:** 407/407 conformance, default-mode verdicts unchanged, ROM ≤ 256 KB, bss plus stack ≤ 128 KB, qemu equal to native, and a chip replay of one small trace per mode with 0 wrong.

### 6.2 Mathlib by warranted replay (§4)

1. Get the Mathlib commit whose `lean-toolchain` is `v4.36.0` and run `lake exe cache get`.
2. `leanexport` all of Mathlib.
3. Compute `H = sha256(export)` with the resident SHA-256: the firmware SHA, or qwencoin's `hashformer.executor.sha256`. Cross-check with hashlib. A pin-Merkle root over declarations is the per-declaration path.
4. Build a cite tool. It pulls one declaration plus the bodies its δ-reduction needs and checks each against H: a mismatch is `reject`, and an absent name cannot be cited. Then it kernel-checks.
5. Acceptance:
   - lk and nanoda agree on ≥ 200 sampled Mathlib theorems.
   - A mutated body is rejected.
   - Optionally, a whole-Mathlib replay in parallel ranges (`--first` / `--count`; the prefix is assumed). `main_native.c` may need to mmap the LKB to share memory across processes.

### 6.3 Solana as a package (§5)

Paths: `leanify/solana/`, `leanify/fw/steps/solana/`, `leanify/receipts/solana/`.

- **Slices:**
  - An sBPF instruction step: pin the solana-sbpf version and the legacy semantics; cover ALU64/32, JMP, LDX/ST/STX, lddw and exit, with the reference's error codes.
  - Agave's fee function: signature fee plus prioritization fee with Agave's rounding; pin the crate and version and cite the function.
  - Lamport conservation: u128 sums.
- **Lean:** for each slice, `spec_step` from the documented semantics, `circuit_step` as an exact transcription of the firmware algorithm, and a theorem `circuit_step = spec_step`.
- **Vectors:** at least 20k sBPF, 2k fee and 2k conservation vectors. The Rust reference (calling the pinned crates), native C, qemu and Lean evaluation all agree, 0 wrong. Replay one trace per slice on the chip.
- **IO:** bound by the SHA-256 of the input bytes.
- **README:** state that an unbaked slice cannot be cited, and that gossip, sockets and blocks are not pure and so not baked.

### 6.4 Custody and consensus (§6)

- **Signature verification.** BIP340 Schnorr verify firmware (secp256k1 plus SHA-256 tagged hashes).
  - Vectors: the official `bip-0340/test-vectors.csv`, a Python reference, and the node's own signer (`rails/tools.py` uses `C.sign`; find the implementation under `graph/` / `tools/`).
  - Also random sign-then-verify vectors and mutations. 0 wrong.
- **`permitted(payload)`.** A Lean term under the escrow and quorum modules: `ergo/lean4-proofs/p4i-escrow/P4IEscrowConservation.lean` and `bft-quorum/BFTQuorumSafety.lean`.
  - For each concrete payload, generate `theorem … : permitted p := by decide` and have lk and nanoda check it.
- **`valid_vote`.** The resident form of the bft-quorum vote rule, in the same per-instance shape.
- **Gates** (wired in rails, §6.6):
  - The node signs only if both the signature trace and the `permitted` trace accept, and the signed bytes include the warrant hash.
  - No vote is gossiped without a `derived` `valid_vote` for it.

### 6.5 Games package, nash_step and host proof

Paths: `leanify/games/`, `leanify/fw/steps/nash/`, `leanify/receipts/games/`. Specs: `spec/03` through `spec/06`.

- **Types:**
  - `Game`: finite players and actions, `Rat` payoffs. An extensive game adds information sets.
  - `Strategy`: information set → action. Beliefs about other players and about Nature are strategies too.
  - `Match`: the profile evaluated on the payoff, plus every unilateral deviation.
  - `Equilibrium`: a match certificate with one of four strengths:
    - `BestReply τ`, which keeps τ;
    - `Dominant`;
    - `PureNash`;
    - `MixedNash k`: two-player, exact Rat, supports ≤ k, indifference checked.
- **Lemmas:**
  - Dominant implies PureNash.
  - PureNash implies best reply to the partners.
  - A singleton-support mixed equilibrium is the pure one.
  - Weakening is allowed and strengthening is impossible, as a theorem or a type fact.
- **`Act (G) (σ) (c)`:** tagged with the strength and `hash(G)`. Define a canonical encoding plus SHA-256 in Lean so the hash is a Lean term.
- **`Position`:** `talk | live (G)(σ)(c)(h : σ.me = Hold) | closing (T : OpenTrick)(c) | done (G)(σ)(c)(w : Witness)`.
  - Intensities Hold / Endorse / Exercise, with their revocability.
  - `OpenTrick := contract : Policy; endorsements : Party → Option Witness; open : count < contract.k`.
  - Policies: k-of-n, k-of-k, and decaying schedules where the clock is a Nature move.
  - Conflicting tricks cannot both be exercised.
  - The three information sets.
  - The `offchain` versus enforceable tag.
  - A finite menu is required.
  - Prove the broken traces: silence is not a signature, and a hold is not a spend.
- **Channels:**
  - `Transport := tor | clearnet` with `tor` as the default constructor.
  - `Channel := Transport × Kind`.
  - `Collapse := seats ↦ Player`, named in the certificate.
  - `Position` carries (channel, collapse, intensity).
  - A clearnet dial, an addr advertisement or a clearnet-seed fetch writes `clearnet`. The public seed `157.157.221.29:56877` is clearnet.
  - **Omitting the field is "unspecified", not Tor.** Make that a type distinction with a theorem.
  - Queued is not inscribed, and mempool is not spent.
- **Checker:** `check : Game → Profile → Strength → Bool`, plus a support-enumeration finder (untrusted; its output is re-checked). The host proof is `check G σ s = true ↔ Equilibrium s G σ`.
- **Firmware `nash_step`:** exact rationals as a bounded bignum (overflow is a reject), the deviation scan, mixed verification, the finder, and `SHA-256(encode G)`.
- **Acceptance:**
  - At least 500 vectors, classic and random: C, Lean and a Python `Fraction` reference all agree.
  - qemu equals native.
  - Two chip replays with 0 wrong.
  - The package export is accepted by lk, and conformance (with mutants) agrees with nanoda.

### 6.6 Node rails

Hook into `rails/` (`rails/tools.py` `Node`, `rails/runtime.py` `Session._run`) and the signing and gossip paths.

- **Claim channel.** Only kernel verdict tokens carry trust.
  - A claim-channel item that is not `derived[]` / `derived[S]` is dropped.
  - A tool payload whose justification is a math, logic or rule statement must match a prior `derived` span in the same stream; the match is byte equality with the canonical print (§2).
  - Asserting a claim without the call is a rejected trace.
  - `admitted[S]` is debt, not trust.
  - A later token that drops S is a broken trace.
- **Ledger.**
  - `E₀` = the pinned kernel-theory hash. Suggested: SHA-256 over the lean githash, the pins table and the kernel firmware hash.
  - `E_{n+1} = sha256(E_n ‖ verdict)`, computed by the resident SHA-256 circuit (`hashformer.executor.sha256`, as `t_sha256` uses).
  - Rollback is a new entry. A replay tool must detect a mutated entry.
- **Environment.** It grows only by derived verdicts. A contradiction check (§6.1, §7) runs before each extension. Trusted sentences are exactly the canonical prints of the environment.
- **Gates:**
  - Custody: signature trace plus `permitted` trace, and the warrant hash inside the signed bytes.
  - Votes: `valid_vote`.
  - Positions: the certificate must carry (channel, collapse, intensity). The clearnet seed is `clearnet`.
- **Samples for the HF dataset:**
  - a `reject(rule, idx)` followed by a withdrawal — "a model withdrawing a step it would have kept";
  - `derived[]`;
  - `derived[S]` with S kept;
  - `admitted[S]`;
  - `search_exhausted` not relied upon;
  - a tool call refused for lacking a warrant;
  - `selected[S]` and no-pick cases;
  - positions on tor versus clearnet.

### 6.7 Bake: `bake/leanify_bake.py` and the qwencoin default

Mirror the existing qwencoin design. Read `bake/README.md` and `bake/qwencoin_bake.py`; the constants are at lines 57–66.

- **Side shard.** `model-leanify-circuits.safetensors` holds the chip layers, from vendored `q35/emit.py` `emit_layers` plus `rv/tiny.py`'s embedding and final norm, prefixed `leanify.chip.`. It also holds the kernel firmware image (the ELF or its ROM words) and a metadata JSON: memory map, circuit stats, firmware SHA-256, pins table digest, LKB version, lean githash and nanoda version.
- **Indexes.** Add `leanify-circuits.safetensors.index.json`. The base `model.safetensors.index.json` stays strictly base-only. `model.merged.safetensors.index.json` covers base, qwencoin circuits and leanify, collision-checked.
- **Config.** `config.json` gets an additive `"leanify"` descriptor.
- **Template.** Add a `leanify` tool in the same slot as `sha256` (`rails/tools.py` `TOOLS`; `hashformer.textspec.TOOL` is the sha256 schema) and a claim-channel preface. Use the existing dialect injectors: `bake_template` and its helpers. The model card carries the non-claims (`spec/00` §8, `spec/01`).
- **Who answers a call.**
  - Any HF model: the node's executor, exactly like `t_sha256` (`rails/tools.py:356`). It builds the chip from the shard as a stock `Qwen3_5ForCausalLM` (`rv/tiny.py` shape), writes the firmware snapshot plus the span's LKB into the DROM state (`ref.Machine(..., drom=...)` → `core.snapshot` → `rv/hf.py` `inject`), and decodes greedily.
  - Qwen3.5 merged models: in-stream, like sha256. Chip tokens with ids ≥ the text vocab are circuit-owned in `rails/runtime.py`.
  - Vendor upstream's `rv/merge.py` (the "rv1" layout: chip layers first, Qwen widened, text features in chip dims, `<tool_call>` flags, chip tokens appended as `<|rv:FAM:p|>` specials, Qwen muted on chip tokens), `rv/bridge.py`, `q35/merge.py`, `q35/bridge.py`, `q35/mute.py`, `rv/chat.py` and `rv/hf.py`. Extend `vendor/qwenputer/NOTICE.md`.
- **Per-call input.** `main_rv.c` currently links the LKB at build time. For per-call spans, read a length-prefixed LKB from DROM base instead, or relink per call.
- **Default.** Make leanify part of `qwencoin_bake.py`'s default pipeline (shard, tool, preface, indexes). Update `bake/README.md` and `bake/test_universal_baker.py`.

### 6.8 Publish and redeploy

1. **Commit and push.** Branch, commit, push to `staccdotsol/qwencoin`, open a PR and merge it.
2. **Redeploy (CI).** `.github/workflows/publish.yml` publishes `tools/publish.py code` (`CODE = tools, graph, rails, hashformer, tests, sdk`) to `ACCOUNT/qwencoin` on merge to main, and the pods pick it up within 10 minutes. **Add `leanify`, `bake` and `vendor/qwenputer`** to `CODE`, the workflow `paths` and the `compileall` list if the pods need them.
3. **HF token.** `tools/publish.py` `api()` finds the token (env `HF_TOKEN` or local key files). Never print, log or copy it.
4. **HF repos to update.**
   - Enumerate them exactly with `HfApi().list_models(author=<account>)`; the list below is from memory.
   - `Qwen3.5-{0.8B,2B,4B,9B,27B}-qwencoin` (`MODELS`; `tools/publish.py` names them `{who}/Qwen3.5-{size}-qwencoin`).
   - Qwen3.6-35B-A3B, Qwen3-Coder-30B-A3B-Instruct, Qwen3-4B-Instruct-2507, Qwen3.5-397B-A17B-FP8, DeepSeek-V3.1, GLM-5.3-Flash and gpt-oss-120b, each `-Qwencoin`.
   - The Ergo-* Qwencoin repos (e.g. `staccs/Ergo-dspark-Qwencoin`, `staccs/Ergo-mxfp8-Qwencoin`), the Inkling QWork repos, and `staccs/qwencoin`.
   - Use `qwencoin_bake.py bake --publish` (server-side `CommitOperationCopy`, zero-disk).
5. **New HF content:**
   - a kernel repo: the leanify shard, firmware, receipts and spec;
   - a "Leanify" collection;
   - a samples dataset (§6.6).

## 7. Gotchas

- **BLAS threads.** Pin numpy's BLAS to one thread (`OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1`). Unpinned, the validation spent 214 minutes of system time spinning.
- **Alpha-invariance.** Anything used for identity (pins, printer, hashes) must ignore binder names, binder info and the let `nondep` flag. A binder-sensitive pin once made all six closures reject by cascade.
- **nanoda's parser rules.**
  - It refuses duplicate Name / Level / Expr records.
  - Back-references must be contiguous.
  - It does not support mdata.
  - Its Expr equality includes binder names, style and nondep.
  - LKB and the kernel loader enforce hash-consing to match.
- **Chip details.**
  - Mid-run snapshots must be at record boundaries with `0 < n < N_MAX−1`, and each restart begins with `GO`.
  - The circuit cannot be pickled (lambdas), so each worker builds it (~3.4 s).
  - `ir.evaluate(kernel=True)` needs torch.
- **Picolibc `exit`.** Freestanding startup that calls `exit` needs a global `exit` doing `ecall 93`; picolibc only has `_exit`.

## 8. Judgment calls already made, which the next agent may revisit

- **Unsafe and partial definitions** are `admitted[self]`, not derived.
- **Default mode** verifies the pinned builtins by digest. `--trust-prims` reproduces nanoda's trust of the Nat / String primitives.
- **Chip RAM is 128 KB** (2^15 words). It holds 96 KB of kernel working memory plus a 16 KB stack. The 128 KB DROM caps one span's LKB, which is one declaration plus its δ-bodies; the node feeds bodies per span.
- **External reference.** It is nanoda; lean4lean's bundled binary is broken. Pinned `lean` is the other oracle: it produced and accepted every export.
