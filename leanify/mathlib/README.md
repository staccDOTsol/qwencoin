# Leanify/1 Mathlib by Warranted Replay

<!-- LEANIFY_BOOKEND_TOP_START -->
> **A notary inside the forward pass.** Mathlib is not a pile of weights to recite from memory. It is a hash-committed library whose theorems are cited, authenticated by the resident SHA-256 circuit, and replayed inside the resident Lean 4 kernel on demand.
>
> **The model proposes. The shard disposes.** Any mid-thought citation of a Mathlib theorem pulls the declaration and its delta-reduction dependency bodies, verifies every body against the library warrant hash `H` and 21-level Pin-Merkle root, checks the resulting LKB slice on the compiled kernel, and emits a verdict carrying `H`. A one-bit body edit or an invented theorem name is rejected before a single step relies on it.
<!-- LEANIFY_BOOKEND_TOP_END -->

Implementation of **Workstream 6.2 (Mathlib by Warranted Replay, `spec/02-pure-steps.md` section 4)**.

## Pinned Artifacts and Cryptographic Commitments

| Field | Value |
|---|---|
| Mathlib4 tag / commit | `v4.36.0` (`fc4f59e577feb1a4956671bc04ac18aaaf8cd842`) |
| Lean 4 toolchain | `v4.36.0` (`611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`) |
| Export format | `lean4export` 3.1.0 NDJSON (5 self-contained shards) |
| Mathlib modules | `8,713` |
| Indexed unique declarations | `721,845` (`524,582` theorems, `187,271` defs, `7,129` inductives, `2,855` opaques, `4` axioms, `4` quots) |
| Indexed unique constants | `739,178` |
| Cross-shard LKP1 pin checks | `1,059,999` / `1,059,999` bit-exact (`0` mismatches) |
| Total export bytes | `17,089,839,977` bytes (`306,788,172` NDJSON lines) |
| Concatenated `export_sha256` | `e5e4209d949d13f18949d74ee06a14cc59144a7140bb728dd5be6958489cf26f` |
| Pin-Merkle root (`21` levels) | `3f5c0ccdf02d56bcb609cd077fd0e054af03a0a2dd6edc4907e8790d04ad6e43` |
| Library warrant hash `H` | `22defc9558225c9f3667531b292d315e0fdf9f8c32a91bb0cf9b266694d333cd` |

## Package Contents

- [`sha.py`](sha.py): Resident SHA-256 circuit wrapper (`hashformer.executor.sha256` / `exec/libqsha.so`) with bit-for-bit cross-checks against `hashlib.sha256`, plus domain-separated Pin-Merkle leaf/node hashing (`\x00MLK1`, `\x01MLK1`) and proof verification.
- [`mlib_index.c`](mlib_index.c): Streaming C11 indexer for format-3.1.0 NDJSON exports. Computes the exact firmware SHA-256 (matching `leanify/fw/lk_pin.inc` verbatim), writes dense record offset tables, computes alpha-invariant LKP1 pin digests matching `leanify/pins.py` and `lk --pins` bit-for-bit, and builds the binary Pin-Merkle tree (`MKT1`).
- [`index.py`](index.py): Single-file (`build`) and multi-part (`merge`) index builder. Cross-checks every shard's firmware SHA-256 against `hashlib.sha256`, verifies 100% cross-shard LKP1 pin agreement, constructs the unified `decls.sqlite` and `merkle_tree.bin`, verifies sampled Merkle proofs and the 4,096-byte export prefix on the resident SHA-256 circuit, and computes library warrant `H` via the resident SHA-256 circuit.
- [`cite.py`](cite.py): CLI and Python API (`MathlibStore`, `cite`, `mutate_target_body`, `mutate_dep_body`). Extracts one declaration plus its transitive and delta-reduction dependency bodies, recomputes LKP1 pin digests from actual slice bytes, verifies warrant `H` and Pin-Merkle inclusion proofs via the resident SHA-256 circuit, packs to LKB v2 (`leanify.lkb`), checks with `lk --pins`, verifies `lk`'s printed `pin=` matches, and emits a JSON verdict carrying `H`.
- [`verify_mathlib.py`](verify_mathlib.py): Parallel stratified dual-oracle acceptance runner (`lk --pins` vs `nanoda_bin`, mutation rejections, absent declaration rejections) writing receipts into `leanify/receipts/mathlib/`.
- [`test_mathlib.py`](test_mathlib.py): Fast unit test suite covering resident SHA-256 vs `hashlib`, Merkle proof accept/reject, and end-to-end citation + mutation + absent-name rejection.

## Claims

1. **Authenticated library warrant:** `H = resident_sha256(canonical_warrant_bytes)` commits to the pinned Mathlib4 `v4.36.0` commit, Lean `v4.36.0` githash, all 5 format-3.1.0 shard SHA-256s (each cross-checked bit-for-bit between the firmware SHA-256 algorithm and `hashlib.sha256`), concatenated `export_sha256`, and the 21-level Pin-Merkle root over all `721,845` declarations. Both `H` and sampled inclusion proofs are computed by the resident SHA-256 circuit (`hashformer.executor.sha256` / `exec/libqsha.so`) and match `hashlib.sha256` bit-for-bit.
2. **Dual-oracle conformance on Mathlib theorems:** `220` sampled Mathlib theorems across `29` distinct Mathlib subject areas pass `cite.py` (`derived[...]`, `merkle_verified=true`, `warrant_verified=true`, `lk_pin_matches=true`) and agree `220/220` (`0` disagreements) between `lk` and `nanoda_bin`, using standard axioms at most (`propext`, `Classical.choice`, `Quot.sound`).
3. **Tamper and absence rejection:** Mutating a cited theorem body (`10/10`) or a delta-reduction dependency `def` body (`10/10`) fails Pin-Merkle verification via the resident SHA-256 circuit and returns `verdict="reject", rule="hash_mismatch"`. Citing any absent declaration (`5/5`) returns `verdict="reject", rule="absent_decl"`.
4. **Teacher-forced chip replay:** Cited Mathlib theorem `Function.diag_injective` (`Mathlib.Logic.Function.Defs`, cited with `--full-expr-circuit --verify-all-proofs`, `7,088` B LKB, `8` declarations, `derived[]`) compiles with `leanify/fw/build_rv.sh` (`ROM=185,396 B <= 256 KB`, `BSS+stack=115,360 B <= 128 KB`), matches `qemu-riscv32` and native `lk` byte-for-byte, and replays on `leanify.chip.replay` (`fastir, check=True`) across `463,777` RV32 instructions (`711,121` token positions checked) with `wrong=0` and `fault=null`.

## Reproduce Commands

```bash
# 1. Unit tests (resident SHA-256, Merkle proofs, cite + mutation/absent rejections)
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m unittest leanify.mathlib.test_mathlib -v

# 2. Cite a Mathlib theorem from the indexed store
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.mathlib.cite Function.diag_injective \
  --index ~/leanify-work/mathlib/index \
  --full-expr-circuit --verify-all-proofs

# 3. Verify rejection on mutated body, mutated delta-dep, and absent declaration
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.mathlib.cite Function.diag_injective \
  --index ~/leanify-work/mathlib/index --mutate-body
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.mathlib.cite Function.diag_injective \
  --index ~/leanify-work/mathlib/index --mutate-dep
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.mathlib.cite Mathlib.NonExistent.FakeTheorem \
  --index ~/leanify-work/mathlib/index

# 4. Run >= 200-theorem dual-oracle acceptance suite (lk + nanoda_bin)
T=$HOME/.elan/toolchains/leanprover--lean4---v4.36.0
export PATH=$T/bin:$PATH
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.mathlib.verify_mathlib \
  --index ~/leanify-work/mathlib/index \
  --module-map ~/leanify-work/mathlib/module_map.tsv \
  --out leanify/receipts/mathlib --count 220 --workers 6 --seed 42

# 5. Build RV32 firmware for cited Function.diag_injective and replay on the chip
leanify/fw/build_rv.sh \
  ~/leanify-work/mathlib/rv/cited_Function_diag_injective.lkb \
  ~/leanify-work/mathlib/rv/cited_Function_diag_injective
qemu-riscv32 -cpu rv32,zba=true \
  ~/leanify-work/mathlib/rv/cited_Function_diag_injective.qemu.elf
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.chip.replay \
  ~/leanify-work/mathlib/rv/cited_Function_diag_injective.elf \
  --workers 4 --chunk 100000 --sub 16384 \
  --out leanify/receipts/mathlib/chip-replay.json
```

## Non-Claims

- **Not a full neural-circuit SHA-256 pass over 17.09 GB of raw NDJSON:** Hashing `17.09 GB` sequentially through the token-by-token neural SHA-256 circuit (`~7.2 KB/s`) is not claimed. Full-file hashing of all 5 shards uses the exact freestanding firmware SHA-256 algorithm (`lk_pin.inc`) cross-checked bit-for-bit against `hashlib.sha256`, while the compiled neural SHA-256 circuit (`hashformer.executor.sha256` / `exec/libqsha.so`) computes and cross-checks library warrant `H`, the 4,096-byte export prefix, every cited declaration's LKP1 record digest, and every verified Pin-Merkle inclusion proof.
- **Not a whole-Mathlib kernel replay:** All `721,845` safe declarations are exported, LKP1 pin-digested, and committed into the Pin-Merkle tree, and `220` stratified theorems across `29` Mathlib areas are dual-oracle kernel-checked (`lk` + `nanoda_bin`). Replaying all `721,845` declarations through `lk` or the RV32 chip is not claimed.
- **Single-span chip capacity:** The RV32 chip's 128 KB DROM and 96 KB working RAM bound any single on-chip replay span. Large Mathlib closures (> 128 KB LKB) are checked on native `lk` and `nanoda_bin`; chip replay is demonstrated on cited `Function.diag_injective` (`7,088` B LKB).
- **Safe declarations only:** `leanexport` (without `--export-unsafe`) excludes `5,591` `unsafe`/`partial` meta and tactic declarations. Excluded declarations cannot be cited and are rejected as `absent_decl`.
- **Standard Lean axioms:** Theorems that rest on `propext`, `Classical.choice`, or `Quot.sound` report those axioms explicitly in `axioms`; Mathlib soundness itself is relative to Lean 4's kernel and those axioms.

<!-- LEANIFY_BOOKEND_BOTTOM_START -->
> *You don't get a wiser model. You get a model whose Mathlib citations carry a cryptographic library hash, refuse tampered or invented bodies, and replay on a kernel that does not trust the proposer.*
>
> **Explore Leanify/1:** [Leanify Collection](https://huggingface.co/collections/staccs/leanify-6b14afe133d79537dcc10c04) | [Kernel Repo (`staccs/Leanify-1-Kernel`)](https://huggingface.co/staccs/Leanify-1-Kernel) | [Samples Dataset (`staccs/leanify-1-samples`)](https://huggingface.co/datasets/staccs/leanify-1-samples) | [Source (`staccdotsol/qwencoin`)](https://github.com/staccdotsol/qwencoin)
<!-- LEANIFY_BOOKEND_BOTTOM_END -->
