# Leanify/1 Mathlib Warranted Replay Receipts

<!-- LEANIFY_BOOKEND_TOP_START -->
> **Verifiable receipts, not prose assurances.** Every hash, dual-oracle theorem verdict, tamper rejection, and teacher-forced chip replay trace for Mathlib4 `v4.36.0` is recorded here as machine-checkable JSON.
>
> **The model proposes. The shard disposes.** Any citation of Mathlib4 `v4.36.0` is anchored to library warrant hash `H`, authenticated against the 21-level Pin-Merkle tree over all `721,845` safe declarations via the resident SHA-256 circuit, and checked by the resident Lean 4 kernel.
<!-- LEANIFY_BOOKEND_TOP_END -->

Machine-generated receipts for **Workstream 6.2 (Mathlib by Warranted Replay, `spec/02-pure-steps.md` section 4)**.

## Receipt Inventory

| File | Summary |
|---|---|
| [`export-manifest.json`](export-manifest.json) | Mathlib4 `v4.36.0` (`fc4f59e577feb1a4956671bc04ac18aaaf8cd842`), `8,713` Mathlib modules, `721,845` unique declarations (`739,178` constants) across 5 format-3.1.0 shards (`17,089,839,977` B), `1,059,999/1,059,999` cross-shard LKP1 pin checks (`0` mismatches), firmware SHA-256 == `hashlib.sha256`, `export_sha256`, 21-level `merkle_root`, and resident SHA-256 circuit warrant `H` (`125,947` circuit tokens). |
| [`sampled-theorems.json`](sampled-theorems.json) | Stratified sample (`seed=42`) of **`220` Mathlib theorems across `29` Mathlib subject areas**: `220/220` accepted by `lk --pins` (`derived[...]`, `merkle_verified=true`, `warrant_verified=true`, `lk_pin_matches=true`), `220/220` accepted by `nanoda_bin`, **`0` disagreements**, standard axioms only (`0` non-standard axioms). |
| [`rejection-tests.json`](rejection-tests.json) | **`20/20` mutations rejected** (`10` target theorem body mutations + `10` delta-reduction dependency `def` body mutations, all `reject(hash_mismatch)` with `merkle_verified=false`) and **`5/5` absent declarations rejected** (`reject(absent_decl)`). |
| [`cited-chip-theorem.json`](cited-chip-theorem.json) | Full citation verdict for `Function.diag_injective` (`Mathlib.Logic.Function.Defs`) cited with `--full-expr-circuit --verify-all-proofs`: `derived[]`, `8` declarations (`4` delta-reducible defs), `7,088` B LKB, `pin_digest=f4ff7f59...d286` matching `lk --pins`, `merkle_proof_depth=20`, `333,760` resident SHA-256 circuit tokens. |
| [`chip-replay.json`](chip-replay.json) | Full teacher-forced chip replay (`leanify.chip.replay`, `leanify.chip.fastir, check=True`, `--workers 4`) of `cited_Function_diag_injective.elf` (`build_rv.sh` default full-pin mode, `ROM=185,396 B`, `BSS+stack=115,360 B`): `463,777` RV32IM+Zba instructions, `5` chunks, `711,126` tokens, **`711,121` positions checked, `wrong: 0`, `fault: null`, `exit: 0`**, output byte-identical to `qemu-riscv32` and native `lk`. |

## Key Checksums

- **Mathlib4 commit (`v4.36.0`):** `fc4f59e577feb1a4956671bc04ac18aaaf8cd842`
- **Lean 4 githash (`v4.36.0`):** `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`
- **Concatenated `export_sha256`:** `e5e4209d949d13f18949d74ee06a14cc59144a7140bb728dd5be6958489cf26f`
- **21-level `merkle_root`:** `3f5c0ccdf02d56bcb609cd077fd0e054af03a0a2dd6edc4907e8790d04ad6e43`
- **Library warrant hash `H`:** `22defc9558225c9f3667531b292d315e0fdf9f8c32a91bb0cf9b266694d333cd`

## Reproduce

See [`leanify/mathlib/README.md`](../../mathlib/README.md) for the exact commands to re-run the unit suite, individual citations, mutation/absence checks, the 220-theorem dual-oracle acceptance suite, and the RV32 chip replay.

## Claims and Non-Claims

- **Claimed:** Complete export and Pin-Merkle indexing of `721,845` safe declarations across all `8,713` Mathlib4 `v4.36.0` modules; bit-exact resident SHA-256 circuit verification of `H`, sampled Merkle proofs, and every cited theorem + delta-reduction dependency; `220/220` dual-oracle (`lk` + `nanoda_bin`) agreement with `0` disagreements and standard axioms only; `20/20` mutation rejections and `5/5` absent-name rejections; and `0`-wrong teacher-forced chip replay (`711,121` positions checked) of cited `Function.diag_injective`.
- **Not claimed:** Token-by-token neural SHA-256 execution over all `17.09 GB` of raw NDJSON (firmware SHA-256 + `hashlib.sha256` cover the full 17.09 GB stream, while the neural circuit covers `H`, the 4,096-byte prefix, cited LKP1 preimages, and Merkle inclusion proofs); whole-Mathlib kernel replay of all `721,845` declarations; on-chip replay of LKB slices exceeding the chip's 128 KB DROM / 96 KB RAM; or citation of `unsafe`/`partial` declarations omitted by `leanexport`.

<!-- LEANIFY_BOOKEND_BOTTOM_START -->
> *You don't get a wiser model. You get a model whose reasons can be replayed by someone who does not trust it, and whose Mathlib citations carry a verifiable library hash.*
>
> **Explore Leanify/1:** [Leanify Collection](https://huggingface.co/collections/staccs/leanify-6b14afe133d79537dcc10c04) | [Kernel Repo (`staccs/Leanify-1-Kernel`)](https://huggingface.co/staccs/Leanify-1-Kernel) | [Samples Dataset (`staccs/leanify-1-samples`)](https://huggingface.co/datasets/staccs/leanify-1-samples) | [Source (`staccdotsol/qwencoin`)](https://github.com/staccdotsol/qwencoin)
<!-- LEANIFY_BOOKEND_BOTTOM_END -->
