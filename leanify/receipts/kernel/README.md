# Leanify/1 Kernel Pure Steps Receipts (`leanify/receipts/kernel/`)

Machine-verifiable receipts for Workstream 6.1 (`spec/02-pure-steps.md` sections 1-4, 7, `HANDOFF.md` section 6.1): mode switches in the freestanding resident Lean 4 kernel (`leanify/fw/`), mmap LKB reading (`main_native.c`), dynamic DROM firmware (`-DLK_DROM_DYNAMIC`, `lk_dyn.elf`), Python twins (`leanify/canonical.py`, `leanify/steps.py`), dual-oracle verification (`lean` v4.36.0 + `nanoda_bin` 0.4.17), and teacher-forced RV32 chip replays (`fastir check=True`, `wrong == 0`).

## Receipts

| Receipt | Contents | Result |
|---|---|---|
| `conformance-407.json` | 407-case `leanify.conform` vs `nanoda_bin` (t1 + 6 host modules + mutants) + byte-identical default verdicts on t1, PinRef, and all 6 host modules | **407/407 agree**, 0 disagreements, 8/8 default verdicts unchanged |
| `canonical.json` | §2 `canonical(type)` C vs Python (`leanify/canonical.py`) across t1, PinRef, and all 6 host modules + exact & 1-char edit sentence equality + Lean v4.36.0 round-trip re-elaboration | **13,999/13,999 types** byte-for-byte identical (0 mismatches); 1-char edit rejected; **10/10** Lean v4.36.0 round-trips exact |
| `search-tactic.json` | §1 `search_step` (17 derivable across all 7 tactics + reversed/adversarial agendas, 4 unprovable -> `search_exhausted`) + §4 `tactic_step` (6 tactic scripts) + dual-oracle re-check | **17/17** found, **4/4** `search_exhausted`, **6/6** tactic scripts OK, **23/23** emitted proof terms accepted by pinned Lean v4.36.0 AND `nanoda_bin` |
| `elab.json` | §4 `elab_step` surface fragment (name resolution, fuel-bounded implicit arg unification, universe constraint unification) compared against pinned Lean v4.36.0 exports | **18/18** surface terms match pinned Lean v4.36.0 identically |
| `select-envcheck.json` | §3 `select_axioms` (`consistent[F]`, `covers`, `minimal`, checked countermodel, pinned preference vs no-pick, universal & non-universal intersection relative to candidate-list SHA-256) + §7 `env_check` | All 4 `spec/02` §3 "Holds when" clauses + §7 consistent & contradicting span/env rejection verified |
| `firmware-sizes-qemu.json` | RV32IM+Zba section sizes (ROM <= 256 KB, RAM+stack <= 128 KB), `lk_dyn.elf` (`rodata = 0 B`), and `qemu-riscv32 == native` byte-for-byte parity across all 6 modes | `lk_dyn.elf`: ROM `170,212 B` (<= 256 KB), RAM+stack `106,716 B` (<= 128 KB), DROM rodata `0 B`; **6/6** modes `qemu == native` |
| `replay-canonical.json` | Chip replay (`fastir check=True`) of `tiny_canonical.elf` (§2 sentence check) | `39,299` insns, `60,197` positions checked, **`wrong: 0`** |
| `replay-search.json` | Chip replay (`fastir check=True`) of `tiny_search.elf` (§1 `search_step`) | `52,165` insns, `74,215` positions checked, **`wrong: 0`** |
| `replay-tactic.json` | Chip replay (`fastir check=True`) of `tiny_tactic.elf` (§4 `tactic_step`) | `52,275` insns, `74,100` positions checked, **`wrong: 0`** |
| `replay-elab.json` | Chip replay (`fastir check=True`) of `tiny_elab.elf` (§4 `elab_step`) | `49,592` insns, `70,904` positions checked, **`wrong: 0`** |
| `replay-select.json` | Chip replay (`fastir check=True`) of `tiny_select.elf` (§3 `select_axioms`) | `158,620` insns, `250,417` positions checked, **`wrong: 0`** |
| `replay-env_check.json` | Chip replay (`fastir check=True`) of `tiny_env_check.elf` (§7 `env_check` contradiction reject) | `50,749` insns, `73,334` positions checked, **`wrong: 0`** |

## Claims Verified Here

1. **Unchanged Lean 4 kernel conformance:** Adding all 6 pure-step modes, mmap LKB reading, and `-DLK_DROM_DYNAMIC` leaves default-mode (`LKM_CHECK = 0`) verdicts byte-for-byte identical across `t1`, `PinRef`, and all 6 host modules, and preserves **407/407** agreement with `nanoda_bin` 0.4.17 across exports and mutants.
2. **§2 `canonical(type)`:** The resident C printer (`leanify/fw/lk_canon.inc`) and Python twin (`leanify/canonical.py`) produce byte-identical alpha-invariant β/ζ-normal explicit Lean 4 syntax across all 13,999 types in `t1`, `PinRef`, and the 6 host modules. A 1-character edit fails the resident byte-equality sentence checker. Pinned Lean v4.36.0 re-elaborates canonical prints back to the exact same kernel terms.
3. **§1 `search_step` & §4 `tactic_step`:** The resident deterministic enumerator and metavariable tactic engine (`leanify/fw/lk_search.inc`) cover `intro`, `apply`, `exact`, `rfl`, `constructor`, `cases` (`Nat`/`Eq`/`False`/`Or`/`And`), and `rewrite` (forward & `<-` by named lemma/hyp). Untrusted agenda permutations do not break completeness under pinned fuel; every candidate is kernel-checked before emission; unprovable goals emit `search_exhausted` (exit 1, never a premise); all 23 emitted proof terms re-elaborate in pinned Lean v4.36.0 and pass `nanoda_bin`.
4. **§4 `elab_step`:** The resident pinned surface fragment (`leanify/fw/lk_elab.inc`) performs environment name resolution, fuel-bounded implicit-argument/hole unification, and universe constraint unification, matching pinned Lean v4.36.0 exports on 18/18 corpus terms and kernel-checking every result.
5. **§3 `select_axioms` & §7 `env_check`:** `leanify/fw/lk_select.inc` hashes candidates, candidate lists, and charters with resident SHA-256; rejects inconsistent (`consistent[F]`), charter-missing (`covers`), and non-minimal (`minimal`) axiom sets; picks the least passing set under pinned preference (`selected[S:hash]`) and refuses to pick (`no_pick`) when multiple sets pass without preference; promotes universal consequences to `derived[]` relative to the candidate-list hash; and rejects environment extensions that derive `False` within fuel (`env_check reject(contradiction)`).
6. **RV32 & Chip Exactness:** `lk_dyn.elf` places firmware `.rodata` in RAM so all 128 KB of DROM (`0x20000..0x40000`) is free for `[word_count, words...]` or extended `LKDM` headers; ROM <= 256 KB and RAM+stack <= 128 KB; `qemu-riscv32 == native == lk_dyn` byte-for-byte on all 6 modes; all 6 per-mode teacher-forced chip replays (`fastir check=True`) total `603,167` checked token positions with **`wrong: 0`**.

## Reproduce Commands

```bash
# 1. Build native kernel (with mmap LKB) and dynamic DROM RV32 firmware
cd leanify/fw
gcc -O2 -g -std=gnu11 -Wall -Wextra -Wno-unused-function -o ~/leanify-work/bin/lk lk.c main_native.c
gcc -O2 -g -std=gnu11 -Wall -Wextra -Wno-unused-function \
  -DAUXN=64u -DUNDO_CAP=512u -DMAXT=16u -DMAXC=64u -DMAXIX=64u \
  -o ~/leanify-work/bin/lk-small lk.c main_native.c
bash ./build_rv.sh --dynamic ~/leanify-work/rv/lk_dyn
riscv64-unknown-elf-objdump -h ~/leanify-work/rv/lk_dyn.elf

# 2. Verify 407/407 nanoda conformance (example: t1 + 150 mutants; repeat for six)
cd ../..
python3 -m leanify.conform ~/leanify-work/t1/t1.ndjson --mutants 150 --lk ~/leanify-work/bin/lk

# 3. Verify C vs Python canonical(type) byte equality
~/leanify-work/bin/lk ~/leanify-work/t1/t1.lkb --canonical > /tmp/c_canon.txt
python3 -m leanify.canonical ~/leanify-work/t1/t1.ndjson --compare /tmp/c_canon.txt

# 4. Run a per-mode chip replay (repeat for canonical, search, tactic, elab, select, env_check)
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.chip.replay \
  ~/leanify-work/rv/kernel-steps/tiny/tiny_canonical.elf \
  --workers 4 --chunk 12000 --sub 8192 \
  --out leanify/receipts/kernel/replay-canonical.json
```

## Non-Claims (`spec/00` §8, `spec/02`)

- **Bounded search only:** `search_step` and `env_check` are fuel-bounded over the pinned finite tactic set (`intro`, `apply`, `exact`, `rfl`, `constructor`, `cases`, `rewrite`). `search_exhausted` and `consistent[F]` are bounded-fuel facts, never absolute unprovability or absolute consistency proofs.
- **No English / prose checking:** `canonical(type)` checks strict byte equality against the canonical print of a kernel-checked type; paraphrases or fluent English prose are never trusted.
- **Pinned surface fragment only:** `elab_step` elaborates the pinned surface fragment (name resolution, implicit-arg unification, universe constraints), not the full Lean 4 C++ elaborator, typeclass synthesis, or macro expander.
- **Axioms remain explicit debt:** `select_axioms` never certifies an axiom set as true of the world; conclusions under a selected set retain its hash (`selected[S:hash]`), and unlabeled trust (`derived[]`) is strictly limited to intersection consequences relative to the candidate-list hash.
