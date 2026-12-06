# Verification Receipts — Workstream 6.5 (Games, Positions, Channels, `nash_step`, Host Proof)

See [`leanify/games/README.md`](../../games/README.md) for architecture, full reproduce commands, and explicit non-claims.

## Receipts

| File | Summary |
|---|---|
| [`lean-conformance.json`](lean-conformance.json) | Full 6-module Lean 4 package (`GamesAll.ndjson`, 4,754 decls) checked by `lk` (`decls=4754 derived=4727 admitted=27 rejected=0`, zero forbidden axioms) and `leanify.conform --mutants 50` (**51/51 agree** with `nanoda_bin`, 0 disagreements), plus verdicts for 36 key theorems including Host Proof `check_iff_equilibrium`. |
| [`vectors.json`](vectors.json) | **756/756 vectors, 0 wrong** across Python `Fraction` (`ref.py`), native C (`nash_step`), Lean 4 (`EvalCli.lean`), and 80 static QEMU RV32 ELFs; **3/3** bounded bignum overflow rejections; **12/12** Position & Channel certificate tests; **5/5** dynamic DROM (`nash_dyn.elf`) tests on `chipformer.rv.ref.Machine`. |
| [`firmware-sizes.json`](firmware-sizes.json) | `riscv64-unknown-elf-size` and SHA-256 digests for `pd_pure_nash.elf` (16,913 B ROM), `mp_mixed_nash.elf` (16,959 B ROM), and `nash_dyn.elf` (16,872 B ROM); all 36,880 B RAM including 16 KB stack (ROM <= 256 KB, RAM <= 128 KB). |
| [`chip-replay-pure-nash.json`](chip-replay-pure-nash.json) | Teacher-forced chip replay (`leanify.chip.fastir, check=True`) of `pd_pure_nash.elf`: 29,349 instructions, 47,769 tokens, **47,767/47,767 positions checked, `wrong: 0`**, `exit: 0`, `fault: null`. |
| [`chip-replay-mixed-nash.json`](chip-replay-mixed-nash.json) | Teacher-forced chip replay (`leanify.chip.fastir, check=True`) of `mp_mixed_nash.elf`: 59,934 instructions, 84,921 tokens, **84,917/84,917 positions checked, `wrong: 0`**, `exit: 0`, `fault: null`. |
