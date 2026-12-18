# Leanify/1 — Solana Receipts (`leanify/receipts/solana/`)

Verification receipts for Workstream 6.3 (`spec/02` §5). See [`leanify/solana/README.md`](../../solana/README.md) for pinned crate versions, claims, non-claims, and full reproduction commands.

| File | Scope | Key Verdict |
|---|---|---|
| `vectors.json` | 4-way cross-oracle agreement (Rust, Native C, QEMU-RV32, Lean 4) | 20,480 sBPF + 2,500 fee + 2,500 lamport, **0 wrong** |
| `proofs.json` | Lean 4 `circuit_step = spec_step` proofs & hygiene | 0 forbidden tactics/axioms, 0 rejected on `lk` & `nanoda_bin` |
| `conform-sbpf.json` | `lk` vs `nanoda_bin` on `Sbpf.ndjson` + 20 mutants | 21/21 agree, 0 disagreements |
| `conform-fee.json` | `lk` vs `nanoda_bin` on `Fee.ndjson` + 20 mutants | 21/21 agree, 0 disagreements |
| `conform-lamport.json` | `lk` vs `nanoda_bin` on `Lamport.ndjson` + 20 mutants | 21/21 agree, 0 disagreements |
| `firmware-and-replays.json` | RV32 ELF sizes + chip replay output cross-check vs Rust/QEMU | ROM <= 11.3 KB, RAM <= 16.4 KB, global `exit`, all outputs match |
| `replay-sbpf.json` | RV32 chip replay (`sbpf_trace.elf`, `fastir check=True`) | 31,041 insns, 62,785 positions checked, **wrong: 0** |
| `replay-fee.json` | RV32 chip replay (`fee_trace.elf`, `fastir check=True`) | 7,885 insns, 16,008 positions checked, **wrong: 0** |
| `replay-lamport.json` | RV32 chip replay (`lamport_trace.elf`, `fastir check=True`) | 16,516 insns, 32,588 positions checked, **wrong: 0** |
