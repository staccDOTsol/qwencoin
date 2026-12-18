# Leanify/1 — Solana as a Package (spec/02 §5)

Solana is a client of the resident Lean 4 kernel in two pure steps:
1. **Runtime slices baked as freestanding RV32IM+Zba C firmware** (`leanify/fw/steps/solana/`), each binding its IO bytes via resident FIPS 180-4 SHA-256 and teacher-forced replayed on the RV32 chip (`leanify.chip.replay`, `fastir check=True`, `wrong == 0`).
2. **Lean 4 equivalence packages** (`leanify/solana/{Sbpf,Fee,Lamport}.lean`), each defining `spec_step` (from documented Solana/Agave semantics), `circuit_step` (exact transcription of the firmware algorithm), and proving `theorem circuit_step_eq_spec_step : circuit_step = spec_step` in core Lean `v4.36.0` (no `sorry`, no `native_decide`, no `bv_decide`, no `ofReduceBool`, standard axioms at most), checked by both `lk` and `nanoda_bin` with mutants.

## Pinned Versions & Cited Reference Functions

| Component | Pinned Version | Cited Function / Semantics |
|---|---|---|
| `solana-sbpf` | `=0.29.0` (default features disabled) | `solana_sbpf::interpreter::Interpreter::step` (`SBPFVersion::V0` legacy semantics), `EbpfError::discriminant` (`src/error.rs`), `MemoryMapping` bounds & `StackAccessViolation` (`src/memory_region.rs`) |
| `solana-fee` | `=4.4.2` (`agave-unstable-api`) | `solana_fee::calculate_signature_fee` (`src/lib.rs`) |
| `solana-compute-budget` | `=4.4.2` (`agave-unstable-api`) | `ComputeBudgetLimits::get_prioritization_fee` (`src/compute_budget_limits.rs`) |
| `solana-fee-structure` | `=4.1.0` | `FeeDetails::new(...).total_fee()` (`src/lib.rs`) |
| `solana-transaction-context` | `=4.4.2` (semantics reference) | `TransactionContext::pop` lamport conservation (`src/transaction.rs:537-554`, exact `u128` pre/post sums cross-checked with `i128` delta) |
| `sha2` | `=0.10.9` | FIPS 180-4 SHA-256 over raw input bytes (IO warrant binding) |
| Lean 4 | `v4.36.0` (`611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`) | Core Lean only; `leanexport` 3.1.0 NDJSON |
| External kernel | `nanoda_bin` `0.4.17` | Conformance oracle alongside resident `lk` |
| RV32 toolchain | `riscv64-unknown-elf-gcc -march=rv32im_zba -mabi=ilp32` | Freestanding firmware (`lk_rom.ld` / `lk_qemu.ld`), global `exit` via `ecall 93`; `qemu-riscv32 -cpu rv32,zba=true` |

## Baked Slices & Claims

### 1. sBPF Legacy (V0) Instruction Step (`Sbpf.lean`, `sbpf_step.h`)
- **Claim:** On a 192-byte canonical state (`regs[0..12]`, `due_insn_count`, `instruction_meter`, 16-byte RO text at `0x1_0000_0000`, 64-byte RW input memory at `0x4_0000_0000`), `sbpf_step` executes one legacy `SBPFVersion::V0` instruction covering:
  - `LDDW` (`0x18`)
  - `LDX` (`B`/`H`/`W`/`DW`: `0x71`, `0x69`, `0x61`, `0x79`)
  - `ST` (`B`/`H`/`W`/`DW`: `0x72`, `0x6a`, `0x62`, `0x7a`)
  - `STX` (`B`/`H`/`W`/`DW`: `0x73`, `0x6b`, `0x63`, `0x7b`)
  - `ALU32` (all 27 V0 opcodes including V0 sign-extension on `ADD32`/`SUB32`/`MUL32`, zero-extension on `NEG32`/`MOV32`/`ARSH32`/etc., and `LE`/`BE` with `16`/`32`/`64` validation)
  - `ALU64` (all 25 V0 opcodes)
  - `JMP64` (all 23 unconditional/unsigned/signed conditional branch opcodes)
  - `EXIT` (`0x95`, root frame `call_depth == 0`)
  - Exact `EbpfError` discriminants: `DivideByZero (4)`, `ExecutionOverrun (6)`, `ExceededMaxInstructions (8)`, `AccessViolation (11)`, `StackAccessViolation (12)`, `InvalidInstruction (13)`, `UnsupportedInstruction (14)`, and `VerifierError (16)` for verifier-enforced runtime preconditions (`dst/src > 10`, truncated `LDDW`, immediate div/mod by 0, `CALL_REG`).
- **Proof:** `Leanify.Solana.Sbpf.circuit_step_eq_spec_step : circuit_step = spec_step` proves the firmware's unsigned bit-twiddling (`sext16`/`sext32` masks, XOR sign-flip signed compare, unsigned mask arithmetic right shifts vs `Int.ediv`, unsigned `StackAccessViolation` range check vs `Int.tdiv`, overflow-free memory bounds, and byte-swap masks) equals the mathematical specification.
- **Vectors & Replay:** 20,480 vectors agree 0 wrong across Rust (`solana-sbpf 0.29.0`), Native C, QEMU-RV32, and Lean 4; chip replay `sbpf_trace.elf` (ROM 11,312 B, RAM+stack 16,384 B) checks 62,785 tokens with `wrong == 0`.

### 2. Agave Fee Function (`Fee.lean`, `fee_step.h`)
- **Claim:** On a 52-byte canonical input (`num_transaction_signatures`, `num_ed25519_signatures`, `num_secp256k1_signatures`, `num_secp256r1_signatures`, `lamports_per_signature`, `compute_unit_price`, `compute_unit_limit`), `fee_step` computes Agave's exact saturating signature fee, ceiling-rounded prioritization fee (`ceil(price * limit / 1_000_000)` clamped to `u64::MAX`), and saturating total fee using explicit 3-limb base-`2^32` arithmetic (no `__uint128_t` required on RV32).
- **Proof:** `Leanify.Solana.Fee.circuit_step_eq_spec_step : circuit_step = spec_step` proves the 3-limb base-`2^32` multiply-add-divide and saturating `UInt64` operations equal the unbounded `Nat` ceiling-division and clamping specification.
- **Vectors & Replay:** 2,500 vectors agree 0 wrong across Rust (`solana-fee 4.4.2` + `solana-compute-budget 4.4.2` + `solana-fee-structure 4.1.0`), Native C, QEMU-RV32, and Lean 4; chip replay `fee_trace.elf` (ROM 7,828 B, RAM+stack 16,384 B) checks 16,008 tokens with `wrong == 0`.

### 3. Lamport Conservation (`Lamport.lean`, `lamport_step.h`)
- **Claim:** On a canonical account balance vector (`n <= 256`, `pre[0..n]`, `post[0..n]`), `lamport_step` accumulates exact 128-bit unsigned sums `(hi, lo)` and checks `pre_sum == post_sum`, catching naive 64-bit wraparound traps.
- **Proof:** `Leanify.Solana.Lamport.circuit_step_eq_spec_step : circuit_step = spec_step` proves the `(hi, lo)` carry-addition loop equals exact `Nat` summation mod `2^128`, and `conservation_exact_no_overflow` proves zero overflow for any list of length `< 2^64` (including all `n <= 256`).
- **Vectors & Replay:** 2,500 vectors agree 0 wrong across Rust, Native C, QEMU-RV32, and Lean 4; chip replay `lamport_trace.elf` (ROM 3,044 B, RAM+stack 16,384 B) checks 32,588 tokens with `wrong == 0`.

## Non-Claims

- **Unbaked slices cannot be cited:** Any Solana rule, instruction, syscall, precompile, fee-market rule, or runtime check that has not been baked into a verified firmware slice and checked Lean equivalence theorem **cannot be cited as if it had been baked**.
- **Impure node components are NOT baked:** Gossip, sockets, QUIC/UDP networking, RPC servers, banking stage, TowerBFT consensus, leader schedules, and block production are not pure functions and are **not baked**; they remain on the node.
- **sBPF slice boundaries:** Multi-frame call stacks (`CALL_REG`), external syscalls (`CALL_IMM`), ELF loading/relocation, JIT compilation, SBPF V1–V4 instruction-set extensions, and SVM account loading/rent/CPI orchestration are outside the single-instruction `SBPFVersion::V0` pure slice.
- **IO binding scope:** Resident SHA-256 binds the output verdict to the exact input bytes supplied to the circuit. Authenticity or freshness of those input bytes relative to live Solana RPC/validators is outside the circuit's claim.

## Reproduce

Run all commands in WSL / Linux from the repository root (`$REPO`):

```bash
export PATH="$HOME/.cargo/bin:$HOME/.elan/toolchains/leanprover--lean4---v4.36.0/bin:$PATH"
export CARGO_TARGET_DIR="$HOME/leanify-work/solana/target"
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
VDIR="$HOME/leanify-work/solana/vectors"
BDIR="$HOME/leanify-work/solana/bin"
LDIR="$HOME/leanify-work/solana/lean-build"

# 1. Build pinned Rust reference crate, generate vectors (20,480 / 2,500 / 2,500) & run Rust oracles
(cd leanify/solana/ref-rs && cargo build --release)
REF="$CARGO_TARGET_DIR/release/leanify-solana-ref"
"$REF" gen "$VDIR"
"$REF" sbpf    "$VDIR/sbpf_vectors.bin"    > "$VDIR/sbpf.rust.out"
"$REF" fee     "$VDIR/fee_vectors.bin"     > "$VDIR/fee.rust.out"
"$REF" lamport "$VDIR/lamport_vectors.bin" > "$VDIR/lamport.rust.out"

# 2. Build native C, QEMU batch RV32, and DROM-embedded chip/QEMU RV32 firmwares
bash leanify/fw/steps/solana/build_solana_rv.sh "$VDIR" "$BDIR"
for s in sbpf fee lamport; do
  "$BDIR/${s}_native" "$VDIR/${s}_vectors.bin" > "$VDIR/${s}.c.out"
  qemu-riscv32 -cpu rv32,zba=true "$BDIR/${s}_batch.qemu.elf" < "$VDIR/${s}_vectors.bin" > "$VDIR/${s}.qemu.out"
  diff -u "$VDIR/${s}.rust.out" "$VDIR/${s}.c.out"
  diff -u "$VDIR/${s}.rust.out" "$VDIR/${s}.qemu.out"
done

# 3. Compile Lean 4 specs & proofs, export closures, check with lk + nanoda_bin + leanify.conform
T="$HOME/.elan/toolchains/leanprover--lean4---v4.36.0"
mkdir -p "$LDIR"
cp leanify/solana/{Fee,Lamport,Sbpf,EvalVectors}.lean "$LDIR/"
(cd "$LDIR" && for m in Fee Lamport Sbpf; do
  LEAN_PATH="$T/lib/lean:." lean -o "${m}.olean" "${m}.lean"
  LEAN_PATH="$T/lib/lean:." lean --run "$HOME/leanify-work/six/ListDecls.lean" "$m" > "${m}.names"
  LEAN_PATH="$T/lib/lean:." leanexport "$m" -- $(cat "${m}.names") > "${m}.ndjson"
done)
ulimit -s unlimited
for m in Fee Lamport Sbpf; do
  python3 -m leanify.lkb pack "$LDIR/${m}.ndjson" "$LDIR/${m}.lkb"
  ~/leanify-work/bin/lk "$LDIR/${m}.lkb" > "$LDIR/${m}.lk.out"
  python3 -m leanify.conform "$LDIR/${m}.ndjson" --mutants 20 --seed 1 --json \
    > "leanify/receipts/solana/conform-${m,,}.json"
done

# 4. Evaluate all 25,480 vectors in compiled Lean 4 (asserting circuit_step == spec_step) & diff vs Rust
(cd "$LDIR" && for m in Fee Lamport Sbpf EvalVectors; do
  LEAN_PATH="$T/lib/lean:." lean -c "${m}.c" "${m}.lean"
done && leanc -O2 -o eval_vectors Fee.c Lamport.c Sbpf.c EvalVectors.c)
for s in sbpf fee lamport; do
  "$LDIR/eval_vectors" "$s" "$VDIR/${s}_vectors.bin" "$VDIR/${s}.lean.out"
  diff -u "$VDIR/${s}.rust.out" "$VDIR/${s}.lean.out"
done

# 5. Teacher-forced RV32 chip replays (1 trace per slice, fastir check=True, --workers 4)
for s in fee lamport sbpf; do
  ~/leanify-work/venv/bin/python -m leanify.chip.replay "$BDIR/${s}_trace.elf" \
    --workers 4 --chunk 20000 --sub 8192 --out "leanify/receipts/solana/replay-${s}.json"
done

# 6. Regenerate & validate all consolidated receipts
python3 leanify/solana/verify_all.py
```

## Receipts

All verification artifacts live in [`leanify/receipts/solana/`](../receipts/solana/):
- `vectors.json` — 4-way cross-oracle agreement (Rust, Native C, QEMU-RV32, Lean 4) across 20,480 sBPF + 2,500 fee + 2,500 lamport vectors (`0 wrong`).
- `proofs.json` — Lean 4 hygiene check, `lk` default-mode verdicts, and `leanify.conform` summaries for `Sbpf`, `Fee`, and `Lamport`.
- `conform-{sbpf,fee,lamport}.json` — Full `lk` vs `nanoda_bin` conformance reports with 20 mutants per module.
- `firmware-and-replays.json` — RV32 ELF section sizes (ROM <= 256 KB, RAM <= 128 KB, global `exit`) and chip replay cross-checks vs Rust and QEMU-RV32.
- `replay-{sbpf,fee,lamport}.json` — Full `leanify.chip.replay` (`fastir check=True`) reports for each slice (`wrong == 0`).
