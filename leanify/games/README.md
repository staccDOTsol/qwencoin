# Leanify Games, Positions, Channels, `nash_step`, and Host Proof (Workstream 6.5)

Implements `leanify/spec/03-nash-agency.md`, `04-positions.md`, `05-channels.md`, and `06-transport-types-and-directive.md` in core Lean 4 (`v4.36.0`, commit `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`), freestanding RV32IM+Zba C firmware (`leanify/fw/steps/nash/`), and exact Python `fractions.Fraction` reference + public API (`leanify/games/`).

## Layout

| Path | Contents |
|---|---|
| `leanify/games/Sha256.lean` | Pure Lean 4 FIPS 180-4 SHA-256 + canonical `encodeRat` / `encodeU32` / `encodeBytes`; `sha256_empty` & `sha256_abc` proved by kernel `rfl`. |
| `leanify/games/Core.lean` | `Game`, `ExtensiveGame`, `InfoSet`, `ExtStrategy`, `BeliefProfile`, `Match`, `Profile`, `Strength` (`bestReply τ`, `dominant`, `pureNash`, `mixedNash k`), `Equilibrium`, `encodeGame`, `gameHash`, `Act`, all composing/weakening lemmas, and impossibility-of-strengthening theorems with counterexamples. |
| `leanify/games/Channels.lean` | `Intensity` (`hold`/`endorse`/`exercise` + `revocable`), `Transport` (`tor` default, `clearnet`), `TransportSpec` (`unspecified` vs `specified`, proving `unspecified ≠ specified tor`), `Channel`, `Collapse` (`Seat -> PlayerId`), `publicClearnetSeed = "157.157.221.29:56877"`, `NetworkMove` clearnet stamping, and broken traces (`queued ≠ inscribed`, `mempool ≠ spent`). |
| `leanify/games/Positions.lean` | `Policy` (`kOfN`, `kOfK`, `decaying` clock = Nature move), finite menu requirement, `OpenTrick` (`count < k`), `Position` (`talk`, `live`, `closing`, `done`) carrying `(channel, collapse, intensity, infoSet, enforceability)`, conflicting UTXO tricks, `onchain` vs `offchain`, and proved broken traces (`silence ≠ signature`, `hold ≠ spend`, dropping off-path leaves changes `encodeScriptTree`, `scriptTreeHash`, and `encodeExtensiveGame`). |
| `leanify/games/Checker.lean` | Executable `check : Game -> Profile -> Strength -> Bool`, **Host Proof** `check_iff_equilibrium : check G σ s = true ↔ Equilibrium s G σ`, untrusted `findPureNash` + `findMixedNash` (exact `Rat` Gaussian elimination, output re-checked by `check`) with proved soundness theorems. |
| `leanify/games/Games.lean` | Umbrella module importing all five modules + classic game certificates verified through `check_iff_equilibrium`. |
| `leanify/games/EvalCli.lean` | Standalone Lean 4 vector evaluator (not imported by `Games.lean`) used for 4-way cross-checking. |
| `leanify/games/ref.py` | Exact Python `fractions.Fraction` reference implementation and canonical binary codec matching Lean and C byte-for-byte. |
| `leanify/games/__init__.py` | Public Python API (`check_nash`, `find_nash`, `validate_position_certificate`) for `leanify/rails/`. |
| `leanify/games/verify_all.py` | 756-vector 4-way verification suite (Python, native C, Lean 4, QEMU RV32), overflow tests, dynamic DROM `ref.Machine` tests, and Position/Channel certificate tests. |
| `leanify/fw/steps/nash/` | Freestanding RV32IM+Zba C firmware `nash_step` (128-bit bounded exact rationals with 256-bit intermediates + Stein GCD + strict overflow rejection, canonical `SHA-256(encodeGame(G))`, deviation scan, mixed verification, support-enumeration finder, static + `-DNASH_DROM_DYNAMIC` modes). |

## Claims (Verified by Receipts in `leanify/receipts/games/`)

1. **Lean 4 Package & Host Proof (`lean-conformance.json`)**:
   - All 6 modules compile under pinned Lean `v4.36.0` with **zero** `sorry`, **zero** `native_decide`/`bv_decide`/`ofReduceBool`/`trustCompiler`, and **zero** custom axioms.
   - Exported closure (`GamesAll.ndjson`, 1,617 package declarations, 4,754 total declarations) is accepted by resident kernel `lk` (`decls=4754 derived=4727 admitted=27 rejected=0`, standard axioms at most).
   - `python3 -m leanify.conform --mutants 50` achieves **51/51 (100%) agreement** between `lk` and `nanoda_bin` (0 disagreements; original accepted by both, 50/50 mutants rejected by both).
   - Host Proof `Leanify.Games.check_iff_equilibrium` is `derived[propext,Quot.sound,Classical.choice]`.
2. **4-Way Vector Agreement & Overflow Safety (`vectors.json`)**:
   - **756/756 vectors** (classic games, edge cases, 1p/2p/3p rational games, random games across `best_reply`, `dominant`, `pure_nash`, `mixed_nash`, `find_pure`, `find_mixed`) agree with **0 wrong** across Python `Fraction` (`ref.py`), native C (`nash_step`), Lean 4 (`EvalCli.lean`), and 80 static QEMU RV32 ELFs (`qemu-riscv32 -cpu rv32,zba=true`), including byte-for-byte identical `SHA-256(encodeGame(G))`.
   - **3/3 bounded bignum overflow tests** (input > 128-bit, arithmetic denominator > 128-bit, 6-digit-prime Gaussian elimination intermediate > 128-bit) cleanly reject with `verdict=REJECT(overflow)` (exit 2).
   - **12/12 Position & Channel certificate tests** pass (including omitted transport != Tor, public clearnet seed `157.157.221.29:56877` must write `clearnet`, missing collapse rejected, `queued != inscribed`, `mempool != spent`, `hold != spend`, decaying clock locked, conflicting UTXO tricks, empty menu rejected).
   - **5/5 dynamic DROM tests** (`nash_dyn.elf` with `-DNASH_DROM_DYNAMIC`) pass on `chipformer.rv.ref.Machine` with **0 wrong**.
3. **RV32 Firmware Size & Chip Replays (`firmware-sizes.json`, `chip-replay-pure-nash.json`, `chip-replay-mixed-nash.json`)**:
   - ROM <= 16.96 KB (budget 256 KB); RAM + 16 KB stack = 36.88 KB (budget 128 KB) for both static and dynamic ELFs.
   - **Chip Replay 1 (`pd_pure_nash.elf`)**: 29,349 instructions, 47,769 tokens, **47,767/47,767 positions checked, `wrong: 0`**, `exit: 0`, `fault: null` (`leanify.chip.fastir, check=True`).
   - **Chip Replay 2 (`mp_mixed_nash.elf`)**: 59,934 instructions, 84,921 tokens, **84,917/84,917 positions checked, `wrong: 0`**, `exit: 0`, `fault: null` (`leanify.chip.fastir, check=True`).

## Reproduce

Run from repository root in WSL (`Ubuntu-24.04`):

```bash
export PATH=$HOME/.elan/toolchains/leanprover--lean4---v4.36.0/bin:$PATH
T=$HOME/.elan/toolchains/leanprover--lean4---v4.36.0
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1

# 1. Compile Lean package & export full closure
mkdir -p ~/leanify-work/games/build ~/leanify-work/games/bin ~/leanify-work/games/rv
(cd leanify/games && for m in Sha256 Core Channels Positions Checker Games; do
  LEAN_PATH=$T/lib/lean:~/leanify-work/games/build lean -o ~/leanify-work/games/build/$m.olean $m.lean
done)
(cd ~/leanify-work/games/build && \
  for m in Sha256 Core Channels Positions Checker Games; do
    LEAN_PATH=$T/lib/lean:. lean --run ~/leanify-work/six/ListDecls.lean $m
  done | sort -u > GamesAll.names && \
  LEAN_PATH=$T/lib/lean:. leanexport Games -- $(cat GamesAll.names) > GamesAll.ndjson)

# 2. Check with resident kernel lk and 50-mutant nanoda conformance
python3 -m leanify.lkb pack ~/leanify-work/games/build/GamesAll.ndjson ~/leanify-work/games/build/GamesAll.lkb
(ulimit -s unlimited && ~/leanify-work/bin/lk ~/leanify-work/games/build/GamesAll.lkb | tail -n 5)
python3 -m leanify.conform ~/leanify-work/games/build/GamesAll.ndjson --mutants 50

# 3. Build native & dynamic RV32 nash_step firmware
(cd leanify/fw/steps/nash && \
  gcc -O2 -g -std=gnu11 -Wall -Wextra -Wno-unused-function -o ~/leanify-work/games/bin/nash_step nash.c main_native.c && \
  ./build_rv.sh --dynamic ~/leanify-work/games/rv/nash_dyn)

# 4. Run 756-vector 4-way verification suite
~/leanify-work/venv/bin/python -m leanify.games.verify_all --qemu-count 80 --out leanify/receipts/games/vectors.json

# 5. Build and chip-replay PureNash & MixedNash ELFs
~/leanify-work/venv/bin/python -c '
from pathlib import Path; from leanify.games import ref
d = Path.home() / "leanify-work/games/rv"
(d / "pd_pure_nash.bin").write_bytes(ref.encode_packet_check({"num_players":2,"actions":[2,2],"payoffs":[3,3,0,5,5,0,1,1]}, [1,1], "pure_nash"))
(d / "mp_mixed_nash.bin").write_bytes(ref.encode_packet_check({"num_players":2,"actions":[2,2],"payoffs":[1,-1,-1,1,-1,1,1,-1]}, {"kind":"mixed","p0":["1/2","1/2"],"p1":["1/2","1/2"]}, {"kind":"mixed_nash","k":2}))
'
leanify/fw/steps/nash/build_rv.sh ~/leanify-work/games/rv/pd_pure_nash.bin ~/leanify-work/games/rv/pd_pure_nash
leanify/fw/steps/nash/build_rv.sh ~/leanify-work/games/rv/mp_mixed_nash.bin ~/leanify-work/games/rv/mp_mixed_nash
~/leanify-work/venv/bin/python -m leanify.chip.replay ~/leanify-work/games/rv/pd_pure_nash.elf --workers 4 --chunk 15000 --sub 8192 --out leanify/receipts/games/chip-replay-pure-nash.json
~/leanify-work/venv/bin/python -m leanify.chip.replay ~/leanify-work/games/rv/mp_mixed_nash.elf --workers 4 --chunk 15000 --sub 8192 --out leanify/receipts/games/chip-replay-mixed-nash.json
```

## Non-Claims

- **`tor` is a type default, not a deployment claim.** Standing up a Tor onion seed listener is explicitly deferred per `spec/06-transport-types-and-directive.md`. Until deployed, connecting to the public clearnet seed `157.157.221.29:56877` writes `clearnet`. Omitting `transport` is `unspecified`, never `tor`.
- **Tor does not hide payloads or prevent identity collapse.** A BIP340 signature, reused mailbox key, stable `from`, or relay timing/size observation collapses seats independently of the transport circuit.
- **No preferred utility or economic model.** The game theory certifies equilibria only for the finite game `G` and exact `Rat` payoffs exhibited in the term; changing payoffs or dropping off-path leaves produces a different game and hash.
- **Bounded firmware arithmetic.** `nash_step` uses 128-bit reduced exact rationals (256-bit intermediates). Computations exceeding 128 bits after GCD reduction are rejected with `REJECT(overflow)` rather than approximated or wrapped.
- **Untrusted finder bounds.** `findPureNash` and `findMixedNash` (equal-size support enumeration up to `k`) make no completeness guarantee outside the search bound; soundness rests strictly on re-checking every candidate with the verified `check` procedure.
- **`offchain` leaves are not chain-enforced.** A punishment leaf not enforceable by chain script must carry `offchain`; the certificate does not claim a chain will enforce it.
- **No live P2P/chain liveness claim.** Sockets, Tor circuits, mempool propagation, and block confirmation are not pure steps and are not baked into `nash_step`.
