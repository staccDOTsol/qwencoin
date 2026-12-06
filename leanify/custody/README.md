# Leanify/1: Custody & Consensus Pure Steps (Workstream 6.4)

> **A notary inside the forward pass.**
> **The model proposes. The shard disposes.**
> **Self-trust becomes a token, not a tone.**
>
> *Actions with the judgment attached.* Private keys never enter the shard. What is pure is baked: BIP340 Schnorr signature verification over secp256k1, `permitted(payload)` under `P4IEscrowConservation` & `BFTQuorumSafety`, and resident `valid_vote` consensus admission. No payload is authorized unless signature verification and permission both pass in the trace and the signed bytes bind the warrant hash; no vote is gossiped without a `derived[]` `valid_vote` derivation.

---

## Components (spec/02 §6)

1. **BIP340 Schnorr Signature Verification (`leanify/fw/steps/bip340/`, `leanify/custody/bip340.py`)**
   - Freestanding RV32IM+Zba C11 firmware implementing secp256k1 prime-field arithmetic (unrolled branchless Comba 8x32), GLV endomorphism 4-scalar 128-bit Shamir verification (`s*G + e*(-P)`), Montgomery batch inversion, and `BIP0340/challenge` tagged SHA-256 over arbitrary-length messages (supporting both 32-byte BIP340 messages and `graph/covenant.py` `CHECKSIGFROMSTACK`).
   - Supports both static DROM builds (`build_rv.sh INPUT.bin OUT`) and dynamic per-call DROM builds (`build_rv.sh --dynamic OUT`, compiling with `-DBIP340_DROM_DYNAMIC` and reading input at DROM base `0x20000`).
   - Binds the exact input bytes `(pk || sig || msg)` in the emitted verdict line using resident SHA-256: `bip340: OK <sha256>` or `bip340: REJECT(<reason>) <sha256>`.
   - Fits comfortably inside chip limits: ROM `21,240 B` (<= 256 KB), RAM+stack `16,384 B` (<= 128 KB).

2. **`permitted(payload)` (`leanify/custody/Permitted.lean`, `leanify/custody/permitted.py`)**
   - Lean 4 predicate grounded directly in `P4IEscrowConservation` (`ergo/lean4-proofs/p4i-escrow/P4IEscrowConservation.lean`) and `BFTQuorumSafety` (`ergo/lean4-proofs/bft-quorum/BFTQuorumSafety.lean`).
   - Machine-checked bridge theorems prove that any `p` satisfying `permitted p` preserves exact `P4IEscrow.totalSupply` (`supplyDrift = 0`), irreversible burn monotonicity, anti-front-running unbond lock (`escrowLocked = 0`), non-zero warrant commitment, anti-self-verification (`workerId ∉ committee`), duplicate-free signers `⊆ committee`, `>= 2/3` quorum (`BFTQuorumSafety.reachesQuorum`), `< 1/3` Byzantine fault tolerance, and `BFTQuorumSafety.no_conflicting_finalization`.
   - Per-payload generator emits `theorem ... : LeanifyCustody.permitted instPayload := by decide` (pure kernel reduction; zero `native_decide`, `bv_decide`, `ofReduceBool`, or `sorry`), exported via `leanexport` and checked by BOTH the resident `lk` kernel (`derived[]`) and `nanoda_bin`.

3. **`valid_vote` (`leanify/custody/ValidVote.lean`, `leanify/custody/valid_vote.py`)**
   - Resident Lean 4 form of the `bft-quorum` vote admission rule importing `BFTQuorumSafety`: enforces non-empty committee, `< 1/3` Byzantine bound, distinct `peerId`s, same-as-advertised `modelHash` pinning, anti-self-verification (`worker.peerId` excluded from committee and voter), voter admission, and non-equivocation / single-vote-per-job against `priorVotes`.
   - Machine-checked bridge theorems invoke `BFTQuorumSafety.anti_self_verification_by_peer_id` and `BFTQuorumSafety.no_conflicting_finalization`.
   - Per-vote generator emits `theorem ... : LeanifyVote.valid_vote instVote := by decide` (zero `native_decide`), exported and checked by BOTH `lk` (`derived[]`) and `nanoda_bin`.

4. **Python Gate API (`leanify/custody/__init__.py`)**
   - `verify_bip340(pk, sig, msg, *, backend="auto", work_dir=None)`
   - `check_permitted(payload, *, check_nanoda=True, keep_lkb_path=None, work_dir=None)`
   - `check_custody_gate(pk, sig, msg, warrant_hash, payload, *, bip340_backend="auto", check_nanoda=True, work_dir=None)`
   - `check_valid_vote(vote, *, check_nanoda=True, keep_lkb_path=None, work_dir=None)`

## Claims

- Every BIP340 verification vector across all 15 official `vendor/test_framework/bip340_test_vectors.csv` cases, 25 node-signer (`graph/covenant.py`) signatures, 220 random sign-then-verify vectors, and 182 mutations (bit flips in `pk`/`r`/`s`/`msg`, `s >= n`, `r >= p`, `x >= p`, non-square `x^3 + 7`) agrees across native C, `qemu-riscv32`, dynamic DROM `chipformer.rv.ref.Machine`, pure-Python reference, and `graph/covenant.py` with **0 wrong** (442/442 total, 41/41 QEMU, 4/4 dynamic DROM).
- Every valid `permitted(payload)` (5/5 valid, 8/8 invalid) and `valid_vote` (3/3 valid, 8/8 invalid/equivocating) instance is discharged with pure kernel `by decide` (`derived[]`, zero axioms) and verified by both `lk` and `nanoda_bin` with **0 wrong**.
- `check_custody_gate` (5/5 tests) refuses authorization unless (1) a non-zero warrant hash is present inside the signed message bytes and matches `payload["warrantHash"]`, (2) the BIP340 signature trace accepts, and (3) the `permitted(payload)` derivation accepts.
- Teacher-forced chip replays (`leanify.chip.replay`, `fastir check=True`, `--workers 4`) of valid & rejected BIP340 traces, a `permitted(payload)` proof trace, and a `valid_vote` proof trace all achieve **wrong == 0**.

## Non-Claims

- **Private keys never enter the chip or shard.** Key generation, storage (`identity.json` / cold vault), and signing remain exclusively on the host node (`graph/`, `tools/vault_signer.py`). Only verification and permission predicates are pure and baked.
- **No network/gossip/mempool claims.** Peer discovery, TCP/Tor transport, gossip delivery, UTXO indexing, and block confirmation are impure host-side concerns and are not baked into circuits.
- **No side-channel hardening claims.** The freestanding RV32 BIP340 verifier operates strictly on public inputs `(pk, sig, msg)` and is not intended to execute on secret keys.
- **Finite model scope.** `Permitted.lean` and `ValidVote.lean` enforce the exact integer escrow and finite-committee BFT invariants of `P4IEscrowConservation` and `BFTQuorumSafety`; they do not claim economic valuation, liveness under asynchrony, or hardware attestation.

## Reproduce

```bash
# 1. Build native & RV32 BIP340 firmware
cd leanify/fw/steps/bip340
gcc -O2 -std=gnu11 -Wall -Wextra -Wno-unused-function -o ~/leanify-work/custody/bip340_native bip340.c main_native.c
./build_rv.sh --dynamic ~/leanify-work/custody/bip340_dyn

# 2. Run full verification suite (Lean hygiene, full modules, 442 BIP340 vectors, permitted, valid_vote, custody gate)
cd /path/to/qwencoin
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.custody.verify_all --write-receipts

# 3. Replay firmware traces on the Leanify RV32 chip circuit (fastir check=True, --workers 4)
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.chip.replay ~/leanify-work/custody/vec5_reject.elf \
  --workers 4 --chunk 50000 --sub 8192 --out leanify/receipts/custody/replay-bip340-reject.json
```

---

> *You don't get a wiser model. You get a model whose reasons can be replayed by someone who does not trust it, and whose philosophical conclusions cannot forget which axioms they rented.*
>
> **Leanify/1 Ecosystem:** [Leanify Collection](https://huggingface.co/collections/staccs/leanify-6b14afe133d79537dcc10c04) · [Leanify-1-Kernel](https://huggingface.co/staccs/Leanify-1-Kernel) · [leanify-1-samples](https://huggingface.co/datasets/staccs/leanify-1-samples) · [Qwen3-4B-Instruct-2507-Leanify](https://huggingface.co/staccs/Qwen3-4B-Instruct-2507-Leanify) · [qwencoin](https://github.com/staccdotsol/qwencoin)
