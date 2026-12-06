# Leanify/1: Custody & Consensus Receipts (Workstream 6.4, spec/02 §6)

> **A notary inside the forward pass.**
> **The model proposes. The shard disposes.**
> **Self-trust becomes a token, not a tone.**
>
> *Actions with the judgment attached.* Every receipt in this directory records a dual-oracle machine-checked or chip-replayed pure step for custody authorization and BFT consensus vote admission: freestanding RV32IM+Zba BIP340 Schnorr signature verification, `permitted(payload)` under `P4IEscrowConservation` & `BFTQuorumSafety`, and resident `valid_vote` admission.

---

## Receipt Index

| Receipt | Scope | Key Metrics |
|---|---|---|
| [`firmware-sizes.json`](firmware-sizes.json) | RV32IM+Zba ELF sizes & SHA-256s | `bip340_dyn.elf` ROM 21,008 B (<= 256 KB), RAM+stack 16,388 B (<= 128 KB); `vec0_valid.elf` & `vec5_reject.elf` ROM 21,240 B, RAM+stack 16,384 B; `chip_permitted_final.elf` ROM 249,936 B, RAM+stack 129,696 B; `chip_validvote_final.elf` ROM 246,280 B, RAM+stack 129,696 B |
| [`bip340-vectors.json`](bip340-vectors.json) | 4-way BIP340 vector & mutation suite | **442/442 vectors, 0 wrong** (15 official `bip340_test_vectors.csv`, 25 node-signer `graph/covenant.py`, 220 random sign-then-verify, 160 bit-flip mutations, 12 boundary `s>=n`/`r>=p`/`x>=p`, 10 non-square `x^3+7`); **41/41 QEMU 0 wrong**; **4/4 dynamic DROM (`bip340_dyn.elf`) 0 wrong** |
| [`lean-modules.json`](lean-modules.json) | Full `Permitted.lean` & `ValidVote.lean` audit | 0 `sorry`, 0 `native_decide`, 0 `bv_decide`, 0 `ofReduceBool`, 0 custom axioms; both full modules accepted by `lk` (`rejected=0`) and `nanoda_bin` (`rejects=false`) |
| [`permitted-suite.json`](permitted-suite.json) | Per-payload `permitted(payload)` `by decide` | **13/13 (5 valid + 8 invalid), 0 wrong**; all 5 valid instances `derived[]` (zero axioms) on BOTH `lk` and `nanoda_bin`; all 8 invalid payloads (zero warrant, front-running unbond while locked, insolvent slash, mismatched settlement, `< 2/3` quorum, worker self-verification, duplicate signers, Byzantine bound) rejected |
| [`valid-vote-suite.json`](valid-vote-suite.json) | Per-vote `valid_vote` `by decide` | **11/11 (3 valid + 8 invalid), 0 wrong**; all 3 valid votes `derived[]` (zero axioms) on BOTH `lk` and `nanoda_bin`; all 8 invalid/equivocating votes (equivocation, duplicate vote, worker self-verification, model-hash mismatch, non-member, duplicate committee peer, Byzantine bound, equivocating history) rejected |
| [`custody-gate.json`](custody-gate.json) | End-to-end `check_custody_gate` | **5/5 passed, 0 wrong** (valid accepted; missing warrant in signed bytes, mismatched warrant in payload, bad BIP340 signature, and invalid `permitted` payload all rejected) |
| [`replay-bip340-valid.json`](replay-bip340-valid.json) | Chip replay: valid BIP340 (`vec0_valid.elf`) | `3,153,133` insns, 64 chunks, `5,733,050` positions checked (`fastir, check=True`), **`wrong: 0`**, `exit: 0`, `fault: null` |
| [`replay-bip340-reject.json`](replay-bip340-reject.json) | Chip replay: rejected BIP340 (`vec5_reject.elf`) | `226,746` insns, 5 chunks, `417,035` positions checked (`fastir, check=True`), **`wrong: 0`**, `exit: 1`, `fault: null` |
| [`replay-permitted.json`](replay-permitted.json) | Chip replay: `permitted(payload)` (`chip_permitted_final.elf`) | `542,830` insns, 11 chunks, `791,151` positions checked (`fastir, check=True`), **`wrong: 0`**, `exit: 0`, `fault: null`, `99 ChipPerm.payload_ok derived[]` |
| [`replay-valid-vote.json`](replay-valid-vote.json) | Chip replay: `valid_vote` (`chip_validvote_final.elf`) | `530,820` insns, 11 chunks, `771,527` positions checked (`fastir, check=True`), **`wrong: 0`**, `exit: 0`, `fault: null`, `103 ChipVote.vote_ok derived[]` |

**Total chip-replayed custody & consensus transitions:** `4,453,529` RV32IM+Zba instructions, **`7,712,763` token positions checked, `0` wrong, `0` faults**.

## Claims

- **BIP340 verification is baked and bit-exact:** Native C, `qemu-riscv32`, dynamic-DROM `bip340_dyn.elf`, pure-Python reference, and `graph/covenant.py` agree on all 442 vectors with 0 wrong, and full valid and rejected BIP340 traces replay on the 17-layer Qwen3.5 RV32 chip with `wrong == 0`.
- **Custody authorization and vote rules are kernel-derived:** `Permitted.lean` and `ValidVote.lean` import and prove bridge theorems to `P4IEscrowConservation` and `BFTQuorumSafety`; per-instance `by decide` proofs carry zero axioms (`derived[]`) on both `lk` and `nanoda_bin` and replay on the chip with `wrong == 0`.
- **Gate invariants hold:** `check_custody_gate` refuses signing/authorization whenever the warrant hash is absent from signed bytes or mismatched with the payload, or when either BIP340 verification or `permitted(payload)` rejects; `check_valid_vote` refuses equivocating, duplicate, self-verifying, or model-mismatched votes.

## Non-Claims

- **Private keys stay strictly off-chip:** Key generation, storage, and signing remain exclusively on the host node (`graph/`, `tools/vault_signer.py`).
- **No network, gossip, or mempool baking:** Peer transport, gossip delivery, UTXO indexing, and block confirmation are impure host operations and are not baked into circuits.
- **No side-channel hardening:** The RV32 BIP340 verifier runs only on public inputs `(pk, sig, msg)`.
- **Finite model scope:** Escrow conservation and BFT quorum safety hold within the exact integer state machine of `P4IEscrowConservation` and the finite-committee model of `BFTQuorumSafety` (not economic value, network liveness, or hardware attestation).

## Reproduce

```bash
# 1. Verify all Lean modules, 442 BIP340 vectors, permitted, valid_vote, and custody gate
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.custody.verify_all --write-receipts

# 2. Rebuild and run chip replays (fastir check=True)
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.chip.replay ~/leanify-work/custody/vec0_valid.elf \
  --workers 4 --chunk 50000 --sub 8192 --out leanify/receipts/custody/replay-bip340-valid.json
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.chip.replay ~/leanify-work/custody/vec5_reject.elf \
  --workers 4 --chunk 50000 --sub 8192 --out leanify/receipts/custody/replay-bip340-reject.json
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.chip.replay ~/leanify-work/custody/chip_permitted_final.elf \
  --workers 4 --chunk 50000 --sub 8192 --out leanify/receipts/custody/replay-permitted.json
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ~/leanify-work/venv/bin/python -m leanify.chip.replay ~/leanify-work/custody/chip_validvote_final.elf \
  --workers 4 --chunk 50000 --sub 8192 --out leanify/receipts/custody/replay-valid-vote.json
```

---

> *You don't get a wiser model. You get a model whose reasons can be replayed by someone who does not trust it, and whose philosophical conclusions cannot forget which axioms they rented.*
>
> **Leanify/1 Ecosystem:** [Leanify Collection](https://huggingface.co/collections/staccs/leanify-6b14afe133d79537dcc10c04) · [Leanify-1-Kernel](https://huggingface.co/staccs/Leanify-1-Kernel) · [leanify-1-samples](https://huggingface.co/datasets/staccs/leanify-1-samples) · [Qwen3-4B-Instruct-2507-Leanify](https://huggingface.co/staccs/Qwen3-4B-Instruct-2507-Leanify) · [qwencoin](https://github.com/staccdotsol/qwencoin)
