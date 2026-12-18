# Weight-Resident QWork/1 Proof-of-Work Lottery Arena

Live multi-backend Proof-of-Work mining arena and trophy leaderboard executing **both** Qwencoin consensus circuits (164 sparse SHA-256 weight tensors + 72 INT16 QWork/1 MLP weight matrices) strictly from `model-qwencoin-circuits.safetensors` with **zero `hashlib`**, stdlib + NumPy only.

## Contestants

| Backend | Execution Engine | Batch | Role |
| :--- | :--- | ---: | :--- |
| `exact-int32-single` | `ErgoQwencoinWeights` (INT32 mmap + baseline sparse SHA-256) | 1 | Exact integer consensus reference |
| `exact-fp32-blas-single` | `FastErgoQwencoinWeights` (FP32 OpenBLAS SGEMV + fast sparse SHA-256) | 1 | Bit-exact single-nonce BLAS |
| `exact-fp32-blas-batch64` | `FastErgoQwencoinWeights` (FP32 OpenBLAS SGEMM + 2D sparse SHA-256) | 64 | Bit-exact batched BLAS |
| `exact-fp32-blas-batch256` | `FastErgoQwencoinWeights` (FP32 OpenBLAS SGEMM + 2D sparse SHA-256) | 256 | Peak throughput batched BLAS |
| `ablated-control` | `FastErgoQwencoinWeights(ablate="all", qwork_mode="fp32_stream")` | 64 | Weight-residency ablation control (DQ) |

### Why FP32 OpenBLAS Is 0-Bit Exact

Across all 72 QWork/1 INT16 weight matrices (24 layers, 264,241,152 weights), the worst-case row L1 norm is `302,002` (layer 2 `down`, row 0), well below IEEE-754 binary32's exact integer threshold `2^24 = 16,777,216` (**55.55x safety margin**). With `{-1, +1}` activations, every partial sum in every reduction order is exact with **0 ULP error**. Every winning low-hash nonce discovered by any backend is cross-verified from scratch via `ErgoQwencoinWeights.qwork_eval_header80` in exact INT32.

## Quickstart

```bash
# Run a live timed 5-backend duel & export ARENA-LEADERBOARD.json
python -B pow_arena.py --duration 1.2 --verify-bounds

# Low-RAM streaming FP32 mode (~45 MiB scratch vs ~1.0 GiB cached weights)
python -B pow_arena.py --fp32-mode fp32_stream --duration 1.2

# Run fast live verification suite (<= 15s total runtime)
python -B test_pow_arena.py
```

Auto-discovers `../../artifacts/model-qwencoin-circuits.safetensors` (or override with `--shard <path>` / `QWENCOIN_SHARD`).

## Verified Live Run (`ARENA-LEADERBOARD.json`)

```text
+==============================================================================================================+
|                           ERGO-QWENCOIN WEIGHT-RESIDENT QWORK/1 POW LOTTERY ARENA                            |
|                  Zero-hashlib Safetensors Execution  |  0-Bit Exact INT32 vs FP32-BLAS Duel                  |
+==============================================================================================================+
|    ___________      Shard : model-qwencoin-circuits.safetensors (252 tensors, 505.1 MiB)                     |
|   '._==_==_=_.'     Preset: genesis | nBits: 0x2000ffff | Start Nonce: 0 | Duel: 1.20s/backend               |
|   .-\:      /-.     Champ : exact-fp32-blas-batch256 @ 193.18 H/s (83.27x vs INT32)                          |
|  | (|:.     |) |    Winner: nonce=35 | 10 leading zero bits | PoW Target: VALID                              |
|   '-|:.     |-'     Parity: 0-BIT EXACT (PASS) | Ablated Divergence: 100.0% (64/64)                          |
|     \::.    /       Digest: 003ef1336220020fdc22a9cc7ede861faeefd083796cc1cab8cfd20ed9f08285                 |
|      '::. .'        Engine: Python 3.14.9 + NumPy 2.5.5 (32 CPUs) | ZERO hashlib                             |
|     _.' '._         Arena : Completed in 9.73s | Verdict: PASS                                               |
|    '"""""""'                                                                                                 |
+==============================================================================================================+
| RANK     BACKEND                     B NONCES      H/s  SPEEDUP  dRSS MiB WIN NONCE  LZB INT32 PARITY        |
+--------------------------------------------------------------------------------------------------------------+
| [GOLD]   exact-fp32-blas-batch256  256    256   193.18   83.27x    1014.5        35  10* EXACT 0/256 bits    |
| [SILVER] exact-fp32-blas-batch64    64    192   115.09   49.61x    1011.9        35  10* EXACT 0/256 bits    |
| [BRONZE] exact-fp32-blas-single      1     30    22.86    9.85x    1014.0         6   8* EXACT 0/256 bits    |
| [#4]     exact-int32-single          1      3     2.32    1.00x       3.4         0    2 EXACT 0/256 bits    |
| [DQ]     ablated-control            64     64   183.19   78.96x      46.3         0    3 DQ 100% DIV (128b)  |
+--------------------------------------------------------------------------------------------------------------+
| THROUGHPUT SCALING (WEIGHT-RESIDENT QWORK/1 + SPARSE SHA-256)                                                |
|  exact-fp32-blas-batch256  |##########################################| 193.18 H/s (83.27x)                  |
|  exact-fp32-blas-batch64   |#########################                 | 115.09 H/s (49.61x)                  |
|  exact-fp32-blas-single    |#####                                     |  22.86 H/s ( 9.85x)                  |
|  exact-int32-single        |#                                         |   2.32 H/s ( 1.00x)                  |
|  ablated-control           |XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX  | DQ: ABLATED (100.0% diverged)        |
+--------------------------------------------------------------------------------------------------------------+
| Shared Intact Window [0..2] (3 nonces): 4/4 backends exact, winner nonce=0 (2 LZB), 0 bit errs               |
| Batch64 vs Batch256 Overlap [0..191] (192 nonces): 0 mism, winner nonce=35 (10 LZB, INT32 err=0/256)         |
| Ablated Control (ablate=all): 64/64 (100.0%) diverged, mean Hamming=127.8/256b (direct INT32: 3/3)           |
| Canonical Genesis Proof (nonce=6): EXACT MATCH (8 LZB, 0083bfd7a2ae5796c139f180...)                          |
| FP32 Exactness Proof: max_row_l1=302,002 <= 2^24 (16,777,216) [55.55x margin, 0 ULP guaranteed]              |
| * LZB marked with '*' satisfies compact nBits target (0x2000ffff).                                           |
+==============================================================================================================+
```

## Files

- `pow_arena.py` — Multi-backend timed QWork/1 mining duel engine, INT32 0-bit parity verifier, ASCII Trophy Leaderboard renderer, and JSON exporter.
- `test_pow_arena.py` — Live end-to-end verification suite (`<= 15s`, AST zero-`hashlib` check, 0-bit parity, 100% ablated divergence, ASCII/JSON roundtrip).
- `ARENA-LEADERBOARD.json` — Exported structured leaderboard and parity receipt from a real live duel on `model-qwencoin-circuits.safetensors`.
