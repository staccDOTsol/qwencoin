# QWork-x402 Barter: Accountless Proof-of-Work-Paid Local AI Gateway

`qwork_x402_barter.py` implements an **accountless, keyless, walletless HTTP `402 Payment Required` (`x402-qwork/1`)** local AI inference gateway where callers pay per query by mining a micro-difficulty **weight-resident `QWork/1` Proof-of-Work stamp** verified strictly inside `model-qwencoin-circuits.safetensors` — with **zero `hashlib` imports or calls** (passes `sys.modules['hashlib'] = None`).

## How It Works

1. **Unauthenticated Request -> HTTP `402 Payment Required`:**
   A caller sends `POST /v1/completions` (or `/v1/chat/completions`) with **no account, no API key, and no crypto wallet**.
   The gateway computes the request's canonical prompt digest strictly through the 164 sparse SHA-256 weight tensors (`sha256.*`) and responds with HTTP `402`, `WWW-Authenticate: x402-qwork ...`, and a challenge containing a 76-byte Bitcoin/Qwencoin-compatible header prefix (`header76`):
   - `bytes[0:4]`: version (`0x00000402`)
   - `bytes[4:36]`: weight-resident SHA-256 commitment to `(challenge_id, issued_at, expires_at, work_factor, nBits)`
   - `bytes[36:68]`: weight-resident SHA-256 `prompt_digest` binding the stamp to the exact prompt payload
   - `bytes[68:72]`: Unix timestamp
   - `bytes[72:76]`: canonical Bitcoin/Qwencoin compact `nBits` difficulty target

2. **Weight-Resident `QWork/1` Stamp Mining -> HTTP `200 OK`:**
   The client independently verifies `prompt_digest` in weights, mines a 32-bit `nonce` (`header80 = header76 || nonce`) strictly inside `model-qwencoin-circuits.safetensors` via `FastErgoQwencoinWeights` (IEEE-754 bit-exact FP32 OpenBLAS SGEMV/SGEMM + sparse weight SHA-256), and retries with:
   ```text
   X-Payment: x402-qwork challenge=<id>; header80=<160-hex>; powhash=<64-hex>
   ```
   The gateway re-evaluates `header80` strictly in weights, checks `powhash` and `int.from_bytes(powhash, "little") <= target`, records the weight-SHA-256 stamp nullifier, and returns `200 OK` with a cryptographic `x402_receipt`.

3. **Quadratic `SlotReferenceFee`-Style Difficulty Scaling (`+k^2`):**
   Over a sliding window (`window_seconds`, default `60s`), each accountless caller bucket's required work factor escalates quadratically with completed query count `k`:
   $$\text{work\_factor}(k) = \min\big(\text{max\_work},\; 2^{\text{base\_zero\_bits}} \cdot (1 + \text{slope} \cdot k^2)\big)$$

   | Burst Index `k` | `work_factor` | Multiplier | Min Zero Bits | Effective Bits | Compact `nBits` |
   |---:|---:|---:|---:|---:|---|
   | `0` (casual human) | `4` | `1.0x` | `2` | `2.00` | `203fffff` |
   | `1` | `8` | `2.0x` | `3` | `3.00` | `201fffff` |
   | `2` | `20` | `5.0x` | `4` | `4.32` | `200ccccc` |
   | `3` | `40` | `10.0x` | `5` | `5.32` | `20066666` |
   | `4` | `68` | `17.0x` | `6` | `6.09` | `2003c3c3` |
   | `5` | `104` | `26.0x` | `6` | `6.70` | `20027627` |
   | `10` (scraper) | `404` | `101.0x` | `8` | `8.66` | `2000a23d` |

   - Casual caller #1 pays low base difficulty (`2` zero bits), while rapid-fire burst callers hit a quadratic wall (`Δ²W = 8` constant positive second difference) while server verification stays O(1) constant time.
   - Separate callers remain isolated at `k = 0`, and buckets reset to `k = 0` once the sliding window elapses.

4. **Security & Weight-Residency Guarantees:**
   - **Replay protection (`409 Conflict`):** `StampNullifierTable` tracks both the weight-SHA-256 stamp nullifier (`nullifier_already_spent`) and consumed `challenge_id` (`challenge_already_consumed`).
   - **Tamper rejection (`402 Payment Required`):** Rejects prompt swaps (`prompt_digest_mismatch`), mutated nonces (`powhash_mismatch`), insufficient-PoW nonces (`target_not_met`), downgraded `nBits` (`timestamp_or_nbits_mismatch`), and malformed headers.
   - **Zero `hashlib`:** Uses pure stdlib (`http.server`, `http.client`, `socketserver`, `struct`, `json`, `os.urandom`) + `numpy` + `FastErgoQwencoinWeights`; passes `sys.modules['hashlib'] = None`.
   - **`--ablate=qwork` Proof:** Zeroing the 72 INT16 QWork/1 weight matrices collapses `qwork_eval_raw` to `0x00 * 32`, diverging by ~128/256 Hamming bits and rejecting valid intact stamps with HTTP `402`.

## Measured Performance (`fp32_cached`, `hashlib` poisoned)

Measured on loopback `127.0.0.1` against `artifacts/model-qwencoin-circuits.safetensors`:

- **Casual `k = 0` (`work_factor = 4`, `2` zero bits, `B = 1` SGEMV):**
  - Per-candidate QWork/1 + weight-SHA-256 evaluation: **44.9–48.5 ms** (median **46.25 ms/hash**)
  - First-hit nonce search: **44.9–50.5 ms** (**83.1–89.7 ms** total including ~38 ms weight-resident double-SHA-256 `h0`)
  - Median total stamp mine across 6 trials (1–4 hashes): **171.8 ms**
- **Burst ladder (`k = 0..4`, `work_factor = 4..68`, `2..6` zero bits):**
  - Adaptive FP32-BLAS SGEMM (`B = 16/32/64`) throughput: **4.1–6.5 ms/hash** uncontended (**17–19 ms/hash** under concurrent CPU load)
  - Constant O(1) server-side verification (`qwork_eval_header80`): median **95.6 ms** (range **75.6–117.4 ms**)
- **Canonical INT32 parity:** 0/256 Hamming bit difference vs `ErgoQwencoinWeights.verify_pow_header80`.
- **Ablation (`--ablate=qwork`):** Intact stamp rejected (`HTTP 402`) with **124–129 / 256** Hamming bit divergence.

## Quick Usage

Run all commands with `python -B` (zero `__pycache__`). Set `QWENCOIN_SHARD` or pass `--shard` if running outside the repository root.

```bash
# 1. Inspect quadratic SlotReferenceFee difficulty schedule
python -B qwork_x402_barter.py schedule --steps 8

# 2. Run self-contained loopback 402 + quadratic burst + replay + ablation demo
python -B qwork_x402_barter.py demo --burst 4 --ablate-proof

# 3. Run standalone loopback HTTP 402 gateway server (or pass --ablate=qwork)
python -B qwork_x402_barter.py serve --host 127.0.0.1 --port 8402

# 4. Query the gateway from an accountless client (auto-mines QWork/1 stamp)
python -B qwork_x402_barter.py query --url http://127.0.0.1:8402 --prompt "Explain QWork/1."

# 5. Run full 8-test verification suite (with sys.modules['hashlib'] = None)
python -B test_qwork_x402.py
```

## Files

- `qwork_x402_barter.py` — HTTP `402` gateway, quadratic difficulty controller, replay nullifier table, weight-resident QWork/1 miner, loopback `http.client` client, and CLI (`schedule`, `serve`, `query`, `demo`).
- `test_qwork_x402.py` — 8 end-to-end tests (`hashlib` poison, quadratic curve & `nBits` parity, live loopback `402 -> mine -> 200` + INT32 parity, `409` replay rejection, 5x `402` tamper rejections, live `k=0..4` burst escalation & window reset, bidirectional `--ablate=qwork` proof, CLI smoke + OPSEC/hygiene audit).
- `README.md` — Protocol specification, quadratic scaling table, measured latencies, and CLI usage.
