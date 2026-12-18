# `p4i-envelope-codec` — Compact Binary (`P4I2`) + Canonical JSON Wire Codec & Taproot Witness Sizer

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

## In Plain English

When AI workers and independent verifiers coordinate jobs over a blockchain, plain text JSON messages repeat long labels and spell every 32-byte fingerprint as 64 text characters. This library packs all eight `p4i/v2` protocol messages into a strict compact binary format (`P4I2`) and converts cleanly back and forth to sorted JSON with zero information loss. It computes each message's fingerprint using math stored directly inside the model's weight file (with zero external hashing libraries) and measures how much on-chain space and transaction fee the binary format saves compared to JSON.

## Wire Format (`P4I2`, Zero Malleability)

Every binary frame uses a strict canonical layout enforcing a 1:1 bijection (`encode_binary(decode_binary(raw)) == raw`):

```text
+---------+-----+----+--------------+---------------------+-------------------------------------------+
| Bytes   | 0-3 | 4  | 5            | 6                   | 7..                                       |
+---------+-----+----+--------------+---------------------+-------------------------------------------+
| Meaning |P4I2 |0x02| op (0x01-08) | common_flags (u8)   | payload_len (LEB128 u64) + payload bytes  |
+---------+-----+----+--------------+---------------------+-------------------------------------------+
```

- **All 8 `p4i/v2` operations:** `job` (`0x01`), `commit` (`0x02`), `reveal` (`0x03`), `reexec` (`0x04`), `dispute_step` (`0x05`), `settle` (`0x06`), `slash` (`0x07`), and `provider` (`0x08`).
- **Compact encodings:** Raw 32-byte digests and public keys, raw 64-byte digital signatures, minimal unsigned LEB128 integers, 1-bit-per-level branch direction bitmaps, default-value elision (canonical shard digest, standard bond, default windows), and derived exact-integer zero-sum balances (`supply_drift == 0`).
- **Format-invariant message ID (`envelope_sha256`):** Hashes `b"p4i/v2/env|" + encode_binary(env, include_signature=False)` through the `sha256.*` tensors in `artifacts/model-qwencoin-circuits.safetensors` (252 tensors, `140d1f59...a4da`) with zero `hashlib` or `hmac` imports. Both binary and JSON views of the same message yield the exact same 32-byte digest.
- **Strict rejection of malformed inputs:** Rejects bad magic headers, wrong versions, unknown op codes, non-zero reserved bits, non-minimal variable-length integers, explicit default encodings, truncated payloads, trailing or interior slack bytes, oversized frames (`> 65,536 B`), invalid UTF-8, duplicate JSON keys, and conservation or self-verification violations.

## Measured Benchmark (Canonical JSON vs `P4I2` Binary + Taproot vSize)

Baseline is compact sorted UTF-8 JSON (`separators=(",", ":")`, zero whitespace). Reveal sizes use exact BIP-141 / BIP-341 Taproot script-path witness accounting (`base = 94 B`, `520 B` push-data chunking, `reveal_vsize = ceil((base * 4 + witness) / 4)`):

| Op | Code | JSON (B) | `P4I2` (B) | Ratio | Saved | Witness WU Saved | Reveal vSize (JSON -> `P4I2`) | vB Saved | Fee Saved @ 20 sat/vB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `job` | `0x01` | 1044 | 313 | **3.33x** | 70.01% | 746 WU | 399 -> 212 vB | -187 vB | 3740 sats |
| `commit` | `0x02` | 871 | 307 | **2.83x** | 64.75% | 578 WU | 355 -> 211 vB | -144 vB | 2880 sats |
| `reveal` | `0x03` | 965 | 386 | **2.50x** | 60.00% | 593 WU | 379 -> 230 vB | -149 vB | 2980 sats |
| `reexec` | `0x04` | 1017 | 336 | **3.02x** | 66.96% | 695 WU | 392 -> 218 vB | -174 vB | 3480 sats |
| `dispute_step` | `0x05` | 1577 | 556 | **2.83x** | 64.74% | 1038 WU | 533 -> 273 vB | -260 vB | 5200 sats |
| `settle` | `0x06` | 1009 | 341 | **2.95x** | 66.20% | 682 WU | 390 -> 219 vB | -171 vB | 3420 sats |
| `slash` | `0x07` | 1024 | 317 | **3.23x** | 69.04% | 721 WU | 393 -> 213 vB | -180 vB | 3600 sats |
| `provider` | `0x08` | 958 | 308 | **3.11x** | 67.84% | 664 WU | 377 -> 211 vB | -166 vB | 3320 sats |
| **TOTAL (8 ops)** | — | **8465** | **2864** | **2.95x** | **66.16%** | **5717 WU** | **-1431 vB total** | **-1431 vB** | **28620 sats** |

## Usage

```bash
# Run full test suite (round-trips, 9-module crypto poison, ablation break proof, fuzzing)
python -B test_envelope_codec.py

# Print Markdown Taproot witness benchmark table with weight-resident envelope_sha256
python -B envelope_codec.py --benchmark

# Emit machine-readable JSON benchmark report
python -B envelope_codec.py --json
```

## Verification Scope & Beta Candor

- **Verified locally:** Deterministic binary/JSON bijection across all 8 operations, exact FIPS 180-4 digest parity inside `model-qwencoin-circuits.safetensors` under strict 9-module crypto poisoning, `ablate="round"` divergence proof, exact integer Taproot reveal witness math, and malformed/truncated/oversized frame fuzz rejection.
- **Software status:** Unaudited experimental research code intended for local testing and protocol engineering on a small-scale beta network; not a security audit certificate.
- **Explicit non-claims:** Valid signatures prove key possession only, not distinct human operators; public addresses do not prove real-world identity. A valid QWork hash proves the work-function output, not which GPU ran chat.
