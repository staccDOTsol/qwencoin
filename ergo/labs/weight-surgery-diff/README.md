# `st_surgery.py` — Universal Safetensors Power-Tool

Zero-dependency Python (stdlib + optional `numpy`) CLI and library for inspecting, auditing, diffing, extracting, and grafting `.safetensors` shards and `.safetensors.index.json` manifests.

## Features

- **`peek`** — Reads any local `.safetensors` header in `<1 ms` (header bytes only) or any remote Hugging Face / HTTP(S) `.safetensors` shard via **2 tiny HTTP `Range` requests** (`bytes=0-7` + `bytes=8-<7+N>`), never downloading multi-GB shard payloads. Supports `hf://owner/repo[@rev]/path.safetensors`, HTTP 302 CDN redirects, and `.safetensors.index.json` manifests. Aborts immediately if a server ignores `Range` and replies HTTP 200 on a large payload.
- **`audit-align`** — Verifies 64-byte SIMD `data_offset` alignment, 100% natural dtype alignment (`U64/I64/F64`: 8 B, `F32/I32/U32`: 4 B, `I16/U16/F16/BF16`: 2 B, `U8/I8/BOOL/F8_*`: 1 B), zero overlapping offsets, contiguous gapless byte coverage to exact EOF, and `shape * dtype` byte-length integrity. Supports `--require-64b-prefix` and `--strict-all-tensors`, and works on remote shards over HTTP `Range`.
- **`diff`** — Structured diff between two `.safetensors` files (added/removed/changed shapes, dtypes, byte sizes, `__metadata__`, plus optional `--hash-data` per-tensor SHA-256 byte parity), two `.safetensors.index.json` manifests (added/removed tensors, shard reassignments, collapsed `layers.<N>.*` pattern summaries, total byte deltas), or cross-mode shard-vs-index checks.
- **`extract`** — Surgically extracts tensor namespaces matching `--prefix` / `--exclude-prefix` (supports prefix or glob patterns like `qwencoin.aichat_fyi.*`, `sha256.*`, `qwork.v1.*`) into a standalone 64-byte aligned shard via streaming chunked I/O.
- **`graft`** — Surgically grafts 2+ disjoint `.safetensors` shards into one clean contiguous shard preserving 64-byte alignment and exact byte-for-byte tensor parity (`--verify`). Supports `--on-conflict error|left|right`.

## Alignment-Optimal Zero-Gap Layout

Because the safetensors format requires contiguous gapless `data_offsets`, `extract` and `graft` pad the UTF-8 JSON header with trailing ASCII spaces so `(8 + header_len) % 64 == 0`, then order tensors in descending alignment tiers:

1. All `byte_size % 64 == 0` tensors first (100% land on exact 64-byte SIMD cache-line boundaries)
2. Remaining 8-byte dtypes (`U64`, `I64`, `F64`)
3. Remaining 4-byte dtypes (`F32`, `I32`, `U32`, `C64`)
4. Remaining 2-byte dtypes (`I16`, `U16`, `F16`, `BF16`)
5. Remaining 1-byte dtypes (`U8`, `I8`, `BOOL`, `F8_*`) and empty tensors

This guarantees zero gaps, zero overlaps, 100% natural dtype alignment, and 100% 64-byte SIMD alignment for every 64-byte-multiple matrix tensor. Pass `--preserve-order` to keep input offset order instead.

## Usage

```bash
# Local header peek (<1 ms, reads only 8 + header_len bytes)
python -B st_surgery.py peek ../../artifacts/model-qwencoin-circuits.safetensors

# Remote Hugging Face shard peek (2 tiny HTTP Range requests; never downloads the shard)
python -B st_surgery.py peek hf://Amazon-FMR/Ergo-mxfp8/model-00001-of-00065.safetensors

# Alignment & structural audit (with per-namespace 64B SIMD guarantee)
python -B st_surgery.py audit-align ../../artifacts/model-qwencoin-circuits.safetensors \
  --require-64b-prefix "qwork.v1.*"

# Diff two sharded model manifests (MXFP4 vs BF16)
python -B st_surgery.py diff \
  ../../inspect/Amazon-FMR__Ergo/model.safetensors.index.json \
  ../../inspect/Amazon-FMR__Ergo-bf16/model.safetensors.index.json

# Surgical namespace extract + disjoint graft + byte-exact SHA-256 verification
python -B st_surgery.py extract ../../artifacts/model-qwencoin-circuits.safetensors \
  -o aichat.safetensors --prefix "qwencoin.aichat_fyi.*" --verify
python -B st_surgery.py extract ../../artifacts/model-qwencoin-circuits.safetensors \
  -o rest.safetensors --exclude-prefix "qwencoin.aichat_fyi.*"
python -B st_surgery.py graft rest.safetensors aichat.safetensors \
  -o rebuilt.safetensors --verify
python -B st_surgery.py diff ../../artifacts/model-qwencoin-circuits.safetensors \
  rebuilt.safetensors --hash-data --fail-on-diff
```

All subcommands support `--json` for machine-readable output. For gated Hugging Face repos, set `HF_TOKEN` in your environment (never hardcode tokens).

## CLI Exit Codes

| Code | Meaning |
|---:|---|
| `0` | Success (audit passed, diff completed, extract/graft succeeded) |
| `1` | Check or policy failure (audit failed, `--fail-on-diff` found changes, graft tensor name conflict, or empty extract) |
| `2` | Invalid arguments, missing/corrupt input file, or HTTP/network error |

## Running Tests

```bash
python -B test_st_surgery.py
```

The test suite runs completely offline (including a loopback HTTP server simulating a virtual 17 GiB `Range`-only shard) and cleans up all temporary files automatically.
