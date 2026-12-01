# Qwencoin GGUF Circuit SDK

Bidirectional **Safetensors ↔ GGUF v3** circuit compiler, universal GGUF model injector, and cryptographic auditor for weight-resident Qwencoin consensus circuits (**164 sparse SHA-256 tensors** + **72 INT16 QWork/1 matrices**).

- **Zero external dependencies**: pure Python 3 standard library + NumPy.
- **Byte-exact bidirectional parity**: losslessly round-trips between Hugging Face `model-qwencoin-circuits.safetensors`, upstream `sha256-plan.gguf`, and upstream `qwork.bin`.
- **Universal GGUF v3 injector**: attaches Qwencoin circuits into **any** valid single-file GGUF v3 checkpoint (Llama, Qwen3, Inkling, Ergo-dspark, DeepSeek, etc.) while streaming tensor data in 8 MiB chunks and preserving alignment, metadata, tokenizer arrays, and all quantized/uncompressed base weights.

## Files

- `qwencoin_gguf_circuits.py` — Importable Python SDK + CLI tool.
- `test_gguf_sdk.py` — End-to-end verification suite (byte-exact `qwork.bin` extraction, 164-tensor `sha256-plan.gguf` parity, multi-quant synthetic GGUF v3 injection/readback, closed-loop round-trip, CLI & negative safety guards).

## Canonical SHA-256 Receipts

| Artifact | Size (bytes) | Tensors | Canonical SHA-256 |
| --- | ---: | ---: | --- |
| `model-qwencoin-circuits.safetensors` (v2 unified) | 529,619,912 | 252 (72 `qwork.v1.*` + 164 `sha256.*` + 16 `qwencoin.aichat_fyi.*`) | `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da` |
| `model-qwencoin-circuits.safetensors` (v1 core) | 529,493,852 | 236 (72 `qwork.v1.*` + 164 `sha256.*`) | `8d6cf33fe88387bf9a999e7808e31f21e74245c14b8a6ae7e5572867dc255ca4` |
| `sha256-plan.gguf` | 999,360 | 164 (`sha256.*`, F32/I32, 32B aligned) | `0770b859b222be356fd8c9ebe830316165bec5b750ff83eabf1ef1cd91368c86` |
| `qwork.bin` | 528,482,328 | 72 (`qwork.v1.*`, I16 + 24B `QWRK1` hdr) | `8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03` |

## CLI Usage

### 1. Extract canonical `qwork.bin` from Safetensors
```bash
python qwencoin_gguf_circuits.py safetensors-to-qwork-bin \
  model-qwencoin-circuits.safetensors \
  -o qwork.bin
```
Reconstructs the 24-byte `QWRK1` header + all 72 `qwork.v1.blk.{0..23}.{gate,up,down}.weight` INT16 matrices matching SHA-256 `8f53884f...2c03` byte-for-byte.

### 2. Export canonical `sha256-plan.gguf` from Safetensors
```bash
python qwencoin_gguf_circuits.py safetensors-to-sha256-gguf \
  model-qwencoin-circuits.safetensors \
  -o sha256-plan.gguf
```
Emits all 164 `sha256.*` tensors and all 13 canonical GGUF v3 metadata fields with 32-byte alignment matching SHA-256 `0770b859...c86` byte-for-byte.

### 3. Inject circuits into ANY GGUF v3 model
Attach the 164 `sha256.*` tensors (preserving original architecture, metadata, alignment, and all quantized tensors):
```bash
python qwencoin_gguf_circuits.py inject-gguf \
  --base model.gguf \
  --circuits model-qwencoin-circuits.safetensors \
  -o model-sha256.gguf
```
Attach **both** the 164 `sha256.*` tensors **and** all 72 `qwork.v1.*` INT16 tensors:
```bash
python qwencoin_gguf_circuits.py inject-gguf \
  --base model.gguf \
  --circuits model-qwencoin-circuits.safetensors \
  --include-qwork \
  -o model-qwencoin.gguf
```
Alternative source inputs (`--plan-gguf sha256-plan.gguf` and `--qwork-bin qwork.bin`) are also supported.

### 4. Audit any GGUF v3 file
```bash
python qwencoin_gguf_circuits.py inspect-gguf model-qwencoin.gguf --json
```
Verifies GGUF v3 header integrity, alignment, tensor bounds/non-overlap, circuit completeness, per-tensor digests (with `--tensor-digests`), and computes canonical `sha256-plan.gguf` and `qwork.bin` SHA-256 receipts directly from embedded tensors. Pass `--no-file-sha256` to skip hashing multi-GB base weights when auditing large checkpoints.

### 5. Reverse-compile GGUF → Safetensors
Extract circuits back into a 64-byte-aligned Hugging Face `.safetensors` shard from either a circuit-injected model GGUF or a standalone `sha256-plan.gguf` + `qwork.bin` pair:
```bash
python qwencoin_gguf_circuits.py gguf-to-safetensors \
  model-qwencoin.gguf \
  -o model-qwencoin-circuits.safetensors
```

## Python SDK Example

```python
import qwencoin_gguf_circuits as sdk

# Export canonical binaries
sdk.safetensors_to_qwork_bin("model-qwencoin-circuits.safetensors", "qwork.bin")
sdk.safetensors_to_sha256_gguf("model-qwencoin-circuits.safetensors", "sha256-plan.gguf")

# Inject into any GGUF v3 model and audit
sdk.inject_gguf(
    "base-model.gguf",
    "base-model-qwencoin.gguf",
    circuits_safetensors="model-qwencoin-circuits.safetensors",
    include_qwork=True,
)
audit = sdk.inspect_gguf("base-model-qwencoin.gguf", compute_file_sha256=False)
assert audit["sha256_circuit"]["matches_canonical_plan_sha256"]
assert audit["qwork_circuit"]["matches_canonical_qwork_sha256"]
```

## Technical Notes

- **Dimension ordering**: Safetensors stores row-major `(outer, inner)` shapes (e.g., `[3584, 1024]`), whereas GGUF/GGML stores inner-first `(ne0, ne1)` dimensions (`(1024, 3584)`). Raw tensor memory layout is identical; `GGUFFile.read_tensor_numpy()` automatically reshapes back to row-major NumPy order.
- **Universal GGML type coverage**: Supports all standard GGML tensor types (`F32`, `F16`, `BF16`, `Q4_0`–`Q8_1`, `Q2_K`–`Q8_K`, `IQ1_S`–`IQ4_XS`, `I8`/`I16`/`I32`/`I64`/`F64`, `TQ1_0`, `TQ2_0`, `MXFP4`) and preserves unknown future GGML types untouched during `inject-gguf`.
- **Alignment safety**: Honors the base GGUF's `general.alignment` (default 32 bytes, or any power of two up to 64 KiB) and automatically zero-pads unaligned base EOF tails before appending injected tensors.

## Running Tests

Auto-discovers `artifacts/model-qwencoin-circuits.safetensors` from the repository root (or override via CLI flags / `QWENCOIN_*` env vars):
```bash
python test_gguf_sdk.py
```
Optional direct cross-check against upstream binaries:
```bash
python test_gguf_sdk.py \
  --circuits path/to/model-qwencoin-circuits.safetensors \
  --plan-gguf path/to/sha256-plan.gguf \
  --qwork-bin path/to/qwork.bin
```
