# RIPEMD-160 & HASH160 Neural Step-Predicate Circuit Forge

True weight-resident **RIPEMD-160** and chained Bitcoin/Qwencoin **`HASH160(x) = RIPEMD160(SHA256(x))`** sparse step-predicate neural circuit compiler and executor for Ergo-Qwencoin.

Compiles the complete RIPEMD-160 compression pipeline — single-block `0..55 B` little-endian padding, dual-line non-linear boolean functions (`f0..f4`), message-word permutation selectors (`RL`/`RR`), round constants (`KL`/`KR`), 4-operand carry-save + 32-bit Sklansky parallel-prefix modular adders, variable left-rotations (`SL`/`SR`), `rol32(C, 10)` state updates, and the 5-word cyclic triple IV feed-forward — into sparse `ggml_step` predicate-step neural weight tensors (`rowptr`, `index`, `coeff`, `bias`, `dest`, `constants`, `read`) in standard 64-byte-aligned `.safetensors` format, matching `sha256.*` and `bech32m.*`.

Chaining `ErgoQwencoinWeights.sha256_bytes()` (`model-qwencoin-circuits.safetensors`) directly into `Ripemd160Circuit.ripemd160_bytes()` (`ripemd160-circuit.safetensors`) computes **100% weight-resident Bitcoin/Qwencoin `HASH160(pubkey)`** (`P2PKH` / `P2WPKH` witness programs) with zero `hashlib` and zero Python bitwise operations.

## Circuit Architecture (`ripemd160-circuit.safetensors`)

- **Format**: 64-byte header-aligned `.safetensors` (`data_offset = 24,192`, `24192 % 64 == 0`), contiguous zero-gap 4-byte-aligned `F32`/`I32` tensors, **386,860 bytes** total.
- **Tensors**: **244** weight tensors (`ripemd160.iv` + 4 sparse stages totaling **47 layers**, **7,681 step-predicate neurons**, **30,055 sparse non-zero weights**).
- **Execution primitive** (exact `ggml_vec_step_f32` semantics; zero `hashlib`, zero Python `^`/`&`/`|`/`~`/`<<`/`>>` anywhere in `ripemd160_circuit_compiler.py`):

```text
pred_sum = sum(s[index] * coeff)
truth    = (pred_sum + bias > 0.0)
s        = s + scatter_add(dest, truth)
```

| Stage | I/O Bits | Width | Layers | Predicates | NNZ | Function |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `ripemd160.pad` | 496 -> 512 | 944 | 1 | 502 | 12,972 | Single-block `0..55 B` LE padding (`0x80` + 64-bit bit-length) |
| `ripemd160.round_left` | 752 -> 160 | 1,752 | 19 | 2,499 | 5,779 | Left line (`f0..f4`, `RL`, `KL`, `SL`, CSA + dual 32-bit Sklansky adders, `rol32(C,10)`) |
| `ripemd160.round_right` | 752 -> 160 | 1,753 | 19 | 2,500 | 5,774 | Right line (`f4..f0`, `RR`, `KR`, `SR`, CSA + dual 32-bit Sklansky adders, `rol32(C,10)`) |
| `ripemd160.feed` | 480 -> 160 | 1,866 | 8 | 2,180 | 5,530 | Cyclic triple 32-bit IV feed-forward (`h[(i+1)%5] + L[(i+2)%5] + R[(i+3)%5]`) |

## Verified Weight-Resident `HASH160` Highlights

- **Bitcoin Satoshi Genesis Pubkey (65 B uncompressed)**:
  `HASH160 = 62e907b15cbf27d5425399ebf6f0fb50ebb88f18` (`P2PKH`: `76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac`)
- **secp256k1 Generator `G` (33 B compressed, BIP-173 `bc1qw508...`)**:
  `HASH160 = 751e76e8199196d454941c45d1b3a323f1433bd6` (`P2WPKH`: `0014751e76e8199196d454941c45d1b3a323f1433bd6`)

## Usage

Requires Python 3.10+ and NumPy only (`-B` prevents `__pycache__`):

```bash
# Compile ripemd160-circuit.safetensors (deterministic, 64-byte aligned)
python -B ripemd160_circuit_compiler.py --compile

# Inspect tensor counts, layer depths, and 64-byte alignment
python -B ripemd160_circuit_compiler.py --inspect

# Compute RIPEMD-160 strictly in weights (supports 0..55 B neural pad + multi-block)
python -B ripemd160_circuit_compiler.py --ripemd160-utf8 "abc"

# Compute 100% weight-resident Bitcoin/Qwencoin HASH160 (Satoshi genesis pubkey)
python -B ripemd160_circuit_compiler.py --hash160-hex 04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f

# Prove weight-residency via targeted stage ablation (100% digest failure)
python -B ripemd160_circuit_compiler.py --ablate=round_left
python -B ripemd160_circuit_compiler.py --ablate=round_right
python -B ripemd160_circuit_compiler.py --ablate=feed
python -B ripemd160_circuit_compiler.py --ablate=all

# Run full verification, hashlib-poison, ablation, alignment & AST hygiene suite
python -B test_ripemd160_circuit.py
```

## Files

- `ripemd160_circuit_compiler.py` — Pure stdlib + NumPy sparse predicate-step circuit compiler, `.safetensors` serializer, `Ripemd160Circuit` & `Hash160NeuralCircuit` executors, and CLI.
- `ripemd160-circuit.safetensors` — Compiled 244-tensor neural circuit weights (`386,860` bytes, 64-byte aligned header).
- `test_ripemd160_circuit.py` — Formal stage-equivalence, official RIPEMD-160 test vectors, Satoshi & secp256k1 `HASH160` chain, `sys.modules['hashlib']=None` poison subprocess, 100% ablation failure, 64B alignment, and AST/OPSEC test suite.
- `README.md` — Architecture and usage documentation.
