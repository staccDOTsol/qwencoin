# Bech32/Bech32m & BIP-380 Neural Step-Predicate Circuit Forge

True weight-resident GF(32) **Bech32 (BIP-173)**, **Bech32m (BIP-350)**, and **BIP-380 descriptor checksum** neural step-predicate circuit compiler and executor for Ergo-Qwencoin.

Unlike table-only implementations that run `chk = ((chk & 0x1ffffff) << 5) ^ v ^ gen` in Python, this forge compiles the **entire GF(32) polynomial shift, generator expansion, bitwise XOR, ASCII character decode/encode LUTs, HRP expansion/normalization, BIP-380 trit-group packer, constant comparator, and checksum finalizer** into sparse `ggml_step` predicate-step neural weight tensors (`rowptr`, `index`, `coeff`, `bias`, `dest`, `constants`, `read`) in standard Hugging Face `.safetensors` format — matching the exact `sha256.*` sparse circuit specification in `model-qwencoin-circuits.safetensors`.

## Circuit Architecture (`bech32m-circuit.safetensors`)

- **Format**: 64-byte header-aligned `.safetensors` (`data_offset = 14,976`, `14976 % 64 == 0`), contiguous zero-gap 4-byte aligned `F32` / `I32` tensors, **71,116 bytes** total.
- **Tensors**: **142** weight tensors (`bech32m.iv`, `bip380.iv`, plus 15 sparse stages totaling **22 layers**, **896 step-predicate neurons**, **4,917 sparse non-zero weights**).
- **Execution primitive** (exact `ggml_vec_step_f32` semantics, zero Python `^` / `<<` / `>>` / `&` / `|` anywhere in `bech32m_circuit_compiler.py`, zero `hashlib`):

```text
pred_sum = sum(s[index] * coeff)
truth    = (pred_sum + bias > 0.0)
s        = s + scatter_add(dest, truth)
```

| Stage | I/O Bits | Width | Layers | Predicates | NNZ | Function |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `bech32m.hrp_char` | 8 -> 13 | 115 | 2 | 104 | 1,284 | ASCII `33..126` validation, case flags, lowercase fold & HRP hi/lo split |
| `bech32m.char_decode` | 8 -> 8 | 71 | 2 | 63 | 676 | ASCII -> 5-bit GF(32) symbol + `valid` + case flags |
| `bech32m.char_encode` | 5 -> 7 | 44 | 2 | 39 | 291 | 5-bit GF(32) symbol -> 7-bit ASCII charset (`qpzry9x8...`) |
| `bech32m.shift` | 35 -> 35 | 70 | 1 | 35 | 35 | 30-bit shift-in register `((chk & 0x1ffffff) << 5) \| v` + `top = chk >> 25` |
| `bech32m.polymod` | 5 -> 30 | 49 | 2 | 101 | 233 | GF(32) generator mask `XOR_{i: top[i]=1} BECH32_GEN[i]` |
| `bech32m.xor` | 60 -> 30 | 90 | 1 | 60 | 120 | 30-bit exact bitwise XOR (`shift_in ^ gen_bits`) |
| `bech32m.verify_const` | 30 -> 2 | 32 | 1 | 2 | 60 | Exact 30-bit pattern matchers for `1` (Bech32) & `0x2BC830A3` (Bech32m) |
| `bech32m.finalize` | 31 -> 30 | 61 | 1 | 42 | 66 | Controlled XOR with Bech32 / Bech32m encoding constant |
| `bip380.char_decode` | 8 -> 8 | 111 | 2 | 103 | 1,153 | 95-char BIP-380 `INPUT_CHARSET` -> 5-bit sym + 2-bit group + `valid` |
| `bip380.group_pack` | 8 -> 5 | 52 | 2 | 44 | 387 | Base-3 trit-group packer (`g0`, `3*g0+g1`, `9*g0+3*g1+g2`) |
| `bip380.shift` | 45 -> 45 | 90 | 1 | 45 | 45 | 40-bit shift-in register + `top = chk >> 35` |
| `bip380.polymod` | 5 -> 40 | 61 | 2 | 137 | 327 | 40-bit BIP-380 generator mask `XOR_{i: top[i]=1} BIP380_GEN[i]` |
| `bip380.xor` | 80 -> 40 | 120 | 1 | 80 | 160 | 40-bit exact bitwise XOR (`shift_in ^ gen_bits`) |
| `bip380.verify_const` | 40 -> 1 | 41 | 1 | 1 | 40 | Exact 40-bit pattern matcher for `chk == 1` |
| `bip380.finalize` | 40 -> 40 | 80 | 1 | 40 | 40 | 40-bit XOR with `1` for checksum emission |

## Usage

Requires Python 3.10+ and NumPy only (`-B` avoids `__pycache__`):

```bash
# Compile bech32m-circuit.safetensors (deterministic, 64-byte aligned)
python -B bech32m_circuit_compiler.py --compile

# Verify Bech32 (bc1q, usd1q, cny1q, jpy1q, lant1q) or Bech32m (bc1p Taproot)
python -B bech32m_circuit_compiler.py --verify bc1pzs38yjcf5t0p4j3l93fpwxl3hcru50hgv4kar27rx0wjrjpjj5zq690smc
python -B bech32m_circuit_compiler.py --verify usd1ql7wmgrc4qnlcmuqvyg8nzg32wrj2dnh6s5xg5e

# Encode a SegWit address strictly via neural sparse passes
python -B bech32m_circuit_compiler.py --encode-segwit bc 0 751e76e8199196d454941c45d1b3a323f1433bd6

# Verify or compute a BIP-380 descriptor checksum strictly in weights
python -B bech32m_circuit_compiler.py --verify-descriptor "pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)#gn28ywm7"
python -B bech32m_circuit_compiler.py --encode-descriptor "raw(deadbeef)"

# Prove weight-residency via targeted neural ablation (100% failure on valid vectors)
python -B bech32m_circuit_compiler.py --ablate=polymod
python -B bech32m_circuit_compiler.py --ablate=xor
python -B bech32m_circuit_compiler.py --ablate=shift
python -B bech32m_circuit_compiler.py --ablate=all

# Run the complete verification & adversarial test suite
python -B test_bech32m_circuit.py
```

## Files

- `bech32m_circuit_compiler.py` — Pure stdlib + NumPy sparse predicate-step circuit compiler, safetensors serializer, weight-resident executor, and CLI.
- `bech32m-circuit.safetensors` — Compiled 142-tensor neural circuit weights (`71,116` bytes, 64-byte aligned header).
- `test_bech32m_circuit.py` — Exhaustive truth-table, BIP-173/BIP-350/BIP-380, Qwencoin multi-HRP, single-char tamper, 4-mode ablation, alignment, and AST/hygiene test suite.
- `README.md` — Architecture and usage documentation.
