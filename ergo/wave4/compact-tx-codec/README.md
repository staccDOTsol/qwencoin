# Compact Tx Codec (Weight-Resident Legacy / SegWit / Taproot & BIP-54 Validator)

Pure Python stdlib + NumPy Bitcoin/Qwencoin transaction parser, serializer, exact BIP-141 weight/vsize calculator, strict BIP-54 coinbase validator, and Ergo/Qwen mid-thought tool adapter with **ZERO `hashlib`** (passes `sys.modules['hashlib'] = None`).

Every SHA-256 and double-SHA-256 digest (`txid`, `wtxid`, BIP-141 witness Merkle root, and witness commitment hash) executes strictly through the 164 sparse predicate-step neural weight tensors (`sha256.*`) in `model-qwencoin-circuits.safetensors` (`140d1f59...a4da`):

- **`<= 120` bytes (fast path):** direct 4-stage neural evaluation (`sha256.pad`, `sha256.schedule`, `sha256.round`, `sha256.feed`) via `ErgoQwencoinWeights.sha256_bytes`.
- **`> 120` bytes (arbitrary-size transactions):** FIPS 180-4 64-byte block framing compressed strictly through `sha256.iv`, `sha256.schedule`, `sha256.round`, and `sha256.feed`.

## Capabilities

- **Full Wire Codec:** Legacy, BIP-141/144 SegWit v0 (`P2WPKH`, `P2WSH`), and BIP-341 Taproot v1 (`P2TR` key-path, script-path control block, and `0x50` annex) parsing & canonical serialization with strict CompactSize VarInt minimal-encoding checks and BIP-144 superfluous witness rejection.
- **Exact Weight & VSize:** Integer-exact `weight_units = base_size * 3 + total_size` and `vsize = (weight_units + 3) // 4` (`ceil(weight / 4)`).
- **Strict BIP-54 + BIP-34 + BIP-141 Coinbase Validator:**
  - `nLockTime == height - 1` (`1 <= height <= 500_000_000`)
  - `nSequence == 0xFFFFFFFE`
  - Stripped transaction size `!= 64` bytes (BIP-54 Merkle leaf confusion guard)
  - Canonical minimal BIP-34 height push (`CScript() << height`) at byte 0 of `scriptSig` (`2 <= len <= 100`)
  - BIP-141 SegWit witness commitment output (`OP_RETURN 0x24 aa21a9ed <32B>`, highest matching output index wins), 1-element 32-byte witness reserved value stack, and weight-resident commitment verification.
- **Mid-Thought Tool Adapters:** Native Ergo `<ctrl3>{...}<ctrl4>` (`<ctrl5>..<ctrl6>` / `CodeExecutor<ctrl0>..<ctrl100>`) and Qwen `<tool_call>` (JSON & XML `<function=...>`) adapters exposing `decode_raw_tx_weights` and `audit_bip54_coinbase`.
- **Ablation Proof:** `--ablate=feed` disables the `sha256.feed` sparse neural predicate payload while keeping graph topology intact, proving `txid`/`wtxid` computation genuinely runs inside the safetensors weights.

## Quick Usage

```bash
# Decode a raw transaction strictly in weights
python -B compact_tx_codec.py decode --hex <RAW_TX_HEX>

# Prove weight residency with --ablate=feed divergence
python -B compact_tx_codec.py decode --ablate=feed --hex <RAW_TX_HEX>

# Audit a BIP-54 + BIP-34 + BIP-141 coinbase transaction at height H
python -B compact_tx_codec.py audit-coinbase --hex <RAW_COINBASE_HEX> --height 975524

# Dispatch Ergo <ctrl3>..<ctrl4> or Qwen <tool_call> mid-thought calls
python -B compact_tx_codec.py mid-thought --text '<ctrl3>{"name":"decode_raw_tx_weights","arguments":{"raw_tx_hex":"..."}}<ctrl4>'
```

Shard discovery checks `--shard`, `QWENCOIN_CIRCUITS_SHARD`, and relative `artifacts/model-qwencoin-circuits.safetensors`.

## Verification

```bash
python -B test_compact_tx_codec.py
```

Covers AST zero-`hashlib` & hygiene audit, `sys.modules['hashlib'] = None` subprocess poison pass, CompactSize rejections, `<= 120 B` fast-path and `> 120 B` multi-block parity, canonical Qwencoin (`23dc9bf9...80a8`) & Bitcoin (`4a5e1e4b...a33b`) genesis coinbase decode, SegWit v0 & Taproot v1 round-trip + `vsize` rounding, valid/invalid BIP-54 coinbase matrices, `--ablate=feed` divergence, and Ergo/Qwen mid-thought + CLI execution.
