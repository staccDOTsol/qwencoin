# Pinocchio Compact Wire Spec (`pinocchio-compact-spec`)

Pure Python standard-library (zero external dependencies) canonical binary wire codec applying **Pinocchio**'s zero-bloat binary design ethos (`15.9 KB` minimal zero-dependency footprint vs `443.7 KB` framework-bloated binary footprint) to Qwencoin on-chain Graph envelopes, Proof-of-Grounded-Thought (PoGT) Merkle inclusion proofs, `SlotReferenceFee` quadratic-ratchet receipts, and `aichat.fyi` mid-thought tool invocation frames.

## Wire Architecture

Every frame uses strict **Tag-Version-Length-Payload** framing with **zero malleability**:

```text
+-------------------+----------------------------+---------------------------+
| Byte 0            | Canonical Minimal LEB128   | Frame Payload             |
| tag(4b) | ver(4b) | payload_len (u64 VarInt)   | bit-packed flags + fields |
+-------------------+----------------------------+---------------------------+
```

| Tag | Record Category | Key Space Savings |
|---|---|---|
| `0x1` | `(a)` `qwg/post` & `qwg/post2` | Raw 32B pubkey & 64B Schnorr sig, bit-packed flags/content-type, raw `32B txid + varint` inscription IDs |
| `0x2` | `(a)` `qwg/vouch` | Raw 32B keys, 8B nonce, 64B sig, canonical default elision (`owner==from`, `bond=100k`, `delay=144`, `fee=1k`) |
| `0x3` | `(b)` `qwg/pogt` Merkle Proof | 1-bit-per-level sibling direction bitmask, raw 32B hashes/siblings, compact enum & zero-counter elision |
| `0x4` | `(c)` `SlotReferenceFee` Receipt | Raw 32B IDs, ZigZag delta `slot - quote_slot`, canonical derived quadratic `surcharge_bps`/`capped`, 3-bit reason mask |
| `0x5` | `(d)` `aichat.fyi` Tool Frame | Built-in 145-action catalog ID table, 1-byte argument key tokens, typed values with auto raw-byte hex/inscription packing |

## Measured Benchmark (Canonical UTF-8 JSON vs Compact Binary + Taproot vSize)

Baseline is strict compact canonical UTF-8 JSON (`separators=(",", ":")`, `sort_keys=True`, zero whitespace padding). Taproot witness savings are computed with exact BIP-141 / BIP-341 Ordinals script-path reveal weight (`base=94 B`, `520 B` push-data chunking, `vsize = ceil((base*4 + witness) / 4)`):

| Record Type | Category | JSON (B) | Compact (B) | Ratio | Saved (%) | Witness WU Saved | Reveal vSize (JSON -> Compact) | vB Saved |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `qwg/post` | (a) Graph Envelope | 434 | 120 | **3.62x** | 72.3% | 324 WU | 245 -> 164 vB | -81 vB |
| `qwg/vouch` | (a) Graph Envelope | 546 | 140 | **3.90x** | 74.4% | 417 WU | 273 -> 169 vB | -104 vB |
| `qwg/pogt` | (b) PoGT Merkle Proof | 1012 | 235 | **4.31x** | 76.8% | 790 WU | 390 -> 193 vB | -197 vB |
| `SlotReferenceFee` | (c) Quadratic Ratchet Receipt | 642 | 86 | **7.46x** | 86.6% | 568 WU | 298 -> 155 vB | -143 vB |
| `aichat.fyi/tool` | (d) Mid-Thought Tool Frame | 374 | 48 | **7.79x** | 87.2% | 337 WU | 230 -> 145 vB | -85 vB |
| **TOTAL (5 frames)** | **All 4 Categories** | **3008** | **629** | **4.78x** | **79.1%** | **2436 WU** | **-610 vB total** | **-610 vB** |

At `20 sat/vB`, packing this 5-frame set saves **`12,200 sats`** (`610 vB`) in Taproot reveal fees alone.

## Strict Canonical-Encoding Enforcement

The decoder enforces a strict mathematical bijection (`encode_frame(decode_frame(b)) == b`) and rejects non-canonical or malformed frames with typed subclasses of `CanonicalWireError`:

- **Non-minimal VarInts** (`0x80 0x00`, trailing zero continuation bytes) -> `NonMinimalVarIntError`
- **VarInt u64 overflow** (`> 10` bytes or 10th byte `> 0x01`) -> `VarIntOverflowError`
- **Truncated frames** (short header, cut VarInt, short payload) -> `TruncatedFrameError`
- **Trailing garbage / interior slack bytes** -> `TrailingGarbageError`
- **Unknown tags / unsupported wire versions** -> `UnknownFrameTagError`, `UnsupportedVersionError`
- **Non-zero reserved flag bits** -> `ReservedBitError`
- **Non-canonical encodings** (explicit defaults, non-zero Merkle bitmap padding bits, unsorted/duplicate argument keys, raw UTF-8 fallback for catalog actions/keys/hex strings) -> `NonCanonicalEncodingError`
- **Invalid UTF-8 byte sequences** -> `InvalidUtf8Error`

## Usage & Verification

```bash
# Print Markdown benchmark table (zero bytecode artifacts)
python -B compact_wire_codec.py --benchmark

# Emit machine-readable JSON benchmark report
python -B compact_wire_codec.py --json

# Run full round-trip, benchmark, 12-case fuzz + mutation sweep, stdlib & hygiene test suite
python -B test_compact_wire.py
```

## Scope Notice

References to `SlotReferenceFee` and `EIP-8429` describe open-source technical counter-design research specifications / proposals and are not claimed as mainnet-merged protocol defaults.
