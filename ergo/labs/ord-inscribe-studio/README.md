# Qwencoin Ordinals, Runes & Weight-Residency Inscription Studio

Pure Python stdlib + NumPy toolkit (`ord_inscribe_studio.py`) for building, parsing, fee-quoting, and offline-validating Bitcoin/Qwencoin Taproot Ordinals inscriptions, Runes `OP_RETURN OP_13` Runestones, and **Weight-Residency Circuit Receipt / Model Identity Cards** — with **zero `hashlib` or external crypto dependencies**.

Every SHA-256, double-SHA-256, and BIP-341 `TapLeaf` / `TapBranch` / `TapTweak` digest runs strictly through the 164 sparse predicate-step neural weight tensors (`sha256.*`) inside `model-qwencoin-circuits.safetensors` (`252` tensors, `529,619,912` B, SHA-256 `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`).

## Features

- **Spec-Exact Taproot Ordinals Envelopes (`OP_FALSE OP_IF "ord" ... OP_ENDIF`):**
  - Minimal pushdata serializer & full Bitcoin Script tokenizer/parser (`OP_PUSH1 1 <content-type>`, tags `1/2/3/5/7/9/11/13`, multi-chunk `<=520` B body & Tag-5 metadata, Qwencoin `24,000` B limit guard).
  - Cursed/flaw diagnostics (`chunk_exceeds_520_bytes`, `unrecognized_even_tag`, `duplicate_field_tag`, `incomplete_field`, `non_push_opcode`, `unterminated_envelope`).
  - Exact BIP-141/BIP-341 Commit + Reveal witness weight (`base*4 + witness`), vsize (`ceil(WU/4)`), `sat/vB` integer ceiling fee math, dust guard (`>= 330` sats), and ~75% SegWit witness discount accounting.
- **Spec-Exact Runes Protocol Codec & Cenotaph Guard:**
  - `u128` LEB128 VarInt encoder/decoder with exact `varint_truncated`, `varint_overflow`, and `varint_overlong` checks.
  - Bijective base-26 spaced Rune names (`UNCOMMON•GOODS`, `ERGO•QWENCOIN`, up to `u128::MAX`) and Ordinals Tag-13 Rune commitments.
  - Full `OP_RETURN OP_13` Runestone etching (flags, divisibility, spacers, symbol, premine, open mint terms, turbo), minting (repeated Tag 20), pointer, and canonical sorted delta-encoded edicts with complete Cenotaph flaw detection (`opcode`, `invalid_script`, `truncated_field`, `unrecognized_even_tag`, `unrecognized_flag`, `supply_overflow`, `trailing_integers`, `edict_rune_id`, `edict_output`, `pointer_out_of_bounds`).
- **Weight-Residency Circuit Receipt / Model Identity Card:**
  - Links `staccs/Ergo-mxfp8-Qwencoin`, unified 252-tensor shard SHA-256 (`140d1f59...a4da`), baked genesis/QWork metadata, and live weight-resident SHA-256 / double-SHA-256 / optional QWork/1 probes into a verified Taproot inscription (`metaprotocol = "qwencoin.weight-residency.v1"`).
  - Offline Commit/Reveal Tapscript & witness validator (`validate_commit_reveal_roundtrip`) that re-verifies BIP-341 `TapLeaf`/`TapTweak` hashes, envelope round-trip, live neural commitments, and optional Runestone + baked Bech32m Taproot address verification.
- **Ergo `<ctrl3>` & Qwen `<tool_call>` Mid-Thought Preview Bridge:**
  - Grounded in all 29 `ord_explorer` actions from `AICHAT-FYI-ACTION-CATALOG.json` (24 read-only / 5 write).
  - Auto-executes offline read-only preview tools (`ord_preview_inscription`, `ord_parse_envelope`, `ord_preview_runestone`, `ord_pack_weight_receipt`, `ord_catalog_info`) and hard-blocks all 5 write actions (`wallet_send`, `ord_inscribe`, `ord_send`, `bitcoin_cli`, `ord_cli`) while returning safe dry-run previews for `ord_inscribe`.

## Quick Usage

```bash
# Pack and offline-validate a Weight-Residency Model Identity Card paired with a Rune etching
python -B ord_inscribe_studio.py pack-receipt \
  --model-id staccs/Ergo-mxfp8-Qwencoin \
  --nonce qwencoin-ord-attest-v1 \
  --rune "ERGO•QWENCOIN" \
  --fee-rate 2 \
  --expanded

# Preview a Taproot inscription envelope & exact Commit/Reveal fee plan
python -B ord_inscribe_studio.py inscribe-preview \
  --content-type "text/plain;charset=utf-8" \
  --text "Qwencoin weight-resident inscription" \
  --fee-rate 2

# Encode & decode an OP_RETURN OP_13 Runestone
python -B ord_inscribe_studio.py runestone-encode \
  --rune "ERGO•QWENCOIN" --divisibility 8 --symbol Q --premine 2100000000000000 --pointer 0 --turbo

# Run the complete verification suite (zero hashlib, multi-chunk, Cenotaph, ablation, hygiene)
python -B test_ord_studio.py
```

Set `QWENCOIN_CIRCUITS_SHARD` or pass `--shard <path>` if running outside the repository tree.
