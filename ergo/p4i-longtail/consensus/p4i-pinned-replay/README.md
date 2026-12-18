# `p4i-pinned-replay` — Deterministic Mid-Thought Tool-Transcript Anchor & Replay Verifier

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

## In Plain English

When an AI worker calls live web or chain tools while thinking through a prompt, those external answers change from one minute to the next. If a second independent node replays the same prompt five blocks later, live lookups would return newer data and break replay agreement.

`p4i-pinned-replay` fixes that problem in three simple steps:
1. **Pin read-only lookups to one chain snapshot:** Every external read-only call to `aichat.fyi` or `birth-image` is locked to an exact block height, block hash, and full inscription identifier (`<64-hex-txid>i<index>`). Verifiers replay against that exact snapshot even after the chain moves ahead.
2. **Re-run math tools live inside the model weights:** Pure deterministic tools (`sha256`, `qwork_eval`, `bech32m`, and `birth_pcr_extend`) are re-executed directly inside the shared `model-qwencoin-circuits.safetensors` weight file without external hashing libraries.
3. **Seal the ordered transcript with one fingerprint:** Every call, argument, output, and anchor is folded into one summary fingerprint (`tool_transcript_merkle_root`, a single cryptographic digest summarizing the whole list) with compact inclusion proofs so any single edited step can be caught immediately.

## What It Enforces

- **Pure Weight Execution (Zero External Hash Libraries):** All transcript hashing, inclusion proofs, address checks, register extensions, and work-table checks run inside `artifacts/model-qwencoin-circuits.safetensors` (`140d1f59...a4da`) through `efficacy/fast_qwencoin_runtime.py`.
- **Default-Deny Tool Policy:** All 34 `aichat.fyi` write actions, all 49 `birth-image` write actions, and any unknown tool names are rejected during recording, snapshotting, and replay verification.
- **Strict Anchor Freshness & Format Checks:** Rejects stale block heights, heights beyond the allowed lag window, future heights, forked block hashes, and bare numeric inscription labels instead of full `<txid>i<index>` identifiers.
- **Prompt-Injection Boundary Tagging:** External feeds, posts, logs, and peer messages must keep `untrusted_data: true` intact during replay.
- **Causal Weight Checks:** Running with `--ablate round`, `--ablate feed`, or `--ablate qwork` intentionally disables weight layers and proves verification fails when those weights are removed.

## Quick Usage

Run the self-check and full verification test suite from this directory (using `-B` so Python writes no bytecode folders):

```bash
python -B pinned_replay.py --self-check
python -B test_pinned_replay.py
```

Verify a saved transcript and snapshot bundle offline:

```bash
python -B pinned_replay.py \
  --verify transcript.json \
  --snapshots snapshots.json \
  --expected-height 42100 \
  --expected-block-hash <64-hex-block-hash> \
  --expected-inscription-id <64-hex-txid>i0 \
  --current-tip-height 42105 \
  --max-anchor-lag 12
```

## Verification Scope & Beta Candor

- **Verified locally (machine-checked):** Full 9-module crypto-library poison test, static import inspection, bit-exact golden vectors across all four pure weight tools (`sha256`, `qwork_eval`, `bech32m`, `birth_pcr_extend`), pinned replay across simulated chain advancement, rejection of tampered outputs, stale heights, forked block hashes, and all 83 write tools, plus weight-removal checks.
- **Unaudited beta scope:** This package is a small-scale experimental beta research component and has not undergone an external third-party security review.
- **Explicit non-claims:**
  - A valid QWork hash proves the work-function output for a header and nonce, not which GPU ran chat.
  - Valid signatures do not prove distinct human operators, and public addresses do not prove real-world identity.
  - Pinning read-only tool outputs guarantees deterministic replay against an agreed chain snapshot; it does not by itself prove that an unanchored remote web server told the truth before snapshotting.
