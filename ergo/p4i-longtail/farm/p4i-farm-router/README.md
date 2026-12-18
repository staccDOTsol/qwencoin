# `p4i-farm-router` — Prefix-Cache-Aware & Anti-Self-Verification Farm Router

Pure Python 3 standard library router (`farm_router.py`) for multi-slot `p4i/v2` inference farms running homogeneous `Inkling-2-Mini-QWork-IQ4` fleets or mixed multi-model pools.

## In Plain English

When a server runs several copies of an AI model side by side, two goals pull in opposite directions:

- **Speed:** Sending follow-up turns back to a copy that still remembers the start of the conversation avoids repeating earlier work, while avoiding busy or slow copies keeps wait times short.
- **Honesty checks:** Under `p4i/v2` verification rules, one model copy (**Worker Peer A**) cannot check its own answer. A separate copy (**Verifier Peer B**), and if they disagree a third copy (**Tie-Breaker Peer C**), must run the exact same model weights and chat formatting under completely separate cryptographic keys.

`farm_router.py` balances speed across healthy slots while strictly refusing to route a job unless at least two independent same-model copies are available (and at least three when a tie-breaker is needed).

## Core Features

- **Hard Anti-Self-Verification & Model-Pin Invariant (Fail-Closed):**
  - Enforces identical `(model_weights_sha256, chat_template_sha256)` across Worker Peer A, Verifier Peer B (`1..k`), and optional/escalated Tie-Breaker Peer C.
  - Enforces strictly distinct `slot_id`, 32-byte `pubkey`, and normalized backend `endpoint` URLs across all peers assigned to a job.
  - Uses exact bipartite feasibility lookahead so aliased slots can never strand peer selection, and re-runs an independent post-condition check (`verify_consensus_assignment`) before committing any lease.
  - Fails closed with structured `FarmRoutingError` codes (`INSUFFICIENT_DISTINCT_PEERS`, `INSUFFICIENT_TIEBREAKER_PEERS`, `SELF_VERIFICATION_FORBIDDEN`, `MODEL_WEIGHTS_MISMATCH`, `CHAT_TEMPLATE_MISMATCH`) whenever fewer than 2 distinct eligible same-model slots exist.
- **Composite Multi-Factor Scoring (`ScoringConfig`):**
  - **Prefix-Cache Affinity:** Deterministic chained block hashes bound to `chat_template_sha256`, tracked in bounded per-slot LRU caches with optional TTL expiration.
  - **Least-In-Flight Queue Depth:** Penalizes busy slots via `1 / (1 + in_flight / max_concurrency)` and enforces hard `max_in_flight` capacity limits.
  - **Latency Tracking:** Tracks exponentially weighted moving average time-to-first-token (`ewma_ttft_ms`) per slot and automatically quarantines repeatedly failing slots via a configurable circuit breaker.
  - **Deterministic Tie-Breaking:** Supports optional `anchor_block_hash` tie-breaking across equally scored slots and direct ingestion of `p4i/v2` job envelopes via `P4IJobRequest.from_p4i_envelope(...)`.

## Quick Start

Run the deterministic self-contained demo (4-slot `Inkling-2-Mini-QWork-IQ4` pool + multi-turn prefix reuse + tie-breaker escalation + single-slot fail-closed check):

```bash
python -B farm_router.py --slots 4 --pretty
```

Run the full test suite (unit, adversarial invariant, mixed-model isolation, bipartite edge-case, and 12-thread concurrency stress tests):

```bash
python -B test_farm_router.py
```

## Files

- `farm_router.py` — Pure stdlib multi-slot router, prefix-cache tracker, scoring engine, invariant verifier, and CLI demo.
- `test_farm_router.py` — Standalone `unittest` verification suite (zero external dependencies).
- `README.md` — Architecture summary, quick start, and verification scope notice.

## Verification Scope & Candor

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

- **Verified locally:** Deterministic unit tests in `test_farm_router.py` verify in-process fail-closed routing, key/slot/endpoint separation, identical model-pin enforcement, prefix-cache eviction, queue load balancing, latency averages, circuit breaking, and thread safety.
- **Explicit non-claims:** Routing across distinct local slots enforces process, key, and endpoint separation within the configured pool only; it does not prove independent remote hardware attestation. In broader protocol contexts, a valid QWork hash proves the work-function output, not which GPU ran chat; valid signatures do not prove distinct human operators; public addresses do not prove real-world identity. This is small-scale unaudited beta research code.
