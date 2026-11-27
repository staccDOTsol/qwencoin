# Verification and release boundary

## What this proves

| Path | Evidence |
|---|---|
| Pyth-format cryptography and BTC conversion | Official signed direct Ed25519 upstream vector verified offline. A different, explicitly synthetic proof supplies both gold/USD and BTC/USD and triangulates to exactly 100,000 sats when displayed in whole sats per gram. Two disconnected Bitcoin Core regtest histories committed the same proof bytes at height 102; fork A accepted the reference, fork B paused under its tighter policy, and both replayed after block invalidation/reconsideration. |
| Oracle liveness and misconduct logic | Tests cover proof parsing/signatures, per-leg time and skew, confidence, path agreement, registry activation, round replay, equivocation evidence and rollback. The proofs authenticate publisher bytes, not physical delivery of a commodity or objective price truth. |
| FUN | Verified manifest linked to the proof commitment; capped OTC issuance; separate fixture with OTC sale, AMM buyback/burn and depleted-reserve behavior; composite, synthetic reserve-backed and collateralized tracking tests. Mint policy does not expose a spend key or production issuer. |
| Spot CLOB and API | Actual loopback HTTP/WS, signed headless maker, authenticated private and sequenced public streams; book printed partial fill at resting price, retained priority, GTC/IOC/FOK/post-only/STP, cancel races, idempotency, dead-man, journal re-open and deterministic replay. Pending and settled funds remain distinct. |
| Settlement | Two Bitcoin Core v28.1 regtest nodes with different block histories, matched actual local trades, spent both compatible P2WSH claims, executed both expired refunds, rejected premature refund, withheld credit through a reorg, and replayed without double settlement. Existing v8 AMM/OTC routes were exercised locally for quoting, signed OTC and matching script bytes. No funded AMM/OTC hedge. |
| Derivatives | Isolated fixed-point perp book and risk ledger with resting/liquidity-backed fills, margin reservations, index/mark/last, partial reduce-only, funding, liquidation, shortfall circuit break and dated maturity. Tests cover two-sided accounting and restart. This venue has no authority over the spot ledger or user collateral. |
| v8 UI entry | HTTP calls through the same v8 Handler and real headless maker API. Local Chromium at 1440×900 and 390×844 rendered the opt-in page and live local spot book, switched to the derivatives index, and passed reload/CSP/overflow/JS checks. No legacy regression is claimed for the whole live site. |

The pinned upstream `tests/check_fun.py pages` hit a client-side `BrokenPipeError` while uploading its intentionally oversized POST, on both the clean and patched v8 source. That command isn't counted as a pass. Tests of the modified entry paths and the local venue boundary are separate. Do not infer complete public UI QA from these checks.

## Local performance, not production HFT

One synthetic market, Linux x86-64, Python 3.12.14, AMD EPYC 9V74 as reported by the host. Direct engine: 1,376 serial commands/s, 2.86 ms p99 command acknowledgment, 2.93 ms p99 acknowledgment with fill. Loopback REST: 2.02 ms p99 steady fill reply, 9.85 ms on a four-account burst, about 1019 steady fills/s in an 80-fill run. Public WebSocket delivery was **10.05 ms p99** using commit wakeups, down from the first polling-only build's 108.65 ms. Process restart to first local book was about 181 ms. Matching acknowledgment is not chain finality. Raw benchmark workload, timings and reproducible commands are in `clob/` and `api/`.

## Required before a real rollout

1. Get independent production proof/provider policies and feed IDs, test live read-only, and implement audited on-chain validation and signed configuration activation across participating forks. A relay, provider quorum, and native fork enforcement are not interchangeable.
2. Define actual issuance/physical reserve/custody and recovery by asset type and enforce the claims. Implement and audit native FUN issuance, finalized deposits, on-chain exits and per-chain settlement wiring. Disable legacy terminal transitions before routing real settlement through the gate.
3. Audit AMM/OTC execution and prove funded settlement, reserved obligations, adapter restart, reorg reversal and refunds supervised on every approved pair. Keep actual user funds and production credentials out of fixtures.
4. Replace polling if targeting fast market data. Run load/recovery tests with multiple books, actual specs and hardware, including message loss and failover. Review portfolio risk, mark sources and funding rules before real collateral. Complete trader-grade UI/API coverage and settle fund custody before any listing.
5. Code review and a separate explicit activation. Nothing attached is installed on the pod, pushed upstream, added to v8 live endpoints or enabled for real trading.

The final offline suite ran 83 tests, plus both pinned v8 HTTP checks, two browser viewport runs, and two independent regtest exercises.
See `receipts/acceptance.log`, `receipts/stack.json`, `receipts/browser.log`, the oracle/settlement receipts, and per-module instructions. Fixture keys in source only identify synthetic tests and are not operational credentials.
