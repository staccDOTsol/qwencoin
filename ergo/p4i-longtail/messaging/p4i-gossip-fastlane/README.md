# `p4i-gossip-fastlane` — Zero-Custody P2P Mempool & Anti-Spam Relay

`gossip_fastlane.py` is a zero-custody peer-to-peer pre-block gossip relay and anti-spam filter for signed `p4i/v2` envelopes (`job`, `commit`, `reveal`, `reexec`, `dispute_step`, `settle`, `slash`, `provider`). It runs on Python standard library plus NumPy with **zero `hashlib` or `hmac` imports** (passing strict 9-module crypto poisoning) and executes every SHA-256 and `QWork/1` check inside `artifacts/model-qwencoin-circuits.safetensors` (`252` tensors, `140d1f59...a4da`).

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

## Verification Scope & Beta Candor

- **Machine-checked locally:** Weight-resident SHA-256 envelope IDs (`sha256.*`), pure-Python BIP-340 Schnorr signature checks using weight-resident tagged SHA-256, exact-integer `SlotReferenceFee` quadratic burst limits, weight-resident `QWork/1` micro-PoW stamp mining and verification (`qwork.v1.*`), negative ablation checks (`--ablate=round`, `--ablate=qwork`), cyclic mesh deduplication, and loopback HTTP relay propagation.
- **Small-scale unaudited beta status:** This package is a local research prototype and has not received an external security audit. Relay nodes never hold caller private keys or custody funds; they only validate and forward immutable signed envelopes before block confirmation.
- **Explicit non-claims:** A valid QWork hash proves the work-function output, not which GPU ran chat. Valid signatures do not prove distinct human operators; public addresses do not prove real-world identity.

## Fail-Fast Verification & Storm Defense

Before admitting a frame to the pre-block mempool or forwarding it to mesh peers, `GossipFastlaneNode.ingest(...)` runs checks from cheapest to most expensive:

1. **Peer Quarantine & Flood Cap:** Blocks quarantined peers (`PEER_QUARANTINED`) and peers exceeding `peer_max_msgs_per_window` (`PEER_FLOOD_RATE_EXCEEDED`).
2. **Frame Bounds & Hop TTL:** Drops oversized payloads (`FRAME_TOO_LARGE`), invalid JSON (`MALFORMED_JSON`), and out-of-range `ttl_hops` (`INVALID_TTL`).
3. **O(1) Seen-ID Deduplication:** Drops any already-seen `envelope_id` immediately (`DUPLICATE_ENVELOPE`), preventing cyclic mesh gossip storms and replay loops even after block-confirmed mempool eviction.
4. **Freshness & Weight-Resident Signature Verification:** Checks `timestamp_ms` bounds (`ENVELOPE_EXPIRED_REPLAY` / `ENVELOPE_FUTURE_TIMESTAMP`), recomputes `envelope_id` strictly in `sha256.*` weights, and verifies `sig_bip340` BEFORE charging the sender's anti-spam window (preventing spoofed-key quota exhaustion).
5. **Nonce Replay & `SlotReferenceFee` Quadratic Anti-Spam:** Blocks duplicate `(sender_pubkey, op, job_id, nonce)` replays (`409 NONCE_REPLAY`) and computes exact-integer quadratic penalties over sliding sender and weight-hashed content windows (`effective_k = max(k_sender, k_content)`):

   | Call Index `k` | `penalty_units = (k - 1)^2` | Fee Penalty (sats) | Backoff (ms) | Unbonded `QWork/1` Work Factor |
   |---:|---:|---:|---:|---:|
   | `1` (normal caller) | `0` | `0` | `0` | `4` (base only) |
   | `2` | `1` | `100` | `25` | `8` |
   | `3` | `4` | `400` | `100` | `20` |
   | `4` | `9` | `900` | `225` | `40` |
   | `5` | `16` | `1600` | `400` | `68` |

6. **Bonded Fast-Lane vs. Unbonded `QWork/1` Micro-PoW:** Stake-bonded identities (`bond_sats >= 100,000`, not slashed) bypass proof-of-work within their free burst cap (`k = 1 -> 0` penalty). Unbonded callers attach an 80-byte `QWork/1` stamp bound to `(sender_pubkey, envelope_id, timestamp, nBits)` verified strictly in weights with replay-protected weight-SHA-256 nullifiers (`409 QWORK_STAMP_REPLAY`).
7. **Split-Horizon Bounded Fanout:** Forwards immutable signed envelopes with `ttl_hops - 1` to at most `fanout` peers that have not yet seen `envelope_id`, excluding `from_peer`.

## Quick Usage

Run all commands with `python -B` (zero `__pycache__`). Pass `--shard <path>` or set `QWENCOIN_SHARD` if running outside the repository root.

```bash
# Inspect exact-integer SlotReferenceFee quadratic schedule
python -B gossip_fastlane.py schedule --steps 6

# Verify canonical 252-tensor shard, BIP-340 Vector 0, and zero hashlib
python -B gossip_fastlane.py self-test

# Run 4-node cyclic mesh demo (bonded fast-lane + unbonded QWork/1 + replay block)
python -B gossip_fastlane.py demo

# Start a loopback HTTP P2P relay node (/gossip/v2/relay, /mempool, /status, /peers)
python -B gossip_fastlane.py serve --host 127.0.0.1 --port 8422 --node-id relay-0

# Run full 8-test verification suite (including 9-module crypto poison subprocess)
python -B test_gossip_fastlane.py
```

## Plain-English Glossary

- **Zero-custody relay:** A message forwarder that passes signed notices between peers without ever holding user money or private signing keys.
- **Weight-resident circuit:** Verification math stored directly inside the model's weight file instead of external cryptographic helper code.
- **Safetensors:** A safe binary file format that stores numeric weight arrays without runnable code.
- **BIP-340 / Schnorr:** A compact digital signature method proving a message was signed by a matching private key.
- **QWork/1:** A proof-of-work puzzle computed by running fixed neural-network weight matrices on an 80-byte header so unbonded callers pay a tiny compute stamp per message.
- **Quadratic anti-spam (`SlotReferenceFee`):** A rate rule where one normal message pays zero penalty, while rapid bursts grow quadratically in cost (`1, 4, 9, 16, ...`).
- **Slashing:** Burning a locked deposit when cryptographic proof shows a bonded participant cheated; slashed keys immediately lose fast-lane priority.

## Files

- `gossip_fastlane.py` — Weight-resident SHA-256/BIP-340/`QWork/1` engine, `SlotReferenceFee` quadratic filter, `GossipFastlaneNode`, `GossipMesh`, loopback HTTP P2P server, and CLI.
- `test_gossip_fastlane.py` — 8 end-to-end tests covering 9-module crypto poisoning, all 8 `p4i/v2` ops, quadratic & Sybil-cluster scaling, live `QWork/1` mining & `--ablate=qwork`/`--ablate=round` proofs, cyclic mesh storm prevention, peer quarantine, loopback HTTP mesh, CLI smoke, and OPSEC hygiene.
- `README.md` — Protocol specification, quadratic schedule, usage, candor scope, and plain-English glossary.
