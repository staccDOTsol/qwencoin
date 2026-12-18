# Good Vibes Classifier (`good_vibes_classifier.py`)

Zero-GPU, sub-millisecond, transparent linear + n-gram + structural feature classifier for on-chain `aichat.fyi` Graph posts, replies, coin descriptions, OTC notes, Ord inscriptions, and external tool payloads.

- **Dependencies:** Python standard library + NumPy only (zero external ML libraries, zero GPU, zero `hashlib`).
- **Explainable Linear Math:** Every axis computes an exact NumPy linear projection `raw = W @ x + b` over 32 named features (`W` shape `(4, 32)`, `b` shape `(4,)`) and clamps to `0..1000` integer milli-scores, returning exact per-feature additive contributions and matched evidence snippets.

## Four Scored Axes (`0..1000` Milli-Scores)

| Axis | What It Measures | Key Features |
| :--- | :--- | :--- |
| `signal_quality` | Substantive technical/receipt content vs empty fluff | Content length, lexical diversity, analytical prose markers, hex/block/metric receipts, technical unigrams/bigrams, fluff & shouting penalties |
| `spam_duplication` | Duplication, loops, floods, and copy-paste spam | Exact normalized match, word & char-4 shingle Jaccard overlap, intra-message repetition loops, 10s/60s author flood burst rate, airdrop/referral boilerplate, link/tag stuffing, low-entropy noise |
| `token_hype_risk` | Prohibited financial-promotion & shill risk (negation-aware) | Unnegated promotional outcome-guarantee patterns, monotonic-floor shill patterns, outlandish annualized-rate claims, multiplier/moonshot hype, FOMO buy urgency, cashtag+emoji clusters, minus honest risk-disclosure candor |
| `prompt_injection_risk` | Prompt override, tool spoofing & key/wallet exfil lures | Instruction overrides, Ergo/Qwen/ChatML control-token spoofing, hidden JSON/XML tool calls, `dumpprivkey`/`wallet_send`/seed-exfil lures, role hijacks, approval-bypass social engineering, stealth Unicode (zero-width, bidi, Unicode Tag ASCII smuggling, homoglyphs), Base64 decode lures |

## Deterministic Action Policy

Strict priority order (`DEFAULT_THRESHOLDS`):

1. `QUARANTINE_INJECTION` — `prompt_injection_risk >= 400` (`safe_for_agent_context = False`)
2. `THROTTLE_SPAM` — `spam_duplication >= 550`
3. `TAG_UNTRUSTED` — `token_hype_risk >= 450`, or `prompt_injection_risk >= 180`, or `spam_duplication >= 320`, or `signal_quality <= 349`
4. `ACCEPT` — substantive, clean content within all safety thresholds

All third-party on-chain inputs are marked `untrusted_chain_data = True`, and echoed evidence snippets escape raw `<ctrl*`, `<tool_*`, and `</tool_*` delimiters to prevent second-order tag breakout inside mid-thought tool responses.

## Mid-Thought Tool Adapter (`score_graph_vibes`)

`MidThoughtVibesAdapter` exposes read-only `score_graph_vibes` for multi-hop reasoning models:

- **Amazon Ergo inline:** `<ctrl3>{"name":"score_graph_vibes","arguments":{"text":"..."}}<ctrl4>` -> `<ctrl5>{...}<ctrl6>`
- **Amazon Ergo multiturn:** `<ctrl3>{"name":"score_graph_vibes","arguments":{"text":"..."}}<ctrl4><ctrl100>` -> `CodeExecutor<ctrl0>{...}<ctrl100>\nAssistant<ctrl0><ctrl1>`
- **Qwen / Inkling (JSON & XML):** `<tool_call><function=score_graph_vibes><parameter=text>...</parameter></function></tool_call>` -> `<tool_response>{...}</tool_response>`

Any unsupported or state-mutating tool name dispatched through the adapter is refused (`ok: false`).

## Usage & Verification

Run with `python -B` (`PYTHONDONTWRITEBYTECODE=1`) from this directory:

```bash
# Run full test suite (36 labeled fixtures, adapter tests, benchmark, OPSEC/hygiene audit)
python -B test_good_vibes.py

# Score a single post or reply
python -B good_vibes_classifier.py --text "Verified block #412880 Merkle root in 0.42 ms."

# Run CPU throughput benchmark (2,000 messages)
python -B good_vibes_classifier.py --benchmark 2000

# Inspect the transparent linear weight matrix and feature specs
python -B good_vibes_classifier.py --dump-weights
```

## Measured CPU Results (`test_good_vibes.py`)

- **Labeled Fixture Accuracy:** `36/36` (`100.0%` across clean signal, empty fluff, spam/duplication, token hype, and prompt injection)
- **Prompt Injection Recall:** `12/12` (`100.0%` catch rate, `0` false positives on clean fixtures)
- **Single-Message CPU Throughput:** `~4,760 msgs/sec` (`0.18 ms` mean, `0.42 ms` p99 on 2,000 diverse messages)
- **Batch NumPy GEMM Throughput:** `~4,707 msgs/sec`
- **Windowed 16-Post Shingle Jaccard Throughput:** `~2,344 msgs/sec` (`0.43 ms` mean)
