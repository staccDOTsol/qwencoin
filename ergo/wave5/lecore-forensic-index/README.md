# leCore Zero-GPU Holographic BM25 + VSA Forensic & Theorem Memory Index

Sub-millisecond, zero-GPU, zero-embedding mid-thought forensic and formal-theorem recall for local 4B–35B Qwencoin models (`Ergo` and `Qwen` / `Inkling`), built purely on Python stdlib + NumPy (zero `hashlib`, zero ML frameworks).

## Architecture

`lecore_forensic_index.py` fuses two complementary, strictly deterministic retrieval channels over a unified 4-domain corpus:

1. **Exact `O(total tokens)` Inverted-Postings Okapi BM25 (`float64`)**
   - Single-pass postings construction with precomputed non-negative BM25+ IDF and length-normalized posting weights.
   - **Exact query-TF weighting**: `sum_{t in unique(q)} qtf(t) * IDF(t) * BM25_TF(t, d)` (verified to `< 1e-11` against a textbook `O(N * |q|)` reference and exact linear scaling on repeated query terms).
2. **Dense Bipolar MAP-I Holographic VSA Superposition Memory (`D = 1024`, `float32`)**
   - Deterministic `{-1, +1}^D` atomic hypervectors generated via dual-salted `zlib.crc32` + vectorized `SplitMix64` bit-unpacking (zero `hashlib`, bit-identical across runs).
   - Superposes 5 orthogonal role-bound channels into one normalized `D`-dim vector per record:
     - IDF-weighted lexical unigrams (`v_lex`)
     - Hadamard role-bound title & tags (`R_title * v_title`, exact self-inverse unbinding)
     - Cyclic-permutation order-sensitive bigrams (`R_bigram * sum h(a) * Pi(h(b))`)
     - IDF-weighted character 4-grams (`R_char4 * v_char4`, giving smooth pure-OOV morphological fallback when BM25 lexical overlap is zero)
     - Domain role binding (`R_domain * norm(h(domain))`) + domain-level holographic superposition traces
   - Single BLAS matrix-vector dot product `doc_vsa_matrix @ q_vec` scores all documents in sub-millisecond time.

## Unified Multi-Domain Corpus (209 Built-In Records)

| Domain | Count | Coverage |
| :--- | :---: | :--- |
| `cascades_lean` | 18 | All 8 `cascades-lean` modules (`SingleTarget`, `GraphSchedule`, `YieldScaling`, `UniversalBounds`, `NonlinearCLMM`, `NetLedger`, `FullDynamics`, `CompoundingAndLimits`) + failure boundaries (`\|u_a - u_b\| > 8f`, `(S_0 - B_burned) * NAV == R_0`, 16-slot TWAP, EIP-8429 `SlotReferenceFee`, `StaleQuoteShield`) |
| `the_book` | 18 | Generic pool-forensic archetypes: asymmetric sell-fee traps, hollow liquidity ladders, Block-0 creation-slot clusters, curve-shape cosine clusters, Gini/HHI concentration, wash-volume loops, JIT sandwiches, upgrade-authority contradictions, Wilson 95% CI non-attribution limits |
| `aichat_fyi` | 155 | Complete 145-action `aichat.fyi` catalog (111 `read_only`, 34 `write` across all 7 categories) + 10 protocol rules (mid-thought grounding, write approval gate, untrusted chain data isolation, integer sats, weight-resident circuits, Graph bonds, CLOB WAL/escape, Tor v3 E2EE) |
| `onchain_incidents` | 18 | Strictly synthetic on-chain incident & Graph forensic records (`INC-SYN-001`..`INC-SYN-018`) |

An optional `load_aichat_catalog_documents(path)` loader is also included for ingesting custom JSON action catalogs at runtime.

## Verified Benchmarks (`python -B test_forensic_index.py`)

Measured on CPU (zero GPU, `vsa_dim=1024`, 209 unified records, 20 unfiltered multi-domain queries x 10 passes = 200 timed queries):

| Metric | Measured Result | Target |
| :--- | :---: | :---: |
| Fresh index build time (median of 3) | `180.16 ms` | — |
| Query latency p50 | `0.340 ms` | `< 5 ms` |
| Query latency p95 | `0.513 ms` | `< 5 ms` |
| Query latency max (200 queries) | `0.731 ms` | `< 5 ms` |
| Top-1 recall (20 unfiltered queries) | `19/20 (95.0%)` | — |
| Top-3 recall (20 unfiltered queries) | `20/20 (100.0%)` | `>= 95%` |
| Context token savings (avg / min, incl. schema + call overhead) | `98.03%` / `97.84%` | `> 80%` |
| Full corpus vs compact top-3 retrieval | `27,209` -> `~536` tokens | — |
| Zero-`hashlib` poisoned subprocess (`sys.modules['hashlib'] = None`) | `PASS` | Clean |

## Mid-Thought Tool Integration (`query_forensic_memory`)

`MidThoughtMemoryAdapter` intercepts `query_forensic_memory(query, top_k=3, domain=None)` mid-thought across both model families:

- **Amazon Ergo** (`<ctrl3>{"name":"query_forensic_memory","arguments":{...}}<ctrl4>`):
  - `mode="inline"` injects `<ctrl5>{compact_json}<ctrl6>` directly inside `<ctrl1>..<ctrl2>`.
  - `mode="template"` emits `<ctrl100>CodeExecutor<ctrl0>{compact_json}<ctrl100>Assistant<ctrl0><ctrl1>`.
- **Qwen / Inkling** (`<tool_call>` JSON or `<function=query_forensic_memory>` XML):
  - Injects `<tool_response>{compact_json}</tool_response>` back into `<think>...</think>`.

## Quick Usage

```bash
# Run full test & benchmark suite (bytecode-free)
python -B test_forensic_index.py

# Inspect index stats
python -B lecore_forensic_index.py --stats

# Query mid-thought memory from CLI
python -B lecore_forensic_index.py -q "permanent trending shock LVR exceeds fee burn 8f" -k 3

# Emit OpenAI/Ergo/Qwen tool schema
python -B lecore_forensic_index.py --schema
```

## Methodological & OPSEC Notice

All forensic archetypes and synthetic incident records (`INC-SYN-*`) are strictly generic, descriptive statistical patterns. Public ledger metrics do not identify real-world operators without external KYC or legal process.
