# LeCore Holographic Context Compressor + OpenZoo x402 Gateway

**Plain-English Overview:** Sending all 50 `aichat.fyi` tool schemas on every prompt burns ~6,000+ tokens before a local model even starts thinking, slowing time-to-first-token (TTFT) and inflating per-call cost. This pack pairs a pure-NumPy O(n) BM25 + Holographic Vector Symbolic Architecture (VSA) tool/memory retriever (`lecore_midthought_retriever.py`) with a pure-stdlib HTTP `402 Payment Required` (`x402`) pay-per-call OpenAI proxy (`openzoo_x402_gateway.py`), shrinking prompt tokens by **76.89%** on average while charging deterministic integer-satoshi quotes directly on the compressed prompt with zero accounts and zero API keys.

---

## Components

1. **`lecore_midthought_retriever.py`** *(pure NumPy + Python stdlib; zero GPU, zero neural embedding model)*
   - **O(total tokens) Inverted-Postings Okapi BM25 + Exact QTF Weighting:** Single-pass postings construction (`O(sum_d |d|)`) with Robertson–Spärck Jones / Lucene IDF and exact `k3` query-term-frequency saturation (`((k3 + 1) * qtf) / (k3 + qtf)`). Queries touch only matching postings lists.
   - **O(total tokens) Sparse Random-Projection Holographic MAP-VSA:** Deterministic FNV-1a + SplitMix64 sparse bipolar projections (`D = 1024`, `k_proj = 16`) with exact self-inverse Hadamard role-filler binding (`base`, `name`, `category`, `endpoint`, `body`, `ngram`) and character 3/4-gram subword superposition for typo/morphological resilience.
   - **Dual-Level Catalog Index + Pinned Weight-Circuits:** Indexes all **145 atomic actions** and **50 compact tools** from `AICHAT-FYI-ACTION-CATALOG.json`, fuses atomic-to-compact scores without cardinality bias, and **always retains** core weight-resident circuits (`sha256`, `qwork_eval`) plus the top domain-matched `aichat.fyi` tools.
   - **Sliding Holographic Memory:** Bounded sliding-window memory over Graph posts, chain telemetry, and protocol/model specs (`QWENCOIN-MODEL-REGISTRY.json`), explicitly fencing third-party Graph posts as `UNTRUSTED_DATA`.

2. **`openzoo_x402_gateway.py`** *(100% pure Python stdlib; zero external dependencies)*
   - **Zero-Account OpenAI-Compatible Proxy:** Sits in front of any local Qwencoin model endpoint (`ergo_fleet_router`, `llama-server`, `vLLM`, MLX) serving `GET /health`, `GET /v1/models`, `GET /v1/x402/pricing`, `POST /v1/chat/completions`, and `POST /v1/completions` without user accounts, cookies, or API keys.
   - **Spec-Clean HTTP `402 Payment Required` (`x402`) Challenges:** Computes deterministic integer-satoshi quotes (zero float drift) from compressed prompt tokens + `max_tokens`, binds every challenge & receipt to the canonical SHA-256 `request_hash`, protects challenges with an HMAC-SHA256 MAC, and emits `WWW-Authenticate: x402 ...`, `PAYMENT-REQUIRED`, `X-402-Challenge-Id`, and `X-402-Amount-Sats`.
   - **Idempotent Receipt Verification & Thread-Safe Replay Protection:** Verifies constant-time HMAC-SHA256 receipts (`hmac-sha256`) and optional devnet mock proofs (`mock-x402-devnet` when explicitly enabled), supports safe cached retries via `Idempotency-Key` (`X-402-Idempotent-Replay: true`), and blocks concurrent or sequential receipt / `tx_ref` replays with `409 Conflict`.
   - **Optional LeCore In-Flight Bridge:** When attached (`--enable-lecore`), compresses large tool catalogs before quoting so callers pay strictly for the compressed token count.

3. **`test_lecore_openzoo.py`** *(comprehensive verification suite)*
   - Verifies O(n) BM25(QTF) postings sparsity & linear scaling, MAP-VSA exact role unbinding & zero-BM25 typo recovery, 20-query 7-domain `recall@8 >= 95%` & `>= 65%` compression gates, sliding memory eviction & untrusted-data fencing, pure-stdlib import of `openzoo_x402_gateway.py` with `numpy` blocked, live loopback HTTP `402 -> 200 -> idempotent retry -> 409 replay race -> 402 tamper/underpay/expiry/substitution`, combined LeCore+OpenZoo 50-tool bridge, and strict OPSEC hygiene.

---

## Measured Benchmark Results (20 Queries × All 7 `aichat.fyi` Domains, `top_k = 8`)

| Metric | Measured Result | Target Gate |
|---|---|---|
| Indexed Surface | 145 atomic actions / 50 compact tools (7 domains) | All 7 domains |
| Overall `recall@8` | **100.0%** (20/20 queries) | `>= 95.0%` |
| Minimum Per-Domain `recall@8` | **100.0%** across all 7 domains | `>= 95.0%` |
| Baseline Full 50-Tool Prompt | `21,472` chars (`6,073` calibrated tokens; `20,059` tool chars) | Full catalog |
| Mean Full-Prompt Token Reduction | **76.89%** (min: **71.61%**) | `>= 65.0%` |
| Mean Full-Prompt Char/Byte Reduction | **76.63%** (min: **71.39%**) | `>= 65.0%` |
| Mean Tool-Schema Byte Reduction | **82.03%** | `>= 75.0%` |
| Core Weight-Circuits Pinned | `sha256`, `qwork_eval` retained on 20/20 queries | Mandatory |
| Median Retrieval Latency (CPU) | **~1.8 ms** (zero GPU, zero embedding model) | Real-time |

### Per-Domain `recall@8`

| Domain | `recall@8` |
|---|---|
| `weight_circuits` | 100.0% |
| `graph_social` | 100.0% |
| `ord_explorer` | 100.0% |
| `hashfun_markets` | 100.0% |
| `exchange_clob_perps` | 100.0% |
| `dex_amm_otc_swaps` | 100.0% |
| `e2ee_tor_transport` | 100.0% |

---

## Usage

```bash
# Run the 20-query 7-domain LeCore benchmark (relative catalog discovery or AICHAT_ACTION_CATALOG_PATH)
python -B lecore_midthought_retriever.py --benchmark

# Run a single ad-hoc mid-thought tool + memory retrieval query
python -B lecore_midthought_retriever.py --query "Verify Pyth oracle prices and L1 QCSC anchors" --top-k 8

# Start the zero-account x402 gateway in front of any local OpenAI-compatible model backend
python -B openzoo_x402_gateway.py --host 127.0.0.1 --port 8402 --backend-url http://127.0.0.1:8080 --enable-lecore

# Run the full verification suite (zero __pycache__)
python -B test_lecore_openzoo.py
```

---

## Scope & Honest Boundaries

- **Experimental local infrastructure:** The x402 gateway implements deterministic satoshi quoting, HMAC-SHA256 receipt verification, and optional devnet mock proofs (`--allow-mock-receipts`, disabled by default). Connecting receipt settlement to live on-chain L1/Lightning confirmation requires plugging an external chain verifier into the receipt verification step.
- **No investment or return claims:** Satoshi quotes are purely deterministic technical metering for local inference compute and carry no economic guarantee.
