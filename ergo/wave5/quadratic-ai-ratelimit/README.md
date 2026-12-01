# Quadratic Same-Window Rate Limiter (`SlotReferenceFee` / EIP-8429 x AI, Graph & MCP)

Pure Python stdlib, **100% exact-integer** (zero floating-point literals, zero `float()` calls, zero `/` true-division) rate-limiting engine adapting the `SlotReferenceFee` / `EIP-8429` quadratic repetition law to:

1. **Local & hosted AI inference servers** (`/v1/chat/completions`, `/v1/completions`)
2. **`aichat.fyi` Graph posting relays** (posts, replies, anti-spam & Sybil-cluster defense)
3. **Model Context Protocol (MCP) tool servers** (`tools/call` JSON-RPC guard + Python decorator)

## Core Law (Exact Integer Math)

For the `k`-th call (`k >= 1`) in a sliding window (`window_mode="sliding"`) or fixed slot (`window_mode="fixed_slot"`):

```text
extra_cost(k) = min(max_cost,     base_cost     * (k - 1)^2)
delay_ms(k)   = min(max_delay_ms, base_delay_ms * (k - 1)^2)
```

- **`k = 1` human invariance:** `extra_cost(1) = 0`, `delay_ms(1) = 0` — casual users making at most one call per window pay **zero extra cost and zero latency friction**.
- **Quadratic escalation (`k >= 2`):** Rapid same-window flooding escalates as `0, 1x, 4x, 9x, 16x, 25x, ...` up to exact hard caps `max_cost` / `max_delay_ms`.
- **Sybil-cluster content-hash detector:** Canonicalizes text and JSON payloads (case-folding, whitespace collapse, zero-width character stripping, sorted JSON keys with `parse_float=str`) and hashes them with SHA-256. Splitting identical spam across `N` distinct identities still escalates `effective_k = max(k_identity, k_content)` quadratically while organic users posting unique content stay at `k = 1 -> 0`.

## Comparative Simulation Benchmark (90% Humans / 10% Flood Bots)

Deterministic replay of `90` casual humans (`450` unique requests) + `10` aggressive flood bots (`3,600` requests across `5` direct flooders + `5` Sybil-cluster spam bots) over `60,000 ms` (`window_ms=10,000`, `base_cost=100`, `bot_window_budget=1,000`, all ratios in exact integer basis points):

| Strategy | Human Admit | Human Penalty | Human Tax / Delay | Bot Admitted | Bot Suppressed | Sybil Hits |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `token_bucket_global` | 59/450 (13.11%) | 391/450 (86.89%) | 0 / 0 ms | 865/3600 | 2735/3600 (75.97%) | 0 |
| `token_bucket_per_identity` | 450/450 (100.00%) | 0/450 (0.00%) | 0 / 0 ms | 390/3600 | 3210/3600 (89.16%) | 0 |
| `flat_fee` | 450/450 (100.00%) | 450/450 (100.00%) | 45000 / 45000 ms | 600/3600 | 3000/3600 (83.33%) | 0 |
| `quadratic_ratchet` (`sliding`) | **450/450 (100.00%)** | **0/450 (0.00%)** | **0 / 0 ms** | **19/3600** | **3581/3600 (99.47%)** | **1499** |
| `quadratic_ratchet` (`fixed_slot`) | **450/450 (100.00%)** | **0/450 (0.00%)** | **0 / 0 ms** | **114/3600** | **3486/3600 (96.83%)** | **1794** |

- **100-Identity One-Shot Sybil-Rotation Stress** (`100` fresh identities sending identical spam once + `90` organic humans in one window):
  - `token_bucket_per_identity`: **`0.00%`** Sybil suppression (`0/100` blocked)
  - `quadratic_ratchet` + Sybil detector: **`96.00%`** Sybil suppression (`96/100` blocked, `99` Sybil triggers) with **`0.00%`** human penalty (`0/90`)

## Quick Usage

### CLI Benchmark & Domain Schedules

```bash
python -B quadratic_limiter.py --benchmark --demo-schedule
python -B quadratic_limiter.py --benchmark --json
```

### WSGI Middleware (AI Inference / Graph Relay)

```python
from quadratic_limiter import DomainPresets, QuadraticRateLimiter, QuadraticRateLimitWSGI

limiter = QuadraticRateLimiter(DomainPresets.llm_inference())
wsgi_app = QuadraticRateLimitWSGI(your_wsgi_app, limiter)
```

- Automatically preserves `wsgi.input` for downstream handlers, injects `X-RateLimit-*` headers, hashes `X-API-Key` identities, and returns structured exact-integer HTTP `429 Too Many Requests` + `Retry-After` on breach.
- For stdlib `http.server.ThreadingHTTPServer`, wrap your handler with `make_rate_limited_handler(MyHandler, limiter)` (`QuadraticRateLimitHTTPMixin`).

### MCP Tool Decorator & JSON-RPC Guard

```python
from quadratic_limiter import DomainPresets, QuadraticRateLimiter, mcp_quadratic_ratelimit

limiter = QuadraticRateLimiter(DomainPresets.mcp_tool_server())

@mcp_quadratic_ratelimit(limiter, tool_name="post_graph_note", on_reject="mcp_error")
def post_graph_note(*, agent_id: str, body: str) -> dict:
    return {"ok": True, "body": body}
```

- Strips caller metadata (`agent_id`, `caller_id`, `client_id`, `identity`, `offered_budget`) before hashing tool arguments so Sybil agents invoking a tool with identical payloads hit the same content-cluster ratchet.
- Use `MCPRateLimitGuard(limiter).handle_jsonrpc(request, tool_registry, identity=...)` to guard JSON-RPC 2.0 `tools/call` dispatchers with code `-32029`.

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python -B test_quadratic_limiter.py
```

Tests verify `k=1 -> 0` invariance, exact `(k-1)^2` monotonicity/convexity/caps (`> 2^53` integers), 10-identity Sybil burst detection, comparative simulation metrics (`0.00%` human penalty, `> 95%` bot flood suppression in both sliding and fixed-slot modes), live loopback HTTP/WSGI/MCP integrations, pure-stdlib AST zero-float / zero-`/` enforcement, and zero-`__pycache__` hygiene.
