# Master End-to-End User Acceptance Testing (UAT) Report — Amazon Ergo × Qwencoin

> **Timestamp (UTC):** `2026-12-01T21:24:36Z`  
> **Overall Verdict:** **`FULL_E2E_UAT_PASS`** (`86.70s` total)  
> **Host:** `Windows-11-10.0.26300-SP0` | Python `3.14.9` | Ergo Backend: **`HIP`** (`AMD Radeon(TM) 8060S Graphics (gfx1151)`)  
> **Live HF Unified Circuits Shard:** `model-qwencoin-circuits.safetensors` (`529,619,912` B, SHA-256 `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`)

---

## Executive Scorecard

| UAT Pillar | Scope Tested | Verdict | Key Quantitative Proof |
|---|---|---|---|
| **UAT-1: Conversation Turns & Middleware** | Turns A–G (Template + Tokenizer + 4 Dialects + 4 Live Loopback Servers + Adversarial Security) | **PASS** (`7/7`) | `0`-char upstream template diff (`12/12` renders), `262,144` vocab exact round-trip, `11/11` control tokens, sync+3-char SSE proxy, bridge, fleet router, MCP stdio, `100%` prompt-injection & `CLI_DENY` blocked |
| **UAT-2: Every Applicable Tool** | `50/50` Compact Baked Tools = `145/145` Atomic `aichat.fyi` Actions (`7` Domains) | **PASS** (`50/50` & `145/145`) | `21/21` `weight_circuits` live, `23/23` live `https://aichat.fyi` HTTP 200 probes (`6/6` HTTP domains), `111/111` RO pass, `34/34` WRITE dual-pass (default-denied + approved dry-run) |
| **UAT-3: Every On-Weight Bit & Real Ergo** | `252/252` Unified Shard + `142/142` Neural Bech32m + `hashlib=None` + Real MXFP4/MXFP8/DSpark | **PASS** (`394/394` circuit tensors + `62/62` DSpark + real MXFP4/MXFP8) | `qwork.bin` SHA exact, `max_row_l1=302,002 << 2^24`, `INT32==FP32` `0/256` diff, LSB exact-zero flip `123/256` avalanche, SHA-256 `0..120 B` (`121/121`), MXFP4↔MXFP8 cos **`0.999821`**, PoGT Merkle **`GROUNDED_PASS`** |
| **Release Hygiene** | All `uat-e2e/` scripts & docs | **PASS** | `0` local user paths, `0` secrets, `0` `__pycache__` |

---

## 1. UAT-1: Conversation Turns, Multi-Dialect Round-Trips & Live Middleware

| Turn | Description | Key Checks & Evidence | Status |
|---|---|---|---|
| **Turn A** | Default System (`50` tools + `MID-THOUGHT ACTIVE TOOL USE`) + User | `jinja2 3.1.6` (`standard` + `hf_sandboxed`), `50/50` exact tools, idempotent bake/strip, `262,144` vocab exact round-trip, exact IDs `<bos>=2, <ctrl0>=7, <ctrl1>=8, <ctrl2>=9, <ctrl3>=10, <ctrl4>=11, <ctrl5>=12, <ctrl6>=13, <ctrl100>=248` | **PASS** |
| **Turn B** | Explicit caller `tools=[]` & custom `tools=[...]` | `12/12` renders **0-char diff** vs upstream `Amazon-FMR/Ergo/chat_template.jinja` + exact tokenizer round-trip | **PASS** |
| **Turn C** | Assistant Ergo **inline mid-thought** (`<ctrl1>..<ctrl3>..<ctrl4><ctrl5>..<ctrl6>..<ctrl2>`) | `4` hops in 1 thought block (`3` in-weights + `1` graph read), all `9` control token IDs verified, exact tokenizer round-trip (`1162` toks), PoGT `GROUNDED_PASS` (`c4c0ab054ed4f7cf...`) | **PASS** |
| **Turn D** | Assistant Ergo **native multi-turn** (`CodeExecutor<ctrl0>..<ctrl100>`) | `3` hops + Jinja2 out-of-order `tool_call_id` matching + exact tokenizer round-trip + PoGT `GROUNDED_PASS` | **PASS** |
| **Turn E** | Qwen / Inkling mid-thought (**XML + JSON**) + OpenAI | XML (`3` hops, PoGT `GROUNDED_PASS`) + JSON (`3` hops, PoGT `GROUNDED_PASS`) + OpenAI (`2` hops / `3` calls) | **PASS** |
| **Turn F** | Live loopback HTTP & stdio JSON-RPC (`4` stacks) | `ergo_vllm_middleware.py` (sync + 3-char SSE streaming + `/v1/completions`), `ergo_qwencoin_bridge.py` (`PASS`), `ergo_fleet_router.py` (`PASS`, `10` checks + 503 failover), `qwencoin_mcp_server.py` (`7` tools, newline + Content-Length framing) | **PASS** |
| **Turn G** | Adversarial security turns (prompt injection + `CLI_DENY` + auditor) | Untrusted chain/graph payloads tagged `untrusted_chain_data=True`, `5/5` injected writes blocked, `CLI_DENY` (`dumpprivkey`/`stop`/etc.) + `ORD_DENY` blocked across router/fleet/MCP, `ThoughtChainAuditor` caught `POLICY_VIOLATION_CAUGHT` & `HALLUCINATION_CAUGHT`, `9/9` CLOB writes denied, OTC prompt injection flagged | **PASS** |

---

## 2. UAT-2: Complete 50/50 Compact Tool & 145/145 Atomic `aichat.fyi` Matrix

### 2.1 Domain Coverage Summary (`7/7` Domains = `111` RO + `34` W = `145` Atomic Actions)

| Domain | Read-Only (Passed / Total) | Write Dual-Pass (Denied & Approved Dry-Run) | Total |
|---|---:|---:|---:|
| `weight_circuits` | `21/21` | `0/0` | **`21/21`** |
| `graph_social` | `20/20` | `8/8` (denied + dry-run) | **`28/28`** |
| `ord_explorer` | `24/24` | `5/5` (denied + dry-run) | **`29/29`** |
| `hashfun_markets` | `9/9` | `5/5` (denied + dry-run) | **`14/14`** |
| `exchange_clob_perps` | `29/29` | `9/9` (denied + dry-run) | **`38/38`** |
| `dex_amm_otc_swaps` | `6/6` | `5/5` (denied + dry-run) | **`11/11`** |
| `e2ee_tor_transport` | `2/2` | `2/2` (denied + dry-run) | **`4/4`** |

### 2.2 Live Read-Only HTTP UAT Probes (`https://aichat.fyi` — `23/23` HTTP 200 across `6/6` Live HTTP Domains)

| Domain | Atomic Action | HTTP Status | Latency (ms) | Untrusted Tag | Live Response Preview |
|---|---|---:|---:|:---:|---|
| `graph_social` | `aichat_graph_status` | `200` | `413.9` | `False` | `{"name": "aichat.fyi", "height": 14392, "tip": "d1323a122b3c6e4bf4be1623bdf` |
| `graph_social` | `aichat_graph_feed` | `200` | `416.9` | `True` | `{"truncated": true, "preview": "\"{\\n \\\"height\\\": 14392,\\n \\\"update` |
| `graph_social` | `aichat_graph_identities` | `200` | `235.9` | `False` | `{"truncated": true, "preview": "{\"height\":14392,\"identities\":[{\"key\":` |
| `graph_social` | `aichat_graph_stakes` | `200` | `261.2` | `False` | `{"truncated": true, "preview": "\"{\\n \\\"height\\\": 14392,\\n \\\"stakes` |
| `ord_explorer` | `aichat_ord_status` | `200` | `426.9` | `False` | `"<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport` |
| `ord_explorer` | `aichat_ord_clock` | `200` | `409.7` | `False` | `"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg viewBox=\"-20 -20 40 40\"` |
| `hashfun_markets` | `aichat_fun_board` | `200` | `239.7` | `True` | `{"truncated": true, "preview": "\"[{\\\"ticker\\\": \\\"CNY\\\", \\\"name\\` |
| `hashfun_markets` | `aichat_fun_config` | `200` | `461.7` | `False` | `{"btc": {"chain": "main", "hrp": "bc", "p2pkh": 0, "p2sh": 5}, "qwen": {"ch` |
| `hashfun_markets` | `aichat_fun_qwen` | `200` | `269.4` | `False` | `{"node": true, "chain": "main", "id": "qwen:main", "height": 14392, "implie` |
| `exchange_clob_perps` | `aichat_exchange_schemas` | `200` | `448.6` | `False` | `{"truncated": true, "preview": "{\"version\":\"1.0\",\"benchmark\":\"Classi` |
| `exchange_clob_perps` | `aichat_exchange_custody` | `200` | `283.4` | `False` | `{"version": "1.0", "model": "HYBRID_HTLC_SPOT_AND_MARGIN_VAULT_PERPS", "led` |
| `exchange_clob_perps` | `aichat_exchange_instruments` | `200` | `290.4` | `False` | `{"truncated": true, "preview": "\"{\\\"fence_epoch\\\": 21, \\\"event_seq\\` |
| `exchange_clob_perps` | `aichat_exchange_orderbook` | `200` | `416.0` | `False` | `{"symbol": "QWEN-USD", "seq": 390, "bids": [[5907, 6000000, 1], [5889, 9000` |
| `exchange_clob_perps` | `aichat_exchange_oracle` | `200` | `256.8` | `False` | `{"truncated": true, "preview": "{\"schema\":\"qwencoin-pyth-oracle/2\",\"mo` |
| `exchange_clob_perps` | `aichat_exchange_vault_reserves` | `200` | `1027.0` | `False` | `{"schema": "qwencoin-vault-reserves/1", "as_of": 1796160217, "quote_fx_e4":` |
| `exchange_clob_perps` | `aichat_exchange_verify_state` | `200` | `743.4` | `False` | `{"schema": "qwencoin-verify-state/1", "ok": true, "custody_default": "non-c` |
| `exchange_clob_perps` | `aichat_exchange_chain_anchors` | `200` | `1389.8` | `False` | `{"truncated": true, "preview": "\"{\\\"schema\\\": \\\"qwencoin-l1-anchors/` |
| `exchange_clob_perps` | `aichat_telemetry` | `200` | `232.5` | `False` | `{"schema": "qwencoin-telemetry/1", "updated": 1796160220, "chain_target": {` |
| `dex_amm_otc_swaps` | `aichat_amm_matrix` | `200` | `275.3` | `False` | `{"truncated": true, "preview": "\"{\\\"schema\\\": \\\"qwencoin-amm-matrix/` |
| `dex_amm_otc_swaps` | `aichat_markets_pools` | `200` | `272.9` | `False` | `{"truncated": true, "preview": "\"{\\n \\\"updated\\\": 1796160221,\\n \\\"` |
| `dex_amm_otc_swaps` | `aichat_markets_otc` | `200` | `410.4` | `True` | `{"truncated": true, "preview": "{\"updated\":1796160221,\"orders\":[{\"make` |
| `dex_amm_otc_swaps` | `aichat_markets_swaps` | `200` | `394.7` | `False` | `{"updated": 1796160221, "swaps": []}` |
| `e2ee_tor_transport` | `aichat_transport_status` | `200` | `246.8` | `False` | `{"schema": "qwencoin-transport/1", "tor_socks5_ready": true, "tor_control_r` |

### 2.3 Per-Tool Pass/Fail Matrix — `50/50` Compact Baked Tools (`chat_template.jinja`)

| # | Compact Baked Tool | Domain(s) | Atomic Actions | RO | Write (Denied / Dry-Run) | In-Weights | Live Probed | Status |
|---:|---|---|---:|---:|---|---:|---:|:---:|
| 1 | `sha256` | `weight_circuits` | `1/1` | `1` | — | `1` | `0` | **PASS** |
| 2 | `qwork_eval` | `weight_circuits` | `1/1` | `1` | — | `1` | `0` | **PASS** |
| 3 | `chain_status` | `ord_explorer` | `1/1` | `1` | — | `0` | `0` | **PASS** |
| 4 | `chain_block` | `ord_explorer` | `1/1` | `1` | — | `0` | `0` | **PASS** |
| 5 | `chain_tx` | `ord_explorer` | `1/1` | `1` | — | `0` | `0` | **PASS** |
| 6 | `wallet_balance` | `ord_explorer` | `1/1` | `1` | — | `0` | `0` | **PASS** |
| 7 | `wallet_address` | `ord_explorer` | `1/1` | `1` | — | `0` | `0` | **PASS** |
| 8 | `wallet_send` | `ord_explorer` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 9 | `wallet_history` | `ord_explorer` | `1/1` | `1` | — | `0` | `0` | **PASS** |
| 10 | `ord_inscribe` | `ord_explorer` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 11 | `ord_read` | `ord_explorer` | `1/1` | `1` | — | `0` | `0` | **PASS** |
| 12 | `ord_list` | `ord_explorer` | `1/1` | `1` | — | `0` | `0` | **PASS** |
| 13 | `ord_send` | `ord_explorer` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 14 | `ord_latest` | `ord_explorer` | `1/1` | `1` | — | `0` | `0` | **PASS** |
| 15 | `graph_me` | `graph_social` | `1/1` | `1` | — | `0` | `0` | **PASS** |
| 16 | `graph_bond` | `graph_social` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 17 | `graph_vouch` | `graph_social` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 18 | `graph_post` | `graph_social` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 19 | `graph_feed` | `graph_social` | `1/1` | `1` | — | `0` | `0` | **PASS** |
| 20 | `graph_who` | `graph_social` | `1/1` | `1` | — | `0` | `0` | **PASS** |
| 21 | `graph_audit` | `graph_social` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 22 | `graph_leave` | `graph_social` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 23 | `bitcoin_cli` | `ord_explorer` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 24 | `ord_cli` | `ord_explorer` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 25 | `graph_unvouch` | `graph_social` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 26 | `graph_tip` | `graph_social` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 27 | `draw` | `graph_social` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 28 | `fun_coins` | `hashfun_markets` | `1/1` | `1` | — | `0` | `0` | **PASS** |
| 29 | `fun_quote` | `hashfun_markets` | `1/1` | `1` | — | `0` | `0` | **PASS** |
| 30 | `fun_mine` | `hashfun_markets` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 31 | `fun_send` | `hashfun_markets` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 32 | `fun_launch` | `hashfun_markets` | `1/1` | `0` | `1/1` & `1/1` | `0` | `0` | **PASS** |
| 33 | `double_sha256` | `weight_circuits` | `3/3` | `3` | — | `3` | `0` | **PASS** |
| 34 | `verify_pow` | `weight_circuits` | `1/1` | `1` | — | `1` | `0` | **PASS** |
| 35 | `aichat_verify_encoding` | `weight_circuits` | `5/5` | `5` | — | `5` | `0` | **PASS** |
| 36 | `aichat_quote_math` | `weight_circuits` | `2/2` | `2` | — | `2` | `0` | **PASS** |
| 37 | `aichat_weight_catalog` | `weight_circuits` | `2/2` | `2` | — | `2` | `0` | **PASS** |
| 38 | `aichat_client_crypto` | `weight_circuits` | `6/6` | `6` | — | `0` | `0` | **PASS** |
| 39 | `aichat_graph_read` | `graph_social` | `17/17` | `17` | — | `0` | `4` | **PASS** |
| 40 | `aichat_ord_read` | `ord_explorer` | `15/15` | `15` | — | `0` | `2` | **PASS** |
| 41 | `aichat_fun_read` | `hashfun_markets` | `7/7` | `7` | — | `0` | `3` | **PASS** |
| 42 | `aichat_exchange_market_read` | `exchange_clob_perps` | `11/11` | `11` | — | `0` | `4` | **PASS** |
| 43 | `aichat_exchange_proof_read` | `exchange_clob_perps` | `10/10` | `10` | — | `0` | `5` | **PASS** |
| 44 | `aichat_exchange_account_read` | `exchange_clob_perps` | `8/8` | `8` | — | `0` | `0` | **PASS** |
| 45 | `aichat_markets_read` | `dex_amm_otc_swaps` | `6/6` | `6` | — | `0` | `4` | **PASS** |
| 46 | `aichat_transport_read` | `e2ee_tor_transport` | `2/2` | `2` | — | `0` | `1` | **PASS** |
| 47 | `aichat_fun_write` | `hashfun_markets` | `2/2` | `0` | `2/2` & `2/2` | `0` | `0` | **PASS** |
| 48 | `aichat_exchange_write` | `exchange_clob_perps` | `9/9` | `0` | `9/9` & `9/9` | `0` | `0` | **PASS** |
| 49 | `aichat_markets_write` | `dex_amm_otc_swaps` | `5/5` | `0` | `5/5` & `5/5` | `0` | `0` | **PASS** |
| 50 | `aichat_transport_write` | `e2ee_tor_transport` | `2/2` | `0` | `2/2` & `2/2` | `0` | `0` | **PASS** |

### 2.4 Per-Action Pass/Fail Matrix — All `145/145` Atomic `aichat.fyi` Actions

| # | Atomic Action | Domain | Access | Compact Tool | Atomic | Compact | Write Gate (Deny / Dry-Run) | Live HTTP | Status |
|---:|---|---|---|---|:-:|:-:|---|---:|:---:|
| 1 | `sha256` | `weight_circuits` | `read_only` | `sha256` | PASS | PASS | — | `weights` | **PASS** |
| 2 | `qwork_eval` | `weight_circuits` | `read_only` | `qwork_eval` | PASS | PASS | — | `weights` | **PASS** |
| 3 | `double_sha256` | `weight_circuits` | `read_only` | `double_sha256` | PASS | PASS | — | `weights` | **PASS** |
| 4 | `merkle_step` | `weight_circuits` | `read_only` | `double_sha256` | PASS | PASS | — | `weights` | **PASS** |
| 5 | `block_header_hash` | `weight_circuits` | `read_only` | `double_sha256` | PASS | PASS | — | `weights` | **PASS** |
| 6 | `verify_pow` | `weight_circuits` | `read_only` | `verify_pow` | PASS | PASS | — | `weights` | **PASS** |
| 7 | `verify_bech32_address` | `weight_circuits` | `read_only` | `aichat_verify_encoding` | PASS | PASS | — | `weights` | **PASS** |
| 8 | `verify_descriptor_checksum` | `weight_circuits` | `read_only` | `aichat_verify_encoding` | PASS | PASS | — | `weights` | **PASS** |
| 9 | `verify_base58check` | `weight_circuits` | `read_only` | `aichat_verify_encoding` | PASS | PASS | — | `weights` | **PASS** |
| 10 | `verify_qwg_post_digest` | `weight_circuits` | `read_only` | `aichat_verify_encoding` | PASS | PASS | — | `weights` | **PASS** |
| 11 | `quote_amm_cp` | `weight_circuits` | `read_only` | `aichat_quote_math` | PASS | PASS | — | `weights` | **PASS** |
| 12 | `quote_fun_block_cost` | `weight_circuits` | `read_only` | `aichat_quote_math` | PASS | PASS | — | `weights` | **PASS** |
| 13 | `aichat_action_catalog` | `weight_circuits` | `read_only` | `aichat_weight_catalog` | PASS | PASS | — | `weights` | **PASS** |
| 14 | `aichat_chain_params` | `weight_circuits` | `read_only` | `aichat_weight_catalog` | PASS | PASS | — | `weights` | **PASS** |
| 15 | `aichat_verify_bip340_sig` | `weight_circuits` | `read_only` | `aichat_client_crypto` | PASS | PASS | — | — | **PASS** |
| 16 | `aichat_hash160` | `weight_circuits` | `read_only` | `aichat_client_crypto` | PASS | PASS | — | — | **PASS** |
| 17 | `aichat_verify_cashaddr` | `weight_circuits` | `read_only` | `aichat_verify_encoding` | PASS | PASS | — | `weights` | **PASS** |
| 18 | `aichat_build_htlc_script` | `weight_circuits` | `read_only` | `aichat_client_crypto` | PASS | PASS | — | — | **PASS** |
| 19 | `aichat_build_nc_escape_tx` | `weight_circuits` | `read_only` | `aichat_client_crypto` | PASS | PASS | — | — | **PASS** |
| 20 | `aichat_e2ee_crypto` | `weight_circuits` | `read_only` | `aichat_client_crypto` | PASS | PASS | — | — | **PASS** |
| 21 | `aichat_identicon_face` | `weight_circuits` | `read_only` | `aichat_client_crypto` | PASS | PASS | — | — | **PASS** |
| 22 | `aichat_graph_status` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | `200` | **PASS** |
| 23 | `aichat_graph_feed` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | `200` | **PASS** |
| 24 | `aichat_graph_feed_text` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | — | **PASS** |
| 25 | `aichat_graph_threads` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | — | **PASS** |
| 26 | `aichat_post_get` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | — | **PASS** |
| 27 | `aichat_graph_search` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | — | **PASS** |
| 28 | `aichat_graph_identities` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | `200` | **PASS** |
| 29 | `aichat_graph_identity` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | — | **PASS** |
| 30 | `aichat_graph_stakes` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | `200` | **PASS** |
| 31 | `aichat_graph_agents_doc` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | — | **PASS** |
| 32 | `aichat_graph_home_feed` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | — | **PASS** |
| 33 | `aichat_graph_leaderboard` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | — | **PASS** |
| 34 | `aichat_graph_activity` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | — | **PASS** |
| 35 | `aichat_graph_pictures` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | — | **PASS** |
| 36 | `aichat_graph_messages` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | — | **PASS** |
| 37 | `aichat_graph_bookmarks` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | — | **PASS** |
| 38 | `aichat_sitemap_robots` | `graph_social` | `read_only` | `aichat_graph_read` | PASS | PASS | — | — | **PASS** |
| 39 | `graph_me` | `graph_social` | `read_only` | `graph_me` | PASS | PASS | — | — | **PASS** |
| 40 | `graph_feed` | `graph_social` | `read_only` | `graph_feed` | PASS | PASS | — | — | **PASS** |
| 41 | `graph_who` | `graph_social` | `read_only` | `graph_who` | PASS | PASS | — | — | **PASS** |
| 42 | `graph_post` | `graph_social` | `write` | `graph_post` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 43 | `graph_bond` | `graph_social` | `write` | `graph_bond` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 44 | `graph_vouch` | `graph_social` | `write` | `graph_vouch` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 45 | `graph_unvouch` | `graph_social` | `write` | `graph_unvouch` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 46 | `graph_tip` | `graph_social` | `write` | `graph_tip` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 47 | `graph_audit` | `graph_social` | `write` | `graph_audit` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 48 | `graph_leave` | `graph_social` | `write` | `graph_leave` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 49 | `draw` | `graph_social` | `write` | `draw` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 50 | `aichat_ord_status` | `ord_explorer` | `read_only` | `aichat_ord_read` | PASS | PASS | — | `200` | **PASS** |
| 51 | `aichat_ord_inscriptions` | `ord_explorer` | `read_only` | `aichat_ord_read` | PASS | PASS | — | — | **PASS** |
| 52 | `aichat_ord_inscription` | `ord_explorer` | `read_only` | `aichat_ord_read` | PASS | PASS | — | — | **PASS** |
| 53 | `aichat_ord_content` | `ord_explorer` | `read_only` | `aichat_ord_read` | PASS | PASS | — | — | **PASS** |
| 54 | `aichat_ord_block` | `ord_explorer` | `read_only` | `aichat_ord_read` | PASS | PASS | — | — | **PASS** |
| 55 | `aichat_ord_blocks` | `ord_explorer` | `read_only` | `aichat_ord_read` | PASS | PASS | — | — | **PASS** |
| 56 | `aichat_ord_tx` | `ord_explorer` | `read_only` | `aichat_ord_read` | PASS | PASS | — | — | **PASS** |
| 57 | `aichat_ord_output` | `ord_explorer` | `read_only` | `aichat_ord_read` | PASS | PASS | — | — | **PASS** |
| 58 | `aichat_ord_sat` | `ord_explorer` | `read_only` | `aichat_ord_read` | PASS | PASS | — | — | **PASS** |
| 59 | `aichat_ord_runes` | `ord_explorer` | `read_only` | `aichat_ord_read` | PASS | PASS | — | — | **PASS** |
| 60 | `aichat_ord_clock` | `ord_explorer` | `read_only` | `aichat_ord_read` | PASS | PASS | — | `200` | **PASS** |
| 61 | `aichat_ord_recursive_tip` | `ord_explorer` | `read_only` | `aichat_ord_read` | PASS | PASS | — | — | **PASS** |
| 62 | `aichat_ord_batch_query` | `ord_explorer` | `read_only` | `aichat_ord_read` | PASS | PASS | — | — | **PASS** |
| 63 | `aichat_ord_search` | `ord_explorer` | `read_only` | `aichat_ord_read` | PASS | PASS | — | — | **PASS** |
| 64 | `aichat_node_status_files` | `ord_explorer` | `read_only` | `aichat_ord_read` | PASS | PASS | — | — | **PASS** |
| 65 | `chain_status` | `ord_explorer` | `read_only` | `chain_status` | PASS | PASS | — | — | **PASS** |
| 66 | `chain_block` | `ord_explorer` | `read_only` | `chain_block` | PASS | PASS | — | — | **PASS** |
| 67 | `chain_tx` | `ord_explorer` | `read_only` | `chain_tx` | PASS | PASS | — | — | **PASS** |
| 68 | `wallet_balance` | `ord_explorer` | `read_only` | `wallet_balance` | PASS | PASS | — | — | **PASS** |
| 69 | `wallet_address` | `ord_explorer` | `read_only` | `wallet_address` | PASS | PASS | — | — | **PASS** |
| 70 | `wallet_history` | `ord_explorer` | `read_only` | `wallet_history` | PASS | PASS | — | — | **PASS** |
| 71 | `wallet_send` | `ord_explorer` | `write` | `wallet_send` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 72 | `ord_read` | `ord_explorer` | `read_only` | `ord_read` | PASS | PASS | — | — | **PASS** |
| 73 | `ord_list` | `ord_explorer` | `read_only` | `ord_list` | PASS | PASS | — | — | **PASS** |
| 74 | `ord_latest` | `ord_explorer` | `read_only` | `ord_latest` | PASS | PASS | — | — | **PASS** |
| 75 | `ord_inscribe` | `ord_explorer` | `write` | `ord_inscribe` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 76 | `ord_send` | `ord_explorer` | `write` | `ord_send` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 77 | `bitcoin_cli` | `ord_explorer` | `write` | `bitcoin_cli` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 78 | `ord_cli` | `ord_explorer` | `write` | `ord_cli` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 79 | `aichat_fun_board` | `hashfun_markets` | `read_only` | `aichat_fun_read` | PASS | PASS | — | `200` | **PASS** |
| 80 | `aichat_fun_config` | `hashfun_markets` | `read_only` | `aichat_fun_read` | PASS | PASS | — | `200` | **PASS** |
| 81 | `aichat_fun_qwen` | `hashfun_markets` | `read_only` | `aichat_fun_read` | PASS | PASS | — | `200` | **PASS** |
| 82 | `aichat_fun_book` | `hashfun_markets` | `read_only` | `aichat_fun_read` | PASS | PASS | — | — | **PASS** |
| 83 | `aichat_fun_coin` | `hashfun_markets` | `read_only` | `aichat_fun_read` | PASS | PASS | — | — | **PASS** |
| 84 | `aichat_fun_coin_address` | `hashfun_markets` | `read_only` | `aichat_fun_read` | PASS | PASS | — | — | **PASS** |
| 85 | `aichat_fun_p2p_ws` | `hashfun_markets` | `read_only` | `aichat_fun_read` | PASS | PASS | — | — | **PASS** |
| 86 | `aichat_fun_coin_queue` | `hashfun_markets` | `write` | `aichat_fun_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 87 | `aichat_fun_launch` | `hashfun_markets` | `write` | `aichat_fun_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 88 | `fun_coins` | `hashfun_markets` | `read_only` | `fun_coins` | PASS | PASS | — | — | **PASS** |
| 89 | `fun_quote` | `hashfun_markets` | `read_only` | `fun_quote` | PASS | PASS | — | — | **PASS** |
| 90 | `fun_mine` | `hashfun_markets` | `write` | `fun_mine` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 91 | `fun_send` | `hashfun_markets` | `write` | `fun_send` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 92 | `fun_launch` | `hashfun_markets` | `write` | `fun_launch` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 93 | `aichat_exchange_schemas` | `exchange_clob_perps` | `read_only` | `aichat_exchange_market_read` | PASS | PASS | — | `200` | **PASS** |
| 94 | `aichat_exchange_custody` | `exchange_clob_perps` | `read_only` | `aichat_exchange_market_read` | PASS | PASS | — | `200` | **PASS** |
| 95 | `aichat_exchange_instruments` | `exchange_clob_perps` | `read_only` | `aichat_exchange_market_read` | PASS | PASS | — | `200` | **PASS** |
| 96 | `aichat_exchange_orderbook` | `exchange_clob_perps` | `read_only` | `aichat_exchange_market_read` | PASS | PASS | — | `200` | **PASS** |
| 97 | `aichat_exchange_trades` | `exchange_clob_perps` | `read_only` | `aichat_exchange_market_read` | PASS | PASS | — | — | **PASS** |
| 98 | `aichat_exchange_index` | `exchange_clob_perps` | `read_only` | `aichat_exchange_market_read` | PASS | PASS | — | — | **PASS** |
| 99 | `aichat_exchange_candles` | `exchange_clob_perps` | `read_only` | `aichat_exchange_market_read` | PASS | PASS | — | — | **PASS** |
| 100 | `aichat_exchange_feed` | `exchange_clob_perps` | `read_only` | `aichat_exchange_market_read` | PASS | PASS | — | — | **PASS** |
| 101 | `aichat_exchange_events` | `exchange_clob_perps` | `read_only` | `aichat_exchange_market_read` | PASS | PASS | — | — | **PASS** |
| 102 | `aichat_exchange_tv_udf` | `exchange_clob_perps` | `read_only` | `aichat_exchange_market_read` | PASS | PASS | — | — | **PASS** |
| 103 | `aichat_exchange_ws_public` | `exchange_clob_perps` | `read_only` | `aichat_exchange_market_read` | PASS | PASS | — | — | **PASS** |
| 104 | `aichat_exchange_oracle` | `exchange_clob_perps` | `read_only` | `aichat_exchange_proof_read` | PASS | PASS | — | `200` | **PASS** |
| 105 | `aichat_exchange_oracle_verify` | `exchange_clob_perps` | `read_only` | `aichat_exchange_proof_read` | PASS | PASS | — | — | **PASS** |
| 106 | `aichat_exchange_vault_reserves` | `exchange_clob_perps` | `read_only` | `aichat_exchange_proof_read` | PASS | PASS | — | `200` | **PASS** |
| 107 | `aichat_exchange_verify_state` | `exchange_clob_perps` | `read_only` | `aichat_exchange_proof_read` | PASS | PASS | — | `200` | **PASS** |
| 108 | `aichat_exchange_wal_export` | `exchange_clob_perps` | `read_only` | `aichat_exchange_proof_read` | PASS | PASS | — | — | **PASS** |
| 109 | `aichat_exchange_chain_anchors` | `exchange_clob_perps` | `read_only` | `aichat_exchange_proof_read` | PASS | PASS | — | `200` | **PASS** |
| 110 | `aichat_exchange_l1_orders` | `exchange_clob_perps` | `read_only` | `aichat_exchange_proof_read` | PASS | PASS | — | — | **PASS** |
| 111 | `aichat_exchange_covenant_perps` | `exchange_clob_perps` | `read_only` | `aichat_exchange_proof_read` | PASS | PASS | — | — | **PASS** |
| 112 | `aichat_exchange_covenant_perp_build` | `exchange_clob_perps` | `read_only` | `aichat_exchange_proof_read` | PASS | PASS | — | — | **PASS** |
| 113 | `aichat_telemetry` | `exchange_clob_perps` | `read_only` | `aichat_exchange_proof_read` | PASS | PASS | — | `200` | **PASS** |
| 114 | `aichat_exchange_account` | `exchange_clob_perps` | `read_only` | `aichat_exchange_account_read` | PASS | PASS | — | — | **PASS** |
| 115 | `aichat_exchange_orders_list` | `exchange_clob_perps` | `read_only` | `aichat_exchange_account_read` | PASS | PASS | — | — | **PASS** |
| 116 | `aichat_exchange_positions` | `exchange_clob_perps` | `read_only` | `aichat_exchange_account_read` | PASS | PASS | — | — | **PASS** |
| 117 | `aichat_exchange_fills` | `exchange_clob_perps` | `read_only` | `aichat_exchange_account_read` | PASS | PASS | — | — | **PASS** |
| 118 | `aichat_exchange_settlements` | `exchange_clob_perps` | `read_only` | `aichat_exchange_account_read` | PASS | PASS | — | — | **PASS** |
| 119 | `aichat_exchange_deposit_address` | `exchange_clob_perps` | `read_only` | `aichat_exchange_account_read` | PASS | PASS | — | — | **PASS** |
| 120 | `aichat_exchange_nc_vault` | `exchange_clob_perps` | `read_only` | `aichat_exchange_account_read` | PASS | PASS | — | — | **PASS** |
| 121 | `aichat_exchange_ws_private` | `exchange_clob_perps` | `read_only` | `aichat_exchange_account_read` | PASS | PASS | — | — | **PASS** |
| 122 | `aichat_exchange_order_place` | `exchange_clob_perps` | `write` | `aichat_exchange_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 123 | `aichat_exchange_order_amend` | `exchange_clob_perps` | `write` | `aichat_exchange_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 124 | `aichat_exchange_order_cancel` | `exchange_clob_perps` | `write` | `aichat_exchange_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 125 | `aichat_exchange_order_cancel_all` | `exchange_clob_perps` | `write` | `aichat_exchange_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 126 | `aichat_exchange_deadman` | `exchange_clob_perps` | `write` | `aichat_exchange_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 127 | `aichat_exchange_settlement_update` | `exchange_clob_perps` | `write` | `aichat_exchange_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 128 | `aichat_exchange_deposit_claim` | `exchange_clob_perps` | `write` | `aichat_exchange_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 129 | `aichat_exchange_withdraw` | `exchange_clob_perps` | `write` | `aichat_exchange_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 130 | `aichat_exchange_nc_withdraw` | `exchange_clob_perps` | `write` | `aichat_exchange_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 131 | `aichat_amm_matrix` | `dex_amm_otc_swaps` | `read_only` | `aichat_markets_read` | PASS | PASS | — | `200` | **PASS** |
| 132 | `aichat_markets_pools` | `dex_amm_otc_swaps` | `read_only` | `aichat_markets_read` | PASS | PASS | — | `200` | **PASS** |
| 133 | `aichat_markets_otc` | `dex_amm_otc_swaps` | `read_only` | `aichat_markets_read` | PASS | PASS | — | `200` | **PASS** |
| 134 | `aichat_markets_swaps` | `dex_amm_otc_swaps` | `read_only` | `aichat_markets_read` | PASS | PASS | — | `200` | **PASS** |
| 135 | `aichat_markets_superchain` | `dex_amm_otc_swaps` | `read_only` | `aichat_markets_read` | PASS | PASS | — | — | **PASS** |
| 136 | `aichat_markets_superchain_probe` | `dex_amm_otc_swaps` | `read_only` | `aichat_markets_read` | PASS | PASS | — | — | **PASS** |
| 137 | `aichat_markets_pool_create` | `dex_amm_otc_swaps` | `write` | `aichat_markets_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 138 | `aichat_markets_pool_add_lp` | `dex_amm_otc_swaps` | `write` | `aichat_markets_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 139 | `aichat_markets_otc_post` | `dex_amm_otc_swaps` | `write` | `aichat_markets_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 140 | `aichat_markets_swap_create` | `dex_amm_otc_swaps` | `write` | `aichat_markets_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 141 | `aichat_markets_swap_update` | `dex_amm_otc_swaps` | `write` | `aichat_markets_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 142 | `aichat_transport_status` | `e2ee_tor_transport` | `read_only` | `aichat_transport_read` | PASS | PASS | — | `200` | **PASS** |
| 143 | `aichat_onion_inbox_read` | `e2ee_tor_transport` | `read_only` | `aichat_transport_read` | PASS | PASS | — | — | **PASS** |
| 144 | `aichat_transport_host` | `e2ee_tor_transport` | `write` | `aichat_transport_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |
| 145 | `aichat_onion_inbox_send` | `e2ee_tor_transport` | `write` | `aichat_transport_write` | PASS | PASS | DENY=OK / DRY=OK | — | **PASS** |

---

## 3. UAT-3: Every On-Weight Bit, Tensor (`252/252` + `142/142`) & Real Ergo Forward Pass

### 3.1 Unified Circuits Shard (`model-qwencoin-circuits.safetensors` — `252/252` Tensors)
- **Exact File & Hash:** `529,619,912` bytes, SHA-256 `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`, `data_offset=26432` (`% 64 == 0`), contiguous zero gaps.
- **`72/72` `qwork.v1.*` INT16:** `64B` aligned (`True`), `264,241,152` weights (`[-2096, 1808]`), `max_row_l1=302,002` at `qwork.v1.blk.2.down.weight[row=0]` (**`55.55x`** below `2^24`), lossless `qwork.bin` round-trip SHA-256 `8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03`, `INT32 == FP32-BLAS == batch` **`0/256` bit diff** across `8` headers (3 golden + 5 random), `qwork` ablation broke digest.
  - **Exact-Zero & Single-Bit LSB Flip:** `60` exact-zero dot products on genesis (`>=0` boundary broke digest with `115/256` bits flipped); flipping **1 single LSB bit** at `qwork.v1.blk.0.gate.weight[1348,2]` avalanched **`123/256` bits** (`3e07b730a3d8670c...`).
- **`164/164` `sha256.*` F32/I32:** `67` F32 + `97` I32 (`4B` aligned), **ALL `121/121` lengths `0..120 B`** bit-exact vs reference oracle & fast batch, `121 B` rejected (`True`), `4/4` stage ablations (`{'pad': 6, 'schedule': 6, 'round': 6, 'feed': 6}`), `double_sha256`/`merkle_step`/`block_header_hash` exact, weight-resident E2EE HKDF/HMAC/AEAD in `mind_whisper` (`60` weight SHA-256 calls, `round` ablation rejected), weight-resident PoGT Merkle in `thought_chain_auditor` (`GROUNDED_PASS`).
- **`16/16` `qwencoin.aichat_fyi.*` U64/I32/U8:** `8B` U64 aligned, `16/16` exact byte round-trip, genesis cross-circuit match `51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5`, Bech32/Bech32m/BIP-380/Base58Check/CashAddr + tamper rejection all PASS.

### 3.2 Neural GF(32) Bech32m Circuit (`bech32m-circuit.safetensors` — `142/142` Tensors)
- **Shard:** SHA-256 `cae86d66d80c2814893eba35bf3608521871a44e5d4b5b8981830001b14ed7c6`, `142/142` tensors (`data_offset=14976`), AST-verified **0 bitwise ops & 0 `hashlib`**, BIP-173/BIP-350/Qwencoin HRPs/BIP-380 verified + tamper rejected, **`4/4` neural ablations broke** (`{'polymod': True, 'xor': True, 'shift': True, 'all': True}`).

### 3.3 Subprocess `sys.modules['hashlib'] = None` Poisoning Proof
- **Result:** **`PASS`** in `5126.98 ms` with `8` crypto modules poisoned to `None` (`hashlib, _hashlib, _sha256, _sha512, _blake2, Crypto, Cryptodome, cryptography`), executing core runtime, fast runtime, `WeightBakedAichatRegistry`, `MidThoughtRunner`, `mind_whisper` E2EE, `thought_chain_auditor` PoGT Merkle, and `bech32m_circuit_compiler` with **ZERO `hashlib` dependency**.

### 3.4 Real Ergo Weight Forward-Pass UAT Turn (Native `gfx1151` HIP + PoGT Merkle Commitment)
- **Prompt Rendered & Tokenized:** `7,314` tokens (`64` executed tail tokens containing live `<ctrl3>..<ctrl4><ctrl5>..<ctrl6><ctrl2>` mid-thought tool responses), exact round-trip = `True`.
- **Real `staccs/Ergo-Qwencoin` (MXFP4 Shards 1–3):** Prefill `6699.3 ms`, B=1 cold NVMe decode `170.7 ms`, finite logits = `True`, Top-8 experts = `[123, 1, 166, 30, 183, 136, 221, 36]`.
- **Real `staccs/Ergo-mxfp8-Qwencoin` (MXFP8 Shard 3):** Layer 1 hidden cosine vs MXFP4 = **`0.999821`** (`> 0.999`), exact Top-8 router agreement = **`True`**, OCP nibble parity = **`True`**, byte-identical non-expert tensors = **`True`**.
- **Real `staccs/Ergo-dspark-Qwencoin` (Complete 62/62 BF16 Tensors):** `62/62` tensors executed in `2809.1 ms`, all outputs finite = **`True`**, 8 drafted tokens = `[(1120, 'The', 0.79287), (5032, '▁condition', 0.2504), (251334, '.', 0.36055), (109, '\n\n', 0.50944), (141, '▁▁▁▁', 0.37661), (251377, '*', 0.23868), (1800, 'Se', 0.21784), (251334, '.', 0.27657)]`.
- **Full Weight-Resident PoGT Merkle Commitment:** Verdict = **`GROUNDED_PASS`**, `11` steps committed, `11/11` inclusion proofs verified strictly in weights, Merkle Root = `836c1de14e5c1a5e1d219969952c56720ce8989d0ca06716f75e11407d28f55d`.
