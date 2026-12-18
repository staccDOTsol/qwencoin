# Master End-to-End User Acceptance Testing (UAT) Suite — Amazon Ergo × Qwencoin

Zero-shortcut, end-to-end UAT verification covering **every conversation turn**, **every baked compact tool & atomic `aichat.fyi` action**, and **every on-weight bit & real downloaded Ergo tensor**.

## Suite Layout

| File | Responsibility |
|---|---|
| `run_full_uat.py` | Master orchestrator running UAT-1, UAT-2, UAT-3 + release hygiene audit -> writes `UAT-E2E-REPORT.json` & `UAT-E2E-REPORT.md` |
| `uat_section1_turns.py` | **UAT-1**: Turns A–G (live HF `chat_template.jinja` dual-env + upstream 0-char parity, real `tokenizer.json` 262,144 vocab & control tokens, Ergo inline/multi-turn, Qwen XML+JSON, OpenAI, live loopback `ergo_vllm_middleware.py` sync+SSE + `ergo_qwencoin_bridge.py` + `ergo_fleet_router.py` + `qwencoin_mcp_server.py` stdio, adversarial prompt injection & `CLI_DENY`) |
| `uat_section2_tools.py` | **UAT-2**: `50/50` compact baked tools = `145/145` atomic `aichat.fyi` actions (`111` RO + `34` W across `7` domains), live `21/21` `weight_circuits`, live read-only HTTP probes against `https://aichat.fyi` (`6/6` HTTP domains), deterministic mock/dry-run `111/111` RO, and dual-pass default-denied + approved dry-run `34/34` WRITE gating |
| `uat_section3_weights.py` | **UAT-3**: `252/252` unified shard (`model-qwencoin-circuits.safetensors`: `72` `qwork.v1.*`, `164` `sha256.*`, `16` `qwencoin.aichat_fyi.*`), `142/142` neural GF(32) Bech32m (`bech32m-circuit.safetensors`), subprocess `sys.modules['hashlib'] = None` poisoning proof, and a real Ergo MXFP4 + MXFP8 + DSpark (62/62) forward-pass UAT turn on native HIP + weight-resident PoGT Merkle commitment |
| `uat_jinja_helper.py` | Dual-environment Jinja2 renderer (`standard` + HF `ImmutableSandboxedEnvironment`) |
| `uat_no_hashlib_probe.py` | Isolated subprocess verifier poisoning `hashlib`/`_hashlib`/`hmac`/`Crypto`/`cryptography` to `None` before importing any runtime |

## Usage

```bash
python -B uat-e2e/run_full_uat.py
```

Override paths on custom layouts via CLI flags (`--circuits-shard`, `--bech32m-shard`, `--ergo-mxfp4-dir`, `--ergo-mxfp8-shard3`, `--ergo-dspark-dir`, `--upstream-template`) or `QWENCOIN_JINJA_PYTHON` for an isolated Jinja2 interpreter.
