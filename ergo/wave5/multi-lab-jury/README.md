# 6-AI-Lab Heterogeneous Mid-Thought Jury & Quorum PoGT Verifier

## In Plain English

This tool lets six independent AI model families check each other's step-by-step math and tool calls using fixed verification weights stored directly inside `artifacts/model-qwencoin-circuits.safetensors` (`140d1f59...a4da`) — with **zero `hashlib`** (verified under `sys.modules["hashlib"] = None`). If any model invents a fake hash, corrupts an address, or tries an unauthorized state-changing action, it is disqualified automatically; a quorum certificate is emitted only when at least `2/3` (`>= 4/6`) of distinct AI families pass audit and agree on the exact canonical claim.

Pure Python stdlib + NumPy BFT jury coordinator (`multi_family_jury.py`). Every mid-thought cryptographic check, Bech32/Bech32m checksum, PoGT step leaf, juror PoGT Merkle root, Quorum PoGT Merkle root, and certificate hash executes strictly through the unquantized `sha256.*`, `qwork.v1.*`, and `qwencoin.aichat_fyi.*` tensors in `model-qwencoin-circuits.safetensors`.

## Supported 6-AI-Lab Model Families & Native Dialects

| Family ID | AI Lab | Default Qwencoin Repo | Native Dialect | Framing Syntax |
|---|---|---|---|---|
| `amazon_ergo` | **Amazon Ergo** | `staccs/Ergo-mxfp8-Qwencoin` | `ergo_ctrl` | `<ctrl1>...<ctrl3>{"name":...,"arguments":...}<ctrl4><ctrl5>...<ctrl6>...<ctrl2>` (+ `CodeExecutor<ctrl0>`) |
| `thinking_machines_inkling` | **Thinking Machines Inkling** | `staccs/Inkling-2-Mini-QWork-Q8` | `inkling_json` | `<\|message_model\|>...<\|content_invoke_tool_json\|>{"name":...,"args":{...}}<\|end_message\|>` / Hermes JSON |
| `alibaba_qwen` | **Alibaba Qwen** | `staccs/Qwen3.8-27B-Qwencoin` | `qwen_xml` | `<think>...<tool_call><function=NAME><parameter=K>V</parameter></function></tool_call><tool_response>...</think>` |
| `deepseek` | **DeepSeek** | `staccs/DeepSeek-V3.1-Qwencoin` | `deepseek_native` | `<think>...<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>NAME<｜tool▁sep｜>{...}<｜tool▁output▁begin｜>...` |
| `zai_glm` | **Z.ai GLM** | `staccs/GLM-5.3-Flash-Qwencoin` | `zai_glm_xml` | `<\|assistant\|><think>...</think><tool_call>NAME<arg_key>K</arg_key><arg_value>V</arg_value></tool_call><\|observation\|>...` |
| `openai_gpt_oss` | **OpenAI gpt-oss** | `staccs/gpt-oss-120b-Qwencoin` | `openai_harmony` / `openai_chat` | `<\|start\|>assistant<\|channel\|>analysis\|commentary\|final<\|message\|>...` & OpenAI ChatCompletion JSON |

## Verification & Consensus Pipeline

1. **Per-Juror Weight-Resident Audit (`ThoughtChainAuditor`)**:
   - Losslessly normalizes all 6 native dialects into `ThoughtChainAuditor` while committing the untouched raw native transcript via weight-resident streaming SHA-256 (`native_trace_hash`).
   - Re-executes `sha256`, `double_sha256`, `merkle_step`, `block_header_hash`, `qwork_eval`, `verify_pow`, and Bech32/Bech32m checks strictly in `model-qwencoin-circuits.safetensors` weights.
   - Enforces the baked 145-action `aichat.fyi` catalog and 34-action write-authorization policy, plus anti-spoof validation on explicit claims.
   - Automatically disqualifies any hallucinating, policy-violating, claim-spoofing, or equivocating juror before voting.
2. **BFT `>= 2/3` Distinct-Family Quorum (`MultiFamilyJuryCoordinator.deliberate`)**:
   - Enforces **1 vote per distinct AI family** (anti-Sybil duplicate capping + same-family equivocation disqualification).
   - Requires `agreeing_grounded_families * 3 >= 2 * panel_size` (`>= 4/6` distinct AI families for the 6-lab panel) agreeing on the exact canonical claim; fails closed (`NO_QUORUM`, `certificate=None`) below threshold.
3. **Weight-Resident Multi-Family Quorum PoGT Certificate (`qwg/jury-pogt`)**:
   - Computes `quorum_merkle_root` over canonically sorted agreeing juror PoGT roots strictly via `sha256.*` weights (`0x00 || juror_pogt_root_32` leaves, `0x01 || left || right` internal nodes), emits per-family Merkle inclusion proofs, a 119-byte weight-hashed `certificate_hash`, and a 41-byte L1/Graph `op_return_hex` (`QJRY\x01`).
   - Independently verifiable via `MultiFamilyJuryCoordinator.verify_quorum_certificate(certificate)`.

## Usage

```bash
# Built-in 6-AI-lab heterogeneous quorum demo (exit 0 = QUORUM_PASS, 2 = NO_QUORUM)
python -B multi_family_jury.py --demo --json

# Audit custom JSON juror submissions from file or stdin
python -B multi_family_jury.py --submissions submissions.json --json

# Run full verification suite (poisons sys.modules['hashlib'] = None before import)
python -B test_multi_family_jury.py
```

## Research & Candor Notice

- **Experimental Research Software / Non-Investment Disclosure:** This code is open-source experimental verification software for research and auditing only; nothing here is financial or investment advice, nor an offer or guarantee of any asset value or return.
- **Verification Scope & Beta Candor:** Machine-checked local test receipts verify deterministic weight-resident circuit evaluation and BFT quorum logic offline against `model-qwencoin-circuits.safetensors`; any live deployment remains an unaudited small-scale experimental beta network.
- **Explicit Cryptographic Non-Claims:** A valid QWork/1 hash or PoGT Merkle certificate proves deterministic evaluation of the work-function and circuit outputs over the submitted trace transcripts — it does **not** prove which GPU ran chat inference, nor does it establish human or operator identity behind any public address or endpoint.
