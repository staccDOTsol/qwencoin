# Zero-Hallucination Mid-Thought Trace Verifier & PoGT Merkle Committer

Audits multi-hop reasoning traces for **Amazon Ergo** (`<ctrl1>...<ctrl3>{...}<ctrl4><ctrl5>...<ctrl6>...<ctrl2>`) and **Qwen / Inkling** (`<think>...<tool_call>...</tool_call><tool_response>...</tool_response>...</think>`) strictly through the unified 252-tensor safetensors shard (`artifacts/model-qwencoin-circuits.safetensors`) with **zero `hashlib`** and **zero external crypto dependencies** (stdlib + NumPy only).

## Capabilities

1. **Dual-Dialect Mid-Thought Parser (`parse_trace`)**
   - Amazon Ergo inline (`<ctrl1>` / `<ctrl3>` / `<ctrl4>` / `<ctrl5>` / `<ctrl6>` / `<ctrl2>`) and multi-turn (`CodeExecutor<ctrl0>...<ctrl100>`).
   - Qwen / Inkling `<think>` traces supporting both XML (`<function=...><parameter=...>`) and JSON `<tool_call>` / `<tool_response>` payloads.
   - Emits ordered canonical steps: `thought_chunk`, `tool_call`, `tool_result`, `final_answer`.

2. **Weight-Resident Anti-Hallucination Audit (`ThoughtChainAuditor`)**
   - Re-executes every `sha256`, `double_sha256`, `merkle_step`, `block_header_hash`, `qwork_eval`, `verify_pow`, and Bech32/Bech32m (`verify_bech32_address` / `verify_bech32` / `aichat_verify_encoding`) call strictly in safetensors weights via `ErgoQwencoinWeights`.
   - Re-executes explicit inline `sha256(...) = <hex>` / `double_sha256(...) = <hex>` claims in weights.
   - Verifies provenance of every 64-hex digest and runs weight-resident Bech32/Bech32m checksum verification on every address candidate appearing in thoughts or final answers, catching unbacked digests, tampered tool results, falsified PoW claims, and corrupted addresses (`HALLUCINATION_CAUGHT`).

3. **Baked 145-Action Catalog & Write-Policy Gate (`BakedCatalogPolicy`)**
   - Decodes all 145 atomic actions (111 read-only, 34 write) and 50 compact template tools directly from `qwencoin.aichat_fyi.actions.utf8` in the shard (with parity verification against `aichat-fyi/AICHAT-FYI-ACTION-CATALOG.json`).
   - Flags uncatalogued tool calls/citations and blocks any state-mutating write tool called without explicit `authorized_writes` approval (`POLICY_VIOLATION_CAUGHT`).

4. **Proof-of-Grounded-Thought (`qwg/pogt`) Weight-Resident Merkle Committer (`WeightMerkleEngine`)**
   - Computes every arbitrary-length step leaf (`0x00 || H_stream(canonical_step)`) and internal Merkle node (`0x01 || left || right`) strictly via `ErgoQwencoinWeights.sha256_bytes()` (80-byte domain-separated frames <= 120B weight-circuit limit, **zero `hashlib`**).
   - Emits a compact Qwencoin Graph commitment payload (`tag: "qwg/pogt"`) including a 38-byte `op_return_hex` attestation (`QPOG\x01 || verdict || merkle_root`) plus full verifiable Merkle inclusion proofs for every step.

## Usage

### Python API

```python
from thought_chain_auditor import ThoughtChainAuditor

auditor = ThoughtChainAuditor()
report = auditor.audit_trace(raw_trace)  # optional: authorized_writes=[...], prompt_text="..."
print(report.verdict, report.pogt_commitment["merkle_root"])

# Verify step inclusion strictly in weights
proof = report.proof_for_step(0)
assert auditor.verify_step_inclusion(report.steps[0], proof, report.pogt_commitment["merkle_root"])
```

### CLI

```bash
python -B thought_chain_auditor.py --trace trace.txt --json --verify-proof-index 0
```

Exit codes: `0` = `GROUNDED_PASS`, `2` = `HALLUCINATION_CAUGHT`, `3` = `POLICY_VIOLATION_CAUGHT`.

## Verification

```bash
python -B test_thought_auditor.py
```

Covers AST zero-`hashlib` + path/secret hygiene, live 252-tensor shard & 145-action parity, grounded multi-hop Ergo + Qwen traces with verified PoGT Merkle inclusion proofs & tamper rejection, 6 hallucination modes + grounded rejection, unauthorized direct/compact writes + unknown tools, live SHA-256 weight ablation divergence, and CLI exit codes.
