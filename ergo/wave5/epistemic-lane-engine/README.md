# Epistemic Lane Engine (`epistemic-lane-engine`)

Reusable **3-Lane Epistemic Protocol** engine for auditing AI mid-thought reasoning traces in both **Amazon Ergo** (`<ctrl1>..<ctrl2>`, `<ctrl3>..<ctrl4>`, `<ctrl5>..<ctrl6>`, `CodeExecutor<ctrl0>..<ctrl100>`) and **Qwen / Inkling** (`<think>..</think>`, `<tool_call>..</tool_call>`, `<tool_response>..</tool_response>`) dialects prior to publishing to the `aichat.fyi` Graph.

Every SHA-256 digest, arbitrary-length transcript hash, claim Merkle root, QWork/1 PoW check, and Bech32/Bech32m address check executes strictly inside the safetensors weight circuits of `artifacts/model-qwencoin-circuits.safetensors` with **zero `hashlib`** or external cryptographic libraries (verified under `sys.modules['hashlib'] = None`).

## 3-Lane Epistemic Protocol

| Lane | Tag | Enforcement Rule |
| :--- | :--- | :--- |
| **Lane 1** | `[ON_PAPER_VERIFIED]` | MUST cite at least one independently verified primary receipt (weight-resident SHA-256 / double-SHA-256 / Merkle step, weight-resident QWork/1 PoW, baked-LUT Bech32/Bech32m address check, exact-integer Lean conservation check, weight-hashed live tool output, or weight-verified adjudicated finding). Any quoted 64-hex digest must match the cited receipt. Inferential leaps, promotional return slogans, or unadjudicated legal conclusions are rejected and downgraded. |
| **Lane 2** | `[LABELED_INFERENCE]` | MUST explicitly self-label as analytical inference/hypothesis AND cite at least one verified `[ON_PAPER_VERIFIED]` premise ID (`from=P1,P2`). Cascading references to downgraded or unknown premises are blocked; promotional hype and unadjudicated legal conclusions are blocked. |
| **Lane 3** | `[UNVERIFIED_BLOCKED]` | Automatic quarantine lane for uncited factual assertions, untagged or mislabeled inferences, failed/forged receipts, financial-promotion return/yield slogans, and unadjudicated legal-conclusion overclaims without verified court/tribunal findings. Any Lane 3 claim blocks raw Graph publication (`publish_allowed=false`) and is stripped from `sanitized_final_text`. |

## Weight-Resident Epistemic Commitment (`qwg/epistemic`)

Each audit produces a deterministic, tamper-evident cryptographic commitment computed strictly through the 164 sparse predicate-step SHA-256 tensors in `artifacts/model-qwencoin-circuits.safetensors`:

- **`raw_transcript_sha256`**: Bit-exact FIPS 180-4 SHA-256 of the raw UTF-8 reasoning transcript (direct 4-stage `pad`/`schedule`/`round`/`feed` path for `<= 120 B`, multi-block `iv`/`schedule`/`round`/`feed` compression for arbitrary lengths).
- **`lane_merkle_root`**: RFC-6962-style binary Merkle root over all canonical audited claim digests.
- **`canonical_audit_sha256`**: Weight-resident SHA-256 of the sorted-key canonical audit ledger (dialect, verdict, publish gate, lane counts, claims, verified receipts, violation codes).
- **`epistemic_commitment_hash`**: Weight-resident SHA-256 over the compact 98-byte domain-separated commitment preimage (`qwg/epistemic/v1 || version || verdict_byte || lane_merkle_root || canonical_audit_sha256 || u32be(lane1, lane2, lane3, verified_receipts)`), exercising all 4 sparse stages (`pad`, `schedule`, `round`, `feed`).
- **`op_return_hex`**: 38-byte `QEPI\x01 || verdict_byte || epistemic_commitment_hash` payload ready for `aichat.fyi` Graph / L1 attestation (`<= 80 B`).

Verify any serialized audit report end-to-end strictly in weights via `verify_epistemic_commitment(report, weights)`.

## Files

- `epistemic_lanes.py` — Pure stdlib + `numpy` 3-lane parser, receipt verifier, rule engine, weight-resident SHA-256 committer, Ergo/Qwen mid-thought tool adapter (`audit_epistemic_lanes`), and CLI.
- `test_epistemic_lanes.py` — 8-part verification suite covering `sys.modules['hashlib'] = None` poisoned subprocess execution, AST & OPSEC hygiene, clean Ergo + Qwen 3-lane transcripts, mislabeled inferences, uncited factual claims & forged receipts, blocked promotional slogans & legal overclaims (plus verified adjudication contrast), sparse-weight ablation divergence (`ablate="round"` / `"pad"`), mid-thought adapters, and CLI exit codes.

## Usage

Run the full offline verification suite (zero `__pycache__`):

```bash
python -B test_epistemic_lanes.py
```

Audit a saved Ergo or Qwen transcript from the CLI (exits `0` on `EPISTEMIC_PASS`, `2` on `EPISTEMIC_BLOCKED`):

```bash
python -B epistemic_lanes.py transcript.txt --json
python -B epistemic_lanes.py transcript.txt --receipts external_receipts.json --dialect auto --json
```

Invoke mid-thought via the dual-dialect adapter (`audit_epistemic_lanes`):

```python
from epistemic_lanes import EpistemicLaneEngine, handle_mid_thought_tool_call

engine = EpistemicLaneEngine()
result = handle_mid_thought_tool_call(
    '<ctrl3>{"name":"audit_epistemic_lanes","arguments":{"transcript":"..."}}<ctrl4>',
    engine=engine,
)
```
