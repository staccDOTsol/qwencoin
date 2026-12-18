# Authority Truth Auditor

Generic, pure-stdlib protocol control-surface forensics CLI, Python library, and mid-thought reasoning tool adapter (`audit_control_surface`) for Amazon Ergo (`<ctrl3>..<ctrl4>`) and Qwen/Inkling (`<tool_call>` JSON & XML).

Separates **objective on-chain control** (`decentralization_score`, `0..1000` exact integer milli-score) from **disclosure honesty** (`candor_score`, `0..1000` exact integer milli-score) in a deterministic **Control-Surface Truth Matrix**.

## Six Objective On-Chain Control Dimensions

| # | Dimension | Canonical States | Weight |
| :-: | :--- | :--- | :-: |
| 1 | `upgrade_authority` | `NONE_REVOKED`, `TIMELOCK_MULTISIG`, `MULTISIG_NO_TIMELOCK`, `SINGLE_EOA`, `UNKNOWN` | 250 |
| 2 | `token_authority` | `REVOKED`, `PDA_PROGRAM`, `TIMELOCK_MULTISIG`, `EOA`, `UNKNOWN` (supports granular `mint`/`freeze`/`fee_config`) | 200 |
| 3 | `liquidity_custody` | `BURNED_LP`, `PDA_OWNED_POL`, `TIMELOCKED_LP`, `MULTISIG_CUSTODY`, `CREATOR_EOA`, `UNKNOWN` | 200 |
| 4 | `fee_sink_routing` | `SUPPLY_BURN_POL`, `DAO_TREASURY_TIMELOCK`, `SPLIT_POL_OPERATOR`, `CENTRAL_OPERATOR`, `UNKNOWN` | 150 |
| 5 | `operator_volume_disclosure` | `NO_OPERATOR_BOTS`, `DISCLOSED`, `PARTIALLY_DISCLOSED`, `UNDISCLOSED`, `UNKNOWN` | 100 |
| 6 | `reproducible_build` | `VERIFIED_REPRODUCIBLE`, `OPEN_SOURCE_UNVERIFIED`, `CLOSED_SOURCE`, `MISMATCHED_BYTECODE`, `UNKNOWN` | 100 |

**Transitive Authority Escalation:** When `upgrade_authority` remains mutable (`SINGLE_EOA`, `MULTISIG_NO_TIMELOCK`, or `TIMELOCK_MULTISIG`), any program-owned PDA surface (`PDA_PROGRAM` / `PDA_OWNED_POL`) is automatically escalated (`TRANSITIVE_EOA`, etc.), whereas permanently burned LP (`BURNED_LP`) and token-level `REVOKED` authorities are not.

## Verdicts

| Verdict | Meaning | CLI Exit Code |
| :--- | :--- | :-: |
| `VERIFIED_NON_CUSTODIAL` | Zero claim contradictions and all 6 dimensions satisfy strict non-custodial invariants | `0` |
| `CANDOR_ALIGNED` | Zero contradictions; active centralized/beta surfaces are candidly disclosed (e.g. `unaudited_beta_eoa_active`) with no undisclosed bot volume or bytecode mismatch | `0` |
| `CLAIM_CONTRADICTION` | One or more public claims (e.g. `decentralized`, `immutable`, `non-custodial`) directly contradict effective on-chain control facts | `2` |
| `OPAQUE_CONTROL_RISK` | No explicit claim contradiction, but active centralized control surfaces, undisclosed operator bots, or mismatched bytecode remain undisclosed | `3` |

## Quick Usage

### CLI
```bash
# Run built-in 3-archetype Truth Matrix demo (contradiction vs honest beta vs revoked PDA)
python -B authority_auditor.py demo --format markdown

# Audit a JSON descriptor file or stdin ('-')
python -B authority_auditor.py audit descriptor.json --format both

# Execute Ergo <ctrl3>..<ctrl4> or Qwen <tool_call> mid-thought calls from stdin
python -B authority_auditor.py adapter - --dialect auto --ergo-mode inline

# Print OpenAI/Qwen/Ergo tool schema for audit_control_surface
python -B authority_auditor.py schema
```

### Mid-Thought Adapter Formats
- **Amazon Ergo (inline):** `<ctrl3>{"name":"audit_control_surface","arguments":{"descriptor":{...},"compact":true}}<ctrl4>` -> injects `<ctrl5>{...}<ctrl6>` (or `CodeExecutor<ctrl0>{...}<ctrl100>` with `--ergo-mode multiturn`).
- **Qwen / Inkling (JSON & XML):** `<tool_call>{"name":"audit_control_surface","arguments":{...}}</tool_call>` or `<tool_call><function=audit_control_surface><parameter=descriptor_json>{...}</parameter></function></tool_call>` -> injects `<tool_response>{...}</tool_response>`.

## Verification
```bash
python -B test_authority_auditor.py
```
Runs 8 test groups covering claim contradictions, honest unaudited beta EOA candor, fully revoked PDA-owned protocols, transitive PDA escalation, granular sub-authority checks, Ergo & Qwen mid-thought adapters, CLI exit codes, AST pure-stdlib/zero-float verification, and OPSEC/hygiene checks.
