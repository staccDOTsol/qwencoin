# Fleet audit, 2026-12-10

87 repos under `staccs`, 30 families. Every repo went through `bake/qwencoin_bake.py` and the
seven-row gate. Zero repos pass the gate, so zero model weights are published. Cards and
`BAKE-WORKLIST.json` were rewritten on the Hub for all 87; the name is off every open bake.

| Status | Count |
|---|---|
| open bake, work list written | 78 |
| blocked: gated base license | 6 |
| blocked: no host config | 3 |

Gate rows that block the 78 open rows: `stock-loader`, `base-identity`, `forward-reads-circuit`,
`sha256-trace`, `leanify-trace`, `node-invariant`. The first three are measured; the last three
have no receipt, and a receipt without a matching subject is rejected.

## The 9 blocked rows

| Repo | Finding | Next action |
|---|---|---|
| `Llama-3.3-70B-Instruct-lecore-GGUF` | Base is gated; derivative has two GGUFs whose metadata is Llama 70B. | Accept the Llama 3.3 license and request access as `staccs`, then rerun. |
| `Llama-3.3-70B-Instruct-lecore-hrr` | Base gated; derivative has only `hrr_gates.pt`, no host weights. | Gate access for provenance; row stays open until gates are merged into a full checkpoint. |
| `Llama-3.3-70B-Instruct-lecore-mlx` | Base gated; derivative is self-contained (config + 6 shards). | Gate access for provenance; artifact runs with mlx-lm. |
| `gemma-3-27b-it-lecore-GGUF` | Base is gated; derivative has two Gemma3 GGUFs. | Accept the Gemma terms and request access, then rerun. |
| `gemma-3-27b-it-lecore-hrr` | Base gated; no model at all, the job log dies before a checkpoint. | Mark no-host/archive or fix the training run. |
| `gemma-3-27b-it-lecore-mlx` | Base gated; derivative is self-contained (config + 3 shards). | Gate access for provenance; artifact runs with mlx-lm. |
| `holo-llm-hrr-attention` | No host config; only a 77 M-param attention-delta `.pt` for Qwen2.5-1.5B. | Merge the delta into the base and save a full checkpoint, or mark archive. |
| `lecore-303m-rerun` | No host config; `.pt` shapes give vocab 50257, 1024 hidden, 24 layers, 16 heads, custom MiniGPT. | Derive a root config + custom modeling or convert to HF safetensors. |
| `lecore-hrr-gpt2` | No host config; checkpoint metadata gives 768 hidden, 12 layers, 12 heads, vocab 65. | Derive a root config + custom modeling, or mark WIP. |

A `config.json` in a subfolder is not enough: the auditor reads the root config or derives one
from GGUF metadata.

## Fleet card state (verified on the Hub)

- 87 cards titled `<repo> (open bake)`, each with the gate table and the work list.
- 0 bookend markers; `qwencoin`/`leanify`/`weight-resident-circuits` tags removed.
- 52 cards have `config.json` rewritten to `qwencoin.bake_status = "open"`,
  `in_weights = false`, and no `leanify` block. 35 GGUF repos have no config.
- `BAKE-GATE.json` and `BAKE-WORKLIST.json` are in every repo.
