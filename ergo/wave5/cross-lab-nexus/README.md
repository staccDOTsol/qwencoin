# Cross-Lab & Cross-WIP Knowledge Nexus (`wave5/cross-lab-nexus/`)

> **Plain-English Summary:** A pure-Python knowledge graph and mid-thought query tool that links
> six intersecting technical disciplines, eight live research lineages, all five delivery waves,
> and six dynamically verified repository receipts into one connected map.
>
> **Scope & Candor Notice:** Strictly experimental open-source software and mathematical research
> indexing. Zero investment advice, zero return promises, and zero real-world operator attribution.
> `SlotReferenceFee` (closed) and `EIP-8429` (open draft) are explicitly labeled unmerged proposals.

## Files

- `nexus_graph.py` — Pure stdlib library & CLI: encodes the 6 intersecting disciplines, 8 live WIPs, Waves 1–5, 37 anchor/cross-pollination packs, and 6 verified live receipts (`62` nodes, `147` typed edges, `26` direct `cross_pollinates` bridges); validates graph connectivity; exports deterministic JSON & Markdown; and exposes the read-only mid-thought tool `query_cross_pollination_nexus`.
- `CROSS-POLLINATION-GRAPH.json` — Deterministic machine-readable graph export with relative-only repository paths, live receipt verification audit, and 6×6 cross-discipline bridge matrix.
- `CROSS-POLLINATION-MAP.md` — Plain-English overview, live 6/6 receipt cross-check table, Mermaid `flowchart LR` diagram, and cross-pollination bridge tables.
- `test_nexus_graph.py` — Automated verification suite covering graph integrity, live receipt cross-checks, shortest-path cross-discipline queries, Ergo & Qwen mid-thought tool execution, deterministic exports, pure-stdlib AST discipline, and strict OPSEC/hygiene scans.

## 6 Intersecting Disciplines & 8 Live WIPs

1. **Formal Conservation Math** (`cascades-lean`: 92 theorems / 135 Lean 4 proofs, `toro-protocol`/`token-wrap` exact integer/Fraction accounting)
2. **Anti-Extraction Mechanism Design** (`SlotReferenceFee` [closed/unmerged] / `EIP-8429` [open/unmerged] quadratic ratchets, 0-custody PDA 60/40 POL, slashable bonds, TowerSync batch amortization)
3. **Weight-Resident Local AI** (`Ergo/Qwen/Inkling Universal Models`, 252-tensor shard `140d1f59...a4da`, `aichat.fyi` 50 compact tools / 145 atomic actions)
4. **Epistemic & Evidentiary Forensics** (`the-book` descriptive Wilson-CI forensics, PoGT Merkle auditing, 3-lane epistemic tracing, control-surface truth auditing, candor CI gate)
5. **Sovereign Key-Collapse Crypto** (`ouija`/`zeroknows`/`zkapi`, single-seed BIP-340 + Taproot `bc1p` + Mind Whisper E2EE + Tor v3 `.onion`, weight-resident Merkle-Sum solvency)
6. **Hardware & Sparse Compute Economics** (`OpenZoo`/`leCore` [3 merged upstream PRs]/`ttfx-zoo`, Windows ROCm 7.2 `gfx1151` HIP runner, DSpark NVMe prefetch, MXFP fragility, Pinocchio compact binary wire packing)

## Quick Usage (Pure Python 3 Stdlib)

```bash
# Validate graph connectivity and dynamically cross-check all 6 live receipts
python -B wave5/cross-lab-nexus/nexus_graph.py --validate

# Regenerate CROSS-POLLINATION-GRAPH.json and CROSS-POLLINATION-MAP.md
python -B wave5/cross-lab-nexus/nexus_graph.py --export-all

# Shortest cross-discipline / cross-WIP path query
python -B wave5/cross-lab-nexus/nexus_graph.py --shortest-path wip:cascades-lean wip:ouija-zeroknows-zkapi

# Execute an Amazon Ergo <ctrl3>..<ctrl4> or Qwen <tool_call> mid-thought query
python -B wave5/cross-lab-nexus/nexus_graph.py --midthought '<ctrl3>{"name":"query_cross_pollination_nexus","arguments":{"mode":"summary"}}<ctrl4>'

# Run full verification suite (zero __pycache__)
python -B wave5/cross-lab-nexus/test_nexus_graph.py
```
