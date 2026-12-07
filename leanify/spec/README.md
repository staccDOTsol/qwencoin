# Leanify/1 Formal Specification (`spec/00` through `spec/06`)

> **A notary inside the forward pass. The model proposes. The shard disposes.**

Do not stop at "Lean verified in models." The Lean 4 kernel is only the notary layer. Together, `spec/00` through `spec/06` define a formal verification architecture covering all four layers of agent reasoning: **reasoning construction**, **premise/axiom selection**, **explicit problem framing and assumption challenging**, and **game-theoretic criteria for when a solution or action is appropriate**.

## Reading Order & What Each Spec Solves

| Spec | Title / Scope | Reasoning Gap Addressed |
|---|---|---|
| [`00-leanify-1.md`](00-leanify-1.md) | **Core Rule & Claim Channel** (`derived[]`, `derived[S]`, `admitted[S]`, `reject(rule, idx)`) | **Construction & Premise Debt:** One claim channel for math, logic, code, and philosophy. Prose never earns trust; `admitted[S]` is debt, not self-trust; dropping `S` in later tokens breaks the trace; a failing step forces repair or withdrawal. |
| [`01-warrant-shard.md`](01-warrant-shard.md) | **Warrant Shard & Explicit Non-Claims** | **Trust Boundary:** The base LLM stays an untrusted proposer. Every circuit weight is an exact coefficient times a power of two (nothing in the checker is learned). You insure the replayable warrant, not the model's personality. |
| [`02-pure-steps.md`](02-pure-steps.md) | **Pure Steps: `canonical(type)`, `select_axioms`, `search_step`, `tactic_step`, `elab_step`, Mathlib Replay, Custody & Ledger** | **Construction & Premise Choice:** Relied-upon sentences must match `canonical(type)` byte-for-byte (1-char edit fails). `select_axioms` checks candidate premise sets against a hashed charter for fuel-bounded consistency, coverage, and minimality, returning `no_pick` (intersection only) when candidates tie with no pinned preference. Verdicts chain via resident SHA-256 (`E_{n+1} = sha256(E_n \|\| verdict)`). |
| [`03-nash-agency.md`](03-nash-agency.md) | **Game-Theoretic Agency (`Act G sigma Equilibrium`)** | **Problem Framing, Assumption Testing & Solution Criteria:** No preferred utility lives in the weights. Acting requires writing down a finite `Game G` (exact `Rat` payoffs, info sets, strategies for other actors/Nature) and passing compiled exact-rational `nash_step` (`BestReply(tau) < Dominant < PureNash < MixedNash(k)`). Challenging an assumption is assigning a strategy to another player or Nature inside `G`; changing payoffs or dropping branches breaks `SHA-256(encodeGame(G))`. |
| [`04-positions.md`](04-positions.md) | **Positions, Optionality & Hidden Info (`Hold` / `Endorse` / `Exercise`)** | **Solution Appropriateness & Hidden Info:** Most certified moves are `live` (`Hold`) or `closing` (`Endorse` on an open trick), not immediate execution. `Exercise` (`done`) is legal only when consuming the option beats the option value destroyed. Hidden info (`closed hand`, `open trick`, `common knowledge`) and off-path leaves are load-bearing in the game hash; unenforceable punishment leaves must carry `offchain`. |
| [`05-channels.md`](05-channels.md) | **Channels, Tor Default & Identity Collapse** | **Operational Framing:** Positions are channel-scoped (`mempool != spent`, `queued != inscribed`, `silence != signature`). `Collapse` maps which keys/seats belong to one player (a long-lived signature collapses seats even over Tor; smuggling unlinkability is a different game). |
| [`06-transport-types-and-directive.md`](06-transport-types-and-directive.md) | **Transport Types (`tor \| clearnet`, `unspecified != tor`)** | **Honest Transport Typing:** `tor` is the type default, never a deployment claim. Any clearnet dial (such as the public seed `157.157.221.29:56877`) stamps `clearnet`; omitting transport is `unspecified`, never `tor`. |

## Live Verification & Traces

- **Resident Kernel Shard & Audited Receipts (19.9M chip positions, 0 wrong; 407/407 `nanoda` conformance; 756/756 4-way `nash_step` vectors):** [staccs/Leanify-1-Kernel](https://huggingface.co/staccs/Leanify-1-Kernel)
- **14 Replayable Traces Across All 8 Categories (`reject_withdraw`, `derived_pure`, `derived_axioms`, `admitted_debt`, `search_exhausted`, `warrant_gate`, `axiom_selection`, `positions_transport`):** [staccs/leanify-1-samples](https://huggingface.co/datasets/staccs/leanify-1-samples)
- **Leanify HF Collection:** [staccs/leanify](https://huggingface.co/collections/staccs/leanify-6b14afe133d79537dcc10c04)
- **Implementation Overview:** [`../README.md`](../README.md)
