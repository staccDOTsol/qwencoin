# Spec 07: Amendment Linting, 4-Tier Epistemic Provenance, and Audit Receipts

> **A proof is certain, but it only shows where the structure breaks. A script finds patterns, not errors. Only reading can tell when two rules clash. Never conflate the tiers, and never stop at "computer says no."**

This specification extends [`spec/00`](00-leanify-1.md) through [`spec/06`](06-transport-types-and-directive.md) with a fifth cross-cutting verification discipline derived from formal statutory verification practice (specifically the four-tier provenance split, typed normative rule extraction, pre-enactment amendment linting, and hand-replayable audit receipts demonstrated in formal Lean 4 corpus linting).

## 1. The Four Epistemic Provenance Tiers (Strict Non-Conflation)

A verification system that puts kernel proofs, regex scripts, external records, and semantic readings in one undifferentiated bucket destroys its own trust boundary. Every finding, verdict, or note in Leanify/1 and Qwencoin MUST carry one explicit `ProvenanceTier`:

| Tier | Token | Meaning | Enters `ClaimChannel.trusted`? |
|---|---|---|---|
| 1. **Proved in Lean** | `proved_in_lean` | Checked by the pinned Lean 4 kernel (`v4.36.0` / `nanoda 0.4.17`) as `derived[]` or `derived[S]`, or discharged by pure kernel reduction (`by decide` / `rfl`, zero `native_decide`, zero `sorry`). | **YES** (`derived[]` / `derived[S]` only) |
| 2. **Official record** | `official_record` | Published authoritative input or errata (pinned `SEEDS` / `ONION_SEEDS`, `pins_table_sha256`, upstream `LICENSE*`, signed manifest, published incompatibility table). | **NO** (pinned replay input, never self-proving) |
| 3. **Mechanical check** | `mechanical_check` | Deterministic script or AST/graph check over source, config, docs, or structured corpora (cross-file constant parity, reserved-target scan, count-vs-list check, missing markdown link). | **NO** (diagnostic triage only; a pattern is not a proof) |
| 4. **Dual reading** | `dual_reading` | Semantic conflict flagged by reading rule text and confirmed by an independent second reading against the official text (overlapping effective windows, conflicting duties/figures, ambiguous scope). | **NO** (semantic triage only; never promoted to `derived`) |

**Hard Invariant (`provenance_non_escalation`):**
Only `proved_in_lean` (`derived[]` and `derived[S]`) may enter `ClaimChannel.trusted`, appear in `trusted_sentences()`, extend `VerdictLedger.active_env`, or satisfy a custody/vote/position warrant gate. `official_record`, `mechanical_check`, and `dual_reading` findings live in explicit diagnostic channels so operators can audit them without ever widening the kernel trust boundary.

## 2. Typed Fault Taxonomy and Operational Strength

Every lint finding classifies both its exact `FaultKind` and its operational `FaultStrength`:

### 2.1 Fault Classes and Subtypes

| Class | `FaultKind` | Description | Typical Provenance |
|---|---|---|---|
| `reference` | `dangling_ref` | Cited declaration, section, file, seed, or pin is absent or deleted. | `proved_in_lean` / `mechanical_check` |
| `reference` | `self_reference` | Direct circular reference pointing to itself. | `proved_in_lean` / `mechanical_check` |
| `reference` | `wrong_reference` | Target ID still exists, but a move, rename, or renumbering silently repointed it to a different semantic concept (mis-aimed reference). | `proved_in_lean` / `mechanical_check` |
| `reference` | `no_antecedent` | Pronoun, relative pointer ("such paragraph", "that rule"), or qualifier has no valid referent in scope. | `mechanical_check` / `dual_reading` |
| `structural` | `wrong_level_word` | Edit or citation names a structural container level that the target does not possess (e.g. adding paragraph `(4)` to a single-sentence section with no paragraphs). | `proved_in_lean` / `mechanical_check` |
| `designation` | `duplicate_designation` | Two active sibling items, declarations, ranks, or tool slots share one identifier. | `proved_in_lean` / `mechanical_check` |
| `designation` | `designation_gap` | Ordered sequence of active designations skips a step (e.g. `(1), (2), (4)`). | `proved_in_lean` / `mechanical_check` |
| `semantic` | `conflicting_figures` | Same quantity, parameter, or conversion given incompatible values in scope. | `mechanical_check` / `dual_reading` |
| `semantic` | `conflicting_rules` | Two active rules impose incompatible duties, permissions, penalties, or thresholds over an overlapping domain or epoch window (`contradiction`). | `proved_in_lean` (when formalized) / `dual_reading` |
| `semantic` | `conflicting_definitions` | One symbol or term carries incompatible definitions within the same scope. | `mechanical_check` / `dual_reading` |
| `semantic` | `circular_definition` | Dependency cycle across definitions (`A -> B -> ... -> A`). | `proved_in_lean` / `mechanical_check` |
| `semantic` | `vacuous_condition` | Guard condition is unsatisfiable (e.g. `min_val > max_val`, `effective_from > effective_until`). | `proved_in_lean` / `mechanical_check` |
| `temporal` | `past_at_enactment` | Effective deadline or enforcement height is already in the past at enactment time. | `proved_in_lean` / `mechanical_check` |
| `temporal` | `spent` | Provision, pin, or clearnet seed is obsolete/superseded yet still cited as active. | `official_record` / `mechanical_check` |
| `text` | `substitution` | Wrong word or identifier substituted in text. | `mechanical_check` / `dual_reading` |
| `text` | `missing_word` | Required connector or token omitted from instruction or clause. | `proved_in_lean` / `mechanical_check` |
| `text` | `extra_word` | Duplicate or extraneous word in clause or edit instruction. | `mechanical_check` / `dual_reading` |

### 2.2 Operational Strength (`slip` vs `strong`)

- **`slip`**: wording, conversion, or formatting is wrong while the operational intent remains unambiguous (non-blocking warning unless strict mode is requested).
- **`strong`**: changes who must do what, breaks an exemption or conservation/safety invariant, silently repoints a live citation, leaves a rule unworkable, or causes a runtime/kernel contradiction. Pre-enactment lint blocks publication or enactment when `strong_count > 0`.

## 3. Typed Normative Rules (`RuleCard`)

Structural proofs detect where references or numbering break, but cannot by themselves detect that two rules disagree. To check scope-level consistency without trusting free prose, policy, protocol, and statutory text is decomposed into typed `RuleCard` values:

- `kind`: `duty` | `permission` | `definition` | `penalty`
- `rule_id`: unique identifier
- `scope`: module, title, rail, or policy namespace
- `source_quote`: exact verbatim words quoted from the official source
- `subject` / `action` / `modality`: what is required, allowed, forbidden, defined, or penalized
- `figures`: optional typed numeric figures (`metric`, `value`, `unit`)
- `term` / `definition_text` / `depends_on`: for `definition` rules
- `effective_from` / `effective_until`: optional inclusive epoch/height window
- `condition_bounds`: optional `(lo, hi)` guard bounds for vacuity checking
- `canonical_type`: optional Lean `canonical(type)` binding when backed by a formal theorem

## 4. Pre-Enactment Amendment Linting (`Apply -> Verify Whole Resulting Corpus`)

Most corpus errors are not written broken on day one; they break later when an amendment moves, renumbers, deletes, or rolls back something cited by an untouched section or external consumer (including "technical corrections" patches).

Pre-enactment amendment linting operates as a pure function:

```
lint_amendment(official_corpus, amendment_ops, current_epoch) -> List[LintFinding]
```

1. Copy `official_corpus` without mutating live state.
2. Apply each `AmendmentOp` (`add_node`, `delete_node`, `modify_text`, `renumber_node`, `retarget_concept`, `add_rule`, `delete_rule`, `modify_rule`, `rollback_to`) in order, recording immediate edit-targeting faults (`dangling_ref` on absent target, `missing_word` on missing text, `wrong_level_word` on mismatched container structure).
3. Verify the **entire post-amendment corpus** (both modified and untouched nodes, including external cross-references):
   - Every active cross-reference resolves to an active node (`dangling_ref`, `self_reference`) AND preserves its `intended_concept` (`wrong_reference` catches silent renumbering repoints!).
   - Sibling designations have zero duplicates (`duplicate_designation`) and zero gaps (`designation_gap`).
   - Definition dependency graph has zero cycles (`circular_definition`) and zero incompatible active definitions for the same term in scope (`conflicting_definitions`).
   - Active `RuleCard`s have zero conflicting duties/permissions/thresholds on overlapping domains and epoch windows (`conflicting_rules`), zero conflicting figures (`conflicting_figures`), zero unsatisfiable guards (`vacuous_condition`), and zero expired deadlines (`past_at_enactment` / `spent`).
4. **Rollback impact linting (`VerdictLedger.lint_rollback`)**: before appending a rollback entry to `VerdictLedger`, check whether any active downstream theorem, axiom consumer, or external warrant reference becomes dangling once the retracted declarations leave `active_env`.
5. **Clean gate**: an amendment passes pre-enactment lint iff it yields `[]` (zero findings) or zero `strong` findings under non-strict mode, with every surviving check carrying its exact `ProvenanceTier`.

## 5. Human-Auditable Finding and Refusal Receipts (No Bare "Computer Says No")

A bare rejection (`reject(rule, idx)` alone or `GateResult(False, gate, reason)` alone) tells an operator that something failed without letting a human audit or challenge the decision by hand. Every `LintFinding`, `TraceViolation`, `LedgerError` rejection record, and `GateResult(allowed=False)` therefore attaches a structured `AuditReceipt`:

```json
{
  "rule_applied": "spec/07:wrong_reference",
  "site": "RRA §3(f)(2) citing section 223(c)(2)",
  "fault_kind": "wrong_reference",
  "fault_class": "reference",
  "provenance": "proved_in_lean",
  "strength": "strong",
  "proposed_excerpt": "Renumber SSA 223(c)(2) from waiting_period to recent_work_test",
  "official_target": "RRA 3(f)(2) expects concept 'waiting_period' at target 'ssa_223_c_2'",
  "what_changed": "Existing external reference silently repointed from 'waiting_period' to 'recent_work_test'",
  "plain_explanation": "External callers citing section 223(c)(2) now inherit the recent-work test instead of the waiting period.",
  "how_to_challenge": "Replay the edit by hand against official section 223(c)(2); either preserve the concept mapping or update RRA 3(f)(2) explicitly."
}
```

## 6. Explicit Non-Claims

- **Not a proof that natural-language prose is bug-free:** mechanical checks find candidate patterns and dual readings catch semantic clashes, but neither is a Lean kernel proof. Only `proved_in_lean` is kernel-certain, and only over the formalized structure.
- **Not a backdoor into the claim channel:** plain-language `AuditReceipt` explanations, `mechanical_check` passes, and `dual_reading` confirmations NEVER enter `ClaimChannel.trusted` and NEVER relax `canonical(type)` byte equality.
- **Not a policy oracle:** when an amendment triggers a semantic conflict (such as two overlapping effective dates), the linter names the exact clash and the concrete choices; choosing which rule should prevail belongs to the author or governance charter, not the checker.

## 7. Reference Implementations

- **Kernel-checked Lean 4 formalization (`v4.36.0`, zero `sorry`, zero `native_decide`):** [`../lint/AmendmentLint.lean`](../lint/AmendmentLint.lean)
- **Python amendment linter, provenance model & ledger/LKB checks:** [`../lint/engine.py`](../lint/engine.py)
- **Live Qwencoin/Leanify repository self-linter:** [`../lint/repo_audit.py`](../lint/repo_audit.py)
- **CLI entrypoint:** `qwencoin lint` ([`../../qwencoin_runner/cli.py`](../../qwencoin_runner/cli.py))
- **Node rails integration (audit receipts + rollback lint):** [`../rails/channel.py`](../rails/channel.py), [`../rails/ledger.py`](../rails/ledger.py), [`../rails/gates.py`](../rails/gates.py)
