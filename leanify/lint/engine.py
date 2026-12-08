"""Leanify/1 Pre-Enactment Amendment Linter, 4-Tier Provenance, and Audit Receipts (`spec/07`).

Zero external dependencies. Every finding carries:
- explicit `ProvenanceTier` (`proved_in_lean`, `official_record`, `mechanical_check`,
  `dual_reading`) where ONLY `proved_in_lean` may enter the claim channel;
- explicit `FaultKind` (complete 17-kind taxonomy) and `FaultStrength` (`slip` | `strong`);
- an `AuditReceipt` naming the rule applied, proposed excerpt, official target checked
  against, what changed, plain explanation, and how to challenge or fix it by hand.
"""
from __future__ import annotations

import copy
import json
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from hashformer import executor as _hf_exec

ROOT = Path(__file__).resolve().parent.parent.parent
LEAN_LINT_FILE = Path(__file__).resolve().parent / "AmendmentLint.lean"


class ProvenanceTier:
    PROVED_IN_LEAN = "proved_in_lean"
    OFFICIAL_RECORD = "official_record"
    MECHANICAL_CHECK = "mechanical_check"
    DUAL_READING = "dual_reading"


PROVENANCE_TIERS: tuple[str, ...] = (
    ProvenanceTier.PROVED_IN_LEAN,
    ProvenanceTier.OFFICIAL_RECORD,
    ProvenanceTier.MECHANICAL_CHECK,
    ProvenanceTier.DUAL_READING,
)


def enters_claim_channel(provenance: str) -> bool:
    """Hard non-escalation rule (`spec/07` §1): ONLY `proved_in_lean` enters ClaimChannel.trusted."""
    return provenance == ProvenanceTier.PROVED_IN_LEAN


class FaultClass:
    REFERENCE = "reference"
    STRUCTURAL = "structural"
    DESIGNATION = "designation"
    SEMANTIC = "semantic"
    TEMPORAL = "temporal"
    TEXT = "text"


class FaultKind:
    DANGLING_REF = "dangling_ref"
    SELF_REFERENCE = "self_reference"
    WRONG_REFERENCE = "wrong_reference"
    NO_ANTECEDENT = "no_antecedent"
    WRONG_LEVEL_WORD = "wrong_level_word"
    DUPLICATE_DESIGNATION = "duplicate_designation"
    DESIGNATION_GAP = "designation_gap"
    CONFLICTING_FIGURES = "conflicting_figures"
    CONFLICTING_RULES = "conflicting_rules"
    CONFLICTING_DEFINITIONS = "conflicting_definitions"
    CIRCULAR_DEFINITION = "circular_definition"
    VACUOUS_CONDITION = "vacuous_condition"
    PAST_AT_ENACTMENT = "past_at_enactment"
    SPENT = "spent"
    SUBSTITUTION = "substitution"
    MISSING_WORD = "missing_word"
    EXTRA_WORD = "extra_word"


FAULT_CLASS_BY_KIND: dict[str, str] = {
    FaultKind.DANGLING_REF: FaultClass.REFERENCE,
    FaultKind.SELF_REFERENCE: FaultClass.REFERENCE,
    FaultKind.WRONG_REFERENCE: FaultClass.REFERENCE,
    FaultKind.NO_ANTECEDENT: FaultClass.REFERENCE,
    FaultKind.WRONG_LEVEL_WORD: FaultClass.STRUCTURAL,
    FaultKind.DUPLICATE_DESIGNATION: FaultClass.DESIGNATION,
    FaultKind.DESIGNATION_GAP: FaultClass.DESIGNATION,
    FaultKind.CONFLICTING_FIGURES: FaultClass.SEMANTIC,
    FaultKind.CONFLICTING_RULES: FaultClass.SEMANTIC,
    FaultKind.CONFLICTING_DEFINITIONS: FaultClass.SEMANTIC,
    FaultKind.CIRCULAR_DEFINITION: FaultClass.SEMANTIC,
    FaultKind.VACUOUS_CONDITION: FaultClass.SEMANTIC,
    FaultKind.PAST_AT_ENACTMENT: FaultClass.TEMPORAL,
    FaultKind.SPENT: FaultClass.TEMPORAL,
    FaultKind.SUBSTITUTION: FaultClass.TEXT,
    FaultKind.MISSING_WORD: FaultClass.TEXT,
    FaultKind.EXTRA_WORD: FaultClass.TEXT,
}


class FaultStrength:
    SLIP = "slip"
    STRONG = "strong"


class RuleKind:
    DUTY = "duty"
    PERMISSION = "permission"
    DEFINITION = "definition"
    PENALTY = "penalty"


VALID_RULE_KINDS = frozenset({RuleKind.DUTY, RuleKind.PERMISSION, RuleKind.DEFINITION, RuleKind.PENALTY})


def _resident_id(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return _hf_exec.sha256(raw).hex()[:24]


@dataclass(frozen=True)
class AuditReceipt:
    """Human-auditable explanation attached to every finding, trace violation, or gate refusal."""

    rule_applied: str
    site: str
    fault_kind: str
    provenance: str
    strength: str
    proposed_excerpt: str
    official_target: str
    what_changed: str
    plain_explanation: str
    how_to_challenge: str
    fault_class: str = ""

    def __post_init__(self) -> None:
        if self.provenance not in PROVENANCE_TIERS:
            raise ValueError(f"invalid provenance tier: {self.provenance!r}")
        if self.strength not in (FaultStrength.SLIP, FaultStrength.STRONG):
            raise ValueError(f"invalid fault strength: {self.strength!r}")
        if not self.fault_class:
            object.__setattr__(self, "fault_class", FAULT_CLASS_BY_KIND.get(self.fault_kind, FaultClass.STRUCTURAL))

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_applied": self.rule_applied,
            "site": self.site,
            "fault_kind": self.fault_kind,
            "fault_class": self.fault_class,
            "provenance": self.provenance,
            "strength": self.strength,
            "enters_claim_channel": enters_claim_channel(self.provenance),
            "proposed_excerpt": self.proposed_excerpt,
            "official_target": self.official_target,
            "what_changed": self.what_changed,
            "plain_explanation": self.plain_explanation,
            "how_to_challenge": self.how_to_challenge,
        }


@dataclass(frozen=True)
class LintFinding:
    """Typed finding carrying fault class, provenance tier, strength, and replayable AuditReceipt."""

    kind: str
    site: str
    provenance: str
    strength: str
    receipt: AuditReceipt
    finding_id: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.kind not in FAULT_CLASS_BY_KIND:
            raise ValueError(f"unknown fault kind: {self.kind!r}")
        if self.provenance not in PROVENANCE_TIERS:
            raise ValueError(f"unknown provenance tier: {self.provenance!r}")
        if self.strength not in (FaultStrength.SLIP, FaultStrength.STRONG):
            raise ValueError(f"unknown strength: {self.strength!r}")
        if not self.finding_id:
            fid = _resident_id(
                {
                    "kind": self.kind,
                    "site": self.site,
                    "provenance": self.provenance,
                    "strength": self.strength,
                    "rule": self.receipt.rule_applied,
                    "proposed": self.receipt.proposed_excerpt,
                    "target": self.receipt.official_target,
                }
            )
            object.__setattr__(self, "finding_id", fid)

    @property
    def fault_class(self) -> str:
        return FAULT_CLASS_BY_KIND[self.kind]

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "kind": self.kind,
            "fault_class": self.fault_class,
            "site": self.site,
            "provenance": self.provenance,
            "strength": self.strength,
            "enters_claim_channel": enters_claim_channel(self.provenance),
            "receipt": self.receipt.to_dict(),
            "details": dict(self.details),
        }


@dataclass
class LintReport:
    """Aggregate report over a corpus, amendment, or repository lint run."""

    target: str
    findings: list[LintFinding] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def strong_count(self) -> int:
        return sum(1 for f in self.findings if f.strength == FaultStrength.STRONG)

    @property
    def slip_count(self) -> int:
        return sum(1 for f in self.findings if f.strength == FaultStrength.SLIP)

    @property
    def ok(self) -> bool:
        return self.strong_count == 0

    @property
    def clean(self) -> bool:
        return len(self.findings) == 0

    def counts_by_provenance(self) -> dict[str, int]:
        out = {t: 0 for t in PROVENANCE_TIERS}
        for f in self.findings:
            out[f.provenance] = out.get(f.provenance, 0) + 1
        return out

    def counts_by_kind(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.kind] = out.get(f.kind, 0) + 1
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "ok": self.ok,
            "clean": self.clean,
            "total_findings": len(self.findings),
            "strong_count": self.strong_count,
            "slip_count": self.slip_count,
            "by_provenance": self.counts_by_provenance(),
            "by_kind": self.counts_by_kind(),
            "findings": [f.to_dict() for f in self.findings],
            "meta": dict(self.meta),
        }


# ---------------------------------------------------------------------------
# Structured Corpus, Typed Deontic Rules, and Pre-Enactment Amendment Ops
# ---------------------------------------------------------------------------


@dataclass
class CrossRef:
    from_site: str
    quoted_text: str
    target_id: str
    intended_concept: str
    antecedent_present: bool = True


@dataclass
class CorpusNode:
    id: str
    title: str
    parent_id: str = ""
    designation: int = 0
    level: str = "section"
    child_level: str | None = None
    concept: str = ""
    text: str = ""
    active: bool = True
    spent: bool = False
    refs: list[CrossRef] = field(default_factory=list)


@dataclass
class RuleCard:
    """Typed normative rule extracted from source text (`duty`, `permission`, `definition`, `penalty`)."""

    rule_id: str
    kind: str
    scope: str
    source_quote: str
    subject: str = ""
    modality: str = ""  # e.g. "must", "may", "must_not", "value"
    value: float | str | None = None
    unit: str = ""
    effective_from: int | None = None
    effective_until: int | None = None
    guard_min: float | None = None
    guard_max: float | None = None
    term: str = ""
    definition_text: str = ""
    depends_on: list[str] = field(default_factory=list)
    canonical_type: str | None = None
    active: bool = True
    spent: bool = False
    confirmed_second_reading: bool = False

    def __post_init__(self) -> None:
        if self.kind not in VALID_RULE_KINDS:
            raise ValueError(f"RuleCard.kind must be one of {sorted(VALID_RULE_KINDS)}, got {self.kind!r}")


@dataclass
class Corpus:
    name: str
    nodes: list[CorpusNode] = field(default_factory=list)
    rules: list[RuleCard] = field(default_factory=list)

    def node_map(self) -> dict[str, CorpusNode]:
        return {n.id: n for n in self.nodes}

    def rule_map(self) -> dict[str, RuleCard]:
        return {r.rule_id: r for r in self.rules}


@dataclass
class AmendmentOp:
    """Single atomic amendment instruction applied to a corpus snapshot before enactment."""

    op: str  # delete_node | add_node | modify_text | renumber_node | retarget_concept | update_ref | remove_ref | add_rule | deactivate_rule | modify_rule
    site: str
    target_id: str = ""
    payload: dict[str, Any] = field(default_factory=dict)


def _mk_finding(
    *,
    kind: str,
    site: str,
    provenance: str,
    strength: str,
    rule_applied: str,
    proposed_excerpt: str,
    official_target: str,
    what_changed: str,
    plain_explanation: str,
    how_to_challenge: str,
    details: dict[str, Any] | None = None,
) -> LintFinding:
    return LintFinding(
        kind=kind,
        site=site,
        provenance=provenance,
        strength=strength,
        receipt=AuditReceipt(
            rule_applied=rule_applied,
            site=site,
            fault_kind=kind,
            provenance=provenance,
            strength=strength,
            proposed_excerpt=proposed_excerpt,
            official_target=official_target,
            what_changed=what_changed,
            plain_explanation=plain_explanation,
            how_to_challenge=how_to_challenge,
        ),
        details=details or {},
    )


def _windows_overlap(a0: int | None, a1: int | None, b0: int | None, b1: int | None) -> bool:
    lo_a = -10**18 if a0 is None else a0
    hi_a = 10**18 if a1 is None else a1
    lo_b = -10**18 if b0 is None else b0
    hi_b = 10**18 if b1 is None else b1
    return lo_a <= hi_b and lo_b <= hi_a


_DUPLICATE_WORD_RE = re.compile(r"\b([A-Za-z]{2,})\s+\1\b", re.IGNORECASE)


def lint_corpus(
    corpus: Corpus,
    *,
    current_epoch: int | None = None,
    second_reading_confirm: Callable[[str, str], bool] | None = None,
) -> LintReport:
    """Run structural, reference, designation, semantic, temporal, and text checks over a Corpus.

    Honest provenance: Python-side checks emit `mechanical_check` (or `dual_reading` when
    explicitly confirmed by a second reading callback or rule flag), NEVER `proved_in_lean`.
    """
    findings: list[LintFinding] = []
    nmap = corpus.node_map()

    # 1. Cross-reference resolution, self-reference, antecedent, spent target, and silent repointing
    for node in corpus.nodes:
        if not node.active:
            continue
        m_dup = _DUPLICATE_WORD_RE.search(node.text or "")
        if m_dup:
            findings.append(
                _mk_finding(
                    kind=FaultKind.EXTRA_WORD,
                    site=node.id,
                    provenance=ProvenanceTier.MECHANICAL_CHECK,
                    strength=FaultStrength.SLIP,
                    rule_applied="spec/07:no_repeated_words",
                    proposed_excerpt=m_dup.group(0),
                    official_target=f"node {node.id} text",
                    what_changed=f"Repeated token {m_dup.group(1)!r} detected in node text.",
                    plain_explanation=f"Section {node.id} repeats the word {m_dup.group(1)!r} consecutively.",
                    how_to_challenge=f"Inspect node {node.id} verbatim text and remove duplicate token if unintended.",
                )
            )
        for ref in node.refs:
            if not ref.antecedent_present:
                findings.append(
                    _mk_finding(
                        kind=FaultKind.NO_ANTECEDENT,
                        site=ref.from_site,
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/07:ref_has_antecedent",
                        proposed_excerpt=ref.quoted_text,
                        official_target=f"owner {node.id}",
                        what_changed="Relative reference lacks an antecedent in scope.",
                        plain_explanation=f"Reference {ref.quoted_text!r} at {ref.from_site} has no antecedent.",
                        how_to_challenge=f"Name the target section explicitly instead of {ref.quoted_text!r}.",
                    )
                )
                continue
            if ref.target_id == node.id:
                findings.append(
                    _mk_finding(
                        kind=FaultKind.SELF_REFERENCE,
                        site=ref.from_site,
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/07:no_self_reference",
                        proposed_excerpt=ref.quoted_text,
                        official_target=f"node {node.id}",
                        what_changed=f"Node {node.id} cites itself as {ref.quoted_text!r}.",
                        plain_explanation=f"Reference at {ref.from_site} points back to its own node {node.id}.",
                        how_to_challenge="Check whether the citation meant an adjacent section or parent clause.",
                    )
                )
                continue
            tgt = nmap.get(ref.target_id)
            if tgt is None or not tgt.active:
                status = "missing" if tgt is None else "repealed/deleted"
                findings.append(
                    _mk_finding(
                        kind=FaultKind.DANGLING_REF,
                        site=ref.from_site,
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/07:ref_target_active",
                        proposed_excerpt=ref.quoted_text,
                        official_target=f"target {ref.target_id} ({status})",
                        what_changed=f"Citation {ref.quoted_text!r} points to {ref.target_id}, which is {status}.",
                        plain_explanation=f"{ref.from_site} still cites {ref.target_id} ({ref.quoted_text!r}), which is {status} in the resulting corpus.",
                        how_to_challenge=f"Verify whether {ref.target_id} exists in official text; update or remove the citation.",
                        details={"target_id": ref.target_id, "status": status},
                    )
                )
                continue
            if tgt.spent:
                findings.append(
                    _mk_finding(
                        kind=FaultKind.SPENT,
                        site=ref.from_site,
                        provenance=ProvenanceTier.OFFICIAL_RECORD,
                        strength=FaultStrength.SLIP,
                        rule_applied="spec/07:ref_not_spent",
                        proposed_excerpt=ref.quoted_text,
                        official_target=f"spent target {tgt.id}",
                        what_changed=f"Active reference cites spent/superseded target {tgt.id}.",
                        plain_explanation=f"{ref.from_site} cites {tgt.id}, which is marked spent/superseded.",
                        how_to_challenge=f"Confirm whether historical reference to {tgt.id} is intentional or migrate to active target.",
                    )
                )
            if ref.intended_concept and tgt.concept and tgt.concept != ref.intended_concept:
                findings.append(
                    _mk_finding(
                        kind=FaultKind.WRONG_REFERENCE,
                        site=ref.from_site,
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/07:ref_concept_preserved",
                        proposed_excerpt=ref.quoted_text,
                        official_target=f"target {tgt.id} (now concept={tgt.concept!r}, expected={ref.intended_concept!r})",
                        what_changed=f"Renumbering or redefinition changed {tgt.id} from {ref.intended_concept!r} to {tgt.concept!r} while {ref.from_site} still cites it.",
                        plain_explanation=f"{ref.from_site} cites {ref.quoted_text!r} expecting {ref.intended_concept!r}, but {tgt.id} now means {tgt.concept!r}.",
                        how_to_challenge=f"Either preserve {ref.intended_concept!r} at {tgt.id} or amend {ref.from_site} to cite the moved target explicitly.",
                        details={"target_id": tgt.id, "expected_concept": ref.intended_concept, "actual_concept": tgt.concept},
                    )
                )

    # 2. Sibling designations (duplicate designations & skipped gaps)
    by_parent: dict[str, list[CorpusNode]] = {}
    for node in corpus.nodes:
        if node.active and node.parent_id and node.designation > 0:
            by_parent.setdefault(node.parent_id, []).append(node)

    for pid, siblings in by_parent.items():
        counts: dict[int, list[str]] = {}
        for s in siblings:
            counts.setdefault(s.designation, []).append(s.id)
        for desig, ids in sorted(counts.items()):
            if len(ids) > 1:
                findings.append(
                    _mk_finding(
                        kind=FaultKind.DUPLICATE_DESIGNATION,
                        site=f"{pid} designation ({desig})",
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/07:unique_sibling_designation",
                        proposed_excerpt=f"nodes {ids} share designation {desig}",
                        official_target=f"parent {pid}",
                        what_changed=f"Multiple active subdivisions under {pid} share designation {desig}.",
                        plain_explanation=f"Parent {pid} has {len(ids)} active children using designation {desig}: {', '.join(ids)}.",
                        how_to_challenge=f"Assign the next unused designation under {pid} instead of duplicating {desig}.",
                        details={"parent_id": pid, "designation": desig, "node_ids": ids},
                    )
                )
        ordered = sorted(counts.keys())
        for prev_d, next_d in zip(ordered, ordered[1:]):
            if next_d > prev_d + 1:
                findings.append(
                    _mk_finding(
                        kind=FaultKind.DESIGNATION_GAP,
                        site=f"{pid} gap ({prev_d} -> {next_d})",
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/07:contiguous_sibling_designation",
                        proposed_excerpt=f"designations jump from {prev_d} to {next_d}",
                        official_target=f"parent {pid} active designations {ordered}",
                        what_changed=f"Numbering under {pid} skips from {prev_d} to {next_d}.",
                        plain_explanation=f"Active subdivisions under {pid} skip designation(s) between {prev_d} and {next_d}.",
                        how_to_challenge=f"Check official sibling sequence under {pid} and close the gap or insert the missing designation.",
                        details={"parent_id": pid, "from": prev_d, "to": next_d},
                    )
                )

    # 3. Typed RuleCard checks (vacuous, temporal, circular defs, conflicting defs/figures/rules)
    active_rules = [r for r in corpus.rules if r.active]
    for r in active_rules:
        if r.spent:
            findings.append(
                _mk_finding(
                    kind=FaultKind.SPENT,
                    site=r.rule_id,
                    provenance=ProvenanceTier.OFFICIAL_RECORD,
                    strength=FaultStrength.SLIP,
                    rule_applied="spec/07:rule_not_spent",
                    proposed_excerpt=r.source_quote,
                    official_target=f"rule {r.rule_id}",
                    what_changed="Active rule is marked spent/obsolete.",
                    plain_explanation=f"Rule {r.rule_id} is active but marked spent.",
                    how_to_challenge=f"Deactivate spent rule {r.rule_id} or update its active status.",
                )
            )
        if (r.guard_min is not None and r.guard_max is not None and r.guard_min > r.guard_max) or (
            r.effective_from is not None and r.effective_until is not None and r.effective_from > r.effective_until
        ):
            findings.append(
                _mk_finding(
                    kind=FaultKind.VACUOUS_CONDITION,
                    site=r.rule_id,
                    provenance=ProvenanceTier.MECHANICAL_CHECK,
                    strength=FaultStrength.STRONG,
                    rule_applied="spec/07:non_vacuous_guard",
                    proposed_excerpt=r.source_quote,
                    official_target=f"rule {r.rule_id} bounds",
                    what_changed="Guard or effective window is empty/unsatisfiable.",
                    plain_explanation=f"Rule {r.rule_id} has unsatisfiable bounds (min > max or effective_from > effective_until) and can never fire.",
                    how_to_challenge=f"Inspect bounds on {r.rule_id}: guard=({r.guard_min},{r.guard_max}), effective=({r.effective_from},{r.effective_until}).",
                )
            )
        if current_epoch is not None and r.effective_until is not None and r.effective_until < current_epoch:
            findings.append(
                _mk_finding(
                    kind=FaultKind.PAST_AT_ENACTMENT,
                    site=r.rule_id,
                    provenance=ProvenanceTier.MECHANICAL_CHECK,
                    strength=FaultStrength.STRONG,
                    rule_applied="spec/07:not_past_at_enactment",
                    proposed_excerpt=r.source_quote,
                    official_target=f"current_epoch={current_epoch} vs effective_until={r.effective_until}",
                    what_changed=f"Rule {r.rule_id} expired at {r.effective_until} before enactment at {current_epoch}.",
                    plain_explanation=f"Rule {r.rule_id} ends at {r.effective_until}, which is already past at epoch {current_epoch}.",
                    how_to_challenge=f"Update the effective window of {r.rule_id} past {current_epoch} or drop the expired clause.",
                )
            )

    # Circular definitions via DFS over definition dependency graph
    def_rules = [r for r in active_rules if r.kind == RuleKind.DEFINITION and r.term]
    def_graph: dict[str, list[str]] = {}
    def_by_term: dict[str, list[RuleCard]] = {}
    for dr in def_rules:
        def_graph.setdefault(dr.term, []).extend(dr.depends_on)
        def_by_term.setdefault(dr.term, []).append(dr)

    seen_cycles: set[tuple[str, ...]] = set()
    for start in sorted(def_graph.keys()):
        stack: list[tuple[str, list[str]]] = [(start, [start])]
        while stack:
            cur, path = stack.pop()
            for nxt in def_graph.get(cur, []):
                if nxt == start:
                    cyc_key = tuple(sorted(path))
                    if cyc_key not in seen_cycles:
                        seen_cycles.add(cyc_key)
                        cyc_str = " -> ".join(path + [start])
                        findings.append(
                            _mk_finding(
                                kind=FaultKind.CIRCULAR_DEFINITION,
                                site=cyc_str,
                                provenance=ProvenanceTier.MECHANICAL_CHECK,
                                strength=FaultStrength.STRONG,
                                rule_applied="spec/07:acyclic_definition",
                                proposed_excerpt=cyc_str,
                                official_target=f"definition scope for {start!r}",
                                what_changed=f"Definition cycle detected: {cyc_str}.",
                                plain_explanation=f"Term {start!r} is defined circularly via {cyc_str}.",
                                how_to_challenge=f"Ground at least one term in ({', '.join(path)}) in a primitive or external definition.",
                            )
                        )
                elif nxt not in path and nxt in def_graph:
                    stack.append((nxt, path + [nxt]))

    # Conflicting definitions in scope
    for term, dlist in sorted(def_by_term.items()):
        for i in range(len(dlist)):
            for j in range(i + 1, len(dlist)):
                a, b = dlist[i], dlist[j]
                if a.scope == b.scope and a.definition_text.strip() != b.definition_text.strip():
                    confirmed = (
                        (a.confirmed_second_reading and b.confirmed_second_reading)
                        or (second_reading_confirm is not None and second_reading_confirm(a.rule_id, b.rule_id))
                    )
                    prov = ProvenanceTier.DUAL_READING if confirmed else ProvenanceTier.MECHANICAL_CHECK
                    findings.append(
                        _mk_finding(
                            kind=FaultKind.CONFLICTING_DEFINITIONS,
                            site=f"{a.rule_id} vs {b.rule_id}",
                            provenance=prov,
                            strength=FaultStrength.STRONG,
                            rule_applied="spec/07:single_definition_in_scope",
                            proposed_excerpt=f"{a.rule_id}: {a.definition_text!r} vs {b.rule_id}: {b.definition_text!r}",
                            official_target=f"scope {a.scope!r} term {term!r}",
                            what_changed=f"Term {term!r} has two incompatible definitions in scope {a.scope!r}.",
                            plain_explanation=f"In scope {a.scope!r}, {term!r} is defined both as {a.definition_text!r} and as {b.definition_text!r}.",
                            how_to_challenge=f"Scope one definition narrowly or unify {a.rule_id} and {b.rule_id}.",
                        )
                    )

    # Pairwise semantic rule & figure conflicts over overlapping effective windows
    non_def = [r for r in active_rules if r.kind != RuleKind.DEFINITION]
    for i in range(len(non_def)):
        for j in range(i + 1, len(non_def)):
            a, b = non_def[i], non_def[j]
            if a.scope != b.scope or not a.subject or a.subject != b.subject:
                continue
            if not _windows_overlap(a.effective_from, a.effective_until, b.effective_from, b.effective_until):
                continue
            confirmed = (
                (a.confirmed_second_reading and b.confirmed_second_reading)
                or (second_reading_confirm is not None and second_reading_confirm(a.rule_id, b.rule_id))
            )
            prov = ProvenanceTier.DUAL_READING if confirmed else ProvenanceTier.MECHANICAL_CHECK

            # Deontic conflict (e.g. must vs must_not, or permission vs prohibition)
            deontic_clash = (
                {a.modality, b.modality} in ({"must", "must_not"}, {"may", "must_not"})
                or (a.kind == b.kind and a.value is not None and b.value is not None and a.value != b.value and a.unit == b.unit)
            )
            if deontic_clash:
                # Numeric same-subject conversion/figure mismatch vs operational rule clash
                is_fig = a.modality == "figure" and b.modality == "figure"
                kind = FaultKind.CONFLICTING_FIGURES if is_fig else FaultKind.CONFLICTING_RULES
                strength = FaultStrength.SLIP if is_fig else FaultStrength.STRONG
                findings.append(
                    _mk_finding(
                        kind=kind,
                        site=f"{a.rule_id} and {b.rule_id}",
                        provenance=prov,
                        strength=strength,
                        rule_applied="spec/07:no_overlapping_figure_conflict" if is_fig else "spec/07:no_overlapping_rule_conflict",
                        proposed_excerpt=f"{a.rule_id}: {a.source_quote!r} | {b.rule_id}: {b.source_quote!r}",
                        official_target=f"scope={a.scope!r} subject={a.subject!r}",
                        what_changed=f"Overlapping rules assign incompatible values/modalities ({a.modality}={a.value}{a.unit} vs {b.modality}={b.value}{b.unit}).",
                        plain_explanation=(
                            f"Rules {a.rule_id} and {b.rule_id} overlap on {a.subject!r} in {a.scope!r} "
                            f"with incompatible requirements ({a.value} {a.unit} vs {b.value} {b.unit})."
                        ),
                        how_to_challenge=(
                            f"Compare effective windows ({a.effective_from}..{a.effective_until} vs "
                            f"{b.effective_from}..{b.effective_until}) and align or stagger the transition; "
                            "note this is a semantic reading/mechanical check, not a kernel proof."
                        ),
                        details={"rule_a": a.rule_id, "rule_b": b.rule_id, "val_a": a.value, "val_b": b.value},
                    )
                )

    return LintReport(target=corpus.name, findings=findings)


def lint_amendment(
    corpus: Corpus,
    ops: Iterable[AmendmentOp],
    *,
    current_epoch: int | None = None,
    second_reading_confirm: Callable[[str, str], bool] | None = None,
) -> LintReport:
    """Apply proposed amendments to a snapshot of `corpus`, then lint the entire resulting corpus."""
    post = copy.deepcopy(corpus)
    edit_findings: list[LintFinding] = []

    for op in ops:
        nmap = post.node_map()
        rmap = post.rule_map()
        kind = op.op
        p = op.payload

        if kind == "delete_node":
            tgt = nmap.get(op.target_id)
            if tgt is None or not tgt.active:
                edit_findings.append(
                    _mk_finding(
                        kind=FaultKind.DANGLING_REF,
                        site=op.site,
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/07:edit_target_active",
                        proposed_excerpt=f"delete_node {op.target_id}",
                        official_target=f"node {op.target_id} (absent or already inactive)",
                        what_changed="Delete instruction could not locate an active target node.",
                        plain_explanation=f"Amendment {op.site} attempts to delete {op.target_id}, which is absent or already deleted.",
                        how_to_challenge=f"Check official corpus ID for {op.target_id} before applying {op.site}.",
                    )
                )
            else:
                tgt.active = False

        elif kind == "add_node":
            parent_id = str(p.get("parent_id", ""))
            level = str(p.get("level", "section"))
            new_text = str(p.get("text", ""))
            req_word = p.get("require_word")
            if req_word and str(req_word) not in new_text:
                edit_findings.append(
                    _mk_finding(
                        kind=FaultKind.MISSING_WORD,
                        site=op.site,
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.SLIP,
                        rule_applied="spec/07:required_word_present",
                        proposed_excerpt=new_text,
                        official_target=f"expected token {req_word!r}",
                        what_changed=f"Inserted text omits required connector word {req_word!r}.",
                        plain_explanation=f"Instruction {op.site} writes {new_text!r}, omitting {req_word!r}.",
                        how_to_challenge=f"Add {req_word!r} to the inserted text at {op.site}.",
                    )
                )
            if parent_id:
                parent = nmap.get(parent_id)
                if parent is None or not parent.active:
                    edit_findings.append(
                        _mk_finding(
                            kind=FaultKind.DANGLING_REF,
                            site=op.site,
                            provenance=ProvenanceTier.MECHANICAL_CHECK,
                            strength=FaultStrength.STRONG,
                            rule_applied="spec/07:parent_exists",
                            proposed_excerpt=f"add_node under {parent_id}",
                            official_target=f"parent {parent_id} (absent)",
                            what_changed=f"Parent container {parent_id} does not exist.",
                            plain_explanation=f"Amendment {op.site} adds a child to missing parent {parent_id}.",
                            how_to_challenge=f"Verify parent section ID {parent_id} in official corpus.",
                        )
                    )
                    continue
                if parent.child_level is None or parent.child_level != level:
                    edit_findings.append(
                        _mk_finding(
                            kind=FaultKind.WRONG_LEVEL_WORD,
                            site=op.site,
                            provenance=ProvenanceTier.MECHANICAL_CHECK,
                            strength=FaultStrength.STRONG,
                            rule_applied="spec/07:child_level_match",
                            proposed_excerpt=f"add {level} ({p.get('designation')}) to {parent_id}",
                            official_target=f"parent {parent_id} child_level={parent.child_level!r}",
                            what_changed=f"Instruction inserts a {level} into {parent_id}, whose subdivision level is {parent.child_level!r}.",
                            plain_explanation=f"Amendment {op.site} adds a {level} to {parent_id}, which expects {parent.child_level or 'no subdivisions'}.",
                            how_to_challenge=f"Inspect official structure of {parent_id} and edit the existing sentence or use the matching level word.",
                        )
                    )
            node = CorpusNode(
                id=str(p["id"]),
                title=str(p.get("title", p["id"])),
                parent_id=parent_id,
                designation=int(p.get("designation", 0)),
                level=level,
                child_level=p.get("child_level"),
                concept=str(p.get("concept", "")),
                text=new_text,
                active=True,
                refs=[CrossRef(**r) if isinstance(r, dict) else r for r in p.get("refs", [])],
            )
            post.nodes.append(node)

        elif kind == "modify_text":
            tgt = nmap.get(op.target_id)
            find_str = str(p.get("find", ""))
            repl_str = str(p.get("replace", ""))
            if tgt is None or not tgt.active:
                edit_findings.append(
                    _mk_finding(
                        kind=FaultKind.DANGLING_REF,
                        site=op.site,
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/07:text_target_active",
                        proposed_excerpt=f"replace {find_str!r} in {op.target_id}",
                        official_target=f"node {op.target_id} (absent or deleted by prior edit)",
                        what_changed=f"Target {op.target_id} is absent or emptied by an earlier instruction.",
                        plain_explanation=f"Amendment {op.site} edits {op.target_id}, which no longer exists in the post-edit text.",
                        how_to_challenge=f"Replay prior instructions on {op.target_id} and retarget {op.site} to the surviving subdivision.",
                    )
                )
            elif find_str and find_str not in tgt.text:
                edit_findings.append(
                    _mk_finding(
                        kind=FaultKind.SUBSTITUTION,
                        site=op.site,
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/07:find_text_matches_official",
                        proposed_excerpt=f"find {find_str!r}",
                        official_target=f"{tgt.id} text: {tgt.text!r}",
                        what_changed=f"Quoted target text {find_str!r} was not found in {tgt.id}.",
                        plain_explanation=f"Amendment {op.site} tries to replace {find_str!r}, which does not occur in {tgt.id}.",
                        how_to_challenge=f"Compare {op.site} against official text of {tgt.id} and quote the exact words.",
                    )
                )
            else:
                tgt.text = tgt.text.replace(find_str, repl_str, 1) if find_str else repl_str

        elif kind == "retarget_concept":
            tgt = nmap.get(op.target_id)
            if tgt is None or not tgt.active:
                edit_findings.append(
                    _mk_finding(
                        kind=FaultKind.DANGLING_REF,
                        site=op.site,
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/07:edit_target_active",
                        proposed_excerpt=f"retarget_concept {op.target_id} -> {p.get('concept')}",
                        official_target=f"node {op.target_id} (absent)",
                        what_changed=f"Target {op.target_id} absent.",
                        plain_explanation=f"Cannot retarget concept on missing/deleted node {op.target_id}.",
                        how_to_challenge=f"Verify {op.target_id} exists before renumbering.",
                    )
                )
            else:
                tgt.concept = str(p.get("concept", tgt.concept))
                if "designation" in p:
                    tgt.designation = int(p["designation"])

        elif kind == "update_ref":
            owner = nmap.get(op.target_id)
            if owner is None:
                edit_findings.append(
                    _mk_finding(
                        kind=FaultKind.DANGLING_REF,
                        site=op.site,
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/07:ref_owner_exists",
                        proposed_excerpt=f"update_ref on {op.target_id}",
                        official_target=f"owner {op.target_id} (absent)",
                        what_changed="Reference owner absent.",
                        plain_explanation=f"Cannot update reference on missing node {op.target_id}.",
                        how_to_challenge=f"Check node ID {op.target_id}.",
                    )
                )
            else:
                match_site = str(p.get("from_site", ""))
                for ref in owner.refs:
                    if ref.from_site == match_site:
                        if "new_target_id" in p:
                            ref.target_id = str(p["new_target_id"])
                        if "new_intended_concept" in p:
                            ref.intended_concept = str(p["new_intended_concept"])
                        if "quoted_text" in p:
                            ref.quoted_text = str(p["quoted_text"])

        elif kind == "remove_ref":
            owner = nmap.get(op.target_id)
            if owner is not None:
                match_site = str(p.get("from_site", ""))
                owner.refs = [r for r in owner.refs if r.from_site != match_site]

        elif kind == "add_rule":
            rule = p["rule"] if isinstance(p.get("rule"), RuleCard) else RuleCard(**p)
            post.rules.append(rule)

        elif kind == "deactivate_rule":
            r = rmap.get(op.target_id)
            if r is None or not r.active:
                edit_findings.append(
                    _mk_finding(
                        kind=FaultKind.DANGLING_REF,
                        site=op.site,
                        provenance=ProvenanceTier.MECHANICAL_CHECK,
                        strength=FaultStrength.STRONG,
                        rule_applied="spec/07:rule_target_exists",
                        proposed_excerpt=f"deactivate_rule {op.target_id}",
                        official_target=f"rule {op.target_id} (absent)",
                        what_changed="Rule to deactivate does not exist.",
                        plain_explanation=f"Amendment {op.site} deactivates unknown or inactive rule {op.target_id}.",
                        how_to_challenge=f"Check active rule IDs before applying {op.site}.",
                    )
                )
            else:
                r.active = False

        else:
            raise ValueError(f"Unsupported AmendmentOp.op: {kind!r}")

    post_report = lint_corpus(post, current_epoch=current_epoch, second_reading_confirm=second_reading_confirm)
    all_findings = edit_findings + post_report.findings
    return LintReport(
        target=f"{corpus.name}:post_amendment",
        findings=all_findings,
        meta={
            "ops_applied": len(list(ops)) if isinstance(ops, (list, tuple)) else None,
            "edit_findings": len(edit_findings),
            "corpus_findings": len(post_report.findings),
            "post_active_nodes": sum(1 for n in post.nodes if n.active),
            "post_active_rules": sum(1 for r in post.rules if r.active),
        },
    )


# ---------------------------------------------------------------------------
# LKB / Lean Export 3.1.0 Declaration-Closure Structural Linter
# ---------------------------------------------------------------------------


def lint_lkb_records(records: list[dict[str, Any]]) -> LintReport:
    """Pre-check Lean 4 export 3.1.0 NDJSON records for duplicate decls and dangling constant refs."""
    findings: list[LintFinding] = []
    name_table: dict[int, str] = {}
    decl_names: dict[str, int] = {}
    expr_const_refs: list[tuple[int, int]] = []

    for idx, rec in enumerate(records):
        if "in" in rec and isinstance(rec["in"], dict):
            nid = int(rec["in"].get("id", -1))
            if "str" in rec["in"]:
                pre = name_table.get(int(rec["in"]["str"].get("pre", 0)), "")
                seg = str(rec["in"]["str"].get("str", ""))
                name_table[nid] = f"{pre}.{seg}" if pre else seg
            elif "num" in rec["in"]:
                pre = name_table.get(int(rec["in"]["num"].get("pre", 0)), "")
                seg = str(rec["in"]["num"].get("num", ""))
                name_table[nid] = f"{pre}.{seg}" if pre else seg
        if "expr" in rec and isinstance(rec["expr"], dict):
            e = rec["expr"]
            if "const" in e and isinstance(e["const"], dict):
                expr_const_refs.append((idx, int(e["const"].get("name", -1))))
        for dk in ("axiom", "def", "thm", "opaque", "quot", "inductive", "ctor", "rec"):
            if dk in rec and isinstance(rec[dk], dict):
                nm_id = rec[dk].get("name")
                nm = name_table.get(int(nm_id), f"name#{nm_id}") if isinstance(nm_id, int) else str(nm_id)
                if nm in decl_names:
                    findings.append(
                        _mk_finding(
                            kind=FaultKind.DUPLICATE_DESIGNATION,
                            site=f"record {idx} decl {nm}",
                            provenance=ProvenanceTier.MECHANICAL_CHECK,
                            strength=FaultStrength.STRONG,
                            rule_applied="spec/07:unique_export_decl_name",
                            proposed_excerpt=f"{dk} {nm} at record {idx}",
                            official_target=f"prior declaration of {nm} at record {decl_names[nm]}",
                            what_changed=f"Duplicate declaration name {nm!r} in export closure.",
                            plain_explanation=f"Declaration {nm!r} appears at both record {decl_names[nm]} and record {idx}.",
                            how_to_challenge="Remove or rename the duplicate declaration before packing LKB v2.",
                        )
                    )
                else:
                    decl_names[nm] = idx

    for idx, nm_id in expr_const_refs:
        if nm_id not in name_table and nm_id > 0:
            findings.append(
                _mk_finding(
                    kind=FaultKind.DANGLING_REF,
                    site=f"record {idx} expr.const",
                    provenance=ProvenanceTier.MECHANICAL_CHECK,
                    strength=FaultStrength.STRONG,
                    rule_applied="spec/07:export_const_name_defined",
                    proposed_excerpt=f"const name_id={nm_id}",
                    official_target=f"name table ({len(name_table)} names)",
                    what_changed=f"Expression references undefined name ID {nm_id}.",
                    plain_explanation=f"Record {idx} references constant name ID {nm_id}, which was never declared in the export name table.",
                    how_to_challenge="Ensure the name record is emitted before any expr.const referencing it.",
                )
            )

    return LintReport(target="lkb_export_3_1_0", findings=findings, meta={"records": len(records), "decls": len(decl_names)})


# ---------------------------------------------------------------------------
# Built-In Walkthrough Fixtures (H.R. 930 & Qwencoin Protocol Amendment)
# ---------------------------------------------------------------------------


def build_hr930_fixture() -> tuple[Corpus, list[AmendmentOp], list[AmendmentOp]]:
    """Lexifina's H.R. 930 Stop the Wait Act walkthrough: Original (findings) -> Revised ([])."""
    base = Corpus(
        name="hr930_stop_the_wait",
        nodes=[
            CorpusNode(
                id="ssa_223_a_2",
                title="SSA §223(a)(2)",
                level="subsection",
                child_level="subparagraph",
                concept="entitlement_start_month",
                text="Subject to subparagraph (A) or (B) of such sentence.",
                refs=[
                    CrossRef(
                        from_site="§223(a)(2) last sentence",
                        quoted_text="subparagraph (A) or (B) of such sentence",
                        target_id="ssa_223_a_2_A",
                        intended_concept="first_month_wait",
                    )
                ],
            ),
            CorpusNode(
                id="ssa_223_a_2_A",
                title="SSA §223(a)(2)(A)",
                parent_id="ssa_223_a_2",
                designation=1,
                level="subparagraph",
                concept="first_month_wait",
                text="First month of waiting period.",
            ),
            CorpusNode(
                id="ssa_223_a_2_B",
                title="SSA §223(a)(2)(B)",
                parent_id="ssa_223_a_2",
                designation=2,
                level="subparagraph",
                concept="second_month_wait",
                text="Alternative waiting period month.",
            ),
            CorpusNode(
                id="ssa_223_c_1_C_after",
                title="SSA §223(c)(1) matter following (C)",
                parent_id="ssa_223_c_1",
                designation=3,
                level="subparagraph",
                concept="blind_recent_work_exemption",
                text="Subparagraph (B) shall not apply to an individual who is blind.",
            ),
            CorpusNode(
                id="ssa_223_c_2",
                title="SSA §223(c)(2)",
                parent_id="ssa_223_c",
                designation=2,
                level="paragraph",
                concept="waiting_period",
                text="The term 'waiting period' means five consecutive calendar months.",
            ),
            CorpusNode(
                id="rra_3_f_2",
                title="RRA §3(f)(2) (45 U.S.C. 231b(f)(2))",
                level="section",
                concept="railroad_retirement_allowance",
                text="Allowance computed by reference to section 223(c)(2) of the Social Security Act.",
                refs=[
                    CrossRef(
                        from_site="RRA §3(f)(2) citing section 223(c)(2)",
                        quoted_text="section 223(c)(2)",
                        target_id="ssa_223_c_2",
                        intended_concept="waiting_period",
                    )
                ],
            ),
            CorpusNode(
                id="ssa_1811",
                title="SSA §1811",
                level="section",
                child_level=None,  # single sentence, no paragraphs!
                concept="medicare_eligibility_single_sentence",
                text="The insurance program provides basic protection for (1) individuals age 65, (2) disabled individuals, and (3) ESRD individuals.",
            ),
            CorpusNode(
                id="ssa_1837",
                title="SSA §1837",
                level="section",
                child_level="subsection",
                concept="medicare_enrollment",
                text="Enrollment periods.",
            ),
            CorpusNode(
                id="ssa_1837_o",
                title="SSA §1837(o)",
                parent_id="ssa_1837",
                designation=15,
                level="subsection",
                concept="existing_subsection_o",
                text="Existing special enrollment period (o).",
            ),
        ],
    )

    original_ops = [
        AmendmentOp("delete_node", "§2(a)(1)(B)", "ssa_223_a_2_A"),
        AmendmentOp("delete_node", "§2(a)(1)(B)", "ssa_223_a_2_B"),
        AmendmentOp("delete_node", "§2(a)(2)(E)", "ssa_223_c_1_C_after"),
        AmendmentOp(
            "modify_text",
            "§2(a)(2)(F)",
            "ssa_223_c_1_C_after",
            {"find": "Subparagraph (B)", "replace": "Paragraph (2)"},
        ),
        AmendmentOp("retarget_concept", "§2(d)", "ssa_223_c_2", {"concept": "recent_work_test"}),
        AmendmentOp(
            "add_node",
            "§3(a)(2)(A)",
            "",
            {
                "id": "ssa_1811_4",
                "parent_id": "ssa_1811",
                "designation": 4,
                "level": "paragraph",
                "concept": "eligible_individuals",
                "text": "Section 226 the Social Security Act adds (4) eligible individuals.",
                "require_word": "Section 226 of the Social Security Act",
            },
        ),
        AmendmentOp(
            "add_node",
            "§3(b)",
            "",
            {
                "id": "ssa_1837_o_dup",
                "parent_id": "ssa_1837",
                "designation": 15,
                "level": "subsection",
                "concept": "new_enrollment_period",
                "text": "(o) Special enrollment period for Stop the Wait Act.",
            },
        ),
        AmendmentOp(
            "add_rule",
            "§2(b)(3)",
            "",
            {
                "rule": RuleCard(
                    rule_id="hr930_2b3_phaseout",
                    kind=RuleKind.DUTY,
                    scope="ssa_223",
                    source_quote="Applications filed in calendar year 2029 have a 1-month waiting period.",
                    subject="wait_months",
                    modality="must",
                    value=1,
                    unit="months",
                    effective_from=2029,
                    effective_until=2029,
                    confirmed_second_reading=True,
                )
            },
        ),
        AmendmentOp(
            "add_rule",
            "§2(c)",
            "",
            {
                "rule": RuleCard(
                    rule_id="hr930_2c_repeal",
                    kind=RuleKind.DUTY,
                    scope="ssa_223",
                    source_quote="Effective January 1, 2029, the waiting period is repealed (0 months).",
                    subject="wait_months",
                    modality="must",
                    value=0,
                    unit="months",
                    effective_from=2029,
                    effective_until=2099,
                    confirmed_second_reading=True,
                )
            },
        ),
    ]

    revised_ops = [
        AmendmentOp("remove_ref", "§2(a)(1)(B)_fix", "ssa_223_a_2", {"from_site": "§223(a)(2) last sentence"}),
        AmendmentOp("delete_node", "§2(a)(1)(B)", "ssa_223_a_2_A"),
        AmendmentOp("delete_node", "§2(a)(1)(B)", "ssa_223_a_2_B"),
        AmendmentOp(
            "modify_text",
            "§2(a)(2)(F)_fix",
            "ssa_223_c_1_C_after",
            {"find": "Subparagraph (B)", "replace": "Paragraph (2)"},
        ),
        AmendmentOp("retarget_concept", "§2(d)", "ssa_223_c_2", {"concept": "recent_work_test"}),
        AmendmentOp(
            "update_ref",
            "§2(d)_rra_fix",
            "rra_3_f_2",
            {
                "from_site": "RRA §3(f)(2) citing section 223(c)(2)",
                "new_target_id": "ssa_223_c_2",
                "new_intended_concept": "recent_work_test",
                "quoted_text": "section 223(c)(2) as in effect before January 1, 2030",
            },
        ),
        AmendmentOp(
            "modify_text",
            "§3(a)(2)_fix",
            "ssa_1811",
            {"find": "and (3) ESRD individuals.", "replace": "(3) ESRD individuals, and (4) eligible individuals."},
        ),
        AmendmentOp(
            "add_node",
            "§3(b)_fix",
            "",
            {
                "id": "ssa_1837_p",
                "parent_id": "ssa_1837",
                "designation": 16,
                "level": "subsection",
                "concept": "new_enrollment_period",
                "text": "(p) Special enrollment period under Section 226 of the Social Security Act.",
            },
        ),
        AmendmentOp(
            "add_rule",
            "§2(b)(3)",
            "",
            {
                "rule": RuleCard(
                    rule_id="hr930_2b3_phaseout",
                    kind=RuleKind.DUTY,
                    scope="ssa_223",
                    source_quote="Applications filed in calendar year 2029 have a 1-month waiting period.",
                    subject="wait_months",
                    modality="must",
                    value=1,
                    unit="months",
                    effective_from=2029,
                    effective_until=2029,
                    confirmed_second_reading=True,
                )
            },
        ),
        AmendmentOp(
            "add_rule",
            "§2(c)_fix",
            "",
            {
                "rule": RuleCard(
                    rule_id="hr930_2c_repeal",
                    kind=RuleKind.DUTY,
                    scope="ssa_223",
                    source_quote="Effective January 1, 2030, the waiting period is repealed (0 months).",
                    subject="wait_months",
                    modality="must",
                    value=0,
                    unit="months",
                    effective_from=2030,
                    effective_until=2099,
                    confirmed_second_reading=True,
                )
            },
        ),
    ]
    return base, original_ops, revised_ops


def build_qwencoin_amendment_fixture() -> tuple[Corpus, list[AmendmentOp], list[AmendmentOp]]:
    """Qwencoin protocol amendment fixture: Broken seed/rail/fee migration -> Fixed ([])."""
    base = Corpus(
        name="qwencoin_protocol",
        nodes=[
            CorpusNode(id="spec_rails", title="Nontraditional Rails Registry", level="section", child_level="subsection", concept="rail_registry"),
            CorpusNode(id="rail_1", title="DustWarrant", parent_id="spec_rails", designation=1, level="subsection", concept="dust_warrant"),
            CorpusNode(id="rail_2", title="BreachWarrant", parent_id="spec_rails", designation=2, level="subsection", concept="breach_warrant"),
            CorpusNode(id="seed_public_clearnet", title="SEEDS", level="section", concept="clearnet_seed_v1", text="157.157.221.29:56877"),
            CorpusNode(
                id="gate_position",
                title="leanify/rails/gates.py",
                level="section",
                concept="position_transport_gate",
                refs=[
                    CrossRef(
                        from_site="leanify/rails/gates.py -> CLEARNET_SEED_ADDR",
                        quoted_text="CLEARNET_SEED_ADDR",
                        target_id="seed_public_clearnet",
                        intended_concept="clearnet_seed_v1",
                    )
                ],
            ),
        ],
        rules=[
            RuleCard(
                rule_id="fee_rate_v1",
                kind=RuleKind.DUTY,
                scope="rails/tools",
                source_quote="FEE_RATE = 2 sat/vB",
                subject="fee_sat_vb",
                modality="must",
                value=2,
                unit="sat/vB",
                effective_from=1,
                effective_until=999999,
            )
        ],
    )

    broken_ops = [
        AmendmentOp("retarget_concept", "SEEDS_migration", "seed_public_clearnet", {"concept": "clearnet_seed_v2"}),
        AmendmentOp(
            "add_node",
            "registry_add_rail4",
            "",
            {"id": "rail_4", "parent_id": "spec_rails", "designation": 4, "level": "subsection", "concept": "warrant_swap"},
        ),
        AmendmentOp(
            "add_rule",
            "fee_rate_v2",
            "",
            {
                "rule": RuleCard(
                    rule_id="fee_rate_v2",
                    kind=RuleKind.DUTY,
                    scope="rails/tools",
                    source_quote="FEE_RATE = 5 sat/vB",
                    subject="fee_sat_vb",
                    modality="must",
                    value=5,
                    unit="sat/vB",
                    effective_from=500,
                    effective_until=1000,
                )
            },
        ),
        AmendmentOp(
            "add_rule",
            "expired_cutover",
            "",
            {
                "rule": RuleCard(
                    rule_id="expired_cutover",
                    kind=RuleKind.DUTY,
                    scope="rails/tools",
                    source_quote="Cutover must complete by block 50.",
                    subject="cutover_height",
                    modality="must",
                    value=50,
                    unit="blocks",
                    effective_from=10,
                    effective_until=50,
                )
            },
        ),
    ]

    fixed_ops = [
        AmendmentOp("retarget_concept", "SEEDS_migration", "seed_public_clearnet", {"concept": "clearnet_seed_v2"}),
        AmendmentOp(
            "update_ref",
            "gates_seed_update",
            "gate_position",
            {
                "from_site": "leanify/rails/gates.py -> CLEARNET_SEED_ADDR",
                "new_target_id": "seed_public_clearnet",
                "new_intended_concept": "clearnet_seed_v2",
            },
        ),
        AmendmentOp(
            "add_node",
            "registry_add_rail3",
            "",
            {"id": "rail_3", "parent_id": "spec_rails", "designation": 3, "level": "subsection", "concept": "engram_seal"},
        ),
        AmendmentOp(
            "add_node",
            "registry_add_rail4",
            "",
            {"id": "rail_4", "parent_id": "spec_rails", "designation": 4, "level": "subsection", "concept": "warrant_swap"},
        ),
        AmendmentOp("deactivate_rule", "retire_fee_v1", "fee_rate_v1"),
        AmendmentOp(
            "add_rule",
            "fee_rate_v2",
            "",
            {
                "rule": RuleCard(
                    rule_id="fee_rate_v2",
                    kind=RuleKind.DUTY,
                    scope="rails/tools",
                    source_quote="FEE_RATE = 5 sat/vB",
                    subject="fee_sat_vb",
                    modality="must",
                    value=5,
                    unit="sat/vB",
                    effective_from=500,
                    effective_until=999999,
                )
            },
        ),
    ]
    return base, broken_ops, fixed_ops


def verify_lean_lint_module(lean_file: Path | None = None, *, timeout: float = 60.0) -> dict[str, Any]:
    """Run the pinned Lean 4 kernel on `AmendmentLint.lean` if `lean` is installed on PATH."""
    target = lean_file or LEAN_LINT_FILE
    lean_bin = shutil.which("lean") or str(Path.home() / ".elan" / "bin" / "lean")
    if not Path(lean_bin).is_file():
        return {"available": False, "ok": False, "reason": "lean binary not found", "file": str(target)}
    proc = subprocess.run([lean_bin, str(target)], capture_output=True, text=True, timeout=timeout)
    return {
        "available": True,
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "file": str(target),
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
        "provenance": ProvenanceTier.PROVED_IN_LEAN if proc.returncode == 0 else ProvenanceTier.MECHANICAL_CHECK,
    }
