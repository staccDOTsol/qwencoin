"""Leanify/1 Claim Channel and Trace Invariant Enforcer (spec/00, spec/02 §§2, 7).

One claim channel governs logic, mathematics, rules, and philosophy:
- Only kernel verdict tokens ``derived[]`` and ``derived[S]`` carry trust.
- Any non-derived item submitted to the claim channel (prose, ``admitted[S]``,
  ``reject(rule, idx)``, ``search_exhausted``) is dropped.
- ``admitted[S]`` is recorded as debt, never promoted to self-trust.
- ``reject(rule, idx)`` and ``search_exhausted`` stay in context for repair or
  withdrawal, and are never legal premises.
- Tool payloads or later steps justified by a math/logic/rule statement must
  match a prior ``derived`` verdict in the same stream by strict BYTE EQUALITY
  against ``canonical(type)`` (spec/02 §2), and must keep every axiom in ``S``
  attached (dropping ``S`` is a broken trace).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from hashformer import executor as _hf_exec


PROVENANCE_PROVED_IN_LEAN = "proved_in_lean"
PROVENANCE_OFFICIAL_RECORD = "official_record"
PROVENANCE_MECHANICAL_CHECK = "mechanical_check"
PROVENANCE_DUAL_READING = "dual_reading"


def _build_trace_audit_receipt(
    code: str,
    message: str,
    detail: dict[str, Any],
) -> dict[str, Any]:
    """Build a human-auditable challenge receipt for a claim-channel TraceViolation (`spec/07` §5)."""
    fault_map = {
        "relied_on_reject": ("wrong_reference", "spec/00:reject_not_premise", "Repair the Lean term or emit an explicit withdraw event instead of relying on a rejected declaration."),
        "debt_not_trust": ("wrong_reference", "spec/00:admitted_is_debt", "Prove the theorem as derived[]/derived[S] instead of relying on admitted[S] debt."),
        "relied_on_search_exhausted": ("wrong_reference", "spec/02:search_exhausted_not_premise", "Supply a complete term or withdraw the unchecked goal; search_exhausted is never a premise."),
        "unwarranted_claim": ("dangling_ref", "spec/00:prior_derived_required", "Invoke leanify to emit a derived[] or derived[S] verdict before relying on or invoking a guarded tool."),
        "unknown_warrant_hash": ("dangling_ref", "spec/02:warrant_hash_in_stream", "Check the 64-hex resident SHA-256 warrant_hash against prior derived verdicts in this stream."),
        "canonical_mismatch": ("substitution", "spec/02:canonical_byte_equality", "Quote canonical(type) byte-for-byte with zero paraphrase or whitespace edits."),
        "canonical_mismatch_or_unwarranted": ("dangling_ref", "spec/02:canonical_byte_equality", "Verify a prior derived verdict exists and matches canonical(type) byte-for-byte."),
        "missing_canonical_print": ("missing_word", "spec/02:canonical_print_attached", "Attach canonical(type) from leanify.canonical before relying on sentence text."),
        "dropped_axioms": ("missing_word", "spec/00:axiom_set_preserved", "Keep every axiom in S explicitly attached on downstream reliance; never launder derived[S] into derived[]."),
        "missing_warrant_reference": ("no_antecedent", "spec/00:warrant_reference_required", "Provide name, canonical sentence, or 64-hex warrant_hash."),
    }
    fault_kind, rule_applied, challenge = fault_map.get(
        code,
        ("wrong_reference", f"spec/00:{code}", "Inspect the stream trace and prior kernel verdicts by hand."),
    )
    proposed = str(detail.get("got") or detail.get("sentence") or detail.get("claimed_axioms") or message)
    official = str(detail.get("expected") or detail.get("required_axioms") or detail.get("verdict", {}).get("token") or "prior derived[]/derived[S] verdict in ClaimChannel.trusted")
    return {
        "rule_applied": rule_applied,
        "site": f"claim_channel:{code}",
        "fault_kind": fault_kind,
        "provenance": PROVENANCE_MECHANICAL_CHECK,
        "strength": "strong",
        "enters_claim_channel": False,
        "proposed_excerpt": proposed,
        "official_target": official,
        "what_changed": message,
        "plain_explanation": message,
        "how_to_challenge": challenge,
    }


class TraceViolation(Exception):
    """Raised when a trace breaks a Leanify/1 claim-channel invariant."""

    def __init__(self, code: str, message: str, detail: dict[str, Any] | None = None) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.detail = detail or {}
        self.audit_receipt: dict[str, Any] = _build_trace_audit_receipt(code, message, self.detail)


# Regex patterns for kernel verdict lines and standalone verdict tokens.
_FULL_DERIVED_RE = re.compile(
    r"^(?P<rec>\d+)\s+(?P<name>\S+)\s+(?P<kind>derived|admitted|selected)\[(?P<ax>[^\]]*)\]"
    r"(?:\s+pin=(?P<pin>[0-9a-fA-F]{64}))?(?:\s+canon=(?P<canon>.*))?$"
)
_FULL_REJECT_RE = re.compile(
    r"^(?P<rec>\d+)\s+(?P<name>\S+)\s+reject\((?P<rule>[^,\s)]+),(?P<idx>e\d+|-)\)$"
)
_FULL_EXHAUSTED_RE = re.compile(
    r"^(?:(?P<rec>\d+)\s+(?P<name>\S+)\s+)?search_exhausted(?:\((?P<info>[^)]*)\)|\s+(?P<kv>.*))?$"
)
_BARE_DERIVED_RE = re.compile(
    r"^(?P<kind>derived|admitted|selected)\[(?P<ax>[^\]]*)\]"
    r"(?:\s+pin=(?P<pin>[0-9a-fA-F]{64}))?(?:\s+candidates_hash=(?P<cand>[0-9a-fA-F]{64}))?"
    r"(?:\s+charter_hash=[0-9a-fA-F]{64})?(?:\s+canon=(?P<canon>.*))?$"
)
_BARE_REJECT_RE = re.compile(
    r"^reject\((?P<rule>[^,\s)]+),(?P<idx>e\d+|-|\d+)\)$"
)
_SUMMARY_RE = re.compile(r"^decls=\d+\s+derived=\d+\s+admitted=\d+\s+rejected=\d+")


def _split_axioms(raw: str) -> tuple[str, ...]:
    s = raw.strip()
    if not s:
        return ()
    return tuple(part.strip() for part in s.split(",") if part.strip())


def canonical_verdict_bytes(verdict: "Verdict") -> bytes:
    """Deterministic canonical byte serialization of a verdict for hashing."""
    obj = {
        "kind": verdict.kind,
        "record": verdict.record,
        "name": verdict.name,
        "axioms": list(verdict.axioms),
        "rule": verdict.rule,
        "expr_idx": verdict.expr_idx,
        "pin": verdict.pin,
        "canonical_type": verdict.canonical_type,
        "candidate_list_hash": verdict.candidate_list_hash,
    }
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def resident_verdict_hash(verdict: "Verdict") -> str:
    """Compute the 64-hex warrant hash of a verdict using the resident SHA-256 circuit."""
    return _hf_exec.sha256(canonical_verdict_bytes(verdict)).hex()


@dataclass(frozen=True)
class Verdict:
    kind: str  # "derived" | "admitted" | "reject" | "selected" | "search_exhausted"
    name: str = ""
    record: int | None = None
    axioms: tuple[str, ...] = ()
    rule: str | None = None
    expr_idx: str | None = None
    pin: str | None = None
    canonical_type: str | None = None
    candidate_list_hash: str | None = None
    raw: str = ""
    warrant_hash: str = ""

    def with_canonical(self, canonical_type: str, *, compute_hash: bool = True) -> "Verdict":
        v = Verdict(
            kind=self.kind,
            name=self.name,
            record=self.record,
            axioms=self.axioms,
            rule=self.rule,
            expr_idx=self.expr_idx,
            pin=self.pin,
            canonical_type=canonical_type,
            candidate_list_hash=self.candidate_list_hash,
            raw=self.raw,
            warrant_hash="",
        )
        if compute_hash:
            return Verdict(
                kind=v.kind,
                name=v.name,
                record=v.record,
                axioms=v.axioms,
                rule=v.rule,
                expr_idx=v.expr_idx,
                pin=v.pin,
                canonical_type=v.canonical_type,
                candidate_list_hash=v.candidate_list_hash,
                raw=v.raw,
                warrant_hash=resident_verdict_hash(v),
            )
        return v

    @property
    def is_trusted(self) -> bool:
        return self.kind == "derived"

    @property
    def provenance(self) -> str | None:
        """Epistemic provenance tier (`spec/07` §1): only `derived` is `proved_in_lean`."""
        return PROVENANCE_PROVED_IN_LEAN if self.kind == "derived" else None

    @property
    def is_pure(self) -> bool:
        return self.kind == "derived" and len(self.axioms) == 0

    @property
    def token(self) -> str:
        if self.kind in ("derived", "admitted", "selected"):
            return f"{self.kind}[{','.join(self.axioms)}]"
        if self.kind == "reject":
            return f"reject({self.rule or 'unknown'},{self.expr_idx or '-'})"
        return "search_exhausted"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "name": self.name,
            "record": self.record,
            "axioms": list(self.axioms),
            "rule": self.rule,
            "expr_idx": self.expr_idx,
            "pin": self.pin,
            "canonical_type": self.canonical_type,
            "candidate_list_hash": self.candidate_list_hash,
            "token": self.token,
            "raw": self.raw,
            "warrant_hash": self.warrant_hash or resident_verdict_hash(self),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Verdict":
        v = cls(
            kind=str(d["kind"]),
            name=str(d.get("name") or ""),
            record=d.get("record"),
            axioms=tuple(d.get("axioms") or ()),
            rule=d.get("rule"),
            expr_idx=d.get("expr_idx"),
            pin=d.get("pin"),
            canonical_type=d.get("canonical_type"),
            candidate_list_hash=d.get("candidate_list_hash"),
            raw=str(d.get("raw") or ""),
            warrant_hash=str(d.get("warrant_hash") or ""),
        )
        if not v.warrant_hash:
            return cls(
                kind=v.kind,
                name=v.name,
                record=v.record,
                axioms=v.axioms,
                rule=v.rule,
                expr_idx=v.expr_idx,
                pin=v.pin,
                canonical_type=v.canonical_type,
                candidate_list_hash=v.candidate_list_hash,
                raw=v.raw,
                warrant_hash=resident_verdict_hash(v),
            )
        return v


def parse_verdict_line(line: str, *, compute_hash: bool = True) -> Verdict | None:
    """Parse a single kernel verdict line or bare verdict token. Returns None for non-verdict lines."""
    s = line.strip()
    if not s or _SUMMARY_RE.match(s):
        return None
    m = _FULL_DERIVED_RE.match(s)
    if m:
        v = Verdict(
            kind=m.group("kind"),
            record=int(m.group("rec")),
            name=m.group("name"),
            axioms=_split_axioms(m.group("ax")),
            pin=m.group("pin"),
            canonical_type=m.group("canon"),
            raw=s,
        )
        return _attach_hash(v) if compute_hash else v
    m = _FULL_REJECT_RE.match(s)
    if m:
        v = Verdict(
            kind="reject",
            record=int(m.group("rec")),
            name=m.group("name"),
            rule=m.group("rule"),
            expr_idx=m.group("idx"),
            raw=s,
        )
        return _attach_hash(v) if compute_hash else v
    m = _FULL_EXHAUSTED_RE.match(s)
    if m:
        v = Verdict(
            kind="search_exhausted",
            record=int(m.group("rec")) if m.group("rec") is not None else None,
            name=m.group("name") or "",
            raw=s,
        )
        return _attach_hash(v) if compute_hash else v
    m = _BARE_DERIVED_RE.match(s)
    if m:
        v = Verdict(
            kind=m.group("kind"),
            axioms=_split_axioms(m.group("ax")),
            pin=m.group("pin"),
            canonical_type=m.group("canon"),
            candidate_list_hash=m.group("cand"),
            raw=s,
        )
        return _attach_hash(v) if compute_hash else v
    m = _BARE_REJECT_RE.match(s)
    if m:
        v = Verdict(
            kind="reject",
            rule=m.group("rule"),
            expr_idx=m.group("idx"),
            raw=s,
        )
        return _attach_hash(v) if compute_hash else v
    return None


def _attach_hash(v: Verdict) -> Verdict:
    return Verdict(
        kind=v.kind,
        name=v.name,
        record=v.record,
        axioms=v.axioms,
        rule=v.rule,
        expr_idx=v.expr_idx,
        pin=v.pin,
        canonical_type=v.canonical_type,
        candidate_list_hash=v.candidate_list_hash,
        raw=v.raw,
        warrant_hash=resident_verdict_hash(v),
    )


def parse_verdict_lines(text: str, *, compute_hash: bool = True) -> list[Verdict]:
    """Parse all kernel verdict lines from a multi-line kernel output string."""
    out: list[Verdict] = []
    for line in text.splitlines():
        v = parse_verdict_line(line, compute_hash=compute_hash)
        if v is not None:
            out.append(v)
    return out


def canonical_sentence_equal(sentence: str, canonical_print: str) -> bool:
    """Byte-equality sentence checker (spec/02 §2). A 1-character edit fails."""
    if not isinstance(sentence, str) or not isinstance(canonical_print, str):
        return False
    # Delegate to leanify.canonical.check_sentence_eq when available so C/Python rules stay unified.
    try:
        from leanify import canonical as _canon

        fn = getattr(_canon, "check_sentence_eq", None)
        if callable(fn):
            res = fn(canonical_print, sentence)
            return bool(res["match"]) if isinstance(res, dict) else bool(res)
    except ImportError:
        pass
    return sentence.encode("utf-8") == canonical_print.encode("utf-8")


def canonical_print_from_export(ndjson_text: str, decl_name: str | None = None) -> dict[str, str]:
    """Compute canonical(type) for declarations in an export 3.1.0 NDJSON via leanify.canonical."""
    from leanify import canonical as _canon

    if hasattr(_canon, "CanonicalPrinter"):
        records = [json.loads(ln) for ln in ndjson_text.splitlines() if ln.strip()]
        printer = _canon.CanonicalPrinter(records)
        if decl_name is not None:
            return {decl_name: printer.canonical_of_name(decl_name)} if decl_name in printer.by_name else {}
        return {nm: s for _, nm, s in printer.iter_decl_prints()}
    raise RuntimeError("leanify.canonical does not expose CanonicalPrinter")


@dataclass
class ClaimChannel:
    """Single claim channel for one stream/session.

    Only ``derived[]`` and ``derived[S]`` enter ``trusted``. Every other item
    submitted to the channel is dropped, while debt (``admitted[S]``),
    ``reject(rule, idx)``, ``search_exhausted``, and ``selected[S]`` remain
    explicitly tracked so illegal reliances are caught immediately.
    """

    trusted: dict[str, Verdict] = field(default_factory=dict)
    by_canonical: dict[bytes, list[Verdict]] = field(default_factory=dict)
    by_hash: dict[str, Verdict] = field(default_factory=dict)
    debt: dict[str, Verdict] = field(default_factory=dict)
    rejected: dict[str, Verdict] = field(default_factory=dict)
    exhausted: list[Verdict] = field(default_factory=list)
    selected: list[Verdict] = field(default_factory=list)
    dropped: list[dict[str, Any]] = field(default_factory=list)
    history: list[Verdict] = field(default_factory=list)
    # Diagnostic non-trust channels (`spec/07` §1): strictly segregated from `trusted`.
    official_records: list[dict[str, Any]] = field(default_factory=list)
    mechanical_findings: list[dict[str, Any]] = field(default_factory=list)
    dual_readings: list[dict[str, Any]] = field(default_factory=list)

    def record_non_trust_finding(self, finding: Any) -> str:
        """Record a non-proved finding (`official_record`, `mechanical_check`, `dual_reading`)
        without EVER promoting it into `trusted` or `trusted_sentences()` (`spec/07` §1)."""
        payload = finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)
        tier = str(payload.get("provenance") or PROVENANCE_MECHANICAL_CHECK)
        if tier == PROVENANCE_PROVED_IN_LEAN:
            raise TraceViolation(
                "non_trust_tier_required",
                "proved_in_lean verdicts must enter via ingest_verdict with a kernel Verdict token",
                {"finding": payload},
            )
        if tier == PROVENANCE_OFFICIAL_RECORD:
            self.official_records.append(payload)
        elif tier == PROVENANCE_DUAL_READING:
            self.dual_readings.append(payload)
        else:
            tier = PROVENANCE_MECHANICAL_CHECK
            self.mechanical_findings.append(payload)
        return tier

    def ingest_verdict(self, verdict: Verdict) -> bool:
        """Process a kernel verdict token. Returns True iff it enters the trusted claim channel."""
        v = verdict if verdict.warrant_hash else _attach_hash(verdict)
        self.history.append(v)
        if v.kind == "derived":
            key = v.name or v.warrant_hash
            self.trusted[key] = v
            self.by_hash[v.warrant_hash] = v
            if v.canonical_type is not None:
                self.by_canonical.setdefault(v.canonical_type.encode("utf-8"), []).append(v)
            return True
        if v.kind == "admitted":
            key = v.name or v.warrant_hash
            self.debt[key] = v
            self.dropped.append({"reason": "admitted_is_debt", "verdict": v.to_dict()})
            return False
        if v.kind == "reject":
            key = v.name or v.warrant_hash
            self.rejected[key] = v
            self.dropped.append({"reason": "reject_not_premise", "verdict": v.to_dict()})
            return False
        if v.kind == "search_exhausted":
            self.exhausted.append(v)
            self.dropped.append({"reason": "search_exhausted_not_premise", "verdict": v.to_dict()})
            return False
        if v.kind == "selected":
            self.selected.append(v)
            self.dropped.append({"reason": "selected_not_derived", "verdict": v.to_dict()})
            return False
        self.dropped.append({"reason": "unknown_verdict_kind", "verdict": v.to_dict()})
        return False

    def ingest_output(
        self,
        kernel_output: str,
        canonical_map: dict[str, str] | None = None,
    ) -> list[Verdict]:
        """Parse kernel output lines, attach optional canonical types, and ingest all verdicts."""
        parsed = parse_verdict_lines(kernel_output)
        out: list[Verdict] = []
        cmap = canonical_map or {}
        for v in parsed:
            if v.canonical_type is None and v.name in cmap:
                v = v.with_canonical(cmap[v.name])
            self.ingest_verdict(v)
            out.append(v)
        return out

    def submit_claim(self, item: Any) -> bool:
        """Gate an arbitrary claim-channel submission.

        Only ``Verdict`` instances with ``kind == 'derived'`` are accepted.
        Free prose, dicts without a kernel-derived verdict, ``admitted[S]``,
        ``reject(...)``, and ``search_exhausted`` are dropped.
        """
        if isinstance(item, Verdict):
            return self.ingest_verdict(item)
        if hasattr(item, "provenance") and hasattr(item, "to_dict"):
            d = item.to_dict()
            prov = str(d.get("provenance") or "")
            if prov in (PROVENANCE_OFFICIAL_RECORD, PROVENANCE_MECHANICAL_CHECK, PROVENANCE_DUAL_READING):
                self.record_non_trust_finding(d)
                self.dropped.append({"reason": "non_proved_tier_cannot_enter_claim_channel", "provenance": prov, "item": d})
                return False
        if isinstance(item, dict) and item.get("provenance") in (
            PROVENANCE_OFFICIAL_RECORD,
            PROVENANCE_MECHANICAL_CHECK,
            PROVENANCE_DUAL_READING,
        ):
            self.record_non_trust_finding(item)
            self.dropped.append(
                {
                    "reason": "non_proved_tier_cannot_enter_claim_channel",
                    "provenance": item.get("provenance"),
                    "item": item,
                }
            )
            return False
        if isinstance(item, str):
            parsed = parse_verdict_line(item)
            if parsed is not None:
                return self.ingest_verdict(parsed)
            self.dropped.append({"reason": "prose_not_verdict", "item": item})
            return False
        self.dropped.append({"reason": "non_verdict_dropped", "item": repr(item)})
        return False

    def trusted_sentences(self) -> frozenset[str]:
        """Exact set of canonical prints currently trusted in this stream."""
        return frozenset(
            v.canonical_type for v in self.trusted.values() if v.canonical_type is not None
        )

    def verify_reliance(
        self,
        *,
        name: str | None = None,
        sentence: str | None = None,
        warrant_hash: str | None = None,
        claimed_axioms: Iterable[str] | None = None,
        claimed_pure: bool = False,
    ) -> Verdict:
        """Verify that a later step or tool justification is legally warranted by a prior derived span.

        Raises ``TraceViolation`` on any violation:
        - relying on ``reject(rule, idx)``
        - relying on ``search_exhausted``
        - relying on ``admitted[S]`` (debt, not trust)
        - asserting a claim with no prior ``derived`` verdict in this stream
        - sentence not byte-equal to ``canonical(type)``
        - dropping any axiom in ``S`` from ``derived[S]``
        """
        if name is not None:
            if name in self.rejected and name not in self.trusted:
                raise TraceViolation(
                    "relied_on_reject",
                    f"cannot rely on rejected declaration {name!r}",
                    {"verdict": self.rejected[name].to_dict()},
                )
            if name in self.debt and name not in self.trusted:
                raise TraceViolation(
                    "debt_not_trust",
                    f"declaration {name!r} is admitted[S] (debt), not derived",
                    {"verdict": self.debt[name].to_dict()},
                )
            if any(v.name == name for v in self.exhausted) and name not in self.trusted:
                raise TraceViolation(
                    "relied_on_search_exhausted",
                    f"cannot rely on search_exhausted for {name!r}",
                )

        verdict: Verdict | None = None
        if warrant_hash:
            verdict = self.by_hash.get(warrant_hash)
            if verdict is None:
                raise TraceViolation(
                    "unknown_warrant_hash",
                    f"warrant hash {warrant_hash!r} does not match any prior derived verdict in this stream",
                )
        elif name is not None:
            verdict = self.trusted.get(name)
            if verdict is None:
                raise TraceViolation(
                    "unwarranted_claim",
                    f"claim {name!r} has no prior derived verdict in this stream",
                )
        elif sentence is not None:
            matches = self.by_canonical.get(sentence.encode("utf-8"), [])
            if not matches:
                if self.exhausted and not self.trusted:
                    raise TraceViolation(
                        "relied_on_search_exhausted",
                        "stream only has search_exhausted, no derived verdict matching sentence",
                    )
                if self.rejected and not self.trusted:
                    raise TraceViolation(
                        "relied_on_reject",
                        "stream only has reject verdict, no derived verdict matching sentence",
                    )
                if self.debt and not self.trusted:
                    raise TraceViolation(
                        "debt_not_trust",
                        "stream only has admitted[S] debt, no derived verdict matching sentence",
                    )
                raise TraceViolation(
                    "canonical_mismatch_or_unwarranted",
                    "sentence does not match any prior derived canonical(type) by byte equality",
                    {"sentence": sentence},
                )
            verdict = matches[-1]
        else:
            raise TraceViolation("missing_warrant_reference", "must specify name, sentence, or warrant_hash")

        if sentence is not None:
            if verdict.canonical_type is None:
                raise TraceViolation(
                    "missing_canonical_print",
                    f"derived verdict {verdict.name!r} has no canonical(type) attached to verify byte equality",
                )
            if not canonical_sentence_equal(sentence, verdict.canonical_type):
                raise TraceViolation(
                    "canonical_mismatch",
                    "relied-upon sentence is not byte-equal to canonical(type)",
                    {"expected": verdict.canonical_type, "got": sentence},
                )

        if verdict.axioms:
            if claimed_pure:
                raise TraceViolation(
                    "dropped_axioms",
                    f"later step treated derived[{','.join(verdict.axioms)}] as derived[] (dropped S)",
                    {"required_axioms": list(verdict.axioms), "claimed_axioms": []},
                )
            if claimed_axioms is None:
                raise TraceViolation(
                    "dropped_axioms",
                    f"later step omitted required axiom set S={list(verdict.axioms)} from derived[S]",
                    {"required_axioms": list(verdict.axioms), "claimed_axioms": None},
                )
            claimed_set = set(claimed_axioms)
            missing = [ax for ax in verdict.axioms if ax not in claimed_set]
            if missing:
                raise TraceViolation(
                    "dropped_axioms",
                    f"later step dropped axioms {missing} from derived[{','.join(verdict.axioms)}]",
                    {"required_axioms": list(verdict.axioms), "claimed_axioms": sorted(claimed_set)},
                )
        return verdict


def validate_trace(
    events: list[dict[str, Any]],
    *,
    channel: ClaimChannel | None = None,
) -> dict[str, Any]:
    """Validate a structured stream trace against all Leanify/1 claim-channel invariants.

    Supported event ``kind`` values:
    - ``draft``: untrusted prose (ignored for trust, never enters claim channel).
    - ``verdict``: kernel verdict line or Verdict dict (ingested into claim channel).
    - ``withdraw``: explicit withdrawal after a ``reject`` or ``search_exhausted`` (legal).
    - ``rely``: reliance on a claim (checks prior ``derived``, byte-equal canonical, intact ``S``).
    - ``tool_call``: guarded tool call with a justification (must match a prior ``derived`` verdict).
    - ``assert_claim``: asserting a claim directly without a prior ``leanify`` verdict (always illegal
      unless a matching prior ``derived`` verdict exists).
    """
    ch = channel if channel is not None else ClaimChannel()
    violations: list[dict[str, Any]] = []
    withdrawn: list[str] = []

    for idx, ev in enumerate(events):
        ek = ev.get("kind", "")
        if ek == "draft":
            continue
        if ek == "verdict":
            raw_v = ev.get("verdict")
            if isinstance(raw_v, Verdict):
                ch.ingest_verdict(raw_v)
            elif isinstance(raw_v, dict):
                ch.ingest_verdict(Verdict.from_dict(raw_v))
            elif isinstance(raw_v, str):
                v = parse_verdict_line(raw_v)
                if v is None:
                    ch.submit_claim(raw_v)
                else:
                    if ev.get("canonical_type") is not None:
                        v = v.with_canonical(ev["canonical_type"])
                    ch.ingest_verdict(v)
            continue
        if ek == "withdraw":
            withdrawn.append(str(ev.get("target") or ev.get("name") or ""))
            continue
        if ek in ("rely", "tool_call", "assert_claim"):
            if ek == "tool_call" and not ev.get("requires_warrant", True):
                continue
            try:
                ch.verify_reliance(
                    name=ev.get("name"),
                    sentence=ev.get("sentence") or ev.get("justification"),
                    warrant_hash=ev.get("warrant_hash"),
                    claimed_axioms=ev.get("claimed_axioms"),
                    claimed_pure=bool(ev.get("claimed_pure", False)),
                )
            except TraceViolation as e:
                violations.append(
                    {
                        "event_index": idx,
                        "event_kind": ek,
                        "code": e.code,
                        "message": e.message,
                        "detail": e.detail,
                        "audit_receipt": e.audit_receipt,
                    }
                )
            continue
        violations.append({"event_index": idx, "event_kind": ek, "code": "unknown_event", "message": f"unknown event kind {ek!r}"})

    return {
        "valid": len(violations) == 0,
        "violations": violations,
        "trusted_count": len(ch.trusted),
        "debt_count": len(ch.debt),
        "rejected_count": len(ch.rejected),
        "exhausted_count": len(ch.exhausted),
        "dropped_count": len(ch.dropped),
        "withdrawn": withdrawn,
    }
