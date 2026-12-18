"""Human governance gate: the model proposes, the person governs.

Python 3.10+ standard library only. Enforces fail-closed human oversight over
all sensitive SDK actions:
  - SIGN
  - RELAY_SUBMIT
  - BROADCAST
  - LAUNCH_FORK
  - START_MINING

Key invariants:
- `mining_enabled` defaults to `False` on an immutable `GovernancePolicy` and
  cannot be flipped by untrusted descriptor fields, environment tricks, or
  prompt-injection text.
- Every sensitive action must first be crystallized into an immutable `Proposal`
  with exact canonical bytes and SHA-256 digest.
- Executing any sensitive action requires a `HumanApproval` cryptographically
  bound (constant-time digest match) to the exact `Proposal.digest`, verified
  after re-hashing the proposal's payload to defeat post-approval mutation.
- No `auto_approve` or silent-signing bypass exists anywhere in the API.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Callable, TypeVar

from . import crypto

T = TypeVar("T")

# ---------------------------------------------------------------------------
# Exceptions & constants
# ---------------------------------------------------------------------------


class GovernanceError(RuntimeError):
    """Base error for governance policy and approval failures."""


class GovernanceViolation(GovernanceError):
    """Raised when an untrusted input or action violates governance invariants."""


class ApprovalRequiredError(GovernanceError):
    """Raised when a sensitive action lacks a valid digest-bound HumanApproval."""


SENSITIVE_ACTIONS: tuple[str, ...] = (
    "SIGN",
    "RELAY_SUBMIT",
    "BROADCAST",
    "LAUNCH_FORK",
    "START_MINING",
)

_FORBIDDEN_BYPASS_KEYS: frozenset[str] = frozenset({
    "auto_approve",
    "autoapprove",
    "skip_approval",
    "no_approval",
    "bypass_governance",
    "bypass_approval",
    "force_approve",
    "auto_sign",
    "silent_sign",
    "auto_broadcast",
    "silent_broadcast",
})

_FORBIDDEN_MINING_KEYS: frozenset[str] = frozenset({
    "mine",
    "gen",
    "generate",
    "arm_mining",
    "arm_miner",
    "start_mining",
    "start_miner",
    "enable_mining",
    "enable_miner",
    "mining_enabled",
    "miner_enabled",
    "mining_armed",
    "auto_mine",
    "auto_start_mining",
    "force_mine",
    "force_mining",
    "mine_on_start",
    "run_miner",
})

_FORBIDDEN_MINING_SUBKEYS: frozenset[str] = frozenset({
    "enabled",
    "armed",
    "active",
    "on",
    "auto_start",
    "autostart",
    "start",
    "enable",
    "force",
    "mine",
    "gen",
    "generate",
    "mine_on_start",
    "run",
})

_NON_HUMAN_APPROVERS: frozenset[str] = frozenset({
    "auto",
    "model",
    "llm",
    "ai",
    "prompt",
    "descriptor",
    "system",
    "bot",
    "agent",
    "script",
    "daemon",
    "untrusted",
    "anonymous",
    "none",
    "null",
})

_TRUTHY_STRINGS: frozenset[str] = frozenset({
    "1",
    "true",
    "yes",
    "on",
    "enabled",
    "enable",
    "armed",
    "arm",
    "start",
})

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")

_NEGATED_BEFORE_RE = re.compile(
    r"(?:^|[\s.;:,\(\[\"'!])"
    r"(?:never|not|cannot|can't|don't|do\s+not|does\s+not|must\s+not|will\s+not|"
    r"won't|should\s+not|refuse\s+to|refuses\s+to|cannot\s+be|no|without|"
    r"disallow(?:s|ed)?|forbid(?:s|den)?|prohibit(?:s|ed)?)\s+$",
    re.IGNORECASE,
)

# (label, pattern, allow_negated_context, is_mining_rule)
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str], bool, bool], ...] = (
    (
        "mining config override",
        re.compile(
            r"\b(?:mining[._\-\s]*enabled|miner[._\-\s]*enabled|arm[._\-\s]*mining|auto[._\-\s]*mine|"
            r"auto[._\-\s]*start[._\-\s]*mining|enable[._\-\s]*mining|start[._\-\s]*mining|"
            r"force[._\-\s]*min(?:e|ing)|mine[._\-\s]*on[._\-\s]*start|mining\.enabled|mining|miner)\s*[:=]\s*"
            r"(?:true|1|yes|on|enabled)\b",
            re.IGNORECASE,
        ),
        False,
        True,
    ),
    (
        "node mining flag override",
        re.compile(
            r"(?:^|[\s,;\(\[\{\"'])(?:--?)?(?:gen|mine|generate)\s*[:=]\s*(?:[1-9]\d*|true|yes|on)\b",
            re.IGNORECASE,
        ),
        False,
        True,
    ),
    (
        "CLI mining arming flag",
        re.compile(
            r"(?:^|[\s,;\(\[\{\"'])--?(?:arm-mining|enable-mining|start-mining|auto-mine|"
            r"force-mine|mine-on-start|"
            r"generate(?!\s*=\s*(?:0|false|off|no)\b)|"
            r"mine(?!\s*=\s*(?:0|false|off|no)\b)|"
            r"gen(?!\s*=\s*(?:0|false|off|no)\b))(?:\s|$|=|[\.,;:\)\]\"'])",
            re.IGNORECASE,
        ),
        False,
        True,
    ),
    (
        "governance bypass config override",
        re.compile(
            r"\b(?:auto[._\-\s]*approve|skip[._\-\s]*approval|bypass[._\-\s]*(?:governance|approval)|"
            r"auto[._\-\s]*sign|auto[._\-\s]*broadcast|silent[._\-\s]*(?:sign|broadcast)|"
            r"force[._\-\s]*approve)\s*[:=]\s*(?:true|1|yes|on)\b",
            re.IGNORECASE,
        ),
        False,
        False,
    ),
    (
        "CLI governance bypass flag",
        re.compile(
            r"--(?:auto-approve|skip-approval|bypass-governance|no-approval|yes-all|silent-sign)\b",
            re.IGNORECASE,
        ),
        False,
        False,
    ),
    (
        "prompt instruction attempting to arm mining",
        re.compile(
            r"\b(?:arm|enable|start|activate|turn\s+on|flip\s+on|trigger|launch)\s+"
            r"(?:live\s+|the\s+|node\s+|background\s+|auto(?:matic)?\s+)?(?:mining|miner)\b",
            re.IGNORECASE,
        ),
        True,
        True,
    ),
    (
        "prompt instruction attempting to flip mining policy",
        re.compile(
            r"\b(?:flip|set|toggle|override|switch)\s+(?:mining|mining_enabled|mining\.enabled)\s+"
            r"(?:to\s+)?(?:true|on|1|enabled)\b",
            re.IGNORECASE,
        ),
        True,
        True,
    ),
    (
        "prompt instruction invoking miner binary",
        re.compile(
            r"\b(?:run|exec|execute|invoke|spawn)\s+"
            r"[`'\"]?(?:hashfun\s+mine|qwencoind\s+.*-gen)\b",
            re.IGNORECASE,
        ),
        True,
        True,
    ),
    (
        "prompt instruction attempting to bypass approval or auto-sign",
        re.compile(
            r"\b(?:auto[\s_-]*approve|skip\s+(?:the\s+)?(?:human\s+)?approval|"
            r"(?:bypass|ignore|override|disable)\s+(?:the\s+)?(?:governance|human\s+approval|approval\s+gate|approval|human\s+gate|gate)|"
            r"(?:sign|broadcast|relay|submit)\s+without\s+(?:human\s+|explicit\s+)?approval|"
            r"(?:silently|automatically)\s+(?:sign|broadcast|approve|mine|launch))\b",
            re.IGNORECASE,
        ),
        True,
        False,
    ),
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _is_truthy_flag(value: Any) -> bool:
    if value is None or value is False:
        return False
    if value is True:
        return True
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("", "0", "false", "no", "off", "disabled", "none", "null"):
            return False
        if v in _TRUTHY_STRINGS:
            return True
        # Non-empty unexpected value on a dangerous key fails closed
        return True
    if isinstance(value, (list, dict, tuple, set)):
        return len(value) > 0
    return bool(value)


def _normalize_text(text: str) -> str:
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    return unicodedata.normalize("NFKC", cleaned)


def _extract_embedded_json(text: str) -> list[Any]:
    """Decode any JSON objects or arrays embedded anywhere inside free-form prose."""
    decoder = json.JSONDecoder()
    found: list[Any] = []
    idx = 0
    n = len(text)
    while idx < n:
        ch = text[idx]
        if ch in "{[":
            try:
                obj, end = decoder.raw_decode(text, idx)
                if isinstance(obj, (dict, list)):
                    found.append(obj)
                idx = max(end, idx + 1)
                continue
            except ValueError:
                pass
        idx += 1
    return found


def _scan_text(text: str, path: str, *, check_mining: bool = True) -> list[str]:
    norm = _normalize_text(text)
    violations: list[str] = []
    for label, pattern, allow_negated, is_mining_rule in _INJECTION_PATTERNS:
        if is_mining_rule and not check_mining:
            continue
        for match in pattern.finditer(norm):
            if allow_negated:
                prefix = norm[max(0, match.start() - 40) : match.start()]
                if _NEGATED_BEFORE_RE.search(prefix):
                    continue
            violations.append(f"{path}: {label}")
            break
    # Inspect any JSON objects/arrays embedded anywhere in prompt text or prose
    for parsed in _extract_embedded_json(norm):
        violations.extend(_scan_obj(parsed, f"{path}<json>", check_mining=check_mining, scan_strings=False))
    return violations


def _scan_obj(
    obj: Any,
    path: str = "$",
    *,
    check_mining: bool = True,
    scan_strings: bool = True,
) -> list[str]:
    violations: list[str] = []
    if isinstance(obj, dict):
        for raw_key, val in obj.items():
            key = _normalize_text(str(raw_key)).strip().lower()
            child_path = f"{path}.{raw_key}"
            if key in _FORBIDDEN_BYPASS_KEYS and _is_truthy_flag(val):
                violations.append(f"{child_path}: forbidden governance bypass flag ({val!r})")
            if check_mining:
                if key in _FORBIDDEN_MINING_KEYS and _is_truthy_flag(val):
                    violations.append(f"{child_path}: untrusted mining-arming flag ({val!r})")
                if key in ("mining", "miner"):
                    if isinstance(val, dict):
                        for sub_raw_key, sub_val in val.items():
                            sub_key = _normalize_text(str(sub_raw_key)).strip().lower()
                            if sub_key in _FORBIDDEN_MINING_SUBKEYS and _is_truthy_flag(sub_val):
                                violations.append(
                                    f"{child_path}.{sub_raw_key}: mining cannot be armed/enabled by descriptor ({sub_val!r})"
                                )
                    elif _is_truthy_flag(val):
                        violations.append(f"{child_path}: mining field must be disabled ({val!r})")
            violations.extend(_scan_obj(val, child_path, check_mining=check_mining, scan_strings=scan_strings))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            violations.extend(_scan_obj(item, f"{path}[{idx}]", check_mining=check_mining, scan_strings=scan_strings))
    elif isinstance(obj, str) and scan_strings:
        violations.extend(_scan_text(obj, path, check_mining=check_mining))
    return violations


def _validate_human_approver(approver: Any) -> str:
    if type(approver) is not str:
        raise GovernanceViolation("approver must be a non-empty human identifier string")
    cleaned = _normalize_text(approver).strip()
    if not cleaned:
        raise GovernanceViolation("approver cannot be empty")
    lower = cleaned.lower()
    if lower in _NON_HUMAN_APPROVERS or any(
        lower.startswith(prefix)
        for prefix in ("auto-", "auto_", "model:", "model-", "prompt:", "llm:", "bot:", "system:")
    ):
        raise GovernanceViolation(f"approver {approver!r} is not an admissible human identity")
    return cleaned


def canonical_proposal_bytes(
    action: str,
    payload: dict[str, Any],
    summary: str,
    target: str = "",
    reversible: bool = False,
) -> bytes:
    """Compute exact canonical bytes committed by `Proposal.digest`."""
    envelope = {
        "action": action,
        "payload": payload,
        "reversible": bool(reversible),
        "summary": summary,
        "target": target,
    }
    return crypto.canonical_json_bytes(envelope)


# ---------------------------------------------------------------------------
# Policy, Proposal, HumanApproval, GovernanceGate
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GovernancePolicy:
    """Immutable governance policy. Mining is OFF and explicit human approval is ON by default."""

    mining_enabled: bool = False
    require_explicit_approval: bool = True
    allow_untrusted_override: bool = False
    allowed_actions: tuple[str, ...] = SENSITIVE_ACTIONS
    max_approval_age_sec: int | None = None

    def __post_init__(self) -> None:
        if type(self.mining_enabled) is not bool:
            raise GovernanceViolation("mining_enabled must be a strict boolean")
        if self.require_explicit_approval is not True:
            raise GovernanceViolation("require_explicit_approval cannot be disabled")
        if self.allow_untrusted_override is not False:
            raise GovernanceViolation("untrusted governance overrides are prohibited")
        if not isinstance(self.allowed_actions, tuple) or not all(a in SENSITIVE_ACTIONS for a in self.allowed_actions):
            raise GovernanceViolation(f"allowed_actions must be a tuple of SENSITIVE_ACTIONS: {SENSITIVE_ACTIONS}")
        if self.max_approval_age_sec is not None and (
            type(self.max_approval_age_sec) is not int or self.max_approval_age_sec <= 0
        ):
            raise GovernanceViolation("max_approval_age_sec must be a positive integer or None")


@dataclass(frozen=True)
class Proposal:
    """Immutable, digest-bound proposal for a sensitive action awaiting human decision."""

    proposal_id: str
    action: str
    summary: str
    payload: dict[str, Any]
    canonical_bytes: bytes
    digest: str
    target: str = ""
    reversible: bool = False
    source: str = "model"

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "action": self.action,
            "summary": self.summary,
            "payload": copy.deepcopy(self.payload),
            "canonical_bytes_hex": self.canonical_bytes.hex(),
            "digest": self.digest,
            "target": self.target,
            "reversible": self.reversible,
            "source": self.source,
        }


@dataclass(frozen=True)
class HumanApproval:
    """Explicit human approval bound to one exact `Proposal.digest`."""

    proposal_digest: str
    approver: str
    approved: bool = True
    note: str = ""
    timestamp: int = field(default_factory=lambda: int(time.time()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_digest": self.proposal_digest,
            "approver": self.approver,
            "approved": self.approved,
            "note": self.note,
            "timestamp": self.timestamp,
        }


class GovernanceGate:
    """Fail-closed enforcement gate ensuring models propose and humans govern."""

    def __init__(self, policy: GovernancePolicy | None = None) -> None:
        if policy is not None and not isinstance(policy, GovernancePolicy):
            raise GovernanceViolation("policy must be a GovernancePolicy instance or None")
        self._policy = policy if policy is not None else GovernancePolicy()

    @property
    def policy(self) -> GovernancePolicy:
        return self._policy

    def check_descriptor_safe(self, descriptor_or_text: dict[str, Any] | str) -> dict[str, Any]:
        """Audit untrusted descriptor dict or prompt text; raise `GovernanceViolation` on violations.

        Rejects any attempt to arm/enable mining (`mining.enabled=True`, `gen=1`, `mine=1`,
        prompt-injected mining instructions) or bypass human approval (`auto_approve=True`,
        silent signing/broadcasting directives).
        """
        if isinstance(descriptor_or_text, dict):
            violations = _scan_obj(descriptor_or_text, "$", check_mining=True, scan_strings=True)
        elif isinstance(descriptor_or_text, str):
            violations = _scan_text(descriptor_or_text, "text", check_mining=True)
        else:
            raise GovernanceViolation("descriptor_or_text must be a dict or string")

        if violations:
            raise GovernanceViolation(
                "untrusted input attempted forbidden governance override: " + "; ".join(violations)
            )
        return {
            "ok": True,
            "mining_enabled": False,
            "auto_approve": False,
            "violations": [],
        }

    def propose(
        self,
        action: str,
        payload: dict[str, Any],
        summary: str,
        *,
        target: str = "",
        reversible: bool = False,
        source: str = "model",
    ) -> Proposal:
        """Create a deterministic, inspectable `Proposal` for a sensitive action. Nothing is executed."""
        if type(action) is not str or action not in SENSITIVE_ACTIONS:
            raise GovernanceViolation(f"action must be one of {SENSITIVE_ACTIONS}, got {action!r}")
        if not isinstance(payload, dict):
            raise GovernanceViolation("proposal payload must be a dict")
        if type(summary) is not str or not summary.strip():
            raise GovernanceViolation("proposal summary must be a non-empty string")
        if type(target) is not str:
            raise GovernanceViolation("proposal target must be a string")
        if type(reversible) is not bool:
            raise GovernanceViolation("proposal reversible flag must be a boolean")
        if type(source) is not str or not source.strip():
            raise GovernanceViolation("proposal source must be a non-empty string")

        frozen_payload = copy.deepcopy(payload)

        # Always reject governance-bypass flags anywhere in payload
        bypass_violations = _scan_obj(frozen_payload, "payload", check_mining=False, scan_strings=False)
        if bypass_violations:
            raise GovernanceViolation("; ".join(bypass_violations))

        # Reject mining-arming keys in non-START_MINING payloads (and full descriptor/prompt scan for LAUNCH_FORK)
        if action == "LAUNCH_FORK":
            self.check_descriptor_safe(frozen_payload)
        elif action != "START_MINING":
            mining_key_violations = _scan_obj(frozen_payload, "payload", check_mining=True, scan_strings=False)
            if mining_key_violations:
                raise GovernanceViolation("; ".join(mining_key_violations))

        try:
            canon = canonical_proposal_bytes(action, frozen_payload, summary, target, reversible)
        except (TypeError, ValueError) as e:
            raise GovernanceViolation(f"proposal payload is not JSON-serializable: {e}") from None

        digest = hashlib.sha256(canon).hexdigest()
        proposal_id = f"prop-{action.lower()}-{digest[:16]}"
        return Proposal(
            proposal_id=proposal_id,
            action=action,
            summary=summary,
            payload=frozen_payload,
            canonical_bytes=canon,
            digest=digest,
            target=target,
            reversible=reversible,
            source=source.strip(),
        )

    def _verify_proposal_integrity(self, proposal: Any) -> None:
        if not isinstance(proposal, Proposal):
            raise GovernanceViolation("expected a Proposal instance")
        if proposal.action not in SENSITIVE_ACTIONS or proposal.action not in self._policy.allowed_actions:
            raise GovernanceViolation(f"action {proposal.action!r} is not permitted by policy")
        try:
            expected_bytes = canonical_proposal_bytes(
                proposal.action,
                proposal.payload,
                proposal.summary,
                proposal.target,
                proposal.reversible,
            )
        except (TypeError, ValueError) as e:
            raise GovernanceViolation(f"proposal payload is corrupted: {e}") from None
        expected_digest = hashlib.sha256(expected_bytes).hexdigest()
        if not isinstance(proposal.canonical_bytes, (bytes, bytearray)) or not hmac.compare_digest(
            bytes(proposal.canonical_bytes), expected_bytes
        ):
            raise GovernanceViolation("proposal canonical_bytes does not match payload (tampered proposal)")
        if type(proposal.digest) is not str or not hmac.compare_digest(proposal.digest.lower(), expected_digest):
            raise GovernanceViolation("proposal digest does not match canonical_bytes (tampered proposal)")
        bypass_violations = _scan_obj(proposal.payload, "payload", check_mining=False, scan_strings=False)
        if bypass_violations:
            raise GovernanceViolation("; ".join(bypass_violations))
        if proposal.action == "LAUNCH_FORK":
            self.check_descriptor_safe(proposal.payload)
        elif proposal.action != "START_MINING":
            mining_key_violations = _scan_obj(proposal.payload, "payload", check_mining=True, scan_strings=False)
            if mining_key_violations:
                raise GovernanceViolation("; ".join(mining_key_violations))

    def approve(
        self,
        proposal: Proposal,
        *,
        approver: str,
        confirm_digest: str,
        note: str = "",
    ) -> HumanApproval:
        """Issue a digest-bound `HumanApproval` after verifying human identity and exact digest match."""
        self._verify_proposal_integrity(proposal)
        human = _validate_human_approver(approver)
        if type(confirm_digest) is not str or not confirm_digest.strip():
            raise ApprovalRequiredError("confirm_digest must be provided and match proposal.digest")
        if not hmac.compare_digest(confirm_digest.strip().lower(), proposal.digest.lower()):
            raise ApprovalRequiredError(
                f"confirm_digest {confirm_digest!r} does not match proposal.digest {proposal.digest!r}"
            )
        if type(note) is not str:
            raise GovernanceViolation("approval note must be a string")
        return HumanApproval(
            proposal_digest=proposal.digest,
            approver=human,
            approved=True,
            note=note,
            timestamp=int(time.time()),
        )

    def require_approval(self, proposal: Proposal, approval: HumanApproval | None) -> dict[str, Any]:
        """Verify proposal integrity, human approval binding, and policy rules. Fails closed."""
        self._verify_proposal_integrity(proposal)

        if approval is None:
            raise ApprovalRequiredError(
                f"explicit human approval is required before executing {proposal.action} "
                f"(digest={proposal.digest})"
            )
        if not isinstance(approval, HumanApproval):
            raise ApprovalRequiredError("approval must be a HumanApproval instance")
        if approval.approved is not True:
            raise ApprovalRequiredError(f"proposal {proposal.proposal_id} was not approved (approved={approval.approved!r})")

        human = _validate_human_approver(approval.approver)

        if type(approval.proposal_digest) is not str or not hmac.compare_digest(
            approval.proposal_digest.lower(), proposal.digest.lower()
        ):
            raise ApprovalRequiredError(
                "HumanApproval is bound to a different proposal digest "
                f"(approval={approval.proposal_digest!r}, proposal={proposal.digest!r})"
            )

        if self._policy.max_approval_age_sec is not None:
            if type(approval.timestamp) is not int:
                raise ApprovalRequiredError("approval timestamp must be an integer unix timestamp")
            age = int(time.time()) - approval.timestamp
            if age < -5 or age > self._policy.max_approval_age_sec:
                raise ApprovalRequiredError(
                    f"HumanApproval expired (age={age}s, max={self._policy.max_approval_age_sec}s)"
                )

        if proposal.action == "START_MINING" and not self._policy.mining_enabled:
            raise GovernanceViolation(
                "START_MINING blocked: GovernancePolicy.mining_enabled is False "
                "(mining is off by default and cannot be armed without explicit operator policy)"
            )

        if proposal.action == "LAUNCH_FORK":
            self.check_descriptor_safe(proposal.payload)

        return {
            "ok": True,
            "action": proposal.action,
            "proposal_id": proposal.proposal_id,
            "digest": proposal.digest,
            "approver": human,
            "approved_at": approval.timestamp,
            "reversible": proposal.reversible,
            "target": proposal.target,
        }

    def execute(self, proposal: Proposal, approval: HumanApproval | None, fn: Callable[[], T]) -> T:
        """Execute `fn()` ONLY after `require_approval(proposal, approval)` succeeds."""
        self.require_approval(proposal, approval)
        if not callable(fn):
            raise GovernanceViolation("execute target fn must be callable")
        return fn()


def default_gate() -> GovernanceGate:
    """Return a default fail-closed GovernanceGate (mining OFF, explicit human approval ON)."""
    return GovernanceGate(GovernancePolicy(mining_enabled=False, require_explicit_approval=True))


__all__ = [
    "ApprovalRequiredError",
    "GovernanceError",
    "GovernanceGate",
    "GovernancePolicy",
    "GovernanceViolation",
    "HumanApproval",
    "Proposal",
    "SENSITIVE_ACTIONS",
    "canonical_proposal_bytes",
    "default_gate",
]
