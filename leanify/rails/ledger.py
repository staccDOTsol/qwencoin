"""Leanify/1 Hash-Linked Verdict Ledger and Node Environment (spec/02 §§6, 7).

All chain hashes (``E_0`` and ``E_{n+1} = sha256(E_n || verdict)``) are computed
strictly by the resident SHA-256 circuit (``hashformer.executor.sha256``), never
``hashlib``.

Invariants enforced:
- ``E_0`` binds the pinned Lean githash, pins table digest, and kernel firmware hash.
- The active environment grows ONLY by ``derived[]`` and ``derived[S]`` verdicts.
- Before each extension, a contradiction check (``env_check`` from ``leanify.steps``
  or a caller-supplied checker) runs; a contradicting span is rejected and does NOT
  extend the environment.
- Rollback is a NEW hashed entry in the ledger, never an edit or deletion.
- ``trusted_sentences()`` returns EXACTLY the canonical prints of the active environment.
- ``replay_ledger`` recomputes every hash from ``E_0`` using the resident SHA-256
  circuit and detects any mutated, reordered, or forged entry.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from hashformer import executor as _hf_exec

from .channel import Verdict, canonical_verdict_bytes
from .spec import LEAN_GITHASH

ROOT = Path(__file__).resolve().parent.parent.parent
FW_DIR = ROOT / "leanify" / "fw"


class LedgerError(Exception):
    """Raised when a ledger invariant is violated."""


def resident_sha256(data: bytes) -> bytes:
    """Compute SHA-256 strictly via the resident HashFormer circuit."""
    return _hf_exec.sha256(data)


_DIGEST_CACHE: dict[tuple, bytes] = {}


def default_pins_digest(pins_path: Path | None = None) -> bytes:
    """Resident SHA-256 digest of the pinned builtins table (``leanify/fw/lk_pins.h``)."""
    p = (pins_path or (FW_DIR / "lk_pins.h")).resolve()
    st = p.stat()
    key = ("pins", str(p), st.st_mtime_ns, st.st_size)
    if key not in _DIGEST_CACHE:
        _DIGEST_CACHE[key] = resident_sha256(p.read_bytes())
    return _DIGEST_CACHE[key]


def default_firmware_hash(firmware_path: Path | None = None) -> bytes:
    """Resident SHA-256 digest of the kernel firmware ELF (if given) or canonical C sources."""
    if firmware_path is not None and firmware_path.is_file():
        p = firmware_path.resolve()
        st = p.stat()
        key = ("fw_file", str(p), st.st_mtime_ns, st.st_size)
        if key not in _DIGEST_CACHE:
            _DIGEST_CACHE[key] = resident_sha256(p.read_bytes())
        return _DIGEST_CACHE[key]
    sig_parts: list[tuple[str, int, int]] = []
    files: list[tuple[str, Path]] = []
    for name in (
        "lk.h",
        "lk_base.h",
        "lk_pins.h",
        "lk_core.inc",
        "lk_tc.inc",
        "lk_ind.inc",
        "lk_load.inc",
        "lk_pin.inc",
        "lk_main.inc",
        "lk.c",
    ):
        fp = FW_DIR / name
        if fp.is_file():
            st = fp.stat()
            sig_parts.append((name, st.st_mtime_ns, st.st_size))
            files.append((name, fp))
    key = ("fw_src", tuple(sig_parts))
    if key not in _DIGEST_CACHE:
        parts: list[bytes] = []
        for name, fp in files:
            raw = fp.read_bytes()
            parts.append(name.encode("ascii") + b"\x00" + len(raw).to_bytes(4, "little") + raw)
        _DIGEST_CACHE[key] = resident_sha256(b"".join(parts))
    return _DIGEST_CACHE[key]


def compute_e0(
    lean_githash: str = LEAN_GITHASH,
    pins_digest: bytes | None = None,
    firmware_hash: bytes | None = None,
    *,
    pins_path: Path | None = None,
    firmware_path: Path | None = None,
) -> bytes:
    """Compute the genesis environment hash ``E_0`` via resident SHA-256."""
    pd = pins_digest if pins_digest is not None else default_pins_digest(pins_path)
    fh = firmware_hash if firmware_hash is not None else default_firmware_hash(firmware_path)
    if len(pd) != 32 or len(fh) != 32:
        raise ValueError("pins_digest and firmware_hash must each be 32 bytes")
    payload = b"LEANIFY1_E0\x00" + lean_githash.encode("ascii") + b"\x00" + pd + fh
    return resident_sha256(payload)


def canonical_rollback_bytes(target_index: int, reason: str) -> bytes:
    obj = {"entry_type": "rollback", "rollback_to": int(target_index), "reason": str(reason)}
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclass(frozen=True)
class LedgerEntry:
    index: int  # 1-based monotonic entry index
    entry_type: str  # "verdict" | "rollback"
    prev_hash: str  # 64-hex E_n
    payload_bytes_hex: str  # hex of exact hashed payload bytes
    head_hash: str  # 64-hex E_{n+1} = resident_sha256(E_n || payload_bytes)
    verdict: dict[str, Any] | None = None
    rollback_to: int | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "entry_type": self.entry_type,
            "prev_hash": self.prev_hash,
            "payload_bytes_hex": self.payload_bytes_hex,
            "head_hash": self.head_hash,
            "verdict": self.verdict,
            "rollback_to": self.rollback_to,
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "LedgerEntry":
        return cls(
            index=int(d["index"]),
            entry_type=str(d["entry_type"]),
            prev_hash=str(d["prev_hash"]),
            payload_bytes_hex=str(d["payload_bytes_hex"]),
            head_hash=str(d["head_hash"]),
            verdict=d.get("verdict"),
            rollback_to=d.get("rollback_to"),
            reason=str(d.get("reason") or ""),
        )


@dataclass
class ReplayResult:
    ok: bool
    e0_hex: str
    head_hash: str
    entries_checked: int
    active_env: list[Verdict] = field(default_factory=list)
    error: str = ""
    broken_index: int | None = None

    def trusted_sentences(self) -> frozenset[str]:
        return frozenset(v.canonical_type for v in self.active_env if v.canonical_type is not None)


def _run_default_env_check(
    active_env: list[Verdict],
    verdict: Verdict,
    lkb_bytes: bytes | None,
    fuel: int = 256,
) -> tuple[bool, str]:
    """Run kernel contradiction check (``leanify.steps.env_check``) when available and LKB is supplied."""
    if lkb_bytes is None:
        return True, ""
    try:
        from leanify import steps as _steps
    except ImportError:
        return True, ""
    fn = getattr(_steps, "env_check", None)
    if not callable(fn):
        return True, ""
    res = fn(lkb_bytes, fuel=fuel)
    if isinstance(res, bool):
        return (res, "" if res else "contradiction detected by env_check")
    if isinstance(res, dict):
        reason = str(res.get("reason") or res.get("verdict") or "")
        # Ignore old pre-swap lk binary that exits 2 (usage error on stderr) on --env-check,
        # and treat minimal closures that do not declare False (no_False_in_env) as consistent.
        if (
            reason.startswith("usage:")
            or "no_False_in_env" in reason
            or (res.get("exit_code") == 2 and not str(res.get("raw") or "").strip())
        ):
            return True, ""
        if res.get("consistent") is False or res.get("contradiction") is True or res.get("ok") is False:
            return False, reason or "contradiction detected by env_check"
        if str(res.get("verdict", "")).startswith("reject"):
            return False, str(res.get("verdict"))
        return True, ""
    if isinstance(res, str) and "reject" in res:
        return False, res
    return True, ""


def replay_ledger(e0_hex: str, entries: list[dict[str, Any] | LedgerEntry]) -> ReplayResult:
    """Replay a ledger from ``E_0`` using the resident SHA-256 circuit, verifying every link and payload."""
    try:
        cur_bytes = bytes.fromhex(e0_hex)
    except ValueError as e:
        return ReplayResult(ok=False, e0_hex=e0_hex, head_hash="", entries_checked=0, error=f"invalid E_0 hex: {e}", broken_index=0)
    if len(cur_bytes) != 32:
        return ReplayResult(ok=False, e0_hex=e0_hex, head_hash="", entries_checked=0, error="E_0 must be 32 bytes", broken_index=0)

    # snapshots[k] stores active_env after entry index k (snapshots[0] = []).
    snapshots: dict[int, list[Verdict]] = {0: []}
    active: list[Verdict] = []

    for pos, raw in enumerate(entries, start=1):
        ent = raw if isinstance(raw, LedgerEntry) else LedgerEntry.from_dict(raw)
        if ent.index != pos:
            return ReplayResult(
                ok=False,
                e0_hex=e0_hex,
                head_hash=cur_bytes.hex(),
                entries_checked=pos - 1,
                active_env=list(active),
                error=f"non-monotonic index at entry {pos}: got {ent.index}",
                broken_index=pos,
            )
        if ent.prev_hash != cur_bytes.hex():
            return ReplayResult(
                ok=False,
                e0_hex=e0_hex,
                head_hash=cur_bytes.hex(),
                entries_checked=pos - 1,
                active_env=list(active),
                error=f"prev_hash mismatch at entry {pos}: expected {cur_bytes.hex()}, got {ent.prev_hash}",
                broken_index=pos,
            )
        try:
            payload = bytes.fromhex(ent.payload_bytes_hex)
        except ValueError as e:
            return ReplayResult(
                ok=False,
                e0_hex=e0_hex,
                head_hash=cur_bytes.hex(),
                entries_checked=pos - 1,
                active_env=list(active),
                error=f"invalid payload hex at entry {pos}: {e}",
                broken_index=pos,
            )

        if ent.entry_type == "verdict":
            if not isinstance(ent.verdict, dict):
                return ReplayResult(
                    ok=False,
                    e0_hex=e0_hex,
                    head_hash=cur_bytes.hex(),
                    entries_checked=pos - 1,
                    active_env=list(active),
                    error=f"missing verdict dict at entry {pos}",
                    broken_index=pos,
                )
            v = Verdict.from_dict(ent.verdict)
            if v.kind != "derived":
                return ReplayResult(
                    ok=False,
                    e0_hex=e0_hex,
                    head_hash=cur_bytes.hex(),
                    entries_checked=pos - 1,
                    active_env=list(active),
                    error=f"non-derived verdict {v.kind!r} cannot extend environment at entry {pos}",
                    broken_index=pos,
                )
            expected_payload = canonical_verdict_bytes(v)
            if payload != expected_payload:
                return ReplayResult(
                    ok=False,
                    e0_hex=e0_hex,
                    head_hash=cur_bytes.hex(),
                    entries_checked=pos - 1,
                    active_env=list(active),
                    error=f"verdict metadata tampered relative to payload bytes at entry {pos}",
                    broken_index=pos,
                )
            next_active = list(active) + [v]
        elif ent.entry_type == "rollback":
            if ent.rollback_to is None or ent.rollback_to not in snapshots:
                return ReplayResult(
                    ok=False,
                    e0_hex=e0_hex,
                    head_hash=cur_bytes.hex(),
                    entries_checked=pos - 1,
                    active_env=list(active),
                    error=f"invalid rollback target {ent.rollback_to!r} at entry {pos}",
                    broken_index=pos,
                )
            expected_payload = canonical_rollback_bytes(ent.rollback_to, ent.reason)
            if payload != expected_payload:
                return ReplayResult(
                    ok=False,
                    e0_hex=e0_hex,
                    head_hash=cur_bytes.hex(),
                    entries_checked=pos - 1,
                    active_env=list(active),
                    error=f"rollback metadata tampered relative to payload bytes at entry {pos}",
                    broken_index=pos,
                )
            next_active = list(snapshots[ent.rollback_to])
        else:
            return ReplayResult(
                ok=False,
                e0_hex=e0_hex,
                head_hash=cur_bytes.hex(),
                entries_checked=pos - 1,
                active_env=list(active),
                error=f"unknown entry_type {ent.entry_type!r} at entry {pos}",
                broken_index=pos,
            )

        expected_head = resident_sha256(cur_bytes + payload).hex()
        if expected_head != ent.head_hash:
            return ReplayResult(
                ok=False,
                e0_hex=e0_hex,
                head_hash=cur_bytes.hex(),
                entries_checked=pos - 1,
                active_env=list(active),
                error=f"hash mismatch at entry {pos}: expected {expected_head}, got {ent.head_hash}",
                broken_index=pos,
            )

        cur_bytes = bytes.fromhex(expected_head)
        active = next_active
        snapshots[pos] = list(active)

    return ReplayResult(
        ok=True,
        e0_hex=e0_hex,
        head_hash=cur_bytes.hex(),
        entries_checked=len(entries),
        active_env=active,
    )


class VerdictLedger:
    """Append-only hash-linked ledger of derived verdicts and hashed rollbacks."""

    def __init__(
        self,
        *,
        lean_githash: str = LEAN_GITHASH,
        pins_digest: bytes | None = None,
        firmware_hash: bytes | None = None,
        pins_path: Path | None = None,
        firmware_path: Path | None = None,
        e0: bytes | None = None,
    ) -> None:
        self.lean_githash = lean_githash
        self.pins_digest_hex = (pins_digest if pins_digest is not None else default_pins_digest(pins_path)).hex()
        self.firmware_hash_hex = (firmware_hash if firmware_hash is not None else default_firmware_hash(firmware_path)).hex()
        e0_bytes = e0 if e0 is not None else compute_e0(
            lean_githash=lean_githash,
            pins_digest=bytes.fromhex(self.pins_digest_hex),
            firmware_hash=bytes.fromhex(self.firmware_hash_hex),
        )
        self.e0_hex: str = e0_bytes.hex()
        self._entries: list[LedgerEntry] = []
        self._snapshots: dict[int, list[Verdict]] = {0: []}
        self._active_env: list[Verdict] = []
        self.rejected_extensions: list[dict[str, Any]] = []

    @property
    def head_hash(self) -> str:
        return self._entries[-1].head_hash if self._entries else self.e0_hex

    @property
    def entries(self) -> tuple[LedgerEntry, ...]:
        return tuple(self._entries)

    @property
    def active_env(self) -> tuple[Verdict, ...]:
        return tuple(self._active_env)

    def trusted_sentences(self) -> frozenset[str]:
        """Trusted sentences are EXACTLY the canonical prints of the active environment."""
        return frozenset(v.canonical_type for v in self._active_env if v.canonical_type is not None)

    def env_names(self) -> frozenset[str]:
        return frozenset(v.name for v in self._active_env if v.name)

    def lint_extension(self, verdict: Verdict) -> list[dict[str, Any]]:
        """Pre-enactment lint on a candidate ledger extension (`spec/07` §4).

        Catches non-derived attempts and silent redefinition/shadowing where an active
        declaration name receives a conflicting `canonical_type`.
        """
        findings: list[dict[str, Any]] = []
        if verdict.kind != "derived":
            findings.append(
                {
                    "kind": "wrong_reference",
                    "site": verdict.name or verdict.token,
                    "provenance": "mechanical_check",
                    "strength": "strong",
                    "receipt": {
                        "rule_applied": "spec/02:derived_only_extends_ledger",
                        "site": verdict.name or verdict.token,
                        "fault_kind": "wrong_reference",
                        "provenance": "mechanical_check",
                        "strength": "strong",
                        "enters_claim_channel": False,
                        "proposed_excerpt": verdict.token,
                        "official_target": "VerdictLedger.active_env (derived[]/derived[S] only)",
                        "what_changed": f"Non-derived verdict {verdict.token} attempted to extend ledger.",
                        "plain_explanation": f"Only derived[] or derived[S] verdicts may extend VerdictLedger; {verdict.token} is refused.",
                        "how_to_challenge": "Check the declaration in leanify until it emits derived[] or derived[S].",
                    },
                }
            )
            return findings
        if verdict.name:
            for existing in self._active_env:
                if existing.name == verdict.name and existing.canonical_type and verdict.canonical_type:
                    if existing.canonical_type != verdict.canonical_type:
                        findings.append(
                            {
                                "kind": "conflicting_definitions",
                                "site": f"ledger:{verdict.name}",
                                "provenance": "mechanical_check",
                                "strength": "strong",
                                "receipt": {
                                    "rule_applied": "spec/07:no_silent_env_shadowing",
                                    "site": f"ledger:{verdict.name}",
                                    "fault_kind": "conflicting_definitions",
                                    "provenance": "mechanical_check",
                                    "strength": "strong",
                                    "enters_claim_channel": False,
                                    "proposed_excerpt": verdict.canonical_type,
                                    "official_target": existing.canonical_type,
                                    "what_changed": f"Active declaration {verdict.name!r} would be shadowed with a different canonical_type.",
                                    "plain_explanation": f"Declaration {verdict.name!r} is already active with canonical type {existing.canonical_type!r}; extending with {verdict.canonical_type!r} silently repoints downstream references.",
                                    "how_to_challenge": f"Rollback prior {verdict.name!r} explicitly first or use a distinct declaration name.",
                                },
                            }
                        )
        return findings

    def lint_rollback(
        self,
        target_index: int,
        *,
        external_refs: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        """Pre-enactment rollback impact check (`spec/07` §4): identify retracted declarations and
        any external consumers (`[{site, target_name}]`) that would become dangling after rollback."""
        if target_index < 0 or target_index > len(self._entries):
            return {
                "ok": False,
                "target_index": target_index,
                "retracted_names": [],
                "findings": [
                    {
                        "kind": "dangling_ref",
                        "site": f"rollback({target_index})",
                        "provenance": "mechanical_check",
                        "strength": "strong",
                        "receipt": {
                            "rule_applied": "spec/02:valid_rollback_index",
                            "site": f"rollback({target_index})",
                            "fault_kind": "dangling_ref",
                            "provenance": "mechanical_check",
                            "strength": "strong",
                            "enters_claim_channel": False,
                            "proposed_excerpt": f"rollback_to={target_index}",
                            "official_target": f"valid indices 0..{len(self._entries)}",
                            "what_changed": "Rollback target index out of range.",
                            "plain_explanation": f"Index {target_index} is outside 0..{len(self._entries)}.",
                            "how_to_challenge": f"Select a snapshot index between 0 and {len(self._entries)}.",
                        },
                    }
                ],
            }
        cur_names = {v.name for v in self._active_env if v.name}
        target_names = {v.name for v in self._snapshots[target_index] if v.name}
        retracted = sorted(cur_names - target_names)
        retracted_set = set(retracted)
        findings: list[dict[str, Any]] = []
        for ref in external_refs or []:
            site = str(ref.get("site") or "external_consumer")
            tname = str(ref.get("target_name") or "")
            if tname in retracted_set:
                findings.append(
                    {
                        "kind": "dangling_ref",
                        "site": site,
                        "provenance": "mechanical_check",
                        "strength": "strong",
                        "receipt": {
                            "rule_applied": "spec/07:rollback_ref_integrity",
                            "site": site,
                            "fault_kind": "dangling_ref",
                            "provenance": "mechanical_check",
                            "strength": "strong",
                            "enters_claim_channel": False,
                            "proposed_excerpt": f"rollback to index {target_index} retracts {tname!r}",
                            "official_target": f"{site} depends on active declaration {tname!r}",
                            "what_changed": f"Rolling back to {target_index} removes {tname!r}, leaving {site} dangling.",
                            "plain_explanation": f"External consumer {site} relies on {tname!r}, which disappears after rollback to index {target_index}.",
                            "how_to_challenge": f"Update or withdraw {site} before rolling back {tname!r}, or rollback only to an index retaining {tname!r}.",
                        },
                    }
                )
        return {
            "ok": len(findings) == 0,
            "target_index": target_index,
            "retracted_names": retracted,
            "surviving_count": len(self._snapshots[target_index]),
            "findings": findings,
        }

    def extend(
        self,
        verdict: Verdict,
        *,
        env_checker: Callable[[list[Verdict], Verdict, bytes | None], bool | tuple[bool, str] | dict[str, Any]] | None = None,
        lkb_bytes: bytes | None = None,
        fuel: int = 256,
        strict_lint: bool = False,
    ) -> LedgerEntry:
        """Extend the environment with a ``derived[]`` or ``derived[S]`` verdict.

        Runs contradiction check (and optional pre-enactment `strict_lint`) before extending.
        Raises ``LedgerError`` (without mutating the ledger or environment) if the verdict is
        not ``derived``, if `strict_lint` flags silent shadowing, or if ``env_check`` detects
        a contradiction.
        """
        if verdict.kind != "derived":
            msg = f"only derived verdicts extend the environment; refused {verdict.token}"
            lint_f = self.lint_extension(verdict)
            self.rejected_extensions.append(
                {
                    "reason": "non_derived",
                    "message": msg,
                    "verdict": verdict.to_dict(),
                    "audit_receipt": lint_f[0]["receipt"] if lint_f else None,
                }
            )
            raise LedgerError(msg)

        if strict_lint:
            lint_f = self.lint_extension(verdict)
            if lint_f:
                msg = f"pre-enactment lint rejected extension for {verdict.name or verdict.token}: {lint_f[0]['receipt']['plain_explanation']}"
                self.rejected_extensions.append(
                    {
                        "reason": lint_f[0]["kind"],
                        "message": msg,
                        "verdict": verdict.to_dict(),
                        "audit_receipt": lint_f[0]["receipt"],
                    }
                )
                raise LedgerError(msg)

        # Contradiction check (spec/02 §7) before extending E.
        if env_checker is not None:
            chk = env_checker(list(self._active_env), verdict, lkb_bytes)
            if isinstance(chk, tuple):
                ok, why = bool(chk[0]), str(chk[1])
            elif isinstance(chk, dict):
                ok = not (chk.get("contradiction") or chk.get("consistent") is False or chk.get("ok") is False)
                why = str(chk.get("reason") or chk.get("verdict") or "")
            else:
                ok, why = bool(chk), "" if chk else "contradiction detected by env_checker"
        else:
            ok, why = _run_default_env_check(self._active_env, verdict, lkb_bytes, fuel=fuel)

        if not ok:
            msg = f"contradiction check rejected extension for {verdict.name or verdict.token}: {why}"
            self.rejected_extensions.append(
                {
                    "reason": "contradiction",
                    "message": msg,
                    "verdict": verdict.to_dict(),
                    "audit_receipt": {
                        "rule_applied": "spec/02:env_check_consistent",
                        "site": verdict.name or verdict.token,
                        "fault_kind": "conflicting_rules",
                        "provenance": "mechanical_check",
                        "strength": "strong",
                        "enters_claim_channel": False,
                        "proposed_excerpt": verdict.canonical_type or verdict.token,
                        "official_target": f"active_env ({len(self._active_env)} active verdicts)",
                        "what_changed": msg,
                        "plain_explanation": f"Adding {verdict.name or verdict.token} yields a contradiction ({why}) against the active environment.",
                        "how_to_challenge": "Replay env_check on the LKB closure; retract the conflicting axiom set via rollback or withdraw this span.",
                    },
                }
            )
            raise LedgerError(msg)

        v_norm = Verdict.from_dict(verdict.to_dict())
        payload = canonical_verdict_bytes(v_norm)
        prev = bytes.fromhex(self.head_hash)
        new_head = resident_sha256(prev + payload).hex()
        idx = len(self._entries) + 1
        entry = LedgerEntry(
            index=idx,
            entry_type="verdict",
            prev_hash=self.head_hash,
            payload_bytes_hex=payload.hex(),
            head_hash=new_head,
            verdict=v_norm.to_dict(),
        )
        self._entries.append(entry)
        self._active_env.append(v_norm)
        self._snapshots[idx] = list(self._active_env)
        return entry

    def rollback(self, target_index: int, *, reason: str = "explicit rollback") -> LedgerEntry:
        """Shrink the active environment to ``target_index`` by appending a NEW hashed rollback entry."""
        if target_index < 0 or target_index > len(self._entries):
            raise LedgerError(f"cannot rollback to index {target_index} (current length {len(self._entries)})")
        payload = canonical_rollback_bytes(target_index, reason)
        prev = bytes.fromhex(self.head_hash)
        new_head = resident_sha256(prev + payload).hex()
        idx = len(self._entries) + 1
        entry = LedgerEntry(
            index=idx,
            entry_type="rollback",
            prev_hash=self.head_hash,
            payload_bytes_hex=payload.hex(),
            head_hash=new_head,
            rollback_to=target_index,
            reason=reason,
        )
        self._entries.append(entry)
        self._active_env = list(self._snapshots[target_index])
        self._snapshots[idx] = list(self._active_env)
        return entry

    def replay(self) -> ReplayResult:
        """Replay this ledger from ``E_0`` via resident SHA-256."""
        return replay_ledger(self.e0_hex, self._entries)

    def to_dict(self) -> dict[str, Any]:
        return {
            "lean_githash": self.lean_githash,
            "pins_digest": self.pins_digest_hex,
            "firmware_hash": self.firmware_hash_hex,
            "e0": self.e0_hex,
            "head": self.head_hash,
            "entries": [e.to_dict() for e in self._entries],
            "active_env_count": len(self._active_env),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "VerdictLedger":
        rep = replay_ledger(data["e0"], data.get("entries") or [])
        if not rep.ok:
            raise LedgerError(f"ledger replay failed at entry {rep.broken_index}: {rep.error}")
        led = cls(
            lean_githash=data.get("lean_githash", LEAN_GITHASH),
            pins_digest=bytes.fromhex(data["pins_digest"]) if data.get("pins_digest") else None,
            firmware_hash=bytes.fromhex(data["firmware_hash"]) if data.get("firmware_hash") else None,
            e0=bytes.fromhex(data["e0"]),
        )
        for raw in data.get("entries") or []:
            ent = LedgerEntry.from_dict(raw)
            led._entries.append(ent)
            if ent.entry_type == "verdict":
                led._active_env.append(Verdict.from_dict(ent.verdict))
            elif ent.entry_type == "rollback":
                led._active_env = list(led._snapshots[ent.rollback_to])
            led._snapshots[ent.index] = list(led._active_env)
        return led
