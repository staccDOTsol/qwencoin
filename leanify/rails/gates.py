"""Leanify/1 Runtime Gates (Custody, Vote, Position) and Kernel Executor Bridge (§6.6).

Enforces:
- **Custody gate (spec/02 §6)**: node signs only if BIP340 signature verification
  trace AND ``permitted(payload)`` trace accept, AND signed bytes include the
  warrant hash.
- **Vote gate (spec/02 §6)**: node refuses to gossip any vote without a ``derived``
  ``valid_vote`` verdict.
- **Position gate (spec/04, spec/05, spec/06)**: every position certificate must
  carry ``(channel, collapse, intensity)``; omitted transport is ``unspecified``
  (NEVER silently promoted to ``tor``); clearnet dials, addr advertisements, and
  clearnet seed ``157.157.221.29:56877`` MUST write ``clearnet``; ``queued != inscribed``
  and ``mempool != spent``.
"""
from __future__ import annotations

import inspect
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from leanify import lkb as _lkb

from .channel import ClaimChannel, Verdict, parse_verdict_lines
from .spec import CLEARNET_SEED_ADDR, KNOWN_CLEARNET_SEEDS, PUBLIC_CLEARNET_SEED

VALID_INTENSITIES = frozenset({"Hold", "Endorse", "Exercise", "hold", "endorse", "exercise"})
VALID_TRANSPORTS = frozenset({"tor", "clearnet"})
CLEARNET_ACTIONS = frozenset({"clearnet_dial", "addr_advertise", "addr_advertisement", "addr_gossip", "clearnet_seed_fetch"})
CLEARNET_KINDS = frozenset({"addr_gossip", "seed_fetch"})
_GAMES_KIND_ALIAS = {
    "room": "mailbox_room",
    "graph": "graph_inscription",
    "mempool": "tx_gossip",
    "book": "spot_book",
    "seed_fetch": "addr_gossip",
}
_INTENSITY_TO_POS_KIND = {"hold": "live", "endorse": "closing", "exercise": "done"}
_INTENSITY_TO_INFO_SET = {"hold": "closed_hand", "endorse": "open_trick", "exercise": "common_knowledge"}
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _default_gate_audit_receipt(
    gate: str,
    reason: str,
    details: dict[str, Any],
) -> dict[str, Any]:
    """Attach a human-auditable challenge receipt to every refused gate (`spec/07` §5)."""
    low = reason.lower()
    if gate == "custody":
        if "warrant hash" in low:
            rule, fk, fix = "spec/02:warrant_hash_bound_in_signed_bytes", "dangling_ref", "Include the 64-hex derived warrant_hash (raw 32B or ASCII hex) inside signed_bytes before signing."
        elif "bip340" in low:
            rule, fk, fix = "spec/02:bip340_signature_verified", "wrong_reference", "Verify the BIP-340 x-only pubkey, 64-byte Schnorr signature, and exact signed_bytes against leanify.custody.verify_bip340."
        else:
            rule, fk, fix = "spec/02:permitted_payload_derived", "conflicting_rules", "Check P4IEscrow conservation, bond solvency, and BFT quorum bounds on payload via leanify.custody.check_permitted."
    elif gate == "vote":
        rule, fk, fix = "spec/02:valid_vote_derived", "dangling_ref", "Obtain a derived[] valid_vote verdict (non-equivocating height/round/block) from leanify before gossiping."
    else:
        if "unspecified" in low:
            rule, fk, fix = "spec/06:unspecified_ne_tor", "missing_word", "Set channel.transport explicitly to 'tor' or 'clearnet'; omitting transport is 'unspecified', never 'tor'."
        elif "clearnet" in low:
            rule, fk, fix = "spec/06:clearnet_move_stamps_clearnet", "wrong_reference", "Set channel.transport='clearnet' for any clearnet IP/DNS dial, addr gossip, or public clearnet seed fetch."
        elif "queued" in low or "mempool" in low or "silence" in low or "hold" in low:
            rule, fk, fix = "spec/05:channel_finality_honesty", "conflicting_rules", "Match intensity to confirmed channel finality (queued != inscribed, mempool != spent, silence != signature, hold != spend)."
        elif "collapse" in low:
            rule, fk, fix = "spec/05:explicit_identity_collapse", "missing_word", "Provide a non-empty collapse seat-to-player map in the position certificate."
        else:
            rule, fk, fix = "spec/04:position_certificate_valid", "wrong_reference", "Verify (channel, collapse, intensity) and equilibrium profile against leanify.games.validate_position_certificate."
    return {
        "rule_applied": rule,
        "site": f"gate:{gate}",
        "fault_kind": fk,
        "provenance": "mechanical_check",
        "strength": "strong",
        "enters_claim_channel": False,
        "proposed_excerpt": str(details or reason),
        "official_target": f"Leanify/1 {gate} gate invariant ({rule})",
        "what_changed": reason,
        "plain_explanation": reason,
        "how_to_challenge": fix,
    }


@dataclass(frozen=True)
class GateResult:
    allowed: bool
    gate: str
    reason: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    audit_receipt: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        if not self.allowed and self.audit_receipt is None:
            object.__setattr__(self, "audit_receipt", _default_gate_audit_receipt(self.gate, self.reason, self.details))

    def to_dict(self) -> dict[str, Any]:
        out = {
            "allowed": self.allowed,
            "gate": self.gate,
            "reason": self.reason,
            "details": self.details,
        }
        if self.audit_receipt is not None:
            out["audit_receipt"] = self.audit_receipt
        return out


def default_transport() -> str:
    """Default constructor for ``Transport`` (spec/06). Not a fallback for omitted fields."""
    return "tor"


def normalize_position_transport(raw_transport: Any) -> str:
    """Distinguish omitted transport ('unspecified') from explicit 'tor' / 'clearnet' (spec/06)."""
    if raw_transport is None:
        return "unspecified"
    s = str(raw_transport).strip().lower()
    if not s or s == "unspecified":
        return "unspecified"
    return s


def _is_clearnet_addr(addr: str) -> bool:
    s = (addr or "").strip().lower()
    if not s:
        return False
    if any(seed in s for seed in KNOWN_CLEARNET_SEEDS):
        return True
    if ".onion" in s:
        return False
    return True


def _warrant_in_signed_bytes(signed_bytes: bytes, warrant_hash: str) -> bool:
    if not _HEX64_RE.match(warrant_hash or ""):
        return False
    raw_h = bytes.fromhex(warrant_hash)
    if raw_h in signed_bytes:
        return True
    ascii_h = warrant_hash.lower().encode("ascii")
    if ascii_h in signed_bytes.lower():
        return True
    return False


def _call_optional(fn, kwargs: dict[str, Any]):
    """Invoke a peer helper passing only keyword arguments accepted by its signature."""
    sig = inspect.signature(fn)
    params = sig.parameters
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if has_var_kw:
        return fn(**kwargs)
    filtered = {k: v for k, v in kwargs.items() if k in params}
    return fn(**filtered)


def check_custody_gate(
    *,
    signed_bytes: bytes,
    warrant_hash: str,
    pubkey_hex: str | None = None,
    sig_hex: str | None = None,
    msg32_hex: str | None = None,
    payload: dict[str, Any] | None = None,
    sig_trace_ok: bool | None = None,
    permitted_trace_ok: bool | None = None,
    channel: ClaimChannel | None = None,
    use_custody_module: bool = True,
) -> GateResult:
    """Custody gate: require BIP340 trace + permitted(payload) trace + warrant hash in signed bytes."""
    if not isinstance(signed_bytes, (bytes, bytearray)):
        return GateResult(False, "custody", "signed_bytes must be bytes")
    signed_b = bytes(signed_bytes)
    if not _HEX64_RE.match(warrant_hash or ""):
        return GateResult(False, "custody", "warrant_hash must be a 64-hex SHA-256 digest")
    if not _warrant_in_signed_bytes(signed_b, warrant_hash):
        return GateResult(
            False,
            "custody",
            "warrant hash absent or mismatched in signed bytes",
            {"warrant_hash": warrant_hash},
        )

    if channel is not None:
        v = channel.by_hash.get(warrant_hash.lower()) or channel.by_hash.get(warrant_hash)
        if v is None or v.kind != "derived":
            return GateResult(
                False,
                "custody",
                "warrant hash does not match a prior derived verdict in the claim channel",
                {"warrant_hash": warrant_hash},
            )

    sig_ok = sig_trace_ok
    perm_ok = permitted_trace_ok
    custody_details: dict[str, Any] = {}

    if use_custody_module:
        try:
            from leanify import custody as _custody
        except ImportError:
            _custody = None
        if _custody is not None:
            # Prefer full end-to-end leanify.custody.check_custody_gate when all inputs are present
            if (
                sig_ok is None
                and perm_ok is None
                and pubkey_hex
                and sig_hex
                and payload is not None
                and hasattr(_custody, "check_custody_gate")
            ):
                r = _call_optional(
                    _custody.check_custody_gate,
                    {
                        "pk": pubkey_hex,
                        "sig": sig_hex,
                        "msg": bytes.fromhex(msg32_hex) if msg32_hex else signed_b,
                        "warrant_hash": warrant_hash,
                        "payload": payload,
                    },
                )
                if isinstance(r, dict):
                    ok = bool(r.get("ok") and r.get("authorized", r.get("ok")))
                    return GateResult(ok, "custody", "" if ok else str(r.get("reason", "custody gate refused")), {"custody": r})
                return GateResult(bool(r), "custody", "" if r else "leanify.custody.check_custody_gate refused")

            if sig_ok is None and pubkey_hex and sig_hex and hasattr(_custody, "verify_bip340"):
                msg_arg = bytes.fromhex(msg32_hex) if msg32_hex else signed_b
                r = _call_optional(
                    _custody.verify_bip340,
                    {"pk": pubkey_hex, "sig": sig_hex, "msg": msg_arg},
                )
                sig_ok = bool(r.get("ok") or r.get("valid")) if isinstance(r, dict) else bool(r)
                custody_details["bip340"] = r
            if perm_ok is None and payload is not None and hasattr(_custody, "check_permitted"):
                r = _call_optional(_custody.check_permitted, {"payload": payload})
                perm_ok = bool(r.get("ok") or r.get("permitted") or r.get("derived")) if isinstance(r, dict) else bool(r)
                custody_details["permitted"] = r

    if sig_ok is not True:
        return GateResult(
            False,
            "custody",
            "BIP340 signature verification trace did not accept",
            {"sig_trace_ok": sig_ok, **custody_details},
        )
    if perm_ok is not True:
        return GateResult(
            False,
            "custody",
            "permitted(payload) trace did not accept",
            {"permitted_trace_ok": perm_ok, **custody_details},
        )

    return GateResult(
        True,
        "custody",
        details={
            "warrant_hash": warrant_hash.lower(),
            "sig_trace_ok": True,
            "permitted_trace_ok": True,
            **custody_details,
        },
    )


def check_vote_gate(
    *,
    vote: dict[str, Any],
    channel: ClaimChannel | None = None,
    verdict: Verdict | None = None,
    warrant_hash: str | None = None,
    use_custody_module: bool = True,
) -> GateResult:
    """Vote gate: refuse to gossip any vote without a ``derived`` ``valid_vote`` verdict."""
    if not isinstance(vote, dict) or not vote:
        return GateResult(False, "vote", "vote payload must be a non-empty dict")

    resolved_verdict: Verdict | None = verdict
    if resolved_verdict is None and channel is not None and warrant_hash:
        resolved_verdict = channel.by_hash.get(warrant_hash) or channel.by_hash.get(warrant_hash.lower())

    custody_res: Any = None
    if use_custody_module:
        try:
            from leanify import custody as _custody
        except ImportError:
            _custody = None
        if _custody is not None and hasattr(_custody, "check_valid_vote"):
            custody_res = _call_optional(_custody.check_valid_vote, {"vote": vote})
            if isinstance(custody_res, dict):
                ok = bool(custody_res.get("ok") or custody_res.get("valid") or custody_res.get("derived"))
                if not ok:
                    return GateResult(
                        False,
                        "vote",
                        str(custody_res.get("reason") or "valid_vote kernel check rejected vote"),
                        {"custody": custody_res},
                    )
                if resolved_verdict is None and custody_res.get("verdict"):
                    raw_v = custody_res["verdict"]
                    if isinstance(raw_v, Verdict):
                        resolved_verdict = raw_v
                    elif isinstance(raw_v, dict):
                        resolved_verdict = Verdict.from_dict(raw_v)
                    elif isinstance(raw_v, str):
                        parsed = parse_verdict_lines(raw_v)
                        v0 = next((v for v in parsed if v.kind == "derived"), parsed[0] if parsed else None)
                        if v0 is not None and not v0.name:
                            thm = str(custody_res.get("theorem") or "valid_vote")
                            v0 = Verdict(
                                kind=v0.kind,
                                name=thm,
                                record=v0.record,
                                axioms=v0.axioms,
                                rule=v0.rule,
                                expr_idx=v0.expr_idx,
                                pin=v0.pin,
                                canonical_type=v0.canonical_type,
                                raw=v0.raw,
                            )
                        resolved_verdict = v0
            elif not custody_res:
                return GateResult(False, "vote", "leanify.custody.check_valid_vote rejected vote")

    if resolved_verdict is None:
        return GateResult(
            False,
            "vote",
            "missing derived valid_vote verdict; refusing to gossip vote",
        )
    if resolved_verdict.kind != "derived":
        return GateResult(
            False,
            "vote",
            f"vote verdict is {resolved_verdict.token}, not derived; refusing to gossip vote",
            {"verdict": resolved_verdict.to_dict()},
        )
    if resolved_verdict.name and "valid_vote" not in resolved_verdict.name.lower() and "vote" not in resolved_verdict.name.lower():
        return GateResult(
            False,
            "vote",
            f"verdict {resolved_verdict.name!r} is not a valid_vote theorem",
            {"verdict": resolved_verdict.to_dict()},
        )
    return GateResult(
        True,
        "vote",
        details={"verdict": resolved_verdict.to_dict(), **({"custody": custody_res} if custody_res is not None else {})},
    )


def check_position_gate(
    certificate: dict[str, Any],
    *,
    peer_addr: str | None = None,
    channel_action: str | None = None,
    use_games_module: bool = True,
) -> GateResult:
    """Position gate (spec/04–06): enforce (channel, collapse, intensity) and transport honesty."""
    if not isinstance(certificate, dict):
        return GateResult(False, "position", "position certificate must be a dict")

    for req_field in ("channel", "collapse", "intensity"):
        if req_field not in certificate or certificate[req_field] is None:
            return GateResult(
                False,
                "position",
                f"position certificate missing required field {req_field!r}",
            )

    intensity_raw = str(certificate["intensity"]).strip()
    intensity_low = intensity_raw.lower()
    if intensity_low == "talk" or str(certificate.get("kind") or "").strip().lower() == "talk":
        return GateResult(False, "position", "uncertified 'talk' is not a warranted position")
    if intensity_raw not in VALID_INTENSITIES:
        return GateResult(
            False,
            "position",
            f"invalid intensity {intensity_raw!r}; expected one of Hold/Endorse/Exercise",
        )
    intensity = intensity_low.capitalize()

    chan = certificate["channel"]
    if not isinstance(chan, dict):
        return GateResult(False, "position", "channel must be a dict with transport and kind")

    transport = normalize_position_transport(chan.get("transport"))
    if transport == "unspecified":
        return GateResult(
            False,
            "position",
            "channel transport is unspecified (omitting transport is 'unspecified', never 'tor')",
            {"transport": "unspecified"},
        )
    if transport not in VALID_TRANSPORTS:
        return GateResult(
            False,
            "position",
            f"invalid transport {transport!r}; expected 'tor' or 'clearnet'",
        )

    kind = str(chan.get("kind") or "").strip().lower()
    if not kind:
        return GateResult(False, "position", "channel missing non-empty 'kind'")

    addr = str(
        peer_addr
        or certificate.get("peer_addr")
        or certificate.get("endpoint")
        or certificate.get("seed")
        or chan.get("addr")
        or chan.get("endpoint")
        or chan.get("seed")
        or ""
    ).strip()
    action = str(
        channel_action
        or certificate.get("network_move")
        or chan.get("network_move")
        or certificate.get("action")
        or ""
    ).strip().lower()
    is_clearnet_move = (
        any(seed in addr for seed in KNOWN_CLEARNET_SEEDS)
        or action in CLEARNET_ACTIONS
        or kind in CLEARNET_KINDS
        or (bool(addr) and _is_clearnet_addr(addr))
    )
    if is_clearnet_move and transport != "clearnet":
        return GateResult(
            False,
            "position",
            f"clearnet move/seed ({addr or action or kind}) must write transport='clearnet', got {transport!r}",
            {
                "addr": addr,
                "transport": transport,
                "clearnet_seed": PUBLIC_CLEARNET_SEED if PUBLIC_CLEARNET_SEED in addr else CLEARNET_SEED_ADDR,
                "known_clearnet_seeds": list(KNOWN_CLEARNET_SEEDS),
            },
        )

    collapse = certificate["collapse"]
    if not isinstance(collapse, dict) or len(collapse) == 0:
        return GateResult(
            False,
            "position",
            "collapse must be a non-empty seat-to-player map named in the certificate",
        )

    # Channel-scoped finality invariants (spec/04, spec/05)
    if (kind == "relay_queue" or str(certificate.get("relay_status") or "").lower() == "queued") and (
        intensity == "Exercise" or certificate.get("claims_inscribed") is True or certificate.get("claimed_inscribed") is True
    ):
        return GateResult(False, "position", "broken trace: queued relay statement is not inscribed")
    if (kind in ("mempool", "tx_gossip") or str(certificate.get("tx_status") or "").lower() in ("mempool", "mempool_endorsed")) and (
        intensity == "Exercise" or certificate.get("claims_spent") is True or certificate.get("claimed_spent") is True
    ):
        return GateResult(False, "position", "broken trace: mempool transaction is not a confirmed spend")
    if certificate.get("silence_as_signature") is True or certificate.get("claimed_silent_signature") is True:
        return GateResult(False, "position", "broken trace: silence is not a signature")
    if intensity == "Hold" and (certificate.get("claims_spent") is True or certificate.get("claimed_spent") is True):
        return GateResult(False, "position", "broken trace: hold is not a spend")

    games_res: Any = None
    if use_games_module:
        try:
            from leanify import games as _games
        except ImportError:
            _games = None
        if _games is not None and hasattr(_games, "validate_position_certificate"):
            # Pass full leanify.games certificate directly, or adapt compact rails certificate.
            if "kind" in certificate and "info_set" in certificate and "enforceability" in certificate:
                gcert = dict(certificate)
            else:
                gkind = _GAMES_KIND_ALIAS.get(kind, kind)
                gchan = {"transport": transport, "kind": gkind}
                if addr:
                    gchan["endpoint"] = addr
                if action:
                    gchan["network_move"] = action
                gcol = collapse if ("name" in collapse and "assignments" in collapse) else {"name": "rails_collapse", "assignments": dict(collapse)}
                gcert = {
                    "kind": _INTENSITY_TO_POS_KIND[intensity_low],
                    "channel": gchan,
                    "collapse": gcol,
                    "intensity": intensity_low,
                    "info_set": _INTENSITY_TO_INFO_SET[intensity_low],
                    "enforceability": str(certificate.get("enforceability") or "onchain"),
                }
                for extra_k in ("game", "profile", "strength", "game_hash", "policy", "endorsements", "clock_height", "relay_status", "tx_status", "spent_utxos"):
                    if extra_k in certificate:
                        gcert[extra_k] = certificate[extra_k]
            games_res = _call_optional(
                _games.validate_position_certificate,
                {"cert": gcert, "certificate": gcert},
            )
            if isinstance(games_res, dict):
                if not games_res.get("ok", games_res.get("valid", True)):
                    errs = games_res.get("errors") or []
                    why = ", ".join(str(e) for e in errs) if errs else str(games_res.get("reason") or games_res.get("error") or "games validator rejected certificate")
                    return GateResult(
                        False,
                        "position",
                        why,
                        {"games": games_res},
                    )
            elif games_res is False:
                return GateResult(False, "position", "leanify.games.validate_position_certificate rejected certificate")

    return GateResult(
        True,
        "position",
        details={
            "transport": transport,
            "kind": kind,
            "intensity": intensity,
            "collapse_seats": sorted(collapse.keys()),
            **({"addr": addr} if addr else {}),
            **({"games": games_res} if games_res is not None else {}),
        },
    )


# ---------------------------------------------------------------------------
# Kernel / Chip Executor Bridge for Node.t_leanify
# ---------------------------------------------------------------------------

def _fragment_to_lkb(fragment: str) -> tuple[bytes, str | None]:
    """Convert hex-encoded LKB v2 or Lean export 3.1.0 NDJSON text to LKB bytes.

    Returns ``(lkb_bytes, ndjson_text_or_none)``.
    """
    s = fragment.strip()
    if not s:
        raise ValueError("empty fragment")
    compact = "".join(s.split())
    if compact.lower().startswith("0x"):
        compact = compact[2:]
    if len(compact) >= 16 and len(compact) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in compact):
        raw = bytes.fromhex(compact)
        if raw[:4] == b"LKB1":
            return raw, None
    # Otherwise treat as Lean 4 export 3.1.0 NDJSON lines.
    return _lkb.fill_meta(_lkb.pack(s.splitlines())), s


def _default_lk_bin() -> Path | None:
    env = os.environ.get("LEANIFY_LK_BIN", "").strip()
    if env and Path(env).is_file():
        return Path(env)
    for cand in (
        Path.home() / "leanify-work" / "bin" / "lk",
        Path("/root/leanify-work/bin/lk"),
    ):
        if cand.is_file():
            return cand
    return None


def execute_leanify_fragment(
    fragment: str,
    *,
    mode: str = "check",
    fuel: int = 0,
    prefer_chip: bool = False,
    shard_path: str | Path | None = None,
    elf_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run a Leanify fragment on the chip executor (``leanify.chip.exec_chip``),
    pure-step runner (``leanify.steps``), or native kernel (``lk``).
    """
    m = (mode or "check").strip().lower()
    lkb_bytes, ndjson_text = _fragment_to_lkb(fragment)

    # 1. Pure-step modes dispatched to leanify.steps if available.
    if m != "check":
        try:
            from leanify import steps as _steps
        except ImportError:
            _steps = None
        if _steps is not None and hasattr(_steps, "run_step"):
            res = _call_optional(_steps.run_step, {"lkb_bytes": lkb_bytes, "mode": m, "fuel": int(fuel or 0)})
            if isinstance(res, dict):
                return res

    # 2. Chip executor (from @baker) when preferred or explicitly configured.
    if prefer_chip or shard_path or elf_path:
        try:
            from leanify.chip import exec_chip as _exec_chip
        except ImportError:
            _exec_chip = None
        if _exec_chip is not None and hasattr(_exec_chip, "exec_lkb"):
            res = _call_optional(
                _exec_chip.exec_lkb,
                {
                    "lkb_bytes": lkb_bytes,
                    "shard_path": shard_path,
                    "elf_path": elf_path,
                    "mode": m,
                    "fuel": int(fuel or 0),
                },
            )
            if isinstance(res, dict):
                return {
                    "ok": bool(res.get("ok", res.get("exit_code", 1) == 0)),
                    "output": str(res.get("output") or "\n".join(res.get("verdicts") or [])),
                    "backend": str(res.get("backend") or "chip"),
                    "ndjson_text": ndjson_text,
                    "lkb_bytes": lkb_bytes,
                    "chip_meta": {k: v for k, v in res.items() if k not in ("output",)},
                }

    # 3. Native kernel binary `lk` (fast host-side check matching RV32/chip bit-for-bit).
    lk_bin = _default_lk_bin()
    if lk_bin is not None:
        with tempfile.NamedTemporaryFile(suffix=".lkb", delete=False) as tf:
            tf.write(lkb_bytes)
            tf_path = Path(tf.name)
        try:
            cmd = [str(lk_bin), str(tf_path), "--pins"]
            if fuel and int(fuel) > 0:
                cmd += ["--fuel", str(int(fuel))]
            if m != "check":
                mode_flag = f"--{m.replace('_', '-')}"
                cmd.append(mode_flag)
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            out_text = proc.stdout or proc.stderr
            return {
                "ok": proc.returncode == 0,
                "exit_code": proc.returncode,
                "output": out_text,
                "backend": "native_lk",
                "ndjson_text": ndjson_text,
                "lkb_bytes": lkb_bytes,
            }
        finally:
            tf_path.unlink(missing_ok=True)

    # 4. Fallback to chip executor if native lk binary is absent.
    try:
        from leanify.chip import exec_chip as _exec_chip

        res = _exec_chip.exec_lkb(lkb_bytes, mode=m, fuel=int(fuel or 0))
        return {
            "ok": bool(res.get("ok", False)),
            "output": str(res.get("output") or ""),
            "backend": str(res.get("backend") or "chip"),
            "ndjson_text": ndjson_text,
            "lkb_bytes": lkb_bytes,
        }
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(f"no Leanify kernel executor available ({type(e).__name__}: {e})")
