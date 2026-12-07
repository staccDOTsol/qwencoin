"""Public Python API for Workstream 6.5 (Games, Positions, Channels, nash_step).

Designed for `leanify/rails/` (`@rails`) and external callers to:
  1. Check or find exact Nash equilibria (`check_nash`, `find_nash`) via native C
     `nash_step` or the exact Python `fractions.Fraction` reference (`ref.py`).
  2. Validate Position certificates (`validate_position_certificate`) enforcing
     Specs 03 through 06:
       - Explicit `channel.transport` (`"tor"` or `"clearnet"`; omitting is
         `"unspecified"`, NEVER `"tor"`).
       - Clearnet moves (clearnet dial, addr gossip, public seed
         `157.157.221.29:56877`) MUST write `"clearnet"`.
       - Explicit `collapse` (seats -> Player) beside transport.
       - Intensity / Position consistency (`live` -> `hold`, `closing` -> `endorse`,
         `done` -> `exercise`), finite menu, OpenTrick count < k, decaying clock,
         conflicting UTXO tricks, silence != signature, hold != spend,
         queued != inscribed, mempool != spent, and onchain vs offchain tags.
"""

from __future__ import annotations

from fractions import Fraction
from typing import Any, Sequence

from . import ref
from .ref import Game, encode_game, game_hash

PUBLIC_CLEARNET_SEED = "157.157.221.30:21561"
KNOWN_CLEARNET_SEEDS = ("157.157.221.30:21561", "157.157.221.29:56877")
TRANSPORT_DEFAULT = "tor"
VALID_TRANSPORTS = ("tor", "clearnet")
VALID_CHANNEL_KINDS = (
    "tx_gossip",
    "block_relay",
    "addr_gossip",
    "graph_inscription",
    "relay_queue",
    "bond_vouch_tip",
    "mailbox_room",
    "spot_book",
    "perps_book",
    "chain",
)
VALID_POSITION_KINDS = ("talk", "live", "closing", "done")
VALID_INTENSITIES = ("hold", "endorse", "exercise")
VALID_INFO_SETS = ("closed_hand", "open_trick", "common_knowledge")
VALID_ENFORCEABILITIES = ("onchain", "offchain")
CLEARNET_MOVES = ("clearnet_dial", "addr_gossip", "addr_advertisement", "clearnet_seed_fetch")


def check_nash(
    game: Game | dict[str, Any],
    profile: dict[str, Any] | Sequence[int],
    strength: dict[str, Any] | str,
    *,
    backend: str = "auto",
) -> dict[str, Any]:
    """Check an equilibrium claim for `(game, profile, strength)`.

    `backend`: `"auto"` (native C `nash_step` if present, else Python `Fraction`),
    `"c"`, `"python"`, or `"both"` (asserts C and Python agree).
    """
    g = Game.from_obj(game)
    st = ref.normalize_strength(strength)
    ghash = g.game_hash()

    use_c = backend in ("c", "both") or (backend == "auto" and ref.default_c_binary() is not None)
    use_py = backend in ("python", "both") or not use_c

    c_res: dict[str, Any] | None = None
    py_ok: bool | None = None

    if use_c:
        pkt = ref.encode_packet_check(g, profile, st)
        c_res = ref.run_c_packet(pkt)
    if use_py:
        py_ok = ref.check(g, profile, st)

    if backend == "both":
        assert c_res is not None and py_ok is not None
        if c_res.get("reason") != "overflow" and c_res["ok"] != py_ok:
            raise AssertionError(f"C/Python mismatch: c={c_res} py={py_ok}")
        if "hash" in c_res and c_res["hash"] != ghash:
            raise AssertionError(f"hash mismatch: c={c_res['hash']} py={ghash}")

    if c_res is not None:
        return {
            "ok": c_res["ok"],
            "verdict": c_res.get("verdict", "REJECT(unknown)"),
            "reason": c_res.get("reason"),
            "game_hash": c_res.get("hash", ghash),
            "strength": st,
            "backend": "c" if backend != "both" else "both",
        }

    assert py_ok is not None
    return {
        "ok": py_ok,
        "verdict": "ACCEPT" if py_ok else "REJECT(not_equilibrium)",
        "reason": None if py_ok else "not_equilibrium",
        "game_hash": ghash,
        "strength": st,
        "backend": "python",
    }


def find_nash(
    game: Game | dict[str, Any],
    *,
    mode: str = "pure",
    max_k: int = 2,
    backend: str = "auto",
) -> dict[str, Any]:
    """Find and re-check a PureNash (`mode='pure'`) or MixedNash (`mode='mixed'`)."""
    g = Game.from_obj(game)
    ghash = g.game_hash()
    use_c = backend == "c" or (backend == "auto" and ref.default_c_binary() is not None)

    if mode == "pure":
        if use_c:
            pkt = ref.encode_packet_find_pure(g)
            c_res = ref.run_c_packet(pkt)
            prof = (
                [int(x) for x in c_res["profile"].split(",")]
                if c_res.get("found") == "1" and c_res.get("profile")
                else None
            )
            return {
                "found": c_res.get("found") == "1",
                "profile": {"kind": "pure", "actions": prof} if prof is not None else None,
                "verdict": c_res.get("verdict", "NONE"),
                "game_hash": c_res.get("hash", ghash),
                "backend": "c",
            }
        prof = ref.find_pure_nash(g)
        return {
            "found": prof is not None,
            "profile": {"kind": "pure", "actions": prof} if prof is not None else None,
            "verdict": "ACCEPT" if prof is not None else "NONE",
            "game_hash": ghash,
            "backend": "python",
        }

    if mode == "mixed":
        if use_c:
            pkt = ref.encode_packet_find_mixed(g, max_k)
            c_res = ref.run_c_packet(pkt)
            if c_res.get("found") == "1":
                xs = [str(Fraction(s)) for s in c_res["x"].split(",")]
                ys = [str(Fraction(s)) for s in c_res["y"].split(",")]
                prof = {"kind": "mixed", "p0": xs, "p1": ys}
            else:
                prof = None
            return {
                "found": c_res.get("found") == "1",
                "profile": prof,
                "verdict": c_res.get("verdict", "NONE"),
                "game_hash": c_res.get("hash", ghash),
                "backend": "c",
            }
        xy = ref.find_mixed_nash(g, max_k)
        if xy is None:
            return {
                "found": False,
                "profile": None,
                "verdict": "NONE",
                "game_hash": ghash,
                "backend": "python",
            }
        xs = [str(v) for v in xy[0]]
        ys = [str(v) for v in xy[1]]
        return {
            "found": True,
            "profile": {"kind": "mixed", "p0": xs, "p1": ys},
            "verdict": "ACCEPT",
            "game_hash": ghash,
            "backend": "python",
        }

    raise ValueError(f"unknown find_nash mode: {mode!r}")


def _policy_threshold_at(policy: dict[str, Any], clock_height: int) -> int | None:
    pkind = policy.get("kind")
    if pkind == "k_of_n":
        k = int(policy.get("k", 0))
        return k if k > 0 else None
    if pkind == "k_of_k":
        parties = policy.get("parties") or []
        return len(parties) if len(parties) > 0 else None
    if pkind == "decaying":
        stages = policy.get("stages") or []
        unlocked = [s for s in stages if int(s["unlock_height"]) <= clock_height]
        if not unlocked:
            return None
        best = max(unlocked, key=lambda s: int(s["unlock_height"]))
        k = int(best["threshold"])
        return k if k > 0 else None
    return None


def _count_valid_endorsements(policy: dict[str, Any], endorsements: dict[Any, Any]) -> int:
    parties = list(dict.fromkeys(policy.get("parties") or []))
    tid = policy.get("trick_id")
    comm = policy.get("tree_commitment")
    cnt = 0
    for p in parties:
        w = endorsements.get(p) if p in endorsements else endorsements.get(str(p))
        if w is None:
            continue
        if isinstance(w, dict):
            sig = w.get("sig") or w.get("sig_tag") or ""
            if not sig:
                continue
            if tid is not None and w.get("trick_id") is not None and w.get("trick_id") != tid:
                continue
            if comm is not None and w.get("commitment") is not None and w.get("commitment") != comm:
                continue
            cnt += 1
    return cnt


def validate_position_certificate(
    cert: dict[str, Any],
    *,
    check_equilibrium: bool = True,
    backend: str = "auto",
) -> dict[str, Any]:
    """Validate a Position certificate against Specs 03, 04, 05, and 06.

    Returns a structured verdict dict:
      `{"ok": bool, "verdict": "ACCEPT"|"REJECT", "errors": [...], ...}`.
    """
    errors: list[str] = []
    kind = cert.get("kind")
    if kind not in VALID_POSITION_KINDS:
        errors.append("invalid_position_kind")
        return {
            "ok": False,
            "verdict": "REJECT",
            "errors": errors,
            "kind": kind,
            "channel": None,
            "collapse": None,
            "intensity": None,
            "game_hash": None,
        }

    if kind == "talk":
        errors.append("talk_is_uncertified_speech")
        return {
            "ok": False,
            "verdict": "REJECT",
            "errors": errors,
            "kind": "talk",
            "channel": cert.get("channel"),
            "collapse": cert.get("collapse"),
            "intensity": None,
            "game_hash": None,
        }

    # 1. Channel & Transport (Spec 05 & 06)
    ch = cert.get("channel")
    transport: str | None = None
    ch_kind: str | None = None
    if not isinstance(ch, dict):
        errors.append("missing_channel")
    else:
        ch_kind = ch.get("kind")
        if ch_kind not in VALID_CHANNEL_KINDS:
            errors.append("invalid_channel_kind")
        raw_t = ch.get("transport")
        if raw_t is None or raw_t == "" or raw_t == "unspecified":
            transport = "unspecified"
            errors.append("transport_unspecified_not_tor")
        elif raw_t not in VALID_TRANSPORTS:
            transport = str(raw_t)
            errors.append("invalid_transport")
        else:
            transport = raw_t

        # Clearnet actions and public clearnet seed MUST write "clearnet"
        move = cert.get("network_move") or ch.get("network_move")
        endpoint = str(cert.get("endpoint") or ch.get("endpoint") or cert.get("seed") or "")
        is_clearnet_move = (
            move in CLEARNET_MOVES
            or ch_kind == "addr_gossip"
            or any(s in endpoint for s in KNOWN_CLEARNET_SEEDS)
            or (bool(endpoint) and ".onion" not in endpoint.lower() and ":" in endpoint)
        )
        if is_clearnet_move and transport != "clearnet":
            errors.append("clearnet_move_must_write_clearnet")

    # 2. Identity Collapse (Spec 05 & 06)
    col = cert.get("collapse")
    if not isinstance(col, dict) or not col.get("name") or "assignments" not in col:
        errors.append("missing_identity_collapse")

    # 3. Intensity & Position Kind Consistency (Spec 04)
    intensity = cert.get("intensity")
    expected_intensity = {"live": "hold", "closing": "endorse", "done": "exercise"}[kind]
    if intensity not in VALID_INTENSITIES:
        errors.append("invalid_intensity")
    elif intensity != expected_intensity:
        if kind == "live" and intensity == "exercise":
            errors.append("hold_is_not_spend")
        else:
            errors.append("intensity_kind_mismatch")

    # 4. InfoSet & Enforceability (Spec 04)
    info_set = cert.get("info_set")
    if info_set not in VALID_INFO_SETS:
        errors.append("invalid_info_set")

    enforceability = cert.get("enforceability")
    if enforceability not in VALID_ENFORCEABILITIES:
        errors.append("invalid_enforceability")
    elif cert.get("unenforceable_punishment") and enforceability != "offchain":
        errors.append("unenforceable_leaf_must_be_offchain")

    # 5. Broken Channel Traces (Spec 05)
    relay_status = cert.get("relay_status")
    if relay_status == "queued" and (kind == "done" or cert.get("claimed_inscribed")):
        errors.append("queued_is_not_inscribed")

    tx_status = cert.get("tx_status")
    if tx_status in ("mempool", "mempool_endorsed") and (
        kind == "done" or cert.get("claimed_spent")
    ):
        errors.append("mempool_is_not_spent")

    # 6. Policy / OpenTrick / Witnesses / Conflicting Tricks (Spec 04)
    policy = cert.get("policy")
    if isinstance(policy, dict):
        menu = policy.get("menu")
        if not isinstance(menu, list) or len(menu) == 0:
            errors.append("finite_menu_required")

        clock_height = int(cert.get("clock_height", 0))
        active_k = _policy_threshold_at(policy, clock_height)
        endorsements = cert.get("endorsements")
        if not isinstance(endorsements, dict):
            endorsements = {}

        if cert.get("claimed_silent_signature"):
            errors.append("silence_is_not_signature")

        count = _count_valid_endorsements(policy, endorsements)
        if kind == "closing":
            if active_k is None:
                errors.append("decaying_clock_locked_hold_only")
            elif count >= active_k:
                errors.append("open_trick_must_have_count_lt_k")
        elif kind == "done":
            if active_k is None:
                errors.append("decaying_clock_locked_hold_only")
            elif count < active_k:
                errors.append("insufficient_witnesses_for_done")

        # Conflicting UTXO tricks
        spent_utxos = cert.get("spent_utxos")
        if kind == "done" and isinstance(spent_utxos, dict) and "utxo_id" in policy:
            utxo_key = policy["utxo_id"]
            prev = spent_utxos.get(utxo_key)
            if prev is None:
                prev = spent_utxos.get(str(utxo_key))
            if prev is not None and prev != policy.get("trick_id"):
                errors.append("conflicting_trick_already_exercised")

    # 7. Equilibrium & Game Hash (Spec 03)
    computed_hash: str | None = cert.get("game_hash")
    if check_equilibrium and "game" in cert and "profile" in cert and "strength" in cert:
        try:
            eq_res = check_nash(cert["game"], cert["profile"], cert["strength"], backend=backend)
            computed_hash = eq_res["game_hash"]
            if cert.get("game_hash") and cert["game_hash"] != computed_hash:
                errors.append("game_hash_mismatch")
            if not eq_res["ok"]:
                errors.append("equilibrium_check_failed")
        except Exception as exc:
            errors.append(f"equilibrium_error:{exc}")
    elif check_equilibrium and ("game" in cert or "profile" in cert or "strength" in cert):
        errors.append("incomplete_equilibrium_certificate")

    ok = len(errors) == 0
    return {
        "ok": ok,
        "verdict": "ACCEPT" if ok else "REJECT",
        "errors": errors,
        "kind": kind,
        "channel": {"transport": transport, "kind": ch_kind} if isinstance(ch, dict) else None,
        "collapse": col if isinstance(col, dict) else None,
        "intensity": intensity,
        "game_hash": computed_hash,
    }


__all__ = [
    "Game",
    "PUBLIC_CLEARNET_SEED",
    "TRANSPORT_DEFAULT",
    "VALID_TRANSPORTS",
    "VALID_CHANNEL_KINDS",
    "VALID_POSITION_KINDS",
    "VALID_INTENSITIES",
    "VALID_INFO_SETS",
    "VALID_ENFORCEABILITIES",
    "encode_game",
    "game_hash",
    "check_nash",
    "find_nash",
    "validate_position_certificate",
    "ref",
]
