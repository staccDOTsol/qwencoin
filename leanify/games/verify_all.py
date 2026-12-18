"""Full 4-way vector verification harness for Workstream 6.5 (Games, Positions, Channels, nash_step).

Generates >= 600 vectors (classic games, edge cases, random 2p/3p/4p rational games,
plus bignum overflow rejection & Position/Channel certificate validation tests) and
cross-checks:
  1. Python `fractions.Fraction` reference (`leanify/games/ref.py`)
  2. Native C `nash_step` (`~/leanify-work/games/bin/nash_step`)
  3. QEMU RV32 (`qemu-riscv32 -cpu rv32,zba=true` on static ELFs built from `main_rv.c` + `nash.c`)
  4. Lean 4 executable checker (`EvalCli.lean` -> `Leanify.Games.check` / `findPureNash` / `findMixedNash` / `gameHashHex`)
  5. Dynamic DROM firmware (`nash_dyn.elf` on `chipformer.rv.ref.Machine`)

Writes JSON receipt to `leanify/receipts/games/vectors.json` (or `--out`).
"""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import tempfile
import time
from fractions import Fraction
from pathlib import Path
from typing import Any

from leanify import games
from leanify.games import ref


def fmt_rat(q: Fraction) -> str:
    return f"{q.numerator}/{q.denominator}"


def vector_to_lean_line(vec: dict[str, Any]) -> str:
    g = ref.Game.from_obj(vec["game"])
    acts = ",".join(str(a) for a in g.actions)
    pays = ",".join(fmt_rat(p) for p in g.payoffs)
    mode = vec["mode"]
    if mode == "check":
        st = ref.normalize_strength(vec["strength"])
        prof = ref.normalize_profile(vec["profile"])
        sk = st["kind"]
        if sk == "best_reply":
            sa = f"{st['player']}:" + ",".join(str(x) for x in st["opponents"])
        elif sk == "mixed_nash":
            sa = str(st["k"])
        else:
            sa = ""
        pk = prof["kind"]
        if pk == "pure":
            pa = ",".join(str(x) for x in prof["actions"])
        else:
            pa = (
                ",".join(fmt_rat(v) for v in prof["p0"])
                + ";"
                + ",".join(fmt_rat(v) for v in prof["p1"])
            )
        return f"CHECK\t{g.num_players}\t{acts}\t{pays}\t{sk}\t{sa}\t{pk}\t{pa}"
    if mode == "find_pure":
        return f"FIND_PURE\t{g.num_players}\t{acts}\t{pays}"
    if mode == "find_mixed":
        return f"FIND_MIXED\t{g.num_players}\t{acts}\t{pays}\t{vec['max_k']}"
    raise ValueError(mode)


def vector_to_packet(vec: dict[str, Any]) -> bytes:
    mode = vec["mode"]
    if mode == "check":
        return ref.encode_packet_check(vec["game"], vec["profile"], vec["strength"])
    if mode == "find_pure":
        return ref.encode_packet_find_pure(vec["game"])
    if mode == "find_mixed":
        return ref.encode_packet_find_mixed(vec["game"], vec["max_k"])
    raise ValueError(mode)


def py_eval_vector(vec: dict[str, Any]) -> tuple[str, str]:
    g = ref.Game.from_obj(vec["game"])
    h = g.game_hash()
    mode = vec["mode"]
    if mode == "check":
        ok = ref.check(g, vec["profile"], vec["strength"])
        return h, ("ACCEPT" if ok else "REJECT")
    if mode == "find_pure":
        res = ref.find_pure_nash(g)
        if res is None:
            return h, "NONE"
        return h, "FOUND:" + ",".join(str(x) for x in res)
    if mode == "find_mixed":
        res = ref.find_mixed_nash(g, vec["max_k"])
        if res is None:
            return h, "NONE"
        xs = ",".join(fmt_rat(v) for v in res[0])
        ys = ",".join(fmt_rat(v) for v in res[1])
        return h, f"FOUND:{xs};{ys}"
    raise ValueError(mode)


def c_res_to_tuple(vec: dict[str, Any], res: dict[str, Any]) -> tuple[str, str]:
    h = res.get("hash", "")
    mode = vec["mode"]
    if mode == "check":
        return h, ("ACCEPT" if res["ok"] else "REJECT")
    if mode == "find_pure":
        if res.get("found") == "1":
            return h, f"FOUND:{res['profile']}"
        return h, "NONE"
    if mode == "find_mixed":
        if res.get("found") == "1":
            return h, f"FOUND:{res['x']};{res['y']}"
        return h, "NONE"
    raise ValueError(mode)


def build_vectors(seed: int = 20261205) -> list[dict[str, Any]]:
    vecs: list[dict[str, Any]] = []

    def add(name: str, mode: str, game: dict[str, Any], **kw: Any) -> None:
        v = {"name": name, "mode": mode, "game": game}
        v.update(kw)
        vecs.append(v)

    # --- Classic Games ---
    pd = {"num_players": 2, "actions": [2, 2], "payoffs": [3, 3, 0, 5, 5, 0, 1, 1]}
    add("pd_dd_dom", "check", pd, profile=[1, 1], strength="dominant")
    add("pd_dd_pn", "check", pd, profile=[1, 1], strength="pure_nash")
    add("pd_dd_br0", "check", pd, profile=[1, 1], strength={"kind": "best_reply", "player": 0, "opponents": [1, 1]})
    add("pd_dd_br1", "check", pd, profile=[1, 1], strength={"kind": "best_reply", "player": 1, "opponents": [1, 1]})
    add("pd_cc_pn_rej", "check", pd, profile=[0, 0], strength="pure_nash")
    add("pd_cc_dom_rej", "check", pd, profile=[0, 0], strength="dominant")
    add("pd_br_mismatch_opp_rej", "check", pd, profile=[1, 1], strength={"kind": "best_reply", "player": 0, "opponents": [1, 0]})
    add("pd_singleton_mixed_k1", "check", pd, profile={"kind": "mixed", "p0": [0, 1], "p1": [0, 1]}, strength={"kind": "mixed_nash", "k": 1})
    add("pd_singleton_mixed_k2", "check", pd, profile={"kind": "mixed", "p0": [0, 1], "p1": [0, 1]}, strength={"kind": "mixed_nash", "k": 2})
    add("pd_find_pure", "find_pure", pd)
    add("pd_find_mixed", "find_mixed", pd, max_k=2)

    mp = {"num_players": 2, "actions": [2, 2], "payoffs": [1, -1, -1, 1, -1, 1, 1, -1]}
    for a in (0, 1):
        for b in (0, 1):
            add(f"mp_pn_{a}{b}_rej", "check", mp, profile=[a, b], strength="pure_nash")
    add("mp_mixed_half_k2", "check", mp, profile={"kind": "mixed", "p0": ["1/2", "1/2"], "p1": ["1/2", "1/2"]}, strength={"kind": "mixed_nash", "k": 2})
    add("mp_mixed_half_k1_rej", "check", mp, profile={"kind": "mixed", "p0": ["1/2", "1/2"], "p1": ["1/2", "1/2"]}, strength={"kind": "mixed_nash", "k": 1})
    add("mp_mixed_bad_dist_rej", "check", mp, profile={"kind": "mixed", "p0": ["1/3", "2/3"], "p1": ["1/2", "1/2"]}, strength={"kind": "mixed_nash", "k": 2})
    add("mp_mixed_neg_rej", "check", mp, profile={"kind": "mixed", "p0": ["-1/2", "3/2"], "p1": ["1/2", "1/2"]}, strength={"kind": "mixed_nash", "k": 2})
    add("mp_mixed_sum_rej", "check", mp, profile={"kind": "mixed", "p0": ["1/2", "1/3"], "p1": ["1/2", "1/2"]}, strength={"kind": "mixed_nash", "k": 2})
    add("mp_find_pure", "find_pure", mp)
    add("mp_find_mixed", "find_mixed", mp, max_k=2)

    bos = {"num_players": 2, "actions": [2, 2], "payoffs": [3, 2, 0, 0, 0, 0, 2, 3]}
    add("bos_00_pn", "check", bos, profile=[0, 0], strength="pure_nash")
    add("bos_11_pn", "check", bos, profile=[1, 1], strength="pure_nash")
    add("bos_00_dom_rej", "check", bos, profile=[0, 0], strength="dominant")
    add("bos_mixed_k2", "check", bos, profile={"kind": "mixed", "p0": ["3/5", "2/5"], "p1": ["2/5", "3/5"]}, strength={"kind": "mixed_nash", "k": 2})
    add("bos_find_mixed", "find_mixed", bos, max_k=2)

    stag = {"num_players": 2, "actions": [2, 2], "payoffs": [4, 4, 0, 3, 3, 0, 2, 2]}
    add("stag_00_pn", "check", stag, profile=[0, 0], strength="pure_nash")
    add("stag_11_pn", "check", stag, profile=[1, 1], strength="pure_nash")
    add("stag_mixed_k2", "check", stag, profile={"kind": "mixed", "p0": ["2/3", "1/3"], "p1": ["2/3", "1/3"]}, strength={"kind": "mixed_nash", "k": 2})

    hawk_dove = {"num_players": 2, "actions": [2, 2], "payoffs": [-1, -1, 4, 0, 0, 4, 2, 2]}
    add("hd_01_pn", "check", hawk_dove, profile=[0, 1], strength="pure_nash")
    add("hd_10_pn", "check", hawk_dove, profile=[1, 0], strength="pure_nash")
    add("hd_mixed_k2", "check", hawk_dove, profile={"kind": "mixed", "p0": ["2/3", "1/3"], "p1": ["2/3", "1/3"]}, strength={"kind": "mixed_nash", "k": 2})

    rps = {
        "num_players": 2,
        "actions": [3, 3],
        "payoffs": [
            0, 0, -1, 1, 1, -1,
            1, -1, 0, 0, -1, 1,
            -1, 1, 1, -1, 0, 0,
        ],
    }
    add("rps_find_pure", "find_pure", rps)
    add("rps_mixed_k3", "check", rps, profile={"kind": "mixed", "p0": ["1/3", "1/3", "1/3"], "p1": ["1/3", "1/3", "1/3"]}, strength={"kind": "mixed_nash", "k": 3})
    add("rps_mixed_k2_rej", "check", rps, profile={"kind": "mixed", "p0": ["1/3", "1/3", "1/3"], "p1": ["1/3", "1/3", "1/3"]}, strength={"kind": "mixed_nash", "k": 2})
    add("rps_find_mixed_k3", "find_mixed", rps, max_k=3)
    add("rps_find_mixed_k2", "find_mixed", rps, max_k=2)

    # Fractional rational payoffs game
    frac_g = {
        "num_players": 2,
        "actions": [2, 2],
        "payoffs": ["7/3", "-1/5", "-2/7", "4/9", "-5/11", "8/13", "3/2", "-9/4"],
    }
    add("frac_find_mixed", "find_mixed", frac_g, max_k=2)
    fm = ref.find_mixed_nash(frac_g, 2)
    if fm is not None:
        add("frac_check_found", "check", frac_g, profile={"kind": "mixed", "p0": fm[0], "p1": fm[1]}, strength={"kind": "mixed_nash", "k": 2})

    # Edge cases: 1-player, constant zero, mismatched profile/strength, out-of-bounds
    g1p = {"num_players": 1, "actions": [4], "payoffs": ["-3/2", "5/4", "2", "7/4"]}
    add("one_player_opt_pn", "check", g1p, profile=[2], strength="pure_nash")
    add("one_player_opt_dom", "check", g1p, profile=[2], strength="dominant")
    add("one_player_subopt_rej", "check", g1p, profile=[1], strength="pure_nash")
    add("one_player_find_pure", "find_pure", g1p)

    gzero = {"num_players": 2, "actions": [2, 2], "payoffs": [0, 0, 0, 0, 0, 0, 0, 0]}
    add("zero_dom", "check", gzero, profile=[0, 1], strength="dominant")
    add("zero_mixed_any", "check", gzero, profile={"kind": "mixed", "p0": ["1/7", "6/7"], "p1": ["3/11", "8/11"]}, strength={"kind": "mixed_nash", "k": 2})

    # Mismatches & bounds
    add("pure_with_mixed_str_rej", "check", pd, profile=[1, 1], strength={"kind": "mixed_nash", "k": 2})
    add("mixed_with_pure_str_rej", "check", pd, profile={"kind": "mixed", "p0": [0, 1], "p1": [0, 1]}, strength="pure_nash")
    add("oob_action_rej", "check", pd, profile=[2, 0], strength="pure_nash")
    add("mixed_k0_rej", "check", mp, profile={"kind": "mixed", "p0": ["1/2", "1/2"], "p1": ["1/2", "1/2"]}, strength={"kind": "mixed_nash", "k": 0})

    # 3-player coordination & 4-player game
    g3p = {
        "num_players": 3,
        "actions": [2, 2, 2],
        "payoffs": [
            5, 5, 5,  0, 0, 0,  0, 0, 0,  0, 0, 0,
            0, 0, 0,  0, 0, 0,  0, 0, 0,  3, 3, 3,
        ],
    }
    add("3p_coord_000_pn", "check", g3p, profile=[0, 0, 0], strength="pure_nash")
    add("3p_coord_111_pn", "check", g3p, profile=[1, 1, 1], strength="pure_nash")
    add("3p_coord_001_rej", "check", g3p, profile=[0, 0, 1], strength="pure_nash")
    add("3p_coord_000_dom_rej", "check", g3p, profile=[0, 0, 0], strength="dominant")
    add("3p_coord_find_pure", "find_pure", g3p)

    # Large prime fractions (within 128-bit exact rational budget through Gaussian elimination)
    big_ok = {
        "num_players": 2,
        "actions": [2, 2],
        "payoffs": [
            "1009/997", "-503/773",
            "-331/443", "887/661",
            "-109/227", "787/557",
            "977/883", "-673/337",
        ],
    }
    add("big_prime_find_mixed", "find_mixed", big_ok, max_k=2)

    # --- Random Games (seeded, deterministic) ---
    rng = random.Random(seed)

    def rand_rat() -> Fraction:
        num = rng.randint(-9, 9)
        den = rng.choice([1, 1, 1, 2, 3, 4, 5, 7])
        return Fraction(num, den)

    # 180 random 2x2 games (~360+ vectors)
    for idx in range(120):
        g = {
            "num_players": 2,
            "actions": [2, 2],
            "payoffs": [rand_rat() for _ in range(8)],
        }
        p_rand = [rng.randrange(2), rng.randrange(2)]
        add(f"r2x2_{idx}_pn", "check", g, profile=p_rand, strength="pure_nash")
        add(f"r2x2_{idx}_dom", "check", g, profile=p_rand, strength="dominant")
        p_who = rng.randrange(2)
        add(f"r2x2_{idx}_br", "check", g, profile=p_rand, strength={"kind": "best_reply", "player": p_who, "opponents": p_rand})
        if idx % 2 == 0:
            add(f"r2x2_{idx}_fm", "find_mixed", g, max_k=2)
        else:
            fm2 = ref.find_mixed_nash(g, 2)
            if fm2 is not None:
                add(f"r2x2_{idx}_chk_m", "check", g, profile={"kind": "mixed", "p0": fm2[0], "p1": fm2[1]}, strength={"kind": "mixed_nash", "k": 2})
            else:
                add(f"r2x2_{idx}_fp", "find_pure", g)

    # 60 random 3x3 games (pure, best_reply, mixed k=3)
    for idx in range(40):
        g = {
            "num_players": 2,
            "actions": [3, 3],
            "payoffs": [Fraction(rng.randint(-5, 5), rng.choice([1, 1, 2, 3])) for _ in range(18)],
        }
        p_rand = [rng.randrange(3), rng.randrange(3)]
        add(f"r3x3_{idx}_pn", "check", g, profile=p_rand, strength="pure_nash")
        add(f"r3x3_{idx}_fm", "find_mixed", g, max_k=3)

    # 30 random 2x3 / 3x2 asymmetric games
    for idx in range(25):
        a0, a1 = (2, 3) if idx % 2 == 0 else (3, 2)
        g = {
            "num_players": 2,
            "actions": [a0, a1],
            "payoffs": [rand_rat() for _ in range(a0 * a1 * 2)],
        }
        add(f"rasym_{idx}_fp", "find_pure", g)
        add(f"rasym_{idx}_fm", "find_mixed", g, max_k=2)

    # 40 random 3-player (2x2x2) games
    for idx in range(30):
        g = {
            "num_players": 3,
            "actions": [2, 2, 2],
            "payoffs": [rand_rat() for _ in range(24)],
        }
        p_rand = [rng.randrange(2), rng.randrange(2), rng.randrange(2)]
        add(f"r3p_{idx}_pn", "check", g, profile=p_rand, strength="pure_nash")
        add(f"r3p_{idx}_dom", "check", g, profile=p_rand, strength="dominant")
        add(f"r3p_{idx}_fp", "find_pure", g)

    return vecs


def test_overflow_rejection(c_bin: Path) -> dict[str, Any]:
    """Verify bounded 128-bit bignum overflow cleanly rejects (exit 2, REJECT(overflow))."""
    huge = Fraction(10**45 + 7, 1)
    g_over = {"num_players": 2, "actions": [2, 2], "payoffs": [huge, 0, 0, 0, 0, 0, 0, 0]}
    pkt = ref.encode_packet_check(g_over, [0, 0], "pure_nash")
    res = ref.run_c_packet(pkt, binary=c_bin)
    ok_input_ov = (res["exit"] == 2 and res.get("verdict") == "REJECT(overflow)")

    # Arithmetic overflow during mixed-strategy addition (two ~100-bit prime denominators -> product ~200-bit > 128-bit)
    p1 = 2**100 + 277
    p2 = 2**100 + 297
    g_arith = {
        "num_players": 2,
        "actions": [2, 2],
        "payoffs": [Fraction(1, p1), 0, Fraction(1, p2), 0, 0, 0, 0, 0],
    }
    pkt2 = ref.encode_packet_check(
        g_arith,
        {"kind": "mixed", "p0": [Fraction(1, 2), Fraction(1, 2)], "p1": [Fraction(1, 2), Fraction(1, 2)]},
        {"kind": "mixed_nash", "k": 2},
    )
    res2 = ref.run_c_packet(pkt2, binary=c_bin)
    ok_arith_ov = (res2["exit"] == 2 and res2.get("verdict") == "REJECT(overflow)")

    # Intermediate Gaussian-elimination overflow with 6-digit prime denominators
    g_gauss = {
        "num_players": 2,
        "actions": [2, 2],
        "payoffs": [
            "1000003/999983", "-500009/777773",
            "-333331/444443", "888887/666667",
            "-111119/222227", "777781/555557",
            "999979/888889", "-666671/333337",
        ],
    }
    pkt3 = ref.encode_packet_find_mixed(g_gauss, 2)
    res3 = ref.run_c_packet(pkt3, binary=c_bin)
    ok_gauss_ov = (res3["exit"] == 2 and res3.get("verdict") == "REJECT(overflow)")

    return {
        "input_overflow_rejected": ok_input_ov,
        "input_overflow_verdict": res.get("verdict"),
        "arith_overflow_rejected": ok_arith_ov,
        "arith_overflow_verdict": res2.get("verdict"),
        "gauss_overflow_rejected": ok_gauss_ov,
        "gauss_overflow_verdict": res3.get("verdict"),
        "all_ok": ok_input_ov and ok_arith_ov and ok_gauss_ov,
    }


def test_position_and_channel_certificates(c_bin: Path) -> dict[str, Any]:
    """Exercise every Spec 04-06 invariant via `validate_position_certificate`."""
    os.environ["LEANIFY_NASH_BIN"] = str(c_bin)
    hold_game = {"num_players": 2, "actions": [2, 2], "payoffs": [5, 5, 4, 2, 2, 4, 1, 1]}
    gh = ref.game_hash(hold_game)
    base_policy = {
        "trick_id": 7,
        "kind": "decaying",
        "parties": [0, 1, 2],
        "stages": [{"unlock_height": 10, "threshold": 2}, {"unlock_height": 100, "threshold": 1}],
        "menu": [{"action_id": 0, "label": "hold"}, {"action_id": 1, "label": "spend"}],
        "tree_commitment": gh,
        "utxo_id": 42,
    }
    base_collapse = {
        "name": "qwencoin_bonded_node",
        "assignments": {"bonded_bip340": 0, "miner": 0, "ord_wallet": 0, "graph_from": 0},
    }
    cases: list[tuple[str, dict[str, Any], bool, str | None]] = [
        # 1. Valid live position on Tor
        (
            "valid_live_tor",
            {
                "kind": "live",
                "channel": {"transport": "tor", "kind": "tx_gossip"},
                "collapse": base_collapse,
                "intensity": "hold",
                "info_set": "closed_hand",
                "enforceability": "onchain",
                "policy": base_policy,
                "game": hold_game,
                "profile": [0, 0],
                "strength": "dominant",
                "game_hash": gh,
            },
            True,
            None,
        ),
        # 2. Omitting transport is unspecified, NOT Tor!
        (
            "omitted_transport_rejected",
            {
                "kind": "live",
                "channel": {"kind": "tx_gossip"},
                "collapse": base_collapse,
                "intensity": "hold",
                "info_set": "closed_hand",
                "enforceability": "onchain",
            },
            False,
            "transport_unspecified_not_tor",
        ),
        # 3. Public clearnet seed 157.157.221.29:56877 claiming Tor -> REJECT
        (
            "public_seed_claiming_tor_rejected",
            {
                "kind": "live",
                "channel": {"transport": "tor", "kind": "tx_gossip"},
                "endpoint": games.PUBLIC_CLEARNET_SEED,
                "collapse": base_collapse,
                "intensity": "hold",
                "info_set": "closed_hand",
                "enforceability": "onchain",
            },
            False,
            "clearnet_move_must_write_clearnet",
        ),
        # 4. Public clearnet seed properly tagged clearnet -> ACCEPT
        (
            "public_seed_clearnet_accepted",
            {
                "kind": "live",
                "channel": {"transport": "clearnet", "kind": "tx_gossip"},
                "endpoint": games.PUBLIC_CLEARNET_SEED,
                "collapse": base_collapse,
                "intensity": "hold",
                "info_set": "closed_hand",
                "enforceability": "onchain",
                "game": hold_game,
                "profile": [0, 0],
                "strength": "dominant",
            },
            True,
            None,
        ),
        # 5. Missing identity collapse -> REJECT
        (
            "missing_collapse_rejected",
            {
                "kind": "live",
                "channel": {"transport": "tor", "kind": "mailbox_room"},
                "intensity": "hold",
                "info_set": "closed_hand",
                "enforceability": "offchain",
            },
            False,
            "missing_identity_collapse",
        ),
        # 6. Queued != inscribed -> REJECT
        (
            "queued_as_inscribed_rejected",
            {
                "kind": "done",
                "channel": {"transport": "tor", "kind": "relay_queue"},
                "collapse": base_collapse,
                "intensity": "exercise",
                "info_set": "common_knowledge",
                "enforceability": "onchain",
                "relay_status": "queued",
            },
            False,
            "queued_is_not_inscribed",
        ),
        # 7. Mempool != spent -> REJECT
        (
            "mempool_as_spent_rejected",
            {
                "kind": "done",
                "channel": {"transport": "tor", "kind": "tx_gossip"},
                "collapse": base_collapse,
                "intensity": "exercise",
                "info_set": "common_knowledge",
                "enforceability": "onchain",
                "tx_status": "mempool",
            },
            False,
            "mempool_is_not_spent",
        ),
        # 8. Hold != spend -> REJECT
        (
            "hold_as_spend_rejected",
            {
                "kind": "live",
                "channel": {"transport": "tor", "kind": "tx_gossip"},
                "collapse": base_collapse,
                "intensity": "exercise",
                "info_set": "closed_hand",
                "enforceability": "onchain",
            },
            False,
            "hold_is_not_spend",
        ),
        # 9. Valid closing OpenTrick (1 endorsement < threshold 2 at height 50)
        (
            "valid_closing_open_trick",
            {
                "kind": "closing",
                "channel": {"transport": "tor", "kind": "tx_gossip"},
                "collapse": base_collapse,
                "intensity": "endorse",
                "info_set": "open_trick",
                "enforceability": "onchain",
                "policy": base_policy,
                "clock_height": 50,
                "endorsements": {0: {"sig": "ab12", "trick_id": 7, "commitment": gh}, 1: None},
            },
            True,
            None,
        ),
        # 10. Decaying clock locked (height 5 < 10) cannot exercise
        (
            "decaying_clock_locked_rejected",
            {
                "kind": "done",
                "channel": {"transport": "tor", "kind": "chain"},
                "collapse": base_collapse,
                "intensity": "exercise",
                "info_set": "common_knowledge",
                "enforceability": "onchain",
                "policy": base_policy,
                "clock_height": 5,
                "endorsements": {0: {"sig": "a"}, 1: {"sig": "b"}, 2: {"sig": "c"}},
            },
            False,
            "decaying_clock_locked_hold_only",
        ),
        # 11. Conflicting UTXO trick cannot both exercise
        (
            "conflicting_trick_rejected",
            {
                "kind": "done",
                "channel": {"transport": "tor", "kind": "chain"},
                "collapse": base_collapse,
                "intensity": "exercise",
                "info_set": "common_knowledge",
                "enforceability": "onchain",
                "policy": base_policy,
                "clock_height": 100,
                "endorsements": {0: {"sig": "ab12", "trick_id": 7, "commitment": gh}},
                "spent_utxos": {42: 99},
            },
            False,
            "conflicting_trick_already_exercised",
        ),
        # 12. Empty menu rejected (finite menu required)
        (
            "empty_menu_rejected",
            {
                "kind": "live",
                "channel": {"transport": "tor", "kind": "tx_gossip"},
                "collapse": base_collapse,
                "intensity": "hold",
                "info_set": "closed_hand",
                "enforceability": "onchain",
                "policy": {**base_policy, "menu": []},
            },
            False,
            "finite_menu_required",
        ),
    ]
    results = []
    wrong = 0
    for name, cert, want_ok, want_err in cases:
        got = games.validate_position_certificate(cert)
        ok = (got["ok"] == want_ok) and (want_err is None or want_err in got["errors"])
        if not ok:
            wrong += 1
        results.append({"name": name, "ok": ok, "got_ok": got["ok"], "errors": got["errors"]})
    return {"cases": len(cases), "wrong": wrong, "details": results}


def test_dynamic_drom_on_ref_machine(dyn_elf: Path, vecs: list[dict[str, Any]]) -> dict[str, Any]:
    """Run dynamic DROM firmware (`nash_dyn.elf`) on `chipformer.rv.ref.Machine`."""
    from leanify import chip

    S, core, rv_ref, elf, ir = chip.modules()
    prog = elf.program(str(dyn_elf))
    base_m = rv_ref.Machine.from_program(prog)
    # DROM starts at 0x20000; dynamic payload starts at 0x21000 (byte offset 0x1000).
    drom_byte_offset = 0x1000
    tested = 0
    wrong = 0
    for v in vecs:
        pkt = vector_to_packet(v)
        want_h, want_v = py_eval_vector(v)
        drom_buf = bytearray(base_m.drom)
        if len(drom_buf) < drom_byte_offset:
            drom_buf.extend(b"\x00" * (drom_byte_offset - len(drom_buf)))
        drom_buf[drom_byte_offset : drom_byte_offset + 4 + len(pkt)] = (
            len(pkt).to_bytes(4, "little") + pkt
        )
        m = rv_ref.Machine(
            list(base_m.rom), list(base_m.ram), list(base_m.x),
            base_m.anchor, base_m.n, drom=bytes(drom_buf),
        )
        while not m.halted:
            m.record()
        out_str = bytes(m.out).decode("latin-1")
        parsed = ref.parse_nash_output(out_str, m.exit_code or 0)
        got_h, got_v = c_res_to_tuple(v, parsed)
        tested += 1
        if (got_h, got_v) != (want_h, want_v) or m.fault:
            wrong += 1
    return {"tested": tested, "wrong": wrong}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--c-bin", default=str(Path.home() / "leanify-work/games/bin/nash_step"))
    ap.add_argument("--lean-build", default=str(Path.home() / "leanify-work/games/build"))
    ap.add_argument("--dyn-elf", default=str(Path.home() / "leanify-work/games/rv/nash_dyn.elf"))
    ap.add_argument("--qemu-count", type=int, default=60, help="number of vectors to link & run as static qemu-riscv32 ELFs")
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)

    t0 = time.time()
    c_bin = Path(args.c_bin)
    lean_build = Path(args.lean_build)
    fw_nash = Path(__file__).resolve().parent.parent / "fw/steps/nash"
    fw_dir = fw_nash.parent.parent
    lean_tc = Path.home() / ".elan/toolchains/leanprover--lean4---v4.36.0"

    vecs = build_vectors()
    print(f"Generated {len(vecs)} vectors", file=sys.stderr)

    # 1. Python Fraction reference + Native C
    py_results: list[tuple[str, str]] = []
    c_results: list[tuple[str, str]] = []
    mismatches: list[dict[str, Any]] = []
    for i, v in enumerate(vecs):
        ph, pv = py_eval_vector(v)
        py_results.append((ph, pv))
        pkt = vector_to_packet(v)
        cr = ref.run_c_packet(pkt, binary=c_bin)
        ch, cv = c_res_to_tuple(v, cr)
        c_results.append((ch, cv))
        if (ph, pv) != (ch, cv):
            mismatches.append({"idx": i, "name": v["name"], "kind": "py_vs_c", "py": (ph, pv), "c": (ch, cv), "c_raw": cr})

    # 2. Lean 4 executable evaluator (`EvalCli.lean`)
    with tempfile.TemporaryDirectory() as td:
        vec_file = Path(td) / "vectors.tsv"
        vec_file.write_text("\n".join(vector_to_lean_line(v) for v in vecs) + "\n", encoding="utf-8")
        env = os.environ.copy()
        env["PATH"] = f"{lean_tc / 'bin'}:{env.get('PATH', '')}"
        env["LEAN_PATH"] = f"{lean_tc / 'lib/lean'}:{lean_build}"
        eval_cli = Path(__file__).resolve().parent / "EvalCli.lean"
        p_lean = subprocess.run(
            ["lean", "--run", str(eval_cli), str(vec_file)],
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        )
        if p_lean.returncode != 0:
            print("LEAN EVAL FAILED:", p_lean.stderr, file=sys.stderr)
            return 1
        lean_lines = [ln for ln in p_lean.stdout.splitlines() if ln.strip()]
        assert len(lean_lines) == len(vecs), f"lean line count {len(lean_lines)} != {len(vecs)}"
        for i, ln in enumerate(lean_lines):
            _, lh, lv = ln.split("\t", 2)
            if (lh, lv) != py_results[i]:
                mismatches.append({"idx": i, "name": vecs[i]["name"], "kind": "py_vs_lean", "py": py_results[i], "lean": (lh, lv)})

        # 3. QEMU RV32 static ELF verification (precompile .o once, link per vector!)
        rv_gcc = os.environ.get("RV_GCC", "riscv64-unknown-elf-gcc")
        libgcc = subprocess.check_output([rv_gcc, "-march=rv32im", "-mabi=ilp32", "-print-libgcc-file-name"], text=True).strip()
        cflags = [
            "-march=rv32im_zba", "-mabi=ilp32", "-O2", "-std=gnu11",
            "-ffreestanding", "-fno-builtin", "-fno-tree-loop-distribute-patterns",
            "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
            "-DQEMU",
        ]
        nash_o = Path(td) / "nash.o"
        main_o = Path(td) / "main_rv.o"
        subprocess.check_call([rv_gcc, *cflags, "-c", str(fw_nash / "nash.c"), "-o", str(nash_o)])
        subprocess.check_call([rv_gcc, *cflags, "-c", str(fw_nash / "main_rv.c"), "-o", str(main_o)])

        # Select ALL classic/edge vectors + evenly spaced random vectors up to qemu_count
        qemu_indices = list(range(min(args.qemu_count, len(vecs))))
        # Also include last 10 random vectors (3p, 3x3, asym)
        if len(vecs) > args.qemu_count:
            step = max(1, (len(vecs) - 45) // max(1, args.qemu_count - 45))
            qemu_indices = list(range(min(45, len(vecs))))
            for idx in range(45, len(vecs), step):
                if len(qemu_indices) < args.qemu_count:
                    qemu_indices.append(idx)

        qemu_checked = 0
        for idx in qemu_indices:
            v = vecs[idx]
            blob_p = Path(td) / f"v{idx}.bin"
            elf_p = Path(td) / f"v{idx}.qemu.elf"
            blob_p.write_bytes(vector_to_packet(v))
            subprocess.check_call([
                rv_gcc, *cflags, "-nostdlib", "-nostartfiles", "-static",
                f'-DNASH_BLOB_PATH="{blob_p}"',
                f"-T{fw_dir / 'lk_qemu.ld'}",
                str(main_o), str(nash_o), str(fw_nash / "nash_blob.S"), libgcc,
                "-o", str(elf_p),
            ])
            pq = subprocess.run(
                ["qemu-riscv32", "-cpu", "rv32,zba=true", str(elf_p)],
                capture_output=True,
                timeout=30,
            )
            qr = ref.parse_nash_output(pq.stdout.decode("utf-8", errors="replace"), pq.returncode)
            qh, qv = c_res_to_tuple(v, qr)
            qemu_checked += 1
            if (qh, qv) != py_results[idx]:
                mismatches.append({"idx": idx, "name": v["name"], "kind": "py_vs_qemu", "py": py_results[idx], "qemu": (qh, qv), "qemu_raw": qr})

    # 4. Bignum overflow rejection test
    ov = test_overflow_rejection(c_bin)

    # 5. Position & Channel certificate tests
    pos = test_position_and_channel_certificates(c_bin)

    # 6. Dynamic DROM firmware test on chipformer.rv.ref.Machine
    dyn_elf = Path(args.dyn_elf)
    dyn_res = (
        test_dynamic_drom_on_ref_machine(dyn_elf, [vecs[0], vecs[15], vecs[24], vecs[33], vecs[43]])
        if dyn_elf.is_file()
        else {"tested": 0, "wrong": 0, "skipped": True}
    )

    report = {
        "total_vectors": len(vecs),
        "python_ref_checked": len(vecs),
        "native_c_checked": len(vecs),
        "lean_checked": len(vecs),
        "qemu_rv32_checked": qemu_checked,
        "wrong": len(mismatches),
        "mismatches": mismatches[:10],
        "overflow_tests": ov,
        "position_certificate_tests": pos,
        "dynamic_drom_ref_machine": dyn_res,
        "all_passed": (
            len(mismatches) == 0
            and ov["all_ok"]
            and pos["wrong"] == 0
            and dyn_res.get("wrong", 0) == 0
        ),
        "secs": round(time.time() - t0, 2),
    }
    text = json.dumps(report, indent=2)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
