"""Exact Python `fractions.Fraction` reference implementation and canonical binary codec
for the Leanify Games package (Spec 03 through Spec 06, Workstream 6.5).

Matches the Lean 4 specification (`leanify/games/Core.lean`, `Checker.lean`, `Sha256.lean`)
and the freestanding RV32 C firmware (`leanify/fw/steps/nash/nash.c`) byte-for-byte.
"""

from __future__ import annotations

import hashlib
import itertools
import os
import struct
import subprocess
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any, Sequence

# Packet constants matching nash.h
NASH_MAGIC = b"NASH"
GAME_MAGIC = b"QWG1"

MODE_CHECK = 0
MODE_FIND_PURE = 1
MODE_FIND_MIXED = 2

STR_BEST_REPLY = 0
STR_DOMINANT = 1
STR_PURE_NASH = 2
STR_MIXED_NASH = 3

PROF_PURE = 0
PROF_MIXED = 1


def to_fraction(v: Any) -> Fraction:
    """Parse an exact rational from Fraction, int, str ('a/b'), or (num, den) pair."""
    if isinstance(v, Fraction):
        return v
    if isinstance(v, bool):
        raise ValueError("bool is not a valid rational")
    if isinstance(v, int):
        return Fraction(v, 1)
    if isinstance(v, str):
        return Fraction(v.strip())
    if isinstance(v, (tuple, list)) and len(v) == 2:
        return Fraction(int(v[0]), int(v[1]))
    raise ValueError(f"cannot convert {v!r} to exact Fraction")


def nat_to_be_bytes(n: int) -> bytes:
    """Minimal big-endian bytes for a non-negative integer (`0` -> `b''`)."""
    if n < 0:
        raise ValueError("expected non-negative integer")
    if n == 0:
        return b""
    blen = (n.bit_length() + 7) // 8
    return n.to_bytes(blen, "big")


def encode_u32(n: int) -> bytes:
    return struct.pack(">I", n)


def encode_bytes(bs: bytes) -> bytes:
    return encode_u32(len(bs)) + bs


def encode_rat(q: Fraction) -> bytes:
    """Canonical encoding matching Lean `Sha256.encodeRat` and C `sha256_update_rat`."""
    q = to_fraction(q)
    sgn = 1 if q.numerator < 0 else 0
    num_b = nat_to_be_bytes(abs(q.numerator))
    den_b = nat_to_be_bytes(q.denominator)
    return bytes([sgn]) + encode_bytes(num_b) + encode_bytes(den_b)


def total_profiles(actions: Sequence[int]) -> int:
    tot = 1
    for a in actions:
        tot *= a
    return tot


def profile_index(actions: Sequence[int], prof: Sequence[int]) -> int:
    idx = 0
    for a, x in zip(actions, prof):
        idx = idx * a + x
    return idx


@dataclass(frozen=True)
class Game:
    num_players: int
    actions: tuple[int, ...]
    payoffs: tuple[Fraction, ...]

    @classmethod
    def from_obj(cls, obj: Game | dict[str, Any]) -> Game:
        if isinstance(obj, Game):
            return obj
        num_players = int(obj["num_players"])
        actions = tuple(int(a) for a in obj["actions"])
        payoffs = tuple(to_fraction(p) for p in obj["payoffs"])
        return cls(num_players=num_players, actions=actions, payoffs=payoffs)

    def is_well_formed(self) -> bool:
        if self.num_players <= 0:
            return False
        if len(self.actions) != self.num_players:
            return False
        if any(a <= 0 for a in self.actions):
            return False
        return len(self.payoffs) == total_profiles(self.actions) * self.num_players

    def payoff(self, prof: Sequence[int], player: int) -> Fraction:
        idx = profile_index(self.actions, prof) * self.num_players + player
        if 0 <= idx < len(self.payoffs):
            return self.payoffs[idx]
        return Fraction(0)

    def encode(self) -> bytes:
        """Canonical `encodeGame(G)` matching Lean `Core.encodeGame` and C `hash_game`."""
        out = bytearray(GAME_MAGIC)
        out += encode_u32(self.num_players)
        for a in self.actions:
            out += encode_u32(a)
        for p in self.payoffs:
            out += encode_rat(p)
        return bytes(out)

    def game_hash(self) -> str:
        return hashlib.sha256(self.encode()).hexdigest()


def encode_game(g: Game | dict[str, Any]) -> bytes:
    return Game.from_obj(g).encode()


def game_hash(g: Game | dict[str, Any]) -> str:
    return Game.from_obj(g).game_hash()


def _valid_pure(g: Game, prof: Sequence[int]) -> bool:
    if len(prof) != g.num_players:
        return False
    return all(0 <= prof[p] < g.actions[p] for p in range(g.num_players))


def _valid_dist(xs: Sequence[Fraction], n: int) -> bool:
    if len(xs) != n:
        return False
    if any(x < 0 for x in xs):
        return False
    return sum(xs, Fraction(0)) == Fraction(1)


def _support_size(xs: Sequence[Fraction]) -> int:
    return sum(1 for x in xs if x > 0)


def expected_payoff0_pure(g: Game, i: int, y: Sequence[Fraction]) -> Fraction:
    return sum((y[j] * g.payoff((i, j), 0) for j in range(len(y))), Fraction(0))


def expected_payoff0(g: Game, x: Sequence[Fraction], y: Sequence[Fraction]) -> Fraction:
    return sum((x[i] * expected_payoff0_pure(g, i, y) for i in range(len(x))), Fraction(0))


def expected_payoff1_pure(g: Game, x: Sequence[Fraction], j: int) -> Fraction:
    return sum((x[i] * g.payoff((i, j), 1) for i in range(len(x))), Fraction(0))


def expected_payoff1(g: Game, x: Sequence[Fraction], y: Sequence[Fraction]) -> Fraction:
    return sum((y[j] * expected_payoff1_pure(g, x, j) for j in range(len(y))), Fraction(0))


def normalize_profile(profile: dict[str, Any] | Sequence[int]) -> dict[str, Any]:
    if isinstance(profile, dict):
        kind = profile["kind"]
        if kind == "pure":
            return {"kind": "pure", "actions": [int(a) for a in profile["actions"]]}
        if kind == "mixed":
            return {
                "kind": "mixed",
                "p0": [to_fraction(v) for v in profile["p0"]],
                "p1": [to_fraction(v) for v in profile["p1"]],
            }
        raise ValueError(f"unknown profile kind: {kind!r}")
    return {"kind": "pure", "actions": [int(a) for a in profile]}


def normalize_strength(strength: dict[str, Any] | str) -> dict[str, Any]:
    if isinstance(strength, str):
        if strength in ("dominant", "pure_nash"):
            return {"kind": strength}
        raise ValueError(f"strength {strength!r} requires parameters dict")
    kind = strength["kind"]
    if kind == "best_reply":
        return {
            "kind": "best_reply",
            "player": int(strength["player"]),
            "opponents": [int(x) for x in strength["opponents"]],
        }
    if kind in ("dominant", "pure_nash"):
        return {"kind": kind}
    if kind == "mixed_nash":
        return {"kind": "mixed_nash", "k": int(strength["k"])}
    raise ValueError(f"unknown strength kind: {kind!r}")


def check(
    game: Game | dict[str, Any],
    profile: dict[str, Any] | Sequence[int],
    strength: dict[str, Any] | str,
) -> bool:
    """Exact Python `Fraction` checker matching Lean `Checker.check` and C `nash_run`."""
    g = Game.from_obj(game)
    if not g.is_well_formed():
        return False
    prof = normalize_profile(profile)
    st = normalize_strength(strength)
    sk = st["kind"]
    pk = prof["kind"]

    if sk == "best_reply" and pk == "pure":
        acts = prof["actions"]
        p = st["player"]
        opp = st["opponents"]
        if not _valid_pure(g, acts):
            return False
        if not (0 <= p < g.num_players) or len(opp) != g.num_players:
            return False
        for q in range(g.num_players):
            if q != p and acts[q] != opp[q]:
                return False
        base = g.payoff(acts, p)
        for a in range(g.actions[p]):
            dev = list(acts)
            dev[p] = a
            if g.payoff(dev, p) > base:
                return False
        return True

    if sk == "dominant" and pk == "pure":
        acts = prof["actions"]
        if not _valid_pure(g, acts):
            return False
        for p in range(g.num_players):
            for tau in itertools.product(*(range(a) for a in g.actions)):
                base_prof = list(tau)
                base_prof[p] = acts[p]
                cur = g.payoff(base_prof, p)
                for a in range(g.actions[p]):
                    dev = list(tau)
                    dev[p] = a
                    if g.payoff(dev, p) > cur:
                        return False
        return True

    if sk == "pure_nash" and pk == "pure":
        acts = prof["actions"]
        if not _valid_pure(g, acts):
            return False
        for p in range(g.num_players):
            base = g.payoff(acts, p)
            for a in range(g.actions[p]):
                dev = list(acts)
                dev[p] = a
                if g.payoff(dev, p) > base:
                    return False
        return True

    if sk == "mixed_nash" and pk == "mixed":
        k = st["k"]
        x = prof["p0"]
        y = prof["p1"]
        if g.num_players != 2 or k <= 0:
            return False
        n0, n1 = g.actions[0], g.actions[1]
        if not _valid_dist(x, n0) or not _valid_dist(y, n1):
            return False
        if _support_size(x) > k or _support_size(y) > k:
            return False
        v0 = expected_payoff0(g, x, y)
        v1 = expected_payoff1(g, x, y)
        for i in range(n0):
            u0 = expected_payoff0_pure(g, i, y)
            if u0 > v0:
                return False
            if x[i] > 0 and u0 != v0:
                return False
        for j in range(n1):
            u1 = expected_payoff1_pure(g, x, j)
            if u1 > v1:
                return False
            if y[j] > 0 and u1 != v1:
                return False
        return True

    return False


def _solve_square_fraction(mat: list[list[Fraction]]) -> list[Fraction] | None:
    m = len(mat)
    a = [list(row) for row in mat]
    for col in range(m):
        piv = None
        for r in range(col, m):
            if a[r][col] != 0:
                piv = r
                break
        if piv is None:
            return None
        if piv != col:
            a[col], a[piv] = a[piv], a[col]
        pv = a[col][col]
        for c in range(col, m + 1):
            a[col][c] /= pv
        for r in range(col + 1, m):
            f = a[r][col]
            if f == 0:
                continue
            for c in range(col, m + 1):
                a[r][c] -= f * a[col][c]
    sol = [Fraction(0)] * m
    for r in range(m - 1, -1, -1):
        acc = a[r][m]
        for c in range(r + 1, m):
            acc -= a[r][c] * sol[c]
        sol[r] = acc
    return sol


def find_pure_nash(game: Game | dict[str, Any]) -> list[int] | None:
    g = Game.from_obj(game)
    if not g.is_well_formed():
        return None
    for prof in itertools.product(*(range(a) for a in g.actions)):
        p = list(prof)
        if check(g, {"kind": "pure", "actions": p}, "pure_nash"):
            return p
    return None


def find_mixed_nash(
    game: Game | dict[str, Any], max_k: int
) -> tuple[list[Fraction], list[Fraction]] | None:
    g = Game.from_obj(game)
    if not g.is_well_formed() or g.num_players != 2 or max_k <= 0:
        return None
    n0, n1 = g.actions[0], g.actions[1]
    hi = min(n0, n1, max_k)
    for sz in range(1, hi + 1):
        for s0 in itertools.combinations(range(n0), sz):
            for s1 in itertools.combinations(range(n1), sz):
                mat_y = [
                    [g.payoff((i, j), 0) for j in s1] + [Fraction(-1), Fraction(0)]
                    for i in s0
                ] + [[Fraction(1)] * sz + [Fraction(0), Fraction(1)]]
                sol_y = _solve_square_fraction(mat_y)
                if sol_y is None:
                    continue
                mat_x = [
                    [g.payoff((i, j), 1) for i in s0] + [Fraction(-1), Fraction(0)]
                    for j in s1
                ] + [[Fraction(1)] * sz + [Fraction(0), Fraction(1)]]
                sol_x = _solve_square_fraction(mat_x)
                if sol_x is None:
                    continue
                x = [Fraction(0)] * n0
                y = [Fraction(0)] * n1
                for idx, i in enumerate(s0):
                    x[i] = sol_x[idx]
                for idx, j in enumerate(s1):
                    y[j] = sol_y[idx]
                if check(g, {"kind": "mixed", "p0": x, "p1": y}, {"kind": "mixed_nash", "k": max_k}):
                    return (x, y)
    return None


# ---------------------------------------------------------------------------
# Binary packet encoding for C / RV32 firmware `nash_step`
# ---------------------------------------------------------------------------

def encode_packet_check(
    game: Game | dict[str, Any],
    profile: dict[str, Any] | Sequence[int],
    strength: dict[str, Any] | str,
) -> bytes:
    g = Game.from_obj(game)
    prof = normalize_profile(profile)
    st = normalize_strength(strength)
    out = bytearray(NASH_MAGIC)
    out.append(MODE_CHECK)
    out += g.encode()
    sk = st["kind"]
    if sk == "best_reply":
        out.append(STR_BEST_REPLY)
        out += encode_u32(st["player"])
        out += encode_u32(len(st["opponents"]))
        for v in st["opponents"]:
            out += encode_u32(v)
    elif sk == "dominant":
        out.append(STR_DOMINANT)
    elif sk == "pure_nash":
        out.append(STR_PURE_NASH)
    elif sk == "mixed_nash":
        out.append(STR_MIXED_NASH)
        out += encode_u32(st["k"])
    else:
        raise ValueError(f"unknown strength: {sk!r}")

    if prof["kind"] == "pure":
        out.append(PROF_PURE)
        out += encode_u32(len(prof["actions"]))
        for a in prof["actions"]:
            out += encode_u32(a)
    elif prof["kind"] == "mixed":
        out.append(PROF_MIXED)
        out += encode_u32(len(prof["p0"]))
        for v in prof["p0"]:
            out += encode_rat(v)
        out += encode_u32(len(prof["p1"]))
        for v in prof["p1"]:
            out += encode_rat(v)
    else:
        raise ValueError(f"unknown profile kind: {prof['kind']!r}")
    return bytes(out)


def encode_packet_find_pure(game: Game | dict[str, Any]) -> bytes:
    g = Game.from_obj(game)
    return NASH_MAGIC + bytes([MODE_FIND_PURE]) + g.encode()


def encode_packet_find_mixed(game: Game | dict[str, Any], max_k: int) -> bytes:
    g = Game.from_obj(game)
    return NASH_MAGIC + bytes([MODE_FIND_MIXED]) + g.encode() + encode_u32(max_k)


def parse_nash_output(stdout: str, returncode: int) -> dict[str, Any]:
    res: dict[str, Any] = {"exit": returncode, "raw": stdout}
    for line in stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            res[k.strip()] = v.strip()
    verdict = res.get("verdict", "")
    res["ok"] = returncode == 0 and verdict == "ACCEPT"
    if verdict.startswith("REJECT(") and verdict.endswith(")"):
        res["reason"] = verdict[len("REJECT("):-1]
    elif verdict == "NONE":
        res["reason"] = "none"
    else:
        res["reason"] = None
    return res


def default_c_binary() -> Path | None:
    env_p = os.environ.get("LEANIFY_NASH_BIN")
    if env_p and Path(env_p).is_file():
        return Path(env_p)
    cand = Path.home() / "leanify-work/games/bin/nash_step"
    if cand.is_file():
        return cand
    return None


def run_c_packet(packet: bytes, binary: str | Path | None = None) -> dict[str, Any]:
    exe = Path(binary) if binary is not None else default_c_binary()
    if exe is None or not exe.is_file():
        raise FileNotFoundError("native nash_step binary not found")
    p = subprocess.run([str(exe), "-"], input=packet, capture_output=True, timeout=30)
    return parse_nash_output(p.stdout.decode("utf-8", errors="replace"), p.returncode)
