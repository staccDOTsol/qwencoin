"""chipformer.q35.ir.evaluate for long traces: the same function, checks included, restructured
for speed. ``python -m leanify.chip.replay --validate`` compares the two bit for bit.

What changes is how the arithmetic is laid out, not what it computes:

- the residual matrix is column-major, so a linear form reads whole contiguous columns;
- linear forms are compiled once per graph into (dim, coefficient) pairs and summed term by term,
  where ir.ev does one gather and a matrix-vector product (every value the circuit makes is
  exact, so the two orders give the same floats; validation checks that they do);
- token features are cached per process across chunks;
- a head's key rows are decoded with one argmax over the whole chunk, not per position.

The node order is the IR's (graph order), the state semantics are the IR's (decay, then the
one-row write, then the read), and every ``require`` of ir.evaluate, eval_ffn, eval_head and conv
is made on the same values, so a run that would raise ExactnessError there raises it here.
"""

from __future__ import annotations

import numpy as np

from leanify import chip

chip.modules()
from chipformer.q35.ir import (  # noqa: E402  (vendored, on the path once chip.modules() ran)
    A_BIT,
    A_REF,
    BYTE_LEVELS,
    DECAY,
    DECAY_LEVELS,
    FFN,
    K,
    ONE,
    REF_COLS,
    RESIDUAL_MAX,
    ExactnessError,
    bf16,
    is_bf16,
    kernel_check,
    require,
    silu_ok,
)

REF = list(REF_COLS)


class _Compiled:
    """Per-graph compiled linear forms and the token feature cache."""

    def __init__(self, g):
        self.forms: dict[int, tuple] = {}
        self.feats: dict[int, dict[int, float]] = {d: {} for d in g.token_fns}

    def form(self, e) -> tuple:
        f = self.forms.get(id(e))
        if f is None:
            f = self.forms[id(e)] = (e, tuple((int(d), float(c)) for d, c in e.terms.items()))
        return f[1]


def _compiled(g) -> _Compiled:
    c = getattr(g, "_fastir", None)
    if c is None:
        c = g._fastir = _Compiled(g)
    return c


def ev(cg: _Compiled, e, m: np.ndarray) -> np.ndarray:
    terms = cg.form(e)
    if not terms:
        return np.zeros(m.shape[0])
    d, c = terms[0]
    out = m[:, d] * c
    for d, c in terms[1:]:
        out += m[:, d] * c
    return out


def conv(cg, c, m, check, carry=None, key=None) -> np.ndarray:
    x = ev(cg, c.expr, m)
    if check:
        require(is_bf16(x), "projection", x)
    n = len(x)
    if carry is not None and any(c.taps[1:]):
        prev = carry.get(key, np.zeros(0))
        xx = np.concatenate([prev, x])
        carry[key] = xx[-3:].copy()
    else:
        xx = x
    p = len(xx) - n
    out = np.zeros(len(xx))
    for lag, w in enumerate(c.taps):
        if w:
            out[lag:] += w * xx[: len(xx) - lag]
    out = out[p:]
    if check:
        require(is_bf16(out) & silu_ok(out), "conv output (silu input)", out)
    return np.maximum(out, 0.0)


def evaluate(g, tokens, check: bool = True, carry: dict | None = None, kernel: bool = False) -> np.ndarray:
    """As ir.evaluate: the residual after every node, (n_tokens, n_dims), exact in float64."""
    cg = _compiled(g)
    n = len(tokens)
    m = np.zeros((n, len(g.dims)), order="F")
    toks = np.asarray(tokens, dtype=np.int64)
    chip_ = toks >= 0
    m[:, ONE] = chip_
    uniq, inv = np.unique(toks, return_inverse=True)
    for d in g.token_fns:
        cache = cg.feats[d]
        vals = np.empty(len(uniq))
        for i, u in enumerate(uniq.tolist()):
            v = cache.get(u)
            if v is None:
                v = cache[u] = float(g.feature_value(d, u)) if u >= 0 else 0.0
            vals[i] = v
        col = vals[inv]
        if check:
            require(is_bf16(col), f"token feature {g.dims[d].name}", col)
        m[:, d] = col
    for i, node in enumerate(g.nodes):
        try:
            if isinstance(node, FFN):
                eval_ffn(cg, node, m, check)
            else:
                eval_head(cg, node, m, chip_, check, carry, i, kernel)
        except ExactnessError as e:
            raise ExactnessError(f"{node.name}: {e}") from None
    if check and m.shape[0]:
        big = np.abs(m[:, 1:]).max(0)
        if len(big) and big.max() > RESIDUAL_MAX:
            d = int(big.argmax()) + 1
            raise ExactnessError(f"{g.dims[d].name}: residual value {big[d - 1]!r} would move "
                                 f"the norms (> {RESIDUAL_MAX})")
    return m


def eval_ffn(cg, node, m, check) -> None:
    ideal = np.zeros(m.shape[0])
    hw = np.zeros(m.shape[0])
    for c, a, b in node.terms:
        bv, av = ev(cg, b, m), ev(cg, a, m)
        cf = float(c)
        ideal += cf * av * np.maximum(bv, 0.0)
        if check:
            gate = bf16(K * bv)
            require(silu_ok(gate), "gate outside silu's exact range", gate)
            up = bf16(av / K)
            hw += cf * bf16(np.maximum(gate, 0.0) * up)
    if check:
        hw = bf16(hw)
        require(hw == ideal, "bf16 output differs from exact", np.stack([hw, ideal], 1)[:, 0])
    if node.into:
        ideal = m[:, node.out] + ideal
        if check:
            require(is_bf16(ideal), "residual add", ideal)
    m[:, node.out] = ideal


def eval_head(cg, node, m, chip_, check, carry=None, ni=0, kernel=False) -> None:
    n = m.shape[0]
    q = (np.stack([conv(cg, c, m, check, carry, (ni, "q", s)) for s, c in node.q.items()], 1)
         if node.q else np.zeros((n, 0)))
    k = (np.stack([conv(cg, c, m, check, carry, (ni, "k", s)) for s, c in node.k.items()], 1)
         if node.k else np.zeros((n, 0)))
    qi, ki = list(node.q), list(node.k)
    if check:
        nz = (k > 0).sum(1)
        require(nz <= 1, "key must be one-hot", nz)
        require(~((nz > 0) & ~chip_), "key on a text token", nz)
        multi = np.nonzero((q > 0).sum(1) > 1)[0]
        for t in multi:
            vals = q[t][q[t] > 0]
            require(vals == vals[0], "query must be multi-hot", vals)
    has_key = k.any(1) if k.shape[1] else np.zeros(n, dtype=bool)
    key_idx = np.argmax(k, 1) if k.shape[1] else np.zeros(n, dtype=np.int64)
    ki_arr = np.asarray(ki, dtype=np.int64) if ki else np.zeros(1, dtype=np.int64)
    key_rows = ki_arr[key_idx]
    has_q = q.any(1) if q.shape[1] else np.zeros(n, dtype=bool)
    q_on = q > 0
    qi_arr = np.asarray(qi, dtype=np.int64)
    for x_, vh in enumerate(node.vheads()):
        v = np.zeros((n, node.n_cols))
        for col, c in vh.v.items():
            v[:, col] = conv(cg, c, m, check, carry, (ni, "v", x_, col))
        a = ev(cg, vh.a, m)
        z = {col: ev(cg, e, m) for col, e in vh.z.items()}
        beta = np.ones(n) if vh.beta is None else ev(cg, vh.beta, m)
        writes = has_key & (beta > 0)
        if check:
            require(is_bf16(a) & np.isin(a, list(DECAY)), "decay selector a", a)
            require((beta == 1.0) | ((beta <= 0) & (beta == np.round(beta))), "write gate beta", beta)
            for col, zz in z.items():
                require(is_bf16(zz) & silu_ok(zz), f"gate z[{col}]", zz)
            written = v[writes]
            if len(written):
                data = np.delete(written, REF_COLS, 1)
                require(np.isin(data, [0.0, A_BIT]), "state row data column", data)
                ref = written[:, REF]
                require((ref == 0) | (ref == A_REF), "state row ballast column", ref)
        if carry is not None and (ni, "S", x_) in carry:
            state = carry[ni, "S", x_]
        else:
            state = {r: np.asarray(row, dtype=np.float64).copy()
                     for r, row in ((node.init or [{}] * (x_ + 1))[x_] if node.init
                                    and x_ < len(node.init) else {}).items()}
            if check and state:
                rows = np.stack(list(state.values()))
                data = np.delete(rows, REF_COLS, 1)
                ok = np.isin(data, BYTE_LEVELS if node.levels == "byte" else
                             DECAY_LEVELS if node.levels == "decay" else [0.0, A_BIT])
                require(ok, f"initial state data ({node.levels})", data)
                ref = rows[:, REF]
                require((ref == 0) | (ref == A_REF), "initial state ballast column", ref)
        out = np.zeros((n, node.n_cols))
        decay = np.where(a == 0.0, 1.0, np.where(a == 110.0, 0.5, 0.0))
        events = np.nonzero((decay != 1.0) | writes | has_q)[0]
        dec_l, wr_l, hq_l, kr_l = decay.tolist(), writes.tolist(), has_q.tolist(), key_rows.tolist()
        for t in events.tolist():
            dt = dec_l[t]
            if dt == 0.0:
                state.clear()
            elif dt == 0.5:
                state = {s: row * 0.5 for s, row in state.items()}
            if wr_l[t]:
                state[kr_l[t]] = v[t].copy()
            if hq_l[t]:
                sel = qi_arr[q_on[t]]
                o = np.zeros(node.n_cols)
                for s in sel.tolist():
                    r = state.get(s)
                    if r is not None:
                        o = o + r
                ref = (o[REF] ** 2).sum()
                if ref == 0:
                    if check:
                        require(o == 0, "read without ballast", o)
                    continue
                if check:
                    data = (np.delete(o, REF_COLS) ** 2).sum()
                    require(np.array([data <= ref * 2.0**-26]), "data not absorbed by ballast",
                            np.array([data / ref]))
                out[t] = o / np.sqrt(ref / node.n_cols)
                if kernel and check:
                    rows = [(state[s], j) for j, s in enumerate(sel.tolist()) if s in state]
                    kernel_check(rows, q[t], node.n_cols, out[t])
        if carry is not None:
            carry[ni, "S", x_] = state
        for col, d, w in vh.out:
            zz = z.get(col, np.zeros(n))
            val = out[:, col] * np.maximum(zz, 0.0)
            if check:
                small = np.abs(out[:, col]) < node.tiny
                require(is_bf16(out[:, col]) | small, f"normed column {col}", out[:, col])
                require(is_bf16(val * w) | small, f"head output column {col}", val * w)
            if vh.into:
                m[:, d] += val * w
                if check:
                    require(is_bf16(m[:, d]), "head output sum", m[:, d])
            else:
                m[:, d] = val * w
