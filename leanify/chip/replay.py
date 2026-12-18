"""Teacher-forced replay of the Leanify chip: the RV32 circuit, run on the kernel firmware's whole
trace, must predict every next token.

    python -m leanify.chip.replay FIRMWARE.elf [--workers N] [--chunk INSNS] [--sub TOKENS]
    python -m leanify.chip.replay FIRMWARE.elf --validate

The reference machine (chipformer.rv.ref, the circuit's specification, here with 128 KB of RAM)
runs the firmware from start to exit; every CHUNK instructions it is snapshotted. Each chunk is
then evaluated by the circuit from its snapshot (the heads' initial states, as the host injects
them), in pieces of SUB tokens that carry the head states and conv windows from one piece to
the next, and the circuit's prediction at every position is compared with the trace's next
token. The last position of a chunk is checked against the first token of the next chunk, so the
chunks together check every transition of the trace once, and each chunk's restart (GO) as well.

The evaluator is leanify.chip.fastir with check=True: the IR's exactness checks (bf16 values,
silu ranges, one-hot keys, 0/1 write gates, ballast absorption) hold at every position, or the
run stops with ExactnessError. ``--validate`` first compares fastir with the IR's own evaluator
(chipformer.q35.ir.evaluate) on every dim at every position: the trace's first tokens, three
mid-run snapshots, and a chunk evaluated in pieces against the same chunk in one call.

The report (JSON) gives the instructions, tokens, positions checked and positions wrong.
"""

from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import os
import random
import sys
import time
from array import array

import numpy as np

from leanify import chip

_W: dict = {}  # per worker process: the circuit and the firmware's base machine


def _machine_state(m) -> dict:
    return {"ram": array("I", m.ram).tobytes(), "x": list(m.x), "anchor": m.anchor, "n": m.n,
            "bn": [list(r) for r in m.bn], "steps": m.steps}


def _restore(base, st):
    S, core, ref, elf, ir = chip.modules()
    m = ref.Machine(list(base.rom), list(array("I", st["ram"])), list(st["x"]), st["anchor"], st["n"],
                    drom=base.drom)
    m.bn = [list(r) for r in st["bn"]]
    m.steps = st["steps"]
    return m


def _init_worker(elf_path: str) -> None:
    S, core, ref, elf, ir = chip.modules()
    _W["c"] = core.build()
    _W["base"] = ref.Machine.from_program(elf.program(elf_path))


def _check_chunk(job: dict) -> dict:
    from leanify.chip import fastir

    S, core, ref, elf, ir = chip.modules()
    c, base = _W["c"], _W["base"]
    t0 = time.time()
    m = _restore(base, job["state"])
    core.snapshot(c, m)
    toks = np.frombuffer(job["toks"], dtype=np.int64).tolist()
    carry: dict = {}
    wrong, first = 0, []
    sub = job["sub"]
    for lo in range(0, len(toks) - 1, sub):
        piece = toks[lo:lo + sub]
        mat = fastir.evaluate(c, piece, check=True, carry=carry)
        pred = core.predictions(c, mat)
        del mat
        for i, p in enumerate(pred):
            j = lo + i + 1
            if j < len(toks) and p != toks[j]:
                wrong += 1
                if len(first) < 5:
                    first.append({"chunk": job["k"], "pos": j, "want": S.name(toks[j]), "got": S.name(p)})
    return {"k": job["k"], "tokens": len(toks), "checked": len(toks) - 1, "wrong": wrong, "first": first,
            "secs": round(time.time() - t0, 1)}


def _job(k, toks, st, sub):
    return {"k": k, "toks": np.asarray(toks, dtype=np.int64).tobytes(), "state": st, "sub": sub}


def replay(elf_path: str, workers: int, chunk_insns: int, sub: int) -> dict:
    S, core, ref, elf, ir = chip.modules()
    t0 = time.time()
    jobs = _chunk_jobs(elf_path, chunk_insns, sub)
    ctx = mp.get_context("fork")
    res = []
    with ctx.Pool(workers, initializer=_init_worker, initargs=(elf_path,)) as pool:
        for r in pool.imap_unordered(_check_chunk, jobs):
            res.append(r)
            print(json.dumps({k: r[k] for k in ("k", "tokens", "wrong", "secs")}), file=sys.stderr, flush=True)
    run = _chunk_jobs.result
    out = {"firmware": os.path.basename(elf_path), "machine": f"RV32IM+Zba, RAM {4 * S.RAM_WORDS // 1024} KB",
           "circuit": core.build().stats(), "instructions": run["instructions"], "exit": run["exit"],
           "fault": run["fault"], "chunks": len(res), "tokens": sum(r["tokens"] for r in res),
           "positions_checked": sum(r["checked"] for r in res), "wrong": sum(r["wrong"] for r in res),
           "first_wrong": [f for r in sorted(res, key=lambda r: r["k"]) for f in r["first"]][:5],
           "evaluator": "leanify.chip.fastir, check=True", "secs": round(time.time() - t0, 1),
           "output": run["output"]}
    return out


def _chunk_jobs(elf_path, chunk_insns, sub):
    """The reference run cut into jobs: (snapshot, tokens [GO, records..., the next chunk's first
    token]). The first snapshot is the start of the run (n = 0, as the host loads a firmware);
    later ones wait for a record boundary with the counters mid-range (test_snapshot_mid_run)."""
    S, core, ref, elf, ir = chip.modules()
    m = ref.Machine.from_program(elf.program(elf_path))
    k, pending = 0, None
    first = True
    while not m.halted:
        if not first:
            while not m.halted and not (0 < m.n < S.N_MAX - 1):
                pending[1].extend(m.record())
            if m.halted:
                break
        first = False
        st = _machine_state(m)
        toks = [S.tok("GO")]
        start = m.steps
        while not m.halted and m.steps - start < chunk_insns:
            toks += m.record()
        if pending is not None:
            pending[1].append(toks[1])
            yield _job(*pending, sub)
        pending = (k, toks, st)
        k += 1
    if pending is not None:
        yield _job(*pending, sub)
    _chunk_jobs.result = {"instructions": m.steps, "exit": m.exit_code, "fault": m.fault,
                          "output": bytes(m.out).decode("latin-1")}


def validate(elf_path: str, n_prefix: int = 3000, n_mid: int = 1500, seed: int = 7) -> dict:
    """fastir == ir.evaluate on every dim at every position (both with check=True)."""
    from leanify.chip import fastir

    S, core, ref, elf, ir = chip.modules()
    c = core.build()
    prog = elf.program(elf_path)
    cases = []

    def same(m0, toks, label, pieces=1):
        core.snapshot(c, m0)
        want = ir.evaluate(c, toks, check=True)
        core.snapshot(c, m0)
        if pieces == 1:
            got = fastir.evaluate(c, toks, check=True)
        else:
            carry, parts, step = {}, [], -(-len(toks) // pieces)
            for lo in range(0, len(toks), step):
                parts.append(fastir.evaluate(c, toks[lo:lo + step], check=True, carry=carry))
            got = np.concatenate(parts)
        eq = bool(np.array_equal(want, got))
        pred_ok = all(p == t for p, t in zip(core.predictions(c, want), toks[1:]))
        cases.append({"case": label, "tokens": len(toks), "identical": eq, "predictions_ok": pred_ok})
        return eq

    m = ref.Machine.from_program(prog)
    toks = ref.Machine.from_program(prog).run(n_prefix)
    same(m, toks, "prefix")
    same(ref.Machine.from_program(prog), toks, "prefix in 3 pieces (carry)", pieces=3)
    rng = random.Random(seed)
    for skip in sorted(rng.sample(range(10_000, 400_000), 3)):
        m = ref.Machine.from_program(prog)
        for _ in range(skip):
            m.record()
        while not (0 < m.n < S.N_MAX - 1):
            m.record()
        snap = _restore(m, _machine_state(m))
        toks = _restore(m, _machine_state(m)).run(n_mid)
        same(snap, toks, f"snapshot after {skip} records")
    return {"validate": cases, "all_identical": all(x["identical"] for x in cases),
            "all_predictions_ok": all(x["predictions_ok"] for x in cases)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("firmware")
    ap.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    ap.add_argument("--chunk", type=int, default=100_000, help="instructions per snapshot")
    ap.add_argument("--sub", type=int, default=16_384, help="tokens per evaluation piece")
    ap.add_argument("--validate", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    rep = validate(a.firmware) if a.validate else replay(a.firmware, a.workers, a.chunk, a.sub)
    text = json.dumps(rep, indent=1)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    print(text)
    ok = rep.get("all_identical") and rep.get("all_predictions_ok") if a.validate else rep["wrong"] == 0
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
