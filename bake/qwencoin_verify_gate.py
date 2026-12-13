"""Verify-or-sidecar gate for bake/qwencoin_bake.py and bake/leanify_bake.py (2026-12-09).

Those scripts add side shards (model-qwencoin-circuits.safetensors and friends);
a side shard is sidecar_native by definition and is never "in weight". Before
any bake runs, this gate runs the proven TensorFold checker (tools/fleet/bake.py
+ bake_sha256, commit 51da78fb2): the SHA-256 circuit must reproduce hashlib on
all 15 test vectors. If it does not, publishing is forced off. Either way a
qwencoin-circuits.json with honest labels is written into out_dir.

Portable: no machine-specific paths. The checker is found at
$TENSORFOLD_DIR/tools/fleet (default ~/TensorFold-fleet/tools/fleet). When the
checker is not installed the gate fails closed: verification is recorded as
"unavailable" and publishing is forced off, but the local bake still runs.

The bake scripts load this file from $QWENCOIN_BAKE_DIR when that is set (for an
external gate with extra routes), else from this repo's bake/ directory.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path


def _tf_fleet() -> Path:
    base = os.environ.get("TENSORFOLD_DIR", "").strip()
    root = Path(base).expanduser() if base else Path.home() / "TensorFold-fleet"
    return root / "tools" / "fleet"


TF_FLEET = _tf_fleet()


def check() -> dict:
    """Run the TensorFold SHA-256 circuit checker. Fails closed when it is missing."""
    fleet = _tf_fleet()
    if fleet.is_dir() and str(fleet) not in sys.path:
        sys.path.insert(0, str(fleet))
    try:
        import bake_sha256 as S  # type: ignore
    except ImportError as exc:
        return {"ok": 0, "n": 0, "qwork": {}, "unavailable": f"TensorFold checker not found at {fleet} ({exc})"}
    iv, k = S.load_circuit(S.circuit_bytes())
    ok = sum(S.sha256_circuit(iv, k, s) == hashlib.sha256(s).digest() for s in S.TESTS)
    return {"ok": ok, "n": len(S.TESTS), "qwork": S._qwork_record()}


def shape(upstream_dir) -> str:
    try:
        fleet = _tf_fleet()
        if fleet.is_dir() and str(fleet) not in sys.path:
            sys.path.insert(0, str(fleet))
        import bake  # type: ignore
        cfg = json.loads((Path(upstream_dir) / "config.json").read_text(encoding="utf-8"))
        return bake.shape_of(cfg)
    except Exception:  # noqa: BLE001
        return "unknown"


def gated_bake(inner, kwargs: dict):
    res = check()
    exact = res["n"] > 0 and res["ok"] == res["n"]
    verification = "unavailable" if res.get("unavailable") else f"{res['ok']}/{res['n']}"
    if not exact and kwargs.get("publish"):
        why = res.get("unavailable") or f"SHA-256 circuit {verification} exact"
        print(f"[verify-gate] {why}: publish forced off", file=sys.stderr)
        kwargs["publish"] = False
    out = inner(**kwargs)
    out_dir = kwargs.get("out_dir")
    if out_dir:
        kind = shape(kwargs.get("upstream_dir")) if kwargs.get("upstream_dir") else "unknown"
        sha = {"kept": "sidecar_native" if exact else "sidecar", "verification": verification,
               "placement": "model-qwencoin-circuits.safetensors side shard",
               "reason": "side shard runs outside the layer weights: sidecar_native, never in_weight. "
                         "in_weight only after an exact teacher-forced check of a merged/prepended forward"
                         + ("; dense needs the full-precision widen-merge (needs-fp-merge)" if kind == "dense" else "")}
        if res.get("unavailable"):
            sha["checker"] = "unavailable"
        manifest = {
            "schema": 1,
            "target_repo": kwargs.get("target_repo"),
            "shape": kind,
            "method": "TensorFold tools/fleet/bake.py checker (proven 51da78fb2); verify-or-sidecar gate",
            "sha256": sha,
            "qwork": dict(res["qwork"], kept="sidecar"),
            "ed25519": {"kept": "not_built", "reason": "no compiled Ed25519 circuit"},
            "published": bool(kwargs.get("publish")),
        }
        try:
            Path(out_dir).mkdir(parents=True, exist_ok=True)
            (Path(out_dir) / "qwencoin-circuits.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            print(f"[verify-gate] could not write manifest: {exc}", file=sys.stderr)
    return out
