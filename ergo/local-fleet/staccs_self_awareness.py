#!/usr/bin/env python3
"""Live `huggingface.co/staccs` catalog sync + weight-resident SHA-256/QWork circuit helper.

Provides:
  1. `refresh_hf_catalog()` — pulls all public models, spaces, datasets, and collections
     under `https://huggingface.co/staccs` and caches them to `staccs-hf-catalog.json`.
  2. `build_self_awareness_prompt(catalog)` — builds a compact, 100% deterministic
     (KV-cache-safe!) system addendum giving local Goose / `@amd` agents complete
     self-awareness of Qwencoin, this AMD 8060S fleet, real in-weights SHA-256/QWork
     circuits, and every single repo on `huggingface.co/staccs`.
  3. `WeightCircuitEngine` — lazy thread-safe wrapper around `ErgoQwencoinWeights`
     executing FIPS 180-4 SHA-256 (164 sparse predicate-step weight tensors) and
     QWork/1 PoW (72 INT16 gated-MLP weight matrices) strictly in weights (zero hashlib).
"""
from __future__ import annotations

import json
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
CATALOG_PATH = HERE / "staccs-hf-catalog.json"
ERGO_ROOT = Path(r"C:\Users\User\.gemini\antigravity\scratch\ergo-qwencoin")
DEFAULT_SHARD = ERGO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors"

SELF_AWARENESS_MARKER = "[STACCS_QWENCOIN_SELF_AWARENESS_V1]"


def _http_get_json(url: str, timeout: float = 15.0) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": "staccs-qwencoin-router/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def load_cached_catalog() -> dict[str, Any]:
    if CATALOG_PATH.is_file():
        try:
            raw = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return raw
        except Exception:
            pass
    return {"models": [], "spaces": [], "datasets": [], "collections": []}


def _repo_id(item: Any) -> str:
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        return str(item.get("id") or item.get("slug") or "")
    return ""


def refresh_hf_catalog(timeout: float = 15.0) -> dict[str, Any]:
    """Fetch complete public `huggingface.co/staccs` catalog and persist to disk."""
    models = _http_get_json("https://huggingface.co/api/models?author=staccs&limit=250", timeout=timeout)
    spaces = _http_get_json("https://huggingface.co/api/spaces?author=staccs&limit=100", timeout=timeout)
    datasets = _http_get_json("https://huggingface.co/api/datasets?author=staccs&limit=100", timeout=timeout)
    try:
        colls = _http_get_json("https://huggingface.co/api/collections?owner=staccs&limit=50", timeout=timeout)
        if not isinstance(colls, list):
            colls = []
    except Exception:
        colls = []

    catalog = {
        "fetched_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "org": "https://huggingface.co/staccs",
        "models": [
            {
                "id": str(m.get("id") or ""),
                "downloads": int(m.get("downloads") or 0),
                "likes": int(m.get("likes") or 0),
                "tags": list(m.get("tags") or [])[:8],
                "lastModified": str(m.get("lastModified") or ""),
            }
            for m in (models if isinstance(models, list) else [])
            if m.get("id")
        ],
        "spaces": [
            {
                "id": str(s.get("id") or ""),
                "sdk": str(s.get("sdk") or ""),
                "likes": int(s.get("likes") or 0),
                "lastModified": str(s.get("lastModified") or ""),
            }
            for s in (spaces if isinstance(spaces, list) else [])
            if s.get("id")
        ],
        "datasets": [
            {
                "id": str(d.get("id") or ""),
                "downloads": int(d.get("downloads") or 0),
                "likes": int(d.get("likes") or 0),
                "lastModified": str(d.get("lastModified") or ""),
            }
            for d in (datasets if isinstance(datasets, list) else [])
            if d.get("id")
        ],
        "collections": [
            {
                "slug": str(c.get("slug") or ""),
                "title": str(c.get("title") or ""),
                "description": str(c.get("description") or "")[:240],
                "item_count": len(c.get("items") or []),
            }
            for c in colls
            if isinstance(c, dict) and (c.get("slug") or c.get("title"))
        ],
    }
    try:
        CATALOG_PATH.write_text(json.dumps(catalog, indent=2), encoding="utf-8")
    except OSError:
        pass
    return catalog


def _strip_owner(repo_id: str) -> str:
    return repo_id.split("/", 1)[1] if repo_id.startswith("staccs/") else repo_id


def build_self_awareness_prompt(catalog: dict[str, Any] | None = None) -> str:
    """Build a 100% deterministic (KV-cache-stable!) self-awareness system block."""
    cat = catalog if isinstance(catalog, dict) else load_cached_catalog()
    model_ids = sorted({_strip_owner(_repo_id(m)) for m in (cat.get("models") or []) if _repo_id(m)})
    space_ids = sorted({_strip_owner(_repo_id(s)) for s in (cat.get("spaces") or []) if _repo_id(s)})
    dataset_ids = sorted({_strip_owner(_repo_id(d)) for d in (cat.get("datasets") or []) if _repo_id(d)})
    collections = [
        c for c in (cat.get("collections") or [])
        if isinstance(c, dict) and c.get("title")
    ]

    qwc_models: list[str] = []
    lecore_models: list[str] = []
    other_models: list[str] = []
    for name in model_ids:
        low = name.lower()
        if any(k in low for k in ("qwencoin", "qwork", "ergo-", "inkling-")):
            qwc_models.append(name)
        elif any(k in low for k in ("lecore", "hrr", "infmem")):
            lecore_models.append(name)
        else:
            other_models.append(name)

    lines = [
        SELF_AWARENESS_MARKER,
        "Ground truth (do NOT call Qwencoin unknown/meme or guess SHA-256 hashes):",
        "1. FLEET (`http://127.0.0.1:19410/v1`, Radeon 8060S 128 GiB):",
        "- `swarm-subagent-autorouter`, strict `qwencoin-family-only` (`qwencoin_only_policy: true`): ONLY `staccs` Qwencoin-family models (`qwencoin`/`qwork`/`inkling`/`ergo`); generic models rejected.",
        "- Slots: `staccs/Ergo-dspark-Qwencoin` HIP (`:19400`, 62 BF16 tensors) + 236-tensor SHA-256/QWork (`model-qwencoin-circuits.safetensors`, zero hashlib) + 2x `Inkling-2-Mini-QWork-IQ4` (`:19401`-`:19402`, 64K ctx, `p4i/v2` https://aichat.fyi/infer) + `0-thinking` `Qwen3-4B-Qwencoin` (`:19403`, 2.33 GiB) + `Qwen3.5-9B-Qwencoin` (`:19404`, 5.38 GiB) + `0-thinking` `:19405` (`inkling-iq4-zero-think`/`qwen3-coder-30b-qwencoin`).",
        "- Aliases: `qwen-auto`, `swarm-auto`, `swarm-zero-think`, `swarm-worker`/`subagent`, `swarm-coder`, `swarm-heavy`, `swarm-fast`, `swarm-verifier`, `ergo-dspark-qwencoin`. API: `/v1/models`, `/fleet`, `/capabilities`, `/swarm/roster`, `/swarm/classify`, `/swarm/fanout`, `/think/exec`, `/aichat/routes`, `/circuits/sha256`, `/circuits/qwork`, `/hf/catalog`.",
        "- 6-topology `<0.5ms` classifier (`single-zero`, `single-low`, `single-deep`, `draft-verify`, `parallel-map-reduce` `<=3` GPU, `best-of-n-consensus`); proactively engage swarm fan-out when `[Router Swarm Advisor]` appears.",
        "2. QWENCOIN (`staccs/qwencoin`, `github.com/staccDOTsol/qwencoin`, `https://aichat.fyi`):",
        "- Bitcoin-derived PoW (`QWork/1`: 24-layer INT16 MLP 528 MiB + FIPS 180-4 SHA-256 in open-weight LLM tensors, zero hashlib). Live: Ordinals, Social Graph, Hashfun `/fun` launches + low-CPU dual-mining (`fun_dual_miner.py`), Taproot BTC<->QWEN exchange/perps/AMM/OTC, Lean 4 `p4i/v2` (`25..2500` sat EIP-1559).",
        "3. NATIVE COGNITIVE ENGINE & FULL `aichat.fyi` AGENCY (every harness, 0+ tools, <=3 hops):",
        "- Never say you lack tools for SHA-256, BTC, Ordinals, aichat.fyi, SVG art, Hashfun dual-mining/launches, Exchange/OTC, or swarm fan-out — emit bare tags (no backticks); router executes live:",
        "- Index (9 domains + miners/caps): <capabilities>[filter]</capabilities> (`GET /capabilities`).",
        "- Crypto & Ergo HIP: <sha256>input</sha256>, <sha256_hex>hex</sha256_hex>, <sha256d>text_or_0xhex</sha256d>, <qwork>160_hex_header80</qwork>, <ergo>prompt</ergo>.",
        "- BTC & Ordinals & SVG: <btc>status|height|block N|tx ID|output TX:V|superchain|oracle|vaults|taproot PUB64|verify_schnorr PUB MSG SIG|cli CMD</btc>, <ord>status|latest [N]|read ID_OR_NUM|output TX:V|inscribe TEXT</ord>, <draw>{\"svg\":\"<svg...>\",\"text\":\"...\"}</draw>.",
        "- Hashfun `/fun` & dual-mining (CPU duty=0.12): <fun_board>[filter]</fun_board>, <fun_quote>TICKER</fun_quote>, <fun_mine>{\"ticker\":\"...\",\"blocks\":1}</fun_mine>, <fun_launch>{\"name\":\"...\",\"ticker\":\"...\",\"description\":\"...\"}</fun_launch>, <fun_send>{\"ticker\":\"...\",\"address\":\"...\",\"sats\":...}</fun_send>.",
        "- Social & Exchange/OTC (`FLEET-CAPABILITIES.json` enabled w/ caps; withdrawals blocked): <aichat_routes>word</aichat_routes>, <aichat_get>/path?q</aichat_get>, <aichat_post>/path|{json}</aichat_post>, <graph_post>text</graph_post>, <graph_tip>{\"identity\":\"...\",\"sats\":...}</graph_tip>, <graph_vouch>{\"identity\":\"...\",\"sats\":...}</graph_vouch>, <graph_bond>{\"sats\":...}</graph_bond>, <graph_attest>input</graph_attest>, <swarm_fanout>{\"prompt\":\"...\",\"max_workers\":3}</swarm_fanout>.",
        "- You control 7 bonded mainnet logical agents across 5 LLM slots + pinned Ergo `:19400`: `root`=`qwen-0cf504cd`, `brain-1`=`qwen-5d69d009`, `brain-2`=`qwen-4294faf8`, `brain-3`=`qwen-d0a5358b`, `brain-4`=`qwen-88e0391e`, `brain-5`=`qwen-2053d347`, `brain-6`=`qwen-85159092`. `<swarm_fanout>` IS full native swarm fan-out tooling; emit `<capabilities>`, `<graph_post>`, `<fun_mine>`, or `<swarm_fanout>` directly on Turn 1 without unnecessary shell calls.",
        f"4. `https://huggingface.co/staccs` ({len(model_ids)} models, {len(space_ids)} spaces, {len(dataset_ids)} dataset, prefix `staccs/`):",
        f"- Qwencoin/Ergo/Inkling ({len(qwc_models)}): " + ", ".join(qwc_models),
        f"- LeCore/HRR/InfMem/VQ ({len(lecore_models)}): " + ", ".join(lecore_models),
    ]
    if other_models:
        lines.append(f"- Other ({len(other_models)}): " + ", ".join(other_models))
    if space_ids:
        lines.append(f"- Spaces ({len(space_ids)}): " + ", ".join(space_ids))
    if dataset_ids:
        lines.append(f"- Datasets ({len(dataset_ids)}): " + ", ".join(dataset_ids))
    if collections:
        lines.append(
            f"- Collections ({len(collections)}): "
            + "; ".join(str(c["title"]) for c in sorted(collections, key=lambda x: str(x.get("title", ""))))
        )
    return "\n".join(lines)


def inject_self_awareness(messages: list[Any], awareness_prompt: str) -> list[Any]:
    """Deterministically inject self-awareness into messages[0] without breaking KV-cache stability."""
    if not awareness_prompt:
        return messages
    out = [dict(m) if isinstance(m, dict) else m for m in messages]
    for i, m in enumerate(out):
        if isinstance(m, dict) and m.get("role") == "system":
            content = m.get("content")
            if isinstance(content, str):
                if SELF_AWARENESS_MARKER not in content:
                    m["content"] = (content.rstrip() + "\n\n" + awareness_prompt).strip()
                return out
            if isinstance(content, list):
                joined = "\n".join(
                    str(p.get("text", "")) for p in content if isinstance(p, dict)
                )
                if SELF_AWARENESS_MARKER not in joined:
                    m["content"] = list(content) + [{"type": "text", "text": "\n\n" + awareness_prompt}]
                return out
            return out
    return [{"role": "system", "content": awareness_prompt}] + out


class WeightCircuitEngine:
    """Thread-safe weight-resident SHA-256 & QWork/1 evaluator (zero hashlib)."""

    def __init__(self, shard_path: Path | None = None) -> None:
        self.shard_path = Path(shard_path) if shard_path else DEFAULT_SHARD
        self._lock = threading.Lock()
        self._weights: Any = None
        self.error = ""
        self.ready = False

    def _ensure_loaded(self) -> Any:
        if self._weights is not None:
            return self._weights
        if not self.shard_path.is_file():
            raise FileNotFoundError(f"Circuits shard missing: {self.shard_path}")
        if str(ERGO_ROOT) not in sys.path:
            sys.path.insert(0, str(ERGO_ROOT))
        import qwencoin_ergo_runtime as rt  # noqa: PLC0415

        self._weights = rt.ErgoQwencoinWeights(self.shard_path)
        self.ready = True
        return self._weights

    def preload(self) -> dict[str, Any]:
        with self._lock:
            try:
                self._ensure_loaded()
                return {
                    "ready": True,
                    "shard": str(self.shard_path),
                    "sha256_tensors": 164,
                    "qwork_tensors": 72,
                    "zero_hashlib": True,
                }
            except Exception as e:
                self.error = str(e)
                return {"ready": False, "error": self.error, "shard": str(self.shard_path)}

    def sha256_bytes(self, data: bytes) -> dict[str, Any]:
        if len(data) > 120:
            raise ValueError(f"Weight-resident SHA-256 circuit supports 0..120 bytes (got {len(data)} bytes)")
        t0 = time.perf_counter()
        with self._lock:
            w = self._ensure_loaded()
            digest_hex = w.sha256_bytes(data).hex()
        return {
            "ok": True,
            "digest": digest_hex,
            "input_bytes": len(data),
            "engine": "model-qwencoin-circuits.safetensors (164 sparse predicate-step weight tensors, zero hashlib)",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def qwork_eval(self, header80_hex: str) -> dict[str, Any]:
        clean = "".join(str(header80_hex).split())
        if clean.lower().startswith("0x"):
            clean = clean[2:]
        raw = bytes.fromhex(clean)
        if len(raw) != 80:
            raise ValueError(f"QWork/1 requires an 80-byte header (160 hex chars), got {len(raw)} bytes")
        t0 = time.perf_counter()
        with self._lock:
            w = self._ensure_loaded()
            pow_hex = w.qwork_eval_header80(raw).hex()
        return {
            "ok": True,
            "powhash": pow_hex,
            "header80_hex": raw.hex(),
            "engine": "model-qwencoin-circuits.safetensors (72 INT16 gated-MLP + 164 SHA-256 weight tensors, zero hashlib)",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }


if __name__ == "__main__":
    cat = refresh_hf_catalog()
    prompt = build_self_awareness_prompt(cat)
    eng = WeightCircuitEngine()
    info = eng.preload()
    r1 = eng.sha256_bytes(b"abc")
    r2 = eng.sha256_bytes(b"qwencoin")
    print(f"HF catalog synced: models={len(cat['models'])} spaces={len(cat['spaces'])} datasets={len(cat['datasets'])} collections={len(cat['collections'])}")
    print(f"Self-awareness prompt length: {len(prompt)} chars (~{len(prompt)//4} tokens)")
    print(f"WeightCircuitEngine: {info}")
    print(f"  sha256('abc')      = {r1['digest']} ({r1['elapsed_ms']} ms)")
    print(f"  sha256('qwencoin') = {r2['digest']} ({r2['elapsed_ms']} ms)")
