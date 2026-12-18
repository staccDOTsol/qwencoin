#!/usr/bin/env python3
"""Full 64-Layer-Capable Zero-Copy NVMe mmap `ErgoForCausalLM` Inference Engine
for `staccs/Ergo-Qwencoin` (MXFP4), `staccs/Ergo-mxfp8-Qwencoin` (MXFP8), and
`staccs/Ergo-bf16-Qwencoin` (BF16).

Implements 100% official Amazon Ergo math (verified against vLLM PR #71117 reference):
  - F32 `tok_embeddings.weight` zero-copy row lookup (32 KiB/token — no 8 GiB VRAM bloat)
  - GQA (64Q / 8KV, head_dim=128) with per-head F32 QK-RMSNorm
  - Hybrid Attention: local 512-token sliding-window with interleaved RoPE (`(layer+1)%4 != 0`)
    and global NoPE full-causal attention every 4th layer (`(layer+1)%4 == 0`)
  - Learned FP32 spherical residual blend (`ErgoResidual`: sigmoid(s)*branch + sqrt(1-sig^2)*res)
  - Layer 0 dense non-gated ReLU^2 MLP (32,768 intermediate)
  - Layers 1..63 MoE: sigmoid top-8 router + DeepSeek router_bias + routed_scaling_factor (2*sqrt(2)),
    zero-copy axis-0 NVMe `mmap` read of ONLY the active experts (34 MiB MXFP4 / 66 MiB MXFP8),
    exact OCP MXFP4/MXFP8 block-32 dequant/fused HIP kernels, ReLU^2, per-expert `expert_output_norm`,
    shared ReLU^2 expert + `shared_expert_output_norm`
  - Admission-filtered LFU/LRU hot-expert cache in unified RAM/VRAM
  - Supports `--max-layers` for partial-shard live testing (Shards 1-3 today) AND full 64-layer
    KV-cached autoregressive generation the instant all 65 shards are present on disk!
"""
from __future__ import annotations

import argparse
import collections
import json
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from ergo_compute import (
    ComputeEngine,
    SafetensorsMmap,
    apply_rope_interleaved,
    bf16_to_f32,
    dequant_mxfp4_block32,
    dequant_mxfp8_block32,
    ergo_residual_blend,
    gqa_attention,
    now_ms,
    relu2,
    rms_norm,
    round_to_bf16_f32,
    sigmoid,
)
from ergo_tokenizer import ErgoBPETokenizer


# ---------------------------------------------------------------------------
# Jinja2 Live Chat Template Renderer (uses real `chat_template.jinja`)
# ---------------------------------------------------------------------------
def render_chat_template(
    template_path: Path,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]] | None = None,
    add_generation_prompt: bool = True,
    jinja_python: Path | None = None,
) -> tuple[str, str]:
    """Render live `chat_template.jinja` via Hugging Face ImmutableSandboxedEnvironment.
    Returns `(rendered_text, jinja_version_info)`.
    """
    template_src = template_path.read_text(encoding="utf-8")
    render_script = (
        "import json, sys\n"
        "import jinja2\n"
        "from jinja2.sandbox import ImmutableSandboxedEnvironment\n"
        "payload = json.loads(sys.stdin.read())\n"
        "env = ImmutableSandboxedEnvironment(trim_blocks=True, lstrip_blocks=True, "
        "extensions=['jinja2.ext.loopcontrols'])\n"
        "env.filters['tojson'] = lambda v, **kw: json.dumps(v, ensure_ascii=False)\n"
        "tmpl = env.from_string(payload['template'])\n"
        "ctx = {'messages': payload['messages'], 'add_generation_prompt': payload['add_generation_prompt'], "
        "'bos_token': '<bos>', 'eos_token': '<ctrl100>'}\n"
        "if payload['tools'] is not None: ctx['tools'] = payload['tools']\n"
        "out = tmpl.render(**ctx)\n"
        "print(json.dumps({'version': jinja2.__version__, 'rendered': out}))\n"
    )
    req_json = json.dumps({
        "template": template_src,
        "messages": messages,
        "tools": tools,
        "add_generation_prompt": add_generation_prompt,
    })

    # Try current interpreter first
    try:
        import jinja2  # type: ignore
        from jinja2.sandbox import ImmutableSandboxedEnvironment  # type: ignore

        env = ImmutableSandboxedEnvironment(
            trim_blocks=True, lstrip_blocks=True, extensions=["jinja2.ext.loopcontrols"]
        )
        env.filters["tojson"] = lambda v, **kw: json.dumps(v, ensure_ascii=False)
        tmpl = env.from_string(template_src)
        ctx: dict[str, Any] = {
            "messages": messages,
            "add_generation_prompt": add_generation_prompt,
            "bos_token": "<bos>",
            "eos_token": "<ctrl100>",
        }
        if tools is not None:
            ctx["tools"] = tools
        return tmpl.render(**ctx), f"jinja2 {jinja2.__version__} (in-process)"
    except ImportError:
        pass

    # Fallback: locate a Jinja2-capable interpreter (explicit flag or sibling spec-exact venv)
    candidates: list[Path] = []
    if jinja_python is not None:
        candidates.append(jinja_python)
    repo_root = Path(__file__).resolve().parent.parent
    candidates.extend([
        repo_root / "spec-exact" / ".venv-jinja" / "Scripts" / "python.exe",
        repo_root / "spec-exact" / ".venv-jinja" / "bin" / "python",
    ])
    for py in candidates:
        if py.exists():
            proc = subprocess.run(
                [str(py), "-c", render_script],
                input=req_json,
                capture_output=True,
                text=True,
                check=True,
            )
            res = json.loads(proc.stdout)
            return res["rendered"], f"jinja2 {res['version']} ({py.parent.parent.name})"
    raise RuntimeError(
        "Jinja2 not found. Install jinja2 or pass --jinja-python <path/to/python>."
    )


# ---------------------------------------------------------------------------
# Hot Expert Cache (LRU / Admission-Filtered LFU) over Zero-Copy NVMe Shards
# ---------------------------------------------------------------------------
@dataclass
class ExpertPayload:
    up_w: np.ndarray
    up_s: np.ndarray | None
    dn_w: np.ndarray
    dn_s: np.ndarray | None
    nbytes: int
    quant_mode: str
    byte_ranges: dict[str, tuple[int, int]] = field(default_factory=dict)


class HotExpertCache:
    """Byte-bounded cache for hot routed experts (`policy='lru'` or `'lfu'`)."""

    def __init__(self, max_bytes: int, policy: str = "lru"):
        self.max_bytes = max(0, int(max_bytes))
        self.policy = policy
        self.used_bytes = 0
        self.hits = 0
        self.misses = 0
        self.bytes_from_nvme = 0
        self.bytes_from_cache = 0
        self.nvme_read_ms_total = 0.0
        self._store: collections.OrderedDict[tuple[int, int, str], ExpertPayload] = collections.OrderedDict()
        self._freq: dict[tuple[int, int, str], int] = collections.defaultdict(int)

    def get_or_load(
        self, shard: SafetensorsMmap, layer_idx: int, expert_id: int, quant_mode: str
    ) -> tuple[ExpertPayload, float, bool]:
        """Returns `(payload, nvme_read_ms, cache_hit)`."""
        key = (layer_idx, expert_id, quant_mode)
        self._freq[key] += 1
        item = self._store.get(key)
        if item is not None:
            self._store.move_to_end(key)
            self.hits += 1
            self.bytes_from_cache += item.nbytes
            return item, 0.0, True

        prefix = f"layers.{layer_idx}.feed_forward"
        t0 = now_ms()
        up_w, up_off, up_b = shard.read_axis0_slice(f"{prefix}.up_proj", expert_id)
        dn_w, dn_off, dn_b = shard.read_axis0_slice(f"{prefix}.down_proj", expert_id)
        ranges = {
            "up_proj": (up_off, up_b),
            "down_proj": (dn_off, dn_b),
        }
        nbytes = up_b + dn_b
        up_s = dn_s = None
        if quant_mode in ("mxfp4", "mxfp8"):
            up_s, ups_off, ups_b = shard.read_axis0_slice(f"{prefix}.up_proj_scale", expert_id)
            dn_s, dns_off, dns_b = shard.read_axis0_slice(f"{prefix}.down_proj_scale", expert_id)
            ranges["up_proj_scale"] = (ups_off, ups_b)
            ranges["down_proj_scale"] = (dns_off, dns_b)
            nbytes += ups_b + dns_b
        read_ms = now_ms() - t0

        payload = ExpertPayload(
            up_w=up_w, up_s=up_s, dn_w=dn_w, dn_s=dn_s,
            nbytes=nbytes, quant_mode=quant_mode, byte_ranges=ranges,
        )
        self.misses += 1
        self.bytes_from_nvme += nbytes
        self.nvme_read_ms_total += read_ms

        if self.max_bytes >= nbytes:
            # Admission-filtered LFU: only evict if incoming freq >= min resident freq
            if self.policy == "lfu" and self.used_bytes + nbytes > self.max_bytes and self._store:
                victim_key = min(self._store.keys(), key=lambda k: self._freq[k])
                if self._freq[key] >= self._freq[victim_key]:
                    while self.used_bytes + nbytes > self.max_bytes and self._store:
                        vk = min(self._store.keys(), key=lambda k: self._freq[k])
                        ev = self._store.pop(vk)
                        self.used_bytes -= ev.nbytes
                    self._store[key] = payload
                    self.used_bytes += nbytes
            else:
                while self.used_bytes + nbytes > self.max_bytes and self._store:
                    _, ev = self._store.popitem(last=False)
                    self.used_bytes -= ev.nbytes
                self._store[key] = payload
                self.used_bytes += nbytes
        return payload, read_ms, False

    def stats(self) -> dict[str, Any]:
        total = self.hits + self.misses
        return {
            "policy": self.policy,
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": round(self.hits / total, 4) if total else 0.0,
            "cached_experts": len(self._store),
            "used_bytes": self.used_bytes,
            "max_bytes": self.max_bytes,
            "bytes_from_nvme": self.bytes_from_nvme,
            "bytes_from_cache": self.bytes_from_cache,
            "nvme_read_ms_total": round(self.nvme_read_ms_total, 3),
        }


# ---------------------------------------------------------------------------
# KV Cache for Full Autoregressive 64-Layer Generation
# ---------------------------------------------------------------------------
class HybridKVCache:
    """Per-layer KV cache respecting Ergo's 512-token SWA cap on local layers & full cache on NoPE layers."""

    def __init__(self, num_layers: int, global_every: int, local_window: int):
        self.num_layers = num_layers
        self.global_every = global_every
        self.local_window = local_window
        self.k: list[np.ndarray | None] = [None] * num_layers
        self.v: list[np.ndarray | None] = [None] * num_layers
        self.pos: list[np.ndarray | None] = [None] * num_layers

    def is_local(self, layer_idx: int) -> bool:
        return (layer_idx + 1) % self.global_every != 0

    def append(
        self, layer_idx: int, k_new: np.ndarray, v_new: np.ndarray, pos_new: np.ndarray
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        if self.k[layer_idx] is None:
            k_all, v_all, p_all = k_new, v_new, pos_new
        else:
            k_all = np.concatenate([self.k[layer_idx], k_new], axis=0)
            v_all = np.concatenate([self.v[layer_idx], v_new], axis=0)
            p_all = np.concatenate([self.pos[layer_idx], pos_new], axis=0)
        # Enforce SWA ring cap on local layers so memory stays O(512) even at 1M context!
        if self.is_local(layer_idx) and k_all.shape[0] > self.local_window:
            k_all = k_all[-self.local_window:]
            v_all = v_all[-self.local_window:]
            p_all = p_all[-self.local_window:]
        self.k[layer_idx] = k_all
        self.v[layer_idx] = v_all
        self.pos[layer_idx] = p_all
        return k_all, v_all, p_all


# ---------------------------------------------------------------------------
# Full 64-Layer-Capable ErgoForCausalLM Engine
# ---------------------------------------------------------------------------
class ErgoNVMeEngine:
    """Zero-copy NVMe mmap inference engine for Amazon Ergo (`ErgoForCausalLM`)."""

    def __init__(
        self,
        model_dir: Path,
        engine: ComputeEngine,
        quant_mode: str = "auto",
        cache_gib: float = 4.0,
        cache_policy: str = "lru",
    ):
        self.model_dir = Path(model_dir).resolve(strict=True)
        self.engine = engine
        self.config: dict[str, Any] = json.loads(
            (self.model_dir / "config.json").read_text(encoding="utf-8")
        )
        self.index: dict[str, Any] = json.loads(
            (self.model_dir / "model.safetensors.index.json").read_text(encoding="utf-8")
        )
        self.weight_map: dict[str, str] = self.index["weight_map"]

        self.hidden_size = int(self.config["hidden_size"])
        self.num_hidden_layers = int(self.config["num_hidden_layers"])
        self.num_dense_blocks = int(self.config.get("num_dense_blocks", 1))
        self.num_q_heads = int(self.config["num_attention_heads"])
        self.num_kv_heads = int(self.config["num_key_value_heads"])
        self.head_dim = int(self.config["head_dim"])
        self.vocab_size = int(self.config["vocab_size"])
        self.num_experts = int(self.config["num_experts"])
        self.top_k = int(self.config["num_experts_per_tok"])
        self.routed_scaling_factor = float(self.config["moe_routed_scaling_factor"])
        self.global_every = int(self.config.get("global_attention_every_n_layers", 4))
        self.local_window = int(self.config.get("local_attention_window", 512))
        self.rms_norm_eps = float(self.config.get("rms_norm_eps", 1e-12))
        self.rope_theta = float(self.config.get("rope_theta", 1_000_000.0))

        if quant_mode == "auto":
            qcfg = self.config.get("quantization_config") or {}
            self.quant_mode = str(qcfg.get("quant_method", "bf16")).lower()
        else:
            self.quant_mode = quant_mode.lower()

        self.cache = HotExpertCache(max_bytes=int(cache_gib * (1024 ** 3)), policy=cache_policy)
        self.pin_always_active = engine.backend == "hip"
        self._shards: dict[str, SafetensorsMmap] = {}
        self.available_layers = self._discover_available_layers()

    def _discover_available_layers(self) -> list[int]:
        avail: list[int] = []
        for l in range(self.num_hidden_layers):
            fname = self.weight_map.get(f"layers.{l}.attention.wqkv.weight")
            if fname and (self.model_dir / fname).is_file():
                avail.append(l)
        return avail

    def get_shard(self, tensor_name: str, override_path: Path | None = None) -> SafetensorsMmap:
        if override_path is not None:
            key = str(override_path.resolve())
            if key not in self._shards:
                self._shards[key] = SafetensorsMmap(override_path)
            return self._shards[key]
        fname = self.weight_map[tensor_name]
        if fname not in self._shards:
            self._shards[fname] = SafetensorsMmap(self.model_dir / fname)
        return self._shards[fname]

    def close(self) -> None:
        for s in self._shards.values():
            s.close()
        self._shards.clear()

    def embed_tokens(self, token_ids: list[int]) -> tuple[np.ndarray, float]:
        """Zero-copy row lookup in F32 `tok_embeddings.weight` (32 KiB per token!)."""
        t0 = now_ms()
        shard = self.get_shard("tok_embeddings.weight")
        rows = []
        for tid in token_ids:
            row, _, _ = shard.read_axis0_slice("tok_embeddings.weight", int(tid))
            rows.append(row)
        emb = np.stack(rows, axis=0).astype(np.float32, copy=False)
        return emb, now_ms() - t0

    def _run_attention(
        self,
        shard: SafetensorsMmap,
        layer_idx: int,
        h: np.ndarray,
        positions: np.ndarray,
        kv_cache: HybridKVCache | None = None,
    ) -> tuple[np.ndarray, float]:
        t0 = now_ms()
        p = f"layers.{layer_idx}"
        is_local = (layer_idx + 1) % self.global_every != 0

        attn_norm_w = shard.read_f32(f"{p}.attention_norm.weight")
        wqkv_w, _ = shard.raw_view(f"{p}.attention.wqkv.weight")
        q_norm_w = shard.read_f32(f"{p}.attention.q_norm.weight")
        k_norm_w = shard.read_f32(f"{p}.attention.k_norm.weight")
        wo_w, _ = shard.raw_view(f"{p}.attention.wo.weight")
        post_attn_norm_w = shard.read_f32(f"{p}.post_attention_norm.weight")
        post_attn_res_scale = shard.read_f32(f"{p}.post_attention_residual.scale")

        x = round_to_bf16_f32(rms_norm(h, attn_norm_w, self.rms_norm_eps))
        sp = shard.path.parent.name
        pk_qkv = f"{sp}.{p}.wqkv" if self.pin_always_active else None
        qkv = self.engine.bf16_linear(x, wqkv_w, pin_key=pk_qkv)

        q_dim = self.num_q_heads * self.head_dim
        kv_dim = self.num_kv_heads * self.head_dim
        s = h.shape[0]
        q = qkv[:, :q_dim].reshape(s, self.num_q_heads, self.head_dim)
        k = qkv[:, q_dim : q_dim + kv_dim].reshape(s, self.num_kv_heads, self.head_dim)
        v = qkv[:, q_dim + kv_dim :].reshape(s, self.num_kv_heads, self.head_dim)

        q = round_to_bf16_f32(rms_norm(q, q_norm_w, self.rms_norm_eps))
        k = round_to_bf16_f32(rms_norm(k, k_norm_w, self.rms_norm_eps))
        if is_local:
            q = round_to_bf16_f32(apply_rope_interleaved(q, positions, self.rope_theta))
            k = round_to_bf16_f32(apply_rope_interleaved(k, positions, self.rope_theta))

        if kv_cache is not None:
            k_all, v_all, pos_kv = kv_cache.append(layer_idx, k, v, positions)
        else:
            k_all, v_all, pos_kv = k, v, positions

        attn_raw = gqa_attention(
            q, k_all, v_all,
            positions_q=positions,
            positions_kv=pos_kv,
            sliding_window=self.local_window if is_local else None,
            causal=True,
        )
        pk_wo = f"{sp}.{p}.wo" if self.pin_always_active else None
        attn_out = self.engine.bf16_linear(round_to_bf16_f32(attn_raw), wo_w, pin_key=pk_wo)
        h_next = ergo_residual_blend(
            rms_norm(attn_out, post_attn_norm_w, self.rms_norm_eps),
            h,
            post_attn_res_scale,
        )
        return h_next, now_ms() - t0

    def _run_dense_ffn(
        self, shard: SafetensorsMmap, layer_idx: int, h: np.ndarray
    ) -> tuple[np.ndarray, float]:
        t0 = now_ms()
        p = f"layers.{layer_idx}"
        ffn_norm_w = shard.read_f32(f"{p}.ffn_norm.weight")
        up_w, _ = shard.raw_view(f"{p}.feed_forward.up.weight")
        dn_w, _ = shard.raw_view(f"{p}.feed_forward.down.weight")
        post_ffn_norm_w = shard.read_f32(f"{p}.post_ffn_norm.weight")
        post_ffn_res_scale = shard.read_f32(f"{p}.post_ffn_residual.scale")

        x = round_to_bf16_f32(rms_norm(h, ffn_norm_w, self.rms_norm_eps))
        up = self.engine.bf16_linear(x, up_w, pin_key=(f"ergo.{p}.up" if self.pin_always_active else None))
        act = round_to_bf16_f32(relu2(up))
        ffn = self.engine.bf16_linear(act, dn_w, pin_key=(f"ergo.{p}.down" if self.pin_always_active else None))
        h_next = ergo_residual_blend(
            rms_norm(ffn, post_ffn_norm_w, self.rms_norm_eps),
            h,
            post_ffn_res_scale,
        )
        return h_next, now_ms() - t0

    def _run_moe_ffn(
        self,
        shard: SafetensorsMmap,
        layer_idx: int,
        h: np.ndarray,
        quant_mode: str,
        bypass_cache: bool = False,
    ) -> tuple[np.ndarray, dict[str, Any]]:
        p = f"layers.{layer_idx}"
        ff = f"{p}.feed_forward"

        ffn_norm_w = shard.read_f32(f"{p}.ffn_norm.weight")
        post_ffn_norm_w = shard.read_f32(f"{p}.post_ffn_norm.weight")
        post_ffn_res_scale = shard.read_f32(f"{p}.post_ffn_residual.scale")
        x = round_to_bf16_f32(rms_norm(h, ffn_norm_w, self.rms_norm_eps))

        # 1. Router: sigmoid(x @ gate_kernel) + router_bias -> top_k
        t_r = now_ms()
        sp = shard.path.parent.name
        gate_view, gate_ti = shard.raw_view(f"{ff}.gate_kernel")
        if gate_ti.dtype == "BF16":
            router_logits = self.engine.bf16_linear_kn(x, gate_view, pin_key=(f"{sp}.{p}.gate" if self.pin_always_active else None))
        else:
            router_logits = x @ np.array(gate_view, dtype=np.float32, copy=True)
        router_bias = shard.read_f32(f"{ff}.router_bias")
        scores = sigmoid(router_logits)  # [S, 256]
        biased = scores + router_bias[None, :]

        s = x.shape[0]
        topk_ids = np.empty((s, self.top_k), dtype=np.int32)
        topk_w = np.empty((s, self.top_k), dtype=np.float32)
        for t in range(s):
            idx = np.argpartition(biased[t], -self.top_k)[-self.top_k:]
            idx = idx[np.argsort(-biased[t, idx])]
            w = scores[t, idx]
            w = (w / np.maximum(np.sum(w), np.float32(1e-12))) * np.float32(self.routed_scaling_factor)
            topk_ids[t] = idx
            topk_w[t] = w
        router_ms = now_ms() - t_r

        # 2. Routed Experts (grouped by unique expert ID so each active expert is NVMe-read once)
        exp_out_norm_view, _ = shard.raw_view(f"{ff}.expert_output_norm.scale")
        unique_experts = sorted(set(int(e) for e in topk_ids.reshape(-1).tolist()))
        routed = np.zeros_like(h, dtype=np.float32)

        nvme_read_ms = 0.0
        expert_compute_ms = 0.0
        nvme_bytes_read = 0
        cache_hits = 0
        cache_misses = 0
        sample_expert_ranges: dict[str, Any] = {}

        for eid in unique_experts:
            if bypass_cache:
                t_io = now_ms()
                up_w, up_off, up_b = shard.read_axis0_slice(f"{ff}.up_proj", eid)
                dn_w, dn_off, dn_b = shard.read_axis0_slice(f"{ff}.down_proj", eid)
                ranges = {"up_proj": (up_off, up_b), "down_proj": (dn_off, dn_b)}
                nb = up_b + dn_b
                up_s = dn_s = None
                if quant_mode in ("mxfp4", "mxfp8"):
                    up_s, ups_off, ups_b = shard.read_axis0_slice(f"{ff}.up_proj_scale", eid)
                    dn_s, dns_off, dns_b = shard.read_axis0_slice(f"{ff}.down_proj_scale", eid)
                    ranges["up_proj_scale"] = (ups_off, ups_b)
                    ranges["down_proj_scale"] = (dns_off, dns_b)
                    nb += ups_b + dns_b
                rm = now_ms() - t_io
                payload = ExpertPayload(up_w, up_s, dn_w, dn_s, nb, quant_mode, ranges)
                hit = False
            else:
                payload, rm, hit = self.cache.get_or_load(shard, layer_idx, eid, quant_mode)

            nvme_read_ms += rm
            if hit:
                cache_hits += 1
            else:
                cache_misses += 1
                nvme_bytes_read += payload.nbytes
            if not sample_expert_ranges:
                sample_expert_ranges = {
                    "expert_id": eid,
                    "nbytes": payload.nbytes,
                    "slices": {k: {"offset": v[0], "bytes": v[1]} for k, v in payload.byte_ranges.items()},
                }

            # Find all (token_idx, slot_idx) routed to this expert
            tok_indices, slot_indices = np.where(topk_ids == eid)
            x_sub = x[tok_indices]

            t_c = now_ms()
            if quant_mode == "mxfp4":
                assert payload.up_s is not None and payload.dn_s is not None
                u = self.engine.mxfp4_linear(x_sub, payload.up_w, payload.up_s)
                a = round_to_bf16_f32(relu2(u))
                y = self.engine.mxfp4_linear(a, payload.dn_w, payload.dn_s)
            elif quant_mode == "mxfp8":
                assert payload.up_s is not None and payload.dn_s is not None
                u = self.engine.mxfp8_linear(x_sub, payload.up_w, payload.up_s)
                a = round_to_bf16_f32(relu2(u))
                y = self.engine.mxfp8_linear(a, payload.dn_w, payload.dn_s)
            elif quant_mode == "bf16":
                u = self.engine.bf16_linear_kn(x_sub, payload.up_w)
                a = round_to_bf16_f32(relu2(u))
                y = self.engine.bf16_linear_kn(a, payload.dn_w)
            else:
                raise ValueError(f"Unsupported quant_mode={quant_mode}")

            # Per-expert output RMSNorm (`expert_output_norm.scale[eid]`)
            e_scale = np.array(exp_out_norm_view[eid], dtype=np.float32, copy=True)
            y = round_to_bf16_f32(rms_norm(y, e_scale, self.rms_norm_eps))
            for k_i, (ti, si) in enumerate(zip(tok_indices.tolist(), slot_indices.tolist())):
                routed[ti] += topk_w[ti, si] * y[k_i]
            expert_compute_ms += now_ms() - t_c

        # 3. Shared Expert (BF16 `[in, out]` in checkpoint per vLLM model.py!)
        # Execute directly untransposed via coalesced BM=8 GPU kernel (avoids ~1s CPU transpose!)
        t_sh = now_ms()
        sh_up_w, _ = shard.raw_view(f"{ff}.shared_up_proj")
        sh_dn_w, _ = shard.raw_view(f"{ff}.shared_down_proj")
        sh_norm_s = shard.read_f32(f"{ff}.shared_expert_output_norm.scale")
        sh_u = self.engine.bf16_linear_kn(x, sh_up_w, pin_key=(f"{sp}.{p}.sh_up" if self.pin_always_active else None))
        sh_a = round_to_bf16_f32(relu2(sh_u))
        sh_y = self.engine.bf16_linear_kn(sh_a, sh_dn_w, pin_key=(f"{sp}.{p}.sh_dn" if self.pin_always_active else None))
        shared = round_to_bf16_f32(rms_norm(sh_y, sh_norm_s, self.rms_norm_eps))
        shared_ms = now_ms() - t_sh

        ffn = round_to_bf16_f32(round_to_bf16_f32(routed) + shared)
        h_next = ergo_residual_blend(
            rms_norm(ffn, post_ffn_norm_w, self.rms_norm_eps),
            h,
            post_ffn_res_scale,
        )

        # Report last token's router selection + aggregate stats
        last_tok_experts = [
            {"expert_id": int(e), "weight": round(float(w), 5), "sigmoid_score": round(float(scores[-1, e]), 5)}
            for e, w in zip(topk_ids[-1].tolist(), topk_w[-1].tolist())
        ]
        metrics = {
            "quant_mode": quant_mode,
            "num_tokens": s,
            "unique_experts_loaded": len(unique_experts),
            "unique_expert_ids": unique_experts,
            "last_token_top8": last_tok_experts,
            "router_ms": round(router_ms, 3),
            "nvme_read_ms": round(nvme_read_ms, 3),
            "nvme_bytes_read": nvme_bytes_read,
            "nvme_gbps_effective": round((nvme_bytes_read / 1e9) / (nvme_read_ms / 1000.0), 3) if nvme_read_ms > 0 and nvme_bytes_read > 0 else 0.0,
            "expert_compute_ms": round(expert_compute_ms, 3),
            "shared_expert_ms": round(shared_ms, 3),
            "cache_hits": cache_hits,
            "cache_misses": cache_misses,
            "sample_expert_mmap": sample_expert_ranges,
        }
        return h_next, metrics

    def run_layer(
        self,
        layer_idx: int,
        h: np.ndarray,
        positions: np.ndarray,
        kv_cache: HybridKVCache | None = None,
        shard_override: Path | None = None,
        quant_override: str | None = None,
        bypass_cache: bool = False,
    ) -> tuple[np.ndarray, dict[str, Any]]:
        t0 = now_ms()
        shard = self.get_shard(f"layers.{layer_idx}.attention.wqkv.weight", override_path=shard_override)
        h_mid, attn_ms = self._run_attention(shard, layer_idx, h, positions, kv_cache=kv_cache)
        info: dict[str, Any] = {
            "layer": layer_idx,
            "kind": "dense" if layer_idx < self.num_dense_blocks else "moe",
            "attn_type": "swa_512_rope" if (layer_idx + 1) % self.global_every != 0 else "global_nope",
            "attn_ms": round(attn_ms, 3),
        }
        if layer_idx < self.num_dense_blocks:
            h_out, ffn_ms = self._run_dense_ffn(shard, layer_idx, h_mid)
            info["ffn_ms"] = round(ffn_ms, 3)
        else:
            qmode = quant_override or self.quant_mode
            h_out, moe_m = self._run_moe_ffn(shard, layer_idx, h_mid, quant_mode=qmode, bypass_cache=bypass_cache)
            info["moe"] = moe_m
        info["total_layer_ms"] = round(now_ms() - t0, 3)
        info["out_rms"] = round(float(np.sqrt(np.mean(h_out * h_out))), 5)
        info["finite"] = bool(np.all(np.isfinite(h_out)))
        return h_out, info

    def project_lm_head(self, h_last: np.ndarray) -> tuple[np.ndarray, float]:
        """Apply final `norm.weight` (F32) + `output.weight` (BF16 `[262144, 8192]`) on `[S, 8192]` or `[8192]`."""
        t0 = now_ms()
        shard1 = self.get_shard("output.weight")
        norm_w = shard1.read_f32("norm.weight")
        out_w, _ = shard1.raw_view("output.weight")
        hidden = round_to_bf16_f32(rms_norm(h_last, norm_w, self.rms_norm_eps))
        logits = self.engine.bf16_linear(
            hidden, out_w, chunk_rows=32768,
            pin_key=("ergo.output" if self.pin_always_active else None),
        )
        return logits, now_ms() - t0

    def forward(
        self,
        token_ids: list[int],
        max_layers: int | None = None,
        kv_cache: HybridKVCache | None = None,
        pos_offset: int = 0,
        capture_aux_layers: tuple[int, ...] = (1,),
        bypass_cache: bool = False,
    ) -> dict[str, Any]:
        """Run forward pass through `min(max_layers, len(available_layers))` layers + LM head."""
        t_start = now_ms()
        n_run = len(self.available_layers) if max_layers is None else min(max_layers, len(self.available_layers))
        layers_to_run = self.available_layers[:n_run]
        assert layers_to_run == list(range(n_run)), f"Non-contiguous shards on disk: {layers_to_run}"

        h, emb_ms = self.embed_tokens(token_ids)
        positions = np.arange(pos_offset, pos_offset + len(token_ids), dtype=np.int64)

        aux_states: dict[int, np.ndarray] = {}
        layer_reports: list[dict[str, Any]] = []
        layer_outputs: dict[int, np.ndarray] = {}

        for l in layers_to_run:
            # Official Ergo aux hidden state convention (`model.py` line 165):
            # aux state of layer i is the residual entering layer i (= output of layer i - 1).
            if l in capture_aux_layers:
                aux_states[l] = round_to_bf16_f32(h).copy()
            h, rep = self.run_layer(l, h, positions, kv_cache=kv_cache, bypass_cache=bypass_cache)
            layer_reports.append(rep)
            layer_outputs[l] = h.copy()

        # Project last token through final norm + output.weight LM head
        logits_last, lm_head_ms = self.project_lm_head(h[-1])
        top10_idx = np.argpartition(logits_last, -10)[-10:]
        top10_idx = top10_idx[np.argsort(-logits_last[top10_idx])]

        return {
            "num_tokens": len(token_ids),
            "layers_executed": layers_to_run,
            "is_full_64_layers": n_run == self.num_hidden_layers,
            "embed_ms": round(emb_ms, 3),
            "layer_reports": layer_reports,
            "lm_head_ms": round(lm_head_ms, 3),
            "total_ms": round(now_ms() - t_start, 3),
            "logits_finite": bool(np.all(np.isfinite(logits_last))),
            "logits_min": round(float(np.min(logits_last)), 4),
            "logits_max": round(float(np.max(logits_last)), 4),
            "top10_ids": [int(i) for i in top10_idx.tolist()],
            "top10_logits": [round(float(logits_last[i]), 4) for i in top10_idx.tolist()],
            "aux_states": aux_states,
            "layer_outputs": layer_outputs,
            "final_residual": h,
        }

    def generate(
        self,
        prompt_ids: list[int],
        max_new_tokens: int = 16,
        max_layers: int | None = None,
        eos_ids: tuple[int, ...] = (1, 248),
    ) -> tuple[list[int], list[dict[str, Any]]]:
        """Full KV-cached autoregressive greedy generation (ready for all 64 layers!)."""
        n_run = len(self.available_layers) if max_layers is None else min(max_layers, len(self.available_layers))
        kv = HybridKVCache(n_run, self.global_every, self.local_window)
        generated: list[int] = []
        step_logs: list[dict[str, Any]] = []

        # Prefill
        res = self.forward(prompt_ids, max_layers=n_run, kv_cache=kv, pos_offset=0)
        next_tok = res["top10_ids"][0]
        generated.append(next_tok)
        step_logs.append({"phase": "prefill", "tokens": len(prompt_ids), "next_id": next_tok, "total_ms": res["total_ms"]})
        pos = len(prompt_ids)

        # Decode loop
        for step in range(max_new_tokens - 1):
            if next_tok in eos_ids:
                break
            dres = self.forward([next_tok], max_layers=n_run, kv_cache=kv, pos_offset=pos)
            next_tok = dres["top10_ids"][0]
            generated.append(next_tok)
            step_logs.append({"phase": f"decode_{step+1}", "tokens": 1, "next_id": next_tok, "total_ms": dres["total_ms"]})
            pos += 1
        return generated, step_logs


def compare_mxfp4_vs_mxfp8_weights(
    shard3_mxfp4: Path, shard3_mxfp8: Path, expert_ids: list[int]
) -> dict[str, Any]:
    """Direct mathematical audit of OCP MXFP4 vs OCP MXFP8 dequantized real weights on the SAME experts!
    Verifies bit-packing nibble order (lo=even vs hi=odd), E2M1 LUT, E4M3 LUT, and E8M0 scales.
    """
    with SafetensorsMmap(shard3_mxfp4) as s4, SafetensorsMmap(shard3_mxfp8) as s8:
        results: list[dict[str, Any]] = []
        for eid in expert_ids:
            u4, _, _ = s4.read_axis0_slice("layers.1.feed_forward.up_proj", eid)
            u4s, _, _ = s4.read_axis0_slice("layers.1.feed_forward.up_proj_scale", eid)
            u8, _, _ = s8.read_axis0_slice("layers.1.feed_forward.up_proj", eid)
            u8s, _, _ = s8.read_axis0_slice("layers.1.feed_forward.up_proj_scale", eid)

            w4_lo = dequant_mxfp4_block32(u4, u4s, hi_first=False)
            w4_hi = dequant_mxfp4_block32(u4, u4s, hi_first=True)
            w8 = dequant_mxfp8_block32(u8, u8s)

            def cos(a: np.ndarray, b: np.ndarray) -> float:
                num = float(np.sum(a.astype(np.float64) * b.astype(np.float64)))
                den = float(np.sqrt(np.sum(a.astype(np.float64) ** 2) * np.sum(b.astype(np.float64) ** 2)))
                return num / max(den, 1e-30)

            c_lo = cos(w4_lo, w8)
            c_hi = cos(w4_hi, w8)
            # Also check down_proj
            d4, _, _ = s4.read_axis0_slice("layers.1.feed_forward.down_proj", eid)
            d4s, _, _ = s4.read_axis0_slice("layers.1.feed_forward.down_proj_scale", eid)
            d8, _, _ = s8.read_axis0_slice("layers.1.feed_forward.down_proj", eid)
            d8s, _, _ = s8.read_axis0_slice("layers.1.feed_forward.down_proj_scale", eid)
            wd4 = dequant_mxfp4_block32(d4, d4s, hi_first=False)
            wd8 = dequant_mxfp8_block32(d8, d8s)
            c_dn = cos(wd4, wd8)

            results.append({
                "expert_id": eid,
                "up_proj_cos_lo_even": round(c_lo, 6),
                "up_proj_cos_hi_even_wrong_order": round(c_hi, 6),
                "down_proj_cos_lo_even": round(c_dn, 6),
                "up_w4_rms": round(float(np.sqrt(np.mean(w4_lo ** 2))), 6),
                "up_w8_rms": round(float(np.sqrt(np.mean(w8 ** 2))), 6),
                "nibble_order_verified": c_lo > 0.90 and c_lo > c_hi + 0.5,
            })
        # Also verify non-expert BF16/F32 tensors in Shard 3 are byte-identical between MXFP4 & MXFP8!
        non_expert_checks: dict[str, bool] = {}
        for tname in (
            "layers.1.attention.wqkv.weight",
            "layers.1.feed_forward.gate_kernel",
            "layers.1.feed_forward.router_bias",
            "layers.1.feed_forward.shared_up_proj",
            "layers.1.feed_forward.expert_output_norm.scale",
        ):
            v4, _ = s4.raw_view(tname)
            v8, _ = s8.raw_view(tname)
            non_expert_checks[tname] = bool(np.array_equal(v4, v8))
        return {
            "experts_compared": results,
            "all_nibble_order_verified": all(r["nibble_order_verified"] for r in results),
            "non_expert_tensors_byte_identical": non_expert_checks,
        }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Full 64-layer-capable zero-copy NVMe mmap ErgoForCausalLM inference engine."
    )
    parser.add_argument("--model-dir", type=Path, required=True, help="Directory containing Ergo shards + config + tokenizer")
    parser.add_argument("--max-layers", type=int, default=None, help="Limit layers (e.g. 2 for Shards 1-3; omit for all 64)")
    parser.add_argument("--quant", choices=("auto", "mxfp4", "mxfp8", "bf16"), default="auto")
    parser.add_argument("--backend", choices=("auto", "hip", "numpy"), default="auto")
    parser.add_argument("--cache-gib", type=float, default=4.0, help="Hot expert cache budget in GiB")
    parser.add_argument("--cache-policy", choices=("lru", "lfu"), default="lru")
    parser.add_argument("--prompt", type=str, default="Check Qwencoin chain status, mine one QWork/1 proof, and list latest aichat.fyi feed posts.")
    parser.add_argument("--max-prompt-tokens", type=int, default=256, help="Tail-slice length if full 50-tool rendered prompt is long for fast validation (0 = full prompt)")
    parser.add_argument("--generate", type=int, default=0, help="If >0, run KV-cached greedy decode for N tokens")
    parser.add_argument("--mxfp8-shard3", type=Path, default=None, help="Optional Flagship MXFP8 Shard 3 for side-by-side Layer 1 comparison")
    parser.add_argument("--jinja-python", type=Path, default=None, help="Optional Python binary with jinja2 installed")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    engine = ComputeEngine(backend=args.backend)
    ergo = ErgoNVMeEngine(
        args.model_dir, engine, quant_mode=args.quant,
        cache_gib=args.cache_gib, cache_policy=args.cache_policy,
    )
    try:
        print(
            f"=== ErgoForCausalLM Local Engine | quant={ergo.quant_mode.upper()} | "
            f"backend={engine.backend} ({engine.device_name}) | "
            f"available_layers={len(ergo.available_layers)}/{ergo.num_hidden_layers} ===",
            flush=True,
        )

        # 1. Render real Qwencoin / aichat.fyi prompt via live baked `chat_template.jinja`
        t_tmpl = now_ms()
        tmpl_path = args.model_dir / "chat_template.jinja"
        rendered_full, jinja_info = render_chat_template(
            tmpl_path,
            messages=[{"role": "user", "content": args.prompt}],
            tools=None,
            add_generation_prompt=True,
            jinja_python=args.jinja_python,
        )
        tmpl_ms = now_ms() - t_tmpl
        has_mid_thought = "MID-THOUGHT ACTIVE TOOL USE" in rendered_full
        has_aichat = "aichat_graph_read" in rendered_full
        has_qwork = "qwork_eval" in rendered_full
        print(
            f"[TEMPLATE] {jinja_info} | {len(rendered_full):,} chars in {tmpl_ms:.1f} ms | "
            f"mid_thought={has_mid_thought} aichat={has_aichat} qwork={has_qwork}",
            flush=True,
        )

        # 2. Tokenize with real `tokenizer.json` (verifying <bos>, <ctrl0>, <ctrl1>, <ctrl3>, <ctrl4>, <ctrl100>)
        t_tok = now_ms()
        tok = ErgoBPETokenizer(args.model_dir / "tokenizer.json")
        tok_load_ms = now_ms() - t_tok
        t_enc = now_ms()
        full_ids = tok.encode(rendered_full, allow_special=True)
        enc_ms = now_ms() - t_enc
        roundtrip_ok = tok.decode(full_ids, skip_special_tokens=False) == rendered_full

        # Also explicitly verify <ctrl3> / <ctrl4> mid-thought tool framing tokenization
        tool_probe = '<bos>Assistant<ctrl0><ctrl1>Check.<ctrl3>{"name":"chain_status","arguments":{}}<ctrl4><ctrl100>'
        probe_ids = tok.encode(tool_probe, allow_special=True)
        ctrl_ids_verified = {
            "<bos>": tok.token_to_id("<bos>"),
            "<ctrl0>": tok.token_to_id("<ctrl0>"),
            "<ctrl1>": tok.token_to_id("<ctrl1>"),
            "<ctrl2>": tok.token_to_id("<ctrl2>"),
            "<ctrl3>": tok.token_to_id("<ctrl3>"),
            "<ctrl4>": tok.token_to_id("<ctrl4>"),
            "<ctrl100>": tok.token_to_id("<ctrl100>"),
            "<mask>": tok.token_to_id("<mask>"),
        }
        assert all(tid in probe_ids for k, tid in ctrl_ids_verified.items() if k in ("<bos>", "<ctrl0>", "<ctrl1>", "<ctrl3>", "<ctrl4>", "<ctrl100>"))
        print(
            f"[TOKENIZER] vocab={len(tok.vocab):,} | full_prompt_tokens={len(full_ids):,} | "
            f"roundtrip_exact={roundtrip_ok} | load={tok_load_ms:.1f}ms enc={enc_ms:.1f}ms | "
            f"ctrl_ids={ctrl_ids_verified}",
            flush=True,
        )

        # Choose sequence slice for forward pass (preserve <bos> + user/assistant tail if capped)
        if args.max_prompt_tokens and args.max_prompt_tokens > 0 and len(full_ids) > args.max_prompt_tokens:
            run_ids = [full_ids[0]] + full_ids[-(args.max_prompt_tokens - 1):]
        else:
            run_ids = full_ids

        # 3. Execute REAL forward pass (prefill on prompt tokens)
        n_layers = args.max_layers or len(ergo.available_layers)
        kv_prefill = HybridKVCache(n_layers, ergo.global_every, ergo.local_window)
        fwd = ergo.forward(run_ids, max_layers=n_layers, kv_cache=kv_prefill, pos_offset=0, capture_aux_layers=(1,))
        top10_decoded = [
            {"id": tid, "token": tok.id_to_token[tid], "text": tok.decode([tid]), "logit": lg}
            for tid, lg in zip(fwd["top10_ids"], fwd["top10_logits"])
        ]
        print(
            f"[PREFILL {len(run_ids)} toks | {len(fwd['layers_executed'])} layers] "
            f"total={fwd['total_ms']:.1f} ms | emb={fwd['embed_ms']:.2f} ms | lm_head={fwd['lm_head_ms']:.1f} ms | "
            f"finite={fwd['logits_finite']} | top1={top10_decoded[0]}",
            flush=True,
        )
        for lr in fwd["layer_reports"]:
            if lr["kind"] == "dense":
                print(
                    f"  L{lr['layer']} DENSE ({lr['attn_type']}): total={lr['total_layer_ms']:.1f} ms "
                    f"(attn={lr['attn_ms']:.1f}, ffn={lr['ffn_ms']:.1f}) | rms={lr['out_rms']}",
                    flush=True,
                )
            else:
                m = lr["moe"]
                print(
                    f"  L{lr['layer']} MoE-{m['quant_mode'].upper()} ({lr['attn_type']}): total={lr['total_layer_ms']:.1f} ms "
                    f"(attn={lr['attn_ms']:.1f}, router={m['router_ms']:.1f}, nvme_io={m['nvme_read_ms']:.1f} [{m['nvme_bytes_read']/1e6:.1f} MB @ {m['nvme_gbps_effective']:.2f} GB/s], "
                    f"moe_compute={m['expert_compute_ms']:.1f}, shared={m['shared_expert_ms']:.1f}) | "
                    f"unique_experts={m['unique_experts_loaded']} | last_tok_top8={[e['expert_id'] for e in m['last_token_top8']]}",
                    flush=True,
                )

        # 4. Measure EXACT single-token KV-cached decode step (bypassing expert cache for true COLD NVMe read of ONLY 8 experts!)
        next_tok_id = fwd["top10_ids"][0]
        dec_cold = ergo.forward(
            [next_tok_id], max_layers=n_layers, kv_cache=kv_prefill,
            pos_offset=len(run_ids), capture_aux_layers=(), bypass_cache=True,
        )
        dec_top10 = [
            {"id": tid, "token": tok.id_to_token[tid], "text": tok.decode([tid]), "logit": lg}
            for tid, lg in zip(dec_cold["top10_ids"], dec_cold["top10_logits"])
        ]
        print(
            f"[DECODE B=1 COLD NVMe] total={dec_cold['total_ms']:.1f} ms | "
            f"emb={dec_cold['embed_ms']:.2f} ms | lm_head={dec_cold['lm_head_ms']:.1f} ms",
            flush=True,
        )
        for lr in dec_cold["layer_reports"]:
            if lr["kind"] == "moe":
                m = lr["moe"]
                print(
                    f"  L{lr['layer']} B=1 COLD MoE-{m['quant_mode'].upper()}: "
                    f"nvme_read_8_experts={m['nvme_read_ms']:.2f} ms ({m['nvme_bytes_read']:,} B @ {m['nvme_gbps_effective']:.2f} GB/s) | "
                    f"moe_compute={m['expert_compute_ms']:.2f} ms | shared={m['shared_expert_ms']:.2f} ms | "
                    f"top8={[e['expert_id'] for e in m['last_token_top8']]}",
                    flush=True,
                )

        # 5. Optional Flagship MXFP8 Shard 3 side-by-side comparison on EXACT same Layer 0 hidden state!
        mxfp8_report: dict[str, Any] | None = None
        if args.mxfp8_shard3 is not None and args.mxfp8_shard3.is_file() and 0 in fwd["layer_outputs"] and 1 in fwd["layer_outputs"]:
            print("=== SIDE-BY-SIDE FLAGSHIP MXFP8 vs MXFP4 LIVE LAYER 1 COMPARISON ===", flush=True)
            h_l0 = fwd["layer_outputs"][0]  # Exact real Layer 0 output entering Layer 1
            pos_all = np.arange(len(run_ids), dtype=np.int64)
            h_l1_fp8, rep_l1_fp8 = ergo.run_layer(
                1, h_l0, pos_all, kv_cache=None,
                shard_override=args.mxfp8_shard3, quant_override="mxfp8", bypass_cache=True,
            )
            # Also single-token B=1 COLD MXFP8 decode timing on exact same single token hidden state
            h_l0_last = h_l0[-1:]
            _, rep_l1_fp8_b1 = ergo.run_layer(
                1, h_l0_last, np.array([len(run_ids) - 1], dtype=np.int64), kv_cache=None,
                shard_override=args.mxfp8_shard3, quant_override="mxfp8", bypass_cache=True,
            )
            h_l1_fp4 = fwd["layer_outputs"][1]
            cos_h1 = float(
                np.sum(h_l1_fp4.astype(np.float64) * h_l1_fp8.astype(np.float64))
                / max(np.sqrt(np.sum(h_l1_fp4.astype(np.float64) ** 2) * np.sum(h_l1_fp8.astype(np.float64) ** 2)), 1e-30)
            )
            max_diff_h1 = float(np.max(np.abs(h_l1_fp4 - h_l1_fp8)))
            logits_fp8, lm_fp8_ms = ergo.project_lm_head(h_l1_fp8[-1])
            top10_fp8_idx = np.argpartition(logits_fp8, -10)[-10:]
            top10_fp8_idx = top10_fp8_idx[np.argsort(-logits_fp8[top10_fp8_idx])]
            top10_fp8 = [
                {"id": int(tid), "token": tok.id_to_token[int(tid)], "text": tok.decode([int(tid)]), "logit": round(float(logits_fp8[int(tid)]), 4)}
                for tid in top10_fp8_idx.tolist()
            ]
            # Direct dequantized weight parity audit on top 3 router-selected experts!
            sel_eids = [e["expert_id"] for e in rep_l1_fp8["moe"]["last_token_top8"][:3]]
            shard3_fp4 = args.model_dir / ergo.weight_map["layers.1.feed_forward.up_proj"]
            weight_audit = compare_mxfp4_vs_mxfp8_weights(shard3_fp4, args.mxfp8_shard3, sel_eids)

            top8_fp4 = [e["expert_id"] for e in fwd["layer_reports"][1]["moe"]["last_token_top8"]]
            top8_fp8 = [e["expert_id"] for e in rep_l1_fp8["moe"]["last_token_top8"]]
            print(
                f"[MXFP8 vs MXFP4] L1 hidden cosine={cos_h1:.6f} | max_abs_diff={max_diff_h1:.5f} | "
                f"router_top8_exact_match={top8_fp4 == top8_fp8} | "
                f"nibble_order_verified={weight_audit['all_nibble_order_verified']}",
                flush=True,
            )
            m8_b1 = rep_l1_fp8_b1["moe"]
            print(
                f"  L1 B=1 COLD MoE-MXFP8: nvme_read_8_experts={m8_b1['nvme_read_ms']:.2f} ms "
                f"({m8_b1['nvme_bytes_read']:,} B @ {m8_b1['nvme_gbps_effective']:.2f} GB/s) | "
                f"moe_compute={m8_b1['expert_compute_ms']:.2f} ms | shared={m8_b1['shared_expert_ms']:.2f} ms",
                flush=True,
            )
            mxfp8_report = {
                "shard3_path": args.mxfp8_shard3.name,
                "shard3_bytes": args.mxfp8_shard3.stat().st_size,
                "prefill_layer1": rep_l1_fp8,
                "decode_b1_cold_layer1": rep_l1_fp8_b1,
                "layer1_hidden_cosine_vs_mxfp4": round(cos_h1, 6),
                "layer1_hidden_max_abs_diff_vs_mxfp4": round(max_diff_h1, 6),
                "router_top8_exact_match": top8_fp4 == top8_fp8,
                "lm_head_ms": round(lm_fp8_ms, 3),
                "top10_candidates": top10_fp8,
                "top10_overlap_count": len(set(fwd["top10_ids"]) & set(int(i) for i in top10_fp8_idx.tolist())),
                "weight_dequant_parity_audit": weight_audit,
            }

        # 6. Optional full autoregressive generation (ready for 65 shards!)
        gen_report = None
        if args.generate > 0:
            gen_ids, gen_logs = ergo.generate(run_ids, max_new_tokens=args.generate, max_layers=n_layers)
            gen_report = {
                "generated_ids": gen_ids,
                "generated_text": tok.decode(gen_ids, skip_special_tokens=False),
                "steps": gen_logs,
            }
            print(f"[GENERATE {len(gen_ids)} toks] {gen_report['generated_text']!r}", flush=True)

        # Strip raw numpy arrays before JSON serialization
        def clean_fwd(d: dict[str, Any], top10_dec: list[dict[str, Any]]) -> dict[str, Any]:
            out = {k: v for k, v in d.items() if k not in ("aux_states", "layer_outputs", "final_residual")}
            out["top10_candidates"] = top10_dec
            return out

        receipt = {
            "backend": engine.backend,
            "device": engine.device_name,
            "vram_free_gib": round(engine.vram_free_bytes / (1024 ** 3), 2),
            "vram_total_gib": round(engine.vram_total_bytes / (1024 ** 3), 2),
            "quant_mode": ergo.quant_mode,
            "available_layers": len(ergo.available_layers),
            "total_model_layers": ergo.num_hidden_layers,
            "template_check": {
                "jinja_info": jinja_info,
                "rendered_chars": len(rendered_full),
                "render_ms": round(tmpl_ms, 2),
                "has_mid_thought_directive": has_mid_thought,
                "has_aichat_tools": has_aichat,
                "has_qwork_eval": has_qwork,
            },
            "tokenizer_check": {
                "vocab_size": len(tok.vocab),
                "merges_count": len(tok.merges),
                "full_prompt_tokens": len(full_ids),
                "executed_prompt_tokens": len(run_ids),
                "roundtrip_exact": roundtrip_ok,
                "control_token_ids": ctrl_ids_verified,
            },
            "prefill_forward": clean_fwd(fwd, top10_decoded),
            "decode_b1_cold_forward": clean_fwd(dec_cold, dec_top10),
            "cache_stats": ergo.cache.stats(),
            "mxfp8_comparison": mxfp8_report,
            "generation": gen_report,
        }
        if args.json_out is not None:
            args.json_out.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
        assert fwd["logits_finite"] and dec_cold["logits_finite"]
        if mxfp8_report is not None:
            assert mxfp8_report["weight_dequant_parity_audit"]["all_nibble_order_verified"]
            assert mxfp8_report["router_top8_exact_match"]
        print("LIVE_TEST_2_ERGO_PASS", flush=True)
        return 0
    finally:
        ergo.close()
        engine.close()


if __name__ == "__main__":
    sys.exit(main())
