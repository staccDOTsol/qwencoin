"""Self-contained Hero 4 staccs/* model catalog for tools/hosted_gateway.

Imports from `qwencoin_runner.hardware` when available, with an identical inline fallback
so RunPod pods syncing only `tools/*` run with zero external imports.
"""
from __future__ import annotations

try:
    from qwencoin_runner.hardware import HERO_TIERS, ModelTierSpec
except ImportError:
    from dataclasses import asdict, dataclass
    from typing import Any

    @dataclass(frozen=True)
    class ModelTierSpec:  # type: ignore[no-redef]
        tier_id: str
        label: str
        min_ram_gb: int
        max_ram_gb: int | None
        repo_id: str
        quant: str
        gguf_size_gib: float
        min_free_ram_gib: float
        n_ctx: int
        mtp_draft: bool
        lazy_ple: bool
        batch_size: int
        ubatch_size: int
        kv_cache_type: str = "q8_0"
        filename: str = ""

        @property
        def huggingface_url(self) -> str:
            return f"https://huggingface.co/{self.repo_id}"

        @property
        def hf_selector(self) -> str:
            return f"{self.repo_id}:{self.quant}" if self.quant else self.repo_id

        @property
        def local_cmd(self) -> str:
            return f"uvx qwencoin run {self.repo_id}"

        @property
        def llama_cmd(self) -> str:
            parts = [f"llama-server -hf {self.hf_selector} --jinja -c {self.n_ctx} -np 1"]
            parts.append(
                f"-ctk {self.kv_cache_type} -ctv {self.kv_cache_type} -b {self.batch_size} -ub {self.ubatch_size}"
            )
            if self.mtp_draft:
                parts.append("--spec-type draft-mtp")
            if self.lazy_ple:
                parts.append("-lzm on")
            return " ".join(parts)

        def to_dict(self) -> dict[str, Any]:
            d = asdict(self)
            d["huggingface_url"] = self.huggingface_url
            d["hf_selector"] = self.hf_selector
            d["local_cmd"] = self.local_cmd
            d["llama_cmd"] = self.llama_cmd
            return d

    HERO_TIERS = (  # type: ignore[assignment]
        ModelTierSpec(
            tier_id="tier_8_16gb",
            label="8 to 16 GB RAM / VRAM",
            min_ram_gb=8,
            max_ram_gb=15,
            repo_id="staccs/Qwen3-4B-Instruct-2507-Qwencoin",
            quant="Q4_K_M",
            gguf_size_gib=2.8,
            min_free_ram_gib=4.5,
            n_ctx=32768,
            mtp_draft=False,
            lazy_ple=False,
            batch_size=1024,
            ubatch_size=256,
        ),
        ModelTierSpec(
            tier_id="tier_16_24gb",
            label="16 to 24 GB Unified / VRAM (M5 Pro daily driver)",
            min_ram_gb=16,
            max_ram_gb=35,
            repo_id="staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
            quant="IQ4_NL",
            gguf_size_gib=6.29,
            min_free_ram_gib=10.5,
            n_ctx=65536,
            mtp_draft=True,
            lazy_ple=False,
            batch_size=2048,
            ubatch_size=512,
        ),
        ModelTierSpec(
            tier_id="tier_36_64gb",
            label="36 to 64 GB Unified Mac / >=16 GB VRAM + >=32 GB RAM (M3 Max / Z13)",
            min_ram_gb=36,
            max_ram_gb=95,
            repo_id="staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
            quant="UD-Q4_K_XL",
            gguf_size_gib=22.8,
            min_free_ram_gib=26.0,
            n_ctx=65536,
            mtp_draft=True,
            lazy_ple=True,
            batch_size=2048,
            ubatch_size=512,
        ),
        ModelTierSpec(
            tier_id="tier_128gb_plus",
            label="128+ GB High-Memory Workstation",
            min_ram_gb=128,
            max_ram_gb=None,
            repo_id="staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF",
            quant="",
            filename="DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-q4k-mtpnative.gguf",
            gguf_size_gib=92.31,
            min_free_ram_gib=104.0,
            n_ctx=65536,
            mtp_draft=True,
            lazy_ple=False,
            batch_size=2048,
            ubatch_size=512,
        ),
    )

__all__ = ["HERO_TIERS", "ModelTierSpec"]
