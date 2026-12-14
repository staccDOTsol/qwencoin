"""Self-contained Hero 4 staccs/* model catalog for tools/hosted_gateway.

Defines canonical ModelTierSpec and HERO_TIERS inline so RunPod pods syncing
`tools/*` always serve up-to-date `local_cmd` / `llama_cmd` metadata even if
an older `qwencoin_runner` directory exists on disk.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class ModelTierSpec:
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
        return f"uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run {self.repo_id}"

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


HERO_TIERS = (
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
        quant="Q4_K",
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

FALLBACK_RAILS: tuple[dict[str, object], ...] = (
    {"rank": 1, "cell": "h3_v1", "name": "DustWarrant", "axis": "H3 x V1", "enabled": True, "top_mutation": "V1' Ambient Audit-Shorting & Warrant Underwriting Pools", "hf_funnel_hook": "uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run --ambient-warrants", "hf_repo": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "module": "rails.nontraditional.h3_v1", "spec_path": "docs/rails/h3_v1.md", "summary": "Zero-capital idle-GPU Lean 4 proof-mining over Taproot PTLC sweeps."},
    {"rank": 2, "cell": "h2_v1", "name": "BreachWarrant (bw/v1)", "axis": "H2 x V1", "enabled": True, "top_mutation": "V1' Slashable PR-Warranty Bonds for Autonomous Coding Agents", "hf_funnel_hook": "Leanify/1 derived[] kernel verdicts + zero-theft burn vaults", "hf_repo": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin", "module": "rails.nontraditional.h2_v1", "spec_path": "docs/rails/h2_v1.md", "summary": "Zero-judge multi-oracle DLC invariant disproof pricing and 0-day PTLC rebate vaults."},
    {"rank": 3, "cell": "h4_v2", "name": "Engram-Seal (qwg/engram/1)", "axis": "H4 x V2", "enabled": True, "top_mutation": "H4' Anti-Engram Immunogen Bounties (Negative-Knowledge Distillation)", "hf_funnel_hook": "Weight-pinned LoRA & failure-memory capsules locked to staccs/*", "hf_repo": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "module": "rails.nontraditional.h4_v2", "spec_path": "docs/rails/h4_v2.md", "summary": "Forkable swarm memory and LoRA capsules with single-tx upstream fork royalties."},
    {"rank": 4, "cell": "h1_v1", "name": "WarrantSwap", "axis": "H1 x V1", "enabled": True, "top_mutation": "V1' Continuous Proof-of-Break Collateral (Executable Audit Badges & Custody Kill-Switches)", "hf_funnel_hook": "Standing v3/P2A refutation vaults wired into custody gates", "hf_repo": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin", "module": "rails.nontraditional.h1_v1", "spec_path": "docs/rails/h1_v1.md", "summary": "Weight-bound proof-carrying bug-bounty and audit clearinghouse."},
    {"rank": 5, "cell": "h2_v2", "name": "Ashline (BVS-1)", "axis": "H2 x V2", "enabled": True, "top_mutation": "H2' Adversarial Canary-Hunting Pools (TX_burn:1 Connector + Qwencoin OP_CSFS)", "hf_funnel_hook": "Zero-capital vouch syndicates for multi-agent subcontracting", "hf_repo": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "module": "rails.nontraditional.h2_v2", "spec_path": "docs/rails/h2_v2.md", "summary": "Zero-theft slash-to-burn vouch syndicate rail with deterministic TX_burn:1 connector binding."},
    {"rank": 6, "cell": "h3_v2", "name": "DustSwarm (qwork-barter/1)", "axis": "H3 x V2", "enabled": True, "top_mutation": "H3' Pre-Funded 3-Leaf Taproot Commit-Reveal Anti-Abort Lottery Vault (P_lottery)", "hf_funnel_hook": "uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run --barter (0-byte idle compute netting)", "hf_repo": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "module": "rails.nontraditional.h3_v2", "spec_path": "docs/rails/h3_v2.md", "summary": "Zero-invoice QWork/1 peer compute barter with 3-leaf anti-abort lotteries."},
    {"rank": 7, "cell": "h4_v1", "name": "PinSeal", "axis": "H4 x V1", "enabled": True, "top_mutation": "V4' Permissionless Synthetic Bounties via 2-of-3 Multi-Oracle LKP1 DLCs", "hf_funnel_hook": "Alpha-invariant LKP1 proof-DAG royalties pinned to Leanify/1 shards", "hf_repo": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin", "module": "rails.nontraditional.h4_v1", "spec_path": "docs/rails/h4_v1.md", "summary": "Forkable BIP-340 proof and exploit-regression graphs with multi-oracle DLC underwriting."},
    {"rank": 8, "cell": "h1_v2", "name": "WPSR (Warrant-PCR Subcontract Rail)", "axis": "H1 x V2", "enabled": True, "top_mutation": "V2' Zero-Capital Swarm Surety (Vouch-as-Credit-Line)", "hf_funnel_hook": "In-weight sha256.* 64B PCR checkpoints for ephemeral subagents", "hf_repo": "staccs/Qwen3-4B-Instruct-2507-Qwencoin", "module": "rails.nontraditional.h1_v2", "spec_path": "docs/rails/h1_v2.md", "summary": "Per-step PTLC subcontract settlement gated by weight-resident sha256.* PCR chains."},
    {"rank": 9, "cell": "h3_v3", "name": "SPORE-DUST", "axis": "H3 x V3", "enabled": True, "top_mutation": "H3' Streisand Covenants (CSV Takedown Surge Replication for staccs/* Weights)", "hf_funnel_hook": "Blossom / BitTorrent / .onion mirror surge if HF repo ever 404s", "hf_repo": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF", "module": "rails.nontraditional.h3_v3", "spec_path": "docs/rails/h3_v3.md", "summary": "Zero-account QWork/1 seeding with atomic SIGHASH_ALL Dust Connectors and CSV surges."},
    {"rank": 10, "cell": "h1_v3", "name": "Blackline Notary (rwu/v1)", "axis": "H1 x V3", "enabled": True, "top_mutation": "V' Dead-Man's Preimage-Bounty & Duress-Equivocation Canary Rail", "hf_funnel_hook": "Air-gapped local abliterated staccs/* weights for forensic redaction", "hf_repo": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin", "module": "rails.nontraditional.h1_v3", "spec_path": "docs/rails/h1_v3.md", "summary": "Air-gapped Merkle-redaction warrants with atomic selective leaf unseals."},
    {"rank": 11, "cell": "h2_v3", "name": "CANARY-SLASH", "axis": "H2 x V3", "enabled": True, "top_mutation": "H' LADDER-DURESS v2 (Keyed-PRF Subliminal Duress Nonce + CSV Seizure Fallback)", "hf_funnel_hook": "Self-custodied v3/P2A zero-theft burn vaults + coercer-blind alarms", "hf_repo": "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF", "module": "rails.nontraditional.h2_v3", "spec_path": "docs/rails/h2_v3.md", "summary": "Adversarial provenance escrow with 100% zero-theft burn vaults and subliminal duress."},
    {"rank": 12, "cell": "h4_v3", "name": "WitnessDAG", "axis": "H4 x V3", "enabled": True, "top_mutation": "V3' Canary-CTV Coercion-Evident Anti-Catch-and-Kill Rail", "hf_funnel_hook": "e2ee/v2 forward-secret tipster capsules verified on local abliterated models", "hf_repo": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin", "module": "rails.nontraditional.h4_v3", "spec_path": "docs/rails/h4_v3.md", "summary": "Bitcoin-anchored forkable intelligence dossiers unlocked atomically on PTLC settlement."},
)


def list_nontraditional_rails() -> list[dict[str, object]]:
    try:
        from rails.nontraditional.registry import list_rails

        return list_rails()
    except Exception:  # noqa: BLE001
        return [dict(r) for r in FALLBACK_RAILS]


__all__ = ["HERO_TIERS", "ModelTierSpec", "FALLBACK_RAILS", "list_nontraditional_rails"]


# Only the hybrid 9B template gets a direct-answer default. Other model
# families retain their own defaults; no prompts or sampler settings change.
QWEN_9B = HERO_TIERS[1].repo_id
AUTO_MODELS = {"", "auto", "aichat/auto", "openrouter/auto", "qwencoin/auto", "default"}
MODEL_ALIASES = {
    alias: tier.repo_id
    for tier, aliases in zip(HERO_TIERS, (
        ("staccs/qwen3-4b", "qwen3:4b", "qwen3-4b", "qwen-4b"),
        ("staccs/qwen3.5-9b", "qwen3.5:9b", "qwen3.5-9b", "qwen-9b", "qwen3.5-9b-ablit"),
        ("staccs/qwen4-35b", "qwen4:35b", "qwen4-35b", "qwen-35b"),
        ("staccs/deepseek-v4.1", "deepseek-v4.1", "deepseek-v4.1:latest", "deepseek-v4.1-flash"),
    ))
    for alias in (*aliases, tier.repo_id.lower())
}


def thinking_preference(req: dict[str, Any]) -> bool | None:
    """Extract just the per-request switch, never arbitrary template arguments."""
    template = req.get("chat_template_kwargs")
    thinking = req.get("thinking")
    for value in (req.get("enable_thinking"), template.get("enable_thinking") if isinstance(template, dict) else None, thinking, req.get("think")):
        if isinstance(value, bool):
            return value
    if isinstance(thinking, dict) and thinking.get("type") in ("enabled", "disabled"):
        return thinking["type"] == "enabled"
    reasoning = req.get("reasoning")
    if isinstance(reasoning, dict) and isinstance(reasoning.get("enabled"), bool):
        return reasoning["enabled"]
    effort = req.get("reasoning_effort") or (reasoning.get("effort") if isinstance(reasoning, dict) else None)
    if effort in ("none", "minimal", "low", "medium", "high", "xhigh"):
        return effort != "none"
    return None


def thinking_for_model(model: str, preference: bool | None) -> bool | None:
    if MODEL_ALIASES.get(model.lower()) == QWEN_9B:
        return preference is True
    return None
