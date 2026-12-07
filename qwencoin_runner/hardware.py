"""Hardware auto-sizing, disk/RAM preflight checks, and pinned llama-server command builder."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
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
        parts.append(f"-ctk {self.kv_cache_type} -ctv {self.kv_cache_type} -b {self.batch_size} -ub {self.ubatch_size}")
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


# Canonical 4-tier hardware-sized staccs/* Hero GGUF+Circuit catalog
HERO_TIERS: tuple[ModelTierSpec, ...] = (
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

HERO_BY_REPO: dict[str, ModelTierSpec] = {t.repo_id.lower(): t for t in HERO_TIERS}


@dataclass
class HardwareProfile:
    os_name: str
    arch: str
    cpu_count: int
    total_ram_gib: float
    unified_memory: bool
    vram_gib: float
    gpu_name: str
    free_disk_gib: float
    cache_dir: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _detect_total_ram_gib() -> float:
    if sys.platform == "darwin":
        try:
            out = subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=3).strip()
            return round(int(out) / (1024**3), 2)
        except Exception:  # noqa: BLE001
            pass
    if sys.platform.startswith("linux"):
        try:
            for line in Path("/proc/meminfo").read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    return round(kb / (1024**2), 2)
        except Exception:  # noqa: BLE001
            pass
    if sys.platform == "win32":
        try:
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
                return round(stat.ullTotalPhys / (1024**3), 2)
        except Exception:  # noqa: BLE001
            pass
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        psize = os.sysconf("SC_PAGE_SIZE")
        if pages > 0 and psize > 0:
            return round((pages * psize) / (1024**3), 2)
    except Exception:  # noqa: BLE001
        pass
    return 16.0


def _detect_gpu() -> tuple[float, str, bool]:
    """Return (vram_gib, gpu_name, unified_memory)."""
    arch = platform.machine().lower()
    if sys.platform == "darwin" and arch in ("arm64", "aarch64"):
        ram = _detect_total_ram_gib()
        # Apple Silicon Metal working-set budget is ~75% of unified RAM
        return round(ram * 0.75, 2), "Apple Silicon Metal (Unified)", True
    if shutil.which("nvidia-smi"):
        try:
            out = subprocess.check_output(
                ["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
                text=True,
                timeout=4,
            ).strip()
            if out:
                first = out.splitlines()[0].split(",")
                name = first[0].strip()
                mib = float(first[1].strip())
                return round(mib / 1024.0, 2), name, False
        except Exception:  # noqa: BLE001
            pass
    if shutil.which("rocm-smi"):
        try:
            out = subprocess.check_output(["rocm-smi", "--showmeminfo", "vram"], text=True, timeout=4)
            for line in out.splitlines():
                if "VRAM Total Memory" in line:
                    toks = [t for t in line.replace(":", " ").split() if t.isdigit()]
                    if toks:
                        return round(int(toks[-1]) / (1024**3), 2), "AMD ROCm GPU", False
        except Exception:  # noqa: BLE001
            pass
    return 0.0, "CPU", False


def detect_hardware(cache_dir: Path | None = None) -> HardwareProfile:
    target_dir = cache_dir or (Path.home() / ".cache" / "qwencoin")
    probe_dir = target_dir if target_dir.exists() else target_dir.parent
    if not probe_dir.exists():
        probe_dir = Path.home()
    usage = shutil.disk_usage(probe_dir)
    ram_gib = _detect_total_ram_gib()
    vram_gib, gpu_name, unified = _detect_gpu()
    return HardwareProfile(
        os_name=sys.platform,
        arch=platform.machine(),
        cpu_count=os.cpu_count() or 4,
        total_ram_gib=ram_gib,
        unified_memory=unified,
        vram_gib=vram_gib,
        gpu_name=gpu_name,
        free_disk_gib=round(usage.free / (1024**3), 2),
        cache_dir=str(target_dir),
    )


def select_model_for_hardware(hw: HardwareProfile, requested_repo: str | None = None) -> ModelTierSpec:
    """Select the canonical staccs/* Hero tier for the detected hardware (or honor explicit repo)."""
    if requested_repo:
        clean = requested_repo.strip()
        repo_only, _, quant_ov = clean.partition(":")
        known = HERO_BY_REPO.get(repo_only.lower())
        if known is not None:
            if quant_ov:
                return ModelTierSpec(
                    tier_id=known.tier_id,
                    label=known.label,
                    min_ram_gb=known.min_ram_gb,
                    max_ram_gb=known.max_ram_gb,
                    repo_id=known.repo_id,
                    quant=quant_ov,
                    gguf_size_gib=known.gguf_size_gib,
                    min_free_ram_gib=known.min_free_ram_gib,
                    n_ctx=known.n_ctx,
                    mtp_draft=known.mtp_draft,
                    lazy_ple=known.lazy_ple,
                    batch_size=known.batch_size,
                    ubatch_size=known.ubatch_size,
                    kv_cache_type=known.kv_cache_type,
                )
            return known
        # Unknown custom staccs/* repo: default to safe 16-24 GB runtime envelope
        return ModelTierSpec(
            tier_id="custom",
            label="Custom Hugging Face model",
            min_ram_gb=16,
            max_ram_gb=None,
            repo_id=repo_only,
            quant=quant_ov,
            gguf_size_gib=6.5,
            min_free_ram_gib=10.0,
            n_ctx=65536,
            mtp_draft=True,
            lazy_ple="qwen4" in repo_only.lower(),
            batch_size=2048,
            ubatch_size=512,
        )

    # Auto-size strictly to avoid swap thrash on 24 GB unified Macs!
    ram = hw.total_ram_gib
    vram = hw.vram_gib
    if ram >= 128.0:
        return HERO_TIERS[3]  # 128+ GB DeepSeek-V4.1 (92.31 GiB GGUF)
    if (hw.unified_memory and ram >= 36.0) or (not hw.unified_memory and vram >= 16.0 and ram >= 32.0):
        return HERO_TIERS[2]  # 36-96 GB Qwen4-35B-A3B + -lzm on
    if ram >= 16.0:
        return HERO_TIERS[1]  # 16-24 GB M5 daily driver Qwen3.5-9B IQ4_NL MTP
    return HERO_TIERS[0]  # 8-16 GB Qwen3-4B


def preflight_check(
    hw: HardwareProfile,
    spec: ModelTierSpec,
    *,
    include_leanify: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Fail-closed disk (>= 2x GGUF size) and memory headroom check before pulling multi-GB shards."""
    circuit_gib = 0.50 + (2.34 if include_leanify else 0.0)
    required_disk_gib = round(2.0 * spec.gguf_size_gib + circuit_gib, 2)
    errors: list[str] = []
    warnings: list[str] = []

    if hw.free_disk_gib < required_disk_gib:
        errors.append(
            f"Insufficient free disk: {hw.free_disk_gib:.2f} GiB free, need >= {required_disk_gib:.2f} GiB "
            f"(2x {spec.gguf_size_gib:.2f} GiB GGUF + {circuit_gib:.2f} GiB circuits)."
        )

    if hw.total_ram_gib < spec.min_ram_gb:
        msg = (
            f"Host RAM ({hw.total_ram_gib:.1f} GiB) is below {spec.repo_id} recommended minimum "
            f"({spec.min_ram_gb} GiB) and risks heavy swap thrash."
        )
        if force:
            warnings.append(msg)
        else:
            errors.append(msg)

    fallback = select_model_for_hardware(hw)
    return {
        "ok": (len(errors) == 0) or force,
        "forced": force and len(errors) > 0,
        "required_disk_gib": required_disk_gib,
        "free_disk_gib": hw.free_disk_gib,
        "total_ram_gib": hw.total_ram_gib,
        "errors": errors,
        "warnings": warnings,
        "recommended_tier": fallback.to_dict(),
    }


def build_llama_server_cmd(
    spec: ModelTierSpec,
    *,
    llama_bin: str = "llama-server",
    host: str = "127.0.0.1",
    port: int = 18090,
    model_path: str | None = None,
    chat_template_file: str | None = None,
    threads: int | None = None,
) -> list[str]:
    """Build the pinned llama-b12600+ command with MTP, KV cache q8_0, and optional -lzm on."""
    cmd = [llama_bin]
    if model_path:
        cmd += ["-m", str(model_path)]
    else:
        cmd += ["-hf", spec.hf_selector]
    cmd += [
        "--host",
        host,
        "--port",
        str(port),
        "-c",
        str(spec.n_ctx),
        "-np",
        "1",
        "-ctk",
        spec.kv_cache_type,
        "-ctv",
        spec.kv_cache_type,
        "-b",
        str(spec.batch_size),
        "-ub",
        str(spec.ubatch_size),
        "--jinja",
        "--metrics",
        "--reasoning-format",
        "deepseek",
    ]
    if threads and threads > 0:
        cmd += ["-t", str(threads)]
    if spec.mtp_draft:
        cmd += ["--spec-type", "draft-mtp"]
    if spec.lazy_ple:
        cmd += ["-lzm", "on"]
    if chat_template_file:
        cmd += ["--chat-template-file", str(chat_template_file)]
    return cmd
