#!/usr/bin/env python3
"""Qwencoin Global Hardware Advisor & Quickstart Hub (pure Python stdlib).

Cross-platform (Windows / Linux / macOS) single-command advisor that:
  1. Safely auto-detects host OS, CPU, RAM, free disk, and GPU(s) (read-only probes
     with graceful fallbacks), OR simulates 7 canonical hardware profiles via
     `--simulate-profile`.
  2. Recommends the optimal Qwencoin Hugging Face model(s), speculative drafter pair,
     bit-exact QWork/1 mining backend (`ROCm`, `CUDA`, `WebGPU`, or `FP32-BLAS`),
     and exact Hugging Face pull, verification, serving, and mainnet sync commands.
  3. Emits a clean, zero-secret starter `.env` via `--emit-env` configured for the
     live Qwencoin mainnet seed (`157.157.221.30:21561`) with mining OFF by default.

Zero third-party dependencies. Zero secrets. Safe read-only host probes only.
"""
from __future__ import annotations

import argparse
import ctypes
import dataclasses
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Canonical Qwencoin Constants & Provenance Receipts
# ---------------------------------------------------------------------------

VERSION = "1.0.0"

MAINNET_SEED = "157.157.221.30:21561"
MAINNET_P2P_PORT = 21561
DEFAULT_RPC_PORT = 8732
DEFAULT_VLLM_PORT = 8000
DEFAULT_SGLANG_PORT = 30000
DEFAULT_LLAMA_PORT = 19331

CIRCUITS_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
CIRCUITS_SHARD_BYTES = 529_619_912
CIRCUITS_SHARD_MB = 529.6
CIRCUITS_SHARD_TENSORS = 252
CIRCUITS_SHARD_SHA256 = (
    "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
)
QWORK_BIN_SHA256 = (
    "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
)
ERGO_COLLECTION_URL = "https://huggingface.co/collections/staccs/amazon-ergo-x-qwencoin"
INKLING_COLLECTION_URL = "https://huggingface.co/collections/staccs/inkling-2-mini-qwork"


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ModelSpec:
    repo_id: str
    family: str  # "inkling" | "ergo-draft" | "ergo-1.1t"
    precision: str
    role: str
    size_label: str
    download_gb: float
    min_vram_or_unified_gb: float
    recommended_vram_or_unified_gb: float
    disk_required_gb: float
    supports_dspark_draft: bool
    circuits_artifact: str
    license_name: str
    notes: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class GPUDevice:
    name: str
    vendor: str  # "nvidia" | "amd" | "apple" | "intel" | "unknown"
    vram_gb: float  # dedicated VRAM, or 0.0 when sharing unified system RAM
    unified_memory: bool = False
    rocm_capable: bool = False
    cuda_capable: bool = False
    webgpu_capable: bool = True
    arch_hint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class HardwareProfile:
    source: str  # "detected" | "simulated:<name>"
    os_name: str  # "Windows" | "Linux" | "Darwin"
    os_release: str
    arch: str
    cpu_model: str
    cpu_cores: int
    ram_gb: float
    free_disk_gb: float
    gpus: tuple[GPUDevice, ...]
    rocm_detected: bool = False
    cuda_detected: bool = False
    notes: tuple[str, ...] = ()

    @property
    def gpu_count(self) -> int:
        return len(self.gpus)

    @property
    def total_dedicated_vram_gb(self) -> float:
        return round(sum(g.vram_gb for g in self.gpus if not g.unified_memory), 2)

    @property
    def has_unified_gpu(self) -> bool:
        return any(g.unified_memory for g in self.gpus)

    @property
    def effective_accelerator_memory_gb(self) -> float:
        if self.total_dedicated_vram_gb > 0:
            return self.total_dedicated_vram_gb
        if self.has_unified_gpu:
            # Conservative usable GPU share on unified memory systems (APU / Apple Silicon)
            return round(self.ram_gb * 0.85, 2)
        return 0.0

    def to_dict(self) -> dict[str, Any]:
        data = dataclasses.asdict(self)
        data["gpu_count"] = self.gpu_count
        data["total_dedicated_vram_gb"] = self.total_dedicated_vram_gb
        data["effective_accelerator_memory_gb"] = self.effective_accelerator_memory_gb
        return data


@dataclasses.dataclass(frozen=True)
class Recommendation:
    tier: str
    primary_model: str
    companion_models: tuple[str, ...]
    alternative_models: tuple[str, ...]
    speculative_drafter: str | None
    speculative_note: str
    mining_backend: str  # "ROCm" | "CUDA" | "WebGPU" | "FP32-BLAS"
    mining_fallback: str
    mining_rationale: str
    serving_engine: str
    tensor_parallel_size: int
    pipeline_parallel_size: int
    serving_port: int
    estimated_weight_gb: float
    estimated_vram_headroom_gb: float | None
    disk_sufficient: bool
    warnings: tuple[str, ...]
    pull_commands: tuple[str, ...]
    verify_commands: tuple[str, ...]
    serve_commands: tuple[str, ...]
    mining_commands: tuple[str, ...]
    mainnet_commands: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


# ---------------------------------------------------------------------------
# All 6 Official Qwencoin Hugging Face Models
# ---------------------------------------------------------------------------

MODEL_CATALOG: dict[str, ModelSpec] = {
    "staccs/Inkling-2-Mini-QWork-IQ4": ModelSpec(
        repo_id="staccs/Inkling-2-Mini-QWork-IQ4",
        family="inkling",
        precision="IQ4_NL + INT16 QWork/1",
        role="Compact Edge / Laptop Thinking Model + Full QWork Stack (Apple Silicon MLX & Windows WebGPU/ROCm)",
        size_label="~18.3 GB full cross-platform IQ4_NL + native stack (528.5 MB canonical qwork.bin circuit)",
        download_gb=18.3,
        min_vram_or_unified_gb=12.0,
        recommended_vram_or_unified_gb=24.0,
        disk_required_gb=22.0,
        supports_dspark_draft=False,
        circuits_artifact="qwork.bin (528.5 MB, SHA 8f53884f...2c03)",
        license_name="Apache-2.0",
        notes=(
            "Entry-tier Qwencoin model with in-forward QWork/1 PoW and mining OFF by default. "
            "On 16 GB laptops, standalone QWork/1 & SHA-256 circuits (529.6 MB) run fully in RAM; "
            "24-36 GB unified RAM is recommended for unpaged full IQ4_NL interactive chat."
        ),
    ),
    "staccs/Inkling-2-Mini-QWork-Q8": ModelSpec(
        repo_id="staccs/Inkling-2-Mini-QWork-Q8",
        family="inkling",
        precision="Q8_0 + INT16 QWork/1",
        role="High-Precision Workstation / APU Thinking Model + 6-Role Native Stack + ROCm 7.2 Miner",
        size_label="~28.5 GB full Q8_0 GGUF/ONNX + native stack (528.5 MB canonical qwork.bin circuit)",
        download_gb=28.5,
        min_vram_or_unified_gb=36.0,
        recommended_vram_or_unified_gb=64.0,
        disk_required_gb=35.0,
        supports_dspark_draft=False,
        circuits_artifact="qwork.bin (528.5 MB, SHA 8f53884f...2c03)",
        license_name="Apache-2.0",
        notes=(
            "Full 8-bit Inkling-2-Mini precision designed for 64-128 GB APUs and 80 GB single GPUs. "
            "Bundles the batched ROCm 7.2 INT8 WMMA miner (~18.9-20.5 kH/s on AMD Radeon 8060S)."
        ),
    ),
    "staccs/Ergo-dspark-Qwencoin": ModelSpec(
        repo_id="staccs/Ergo-dspark-Qwencoin",
        family="ergo-draft",
        precision="BF16 (3.24B DSpark) + Unquantized F32/I32/I16 Circuits",
        role="Speculative Decoding Draft Pair for 1.1T Ergo-Qwencoin + Single-GPU Circuit Verification Testbed",
        size_label="6.48 GB base + 529.6 MB circuits shard (~7.01 GB total)",
        download_gb=7.01,
        min_vram_or_unified_gb=10.0,
        recommended_vram_or_unified_gb=16.0,
        disk_required_gb=10.0,
        supports_dspark_draft=False,
        circuits_artifact=f"{CIRCUITS_SHARD_FILENAME} ({CIRCUITS_SHARD_MB} MB)",
        license_name="Amazon Ergo Open-Weights License",
        notes=(
            "5-layer DSparkDraftModel paired with all three 1.1T Ergo-Qwencoin targets via vLLM/SGLang "
            "(num_speculative_tokens=8). Also lets any workstation pull & verify model-qwencoin-circuits.safetensors."
        ),
    ),
    "staccs/Ergo-Qwencoin": ModelSpec(
        repo_id="staccs/Ergo-Qwencoin",
        family="ergo-1.1t",
        precision="MXFP4 + Unquantized F32/I32/I16 Circuits",
        role="Compact 1.1T MoE (55B active, 1M ctx) Frontier Coding & Qwencoin Agent",
        size_label="626 GB base (65 shards) + 529.6 MB circuits shard",
        download_gb=626.53,
        min_vram_or_unified_gb=720.0,
        recommended_vram_or_unified_gb=1024.0,
        disk_required_gb=700.0,
        supports_dspark_draft=True,
        circuits_artifact=f"{CIRCUITS_SHARD_FILENAME} ({CIRCUITS_SHARD_MB} MB)",
        license_name="Amazon Ergo Open-Weights License",
        notes=(
            "Optimal 1.1T MoE target for 8x H200 (1,128 GB HBM3e) with ~495 GB KV cache headroom, "
            "or high-concurrency long-context serving on 8x B200 / 16x H100 / 8x MI325X."
        ),
    ),
    "staccs/Ergo-mxfp8-Qwencoin": ModelSpec(
        repo_id="staccs/Ergo-mxfp8-Qwencoin",
        family="ergo-1.1t",
        precision="MXFP8 + Unquantized F32/I32/I16 Circuits",
        role="Flagship 1.1T MoE (55B active, 1M ctx) Frontier Coding & Qwencoin Agent",
        size_label="1.17 TB base (65 shards) + 529.6 MB circuits shard",
        download_gb=1170.53,
        min_vram_or_unified_gb=1240.0,
        recommended_vram_or_unified_gb=1400.0,
        disk_required_gb=1300.0,
        supports_dspark_draft=True,
        circuits_artifact=f"{CIRCUITS_SHARD_FILENAME} ({CIRCUITS_SHARD_MB} MB)",
        license_name="Amazon Ergo Open-Weights License",
        notes=(
            "Flagship MXFP8 release (1,087.1 GiB binary / 1.17 TB decimal base weights). "
            "Ideal on 8x B200 (native Blackwell MXFP8), 8x MI325X (2,048 GB HBM3e), and 16x H100 (1,280 GiB HBM3)."
        ),
    ),
    "staccs/Ergo-bf16-Qwencoin": ModelSpec(
        repo_id="staccs/Ergo-bf16-Qwencoin",
        family="ergo-1.1t",
        precision="BF16 + Unquantized F32/I32/I16 Circuits",
        role="Full-Precision 1.1T MoE (55B active, 1M ctx) Research & Multi-Node Reference",
        size_label="2.22 TB base (65 shards) + 529.6 MB circuits shard",
        download_gb=2220.53,
        min_vram_or_unified_gb=2400.0,
        recommended_vram_or_unified_gb=2800.0,
        disk_required_gb=2450.0,
        supports_dspark_draft=True,
        circuits_artifact=f"{CIRCUITS_SHARD_FILENAME} ({CIRCUITS_SHARD_MB} MB)",
        license_name="Amazon Ergo Open-Weights License",
        notes=(
            "Full unquantized BF16 reference weights (2,063.6 GiB binary / 2.22 TB decimal). "
            "Requires >= 2.4 TB aggregate VRAM (e.g. 16x B200, 16x MI325X, or 32x H100)."
        ),
    ),
}


# ---------------------------------------------------------------------------
# 7 Canonical Simulated Hardware Profiles
# ---------------------------------------------------------------------------

SIMULATED_PROFILES: dict[str, HardwareProfile] = {
    "laptop-16g": HardwareProfile(
        source="simulated:laptop-16g",
        os_name="Windows",
        os_release="11",
        arch="x86_64",
        cpu_model="8-Core Mobile CPU (Simulated Laptop)",
        cpu_cores=8,
        ram_gb=16.0,
        free_disk_gb=256.0,
        gpus=(
            GPUDevice(
                name="Integrated Laptop GPU (WebGPU)",
                vendor="intel",
                vram_gb=0.0,
                unified_memory=True,
                rocm_capable=False,
                cuda_capable=False,
                webgpu_capable=True,
                arch_hint="igpu-webgpu",
            ),
        ),
        rocm_detected=False,
        cuda_detected=False,
        notes=("Consumer 16 GB laptop profile (integrated WebGPU GPU, 256 GB free SSD).",),
    ),
    "apu-128g-2tb": HardwareProfile(
        source="simulated:apu-128g-2tb",
        os_name="Windows",
        os_release="11",
        arch="x86_64",
        cpu_model="AMD Ryzen AI MAX+ 395 w/ Radeon 8060S (Simulated APU)",
        cpu_cores=32,
        ram_gb=128.0,
        free_disk_gb=2048.0,
        gpus=(
            GPUDevice(
                name="AMD Radeon 8060S Graphics (gfx1151)",
                vendor="amd",
                vram_gb=0.0,
                unified_memory=True,
                rocm_capable=True,
                cuda_capable=False,
                webgpu_capable=True,
                arch_hint="gfx1151",
            ),
        ),
        rocm_detected=True,
        cuda_detected=False,
        notes=(
            "128 GB unified-memory AMD Strix Halo APU workstation with ROCm 7.2 + WebGPU and 2 TB free NVMe.",
        ),
    ),
    "single-h100": HardwareProfile(
        source="simulated:single-h100",
        os_name="Linux",
        os_release="6.8",
        arch="x86_64",
        cpu_model="AMD EPYC 9354 / Intel Xeon Platinum (Simulated 1x H100 Node)",
        cpu_cores=32,
        ram_gb=256.0,
        free_disk_gb=2048.0,
        gpus=(
            GPUDevice(
                name="NVIDIA H100 80GB HBM3",
                vendor="nvidia",
                vram_gb=80.0,
                unified_memory=False,
                rocm_capable=False,
                cuda_capable=True,
                webgpu_capable=False,
                arch_hint="sm_90",
            ),
        ),
        rocm_detected=False,
        cuda_detected=True,
        notes=("Single NVIDIA H100 80 GB HBM3 server with 256 GB host RAM and 2 TB free NVMe.",),
    ),
    "8x-h200": HardwareProfile(
        source="simulated:8x-h200",
        os_name="Linux",
        os_release="6.8",
        arch="x86_64",
        cpu_model="Dual-Socket Xeon/EPYC HGX H200 (Simulated 8x H200 Node)",
        cpu_cores=128,
        ram_gb=2048.0,
        free_disk_gb=4096.0,
        gpus=tuple(
            GPUDevice(
                name="NVIDIA H200 SXM 141GB HBM3e",
                vendor="nvidia",
                vram_gb=141.0,
                unified_memory=False,
                rocm_capable=False,
                cuda_capable=True,
                webgpu_capable=False,
                arch_hint="sm_90",
            )
            for _ in range(8)
        ),
        rocm_detected=False,
        cuda_detected=True,
        notes=("HGX 8x NVIDIA H200 SXM (1,128 GB aggregate HBM3e, NVLink, 4 TB free NVMe).",),
    ),
    "8x-b200": HardwareProfile(
        source="simulated:8x-b200",
        os_name="Linux",
        os_release="6.8",
        arch="x86_64",
        cpu_model="Dual-Socket HGX B200 (Simulated 8x B200 Node)",
        cpu_cores=128,
        ram_gb=2048.0,
        free_disk_gb=4096.0,
        gpus=tuple(
            GPUDevice(
                name="NVIDIA B200 SXM 180GB HBM3e",
                vendor="nvidia",
                vram_gb=180.0,
                unified_memory=False,
                rocm_capable=False,
                cuda_capable=True,
                webgpu_capable=False,
                arch_hint="sm_100",
            )
            for _ in range(8)
        ),
        rocm_detected=False,
        cuda_detected=True,
        notes=(
            "HGX 8x NVIDIA B200 SXM (1,440 GB aggregate HBM3e, native Blackwell MXFP8 & MXFP4 Tensor Cores).",
        ),
    ),
    "16x-h100": HardwareProfile(
        source="simulated:16x-h100",
        os_name="Linux",
        os_release="6.8",
        arch="x86_64",
        cpu_model="2-Node HGX H100 Cluster (Simulated 16x H100)",
        cpu_cores=256,
        ram_gb=2048.0,
        free_disk_gb=6144.0,
        gpus=tuple(
            GPUDevice(
                name="NVIDIA H100 80GB HBM3",
                vendor="nvidia",
                vram_gb=80.0,
                unified_memory=False,
                rocm_capable=False,
                cuda_capable=True,
                webgpu_capable=False,
                arch_hint="sm_90",
            )
            for _ in range(16)
        ),
        rocm_detected=False,
        cuda_detected=True,
        notes=("2-node InfiniBand/RDMA 16x NVIDIA H100 80 GB cluster (1,280 GB aggregate HBM3, TP=8 PP=2).",),
    ),
    "8x-mi325x": HardwareProfile(
        source="simulated:8x-mi325x",
        os_name="Linux",
        os_release="6.8",
        arch="x86_64",
        cpu_model="Dual-Socket AMD EPYC 9654 (Simulated 8x MI325X Node)",
        cpu_cores=128,
        ram_gb=2048.0,
        free_disk_gb=6144.0,
        gpus=tuple(
            GPUDevice(
                name="AMD Instinct MI325X 256GB HBM3e",
                vendor="amd",
                vram_gb=256.0,
                unified_memory=False,
                rocm_capable=True,
                cuda_capable=False,
                webgpu_capable=False,
                arch_hint="gfx942",
            )
            for _ in range(8)
        ),
        rocm_detected=True,
        cuda_detected=False,
        notes=("8x AMD Instinct MI325X OAM node (2,048 GB aggregate HBM3e, ROCm / Infinity Fabric).",),
    ),
}


# ---------------------------------------------------------------------------
# Safe Read-Only Host Hardware Probing (Windows / Linux / macOS)
# ---------------------------------------------------------------------------


def _run_readonly_cmd(cmd: list[str], timeout: float = 3.0) -> str | None:
    """Run a safe read-only probe command with short timeout and graceful fallback."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return None


def _detect_cpu_model(os_name: str) -> str:
    if os_name == "Windows":
        try:
            import winreg  # type: ignore[import-not-found]

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                if isinstance(val, str) and val.strip():
                    return val.strip()
        except OSError:
            pass
    elif os_name == "Linux":
        try:
            cpuinfo = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore")
            for line in cpuinfo.splitlines():
                if line.lower().startswith("model name") and ":" in line:
                    val = line.split(":", 1)[1].strip()
                    if val:
                        return val
        except OSError:
            pass
    elif os_name == "Darwin":
        brand = _run_readonly_cmd(["sysctl", "-n", "machdep.cpu.brand_string"])
        if brand:
            return brand

    proc = platform.processor().strip()
    return proc or f"{platform.machine() or 'unknown'} CPU"


def _detect_ram_gb(os_name: str) -> float:
    if os_name == "Windows":
        try:
            class _MemoryStatusEx(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MemoryStatusEx()
            stat.dwLength = ctypes.sizeof(_MemoryStatusEx)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
                return round(stat.ullTotalPhys / (1024**3), 2)
        except (OSError, AttributeError, ValueError):
            pass
    elif os_name == "Linux":
        try:
            meminfo = Path("/proc/meminfo").read_text(encoding="utf-8", errors="ignore")
            for line in meminfo.splitlines():
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        kb = int(parts[1])
                        return round(kb / (1024**2), 2)
        except (OSError, ValueError):
            pass
    elif os_name == "Darwin":
        raw = _run_readonly_cmd(["sysctl", "-n", "hw.memsize"])
        if raw and raw.isdigit():
            return round(int(raw) / (1024**3), 2)

    # POSIX sysconf fallback
    if hasattr(os, "sysconf"):
        try:
            pages = os.sysconf("SC_PHYS_PAGES")
            page_size = os.sysconf("SC_PAGE_SIZE")
            if isinstance(pages, int) and isinstance(page_size, int) and pages > 0:
                return round((pages * page_size) / (1024**3), 2)
        except (OSError, ValueError):
            pass
    return 0.0


def _detect_free_disk_gb(target_dir: str | Path = ".") -> float:
    try:
        path = Path(target_dir).resolve()
        while not path.exists() and path.parent != path:
            path = path.parent
        usage = shutil.disk_usage(path)
        return round(usage.free / (1024**3), 2)
    except OSError:
        return 0.0


def _has_rocm_installation(os_name: str) -> bool:
    if shutil.which("rocm-smi") or shutil.which("amd-smi") or shutil.which("hipcc"):
        return True
    if os_name == "Windows":
        rocm_root = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "AMD" / "ROCm"
        try:
            if rocm_root.is_dir() and any(rocm_root.iterdir()):
                return True
        except OSError:
            pass
    elif os_name == "Linux":
        if Path("/opt/rocm").is_dir() or Path("/dev/kfd").exists():
            return True
    return False


def _probe_nvidia_gpus() -> list[GPUDevice]:
    if not shutil.which("nvidia-smi"):
        return []
    out = _run_readonly_cmd(
        [
            "nvidia-smi",
            "--query-gpu=name,memory.total",
            "--format=csv,noheader,nounits",
        ]
    )
    if not out:
        return []
    devices: list[GPUDevice] = []
    for line in out.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 2:
            continue
        name = parts[0]
        try:
            mib = float(parts[1])
            vram_gb = round(mib / 1024.0, 2)
        except ValueError:
            vram_gb = 0.0
        arch = ""
        upper = name.upper()
        if "B200" in upper or "B100" in upper or "GB200" in upper or "RTX 50" in upper:
            arch = "sm_100"
        elif "H200" in upper or "H100" in upper:
            arch = "sm_90"
        devices.append(
            GPUDevice(
                name=name,
                vendor="nvidia",
                vram_gb=vram_gb,
                unified_memory=False,
                rocm_capable=False,
                cuda_capable=True,
                webgpu_capable=True,
                arch_hint=arch,
            )
        )
    return devices


def _probe_rocm_gpus() -> list[GPUDevice]:
    if not shutil.which("rocm-smi"):
        return []
    out = _run_readonly_cmd(
        ["rocm-smi", "--showproductname", "--showmeminfo", "vram", "--json"]
    )
    if not out:
        return []
    try:
        payload = json.loads(out)
    except json.JSONDecodeError:
        return []
    devices: list[GPUDevice] = []
    if isinstance(payload, dict):
        for card_key, info in sorted(payload.items()):
            if not isinstance(info, dict):
                continue
            name = (
                info.get("Card Series")
                or info.get("Card Model")
                or info.get("Market Name")
                or f"AMD ROCm GPU ({card_key})"
            )
            vram_raw = info.get("VRAM Total Memory (B)")
            vram_gb = 0.0
            if vram_raw is not None:
                try:
                    vram_gb = round(int(str(vram_raw).strip()) / (1024**3), 2)
                except ValueError:
                    vram_gb = 0.0
            is_apu = any(tok in str(name).upper() for tok in ("8060S", "8050S", "RADEON(TM) GRAPHICS"))
            devices.append(
                GPUDevice(
                    name=str(name).strip(),
                    vendor="amd",
                    vram_gb=0.0 if is_apu else vram_gb,
                    unified_memory=is_apu,
                    rocm_capable=True,
                    cuda_capable=False,
                    webgpu_capable=True,
                    arch_hint="gfx1151" if "8060S" in str(name).upper() else "",
                )
            )
    return devices


def _probe_windows_cim_gpus(rocm_installed: bool) -> list[GPUDevice]:
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        return []
    out = _run_readonly_cmd(
        [
            ps,
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-CimInstance Win32_VideoController | Select-Object Name,AdapterRAM | ConvertTo-Json -Compress",
        ],
        timeout=5.0,
    )
    if not out:
        return []
    try:
        parsed = json.loads(out)
    except json.JSONDecodeError:
        return []
    entries = parsed if isinstance(parsed, list) else [parsed]
    devices: list[GPUDevice] = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        name = str(item.get("Name") or "").strip()
        if not name:
            continue
        upper = name.upper()
        # Skip virtual display adapters
        if any(skip in upper for skip in ("MICROSOFT BASIC", "REMOTE DISPLAY", "PARSEC", "VIRTUAL")):
            continue
        raw_ram = item.get("AdapterRAM")
        vram_gb = 0.0
        if isinstance(raw_ram, (int, float)) and raw_ram > 0:
            vram_gb = round(float(raw_ram) / (1024**3), 2)
        if "NVIDIA" in upper:
            devices.append(
                GPUDevice(
                    name=name,
                    vendor="nvidia",
                    vram_gb=vram_gb,
                    unified_memory=False,
                    rocm_capable=False,
                    cuda_capable=True,
                    webgpu_capable=True,
                )
            )
        elif "AMD" in upper or "RADEON" in upper:
            is_apu = any(
                tok in upper
                for tok in ("8060S", "8050S", "8040S", "780M", "890M", "RADEON(TM) GRAPHICS")
            )
            rocm_ok = rocm_installed or any(
                tok in upper for tok in ("8060S", "MI300", "MI325", "RX 7900", "RX 9070", "W7900")
            )
            devices.append(
                GPUDevice(
                    name=name,
                    vendor="amd",
                    vram_gb=0.0 if is_apu else vram_gb,
                    unified_memory=is_apu,
                    rocm_capable=rocm_ok,
                    cuda_capable=False,
                    webgpu_capable=True,
                    arch_hint="gfx1151" if "8060S" in upper else "",
                )
            )
        elif "INTEL" in upper:
            is_discrete = "ARC" in upper and any(tok in upper for tok in ("A770", "A750", "B580", "B570"))
            devices.append(
                GPUDevice(
                    name=name,
                    vendor="intel",
                    vram_gb=vram_gb if is_discrete else 0.0,
                    unified_memory=not is_discrete,
                    rocm_capable=False,
                    cuda_capable=False,
                    webgpu_capable=True,
                )
            )
        else:
            devices.append(
                GPUDevice(
                    name=name,
                    vendor="unknown",
                    vram_gb=vram_gb,
                    unified_memory=(vram_gb == 0.0),
                    rocm_capable=False,
                    cuda_capable=False,
                    webgpu_capable=True,
                )
            )
    return devices


def _probe_macos_gpus() -> list[GPUDevice]:
    out = _run_readonly_cmd(["system_profiler", "SPDisplaysDataType", "-json"], timeout=4.0)
    if not out:
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return []
    devices: list[GPUDevice] = []
    for item in data.get("SPDisplaysDataType", []):
        if not isinstance(item, dict):
            continue
        name = str(item.get("sppci_model") or item.get("_name") or "Apple GPU").strip()
        upper = name.upper()
        is_apple = "APPLE" in upper or platform.machine().lower() in ("arm64", "aarch64")
        vram_gb = 0.0
        vram_str = str(item.get("spdisplays_vram") or item.get("spdisplays_vram_shared") or "")
        m = re.search(r"(\d+(?:\.\d+)?)\s*(GB|MB)", vram_str, flags=re.IGNORECASE)
        if m and not is_apple:
            val = float(m.group(1))
            vram_gb = val if m.group(2).upper() == "GB" else round(val / 1024.0, 2)
        devices.append(
            GPUDevice(
                name=name,
                vendor="apple" if is_apple else ("amd" if "AMD" in upper or "RADEON" in upper else "unknown"),
                vram_gb=0.0 if is_apple else vram_gb,
                unified_memory=is_apple,
                rocm_capable=False,
                cuda_capable=False,
                webgpu_capable=True,
                arch_hint="apple-metal" if is_apple else "",
            )
        )
    return devices


def _probe_linux_drm_fallback(rocm_installed: bool) -> list[GPUDevice]:
    lspci = shutil.which("lspci")
    if not lspci:
        return []
    out = _run_readonly_cmd([lspci, "-nn"])
    if not out:
        return []
    devices: list[GPUDevice] = []
    for line in out.splitlines():
        if not any(tag in line for tag in ("VGA compatible controller", "3D controller", "Display controller")):
            continue
        upper = line.upper()
        desc = line.split(":", 2)[-1].strip() if ":" in line else line.strip()
        if "NVIDIA" in upper:
            devices.append(
                GPUDevice(
                    name=desc,
                    vendor="nvidia",
                    vram_gb=0.0,
                    unified_memory=False,
                    cuda_capable=True,
                    webgpu_capable=True,
                )
            )
        elif "AMD" in upper or "ATI" in upper or "RADEON" in upper or "INSTINCT" in upper:
            devices.append(
                GPUDevice(
                    name=desc,
                    vendor="amd",
                    vram_gb=0.0,
                    unified_memory="APU" in upper or "STRIX" in upper or "RENOIR" in upper,
                    rocm_capable=rocm_installed,
                    webgpu_capable=True,
                )
            )
        elif "INTEL" in upper:
            devices.append(
                GPUDevice(
                    name=desc,
                    vendor="intel",
                    vram_gb=0.0,
                    unified_memory=True,
                    webgpu_capable=True,
                )
            )
    return devices


def detect_host_hardware(target_dir: str | Path = ".") -> HardwareProfile:
    """Safely probe the current machine with read-only calls and graceful fallback."""
    os_name = platform.system() or "Unknown"
    os_release = platform.release() or ""
    arch = platform.machine() or "unknown"
    cpu_cores = os.cpu_count() or 1
    cpu_model = _detect_cpu_model(os_name)
    ram_gb = _detect_ram_gb(os_name)
    free_disk_gb = _detect_free_disk_gb(target_dir)
    rocm_installed = _has_rocm_installation(os_name)

    notes: list[str] = []
    gpus: list[GPUDevice] = []

    nvidia_gpus = _probe_nvidia_gpus()
    if nvidia_gpus:
        gpus.extend(nvidia_gpus)

    rocm_gpus = _probe_rocm_gpus()
    if rocm_gpus:
        gpus.extend(rocm_gpus)

    if not gpus:
        if os_name == "Windows":
            gpus = _probe_windows_cim_gpus(rocm_installed)
        elif os_name == "Darwin":
            gpus = _probe_macos_gpus()
        elif os_name == "Linux":
            gpus = _probe_linux_drm_fallback(rocm_installed)

    if not gpus:
        notes.append("No dedicated/WebGPU accelerator detected via safe probes; using FP32-BLAS CPU fallback.")

    cuda_detected = any(g.cuda_capable for g in gpus)
    rocm_detected = rocm_installed and any(g.vendor == "amd" for g in gpus)
    if any(g.rocm_capable for g in gpus):
        rocm_detected = True

    return HardwareProfile(
        source="detected",
        os_name=os_name,
        os_release=os_release,
        arch=arch,
        cpu_model=cpu_model,
        cpu_cores=cpu_cores,
        ram_gb=ram_gb,
        free_disk_gb=free_disk_gb,
        gpus=tuple(gpus),
        rocm_detected=rocm_detected,
        cuda_detected=cuda_detected,
        notes=tuple(notes),
    )


# ---------------------------------------------------------------------------
# Recommendation Engine
# ---------------------------------------------------------------------------


def _select_mining_backend(hw: HardwareProfile) -> tuple[str, str, str]:
    """Choose the optimal bit-exact QWork/1 mining backend."""
    if any(g.cuda_capable for g in hw.gpus):
        return (
            "CUDA",
            "FP32-BLAS",
            (
                "NVIDIA CUDA GPU(s) detected: lossless INT8 DP4A/TensorCore decomposition "
                "(w = 256*hi + lo -> INT32 accumulation) or FP32 cuBLAS achieves 0.00% consensus "
                "error vs qwork.bin (never use TF32/FP16/BF16 for QWork/1)."
            ),
        )
    if hw.rocm_detected or any(g.rocm_capable for g in hw.gpus):
        return (
            "ROCm",
            "WebGPU" if any(g.webgpu_capable for g in hw.gpus) else "FP32-BLAS",
            (
                "AMD ROCm GPU detected: batched rocBLAS INT8 WMMA decomposition "
                "(w = 256*hi + lo -> INT32) delivers 18.9-20.5 kH/s on Radeon 8060S (gfx1151) "
                "and multi-hundred kH/s on Instinct MI325X with 0.00% consensus drift."
            ),
        )
    if hw.gpus and any(g.webgpu_capable for g in hw.gpus):
        return (
            "WebGPU",
            "FP32-BLAS",
            (
                "WebGPU/integrated/Apple Silicon GPU detected: WebGPU compute shaders + FP32-BLAS "
                "CPU fallback execute QWork/1 with 0.00% consensus error (max |dot| = 302,002 < 2^24 "
                "exact FP32 integer ceiling)."
            ),
        )
    return (
        "FP32-BLAS",
        "FP32-BLAS",
        (
            "CPU-only host: exact FP32-BLAS / INT32 matrix-vector evaluation guarantees 0.00% "
            "QWork/1 consensus error on any CPU (max |dot| = 302,002 << 16,777,216 FP32 integer ceiling)."
        ),
    )


def _parallelism_plan(gpu_count: int) -> tuple[int, int]:
    if gpu_count >= 16:
        return 8, max(2, gpu_count // 8)
    if gpu_count >= 8:
        return 8, 1
    if gpu_count >= 4:
        return 4, 1
    if gpu_count >= 2:
        return 2, 1
    return 1, 1


def _sha256_verify_cmd(os_name: str, filename: str, expected_sha: str) -> str:
    if os_name == "Windows":
        return (
            f'powershell -NoProfile -Command '
            f'"if ((Get-FileHash -Algorithm SHA256 \'{filename}\').Hash.ToLower() -eq \'{expected_sha}\') '
            f'{{ Write-Output \'SHA256_OK\' }} else {{ throw \'SHA256_MISMATCH\' }}"'
        )
    if os_name == "Darwin":
        return f'echo "{expected_sha}  {filename}" | shasum -a 256 -c -'
    return f'echo "{expected_sha}  {filename}" | sha256sum -c -'


def _build_ergo_commands(
    hw: HardwareProfile,
    primary_model: str,
    drafter: str,
    tp: int,
    pp: int,
    mining_backend: str,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    slug = primary_model.split("/")[-1]
    draft_slug = drafter.split("/")[-1]

    pull_cmds = (
        f"hf download {primary_model} --local-dir ./models/{slug}",
        f"hf download {drafter} --local-dir ./models/{draft_slug}",
    )

    shard_path = f"./models/{slug}/{CIRCUITS_SHARD_FILENAME}"
    verify_cmds = (
        _sha256_verify_cmd(hw.os_name, shard_path, CIRCUITS_SHARD_SHA256),
        f"python3 verify_ergo_qwencoin.py --shard {shard_path}",
    )

    vllm_flags = [f"--tensor-parallel-size {tp}"]
    sglang_flags = [f"--tp {tp}"]
    if pp > 1:
        vllm_flags.append(f"--pipeline-parallel-size {pp}")
        sglang_flags.append(f"--pp-size {pp}")
    spec_json = (
        f'{{"method":"dspark","model":"{drafter}","num_speculative_tokens":8}}'
    )
    env_prefix = "VLLM_USE_ROCM=1 " if mining_backend == "ROCm" else ""

    serve_cmds = (
        (
            f"{env_prefix}vllm serve {primary_model} "
            f"{' '.join(vllm_flags)} "
            f"--speculative-config '{spec_json}' "
            f"--host 0.0.0.0 --port {DEFAULT_VLLM_PORT}"
        ),
        (
            f"python3 -m sglang.launch_server "
            f"--model-path {primary_model} "
            f"{' '.join(sglang_flags)} "
            f"--speculative-algorithm DSPARK "
            f"--speculative-draft-model-path {drafter} "
            f"--host 0.0.0.0 --port {DEFAULT_SGLANG_PORT}"
        ),
    )

    if mining_backend == "ROCm":
        mining_cmds = (
            f"# Exact INT8 WMMA ROCm QWork/1 circuit bench (mining OFF until --live is passed)",
            f"python3 verify_ergo_qwencoin.py --shard {shard_path}  # 0.00% consensus drift check",
        )
    else:
        mining_cmds = (
            f"# Exact {mining_backend} INT32/FP32 QWork/1 circuit verification (mining OFF by default)",
            f"python3 verify_ergo_qwencoin.py --shard {shard_path}  # 0.00% consensus drift check",
        )

    mainnet_cmds = (
        f"qwencoind -addnode={MAINNET_SEED} -rpcport={DEFAULT_RPC_PORT} -disablewallet -daemon",
        f"qwencoin-cli -rpcport={DEFAULT_RPC_PORT} getblockchaininfo",
    )
    return pull_cmds, verify_cmds, serve_cmds, mining_cmds, mainnet_cmds


def _build_edge_or_workstation_commands(
    hw: HardwareProfile,
    primary_model: str,
    companion_models: tuple[str, ...],
    mining_backend: str,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    is_win = hw.os_name == "Windows"
    is_mac = hw.os_name == "Darwin"
    py = "py -3" if is_win else "python3"
    circuits_dir = r".\circuits" if is_win else "./circuits"
    circuits_shard = (
        rf".\circuits\{CIRCUITS_SHARD_FILENAME}"
        if is_win
        else f"./circuits/{CIRCUITS_SHARD_FILENAME}"
    )
    dspark_dir = r".\models\Ergo-dspark-Qwencoin" if is_win else "./models/Ergo-dspark-Qwencoin"
    dspark_shard = (
        rf".\models\Ergo-dspark-Qwencoin\{CIRCUITS_SHARD_FILENAME}"
        if is_win
        else f"./models/Ergo-dspark-Qwencoin/{CIRCUITS_SHARD_FILENAME}"
    )

    pull_list: list[str] = []
    verify_list: list[str] = []
    serve_list: list[str] = []
    mining_list: list[str] = []

    if primary_model == "staccs/Inkling-2-Mini-QWork-IQ4":
        if is_mac:
            pull_list.append(
                'hf download staccs/Inkling-2-Mini-QWork-IQ4 '
                '--exclude "backends/windows-x64-webgpu/*" --local-dir ./Inkling-IQ4'
            )
            verify_list.append("bash ./Inkling-IQ4/run_mac.sh verify")
            serve_list.append("bash ./Inkling-IQ4/run_mac.sh chat")
        elif is_win:
            pull_list.append(
                'hf download staccs/Inkling-2-Mini-QWork-IQ4 '
                '--include "backends/windows-x64-webgpu/*" --local-dir .\\Inkling-IQ4'
            )
            verify_list.append(
                _sha256_verify_cmd(
                    "Windows",
                    r".\Inkling-IQ4\backends\windows-x64-webgpu\model\qwork.bin",
                    QWORK_BIN_SHA256,
                )
            )
            serve_list.append(
                r".\.venv\Scripts\python.exe .\Inkling-IQ4\backends\windows-x64-webgpu\launch_inkling_windows.py "
                r"iq4 .\Inkling-IQ4\backends\windows-x64-webgpu\model"
            )
        else:
            pull_list.append("hf download staccs/Inkling-2-Mini-QWork-IQ4 --local-dir ./Inkling-IQ4")
            verify_list.append(
                _sha256_verify_cmd(
                    hw.os_name,
                    "./Inkling-IQ4/backends/windows-x64-webgpu/model/qwork.bin",
                    QWORK_BIN_SHA256,
                )
            )
            serve_list.append(
                f"llama-server -m ./Inkling-IQ4/backends/windows-x64-webgpu/model/Inkling-2-Mini-IQ4_NL.gguf "
                f"--host 127.0.0.1 --port {DEFAULT_LLAMA_PORT}"
            )
        # Lightweight standalone Ergo circuits pull for 529.6 MB SHA-256 + QWork/1 verification
        pull_list.append(
            f"hf download staccs/Ergo-dspark-Qwencoin {CIRCUITS_SHARD_FILENAME} --local-dir {circuits_dir}"
        )
        verify_list.append(
            _sha256_verify_cmd(hw.os_name, circuits_shard, CIRCUITS_SHARD_SHA256)
        )
        mining_list.append(
            f"# Mining OFF by default. Offline {mining_backend} / FP32-BLAS parity check:"
        )
        mining_list.append(
            f"{py} verify_ergo_qwencoin.py --shard {circuits_shard}"
        )

    elif primary_model == "staccs/Inkling-2-Mini-QWork-Q8":
        if is_win:
            pull_list.append(
                r"hf download staccs/Inkling-2-Mini-QWork-Q8 --local-dir .\Inkling-Q8"
            )
            verify_list.append(
                _sha256_verify_cmd(
                    "Windows",
                    r".\Inkling-Q8\backends\windows-x64-webgpu\model\qwork.bin",
                    QWORK_BIN_SHA256,
                )
            )
            serve_list.append(
                r".\.venv\Scripts\python.exe .\Inkling-Q8\backends\windows-x64-webgpu\launch_inkling_windows.py "
                r"q8 .\Inkling-Q8\backends\windows-x64-webgpu\model"
            )
        else:
            pull_list.append("hf download staccs/Inkling-2-Mini-QWork-Q8 --local-dir ./Inkling-Q8")
            verify_list.append(
                _sha256_verify_cmd(
                    hw.os_name,
                    "./Inkling-Q8/backends/windows-x64-webgpu/model/qwork.bin",
                    QWORK_BIN_SHA256,
                )
            )
            serve_list.append(
                f"llama-server -m ./Inkling-Q8/backends/windows-x64-webgpu/model/Inkling-2-Mini-Q8_0.gguf "
                f"--host 127.0.0.1 --port {DEFAULT_LLAMA_PORT}"
            )

        if "staccs/Ergo-dspark-Qwencoin" in companion_models:
            pull_list.append(
                f"hf download staccs/Ergo-dspark-Qwencoin --local-dir {dspark_dir}"
            )
            verify_list.append(
                _sha256_verify_cmd(hw.os_name, dspark_shard, CIRCUITS_SHARD_SHA256)
            )
            verify_list.append(
                f"{py} verify_ergo_qwencoin.py --shard {dspark_shard}"
            )

        if mining_backend == "ROCm" and is_win:
            mining_list.append(
                r".\Inkling-Q8\backends\windows-x64-webgpu\rocm-miner\qwork-rocm-miner.exe "
                r"--weights .\Inkling-Q8\backends\windows-x64-webgpu\model\qwork.bin --mode int8 --batch 4096 --bench 4"
            )
        else:
            mining_list.append(
                f"{py} verify_ergo_qwencoin.py --shard {dspark_shard}"
            )

    elif primary_model == "staccs/Ergo-dspark-Qwencoin":
        pull_list.append(
            f"hf download staccs/Ergo-dspark-Qwencoin --local-dir {dspark_dir}"
        )
        if "staccs/Inkling-2-Mini-QWork-Q8" in companion_models:
            q8_dir = r".\Inkling-Q8" if is_win else "./Inkling-Q8"
            pull_list.append(f"hf download staccs/Inkling-2-Mini-QWork-Q8 --local-dir {q8_dir}")
        verify_list.append(
            _sha256_verify_cmd(hw.os_name, dspark_shard, CIRCUITS_SHARD_SHA256)
        )
        verify_list.append(
            f"{py} verify_ergo_qwencoin.py --shard {dspark_shard}"
        )
        serve_list.append(
            f"# Local Q8 chat/agent server on single 80 GB GPU + standalone DSpark circuit runtime"
        )
        q8_gguf = (
            r".\Inkling-Q8\backends\windows-x64-webgpu\model\Inkling-2-Mini-Q8_0.gguf"
            if is_win
            else "./Inkling-Q8/backends/windows-x64-webgpu/model/Inkling-2-Mini-Q8_0.gguf"
        )
        serve_list.append(
            f"llama-server -m {q8_gguf} "
            f"-ngl 99 --host 0.0.0.0 --port {DEFAULT_LLAMA_PORT}"
        )
        mining_list.append(
            f"# Exact {mining_backend} INT8->INT32 / FP32-BLAS QWork/1 verification (mining OFF by default)"
        )
        mining_list.append(
            f"{py} verify_ergo_qwencoin.py --shard {dspark_shard}"
        )

    if is_win:
        mainnet_cmds = (
            f"qwencoind.exe -addnode={MAINNET_SEED} -rpcport={DEFAULT_RPC_PORT} -disablewallet",
            f"qwencoin-cli.exe -rpcport={DEFAULT_RPC_PORT} getblockchaininfo",
        )
    elif is_mac:
        mainnet_cmds = (
            f"bash ./Inkling-IQ4/run_mac.sh sync --data-parent ./qwencoin-data --peer {MAINNET_SEED} --seconds 120",
        )
    else:
        mainnet_cmds = (
            f"qwencoind -addnode={MAINNET_SEED} -rpcport={DEFAULT_RPC_PORT} -disablewallet -daemon",
            f"qwencoin-cli -rpcport={DEFAULT_RPC_PORT} getblockchaininfo",
        )

    return (
        tuple(pull_list),
        tuple(verify_list),
        tuple(serve_list),
        tuple(mining_list),
        mainnet_cmds,
    )


def recommend_for_hardware(hw: HardwareProfile) -> Recommendation:
    """Select the optimal Qwencoin model(s), drafter, mining backend, and commands."""
    mining_backend, mining_fallback, mining_rationale = _select_mining_backend(hw)
    vram_gb = hw.total_dedicated_vram_gb
    eff_mem_gb = hw.effective_accelerator_memory_gb
    gpu_count = hw.gpu_count
    tp, pp = _parallelism_plan(gpu_count)

    warnings: list[str] = []
    companion_models: tuple[str, ...] = ()
    alternative_models: tuple[str, ...] = ()
    speculative_drafter: str | None = None
    speculative_note = "Standalone model (DSpark speculative drafting applies to 1.1T Ergo targets)."

    # Tier selection ordered from largest multi-GPU cluster down to consumer laptop / CPU
    if vram_gb >= 2400.0 and gpu_count >= 8:
        tier = "Multi-Node Full-Precision BF16 Cluster"
        primary_model = "staccs/Ergo-bf16-Qwencoin"
        alternative_models = ("staccs/Ergo-mxfp8-Qwencoin", "staccs/Ergo-Qwencoin")
        speculative_drafter = "staccs/Ergo-dspark-Qwencoin"
        speculative_note = (
            "Pair 1.1T BF16 target with staccs/Ergo-dspark-Qwencoin (6.48 GB BF16, "
            "num_speculative_tokens=8) for fast DSpark speculative decoding."
        )
        serving_engine = "vLLM / SGLang"
        serving_port = DEFAULT_VLLM_PORT
        weight_gb = 2220.53 + 6.48
        headroom = round(vram_gb - weight_gb, 1)
        pull_c, ver_c, srv_c, mine_c, net_c = _build_ergo_commands(
            hw, primary_model, speculative_drafter, tp, pp, mining_backend
        )

    elif vram_gb >= 1240.0 and gpu_count >= 8:
        # 8x B200 (1,440 GB), 16x H100 (1,280 GB), 8x MI325X (2,048 GB)
        tier = "Flagship 1.1T MXFP8 Multi-GPU Cluster"
        primary_model = "staccs/Ergo-mxfp8-Qwencoin"
        alternative_models = ("staccs/Ergo-Qwencoin",)
        speculative_drafter = "staccs/Ergo-dspark-Qwencoin"
        speculative_note = (
            "Pair flagship 1.1T MXFP8 target with staccs/Ergo-dspark-Qwencoin "
            "(6.48 GB BF16, method=dspark, num_speculative_tokens=8)."
        )
        serving_engine = "vLLM / SGLang (ROCm)" if mining_backend == "ROCm" else "vLLM / SGLang"
        serving_port = DEFAULT_VLLM_PORT
        # Binary weight footprint ~1,087.1 GiB + 6.03 GiB DSpark = ~1,093.1 GiB (~1,177 GB decimal)
        weight_gb = 1170.53 + 6.48
        headroom = round(vram_gb - weight_gb, 1)
        if vram_gb >= 1900.0:
            warnings.append(
                f"Aggregate VRAM ({vram_gb:.0f} GB) gives massive KV cache headroom for flagship MXFP8; "
                "full-precision staccs/Ergo-bf16-Qwencoin (2.22 TB) requires >= 2,400 GB VRAM (e.g. 16x MI325X)."
            )
        elif headroom < 150.0:
            warnings.append(
                f"Tight KV cache headroom (~{max(headroom, 0):.0f} GB decimal / ~187 GiB binary) for MXFP8 on "
                f"{gpu_count}x GPUs; switch to staccs/Ergo-Qwencoin (626 GB MXFP4) if you need maximum 1M-ctx batching."
            )
        pull_c, ver_c, srv_c, mine_c, net_c = _build_ergo_commands(
            hw, primary_model, speculative_drafter, tp, pp, mining_backend
        )

    elif vram_gb >= 720.0 and gpu_count >= 4:
        # 8x H200 (1,128 GB) — MXFP4 fits cleanly with ~495 GB KV headroom!
        tier = "Compact 1.1T MXFP4 Multi-GPU Cluster"
        primary_model = "staccs/Ergo-Qwencoin"
        alternative_models = ("staccs/Ergo-mxfp8-Qwencoin",)
        speculative_drafter = "staccs/Ergo-dspark-Qwencoin"
        speculative_note = (
            "Pair 626 GB MXFP4 1.1T target with staccs/Ergo-dspark-Qwencoin "
            "(6.48 GB BF16, method=dspark, num_speculative_tokens=8)."
        )
        serving_engine = "vLLM / SGLang (ROCm)" if mining_backend == "ROCm" else "vLLM / SGLang"
        serving_port = DEFAULT_VLLM_PORT
        weight_gb = 626.53 + 6.48
        headroom = round(vram_gb - weight_gb, 1)
        if vram_gb < 1240.0:
            warnings.append(
                f"Aggregate VRAM ({vram_gb:.0f} GB) fits staccs/Ergo-Qwencoin (626 GB MXFP4) with ~{headroom:.0f} GB "
                "KV cache headroom; staccs/Ergo-mxfp8-Qwencoin (1.17 TB) requires >= 1,240 GB VRAM (8x B200 / 16x H100 / 8x MI325X)."
            )
        pull_c, ver_c, srv_c, mine_c, net_c = _build_ergo_commands(
            hw, primary_model, speculative_drafter, tp, pp, mining_backend
        )

    elif vram_gb >= 64.0:
        # Single H100 80 GB / A100 80 GB / H200 141 GB / MI300X 192 GB workstation/server
        tier = "Single Data-Center GPU Node (DSpark + Q8)"
        primary_model = "staccs/Ergo-dspark-Qwencoin"
        companion_models = ("staccs/Inkling-2-Mini-QWork-Q8",)
        alternative_models = ("staccs/Inkling-2-Mini-QWork-IQ4",)
        speculative_drafter = None
        speculative_note = (
            "staccs/Ergo-dspark-Qwencoin IS the 3.24B DSpark drafter checkpoint (6.48 GB + 529.6 MB circuits); "
            "pair with an 8x+ GPU node running a 1.1T Ergo target for speculative decoding."
        )
        serving_engine = "llama-server / vLLM (Single GPU)"
        serving_port = DEFAULT_LLAMA_PORT
        weight_gb = 7.01 + 28.5
        headroom = round(vram_gb - weight_gb, 1)
        warnings.append(
            f"Single-GPU VRAM ({vram_gb:.0f} GB) cannot hold 1.1T Ergo weights (626 GB MXFP4 minimum); "
            "running staccs/Ergo-dspark-Qwencoin + staccs/Inkling-2-Mini-QWork-Q8 locally."
        )
        pull_c, ver_c, srv_c, mine_c, net_c = _build_edge_or_workstation_commands(
            hw, primary_model, companion_models, mining_backend
        )

    elif eff_mem_gb >= 48.0 or (hw.ram_gb >= 64.0 and (hw.rocm_detected or hw.has_unified_gpu)):
        # 64-128 GB unified APU workstation (e.g. AMD Ryzen AI MAX+ 395 / Radeon 8060S 128 GB, Mac Studio 64-128 GB)
        tier = "High-Memory Unified APU / Workstation"
        primary_model = "staccs/Inkling-2-Mini-QWork-Q8"
        companion_models = ("staccs/Ergo-dspark-Qwencoin", "staccs/Inkling-2-Mini-QWork-IQ4")
        alternative_models = ("staccs/Inkling-2-Mini-QWork-IQ4",)
        speculative_drafter = None
        speculative_note = (
            "None for standalone Inkling Q8/IQ4 chat; companion staccs/Ergo-dspark-Qwencoin (6.48 GB + "
            "529.6 MB circuits) is included for local Ergo SHA-256 + QWork/1 circuit verification."
        )
        serving_engine = (
            "WebGPU Launcher + ROCm 7.2 Miner / llama-server"
            if hw.os_name == "Windows"
            else "llama-server / MLX"
        )
        serving_port = DEFAULT_LLAMA_PORT
        weight_gb = 28.5
        headroom = round(eff_mem_gb - weight_gb, 1) if eff_mem_gb > 0 else None
        if hw.free_disk_gb >= 700.0:
            warnings.append(
                f"Unified RAM ({hw.ram_gb:.0f} GB) runs Inkling Q8 (or up to 4x IQ4 farm instances) + "
                f"20 kH/s {mining_backend} mining; your {hw.free_disk_gb:.0f} GB disk can also mirror/audit "
                "staccs/Ergo-Qwencoin (626 GB) offline."
            )
        pull_c, ver_c, srv_c, mine_c, net_c = _build_edge_or_workstation_commands(
            hw, primary_model, companion_models, mining_backend
        )

    else:
        # Consumer laptop / edge machine (<= 32 GB RAM or CPU-only)
        tier = "Edge / Consumer Laptop"
        primary_model = "staccs/Inkling-2-Mini-QWork-IQ4"
        companion_models = ("staccs/Ergo-dspark-Qwencoin",)
        alternative_models = ()
        speculative_drafter = None
        speculative_note = (
            "None (edge tier runs Inkling-2-Mini-QWork-IQ4 standalone; pull the 529.6 MB "
            "model-qwencoin-circuits.safetensors shard from staccs/Ergo-dspark-Qwencoin for Ergo parity checks)."
        )
        if hw.os_name == "Darwin":
            serving_engine = "Apple Silicon MLX (run_mac.sh)"
        elif hw.os_name == "Windows":
            serving_engine = "Windows WebGPU Launcher (launch_inkling_windows.py)"
        else:
            serving_engine = "llama-server (CPU / WebGPU)"
        serving_port = DEFAULT_LLAMA_PORT
        weight_gb = 18.3
        headroom = round(hw.ram_gb - 0.53, 1) if hw.ram_gb > 0 else None
        if 0 < hw.ram_gb < 24.0:
            warnings.append(
                f"Host RAM is {hw.ram_gb:.1f} GB: standalone QWork/1 + SHA-256 circuit verification and "
                f"{mining_backend}/FP32-BLAS mining (529.6 MB shard) run easily in RAM; for unpaged full "
                "Inkling-2-Mini-IQ4_NL (~18.3 GB) interactive chat, close heavy apps or use 24+ GB RAM."
            )
        pull_c, ver_c, srv_c, mine_c, net_c = _build_edge_or_workstation_commands(
            hw, primary_model, companion_models, mining_backend
        )

    # Disk space sufficiency check
    spec = MODEL_CATALOG[primary_model]
    needed_disk = spec.disk_required_gb
    if speculative_drafter and speculative_drafter != primary_model and primary_model.startswith("staccs/Ergo-"):
        needed_disk += MODEL_CATALOG[speculative_drafter].disk_required_gb
    disk_ok = hw.free_disk_gb <= 0.0 or hw.free_disk_gb >= needed_disk
    if hw.free_disk_gb > 0.0 and hw.free_disk_gb < needed_disk:
        warnings.append(
            f"Low free disk space: {hw.free_disk_gb:.1f} GB available, but {primary_model} "
            f"recommends >= {needed_disk:.0f} GB free (you can still pull the 529.6 MB circuits shard alone)."
        )

    return Recommendation(
        tier=tier,
        primary_model=primary_model,
        companion_models=companion_models,
        alternative_models=alternative_models,
        speculative_drafter=speculative_drafter,
        speculative_note=speculative_note,
        mining_backend=mining_backend,
        mining_fallback=mining_fallback,
        mining_rationale=mining_rationale,
        serving_engine=serving_engine,
        tensor_parallel_size=tp,
        pipeline_parallel_size=pp,
        serving_port=serving_port,
        estimated_weight_gb=round(weight_gb, 2),
        estimated_vram_headroom_gb=headroom,
        disk_sufficient=disk_ok,
        warnings=tuple(warnings),
        pull_commands=pull_c,
        verify_commands=ver_c,
        serve_commands=srv_c,
        mining_commands=mine_c,
        mainnet_commands=net_c,
    )


# ---------------------------------------------------------------------------
# Starter `.env` Generator (Zero Secrets, Safe Defaults)
# ---------------------------------------------------------------------------


def render_starter_env(hw: HardwareProfile, rec: Recommendation) -> str:
    """Render a clean, portable, zero-secret starter `.env` file."""
    drafter_val = rec.speculative_drafter or ""
    lines = [
        "# Qwencoin Starter Environment Configuration",
        f"# Generated by qwencoin_quickstart.py v{VERSION} (profile: {hw.source})",
        "# SECURITY: Contains ZERO secrets or tokens. Mining & wallet are OFF by default.",
        "",
        "# --- Mainnet Network ---",
        "QWENCOIN_NETWORK=mainnet",
        f"QWENCOIN_MAINNET_SEED={MAINNET_SEED}",
        f"QWENCOIN_P2P_PORT={MAINNET_P2P_PORT}",
        f"QWENCOIN_RPC_HOST=127.0.0.1",
        f"QWENCOIN_RPC_PORT={DEFAULT_RPC_PORT}",
        "QWENCOIN_DATA_DIR=./qwencoin-data",
        "",
        "# --- Safety Defaults (opt-in explicitly before live mining or spending) ---",
        "QWENCOIN_MINING_ENABLED=0",
        "QWENCOIN_ENABLE_WALLET=0",
        "QWENCOIN_DRY_RUN=1",
        "# Set your own payout address ONLY when opting into live mining:",
        "QWENCOIN_PAYOUT_ADDRESS=",
        "",
        "# --- Recommended Model & Speculative Drafter ---",
        f"QWENCOIN_HARDWARE_TIER={rec.tier}",
        f"QWENCOIN_MODEL_REPO={rec.primary_model}",
        f"QWENCOIN_DRAFT_MODEL_REPO={drafter_val}",
        f"QWENCOIN_SERVING_ENGINE={rec.serving_engine}",
        f"QWENCOIN_SERVING_HOST=127.0.0.1",
        f"QWENCOIN_SERVING_PORT={rec.serving_port}",
        f"QWENCOIN_TENSOR_PARALLEL_SIZE={rec.tensor_parallel_size}",
        f"QWENCOIN_PIPELINE_PARALLEL_SIZE={rec.pipeline_parallel_size}",
        "QWENCOIN_NUM_SPECULATIVE_TOKENS=8",
        "",
        "# --- Weight-Resident Circuits Provenance ---",
        f"QWENCOIN_CIRCUITS_SHARD={CIRCUITS_SHARD_FILENAME}",
        f"QWENCOIN_CIRCUITS_SHARD_BYTES={CIRCUITS_SHARD_BYTES}",
        f"QWENCOIN_CIRCUITS_SHARD_TENSORS={CIRCUITS_SHARD_TENSORS}",
        f"QWENCOIN_CIRCUITS_SHARD_SHA256={CIRCUITS_SHARD_SHA256}",
        f"QWENCOIN_QWORK_BIN_SHA256={QWORK_BIN_SHA256}",
        "",
        "# --- Bit-Exact QWork/1 Mining Backend (0.00% consensus drift) ---",
        f"QWENCOIN_MINING_BACKEND={rec.mining_backend}",
        f"QWENCOIN_MINING_FALLBACK={rec.mining_fallback}",
        "QWENCOIN_MINING_PRECISION=INT8_TO_INT32_OR_FP32",
        "",
        "# --- Optional Hugging Face Download Acceleration (leave blank for public pulls) ---",
        "# HF_HUB_ENABLE_HF_TRANSFER=1",
        "# HF_TOKEN=",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Human-Readable Output Formatters
# ---------------------------------------------------------------------------


def _style(text: str, code: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"\033[{code}m{text}\033[0m"


def format_report(
    hw: HardwareProfile,
    rec: Recommendation,
    use_color: bool = False,
    emitted_env_path: str | None = None,
) -> str:
    b = lambda s: _style(s, "1", use_color)
    cyan = lambda s: _style(s, "1;36", use_color)
    green = lambda s: _style(s, "1;32", use_color)
    yellow = lambda s: _style(s, "1;33", use_color)

    lines: list[str] = []
    lines.append(cyan("======================================================================"))
    lines.append(cyan(f"  QWENCOIN GLOBAL QUICKSTART HUB & HARDWARE ADVISOR (v{VERSION})"))
    lines.append(cyan("======================================================================"))
    lines.append("")
    lines.append(b("1. HARDWARE SUMMARY") + f"  [{hw.source}]")
    lines.append(f"   OS / Arch       : {hw.os_name} {hw.os_release} ({hw.arch})")
    lines.append(f"   CPU             : {hw.cpu_model} ({hw.cpu_cores} logical cores)")
    lines.append(f"   System RAM      : {hw.ram_gb:.1f} GB")
    lines.append(f"   Free Disk       : {hw.free_disk_gb:.1f} GB")
    if hw.gpus:
        if hw.gpu_count > 1 and len({g.name for g in hw.gpus}) == 1:
            g0 = hw.gpus[0]
            mem_desc = (
                f"{hw.total_dedicated_vram_gb:.0f} GB aggregate VRAM ({g0.vram_gb:.0f} GB each)"
                if not g0.unified_memory
                else f"unified memory ({hw.ram_gb:.0f} GB shared)"
            )
            lines.append(f"   GPUs            : {hw.gpu_count}x {g0.name} — {mem_desc}")
        else:
            for idx, gpu in enumerate(hw.gpus):
                mem_desc = (
                    f"unified ({hw.ram_gb:.0f} GB shared)"
                    if gpu.unified_memory
                    else (f"{gpu.vram_gb:.1f} GB VRAM" if gpu.vram_gb > 0 else "VRAM unknown")
                )
                lines.append(f"   GPU [{idx}]         : {gpu.name} [{gpu.vendor.upper()}, {mem_desc}]")
    else:
        lines.append("   GPUs            : None detected (CPU / FP32-BLAS mode)")
    for note in hw.notes:
        lines.append(f"   Note            : {note}")

    lines.append("")
    lines.append(b("2. RECOMMENDED QWENCOIN STACK"))
    lines.append(f"   Hardware Tier   : {green(rec.tier)}")
    lines.append(f"   Primary Model   : {green(rec.primary_model)}")
    primary_spec = MODEL_CATALOG[rec.primary_model]
    lines.append(f"   Precision       : {primary_spec.precision}")
    lines.append(f"   Footprint       : {primary_spec.size_label}")
    if rec.companion_models:
        lines.append(f"   Companions      : {', '.join(rec.companion_models)}")
    if rec.alternative_models:
        lines.append(f"   Alternatives    : {', '.join(rec.alternative_models)}")
    drafter_disp = rec.speculative_drafter or "None"
    lines.append(f"   Spec. Drafter   : {drafter_disp}")
    lines.append(f"   Drafter Note    : {rec.speculative_note}")
    lines.append(f"   Mining Backend  : {green(rec.mining_backend)} (fallback: {rec.mining_fallback})")
    lines.append(f"   Backend Why     : {rec.mining_rationale}")
    lines.append(
        f"   Serving Engine  : {rec.serving_engine} "
        f"(TP={rec.tensor_parallel_size}, PP={rec.pipeline_parallel_size}, port={rec.serving_port})"
    )
    if rec.estimated_vram_headroom_gb is not None:
        lines.append(f"   Memory Headroom : ~{rec.estimated_vram_headroom_gb:.1f} GB remaining")
    lines.append(
        f"   Circuits Shard  : {CIRCUITS_SHARD_FILENAME} ({CIRCUITS_SHARD_MB} MB, "
        f"{CIRCUITS_SHARD_TENSORS} tensors, "
        f"SHA-256 {CIRCUITS_SHARD_SHA256[:16]}...{CIRCUITS_SHARD_SHA256[-8:]})"
    )
    lines.append(f"   Mainnet Seed    : {MAINNET_SEED}")

    if rec.warnings:
        lines.append("")
        lines.append(yellow("   ADVISORIES:"))
        for w in rec.warnings:
            lines.append(f"   - {w}")

    lines.append("")
    lines.append(b("3. HUGGING FACE PULL COMMANDS"))
    for cmd in rec.pull_commands:
        lines.append(f"   $ {cmd}")

    lines.append("")
    lines.append(b("4. VERIFICATION COMMANDS (BIT-EXACT SHA-256 + QWORK/1)"))
    for cmd in rec.verify_commands:
        lines.append(f"   $ {cmd}")

    lines.append("")
    lines.append(b("5. SERVING & INFERENCE COMMANDS"))
    for cmd in rec.serve_commands:
        lines.append(f"   $ {cmd}")

    lines.append("")
    lines.append(b("6. MINING / CIRCUIT PARITY COMMANDS (MINING OFF BY DEFAULT)"))
    for cmd in rec.mining_commands:
        lines.append(f"   $ {cmd}")

    lines.append("")
    lines.append(b("7. MAINNET SYNC QUICK-CONNECT (WALLETLESS READ-ONLY DEFAULT)"))
    for cmd in rec.mainnet_commands:
        lines.append(f"   $ {cmd}")

    if emitted_env_path:
        lines.append("")
        lines.append(green(f"Starter .env written to: {emitted_env_path} (zero secrets, mining OFF by default)"))
    else:
        lines.append("")
        lines.append("Tip: Run with `--emit-env .env` to generate a zero-secret starter .env for mainnet.")

    return "\n".join(lines)


def format_catalog() -> str:
    lines = [
        f"Qwencoin Official Hugging Face Model Catalog (6 models)",
        f"Circuits Shard : {CIRCUITS_SHARD_FILENAME} ({CIRCUITS_SHARD_BYTES:,} B / {CIRCUITS_SHARD_MB} MB, {CIRCUITS_SHARD_TENSORS} tensors)",
        f"Circuits SHA256: {CIRCUITS_SHARD_SHA256}",
        f"Mainnet Seed   : {MAINNET_SEED}",
        f"Collections    : {ERGO_COLLECTION_URL} | {INKLING_COLLECTION_URL}",
        "",
    ]
    for idx, spec in enumerate(MODEL_CATALOG.values(), start=1):
        lines.append(f"{idx}. {spec.repo_id}")
        lines.append(f"   Precision : {spec.precision}")
        lines.append(f"   Size      : {spec.size_label}")
        lines.append(f"   Role      : {spec.role}")
        lines.append(f"   License   : {spec.license_name}")
    return "\n".join(lines)


def format_all_profiles_matrix() -> str:
    header = (
        f"{'Profile':<14} | {'Hardware':<26} | {'Primary Model':<31} | "
        f"{'Drafter':<27} | {'Backend':<9}"
    )
    sep = "-" * len(header)
    lines = [header, sep]
    for name, hw in SIMULATED_PROFILES.items():
        rec = recommend_for_hardware(hw)
        if hw.total_dedicated_vram_gb > 0:
            hw_short = f"{hw.gpu_count}x GPU ({hw.total_dedicated_vram_gb:.0f} GB VRAM)"
        else:
            hw_short = f"{hw.ram_gb:.0f} GB RAM ({hw.free_disk_gb:.0f} GB disk)"
        drafter = rec.speculative_drafter or "None"
        lines.append(
            f"{name:<14} | {hw_short:<26} | {rec.primary_model:<31} | "
            f"{drafter:<27} | {rec.mining_backend:<9}"
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qwencoin_quickstart.py",
        description=(
            "Cross-platform Qwencoin Hardware Advisor & Quickstart Hub "
            "(auto-detects host OS/CPU/RAM/disk/GPU or simulates 7 reference profiles)."
        ),
    )
    parser.add_argument(
        "--simulate-profile",
        choices=tuple(SIMULATED_PROFILES.keys()),
        default=None,
        help="Simulate one of the 7 reference hardware profiles instead of probing this host.",
    )
    parser.add_argument(
        "--list-profiles",
        action="store_true",
        help="List all supported --simulate-profile names and exit.",
    )
    parser.add_argument(
        "--all-profiles",
        action="store_true",
        help="Print a comparison matrix across all 7 simulated hardware profiles and exit.",
    )
    parser.add_argument(
        "--catalog",
        action="store_true",
        help="Print the complete 6-model Qwencoin Hugging Face catalog and exit.",
    )
    parser.add_argument(
        "--target-dir",
        default=".",
        help="Directory used to probe free disk space during live host detection (default: .).",
    )
    parser.add_argument(
        "--emit-env",
        nargs="?",
        const=".env",
        default=None,
        metavar="PATH",
        help=(
            "Write a clean starter .env (zero secrets, mainnet seed 157.157.221.30:21561). "
            "Defaults to .env if PATH is omitted; pass '-' to print to stdout."
        ),
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Allow --emit-env to overwrite an existing file.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output instead of human-readable text.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {VERSION}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.list_profiles:
        if args.json:
            print(json.dumps({"profiles": list(SIMULATED_PROFILES.keys())}, indent=2))
        else:
            for name in SIMULATED_PROFILES:
                print(name)
        return 0

    if args.catalog:
        if args.json:
            print(
                json.dumps(
                    {
                        "mainnet_seed": MAINNET_SEED,
                        "circuits_shard": CIRCUITS_SHARD_FILENAME,
                        "circuits_shard_bytes": CIRCUITS_SHARD_BYTES,
                        "circuits_shard_tensors": CIRCUITS_SHARD_TENSORS,
                        "circuits_shard_sha256": CIRCUITS_SHARD_SHA256,
                        "models": {k: v.to_dict() for k, v in MODEL_CATALOG.items()},
                    },
                    indent=2,
                )
            )
        else:
            print(format_catalog())
        return 0

    if args.all_profiles:
        if args.json:
            rows = {}
            for name, hw in SIMULATED_PROFILES.items():
                rec = recommend_for_hardware(hw)
                rows[name] = {"hardware": hw.to_dict(), "recommendation": rec.to_dict()}
            print(json.dumps(rows, indent=2))
        else:
            print(format_all_profiles_matrix())
        return 0

    if args.simulate_profile:
        hw = SIMULATED_PROFILES[args.simulate_profile]
    else:
        hw = detect_host_hardware(args.target_dir)

    rec = recommend_for_hardware(hw)

    emitted_env_path: str | None = None
    env_text: str | None = None
    if args.emit_env is not None:
        env_text = render_starter_env(hw, rec)
        if args.emit_env == "-":
            if not args.json:
                print(env_text, end="")
                return 0
            emitted_env_path = "-"
        else:
            out_path = Path(args.emit_env)
            if out_path.exists() and not args.force:
                print(
                    f"Error: {out_path} already exists. Pass --force to overwrite.",
                    file=sys.stderr,
                )
                return 2
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(env_text, encoding="utf-8", newline="\n")
            emitted_env_path = str(out_path)

    if args.json:
        payload: dict[str, Any] = {
            "version": VERSION,
            "mainnet_seed": MAINNET_SEED,
            "circuits_shard": {
                "filename": CIRCUITS_SHARD_FILENAME,
                "bytes": CIRCUITS_SHARD_BYTES,
                "size_mb": CIRCUITS_SHARD_MB,
                "tensors": CIRCUITS_SHARD_TENSORS,
                "sha256": CIRCUITS_SHARD_SHA256,
            },
            "hardware": hw.to_dict(),
            "recommendation": rec.to_dict(),
        }
        if emitted_env_path is not None:
            payload["emitted_env_path"] = emitted_env_path
        if emitted_env_path == "-" and env_text is not None:
            payload["emitted_env_content"] = env_text
        print(json.dumps(payload, indent=2))
        return 0

    use_color = (
        not args.no_color
        and not os.environ.get("NO_COLOR")
        and hasattr(sys.stdout, "isatty")
        and sys.stdout.isatty()
    )
    print(format_report(hw, rec, use_color=use_color, emitted_env_path=emitted_env_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
