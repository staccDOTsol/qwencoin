<#
.SYNOPSIS
    Local Windows launcher & preflight verifier for Amazon Ergo x Qwencoin (Tier 1 DSpark +
    Tier 2/3 NVMe-streaming readiness) on AMD Radeon 8060S (gfx1151) + 128 GB unified RAM.

.DESCRIPTION
    Zero hardcoded user paths. Defaults to `-Mode preflight` (100% read-only; NEVER downloads
    multi-GB checkpoints unless `-Mode pull-dspark -Execute` is explicitly requested).

.PARAMETER Mode
    preflight               Inspect local disk/RAM/ROCm/Vulkan and run byte-exact memory calculator.
    circuits-verify         Run weight-resident SHA-256 + QWork/1 conformance verifier on circuits shard.
    nvme-streamer-selftest  Run zero-copy MXFP4/MXFP8 contiguous NVMe mmap MoE streamer self-test.
    pull-dspark             Download staccs/Ergo-dspark-Qwencoin (~6.52 GiB) after HF publish (needs -Execute).
    inspect-dspark          Verify local Ergo-dspark-Qwencoin checkpoint + circuits shard hashes.
    wsl-rocm-check          Probe WSL2 Ubuntu-24.04 /opt/rocm gfx1151 pool size (read-only).

.PARAMETER Execute
    Required safety switch before `-Mode pull-dspark` performs network downloads.

.PARAMETER ModelDir
    Destination directory for downloaded Tier 1 checkpoint (defaults to ./downloads/Ergo-dspark-Qwencoin).

.PARAMETER PythonExe
    Optional explicit Python interpreter path (otherwise uses $env:QWENCOIN_PYTHON, active venv, or python).
#>
[CmdletBinding()]
param(
    [ValidateSet("preflight", "circuits-verify", "nvme-streamer-selftest", "pull-dspark", "inspect-dspark", "wsl-rocm-check")]
    [string]$Mode = "preflight",
    [switch]$Execute,
    [string]$ModelDir = "",
    [string]$PythonExe = "",
    [string]$RepoId = "staccs/Ergo-dspark-Qwencoin"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ErgoRoot = Split-Path -Parent $ScriptDir
if ([string]::IsNullOrWhiteSpace($ModelDir)) {
    $ModelDir = Join-Path $ScriptDir "downloads\Ergo-dspark-Qwencoin"
}

function Resolve-Python {
    param([string]$Explicit)
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) {
        if (-not (Test-Path $Explicit)) { throw "PythonExe not found: $Explicit" }
        return $Explicit
    }
    if (-not [string]::IsNullOrWhiteSpace($env:QWENCOIN_PYTHON) -and (Test-Path $env:QWENCOIN_PYTHON)) {
        return $env:QWENCOIN_PYTHON
    }
    if (-not [string]::IsNullOrWhiteSpace($env:VIRTUAL_ENV)) {
        $vpy = Join-Path $env:VIRTUAL_ENV "Scripts\python.exe"
        if (Test-Path $vpy) { return $vpy }
    }
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "No Python interpreter found. Pass -PythonExe or set `$env:QWENCOIN_PYTHON."
}

function Show-HostSummary {
    Write-Host "=== LOCAL HOST HARDWARE & RUNTIME PROBE ===" -ForegroundColor Cyan
    $drive = (Get-Item $ErgoRoot).PSDrive.Name + ":"
    $disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$drive'"
    $freeGiB = [math]::Round($disk.FreeSpace / 1GB, 2)
    $totalGiB = [math]::Round($disk.Size / 1GB, 2)
    $os = Get-CimInstance Win32_OperatingSystem
    $freeRamGiB = [math]::Round(($os.FreePhysicalMemory * 1KB) / 1GB, 2)
    $totRamGiB = [math]::Round(($os.TotalVisibleMemorySize * 1KB) / 1GB, 2)
    Write-Host ("Drive {0}       : {1} GiB free / {2} GiB total" -f $drive, $freeGiB, $totalGiB)
    Write-Host ("System RAM    : {0} GiB free / {1} GiB total" -f $freeRamGiB, $totRamGiB)

    $rocmRoot = if ($env:ROCM_PATH) { $env:ROCM_PATH } else { "C:\Program Files\AMD\ROCm\7.2" }
    $hipInfo = Join-Path $rocmRoot "bin\hipInfo.exe"
    if (Test-Path $hipInfo) {
        $hipLines = & $hipInfo 2>&1 | Select-String -Pattern "Name:|gcnArchName:|totalGlobalMem:|memInfo\.free:"
        Write-Host "Windows ROCm  : Detected ($rocmRoot)"
        foreach ($line in $hipLines) { Write-Host ("  " + $line.Line.Trim()) }
    } else {
        Write-Host "Windows ROCm  : Not found at $rocmRoot (set `$env:ROCM_PATH if installed elsewhere)" -ForegroundColor Yellow
    }

    $llamaCli = if ($env:LLAMA_CLI_EXE) { $env:LLAMA_CLI_EXE } else { (Get-Command llama-cli -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue) }
    if ($llamaCli -and (Test-Path $llamaCli)) {
        Write-Host "Vulkan Devices: ($llamaCli)"
        & $llamaCli --list-devices 2>&1 | ForEach-Object { Write-Host ("  " + $_) }
    } else {
        Write-Host "llama-cli     : Not on PATH (optional; note Ergo-dspark is DSparkDraftModel, not standalone GGUF)"
    }
    Write-Host ""
}

$Py = Resolve-Python -Explicit $PythonExe
Write-Host ("Python        : {0}" -f $Py)
Write-Host ("Ergo Root     : {0}" -f $ErgoRoot)
Write-Host ("Mode          : {0}" -f $Mode)
Write-Host ""

switch ($Mode) {
    "preflight" {
        Show-HostSummary
        $calc = Join-Path $ScriptDir "ergo_memory_calculator.py"
        & $Py $calc --ergo-root $ErgoRoot --self-test
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Write-Host ""
        Write-Host "Next steps:" -ForegroundColor Green
        Write-Host "  1. Verify circuits:   .\launch_ergo_dspark_local.ps1 -Mode circuits-verify"
        Write-Host "  2. Test MoE streamer: .\launch_ergo_dspark_local.ps1 -Mode nvme-streamer-selftest"
        Write-Host "  3. Pull Tier 1 (~6.52 GiB) post-publish: .\launch_ergo_dspark_local.ps1 -Mode pull-dspark -Execute"
    }

    "circuits-verify" {
        $verifier = Join-Path $ErgoRoot "verify_ergo_qwencoin.py"
        $shard = Join-Path $ErgoRoot "artifacts\model-qwencoin-circuits.safetensors"
        if (-not (Test-Path $verifier)) { throw "Missing verifier: $verifier" }
        if (-not (Test-Path $shard)) { throw "Missing circuits shard: $shard" }
        & $Py $verifier --shard $shard
        exit $LASTEXITCODE
    }

    "nvme-streamer-selftest" {
        $streamer = Join-Path $ScriptDir "ergo_nvme_moe_streamer.py"
        & $Py $streamer --self-test
        exit $LASTEXITCODE
    }

    "pull-dspark" {
        Write-Host ("Tier 1 Target : {0} (~6.52 GiB = 6.03 GiB DSpark BF16 + 0.49 GiB Qwencoin circuits)" -f $RepoId)
        Write-Host ("Local Dir     : {0}" -f $ModelDir)
        Write-Host "IMPORTANT     : Ergo-dspark is a DSparkDraftModel (lacks tok_embeddings/lm_head); use it for" -ForegroundColor Yellow
        Write-Host "                speculative drafting with Ergo 1.1T and standalone Qwencoin circuit execution." -ForegroundColor Yellow
        if (-not $Execute) {
            Write-Host ""
            Write-Host "[DRY-RUN] Re-run with -Execute to actually download ~6.52 GiB from Hugging Face:" -ForegroundColor Cyan
            Write-Host ("  .\launch_ergo_dspark_local.ps1 -Mode pull-dspark -Execute -ModelDir `"{0}`"" -f $ModelDir)
            exit 0
        }
        $dlCode = @"
from huggingface_hub import snapshot_download
from pathlib import Path
import sys
repo_id, out_dir = sys.argv[1], sys.argv[2]
Path(out_dir).mkdir(parents=True, exist_ok=True)
path = snapshot_download(repo_id=repo_id, local_dir=out_dir)
print("DOWNLOAD_COMPLETE:", path)
"@
        $dlCode | & $Py - $RepoId $ModelDir
        exit $LASTEXITCODE
    }

    "inspect-dspark" {
        if (-not (Test-Path $ModelDir)) {
            throw "Checkpoint directory not found: $ModelDir (run -Mode pull-dspark -Execute first)."
        }
        $circuits = Join-Path $ModelDir "model-qwencoin-circuits.safetensors"
        $dspark = Join-Path $ModelDir "model.safetensors"
        $verifier = Join-Path $ModelDir "verify_ergo_qwencoin.py"
        if (-not (Test-Path $verifier)) { $verifier = Join-Path $ErgoRoot "verify_ergo_qwencoin.py" }
        Write-Host ("Checking DSpark base shard : {0} (exists={1})" -f $dspark, (Test-Path $dspark))
        Write-Host ("Checking Circuits shard    : {0} (exists={1})" -f $circuits, (Test-Path $circuits))
        if (Test-Path $circuits) {
            & $Py $verifier --shard $circuits
            exit $LASTEXITCODE
        } else {
            throw "Missing model-qwencoin-circuits.safetensors in $ModelDir"
        }
    }

    "wsl-rocm-check" {
        $wslCmd = Get-Command wsl -ErrorAction SilentlyContinue
        if (-not $wslCmd) { throw "wsl.exe not found." }
        & wsl -d Ubuntu-24.04 -- bash -lc "/opt/rocm/bin/rocminfo 2>&1 | grep -E 'Name:|Marketing Name:|Size:' | head -n 25"
        exit $LASTEXITCODE
    }
}
