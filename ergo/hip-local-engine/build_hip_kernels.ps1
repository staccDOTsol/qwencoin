# Native Windows AMD ROCm HIP Build Script for Amazon Ergo & DSpark Kernels
param(
    [string]$Arch = "gfx1151",
    [string]$HipPath = $(if ($env:HIP_PATH) { $env:HIP_PATH } else { "C:\Program Files\AMD\ROCm\7.2" })
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$hipcc = Join-Path $HipPath "bin\hipcc.exe"
if (-not (Test-Path $hipcc)) {
    throw "hipcc.exe not found at $hipcc. Set -HipPath or `$env:HIP_PATH."
}
$env:PATH = "$(Join-Path $HipPath 'bin');$env:PATH"
$src = Join-Path $here "ergo_hip_kernels.cpp"
$out = Join-Path $here "ergo_hip_kernels.dll"
Write-Host "Building $out for --offload-arch=$Arch ..."
& $hipcc -O3 -shared --offload-arch=$Arch $src -o $out
Get-Item $out | Select-Object Name, Length, LastWriteTime
