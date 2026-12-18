# Cleanly stops ONLY the local `staccs` QwencoinFamilyFleet (`local-goose-fleet` services +
# `idle_rocm_miner.py`'s own child `qwork-rocm-miner.exe` + `fun_dual_miner.py`'s own child `hashfund.exe`
# + :19401..:19408 `llama-server.exe`) and writes `runtime\STOP` so the watchdog holds.
#
# NEVER touches `iq4-farm` (`iq4_farm_supervisor.py`, `qwencoind.exe`, `ord.exe`,
# any `iq4-farm`-owned `qwork-rocm-miner.exe`/`hashfund.exe`, or `:19331..:19338` `llama-server.exe`).
param(
    [switch]$StopWatchdog
)

$ErrorActionPreference = "Continue"
$FleetDir   = $PSScriptRoot
$RuntimeDir = Join-Path $FleetDir "runtime"
$StopFile   = Join-Path $RuntimeDir "STOP"

New-Item -ItemType Directory -Force -Path $RuntimeDir | Out-Null
New-Item -ItemType File -Force -Path $StopFile | Out-Null
Write-Host "Wrote kill-switch: $StopFile"

function Get-LocalFleetServiceProcs {
    @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.ProcessId -ne $PID -and $_.CommandLine -and (
            (
                ($_.Name -eq "python.exe" -or $_.Name -eq "uv.exe") -and
                $_.CommandLine -like "*local-goose-fleet*" -and
                ($_.CommandLine -match "keep_staccs_fleet_alive\.py|qwen_goose_router\.py|p4i_fleet_worker\.py|idle_rocm_miner\.py|fun_dual_miner\.py")
            ) -or (
                $_.Name -eq "powershell.exe" -and
                $_.CommandLine -like "*local-goose-fleet*" -and
                ($_.CommandLine -match "keep_staccs_fleet_alive\.py|qwen_goose_router\.py|p4i_fleet_worker\.py|idle_rocm_miner\.py|fun_dual_miner\.py")
            )
        )
    })
}

function Get-LocalFleetLlamaProcs {
    @(Get-CimInstance Win32_Process -Filter "Name='llama-server.exe'" -ErrorAction SilentlyContinue | Where-Object {
        $_.CommandLine -and ($_.CommandLine -match "--port\s+1940[1-8]\b")
    })
}

# Give keep_staccs_fleet_alive.py, idle_rocm_miner.py, and fun_dual_miner.py up to 12s to notice runtime\STOP and exit cleanly.
$deadline = (Get-Date).AddSeconds(12)
while ((Get-Date) -lt $deadline) {
    $gracefulLeft = @(Get-LocalFleetServiceProcs | Where-Object {
        $_.CommandLine -match "keep_staccs_fleet_alive\.py|idle_rocm_miner\.py|fun_dual_miner\.py"
    })
    if ($gracefulLeft.Count -eq 0) { break }
    Start-Sleep -Seconds 1
}

$stopped = New-Object System.Collections.Generic.List[string]

$remainingServices = @(Get-LocalFleetServiceProcs)
$minerWrapperPids  = @($remainingServices | Where-Object { $_.CommandLine -like "*idle_rocm_miner.py*" } | ForEach-Object { $_.ProcessId })
if ($minerWrapperPids.Count -gt 0) {
    $ownedGpuMiners = @(Get-CimInstance Win32_Process -Filter "Name='qwork-rocm-miner.exe'" -ErrorAction SilentlyContinue | Where-Object {
        $minerWrapperPids -contains $_.ParentProcessId
    })
    foreach ($gm in $ownedGpuMiners) {
        try {
            Stop-Process -Id $gm.ProcessId -Force -ErrorAction SilentlyContinue
            $stopped.Add("qwork-rocm-miner:$($gm.ProcessId)")
        } catch {}
    }
}

$funWrapperPids = @($remainingServices | Where-Object { $_.CommandLine -like "*fun_dual_miner.py*" } | ForEach-Object { $_.ProcessId })
if ($funWrapperPids.Count -gt 0) {
    $ownedHashfund = @(Get-CimInstance Win32_Process -Filter "Name='hashfund.exe'" -ErrorAction SilentlyContinue | Where-Object {
        $funWrapperPids -contains $_.ParentProcessId
    })
    foreach ($hf in $ownedHashfund) {
        try {
            Stop-Process -Id $hf.ProcessId -Force -ErrorAction SilentlyContinue
            $stopped.Add("hashfund:$($hf.ProcessId)")
        } catch {}
    }
}

foreach ($proc in $remainingServices) {
    try {
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
        $stopped.Add("$($proc.Name):$($proc.ProcessId)")
    } catch {}
}

foreach ($proc in (Get-LocalFleetLlamaProcs)) {
    try {
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
        $stopped.Add("llama-server:$($proc.ProcessId)")
    } catch {}
}

if ($StopWatchdog) {
    $wds = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object {
        $_.ProcessId -ne $PID -and $_.CommandLine -and
        $_.CommandLine -like "*start_qwencoin_fleet.ps1*" -and
        $_.CommandLine -like "*-Watchdog*"
    })
    foreach ($wd in $wds) {
        try {
            Stop-Process -Id $wd.ProcessId -Force -ErrorAction SilentlyContinue
            $stopped.Add("watchdog:$($wd.ProcessId)")
        } catch {}
    }
}

foreach ($pidName in "keep_staccs_fleet_alive", "qwen_goose_router", "p4i_fleet_worker", "idle_rocm_miner", "fun_dual_miner") {
    Remove-Item (Join-Path $RuntimeDir "$pidName.pid") -Force -ErrorAction SilentlyContinue
}
if ($StopWatchdog) {
    Remove-Item (Join-Path $RuntimeDir "watchdog.pid") -Force -ErrorAction SilentlyContinue
}

if ($stopped.Count -gt 0) {
    Write-Host ("Stopped QwencoinFamilyFleet processes: " + ($stopped -join ", "))
} else {
    Write-Host "No running local-goose-fleet processes found."
}
Write-Host "QwencoinFamilyFleet is stopped and on hold (runtime\STOP). Run start_qwencoin_fleet.ps1 to resume."
