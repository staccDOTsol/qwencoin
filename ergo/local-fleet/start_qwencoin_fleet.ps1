# Standalone idempotent supervisor & launcher for the local `staccs` Qwencoin-family-only fleet.
#
# Usage:
#   start_qwencoin_fleet.ps1              Clear runtime\STOP and start via Scheduled Task (outside Antigravity)
#   start_qwencoin_fleet.ps1 -Direct      Clear runtime\STOP and ensure services directly in detached hidden processes
#   start_qwencoin_fleet.ps1 -Once        Single idempotent ensure pass (respects runtime\STOP; never duplicates)
#   start_qwencoin_fleet.ps1 -Watchdog    Persistent supervisor loop (invoked by Windows Scheduled Task QwencoinFamilyFleet)
#
# Services managed (100% Qwencoin-family-only):
#   1. keep_staccs_fleet_alive.py   (:19401..:19406 Vulkan0 Qwencoin-family llama-server fleet, >=16 GiB RAM headroom)
#   2. qwen_goose_router.py         (:19410 swarm-subagent-autorouter + :19400 Ergo-dspark-Qwencoin HIP + 236-tensor circuits)
#   3. p4i_fleet_worker.py          (live 2-party bit-exact p4i/v2 worker for https://aichat.fyi/infer)
#   4. idle_rocm_miner.py           (polite idle-GPU Qwencoin ROCm miner; yields on LLM/p4i/<16 GiB RAM; skips if runtime\NO-MINER)
#   5. fun_dual_miner.py            (low-CPU Hashfun /fun dual-miner, duty=0.12, zero GPU contention; skips if runtime\NO-FUN-MINER)
param(
    [switch]$Watchdog,
    [switch]$Once,
    [switch]$Direct,
    [int]$IntervalSec = 15
)

$ErrorActionPreference = "Continue"
$FleetDir       = $PSScriptRoot
$RuntimeDir     = Join-Path $FleetDir "runtime"
$LogDir         = Join-Path $FleetDir "logs"
$StopFile       = Join-Path $RuntimeDir "STOP"
$NoMinerFile    = Join-Path $RuntimeDir "NO-MINER"
$NoFunMinerFile = Join-Path $RuntimeDir "NO-FUN-MINER"
$RocmMinerExe   = if ($env:QWENCOIN_ROCM_MINER) { $env:QWENCOIN_ROCM_MINER } else { "C:\Users\User\qwork-gpu-farm\rocm-miner\qwork-rocm-miner.exe" }
$HashfundExe    = if ($env:QWENCOIN_HASHFUND) { $env:QWENCOIN_HASHFUND } else { "C:\Users\User\.gemini\antigravity\scratch\inkling-windows-release\stage\backends\windows-x64-webgpu\bin\hashfund.exe" }
$TaskName       = "QwencoinFamilyFleet"
$SupLog         = Join-Path $LogDir "fleet-supervisor.log"

New-Item -ItemType Directory -Force -Path $RuntimeDir | Out-Null
New-Item -ItemType Directory -Force -Path $LogDir     | Out-Null

# Ensure user tool shims (~/.local/bin) are visible even under Windows Task Scheduler's minimal PATH.
$UserLocalBin = Join-Path $env:USERPROFILE ".local\bin"
if ((Test-Path $UserLocalBin) -and ($env:PATH -notlike "*$UserLocalBin*")) {
    $env:PATH = "$UserLocalBin;$env:PATH"
}

function Resolve-ToolPath([string]$preferred, [string]$fallbackCmd) {
    if (Test-Path $preferred) { return $preferred }
    $cmd = Get-Command $fallbackCmd -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $fallbackCmd
}

$PythonExe = Resolve-ToolPath (Join-Path $UserLocalBin "python.exe") "python"
$UvExe     = Resolve-ToolPath (Join-Path $UserLocalBin "uv.exe") "uv"

function Write-FleetLog([string]$msg) {
    $line = "{0}Z {1}`r`n" -f (Get-Date).ToUniversalTime().ToString("s"), $msg
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($line)
    for ($i = 0; $i -lt 5; $i++) {
        try {
            $fs = New-Object System.IO.FileStream(
                $SupLog,
                [System.IO.FileMode]::Append,
                [System.IO.FileAccess]::Write,
                [System.IO.FileShare]::ReadWrite
            )
            try { $fs.Write($bytes, 0, $bytes.Length) } finally { $fs.Dispose() }
            return
        } catch {
            [Threading.Thread]::Sleep(150)
        }
    }
}

function Rotate-LogPair([string]$baseName) {
    $out = Join-Path $LogDir "$baseName-stdout.log"
    $err = Join-Path $LogDir "$baseName-stderr.log"
    foreach ($f in $out, $err) {
        if (Test-Path $f) {
            Move-Item $f ($f -replace '\.log$', '.prev.log') -Force -ErrorAction SilentlyContinue
        }
    }
    return @($out, $err)
}

function Save-PidFile([string]$name, [int]$procId) {
    try {
        Set-Content -Path (Join-Path $RuntimeDir "$name.pid") -Value "$procId" -Encoding ASCII -Force
    } catch {}
}

function Find-FleetServiceProcs([string]$scriptName) {
    $all = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        ($_.Name -eq "python.exe" -or $_.Name -eq "uv.exe") -and
        $_.CommandLine -and
        $_.CommandLine -like "*$scriptName*" -and
        $_.CommandLine -like "*local-goose-fleet*"
    })
    return $all
}

function Pick-PrimaryPid($procs) {
    $py = @($procs | Where-Object { $_.Name -eq "python.exe" })
    if ($py.Count -gt 0) {
        return ($py | Sort-Object ProcessId -Descending | Select-Object -First 1).ProcessId
    }
    if ($procs.Count -gt 0) {
        return ($procs | Select-Object -First 1).ProcessId
    }
    return 0
}

function Test-HttpOk([string]$url) {
    try {
        $r = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
        return ($r.StatusCode -eq 200)
    } catch {
        return $false
    }
}

function Ensure-FleetServices {
    if (Test-Path $StopFile) {
        return
    }

    # 1. Fleet backend keeper (keep_staccs_fleet_alive.py)
    $keeperScript = Join-Path $FleetDir "keep_staccs_fleet_alive.py"
    $keeperProcs  = @(Find-FleetServiceProcs "keep_staccs_fleet_alive.py")
    if ($keeperProcs.Count -gt 0) {
        $kpid = Pick-PrimaryPid $keeperProcs
        if ($kpid -gt 0) { Save-PidFile "keep_staccs_fleet_alive" $kpid }
    } elseif (Test-Path $keeperScript) {
        $logs = Rotate-LogPair "keep-fleet"
        $p = Start-Process -FilePath $PythonExe `
            -ArgumentList @("-u", "`"$keeperScript`"") `
            -WorkingDirectory $FleetDir `
            -RedirectStandardOutput $logs[0] `
            -RedirectStandardError $logs[1] `
            -WindowStyle Hidden -PassThru
        Save-PidFile "keep_staccs_fleet_alive" $p.Id
        Write-FleetLog "started keep_staccs_fleet_alive.py (pid $($p.Id))"
    }

    # 2. Swarm/Subagent Auto-Router + Ergo HIP + 236-tensor circuits (qwen_goose_router.py)
    $routerScript = Join-Path $FleetDir "qwen_goose_router.py"
    $routerProcs  = @(Find-FleetServiceProcs "qwen_goose_router.py")
    $routerAlive  = ($routerProcs.Count -gt 0) -or (Test-HttpOk "http://127.0.0.1:19410/health")
    if ($routerAlive) {
        $rpid = Pick-PrimaryPid $routerProcs
        if ($rpid -gt 0) { Save-PidFile "qwen_goose_router" $rpid }
    } elseif (Test-Path $routerScript) {
        $logs = Rotate-LogPair "router"
        if (Test-Path $UvExe) {
            $p = Start-Process -FilePath $UvExe `
                -ArgumentList @("run", "--with", "numpy", "python", "-u", "`"$routerScript`"") `
                -WorkingDirectory $FleetDir `
                -RedirectStandardOutput $logs[0] `
                -RedirectStandardError $logs[1] `
                -WindowStyle Hidden -PassThru
        } else {
            $p = Start-Process -FilePath $PythonExe `
                -ArgumentList @("-u", "`"$routerScript`"") `
                -WorkingDirectory $FleetDir `
                -RedirectStandardOutput $logs[0] `
                -RedirectStandardError $logs[1] `
                -WindowStyle Hidden -PassThru
        }
        Save-PidFile "qwen_goose_router" $p.Id
        Write-FleetLog "started qwen_goose_router.py (pid $($p.Id))"
    }

    # 3. Live p4i/v2 2-party verified inference worker (p4i_fleet_worker.py)
    $p4iScript = Join-Path $FleetDir "p4i_fleet_worker.py"
    $p4iProcs  = @(Find-FleetServiceProcs "p4i_fleet_worker.py")
    if ($p4iProcs.Count -gt 0) {
        $ppid = Pick-PrimaryPid $p4iProcs
        if ($ppid -gt 0) { Save-PidFile "p4i_fleet_worker" $ppid }
    } elseif (Test-Path $p4iScript) {
        $logs = Rotate-LogPair "p4i-worker"
        $p = Start-Process -FilePath $PythonExe `
            -ArgumentList @("-u", "`"$p4iScript`"") `
            -WorkingDirectory $FleetDir `
            -RedirectStandardOutput $logs[0] `
            -RedirectStandardError $logs[1] `
            -WindowStyle Hidden -PassThru
        Save-PidFile "p4i_fleet_worker" $p.Id
        Write-FleetLog "started p4i_fleet_worker.py (pid $($p.Id))"
    }

    # 4. Polite idle-GPU Qwencoin ROCm miner (idle_rocm_miner.py)
    $minerScript = Join-Path $FleetDir "idle_rocm_miner.py"
    $minerProcs  = @(Find-FleetServiceProcs "idle_rocm_miner.py")
    if ($minerProcs.Count -gt 0) {
        $mpid = Pick-PrimaryPid $minerProcs
        if ($mpid -gt 0) { Save-PidFile "idle_rocm_miner" $mpid }
    } elseif ((-not (Test-Path $NoMinerFile)) -and (Test-Path $minerScript) -and (Test-Path $RocmMinerExe)) {
        $logs = Rotate-LogPair "idle-miner"
        $p = Start-Process -FilePath $PythonExe `
            -ArgumentList @("-u", "`"$minerScript`"") `
            -WorkingDirectory $FleetDir `
            -RedirectStandardOutput $logs[0] `
            -RedirectStandardError $logs[1] `
            -WindowStyle Hidden -PassThru
        Save-PidFile "idle_rocm_miner" $p.Id
        Write-FleetLog "started idle_rocm_miner.py (pid $($p.Id))"
    }

    # 5. Low-CPU Hashfun /fun dual-miner (fun_dual_miner.py; zero GPU contention)
    $funScript = Join-Path $FleetDir "fun_dual_miner.py"
    $funProcs  = @(Find-FleetServiceProcs "fun_dual_miner.py")
    if ($funProcs.Count -gt 0) {
        $fpid = Pick-PrimaryPid $funProcs
        if ($fpid -gt 0) { Save-PidFile "fun_dual_miner" $fpid }
    } elseif ((-not (Test-Path $NoFunMinerFile)) -and (Test-Path $funScript) -and (Test-Path $HashfundExe)) {
        $logs = Rotate-LogPair "fun-dual-miner"
        $p = Start-Process -FilePath $PythonExe `
            -ArgumentList @("-u", "`"$funScript`"") `
            -WorkingDirectory $FleetDir `
            -RedirectStandardOutput $logs[0] `
            -RedirectStandardError $logs[1] `
            -WindowStyle Hidden -PassThru
        Save-PidFile "fun_dual_miner" $p.Id
        Write-FleetLog "started fun_dual_miner.py (pid $($p.Id))"
    }
}

if ($Watchdog) {
    # Single watchdog instance per user logon session (OS-wide mutex, just like iq4-farm).
    $createdNew = $false
    $mutex = New-Object System.Threading.Mutex($true, "Local\QwencoinFamilyFleetWatchdog", [ref]$createdNew)
    if (-not $createdNew) {
        exit 0
    }
    try {
        Save-PidFile "watchdog" $PID
        Write-FleetLog "watchdog up (pid $PID, check every ${IntervalSec}s, fleet=$FleetDir)"
        $held = $false
        while ($true) {
            try {
                if (Test-Path $StopFile) {
                    if (-not $held) {
                        Write-FleetLog "STOP file present ($StopFile): holding until start_qwencoin_fleet.ps1 resumes."
                        $held = $true
                    }
                } else {
                    if ($held) {
                        Write-FleetLog "STOP file cleared: resuming QwencoinFamilyFleet supervision."
                        $held = $false
                    }
                    Ensure-FleetServices
                }
            } catch {
                Write-FleetLog "watchdog error: $($_.Exception.Message)"
            }
            Start-Sleep -Seconds $IntervalSec
        }
    } finally {
        try { $mutex.ReleaseMutex() } catch {}
        $mutex.Dispose()
    }
}

if ($Once) {
    if (Test-Path $StopFile) {
        Write-Host "STOP file present ($StopFile). Run start_qwencoin_fleet.ps1 (without -Once) to clear STOP and start."
        exit 0
    }
    Ensure-FleetServices
    exit 0
}

# Interactive invocation: clear STOP kill-switch and start via Windows Scheduled Task when installed
# so all fleet processes live inside Task Scheduler (100% outside Antigravity's Job Object).
Remove-Item $StopFile -Force -ErrorAction SilentlyContinue

$wdRunning = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object {
    $_.CommandLine -and
    $_.CommandLine -like "*start_qwencoin_fleet.ps1*" -and
    $_.CommandLine -like "*-Watchdog*" -and
    $_.ProcessId -ne $PID
})

if ($wdRunning.Count -gt 0) {
    Write-Host "QwencoinFamilyFleet watchdog already running (PID $($wdRunning[0].ProcessId)); STOP cleared — services ensure within ${IntervalSec}s."
} elseif ((-not $Direct) -and (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)) {
    Start-ScheduledTask -TaskName $TaskName
    Write-Host "Started Windows Scheduled Task '$TaskName' (runs standalone outside Antigravity)."
} else {
    Ensure-FleetServices
    Write-Host "Ensured QwencoinFamilyFleet services directly. Run install_qwencoin_fleet_task.ps1 for logon/24x7 OS persistence."
}
Write-Host ("Status: powershell -File `"{0}`"" -f (Join-Path $FleetDir "status_qwencoin_fleet.ps1"))
