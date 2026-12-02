# Keeps the IQ4 farm alive around the clock.
#
# Run by the "Qwencoin IQ4 Farm Watchdog" scheduled task (at logon, re-checked every 10 minutes), or by
# start_farm.ps1. It loops forever: while <runtime>\STOP exists it holds; otherwise it makes sure the
# supervisor is running and restarts it within $IntervalSec seconds of it dying.
#
# Without -Live the supervisor runs in its dry-run default: it syncs, mines without submitting blocks and
# lets the minds think without publishing. With -Live it submits blocks and publishes Graph inscriptions,
# and the booster (four more minds, which always publish) is started next to it.
#
# Sizing is not decided here. The supervisor is always asked for $MaxBrains brains and starts each one only
# when about 30 GB of RAM is free, so the farm grows by itself as memory frees up.
param(
    [int]$IntervalSec = 30,
    [int]$MaxBrains = 3,
    [switch]$Live
)
$ErrorActionPreference = "Continue"
. (Join-Path $PSScriptRoot "farm_env.ps1")
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$wlog = Join-Path $logDir "watchdog.log"
# The booster finds the runtime through this variable in the published package.
$env:INKLING_FARM_DIR = $rt

function Write-Log([string]$m) {
    # Appended with read/write sharing and a few tries, and never throwing. Add-Content fails outright while
    # another program holds the log open (a `tail -F` is enough), and the line was lost.
    $line = "{0}Z {1}`r`n" -f (Get-Date).ToUniversalTime().ToString("s"), $m
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($line)
    for ($i = 0; $i -lt 5; $i++) {
        try {
            $fs = New-Object System.IO.FileStream($wlog, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
            try { $fs.Write($bytes, 0, $bytes.Length) } finally { $fs.Dispose() }
            return
        } catch { [Threading.Thread]::Sleep(200) }
    }
}

# One watchdog per logon session.
$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, "Local\QwencoinIQ4FarmWatchdog", [ref]$createdNew)
if (-not $createdNew) { exit 0 }

function Start-FarmPython([string]$script, [string[]]$extraArgs, [string]$logName) {
    $out = Join-Path $logDir "$logName-stdout.log"
    $err = Join-Path $logDir "$logName-stderr.log"
    # Start-Process truncates its redirect targets, so keep the previous run's output for post-mortems.
    foreach ($f in $out, $err) {
        if (Test-Path $f) { Move-Item $f ($f -replace '\.log$', '.prev.log') -Force -ErrorAction SilentlyContinue }
    }
    $argList = @("-u", "`"$(Join-Path $kitDir $script)`"") + $extraArgs
    $p = Start-Process -FilePath $py -ArgumentList $argList -RedirectStandardOutput $out -RedirectStandardError $err -WindowStyle Hidden -PassThru
    return $p.Id
}

$mode = if ($Live) { "live" } else { "dry-run" }
Write-Log "watchdog up (pid $PID, $mode, max brains $MaxBrains, check every ${IntervalSec}s)"
$held = $false
while ($true) {
    try {
        if (Test-Path (Join-Path $rt "STOP")) {
            if (-not $held) { Write-Log "STOP file present: holding. Run start_farm.ps1 to resume."; $held = $true }
        } else {
            if ($held) { Write-Log "STOP file gone: resuming."; $held = $false }
            $procs = @(Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction Stop)
            $sup = @($procs | Where-Object { $_.CommandLine -like "*iq4_farm_supervisor.py*" })
            if ($sup.Count -eq 0) {
                $supArgs = @("--farm-dir", "`"$rt`"", "--brains", "$MaxBrains", "--gpu-batch", "16384", "--gpu-burst", "65536", "--dbcache", "4096", "--par", "16", "--mind-interval", "30")
                if ($Live) { $supArgs += "--live" }
                $id = Start-FarmPython "iq4_farm_supervisor.py" $supArgs "supervisor"
                Write-Log "started supervisor (pid $id, $mode, up to $MaxBrains brains)"
            } elseif ($Live -and $MaxBrains -ge 3) {
                # The booster's four extra minds ride on brains #1 and #2 plus a 4th server; it waits for them itself.
                $bst = @($procs | Where-Object { $_.CommandLine -like "*iq4_farm_booster.py*" })
                $supAge = ((Get-Date) - $sup[0].CreationDate).TotalSeconds
                if ($bst.Count -eq 0 -and $supAge -ge 120) {
                    $id = Start-FarmPython "iq4_farm_booster.py" @() "booster"
                    Write-Log "started booster (pid $id)"
                }
            }
        }
    } catch {
        Write-Log "error: $($_.Exception.Message)"
    }
    Start-Sleep -Seconds $IntervalSec
}
