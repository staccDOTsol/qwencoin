# One-screen telemetry for the standalone `staccs` QwencoinFamilyFleet (read-only).
$ErrorActionPreference = "Continue"
$FleetDir   = $PSScriptRoot
$RuntimeDir = Join-Path $FleetDir "runtime"
$StopFile   = Join-Path $RuntimeDir "STOP"
$TaskName   = "QwencoinFamilyFleet"

$os     = Get-CimInstance Win32_OperatingSystem
$totGb  = $os.TotalVisibleMemorySize / 1MB
$freeGb = $os.FreePhysicalMemory / 1MB
$usedGb = $totGb - $freeGb
$ramColor = if ($freeGb -ge 16.0) { "Green" } else { "Red" }

Write-Host "=== QWENCOIN FAMILY FLEET STATUS ===" -ForegroundColor Cyan
Write-Host ("RAM       : {0:N1}/{1:N1} GiB used  |  {2:N1} GiB free (headroom floor: 16.0 GiB)" -f $usedGb, $totGb, $freeGb) -ForegroundColor $ramColor

# Scheduled Task & Watchdog state
$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
$taskInfo = if ($task) { Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction SilentlyContinue } else { $null }
$wd = Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object {
    $_.CommandLine -and $_.CommandLine -like "*start_qwencoin_fleet.ps1*" -and $_.CommandLine -like "*-Watchdog*"
} | Select-Object -First 1

$taskTxt = if ($task) {
    $nextTxt = if ($taskInfo -and $taskInfo.NextRunTime) { $taskInfo.NextRunTime.ToString("yyyy-MM-dd HH:mm:ss") } else { "n/a" }
    $lastTxt = if ($taskInfo -and $taskInfo.LastRunTime -and $taskInfo.LastRunTime.Year -gt 1999) { $taskInfo.LastRunTime.ToString("yyyy-MM-dd HH:mm:ss") } else { "never" }
    "$($task.State) (last=$lastTxt, next=$nextTxt)"
} else {
    "NOT INSTALLED (run install_qwencoin_fleet_task.ps1)"
}
$wdTxt   = if ($wd) { "RUNNING (PID $($wd.ProcessId))" } else { "stopped" }
$holdTxt = if (Test-Path $StopFile) { " | ON HOLD (runtime\STOP)" } else { "" }
Write-Host ("TASK      : {0} -> {1}" -f $TaskName, $taskTxt)
Write-Host ("WATCHDOG  : {0}{1}" -f $wdTxt, $holdTxt)

# Core daemon processes
$allProcs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
function Format-SvcStatus([string]$scriptName) {
    $hits = @($allProcs | Where-Object {
        ($_.Name -eq "python.exe" -or $_.Name -eq "uv.exe") -and
        $_.CommandLine -and
        $_.CommandLine -like "*$scriptName*" -and
        $_.CommandLine -like "*local-goose-fleet*"
    })
    if ($hits.Count -eq 0) { return "STOPPED" }
    $py = @($hits | Where-Object { $_.Name -eq "python.exe" })
    $pids = if ($py.Count -gt 0) { ($py | ForEach-Object { $_.ProcessId }) -join "," } else { ($hits | ForEach-Object { $_.ProcessId }) -join "," }
    return "RUNNING (PID $pids)"
}

Write-Host ("SERVICES  : keeper={0} | router={1} | p4i={2} | miner={3} | fun={4}" -f `
    (Format-SvcStatus "keep_staccs_fleet_alive.py"), `
    (Format-SvcStatus "qwen_goose_router.py"), `
    (Format-SvcStatus "p4i_fleet_worker.py"), `
    (Format-SvcStatus "idle_rocm_miner.py"), `
    (Format-SvcStatus "fun_dual_miner.py"))

# Local llama-server instances on :19401..:19408
$llamas = @($allProcs | Where-Object {
    $_.Name -eq "llama-server.exe" -and $_.CommandLine -and ($_.CommandLine -match "--port\s+1940[1-8]\b")
})
Write-Host ("BACKENDS  : {0} live llama-server process(es) on :19401..:19408" -f $llamas.Count)
foreach ($lp in ($llamas | Sort-Object { if ($_.CommandLine -match "--port\s+(\d+)") { [int]$Matches[1] } else { 99999 } })) {
    $pnum  = if ($lp.CommandLine -match "--port\s+(\d+)") { $Matches[1] } else { "?" }
    $alias = if ($lp.CommandLine -match "--alias\s+(\S+)") { $Matches[1] } else { "?" }
    $gguf  = if ($lp.CommandLine -match "-m\s+`"([^`"]+)`"|-m\s+(\S+)") { Split-Path -Leaf $(if ($Matches[1]) { $Matches[1] } else { $Matches[2] }) } else { "?" }
    $gp    = Get-Process -Id $lp.ProcessId -ErrorAction SilentlyContinue
    $priv  = if ($gp) { "{0:N1} GiB" -f ($gp.PrivateMemorySize64 / 1GB) } else { "?" }
    Write-Host ("  :{0}  PID={1,-6} alias={2,-26} priv={3,-9} file={4}" -f $pnum, $lp.ProcessId, $alias, $priv, $gguf)
}

# Live /fleet telemetry
try {
    $fleet = Invoke-RestMethod -Uri "http://127.0.0.1:19410/fleet" -TimeoutSec 3 -ErrorAction Stop
    $role  = if ($fleet.router_role) { $fleet.router_role } elseif ($fleet.swarm -and $fleet.swarm.router_role) { $fleet.swarm.router_role } else { "n/a" }
    $pol   = if ($fleet.router_policy) { $fleet.router_policy } else { "legacy-restart-needed" }
    $qonly = if ($null -ne $fleet.qwencoin_only_policy) { $fleet.qwencoin_only_policy } else { "legacy-restart-needed" }
    Write-Host ("ROUTER    : http://127.0.0.1:19410/v1  role={0}  policy={1}  qwencoin_only={2}  ergo_pinned={3}  reqs={4}  circuits={5}" -f `
        $role, $pol, $qonly, $fleet.ergo_pinned, $fleet.total_requests, $fleet.total_circuit_runs) -ForegroundColor Green
    if ($fleet.pinned_ergo) {
        $pe = $fleet.pinned_ergo
        Write-Host ("PINNED ERGO: :{0}  model={1}  backend={2}  tensors={3}  circuits_tensors={4}  ready={5}  pinned={6}" -f `
            $pe.port, $pe.model, $pe.backend, $pe.tensors, $pe.circuits_tensors, $pe.ready, $pe.pinned) -ForegroundColor Cyan
    } elseif ($fleet.ergo) {
        $ergoModel = if ($fleet.ergo.model) { $fleet.ergo.model } else { "not-ready" }
        $ergoBk    = if ($fleet.ergo.backend) { $fleet.ergo.backend } else { $fleet.ergo.error }
        Write-Host ("ERGO HIP  : :19400  model={0}  backend={1}  tensors={2}  circuits_ready={3}" -f `
            $ergoModel, $ergoBk, $fleet.ergo.tensors, $fleet.circuits.ready)
    }
    if ($fleet.hf_catalog) {
        Write-Host ("HF SYNC   : {0}  models={1}  spaces={2}  datasets={3}  fetched={4}" -f `
            $fleet.hf_catalog.org, $fleet.hf_catalog.models, $fleet.hf_catalog.spaces, $fleet.hf_catalog.datasets, $fleet.hf_catalog.fetched_utc)
    }
} catch {
    Write-Host ("ROUTER    : UNREACHABLE on http://127.0.0.1:19410/fleet ({0})" -f $_.Exception.Message) -ForegroundColor Yellow
}

# Live /swarm/roster telemetry
try {
    $roster = Invoke-RestMethod -Uri "http://127.0.0.1:19410/swarm/roster" -TimeoutSec 3 -ErrorAction Stop
    $slotSummary = @($roster.slots | ForEach-Object { ":$($_.port)=$($_.model)(idle=$($_.idle))" }) -join ", "
    Write-Host ("SWARM     : role={0}  slots={1}/{2} idle  [{3}]" -f $roster.router_role, $roster.idle_slots, $roster.total_slots, $slotSummary)
} catch {
    Write-Host "SWARM     : /swarm/roster unreachable" -ForegroundColor Yellow
}

# Live p4i/v2 worker telemetry
$p4iFile = Join-Path $FleetDir "p4i-fleet-status.json"
if (Test-Path $p4iFile) {
    try {
        $p4i = Get-Content $p4iFile -Raw | ConvertFrom-Json
        Write-Host ("P4I/V2    : active={0}  worker={1}(:{2})  verifier={3}(:{4})  asks={5}  settled={6}  bit_exact={7}  spot={8} sats  status={9}" -f `
            $p4i.active, $p4i.worker_name, $p4i.worker_port, $p4i.verifier_name, $p4i.verifier_port, `
            $p4i.asks_published, $p4i.jobs_settled, $p4i.bit_exact, $p4i.spot_sats, $p4i.last_status)
        if ($p4i.last_error) {
            Write-Host ("P4I ERR   : {0}" -f $p4i.last_error) -ForegroundColor Yellow
        }
    } catch {}
} else {
    Write-Host "P4I/V2    : no p4i-fleet-status.json yet"
}

# Live idle-GPU ROCm miner telemetry
$noMinerFile = Join-Path $RuntimeDir "NO-MINER"
$minerFile   = Join-Path $FleetDir "miner-status.json"
$noMinerNote = if (Test-Path $noMinerFile) { " | DISABLED (runtime\NO-MINER)" } else { "" }
if (Test-Path $minerFile) {
    try {
        $m = Get-Content $minerFile -Raw | ConvertFrom-Json
        $yr = if ($m.yield_reason) { " ($($m.yield_reason))" } else { "" }
        $hpsTxt = "{0:N1} H/s" -f ([double]$m.last_hps)
        $mColor = if ($m.running) { "Green" } elseif ($m.status -eq "yielding_llm") { "Cyan" } else { "Yellow" }
        Write-Host ("MINER     : running={0}  status={1}{2}  hps={3}  blocks={4}  nonces={5:N0}  height={6}  updated={7}{8}" -f `
            $m.running, $m.status, $yr, $hpsTxt, $m.blocks_accepted, ([int64]$m.total_nonces), $m.last_height, $m.updated_utc, $noMinerNote) -ForegroundColor $mColor
        if ($m.last_error) {
            Write-Host ("MINER ERR : {0}" -f $m.last_error) -ForegroundColor Yellow
        }
    } catch {}
} else {
    Write-Host ("MINER     : no miner-status.json yet{0}" -f $noMinerNote)
}

# Live low-CPU Hashfun /fun dual-miner telemetry
$noFunFile   = Join-Path $RuntimeDir "NO-FUN-MINER"
$funFile     = Join-Path $FleetDir "fun-miner-status.json"
$noFunNote   = if (Test-Path $noFunFile) { " | DISABLED (runtime\NO-FUN-MINER)" } else { "" }
if (Test-Path $funFile) {
    try {
        $fm = Get-Content $funFile -Raw | ConvertFrom-Json
        $fList = if ($fm.followed) { ($fm.followed -join ",") } else { "none" }
        $fColor = if ($fm.running) { "Green" } else { "Yellow" }
        $balQwen = ([double]$fm.fun_wallet_sats) / 1e8
        Write-Host ("FUN MINER : running={0}  status={1}  active={2}  followed=[{3}]  blocks={4}  fun_bal={5:N4} QWEN  updated={6}{7}" -f `
            $fm.running, $fm.status, $fm.active_ticker, $fList, $fm.blocks_mined, $balQwen, $fm.updated_utc, $noFunNote) -ForegroundColor $fColor
        if ($fm.last_error) {
            Write-Host ("FUN ERR   : {0}" -f $fm.last_error) -ForegroundColor Yellow
        }
    } catch {}
} else {
    Write-Host ("FUN MINER : no fun-miner-status.json yet{0}" -f $noFunNote)
}
