# One-screen status of the farm: supervisor, watchdog, chain, miner, minds and the spend switch.
param([string]$FarmDir)
. (Join-Path $PSScriptRoot "farm_env.ps1")
if ($FarmDir) { $rt = $FarmDir }
$statusFile = Join-Path $rt "state\farm-status.json"
$boostFile  = Join-Path $rt "state\booster-status.json"
$eventsFile = Join-Path $rt "logs\farm-events.jsonl"

$os = Get-CimInstance Win32_OperatingSystem
$usedGb = ($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1MB
$totGb  = $os.TotalVisibleMemorySize / 1MB
$freeGb = $os.FreePhysicalMemory / 1MB

$sup = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*iq4_farm_supervisor.py*" } | Select-Object -First 1
$bst = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*iq4_farm_booster.py*" } | Select-Object -First 1
if ($sup) {
    $bTxt = if ($bst) { " + BOOSTER PID $($bst.ProcessId)" } else { "" }
    Write-Host ("SUPERVISOR: RUNNING (PID {0}{1})  |  RAM: {2:N1}/{3:N1} GB used ({4:N1} GB free)" -f $sup.ProcessId, $bTxt, $usedGb, $totGb, $freeGb) -ForegroundColor Green
} else {
    Write-Host ("SUPERVISOR: STOPPED  |  RAM: {0:N1}/{1:N1} GB used ({2:N1} GB free)" -f $usedGb, $totGb, $freeGb) -ForegroundColor Yellow
}

$wd   = Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like "*farm_watchdog.ps1*" } | Select-Object -First 1
$task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
$wdTxt   = if ($wd) { "RUNNING (PID $($wd.ProcessId))" } else { "not running" }
$taskTxt = if ($task) { "scheduled task: $($task.State)" } else { "scheduled task: not installed" }
$holdTxt = if (Test-Path (Join-Path $rt "STOP")) { "  |  ON HOLD (STOP file; start_farm.ps1 resumes)" } else { "" }
Write-Host ("WATCHDOG  : {0}  |  {1}{2}" -f $wdTxt, $taskTxt, $holdTxt)

if (Test-Path $statusFile) {
    $st = Get-Content $statusFile -Raw | ConvertFrom-Json
    Write-Host ("MODE      : {0}  |  PAYOUT: {1}" -f $st.mode, $st.payout_address)
    Write-Host ("CHAIN     : blocks={0} / headers={1}  peers={2}  ibd={3}  trusted={4} sats  immature={5} sats" -f `
        $st.chain.blocks, $st.chain.headers, $st.chain.connections, $st.chain.ibd, $st.chain.trusted_sats, $st.chain.immature_sats)
    Write-Host ("GPU MINER : status={0}  batch={1}  speed={2:N1} H/s  nonces={3:N0}  blocks={4}/{5}" -f `
        $st.miner.status, $st.miner.batch, $st.miner.last_hps, $st.miner.total_nonces, $st.miner.blocks_accepted, $st.miner.blocks_found)
    Write-Host ("SOCIAL    : bonded={0}  posts={1}  replies={2}  tips={3}  vouches={4}  queued={5}" -f `
        $st.social.bonded, $st.social.posts, $st.social.replies, $st.social.tips, $st.social.vouches, $st.social.queued)
    Write-Host ("HASHFUN   : launches={0}  followed={1}" -f $st.fun.launches, ($st.fun.followed -join ", "))
    if ($st.spend) {
        if ($st.spend.enabled) {
            $capsTxt = ($st.spend.caps | ConvertTo-Json -Compress)
            Write-Host ("SPEND     : ON (tips, vouches, bonds, FUN launches)  caps={0}  today: {1} sats, {2} launches" -f $capsTxt, $st.spend.today.sats, $st.spend.today.launches)
        } else {
            Write-Host "SPEND     : OFF (tips, vouches, bonds, FUN launches wait for enable_spend.ps1; mining and posts run)"
        }
        Write-Host ("TRADING   : {0} (orders on the exchange; enable_spend.ps1 -Trade sends them for real)" -f $st.spend.trading)
    }
    if ($st.posting_wallet -and $st.posting_wallet.name) {
        $pw = $st.posting_wallet
        $useTxt = if ($pw.in_use) { "inscriptions are paid from it" } else { "inscriptions are paid from the ord wallet" }
        Write-Host ("POSTING   : wallet {0}  status={1}  spendable={2} sats  immature={3} sats  funded at block {4}  ({5})" -f `
            $pw.name, $pw.status, $pw.trusted_sats, $pw.immature_sats, $pw.funded_height, $useTxt)
    }
    Write-Host ("UPDATED   : {0}" -f $st.updated_utc)
    if ($st.brains) {
        Write-Host "`n--- IQ4 minds (supervisor + booster) ---" -ForegroundColor Magenta
        foreach ($b in $st.brains) {
            Write-Host ("  [#{0} :{1}] {2}  healthy={3} ({4})  bonded={5}  turns={6}  lookups={7}  last={8} -> {9}" -f `
                $b.slot, $b.port, $b.name, $b.healthy, $b.state, $b.bonded, $b.turns, $b.tool_calls, $b.last_action, $b.last_outcome)
        }
    }
    if (Test-Path $boostFile) {
        $bs = Get-Content $boostFile -Raw | ConvertFrom-Json
        foreach ($b in $bs.brains) {
            Write-Host ("  [#{0} :{1}] {2}  healthy={3}  bonded={4}  turns={5}  last={6} -> {7}" -f `
                $b.slot, $b.port, $b.name, $b.healthy, $b.bonded, $b.turns, $b.last_action, $b.last_outcome)
        }
    }
} else {
    Write-Host "No farm-status.json yet."
}

if (Test-Path $eventsFile) {
    Write-Host "`n--- Recent farm events ---" -ForegroundColor Cyan
    Get-Content $eventsFile -Tail 10
}
