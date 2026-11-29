# Stops the farm and keeps it stopped. The STOP file makes the supervisor and booster shut down cleanly and
# tells the watchdog to hold until start_farm.ps1 removes it.
param([string]$FarmDir)
. (Join-Path $PSScriptRoot "farm_env.ps1")
if ($FarmDir) { $rt = $FarmDir }

New-Item -ItemType Directory -Force -Path $rt | Out-Null
New-Item -ItemType File -Force -Path (Join-Path $rt "STOP") | Out-Null
Write-Host "Wrote $(Join-Path $rt 'STOP'). Waiting up to 90 s for the supervisor and booster to shut down..."
$deadline = (Get-Date).AddSeconds(90)
do {
    Start-Sleep -Seconds 3
    $left = @(Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.CommandLine -like "*iq4_farm_supervisor.py*" -or $_.CommandLine -like "*iq4_farm_booster.py*" })
} while ($left.Count -gt 0 -and (Get-Date) -lt $deadline)
if ($left.Count -gt 0) {
    $left | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Write-Host "Force-stopped the supervisor/booster after 90 s."
} else {
    Write-Host "Supervisor and booster stopped cleanly."
}

# The supervisor only reaps children it spawned itself, so sweep what a killed or restarted one left behind.
# Only this farm's processes are matched: the node, ord and hashfund by their data dirs, the brains by the
# farm's alias on ports 19331-19334. Any other llama-server on this machine is left alone.
function Get-FarmChildren {
    @(Get-CimInstance Win32_Process | Where-Object {
        ($_.Name -eq "qwencoind.exe" -and $_.CommandLine -like "*$(Join-Path $rt 'qwencoin')*") -or
        ($_.Name -eq "ord.exe" -and $_.CommandLine -like "*$(Join-Path $rt 'ord')*") -or
        ($_.Name -eq "hashfund.exe" -and $_.CommandLine -like "*$(Join-Path $rt 'fun')*") -or
        ($_.Name -eq "qwork-rocm-miner.exe" -and $_.CommandLine -like "*--serve-mine*") -or
        ($_.Name -eq "llama-server.exe" -and $_.CommandLine -like "*--alias inkling-local*" -and $_.CommandLine -match "--port 1933[1-4]\b")
    })
}

if (Get-FarmChildren | Where-Object { $_.Name -eq "qwencoind.exe" }) {
    # Ask the node to flush and exit, so the next start does not have to replay blocks.
    & (Join-Path $binDir "qwencoin-cli.exe") "-datadir=$(Join-Path $rt 'qwencoin')" "-rpcport=8732" stop 2>$null | Out-Null
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-FarmChildren | Where-Object { $_.Name -eq "qwencoind.exe" }) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
}
$orphans = Get-FarmChildren
if ($orphans.Count -gt 0) {
    $orphans | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Write-Host ("Stopped leftover farm processes: " + (($orphans | ForEach-Object { "$($_.Name):$($_.ProcessId)" }) -join ", "))
}
Write-Host "Farm is stopped and on hold. Run start_farm.ps1 to resume."
