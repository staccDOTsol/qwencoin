# Starts (or resumes) the farm: clears the STOP hold and makes sure the watchdog is running.
# The watchdog (farm_watchdog.ps1) starts the supervisor and restarts it if it dies.
#
#   start_farm.ps1          resume. Uses the scheduled task if install_watchdog_task.ps1 registered one;
#                           otherwise starts a dry-run watchdog for this logon session.
#   start_farm.ps1 -Live    same, but a watchdog started here runs live (submits blocks, publishes).
param([switch]$Live, [int]$MaxBrains = 3)
. (Join-Path $PSScriptRoot "farm_env.ps1")
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
Remove-Item (Join-Path $rt "STOP") -Force -ErrorAction SilentlyContinue

$wd = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like "*farm_watchdog.ps1*" })
if ($wd.Count -gt 0) {
    Write-Host "Watchdog already running (PID $($wd[0].ProcessId)); it brings the supervisor up within 30 seconds."
} elseif (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    Start-ScheduledTask -TaskName $taskName
    Write-Host "Started scheduled task '$taskName'."
} else {
    $wdArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", "`"$(Join-Path $kitDir 'farm_watchdog.ps1')`"", "-MaxBrains", "$MaxBrains")
    if ($Live) { $wdArgs += "-Live" }
    Start-Process -FilePath "powershell.exe" -WindowStyle Hidden -ArgumentList $wdArgs
    $mode = if ($Live) { "live" } else { "dry-run" }
    Write-Host "Started the watchdog directly ($mode). Run install_watchdog_task.ps1 once to have it start at logon too."
}
Write-Host "Status: powershell -File `"$(Join-Path $kitDir 'farm_status.ps1')`""
