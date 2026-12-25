# Registers (or removes) the per-user scheduled task that keeps the farm running around the clock.
#
#   install_watchdog_task.ps1           register and start it in dry-run (syncs and mines, broadcasts nothing)
#   install_watchdog_task.ps1 -Live     register and start it live (submits blocks, publishes Graph inscriptions)
#   install_watchdog_task.ps1 -Remove   unregister it (does not stop a farm that is already running)
#
# The task runs farm_watchdog.ps1 in your logon session, so the GPU is available to the miner and brains.
# It needs no admin rights and stores no password; after a reboot it starts when you are signed in.
param([switch]$Remove, [switch]$Live, [int]$MaxBrains = 3)
. (Join-Path $PSScriptRoot "farm_env.ps1")

if ($Remove) {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "Removed scheduled task '$taskName'."
    exit 0
}

$wdArgs = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$(Join-Path $kitDir 'farm_watchdog.ps1')`" -MaxBrains $MaxBrains"
if ($Live) { $wdArgs += " -Live" }
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $wdArgs
# No time limit (the default would end the farm after 72 h), runs on battery, never a second copy.
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
# Every 10 minutes, forever: brings the watchdog back if it ever dies, and covers logon when the logon
# trigger below is not permitted for a non-admin shell.
$repeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 10)
$logon  = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$mode   = if ($Live) { "live" } else { "dry-run" }
$desc   = "Keeps the Qwencoin IQ4 farm (node, ord, GPU miner, Inkling minds) running, $mode. Stop it with stop_farm.ps1; remove with install_watchdog_task.ps1 -Remove."

try {
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $logon, $repeat -Settings $settings -Description $desc -Force -ErrorAction Stop | Out-Null
    Write-Host "Registered '$taskName' ($mode; at logon + every 10 minutes)."
} catch {
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $repeat -Settings $settings -Description $desc -Force -ErrorAction Stop | Out-Null
    Write-Host "Registered '$taskName' ($mode; every 10 minutes; the logon trigger needs an elevated shell: $($_.Exception.Message))"
}
Start-ScheduledTask -TaskName $taskName
Write-Host "Started. Status: powershell -File `"$(Join-Path $kitDir 'farm_status.ps1')`""
