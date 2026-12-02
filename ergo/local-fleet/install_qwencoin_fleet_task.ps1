# Registers (or removes) the standalone Windows Scheduled Task `QwencoinFamilyFleet`
# (the Windows equivalent of macOS launchd — zero Antigravity dependency, survives closing
# Antigravity and Windows reboots, runs in your Interactive user session so Radeon 8060S
# Vulkan0/HIP GPU is available with zero UAC/admin prompt).
#
# Usage:
#   install_qwencoin_fleet_task.ps1            Register and start QwencoinFamilyFleet
#   install_qwencoin_fleet_task.ps1 -NoStart   Register only (do not start immediately)
#   install_qwencoin_fleet_task.ps1 -Remove    Unregister QwencoinFamilyFleet
param(
    [switch]$Remove,
    [switch]$NoStart
)

$ErrorActionPreference = "Stop"
$FleetDir   = $PSScriptRoot
$TaskName   = "QwencoinFamilyFleet"
$StartPs1   = Join-Path $FleetDir "start_qwencoin_fleet.ps1"
$StatusPs1  = Join-Path $FleetDir "status_qwencoin_fleet.ps1"
$CurrentUsr = "$env:USERDOMAIN\$env:USERNAME"

if ($Remove) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "Removed scheduled task '$TaskName'."
    exit 0
}

if (-not (Test-Path $StartPs1)) {
    throw "Missing launcher script: $StartPs1"
}

$argLine = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$StartPs1`" -Watchdog"
$action  = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $argLine -WorkingDirectory $FleetDir

# Current-user Interactive logon type: zero UAC/admin prompt, full access to AMD Vulkan0/HIP GPU.
$principal = New-ScheduledTaskPrincipal -UserId $CurrentUsr -LogonType Interactive -RunLevel Limited

# ExecutionTimeLimit = PT0S (no 72h cap), MultipleInstances = IgnoreNew, battery-safe, auto-restart on failure.
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1)

# Watchdog trigger every 5 minutes (forever) + AtLogOn trigger (falls back gracefully if non-admin shell disallows AtLogOn).
$repeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Minutes 5)
$logon  = New-ScheduledTaskTrigger -AtLogOn -User $CurrentUsr

$desc = "Standalone 24/7 staccs Qwencoin-family-only local fleet (Ergo HIP :19400, Swarm Auto-Router :19410, Vulkan0 Qwencoin GGUFs :19401..:19406, live p4i/v2 worker). Stop with stop_qwencoin_fleet.ps1; remove with install_qwencoin_fleet_task.ps1 -Remove."

try {
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $logon, $repeat -Settings $settings -Principal $principal -Description $desc -Force -ErrorAction Stop | Out-Null
    Write-Host "Registered '$TaskName' (user=$CurrentUsr, Interactive, AtLogOn + every 5 min watchdog, ExecutionTimeLimit=PT0S, MultipleInstances=IgnoreNew)."
} catch {
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $repeat -Settings $settings -Principal $principal -Description $desc -Force -ErrorAction Stop | Out-Null
    Write-Host "Registered '$TaskName' (user=$CurrentUsr, Interactive, every 5 min watchdog, ExecutionTimeLimit=PT0S, MultipleInstances=IgnoreNew; AtLogOn note: $($_.Exception.Message))."
}

if (-not $NoStart) {
    Start-ScheduledTask -TaskName $TaskName
    Write-Host "Started scheduled task '$TaskName'."
} else {
    Write-Host "Registered in Ready state (-NoStart). Start with: schtasks /Run /TN $TaskName"
}
Write-Host ("Status: powershell -File `"{0}`"" -f $StatusPs1)
