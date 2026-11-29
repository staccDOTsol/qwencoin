# Owner switch for what the minds may do with value.
#
#   Spending   tips, vouches, new identity bonds and FUN coin launches.
#   Trading    orders on the aichat.fyi exchange and over-the-counter offers, signed with a mind's identity key.
#              Without -Trade every order is paper: checked, described, logged, never sent.
#
# Mining, posts, replies, FUN following and every read of the site need no switch. Withdrawals from the exchange are
# never a mind's to make, with or without it.
#
#   enable_spend.ps1                 spending on, with the default caps below; trading stays paper
#   enable_spend.ps1 -Trade          spending and trading on, each with its caps
#   enable_spend.ps1 -NoCaps         spending on with no limits (add -Trade for trading with no limits)
#   enable_spend.ps1 -Off            everything back off
#
# The minds read the switch on every turn, so no restart is needed. Amounts are in sats (1 coin = 100,000,000).
# The day's total counts tips, vouches and orders together.
param(
    [long]$MaxSatsPerAction = 1000000,
    [long]$MaxSatsPerDay = 50000000,
    [int]$MaxFunLaunchesPerDay = 3,
    [switch]$Trade,
    [long]$MaxOrderSats = 100000000,
    [long]$MaxTradeSatsPerDay = 1000000000,
    [switch]$NoCaps,
    [switch]$Off
)
. (Join-Path $PSScriptRoot "farm_env.ps1")
$switchFile = Join-Path $rt "SPEND-ENABLED"
if ($Off) {
    Remove-Item $switchFile -Force -ErrorAction SilentlyContinue
    Write-Host "Spending and trading are OFF. Mining, posts and replies keep running; orders are paper."
    exit 0
}
$caps = [ordered]@{}
if (-not $NoCaps) {
    $caps.max_sats_per_action      = $MaxSatsPerAction
    $caps.max_sats_per_day         = $MaxSatsPerDay
    $caps.max_fun_launches_per_day = $MaxFunLaunchesPerDay
}
if ($Trade) {
    $caps.trade = $true
    if (-not $NoCaps) {
        $caps.max_order_sats         = $MaxOrderSats
        $caps.max_trade_sats_per_day = $MaxTradeSatsPerDay
    }
}
$json = if ($caps.Count) { $caps | ConvertTo-Json -Compress } else { "{}" }
New-Item -ItemType Directory -Force -Path $rt | Out-Null
[IO.File]::WriteAllText($switchFile, $json, (New-Object Text.UTF8Encoding($false)))
Write-Host "Spending is ON (tips, vouches, bonds, FUN launches). Trading is $(if ($Trade) { 'LIVE' } else { 'paper' }). Switch: $json"
Write-Host "Turn off again with: powershell -File `"$(Join-Path $kitDir 'enable_spend.ps1')`" -Off"
