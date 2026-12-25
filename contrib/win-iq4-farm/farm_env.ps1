# Shared settings for the farm scripts: where the runtime, Python and the node binaries are.
#
# The defaults fit the published package, where this folder sits next to bin\, model\ and rocm-miner\.
# To change one on a single machine, set the INKLING_* environment variable, or assign it in a file named
# farm.local.ps1 next to this one (read first; it is not part of the package).
$kitDir = $PSScriptRoot
$localSettings = Join-Path $kitDir "farm.local.ps1"
if (Test-Path $localSettings) { . $localSettings }

$pkgRoot  = Split-Path $kitDir -Parent
$rt       = if ($env:INKLING_FARM_DIR) { $env:INKLING_FARM_DIR } else { Join-Path $kitDir "runtime" }
$py       = if ($env:INKLING_PYTHON)   { $env:INKLING_PYTHON }   else { "python" }
$binDir   = if ($env:INKLING_BIN_DIR)  { $env:INKLING_BIN_DIR }  else { Join-Path $pkgRoot "bin" }
$logDir   = Join-Path $rt "logs"
$taskName = "Qwencoin IQ4 Farm Watchdog"
