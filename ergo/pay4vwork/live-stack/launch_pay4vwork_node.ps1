<#
.SYNOPSIS
    Turnkey Windows PowerShell launcher for the Qwencoin Pay4VerifiableWork Multi-Model Node.
.DESCRIPTION
    Auto-discovers Python 3.10+ with NumPy (PAY4VWORK_PYTHON, QWENCOIN_PYTHON, local/repo .venv,
    py -3, python, python3) and launches launch_pay4vwork_node.py with PYTHONDONTWRITEBYTECODE=1.
    Zero hardcoded user paths, zero secrets.
.EXAMPLE
    .\launch_pay4vwork_node.ps1 --dashboard
    .\launch_pay4vwork_node.ps1 --dashboard --attach-iq4-farm path\to\iq4-farm\runtime
    .\launch_pay4vwork_node.ps1 --dashboard --graph-rail-poll --models-root path\to\models --farm-model inkling-iq4 --farm-count max_feasible
    .\launch_pay4vwork_node.ps1 --demo-consensus-reexec --models-root path\to\models --farm-model inkling-iq4 --farm-ctx-size 8192
    .\launch_pay4vwork_node.ps1 --dashboard --models-root path\to\models --local-llama-server path\to\llama-server.exe
    .\launch_pay4vwork_node.ps1 --serve
    .\launch_pay4vwork_node.ps1 --demo-live
    .\launch_pay4vwork_node.ps1 --serve --port 8402 --worker "inkling|inkling|http://127.0.0.1:18001/v1|staccs/Inkling-2-Mini-QWork-IQ4|1000"
    .\launch_pay4vwork_node.ps1 --demo-live --local-llama-server path\to\llama-server.exe --model-gguf path\to\Inkling-2-Mini-IQ4_NL.gguf
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent (Split-Path -Parent $ScriptDir)
$EntryScript = Join-Path $ScriptDir "launch_pay4vwork_node.py"

if (-not (Test-Path -LiteralPath $EntryScript)) {
    [Console]::Error.WriteLine("Error: launch_pay4vwork_node.py not found next to launch_pay4vwork_node.ps1 ($EntryScript).")
    exit 1
}

function Test-PythonCandidate {
    param(
        [string]$Executable,
        [string[]]$PrefixArgs = @(),
        [switch]$RequireNumpy
    )
    if ([string]::IsNullOrWhiteSpace($Executable)) {
        return $false
    }
    try {
        $checkArgs = @()
        if ($PrefixArgs.Count -gt 0) {
            $checkArgs += $PrefixArgs
        }
        if ($RequireNumpy) {
            $code = "import sys, numpy; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"
        } else {
            $code = "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"
        }
        $checkArgs += @("-B", "-c", $code)
        & $Executable @checkArgs 2>$null | Out-Null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

$Candidates = @()
if ($env:PAY4VWORK_PYTHON) {
    $Candidates += ,@($env:PAY4VWORK_PYTHON, @())
}
if ($env:QWENCOIN_PYTHON) {
    $Candidates += ,@($env:QWENCOIN_PYTHON, @())
}

$VenvLocations = @(
    (Join-Path (Get-Location).Path ".venv\Scripts\python.exe"),
    (Join-Path $ScriptDir ".venv\Scripts\python.exe"),
    (Join-Path $RepoRoot ".venv\Scripts\python.exe")
)
foreach ($VenvPy in $VenvLocations) {
    if (Test-Path -LiteralPath $VenvPy) {
        $Candidates += ,@($VenvPy, @())
    }
}

$PyLauncher = Get-Command "py" -ErrorAction SilentlyContinue
if ($PyLauncher) {
    $Candidates += ,@($PyLauncher.Source, @("-3"))
}

foreach ($CmdName in @("python", "python3")) {
    $Found = Get-Command $CmdName -ErrorAction SilentlyContinue
    if ($Found) {
        $Candidates += ,@($Found.Source, @())
    }
}

$PythonExe = $null
$PythonPrefix = @()

# Pass 1: Prefer Python 3.10+ that already has NumPy installed (needed for in-weight circuits)
foreach ($Cand in $Candidates) {
    if (Test-PythonCandidate -Executable $Cand[0] -PrefixArgs $Cand[1] -RequireNumpy) {
        $PythonExe = $Cand[0]
        $PythonPrefix = $Cand[1]
        break
    }
}

# Pass 2: Fall back to any Python 3.10+ (e.g. for --help / --dry-run)
if (-not $PythonExe) {
    foreach ($Cand in $Candidates) {
        if (Test-PythonCandidate -Executable $Cand[0] -PrefixArgs $Cand[1]) {
            $PythonExe = $Cand[0]
            $PythonPrefix = $Cand[1]
            break
        }
    }
}

if (-not $PythonExe) {
    [Console]::Error.WriteLine("Error: Python 3.10+ (with numpy for weight-resident circuits) is required.")
    [Console]::Error.WriteLine("Set PAY4VWORK_PYTHON to your python.exe path or install Python 3.12+ and numpy.")
    exit 1
}

$env:PYTHONDONTWRITEBYTECODE = "1"

$ForwardArgs = @()
if ($PythonPrefix.Count -gt 0) {
    $ForwardArgs += $PythonPrefix
}
$ForwardArgs += @("-B", $EntryScript)

if ($args.Count -eq 0) {
    $ForwardArgs += "--serve"
} else {
    $ForwardArgs += $args
}

& $PythonExe @ForwardArgs
exit $LASTEXITCODE
