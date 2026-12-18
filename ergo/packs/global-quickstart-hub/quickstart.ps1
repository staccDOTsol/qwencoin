<#
.SYNOPSIS
    Thin Windows PowerShell bootstrapper for the Qwencoin Global Quickstart Hub.
.DESCRIPTION
    Auto-discovers Python 3.9+ (QWENCOIN_PYTHON, local .venv, py -3, python, python3)
    and forwards all arguments to qwencoin_quickstart.py with zero hardcoded user paths.
.EXAMPLE
    .\quickstart.ps1
    .\quickstart.ps1 --simulate-profile apu-128g-2tb --emit-env .env
    .\quickstart.ps1 --all-profiles
#>

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$EntryScript = Join-Path $ScriptDir "qwencoin_quickstart.py"

if (-not (Test-Path -LiteralPath $EntryScript)) {
    [Console]::Error.WriteLine("Error: qwencoin_quickstart.py not found next to quickstart.ps1 ($EntryScript).")
    exit 1
}

function Test-PythonCandidate {
    param(
        [string]$Executable,
        [string[]]$PrefixArgs = @()
    )
    try {
        $checkArgs = @()
        if ($PrefixArgs.Count -gt 0) {
            $checkArgs += $PrefixArgs
        }
        $checkArgs += @("-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)")
        & $Executable @checkArgs 2>$null | Out-Null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

$PythonExe = $null
$PythonPrefix = @()

$Candidates = @()
if ($env:QWENCOIN_PYTHON) {
    $Candidates += ,@($env:QWENCOIN_PYTHON, @())
}

$LocalVenvPy = Join-Path (Get-Location).Path ".venv\Scripts\python.exe"
if (Test-Path -LiteralPath $LocalVenvPy) {
    $Candidates += ,@($LocalVenvPy, @())
}

$SiblingVenvPy = Join-Path $ScriptDir ".venv\Scripts\python.exe"
if ((Test-Path -LiteralPath $SiblingVenvPy) -and ($SiblingVenvPy -ne $LocalVenvPy)) {
    $Candidates += ,@($SiblingVenvPy, @())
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

foreach ($Cand in $Candidates) {
    $Exe = $Cand[0]
    $Pref = $Cand[1]
    if (Test-PythonCandidate -Executable $Exe -PrefixArgs $Pref) {
        $PythonExe = $Exe
        $PythonPrefix = $Pref
        break
    }
}

if (-not $PythonExe) {
    [Console]::Error.WriteLine("Error: Python 3.9+ is required to run Qwencoin Quickstart Hub.")
    [Console]::Error.WriteLine("Install Python via: winget install Python.Python.3.12")
    [Console]::Error.WriteLine("Or set QWENCOIN_PYTHON to your python.exe path.")
    exit 1
}

$ForwardArgs = @()
if ($PythonPrefix.Count -gt 0) {
    $ForwardArgs += $PythonPrefix
}
$ForwardArgs += $EntryScript
if ($args.Count -gt 0) {
    $ForwardArgs += $args
}

& $PythonExe @ForwardArgs
exit $LASTEXITCODE
