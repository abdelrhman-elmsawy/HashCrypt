[CmdletBinding()]
param(
    [ValidateSet("python", "rust", "both")]
    [string]$Backend = "python"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location -LiteralPath $Root
try {
    if ($Backend -in @("python", "both")) {
        $UsePyLauncher = $false
        $PythonCommand = Get-Command py.exe -ErrorAction SilentlyContinue
        if ($PythonCommand) {
            $PrevErrorPref = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                & py.exe -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3,9) else 1)" 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    $UsePyLauncher = $true
                }
            } finally {
                $ErrorActionPreference = $PrevErrorPref
            }
        }
        if ($UsePyLauncher) {
            & py.exe -3 -m venv .venv
        } else {
            if (-not (Get-Command python.exe -ErrorAction SilentlyContinue)) {
                throw "Install Python 3.9 or newer, then retry."
            }
            $PrevErrorPref = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                & python.exe -c "import sys; raise SystemExit(0 if sys.version_info >= (3,9) else 1)" 2>&1 | Out-Null
                $PyCheckExit = $LASTEXITCODE
            } finally {
                $ErrorActionPreference = $PrevErrorPref
            }
            if ($PyCheckExit -ne 0) { throw "Python 3.9 or newer is required." }
            & python.exe -m venv .venv
        }
        if ($LASTEXITCODE -ne 0) { throw "Could not create the Python virtual environment." }
        $VenvPython = Join-Path $Root ".venv\Scripts\python.exe"
        & $VenvPython -m pip install --upgrade pip
        if ($LASTEXITCODE -ne 0) { throw "Could not upgrade pip." }
        & $VenvPython -m pip install -e ".[web,secure,server,adaptive]"
        if ($LASTEXITCODE -ne 0) { throw "Python package installation failed." }
        Write-Host "Python backend ready: .venv\Scripts\hashcrypt.exe"
    }
    if ($Backend -in @("rust", "both")) {
        if (-not (Get-Command cargo.exe -ErrorAction SilentlyContinue)) {
            throw "Install the stable Rust toolchain (cargo) before selecting the Rust backend."
        }
        & cargo.exe build --release --manifest-path (Join-Path $Root "rust\Cargo.toml")
        if ($LASTEXITCODE -ne 0) { throw "Rust backend build failed." }
        Write-Host "Rust backend ready: rust\target\release\hashcrypt-rs.exe"
    }
    Write-Host "Setup completed for backend: $Backend"
}
finally { Pop-Location }
