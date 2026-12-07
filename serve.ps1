[CmdletBinding()]
param(
    [ValidateSet("python", "rust", "both")]
    [string]$Backend = "python"
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$PythonCommand = Join-Path $Root ".venv\Scripts\hashcrypt.exe"
$RustCommand = Join-Path $Root "rust\target\release\hashcrypt-rs.exe"

if ($Backend -in @("python", "both") -and -not (Test-Path $PythonCommand)) {
    throw "Python app missing. Run: .\setup.ps1 -Backend python"
}
if ($Backend -in @("rust", "both") -and -not (Test-Path $RustCommand)) {
    throw "Rust app missing. Run: .\setup.ps1 -Backend rust"
}
if ($Backend -eq "python") {
    & $PythonCommand web --host 127.0.0.1 --port 5000
    exit $LASTEXITCODE
}
if ($Backend -eq "rust") {
    & $RustCommand serve --bind 127.0.0.1:5001
    exit $LASTEXITCODE
}

$PythonProcess = Start-Process -FilePath $PythonCommand -ArgumentList @("web", "--host", "127.0.0.1", "--port", "5000") -PassThru -NoNewWindow
try {
    Write-Host "Python dashboard: http://127.0.0.1:5000"
    Write-Host "Rust API:         http://127.0.0.1:5001"
    & $RustCommand serve --bind 127.0.0.1:5001
    if ($LASTEXITCODE -ne 0) { throw "Rust API exited with code $LASTEXITCODE" }
}
finally {
    if ($PythonProcess -and -not $PythonProcess.HasExited) {
        Stop-Process -Id $PythonProcess.Id -Force -ErrorAction SilentlyContinue
    }
}
