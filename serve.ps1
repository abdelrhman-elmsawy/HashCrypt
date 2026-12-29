[CmdletBinding()]
param(
    [ValidateSet("python", "rust", "both")]
    [string]$Backend = "python"
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvPython = Join-Path $Root ".venv\Scripts\python.exe"
$PythonCommand = Join-Path $Root ".venv\Scripts\hashcrypt.exe"
$RustCommand = Join-Path $Root "rust\target\release\hashcrypt-rs.exe"

if ($Backend -in @("python", "both") -and -not (Test-Path -LiteralPath $PythonCommand)) {
    throw "Python app missing. Run: .\setup.ps1 -Backend python"
}
if ($Backend -in @("rust", "both") -and -not (Test-Path -LiteralPath $RustCommand)) {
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

$PythonExe = if (Test-Path -LiteralPath $VenvPython) { $VenvPython } else { $PythonCommand }
$PythonArgs = if (Test-Path -LiteralPath $VenvPython) {
    @("-m", "hashcrypt", "web", "--host", "127.0.0.1", "--port", "5000")
} else {
    @("web", "--host", "127.0.0.1", "--port", "5000")
}
$PythonProcess = Start-Process -FilePath $PythonExe -ArgumentList $PythonArgs -PassThru -NoNewWindow
try {
    Write-Host "Python dashboard: http://127.0.0.1:5000"
    Write-Host "Rust API:         http://127.0.0.1:5001"
    & $RustCommand serve --bind 127.0.0.1:5001
    if ($LASTEXITCODE -ne 0) { throw "Rust API exited with code $LASTEXITCODE" }
}
finally {
    if ($PythonProcess -and -not $PythonProcess.HasExited) {
        & taskkill.exe /PID $PythonProcess.Id /T /F 2>$null | Out-Null
        Stop-Process -Id $PythonProcess.Id -Force -ErrorAction SilentlyContinue
    }
}
