[CmdletBinding()]
param()
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host "This removes only local build artifacts: .venv, rust\target, build, dist, and hashcrypt.egg-info."
Write-Host "It does NOT remove databases, uploaded inputs, checkpoints, or other HashCrypt user data."
$Confirm = Read-Host "Type REMOVE BUILD ARTIFACTS to continue"
if ($Confirm -cne "REMOVE BUILD ARTIFACTS") { Write-Host "Cancelled."; exit 0 }
$Targets = @(
    (Join-Path $Root ".venv"),
    (Join-Path $Root "rust\target"),
    (Join-Path $Root "build"),
    (Join-Path $Root "dist"),
    (Join-Path $Root "hashcrypt.egg-info")
)
foreach ($Target in $Targets) {
    if (Test-Path -LiteralPath $Target) { Remove-Item -LiteralPath $Target -Recurse -Force }
}
Write-Host "Local build artifacts removed. User data was left untouched."
