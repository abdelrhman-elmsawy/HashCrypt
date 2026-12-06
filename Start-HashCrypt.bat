@echo off
setlocal
cd /d "%~dp0"
title HashCrypt Dashboard Launcher

if not exist "%~dp0hashcrypt.exe" (
  echo [HashCrypt] hashcrypt.exe was not found.
  echo Extract the complete Windows ZIP archive and keep this BAT beside hashcrypt.exe.
  pause
  exit /b 1
)

set "HASHCRYPT_URL=http://127.0.0.1:5000/"
echo.
echo  HASHCRYPT  -  LOCAL AUDIT DASHBOARD
echo  -----------------------------------
echo.
echo Starting the local dashboard on 127.0.0.1:5000 ...
echo Keep the server window open while you use HashCrypt.
echo.

start "HashCrypt Dashboard Server" cmd /k ""%~dp0hashcrypt.exe" web --host 127.0.0.1 --port 5000"

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "$deadline=(Get-Date).AddSeconds(35); do { try { $r=Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:5000/healthz' -TimeoutSec 2; if ($r.StatusCode -eq 200) { Start-Process $env:HASHCRYPT_URL; exit 0 } } catch {} Start-Sleep -Milliseconds 500 } while ((Get-Date) -lt $deadline); exit 1"
if errorlevel 1 (
  echo.
  echo [HashCrypt] The dashboard did not become ready.
  echo Check the separate HashCrypt Dashboard Server window for the error.
  pause
  exit /b 1
)

echo Browser opened at %HASHCRYPT_URL%
echo You can close this launcher window. Keep the server window open.
timeout /t 3 >nul
exit /b 0
