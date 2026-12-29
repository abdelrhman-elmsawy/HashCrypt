@echo off
setlocal
chcp 65001 >nul
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
cd /d "%~dp0"
title HashCrypt Dashboard Launcher

set "HASHCRYPT_URL=http://127.0.0.1:5000/"
set "HASHCRYPT_HEALTH=http://127.0.0.1:5000/healthz"

if not exist "%~dp0hashcrypt.exe" (
  echo [HashCrypt] hashcrypt.exe was not found.
  echo Extract the complete Windows ZIP archive and keep this BAT beside hashcrypt.exe.
  pause
  exit /b 1
)

echo.
echo  HASHCRYPT  -  LOCAL AUDIT DASHBOARD
echo  -----------------------------------
echo.

rem Reuse an existing HashCrypt server instead of starting a duplicate process.
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "try { $r=Invoke-RestMethod -UseBasicParsing -Uri '%HASHCRYPT_HEALTH%' -TimeoutSec 2; if ($r.status -eq 'ok') { exit 0 } } catch {}; exit 1"
if not errorlevel 1 (
  echo An existing HashCrypt dashboard is already running.
  start "" "%HASHCRYPT_URL%"
  exit /b 0
)

echo Starting the local dashboard on 127.0.0.1:5000 ...
echo A separate server window will remain open while you use HashCrypt.
echo.

start "HashCrypt Dashboard Server" cmd /k "hashcrypt.exe web --host 127.0.0.1 --port 5000"

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "$deadline=(Get-Date).AddSeconds(35); do { try { $r=Invoke-RestMethod -UseBasicParsing -Uri '%HASHCRYPT_HEALTH%' -TimeoutSec 2; if ($r.status -eq 'ok') { Start-Process '%HASHCRYPT_URL%'; exit 0 } } catch {} Start-Sleep -Milliseconds 500 } while ((Get-Date) -lt $deadline); exit 1"
if errorlevel 1 (
  echo.
  echo [HashCrypt] The dashboard did not become ready within 35 seconds.
  echo Check the separate HashCrypt Dashboard Server window for the error.
  echo If port 5000 is already used by another application, close it and retry.
  pause
  exit /b 1
)

echo Browser opened at %HASHCRYPT_URL%
echo You can close this launcher window. Keep the server window open.
timeout /t 3 >nul
exit /b 0
