@echo off
setlocal EnableExtensions DisableDelayedExpansion

rem  HPAY Fast Pay Hub - Windows launcher.
rem
rem  SECRETS ARE NEVER WRITTEN DOWN HERE, and never printed. The Hub reads its
rem  address and keys from the environment, so this file only checks that they
rem  are present and says which one is missing by NAME. Putting a key in a .bat
rem  puts it in a file, in your shell history, and in every backup of both.

cd /d "%~dp0" || exit /b 1
set "ERRORLEVEL="
set "HUB_DIR=%~dp0"
set "HUB_EXE=%HUB_DIR%fast-pay-hub.exe"

if not exist "%HUB_EXE%" (
  echo.
  echo   fast-pay-hub.exe is not beside this file.
  echo   Keep START-HUB.bat and fast-pay-hub.exe in the same folder.
  echo.
  exit /b 1
)

set "MISSING="
if not defined HACASH_HUB_ADDRESS set "MISSING=%MISSING% HACASH_HUB_ADDRESS"
if not defined HACASH_HUB_SECRET_HEX set "MISSING=%MISSING% HACASH_HUB_SECRET_HEX"
if not defined HACASH_HUB_STATE_KEY_HEX set "MISSING=%MISSING% HACASH_HUB_STATE_KEY_HEX"
if not defined HACASH_HUB_JOURNAL_KEY_HEX set "MISSING=%MISSING% HACASH_HUB_JOURNAL_KEY_HEX"

if not defined HACASH_HUB_DEPLOYMENT_PROFILE set "MISSING=%MISSING% HACASH_HUB_DEPLOYMENT_PROFILE"
if not defined HACASH_HUB_MAINNET_ALLOWED_USERS set "MISSING=%MISSING% HACASH_HUB_MAINNET_ALLOWED_USERS"
if not defined HACASH_HUB_MAINNET_MAX_PAYMENT_HAC_ZHU set "MISSING=%MISSING% HACASH_HUB_MAINNET_MAX_PAYMENT_HAC_ZHU"
if not defined HACASH_HUB_MAINNET_MAX_CHANNEL_FUNDING_HAC_ZHU set "MISSING=%MISSING% HACASH_HUB_MAINNET_MAX_CHANNEL_FUNDING_HAC_ZHU"
if not defined HACASH_HUB_MAINNET_MAX_AGGREGATE_TVL_HAC_ZHU set "MISSING=%MISSING% HACASH_HUB_MAINNET_MAX_AGGREGATE_TVL_HAC_ZHU"

if not "%MISSING%"=="" (
  echo   The Hub will not start. Missing:%MISSING%
  echo   See README.md for the bounded pilot settings. Never paste secrets into a script.
  exit /b 1
)

"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -File "%HUB_DIR%preflight.ps1" -Mode CheckHub
if not "%ERRORLEVEL%"=="0" exit /b 1

echo Starting HPAY Fast Pay Hub on 127.0.0.1:8790. Keep this port private.
echo Check /v1/readiness/mainnet before accepting traffic.
"%HUB_EXE%" ^
  --listen 127.0.0.1:8790 ^
  --node-url http://127.0.0.1:8080 ^
  --deployment-profile mainnet-bounded-pilot ^
  --hub-fee-mei 0 ^
  --state-file "%HUB_DIR%hub-state.sealed.json"

set "RESULT=%ERRORLEVEL%"
endlocal & exit /b %RESULT%
