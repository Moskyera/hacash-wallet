@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0" || exit /b 1
set "HACASH_DATA_DIR="
set "HACASH_DB_SYNC=1"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -File "%~dp0preflight.ps1" -Mode StartNode
exit /b %ERRORLEVEL%
