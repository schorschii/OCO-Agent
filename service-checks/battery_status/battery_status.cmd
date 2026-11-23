@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "pf=%ProgramFiles%"
if defined ProgramW6432 set "pf=%ProgramW6432%"
set "ps=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "ps=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
"%ps%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%pf%\battery_status.ps1" 2>nul
if errorlevel 1 echo 3 "Akkuzustand" - PowerShell-Check konnte nicht gestartet werden.
exit /b 0
