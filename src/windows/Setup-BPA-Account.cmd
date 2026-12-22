@echo off
rem BPA Report Tool - one-time service account setup. Double-click to start.
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File "%~dp0Setup-BPA-Account.ps1" %*
if errorlevel 1 (
  echo.
  echo Setup reported an error. Review the messages above.
  pause
)
endlocal
