@echo off
rem BPA Report Tool launcher - double-click to start.
rem Runs the PowerShell script with a per-process execution policy bypass (no system settings are changed).
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File "%~dp0BPA-Report.ps1" %*
if errorlevel 1 (
  echo.
  echo The tool reported an error. Review the messages above.
  pause
)
endlocal
