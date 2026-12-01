@echo off
cd /d "%~dp0"
if not exist "%~dp0NetMon.exe" (
  echo NetMon.exe was not found next to this file.
  pause
  exit /b
)
echo Making NetMon start automatically when you log in to Windows...
schtasks /create /tn "NetMon" /tr "\"%~dp0NetMon.exe\" --no-browser" /sc onlogon /rl limited /f
if errorlevel 1 (
  echo.
  echo Could not create the task. Right-click this file and choose "Run as administrator", then try again.
) else (
  echo.
  echo Done. NetMon will start by itself next time you log in. Open the dashboard with the NetMon icon.
)
echo.
pause
