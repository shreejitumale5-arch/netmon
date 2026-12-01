@echo off
title NetMon
cd /d "%~dp0"

if not exist netmon.py (
  echo.
  echo netmon.py was not found in this folder: %cd%
  echo Put all NetMon files together in one folder, then run start.bat again.
  echo.
  pause
  exit /b
)

set PY=python
where python >nul 2>nul
if errorlevel 1 set PY=py
where %PY% >nul 2>nul
if errorlevel 1 (
  echo.
  echo Python is not installed, or "Add Python to PATH" was not ticked.
  echo Install Python from python.org and tick "Add Python to PATH".
  echo.
  pause
  exit /b
)

echo Starting NetMon... the dashboard opens in your browser in a few seconds.
echo Keep this window open. Closing it stops monitoring.
if /i not "%~1"=="/quiet" start "" cmd /c "timeout /t 4 >nul & start http://localhost:8080"

:run
%PY% netmon.py
if errorlevel 2 (
  echo.
  echo NetMon could not start. Read the message above, fix it, then run start.bat again.
  echo.
  pause
  exit /b
)
echo.
echo NetMon stopped. Restarting in 10 seconds. Close this window to stop for good.
timeout /t 10
goto run
