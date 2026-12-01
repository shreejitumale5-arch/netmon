@echo off
rem Builds NetMon.exe. Needs Python ONLY on the PC that builds it - the finished NetMon.exe needs nothing.
rem (No Python? Use the GitHub route in BUILD-EXE.txt instead.)
setlocal
cd /d "%~dp0"
set PY=python
where python >nul 2>nul
if errorlevel 1 set PY=py
%PY% -m pip install --upgrade pyinstaller
if errorlevel 1 goto fail
%PY% -m PyInstaller --noconfirm --clean --onefile --name NetMon --icon NetMon.ico ^
  --add-data "dashboard.html;." --add-data "dashboard-map.html;." --add-data "login.html;." ^
  --add-data "welcome.html;." --add-data "logo.png;." --add-data "favicon.png;." ^
  netmon.py
if errorlevel 1 goto fail
if not exist release mkdir release
copy /y dist\NetMon.exe release\NetMon.exe >nul
copy /y stop.bat release\ >nul
copy /y autostart-on.bat release\ >nul
copy /y autostart-off.bat release\ >nul
copy /y create-desktop-shortcut.bat release\ >nul
copy /y README.txt release\ >nul
copy /y config.example.json release\ >nul
echo.
echo Done: release\NetMon.exe  (copy the whole "release" folder to any Windows PC)
pause
exit /b 0
:fail
echo.
echo Build failed - read the message above.
pause
exit /b 1
