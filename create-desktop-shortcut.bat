@echo off
cd /d "%~dp0"
echo Creating the NetMon icon on your Desktop...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop')+'\NetMon.lnk'); $s.TargetPath='%~dp0NetMon.exe'; $s.WorkingDirectory='%~dp0'; $s.IconLocation='%~dp0NetMon.exe'; $s.WindowStyle=7; $s.Description='Network Monitor'; $s.Save()"
if errorlevel 1 (
  echo.
  echo Could not create the shortcut. Right-click NetMon.exe, choose Send to, then Desktop ^(create shortcut^).
) else (
  echo.
  echo Done. Double-click "NetMon" on your Desktop. If NetMon is already running it just opens the dashboard.
)
echo.
pause
