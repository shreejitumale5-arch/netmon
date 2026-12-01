@echo off
echo Stopping NetMon...
taskkill /f /im NetMon.exe >nul 2>nul
echo Done. (You can also just close the black NetMon window.)
pause
