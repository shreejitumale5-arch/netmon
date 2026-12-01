@echo off
echo Removing NetMon from automatic start...
schtasks /delete /tn "NetMon" /f
echo.
pause
