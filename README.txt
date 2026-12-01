NETMON - Network Monitor for any company
========================================

NO PYTHON NEEDED. Everything is inside NetMon.exe.

FIRST TIME
1. Put NetMon.exe in a folder, e.g. C:\NetMon, and double-click it. A black window opens (leave it
   open - it is the monitor) and the setup screen appears in an app window.
   If Windows says "Windows protected your PC": More info > Run anyway.
2. Setup takes one minute:
     Step 1  Your company name
     Step 2  Your company logo (optional; you can change it later)
     Step 3  Create the administrator User ID and password
   Then you land on the dashboard. There is no built-in password - write yours down.
   (Setup is only possible on the PC that runs NetMon, so nobody else on the network can take over
   an empty install.)
3. On the dashboard add your things: "+ Add device", "+ Add website". Click a firewall >
   "Set up SNMP" for bandwidth / SD-WAN / CPU / memory.

NEXT TIMES
Double-click NetMon.exe (or the Desktop icon). If it is already running it just opens the dashboard.
Closing the black window stops monitoring. Use autostart-on.bat to start it when Windows starts.

ACCOUNTS AND ACCESS  (user menu, top right > "Users & company")
  Admin         does everything: add / edit / delete devices and websites, alarms, SNMP, accounts,
                company name and logo.
  Monitor only  can see everything (dashboard, map, history, alarms) but cannot change anything.
An admin can add accounts, promote or demote them, reset a password, or delete an account.
There is always at least one admin, and you cannot change or delete your own account there.
Anyone can change their own password from the user menu. Changing a role or password signs that
person out so the new access applies at once.

OTHER PCs
Open  http://<IP of the NetMon PC>:8080  in a browser (allow NetMon through Windows Firewall on
Private networks). Sign in with your own account. Passwords travel unencrypted on plain http - use
it only inside your own network / VPN. To make it open only on this PC, set "bind": "127.0.0.1" under
"dashboard" in config.json.

WHERE ARE MY FILES?
All settings and history live in the folder "NetMon-data" next to NetMon.exe (or in
%LOCALAPPDATA%\NetMon if that folder is not writable):
  users.json (password hashes + roles), config.json, settings.json, devices.json, websites.json,
  snmp.json (SNMP community strings - keep private), logo.png, netmon.db (history), netmon.log.
To move NetMon to another PC, copy NetMon.exe and that folder.
Forgot the only admin password? Close NetMon, delete users.json from NetMon-data, start again:
the setup screen returns for a new admin (devices and history are kept).

SNMP - BANDWIDTH, SD-WAN, CPU, MEMORY (FortiGate and any SNMP device)
On the FortiGate: System > SNMP: switch the SNMP agent ON, create an SNMP v2c community (a long random
word) and add the IP of the NetMon PC under Hosts. Network > Interfaces: tick SNMP under Administrative
Access on the inside / LAN / VPN interface NetMon reaches. Do NOT open SNMP on the public (WAN) side.
In NetMon: click the firewall > "Set up SNMP", enter the community and the firewall's INSIDE IP,
press "Find interfaces & SD-WAN", tick what you want, "Add selected monitors".

DASHBOARD TIPS
  Office tiles on the Overview show how many devices are fine (e.g. 3/5); click a tile to see which
  area has a problem. "Full screen" (or key F) is TV mode for a wall display: http://localhost:8080/?tv=1
  "Share" on an office gives a ready status message + picture with date and time.
  Map view: http://localhost:8080/map

FILES IN THIS FOLDER
  NetMon.exe                       the program
  stop.bat                         stop NetMon
  create-desktop-shortcut.bat      Desktop icon
  autostart-on.bat / -off.bat      start NetMon automatically when you log in
  config.example.json              a full example of config.json (optional - setup does not need it)
  (source kit: netmon.py, auth.py, snmp_lib.py, *.html, build-exe.bat, BUILD-EXE.txt, run-from-python.bat)
