@echo off
rem Lo arranca la tarea "Monitor RDP - colector" al encender WIN-RDP (la crea crear_tarea_colector.bat).
rem No abre ventanas: lo que antes salia en "Colector RDP" queda en C:\rdp\colector\colector.log.
rem Si el colector se cae, lo arranca de nuevo a los 30 s. Lo que este en la cola no se pierde.
if not exist C:\rdp\colector mkdir C:\rdp\colector
:bucle
echo %date% %time% arranca el colector>> C:\rdp\colector\colector.log
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0colector.ps1" >> C:\rdp\colector\colector.log 2>&1
rem shortcut: el log crece sin limite; si pasa de unos cientos de MB, borrarlo con la tarea detenida
rem ping y no timeout: timeout falla sin consola
ping -n 31 127.0.0.1 >nul
goto bucle
