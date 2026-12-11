@echo off
rem Lo arranca la tarea "Monitor RDP - ingesta" al encender ANL-RDP (la crea crear_tareas.bat).
rem No abre ventanas: lo que antes salia en "FastAPI ingesta" queda en C:\rdp\logs\ingesta.log.
rem Si la aplicacion se cae, la arranca de nuevo a los 10 s.
setlocal
set "PGPASSFILE=C:\rdp\app\pgpass.conf"
set "PYTHONIOENCODING=utf-8"
if not exist C:\rdp\logs mkdir C:\rdp\logs
start "" /D C:\nginx C:\nginx\nginx.exe
cd /d C:\rdp\app
:bucle
echo %date% %time% arranca la aplicacion>> C:\rdp\logs\ingesta.log
"C:\Program Files\Python312\python.exe" -m uvicorn main:app --host 127.0.0.1 --port 8000 --no-use-colors >> C:\rdp\logs\ingesta.log 2>&1
rem shortcut: el log crece sin limite; si pasa de unos cientos de MB, borrarlo con la tarea detenida
rem ping y no timeout: timeout falla sin consola
ping -n 11 127.0.0.1 >nul
goto bucle
