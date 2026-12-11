@echo off
rem CP-09: sondea el Resumen del tablero cada 5 s durante 10 min. Doble clic en la consola de ANL-RDP, con la ingesta en marcha.
rem Usa la aplicacion copiada en C:\rdp\app y su pgpass.conf (no tiene contrasenas).
setlocal
if not defined APP_DIR set "APP_DIR=C:\rdp\app"
if not defined PYTHON set "PYTHON=C:\Program Files\Python312\python.exe"
set "PGPASSFILE=%APP_DIR%\pgpass.conf"
set "PYTHONPATH=%APP_DIR%"
cd /d "%APP_DIR%"
"%PYTHON%" "%~dp0cp09_sondeo.py"
pause
