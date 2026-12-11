@echo off
rem Paso 6.1: usuarios del tablero (crear, revocar, segundo factor nuevo). Doble clic en la consola de ANL-RDP.
rem Usa la aplicacion ya copiada en C:\rdp\app (la copia iniciar_ingesta.bat). No tiene contrasenas.
setlocal
if not defined APP_DIR set "APP_DIR=C:\rdp\app"
if not defined PYTHON set "PYTHON=C:\Program Files\Python312\python.exe"
set "PGPASSFILE=%APP_DIR%\pgpass.conf"
chcp 65001 >nul
set "PYTHONIOENCODING=utf-8"
if not exist "%APP_DIR%\crear_usuario.py" (
    echo No existe %APP_DIR%\crear_usuario.py: ejecuta primero iniciar_ingesta.bat
    pause
    exit /b 1
)
cd /d "%APP_DIR%"
"%PYTHON%" crear_usuario.py
pause
