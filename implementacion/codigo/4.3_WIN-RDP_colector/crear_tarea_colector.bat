@echo off
rem Deja el colector arrancando solo al encender WIN-RDP. Clic derecho > Ejecutar como administrador.
net session >nul 2>&1
if errorlevel 1 (
    echo Hay que abrirlo como administrador: clic derecho sobre crear_tarea_colector.bat ^> Ejecutar como administrador.
    pause
    exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0crear_tarea_colector.ps1"
