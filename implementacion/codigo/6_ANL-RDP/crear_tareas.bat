@echo off
rem Deja la ingesta arrancando sola al encender ANL-RDP y el respaldo diario de las 2:00.
rem Clic derecho > Ejecutar como administrador.
net session >nul 2>&1
if errorlevel 1 (
    echo Hay que abrirlo como administrador: clic derecho sobre crear_tareas.bat ^> Ejecutar como administrador.
    pause
    exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0crear_tareas.ps1"
