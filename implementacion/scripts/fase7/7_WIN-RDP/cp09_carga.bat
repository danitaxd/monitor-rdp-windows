@echo off
rem CP-09: genera 50 eventos/s durante 10 min en la cola del colector, sin corte. Antes, en ANL-RDP: cp09_sondeo.bat.
rem Clic derecho > Ejecutar como administrador (la cola del colector esta en C:\rdp\colector).
net session >nul 2>&1
if errorlevel 1 (
    echo Hay que abrirlo como administrador: clic derecho sobre cp09_carga.bat ^> Ejecutar como administrador.
    pause
    exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0cp05_cp09_carga.ps1" -Prueba CP09 %*
