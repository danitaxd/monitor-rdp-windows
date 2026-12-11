@echo off
rem CP-05: corta HTTPS hacia ANL-RDP 10 min mientras genera 50 eventos/s en la cola del colector, y lo restablece.
rem Clic derecho > Ejecutar como administrador (el corte es una regla del Firewall). El colector tiene que estar en marcha.
net session >nul 2>&1
if errorlevel 1 (
    echo Hay que abrirlo como administrador: clic derecho sobre cp05_corte_y_carga.bat ^> Ejecutar como administrador.
    pause
    exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0cp05_cp09_carga.ps1" -Prueba CP05 %*
