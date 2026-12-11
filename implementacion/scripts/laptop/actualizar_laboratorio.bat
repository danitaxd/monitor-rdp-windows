@echo off
rem Copia a ANL-RDP y WIN-RDP lo que cambio en Descargas\6_ANL-RDP y Descargas\4.3_WIN-RDP_colector.
rem Clic derecho > Ejecutar como administrador (PowerShell Direct lo exige). Pide la contrasena de cada VM; no la guarda.
net session >nul 2>&1
if errorlevel 1 (
    echo Hay que abrirlo como administrador: clic derecho sobre actualizar_laboratorio.bat ^> Ejecutar como administrador.
    pause
    exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0actualizar_laboratorio.ps1"
pause
