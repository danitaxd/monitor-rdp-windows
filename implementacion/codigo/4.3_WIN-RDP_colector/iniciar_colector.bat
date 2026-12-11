@echo off
rem Paso 4.3: arranca el colector real de WIN-RDP (eventos de Windows y conexiones TCP 3389 hacia ANL-RDP por mTLS).
rem Clic derecho > Ejecutar como administrador (el registro Security y la captura de red lo exigen).
rem Si ya estaba en marcha, lo para y lo arranca de nuevo. No tiene contrasenas.
rem La primera vez empieza desde los eventos de ahora; los anteriores no se envian.
setlocal
net session >nul 2>&1
if errorlevel 1 (
    echo Hay que abrirlo como administrador: clic derecho sobre iniciar_colector.bat ^> Ejecutar como administrador.
    pause
    exit /b 1
)
call "%~dp0detener_colector.bat" silencio
start "Colector RDP" powershell.exe -NoProfile -ExecutionPolicy Bypass -NoExit -File "%~dp0colector.ps1" %*
echo Colector en marcha en la ventana "Colector RDP". Deja esa ventana abierta.
echo Para pararlo: clic derecho sobre detener_colector.bat ^> Ejecutar como administrador.
timeout /t 5
