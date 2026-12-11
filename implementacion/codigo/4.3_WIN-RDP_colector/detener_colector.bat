@echo off
rem Paso 4.3: para el colector y su captura de TShark (clic derecho > Ejecutar como administrador).
rem Lo que este en la cola (C:\rdp\colector\cola) no se pierde: se envia al volver a arrancar.
setlocal
rem si corre como tarea programada, primero se para la tarea para que no lo vuelva a arrancar
schtasks /End /TN "Monitor RDP - colector" >nul 2>&1
set "PIDFILE=C:\rdp\colector\colector.pid"
if not exist "%PIDFILE%" (
    if not "%1"=="silencio" echo El colector no estaba en marcha.
    goto fin
)
set /p PIDCOL=<"%PIDFILE%"
rem solo si ese numero sigue siendo el PowerShell del colector (tras reiniciar, Windows puede dar ese PID a otro)
powershell.exe -NoProfile -Command "$p = Get-CimInstance Win32_Process -Filter 'ProcessId=%PIDCOL%'; if ($p -and $p.CommandLine -like '*colector.ps1*') { taskkill /PID %PIDCOL% /T /F | Out-Null; 'Colector detenido.' } elseif ('%1' -ne 'silencio') { 'El colector no estaba en marcha.' }"
del "%PIDFILE%" >nul 2>&1
:fin
if not "%1"=="silencio" pause
