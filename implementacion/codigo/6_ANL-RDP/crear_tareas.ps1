# Deja la ingesta (nginx y la aplicacion) arrancando sola al encender ANL-RDP y programa el respaldo diario de las 2:00.
# Se abre con crear_tareas.bat (clic derecho > Ejecutar como administrador). Pide en ventanas:
#  - la contrasena de rdp_owner, solo la primera vez (queda en C:\rdp\respaldo\pgpass.conf, como la de rdp_app);
#  - la de tu usuario de Windows: Windows la guarda en la tarea para correrla aunque nadie haya iniciado sesion.
# Ninguna contrasena queda en este archivo. Para volver a lo de antes: Unregister-ScheduledTask 'Monitor RDP - *'.
param(
    [string]$App = 'C:\rdp\app',
    [string]$ClaveRespaldo = 'C:\rdp\respaldo\pgpass.conf',
    [string]$ConfigurarClave = "$PSScriptRoot\configurar_clave_app.ps1",
    [switch]$SinPausa
)
$ErrorActionPreference = 'Stop'
try {
    if (-not (Test-Path "$App\main.py")) { throw "No esta la aplicacion en ${App}: ejecuta primero iniciar_ingesta.bat una vez." }
    Copy-Item "$PSScriptRoot\servicio_ingesta.bat", "$PSScriptRoot\respaldo_diario.ps1" $App -Force

    if (-not (Test-Path $ClaveRespaldo)) {
        Write-Host '1. Contrasena de rdp_owner para el respaldo diario' -ForegroundColor Cyan
        & $ConfigurarClave -Destino $ClaveRespaldo -Usuario rdp_owner -SinPausa
        if (-not (Test-Path $ClaveRespaldo)) { throw 'No se guardo la contrasena de rdp_owner. No se creo ninguna tarea.' }
    }

    Write-Host '2. Contrasena de tu usuario de Windows' -ForegroundColor Cyan
    $cred = Get-Credential -UserName "$env:USERDOMAIN\$env:USERNAME" -Message 'Tu contrasena de Windows: las tareas corren con tu usuario aunque nadie haya iniciado sesion'
    if (-not $cred) { throw 'Se cancelo la ventana. No se creo ninguna tarea.' }
    $usuario = $cred.UserName
    $clave = $cred.GetNetworkCredential().Password

    $alEncender = New-ScheduledTaskTrigger -AtStartup
    $alEncender.Delay = 'PT30S'   # que PostgreSQL arranque antes que la aplicacion
    $sinLimite = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask 'Monitor RDP - ingesta' -Force -User $usuario -Password $clave -RunLevel Highest -Settings $sinLimite `
        -Trigger $alEncender -Action (New-ScheduledTaskAction cmd.exe "/c `"$App\servicio_ingesta.bat`"") | Out-Null
    # StartWhenAvailable: si ANL-RDP estaba apagada a las 2:00, el respaldo se hace al encenderla
    $unaHora = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 1) -StartWhenAvailable -AllowStartIfOnBatteries
    Register-ScheduledTask 'Monitor RDP - respaldo' -Force -User $usuario -Password $clave -RunLevel Highest -Settings $unaHora `
        -Trigger (New-ScheduledTaskTrigger -Daily -At '02:00') `
        -Action (New-ScheduledTaskAction powershell.exe "-NoProfile -ExecutionPolicy Bypass -File `"$App\respaldo_diario.ps1`"") | Out-Null
    $clave = $null; $cred = $null
    Write-Host '   Tareas creadas: Monitor RDP - ingesta (al encender) y Monitor RDP - respaldo (todos los dias a las 2:00).' -ForegroundColor Green

    Write-Host '3. Cambiando la ingesta abierta a mano por la tarea' -ForegroundColor Cyan
    cmd.exe /c "`"$PSScriptRoot\detener_ingesta.bat`" silencio" | Out-Null
    Start-ScheduledTask 'Monitor RDP - ingesta'
    Start-Sleep -Seconds 10
    netstat -ano | Select-String 'LISTENING' | Select-String ':443 |:8000 ' | ForEach-Object { "   $_" }

    Write-Host '4. Probando el respaldo ahora' -ForegroundColor Cyan
    Start-ScheduledTask 'Monitor RDP - respaldo'
    Start-Sleep -Seconds 15
    Get-Content 'C:\rdp\logs\respaldo.log' -Tail 2 -ErrorAction SilentlyContinue | ForEach-Object { "   $_" }
    Write-Host ''
    Write-Host 'Listo. Debe verse 127.0.0.1:8000, el 443 y una linea "ok" del respaldo.' -ForegroundColor Green
    Write-Host 'Comprobacion final: reinicia ANL-RDP, no inicies sesion y abre el tablero desde la laptop.'
    Write-Host 'Lo que antes salia en la ventana FastAPI ahora esta en C:\rdp\logs\ingesta.log.'
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
}
if (-not $SinPausa) { Read-Host 'Pulsa Enter para cerrar' | Out-Null }
