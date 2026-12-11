# Deja el colector arrancando solo al encender WIN-RDP, aunque nadie inicie sesion.
# Se abre con crear_tarea_colector.bat (clic derecho > Ejecutar como administrador). Pide en una ventana la contrasena
# de tu usuario de Windows: la tarea corre con tu usuario porque el certificado del colector esta en tu almacen Personal.
# Windows la guarda en la tarea; no queda en este archivo. Para volver a lo de antes: Unregister-ScheduledTask 'Monitor RDP - colector'.
param([switch]$SinPausa)
$ErrorActionPreference = 'Stop'
try {
    $cred = Get-Credential -UserName "$env:USERDOMAIN\$env:USERNAME" -Message 'Tu contrasena de Windows: el colector corre con tu usuario aunque nadie haya iniciado sesion'
    if (-not $cred) { throw 'Se cancelo la ventana. No se creo la tarea.' }
    $alEncender = New-ScheduledTaskTrigger -AtStartup
    $alEncender.Delay = 'PT30S'
    $sinLimite = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask 'Monitor RDP - colector' -Force -User $cred.UserName -Password $cred.GetNetworkCredential().Password `
        -RunLevel Highest -Settings $sinLimite -Trigger $alEncender `
        -Action (New-ScheduledTaskAction cmd.exe "/c `"$PSScriptRoot\servicio_colector.bat`"") | Out-Null
    $cred = $null
    Write-Host 'Tarea creada: Monitor RDP - colector (al encender WIN-RDP).' -ForegroundColor Green

    Write-Host 'Cambiando el colector abierto a mano por la tarea...' -ForegroundColor Cyan
    cmd.exe /c "`"$PSScriptRoot\detener_colector.bat`" silencio" | Out-Null
    Start-ScheduledTask 'Monitor RDP - colector'
    Start-Sleep -Seconds 20
    Get-Content 'C:\rdp\colector\colector.log' -Tail 6 -ErrorAction SilentlyContinue | ForEach-Object { "   $_" }
    Write-Host ''
    Write-Host 'Listo. Deben verse las lineas del colector (TShark capturando y envios aceptados).' -ForegroundColor Green
    Write-Host 'Comprobacion final: reinicia WIN-RDP, no inicies sesion, entra por RDP desde CLI-RDP y mira Conexiones en el tablero.'
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
}
if (-not $SinPausa) { Read-Host 'Pulsa Enter para cerrar' | Out-Null }
