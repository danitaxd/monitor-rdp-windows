# Opción (b): quitar el reenvío de las interfaces de FW-RDP para que solo RRAS rutee (y filtre).
# Se ejecuta en la laptop (anfitrión) como administrador, con las VM encendidas. Reinicia FW-RDP.
# Si al terminar RRAS no rutea (la laptop no llega a ANL-RDP:443), vuelve a activar el reenvío solo.
$ErrorActionPreference = 'Stop'
trap { Write-Host "`nERROR: $_" -ForegroundColor Red; Write-Host "El script se detuvo. Si ya pasó el paso 2, el reenvío quedó en Disabled: avisa antes de seguir." -ForegroundColor Red; Read-Host "Presiona Enter para cerrar"; exit 1 }
$c = Get-Credential -UserName 'Administrador' -Message 'Cuenta de administrador de FW-RDP'
function Test-Puerto($ip, $puerto) { $t = New-Object Net.Sockets.TcpClient
    try { $t.ConnectAsync($ip, $puerto).Wait(800) -and $t.Connected } catch { $false } finally { $t.Dispose() } }
$verReenvio = { Get-NetIPInterface -AddressFamily IPv4 | Where-Object InterfaceAlias -like 'VLAN*' | Sort-Object InterfaceAlias |
                ForEach-Object { "  {0}: {1}" -f $_.InterfaceAlias, $_.Forwarding }
                "  IPEnableRouter (registro): " + (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters').IPEnableRouter }

Write-Host "`n1) Reenvío antes del cambio" -ForegroundColor Cyan
Invoke-Command -VMName 'FW-RDP' -Credential $c -ScriptBlock $verReenvio

Write-Host "`n2) Quitando el reenvío de las cuatro interfaces VLAN" -ForegroundColor Cyan
Invoke-Command -VMName 'FW-RDP' -Credential $c -ScriptBlock {
    foreach ($a in 'VLAN10', 'VLAN20', 'VLAN30', 'VLAN40') {
        Set-NetIPInterface -InterfaceAlias $a -AddressFamily IPv4 -Forwarding Disabled -PolicyStore PersistentStore
        Set-NetIPInterface -InterfaceAlias $a -AddressFamily IPv4 -Forwarding Disabled
    }
    "  Guardado (PersistentStore):"
    $g = @(Get-NetIPInterface -AddressFamily IPv4 -PolicyStore PersistentStore | Where-Object InterfaceAlias -like 'VLAN*')
    $g | ForEach-Object { "  {0}: {1}" -f $_.InterfaceAlias, $_.Forwarding }
    if ($g.Count -ne 4 -or ($g | Where-Object Forwarding -ne 'Disabled')) { throw "El reenvío no quedó guardado como Disabled en las cuatro VLAN; no se reinicia." }
}

Write-Host "`n3) Reinicio de FW-RDP y medición durante 4 minutos" -ForegroundColor Cyan
$inicio = Get-Date
try { Invoke-Command -VMName 'FW-RDP' -Credential $c -ScriptBlock { Restart-Computer -Force } } catch { }  # la sesión se corta al apagar
$abiertos = @(); $anl = @()
while (((Get-Date) - $inicio).TotalSeconds -lt 240) {
    if (Test-Puerto '10.20.20.10' 3389) { $abiertos += Get-Date; Write-Host ("  {0:HH:mm:ss}  ABIERTO hacia WIN-RDP:3389" -f (Get-Date)) -ForegroundColor Yellow }
    if (Test-Puerto '10.20.30.10' 443) { if (-not $anl) { Write-Host ("  {0:HH:mm:ss}  ANL-RDP:443 responde" -f (Get-Date)) -ForegroundColor Green }; $anl += Get-Date }
    Start-Sleep -Seconds 1
}

Write-Host "`n4) Resultado" -ForegroundColor Cyan
$arranque, $rras = Invoke-Command -VMName 'FW-RDP' -Credential $c -ScriptBlock { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime; [string](Get-Service RemoteAccess).Status }
"Arranque de FW-RDP: {0:HH:mm:ss}   RRAS: {1}" -f $arranque, $rras
if ($arranque -lt $inicio) { throw "FW-RDP no se reinició (arranque anterior a la prueba); la medición no vale." }
$anlOk = $anl | Where-Object { $_ -ge $arranque } | Select-Object -First 1   # solo cuenta lo que rutea el arranque nuevo
if ($anlOk) { "ANL-RDP:443 respondió después del arranque desde las {0:HH:mm:ss}" -f $anlOk }
Invoke-Command -VMName 'FW-RDP' -Credential $c -ScriptBlock $verReenvio
if ($abiertos) { "WIN-RDP:3389 quedó abierto {0} veces, de {1:HH:mm:ss} a {2:HH:mm:ss}" -f $abiertos.Count, $abiertos[0], $abiertos[-1] }
else { "WIN-RDP:3389 nunca quedó abierto durante el arranque." }

if (-not $anlOk) {
    Write-Host "`nANL-RDP:443 nunca respondió: RRAS no rutea sin el reenvío. Volviendo a activarlo..." -ForegroundColor Red
    Invoke-Command -VMName 'FW-RDP' -Credential $c -ScriptBlock {
        foreach ($a in 'VLAN10', 'VLAN20', 'VLAN30', 'VLAN40') {
            Set-NetIPInterface -InterfaceAlias $a -AddressFamily IPv4 -Forwarding Enabled -PolicyStore PersistentStore
            Set-NetIPInterface -InterfaceAlias $a -AddressFamily IPv4 -Forwarding Enabled
        }
    }
    "ANL-RDP:443 ahora: " + (Test-Puerto '10.20.30.10' 443) + "   WIN-RDP:3389 ahora: " + (Test-Puerto '10.20.20.10' 3389) + "  (deben ser True y False)"
    "Se dejó como estaba: la opción (b) no sirve; el hueco de arranque queda como limitación."
} elseif ($abiertos) {
    Write-Host "`nLa opción (b) NO cierra el hueco: el arranque siguió dejando pasar el 3389." -ForegroundColor Red
} else {
    Write-Host "`nOpción (b) funciona: RRAS rutea y el 3389 nunca quedó abierto durante el arranque." -ForegroundColor Green
}
Read-Host "`nToma la captura de toda la ventana y presiona Enter para cerrar"
