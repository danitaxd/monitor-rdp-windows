# Opción (a): RRAS de FW-RDP en inicio automático sin retraso, y medición del hueco de arranque.
# Se ejecuta en la laptop (anfitrión) como administrador, con las VM encendidas.
# Durante el arranque de FW-RDP, antes de que inicie RRAS, el reenvío entre VLAN pasa sin filtros.
$c = Get-Credential -UserName 'Administrador' -Message 'Cuenta de administrador de FW-RDP'
$antes = { $s = Get-Service RemoteAccess
           $d = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteAccess' -Name DelayedAutostart -ErrorAction SilentlyContinue).DelayedAutostart
           "RemoteAccess: estado {0}, inicio {1}, con retraso = {2}" -f $s.Status, $s.StartType, ([bool]$d) }

Write-Host "`n1) Antes del cambio" -ForegroundColor Cyan
Invoke-Command -VMName 'FW-RDP' -Credential $c -ScriptBlock $antes

Write-Host "`n2) Inicio automático sin retraso" -ForegroundColor Cyan
Invoke-Command -VMName 'FW-RDP' -Credential $c -ScriptBlock {
    sc.exe config RemoteAccess start= auto | Out-Null   # 'auto' sin 'delayed-auto'
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteAccess' -Name DelayedAutostart -Value 0 -Type DWord
}
Invoke-Command -VMName 'FW-RDP' -Credential $c -ScriptBlock $antes

Write-Host "`n3) Reinicio de FW-RDP y medición: cada segundo intento laptop -> WIN-RDP:3389 (debe estar bloqueado)" -ForegroundColor Cyan
function Test-Puerto { $t = New-Object Net.Sockets.TcpClient
    try { $t.ConnectAsync('10.20.20.10', 3389).Wait(800) -and $t.Connected } catch { $false } finally { $t.Dispose() } }
$inicio = Get-Date
Restart-VM -Name 'FW-RDP' -Force
$abiertos = @()
while (((Get-Date) - $inicio).TotalSeconds -lt 240) {
    if (Test-Puerto) { $abiertos += Get-Date; Write-Host ("  {0:HH:mm:ss}  ABIERTO (pasó sin filtro)" -f (Get-Date)) -ForegroundColor Yellow }
    Start-Sleep -Seconds 1
}
Write-Host "`n4) Resultado" -ForegroundColor Cyan
"Reinicio pedido a las {0:HH:mm:ss}" -f $inicio
Invoke-Command -VMName 'FW-RDP' -Credential $c -ScriptBlock {
    "Arranque de FW-RDP: {0:HH:mm:ss}" -f (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    $e = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7036; StartTime = (Get-Date).AddMinutes(-6) } |
         Where-Object Message -match 'Enrutamiento y acceso remoto.*ejecuci' | Select-Object -Last 1
    "RRAS en ejecución: {0:HH:mm:ss}" -f $e.TimeCreated
}
if ($abiertos) { "Hueco medido: {0} intentos pasaron, de {1:HH:mm:ss} a {2:HH:mm:ss}" -f $abiertos.Count, $abiertos[0], $abiertos[-1] }
else { "Ningún intento pasó durante los 4 minutos: no se observó hueco." }
Read-Host "`nToma la captura de toda la ventana y presiona Enter para cerrar"
