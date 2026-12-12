# Evidencia 2.4: registro de una conexión bloqueada por FW-RDP.
# Se ejecuta en la laptop (anfitrión), como administrador. Usa PowerShell Direct; no necesita red hacia FW-RDP.
# RRAS no registra lo que descarta (F-06), así que se usa el monitor de paquetes de Windows (pktmon) de FW-RDP,
# que anota los paquetes descartados. Si no aparece nada, la evidencia 2.4 queda como pendiente.
$ErrorActionPreference = 'Stop'
$c = Get-Credential -UserName 'Administrador' -Message 'Cuenta de administrador de FW-RDP'

Write-Host "`n1) Encendiendo el registro de paquetes descartados en FW-RDP..." -ForegroundColor Cyan
Invoke-Command -VMName 'FW-RDP' -Credential $c -ScriptBlock {
    pktmon stop 2>$null | Out-Null
    pktmon filter remove | Out-Null
    pktmon filter add Bloqueo_2_4 -i 10.20.40.10 -t TCP -p 3389 | Out-Null
    pktmon start --capture --type drop --file-name C:\pktmon_bloqueo_2_4.etl | Out-Null
}

Write-Host "`n2) Intento bloqueado: laptop (10.20.40.10) hacia WIN-RDP (10.20.20.10) puerto 3389" -ForegroundColor Cyan
Get-Date -Format 'dd/MM/yyyy HH:mm:ss'
Test-NetConnection 10.20.20.10 -Port 3389 -WarningAction SilentlyContinue |
    Format-List ComputerName, RemotePort, SourceAddress, TcpTestSucceeded

Write-Host "`n3) Lo que FW-RDP registró como descartado:" -ForegroundColor Cyan
$lineas = Invoke-Command -VMName 'FW-RDP' -Credential $c -ScriptBlock {
    pktmon stop | Out-Null
    pktmon format C:\pktmon_bloqueo_2_4.etl -o C:\pktmon_bloqueo_2_4.txt | Out-Null
    pktmon filter remove | Out-Null
    Get-Content C:\pktmon_bloqueo_2_4.txt | Where-Object { $_ -match '10\.20\.40\.10' -or $_ -match 'Drop' } | Select-Object -First 15
}
if ($lineas) {
    $lineas
    Write-Host "`nListo: toma la captura de esta ventana (E2.4_registro_firewall_bloqueo_<fecha>.png)." -ForegroundColor Green
    Write-Host "El archivo completo quedó en FW-RDP: C:\pktmon_bloqueo_2_4.txt" -ForegroundColor Green
} else {
    Write-Host "FW-RDP no anotó el descarte. La 2.4 queda pendiente como limitación conocida (F-06)." -ForegroundColor Yellow
    Write-Host "Toma igual la captura: muestra TcpTestSucceeded = False." -ForegroundColor Yellow
}
Read-Host "`nPresiona Enter para cerrar"
