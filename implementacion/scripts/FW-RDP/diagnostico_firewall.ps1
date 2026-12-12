# Diagnóstico de FW-RDP: solo lee, no cambia nada. Se ejecuta en la laptop (anfitrión) como administrador.
$c = Get-Credential -UserName 'Administrador' -Message 'Cuenta de administrador de FW-RDP'
Write-Host "`n== FW-RDP ==" -ForegroundColor Cyan
Invoke-Command -VMName 'FW-RDP' -Credential $c -ScriptBlock {
    "Último arranque: " + (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    Get-Service RemoteAccess | Format-List Name, Status, StartType
    "Reenvío por interfaz (Forwarding):"
    Get-NetIPInterface -AddressFamily IPv4 | Where-Object InterfaceAlias -like 'VLAN*' | Format-Table InterfaceAlias, Forwarding -AutoSize | Out-String
    "Eventos de RemoteAccess de los últimos 3 días:"
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'RemoteAccess', 'Service Control Manager'; StartTime = (Get-Date).AddDays(-3) } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match 'Enrutamiento|Routing|RemoteAccess' } | Select-Object -First 10 TimeCreated, Id, Message | Format-List | Out-String
}
Write-Host "`n== Pruebas desde la laptop (10.20.40.10) ==" -ForegroundColor Cyan
foreach ($d in @(@('10.20.20.10', 3389, 'debe ser False'), @('10.20.30.10', 443, 'debe ser True'), @('10.20.10.10', 3389, 'debe ser False'))) {
    $r = Test-NetConnection $d[0] -Port $d[1] -WarningAction SilentlyContinue
    "{0}:{1}  TcpTestSucceeded = {2}   ({3})" -f $d[0], $d[1], $r.TcpTestSucceeded, $d[2]
}
Read-Host "`nToma la captura de toda la ventana y presiona Enter para cerrar"
