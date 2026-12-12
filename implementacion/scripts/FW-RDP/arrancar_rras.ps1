# Arranca RRAS en FW-RDP si está detenido y comprueba que vuelva a filtrar. Laptop, como administrador.
$c = Get-Credential -UserName 'Administrador' -Message 'Cuenta de administrador de FW-RDP'
Invoke-Command -VMName 'FW-RDP' -Credential $c -ScriptBlock {
    $s = Get-Service RemoteAccess
    "Antes:   estado {0}, inicio {1}" -f $s.Status, $s.StartType
    if ($s.Status -ne 'Running') {
        try { Start-Service RemoteAccess -ErrorAction Stop } catch { "No arrancó: $($_.Exception.Message)" }
        Start-Sleep -Seconds 5
    }
    $s = Get-Service RemoteAccess
    "Después: estado {0}, inicio {1}" -f $s.Status, $s.StartType
    "Errores recientes del servicio:"
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = (Get-Date).AddMinutes(-15); Level = 1, 2, 3 } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match 'Enrutamiento|RemoteAccess|Routing' } | Select-Object -First 5 TimeCreated, Id, Message | Format-List | Out-String
}
foreach ($d in @(@('10.20.20.10', 3389, 'debe ser False'), @('10.20.30.10', 443, 'debe ser True'))) {
    $r = Test-NetConnection $d[0] -Port $d[1] -WarningAction SilentlyContinue
    "{0}:{1}  TcpTestSucceeded = {2}   ({3})" -f $d[0], $d[1], $r.TcpTestSucceeded, $d[2]
}
Read-Host "`nToma la captura y presiona Enter para cerrar"
