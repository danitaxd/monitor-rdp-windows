# Pruebas del colector (Pester 3.4, el que trae Windows PowerShell 5.1). No tocan el registro de eventos ni la red.
# Se ejecutan con:  Invoke-Pester .\pruebas
$aqui = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $aqui '..\colector.ps1')

$ns = 'http://schemas.microsoft.com/win/2004/08/events/event'
function Get-XmlEventData([System.Collections.IDictionary]$Datos) {
    $d = ($Datos.GetEnumerator() | ForEach-Object { "<Data Name=`"$($_.Key)`">$([Security.SecurityElement]::Escape([string]$_.Value))</Data>" }) -join ''
    "<Event xmlns=`"$ns`"><System><EventID>0</EventID></System><EventData>$d</EventData></Event>"
}
function Get-XmlUserData([System.Collections.IDictionary]$Datos) {
    $d = ($Datos.GetEnumerator() | ForEach-Object { "<$($_.Key)>$($_.Value)</$($_.Key)>" }) -join ''
    "<Event xmlns=`"$ns`"><System><EventID>0</EventID></System><UserData><EventXML xmlns=`"Event_NS`">$d</EventXML></UserData></Event>"
}
# Un 4624 como los de Windows Server 2022 (con los campos que no se deben enviar)
function Get-Xml4624([string]$Tipo) {
    Get-XmlEventData ([ordered]@{ SubjectUserSid = 'S-1-5-18'; SubjectUserName = 'WIN-RDP$'; SubjectLogonId = '0x3e7'
        TargetUserSid = 'S-1-5-21-1-2-3-1001'; TargetUserName = 'lab-01'; TargetDomainName = 'WIN-RDP'; TargetLogonId = '0x1a2b3c'
        LogonType = $Tipo; LogonProcessName = 'User32 '; AuthenticationPackageName = 'Negotiate'; WorkstationName = 'WIN-RDP'
        ProcessName = 'C:\Windows\System32\svchost.exe'; IpAddress = '10.20.10.10'; IpPort = '0'; ElevatedToken = '%%1842' })
}
$hora = [datetime]::new(2026, 12, 9, 10, 0, 0, [DateTimeKind]::Utc)

Describe 'Eventos de Windows' {
    It '4624 tipo 10: solo los campos permitidos, con la clave de fuente fija' {
        $r = ConvertTo-Registro 'Security' 4624 123456 $hora 'Microsoft-Windows-Security-Auditing' (Get-Xml4624 '10')
        $r.kind | Should Be 'windows_event'
        $r.source_key | Should Be 'win/Security/0/123456'
        $r.ts_origen | Should Be '2026-12-09T10:00:00.000Z'
        $r.payload.record_id | Should Be 123456
        $r.payload.LogonType | Should Be '10'
        $r.payload.TargetUserName | Should Be 'lab-01'
        $r.payload.IpAddress | Should Be '10.20.10.10'
        $r.payload.Contains('ProcessName') | Should Be $false
        $r.payload.Contains('WorkstationName') | Should Be $false
    }
    It 'descarta los inicios que no son RDP (tipo 3, 5)' {
        ConvertTo-Registro 'Security' 4624 1 $hora 'x' (Get-Xml4624 '3') | Should BeNullOrEmpty
        ConvertTo-Registro 'Security' 4624 1 $hora 'x' (Get-Xml4624 '5') | Should BeNullOrEmpty
        ConvertTo-Registro 'Security' 4624 1 $hora 'x' (Get-Xml4624 '7') | Should Not BeNullOrEmpty   # reconexion
    }
    It '4625 de red o RDP se envia; uno de servicio no' {
        $xml = { param($t) Get-XmlEventData ([ordered]@{ TargetUserName = 'lab-07'; Status = '0xc000006d'; SubStatus = '0xc000006a'; LogonType = $t; IpAddress = '10.20.10.10'; IpPort = '0' }) }
        ConvertTo-Registro 'Security' 4625 1 $hora 'x' (& $xml '3') | Should Not BeNullOrEmpty
        ConvertTo-Registro 'Security' 4625 1 $hora 'x' (& $xml '5') | Should BeNullOrEmpty
    }
    It '4688 nunca lleva CommandLine; los procesos del sistema no se envian' {
        $usuario = Get-XmlEventData ([ordered]@{ SubjectUserSid = 'S-1-5-21-1'; SubjectLogonId = '0x1a2b3c'; NewProcessId = '0x1234'
            NewProcessName = 'C:\Windows\System32\notepad.exe'; CommandLine = 'notepad.exe secreto.txt'; TargetLogonId = '0x0' })
        $r = ConvertTo-Registro 'Security' 4688 5 $hora 'x' $usuario
        $r.payload.NewProcessName | Should Be 'C:\Windows\System32\notepad.exe'
        $r.payload.Contains('CommandLine') | Should Be $false
        ($r | ConvertTo-Json -Depth 4) | Should Not Match 'secreto'
        $sistema = Get-XmlEventData ([ordered]@{ SubjectLogonId = '0x3e7'; NewProcessName = 'C:\Windows\System32\svchost.exe'; TargetLogonId = '0x0' })
        ConvertTo-Registro 'Security' 4688 6 $hora 'x' $sistema | Should BeNullOrEmpty
        # creado por SYSTEM pero para la sesion del usuario (TargetLogonId): si interesa
        $paraUsuario = Get-XmlEventData ([ordered]@{ SubjectLogonId = '0x3e7'; NewProcessName = 'C:\Windows\System32\userinit.exe'; TargetLogonId = '0x1a2b3c' })
        ConvertTo-Registro 'Security' 4688 7 $hora 'x' $paraUsuario | Should Not BeNullOrEmpty
    }
    It '4688: el curl y el tshark que lanza el propio colector no se envian (si no, cada envio crea otro evento)' {
        $curl = { param($creador) Get-XmlEventData ([ordered]@{ SubjectUserSid = 'S-1-5-21-1'; SubjectLogonId = '0x1a2b3c'
            NewProcessName = 'C:\Windows\System32\curl.exe'; TargetLogonId = '0x0'; ProcessId = $creador }) }
        ConvertTo-Registro 'Security' 4688 8 $hora 'x' (& $curl ('0x{0:x}' -f $PID)) | Should BeNullOrEmpty
        # el mismo curl lanzado por otro proceso (un usuario en su sesion) si se envia
        ConvertTo-Registro 'Security' 4688 9 $hora 'x' (& $curl ('0x{0:x}' -f ($PID + 4))) | Should Not BeNullOrEmpty
        ConvertTo-Registro 'Security' 4688 10 $hora 'x' (& $curl 'raro') | Should Not BeNullOrEmpty
    }
    It '4672: los de SYSTEM no se envian; la lista de privilegios queda en una linea' {
        $priv = "SeSecurityPrivilege`r`n`t`t`tSeBackupPrivilege`r`n`t`t`tSeDebugPrivilege"
        $r = ConvertTo-Registro 'Security' 4672 8 $hora 'x' (Get-XmlEventData ([ordered]@{ SubjectUserSid = 'S-1-5-21-1'; SubjectLogonId = '0x1a2b3c'; PrivilegeList = $priv }))
        $r.payload.PrivilegeList | Should Be 'SeSecurityPrivilege SeBackupPrivilege SeDebugPrivilege'
        ConvertTo-Registro 'Security' 4672 9 $hora 'x' (Get-XmlEventData ([ordered]@{ SubjectUserSid = 'S-1-5-18'; SubjectLogonId = '0x3e7'; PrivilegeList = $priv })) | Should BeNullOrEmpty
    }
    It 'LSM 21 (UserData): usuario, sesion y direccion' {
        $canal = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
        $r = ConvertTo-Registro $canal 21 867 $hora 'x' (Get-XmlUserData ([ordered]@{ User = 'WIN-RDP\lab-01'; SessionID = '2'; Address = '10.20.10.10' }))
        $r.payload.canal | Should Be $canal
        $r.payload.User | Should Be 'WIN-RDP\lab-01'
        $r.payload.SessionID | Should Be '2'
        $r.source_key | Should Be 'win/LocalSessionManager-Operational/0/867'
    }
    It '1149: Param1..3 pasan a User, Domain y Address' {
        $canal = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'
        $r = ConvertTo-Registro $canal 1149 40 $hora 'x' (Get-XmlUserData ([ordered]@{ Param1 = 'lab-01'; Param2 = 'WIN-RDP'; Param3 = '10.20.10.10' }))
        $r.payload.User | Should Be 'lab-01'
        $r.payload.Address | Should Be '10.20.10.10'
        $r.payload.Contains('Param1') | Should Be $false
    }
    It '6005 (sin campos con nombre) se envia con su numero y canal' {
        $xml = "<Event xmlns=`"$ns`"><System><EventID>6005</EventID></System><EventData><Binary>EA07</Binary></EventData></Event>"
        $r = ConvertTo-Registro 'System' 6005 56811 $hora 'EventLog' $xml
        $r.payload.Keys -join ',' | Should Be 'event_id,canal,record_id,proveedor'
        $r.source_key | Should Be 'win/System/0/56811'
    }
    It 'otra epoca (registro vaciado) da otra clave de fuente' {
        (ConvertTo-Registro 'System' 6005 10 $hora 'EventLog' "<Event xmlns=`"$ns`"/>" 1).source_key | Should Be 'win/System/1/10'
    }
}

Describe 'Conexiones TCP 3389 (lineas de tshark -T fields)' {
    It 'un flujo por SYN, con bytes y paquetes del tramo; el SYN-ACK no abre otro' {
        $lineas = @(
            '1796810400.100000000;10.20.10.10;50001;10.20.20.10;3389;1;0;66',
            '1796810400.101000000;10.20.20.10;3389;10.20.10.10;50001;1;1;66',
            '1796810400.102000000;10.20.10.10;50001;10.20.20.10;3389;0;1;54',
            '1796810412.500000000;10.20.20.10;3389;10.20.10.10;50001;0;1;1514',
            # conexion que ya venia de antes (sin SYN en este archivo): no se envia
            '1796810401.000000000;10.20.10.99;49000;10.20.20.10;3389;0;1;100',
            # TShark 4.2 escribe True/False
            '1796810405.000000000;10.20.10.77;50002;10.20.20.10;3389;True;False;66'
        )
        $f = @(ConvertTo-Flujos $lineas @{})
        $f.Count | Should Be 2
        $f[0].source_key | Should Be 'red/10.20.10.10/50001/2026-12-09T10:00:00.100Z'
        $f[0].payload.src_port | Should Be 50001
        $f[0].payload.dst_port | Should Be 3389
        $f[0].payload.bytes | Should Be (66 + 66 + 54 + 1514)
        $f[0].payload.packets | Should Be 4
        $f[0].payload.last_ts | Should Be '2026-12-09T10:00:12.500Z'
        $f[1].payload.src_ip | Should Be '10.20.10.77'
    }
    It 'un SYN repetido al cambiar de archivo no crea otra conexion' {
        $vistos = @{}
        @(ConvertTo-Flujos @('1796810400.000000000;10.20.10.10;50001;10.20.20.10;3389;1;0;66') $vistos).Count | Should Be 1
        @(ConvertTo-Flujos @('1796810403.000000000;10.20.10.10;50001;10.20.20.10;3389;1;0;66') $vistos).Count | Should Be 0
    }
}

Describe 'Una vuelta' {
    $Carpeta = Join-Path $TestDrive 'vuelta'
    foreach ($d in 'cola\colector', 'cola\sensor', 'captura') { New-Item -ItemType Directory -Force (Join-Path $Carpeta $d) | Out-Null }
    $script:Vistos = @{}
    $script:UltimoLatido = Get-Date

    It 'tras reiniciar TShark (numeracion desde 00001) se procesa el archivo viejo y no el que se esta escribiendo' {
        $SinSensor = $false
        $Canales = [ordered]@{}
        $viejo = New-Item (Join-Path $Carpeta 'captura\red_00057_20261209100000.pcapng') -Value 'x'
        $nuevo = New-Item (Join-Path $Carpeta 'captura\red_00001_20261209101000.pcapng') -Value 'x'
        $viejo.CreationTime = (Get-Date).AddMinutes(-10)
        $nuevo.CreationTime = Get-Date
        Mock Read-Captura { @() }
        Mock Send-Cola { 0 }
        Invoke-Vuelta @{}
        Test-Path $viejo.FullName | Should Be $false
        Test-Path $nuevo.FullName | Should Be $true
    }
    It 'un canal que falla no impide leer los demas ni enviar la cola' {
        $SinSensor = $true
        $Canales = [ordered]@{ 'Canal-Roto' = @(1); 'System' = @(6005) }
        $estado = @{ 'Canal-Roto' = @{ ultimo = 0L; epoca = 0 }; 'System' = @{ ultimo = 0L; epoca = 0 } }
        Mock Get-UltimoRecordId { 0L }
        Mock Get-EventosNuevos { if ($Canal -eq 'Canal-Roto') { throw 'no existe ese registro' }; @() }
        Mock Send-Cola { 0 }
        { Invoke-Vuelta $estado } | Should Not Throw
        Assert-MockCalled Get-EventosNuevos -Scope It -Times 1 -ParameterFilter { $Canal -eq 'System' }
        Assert-MockCalled Send-Cola -Scope It -Times 1
    }
}

Describe 'Cola local y envio' {
    $Carpeta = Join-Path $TestDrive 'colector'
    foreach ($d in 'cola\colector', 'cola\sensor') { New-Item -ItemType Directory -Force (Join-Path $Carpeta $d) | Out-Null }
    $evento = ConvertTo-Registro 'System' 6005 1 $hora 'EventLog' "<Event xmlns=`"$ns`"/>"

    It 'el estado se puede guardar sobre el anterior' {
        $ruta = Join-Path $Carpeta 'estado.json'
        Save-Texto $ruta 'uno'
        Save-Texto $ruta 'dos'
        [IO.File]::ReadAllText($ruta) | Should Be 'dos'
        Test-Path "$ruta.tmp" | Should Be $false
    }
    It 'parte en archivos de 500 como maximo' {
        Add-ACola 'colector' @(1..501 | ForEach-Object { $evento })
        $archivos = @(Get-ChildItem (Join-Path $Carpeta 'cola\colector') -Filter '*.jsonl' | Sort-Object Name)
        $archivos.Count | Should Be 2
        @([IO.File]::ReadAllLines($archivos[0].FullName) | Where-Object { $_ }).Count | Should Be 500
        Get-ChildItem $archivos[0].FullName | Remove-Item
        Get-ChildItem $archivos[1].FullName | Remove-Item
    }
    It 'borra el archivo cuando ANL-RDP confirma cada registro' {
        Add-ACola 'colector' @($evento, $evento)
        Mock Invoke-Ingesta { return '200', '{"aceptados":["a"],"duplicados":["b"],"invalidos":[]}' }
        Send-Cola 'colector' | Should Be 2
        @(Get-ChildItem (Join-Path $Carpeta 'cola\colector') -Filter '*.jsonl').Count | Should Be 0
    }
    It 'si ANL-RDP no responde, el archivo se queda y no se intenta el siguiente' {
        Add-ACola 'colector' @($evento)
        Start-Sleep -Milliseconds 20
        Add-ACola 'colector' @($evento)
        Mock Invoke-Ingesta { return '000', 'curl: (7) Failed to connect' }
        Send-Cola 'colector' | Should Be 0
        @(Get-ChildItem (Join-Path $Carpeta 'cola\colector') -Filter '*.jsonl').Count | Should Be 2
        Assert-MockCalled Invoke-Ingesta -Times 1 -Exactly -Scope It
    }
    It 'si la confirmacion no cuenta todos los registros, tampoco se borra' {
        Get-ChildItem (Join-Path $Carpeta 'cola\colector') | Remove-Item
        Add-ACola 'colector' @($evento, $evento)
        Mock Invoke-Ingesta { return '200', '{"aceptados":["a"],"duplicados":[],"invalidos":[]}' }
        Send-Cola 'colector' | Should Be 0
        @(Get-ChildItem (Join-Path $Carpeta 'cola\colector') -Filter '*.jsonl').Count | Should Be 1
    }
}

Describe 'Hora de los paquetes de TShark' {
    # salida real de "tshark -i 4 --list-time-stamp-types" en WIN-RDP (10/12/2026)
    $tipos = @('Timestamp types of the interface (use option --time-stamp-type to set):', '  host (Host)',
        '  host_hiprec_unsynced (Host, high precision, not synced with system time)', '  host_lowprec (Host, low precision)')
    It 'usa host_lowprec: toma la hora de Windows en cada paquete y sigue las correcciones del reloj' {
        (Get-ArgsHora $tipos) -join ' ' | Should Be '--time-stamp-type host_lowprec'
    }
    It 'si la tarjeta no lo ofrece, TShark arranca como antes (sin la opcion)' {
        @(Get-ArgsHora @('  host (Host)')).Count | Should Be 0
        @(Get-ArgsHora @()).Count | Should Be 0
    }
}

Describe 'Interfaz de TShark' {
    $lista = @('1. \Device\NPF_{67835ED1-8651-457B-94D6-FD7B1B70ACFF} (Conexion de area local* 9)',
        '4. \Device\NPF_{73BD1E72-D367-4E6F-8E70-A3E2077EE3FE} (Ethernet)', '5. \Device\NPF_Loopback (Adapter for loopback traffic capture)')
    It 'se busca por el nombre que sale en tshark -D, aunque cambie el numero' {
        Get-NumeroInterfaz $lista 'Ethernet' | Should Be '4'
    }
    It 'un numero tambien vale' {
        Get-NumeroInterfaz $lista '5' | Should Be '5'
    }
    It 'si no esta, no devuelve nada (el colector no arranca la captura en otra tarjeta)' {
        Get-NumeroInterfaz $lista 'Wi-Fi' | Should BeNullOrEmpty
        Get-NumeroInterfaz $lista '9' | Should BeNullOrEmpty
    }
}

Describe 'Parametros del script' {
    It 'ninguna funcion pisa un parametro (PowerShell no distingue $tshark de $TShark)' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $aqui '..\colector.ps1'), [ref]$null, [ref]$null)
        $params = $ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }
        $pisados = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true) |
            Where-Object { $_.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $params -contains $_.Left.VariablePath.UserPath } |
            ForEach-Object { "$($_.Left.VariablePath.UserPath) (linea $($_.Extent.StartLineNumber))" }
        ($pisados -join ', ') | Should BeNullOrEmpty    # unidos: Pester muestra solo el primero de una lista
    }
}
