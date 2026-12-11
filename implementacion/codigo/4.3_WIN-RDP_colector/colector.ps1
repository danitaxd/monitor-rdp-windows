# Paso 4.3: colector real de WIN-RDP. Lee los eventos de Windows (Get-WinEvent) y las conexiones TCP 3389 (TShark),
# los deja en una cola local (carpeta con archivos JSON Lines, decision D-04) y los envia a ANL-RDP por mTLS.
# Un archivo de la cola se borra solo cuando ANL-RDP confirma cada registro (aceptado, duplicado o invalido);
# si ANL-RDP no responde, los archivos esperan y se reenvian en la siguiente vuelta (prueba CP-05).
# Se arranca con iniciar_colector.bat (como administrador: el registro Security lo exige). No tiene contrasenas.
#
# Minimizacion: solo se envian los eventos que usa el correlador y solo los campos permitidos por la ingesta
# (nunca CommandLine). Se descartan en origen los inicios de sesion que no son RDP (tipo 10 o 7) y los
# privilegios y procesos de las cuentas del sistema (SYSTEM, LOCAL SERVICE, NETWORK SERVICE).
param(
    [string]$Base = 'https://ingesta.rdp.lab',
    [string]$Resolve = 'ingesta.rdp.lab:443:10.20.30.10',
    [string]$CA = 'C:\certificados\ca-lab.crt',
    [string]$Nombre = 'colector-WIN-RDP',
    [string]$Carpeta = 'C:\rdp\colector',
    [string]$TShark = 'C:\Program Files\Wireshark\tshark.exe',
    [string]$Interfaz = 'Ethernet',   # nombre (entre parentesis) o numero de la tarjeta en tshark -D
    [int]$Cada = 5,                   # segundos entre vueltas
    [switch]$SinSensor,               # solo eventos, sin TShark
    [switch]$DesdeElPrincipio         # la primera vez, enviar tambien los eventos que ya estaban en el registro
)

$Canales = [ordered]@{
    'Security' = @(4624, 4625, 4634, 4647, 4672, 4688, 4778, 4779)
    'System' = @(6005, 6006, 6008)
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' = @(21, 22, 23, 24, 25)
    'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' = @(1149)
}
# Los mismos campos que acepta la ingesta (ingesta.py, CAMPOS_EVENTO)
$CamposPermitidos = @('TargetLogonId', 'SubjectLogonId', 'LogonId', 'LogonType', 'IpAddress', 'IpPort',
    'TargetUserName', 'TargetUserSid', 'SubjectUserSid', 'Alias', 'Status', 'SubStatus',
    'PrivilegeList', 'NewProcessName', 'NewProcessId', 'SessionID', 'User', 'Domain', 'Address',
    'AccountName', 'AccountDomain', 'LogonID', 'SessionName', 'ClientName', 'ClientAddress')
$CuentasDelSistema = @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')
$LogonDelSistema = @('0x3e7', '0x3e4', '0x3e5', '0x0')
$PorLote = 500
$Utf8 = New-Object System.Text.UTF8Encoding $false
$Inv = [System.Globalization.CultureInfo]::InvariantCulture

function Format-Utc([datetime]$Hora) { $Hora.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", $Inv) }

function Write-Linea([string]$Texto, [string]$Color = 'Gray') {
    Write-Host ("{0}  {1}" -f (Get-Date -Format 'HH:mm:ss'), $Texto) -ForegroundColor $Color
}

# --- eventos de Windows -----------------------------------------------------------------------------------

# Campos con nombre del evento (EventData o UserData), solo los permitidos y con los espacios juntados.
function Get-Campos([string]$Xml, [int]$Id) {
    $x = [xml]$Xml
    $campos = [ordered]@{}
    $pares = @()
    if ($x.Event.EventData) {
        foreach ($d in $x.Event.EventData.ChildNodes) {
            if ($d.LocalName -eq 'Data' -and $d.GetAttribute('Name')) { $pares += , @($d.GetAttribute('Name'), $d.InnerText) }
        }
    } elseif ($x.Event.UserData) {
        foreach ($d in $x.Event.UserData.FirstChild.ChildNodes) {
            if ($d.NodeType -eq 'Element') { $pares += , @($d.LocalName, $d.InnerText) }
        }
    }
    # el 1149 trae Param1..3 = usuario, dominio y direccion de origen
    $renombre = if ($Id -eq 1149) { @{ Param1 = 'User'; Param2 = 'Domain'; Param3 = 'Address' } } else { @{} }
    foreach ($p in $pares) {
        $n = if ($renombre.ContainsKey($p[0])) { $renombre[$p[0]] } else { $p[0] }
        if ($CamposPermitidos -contains $n) { $campos[$n] = ($p[1] -replace '\s+', ' ').Trim() }
    }
    return $campos
}

# $true si el evento no interesa al correlador o es de una cuenta del sistema
function Test-Descartar([int]$Id, $Campos) {
    switch ($Id) {
        { $_ -in 4624, 4634 } { return $Campos['LogonType'] -notin '10', '7' }
        4625 { return $Campos['LogonType'] -notin '10', '3' }
        4672 { return $Campos['SubjectUserSid'] -in $CuentasDelSistema }
        4688 { return ($Campos['SubjectLogonId'] -in $LogonDelSistema) -and ($Campos['TargetLogonId'] -in $LogonDelSistema -or -not $Campos['TargetLogonId']) }
    }
    return $false
}

# PID del proceso que creo el proceso del 4688 (campo ProcessId, en hexadecimal); no se envia
function Get-PidCreador([string]$Xml) {
    foreach ($d in ([xml]$Xml).Event.EventData.ChildNodes) {
        if ($d.LocalName -eq 'Data' -and $d.GetAttribute('Name') -eq 'ProcessId') {
            try { return [Convert]::ToInt32($d.InnerText, 16) } catch { return -1 }   # un valor raro no frena el canal
        }
    }
    return -1
}

# Un registro para la ingesta. La clave de fuente no cambia aunque el evento se lea dos veces:
# asi la ingesta reconoce el duplicado aunque el evidence_id sea otro.
function ConvertTo-Registro([string]$Canal, [int]$Id, [long]$RecordId, [datetime]$Hora, [string]$Proveedor, [string]$Xml, [int]$Epoca = 0) {
    $campos = Get-Campos $Xml $Id
    if (Test-Descartar $Id $campos) { return $null }
    if ($Id -eq 4688 -and (Get-PidCreador $Xml) -eq $PID) { return $null }   # curl/tshark del colector: si no, cada envio crea otro 4688

    $payload = [ordered]@{ event_id = $Id; canal = $Canal; record_id = $RecordId; proveedor = $Proveedor }
    foreach ($k in $campos.Keys) { $payload[$k] = $campos[$k] }
    $corto = ($Canal -split '[-/]')[-2, -1] -join '-'    # Security, System, LocalSessionManager-Operational...
    if ($Canal -notmatch '/') { $corto = $Canal }
    return [ordered]@{
        evidence_id = [guid]::NewGuid().ToString()
        source_key = "win/$corto/$Epoca/$RecordId"
        kind = 'windows_event'
        ts_origen = Format-Utc $Hora
        payload = $payload
    }
}

function Get-EventosNuevos([string]$Canal, [int[]]$Ids, [long]$Desde) {
    $filtro = '*[System[(' + (($Ids | ForEach-Object { "EventID=$_" }) -join ' or ') + ") and EventRecordID > $Desde]]"
    try {
        return @(Get-WinEvent -LogName $Canal -FilterXPath $filtro -Oldest -MaxEvents $PorLote -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
        throw
    }
}

function Get-UltimoRecordId([string]$Canal) {
    try { return [long](Get-WinEvent -LogName $Canal -MaxEvents 1 -ErrorAction Stop).RecordId }
    catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return 0L } else { throw } }
}

# --- conexiones de red (TShark) -----------------------------------------------------------------------------

# Lineas de "tshark -T fields" (hora;ip origen;puerto origen;ip destino;puerto destino;syn;ack;bytes) -> flujos.
# Un flujo es una conexion TCP 3389 cuyo SYN se vio en este archivo de captura.
# shortcut: bytes y last_ts cuentan solo el tramo de captura donde empezo la conexion (30 s); la ingesta no
# deja cambiar un registro ya guardado. Si hace falta el total, enviar un segundo registro al cerrarse.
function ConvertTo-Flujos([string[]]$Lineas, [hashtable]$Vistos) {
    $abiertos = [ordered]@{}
    foreach ($l in $Lineas) {
        $c = $l -split ';'
        if ($c.Count -lt 8 -or -not $c[0]) { continue }
        $hora = [DateTimeOffset]::FromUnixTimeMilliseconds([long]([decimal]::Parse($c[0], $Inv) * 1000)).UtcDateTime
        $syn = $c[5] -match '^(1|True)$'; $ack = $c[6] -match '^(1|True)$'
        if ($c[4] -eq '3389') { $cli, $pcli = $c[1], $c[2] } else { $cli, $pcli = $c[3], $c[4] }
        $clave = "$cli/$pcli"
        if ($syn -and -not $ack -and -not $abiertos.Contains($clave)) {
            $antes = $Vistos[$clave]
            if ($antes -and ($hora - $antes).TotalSeconds -lt 120) { continue }   # SYN repetido
            $Vistos[$clave] = $hora
            $abiertos[$clave] = [ordered]@{ cli = $cli; pcli = [int]$pcli; srv = $c[3]; inicio = $hora; fin = $hora; bytes = 0L; paquetes = 0 }
        }
        $f = $abiertos[$clave]
        if ($f) { $f.fin = $hora; $f.bytes += [long]$c[7]; $f.paquetes++ }
    }
    foreach ($f in $abiertos.Values) {
        $inicio = Format-Utc $f.inicio
        [ordered]@{
            evidence_id = [guid]::NewGuid().ToString()
            source_key = "red/$($f.cli)/$($f.pcli)/$inicio"
            kind = 'flow'
            ts_origen = $inicio
            payload = [ordered]@{ proto = 'tcp'; src_ip = $f.cli; src_port = $f.pcli; dst_ip = $f.srv; dst_port = 3389
                first_ts = $inicio; last_ts = (Format-Utc $f.fin); bytes = $f.bytes; packets = $f.paquetes }
        }
    }
}

# Numero de la interfaz en las lineas de "tshark -D" ("4. \Device\NPF_{...} (Ethernet)"), por nombre o numero.
# El numero cambia si se agregan tarjetas; el nombre no. Nada si no esta.
function Get-NumeroInterfaz([string[]]$Lineas, [string]$Interfaz) {
    foreach ($l in $Lineas) {
        if ($l -match '^(\d+)\. ' -and ($Matches[1] -eq $Interfaz -or $l.EndsWith("($Interfaz)"))) { return $Matches[1] }
    }
}

# Por defecto Npcap toma la hora una vez al abrir la tarjeta y despues cuenta por su cuenta: si Windows corrige su reloj
# (w32time, VM pausada), los paquetes quedan corridos y el correlador no los une al evento (CP-01, 10/12: 43 min 57 s).
# host_lowprec pide la hora de Windows en cada paquete. Sin el, nada (TShark arranca como antes).
function Get-ArgsHora([string[]]$Tipos) {
    if (@($Tipos | Where-Object { $_ -match '^\s*host_lowprec\b' }).Count) { '--time-stamp-type', 'host_lowprec' }
}

function Read-Captura([string]$Archivo) {
    & $TShark -r $Archivo -Y 'tcp.port==3389' -T fields -E separator=';' -e frame.time_epoch -e ip.src -e tcp.srcport `
        -e ip.dst -e tcp.dstport -e tcp.flags.syn -e tcp.flags.ack -e frame.len 2>$null
}

# --- cola local y envio ------------------------------------------------------------------------------------

function Save-Texto([string]$Ruta, [string]$Texto) {
    # se escribe aparte y se cambia de nombre: un corte a mitad no deja un archivo a medias
    $tmp = "$Ruta.tmp"
    [System.IO.File]::WriteAllText($tmp, $Texto, $Utf8)
    if (Test-Path $Ruta) { [System.IO.File]::Replace($tmp, $Ruta, [NullString]::Value) } else { [System.IO.File]::Move($tmp, $Ruta) }
}

function Add-ACola([string]$Componente, $Registros) {
    $Registros = @($Registros | Where-Object { $_ })
    for ($i = 0; $i -lt $Registros.Count; $i += $PorLote) {
        $parte = $Registros[$i..([Math]::Min($i + $PorLote, $Registros.Count) - 1)]
        $lineas = $parte | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 4 }
        $archivoCola = '{0:D19}_{1}.jsonl' -f [DateTime]::UtcNow.Ticks, [guid]::NewGuid()
        Save-Texto (Join-Path (Join-Path $Carpeta "cola\$Componente") $archivoCola) (($lineas -join "`n") + "`n")
    }
}

# Llama a la ingesta por mTLS. Devuelve @(codigo HTTP, texto de la respuesta).
function Invoke-Ingesta([string]$Ruta, [string]$Cuerpo) {
    $archivo = Join-Path $Carpeta 'envio.json'
    $salida = Join-Path $Carpeta 'respuesta.json'
    [System.IO.File]::WriteAllText($archivo, $Cuerpo, $Utf8)
    Remove-Item $salida -ErrorAction SilentlyContinue
    $todo = & $script:Curl -sS --ssl-no-revoke --max-time 30 --cacert $CA --resolve $Resolve --cert $script:RefCert `
        -o $salida -w '%{http_code}' -H 'Content-Type: application/json' --data-binary "@$archivo" "$Base$Ruta" 2>&1
    $codigo = (@($todo) | Where-Object { $_ -is [string] }) -join ''
    $error_curl = (@($todo) | Where-Object { $_ -isnot [string] }) -join ' '
    $texto = if (Test-Path $salida) { [System.IO.File]::ReadAllText($salida, $Utf8) } else { $error_curl }
    return $codigo, $texto
}

# Envia los archivos de la cola en orden. Para en el primero que falle: el resto espera a la siguiente vuelta.
function Send-Cola([string]$Componente) {
    $enviados = 0
    foreach ($f in @(Get-ChildItem (Join-Path $Carpeta "cola\$Componente") -Filter '*.jsonl' | Sort-Object Name)) {
        $lineas = @([System.IO.File]::ReadAllLines($f.FullName, $Utf8) | Where-Object { $_ })
        $lote = [guid]::NewGuid().ToString()
        $cuerpo = '{"lote_id":"' + $lote + '","componente":"' + $Componente + '","registros":[' + ($lineas -join ',') + ']}'
        $codigo, $texto = Invoke-Ingesta '/v1/eventos' $cuerpo
        $r = $null
        if ($codigo -eq '200') { try { $r = $texto | ConvertFrom-Json } catch { } }
        $confirmados = if ($r) { @($r.aceptados).Count + @($r.duplicados).Count + @($r.invalidos).Count } else { -1 }
        if ($confirmados -ne $lineas.Count) {
            Write-Linea "envio $Componente : HTTP $codigo, quedan en la cola $(@(Get-ChildItem (Join-Path $Carpeta "cola\$Componente") -Filter '*.jsonl').Count) archivo(s). Respuesta: $texto" 'Red'
            return $enviados
        }
        Remove-Item $f.FullName
        $enviados += $lineas.Count
        $color = if (@($r.invalidos).Count) { 'Yellow' } else { 'Green' }
        Write-Linea ("envio {0}: {1} aceptados, {2} duplicados, {3} invalidos" -f $Componente, @($r.aceptados).Count, @($r.duplicados).Count, @($r.invalidos).Count) $color
        foreach ($m in @($r.invalidos)) { Write-Linea "   invalido: $($m.motivo)" 'Yellow' }
    }
    return $enviados
}

# --- estado (ultimo EventRecordID leido por canal) ----------------------------------------------------------

function Read-Estado {
    $ruta = Join-Path $Carpeta 'estado.json'
    $estado = @{}
    if (Test-Path $ruta) {
        $leido = [System.IO.File]::ReadAllText($ruta, $Utf8) | ConvertFrom-Json
        foreach ($p in $leido.PSObject.Properties) { $estado[$p.Name] = @{ ultimo = [long]$p.Value.ultimo; epoca = [int]$p.Value.epoca } }
    }
    foreach ($canal in $Canales.Keys) {
        if (-not $estado.ContainsKey($canal)) {
            $desde = if ($DesdeElPrincipio) { 0L } else { Get-UltimoRecordId $canal }
            $estado[$canal] = @{ ultimo = $desde; epoca = 0 }
            Write-Linea "$canal : se empieza despues del EventRecordID $desde"
        }
    }
    return $estado
}

function Save-Estado($Estado) { Save-Texto (Join-Path $Carpeta 'estado.json') ($Estado | ConvertTo-Json -Depth 4) }

# --- una vuelta ----------------------------------------------------------------------------------------------

function Invoke-Vuelta($Estado) {
    foreach ($canal in $Canales.Keys) {
      # un canal con error no frena a los demas ni el envio de la cola
      try {
        $e = $Estado[$canal]
        if ((Get-UltimoRecordId $canal) -lt $e.ultimo) {
            # el registro se vacio y los numeros volvieron a empezar: otra epoca, para no confundirlos con los viejos
            $e.epoca++; $e.ultimo = 0L
            Write-Linea "$canal : el registro se vacio; se sigue desde el principio (epoca $($e.epoca))" 'Yellow'
        }
        $eventos = Get-EventosNuevos $canal $Canales[$canal] $e.ultimo
        if (-not $eventos.Count) { continue }
        $registros = foreach ($ev in $eventos) {
            ConvertTo-Registro $canal $ev.Id $ev.RecordId $ev.TimeCreated $ev.ProviderName $ev.ToXml() $e.epoca
        }
        $registros = @($registros | Where-Object { $_ })
        Add-ACola 'colector' $registros
        $e.ultimo = [long]$eventos[-1].RecordId
        Save-Estado $Estado
        Write-Linea "$canal : $($eventos.Count) evento(s) leidos, $($registros.Count) a la cola (ultimo EventRecordID $($e.ultimo))"
      } catch { Write-Linea "$canal : $($_.Exception.Message)" 'Red' }
    }
    if (-not $SinSensor) {
        # el ultimo creado es el que TShark esta escribiendo (por fecha: al reiniciar, TShark numera desde 00001)
        $capturas = @(Get-ChildItem (Join-Path $Carpeta 'captura') -Filter '*.pcapng' | Sort-Object CreationTime)
        foreach ($c in ($capturas | Select-Object -SkipLast 1)) {
            $flujos = @(ConvertTo-Flujos @(Read-Captura $c.FullName) $script:Vistos)
            Add-ACola 'sensor' $flujos
            Remove-Item $c.FullName
            if ($flujos.Count) { Write-Linea "red: $($flujos.Count) conexion(es) TCP 3389 a la cola" }
        }
    }
    Send-Cola 'colector' | Out-Null
    if (-not $SinSensor) { Send-Cola 'sensor' | Out-Null }
    if (((Get-Date) - $script:UltimoLatido).TotalSeconds -ge 60) {
        foreach ($comp in @('colector') + @(if (-not $SinSensor) { 'sensor' })) {
            $codigo, $texto = Invoke-Ingesta '/v1/latido' ('{"componente":"' + $comp + '"}')
            if ($codigo -ne '200') { Write-Linea "latido $comp : HTTP $codigo $texto" 'Red' }
        }
        $script:UltimoLatido = Get-Date
    }
}

function Start-Colector {
    # un clic en la ventana activa el modo seleccion y congela el colector al escribir: se apaga
    Add-Type -Name Consola -Namespace Colector -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern System.IntPtr GetStdHandle(int h);
[DllImport("kernel32.dll")] public static extern bool GetConsoleMode(System.IntPtr h, out int m);
[DllImport("kernel32.dll")] public static extern bool SetConsoleMode(System.IntPtr h, int m);
'@
    $h = [Colector.Consola]::GetStdHandle(-10); $modo = 0
    if ([Colector.Consola]::GetConsoleMode($h, [ref]$modo)) { [void][Colector.Consola]::SetConsoleMode($h, ($modo -band -bnot 0x40) -bor 0x80) }
    Write-Host "Colector RDP en $env:COMPUTERNAME - $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')" -ForegroundColor Cyan
    $script:Curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -like "*CN=$Nombre*" -and $_.HasPrivateKey } | Select-Object -First 1
    $faltan = @()
    if (-not $cert) { $faltan += "el certificado $Nombre con su llave privada (almacen Personal)" }
    if (-not (Test-Path $CA)) { $faltan += "la CA en $CA" }
    if (-not $SinSensor -and -not (Test-Path $TShark)) { $faltan += "TShark en $TShark (o arranca con -SinSensor)" }
    elseif (-not $SinSensor) {
        $interfaces = @(& $TShark -D 2>$null)
        $numero = Get-NumeroInterfaz $interfaces $Interfaz
        if (-not $numero) { $faltan += "la interfaz '$Interfaz' en tshark -D (arranca con -Interfaz <nombre o numero>). Hay: $($interfaces -join ' | ')" }
    }
    if ($faltan) { $faltan | ForEach-Object { Write-Host "Falta $_" -ForegroundColor Red }; return }
    $script:RefCert = "$(($cert.PSParentPath -split '::')[-1])\$($cert.Thumbprint)"
    foreach ($d in 'cola\colector', 'cola\sensor', 'captura') { New-Item -ItemType Directory -Force (Join-Path $Carpeta $d) | Out-Null }
    Save-Texto (Join-Path $Carpeta 'colector.pid') "$PID"    # detener_colector.bat lo usa
    $script:Vistos = @{}
    $script:UltimoLatido = [datetime]::MinValue
    $estado = Read-Estado
    Save-Estado $estado
    $captura = $null
    if (-not $SinSensor) {
        # un TShark que quedo vivo de antes (ventana cerrada con la X) seguiria llenando la carpeta: se para
        Get-CimInstance Win32_Process -Filter "Name='tshark.exe'" | Where-Object { $_.CommandLine -like "*$Carpeta\captura*" } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force; Write-Linea "se paro un TShark anterior (PID $($_.ProcessId))" 'Yellow' }
        $hora = @(Get-ArgsHora @(& $TShark -i $numero --list-time-stamp-types 2>$null))
        $captura = Start-Process $TShark -PassThru -WindowStyle Hidden -ErrorAction Stop -ArgumentList (@('-i', $numero) + $hora + @('-f', '"tcp port 3389"',
            '-b', 'duration:30', '-q', '-w', "`"$(Join-Path $Carpeta 'captura\red.pcapng')`""))
        Write-Linea "TShark capturando TCP 3389 en la interfaz $($interfaces | Where-Object { $_ -like "$numero. *" }) (archivos de 30 s en $Carpeta\captura)"
        if ($hora) { Write-Linea 'Hora de los paquetes: la de Windows en cada paquete (host_lowprec)' }
        else { Write-Linea 'AVISO: la tarjeta no ofrece host_lowprec; si se corrige el reloj, reinicia el colector' 'Yellow' }
    }
    Write-Linea "Enviando a $Base cada $Cada s con el certificado $($cert.Subject). Para parar: detener_colector.bat" 'Cyan'
    try {
        while ($true) {
            try { Invoke-Vuelta $estado } catch { Write-Linea "error en la vuelta: $($_.Exception.Message)" 'Red' }
            if ($captura -and $captura.HasExited) { Write-Linea "TShark se detuvo (codigo $($captura.ExitCode)): revisa la interfaz $Interfaz con tshark -D" 'Red'; $captura = $null }
            Start-Sleep -Seconds $Cada
        }
    } finally {
        if ($captura -and -not $captura.HasExited) { Stop-Process -Id $captura.Id -Force }
    }
}

# Al cargarlo con ". .\colector.ps1" (las pruebas) solo se definen las funciones.
if ($MyInvocation.InvocationName -ne '.') { Start-Colector }
