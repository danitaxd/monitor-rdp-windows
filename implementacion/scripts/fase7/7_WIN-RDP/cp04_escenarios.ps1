# CP-04: 40 escenarios de validacion de las reglas (20 de ataque A01-A20 y 20 normales N01-N20), etiquetados ANTES de enviarlos.
# Se abre con clic derecho > Ejecutar con PowerShell, en la consola de WIN-RDP. Envia por mTLS, como probar_reglas.ps1 (5.1),
# registros de prueba (NO son eventos reales de Windows) con cuentas ficticias cp-a01..cp-n20 y direcciones 10.20.1x.x propias
# de cada escenario, ubicados hace dos dias (hora de Peru). Primero guarda la lista de etiquetas en C:\evidencia.
# Despues, en ANL-RDP: cp04_matriz.sql. Todo lleva source_key prueba/cp04/... (se borra con limpiar_prueba.sql). No tiene contrasenas.
param(
    [string]$Base = 'https://ingesta.rdp.lab',
    [string]$Resolve = 'ingesta.rdp.lab:443:10.20.30.10',
    [string]$CA = 'C:\certificados\ca-lab.crt',
    [string]$Nombre = 'colector-WIN-RDP',
    [string]$Evidencia = 'C:\evidencia',
    [string]$SoloGuardar,   # carpeta donde dejar los lotes y las etiquetas SIN enviar nada, para revisarlos
    [switch]$SinPausa
)

$tanda = Get-Date -Format 'yyyyMMdd-HHmmss'
$script:numero = 920000
$script:puerto = 52000
$script:sesion = 0x7C040000
$script:escenario = ''

# Dia D: hace dos dias en Peru (UTC-5, sin cambio de hora). Las horas de cada escenario son de Peru.
$lima = (Get-Date).ToUniversalTime().AddHours(-5).Date.AddDays(-2)
function Get-Hora([int]$Dia, [string]$Hora) {
    [datetime]::SpecifyKind($lima.AddDays($Dia) + [timespan]::Parse($Hora) + [timespan]::FromHours(5), 'Utc')
}
function Format-Utc([datetime]$T) { $T.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }

$flujos = [System.Collections.ArrayList]::new()
$eventos = [System.Collections.ArrayList]::new()
$etiquetas = [System.Collections.ArrayList]::new()

function New-Registro([string]$Tipo, [datetime]$T, [hashtable]$Payload) {
    $script:numero++
    [ordered]@{
        evidence_id = [guid]::NewGuid().ToString()
        source_key  = "prueba/cp04/$tanda/$($script:escenario)/$($script:numero)"
        kind        = $Tipo
        ts_origen   = Format-Utc $T
        payload     = $Payload
    }
}
function New-Evento([int]$Id, [datetime]$T, [hashtable]$Campos) {
    New-Registro 'windows_event' $T (@{ event_id = $Id; canal = 'Security'; record_id = $script:numero + 1 } + $Campos)
}
# La conexion de red llega un segundo antes que el evento de Windows y dura un minuto
function Add-Flujo([datetime]$T, [string]$Ip) {
    $script:puerto++
    [void]$flujos.Add((New-Registro 'flow' $T.AddSeconds(-1) @{ proto = 'tcp'; src_ip = $Ip; src_port = $script:puerto
        dst_ip = '10.20.20.10'; dst_port = 3389; first_ts = (Format-Utc $T.AddSeconds(-1)); last_ts = (Format-Utc $T.AddSeconds(59)); bytes = 4096 }))
}
function Add-Fallo([datetime]$T, [string]$Cuenta, [string]$Ip, [switch]$SinRed) {
    if (-not $SinRed) { Add-Flujo $T $Ip }
    [void]$eventos.Add((New-Evento 4625 $T @{ LogonType = $(if ($SinRed) { 2 } else { 3 }); TargetUserName = $Cuenta; IpAddress = $Ip
        IpPort = '0'; Status = '0xC000006D'; SubStatus = '0xC000006A' }))
}
function Add-Acceso([datetime]$T, [string]$Cuenta, [string]$Ip, [switch]$Privilegios) {
    Add-Flujo $T $Ip
    $script:sesion++
    $id = '0x{0:X}' -f $script:sesion
    [void]$eventos.Add((New-Evento 4624 $T @{ LogonType = 10; TargetUserName = $Cuenta; IpAddress = $Ip; IpPort = '0'; TargetLogonId = $id }))
    if ($Privilegios) { [void]$eventos.Add((New-Evento 4672 $T.AddSeconds(1) @{ SubjectLogonId = $id; PrivilegeList = 'SeDebugPrivilege' })) }
}
# n fallos de una cuenta, uno cada 20 s, que terminan 20 s antes de la hora dada
function Add-Fallos([int]$N, [datetime]$Hasta, [string]$Cuenta, [string]$Ip) {
    for ($i = $N; $i -ge 1; $i--) { Add-Fallo $Hasta.AddSeconds(-20 * $i) $Cuenta $Ip }
}
# n fallos repartidos entre varias cuentas, uno cada 40 s
function Add-Rociado([int]$N, [datetime]$Desde, [string[]]$Cuentas, [string]$Ip) {
    for ($i = 0; $i -lt $N; $i++) { Add-Fallo $Desde.AddSeconds(40 * $i) $Cuentas[$i % $Cuentas.Count] $Ip }
}
# Historial: un acceso diario a la hora dada en los dias previos al dia D
function Add-Historial([int]$Dias, [string]$Hora, [string]$Cuenta, [string]$Ip) {
    for ($d = $Dias; $d -ge 1; $d--) { Add-Acceso (Get-Hora (-$d) $Hora) $Cuenta $Ip }
}

# Cada escenario tiene su cuenta (cp-a01...) y sus direcciones: 10.20.10.(100+k) la principal y 10.20.1x.k las demas.
function Escenario([string]$Codigo, [string]$Descripcion, [scriptblock]$Pasos) {
    $script:escenario = $Codigo
    $k = [int]$Codigo.Substring(1) + $(if ($Codigo[0] -eq 'N') { 20 } else { 0 })
    $c = "cp-$($Codigo.ToLower())"
    $ip = "10.20.10.$(100 + $k)"
    $ip2, $ip3, $ip4 = "10.20.11.$k", "10.20.12.$k", "10.20.13.$k"
    $etiqueta = if ($Codigo[0] -eq 'A') { 'ataque' } else { 'normal' }
    [void]$etiquetas.Add([pscustomobject]@{ escenario = $Codigo; etiqueta = $etiqueta; cuenta = $c; ip = $ip; descripcion = $Descripcion })
    & $Pasos
}

# --- 20 escenarios de ataque: se espera alerta -------------------------------------------------------------
Escenario 'A01' '5 fallos y un exito a las 10:05 (fuerza bruta, R-01 y R-02)'      { Add-Fallos 5 (Get-Hora 0 '10:05') $c $ip; Add-Acceso (Get-Hora 0 '10:05') $c $ip }
Escenario 'A02' '6 fallos y un exito a las 14:00 (R-01 y R-02)'                     { Add-Fallos 6 (Get-Hora 0 '14:00') $c $ip; Add-Acceso (Get-Hora 0 '14:00') $c $ip }
Escenario 'A03' '8 fallos y un exito a las 16:30 (R-01 y R-02)'                     { Add-Fallos 8 (Get-Hora 0 '16:30') $c $ip; Add-Acceso (Get-Hora 0 '16:30') $c $ip }
Escenario 'A04' '5 fallos y un exito a las 23:10 (R-01, R-02 y R-04)'               { Add-Fallos 5 (Get-Hora 0 '23:10') $c $ip; Add-Acceso (Get-Hora 0 '23:10') $c $ip }
Escenario 'A05' '10 fallos y un exito a las 03:00 (R-01, R-02 y R-04)'              { Add-Fallos 10 (Get-Hora 0 '03:00') $c $ip; Add-Acceso (Get-Hora 0 '03:00') $c $ip }
Escenario 'A06' '5 fallos sin exito a las 11:00 (R-01)'                             { Add-Fallos 5 (Get-Hora 0 '11:00') $c $ip }
Escenario 'A07' '12 fallos sin exito a las 15:00 (R-01)'                            { Add-Fallos 12 (Get-Hora 0 '15:00') $c $ip }
Escenario 'A08' '7 fallos sin exito a las 02:30 (R-01)'                             { Add-Fallos 7 (Get-Hora 0 '02:30') $c $ip }
Escenario 'A09' '8 fallos a 5 cuentas a las 12:00 (password spraying, R-07)'        { Add-Rociado 8 (Get-Hora 0 '12:00') (1..5 | ForEach-Object { "$c-$_" }) $ip }
Escenario 'A10' '10 fallos a 10 cuentas a las 21:00 (R-07)'                         { Add-Rociado 10 (Get-Hora 0 '21:00') (1..10 | ForEach-Object { "$c-$_" }) $ip }
Escenario 'A11' '8 fallos a 6 cuentas a las 09:00 (R-07)'                           { Add-Rociado 8 (Get-Hora 0 '09:00') (1..6 | ForEach-Object { "$c-$_" }) $ip }
Escenario 'A12' 'Exito a las 02:15 (fuera de horario, R-04)'                        { Add-Acceso (Get-Hora 0 '02:15') $c $ip }
Escenario 'A13' 'Exito a las 19:30 (R-04)'                                          { Add-Acceso (Get-Hora 0 '19:30') $c $ip }
Escenario 'A14' 'Exito a las 06:45 (R-04)'                                          { Add-Acceso (Get-Hora 0 '06:45') $c $ip }
Escenario 'A15' '3 dias desde una IP y hoy desde otra a las 11:00 (IP nueva, R-03)' { Add-Historial 3 '10:00' $c $ip2; Add-Acceso (Get-Hora 0 '11:00') $c $ip }
Escenario 'A16' '4 dias desde una IP y hoy desde otra a las 22:00 (R-03 y R-04)'    { Add-Historial 4 '10:00' $c $ip2; Add-Acceso (Get-Hora 0 '22:00') $c $ip }
Escenario 'A17' 'La cuenta entra desde 3 IP en 10 min (movimiento lateral, R-06)'   { Add-Acceso (Get-Hora 0 '10:00') $c $ip2; Add-Acceso (Get-Hora 0 '10:05') $c $ip3; Add-Acceso (Get-Hora 0 '10:10') $c $ip }
Escenario 'A18' 'La cuenta entra desde 4 IP en 12 min (R-06)'                       { Add-Acceso (Get-Hora 0 '16:00') $c $ip2; Add-Acceso (Get-Hora 0 '16:04') $c $ip3; Add-Acceso (Get-Hora 0 '16:08') $c $ip4; Add-Acceso (Get-Hora 0 '16:12') $c $ip }
Escenario 'A19' 'Exito con privilegios especiales 4672 a las 10:30 (R-05)'          { Add-Acceso (Get-Hora 0 '10:30') $c $ip -Privilegios }
Escenario 'A20' 'Caso AL-018: historial, 5 fallos, exito de noche con 4672 desde IP nueva (90)' {
    Add-Historial 3 '10:00' $c $ip2
    Add-Fallos 5 (Get-Hora 0 '22:10') $c.ToUpper() $ip
    Add-Acceso (Get-Hora 0 '22:10') $c $ip -Privilegios
}

# --- 20 escenarios normales: no se espera alerta -----------------------------------------------------------
Escenario 'N01' 'Exito a las 08:30'                                                 { Add-Acceso (Get-Hora 0 '08:30') $c $ip }
Escenario 'N02' 'Exito a las 09:45'                                                 { Add-Acceso (Get-Hora 0 '09:45') $c $ip }
Escenario 'N03' 'Exito a las 11:20'                                                 { Add-Acceso (Get-Hora 0 '11:20') $c $ip }
Escenario 'N04' 'Exito a las 13:00'                                                 { Add-Acceso (Get-Hora 0 '13:00') $c $ip }
Escenario 'N05' 'Exito a las 15:40'                                                 { Add-Acceso (Get-Hora 0 '15:40') $c $ip }
Escenario 'N06' 'Exito a las 17:30'                                                 { Add-Acceso (Get-Hora 0 '17:30') $c $ip }
Escenario 'N07' '3 dias desde la misma IP y hoy otra vez a las 10:00'               { Add-Historial 3 '09:00' $c $ip; Add-Acceso (Get-Hora 0 '10:00') $c $ip }
Escenario 'N08' '5 dias desde la misma IP y hoy otra vez a las 14:00'               { Add-Historial 5 '09:00' $c $ip; Add-Acceso (Get-Hora 0 '14:00') $c $ip }
Escenario 'N09' '7 dias desde la misma IP y hoy otra vez a las 16:00'               { Add-Historial 7 '09:00' $c $ip; Add-Acceso (Get-Hora 0 '16:00') $c $ip }
Escenario 'N10' '1 fallo y un exito a las 10:00 (contrasena mal escrita)'          { Add-Fallos 1 (Get-Hora 0 '10:00') $c $ip; Add-Acceso (Get-Hora 0 '10:00') $c $ip }
Escenario 'N11' '2 fallos y un exito a las 12:00'                                   { Add-Fallos 2 (Get-Hora 0 '12:00') $c $ip; Add-Acceso (Get-Hora 0 '12:00') $c $ip }
Escenario 'N12' '4 fallos y un exito a las 16:00 (uno menos que el umbral)'         { Add-Fallos 4 (Get-Hora 0 '16:00') $c $ip; Add-Acceso (Get-Hora 0 '16:00') $c $ip }
Escenario 'N13' '3 fallos sin exito a las 11:00'                                    { Add-Fallos 3 (Get-Hora 0 '11:00') $c $ip }
Escenario 'N14' '4 fallos sin exito a las 14:30'                                    { Add-Fallos 4 (Get-Hora 0 '14:30') $c $ip }
Escenario 'N15' '7 fallos a 4 cuentas a las 10:00 (menos que el umbral de R-07)'    { Add-Rociado 7 (Get-Hora 0 '10:00') (1..4 | ForEach-Object { "$c-$_" }) $ip }
Escenario 'N16' '8 fallos a 4 cuentas a las 15:00'                                  { Add-Rociado 8 (Get-Hora 0 '15:00') (1..4 | ForEach-Object { "$c-$_" }) $ip }
Escenario 'N17' 'La cuenta entra desde 2 IP en 10 min a las 11:00'                  { Add-Acceso (Get-Hora 0 '11:00') $c $ip2; Add-Acceso (Get-Hora 0 '11:10') $c $ip }
Escenario 'N18' 'Exito a las 17:59:30 (borde del horario)'                          { Add-Acceso (Get-Hora 0 '17:59:30') $c $ip }
Escenario 'N19' 'Exito a las 08:00:00 (borde del horario)'                          { Add-Acceso (Get-Hora 0 '08:00:00') $c $ip }
Escenario 'N20' '6 fallos locales sin conexion RDP a las 13:00'                     { for ($i = 6; $i -ge 1; $i--) { Add-Fallo (Get-Hora 0 '13:00').AddSeconds(-20 * $i) $c '127.0.0.1' -SinRed } }

function New-Lotes([string]$Componente, $Registros) {
    for ($i = 0; $i -lt $Registros.Count; $i += 400) {
        [ordered]@{ lote_id = [guid]::NewGuid().ToString(); componente = $Componente
            registros = @($Registros[$i..([Math]::Min($i + 400, $Registros.Count) - 1)]) } | ConvertTo-Json -Depth 8
    }
}

$destino = if ($SoloGuardar) { $SoloGuardar } else { $Evidencia }
[void](New-Item -ItemType Directory -Force $destino)
$archivoEtiquetas = Join-Path $destino "cp04_etiquetas_$tanda.csv"
$etiquetas | Export-Csv $archivoEtiquetas -NoTypeInformation -Encoding UTF8
Write-Host "Equipo: $env:COMPUTERNAME    Fecha: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')    Tanda: $tanda"
Write-Host "Etiquetas guardadas ANTES de enviar en $archivoEtiquetas"
Write-Host "Escenarios ubicados el $($lima.ToString('dd/MM/yyyy')) (hora de Peru): $(@($etiquetas | Where-Object etiqueta -eq 'ataque').Count) de ataque y $(@($etiquetas | Where-Object etiqueta -eq 'normal').Count) normales"
Write-Host "Registros: $($flujos.Count) conexiones de red y $($eventos.Count) eventos"
Write-Host ''

if ($SoloGuardar) {
    $n = 0
    foreach ($par in @(@('sensor', $flujos), @('colector', $eventos))) {
        foreach ($l in @(New-Lotes $par[0] $par[1])) { $n++; Set-Content (Join-Path $SoloGuardar "lote_$n.json") $l -Encoding Ascii }
    }
    Write-Host "$n lotes guardados en $SoloGuardar (no se envio nada)."
    return
}

$curl = Join-Path $env:SystemRoot 'System32\curl.exe'
$cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -like "*CN=$Nombre*" -and $_.HasPrivateKey } | Select-Object -First 1
if (-not $cert) {
    Write-Host "No encuentro el certificado $Nombre con su llave privada en el almacen Personal." -ForegroundColor Red
    if (-not $SinPausa) { Read-Host 'Pulsa Enter para cerrar' | Out-Null }
    return
}
$huella = "$(($cert.PSParentPath -split '::')[-1])\$($cert.Thumbprint)"

$fallidos = 0
function Send-Lote([string]$Titulo, [string]$Json) {
    $archivo = Join-Path $env:TEMP 'lote_cp04.json'
    $salida = Join-Path $env:TEMP 'respuesta_cp04.json'
    Set-Content -Path $archivo -Value $Json -Encoding Ascii
    Remove-Item $salida -ErrorAction SilentlyContinue
    $codigo = & $curl -sS --ssl-no-revoke --max-time 60 --cacert $CA --resolve $Resolve --cert $huella -o $salida -w '%{http_code}' `
        -H 'Content-Type: application/json' --data-binary "@$archivo" "$Base/v1/eventos"
    $texto = if (Test-Path $salida) { Get-Content $salida -Raw } else { '' }
    try { $r = $texto | ConvertFrom-Json } catch { $r = $null }
    if ($codigo -eq '200' -and $r) {
        $color = if (@($r.invalidos).Count) { 'Red' } else { 'Green' }
        Write-Host ("{0}: HTTP 200, {1} aceptados, {2} duplicados, {3} invalidos" -f $Titulo, @($r.aceptados).Count, @($r.duplicados).Count, @($r.invalidos).Count) -ForegroundColor $color
        $r.invalidos | ForEach-Object { Write-Host "  invalido: $($_.motivo)" -ForegroundColor Red }
    } else {
        $script:fallidos++
        Write-Host "${Titulo}: HTTP $codigo $texto" -ForegroundColor Red
    }
    Remove-Item $archivo, $salida -Force -ErrorAction SilentlyContinue
}

$n = 0
foreach ($l in @(New-Lotes 'sensor' $flujos)) { $n++; Send-Lote "Lote $n (conexiones de red)" $l }
foreach ($l in @(New-Lotes 'colector' $eventos)) { $n++; Send-Lote "Lote $n (eventos)" $l }
Write-Host ''
if ($fallidos) {
    Write-Host "$fallidos lote(s) no llegaron. Revisa que la ingesta de ANL-RDP este en marcha y vuelve a abrir este script." -ForegroundColor Red
} else {
    Write-Host 'Listo. Espera unos 10 segundos y, en ANL-RDP, abre cp04_matriz.sql en pgAdmin y pulsa F5.' -ForegroundColor Green
    Write-Host 'Aprueba si: deteccion de 90 % o mas, falsos positivos de 10 % o menos y A20 (AL-018) = 90.'
}
if (-not $SinPausa) { Read-Host 'Pulsa Enter para cerrar' | Out-Null }
