# Paso 5.1: prueba del motor de reglas desde WIN-RDP con registros de prueba (NO son eventos reales de Windows).
# Se abre con clic derecho > Ejecutar con PowerShell, en la consola de WIN-RDP. Envia por mTLS, como probar_correlacion.ps1,
# tres casos con cuentas y direcciones ficticias, ubicados anoche a las 22:10 (hora de Peru):
#   - AL-018: lab-07 falla 5 veces desde 10.20.10.10, entra, es una IP nueva para la cuenta, fuera de horario y con 4672;
#   - password spraying: 8 fallos a 5 cuentas (lab-11 a lab-15) desde 10.20.10.77;
#   - un acceso normal de lab-03 a las 10:00 desde la IP de siempre (no debe dar alerta).
# Cada fallo e inicio lleva su conexion de red de prueba: sin ella las reglas no cuentan el fallo como RDP.
# Los registros llevan source_key que empieza con prueba/ para poder borrarlos despues (limpiar_prueba.sql).
# No tiene contrasenas.
param(
    [string]$Base = 'https://ingesta.rdp.lab',
    [string]$Resolve = 'ingesta.rdp.lab:443:10.20.30.10',
    [string]$CA = 'C:\certificados\ca-lab.crt',
    [string]$Nombre = 'colector-WIN-RDP',
    [string]$SoloGuardar,   # carpeta donde dejar los lotes SIN enviarlos, para revisarlos
    [switch]$SinPausa
)

$tanda = Get-Date -Format 'yyyyMMdd-HHmmss'
$script:numero = 910000
$script:puerto = 51000
$script:sesion = 0x77780000

# Hora de referencia: las ultimas 22:09:55 de Peru (03:09:55 en UTC; Peru no cambia de hora) que ya pasaron hace 10 min.
$ahora = (Get-Date).ToUniversalTime()
$ref = $ahora.Date.AddHours(3).AddMinutes(9).AddSeconds(55)
if ($ref -gt $ahora.AddMinutes(-10)) { $ref = $ref.AddDays(-1) }
$a_las_10 = -43795                       # 10:00:00 del mismo dia, en segundos desde la referencia
$dos_dias = -2 * 86400

function Get-Hora([int]$Seg) { $ref.AddSeconds($Seg).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }

function New-Registro([string]$Tipo, [int]$Seg, [hashtable]$Payload) {
    $script:numero++
    [ordered]@{
        evidence_id = [guid]::NewGuid().ToString()
        source_key  = "prueba/reglas/$tanda/$($script:numero)"
        kind        = $Tipo
        ts_origen   = Get-Hora $Seg
        payload     = $Payload
    }
}

function New-Evento([int]$Id, [int]$Seg, [hashtable]$Campos) {
    New-Registro 'windows_event' $Seg (@{ event_id = $Id; canal = 'Security'; record_id = $script:numero + 1 } + $Campos)
}

$flujos = [System.Collections.ArrayList]::new()
$eventos = [System.Collections.ArrayList]::new()

# La conexion de red llega un segundo antes que el evento de Windows
function Add-Flujo([int]$Seg, [string]$Ip) {
    $script:puerto++
    [void]$flujos.Add((New-Registro 'flow' ($Seg - 1) @{ proto = 'tcp'; src_ip = $Ip; src_port = $script:puerto
        dst_ip = '10.20.20.10'; dst_port = 3389; first_ts = (Get-Hora ($Seg - 1)); last_ts = (Get-Hora ($Seg + 59)); bytes = 4096 }))
}

function Add-Fallo([int]$Seg, [string]$Cuenta, [string]$Ip) {
    Add-Flujo $Seg $Ip
    [void]$eventos.Add((New-Evento 4625 $Seg @{ LogonType = 3; TargetUserName = $Cuenta; IpAddress = $Ip; IpPort = '0'
        Status = '0xC000006D'; SubStatus = '0xC000006A' }))
}

function Add-Acceso([int]$Seg, [string]$Cuenta, [string]$Ip) {
    Add-Flujo $Seg $Ip
    $script:sesion++
    $id = '0x{0:X}' -f $script:sesion
    [void]$eventos.Add((New-Evento 4624 $Seg @{ LogonType = 10; TargetUserName = $Cuenta; IpAddress = $Ip; IpPort = '0'
        TargetLogonId = $id }))
    $id
}

# AL-018. Historial: lab-07 entro tres veces hace dos dias, a las 10:00, desde 10.20.10.99
foreach ($m in 0, 300, 600) { [void](Add-Acceso ($dos_dias + $a_las_10 + $m) 'lab-07' '10.20.10.99') }
foreach ($s in 0, 20, 40, 60, 80) { Add-Fallo $s 'LAB-07' '10.20.10.10' }
$id = Add-Acceso 300 'lab-07' '10.20.10.10'
[void]$eventos.Add((New-Evento 4672 301 @{ SubjectLogonId = $id; PrivilegeList = 'SeDebugPrivilege' }))

# Password spraying una hora antes: 8 fallos a 5 cuentas desde 10.20.10.77, uno cada 40 s
$cuentas = 'lab-11', 'lab-12', 'lab-13', 'lab-14', 'lab-15', 'lab-11', 'lab-12', 'lab-13'
for ($i = 0; $i -lt $cuentas.Count; $i++) { Add-Fallo (-3600 + 40 * $i) $cuentas[$i] '10.20.10.77' }

# Acceso normal: lab-03 entra a las 10:00 desde la IP de siempre
foreach ($m in 0, 300, 600) { [void](Add-Acceso ($dos_dias + $a_las_10 + $m) 'lab-03' '10.20.10.10') }
[void](Add-Acceso $a_las_10 'lab-03' '10.20.10.10')

function New-Lote([string]$Componente, $Registros) {
    [ordered]@{ lote_id = [guid]::NewGuid().ToString(); componente = $Componente; registros = @($Registros) } | ConvertTo-Json -Depth 8
}

if ($SoloGuardar) {
    Set-Content (Join-Path $SoloGuardar 'lote_flujos.json') (New-Lote 'sensor' $flujos) -Encoding Ascii
    Set-Content (Join-Path $SoloGuardar 'lote_eventos.json') (New-Lote 'colector' $eventos) -Encoding Ascii
    Write-Host "Lotes guardados en $SoloGuardar (no se envio nada)."
    return
}

$curl = Join-Path $env:SystemRoot 'System32\curl.exe'
Write-Host "Equipo: $env:COMPUTERNAME    Fecha: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
Write-Host "Casos ubicados el $($ref.AddHours(-5).ToString('dd/MM/yyyy')) a las 22:10 (hora de Peru)"
Write-Host ''

$cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -like "*CN=$Nombre*" -and $_.HasPrivateKey } |
    Select-Object -First 1
if (-not $cert) {
    Write-Host "No encuentro el certificado $Nombre con su llave privada en el almacen Personal." -ForegroundColor Red
    if (-not $SinPausa) { Read-Host 'Pulsa Enter para cerrar' | Out-Null }
    return
}
$almacen = ($cert.PSParentPath -split '::')[-1]
$huella = "$almacen\$($cert.Thumbprint)"

function Send-Lote([string]$Titulo, [string]$Json) {
    $archivo = Join-Path $env:TEMP 'lote_prueba.json'
    $salida = Join-Path $env:TEMP 'respuesta_ingesta.json'
    Set-Content -Path $archivo -Value $Json -Encoding Ascii
    Write-Host $Titulo -ForegroundColor Yellow
    $codigo = & $curl -sS --ssl-no-revoke --cacert $CA --resolve $Resolve --cert $huella -o $salida -w '%{http_code}' `
        -H 'Content-Type: application/json' --data-binary "@$archivo" "$Base/v1/eventos"
    Write-Host "HTTP $codigo" -ForegroundColor Cyan
    if (Test-Path $salida) {
        $texto = Get-Content $salida -Raw
        try {
            $r = $texto | ConvertFrom-Json
            Write-Host "aceptados: $(@($r.aceptados).Count)   duplicados: $(@($r.duplicados).Count)   invalidos: $(@($r.invalidos).Count)"
            $r.invalidos | ForEach-Object { Write-Host "  invalido: $($_.motivo)" -ForegroundColor Red }
        } catch { Write-Host $texto }
        Remove-Item $salida -Force
    }
    Remove-Item $archivo -Force -ErrorAction SilentlyContinue
    Write-Host ''
}

Send-Lote "--- 1. Conexiones de red de prueba ($($flujos.Count)) ---" (New-Lote 'sensor' $flujos)
Send-Lote "--- 2. Eventos de prueba ($($eventos.Count)) ---" (New-Lote 'colector' $eventos)

Write-Host 'Ahora, en ANL-RDP: espera unos segundos y ejecuta en pgAdmin los bloques de consultar_alertas.sql.' -ForegroundColor Green
Write-Host 'Se esperan 2 alertas: lab-07 desde 10.20.10.10 con 90 (Critica, R-01 a R-05)'
Write-Host 'y 5 cuentas desde 10.20.10.77 con 55 (Alta, R-07). El acceso de lab-03 no debe dar alerta.'
if (-not $SinPausa) { Read-Host 'Pulsa Enter para cerrar' | Out-Null }
