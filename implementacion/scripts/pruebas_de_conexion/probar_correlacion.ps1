# Paso 4.4: prueba del correlador desde WIN-RDP con registros de prueba (NO son eventos reales de Windows).
# Se abre con clic derecho > Ejecutar con PowerShell, en la consola de WIN-RDP. Envia por mTLS, como probar_ingesta.ps1:
#   - una sesion de lab-02 completa: inicio, programa abierto, desconexion, reconexion y cierre;
#   - un inicio de lab-01 con DOS conexiones de red compatibles (debe quedar "pendiente").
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

$canalLsm = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
$ahora = (Get-Date).ToUniversalTime()
$tanda = Get-Date -Format 'yyyyMMdd-HHmmss'
$script:numero = 900000

# Segundos contados desde hace 15 minutos
function Get-Hora([int]$Seg) { $ahora.AddSeconds($Seg - 900).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }

function New-Registro([string]$Tipo, [int]$Seg, [hashtable]$Payload) {
    $script:numero++
    [ordered]@{
        evidence_id = [guid]::NewGuid().ToString()
        source_key  = "prueba/correlador/$tanda/$($script:numero)"
        kind        = $Tipo
        ts_origen   = Get-Hora $Seg
        payload     = $Payload
    }
}

function New-Evento([int]$Id, [string]$Canal, [int]$Seg, [hashtable]$Campos) {
    New-Registro 'windows_event' $Seg (@{ event_id = $Id; canal = $Canal; record_id = $script:numero + 1 } + $Campos)
}

function New-Flujo([int]$Seg, [int]$PuertoOrigen) {
    New-Registro 'flow' $Seg @{ proto = 'tcp'; src_ip = '10.20.10.10'; src_port = $PuertoOrigen; dst_ip = '10.20.20.10'
        dst_port = 3389; first_ts = (Get-Hora $Seg); last_ts = (Get-Hora ($Seg + 60)); bytes = 4096 }
}

$s1 = @{ SessionID = 77; User = 'WIN-RDP\lab-02'; Address = '10.20.10.10' }
$v1 = @{ AccountName = 'lab-02'; LogonID = '0x77770001'; ClientName = 'CLI-RDP'; ClientAddress = '10.20.10.10' }

$flujos = @( (New-Flujo 0 50001), (New-Flujo 598 50002), (New-Flujo 599 50003) )
$eventos = @(
    # sesion completa de lab-02
    (New-Evento 4624 'Security' 1 @{ LogonType = 10; TargetUserName = 'lab-02'; IpAddress = '10.20.10.10'; IpPort = '0'; TargetLogonId = '0x77770001' }),
    (New-Evento 21 $canalLsm 4 $s1),
    (New-Evento 4688 'Security' 60 @{ NewProcessName = 'C:\Windows\System32\notepad.exe'; SubjectLogonId = '0x77770001'; TargetLogonId = '0x0' }),
    (New-Evento 4779 'Security' 121 $v1),
    (New-Evento 24 $canalLsm 121 $s1),
    (New-Evento 4778 'Security' 181 $v1),
    (New-Evento 25 $canalLsm 181 $s1),
    (New-Evento 4647 'Security' 301 @{ TargetUserName = 'lab-02'; TargetLogonId = '0x77770001' }),
    (New-Evento 23 $canalLsm 301 $s1),
    # caso ambiguo: dos conexiones de red compatibles con un solo inicio
    (New-Evento 4624 'Security' 600 @{ LogonType = 10; TargetUserName = 'lab-01'; IpAddress = '10.20.10.10'; IpPort = '0'; TargetLogonId = '0x77770002' }),
    (New-Evento 21 $canalLsm 603 @{ SessionID = 78; User = 'WIN-RDP\lab-01'; Address = '10.20.10.10' })
)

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
$ref = "$almacen\$($cert.Thumbprint)"

function Send-Lote([string]$Titulo, [string]$Json) {
    $archivo = Join-Path $env:TEMP 'lote_prueba.json'
    $salida = Join-Path $env:TEMP 'respuesta_ingesta.json'
    Set-Content -Path $archivo -Value $Json -Encoding Ascii
    Write-Host $Titulo -ForegroundColor Yellow
    $codigo = & $curl -sS --ssl-no-revoke --cacert $CA --resolve $Resolve --cert $ref -o $salida -w '%{http_code}' `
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

Send-Lote '--- 1. Conexiones de red de prueba (3) ---' (New-Lote 'sensor' $flujos)
Send-Lote '--- 2. Eventos de prueba (11) ---' (New-Lote 'colector' $eventos)

Write-Host 'Ahora, en ANL-RDP: espera unos segundos y ejecuta en pgAdmin los bloques de consultar_correlacion.sql.' -ForegroundColor Green
Write-Host 'Se espera: sesion de lab-02 cerrada, 2 tramos y 240 segundos activos; el inicio de lab-01 "pendiente" con 2 conexiones.'
if (-not $SinPausa) { Read-Host 'Pulsa Enter para cerrar' | Out-Null }
