# Paso 4.3: prueba de la ingesta desde WIN-RDP con registros de prueba (no son eventos reales de Windows).
# Se abre con clic derecho > Ejecutar con PowerShell, en la consola de WIN-RDP.
# Hace cuatro cosas, siempre por mTLS y con el certificado del colector:
#   0. /health/db: la aplicacion entra a PostgreSQL y reconoce al equipo por su certificado.
#   1. Envia un lote con 3 registros validos y 1 invalido (con CommandLine, que no se conserva).
#   2. Envia otra vez los mismos 3 registros validos: deben salir como duplicados (no se guardan dos veces).
#   3. Envia un latido (estado de la fuente).
# Los registros de prueba llevan source_key que empieza con prueba/ para poder borrarlos despues (limpiar_prueba.sql).
# No tiene contrasenas.
param(
    [string]$Base = 'https://ingesta.rdp.lab',
    [string]$Resolve = 'ingesta.rdp.lab:443:10.20.30.10',
    [string]$CA = 'C:\certificados\ca-lab.crt',
    [string]$Nombre = 'colector-WIN-RDP',
    [switch]$SinPausa
)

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
Write-Host "Certificado de cliente: $($cert.Subject)  (almacen $almacen)"
Write-Host ''

# Llama a la API y muestra el codigo HTTP y la respuesta ordenada. $Archivo: JSON a enviar (POST) o nada (GET).
function Invoke-Ingesta {
    param([string]$Ruta, [string]$Archivo)
    $salida = Join-Path $env:TEMP 'respuesta_ingesta.json'
    $opciones = @('-sS', '--ssl-no-revoke', '--cacert', $CA, '--resolve', $Resolve, '--cert', $ref, '-o', $salida, '-w', '%{http_code}')
    if ($Archivo) { $opciones += @('-H', 'Content-Type: application/json', '--data-binary', "@$Archivo") }
    $opciones += "$Base$Ruta"
    $verbo = if ($Archivo) { 'POST' } else { 'GET' }
    Write-Host "$verbo $Ruta"
    $codigo = & $curl @opciones
    Write-Host "HTTP $codigo" -ForegroundColor Cyan
    if (Test-Path $salida) {
        $texto = Get-Content $salida -Raw
        try { ($texto | ConvertFrom-Json | ConvertTo-Json -Depth 8) | Write-Host } catch { Write-Host $texto }
        Remove-Item $salida -Force
    }
    Write-Host ''
}

function New-Registro {
    param([int]$EventId, [int]$RecordId, [string]$Clave, [hashtable]$Extra = @{})
    $payload = @{ event_id = $EventId; canal = 'Prueba'; record_id = $RecordId } + $Extra
    return [ordered]@{
        evidence_id = [guid]::NewGuid().ToString()
        source_key  = "prueba/$Clave"
        kind        = 'windows_event'
        ts_origen   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        payload     = $payload
    }
}

Write-Host '--- 0. La aplicacion entra a PostgreSQL y reconoce al equipo ---' -ForegroundColor Yellow
Invoke-Ingesta -Ruta '/health/db'

$tanda = Get-Date -Format 'yyyyMMdd-HHmmss'
$validos = @(
    (New-Registro -EventId 4624 -RecordId 900001 -Clave "$tanda/1" -Extra @{ LogonType = 10; IpAddress = '10.20.10.10' }),
    (New-Registro -EventId 4647 -RecordId 900002 -Clave "$tanda/2"),
    (New-Registro -EventId 4634 -RecordId 900003 -Clave "$tanda/3")
)
$invalido = New-Registro -EventId 4688 -RecordId 900004 -Clave "$tanda/4" -Extra @{ CommandLine = 'no se debe guardar' }
$archivo = Join-Path $env:TEMP 'lote_prueba.json'

Write-Host '--- 1. Lote con 3 registros validos y 1 invalido (debe aceptar 3 e invalidar 1) ---' -ForegroundColor Yellow
$lote1 = [ordered]@{ lote_id = [guid]::NewGuid().ToString(); componente = 'colector'; registros = @($validos + $invalido) }
Set-Content -Path $archivo -Value ($lote1 | ConvertTo-Json -Depth 8) -Encoding Ascii
Invoke-Ingesta -Ruta '/v1/eventos' -Archivo $archivo

Write-Host '--- 2. Los mismos 3 registros otra vez (deben salir como duplicados) ---' -ForegroundColor Yellow
$lote2 = [ordered]@{ lote_id = [guid]::NewGuid().ToString(); componente = 'colector'; registros = @($validos) }
Set-Content -Path $archivo -Value ($lote2 | ConvertTo-Json -Depth 8) -Encoding Ascii
Invoke-Ingesta -Ruta '/v1/eventos' -Archivo $archivo

Write-Host '--- 3. Latido del colector ---' -ForegroundColor Yellow
Set-Content -Path $archivo -Value '{"componente":"colector"}' -Encoding Ascii
Invoke-Ingesta -Ruta '/v1/latido' -Archivo $archivo
Remove-Item $archivo -Force -ErrorAction SilentlyContinue

if (-not $SinPausa) { Read-Host 'Pulsa Enter para cerrar' | Out-Null }
