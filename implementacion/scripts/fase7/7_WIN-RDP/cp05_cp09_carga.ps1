# CP-05 y CP-09: genera 50 registros por segundo durante 10 minutos (30 000) y los deja en la cola del colector real
# (C:\rdp\colector\cola\colector), que es quien los envia por mTLS. El colector tiene que estar en marcha.
#   -Prueba CP05: antes de generar bloquea en el Firewall de WIN-RDP la salida a 10.20.30.10:443 (corte de HTTPS),
#                 y al terminar los 10 minutos lo quita: la cola se acumula y despues se vacia.
#   -Prueba CP09: sin corte (rendimiento normal; en ANL-RDP debe estar corriendo cp09_sondeo.bat).
# Los registros son eventos 4634 de prueba (cuenta ficticia "carga") con source_key prueba/carga/...: no crean intentos
# ni alertas y se borran con limpiar_prueba.sql. Se abre desde cp05_corte_y_carga.bat o cp09_carga.bat (como administrador).
param(
    [ValidateSet('CP05', 'CP09')][string]$Prueba = 'CP09',
    [int]$PorSegundo = 50,
    [int]$Minutos = 10,
    [string]$Carpeta = 'C:\rdp\colector',
    [string]$Ingesta = '10.20.30.10',
    [string]$Evidencia = 'C:\evidencia',
    [int]$EsperaMaxMin = 30,
    [switch]$SinColector,   # solo para probar el generador sin el colector (no espera a que se vacie la cola)
    [switch]$SinPausa
)
$ErrorActionPreference = 'Stop'
$Regla = 'CP-05 corte HTTPS'
$tanda = Get-Date -Format 'yyyyMMdd-HHmmss'
$cola = Join-Path $Carpeta 'cola\colector'
$Utf8 = New-Object System.Text.UTF8Encoding($false)
$notas = [System.Collections.ArrayList]::new()

function Write-Nota([string]$Texto, [string]$Color = 'Gray') {
    $linea = "$(Get-Date -Format 'HH:mm:ss')  $Texto"
    [void]$notas.Add($linea)
    Write-Host $linea -ForegroundColor $Color
}
function Get-Pendientes { @(Get-ChildItem $cola -Filter '*.jsonl' -ErrorAction SilentlyContinue).Count }
function Stop-Script([string]$Motivo) {
    Write-Host $Motivo -ForegroundColor Red
    if (-not $SinPausa) { Read-Host 'Pulsa Enter para cerrar' | Out-Null }
    exit 1
}

# Un archivo de la cola por segundo, con el mismo nombre y la misma escritura que usa el colector (aparte y luego renombrar)
function Add-Segundo([int]$Segundo) {
    $ahora = [DateTime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'")
    $sb = New-Object System.Text.StringBuilder
    for ($j = 0; $j -lt $PorSegundo; $j++) {
        $n = $Segundo * $PorSegundo + $j + 1
        [void]$sb.Append('{"evidence_id":"').Append([guid]::NewGuid()).Append('","source_key":"prueba/carga/').Append("$Prueba/$tanda/$n")
        [void]$sb.Append('","kind":"windows_event","ts_origen":"').Append($ahora).Append('","payload":{"event_id":4634,"canal":"Security","record_id":')
        [void]$sb.Append(900000000 + $n).Append(',"LogonType":10,"TargetUserName":"carga","TargetLogonId":"0x').Append((0x50000000 + $n).ToString('X')).Append('"}}').Append("`n")
    }
    $ruta = Join-Path $cola ('{0:D19}_{1}.jsonl' -f [DateTime]::UtcNow.Ticks, [guid]::NewGuid())
    [System.IO.File]::WriteAllText("$ruta.tmp", $sb.ToString(), $Utf8)
    [System.IO.File]::Move("$ruta.tmp", $ruta)
}

# --- comprobaciones --------------------------------------------------------------------------------------
if (-not $SinColector) {
    $pidArchivo = Join-Path $Carpeta 'colector.pid'
    $vivo = (Test-Path $pidArchivo) -and (Get-Process -Id ([int](Get-Content $pidArchivo -Raw).Trim()) -ErrorAction SilentlyContinue)
    if (-not $vivo) { Stop-Script 'El colector no esta en marcha. Abre primero iniciar_colector.bat (como administrador).' }
}
[void](New-Item -ItemType Directory -Force $cola, $Evidencia)
Get-NetFirewallRule -DisplayName $Regla -ErrorAction SilentlyContinue | Remove-NetFirewallRule   # restos de una prueba cortada

Write-Host "Equipo: $env:COMPUTERNAME    Prueba: $Prueba    Tanda: $tanda"
Write-Host "Se generan $PorSegundo registros por segundo durante $Minutos min: $($PorSegundo * 60 * $Minutos) en total."
Write-Host 'No cierres esta ventana hasta que diga "Terminado".'
Write-Host ''
$total = $PorSegundo * 60 * $Minutos
$antes = Get-Pendientes

try {
    if ($Prueba -eq 'CP05') {
        New-NetFirewallRule -DisplayName $Regla -Direction Outbound -Action Block -Protocol TCP -RemoteAddress $Ingesta -RemotePort 443 | Out-Null
        Write-Nota "Corte de HTTPS: bloqueada la salida a ${Ingesta}:443" 'Yellow'
    }
    Write-Nota "Inicio de la generacion (archivos ya en la cola: $antes)"
    $inicio = [Diagnostics.Stopwatch]::StartNew()
    for ($s = 0; $s -lt 60 * $Minutos; $s++) {
        $espera = $s * 1000 - $inicio.ElapsedMilliseconds
        if ($espera -gt 0) { Start-Sleep -Milliseconds $espera }
        Add-Segundo $s
        if (($s + 1) % 60 -eq 0) { Write-Nota ("{0} min: {1} registros generados, {2} archivos en la cola" -f (($s + 1) / 60), (($s + 1) * $PorSegundo), (Get-Pendientes)) }
    }
    Write-Nota ("Fin de la generacion: {0} registros en {1:N0} s" -f $total, $inicio.Elapsed.TotalSeconds)
} finally {
    if (Get-NetFirewallRule -DisplayName $Regla -ErrorAction SilentlyContinue) {
        Get-NetFirewallRule -DisplayName $Regla | Remove-NetFirewallRule
        Write-Nota "Retorno de HTTPS: quitado el bloqueo (archivos en la cola: $(Get-Pendientes))" 'Yellow'
    }
}

if (-not $SinColector) {
    $limite = (Get-Date).AddMinutes($EsperaMaxMin)
    while ((Get-Pendientes) -gt 0 -and (Get-Date) -lt $limite) {
        Write-Host "  quedan $(Get-Pendientes) archivos en la cola..."
        Start-Sleep -Seconds 10
    }
    if (Get-Pendientes) { Write-Nota "La cola NO se vacio en $EsperaMaxMin min: quedan $(Get-Pendientes) archivos" 'Red' }
    else { Write-Nota 'Cola vacia: el colector envio todo' 'Green' }
}

$resumen = Join-Path $Evidencia "$($Prueba.ToLower())_carga_$tanda.txt"
@("$Prueba en $env:COMPUTERNAME, tanda $tanda, $total registros (source_key prueba/carga/$Prueba/$tanda/...)") + $notas |
    Set-Content $resumen -Encoding UTF8
Write-Host ''
Write-Host "Terminado. Resumen guardado en $resumen" -ForegroundColor Green
Write-Host 'Ahora, en ANL-RDP: abre cp05_cp09_resultados.sql en pgAdmin y pulsa F5.'
if (-not $SinPausa) { Read-Host 'Pulsa Enter para cerrar' | Out-Null }
