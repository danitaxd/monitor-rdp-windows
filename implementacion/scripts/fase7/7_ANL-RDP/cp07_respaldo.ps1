# CP-07: respaldo con pg_dump -Fc, su SHA-256, restauracion en una base aislada (rdp_restaurada) y consultas de control,
# todo cronometrado. Se abre con cp07_respaldo.bat en la consola de ANL-RDP. Pide la contrasena de postgres una vez
# (no se muestra ni se guarda: solo vive mientras corre el script). No toca rdp_monitor: solo la lee.
# La reversion de una regla (la otra mitad de CP-07) se hace en el tablero, en Reglas, con cronometro.
param(
    [string]$Bin = 'C:\Program Files\PostgreSQL\16\bin',
    [string]$Servidor = '127.0.0.1',
    [int]$Puerto = 5432,
    [string]$Base = 'rdp_monitor',
    [string]$Copia = 'rdp_restaurada',
    [string]$Respaldos = 'C:\respaldos',
    [string]$Evidencia = 'C:\evidencia',
    [switch]$SinPausa,
    [switch]$SoloFunciones
)
$ErrorActionPreference = 'Stop'
$Tablas = 'evidence', 'evidence_rejected', 'work_queue', 'flow', 'attempt', 'session', 'evidence_link',
          'rule', 'rule_vigente', 'alert', 'alert_rule', 'app_user', 'audit_log'
$fecha = Get-Date -Format 'yyyyMMdd-HHmmss'
$notas = [System.Collections.ArrayList]::new()
function Write-Nota([string]$Texto, [string]$Color = 'Gray') {
    $linea = "$(Get-Date -Format 'HH:mm:ss')  $Texto"
    [void]$notas.Add($linea)
    Write-Host $linea -ForegroundColor $Color
}
# La carpeta dada si tiene pg_dump; si no, la carpeta bin del servicio de PostgreSQL (su PathName es la ruta real)
function Get-BinPostgres([string]$Carpeta, [string[]]$Servicios, [string]$Programa = 'pg_dump.exe') {
    if (Test-Path (Join-Path $Carpeta $Programa)) { return $Carpeta }
    foreach ($s in $Servicios) { if ($s -match '^"?(.+?\\bin)\\pg_ctl\.exe') { return $Matches[1] } }
    $Carpeta
}
function Invoke-Pg([string]$Programa, [string[]]$Argumentos) {
    $ErrorActionPreference = 'Continue'   # los avisos (NOTICE) salen por stderr; lo que cuenta es el codigo de salida
    $salida = & (Join-Path $binPg $Programa) @('-h', $Servidor, '-p', $Puerto, '-U', 'postgres') @Argumentos 2>&1
    if ($LASTEXITCODE -ne 0) { throw "$Programa fallo (codigo $LASTEXITCODE): $($salida -join ' ')" }
    $salida
}
function Get-Conteos([string]$Db) {
    $sql = ($Tablas | ForEach-Object { "SELECT '$_', count(*) FROM $_" }) -join ' UNION ALL '
    $r = [ordered]@{}
    foreach ($l in (Invoke-Pg 'psql.exe' @('-d', $Db, '-At', '-F', '|', '-c', $sql))) { $t, $n = "$l" -split '\|'; $r[$t] = [long]$n }
    $r
}
if ($SoloFunciones) { return }   # las pruebas solo cargan las funciones

$binPg = Get-BinPostgres $Bin @(Get-CimInstance Win32_Service -Filter "Name LIKE 'postgresql%'" -ErrorAction SilentlyContinue | ForEach-Object PathName)
Write-Nota "PostgreSQL en $binPg"
$propia =-not ($env:PGPASSWORD -or $env:PGPASSFILE)
try {
    if ($propia) {
        $segura = Read-Host 'Contrasena de postgres (no se ve al escribir)' -AsSecureString
        $env:PGPASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($segura))
    }
    [void](New-Item -ItemType Directory -Force $Respaldos, $Evidencia)
    $archivo = Join-Path $Respaldos "${Base}_$fecha.dump"
    $reloj = [Diagnostics.Stopwatch]::StartNew()

    Write-Nota "1. pg_dump -Fc de $Base"
    Invoke-Pg 'pg_dump.exe' @('-d', $Base, '-Fc', '-f', $archivo) | Out-Null
    $hash = (Get-FileHash $archivo -Algorithm SHA256).Hash
    Write-Nota ("   {0} ({1:N1} MB) en {2:N1} s" -f $archivo, ((Get-Item $archivo).Length / 1MB), $reloj.Elapsed.TotalSeconds)
    Write-Nota "   SHA-256 $hash"
    $original = Get-Conteos $Base

    Write-Nota "2. Restaurar en la base aislada $Copia (se borra y se crea de nuevo)"
    Invoke-Pg 'dropdb.exe' @('--if-exists', $Copia) | Out-Null
    Invoke-Pg 'createdb.exe' @('-O', 'rdp_owner', $Copia) | Out-Null
    Invoke-Pg 'pg_restore.exe' @('-d', $Copia, '--exit-on-error', $archivo) | Out-Null
    Write-Nota ("   restaurada a los {0:N1} s" -f $reloj.Elapsed.TotalSeconds)

    Write-Nota '3. Consultas de control (filas por tabla en la original y en la restaurada)'
    $restaurada = Get-Conteos $Copia
    $distintas = 0
    foreach ($t in $Tablas) {
        $igual = $original[$t] -eq $restaurada[$t]
        if (-not $igual) { $distintas++ }
        Write-Nota ("   {0,-18} {1,8} {2,8}  {3}" -f $t, $original[$t], $restaurada[$t], $(if ($igual) { 'igual' } else { 'DISTINTO' })) $(if ($igual) { 'Gray' } else { 'Red' })
    }
    $reloj.Stop()
    $color = if ($distintas) { 'Red' } else { 'Green' }
    Write-Nota ("Tiempo total de respaldo, restauracion y control (RTO medido): {0:mm\:ss}  - {1} tabla(s) distintas" -f $reloj.Elapsed, $distintas) $color
    Write-Nota 'Nota: si la ingesta esta en marcha pueden llegar registros entre el respaldo y el conteo; para la prueba, pararla antes.'
} catch {
    Write-Nota "ERROR: $($_.Exception.Message)" 'Red'
} finally {
    if ($propia) { Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue }
}
$resumen = Join-Path $Evidencia "cp07_respaldo_$fecha.txt"
@("CP-07 en $env:COMPUTERNAME, base $Base") + $notas | Set-Content $resumen -Encoding UTF8
Write-Host "Resumen guardado en $resumen"
if (-not $SinPausa) { Read-Host 'Pulsa Enter para cerrar' | Out-Null }
