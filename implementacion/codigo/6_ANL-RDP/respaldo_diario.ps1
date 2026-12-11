# Respaldo diario de rdp_monitor: lo corre la tarea "Monitor RDP - respaldo" a las 2:00 (la crea crear_tareas.bat).
# pg_dump -Fc a C:\respaldos con su SHA-256 al lado, y borra los respaldos diarios de mas de 7 dias.
# La contrasena de rdp_owner esta en C:\rdp\respaldo\pgpass.conf, no en este archivo. Lo que pasa queda en C:\rdp\logs\respaldo.log.
param(
    [string]$Respaldos = 'C:\respaldos',
    [int]$Dias = 7,
    [string]$Usuario = 'rdp_owner',
    [string]$Base = 'rdp_monitor',
    [int]$Puerto = 5432,
    [string]$ClaveArchivo = 'C:\rdp\respaldo\pgpass.conf',
    [string]$Log = 'C:\rdp\logs\respaldo.log',
    [string]$Bin   # carpeta de pg_dump; si no se da, la del servicio de PostgreSQL
)
$ErrorActionPreference = 'Stop'
function Write-Log([string]$Texto) { "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $Texto" | Add-Content $Log -Encoding UTF8 }
New-Item -ItemType Directory -Force $Respaldos, (Split-Path $Log) | Out-Null
try {
    if (-not $Bin) {
        $Bin = Get-CimInstance Win32_Service -Filter "Name LIKE 'postgresql%'" |
            ForEach-Object { if ($_.PathName -match '^"?(.+?\\bin)\\pg_ctl\.exe') { $Matches[1] } } | Select-Object -First 1
        if (-not $Bin) { throw 'no encuentro el servicio de PostgreSQL' }
    }
    $env:PGPASSFILE = $ClaveArchivo
    # prefijo propio: asi nunca borra los respaldos de CP-07 que estan en la misma carpeta
    $archivo = Join-Path $Respaldos ("diario_{0}_{1}.dump" -f $Base, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $ErrorActionPreference = 'Continue'   # los avisos de pg_dump salen por stderr; cuenta el codigo de salida
    $salida = & (Join-Path $Bin 'pg_dump.exe') -h 127.0.0.1 -p $Puerto -U $Usuario -d $Base -Fc -w -f $archivo 2>&1
    $ErrorActionPreference = 'Stop'
    if ($LASTEXITCODE -ne 0) { Remove-Item $archivo -ErrorAction SilentlyContinue; throw "pg_dump fallo (codigo $LASTEXITCODE): $($salida -join ' ')" }
    $hash = (Get-FileHash $archivo -Algorithm SHA256).Hash
    "$hash  $(Split-Path $archivo -Leaf)" | Set-Content "$archivo.sha256" -Encoding ASCII
    Write-Log ("ok {0} ({1:N1} MB) SHA-256 {2}" -f $archivo, ((Get-Item $archivo).Length / 1MB), $hash)
    Get-ChildItem $Respaldos -Filter "diario_${Base}_*" | Where-Object LastWriteTime -lt (Get-Date).AddDays(-$Dias) |
        ForEach-Object { Remove-Item $_.FullName; Write-Log "borrado por antiguo: $($_.Name)" }
} catch {
    Write-Log "ERROR $($_.Exception.Message)"
    exit 1
}
