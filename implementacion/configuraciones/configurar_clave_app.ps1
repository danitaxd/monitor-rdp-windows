# Paso 4.3: guarda la contrasena de rdp_app para que la aplicacion de ingesta entre a PostgreSQL.
# Se abre con clic derecho > Ejecutar con PowerShell, en la consola de ANL-RDP. Pide la contrasena en una ventana.
# La contrasena NO esta en este archivo ni en el codigo: se escribe en C:\rdp\app\pgpass.conf (formato estandar de
# PostgreSQL, lo lee la biblioteca de conexion con la variable PGPASSFILE) y solo la leen tu usuario, Administradores y SYSTEM.
# Despues comprueba la conexion y muestra con que usuario entro (no muestra la contrasena).
param(
    [string]$Destino = 'C:\rdp\app\pgpass.conf',
    [string]$Servidor = '127.0.0.1',
    [int]$Puerto = 5432,
    [string]$Base = 'rdp_monitor',
    [string]$Usuario = 'rdp_app',
    [string]$Python = 'C:\Program Files\Python312\python.exe',
    [securestring]$Clave,
    [switch]$SinPausa
)

$ErrorActionPreference = 'Stop'
try {
    if (-not $Clave) {
        $cred = Get-Credential -UserName $Usuario -Message "Contrasena de $Usuario en PostgreSQL (la misma que se puso al crear el rol)"
        if (-not $cred) { throw 'Se cancelo la ventana. No se guardo nada.' }
        $Clave = $cred.Password
    }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Clave)
    try { $texto = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    if (-not $texto) { throw 'La contrasena esta vacia. No se guardo nada.' }

    # En este formato \ y : se escriben con una barra delante
    $campo = $texto.Replace('\', '\\').Replace(':', '\:')
    $linea = "${Servidor}:${Puerto}:${Base}:${Usuario}:${campo}"
    $carpeta = Split-Path $Destino
    New-Item -ItemType Directory -Force $carpeta | Out-Null
    [IO.File]::WriteAllText($Destino, $linea + "`n", (New-Object Text.UTF8Encoding $false))
    $texto = $null; $campo = $null; $linea = $null

    # Solo el usuario actual, Administradores y SYSTEM (por SID, funciona en cualquier idioma de Windows)
    $yo = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    icacls $Destino /inheritance:r /grant:r "*${yo}:(R,W)" '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' | Out-Null
    Write-Host "Contrasena guardada en $Destino (solo la leen tu usuario, Administradores y SYSTEM)." -ForegroundColor Green

    if (Test-Path $Python) {
        Write-Host "Probando la conexion a $Base como $Usuario ..."
        $env:PGPASSFILE = $Destino
        $codigo = "import psycopg; c = psycopg.connect(host='$Servidor', port=$Puerto, dbname='$Base', user='$Usuario', connect_timeout=5); print('Conexion correcta: usuario', c.execute('select current_user').fetchone()[0], 'en la base', c.execute('select current_database()').fetchone()[0])"
        & $Python -c $codigo
        if ($LASTEXITCODE -ne 0) { Write-Host 'La conexion fallo: revisa la contrasena (vuelve a ejecutar este archivo) y que el servicio postgresql-16 este en marcha.' -ForegroundColor Red }
    } else {
        Write-Host "No encuentro Python en $Python; no se probo la conexion." -ForegroundColor Yellow
    }
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
}
if (-not $SinPausa) { Read-Host 'Pulsa Enter para cerrar' | Out-Null }
