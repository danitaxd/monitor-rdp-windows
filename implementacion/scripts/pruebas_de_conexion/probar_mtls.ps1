# Paso 4.2 de la guia: probar el mTLS desde WIN-RDP contra el servidor de ingesta (nginx en ANL-RDP).
# Se abre con clic derecho > Ejecutar con PowerShell, en la consola de WIN-RDP.
# Hace tres cosas: muestra los nombres del certificado del servidor, prueba SIN certificado de cliente
# (debe rechazar) y prueba CON el del colector (debe responder).
# Se llama al servidor por su nombre (ingesta.rdp.lab), que es el que lleva su certificado, y --resolve
# le dice a curl que ese nombre es 10.20.30.10. No se cambia el archivo hosts ni nada del sistema.
# Requisito: el certificado del colector (colector-cliente.pfx) ya esta importado en el almacen Personal.
# No tiene contrasenas.
param(
    [string]$Url = 'https://ingesta.rdp.lab/health',
    [string]$Resolve = 'ingesta.rdp.lab:443:10.20.30.10',
    [string]$CA = 'C:\certificados\ca-lab.crt',
    [string]$Nombre = 'colector-WIN-RDP',
    [switch]$SinPausa
)

$curl = Join-Path $env:SystemRoot 'System32\curl.exe'
$partes = $Resolve -split ':'
$hostServidor = $partes[0]
$puerto = [int]$partes[1]
$ipServidor = $partes[2]

Write-Host "Equipo: $env:COMPUTERNAME    Fecha: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss')"
Write-Host "curl: $((& $curl --version | Select-Object -First 1))"
$caInstalada = Get-ChildItem Cert:\CurrentUser\Root -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -like '*CN=CA Laboratorio RDP*' } | Select-Object -First 1
if ($caInstalada) {
    Write-Host "CA de laboratorio en Raiz de confianza del usuario: SI (huella $($caInstalada.Thumbprint))"
} else {
    Write-Host 'CA de laboratorio en Raiz de confianza del usuario: NO'
}
Write-Host ''

# 0. Nombres que trae el certificado del servidor (la conexion no necesita certificado de cliente para verlo)
Write-Host "--- 0. Certificado que presenta el servidor ($ipServidor puerto $puerto) ---" -ForegroundColor Yellow
$script:certServidor = $null
try {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $tcp.Connect($ipServidor, $puerto)
    $acepta = [System.Net.Security.RemoteCertificateValidationCallback]{
        param($remitente, $certificado, $cadena, $errores)
        $script:certServidor = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $certificado
        return $true
    }
    $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $acepta)
    try { $ssl.AuthenticateAsClient($hostServidor) } catch { }
    $tcp.Close()
} catch {
    Write-Host "No pude conectar con ${ipServidor}:$puerto ($($_.Exception.Message))" -ForegroundColor Red
}
if ($script:certServidor) {
    Write-Host "Titular:  $($script:certServidor.Subject)"
    Write-Host "Emisor:   $($script:certServidor.Issuer)"
    Write-Host "Vence:    $($script:certServidor.NotAfter.ToString('dd/MM/yyyy'))"
    $san = $script:certServidor.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
    if ($san) {
        Write-Host 'Nombres alternativos:'
        ($san.Format($true) -split "`r?`n") | Where-Object { $_ } | ForEach-Object { Write-Host "  $_" }
    } else {
        Write-Host 'Nombres alternativos: ninguno'
    }
}
Write-Host ''

Write-Host '--- 1. Sin certificado de cliente (debe rechazar) ---' -ForegroundColor Yellow
Write-Host "curl.exe --ssl-no-revoke --cacert $CA --resolve $Resolve $Url"
& $curl -sS -i --ssl-no-revoke --cacert $CA --resolve $Resolve $Url
Write-Host ''

$cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -like "*CN=$Nombre*" -and $_.HasPrivateKey } |
    Select-Object -First 1

Write-Host '--- 2. Con el certificado del colector (debe responder) ---' -ForegroundColor Yellow
if (-not $cert) {
    Write-Host "No encuentro el certificado $Nombre con su llave privada en el almacen Personal. Importa colector-cliente.pfx y vuelve a intentar." -ForegroundColor Red
} else {
    $almacen = ($cert.PSParentPath -split '::')[-1]
    $ref = "$almacen\$($cert.Thumbprint)"
    Write-Host "Certificado: $($cert.Subject)  (almacen $almacen)"
    Write-Host "curl.exe --ssl-no-revoke --cacert $CA --resolve $Resolve --cert $ref $Url"
    & $curl -sS -i --ssl-no-revoke --cacert $CA --resolve $Resolve --cert $ref $Url
    Write-Host ''
}

if (-not $SinPausa) { Read-Host 'Pulsa Enter para cerrar' | Out-Null }
