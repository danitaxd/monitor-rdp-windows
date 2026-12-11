# Paso 4.2 de la guia: CA de laboratorio y certificados de servidor y de cliente (mTLS)
# Se ejecuta UNA vez en la laptop, en PowerShell como administrador:
#   powershell -ExecutionPolicy Bypass -File .\4.2_crear_certificados.ps1
# Usa el openssl.exe que trae Git para Windows. No hay contrasenas en este archivo.
# La llave privada de la CA (ca-lab.key) se queda solo en la laptop: no se copia a ninguna VM.
param([string]$Salida = 'C:\ca-lab')

$ssl = 'C:\Program Files\Git\usr\bin\openssl.exe'
if (-not (Test-Path $ssl)) { throw "No se encontro $ssl" }
New-Item -ItemType Directory -Force $Salida | Out-Null
Set-Location $Salida
if (Test-Path .\ca-lab.key) { throw "Ya existe ca-lab.key en $Salida. No se crea otra CA encima." }

function Ejecutar {
    param([string[]]$Argumentos)
    & $ssl @Argumentos 2>$null
    if ($LASTEXITCODE -ne 0) { throw "openssl fallo con: $($Argumentos -join ' ')" }
}

# Extensiones de cada certificado
Set-Content -Encoding ascii .\servidor.ext @(
    'basicConstraints=CA:FALSE',
    'keyUsage=critical,digitalSignature,keyEncipherment',
    'extendedKeyUsage=serverAuth',
    'subjectAltName=DNS:ingesta.rdp.lab,DNS:monitor.rdp.lab,IP:10.20.30.10'
)
Set-Content -Encoding ascii .\cliente.ext @(
    'basicConstraints=CA:FALSE',
    'keyUsage=critical,digitalSignature',
    'extendedKeyUsage=clientAuth'
)

# 1. CA de laboratorio (10 anios)
Ejecutar genrsa, -out, ca-lab.key, 4096
Ejecutar req, -x509, -new, -key, ca-lab.key, -sha256, -days, 3650, -subj, '/O=UPT SO1 Laboratorio RDP/CN=CA Laboratorio RDP', -addext, 'basicConstraints=critical,CA:TRUE', -addext, 'keyUsage=critical,keyCertSign,cRLSign', -out, ca-lab.crt

# 2. Servidor de ingesta (nginx en ANL-RDP), 1 anio
Ejecutar genrsa, -out, ingesta-servidor.key, 2048
Ejecutar req, -new, -key, ingesta-servidor.key, -subj, '/O=UPT SO1 Laboratorio RDP/CN=ingesta.rdp.lab', -out, servidor.csr
Ejecutar x509, -req, -in, servidor.csr, -CA, ca-lab.crt, -CAkey, ca-lab.key, -CAcreateserial, -days, 365, -sha256, -extfile, servidor.ext, -out, ingesta-servidor.crt

# 3. Cliente (colector en WIN-RDP), 1 anio
Ejecutar genrsa, -out, colector-cliente.key, 2048
Ejecutar req, -new, -key, colector-cliente.key, -subj, '/O=UPT SO1 Laboratorio RDP/CN=colector-WIN-RDP', -out, cliente.csr
Ejecutar x509, -req, -in, cliente.csr, -CA, ca-lab.crt, -CAkey, ca-lab.key, -CAcreateserial, -days, 365, -sha256, -extfile, cliente.ext, -out, colector-cliente.crt

Remove-Item .\servidor.csr, .\cliente.csr, .\servidor.ext, .\cliente.ext -Force

# 4. Comprobaciones
Write-Host '--- Cadena de confianza (debe decir OK dos veces) ---'
& $ssl verify -CAfile ca-lab.crt ingesta-servidor.crt colector-cliente.crt
Write-Host '--- Servidor: nombres, uso y vencimiento ---'
& $ssl x509 -in ingesta-servidor.crt -noout -subject -issuer -dates -ext subjectAltName,extendedKeyUsage
Write-Host '--- Cliente: nombre, uso y vencimiento ---'
& $ssl x509 -in colector-cliente.crt -noout -subject -issuer -dates -ext extendedKeyUsage
Write-Host '--- Archivos ---'
Get-ChildItem $Salida | Format-Table Name, Length -AutoSize
