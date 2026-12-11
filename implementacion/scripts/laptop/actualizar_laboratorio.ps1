# Copia a las VM lo que cambio en las carpetas de Descargas (6_ANL-RDP y 7_ANL-RDP a ANL-RDP, 4.3_WIN-RDP_colector y 7_WIN-RDP a WIN-RDP),
# comprueba cada archivo por SHA-256 y dice que hay que reiniciar. Se abre con actualizar_laboratorio.bat
# (clic derecho > Ejecutar como administrador: PowerShell Direct lo exige). No guarda contrasenas.
param([string]$Origen = $PSScriptRoot)   # la carpeta del propio script: sirve aunque el zip se extraiga en una subcarpeta

$Destinos = @(
    @{ VM = 'ANL-RDP'; Carpeta = '6_ANL-RDP'; Reiniciar = 'En ANL-RDP: doble clic en iniciar_ingesta.bat; en la laptop, F5 en el tablero.' }
    @{ VM = 'WIN-RDP'; Carpeta = '4.3_WIN-RDP_colector'; Reiniciar = 'En WIN-RDP: clic derecho > Ejecutar como administrador en iniciar_colector.bat (lo para y lo arranca).' }
    @{ VM = 'ANL-RDP'; Carpeta = '7_ANL-RDP'; Reiniciar = 'Nada que reiniciar: son las pruebas de la fase 7.' }
    @{ VM = 'WIN-RDP'; Carpeta = '7_WIN-RDP'; Reiniciar = 'Nada que reiniciar: son las pruebas de la fase 7.' }
)
$Credenciales = @{}   # una sola vez por VM

# Archivos de la carpeta local, con su ruta relativa y su hash (sin __pycache__)
function Get-Huellas([string]$Raiz) {
    $huellas = @{}
    Get-ChildItem $Raiz -Recurse -File | Where-Object { $_.FullName -notmatch '\\__pycache__\\' } | ForEach-Object {
        $huellas[$_.FullName.Substring($Raiz.Length + 1)] = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
    }
    $huellas
}

# Los archivos que faltan o tienen otro hash en la VM
function Get-Cambiados([hashtable]$Locales, [hashtable]$Remotos) {
    @($Locales.Keys | Where-Object { $Remotos[$_] -ne $Locales[$_] } | Sort-Object)
}

function Update-Maquina($Destino) {
    $local = Join-Path $Origen $Destino.Carpeta
    $remoto = "C:\instaladores\$($Destino.Carpeta)"
    Write-Host "`n=== $($Destino.VM): $local ===" -ForegroundColor Cyan
    if (-not (Test-Path $local)) { Write-Host "No existe $local" -ForegroundColor Red; return $false }
    if (-not $Credenciales[$Destino.VM]) { $Credenciales[$Destino.VM] = Get-Credential -UserName Administrador -Message "Cuenta de $($Destino.VM)" }
    $cred = $Credenciales[$Destino.VM]
    if (-not $cred) { Write-Host 'Cancelado.' -ForegroundColor Yellow; return $false }
    $s = New-PSSession -VMName $Destino.VM -Credential $cred -ErrorAction Stop
    try {
        $huellaRemota = { param($r) $h = @{}; if (Test-Path $r) { Get-ChildItem $r -Recurse -File | ForEach-Object {
            $h[$_.FullName.Substring($r.Length + 1)] = (Get-FileHash $_.FullName -Algorithm SHA256).Hash } }; $h }
        $locales = Get-Huellas $local
        $cambiados = Get-Cambiados $locales (Invoke-Command $s $huellaRemota -ArgumentList $remoto)
        if (-not $cambiados.Count) { Write-Host 'Ya estaba al dia: no se copio nada.' -ForegroundColor Green; return $false }
        foreach ($rel in $cambiados) {
            $dir = Split-Path (Join-Path $remoto $rel)
            Invoke-Command $s { param($d) New-Item -ItemType Directory -Force $d | Out-Null } -ArgumentList $dir
            Copy-Item -ToSession $s -Path (Join-Path $local $rel) -Destination $dir -Force
            Write-Host "  copiado: $rel"
        }
        $malos = Get-Cambiados $locales (Invoke-Command $s $huellaRemota -ArgumentList $remoto)
        if ($malos.Count) { Write-Host "NO coinciden despues de copiar: $($malos -join ', ')" -ForegroundColor Red; return $false }
        Write-Host "$($cambiados.Count) archivo(s) copiados y comprobados por SHA-256." -ForegroundColor Green
        Write-Host "Ahora: $($Destino.Reiniciar)" -ForegroundColor Yellow
        return $true
    } finally { Remove-PSSession $s }
}

if ($MyInvocation.InvocationName -ne '.') {
    foreach ($d in $Destinos) {
        try { Update-Maquina $d | Out-Null } catch { Write-Host "$($d.VM): $($_.Exception.Message)" -ForegroundColor Red }
    }
    Write-Host "`nListo." -ForegroundColor Cyan
}
