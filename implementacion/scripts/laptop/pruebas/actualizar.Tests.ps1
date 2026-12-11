# Pruebas de actualizar_laboratorio.ps1 sin las VM (Pester 3.4):  Invoke-Pester .\pruebas
$aqui = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $aqui '..\actualizar_laboratorio.ps1')

Describe 'Que se copia' {
    $raiz = Join-Path $env:TEMP "actualizar_prueba_$PID"
    New-Item -ItemType Directory -Force "$raiz\tablero", "$raiz\__pycache__" | Out-Null
    Set-Content "$raiz\main.py" 'uno'; Set-Content "$raiz\tablero\app.js" 'dos'; Set-Content "$raiz\__pycache__\main.pyc" 'x'
    $locales = Get-Huellas $raiz

    It 'toma las subcarpetas y deja fuera __pycache__' {
        @($locales.Keys | Sort-Object) -join ',' | Should Be 'main.py,tablero\app.js'
    }
    It 'con la VM vacia se copia todo; igual no se copia nada; solo lo distinto' {
        (Get-Cambiados $locales @{}) -join ',' | Should Be 'main.py,tablero\app.js'
        (Get-Cambiados $locales $locales.Clone()).Count | Should Be 0
        $vm = $locales.Clone(); $vm['tablero\app.js'] = 'OTRO'
        (Get-Cambiados $locales $vm) -join ',' | Should Be 'tablero\app.js'
    }
    Remove-Item $raiz -Recurse -Force
}
