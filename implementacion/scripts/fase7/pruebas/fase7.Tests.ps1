# Pruebas de los scripts de la fase 7 (se corren en la laptop con Invoke-Pester; no envian nada ni tocan el Firewall).
$aqui = Split-Path -Parent $MyInvocation.MyCommand.Path
$scripts = 'cp04_escenarios.ps1', 'cp05_cp09_carga.ps1' | ForEach-Object { Join-Path $aqui "..\7_WIN-RDP\$_" }
$scripts += Join-Path $aqui '..\7_ANL-RDP\cp07_respaldo.ps1'

Describe 'Parametros de los scripts' {
    foreach ($s in $scripts) {
        It "$(Split-Path -Leaf $s): ninguna asignacion pisa un parametro (PowerShell no distingue `$copia de `$Copia)" {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($s, [ref]$null, [ref]$null)
            $params = $ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }
            $pisados = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true) |
                Where-Object { $_.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $params -contains $_.Left.VariablePath.UserPath } |
                ForEach-Object { "$($_.Left.VariablePath.UserPath) (linea $($_.Extent.StartLineNumber))" }
            ($pisados -join ', ') | Should BeNullOrEmpty
        }
    }
}

Describe 'CP-07: donde esta PostgreSQL' {
    . (Join-Path $aqui '..\7_ANL-RDP\cp07_respaldo.ps1') -SoloFunciones
    $servicio = '"D:\PostgreSQL\16\bin\pg_ctl.exe" runservice -N "postgresql-x64-16" -D "D:\PostgreSQL\16\data" -w'
    It 'si pg_dump esta en la carpeta dada, usa esa' {
        Get-BinPostgres $env:SystemRoot @($servicio) 'notepad.exe' | Should Be $env:SystemRoot
    }
    It 'si no, toma la carpeta bin del servicio de PostgreSQL (la ruta real de la instalacion)' {
        Get-BinPostgres 'C:\no\existe' @($servicio) | Should Be 'D:\PostgreSQL\16\bin'
        Get-BinPostgres 'C:\no\existe' @('C:\PG\bin\pg_ctl.exe runservice -N pg') | Should Be 'C:\PG\bin'
    }
    It 'sin servicio, devuelve la carpeta dada (el error dira que falta pg_dump ahi)' {
        Get-BinPostgres 'C:\no\existe' @() | Should Be 'C:\no\existe'
    }
}

Describe 'CP-04: escenarios etiquetados' {
    $carpeta = Join-Path $env:TEMP "cp04_prueba_$PID"
    New-Item -ItemType Directory -Force $carpeta | Out-Null
    & (Join-Path $aqui '..\7_WIN-RDP\cp04_escenarios.ps1') -SoloGuardar $carpeta -SinPausa | Out-Null
    $etiquetas = Import-Csv (Get-ChildItem $carpeta -Filter 'cp04_etiquetas_*.csv' | Select-Object -First 1).FullName
    $registros = Get-ChildItem $carpeta -Filter 'lote_*.json' | ForEach-Object { (Get-Content $_.FullName -Raw | ConvertFrom-Json).registros }

    It '20 de ataque y 20 normales, cada uno con su cuenta y su IP' {
        @($etiquetas | Where-Object etiqueta -eq 'ataque').Count | Should Be 20
        @($etiquetas | Where-Object etiqueta -eq 'normal').Count | Should Be 20
        @($etiquetas.ip | Sort-Object -Unique).Count | Should Be 40
    }
    It 'todos los registros llevan prueba/cp04/<tanda>/<escenario> y su escenario esta etiquetado' {
        $sinEtiqueta = $registros | Where-Object { $etiquetas.escenario -notcontains ($_.source_key -split '/')[3] }
        @($sinEtiqueta).Count | Should Be 0
        @($registros | Where-Object { $_.source_key -notlike 'prueba/cp04/*' }).Count | Should Be 0
    }
    Remove-Item $carpeta -Recurse -Force
}
