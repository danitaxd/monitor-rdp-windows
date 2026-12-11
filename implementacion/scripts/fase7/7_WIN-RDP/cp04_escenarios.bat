@echo off
rem CP-04: envia los 40 escenarios etiquetados. Doble clic en la consola de WIN-RDP, con la ingesta de ANL-RDP en marcha.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0cp04_escenarios.ps1" %*
