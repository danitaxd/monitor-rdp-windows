@echo off
rem Solo si cerraste la ventana de CP-05 a la mitad: quita el bloqueo de HTTPS. Clic derecho > Ejecutar como administrador.
powershell.exe -NoProfile -Command "Get-NetFirewallRule -DisplayName 'CP-05 corte HTTPS' -ErrorAction SilentlyContinue | Remove-NetFirewallRule; if (Get-NetFirewallRule -DisplayName 'CP-05 corte HTTPS' -ErrorAction SilentlyContinue) { 'El bloqueo sigue: abre este archivo como administrador.' } else { 'Sin bloqueo: HTTPS hacia ANL-RDP abierto.' }"
pause
