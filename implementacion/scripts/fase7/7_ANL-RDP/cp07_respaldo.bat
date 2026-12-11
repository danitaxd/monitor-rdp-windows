@echo off
rem CP-07: respaldo, SHA-256, restauracion en rdp_restaurada y consultas de control. Doble clic en la consola de ANL-RDP.
rem Pide la contrasena de postgres una vez; no la guarda.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0cp07_respaldo.ps1" %*
