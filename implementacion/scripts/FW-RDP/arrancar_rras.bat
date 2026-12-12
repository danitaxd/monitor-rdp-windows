@echo off
rem Doble clic en la laptop: arranca RRAS en FW-RDP y comprueba el filtrado.
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"%~dp0arrancar_rras.ps1\"'"
