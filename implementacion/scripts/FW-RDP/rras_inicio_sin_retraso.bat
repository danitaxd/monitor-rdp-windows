@echo off
rem Doble clic en la laptop: RRAS de FW-RDP sin retraso y medición del hueco de arranque (reinicia FW-RDP).
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"%~dp0rras_inicio_sin_retraso.ps1\"'"
