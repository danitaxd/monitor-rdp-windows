@echo off
rem Doble clic en la laptop: opción (b), solo RRAS rutea. Reinicia FW-RDP y vuelve atrás solo si falla.
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"%~dp0rras_sin_reenvio_previo.ps1\"'"
