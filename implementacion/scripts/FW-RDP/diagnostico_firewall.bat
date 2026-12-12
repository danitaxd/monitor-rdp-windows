@echo off
rem Doble clic en la laptop: diagnóstico de FW-RDP (solo lee).
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"%~dp0diagnostico_firewall.ps1\"'"
