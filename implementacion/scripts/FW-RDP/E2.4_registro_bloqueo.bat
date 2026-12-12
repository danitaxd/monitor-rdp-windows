@echo off
rem Doble clic en la laptop: pide permisos de administrador y corre la prueba 2.4.
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"%~dp0E2.4_registro_bloqueo.ps1\"'"
