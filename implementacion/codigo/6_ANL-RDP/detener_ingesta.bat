@echo off
rem Paso 4.4: para nginx y la aplicacion (ingesta y correlador). Doble clic en la consola de ANL-RDP.
taskkill /FI "WINDOWTITLE eq FastAPI ingesta*" /T /F
taskkill /IM nginx.exe /F
echo.
pause
