@echo off
rem Para nginx y la aplicacion (ingesta, correlador y tablero), tanto si se abrieron a mano como con la tarea programada.
rem Doble clic en la consola de ANL-RDP. La tarea vuelve a arrancarlos al encender la VM.
schtasks /End /TN "Monitor RDP - ingesta" >nul 2>&1
taskkill /FI "WINDOWTITLE eq FastAPI ingesta*" /T /F >nul 2>&1
powershell.exe -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'python.exe' -and $_.CommandLine -like '*uvicorn main:app*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
taskkill /IM nginx.exe /F
echo.
if not "%1"=="silencio" pause
