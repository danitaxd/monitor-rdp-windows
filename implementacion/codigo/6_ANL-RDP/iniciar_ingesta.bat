@echo off
rem Paso 6: deja la configuracion de nginx y la aplicacion (ingesta, correlador, reglas y tablero) en su sitio y arranca las dos.
rem Se abre con doble clic en la consola de ANL-RDP. Si ya estaban en marcha, las para y las arranca de nuevo.
rem Es para las pruebas; el servicio permanente se hace despues.
rem No tiene contrasenas: la de rdp_app esta en C:\rdp\app\pgpass.conf (la crea configurar_clave_app.ps1).
setlocal
if not defined NGINX_DIR set "NGINX_DIR=C:\nginx"
if not defined APP_DIR set "APP_DIR=C:\rdp\app"
if not defined PYTHON set "PYTHON=C:\Program Files\Python312\python.exe"
set "ORIGEN=%~dp0"
set "PGPASSFILE=%APP_DIR%\pgpass.conf"

echo === 0. Parando lo que estuviera en marcha ===
taskkill /FI "WINDOWTITLE eq FastAPI ingesta*" /T /F >nul 2>&1
taskkill /IM nginx.exe /F >nul 2>&1

echo.
echo === 1. Copiando la configuracion de nginx y los archivos de la aplicacion ===
if not exist "%APP_DIR%" mkdir "%APP_DIR%"
copy /Y "%ORIGEN%*.py" "%APP_DIR%\" >nul
xcopy /E /I /Y /Q "%ORIGEN%tablero" "%APP_DIR%\tablero" >nul
if not exist "%NGINX_DIR%\conf\nginx.conf.original" copy "%NGINX_DIR%\conf\nginx.conf" "%NGINX_DIR%\conf\nginx.conf.original" >nul
copy /Y "%ORIGEN%nginx.conf" "%NGINX_DIR%\conf\nginx.conf" >nul
if not exist "%PGPASSFILE%" (
    echo.
    echo AVISO: no existe %PGPASSFILE%
    echo La aplicacion arranca, pero no podra entrar a PostgreSQL hasta que ejecutes configurar_clave_app.ps1
)

echo.
echo === 2. Probando la configuracion de nginx (debe decir "test is successful") ===
cd /d "%NGINX_DIR%"
"%NGINX_DIR%\nginx.exe" -t
if errorlevel 1 (
    echo.
    echo La configuracion de nginx tiene errores. No se arranca nada.
    pause
    exit /b 1
)

echo.
echo === 3. Arrancando la aplicacion (FastAPI) y nginx ===
start "FastAPI ingesta" /D "%APP_DIR%" "%PYTHON%" -m uvicorn main:app --host 127.0.0.1 --port 8000 --no-use-colors
start "nginx" /D "%NGINX_DIR%" "%NGINX_DIR%\nginx.exe"
timeout /t 4 >nul

echo.
echo === 4. Puertos en escucha (debe verse 127.0.0.1:8000 y el 443) ===
netstat -ano | findstr "LISTENING" | findstr /C:":443 " /C:":8000 "
echo.
if not exist "%APP_DIR%\clave_totp.key" (
    echo.
    echo AVISO: todavia no hay usuarios del tablero. Ejecuta crear_usuario.bat para crear el primero.
)
echo.
echo Listo. Deja abierta la ventana "FastAPI ingesta": ahi se ven los lotes que llegan, el correlador, las alertas y los errores.
echo El tablero se abre desde la laptop en https://monitor.rdp.lab
echo Para parar: ejecuta detener_ingesta.bat
pause
