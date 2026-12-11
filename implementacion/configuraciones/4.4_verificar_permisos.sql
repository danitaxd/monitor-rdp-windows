-- Paso 4.4: comprobar los permisos de rdp_app
-- Se ejecuta con:
--   C:\PostgreSQL\bin\psql.exe -U rdp_app -h 127.0.0.1 -d rdp_monitor -f C:\instaladores\4.4_verificar_permisos.sql
-- psql pide la contrasena de rdp_app (no se ve).
-- El ERROR del final es lo esperado: rdp_app no puede crear tablas.

\echo '--- Usuario y base de la conexion ---'
SELECT current_user, current_database();

\echo '--- Intento de crear una tabla (debe fallar con permission denied) ---'
CREATE TABLE prueba_permisos (x int);
