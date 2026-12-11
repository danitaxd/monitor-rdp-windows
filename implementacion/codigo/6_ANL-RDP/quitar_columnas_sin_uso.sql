-- Paso 6: quita de app_user las columnas fallos y bloqueado_hasta, que la aplicacion ya no usa:
-- el bloqueo por intentos fallidos se cuenta ahora en audit_log (15 minutos por usuario y por IP).
-- Solo hace falta en una base creada con la version anterior de crear_tablas_tablero.sql.
-- En pgAdmin: Herramienta de consultas de la base rdp_monitor y F5. Se puede ejecutar dos veces sin error.
-- No borra usuarios ni contrasenas.

BEGIN;
SET LOCAL ROLE rdp_owner;
ALTER TABLE app_user DROP COLUMN IF EXISTS fallos, DROP COLUMN IF EXISTS bloqueado_hasta;
COMMIT;

-- Debe dar 0: ya no queda ninguna de las dos columnas
SELECT count(*) AS columnas_sin_uso FROM information_schema.columns
WHERE table_name = 'app_user' AND column_name IN ('fallos', 'bloqueado_hasta');
