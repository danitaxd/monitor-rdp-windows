-- Paso 4.4 (version pgAdmin): permisos de la base rdp_monitor
-- Solo SQL (sin comandos de psql). Abrir en la Herramienta de consultas (Query Tool)
-- de pgAdmin con la base rdp_monitor seleccionada en el arbol, y ejecutar con F5.
-- Requisito: ya existen los roles rdp_owner y rdp_app y la base rdp_monitor.

REVOKE ALL ON DATABASE rdp_monitor FROM PUBLIC;
GRANT CONNECT ON DATABASE rdp_monitor TO rdp_app;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO rdp_app;

ALTER DEFAULT PRIVILEGES FOR ROLE rdp_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO rdp_app;
ALTER DEFAULT PRIVILEGES FOR ROLE rdp_owner IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO rdp_app;

-- Comprobacion (el resultado se ve en la tabla de abajo):
-- rdp_app debe poder conectarse (true), usar el esquema (true) y NO crear objetos (false).
SELECT has_database_privilege('rdp_app', 'rdp_monitor', 'CONNECT') AS app_conecta,
       has_schema_privilege('rdp_app', 'public', 'USAGE')          AS app_usa_esquema,
       has_schema_privilege('rdp_app', 'public', 'CREATE')         AS app_crea_objetos;
