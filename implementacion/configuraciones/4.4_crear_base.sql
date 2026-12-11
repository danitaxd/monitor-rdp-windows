-- Paso 4.4: crear la base y los roles del proyecto (PostgreSQL 16 en ANL-RDP)
-- Se ejecuta como el superusuario postgres con:
--   C:\PostgreSQL\bin\psql.exe -U postgres -h 127.0.0.1 -f C:\instaladores\4.4_crear_base.sql
-- Las contrasenas NO estan en este archivo: psql las pide por teclado (no se ven).

\set ON_ERROR_STOP on

\echo '--- Creando los roles (sin contrasena todavia) ---'
CREATE ROLE rdp_owner LOGIN;
CREATE ROLE rdp_app LOGIN;

\echo '--- Creando la base rdp_monitor (duena: rdp_owner) ---'
CREATE DATABASE rdp_monitor OWNER rdp_owner ENCODING 'UTF8' TEMPLATE template0 LC_COLLATE 'C' LC_CTYPE 'C';
REVOKE ALL ON DATABASE rdp_monitor FROM PUBLIC;
GRANT CONNECT ON DATABASE rdp_monitor TO rdp_app;

\echo '--- Permisos dentro de la base ---'
\c rdp_monitor
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO rdp_app;
ALTER DEFAULT PRIVILEGES FOR ROLE rdp_owner IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO rdp_app;
ALTER DEFAULT PRIVILEGES FOR ROLE rdp_owner IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO rdp_app;

\echo '--- Escribe la contrasena de rdp_owner (dos veces, no se ve) ---'
\password rdp_owner
\echo '--- Escribe la contrasena de rdp_app (dos veces, no se ve) ---'
\password rdp_app

\echo '--- Resultado ---'
\l rdp_monitor
\du
