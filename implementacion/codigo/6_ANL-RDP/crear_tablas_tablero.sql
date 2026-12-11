-- Pasos 6.1 a 6.3: tablas del tablero en la base rdp_monitor (PostgreSQL 16 en ANL-RDP)
-- Solo SQL (sin comandos de psql). En pgAdmin: clic derecho en la base rdp_monitor > Herramienta de consultas,
-- abrir este archivo y ejecutar con F5. No lleva contrasenas. Se ejecuta UNA vez, despues de crear_tablas_reglas.sql.
-- Si se ejecuta dos veces falla en la primera tabla ("ya existe"): no se rompe nada.
-- Los usuarios NO se crean aqui: se crean con crear_usuario.bat en la consola de ANL-RDP.

-- El archivo esta en UTF-8 (lleva tildes en los valores permitidos).
SET client_encoding TO 'UTF8';

BEGIN;

-- Como en crear_esquema.sql: las tablas quedan a nombre de rdp_owner y rdp_app recibe los permisos por defecto.
SET LOCAL ROLE rdp_owner;

-- Usuarios del tablero. La contrasena se guarda como hash Argon2id y la semilla TOTP cifrada con una clave
-- que esta en un archivo aparte (clave_totp.key). Al revocar una cuenta se borra su semilla.
CREATE TABLE app_user (
    user_id           integer     GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    usuario           text        NOT NULL UNIQUE CHECK (usuario ~ '^[a-z0-9._-]{3,32}$'),
    rol               text        NOT NULL CHECK (rol IN ('analista', 'administrador', 'responsable')),
    hash_clave        text        NOT NULL,
    totp_cifrado      bytea,
    ultimo_paso_totp  bigint      NOT NULL DEFAULT 0,
    activo            boolean     NOT NULL DEFAULT true,
    creado            timestamptz NOT NULL DEFAULT now(),
    revocado          timestamptz
);

-- Sesiones del navegador. Solo se guarda la huella SHA-256 del token de la cookie, nunca el token.
-- etapa 'parcial': paso la contrasena y falta el codigo TOTP.
CREATE TABLE web_session (
    token_hash    bytea       PRIMARY KEY,
    user_id       integer     NOT NULL REFERENCES app_user (user_id) ON DELETE CASCADE,
    etapa         text        NOT NULL CHECK (etapa IN ('parcial', 'completa')),
    csrf          text        NOT NULL,
    intentos_mfa  integer     NOT NULL DEFAULT 0,
    ip            inet,
    creada        timestamptz NOT NULL DEFAULT now(),
    ultima        timestamptz NOT NULL DEFAULT now(),
    expira        timestamptz NOT NULL
);
CREATE INDEX web_session_user_idx ON web_session (user_id);

-- Auditoria: quien hizo que, cuando y con que resultado. La aplicacion solo puede agregar filas.
CREATE TABLE audit_log (
    audit_id   bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ts         timestamptz NOT NULL DEFAULT now(),
    actor      text        NOT NULL,
    rol        text,
    accion     text        NOT NULL,
    entidad    text,
    resultado  text        NOT NULL CHECK (resultado IN ('ok', 'denegado', 'fallo')),
    detalle    text,
    ip         inet
);
CREATE INDEX audit_log_ts_idx ON audit_log (ts);
CREATE INDEX audit_log_ip_ts_idx ON audit_log (ip, ts);
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM rdp_app;

-- Numero corto para mostrar las alertas (AL-018) y la revision del analista.
ALTER TABLE alert ADD COLUMN numero bigint GENERATED ALWAYS AS IDENTITY;
ALTER TABLE alert ADD CONSTRAINT alert_numero_key UNIQUE (numero);
ALTER TABLE alert ADD COLUMN revisado_por text;
ALTER TABLE alert ADD COLUMN revisado_en timestamptz;
ALTER TABLE alert ADD COLUMN nota text;

-- Para las consultas del tablero (RNF-03: consulta tipica en 2 s o menos)
CREATE INDEX attempt_ts_idx ON attempt (ts);
CREATE INDEX evidence_link_attempt_session_idx ON evidence_link (attempt_id, session_uuid);

COMMIT;

-- Comprobacion (se ve en la tabla de resultados): 3 tablas a nombre de rdp_owner, 0 usuarios todavia,
-- rdp_app puede agregar auditoria (true) pero no cambiarla (false) ni borrarla (false).
SELECT (SELECT count(*) FROM pg_tables
        WHERE tablename IN ('app_user', 'web_session', 'audit_log') AND tableowner = 'rdp_owner') AS tablas,
       (SELECT count(*) FROM app_user) AS usuarios,
       has_table_privilege('rdp_app', 'audit_log', 'INSERT') AS audit_insert,
       has_table_privilege('rdp_app', 'audit_log', 'UPDATE') AS audit_update,
       has_table_privilege('rdp_app', 'audit_log', 'DELETE') AS audit_delete;
