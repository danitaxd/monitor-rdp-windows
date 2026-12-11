-- Paso 4.4: tablas del correlador en la base rdp_monitor (PostgreSQL 16 en ANL-RDP)
-- Solo SQL (sin comandos de psql). En pgAdmin: clic derecho en la base rdp_monitor > Herramienta de consultas,
-- abrir este archivo y ejecutar con F5. No lleva contrasenas. Se ejecuta UNA vez, despues de crear_esquema.sql.
-- Si se ejecuta dos veces falla en la primera tabla ("ya existe"): no se rompe nada.
-- Son datos deducidos de la evidencia: la aplicacion los puede reescribir; la evidencia sigue sin poderse modificar.

-- El archivo esta en UTF-8 (lleva tildes en los valores permitidos).
SET client_encoding TO 'UTF8';

BEGIN;

-- Como en crear_esquema.sql: las tablas quedan a nombre de rdp_owner y rdp_app recibe los permisos por defecto.
SET LOCAL ROLE rdp_owner;

-- Conexiones de red observadas (las envia el sensor). flow_id es el evidence_id del registro.
CREATE TABLE flow (
    flow_id         uuid        PRIMARY KEY REFERENCES evidence (evidence_id) ON DELETE CASCADE,
    host_id         integer     NOT NULL REFERENCES host (host_id),
    protocolo       text        NOT NULL CHECK (protocolo IN ('tcp', 'udp')),
    ip_origen       inet,
    puerto_origen   integer     NOT NULL,
    ip_destino      inet,
    puerto_destino  integer     NOT NULL,
    inicio          timestamptz NOT NULL,
    ultimo_paquete  timestamptz NOT NULL,
    bytes           bigint      NOT NULL
);
CREATE INDEX flow_host_inicio_idx ON flow (host_id, inicio);
CREATE INDEX flow_origen_inicio_idx ON flow (ip_origen, inicio);

-- Intentos de conexion RDP: exitosos, fallidos o solo observados.
CREATE TABLE attempt (
    attempt_id  uuid        PRIMARY KEY,
    host_id     integer     NOT NULL REFERENCES host (host_id),
    flow_id     uuid        REFERENCES flow (flow_id) ON DELETE SET NULL,
    cuenta      text,
    ip_origen   inet,
    resultado   text        NOT NULL CHECK (resultado IN ('éxito', 'fallo', 'indeterminado')),
    calidad     text        NOT NULL CHECK (calidad IN ('confirmado', 'pendiente', 'sin asociación')),
    motivo      text        NOT NULL,
    ts          timestamptz NOT NULL
);
CREATE INDEX attempt_host_ts_idx ON attempt (host_id, ts);
CREATE INDEX attempt_origen_ts_idx ON attempt (ip_origen, ts);

-- Sesiones reconstruidas. intervalos guarda los tramos activos como pares [inicio, fin] (fin nulo: sigue activa).
CREATE TABLE session (
    session_uuid       uuid        PRIMARY KEY,
    host_id            integer     NOT NULL REFERENCES host (host_id),
    boot_id            text        NOT NULL,
    session_id         integer,
    logon_key          text,
    cuenta             text,
    ip_origen          inet,
    estado             text        NOT NULL CHECK (estado IN ('activa', 'desconectada', 'cerrada')),
    inicio             timestamptz NOT NULL,
    fin                timestamptz,
    fin_estimado       boolean     NOT NULL,
    causa_fin          text,
    intervalos         jsonb       NOT NULL,
    duracion_activa_s  integer
);
CREATE INDEX session_host_inicio_idx ON session (host_id, inicio);
CREATE INDEX session_clave_idx ON session (host_id, boot_id, logon_key);

-- Que evidencia sostiene cada intento y cada sesion, con que metodo y con que confianza.
CREATE TABLE evidence_link (
    link_id       bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    evidence_id   uuid        NOT NULL REFERENCES evidence (evidence_id) ON DELETE CASCADE,
    attempt_id    uuid        REFERENCES attempt (attempt_id) ON DELETE CASCADE,
    session_uuid  uuid        REFERENCES session (session_uuid) ON DELETE CASCADE,
    metodo        text        NOT NULL,
    confianza     text        NOT NULL CHECK (confianza IN ('confirmado', 'pendiente', 'sin asociación')),
    delta_ms      integer,
    version       text        NOT NULL
);
CREATE INDEX evidence_link_evidence_idx ON evidence_link (evidence_id);
CREATE INDEX evidence_link_attempt_idx ON evidence_link (attempt_id);
CREATE INDEX evidence_link_session_idx ON evidence_link (session_uuid);

COMMIT;

-- Comprobacion (se ve en la tabla de resultados): las cuatro tablas a nombre de rdp_owner
-- y rdp_app puede escribir en ellas (true) pero sigue sin poder borrar evidencia (false).
SELECT (SELECT count(*) FROM pg_tables
        WHERE tablename IN ('flow', 'attempt', 'session', 'evidence_link') AND tableowner = 'rdp_owner') AS tablas,
       has_table_privilege('rdp_app', 'attempt', 'INSERT')  AS attempt_insert,
       has_table_privilege('rdp_app', 'session', 'UPDATE')  AS session_update,
       has_table_privilege('rdp_app', 'evidence', 'DELETE') AS evidence_delete;
