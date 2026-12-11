-- Paso 5.1: tablas del motor de reglas y de las alertas en la base rdp_monitor (PostgreSQL 16 en ANL-RDP)
-- Solo SQL (sin comandos de psql). En pgAdmin: clic derecho en la base rdp_monitor > Herramienta de consultas,
-- abrir este archivo y ejecutar con F5. No lleva contrasenas. Se ejecuta UNA vez, despues de crear_tablas_correlador.sql.
-- Si se ejecuta dos veces falla en la primera tabla ("ya existe"): no se rompe nada.
-- Carga la version 1 de las reglas R-01 a R-07 (Tabla 18 del informe) y las deja vigentes.

-- El archivo esta en UTF-8 (lleva tildes en los valores permitidos).
SET client_encoding TO 'UTF8';

BEGIN;

-- Como en crear_esquema.sql: las tablas quedan a nombre de rdp_owner y rdp_app recibe los permisos por defecto.
SET LOCAL ROLE rdp_owner;

-- Cada version de una regla. Una version no se cambia: un ajuste es una version nueva (RNF-05).
CREATE TABLE rule (
    rule_id      text        NOT NULL CHECK (rule_id ~ '^R-[0-9]{2}$'),
    version      integer     NOT NULL CHECK (version >= 1),
    puntos       integer     NOT NULL CHECK (puntos BETWEEN 0 AND 100),
    habilitada   boolean     NOT NULL,
    parametros   jsonb       NOT NULL DEFAULT '{}',
    descripcion  text,
    nota         text,
    creado       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (rule_id, version)
);

-- Que version de cada regla se aplica. Revertir una regla es volver a poner aqui su version anterior.
CREATE TABLE rule_vigente (
    rule_id  text    PRIMARY KEY,
    version  integer NOT NULL,
    FOREIGN KEY (rule_id, version) REFERENCES rule (rule_id, version)
);

-- Alertas. ruleset dice con que versiones de las reglas se calculo; estado lo cambia el analista.
CREATE TABLE alert (
    alert_id    uuid        PRIMARY KEY,
    host_id     integer     NOT NULL REFERENCES host (host_id),
    attempt_id  uuid        REFERENCES attempt (attempt_id) ON DELETE SET NULL,
    caso        text        NOT NULL,
    ocurrido    timestamptz NOT NULL,
    score       integer     NOT NULL CHECK (score BETWEEN 0 AND 100),
    severidad   text        NOT NULL CHECK (severidad IN ('Baja', 'Media', 'Alta', 'Crítica')),
    ruleset     text        NOT NULL,
    etiquetas   text[]      NOT NULL,
    estado      text        NOT NULL DEFAULT 'nueva'
                            CHECK (estado IN ('nueva', 'en revisión', 'confirmada', 'descartada')),
    creado      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX alert_host_ruleset_idx ON alert (host_id, ruleset);
CREATE INDEX alert_ocurrido_idx ON alert (ocurrido);

-- Por que se asigno el puntaje: cada regla que se cumplio, sus puntos, el detalle y la evidencia.
-- evidence_id es la primera evidencia; evidencias, todas.
CREATE TABLE alert_rule (
    alert_id     uuid    NOT NULL REFERENCES alert (alert_id) ON DELETE CASCADE,
    rule_id      text    NOT NULL,
    version      integer NOT NULL,
    puntos       integer NOT NULL,
    detalle      text    NOT NULL,
    evidence_id  uuid    NOT NULL REFERENCES evidence (evidence_id) ON DELETE CASCADE,
    evidencias   uuid[]  NOT NULL,
    PRIMARY KEY (alert_id, rule_id),
    FOREIGN KEY (rule_id, version) REFERENCES rule (rule_id, version)
);

-- Version 1 de las reglas: ventanas en segundos, horario en horas de America/Lima (inicio incluido, fin excluido).
INSERT INTO rule (rule_id, version, puntos, habilitada, parametros, descripcion) VALUES
('R-01', 1, 25, true, '{"fallos": 5, "ventana_s": 300}',
 '5 o más fallos con contexto RDP de la misma IP, cuenta y equipo en 5 minutos'),
('R-02', 1, 30, true, '{"fallos": 5, "ventana_s": 300}',
 'Inicio correcto en los 5 minutos siguientes a 5 o más fallos de la misma IP, cuenta y equipo'),
('R-03', 1, 15, true, '{"dias": 14, "minimo_previos": 3}',
 'IP que no aparece en el historial de la cuenta de los 14 días previos (sin historial no se aplica)'),
('R-04', 1, 10, true, '{"zona": "America/Lima", "inicio": 8, "fin": 18, "por_cuenta": {}, "excepciones": []}',
 'Inicio correcto fuera del horario autorizado (por defecto 08:00 a 18:00)'),
('R-05', 1, 15, true, '{}',
 'Privilegios especiales (4672) en el mismo inicio de sesión'),
('R-06', 1, 15, true, '{"ips": 3, "ventana_s": 900}',
 'Una cuenta entra desde 3 o más direcciones distintas en 15 minutos'),
('R-07', 1, 55, true, '{"fallos": 8, "cuentas": 5, "ventana_s": 600}',
 '8 o más fallos a 5 o más cuentas desde una misma IP en 10 minutos');
INSERT INTO rule_vigente (rule_id, version) SELECT rule_id, 1 FROM rule;

-- Las versiones son historial: la aplicacion las lee, pero no las cambia ni las borra.
REVOKE UPDATE, DELETE ON rule FROM rdp_app;

COMMIT;

-- Comprobacion (se ve en la tabla de resultados): 4 tablas a nombre de rdp_owner, 7 reglas vigentes,
-- rdp_app puede escribir alertas (true) pero no cambiar una version de regla (false).
SELECT (SELECT count(*) FROM pg_tables
        WHERE tablename IN ('rule', 'rule_vigente', 'alert', 'alert_rule') AND tableowner = 'rdp_owner') AS tablas,
       (SELECT count(*) FROM rule_vigente) AS reglas_vigentes,
       has_table_privilege('rdp_app', 'alert', 'INSERT') AS alert_insert,
       has_table_privilege('rdp_app', 'rule', 'UPDATE')  AS rule_update;
