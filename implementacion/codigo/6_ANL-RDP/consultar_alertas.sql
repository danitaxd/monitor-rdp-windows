-- Paso 5.1: consultas para ver las alertas y por que se dieron (solo lectura, salvo el bloque 5, que esta comentado).
-- En pgAdmin: Herramienta de consultas de la base rdp_monitor. pgAdmin muestra solo el resultado de la ULTIMA
-- consulta, asi que SELECCIONA con el mouse un bloque (de su comentario al punto y coma) y ejecuta con F5.
-- Las horas salen en hora de Peru.

-- 1. Alertas: caso, puntaje, severidad y con que versiones de las reglas se calcularon
SELECT to_char(a.ocurrido AT TIME ZONE 'America/Lima', 'DD/MM HH24:MI:SS') AS hora, h.alias AS equipo, a.caso,
       a.score AS puntaje, a.severidad, array_to_string(a.etiquetas, ', ') AS etiquetas, a.estado, a.ruleset
FROM alert a JOIN host h USING (host_id)
ORDER BY a.ocurrido DESC
LIMIT 30;

-- 2. Por que: cada regla que se cumplio, sus puntos y cuanta evidencia la sostiene
SELECT to_char(a.ocurrido AT TIME ZONE 'America/Lima', 'DD/MM HH24:MI') AS hora, a.caso, a.score AS puntaje,
       r.rule_id AS regla, r.version, r.puntos, cardinality(r.evidencias) AS evidencias, r.detalle
FROM alert a JOIN alert_rule r USING (alert_id)
ORDER BY a.ocurrido DESC, r.rule_id
LIMIT 60;

-- 3. Evidencia de la ultima alerta Critica: los eventos de Windows que sostienen cada regla
WITH ultima AS (SELECT alert_id FROM alert WHERE severidad = 'Crítica' ORDER BY ocurrido DESC LIMIT 1)
SELECT r.rule_id AS regla, to_char(e.ts_origen AT TIME ZONE 'America/Lima', 'DD/MM HH24:MI:SS') AS hora,
       e.payload->>'event_id' AS evento, coalesce(e.payload->>'TargetUserName', '') AS cuenta,
       coalesce(e.payload->>'IpAddress', '') AS origen, e.payload->>'record_id' AS record_id
FROM alert_rule r
JOIN ultima u USING (alert_id)
CROSS JOIN LATERAL unnest(r.evidencias) AS x(evidence_id)
JOIN evidence e ON e.evidence_id = x.evidence_id
ORDER BY r.rule_id, e.ts_origen;

-- 4. Reglas vigentes: version, puntos, si esta habilitada y sus parametros
SELECT r.rule_id AS regla, r.version, r.puntos, r.habilitada, r.parametros, r.descripcion
FROM rule_vigente v JOIN rule r USING (rule_id, version)
ORDER BY r.rule_id;

-- 5. Cambiar una regla y revertirla (CP-07). NO lo ejecutes en la prueba normal: quita los -- solo cuando toque.
--    Cambiar: se agrega una version nueva (aqui, R-04 deshabilitada) y se pone como vigente.
--    El trabajador lo nota en unos segundos y calcula las alertas con la version nueva; las anteriores se conservan.
-- BEGIN;
-- SET LOCAL ROLE rdp_owner;
-- INSERT INTO rule (rule_id, version, puntos, habilitada, parametros, descripcion, nota)
-- SELECT rule_id, 2, puntos, false, parametros, descripcion, 'prueba CP-07: R-04 deshabilitada'
-- FROM rule WHERE rule_id = 'R-04' AND version = 1;
-- UPDATE rule_vigente SET version = 2 WHERE rule_id = 'R-04';
-- COMMIT;
--    Revertir: se vuelve a poner la version 1. Las alertas vuelven a ser las de la version 1, con el mismo puntaje.
-- UPDATE rule_vigente SET version = 1 WHERE rule_id = 'R-04';
