-- Paso 5.1: borra los registros de prueba (source_key que empieza con prueba/) y lo que se dedujo de ellos.
-- En pgAdmin: Herramienta de consultas de la base rdp_monitor y F5. Se hace como rdp_owner porque rdp_app no puede borrar evidencia.
-- Al borrar la evidencia se borran solos su fila en work_queue, sus flujos, sus vinculos y las reglas de alerta
-- que la citan (ON DELETE CASCADE). Las reglas (rule y rule_vigente) no se tocan.
-- No toca evidencia real. Tambien vacia source_status, que por ahora solo tiene latidos de prueba:
-- usalo antes de conectar el colector real.

BEGIN;
SET LOCAL ROLE rdp_owner;
DELETE FROM evidence WHERE source_key LIKE 'prueba/%';
DELETE FROM evidence_rejected WHERE crudo LIKE '%prueba/%';
-- intentos y sesiones que se quedaron sin ninguna evidencia
DELETE FROM attempt a WHERE NOT EXISTS (SELECT 1 FROM evidence_link l WHERE l.attempt_id = a.attempt_id);
DELETE FROM session s WHERE NOT EXISTS (SELECT 1 FROM evidence_link l WHERE l.session_uuid = s.session_uuid);
-- alertas que se quedaron sin ninguna regla con evidencia
DELETE FROM alert a WHERE NOT EXISTS (SELECT 1 FROM alert_rule r WHERE r.alert_id = a.alert_id);
DELETE FROM source_status;
COMMIT;

-- Debe dar 0 en todas las columnas (mientras no haya datos reales)
SELECT (SELECT count(*) FROM evidence)          AS evidence,
       (SELECT count(*) FROM work_queue)        AS cola,
       (SELECT count(*) FROM evidence_rejected) AS rechazados,
       (SELECT count(*) FROM flow)              AS flujos,
       (SELECT count(*) FROM attempt)           AS intentos,
       (SELECT count(*) FROM session)           AS sesiones,
       (SELECT count(*) FROM evidence_link)     AS vinculos,
       (SELECT count(*) FROM alert)             AS alertas;
