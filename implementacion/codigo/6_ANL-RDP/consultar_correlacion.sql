-- Paso 4.4: consultas para ver lo que dedujo el correlador (solo lectura).
-- En pgAdmin: Herramienta de consultas de la base rdp_monitor. pgAdmin muestra solo el resultado de la ULTIMA
-- consulta, asi que SELECCIONA con el mouse un bloque (de su comentario al punto y coma) y ejecuta con F5.
-- Las horas salen en hora de Peru.

-- 1. Intentos de conexion: resultado, calidad del vinculo con la red y por que
SELECT to_char(a.ts AT TIME ZONE 'America/Lima', 'DD/MM HH24:MI:SS') AS hora, h.alias AS equipo, a.cuenta,
       host(a.ip_origen) AS origen, a.resultado, a.calidad, a.motivo
FROM attempt a JOIN host h USING (host_id)
ORDER BY a.ts DESC
LIMIT 30;

-- 2. Sesiones reconstruidas y tiempo activo
SELECT s.cuenta, s.session_id AS sesion, s.estado,
       to_char(s.inicio AT TIME ZONE 'America/Lima', 'DD/MM HH24:MI:SS') AS inicio,
       to_char(s.fin AT TIME ZONE 'America/Lima', 'DD/MM HH24:MI:SS') AS fin,
       s.duracion_activa_s AS segundos_activos, jsonb_array_length(s.intervalos) AS tramos,
       s.fin_estimado, s.causa_fin
FROM session s
ORDER BY s.inicio DESC
LIMIT 30;

-- 3. Cronologia de la ultima sesion cerrada: cada evidencia y como se vinculo
WITH ultima AS (SELECT session_uuid FROM session WHERE estado = 'cerrada' ORDER BY inicio DESC LIMIT 1)
SELECT to_char(e.ts_origen AT TIME ZONE 'America/Lima', 'HH24:MI:SS') AS hora,
       e.payload->>'event_id' AS evento, e.payload->>'record_id' AS record_id, l.metodo, l.confianza
FROM evidence_link l
JOIN ultima u USING (session_uuid)
JOIN evidence e USING (evidence_id)
ORDER BY e.ts_origen, e.payload->>'record_id';

-- 4. Casos ambiguos: intentos pendientes con todas las conexiones candidatas
SELECT to_char(a.ts AT TIME ZONE 'America/Lima', 'DD/MM HH24:MI:SS') AS hora, a.cuenta, a.calidad,
       f.puerto_origen, to_char(f.inicio AT TIME ZONE 'America/Lima', 'HH24:MI:SS') AS inicio_conexion,
       l.delta_ms
FROM attempt a
JOIN evidence_link l ON l.attempt_id = a.attempt_id
JOIN flow f ON f.flow_id = l.evidence_id
WHERE a.calidad = 'pendiente'
ORDER BY a.ts DESC, f.inicio;

-- 5. Cola de trabajo (todo deberia estar en 'listo'; 'error' pide revisar la ventana de la aplicacion)
SELECT estado, count(*) AS en_cola FROM work_queue GROUP BY estado ORDER BY estado;
