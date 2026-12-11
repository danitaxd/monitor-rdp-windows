-- CP-05 y CP-09: resultado de cada tanda de cp05_cp09_carga.ps1 (una fila por tanda).
-- En pgAdmin, en la base rdp_monitor: abrir este archivo y pulsar F5. Solo lee; no cambia nada.
--   recibidos       registros de la tanda que estan en la base (deben ser 30 000)
--   minutos_total   del primer registro generado al ultimo guardado (CP-05: 30 o menos)
--   duplicados      registros con el mismo source_key (debe ser 0) y rechazados por la ingesta
--   p95_ingesta_s   del evento generado en WIN-RDP a guardado en la base
--   p95_tablero_s   del evento generado a procesado por el correlador, es decir visible en el tablero (CP-09: 20 o menos)
--   sin_procesar    registros que el correlador aun no proceso (esperar y volver a pulsar F5 si no es 0)
WITH carga AS (
    SELECT split_part(e.source_key, '/', 3) AS prueba, split_part(e.source_key, '/', 4) AS tanda, e.source_key,
           e.ts_origen, e.ts_recibido, q.estado, q.actualizado
    FROM evidence e LEFT JOIN work_queue q USING (evidence_id)
    WHERE e.source_key LIKE 'prueba/carga/%'
)
SELECT prueba, tanda,
       count(*) AS recibidos,
       round(extract(epoch FROM max(ts_recibido) - min(ts_origen)) / 60, 1) AS minutos_total,
       count(*) - count(DISTINCT source_key) AS duplicados,
       (SELECT count(*) FROM evidence_rejected r WHERE r.crudo LIKE '%prueba/carga/' || c.prueba || '/' || c.tanda || '/%') AS rechazados,
       round(percentile_cont(0.95) WITHIN GROUP (ORDER BY extract(epoch FROM ts_recibido - ts_origen))::numeric, 1) AS p95_ingesta_s,
       round(percentile_cont(0.95) WITHIN GROUP (ORDER BY extract(epoch FROM actualizado - ts_origen))
             FILTER (WHERE estado = 'listo')::numeric, 1) AS p95_tablero_s,
       round(max(extract(epoch FROM actualizado - ts_origen)) FILTER (WHERE estado = 'listo')::numeric, 1) AS max_tablero_s,
       count(*) FILTER (WHERE estado IS DISTINCT FROM 'listo') AS sin_procesar,
       to_char(min(ts_origen), 'DD/MM HH24:MI:SS') AS primero_generado,
       to_char(max(ts_recibido), 'DD/MM HH24:MI:SS') AS ultimo_guardado
FROM carga c
GROUP BY prueba, tanda
ORDER BY tanda;
