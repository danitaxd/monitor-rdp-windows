-- CP-04: resultado de los 40 escenarios de cp04_escenarios.ps1 (la ultima tanda enviada).
-- En pgAdmin, en la base rdp_monitor: abrir este archivo y pulsar F5. Solo lee; no cambia nada.
-- Un escenario "dio alerta" si alguna regla de alguna alerta cita evidencia de ese escenario.
-- Aprueba si: deteccion >= 90 %, falsos positivos <= 10 % y A20 (caso AL-018) = 90.
WITH tanda AS (
    SELECT max(split_part(source_key, '/', 3)) AS t FROM evidence WHERE source_key LIKE 'prueba/cp04/%'
), escenarios AS (
    SELECT DISTINCT split_part(e.source_key, '/', 4) AS escenario
    FROM evidence e, tanda WHERE e.source_key LIKE 'prueba/cp04/' || tanda.t || '/%'
), detectados AS (
    SELECT split_part(e.source_key, '/', 4) AS escenario, max(a.score) AS score,
           string_agg(DISTINCT r.rule_id, ' ' ORDER BY r.rule_id) AS reglas
    FROM alert a
    JOIN alert_rule r USING (alert_id)
    CROSS JOIN LATERAL unnest(r.evidencias) AS u(evidence_id)
    JOIN evidence e ON e.evidence_id = u.evidence_id
    CROSS JOIN tanda
    WHERE e.source_key LIKE 'prueba/cp04/' || tanda.t || '/%'
    GROUP BY 1
), filas AS (
    SELECT s.escenario,
           CASE WHEN s.escenario LIKE 'A%' THEN 'ataque' ELSE 'normal' END AS etiqueta,
           coalesce(d.score, 0) AS score, coalesce(d.reglas, '') AS reglas,
           CASE WHEN s.escenario LIKE 'A%' THEN (CASE WHEN d.score IS NULL THEN 'FN' ELSE 'VP' END)
                ELSE (CASE WHEN d.score IS NULL THEN 'VN' ELSE 'FP' END) END AS resultado
    FROM escenarios s LEFT JOIN detectados d USING (escenario)
)
SELECT escenario, etiqueta, score, reglas, resultado FROM filas
UNION ALL
SELECT 'Total', (SELECT t FROM tanda),
       (SELECT score FROM filas WHERE escenario = 'A20'),
       format('VP %s · FN %s · FP %s · VN %s',
              count(*) FILTER (WHERE resultado = 'VP'), count(*) FILTER (WHERE resultado = 'FN'),
              count(*) FILTER (WHERE resultado = 'FP'), count(*) FILTER (WHERE resultado = 'VN')),
       format('detección %s %% · falsos positivos %s %%',
              round(100.0 * count(*) FILTER (WHERE resultado = 'VP') / nullif(count(*) FILTER (WHERE etiqueta = 'ataque'), 0)),
              round(100.0 * count(*) FILTER (WHERE resultado = 'FP') / nullif(count(*) FILTER (WHERE etiqueta = 'normal'), 0)))
FROM filas
ORDER BY 1;
