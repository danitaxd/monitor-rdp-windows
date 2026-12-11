"""Trabajador de correlacion y reglas (monolito modular de ANL-RDP).

Cuando hay filas pendientes en work_queue, vuelve a correlacionar la evidencia de ese equipo, evalua las reglas
vigentes y guarda intentos, sesiones y alertas. Los identificadores salen de la propia evidencia, asi que repetir
el calculo actualiza las filas en vez de duplicarlas. Corre como un hilo dentro de la aplicacion de ingesta (main.py).
"""
import logging
import uuid
from collections import defaultdict
from datetime import timezone

import psycopg
from psycopg.types.json import Jsonb

import reglas
from correlador import correlacionar

log = logging.getLogger("uvicorn.error")
MAX_INTENTOS = 3

TABLAS = {
    "crear_tablas_correlador.sql": ("flow", "attempt", "session", "evidence_link"),
    "crear_tablas_reglas.sql": ("rule", "rule_vigente", "alert", "alert_rule"),
}
COLUMNAS_INTENTO = ("attempt_id", "host_id", "flow_id", "cuenta", "ip_origen", "resultado", "calidad", "motivo", "ts")
_REGLAS_VIGENTES = ("SELECT r.rule_id, r.version, r.puntos, r.habilitada, r.parametros "
                    "FROM rule_vigente v JOIN rule r USING (rule_id, version)")

_PENDIENTES = ("SELECT q.queue_id FROM work_queue q JOIN evidence e USING (evidence_id) "
               "WHERE q.estado = 'pendiente' AND e.host_id = %s")


class FaltanTablas(Exception):
    pass


def procesar_pendientes(conn, estado=None):
    """Una pasada. Devuelve {host_id: resumen} de los equipos que se procesaron.

    estado es un diccionario que el bucle conserva entre pasadas: recuerda con que reglas se evaluo. Si cambia la
    version vigente de alguna regla, se vuelven a evaluar todos los equipos aunque no tengan nada pendiente.
    """
    with conn.transaction():
        _comprobar_tablas(conn)
        ruleset = reglas.desde_filas(conn.execute(_REGLAS_VIGENTES).fetchall())
        if estado is not None and estado.get("ruleset") != ruleset["version"]:
            consulta = ("SELECT h.host_id FROM host h "
                        "WHERE EXISTS (SELECT 1 FROM evidence e WHERE e.host_id = h.host_id) ORDER BY 1")
        else:
            consulta = ("SELECT DISTINCT e.host_id FROM work_queue q JOIN evidence e USING (evidence_id) "
                        "WHERE q.estado = 'pendiente' ORDER BY 1")
        equipos = [f[0] for f in conn.execute(consulta).fetchall()]
    resumen = {}
    for host_id in equipos:
        try:
            resumen[host_id] = _procesar_equipo(conn, host_id, ruleset)
        except (psycopg.errors.UndefinedTable, psycopg.OperationalError):
            raise   # no es culpa de los datos: se reintenta sin gastar intentos
        except Exception:
            log.exception("correlador: no se pudo correlacionar el equipo %s", host_id)
            _anotar_fallo(conn, host_id)
    if estado is not None:
        estado["ruleset"] = ruleset["version"]
    return resumen


def _comprobar_tablas(conn):
    nombres = [t for tablas in TABLAS.values() for t in tablas]
    faltan = {f[0] for f in conn.execute(
        "SELECT t FROM unnest(%s::text[]) t WHERE to_regclass(t) IS NULL", (nombres,)).fetchall()}
    archivos = [archivo for archivo, tablas in TABLAS.items() if faltan.intersection(tablas)]
    if archivos:
        raise FaltanTablas(" y ".join(archivos))


def _procesar_equipo(conn, host_id, ruleset):
    with conn.transaction():
        tomadas = [f[0] for f in conn.execute(_PENDIENTES, (host_id,)).fetchall()]
        # shortcut: se recalcula TODA la evidencia del equipo en cada vuelta (3 s); probado con 30 000 eventos
        # por equipo (test_carga, CP-05/CP-09). Si se pasa mucho, correlacionar solo una ventana alrededor de lo nuevo.
        filas = [
            {"evidence_id": eid, "host_id": host_id, "kind": kind,
             "ts_origen": ts.astimezone(timezone.utc), "payload": payload}
            for eid, kind, ts, payload in conn.execute(
                "SELECT evidence_id::text, kind, ts_origen, payload FROM evidence WHERE host_id = %s", (host_id,))
        ]
        resultado = correlacionar(filas)
        alertas = reglas.evaluar(resultado["intentos"], ruleset)
        _guardar(conn, host_id, resultado)
        with conn.cursor() as cur:
            _guardar_alertas(cur, host_id, alertas, ruleset["version"])
        conn.execute("UPDATE work_queue SET estado = 'listo', intentos = intentos + 1, actualizado = now() "
                     "WHERE queue_id = ANY(%s)", (tomadas,))
    return {"nuevos": len(tomadas), "intentos": len(resultado["intentos"]), "sesiones": len(resultado["sesiones"]),
            "alertas": len(alertas)}


def _anotar_fallo(conn, host_id):
    """Tras varios fallos las filas quedan en 'error' para revisarlas, en vez de repetirse sin fin."""
    with conn.transaction():
        conn.execute(
            "UPDATE work_queue SET intentos = intentos + 1, actualizado = now(), "
            "estado = CASE WHEN intentos + 1 >= %s THEN 'error' ELSE 'pendiente' END "
            f"WHERE queue_id IN ({_PENDIENTES})", (MAX_INTENTOS, host_id))


def _insertar(cur, tabla, filas, clave=()):
    """INSERT de diccionarios; con clave (una columna o varias), actualiza la fila que ya existe solo si cambio algo."""
    if not filas:
        return
    clave = (clave,) if isinstance(clave, str) else clave
    columnas = list(filas[0])
    sql = f"INSERT INTO {tabla} ({', '.join(columnas)}) VALUES ({', '.join(['%s'] * len(columnas))})"
    if clave:
        resto = [c for c in columnas if c not in clave]
        sql += (f" ON CONFLICT ({', '.join(clave)}) DO UPDATE SET " + ", ".join(f"{c} = EXCLUDED.{c}" for c in resto)
                + f" WHERE ({', '.join(f'{tabla}.{c}' for c in resto)}) IS DISTINCT FROM "
                + f"({', '.join(f'EXCLUDED.{c}' for c in resto)})")
    cur.executemany(sql, [[f[c] for c in columnas] for f in filas])


def _guardar(conn, host_id, r):
    sesiones = [
        {**{c: s[c] for c in ("session_uuid", "host_id", "boot_id", "session_id", "logon_key", "cuenta", "ip_origen",
                              "estado", "inicio", "fin", "fin_estimado", "causa_fin", "duracion_activa_s")},
         "intervalos": Jsonb([[a.isoformat(), b.isoformat() if b else None] for a, b in s["intervalos"]])}
        for s in r["sesiones"]
    ]
    with conn.cursor() as cur:
        _insertar(cur, "flow", r["flujos"], clave="flow_id")
        _insertar(cur, "attempt", [{c: i[c] for c in COLUMNAS_INTENTO} for i in r["intentos"]], clave="attempt_id")
        _insertar(cur, "session", sesiones, clave="session_uuid")
        nuevos, sobran = _comparar_vinculos(cur, host_id, r["vinculos"])
        cur.execute("DELETE FROM evidence_link WHERE link_id = ANY(%s)", (sobran,))
        # lo que ya no se deduce (por ejemplo, un intento que resulto ser una reconexion) se retira
        cur.execute("DELETE FROM attempt WHERE host_id = %s AND NOT attempt_id = ANY(%s::uuid[])",
                    (host_id, [i["attempt_id"] for i in r["intentos"]]))
        cur.execute("DELETE FROM session WHERE host_id = %s AND NOT session_uuid = ANY(%s::uuid[])",
                    (host_id, [s["session_uuid"] for s in r["sesiones"]]))
        _insertar(cur, "evidence_link", nuevos)


def _guardar_alertas(cur, host_id, alertas, nombre_reglas):
    """Guarda las alertas calculadas con estas reglas. No toca estado ni creado, que son del analista.

    Las nuevas se insertan y las que ya estaban se actualizan solo si cambio algo: un INSERT ... ON CONFLICT
    gastaria un numero de alerta (AL-001, AL-002...) en cada pasada aunque la fila ya existiera.
    """
    filas = [{"alert_id": a["alert_id"], "host_id": host_id, "attempt_id": a["attempt_id"], "caso": a["caso"],
              "ocurrido": a["ocurrido"], "score": a["score"], "severidad": a["severidad"], "ruleset": a["ruleset"],
              "etiquetas": a["etiquetas"]} for a in alertas]
    cur.execute("SELECT alert_id::text FROM alert WHERE alert_id = ANY(%s::uuid[])", ([f["alert_id"] for f in filas],))
    existentes = {f[0] for f in cur.fetchall()}
    _insertar(cur, "alert", [f for f in filas if f["alert_id"] not in existentes])
    cambiar = [f for f in filas if f["alert_id"] in existentes]
    if cambiar:
        columnas = [c for c in filas[0] if c != "alert_id"]
        cur.executemany(
            f"UPDATE alert SET ({', '.join(columnas)}) = ROW({', '.join(['%s'] * len(columnas))}) "
            f"WHERE alert_id = %s AND ({', '.join(columnas)}) IS DISTINCT FROM ({', '.join(['%s'] * len(columnas))})",
            [[f[c] for c in columnas] + [f["alert_id"]] + [f[c] for c in columnas] for f in cambiar])
    filas = [{"alert_id": a["alert_id"], "rule_id": r["rule_id"], "version": r["version"], "puntos": r["puntos"],
              "detalle": r["detalle"], "evidence_id": r["evidencias"][0],
              "evidencias": [uuid.UUID(e) for e in r["evidencias"]]}
             for a in alertas for r in a["reglas"]]
    _insertar(cur, "alert_rule", filas, clave=("alert_id", "rule_id"))
    ids = [a["alert_id"] for a in alertas]
    # una regla que dejo de cumplirse en una alerta que sigue
    cur.execute("DELETE FROM alert_rule WHERE alert_id = ANY(%s::uuid[]) AND NOT (alert_id::text || ' ' || rule_id) "
                "= ANY(%s)", (ids, [f"{f['alert_id']} {f['rule_id']}" for f in filas]))
    # una alerta que ya no se deduce con estas reglas; si el analista ya la reviso, se conserva
    cur.execute("DELETE FROM alert WHERE host_id = %s AND ruleset = %s AND estado = 'nueva' "
                "AND NOT alert_id = ANY(%s::uuid[])", (host_id, nombre_reglas, ids))


def _comparar_vinculos(cur, host_id, deducidos):
    """Devuelve (vinculos que faltan por guardar, link_id de los que ya no se deducen)."""
    columnas = ("evidence_id", "attempt_id", "session_uuid", "metodo", "confianza", "delta_ms", "version")
    guardados = defaultdict(list)
    cur.execute(
        "SELECT l.link_id, l.evidence_id::text, l.attempt_id::text, l.session_uuid::text, l.metodo, l.confianza, "
        "l.delta_ms, l.version FROM evidence_link l JOIN evidence e USING (evidence_id) WHERE e.host_id = %s",
        (host_id,))
    for link_id, *valores in cur.fetchall():
        guardados[tuple(valores)].append(link_id)
    nuevos = []
    for v in deducidos:
        iguales = guardados.get(tuple(v[c] for c in columnas))
        if iguales:
            iguales.pop()
        else:
            nuevos.append(v)
    return nuevos, [link_id for ids in guardados.values() for link_id in ids]


def bucle(detener, conectar, intervalo=3.0):
    """Repite la pasada hasta que se pida detener. Un fallo no mata el hilo; cada aviso se escribe una vez."""
    aviso, estado = None, {}
    while not detener.is_set():
        try:
            with conectar() as conn:
                for host_id, r in procesar_pendientes(conn, estado).items():
                    log.info("correlador: equipo %s, %d registros nuevos; ahora %d intentos, %d sesiones y %d alertas"
                             " (%s)", host_id, r["nuevos"], r["intentos"], r["sesiones"], r["alertas"],
                             estado["ruleset"])
            aviso = None
        except FaltanTablas as e:
            aviso = _avisar(aviso, f"faltan las tablas: ejecuta {e} en pgAdmin")
        except psycopg.errors.UndefinedTable as e:
            aviso = _avisar(aviso, f"falta una tabla ({str(e).strip().splitlines()[0]})")
        except psycopg.OperationalError as e:
            aviso = _avisar(aviso, f"sin conexion con PostgreSQL ({str(e).strip().splitlines()[0]})")
        except Exception as e:
            aviso = _avisar(aviso, f"error inesperado: {type(e).__name__}: {e}")
        detener.wait(intervalo)


def _avisar(anterior, texto):
    if texto != anterior:
        log.error("correlador: %s", texto)
    return texto
