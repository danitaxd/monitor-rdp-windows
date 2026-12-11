"""El trabajador contra un PostgreSQL real: lee la cola, correlaciona y guarda.

Se saltan si no hay base de prueba. Para correrlas hace falta un PostgreSQL desechable en 127.0.0.1 con los roles
rdp_owner y rdp_app, la variable RDP_PRUEBAS_PUERTO con su puerto y PGPASSFILE con las claves de postgres y rdp_app.
Las pruebas crean y borran la base rdp_prueba_correlador; nunca tocan rdp_monitor.
"""
import asyncio
import logging
import os
import pathlib
import threading
import time
import unittest
import uuid

from datos import flujo, proceso, t
from test_reglas import a_las, acceso, al_018, spraying
from test_sesiones import ciclo_del_laboratorio

try:
    import psycopg
    from psycopg.types.json import Jsonb

    import ingesta
    import reglas
    import trabajador
except ImportError:
    psycopg = None

PUERTO = os.environ.get("RDP_PRUEBAS_PUERTO")
BASE = "rdp_prueba_correlador"
APP = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS = APP.parent.parent / "scripts_fase4"   # lo que ya esta instalado: permisos y esquema de la ingesta


def conectar(usuario, base=BASE):
    return psycopg.connect(host="127.0.0.1", port=int(PUERTO), user=usuario, dbname=base, autocommit=True)


@unittest.skipUnless(PUERTO and psycopg, "no hay base de prueba (variable RDP_PRUEBAS_PUERTO)")
class ConBase(unittest.TestCase):
    tablas = ("crear_tablas_correlador.sql", "crear_tablas_reglas.sql", "crear_tablas_tablero.sql")

    def setUp(self):
        with conectar("postgres", "postgres") as c:
            c.execute(f"DROP DATABASE IF EXISTS {BASE} WITH (FORCE)")
            c.execute(f"CREATE DATABASE {BASE} OWNER rdp_owner ENCODING 'UTF8' TEMPLATE template0 "
                      "LC_COLLATE 'C' LC_CTYPE 'C'")
        archivos = [SCRIPTS / "4.4_permisos_pgadmin.sql", SCRIPTS / "4.3_ANL-RDP" / "crear_esquema.sql"]
        archivos += [APP / nombre for nombre in self.tablas]
        with conectar("postgres") as c:
            for archivo in archivos:
                c.execute(archivo.read_text(encoding="utf-8").replace("rdp_monitor", BASE))
        self.conn = conectar("rdp_app")
        self.addCleanup(self.conn.close)

    def enviar(self, filas, host_id=1):
        """Entra por el mismo codigo de ingesta que usa la aplicacion."""
        registros = [{"evidence_id": f["evidence_id"], "source_key": f"prueba/{f['evidence_id']}",
                      "kind": f["kind"], "ts_origen": f["ts_origen"].isoformat(), "payload": f["payload"]}
                     for f in filas]
        res = ingesta.procesar_lote(self.conn, host_id, uuid.uuid4(), "colector", registros)
        self.assertEqual([], res["invalidos"])

    def filas(self, sql, *parametros):
        return self.conn.execute(sql, parametros or None).fetchall()

    def cola(self):
        return dict(self.filas("SELECT estado, count(*) FROM work_queue GROUP BY estado"))


class Trabajador(ConBase):
    def test_correlaciona_lo_pendiente_y_lo_guarda(self):
        red, abierto = flujo(-1), proceso(60)
        datos = [red, abierto] + ciclo_del_laboratorio()
        self.enviar(datos)

        trabajador.procesar_pendientes(self.conn)

        self.assertEqual([("éxito", "confirmado", uuid.UUID(red["evidence_id"]), "lab-02")],
                         self.filas("SELECT resultado, calidad, flow_id, cuenta FROM attempt"))
        self.assertEqual([("cerrada", 2, 492, False, "cierre de sesión", t(646))], self.filas(
            "SELECT estado, session_id, duracion_activa_s, fin_estimado, causa_fin, fin FROM session"))
        (tramos,) = self.filas("SELECT intervalos FROM session")[0]
        self.assertEqual(3, len(tramos))
        self.assertEqual([t(2).isoformat(), t(425).isoformat()], tramos[0])
        self.assertEqual([("10.20.10.10", 50100)],
                         self.filas("SELECT host(ip_origen), puerto_origen FROM flow"))
        self.assertEqual([(True,)], self.filas(
            "SELECT session_uuid IS NOT NULL FROM evidence_link WHERE evidence_id = %s", abierto["evidence_id"]))
        self.assertEqual({"listo": len(datos)}, self.cola())

    def test_un_registro_con_caracter_nulo_se_aparta_sin_tumbar_el_lote(self):
        bueno = flujo(-1)
        lote = [{"evidence_id": "a\x00b", "source_key": "x", "kind": "flow", "ts_origen": "x", "payload": {}},
                {"evidence_id": bueno["evidence_id"], "source_key": f"prueba/{bueno['evidence_id']}",
                 "kind": "flow", "ts_origen": bueno["ts_origen"].isoformat(), "payload": bueno["payload"]}]
        res = ingesta.procesar_lote(self.conn, 1, uuid.uuid4(), "colector", lote)
        self.assertEqual(["ab"], [i["evidence_id"] for i in res["invalidos"]])
        self.assertEqual([(1,)], self.filas("SELECT count(*) FROM evidence"))

    def test_sin_novedades_no_toca_nada(self):
        self.enviar([flujo(-1)] + ciclo_del_laboratorio())
        trabajador.procesar_pendientes(self.conn)
        antes = self.filas("SELECT link_id FROM evidence_link ORDER BY link_id")
        self.assertEqual({}, trabajador.procesar_pendientes(self.conn))
        self.assertEqual(antes, self.filas("SELECT link_id FROM evidence_link ORDER BY link_id"))

    def test_la_evidencia_atrasada_mejora_el_vinculo_sin_duplicar(self):
        self.enviar(ciclo_del_laboratorio())
        trabajador.procesar_pendientes(self.conn)
        [(primero, calidad)] = self.filas("SELECT attempt_id, calidad FROM attempt")
        self.assertEqual("sin asociación", calidad)
        vinculos = self.filas("SELECT count(*) FROM evidence_link")[0][0]

        self.enviar([flujo(-1)])
        trabajador.procesar_pendientes(self.conn)

        self.assertEqual([(primero, "confirmado")], self.filas("SELECT attempt_id, calidad FROM attempt"))
        self.assertEqual(1, self.filas("SELECT count(*) FROM session")[0][0])
        # solo se suma el vinculo con el flujo que llego tarde
        self.assertEqual(vinculos + 1, self.filas("SELECT count(*) FROM evidence_link")[0][0])

    def test_lo_que_no_cambia_no_se_vuelve_a_escribir(self):
        """Con miles de registros, reescribir todo en cada pasada hincharia la base."""
        self.enviar([flujo(-1)] + ciclo_del_laboratorio())
        trabajador.procesar_pendientes(self.conn)
        # ctid cambia cuando PostgreSQL escribe una version nueva de la fila
        consultas = ["SELECT ctid, link_id FROM evidence_link ORDER BY link_id",
                     "SELECT ctid, attempt_id FROM attempt", "SELECT ctid, session_uuid FROM session",
                     "SELECT ctid, flow_id FROM flow"]
        antes = [self.filas(c) for c in consultas]

        self.enviar([proceso(60)])
        trabajador.procesar_pendientes(self.conn)

        despues = [self.filas(c) for c in consultas]
        self.assertEqual(antes[0], despues[0][:-1])
        self.assertEqual(len(antes[0]) + 1, len(despues[0]))
        self.assertEqual(antes[1:], despues[1:])

    def test_un_registro_roto_no_frena_a_los_demas_y_queda_marcado(self):
        with conectar("postgres") as c:
            (otro,) = c.execute("INSERT INTO host (alias, certificado_cn, zona) VALUES ('OTRO', 'cn-otro', 'x') "
                                "RETURNING host_id").fetchone()
            roto = uuid.uuid4()
            c.execute("INSERT INTO evidence (evidence_id, host_id, source_key, kind, ts_origen, lote_id, payload) "
                      "VALUES (%s, %s, 'roto', 'flow', now(), %s, %s)", (roto, otro, uuid.uuid4(), Jsonb({})))
            c.execute("INSERT INTO work_queue (evidence_id) VALUES (%s)", (roto,))
        self.enviar(ciclo_del_laboratorio())

        with self.assertLogs("uvicorn.error", logging.ERROR):
            for _ in range(3):
                trabajador.procesar_pendientes(self.conn)

        self.assertEqual(1, self.filas("SELECT count(*) FROM session")[0][0])
        self.assertEqual([("error", 3)], self.filas(
            "SELECT estado, intentos FROM work_queue WHERE evidence_id = %s", roto))
        self.assertEqual({"listo": len(ciclo_del_laboratorio()), "error": 1}, self.cola())

    def test_el_bucle_procesa_lo_que_va_llegando_y_se_detiene(self):
        detener = threading.Event()
        hilo = threading.Thread(target=trabajador.bucle, args=(detener, lambda: conectar("rdp_app"), 0.1))
        hilo.start()
        self.addCleanup(detener.set)
        with self.assertLogs("uvicorn.error", logging.INFO) as registro:
            self.enviar(ciclo_del_laboratorio())
            limite = time.monotonic() + 10
            while "pendiente" in self.cola() and time.monotonic() < limite:
                time.sleep(0.1)
            time.sleep(0.2)
        detener.set()
        hilo.join(5)
        self.assertFalse(hilo.is_alive())
        self.assertNotIn("pendiente", self.cola())
        self.assertTrue(any("correlador" in linea and "sesiones" in linea for linea in registro.output))


class DentroDeLaAplicacion(ConBase):
    def test_al_arrancar_la_aplicacion_arranca_el_trabajador_y_lo_detiene_al_salir(self):
        try:
            import main
        except ImportError:
            self.skipTest("FastAPI no esta instalado")
        entorno = {"RDP_DB_PORT": PUERTO, "RDP_DB_NAME": BASE}
        anterior = {k: os.environ.get(k) for k in entorno}
        os.environ.update(entorno)
        self.addCleanup(lambda: [os.environ.pop(k) if v is None else os.environ.__setitem__(k, v)
                                 for k, v in anterior.items()])
        self.enviar(ciclo_del_laboratorio())

        async def arrancar():
            async with main.app.router.lifespan_context(main.app):
                limite = time.monotonic() + 10
                while "pendiente" in self.cola() and time.monotonic() < limite:
                    await asyncio.sleep(0.1)

        asyncio.run(arrancar())
        self.assertNotIn("pendiente", self.cola())
        self.assertEqual([], [h.name for h in threading.enumerate() if h.name == "correlador"])


class Alertas(ConBase):
    def alertas(self):
        return self.filas("SELECT alert_id, score, severidad, ruleset, estado FROM alert ORDER BY ruleset")

    def como_responsable(self, *sentencias):
        with conectar("postgres") as c:
            for sql in sentencias:
                c.execute(sql)

    def test_las_reglas_que_carga_el_sql_son_las_del_codigo(self):
        filas = self.filas("SELECT r.rule_id, r.version, r.puntos, r.habilitada, r.parametros "
                           "FROM rule_vigente v JOIN rule r USING (rule_id, version)")
        self.assertEqual(reglas.RULESET_BASE, reglas.desde_filas(filas))

    def test_la_aplicacion_no_puede_cambiar_una_version_de_regla(self):
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            self.conn.execute("UPDATE rule SET puntos = 0")

    def test_guarda_la_alerta_con_sus_reglas_y_su_evidencia(self):
        datos = al_018()
        self.enviar(datos)

        trabajador.procesar_pendientes(self.conn)

        [(alert_id, *resto)] = self.alertas()
        self.assertEqual([90, "Crítica", "reglas-1.0", "nueva"], resto)
        self.assertEqual([("R-01", 1, 25, 5), ("R-02", 1, 30, 6), ("R-03", 1, 15, 1), ("R-04", 1, 10, 1),
                          ("R-05", 1, 15, 1)], self.filas(
            "SELECT rule_id, version, puntos, cardinality(evidencias) FROM alert_rule ORDER BY rule_id"))
        # la alerta apunta al inicio de sesion correcto y cada regla a evidencia que existe
        self.assertEqual([("éxito", "lab-07")], self.filas(
            "SELECT i.resultado, i.cuenta FROM alert a JOIN attempt i USING (attempt_id)"))
        self.assertEqual([("4672",)], self.filas(
            "SELECT e.payload->>'event_id' FROM alert_rule r JOIN evidence e USING (evidence_id) "
            "WHERE r.rule_id = 'R-05'"))
        self.assertEqual([(0,)], self.filas(
            "SELECT count(*) FROM alert_rule r, unnest(r.evidencias) x LEFT JOIN evidence e ON e.evidence_id = x "
            "WHERE e.evidence_id IS NULL"))

    def test_la_evidencia_nueva_actualiza_la_misma_alerta(self):
        datos = al_018()
        self.enviar(datos[:-3])               # sin el exito ni el 4672: solo los fallos
        trabajador.procesar_pendientes(self.conn)
        [(alert_id, puntos, *_)] = self.alertas()
        self.assertEqual(25, puntos)

        self.enviar(datos[-3:])
        trabajador.procesar_pendientes(self.conn)

        self.assertEqual([(alert_id, 90, "Crítica", "reglas-1.0", "nueva")], self.alertas())
        self.assertEqual(5, self.filas("SELECT count(*) FROM alert_rule")[0][0])

    def test_lo_que_ya_reviso_el_analista_no_se_pisa(self):
        self.enviar(al_018())
        trabajador.procesar_pendientes(self.conn)
        self.conn.execute("UPDATE alert SET estado = 'en revisión'")
        antes = self.filas("SELECT ctid FROM alert")

        self.enviar(acceso(a_las(7, 10), puerto=53000, logon_id="0x7101"))   # un acceso normal posterior
        trabajador.procesar_pendientes(self.conn)

        self.assertEqual(antes, self.filas("SELECT ctid FROM alert"))
        self.assertEqual([("en revisión",)], self.filas("SELECT estado FROM alert"))

    def test_una_version_nueva_de_regla_se_aplica_y_al_revertirla_vuelve_el_puntaje(self):
        """CP-07: revertir una regla reproduce el puntaje anterior; la alerta de cada version se conserva."""
        estado = {}
        self.enviar(al_018())
        trabajador.procesar_pendientes(self.conn, estado)
        [(original, *_)] = self.alertas()

        self.como_responsable(
            "INSERT INTO rule (rule_id, version, puntos, habilitada, parametros, nota) "
            "SELECT rule_id, 2, puntos, false, parametros, 'prueba' FROM rule WHERE rule_id = 'R-04'",
            "UPDATE rule_vigente SET version = 2 WHERE rule_id = 'R-04'")
        trabajador.procesar_pendientes(self.conn, estado)

        alertas = self.alertas()
        self.assertEqual([(original, 90, "Crítica", "reglas-1.0", "nueva")], alertas[:1])
        self.assertEqual([(80, "Crítica", "reglas-1.0 + R-04 v2")], [tuple(a[1:4]) for a in alertas[1:]])
        self.assertEqual(4, self.filas("SELECT count(*) FROM alert_rule WHERE alert_id = %s", alertas[1][0])[0][0])

        self.como_responsable("UPDATE rule_vigente SET version = 1 WHERE rule_id = 'R-04'")
        antes = self.filas("SELECT ctid FROM alert ORDER BY ruleset")
        trabajador.procesar_pendientes(self.conn, estado)

        self.assertEqual(alertas, self.alertas())
        self.assertEqual(antes, self.filas("SELECT ctid FROM alert ORDER BY ruleset"))

    def test_el_numero_de_alerta_es_correlativo_aunque_se_recalcule(self):
        """El tablero muestra AL-001, AL-002...: recalcular una alerta no debe gastar numeros."""
        self.enviar(al_018())
        trabajador.procesar_pendientes(self.conn)
        for dia in (6, 7):
            self.enviar(acceso(a_las(dia, 10), puerto=53000 + dia, logon_id=hex(0x7100 + dia)))
            trabajador.procesar_pendientes(self.conn)
        self.enviar(spraying(a_las(7, 12)))
        trabajador.procesar_pendientes(self.conn)
        self.assertEqual([(1, 90), (2, 55)], self.filas("SELECT numero, score FROM alert ORDER BY numero"))

    def test_sin_cambios_en_las_reglas_no_vuelve_a_evaluar(self):
        estado = {}
        self.enviar(al_018())
        trabajador.procesar_pendientes(self.conn, estado)
        self.assertEqual({}, trabajador.procesar_pendientes(self.conn, estado))


class SinLasTablas(ConBase):
    tablas = ()

    def test_avisa_una_vez_que_falta_el_sql_y_no_gasta_intentos(self):
        self.enviar(ciclo_del_laboratorio())
        detener = threading.Event()
        hilo = threading.Thread(target=trabajador.bucle, args=(detener, lambda: conectar("rdp_app"), 0.1))
        with self.assertLogs("uvicorn.error", logging.ERROR) as registro:
            hilo.start()
            time.sleep(1)
            detener.set()
            hilo.join(5)
        self.assertEqual(1, len(registro.output), registro.output)
        self.assertIn("crear_tablas_correlador.sql", registro.output[0])
        self.assertEqual([("pendiente", 0)], self.filas("SELECT DISTINCT estado, intentos FROM work_queue"))


class SinLasTablasDeReglas(SinLasTablas):
    tablas = ("crear_tablas_correlador.sql",)

    def test_avisa_una_vez_que_falta_el_sql_y_no_gasta_intentos(self):
        self.enviar(ciclo_del_laboratorio())
        detener = threading.Event()
        hilo = threading.Thread(target=trabajador.bucle, args=(detener, lambda: conectar("rdp_app"), 0.1))
        with self.assertLogs("uvicorn.error", logging.ERROR) as registro:
            hilo.start()
            time.sleep(1)
            detener.set()
            hilo.join(5)
        self.assertEqual(1, len(registro.output), registro.output)
        self.assertIn("crear_tablas_reglas.sql", registro.output[0])
        self.assertEqual([("pendiente", 0)], self.filas("SELECT DISTINCT estado, intentos FROM work_queue"))


if __name__ == "__main__":
    unittest.main()
