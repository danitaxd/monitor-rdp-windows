"""La API del tablero contra un PostgreSQL real y una aplicacion real (uvicorn en un hilo).

Se saltan si no hay base de prueba (ver test_trabajador.py). Las contrasenas y semillas son de prueba y se
generan al azar en cada corrida.
"""
import csv
import http.client
import io
import json
import os
import re
import secrets
import shutil
import socket
import tempfile
import threading
import time
import unittest
import uuid

import test_trabajador as tt
from datos import flujo, proceso, t
from test_reglas import al_018
from test_sesiones import ciclo_del_laboratorio

try:
    import uvicorn

    import main
    import seguridad
    import trabajador
    import usuarios
except ImportError:
    uvicorn = None

PUERTO = None
_servidor = None


def setUpModule():
    global PUERTO, _servidor, _carpeta
    if not (tt.PUERTO and tt.psycopg and uvicorn):
        return
    _carpeta = tempfile.mkdtemp()
    os.environ.update({"RDP_DB_PORT": tt.PUERTO, "RDP_DB_NAME": tt.BASE,
                       "RDP_CLAVE_TOTP": os.path.join(_carpeta, "clave_totp.key")})
    seguridad.crear_clave(os.environ["RDP_CLAVE_TOTP"])
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        PUERTO = s.getsockname()[1]
    _servidor = uvicorn.Server(uvicorn.Config(main.app, host="127.0.0.1", port=PUERTO, lifespan="off",
                                              log_level="warning"))
    threading.Thread(target=_servidor.run, daemon=True).start()
    limite = time.monotonic() + 10
    while not _servidor.started and time.monotonic() < limite:
        time.sleep(0.05)


def tearDownModule():
    if _servidor:
        _servidor.should_exit = True
        shutil.rmtree(_carpeta, ignore_errors=True)


def codigo(semilla, desfase=0):
    return seguridad.codigo_totp(semilla, int(time.time() // 30) + desfase)


class Respuesta:
    def __init__(self, estado, cabeceras, cuerpo):
        self.estado, self.cabeceras, self.cuerpo = estado, cabeceras, cuerpo

    def json(self):
        return json.loads(self.cuerpo)


class Navegador:
    """Cliente HTTP minimo que guarda la cookie de sesion y manda el token CSRF, como el tablero."""

    def __init__(self, ip="10.20.40.10"):
        self.ip, self.cookie, self.csrf, self.set_cookie = ip, None, None, None

    def pedir(self, metodo, ruta, cuerpo=None, cabeceras=None, csrf=True):
        h = {"X-Real-IP": self.ip}
        if self.cookie:
            h["Cookie"] = f"rdp_sesion={self.cookie}"
        if csrf and self.csrf and metodo != "GET":
            h["X-CSRF"] = self.csrf
        datos = None
        if cuerpo is not None:
            datos = json.dumps(cuerpo).encode()
            h["Content-Type"] = "application/json"
        h.update(cabeceras or {})
        c = http.client.HTTPConnection("127.0.0.1", PUERTO, timeout=20)
        c.request(metodo, ruta, body=datos, headers=h)
        r = c.getresponse()
        cuerpo = r.read()
        for v in r.headers.get_all("Set-Cookie") or []:
            m = re.match(r"rdp_sesion=([^;]*)", v)
            if m:
                self.cookie, self.set_cookie = m.group(1) or None, v
        c.close()
        return Respuesta(r.status, r.headers, cuerpo)

    def get(self, ruta, **kw):
        return self.pedir("GET", ruta, **kw)

    def post(self, ruta, cuerpo=None, **kw):
        return self.pedir("POST", ruta, cuerpo if cuerpo is not None else {}, **kw)

    def entrar(self, usuario, clave, semilla, desfase=0):
        r = self.post("/api/v1/auth/login", {"usuario": usuario, "clave": clave})
        assert r.estado == 200, (r.estado, r.cuerpo)
        r = self.post("/api/v1/auth/mfa", {"codigo": codigo(semilla, desfase)})
        assert r.estado == 200, (r.estado, r.cuerpo)
        self.csrf = r.json()["csrf"]
        return r


@unittest.skipUnless(tt.PUERTO and tt.psycopg and uvicorn, "no hay base de prueba o faltan paquetes")
class ConTablero(tt.ConBase):
    def setUp(self):
        super().setUp()
        self.cifrador = seguridad.Cifrador(os.environ["RDP_CLAVE_TOTP"])
        self.cuentas = {}
        for usuario, rol in (("ana", "analista"), ("tito", "administrador"), ("rosa", "responsable")):
            clave = secrets.token_urlsafe(16)
            semilla = usuarios.crear(self.conn, usuario, rol, clave, self.cifrador, actor="prueba")
            self.cuentas[usuario] = (usuario, clave, semilla)

    def como(self, usuario, ip="10.20.40.10"):
        n = Navegador(ip)
        n.entrar(*self.cuentas[usuario])
        return n

    def auditoria(self, **filtro):
        condiciones = " AND ".join(f"{k} = %s" for k in filtro) or "true"
        return self.filas(f"SELECT actor, accion, resultado FROM audit_log WHERE {condiciones} ORDER BY audit_id",
                          *filtro.values())

    def cargar_datos(self):
        """AL-018 (dias 3 y 5 de diciembre) y una sesion completa con notepad y cmd (06/12)."""
        self.enviar(al_018() + [flujo(-1), proceso(60), proceso(61, ejecutable=r"C:\Windows\System32\cmd.exe")]
                    + ciclo_del_laboratorio())
        trabajador.procesar_pendientes(self.conn)


class Acceso(ConTablero):
    """CP-06: MFA valido, ausente y reutilizado; todo intento queda en la auditoria."""

    def test_contrasena_y_codigo_correctos_abren_la_sesion(self):
        n = Navegador()
        r = n.post("/api/v1/auth/login", {"usuario": "ana", "clave": self.cuentas["ana"][1]})
        self.assertEqual((200, {"paso": "mfa"}), (r.estado, r.json()))
        for atributo in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/"):
            self.assertIn(atributo, n.set_cookie)
        parcial = n.cookie

        r = n.post("/api/v1/auth/mfa", {"codigo": codigo(self.cuentas["ana"][2])})
        self.assertEqual(200, r.estado)
        self.assertEqual(("ana", "analista"), (r.json()["usuario"], r.json()["rol"]))
        self.assertNotEqual(parcial, n.cookie, "la sesion completa usa un token nuevo")
        n.csrf = r.json()["csrf"]
        self.assertEqual(200, n.get("/api/v1/auth/yo").estado)
        self.assertEqual([("ana", "POST /api/v1/auth/login", "ok"), ("ana", "POST /api/v1/auth/mfa", "ok")],
                         self.auditoria(actor="ana")[:2])
        # en la base no queda el token, solo su huella
        self.assertEqual([], self.filas("SELECT 1 FROM web_session WHERE token_hash = %s", n.cookie.encode()))

    def test_una_contrasena_mala_no_dice_si_el_usuario_existe(self):
        malo = Navegador().post("/api/v1/auth/login", {"usuario": "ana", "clave": "no es la clave"})
        nadie = Navegador().post("/api/v1/auth/login", {"usuario": "nadie", "clave": "no es la clave"})
        self.assertEqual((401, 401), (malo.estado, nadie.estado))
        self.assertEqual(malo.json(), nadie.json())
        self.assertEqual([("ana", "fallo"), ("nadie", "fallo")], self.filas(
            "SELECT actor, resultado FROM audit_log WHERE accion = 'POST /api/v1/auth/login' ORDER BY audit_id"))

    def test_sin_el_codigo_no_se_entra(self):
        n = Navegador()
        n.post("/api/v1/auth/login", {"usuario": "ana", "clave": self.cuentas["ana"][1]})
        self.assertEqual(401, n.get("/api/v1/alerts").estado)          # sesion parcial: no vale
        self.assertEqual(401, n.post("/api/v1/auth/mfa", {"codigo": ""}).estado)
        self.assertEqual(401, n.post("/api/v1/auth/mfa", {}).estado)
        self.assertEqual(401, n.post("/api/v1/auth/mfa", {"codigo": "000000" if codigo(self.cuentas["ana"][2]) != "000000"
                                                          else "111111"}).estado)
        self.assertEqual(401, n.get("/api/v1/auth/yo").estado)
        resultados = [r for _, accion, r in self.auditoria(actor="ana") if accion != "POST /api/v1/auth/login"]
        # sin permiso = denegado; codigo que falta o es incorrecto = fallo de autenticacion
        self.assertEqual(["denegado", "fallo", "fallo", "fallo", "denegado"], resultados)

    def test_un_codigo_ya_usado_no_sirve_otra_vez(self):
        usuario, clave, semilla = self.cuentas["ana"]
        Navegador().entrar(usuario, clave, semilla)
        n = Navegador()
        n.post("/api/v1/auth/login", {"usuario": usuario, "clave": clave})
        r = n.post("/api/v1/auth/mfa", {"codigo": codigo(semilla)})
        self.assertEqual(401, r.estado)
        self.assertIn("ya se usó", r.json()["detail"])
        # el siguiente codigo del telefono si sirve
        self.assertEqual(200, n.post("/api/v1/auth/mfa", {"codigo": codigo(semilla, 1)}).estado)

    def test_cinco_codigos_malos_anulan_la_sesion_parcial(self):
        usuario, clave, semilla = self.cuentas["ana"]
        n = Navegador()
        n.post("/api/v1/auth/login", {"usuario": usuario, "clave": clave})
        bueno = codigo(semilla)
        malo = str((int(bueno) + 500000) % 1000000).zfill(6)
        for _ in range(5):
            n.post("/api/v1/auth/mfa", {"codigo": malo})
        self.assertEqual(401, n.post("/api/v1/auth/mfa", {"codigo": bueno}).estado)

    def test_cinco_contrasenas_malas_bloquean_la_cuenta_un_rato(self):
        usuario, clave, semilla = self.cuentas["ana"]
        for _ in range(5):
            Navegador().post("/api/v1/auth/login", {"usuario": usuario, "clave": "no es la clave"})
        r = Navegador().post("/api/v1/auth/login", {"usuario": usuario, "clave": clave})
        self.assertEqual(429, r.estado)
        with tt.conectar("postgres") as c:      # pasan 15 minutos (rdp_app no puede cambiar la auditoria)
            c.execute("UPDATE audit_log SET ts = ts - interval '16 minutes'")
        self.assertEqual(200, Navegador().post("/api/v1/auth/login", {"usuario": usuario, "clave": clave}).estado)

    def test_el_bloqueo_no_dice_si_el_usuario_existe(self):
        respuestas = []
        for usuario in ("ana", "nadie"):
            for _ in range(5):
                Navegador().post("/api/v1/auth/login", {"usuario": usuario, "clave": "no es la clave"})
            r = Navegador().post("/api/v1/auth/login", {"usuario": usuario, "clave": "no es la clave"})
            respuestas.append((r.estado, r.json()))
        self.assertEqual(429, respuestas[0][0])
        self.assertEqual(respuestas[0], respuestas[1])

    def test_una_rafaga_de_intentos_a_la_vez_no_se_salta_el_bloqueo(self):
        from concurrent.futures import ThreadPoolExecutor
        intento = lambda _: Navegador("10.20.40.77").post("/api/v1/auth/login", {"usuario": "ana", "clave": "no es la clave"}).estado
        with ThreadPoolExecutor(15) as hilos:
            estados = list(hilos.map(intento, range(15)))
        self.assertEqual((5, 10), (estados.count(401), estados.count(429)))

    def test_muchos_intentos_desde_una_ip_se_frenan(self):
        for i in range(20):
            Navegador("10.20.40.66").post("/api/v1/auth/login", {"usuario": f"x{i}", "clave": "no es la clave"})
        r = Navegador("10.20.40.66").post("/api/v1/auth/login", {"usuario": "ana", "clave": self.cuentas["ana"][1]})
        self.assertEqual(429, r.estado)
        self.assertEqual(200, Navegador("10.20.40.10").post(
            "/api/v1/auth/login", {"usuario": "ana", "clave": self.cuentas["ana"][1]}).estado)

    def test_salir_cierra_la_sesion_en_el_servidor(self):
        n = self.como("ana")
        token = n.cookie
        self.assertEqual(200, n.post("/api/v1/auth/salir").estado)
        n.cookie = token                   # aunque se guarde la cookie vieja, ya no vale
        self.assertEqual(401, n.get("/api/v1/auth/yo").estado)

    def test_una_sesion_vencida_o_inactiva_no_vale(self):
        n = self.como("ana")
        self.conn.execute("UPDATE web_session SET ultima = now() - interval '31 minutes'")
        self.assertEqual(401, n.get("/api/v1/auth/yo").estado)
        n = self.como("rosa")
        self.conn.execute("UPDATE web_session SET expira = now() - interval '1 s'")
        self.assertEqual(401, n.get("/api/v1/auth/yo").estado)

    def test_el_sondeo_no_alarga_la_sesion(self):
        n = self.como("ana")
        self.conn.execute("UPDATE web_session SET ultima = now() - interval '20 minutes'")
        antes = self.filas("SELECT ultima FROM web_session")
        self.assertEqual(200, n.get("/api/v1/alerts", cabeceras={"X-Sondeo": "1"}).estado)
        self.assertEqual(antes, self.filas("SELECT ultima FROM web_session"))
        self.assertEqual(200, n.get("/api/v1/alerts").estado)
        self.assertNotEqual(antes, self.filas("SELECT ultima FROM web_session"))

    def test_una_cuenta_revocada_no_entra(self):
        usuario, clave, _ = self.cuentas["ana"]
        usuarios.revocar(self.conn, usuario, actor="prueba")
        self.assertEqual(401, Navegador().post("/api/v1/auth/login", {"usuario": usuario, "clave": clave}).estado)
        self.assertEqual([(None,)], self.filas("SELECT totp_cifrado FROM app_user WHERE usuario = 'ana'"))

    def test_la_semilla_se_guarda_cifrada(self):
        [(cifrada,)] = self.filas("SELECT totp_cifrado FROM app_user WHERE usuario = 'ana'")
        self.assertNotIn(self.cuentas["ana"][2].encode(), bytes(cifrada))
        self.assertEqual(self.cuentas["ana"][2], self.cifrador.descifrar(cifrada))


class Roles(ConTablero):
    def test_doce_intentos_fuera_de_rol_se_rechazan_y_se_auditan(self):
        """CP-06: cero accesos fuera de rol en 12 intentos."""
        ana, tito, rosa = self.como("ana"), self.como("tito"), self.como("rosa")
        intentos = [
            (ana, "GET", "/api/v1/audit"), (ana, "POST", "/api/v1/rules/R-04/versions"),
            (ana, "POST", "/api/v1/rules/R-04/rollback"),
            (tito, "GET", "/api/v1/alerts"), (tito, "GET", "/api/v1/alerts/1"), (tito, "GET", "/api/v1/export/csv"),
            (tito, "GET", "/api/v1/rules"), (tito, "GET", f"/api/v1/sessions/{uuid.uuid4()}/timeline"),
            (rosa, "GET", "/api/v1/connections"), (rosa, "GET", "/api/v1/alerts"),
            (rosa, "POST", "/api/v1/alerts/1/estado"), (rosa, "GET", "/api/v1/sources/status"),
        ]
        estados = [quien.pedir(metodo, ruta, {} if metodo == "POST" else None).estado for quien, metodo, ruta in intentos]
        self.assertEqual([403] * 12, estados)
        self.assertEqual(12, len(self.filas("SELECT 1 FROM audit_log WHERE resultado = 'denegado'")))

    def test_cada_rol_ve_sus_pantallas(self):
        vistas = {u: self.como(u).get("/api/v1/auth/yo").json()["vistas"] for u in self.cuentas}
        self.assertEqual(["resumen", "conexiones", "sesiones", "alertas", "reportes", "reglas"], vistas["ana"])
        self.assertEqual(["resumen", "conexiones", "fuentes"], vistas["tito"])
        self.assertEqual(["reglas", "reportes", "auditoria"], vistas["rosa"])

    def test_el_administrador_ve_seudonimos_y_no_cuentas(self):
        self.cargar_datos()
        filas = self.como("tito").get("/api/v1/connections?desde=2026-12-01T00:00:00Z").json()["filas"]
        self.assertTrue(filas)
        self.assertFalse([f for f in filas if f["cuenta"] and "lab" in f["cuenta"]])
        self.assertIn(self.cifrador.seudonimo("lab-07"), {f["cuenta"] for f in filas})

    def test_sin_el_token_csrf_no_se_cambia_nada(self):
        self.cargar_datos()
        ana = self.como("ana")
        self.assertEqual(403, ana.post("/api/v1/alerts/1/estado", {"estado": "en revisión"}, csrf=False).estado)
        self.assertEqual(403, ana.post("/api/v1/alerts/1/estado", {"estado": "en revisión"},
                                       cabeceras={"X-CSRF": "otro"}).estado)
        self.assertEqual([("nueva",)], self.filas("SELECT estado FROM alert WHERE numero = 1"))

    def test_un_post_que_no_es_json_se_rechaza(self):
        ana = self.como("ana")
        r = ana.pedir("POST", "/api/v1/auth/salir", cabeceras={"Content-Type": "text/plain"})
        self.assertEqual(415, r.estado)


class Pantallas(ConTablero):
    DESDE = "desde=2026-12-01T00:00:00Z&hasta=2026-12-08T00:00:00Z"

    def setUp(self):
        super().setUp()
        self.cargar_datos()
        self.ana = self.como("ana")

    def test_resumen(self):
        r = self.ana.get(f"/api/v1/resumen?{self.DESDE}").json()
        # AL-018: 3 accesos de historial + 5 fallos + 1 exito; ciclo del laboratorio: 1 exito
        self.assertEqual((10, 5, 5), (r["intentos"], r["exitosos"], r["fallidos"]))
        self.assertEqual(2, r["ips_unicas"])
        self.assertEqual(1, r["alertas_abiertas"])
        self.assertEqual([("AL-001", 90, "Crítica")], [(a["codigo"], a["score"], a["severidad"]) for a in r["alertas"]])
        self.assertEqual(10, sum(h["intentos"] for h in r["por_hora"]))
        self.assertEqual("reglas-1.0", r["ruleset"])

    def test_lista_y_detalle_de_alertas(self):
        [a] = self.ana.get("/api/v1/alerts").json()["filas"]
        self.assertEqual(("AL-001", 90, "Crítica", "nueva", "lab-07 desde 10.20.10.10"),
                         (a["codigo"], a["score"], a["severidad"], a["estado"], a["caso"]))
        d = self.ana.get("/api/v1/alerts/1").json()
        self.assertEqual(["R-01", "R-02", "R-03", "R-04", "R-05"], [r["rule_id"] for r in d["reglas"]])
        self.assertEqual(["4625"] * 5, [e["evento"] for e in d["reglas"][0]["evidencias"]])
        self.assertEqual(["4672"], [e["evento"] for e in d["reglas"][4]["evidencias"]])
        self.assertEqual(("lab-07", "10.20.10.10"), (d["cuenta"], d["ip_origen"]))
        self.assertIsNotNone(d["session_uuid"])
        self.assertEqual(404, self.ana.get("/api/v1/alerts/99").estado)

    def test_el_analista_marca_la_revision(self):
        r = self.ana.post("/api/v1/alerts/1/estado", {"estado": "en revisión", "nota": "se llama al titular"})
        self.assertEqual(200, r.estado)
        self.assertEqual([("en revisión", "ana", "se llama al titular")],
                         self.filas("SELECT estado, revisado_por, nota FROM alert WHERE numero = 1"))
        self.assertEqual(422, self.ana.post("/api/v1/alerts/1/estado", {"estado": "inventado"}).estado)
        self.assertIn(("ana", "POST /api/v1/alerts/{numero}/estado", "ok"), self.auditoria(actor="ana"))

    def test_conexiones_con_filtros_y_paginas(self):
        r = self.ana.get(f"/api/v1/connections?{self.DESDE}&cuenta=lab-07&resultado=fallo").json()
        self.assertEqual(5, r["total"])
        self.assertEqual({"fallo"}, {f["resultado"] for f in r["filas"]})
        r = self.ana.get(f"/api/v1/connections?{self.DESDE}&por_pagina=4&pagina=2").json()
        self.assertEqual((10, 4), (r["total"], len(r["filas"])))
        conectada = self.ana.get(f"/api/v1/connections?{self.DESDE}&cuenta=lab-02").json()["filas"]
        self.assertEqual(1, len(conectada))
        self.assertIsNotNone(conectada[0]["session_uuid"])
        self.assertEqual(400, self.ana.get("/api/v1/connections?desde=ayer").estado)

    def test_sesion_y_cronologia(self):
        [s] = self.ana.get(f"/api/v1/sessions?{self.DESDE}&cuenta=lab-02").json()["filas"]
        c = self.ana.get(f"/api/v1/sessions/{s['session_uuid']}/timeline").json()
        self.assertEqual(("cerrada", 3, 492), (c["sesion"]["estado"], len(c["sesion"]["intervalos"]),
                                               c["sesion"]["duracion_activa_s"]))
        self.assertEqual([r"C:\Windows\System32\notepad.exe"], [p["ejecutable"] for p in c["procesos"]])
        self.assertEqual([r"C:\Windows\System32\cmd.exe"], [p["ejecutable"] for p in c["vigilados"]])
        horas = [e["ts"] for e in c["eventos"]]
        self.assertEqual(sorted(horas), horas)
        self.assertIn("4624", [e["evento"] for e in c["eventos"]])
        self.assertEqual(t(-1).isoformat(), c["intento"]["flujo_inicio"])
        self.assertEqual(404, self.ana.get(f"/api/v1/sessions/{uuid.uuid4()}/timeline").estado)

    def test_estado_de_las_fuentes(self):
        r = self.ana.get("/api/v1/sources/status").json()
        self.assertEqual(["WIN-RDP"], [f["equipo"] for f in r["equipos"]])
        self.assertEqual(0, r["cola"]["pendiente"])
        self.assertIsNone(r["equipos"][0]["desfase_reloj_s"])

    def test_exportar_csv_queda_auditado(self):
        r = self.ana.get(f"/api/v1/export/csv?tipo=conexiones&{self.DESDE}&cuenta=lab-07")
        self.assertEqual(200, r.estado)
        self.assertTrue(r.cabeceras["Content-Type"].startswith("text/csv"))
        self.assertIn("attachment", r.cabeceras["Content-Disposition"])
        filas = list(csv.DictReader(io.StringIO(r.cuerpo.decode("utf-8-sig"))))
        self.assertEqual(9, len(filas))      # 3 accesos de historial, 5 fallos y el exito
        self.assertTrue(all(f["ts_utc"].endswith("+00:00") for f in filas))
        [(detalle,)] = self.filas("SELECT detalle FROM audit_log WHERE accion = 'GET /api/v1/export/csv'")
        self.assertIn("9 filas", detalle)
        alertas = self.ana.get("/api/v1/export/csv?tipo=alertas").cuerpo.decode("utf-8-sig")
        self.assertIn("AL-001", alertas)

    def test_el_csv_no_lleva_formulas(self):
        """Un nombre de cuenta lo elige quien ataca: no debe ejecutarse como formula al abrir el CSV en Excel."""
        self.conn.execute("UPDATE attempt SET cuenta = '=HYPERLINK(\"x\")' WHERE cuenta = 'lab-02'")
        texto = self.ana.get(f"/api/v1/export/csv?tipo=conexiones&{self.DESDE}").cuerpo.decode("utf-8-sig")
        self.assertIn("'=HYPERLINK", texto)

    def test_exportar_pdf_queda_auditado_y_el_administrador_no_puede(self):
        r = self.ana.get(f"/api/v1/export/pdf?tipo=conexiones&{self.DESDE}&cuenta=lab-07")
        self.assertEqual(200, r.estado)
        self.assertEqual("application/pdf", r.cabeceras["Content-Type"])
        self.assertRegex(r.cabeceras["Content-Disposition"], r'attachment; filename="monitor_rdp_conexiones_\d{8}T\d{6}Z\.pdf"')
        self.assertTrue(r.cuerpo.startswith(b"%PDF-1.4"))
        self.assertIn(b"lab-07", r.cuerpo)
        self.assertIn("9 filas".encode("cp1252"), r.cuerpo)
        # el intento va abreviado (8 caracteres): el identificador completo ocupaba 5 renglones por fila
        [(intento,)] = self.filas("SELECT attempt_id::text FROM attempt WHERE cuenta = 'lab-07' ORDER BY ts LIMIT 1")
        self.assertIn(f"({intento[:8]})".encode(), r.cuerpo)
        self.assertNotIn(intento.encode(), r.cuerpo)
        [(detalle,)] = self.filas("SELECT detalle FROM audit_log WHERE accion = 'GET /api/v1/export/pdf'")
        self.assertEqual("conexiones: 9 filas (PDF)", detalle)
        self.assertIn(b"AL-001", self.ana.get("/api/v1/export/pdf?tipo=alertas").cuerpo)
        self.assertEqual(403, self.como("tito").get("/api/v1/export/pdf").estado)


    def test_la_cabecera_de_sondeo_no_saca_un_exporte_de_la_auditoria(self):
        """El sondeo solo vale para las pantallas que se actualizan solas (GET de resumen, alertas y fuentes)."""
        sondeo = {"X-Sondeo": "1"}
        self.assertEqual(200, self.ana.get("/api/v1/export/csv?tipo=alertas", cabeceras=sondeo).estado)
        self.assertEqual(200, self.ana.get("/api/v1/resumen", cabeceras=sondeo).estado)
        acciones = [a for _, a, _ in self.auditoria(actor="ana")]
        self.assertIn("GET /api/v1/export/csv", acciones)
        self.assertNotIn("GET /api/v1/resumen", acciones)


class Reglas(ConTablero):
    def test_el_responsable_cambia_y_revierte_una_regla(self):
        self.cargar_datos()
        rosa, ana = self.como("rosa"), self.como("ana")     # un codigo TOTP sirve una sola vez
        r = rosa.post("/api/v1/rules/R-04/versions", {"puntos": 10, "habilitada": False, "parametros": {},
                                                      "nota": "prueba CP-07"})
        self.assertEqual((200, 2), (r.estado, r.json()["version"]))
        trabajador.procesar_pendientes(self.conn, {})
        reglas = {x["rule_id"]: x for x in rosa.get("/api/v1/rules").json()["reglas"]}
        self.assertEqual((2, False), (reglas["R-04"]["version_vigente"], reglas["R-04"]["habilitada"]))
        self.assertEqual([1, 2], [v["version"] for v in reglas["R-04"]["versiones"]])
        self.assertEqual(80, ana.get("/api/v1/alerts").json()["filas"][0]["score"])

        self.assertEqual(200, rosa.post("/api/v1/rules/R-04/rollback", {"version": 1}).estado)
        trabajador.procesar_pendientes(self.conn, {})
        self.assertEqual(90, ana.get("/api/v1/alerts").json()["filas"][0]["score"])
        acciones = [a for _, a, r in self.auditoria(actor="rosa") if r == "ok"]
        self.assertIn("POST /api/v1/rules/{rule_id}/versions", acciones)
        self.assertIn("POST /api/v1/rules/{rule_id}/rollback", acciones)

    def test_tras_cambiar_una_regla_el_exporte_trae_las_mismas_alertas_que_la_pantalla(self):
        self.cargar_datos()
        rosa, ana = self.como("rosa"), self.como("ana")
        rosa.post("/api/v1/rules/R-04/versions", {"puntos": 10, "habilitada": False, "parametros": {}})
        trabajador.procesar_pendientes(self.conn, {})
        pantalla = [f["codigo"] for f in ana.get("/api/v1/alerts").json()["filas"]]
        texto = ana.get("/api/v1/export/csv?tipo=alertas").cuerpo.decode("utf-8-sig")
        self.assertEqual(sorted(pantalla), sorted(f["codigo"] for f in csv.DictReader(io.StringIO(texto))))

    def test_una_version_con_valores_imposibles_se_rechaza(self):
        rosa = self.como("rosa")
        for cuerpo in ({"puntos": 200, "habilitada": True, "parametros": {}},
                       {"puntos": 10, "habilitada": True, "parametros": {"inicio": 30}},
                       {"puntos": 10, "habilitada": True, "parametros": {"zona": "Marte/Base"}},
                       {"puntos": 10, "habilitada": True, "parametros": {"otro": 1}}):
            self.assertIn(rosa.post("/api/v1/rules/R-04/versions", cuerpo).estado, (400, 422), cuerpo)
        self.assertEqual(404, rosa.post("/api/v1/rules/R-99/versions",
                                        {"puntos": 1, "habilitada": True, "parametros": {}}).estado)
        self.assertEqual(404, rosa.post("/api/v1/rules/R-04/rollback", {"version": 7}).estado)
        self.assertEqual([(1,)], self.filas("SELECT count(*) FROM rule WHERE rule_id = 'R-04'"))

    def test_el_responsable_lee_la_auditoria(self):
        self.como("ana")
        r = self.como("rosa").get("/api/v1/audit?actor=ana").json()
        self.assertEqual(["POST /api/v1/auth/login", "POST /api/v1/auth/mfa"],
                         sorted({f["accion"] for f in r["filas"]}))


class Paginas(ConTablero):
    def test_el_tablero_se_sirve_con_cabeceras_de_seguridad(self):
        r = Navegador().get("/tablero/")
        self.assertEqual(200, r.estado)
        self.assertIn(b"Monitor RDP", r.cuerpo)
        self.assertIn("default-src 'self'", r.cabeceras["Content-Security-Policy"])
        self.assertEqual("DENY", r.cabeceras["X-Frame-Options"])
        self.assertEqual(302, Navegador().get("/").estado)

    def test_el_navegador_pregunta_por_app_js_antes_de_usar_su_copia(self):
        # sin esto Chrome sigue con el app.js viejo despues de actualizar el tablero
        r = Navegador().get("/tablero/app.js")
        self.assertEqual(200, r.estado)
        self.assertEqual("no-cache", r.cabeceras["Cache-Control"])

    def test_la_api_no_se_guarda_en_cache(self):
        r = self.como("ana").get("/api/v1/auth/yo")
        self.assertEqual("no-store", r.cabeceras["Cache-Control"])


if __name__ == "__main__":
    unittest.main()
