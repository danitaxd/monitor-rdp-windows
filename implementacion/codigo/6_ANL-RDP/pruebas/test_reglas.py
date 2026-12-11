"""Reglas R-01 a R-07, puntaje 0-100 y severidad. Los casos son los del Anexo O de la Unidad II (datos inventados).

Cada caso entra por el correlador, como en la aplicacion: eventos y flujos -> intentos -> alertas.
Necesita el paquete tzdata (esta instalado en ANL-RDP).
"""
import copy
import unittest
from datetime import datetime, timedelta, timezone

from datos import BASE, fallo, flujo, logon, privilegios

from correlador import correlacionar

try:
    from zoneinfo import ZoneInfo

    ZoneInfo("America/Lima")
    from reglas import RULESET_BASE, desde_filas, evaluar, validar_parametros
    SIN_ZONAS = False
except KeyError:          # ZoneInfoNotFoundError: Windows sin el paquete tzdata
    SIN_ZONAS = True

LIMA = timezone(timedelta(hours=-5))
ORIGEN = "10.20.10.10"


def a_las(dia, hora, minuto=0, segundo=0):
    """Segundos desde BASE hasta esa hora de Lima de diciembre de 2026."""
    return int((datetime(2026, 12, dia, hora, minuto, segundo, tzinfo=LIMA) - BASE).total_seconds())


def fallos(inicio, cuantos=5, cada=20, cuenta="LAB-07", ip=ORIGEN, puerto=51000):
    datos = []
    for i in range(cuantos):
        datos += [flujo(inicio + cada * i - 1, src_ip=ip, src_port=puerto + i),
                  fallo(inicio + cada * i, cuenta=cuenta, ip=ip)]
    return datos


def acceso(segundos, cuenta="lab-07", ip=ORIGEN, puerto=52000, logon_id="0x7001"):
    return [flujo(segundos - 1, src_ip=ip, src_port=puerto), logon(segundos, cuenta=cuenta, ip=ip, logon_id=logon_id)]


def historial(dia=3, cuantos=3, cuenta="lab-07", ip="10.20.10.99"):
    """Accesos normales anteriores de la cuenta (para que R-03 tenga con que comparar)."""
    return [x for i in range(cuantos)
            for x in acceso(a_las(dia, 10, 5 * i), cuenta=cuenta, ip=ip, puerto=54000 + i, logon_id=hex(0x6001 + i))]


def spraying(inicio, ip="10.20.10.77", cada=40):
    cuentas = ["u1", "u2", "u3", "u4", "u5", "u1", "u2", "u3"]
    return [x for i, c in enumerate(cuentas) for x in fallos(inicio + cada * i, 1, cuenta=c, ip=ip, puerto=53000 + i)]


def al_018():
    """lab-07 con historial desde otro origen; cinco fallos, exito a los 5 min, de noche y con 4672."""
    inicio = a_las(5, 22, 9, 55)
    return historial() + fallos(inicio) + acceso(inicio + 300) + [privilegios(inicio + 301, logon_id="0x7001")]


def alertas(datos, ruleset=None):
    return evaluar(correlacionar(datos)["intentos"], ruleset or RULESET_BASE)


def unica(lista):
    assert len(lista) == 1, f"se esperaba una alerta y hay {len(lista)}: {[(a['caso'], a['score']) for a in lista]}"
    return lista[0]


def codigos(alerta):
    return [r["rule_id"] for r in alerta["reglas"]]


@unittest.skipIf(SIN_ZONAS, "falta el paquete tzdata")
class CasosDelAnexoO(unittest.TestCase):
    def test_al_018_da_90_critica_con_r01_a_r05(self):
        a = unica(alertas(al_018()))
        self.assertEqual(["R-01", "R-02", "R-03", "R-04", "R-05"], codigos(a))
        self.assertEqual([25, 30, 15, 10, 15], [r["puntos"] for r in a["reglas"]])
        self.assertEqual((90, "Crítica", "reglas-1.0"), (a["score"], a["severidad"], a["ruleset"]))
        self.assertIn("lab-07", a["caso"])
        self.assertIn(ORIGEN, a["caso"])

    def test_cd_02_un_acceso_normal_no_genera_alerta(self):
        self.assertEqual([], alertas(historial(ip=ORIGEN) + acceso(a_las(5, 10))))

    def test_cd_03_un_vinculo_ambiguo_no_genera_alerta(self):
        s = a_las(5, 11)
        datos = [flujo(s - 2, src_port=50111), flujo(s - 1, src_port=50112), logon(s)]
        self.assertEqual("pendiente", correlacionar(datos)["intentos"][0]["calidad"])
        self.assertEqual([], alertas(datos))

    def test_b_01_cuatro_fallos_quedan_por_debajo_del_umbral(self):
        self.assertEqual([], alertas(fallos(a_las(5, 22), cuantos=4, cada=15)))

    def test_b_02_cinco_fallos_sin_exito_dan_25_media(self):
        a = unica(alertas(fallos(a_las(5, 22), cada=15)))
        self.assertEqual((["R-01"], 25, "Media"), (codigos(a), a["score"], a["severidad"]))

    def test_b_03_password_spraying_da_55_alta(self):
        a = unica(alertas(spraying(a_las(5, 22))))
        self.assertEqual((["R-07"], 55, "Alta"), (codigos(a), a["score"], a["severidad"]))
        self.assertEqual(["posible password spraying"], a["etiquetas"])

    def test_b_04_el_puntaje_se_topa_en_100(self):
        inicio = a_las(5, 22, 9, 55)
        datos = fallos(inicio) + acceso(inicio + 300) + spraying(inicio + 400, ip=ORIGEN)
        a = unica(alertas(datos))
        self.assertEqual((100, "Crítica"), (a["score"], a["severidad"]))
        self.assertEqual(["R-01", "R-02", "R-04", "R-07"], codigos(a))


@unittest.skipIf(SIN_ZONAS, "falta el paquete tzdata")
class Condiciones(unittest.TestCase):
    def test_sin_el_sensor_de_red_los_fallos_no_cuentan(self):
        solo_windows = [fallo(a_las(5, 10) + 20 * i) for i in range(6)]
        self.assertEqual([], alertas(solo_windows))

    def test_r01_exige_los_cinco_fallos_dentro_de_5_minutos(self):
        self.assertEqual([], alertas(fallos(a_las(5, 10), cada=76)))              # del 1.o al 5.o: 304 s
        self.assertEqual(["R-01"], codigos(unica(alertas(fallos(a_las(5, 10), cada=75)))))   # 300 s justos

    def test_r02_solo_cuenta_los_fallos_de_los_5_minutos_previos(self):
        inicio = a_las(5, 10)
        a = unica(alertas(fallos(inicio) + acceso(inicio + 301)))
        self.assertEqual(["R-01"], codigos(a))

    def test_r01_y_r02_juntas_no_pasan_de_50(self):
        inicio = a_las(5, 10)
        a = unica(alertas(fallos(inicio) + acceso(inicio + 100)))
        self.assertEqual((["R-01", "R-02"], 50, "Alta"), (codigos(a), a["score"], a["severidad"]))
        self.assertIn("credencial por verificar", a["etiquetas"])

    def test_r03_no_se_aplica_con_historial_insuficiente_o_viejo(self):
        self.assertEqual([], alertas(acceso(a_las(20, 10))))
        self.assertEqual([], alertas(historial(dia=10, cuantos=2) + acceso(a_las(20, 10))))
        self.assertEqual([], alertas(historial(dia=1) + acceso(a_las(20, 10))))    # 19 dias antes

    def test_r03_un_origen_nuevo_con_historial_reciente(self):
        a = unica(alertas(historial(dia=10) + acceso(a_las(20, 10))))
        self.assertEqual((["R-03"], 15, "Baja"), (codigos(a), a["score"], a["severidad"]))

    def test_r04_usa_la_hora_de_lima(self):
        self.assertEqual([], alertas(acceso(a_las(5, 8))))
        self.assertEqual([], alertas(acceso(a_las(5, 17, 59, 59))))
        for segundos in (a_las(5, 7, 59, 59), a_las(5, 18)):
            a = unica(alertas(acceso(segundos)))
            self.assertEqual((["R-04"], 10, ["acceso fuera de horario"]), (codigos(a), a["score"], a["etiquetas"]))

    def test_r04_admite_horario_por_cuenta_y_excepciones_autorizadas(self):
        reglas = copy.deepcopy(RULESET_BASE)
        p = reglas["reglas"]["R-04"]["parametros"]
        p["por_cuenta"] = {"lab-07": [18, 24]}
        p["excepciones"] = [{"cuenta": "lab-02", "desde": "2026-12-05T00:00:00-05:00",
                             "hasta": "2026-12-06T00:00:00-05:00"}]
        self.assertEqual([], alertas(acceso(a_las(5, 22)), reglas))
        self.assertEqual(["R-04"], codigos(unica(alertas(acceso(a_las(5, 10)), reglas))))
        self.assertEqual([], alertas(acceso(a_las(5, 22), cuenta="lab-02"), reglas))

    def test_r06_una_cuenta_desde_tres_origenes_en_15_minutos(self):
        s = a_las(5, 10)
        datos = (acceso(s, ip="10.20.10.31", logon_id="0x1") + acceso(s + 300, ip="10.20.10.32", logon_id="0x2")
                 + acceso(s + 900, ip="10.20.10.33", logon_id="0x3"))
        a = unica(alertas(datos))
        self.assertEqual((["R-06"], 15, ["posible movimiento lateral"]), (codigos(a), a["score"], a["etiquetas"]))
        self.assertEqual(3, len(a["reglas"][0]["evidencias"]))
        for ip in ("10.20.10.31", "10.20.10.32", "10.20.10.33"):
            self.assertIn(ip, a["reglas"][0]["detalle"])

    def test_r06_no_con_dos_origenes_ni_fuera_de_la_ventana(self):
        s = a_las(5, 10)
        dos = acceso(s, ip="10.20.10.31", logon_id="0x1") + acceso(s + 60, ip="10.20.10.32", logon_id="0x2")
        self.assertEqual([], alertas(dos))
        self.assertEqual([], alertas(dos + acceso(s + 901, ip="10.20.10.33", logon_id="0x3")))


@unittest.skipIf(SIN_ZONAS, "falta el paquete tzdata")
class LaAlerta(unittest.TestCase):
    def test_cada_regla_dice_por_que_y_con_que_evidencia(self):
        datos = al_018()
        por_id = {f["evidence_id"]: f["payload"].get("event_id", "flujo") for f in datos}
        a = unica(alertas(datos))
        eventos = {r["rule_id"]: sorted(por_id[e] for e in r["evidencias"]) for r in a["reglas"]}
        self.assertEqual([4625] * 5, eventos["R-01"])
        self.assertEqual([4624] + [4625] * 5, eventos["R-02"])
        self.assertEqual([4624], eventos["R-03"])
        self.assertEqual([4624], eventos["R-04"])
        self.assertEqual([4672], eventos["R-05"])
        detalle = {r["rule_id"]: r["detalle"] for r in a["reglas"]}
        self.assertIn("5 fallos", detalle["R-01"])
        self.assertIn("22:14", detalle["R-04"])      # hora de Lima del exito

    def test_dos_ataques_separados_son_dos_alertas(self):
        datos = fallos(a_las(5, 9), puerto=51000) + fallos(a_las(5, 11), puerto=51100)
        self.assertEqual([25, 25], [a["score"] for a in alertas(datos)])

    def test_el_identificador_no_cambia_cuando_llega_mas_evidencia(self):
        inicio = a_las(5, 10)
        antes = fallos(inicio)
        primera = unica(alertas(antes))
        despues = unica(alertas(antes + acceso(inicio + 200)))
        self.assertEqual(primera["alert_id"], despues["alert_id"])
        self.assertEqual((25, 50), (primera["score"], despues["score"]))

    def test_otra_version_de_reglas_da_otro_puntaje_y_otra_alerta(self):
        """CP-07: volver a la version anterior reproduce el puntaje anterior."""
        nueva = copy.deepcopy(RULESET_BASE)
        nueva["version"] = "reglas-1.1"
        nueva["reglas"]["R-04"]["habilitada"] = False
        nueva["reglas"]["R-05"]["puntos"] = 20
        uno, dos = unica(alertas(al_018())), unica(alertas(al_018(), nueva))
        self.assertEqual((90, 85), (uno["score"], dos["score"]))
        self.assertNotIn("R-04", codigos(dos))
        self.assertNotEqual(uno["alert_id"], dos["alert_id"])



class DesdeLaBase(unittest.TestCase):
    def filas(self, **cambios):
        filas = [(r, 1, d["puntos"], d["habilitada"], d["parametros"]) for r, d in RULESET_BASE["reglas"].items()]
        return [(r, *cambios[r]) if r in cambios else (r, v, p, h, par) for r, v, p, h, par in filas]

    def test_las_versiones_base_dan_las_mismas_alertas(self):
        reglas = desde_filas(self.filas())
        self.assertEqual("reglas-1.0", reglas["version"])
        datos = al_018()
        self.assertEqual(alertas(datos), alertas(datos, reglas))

    def test_una_version_distinta_se_nota_en_el_nombre_y_en_el_puntaje(self):
        reglas = desde_filas(self.filas(**{"R-04": (2, 10, False, {})}))
        self.assertEqual("reglas-1.0 + R-04 v2", reglas["version"])
        self.assertEqual(2, reglas["reglas"]["R-04"]["version"])
        self.assertEqual(80, unica(alertas(al_018(), reglas))["score"])

    def test_un_parametro_que_falta_toma_el_valor_base(self):
        reglas = desde_filas(self.filas(**{"R-01": (3, 25, True, {"fallos": 6})}))
        self.assertEqual({"fallos": 6, "ventana_s": 300}, reglas["reglas"]["R-01"]["parametros"])
        self.assertEqual([], alertas(fallos(a_las(5, 10)), reglas))



@unittest.skipIf(SIN_ZONAS, "falta tzdata")
class Validacion(unittest.TestCase):
    """Lo que el responsable escribe en el tablero antes de guardarlo como version nueva."""

    def test_acepta_cambios_razonables(self):
        self.assertIsNone(validar_parametros("R-04", {"inicio": 7, "fin": 19, "por_cuenta": {"lab-07": [18, 24]}}))
        self.assertIsNone(validar_parametros("R-04", {"excepciones": [
            {"cuenta": "lab-02", "desde": "2026-12-05T00:00:00-05:00", "hasta": "2026-12-06T00:00:00-05:00"}]}))
        self.assertIsNone(validar_parametros("R-01", {"fallos": 6, "ventana_s": 600}))
        self.assertIsNone(validar_parametros("R-05", {}))

    def test_rechaza_valores_imposibles(self):
        for rule_id, parametros in (("R-04", {"inicio": 30}), ("R-04", {"zona": "Marte/Base"}),
                                    ("R-04", {"otro": 1}), ("R-01", {"ventana_s": -1}), ("R-01", {"fallos": "5"}),
                                    ("R-01", {"fallos": True}), ("R-04", {"por_cuenta": {"lab-07": [25, 3]}}),
                                    ("R-04", {"excepciones": [{"cuenta": "x", "desde": "no", "hasta": "no"}]}),
                                    ("R-04", {"excepciones": [{"cuenta": "x", "desde": "2026-12-05T00:00:00",
                                                               "hasta": "2026-12-06T00:00:00"}]}),
                                    ("R-99", {})):
            self.assertIsNotNone(validar_parametros(rule_id, parametros), (rule_id, parametros))


if __name__ == "__main__":
    unittest.main()
