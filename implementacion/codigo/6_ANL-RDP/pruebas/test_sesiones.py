"""Reconstruccion de la sesion: inicio, desconexion, reconexion, cierre e intervalos activos (CP-02)."""
import unittest

from datos import cierre, logon, lsm, sistema, t, ventana

from correlador import correlacionar


def unico(lista):
    assert len(lista) == 1, f"se esperaba uno y hay {len(lista)}: {lista}"
    return lista[0]


def sesiones_de(resultado, fila):
    return {v["session_uuid"] for v in resultado["vinculos"]
            if v["evidence_id"] == fila["evidence_id"] and v["session_uuid"]}


def ciclo_del_laboratorio():
    """06/12/2026: dos desconexiones, dos reconexiones y cierre (segundos desde 21:13:30)."""
    return [
        logon(2), lsm(21, 5),
        ventana(4779, 425), lsm(24, 425),
        ventana(4778, 471), lsm(25, 471),
        ventana(4779, 527), lsm(24, 527),
        ventana(4778, 633), lsm(25, 633),
        cierre(4647, 646), lsm(23, 646), lsm(24, 647),
    ]


class Sesiones(unittest.TestCase):
    def test_ciclo_completo_con_intervalos_activos(self):
        s = unico(correlacionar(ciclo_del_laboratorio())["sesiones"])
        self.assertEqual("cerrada", s["estado"])
        self.assertEqual(2, s["session_id"])
        self.assertEqual("0x4197a2", s["logon_key"])
        self.assertEqual([[t(2), t(425)], [t(471), t(527)], [t(633), t(646)]], s["intervalos"])
        self.assertEqual(423 + 56 + 13, s["duracion_activa_s"])
        self.assertEqual(t(646), s["fin"])
        self.assertFalse(s["fin_estimado"])
        self.assertEqual("cierre de sesión", s["causa_fin"])

    def test_cada_evento_del_ciclo_queda_vinculado_a_la_sesion(self):
        datos = ciclo_del_laboratorio()
        r = correlacionar(datos)
        uuid_sesion = r["sesiones"][0]["session_uuid"]
        for fila in datos:
            self.assertEqual({uuid_sesion}, sesiones_de(r, fila), fila["payload"])

    def test_una_sesion_abierta_no_tiene_fin_ni_duracion_total(self):
        s = unico(correlacionar([logon(2), lsm(21, 5)])["sesiones"])
        self.assertEqual("activa", s["estado"])
        self.assertIsNone(s["fin"])
        self.assertIsNone(s["duracion_activa_s"])
        self.assertEqual([[t(2), None]], s["intervalos"])

    def test_desconectada_sigue_siendo_la_misma_sesion_sin_fin(self):
        s = unico(correlacionar([logon(2), lsm(21, 5), lsm(24, 60)])["sesiones"])
        self.assertEqual("desconectada", s["estado"])
        self.assertIsNone(s["fin"])
        self.assertEqual(58, s["duracion_activa_s"])

    def test_un_4634_no_cierra_la_sesion(self):
        s = unico(correlacionar([logon(2), lsm(21, 5), cierre(4634, 40)])["sesiones"])
        self.assertEqual("activa", s["estado"])

    def test_el_4624_de_una_reconexion_no_es_un_intento_ni_una_sesion_nueva(self):
        for tipo in ("10", "7"):
            with self.subTest(tipo=tipo):
                vuelta = logon(470, tipo=tipo, logon_id="0x999")
                r = correlacionar([logon(2), lsm(21, 5), lsm(24, 425), vuelta,
                                   ventana(4778, 471), lsm(25, 471)])
                unico(r["intentos"])
                s = unico(r["sesiones"])
                self.assertEqual("activa", s["estado"])
                self.assertEqual({s["session_uuid"]}, sesiones_de(r, vuelta))

    def test_un_4624_sin_desconexion_previa_abre_otra_sesion(self):
        r = correlacionar([logon(2), lsm(21, 5), logon(100, logon_id="0x999"), lsm(21, 103, session_id=3)])
        self.assertEqual([2, 3], [s["session_id"] for s in r["sesiones"]])
        self.assertEqual(2, len(r["intentos"]))

    def test_apagado_sin_cierre_deja_la_duracion_estimada(self):
        s = unico(correlacionar([logon(2), lsm(21, 5), sistema(6006, 100)])["sesiones"])
        self.assertEqual("cerrada", s["estado"])
        self.assertEqual(t(100), s["fin"])
        self.assertTrue(s["fin_estimado"])
        self.assertEqual("apagado del equipo", s["causa_fin"])

    def test_apagado_inesperado_termina_en_la_ultima_evidencia_de_la_sesion(self):
        s = unico(correlacionar([logon(2), lsm(21, 5), lsm(24, 50), lsm(25, 70),
                                 sistema(6005, 900), sistema(6008, 901)])["sesiones"])
        self.assertEqual(t(70), s["fin"])
        self.assertTrue(s["fin_estimado"])
        self.assertEqual("apagado inesperado", s["causa_fin"])

    def test_el_mismo_logonid_tras_reiniciar_es_otra_sesion(self):
        r = correlacionar([sistema(6005, 0), logon(2, logon_id="0x111"), sistema(6005, 500),
                           logon(600, logon_id="0x111"), cierre(4647, 700, logon_id="0x111")])
        primera, segunda = r["sesiones"]
        self.assertNotEqual(primera["boot_id"], segunda["boot_id"])
        self.assertTrue(primera["fin_estimado"])
        self.assertEqual(t(700), segunda["fin"])
        self.assertFalse(segunda["fin_estimado"])

    def test_logonid_en_decimal_y_en_hexadecimal_es_el_mismo(self):
        s = unico(correlacionar([logon(2), cierre(4647, 60, logon_id="4298658")])["sesiones"])
        self.assertEqual("cerrada", s["estado"])

    def test_un_numero_de_sesion_reutilizado_va_a_la_sesion_mas_reciente(self):
        r = correlacionar([logon(2), lsm(21, 5), lsm(23, 60),
                           logon(100, logon_id="0x999"), lsm(21, 103), lsm(24, 200)])
        vieja, nueva = r["sesiones"]
        self.assertEqual(t(60), vieja["fin"])
        self.assertEqual("desconectada", nueva["estado"])

    def test_si_lsm_21_encaja_con_dos_inicios_queda_pendiente(self):
        aviso = lsm(21, 6)
        r = correlacionar([logon(2), logon(4, logon_id="0x999"), aviso])
        self.assertEqual([None, None], [s["session_id"] for s in r["sesiones"]])
        estados = [v["confianza"] for v in r["vinculos"] if v["evidence_id"] == aviso["evidence_id"]]
        self.assertEqual(["pendiente", "pendiente"], estados)

    def test_los_dos_4624_de_una_cuenta_administradora_son_una_sola_sesion(self):
        r = correlacionar([logon(2, logon_id="0x5000"), logon(2, logon_id="0x5001"),
                           lsm(21, 5), cierre(4647, 60, logon_id="0x5001")])
        unico(r["intentos"])
        s = unico(r["sesiones"])
        self.assertEqual(["0x5000", "0x5001"], sorted(s["logon_keys"]))
        self.assertEqual(2, s["session_id"])
        self.assertEqual("cerrada", s["estado"])

    def test_un_lsm_21_sin_numero_de_sesion_no_rompe_la_correlacion(self):
        for numero in (None, "", "abc"):
            with self.subTest(numero=numero):
                s = unico(correlacionar([logon(2), lsm(21, 5, session_id=numero)])["sesiones"])
                self.assertIsNone(s["session_id"])

    def test_un_evento_de_una_sesion_desconocida_se_conserva_sin_asociacion(self):
        suelto = lsm(24, 50, session_id=9)
        r = correlacionar([suelto])
        v = unico(r["vinculos"])
        self.assertEqual((suelto["evidence_id"], None, "sin asociación"),
                         (v["evidence_id"], v["session_uuid"], v["confianza"]))


if __name__ == "__main__":
    unittest.main()
