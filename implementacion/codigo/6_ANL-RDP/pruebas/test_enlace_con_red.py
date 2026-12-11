"""Enlace entre un evento de autenticacion y la conexion de red (flujo TCP 3389)."""
import unittest

from datos import fallo, flujo, logon

from correlador import correlacionar


def unico(lista):
    assert len(lista) == 1, f"se esperaba uno y hay {len(lista)}: {lista}"
    return lista[0]


def flujos_vinculados(resultado, intento):
    ids_flujo = {f["flow_id"] for f in resultado["flujos"]}
    return {v["evidence_id"] for v in resultado["vinculos"]
            if v["attempt_id"] == intento["attempt_id"] and v["evidence_id"] in ids_flujo}


class EnlaceConLaRed(unittest.TestCase):
    def test_s1_un_flujo_en_la_ventana_con_puerto_coincidente_queda_confirmado(self):
        red = flujo(-3, src_port=50100)
        r = correlacionar([red, logon(0, puerto="50100")])
        intento = unico(r["intentos"])
        self.assertEqual("confirmado", intento["calidad"])
        self.assertEqual("éxito", intento["resultado"])
        self.assertEqual(red["evidence_id"], intento["flow_id"])
        self.assertEqual("lab-02", intento["cuenta"])
        self.assertEqual("10.20.10.10", intento["ip_origen"])

    def test_el_puerto_0_del_4624_real_no_se_usa_para_comparar(self):
        r = correlacionar([flujo(-3, src_port=50100), logon(0, puerto="0")])
        self.assertEqual("confirmado", unico(r["intentos"])["calidad"])

    def test_s2_dos_flujos_sin_desempate_quedan_pendientes_y_se_conservan_los_dos(self):
        a, b = flujo(-4, src_port=50100), flujo(-2, src_port=50101)
        r = correlacionar([a, b, logon(0)])
        intento = unico(r["intentos"])
        self.assertEqual("pendiente", intento["calidad"])
        self.assertIsNone(intento["flow_id"])
        self.assertEqual({a["evidence_id"], b["evidence_id"]}, flujos_vinculados(r, intento))

    def test_el_flujo_que_ya_termino_antes_del_4624_no_cuenta(self):
        # mstsc abre una conexion corta, muestra el aviso del certificado y vuelve a conectar (sesion.pcapng)
        corta, sesion = flujo(-9, src_port=50100, duracion=3), flujo(-1, src_port=50101)
        r = correlacionar([corta, sesion, logon(0)])
        intento = unico(r["intentos"])
        self.assertEqual("confirmado", intento["calidad"])
        self.assertEqual(sesion["evidence_id"], intento["flow_id"])

    def test_si_ninguno_siguio_abierto_quedan_pendientes_los_dos(self):
        a, b = flujo(-9, src_port=50100, duracion=3), flujo(-6, src_port=50101, duracion=3)
        r = correlacionar([a, b, logon(0)])
        self.assertEqual("pendiente", unico(r["intentos"])["calidad"])

    def test_el_puerto_util_desempata_entre_dos_flujos(self):
        a, b = flujo(-4, src_port=50100), flujo(-2, src_port=50101)
        r = correlacionar([a, b, logon(0, puerto="50101")])
        intento = unico(r["intentos"])
        self.assertEqual("confirmado", intento["calidad"])
        self.assertEqual(b["evidence_id"], intento["flow_id"])

    def test_un_puerto_util_que_no_coincide_deja_sin_asociacion(self):
        r = correlacionar([flujo(-3, src_port=50100), logon(0, puerto="61000")])
        self.assertEqual("sin asociación", unico(r["intentos"])["calidad"])

    def test_s3_un_flujo_fuera_de_la_ventana_no_se_asocia(self):
        r = correlacionar([flujo(-16), flujo(6, src_port=50101), logon(0)])
        intento = unico(r["intentos"])
        self.assertEqual("sin asociación", intento["calidad"])
        self.assertIsNone(intento["flow_id"])

    def test_los_bordes_de_la_ventana_entran(self):
        self.assertEqual("confirmado", unico(correlacionar([flujo(-15), logon(0)])["intentos"])["calidad"])
        self.assertEqual("confirmado", unico(correlacionar([flujo(5), logon(0)])["intentos"])["calidad"])

    def test_el_udp_de_la_misma_conexion_no_crea_ambiguedad(self):
        tcp = flujo(-3)
        r = correlacionar([tcp, flujo(-2, proto="udp"), logon(0)])
        intento = unico(r["intentos"])
        self.assertEqual("confirmado", intento["calidad"])
        self.assertEqual(tcp["evidence_id"], intento["flow_id"])

    def test_no_cuentan_flujos_de_otro_puerto_otra_ip_u_otro_equipo(self):
        otros = [flujo(-3, dst_port=445), flujo(-3, src_ip="10.20.10.99"), flujo(-3, host_id=2)]
        r = correlacionar(otros + [logon(0)])
        self.assertEqual("sin asociación", unico(r["intentos"])["calidad"])

    def test_un_fallo_tipo_3_con_un_flujo_queda_como_candidato_pendiente(self):
        red = flujo(-2)
        intento = unico(correlacionar([red, fallo(0)])["intentos"])
        self.assertEqual("fallo", intento["resultado"])
        self.assertEqual("pendiente", intento["calidad"])
        self.assertEqual(red["evidence_id"], intento["flow_id"])

    def test_un_fallo_tipo_3_sin_flujo_no_se_asocia_a_rdp(self):
        intento = unico(correlacionar([fallo(0)])["intentos"])
        self.assertEqual("sin asociación", intento["calidad"])

    def test_el_ruido_de_powershell_direct_no_es_un_intento(self):
        ruido = fallo(0, tipo="2", ip="-", cuenta="?<PSDirectVMLegacy>")
        r = correlacionar([ruido, logon(1, tipo="5", ip="-"), logon(2, tipo="3")])
        self.assertEqual([], r["intentos"])
        self.assertEqual([], r["sesiones"])

    def test_un_flujo_no_se_confirma_para_dos_inicios_distintos(self):
        r = correlacionar([flujo(-3), logon(0, cuenta="lab-01", logon_id="0x111"),
                           logon(3, cuenta="lab-02", logon_id="0x222")])
        self.assertEqual(["pendiente", "pendiente"], [i["calidad"] for i in r["intentos"]])

    def test_volver_a_correlacionar_da_los_mismos_identificadores(self):
        datos = [flujo(-3), logon(0)]
        uno, dos = correlacionar(datos), correlacionar(list(reversed(datos)))
        self.assertEqual(uno["intentos"][0]["attempt_id"], dos["intentos"][0]["attempt_id"])
        self.assertEqual(uno["sesiones"][0]["session_uuid"], dos["sesiones"][0]["session_uuid"])


if __name__ == "__main__":
    unittest.main()
