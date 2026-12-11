"""Procesos de la lista versionada (RF-06), privilegios (4672) y autenticacion de red (1149)."""
import unittest

from datos import fallo, flujo, logon, lsm, privilegios, proceso, red1149, sistema, ventana

from correlador import correlacionar


def unico(lista):
    assert len(lista) == 1, f"se esperaba uno y hay {len(lista)}: {lista}"
    return lista[0]


def vinculos_de(resultado, fila):
    return [v for v in resultado["vinculos"] if v["evidence_id"] == fila["evidence_id"]]


class Procesos(unittest.TestCase):
    def test_un_ejecutable_permitido_se_vincula_a_su_sesion(self):
        abierto = proceso(60)
        r = correlacionar([logon(2), abierto])
        v = unico(vinculos_de(r, abierto))
        self.assertEqual(r["sesiones"][0]["session_uuid"], v["session_uuid"])
        self.assertEqual("confirmado", v["confianza"])
        self.assertIn("procesos-1.2", v["metodo"])

    def test_la_lista_se_aplica_al_nombre_base_sin_importar_mayusculas(self):
        abierto = proceso(60, ejecutable=r"C:\Program Files\Microsoft Office\Office16\WINWORD.EXE")
        self.assertEqual(1, len(vinculos_de(correlacionar([logon(2), abierto]), abierto)))

    def test_la_calculadora_cuenta_con_su_nombre_real(self):
        """calc.exe solo lanza otro programa: Server 2022 abre win32calc.exe (visto en WIN-RDP el 10/12); Windows 10/11, CalculatorApp.exe."""
        for ruta in (r"C:\Windows\System32\win32calc.exe",
                     r"C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_11.2401.0.0_x64__8wekyb3d8bbwe\CalculatorApp.exe"):
            abierto = proceso(60, ejecutable=ruta)
            self.assertEqual(1, len(vinculos_de(correlacionar([logon(2), abierto]), abierto)), ruta)

    def test_un_ejecutable_fuera_de_la_lista_no_se_vincula(self):
        otro = proceso(60, ejecutable=r"C:\Windows\System32\mspaint.exe")
        self.assertEqual([], vinculos_de(correlacionar([logon(2), otro]), otro))

    def test_wordpad_esta_en_la_lista_porque_win_rdp_no_tiene_word(self):
        abierto = proceso(60, ejecutable=r"C:\Program Files\Windows NT\Accessories\wordpad.exe")
        v = unico(vinculos_de(correlacionar([logon(2), abierto]), abierto))
        self.assertTrue(v["metodo"].startswith("proceso por LogonId"), v["metodo"])

    def test_una_consola_se_vincula_como_programa_vigilado(self):
        """PowerShell, cmd y similares no son de trabajo, pero un atacante los usa: van en su propia lista."""
        consola = proceso(60, ejecutable=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        r = correlacionar([logon(2), consola])
        v = unico(vinculos_de(r, consola))
        self.assertEqual((r["sesiones"][0]["session_uuid"], "confirmado"), (v["session_uuid"], v["confianza"]))
        self.assertTrue(v["metodo"].startswith("proceso vigilado"), v["metodo"])

    def test_se_prefiere_targetlogonid_cuando_no_es_cero(self):
        abierto = proceso(60, subject="0x3e7", target="0x4197A2")
        r = correlacionar([logon(2), abierto])
        self.assertEqual(r["sesiones"][0]["session_uuid"], unico(vinculos_de(r, abierto))["session_uuid"])

    def test_sin_clave_de_sesion_fiable_queda_sin_asociacion(self):
        abierto = proceso(60, subject="0xf364b")
        v = unico(vinculos_de(correlacionar([logon(2), abierto]), abierto))
        self.assertEqual((None, "sin asociación"), (v["session_uuid"], v["confianza"]))

    def test_un_proceso_posterior_al_reinicio_no_va_a_la_sesion_anterior(self):
        abierto = proceso(600)
        v = unico(vinculos_de(correlacionar([logon(2), sistema(6005, 500), abierto]), abierto))
        self.assertIsNone(v["session_uuid"])


class Privilegios(unittest.TestCase):
    def test_el_4672_del_token_elevado_queda_en_el_intento_y_la_sesion(self):
        especial = privilegios(2, logon_id="0x5000")
        r = correlacionar([logon(2, logon_id="0x5000"), logon(2, logon_id="0x5001"), especial])
        v = unico(vinculos_de(r, especial))
        self.assertEqual(r["sesiones"][0]["session_uuid"], v["session_uuid"])
        self.assertEqual(r["intentos"][0]["attempt_id"], v["attempt_id"])

    def test_un_4672_de_una_cuenta_del_sistema_se_ignora(self):
        especial = privilegios(2, logon_id="0x3e7")
        self.assertEqual([], vinculos_de(correlacionar([logon(2), especial]), especial))


class AutenticacionDeRed(unittest.TestCase):
    def test_un_1149_con_su_4624_corrobora_y_no_crea_otro_intento(self):
        aviso = red1149(0)
        r = correlacionar([aviso, logon(2)])
        intento = unico(r["intentos"])
        self.assertEqual("éxito", intento["resultado"])
        self.assertEqual(intento["attempt_id"], unico(vinculos_de(r, aviso))["attempt_id"])

    def test_un_1149_con_su_4625_corrobora_el_fallo(self):
        aviso = red1149(0, cuenta="LAB-07")
        r = correlacionar([aviso, fallo(1)])
        intento = unico(r["intentos"])
        self.assertEqual("fallo", intento["resultado"])
        self.assertEqual(intento["attempt_id"], unico(vinculos_de(r, aviso))["attempt_id"])

    def test_un_1149_aislado_queda_como_autenticacion_de_red_observada(self):
        r = correlacionar([flujo(-2), red1149(0)])
        intento = unico(r["intentos"])
        self.assertEqual("indeterminado", intento["resultado"])
        self.assertEqual("pendiente", intento["calidad"])
        self.assertIn("autenticación de red observada", intento["motivo"])
        self.assertEqual([], r["sesiones"])

    def test_el_1149_de_una_reconexion_va_a_la_sesion_existente(self):
        aviso = red1149(468)
        r = correlacionar([logon(2), lsm(21, 5), lsm(24, 425), aviso, logon(470, logon_id="0x999"),
                           ventana(4778, 471), lsm(25, 471)])
        unico(r["intentos"])
        self.assertEqual(r["sesiones"][0]["session_uuid"], unico(vinculos_de(r, aviso))["session_uuid"])

    def test_un_1149_que_encaja_con_dos_intentos_queda_pendiente_en_ambos(self):
        aviso = red1149(0, cuenta="LAB-07")
        r = correlacionar([aviso, fallo(1), fallo(3)])
        self.assertEqual(2, len(r["intentos"]))
        self.assertEqual(["pendiente", "pendiente"], [v["confianza"] for v in vinculos_de(r, aviso)])


if __name__ == "__main__":
    unittest.main()
