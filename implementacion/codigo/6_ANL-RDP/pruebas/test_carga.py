"""CP-05 y CP-09 hablan de 30 000 eventos, y RNF-03 de 20 s hasta el tablero: el calculo no puede crecer de mas."""
import time
import unittest

from datos import cierre, fallo, flujo, logon, lsm, proceso, red1149

from correlador import correlacionar


def carga(sesiones=1500, fallos=6000):
    datos = []
    for i in range(sesiones):
        s, clave = i * 30, hex(0x1000 + i)
        datos += [flujo(s - 1, src_port=1024 + i % 60000), red1149(s), logon(s, logon_id=clave), lsm(21, s + 3),
                  proceso(s + 8, subject=clave), lsm(24, s + 10), lsm(25, s + 12),
                  cierre(4647, s + 20, logon_id=clave), lsm(23, s + 20)]
    for i in range(fallos):
        s = i * 7 + 3
        datos += [flujo(s - 1, src_ip="10.20.10.20", src_port=1024 + i % 60000), fallo(s, ip="10.20.10.20"),
                  red1149(s, cuenta="LAB-07", ip="10.20.10.20")]
    return datos


class Carga(unittest.TestCase):
    def test_treinta_mil_registros_en_pocos_segundos(self):
        datos = carga()
        self.assertGreaterEqual(len(datos), 30000)
        inicio = time.perf_counter()
        r = correlacionar(datos)
        tardo = time.perf_counter() - inicio
        self.assertEqual(1500, len(r["sesiones"]))
        self.assertEqual(7500, len(r["intentos"]))
        self.assertLess(tardo, 8, f"{len(datos)} registros tardaron {tardo:.1f} s")


if __name__ == "__main__":
    unittest.main()
