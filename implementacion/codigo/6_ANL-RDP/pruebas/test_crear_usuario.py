"""La consola de usuarios (crear_usuario.py) con entradas simuladas y una base real."""
import os
import re
import secrets
import shutil
import tempfile
import time
import unittest

import test_trabajador as tt

try:
    import crear_usuario
    import qr
    import seguridad
except ImportError:
    crear_usuario = None


@unittest.skipUnless(tt.PUERTO and tt.psycopg and crear_usuario, "no hay base de prueba o faltan paquetes")
class Consola(tt.ConBase):
    def setUp(self):
        super().setUp()
        carpeta = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, carpeta, True)
        self.clave_totp = os.path.join(carpeta, "clave_totp.key")
        self.salida = []

    def correr(self, respuestas, claves):
        respuestas, claves = iter(respuestas), iter(claves)

        def entrada(texto=""):
            self.salida.append(texto)
            valor = next(respuestas)
            return valor(self) if callable(valor) else valor

        crear_usuario.main(entrada=entrada, pedir_clave=lambda texto="": next(claves),
                           escribir=lambda *x: self.salida.append(" ".join(map(str, x))),
                           conectar=lambda: tt.conectar("rdp_app"), ruta_clave=self.clave_totp, limpiar=lambda: None)
        return "\n".join(self.salida)

    @staticmethod
    def codigo_de_pantalla(prueba):
        semilla = re.search(r"Clave para la aplicación: ([A-Z2-7 ]+)", "\n".join(prueba.salida)).group(1).replace(" ", "")
        return seguridad.codigo_totp(semilla, int(time.time() // 30))

    def test_crea_un_usuario_y_confirma_el_telefono(self):
        clave = secrets.token_urlsafe(16)
        texto = self.correr(["1", "Ana.Lopez", "1", Consola.codigo_de_pantalla, "", "5"], [clave, clave])
        self.assertTrue(os.path.exists(self.clave_totp))
        semilla = re.search(r"Clave para la aplicación: ([A-Z2-7 ]+)", texto).group(1).replace(" ", "")
        uri = seguridad.uri_otpauth("ana.lopez", semilla)
        self.assertIn("\n".join(qr.consola(uri)), texto, "el QR lleva la misma clave que se muestra")
        self.assertNotIn("otpauth://", texto, "la clave secreta sale una sola vez en pantalla")
        self.assertIn("Listo", texto)
        self.assertNotIn(clave, texto)
        [(usuario, rol, paso)] = self.filas("SELECT usuario, rol, ultimo_paso_totp FROM app_user")
        self.assertEqual(("ana.lopez", "analista"), (usuario, rol))
        self.assertGreater(paso, 0, "el codigo de confirmacion ya no sirve para entrar")
        self.assertEqual([("consola ANL-RDP", "alta de usuario")], self.filas("SELECT actor, accion FROM audit_log"))

    def test_si_las_claves_no_coinciden_o_son_cortas_no_crea_nada(self):
        texto = self.correr(["1", "ana", "1", "1", "ana", "1", "5"],
                            ["una clave bastante larga", "otra clave bastante larga", "corta", "corta"])
        self.assertIn("no coinciden", texto)
        self.assertIn("al menos 12", texto)
        self.assertEqual([], self.filas("SELECT 1 FROM app_user"))

    def test_revoca_y_da_un_segundo_factor_nuevo(self):
        clave = secrets.token_urlsafe(16)
        self.correr(["1", "rosa", "3", Consola.codigo_de_pantalla, "", "5"], [clave, clave])
        self.salida.clear()
        texto = self.correr(["3", "rosa", Consola.codigo_de_pantalla, "", "2", "rosa", "s", "4", "5"], [])
        self.assertIn("rosa", texto)
        self.assertEqual([(False, None)], self.filas("SELECT activo, totp_cifrado FROM app_user"))
        self.assertEqual(["alta de usuario", "recuperación del segundo factor", "revocación de usuario"],
                         [a for (a,) in self.filas("SELECT accion FROM audit_log ORDER BY audit_id")])


if __name__ == "__main__":
    unittest.main()
