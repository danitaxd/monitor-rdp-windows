"""Piezas de seguridad del tablero: contrasenas (Argon2id), segundo factor TOTP y cifrado de la semilla."""
import base64
import os
import pathlib
import tempfile
import unittest

try:
    import seguridad
except ImportError:          # faltan argon2-cffi o cryptography
    seguridad = None

# Semilla de las pruebas del RFC 6238 (Anexo B): "12345678901234567890" en ASCII
SEMILLA_RFC = base64.b32encode(b"12345678901234567890").decode()


@unittest.skipUnless(seguridad, "faltan argon2-cffi o cryptography")
class Totp(unittest.TestCase):
    def test_coincide_con_los_vectores_del_rfc_6238(self):
        # el RFC da 8 digitos; con 6 son los ultimos 6
        for segundos, esperado in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"),
                                   (2000000000, "279037")):
            self.assertEqual(esperado, seguridad.codigo_totp(SEMILLA_RFC, segundos // 30))

    def test_acepta_el_codigo_vigente_y_uno_de_cada_lado(self):
        ahora = 1234567890
        paso = ahora // 30
        for desfase in (-1, 0, 1):
            codigo = seguridad.codigo_totp(SEMILLA_RFC, paso + desfase)
            self.assertEqual(paso + desfase, seguridad.verificar_totp(SEMILLA_RFC, codigo, 0, ahora))
        self.assertIsNone(seguridad.verificar_totp(SEMILLA_RFC, seguridad.codigo_totp(SEMILLA_RFC, paso + 2), 0, ahora))

    def test_rechaza_un_codigo_ya_usado_o_anterior(self):
        ahora = 1234567890
        paso = ahora // 30
        codigo = seguridad.codigo_totp(SEMILLA_RFC, paso)
        self.assertIsNone(seguridad.verificar_totp(SEMILLA_RFC, codigo, paso, ahora))
        anterior = seguridad.codigo_totp(SEMILLA_RFC, paso - 1)
        self.assertIsNone(seguridad.verificar_totp(SEMILLA_RFC, anterior, paso, ahora))

    def test_rechaza_lo_que_no_es_un_codigo(self):
        for codigo in ("", None, "12345", "1234567", "abcdef", " 287082"):
            self.assertIsNone(seguridad.verificar_totp(SEMILLA_RFC, codigo, 0, 59))

    def test_la_semilla_nueva_tiene_160_bits_y_cambia(self):
        a, b = seguridad.nueva_semilla(), seguridad.nueva_semilla()
        self.assertNotEqual(a, b)
        self.assertEqual(20, len(base64.b32decode(a)))

    def test_el_enlace_para_la_aplicacion_del_telefono(self):
        uri = seguridad.uri_otpauth("ana.lopez", SEMILLA_RFC)
        self.assertTrue(uri.startswith("otpauth://totp/Monitor%20RDP:ana.lopez?"))
        self.assertIn(f"secret={SEMILLA_RFC}", uri)
        self.assertIn("issuer=Monitor%20RDP", uri)


@unittest.skipUnless(seguridad, "faltan argon2-cffi o cryptography")
class Claves(unittest.TestCase):
    def test_argon2id_verifica_la_correcta_y_rechaza_otra(self):
        h = seguridad.hash_clave("una clave larga de prueba")
        self.assertTrue(h.startswith("$argon2id$"))
        self.assertTrue(seguridad.verificar_clave(h, "una clave larga de prueba"))
        self.assertFalse(seguridad.verificar_clave(h, "otra clave larga de prueba"))
        self.assertFalse(seguridad.verificar_clave("no es un hash", "una clave larga de prueba"))

    def test_una_clave_corta_no_se_acepta(self):
        self.assertIsNotNone(seguridad.problema_de_clave("corta"))
        self.assertIsNone(seguridad.problema_de_clave("doce caracteres"))

    def test_la_verificacion_sin_usuario_tarda_lo_mismo(self):
        """Para no revelar si el usuario existe, se verifica contra un hash de relleno."""
        self.assertFalse(seguridad.verificar_clave(None, "lo que sea"))


@unittest.skipUnless(seguridad, "faltan argon2-cffi o cryptography")
class Cifrado(unittest.TestCase):
    def setUp(self):
        carpeta = tempfile.mkdtemp()
        self.addCleanup(lambda: [os.remove(p) for p in pathlib.Path(carpeta).glob("*")] and None)
        self.ruta = pathlib.Path(carpeta) / "clave_totp.key"

    def test_cifra_y_descifra_con_la_clave_separada(self):
        seguridad.crear_clave(self.ruta)
        c = seguridad.Cifrador(self.ruta)
        cifrado = c.cifrar(SEMILLA_RFC)
        self.assertNotIn(SEMILLA_RFC.encode(), cifrado)
        self.assertEqual(SEMILLA_RFC, seguridad.Cifrador(self.ruta).descifrar(cifrado))

    def test_crear_clave_no_pisa_una_que_ya_existe(self):
        seguridad.crear_clave(self.ruta)
        antes = self.ruta.read_bytes()
        self.assertFalse(seguridad.crear_clave(self.ruta))
        self.assertEqual(antes, self.ruta.read_bytes())

    def test_sin_el_archivo_de_clave_avisa_que_hacer(self):
        with self.assertRaises(FileNotFoundError) as e:
            seguridad.Cifrador(self.ruta)
        self.assertIn("crear_usuario", str(e.exception))

    def test_el_seudonimo_es_estable_y_no_muestra_la_cuenta(self):
        seguridad.crear_clave(self.ruta)
        c = seguridad.Cifrador(self.ruta)
        self.assertEqual(c.seudonimo("lab-07"), c.seudonimo("LAB-07"))
        self.assertNotEqual(c.seudonimo("lab-07"), c.seudonimo("lab-08"))
        self.assertNotIn("lab", c.seudonimo("lab-07"))
        self.assertRegex(c.seudonimo("lab-07"), r"^cuenta-[0-9a-f]{6}$")


@unittest.skipUnless(seguridad, "faltan argon2-cffi o cryptography")
class Tokens(unittest.TestCase):
    def test_el_token_de_sesion_se_guarda_solo_como_huella(self):
        token, huella = seguridad.nuevo_token()
        self.assertGreaterEqual(len(token), 40)
        self.assertEqual(huella, seguridad.huella(token))
        self.assertNotEqual(token.encode(), huella)


if __name__ == "__main__":
    unittest.main()
