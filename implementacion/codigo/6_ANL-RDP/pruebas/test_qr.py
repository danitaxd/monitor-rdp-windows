"""El QR del segundo factor se arma sin paquetes: se compara con valores conocidos de la norma (ISO/IEC 18004)."""
import unittest

import qr

URI_LARGA = ("otpauth://totp/Monitor%20RDP:" + "a" * 32 + "?secret=" + "A" * 32 +
             "&issuer=Monitor%20RDP&algorithm=SHA1&digits=6&period=30")


def leer_texto(m):
    """Lector mínimo para la prueba: formato, quitar máscara, recorrer en zigzag, desintercalar y leer bytes."""
    n = len(m)
    version = (n - 17) // 4
    # primera copia del formato, junto al buscador de arriba a la izquierda
    formato = sum(m[y][8] << i for i, y in enumerate([0, 1, 2, 3, 4, 5, 7, 8]))
    formato |= m[8][7] << 8
    formato |= sum(m[8][x] << (9 + i) for i, x in enumerate([5, 4, 3, 2, 1, 0]))
    mascara = ((formato ^ 0x5412) >> 10) & 7
    funcion = qr._funciones(version)
    bits = []
    derecha = n - 1
    while derecha >= 1:
        if derecha == 6:
            derecha = 5
        for v in range(n):
            for j in range(2):
                x = derecha - j
                y = n - 1 - v if ((derecha + 1) & 2) == 0 else v
                if not funcion[y][x]:
                    bits.append(m[y][x] ^ qr._MASCARAS[mascara](x, y))
        derecha -= 2
    total, ec, grupos = qr._BLOQUES_M[version]
    palabras = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, total * 8, 8)]
    largos = [d for cuantos, d in grupos for _ in range(cuantos)]
    bloques = [[] for _ in largos]
    k = 0
    for i in range(max(largos)):
        for b, largo in enumerate(largos):
            if i < largo:
                bloques[b].append(palabras[k])
                k += 1
    datos = [x for b in bloques for x in b]
    flujo = "".join(f"{x:08b}" for x in datos)
    assert flujo[:4] == "0100", "no está en modo byte"
    largo = int(flujo[4:12], 2)
    return bytes(int(flujo[12 + 8 * i:20 + 8 * i], 2) for i in range(largo)).decode(), mascara


class CodigoQr(unittest.TestCase):
    def test_reed_solomon_del_ejemplo_hello_world_1_m(self):
        datos = [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17]
        self.assertEqual([196, 35, 39, 119, 235, 215, 231, 226, 93, 23], qr._correccion(datos, 10))

    def test_bits_de_formato_nivel_m(self):
        tabla = ["101010000010010", "101000100100101", "101111001111100", "101101101001011",
                 "100010111111001", "100000011001110", "100111110010111", "100101010100000"]
        self.assertEqual(tabla, [f"{qr._formato(m):015b}" for m in range(8)])

    def test_bits_de_version(self):
        self.assertEqual("000111110010010100", f"{qr._version_bits(7):018b}")
        self.assertEqual("001000010110111100", f"{qr._version_bits(8):018b}")
        self.assertEqual("001001101010011001", f"{qr._version_bits(9):018b}")

    def test_elige_la_version_mas_chica_y_la_uri_mas_larga_entra(self):
        self.assertEqual(21, len(qr.matriz("HOLA")))
        self.assertEqual(17 + 4 * 9, len(qr.matriz(URI_LARGA)))
        with self.assertRaises(ValueError):
            qr.matriz("x" * 181)

    def test_patrones_fijos(self):
        m = qr.matriz(URI_LARGA)
        n = len(m)
        buscador = [[1] * 7, [1, 0, 0, 0, 0, 0, 1], [1, 0, 1, 1, 1, 0, 1], [1, 0, 1, 1, 1, 0, 1],
                    [1, 0, 1, 1, 1, 0, 1], [1, 0, 0, 0, 0, 0, 1], [1] * 7]
        for x0, y0 in ((0, 0), (n - 7, 0), (0, n - 7)):
            self.assertEqual(buscador, [m[y0 + i][x0:x0 + 7] for i in range(7)])
        self.assertEqual([1, 0] * ((n - 16) // 2) + [1], [m[6][x] for x in range(8, n - 8)])
        self.assertEqual(1, m[n - 8][8], "módulo oscuro fijo")
        self.assertEqual(qr._version_bits(9), sum(m[i // 3][n - 11 + i % 3] << i for i in range(18)))

    def test_se_lee_el_mismo_texto_en_todas_las_versiones(self):
        for largo in (5, 20, 40, 70, 100, 120, 150, 180):
            texto = ("otpauth://totp/x?secret=" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" * 6)[:largo]
            with self.subTest(largo=largo):
                self.assertEqual(texto, leer_texto(qr.matriz(texto))[0])

    def test_consola_con_medio_bloque_y_margen(self):
        m = qr.matriz("HOLA")
        lineas = qr.consola("HOLA")
        self.assertEqual((21 + 8 + 1) // 2, len(lineas))
        self.assertTrue(all(len(l) == 21 + 8 for l in lineas))
        self.assertTrue(set("".join(lineas)) <= set(" ▀▄█"))
        self.assertEqual("█" * 29, lineas[0], "margen claro arriba")
        # fila 4 y 5 de la matriz con margen = línea 4 de la consola: oscuro = espacio, claro = bloque
        fila_a, fila_b = m[0], m[1]
        esperado = "".join(" ▄▀█"[(1 - a) * 2 + (1 - b)] for a, b in zip(fila_a, fila_b))
        self.assertEqual("████" + esperado + "████", lineas[2])


if __name__ == "__main__":
    unittest.main()
