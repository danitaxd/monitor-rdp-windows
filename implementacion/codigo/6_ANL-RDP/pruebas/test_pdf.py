"""El reporte PDF se arma sin paquetes nuevos: se comprueba que el archivo sea un PDF bien formado."""
import re
import unittest

import pdf

ENCABEZADO = ["Hora (Perú)", "Cuenta", "Motivo"]
ANCHOS = [90, 70, 200]


def xref_correcta(datos):
    """Cada objeto empieza exactamente donde dice la tabla xref (si no, los lectores dicen que está dañado)."""
    inicio = int(re.search(rb"startxref\s+(\d+)\s+%%EOF\s*$", datos).group(1))
    assert datos[inicio:inicio + 4] == b"xref", "startxref no apunta a la tabla"
    cuantos = int(re.match(rb"xref\s+0 (\d+)", datos[inicio:]).group(1))
    posiciones = re.findall(rb"(\d{10}) 00000 n", datos[inicio:])
    assert len(posiciones) == cuantos - 1
    for numero, pos in enumerate(posiciones, 1):
        p = int(pos)
        assert datos[p:].startswith(f"{numero} 0 obj".encode()), f"objeto {numero} fuera de lugar"
    return cuantos - 1


class ReportePdf(unittest.TestCase):
    def armar(self, filas, meta=("Usuario: ana.prueba (analista)",)):
        return pdf.reporte("Monitor RDP · Reporte de conexiones", list(meta), ENCABEZADO, filas, ANCHOS)

    def test_es_un_pdf_bien_formado(self):
        datos = self.armar([["08/12/2026 19:33", "lab-02", "un flujo en la ventana, 4624 tipo 10"]])
        self.assertTrue(datos.startswith(b"%PDF-1.4"))
        self.assertGreaterEqual(xref_correcta(datos), 5)
        self.assertIn(b"/Count 1", datos)

    def test_tildes_en_windows_1252_y_parentesis_escapados(self):
        datos = self.armar([["x", "lab-(1)\\", "éxito ñ"]])
        self.assertIn("éxito ñ".encode("cp1252"), datos)
        self.assertIn(rb"lab-\(1\)\\", datos)
        self.assertIn(b"/WinAnsiEncoding", datos)

    def test_un_nombre_raro_no_rompe_el_archivo(self):
        """La cuenta la elige quien ataca: saltos de línea o caracteres fuera de Windows-1252 no deben romper el PDF."""
        datos = self.armar([["x", "a)\r\nBT /F1 99 Tf ET 漢", "y"]])
        xref_correcta(datos)
        self.assertNotIn(b"\r\nBT /F1 99", datos)

    def test_muchas_filas_ocupan_varias_paginas_con_numero(self):
        filas = [[f"08/12/2026 19:{i % 60:02d}", f"lab-{i}", "un flujo compatible, pero el evento no es un 4624 tipo 10"]
                 for i in range(120)]
        datos = self.armar(filas)
        paginas = int(re.search(rb"/Count (\d+)", datos).group(1))
        self.assertGreater(paginas, 1)
        self.assertIn(f"Página {paginas} de {paginas}".encode("cp1252"), datos)
        xref_correcta(datos)

    def test_texto_largo_se_parte_en_renglones_dentro_de_su_columna(self):
        largo = "palabra " * 40
        renglones = pdf.partir(largo.strip(), 200, 8)
        self.assertGreater(len(renglones), 1)
        self.assertTrue(all(pdf.ancho(r, 8) <= 200 for r in renglones))

    def test_franja_cifras_y_pie_con_el_color_del_tablero(self):
        datos = pdf.reporte("Monitor RDP · Reporte de conexiones", ["Filtros: ninguno. 2 filas."], ENCABEZADO,
                            [["x", "lab-02", "y"]], ANCHOS, cifras=[("Filas", 2, None), ("Fallos", 1, "mal")])
        self.assertIn(b"0.239 0.165 0.549 rg", datos, "franja y encabezado de tabla en violeta")
        self.assertIn(b"(Fallos)", datos)
        self.assertIn(b"Laboratorio UPT", datos)
        xref_correcta(datos)

    def test_celdas_con_tono(self):
        datos = self.armar([["x", ("Fallo", "mal"), ("Crítica", "critica")]])
        self.assertIn(b"0.753 0.188 0.290 rg", datos, "fallo en rojo")
        self.assertIn("(Crítica)".encode("cp1252"), datos)
        xref_correcta(datos)

    def test_sin_filas_lo_dice(self):
        self.assertIn(b"Sin filas para estos filtros", self.armar([]))


if __name__ == "__main__":
    unittest.main()
