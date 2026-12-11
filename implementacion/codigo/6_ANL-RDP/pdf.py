"""Reporte PDF del tablero sin paquetes nuevos (ANL-RDP no tiene Internet).

Escribe un PDF 1.4 a mano: A4 horizontal, fuentes Helvetica y Helvetica-Bold que trae todo lector de PDF,
texto en Windows-1252 (tildes y ñ). Franja violeta con el logo, cifras de resumen y una tabla con encabezado\nque se repite en cada página; pie con "Página i de N". Fondo blanco para poder imprimirlo.
"""
import unicodedata

ANCHO_PAG, ALTO_PAG, MARGEN = 842, 595, 36
TAM, RENGLON, RELLENO = 8, 10, 3

# Anchos de Helvetica (milésimas del tamaño) para los caracteres ASCII 32 a 126
_HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556,
         556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278,
         500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469,
         556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500,
         278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]


def _limpio(texto):
    """Sin saltos ni tabuladores: el texto lo puede elegir otra persona (un nombre de cuenta)."""
    return " ".join(str("" if texto is None else texto).split())


def ancho(texto, tam, negrita=False):
    total = 0
    for c in texto:
        base = unicodedata.normalize("NFD", c)[:1] or c
        total += _HELV[ord(base) - 32] if 32 <= ord(base) <= 126 else 556
    return total * tam / 1000 * (1.08 if negrita else 1)   # Helvetica-Bold es algo más ancha


def partir(texto, ancho_max, tam, negrita=False):
    """Renglones que caben en ancho_max; una palabra más larga que la columna se corta."""
    renglones, actual = [], ""
    for palabra in _limpio(texto).split(" "):
        prueba = f"{actual} {palabra}" if actual else palabra
        if ancho(prueba, tam, negrita) <= ancho_max:
            actual = prueba
            continue
        if actual:
            renglones.append(actual)
        actual = ""
        for c in palabra:
            if ancho(actual + c, tam, negrita) > ancho_max and actual:
                renglones.append(actual)
                actual = ""
            actual += c
    renglones.append(actual)
    return renglones


def _cadena(texto):
    datos = _limpio(texto).encode("cp1252", errors="replace")
    return b"(" + datos.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)") + b")"


# colores del tablero (violeta noche), en versión clara para imprimir
VIOLETA, VIOLETA_2 = (0.239, 0.165, 0.549), (0.478, 0.361, 0.878)
LILA, CEBRA, LINEA = (0.945, 0.929, 1.0), (0.973, 0.965, 0.992), (0.894, 0.878, 0.937)
NEGRO, TENUE, BLANCO = (0.110, 0.098, 0.169), (0.420, 0.400, 0.522), (1.0, 1.0, 1.0)
# tono: (color del texto, fondo de la pastilla o None)
TONOS = {"ok": ((0.122, 0.541, 0.357), None), "mal": ((0.753, 0.188, 0.290), None),
         "critica": ((0.753, 0.188, 0.290), (0.992, 0.894, 0.910)), "alta": ((0.776, 0.392, 0.075), (1.0, 0.929, 0.867)),
         "media": ((0.541, 0.420, 0.0), (1.0, 0.965, 0.835)), "baja": ((0.122, 0.541, 0.357), (0.875, 0.965, 0.925))}


def _rg(c):
    return b"%.3f %.3f %.3f rg " % c


def _texto(x, y, texto, tam=TAM, negrita=False, color=NEGRO):
    return (_rg(color) + b"BT /F%d %.1f Tf %.2f %.2f Td " % (2 if negrita else 1, tam, x, y) + _cadena(texto)
            + b" Tj ET\n")


def _caja(x, y, w, h, color, r=0):
    """Rectángulo relleno; con r > 0, de esquinas redondeadas (curvas de Bézier)."""
    if not r:
        return _rg(color) + b"%.2f %.2f %.2f %.2f re f\n" % (x, y, w, h)
    k = 0.5523 * r
    return _rg(color) + (
        b"%.2f %.2f m %.2f %.2f l %.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f l %.2f %.2f %.2f %.2f %.2f %.2f c "
        b"%.2f %.2f l %.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f l %.2f %.2f %.2f %.2f %.2f %.2f c f\n" % (
            x + r, y, x + w - r, y, x + w - r + k, y, x + w, y + r - k, x + w, y + r, x + w, y + h - r,
            x + w, y + h - r + k, x + w - r + k, y + h, x + w - r, y + h, x + r, y + h, x + r - k, y + h, x, y + h - r + k,
            x, y + h - r, x, y + r, x, y + r - k, x + r - k, y, x + r, y))


def _logo(cx, cy, r):
    """El logo del tablero: círculo violeta claro, el pulso en blanco y el punto rojo."""
    k = 0.5523 * r
    ops = _rg((0.545, 0.424, 0.965)) + (b"%.2f %.2f m %.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f %.2f %.2f %.2f %.2f c "
                                       b"%.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f %.2f %.2f %.2f %.2f c f\n" % (
        cx + r, cy, cx + r, cy + k, cx + k, cy + r, cx, cy + r, cx - k, cy + r, cx - r, cy + k, cx - r, cy,
        cx - r, cy - k, cx - k, cy - r, cx, cy - r, cx + k, cy - r, cx + r, cy - k, cx + r, cy))
    e = r / 29
    punto = lambda sx, sy: (cx + (sx - 32) * e, cy - (sy - 32) * e)
    trazo = [punto(*p) for p in ((11, 36), (21, 36), (25.5, 23.5), (32, 45), (37, 17), (42, 36), (53, 36))]
    ops += b"1 1 1 RG %.2f w 1 J 1 j " % (4 * e) + b"%.2f %.2f m " % trazo[0]
    ops += b"".join(b"%.2f %.2f l " % q for q in trazo[1:]) + b"S\n"
    rx, ry = punto(37, 17)
    return ops + _caja(rx - 3.6 * e, ry - 3.6 * e, 7.2 * e, 7.2 * e, (1.0, 0.482, 0.541), 3.6 * e)


def _celda(c):
    return (c[0], c[1]) if isinstance(c, tuple) else (c, None)


def reporte(titulo, meta, encabezado, filas, anchos, cifras=()):
    """PDF con una franja de título, cifras de resumen y una tabla. anchos en puntos, uno por columna.

    Una celda es un texto o (texto, tono), con tono en TONOS. cifras: [(etiqueta, valor, tono o None)].
    """
    xs = [MARGEN]
    for a in anchos[:-1]:
        xs.append(xs[-1] + a)
    total = sum(anchos)
    paginas, ops = [], []
    y = 0

    def alto_de(celdas, negrita=False):
        return max(len(partir(_celda(c)[0], a - 2 * RELLENO - 4, TAM, negrita)) for c, a in zip(celdas, anchos)) \
            * RENGLON + 2 * RELLENO + 4

    def fila(celdas, encabezado=False, cebra=False):
        nonlocal y
        alto = alto_de(celdas, encabezado)
        if encabezado:
            ops.append(_caja(MARGEN, y - alto, total, alto, VIOLETA, 4))
        elif cebra:
            ops.append(_caja(MARGEN, y - alto, total, alto, CEBRA))
        for x, a, c in zip(xs, anchos, celdas):
            texto, tono = _celda(c)
            color, fondo = TONOS.get(tono, (BLANCO if encabezado else NEGRO, None))
            renglones = partir(texto, a - 2 * RELLENO - 4, TAM, encabezado or tono is not None)
            base = y - RELLENO - 2 - TAM
            if fondo:
                w = max(ancho(r, TAM - 0.5, True) for r in renglones) + 10
                ops.append(_caja(x + RELLENO, base - 3, w, RENGLON * len(renglones) + 3, fondo, 5))
            for i, r in enumerate(renglones):
                ops.append(_texto(x + RELLENO + (5 if fondo else 2), base - i * RENGLON, r,
                                  TAM - (0.5 if fondo else 0), encabezado or tono is not None, color))
        y -= alto
        if not encabezado:
            ops.append(b"%.3f %.3f %.3f RG 0.5 w %.2f %.2f m %.2f %.2f l S\n" % (LINEA + (MARGEN, y, MARGEN + total, y)))

    def nueva_pagina(primera):
        nonlocal ops, y
        ops = []
        paginas.append(ops)
        if primera:
            alto_franja, tiras = 74, 60
            for i in range(tiras):     # degradado de izquierda a derecha, en tiras finas
                t = i / (tiras - 1)
                color = tuple(a + (b - a) * t for a, b in zip(VIOLETA, VIOLETA_2))
                ops.append(_caja(ANCHO_PAG * i / tiras, ALTO_PAG - alto_franja, ANCHO_PAG / tiras + 0.6, alto_franja, color))
            ops.append(_logo(MARGEN + 17, ALTO_PAG - 37, 17))
            ops.append(_texto(MARGEN + 44, ALTO_PAG - 35, titulo, 18, True, BLANCO))
            ops.append(_texto(MARGEN + 44, ALTO_PAG - 50, "Laboratorio UPT · Sistemas Operativos I · Monitor de conexiones RDP",
                              8.5, False, (0.890, 0.863, 1.0)))
            y = ALTO_PAG - alto_franja - 20
            for m in meta:
                ops.append(_texto(MARGEN, y, m, 8.5, False, TENUE))
                y -= 13
            if cifras:
                y -= 4
                hueco = 10
                w = min(150, (total - hueco * (len(cifras) - 1)) / len(cifras))
                for i, (etiqueta, valor, tono) in enumerate(cifras):
                    x = MARGEN + i * (w + hueco)
                    color = TONOS.get(tono, (VIOLETA, None))[0]
                    ops.append(_caja(x, y - 44, w, 44, LILA, 8))
                    ops.append(_caja(x + 9, y - 34, 3, 24, color, 1.5))
                    ops.append(_texto(x + 19, y - 15, etiqueta, 8, False, TENUE))
                    ops.append(_texto(x + 19, y - 35, str(valor), 17, True, color if tono else NEGRO))
                y -= 58
            else:
                y -= 6
        else:
            y = ALTO_PAG - MARGEN
            ops.append(_texto(MARGEN, y - 9, f"{titulo} (continuación)", 9, True, VIOLETA))
            y -= 20
        fila(encabezado, encabezado=True)

    nueva_pagina(True)
    if not filas:
        ops.append(_texto(MARGEN + RELLENO, y - 14, "Sin filas para estos filtros.", TAM, False, TENUE))
    for n, celdas in enumerate(filas):
        if y - alto_de(celdas) < MARGEN + 8:
            nueva_pagina(False)
        fila(celdas, cebra=n % 2 == 1)

    # objetos: 1 catálogo, 2 páginas, 3 y 4 fuentes, luego página y contenido por cada página
    n = len(paginas)
    objetos = [b"<< /Type /Catalog /Pages 2 0 R >>",
               b"<< /Type /Pages /Kids [%s] /Count %d >>" % (b" ".join(b"%d 0 R" % (5 + 2 * i) for i in range(n)), n),
               b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
               b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"]
    for i, ops in enumerate(paginas, 1):
        pie = f"Página {i} de {n}"
        ops.append(b"%.3f %.3f %.3f RG 0.8 w %.2f %.2f m %.2f %.2f l S\n" % (VIOLETA + (MARGEN, MARGEN - 2, MARGEN + total, MARGEN - 2)))
        ops.append(_texto(MARGEN, MARGEN - 14, "Monitor RDP · Laboratorio UPT · Uso interno del laboratorio", 7.5, False, TENUE))
        ops.append(_texto(MARGEN + total - ancho(pie, 7.5), MARGEN - 14, pie, 7.5, False, TENUE))
        contenido = b"".join(ops)
        objetos.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 3 0 R "
                       b"/F2 4 0 R >> >> /Contents %d 0 R >>" % (ANCHO_PAG, ALTO_PAG, 4 + 2 * i))
        objetos.append(b"<< /Length %d >>\nstream\n" % len(contenido) + contenido + b"endstream")

    salida = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    posiciones = []
    for num, cuerpo in enumerate(objetos, 1):
        posiciones.append(len(salida))
        salida += b"%d 0 obj\n" % num + cuerpo + b"\nendobj\n"
    inicio_xref = len(salida)
    salida += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objetos) + 1)
    salida += b"".join(b"%010d 00000 n \n" % p for p in posiciones)
    salida += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objetos) + 1, inicio_xref)
    return bytes(salida)
