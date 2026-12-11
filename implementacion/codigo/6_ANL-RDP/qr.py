"""Código QR para cargar el segundo factor en el teléfono, sin paquetes nuevos (ANL-RDP no tiene Internet).

Sigue ISO/IEC 18004: modo byte, corrección de errores nivel M, versiones 1 a 9 (hasta 180 bytes; la URI
otpauth más larga, con un usuario de 32 caracteres, ocupa 156). Se dibuja en la consola con medios bloques.
"""

# versión: (palabras en total, palabras de corrección por bloque, [(bloques, palabras de datos por bloque)])
_BLOQUES_M = {1: (26, 10, [(1, 16)]), 2: (44, 16, [(1, 28)]), 3: (70, 26, [(1, 44)]), 4: (100, 18, [(2, 32)]),
              5: (134, 24, [(2, 43)]), 6: (172, 16, [(4, 27)]), 7: (196, 18, [(4, 31)]),
              8: (242, 22, [(2, 38), (2, 39)]), 9: (292, 22, [(3, 36), (2, 37)])}
_ALINEACION = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38],
               8: [6, 24, 42], 9: [6, 26, 46]}
_MASCARAS = [lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0,
             lambda x, y: (x + y) % 3 == 0, lambda x, y: (x // 3 + y // 2) % 2 == 0,
             lambda x, y: x * y % 2 + x * y % 3 == 0, lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
             lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0]


def _gf_mul(a, b):
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((b >> i) & 1) * a
    return z


def _correccion(datos, cuantas):
    """Palabras de corrección Reed-Solomon de un bloque."""
    divisor = [0] * (cuantas - 1) + [1]
    raiz = 1
    for _ in range(cuantas):
        for j in range(cuantas):
            divisor[j] = _gf_mul(divisor[j], raiz)
            if j + 1 < cuantas:
                divisor[j] ^= divisor[j + 1]
        raiz = _gf_mul(raiz, 2)
    resto = [0] * cuantas
    for b in datos:
        factor = b ^ resto.pop(0)
        resto.append(0)
        for i, coef in enumerate(divisor):
            resto[i] ^= _gf_mul(coef, factor)
    return resto


def _formato(mascara):
    """15 bits de formato para nivel M (00) y la máscara."""
    dato = mascara
    resto = dato
    for _ in range(10):
        resto = (resto << 1) ^ ((resto >> 9) * 0x537)
    return (dato << 10 | resto) ^ 0x5412


def _version_bits(version):
    resto = version
    for _ in range(12):
        resto = (resto << 1) ^ ((resto >> 11) * 0x1F25)
    return version << 12 | resto


def _palabras(texto, version):
    total, ec, grupos = _BLOQUES_M[version]
    capacidad = sum(c * d for c, d in grupos)
    datos = texto.encode("utf-8")
    bits = "0100" + f"{len(datos):08b}" + "".join(f"{b:08b}" for b in datos)
    bits += "0" * min(4, capacidad * 8 - len(bits))
    bits += "0" * (-len(bits) % 8)
    palabras = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    palabras += [0xEC, 0x11] * ((capacidad - len(palabras)) // 2) + [0xEC] * ((capacidad - len(palabras)) % 2)
    bloques, k = [], 0
    for cuantos, largo in grupos:
        for _ in range(cuantos):
            bloques.append(palabras[k:k + largo])
            k += largo
    salida = [b[i] for i in range(max(map(len, bloques))) for b in bloques if i < len(b)]
    correcciones = [_correccion(b, ec) for b in bloques]
    return salida + [c[i] for i in range(ec) for c in correcciones]


def _base(version):
    """Matriz con los patrones fijos y la marca de qué módulos son de función (no llevan datos)."""
    n = 17 + 4 * version
    m = [[0] * n for _ in range(n)]
    f = [[False] * n for _ in range(n)]

    def poner(x, y, oscuro):
        m[y][x], f[y][x] = int(oscuro), True

    for i in range(n):
        poner(6, i, i % 2 == 0)
        poner(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (n - 4, 3), (3, n - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                if 0 <= cx + dx < n and 0 <= cy + dy < n:
                    poner(cx + dx, cy + dy, max(abs(dx), abs(dy)) not in (2, 4))
    pos = _ALINEACION[version]
    for i, cx in enumerate(pos):
        for j, cy in enumerate(pos):
            if (i, j) in ((0, 0), (0, len(pos) - 1), (len(pos) - 1, 0)):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    poner(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)
    _poner_formato(poner, n, 0)
    if version >= 7:
        bits = _version_bits(version)
        for i in range(18):
            a, b = n - 11 + i % 3, i // 3
            poner(a, b, (bits >> i) & 1)
            poner(b, a, (bits >> i) & 1)
    return m, f


def _poner_formato(poner, n, mascara):
    bits = _formato(mascara)
    bit = lambda i: (bits >> i) & 1
    for i in range(6):
        poner(8, i, bit(i))
    poner(8, 7, bit(6))
    poner(8, 8, bit(7))
    poner(7, 8, bit(8))
    for i in range(9, 15):
        poner(14 - i, 8, bit(i))
    for i in range(8):
        poner(n - 1 - i, 8, bit(i))
    for i in range(8, 15):
        poner(8, n - 15 + i, bit(i))
    poner(8, n - 8, 1)


def _funciones(version):
    return _base(version)[1]


def _penalizacion(m):
    n = len(m)
    puntos = 0
    for linea in [r for r in m] + [list(c) for c in zip(*m)]:
        largo = 1
        for a, b in zip(linea, linea[1:] + [None]):
            if a == b:
                largo += 1
                continue
            puntos += largo - 2 if largo >= 5 else 0
            largo = 1
        texto = "".join(map(str, linea))
        puntos += 40 * (texto.count("10111010000") + texto.count("00001011101"))
    puntos += 3 * sum(m[y][x] == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]
                      for y in range(n - 1) for x in range(n - 1))
    oscuros = sum(map(sum, m))
    return puntos + 10 * (abs(oscuros * 100 // (n * n) - 50) // 5)


def matriz(texto):
    """Filas de 0 (claro) y 1 (oscuro), sin el margen."""
    largo = len(texto.encode("utf-8"))
    version = next((v for v, (_, _, g) in _BLOQUES_M.items() if sum(c * d for c, d in g) * 8 >= 12 + 8 * largo), None)
    if version is None:
        raise ValueError("el texto no entra en un QR de versión 9 (máximo 180 bytes)")
    base, funcion = _base(version)
    n = len(base)
    bits = "".join(f"{p:08b}" for p in _palabras(texto, version))
    m = [fila[:] for fila in base]
    i, derecha = 0, n - 1
    while derecha >= 1:
        if derecha == 6:
            derecha = 5
        for v in range(n):
            for j in range(2):
                x = derecha - j
                y = n - 1 - v if ((derecha + 1) & 2) == 0 else v
                if not funcion[y][x]:
                    m[y][x] = int(bits[i]) if i < len(bits) else 0
                    i += 1
        derecha -= 2
    mejor = None
    for k, regla in enumerate(_MASCARAS):
        prueba = [[m[y][x] ^ (not funcion[y][x] and regla(x, y)) for x in range(n)] for y in range(n)]

        def poner(x, y, oscuro, p=prueba):
            p[y][x] = int(oscuro)
        _poner_formato(poner, n, k)
        puntos = _penalizacion(prueba)
        if mejor is None or puntos < mejor[0]:
            mejor = (puntos, prueba)
    return mejor[1]


def consola(texto, margen=4):
    """Líneas para la consola: dos filas por línea, claro = bloque y oscuro = espacio (la consola es negra)."""
    m = matriz(texto)
    ancho = len(m) + 2 * margen
    filas = [[0] * ancho for _ in range(margen)] + [[0] * margen + f + [0] * margen for f in m] + \
            [[0] * ancho for _ in range(margen + 1)]
    return ["".join(" ▄▀█"[(1 - a) * 2 + (1 - b)] for a, b in zip(filas[y], filas[y + 1]))
            for y in range(0, len(m) + 2 * margen, 2)]
