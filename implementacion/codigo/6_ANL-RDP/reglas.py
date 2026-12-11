"""Motor de reglas (monolito modular de ANL-RDP).

Recibe los intentos que dedujo el correlador y devuelve las alertas, cada una con sus reglas, sus puntos,
el porque y la evidencia. No lee ni escribe en la base.

Puntaje = min(100, min(50, R-01 + R-02) + R-03 + R-04 + R-05 + R-06 + R-07)

Un fallo solo cuenta si tiene contexto RDP (una conexion de red compatible, es decir, calidad distinta de
"sin asociacion"). Un caso reune los intentos del mismo equipo y origen separados por 10 minutos o menos.
"""
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

SEPARACION_CASOS = timedelta(minutes=10)
TOPE_R01_R02 = 50

# Los mismos valores que carga crear_tablas_reglas.sql como version 1 de cada regla.
# En la base, cambiar una regla es agregar una version nueva y apuntarla en rule_vigente.
NOMBRE_BASE = "reglas-1.0"
RULESET_BASE = {
    "version": NOMBRE_BASE,
    "reglas": {
        "R-01": {"puntos": 25, "habilitada": True, "parametros": {"fallos": 5, "ventana_s": 300}},
        "R-02": {"puntos": 30, "habilitada": True, "parametros": {"fallos": 5, "ventana_s": 300}},
        "R-03": {"puntos": 15, "habilitada": True, "parametros": {"dias": 14, "minimo_previos": 3}},
        "R-04": {"puntos": 10, "habilitada": True, "parametros": {
            "zona": "America/Lima", "inicio": 8, "fin": 18, "por_cuenta": {}, "excepciones": []}},
        "R-05": {"puntos": 15, "habilitada": True, "parametros": {}},
        "R-06": {"puntos": 15, "habilitada": True, "parametros": {"ips": 3, "ventana_s": 900}},
        "R-07": {"puntos": 55, "habilitada": True, "parametros": {"fallos": 8, "cuentas": 5, "ventana_s": 600}},
    },
}

ETIQUETAS = {
    "R-01": "posible fuerza bruta",
    "R-02": "credencial por verificar",
    "R-03": "credencial por verificar",
    "R-04": "acceso fuera de horario",
    "R-06": "posible movimiento lateral",
    "R-07": "posible password spraying",
}


for _d in RULESET_BASE["reglas"].values():
    _d["version"] = 1


def desde_filas(filas):
    """Reglas vigentes leidas de la base: (rule_id, version, puntos, habilitada, parametros).

    El nombre del conjunto dice que reglas no estan en su version 1, de modo que revertir una regla
    devuelve el mismo nombre y, con el, las mismas alertas.
    """
    reglas = {}
    for rule_id, version, puntos, habilitada, parametros in sorted(filas):
        base = RULESET_BASE["reglas"].get(rule_id, {}).get("parametros", {})
        reglas[rule_id] = {"version": version, "puntos": puntos, "habilitada": habilitada,
                           "parametros": {**base, **(parametros or {})}}
    cambios = "".join(f" + {r} v{d['version']}" for r, d in reglas.items() if d["version"] != 1)
    return {"version": NOMBRE_BASE + cambios, "reglas": reglas}


def _entero(valor, minimo, maximo):
    return isinstance(valor, int) and not isinstance(valor, bool) and minimo <= valor <= maximo


def _hora_con_zona(texto):
    try:
        return datetime.fromisoformat(texto).utcoffset() is not None
    except (TypeError, ValueError):
        return False


def validar_parametros(rule_id, parametros):
    """Motivo por el que unos parametros no sirven para la regla, o None. Las claves que faltan toman el valor base."""
    if rule_id not in RULESET_BASE["reglas"]:
        return f"no existe la regla {rule_id}"
    if not isinstance(parametros, dict):
        return "los parámetros deben ser un objeto"
    permitidos = RULESET_BASE["reglas"][rule_id]["parametros"]
    for clave, valor in parametros.items():
        if clave not in permitidos:
            return f"{rule_id} no tiene el parámetro {clave}"
        if clave in ("inicio", "fin"):
            ok = _entero(valor, 0, 24)
        elif clave == "zona":
            try:
                ok = isinstance(valor, str) and ZoneInfo(valor) is not None
            except (ValueError, KeyError):
                ok = False
        elif clave == "por_cuenta":
            ok = isinstance(valor, dict) and all(
                isinstance(c, str) and isinstance(h, list) and len(h) == 2 and all(_entero(x, 0, 24) for x in h)
                for c, h in valor.items())
        elif clave == "excepciones":
            ok = isinstance(valor, list) and all(
                isinstance(x, dict) and set(x) == {"cuenta", "desde", "hasta"} and isinstance(x["cuenta"], str)
                and _hora_con_zona(x["desde"]) and _hora_con_zona(x["hasta"]) for x in valor)
        elif clave == "dias":
            ok = _entero(valor, 1, 365)
        else:                                    # umbrales y ventanas en segundos
            ok = _entero(valor, 1, 86400)
        if not ok:
            return f"valor no válido para {clave}"
    return None


def severidad(puntaje):
    if puntaje >= 75:
        return "Crítica"
    if puntaje >= 50:
        return "Alta"
    if puntaje >= 25:
        return "Media"
    return "Baja"


def _orden(intento):
    return intento["ts"], intento["attempt_id"]


def _en_ventana(lista, ventana):
    """Para cada posicion j de una lista ordenada por hora, devuelve (i, j): los elementos de su ventana."""
    i = 0
    for j, elemento in enumerate(lista):
        while elemento["ts"] - lista[i]["ts"] > ventana:
            i += 1
        yield i, j


def _minutos(p):
    return p["ventana_s"] // 60


# --- reglas sobre cada inicio correcto ---------------------------------------

def _r02(exitos, fallos, p):
    ventana = timedelta(seconds=p["ventana_s"])
    por_trio = defaultdict(list)
    for f in fallos:
        por_trio[(f["host_id"], f["ip_origen"], f["cuenta"])].append(f)
    posicion = defaultdict(int)   # los exitos vienen en orden: la ventana solo avanza
    hallados = {}
    for e in exitos:
        trio = (e["host_id"], e["ip_origen"], e["cuenta"])
        lista = por_trio.get(trio, [])
        i = posicion[trio]
        while i < len(lista) and e["ts"] - lista[i]["ts"] > ventana:
            i += 1
        posicion[trio] = i
        previos = []
        while i < len(lista) and lista[i]["ts"] <= e["ts"]:
            previos.append(lista[i])
            i += 1
        if len(previos) >= p["fallos"]:
            hallados[e["attempt_id"]] = (
                [e["evidence_id"]] + [f["evidence_id"] for f in previos],
                f"éxito de {e['cuenta']} tras {len(previos)} fallos en los {_minutos(p)} min previos")
    return hallados


def _r03(exitos, p):
    ventana = timedelta(days=p["dias"])
    por_cuenta = defaultdict(list)
    for e in exitos:
        por_cuenta[(e["host_id"], e["cuenta"])].append(e)
    hallados = {}
    for (_, cuenta), lista in por_cuenta.items():
        origenes, i = Counter(), 0
        for j, e in enumerate(lista):
            while e["ts"] - lista[i]["ts"] > ventana:
                origenes[lista[i]["ip_origen"]] -= 1
                i += 1
            previos = j - i
            # sin conexion de red que respalde el origen, o sin historial suficiente, la regla no se aplica
            if (previos >= p["minimo_previos"] and e["ip_origen"] and e["calidad"] != "sin asociación"
                    and not origenes[e["ip_origen"]]):
                hallados[e["attempt_id"]] = (
                    [e["evidence_id"]],
                    f"{e['ip_origen']} no aparece en los {previos} accesos de {cuenta} de los {p['dias']} días previos")
            origenes[e["ip_origen"]] += 1
    return hallados


def _r04(exitos, p):
    zona = ZoneInfo(p["zona"])
    excepciones = [(x["cuenta"], datetime.fromisoformat(x["desde"]), datetime.fromisoformat(x["hasta"]))
                   for x in p.get("excepciones", [])]
    hallados = {}
    for e in exitos:
        inicio, fin = p.get("por_cuenta", {}).get(e["cuenta"], (p["inicio"], p["fin"]))
        local = e["ts"].astimezone(zona)
        dentro = (inicio <= local.hour < fin) if inicio <= fin else (local.hour >= inicio or local.hour < fin)
        autorizado = any(c == e["cuenta"] and desde <= e["ts"] < hasta for c, desde, hasta in excepciones)
        if not dentro and not autorizado:
            hallados[e["attempt_id"]] = (
                [e["evidence_id"]],
                f"éxito a las {local:%H:%M} ({p['zona']}), fuera de {inicio:02d}:00 a {fin:02d}:00")
    return hallados


def _r05(exitos, p):
    return {e["attempt_id"]: (list(e["privilegios"]), "privilegios especiales (4672) en el mismo inicio de sesión")
            for e in exitos if e["privilegios"]}


def _r06(exitos, p):
    ventana = timedelta(seconds=p["ventana_s"])
    por_cuenta = defaultdict(list)
    for e in exitos:
        if e["ip_origen"]:
            por_cuenta[(e["host_id"], e["cuenta"])].append(e)
    hallados = {}
    for (_, cuenta), lista in por_cuenta.items():
        for i, j in _en_ventana(lista, ventana):
            ultimo_de_cada_origen = {x["ip_origen"]: x for x in lista[i:j + 1]}
            if len(ultimo_de_cada_origen) >= p["ips"]:
                hallados[lista[j]["attempt_id"]] = (
                    [x["evidence_id"] for x in ultimo_de_cada_origen.values()],
                    f"{cuenta} entró desde {len(ultimo_de_cada_origen)} direcciones en {_minutos(p)} min: "
                    + ", ".join(sorted(ultimo_de_cada_origen)))
    return hallados


# --- reglas sobre los fallos de un caso --------------------------------------

def _marcar(lista, ventana, cumple):
    """Los elementos que estan en alguna ventana que cumple la condicion."""
    marcados, hasta, cuentas, anterior = [], 0, Counter(), 0
    for i, j in _en_ventana(lista, ventana):
        cuentas[lista[j]["cuenta"]] += 1
        for k in range(anterior, i):
            cuentas[lista[k]["cuenta"]] -= 1
            if not cuentas[lista[k]["cuenta"]]:
                del cuentas[lista[k]["cuenta"]]
        anterior = i
        if cumple(j - i + 1, len(cuentas)):
            marcados += lista[max(i, hasta):j + 1]
            hasta = j + 1
    return marcados


def _r01(fallos, ip, p):
    ventana = timedelta(seconds=p["ventana_s"])
    por_cuenta = defaultdict(list)
    for f in fallos:
        por_cuenta[f["cuenta"]].append(f)
    evidencias, textos = [], []
    for cuenta, lista in por_cuenta.items():
        marcados = _marcar(lista, ventana, lambda n, _: n >= p["fallos"])
        if marcados:
            evidencias += [f["evidence_id"] for f in marcados]
            textos.append(f"{len(marcados)} fallos de {cuenta}")
    if evidencias:
        return evidencias, f"{', '.join(textos)} desde {ip}, {p['fallos']} o más en {_minutos(p)} min"


def _r07(fallos, ip, p):
    marcados = _marcar(fallos, timedelta(seconds=p["ventana_s"]),
                       lambda n, cuentas: n >= p["fallos"] and cuentas >= p["cuentas"])
    if marcados:
        cuentas = len({f["cuenta"] for f in marcados})
        return ([f["evidence_id"] for f in marcados],
                f"{len(marcados)} fallos a {cuentas} cuentas desde {ip} en {_minutos(p)} min")


# --- casos y puntaje ---------------------------------------------------------

def _casos(intentos):
    por_origen = defaultdict(list)
    for i in intentos:
        por_origen[(i["host_id"], i["ip_origen"])].append(i)
    for (host_id, ip), lista in por_origen.items():
        caso = [lista[0]]
        for i in lista[1:]:
            if i["ts"] - caso[-1]["ts"] > SEPARACION_CASOS:
                yield host_id, ip, caso
                caso = []
            caso.append(i)
        yield host_id, ip, caso


def evaluar(intentos, ruleset=None):
    """Intentos del correlador -> lista de alertas (solo los casos que activan alguna regla)."""
    ruleset = ruleset or RULESET_BASE
    activas = {r: d for r, d in ruleset["reglas"].items() if d["habilitada"]}
    fallos = sorted((i for i in intentos if i["resultado"] == "fallo" and i["calidad"] != "sin asociación"), key=_orden)
    exitos = sorted((i for i in intentos if i["resultado"] == "éxito"), key=_orden)

    por_exito = {}
    if "R-02" in activas:
        por_exito["R-02"] = _r02(exitos, fallos, activas["R-02"]["parametros"])
    for regla, funcion in (("R-03", _r03), ("R-04", _r04), ("R-05", _r05), ("R-06", _r06)):
        if regla in activas:
            por_exito[regla] = funcion(exitos, activas[regla]["parametros"])

    alertas = []
    for host_id, ip, caso in _casos(sorted(fallos + exitos, key=_orden)):
        halladas = {}
        for regla, hallados in por_exito.items():
            suyos = [hallados[i["attempt_id"]] for i in caso if i["attempt_id"] in hallados]
            if suyos:
                halladas[regla] = ([e for evidencias, _ in suyos for e in evidencias],
                                   "; ".join(dict.fromkeys(texto for _, texto in suyos)))
        fallos_del_caso = [i for i in caso if i["resultado"] == "fallo"]
        for regla, funcion in (("R-01", _r01), ("R-07", _r07)):
            if regla in activas and fallos_del_caso:
                resultado = funcion(fallos_del_caso, ip, activas[regla]["parametros"])
                if resultado:
                    halladas[regla] = resultado
        if halladas:
            alertas.append(_alerta(ruleset, host_id, ip, caso, halladas))
    return sorted(alertas, key=lambda a: (a["ocurrido"], a["alert_id"]))


def _recortar(texto, largo=500):
    return texto if len(texto) <= largo else texto[:largo - 1] + "…"


def _alerta(ruleset, host_id, ip, caso, halladas):
    puntos = {r: ruleset["reglas"][r]["puntos"] for r in halladas}
    conjunto = puntos.get("R-01", 0) + puntos.get("R-02", 0)
    resto = sum(v for r, v in puntos.items() if r not in ("R-01", "R-02"))
    puntaje = min(100, min(TOPE_R01_R02, conjunto) + resto)
    cuentas = sorted({i["cuenta"] or "?" for i in caso})
    quien = cuentas[0] if len(cuentas) == 1 else f"{len(cuentas)} cuentas"
    exitos = [i for i in caso if i["resultado"] == "éxito"]
    reglas = sorted(halladas)
    return {
        # sale del primer intento del caso: no cambia cuando llega mas evidencia
        "alert_id": str(uuid.uuid5(uuid.NAMESPACE_URL,
                                   f"rdp-monitor/alert/{ruleset['version']}/{caso[0]['attempt_id']}")),
        "host_id": host_id,
        "attempt_id": (exitos or caso)[-1]["attempt_id"],
        "caso": f"{quien} desde {ip or 'origen desconocido'}",
        "ocurrido": caso[0]["ts"],
        "score": puntaje,
        "severidad": severidad(puntaje),
        "ruleset": ruleset["version"],
        "etiquetas": list(dict.fromkeys(ETIQUETAS[r] for r in reglas if r in ETIQUETAS)),
        "reglas": [{"rule_id": r, "version": ruleset["reglas"][r].get("version", 1), "puntos": puntos[r],
                    "detalle": _recortar(halladas[r][1]),
                    "evidencias": list(dict.fromkeys(halladas[r][0]))} for r in reglas],
    }
