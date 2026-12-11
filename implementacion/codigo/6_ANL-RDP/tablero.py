"""API del tablero (pasos 6.1 a 6.3) y las paginas en /tablero/.

Acceso: contrasena (Argon2id) y luego codigo TOTP; sin el segundo paso la sesion no sirve para nada.
El rol se comprueba aqui, en la API (RNF-02), y toda operacion queda en audit_log salvo el sondeo
automatico de las pantallas (cabecera X-Sondeo), que solo se audita si se rechaza.
Las horas salen en UTC con zona explicita; el navegador las muestra en hora de Peru.
"""
import csv
import functools
import io
import ipaddress
import logging
import secrets
import unicodedata
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import pdf
import reglas
import seguridad
import trabajador
import usuarios
from db import conectar

log = logging.getLogger("uvicorn.error")
router = APIRouter(prefix="/api/v1")

COOKIE = "rdp_sesion"
DURACION_PARCIAL = timedelta(minutes=5)       # para escribir el codigo TOTP
DURACION_MAXIMA = timedelta(hours=8)
INACTIVIDAD = timedelta(minutes=30)
FALLOS_PARA_BLOQUEAR = 5
BLOQUEO = timedelta(minutes=15)
FALLOS_POR_IP = 20                            # en 15 minutos, sumando todos los usuarios
INTENTOS_MFA = 5

VISTAS = {
    "analista": ["resumen", "conexiones", "sesiones", "alertas", "reportes", "reglas"],
    "administrador": ["resumen", "conexiones", "fuentes"],
    "responsable": ["reglas", "reportes", "auditoria"],
}
ANALISTA, ADMIN, RESPONSABLE = "analista", "administrador", "responsable"
ESTADOS_ALERTA = ("nueva", "en revisión", "confirmada", "descartada")
_ACCIONES_DE_ACCESO = ("POST /api/v1/auth/login", "POST /api/v1/auth/mfa")


# --- utilidades --------------------------------------------------------------

def _iso(dt):
    return dt.astimezone(timezone.utc).isoformat() if dt else None


def _instante(texto, nombre):
    if texto is None:
        return None
    try:
        dt = datetime.fromisoformat(texto)
    except ValueError:
        dt = None
    if dt is None or dt.utcoffset() is None:
        raise HTTPException(400, f"{nombre} debe ser una fecha ISO 8601 con zona, por ejemplo 2026-12-07T22:00:00-05:00")
    return dt


def _rango(desde, hasta, horas=24):
    hasta = _instante(hasta, "hasta") or datetime.now(timezone.utc)
    desde = _instante(desde, "desde") or hasta - timedelta(hours=horas)
    return desde, hasta


def _ip(request):
    texto = request.headers.get("x-real-ip") or (request.client.host if request.client else None)
    try:
        return str(ipaddress.ip_address(texto)) if texto else None
    except ValueError:
        return None


_SONDEABLES = ("/api/v1/resumen", "/api/v1/alerts", "/api/v1/sources/status")   # las pantallas que se refrescan solas


def _sondeo(request):
    return (request.headers.get("x-sondeo") == "1" and request.method == "GET"
            and request.url.path in _SONDEABLES)


@functools.lru_cache(maxsize=4)
def _cifrador_en(ruta):
    return seguridad.Cifrador(ruta)


def _cifrador():
    return _cifrador_en(seguridad.ruta_clave())


def _ruleset(conn):
    return reglas.desde_filas(conn.execute(trabajador._REGLAS_VIGENTES).fetchall())["version"]


def _codigo(numero):
    return f"AL-{numero:03d}"


def _sin_formula(valor):
    """Evita que Excel ejecute como formula un texto que eligio otra persona (por ejemplo, un nombre de cuenta)."""
    texto = "" if valor is None else str(valor)
    return "'" + texto if texto[:1] in ("=", "+", "-", "@", "\t", "\r") else texto


def _cookie(response, token, borrar=False):
    valor = "" if borrar else token
    extra = "; Max-Age=0" if borrar else ""
    response.headers.append("Set-Cookie", f"{COOKIE}={valor}; HttpOnly; Secure; SameSite=Strict; Path=/{extra}")


# --- sesion y roles ----------------------------------------------------------

class Usuario:
    def __init__(self, user_id, usuario, rol, csrf, token_hash):
        self.user_id, self.usuario, self.rol, self.csrf, self.token_hash = user_id, usuario, rol, csrf, token_hash


def _leer_sesion(conn, request):
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    return conn.execute(
        "SELECT s.token_hash, s.etapa, s.csrf, s.intentos_mfa, u.user_id, u.usuario, u.rol, u.totp_cifrado, "
        "u.ultimo_paso_totp, (s.etapa = 'parcial' OR s.ultima > now() - %s) AS vigente "
        "FROM web_session s JOIN app_user u USING (user_id) "
        "WHERE s.token_hash = %s AND s.expira > now() AND u.activo",
        (INACTIVIDAD, seguridad.huella(token))).fetchone()


def requiere(*roles):
    def dependencia(request: Request):
        with conectar() as conn:
            s = _leer_sesion(conn, request)
            if s:
                request.state.actor, request.state.rol = s[5], s[6]
            if not s or s[1] != "completa" or not s[9]:
                raise HTTPException(401, "inicia sesión")
            if request.method != "GET" and not secrets.compare_digest(request.headers.get("x-csrf", ""), s[2]):
                raise HTTPException(403, "falta el token CSRF: recarga la página")
            if s[6] not in roles:
                raise HTTPException(403, "tu rol no tiene acceso a esta función")
            if not _sondeo(request):
                conn.execute("UPDATE web_session SET ultima = now() WHERE token_hash = %s", (s[0],))
        return Usuario(s[4], s[5], s[6], s[2], s[0])
    return dependencia


TODOS = requiere(ANALISTA, ADMIN, RESPONSABLE)


# --- acceso ------------------------------------------------------------------

class Login(BaseModel):
    usuario: str = Field(max_length=64)
    clave: str = Field(max_length=256)


class Mfa(BaseModel):
    codigo: Optional[str] = Field(default=None, max_length=16)


@router.post("/auth/login")
def login(datos: Login, request: Request, response: Response):
    usuario = datos.usuario.strip().lower()
    request.state.actor = usuario[:64] or "anónimo"
    ip = _ip(request)
    error = None
    with conectar() as conn:
        # intentos a la vez con el mismo nombre o la misma IP esperan su turno: cada uno ve los fallos del anterior
        conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("login nombre " + request.state.actor,))
        conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"login ip {ip}",))
        fallos_ip = conn.execute(
            "SELECT count(*) FROM audit_log WHERE accion = %s AND resultado <> 'ok' AND ip = %s "
            "AND ts > now() - %s", (_ACCIONES_DE_ACCESO[0], ip, BLOQUEO)).fetchone()[0] if ip else 0
        # por el nombre escrito, exista o no: asi el bloqueo no revela que cuentas hay
        fallos_nombre = conn.execute(
            "SELECT count(*) FROM audit_log WHERE accion = %s AND actor = %s AND resultado = 'fallo' "
            "AND ts > now() - %s AND ts > coalesce((SELECT max(ts) FROM audit_log WHERE accion = %s "
            "AND actor = %s AND resultado = 'ok' AND ts > now() - %s), '-infinity')",
            (_ACCIONES_DE_ACCESO[0], request.state.actor, BLOQUEO, _ACCIONES_DE_ACCESO[0],
             request.state.actor, BLOQUEO)).fetchone()[0]
        u = conn.execute("SELECT user_id, hash_clave, activo FROM app_user WHERE usuario = %s", (usuario,)).fetchone()
        if fallos_ip >= FALLOS_POR_IP or fallos_nombre >= FALLOS_PARA_BLOQUEAR:
            error = (429, "demasiados intentos: espera 15 minutos")
        elif not seguridad.verificar_clave(u[1] if u and u[2] else None, datos.clave):
            error = (401, "usuario o contraseña incorrectos")
        else:
            conn.execute("DELETE FROM web_session WHERE expira < now()")
            token, huella = seguridad.nuevo_token()
            conn.execute("INSERT INTO web_session (token_hash, user_id, etapa, csrf, ip, expira) "
                         "VALUES (%s, %s, 'parcial', %s, %s, now() + %s)",
                         (huella, u[0], secrets.token_urlsafe(24), ip, DURACION_PARCIAL))
        if error:
            # se anota aqui, antes de soltar los candados; el middleware no lo repite
            accion = _ACCIONES_DE_ACCESO[0]
            usuarios.auditar(conn, request.state.actor, accion, _resultado(accion, error[0]), detalle=f"HTTP {error[0]}", ip=ip)
            request.state.auditado = True
    if error:     # fuera del with: el fallo ya quedo guardado
        raise HTTPException(*error)
    _cookie(response, token)
    return {"paso": "mfa"}


@router.post("/auth/mfa")
def mfa(datos: Mfa, request: Request, response: Response):
    error = None
    with conectar() as conn:
        s = _leer_sesion(conn, request)
        if not s or s[1] != "parcial":
            error = "inicia sesión de nuevo"
        else:
            request.state.actor, request.state.rol = s[5], s[6]
            if s[3] >= INTENTOS_MFA or s[7] is None:
                conn.execute("DELETE FROM web_session WHERE token_hash = %s", (s[0],))
                error = "demasiados códigos incorrectos: inicia sesión de nuevo"
            elif not datos.codigo:
                error = "falta el código de la aplicación del teléfono"
            else:
                semilla = _cifrador().descifrar(s[7])
                paso = seguridad.verificar_totp(semilla, datos.codigo, s[8])
                if paso is not None:
                    # el WHERE impide que dos pedidos a la vez usen el mismo codigo
                    paso = conn.execute("UPDATE app_user SET ultimo_paso_totp = %s WHERE user_id = %s "
                                        "AND ultimo_paso_totp < %s RETURNING ultimo_paso_totp",
                                        (paso, s[4], paso)).fetchone()
                if paso is None:
                    usado = seguridad.verificar_totp(semilla, datos.codigo, -1) is not None
                    error = "ese código ya se usó: espera el siguiente" if usado else "código incorrecto"
            if error and s[3] < INTENTOS_MFA:
                conn.execute("UPDATE web_session SET intentos_mfa = intentos_mfa + 1 WHERE token_hash = %s", (s[0],))
            if not error:
                conn.execute("DELETE FROM web_session WHERE token_hash = %s", (s[0],))
                token, huella = seguridad.nuevo_token()
                csrf = secrets.token_urlsafe(24)
                conn.execute("INSERT INTO web_session (token_hash, user_id, etapa, csrf, ip, expira) "
                             "VALUES (%s, %s, 'completa', %s, %s, now() + %s)",
                             (huella, s[4], csrf, _ip(request), DURACION_MAXIMA))
    if error:
        raise HTTPException(401, error)
    _cookie(response, token)
    return {"usuario": s[5], "rol": s[6], "csrf": csrf, "vistas": VISTAS[s[6]]}


@router.get("/auth/yo")
def yo(u: Usuario = Depends(TODOS)):
    return {"usuario": u.usuario, "rol": u.rol, "csrf": u.csrf, "vistas": VISTAS[u.rol]}


@router.post("/auth/salir")
def salir(response: Response, u: Usuario = Depends(TODOS)):
    with conectar() as conn:
        conn.execute("DELETE FROM web_session WHERE token_hash = %s", (u.token_hash,))
    _cookie(response, None, borrar=True)
    return {"ok": True}


# --- resumen, conexiones y sesiones ------------------------------------------

def _estado_fuentes(conn):
    equipos = []
    for host_id, alias, habilitado in conn.execute("SELECT host_id, alias, habilitado FROM host ORDER BY alias"):
        equipos.append({"host_id": host_id, "equipo": alias, "habilitado": habilitado, "componentes": [],
                        "ultimo_evento": None, "ultima_recepcion": None, "desfase_reloj_s": None})
    por_id = {e["host_id"]: e for e in equipos}
    for host_id, componente, latido in conn.execute(
            "SELECT host_id, componente, ultimo_latido FROM source_status ORDER BY componente"):
        por_id[host_id]["componentes"].append({"componente": componente, "ultimo_latido": _iso(latido)})
    for host_id, evento, recepcion in conn.execute(
            "SELECT host_id, max(ts_origen), max(ts_recibido) FROM evidence GROUP BY host_id"):
        por_id[host_id].update(ultimo_evento=_iso(evento), ultima_recepcion=_iso(recepcion))
    cola = dict(conn.execute("SELECT estado, count(*) FROM work_queue GROUP BY estado").fetchall())
    for e in equipos:
        del e["host_id"]
    return {"equipos": equipos, "cola": {k: cola.get(k, 0) for k in ("pendiente", "error", "listo")}}


@router.get("/resumen")
def resumen(desde: Optional[str] = None, hasta: Optional[str] = None, u: Usuario = Depends(requiere(ANALISTA, ADMIN))):
    inicio, fin = _rango(desde, hasta)
    with conectar() as conn:
        nombre = _ruleset(conn)
        cuenta = dict(conn.execute("SELECT resultado, count(*) FROM attempt WHERE ts >= %s AND ts < %s "
                                   "GROUP BY resultado", (inicio, fin)).fetchall())
        ips, sin_asociacion = conn.execute(
            "SELECT count(DISTINCT ip_origen), count(*) FILTER (WHERE calidad = 'sin asociación') "
            "FROM attempt WHERE ts >= %s AND ts < %s", (inicio, fin)).fetchone()
        activas = conn.execute("SELECT count(DISTINCT cuenta) FROM session WHERE estado = 'activa'").fetchone()[0]
        por_hora = [{"hora": _iso(h), "intentos": n} for h, n in conn.execute(
            "SELECT date_trunc('hour', ts), count(*) FROM attempt WHERE ts >= %s AND ts < %s GROUP BY 1 ORDER BY 1",
            (inicio, fin))]
        abiertas = conn.execute("SELECT numero, caso, score, severidad, etiquetas, estado, ocurrido FROM alert "
                                "WHERE ruleset = %s AND estado IN ('nueva', 'en revisión') "
                                "ORDER BY score DESC, ocurrido DESC", (nombre,)).fetchall()
        fuentes = _estado_fuentes(conn)
    return {
        "desde": _iso(inicio), "hasta": _iso(fin), "ruleset": nombre,
        "intentos": sum(cuenta.values()), "exitosos": cuenta.get("éxito", 0), "fallidos": cuenta.get("fallo", 0),
        "indeterminados": cuenta.get("indeterminado", 0), "cuentas_activas": activas, "ips_unicas": ips,
        "sin_asociacion": sin_asociacion, "alertas_abiertas": len(abiertas), "por_hora": por_hora,
        # el administrador de TI ve el recuento, no el detalle de las alertas
        "alertas": [] if u.rol != ANALISTA else [
            {"numero": n, "codigo": _codigo(n), "caso": c, "score": s, "severidad": sev, "etiquetas": et,
             "estado": est, "ocurrido": _iso(o)} for n, c, s, sev, et, est, o in abiertas[:5]],
        "fuentes": fuentes,
    }


def _filtros_intentos(u, desde, hasta, origen, cuenta, equipo, resultado, calidad):
    inicio, fin = _rango(desde, hasta, horas=24 * 7)
    condiciones, valores = ["a.ts >= %s", "a.ts < %s"], [inicio, fin]
    if cuenta:
        if u.rol == ADMIN:
            raise HTTPException(400, "el filtro por cuenta no está disponible para tu rol")
        condiciones.append("a.cuenta = %s")
        valores.append(cuenta.strip().lower())
    for columna, valor in (("host(a.ip_origen)", origen), ("h.alias", equipo), ("a.resultado", resultado),
                           ("a.calidad", calidad)):
        if valor:
            condiciones.append(f"{columna} = %s")
            valores.append(valor.strip())
    return " AND ".join(condiciones), valores


_INTENTOS = ("FROM attempt a JOIN host h USING (host_id) "
             "LEFT JOIN LATERAL (SELECT l.session_uuid FROM evidence_link l WHERE l.attempt_id = a.attempt_id "
             "AND l.session_uuid IS NOT NULL LIMIT 1) s ON true WHERE ")


def _pagina(pagina, por_pagina):
    if not 1 <= por_pagina <= 200 or pagina < 1:
        raise HTTPException(400, "pagina desde 1 y por_pagina de 1 a 200")
    return por_pagina, (pagina - 1) * por_pagina


def _intento(u, fila):
    attempt_id, ts, equipo, cuenta, ip, resultado, calidad, motivo, session_uuid = fila
    if u.rol == ADMIN and cuenta:
        cuenta = _cifrador().seudonimo(cuenta)
    return {"attempt_id": str(attempt_id), "ts": _iso(ts), "equipo": equipo, "cuenta": cuenta, "ip_origen": ip,
            "resultado": resultado, "calidad": calidad, "motivo": motivo,
            "session_uuid": str(session_uuid) if session_uuid else None}


@router.get("/connections")
def conexiones(desde: Optional[str] = None, hasta: Optional[str] = None, origen: Optional[str] = None,
               cuenta: Optional[str] = None, equipo: Optional[str] = None, resultado: Optional[str] = None,
               calidad: Optional[str] = None, pagina: int = 1, por_pagina: int = 50,
               u: Usuario = Depends(requiere(ANALISTA, ADMIN))):
    donde, valores = _filtros_intentos(u, desde, hasta, origen, cuenta, equipo, resultado, calidad)
    limite, salto = _pagina(pagina, por_pagina)
    with conectar() as conn:
        total = conn.execute(f"SELECT count(*) {_INTENTOS} {donde}", valores).fetchone()[0]
        filas = conn.execute(
            f"SELECT a.attempt_id, a.ts, h.alias, a.cuenta, host(a.ip_origen), a.resultado, a.calidad, a.motivo, "
            f"s.session_uuid {_INTENTOS} {donde} ORDER BY a.ts DESC, a.attempt_id LIMIT %s OFFSET %s",
            valores + [limite, salto]).fetchall()
    return {"total": total, "pagina": pagina, "por_pagina": por_pagina, "filas": [_intento(u, f) for f in filas]}


@router.get("/sessions")
def sesiones(desde: Optional[str] = None, hasta: Optional[str] = None, cuenta: Optional[str] = None,
             estado: Optional[str] = None, pagina: int = 1, por_pagina: int = 50,
             u: Usuario = Depends(requiere(ANALISTA))):
    inicio, fin = _rango(desde, hasta, horas=24 * 7)
    condiciones, valores = ["s.inicio >= %s", "s.inicio < %s"], [inicio, fin]
    if cuenta:
        condiciones.append("s.cuenta = %s")
        valores.append(cuenta.strip().lower())
    if estado:
        condiciones.append("s.estado = %s")
        valores.append(estado)
    donde = " AND ".join(condiciones)
    limite, salto = _pagina(pagina, por_pagina)
    with conectar() as conn:
        total = conn.execute(f"SELECT count(*) FROM session s WHERE {donde}", valores).fetchone()[0]
        filas = conn.execute(
            "SELECT s.session_uuid, h.alias, s.cuenta, host(s.ip_origen), s.session_id, s.estado, s.inicio, s.fin, "
            f"s.fin_estimado, s.duracion_activa_s, jsonb_array_length(s.intervalos) FROM session s "
            f"JOIN host h USING (host_id) WHERE {donde} ORDER BY s.inicio DESC LIMIT %s OFFSET %s",
            valores + [limite, salto]).fetchall()
    return {"total": total, "pagina": pagina, "por_pagina": por_pagina, "filas": [
        {"session_uuid": str(x[0]), "equipo": x[1], "cuenta": x[2], "ip_origen": x[3], "session_id": x[4],
         "estado": x[5], "inicio": _iso(x[6]), "fin": _iso(x[7]), "fin_estimado": x[8], "duracion_activa_s": x[9],
         "tramos": x[10]} for x in filas]}


def _evento(payload, kind):
    if kind == "flow":
        return "flujo", f"{payload.get('src_ip')}:{payload.get('src_port')} → {payload.get('dst_ip')}:{payload.get('dst_port')}"
    partes = [payload.get(c) for c in ("TargetUserName", "AccountName", "User", "IpAddress", "Address",
                                       "NewProcessName", "SessionID") if payload.get(c) not in (None, "", "-")]
    return str(payload.get("event_id")), " · ".join(str(p) for p in partes)


@router.get("/sessions/{session_uuid}/timeline")
def cronologia(session_uuid: str, u: Usuario = Depends(requiere(ANALISTA))):
    try:
        session_uuid = str(uuid.UUID(session_uuid))
    except ValueError:
        raise HTTPException(404, "no existe esa sesión")
    with conectar() as conn:
        s = conn.execute(
            "SELECT s.session_uuid, h.alias, s.cuenta, host(s.ip_origen), s.session_id, s.boot_id, s.estado, s.inicio, "
            "s.fin, s.fin_estimado, s.causa_fin, s.intervalos, s.duracion_activa_s FROM session s "
            "JOIN host h USING (host_id) WHERE s.session_uuid = %s", (session_uuid,)).fetchone()
        if not s:
            raise HTTPException(404, "no existe esa sesión")
        intento = conn.execute(
            "SELECT a.attempt_id, a.resultado, a.calidad, a.motivo, a.ts, f.inicio, host(f.ip_origen), f.puerto_origen "
            "FROM evidence_link l JOIN attempt a USING (attempt_id) LEFT JOIN flow f ON f.flow_id = a.flow_id "
            "WHERE l.session_uuid = %s AND l.attempt_id IS NOT NULL ORDER BY a.ts LIMIT 1", (session_uuid,)).fetchone()
        eventos = conn.execute(
            "SELECT DISTINCT ON (e.evidence_id) e.evidence_id, e.ts_origen, e.kind, e.payload, l.metodo, l.confianza "
            "FROM evidence_link l JOIN evidence e USING (evidence_id) "
            "WHERE l.session_uuid = %s OR (l.attempt_id = %s AND l.session_uuid IS NULL) "
            "ORDER BY e.evidence_id, l.link_id",
            (session_uuid, intento[0] if intento else None)).fetchall()
    lista = []
    for evidence_id, ts, kind, payload, metodo, confianza in eventos:
        evento, detalle = _evento(payload, kind)
        lista.append({"evidence_id": str(evidence_id), "ts": _iso(ts), "evento": evento, "canal": payload.get("canal"),
                      "record_id": payload.get("record_id"), "metodo": metodo, "confianza": confianza,
                      "detalle": detalle, "_ejecutable": payload.get("NewProcessName") if evento == "4688" else None})
    lista.sort(key=lambda e: (e["ts"], e["record_id"] or 0))
    procesos = [{"ts": e["ts"], "ejecutable": e["_ejecutable"]} for e in lista
                if e["_ejecutable"] and e["metodo"].startswith("proceso por")]
    vigilados = [{"ts": e["ts"], "ejecutable": e["_ejecutable"]} for e in lista
                 if e["_ejecutable"] and e["metodo"].startswith("proceso vigilado")]
    for e in lista:
        del e["_ejecutable"]
    return {
        "sesion": {"session_uuid": str(s[0]), "equipo": s[1], "cuenta": s[2], "ip_origen": s[3], "session_id": s[4],
                   "boot_id": s[5], "estado": s[6], "inicio": _iso(s[7]), "fin": _iso(s[8]), "fin_estimado": s[9],
                   "causa_fin": s[10], "intervalos": s[11], "duracion_activa_s": s[12]},
        "intento": None if not intento else {
            "attempt_id": str(intento[0]), "resultado": intento[1], "calidad": intento[2], "motivo": intento[3],
            "ts": _iso(intento[4]), "flujo_inicio": _iso(intento[5]), "flujo_origen": intento[6],
            "flujo_puerto": intento[7]},
        "eventos": lista, "procesos": procesos, "vigilados": vigilados,
    }


# --- alertas -----------------------------------------------------------------

_ALERTA = ("SELECT a.numero, a.caso, a.score, a.severidad, a.etiquetas, a.estado, a.ocurrido, h.alias, a.ruleset "
           "FROM alert a JOIN host h USING (host_id) ")


def _alerta(f):
    return {"numero": f[0], "codigo": _codigo(f[0]), "caso": f[1], "score": f[2], "severidad": f[3],
            "etiquetas": f[4], "estado": f[5], "ocurrido": _iso(f[6]), "equipo": f[7], "ruleset": f[8]}


@router.get("/alerts")
def alertas(severidad: Optional[str] = None, estado: Optional[str] = None, u: Usuario = Depends(requiere(ANALISTA))):
    with conectar() as conn:
        nombre = _ruleset(conn)
        condiciones, valores = ["a.ruleset = %s"], [nombre]
        for columna, valor in (("a.severidad", severidad), ("a.estado", estado)):
            if valor:
                condiciones.append(f"{columna} = %s")
                valores.append(valor)
        filas = conn.execute(_ALERTA + "WHERE " + " AND ".join(condiciones) + " ORDER BY a.ocurrido DESC LIMIT 500",
                             valores).fetchall()
    return {"ruleset": nombre, "filas": [_alerta(f) for f in filas]}


@router.get("/alerts/{numero}")
def alerta(numero: int, u: Usuario = Depends(requiere(ANALISTA))):
    with conectar() as conn:
        f = conn.execute(_ALERTA + "WHERE a.numero = %s", (numero,)).fetchone()
        if not f:
            raise HTTPException(404, "no existe esa alerta")
        extra = conn.execute(
            "SELECT i.cuenta, host(i.ip_origen), a.revisado_por, a.revisado_en, a.nota, "
            "(SELECT l.session_uuid FROM evidence_link l WHERE l.attempt_id = a.attempt_id "
            " AND l.session_uuid IS NOT NULL LIMIT 1) "
            "FROM alert a LEFT JOIN attempt i USING (attempt_id) WHERE a.numero = %s", (numero,)).fetchone()
        reglas_ = conn.execute(
            "SELECT r.rule_id, r.version, r.puntos, r.detalle, x.evidence_id, e.ts_origen, e.kind, e.payload "
            "FROM alert a JOIN alert_rule r USING (alert_id) CROSS JOIN LATERAL unnest(r.evidencias) x(evidence_id) "
            "JOIN evidence e ON e.evidence_id = x.evidence_id WHERE a.numero = %s ORDER BY r.rule_id, e.ts_origen",
            (numero,)).fetchall()
    por_regla = {}
    for rule_id, version, puntos, detalle, evidence_id, ts, kind, payload in reglas_:
        r = por_regla.setdefault(rule_id, {"rule_id": rule_id, "version": version, "puntos": puntos,
                                           "detalle": detalle, "evidencias": []})
        evento, resumen_ = _evento(payload, kind)
        r["evidencias"].append({"evidence_id": str(evidence_id), "ts": _iso(ts), "evento": evento,
                                "record_id": payload.get("record_id"), "detalle": resumen_})
    return {**_alerta(f), "cuenta": extra[0], "ip_origen": extra[1], "revisado_por": extra[2],
            "revisado_en": _iso(extra[3]), "nota": extra[4], "session_uuid": str(extra[5]) if extra[5] else None,
            "reglas": list(por_regla.values())}


class Revision(BaseModel):
    estado: Literal["nueva", "en revisión", "confirmada", "descartada"]
    nota: Optional[str] = Field(default=None, max_length=500)


@router.post("/alerts/{numero}/estado")
def revisar(numero: int, datos: Revision, request: Request, u: Usuario = Depends(requiere(ANALISTA))):
    with conectar() as conn:
        fila = conn.execute("UPDATE alert SET estado = %s, nota = %s, revisado_por = %s, revisado_en = now() "
                            "WHERE numero = %s RETURNING numero", (datos.estado, datos.nota, u.usuario, numero)).fetchone()
    if not fila:
        raise HTTPException(404, "no existe esa alerta")
    request.state.detalle = f"{_codigo(numero)} → {datos.estado}"
    return {"numero": numero, "estado": datos.estado}


# --- fuentes, exportacion, reglas y auditoria --------------------------------

@router.get("/sources/status")
def fuentes(u: Usuario = Depends(requiere(ANALISTA, ADMIN))):
    with conectar() as conn:
        return _estado_fuentes(conn)


_PERU = timezone(timedelta(hours=-5))        # Perú no cambia de hora en verano


def _exportar(u, tipo, desde, hasta, origen, cuenta, equipo, resultado, calidad):
    """Las filas que salen en el CSV y en el PDF: misma consulta, mismos filtros, mismos permisos."""
    with conectar() as conn:
        if tipo == "conexiones":
            donde, valores = _filtros_intentos(u, desde, hasta, origen, cuenta, equipo, resultado, calidad)
            return conn.execute(
                f"SELECT a.ts, h.alias, a.cuenta, host(a.ip_origen), a.resultado, a.calidad, a.motivo, a.attempt_id, "
                f"s.session_uuid {_INTENTOS} {donde} ORDER BY a.ts LIMIT 100000", valores).fetchall()
        inicio, fin = _rango(desde, hasta, horas=24 * 30)
        return conn.execute(
            "SELECT a.numero, a.ocurrido, h.alias, a.caso, a.score, a.severidad, a.etiquetas, a.estado, a.ruleset, "
            "(SELECT string_agg(r.rule_id || ':' || r.puntos, ' ' ORDER BY r.rule_id) FROM alert_rule r "
            " WHERE r.alert_id = a.alert_id) FROM alert a JOIN host h USING (host_id) "
            "WHERE a.ruleset = %s AND a.ocurrido >= %s AND a.ocurrido < %s ORDER BY a.ocurrido",
            (_ruleset(conn), inicio, fin)).fetchall()


@router.get("/export/csv")
def exportar(request: Request, tipo: Literal["conexiones", "alertas"] = "conexiones", desde: Optional[str] = None,
             hasta: Optional[str] = None, origen: Optional[str] = None, cuenta: Optional[str] = None,
             equipo: Optional[str] = None, resultado: Optional[str] = None, calidad: Optional[str] = None,
             u: Usuario = Depends(requiere(ANALISTA, RESPONSABLE))):
    filas = _exportar(u, tipo, desde, hasta, origen, cuenta, equipo, resultado, calidad)
    salida = io.StringIO()
    w = csv.writer(salida, lineterminator="\r\n")
    if tipo == "conexiones":
        w.writerow(["ts_utc", "equipo", "cuenta", "ip_origen", "resultado", "calidad", "motivo", "attempt_id",
                    "session_uuid"])
        for f in filas:
            w.writerow([_iso(f[0])] + [_sin_formula(x) for x in f[1:]])
    else:
        w.writerow(["codigo", "ocurrido_utc", "equipo", "caso", "puntaje", "severidad", "etiquetas", "estado",
                    "ruleset", "reglas"])
        for f in filas:
            w.writerow([_codigo(f[0]), _iso(f[1]), _sin_formula(f[2]), _sin_formula(f[3]), f[4], f[5],
                        _sin_formula(", ".join(f[6])), f[7], f[8], f[9]])
    request.state.detalle = f"{tipo}: {len(filas)} filas"
    nombre = f"monitor_rdp_{tipo}_{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.csv"
    # con BOM para que Excel lea bien las tildes
    return Response(content="\ufeff" + salida.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{nombre}"'})


@router.get("/export/pdf")
def exportar_pdf(request: Request, tipo: Literal["conexiones", "alertas"] = "conexiones", desde: Optional[str] = None,
                 hasta: Optional[str] = None, origen: Optional[str] = None, cuenta: Optional[str] = None,
                 equipo: Optional[str] = None, resultado: Optional[str] = None, calidad: Optional[str] = None,
                 u: Usuario = Depends(requiere(ANALISTA, RESPONSABLE))):
    """El mismo reporte que el CSV, para leer o imprimir: horas de Perú y sin columnas internas (UUID)."""
    filas = _exportar(u, tipo, desde, hasta, origen, cuenta, equipo, resultado, calidad)
    hora = lambda dt: dt.astimezone(_PERU).strftime("%d/%m/%Y %H:%M:%S") if dt else ""
    may = lambda t: t[:1].upper() + t[1:] if t else ""        # en la base van en minúscula
    tono_sev = lambda s: unicodedata.normalize("NFD", s or "").encode("ascii", "ignore").decode().lower()
    if tipo == "conexiones":
        titulo = "Reporte de conexiones"
        encabezado = ["Hora (Perú)", "Equipo", "Cuenta", "IP de origen", "Resultado", "Confianza", "Motivo", "Intento"]
        anchos = [88, 62, 80, 76, 56, 70, 288, 50]
        tono_res = {"éxito": "ok", "fallo": "mal"}
        cuerpo = [[hora(f[0]), f[1], f[2], f[3], (may(f[4]), tono_res.get(f[4])), may(f[5]), may(f[6]), str(f[7])[:8]]  # 8 caracteres bastan para hallarlo en el CSV
                  for f in filas]
        cifras = [("Intentos", len(filas), None), ("Éxitos", sum(f[4] == "éxito" for f in filas), "ok"),
                  ("Fallos", sum(f[4] == "fallo" for f in filas), "mal"), ("Cuentas distintas", len({f[2] for f in filas}), None),
                  ("IP de origen distintas", len({f[3] for f in filas}), None)]
    else:
        titulo = "Reporte de alertas"
        encabezado = ["Código", "Ocurrida (Perú)", "Equipo", "Caso", "Puntaje", "Prioridad", "Patrón", "Estado", "Reglas"]
        anchos = [48, 88, 62, 110, 44, 58, 146, 64, 150]
        cuerpo = [[_codigo(f[0]), hora(f[1]), f[2], f[3], str(f[4]), (f[5], tono_sev(f[5])), may(", ".join(f[6])),
                   may(f[7]), f[9]] for f in filas]
        cuenta_sev = lambda s: sum(tono_sev(f[5]) == s for f in filas)
        cifras = [("Alertas", len(filas), None), ("Críticas", cuenta_sev("critica"), "critica"),
                  ("Altas", cuenta_sev("alta"), "alta"), ("Medias", cuenta_sev("media"), "media"),
                  ("Bajas", cuenta_sev("baja"), "baja")]
    filtros = ", ".join(f"{k}: {v}" for k, v in (("desde", desde), ("hasta", hasta), ("origen", origen),
                        ("cuenta", cuenta), ("equipo", equipo), ("resultado", resultado), ("confianza", calidad)) if v)
    roles = {ANALISTA: "Analista de seguridad", ADMIN: "Administrador de TI", RESPONSABLE: "Responsable del sistema"}
    meta = [f"Generado el {datetime.now(_PERU):%d/%m/%Y a las %H:%M:%S} (hora de Perú) por {u.usuario}, "
            f"{roles.get(u.rol, u.rol)}.",
            f"Filtros: {filtros or 'ninguno (por defecto, últimos 7 días de conexiones o 30 de alertas)'}. "
            f"{len(filas)} filas."]
    request.state.detalle = f"{tipo}: {len(filas)} filas (PDF)"
    nombre = f"monitor_rdp_{tipo}_{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.pdf"
    return Response(content=pdf.reporte(titulo, meta, encabezado, cuerpo, anchos, cifras), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{nombre}"'})


@router.get("/rules")
def ver_reglas(u: Usuario = Depends(requiere(ANALISTA, RESPONSABLE))):
    with conectar() as conn:
        vigentes = dict(conn.execute("SELECT rule_id, version FROM rule_vigente").fetchall())
        versiones = conn.execute("SELECT rule_id, version, puntos, habilitada, parametros, descripcion, nota, creado "
                                 "FROM rule ORDER BY rule_id, version").fetchall()
        nombre = _ruleset(conn)
    salida = {}
    for rule_id, version, puntos, habilitada, parametros, descripcion, nota, creado in versiones:
        r = salida.setdefault(rule_id, {"rule_id": rule_id, "version_vigente": vigentes.get(rule_id), "versiones": []})
        v = {"version": version, "puntos": puntos, "habilitada": habilitada, "parametros": parametros,
             "descripcion": descripcion, "nota": nota, "creado": _iso(creado)}
        r["versiones"].append(v)
        if version == vigentes.get(rule_id):
            r.update(puntos=puntos, habilitada=habilitada, parametros=parametros, descripcion=descripcion)
    return {"ruleset": nombre, "reglas": list(salida.values())}


class VersionNueva(BaseModel):
    puntos: int = Field(ge=0, le=100)
    habilitada: bool
    parametros: dict
    nota: Optional[str] = Field(default=None, max_length=500)


class Reversion(BaseModel):
    version: int = Field(ge=1)


@router.post("/rules/{rule_id}/versions")
def nueva_version(rule_id: str, datos: VersionNueva, request: Request, u: Usuario = Depends(requiere(RESPONSABLE))):
    if rule_id not in reglas.RULESET_BASE["reglas"]:
        raise HTTPException(404, "no existe esa regla")
    problema = reglas.validar_parametros(rule_id, datos.parametros)
    if problema:
        raise HTTPException(400, problema)
    from psycopg.types.json import Jsonb
    with conectar() as conn:
        vigente = conn.execute("SELECT r.parametros, r.descripcion FROM rule_vigente v JOIN rule r "
                               "USING (rule_id, version) WHERE v.rule_id = %s FOR UPDATE OF v", (rule_id,)).fetchone()
        if not vigente:
            raise HTTPException(404, "esa regla no tiene versión vigente")
        version = conn.execute("SELECT max(version) + 1 FROM rule WHERE rule_id = %s", (rule_id,)).fetchone()[0]
        conn.execute("INSERT INTO rule (rule_id, version, puntos, habilitada, parametros, descripcion, nota) "
                     "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                     (rule_id, version, datos.puntos, datos.habilitada, Jsonb({**vigente[0], **datos.parametros}),
                      vigente[1], datos.nota))
        conn.execute("UPDATE rule_vigente SET version = %s WHERE rule_id = %s", (version, rule_id))
    request.state.detalle = f"{rule_id} v{version}: {datos.puntos} puntos, habilitada={datos.habilitada}"
    return {"rule_id": rule_id, "version": version}


@router.post("/rules/{rule_id}/rollback")
def revertir(rule_id: str, datos: Reversion, request: Request, u: Usuario = Depends(requiere(RESPONSABLE))):
    with conectar() as conn:
        if not conn.execute("SELECT 1 FROM rule WHERE rule_id = %s AND version = %s", (rule_id, datos.version)).fetchone():
            raise HTTPException(404, "no existe esa versión")
        anterior = conn.execute("UPDATE rule_vigente v SET version = %s FROM rule_vigente a "
                                "WHERE v.rule_id = %s AND a.rule_id = v.rule_id RETURNING a.version",
                                (datos.version, rule_id)).fetchone()
    request.state.detalle = f"{rule_id}: v{anterior[0] if anterior else '?'} → v{datos.version}"
    return {"rule_id": rule_id, "version": datos.version}


@router.get("/audit")
def auditoria(desde: Optional[str] = None, hasta: Optional[str] = None, actor: Optional[str] = None,
              accion: Optional[str] = None, resultado: Optional[str] = None, pagina: int = 1, por_pagina: int = 100,
              u: Usuario = Depends(requiere(RESPONSABLE))):
    inicio, fin = _rango(desde, hasta, horas=24 * 30)
    condiciones, valores = ["ts >= %s", "ts < %s"], [inicio, fin]
    for columna, valor in (("actor", actor), ("resultado", resultado)):
        if valor:
            condiciones.append(f"{columna} = %s")
            valores.append(valor)
    if accion:
        condiciones.append("accion ILIKE %s")
        valores.append(f"%{accion}%")
    donde = " AND ".join(condiciones)
    limite, salto = _pagina(pagina, por_pagina)
    with conectar() as conn:
        total = conn.execute(f"SELECT count(*) FROM audit_log WHERE {donde}", valores).fetchone()[0]
        filas = conn.execute(f"SELECT ts, actor, rol, accion, entidad, resultado, detalle, host(ip) FROM audit_log "
                             f"WHERE {donde} ORDER BY audit_id DESC LIMIT %s OFFSET %s",
                             valores + [limite, salto]).fetchall()
    return {"total": total, "pagina": pagina, "por_pagina": por_pagina, "filas": [
        {"ts": _iso(f[0]), "actor": f[1], "rol": f[2], "accion": f[3], "entidad": f[4], "resultado": f[5],
         "detalle": f[6], "ip": f[7]} for f in filas]}


# --- instalacion en la aplicacion --------------------------------------------

_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


def _resultado(accion, estado):
    if estado < 400:
        return "ok"
    if accion in _ACCIONES_DE_ACCESO and estado == 401:
        return "fallo"                    # contrasena o codigo incorrectos
    return "denegado" if estado in (401, 403, 429) else "fallo"


def _guardar_auditoria(request, accion, estado):
    entidad = ", ".join(f"{k}={v}" for k, v in request.path_params.items()) or None
    try:
        with conectar() as conn:
            usuarios.auditar(conn, getattr(request.state, "actor", None) or "anónimo", accion,
                             _resultado(accion, estado), rol=getattr(request.state, "rol", None), entidad=entidad,
                             detalle=getattr(request.state, "detalle", None) or (f"HTTP {estado}" if estado >= 400 else None),
                             ip=_ip(request))
    except Exception:
        log.exception("tablero: no se pudo escribir la auditoria de %s", accion)


def instalar(app):
    app.include_router(router)
    carpeta = Path(__file__).resolve().parent / "tablero"
    app.mount("/tablero", StaticFiles(directory=carpeta, html=True), name="tablero")

    @app.get("/", include_in_schema=False)
    def raiz():
        return RedirectResponse("/tablero/", status_code=302)

    @app.middleware("http")
    async def seguridad_y_auditoria(request: Request, call_next):
        api = request.url.path.startswith("/api/v1/")
        if api and request.method == "POST" and \
                request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            respuesta = JSONResponse({"detail": "el cuerpo debe ser JSON"}, status_code=415)
        else:
            respuesta = await call_next(request)
        if api:
            ruta = request.scope.get("route")
            accion = f"{request.method} {ruta.path if ruta else request.url.path}"
            if not (_sondeo(request) and respuesta.status_code < 400) and not getattr(request.state, "auditado", False):
                await run_in_threadpool(_guardar_auditoria, request, accion, respuesta.status_code)
            respuesta.headers["Cache-Control"] = "no-store"
        else:
            respuesta.headers["Content-Security-Policy"] = _CSP
            respuesta.headers["Cache-Control"] = "no-cache"    # pregunta siempre (304 si no cambio): ve el app.js nuevo
        respuesta.headers["X-Frame-Options"] = "DENY"
        respuesta.headers["X-Content-Type-Options"] = "nosniff"
        respuesta.headers["Referrer-Policy"] = "no-referrer"
        return respuesta
