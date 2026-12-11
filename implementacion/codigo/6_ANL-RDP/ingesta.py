"""Modulo de ingesta (monolito modular de ANL-RDP).

Valida cada registro del lote, lo guarda una sola vez (idempotente por evidence_id y por la clave de fuente)
y lo pone en la cola de trabajo. Los registros que no pasan la validacion se guardan aparte, con el motivo.
Solo escribe en: evidence, work_queue, evidence_rejected y source_status.
"""
import ipaddress
import json
import math
from datetime import datetime, timedelta, timezone
from uuid import UUID

from psycopg.types.json import Jsonb

MAX_PAYLOAD_BYTES = 8192
MAX_TEXTO = 512
MAX_CRUDO = 4000
TOLERANCIA_FUTURO = timedelta(minutes=10)
DESDE = datetime(2020, 1, 1, tzinfo=timezone.utc)

# Campos permitidos en el payload de un evento de Windows (anexo B de la Unidad II).
# Nunca se conserva CommandLine del evento 4688.
CAMPOS_EVENTO = {
    "event_id", "canal", "record_id", "proveedor",
    "TargetLogonId", "SubjectLogonId", "LogonId", "LogonType", "IpAddress", "IpPort",
    "TargetUserName", "TargetUserSid", "SubjectUserSid", "Alias", "Status", "SubStatus",
    "PrivilegeList", "NewProcessName", "NewProcessId",
    "SessionID", "User", "Domain", "Address",
    "AccountName", "AccountDomain", "LogonID", "SessionName", "ClientName", "ClientAddress",
}
CAMPOS_FLUJO = {"proto", "src_ip", "src_port", "dst_ip", "dst_port", "first_ts", "last_ts", "bytes", "packets"}
COMPONENTE_DE = {"windows_event": "colector", "flow": "sensor"}


class RegistroInvalido(ValueError):
    """El registro no cumple las reglas; el mensaje es el motivo que se guarda."""


def _entero(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _a_utc(valor, nombre):
    if not isinstance(valor, str):
        raise RegistroInvalido(f"{nombre} debe ser texto ISO 8601 en UTC")
    try:
        t = datetime.fromisoformat(valor)
    except ValueError:
        raise RegistroInvalido(f"{nombre} no es una fecha ISO 8601 valida")
    if t.tzinfo is None or t.utcoffset() != timedelta(0):
        raise RegistroInvalido(f"{nombre} debe venir en UTC (termina en Z o +00:00)")
    return t.astimezone(timezone.utc)


def _revisar_valores(payload):
    for clave, v in payload.items():
        if v is None or isinstance(v, (bool, int)):
            continue
        if isinstance(v, float):
            if not math.isfinite(v):
                raise RegistroInvalido(f"{clave}: numero no valido")
            continue
        if isinstance(v, str):
            if len(v) > MAX_TEXTO or "\x00" in v:
                raise RegistroInvalido(f"{clave}: texto demasiado largo o con caracteres no validos")
            continue
        raise RegistroInvalido(f"{clave}: solo se aceptan valores simples (texto, numero, verdadero/falso)")


def _validar_evento(p):
    if "CommandLine" in p:
        raise RegistroInvalido("CommandLine no se conserva")
    extra = set(p) - CAMPOS_EVENTO
    if extra:
        raise RegistroInvalido("campos no permitidos: " + ", ".join(sorted(extra)))
    for c in ("event_id", "canal", "record_id"):
        if c not in p:
            raise RegistroInvalido(f"falta el campo {c}")
    if not _entero(p["event_id"]) or not 1 <= p["event_id"] <= 65535:
        raise RegistroInvalido("event_id debe ser un entero entre 1 y 65535")
    if not isinstance(p["canal"], str) or not 1 <= len(p["canal"]) <= 100:
        raise RegistroInvalido("canal debe ser texto de 1 a 100 caracteres")
    if not _entero(p["record_id"]) or p["record_id"] < 0:
        raise RegistroInvalido("record_id (EventRecordID) debe ser un entero no negativo")


def _validar_flujo(p):
    extra = set(p) - CAMPOS_FLUJO
    if extra:
        raise RegistroInvalido("campos no permitidos: " + ", ".join(sorted(extra)))
    for c in ("proto", "src_ip", "src_port", "dst_ip", "dst_port", "first_ts", "last_ts", "bytes"):
        if c not in p:
            raise RegistroInvalido(f"falta el campo {c}")
    if p["proto"] not in ("tcp", "udp"):
        raise RegistroInvalido("proto debe ser tcp o udp")
    for c in ("src_ip", "dst_ip"):
        try:
            ipaddress.ip_address(p[c])
        except (ValueError, TypeError):
            raise RegistroInvalido(f"{c} no es una direccion IP valida")
    for c in ("src_port", "dst_port"):
        if not _entero(p[c]) or not 0 <= p[c] <= 65535:
            raise RegistroInvalido(f"{c} debe ser un puerto entre 0 y 65535")
    if not _entero(p["bytes"]) or p["bytes"] < 0:
        raise RegistroInvalido("bytes no puede ser negativo")
    if "packets" in p and (not _entero(p["packets"]) or p["packets"] < 0):
        raise RegistroInvalido("packets no puede ser negativo")
    if _a_utc(p["last_ts"], "last_ts") < _a_utc(p["first_ts"], "first_ts"):
        raise RegistroInvalido("last_ts es anterior a first_ts")


def validar(r):
    """Devuelve (evidence_id, source_key, kind, ts_origen, payload) o levanta RegistroInvalido."""
    if not isinstance(r, dict):
        raise RegistroInvalido("el registro no es un objeto JSON")
    try:
        evidence_id = UUID(str(r.get("evidence_id")))
    except ValueError:
        raise RegistroInvalido("evidence_id no es un UUID")
    source_key = r.get("source_key")
    if not isinstance(source_key, str) or not 1 <= len(source_key) <= 200 or "\x00" in source_key:
        raise RegistroInvalido("source_key debe ser texto de 1 a 200 caracteres")
    kind = r.get("kind")
    if kind not in COMPONENTE_DE:
        raise RegistroInvalido("kind debe ser windows_event o flow")
    ts = _a_utc(r.get("ts_origen"), "ts_origen")
    if ts < DESDE or ts > datetime.now(timezone.utc) + TOLERANCIA_FUTURO:
        raise RegistroInvalido("ts_origen fuera de rango")
    payload = r.get("payload")
    if not isinstance(payload, dict):
        raise RegistroInvalido("payload debe ser un objeto JSON")
    if len(json.dumps(payload)) > MAX_PAYLOAD_BYTES:
        raise RegistroInvalido("payload demasiado grande")
    _revisar_valores(payload)
    if kind == "windows_event":
        _validar_evento(payload)
    else:
        _validar_flujo(payload)
    return evidence_id, source_key, kind, ts, payload


def host_de_certificado(conn, cn):
    """(host_id, alias) del equipo habilitado cuyo certificado tiene ese CN, o None."""
    return conn.execute(
        "SELECT host_id, alias FROM host WHERE certificado_cn = %s AND habilitado", (cn,)
    ).fetchone()


def _texto_crudo(registro):
    """El registro rechazado como texto, sin los campos que no se deben conservar (CommandLine)."""
    if isinstance(registro, dict) and isinstance(registro.get("payload"), dict) and "CommandLine" in registro["payload"]:
        registro = {**registro, "payload": {**registro["payload"], "CommandLine": "<omitido>"}}
    try:
        t = json.dumps(registro, ensure_ascii=True)
    except (TypeError, ValueError):
        t = repr(registro)
    return t[:MAX_CRUDO].replace("\x00", " ")


def procesar_lote(conn, host_id, lote_id, componente, registros):
    """Guarda el lote en una sola transaccion y devuelve la confirmacion por evidence_id."""
    aceptados, duplicados, invalidos = [], [], []
    with conn.cursor() as cur:
        for crudo in registros:
            try:
                evidence_id, source_key, kind, ts, payload = validar(crudo)
            except RegistroInvalido as e:
                eid = str(crudo.get("evidence_id")).replace("\x00", "")[:64] if isinstance(crudo, dict) else None
                cur.execute(
                    "INSERT INTO evidence_rejected (host_id, lote_id, evidence_id, motivo, crudo) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    (host_id, lote_id, eid, str(e), _texto_crudo(crudo)),
                )
                invalidos.append({"evidence_id": eid, "motivo": str(e)})
                continue
            cur.execute(
                "INSERT INTO evidence (evidence_id, host_id, source_key, kind, ts_origen, lote_id, payload) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING evidence_id",
                (evidence_id, host_id, source_key, kind, ts, lote_id, Jsonb(payload)),
            )
            if cur.fetchone():
                cur.execute("INSERT INTO work_queue (evidence_id) VALUES (%s)", (evidence_id,))
                aceptados.append(str(evidence_id))
            else:
                duplicados.append(str(evidence_id))
        cur.execute(
            "INSERT INTO source_status (host_id, componente, ultimo_latido, ultimo_lote, ultimo_lote_en) "
            "VALUES (%s, %s, now(), %s, now()) "
            "ON CONFLICT (host_id, componente) DO UPDATE "
            "SET ultimo_latido = now(), ultimo_lote = EXCLUDED.ultimo_lote, ultimo_lote_en = now()",
            (host_id, componente, lote_id),
        )
    conn.commit()
    return {"aceptados": aceptados, "duplicados": duplicados, "invalidos": invalidos}


def registrar_latido(conn, host_id, componente):
    """Marca que la fuente esta viva, aunque no tenga eventos nuevos."""
    fila = conn.execute(
        "INSERT INTO source_status (host_id, componente, ultimo_latido) VALUES (%s, %s, now()) "
        "ON CONFLICT (host_id, componente) DO UPDATE SET ultimo_latido = now() RETURNING ultimo_latido",
        (host_id, componente),
    ).fetchone()
    conn.commit()
    return fila[0]
