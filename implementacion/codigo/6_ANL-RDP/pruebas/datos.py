"""Registros inventados para las pruebas, con la misma forma que las filas de la tabla evidence.

Los valores imitan lo observado en el laboratorio (cuenta lab-02, cliente 10.20.10.10, WIN-RDP 10.20.20.10,
IpPort 0 en el 4624), pero no son capturas reales.
"""
import itertools
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CLIENTE = "10.20.10.10"
SERVIDOR = "10.20.20.10"
BASE = datetime(2026, 12, 6, 21, 13, 30, tzinfo=timezone.utc)

SECURITY = "Security"
SYSTEM = "System"
LSM = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
RCM = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"

_numero = itertools.count(1000)


def t(segundos):
    """Instante a tantos segundos del inicio de la prueba."""
    return BASE + timedelta(seconds=segundos)


def _fila(kind, ts, payload, host_id):
    return {"evidence_id": str(uuid.uuid4()), "host_id": host_id, "kind": kind, "ts_origen": ts, "payload": payload}


def evento(event_id, canal, segundos, host_id=1, **campos):
    payload = {"event_id": event_id, "canal": canal, "record_id": next(_numero), **campos}
    return _fila("windows_event", t(segundos), payload, host_id)


def logon(segundos, cuenta="lab-02", ip=CLIENTE, puerto="0", tipo="10", logon_id="0x4197A2", **kw):
    """4624."""
    return evento(4624, SECURITY, segundos, LogonType=tipo, TargetUserName=cuenta, IpAddress=ip,
                  IpPort=puerto, TargetLogonId=logon_id, **kw)


def fallo(segundos, cuenta="LAB-07", ip=CLIENTE, puerto="0", tipo="3", **kw):
    """4625."""
    return evento(4625, SECURITY, segundos, LogonType=tipo, TargetUserName=cuenta, IpAddress=ip,
                  IpPort=puerto, Status="0xC000006D", SubStatus="0xC000006A", **kw)


def lsm(event_id, segundos, session_id=2, usuario="WIN-RDP\\lab-02", address=CLIENTE, **kw):
    """LocalSessionManager: 21 inicio, 23 cierre, 24 desconexion, 25 reconexion."""
    return evento(event_id, LSM, segundos, SessionID=session_id, User=usuario, Address=address, **kw)


def ventana(event_id, segundos, logon_id="0x4197A2", cuenta="lab-02", **kw):
    """4778 reconexion y 4779 desconexion (Security)."""
    return evento(event_id, SECURITY, segundos, AccountName=cuenta, LogonID=logon_id,
                  SessionName="RDP-Tcp#2", ClientName="CLI-RDP", ClientAddress=CLIENTE, **kw)


def cierre(event_id, segundos, logon_id="0x4197A2", cuenta="lab-02", **kw):
    """4647 cierre pedido por el usuario; 4634 fin de un inicio de sesion."""
    return evento(event_id, SECURITY, segundos, TargetUserName=cuenta, TargetLogonId=logon_id, **kw)


def sistema(event_id, segundos, **kw):
    """6005 arranque, 6006 apagado, 6008 apagado inesperado."""
    return evento(event_id, SYSTEM, segundos, **kw)


def proceso(segundos, ejecutable=r"C:\Windows\System32\notepad.exe", subject="0x4197A2", target="0x0", **kw):
    """4688 (sin CommandLine)."""
    return evento(4688, SECURITY, segundos, NewProcessName=ejecutable, NewProcessId="0x1a2c",
                  SubjectLogonId=subject, TargetLogonId=target, **kw)


def privilegios(segundos, logon_id="0x4197A2", **kw):
    """4672."""
    return evento(4672, SECURITY, segundos, SubjectLogonId=logon_id, PrivilegeList="SeDebugPrivilege", **kw)


def red1149(segundos, cuenta="lab-02", ip=CLIENTE, **kw):
    """RemoteConnectionManager 1149: autenticacion de red."""
    return evento(1149, RCM, segundos, User=cuenta, Domain="WIN-RDP", Address=ip, **kw)


def flujo(segundos, src_ip=CLIENTE, src_port=50100, dst_port=3389, proto="tcp", duracion=60, host_id=1):
    payload = {"proto": proto, "src_ip": src_ip, "src_port": src_port, "dst_ip": SERVIDOR, "dst_port": dst_port,
               "first_ts": t(segundos).isoformat(), "last_ts": t(segundos + duracion).isoformat(), "bytes": 4096}
    return _fila("flow", t(segundos), payload, host_id)
