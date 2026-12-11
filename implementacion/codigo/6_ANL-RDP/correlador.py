"""Modulo de correlacion (monolito modular de ANL-RDP).

Recibe filas de la tabla evidence (eventos de Windows y flujos de red) y devuelve lo que se deduce de ellas:
flujos, intentos, sesiones y vinculos. No lee ni escribe en la base: es logica pura, para poder probarla.
Con las mismas filas, en cualquier orden, da el mismo resultado y los mismos identificadores,
asi que se puede volver a correlacionar cuando llega evidencia atrasada.
"""
import ipaddress
import uuid
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime, timedelta

VERSION = "correlador-1.1"   # 1.1: desempate por flujo que ya termino (10/12)
ANTES = timedelta(seconds=15)     # el flujo puede empezar hasta 15 s antes del evento
DESPUES = timedelta(seconds=5)    # o hasta 5 s despues
PUERTO_RDP = 3389
VENTANA_SESION = timedelta(seconds=10)   # 4624 con su LSM 21, y 4624 de reconexion con su LSM 25 o 4778
VENTANA_TOKEN = timedelta(seconds=1)     # los dos 4624 de una cuenta administradora (UAC)
VENTANA_APAGADO = timedelta(minutes=5)   # 6005 y 6008 del mismo arranque
VENTANA_1149 = timedelta(seconds=15)     # 1149 con el 4624 o 4625 que le corresponde

# Lista versionada de RF-06: se compara el nombre base del ejecutable. Cambiarla pide subir la version.
LISTA_PROCESOS = "procesos-1.2"
# calc.exe solo lanza la calculadora real: win32calc.exe en Server 2022, CalculatorApp.exe en Windows 10/11.
# wordpad.exe porque WIN-RDP no tiene Word.
PROCESOS_PERMITIDOS = ("winword.exe", "wordpad.exe", "notepad.exe", "calc.exe", "win32calc.exe", "calculatorapp.exe")
# No son de trabajo, pero un atacante que entra por RDP los usa: se muestran aparte en la sesion
PROCESOS_VIGILADOS = ("powershell.exe", "pwsh.exe", "powershell_ise.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                      "mshta.exe", "regedit.exe", "certutil.exe")

CONFIRMADO, PENDIENTE, SIN_ASOCIACION = "confirmado", "pendiente", "sin asociación"


# --- normalizacion ----------------------------------------------------------

def _ip(valor):
    try:
        ip = ipaddress.ip_address(str(valor).strip())
    except ValueError:
        return None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return None if ip.is_loopback or ip.is_unspecified else str(ip)


def _cuenta(valor):
    """Solo el nombre, en minusculas: los eventos del 4624 que se guardan no traen el dominio."""
    nombre = str(valor or "").strip().split("\\")[-1].split("@")[0].lower()
    return None if nombre in ("", "-") else nombre


def _logon_id(valor):
    """LogonId en hexadecimal canonico; None si falta o es cero."""
    texto = str(valor or "").strip().lower()
    try:
        n = int(texto, 16) if texto.startswith("0x") else int(texto)
    except ValueError:
        return None
    return f"0x{n:x}" if n else None


def _numero(valor):
    """Numero de sesion de LSM; None si falta o no es un numero."""
    try:
        return int(valor)
    except (TypeError, ValueError):
        return None


def _puerto(valor):
    """Un puerto util para comparar; el 4624 del laboratorio trae 0, que no sirve."""
    try:
        n = int(valor)
    except (TypeError, ValueError):
        return None
    return n if 0 < n <= 65535 else None


def _canal(payload):
    canal = payload["canal"]
    if "LocalSessionManager" in canal:
        return "LSM"
    if "RemoteConnectionManager" in canal:
        return "RCM"
    return canal


def _id(clase, evidence_id):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"rdp-monitor/{clase}/{evidence_id}"))


class _PorHora:
    """Elementos agrupados por clave y ordenados por hora: se busca una ventana sin recorrerlo todo."""

    def __init__(self):
        self.horas = defaultdict(list)
        self.elementos = defaultdict(list)

    def agregar(self, clave, ts, elemento):
        i = bisect_right(self.horas[clave], ts)
        self.horas[clave].insert(i, ts)
        self.elementos[clave].insert(i, elemento)

    def entre(self, clave, desde, hasta):
        horas = self.horas.get(clave)
        if not horas:
            return []
        return self.elementos[clave][bisect_left(horas, desde):bisect_right(horas, hasta)]

    def ultima_hora(self, clave, ts):
        """La hora mas reciente de esa clave que no pasa de ts, o None."""
        horas = self.horas.get(clave, [])
        i = bisect_right(horas, ts)
        return horas[i - 1] if i else None


# --- flujos -----------------------------------------------------------------

def _flujo(fila):
    p = fila["payload"]
    return {
        "flow_id": str(fila["evidence_id"]),
        "host_id": fila["host_id"],
        "protocolo": p["proto"],
        "ip_origen": _ip(p["src_ip"]),
        "puerto_origen": p["src_port"],
        "ip_destino": _ip(p["dst_ip"]),
        "puerto_destino": p["dst_port"],
        "inicio": datetime.fromisoformat(p["first_ts"]),
        "ultimo_paquete": datetime.fromisoformat(p["last_ts"]),
        "bytes": p["bytes"],
    }


def _enlazar(red, host_id, ip, puerto, ts, es_exito_rdp):
    """red: flujos TCP 3389 por (equipo, IP de origen). Devuelve (estado, candidatos, motivo)."""
    if ip is None:
        return SIN_ASOCIACION, [], "el evento no trae IP de origen"
    cand = [f for f in red.entre((host_id, ip), ts - ANTES, ts + DESPUES)
            if puerto is None or f["puerto_origen"] == puerto]
    if not cand:
        extra = "" if puerto is None else f" con puerto de origen {puerto}"
        return SIN_ASOCIACION, [], f"ningún flujo TCP 3389 desde {ip}{extra} en la ventana"
    if len(cand) > 1:
        # mstsc abre una conexion corta antes del aviso del certificado: un flujo que ya termino no lleva el inicio.
        # Solo desempata; si quedan 0 o varios (p. ej. last_ts cortado en el archivo de 30 s), sigue pendiente.
        abiertos = [f for f in cand if f["ultimo_paquete"] >= ts]
        if len(abiertos) == 1:
            cand = abiertos
    if len(cand) > 1:
        return PENDIENTE, cand, f"{len(cand)} flujos compatibles sin criterio de desempate; se conservan todos"
    if es_exito_rdp:
        con_puerto = "" if puerto is None else " y puerto de origen coincidente"
        return CONFIRMADO, cand, "un flujo en la ventana, 4624 tipo 10" + con_puerto
    return PENDIENTE, cand, "un flujo compatible, pero el evento no es un 4624 tipo 10"


# --- correlacion ------------------------------------------------------------

class _Correlacion:
    def __init__(self, evidencias):
        filas = sorted(evidencias, key=lambda f: (f["ts_origen"], f["payload"].get("record_id", 0),
                                                  str(f["evidence_id"])))
        self.eventos = [f for f in filas if f["kind"] == "windows_event"]
        self.flujos = [_flujo(f) for f in filas if f["kind"] == "flow"]
        self.intentos = []
        self.sesiones = []
        self.vinculos = []
        self.intento_de_sesion = {}   # session_uuid -> intento que la abrio
        self.reentradas = _PorHora()  # (equipo, cuenta) -> (IP, sesiones a las que vuelve un 4624)
        self.sesion_por_uuid = {}
        self.por_clave = defaultdict(list)    # (equipo, arranque, LogonId) -> sesiones
        self.por_sesion = defaultdict(list)   # (equipo, arranque, numero de sesion) -> sesiones
        self.red = _PorHora()                 # (equipo, IP de origen) -> flujos TCP 3389
        for f in sorted(self.flujos, key=lambda f: (f["inicio"], f["flow_id"])):
            if f["protocolo"] == "tcp" and f["puerto_destino"] == PUERTO_RDP:
                self.red.agregar((f["host_id"], f["ip_origen"]), f["inicio"], f)

    def vincular(self, evidence_id, metodo, confianza, intento=None, sesion=None, delta=None):
        self.vinculos.append({
            "evidence_id": str(evidence_id),
            "attempt_id": intento["attempt_id"] if intento else None,
            "session_uuid": sesion["session_uuid"] if sesion else None,
            "metodo": metodo,
            "confianza": confianza,
            "delta_ms": None if delta is None else round(delta.total_seconds() * 1000),
            "version": VERSION,
        })

    def nuevo_intento(self, fila, resultado, cuenta, ip, puerto, es_exito_rdp=False):
        estado, cand, motivo = _enlazar(self.red, fila["host_id"], ip, puerto, fila["ts_origen"], es_exito_rdp)
        intento = {
            "attempt_id": _id("attempt", fila["evidence_id"]),
            "host_id": fila["host_id"],
            "flow_id": cand[0]["flow_id"] if len(cand) == 1 else None,
            "cuenta": cuenta,
            "ip_origen": ip,
            "resultado": resultado,
            "calidad": estado,
            "motivo": motivo,
            "ts": fila["ts_origen"],
            "evidence_id": str(fila["evidence_id"]),
            "privilegios": [],
        }
        self.intentos.append(intento)
        self.vincular(fila["evidence_id"], "evento de origen", estado, intento=intento)
        for f in cand:
            self.vincular(f["flow_id"], "ventana [t-15 s, t+5 s]", estado, intento=intento,
                          delta=f["inicio"] - fila["ts_origen"])
        return intento

    # --- datos que se consultan antes de recorrer los eventos ---

    def indexar(self):
        self.arranques, self.inesperados, self.reconexiones = _PorHora(), _PorHora(), _PorHora()
        for f in self.eventos:
            if self.es(f, "System", 6005):
                self.arranques.agregar(f["host_id"], f["ts_origen"], f)
            elif self.es(f, "System", 6008):
                self.inesperados.agregar(f["host_id"], f["ts_origen"], f)
            elif self.es(f, "LSM", 25) or self.es(f, "Security", 4778):
                self.reconexiones.agregar(f["host_id"], f["ts_origen"], f)
        self.agrupar_tokens()
        self.emparejar_lsm21()

    @staticmethod
    def es(fila, canal, event_id):
        return fila["payload"]["event_id"] == event_id and _canal(fila["payload"]) == canal

    def arranque(self, host_id, ts):
        """Identifica el arranque al que pertenece un instante, segun el ultimo 6005."""
        previo = self.arranques.ultima_hora(host_id, ts)
        return f"arranque {previo.isoformat()}" if previo else "sin evento 6005"

    def agrupar_tokens(self):
        """Los 4624 tipo 10 de la misma cuenta, IP e instante son un solo inicio de sesion."""
        self.grupo = {}       # evidence_id del 4624 -> primer 4624 de su grupo
        self.primeros = _PorHora()    # (equipo, cuenta) -> primer 4624 de cada grupo
        ultimo = {}                   # (equipo, cuenta, IP) -> el grupo abierto
        for f in self.eventos:
            p = f["payload"]
            if not self.es(f, "Security", 4624) or str(p.get("LogonType")) != "10":
                continue
            cuenta = _cuenta(p.get("TargetUserName"))
            clave = (f["host_id"], cuenta, _ip(p.get("IpAddress")))
            primero = ultimo.get(clave)
            if primero is None or f["ts_origen"] - primero["ts_origen"] > VENTANA_TOKEN:
                primero = ultimo[clave] = f
                self.primeros.agregar((f["host_id"], cuenta), f["ts_origen"], f)
            self.grupo[f["evidence_id"]] = primero

    def emparejar_lsm21(self):
        """El LSM 21 aporta el numero de sesion: se busca su 4624 por cuenta, IP y hora."""
        self.lsm21 = {}       # evidence_id del primer 4624 -> fila LSM 21
        self.lsm21_dudosos = []
        for f in (f for f in self.eventos if self.es(f, "LSM", 21)):
            p = f["payload"]
            ip = _ip(p.get("Address"))
            cerca = self.primeros.entre((f["host_id"], _cuenta(p.get("User"))),
                                        f["ts_origen"] - VENTANA_SESION, f["ts_origen"] + VENTANA_SESION)
            cand = [g for g in cerca
                    if (ip is None or _ip(g["payload"].get("IpAddress")) in (None, ip))
                    and self.arranque(g["host_id"], g["ts_origen"]) == self.arranque(f["host_id"], f["ts_origen"])]
            if len(cand) == 1 and cand[0]["evidence_id"] not in self.lsm21:
                self.lsm21[cand[0]["evidence_id"]] = f
            else:
                self.lsm21_dudosos.append((f, cand))

    # --- sesiones ---------------------------------------------------------

    def abiertas(self, host_id):
        return [s for s in self.sesiones if s["host_id"] == host_id and s["estado"] != "cerrada"]

    def por_logon(self, fila, campo):
        """La sesion de ese equipo y arranque que tiene el LogonId del evento."""
        clave = _logon_id(fila["payload"].get(campo))
        halladas = self.por_clave.get((fila["host_id"], self.arranque(fila["host_id"], fila["ts_origen"]), clave))
        return halladas[-1] if halladas else None

    def por_numero(self, fila):
        """La sesion mas reciente con ese numero de sesion (Windows los reutiliza)."""
        p = fila["payload"]
        cuenta = _cuenta(p.get("User"))
        numero = _numero(p.get("SessionID"))
        if numero is None:
            return None
        halladas = self.por_sesion.get((fila["host_id"], self.arranque(fila["host_id"], fila["ts_origen"]), numero), [])
        return next((s for s in reversed(halladas) if cuenta in (None, s["cuenta"])), None)

    def cerrar(self, sesion, ts, causa, estimado=False):
        if sesion["intervalos"][-1][1] is None:
            sesion["intervalos"][-1][1] = ts
        sesion.update(estado="cerrada", fin=ts, causa_fin=causa, fin_estimado=estimado)

    def transicion(self, fila, sesion, accion, metodo):
        """Aplica desconectar, reconectar o cerrar. Repetirla (4779 y LSM 24) no cambia nada."""
        if sesion is None:
            self.vincular(fila["evidence_id"], metodo, SIN_ASOCIACION)
            return
        self.vincular(fila["evidence_id"], metodo, CONFIRMADO, sesion=sesion)
        if sesion["estado"] == "cerrada":
            return
        ts = fila["ts_origen"]
        sesion["_ultima"] = ts
        if accion == "desconectar" and sesion["estado"] == "activa":
            sesion["intervalos"][-1][1] = ts
            sesion["estado"] = "desconectada"
        elif accion == "reconectar" and sesion["estado"] == "desconectada":
            sesion["intervalos"].append([ts, None])
            sesion["estado"] = "activa"
        elif accion == "cerrar":
            self.cerrar(sesion, ts, "cierre de sesión")

    def sistema(self, fila):
        """6005, 6006 y 6008: el equipo se apago; las sesiones sin cierre quedan con fin estimado."""
        event_id, ts, host = fila["payload"]["event_id"], fila["ts_origen"], fila["host_id"]
        cerca = lambda indice: bool(indice.entre(host, ts - VENTANA_APAGADO, ts + VENTANA_APAGADO))
        if event_id == 6008 and cerca(self.arranques):
            return   # lo resuelve el 6005 del mismo arranque
        for sesion in self.abiertas(host):
            if event_id == 6006:
                self.cerrar(sesion, ts, "apagado del equipo", estimado=True)
            else:
                inesperado = event_id == 6008 or cerca(self.inesperados)
                causa = "apagado inesperado" if inesperado else "reinicio sin cierre registrado"
                self.cerrar(sesion, sesion["_ultima"], causa, estimado=True)
            self.vincular(fila["evidence_id"], "apagado sin cierre de sesión", CONFIRMADO, sesion=sesion)

    def reconectadas(self, fila, cuenta):
        """Sesiones que un LSM 25 o un 4778 reconectan junto a este 4624."""
        ts = fila["ts_origen"]
        halladas = []
        for r in self.reconexiones.entre(fila["host_id"], ts - VENTANA_SESION / 2, ts + VENTANA_SESION):
            sesion = self.por_numero(r) if _canal(r["payload"]) == "LSM" else self.por_logon(r, "LogonID")
            if sesion and sesion["estado"] != "cerrada" and sesion["cuenta"] == cuenta and sesion not in halladas:
                halladas.append(sesion)
        return halladas

    def exito(self, fila):
        """4624 tipo 10 (inicio por RDP) o tipo 7 (reconexion)."""
        p = fila["payload"]
        tipo = str(p.get("LogonType"))
        if tipo not in ("10", "7"):
            return
        cuenta, ip, clave = _cuenta(p.get("TargetUserName")), _ip(p.get("IpAddress")), _logon_id(p.get("TargetLogonId"))
        halladas = self.reconectadas(fila, cuenta)
        if halladas:
            self.reentradas.agregar((fila["host_id"], cuenta), fila["ts_origen"], (ip, halladas))
            for sesion in halladas:
                self.vincular(fila["evidence_id"], "reconexión",
                              CONFIRMADO if len(halladas) == 1 else PENDIENTE, sesion=sesion)
            return
        if tipo != "10":
            return
        primero = self.grupo[fila["evidence_id"]]
        if primero is not fila:
            sesion = self.sesion_por_uuid.get(_id("session", primero["evidence_id"]))
            if sesion:
                if clave:
                    sesion["logon_keys"].append(clave)
                    self.por_clave[(sesion["host_id"], sesion["boot_id"], clave)].append(sesion)
                self.vincular(fila["evidence_id"], "token vinculado (UAC)", CONFIRMADO, sesion=sesion)
                return
        intento = self.nuevo_intento(fila, "éxito", cuenta, ip, _puerto(p.get("IpPort")), es_exito_rdp=True)
        aviso = self.lsm21.get(fila["evidence_id"])
        sesion = {
            "session_uuid": _id("session", fila["evidence_id"]),
            "host_id": fila["host_id"],
            "boot_id": self.arranque(fila["host_id"], fila["ts_origen"]),
            "session_id": _numero(aviso["payload"].get("SessionID")) if aviso else None,
            "logon_key": clave,
            "logon_keys": [clave] if clave else [],
            "cuenta": cuenta,
            "ip_origen": ip,
            "estado": "activa",
            "inicio": fila["ts_origen"],
            "fin": None,
            "fin_estimado": False,
            "causa_fin": None,
            "intervalos": [[fila["ts_origen"], None]],
            "_ultima": fila["ts_origen"],
        }
        self.sesiones.append(sesion)
        self.sesion_por_uuid[sesion["session_uuid"]] = sesion
        for k in sesion["logon_keys"]:
            self.por_clave[(sesion["host_id"], sesion["boot_id"], k)].append(sesion)
        if sesion["session_id"] is not None:
            self.por_sesion[(sesion["host_id"], sesion["boot_id"], sesion["session_id"])].append(sesion)
        self.intento_de_sesion[sesion["session_uuid"]] = intento
        self.vincular(fila["evidence_id"], "inicio de sesión", CONFIRMADO, intento=intento, sesion=sesion)

    def evento_de_sesion(self, fila):
        canal, event_id = _canal(fila["payload"]), fila["payload"]["event_id"]
        if canal == "System" and event_id in (6005, 6006, 6008):
            self.sistema(fila)
        elif canal == "LSM" and event_id in (22, 23, 24, 25):
            accion = {22: None, 23: "cerrar", 24: "desconectar", 25: "reconectar"}[event_id]
            self.transicion(fila, self.por_numero(fila), accion, f"LSM {event_id} por número de sesión")
        elif canal == "Security" and event_id in (4778, 4779):
            accion = "reconectar" if event_id == 4778 else "desconectar"
            self.transicion(fila, self.por_logon(fila, "LogonID"), accion, f"{event_id} por LogonId")
        elif canal == "Security" and event_id == 4647:
            self.transicion(fila, self.por_logon(fila, "TargetLogonId"), "cerrar", "4647 por LogonId")
        elif canal == "Security" and event_id == 4634:
            sesion = self.por_logon(fila, "TargetLogonId")
            if sesion:   # los 4634 de otros inicios de sesion no interesan
                self.vincular(fila["evidence_id"], "4634 (no cierra la sesión)", CONFIRMADO, sesion=sesion)

    def terminar_sesiones(self):
        por_uuid = self.sesion_por_uuid
        for primero, aviso in self.lsm21.items():
            sesion = por_uuid.get(_id("session", primero))
            if sesion:
                self.vincular(aviso["evidence_id"], "LSM 21 por cuenta, IP y hora", CONFIRMADO, sesion=sesion,
                              delta=aviso["ts_origen"] - sesion["inicio"])
        for aviso, cand in self.lsm21_dudosos:
            posibles = [por_uuid[_id("session", g["evidence_id"])] for g in cand
                        if _id("session", g["evidence_id"]) in por_uuid]
            for sesion in posibles:
                self.vincular(aviso["evidence_id"], "LSM 21 por cuenta, IP y hora", PENDIENTE, sesion=sesion)
            if not posibles:
                self.vincular(aviso["evidence_id"], "LSM 21 por cuenta, IP y hora", SIN_ASOCIACION)
        for s in self.sesiones:
            del s["_ultima"]
            tramos = s["intervalos"]
            s["duracion_activa_s"] = (None if tramos[-1][1] is None
                                      else round(sum((b - a).total_seconds() for a, b in tramos)))

    # --- lo que se asocia cuando ya existen las sesiones y los intentos ------

    def proceso(self, fila):
        """4688: solo los ejecutables de las dos listas; se prefiere TargetLogonId si no es cero."""
        p = fila["payload"]
        nombre = str(p.get("NewProcessName") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
        if nombre in PROCESOS_PERMITIDOS:
            metodo = "proceso por LogonId"
        elif nombre in PROCESOS_VIGILADOS:
            metodo = "proceso vigilado por LogonId"
        else:
            return
        campo = "TargetLogonId" if _logon_id(p.get("TargetLogonId")) else "SubjectLogonId"
        sesion = self.por_logon(fila, campo)
        self.vincular(fila["evidence_id"], f"{metodo} (lista {LISTA_PROCESOS})",
                      CONFIRMADO if sesion else SIN_ASOCIACION, sesion=sesion)

    def privilegios(self, fila):
        """4672: solo interesa si es de una sesion RDP conocida."""
        sesion = self.por_logon(fila, "SubjectLogonId")
        if sesion:
            intento = self.intento_de_sesion[sesion["session_uuid"]]
            intento["privilegios"].append(str(fila["evidence_id"]))
            self.vincular(fila["evidence_id"], "4672 por LogonId", CONFIRMADO, intento=intento, sesion=sesion)

    def autenticacion_de_red(self, fila):
        """1149: apoya al inicio o fallo que le corresponde; si esta solo, queda como observado."""
        p = fila["payload"]
        cuenta, ip, ts, host = _cuenta(p.get("User")), _ip(p.get("Address")), fila["ts_origen"], fila["host_id"]
        desde, hasta = ts - VENTANA_1149, ts + VENTANA_1149
        sesiones = {}
        for otra_ip, halladas in self.reentradas.entre((host, cuenta), desde, hasta):
            if ip is None or otra_ip == ip:
                sesiones.update({s["session_uuid"]: s for s in halladas})
        intentos = [i for i in self.con_resultado.entre((host, cuenta), desde, hasta)
                    if ip is None or i["ip_origen"] == ip]
        if not sesiones and not intentos:
            intento = self.nuevo_intento(fila, "indeterminado", cuenta, ip, None)
            intento["motivo"] = "autenticación de red observada; " + intento["motivo"]
            return
        estado = CONFIRMADO if len(sesiones) + len(intentos) == 1 else PENDIENTE
        for sesion in sesiones.values():
            self.vincular(fila["evidence_id"], "1149 corrobora", estado, sesion=sesion)
        for intento in intentos:
            self.vincular(fila["evidence_id"], "1149 corrobora", estado, intento=intento)

    def asociar_apoyos(self):
        self.con_resultado = _PorHora()   # (equipo, cuenta) -> intentos de exito o fallo
        for i in self.intentos:
            self.con_resultado.agregar((i["host_id"], i["cuenta"]), i["ts"], i)
        for fila in self.eventos:
            if self.es(fila, "Security", 4688):
                self.proceso(fila)
            elif self.es(fila, "Security", 4672):
                self.privilegios(fila)
            elif self.es(fila, "RCM", 1149):
                self.autenticacion_de_red(fila)

    # --- intentos fallidos y recorrido ------------------------------------

    def fallo(self, fila):
        """4625. Los de tipo 2 y los que no traen IP (por ejemplo PowerShell Direct) no son de RDP."""
        p = fila["payload"]
        ip = _ip(p.get("IpAddress"))
        if str(p.get("LogonType")) not in ("3", "10") or ip is None:
            return
        self.nuevo_intento(fila, "fallo", _cuenta(p.get("TargetUserName")), ip, _puerto(p.get("IpPort")))

    def no_repetir_flujos_confirmados(self):
        """Un mismo flujo no puede quedar confirmado para dos intentos."""
        usos = {}
        for i in self.intentos:
            if i["calidad"] == CONFIRMADO:
                usos.setdefault(i["flow_id"], []).append(i)
        dudosos = set()
        for repetidos in usos.values():
            if len(repetidos) < 2:
                continue
            for i in repetidos:
                i["calidad"] = PENDIENTE
                i["motivo"] = "el mismo flujo es compatible con varios inicios de sesión"
                dudosos.add(i["attempt_id"])
        for v in self.vinculos:
            if v["attempt_id"] in dudosos and v["session_uuid"] is None:
                v["confianza"] = PENDIENTE

    def ejecutar(self):
        self.indexar()
        for fila in self.eventos:
            if self.es(fila, "Security", 4624):
                self.exito(fila)
            elif self.es(fila, "Security", 4625):
                self.fallo(fila)
            else:
                self.evento_de_sesion(fila)
        self.terminar_sesiones()
        self.asociar_apoyos()
        self.no_repetir_flujos_confirmados()
        self.intentos.sort(key=lambda i: (i["ts"], i["attempt_id"]))
        return {"flujos": self.flujos, "intentos": self.intentos, "sesiones": self.sesiones,
                "vinculos": self.vinculos}


def correlacionar(evidencias):
    """Punto de entrada: filas de evidence -> {flujos, intentos, sesiones, vinculos}."""
    return _Correlacion(evidencias).ejecutar()
