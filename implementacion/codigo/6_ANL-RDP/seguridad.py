"""Seguridad del tablero: contrasenas con Argon2id, segundo factor TOTP (RFC 6238) y cifrado de la semilla.

La semilla TOTP se guarda cifrada en la base con una clave que vive en un archivo aparte (clave_totp.key, en la
carpeta de la aplicacion de ANL-RDP); quien copie la base sin ese archivo no puede generar codigos.
Nada de este modulo escribe contrasenas, semillas ni codigos en el registro.
"""
import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import time
import urllib.parse

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet

PASO_S = 30
DIGITOS = 6
TOLERANCIA_PASOS = 1          # un paso antes o despues: hasta 30 s de diferencia de reloj con el telefono
LARGO_MINIMO_CLAVE = 12
EMISOR = "Monitor RDP"

_hasher = PasswordHasher()    # Argon2id con los parametros recomendados por la libreria (RFC 9106)
_RELLENO = _hasher.hash("relleno para no revelar si el usuario existe")


# --- contrasenas -------------------------------------------------------------

def hash_clave(clave):
    return _hasher.hash(clave)


def verificar_clave(hash_guardado, clave):
    """True si la clave corresponde. Sin usuario (hash None) tambien calcula, para tardar lo mismo."""
    try:
        return _hasher.verify(hash_guardado or _RELLENO, clave) and hash_guardado is not None
    except (VerificationError, InvalidHashError):
        return False


def problema_de_clave(clave):
    """Motivo por el que una clave nueva no sirve, o None."""
    if len(clave) < LARGO_MINIMO_CLAVE:
        return f"la contraseña debe tener al menos {LARGO_MINIMO_CLAVE} caracteres"
    return None


# --- segundo factor TOTP -----------------------------------------------------

def nueva_semilla():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def codigo_totp(semilla, paso):
    clave = base64.b32decode(semilla)
    digest = hmac.new(clave, struct.pack(">Q", paso), hashlib.sha1).digest()
    desde = digest[-1] & 0x0F
    numero = struct.unpack(">I", digest[desde:desde + 4])[0] & 0x7FFFFFFF
    return str(numero % 10 ** DIGITOS).zfill(DIGITOS)


def verificar_totp(semilla, codigo, ultimo_paso, ahora=None):
    """Devuelve el paso del codigo si es valido y posterior al ultimo usado; si no, None.

    Guardar el paso devuelto como ultimo_paso hace que el mismo codigo (o uno anterior) no sirva dos veces.
    """
    if not isinstance(codigo, str) or not re.fullmatch(rf"\d{{{DIGITOS}}}", codigo):
        return None
    actual = int((time.time() if ahora is None else ahora) // PASO_S)
    for paso in range(actual - TOLERANCIA_PASOS, actual + TOLERANCIA_PASOS + 1):
        if paso > ultimo_paso and hmac.compare_digest(codigo_totp(semilla, paso), codigo):
            return paso
    return None


def uri_otpauth(usuario, semilla):
    etiqueta = urllib.parse.quote(f"{EMISOR}:{usuario}", safe=":@")
    consulta = urllib.parse.urlencode({"secret": semilla, "issuer": EMISOR, "algorithm": "SHA1",
                                       "digits": DIGITOS, "period": PASO_S}, quote_via=urllib.parse.quote)
    return f"otpauth://totp/{etiqueta}?{consulta}"


# --- cifrado de la semilla y seudonimos --------------------------------------

def crear_clave(ruta):
    """Crea el archivo de clave si no existe. Devuelve False si ya estaba (nunca lo reemplaza)."""
    try:
        with open(ruta, "xb") as f:
            f.write(Fernet.generate_key())
        return True
    except FileExistsError:
        return False


class Cifrador:
    def __init__(self, ruta):
        try:
            with open(ruta, "rb") as f:
                clave = f.read().strip()
        except FileNotFoundError:
            raise FileNotFoundError(
                f"no existe {ruta}: se crea la primera vez que se ejecuta crear_usuario.bat") from None
        self._fernet = Fernet(clave)
        self._seudonimos = hmac.new(clave, b"seudonimos", hashlib.sha256).digest()

    def cifrar(self, texto):
        return self._fernet.encrypt(texto.encode())

    def descifrar(self, datos):
        return self._fernet.decrypt(bytes(datos)).decode()

    def seudonimo(self, cuenta):
        """Nombre estable para mostrar una cuenta a quien no debe ver el nombre real (administrador de TI)."""
        h = hmac.new(self._seudonimos, (cuenta or "").lower().encode(), hashlib.sha256).hexdigest()
        return f"cuenta-{h[:6]}"


# --- sesiones del navegador --------------------------------------------------

def huella(token):
    return hashlib.sha256(token.encode()).digest()


def nuevo_token():
    """Token para la cookie y su huella; en la base solo se guarda la huella."""
    token = secrets.token_urlsafe(32)
    return token, huella(token)


def ruta_clave():
    return os.environ.get("RDP_CLAVE_TOTP", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                         "clave_totp.key"))
