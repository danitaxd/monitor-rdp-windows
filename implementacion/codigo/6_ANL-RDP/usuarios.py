"""Altas y bajas de usuarios del tablero (las usa crear_usuario.py desde la consola de ANL-RDP).

Cada operacion queda en audit_log. La semilla TOTP solo se devuelve para mostrarla una vez en la consola.
"""
import re

import seguridad

ROLES = ("analista", "administrador", "responsable")
PATRON_USUARIO = r"[a-z0-9._-]{3,32}"


class DatoInvalido(ValueError):
    pass


def auditar(conn, actor, accion, resultado="ok", rol=None, entidad=None, detalle=None, ip=None):
    conn.execute("INSERT INTO audit_log (actor, rol, accion, entidad, resultado, detalle, ip) "
                 "VALUES (%s, %s, %s, %s, %s, %s, %s)", (actor, rol, accion, entidad, resultado, detalle, ip))


def crear(conn, usuario, rol, clave, cifrador, actor):
    """Crea el usuario y devuelve su semilla TOTP (para cargarla en la aplicacion del telefono)."""
    if not re.fullmatch(PATRON_USUARIO, usuario or ""):
        raise DatoInvalido("el usuario debe tener de 3 a 32 letras minúsculas, números, punto, guion o guion bajo")
    if rol not in ROLES:
        raise DatoInvalido(f"el rol debe ser uno de: {', '.join(ROLES)}")
    problema = seguridad.problema_de_clave(clave)
    if problema:
        raise DatoInvalido(problema)
    semilla = seguridad.nueva_semilla()
    with conn.transaction():
        if conn.execute("SELECT 1 FROM app_user WHERE usuario = %s", (usuario,)).fetchone():
            raise DatoInvalido(f"ya existe el usuario {usuario}")
        conn.execute("INSERT INTO app_user (usuario, rol, hash_clave, totp_cifrado) VALUES (%s, %s, %s, %s)",
                     (usuario, rol, seguridad.hash_clave(clave), cifrador.cifrar(semilla)))
        auditar(conn, actor, "alta de usuario", entidad=usuario, detalle=f"rol {rol}")
    return semilla


def revocar(conn, usuario, actor):
    """Desactiva la cuenta, borra su semilla y cierra sus sesiones."""
    with conn.transaction():
        fila = conn.execute("UPDATE app_user SET activo = false, totp_cifrado = NULL, revocado = now() "
                            "WHERE usuario = %s RETURNING user_id", (usuario,)).fetchone()
        if not fila:
            raise DatoInvalido(f"no existe el usuario {usuario}")
        conn.execute("DELETE FROM web_session WHERE user_id = %s", fila)
        auditar(conn, actor, "revocación de usuario", entidad=usuario)


def nuevo_segundo_factor(conn, usuario, cifrador, actor):
    """Recuperacion: semilla nueva (la anterior deja de servir) y cierre de sesiones. Devuelve la semilla."""
    semilla = seguridad.nueva_semilla()
    with conn.transaction():
        fila = conn.execute("UPDATE app_user SET totp_cifrado = %s, ultimo_paso_totp = 0 "
                            "WHERE usuario = %s AND activo RETURNING user_id",
                            (cifrador.cifrar(semilla), usuario)).fetchone()
        if not fila:
            raise DatoInvalido(f"no existe el usuario activo {usuario}")
        conn.execute("DELETE FROM web_session WHERE user_id = %s", fila)
        auditar(conn, actor, "recuperación del segundo factor", entidad=usuario)
    return semilla


def listar(conn):
    return conn.execute("SELECT usuario, rol, activo, creado FROM app_user ORDER BY usuario").fetchall()
