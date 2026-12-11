"""Consola de usuarios del tablero (paso 6.1). Se abre con crear_usuario.bat en la consola de ANL-RDP.

Crea cuentas (analista, administrador, responsable), las revoca y da un segundo factor nuevo si se pierde el
telefono. La primera vez crea clave_totp.key, con la que se cifran las semillas TOTP en la base.
Las contrasenas se escriben sin que se vean y nunca se guardan ni se muestran; la semilla se muestra una sola vez
para cargarla en la aplicacion del telefono (no tomar captura de esa pantalla).
"""
import getpass
import os

import qr
import seguridad
import usuarios

ACTOR = "consola ANL-RDP"
INTENTOS_CONFIRMACION = 3


def _conectar_bd():
    import db
    conn = db.conectar()
    conn.autocommit = True        # cada operacion de usuarios.py ya va en su propia transaccion
    return conn


def _limpiar_pantalla():
    os.system("cls" if os.name == "nt" else "clear")


def main(entrada=input, pedir_clave=getpass.getpass, escribir=print, conectar=_conectar_bd,
         ruta_clave=None, limpiar=_limpiar_pantalla):
    ruta_clave = ruta_clave or seguridad.ruta_clave()
    if seguridad.crear_clave(ruta_clave):
        escribir(f"Se creó la clave de cifrado del segundo factor: {ruta_clave}")
        escribir("Sin ese archivo nadie puede entrar al tablero: no lo borres ni lo copies fuera de ANL-RDP.")
    cifrador = seguridad.Cifrador(ruta_clave)

    with conectar() as conn:
        while True:
            escribir("")
            escribir("=== Usuarios del tablero (Monitor RDP) ===")
            escribir("  1. Crear usuario")
            escribir("  2. Revocar usuario")
            escribir("  3. Nuevo segundo factor (perdió el teléfono)")
            escribir("  4. Ver usuarios")
            escribir("  5. Salir")
            opcion = entrada("Opción: ").strip()
            try:
                if opcion == "1":
                    _crear(conn, entrada, pedir_clave, escribir, cifrador, limpiar)
                elif opcion == "2":
                    _revocar(conn, entrada, escribir)
                elif opcion == "3":
                    usuario = entrada("Usuario: ").strip().lower()
                    semilla = usuarios.nuevo_segundo_factor(conn, usuario, cifrador, ACTOR)
                    escribir("La clave anterior del teléfono ya no sirve y se cerraron sus sesiones.")
                    _mostrar_y_confirmar(conn, usuario, semilla, entrada, escribir, limpiar)
                elif opcion == "4":
                    _listar(conn, escribir)
                elif opcion == "5":
                    return
                else:
                    escribir("Elige un número del 1 al 5.")
            except usuarios.DatoInvalido as e:
                escribir(f"No se hizo nada: {e}.")


def _crear(conn, entrada, pedir_clave, escribir, cifrador, limpiar):
    usuario = entrada("Usuario (minúsculas, sin espacios; no uses nombres reales): ").strip().lower()
    escribir("Rol: 1. analista   2. administrador (TI)   3. responsable")
    eleccion = entrada("Rol: ").strip()
    if eleccion not in ("1", "2", "3"):
        raise usuarios.DatoInvalido("el rol debe ser 1, 2 o 3")
    rol = usuarios.ROLES[int(eleccion) - 1]
    clave = pedir_clave("Contraseña (no se ve al escribir): ")
    if pedir_clave("Repite la contraseña: ") != clave:
        raise usuarios.DatoInvalido("las contraseñas no coinciden")
    semilla = usuarios.crear(conn, usuario, rol, clave, cifrador, ACTOR)
    escribir(f"Usuario {usuario} creado con rol {rol}.")
    _mostrar_y_confirmar(conn, usuario, semilla, entrada, escribir, limpiar)


def _mostrar_y_confirmar(conn, usuario, semilla, entrada, escribir, limpiar):
    """Muestra la semilla una vez y pide un codigo para comprobar que el telefono quedo bien cargado.

    El paso del codigo de confirmacion se guarda como usado: no sirve despues para entrar al tablero.
    """
    agrupada = " ".join(semilla[i:i + 4] for i in range(0, len(semilla), 4))
    escribir("")
    escribir("*** NO TOMES CAPTURA DE ESTA PANTALLA: se muestra una sola vez ***")
    uri = seguridad.uri_otpauth(usuario, semilla)
    escribir("Escanea este QR con la cámara o la aplicación de autenticación del teléfono:")
    escribir("\n".join(qr.consola(uri)))
    escribir("Si no lo lee, en la aplicación elige 'Introducir clave' (tipo: basada en tiempo).")
    escribir(f"Cuenta: Monitor RDP:{usuario}")
    escribir(f"Clave para la aplicación: {agrupada}")
    for _ in range(INTENTOS_CONFIRMACION):
        codigo = entrada("Escribe el código de 6 dígitos que muestra el teléfono: ").strip()
        paso = seguridad.verificar_totp(semilla, codigo, 0)
        if paso:
            conn.execute("UPDATE app_user SET ultimo_paso_totp = %s WHERE usuario = %s", (paso, usuario))
            escribir("Listo: el teléfono quedó configurado.")
            break
        escribir("Ese código no corresponde. Revisa la clave y que la hora del teléfono sea automática.")
    else:
        escribir("No se confirmó el teléfono. Usa la opción 3 para dar una clave nueva a este usuario.")
    entrada("Pulsa Enter para borrar la pantalla...")
    limpiar()


def _revocar(conn, entrada, escribir):
    usuario = entrada("Usuario a revocar: ").strip().lower()
    if entrada(f"¿Revocar a {usuario}? No podrá volver a entrar (s/n): ").strip().lower() != "s":
        escribir("No se revocó.")
        return
    usuarios.revocar(conn, usuario, ACTOR)
    escribir(f"{usuario} revocado: se borró su segundo factor y se cerraron sus sesiones.")


def _listar(conn, escribir):
    filas = usuarios.listar(conn)
    if not filas:
        escribir("Todavía no hay usuarios.")
    for usuario, rol, activo, creado in filas:
        escribir(f"  {usuario:<20} {rol:<14} {'activo' if activo else 'revocado':<9} creado {creado:%d/%m/%Y}")


if __name__ == "__main__":
    try:
        main()
    except FileNotFoundError as e:
        print(f"Error: {e}")
    except Exception as e:  # psycopg: sin conexion o sin las tablas del paso 6.1
        print(f"Error: {e}")
        print("Revisa que PostgreSQL este en marcha y que ya ejecutaste crear_tablas_tablero.sql en pgAdmin.")
