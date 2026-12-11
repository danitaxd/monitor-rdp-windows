"""Conexion a PostgreSQL (solo en esta maquina).

La contrasena NO esta en el codigo: libpq la toma del archivo que indica la variable PGPASSFILE
(lo crea configurar_clave_app.ps1). Los demas datos se pueden cambiar con variables de entorno.
"""
import os

import psycopg


def conectar():
    """Abre una conexion nueva. Usar con 'with conectar() as conn:' (confirma o deshace y cierra)."""
    return psycopg.connect(
        host=os.environ.get("RDP_DB_HOST", "127.0.0.1"),
        port=int(os.environ.get("RDP_DB_PORT", "5432")),
        dbname=os.environ.get("RDP_DB_NAME", "rdp_monitor"),
        user=os.environ.get("RDP_DB_USER", "rdp_app"),
        connect_timeout=5,
        application_name="rdp-ingesta",
    )
