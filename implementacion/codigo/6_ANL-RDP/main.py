"""Ingesta HTTPS y tablero de ANL-RDP (FastAPI detras de nginx).

nginx valida el certificado de cliente y pasa su nombre en X-Cliente-DN y el resultado en
X-Cliente-Verificacion. Esta aplicacion solo escucha en 127.0.0.1:8000, asi que solo nginx llega a ella.

El mismo proceso lleva el trabajador de correlacion y reglas en un hilo aparte (modulo trabajador) y el
tablero en /tablero/ con su API en /api/v1/ (modulo tablero), que nginx publica en monitor.rdp.lab sin mTLS.
"""
import ctypes
import logging
import re
import sys
import threading
from contextlib import asynccontextmanager
from typing import Any, Literal
from uuid import UUID

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

import ingesta
import tablero
import trabajador
from db import conectar

log = logging.getLogger("uvicorn.error")


def sin_modo_seleccion():
    """Un clic en la consola de Windows activa el modo seleccion y congela el proceso al escribir (dio 504)."""
    if sys.platform != "win32":
        return
    k = ctypes.windll.kernel32
    h, modo = k.GetStdHandle(-10), ctypes.c_uint()
    if k.GetConsoleMode(h, ctypes.byref(modo)):    # sin consola (servicio, pruebas) no hace nada
        k.SetConsoleMode(h, (modo.value & ~0x40) | 0x80)


@asynccontextmanager
async def arranque(app):
    sin_modo_seleccion()
    detener = threading.Event()
    hilo =threading.Thread(target=trabajador.bucle, args=(detener, conectar), name="correlador", daemon=True)
    hilo.start()
    log.info("correlador: en marcha (revisa la cola cada 3 s)")
    try:
        yield
    finally:
        detener.set()
        hilo.join(timeout=10)


app = FastAPI(title="Monitor RDP", docs_url=None, redoc_url=None, openapi_url=None, lifespan=arranque)
tablero.instalar(app)


class Lote(BaseModel):
    lote_id: UUID
    componente: Literal["colector", "sensor"] = "colector"
    # Cada registro se valida por separado: uno malo se aparta y no tumba el lote entero.
    registros: list[Any] = Field(min_length=1, max_length=500)


class Latido(BaseModel):
    componente: Literal["colector", "sensor"] = "colector"


def cn_del_certificado(
    x_cliente_verificacion: str = Header(default=""),
    x_cliente_dn: str = Header(default=""),
) -> str:
    """Nombre (CN) del certificado de cliente que nginx ya verifico."""
    if x_cliente_verificacion != "SUCCESS":
        raise HTTPException(status_code=401, detail="certificado de cliente no verificado")
    m = re.search(r"(?:^|,)\s*CN=([^,]+)", x_cliente_dn)
    if not m:
        raise HTTPException(status_code=401, detail="el certificado no trae CN")
    return m.group(1).strip()


def host_autorizado(conn, cn: str):
    fila = ingesta.host_de_certificado(conn, cn)
    if not fila:
        raise HTTPException(status_code=403, detail="el certificado no pertenece a un equipo habilitado")
    return fila


@app.exception_handler(psycopg.OperationalError)
async def base_no_disponible(request: Request, exc: psycopg.OperationalError):
    log.error("PostgreSQL no disponible: %s", str(exc).strip())
    return JSONResponse(status_code=503, content={"detail": "base de datos no disponible"})


@app.get("/health")
def health(request: Request):
    # nginx pone el nombre del certificado del cliente en esta cabecera
    return {"estado": "ok", "cliente": request.headers.get("x-cliente-dn", "")}


@app.get("/health/db")
def health_db(cn: str = Depends(cn_del_certificado)):
    """Comprueba la conexion con PostgreSQL y que el certificado pertenezca a un equipo habilitado."""
    with conectar() as conn:
        _, alias = host_autorizado(conn, cn)
        usuario, base = conn.execute("SELECT current_user, current_database()").fetchone()
    return {"estado": "ok", "base": base, "usuario": usuario, "host": alias}


@app.post("/v1/eventos")
def recibir_eventos(lote: Lote, cn: str = Depends(cn_del_certificado)):
    with conectar() as conn:
        host_id, alias = host_autorizado(conn, cn)
        res = ingesta.procesar_lote(conn, host_id, lote.lote_id, lote.componente, lote.registros)
    log.info(
        "lote %s de %s: %d aceptados, %d duplicados, %d invalidos",
        lote.lote_id, alias, len(res["aceptados"]), len(res["duplicados"]), len(res["invalidos"]),
    )
    return {"lote_id": str(lote.lote_id), "host": alias, **res}


@app.post("/v1/latido")
def recibir_latido(latido: Latido, cn: str = Depends(cn_del_certificado)):
    with conectar() as conn:
        host_id, alias = host_autorizado(conn, cn)
        cuando = ingesta.registrar_latido(conn, host_id, latido.componente)
    return {"host": alias, "componente": latido.componente, "ultimo_latido": cuando.isoformat()}
