"""CP-09: sondea el tablero cada 5 s durante 10 min (120 sondeos) mientras WIN-RDP genera 50 eventos/s.

Cada sondeo pide el mismo Resumen que ve la analista (tablero.resumen, la misma consulta, sin pasar por el navegador)
y anota cuanto tardo, los registros que el correlador aun no proceso, la CPU de ANL-RDP y el disco libre.
Un sondeo es valido si responde sin error en 2 s o menos. Aprueba si: 119 de 120 validos (y p95 de 20 s, en
cp05_cp09_resultados.sql). Deja la planilla en C:\\evidencia\\cp09_sondeo_<fecha>.csv. Se abre con cp09_sondeo.bat.
"""
import csv
import ctypes
import os
import shutil
import sys
import time
from datetime import datetime
from types import SimpleNamespace

import tablero

SONDEOS = int(os.environ.get("CP09_SONDEOS", "120"))
CADA = float(os.environ.get("CP09_CADA", "5"))
LIMITE_S = 2.0
CARPETA = os.environ.get("CP09_EVIDENCIA", r"C:\evidencia")


def tiempos_cpu():
    ocioso, nucleo, usuario = (ctypes.c_ulonglong() for _ in range(3))
    ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(ocioso), ctypes.byref(nucleo), ctypes.byref(usuario))
    return ocioso.value, nucleo.value + usuario.value   # el tiempo de nucleo ya incluye el ocioso


def p95(valores):
    v = sorted(valores)
    return v[min(len(v) - 1, int(0.95 * len(v)))] if v else None


def main():
    os.makedirs(CARPETA, exist_ok=True)
    archivo = os.path.join(CARPETA, f"cp09_sondeo_{datetime.now():%Y%m%d-%H%M%S}.csv")
    analista = SimpleNamespace(rol=tablero.ANALISTA)
    filas, anterior = [], tiempos_cpu()
    inicio = time.monotonic()
    print(f"CP-09: {SONDEOS} sondeos cada {CADA:g} s. Arranca ahora la carga en WIN-RDP (cp09_carga.bat).")
    for i in range(SONDEOS):
        time.sleep(max(0.0, inicio + i * CADA - time.monotonic()))
        t0, error, pendientes = time.perf_counter(), "", ""
        try:
            r = tablero.resumen(None, None, analista)
            pendientes = r["fuentes"]["cola"]["pendiente"]
        except Exception as e:   # un sondeo fallido se anota y se sigue
            error = f"{type(e).__name__}: {e}"[:200]
        consulta = time.perf_counter() - t0
        actual = tiempos_cpu()
        total = actual[1] - anterior[1]
        cpu = round(100 * (1 - (actual[0] - anterior[0]) / total), 1) if total else 0.0
        anterior = actual
        libre = round(shutil.disk_usage(os.path.splitdrive(CARPETA)[0] + "\\").free / 2**30, 2)
        valido = not error and consulta <= LIMITE_S
        filas.append({"sondeo": i + 1, "hora": datetime.now().strftime("%H:%M:%S"), "consulta_s": round(consulta, 3),
                      "valido": "si" if valido else "no", "pendientes_correlador": pendientes, "cpu_pct": cpu,
                      "disco_libre_gb": libre, "error": error})
        print(f"{i + 1:3d} {filas[-1]['hora']}  consulta {consulta:5.2f} s  pendientes {pendientes!s:>6}  "
              f"CPU {cpu:5.1f} %  {'ok' if valido else 'NO VALIDO ' + error}")
    with open(archivo, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(filas[0]))
        w.writeheader()
        w.writerows(filas)
    validos = sum(f["valido"] == "si" for f in filas)
    cpus = [f["cpu_pct"] for f in filas]
    print()
    print(f"Validos: {validos} de {len(filas)} (aprueba con {len(filas) - 1} o mas)")
    print(f"Consulta: p95 {p95([f['consulta_s'] for f in filas]):.2f} s, maxima {max(f['consulta_s'] for f in filas):.2f} s")
    print(f"CPU: media {sum(cpus) / len(cpus):.1f} %, maxima {max(cpus):.1f} %   "
          f"Disco libre: {filas[0]['disco_libre_gb']} GB al inicio, {filas[-1]['disco_libre_gb']} GB al final")
    print(f"Planilla: {archivo}")
    print("Falta el p95 de extremo a extremo: en pgAdmin, cp05_cp09_resultados.sql (columna p95_tablero_s).")
    return 0 if validos >= len(filas) - 1 else 1


if __name__ == "__main__":
    sys.exit(main())
