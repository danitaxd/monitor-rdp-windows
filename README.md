# Monitor de conexiones RDP en Windows

Proyecto del curso Sistemas Operativos I (Universidad Privada de Tacna, 2026).
Une los registros de seguridad de Windows con el tráfico de red para saber quién entra por Escritorio Remoto (RDP), desde dónde y qué hace, y avisa cuando un acceso parece un ataque.

<p align="center">
  <a href="https://danitaxd.github.io/monitor-rdp-windows/"><img src="https://img.shields.io/badge/SITIO%20WEB-Informe%2C%20manual%20y%20resultados-0F4761?style=for-the-badge" alt="Sitio web del proyecto"></a>
</p>

<h3 align="center"><a href="https://danitaxd.github.io/monitor-rdp-windows/">🌐 Ir al sitio web del proyecto</a></h3>

<p align="center"><code>https://danitaxd.github.io/monitor-rdp-windows/</code></p>

## Cómo funciona

1. **WIN-RDP** (Windows Server 2022): `colector.ps1` lee los eventos 4624, 4625, 4634, 4647, 4688 y 4778/4779 y captura el puerto 3389 con TShark. Envía lotes por HTTPS con certificado de cliente (mTLS).
2. **ANL-RDP**: nginx recibe los lotes y la aplicación FastAPI los guarda en PostgreSQL.
3. El correlador une cada intento de conexión con su flujo de red y arma las sesiones.
4. El motor de reglas (R-01 a R-07) calcula un puntaje de 0 a 100 y crea las alertas.
5. El tablero web (`https://monitor.rdp.lab`) pide contraseña y un código TOTP, y muestra a cada rol solo lo que le toca: analista, administrador de TI o responsable.

## Carpetas

| Carpeta | Qué hay |
|---|---|
| `documentos/` | Informe final de la Unidad III, artículo IMRD y bitácora de implementación, en PDF y Word (sin códigos de alumno). |
| `investigacion/` | Planteamiento del problema y de la solución, y las fuentes bibliográficas en PDF por tema, con las referencias en APA 7 y su registro de verificación. |
| `diseno/` | Diagramas finales (arquitectura, red, despliegue, flujo de datos, secuencia RDP, modelo entidad-relación y seguridad), el archivo draw.io y el prototipo de la Unidad II. |
| `implementacion/codigo/6_ANL-RDP` | Servidor: ingesta, correlador, reglas, tablero, usuarios y sus pruebas (`pruebas/`). |
| `implementacion/codigo/4.3_WIN-RDP_colector` | Colector de WIN-RDP y sus pruebas Pester. |
| `implementacion/scripts/` | Pruebas CP-01 a CP-09 de la fase 7, pruebas de conexión de las fases 4 y 5, y el script que copia los cambios a las máquinas virtuales. |
| `implementacion/configuraciones/` | Creación de la CA y los certificados, de la base y de los permisos. El `nginx.conf` está junto al servidor, porque `iniciar_ingesta.bat` lo copia desde ahí. |
| `implementacion/evidencias/` | Manifiesto SHA-256 de las capturas. Las capturas están en el [Drive del equipo](https://drive.google.com/drive/folders/1V78DuOX1EpnoVWrfyK7i5yOwsnV-zUZu?usp=sharing). |
| `manuales/` | Manual de usuario y manual técnico. |
| `presentacion/` | Diapositivas de la sustentación. |
| `docs/` | Página web del proyecto (GitHub Pages). |

## Resultados de las pruebas (11/12/2026)

| Prueba | Resultado |
|---|---|
| CP-01 Correlación de tres fuentes | Captura, Visor de eventos y base con 0,005 a 0,015 s de diferencia. |
| CP-04 40 escenarios etiquetados | Detección del 100 %, 0 % de falsos positivos. |
| CP-05 Corte de HTTPS de 10 min | 30000 recibidos, 0 duplicados, 0 rechazados. |
| CP-06 Segundo factor y roles | 0 accesos indebidos. |
| CP-07 Respaldo y restauración | 13 tablas iguales; RTO de 3 s. |
| CP-08 Usabilidad | 5 de 5 participantes en menos de 120 s. |
| CP-09 Carga con el tablero abierto | p95 de 8,4 s desde el evento hasta el tablero. |

## Cómo correr las pruebas

```powershell
cd implementacion\codigo\6_ANL-RDP
python -m unittest discover -s pruebas -p "test_*.py"
```

Las pruebas que necesitan PostgreSQL se saltan si no hay base de prueba.

## Seguridad

El repositorio no tiene contraseñas, claves privadas, certificados ni archivos `pgpass`. Todas las cuentas son ficticias (`lab-02`, `ana.prueba`, `cp-a20`…) y las direcciones son las del laboratorio (10.20.x.x).
