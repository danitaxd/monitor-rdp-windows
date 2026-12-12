# Monitor de conexiones RDP en Windows

Proyecto del curso Sistemas Operativos I, Escuela Profesional de Ingeniería de Sistemas, Universidad Privada de Tacna (2026).
Docente: Dr. Renzo Alberto Taco Coayla.

Sitio del proyecto: https://danitaxd.github.io/monitor-rdp-windows/

## De qué trata

Cuando alguien se conecta por Escritorio Remoto (RDP), Windows guarda la cuenta y si el inicio funcionó (eventos 4624, 4625, 4778…), pero el inicio exitoso llega con el puerto en 0. La captura de red tiene la IP y el puerto de origen, pero no la cuenta. Como no comparten un identificador, unirlas a mano nos tomó una mediana de 6 min 16 s por conexión.

El monitor junta las dos fuentes, decide qué conexión de red corresponde a cada inicio de sesión y genera alertas cuando un acceso parece un ataque.

## Cómo funciona

1. En WIN-RDP, `colector.ps1` lee cada 5 s los eventos 4624, 4625, 4634, 4647, 4688 y 4778/4779, y captura el puerto 3389 con TShark.
2. Envía los lotes por HTTPS con certificado de cliente (mTLS). Si la red se cae, los guarda en disco y los reenvía después.
3. En ANL-RDP, nginx recibe los lotes y la aplicación FastAPI los guarda en PostgreSQL.
4. El correlador busca el flujo de red de cada inicio de sesión entre 15 s antes y 5 s después. Si hay un solo candidato, queda confirmado; si hay varios, queda pendiente y se guardan todos.
5. Las reglas R-01 a R-07 dan un puntaje de 0 a 100 y crean las alertas (Baja, Media, Alta o Crítica).
6. El tablero web pide contraseña y un código TOTP, y cada rol (analista, administrador de TI o responsable) ve solo lo suyo.

## Laboratorio

Cuatro máquinas virtuales en Hyper-V, en cuatro VLAN y sin Internet. El tráfico entre VLAN pasa por FW-RDP.

![Topología del laboratorio](diseno/diagramas/02_Topologia_de_red_final.png)

| Máquina | Sistema | Papel |
|---|---|---|
| CLI-RDP (10.20.10.10) | Windows 11 | Cliente RDP |
| WIN-RDP (10.20.20.10) | Windows Server 2022 | Servidor vigilado, con el colector |
| ANL-RDP (10.20.30.10) | Windows Server 2022 | API, base de datos, reglas y tablero |
| FW-RDP | Windows Server 2022 + RRAS | Enrutamiento y filtros entre VLAN |
| ADM-HV (10.20.40.10) | Windows 11 Pro | Anfitrión de Hyper-V y navegador del tablero |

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

## Documentos

- [Informe final](documentos/Informe_Final_Unidad_III.pdf)
- [Artículo IMRD](documentos/Articulo_IMRD_Monitor_RDP.pdf)
- [Bitácora de implementación](documentos/Bitacora_Unidad_III.pdf)
- [Manual de usuario](manuales/usuario/Manual_Usuario_Monitor_RDP.pdf)
- [Manual técnico](manuales/tecnico/Manual_Tecnico_Monitor_RDP.pdf)
- [Presentación](presentacion/Sustentacion_Unidad_III.pdf)

Cada documento está también en Word, en la misma carpeta.

## Carpetas

| Carpeta | Qué hay |
|---|---|
| `documentos/` | Informe final, artículo y bitácora (sin códigos de alumno). |
| `manuales/` | Manual de usuario y manual técnico. |
| `presentacion/` | Diapositivas de las Unidades II y III. |
| `investigacion/` | Informe de investigación y diseño conceptual de la Unidad I, planteamiento del problema y de la solución, la matriz de revisión de fuentes (`matriz_revision.xlsx`) y los artículos en PDF por tema (`fuentes_bibliograficas/`) con sus referencias en APA 7. |
| `diseno/` | `arquitectura/` (arquitectura lógica, despliegue y seguridad), `diagramas/` (red, flujo de datos, secuencia RDP, entidad-relación y el archivo draw.io), `requerimientos/` (requisitos y matriz de trazabilidad), `plan_pruebas/` (casos CP-01 a CP-09 y métricas) y el prototipo de la Unidad II. |
| `implementacion/codigo/6_ANL-RDP` | Servidor: ingesta, correlador, reglas, tablero, usuarios y sus pruebas (`pruebas/`). |
| `implementacion/codigo/4.3_WIN-RDP_colector` | Colector de WIN-RDP y sus pruebas Pester. |
| `implementacion/scripts/` | Pruebas CP-01 a CP-09, pruebas de conexión, scripts de FW-RDP y el script que copia los cambios a las máquinas virtuales. |
| `implementacion/configuraciones/` | Creación de la CA y los certificados, de la base y de los permisos. El `nginx.conf` está junto al servidor, porque `iniciar_ingesta.bat` lo copia desde ahí. |
| `implementacion/evidencias/` | Manifiesto SHA-256 de las capturas. Las capturas están en el [Drive del equipo](https://drive.google.com/drive/folders/1V78DuOX1EpnoVWrfyK7i5yOwsnV-zUZu?usp=sharing). |
| `docs/` | Página web del proyecto (GitHub Pages). |

## Cómo correr las pruebas

```powershell
cd implementacion\codigo\6_ANL-RDP
python -m unittest discover -s pruebas -p "test_*.py"
```

Las pruebas que necesitan PostgreSQL se saltan si no hay base de prueba. Para instalar el laboratorio, ver el manual técnico.

## Seguridad

El repositorio no tiene contraseñas, claves privadas, certificados ni archivos `pgpass`. Las cuentas son ficticias (`lab-02`, `ana.prueba`, `cp-a20`…) y las direcciones son las del laboratorio (10.20.x.x).

## Integrantes

- Carrillo Quenta, Piere Fabricio
- Avendaño Casapia, Dorian
- Lupaca Calani, Mattias Alessandro
- Franco Ramos, Dana
- Del Pino, Fabiana
- Rivera Chucuya, Leonel
