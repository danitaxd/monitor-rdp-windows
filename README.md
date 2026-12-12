<h1 align="center">🖥️ Monitor de conexiones RDP en Windows</h1>

<p align="center">
  <b>¿Quién entró por Escritorio Remoto, desde dónde y con qué resultado?</b><br>
  Un sistema que une los registros de seguridad de Windows con el tráfico de red para responderlo en segundos y avisar cuando un acceso parece un ataque.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Windows%20Server-2022-0078D4?style=flat-square&logo=windows&logoColor=white" alt="Windows Server 2022">
  <img src="https://img.shields.io/badge/PowerShell-colector-5391FE?style=flat-square&logo=powershell&logoColor=white" alt="PowerShell">
  <img src="https://img.shields.io/badge/Python-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI">
  <img src="https://img.shields.io/badge/PostgreSQL-base%20de%20datos-336791?style=flat-square&logo=postgresql&logoColor=white" alt="PostgreSQL">
  <img src="https://img.shields.io/badge/Hyper--V-laboratorio-5E5E5E?style=flat-square&logo=microsoft&logoColor=white" alt="Hyper-V">
  <img src="https://img.shields.io/badge/TShark-captura%20de%20red-1679A7?style=flat-square&logo=wireshark&logoColor=white" alt="TShark">
</p>

<p align="center">
  <a href="https://danitaxd.github.io/monitor-rdp-windows/"><img src="https://img.shields.io/badge/SITIO%20WEB-Informe%2C%20manuales%20y%20resultados-6D4AE0?style=for-the-badge" alt="Sitio web del proyecto"></a>
</p>

<p align="center">
  <a href="documentos/Informe_Final_Unidad_III.pdf">📄 Informe final</a> ·
  <a href="documentos/Articulo_IMRD_Monitor_RDP.pdf">📰 Artículo</a> ·
  <a href="manuales/usuario/Manual_Usuario_Monitor_RDP.pdf">📘 Manual de usuario</a> ·
  <a href="manuales/tecnico/Manual_Tecnico_Monitor_RDP.pdf">🛠️ Manual técnico</a> ·
  <a href="presentacion/Sustentacion_Unidad_III.pdf">🎤 Presentación</a> ·
  <a href="documentos/Bitacora_Unidad_III.pdf">🗒️ Bitácora</a>
</p>

---

## 🎯 El problema

Windows y la red cuentan **dos mitades de la misma historia**, y no comparten un identificador:

- Los **eventos de Windows** (4624, 4625, 4778…) dicen *qué cuenta* entró y si lo logró, pero el inicio exitoso llega con el puerto en 0.
- El **tráfico de red** al puerto 3389 dice *desde qué IP y puerto* vino la conexión, pero no sabe qué cuenta era.

Unirlas a mano le tomó a cuatro personas una mediana de **6 min 16 s por conexión**, y solo dos de ellas acertaron el vínculo. Este proyecto lo hace solo, guarda la evidencia y explica cada alerta.

## ⚙️ Cómo funciona

```mermaid
flowchart TD
    A["🖥️ CLI-RDP<br/>cliente RDP"] -- "RDP 3389" --> B["🛡️ WIN-RDP<br/>servidor vigilado"]
    B -- "colector.ps1<br/>eventos + TShark" --> C["🔒 HTTPS mTLS<br/>cola en disco si cae la red"]
    C --> D["📥 ANL-RDP<br/>nginx + FastAPI"]
    D --> E[("🗄️ PostgreSQL")]
    E --> F["🔗 Correlador<br/>une evento y flujo"]
    F --> G["🚨 Reglas R-01 a R-07<br/>puntaje 0 a 100"]
    G --> H["📊 Tablero web<br/>contraseña + TOTP"]
```

1. **Captura.** En WIN-RDP, `colector.ps1` lee cada 5 s los eventos 4624, 4625, 4634, 4647, 4688 y 4778/4779, y captura el puerto 3389 con TShark.
2. **Envío seguro.** Manda los lotes por HTTPS con certificado de cliente (mTLS). Si la red se cae, los guarda en disco y los reenvía sin duplicar.
3. **Correlación.** En ANL-RDP, cada inicio de sesión busca su flujo de red entre 15 s antes y 5 s después. Con un solo candidato queda *confirmado*; con varios queda *pendiente* y se conservan todos: **no adivina**.
4. **Reglas y alertas.** Siete reglas (intentos fallidos seguidos, origen u horario inusual, posible movimiento lateral, entre otras) suman un puntaje de 0 a 100 y lo clasifican como Baja, Media, Alta o Crítica.
5. **Tablero.** Pide contraseña y un código TOTP del teléfono, y muestra a cada rol solo lo suyo: **analista**, **administrador de TI** o **responsable**.

## 🗺️ El laboratorio

Cuatro máquinas virtuales en Hyper-V, cuatro VLAN y ningún acceso a Internet. Todo el tráfico entre VLAN pasa por el firewall FW-RDP.

<p align="center">
  <img src="diseno/02_Topologia_de_red_final.png" alt="Topología del laboratorio" width="90%">
</p>

| Máquina | Sistema | Papel |
|---|---|---|
| **CLI-RDP** · 10.20.10.10 | Windows 11 | Cliente que se conecta por RDP |
| **WIN-RDP** · 10.20.20.10 | Windows Server 2022 | Servidor vigilado, con el colector |
| **ANL-RDP** · 10.20.30.10 | Windows Server 2022 | API, base de datos, reglas y tablero |
| **FW-RDP** | Windows Server 2022 + RRAS | Firewall y enrutamiento entre VLAN |
| **ADM-HV** · 10.20.40.10 | Windows 11 Pro | Anfitrión de Hyper-V y navegador del tablero |

## 📊 Resultados (11/12/2026)

<table align="center">
  <tr>
    <td align="center"><h2>100 %</h2>de ataques detectados</td>
    <td align="center"><h2>0 %</h2>de falsos positivos</td>
    <td align="center"><h2>8,4 s</h2>p95 del evento al tablero</td>
    <td align="center"><h2>3 s</h2>para restaurar la base</td>
  </tr>
</table>

| Prueba | Qué se midió | Resultado |
|---|---|---|
| CP-01 | Correlación de tres fuentes | Captura, Visor de eventos y base con 0,005 a 0,015 s de diferencia ✅ |
| CP-04 | 40 escenarios etiquetados | Detección del 100 %, 0 % de falsos positivos ✅ |
| CP-05 | Corte de HTTPS de 10 min | 30 000 recibidos, 0 duplicados, 0 rechazados ✅ |
| CP-06 | Segundo factor y roles | 0 accesos indebidos ✅ |
| CP-07 | Respaldo y restauración | 13 tablas iguales; RTO de 3 s ✅ |
| CP-08 | Usabilidad | 5 de 5 participantes en menos de 120 s ✅ |
| CP-09 | Carga con el tablero abierto | p95 de 8,4 s desde el evento hasta el tablero ✅ |

## 📁 Qué hay en el repositorio

| Carpeta | Contenido |
|---|---|
| 📄 [`documentos/`](documentos) | Informe final, artículo IMRD y bitácora de implementación, en PDF y Word. |
| 📘 [`manuales/`](manuales) | Manual de usuario (uso del tablero por rol) y manual técnico (instalación y operación). |
| 🎤 [`presentacion/`](presentacion) | Diapositivas de la sustentación de las Unidades II y III. |
| 🔎 [`investigacion/`](investigacion) | Planteamiento del problema y de la solución, y las fuentes en PDF por tema, con sus referencias en APA 7. |
| 📐 [`diseno/`](diseno) | Diagramas finales (arquitectura, red, despliegue, flujo de datos, secuencia RDP, entidad-relación y seguridad), el archivo draw.io y el prototipo de la Unidad II. |
| 🐍 [`implementacion/codigo/6_ANL-RDP`](implementacion/codigo/6_ANL-RDP) | Servidor: ingesta, correlador, reglas, tablero, usuarios y sus pruebas. |
| ⚡ [`implementacion/codigo/4.3_WIN-RDP_colector`](implementacion/codigo/4.3_WIN-RDP_colector) | Colector de WIN-RDP y sus pruebas Pester. |
| 🧪 [`implementacion/scripts/`](implementacion/scripts) | Pruebas CP-01 a CP-09, pruebas de conexión, scripts de FW-RDP y el que copia los cambios a las máquinas virtuales. |
| 🔐 [`implementacion/configuraciones/`](implementacion/configuraciones) | Creación de la CA y los certificados, de la base y de los permisos. El `nginx.conf` está junto al servidor, porque `iniciar_ingesta.bat` lo copia desde ahí. |
| 🧾 [`implementacion/evidencias/`](implementacion/evidencias) | Manifiesto SHA-256 de las capturas; las capturas están en el [Drive del equipo](https://drive.google.com/drive/folders/1V78DuOX1EpnoVWrfyK7i5yOwsnV-zUZu?usp=sharing). |
| 🌐 [`docs/`](docs) | Página web del proyecto (GitHub Pages). |

## ▶️ Cómo correr las pruebas

```powershell
cd implementacion\codigo\6_ANL-RDP
python -m unittest discover -s pruebas -p "test_*.py"
```

Las pruebas que necesitan PostgreSQL se saltan si no hay una base de prueba. Para instalar el laboratorio desde cero, sigue el [manual técnico](manuales/tecnico/Manual_Tecnico_Monitor_RDP.pdf).

## 🔒 Seguridad

El repositorio **no tiene** contraseñas, claves privadas, certificados ni archivos `pgpass`. Todas las cuentas son ficticias (`lab-02`, `ana.prueba`, `cp-a20`…) y las direcciones son las del laboratorio aislado (10.20.x.x).

## 👥 Equipo

**Sistemas Operativos I** · Escuela Profesional de Ingeniería de Sistemas · Universidad Privada de Tacna, 2026<br>
Docente: **Dr. Renzo Alberto Taco Coayla**

| | | |
|---|---|---|
| Piere Fabricio Carrillo Quenta | Dorian Avendaño Casapia | Mattias Alessandro Lupaca Calani |
| Dana Franco Ramos | Fabiana Del Pino | Leonel Rivera Chucuya |
