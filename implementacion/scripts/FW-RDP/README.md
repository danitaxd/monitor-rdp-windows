# Scripts de FW-RDP

Se ejecutan en la laptop (anfitrión Hyper-V) con doble clic en el `.bat`, que pide permisos de administrador. Usan PowerShell Direct y piden la contraseña de FW-RDP en una ventana; no guardan contraseñas.

| Script | Qué hace |
|---|---|
| `diagnostico_firewall` | Solo lee: arranque de FW-RDP, estado de RRAS, reenvío por interfaz, eventos de RRAS y tres pruebas de conexión desde la laptop. |
| `E2.4_registro_bloqueo` | Evidencia 2.4: enciende el monitor de paquetes (pktmon) en FW-RDP, intenta laptop → WIN-RDP:3389 y muestra los descartes anotados. |
| `arrancar_rras` | Arranca RRAS si está detenido y comprueba que vuelva a filtrar. |
| `rras_inicio_sin_retraso` | Pone RRAS en inicio automático sin retraso, reinicia FW-RDP y mide si el 3389 queda abierto durante el arranque. |
| `rras_sin_reenvio_previo` | Cambio C-25: deja el reenvío desactivado en la configuración guardada para que solo RRAS lo active; reinicia FW-RDP, mide el arranque y vuelve atrás si RRAS no enruta. |

Resultado del 11/12/2026: con C-25, el puerto 3389 de WIN-RDP no quedó abierto en ningún momento del arranque. ANL-RDP:443 respondió cuando inició RRAS, unos 2 minutos después.
