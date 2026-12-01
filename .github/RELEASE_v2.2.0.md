## SRE Network Discovery v2.2.0 — Field Instrument Edition

Actualización enfocada en precisión de protocolo VoIP, captura nativa sin PowerShell mediante `pktmon`, detección de teléfonos IP en línea, endurecimiento de seguridad y rediseño visual de grado instrumento de campo.

---

### 🔧 ¿Qué se hizo y qué mejora respecto a v2.1.0?

| Área | En v2.1.0 (Anterior) | En v2.2.0 (Nuevo) |
| :--- | :--- | :--- |
| **Motor de Captura L2** | Solo `NetEventPacketCapture` invocando `powershell.exe` + lectura XML lenta con `Get-WinEvent`. | **Motor híbrido `pktmon` + PCAPNG en Go puro** (cero `powershell.exe`, captura incluso tramas descartadas por el stack) con fallback automático a ETW endurecido. |
| **Precisión VLAN de Voz** | Desplazamiento de bits incorrecto en LLDP-MED que reportaba valores erróneos (~`2456` en vez de `206`/`210`) y mapeo inválido de CDP `0x000C`. | **Decodificación exacta ANSI/TIA-1057** (`0x1FFE >> 1`, CoS `0x01C0 >> 6`, validación del flag `U`, precedencia estricta `appType=1 > appType=5 > Huawei 0x0FFF`) y CDP `0x000E`. |
| **Teléfonos IP en línea** | No distinguía si el vecino era un teléfono VoIP o un switch; silencio ante errores de ETW. | **Parseo de Capacidades (LLDP TLV 7 + CDP `0x0004`)**: identifica teléfonos IP, marca veredicto `WARN` y muestra guía clara en tarjeta, topología y reporte. |
| **Reconexión de Cable** | Condición de carrera entre el refresco de adaptadores (6s) y `/api/validate` (~7s en VLANs aisladas): al cambiar de cable había que reiniciar la app. | **Endpoint instantáneo `/api/carrier` (< 1 ms)** con monitor dedicado de 1s sin solapamiento: detecta desconexiones rápidas y dispara la auto-extracción al primer intento. |
| **Interfaz Visual** | Glassmorphism morado con canvas de 60 FPS en segundo plano, CSS roto en `.card-footer` y `user-select: none` global. | **Rediseño *Fluke / NetAlly Field Instrument***: Split-View mate `#0B0E11`, bordes nítidos de 1px, tipografía monospace tabular, 0% CPU ociosa y texto libremente seleccionable. |
| **Seguridad y Estabilidad** | Stored XSS potencial en `onclick` inline, endpoints `POST` sin verificación `Origin`, `tls.Config` sin `MinVersion`, temporales `.tmp.*` sin borrar y limpieza ETW global. | **Cero XSS inline** (`data-copy` + delegación de eventos), **protección CSRF/Origin (`403`)**, `MinVersion: TLS 1.2`, exportación atómica sin basura temporal y limpieza ETW limitada solo a `SREDiscovery-*`. |
| **Higiene del Repositorio** | Restos heredados de v1.0 Python (`main.py`, `discovery.py`, `pyproject.toml`, capturas de prueba y `.tmp.csv`). | **Repositorio 100% Go limpio**, verificado con `go test`, `gitleaks` (0 secretos) y `semgrep` (0 hallazgos). |

---

### 🚀 Detalle de Novedades

#### 1. Motor Híbrido `pktmon` (Primario) + ETW (Fallback)
- En Windows 10 (2004+) y Windows 11, la captura utiliza directamente **`pktmon.exe`** (nativo de Microsoft, sin drivers externos y sin lanzar `powershell.exe`), filtrando por EtherType `0x88cc` y MACs multicast LLDP/CDP, convirtiendo a `.pcapng` y parseando los bloques binarios en Go puro.
- Si el equipo no cuenta con `pktmon`, cae automáticamente al motor ETW con vinculación segura de adaptadores (`-ErrorAction Stop` en modo promiscuo con fallback limpio).

#### 2. Corrección Definitiva de Voice VLAN (LLDP-MED & CDP)
- Solucionado el bug de lectura bit a bit en **LLDP-MED Network Policy** (`00-12-BB` Subtype 2) que desplazaba los bits de VLAN 3 posiciones a la izquierda (produciendo valores ~`2456` en VLANs reales `206` / `210`).
- Se ignora correctamente el flag `U` (*Unknown Policy*) y se evita que TLVs propietarios sobrescriban políticas LLDP-MED válidas.

#### 3. Diagnóstico de Teléfonos IP y Reconexión Inmediata
- Si un equipo está conectado a través del puerto PC de un teléfono IP, la app ahora detecta la capacidad **Telephone (VoIP)** y advierte en ámbar que el teléfono bloquea las tramas LLDP `01:80:C2:00:00:0E` del switch.
- El nuevo monitor `/api/carrier` detecta desconexiones y reconexiones de cable en 1 segundo sin necesidad de reiniciar la herramienta entre puntos de red.

#### 4. Nueva Interfaz *Fluke / NetAlly Field Instrument*
- **Split-View:** Panel de control y telemetría de enlace a la izquierda; resultados, tarjetas Dual-VLAN, grafo de topología y JSON raw a la derecha.
- **3 Temas:** *Field Instrument Dark* (predeterminado), *High Contrast Field Lab* y *Clean Daylight Lab*.
- Ejecución silenciosa sin ventana de consola (`-H=windowsgui`) y cierre automático del servicio al cerrar la ventana.

---

### 📦 Instalación y Uso (Windows x64)

1. Descarga y descomprime **`sre-network-discovery-v2.2.0-windows-x64.zip`**.
2. Ejecuta **`sre-network-discovery.exe`** (solicitará elevación de Administrador para captura de Capa 2).
3. La interfaz de escritorio se abrirá automáticamente en modo silencioso.
4. Con **Auto-Extracción de datos** activa, conecta y desconecta cables libremente para ir acumulando puntos de red y exporta el reporte en **Markdown (formato cápsula para Outlook)**, **JSON** o **CSV**.
