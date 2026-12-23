# Vigía · Fase 0 — Plan de implementación

Estado: terminado el 2026-12-22 ([resultados](../spikes/RESUMEN.md)). Se conserva como registro: las casillas no se marcaron, y las rutas son las de entonces.

2026-11-10

> **Para quien lo ejecute (persona o agente):** SUB-SKILL OBLIGATORIA: usa `superpowers:subagent-driven-development` (recomendada) o `superpowers:executing-plans` para ejecutar este plan tarea a tarea. Los pasos llevan casillas (`- [ ]`) para el seguimiento.

**Objetivo:** responder con un número a las cinco preguntas técnicas que pueden invalidar el plan de Vigía, y dejar un repositorio con el esqueleto real compilando y CI en verde.

**Arquitectura:** dos mundos separados en el mismo repositorio. `spikes/` contiene cinco prototipos desechables, fuera del workspace de producto, cuyo único entregable es un informe con veredicto en `docs/spikes/`. El workspace de producto nace con los crates vacíos, un primer corte vertical real (protocolo → motor → reproducción de un fichero de captura → CLI → interfaz Tauri) hecho con TDD, y CI.

**Stack:** Rust 1.98 (toolchain MSVC) · Tauri 2 · React + TypeScript + Vite · `ferrisetw` 1.2 · `pcap` 2.5 · `etherparse` 0.21 · `windows` 0.62 · `windows-service` 0.8 · GitHub Actions.

**Spec:** [plan-de-accion.md](../plan-de-accion.md), secciones "Arquitectura" y "Fase 0". Quien ejecute lee ambos documentos.

## Estado real del entorno

Comprobado en esta máquina el 2026-11-10. Dos cosas faltan y son lo primero que resuelve la Tarea 1.

| Qué | Estado | Consecuencia |
| --- | --- | --- |
| Toolchain de Rust por defecto | `stable-x86_64-pc-windows-gnu` | Tauri en Windows necesita MSVC. Se fija MSVC **solo para la carpeta del repo**; el resto de tus proyectos sigue en GNU |
| Toolchain `stable-x86_64-pc-windows-msvc` | Instalado en rustup | Falta su enlazador, ver fila siguiente |
| Herramientas de compilación C++ de Visual Studio | **No instaladas** (solo está SSMS 21) | Hay que instalar Build Tools con la carga "Desarrollo para el escritorio con C++". Varios GB, pide administrador |
| SDK de Npcap | **No encontrado** | Hay que descargarlo de npcap.com para enlazar los spikes S2 |
| Npcap (runtime) | 1.10.6, servicio activo | Listo |
| Wireshark | Instalado (`dumpcap`, `tshark`, `capinfos` en `C:\Program Files\Wireshark`) | Se usa como referencia en S3 |
| WebView2 | 156.0.4314.58 | Listo |
| `pktmon` | `C:\Windows\system32\PktMon.exe` | Listo |
| Node / npm | 25.1.0 / 11.6.2 | Listo. No hay `pnpm`: se usa `npm` |
| CLI de Tauri | No instalada como `cargo tauri` | Se usa `@tauri-apps/cli` 2.x vía npm |
| `gh` | 2.103.3 | Listo |
| Sesión actual | **Sin privilegios de administrador** | Los pasos marcados **[ADMIN]** se ejecutan en una terminal elevada |

Los identificadores de eventos ETW que aparecen en las tareas S1–S3 se han leído del manifiesto de esta máquina, no de documentación.

## Restricciones globales

- Sistema objetivo: Windows 10 22H2 y Windows 11, x64.
- Toolchain: `stable-x86_64-pc-windows-msvc`, fijado con `rustup override` en la carpeta del repo. No se cambia el toolchain por defecto de la máquina.
- Tauri 2 estable. No se usa Tauri 3 (está en alfa).
- Gestor de paquetes del frontend: `npm`.
- Npcap nunca se empaqueta ni se redistribuye. Ningún crate de producto enlaza `wpcap.dll` en la Fase 0; solo los spikes.
- `spikes/` es un workspace aparte, excluido del de producto. Ningún crate de producto importa código de un spike.
- Cada spike termina con un informe `docs/spikes/Sx-*.md` con número medido, umbral y veredicto PASA o FALLA. Sin informe, el spike no está hecho.
- Todo programa de spike que necesite privilegios comprueba la elevación al arrancar y, si falta, sale con código 2 y el mensaje `Requiere terminal de administrador`.
- Nombres de crates: `vigia-protocol`, `vigia-dissect`, `vigia-filter`, `vigia-win`, `vigia-engine`, `vigia-cli`, `vigia-app`. `vigia-dissect` y `vigia-filter` llevan `#![forbid(unsafe_code)]`.
- Las pruebas del workspace de producto pasan sin administrador y sin Npcap.
- Mediciones de rendimiento siempre sobre binarios `--release`.
- Acciones que salen de la máquina o instalan software (instalar Build Tools, descargar el SDK de Npcap, crear el repositorio en GitHub, hacer push) se confirman contigo en el momento de ejecutarlas.

## Foco de revisión

Entradas que el plan de acción da por supuestas y que más probablemente muerdan a quien use el esqueleto. Cada una tiene su prueba en la tarea indicada.

1. **Fichero de captura cortado a mitad de un registro** (una captura interrumpida es lo normal): el motor entrega el resumen de lo que sí se pudo leer seguido de un evento de error `truncated`, igual que Wireshark abre la captura y avisa; no entra en pánico ni descarta lo leído. → Tarea 8.
2. **Línea que no es JSON o comando desconocido en el canal de protocolo**: se responde con un evento `bad_request` y el canal sigue atendiendo el siguiente comando. → Tarea 8.
3. **Versión de protocolo distinta entre interfaz y motor** (pasará en cuanto haya servicio y actualizaciones): error explícito `protocol_mismatch` visible en la interfaz, nunca un fallo silencioso. → Tareas 8 y 9.
4. **Captura sin paquetes**: resumen con 0 paquetes y marcas de tiempo nulas. → Tarea 8.
5. **Ruta con espacios y caracteres no ASCII** (`C:\Users\José\Mis capturas\a.pcap`, habitual en Windows en español): se abre correctamente. → Tarea 8.

## Estructura de archivos

```
vigia/
├─ Cargo.toml                    workspace de producto (excluye spikes/)
├─ deny.toml                     política de licencias y avisos de dependencias
├─ README.md                     cómo preparar el entorno y compilar
├─ .gitignore
├─ .github/workflows/ci.yml
├─ crates/
│  ├─ vigia-protocol/            comandos y eventos entre motor e interfaz (serde)
│  │  └─ tests/fixtures/messages.json   mensajes canónicos, contrato compartido con TypeScript
│  ├─ vigia-dissect/             vacío en Fase 0
│  ├─ vigia-filter/              vacío en Fase 0
│  ├─ vigia-win/                 vacío en Fase 0
│  ├─ vigia-engine/              trait PacketSource, reproducción desde fichero, Engine
│  └─ vigia-cli/                 `summary` y `pipe` (protocolo por stdin/stdout)
├─ app/                          proyecto Tauri (la carpeta `ui/` del plan de acción es `app/src/`)
│  ├─ src/                       React + TypeScript
│  └─ src-tauri/                 crate vigia-app
├─ spikes/                       DESECHABLE, workspace propio
│  ├─ Cargo.toml
│  ├─ s1-etw-usage/
│  ├─ s2-attribution/
│  ├─ s3-pktmon/
│  ├─ s4-ui-volume/              app Tauri de usar y tirar (también sirve a S5a)
│  ├─ s5-service/
│  └─ tools/                     scripts de medición compartidos
└─ docs/
   ├─ plan-de-accion.md          el plan de acción, movido aquí
   ├─ fase-0-plan.md             este documento, movido aquí
   └─ spikes/                    _PLANTILLA.md, S1…S5, RESUMEN.md
```

**Un ajuste respecto al plan de acción.** Su tabla de crates decía que `vigia-engine` depende de `vigia-win`. Se invierte: los traits de las fuentes de datos (`PacketSource` y los que vengan) se definen en `vigia-engine`, y `vigia-win` depende de `vigia-engine` para implementarlos. Así el motor no conoce ninguna API de Windows y el anfitrión (CLI, app, servicio) es quien conecta las piezas. El plan de acción ya está corregido.

## Calendario

Diez días laborables. Los spikes no dependen entre sí salvo S2, que reutiliza lo aprendido en S1.

| Día | Tarea |
| --- | --- |
| 1 (mañana) | 1 · Entorno y repositorio |
| 1 (tarde) – 2 | 2 · S1 uso por proceso |
| 3 – 4 | 3 · S2 paquete ↔ proceso |
| 5 – 6 | 4 · S3 captura sin Npcap (tope: 2 días) |
| 7 | 5 · S4 interfaz con volumen |
| 8 | 6 · S5 privilegios |
| 9 | 7 y 8 · Workspace y primer corte vertical |
| 10 | 9, 10 y 11 · App, CI y cierre |

---

### Task 1: Entorno y repositorio

**Archivos:**
- Crear: `vigia/.gitignore`, `vigia/README.md`, `vigia/spikes/Cargo.toml`, `vigia/docs/spikes/_PLANTILLA.md`
- Mover: `VIGIA-plan-de-accion.md` → `vigia/docs/plan-de-accion.md`, `VIGIA-fase-0-plan.md` → `vigia/docs/fase-0-plan.md`

**Interfaces:**
- Produce: repositorio git en `C:\Users\Juank\Proyectos\vigia` con MSVC activo en esa carpeta; SDK de Npcap en `C:\npcap-sdk`; variable de entorno de usuario `NPCAP_SDK_DIR=C:\npcap-sdk`; plantilla de informe de spike.

- [ ] **Paso 1 [ADMIN, con tu confirmación]: instalar las herramientas de compilación C++**

```powershell
winget install Microsoft.VisualStudio.2022.BuildTools --override "--passive --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

Verificación:

```powershell
& "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
```

Esperado: imprime una ruta (hoy no imprime nada).

- [ ] **Paso 2 [con tu confirmación]: descargar el SDK de Npcap**

Descargar el zip "Npcap SDK" desde la página oficial `https://npcap.com/#download` y extraerlo en `C:\npcap-sdk`. Después: `setx NPCAP_SDK_DIR C:\npcap-sdk`.

Verificación: `Test-Path C:\npcap-sdk\Lib\x64\wpcap.lib` devuelve `True`. La variable solo existe en terminales abiertas después de `setx`.

- [ ] **Paso 3: crear el repositorio y fijar MSVC solo en él**

```powershell
New-Item -ItemType Directory C:\Users\Juank\Proyectos\vigia; Set-Location C:\Users\Juank\Proyectos\vigia; git init -b main
rustup override set stable-x86_64-pc-windows-msvc
rustup component add rustfmt clippy --toolchain stable-x86_64-pc-windows-msvc
```

Verificación: dentro del repo, `rustc -vV` muestra `host: x86_64-pc-windows-msvc`; en `C:\Users\Juank\Proyectos`, sigue mostrando `x86_64-pc-windows-gnu`.

- [ ] **Paso 4: comprobar que MSVC enlaza**

```powershell
cargo new --bin "$env:TEMP\vigia-linktest"; cargo run --manifest-path "$env:TEMP\vigia-linktest\Cargo.toml" --target x86_64-pc-windows-msvc
```

Esperado: `Hello, world!`. Si falla con `link.exe not found`, el Paso 1 no terminó bien.

- [ ] **Paso 5: archivos base**

- `.gitignore`: `target/`, `node_modules/`, `dist/`, `*.etl`, `*.pcap`, `*.pcapng`, con la excepción `!crates/**/tests/fixtures/**`.
- `spikes/Cargo.toml`: workspace con `resolver = "3"`, `members = []` y `exclude = ["s4-ui-volume"]` (S4 es un proyecto Tauri con su propio `Cargo.toml`). Cada tarea de spike añade su crate a `members` al crearlo. Los comandos `cargo` de los spikes se ejecutan desde `spikes/`.
- `README.md`: una sección "Entorno" que repite los pasos 1 a 3 de esta tarea y avisa de que los pasos en vivo necesitan terminal elevada.
- `docs/spikes/_PLANTILLA.md` con exactamente estas secciones: título `# Sx — <pregunta>`; línea de contexto (fecha, CPU, RAM, compilación de Windows, adaptador de red, commit); `## Veredicto: PASA | FALLA`; `## Números` (tabla Métrica / Umbral / Medido); `## Cómo se midió` (comandos exactos); `## Hallazgos que afectan al diseño`; `## Decisión`.
- Mover los dos documentos de plan a `docs/`.

- [ ] **Paso 6: commit**

```bash
git add -A
git commit -m "chore: repositorio, entorno y plantilla de spikes"
```

---

### Task 2: S1 — uso de red por proceso con ETW

**Pregunta:** ¿ETW da bytes por proceso fiables desde Rust?

**Archivos:**
- Crear: `spikes/s1-etw-usage/Cargo.toml`, `spikes/s1-etw-usage/src/main.rs`, `docs/spikes/S1-uso-por-proceso.md`

**Datos fijados** (del manifiesto de esta máquina):
- Proveedor `Microsoft-Windows-Kernel-Network`, GUID `7DD42A49-5329-4832-8DFD-43D979153A88`, palabras clave `0x10` (IPv4) y `0x20` (IPv6): habilitar `0x30`.
- Eventos de datos: TCP enviado `10` (v4) y `26` (v6); TCP recibido `11` y `27`; UDP enviado `42` y `58`; UDP recibido `43` y `59`.
- Campos: `PID` (u32), `size` (u32), `daddr`, `saddr` (u32 en v4, 16 bytes en v6), `dport`, `sport` (u16 con tipo de salida *Port*, es decir, orden de red).

**Interfaces:**
- Produce: informe S1. La Tarea 3 reutiliza la forma de abrir la sesión y de leer estos campos.

- [ ] **Paso 1: escribir el programa**

Dependencias: `ferrisetw = "1.2"`, `windows = "0.62"`. Sesión ETW en tiempo real llamada `vigia-s1` con el proveedor anterior. Por cada evento de datos acumula `size` por PID, separando recibido/enviado y TCP/UDP, y por conexión (5-tupla). El nombre del proceso se resuelve con `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW` la primera vez que aparece el PID, y se guarda. Argumento `--seconds N` (por defecto 120).

Salida, una línea por segundo y PID, los 10 con más tráfico:

```
t=12 pid=4321 name=curl.exe rx_Bps=6250112 tx_Bps=4096
```

Al terminar:

```
TOTAL pid=4321 name=curl.exe rx_bytes=209890112 tx_bytes=51233 tcp_rx=209890112 udp_rx=0
CONN pid=4321 proto=tcp local=192.168.1.20:51544 remote=104.16.1.1:443 rx=209890112 tx=51233
EVENTS total=184223 lost=0 latency_ms_p50=310 latency_ms_p99=1040
```

`latency_ms` es la diferencia entre la marca de tiempo del evento y el momento en que llega al callback. `lost` es el contador de eventos perdidos de la sesión; si la librería no lo expone, se escribe `lost=no_disponible` y se anota en el informe.

- [ ] **Paso 2 [ADMIN]: medir contra una descarga de tamaño conocido**

Terminal A (elevada):

```powershell
cargo run --release -p s1-etw-usage -- --seconds 120
```

Terminal B, con `$URL` apuntando a un archivo de 100 MB o más accesible desde tu red:

```powershell
$p = Start-Process curl.exe -ArgumentList '-s','-o','NUL','-w','%{size_download}\n',$URL -NoNewWindow -PassThru -Wait; "PID $($p.Id)"
```

`curl` imprime los bytes exactos descargados. Error = `|rx_bytes del PID − size_download| / size_download`. Repetir tres veces.

- [ ] **Paso 3 [ADMIN]: comprobaciones cruzadas**

- La línea `CONN` de `curl` debe mostrar el puerto remoto real (443 u 80). Si muestra otro número, los puertos se están leyendo sin convertir del orden de red: corregir y anotar.
- Con una descarga de 30 segundos en el navegador, comparar `rx_Bps` y `tx_Bps` con el Monitor de recursos (`resmon` → Red → Procesos con actividad de red). Cubre envío y UDP/QUIC.
- Anotar el uso de CPU del propio spike durante la descarga (`Get-Process s1-etw-usage`).

- [ ] **Paso 4: informe y veredicto**

Rellenar `docs/spikes/S1-uso-por-proceso.md`. **PASA si** el error es menor del 5% en las tres descargas y el puerto remoto es correcto. Registrar además latencia p50/p99, eventos perdidos y CPU: alimentan el diseño de la atribución tardía.

**Si falla:** medio día para repetir con el NT Kernel Logger (`KernelTrace` de `ferrisetw` con el proveedor de red TCP/IP). Si tampoco pasa, parar y avisar: el producto pierde su base.

- [ ] **Paso 5: commit**

```bash
git add spikes/s1-etw-usage docs/spikes/S1-uso-por-proceso.md
git commit -m "spike(s1): uso de red por proceso con ETW"
```

---

### Task 3: S2 — unir cada paquete con su proceso

**Pregunta:** ¿se puede unir cada paquete de Npcap con su proceso?

**Archivos:**
- Crear: `spikes/s2-attribution/Cargo.toml`, `build.rs`, `src/main.rs`, `escenario.ps1`, `docs/spikes/S2-paquete-proceso.md`

**Datos fijados:**
- Además de los eventos de S1, los de conexión: intento `12` (v4) y `28` (v6); establecida `15` y `31`; cerrada `13` y `29`.
- ETW de este proveedor no tiene eventos ICMP: `ping` no es atribuible por esta vía y se contabiliza aparte.

**Interfaces:**
- Consume: la apertura de sesión y lectura de campos de la Tarea 2.
- Produce: informe S2 con cobertura por fuente (solo ETW, solo tabla, ambas) y latencia de atribución.

- [ ] **Paso 1: escribir el programa**

Dependencias: `pcap = "2.5"`, `etherparse = "0.21"`, `ferrisetw = "1.2"`, `windows = "0.62"`. `build.rs` emite `cargo:rustc-link-search=native=<NPCAP_SDK_DIR>\Lib\x64`.

Comportamiento:
- `--list` imprime los adaptadores de Npcap con sus direcciones. `--iface <nombre>` elige uno. `--seconds N`. `--sources etw|table|both` (por defecto `both`).
- Cada paquete se reduce con `etherparse` a una clave de flujo orientada desde este equipo: (protocolo, IP local, puerto local, IP remota, puerto remoto).
- Dos fuentes de dueño: los eventos ETW (clave completa → PID) y, al ver un flujo nuevo, una instantánea de `GetExtendedTcpTable` / `GetExtendedUdpTable` con como mucho una consulta cada 100 ms. La tabla UDP solo da extremo local.
- Atribución tardía: los paquetes de un flujo sin dueño quedan pendientes; cuando el flujo recibe PID cuentan como atribuidos. Al terminar se esperan 2 segundos y lo que siga sin dueño cuenta como no atribuido.
- Al final, para cada flujo TCP todavía vivo, se compara el PID obtenido por ETW con el de la tabla.

Salida final:

```
SCENARIO sources=both duration_s=90
PACKETS total=48211 attributed=47630 pct=98.79
TCP_BYTES total=412334556 attributed=412101200 pct=99.94
UDP_PACKETS total=3120 attributed=3051 pct=97.79
ICMP_PACKETS total=20
LATENCY_MS first_packet_to_pid p50=12 p95=480 max=1900
CROSSCHECK flows_compared=37 mismatches=0
UNATTRIBUTED 192.168.1.20:5353->224.0.0.251:5353/udp packets=14
```

`PACKETS` cuenta paquetes IP unicast TCP, UDP e ICMP con origen o destino en este equipo. `LATENCY_MS` es el tiempo entre el primer paquete de un flujo y el momento en que el flujo tiene PID.

- [ ] **Paso 2: escribir `escenario.ps1`**

Con las URL como parámetros al principio del script, ejecuta durante unos 90 segundos: abrir tres sitios en el navegador, una descarga con `curl.exe`, veinte consultas `Resolve-DnsName` a nombres distintos, `ping -n 10` a la puerta de enlace, y abrir un sitio que sirva HTTP/3 para generar QUIC.

- [ ] **Paso 3 [ADMIN]: medir tres veces, una por fuente**

```powershell
cargo run --release -p s2-attribution -- --iface "<adaptador>" --seconds 100 --sources both
```

En otra terminal, `.\escenario.ps1`. Repetir con `--sources etw` y `--sources table`.

- [ ] **Paso 4: informe y veredicto**

**PASA si**, con `both`: `PACKETS pct ≥ 95`, `TCP_BYTES pct ≥ 99` y `CROSSCHECK mismatches = 0` (se admiten discrepancias con PID 0 o 4, explicadas una a una). Registrar los tres resultados por fuente, la latencia p95 y la lista de no atribuidos clasificada por causa.

**Si falla:** el informe debe decir qué categoría de tráfico queda sin dueño. Con eso se decide si basta ajustar la consulta a la tabla o si hay que replantear la fuente.

- [ ] **Paso 5: commit**

```bash
git add spikes/s2-attribution docs/spikes/S2-paquete-proceso.md
git commit -m "spike(s2): atribución de paquetes a procesos"
```

---

### Task 4: S3 — captura nativa con pktmon, sin Npcap

**Pregunta:** ¿sirve pktmon en tiempo real como backend de captura nativo? **Tope de tiempo: 2 días.** Agotado el tope sin PASA, el veredicto es FALLA.

**Archivos:**
- Crear: `spikes/s3-pktmon/Cargo.toml`, `src/main.rs`, `docs/spikes/S3-captura-nativa.md`

**Datos fijados** (del manifiesto de esta máquina):
- Proveedor `Microsoft-Windows-PktMon`, GUID `4D4F80D9-C8BD-4D73-BB5B-19C90402C5AC`. Palabras clave: `Config=0x1`, `Rundown=0x2`, `NblParsed=0x4`, `NblInfo=0x8`, `Payload=0x10`.
- Evento `160` (paquete): `PktGroupId` u64, `PktNumber` u16, `AppearanceCount` u16, `DirTag` u16, `PacketType` u16, `ComponentId` u16, `EdgeId` u16, `FilterId` u16, `DropReason` u32, `DropLocation` u32, `OriginalPayloadSize` u16, `LoggedPayloadSize` u16, `Payload` binario.
- Evento `20` (inventario de componentes): `Id` u16, `Type` u16, `Name`, `Description`.
- Un mismo paquete aparece una vez por cada componente de la pila que atraviesa. Hay que quedarse con una sola aparición.

**Interfaces:**
- Produce: informe S3 y la decisión "backend nativo dentro o fuera de la Fase 3".

- [ ] **Paso 1 [ADMIN]: explorar a mano**

```powershell
pktmon filter remove
pktmon comp list
pktmon start --capture --comp nics --pkt-size 0 --flags 0x12 --file-name "$env:TEMP\vigia-s3.etl" --file-size 16
pktmon stop
```

Anotar en el informe: el identificador del componente que corresponde al adaptador físico, y si `pktmon start` falla cuando ya hay otra captura en marcha.

- [ ] **Paso 2: escribir el consumidor**

Dependencias: `ferrisetw = "1.2"`. Sesión ETW propia en tiempo real `vigia-s3` con el proveedor de PktMon y palabras clave `0x12`. Probar en este orden y parar en el primero que entregue eventos `160`:
1. Abrir la sesión propia y después ejecutar `pktmon start --capture` como en el Paso 1.
2. Lo mismo con nivel máximo y palabras clave `0x1F`.

Si ninguno entrega eventos `160`, FALLA.

Con eventos llegando: conservar solo los del componente del adaptador físico y un único `EdgeId`, y escribir cada `Payload` en un fichero pcap clásico `s3.pcap`. Averiguar con tráfico conocido qué valor de `DirTag` es entrada y cuál salida, y qué valores de `PacketType` aparecen. Al terminar imprime:

```
PACKETS written=… truncated=… (LoggedPayloadSize < OriginalPayloadSize)
EVENTS total=… lost=…
```

Al salir, por cualquier camino, ejecuta `pktmon stop`.

- [ ] **Paso 3 [ADMIN]: comparar con Npcap como referencia**

A la vez, durante una descarga limitada a 50 Mbit/s:

```powershell
& 'C:\Program Files\Wireshark\dumpcap.exe' -i <n> -f "tcp port 443" -w ref.pcapng
cargo run --release -p s3-pktmon
curl.exe -s -o NUL --limit-rate 6250k --max-time 60 $URL
```

Después, bytes TCP de la conexión de `curl` en cada fichero:

```powershell
& 'C:\Program Files\Wireshark\tshark.exe' -r ref.pcapng -q -z conv,tcp
& 'C:\Program Files\Wireshark\tshark.exe' -r s3.pcap -q -z conv,tcp
```

Pérdida = `1 − bytes_s3 / bytes_ref`. Si tu conexión no llega a 50 Mbit/s, medir al máximo disponible y anotarlo.

- [ ] **Paso 4 [ADMIN]: limpiar**

```powershell
pktmon stop; pktmon filter remove; pktmon status
```

Esperado: `pktmon status` indica que no hay captura en marcha.

- [ ] **Paso 5: informe y veredicto**

**PASA si** `truncated = 0`, la pérdida es menor del 1%, Wireshark abre `s3.pcap` sin errores, y hay dirección e interfaz por paquete. Anotar además CPU, eventos perdidos, y el comportamiento con otra captura de pktmon ya activa.

**Si falla:** la captura de paquetes exige Npcap. Se anota en `docs/plan-de-accion.md` (Fase 3 y tabla de riesgos) en la Tarea 11.

- [ ] **Paso 6: commit**

```bash
git add spikes/s3-pktmon docs/spikes/S3-captura-nativa.md
git commit -m "spike(s3): captura nativa con pktmon"
```

---

### Task 5: S4 — interfaz Tauri con un millón de filas

**Pregunta:** ¿aguanta Tauri una tabla de un millón de filas alimentada en vivo?

**Archivos:**
- Crear: `spikes/s4-ui-volume/` (proyecto Tauri), `spikes/tools/Measure-Tree.ps1`, `docs/spikes/S4-interfaz-volumen.md`

**Interfaces:**
- Produce: informe S4 y la decisión sobre el transporte (JSON o binario) y sobre el tope de filas de una tabla. La Tarea 6 añade a este mismo proyecto la prueba de elevación.

- [ ] **Paso 1: crear el proyecto**

```powershell
Set-Location spikes; npm create tauri-app@latest s4-ui-volume -- --template react-ts --manager npm --identifier com.vigia.spike --yes
```

Si alguna bandera ha cambiado: `npm create tauri-app@latest -- --help`. Añadir `@tanstack/react-virtual`.

- [ ] **Paso 2: motor falso en Rust**

Fila: `{ no: u64, ts_us: u64, src: String, dst: String, proto: String, len: u32, pid: u32, proc: String, info: String }`. Genera 20.000 filas por segundo hasta 1.000.000. Dos modos, elegibles desde la interfaz:

- **Ventana** (el diseño del plan de acción): las filas se quedan en Rust. Comandos `start_feed(on_total: Channel<u64>)`, que notifica el total 4 veces por segundo, y `get_rows(start: u64, count: u32) -> Vec<Row>`.
- **Empuje**: `start_push(on_batch: Channel<Vec<Row>>)` envía lotes de 1.000 filas cada 50 ms y la interfaz guarda todas.

- [ ] **Paso 3: tabla y medidor**

Tabla virtualizada de 9 columnas, filas de 24 px, `overscan` de 10. En modo ventana, caché de páginas de 200 filas y fila vacía mientras llega la página. Un medidor basado en `requestAnimationFrame` registra la duración de cada fotograma y, al pulsar "Informe", muestra un JSON con: `frames`, `pct_frames_le_20ms`, `max_frame_ms`, `blank_row_frames` (fotogramas con alguna fila visible aún sin datos), `get_rows_ms_p50`, `get_rows_ms_p95`. Dos botones de prueba: "Seguir cola" (pegado al final mientras crece) y "Barrido" (recorre de la primera a la última fila en 10 segundos).

`spikes/tools/Measure-Tree.ps1 -Name s4-ui-volume` suma la memoria privada del proceso y de todos sus descendientes (los procesos de WebView2 son hijos) y la imprime en MB.

- [ ] **Paso 4: medir en release**

```powershell
npm run tauri build -- --no-bundle
.\src-tauri\target\release\s4-ui-volume.exe
```

En cada modo: "Seguir cola" hasta el millón, luego "Barrido", luego "Informe" y `Measure-Tree.ps1`. Anotar la frecuencia de refresco del monitor.

- [ ] **Paso 5: informe y veredicto**

**PASA si**, en modo ventana con 1.000.000 de filas: `pct_frames_le_20ms ≥ 95` durante el barrido y memoria total menor de 300 MB. Registrar los números del modo empuje aunque no decidan el veredicto, y hasta cuántas filas de 24 px funciona el desplazamiento antes de topar con la altura máxima de un elemento del navegador.

**Si falla:** repetir con lotes binarios en lugar de JSON. Si tampoco, parar y avisar: habría que replantear la interfaz nativa.

- [ ] **Paso 6: commit**

```bash
git add spikes/s4-ui-volume spikes/tools docs/spikes/S4-interfaz-volumen.md
git commit -m "spike(s4): tabla de un millón de filas en Tauri"
```

---

### Task 6: S5 — privilegios, servicio y named pipe

**Pregunta:** ¿cómo se eleva en desarrollo y cómo se separará en producción?

**Archivos:**
- Modificar: `spikes/s4-ui-volume/src-tauri/build.rs`, `spikes/s4-ui-volume/src-tauri/Cargo.toml` (feature `elevated`), un comando `is_elevated`
- Crear: `spikes/s4-ui-volume/src-tauri/elevated.manifest`, `spikes/s5-service/Cargo.toml`, `spikes/s5-service/src/bin/svc.rs`, `spikes/s5-service/src/bin/client.rs`, `docs/spikes/S5-privilegios.md`

**Interfaces:**
- Produce: informe S5 con dos decisiones: modo de elevación en desarrollo y en la versión previa al servicio, y la lista de control de acceso de partida para el pipe.

- [ ] **Paso 1: app Tauri elevada (S5a)**

Con la feature `elevated`, `build.rs` incrusta `elevated.manifest` mediante `tauri_build::WindowsAttributes::new().app_manifest(...)`. El manifiesto pide `requireAdministrator` y conserva la dependencia de Common Controls 6 que Tauri necesita. El comando `is_elevated() -> bool` consulta `TokenElevation` del proceso y la interfaz lo muestra.

- [ ] **Paso 2: probar los cuatro arranques y anotar qué pasa en cada uno**

| Arranque | Qué se anota |
| --- | --- |
| Doble clic en el `.exe` compilado con `--features elevated` | ¿Aparece UAC? ¿La ventana y WebView2 funcionan? ¿`is_elevated` es `true`? |
| `cargo run --features elevated` desde terminal sin elevar | Mensaje de error exacto |
| `npm run tauri dev -- --features elevated` desde terminal sin elevar | Mensaje de error exacto |
| Los dos anteriores desde terminal elevada **[ADMIN]** | ¿Funcionan? ¿Recarga en caliente? ¿Se puede arrastrar un fichero del Explorador a la ventana? |

- [ ] **Paso 3: servicio y cliente (S5b)**

Dependencias: `windows-service = "0.8"`, `tokio` (named pipes de Windows), `windows = "0.62"`, `serde_json`.

- `svc.exe`: servicio `VigiaSpike`. Crea el pipe `\\.\pipe\vigia-spike` con un descriptor de seguridad dado por argumento en formato SDDL. Protocolo: JSON delimitado por saltos de línea. A `{"cmd":"ping","seq":N}` responde `{"evt":"pong","seq":N,"user":"<cuenta del servicio>"}`. A `{"cmd":"stream","bytes":N}` responde con N bytes en tramas de 64 KB.
- `client.exe`: `ping --count 1000` imprime `rtt_us p50=… p99=…`; `stream --bytes 104857600` imprime `MB_per_s=…`. Si la conexión se deniega imprime `DENEGADO (error 5)` y sale con código 3.

- [ ] **Paso 4 [ADMIN]: instalar, medir con dos listas de acceso, desinstalar**

```powershell
sc.exe create VigiaSpike binPath= "<ruta absoluta>\svc.exe --sddl D:(A;;GA;;;SY)(A;;GA;;;BA)" start= demand
sc.exe start VigiaSpike
```

Con esa lista (solo SYSTEM y Administradores): ejecutar `client.exe ping` desde terminal elevada y desde terminal sin elevar. Después, recrear el servicio añadiendo a la lista el SID de tu usuario (`whoami /user`) con lectura y escritura, y repetir ambas pruebas más `client.exe stream`.

Limpieza obligatoria:

```powershell
sc.exe stop VigiaSpike; sc.exe delete VigiaSpike; sc.exe query VigiaSpike
```

Esperado en la última: error 1060 (el servicio no existe).

- [ ] **Paso 5: informe y veredicto**

**PASA si** la app elevada funciona con WebView2 y el cliente intercambia mensajes con el servicio. El informe incluye: la tabla del Paso 2; una tabla de 2 listas × 2 clientes con PERMITIDO o DENEGADO; latencia p50/p99 y MB/s del pipe; y las dos decisiones (modo de elevación en desarrollo; lista de acceso de partida).

- [ ] **Paso 6: commit**

```bash
git add spikes/s4-ui-volume spikes/s5-service docs/spikes/S5-privilegios.md
git commit -m "spike(s5): elevación, servicio y named pipe"
```

---

### Task 7: Workspace de producto

**Archivos:**
- Crear: `Cargo.toml`, `deny.toml`, `crates/vigia-{protocol,dissect,filter,win,engine,cli}/Cargo.toml` y su `src/lib.rs` o `src/main.rs`

**Interfaces:**
- Produce: workspace que compila; seis crates con los nombres de las restricciones globales; política de dependencias.

- [ ] **Paso 1: `Cargo.toml` raíz**

```toml
[workspace]
resolver = "3"
members = ["crates/*"]
exclude = ["spikes"]

[workspace.package]
version = "0.0.0"
edition = "2024"
publish = false
```

La Tarea 9 añade `"app/src-tauri"` a `members`.

- [ ] **Paso 2: los seis crates**

Todos heredan `version`, `edition` y `publish` del workspace. `vigia-cli` es binario; el resto, librerías. `vigia-dissect/src/lib.rs` y `vigia-filter/src/lib.rs` contienen únicamente `#![forbid(unsafe_code)]`. Dependencias entre ellos: `vigia-engine` → `vigia-protocol`, `vigia-dissect`, `vigia-filter`; `vigia-win` → `vigia-engine`; `vigia-cli` → `vigia-engine`, `vigia-protocol`.

- [ ] **Paso 3: `deny.toml`**

```toml
[advisories]
yanked = "deny"

[licenses]
allow = ["MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Unicode-3.0", "Zlib", "MPL-2.0", "CC0-1.0", "0BSD", "BSL-1.0"]
confidence-threshold = 0.9

[licenses.private]
ignore = true

[bans]
multiple-versions = "warn"

[sources]
unknown-registry = "deny"
unknown-git = "deny"
```

La lista solo se amplía después de leer la licencia nueva. Es deliberadamente permisiva porque el modelo de licencia del producto sigue abierto.

- [ ] **Paso 4: verificar**

```powershell
cargo build --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all --check
```

Esperado: las tres terminan sin errores ni avisos.

- [ ] **Paso 5: commit**

```bash
git add Cargo.toml Cargo.lock deny.toml crates
git commit -m "chore: workspace de producto con los seis crates"
```

---

### Task 8: Primer corte vertical — protocolo, motor, reproducción y CLI

**Archivos:**
- Crear: `crates/vigia-protocol/src/lib.rs`, `crates/vigia-protocol/tests/contract.rs`, `crates/vigia-protocol/tests/fixtures/messages.json`
- Crear: `crates/vigia-engine/src/lib.rs`, `crates/vigia-engine/src/source.rs`, `crates/vigia-engine/src/replay.rs`, `crates/vigia-engine/tests/common/mod.rs`, `crates/vigia-engine/tests/replay.rs`, `crates/vigia-engine/tests/engine.rs`
- Crear: `crates/vigia-cli/src/main.rs`, `crates/vigia-cli/tests/cli.rs`

**Interfaces:**
- Produce, en `vigia-protocol`:

```rust
pub const PROTOCOL_VERSION: u32 = 1;

#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    Hello { protocol: u32 },
    OpenCapture { path: String },
}

#[serde(tag = "evt", rename_all = "snake_case")]
pub enum Event {
    Welcome { protocol: u32, engine_version: String },
    CaptureSummary { packets: u64, bytes: u64, first_ts_us: Option<u64>, last_ts_us: Option<u64> },
    Error { code: ErrorCode, message: String },
}

#[serde(rename_all = "snake_case")]
pub enum ErrorCode { BadRequest, ProtocolMismatch, NotFound, BadFormat, Truncated, Io }
```

Los tres derivan `Debug, Clone, PartialEq, Serialize, Deserialize`. Los `u64` viajan como números JSON; es válido mientras no pasen de 2^53, lo que cubre marcas de tiempo en microsegundos y contadores de bytes.

- Produce, en `vigia-engine`:

```rust
// source.rs
pub enum LinkType { Ethernet, RawIp, Other(u32) }
pub struct RawPacket { pub ts_us: u64, pub orig_len: u32, pub data: Vec<u8> }
pub enum SourceError { BadFormat, Truncated, Io(std::io::Error) }
pub trait PacketSource {
    fn link_type(&self) -> LinkType;
    fn next_packet(&mut self) -> Result<Option<RawPacket>, SourceError>;
}

// replay.rs
pub struct PcapFileSource<R: std::io::Read> { /* privado */ }
impl PcapFileSource<std::io::BufReader<std::fs::File>> {
    pub fn open(path: &std::path::Path) -> Result<Self, SourceError>;
}
impl<R: std::io::Read> PcapFileSource<R> {
    pub fn from_reader(reader: R) -> Result<Self, SourceError>;
}
impl<R: std::io::Read> PacketSource for PcapFileSource<R> { /* … */ }

// lib.rs
pub struct Engine { /* privado */ }
impl Engine {
    pub fn new() -> Self;
    pub fn handle(&mut self, cmd: vigia_protocol::Command) -> Vec<vigia_protocol::Event>;
}
```

`Engine` implementa también `Default`. `PcapFileSource` reconoce pcap clásico y pcapng por sus primeros bytes. Con varias interfaces en un pcapng, `link_type` es el de la primera. `bytes` del resumen es la suma de `orig_len`.

- [ ] **Paso 1: mensajes canónicos y prueba de contrato (falla)**

`messages.json`:

```json
{
  "commands": [
    {"cmd":"hello","protocol":1},
    {"cmd":"open_capture","path":"C:\\capturas\\a.pcapng"}
  ],
  "events": [
    {"evt":"welcome","protocol":1,"engine_version":"0.0.0"},
    {"evt":"capture_summary","packets":3,"bytes":1616,"first_ts_us":1000000,"last_ts_us":2250000},
    {"evt":"capture_summary","packets":0,"bytes":0,"first_ts_us":null,"last_ts_us":null},
    {"evt":"error","code":"protocol_mismatch","message":"protocolo 2, se esperaba 1"}
  ]
}
```

`tests/contract.rs`:

```rust
#[test] fn every_fixture_command_roundtrips()   // deserializa y reserializa: mismo serde_json::Value
#[test] fn every_fixture_event_roundtrips()
#[test] fn unknown_command_is_rejected()        // {"cmd":"nope"} → Err
#[test] fn hello_serializes_exactly() {
    assert_eq!(serde_json::to_string(&Command::Hello { protocol: 1 }).unwrap(), r#"{"cmd":"hello","protocol":1}"#);
}
```

- [ ] **Paso 2: ejecutar y ver que falla**

`cargo test -p vigia-protocol` → falla al compilar: `Command` no existe.

- [ ] **Paso 3: implementar los tipos de `vigia-protocol`** según el bloque de Interfaces.

- [ ] **Paso 4: ejecutar y ver que pasa**

`cargo test -p vigia-protocol` → 4 pruebas en verde.

- [ ] **Paso 5: pruebas de la reproducción desde fichero (fallan)**

`tests/common/mod.rs` ofrece dos constructores en memoria, sin ficheros binarios en el repo:

```rust
pub fn pcap_bytes(packets: &[(u64 /* ts_us */, usize /* longitud */)]) -> Vec<u8>;    // pcap clásico, Ethernet, microsegundos
pub fn pcapng_bytes(packets: &[(u64, usize)]) -> Vec<u8>;                             // SHB + IDB + un EPB por paquete
pub const THREE: &[(u64, usize)] = &[(1_000_000, 60), (1_000_500, 1514), (2_250_000, 42)];
```

`tests/replay.rs`:

```rust
#[test] fn reads_all_packets_in_order() {
    // from_reader(pcap_bytes(THREE)): link_type Ethernet;
    // ts_us = [1_000_000, 1_000_500, 2_250_000]; data.len() = [60, 1514, 42]; después Ok(None)
}
#[test] fn reads_pcapng()                         // mismos asertos con pcapng_bytes(THREE)
#[test] fn empty_capture_yields_none()            // pcap_bytes(&[]) → Ok(None) a la primera
#[test] fn truncated_file_is_an_error_not_a_panic() {
    // pcap_bytes(THREE) sin sus últimos 10 bytes: dos Ok(Some(_)) y luego Err(SourceError::Truncated)
}
#[test] fn non_capture_bytes_are_bad_format()     // b"hola mundo" → Err(SourceError::BadFormat)
```

- [ ] **Paso 6: ejecutar y ver que fallan**

`cargo test -p vigia-engine --test replay` → falla al compilar: `PcapFileSource` no existe.

- [ ] **Paso 7: implementar `source.rs` y `replay.rs`**

Lectura con el crate `pcap-file` en su versión 2 estable (la 3.0 es candidata, no se usa). Todo error de formato de la librería se traduce a `BadFormat`, un fin de fichero inesperado a `Truncated`, y el resto de errores de E/S a `Io`.

- [ ] **Paso 8: ejecutar y ver que pasan**

`cargo test -p vigia-engine --test replay` → 5 pruebas en verde.

- [ ] **Paso 9: pruebas del motor (fallan)**

`tests/engine.rs`:

```rust
#[test] fn hello_with_matching_protocol_is_welcomed() {
    // handle(Hello { protocol: 1 }) == [Welcome { protocol: 1, engine_version: env!("CARGO_PKG_VERSION") }]
}
#[test] fn hello_with_other_protocol_is_a_mismatch()   // Hello { protocol: 2 } → [Error { code: ProtocolMismatch, .. }]
#[test] fn open_capture_summarizes() {
    // THREE escrito en un fichero temporal →
    // [CaptureSummary { packets: 3, bytes: 1616, first_ts_us: Some(1_000_000), last_ts_us: Some(2_250_000) }]
}
#[test] fn open_empty_capture_has_null_timestamps()    // packets: 0, bytes: 0, None, None
#[test] fn open_missing_file_is_not_found()            // code: NotFound
#[test] fn open_truncated_capture_reports_summary_then_truncated() {
    // THREE sin sus últimos 10 bytes →
    // [CaptureSummary { packets: 2, bytes: 1574, first_ts_us: Some(1_000_000), last_ts_us: Some(1_000_500) },
    //  Error { code: Truncated, .. }]
}
#[test] fn open_path_with_spaces_and_accents() {
    // directorio temporal "Mis capturas ñ" / "captura de José.pcap" → mismo resumen que open_capture_summarizes
}
```

- [ ] **Paso 10: ejecutar y ver que fallan**

`cargo test -p vigia-engine --test engine` → falla al compilar: `Engine` no existe.

- [ ] **Paso 11: implementar `Engine`** según el bloque de Interfaces. `handle` es síncrono y lee el fichero entero.

- [ ] **Paso 12: ejecutar y ver que pasan**

`cargo test -p vigia-engine` → 12 pruebas en verde.

- [ ] **Paso 13: pruebas de la CLI (fallan)**

Dos subcomandos, sin librería de argumentos:
- `vigia-cli summary <ruta>` imprime una línea `packets=3 bytes=1616 first=1.000000 last=2.250000` (con `first=- last=-` si no hay paquetes) y sale con 0; ante un error imprime `error: <code>: <message>` por la salida de error y sale con 1.
- `vigia-cli pipe` lee un comando JSON por línea de la entrada estándar y escribe un evento JSON por línea en la salida estándar, hasta el fin de la entrada.

`tests/cli.rs`, lanzando `env!("CARGO_BIN_EXE_vigia-cli")`:

```rust
#[test] fn summary_prints_one_line()             // salida == "packets=3 bytes=1616 first=1.000000 last=2.250000\n", código 0
#[test] fn summary_of_missing_file_exits_1()     // salida de error empieza por "error: not_found:", código 1
#[test] fn pipe_answers_hello() {
    // entrada: {"cmd":"hello","protocol":1}\n
    // primera línea de salida == {"evt":"welcome","protocol":1,"engine_version":"0.0.0"}
}
#[test] fn pipe_survives_garbage() {
    // entrada: "esto no es json\n" + {"cmd":"nope"}\n + {"cmd":"hello","protocol":1}\n
    // salida: tres líneas; las dos primeras con "code":"bad_request", la tercera "evt":"welcome"
}
```

- [ ] **Paso 14: ejecutar y ver que fallan**

`cargo test -p vigia-cli` → las 4 fallan: el binario no reconoce los subcomandos.

- [ ] **Paso 15: implementar `main.rs`** con los dos subcomandos descritos en el Paso 13.

- [ ] **Paso 16: ejecutar y ver que pasan**

`cargo test -p vigia-cli` → 4 pruebas en verde.

- [ ] **Paso 17: comprobación manual contra Wireshark**

Guardar una captura real de unos segundos desde Wireshark como `real.pcapng` y comparar:

```powershell
cargo run -p vigia-cli -- summary real.pcapng
& 'C:\Program Files\Wireshark\capinfos.exe' -c real.pcapng
```

Esperado: el mismo número de paquetes. Es la red de seguridad de que los constructores de prueba en memoria no comparten un error con el lector.

- [ ] **Paso 18: commit**

```bash
git add crates
git commit -m "feat: protocolo v1, reproducción desde fichero y CLI"
```

---

### Task 9: Carcasa Tauri conectada al motor

**Archivos:**
- Crear: `app/` (proyecto Tauri), `app/src/protocol.ts`, `app/src/engine.ts`, `app/src/App.tsx`, `app/src/App.test.tsx`, `app/src/protocol.test.ts`, `app/eslint.config.js`
- Modificar: `Cargo.toml` raíz (añadir `"app/src-tauri"` a `members`), `app/src-tauri/Cargo.toml` (nombre `vigia-app`, dependencias `vigia-engine` y `vigia-protocol`), `app/src-tauri/src/lib.rs`, `app/package.json`

**Interfaces:**
- Consume: `Engine::handle`, `Command`, `Event`, `PROTOCOL_VERSION` y `messages.json` de la Tarea 8.
- Produce: comando Tauri `engine_command(cmd: Command) -> Vec<Event>`; en TypeScript, `send(cmd: Command): Promise<Event[]>` y `isEvent(x: unknown): x is Event`.

- [ ] **Paso 1: crear el proyecto y unirlo al workspace**

```powershell
npm create tauri-app@latest app -- --template react-ts --manager npm --identifier com.vigia.app --yes
```

El identificador es provisional, igual que el nombre. Borrar el `Cargo.lock` y el `target/` propios de `app/src-tauri` para que use los del workspace. El modo de elevación en desarrollo es el que decidió S5; si S5 no dio motivo para otra cosa, manifiesto por defecto y terminal elevada cuando haga falta.

- [ ] **Paso 2: scripts del frontend**

Añadir `vitest`, `@testing-library/react`, `jsdom`, `eslint` con `typescript-eslint` y `eslint-plugin-react-hooks`. En `package.json`: `"lint": "eslint ."`, `"typecheck": "tsc --noEmit"`, `"test": "vitest run"`.

- [ ] **Paso 3: prueba de contrato en TypeScript (falla)**

`protocol.test.ts` carga con `readFileSync` el fichero `../../crates/vigia-protocol/tests/fixtures/messages.json` (ruta relativa a `app/src/`) en `fixture`:

```ts
it('acepta todos los eventos canónicos', () => { for (const e of fixture.events) expect(isEvent(e)).toBe(true) })
it('rechaza un evento desconocido', () => { expect(isEvent({ evt: 'nope' })).toBe(false) })
it('la versión coincide con la de Rust', () => { expect(PROTOCOL_VERSION).toBe(fixture.commands[0].protocol) })
```

- [ ] **Paso 4: ejecutar y ver que falla**

`npm test` → falla: `isEvent` no existe.

- [ ] **Paso 5: implementar `protocol.ts`**: tipos `Command`, `Event`, `ErrorCode` como uniones discriminadas que reflejan uno a uno los de Rust, `PROTOCOL_VERSION = 1` e `isEvent`.

- [ ] **Paso 6: pruebas de `App` (fallan)**

`App.test.tsx`, con `@tauri-apps/api/core` simulado:

```ts
it('muestra la versión del motor', async () => {
  // invoke resuelve [{ evt: 'welcome', protocol: 1, engine_version: '0.0.0' }]
  expect(await screen.findByText('Motor 0.0.0 · protocolo 1')).toBeInTheDocument()
})
it('muestra el error del motor', async () => {
  // invoke resuelve [{ evt: 'error', code: 'protocol_mismatch', message: 'protocolo 2, se esperaba 1' }]
  expect(await screen.findByRole('alert')).toHaveTextContent('Error del motor: protocolo 2, se esperaba 1')
})
it('avisa si no hay motor', async () => {
  // invoke rechaza
  expect(await screen.findByRole('alert')).toHaveTextContent('No se pudo contactar con el motor')
})
```

`npm test` → las tres fallan: `App` todavía es la plantilla.

- [ ] **Paso 7: implementar `engine.ts`, `App.tsx` y el comando Rust**

```rust
#[tauri::command]
fn engine_command(cmd: vigia_protocol::Command, engine: tauri::State<'_, std::sync::Mutex<vigia_engine::Engine>>) -> Vec<vigia_protocol::Event>
```

`App` envía `Hello { protocol: PROTOCOL_VERSION }` al montarse y pinta una de las tres salidas de las pruebas. Se elimina el contenido de ejemplo de la plantilla.

- [ ] **Paso 8: ejecutar todo**

```powershell
Set-Location app; npm run lint; npm run typecheck; npm test; npm run build; Set-Location ..
cargo clippy --workspace --all-targets -- -D warnings; cargo test --workspace
```

Esperado: todo en verde. `npm run build` va antes que los comandos de cargo porque el crate de Tauri necesita que exista `app/dist` para compilar.

- [ ] **Paso 9: verlo funcionar**

`npm run tauri dev` dentro de `app/`. Esperado: una ventana con el texto `Motor 0.0.0 · protocolo 1`.

- [ ] **Paso 10: commit**

```bash
git add -A
git commit -m "feat: carcasa Tauri conectada al motor"
```

---

### Task 10: Integración continua

**Archivos:**
- Crear: `.github/workflows/ci.yml`

- [ ] **Paso 1: escribir el flujo**

```yaml
name: ci
on:
  push:
    branches: [main]
  pull_request:

jobs:
  check:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 24
          cache: npm
          cache-dependency-path: app/package-lock.json
      - uses: dtolnay/rust-toolchain@stable
        with:
          components: rustfmt, clippy
      - uses: Swatinem/rust-cache@v2
      - run: npm ci
        working-directory: app
      - run: npm run lint
        working-directory: app
      - run: npm run typecheck
        working-directory: app
      - run: npm test
        working-directory: app
      - run: npm run build
        working-directory: app
      - run: cargo fmt --all --check
      - run: cargo clippy --workspace --all-targets -- -D warnings
      - run: cargo test --workspace

  deny:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: EmbarkStudios/cargo-deny-action@v2
```

`deny` va en Linux porque esa acción solo corre ahí; comprueba el grafo completo de dependencias igualmente. Usar la última versión mayor disponible de cada acción.

- [ ] **Paso 2 [con tu confirmación]: crear el repositorio remoto privado y subir**

```powershell
gh repo create vigia --private --source . --push
```

El nombre es provisional y el repositorio, privado.

- [ ] **Paso 3: verificar**

```powershell
gh run watch
```

Esperado: los trabajos `check` y `deny` terminan en verde. Si `deny` rechaza una licencia, leerla y decidir si entra en la lista de `deny.toml`; no ampliar la lista a ciegas.

- [ ] **Paso 4: commit** (si hubo correcciones)

```bash
git add -A
git commit -m "ci: comprobaciones de Rust, frontend y dependencias"
git push
```

---

### Task 11: Cierre de la Fase 0

**Archivos:**
- Crear: `docs/spikes/RESUMEN.md`
- Modificar: `docs/plan-de-accion.md`
- Eliminar: `spikes/` (queda en el historial, bajo una etiqueta)

- [ ] **Paso 1: resumen de decisiones**

`docs/spikes/RESUMEN.md` con una tabla de cinco filas y estas columnas: Spike, Veredicto, Número principal, Decisión tomada. Las decisiones que tienen que quedar escritas:

| Spike | Decisión que cierra |
| --- | --- |
| S1 | Fuente de uso por proceso: proveedor de manifiesto o NT Kernel Logger |
| S2 | Fuentes de atribución que usará el motor, y latencia que la interfaz debe tolerar |
| S3 | Backend de captura nativo: entra en la Fase 3 o la captura exige Npcap |
| S4 | Transporte de filas (JSON o binario) y tope de filas por tabla |
| S5 | Modo de elevación en desarrollo y lista de acceso de partida del pipe |

- [ ] **Paso 2: actualizar el plan de acción**

En `docs/plan-de-accion.md`, reflejar cada decisión que cambie una fase, una estimación o un riesgo. Si un spike falló, la fase afectada se reescribe aquí, no se deja para después.

- [ ] **Paso 3: retirar el código desechable**

```bash
git tag spikes-fase-0
git rm -r spikes
git commit -m "chore: retirar los spikes de la Fase 0 (quedan en la etiqueta spikes-fase-0)"
```

Quitar también `exclude = ["spikes"]` del `Cargo.toml` raíz.

- [ ] **Paso 4: comprobar el criterio de salida**

- Existen `docs/spikes/S1-…` a `S5-…`, cada uno con veredicto y números.
- `docs/spikes/RESUMEN.md` tiene las cinco decisiones.
- `gh run list --limit 1` muestra la última ejecución de CI en verde.
- `sc.exe query VigiaSpike` da error 1060 y `pktmon status` no muestra capturas: no quedan restos de los spikes en el sistema.

- [ ] **Paso 5: commit y subida**

```bash
git add -A
git commit -m "docs: cierre de la Fase 0 con decisiones"
git push
```

Con esto se escribe el plan detallado de la Fase 1, ya con los números reales en la mano.
