# VIGÍA — Plan de acción

2026-11-10 · actualizado el 2026-12-23

> Producto para distribuir · Windows 10/11 x64 · Rust · Npcap + ETW · "Vigía" es nombre de trabajo

## Dónde estamos

| Fase | Estado | Plan |
| --- | --- | --- |
| 0 | Terminada ([resultados](spikes/RESUMEN.md)) | [fase-0-plan.md](planes/fase-0-plan.md) |
| 1 | Programada; falta una semana de uso real | [fase-1-plan.md](planes/fase-1-plan.md), [interfaz-rust-plan.md](planes/interfaz-rust-plan.md) |
| 8, solo el cortafuegos | Programado; falta activarlo y probarlo a mano | [cortafuegos-plan.md](planes/cortafuegos-plan.md) |
| 2 a 7, 9 y 10 | Sin empezar | Se escribe al empezar cada una |

## La decisión

Construimos **Vigía**: una sola aplicación de Windows que responde a la pregunta que hoy obliga a abrir tres herramientas: **"¿qué proceso está hablando con quién, por dónde, y qué se están diciendo?"**

- **TCPView** dice qué conexiones tiene cada proceso, pero no cuánto tráfico mueven en el tiempo ni qué contienen.
- **Process Explorer** dice qué es cada proceso (ruta, firma, árbol, servicios), pero apenas mira la red.
- **Wireshark** dice qué hay dentro de cada paquete, pero no sabe a qué proceso pertenece.

El producto es la **unión** de esas tres vistas sobre un mismo modelo de datos: cada paquete pertenece a un flujo, cada flujo a un proceso, y cada proceso tiene identidad. Encima de esa unión van las cuatro ampliaciones elegidas: historial y alertas, GeoIP/ASN/reputación, diagnóstico activo y bloqueo por aplicación.

Tres cosas gobiernan todo lo que sigue.

**La unión es el producto; la paridad con Wireshark no.** Wireshark tiene más de 3.000 disectores y veinticinco años de ventaja. Vigía diseca bien los ~15 protocolos que explican la gran mayoría de los diagnósticos de escritorio y, para el resto, exporta un pcapng anotado con el proceso de cada paquete y lo abre en Wireshark. Cada vez que aparezca la tentación de "un disector más", la respuesta por defecto es no.

**Npcap no se puede empaquetar.** La licencia gratuita de Npcap permite al usuario final instalarlo en hasta 5 equipos, pero prohíbe redistribuirlo y no incluye instalador silencioso; la licencia OEM de redistribución cuesta decenas de miles de dólares. Consecuencia de diseño, no detalle legal: **Vigía tiene que ser útil sin Npcap**. El modo Monitor (procesos, conexiones, puertos, uso por app, proxys, historial, alertas) funciona solo con componentes de Windows. La captura de paquetes usa Npcap si el usuario lo instaló por su cuenta, y, si no, pktmon, que viene con Windows y pasó la prueba S3.

**Los riesgos baratos van antes que el trabajo caro.** Hay cinco preguntas técnicas que pueden invalidar partes del plan. Todas se responden con prototipos desechables en las dos primeras semanas (Fase 0), antes de escribir una línea de producto.

### Lo que este plan no es

No es un plan de implementación tarea a tarea: eso se escribe **por fase**, justo antes de empezarla, cuando ya se sabe lo que enseñó la anterior. Este documento fija qué se construye, con qué arquitectura, en qué orden, con qué criterio se da cada fase por terminada y qué se recorta si el calendario aprieta.

## Lo que has decidido y lo que estoy suponiendo

**Decidido por ti:**

| Decisión | Elección |
| --- | --- |
| Propósito | Producto para distribuir a usuarios reales |
| Stack | Todo en Rust, sin nada web: interfaz con egui (decidido el 2026-12-22; antes, Tauri y React) |
| Velocidad en pantalla | Ventana flotante con la velocidad y la aplicación que más consume ([diseño](interfaz-rust-diseno.md)) |
| Captura y atribución | Npcap (paquetes) + ETW (qué proceso), sin driver propio |
| Ampliaciones | Historial y alertas · GeoIP/ASN/reputación · Diagnóstico activo · Bloquear/cortar por app |

**Supuestos míos, corrígelos si no encajan:**

| Supuesto | Por qué importa |
| --- | --- |
| Una persona, estimaciones en semanas a tiempo completo | Si sois más o es a tiempo parcial, el calendario se reescala; el orden no cambia |
| Usuario objetivo técnico: desarrolladores, administradores de sistemas, soporte IT, usuarios avanzados | Fija la densidad de la interfaz y el vocabulario; un público general pediría otro producto |
| Windows 10 22H2 y Windows 11, solo x64 al principio | ARM64 queda fuera hasta después de la 1.0 |
| Interfaz en español e inglés desde el principio | Un producto para distribuir necesita inglés; poner el catálogo de textos el primer día es barato, añadirlo después no |
| Solo se observa el equipo local | Sin captura remota, sin agentes, sin modo oculto |

**Decisiones de producto que siguen abiertas** (ninguna bloquea la Fase 0; todas tienen fecha límite en la hoja de ruta):

1. **Nombre definitivo**, comprobando marca y dominio. Límite: antes de la beta pública.
2. **Licencia y modelo**: código abierto o cerrado, gratis o de pago. Condiciona qué dependencias se pueden usar y qué vía de firma de código hay disponible. Límite: antes de la Fase 5.
3. **Vía de firma de código**, que depende del país y de si hay entidad legal. Límite: inicio de la Fase 9.

## Qué hace el producto

### Los dos modos

| | Modo Monitor | Modo Captura |
| --- | --- | --- |
| Qué ve | Metadatos: quién habla con quién, cuánto, por qué puerto | El contenido de cada paquete |
| Fuente | ETW + IP Helper (componentes de Windows) | Npcap, o backend nativo si pasa el spike |
| Coste | Ligero, pensado para estar siempre encendido | Pesado, se enciende a propósito |
| Requiere Npcap | No | Sí, salvo backend nativo |
| Privacidad | No guarda contenido | Guarda contenido; indicador siempre visible |

### Vistas

| Vista | Qué responde | Hereda de |
| --- | --- | --- |
| **Procesos** | Árbol de procesos con ruta, línea de comandos, firma digital, usuario, servicios alojados; por cada uno: velocidad de subida/bajada, conexiones, puertos en escucha, consultas DNS | Process Explorer |
| **Conexiones** | Todas las conexiones TCP/UDP en vivo con proceso, estado, extremos, nombre de dominio, bytes, RTT y retransmisiones; resaltado de altas y bajas | TCPView |
| **Puertos** | Qué está escuchando, en qué dirección (solo local o expuesto a la red), si el firewall lo permite, y "¿por qué no puedo usar el puerto X?" | TCPView + nuevo |
| **Proxys** | Proxy del sistema (WinINet), de WinHTTP, variables de entorno, PAC/WPAD, políticas; proxy efectivo para una URL dada; proxys locales en loopback; VPN y adaptadores túnel | Nuevo |
| **Paquetes** | Lista, árbol de disección y vista hexadecimal, con columna de proceso; seguir flujo; estadísticas por conversación y protocolo | Wireshark |
| **Historial** | Uso de red por aplicación y destino a lo largo del tiempo | Nuevo |
| **Alertas** | Puerto nuevo en escucha, primera conexión de una app, destino con mala reputación, pico de consumo, cambio de proxy o DNS | Nuevo |
| **Diagnóstico** | Ping, traceroute, pruebas de DNS, calidad de Wi-Fi y un asistente que localiza en qué salto falla la conexión | Nuevo |

### Lo que Vigía hace y las tres herramientas no

1. **Filtrar paquetes por proceso**: `proc.name == "chrome.exe" and tls.sni contains "google"`.
2. **Exportar pcapng con el proceso anotado en cada paquete**, legible en Wireshark.
3. **Explicar un puerto ocupado**: dueño, reservas de HTTP.sys (el caso "PID 4 escucha en el 80") y rangos excluidos por Hyper-V/WSL.
4. **Mostrar la exposición real**: puerto en escucha + dirección de enlace + regla de firewall = "alcanzable desde la red" o no.
5. **Resolver el proxy efectivo** para una URL concreta, evaluando PAC/WPAD como lo haría Windows.
6. **Actuar desde la tabla**: cerrar una conexión o bloquear una aplicación sin salir de la vista.

### Fuera de alcance para la 1.0

- Paridad de disectores con Wireshark. Vía de escape: "Abrir en Wireshark".
- Descifrado TLS.
- Driver de kernel propio.
- Lo que Process Explorer hace fuera de la red: handles, DLLs, GPU, volcados.
- Captura remota, escaneo de la red local, descubrimiento de dispositivos.
- Limitación de ancho de banda por aplicación (exige driver).
- Telemetría, cuenta de usuario, cualquier servicio en la nube.
- macOS, Linux, Windows ARM64.

## Arquitectura

```
┌──────────────────── UI · Rust + egui · sin privilegios ───────────────────┐
│  Procesos · Conexiones · Puertos · Proxys · Paquetes · Historial · ...    │
│  tablas virtualizadas · gráficas · ventana flotante                       │
└──────────────────────────────────▲────────────────────────────────────────┘
                                   │  protocolo: comandos ↓  eventos por lotes ↑
                                   │  (mismo proceso en desarrollo · named pipe en producción)
┌──────────────────────────────────┴────────────────────────────────────────┐
│                      Motor · Rust · con privilegios                       │
│                                                                           │
│  Fuentes        ETW · IP Helper · captura (Npcap | nativa | fichero)      │
│                 configuración de proxy · adaptadores · firewall · Wi-Fi   │
│  Núcleo         tabla de flujos · atribución a proceso · disección        │
│                 lenguaje de filtros · almacén de paquetes                 │
│  Enriquecer     DNS y SNI → dominio · GeoIP/ASN · reputación · firma      │
│  Persistir      SQLite (historial, alertas, ajustes) · pcapng             │
│  Actuar         reglas de firewall · cerrar conexión · sondas activas     │
└───────────────────────────────────────────────────────────────────────────┘
```

### Cinco decisiones de arquitectura y por qué

**1. El motor es dueño de los datos; la interfaz solo pide ventanas.** Una captura tiene millones de filas y la tabla de conexiones cambia cientos de veces por segundo. La interfaz nunca recibe "todo": se suscribe a una vista (orden, filtro, filas de la *i* a la *j*) y el motor le envía diferencias agrupadas unas 4 veces por segundo. Es lo que permite que la interfaz vaya fluida con cualquier volumen.

**2. La frontera motor↔interfaz es un protocolo de mensajes desde el primer día.** En desarrollo, motor e interfaz viven en el mismo proceso elevado. En producción, el motor pasa a un servicio de Windows y la interfaz corre sin privilegios, hablando por named pipe. Si la frontera es un protocolo serializable desde el principio, ese cambio es sustituir el transporte, no reescribir. Motivo de fondo: una interfaz elevada que además analiza tráfico de red no es algo que se deba distribuir.

**3. Toda fuente de datos de Windows está detrás de un trait con una implementación de reproducción.** La captura tiene tres backends (Npcap, nativo, fichero pcapng); ETW e IP Helper tienen versión "grabada". Así casi todo el motor se prueba sin administrador, sin Npcap y en CI, donde Npcap gratuito no se puede instalar en silencio.

**4. La atribución a proceso es tardía.** Un paquete se asigna a su flujo al instante por la 5-tupla. El flujo recibe su proceso cuando ETW o la tabla de conexiones lo confirman, la que llegue antes: 64 ms de mediana y casi medio segundo en el p95 (S2). La interfaz muestra el proceso en cuanto se resuelve. Los casos sin dueño (ICMP, paquetes descartados por el firewall, tráfico del kernel) se muestran como tales, no se inventan.

**5. Lo que analiza bytes de la red no usa `unsafe` y se fuzzea.** Los disectores procesan datos que controla cualquiera en la red, dentro de un proceso con privilegios. El crate de disección prohíbe `unsafe`, cada disector llega con su objetivo de fuzzing, y un disector que falla degrada a "datos sin interpretar", nunca tumba el motor.

### Estructura del repositorio

| Crate / carpeta | Responsabilidad | Depende de |
| --- | --- | --- |
| `vigia-protocol` | Tipos de comandos y eventos entre motor e interfaz | nada |
| `vigia-dissect` | Disectores de paquetes. Sin `unsafe`, sin E/S | nada |
| `vigia-filter` | Lenguaje de filtros: léxico, sintaxis, tipos, evaluación | nada |
| `vigia-engine` | Tabla de flujos, atribución, enriquecimiento, almacén, alertas, SQLite. Define los traits de las fuentes de datos | `vigia-protocol`, `vigia-dissect`, `vigia-filter` |
| `vigia-win` | Todo lo que toca Windows: ETW, IP Helper, captura, proxy, firewall, Wi-Fi, ICMP. Implementa los traits del motor | `windows`, `vigia-engine` |
| `vigia-cli` | Herramienta de desarrollo: el motor sin interfaz, para pruebas y spikes | `vigia-engine` |
| `vigia-app` | Interfaz con egui: ventana principal, flotante e icono. Genera `vigia.exe`; en desarrollo aloja el motor en el mismo proceso | `vigia-protocol`, `vigia-engine`, `vigia-win` |
| `vigia-service` | Anfitrión del motor como servicio de Windows (Fase 5) | `vigia-engine` |

### De dónde sale cada dato

Las marcadas con (S) se confirmaron en los spikes de la Fase 0.

| Dato | Fuente en Windows |
| --- | --- |
| Bytes por proceso y por conexión (S) | ETW `Microsoft-Windows-Kernel-Network` en sesión propia en tiempo real |
| Conexiones y puertos en escucha con PID (S) | `GetExtendedTcpTable` / `GetExtendedUdpTable`. No exige administrador |
| RTT y retransmisiones por conexión | `GetPerTcpConnectionEStats` |
| Alta y baja de procesos (para no perder los efímeros) | ETW `Microsoft-Windows-Kernel-Process` |
| Identidad del proceso | `QueryFullProcessImageName`, token del proceso, `WinVerifyTrust`, `EnumServicesStatusEx` |
| Consultas DNS por proceso | ETW `Microsoft-Windows-DNS-Client` |
| Paquetes (S) | Npcap (`wpcap.dll` cargada bajo demanda desde `System32\Npcap`, que está fuera de la ruta de búsqueda) o, si falta, los eventos ETW de pktmon |
| Proxy del sistema y efectivo | Registro de Internet Settings, `WinHttpGetIEProxyConfigForCurrentUser`, `WinHttpGetDefaultProxyConfiguration`, `WinHttpGetProxyForUrl` |
| Adaptadores, rutas, VPN/túneles | `GetAdaptersAddresses`, `GetIpForwardTable2` |
| Reglas de firewall | COM `INetFwPolicy2` |
| Reservas de HTTP.sys | `HttpQueryServiceConfiguration` |
| Ping y traceroute | `IcmpSendEcho2` / `Icmp6SendEcho2` |
| Wi-Fi | API WLAN nativa |
| Cerrar conexión | `SetTcpEntry` (solo IPv4; en IPv6 se documenta la limitación) |

### Dependencias externas con condiciones

| Dependencia | Condición | Qué hacemos |
| --- | --- | --- |
| **Npcap** | Gratis para el usuario final hasta 5 equipos; no redistribuible; sin instalador silencioso | No se empaqueta. Se detecta; si falta, se explica y se enlaza a la descarga oficial. El modo Monitor no lo necesita |
| **GeoIP/ASN** | DB-IP Lite: Creative Commons con atribución, actualización mensual. GeoLite2 tiene un EULA más restrictivo | DB-IP Lite en formato MMDB, con atribución en "Acerca de". Leer sus términos completos antes de empaquetar |
| **Listas de reputación** | Cada lista tiene su licencia; algunas restringen el uso comercial | Revisar una por una antes de incluirlas. La consulta es siempre local: ninguna IP del usuario sale del equipo |
| **Firma de código** | Azure Artifact Signing (~10 $/mes) admite personas físicas solo en EE. UU. y Canadá, y organizaciones en EE. UU., Canadá, UE y Reino Unido | Decidir la vía al inicio de la Fase 9: Artifact Signing con entidad, certificado OV de una CA, o un programa de firma para código abierto si el proyecto lo es (por verificar) |

## Hoja de ruta

Cada fase termina con una versión que se puede usar. Las estimaciones son semanas de una persona a tiempo completo, con un margen de error de ±40%.

| Fase | Entrega | Semanas | Acumulado | Versión |
| --- | --- | --- | --- | --- |
| 0 | Spikes de riesgo y esqueleto | 2 | 2 | — |
| 1 | Monitor en vivo: procesos, conexiones, puertos, uso por app | 5 | 7 | 0.1 |
| 2 | Proxys y contexto de red | 2 | 9 | 0.2 |
| 3 | Captura y disección de paquetes | 6 | 15 | 0.3 |
| 4 | Lenguaje de filtros unificado | 3 | 18 | 0.4 |
| 5 | Servicio en segundo plano, historial y alertas | 5 | 23 | 0.5 |
| 6 | GeoIP, ASN y reputación | 2 | 25 | 0.6 |
| 7 | Diagnóstico activo | 3 | 28 | 0.7 |
| 8 | Bloquear y cortar por aplicación | 2 | 30 | 0.8 |
| 9 | Producto: instalador, firma, actualizaciones, endurecimiento | 4 | 34 | 0.9 beta |
| 10 | Beta pública → 1.0 | 3 | 37 | 1.0 |

**Total: ~37 semanas-persona.** Primera versión que ya sustituye a TCPView: semana 7. Primera que cubre las cuatro cosas de la petición original (uso por app, proxys, puertos, paquetes): semana 15.

### Fase 0 — Spikes de riesgo y esqueleto (2 semanas)

Cinco prototipos desechables. Cada uno responde una pregunta con un número, y el código se tira.

| Spike | Pregunta | Prueba | Pasa si | Si falla |
| --- | --- | --- | --- | --- |
| **S1 · Uso por proceso** | ¿ETW da bytes por proceso fiables desde Rust? | Sesión ETW en tiempo real que imprime bytes/s por PID, comparada con el Monitor de recursos durante una descarga | Diferencia < 5% | Probar el NT Kernel Logger con la marca de red TCP/IP; si tampoco, el producto pierde su base y se replantea |
| **S2 · Paquete ↔ proceso** | ¿Se puede unir cada paquete de Npcap con su proceso? | Captura + ETW a la vez con navegador, `curl`, DNS, ping y QUIC | ≥ 95% de paquetes y ≥ 99% de bytes TCP atribuidos | Complementar con la tabla de conexiones al ver un flujo nuevo; medir de nuevo |
| **S3 · Captura sin Npcap** | ¿Sirve pktmon en tiempo real como backend nativo? | Consumir sus eventos y reconstruir paquetes completos con dirección e interfaz | Paquetes completos y pérdidas < 1% a 50 Mbit/s | La captura exige Npcap y se dice claramente; el modo Monitor sigue sin necesitarlo |
| **S4 · Interfaz con volumen** | ¿Aguanta Tauri una tabla de un millón de filas alimentada en vivo? | Motor falso que emite 20.000 filas/s por lotes a una tabla virtualizada | Desplazamiento a 60 fps, < 300 MB de memoria | Pasar los lotes a binario; si no basta, replantear la interfaz nativa |
| **S5 · Privilegios** | ¿Cómo se eleva en desarrollo y cómo se separará en producción? | App Tauri con manifiesto de administrador; boceto de servicio + named pipe con un mensaje de ida y vuelta | Ambas cosas funcionan | Ajustar el diseño del transporte antes de la Fase 1 |

Después de los spikes, el esqueleto real:

- Repositorio git con el workspace de crates de la tabla anterior, vacíos pero compilando.
- CI en GitHub Actions (Windows): formato, clippy sin avisos, pruebas, `cargo-deny` para licencias de dependencias, lint y tipos del frontend.
- `vigia-protocol` con el primer par comando/evento y el backend de reproducción desde fichero.
- Comprobación del entorno: toolchain MSVC de Rust, Build Tools de Visual Studio, SDK de Npcap para enlazar.

**Criterio de salida:** los cinco spikes tienen resultado escrito (pasa / falla + número), las decisiones que dependían de ellos están tomadas, y CI está en verde.

### Fase 1 — Monitor en vivo (5 semanas) → 0.1

De la Fase 0:

- **No contar dos veces la VPN.** El tráfico aparece en cada programa y otra vez en el proceso del túnel. Hay que reconocer los túneles y dejarlos fuera del total.
- **Registrar los arranques de proceso** desde el principio: 2 de 30 procesos breves ya habían terminado al preguntar su nombre.
- **Separar el bucle local** (127.0.0.1) del uso de red.
- **Sin administrador**, la tabla de conexiones da procesos, conexiones y puertos, pero no bytes. La app se abre igual y ofrece elevarse.
- **Tabla propia:** filas de altura fija que se reutilizan y páginas pedidas de una en una.

- Motor: sesión ETW de red y de procesos; tabla de flujos; instantánea inicial con `GetExtendedTcpTable`/`GetExtendedUdpTable`; caché de identidad de procesos que sobrevive a su cierre.
- Vista **Procesos**: árbol, ruta, línea de comandos, firma, usuario, servicios dentro de cada `svchost`, velocidad de subida/bajada con minigráfica.
- Vista **Conexiones**: estado, extremos, bytes, antigüedad; resaltado de nuevas y cerradas; RTT y retransmisiones.
- Vista **Puertos**: en escucha por protocolo, dirección de enlace, proceso, y marca "solo local / expuesto".
- Panel de detalle de un proceso: sus conexiones, sus puertos, su gráfica.
- Búsqueda de texto simple en todas las tablas; copiar y exportar a CSV.
- Catálogo de textos en español e inglés; tema claro y oscuro.

**Criterio de salida:** una semana usándolo en lugar de TCPView sin tener que volver a abrir TCPView. Modo Monitor por debajo del 2% de CPU en reposo y de 250 MB de memoria en el equipo de referencia; solo con la flotante, por debajo del 0,5% y de 100 MB. La atribución de S2 se repite sin VPN.

### Fase 2 — Proxys y contexto de red (2 semanas) → 0.2

- Vista **Proxys**: configuración WinINet del usuario, WinHTTP de la máquina, variables de entorno, PAC/WPAD, políticas que la fuerzan; todo con su origen.
- "¿Qué proxy se usaría para esta URL?", resuelto con la API de Windows.
- Detección de proxys locales: procesos escuchando en loopback que responden como proxy HTTP o SOCKS. Sondeo solo a 127.0.0.1 y solo a petición del usuario.
- Adaptadores, puertas de enlace, servidores DNS, ruta por defecto, VPN y adaptadores túnel activos.
- Nombres de dominio en la tabla de conexiones, a partir de las consultas DNS que hizo cada proceso.
- Ampliación de **Puertos**: reservas de HTTP.sys, rangos excluidos, estado del firewall por puerto.

**Criterio de salida:** en un equipo con proxy configurado, con PAC y con un proxy local activo, la vista muestra los tres correctamente; "¿por qué no puedo usar el puerto X?" da la causa correcta en los cuatro casos de prueba (ocupado por proceso, por HTTP.sys, por rango excluido, libre).

### Fase 3 — Captura y disección de paquetes (6 semanas) → 0.3

- Backends de captura: Npcap (incluido loopback) y pktmon cuando Npcap no está. Selección de interfaz, filtro de captura BPF, detección de Npcap ausente con guía de instalación.
- pktmon exige administrador y solo admite una captura en todo el sistema: se consulta su estado antes y no se detiene una ajena. Antes de integrarlo, medir su memoria (anuncia 704 MB) y probarlo en Windows 10 22H2.
- Tipo de enlace por adaptador: Ethernet, IP sin cabecera (VPN), bucle local y 802.11 (Wi-Fi con pktmon).
- Almacén de paquetes: en memoria con tope configurable, desbordando a fichero temporal; índice por tiempo, flujo y proceso; contador de pérdidas siempre visible.
- Disectores: Ethernet, 802.11 + LLC, VLAN, ARP, IPv4, IPv6, ICMP/ICMPv6, TCP, UDP, DNS/mDNS/LLMNR, DHCP, saludo TLS (SNI, ALPN, versión), HTTP/1.x, QUIC inicial (SNI), NTP, SSDP. Cada uno con pruebas sobre capturas reales y su objetivo de fuzzing.
- Seguimiento de TCP: tiempo de establecimiento, retransmisiones, reinicios, reensamblado básico.
- Vista **Paquetes**: lista virtualizada con columna de proceso, árbol de disección, hexadecimal sincronizado, reglas de color.
- Seguir flujo; estadísticas por conversación, extremo y protocolo.
- Abrir y guardar pcap/pcapng. Al guardar, el proceso de cada paquete va como comentario. "Abrir en Wireshark".
- De conexión a paquetes y de paquete a proceso con un clic.

**Criterio de salida:** capturar a 100 Mbit/s sostenidos sin pérdidas en el equipo de referencia; abrir un pcapng de un millón de paquetes en menos de 5 segundos y recorrerlo fluido; 24 horas de fuzzing acumulado sin caídas; el pcapng exportado muestra el proceso en Wireshark.

### Fase 4 — Lenguaje de filtros unificado (3 semanas) → 0.4

- Un solo lenguaje para paquetes, conexiones e historial, con sintaxis cercana a la de Wireshark para que no haya que aprender otra: `proc.name == "node.exe" and tcp.port in {3000, 5173}`, `ip.dst in 10.0.0.0/8`, `dns.name matches "\.ru$"`.
- Campos propios que Wireshark no tiene: `proc.*`, `flow.*`, `geo.*`, `rep.*`.
- Compilación a evaluador tipado; errores con posición y sugerencia; autocompletado de campos.
- Filtros guardados y reglas de color basadas en filtros.

**Criterio de salida:** filtrar un millón de paquetes en menos de 500 ms; todo error de sintaxis señala la columna exacta; el mismo filtro funciona en las vistas de paquetes y de conexiones.

### Fase 5 — Servicio en segundo plano, historial y alertas (5 semanas) → 0.5

Aquí el motor se separa de la interfaz, porque historial y alertas exigen vigilar con la ventana cerrada.

- `vigia-service`: el motor como servicio de Windows; transporte por named pipe; control de quién puede conectarse (el historial revela los destinos de todos los usuarios del equipo, así que el acceso se restringe).
- Lista de acceso de partida: SYSTEM, administradores y el usuario con la máscara `0x12019b`. El permiso genérico de escritura dejaría a cualquier programa suplantar al servicio (S5). Límite de longitud por mensaje.
- La interfaz deja de correr elevada. Icono en la bandeja.
- Historial en SQLite: agregados por minuto de aplicación × destino × puerto, solo metadatos; retención y tope de tamaño configurables; pausa.
- Vista **Historial**: uso por app y por destino en el tiempo, con zoom y comparación.
- Motor de alertas: puerto nuevo en escucha, primera conexión saliente de una app, binario sin firma con tráfico, pico sobre la línea base, cambio de proxy, de DNS o del fichero hosts. Notificaciones de Windows; silenciar por regla.

**Criterio de salida:** una semana encendido sin fugas de memoria ni crecimiento descontrolado de la base de datos; cada tipo de alerta se dispara en su caso de prueba y no en el caso de control; un usuario sin privilegios no puede leer el historial.

### Fase 6 — GeoIP, ASN y reputación (2 semanas) → 0.6

- País y organización (ASN) por conexión, con base de datos local.
- Listas de reputación locales, con su fuente y fecha visibles; actualización periódica.
- Columnas, filtros (`geo.country`, `rep.listed`) y alertas nuevas: destino en lista, primer contacto con un país.
- Mapa o desglose de destinos por país y organización.
- Atribuciones y avisos de terceros en "Acerca de".

**Criterio de salida:** el enriquecimiento no baja el rendimiento medido de la tabla de flujos más de un 5%; actualización de bases sin reiniciar; ninguna consulta de enriquecimiento sale del equipo (verificado capturando el tráfico del propio Vigía).

### Fase 7 — Diagnóstico activo (3 semanas) → 0.7

- Ping y traceroute continuos con pérdida y latencia por salto.
- Pruebas de DNS: resolver contra el servidor del sistema y contra públicos, comparar tiempos y respuestas.
- Wi-Fi: señal, canal, velocidad de enlace, redes vecinas en el mismo canal.
- Comprobación de puerto remoto e inspección de la cadena de certificados de un host (delata inspección TLS intermedia).
- **Asistente "¿dónde falla?"**: recorre adaptador → IP → puerta de enlace → DNS → Internet → portal cautivo → proxy, y señala el primer eslabón roto con una explicación.

**Criterio de salida:** el asistente localiza correctamente la avería en seis escenarios provocados (cable/Wi-Fi caído, sin DHCP, puerta de enlace inalcanzable, DNS roto, portal cautivo, proxy caído).

### Fase 8 — Bloquear y cortar por aplicación (2 semanas) → 0.8

**Adelantado el 2026-12-23, a petición del usuario:** cortafuegos por aplicación al estilo de simplewall, con filtros propios de Windows (WFP) y no con el Firewall de Windows. Diseño en [cortafuegos-diseno.md](cortafuegos-diseno.md). Hace lo de "bloquear una aplicación" y su panel; lo demás de esta lista sigue pendiente, y el instalador tendrá que quitar los filtros al desinstalar.

- El servicio identifica al usuario, no al programa que le habla (S5): las órdenes que cambian el sistema necesitan otra autorización, por ejemplo UAC.
- Bloquear una aplicación, un destino o un puerto creando reglas en el Firewall de Windows, agrupadas bajo el nombre del producto para poder listarlas y deshacerlas.
- Cerrar una conexión concreta (IPv4) y terminar un proceso, con confirmación.
- Panel de reglas creadas por Vigía; deshacer con un clic; al desinstalar, se ofrecen para borrar.

**Criterio de salida:** toda acción es visible y reversible desde el panel; tras desinstalar no queda ninguna regla huérfana; ninguna acción destructiva se ejecuta sin confirmación.

### Fase 9 — Producto (4 semanas) → 0.9 beta

- Instalador (servicio, desinstalación limpia) y actualizaciones automáticas firmadas.
- Firma de código por la vía decidida; envío a Microsoft para análisis si algún antivirus lo marca.
- Revisión de seguridad del servicio y del named pipe; campaña larga de fuzzing; perfilado de rendimiento y memoria.
- Accesibilidad por teclado y lector de pantalla; revisión de las dos traducciones.
- Guía de usuario, declaración de privacidad, licencia, avisos de terceros.
- Web de descarga y publicación en GitHub Releases y winget.

**Criterio de salida:** instalación, actualización y desinstalación limpias en Windows 10 y 11 recién instalados; binarios firmados; cero hallazgos críticos abiertos en la revisión de seguridad.

### Fase 10 — Beta pública → 1.0 (3 semanas)

- Beta con 20–30 usuarios del público objetivo; canal de errores.
- Corrección de lo que encuentren, por prioridad; nada de funciones nuevas.
- Versión 1.0.

**Criterio de salida:** dos semanas de beta sin errores críticos nuevos, y al menos la mitad de los probadores dicen que lo seguirían usando.

### Si el calendario aprieta: orden de recorte

De lo primero a lo último que se sacrifica, pasando la función a una 1.x:

1. Fase 8 (bloquear y cortar): útil, pero el Firewall de Windows ya existe.
2. Fase 7 excepto el asistente "¿dónde falla?".
3. Fase 6 (GeoIP y reputación).
4. Backend de captura nativo.

No se recorta nunca: la atribución a proceso, el fuzzing de disectores, la separación en servicio, la firma de código.

## Calidad

| Qué | Cómo |
| --- | --- |
| Disectores | Pruebas con capturas reales guardadas en el repo; fuzzing desde el día en que nace cada uno |
| Motor | Pruebas de integración reproduciendo pcapng y eventos ETW grabados: deterministas, sin administrador, en CI |
| Lenguaje de filtros | Pruebas de propiedades: lo que se imprime se vuelve a analizar igual; ningún texto de entrada provoca pánico |
| Interfaz | Pruebas de componentes y un recorrido de extremo a extremo por vista |
| Rendimiento | Benchmarks con umbral en CI para disección, filtrado y tabla de flujos; una regresión rompe el build |
| En vivo | Lista de comprobación manual por versión en Windows 10 y 11, con y sin Npcap |
| Cadena de suministro | `cargo-deny` y `cargo-audit` en cada cambio |

## Riesgos

| Riesgo | Probabilidad | Impacto | Respuesta |
| --- | --- | --- | --- |
| La atribución paquete↔proceso no alcanza la precisión objetivo | Baja | Alto | S2 atribuyó el 100 %, medido una vez con VPN y otra sin ella. La tabla de Windows se equivocó en 3 de 64 flujos UDP: en la Fase 3, para UDP manda ETW |
| pktmon gasta demasiada memoria o falla en Windows 10 | Media | Medio | S3 pasó en Windows 11; se comprueba al empezar la Fase 3. El producto funciona sin captura |
| La interfaz va lenta en equipos modestos | Baja | Medio | En el de desarrollo gasta el 0,10 % del procesador ([mediciones](fase-1-mediciones.md)); falta probarlo en uno modesto |
| Deriva hacia "otro Wireshark" | Alta | Alto | Lista cerrada de disectores; "Abrir en Wireshark" como salida |
| Un disector con un fallo compromete un proceso con privilegios | Baja | Muy alto | Sin `unsafe`, fuzzing, degradación controlada, servicio con superficie mínima |
| Antivirus o SmartScreen bloquean la app (las herramientas de captura levantan sospechas) | Alta | Alto | Firma desde la primera beta; envío a análisis; reputación gradual |
| No hay vía de firma disponible para tu situación | Media | Alto | Decisión con fecha (inicio de Fase 9) y alternativas ya identificadas |
| ETW pierde eventos con mucha carga | Media | Medio | Dimensionar búferes; contar eventos perdidos y mostrarlos, nunca ocultarlos |
| El calendario de una persona se alarga | Alta | Medio | Cada fase entrega algo usable; orden de recorte ya decidido |
| Uso indebido para vigilar a terceros | Baja | Medio | Solo equipo local, indicador de captura visible, sin modo oculto, acceso al historial restringido |

## Próximos pasos

Terminar la [Fase 1](planes/fase-1-plan.md): una semana usando la 0.1 en lugar de TCPView. Activar el cortafuegos y pasar su parte de la [lista de comprobación](lista-de-comprobacion.md#cortafuegos). Después, la Fase 2.

## Fuentes

- Licencia de Npcap: <https://raw.githubusercontent.com/nmap/npcap/master/LICENSE> · <https://npcap.com/oem/redist>
- Azure Artifact Signing, disponibilidad: <https://learn.microsoft.com/azure/artifact-signing/quickstart>
- Eventos TcpIp de ETW: <https://learn.microsoft.com/en-ie/Windows/Win32/etw/tcpip>
- Crate `ferrisetw`: <https://docs.rs/ferrisetw>
- DB-IP Lite: <https://db-ip.com/db/lite.php>
