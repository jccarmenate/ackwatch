# Vigía · Fase 1 (Monitor en vivo) — Plan de implementación

Estado: programado el 2026-12-22; falta la semana de uso que cierra la fase. La interfaz web que describe se sustituyó por la de [interfaz-rust-plan.md](interfaz-rust-plan.md). Se conserva como registro: las casillas no se marcaron, y las rutas son las de entonces.

2026-12-22

> **Para quien lo ejecute (persona o agente):** SUB-SKILL OBLIGATORIA: usa `superpowers:subagent-driven-development` o `superpowers:executing-plans` para ejecutar este plan tarea a tarea. Los pasos llevan casillas (`- [ ]`) para el seguimiento.

**Objetivo:** la versión 0.1, que enseña en vivo qué procesos usan la red, con qué conexiones, por qué puertos y cuánto, y sustituye a TCPView.

**Arquitectura:** `vigia-win` obtiene los datos de Windows (ETW, tablas, identidad de procesos) y los entrega a través de un trait. `vigia-engine` guarda el estado en un `Monitor` puro, sin hilos ni reloj, que se prueba con eventos inventados; un hilo aparte lo alimenta. La interfaz pide cada 250 ms solo las filas que se ven, ya ordenadas y filtradas.

**Stack:** Rust (MSVC, edición 2024) · `ferrisetw` 1.2 · `windows` 0.62 · Tauri 2 · `tauri-plugin-dialog` 2 · React 19 + TypeScript 6 + Vite 8 + vitest 4.

**Spec:** [plan-de-accion.md](../plan-de-accion.md), secciones "Qué hace el producto", "Arquitectura" y "Fase 1". Resultados que la condicionan: [spikes/RESUMEN.md](../spikes/RESUMEN.md). Quien ejecute lee los dos.

## Datos medidos en este equipo

Sin administrador, el 2026-12-22, salvo que se diga otra cosa.

| Qué | Valor | Consecuencia |
| --- | --- | --- |
| Procesos | Unos 310; 120 no se pueden abrir sin administrador. Nombre, padre e inicio se leen de todos (15 ms con PowerShell) | Todo campo de identidad es opcional; un proceso sin permisos se muestra igual |
| Ejecutables distintos y legibles | 54: 45 con firma dentro del fichero, 7 firmados solo por catálogo, 2 sin firma | Mirar solo el fichero marcaría como "sin firma" programas de Windows como `cmd.exe` |
| Comprobar una firma | ~250 ms (con PowerShell) | En un hilo aparte y con caché; la fila aparece antes que su firma |
| Padres cuyo PID se reutilizó | 2 procesos "hijos" de otro más joven que ellos | El padre solo vale si arrancó antes que el hijo |
| Conexiones TCP | 585: 373 en `TIME_WAIT`, 88 establecidas, 58 en escucha | En `TIME_WAIT` Windows ya no da el dueño: hay que recordarlo |
| `svchost.exe` | 39 procesos, 153 servicios en marcha | Sin los nombres de servicio, 39 filas iguales |
| Adaptador de ExpressVPN | `ifType` 53, sin hardware | Sirve para reconocer el túnel |
| Evento de arranque de proceso | `Microsoft-Windows-Kernel-Process`, id 1 (v0-v3); final, id 2; máscara `0x10` | `CreateTime`, `ParentProcessID` e `ImageName` existen en todas las versiones |

## Decisiones de este plan

| Decisión | Por qué | Si resulta mala |
| --- | --- | --- |
| **La interfaz pregunta cada 250 ms** en vez de suscribirse a diferencias | S4 ya eligió páginas; una petición cada vez, sin estado por cliente, y vale igual sobre el pipe | Se añade un evento de cambios sin tocar el motor |
| **El total de red se mide por adaptador, no sumando procesos.** Total = máximo entre lo que pasa por adaptadores normales y lo que pasa por túneles | Con VPN, cada byte aparece una vez en su programa y otra en el túnel. El máximo cubre también las VPN del núcleo, que no generan eventos TCP/UDP | Con túnel del núcleo y tráfico directo a la vez, el total se queda corto |
| **Un solo ejecutable, sin manifiesto elevado,** con botón "Reiniciar como administrador" | El plan de acción pide que se abra igual sin elevar. Sustituye la variante `elevated` de S5 | Se recupera la variante de S5 |
| **Conexiones enseña lo que tiene dos extremos; Puertos, lo que espera.** Los sockets UDP sin tráfico salen solo en Puertos | UDP no tiene conexiones: el otro extremo solo se sabe si ETW ve tráfico | Se añade una fila con destino `*` |
| **La barra comprimida para más de 932.000 filas pasa a la Fase 3** | Aquí las tablas tienen cientos o miles de filas | El código está en `spikes-fase-0` |
| **La línea de comandos no se exporta a CSV** | Suele llevar contraseñas y tokens, y el CSV se comparte | Se añade la columna |

## Restricciones globales

- Windows 10 22H2 y Windows 11, x64. Toolchain `stable-x86_64-pc-windows-msvc`. Paquetes con `npm`.
- `vigia-engine` no usa ninguna API de Windows ni lee el reloj: el tiempo entra como `now_ms: u64`, milisegundos desde 1970.
- `unsafe` solo en `vigia-win`. Cada bloque, con su porqué si no es evidente.
- Las pruebas normales pasan **con y sin** administrador y sin Npcap: el equipo de CI ejecuta como administrador y el de desarrollo no. Las que necesitan ETW real llevan `#[ignore = "admin"]`.
- El modo Monitor no guarda ni muestra contenido de paquetes. Nada sale del equipo: la comprobación de firmas no consulta Internet.
- Datos que no se conocen: `null` en el protocolo y "—" en pantalla. Nunca 0 ni un valor inventado.
- Velocidades en bytes por segundo, con sufijo `_rate`. Volúmenes en bytes, con sufijo `_bytes`.
- WebView2 con `--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --disable-gpu`.
- Ningún texto visible fuera del catálogo `es`/`en`. El motor devuelve códigos, no frases para el usuario.
- Dependencia nueva: leer su licencia y pasar `cargo deny check` antes de ampliar `deny.toml`.
- Rama `fase-1`. Cada tarea acaba con `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` y las pruebas en verde.
- **[ADMIN]**: el paso pide UAC. **[USUARIO]**: hay que hacerlo a mano. Avisar antes en los dos casos.

## Foco de revisión

Situaciones que el plan de acción da por supuestas y que más probablemente muerdan a quien use la 0.1.

1. **Windows reutiliza un PID**: el tráfico, las conexiones y el nombre del proceso nuevo no se mezclan con los del anterior. → Tarea 4.
2. **Se abre Vigía dos veces**: la segunda ventana no le quita los datos a la primera; funciona en modo básico y dice por qué. → Tarea 8.
3. **El equipo vuelve de suspensión**: la gráfica enseña un hueco a cero, no un pico inventado. → Tarea 4.
4. **Un programa abre decenas de miles de flujos** (torrent, escaneo de puertos): la memoria tiene tope y los totales siguen siendo exactos. → Tarea 3.
5. **Proceso protegido o de otro usuario**: sale en la lista con su nombre y "—" en lo que no se puede leer; no desaparece. → Tarea 7.

## Estructura de archivos

| Archivo | Responsabilidad |
| --- | --- |
| `crates/vigia-protocol/src/lib.rs` | Mensajes nuevos, protocolo 2 |
| `crates/vigia-engine/src/system.rs` | Trait `SystemSource` y los tipos que cruza |
| `crates/vigia-engine/src/flows.rs` | Tabla de flujos: altas, bytes, bajas, ámbito |
| `crates/vigia-engine/src/processes.rs` | Procesos: identidad, árbol, velocidades, gráfica |
| `crates/vigia-engine/src/monitor.rs` | Une ambos; totales y filas de cada vista |
| `crates/vigia-engine/src/view.rs` | Buscar, ordenar, paginar y CSV |
| `crates/vigia-engine/src/runner.rs` | Hilo que alimenta al `Monitor` |
| `crates/vigia-win/src/{tables,adapters,process,services,signature,etw,tcp_stats}.rs` | Una fuente de Windows por fichero |
| `crates/vigia-win/src/lib.rs` | `WindowsSource`, que implementa `SystemSource` |
| `app/src/{i18n,format,usePoll,DataTable,Spark}.ts(x)` | Piezas comunes de la interfaz |
| `app/src/views/{Processes,Connections,Ports,ProcessDetail}.tsx` | Una vista por fichero |

Orden: 2 → 3 → 4 → 5; 6, 7 y 8 dependen solo de 3; 9 une todo; 10 va tras la 9; 11 → 12 → 13 dependen solo de 2 y 5; 14 cierra. La 1 no bloquea a ninguna.

---

### Task 1: Repetir S2 sin VPN

Es el riesgo principal que dejó la Fase 0. Si falla, cambian las tareas 6 y 8, así que conviene hacerla cuanto antes.

**Archivos:** Modificar: `docs/spikes/S2-paquete-proceso.md`, `docs/spikes/RESUMEN.md`

- [ ] **Paso 1:** recuperar el prototipo fuera del repo: `git worktree add ../vigia-s2 spikes-fase-0`, y en `../vigia-s2/spikes`, `cargo build --release -p s2-attribution`.
- [ ] **Paso 2 [USUARIO]:** desconectar ExpressVPN.
- [ ] **Paso 3 [ADMIN]:** `.\target\release\s2-attribution.exe --seconds 45 --out target\s2-sin-vpn.txt` y, a la vez y sin elevar, `.\s2-attribution\escenario.ps1`. Tres veces.
- [ ] **Paso 4 [USUARIO]:** volver a conectar la VPN.
- [ ] **Paso 5:** añadir a S2 una tabla "Sin VPN" con las tres mediciones. Pasa si las tres dan ≥ 95 % de paquetes, ≥ 99 % de bytes TCP y 0 discrepancias. Si no pasa, parar y revisar el plan antes de la Tarea 6.
- [ ] **Paso 6:** `git worktree remove ../vigia-s2` y commit `docs: S2 medido sin VPN`.

### Task 2: Protocolo 2

**Archivos:**
- Modificar: `crates/vigia-protocol/src/lib.rs`, `crates/vigia-protocol/tests/fixtures/messages.json`, `crates/vigia-protocol/tests/contract.rs`, `app/src/protocol.ts`, `app/src/protocol.test.ts`

**Interfaces — produce** (todo con `Serialize`, `Deserialize`, `snake_case`; mismos nombres en TypeScript):

```rust
pub const PROTOCOL_VERSION: u32 = 2;

// Command, además de Hello y OpenCapture:
MonitorStatus,
Query(Query),                             // {"cmd":"query","view":"processes",...}
ProcessDetail { process: ProcessKey },
ExportCsv { query: Query, path: String }, // ignora offset y limit

pub struct Query { view: View, filter: String, sort: Option<Sort>, process: Option<ProcessKey>, offset: u32, limit: u32 }
pub struct Sort { column: Column, desc: bool }
pub struct ProcessKey { pid: u32, started_ms: u64 }   // el PID solo no identifica
pub enum View { Processes, Connections, Ports }
pub enum Column { Name, Pid, User, Signature, DownRate, UpRate, DownBytes, UpBytes, Connections, Ports,
                  Proto, Local, Remote, State, Age, Rtt, Retransmits, Address, Port, Exposure }

// Event, además de los que hay:
MonitorStatus { level: Level, reason: Option<BasicReason>, lost_events: u64, down_rate: Option<u64>,
                up_rate: Option<u64>, tunnel: bool, processes: u32, connections: u32, ports: u32 },
ProcessRows { total: u32, offset: u32, rows: Vec<ProcessRow> },
ConnectionRows { total: u32, offset: u32, rows: Vec<ConnectionRow> },
PortRows { total: u32, offset: u32, rows: Vec<PortRow> },
ProcessDetail { process: ProcessRow, command_line: Option<String>, loopback_bytes: Option<u64>,
                down: Vec<u32>, up: Vec<u32> },       // 300 muestras de 1 s, la más antigua primero
Exported { rows: u32 },

pub enum Level { Full, Basic }
pub enum BasicReason { NotElevated, AlreadyRunning, EtwFailed }
pub enum RowState { Normal, New, Closed }
pub enum Proto { Tcp, Udp }
pub enum Scope { Network, Tunnel, Loopback }
pub enum Exposure { Local, Exposed }
pub enum TcpState { Listen, SynSent, SynReceived, Established, FinWait1, FinWait2, CloseWait, Closing, LastAck, TimeWait, Closed }
pub struct Signature { status: SignatureStatus, signer: Option<String> }
pub enum SignatureStatus { Pending, Valid, Unsigned, Invalid, Unknown }
pub struct Endpoint { ip: String, port: u16 }

pub struct ProcessRow { key: ProcessKey, depth: u16, name: String, path: Option<String>, user: Option<String>,
    services: Vec<String>, signature: Signature, state: RowState, down_rate: Option<u64>, up_rate: Option<u64>,
    down_bytes: Option<u64>, up_bytes: Option<u64>, connections: u32, ports: u32, spark: Vec<u32> } // 30 muestras, bajada + subida
pub struct ConnectionRow { id: u64, process: Option<ProcessKey>, process_name: Option<String>, proto: Proto,
    local: Endpoint, remote: Endpoint, tcp_state: Option<TcpState>, state: RowState, scope: Scope, first_seen_ms: u64,
    down_bytes: Option<u64>, up_bytes: Option<u64>, rtt_us: Option<u32>, retransmits: Option<u32> }
pub struct PortRow { process: Option<ProcessKey>, process_name: Option<String>, proto: Proto, address: String,
    port: u16, exposure: Exposure, state: RowState }
```

`ErrorCode` gana `Unavailable` (el monitor no está en marcha). `process` en `Query` limita Conexiones y Puertos a un proceso.

- [ ] **Paso 1: ampliar `messages.json`** con un ejemplo de cada comando y evento nuevos, y además: una `ProcessRow` con todos sus opcionales a `null`, una `ConnectionRow` UDP con `tcp_state: null` y un `monitor_status` básico con `reason: "not_elevated"`. Actualizar los mensajes `hello` y `welcome` a protocolo 2.
- [ ] **Paso 2:** `cargo test -p vigia-protocol` y `npm test` fallan por variante desconocida.
- [ ] **Paso 3: escribir los tipos** en Rust y su espejo en `protocol.ts`. `isEvent` comprueba la forma de los eventos nuevos y que `rows` sea una lista; el contenido de cada fila lo cubre la prueba de contrato.
- [ ] **Paso 4: prueba de compatibilidad** en `contract.rs`: `hello_serializes_exactly` pasa a `{"cmd":"hello","protocol":2}`, y se añade:

```rust
#[test]
fn query_is_flat_json() {
    let json = r#"{"cmd":"query","view":"ports","filter":"","sort":{"column":"port","desc":false},"process":null,"offset":0,"limit":50}"#;
    let cmd: Command = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_string(&cmd).unwrap(), json);
}
```

- [ ] **Paso 5:** ambas suites en verde. Commit `feat(protocol): mensajes del monitor en vivo`.

### Task 3: Tabla de flujos

**Archivos:** Crear: `crates/vigia-engine/src/system.rs`, `crates/vigia-engine/src/flows.rs`, `crates/vigia-engine/tests/flows.rs`

**Interfaces — produce:**

```rust
// system.rs
pub enum SourceEvent {
    /// `bytes` es 0 en conexiones pedidas o aceptadas: dan el dueño antes que el primer dato.
    Traffic { proto: Proto, local: SocketAddr, remote: SocketAddr, pid: u32, received: bool, bytes: u32 },
    TcpClosed { local: SocketAddr, remote: SocketAddr },
    ProcessStarted(ProcessInfo),
    ProcessStopped { pid: u32, started_ms: u64 },
}
pub struct ProcessInfo { pub pid: u32, pub started_ms: u64, pub parent_pid: u32, pub name: String,
    pub path: Option<String>, pub command_line: Option<String>, pub user: Option<String> }
pub struct Socket { pub proto: Proto, pub local: SocketAddr, pub remote: Option<SocketAddr>,
    pub state: Option<TcpState>, pub pid: Option<u32> }     // None: TIME_WAIT
pub struct Adapter { pub addresses: Vec<IpAddr>, pub tunnel: bool }
pub struct TcpStats { pub rtt_us: Option<u32>, pub retransmits: u32 }

// flows.rs
pub struct Flow { pub id: u64, pub proto: Proto, pub local: SocketAddr, pub remote: SocketAddr, pub owner: Option<ProcessKey>,
    pub tcp_state: Option<TcpState>, pub scope: Scope, pub first_seen_ms: u64, pub last_seen_ms: u64,
    pub closed_ms: Option<u64>, pub down_bytes: u64, pub up_bytes: u64, pub stats: Option<TcpStats> }
impl Flows {
    pub fn traffic(&mut self, proto: Proto, local: SocketAddr, remote: SocketAddr, owner: Option<ProcessKey>, received: bool, bytes: u32, now_ms: u64) -> Scope;
    pub fn close(&mut self, local: SocketAddr, remote: SocketAddr, now_ms: u64);
    pub fn reconcile(&mut self, sockets: &[Socket], owner_of: impl Fn(u32) -> Option<ProcessKey>, now_ms: u64);
    pub fn set_adapters(&mut self, adapters: &[Adapter]);
    pub fn expire(&mut self, now_ms: u64);
    pub fn iter(&self) -> impl Iterator<Item = &Flow>;
    pub fn listening(&self) -> &[Listener];   // Listener { socket: Socket, owner: Option<ProcessKey>, first_seen_ms: u64, closed_ms: Option<u64> }
}
```

Reglas y constantes:

| Regla | Valor |
| --- | --- |
| Dirección IPv4 dentro de IPv6 (`::ffff:a.b.c.d`) | se normaliza con `to_canonical()` en toda entrada |
| `Loopback` | el remoto es loopback **o** es igual a la dirección local (hablar con la propia IP no sale del equipo) |
| `Tunnel` | la dirección local pertenece a un adaptador túnel. El resto, `Network` |
| Dueño conocido | no se cambia por `None`: en `TIME_WAIT` se conserva |
| Flujo cerrado | sigue visible `CLOSED_VISIBLE_MS = 2_000` y luego se quita |
| UDP sin actividad | se cierra a los `UDP_IDLE_MS = 30_000` |
| TCP que falta en la tabla | se cierra si lleva más de 1.000 ms sin tráfico (ETW puede ir por delante de la tabla) |
| Máximo de flujos | `MAX_FLOWS = 65_536`; al pasarlo se quita el que lleva más tiempo sin actividad |

- [ ] **Paso 1: pruebas que fallan.** Direcciones de ejemplo: local `192.168.1.10:50000`, remoto `93.184.216.34:443`.

| Prueba | Comprueba |
| --- | --- |
| `traffic_accumulates_in_one_flow` | dos recibidos (100, 50) y un envío (30) → un flujo, `down_bytes == 150`, `up_bytes == 30` |
| `mapped_ipv4_is_the_same_flow` | tráfico por `::ffff:192.168.1.10` y tabla por `192.168.1.10` → un flujo |
| `own_address_counts_as_loopback` | local y remoto `192.168.1.10` → `Loopback`; también `127.0.0.1` y `::1` |
| `tunnel_adapter_sets_scope` | adaptador `10.8.0.2` con `tunnel: true` → `Tunnel` |
| `time_wait_keeps_owner` | establecida con dueño, luego `TimeWait` con `pid: None` → mismo dueño |
| `closed_flow_lingers_then_goes` | cerrada en t=10.000; `expire(11_999)` la conserva, `expire(12_001)` no |
| `fresh_etw_flow_survives_reconcile` | tráfico en t=5.000 y tabla sin él en t=5.500 → sigue abierto; en t=6.500 → cerrado |
| `udp_expires_when_idle` | última actividad en t=0; `expire(30_001)` lo cierra |
| `flow_flood_is_bounded` | 100.000 remotos UDP distintos → `iter().count() <= 65_536`, y conserva los más recientes |
| `ports_come_from_listeners` | `Listen` y UDP sin remoto → `listening()`, no `iter()` |

- [ ] **Paso 2:** `cargo test -p vigia-engine --test flows` falla: el módulo no existe.
- [ ] **Paso 3: implementar.** `HashMap<(Proto, SocketAddr, SocketAddr), Flow>`. Para el tope, quitar de golpe el 10 % más antiguo, y no uno por cada alta: así una avalancha no recorre la tabla entera cada vez.
- [ ] **Paso 4:** pruebas en verde. Commit `feat(engine): tabla de flujos`.

### Task 4: Procesos, velocidades y árbol

**Archivos:** Crear: `crates/vigia-engine/src/processes.rs`, `crates/vigia-engine/tests/processes.rs`

**Interfaces — consume:** `ProcessInfo` (Tarea 3). **Produce:**

```rust
pub struct Process { pub key: ProcessKey, pub info: ProcessInfo, pub services: Vec<String>, pub signature: Signature,
    pub first_seen_ms: u64, pub stopped_ms: Option<u64>, pub down_bytes: u64, pub up_bytes: u64, pub loopback_bytes: u64, .. }
impl Processes {
    pub fn started(&mut self, info: ProcessInfo, now_ms: u64);              // si ya existe, rellena lo que faltaba
    pub fn stopped(&mut self, pid: u32, started_ms: u64, now_ms: u64);
    pub fn reconcile(&mut self, all: Vec<ProcessInfo>, now_ms: u64);        // altas y bajas que ETW no dio
    pub fn current(&self, pid: u32) -> Option<ProcessKey>;                  // el vivo; si no hay, el último terminado
    pub fn traffic(&mut self, key: ProcessKey, scope: Scope, received: bool, bytes: u32);
    pub fn sample(&mut self, now_ms: u64);                                  // cierra la muestra de 1 s
    pub fn expire(&mut self, now_ms: u64, in_use: impl Fn(ProcessKey) -> bool);
    pub fn get(&self, key: ProcessKey) -> Option<&Process>;
    pub fn tree(&self) -> Vec<(ProcessKey, u16)>;                           // orden del árbol y profundidad
}
impl Process { pub fn rates(&self) -> (u64, u64); pub fn history(&self) -> (Vec<u32>, Vec<u32>); pub fn spark(&self) -> Vec<u32>; }
```

| Regla | Valor |
| --- | --- |
| Muestras | anillo de 300, una por segundo, por sentido; `u32` con saturación |
| Velocidad mostrada | media de las 2 últimas muestras completas (ETW entrega a golpes de hasta 1 s) |
| Hueco entre `sample` | más de 1.500 ms: se rellena con ceros, hasta 300 |
| Loopback | va a `loopback_bytes`; no cuenta en velocidades ni en `down/up_bytes` |
| Proceso terminado | visible 2.000 ms; su identidad se conserva 60.000 ms, o mientras tenga flujos |
| Padre válido | mismo PID **y** `started_ms` menor o igual que el del hijo; si no, el proceso es raíz |
| Orden entre hermanos | por `started_ms` y luego `pid`, para que no salten |

- [ ] **Paso 1: pruebas que fallan.**

| Prueba | Comprueba |
| --- | --- |
| `reused_pid_is_another_process` | pid 100 (inicio 1.000) recibe 500, termina; pid 100 (inicio 9.000) recibe 7 → 500 y 7 en claves distintas, y `current(100)` es la segunda |
| `late_traffic_goes_to_the_dead_process` | el proceso termina y sin otro con ese PID llega tráfico → se le apunta |
| `younger_parent_is_not_a_parent` | hijo con inicio 1.000 y "padre" con inicio 5.000 → los dos con profundidad 0 |
| `tree_is_depth_first` | 1 → (2 → 4, 3) → orden 1, 2, 4, 3 con profundidades 0, 1, 2, 1 |
| `parent_cycle_does_not_hang` | A y B, con el mismo inicio, uno padre del otro → `tree()` devuelve los dos una vez |
| `rate_is_mean_of_last_two_samples` | 1.000 y 3.000 bytes en dos segundos → 2.000 |
| `sleep_leaves_a_gap` | muestra en t=0, 5.000 bytes, muestra en t=60.000 → 59 ceros y ningún valor por encima de 5.000 |
| `loopback_is_separate` | 100 por loopback → `loopback_bytes == 100`, velocidad 0 |
| `started_twice_fills_gaps` | primero sin ruta, luego con ella → un proceso, con ruta y con sus bytes |

- [ ] **Paso 2:** fallan. **Paso 3:** implementar. **Paso 4:** en verde.
- [ ] **Paso 5:** commit `feat(engine): procesos, velocidades y árbol`.

### Task 5: Monitor, consultas y CSV

**Archivos:**
- Crear: `crates/vigia-engine/src/monitor.rs`, `crates/vigia-engine/src/view.rs`, `crates/vigia-engine/src/runner.rs`, `crates/vigia-engine/tests/{monitor,perf}.rs`
- Modificar: `crates/vigia-engine/src/{lib,system}.rs`, `.github/workflows/ci.yml`

**Interfaces — consume:** `Flows`, `Processes`. **Produce:**

```rust
// system.rs
pub type EventSink = Arc<dyn Fn(SourceEvent) + Send + Sync>;
pub type Verifier = Arc<dyn Fn(&str) -> Signature + Send + Sync>;
pub struct Coverage { pub level: Level, pub reason: Option<BasicReason> }
pub trait SystemSource: Send {
    fn start(&mut self, sink: EventSink) -> Coverage;
    fn processes(&mut self) -> io::Result<Vec<ProcessInfo>>;
    fn sockets(&mut self) -> io::Result<Vec<Socket>>;
    fn adapters(&mut self) -> io::Result<Vec<Adapter>>;
    fn services(&mut self) -> io::Result<HashMap<u32, Vec<String>>>;
    fn tcp_stats(&mut self, flows: &[(SocketAddr, SocketAddr)]) -> Vec<Option<TcpStats>>;
    fn lost_events(&self) -> u64;
    fn verifier(&self) -> Verifier;
}
// monitor.rs — puro
impl Monitor {
    pub fn new(coverage: Coverage) -> Self;
    pub fn apply(&mut self, event: SourceEvent, now_ms: u64);
    // Lo que el hilo le va dando:
    pub fn set_processes(&mut self, all: Vec<ProcessInfo>, now_ms: u64);
    pub fn set_sockets(&mut self, sockets: &[Socket], now_ms: u64);
    pub fn set_adapters(&mut self, adapters: &[Adapter]);
    pub fn set_services(&mut self, services: HashMap<u32, Vec<String>>);
    pub fn set_signature(&mut self, path: &str, signature: Signature);
    pub fn set_lost_events(&mut self, lost: u64);
    pub fn stats_targets(&mut self, max: usize) -> Vec<(SocketAddr, SocketAddr)>;  // por turnos
    pub fn set_stats(&mut self, targets: &[(SocketAddr, SocketAddr)], stats: Vec<Option<TcpStats>>);
    pub fn pending_paths(&self) -> Vec<String>;                                   // firma aún pendiente
    pub fn tick(&mut self, now_ms: u64);                                          // muestra de 1 s y caducidades
    // Lo que pregunta la interfaz:
    pub fn status(&self) -> Event;
    pub fn query(&self, query: &Query, now_ms: u64) -> Event;
    pub fn detail(&self, key: ProcessKey, now_ms: u64) -> Event;
    pub fn csv(&self, query: &Query, now_ms: u64) -> Result<(String, u32), Event>;
}
// lib.rs
impl Engine { pub fn with_monitor(source: Box<dyn SystemSource>) -> Self; }  // Engine::new() sigue sin monitor
```

Cadencia del hilo (`runner.rs`): conexiones 500 ms, muestra 1 s, adaptadores y servicios 5 s, `tcp_stats` 2 s, lista de procesos 2 s en modo básico y 10 s en modo completo. Las llamadas a Windows se hacen **fuera** del cerrojo del `Monitor`; dentro solo se aplica el resultado. Si una fuente falla, se conserva lo anterior. `start` va antes que la primera lista de procesos, para no perder los que arranquen entre medias. Las firmas se piden por ruta a un hilo propio. Al soltar `Engine`, los hilos terminan y la fuente cierra su sesión.

Reglas de las vistas:

- Buscar: el texto se parte por espacios y **todas** las partes deben aparecer, sin distinguir mayúsculas, en el conjunto de textos de la fila (nombre, PID, ruta, usuario, servicios, extremos, protocolo, puerto).
- Procesos sin orden ni búsqueda: árbol. Con cualquiera de los dos: lista plana con `depth` 0.
- Los desconocidos (`null`) van al final tanto en orden ascendente como descendente. Los empates se resuelven por clave, para que las filas no bailen.
- `limit` se recorta a 500. Una columna que no es de la vista da `bad_request`.
- `New` durante 2.000 ms desde la primera vez, salvo lo que ya existía al abrir Vigía.
- En modo básico, velocidades y bytes son `null`.

- [ ] **Paso 1: pruebas que fallan** en `tests/monitor.rs`, sobre `Monitor` y con eventos escritos a mano:

| Prueba | Comprueba |
| --- | --- |
| `vpn_is_not_counted_twice` | navegador 1.000 bytes por túnel y proceso del túnel 1.050 por red → `down_rate` corresponde a 1.050, no a 2.050 |
| `kernel_vpn_still_has_a_total` | 1.000 bytes por túnel y nada por red → el total corresponde a 1.000 |
| `search_needs_every_word` | `"CHROME 443"` encuentra la conexión de chrome al 443 y no la suya al 80 |
| `unknown_values_sort_last` | por RTT ascendente y descendente, las filas sin RTT van al final |
| `sorting_flattens_the_tree` | con `sort`, toda `depth` es 0 |
| `foreign_column_is_bad_request` | `view: ports`, `column: rtt` |
| `offset_past_the_end_is_empty` | `offset: 9_999` → `rows` vacío y `total` correcto |
| `basic_level_has_null_bytes` | `down_rate` y `down_bytes` son `None` |
| `existing_items_are_not_new` | la primera foto sale `Normal`; lo que aparece después, `New` |
| `exposure_depends_on_the_address` | `127.0.0.1` y `::1` → `Local`; `0.0.0.0`, `::` y `192.168.1.10` → `Exposed` |
| `csv_is_safe_to_open` | un proceso llamado `=cmd,"x"` sale como `"'=cmd,""x"""`; empieza por BOM UTF-8; fin de línea CRLF; sin línea de comandos |
| `csv_ignores_the_page` | 600 filas con `limit: 50` → 600 líneas y cabecera con los nombres de `Column` |

- [ ] **Paso 2: prueba del hilo** `runner_feeds_and_stops`, con una `SystemSource` falsa: tras `with_monitor`, `Query` devuelve su proceso antes de 2 s; al soltar `Engine`, la fuente queda soltada antes de 1 s.
- [ ] **Paso 3:** `Engine::new()` responde `unavailable` a los comandos del monitor. Prueba `monitor_commands_without_monitor`.
- [ ] **Paso 4:** implementar hasta que pase todo. `ExportCsv` escribe el fichero en `lib.rs`; los errores de disco salen como `io`.
- [ ] **Paso 5: umbral de rendimiento.** `tests/perf.rs`, `#[ignore = "release"]`: 1.000.000 de eventos `Traffic` repartidos en 10.000 flujos y 300 procesos, y 100 consultas ordenadas de 50 filas sobre ese estado. Medir aquí y fijar el umbral en cuatro veces lo medido, para que CI no falle por ir en un equipo más lento. Añadir a `ci.yml`: `cargo test --release -p vigia-engine --test perf -- --ignored`.
- [ ] **Paso 6:** commit `feat(engine): monitor en vivo, consultas y CSV`.

### Task 6: Conexiones y adaptadores de Windows

**Archivos:** Crear: `crates/vigia-win/src/{tables,adapters}.rs`, `crates/vigia-win/tests/live.rs`. Modificar: `crates/vigia-win/{Cargo.toml,src/lib.rs}`

**Interfaces — produce:** `tables::sockets() -> io::Result<Vec<Socket>>`, `adapters::adapters() -> io::Result<Vec<Adapter>>`.

- [ ] **Paso 1: pruebas que fallan**, sin permisos especiales:

```rust
#[test]
fn sees_its_own_listener_and_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let sockets = tables::sockets().unwrap();
    let me = Some(std::process::id());
    assert!(sockets.iter().any(|s| s.pid == me && s.local == listener.local_addr().unwrap() && s.state == Some(TcpState::Listen)));
    assert!(sockets.iter().any(|s| s.pid == me && s.local == client.local_addr().unwrap() && s.remote == client.peer_addr().ok()));
}
```

  Y las equivalentes `sees_its_own_udp_socket` (`remote: None`, `state: None`) y `sees_ipv6` (`[::1]:0`). En `adapters.rs`, pruebas de la función pura `is_tunnel(if_type: u32, description: &str) -> bool`: tipos 23, 53 y 131 → sí; 6 y 71 → no; 6 con descripción `TAP-Windows Adapter V9` → sí (OpenVPN se anuncia como Ethernet); 6 con `Hyper-V Virtual Ethernet Adapter` → no (con un conmutador externo, por ahí sale el tráfico real).
- [ ] **Paso 2: implementar.** Partir de `tcp_rows`, `udp_rows` y `rows` de `git show spikes-fase-0:spikes/s2-attribution/src/owners.rs`, añadiendo el estado y conservando las filas con PID 0 como `pid: None`. Dos cambios sobre el prototipo: un `Result` en lugar de `assert!` si el tamaño no cuadra, y no más de 5 reintentos si la tabla sigue creciendo. Adaptadores con `GetAdaptersAddresses`, solo los activos.
- [ ] **Paso 3:** en verde sin elevar. Medir `sockets()` con 100 llamadas en `--release`: si la media pasa de 5 ms, subir su cadencia a 1 s y anotarlo aquí.
- [ ] **Paso 4:** commit `feat(win): tabla de conexiones y adaptadores`.

### Task 7: Identidad de procesos, servicios y firma

**Archivos:** Crear: `crates/vigia-win/src/{process,services,signature}.rs`. Modificar: `crates/vigia-win/tests/live.rs`

**Interfaces — produce:** `process::all() -> io::Result<Vec<ProcessInfo>>`, `process::describe(pid: u32) -> Option<ProcessInfo>`, `services::by_pid() -> io::Result<HashMap<u32, Vec<String>>>`, `signature::verify(path: &str) -> Signature`.

| Dato | API |
| --- | --- |
| Lista, padre, nombre e **inicio** | `NtQuerySystemInformation`, clase 5 (`SystemProcessInformation`): los da de todos los procesos sin administrador, y sin el inicio no se distingue un PID reutilizado. `CreateTime` está en el desplazamiento 32, dentro de `Reserved1`. El PID 0 no tiene nombre: `Idle` |
| Ruta | `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` y `QueryFullProcessImageNameW` |
| Línea de comandos | `NtQueryInformationProcess` (en `windows::Wdk`), clase 60 (`ProcessCommandLineInformation`): basta el permiso limitado y no lee memoria ajena |
| Usuario | `OpenProcessToken` + `LookupAccountSidW`, con caché por SID |
| Servicios | `EnumServicesStatusExW`, los que están en marcha, con su nombre visible |
| Firma | `WinVerifyTrust`; si el fichero no lleva firma, buscarla en los catálogos (`CryptCATAdminAcquireContext2`, `CryptCATAdminCalcHashFromFileHandle2`, `CryptCATAdminEnumCatalogFromHash`) y volver a verificar |

Si el proceso no se puede abrir, sus opcionales son `None`. La firma se comprueba con `WTD_REVOKE_NONE` y `WTD_CACHE_ONLY_URL_RETRIEVAL`, para no salir a Internet, y su caché usa ruta + fecha + tamaño.

- [ ] **Paso 1: pruebas que fallan.**

| Prueba | Comprueba |
| --- | --- |
| `describes_itself` | `describe(std::process::id())`: ruta igual a `current_exe()`, línea de comandos y usuario presentes, inicio de hace menos de 10 minutos |
| `system_process_is_listed` | `all()` contiene el PID 4 con nombre `System` |
| `unreadable_processes_are_kept` | todos los de `all()` tienen nombre, y todos salvo los PID 0 y 4 tienen inicio; sin elevar, alguno tiene `path: None` |
| `services_have_owners` | `by_pid()` no está vacío y todos sus PID están en `all()` (admitiendo 2 de diferencia por carreras) |
| `catalog_signature_is_valid` | `C:\Windows\System32\cmd.exe`, que no lleva firma propia → `Valid`, firmante que contiene `Microsoft` |
| `embedded_signature_is_valid` | `C:\Windows\System32\curl.exe`, que sí la lleva → lo mismo |
| `unsigned_file` | copia de `current_exe()` → `Unsigned` |
| `tampered_file_is_not_valid` | copia de `curl.exe` con un byte de código cambiado → no `Valid` |
| `missing_file_is_unknown` | ruta inexistente → `Unknown` |

- [ ] **Paso 2:** implementar. Cada handle, con un tipo que lo cierre al soltarse (`windows::core::Owned` donde sirva).
- [ ] **Paso 3:** en verde sin elevar, y **[ADMIN]** la misma suite en una terminal elevada. Anotar cuántos procesos quedan sin ruta en cada caso.
- [ ] **Paso 4:** commit `feat(win): identidad, servicios y firma de procesos`.

### Task 8: Sesión ETW

**Archivos:** Crear: `crates/vigia-win/src/etw.rs`, `crates/vigia-win/tests/etw_live.rs`

**Interfaces — produce:**

```rust
pub struct EtwSession { .. }              // al soltarla, detiene la sesión
impl EtwSession { pub fn start(sink: EventSink) -> Result<Self, BasicReason>; pub fn lost_events(&self) -> u64; }
```

- Una sesión, `vigia-monitor`, con dos proveedores: Kernel-Network `7DD42A49-5329-4832-8DFD-43D979153A88`, máscara `0x30`; Kernel-Process `22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716`, máscara `0x10`. Búferes de 64 KB, entre 64 y 256.
- Eventos de red: `parse` de `owners.rs` (S2) tal cual, con el intercambio de extremos en UDP recibido (43 y 59) y los puertos en orden de red. 13 y 29 (cierre) → `TcpClosed`.
- Eventos de proceso: 1 → `ProcessStarted`; 2 → `ProcessStopped`. `ImageName` llega como `\Device\HarddiskVolumeN\...`: el nombre sale de ahí, y la ruta, la línea de comandos y el usuario, de `process::describe`, solo si el inicio coincide.
- **Orden de arranque:** comprobar elevación (`NotElevated`) → `CreateMutexW("Global\\vigia-monitor")` (`AlreadyRunning` si ya existe) → solo entonces cerrar una sesión huérfana del mismo nombre → abrir (`EtwFailed`).
- Eventos perdidos: `ControlTraceW` con `EVENT_TRACE_CONTROL_QUERY`, como en `s1-etw-usage`. Se suman `EventsLost` y `RealTimeBuffersLost`.

- [ ] **Paso 1: prueba sin permisos** `not_elevated_is_reported`: si el proceso no está elevado, `start` da `NotElevated`; si lo está, no comprueba nada.
- [ ] **Paso 2: pruebas `#[ignore = "admin"]`:**

| Prueba | Comprueba |
| --- | --- |
| `download_is_attributed` | servidor y cliente propios por loopback, 1 MiB → bytes recibidos por este PID entre 1.048.576 y +5 % en 3 s |
| `short_process_has_a_name` | `cmd /c exit` 20 veces → 20 `ProcessStarted` con nombre `cmd.exe` y 20 `ProcessStopped` con la misma clave |
| `second_session_does_not_steal` | con una sesión abierta, la segunda da `AlreadyRunning` y la primera sigue recibiendo eventos |
| `orphan_session_is_recovered` | crear la sesión con `logman`, sin mutex → `start` funciona |
| `drop_stops_the_session` | tras soltarla, `logman query vigia-monitor -ets` falla |

- [ ] **Paso 3: implementar.** Riesgo conocido: en los eventos de proceso v3 hay un SID antes de `ImageName`, y `ferrisetw` no se ha probado con él. Si `ImageName` no se puede leer, usar `process::describe(pid)` y anotar cuántos quedan sin nombre.
- [ ] **Paso 4 [ADMIN]:** `cargo test -p vigia-win --test etw_live -- --ignored --test-threads=1`, todo en verde. `logman query -ets` no muestra `vigia-monitor`.
- [ ] **Paso 5:** commit `feat(win): sesión ETW de red y procesos`.

### Task 9: Primer corte completo

**Archivos:** Modificar: `crates/vigia-win/src/lib.rs`, `crates/vigia-cli/{Cargo.toml,src/main.rs}`, `app/src-tauri/{Cargo.toml,src/lib.rs}`

**Interfaces — produce:** `vigia_win::WindowsSource::new() -> Self`, que implementa `SystemSource`. `vigia-cli monitor [--seconds N]`: cada segundo, una línea de estado y los 10 procesos con más tráfico; con `--json`, el evento tal cual.

- [ ] **Paso 1:** implementar `WindowsSource`; `tcp_stats` devuelve `None` hasta la Tarea 10. `vigia-cli pipe` sigue con `Engine::new()`: sus pruebas no deben depender del equipo. La app usa `Engine::with_monitor`.
- [ ] **Paso 2: prueba** en `tests/cli.rs`: `monitor --seconds 2 --json` acaba con código 0, el último estado es `full` o `basic`, y hay al menos un proceso.
- [ ] **Paso 3 [ADMIN], contraste con la realidad:** `vigia-cli monitor --seconds 60` mientras el `curl` de Git descarga `https://proof.ovh.net/files/10Mb.dat`. Pasa si los bytes de `curl.exe` se desvían menos del 5 % de lo que dice `curl`, y si con la VPN activa el total no llega al doble.
- [ ] **Paso 4 [ADMIN], contraste con TCPView:** comparar las conexiones establecidas de `vigia-cli` con `Get-NetTCPConnection` en el mismo segundo. Diferencia admitida: las que nacen o mueren entre ambas fotos.
- [ ] **Paso 5:** anotar los números en `docs/fase-1-mediciones.md`. Commit `feat: monitor en vivo de extremo a extremo`.

### Task 10: RTT y retransmisiones

**Archivos:** Crear: `crates/vigia-win/src/tcp_stats.rs`. Modificar: `crates/vigia-win/src/lib.rs`, `crates/vigia-win/tests/etw_live.rs`

**Interfaces — produce:** `TcpStatsReader::read(&mut self, flows: &[(SocketAddr, SocketAddr)]) -> Vec<Option<TcpStats>>`.

- Se activa una vez por conexión con `SetPerTcpConnectionEStats` (`TcpConnectionEstatsPath`) y se lee con `GetPerTcpConnectionEStats`; en IPv6, las variantes `Tcp6`. `rtt_us` = `SmoothedRtt` × 1.000; si vale 0 todavía no hay medida y es `None`. `retransmits` = `PktsRetrans`.
- Activarlo exige administrador: en modo básico no se llama.
- El motor solo pide las que están establecidas y no son loopback, y como mucho 500 por pasada, por turnos.

- [ ] **Paso 1: prueba `#[ignore = "admin"]`** `external_connection_has_rtt`: conexión TCP a `1.1.1.1:443`, un envío, y a los 3 s `rtt_us` entre 100 y 5.000.000.
- [ ] **Paso 2: prueba del motor** `stats_are_polled_in_turns`, con fuente falsa: 1.200 conexiones quedan todas consultadas en 3 pasadas.
- [ ] **Paso 3:** implementar; medir una pasada con las conexiones reales y anotarla. Si supera 50 ms, bajar el tope a 200.
- [ ] **Paso 4 [ADMIN]:** en verde. Commit `feat: RTT y retransmisiones por conexión`.

### Task 11: Base de la interfaz

**Antes de empezar:** cargar las skills `frontend-design` (dirección visual) y, para las gráficas de la Tarea 13, `dataviz`.

**Archivos:**
- Crear: `app/src/{i18n.ts,format.ts,usePoll.ts,DataTable.tsx,style.css}` y una prueba por cada uno de los cuatro primeros
- Modificar: `app/src/{App,main}.tsx`, `app/src/App.test.tsx`, `app/index.html`, `app/src-tauri/tauri.conf.json`

**Interfaces — produce:**

```ts
// i18n.ts — `en` se declara `satisfies Record<keyof typeof es, string>`: si falta un texto, no compila
export type Lang = "es" | "en";
export function t(key: TextKey, vars?: Record<string, string | number>): string;
export function setLang(lang: Lang): void;               // se guarda en localStorage; de partida, navigator.language
// format.ts
export function rate(bytesPerSecond: number | null): string;   // null → "—"; 0 → "0"; 1536 → "1,5 KB/s"
export function bytes(n: number | null): string;
export function age(fromMs: number, nowMs: number): string;    // "12 s", "3 min", "2 h", "4 d"
// usePoll.ts — una petición cada vez; se para con la ventana oculta; conserva lo último si falla
export function usePoll(cmd: Command, everyMs?: number): { event?: Event; failed: boolean };
// DataTable.tsx
export interface ColumnDef<Row> { id?: Column /* sin id no se ordena: la minigráfica */; label: TextKey; width: number; align?: "end"; cell: (row: Row) => ReactNode }
export function DataTable<Row>(props: { view: View; columns: ColumnDef<Row>[]; filter: string; process?: ProcessKey;
    rowKey: (row: Row) => string; onOpen?: (row: Row) => void }): JSX.Element;
```

`DataTable`: filas de 24 px que se reutilizan (clave de React = posición en pantalla); pide las visibles y 20 más por cada lado; una pulsación en la cabecera ordena, otra invierte y la tercera quita el orden; la selección va por `rowKey` y no por posición, para que no salte al reordenarse; flechas, Re Pág, Av Pág, Inicio, Fin y Entrar; `role="grid"` con `aria-rowcount`, `aria-rowindex` y `aria-sort`; Ctrl+C copia las filas seleccionadas separadas por tabuladores. Filas `new` y `closed` con fondo **y** marca de texto, no solo color.

- [ ] **Paso 1: pruebas que fallan.**

| Prueba | Comprueba |
| --- | --- |
| `format` | los ejemplos de arriba en `es`; en `en`, `1.5 KB/s` |
| `i18n` | `es` y `en` tienen las mismas claves y las mismas variables `{x}` en cada texto |
| `usePoll: una cada vez` | con una respuesta de 1 s y `everyMs: 250` nunca hay dos peticiones pendientes |
| `usePoll: ventana oculta` | con `document.hidden` no pide; al volver, pide enseguida |
| `usePoll: respuesta vieja` | si cambia `cmd`, la respuesta del anterior se descarta |
| `DataTable: solo lo visible` | 5.000 filas y 600 px de alto → menos de 80 filas en el DOM |
| `DataTable: selección estable` | la fila seleccionada cambia de posición → sigue seleccionada |
| `DataTable: orden` | tres pulsaciones → descendente, ascendente, sin orden, reflejado en la petición y en `aria-sort` |

- [ ] **Paso 2:** implementar. Partir de `git show spikes-fase-0:spikes/s4-ui-volume/src/main.tsx`, sin la barra comprimida. Tema con `color-scheme` y `light-dark()`: sistema, claro u oscuro. Ventana de 1280×800, mínimo 900×600, y los argumentos de WebView2 de las restricciones.
- [ ] **Paso 3:** `npm run lint`, `typecheck` y `test` en verde. Commit `feat(app): tabla, textos y tema`.

### Task 12: Vistas Procesos, Conexiones y Puertos

**Archivos:** Crear: `app/src/views/{Processes,Connections,Ports}.tsx`, `app/src/Spark.tsx`, `app/src/views/views.test.tsx`. Modificar: `app/src/App.tsx`

Columnas, en este orden:

| Vista | Columnas |
| --- | --- |
| Procesos | Nombre (con sangría y servicios), PID, Bajada, Subida, minigráfica, Recibido, Enviado, Conexiones, Puertos, Firma, Usuario |
| Conexiones | Proceso, Protocolo, Local, Remoto, Estado, Recibido, Enviado, RTT, Retransmisiones, Antigüedad |
| Puertos | Puerto, Protocolo, Dirección, Alcance, Proceso, PID |

Barra superior: pestañas con recuento, búsqueda (Ctrl+F), total de red, idioma y tema. Barra de estado: nivel, eventos perdidos **si hay alguno** y "VPN activa" con la explicación de que el total no la cuenta dos veces.

- Alcance: "Solo este equipo" o "Red". La ayuda de "Red" dice que el firewall puede estar bloqueándolo: esa comprobación llega en la Fase 2.
- Conexiones por túnel: etiqueta "VPN" junto al extremo local. Loopback: "Local".
- Firma: "Válida" con el firmante, "Sin firma", "No válida", "Comprobando…" o "—".

- [ ] **Paso 1: pruebas que fallan**, con el motor simulado como en `App.test.tsx`: cada vista pinta una fila de `messages.json` con todas sus columnas; la fila con todo a `null` enseña "—" y ningún `null`, `NaN` ni `undefined`; en modo básico, Procesos y Conexiones enseñan el aviso; escribir en la búsqueda manda `filter` a los 150 ms; cambiar de pestaña conserva la búsqueda.
- [ ] **Paso 2:** implementar. `Spark` es un `<svg>` con una línea, sin animación, con `aria-hidden` porque la velocidad ya está en texto.
- [ ] **Paso 3:** `tauri dev`: comprobar las tres vistas en los dos temas y los dos idiomas, con captura solo de la ventana propia (`PrintWindow`).
- [ ] **Paso 4:** commit `feat(app): vistas de procesos, conexiones y puertos`.

### Task 13: Detalle, exportar y elevar

**Archivos:**
- Crear: `app/src/views/ProcessDetail.tsx` y su prueba
- Modificar: `app/src/App.tsx`, `app/src-tauri/{Cargo.toml,src/lib.rs,capabilities/default.json}`, `app/package.json`

**Interfaces — produce:** comandos de Tauri `relaunch_elevated() -> Result<(), String>` y `pick_csv_path(suggested: String) -> Option<String>`.

- Detalle: panel lateral con nombre, ruta, línea de comandos, firma, usuario, servicios, tráfico local aparte, gráfica de 5 minutos (subida y bajada) y sus Conexiones y Puertos con `DataTable` y `process`. Si el proceso termina, lo dice y conserva lo último.
- La línea de comandos va en una sección plegada: puede llevar secretos y salir en capturas de pantalla.
- Exportar: `tauri-plugin-dialog` pide la ruta, desde Rust, y el motor escribe. Exporta lo buscado y ordenado, no solo lo visible. Al acabar, dice cuántas filas.
- Reiniciar como administrador: `ShellExecuteW` con `runas` y el ejecutable actual; solo si Windows lo acepta se cierra la ventana actual. Si se cancela el UAC, no pasa nada.

- [ ] **Paso 1: pruebas que fallan:** el detalle pide `connections` con `process`; al recibir `not_found` conserva los datos y enseña "Terminado"; Exportar no manda `export_csv` si se cancela el diálogo; el botón de elevar sale solo con `not_elevated`; con `already_running` sale el aviso de la otra ventana.
- [ ] **Paso 2:** implementar. `cargo deny check` con la dependencia nueva.
- [ ] **Paso 3 [USUARIO]:** abrir sin elevar, pulsar el botón y aceptar el UAC: vuelve en modo completo, con una sola ventana. Repetir cancelando el UAC. Con la elevada abierta, abrir otra: aviso de modo básico.
- [ ] **Paso 4:** abrir un CSV exportado en Excel o LibreOffice: acentos y columnas bien.
- [ ] **Paso 5:** commit `feat(app): detalle, exportación y elevación`.

### Task 14: Rendimiento y versión 0.1

**Archivos:** Crear: `tools/medir.ps1`, `docs/lista-de-comprobacion.md`. Modificar: `docs/fase-1-mediciones.md`, `docs/plan-de-accion.md`, `README.md`, `Cargo.toml`, `app/package.json`

- [ ] **Paso 1: `tools/medir.ps1`**, a partir de `git show spikes-fase-0:spikes/tools/Measure-Tree.ps1`: 60 s de memoria privada y procesador de la app y todos sus procesos.
- [ ] **Paso 2 [ADMIN]: medir** la compilación `--release` en modo completo, con la vista Procesos abierta:

| Situación | Umbral |
| --- | --- |
| En reposo, procesador | < 2 % del total del equipo, como lo cuenta el Administrador de tareas |
| En reposo, memoria privada | < 250 MB |
| Minimizada, procesador | < 0,5 % |
| Descarga sostenida de 60 s, eventos perdidos | 0 |
| 30 minutos abierta, crecimiento de memoria | < 10 MB entre el minuto 5 y el 30 |

  Si algo no cumple, perfilar y arreglar antes de seguir. No se cambia el umbral sin preguntar.
- [ ] **Paso 3: gráficas con `--disable-gpu`:** fotogramas ≤ 20 ms en ≥ 95 % con el detalle abierto. **[USUARIO]** Si hay otro equipo más modesto, o con Windows 10 22H2, repetir allí. Si no lo hay, queda como pendiente escrito.
- [ ] **Paso 4: `docs/lista-de-comprobacion.md`:** lo que se comprueba a mano en cada versión, sacado de los pasos [ADMIN] y [USUARIO] de este plan, incluidos suspender y reanudar, conectar y desconectar la VPN, y navegar solo con teclado.
- [ ] **Paso 5:** versión 0.1.0, README con cómo usarla y sus límites, `npm run tauri build`. Instalador **sin firmar**: solo para uso propio.
- [ ] **Paso 6:** CI en verde, revisión de toda la rama y commit `chore: versión 0.1.0`.
- [ ] **Paso 7 [USUARIO], criterio de salida:** una semana usándola en lugar de TCPView. Cada vez que haga falta abrir TCPView, se anota el motivo; cada motivo es un fallo que arreglar antes de dar la fase por cerrada.

## Fuera de esta fase

Nombres de dominio, estado del firewall por puerto y "¿por qué no puedo usar el puerto X?" (Fase 2); historial al cerrar la ventana y bandeja (Fase 5); cerrar conexiones y procesos (Fase 8); prueba automática que maneje la ventana real (Fase 9: aquí cubren ese hueco las pruebas de cada vista, la del CLI y la lista de comprobación); contraer ramas del árbol y elegir columnas (si se echan de menos en la semana de uso).
