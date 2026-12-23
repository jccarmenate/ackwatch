# Cortafuegos · plan

Estado: programado el 2026-12-23; falta lo que se prueba a mano ([lista](../lista-de-comprobacion.md#cortafuegos)). Se conserva como registro: las casillas no se marcaron, y las rutas son las de entonces.

> **Para quien lo ejecute:** SUB-SKILL OBLIGATORIA: superpowers:executing-plans (o
> superpowers:subagent-driven-development), tarea a tarea. Cada tarea va prueba en rojo → código → prueba en
> verde → commit.

**Objetivo:** bloquear por defecto, avisar de lo que intenta conectarse, y que las reglas se limpien y se hereden solas.

**Arquitectura:** `vigia-engine::firewall` decide sin conocer Windows; `vigia-win::firewall` pone los filtros y avisa de
los bloqueos; `vigia-app` añade una pestaña y una ventana de aviso. Hablan con `Command` y `Event`, como hasta ahora.

**Tecnología:** `windows` 0.62.2, ya instalado, con las funciones `WindowsFilteringPlatform`, `Rpc` y `Security_Isolation`
si hicieran falta. Ninguna dependencia nueva.

**Especificación:** [cortafuegos-diseno.md](../cortafuegos-diseno.md).

## Restricciones

- Rama `fase-8-cortafuegos`, que sale de `fase-1`. Subir o unir, solo con permiso.
- No tocar simplewall ni el Firewall de Windows. No copiar nada de simplewall.
- **Las pruebas no pueden dejar a nadie sin red:** usan una sesión WFP dinámica, que Windows deshace al morir el
  proceso, y filtros que solo afectan al ejecutable de prueba. El bloqueo general se prueba al final, con aviso.
- Las rutas se comparan sin distinguir mayúsculas. Textos en español e inglés. Dato desconocido: `—`.
- Avisar en texto antes de cada petición de administrador; juntar las pruebas elevadas en una sola.

## Qué puede fallar y no se ve en una prueba normal

1. Se cae a mitad de activar: o están todos los filtros o ninguno (tarea 4).
2. El fichero de decisiones está cortado o es de otra versión: no se pierde lo permitido sin decirlo; se conserva la
   copia dañada y se avisa (tarea 3).
3. Una app nueva hace cien intentos por segundo: un solo aviso, y ni la memoria ni el procesador crecen (tarea 2).
4. Falta la unidad de un programa permitido: su regla sigue al volver a conectarla (tarea 2).
5. Un programa sin firma, o firmado por otro, se pone en la carpeta de la versión nueva: no hereda (tarea 1).

## Tareas

### 1. Decisiones y herencia

**Ficheros:** crear `crates/vigia-engine/src/firewall.rs`; pruebas en `crates/vigia-engine/tests/firewall.rs`.

**Produce:**

```rust
pub enum Decision { Allow, Block }            // serde
pub struct App { pub path: String, pub decision: Decision, pub signer: Option<String> }  // serde
pub struct Rules { pub on: bool, pub apps: Vec<App>, pub windows: BTreeMap<String, bool> }  // serde
impl Rules {
    pub fn decide(&mut self, path: &str, decision: Decision, signature: &Signature);
    pub fn forget(&mut self, path: &str);
    pub fn find(&self, path: &str) -> Option<&App>;
    /// La decisión de otra versión del mismo programa.
    pub fn inherited(&self, path: &str, signature: &Signature) -> Option<Decision>;
}
```

`signer` solo se guarda si la firma es `Valid`. La carpeta se compara cambiando cada grupo de cifras por `#`.

- [ ] Pruebas de `inherited`, con Discord permitido en `C:\Users\x\AppData\Local\Discord\app-1.0.9170\Discord.exe` y
  firmante `Discord Inc.`: `app-1.0.9171` y mismo firmante → `Allow`; otro firmante, `Unsigned`, `Invalid`, `Pending`,
  otro nombre u otra carpeta (`...\Otro\app-1.0.9171`) → `None`; el antiguo sin firmante → `None`; `Block` se hereda;
  con dos antiguos que se contradicen → `None`; y `WindowsApps\Claude_1.2.3.0_x64__abc\claude.exe` → `Claude_1.2.4.0_…`.
- [ ] Pruebas de `decide` y `find`: cambiar de idea no duplica; mayúsculas distintas son el mismo programa.
- [ ] Commit `feat(engine): decisiones del cortafuegos y herencia entre versiones`.

### 2. Intentos, avisos y limpieza

**Ficheros:** `crates/vigia-engine/src/firewall.rs` y sus pruebas.

**Consume:** `Rules`. **Produce:**

```rust
pub struct Attempt { pub path: String, pub remote: SocketAddr, pub proto: Proto, pub inbound: bool }
pub enum Presence { Exists, Gone, Unknown }
pub struct Firewall { pub rules: Rules, .. }
impl Firewall {
    /// `true` si hay que mirar su firma: es la primera vez que se ve.
    pub fn attempt(&mut self, attempt: Attempt, now_ms: u64) -> bool;
    /// Con la firma ya mirada: hereda (y devuelve `true`: hay que rehacer los filtros) o queda para avisar.
    pub fn verified(&mut self, path: &str, signature: Signature) -> bool;
    pub fn notice(&self, now_ms: u64) -> Option<Notice>;      // el que toca, y cuántos esperan
    pub fn later(&mut self, path: &str, now_ms: u64);         // 15 minutos
    /// Devuelve las rutas borradas.
    pub fn clean(&mut self, presence: impl Fn(&str) -> Presence) -> Vec<String>;
}
```

- [ ] Pruebas: 10.000 intentos del mismo programa → una entrada, 10.000 contados, un aviso; un bloqueado cuenta pero no
  avisa; un permitido no se apunta como pendiente; "más tarde" lo calla 15 minutos y luego vuelve; dos programas salen
  por orden de llegada con "1 más"; `Pending` no avisa hasta tener la firma.
- [ ] Pruebas de `clean`: `Gone` se borra, permitido, bloqueado o pendiente; `Unknown` se queda; `System` y las reglas de
  Windows no se tocan.
- [ ] Más de 1.000 pendientes: se olvida el más antiguo.
- [ ] Commit `feat(engine): intentos bloqueados, avisos y limpieza`.

### 3. Guardar y mensajes

**Ficheros:** `crates/vigia-protocol/src/{lib,rows}.rs`, `crates/vigia-engine/src/{lib,firewall,system,view}.rs`,
`crates/vigia-protocol/tests/fixtures/messages.json`; el CLI, si compara la versión.

**Produce:** protocolo 4.

- `View::Firewall`; `Event::FirewallRows { total, offset, rows: Vec<FirewallRow> }` con
  `FirewallRow { path, name, status: Pending|Allowed|Blocked, remote: Option<Endpoint>, attempts, last_ms, signature }`.
- `Command::Firewall(FirewallCommand)`: `Enable`, `Disable`, `Decide { path, decision }`, `Later { path }`,
  `Forget { path }`, `Windows { id, on }`. Contestan `Event::Firewall(FirewallStatus)` o `Event::Error`.
- `FirewallStatus { on, available, simplewall, windows: Vec<(String, bool)>, waiting: u32, notice: Option<Notice> }`,
  también con `Command::FirewallStatus`.
- En `system.rs`, lo que implementará Windows:

```rust
pub trait Wall: Send {
    fn apply(&mut self, rules: &Rules) -> io::Result<()>;   // o todo o nada
    fn remove(&mut self) -> io::Result<()>;
    fn watch(&mut self, sink: Arc<dyn Fn(Attempt) + Send + Sync>) -> io::Result<()>;
    fn presence(&self, path: &str) -> Presence;
    fn load(&self) -> io::Result<Rules>;                    // sin fichero: `Rules::default()`
    fn save(&self, rules: &Rules) -> io::Result<()>;
    fn simplewall(&self) -> bool;
}
```

- Si `apply` falla, la decisión no se guarda: lo que enseña la pestaña es siempre lo que está puesto.
- `Rules` ilegible: `load` da error, el fichero pasa a `.dañado`, y la pestaña lo dice.

- [ ] Pruebas con un `Wall` falso: decidir aplica y luego guarda; si aplicar falla, no cambia nada; al arrancar con
  `on` se limpia, se aplica y se vigila; al cabo de una hora se limpia otra vez; filtro y orden de la tabla.
- [ ] Commit `feat: el cortafuegos en el protocolo`.

### 4. Filtros de Windows

**Ficheros:** crear `crates/vigia-win/src/firewall/{mod,filters,spy,windows_rules}.rs`,
`crates/vigia-win/src/firewall/{spy.txt,LICENSE-WindowsSpyBlocker}`; pruebas `crates/vigia-win/tests/firewall_live.rs`.

**Produce:** `WindowsWall::new() -> Self` y `WindowsWall::dynamic(only: &Path) -> Self` para pruebas; implementan `Wall`.

Proveedor y subcapa con GUID propios. Capas `ALE_AUTH_CONNECT` y `ALE_AUTH_RECV_ACCEPT`, v4 y v6. Por peso, de más a menos:

| Peso | Filtro |
| --- | --- |
| 15 | permitir lo interno (`FWP_CONDITION_FLAG_IS_LOOPBACK`) y descubrimiento de vecinos de IPv6 (ICMPv6 133-137) |
| 14 | bloquear telemetría |
| 12 | permitir reglas de Windows activas: puerto y protocolo para `svchost.exe` y `System`, o servicio por su SID |
| 10 | bloquear los programas bloqueados |
| 8 | permitir los permitidos (`FWPM_CONDITION_ALE_APP_ID`) |
| 0 | bloquear todo |

Además: el bloqueo general y lo interno repetidos con `BOOTTIME`, y el modo sigiloso en `INBOUND_TRANSPORT_*_DISCARD`.
Todo `PERSISTENT` y en una transacción, que primero borra lo del proveedor. Los puertos y servicios de cada regla de
Windows salen de la documentación de Microsoft; los valores de fábrica, de la tabla del diseño.

- [ ] Pruebas sin administrador: `spy.txt` da 167 direcciones; las reglas de Windows activas de fábrica son las del
  diseño; un programa que ya no existe no impide aplicar los demás.
- [ ] `[ADMIN]`, sesión dinámica y solo el ejecutable de prueba, contra un servidor en la IP de la red local del equipo:
  sin permiso no conecta; con `Allow` conecta; con `Block` no; lo interno siempre; tras `remove` no queda ningún filtro
  del proveedor; con un filtro inválido a mitad, quedan los anteriores.
- [ ] Commit `feat(win): filtros del cortafuegos`.

### 5. Saber qué se bloquea

**Ficheros:** `crates/vigia-win/src/firewall/watch.rs`.

`FwpmNetEventSubscribe4`, solo `CLASSIFY_DROP` y solo de nuestros filtros. La ruta llega como
`\device\harddiskvolume3\…` y se pasa a letra de unidad con `QueryDosDevice`; si no se puede, no se inventa: se descarta
y se cuenta. La función que llama Windows solo copia y manda por un canal; no puede tener un `panic`.

- [ ] Prueba sin administrador de la conversión de rutas, con una unidad y con una desconocida.
- [ ] `[ADMIN]`: el intento bloqueado de la tarea 4 llega en menos de 2 s con la ruta, IP, puerto y sentido correctos; uno
  permitido no llega; soltar `WindowsWall` termina la vigilancia.
- [ ] Commit `feat(win): aviso de lo bloqueado`.

### 6. Arranque automático y sitio protegido

**Ficheros:** crear `crates/vigia-win/src/install.rs`; `crates/vigia-app/src/main.rs`; `crates/vigia-win/src/desktop.rs`.

**Produce:** `install::enable() -> io::Result<()>` (copia el ejecutable a `%ProgramFiles%\Vigía` y crea la tarea
`Vigía` con `schtasks /Create /XML`: al iniciar sesión el usuario, `HighestAvailable`, sin límite de tiempo y también con
batería), `install::disable()`, `install::rules_file() -> PathBuf`; `desktop::fullscreen() -> bool`
(`SHQueryUserNotificationState`). Argumentos: `--fondo` abre solo la flotante y el icono;
`--desactivar-cortafuegos` quita filtros y tarea y sale con código 0.

- Se escribe en un fichero temporal al lado y se renombra. Si ya se ejecuta desde ahí, no se copia.
- Orden al activar: copiar, guardar, filtros, tarea. Si la tarea falla, el cortafuegos queda puesto y se dice.

- [ ] Pruebas: el XML lleva la ruta entre comillas y escapa `&`; `--fondo` empieza con la principal cerrada.
- [ ] `[ADMIN]`: activar y desactivar con otro nombre de tarea; un proceso sin elevar no puede escribir en la carpeta.
- [ ] Commit `feat: el cortafuegos arranca con Windows`.

### 7. Pestaña

**Ficheros:** crear `crates/vigia-app/src/firewall.rs`; `{window,views,table,texts,fake}.rs`.

**Consume:** los mensajes de la tarea 3. Cuarta pestaña con el número de pendientes.

- [ ] Pruebas con `egui_kittest`: apagado se ve "Activar" y pide elevar si no es administrador; permitir, bloquear y
  olvidar mandan la orden de lo elegido, también varias filas; las casillas de Windows; el aviso de simplewall; el error al
  aplicar se ve. "Desactivar" pide confirmación.
- [ ] Fotos en claro y oscuro, español e inglés, y a 1020 × 600.
- [ ] Commit `feat(ui): pestaña del cortafuegos`.

### 8. Ventana de aviso

**Ficheros:** crear `crates/vigia-app/src/notice.rs`; `{main,desk,settings}.rs`.

Otra ventana aparte, como la flotante: se crea una vez y se oculta, nunca se destruye. No quita el foco al salir y sí
recibe clics. En la misma esquina que la flotante, sin taparla.

- [ ] Pruebas: qué se lee en cada caso (firma válida, sin firma, desconocida, entrante, IPv6); los tres botones; a los
  60 s se va y queda pendiente; a pantalla completa no sale; varios en cola, de uno en uno; el botón no se puede pulsar
  hasta medio segundo después de aparecer, para no contestar sin querer.
- [ ] Commit `feat(ui): aviso de conexión`.

### 9. Probarlo de verdad y cerrar

- [ ] Un guion elevado con sesión dinámica y bloqueo general durante 30 s, **avisando antes, porque corta la red**: el
  aviso sale para `curl.exe`, al permitirlo conecta, DNS sigue funcionando y al terminar todo vuelve.
- [ ] Memoria y procesador con `tools/medir.ps1`: los límites de la Fase 1.
- [ ] Actualizar `README.md`, `docs/plan-de-accion.md` (Fase 8) y `docs/lista-de-comprobacion.md`: reiniciar con el
  cortafuegos puesto, actualizar Discord, desconectar un USB, simplewall a la vez, salida de emergencia.
- [ ] `cargo fmt`, `clippy -D warnings`, `cargo test --workspace`. Revisión completa del código.
- [ ] Entregar `vigia.exe`. Activarlo de forma permanente lo hace el usuario.
