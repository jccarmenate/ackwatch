# Interfaz en Rust y ventana flotante · plan

Estado: terminado el 2026-12-22. Se conserva como registro: las casillas no se marcaron, y las rutas son las de entonces.

> **Para quien lo ejecute:** SUB-SKILL OBLIGATORIA: superpowers:executing-plans (o
> superpowers:subagent-driven-development), tarea a tarea. Cada tarea va prueba en rojo → código → prueba en
> verde → commit.

**Objetivo:** sustituir la interfaz web por una en Rust y añadir la ventana flotante y el icono junto al reloj.

**Arquitectura:** un programa nuevo, `crates/vigia-app`, con eframe. Pregunta al motor con los mismos `Command`
y `Event` de `vigia-protocol`, en el mismo proceso. La ventana raíz de eframe es la flotante; la principal es
otra ventana (`show_viewport_deferred`) que se abre y se cierra sin terminar el programa.

**Tecnología:** eframe, egui_extras y egui_kittest 0.38.1 (render `glow`), tray-icon 0.28, rfd 0.18.

**Especificación:** [interfaz-rust-diseno.md](../interfaz-rust-diseno.md), con los resultados del prototipo.

## Restricciones

- Nada web en el resultado: ni Tauri, ni WebView2, ni npm.
- Sin la función `default_fonts` de egui: sus fuentes llevan licencias que `deny.toml` no admite. Se usa Segoe UI.
- Textos en español e inglés, iguales a los de `app/src/i18n.ts`. Dato desconocido: `—`, nunca 0.
- Límites: flotante sola, menos de 100 MB y del 0,5 % de procesador; ventana abierta, menos de 250 MB y del 2 %;
  95 % de los fotogramas en 20 ms o menos.
- El procesador se mide por ciclos (`QueryProcessCycleTime`): el tiempo que da Windows se queda corto aquí.
- `app/` se queda hasta la tarea 9, para comparar.

## Qué puede fallar y no se ve en una prueba normal

1. Abrir Vigía desde su acceso directo con la flotante ya en marcha: debe abrir esa ventana, no otra copia sin
   permisos ni medición (tarea 8).
2. Una fila elegida que cambia de sitio al reordenarse: la selección sigue al proceso, no a la posición (tarea 3).
3. Cambiar de monitor o de escala: la flotante sigue dentro de la pantalla (tarea 8).
4. Los contadores del adaptador bajan o se reinician al suspender: velocidad 0, nunca un pico (tarea 7).
5. Nombres de programa muy largos o vacíos en la flotante: se recortan con `…` y no la ensanchan (tarea 8).

## Tareas

### 1. Programa, textos y formato

**Ficheros:** crear `crates/vigia-app/{Cargo.toml,build.rs,src/main.rs,src/texts.rs,src/format.rs}`; el binario se
llama `vigia`. Icono de `app/src-tauri/icons/icon.ico`.

**Produce:** `enum Lang { Es, En }`; `Texts::get(lang: Lang) -> &'static Texts` (un campo por clave, así falta uno
y no compila); `format::{bytes(Option<u64>, Lang), rate(Option<u64>, Lang), age(from_ms: u64, now_ms: u64)} -> String`.

- [ ] Pruebas, con los casos de `format.test.ts`: `bytes(None)="—"`, `bytes(Some(0))="0"`,
  `bytes(Some(1536), Es)="1,5 KB"`, `En` → `"1.5 KB"`, `rate(Some(0))="0"`, `rate(Some(2048))="2 KB/s"`;
  `age` en 59 s, 60 s, 1 h y 1 d.
- [ ] Ventana vacía con Segoe UI, sin consola. Comprobar que `↓ ↑ — …` se ven y que `cargo deny check` pasa.
- [ ] Commit `feat(ui): programa en Rust con textos y formato`.

### 2. Datos del motor

**Ficheros:** crear `src/data.rs`.

**Produce:** `Poll::new(every: Duration)`; `Poll::get(&mut self, engine: &mut Engine, cmd: &Command, now: Instant) -> Option<&Event>`:
pregunta si cambió la orden o pasó el plazo; ante un error conserva la última respuesta buena.

- [ ] Pruebas con `Engine::with_monitor` y la fuente falsa de las pruebas del motor: no repite antes de tiempo;
  repite al cambiar el filtro; conserva la última respuesta.
- [ ] Commit `feat(ui): consulta periódica al motor`.

Las consultas van en el hilo de la ventana: 5,6 ms con 10.000 conexiones.

### 3. Tabla y tres vistas

**Ficheros:** crear `src/table.rs`, `src/views.rs`.

**Produce:** `struct ColumnDef<R> { id: Option<Column>, label: fn(&Texts) -> &str, width: f32, end: bool, cell: fn(&mut Ui, &R, &Ctx) }`;
`DataTable::show(&mut self, ui, engine, query: Query) -> Option<ProcessKey>` (fila abierta).

- [ ] Columnas, anchos, marcas (`nuevo`, `cerrado`, `VPN`, `Local`) y ayudas iguales que en `app/src/views/`.
  Solo se piden las filas visibles y 20 más por lado.
- [ ] Pruebas con egui_kittest: las tres vistas enseñan sus columnas; pulsar la cabecera ordena desc → asc →
  sin orden; flechas, RePág, AvPág, Inicio y Fin mueven la selección; Entrar y doble clic abren; Ctrl+C copia
  las filas separadas por tabuladores; la selección sigue a su fila al reordenar; vacía y sin coincidencias
  dicen cosas distintas.
- [ ] Commit `feat(ui): tabla y vistas de procesos, conexiones y puertos`.

### 4. Barra, avisos y preferencias

**Ficheros:** crear `src/window.rs`, `src/theme.rs`, `src/settings.rs`.

**Produce:** `Settings { lang, theme, overlay: bool, corner: Corner }`, guardado con `eframe::Storage`.

- [ ] Vistas con su número, búsqueda (Ctrl+F, espera de 150 ms), totales, idioma, tema (Windows, claro, oscuro)
  y barra de estado, con los colores de `style.css`.
- [ ] Pruebas: Ctrl+F lleva a la búsqueda; el aviso de modo básico sale en Procesos y Conexiones y no en Puertos;
  cambiar de idioma cambia los textos; unas preferencias ilegibles dan las de fábrica.
- [ ] Commit `feat(ui): barra, avisos, idioma y tema`.

### 5. Detalle y gráfica

**Ficheros:** crear `src/detail.rs`, `src/chart.rs`.

- [ ] Mismos datos que `ProcessDetail.tsx`: línea de comandos plegada, gráfica de 5 minutos con cruceta por ratón y
  flechas, conexiones y puertos del proceso, minigráfica en la tabla.
- [ ] Pruebas: Escape cierra y devuelve el foco a la fila; sin administrador no hay gráfica; un proceso terminado
  conserva lo último y dice `Terminado`; las cifras corresponden al instante señalado.
- [ ] Commit `feat(ui): detalle de proceso`.

### 6. Exportar y elevar

- [ ] Diálogo de guardar en su propio hilo, con `vigia_win::list_separator()`. Elevar con
  `vigia_win::elevation::relaunch()`: si se acepta se cierra esta; si se cancela, sigue igual.
- [ ] Pruebas: la orden lleva la vista, el filtro y el orden actuales; un error de escritura enseña su aviso.
- [ ] Commit `feat(ui): exportar a CSV y reiniciar como administrador`.

### 7. Motor: velocidad sin administrador y aplicación que más consume

**Ficheros:** `crates/vigia-engine/src/{system,monitor,processes,runner}.rs`, `crates/vigia-win/src/adapters.rs`,
`crates/vigia-protocol/src/lib.rs`.

**Produce:** `SystemSource::counters(&mut self) -> io::Result<(u64, u64)>` (bytes recibidos y enviados desde el
arranque, solo adaptadores físicos: `GetIfTable2`, `HardwareInterface`), leído cada segundo;
`Event::MonitorStatus` gana `top: Option<TopProcess { name: String, rate: u64 }>`. Protocolo 3.

- [ ] Pruebas: en modo básico los totales salen de los contadores y `top` es `None`; un contador que baja da 0;
  gana la mayor suma de bajada y subida; sin tráfico, `None`; con tráfico en el túnel solo cuenta el de dentro;
  con VPN pero sin eventos del túnel, cuentan todos.
- [ ] Prueba en vivo: los contadores suben al descargar 10 MB.
- [ ] Commit `feat: velocidad total sin administrador y aplicación que más consume`.

### 8. Ventana flotante, icono y una sola copia

**Ficheros:** crear `src/overlay.rs`, `src/tray.rs`, `crates/vigia-win/src/single.rs`.

**Produce:** `single::claim() -> Option<Claim>` y `Claim::asked_to_open(&self) -> bool`, con un evento de Windows que
también puede señalar una copia sin elevar. Una copia elevada solo cede el paso a otra que ya esté midiendo.

- [ ] Flotante según el diseño: fondo negro al 85 %, `MousePassthrough` enviado en el primer fotograma (egui 2537),
  a 12 puntos de la esquina, por encima de la barra de tareas.
- [ ] Icono: abrir, mostrar u ocultar, esquina, salir. Cerrar la principal con la flotante visible deja las dos
  cosas; con ella oculta, termina.
- [ ] Pruebas: posición en cada esquina con pantallas y escalas distintas; textos de los tres estados (midiendo,
  sin tráfico, sin administrador); nombre largo recortado; qué pasa al cerrar en cada caso.
- [ ] A mano: visible, encima, el clic la atraviesa, segunda copia, y al salir no queda sesión `vigia-monitor`.
- [ ] Commit `feat(ui): ventana flotante e icono junto al reloj`.

### 9. Quitar lo web

- [ ] Comparar cada pantalla con la anterior y **preguntar al usuario antes de borrar** `app/`.
- [ ] Borrar `app/`; quitar Node de `.github/workflows`; actualizar README, `plan-de-accion.md` y la lista de
  comprobación (flotante, icono, segunda copia).
- [ ] `cargo fmt`, `clippy -D warnings`, `cargo test --workspace` y `cargo deny check` limpios. Commit
  `refactor: fuera la interfaz web`.

### 10. Medir y cerrar

- [ ] `tools/medir.ps1` por ciclos. Medir con administrador: flotante sola, ventana abierta, descarga de 60 s sin
  eventos perdidos, desplazamiento, y crecimiento menor de 10 MB entre los minutos 5 y 30.
- [ ] Anotar en `fase-1-mediciones.md`, revisar el código completo y entregar `vigia.exe`.
