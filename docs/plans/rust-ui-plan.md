# Rust interface and overlay · plan

Status: finished on 2026-12-22. Kept as a record: the boxes were not ticked, and the paths and names are the ones from back then.

> **For whoever executes it:** REQUIRED SUB-SKILL: superpowers:executing-plans (or
> superpowers:subagent-driven-development), task by task. Each task goes red test → code → green test →
> commit.

**Goal:** replace the web interface with one in Rust and add the overlay and the icon by the clock.

**Architecture:** a new program, `crates/controller-app`, with eframe. It asks the engine with the same `Command`
and `Event` from `controller-protocol`, in the same process. eframe's root window is the overlay; the main one is
another window (`show_viewport_deferred`) that opens and closes without ending the program.

**Technology:** eframe, egui_extras and egui_kittest 0.38.1 (`glow` renderer), tray-icon 0.28, rfd 0.18.

**Specification:** [rust-ui-design.md](../rust-ui-design.md), with the prototype's results.

## Constraints

- Nothing web in the result: no Tauri, no WebView2, no npm.
- Without egui's `default_fonts` feature: its fonts carry licenses that `deny.toml` does not accept. Segoe UI is used.
- Texts in Spanish and English, the same as those in `app/src/i18n.ts`. Unknown data: `—`, never 0.
- Limits: overlay only, less than 100 MB and 0.5% of processor; window open, less than 250 MB and 2%;
  95% of frames in 20 ms or less.
- The processor is measured by cycles (`QueryProcessCycleTime`): the time Windows gives falls short here.
- `app/` stays until task 9, for comparison.

## What can fail and does not show in a normal test

1. Opening Net Controller from its shortcut with the overlay already running: it must open that window, not another copy
   without permissions or measurement (task 8).
2. A selected row that changes place when reordered: the selection follows the process, not the position (task 3).
3. Changing monitor or scale: the overlay stays inside the screen (task 8).
4. The adapter's counters go down or reset on suspend: speed 0, never a spike (task 7).
5. Very long or empty program names in the overlay: they are trimmed with `…` and do not widen it (task 8).

## Tasks

### 1. Program, texts and format

**Files:** create `crates/controller-app/{Cargo.toml,build.rs,src/main.rs,src/texts.rs,src/format.rs}`; the binary is
called `net-controller`. Icon from `app/src-tauri/icons/icon.ico`.

**Produces:** `enum Lang { Es, En }`; `Texts::get(lang: Lang) -> &'static Texts` (one field per key, so if one is
missing it does not compile); `format::{bytes(Option<u64>, Lang), rate(Option<u64>, Lang), age(from_ms: u64, now_ms: u64)} -> String`.

- [ ] Tests, with the cases from `format.test.ts`: `bytes(None)="—"`, `bytes(Some(0))="0"`,
  `bytes(Some(1536), Es)="1,5 KB"`, `En` → `"1.5 KB"`, `rate(Some(0))="0"`, `rate(Some(2048))="2 KB/s"`;
  `age` at 59 s, 60 s, 1 h and 1 d.
- [ ] Empty window with Segoe UI, without a console. Check that `↓ ↑ — …` show and that `cargo deny check` passes.
- [ ] Commit `feat(ui): programa en Rust con textos y formato`.

### 2. Engine data

**Files:** create `src/data.rs`.

**Produces:** `Poll::new(every: Duration)`; `Poll::get(&mut self, engine: &mut Engine, cmd: &Command, now: Instant) -> Option<&Event>`:
it asks if the command changed or the interval passed; on an error it keeps the last good answer.

- [ ] Tests with `Engine::with_monitor` and the fake source from the engine's tests: it does not repeat too early;
  it repeats when the filter changes; it keeps the last answer.
- [ ] Commit `feat(ui): consulta periódica al motor`.

Queries go on the window's thread: 5.6 ms with 10,000 connections.

### 3. Table and three views

**Files:** create `src/table.rs`, `src/views.rs`.

**Produces:** `struct ColumnDef<R> { id: Option<Column>, label: fn(&Texts) -> &str, width: f32, end: bool, cell: fn(&mut Ui, &R, &Ctx) }`;
`DataTable::show(&mut self, ui, engine, query: Query) -> Option<ProcessKey>` (opened row).

- [ ] Columns, widths, marks (`new`, `closed`, `VPN`, `Local`) and tooltips the same as in `app/src/views/`.
  Only the visible rows and 20 more per side are requested.
- [ ] Tests with egui_kittest: the three views show their columns; pressing the header sorts desc → asc →
  unsorted; arrows, PgUp, PgDn, Home and End move the selection; Enter and double click open; Ctrl+C copies
  the rows separated by tabs; the selection follows its row when reordered; empty and no matches
  say different things.
- [ ] Commit `feat(ui): tabla y vistas de procesos, conexiones y puertos`.

### 4. Toolbar, notices and preferences

**Files:** create `src/window.rs`, `src/theme.rs`, `src/settings.rs`.

**Produces:** `Settings { lang, theme, overlay: bool, corner: Corner }`, saved with `eframe::Storage`.

- [ ] Views with their number, search (Ctrl+F, 150 ms wait), totals, language, theme (Windows, light, dark)
  and status bar, with the colors from `style.css`.
- [ ] Tests: Ctrl+F goes to the search; the basic mode notice appears in Processes and Connections and not in Ports;
  changing the language changes the texts; unreadable preferences give the defaults.
- [ ] Commit `feat(ui): barra, avisos, idioma y tema`.

### 5. Detail and chart

**Files:** create `src/detail.rs`, `src/chart.rs`.

- [ ] Same data as `ProcessDetail.tsx`: collapsed command line, 5-minute chart with a crosshair by mouse and
  arrows, the process's connections and ports, sparkline in the table.
- [ ] Tests: Escape closes and returns the focus to the row; without administrator there is no chart; a finished
  process keeps the latest and says `Ended`; the figures belong to the instant pointed at.
- [ ] Commit `feat(ui): detalle de proceso`.

### 6. Exporting and elevating

- [ ] Save dialog on its own thread, with `controller_win::list_separator()`. Elevate with
  `controller_win::elevation::relaunch()`: if accepted this one closes; if cancelled, it stays the same.
- [ ] Tests: the command carries the current view, filter and sorting; a write error shows its notice.
- [ ] Commit `feat(ui): exportar a CSV y reiniciar como administrador`.

### 7. Engine: speed without administrator and application using the most

**Files:** `crates/controller-engine/src/{system,monitor,processes,runner}.rs`, `crates/controller-win/src/adapters.rs`,
`crates/controller-protocol/src/lib.rs`.

**Produces:** `SystemSource::counters(&mut self) -> io::Result<(u64, u64)>` (bytes received and sent since
startup, physical adapters only: `GetIfTable2`, `HardwareInterface`), read every second;
`Event::MonitorStatus` gains `top: Option<TopProcess { name: String, rate: u64 }>`. Protocol 3.

- [ ] Tests: in basic mode the totals come from the counters and `top` is `None`; a counter that goes down gives 0;
  the highest sum of download and upload wins; without traffic, `None`; with traffic in the tunnel only what is inside
  counts; with a VPN but no events from the tunnel, all count.
- [ ] Live test: the counters go up when downloading 10 MB.
- [ ] Commit `feat: velocidad total sin administrador y aplicación que más consume`.

### 8. Overlay, icon and a single copy

**Files:** create `src/overlay.rs`, `src/tray.rs`, `crates/controller-win/src/single.rs`.

**Produces:** `single::claim() -> Option<Claim>` and `Claim::asked_to_open(&self) -> bool`, with a Windows event that
a non-elevated copy can also signal. An elevated copy only gives way to another that is already measuring.

- [ ] Overlay according to the design: black background at 85%, `MousePassthrough` sent on the first frame (egui 2537),
  12 points from the corner, above the taskbar.
- [ ] Icon: open, show or hide, corner, quit. Closing the main window with the overlay visible leaves both
  things; with it hidden, it ends.
- [ ] Tests: position in each corner with different screens and scales; texts of the three states (measuring,
  no traffic, no administrator); long name trimmed; what happens on closing in each case.
- [ ] By hand: visible, on top, the click goes through it, second copy, and on quitting no `net-controller-monitor` session remains.
- [ ] Commit `feat(ui): ventana flotante e icono junto al reloj`.

### 9. Removing the web part

- [ ] Compare each screen with the previous one and **ask the user before deleting** `app/`.
- [ ] Delete `app/`; remove Node from `.github/workflows`; update README, `plan-de-accion.md` and the release
  checklist (overlay, icon, second copy).
- [ ] `cargo fmt`, `clippy -D warnings`, `cargo test --workspace` and `cargo deny check` clean. Commit
  `refactor: fuera la interfaz web`.

### 10. Measuring and closing

- [ ] `tools/medir.ps1` by cycles. Measure with administrator: overlay only, window open, 60 s download without
  lost events, scrolling, and growth of less than 10 MB between minutes 5 and 30.
- [ ] Record in `fase-1-mediciones.md`, review the complete code and deliver `net-controller.exe`.
