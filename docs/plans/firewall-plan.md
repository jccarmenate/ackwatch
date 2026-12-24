# Firewall · plan

Status: built on 2026-12-23; what is tested by hand is missing ([list](../release-checklist.md#firewall)). Kept as a record: the boxes were not ticked, and the paths and names are the ones from back then.

> **For whoever executes it:** REQUIRED SUB-SKILL: superpowers:executing-plans (or
> superpowers:subagent-driven-development), task by task. Each task goes red test → code → green test →
> commit.

**Goal:** block by default, notify of what tries to connect, and have the rules clean up and inherit by themselves.

**Architecture:** `controller-engine::firewall` decides without knowing Windows; `controller-win::firewall` puts the filters in place
and reports the blocks; `controller-app` adds a tab and a notice window. They talk with `Command` and `Event`, as until now.

**Technology:** `windows` 0.62.2, already installed, with the `WindowsFilteringPlatform`, `Rpc` and `Security_Isolation`
features if needed. No new dependency.

**Specification:** [firewall-design.md](../firewall-design.md).

## Constraints

- Branch `fase-8-cortafuegos`, which starts from `fase-1`. Pushing or merging, only with permission.
- Do not touch simplewall or Windows Firewall. Do not copy anything from simplewall.
- **The tests cannot leave anyone without a network:** they use a dynamic WFP session, which Windows undoes when the
  process dies, and filters that only affect the test executable. The general block is tested last, with a warning.
- Paths are compared ignoring case. Texts in Spanish and English. Unknown data: `—`.
- Warn in text before each administrator request; group the elevated tests into a single one.

## What can fail and does not show in a normal test

1. It crashes halfway through turning on: either all the filters are in place or none (task 4).
2. The decisions file is cut short or from another version: what was allowed is not lost without saying so; the damaged
   copy is kept and a notice is given (task 3).
3. A new app makes a hundred attempts per second: a single notice, and neither memory nor processor grow (task 2).
4. The drive of an allowed program is missing: its rule is still there when it is reconnected (task 2).
5. A program without a signature, or signed by someone else, is placed in the new version's folder: it does not inherit
   (task 1).

## Tasks

### 1. Decisions and inheritance

**Files:** create `crates/controller-engine/src/firewall.rs`; tests in `crates/controller-engine/tests/firewall.rs`.

**Produces:**

```rust
pub enum Decision { Allow, Block }            // serde
pub struct App { pub path: String, pub decision: Decision, pub signer: Option<String> }  // serde
pub struct Rules { pub on: bool, pub apps: Vec<App>, pub windows: BTreeMap<String, bool> }  // serde
impl Rules {
    pub fn decide(&mut self, path: &str, decision: Decision, signature: &Signature);
    pub fn forget(&mut self, path: &str);
    pub fn find(&self, path: &str) -> Option<&App>;
    /// The decision about another version of the same program.
    pub fn inherited(&self, path: &str, signature: &Signature) -> Option<Decision>;
}
```

`signer` is only saved if the signature is `Valid`. The folder is compared by replacing each group of digits with `#`.

- [ ] Tests of `inherited`, with Discord allowed in `C:\Users\x\AppData\Local\Discord\app-1.0.9170\Discord.exe` and
  signer `Discord Inc.`: `app-1.0.9171` and the same signer → `Allow`; another signer, `Unsigned`, `Invalid`, `Pending`,
  another name or another folder (`...\Otro\app-1.0.9171`) → `None`; the old one without a signer → `None`; `Block` is
  inherited; with two old ones that contradict each other → `None`; and
  `WindowsApps\Claude_1.2.3.0_x64__abc\claude.exe` → `Claude_1.2.4.0_…`.
- [ ] Tests of `decide` and `find`: changing one's mind does not duplicate; different capitals are the same program.
- [ ] Commit `feat(engine): decisiones del cortafuegos y herencia entre versiones`.

### 2. Attempts, notices and cleanup

**Files:** `crates/controller-engine/src/firewall.rs` and its tests.

**Consumes:** `Rules`. **Produces:**

```rust
pub struct Attempt { pub path: String, pub remote: SocketAddr, pub proto: Proto, pub inbound: bool }
pub enum Presence { Exists, Gone, Unknown }
pub struct Firewall { pub rules: Rules, .. }
impl Firewall {
    /// `true` if its signature must be checked: it is the first time it is seen.
    pub fn attempt(&mut self, attempt: Attempt, now_ms: u64) -> bool;
    /// With the signature checked: it inherits (and returns `true`: the filters must be rebuilt) or is left to notify.
    pub fn verified(&mut self, path: &str, signature: Signature) -> bool;
    pub fn notice(&self, now_ms: u64) -> Option<Notice>;      // the one due, and how many are waiting
    pub fn later(&mut self, path: &str, now_ms: u64);         // 15 minutes
    /// Returns the deleted paths.
    pub fn clean(&mut self, presence: impl Fn(&str) -> Presence) -> Vec<String>;
}
```

- [ ] Tests: 10,000 attempts from the same program → one entry, 10,000 counted, one notice; a blocked one counts but does
  not notify; an allowed one is not recorded as pending; "later" silences it for 15 minutes and then it comes back; two
  programs come out in order of arrival with "1 more"; `Pending` does not notify until it has the signature.
- [ ] Tests of `clean`: `Gone` is deleted, whether allowed, blocked or pending; `Unknown` stays; `System` and the Windows
  rules are not touched.
- [ ] More than 1,000 pending: the oldest is forgotten.
- [ ] Commit `feat(engine): intentos bloqueados, avisos y limpieza`.

### 3. Saving and messages

**Files:** `crates/controller-protocol/src/{lib,rows}.rs`, `crates/controller-engine/src/{lib,firewall,system,view}.rs`,
`crates/controller-protocol/tests/fixtures/messages.json`; the CLI, if it compares the version.

**Produces:** protocol 4.

- `View::Firewall`; `Event::FirewallRows { total, offset, rows: Vec<FirewallRow> }` with
  `FirewallRow { path, name, status: Pending|Allowed|Blocked, remote: Option<Endpoint>, attempts, last_ms, signature }`.
- `Command::Firewall(FirewallCommand)`: `Enable`, `Disable`, `Decide { path, decision }`, `Later { path }`,
  `Forget { path }`, `Windows { id, on }`. They answer `Event::Firewall(FirewallStatus)` or `Event::Error`.
- `FirewallStatus { on, available, simplewall, windows: Vec<(String, bool)>, waiting: u32, notice: Option<Notice> }`,
  also with `Command::FirewallStatus`.
- In `system.rs`, what Windows will implement:

```rust
pub trait Wall: Send {
    fn apply(&mut self, rules: &Rules) -> io::Result<()>;   // all or nothing
    fn remove(&mut self) -> io::Result<()>;
    fn watch(&mut self, sink: Arc<dyn Fn(Attempt) + Send + Sync>) -> io::Result<()>;
    fn presence(&self, path: &str) -> Presence;
    fn load(&self) -> io::Result<Rules>;                    // without a file: `Rules::default()`
    fn save(&self, rules: &Rules) -> io::Result<()>;
    fn simplewall(&self) -> bool;
}
```

- If `apply` fails, the decision is not saved: what the tab shows is always what is in place.
- Unreadable `Rules`: `load` gives an error, the file becomes `.dañado`, and the tab says so.

- [ ] Tests with a fake `Wall`: deciding applies and then saves; if applying fails, nothing changes; when starting with
  `on` it cleans, applies and watches; after an hour it cleans again; the table's filter and sorting.
- [ ] Commit `feat: el cortafuegos en el protocolo`.

### 4. Windows filters

**Files:** create `crates/controller-win/src/firewall/{mod,filters,spy,windows_rules}.rs`,
`crates/controller-win/src/firewall/{spy.txt,LICENSE-WindowsSpyBlocker}`; tests `crates/controller-win/tests/firewall_live.rs`.

**Produces:** `WindowsWall::new() -> Self` and `WindowsWall::dynamic(only: &Path) -> Self` for tests; they implement `Wall`.

Provider and sublayer with GUIDs of our own. Layers `ALE_AUTH_CONNECT` and `ALE_AUTH_RECV_ACCEPT`, v4 and v6. By weight,
from highest to lowest:

| Weight | Filter |
| --- | --- |
| 15 | allow what is internal (`FWP_CONDITION_FLAG_IS_LOOPBACK`) and IPv6 neighbor discovery (ICMPv6 133-137) |
| 14 | block telemetry |
| 12 | allow the active Windows rules: port and protocol for `svchost.exe` and `System`, or service by its SID |
| 10 | block the blocked programs |
| 8 | allow the allowed ones (`FWPM_CONDITION_ALE_APP_ID`) |
| 0 | block everything |

Also: the general block and the internal traffic repeated with `BOOTTIME`, and stealth mode in `INBOUND_TRANSPORT_*_DISCARD`.
All `PERSISTENT` and in one transaction, which first deletes what belongs to the provider. The ports and services of each
Windows rule come from Microsoft's documentation; the defaults, from the design's table.

- [ ] Tests without administrator: `spy.txt` gives 167 addresses; the Windows rules active by default are those of the
  design; a program that no longer exists does not prevent applying the others.
- [ ] `[ADMIN]`, dynamic session and only the test executable, against a server on the machine's local network IP:
  without permission it does not connect; with `Allow` it connects; with `Block` it does not; internal traffic always does;
  after `remove` no filter of the provider remains; with an invalid filter halfway, the previous ones remain.
- [ ] Commit `feat(win): filtros del cortafuegos`.

### 5. Knowing what is blocked

**Files:** `crates/controller-win/src/firewall/watch.rs`.

`FwpmNetEventSubscribe4`, only `CLASSIFY_DROP` and only from our filters. The path arrives as
`\device\harddiskvolume3\…` and is converted to a drive letter with `QueryDosDevice`; if it cannot be, it is not made up: it
is dropped and counted. The function Windows calls only copies and sends through a channel; it cannot have a `panic`.

- [ ] Test without administrator of the path conversion, with a known drive and with an unknown one.
- [ ] `[ADMIN]`: the blocked attempt from task 4 arrives in less than 2 s with the right path, IP, port and direction; an
  allowed one does not arrive; dropping `WindowsWall` ends the watch.
- [ ] Commit `feat(win): aviso de lo bloqueado`.

### 6. Automatic start and protected place

**Files:** create `crates/controller-win/src/install.rs`; `crates/controller-app/src/main.rs`; `crates/controller-win/src/desktop.rs`.

**Produces:** `install::enable() -> io::Result<()>` (copies the executable to `%ProgramFiles%\Net Controller` and creates the task
`Net Controller` with `schtasks /Create /XML`: at user sign-in, `HighestAvailable`, without a time limit and also on battery),
`install::disable()`, `install::rules_file() -> PathBuf`; `desktop::fullscreen() -> bool`
(`SHQueryUserNotificationState`). Arguments: `--fondo` opens only the overlay and the icon;
`--desactivar-cortafuegos` removes filters and task and exits with code 0.

- It writes to a temporary file alongside and renames it. If it already runs from there, it is not copied.
- Order when turning on: copy, save, filters, task. If the task fails, the firewall stays in place and it is said.

- [ ] Tests: the XML has the path in quotes and escapes `&`; `--fondo` starts with the main window closed.
- [ ] `[ADMIN]`: turn on and off with another task name; a non-elevated process cannot write to the folder.
- [ ] Commit `feat: el cortafuegos arranca con Windows`.

### 7. Tab

**Files:** create `crates/controller-app/src/firewall.rs`; `{window,views,table,texts,fake}.rs`.

**Consumes:** the messages from task 3. Fourth tab with the number of pending ones.

- [ ] Tests with `egui_kittest`: when off, "Turn on" shows and asks to elevate if not administrator; allow, block and
  forget send the command for the selection, also for several rows; the Windows checkboxes; the simplewall notice; the
  error when applying shows. "Turn off" asks for confirmation.
- [ ] Screenshots in light and dark, Spanish and English, and at 1020 × 600.
- [ ] Commit `feat(ui): pestaña del cortafuegos`.

### 8. Notice window

**Files:** create `crates/controller-app/src/notice.rs`; `{main,desk,settings}.rs`.

Another separate window, like the overlay: it is created once and hidden, never destroyed. It does not take the focus when
it appears and it does receive clicks. In the same corner as the overlay, without covering it.

- [ ] Tests: what is read in each case (valid signature, unsigned, unknown, inbound, IPv6); the three buttons; at 60 s it
  goes away and stays pending; in full screen it does not appear; several in the queue, one at a time; the button cannot be
  pressed until half a second after appearing, so as not to answer by accident.
- [ ] Commit `feat(ui): aviso de conexión`.

### 9. Testing it for real and closing

- [ ] An elevated script with a dynamic session and a general block for 30 s, **warning first, because it cuts the
  network**: the notice appears for `curl.exe`, once allowed it connects, DNS keeps working and at the end everything
  comes back.
- [ ] Memory and processor with `tools/medir.ps1`: the limits of Phase 1.
- [ ] Update `README.md`, `docs/plan-de-accion.md` (Phase 8) and `docs/lista-de-comprobacion.md`: restart with the
  firewall on, update Discord, unplug a USB drive, simplewall at the same time, emergency exit.
- [ ] `cargo fmt`, `clippy -D warnings`, `cargo test --workspace`. Complete code review.
- [ ] Deliver `net-controller.exe`. Turning it on permanently is up to the user.
