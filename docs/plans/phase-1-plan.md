# Net Controller · Phase 1 (Live monitor) — Implementation plan

Status: built on 2026-12-22; the week of use that closes the phase is missing. The web interface it describes was replaced by the one in [rust-ui-plan.md](rust-ui-plan.md). Kept as a record: the boxes were not ticked, and the paths and names are the ones from back then.

2026-12-22

> **For whoever executes it (person or agent):** REQUIRED SUB-SKILL: use `superpowers:subagent-driven-development` or `superpowers:executing-plans` to execute this plan task by task. The steps have checkboxes (`- [ ]`) for tracking.

**Goal:** version 0.1, which shows live which processes use the network, with which connections, through which ports and how much, and replaces TCPView.

**Architecture:** `controller-win` obtains the data from Windows (ETW, tables, process identity) and delivers it through a trait. `controller-engine` keeps the state in a pure `Monitor`, without threads or a clock, which is tested with made-up events; a separate thread feeds it. The interface requests every 250 ms only the rows in view, already sorted and filtered.

**Stack:** Rust (MSVC, 2024 edition) · `ferrisetw` 1.2 · `windows` 0.62 · Tauri 2 · `tauri-plugin-dialog` 2 · React 19 + TypeScript 6 + Vite 8 + vitest 4.

**Spec:** [action-plan.md](../action-plan.md), sections "What the product does", "Architecture" and "Phase 1". Results that condition it: [spikes/SUMMARY.md](../spikes/SUMMARY.md). Whoever executes reads both.

## Data measured on this machine

Without administrator, on 2026-12-22, unless stated otherwise.

| What | Value | Consequence |
| --- | --- | --- |
| Processes | About 310; 120 cannot be opened without administrator. Name, parent and start are read from all (15 ms with PowerShell) | Every identity field is optional; a process without permissions is shown all the same |
| Distinct, readable executables | 54: 45 with a signature inside the file, 7 signed only by catalog, 2 unsigned | Looking only at the file would mark Windows programs such as `cmd.exe` as "unsigned" |
| Checking a signature | ~250 ms (with PowerShell) | On a separate thread and with a cache; the row appears before its signature |
| Parents whose PID was reused | 2 processes that are "children" of one younger than them | The parent is only valid if it started before the child |
| TCP connections | 585: 373 in `TIME_WAIT`, 88 established, 58 listening | In `TIME_WAIT` Windows no longer gives the owner: it has to be remembered |
| `svchost.exe` | 39 processes, 153 running services | Without the service names, 39 identical rows |
| ExpressVPN adapter | `ifType` 53, no hardware | Serves to recognize the tunnel |
| Process start event | `Microsoft-Windows-Kernel-Process`, id 1 (v0-v3); end, id 2; mask `0x10` | `CreateTime`, `ParentProcessID` and `ImageName` exist in all versions |

## Decisions of this plan

| Decision | Why | If it turns out badly |
| --- | --- | --- |
| **The interface asks every 250 ms** instead of subscribing to differences | S4 already chose pages; one request at a time, no state per client, and it works the same over the pipe | A change event is added without touching the engine |
| **The network total is measured per adapter, not by adding processes.** Total = maximum between what goes through normal adapters and what goes through tunnels | With a VPN, each byte appears once in its program and again in the tunnel. The maximum also covers kernel VPNs, which generate no TCP/UDP events | With a kernel tunnel and direct traffic at the same time, the total falls short |
| **A single executable, without an elevated manifest,** with a "Restart as administrator" button | The action plan asks that it open all the same without elevation. It replaces S5's `elevated` variant | S5's variant is recovered |
| **Connections shows what has two ends; Ports, what waits.** UDP sockets without traffic appear only in Ports | UDP has no connections: the other end is only known if ETW sees traffic | A row with destination `*` is added |
| **The compressed bar for more than 932,000 rows moves to Phase 3** | Here the tables have hundreds or thousands of rows | The code is in `spikes-fase-0` |
| **The command line is not exported to CSV** | It often contains passwords and tokens, and the CSV gets shared | The column is added |

## Global constraints

- Windows 10 22H2 and Windows 11, x64. Toolchain `stable-x86_64-pc-windows-msvc`. Packages with `npm`.
- `controller-engine` uses no Windows API and does not read the clock: time comes in as `now_ms: u64`, milliseconds since 1970.
- `unsafe` only in `controller-win`. Each block, with its reason if it is not evident.
- Normal tests pass **with and without** administrator and without Npcap: the CI machine runs as administrator and the development one does not. Those that need real ETW carry `#[ignore = "admin"]`.
- Monitor mode neither stores nor shows packet content. Nothing leaves the machine: signature checking does not go to the Internet.
- Data that is not known: `null` in the protocol and "—" on screen. Never 0 or a made-up value.
- Speeds in bytes per second, with the `_rate` suffix. Volumes in bytes, with the `_bytes` suffix.
- WebView2 with `--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --disable-gpu`.
- No visible text outside the `es`/`en` catalog. The engine returns codes, not phrases for the user.
- New dependency: read its license and pass `cargo deny check` before extending `deny.toml`.
- Branch `fase-1`. Each task ends with `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` and the tests green.
- **[ADMIN]**: the step asks for UAC. **[USER]**: it has to be done by hand. Warn beforehand in both cases.

## Review focus

Situations the action plan takes for granted and that are most likely to bite whoever uses 0.1.

1. **Windows reuses a PID**: the new process's traffic, connections and name do not mix with the previous one's. → Task 4.
2. **Net Controller is opened twice**: the second window does not take the data from the first; it works in basic mode and says why. → Task 8.
3. **The machine comes back from suspend**: the chart shows a gap at zero, not a made-up spike. → Task 4.
4. **A program opens tens of thousands of flows** (torrent, port scan): memory is capped and the totals stay exact. → Task 3.
5. **Protected process or another user's**: it appears in the list with its name and "—" in what cannot be read; it does not disappear. → Task 7.

## File structure

| File | Responsibility |
| --- | --- |
| `crates/controller-protocol/src/lib.rs` | New messages, protocol 2 |
| `crates/controller-engine/src/system.rs` | `SystemSource` trait and the types that cross it |
| `crates/controller-engine/src/flows.rs` | Flow table: arrivals, bytes, departures, scope |
| `crates/controller-engine/src/processes.rs` | Processes: identity, tree, speeds, chart |
| `crates/controller-engine/src/monitor.rs` | Joins both; totals and rows of each view |
| `crates/controller-engine/src/view.rs` | Search, sort, paginate and CSV |
| `crates/controller-engine/src/runner.rs` | Thread that feeds the `Monitor` |
| `crates/controller-win/src/{tables,adapters,process,services,signature,etw,tcp_stats}.rs` | One Windows source per file |
| `crates/controller-win/src/lib.rs` | `WindowsSource`, which implements `SystemSource` |
| `app/src/{i18n,format,usePoll,DataTable,Spark}.ts(x)` | Common pieces of the interface |
| `app/src/views/{Processes,Connections,Ports,ProcessDetail}.tsx` | One view per file |

Order: 2 → 3 → 4 → 5; 6, 7 and 8 depend only on 3; 9 joins everything; 10 goes after 9; 11 → 12 → 13 depend only on 2 and 5; 14 closes. 1 blocks none.

---

### Task 1: Repeat S2 without a VPN

It is the main risk Phase 0 left. If it fails, tasks 6 and 8 change, so it is best done as soon as possible.

**Files:** Modify: `docs/spikes/S2-paquete-proceso.md`, `docs/spikes/RESUMEN.md`

- [ ] **Step 1:** recover the prototype outside the repo: `git worktree add ../controller-s2 spikes-fase-0`, and in `../controller-s2/spikes`, `cargo build --release -p s2-attribution`.
- [ ] **Step 2 [USER]:** disconnect ExpressVPN.
- [ ] **Step 3 [ADMIN]:** `.\target\release\s2-attribution.exe --seconds 45 --out target\s2-sin-vpn.txt` and, at the same time and without elevation, `.\s2-attribution\escenario.ps1`. Three times.
- [ ] **Step 4 [USER]:** connect the VPN again.
- [ ] **Step 5:** add to S2 a "Without VPN" table with the three measurements. It passes if all three give ≥ 95% of packets, ≥ 99% of TCP bytes and 0 discrepancies. If it does not pass, stop and review the plan before Task 6.
- [ ] **Step 6:** `git worktree remove ../controller-s2` and commit `docs: S2 medido sin VPN`.

### Task 2: Protocol 2

**Files:**
- Modify: `crates/controller-protocol/src/lib.rs`, `crates/controller-protocol/tests/fixtures/messages.json`, `crates/controller-protocol/tests/contract.rs`, `app/src/protocol.ts`, `app/src/protocol.test.ts`

**Interfaces — produces** (all with `Serialize`, `Deserialize`, `snake_case`; same names in TypeScript):

```rust
pub const PROTOCOL_VERSION: u32 = 2;

// Command, besides Hello and OpenCapture:
MonitorStatus,
Query(Query),                             // {"cmd":"query","view":"processes",...}
ProcessDetail { process: ProcessKey },
ExportCsv { query: Query, path: String }, // ignores offset and limit

pub struct Query { view: View, filter: String, sort: Option<Sort>, process: Option<ProcessKey>, offset: u32, limit: u32 }
pub struct Sort { column: Column, desc: bool }
pub struct ProcessKey { pid: u32, started_ms: u64 }   // the PID alone does not identify
pub enum View { Processes, Connections, Ports }
pub enum Column { Name, Pid, User, Signature, DownRate, UpRate, DownBytes, UpBytes, Connections, Ports,
                  Proto, Local, Remote, State, Age, Rtt, Retransmits, Address, Port, Exposure }

// Event, besides the existing ones:
MonitorStatus { level: Level, reason: Option<BasicReason>, lost_events: u64, down_rate: Option<u64>,
                up_rate: Option<u64>, tunnel: bool, processes: u32, connections: u32, ports: u32 },
ProcessRows { total: u32, offset: u32, rows: Vec<ProcessRow> },
ConnectionRows { total: u32, offset: u32, rows: Vec<ConnectionRow> },
PortRows { total: u32, offset: u32, rows: Vec<PortRow> },
ProcessDetail { process: ProcessRow, command_line: Option<String>, loopback_bytes: Option<u64>,
                down: Vec<u32>, up: Vec<u32> },       // 300 samples of 1 s, oldest first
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
    down_bytes: Option<u64>, up_bytes: Option<u64>, connections: u32, ports: u32, spark: Vec<u32> } // 30 samples, download + upload
pub struct ConnectionRow { id: u64, process: Option<ProcessKey>, process_name: Option<String>, proto: Proto,
    local: Endpoint, remote: Endpoint, tcp_state: Option<TcpState>, state: RowState, scope: Scope, first_seen_ms: u64,
    down_bytes: Option<u64>, up_bytes: Option<u64>, rtt_us: Option<u32>, retransmits: Option<u32> }
pub struct PortRow { process: Option<ProcessKey>, process_name: Option<String>, proto: Proto, address: String,
    port: u16, exposure: Exposure, state: RowState }
```

`ErrorCode` gains `Unavailable` (the monitor is not running). `process` in `Query` limits Connections and Ports to one process.

- [ ] **Step 1: extend `messages.json`** with an example of each new command and event, and also: a `ProcessRow` with all its optionals as `null`, a UDP `ConnectionRow` with `tcp_state: null` and a basic `monitor_status` with `reason: "not_elevated"`. Update the `hello` and `welcome` messages to protocol 2.
- [ ] **Step 2:** `cargo test -p controller-protocol` and `npm test` fail on an unknown variant.
- [ ] **Step 3: write the types** in Rust and their mirror in `protocol.ts`. `isEvent` checks the shape of the new events and that `rows` is a list; the content of each row is covered by the contract test.
- [ ] **Step 4: compatibility test** in `contract.rs`: `hello_serializes_exactly` becomes `{"cmd":"hello","protocol":2}`, and this is added:

```rust
#[test]
fn query_is_flat_json() {
    let json = r#"{"cmd":"query","view":"ports","filter":"","sort":{"column":"port","desc":false},"process":null,"offset":0,"limit":50}"#;
    let cmd: Command = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_string(&cmd).unwrap(), json);
}
```

- [ ] **Step 5:** both suites green. Commit `feat(protocol): mensajes del monitor en vivo`.

### Task 3: Flow table

**Files:** Create: `crates/controller-engine/src/system.rs`, `crates/controller-engine/src/flows.rs`, `crates/controller-engine/tests/flows.rs`

**Interfaces — produces:**

```rust
// system.rs
pub enum SourceEvent {
    /// `bytes` is 0 in requested or accepted connections: they give the owner before the first data.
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

Rules and constants:

| Rule | Value |
| --- | --- |
| IPv4 address inside IPv6 (`::ffff:a.b.c.d`) | normalized with `to_canonical()` on every input |
| `Loopback` | the remote is loopback **or** equals the local address (talking to one's own IP does not leave the machine) |
| `Tunnel` | the local address belongs to a tunnel adapter. The rest, `Network` |
| Known owner | not changed to `None`: it is kept in `TIME_WAIT` |
| Closed flow | stays visible `CLOSED_VISIBLE_MS = 2_000` and is then removed |
| Idle UDP | closed after `UDP_IDLE_MS = 30_000` |
| TCP missing from the table | closed if it has had no traffic for more than 1,000 ms (ETW may be ahead of the table) |
| Maximum flows | `MAX_FLOWS = 65_536`; when exceeded, the one idle the longest is removed |

- [ ] **Step 1: failing tests.** Example addresses: local `192.168.1.10:50000`, remote `93.184.216.34:443`.

| Test | Checks |
| --- | --- |
| `traffic_accumulates_in_one_flow` | two received (100, 50) and one sent (30) → one flow, `down_bytes == 150`, `up_bytes == 30` |
| `mapped_ipv4_is_the_same_flow` | traffic through `::ffff:192.168.1.10` and table through `192.168.1.10` → one flow |
| `own_address_counts_as_loopback` | local and remote `192.168.1.10` → `Loopback`; also `127.0.0.1` and `::1` |
| `tunnel_adapter_sets_scope` | adapter `10.8.0.2` with `tunnel: true` → `Tunnel` |
| `time_wait_keeps_owner` | established with an owner, then `TimeWait` with `pid: None` → same owner |
| `closed_flow_lingers_then_goes` | closed at t=10,000; `expire(11_999)` keeps it, `expire(12_001)` does not |
| `fresh_etw_flow_survives_reconcile` | traffic at t=5,000 and a table without it at t=5,500 → still open; at t=6,500 → closed |
| `udp_expires_when_idle` | last activity at t=0; `expire(30_001)` closes it |
| `flow_flood_is_bounded` | 100,000 distinct UDP remotes → `iter().count() <= 65_536`, and it keeps the most recent |
| `ports_come_from_listeners` | `Listen` and UDP without a remote → `listening()`, not `iter()` |

- [ ] **Step 2:** `cargo test -p controller-engine --test flows` fails: the module does not exist.
- [ ] **Step 3: implement.** `HashMap<(Proto, SocketAddr, SocketAddr), Flow>`. For the cap, remove the oldest 10% in one go, and not one per arrival: that way a flood does not walk the whole table each time.
- [ ] **Step 4:** tests green. Commit `feat(engine): tabla de flujos`.

### Task 4: Processes, speeds and tree

**Files:** Create: `crates/controller-engine/src/processes.rs`, `crates/controller-engine/tests/processes.rs`

**Interfaces — consumes:** `ProcessInfo` (Task 3). **Produces:**

```rust
pub struct Process { pub key: ProcessKey, pub info: ProcessInfo, pub services: Vec<String>, pub signature: Signature,
    pub first_seen_ms: u64, pub stopped_ms: Option<u64>, pub down_bytes: u64, pub up_bytes: u64, pub loopback_bytes: u64, .. }
impl Processes {
    pub fn started(&mut self, info: ProcessInfo, now_ms: u64);              // if it already exists, fills in what was missing
    pub fn stopped(&mut self, pid: u32, started_ms: u64, now_ms: u64);
    pub fn reconcile(&mut self, all: Vec<ProcessInfo>, now_ms: u64);        // arrivals and departures ETW did not give
    pub fn current(&self, pid: u32) -> Option<ProcessKey>;                  // the live one; if none, the last one ended
    pub fn traffic(&mut self, key: ProcessKey, scope: Scope, received: bool, bytes: u32);
    pub fn sample(&mut self, now_ms: u64);                                  // closes the 1 s sample
    pub fn expire(&mut self, now_ms: u64, in_use: impl Fn(ProcessKey) -> bool);
    pub fn get(&self, key: ProcessKey) -> Option<&Process>;
    pub fn tree(&self) -> Vec<(ProcessKey, u16)>;                           // tree order and depth
}
impl Process { pub fn rates(&self) -> (u64, u64); pub fn history(&self) -> (Vec<u32>, Vec<u32>); pub fn spark(&self) -> Vec<u32>; }
```

| Rule | Value |
| --- | --- |
| Samples | ring of 300, one per second, per direction; saturating `u32` |
| Speed shown | average of the last 2 complete samples (ETW delivers in bursts of up to 1 s) |
| Gap between `sample` calls | more than 1,500 ms: filled with zeros, up to 300 |
| Loopback | goes to `loopback_bytes`; does not count in speeds or in `down/up_bytes` |
| Finished process | visible for 2,000 ms; its identity is kept for 60,000 ms, or while it has flows |
| Valid parent | same PID **and** `started_ms` less than or equal to the child's; otherwise, the process is a root |
| Order among siblings | by `started_ms` and then `pid`, so they do not jump |

- [ ] **Step 1: failing tests.**

| Test | Checks |
| --- | --- |
| `reused_pid_is_another_process` | pid 100 (start 1,000) receives 500, ends; pid 100 (start 9,000) receives 7 → 500 and 7 in different keys, and `current(100)` is the second |
| `late_traffic_goes_to_the_dead_process` | the process ends and, with no other with that PID, traffic arrives → it is credited to it |
| `younger_parent_is_not_a_parent` | child with start 1,000 and "parent" with start 5,000 → both with depth 0 |
| `tree_is_depth_first` | 1 → (2 → 4, 3) → order 1, 2, 4, 3 with depths 0, 1, 2, 1 |
| `parent_cycle_does_not_hang` | A and B, with the same start, each the other's parent → `tree()` returns both once |
| `rate_is_mean_of_last_two_samples` | 1,000 and 3,000 bytes in two seconds → 2,000 |
| `sleep_leaves_a_gap` | sample at t=0, 5,000 bytes, sample at t=60,000 → 59 zeros and no value above 5,000 |
| `loopback_is_separate` | 100 through loopback → `loopback_bytes == 100`, speed 0 |
| `started_twice_fills_gaps` | first without a path, then with it → one process, with its path and its bytes |

- [ ] **Step 2:** they fail. **Step 3:** implement. **Step 4:** green.
- [ ] **Step 5:** commit `feat(engine): procesos, velocidades y árbol`.

### Task 5: Monitor, queries and CSV

**Files:**
- Create: `crates/controller-engine/src/monitor.rs`, `crates/controller-engine/src/view.rs`, `crates/controller-engine/src/runner.rs`, `crates/controller-engine/tests/{monitor,perf}.rs`
- Modify: `crates/controller-engine/src/{lib,system}.rs`, `.github/workflows/ci.yml`

**Interfaces — consumes:** `Flows`, `Processes`. **Produces:**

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
// monitor.rs — pure
impl Monitor {
    pub fn new(coverage: Coverage) -> Self;
    pub fn apply(&mut self, event: SourceEvent, now_ms: u64);
    // What the thread feeds it:
    pub fn set_processes(&mut self, all: Vec<ProcessInfo>, now_ms: u64);
    pub fn set_sockets(&mut self, sockets: &[Socket], now_ms: u64);
    pub fn set_adapters(&mut self, adapters: &[Adapter]);
    pub fn set_services(&mut self, services: HashMap<u32, Vec<String>>);
    pub fn set_signature(&mut self, path: &str, signature: Signature);
    pub fn set_lost_events(&mut self, lost: u64);
    pub fn stats_targets(&mut self, max: usize) -> Vec<(SocketAddr, SocketAddr)>;  // in turns
    pub fn set_stats(&mut self, targets: &[(SocketAddr, SocketAddr)], stats: Vec<Option<TcpStats>>);
    pub fn pending_paths(&self) -> Vec<String>;                                   // signature still pending
    pub fn tick(&mut self, now_ms: u64);                                          // 1 s sample and expirations
    // What the interface asks for:
    pub fn status(&self) -> Event;
    pub fn query(&self, query: &Query, now_ms: u64) -> Event;
    pub fn detail(&self, key: ProcessKey, now_ms: u64) -> Event;
    pub fn csv(&self, query: &Query, now_ms: u64) -> Result<(String, u32), Event>;
}
// lib.rs
impl Engine { pub fn with_monitor(source: Box<dyn SystemSource>) -> Self; }  // Engine::new() still has no monitor
```

The thread's cadence (`runner.rs`): connections 500 ms, sample 1 s, adapters and services 5 s, `tcp_stats` 2 s, process list 2 s in basic mode and 10 s in full mode. Calls to Windows are made **outside** the `Monitor`'s lock; inside, only the result is applied. If a source fails, the previous data is kept. `start` goes before the first process list, so as not to miss those that start in between. Signatures are requested by path from a thread of their own. When `Engine` is dropped, the threads end and the source closes its session.

Rules of the views:

- Search: the text is split by spaces and **all** the parts must appear, ignoring case, in the row's set of texts (name, PID, path, user, services, ends, protocol, port).
- Processes without sorting or search: tree. With either of the two: flat list with `depth` 0.
- Unknown values (`null`) go last in both ascending and descending order. Ties are resolved by key, so the rows do not dance.
- `limit` is cut to 500. A column that does not belong to the view gives `bad_request`.
- `New` for 2,000 ms from the first time, except what already existed when Net Controller was opened.
- In basic mode, speeds and bytes are `null`.

- [ ] **Step 1: failing tests** in `tests/monitor.rs`, over `Monitor` and with events written by hand:

| Test | Checks |
| --- | --- |
| `vpn_is_not_counted_twice` | browser 1,000 bytes through the tunnel and the tunnel's process 1,050 through the network → `down_rate` corresponds to 1,050, not 2,050 |
| `kernel_vpn_still_has_a_total` | 1,000 bytes through the tunnel and nothing through the network → the total corresponds to 1,000 |
| `search_needs_every_word` | `"CHROME 443"` finds chrome's connection to 443 and not its connection to 80 |
| `unknown_values_sort_last` | by ascending and descending RTT, the rows without RTT go last |
| `sorting_flattens_the_tree` | with `sort`, every `depth` is 0 |
| `foreign_column_is_bad_request` | `view: ports`, `column: rtt` |
| `offset_past_the_end_is_empty` | `offset: 9_999` → empty `rows` and correct `total` |
| `basic_level_has_null_bytes` | `down_rate` and `down_bytes` are `None` |
| `existing_items_are_not_new` | the first snapshot comes out `Normal`; what appears later, `New` |
| `exposure_depends_on_the_address` | `127.0.0.1` and `::1` → `Local`; `0.0.0.0`, `::` and `192.168.1.10` → `Exposed` |
| `csv_is_safe_to_open` | a process called `=cmd,"x"` comes out as `"'=cmd,""x"""`; starts with a UTF-8 BOM; CRLF line endings; no command line |
| `csv_ignores_the_page` | 600 rows with `limit: 50` → 600 lines and a header with the `Column` names |

- [ ] **Step 2: thread test** `runner_feeds_and_stops`, with a fake `SystemSource`: after `with_monitor`, `Query` returns its process within 2 s; when `Engine` is dropped, the source is dropped within 1 s.
- [ ] **Step 3:** `Engine::new()` answers `unavailable` to the monitor's commands. Test `monitor_commands_without_monitor`.
- [ ] **Step 4:** implement until everything passes. `ExportCsv` writes the file in `lib.rs`; disk errors come out as `io`.
- [ ] **Step 5: performance threshold.** `tests/perf.rs`, `#[ignore = "release"]`: 1,000,000 `Traffic` events spread over 10,000 flows and 300 processes, and 100 sorted queries of 50 rows over that state. Measure here and set the threshold at four times what is measured, so that CI does not fail for running on a slower machine. Add to `ci.yml`: `cargo test --release -p controller-engine --test perf -- --ignored`.
- [ ] **Step 6:** commit `feat(engine): monitor en vivo, consultas y CSV`.

### Task 6: Windows connections and adapters

**Files:** Create: `crates/controller-win/src/{tables,adapters}.rs`, `crates/controller-win/tests/live.rs`. Modify: `crates/controller-win/{Cargo.toml,src/lib.rs}`

**Interfaces — produces:** `tables::sockets() -> io::Result<Vec<Socket>>`, `adapters::adapters() -> io::Result<Vec<Adapter>>`.

- [ ] **Step 1: failing tests**, without special permissions:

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

  And the equivalents `sees_its_own_udp_socket` (`remote: None`, `state: None`) and `sees_ipv6` (`[::1]:0`). In `adapters.rs`, tests of the pure function `is_tunnel(if_type: u32, description: &str) -> bool`: types 23, 53 and 131 → yes; 6 and 71 → no; 6 with description `TAP-Windows Adapter V9` → yes (OpenVPN announces itself as Ethernet); 6 with `Hyper-V Virtual Ethernet Adapter` → no (with an external switch, the real traffic leaves through there).
- [ ] **Step 2: implement.** Start from `tcp_rows`, `udp_rows` and `rows` in `git show spikes-fase-0:spikes/s2-attribution/src/owners.rs`, adding the state and keeping the rows with PID 0 as `pid: None`. Two changes over the prototype: a `Result` instead of `assert!` if the size does not add up, and no more than 5 retries if the table keeps growing. Adapters with `GetAdaptersAddresses`, only the active ones.
- [ ] **Step 3:** green without elevation. Measure `sockets()` with 100 calls in `--release`: if the average exceeds 5 ms, raise its cadence to 1 s and record it here.
- [ ] **Step 4:** commit `feat(win): tabla de conexiones y adaptadores`.

### Task 7: Process identity, services and signature

**Files:** Create: `crates/controller-win/src/{process,services,signature}.rs`. Modify: `crates/controller-win/tests/live.rs`

**Interfaces — produces:** `process::all() -> io::Result<Vec<ProcessInfo>>`, `process::describe(pid: u32) -> Option<ProcessInfo>`, `services::by_pid() -> io::Result<HashMap<u32, Vec<String>>>`, `signature::verify(path: &str) -> Signature`.

| Data | API |
| --- | --- |
| List, parent, name and **start** | `NtQuerySystemInformation`, class 5 (`SystemProcessInformation`): gives those of all processes without administrator, and without the start a reused PID cannot be told apart. `CreateTime` is at offset 32, inside `Reserved1`. PID 0 has no name: `Idle` |
| Path | `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` and `QueryFullProcessImageNameW` |
| Command line | `NtQueryInformationProcess` (in `windows::Wdk`), class 60 (`ProcessCommandLineInformation`): the limited permission is enough and it does not read another's memory |
| User | `OpenProcessToken` + `LookupAccountSidW`, with a cache by SID |
| Services | `EnumServicesStatusExW`, the running ones, with their display name |
| Signature | `WinVerifyTrust`; if the file carries no signature, look for it in the catalogs (`CryptCATAdminAcquireContext2`, `CryptCATAdminCalcHashFromFileHandle2`, `CryptCATAdminEnumCatalogFromHash`) and verify again |

If the process cannot be opened, its optionals are `None`. The signature is checked with `WTD_REVOKE_NONE` and `WTD_CACHE_ONLY_URL_RETRIEVAL`, so as not to go to the Internet, and its cache uses path + date + size.

- [ ] **Step 1: failing tests.**

| Test | Checks |
| --- | --- |
| `describes_itself` | `describe(std::process::id())`: path equal to `current_exe()`, command line and user present, start less than 10 minutes ago |
| `system_process_is_listed` | `all()` contains PID 4 with the name `System` |
| `unreadable_processes_are_kept` | all those in `all()` have a name, and all except PIDs 0 and 4 have a start; without elevation, some has `path: None` |
| `services_have_owners` | `by_pid()` is not empty and all its PIDs are in `all()` (accepting a difference of 2 due to races) |
| `catalog_signature_is_valid` | `C:\Windows\System32\cmd.exe`, which carries no signature of its own → `Valid`, signer containing `Microsoft` |
| `embedded_signature_is_valid` | `C:\Windows\System32\curl.exe`, which does carry it → the same |
| `unsigned_file` | copy of `current_exe()` → `Unsigned` |
| `tampered_file_is_not_valid` | copy of `curl.exe` with one code byte changed → not `Valid` |
| `missing_file_is_unknown` | nonexistent path → `Unknown` |

- [ ] **Step 2:** implement. Each handle, with a type that closes it when dropped (`windows::core::Owned` where it works).
- [ ] **Step 3:** green without elevation, and **[ADMIN]** the same suite in an elevated terminal. Record how many processes are left without a path in each case.
- [ ] **Step 4:** commit `feat(win): identidad, servicios y firma de procesos`.

### Task 8: ETW session

**Files:** Create: `crates/controller-win/src/etw.rs`, `crates/controller-win/tests/etw_live.rs`

**Interfaces — produces:**

```rust
pub struct EtwSession { .. }              // dropping it stops the session
impl EtwSession { pub fn start(sink: EventSink) -> Result<Self, BasicReason>; pub fn lost_events(&self) -> u64; }
```

- One session, `net-controller-monitor`, with two providers: Kernel-Network `7DD42A49-5329-4832-8DFD-43D979153A88`, mask `0x30`; Kernel-Process `22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716`, mask `0x10`. Buffers of 64 KB, between 64 and 256.
- Network events: `parse` from `owners.rs` (S2) as is, with the swap of ends in received UDP (43 and 59) and the ports in network order. 13 and 29 (close) → `TcpClosed`.
- Process events: 1 → `ProcessStarted`; 2 → `ProcessStopped`. `ImageName` arrives as `\Device\HarddiskVolumeN\...`: the name comes from there, and the path, command line and user from `process::describe`, only if the start matches.
- **Startup order:** check elevation (`NotElevated`) → `CreateMutexW("Global\\net-controller-monitor")` (`AlreadyRunning` if it already exists) → only then close an orphan session with the same name → open (`EtwFailed`).
- Lost events: `ControlTraceW` with `EVENT_TRACE_CONTROL_QUERY`, as in `s1-etw-usage`. `EventsLost` and `RealTimeBuffersLost` are added up.

- [ ] **Step 1: test without permissions** `not_elevated_is_reported`: if the process is not elevated, `start` gives `NotElevated`; if it is, it checks nothing.
- [ ] **Step 2: `#[ignore = "admin"]` tests:**

| Test | Checks |
| --- | --- |
| `download_is_attributed` | our own server and client over loopback, 1 MiB → bytes received by this PID between 1,048,576 and +5% within 3 s |
| `short_process_has_a_name` | `cmd /c exit` 20 times → 20 `ProcessStarted` with name `cmd.exe` and 20 `ProcessStopped` with the same key |
| `second_session_does_not_steal` | with a session open, the second gives `AlreadyRunning` and the first keeps receiving events |
| `orphan_session_is_recovered` | create the session with `logman`, without a mutex → `start` works |
| `drop_stops_the_session` | after dropping it, `logman query net-controller-monitor -ets` fails |

- [ ] **Step 3: implement.** Known risk: in v3 process events there is a SID before `ImageName`, and `ferrisetw` has not been tried with it. If `ImageName` cannot be read, use `process::describe(pid)` and record how many are left without a name.
- [ ] **Step 4 [ADMIN]:** `cargo test -p controller-win --test etw_live -- --ignored --test-threads=1`, all green. `logman query -ets` does not show `net-controller-monitor`.
- [ ] **Step 5:** commit `feat(win): sesión ETW de red y procesos`.

### Task 9: First complete slice

**Files:** Modify: `crates/controller-win/src/lib.rs`, `crates/controller-cli/{Cargo.toml,src/main.rs}`, `app/src-tauri/{Cargo.toml,src/lib.rs}`

**Interfaces — produces:** `controller_win::WindowsSource::new() -> Self`, which implements `SystemSource`. `controller-cli monitor [--seconds N]`: every second, a status line and the 10 processes with the most traffic; with `--json`, the event as is.

- [ ] **Step 1:** implement `WindowsSource`; `tcp_stats` returns `None` until Task 10. `controller-cli pipe` keeps `Engine::new()`: its tests must not depend on the machine. The app uses `Engine::with_monitor`.
- [ ] **Step 2: test** in `tests/cli.rs`: `monitor --seconds 2 --json` ends with code 0, the last status is `full` or `basic`, and there is at least one process.
- [ ] **Step 3 [ADMIN], comparison with reality:** `controller-cli monitor --seconds 60` while Git's `curl` downloads `https://proof.ovh.net/files/10Mb.dat`. It passes if `curl.exe`'s bytes are within 5% of what `curl` says, and if with the VPN on the total does not reach double.
- [ ] **Step 4 [ADMIN], comparison with TCPView:** compare the established connections from `controller-cli` with `Get-NetTCPConnection` in the same second. Accepted difference: those born or ended between both snapshots.
- [ ] **Step 5:** record the numbers in `docs/fase-1-mediciones.md`. Commit `feat: monitor en vivo de extremo a extremo`.

### Task 10: RTT and retransmissions

**Files:** Create: `crates/controller-win/src/tcp_stats.rs`. Modify: `crates/controller-win/src/lib.rs`, `crates/controller-win/tests/etw_live.rs`

**Interfaces — produces:** `TcpStatsReader::read(&mut self, flows: &[(SocketAddr, SocketAddr)]) -> Vec<Option<TcpStats>>`.

- It is turned on once per connection with `SetPerTcpConnectionEStats` (`TcpConnectionEstatsPath`) and read with `GetPerTcpConnectionEStats`; in IPv6, the `Tcp6` variants. `rtt_us` = `SmoothedRtt` × 1,000; if it is 0 there is no measurement yet and it is `None`. `retransmits` = `PktsRetrans`.
- Turning it on requires administrator: in basic mode it is not called.
- The engine only requests those that are established and not loopback, and at most 500 per pass, in turns.

- [ ] **Step 1: `#[ignore = "admin"]` test** `external_connection_has_rtt`: TCP connection to `1.1.1.1:443`, one send, and after 3 s `rtt_us` between 100 and 5,000,000.
- [ ] **Step 2: engine test** `stats_are_polled_in_turns`, with a fake source: 1,200 connections are all queried in 3 passes.
- [ ] **Step 3:** implement; measure one pass with the real connections and record it. If it exceeds 50 ms, lower the cap to 200.
- [ ] **Step 4 [ADMIN]:** green. Commit `feat: RTT y retransmisiones por conexión`.

### Task 11: Interface foundation

**Before starting:** load the skills `frontend-design` (visual direction) and, for the charts of Task 13, `dataviz`.

**Files:**
- Create: `app/src/{i18n.ts,format.ts,usePoll.ts,DataTable.tsx,style.css}` and a test for each of the first four
- Modify: `app/src/{App,main}.tsx`, `app/src/App.test.tsx`, `app/index.html`, `app/src-tauri/tauri.conf.json`

**Interfaces — produces:**

```ts
// i18n.ts — `en` is declared `satisfies Record<keyof typeof es, string>`: if a text is missing, it does not compile
export type Lang = "es" | "en";
export function t(key: TextKey, vars?: Record<string, string | number>): string;
export function setLang(lang: Lang): void;               // saved in localStorage; initially, navigator.language
// format.ts
export function rate(bytesPerSecond: number | null): string;   // null → "—"; 0 → "0"; 1536 → "1,5 KB/s"
export function bytes(n: number | null): string;
export function age(fromMs: number, nowMs: number): string;    // "12 s", "3 min", "2 h", "4 d"
// usePoll.ts — one request at a time; stops with the window hidden; keeps the latest if it fails
export function usePoll(cmd: Command, everyMs?: number): { event?: Event; failed: boolean };
// DataTable.tsx
export interface ColumnDef<Row> { id?: Column /* without an id it is not sorted: the sparkline */; label: TextKey; width: number; align?: "end"; cell: (row: Row) => ReactNode }
export function DataTable<Row>(props: { view: View; columns: ColumnDef<Row>[]; filter: string; process?: ProcessKey;
    rowKey: (row: Row) => string; onOpen?: (row: Row) => void }): JSX.Element;
```

`DataTable`: reused 24 px rows (React key = position on screen); it requests the visible ones and 20 more per side; one press on the header sorts, another reverses and the third removes the sorting; the selection goes by `rowKey` and not by position, so it does not jump when reordered; arrows, PgUp, PgDn, Home, End and Enter; `role="grid"` with `aria-rowcount`, `aria-rowindex` and `aria-sort`; Ctrl+C copies the selected rows separated by tabs. `new` and `closed` rows with a background **and** a text mark, not only color.

- [ ] **Step 1: failing tests.**

| Test | Checks |
| --- | --- |
| `format` | the examples above in `es`; in `en`, `1.5 KB/s` |
| `i18n` | `es` and `en` have the same keys and the same `{x}` variables in each text |
| `usePoll: one at a time` | with a 1 s answer and `everyMs: 250` there are never two pending requests |
| `usePoll: hidden window` | with `document.hidden` it does not ask; on return, it asks right away |
| `usePoll: old answer` | if `cmd` changes, the previous one's answer is discarded |
| `DataTable: only what is visible` | 5,000 rows and 600 px high → fewer than 80 rows in the DOM |
| `DataTable: stable selection` | the selected row changes position → still selected |
| `DataTable: sorting` | three presses → descending, ascending, unsorted, reflected in the request and in `aria-sort` |

- [ ] **Step 2:** implement. Start from `git show spikes-fase-0:spikes/s4-ui-volume/src/main.tsx`, without the compressed bar. Theme with `color-scheme` and `light-dark()`: system, light or dark. Window of 1280×800, minimum 900×600, and the WebView2 arguments from the constraints.
- [ ] **Step 3:** `npm run lint`, `typecheck` and `test` green. Commit `feat(app): tabla, textos y tema`.

### Task 12: Processes, Connections and Ports views

**Files:** Create: `app/src/views/{Processes,Connections,Ports}.tsx`, `app/src/Spark.tsx`, `app/src/views/views.test.tsx`. Modify: `app/src/App.tsx`

Columns, in this order:

| View | Columns |
| --- | --- |
| Processes | Name (with indent and services), PID, Down, Up, sparkline, Received, Sent, Connections, Ports, Signature, User |
| Connections | Process, Protocol, Local, Remote, State, Received, Sent, RTT, Retransmissions, Age |
| Ports | Port, Protocol, Address, Reach, Process, PID |

Top bar: tabs with counts, search (Ctrl+F), network total, language and theme. Status bar: level, lost events **if there are any** and "VPN on" with the explanation that the total does not count it twice.

- Reach: "This machine only" or "Network". The tooltip of "Network" says the firewall may be blocking it: that check arrives in Phase 2.
- Connections through the tunnel: "VPN" label next to the local end. Loopback: "Local".
- Signature: "Valid" with the signer, "Unsigned", "Not valid", "Checking…" or "—".

- [ ] **Step 1: failing tests**, with the engine simulated as in `App.test.tsx`: each view paints a row from `messages.json` with all its columns; the row with everything `null` shows "—" and no `null`, `NaN` or `undefined`; in basic mode, Processes and Connections show the notice; typing in the search sends `filter` after 150 ms; changing tab keeps the search.
- [ ] **Step 2:** implement. `Spark` is an `<svg>` with one line, without animation, with `aria-hidden` because the speed is already in text.
- [ ] **Step 3:** `tauri dev`: check the three views in both themes and both languages, with a capture of our own window only (`PrintWindow`).
- [ ] **Step 4:** commit `feat(app): vistas de procesos, conexiones y puertos`.

### Task 13: Detail, exporting and elevating

**Files:**
- Create: `app/src/views/ProcessDetail.tsx` and its test
- Modify: `app/src/App.tsx`, `app/src-tauri/{Cargo.toml,src/lib.rs,capabilities/default.json}`, `app/package.json`

**Interfaces — produces:** Tauri commands `relaunch_elevated() -> Result<(), String>` and `pick_csv_path(suggested: String) -> Option<String>`.

- Detail: side panel with name, path, command line, signature, user, services, local traffic apart, 5-minute chart (upload and download) and its Connections and Ports with `DataTable` and `process`. If the process ends, it says so and keeps the latest.
- The command line goes in a collapsed section: it may contain secrets and end up in screenshots.
- Exporting: `tauri-plugin-dialog` asks for the path, from Rust, and the engine writes. It exports what is searched and sorted, not only what is visible. When done, it says how many rows.
- Restart as administrator: `ShellExecuteW` with `runas` and the current executable; only if Windows accepts it is the current window closed. If the UAC is cancelled, nothing happens.

- [ ] **Step 1: failing tests:** the detail requests `connections` with `process`; on receiving `not_found` it keeps the data and shows "Ended"; Export does not send `export_csv` if the dialog is cancelled; the elevate button appears only with `not_elevated`; with `already_running` the notice about the other window appears.
- [ ] **Step 2:** implement. `cargo deny check` with the new dependency.
- [ ] **Step 3 [USER]:** open without elevation, press the button and accept the UAC: it comes back in full mode, with a single window. Repeat cancelling the UAC. With the elevated one open, open another: basic mode notice.
- [ ] **Step 4:** open an exported CSV in Excel or LibreOffice: accents and columns right.
- [ ] **Step 5:** commit `feat(app): detalle, exportación y elevación`.

### Task 14: Performance and version 0.1

**Files:** Create: `tools/medir.ps1`, `docs/lista-de-comprobacion.md`. Modify: `docs/fase-1-mediciones.md`, `docs/plan-de-accion.md`, `README.md`, `Cargo.toml`, `app/package.json`

- [ ] **Step 1: `tools/medir.ps1`**, from `git show spikes-fase-0:spikes/tools/Measure-Tree.ps1`: 60 s of private memory and processor of the app and all its processes.
- [ ] **Step 2 [ADMIN]: measure** the `--release` build in full mode, with the Processes view open:

| Situation | Threshold |
| --- | --- |
| Idle, processor | < 2% of the machine's total, as Task Manager counts it |
| Idle, private memory | < 250 MB |
| Minimized, processor | < 0.5% |
| Sustained 60 s download, lost events | 0 |
| Open for 30 minutes, memory growth | < 10 MB between minutes 5 and 30 |

  If something falls short, profile and fix before going on. The threshold is not changed without asking.
- [ ] **Step 3: charts with `--disable-gpu`:** frames ≤ 20 ms in ≥ 95% with the detail open. **[USER]** If there is another, more modest machine, or one with Windows 10 22H2, repeat there. If there is not, it stays as a written pending item.
- [ ] **Step 4: `docs/lista-de-comprobacion.md`:** what is checked by hand in each version, taken from the [ADMIN] and [USER] steps of this plan, including suspending and resuming, connecting and disconnecting the VPN, and navigating with the keyboard only.
- [ ] **Step 5:** version 0.1.0, README with how to use it and its limits, `npm run tauri build`. Installer **unsigned**: for personal use only.
- [ ] **Step 6:** CI green, review of the whole branch and commit `chore: versión 0.1.0`.
- [ ] **Step 7 [USER], exit criterion:** a week using it instead of TCPView. Each time TCPView has to be opened, the reason is written down; each reason is a bug to fix before considering the phase closed.

## Out of this phase

Domain names, firewall state per port and "why can't I use port X?" (Phase 2); history on closing the window and tray (Phase 5); closing connections and processes (Phase 8); an automatic test that drives the real window (Phase 9: here that gap is covered by each view's tests, the CLI's and the release checklist); collapsing tree branches and choosing columns (if missed during the week of use).
