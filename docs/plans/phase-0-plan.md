# Net Controller · Phase 0 — Implementation plan

Status: finished on 2026-12-22 ([results](../spikes/SUMMARY.md)). Kept as a record: the boxes were not ticked, and the paths and names are the ones from back then.

2026-11-10

> **For whoever executes it (person or agent):** REQUIRED SUB-SKILL: use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to execute this plan task by task. The steps have checkboxes (`- [ ]`) for tracking.

**Goal:** answer with a number the five technical questions that can invalidate Net Controller's plan, and leave a repository with the real skeleton compiling and CI green.

**Architecture:** two separate worlds in the same repository. `spikes/` contains five throwaway prototypes, outside the product workspace, whose only deliverable is a report with a verdict in `docs/spikes/`. The product workspace is born with the crates empty, a first real vertical slice (protocol → engine → replay of a capture file → CLI → Tauri interface) done with TDD, and CI.

**Stack:** Rust 1.98 (MSVC toolchain) · Tauri 2 · React + TypeScript + Vite · `ferrisetw` 1.2 · `pcap` 2.5 · `etherparse` 0.21 · `windows` 0.62 · `windows-service` 0.8 · GitHub Actions.

**Spec:** [action-plan.md](../action-plan.md), sections "Architecture" and "Phase 0". Whoever executes reads both documents.

## Real state of the environment

Checked on this machine on 2026-11-10. Two things are missing and they are the first thing Task 1 solves.

| What | Status | Consequence |
| --- | --- | --- |
| Default Rust toolchain | `stable-x86_64-pc-windows-gnu` | Tauri on Windows needs MSVC. MSVC is set **only for the repo's folder**; the rest of your projects stay on GNU |
| Toolchain `stable-x86_64-pc-windows-msvc` | Installed in rustup | Its linker is missing, see next row |
| Visual Studio C++ build tools | **Not installed** (only SSMS 21 is) | Build Tools must be installed with the "Desktop development with C++" workload. Several GB, asks for administrator |
| Npcap SDK | **Not found** | It must be downloaded from npcap.com to link the S2 spikes |
| Npcap (runtime) | 1.10.6, service active | Ready |
| Wireshark | Installed (`dumpcap`, `tshark`, `capinfos` in `C:\Program Files\Wireshark`) | Used as a reference in S3 |
| WebView2 | 156.0.4314.58 | Ready |
| `pktmon` | `C:\Windows\system32\PktMon.exe` | Ready |
| Node / npm | 25.1.0 / 11.6.2 | Ready. There is no `pnpm`: `npm` is used |
| Tauri CLI | Not installed as `cargo tauri` | `@tauri-apps/cli` 2.x is used through npm |
| `gh` | 2.103.3 | Ready |
| Current session | **Without administrator privileges** | The steps marked **[ADMIN]** are run in an elevated terminal |

The ETW event identifiers that appear in tasks S1–S3 were read from this machine's manifest, not from documentation.

## Global constraints

- Target system: Windows 10 22H2 and Windows 11, x64.
- Toolchain: `stable-x86_64-pc-windows-msvc`, set with `rustup override` in the repo's folder. The machine's default toolchain is not changed.
- Stable Tauri 2. Tauri 3 is not used (it is in alpha).
- Frontend package manager: `npm`.
- Npcap is never bundled or redistributed. No product crate links `wpcap.dll` in Phase 0; only the spikes do.
- `spikes/` is a separate workspace, excluded from the product one. No product crate imports code from a spike.
- Each spike ends with a report `docs/spikes/Sx-*.md` with a measured number, a threshold and a PASS or FAIL verdict. Without a report, the spike is not done.
- Every spike program that needs privileges checks elevation on startup and, if missing, exits with code 2 and the message `Requiere terminal de administrador`.
- Crate names: `controller-protocol`, `controller-dissect`, `controller-filter`, `controller-win`, `controller-engine`, `controller-cli`, `controller-app`. `controller-dissect` and `controller-filter` carry `#![forbid(unsafe_code)]`.
- The product workspace's tests pass without administrator and without Npcap.
- Performance measurements always on `--release` binaries.
- Actions that leave the machine or install software (installing Build Tools, downloading the Npcap SDK, creating the GitHub repository, pushing) are confirmed with you at the moment of running them.

## Review focus

Inputs the action plan takes for granted and that are most likely to bite whoever uses the skeleton. Each has its test in the task shown.

1. **Capture file cut halfway through a record** (an interrupted capture is the normal case): the engine delivers the summary of what could be read followed by a `truncated` error event, just as Wireshark opens the capture and warns; it does not panic or discard what was read. → Task 8.
2. **A line that is not JSON or an unknown command on the protocol channel**: it answers with a `bad_request` event and the channel keeps serving the next command. → Task 8.
3. **Different protocol version between interface and engine** (it will happen as soon as there is a service and updates): explicit `protocol_mismatch` error visible in the interface, never a silent failure. → Tasks 8 and 9.
4. **Capture without packets**: summary with 0 packets and null timestamps. → Task 8.
5. **Path with spaces and non-ASCII characters** (`C:\Users\José\Mis capturas\a.pcap`, common on Windows in Spanish): it opens correctly. → Task 8.

## File structure

```
vigia/
├─ Cargo.toml                    product workspace (excludes spikes/)
├─ deny.toml                     policy for dependency licenses and advisories
├─ README.md                     how to prepare the environment and build
├─ .gitignore
├─ .github/workflows/ci.yml
├─ crates/
│  ├─ controller-protocol/            commands and events between engine and interface (serde)
│  │  └─ tests/fixtures/messages.json   canonical messages, contract shared with TypeScript
│  ├─ controller-dissect/             empty in Phase 0
│  ├─ controller-filter/              empty in Phase 0
│  ├─ controller-win/                 empty in Phase 0
│  ├─ controller-engine/              PacketSource trait, replay from a file, Engine
│  └─ controller-cli/                 `summary` and `pipe` (protocol over stdin/stdout)
├─ app/                          Tauri project (the action plan's `ui/` folder is `app/src/`)
│  ├─ src/                       React + TypeScript
│  └─ src-tauri/                 controller-app crate
├─ spikes/                       THROWAWAY, workspace of its own
│  ├─ Cargo.toml
│  ├─ s1-etw-usage/
│  ├─ s2-attribution/
│  ├─ s3-pktmon/
│  ├─ s4-ui-volume/              throwaway Tauri app (also serves S5a)
│  ├─ s5-service/
│  └─ tools/                     shared measuring scripts
└─ docs/
   ├─ plan-de-accion.md          the action plan, moved here
   ├─ fase-0-plan.md             this document, moved here
   └─ spikes/                    _PLANTILLA.md, S1…S5, RESUMEN.md
```

**One adjustment from the action plan.** Its crate table said that `controller-engine` depends on `controller-win`. It is reversed: the traits of the data sources (`PacketSource` and those to come) are defined in `controller-engine`, and `controller-win` depends on `controller-engine` to implement them. That way the engine knows no Windows API and the host (CLI, app, service) is the one that connects the pieces. The action plan is already corrected.

## Calendar

Ten working days. The spikes do not depend on each other except S2, which reuses what was learned in S1.

| Day | Task |
| --- | --- |
| 1 (morning) | 1 · Environment and repository |
| 1 (afternoon) – 2 | 2 · S1 per-process usage |
| 3 – 4 | 3 · S2 packet ↔ process |
| 5 – 6 | 4 · S3 capture without Npcap (cap: 2 days) |
| 7 | 5 · S4 interface under volume |
| 8 | 6 · S5 privileges |
| 9 | 7 and 8 · Workspace and first vertical slice |
| 10 | 9, 10 and 11 · App, CI and closing |

---

### Task 1: Environment and repository

**Files:**
- Create: `vigia/.gitignore`, `vigia/README.md`, `vigia/spikes/Cargo.toml`, `vigia/docs/spikes/_PLANTILLA.md`
- Move: `VIGIA-plan-de-accion.md` → `vigia/docs/plan-de-accion.md`, `VIGIA-fase-0-plan.md` → `vigia/docs/fase-0-plan.md`

**Interfaces:**
- Produces: git repository in `C:\Users\Juank\Proyectos\vigia` with MSVC active in that folder; Npcap SDK in `C:\npcap-sdk`; user environment variable `NPCAP_SDK_DIR=C:\npcap-sdk`; spike report template.

- [ ] **Step 1 [ADMIN, with your confirmation]: install the C++ build tools**

```powershell
winget install Microsoft.VisualStudio.2022.BuildTools --override "--passive --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

Verification:

```powershell
& "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
```

Expected: it prints a path (today it prints nothing).

- [ ] **Step 2 [with your confirmation]: download the Npcap SDK**

Download the "Npcap SDK" zip from the official page `https://npcap.com/#download` and extract it to `C:\npcap-sdk`. Then: `setx NPCAP_SDK_DIR C:\npcap-sdk`.

Verification: `Test-Path C:\npcap-sdk\Lib\x64\wpcap.lib` returns `True`. The variable only exists in terminals opened after `setx`.

- [ ] **Step 3: create the repository and set MSVC only in it**

```powershell
New-Item -ItemType Directory C:\Users\Juank\Proyectos\vigia; Set-Location C:\Users\Juank\Proyectos\vigia; git init -b main
rustup override set stable-x86_64-pc-windows-msvc
rustup component add rustfmt clippy --toolchain stable-x86_64-pc-windows-msvc
```

Verification: inside the repo, `rustc -vV` shows `host: x86_64-pc-windows-msvc`; in `C:\Users\Juank\Proyectos`, it still shows `x86_64-pc-windows-gnu`.

- [ ] **Step 4: check that MSVC links**

```powershell
cargo new --bin "$env:TEMP\vigia-linktest"; cargo run --manifest-path "$env:TEMP\vigia-linktest\Cargo.toml" --target x86_64-pc-windows-msvc
```

Expected: `Hello, world!`. If it fails with `link.exe not found`, Step 1 did not finish properly.

- [ ] **Step 5: base files**

- `.gitignore`: `target/`, `node_modules/`, `dist/`, `*.etl`, `*.pcap`, `*.pcapng`, with the exception `!crates/**/tests/fixtures/**`.
- `spikes/Cargo.toml`: workspace with `resolver = "3"`, `members = []` and `exclude = ["s4-ui-volume"]` (S4 is a Tauri project with its own `Cargo.toml`). Each spike task adds its crate to `members` when creating it. The spikes' `cargo` commands are run from `spikes/`.
- `README.md`: an "Environment" section that repeats steps 1 to 3 of this task and warns that the live steps need an elevated terminal.
- `docs/spikes/_PLANTILLA.md` with exactly these sections: title `# Sx — <question>`; context line (date, CPU, RAM, Windows build, network adapter, commit); `## Verdict: PASS | FAIL`; `## Numbers` (Metric / Threshold / Measured table); `## How it was measured` (exact commands); `## Findings that affect the design`; `## Decision`.
- Move the two plan documents to `docs/`.

- [ ] **Step 6: commit**

```bash
git add -A
git commit -m "chore: repositorio, entorno y plantilla de spikes"
```

---

### Task 2: S1 — per-process network usage with ETW

**Question:** does ETW give reliable bytes per process from Rust?

**Files:**
- Create: `spikes/s1-etw-usage/Cargo.toml`, `spikes/s1-etw-usage/src/main.rs`, `docs/spikes/S1-uso-por-proceso.md`

**Fixed data** (from this machine's manifest):
- Provider `Microsoft-Windows-Kernel-Network`, GUID `7DD42A49-5329-4832-8DFD-43D979153A88`, keywords `0x10` (IPv4) and `0x20` (IPv6): enable `0x30`.
- Data events: TCP sent `10` (v4) and `26` (v6); TCP received `11` and `27`; UDP sent `42` and `58`; UDP received `43` and `59`.
- Fields: `PID` (u32), `size` (u32), `daddr`, `saddr` (u32 in v4, 16 bytes in v6), `dport`, `sport` (u16 with output type *Port*, that is, network order).

**Interfaces:**
- Produces: S1 report. Task 3 reuses the way of opening the session and reading these fields.

- [ ] **Step 1: write the program**

Dependencies: `ferrisetw = "1.2"`, `windows = "0.62"`. Real-time ETW session called `vigia-s1` with the provider above. For each data event it accumulates `size` per PID, separating received/sent and TCP/UDP, and per connection (5-tuple). The process name is resolved with `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW` the first time the PID appears, and it is kept. Argument `--seconds N` (120 by default).

Output, one line per second and PID, the 10 with the most traffic:

```
t=12 pid=4321 name=curl.exe rx_Bps=6250112 tx_Bps=4096
```

At the end:

```
TOTAL pid=4321 name=curl.exe rx_bytes=209890112 tx_bytes=51233 tcp_rx=209890112 udp_rx=0
CONN pid=4321 proto=tcp local=192.168.1.20:51544 remote=104.16.1.1:443 rx=209890112 tx=51233
EVENTS total=184223 lost=0 latency_ms_p50=310 latency_ms_p99=1040
```

`latency_ms` is the difference between the event's timestamp and the moment it reaches the callback. `lost` is the session's lost event counter; if the library does not expose it, `lost=no_disponible` is written and noted in the report.

- [ ] **Step 2 [ADMIN]: measure against a download of known size**

Terminal A (elevated):

```powershell
cargo run --release -p s1-etw-usage -- --seconds 120
```

Terminal B, with `$URL` pointing to a file of 100 MB or more reachable from your network:

```powershell
$p = Start-Process curl.exe -ArgumentList '-s','-o','NUL','-w','%{size_download}\n',$URL -NoNewWindow -PassThru -Wait; "PID $($p.Id)"
```

`curl` prints the exact bytes downloaded. Error = `|rx_bytes of the PID − size_download| / size_download`. Repeat three times.

- [ ] **Step 3 [ADMIN]: cross-checks**

- `curl`'s `CONN` line must show the real remote port (443 or 80). If it shows another number, the ports are being read without converting from network order: fix and note it.
- With a 30-second download in the browser, compare `rx_Bps` and `tx_Bps` with Resource Monitor (`resmon` → Network → Processes with Network Activity). It covers sending and UDP/QUIC.
- Note the spike's own CPU usage during the download (`Get-Process s1-etw-usage`).

- [ ] **Step 4: report and verdict**

Fill in `docs/spikes/S1-uso-por-proceso.md`. **PASS if** the error is below 5% in the three downloads and the remote port is correct. Also record p50/p99 latency, lost events and CPU: they feed the design of late attribution.

**If it fails:** half a day to repeat with the NT Kernel Logger (`KernelTrace` from `ferrisetw` with the TCP/IP network provider). If that does not pass either, stop and warn: the product loses its basis.

- [ ] **Step 5: commit**

```bash
git add spikes/s1-etw-usage docs/spikes/S1-uso-por-proceso.md
git commit -m "spike(s1): uso de red por proceso con ETW"
```

---

### Task 3: S2 — joining each packet with its process

**Question:** can each Npcap packet be joined with its process?

**Files:**
- Create: `spikes/s2-attribution/Cargo.toml`, `build.rs`, `src/main.rs`, `escenario.ps1`, `docs/spikes/S2-paquete-proceso.md`

**Fixed data:**
- Besides the S1 events, the connection ones: attempt `12` (v4) and `28` (v6); established `15` and `31`; closed `13` and `29`.
- This provider's ETW has no ICMP events: `ping` cannot be attributed this way and is counted separately.

**Interfaces:**
- Consumes: the session opening and field reading from Task 2.
- Produces: S2 report with coverage per source (ETW only, table only, both) and attribution latency.

- [ ] **Step 1: write the program**

Dependencies: `pcap = "2.5"`, `etherparse = "0.21"`, `ferrisetw = "1.2"`, `windows = "0.62"`. `build.rs` emits `cargo:rustc-link-search=native=<NPCAP_SDK_DIR>\Lib\x64`.

Behavior:
- `--list` prints Npcap's adapters with their addresses. `--iface <name>` picks one. `--seconds N`. `--sources etw|table|both` (`both` by default).
- Each packet is reduced with `etherparse` to a flow key oriented from this machine: (protocol, local IP, local port, remote IP, remote port).
- Two owner sources: the ETW events (full key → PID) and, on seeing a new flow, a snapshot of `GetExtendedTcpTable` / `GetExtendedUdpTable` with at most one query every 100 ms. The UDP table only gives the local end.
- Late attribution: the packets of a flow without an owner stay pending; when the flow receives a PID they count as attributed. At the end it waits 2 seconds and whatever is still without an owner counts as unattributed.
- At the end, for each TCP flow still alive, the PID obtained through ETW is compared with the table's.

Final output:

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

`PACKETS` counts unicast TCP, UDP and ICMP IP packets with their source or destination on this machine. `LATENCY_MS` is the time between a flow's first packet and the moment the flow has a PID.

- [ ] **Step 2: write `escenario.ps1`**

With the URLs as parameters at the start of the script, it runs for about 90 seconds: opening three sites in the browser, a download with `curl.exe`, twenty `Resolve-DnsName` queries for different names, `ping -n 10` to the gateway, and opening a site that serves HTTP/3 to generate QUIC.

- [ ] **Step 3 [ADMIN]: measure three times, once per source**

```powershell
cargo run --release -p s2-attribution -- --iface "<adapter>" --seconds 100 --sources both
```

In another terminal, `.\escenario.ps1`. Repeat with `--sources etw` and `--sources table`.

- [ ] **Step 4: report and verdict**

**PASS if**, with `both`: `PACKETS pct ≥ 95`, `TCP_BYTES pct ≥ 99` and `CROSSCHECK mismatches = 0` (discrepancies with PID 0 or 4 are accepted, explained one by one). Record the three results per source, the p95 latency and the list of unattributed ones classified by cause.

**If it fails:** the report must say which category of traffic is left without an owner. With that it is decided whether adjusting the table query is enough or the source has to be rethought.

- [ ] **Step 5: commit**

```bash
git add spikes/s2-attribution docs/spikes/S2-paquete-proceso.md
git commit -m "spike(s2): atribución de paquetes a procesos"
```

---

### Task 4: S3 — native capture with pktmon, without Npcap

**Question:** does real-time pktmon work as a native capture backend? **Time cap: 2 days.** Once the cap is used up without a PASS, the verdict is FAIL.

**Files:**
- Create: `spikes/s3-pktmon/Cargo.toml`, `src/main.rs`, `docs/spikes/S3-captura-nativa.md`

**Fixed data** (from this machine's manifest):
- Provider `Microsoft-Windows-PktMon`, GUID `4D4F80D9-C8BD-4D73-BB5B-19C90402C5AC`. Keywords: `Config=0x1`, `Rundown=0x2`, `NblParsed=0x4`, `NblInfo=0x8`, `Payload=0x10`.
- Event `160` (packet): `PktGroupId` u64, `PktNumber` u16, `AppearanceCount` u16, `DirTag` u16, `PacketType` u16, `ComponentId` u16, `EdgeId` u16, `FilterId` u16, `DropReason` u32, `DropLocation` u32, `OriginalPayloadSize` u16, `LoggedPayloadSize` u16, `Payload` binary.
- Event `20` (component inventory): `Id` u16, `Type` u16, `Name`, `Description`.
- The same packet appears once for each component of the stack it goes through. Only one appearance must be kept.

**Interfaces:**
- Produces: S3 report and the decision "native backend in or out of Phase 3".

- [ ] **Step 1 [ADMIN]: explore by hand**

```powershell
pktmon filter remove
pktmon comp list
pktmon start --capture --comp nics --pkt-size 0 --flags 0x12 --file-name "$env:TEMP\vigia-s3.etl" --file-size 16
pktmon stop
```

Note in the report: the identifier of the component that corresponds to the physical adapter, and whether `pktmon start` fails when another capture is already running.

- [ ] **Step 2: write the consumer**

Dependencies: `ferrisetw = "1.2"`. Our own real-time ETW session `vigia-s3` with the PktMon provider and keywords `0x12`. Try in this order and stop at the first one that delivers `160` events:
1. Open our own session and then run `pktmon start --capture` as in Step 1.
2. The same with maximum level and keywords `0x1F`.

If neither delivers `160` events, FAIL.

With events arriving: keep only those of the physical adapter's component and a single `EdgeId`, and write each `Payload` to a classic pcap file `s3.pcap`. Find out with known traffic which `DirTag` value is inbound and which outbound, and which `PacketType` values appear. At the end it prints:

```
PACKETS written=… truncated=… (LoggedPayloadSize < OriginalPayloadSize)
EVENTS total=… lost=…
```

On exit, by any path, it runs `pktmon stop`.

- [ ] **Step 3 [ADMIN]: compare with Npcap as a reference**

At the same time, during a download limited to 50 Mbit/s:

```powershell
& 'C:\Program Files\Wireshark\dumpcap.exe' -i <n> -f "tcp port 443" -w ref.pcapng
cargo run --release -p s3-pktmon
curl.exe -s -o NUL --limit-rate 6250k --max-time 60 $URL
```

Then, TCP bytes of `curl`'s connection in each file:

```powershell
& 'C:\Program Files\Wireshark\tshark.exe' -r ref.pcapng -q -z conv,tcp
& 'C:\Program Files\Wireshark\tshark.exe' -r s3.pcap -q -z conv,tcp
```

Loss = `1 − bytes_s3 / bytes_ref`. If your connection does not reach 50 Mbit/s, measure at the maximum available and note it.

- [ ] **Step 4 [ADMIN]: clean up**

```powershell
pktmon stop; pktmon filter remove; pktmon status
```

Expected: `pktmon status` says there is no capture running.

- [ ] **Step 5: report and verdict**

**PASS if** `truncated = 0`, the loss is below 1%, Wireshark opens `s3.pcap` without errors, and there is direction and interface per packet. Also note CPU, lost events, and the behavior with another pktmon capture already active.

**If it fails:** packet capture requires Npcap. It is noted in `docs/plan-de-accion.md` (Phase 3 and risk table) in Task 11.

- [ ] **Step 6: commit**

```bash
git add spikes/s3-pktmon docs/spikes/S3-captura-nativa.md
git commit -m "spike(s3): captura nativa con pktmon"
```

---

### Task 5: S4 — Tauri interface with a million rows

**Question:** can Tauri handle a table of a million rows fed live?

**Files:**
- Create: `spikes/s4-ui-volume/` (Tauri project), `spikes/tools/Measure-Tree.ps1`, `docs/spikes/S4-interfaz-volumen.md`

**Interfaces:**
- Produces: S4 report and the decision on the transport (JSON or binary) and on a table's row cap. Task 6 adds the elevation test to this same project.

- [ ] **Step 1: create the project**

```powershell
Set-Location spikes; npm create tauri-app@latest s4-ui-volume -- --template react-ts --manager npm --identifier com.vigia.spike --yes
```

If any flag has changed: `npm create tauri-app@latest -- --help`. Add `@tanstack/react-virtual`.

- [ ] **Step 2: fake engine in Rust**

Row: `{ no: u64, ts_us: u64, src: String, dst: String, proto: String, len: u32, pid: u32, proc: String, info: String }`. It generates 20,000 rows per second up to 1,000,000. Two modes, selectable from the interface:

- **Window** (the action plan's design): the rows stay in Rust. Commands `start_feed(on_total: Channel<u64>)`, which notifies the total 4 times per second, and `get_rows(start: u64, count: u32) -> Vec<Row>`.
- **Push**: `start_push(on_batch: Channel<Vec<Row>>)` sends batches of 1,000 rows every 50 ms and the interface keeps them all.

- [ ] **Step 3: table and meter**

Virtualized table with 9 columns, 24 px rows, `overscan` of 10. In window mode, a cache of 200-row pages and an empty row while the page arrives. A meter based on `requestAnimationFrame` records the duration of each frame and, on pressing "Informe" (report), shows a JSON with: `frames`, `pct_frames_le_20ms`, `max_frame_ms`, `blank_row_frames` (frames with some visible row still without data), `get_rows_ms_p50`, `get_rows_ms_p95`. Two test buttons: "Seguir cola" (follow the tail: stuck to the end while it grows) and "Barrido" (sweep: goes from the first to the last row in 10 seconds).

`spikes/tools/Measure-Tree.ps1 -Name s4-ui-volume` adds up the private memory of the process and all its descendants (the WebView2 processes are children) and prints it in MB.

- [ ] **Step 4: measure in release**

```powershell
npm run tauri build -- --no-bundle
.\src-tauri\target\release\s4-ui-volume.exe
```

In each mode: "Seguir cola" up to the million, then "Barrido", then "Informe" and `Measure-Tree.ps1`. Note the monitor's refresh rate.

- [ ] **Step 5: report and verdict**

**PASS if**, in window mode with 1,000,000 rows: `pct_frames_le_20ms ≥ 95` during the sweep and total memory below 300 MB. Record the push mode's numbers even though they do not decide the verdict, and up to how many 24 px rows scrolling works before hitting the maximum height of a browser element.

**If it fails:** repeat with binary batches instead of JSON. If that does not work either, stop and warn: the native interface would have to be rethought.

- [ ] **Step 6: commit**

```bash
git add spikes/s4-ui-volume spikes/tools docs/spikes/S4-interfaz-volumen.md
git commit -m "spike(s4): tabla de un millón de filas en Tauri"
```

---

### Task 6: S5 — privileges, service and named pipe

**Question:** how is it elevated in development and how will it be split in production?

**Files:**
- Modify: `spikes/s4-ui-volume/src-tauri/build.rs`, `spikes/s4-ui-volume/src-tauri/Cargo.toml` (feature `elevated`), an `is_elevated` command
- Create: `spikes/s4-ui-volume/src-tauri/elevated.manifest`, `spikes/s5-service/Cargo.toml`, `spikes/s5-service/src/bin/svc.rs`, `spikes/s5-service/src/bin/client.rs`, `docs/spikes/S5-privilegios.md`

**Interfaces:**
- Produces: S5 report with two decisions: elevation mode in development and in the version before the service, and the starting access control list for the pipe.

- [ ] **Step 1: elevated Tauri app (S5a)**

With the `elevated` feature, `build.rs` embeds `elevated.manifest` through `tauri_build::WindowsAttributes::new().app_manifest(...)`. The manifest asks for `requireAdministrator` and keeps the Common Controls 6 dependency Tauri needs. The command `is_elevated() -> bool` queries the process's `TokenElevation` and the interface shows it.

- [ ] **Step 2: try the four starts and note what happens in each**

| Start | What is noted |
| --- | --- |
| Double click on the `.exe` built with `--features elevated` | Does UAC appear? Do the window and WebView2 work? Is `is_elevated` `true`? |
| `cargo run --features elevated` from a non-elevated terminal | Exact error message |
| `npm run tauri dev -- --features elevated` from a non-elevated terminal | Exact error message |
| The previous two from an elevated terminal **[ADMIN]** | Do they work? Hot reload? Can a file be dragged from Explorer to the window? |

- [ ] **Step 3: service and client (S5b)**

Dependencies: `windows-service = "0.8"`, `tokio` (Windows named pipes), `windows = "0.62"`, `serde_json`.

- `svc.exe`: `VigiaSpike` service. It creates the pipe `\\.\pipe\vigia-spike` with a security descriptor given as an argument in SDDL format. Protocol: JSON delimited by line breaks. To `{"cmd":"ping","seq":N}` it answers `{"evt":"pong","seq":N,"user":"<service account>"}`. To `{"cmd":"stream","bytes":N}` it answers with N bytes in 64 KB frames.
- `client.exe`: `ping --count 1000` prints `rtt_us p50=… p99=…`; `stream --bytes 104857600` prints `MB_per_s=…`. If the connection is denied it prints `DENEGADO (error 5)` and exits with code 3.

- [ ] **Step 4 [ADMIN]: install, measure with two access lists, uninstall**

```powershell
sc.exe create VigiaSpike binPath= "<absolute path>\svc.exe --sddl D:(A;;GA;;;SY)(A;;GA;;;BA)" start= demand
sc.exe start VigiaSpike
```

With that list (only SYSTEM and Administrators): run `client.exe ping` from an elevated terminal and from a non-elevated one. Then recreate the service adding your user's SID (`whoami /user`) to the list with read and write, and repeat both tests plus `client.exe stream`.

Mandatory cleanup:

```powershell
sc.exe stop VigiaSpike; sc.exe delete VigiaSpike; sc.exe query VigiaSpike
```

Expected in the last one: error 1060 (the service does not exist).

- [ ] **Step 5: report and verdict**

**PASS if** the elevated app works with WebView2 and the client exchanges messages with the service. The report includes: the table from Step 2; a table of 2 lists × 2 clients with ALLOWED or DENIED; p50/p99 latency and MB/s of the pipe; and the two decisions (elevation mode in development; starting access list).

- [ ] **Step 6: commit**

```bash
git add spikes/s4-ui-volume spikes/s5-service docs/spikes/S5-privilegios.md
git commit -m "spike(s5): elevación, servicio y named pipe"
```

---

### Task 7: Product workspace

**Files:**
- Create: `Cargo.toml`, `deny.toml`, `crates/controller-{protocol,dissect,filter,win,engine,cli}/Cargo.toml` and their `src/lib.rs` or `src/main.rs`

**Interfaces:**
- Produces: a workspace that compiles; six crates with the names from the global constraints; dependency policy.

- [ ] **Step 1: root `Cargo.toml`**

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

Task 9 adds `"app/src-tauri"` to `members`.

- [ ] **Step 2: the six crates**

All inherit `version`, `edition` and `publish` from the workspace. `controller-cli` is a binary; the rest, libraries. `controller-dissect/src/lib.rs` and `controller-filter/src/lib.rs` contain only `#![forbid(unsafe_code)]`. Dependencies between them: `controller-engine` → `controller-protocol`, `controller-dissect`, `controller-filter`; `controller-win` → `controller-engine`; `controller-cli` → `controller-engine`, `controller-protocol`.

- [ ] **Step 3: `deny.toml`**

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

The list is only extended after reading the new license. It is deliberately permissive because the product's license model is still open.

- [ ] **Step 4: verify**

```powershell
cargo build --workspace; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --all --check
```

Expected: all three finish without errors or warnings.

- [ ] **Step 5: commit**

```bash
git add Cargo.toml Cargo.lock deny.toml crates
git commit -m "chore: workspace de producto con los seis crates"
```

---

### Task 8: First vertical slice — protocol, engine, replay and CLI

**Files:**
- Create: `crates/controller-protocol/src/lib.rs`, `crates/controller-protocol/tests/contract.rs`, `crates/controller-protocol/tests/fixtures/messages.json`
- Create: `crates/controller-engine/src/lib.rs`, `crates/controller-engine/src/source.rs`, `crates/controller-engine/src/replay.rs`, `crates/controller-engine/tests/common/mod.rs`, `crates/controller-engine/tests/replay.rs`, `crates/controller-engine/tests/engine.rs`
- Create: `crates/controller-cli/src/main.rs`, `crates/controller-cli/tests/cli.rs`

**Interfaces:**
- Produces, in `controller-protocol`:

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

All three derive `Debug, Clone, PartialEq, Serialize, Deserialize`. The `u64`s travel as JSON numbers; this is valid as long as they do not exceed 2^53, which covers microsecond timestamps and byte counters.

- Produces, in `controller-engine`:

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
pub struct PcapFileSource<R: std::io::Read> { /* private */ }
impl PcapFileSource<std::io::BufReader<std::fs::File>> {
    pub fn open(path: &std::path::Path) -> Result<Self, SourceError>;
}
impl<R: std::io::Read> PcapFileSource<R> {
    pub fn from_reader(reader: R) -> Result<Self, SourceError>;
}
impl<R: std::io::Read> PacketSource for PcapFileSource<R> { /* … */ }

// lib.rs
pub struct Engine { /* private */ }
impl Engine {
    pub fn new() -> Self;
    pub fn handle(&mut self, cmd: controller_protocol::Command) -> Vec<controller_protocol::Event>;
}
```

`Engine` also implements `Default`. `PcapFileSource` recognizes classic pcap and pcapng by their first bytes. With several interfaces in a pcapng, `link_type` is the first one's. The summary's `bytes` is the sum of `orig_len`.

- [ ] **Step 1: canonical messages and contract test (fails)**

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
#[test] fn every_fixture_command_roundtrips()   // deserializes and reserializes: same serde_json::Value
#[test] fn every_fixture_event_roundtrips()
#[test] fn unknown_command_is_rejected()        // {"cmd":"nope"} → Err
#[test] fn hello_serializes_exactly() {
    assert_eq!(serde_json::to_string(&Command::Hello { protocol: 1 }).unwrap(), r#"{"cmd":"hello","protocol":1}"#);
}
```

- [ ] **Step 2: run and see it fail**

`cargo test -p controller-protocol` → fails to compile: `Command` does not exist.

- [ ] **Step 3: implement the types of `controller-protocol`** according to the Interfaces block.

- [ ] **Step 4: run and see it pass**

`cargo test -p controller-protocol` → 4 tests green.

- [ ] **Step 5: tests for the replay from a file (fail)**

`tests/common/mod.rs` offers two in-memory builders, without binary files in the repo:

```rust
pub fn pcap_bytes(packets: &[(u64 /* ts_us */, usize /* length */)]) -> Vec<u8>;    // classic pcap, Ethernet, microseconds
pub fn pcapng_bytes(packets: &[(u64, usize)]) -> Vec<u8>;                             // SHB + IDB + one EPB per packet
pub const THREE: &[(u64, usize)] = &[(1_000_000, 60), (1_000_500, 1514), (2_250_000, 42)];
```

`tests/replay.rs`:

```rust
#[test] fn reads_all_packets_in_order() {
    // from_reader(pcap_bytes(THREE)): link_type Ethernet;
    // ts_us = [1_000_000, 1_000_500, 2_250_000]; data.len() = [60, 1514, 42]; then Ok(None)
}
#[test] fn reads_pcapng()                         // same asserts with pcapng_bytes(THREE)
#[test] fn empty_capture_yields_none()            // pcap_bytes(&[]) → Ok(None) at the first call
#[test] fn truncated_file_is_an_error_not_a_panic() {
    // pcap_bytes(THREE) without its last 10 bytes: two Ok(Some(_)) and then Err(SourceError::Truncated)
}
#[test] fn non_capture_bytes_are_bad_format()     // b"hola mundo" → Err(SourceError::BadFormat)
```

- [ ] **Step 6: run and see them fail**

`cargo test -p controller-engine --test replay` → fails to compile: `PcapFileSource` does not exist.

- [ ] **Step 7: implement `source.rs` and `replay.rs`**

Reading with the `pcap-file` crate in its stable version 2 (3.0 is a release candidate, it is not used). Every format error from the library becomes `BadFormat`, an unexpected end of file `Truncated`, and the remaining I/O errors `Io`.

- [ ] **Step 8: run and see them pass**

`cargo test -p controller-engine --test replay` → 5 tests green.

- [ ] **Step 9: engine tests (fail)**

`tests/engine.rs`:

```rust
#[test] fn hello_with_matching_protocol_is_welcomed() {
    // handle(Hello { protocol: 1 }) == [Welcome { protocol: 1, engine_version: env!("CARGO_PKG_VERSION") }]
}
#[test] fn hello_with_other_protocol_is_a_mismatch()   // Hello { protocol: 2 } → [Error { code: ProtocolMismatch, .. }]
#[test] fn open_capture_summarizes() {
    // THREE written to a temporary file →
    // [CaptureSummary { packets: 3, bytes: 1616, first_ts_us: Some(1_000_000), last_ts_us: Some(2_250_000) }]
}
#[test] fn open_empty_capture_has_null_timestamps()    // packets: 0, bytes: 0, None, None
#[test] fn open_missing_file_is_not_found()            // code: NotFound
#[test] fn open_truncated_capture_reports_summary_then_truncated() {
    // THREE without its last 10 bytes →
    // [CaptureSummary { packets: 2, bytes: 1574, first_ts_us: Some(1_000_000), last_ts_us: Some(1_000_500) },
    //  Error { code: Truncated, .. }]
}
#[test] fn open_path_with_spaces_and_accents() {
    // temporary folder "Mis capturas ñ" / "captura de José.pcap" → same summary as open_capture_summarizes
}
```

- [ ] **Step 10: run and see them fail**

`cargo test -p controller-engine --test engine` → fails to compile: `Engine` does not exist.

- [ ] **Step 11: implement `Engine`** according to the Interfaces block. `handle` is synchronous and reads the whole file.

- [ ] **Step 12: run and see them pass**

`cargo test -p controller-engine` → 12 tests green.

- [ ] **Step 13: CLI tests (fail)**

Two subcommands, without an argument library:
- `controller-cli summary <path>` prints one line `packets=3 bytes=1616 first=1.000000 last=2.250000` (with `first=- last=-` if there are no packets) and exits with 0; on an error it prints `error: <code>: <message>` to standard error and exits with 1.
- `controller-cli pipe` reads one JSON command per line from standard input and writes one JSON event per line to standard output, until the end of the input.

`tests/cli.rs`, launching `env!("CARGO_BIN_EXE_controller-cli")`:

```rust
#[test] fn summary_prints_one_line()             // output == "packets=3 bytes=1616 first=1.000000 last=2.250000\n", code 0
#[test] fn summary_of_missing_file_exits_1()     // standard error starts with "error: not_found:", code 1
#[test] fn pipe_answers_hello() {
    // input: {"cmd":"hello","protocol":1}\n
    // first output line == {"evt":"welcome","protocol":1,"engine_version":"0.0.0"}
}
#[test] fn pipe_survives_garbage() {
    // input: "esto no es json\n" + {"cmd":"nope"}\n + {"cmd":"hello","protocol":1}\n
    // output: three lines; the first two with "code":"bad_request", the third "evt":"welcome"
}
```

- [ ] **Step 14: run and see them fail**

`cargo test -p controller-cli` → all 4 fail: the binary does not recognize the subcommands.

- [ ] **Step 15: implement `main.rs`** with the two subcommands described in Step 13.

- [ ] **Step 16: run and see them pass**

`cargo test -p controller-cli` → 4 tests green.

- [ ] **Step 17: manual check against Wireshark**

Save a real capture of a few seconds from Wireshark as `real.pcapng` and compare:

```powershell
cargo run -p controller-cli -- summary real.pcapng
& 'C:\Program Files\Wireshark\capinfos.exe' -c real.pcapng
```

Expected: the same number of packets. It is the safety net that the in-memory test builders do not share a mistake with the reader.

- [ ] **Step 18: commit**

```bash
git add crates
git commit -m "feat: protocolo v1, reproducción desde fichero y CLI"
```

---

### Task 9: Tauri shell connected to the engine

**Files:**
- Create: `app/` (Tauri project), `app/src/protocol.ts`, `app/src/engine.ts`, `app/src/App.tsx`, `app/src/App.test.tsx`, `app/src/protocol.test.ts`, `app/eslint.config.js`
- Modify: root `Cargo.toml` (add `"app/src-tauri"` to `members`), `app/src-tauri/Cargo.toml` (name `controller-app`, dependencies `controller-engine` and `controller-protocol`), `app/src-tauri/src/lib.rs`, `app/package.json`

**Interfaces:**
- Consumes: `Engine::handle`, `Command`, `Event`, `PROTOCOL_VERSION` and `messages.json` from Task 8.
- Produces: Tauri command `engine_command(cmd: Command) -> Vec<Event>`; in TypeScript, `send(cmd: Command): Promise<Event[]>` and `isEvent(x: unknown): x is Event`.

- [ ] **Step 1: create the project and join it to the workspace**

```powershell
npm create tauri-app@latest app -- --template react-ts --manager npm --identifier com.vigia.app --yes
```

The identifier is provisional, like the name. Delete `app/src-tauri`'s own `Cargo.lock` and `target/` so that it uses the workspace's. The elevation mode in development is the one S5 decided; if S5 gave no reason for anything else, the default manifest and an elevated terminal when needed.

- [ ] **Step 2: frontend scripts**

Add `vitest`, `@testing-library/react`, `jsdom`, `eslint` with `typescript-eslint` and `eslint-plugin-react-hooks`. In `package.json`: `"lint": "eslint ."`, `"typecheck": "tsc --noEmit"`, `"test": "vitest run"`.

- [ ] **Step 3: contract test in TypeScript (fails)**

`protocol.test.ts` loads with `readFileSync` the file `../../crates/controller-protocol/tests/fixtures/messages.json` (path relative to `app/src/`) into `fixture`:

```ts
it('acepta todos los eventos canónicos', () => { for (const e of fixture.events) expect(isEvent(e)).toBe(true) })
it('rechaza un evento desconocido', () => { expect(isEvent({ evt: 'nope' })).toBe(false) })
it('la versión coincide con la de Rust', () => { expect(PROTOCOL_VERSION).toBe(fixture.commands[0].protocol) })
```

- [ ] **Step 4: run and see it fail**

`npm test` → fails: `isEvent` does not exist.

- [ ] **Step 5: implement `protocol.ts`**: types `Command`, `Event`, `ErrorCode` as discriminated unions that mirror the Rust ones one by one, `PROTOCOL_VERSION = 1` and `isEvent`.

- [ ] **Step 6: `App` tests (fail)**

`App.test.tsx`, with `@tauri-apps/api/core` mocked:

```ts
it('muestra la versión del motor', async () => {
  // invoke resolves [{ evt: 'welcome', protocol: 1, engine_version: '0.0.0' }]
  expect(await screen.findByText('Motor 0.0.0 · protocolo 1')).toBeInTheDocument()
})
it('muestra el error del motor', async () => {
  // invoke resolves [{ evt: 'error', code: 'protocol_mismatch', message: 'protocolo 2, se esperaba 1' }]
  expect(await screen.findByRole('alert')).toHaveTextContent('Error del motor: protocolo 2, se esperaba 1')
})
it('avisa si no hay motor', async () => {
  // invoke rejects
  expect(await screen.findByRole('alert')).toHaveTextContent('No se pudo contactar con el motor')
})
```

`npm test` → all three fail: `App` is still the template.

- [ ] **Step 7: implement `engine.ts`, `App.tsx` and the Rust command**

```rust
#[tauri::command]
fn engine_command(cmd: controller_protocol::Command, engine: tauri::State<'_, std::sync::Mutex<controller_engine::Engine>>) -> Vec<controller_protocol::Event>
```

`App` sends `Hello { protocol: PROTOCOL_VERSION }` on mounting and paints one of the three outputs from the tests. The template's sample content is removed.

- [ ] **Step 8: run everything**

```powershell
Set-Location app; npm run lint; npm run typecheck; npm test; npm run build; Set-Location ..
cargo clippy --workspace --all-targets -- -D warnings; cargo test --workspace
```

Expected: all green. `npm run build` goes before the cargo commands because the Tauri crate needs `app/dist` to exist in order to compile.

- [ ] **Step 9: see it work**

`npm run tauri dev` inside `app/`. Expected: a window with the text `Motor 0.0.0 · protocolo 1`.

- [ ] **Step 10: commit**

```bash
git add -A
git commit -m "feat: carcasa Tauri conectada al motor"
```

---

### Task 10: Continuous integration

**Files:**
- Create: `.github/workflows/ci.yml`

- [ ] **Step 1: write the workflow**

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

`deny` runs on Linux because that action only runs there; it checks the complete dependency graph all the same. Use the latest major version available of each action.

- [ ] **Step 2 [with your confirmation]: create the private remote repository and push**

```powershell
gh repo create vigia --private --source . --push
```

The name is provisional and the repository, private.

- [ ] **Step 3: verify**

```powershell
gh run watch
```

Expected: the `check` and `deny` jobs end green. If `deny` rejects a license, read it and decide whether it goes in `deny.toml`'s list; do not extend the list blindly.

- [ ] **Step 4: commit** (if there were corrections)

```bash
git add -A
git commit -m "ci: comprobaciones de Rust, frontend y dependencias"
git push
```

---

### Task 11: Closing Phase 0

**Files:**
- Create: `docs/spikes/RESUMEN.md`
- Modify: `docs/plan-de-accion.md`
- Delete: `spikes/` (it stays in the history, under a tag)

- [ ] **Step 1: summary of decisions**

`docs/spikes/RESUMEN.md` with a five-row table and these columns: Spike, Verdict, Main number, Decision taken. The decisions that must be written down:

| Spike | Decision it closes |
| --- | --- |
| S1 | Source of per-process usage: manifest provider or NT Kernel Logger |
| S2 | Attribution sources the engine will use, and the latency the interface must tolerate |
| S3 | Native capture backend: it joins Phase 3 or capture requires Npcap |
| S4 | Row transport (JSON or binary) and row cap per table |
| S5 | Elevation mode in development and the pipe's starting access list |

- [ ] **Step 2: update the action plan**

In `docs/plan-de-accion.md`, reflect each decision that changes a phase, an estimate or a risk. If a spike failed, the affected phase is rewritten here, it is not left for later.

- [ ] **Step 3: remove the throwaway code**

```bash
git tag spikes-fase-0
git rm -r spikes
git commit -m "chore: retirar los spikes de la Fase 0 (quedan en la etiqueta spikes-fase-0)"
```

Also remove `exclude = ["spikes"]` from the root `Cargo.toml`.

- [ ] **Step 4: check the exit criterion**

- `docs/spikes/S1-…` to `S5-…` exist, each with a verdict and numbers.
- `docs/spikes/RESUMEN.md` has the five decisions.
- `gh run list --limit 1` shows the latest CI run green.
- `sc.exe query VigiaSpike` gives error 1060 and `pktmon status` shows no captures: no remains of the spikes are left on the system.

- [ ] **Step 5: commit and push**

```bash
git add -A
git commit -m "docs: cierre de la Fase 0 con decisiones"
git push
```

With this the detailed plan for Phase 1 is written, now with the real numbers in hand.
