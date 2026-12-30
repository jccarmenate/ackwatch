# Ackwatch — Action plan

2026-11-10 · updated on 2026-12-30, with version 0.4.9

> Product to distribute · Windows 10/11 x64 · Rust · Npcap + ETW

## Where we are

| Phase | Status | Plan |
| --- | --- | --- |
| 0 | Finished ([results](spikes/SUMMARY.md)) | [phase-0-plan.md](plans/phase-0-plan.md) |
| 1 | Built; a week of real use is missing | [phase-1-plan.md](plans/phase-1-plan.md), [rust-ui-plan.md](plans/rust-ui-plan.md) |
| 8, firewall only | Built, with rules of your own, hours and quotas; using it every day and testing it by hand are missing | [firewall-plan.md](plans/firewall-plan.md) |
| 2 | Built; testing it with a real proxy and PAC is missing | — |
| 3 | Packets built; [the rest](#phase-3--packet-capture-and-dissection-6-weeks--03) is missing | [packets-design.md](packets-design.md) |
| 5 | Built, except the notifications of Windows | [service-design.md](service-design.md), [alerts-design.md](alerts-design.md) |
| 6 | Built, except the map and the alert about a new country | [destinations-design.md](destinations-design.md) |
| 7 | Built | [Phase 7](#phase-7--active-diagnostics-3-weeks--07) |
| 4 | Dropped: the search by fields does [almost all of it](#phase-4--unified-filter-language-3-weeks--04) | — |
| 9 | Started: downloads, updates signed with a key of ours, guide and license. The signature that Windows asks for is missing | [Phase 9](#phase-9--product-4-weeks--09-beta) |
| 10 | Started early: 0.3.0 was already a public beta. The testers are missing | [Phase 10](#phase-10--public-beta--10-3-weeks) |

Parts of several phases were brought forward at the user's request, so the number of a version no longer says which phase it is: this table does. What each version brought is in the [changelog](../CHANGELOG.md).

## The decision

We are building **Ackwatch**: a single Windows application that answers the question that today forces you to open three tools: **"which process is talking to whom, through where, and what are they saying to each other?"**

- **TCPView** says which connections each process has, but not how much traffic they move over time or what they contain.
- **Process Explorer** says what each process is (path, signature, tree, services), but barely looks at the network.
- **Packet analyzers** say what is inside each packet, but do not know which process it belongs to.

The product is the **union** of those three views over a single data model: each packet belongs to a flow, each flow to a process, and each process has an identity. On top of that union go the four chosen extensions: history and alerts, GeoIP/ASN/reputation, active diagnostics and per-application blocking.

Three things govern everything that follows.

**What a diagnosis needs is done here** (decided on 2026-12-28). Ackwatch does not send anybody to another packet analyzer: what is missing gets implemented. That is not the same as knowing every protocol there is: the ~15 of today explain the great majority of desktop diagnoses, and one more goes in when a diagnosis needs it.

**Npcap cannot be bundled.** Npcap's free license lets the end user install it on up to 5 machines, but forbids redistributing it and includes no silent installer; the OEM redistribution license costs tens of thousands of dollars. A design consequence, not a legal detail: **Ackwatch has to be useful without Npcap**. Monitor mode (processes, connections, ports, usage per app, proxies, history, alerts) works with Windows components only. Packet capture uses Npcap, which the user installs on their own. Without it, and as administrator, it uses pktmon, which comes with Windows.

**Cheap risks come before expensive work.** There are five technical questions that can invalidate parts of the plan. All are answered with throwaway prototypes in the first two weeks (Phase 0), before writing a line of product.

### What this plan is not

It is not a task-by-task implementation plan: that is written **per phase**, just before starting it, when what the previous one taught is already known. This document sets what is built, with which architecture, in which order, by which criterion each phase is considered finished, and what gets cut if the schedule tightens.

## What you have decided and what I am assuming

**Decided by you:**

| Decision | Choice |
| --- | --- |
| Purpose | Product to distribute to real users |
| Stack | All in Rust, nothing web: interface with egui (decided on 2026-12-22; before, Tauri and React) |
| On-screen speed | Overlay with the speed and the application using the most ([design](rust-ui-design.md)) |
| Capture and attribution | Npcap (packets) + ETW (which process), without our own driver |
| Extensions | History and alerts · GeoIP/ASN/reputation · Active diagnostics · Block/cut per app |

**My assumptions, correct them if they do not fit:**

| Assumption | Why it matters |
| --- | --- |
| One person, estimates in full-time weeks | If there are more of you or it is part-time, the schedule rescales; the order does not change |
| Technical target user: developers, system administrators, IT support, advanced users | Sets the interface's density and vocabulary; a general audience would call for another product |
| Windows 10 22H2 and Windows 11, x64 only at first | ARM64 stays out until after 1.0 |
| Interface in Spanish and English from the start | A product to distribute needs English; setting up the text catalog on day one is cheap, adding it later is not |
| Only the local machine is observed | No remote capture, no agents, no hidden mode |

**Product decisions:**

1. **Name**: Ackwatch (chosen 2026-12-29), instead of Net Controller, which was easy to confuse with other products. On that day no search of TMview or of the USPTO found the same name. It is not legal advice, and the name is not registered.
2. **License**: open source, MIT (chosen 2026-12-25). Whether a paid version ever exists stays open. It determines which code signing route is available.
3. **Code signing route**, the one that Windows asks for, which depends on the country and on whether there is a legal entity. Still to be decided: what is left of Phase 9 needs it.

## What the product does

### The two modes

| | Monitor mode | Capture mode |
| --- | --- | --- |
| What it sees | Metadata: who talks to whom, how much, through which port | The content of each packet |
| Source | ETW + IP Helper (Windows components) | Npcap, pktmon (Windows) or a saved file |
| Cost | Light, meant to be always on | Heavy, turned on on purpose |
| Requires Npcap | No | No, as administrator or to open a file |
| Privacy | Stores no content | Stores content; indicator always visible |

### Views

| View | What it answers | Inherits from |
| --- | --- | --- |
| **Processes** | Process tree with path, command line, digital signature, user, hosted services; for each one: upload/download speed, connections, listening ports, DNS queries | Process Explorer |
| **Connections** | All TCP/UDP connections live with process, state, ends, domain name, bytes, RTT and retransmissions; arrivals and departures highlighted | TCPView |
| **Ports** | What is listening, on which address (local only or exposed to the network), whether the firewall allows it, and "why can't I use port X?" | TCPView + new |
| **Proxies** | System proxy (WinINet), WinHTTP's, environment variables, PAC/WPAD, policies; effective proxy for a given URL; local proxies on loopback; VPN and tunnel adapters. It is the *Network* tab | New |
| **Packets** | List, dissection tree and hexadecimal view, with a process column; follow flow; statistics per conversation and protocol | Packet analyzers |
| **Usage** | How much each application has used today and in 30 days, with quotas | New |
| **History** | Network usage per application and destination over time | New |
| **Firewall** | Who may use the network, until when and with which rules | simplewall |
| **Alerts** | New listening port, an app's first connection, destination with a bad reputation, usage spike, proxy or DNS change | New |
| **Diagnostics** | Ping, traceroute, DNS tests, Wi-Fi quality and an assistant that locates at which hop the connection fails | New |

### What Ackwatch does and the three tools do not

1. **Search packets by process**: `program:chrome google`.
2. **Export pcapng with the process annotated on each packet**.
3. **Explain a taken port**: owner, HTTP.sys reservations (the "PID 4 listens on 80" case) and ranges excluded by Hyper-V/WSL.
4. **Show the real exposure**: listening port + bind address + firewall rule = "reachable from the network" or not.
5. **Resolve the effective proxy** for a specific URL, evaluating PAC/WPAD as Windows would.
6. **Act from the table**: close a connection or block an application without leaving the view.

### Out of scope for 1.0

- Every protocol there is. One goes in when a diagnosis needs it.
- TLS decryption.
- Our own kernel driver.
- What Process Explorer does outside the network: handles, DLLs, GPU, dumps.
- Remote capture, local network scanning, device discovery.
- Bandwidth limiting per application (requires a driver).
- Telemetry, user account, any cloud service.
- macOS, Linux, Windows ARM64.

## Architecture

```
┌──────────────────── UI · Rust + egui · unprivileged ──────────────────────┐
│  Processes · Connections · Ports · Packets · Usage · History · Firewall   │
│  Network · Alerts · virtualized tables · charts · overlay                 │
└──────────────────────────────────▲────────────────────────────────────────┘
                                   │  protocol: commands ↓  pages of rows ↑
                                   │  (same process · named pipe with the service)
┌──────────────────────────────────┴────────────────────────────────────────┐
│                       Engine · Rust · privileged                          │
│                                                                           │
│  Sources        ETW · IP Helper · capture (Npcap | native | file)         │
│                 proxy configuration · adapters · firewall · Wi-Fi         │
│  Core           flow table · process attribution · dissection             │
│                 search by fields · packet store                           │
│  Enrich         DNS and SNI → domain · GeoIP/ASN · reputation · signature │
│  Persist        files (usage, history, decisions) · pcapng                │
│  Act            firewall filters · close connection · active probes       │
└───────────────────────────────────────────────────────────────────────────┘
```

### Five architecture decisions and why

**1. The engine owns the data; the interface only requests windows.** A capture has millions of rows and the connection table changes hundreds of times per second. The interface never receives "everything": it asks for the rows in view (sorting, filter, rows *i* to *j*) about 4 times per second. That is what lets the interface stay smooth at any volume.

**2. The engine↔interface boundary is a message protocol from day one.** Engine and interface can live in the same process, elevated to measure. Since 0.2.12 the engine can also go in a Windows service, with the interface unprivileged and talking over a named pipe: with a serializable protocol from the start, that change was replacing the transport, not rewriting. The underlying reason: an elevated interface that also parses network traffic is not something that should be distributed.

**3. Every Windows data source is behind a trait with a replay implementation.** Capture has three backends (Npcap, native, pcapng file); ETW and IP Helper have one with made-up events. That way almost the whole engine is tested without administrator, without Npcap and in CI, where free Npcap cannot be installed silently.

**4. Process attribution is late.** A packet is assigned to its flow instantly by the 5-tuple. The flow gets its process when ETW or the connection table confirm it, whichever comes first: 64 ms at the median and almost half a second at p95 (S2). The interface shows the process as soon as it is resolved. Cases without an owner (ICMP, packets dropped by the firewall, kernel traffic) are shown as such, not made up.

**5. What parses bytes from the network does not use `unsafe` and is fuzzed.** Dissectors process data controlled by anyone on the network, inside a privileged process. The dissection crate forbids `unsafe`, a test mutates packets cargo-fuzz looks for what breaks them ([how](development.md#looking-for-what-breaks-it)), and a dissector that fails degrades to "uninterpreted data", it never takes down the engine.

### Repository structure

| Crate / folder | Responsibility | Depends on |
| --- | --- | --- |
| `controller-protocol` | Command and event types between engine and interface | nothing |
| `controller-dissect` | Packet dissectors. No `unsafe`, no I/O | nothing |
| `controller-engine` | Flow table, attribution, enrichment, packet store, usage, history and firewall decisions. Defines the data source traits | `controller-protocol`, `controller-dissect` |
| `controller-win` | Everything that touches Windows: the service and its pipe, ETW, IP Helper, capture, proxy and firewall. Implements the engine's traits | `windows`, `controller-engine`, `controller-dissect` |
| `controller-cli` | Development tool: the engine without an interface, for tests and spikes | `controller-engine` |
| `controller-app` | Interface with egui: main window, overlay and icon. Builds `ackwatch.exe`, which is also the service (`--service`); without it, the engine goes in the same process | `controller-protocol`, `controller-engine`, `controller-win` |

### Where each piece of data comes from

Those marked with (S) were confirmed in the Phase 0 spikes.

| Data | Source in Windows |
| --- | --- |
| Bytes per process and per connection (S) | ETW `Microsoft-Windows-Kernel-Network` in our own real-time session |
| Connections and listening ports with PID (S) | `GetExtendedTcpTable` / `GetExtendedUdpTable`. Does not require administrator |
| RTT and retransmissions per connection | `GetPerTcpConnectionEStats` |
| Process start and end (so as not to miss short-lived ones) | ETW `Microsoft-Windows-Kernel-Process` |
| Process identity | `QueryFullProcessImageName`, process token, `WinVerifyTrust`, `EnumServicesStatusEx` |
| DNS queries per process | ETW `Microsoft-Windows-DNS-Client`; without administrator, the names Windows remembers |
| Packets (S) | Npcap (`wpcap.dll` loaded on demand from `System32\Npcap`, which is outside the search path) or, if missing, pktmon's ETW events |
| System and effective proxy | Internet Settings registry, `WinHttpGetIEProxyConfigForCurrentUser`, `WinHttpGetDefaultProxyConfiguration`, `NetworkInformation.GetProxyConfigurationAsync` for an address |
| Adapters, routes, VPN/tunnels | `GetAdaptersAddresses`, `GetIpForwardTable2` |
| Our firewall | Windows Filtering Platform (`Fwpm*`) |
| Windows Firewall, for the state of each port | Its rules, in the registry: COM leaves out what some are for. COM `INetFwPolicy2`, for whether it is on |
| HTTP.sys reservations | `HttpQueryServiceConfiguration` |
| Ping and traceroute | `IcmpSendEcho`; `Icmp6SendEcho2` pending |
| Comparing DNS servers | Questions of our own over UDP: Windows waits 11 seconds for a server that is not there |
| Certificates of other machines | WinHTTP to get them; `CertGetCertificateChain` and `CertVerifyCertificateChainPolicy` to know whether the root is one of those Microsoft sends |
| Wi-Fi | Native WLAN API |
| New versions | The API of GitHub, over WinHTTP; their signature, with BCrypt |
| Close connection | `SetTcpEntry` (IPv4 only; in IPv6 the limitation is documented) |

### External dependencies with conditions

| Dependency | Condition | What we do |
| --- | --- | --- |
| **Npcap** | Free for the end user on up to 5 machines; not redistributable; no silent installer | It is not bundled. It is detected; if missing, it is explained and the official download is linked. Monitor mode does not need it |
| **GeoIP/ASN** | DB-IP Lite: Creative Commons with attribution, monthly update. GeoLite2 has a more restrictive EULA | DB-IP Lite in CSV, not bundled: it is downloaded when the user asks, with attribution in Settings and in the README |
| **Reputation lists** | Each list has its license; some restrict commercial use | Review them one by one before including them. The lookup is always local: none of the user's IPs leaves the machine |
| **Code signing** | Azure Artifact Signing (~$10/month) accepts individuals only in the US and Canada, and organizations in the US, Canada, the EU and the United Kingdom | Still to be decided: Artifact Signing with an entity, an OV certificate from a CA, or [SignPath Foundation](https://signpath.org/terms.html), for open source: it asks for a version already published in the form to be signed, a reputation that can be checked and a page with the signing policy, and it appears as the publisher (read on 2026-12-28) |

## Roadmap

Each phase ends with a version that can be used. Estimates are weeks of one full-time person, with a margin of error of ±40%.

| Phase | Delivers | Weeks | Cumulative | Version |
| --- | --- | --- | --- | --- |
| 0 | Risk spikes and skeleton | 2 | 2 | — |
| 1 | Live monitor: processes, connections, ports, usage per app | 5 | 7 | 0.1 |
| 2 | Proxies and network context | 2 | 9 | 0.2 |
| 3 | Packet capture and dissection | 6 | 15 | 0.3 |
| 4 | Unified filter language | 3 | 18 | 0.4 |
| 5 | Background service, history and alerts | 5 | 23 | 0.5 |
| 6 | GeoIP, ASN and reputation | 2 | 25 | 0.6 |
| 7 | Active diagnostics | 3 | 28 | 0.7 |
| 8 | Block and cut per application | 2 | 30 | 0.8 |
| 9 | Product: installer, signing, updates, hardening | 4 | 34 | 0.9 beta |
| 10 | Public beta → 1.0 | 3 | 37 | 1.0 |

**Total: ~37 person-weeks.** First version that already replaces TCPView: week 7. First that covers the four things in the original request (usage per app, proxies, ports, packets): week 15.

### Phase 0 — Risk spikes and skeleton (2 weeks)

Five throwaway prototypes. Each answers a question with a number, and the code is thrown away.

| Spike | Question | Test | Passes if | If it fails |
| --- | --- | --- | --- | --- |
| **S1 · Per-process usage** | Does ETW give reliable bytes per process from Rust? | Real-time ETW session that prints bytes/s per PID, compared with Resource Monitor during a download | Difference < 5% | Try the NT Kernel Logger with the TCP/IP network flag; if that fails too, the product loses its basis and is rethought |
| **S2 · Packet ↔ process** | Can each Npcap packet be joined with its process? | Capture + ETW together with a browser, `curl`, DNS, ping and QUIC | ≥ 95% of packets and ≥ 99% of TCP bytes attributed | Complement with the connection table when a new flow is seen; measure again |
| **S3 · Capture without Npcap** | Does real-time pktmon work as a native backend? | Consume its events and rebuild complete packets with direction and interface | Complete packets and losses < 1% at 50 Mbit/s | Capture requires Npcap and this is stated clearly; Monitor mode still does not need it |
| **S4 · Interface under volume** | Can Tauri handle a table of a million rows fed live? | Fake engine that emits 20,000 rows/s in batches to a virtualized table | Scrolling at 60 fps, < 300 MB of memory | Move the batches to binary; if not enough, rethink the native interface |
| **S5 · Privileges** | How is it elevated in development and how will it be split in production? | Tauri app with an administrator manifest; sketch of a service + named pipe with a round-trip message | Both things work | Adjust the transport design before Phase 1 |

After the spikes, the real skeleton:

- Git repository with the workspace of crates in the table above, empty but compiling.
- CI in GitHub Actions (Windows): format, clippy without warnings, tests, `cargo-deny` for dependency licenses, frontend lint and types.
- `controller-protocol` with the first command/event pair and the file replay backend.
- Environment check: Rust's MSVC toolchain, Visual Studio Build Tools, Npcap SDK for linking.

**Exit criterion:** the five spikes have a written result (pass / fail + number), the decisions that depended on them are taken, and CI is green.

### Phase 1 — Live monitor (5 weeks) → 0.1

From Phase 0:

- **Do not count the VPN twice.** Traffic appears in each program and again in the tunnel's process. Tunnels must be recognized and left out of the total. Since 0.2.20 the VPN's own connection is not added to its process either.
- **Record process starts** from the beginning: 2 of 30 short-lived processes had already ended when their name was requested.
- **Keep loopback** (127.0.0.1) apart from network usage.
- **Without administrator**, the connection table gives processes, connections and ports, but no bytes. The app opens all the same and offers to elevate.
- **Our own table:** reused fixed-height rows and pages requested one at a time.

- Engine: ETW session for network and processes; flow table; initial snapshot with `GetExtendedTcpTable`/`GetExtendedUdpTable`; process identity cache that outlives the process.
- **Processes** view: tree, path, command line, signature, user, services inside each `svchost`, upload/download speed with a sparkline.
- **Connections** view: state, ends, bytes, age; new and closed ones highlighted; RTT and retransmissions.
- **Ports** view: listening by protocol, bind address, process, and a "local only / exposed" mark.
- Detail panel of a process: its connections, its ports, its chart.
- Simple text search in every table; copy and export to CSV.
- Text catalog in Spanish and English; light and dark theme.

**Exit criterion:** a week using it instead of TCPView without having to open TCPView again. Monitor mode below 2% of CPU when idle and 250 MB of memory on the reference machine; with only the overlay, below 0.5% and 100 MB. S2's attribution is repeated without a VPN.

### Phase 2 — Proxies and network context (2 weeks) → 0.2

- **Proxies** view: the user's WinINet configuration, the machine's WinHTTP, environment variables, PAC/WPAD, policies that force it; everything with its origin.
- "Which proxy would be used for this URL?", resolved with the Windows API.
- Detection of local proxies: processes listening on loopback that answer as an HTTP or SOCKS proxy. Probing only 127.0.0.1 and only at the user's request.
- Active adapters, gateways, DNS servers, default route, VPN and tunnel adapters.
- Domain names in the connection table, from the DNS queries each process made.
- Extension of **Ports**: HTTP.sys reservations, excluded ranges, firewall state per port.

**Exit criterion:** on a machine with a configured proxy, with PAC and with an active local proxy, the view shows all three correctly; "why can't I use port X?" gives the right cause in the four test cases (taken by a process, by HTTP.sys, by an excluded range, free).

### Phase 3 — Packet capture and dissection (6 weeks) → 0.3

- Capture backends: Npcap (including loopback) and pktmon when Npcap is absent. Interface selection, BPF capture filter, detection of missing Npcap with an installation guide.
- pktmon requires administrator and only accepts one capture in the whole system: its state is checked beforehand and someone else's is not stopped. To be tested on Windows 10 22H2.
- Link type per adapter: Ethernet, IP without a header (VPN), loopback and 802.11 (Wi-Fi with pktmon).
- Packet store: in memory with a configurable cap, spilling to a temporary file; index by time, flow and process; loss counter always visible.
- Dissectors: Ethernet, 802.11 + LLC, VLAN, ARP, IPv4, IPv6, ICMP/ICMPv6, TCP, UDP, DNS/mDNS/LLMNR, DHCP, TLS handshake (SNI, ALPN, version), HTTP/1.x, initial QUIC (SNI), NTP, SSDP. Each with tests over real captures and its fuzzing target.
- TCP tracking: setup time, retransmissions, resets, basic reassembly.
- **Packets** view: virtualized list with a process column, dissection tree, synchronized hexadecimal, color rules.
- Follow flow; statistics per conversation, end and protocol.
- Open and save pcap/pcapng. On saving, each packet's process goes as a comment.
- From connection to packets and from packet to process with one click.

**Where it is:** 0.2.9 brings capturing with Npcap, the dissectors of the list except 802.11 and the SNI of QUIC, the store in memory, the view, saving with the process, and going from a process or a connection to its packets and back. 0.2.14 opens files, joins TCP to follow a conversation, and adds up conversations, programs and protocols ([design](packets-design.md)). Measured on 2026-12-24 without administrator: 90,000 packets at 101 Mbit/s over loopback, none lost and all with their process; 3,047 real packets, from a VPN, Wi-Fi and loopback, read the same as tshark (length, addresses, ports and SNI); reading 300,000 packets takes 1 s and searching them, 6 ms. On 2026-12-25, 77 real TCP conversations add up the same as in tshark, and the 62 that were read say the same; opening 256 MB takes 1 s and adding it up, 13 ms.

0.2.35 brings the warnings about retransmissions and losses, and the capture filter. It also opened the packets in Wireshark, which 0.2.40 takes away.

0.2.37 brings pktmon when Npcap is absent. Measured on 2026-12-28 on Windows 11, against Npcap at the same time: in 20 captures out of 20, over Wi-Fi and a VPN, not one packet of difference, byte by byte (about 46,000). It takes 16 MB more. Ethernet has only invented packets, and Windows 10 is not tried.

0.2.41 brings long captures, on disk. Measured on 2026-12-28 over loopback with Npcap, for 40 seconds: 357,112 packets at 100 Mbit/s and 1,428,427 at 400 Mbit/s, in 516 MB and 2 GB, each one in the files exactly once; stopping takes 0.1 and 0.2 s.

0.2.42 brings the SNI of QUIC, versions 1 and 2. Checked with the examples of RFC 9001 and RFC 9369, and on 2026-12-28 with a browser opening two sites over a VPN: both named, each one said in two packets. Reading each one takes 27 µs, so 100 Mbit/s of nothing else would be a quarter of a processor core.

0.2.43 brings the chart of a capture over time. With the memory full (237,553 packets), adding it up takes 12 ms, once a second while it is in view.

0.2.44 colors the packets with an issue and up to three searches. With the memory full, coloring a page takes less than 0.1 ms and looking through all of it for the next one, 19 ms.

0.2.45 goes from a byte to its field, by pressing it or pointing at it.

0.2.46 fixes the four points of the fourth audit: clearing a long capture loses nothing, and a slow disk does not hold up the window.

0.3.0 is the first one that can be downloaded, as a beta: GitHub builds it and leaves it in Releases, without an installer or a signature ([how](development.md#publishing-a-version)). 0.3.1 brings the decisions of simplewall. 0.3.2 puts a colored light on what gets through the firewall and what does not. 0.3.3 lets each notice have its sound. 0.3.4 and 0.3.5 fix the six points of the fifth audit: three of the firewall, the sound that could not be stopped, and how a version is published. 0.3.6 looks for new versions and changes to them, with a signature of its own. 0.4.0 changes the name to Ackwatch and brings along what was saved under the old one. 0.4.1 has its own icon. 0.4.2 compares name servers and looks at the port and the certificate of another machine. 0.4.3 fixes what the security review of the service found. 0.4.4 removes itself from the computer, with everything it had put in Windows. 0.4.5 keeps out the libraries that other programs put in all the windows, such as that of MSI Afterburner. 0.4.6 leaves alone what another program keeps under our earlier name. 0.4.7 tells how much each alert matters, and only the critical ones appear on the screen. 0.4.8 installs itself, and opens when the computer starts. 0.4.9 opens a panel with what can be done with each program of the firewall.

**What is left:** the frames of the Wi-Fi network itself.

**Exit criterion:** capture a sustained 100 Mbit/s without losses on the reference machine; open a pcapng of a million packets in less than 5 seconds and move through it smoothly; 24 hours of accumulated fuzzing without crashes; the exported pcapng keeps the process of each packet.

### Phase 4 — Unified filter language (3 weeks) → 0.4

- A single language for packets, connections and history, with a syntax close to that of packet analyzers so there is no other to learn: `proc.name == "node.exe" and tcp.port in {3000, 5173}`, `ip.dst in 10.0.0.0/8`, `dns.name matches "\.ru$"`.
- Fields of our own: `proc.*`, `flow.*`, `geo.*`, `rep.*`.
- Compilation to a typed evaluator; errors with position and suggestion; field autocompletion.
- Saved filters, also to color.

**Exit criterion:** filter a million packets in less than 500 ms; every syntax error points at the exact column; the same filter works in the packet and connection views.

**Where it is:** 0.2.32 brings the search by fields, the same in every table: `pid:`, `port:`, `ip:`, `program:`, `site:`, `country:` and `owner:`, with ranges, what to leave out and what it does not understand. 237,000 packets are searched in 29 ms. It is much simpler than this language and covers almost all of it, so the language is dropped unless someone misses it.

### Phase 5 — Background service, history and alerts (5 weeks) → 0.5

Here the engine separates from the interface, because history and alerts require watching with the window closed.

- Windows service: **done in 0.2.12** ([design](service-design.md)). The same program, not a crate of its own; named pipe transport; without administrator one can only look, and not at the history, which reveals the destinations of all the machine's users.
- Starting access list: SYSTEM, administrators and the user with the `0x12019b` mask. The generic write permission would let any program impersonate the service (S5). Length limit per message.
- The interface stops running elevated: **done in 0.2.12** for looking; changing things still needs administrator, because the service cannot tell one program of the user from another.
- History: **done in 0.2.11**, without waiting for the service: per-hour aggregates of application × destination × port, metadata only, a file per day for a year, only for administrators; it can be turned off and deleted. A year of 3,000 rows a day is 79 MB and is read in 0.6 s, so SQLite is not needed.
- **History** view: **done in 0.2.11**, except comparing two stretches. With the service on, also what happens with the window closed.
- Alert engine: **done in 0.2.26** ([design](alerts-design.md)): new listening port, an app's first outbound connection, saying whether it is signed, spike over its average and change of proxy, with a card of its own and each program or kind muted. DNS and hosts file: **done in 0.2.34**. Pending: notifications of Windows.

**Exit criterion:** a week running without memory leaks or uncontrolled database growth; each type of alert fires in its test case and not in the control case; an unprivileged user cannot read the history.

### Phase 6 — GeoIP, ASN and reputation (2 weeks) → 0.6

- Country and organization (ASN) per connection, with a local database.
- Local reputation lists, with their source and date visible; periodic update.
- New columns, filters (`geo.country`, `rep.listed`) and alerts: destination in a list, first contact with a country.
- Map or breakdown of destinations by country and organization.
- Attributions and third-party notices.

**Where it is:** 0.2.15 brings the country and the owner of each connection and conversation, with the lists of DB-IP, which are downloaded when asked ([design](destinations-design.md)). Reading them takes 0.34 s and 21 MB, and each address 0.2 µs. 0.2.36 brings the reputation, with one list (DROP, by Spamhaus) that is updated every day once it is turned on, its mark, its alert and `list:yes`, and the history by country. The map, more lists and telling about the first contact with a country are left out until someone misses them.

**Exit criterion:** enrichment does not lower the measured performance of the flow table by more than 5%; databases update without restarting; no enrichment lookup leaves the machine (verified by capturing Ackwatch's own traffic).

### Phase 7 — Active diagnostics (3 weeks) → 0.7

- Continuous ping and traceroute with loss and latency per hop.
- DNS tests: resolve against the system's server and against public ones, compare times and answers.
- Wi-Fi: signal, channel, link speed, neighboring networks on the same channel.
- Remote port check and inspection of a host's certificate chain (gives away TLS inspection in between).
- **"Where does it fail?" assistant**: goes through adapter → IP → gateway → DNS → Internet → captive portal → proxy, and points at the first broken link with an explanation.

**Exit criterion:** the assistant correctly locates the fault in six provoked scenarios (cable/Wi-Fi down, no DHCP, unreachable gateway, broken DNS, captive portal, proxy down).

**Where it is:** 0.2.33 brings the assistant, the route with its losses, and the Wi-Fi. The six faults are told apart in made-up networks, by the tests; provoking them in a real one is in the [checklist](release-checklist.md#network). 0.4.2 compares the name servers and looks at the port and the certificate of a machine: the window does both by itself, with the permissions of whoever uses it, and not the service.

### Phase 8 — Block and cut per application (2 weeks) → 0.8

**Brought forward on 2026-12-23, at the user's request:** a per-application firewall in the style of simplewall, with our own Windows filters (WFP) and not with Windows Firewall. Design in [firewall-design.md](firewall-design.md). It blocks an application and, since 0.2.10, a destination or a port, with its panel. What has to do with uninstalling came in 0.4.4: the button in Settings removes the filters.

- The service identifies the user, not the program talking to it (S5): commands that change the system need another authorization, for example UAC.
- Close a specific connection (IPv4): **done in 0.2.32**. End a process, with confirmation: **done in 0.2.38**. The window does it, with the permissions of whoever is looking, and never the service.
- When uninstalling, the rules are offered for deletion: **done in 0.4.4**.

**Exit criterion:** every action is visible and reversible from the panel; after uninstalling no orphan rule remains; no destructive action runs without confirmation.

### Phase 9 — Product (4 weeks) → 0.9 beta

- Installer, with its entry among the installed applications of Windows: done in 0.4.8, inside the program itself, so that there is only one file to build, sign and update. Removing it is done since 0.4.4. GitHub installs it and removes it for real on each change, and checks that nothing is left. Updates are done since 0.3.6: they ask first, and only take what our own key has signed ([how](development.md#the-key)).
- Code signing by the decided route; submission to Microsoft for analysis if any antivirus flags it.
- Security review of the service and the named pipe: done in 0.4.3 ([what it found](service-design.md#security-review)). Long fuzzing campaign: done. The first run, on 2026-12-29, found a fault in the saved files, fixed in 0.4.3; the second one, over 0.4.3, ended clean on 2026-12-30 in its three parts, two hours each. Performance and memory profiling.
- Accessibility by keyboard and screen reader; review of both translations.
- Privacy statement and third-party notices. The [user guide](user-guide.md) and the [license](../LICENSE) are done.
- Download website and winget. GitHub Releases is done since 0.3.0.

**Exit criterion:** clean install, update and uninstall on freshly installed Windows 10 and 11; signed binaries; zero open critical findings in the security review.

### Phase 10 — Public beta → 1.0 (3 weeks)

- Beta with 20–30 users from the target audience. It can be downloaded since 0.3.0, and errors are told in [Issues](https://github.com/jccarmenate/ackwatch/issues).
- Fixing what they find, by priority; no new features.
- Version 1.0.

**Exit criterion:** two weeks of beta without new critical errors, and at least half of the testers say they would keep using it.

### If the schedule tightens: order of cuts

From first to last to be sacrificed, moving the feature to a 1.x:

1. What is left of Phase 8 (block and cut).
2. Phase 7 except the "where does it fail?" assistant.
3. Native capture backend.

Never cut: process attribution, dissector fuzzing, the split into a service, code signing.

## Quality

| What | How |
| --- | --- |
| Dissectors | Tests with packets written byte by byte, never real captures; a test that mutates packets; cargo-fuzz, by hand, on GitHub |
| Engine | Integration tests with capture files and made-up events: deterministic, without administrator, in CI |
| Search by fields | Tests of each field, in both languages, and of what it does not understand |
| Interface | Tests of each view with a made-up engine, without opening a window |
| Performance | Thresholds in CI for the engine: events, searches, a full memory of packets, a year of history and QUIC; going over one breaks the build |
| Live | Manual checklist per version on Windows 10 and 11, with and without Npcap |
| Supply chain | `cargo-deny` on every change: known vulnerabilities, licenses and sources |

## Risks

| Risk | Likelihood | Impact | Response |
| --- | --- | --- | --- |
| Packet↔process attribution does not reach the target accuracy | Low | High | S2 attributed 100%, measured once with a VPN and once without it. The Windows table was wrong in 3 of 64 UDP flows, so for UDP what ETW saw goes first |
| pktmon fails on Windows 10 | Medium | Medium | Built and compared on Windows 11. If it does not start, it says why, and Npcap still works |
| The interface is slow on modest machines | Low | Medium | On the development one it uses 0.10% of the processor ([measurements](phase-1-measurements.md)); it still has to be tried on a modest one |
| Packets grows without end | High | High | A dissector or a view only goes in when a diagnosis needs it |
| A faulty dissector compromises a privileged process | Low | Very high | No `unsafe`, fuzzing, controlled degradation, service with a minimal surface |
| Antivirus or SmartScreen block the app (capture tools raise suspicion) | High | High | The first betas are not signed: the guide says what Windows will ask and how to check the download. Then, signing; submission for analysis; gradual reputation |
| No signing route available for your situation | Medium | High | Still to be decided, with the alternatives already identified. Meanwhile, the updates carry a signature of our own |
| The key that signs the updates is lost, or somebody else gets it | Low | High | A copy with a password, away from the computer; it is not in GitHub; [what to do](development.md#the-key) in each case |
| ETW loses events under heavy load | Medium | Medium | Size the buffers; count lost events and show them, never hide them |
| One person's schedule stretches | High | Medium | Each phase delivers something usable; order of cuts already decided |
| Misuse to spy on third parties | Low | Medium | Local machine only, visible capture indicator, no hidden mode, restricted access to history |

## Next steps

Finish [Phase 1](plans/phase-1-plan.md): a week using Ackwatch instead of TCPView. Turn on the firewall and the service, and go through their part of the [release checklist](release-checklist.md#firewall). Test Phase 2 with a [real proxy](release-checklist.md#network). Try updating from the program as administrator, with the firewall and with the service, once there is a version after 0.3.6. Then, what is left of [Phase 3](#phase-3--packet-capture-and-dissection-6-weeks--03).

## Sources

- Npcap license: <https://raw.githubusercontent.com/nmap/npcap/master/LICENSE> · <https://npcap.com/oem/redist>
- Azure Artifact Signing, availability: <https://learn.microsoft.com/azure/artifact-signing/quickstart>
- ETW TcpIp events: <https://learn.microsoft.com/en-ie/Windows/Win32/etw/tcpip>
- `ferrisetw` crate: <https://docs.rs/ferrisetw>
- DB-IP Lite: <https://db-ip.com/db/lite.php>
