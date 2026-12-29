# Phase 0 — spike summary

2026-12-22 · a single machine: Intel Core Ultra 9 185H, 16 GB, Windows 11 Home 22631, ExpressVPN on

All five pass. The code is in the git tag `spikes-fase-0`, folder `spikes/`.

| Spike | Verdict | Main number | Decision taken |
| --- | --- | --- | --- |
| [S1 · Per-process usage](S1-per-process-usage.md) | PASS | Error of 0.21–0.29% (threshold 5%) | Source: manifest provider `Microsoft-Windows-Kernel-Network`. The NT Kernel Logger is not needed |
| [S2 · Packet ↔ process](S2-packet-process.md) | PASS | 100% of 25,181 packets attributed, 0 contradictions. Without VPN, 100% of 36,860 with 3 contradictions in UDP | Connection table and ETW together; the first to answer wins, except in UDP, where ETW rules. The interface tolerates up to 1 s of delay |
| [S3 · Capture without Npcap](S3-native-capture.md) | PASS | 0 losses in 58,036 packets at 50 Mbit/s | The native backend (pktmon) joins Phase 3 as an alternative. Npcap, if present, takes precedence |
| [S4 · Interface under volume](S4-ui-volume.md) | PASS with `--disable-gpu` | 210 MB and 99.5% of frames ≤ 20 ms; by default, 384 MB | JSON by pages, with the rows in Rust. No row cap. WebView2 draws without the graphics card |
| [S5 · Privileges](S5-privileges.md) | PASS | 12 µs round trip (p50) with a SYSTEM service | Development without an elevated manifest, from an administrator terminal if needed. Pipe: `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;<user SID>)` |

## Still unverified

As of 2026-12-29, with 0.3.6.

| Pending | Spike | When |
| --- | --- | --- |
| Smoothness on a modest machine. The interface is no longer the one of S4: since 2026-12-22 it is in Rust ([measurements](../phase-1-measurements.md#performance-of-the-rust-interface)) | S4 | Phase 1 |
| pktmon's CPU use. Its memory, measured in 0.2.37: 704 MB to a file and 2 MB to memory, which is what is used | S3 | Phase 3 |
| Windows 10 22H2 | S3 and all | Phase 1 for the Monitor, Phase 3 for pktmon |
| Starting on a machine without Npcap. The tests do pass on those of GitHub, which do not have it | S2 | Phase 3 |
| Fast inbound from the network, and Ethernet. Within the machine, nothing is lost at 400 Mbit/s (0.2.41), and QUIC says its site (0.2.42) | S2, S3 | Phase 3 |
| Several signed-in users | S5 | Phase 5 |
