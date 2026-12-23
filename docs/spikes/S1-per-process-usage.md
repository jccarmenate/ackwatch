# S1 — Does ETW give reliable bytes per process from Rust?

2026-12-22 · Intel Core Ultra 9 185H · 16 GB · Windows 11 Home 10.0.22631 · Intel AX211 Wi-Fi, with ExpressVPN on (Lightway protocol) · program at `ab9a96c`

## Verdict: PASS

## Numbers

| Metric | Threshold | Measured |
| --- | --- | --- |
| Error, complete download of 10,485,760 bytes | < 5% | 0.21% |
| Error, download cut at 10,332,608 bytes | < 5% | 0.26% |
| Error, download cut at 7,124,464 bytes | < 5% | 0.29% |
| Remote port of all three | 443 | 443 |
| Lost events / lost buffers | — | 0 / 0 of 48,580 events |
| Events that could not be interpreted | — | 0 |
| Latency to the callback, p50 / p99 | — | 181 ms / 981 ms |
| Program CPU | — | 0.05 s in 110 s |

The error is always on the high side: ETW counts TCP's bytes, which include TLS and
HTTP headers; `curl` counts only the file's content.

## How it was measured

A 110 s session with `spikes/s1-etw-usage/medir.ps1` as administrator and, meanwhile:

```powershell
curl.exe -s -o NUL --max-time 9 -w '%{size_download}' https://proof.ovh.net/files/10Mb.dat
curl.exe -s -o NUL --max-time 9 -w '%{size_download}' https://nodejs.org/dist/v24.0.0/node-v24.0.0-x64.msi
curl.exe -s -o NUL --max-time 30 -w '%{size_download}' https://proof.ovh.net/files/10Mb.dat
```

Departures from the plan:

- The three downloads were launched by hand. The script's own failed because their address
  answered 403; the script has been fixed, but it has not been run elevated again.
- Between 7 and 10 MB instead of 100 MB: the connection ran at about 1 MB/s.
- Git's `curl` was used: the machine's firewall does not let the Windows one out.

**Not measured:** the comparison with Resource Monitor. Sending and UDP/QUIC appear in
the data with plausible values, but unchecked. S2 checks them against Npcap.
High speed has not been tested either, so "0 lost" holds for ~1 MB/s.

## Findings that affect the design

- **The VPN doubles the traffic.** The tunnel's process (`lightway.exe`) received 31.3 MB
  while the other programs added up to 28.9 MB: it is the same traffic, inside and outside
  the tunnel. Adding up by process would give double. Tunnels must be recognized and left
  out of the total.
- **Short-lived processes end up without a name.** 2 of 30 had already ended when their
  first event arrived. Asking Windows by PID is not enough: process starts must be
  recorded (`Microsoft-Windows-Kernel-Process` provider).
- **Local traffic counts too.** Connections to 127.0.0.1 generate events, and at both
  ends. They must be kept apart from network usage.
- **The ends change with the protocol.** In TCP `saddr` is always the local one, also when
  receiving. In received UDP (43 and 59) `saddr` is the remote one and they must be swapped.
  The S1 program does not: its totals per process are right, but it splits each UDP flow
  into two `CONN` lines.
- **Ports arrive in network order** and `ferrisetw` does not convert them.
- **Up to 1 s of delay** (p99), from the flushing of ETW buffers. The attribution of each
  packet has to accept that the owner arrives late.
- `ferrisetw` does not give the lost events; they are obtained with `ControlTraceW`.

## Decision

Source of per-process usage: the manifest provider `Microsoft-Windows-Kernel-Network`.
The NT Kernel Logger is not needed.
