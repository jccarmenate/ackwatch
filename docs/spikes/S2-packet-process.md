# S2 — Can each Npcap packet be joined with its process?

2026-12-22 · Intel Core Ultra 9 185H · 16 GB · Windows 11 Home 10.0.22631 · ExpressVPN adapter (TUN) over Intel AX211 Wi-Fi · Npcap 1.88

## Verdict: PASS

Measured only once and with the VPN on. See "Not measured".

## Numbers

45 seconds, 25,181 packets, 128 flows. The three columns are from the same traffic.

| Metric | Threshold (both) | Both | ETW only | Table only |
| --- | --- | --- | --- | --- |
| Attributed packets | ≥ 95% | 100.00% | 99.98% | 99.77% |
| Attributed TCP bytes | ≥ 99% | 100.00% | 100.00% | 99.98% |
| Attributed UDP packets | — | 100.00% | 100.00% | 99.94% |
| From first packet to PID, p50 | — | 64 ms | 493 ms | 63 ms |
| From first packet to PID, p95 | — | 497 ms | 959 ms | 125 ms |
| From first packet to PID, maximum | — | 734 ms | 15,850 ms | 126 ms |

| Other checks | Threshold | Measured |
| --- | --- | --- |
| PIDs differing between ETW and table | 0 | 0 of 110 flows (88 TCP, 22 UDP) |
| Packets lost by the capture | — | 0 |
| TCP bytes received: Npcap / ETW | — | 15,543,357 / 15,389,939 (−1.0%) |
| TCP bytes sent: Npcap / ETW | — | 211,049 / 210,802 (−0.1%) |
| UDP bytes received: Npcap / ETW | — | 598,375 / 604,893 (+1.1%) |
| UDP bytes sent: Npcap / ETW | — | 209,935 / 211,772 (+0.9%) |

The volumes close what S1 left pending: sending and UDP also match, within 1.1%. The
cause of that difference has not been investigated.

## Without VPN

Repeated on 2026-12-22 in Phase 1. Of three 45 s rounds only the first is valid: the VPN was
off at the start, but it reconnected before the round ended. The other two measured the tunnel again.

| Metric | Threshold | Direct Wi-Fi | Tunnel (rounds 2 and 3) |
| --- | --- | --- | --- |
| Packets / flows | — | 36,860 / 311 | 39,960 / 151 and 35,408 / 137 |
| Attributed packets, both sources | ≥ 95% | 100.00% (1 missing) | 100.00% |
| Attributed TCP bytes, both sources | ≥ 99% | 100.00% | 100.00% |
| Attributed UDP packets: ETW / table | — | 100.00% / 98.77% | 100.00% / 99.98% |
| Differing PIDs, TCP | 0 | 0 of 132 | 0 of 106 and 0 of 104 |
| Differing PIDs, UDP | 0 | **3 of 64** | 0 of 26 and 0 of 20 |
| UDP to port 443 (QUIC) | — | 1,577 of 1,577 | 33 of 33 in each |

**The three discrepancies are DNS queries**, and in all three ETW gives the same PID. Most likely
the table is wrong: the prototype keeps looking for the owner of a UDP port until it finds one,
and if the socket has already closed it ends up assigning it to the next program that uses that port.
It fits with its worst delay being 10 s. It could not be confirmed: that process had already ended.

The monitor is not affected: it takes the owner of a UDP flow only from ETW. In Phase 3, the table
should only count for UDP if it answers right away.

It is accepted with that one round (the user's decision): it covers the missing case. It does not say
how much the result varies from one time to the next.

## How it was measured

The program as administrator and, at the same time, the test traffic without elevation:

```powershell
.\target\release\s2-attribution.exe --seconds 45 --out target\s2-medicion.txt
.\s2-attribution\escenario.ps1
```

Departures from the plan:

- **One measurement instead of three.** The program evaluates the three sources over the same
  packets: it compares better than three runs with different traffic, but it does not say how
  much the result varies from one time to the next.
- Chrome without a window and with a temporary profile, so as not to open tabs in the user's.
- Multicast and broadcast traffic is counted separately. There was none.

**Not measured:**

- **Without VPN, more than once.** There is a single valid round; see "Without VPN".
- **QUIC in depth.** There were 60 UDP packets to port 443, all attributed, but the page
  forced to QUIC failed (`ERR_QUIC_PROTOCOL_ERROR`). The rest of the UDP used other ports.
- **ICMP.** `ping` failed on this machine ("General failure"). Neither source covers it, so
  it will show up without an owner.
- **High speed.** It was about 560 packets per second.

## Findings that affect the design

- **The two sources complement each other.** The table answers sooner and ETW picks up the
  short flows that are no longer in it. Together they left nothing without an owner.
- **The table alone already gives 99.8%** and here it worked without administrator, as did
  the capture. It makes a non-elevated mode possible. It depends on Npcap not having been
  installed with administrator-only access.
- **ETW counts sends that never leave.** In S1 there were DNS queries originating on the
  Wi-Fi, but when repeating queries and capturing on that adapter none appeared. The VPN
  probably blocks them; this has not been confirmed. If Npcap is present, it is worth
  telling "attempted" from "sent".
- **Npcap leaves `wpcap.dll` out of the search path.** Plain linking prevents starting.
  It is solved with `/DELAYLOAD:wpcap.dll` and `LoadLibraryExW`. This should also allow
  starting without Npcap, but it still has to be tried on a machine that does not have it.
- **The link type changes with the adapter:** Ethernet (1) on Wi-Fi, IP without a header
  (12) on the VPN, 0 on loopback.
- In received UDP events the ends must be swapped (see S1).

## Decision

The engine uses both sources: the table when a new flow appears, at most every 100 ms,
and ETW continuously. The first to answer wins. The interface must accept that the program's
name appears up to a second after the packet.
