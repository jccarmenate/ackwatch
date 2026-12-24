# S3 — Does real-time pktmon work for capturing without Npcap?

2026-12-22 · Intel Core Ultra 9 185H · 16 GB · Windows 11 Home 10.0.22631 · Intel AX211 Wi-Fi and ExpressVPN adapter (TUN) · pktmon 10.0.22621.4036

## Verdict: PASS

Measured on a single machine with Windows 11. Windows 10, also a target, is missing.

## Numbers

Npcap (`dumpcap`) and pktmon captured the same traffic at the same time.

| Traffic | Npcap | pktmon | Loss |
| --- | --- | --- | --- |
| Numbered UDP over Wi-Fi, 13 s at 50.1 Mbit/s | 58,036 packets | 58,036 packets | 0% (threshold < 1%) |
| All the VPN's traffic, common window | 26,772 packets | the same 26,772 | 0% |
| TCP download over the VPN | 11,273 packets, 10,187,113 bytes | 11,273 packets, 10,187,113 bytes | 0% |
| VPN tunnel over Wi-Fi, 26 s | 29,822 packets, 23,508,969 bytes | 29,822 packets, 23,508,969 bytes | 0% |

The 58,036 UDP packets are all those sent, and their content is identical in both captures.

| Check | Threshold | Measured |
| --- | --- | --- |
| Truncated packets | 0 | 0 of 135,178 |
| Lost events | — | 0 |
| Wireshark opens the files | without errors | yes (1) |
| Direction and interface per packet | yes | yes |

(1) It flags one packet as malformed, but it is complete: it uses port 3724 and Wireshark
interprets it as World of Warcraft.

## How it was measured

```powershell
.\s3-pktmon\medir.ps1 -Router <router ip>
```

The program opens its own ETW session with the PktMon provider (keywords `0x12`) and
runs `pktmon start --capture --comp nics --pkt-size 0 --flags 0x12`. The plan's first
combination was enough.

Departures from the plan:

- **The 50 Mbit/s are not from a download.** The Internet did not go over about 11 Mbit/s with
  the VPN. Numbered UDP packets were sent to the router: 50 Mbit/s **outbound**. Inbound, only
  the download's speed has been checked, about 9 Mbit/s.
- The program saves one file per adapter and direction, joined with `mergecap`, instead of a
  single `s3.pcap`.

**Not measured:**

- **Windows 10 22H2** and Ethernet adapters (packet type 1).
- **CPU.** The counter gave 0.00 s in 32 s, with 120 MB written. It is not credible; it must be
  measured another way.
- **Loopback** (127.0.0.1): `--comp nics` only includes network adapters.
- Speeds above 50 Mbit/s.

## Findings that affect the design

- **Meaning of the fields:** `DirTag` 3 is inbound and 4 is outbound. `PacketType` 3 is IP
  without a link header (VPN) and 2 is an 802.11 frame (Wi-Fi).
- **With `--comp nics` there are no duplicates:** each packet appears once per adapter, always
  with `EdgeId` 1. The removal of repeats the plan foresaw is not needed.
- **Wi-Fi arrives as 802.11**, not as Ethernet, which is what Npcap gives. `controller-dissect`
  has to understand 802.11 + LLC to use this backend.
- **It always requires administrator.** Npcap, on this machine, does not.
- **There is only one pktmon capture in the whole system.** A second `pktmon start` does not
  interrupt the first, but answers "already started" with **exit code 0**. The state must be
  checked beforehand, and someone else's capture must not be stopped.
- **`pktmon start` announces 704 MB of memory.** How much it really takes, or whether it can be
  lowered, has not been checked. It must be settled before taking it to the product.
- The `.etl` file pktmon requires stayed at 13 KB. Why has not been found out.
- `PktMonApi.dll` offers no real-time capture in this version of Windows: reading the ETW
  events is the only way here.
- `pktmon stop` leaves the PktMon driver loaded. Before the test it was stopped.

## Decision

The native backend joins Phase 3 as an alternative when there is no Npcap. Npcap is still the
preferred option if installed: it does not require elevation and delivers Ethernet on Wi-Fi too.
Conditions for accepting it: test Windows 10 22H2 and bound the memory.
