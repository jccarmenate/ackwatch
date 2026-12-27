# Phase 1 · Measurements

On the development machine (Core Ultra 9 185H, Windows 11, ExpressVPN on), on 2026-12-22.

## Compared with reality

`controller-cli monitor --seconds 40 --json`, with administrator, while Git's `curl` downloaded `10Mb.dat` from `proof.ovh.net`. Two runs.

| What | Net Controller | Reference | Difference |
| --- | --- | --- | --- |
| Bytes received by `curl.exe` | 10,507,414 | 10,485,760 according to `curl` | +0.21% (HTTP and TLS headers); the same in both runs |
| Established TCP connections, 8 comparisons per run | 54-57 | 54-57 according to `netstat -ano` | None extra or missing |
| Network total in the second with the most traffic | 3,102,729 B/s | 3,103 KB/s of `lightway.exe`, the tunnel | Adding up processes would give 6,049,785 B/s, almost double |
| Lost events | 0 | — | — |

The total of the 37 s was 1.60 and 1.67 times the download because a Discord call was in progress (120-360 KB/s): the remainder per second adds up.

`netstat` was used instead of `Get-NetTCPConnection` because it is faster, which brings the two snapshots closer together.

## With a VPN, counted once

On 2026-12-27, with 0.2.20 and ExpressVPN: `controller-cli monitor --seconds 30 --json`, with administrator, during the same download.

| What | Received |
| --- | --- |
| The VPN's own connection | 16,314,888 |
| All the programs together | 15,294,677 |
| Of those, the `curl.exe` of the download | 10,507,414 |
| Lost events | 0 |

The 6% between the first two is what the tunnel adds: headers and encryption. Before 0.2.20 the programs would have added up to the sum of both.

## Cost of each source

| Source | Cost | How often |
| --- | --- | --- |
| Connection tables, 642 rows | 0.68 ms | 500 ms |
| Process list with identity, 265 processes, reading them all | 19.5 ms | Only the first time: afterwards the new ones are read |
| Services | 0.7 ms | 5 s |
| RTT of 20 connections | 0.3 ms | 2 s |
| Signature | 5 ms embedded, 23 ms by catalog | Once per program, on its own thread |
| Engine: 1,000,000 events | 88 ms | — |
| Engine: sorted query over 10,000 connections and 300 processes | 5.6 ms | — |

## What is visible with and without administrator

| | Without administrator | With administrator |
| --- | --- | --- |
| Processes without path, user or command line | 123 of 265 | 5 of 262 |
| RTT | No | 19 of 20 Internet connections |
| Bytes and speeds | No | Yes |

## Performance of the web interface

With administrator. Measurement interrupted at minute 20 because the window was closed; it is not repeated, because this interface is being replaced by one in Rust.

| What | Result | Limit |
| --- | --- | --- |
| Private memory, idle / minute 5 / 10 / 15 | 165 / 213.5 / 217.7 / 219.5 MB | 250 MB |
| Of that, the Rust program | 13 / 16 / 18 / 19 MB | — |
| Processor, by cycles | 0.39% | 2% |
| Lost events while downloading 200 MB | 0 | 0 |
| Frames in 20 ms or less, with the detail open | 100% of 3,592 | 95% |
| Growth between minutes 5 and 30 | no data; 6 MB up to minute 15 | 10 MB |

The processor time Windows gives falls short on this machine (24% for a core that is 98% busy), so only the figures by cycles are valid.

## Performance of the Rust interface

With administrator, on 2026-12-22, with a VPN. Measured with `tools/measure.ps1`; the processor is over the machine's total. There was a game on screen that may have been covering the window; an earlier measurement, without administrator, gave 1.34%.

| What | Result | Limit |
| --- | --- | --- |
| Processor, window and overlay, idle / downloading | 0.10% / 0.10% | 2% |
| Processor and private memory, overlay only | 0.05% and 72.6 MB | 0.5% and 100 MB |
| Private memory, window and overlay, idle / downloading | 67.6 / 68.4 MB | 250 MB |
| Private memory at minutes 5 / 10 / 15 | 72.9 / 73.4 / 73.6 MB | grow less than 10 MB up to minute 30 |
| Frames in 20 ms or less while scrolling the table (without administrator) | 100% of 4,557; 95% within 4.9 ms | 95% |
| Application using the most, during a download | `curl.exe` in the 13 seconds it was downloading | — |
| Lost events in a 60 s download | 0 | 0 |
| Quitting from the icon, with administrator | 0.1-0.3 s, and no `net-controller-monitor` session remains | — |
| A copy with administrator replaces the one without it | Yes | — |
| A second copy without administrator, facing one with it | Leaves in 153 ms | — |

The memory measurement was cut off at minute 15; there is no data up to minute 30. The first exit from the icon failed because the test script used a menu number that had already changed; with the right one, three out of three.
