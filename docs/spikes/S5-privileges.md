# S5 — privileges, service and named pipe

2026-12-22 · Intel Core Ultra 9 185H · 16 GB · Windows 11 Home 10.0.22631 · WebView2 158

## Verdict: PASS

The elevated app works with WebView2, and a non-elevated client talks to a service running
as SYSTEM.

## Starting the elevated app

The elevated version embeds a manifest with `requireAdministrator` (feature `elevated`).

| Start | Result |
| --- | --- |
| Double click (1) | UAC appears. WebView2 loads, talks to Rust and `is_elevated` is `true` |
| `cargo run` from a normal terminal | Fails: `The requested operation requires elevation. (os error 740)` |
| `tauri dev` from a normal terminal | Compiles and fails on launch, with the same error 740 |
| `cargo run` from an elevated terminal | Works, without another UAC |
| `tauri dev` from an elevated terminal | Works. The interface reloads when its code is touched |

(1) Launched with `Start-Process`, which goes through ShellExecute just like Explorer.

## Access to the service

`VigiaSpike` service as SYSTEM. 1,000 round-trip messages and 100 MB for each case.

| Access list | Normal client | Elevated client | Can a normal program impersonate the service? |
| --- | --- | --- | --- |
| Only SYSTEM and Administrators | DENIED | ALLOWED | No |
| + user with `GRGW` (generic) | ALLOWED | ALLOWED | **Yes** |
| + user with `0x12019b` (minimum) | ALLOWED | ALLOWED | No |

| Performance, normal client | `GRGW` | Minimum |
| --- | --- | --- |
| Round trip, p50 / p99 | 13 / 60 µs | 12 / 76 µs |
| Transfer | 6,461 MB/s | 5,887 MB/s |

The channel will not be a bottleneck. The transfer is of uninterpreted bytes.

## How it was measured

```powershell
.\s5-service\medir.ps1
```

It asks for UAC twice: for the app and for `admin.ps1`, which installs the service, measures and
uninstalls it. At the end `sc.exe query VigiaSpike` gives error 1060: it does not stay installed.

Added to the plan: the third access list and the impersonation test.

**Not measured:**

- **Dragging a file from Explorer to the elevated window.** It has to be done by hand. Windows is
  expected to block it, because Explorer is not elevated.
- Reloading when Rust code changes with elevated `tauri dev`.
- Several users signed in at once.

## Findings that affect the design

- **The generic write permission allows impersonating the service.** `GENERIC_WRITE` includes the
  right to create pipe instances. With it, any of the user's programs can receive connections from
  the interface. The `0x12019b` mask removes it without losing anything.
- **The client needs nothing special.** With the minimum list, one that asks for generic write on
  opening also connects (tested with the .NET client).
- **The first instance must demand to be the first** (`first_pipe_instance`). If another program
  has already created the pipe, the service fails to start instead of sharing it. Verified.
- **The access list identifies the user, not the program.** Any of their programs will be able to
  send commands to the service. Commands that change the system (blocking an app, closing
  connections) need another check.
- The service must limit the length of each message. The prototype does not.

## Decision

- **Development:** without an elevated manifest. What requires administrator is tested with
  `tauri dev` from an elevated terminal. That way normal interface work asks for no permissions.
- **Versions before the service:** built with `elevated`; they ask for UAC on opening. An "Open"
  button will be offered besides dragging.
- **Production:** non-elevated interface and service as SYSTEM.
- **Starting access list:** `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;<user SID>)`.
