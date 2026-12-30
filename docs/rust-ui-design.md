# Rust interface and overlay · design

Status: approved by the user (2026-12-22) and built. What has changed since:

- The overlay can be edited and dragged since 0.2.16 ([design](ui-improvements-design.md#the-overlay-edited-by-whoever-uses-it)).
- There are more tabs than then, and the main window has been redone twice ([design](ui-improvements-design.md)).
- Closing the window with the overlay hidden does not end the program if the firewall or the quotas need it, nor if it opens with the computer.
- Starting with Windows was out of scope. It came in 0.4.8, with an installer inside the program itself.
- The engine can go in a service since 0.2.12 ([design](service-design.md)).

## What and why

Requested by the user: that the whole application be Rust, with nothing web, and that it have an overlay
with the connection speed and the application using the most at that moment.

Our reading: the point is to see who is taking up the network without having Ackwatch open. That is why the
overlay has to use little: today the web part takes about 200 MB and the Rust part, 18 MB.

## What will be seen

### Overlay

```
┌─────────────────────────────────────┐
│ ↓ 12.4 MB/s  ↑ 310 KB/s  chrome.exe │
└─────────────────────────────────────┘
```

- Semi-transparent, above the others, not in the taskbar. Clicks go through it.
- It updates every second. It shows what is being used now, not the line's maximum speed.
- The application using the most is the one with the highest download plus upload, with the 2-second average
  the table already uses. With no traffic, its place is empty.
- Without administrator: only the total speed, read from the adapter's counters. The main window says how to
  see each program.
- With a VPN, only the traffic inside the tunnel competes, so as not to always point at the VPN itself. Limit:
  it does not point at an application that goes outside the tunnel. If the tunnel gives no events, all compete.
- It is not visible over games in exclusive full screen.

### Icon by the clock

Menu: open Ackwatch, show or hide the overlay, corner (four) and quit. The corner and whether it was visible
are remembered. With the overlay visible, closing Ackwatch leaves only the overlay and the icon; with the
overlay hidden, closing Ackwatch ends the program, as it does now.

### Main window

The same as today: process tree, connections, ports, filter, sorting, detail with a five-minute chart,
copy, export to CSV, restart as administrator, Spanish and English, light and dark, full use by keyboard
and screen reader.

## Alternatives

| Approach | For | Against |
| --- | --- | --- |
| Tauri, with the overlay in Rust | Nothing to redo | There is still web. **Ruled out by the user** |
| **egui** (our choice) | Pure Rust, MIT/Apache license, tables, several windows and accessibility | Its own look, not Windows'. When clicks pass through, the window may not show ([egui 2537](https://github.com/emilk/egui/issues/2537)); avoided by turning it on after creating it |
| Slint | More polished look | Its own language for screens; free only if Slint is advertised |
| Direct Win32 | The lightest | Tables, chart and accessibility would have to be built by hand |

## How

- The engine, `controller-win`, the protocol and the CLI stay. The interface talks to the engine with the same
  messages, so they can be split into a service later on.
- `app/` becomes a Rust program. Tauri, React, TypeScript, npm and their steps on GitHub are deleted.
- New in the engine: the application using the most. New in `controller-win`: adapter counters.
- A single `.exe`. The installer comes back when preparing distribution (Phase 9).

## First, a throwaway test

Before redoing anything, a prototype with a live table of 100,000 rows and the overlay. It goes ahead if, on
this machine:

| What | Limit |
| --- | --- |
| The overlay shows, is semi-transparent, stays on top and lets clicks through | yes |
| Overlay only: memory and processor | less than 100 MB and 0.5% |
| Main window open: memory and processor | less than 250 MB and 2% |
| Scrolling the table: frames in 20 ms or less | 95% |

If egui falls short, Slint is tried before writing more code.

**Result (2026-12-22): it passes.** With made-up data and without the engine, which adds about 19 MB:

| What | Measured |
| --- | --- |
| Overlay visible, on top and with clicks going through | yes; the workaround for egui 2537 works |
| Overlay only | 58 MB and 0.02% |
| After opening and closing the main window | 60 MB and 0.02% |
| Main window open | 62 MB and 0.45% |
| Scrolling 100,000 rows | 100% of 3,078 frames in 20 ms or less; the worst, 16.4 ms |

Learned: egui's fonts do not include the arrows, the Windows ones have to be used; with a 67% background it
reads badly and at 85% well; and while the table scrolls without pause, the overlay does not update (2.5 s
behind when scrolling in bursts).

## Done when

- Nothing web remains in the repository and each point of "Main window" works.
- Each rule of the overlay has its test or its line in the release checklist.
- The limits above are met with the real program.
- The week of use instead of TCPView, which closes Phase 1, is done with this interface.

## Out of scope

Starting with Windows, speed test, choosing colors or size, dragging the overlay and several applications
in it.
