# S4 — Can Tauri handle a live table of a million rows?

2026-12-22 · Intel Core Ultra 9 185H · 16 GB · Windows 11 Home 10.0.22631 · 2560×1600 screen at 240 Hz, 150% scale

## Verdict: PASS, with WebView2 drawing without the graphics card

With Tauri's default configuration it **does not meet** the memory limit.

## Numbers

A million rows at 20,000 per second. Private memory of the application and all its processes.

| Metric | Threshold | Window, by default | **Window, `--disable-gpu`** | Push, `--disable-gpu` |
| --- | --- | --- | --- | --- |
| Maximum memory | < 300 MB | 384 MB ✗ | **210 MB** ✓ | 1,365 MB |
| Frames ≤ 20 ms, sweep | ≥ 95% | 100% | **99.5%** ✓ | 99.76% |
| Frames ≤ 20 ms, following the tail | — | 100% | 100% | 100% |
| Frames ≤ 20 ms, reading speed | — | 99.89% | 100% | 100% |
| Typical frame (p50) in the sweep | — | 4.2 ms | 9.7 ms | 8.1 ms |
| Processor over the 77 s | — | 3.3 s | 4.8 s | 11.5 s |
| `get_rows` of 200 rows, p50 / p95 | — | 4.1 / 5.7 ms | 5.0 / 12.7 ms | — |

In full screen and without the graphics card (feed sped up to 100,000 rows/s): 226 MB and
100% of frames ≤ 20 ms.

**Maximum height of an element:** 22,369,620 px at 150% scale, that is **932,067 rows**
of 24 px. A million does not fit.

## How it was measured

```powershell
npm run tauri build -- --no-bundle
.\medir.ps1 -Modo ventana      # or empuje; -Maximizada for full screen
```

The test goes through the three stages by itself: following the tail, a full sweep in 10 s and
reading at about 250 rows per second. The "by default" column was measured before adding
`--disable-gpu` to `tauri.conf.json`.

Departures from the plan:

- **Our own table instead of `@tanstack/react-virtual`.** With fixed-height rows, knowing which
  ones are visible is a division. It would not have solved the height limit either.
- **Rust keeps the data compact** (about 30 MB per million) and generates the text when the row is
  requested.
- **Not repeated with binary batches**, which was plan B. JavaScript used 25 MB at most: the
  excess was outside it, and changing the format would not have removed it.
- An automatic test instead of buttons.

**Not measured:**

- Modest machines. Without the graphics card the processor draws, and this one is very fast. **It
  is the main risk of this decision.**
- Charts and animations, which are what uses the graphics card the most.
- Scrolling with the wheel or by dragging the bar: the test moves the table from code.
- The machine was not idle during the tests: other applications were open.

## Findings that affect the design

- **Reuse the row elements.** The first version created and destroyed every row on each frame,
  and the page's process reached 361 MB. With the position as the React key, instead of the row
  number, it dropped to 142 MB.
- **Request pages one at a time and only the visible ones.** Requesting them all, the sweep
  generated 4,140 requests and a typical wait of 17.7 ms. This way it is 1,646 and 5 ms.
- **In a very fast sweep the table looks empty** until it slows down: about 100,000 rows pass per
  second and no page arrives in time. At reading speed there was no empty row.
- **Above 932,067 rows the bar's travel must be compressed.** The prototype already does it and
  reaches the last row properly. The limit depends on the screen's scale.
- **Loading the end before announcing the new total** avoids flicker when following the tail.
- `additionalBrowserArgs` replaces Tauri's default options:
  `--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection` must be included again.

## Decision

- Transport in JSON by pages, with the rows in Rust. Binary is not needed.
- No row cap in the interface, with the bar compressed above the limit.
- `--disable-gpu` to begin with. Before the first public version it must be tried on a modest
  machine and with the charts. If it is not smooth, the alternative is to accept about 400 MB.
