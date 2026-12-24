# Changes

Each version matches a phase of the [action plan](docs/action-plan.md).

## 0.2.1 — 2026-12-23

- The application is now called **The Watcher**; until 0.2.0 it was Vigía. The program is `the-watcher.exe` and the crates, `watcher-*`. The preferences start again from the defaults.

## 0.2.0 — 2026-12-23

New:

- **Domain** of each connection: the one its program asked for or, in gray, one Windows remembers for that address.
- **Network** view: adapters, configured proxies and who set them, which proxy an address would use, and programs on this machine that answer as a proxy.
- Searching for a port number in **Ports** says whether it is free, who has it or whether Windows reserves it.
- **Processes** starts with only those using the network. A box at the bottom shows them all.
- Connections and Ports show the services behind `svchost.exe`.

Changed:

- Text columns sort from A to Z on the first click.
- The theme is chosen at the bottom of the window.
- The repository is in English. The app is still in Spanish and English.

Fixed:

- The age of a connection counted from when Vigía opened, not from when the connection did.

## 0.1.0 — 2026-12-23

It was never tagged; it ends at `9ffddef`.

- Processes, connections and ports live, with speed and bytes per program.
- Overlay with the speed and the application using the most, and an icon by the clock.
- Firewall: no program connects without permission.
