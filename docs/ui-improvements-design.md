# Interface improvements

Approved on 2026-12-23. For the technical user of the [action plan](action-plan.md): the same
information, in a better order. No density is removed.

## What changes

1. **Processes.** What uses the network the most goes first, by what it moved in the last minute
   (by the instant speed the rows would jump). Buttons: *Using the network*, *All*, *Tree*. Each
   row has its icon, and `svchost.exe` goes by the name of its services. Without administrator it
   sorts by connections and the columns that would be empty are not shown.
2. **Header.** (Since 0.2.4 the speed is in the status bar and the chart in the side panel: the user
   found it too prominent.) Total speed with a chart of the last minute, from the engine: it does not start
   from scratch when the window opens.
3. **Right click.** Details, its connections, open its folder, copy and block in the firewall.
   It acts on the row by its key, not by its position: rows move.
4. **Detail.** While open it follows the selected row. It closes when the tab changes.
5. **Connections.** Internet first, with buttons for the local network, this computer and all.
   The domain and the address share a cell. States in plain words; the `netstat` one, on hover.
6. **Ports.** One row per port, protocol and program, with all its addresses. Those that can be
   reached from the network go first; the others are gray.
7. **Settings.** Theme, language and on-screen speed go in one button; the bottom bar only tells.

## Decisions

- Blue and amber still mean only down and up. The chart uses them; nothing else new does.
- Everything on the right click menu is also reachable with the keyboard (Menu key or Shift+F10).
- "Local network" is decided by the remote address: private, link-local, multicast and broadcast.
  What stays in the machine keeps being `Scope::Loopback`.
- *Its connections* writes the name and the PID in the search box: it can be seen and cleared.
- Block is only offered with the firewall on; it never turns it on.
- Icons are read from the program's file on another thread. Without one, a gray square.
- Protocol 6: `Query.reach`, `Column::Recent`, the last minute in `MonitorStatus`, `path` in
  connections and ports, and `PortRow.addresses`.

## Left out

Grouping the processes of one program, reordering columns, and icons for Store apps, whose
executables do not carry one.
