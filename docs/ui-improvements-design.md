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

- Blue and amber (green and purple since 0.2.16) still mean only down and up. The chart uses them; nothing else new does.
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

# Second round

Approved on 2026-12-25, for 0.2.13. The colors, the type, the density and the place of the speed stay.

1. **Narrow window.** The search, how many rows it finds, *Export* and *Panel* go in a strip next to the
   filters. The tabs that do not fit go under *More*. The window can go down to 620 points: half a Full HD
   screen at 150%.
2. **Connections by program.** Sorted by program, the name goes only in its first row in view, and a line
   separates each program. Copying and the screen reader still say it in every row.
3. **Side panel.** With nothing chosen, it sums up the machine: the way out to the Internet, the ports that
   can be reached from the network, the firewall and the service. It can be hidden; opening the details of a
   program brings it back while they are open.
4. **Empty views.** Usage and History without permissions say it once, in the middle, with the button.
5. **Columns.** Dragging an edge changes a column; a double click on it puts them back. The widths, the last
   view and the panel are remembered.
6. **Messages.** What went well leaves after 8 seconds. What failed gets its own strip, and stays until it is
   closed.

Also Ctrl+1 to Ctrl+8 for the views. Up to Ctrl+9 since 0.2.26, with Alerts.

Another way considered: the views in a column on the left. It takes width from the tables, which is what
is missing.

Left out: collapsing the connections of a program and hiding columns.

# The overlay, edited by whoever uses it

Approved on 2026-12-25, for 0.2.16. Until then only its corner could be chosen.

- **A dialog in the window, and the real overlay as its preview.** Editing on the overlay itself was the other
  way: it is too small for buttons, and clicks go through it. Only dragging was kept from it.
- **What it shows:** download, upload and the program using the most, at least one of them. It shrinks with what
  is taken away. **Size**, three. **Background**, dark or light, and its opacity; the letters are never see-through.
- **Place:** a corner, or where it is dragged. It is kept in pixels, always inside the part of a screen that the
  taskbar leaves free: under the taskbar it would be lost. If there is no screen there, the corner.
- It only stops letting clicks through while the dialog is open. With the keyboard there are the corners.
- The firewall's notice stays in the corner, and moves aside if the overlay is there.
- Without changing anything it looks as before.

Left out: choosing the color of the arrows, since green is down and purple is up everywhere; more figures, since it
was asked to be minimal; and the font.
