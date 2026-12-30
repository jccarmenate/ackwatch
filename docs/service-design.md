# Windows service · design

Status: approved by the user on 2026-12-25 and built in 0.2.12. What has changed since:

- The alerts are also up to the service since 0.2.26 ([design](alerts-design.md)). Like the history, only for administrators.
- So is closing a connection, since 0.2.32. Ending a process is done by the window, with the permissions of whoever is looking.
- The protocol grows with each version: it is no longer 13, and window and service have to be of the same one.
- Ackwatch updates itself since 0.3.6, and then offers to update the service, as below.
- It installs itself since 0.4.8, in the same folder the service is copied to. The two do not need each other.
- `--turn-off-firewall` was called `--desactivar-cortafuegos` until 0.3.0. The old name still works.

## What and why

Usage, quotas and history only count while Ackwatch is open as administrator. The user wants them to go
on with it closed. With a service they also count before anyone signs in and after signing out, and the window
opens without asking for administrator.

**Goals**

- Usage, quotas, history and the firewall's own chores work from the moment Windows starts until it shuts down.
- Opening the window without administrator shows what each program uses.
- Nothing that needs administrator today can be done without it tomorrow.
- It can be turned off and removed from the window, leaving nothing running.

**Not now:** alerts (built later, in [alerts-design.md](alerts-design.md)), other computers, an API for other programs, an installer, different permissions per user.

## Ways to do it

| | What it gives | What it costs |
| --- | --- | --- |
| **A. The engine in a service, the window as its client** (recommended) | All the goals. One place counts, one place writes | The most work: transport, permissions, installing and updating |
| B. No service: the window opens hidden at every sign-in, with the task the firewall already uses | Very little work | Nothing counts before signing in, after signing out, or for an account that is not an administrator. A whole window running, as administrator, all day |
| C. A small service that only writes, and the window with its own engine as now | The window does not change | Two engines measuring, two writers of the same files, and blocking for a quota would still need the window |

A is the one the architecture was made for: engine and window already talk only through `Command` and `Event`. B is
a fair choice if the only wish is not to have to open the window. C is not worth it.

## What will be seen

- **Settings, *Keep counting with the window closed***: off by default, needs administrator. It says that a Windows
  service is installed and that it is removed from the same place.
- The status bar says *Service on*. Closing the window ends it if there is no on-screen speed or firewall notices
  to show: quotas no longer keep it open.
- Without administrator, with the service on: speeds, bytes, sites, usage and quotas are all there to look at.
  Buttons that change something are gray, with *Restart as administrator*, as now. History too: it needs
  administrator.
- If the service stops answering, the window says so, keeps what it last had and tries again by itself.
- If it is of another version, the window says so and offers to update it.
- Without the service, everything is as today.

## Who does what

| Service, as SYSTEM | Window, as the user |
| --- | --- |
| Measuring (ETW), processes, connections, ports, domains | Tables, charts, on-screen speed, icon |
| Usage, quotas and history, and their files | Packets: capturing, dissecting and saving |
| Firewall: filters, decisions, hours, own rules, cleanup | Firewall notices |
| | Network: proxies are set per user, SYSTEM has others |
| | Writing the files the user exports |

Two of these are for safety and not for convenience:

- **Packets stay in the window.** Reading what anyone on the network sends is the riskiest thing the program does,
  and must not be done as SYSTEM.
- **The service never opens a path that a client gives it.** Otherwise any program could have SYSTEM write
  wherever it liked. `ExportCsv` returns the text and the window writes the file.

For Packets and Network the window starts an engine of its own, only when they are opened and only to read: it does
not touch the files in `Program Files`.

## One program

The service is `ackwatch.exe --service`, the copy that already goes to `Program Files\Ackwatch`. One file
to copy, sign and update. This replaces the `controller-service` crate of the action plan. It uses the `windows`
crate that is already there: no new dependencies.

- Name `Ackwatch`, automatic start. Windows starts it again if it fails.
- It is told when the machine shuts down and saves: today up to 5 minutes of history are lost.
- Quotas are kept by whoever asks for `QuotaStatus`. The service asks itself every second.
- **Turning it on:** the window saves and lets go of its engine, copies the program, creates the service, starts it
  and connects. If a step fails, it undoes the previous ones and counts by itself again.
- **Turning it off:** stop, delete, and the window goes back to its own engine. The data stays.
- **Updating:** stop, set the old file aside, copy, start.
- **`--turn-off-firewall`** stops the service first; otherwise it would put the filters back.
- The sign-in task of the firewall stays: a service cannot show notices, so a window has to.

## Transport

Named pipe `\\.\pipe\net-controller`: it kept the earlier name so that a window knows a service of before. Each message is its length and its JSON: the same types as now, protocol 13.
The first one is always `Hello`. S5 measured 13 µs per round trip, so the channel is not a limit.

- One thread per client, at most 8, of which 4 not elevated: a program must not be able to take every place.
- A client message over 1 MB closes the connection. Answers are already cut to a page of rows, except the exported
  text.
- The window waits up to 2 s for an answer, 60 s for an export. After that it drops the connection and tries again
  every 2 s. If the service hangs, the window freezes for those 2 s once.

## Who can do what

| Who connects | What they can do |
| --- | --- |
| An administrator, elevated | Everything the window does today |
| The account that turned it on, not elevated | Look: status, processes, connections, ports, usage, quotas and firewall. Not history, nor the command lines of processes, which may carry passwords |
| Anyone else, or from another computer | Nothing. Their window works as if there were no service |

- S5 found that Windows can say which *user* connects, not which *program*. If a window without administrator could
  allow a program through the firewall, so could any other program of that user, a virus included. That is why
  changes keep asking for administrator.
- **Accepted cost:** any program of that account can also look at what the window sees without administrator.
- The pipe's list is `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;<SID of that account>)`, the one S5 tested, and it
  refuses other computers. Then the service looks at the client's token: elevated or not.
- It is a list of what is allowed, so a new order is refused until someone thinks about it. `Capture`,
  `Packet` and `SaveCapture` are refused to everyone.
- **A false service:** the real one insists on being the first to create the pipe, and the window checks that who
  answers is the process Windows has registered for `Ackwatch`. It connects without lending its identity
  (`SECURITY_IDENTIFICATION`), so a false one could not act as an administrator.

## What changes for being SYSTEM

- Programs on a drive mapped by a user (`Z:`) are not visible to it. The hourly cleanup already keeps what it cannot
  see, so no decision is lost, but their signature shows as unknown.
- Only one copy can measure. The service starts with Windows, before any window. If an elevated window of an older
  version is open, the service says that it cannot measure, and tries again.
- Usage and history files keep their place, format and permissions.

## Order of work

Each step leaves the program working, with its tests, on the `service` branch.

1. **Tidy the boundary.** Export returns text; the window writes. A second engine that only reads, for Packets and
   Network. No visible change.
2. **The pipe.** Server, client and permissions, tested between two threads and without administrator.
3. **The service.** Install, start, stop, update, remove, and saving on shutdown.
4. **The window.** The switch, the notices about the service, and what is gray without administrator.
5. **Measure, document and try it for real.** Version 0.2.12.

## How we will know it works

- With the window closed, a download with `curl.exe` appears in Usage and History when it is opened again.
- The same after restarting the machine, with a download made before opening Ackwatch.
- A quota that blocks does so with the window closed and the firewall on.
- Without administrator: per-program speeds are there; asking for the history, a change of quota or a firewall
  decision through the pipe is refused, tested by sending the messages directly and not through the window.
- A false server on the pipe is not believed. A message of 2 MB, one cut in half and one that is not JSON do not
  stop the service.
- Killing the service in the middle of a download: Windows starts it again and the window reconnects by itself.
- Turning it off leaves neither service nor process, and the data is still there.
- At rest: less than 0.5% of the processor and 60 MB of private memory, which does not grow by more than 10 MB
  between minutes 5 and 30.

Not covered without other machines: several users signed in at once, and Windows 10.

## What came of it

Tried for real on 2026-12-25, on Windows 11 with a VPN and simplewall on:

- Turning it on takes 0.4 s. With every window closed, a 3 MB download with `curl.exe` was in Usage and History.
- Without administrator, over the pipe: speeds and usage are answered; history and quotas are refused, and command
  lines come empty. It takes 4 of the 8 places at most. Nonsense, half a message, 2 MB and not saying hello do not
  stop it.
- Killed in the middle of a download: running again in 5 s, and the open window went back to it by itself.
- Updated from 0.2.11 to 0.2.12 from the window in 0.4 s. `--desactivar-cortafuegos` stops it and starts it again.
- Turned off from the window: neither service nor process, and Usage and History still there.
- At rest: 0.03% of one core and 14.4 MB of private memory at minute 30; 14.6 MB at minute 5.

Not tried: a restart of the machine, a quota that blocks with every window closed (it needs the firewall on), and a
false service while the real one is stopped, which is only covered by a test between two threads.

## Security review

Done on 2026-12-29, for 0.4.3: the pipe, its permissions, what the service reads and what it opens. Fixed:

- Any program can write a notice to ETW in the name of a Windows provider. With a description of its own
  (TraceLogging) it could end the process that reads it, or say anything. Those are no longer read.
- A search of 1 MB held the engine for a long time (over a minute in a debug build), and looking is allowed without administrator. They are now
  limited to 2,000 bytes.
- To check a signature the service opened programs on network folders, identifying itself as this machine to a server
  that any program can choose. It no longer opens them.

Accepted:

- A program can still write a well-formed notice in the name of Windows. It can make up traffic, or the name of an
  address: that is why a rule that allows by site must name the program too. Avoiding it would take a driver.
- Turning the service on copies the program that is open. Another program of the same account could have changed that
  file before, as it could before it was opened: Windows does not see that as a barrier either.
- Usage and firewall decisions can be read by any account of the machine, as the [guide](user-guide.md) says.
