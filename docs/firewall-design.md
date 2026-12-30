# Firewall · design

Status: approved by the user (2026-12-23) and built. What came later is said where it belongs, with its version. Items marked with † were decided later, while writing it.

## What and why

Requested by the user: a firewall similar to simplewall; knowing what is trying to connect; that it cleans up
by itself only when a program no longer exists (it was updated); and everything else as simplewall comes by default.
Our reading: the point is to drop simplewall and have it all in Ackwatch.

On the user's machine, simplewall 3.8.5 stores 470 programs and 237 no longer exist: 44 entries for `claude.exe`
(3 exist) and 22 for Discord (1 exists). Of those 237, 173 are still allowed: whoever takes over that path would
have a connection.

It brings Phase 8 forward and changes its basis: the plan used Windows Firewall, which does not ask about outbound
traffic.

## What will be seen

### Notice

```
Discord.exe wants to connect
Discord Inc. (valid signature)
162.159.135.232:443 · TCP · outbound
[Allow]  [Block]  [Later]
```

- Above the other windows, without taking the focus. One at a time, with how many are waiting.
- With no answer in 60 s it goes away and the program stays blocked and pending. "Later" does the same at once.
- With a full-screen game or presentation it does not appear; the attempt stays in the list.
- One notice per program, not per connection. A pending one notifies again after 15 minutes †.
- Allow and Block apply to inbound and outbound, and to any destination. Block does not notify again.

### Firewall tab

- Off: a "Turn on" button, and what it does on pointing at it or at the ⓘ. Without administrator, a strip asks for it. Since 0.2.22, also the table and
  the rules, which can be changed: they are kept for when it is turned on.
- On: table of programs with status (pending, allowed, blocked), last destination, attempts, last time,
  signature and path. Pending ones first. Buttons to allow, block and forget the selection: since 0.4.9, in a panel on
  the right, with the one that holds now marked, and in the menu of the row. The same filter,
  sorting, keyboard and copy as in the other tables. Since 0.3.2, a light in front of the status: green, red or amber.
  The word stays in the color of the text, because not everybody can tell them apart.
- Windows rules: a list with checkboxes, with the same defaults as simplewall.
- "Turn off" removes all the filters and the automatic start. It does not touch other programs' filters.
- If simplewall has filters in place, a warning sign that tells it on pointing at it: with both, a program needs permission in each.

## Rules

| By default, like simplewall | |
| --- | --- |
| Inbound and outbound | blocked, except what is allowed |
| Connections inside the machine | allowed |
| While Windows starts and with Ackwatch closed | blocked all the same |
| Closed ports | do not answer (stealth mode) |
| DNS, DHCP, IGMP, LLMNR, mDNS, NetBIOS, time, SSDP, UPnP, WS-Discovery, Internet indicator, certificates, local security (`lsass`), KMS | allowed |
| Windows Update, Microsoft account, network printers, RDP, SMB, SNMP, IPsec | blocked, with a checkbox |
| Windows telemetry | blocked ahead of any permission |

The telemetry list is WindowsSpyBlocker's `data/firewall/spy.txt` (MIT, 167 addresses), with its license notice.
No code or files are copied from simplewall (GPL-3).

**Cleanup.** On opening and every hour, programs whose file no longer exists are removed, with their filters. Only if
Windows says "does not exist": if the drive is missing or there is no permission to look, nothing is touched.

**Updates.** A new program inherits the decision, allowed or blocked †, of another one if these match:

- the file name;
- the folder, ignoring numbers: `app-1.0.9170` and `app-1.0.9171` are the same;
- the signer, with a valid signature in both. The old one's signer is saved when deciding, because later it is gone.

Otherwise, it asks. Without a signature nothing is ever inherited. The new version's first attempt fails, because it is
checked when seen blocked; the next one goes through.

## Alternatives

| Approach | For | Against |
| --- | --- | --- |
| **Windows filters (WFP)** (chosen) | Blocks and reports what was blocked; it is what simplewall uses; no driver to install | Each filter has to be programmed |
| Windows Firewall | Little code | Does not report outbound traffic; on this machine it is off |
| Our own driver | Could hold the connection until answered | Microsoft signature and risk of a blue screen; ruled out from the start |

## How

- **Engine** (`controller-engine`): decisions, inheritance, cleanup and notice queue, with nothing from Windows.
- **`controller-win`**: filters, block reports, automatic start and full screen.
- **Filters in their own group.** They are added and removed in a single operation: all or nothing. A block from another
  firewall still rules, and so does ours.
- **Automatic start †.** When turned on, `ackwatch.exe` is copied to `Program Files\Ackwatch` and a Windows task opens it at
  sign-in, as administrator and without a window, only with the overlay and the icon. The copy is mandatory: an elevated
  task pointing to a user folder would give administrator to any program that changes the file. For the same reason, the
  decisions are saved there and not in the user's folder. Since 0.4.8 the task can also be chosen without the firewall:
  turning the firewall off leaves it if it was.
- **What is kept.** The filters are permanent in Windows and need nobody open. In `decisiones.json`, and again in
  `decisiones.copia` in case the first one is damaged: the decisions, the rules and, since 0.2.22, the programs waiting for an
  answer and the addresses and paths the rules have found. What was seen is written once a minute if there is something new,
  and on closing.
- **Emergency exit †.** `ackwatch.exe --turn-off-firewall` removes everything without opening the window. A copy that was
  open looks at what is saved before touching the filters, and once a minute: it turns itself off too.

## Known limits

- The connection cannot be held until you answer: the first attempt fails and the program has to retry.
- The notice says `svchost.exe`, not which service inside it: Windows does not tell.
- Allowing a program applies to that path: if it is replaced by another in the same place, it is still allowed. Like
  simplewall.
- If Ackwatch is deleted by hand, the filters stay. Removing it from *Settings* (since 0.4.4) or from the installed
  applications of Windows (since 0.4.8) takes them away.
- Another program with administrator can remove these filters. simplewall can protect its own; here they are only put back
  when Ackwatch opens or something changes.
- There is no mode that lasts only until the next restart, which simplewall offers: the filters are always permanent.

## Done when

- Each rule above has its automated test or its line in the release checklist.
- With test filters on this machine: a program that is not allowed does not connect and the notice appears; once allowed,
  it connects; after turning off, no filter of Ackwatch remains.
- A program without administrator can change neither the decisions nor the file that starts by itself.
- The memory and processor limits of Phase 1 are still met.

## Out of scope

Logging to a file and asking about each `svchost.exe` service.

Importing simplewall's decisions came in 0.3.1. Its `profile.xml` is read by the window and never by the service, which
opens no file that somebody asks for. Allowed stays allowed; without permission and silenced is blocked; the rest asks.
A permission with an end (`timer`) is not brought, because it would stay forever.

Temporary permissions came in 0.2.8 and rules by address, site, port, adapter and account in 0.2.10.
