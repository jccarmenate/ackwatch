# Alerts · design

Approved by the user on 2026-12-27, for 0.2.26; DNS and `hosts`, for 0.2.34, and bad reputation, for 0.2.36; how much each one matters, on 2026-12-30, for 0.4.7. For whoever wants to know when something on the machine stops being as
always, without watching the window.

## What it does

| It tells when… | Not to be a nuisance |
| --- | --- |
| A program **connects to the Internet for the first time**, with who signs it | Once per file name and folder, without the numbers in it: an update does not count as another |
| A program **connects to a network with a bad reputation**, if the [list](destinations-design.md) is on | Once per program and network. Only what the program starts: whoever calls at a port is marked, and that is all |
| A program **opens a port that can be reached from the network** | Once per program and port, TCP only. From 49152 on, where Windows hands them out, all of them are one |
| A program **uses much more than usual** | From three times its daily average and 500 MB on, with at least three other days of use. Once a day |
| The **proxy of Windows changes** | Once per change |
| Somebody **sets other DNS servers by hand** on an adapter | Once per server and adapter. Those of the network (DHCP) and those of a VPN do not count |
| A name **appears in the `hosts` file**, or starts leading to another address of the Internet | One alert for all of them, with the first three and how many. A change to another address of the local network, as Docker makes, and removing lines do not count |

## How much it matters

Before 0.4.7 every alert had a card, so installing a well known program interrupted as much as a virus.

| Level | Where it is told | What it is |
| --- | --- | --- |
| Critical | Card, list and number | Bad reputation; first connection with a signature that is not valid, or without one and with the name of a program known from another folder; a port of remote control (22, 23, 3389, 5900, 5985, 5986); a proxy that is set or changed; DNS set by hand or a name in `hosts` that lead to the Internet |
| To review | List and number | First connection of a program that nobody signs, or it is not known; any other port; heavy use; DNS or `hosts` that lead to the local network |
| Usual | List | First connection of a signed program; the proxy is removed; names in `hosts` that lead nowhere |

It is worked out from the alert each time (`severity`, in the engine) and not saved, so it follows the signature: while
it is being checked, a first connection is usual, and its card comes out once it is known that nobody signs it.

The notice is the card of the firewall and the quotas, with *Block*, *See* and *Got it*. *Block* needs the firewall on;
without it, the card says so. It is not offered for `svchost.exe`: all the services of Windows would go with it. The
**Alerts** tab keeps the last 30 days, with a mark on those not seen. The chosen one says below why it matters, and
its program is blocked or allowed there. Each kind is turned on or off in *What is watched…*, and a program is left out
with the right click.

**Not now:** which program changed the DNS or the `hosts` file, that Windows Firewall is turned off, notifications of Windows.

## Decisions

- **For the first 24 hours it only learns.** Whatever is there by then is usual. The programs already in Usage are too.
  A bad reputation is the exception: it is told from the first moment, since it does not depend on what is usual.
- **What is learned is learned whatever is turned off**, so turning a kind on again does not bring everything at once.
- **It needs what Usage needs:** administrator or the service. The list says where each program connects, so only
  administrators can see it, and it is kept in the same protected folder as the history, in `alerts.json`.
- **Without history, or once it is deleted, an alert does not say where** the program connected.
- **Behind the firewall, no second question:** if it already asked about a program, that it connected for the first time
  goes to the list and there is no card. The other kinds still have theirs. The firewall asks about every new program,
  whatever it is, because it is blocked until there is an answer, and its card says what is odd about it.
- **A card is for what has just happened**, up to 10 minutes. What happened with the window closed or in full screen is
  in the list, with its number on the tab.
- **The proxy is that of the account that turned the service on.** The service runs as the system, whose own proxy is
  nobody's. The variables of the environment are left out: they are different for each program. So are the exceptions,
  the automatic detection and the policies of the browsers.
- **What is new stays marked while the tab is open**, and is seen on leaving it. *See*, in the card, leaves it marked.
- **The alerts do not keep Ackwatch open:** with the window closed, watching is up to the service, and the card needs
  Ackwatch open as administrator, like the other notices.
- **A known name in another folder is told** (since 0.2.28): whatever wants to go unnoticed takes the name of another
  program. For those known from before, the first folder seen is taken as good.
- **A port that Windows Firewall blocks is not told, nor learned** (since 0.2.34): it is told if it opens later. When
  there is no telling, it is told.
- **For whoever comes from an earlier version**, the DNS servers and the names in `hosts` that there are the first time
  are usual, as with the proxy.
- `svchost.exe` counts as one program for the first connection: which services it carries changes all the time.
