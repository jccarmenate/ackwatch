# Alerts · design

Approved by the user on 2026-12-27, for 0.2.26; DNS and `hosts`, for 0.2.34, and bad reputation, for 0.2.36; how much each one matters, on 2026-12-30, for 0.4.7; dealing with them, that same day, for 0.4.11; the list with its panel beside, and the small cards, for 0.4.12. For whoever wants to know when something on the machine stops being as
always, without watching the window.

## What it does

| It tells when… | Not to be a nuisance |
| --- | --- |
| A program **connects to the Internet for the first time**, with who signs it | Once per file name and folder, without the numbers in it: an update does not count as another |
| A program **connects to a network with a bad reputation**, if the [list](destinations-design.md) is on | Once per program and network. Only what the program starts: whoever calls at a port is marked, and that is all |
| A program **opens a port that can be reached from the network** | Once per program, TCP only: its next ports are added to that alert, up to 100. Those of remote control are told once per port, each in its own alert |
| A program **uses much more than usual** | From three times its daily average and 500 MB on, with at least three other days of use. Once a day |
| The **proxy of Windows changes** | Once per change |
| Somebody **sets other DNS servers by hand** on an adapter | Once per server and adapter. Those of the network (DHCP) and those of a VPN do not count |
| A name **appears in the `hosts` file**, or starts leading to another address of the Internet | One alert for all of them, with the first three and how many. A change to another address of the local network, as Docker makes, and removing lines do not count |

## How much it matters

Before 0.4.7 every alert had a card, so installing a well known program interrupted as much as a virus.

| Level | Where it is told | What it is |
| --- | --- | --- |
| Critical | Card, list and number | Bad reputation; first connection with a signature that is not valid, or without one and with the name of a program known from another folder; a port of remote control (22, 23, 3389, 5900, 5985, 5986); a proxy that is set or changed; DNS set by hand or a name in `hosts` that lead to the Internet |
| To review | List and number | First connection of a program that nobody signs, or it is not known; any other port that one of those opens; heavy use; DNS or `hosts` that lead to the local network |
| Usual | List | First connection of a signed program, or a port that it opens; the proxy is removed; names in `hosts` that lead nowhere |

It is worked out from the alert each time (`severity`, in the engine) and not saved, so it follows the signature: while
it is being checked, a first connection is usual, and its card comes out once it is known that nobody signs it.

The notice is the card of the firewall and the quotas, with *Block*, *See* and *Got it*. *Block* needs the firewall on;
without it, the card does not have it, and the tab says why. It is not offered for `svchost.exe`: all the services of Windows would go with it. The
**Alerts** tab keeps the last 30 days, with a mark on those not seen. Each kind is turned on or off
in *What is watched…*.

## Dealing with them

Five made-up users tried 0.4.10 with invented lists, of 64 and of 384 alerts: somebody who knows nothing about
networks, somebody who plays, the one who looks after an office, somebody afraid of being spied on and somebody who only
uses the keyboard. None could empty the list, most of it was the ports of signed programs, and the one they were
looking for was at the bottom.

- **The latest one is on top.**
- **Each alert is one row**, since 0.4.12: its day only in the first of each, how much it matters, what happened and the
  time. The usual ones are in gray. There is no header to sort by another column: the buttons above choose by importance
  and the search finds the rest.
- **The panel beside the list** says why it matters and what to do, with the buttons to do it, and below, what else is
  known: when it was, who signs the program, where it connected and whether its ports are still open. With nothing
  chosen it is not there, and in a narrow window it goes below.
- **The cards only have what is needed to answer**, since 0.4.12, about half as big: that of the firewall, who asks, who
  signs it, where it goes and its folder; that of an alert, what happened, who signs it and where.
- **What is done goes for all the chosen ones**, and the button says how many. Shift with the arrows and Ctrl+A choose
  several with the keyboard.
- **Removing:** *Clear list* removes what is showing, and *Remove from the list* or Delete, the chosen ones. *Undo* brings
  back one step at a time, until the tab is left. What was already told is not told again.
- **The critical ones do not go with *Clear list***, unless the list shows only those: nobody loses one without
  having looked at it.
- **Not telling about a program removes its alerts too.** It is undone like the rest, or in *What is watched…*.
- ***See*, in the card, opens its alert.**
- **`svchost.exe` is not blocked from an alert**, nor with the right click in the other lists. In the panel of a program it
  asks first, and so do the other parts of Windows that need the network (`lsass.exe`, `services.exe`…), everywhere but
  in the menu of the Firewall tab, whose list is for deciding.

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
- **What is new stays marked while the tab is open**, and is seen on leaving it, except the critical ones: those are seen
  once they are opened.
- **A program that opened a port and was told is not told again for another port** (since 0.4.11): on many machines
  Windows hands them out from 1024 on, so there was one alert for each. The exception is remote control. Of the
  alerts saved by earlier versions, those of the same program become one.
- **Ackwatch does not tell about itself.**
- **The alerts do not keep Ackwatch open:** with the window closed, watching is up to the service, and the card needs
  Ackwatch open as administrator, like the other notices.
- **A known name in another folder is told** (since 0.2.28): whatever wants to go unnoticed takes the name of another
  program. For those known from before, the first folder seen is taken as good.
- **A port that Windows Firewall blocks is not told, nor learned** (since 0.2.34): it is told if it opens later. When
  there is no telling, it is told.
- **For whoever comes from an earlier version**, the DNS servers and the names in `hosts` that there are the first time
  are usual, as with the proxy.
- `svchost.exe` counts as one program for the first connection: which services it carries changes all the time.
