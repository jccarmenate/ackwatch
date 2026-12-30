# <img src="crates/controller-app/assets/icon.svg" width="32" alt=""> Ackwatch

Network diagnostics for Windows: which process talks to whom, through where, and what they say to each other. And, if you turn it on, a firewall that decides who may.

**Status:** version 0.4.11, beta. [Download](https://github.com/jccarmenate/ackwatch/releases) · [What is new](CHANGELOG.md) · [What is left](docs/action-plan.md)

Until 0.3.6 it was called Net Controller: [how to change to Ackwatch](docs/user-guide.md#coming-from-net-controller).

[![File downloads](https://img.shields.io/github/downloads/jccarmenate/ackwatch/total?label=file%20downloads)](https://github.com/jccarmenate/ackwatch/releases)

![Processes: each program with its download, its upload and its last minute, and a summary of the computer on the right](docs/images/processes.png)

One window for what usually takes three: a live list of connections and ports, a tree of processes and a packet capture, all of it tied to the program behind. In Rust, in a single file, in English and Spanish, light and dark.

## What it does

| Tab | What it tells you |
| --- | --- |
| **Processes** | Who is using the network right now, how much, who signed it and which services it hosts |
| **Connections** | Where each program connects: domain, country, owner, RTT, retransmissions and how long it has been open |
| **Ports** | What is listening, whether the network can reach it or Windows Firewall blocks it, and why a port cannot be used |
| **Packets** | What goes in and out, with the program of each packet. Says what each byte is and what is repeated, lost or cut, draws when it happened, colors what you look for, follows conversations, opens and saves captures (pcap and pcapng), and keeps the long ones on disk |
| **Usage** | How much each application has used today and in 30 days, with quotas that warn or block |
| **History** | Who each application has connected to, when and how much, going back a year |
| **Firewall** | Who may use the network, until when and with which rules |
| **Network** | Where the connection fails and what to do, who is on the way to an address and how much is lost, what each DNS server answers, whose certificate a site shows and whether somebody may be reading that connection, the Wi-Fi, and the proxies, also those hidden in policies and environment variables |
| **Alerts** | What was not as usual: a program that connects for the first time or to a network with a bad reputation, a port opened to the network, heavy use, or a change of proxy, of DNS or of the `hosts` file. Only the critical ones appear on the screen |

The lists can be searched, sorted and exported to CSV, and everything can be done from the keyboard. The [user guide](docs/user-guide.md) explains each tab in detail.

![Connections: each program with the site, the state, the country and the owner of what it connects to](docs/images/connections.png)

### On-screen speed

![The total download and upload, and the program using the most](docs/images/on-screen-speed.png)

A small window, always on top, that clicks go through. You choose what it shows, its size, its background and its place, on any screen.

### Firewall

![Firewall: programs waiting, allowed, blocked, over their quota or out of hours, each with its light, and the panel of the chosen one with what can be done with it](docs/images/firewall.png)

Off by default. Once on, **no program connects without permission**: the first time one tries, a notice says who it is, who signed it and where it is going. You can allow it for an hour, block it at certain hours, or write rules by program, site, address, port, adapter, account and time.

> [!IMPORTANT]
> With a VPN, allow the VPN first: until then nothing connects. And do not just delete Ackwatch: [remove it](docs/user-guide.md#removing-it), because its filters stay in Windows. [What to know before turning it on](docs/user-guide.md#before-turning-it-on), including how to remove them if something goes wrong.

## Getting started

Windows 10 22H2 or Windows 11, x64.

1. Download the `.zip` from [Releases](https://github.com/jccarmenate/ackwatch/releases) and extract it. `ackwatch.exe` is a single file that needs nothing else.
2. Open it. **It is not signed yet**, so Windows says it does not know it: *More info*, *Run anyway*. The guide says [how to check the download](docs/user-guide.md#downloading-and-opening-it) first.
3. It offers to [install itself](docs/user-guide.md#installing-it), which puts it in the Start menu and opens it when the computer starts. It also works without installing it.

> [!WARNING]
> It is a beta: it has been tested on a single computer with Windows 11, not yet on Windows 10. If something goes wrong, [tell us](https://github.com/jccarmenate/ackwatch/issues).

It can also be [built from here](docs/development.md#setup), with `cargo build --release -p ackwatch`. How to [update it and remove it](docs/user-guide.md#updating-and-removing-it).

It opens without administrator, and the rest is added only if you want it:

| To have | You need |
| --- | --- |
| The usage, speed and RTT of each program, quotas, history, alerts and the firewall | *Restart as administrator* |
| All of that counted with the window closed, from the moment Windows starts | *Settings*, *Keep counting with the window closed*: it installs a [Windows service](docs/user-guide.md#windows-service) |
| Packets | *Restart as administrator* or, without administrator and with more in it, [Npcap](https://npcap.com/#download), which is not included |
| The country and owner of each address | *Settings*, which downloads the list when you ask |
| To know when there is a new version, and update from the window | *Settings*, or say yes the first time it opens |
| The networks with a bad reputation marked, and an alert about them | *Settings*: once turned on, it downloads the list every day |

## Privacy

Nothing leaves the machine unless you ask for it: downloading the list of countries, or every day that of networks with a bad reputation, asking GitHub every day whether there is a new version, looking an address up on the web, finding out which proxy Windows would use, checking where the connection fails, comparing DNS servers, or looking at the port of another machine. The addresses are looked up on this computer. The history keeps who, where, when and how much, never what was said, and only administrators can read it. [What it keeps and what it sends](docs/user-guide.md#what-it-keeps-and-what-it-sends).

## Known limits

- With a VPN on, what goes through it is counted in each program and not again in the VPN's. A VPN whose connection is not recognized, such as WireGuard's own program, may still show it twice.
- Encrypted contents are not decrypted.
- The on-screen speed is not visible over games in exclusive full screen.

[All of them](docs/user-guide.md#known-limits).

## Documentation

| Document | What for |
| --- | --- |
| [User guide](docs/user-guide.md) | Each tab, the firewall, the service and the limits |
| [Development](docs/development.md) | Setup, what is where, checks and publishing a version |
| [Changes](CHANGELOG.md) | What is new in each version |
| [Action plan](docs/action-plan.md) | What gets built, in what order and where we are |
| [Release checklist](docs/release-checklist.md) | What is tested by hand before each version |
| Designs: [interface](docs/rust-ui-design.md), [its improvements](docs/ui-improvements-design.md), [firewall](docs/firewall-design.md), [service](docs/service-design.md), [alerts](docs/alerts-design.md), [packets](docs/packets-design.md), [country and owner](docs/destinations-design.md) | How each part works and why |
| [Measurements](docs/phase-1-measurements.md) | Performance and comparison with other tools |
| [Spikes](docs/spikes/SUMMARY.md) | Results of Phase 0. Their code is in the `spikes-fase-0` tag |
| [Plans](docs/plans/) | Those of each phase already built, kept as a record |

## Credits and license

- Countries and owners: [IP Geolocation by DB-IP](https://db-ip.com), DB-IP Lite, under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- Networks with a bad reputation: [DROP](https://www.spamhaus.org/drop/), by The Spamhaus Project, which is downloaded from its site and not included here.
- The list of Windows telemetry addresses comes from [WindowsSpyBlocker](https://github.com/crazy-max/WindowsSpyBlocker), under the MIT license ([text](crates/controller-win/src/firewall/LICENSE-WindowsSpyBlocker)).
- Ackwatch is under the [MIT license](LICENSE).
