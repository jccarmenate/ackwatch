# Net Controller

Network diagnostics for Windows: which process talks to whom, through where, and what they say to each other.

**Status:** version 0.2.16, being tested, for personal use only. It shows who is using the network and what goes through it and, if turned on, decides who may use it. What is left is in the [action plan](docs/action-plan.md).

## What it does

It shows live which programs use the network: speed and bytes per process, connections with their RTT and retransmissions, and listening ports, marked as visible from the network or only from this machine. Each program shows its signature, its user and the services it hosts, and each connection, its domain name and how long it has really been open. The interface is in English and Spanish.

- **On-screen speed**: a small window, always on top, with the total speed and the application using the most. Clicks go through it. *Edit the on-screen speed…*, in Settings and in the icon by the clock, chooses what it shows, its size, its background and its place: a corner, or wherever you drag it while that is open, also on another screen. If that screen is unplugged, it goes back to its corner. It is hidden from the icon or from Settings.
- **Closing** the main window leaves the overlay and the icon running. With the overlay hidden, the program ends, unless the firewall is on or, without the service, there are quotas to count: then it stays in the icon.
- **Keep counting with the window closed**, in Settings, installs a Windows service: see [below](#windows-service).
- **Processes** puts first what used the network the most in the last minute. The buttons above show all of them, or the tree of who started whom.
- **Connections** starts with those to the Internet; the buttons above show the local network, this computer or all.
- **Right click** on a row, the Menu key or Shift+F10: its details, its connections, its packets, its folder, copy, and, if the firewall is on, block it or write a rule for a connection.
- **Packets** captures what goes in and out through the chosen adapter, or from this computer to itself, and says whose each packet is. It needs [Npcap](https://npcap.com/#download), not administrator. Choose where to listen and press *Capture*; the list follows the new ones until you choose one. Below, what it says field by field; pressing a field marks its bytes. The search also looks at what each packet says: `dns example`, `chrome 443`.
- **What is captured** stays in memory, contents included, until it is cleared or Net Controller ends: the last 300,000 packets or 256 MB, about 20 seconds at 100 Mbit/s. While it captures, the status bar says so on every tab, and closing the window stops it. **Save…** writes all of them to a file that Wireshark opens, with each program as a comment: it includes the contents, so be careful who you give it to.
- **Open…** reads a saved capture, from Net Controller or from Wireshark (pcap or pcapng), also without Npcap. Those saved here keep the program of each packet. If it does not fit, the beginning is opened and it says so.
- **Follow the conversation**, with a right click on a packet or a double click on a conversation, leaves only its packets in the list and shows below what each side said, in order, as text or as bytes. If it is encrypted it cannot be read, and the site is shown if it was seen.
- **Conversations**, **Programs** and **Protocols**, next to *Packets*, add up what was captured: how many packets, how much was received and sent, and for how long. The search, the order and *Export to CSV* work the same.
- **Domains**: as administrator, the name each program asked Windows for. Otherwise, in gray, one that Windows remembers for that address: several sites can share it, so it may be another. Browsers that resolve names on their own, or a program that connected before Net Controller opened, may have none.
- **Country and owner** of each address, in Connections, in the conversations of Packets and in the firewall's notice. They need a list that *Settings* downloads when you ask (12 MB, from [DB-IP](https://db-ip.com)); a new one comes out every month. The addresses are looked up on this computer. The country is approximate, and the owner is that of the network: a site behind Cloudflare says Cloudflare.
- **Look up in VirusTotal** and **See whose it is**, with a right click on a connection, a conversation or a program of the firewall, open that page in the browser with the address.
- **Network** shows the adapters, their DNS servers and which one leads to the Internet; the proxies configured in Windows, for services, in environment variables and by Chrome or Edge policies; which proxy Windows would use for an address; and, on request, which programs on this machine answer as a proxy.
- **Usage** adds up what each application has used today and in the last 30 days, also with its processes closed. It only counts while Net Controller is open as administrator, or always with the [service](#windows-service). Traffic that never leaves the machine is not included. Applications are told apart by file name, so an updated one is still the same.
- **Quotas**: in Usage, choose an application and press *Quota…*, or right click on it. On reaching so many MB or GB, received plus sent, today or in the last 30 days, it tells you once; if you ask for it and the firewall is on, it also blocks the program until there is room again, whatever you had decided about it, which does not change. They are only counted while Net Controller is open as administrator, or always with the [service](#windows-service); then a block works with the window closed, but the notice needs it open as administrator. Without the service, a block that is in place stays if Net Controller is closed, and is lifted when it opens again. Windows services only tell: they share a program and cannot be blocked one by one.
- **Do not count**: also in Usage, for a VPN, since what the others use goes through it and would show twice. It stays in the list without figures, its quota does nothing and the on-screen speed does not name it as the one using the most. *Count it again* brings back what it had used before; what it used meanwhile is never known.
- **History** says who each application has connected to, at what hour, how many times and how much it used, going back a year: a day, 7 days, 30 days or all of it, by connection, by application or by destination. Each bar is an hour, a day or a week, and choosing one goes into it. The site is the one Connections shows, so it may be a guess. What stays inside the machine and the applications marked *Do not count* are left out.
- **What the history keeps** is who, where, when and how much, never what was said. It is noted only while Net Controller is open as administrator, or always with the [service](#windows-service), in `Program Files\Net Controller\history`, and only administrators can read it, since it covers every user of the machine. *Keep history* turns it off and *Delete…* removes it all. A day with more than 20,000 different places adds up the rest as "other destinations".
- **"Why can't I use this port?"**: in Ports, search for its number. It says whether it is free, who has it or whether Windows reserves it.
- **Choosing a row** shows its program in the panel on the right: its data, its firewall rule, its connections and its traffic. **Double click or Enter** also takes the keyboard there, and Esc closes it. With nothing chosen, that panel sums up the computer: its way out to the Internet, the ports visible from the network and the firewall. *Panel* hides it. **Ctrl+1** to **Ctrl+8** change the view and **Ctrl+F** searches by name, PID, address, port, domain or service. A click on a header sorts, dragging its edge changes the width and a double click on the edge puts them back. **Ctrl+C** copies the row.
- **Export to CSV** saves everything the search matches, not only what is in view, with your region's separator so that Excel opens it in columns.
- **Without administrator** you see processes, connections, ports and the total speed, but not each program's bytes, speeds or RTT: Windows does not give them. "Restart as administrator" turns them on, and with the [service](#windows-service) they are there without it.

## Windows service

Off by default. *Settings*, *Keep counting with the window closed*, turns it on and off, as administrator. From then on usage, quotas, history and the firewall's own chores work from the moment Windows starts, before anyone signs in and with no window open. The status bar says *Service on*.

- It is the same program, copied to `Program Files\Net Controller`, as the service `NetController`. If it fails, Windows starts it again in 5 seconds.
- **Without administrator**, the account that turned it on sees everything except the history and the command lines of the processes, which may carry passwords, and changes nothing. That also goes for any other program of that account: Windows says which user asks, not which program. Other accounts see what they would without the service.
- **Packets** and **Network** are still done by the window: the service never opens a capture, nor a file that someone asks it for.
- **Notices**, of the firewall and of the quotas, need a window open as administrator: a service cannot show them.
- **Updating:** a newer Net Controller says that the service is of another version and offers to update it.
- **Turning it off** removes the service and leaves what it counted. If the window does not open, `sc.exe stop NetController` and `sc.exe delete NetController` do the same, as administrator.

## Firewall

Off by default. It is turned on from its tab, as administrator. From then on **no program connects without permission**:

- The first time a program tries, a notice appears with its name, who signed it and where it is going: Allow, 1 hour, Block or Later. With no answer in a minute it stays blocked, and it asks again if the program tries after 15 minutes.
- The tab shows who is waiting, who has permission and who does not, and how many times each has tried.
- **Allow for 1 hour** wins over everything else: the decision, the quota and the hours. Then all of that holds again; if nothing was decided, it asks again when the program tries.
- **Hours…** blocks a program from one time to another on the chosen days, even if it is allowed, and also cuts what it is downloading. They may end the next day: the day is the one when they start. They go by file name, so they hold for every version, and *Forget* does not remove them.
- **My rules** go beyond one program: which programs (`chrome.exe`, `C:\Games\*`), to where (`10.0.0.0/8`, `example.com`), through which ports or adapter, from which account and at what time. What is left empty does not count. They are looked at in order, and the first one that fits decides over the decision, the hour, the quota and the hours. Only the Windows telemetry block and the connections inside the machine are out of their reach.
- **A site in a rule** is known by the addresses this computer has already asked for. The first connection may slip through before the rule reaches it, other sites at the same address are affected too, and a browser that resolves names on its own (DNS over HTTPS) hides them. Net Controller has to be open, or its service on, to learn new ones and to follow the hours of a rule.
- Both are checked every minute and only while Net Controller is open or its service is on: otherwise, whatever was in place stays.
- Every hour, programs that no longer exist are removed. If one updates and moves to another folder, the new version inherits the decision, as long as the same company signs it and the path only changes in its numbers. Anything on a USB or network drive is not removed.
- It also blocks with Net Controller closed and while Windows starts. When turned on, Net Controller copies itself to `Program Files\Net Controller` and opens by itself, hidden, when an administrator signs in.
- What Windows needs for the network comes allowed; Windows Update does not. This is changed in "Windows rules".

Before turning it on:

- **With a VPN, allow the VPN first**: until then nothing connects and no names are resolved.
- **Alongside simplewall**, each program needs permission in both.
- In full screen the notice does not appear: it stays in the tab.
- **Turn it off before deleting Net Controller**, because the filters stay in Windows. If something goes wrong, this removes them without opening the window (close Net Controller first; the service stops by itself while it is done):

  ```powershell
  & "$env:ProgramFiles\Net Controller\net-controller.exe" --desactivar-cortafuegos
  ```

## Known limits

- With a VPN on, traffic appears in each program and again in the tunnel's process. The total does not count it twice: it comes from the physical adapters, headers included, so it does not match the sum of the programs to the byte.
- Opening it again brings the running one to the front.
- The overlay is not visible over games in exclusive full screen.
- Ports does not say whether the Windows firewall blocks each one. Proxies set inside a program, such as Firefox's, are not read.
- What each application has used per day, its quota and whether it is counted are kept in `Program Files\Net Controller\usage.json`, without where it connected. Every user of the machine can read it, unlike the history.
- If the power goes out, or the service is killed, up to 5 minutes of history and one of usage are lost. The history does not say the country of each destination.
- The program is not signed and has no installer yet. Windows may warn when opening it: it is for personal use only.
- In Packets, a connection that lasts less than a tenth of a second may be left without a program, mostly between programs of this computer. Encrypted contents are not decrypted. At most the first MB of a conversation is shown. Captures of Wi-Fi in monitor mode, or of "any" adapter on Linux, open but are not understood: that is what Wireshark is for.
- With a VPN on, its adapter shows the packets of each program; the physical one, only those of the VPN, encrypted.
- Nothing leaves the machine, with three exceptions, all of them when you ask. Which proxy an address would use: if the network gives instructions (PAC), Windows may download them. The list of countries and owners, which is downloaded whole from db-ip.com. And *Look up in VirusTotal* and *See whose it is*, which open virustotal.com and bgp.he.net with that address.
- Another firewall, such as simplewall, has to let Net Controller out for it to download the list.

## Credits

Countries and owners: [IP Geolocation by DB-IP](https://db-ip.com), DB-IP Lite, under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## Build

```powershell
cargo build --release -p net-controller
```

The result is `target\release\net-controller.exe`, a single file.

## Setup

Windows 10 22H2 or Windows 11, x64.

1. **C++ build tools** (Rust on Windows links with them). In an administrator terminal:

   ```powershell
   winget install Microsoft.VisualStudio.2022.BuildTools --override "--passive --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
   ```

2. **Rust's MSVC toolchain, only in this folder.** It does not change the machine's default toolchain:

   ```powershell
   rustup override set stable-x86_64-pc-windows-msvc
   rustup component add rustfmt clippy --toolchain stable-x86_64-pc-windows-msvc
   ```

   To check: `rustc -vV` inside the repo shows `host: x86_64-pc-windows-msvc`.

Npcap is neither included nor redistributed with Net Controller. Whoever wants to capture packets installs it on their own from npcap.com. Building does not need its SDK: the library is loaded when a capture starts.

## Administrator terminal

The service, ETW and pktmon need an elevated terminal. Npcap does not, unless it was installed for administrators only. The product workspace's tests do not: they pass without administrator and without Npcap.

## What is where

| Folder | What it is |
| --- | --- |
| `crates/controller-app` | The interface: window, overlay, icon and notice. Builds `net-controller.exe` |
| `crates/controller-engine` | The engine: decides and calculates without knowing Windows |
| `crates/controller-win` | Everything that talks to Windows, including the firewall filters |
| `crates/controller-protocol` | The messages between engine and interface |
| `crates/controller-cli` | The engine without an interface, for development |
| `crates/controller-dissect` | Reads what a packet says. No `unsafe` and nothing else but bytes |
| `crates/controller-filter` | Empty: its place is reserved for phase 4 |
| `tools/measure.ps1` | Measures Net Controller's processor and memory use |

| Document | What for |
| --- | --- |
| [Changes](CHANGELOG.md) | What is new in each version |
| [Action plan](docs/action-plan.md) | What gets built, in what order and where we are |
| [Release checklist](docs/release-checklist.md) | What is tested by hand before each version |
| Designs: [interface](docs/rust-ui-design.md), [firewall](docs/firewall-design.md), [service](docs/service-design.md) | How each part works and why |
| [Measurements](docs/phase-1-measurements.md) | Performance and comparison with other tools |
| [Spikes](docs/spikes/SUMMARY.md) | Results of Phase 0. Their code is in the `spikes-fase-0` tag |
| [Plans](docs/plans/) | Those of each phase already built, kept as a record |

## Before pushing changes

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

GitHub runs the same, plus the engine's performance and the dependencies' licenses. The firewall tests that need administrator are only run by hand: `cargo test -p controller-win --lib -- --ignored --test-threads 1 live_`, with `CONTROLLER_SIMPLEWALL` set to `yes` or `no`. One of them blocks for a few seconds whatever is opened at that moment; what is already open stays connected.

## Publishing a version

The number is in `Cargo.toml` and goes with the phase in the plan: phase 3 will be 0.3.0, and fixes in between, 0.2.1, 0.2.2… Change it, build so that `Cargo.lock` follows, write what is new in [CHANGELOG.md](CHANGELOG.md) and, with `main` pushed and green, tag it: `git tag -a v0.2.0 -m "Net Controller 0.2.0"` and `git push origin v0.2.0`.

## Third parties

The list of Windows telemetry addresses comes from [WindowsSpyBlocker](https://github.com/crazy-max/WindowsSpyBlocker), under the MIT license ([text](crates/controller-win/src/firewall/LICENSE-WindowsSpyBlocker)). Net Controller does not have a license of its own yet: it is an open decision in the plan.
