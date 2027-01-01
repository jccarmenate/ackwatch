# User guide

Everything Ackwatch does, tab by tab, and what to know before relying on it. For a short tour, see the [README](../README.md).

- [Downloading and opening it](#downloading-and-opening-it) · [Installing it](#installing-it) · [Updating and removing it](#updating-and-removing-it)
- [Finding your way](#finding-your-way)
- [With and without administrator](#with-and-without-administrator)
- [On-screen speed](#on-screen-speed)
- [Processes](#processes) · [Connections](#connections) · [Ports](#ports) · [Packets](#packets) · [Usage and quotas](#usage-and-quotas) · [History](#history) · [Firewall](#firewall) · [Network](#network) · [Alerts](#alerts)
- [Windows service](#windows-service)
- [What it keeps and what it sends](#what-it-keeps-and-what-it-sends)
- [Known limits](#known-limits)

## Downloading and opening it

Download the `.zip` only from [Releases](https://github.com/jccarmenate/ackwatch/releases), extract it and open `ackwatch.exe`. It can be in any folder, and the first time it offers to [install itself](#installing-it).

- **The program is not signed yet**, so Windows cannot say who made it. *Windows protected your PC* appears the first time: *More info*, *Run anyway*. As administrator, the prompt says *Unknown publisher*.
- **To check the download**, compare what this says with the `sha256` that GitHub shows next to the file. If they are not the same, do not open it:

  ```powershell
  Get-FileHash .\ackwatch-*.zip
  ```

- **The file ending in `.sig`**, next to it, is for Ackwatch to [update itself](#updating-and-removing-it): there is no need to download it.
- **With Smart App Control on**, which some computers with Windows 11 have, Windows does not let it open and offers no way around. Do not turn that protection off for this: wait for a signed version.
- GitHub builds it from the code of its version: [how](https://github.com/jccarmenate/ackwatch/actions/workflows/release.yml). The `licenses` folder says what goes inside.

## Installing it

The first time it opens it offers to install itself, and later there is a button for it in *Settings*. Windows asks for permission, and then:

- Ackwatch is in `Program Files\Ackwatch`, in the Start menu and, if you tick it, on the desktop, for all the accounts of the computer. It opens from there, and the file you downloaded can be deleted.
- **It opens when the computer starts**, if you leave it ticked: hidden next to the clock, as administrator and without asking, when an administrator signs in. Other accounts open it by hand. It is changed in *Settings*, as administrator. With the firewall on it always opens, to be able to ask you about new programs.
- The rules, settings, usage and history you had are kept.
- If you open another copy later, an older one only opens the installed one, and a newer one offers to update it. Copies from before 0.4.8 do not know about this: delete them.

*Use it without installing* does not ask again. Without installing it, it only opens with the computer if the firewall is on.

## Updating and removing it

**From the program**, since 0.3.6: *Settings*, *Look for new versions*, asks GitHub once a day, and *Look now*, right away. The first time it opens it asks whether to do it. When there is one, a notice in the window says so, with *What is new* and *Update*, which downloads it, puts it in the place of the old one and restarts Ackwatch. Nothing is installed without pressing it.

- It only takes what carries the signature of Ackwatch, made with a key that is not in GitHub. This is not the signature that Windows asks for, so the first download still gives its warning.
- If the program is in a folder that only administrators can change, such as `Program Files`, restart as administrator first.
- If anything fails, the version you had stays, and it says why. With the firewall on, it keeps working while Ackwatch restarts.
- Pressing *Update* updates the program that is open. If it is not installed and you also have it in another folder, that one is still the old one: do not open it, or it will put its version back in `Program Files\Ackwatch`.

**By hand**, if it is installed, open the new `ackwatch.exe` and say yes. If it is not, exit from the icon next to the clock, put the new `ackwatch.exe` in place of the old one and open it as administrator: that also updates the copy of the firewall. With the service on, it offers to update it. Nothing of what was saved is lost.

### Coming from Net Controller

That is what Ackwatch was called until 0.3.6. That version says there is a new one, but cannot install it: this once, it is by hand.

1. *Exit* the old one, from the icon next to the clock. While it is open, opening Ackwatch only brings the old one to the front.
2. Download Ackwatch and open it. The settings come along.
3. In *Settings*, restart as administrator. The rules, the usage, the history, the service and the opening with Windows come along too. Until then they are read from where they were, and what was blocked stays blocked.
4. Delete `net-controller.exe` and do not open it again: it would not find the rules.

Only what is really ours is moved: a folder, a service or a task of another program with that same name stays as it is. If a folder is in use and cannot be moved, everything goes on working from `Net Controller`, and it is tried again the next time.

### Removing it

In the installed applications of Windows, *Uninstall*. Or, as administrator, *Settings*, *Remove Ackwatch from this computer…*. Both do the same: it asks first, and then it closes and removes the firewall with everything it blocks, the service, what opens it when Windows starts, its shortcuts and its copy in `Program Files`. **Do not just delete the program**: the firewall would go on blocking, with nothing to turn it off.

- What you saved (rules, settings, usage and history) stays, in case you come back, unless you tick the box to delete it too. That cannot be undone.
- At the end it says what is left. The `ackwatch.exe` you downloaded cannot delete itself: delete it yourself. If the one open was the copy in `Program Files`, Windows deletes it when it restarts.
- What you exported or captured to other folders is yours and stays. So do the settings of other Windows accounts: they are in their `%APPDATA%\Ackwatch` and `%LOCALAPPDATA%\Ackwatch`.
- If something could not be removed, it says why, and what was saved is still there: open Ackwatch and try again.

If you had already deleted it and something is still blocked, download it again, open it as administrator and remove it from there.

## Finding your way

- **Search** (Ctrl+F) looks for a name, PID, address, port, domain or service. [By fields](#searching-by-fields), it looks in one thing only.
- **Choosing a row** shows its program in the panel on the right: its data, its firewall rule, its connections and its traffic. A double click or Enter also takes the keyboard there, and Esc closes it. With nothing chosen, the panel sums up the computer: its way out to the Internet, the ports visible from the network and the firewall. *Panel* hides it. In the [firewall](#deciding) it shows what can be done with the program.
- **Several rows** are chosen with Ctrl, one by one, or with Shift, from the last one chosen to the one clicked, among those loaded: a screen or two. With the keyboard, Shift and the arrows, or Ctrl+A for all of them, up to 5,000.
- **Right click** on a row, the Menu key or Shift+F10: its details, its connections, its packets, its folder, copy, and, if the firewall is on, block it or write a rule for a connection.
- **Close the connection**, in the menu of a connection, cuts it after asking. It needs administrator, and Windows only does it with TCP over IPv4. The program may connect again right away: to prevent it, block it in the firewall.
- **End the process**, in the menu of a process, a connection or a port, and in the panel, closes it at once after asking: whatever it has not saved is lost, and it cannot be undone. It ends that process only, not those it started, and some programs open again by themselves. If there are Windows services in it, it says which ones stop. Those of other users and of Windows need administrator, and some cannot be ended even then. Ackwatch does not end itself, nor what Windows cannot do without.
- **Look up in VirusTotal** and **See whose it is**, in the same menu, open that page in the browser with the address of a connection, a conversation or a program of the firewall.
- **Columns:** a click on a header sorts, dragging its edge changes the width and a double click on the edge puts them back.
- **Export to CSV** saves everything the search matches, not only what is in view, with your region's separator so that Excel opens it in columns.

| Keys | What they do |
| --- | --- |
| Ctrl+1 to Ctrl+9 | Change the view |
| Ctrl+F | Search |
| Ctrl+C | Copy the row |
| Shift+Up or Shift+Down | Choose several rows |
| Ctrl+A | Choose all the rows |
| Delete | In Alerts, remove the chosen ones from the list |
| Enter | Go to the panel of the chosen row |
| Esc | Close it |
| Menu or Shift+F10 | Menu of the row |

### Searching by fields

Plain words look everywhere, so `80` also finds the PID 8080. With the name of a field and a colon, the search looks in that one only:

| Write | To see |
| --- | --- |
| `pid:1234` | That process, and not 12345 |
| `port:443`, `port:8000-9000` | That port, or those between the two |
| `ip:192.168.1.20`, `ip:10.0.0.0/8` | That address, or that network |
| `program:chrome` | Programs with that in their name |
| `site:example` | Sites with that in their name |
| `issue:repeated` | In Packets, those with that [issue](#packets) |
| `country:germany`, `owner:"Google LLC"` | Where the other end is and whose it is, with the [lists of addresses](#connections). In History, the country only, and `country:local` for the local network |
| `list:yes` | What is in a network with a [bad reputation](#connections) |

Several go together and all must match: `program:chrome port:443`. A dash in front leaves out: `port:443 -program:chrome`. The fields also work in Spanish: `puerto:`, `programa:`, `sitio:`, `país:`, `dueño:` and `lista:`. Not every table has them all: when it lacks one, it says so.

**Closing the main window** leaves the on-screen speed and the icon by the clock running. With the on-screen speed hidden, the program ends, unless it opens when the computer starts, the firewall is on or, without the service, there are quotas to count: then it stays in the icon, and *Exit* there ends it. Opening Ackwatch again brings the running one to the front.

## With and without administrator

| | Without | As administrator, or with the [service](#windows-service) |
| --- | --- | --- |
| Processes, connections and ports | Yes | Yes |
| Total speed | Yes | Yes |
| Bytes and speed of each program, RTT and retransmissions | No: Windows does not give them | Yes |
| Domains | Those Windows remembers for the address, in gray | The one each program asked for |
| Usage, quotas and history | Not counted | Counted |
| Alerts | Not watched | Watched |

*Restart as administrator* turns them on. With the service on, the window does not need administrator, except for the history, the alerts, the command lines and changing anything.

## On-screen speed

A small window, always on top, with the total speed and the application using the most. Clicks go through it.

*Edit…*, next to it in Settings, or *Edit the on-screen speed…*, in the icon by the clock, chooses what it shows, its size, its background and how opaque it is, and its place: a corner, or wherever you drag it while that is open, also on another screen. If that screen is unplugged, it goes back to its corner. It is hidden from the icon or from Settings.

It is not visible over games in exclusive full screen. If something leaves it behind the other windows, it goes back on top in about a second.

## Processes

First, what used the network the most in the last minute. The buttons above show all of them, or the tree of who started whom. Each program shows its speed and bytes, its signature, its user and the services it hosts.

## Connections

It starts with those to the Internet; the buttons above show the local network, this computer or all. Each one says its state, its RTT and retransmissions, and how long it has really been open.

- **Domains:** as administrator, the name each program asked Windows for. Otherwise, in gray, one that Windows remembers for that address: several sites can share it, so it may be another. Browsers that resolve names on their own, or a program that connected before Ackwatch opened, may have none.
- **Country and owner** of each address, also in the conversations of Packets and in the firewall's notice. They need a list that *Settings* downloads when you ask (12 MB, from [DB-IP](https://db-ip.com)); a new one comes out every month. The addresses are looked up on this computer. The country is approximate, and the owner is that of the network: a site behind Cloudflare says Cloudflare.
- **Bad reputation** marks an address whose network is on [DROP](https://www.spamhaus.org/drop/), a list by The Spamhaus Project of networks run by criminals. It is also in the conversations of Packets and in the firewall's notice. *Settings*, *Mark them and tell about them*, turns it on; from then on the list (about 100 KB) is downloaded once a day, until you turn it off. It blocks nothing. The list is short on purpose: **not being on it does not mean that an address is safe**.

If another firewall is on, such as simplewall, it has to let Ackwatch out to download the lists and to look for new versions.

## Ports

The ports that are listening, and who can reach each one. Pointing at it says why:

| Reach | What it means |
| --- | --- |
| **Visible from the network** | A rule of Windows Firewall lets it through, or that firewall is off |
| **From some addresses only** | The rule lets some through only: almost always, those of your local network |
| **Visible, perhaps blocked** | It listens on the network, and the rules do not say clearly whether it is blocked. Without administrator there are more of these, since Windows does not say which program some of them are |
| **Blocked by Windows** | No rule lets it through, or one forbids it |
| **This computer only** | It does not listen on the network |

It is what Windows Firewall says, read every 30 seconds and never changed. simplewall, the antivirus and other firewalls, Ackwatch's included, are not looked at. With two networks at once, the most open one counts.

**"Why can't I use this port?"** Search for its number: it says whether it is free, who has it or whether Windows reserves it.

## Packets

It captures what goes in and out through the chosen adapter, or from this computer to itself, and says whose each packet is. There are two ways:

| | With [Npcap](https://npcap.com/#download) | Without it |
| --- | --- | --- |
| Administrator | Not needed | Needed |
| *Capture only…* | Yes | No |
| What this computer sends to itself | Yes | No |
| Packets show | At once | Up to a second later |
| At the same time as other programs | Yes | No: only one capture fits in the whole of Windows. If another program has it, Ackwatch leaves it alone and says so |

If Npcap is installed, it is the one used. Without it, *without Npcap* in the tab reminds you of these limits. It has been tried on Windows 11, not on Windows 10.

1. Choose where to listen and press *Capture*. In *Capture only…* you can say what to keep: see below. The list follows the new packets until you choose one.
2. Below is what it says, field by field; pressing a field marks its bytes, and pressing a byte, its field. Pointing at a byte says what it is.
3. The search also looks at what each packet says: `dns example`, `chrome 443`.

- **The site**, in the first packet of an encrypted conversation: *Client hello example.com* or, over HTTP/3 (QUIC), *Initial example.com*. It is only there if the capture saw the conversation begin. A site can hide its name (ECH), and then it is that of whoever is in front of it, such as Cloudflare.
- **Follow the conversation**, with a right click on a packet or a double click on a conversation, leaves only its packets in the list and shows below what each side said, in order, as text or as bytes. If it is encrypted it cannot be read, and the site is shown if it was seen.
- **Conversations**, **Programs** and **Protocols**, next to *Packets*, add up what was captured: how many packets, how much was received and sent, and for how long. The search, the order and *Export to CSV* work the same.
- **Issue** says what goes wrong, only over TCP, and pointing at it explains it. In *Conversations*, *Repeated or lost* adds up the first two: order by it to see the worst.

  | Issue | What has happened |
  | --- | --- |
  | **Repeated** | It had already been sent: it was lost, or the confirmation took long |
  | **Gap before** | There is a gap: it was lost, it comes out of order or it was not captured. If this capture itself missed packets, it says so and it is not added up |
  | **No answer** | It asks again for a connection that nobody answers |
  | **Refused** | The other side does not accept the connection |
  | **Cut off** | It ends the connection at once. Some programs always do it when they end |

  In doubt it says nothing. A few of them are normal, above all on Wi-Fi.
- **Colors.** A packet with an issue goes on amber, unless it was this capture that missed something. To see where something is without hiding the rest, write a search and press **Highlight**: up to three at once, each with its color and its number in the row. Press one to go to the next packet it finds after the chosen one, and × to remove it. A row found by several has the color of the lowest number. They are forgotten on closing.
- **Chart** shows, above the list, how fast it went at each moment, down and up, and below it how many packets were repeated or lost. Point at a bar for its figures; press it, or go through them with the arrows and press Enter, and the list goes to that moment. It is about what the list has, so it follows the search and the conversation. What does not say which way it went, as in some files, is gray. There are at most 120 bars: in a capture of hours each one is of minutes, and a cut of a second may not show. In a long capture on disk, it draws the part in view.
- **Capture only…** keeps what passes a filter, and so more time of it fits. It is written in the [language of pcap](https://www.tcpdump.org/manpages/pcap-filter.7.html): `port 443`, `host 192.168.1.1`, `udp and not port 53`. The arrow next to it has examples. The name of a site after `host` is looked up once, when starting. What does not pass cannot be got back. It does not know programs: for that, the search.
- **Save to disk** is for long captures: what no longer fits in memory goes to pcapng files in the folder you choose, up to 1, 5 or 20 GB, and when it stops the rest is saved too. Then *Previous part* and *Next part* go through it from beginning to end; the list, the search and the sums are about the part in view. At the limit, the oldest files of that capture are deleted, and never others. If the disk fails or is nearly full, it says so and goes on in memory. The files include the contents and are not deleted by themselves. It is off each time Ackwatch opens.
- **Save…** writes all of them to a pcapng file, with each program as a comment. It includes the contents, so be careful who you give it to. What has not been saved is only in memory: before quitting, restarting as administrator, turning the service on or off, or opening another capture, it asks.
- **Open…** reads a saved capture, from Ackwatch or from another program (pcap or pcapng), also without Npcap. Those saved here keep the program of each packet. If it does not fit, the beginning is opened and it says so.

**What is captured stays in memory**, contents included, until it is cleared or Ackwatch ends: the last 300,000 packets or 256 MB, about 20 seconds at 100 Mbit/s. With *Save to disk*, what no longer fits goes to files. While it captures, the status bar says so on every tab, and closing the window stops it.

## Usage and quotas

What each application has used today and in the last 30 days, also with its processes closed. It only counts while Ackwatch is open as administrator, or always with the [service](#windows-service). Traffic that never leaves the machine is not included. Applications are told apart by file name, so an updated one is still the same.

- **Quota…**, with an application chosen or with a right click on it: on reaching so many MB or GB, received plus sent, today or in the last 30 days, it tells you once. If you ask for it and the firewall is on, it also blocks the program until there is room again, whatever you had decided about it, which does not change.
- **When quotas count:** while Ackwatch is open as administrator, or always with the service. With the service, a block works with the window closed, but the notice needs it open as administrator. Without it, a block that is in place stays if Ackwatch is closed, and is lifted when it opens again.
- **Windows services** only tell: they share a program and cannot be blocked one by one.
- **Do not count** is for a VPN that shows what the others use as its own: one that is not recognized, or what was counted before 0.2.20. It stays in the list without figures, its quota does nothing and the on-screen speed does not name it as the one using the most. *Count it again* brings back what it had used before; what it used meanwhile is never known.

## History

Who each application has connected to, at what hour, how many times and how much it used, going back a year: a day, 7 days, 30 days or all of it, by connection, by application, by destination or by country. Each bar is an hour, a day or a week, and choosing one goes into it.

- The site is the one Connections shows, so it may be a guess.
- **Countries** says how much of the whole went to each one. Search for `country:germany` in the other lists to see which programs and sites it was. It needs the list of countries, and is noted since version 0.2.36: what was there before is *Not noted*. An earlier version cannot read the days with countries, and sets them aside without deleting them.
- What stays inside the machine and the applications marked *Do not count* are left out.
- A day with more than 20,000 different places adds up the rest as "other destinations".
- It is noted only while Ackwatch is open as administrator, or always with the [service](#windows-service). *Keep history* turns it off and *Delete…* removes it all.

It keeps who, where, when and how much, never what was said.

## Firewall

Off by default. It is turned on from its tab, as administrator. From then on **no program connects without permission**.

**What is decided stays** until you change it: with Ackwatch closed, after restarting the computer, and after turning the firewall off and on. With it off, the list and the rules can be prepared too, and hold once it is turned on. The only decisions that go by themselves are those of programs that no longer exist.

### Before turning it on

- **With a VPN, allow the VPN first:** until then nothing connects and no names are resolved.
- **Alongside simplewall**, each program needs permission in both. The tab shows ⚠ simplewall while it is active.
- In full screen the notice does not appear: it stays in the tab.
- **Do not just delete Ackwatch**: [remove it](#removing-it), because the filters stay in Windows. If something goes wrong, this takes them away without opening the window (if Ackwatch is open, it notices within a minute; the service stops by itself while it is done):

  ```powershell
  & "$env:ProgramFiles\Ackwatch\ackwatch.exe" --turn-off-firewall
  ```

  Versions before 0.3.0 only know it as `--desactivar-cortafuegos`, which still works. Before 0.3.4, close Ackwatch first, also next to the clock: it would turn it on again.

### Coming from simplewall

*Import from simplewall…* appears if it is on this computer, and needs administrator. Choose its `profile.xml`, which is usually in `%APPDATA%\Henry++\simplewall`: it says how many programs it would allow and block, and does nothing until you confirm.

- What you have already decided here does not change, and nothing is touched in simplewall.
- What had no permission and was silenced there is blocked. What had no answer is left out, and asks when it tries.
- Programs that no longer exist, services, Store apps, permissions with an end and the rules you wrote there are left out. The boxes of its Windows rules are not brought either: look at *Windows rules*.
- Any program of your account can write in that file, so go through the list before turning the firewall on.
- With both firewalls on, each program needs permission in both. Once you have checked that Ackwatch blocks and allows what it should, turn simplewall's filters off from simplewall itself.

### Sounds

*Settings*, *Sounds of the notices*, *Choose…* gives a sound to each kind of notice: a program that wants to connect, a used up quota and an alert. They come with Windows, *Silence* is one of them, and *Listen* plays it again. The notice appears all the same, and its sound ends with it.

### Deciding

- The first time a program tries, a notice appears with its name, who signed it and where it is going: Allow, 1 hour, Block or Later. It also warns if the signature is not valid, or if nobody signs it and it is called like another program you already knew. It is blocked until you answer: with no answer in a minute it stays so, and it asks again if the program tries after 15 minutes.
- The tab shows who is waiting, who has permission and who does not, and how many times each has tried.
- **Choosing a program** opens its panel on the right, with *Allow*, *Allow for 1 hour* and *Block*: the one that holds now is marked, and a click changes it. It also says why an allowed program does not connect, its hours, and where it last tried to go. The arrows go to the next one with the panel open; × or Esc closes it. A right click on the row does the same. With several chosen, what you press goes for all of them.
- ***Forget*** deletes the decision: the program stays blocked and asks again.
- **The light** says it at a glance: green gets through, red does not, and amber waits for your answer. A program that is allowed goes red while its quota is used up or its hours block it. One named by any of [your rules](#my-rules) in force goes amber too, with *your rules go first*: they may hold only for some sites or ports. With the firewall off, it says what would happen once on.
- **Allow for 1 hour** wins over everything else: the decision, the quota and the hours. Then all of that holds again; if nothing was decided, it asks again when the program tries. It also ends if Ackwatch is closed, or its service stops: nobody would be there to end it. If the power goes out it lasts until Ackwatch opens again.
- **Hours…** blocks a program from one time to another on the chosen days, even if it is allowed, and also cuts what it is downloading. They may end the next day: the day is the one when they start. They go by file name, so they hold for every version, and *Forget* does not remove them.

### My rules

They go beyond one program: which programs (`chrome.exe`, `C:\Games\*`), to where (`10.0.0.0/8`, `example.com`), through which ports or adapter, from which account and at what time. What is left empty does not count.

They are looked at in order, and the first one that fits decides over the decision, the hour, the quota and the hours. Only the Windows telemetry block and the connections inside the machine are out of their reach.

**A site in a rule** is known by the addresses this computer has already asked for. The first connection may slip through before the rule reaches it, other sites at the same address are affected too, and a browser that resolves names on its own (DNS over HTTPS) hides them. Ackwatch has to be open, or its service on, to learn new ones; those it already knows are kept. Those names come from what programs ask Windows, and a program can lie: a rule that **allows** by site is not a safe barrier on its own, so name the program in it too.

### What it does on its own

- It also blocks with Ackwatch closed and while Windows starts. When turned on, Ackwatch copies itself to `Program Files\Ackwatch` and opens by itself, hidden, when an administrator signs in.
- The hours, of a program or of a rule, are checked every minute, and only while Ackwatch is open or its service is on: otherwise, whatever was in place stays.
- Every hour, programs that no longer exist are removed. If one updates and moves to another folder, the new version inherits the decision, as long as the same company signs it and the path only changes in its numbers. Anything on a USB or network drive is not removed; if the drive was not there when Ackwatch started, the first attempt of an allowed program fails, and the next ones go through.
- What Windows needs for the network comes allowed; Windows Update does not. This is changed in *Windows rules*.

## Network

- The adapters, their DNS servers and which one leads to the Internet.
- The proxies configured in Windows, for services, in environment variables and by Chrome or Edge policies. Those set inside a program, such as Firefox's, are not read.
- Which proxy Windows would use for an address.
- On request, which programs on this machine answer as a proxy.

***Where does it fail?*** goes through the way to the Internet and stops at the first thing that does not work, with what to do about it:

| It looks at | And tells when |
| --- | --- |
| Adapter | None is connected |
| Address | The network has not given one |
| Router | It does not answer, or there is none |
| Internet | It is not reached, or a firewall or a VPN of this computer does not let Ackwatch out |
| Names (DNS) | The servers do not answer |
| Sign-in page | The network wants you to sign in first, as in hotels |
| Proxy | The configured one does not answer |

***Route and losses*** measures every second who goes between you and an address, how long each one takes and how much is lost, until you stop it or close the window. That one in the middle loses or does not answer is not a fault if the next ones do. When ping cannot get out, and always over IPv6, only the destination is measured, by connecting to its port 443.

***Compare name servers (DNS)*** asks for a site to the servers of your adapters and to 1.1.1.1 (Cloudflare), 8.8.8.8 (Google) and 9.9.9.9 (Quad9), all at once. The time is the middle one of three questions. If yours says that a site does not exist, or gives an address that leads nowhere, and Cloudflare or Google do give it, Ackwatch says so. Quad9 may not give a site by itself: it leaves out those it takes as dangerous. It asks without encryption, as Windows does unless told otherwise, so some networks answer in place of the public ones.

***Port and certificate of a machine*** connects to one address and port at a time, such as `example.com:443`, and reads the certificate it shows:

| It says | What it means |
| --- | --- |
| It is that of the site, and somebody Windows recognizes vouches for it | What is usual |
| A certificate installed in this machine vouches for it | An antivirus that looks inside the web, a company, a debugging tool or whoever installed it can read that connection. It is normal on the internal pages of a company |
| This machine does not know who signs it | Usual in routers, printers and other devices that sign their own. On a public site, do not go on |
| It is for another name, or out of date | The site is badly set up, or it is not the one you wanted |

It does not ask whether a certificate has been revoked. One from somebody unknown may take about 8 seconds, because Windows looks for who signs it.

**Wi-Fi**, in its adapter: signal, band, channel and speed. *Look for networks around* counts how many share your channel. From version 24H2 of Windows 11 that needs the permission to use the location, and there is a button to open it; the rest is shown without it.

## Alerts

What was not as usual, in the last 30 days. Each alert says how much it matters, with a colored light and a word. **Only the critical ones show a card in the corner**, with *Block* (if it is about a program and the firewall is on), *See* and *Got it*. The number on the tab counts those not seen that are critical or to review.

| | What it is |
| --- | --- |
| **Critical** | A program connects to a network with a [bad reputation](#connections). One whose signature is not valid connects for the first time, or one that nobody signs and is called like another you already knew, in another folder. A port to use this computer from another is opened: SSH (22), Telnet (23), Remote Desktop (3389), VNC (5900) or the remote commands of Windows (5985 and 5986). The proxy is set or changed. DNS servers set by hand, or a name in `hosts`, lead to the Internet |
| **To review** | A program that nobody signs connects for the first time, or opens any other port to the network. Heavy use. DNS servers or names in `hosts` that lead to your own network |
| **Usual** | A signed program connects for the first time, or opens a port. The proxy is removed. Names in `hosts` that lead nowhere |

The latest one is on top, under its day, and those not seen have a bar on their left. Choose one to read beside the list why it matters and **what to do**, with the buttons to do it: block or allow its program in the firewall, or remove the alert. *More…* stops telling about the program or opens its folder. Below them are when it was, who signs the program, where it connected and whether its ports are still open. In a narrow window all that goes below the list. The buttons above the list leave only the critical ones or those to review.

- **To clear the list**, *Clear list* removes what is showing, also after a search. The critical ones stay, unless you choose *Critical* first. *Remove from the list*, or the Delete key, removes the chosen ones. *Undo* brings them back until you leave the tab. What was already told is not told again.
- **Several at once:** choose them with Ctrl, with Shift, with Shift and the arrows, or all of them with Ctrl+A. The buttons say how many they are about to change.
- **Do not tell about this program** also removes the alerts it already had, and does not tell even about what is critical. *What is watched…*, above the list, brings it back.
- `svchost.exe` cannot be blocked from here: most services of Windows, like updates, would lose the network. For other parts of Windows, like `lsass.exe`, it asks first.

| It tells when… | And not again |
| --- | --- |
| A program connects to the Internet for the first time | Even if it is updated. Another one with the same name in another folder is told |
| A program connects to a network with a [bad reputation](#connections), if that list is turned on | For that program and that network |
| A program opens a TCP port that can be reached from the network. One that Windows Firewall blocks is told if it stops being blocked | For that program: its next ports are added to the same alert. Those to use this computer from another always tell, once for each port |
| A program uses three times its daily average, and at least 500 MB. It has to have been seen on three other days | Until the next day |
| The proxy of Windows changes | Until it changes again |
| Somebody sets other DNS servers by hand on an adapter. Those that each network or a VPN gives do not count | For those servers on that adapter |
| A name appears in the `hosts` file of Windows, or one starts leading to another address of the Internet | For that name and that address |

- **For the first 24 hours it only learns** what is usual on this computer, and only tells about networks with a bad reputation.
- It only watches while Ackwatch is open as administrator, or always with the [service](#windows-service). The card needs it open as administrator: what happens meanwhile is in the list, with its number on the tab.
- DNS servers and the `hosts` file decide where each site is, so they are a way of taking you to a fake one. Which program changed them is not known, and neither is a change made inside the router. What there is the first time, and during those 24 hours, is taken as good. In a `hosts` file with more than 5,000 names, only those that lead to the Internet are told.
- What is new is marked until you leave the tab. The critical ones, until you open them.
- *What is watched…*, above the list, turns each kind on or off.
- A critical alert that depends on who signs the program waits for that to be checked.
- With the firewall on, a program it has already asked about goes to the list without another card. In full screen there are no cards either.
- An alert is not a verdict: most first connections are of programs you have just installed. Who signs it and where it connects are there to tell.

## Windows service

Off by default. *Settings*, *Keep counting with the window closed*, turns it on and off, as administrator. From then on usage, quotas, history, alerts and the firewall's own chores work from the moment Windows starts, before anyone signs in and with no window open. The status bar says *Service on*.

- It is the same program, copied to `Program Files\Ackwatch`, as the service `Ackwatch`. If it fails, Windows starts it again in 5 seconds.
- **Without administrator**, the account that turned it on sees everything except the history, the alerts and the command lines of the processes, which may carry passwords, and changes nothing. That also goes for any other program of that account: Windows says which user asks, not which program. Other accounts see what they would without the service.
- **Packets** and **Network** are still done by the window: the service never opens a capture, nor a file that someone asks it for.
- **Notices**, of the firewall, of the quotas and of the alerts, need a window open as administrator: a service cannot show them.
- **Updating:** a newer Ackwatch says that the service is of another version and offers to update it.
- **Turning it off** removes the service and leaves what it counted. If the window does not open, `sc.exe stop Ackwatch` and `sc.exe delete Ackwatch` do the same, as administrator.

## What it keeps and what it sends

Nothing leaves the machine, with these exceptions, all of them when you ask or once you turn them on:

- **Which proxy an address would use:** if the network gives instructions (PAC), Windows may download them.
- **The list of countries and owners**, which is downloaded whole from db-ip.com.
- **The list of networks with a bad reputation**, if you turn it on: it is downloaded whole from spamhaus.org once a day.
- **Whether there is a new version**, if you turn it on or press *Look now*: it asks api.github.com. Only *Update* downloads it, from github.com.
- ***Look up in VirusTotal*** and ***See whose it is***, which open virustotal.com and bgp.he.net with that address.
- ***Where does it fail?*** connects to 1.1.1.1 (Cloudflare) and, if it does not answer, to 8.8.8.8 (Google), or to their IPv6 addresses if there is no IPv4, without saying anything to them, and asks Microsoft for `www.msftconnecttest.com/connecttest.txt`, the page Windows uses for the same thing.
- ***Route and losses*** sends pings to the address you write, or connects to it, and asks your DNS servers for the names of those on the way. None of this is kept.
- ***Compare name servers (DNS)*** sends the name you write to your DNS servers, Cloudflare, Google and Quad9. Your network and whoever takes you to the Internet can see it too.
- ***Port and certificate of a machine*** asks your DNS servers for the name you write, connects to it and asks it for the header of its first page, through your proxy if there is one. Windows may ask whoever signs the certificate for the ones missing in the chain. Neither of the two is kept.

On the machine, in `Program Files\Ackwatch`:

| What | Where | Who can read it |
| --- | --- | --- |
| What each application has used per day, its quota and whether it is counted, without where it connected | `usage.json` | Every user of the machine |
| What the firewall allows and blocks, your own rules, the programs waiting for an answer with where each one last tried to go, and the addresses of the sites that your rules name | `decisiones.json` and its copy, `decisiones.copia` | Every user of the machine |
| The history | `history` | Only administrators, since it covers every user of the machine |
| The alerts of the last 30 days, the programs, networks with a bad reputation, ports, DNS servers and names of the `hosts` file already known, and what is left out | `history\alerts.json` | The same |

What you choose in *Settings* is kept for each user, in `%APPDATA%\Ackwatch`. The lists of countries and owners go to `Program Files\Ackwatch` as administrator, and otherwise to `%LOCALAPPDATA%\Ackwatch`.

If the power goes out, or the service is killed, up to 5 minutes of history and one of usage are lost. What was already saved stays whole.

If `usage.json` is damaged all the same, a message says so and it starts from scratch: the quotas, the programs that are not counted and whether the history is kept have to be set again. The damaged file stays next to it, as `usage.dañado`.

If Ackwatch cannot open or breaks, a message says why, and the last error stays in `%LOCALAPPDATA%\Ackwatch\error.txt`. It is not sent anywhere.

## Known limits

- **With a VPN on**, what goes through it is counted in each program and not again in the VPN's, whose connection is marked *Carries the VPN*. The connection is recognized because the VPN gives its server a route of its own in Windows; one that does not, such as WireGuard's own program, may still show it twice: use *Do not count*. When the VPN has just connected it may take 5 seconds to notice. The total comes from the physical adapters, with headers and encryption, so it is somewhat more than the sum of the programs. In Packets, the VPN's adapter shows the packets of each program; the physical one, only those of the VPN, encrypted.
- **Ports** leaves out some rules of Windows Firewall: those for wireless screens, sharing with who is near and Teredo, and those that block only one account. If an organization manages the firewall, it does not say whether a port is blocked.
- **In Packets**, a connection that lasts less than a tenth of a second may be left without a program, mostly between programs of this computer. Encrypted contents are not decrypted. At most the first MB of a conversation is shown. Captures of Wi-Fi in monitor mode, or of "any" adapter on Linux, open but are not understood.
- **As administrator, it does not save in a redirected folder** (a junction made without administrator) nor open captures from one, since any program could use it to have protected files changed. Choose the real folder. The rules that name a program that way do work.
- **The program is [not signed](#downloading-and-opening-it) yet.**
