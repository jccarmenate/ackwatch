# Changes

What is new in each version. What is left is in the [action plan](docs/action-plan.md).

## 0.4.13 — unreleased

- **The on-screen speed no longer stays behind the other windows.** Something could leave it below them for good, as if it had disappeared. Now it goes back on top by itself in about a second, and so do the cards.

## 0.4.12 — 2026-12-30

- **The Alerts tab is simpler.** Each alert is one row, under its day, with what happened, and the usual ones are in gray. What to do about the chosen one is beside the list, with its buttons, and no longer below. In a narrow window it is still below.
- **The cards on the screen are about half as big**: only who it is, who signs it, where it goes and the buttons.
- The programs you do not want to be told about are now in *What is watched…*.
- The list of alerts no longer has columns to sort by: choose *Critical* or *To review*, or search.

## 0.4.11 — 2026-12-30

- **The alerts can be cleared.** *Clear list* removes those showing, and the Delete key or *Remove from the list*, the chosen ones, with *Undo*. The critical ones stay until you remove them on purpose. What was already told is not told again.
- **One alert per program, and not one for each port.** Its ports are added to the same alert, and if the program is signed it is *Usual* and does not count in the number of the tab. Those to use this computer from another are still told one by one. The alerts you already had are put together too, and Ackwatch no longer tells about itself.
- **Each alert says what to do**, when it was, who signs the program, the address it connected to and whether its ports are still open. The buttons to do it are below: block, allow, stop telling about it, open its folder or remove the alert.
- **What you do goes for all the chosen alerts**, and the button says how many they are. Until now it was only done with one. *Block*, with the right click, does the same in every list. Shift with the arrows and Ctrl+A choose several rows with the keyboard, in every list.
- **The latest alert is on top**, and *See*, in the card, opens the one it was about. Leaving the tab no longer marks as seen the critical ones you did not open.
- **Fixed: the panel could go on talking about, and blocking, an alert that was no longer in the list** after searching or choosing only the critical ones.
- **Fixed: the right click blocked `svchost.exe` without asking**, which leaves most services of Windows without network. Now it cannot be done, and other parts of Windows, like `lsass.exe`, ask first.
- *Do not tell about this program* also removes the alerts it already had.

## 0.4.10 — 2026-12-30

- **Installing Ackwatch no longer loses the packets that were not saved.** Like everything else that closes the window, it asks first.
- **A new version left for later is told again the next day**, also if Ackwatch has stayed open all along. Until now it was not told again, nor any later one, until it was restarted.
- **If Windows does not let it open when the computer starts, it is still in the Start menu.** Installing it stopped there, without the shortcuts and without being able to try again.

## 0.4.9 — 2026-12-30

- **Choosing a program in the Firewall tab opens its panel**, with *Allow*, *Allow for 1 hour* and *Block* and the one that holds now marked, and why it does not connect if it is allowed: its quota, its hours or one of your rules. The five buttons above the list, which did not say what the program had, are gone. The arrows go down the list with the panel open, to decide one after another.
- **The right click does the same** next to the mouse. In that tab, *Look up in VirusTotal* and *See whose it is* did nothing; now they open their page.
- **Shift chooses from one row to another**, in every list. What is decided goes for all the chosen ones.

## 0.4.8 — 2026-12-30

- **It installs itself.** The first time it opens it offers to. Windows asks for permission once, and then Ackwatch is in `Program Files`, in the Start menu and among the installed applications of Windows, from where it can be removed too. The download is the same as always, and it still works without installing it.
- **It opens when the computer starts**, hidden next to the clock, without the firewall having to be on: chosen when installing it, or in *Settings*. For administrators only.
- **An older copy no longer takes the place of the installed one**: opening it opens the installed one. A newer copy offers to update it.

## 0.4.7 — 2026-12-30

- **Alerts say how much they matter**, and only the critical ones appear on the screen. Until now installing a well known program interrupted as much as a program in disguise. The rest is in the list: those *To review* count in the number of the tab, and the *Usual* ones do not.
- **Block from the alert**: the card has *Block* when it is about a program and the firewall is on.
- **The Alerts tab says why each one matters** and what to do, when you choose it, with the buttons to block or allow its program. It can show only the critical ones, or those to review. What is watched is now in a button of its own.
- **The firewall's question is clearer**: it says that the program is blocked until you answer, and warns if its signature is not valid or if it is called like another program you already knew.

## 0.4.6 — 2026-12-30

- **What another program keeps under our earlier name is left alone.** A folder called `Net Controller`, or a service or a task with that name, was taken for ours without looking inside, and removing Ackwatch could have deleted it.

## 0.4.5 — 2026-12-30

- **MSI Afterburner no longer writes its numbers on top of the overlay**, nor inside the window. It put a library of its own in every program with a window; Ackwatch no longer lets those in.

## 0.4.4 — 2026-12-30

- **Remove Ackwatch from this computer**, in Settings: it removes the firewall with everything it blocks, the service, what opens it when Windows starts and its copy in `Program Files`. It asks first, and says at the end what is left. What you saved stays unless you choose to delete it too. Until now it was done by hand, and deleting only the program left its blocks in Windows.

## 0.4.3 — 2026-12-29

A security review of the service and of everything that reads data from outside. Four faults, all of them fixed:

- **A program without permissions could stop the service**, or the window opened as administrator, by sending a false Windows notice. Notices that bring their own description are no longer read.
- **A program without permissions could keep the service busy** for a long time with a gigantic search. Now it is refused.
- **The service no longer opens programs that are in network folders** to look at their signature: doing so told that server who this computer is. It shows as not known. The notices of the firewall do not wait for the network either.
- **A damaged file of usage or history** with absurd amounts could show a wrong total. Now it stops at the largest one there is. The long test with damaged data, on GitHub, found it.

## 0.4.2 — 2026-12-29

- **Compare name servers (DNS)**, in Network: asks for a site to the servers of your network and to those of Cloudflare, Google and Quad9, all at once, and tells what each one answers and how long it takes. If yours does not give a site that the public ones do, it says so: it is usually a filter or a block.
- **Port and certificate of a machine**, in Network: whether a port is open, closed or does not answer, and whose certificate it shows, who signs it, until when, and its whole chain. It warns if it is out of date, for another name or from somebody unknown and, above all, if it hangs from a certificate installed in this computer, which means that somebody can read that connection.

## 0.4.1 — 2026-12-29

- **New icon**, for the new name: the A of Ackwatch with a check, which is what an ACK says: received. It is on the program, on its window and next to the clock.

## 0.4.0 — 2026-12-29

- **Net Controller is now called Ackwatch.** The old name was easy to confuse with other products. The new one comes from ACK, what TCP answers to say that something arrived, and *watch*. The program is `ackwatch.exe`, and it does the same as before.
- **This version has to be downloaded by hand, once.** 0.3.6 says that it is there but cannot install it, because it looks for a file with the old name. *Exit* the old one first, from the icon next to the clock, and open `ackwatch.exe`. From then on it updates itself again.
- **Nothing of what was saved is lost.** The settings come along the first time it opens. The rules, the usage, the history, the service and the opening with Windows, the first time it opens **as administrator**; until then they are read from where they were, and what was blocked stays blocked.
- Delete `net-controller.exe` afterwards and do not open it again: it would not find the rules.

## 0.3.6 — 2026-12-29

- **Net Controller can update itself.** *Settings*, *Look for new versions*, asks GitHub once a day, and *Look now*, right away. It is off until you say so, and it asks the first time. When there is a new version, a notice in the window says what it brings; *Update* downloads it, checks it, puts it in place and restarts. Nothing is installed without pressing it, and if anything fails you keep the version you had.
- Each version is signed with a key that is not in GitHub, and only what carries that signature is installed. It does not change the warning of Windows on the first download.
- Versions before this one have to be updated by hand once more.
- If you use the service, Net Controller will offer to update it.

## 0.3.5 — 2026-12-28

- **A long sound can be stopped.** The alarm lasts more than five seconds and went on after answering the notice. Now it stops when the notice goes away, and on choosing *Silence* or another sound.
- What can be downloaded is no longer built with a step of somebody else that could change from one day to the next. Its news also tell what came in the versions that were not published.
- If you use the service, Net Controller will offer to update it.

## 0.3.4 — 2026-12-28

- **`--turn-off-firewall` is final, also with Net Controller open.** The copy that was open, perhaps next to the clock, turned the firewall on again when it closed. Now it notices within a minute and turns itself off too.
- **The light counts on *My rules*.** One of them can allow or block a program whatever was decided about it, and the list did not say so. Now the program goes amber, with *your rules go first*.
- The notice that the Windows filters could not be updated goes away once they are, within a minute. It used to stay until the firewall was turned off and on.
- If you use the service, Net Controller will offer to update it.

## 0.3.3 — 2026-12-28

- **Each notice can have its own sound, or none.** *Settings*, *Sounds of the notices*, *Choose…*: one for a program that wants to connect, another for a used up quota and another for an alert. They are heard on choosing them. Until you change it, all of them sound like the notices of Windows, as before.
- If you use the service, Net Controller will offer to update it.

## 0.3.2 — 2026-12-28

- **What is blocked can be seen at a glance.** In Firewall, each program has a light: green gets through, red does not and amber waits for your answer. So does the state in the details of a process, and each of your own rules that is on.
- Red is also for a program whose quota has run out or that is outside its hours: it is allowed, but does not get through now.
- If you use the service, Net Controller will offer to update it.

## 0.3.1 — 2026-12-28

- **What you decided in simplewall can be brought.** If it is on this computer, *Import from simplewall…*, in Firewall, reads its `profile.xml` and says how many programs it would allow and block before doing anything. It can be done with the firewall off, to go through the list first.
- What you have already decided in Net Controller does not change, and nothing is touched in simplewall.
- Programs that no longer exist are left out: whatever took their place would have had permission. So are services, Store apps, permissions for a while and the rules written in simplewall, and it says how many.
- Who signs each one is looked at, so that their next version inherits the decision instead of asking.
- If you use the service, Net Controller will offer to update it.

## 0.3.0 — 2026-12-28

The first version that can be downloaded, as a beta. **Net Controller says which program uses the network, where it connects, what goes in and out, and, if you turn it on, decides who may.**

- Windows 10 22H2 or Windows 11, x64. Extract the `.zip` and open `net-controller.exe`: there is nothing to install.
- **It is not signed yet**, so Windows says it does not know it: *More info*, *Run anyway*. [How to check the download, update it and remove it](https://github.com/jccarmenate/net-controller/blob/main/docs/user-guide.md#downloading-and-opening-it).
- It has been tested on a single computer with Windows 11, and not yet on Windows 10. Before turning the firewall on, read [what to know](https://github.com/jccarmenate/net-controller/blob/main/docs/user-guide.md#before-turning-it-on), above all with a VPN.
- `--turn-off-firewall` removes the firewall without opening the window, in case it leaves the computer without network. `--desactivar-cortafuegos` still works.
- If you use the service, Net Controller will offer to update it.

## 0.2.46 — 2026-12-28

- **Clearing during a long capture no longer leaves a gap on disk.** With *Save to disk*, what was in memory was deleted without being written, up to 256 MB, and nothing said so. It now goes to the disk before the list is emptied.
- **The window no longer freezes while it writes to a slow disk**, when a long capture stops or when packets are saved. *Stopping…* and *Saving…* say what it is waiting for, and the rest goes on working. Closing Net Controller still waits, so that nothing is lost.
- If the rules of Windows Firewall cannot be read once, the ports keep what was known instead of saying for half a minute that it is not known.
- `PORT:80`, in capitals, also says whether the port is free.
- If you use the service, Net Controller will offer to update it.

## 0.2.45 — 2026-12-28

- **From a byte to what it means.** Pressing a byte of a packet, as a number or as text, marks what it is in the list next to it and brings it into view, with all its bytes. Until now it only worked the other way round.
- **Pointing at a byte says what it is**, without pressing: *Source: 192.168.1.10*.
- If several things have that byte, it is the smallest one: the name of the site and not the whole message. If it has no field of its own, it is the part of the packet it belongs to, such as IPv4.
- If you use the service, Net Controller will offer to update it.

## 0.2.44 — 2026-12-28

- **Packets with an issue stand out in the list**, on an amber background: repeated, with a gap before, not answered, refused or cut off. If it was this capture that missed packets, they are not colored: it is not a fault of the network.
- **Highlight a search without hiding the rest.** Write it and press *Highlight*: the list shows everything again, with what it finds in color. Up to three at once, in blue, turquoise and pink, each with its number in the row, so that nobody depends on telling the colors apart.
- **From one to the next**: pressing a highlighted search takes the list to the next packet it finds after the chosen one and, past the last, to the first.
- They are not kept when Net Controller closes: a search may say where you go.
- If you use the service, Net Controller will offer to update it.

## 0.2.43 — 2026-12-28

- **A chart of the capture over time.** With thousands of packets in the list, a cut, a peak or a while with losses could not be seen. *Chart*, in Packets, puts above the list how fast it went at each moment, down and up, and below it what was repeated or lost, on its own scale. It is off until you press it.
- **Pointing at a bar gives its figures and pressing it takes the list to that moment**, also with the arrows and Enter.
- It is about what the list has: with a search or a conversation, only that is drawn, from its first packet to its last. It works while capturing, with files and in each part of a long capture.
- In a small window, what the chosen packet says leaves some room for the list.
- If you use the service, Net Controller will offer to update it.

## 0.2.42 — 2026-12-28

- **Packets says the site over HTTP/3 too.** Many large sites use QUIC, where the list only said *Initial*. It now says *Initial example.com*, and the search finds it. The packet tells the site, the protocols and the versions, and following the conversation says which site was asked for. Also in captures that were already saved.
- What a browser says first usually comes in two packets, and out of order: it is put together, and the name is in the one that completes it.
- Only that first message can be read, because its key is in the packet itself. What the page says is still encrypted. If the capture begins with the connection already open, there is no name.

## 0.2.41 — 2026-12-28

- **Long captures.** Memory takes the last 300,000 packets or 256 MB, some 20 seconds at 100 Mbit/s, and the rest was lost. With *Save to disk*, next to *Capture only…*, what no longer fits goes to pcapng files in the folder you choose, each packet with its program. When it stops, what is left in memory is saved too.
- **In parts that open here**, up to 1, 5 or 20 GB. *Previous part* and *Next part* go through them, with the same search. At the limit, the oldest part of that capture is deleted, and never any other file.
- **If the disk fails or is nearly full, the capture goes on in memory** and says so. It always leaves 1 GB free.
- It is off every time Net Controller opens: the files have the contents of the packets, and nobody deletes them but you.

## 0.2.40 — 2026-12-28

- ***Open in Wireshark* is gone.** What is needed to understand a network goes into Net Controller itself. Its copies, which had the contents of the packets, stayed on the disk while Net Controller was in the tray: the ones left by earlier versions are deleted on opening. *Save…* and *Open…* go on with pcap and pcapng files, as before.
- **Route and losses**: a device that says once that there is no way no longer erases what was measured of those behind it. That moment counts as lost.
- **The list of networks with a bad reputation**: turning it off removes every copy it can, and if an administrator turned it on, it says that only as administrator can it be turned off.
- **History**: `country:local` finds what stayed in the local network.

## 0.2.39 — 2026-12-28

- **Stopping a capture and starting it again no longer makes up losses.** What went by in between was told as a gap of the network. And if the first capture had missed packets, the real gaps of the second one were not added up.
- ***Where does it fail?* works on networks with only IPv6.** It looked at the address that Windows makes up when nobody gives it one, said that the network had not given any and stopped there. It now looks at the good one, and tries the way out over IPv6.

## 0.2.38 — 2026-12-28

- **End a process**, from the menu of a process, a connection or a port, or from its panel. It always asks first, says what will be lost and which Windows services stop with it, and checks that it is still the same process, since Windows uses the numbers again.
- **It does not end what Windows cannot do without**, nor Net Controller itself. If Windows does not allow it, it says whether to try as administrator.
- The window does it with your own permissions. The Windows service never does it for anybody.

## 0.2.37 — 2026-12-28

- **Packets without installing Npcap**, as administrator: it captures with what comes with Windows, and the rest of the tab works the same. It has limits, which the tab tells: *Capture only…* and what this computer sends to itself still need Npcap, and packets take up to a second to show.
- **With Npcap nothing changes**: it is still used first, since it does not need administrator.
- **Only one such capture fits in the whole of Windows.** If another program has it, it is left alone and you are told. When stopping, no file with packets is left, and if Net Controller ended badly, what was left capturing is turned off the next time it opens as administrator.
- Not tried on Windows 10. If it does not work there, it says why.

## 0.2.36 — 2026-12-27

- **Networks with a bad reputation.** Turned on in *Settings*, it marks the addresses on the DROP list, by Spamhaus, in Connections, in the conversations of Packets and in the firewall's question, and tells you when a program connects to one, from the first day. `list:yes` finds them. The list is downloaded once a day until you turn it off, and the addresses are compared on this computer. It blocks nothing, and not being on it does not mean being safe.
- **History by country**: how much was received from and sent to each one, and its share. `country:germany` shows which programs and sites it was. It needs the list of countries, and is noted from this version on: what was there before is *Not noted*.
- **Going back to an earlier version**: it cannot read the days that have countries, and sets them aside as damaged, without deleting them.

## 0.2.35 — 2026-12-27

- **Packets says what goes wrong**: what is repeated, what is missing, and the connections that nobody answers, that are refused or that are cut. Pointing at it explains it, *Conversations* adds up what is repeated or lost, and `issue:repeated` finds it. In doubt it says nothing.
- **Capture only…** keeps what passes a filter, written like the capture filters of Wireshark and with examples, so more time of it fits.
- **Open in Wireshark**, if it is installed: all the packets, each with its program. It is a temporary copy, which is deleted later, and does not count as saving them.

## 0.2.34 — 2026-12-27

- **Ports says whether Windows Firewall blocks each one**: visible from the network, from some addresses only, blocked, or that there is no telling. Pointing at it says why. It only looks at Windows Firewall, and changes nothing in it.
- **The alert about a port** no longer comes for one that Windows Firewall blocks. If it is opened later, it comes then.
- **New alert: DNS.** When somebody sets by hand, on an adapter, servers it had never had. Those that each network or a VPN gives do not count.
- **New alert: the `hosts` file.** When a name appears in it, or one starts leading to another address of the Internet: it is a way of taking you to a fake site.
- What there is the first time is taken as good, nothing is sent, and the two new alerts can be turned off in their tab.

## 0.2.33 — 2026-12-27

- **Where does it fail?**, in Network. It goes through the way to the Internet (adapter, address, router, Internet, names, sign-in page and proxy), stops at the first thing that does not work and says what to do. If it is a firewall or a VPN of this computer that does not let it out, it says so instead of blaming the network.
- **Route and losses.** Who goes between you and an address, with their name, country and owner, how long each one takes and how much is lost, every second until you stop it. If ping cannot get out, the destination is measured by connecting to it.
- **Wi-Fi**: signal, band, channel and speed, in its adapter, and how many networks around use the same channel.
- None of the three needs administrator, sends anything until you press its button, or keeps anything.

## 0.2.32 — 2026-12-27

- **The search understands fields.** `pid:1234`, `port:443` or `port:8000-9000`, `ip:10.0.0.0/8`, `program:`, `site:`, `country:` and `owner:` look in one thing only, so that `pid:80` no longer finds port 80 nor PID 8080. A dash in front leaves out: `-program:chrome`. Words together go between quotes. If a table does not have that field, it says so.
- *See its connections* and *See its packets* use it: they show those of that process, and not those of others with the same number somewhere.
- **Close a connection**, from its menu and after asking. It needs administrator, and Windows only does it with TCP over IPv4. The program may connect again: to prevent it, block it.
- Looking up an address from the connections inside the details of a process did nothing. Now it opens the page.

## 0.2.31 — 2026-12-27

- **Its own files cannot be used to gain administrator.** The settings and the last error are kept in folders of the user. Another program could redirect them to a protected one, and Net Controller, open as administrator, would have written there. Now Windows refuses it, unless an administrator made the redirection. Windows 10 without recent updates may not have this protection.

## 0.2.30 — 2026-12-27

- **Deleting the history deletes all of it.** The days that were damaged had been set aside in the same folder and stayed there, with where each program connected. They are also removed after a year now, like the rest.
- **A wrong clock no longer turns the alerts off or deletes them.** If the date was ahead the first time, it went on learning, without telling anything, until that date came. And with the date ahead for a moment, the whole list was deleted as too old: now it takes a week of use with that date.
- **Saving over a file cannot spoil it.** If a capture or a table could not be saved whole, the file that was there was lost too. Now it is replaced only once the new one is whole.
- With thousands of addresses seen for the rules that name a site, those already known counted twice, and good ones were forgotten before time.
- The guide says who can read what the firewall keeps.

## 0.2.29 — 2026-12-27

- **"Allow for 1 hour" no longer outlives Net Controller.** Closed before the hour was over, and without the service, the program stayed allowed until it was opened again. Now the permission ends on closing.
- **Captured packets are not lost without asking.** It only asked before opening another capture; now also before quitting, restarting as administrator, and turning the Windows service on or off.

## 0.2.28 — 2026-12-27

- **A wrong clock no longer deletes the history or the usage.** With the date years ahead, even for a moment, everything looked too old and was deleted. Now what is old is only deleted after a week of use with that date.
- **A program that takes the name of a known one is told.** The *First connection* alert only looked at the file name; now also at the folder, which the card shows. An update still does not count.
- Inside: what nothing used is gone, an empty part of the project and an order to summarize captures, with its `summary` in the development tool.

## 0.2.27 — 2026-12-27

- **An allowed program on a drive that was not there works once the drive is back.** Before, if its file was missing when the firewall started, as on an unplugged USB drive, it stayed blocked without saying so, although the list said *Allowed*. Its first attempt still fails; the next ones go through.
- **Opening a folder or a site cannot be used to gain administrator.** Another program could change where Net Controller looked for the Windows Explorer, and have its own run instead.

## 0.2.26 — 2026-12-27

**Alerts**: Net Controller tells you when something is not as usual.

- When a program connects to the Internet for the first time, opens a port that can be reached from the network, or uses much more than usual, and when the proxy of Windows changes.
- A card in the corner says it, with who signs the program and where it connected. From there it can be left out for good.
- The new *Alerts* tab keeps the last 30 days, marks those not seen yet, and turns each kind on or off.
- For the first 24 hours it only learns what is usual. It needs administrator or the Windows service, and only administrators can see the list.

## 0.2.25 — 2026-12-27

- With a low window and notices on top, the summary of the computer is no longer written over the traffic chart: it scrolls, and with less height still the chart leaves it its place.

## 0.2.24 — 2026-12-27

- **It opens on any Windows 10 or 11.** Before, it needed the Visual C++ libraries, which not every machine has. Now they are inside the program.
- **A library left next to the program is not loaded.** Before, a malicious one in Downloads would have run with its permissions, also those of administrator.
- **If the saved usage is damaged, it says so** instead of silently starting from scratch, since the quotas, the programs that are not counted and whether the history is kept are lost with it. The damaged file is still set aside.

## 0.2.23 — 2026-12-27

**The Firewall tab is tidier**: the texts at the top no longer push the list down.

- What the firewall does is told on pointing at the ⓘ or at *Turn on*.
- That simplewall is also active is a warning sign, which tells what it means on pointing at it.
- Whether it is on or off is always beside the button that changes it, and what goes wrong has a warning sign in front.

## 0.2.22 — 2026-12-27

**Nothing about the firewall is lost any more**, as in simplewall:

- The programs that wait for an answer are still in the list after closing Net Controller or restarting. They ask again when they try again; *Forget* removes one from the list.
- With the firewall off, the list, *My rules* and *Windows rules* are there and can be changed: it is kept, and holds once it is turned on.
- The decisions are saved twice. If one file is damaged, the other is used, instead of starting from scratch with the firewall off.
- A rule about a site, or a program by its name, holds from the start, without having to see it again.

## 0.2.21 — 2026-12-27

- **A power cut no longer spoils what is saved**: decisions, quotas, usage and history reach the disk before taking the place of the previous ones.
- **Measuring recovers by itself.** If Windows refuses to measure, or stops doing it halfway, it says so and tries again every few seconds, instead of showing every program at zero until it is reopened.
- **The firewall tries again** every minute what could not be started with Windows: its filters, or knowing what they block.
- A service update that fails leaves the previous one in place and running.
- If Net Controller cannot open, or breaks, it says why instead of just disappearing. The last error stays in `%LOCALAPPDATA%\Net Controller\error.txt`.

## 0.2.20 — 2026-12-27

- **What goes through a VPN is counted once**, in the program that uses it: the VPN's own process no longer adds it again in Processes, Usage and History. Its connection stays in Connections, with what it moves, marked *Carries the VPN*.
- What had already been counted twice stays in Usage and History until it is too old.

## 0.2.19 — 2026-12-25

- **Settings is easier to read**: the theme and the language take a row each, what is not ticked has a visible box, and *Edit…* is next to the on-screen speed.
- It says without having to look for it that counting with the window closed installs a Windows service and, when it cannot be changed, why, with *Restart as administrator* below.

## 0.2.18 — 2026-12-25

- The lines between the parts of the window no longer let what is behind it show through.

## 0.2.17 — 2026-12-25

- The on-screen speed no longer has a thin line on top.

## 0.2.16 — 2026-12-25

- **The on-screen speed can be edited**, from Settings or from the icon by the clock: whether it shows the download, the upload and the program using the most; its size; a dark or a light background and how opaque it is. Every change shows at once, and *Reset* puts it back.
- While it is being edited, **it can be dragged** wherever you want, also to another screen. If that screen is unplugged, it goes back to its corner.
- **Green for the download and purple for the upload**, instead of blue and amber, also in the icon.

## 0.2.15 — 2026-12-25

- **Country and owner of each address**, in Connections, in the conversations of Packets and in the firewall's notice. They sort, are searched for and are exported like the rest.
- The list they come from, by [DB-IP](https://db-ip.com), is downloaded from Settings, only when asked. The addresses are looked up on this computer.
- **Look up in VirusTotal** and **See whose it is**, in the menu of a row: they open the browser with that address.

## 0.2.14 — 2026-12-25

- **Open…**, in Packets: a capture saved with Net Controller or Wireshark (pcap or pcapng), also without Npcap. Those saved here bring back the program of each packet and which way it went. A larger one is opened up to 300,000 packets or 256 MB, and a damaged one up to where it can be read; both say so. What is captured and not saved is not lost without asking.
- **Follow the conversation**, in the menu of a packet or with a double click on a conversation: only its packets, and what each side said, in order, without repetitions and marking what is missing. As text or as bytes.
- **Conversations**, **Programs** and **Protocols**: what was captured, added up.
- A file with several adapters of different kinds is read with the kind of each one.

## 0.2.13 — 2026-12-25

- **The window fits in half a screen**: 620 points wide instead of 1210. The search and *Export to CSV* are now next to the table, and the views that do not fit go under *More…*.
- **Connections by program**: sorted by program, its name goes only in its first row, with a line between one and the next.
- With nothing chosen, **the panel sums up the computer**: its way out to the Internet, the ports visible from the network, the firewall and whether it keeps counting with the window closed. *Panel* hides it.
- **Columns can be made wider or narrower** by dragging their edge; a double click on the edge puts them back. The widths, the last view and the panel are remembered.
- Usage and History without administrator say what is missing once, in the middle, with the button that solves it.
- What went well is told for 8 seconds; what failed stays above the table until it is closed.
- The search says how many rows it finds, and Ctrl+1 to Ctrl+8 change the view.

## 0.2.12 — 2026-12-25

- **Keep counting with the window closed**, in Settings: a Windows service that counts usage, applies the quotas and keeps the history from the moment Windows starts, with no window open. It is off by default, needs administrator to turn on and off, and removing it leaves what it counted.
- With the service, the window shows the speed and usage of each program **without administrator**. The history, and changing anything, still need it.
- If the service stops, Windows starts it again and the window goes back to it by itself. If it is of another version, the window offers to update it.
- `--desactivar-cortafuegos` also works with the service on.
- When another Net Controller was measuring and closes, this one starts measuring without having to open it again.

## 0.2.11 — 2026-12-24

- **History**, a new tab: who each application has connected to, at what time, through which port and how much it used, for a year. One day, 7 days, 30 days or the whole year, by connection, application or destination, with a bar for each hour, day or week; choosing a bar goes into it. The search and *Export to CSV* go over all of it.
- It is noted while Net Controller is open as administrator, never the contents, and only administrators can read it. *Keep history* turns it off and *Delete…* removes it.
- The smallest window is 1210 points wide, so that the eight tabs fit.

## 0.2.10 — 2026-12-24

- **My rules**, in Firewall: block or allow by destination (address, range or site), port, protocol, local network or Internet, who starts the connection, adapter, Windows account and hours, for some programs or for all. They are looked at in order, and the first one that fits decides over everything else.
- *Write a rule…*, in the menu of a connection, starts one with its program, its destination and its port.
- A rule that is on but does nothing now, because what it names has not been seen or it is not its time, says so.

## 0.2.9 — 2026-12-24

- **Packets**, a new tab: what goes in and out through an adapter, or from this computer to itself, each packet with its program. Choosing one shows what it says, field by field, and the bytes of each field. It needs [Npcap](https://npcap.com/#download), which is installed separately, but not administrator.
- It reads Ethernet, VLAN, ARP, IPv4, IPv6, ICMP, TCP, UDP, DNS, DHCP, NTP, HTTP and the open part of TLS and QUIC. The search also looks at what each packet says.
- **Save…** writes them to a file that Wireshark opens, with the program of each packet as a comment.
- *See its packets*, in the menu of a process or a connection.
- The smallest window is 1140 points wide, so that the seven tabs fit.

## 0.2.8 — 2026-12-24

- **Allow for 1 hour**: a third answer for a program that wants to connect, in the notice, in Firewall and in the side panel. It wins over its quota and its hours, and then everything goes back to how it was.
- **Hours** when a program is blocked, in Firewall: from one time to another, on the days you choose, even if it is allowed. What you had decided does not change.
- **Do not count** an application, in Usage: for a VPN, whose traffic is that of the others again. It is not the one using the most in the on-screen speed either.

## 0.2.7 — 2026-12-24

- **Quotas** per application, in Usage: on reaching so many MB or GB, today or in the last 30 days, it tells you and, if you want and the firewall is on, blocks it until there is room again. What you had decided about the program does not change.
- With quotas, closing the window leaves the icon running: otherwise they would stop counting.

## 0.2.6 — 2026-12-23

- New **icon**: an N made of what goes down and what goes up. Its drawing is `crates/controller-app/assets/icon.svg`.

## 0.2.5 — 2026-12-23

- **Usage**, a new tab: how much each application has used today and in the last 30 days, received and sent, also those that are no longer running. It is counted while Net Controller is open as administrator, and it is kept on closing.

## 0.2.4 — 2026-12-23

- The **side panel** is always in view, and choosing a row is enough: above, what is known about the program, its firewall rule, which can be changed right there, and its tools; below, its traffic. Without a program, that of the whole machine. Its width can be changed.
- The **chart** has a scale.
- The speed of the whole machine moves from the header to the status bar, as one more figure.

## 0.2.3 — 2026-12-23

- The application is now called **Net Controller**. The program is `net-controller.exe` and the crates, `controller-*`. The preferences start again from the defaults.
- The on-screen speed takes a single line, less than half as tall: download, upload and the program using the most. Without administrator it only shows the speed.

## 0.2.2 — 2026-12-23

New:

- **Processes** puts first what used the network the most in the last minute, with each program's icon. *Using the network*, *All* and *Tree* replace the box at the bottom.
- The **header** charts the last minute of the whole machine, on every tab.
- **Right click** on a row, the Menu key or Shift+F10: its details, its connections, its folder, copy, and block in the firewall.
- **Connections** starts with those to the Internet. Buttons show those of the local network, of this computer, or all.
- A button clears the search.

Changed:

- `svchost.exe` goes by the name of its services.
- The domain and the address share a cell, and states are in plain words; the `netstat` one appears on hover.
- **Ports** has one row per port and program, with those visible from the network first.
- The open detail follows the selected row and closes when changing tab.
- Without administrator, the columns that would be empty are not shown.
- Theme, language and on-screen speed are behind the *Settings* button.
- New colors: a neutral gray in place of the bluish one, so that icons and the chart stand out.

Fixed:

- A double click slower than 0.3 s did not open the detail: now it follows the speed set in Windows.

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
