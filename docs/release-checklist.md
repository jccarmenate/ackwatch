# Release checklist

What the automated tests do not cover. Done with `target\release\ackwatch.exe`, not with the development build.

## Download

With the `.zip` of the draft in Releases.

- [ ] Its hash is the one GitHub shows, and it has the program, `LICENSE.txt` and `licenses` with three files that open.
- [ ] Inside `ackwatch.exe` there is no name of a user of yours.
- [ ] It is signed with `tools/sign.ps1` and its `.sig` is in the draft, before publishing it.
- [ ] The first time it opens it asks whether to look for new versions. With *Do not look*, it does not ask again, and *Look now* still works.
- [ ] Once published, the version before it says that there is a new one, and *Update* restarts into it, with and without administrator. Nothing is left next to the program.
- [ ] The same with the firewall on, which goes on blocking meanwhile, and with the service on, which it then offers to update.
- [ ] With 0.3.6 installed, its firewall and its service on, and some rules: after *Exit*, Ackwatch opens with the same settings, and as administrator with the same rules, usage and history. `Net Controller` is not left in `Program Files`, `%APPDATA%` nor `%LOCALAPPDATA%`, nor in the services or in Task Scheduler, and what was blocked was never let through.
- [ ] Downloaded with a browser and extracted with Windows Explorer, it opens after *More info*, *Run anyway*.
- [ ] With the firewall and the service on, *Settings*, *Remove Ackwatch from this computer…*, without ticking the box: what was blocked connects, and there is no service nor task called Ackwatch. Opened again as administrator, the rules, the usage and the history are there.
- [ ] The same with the box ticked, in the window that Windows opened at sign-in: after restarting Windows there is no `Ackwatch` in `Program Files`, `%APPDATA%` nor `%LOCALAPPDATA%`.
- [ ] With packets not saved, it asks about them before removing anything.

## Installing

- [ ] Opened for the first time it offers to install itself. *Use it without installing*: it does not ask again, and *Settings* has a button for it.
- [ ] Cancelling the Windows prompt changes nothing. Accepting it closes the window and opens the installed one, with the same settings, and it is in the Start menu.
- [ ] After restarting Windows it is next to the clock, without a prompt and without a window. Closing its window leaves it there.
- [ ] Without the box ticked it does not open. Turning the firewall on makes it open, and turning it off stops that.
- [ ] With it open next to the clock, a newer copy offers to update it and ends in the new version, and an older one brings the installed one to the front. *Installed applications* says the version that there is.
- [ ] *Uninstall* in *Installed applications*, with it open next to the clock: Windows asks for permission, Ackwatch asks what to delete, and afterwards it is not in the list nor in the Start menu.
- [ ] From an account that is not an administrator, with the password of one: it installs, and it opens from the Start menu.

## Opening and closing

- [ ] On a Windows without Visual C++ installed, such as Windows Sandbox: it opens.
- [ ] Double click: opens without asking for permissions, with the basic mode notice, the total speed, and "—" in each program's bytes and speeds, never 0.
- [ ] "Restart as administrator" and **cancel** the Windows prompt: the window stays the same.
- [ ] Repeat and **accept**: a single window remains, without the notice and with speeds.
- [ ] With one open, open another, with and without administrator: the first comes to the front and the second leaves.
- [ ] With one open without administrator, open another with it: only the one that measures remains.
- [ ] Close with the overlay in view: the overlay and the icon stay. Close with it hidden, without installing it and with the firewall off: the program ends.
- [ ] After closing the elevated one, `logman query -ets` (as administrator) does not show `net-controller-monitor`.
- [ ] Kill it from Task Manager and open it again: it measures again.
- [ ] While it measures, `logman stop net-controller-monitor -ets` as administrator: the basic mode notice appears, and within 10 seconds it measures again.

## Overlay and icon

- [ ] With MSI Afterburner showing its numbers on screen (RivaTuner Statistics Server), on Windows 10 and 11, they do not appear in the overlay nor in the window.
- [ ] It is a single line, also at 150%. It shows above the others, semi-transparent, and a click on it reaches the window underneath.
- [ ] It does not appear in the taskbar or in Alt+Tab.
- [ ] During a download, it names the program that is downloading. With a VPN too, and not the VPN.
- [ ] Click on the icon: opens Ackwatch in front. Menu: corners, show or hide, quit.
- [ ] With two screens at different scales, and when the scale changes, it stays in its corner of the main one.
- [ ] *Edit the on-screen speed…*, from Settings and from the icon with the window closed: every change shows at once. Drag it several times in a row, to the middle, past an edge and to the other screen: it follows the mouse, no part is left out of the screen and it stays there after closing and after opening Ackwatch again, and clicks go through it. Unplug that screen: it goes back to its corner.
- [ ] With the background opacity at 0 % only the letters show: no line around, nor on top.
- [ ] When Windows Explorer restarts, the icon comes back.

## Firewall

Turning it on cuts the network for anything without permission: save your work first, and allow the VPN before anything else.

- [ ] Without administrator, the tab explains it and does not let you turn it on.
- [ ] Turn it on: `curl.exe` brings up the notice and does not connect. Allow: it connects. Names are resolved.
- [ ] The notice does not take the focus from what is being typed, does not cover the overlay and does not appear with a full-screen game.
- [ ] Choose a program: its panel opens with the decision that holds marked. Change it there and with the right click: the light follows, and so does the program. The arrows go to the next one with the panel open; × and Esc close it.
- [ ] Choose several with Ctrl and with Shift: block, allow and forget all of them at once.
- [ ] Restart Windows: Ackwatch opens by itself, only the icon and the overlay, without asking for permissions. What is blocked is also blocked before signing in.
- [ ] Close Ackwatch completely: what is blocked stays blocked. Restart Windows: the decisions, *My rules* and whoever was waiting for an answer are still in the tab.
- [ ] Turn it off: the list and the rules are still there. Change one and turn it on: it holds.
- [ ] Update a program that changes folder, such as Discord: it keeps its permission, and the old version disappears from the list.
- [ ] Unplug a USB drive with an allowed program: it stays in the list. Restart Ackwatch, plug it in and open the program: after its first attempt it connects.
- [ ] *Import from simplewall…*, with the firewall off: the counts match its lists, *Cancel* changes nothing, and once imported the list has them with who signs them. A program already decided keeps its decision.
- [ ] *Settings*, *Sounds of the notices*: each one is heard on choosing it, and the next notice of that kind sounds like that. With *Silence*, the notice appears without a sound. With *Alarm*, answering the notice stops it.
- [ ] A rule of *My rules* that names a program: it goes amber in the list and in the details of the process, and back once the rule is off.
- [ ] Alongside simplewall: the tab shows its warning sign, and a program needs permission in both.
- [ ] Open a newer version as administrator: the copy in `Program Files\Ackwatch` is updated.
- [ ] `ackwatch.exe --turn-off-firewall`: the whole network comes back, and no "Ackwatch" task remains in Task Scheduler. The same with Ackwatch open next to the clock: within a minute its tab says it is off, and it still is after closing and opening it.
- [ ] Turn it off from the tab: the same.

## Quotas

As administrator, in Usage:

- [ ] With the firewall off, give `curl.exe` 5 MB per day with *Block on reaching it* and download 10 MB: the notice says it was not blocked, once.
- [ ] With it on, the same during a long download: the notice appears, the download stops, and the Firewall tab says *Quota used up*, with its light in red, and so does its panel. Remove the quota: it connects again.
- [ ] Close the window with a quota set: the icon stays, and it keeps counting.
- [ ] Close it completely and open it again: the quota is still there, and what was already told is not told again.

## For a while, hours and not counting

As administrator, with the firewall on:

- [ ] A new program: *1 hour* in the notice. It connects, Firewall says how long is left, and when it is over it asks again.
- [ ] Give `curl.exe`, already allowed, hours that start in two minutes, and leave a long download running: it stops, and Firewall says *Blocked by its hours*. Remove the hours: it connects again.
- [ ] In Usage, *Do not count* the VPN: its figures go, the on-screen speed never names it, and after closing and opening it is still not counted.

## My rules

As administrator, with the firewall on and `curl.exe` allowed:

- [ ] Block `curl.exe` to `example.com`: after asking for it once, `curl.exe https://example.com` does not connect and `https://www.rust-lang.org` does.
- [ ] Above it, a rule that allows port 443: it connects. Swap them: it does not.
- [ ] *Write a rule…* on a connection of the browser: the dialog has its program, destination and port. Save it: that site stops loading.
- [ ] A rule through an adapter that does not exist, or outside its hours, says that it does nothing now.
- [ ] Close Ackwatch completely and open it: the rules are there, in the same order.

## My history

As administrator:

- [ ] Open a page in a browser: within 10 seconds it is in History with its site and its port. After closing and opening Ackwatch it is still there.
- [ ] Without administrator, `dir "$env:ProgramFiles\Ackwatch\history"` is denied.
- [ ] *7 days*, a click on a bar and the arrows: each time the dates, the bars and the rows are those of that stretch.
- [ ] *Keep history* off: a new page does not appear. *Delete…*: nothing is left, and Usage has not changed.

## My alerts

As administrator, once the first 24 hours are over:

- [ ] With the firewall off, a copy of `curl.exe` with a new name asks for `https://example.com`: it is in the list as *Usual*, with who signs it and where, without a card. A second time, nothing.
- [ ] The same with a program that nobody signs: *To review*, also without a card, and the number of the tab goes up.
- [ ] That one again, in another folder: *Critical*, with a card. Choosing it in the list says why, and what to do.
- [ ] *Do not tell about this program*, and then *Left out*: it is there, and can be brought back.
- [ ] A program that listens on every address: *To review* on port 8000, and a card on 5900. Only on 127.0.0.1: nothing.
- [ ] With the firewall on, *Block* in a card blocks its program. *See* opens the alert.
- [ ] *Clear list* leaves only the critical ones, *Undo* brings the rest back, and after opening Ackwatch again what was removed is still gone.
- [ ] Turn on a proxy in the settings of Windows: a card within seconds. Turn it off: another alert, without a card.
- [ ] In full screen there is no card, and the tab says how many critical ones or to review have not been seen.
- [ ] With Windows Firewall on, a new program that listens on the network without a rule is *Blocked by Windows* in Ports, and another computer cannot connect to it. Allowed, within half a minute it is *Visible from the network*, the other computer connects, and the alert is in the list.
- [ ] Other DNS servers of the Internet set by hand on the Wi-Fi: one alert, with a card. Back to automatic and set again: none. Connecting the VPN: none.
- [ ] A line `203.0.113.9 test.example` in `hosts`: one alert. Removed: none.
- [ ] With *Networks with a bad reputation* on, in the first 24 hours too: nothing is told in normal use. Never connect to one of them on purpose.
- [ ] Without administrator, `type "$env:ProgramFiles\Ackwatch\history\alerts.json"` is denied.

## Service

As administrator. It is turned on in *Settings*.

- [ ] Turn it on, close the window and quit from the icon. Download something with `curl.exe`: on opening the window it is in Usage and in History.
- [ ] Restart the machine and download something before opening Ackwatch: the same.
- [ ] A quota that blocks, with the firewall on and every window closed: it cuts the program.
- [ ] Without administrator: the speed of each program is there, History asks for administrator and every button that changes something is gray.
- [ ] End the `ackwatch.exe` of SYSTEM in the Task Manager with the window open: it says that the service does not answer, and goes back to it by itself within 10 seconds.
- [ ] With the service of the previous version on, open the new one: it offers to update it, and then says *Service on*.
- [ ] Turn it off: `sc.exe query Ackwatch` does not find it, no `ackwatch.exe` of SYSTEM is left and Usage and History are still there.
- [ ] Idle, with no window: less than 0.5% of the processor and 60 MB of private memory, which grows less than 10 MB between minutes 5 and 30.

## Data

- [ ] Download a file of known size with `curl.exe`: the bytes received match, within 1%.
- [ ] A browser's connections match those of `netstat -ano`.
- [ ] Connect the VPN: "VPN on" appears, the total is not doubled, and during a download the VPN's process does not add it again; its connection says *Carries the VPN*. Disconnect it: it disappears.
- [ ] Suspend the machine for a few minutes and resume: the chart shows a gap, not a spike.
- [ ] An IPv6 connection shows its RTT.

## Network

- [ ] Set a proxy in Windows Settings, then an address with instructions (PAC): Network shows each with its origin, and "Which proxy would be used?" answers with it.
- [ ] Set `HTTPS_PROXY` with a user and password, open Ackwatch again: the proxy shows and the password does not.
- [ ] With a local proxy running (Fiddler, mitmproxy, `ssh -D`), "Find proxies" names it.
- [ ] "Where does it fail?" with everything working: every line has its ✓. Then, one at a time: Wi-Fi off, router unplugged from the Internet, DNS set by hand to an address where there is nobody, a proxy set to a closed port, and a network with a sign-in page. Each says what it is.
- [ ] The same with a firewall that does not let Ackwatch out: it says so, and does not blame the network.
- [ ] "Route and losses" without a VPN: the same devices as `tracert`, with similar times. *Stop* stops it, and so does closing the window.
- [ ] "Compare name servers" with a site that exists: the servers of each adapter, once each, and the three public ones, all with an address. With one that does not exist: *It does not exist* in all, without a warning. With a server that filters (an ad blocker) and a site it blocks: it says that yours hides it.
- [ ] "Port and certificate" with `www.example.com:443`, `www.microsoft.com` and `github.com`: ✓ in the three, the same chain as in the browser. With the router: it is not known who signs it, or there is no certificate. With `expired.badssl.com`, `wrong.host.badssl.com` and `self-signed.badssl.com`: out of date, another name and not known.
- [ ] The same with an antivirus or Fiddler reading HTTPS: it says which installed certificate vouches for it.
- [ ] On Windows 11 24H2, "Look for networks around" without permission to use the location: it explains it, and the button opens it. Signal, channel and speed show all the same.
- [ ] In Ports, search for a free port, one taken by a program, one of HTTP.sys and one inside a range from `netsh int ipv4 show excludedportrange protocol=tcp` without an asterisk: each gives its cause.
- [ ] As administrator, `curl.exe https://example.com` shows `example.com` in Remote, not in gray.
- [ ] Without the list of addresses, Connections has no Country. *Settings*, *Download the list*: the columns appear by themselves, also without administrator and with the service on. Without network it says why, above the table.
- [ ] *Settings*, *Mark them and tell about them*: *List from 0 s ago* within a minute. Without network it says why. With the service on and without administrator the box is gray. The next day, the list is a new one by itself.
- [ ] *Countries*, in History: the shares add up to about 100%, and what was there before 0.2.36 is *Not noted*.
- [ ] As administrator, *Close the connection…* on one of the browser asks first, and then the row goes away. Without administrator, and on one over UDP or IPv6, it is off and says why.
- [ ] `pid:` with the number of a process shows only its rows. In Ports, `country:x` says that the table does not have it.
- [ ] *End the process…* on an open Notepad, from the menu of its row and from the panel: it asks first, with *Cancel* chosen, and only then it closes and the row goes away. Without administrator, on a service, it says to try as administrator. As administrator, on `lsass.exe`, `winlogon.exe` and `services.exe`, it refuses: **on a virtual machine**, because if it failed Windows would restart.
- [ ] *Look up in VirusTotal* and *See whose it is* open the browser on that address. A connection inside the machine does not have them.

## Packets

- [ ] Without Npcap and without administrator, the tab offers both ways. After installing it, going back is enough.
- [ ] Without Npcap and as administrator, capture over Wi-Fi, Ethernet and a VPN: the packets have their program. After stopping, `pktmon status` says that it is not running and there is no `PktMon.etl` next to the program. Also on Windows 10.
- [ ] With `pktmon start --capture` running in a terminal, it says that another program is capturing, and that one goes on.
- [ ] Capture while opening a page: its DNS query and its *Client hello* appear with the browser's name. With a VPN on, in the VPN's adapter.
- [ ] Capture only `udp port 443` while a browser opens a site that has HTTP/3: *Initial* with its name. Choose that packet, and follow its conversation: both say it.
- [ ] Capture on Wi-Fi without a VPN, and *This computer to itself* with a local server.
- [ ] Save it and open that file, on this computer and on one without Npcap: the same packets, with the same programs. With something captured and not saved, it asks first.
- [ ] Double click on a conversation without encryption, in *Conversations*: what each side said, in order.
- [ ] With *Save to disk*, a download of more than 300 MB while capturing: nothing is missed. After stopping, *Previous part* reaches the beginning and the packets have their program. Quitting while it captures leaves the last part saved. With a USB stick as the folder, taking it out: it says so and goes on in memory.
- [ ] A large download while capturing: the window stays smooth and nothing is said to be missed.
- [ ] The same download far from the Wi-Fi router: there are issues, and *Conversations* adds them up. Next to the router, almost none.
- [ ] With *Chart* on during a download, the bars grow on the right and the list stays smooth. Unplugging the network for some seconds leaves a gap; pressing the bar after it takes the list there.
- [ ] While capturing, *Highlight* `dns` and press it several times: each time it goes to a later packet, and the list does not jump back as more come.
- [ ] In a captured packet, point at some bytes and press them, as numbers and as text: what is said and marked is what each one is, also with the display at 125% and 150%.
- [ ] Capture only `port 53`: there is nothing else. With `port what` it does not start, and says why.
- [ ] Turn off the adapter while capturing: it stops and says why. Close the window while capturing: on opening it again it is not capturing, and what was captured is still there.

## Use

- [ ] Keyboard only: change view, sort, search (Ctrl+F), move through the rows, open the menu with Shift+F10, the detail with Enter and close it with Escape.
- [ ] As administrator, during a download, its program goes first in Processes; blocking it from the menu with the firewall on cuts it.
- [ ] Every view, the detail and the notice in light and dark, in Spanish and English.
- [ ] At 150% scale and with the window at its minimum (620 × 600), nothing is cut off without a scroll bar.
- [ ] Export with a search active and open the CSV in Excel with a double click: accents and columns are right.

## Performance

With the release version, as administrator and with Processes open: `.\tools\measure.ps1`.

- [ ] Idle: less than 2% of the processor and 250 MB of private memory.
- [ ] Closed, with only the overlay: less than 0.5% and 100 MB.
- [ ] 60 s download: the status bar shows no lost events.
- [ ] Between minutes 5 and 30 it grows less than 10 MB.
