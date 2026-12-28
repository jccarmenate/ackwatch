# Packets: open, follow and add up

Approved on 2026-12-25, for 0.2.14. For whoever has a capture and wants to know who spoke to whom, and what
was said, without going to Wireshark.

## What changes

1. **Open…** reads pcap and pcapng files, also without Npcap. The program of each packet comes back from the
   comment that *Save…* writes. As many as fit are kept (300,000 packets or 256 MB): of a larger file, the
   beginning, and it says so. Of a damaged one, what could be read. If there are captured packets that are not
   saved, it asks first.
2. **Follow the conversation**, from the right click of a packet or with a double click on a conversation. The
   list keeps only its packets, and below, next to *Packet*, *Conversation* shows what each side said: in order,
   without repetitions, marking what is missing, as text or as bytes. What is encrypted cannot be read: it says
   so, with the name of the site if it is known.
3. **Packets, Conversations, Programs, Protocols**, next to the search. How many packets, how much was received
   and sent, and for how long. The search, the order and *Export to CSV* work as in the other tables.

## Decisions

- **Where the conversation goes.** In the panel below. A window of its own, as in Wireshark, hides the list; one
  more tab would be the ninth.
- **A program read from a file is only a name.** Its PID may belong to something else by now, so it leads to no
  process, and nothing looks for its owner.
- **Direction** is saved with each packet. In a capture of another computer it is not known which one was "this
  one": the column is left empty, and in a conversation whoever opens it goes first or, without its start, the
  side with the higher port.
- **Within this computer** each side of a connection has its own program. They are still one conversation.
- **By protocol**, each packet counts for that of its conversation: those that only confirm, or that carry the rest
  of what one began, would otherwise all be "TCP".
- **Joining TCP** goes by the sequence numbers. A gap is only marked once the other side confirms having received
  what comes after it, or at the end.
- At most 1 MB of a conversation is shown.
- **Each packet with the link type of its own interface.** Until now all of them were read with that of the
  first one.
- Opening reuses the thread of the capture: it is one more place packets come from.
- Protocol 14: `CaptureCommand::Open`, `CaptureStatus.file` and `.unsaved`, `Command::Conversation`,
  `Query.traffic` and `PacketRow.conversation`.

## Losses, filter and Wireshark

Approved on 2026-12-27, for 0.2.35.

- **What goes wrong is said as each packet comes**, and stays with it: what made room for others is not needed.
- **In doubt, nothing.** A false one would make whoever reads it blame the network. What arrives late to fill a gap,
  the bytes that ask whether the other side is still there or has room, a cut after saying goodbye, and what is from
  before the capture have no issue. A gap when the capture itself has missed packets says so, and is not added up.
- **Compared with tshark** in 28,842 invented packets: the same repeated ones and the same gaps. tshark also calls
  repeated or out of order what fills a gap, which here is only told once, at the gap.
- **The filter is that of Npcap**, and not the one of the search: it is more complete and the driver applies it, so
  what does not pass costs nothing. It cannot go by program, which is not known until later.
- **Wireshark reads files**, so it needs a copy. It is opened by the shell of Windows, without the permissions that
  Net Controller may have, with the program Windows has for captures.
- Protocol 23: `PacketRow.issue`, `TrafficRow.losses`, `CaptureCommand::Start.filter`, `CaptureStatus.bad_filter`
  and `SaveCapture.copy`.

- **Without Npcap, `pktmon`**, and never the other way round: it needs administrator, does not filter by what a
  capture filter can say, does not see this machine's own traffic and only takes one capture in the whole system.
  Its own filters belong to the system too, so they are not touched.
- **Its packets come through a session of ours.** `pktmon` is only told to start and stop. Told to keep them in a
  file it takes 704 MB; in memory, 2 MB, and even that session of its own is closed at once: when stopping, it
  would leave a file with packets in the current folder. Ours takes 16 MB.
- **Whose capture it is** is known by the sessions and not by what `pktmon` says, which is translated: with
  `PktMon` open it belongs to somebody else, since ours is always closed; with only ours open and nobody holding
  its mutex, it is from a copy that died.
- **Wi-Fi comes as 802.11** and is turned into Ethernet in the source, so files and dissectors do not change. The
  frames of the network itself are left out, as with Npcap. A VPN comes as bare IP: that is why each packet, and
  not the capture, says what link it is of.
- **Compared with Npcap** byte by byte, in `pktmon_live.rs`. The only difference is a tag of 4 bytes with the
  priority, which Npcap adds.
- Protocol 25: `CaptureStatus.means`, instead of `available`, and `CaptureStatus.busy`.

## Left out

Filters with conditions, colors, alerts about losses, giving Wireshark only a part, long captures on disk,
opening files with a double click in Windows and choosing between Npcap and `pktmon` when both are there.
