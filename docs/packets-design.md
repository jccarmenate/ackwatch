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

## Left out

Filters with conditions, connection problems (retransmissions, resets), colors, *Open in Wireshark*, long
captures on disk, capturing without Npcap and opening files with a double click in Windows.
