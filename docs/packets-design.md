# Packets: open, follow and add up

Approved on 2026-12-25, for 0.2.14. For whoever has a capture and wants to know who spoke to whom, and what
was said, without going to another program.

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

- **Where the conversation goes.** In the panel below. A window of its own hides the list; one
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

## Losses and filter

Approved on 2026-12-27, for 0.2.35.

- **What goes wrong is said as each packet comes**, and stays with it: what made room for others is not needed.
- **In doubt, nothing.** A false one would make whoever reads it blame the network. What arrives late to fill a gap,
  the bytes that ask whether the other side is still there or has room, a cut after saying goodbye, and what is from
  before the capture have no issue. A gap when the capture itself has missed packets says so, and is not added up.
- **Compared with tshark** in 28,842 invented packets: the same repeated ones and the same gaps. tshark also calls
  repeated or out of order what fills a gap, which here is only told once, at the gap.
- **The filter is that of Npcap**, and not the one of the search: it is more complete and the driver applies it, so
  what does not pass costs nothing. It cannot go by program, which is not known until later.
- **Opening the packets in Wireshark** came with 0.2.35 and was taken away in 0.2.40, protocol 26: what is needed
  is done here, and its copies stayed on the disk.
- Protocol 23: `PacketRow.issue`, `TrafficRow.losses`, `CaptureCommand::Start.filter`, `CaptureStatus.bad_filter`
  and `SaveCapture.copy`, which is no longer there.

## Without Npcap

For 0.2.37.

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

## Long captures

Approved on 2026-12-28, for 0.2.41.

- **The list goes on being the memory**: the latest, as fast as before. What makes room for the new goes to the disk,
  with the program that was known by then. Searching and adding up is about the part in view.
- **Each part is what fits in memory**, so any of them opens whole. Stopping writes what is in memory as the last one,
  so the parts have every packet once, in order, and what is in view is a file like the others.
- **They are found by their name**, which ends in `-part0001`: nothing else has to be kept to go from one to the next.
- **Only its own are deleted**: those that this capture has written, the oldest first. A name that is taken is not
  written over: it goes on in memory. If less than 1 GB would be left free, it stops writing.
- **Clearing empties the list, not the capture**: what was in memory goes to the disk first (0.2.46).
- **It is written by the thread that captures**, without holding the packets. While it waits for the disk, Npcap keeps
  16 MB. At 400 Mbit/s nothing is lost (`a_long_capture_loses_nothing`, in `live.rs`).
- **It is not remembered**: writing the contents of the packets to a disk is asked for each time.
- **Nobody waits for the disk** (0.2.46): stopping and saving answer at once if it takes less than 0.3 seconds and, if
  not, they go on in their own thread, with a copy of the list that shares the bytes. Only closing, or starting
  another capture, waits. Protocol 30: `CaptureStatus.stopping`, `Command::CaptureSaved`, `Event::Saving`.
- If Net Controller is killed, what was in memory is lost; the parts that were over are there.
- Protocol 27: `CaptureCommand::Start.keep`, `CaptureStatus.disk`, `CaptureFile.before` and `after`.

## The site in QUIC

Approved on 2026-12-28, for 0.2.42.

- **The first message of the client is sealed with a key that comes from the packet itself** (RFC 9001, 5.2). Opening
  it needs SHA-256 and AES-128-GCM, written in `cipher.rs`: some 200 lines instead of four dependencies. They keep
  no secret, so it does not matter that they give away how long they take. Do not use them for anything else.
- **The seal is checked.** What does not match, because it is damaged or its key comes from an earlier packet, says no
  site. What the server says is not opened: it has no name in it.
- **It is put together by connection**, up to 16 KB: with the keys of today it does not fit in one packet, and Chrome
  also shuffles it. The name is in the packet that completes it. Chosen, any of them tells it.
- With ECH, the name is that of whoever is in front of the site, such as Cloudflare. That is all that goes outside.
- The protocol does not change: the name was already a field like any other.

## The chart over time

Approved on 2026-12-28, for 0.2.43.

- **It is of the list**: the same search and the same conversation, from the first packet that matches to the last, so
  searching is also a way of looking closer. It is off each time Net Controller opens, to leave the room to the list.
- **At most 120 moments, each of a round length**: from 1 ms up, the shortest that is enough. They start at multiples
  of it, so they do not move while it captures. The engine adds up and the window only draws.
- **Speed, not bytes**, so the height means the same whatever each moment lasts. What was lost goes below, on its own
  scale, and is counted as in *Conversations*: what the capture itself missed is not in it. Packets of files that do
  not say which way they went are gray.
- **Each moment knows the place of its first packet in the list.** While it captures, places change as the oldest ones
  leave: choosing a moment asks again and looks for it by its time. One with nothing leads to the next packet.
- The bars, the scale and the keyboard are the ones of the chart of History, now in `chart.rs`.
- Protocol 28: `Command::Timeline`, `Event::Timeline` and `Moment`.

## Colors in the list

Approved on 2026-12-28, for 0.2.44.

- **Amber is for issues**, always and only one: the column already says which. `Issue::NotCaptured` has no color, since
  it is about the capture and not about the network.
- **A highlighted search hides nothing.** There are up to three, blue, turquoise and pink: green and purple already say
  which way a packet goes. Each keeps its color until it is removed, whatever happens to the others.
- **Never the color alone.** With some kinds of color blindness turquoise and pink are nearly the same, so the row has
  the number of its search, which is also read aloud. Every text can be read on every background, at 4.5 to 1 or more
  (`everything_can_be_read_on_a_colored_row`).
- **In a row that is several things**, the chosen one goes first, then the search with the lowest number, then the
  issue, whose cell stays amber in any case.
- **Only the rows in view are searched for their color.** Going to the next one does go through the packets, once, when
  asked. It is looked for by its number and not by its place, which changes as the oldest ones leave.
- **They are not remembered**: a search may say where somebody goes.
- Protocol 29: `Query.marks`, `PacketRow.mark`, `Command::Next` and `Event::Next`.

## From a byte to its field

Approved on 2026-12-28, for 0.2.45.

- **The smallest thing that has the byte**: fields go inside others, such as the name of the site in the message that
  says it. Between a field and a layer that take the same, the field, which says more.
- **With no field of its own, its layer.** The checksum of IPv4 is not shown, and still it can be told that it is IPv4.
  Outside of every layer nothing is marked.
- **Which byte is under the pointer comes from the column**: every line has the same shape and every letter the same
  width (`each_column_has_its_byte`). The gap after a number is also its own, so that there are no dead spots.
- Dragging over the bytes still selects them to copy. With the keyboard, the fields can be reached and mark their
  bytes.
- Only the window changes: the engine already said which bytes each thing takes.

## Left out

Filters with conditions, choosing the colors, coloring what adds up the packets, alerts about losses, keeping only the beginning of each packet, searching in every
part of a long capture at once, the site in the list when the first message of TLS over TCP comes in two packets,
opening files with a double click in Windows and choosing between Npcap and `pktmon` when both are there. In the
chart, looking closer at a stretch, leaving only its packets in the list, and drawing every part of a long capture at
once. In the bytes, showing the checksums and each option of TCP, and pressing those of a conversation that is
followed.
