use std::{collections::HashSet, io::ErrorKind, net::IpAddr, path::Path};

use controller_dissect::{RAW_IP, dissect};
use controller_engine::{
    packets::{self, Packets, Program},
    parts::{self, Parts},
    places::{Atlas, Listed},
    replay::{PcapFileSource, Saved},
    source::RawPacket,
};
use controller_protocol::*;

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

const OURS: [u8; 4] = [192, 168, 1, 10];
const THEIRS: [u8; 4] = [1, 2, 3, 4];

/// Between 192.168.1.10, which is this machine, and 1.2.3.4:443.
fn tcp(port: u16, flags: u8, inbound: bool) -> Vec<u8> {
    match inbound {
        true => piece((THEIRS, 443), (OURS, port), flags, (5, 9), b""),
        false => piece((OURS, port), (THEIRS, 443), flags, (5, 9), b""),
    }
}

type End = ([u8; 4], u16);

fn piece(from: End, to: End, flags: u8, numbers: (u32, u32), said: &[u8]) -> Vec<u8> {
    let length = 40 + said.len() as u16;
    let mut data = vec![0x45, 0];
    data.extend(length.to_be_bytes());
    data.extend([0, 0, 0, 0, 64, 6, 0, 0]);
    data.extend([from.0, to.0].concat());
    data.extend([from.1.to_be_bytes(), to.1.to_be_bytes()].concat());
    data.extend([numbers.0.to_be_bytes(), numbers.1.to_be_bytes()].concat());
    data.extend([0x50, flags, 0x10, 0, 0, 0, 0, 0]);
    data.extend(said);
    data
}

fn datagram(from: End, to: End, said: &[u8]) -> Vec<u8> {
    let length = 28 + said.len() as u16;
    let mut data = vec![0x45, 0];
    data.extend(length.to_be_bytes());
    data.extend([0, 0, 0, 0, 64, 17, 0, 0]);
    data.extend([from.0, to.0].concat());
    data.extend([from.1.to_be_bytes(), to.1.to_be_bytes()].concat());
    data.extend((length - 20).to_be_bytes());
    data.extend([0, 0]);
    data.extend(said);
    data
}

const PROGRAM: End = (OURS, 50_000);
const WEB: End = (THEIRS, 80);

/// What each side said, and how much is missing before each part.
fn talk(packets: &Packets, id: u32) -> (Vec<(bool, u64, String)>, Option<Sealed>) {
    match packets.conversation(id) {
        Event::Conversation {
            parts,
            sealed,
            more: false,
        } => {
            let said = |part: TalkPart| {
                let text = String::from_utf8_lossy(&part.data).into_owned();
                (part.sent, part.missing, text)
            };
            (parts.into_iter().map(said).collect(), sealed)
        }
        other => panic!("{other:?}"),
    }
}

fn sums(packets: &Packets, by: Traffic, filter: &str) -> Vec<TrafficRow> {
    let query = Query {
        traffic: Some(by),
        ..query(filter)
    };
    match packets.query(&query, &Atlas::default()) {
        Event::TrafficRows { total, rows, .. } => {
            assert_eq!(total as usize, rows.len());
            rows
        }
        other => panic!("{other:?}"),
    }
}

/// From a file, without saying which way it goes.
fn restore(packets: &mut Packets, ts_us: u64, data: Vec<u8>, comment: Option<&str>) -> bool {
    let read = dissect(RAW_IP, &data);
    let saved = Saved {
        raw: RawPacket {
            ts_us,
            orig_len: data.len() as u32,
            data,
        },
        link: RAW_IP,
        inbound: None,
        comment: comment.map(String::from),
    };
    packets.restore(saved, read)
}

fn add(packets: &mut Packets, ts_us: u64, data: Vec<u8>) {
    let ours = HashSet::from([IpAddr::from([192, 168, 1, 10])]);
    let read = dissect(RAW_IP, &data);
    let orig_len = data.len() as u32;
    let raw = RawPacket {
        ts_us,
        orig_len,
        data,
    };
    packets.add(raw, RAW_IP, read, &ours);
}

fn program(pid: u32, name: &str) -> Program {
    Program {
        key: Some(ProcessKey { pid, started_ms: 1 }),
        name: name.into(),
        path: None,
        services: vec![],
    }
}

fn query(filter: &str) -> Query {
    Query {
        view: View::Packets,
        filter: filter.into(),
        sort: None,
        process: None,
        active: false,
        reach: None,
        past: None,
        traffic: None,
        severity: None,
        marks: vec![],
        spanish: false,
        offset: 0,
        limit: 50,
    }
}

fn rows(packets: &Packets, query: &Query) -> (u32, Vec<PacketRow>) {
    match packets.query(query, &Atlas::default()) {
        Event::PacketRows { total, rows, .. } => (total, rows),
        other => panic!("{other:?}"),
    }
}

/// Two connections, of chrome.exe and of someone not known.
fn sample() -> Packets {
    let mut packets = Packets::default();
    add(&mut packets, 1_000_000, tcp(50_000, SYN, false));
    add(&mut packets, 1_000_250, tcp(50_000, SYN | ACK, true));
    add(&mut packets, 1_000_300, tcp(50_001, SYN, false));
    let pending = packets.pending();
    assert_eq!(pending.len(), 2, "both directions are the same connection");
    packets.belongs(pending[0].0, 10, Some(program(10, "Chrome.exe")));
    packets
}

#[test]
fn each_packet_with_its_program_and_direction() {
    let packets = sample();
    let (total, rows) = rows(&packets, &query(""));
    assert_eq!(total, 3);
    let seen: Vec<_> = rows
        .iter()
        .map(|row| (row.id, row.at_us, row.process_name.as_deref(), row.inbound))
        .collect();
    let chrome = Some("Chrome.exe");
    assert_eq!(
        seen,
        [
            (1, 0, chrome, Some(false)),
            (2, 250, chrome, Some(true)),
            (3, 300, None, Some(false)),
        ]
    );
    assert_eq!(rows[1].source.as_deref(), Some("1.2.3.4:443"));
    assert_eq!(rows[1].destination.as_deref(), Some("192.168.1.10:50000"));
    assert_eq!((&*rows[1].protocol, rows[1].bytes), ("TCP", 40));
}

#[test]
fn searches_in_everything_and_by_pages() {
    let packets = sample();
    for (filter, ids) in [
        ("chrome", vec![1, 2]),
        ("CHROME ack", vec![2]),
        ("1.2.3.4:443", vec![1, 2, 3]),
        ("50001", vec![3]),
        ("program:chrome ip:1.2.3.4", vec![1, 2]),
        ("port:50001", vec![3]),
        ("-program:chrome", vec![3]),
        ("nothing", vec![]),
    ] {
        let (total, rows) = rows(&packets, &query(filter));
        let found: Vec<_> = rows.iter().map(|row| row.id).collect();
        assert_eq!(
            (found, total as usize),
            (ids.clone(), ids.len()),
            "{filter}"
        );
    }
    for filter in ["", "tcp"] {
        let page = Query {
            offset: 1,
            limit: 1,
            ..query(filter)
        };
        let (total, rows) = rows(&packets, &page);
        assert_eq!((total, rows.len(), rows[0].id), (3, 1, 2), "{filter}");
    }
}

#[test]
fn a_program_found_late_or_only_by_its_pid() {
    let mut packets = sample();
    let [(flow, _, None)] = packets.pending()[..] else {
        panic!()
    };
    packets.belongs(flow, 77, None);
    let row = rows(&packets, &query("77")).1.remove(0);
    assert_eq!((row.id, row.pid, row.process), (3, Some(77), None));
    assert_eq!(
        packets.pending()[0].2,
        Some(77),
        "its name is still missing"
    );
    // It is not looked for forever.
    add(&mut packets, 7_000_000, tcp(50_000, ACK, false));
    assert!(packets.pending().is_empty());
}

#[test]
fn the_same_ports_may_be_of_another_program_later() {
    let mut packets = sample();
    add(&mut packets, 2_000_000, tcp(50_000, SYN, false));
    let pending = packets.pending();
    let (flow, ..) = *pending.last().unwrap();
    packets.belongs(flow, 20, Some(program(20, "curl.exe")));
    add(&mut packets, 2_000_100, tcp(50_000, ACK, true));
    // Neither does a long silence keep the program.
    add(&mut packets, 90_000_000, tcp(50_000, ACK, true));
    let (_, rows) = rows(&packets, &query("50000"));
    let names: Vec<_> = rows.iter().map(|row| row.process_name.as_deref()).collect();
    let (chrome, curl) = (Some("Chrome.exe"), Some("curl.exe"));
    assert_eq!(names, [chrome, chrome, curl, curl, None]);
}

#[test]
fn the_oldest_make_room() {
    let mut packets = Packets::with_room(2, usize::MAX);
    for n in 0..5 {
        add(&mut packets, u64::from(n), tcp(50_000 + n, SYN, false));
    }
    let status = packets.status();
    assert_eq!((status.packets, status.discarded), (2, 3));
    assert_eq!(packets.pending().len(), 2, "the rest is forgotten");
    let (_, left) = rows(&packets, &query(""));
    assert_eq!((left[0].id, left[0].at_us), (4, 3));
    assert!(matches!(packets.packet(4), Event::Packet { id: 4, .. }));
    let gone = |event| {
        matches!(
            event,
            Event::Error {
                code: ErrorCode::NotFound,
                ..
            }
        )
    };
    assert!(gone(packets.packet(3)) && gone(packets.packet(6)));

    let mut packets = Packets::with_room(100, 1_000);
    for n in 0..5 {
        add(&mut packets, n, tcp(50_000, ACK, false));
    }
    assert_eq!(packets.status().packets, 2, "by size too");
    packets.clear();
    assert_eq!(packets.status(), CaptureStatus::default());
    add(&mut packets, 9, tcp(50_000, ACK, false));
    assert_eq!(rows(&packets, &query("")).1[0].id, 6, "the numbers go on");
}

#[test]
fn what_a_packet_says() {
    let packets = sample();
    let Event::Packet { data, layers, .. } = packets.packet(1) else {
        panic!()
    };
    assert_eq!(data, tcp(50_000, SYN, false));
    assert_eq!(layers.len(), 2);
    let port = &layers[1].fields[1];
    assert_eq!((&*port.name, &*port.value), ("Destination port", "443"));
    assert_eq!((port.start, port.end), (22, 24));
}

#[test]
fn saved_with_the_program_in_the_comment() {
    let mut packets = sample();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("José.pcapng");
    assert_eq!(save(&mut packets, &path).unwrap(), 3);
    let bytes = std::fs::read(&path).unwrap();
    let says = |text: &[u8]| bytes.windows(text.len()).any(|part| part == text);
    assert!(says(b"Chrome.exe (10)"));

    let mut source = PcapFileSource::open(&path).unwrap();
    let first = source.next_saved().unwrap().unwrap();
    assert_eq!(first.link, RAW_IP);
    let first = first.raw;
    assert_eq!((first.ts_us, first.orig_len), (1_000_000, 40));
    assert_eq!(first.data, tcp(50_000, SYN, false));
    assert!(save(&mut packets, Path::new("nowhere/a.pcapng")).is_err());
}

/// If it cannot be finished, the one there was is still whole.
#[test]
fn saving_over_a_file_does_not_touch_it_until_the_new_one_is_whole() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.pcapng");
    std::fs::write(&path, "the one there was").unwrap();
    let mut before = std::fs::File::open(&path).unwrap();
    assert_eq!(save(&mut sample(), &path).unwrap(), 3);
    let mut text = String::new();
    std::io::Read::read_to_string(&mut before, &mut text).unwrap();
    assert_eq!(text, "the one there was");
    assert!(PcapFileSource::open(&path).is_ok());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn as_a_table() {
    let (csv, count) = sample()
        .csv(&query("chrome"), ';', &Atlas::default())
        .unwrap();
    assert_eq!(count, 2);
    let lines: Vec<_> = csv.trim_start_matches('\u{feff}').lines().collect();
    assert_eq!(
        lines[0],
        "time;name;pid;direction;source;destination;proto;bytes;info;issue"
    );
    assert_eq!(
        lines[2],
        "0.000250;Chrome.exe;10;in;1.2.3.4:443;192.168.1.10:50000;TCP;40;SYN ACK seq=5 ack=9 win=4096 len=0;"
    );
}

#[test]
fn a_conversation_is_put_back_together() {
    let mut packets = Packets::default();
    let mut now = 0;
    let mut say = |sent: bool, flags, numbers, said: &[u8]| {
        now += 10;
        let data = match sent {
            true => piece(PROGRAM, WEB, flags, numbers, said),
            false => piece(WEB, PROGRAM, flags, numbers, said),
        };
        add(&mut packets, now, data);
    };
    // The numbers go round in the middle of it.
    let (here, there) = (u32::MAX - 2, 700);
    say(true, SYN, (here, 0), b"");
    say(true, SYN, (here, 0), b"");
    say(false, SYN | ACK, (there, here.wrapping_add(1)), b"");
    say(true, ACK, (here.wrapping_add(1), there + 1), b"GET /");
    say(true, ACK, (here.wrapping_add(6), there + 1), b" now");
    say(true, ACK, (here.wrapping_add(1), there + 1), b"GET /"); // again
    say(false, ACK, (there + 4, here.wrapping_add(10)), b"lo "); // before its turn
    say(false, ACK, (there + 1, here.wrapping_add(10)), b"hel");
    say(false, ACK, (there + 1, here.wrapping_add(10)), b"hello you"); // again, and more
    // Four that nobody saw, but the other side has them.
    say(false, ACK, (there + 14, here.wrapping_add(10)), b"end");
    say(true, ACK, (here.wrapping_add(10), there + 17), b"bye");
    add(
        &mut packets,
        500,
        piece((OURS, 50_001), WEB, SYN, (1, 0), b""),
    );

    let (_, all) = rows(&packets, &query(""));
    let id = all[0].conversation.unwrap();
    let (said, sealed) = talk(&packets, id);
    let part = |sent, missing, text: &str| (sent, missing, text.to_string());
    let expected = [
        part(true, 0, "GET / now"),
        part(false, 0, "hello you"),
        part(false, 4, "end"),
        part(true, 0, "bye"),
    ];
    assert_eq!(said, expected);
    assert_eq!(sealed, None);

    let only = Query {
        traffic: Some(Traffic::Conversation(id)),
        ..query("")
    };
    assert_eq!(rows(&packets, &only).0, 11);
    let gone = packets.conversation(99);
    assert!(matches!(gone, Event::Error { .. }), "{gone:?}");
}

#[test]
fn what_is_missing_at_the_end_is_also_said() {
    let mut packets = Packets::default();
    add(&mut packets, 1, piece(PROGRAM, WEB, ACK, (1, 1), b"a"));
    add(&mut packets, 2, piece(PROGRAM, WEB, ACK, (12, 1), b"b"));
    let (said, _) = talk(&packets, 0);
    assert_eq!(said, [(true, 0, "a".into()), (true, 10, "b".into())]);
}

#[test]
fn from_where_it_is_encrypted_and_with_whom() {
    // A hello that takes two packets, with the site in the second one, after asking a proxy.
    let site = b"example.com";
    let mut hello = vec![3, 3];
    hello.extend([7; 32]);
    hello.extend([0, 0, 2, 0x13, 1, 1, 0]);
    let mut asked = vec![0, 0, 0, 16, 0, 14, 0, 0, 11];
    asked.extend(site);
    let mut extensions = vec![0, 0xff, 0, 200];
    extensions.extend([0; 200]);
    extensions.extend(asked);
    hello.extend((extensions.len() as u16).to_be_bytes());
    hello.extend(extensions);
    let mut record = vec![1, 0];
    record.extend((hello.len() as u16).to_be_bytes());
    record.extend(hello);
    let mut said = vec![22, 3, 1];
    said.extend((record.len() as u16).to_be_bytes());
    said.extend(record);
    let (first, second) = said.split_at(100);

    let mut packets = Packets::default();
    let proxy = (THEIRS, 8080);
    let start = b"CONNECT example.com:443 HTTP/1.1\r\n\r\n";
    let at = 1 + start.len() as u32;
    add(&mut packets, 1, piece(PROGRAM, proxy, ACK, (1, 1), start));
    add(&mut packets, 2, piece(PROGRAM, proxy, ACK, (at, 1), first));
    add(
        &mut packets,
        3,
        piece(PROGRAM, proxy, ACK, (at + 100, 1), second),
    );
    add(
        &mut packets,
        4,
        piece(proxy, PROGRAM, ACK, (1, at), &[23, 3, 3, 0, 1, 9]),
    );
    let (said, sealed) = talk(&packets, 0);
    assert_eq!((said.len(), said[0].2.as_bytes()), (3, &start[..]));
    let expected = Sealed {
        from: 1,
        protocol: "TLS".into(),
        host: Some("example.com".into()),
    };
    assert_eq!(sealed, Some(expected));
}

#[test]
fn a_long_conversation_is_cut() {
    let mut packets = Packets::default();
    let long = vec![b'a'; 60_000];
    for n in 0..20 {
        add(
            &mut packets,
            n.into(),
            piece(PROGRAM, WEB, ACK, (1 + n * 60_000, 1), &long),
        );
    }
    let Event::Conversation { parts, more, .. } = packets.conversation(0) else {
        panic!()
    };
    assert_eq!((parts.len(), parts[0].data.len(), more), (1, 1 << 20, true));
}

#[test]
fn within_this_machine_both_sides_are_one_conversation() {
    let mut packets = Packets::default();
    let (one, other) = ((OURS, 50_000), (OURS, 3000));
    add(&mut packets, 1, piece(one, other, SYN, (1, 0), b""));
    add(&mut packets, 2, piece(other, one, SYN | ACK, (1, 2), b""));
    add(&mut packets, 3, piece(one, other, ACK, (2, 2), b"ping"));
    add(&mut packets, 4, piece(other, one, ACK, (2, 6), b"pong"));
    for (flow, _, _) in packets.pending() {
        let name = ["client.exe", "server.exe"][flow as usize];
        packets.belongs(flow, 10 + flow, Some(program(10 + flow, name)));
    }
    let (said, _) = talk(&packets, 0);
    assert_eq!(said, [(true, 0, "ping".into()), (false, 0, "pong".into())]);
    let rows = sums(&packets, Traffic::Conversations, "");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.process_name.as_deref(), Some("client.exe"));
    assert_eq!(row.remote.as_deref(), Some("192.168.1.10:3000"));
    assert_eq!((row.packets, row.up_bytes, row.down_bytes), (4, 84, 84));
    // Opened again, it is another one, and so is what answers.
    add(&mut packets, 5, piece(one, other, SYN, (90, 0), b""));
    add(&mut packets, 6, piece(other, one, SYN | ACK, (1, 91), b""));
    let rows = sums(&packets, Traffic::Conversations, "");
    let counts: Vec<_> = rows.iter().map(|row| row.packets).collect();
    assert_eq!(counts, [4, 2]);
}

/// The ones that only confirm, and those with the rest of what one began, are of it too.
#[test]
fn every_packet_is_of_the_protocol_of_its_conversation() {
    let mut packets = Packets::default();
    let get = b"GET / HTTP/1.1\r\n\r\n";
    add(&mut packets, 1, piece(PROGRAM, WEB, SYN, (0, 0), b""));
    add(&mut packets, 2, piece(PROGRAM, WEB, ACK, (1, 1), get));
    add(
        &mut packets,
        3,
        piece(WEB, PROGRAM, ACK, (1, 19), b"the rest"),
    );
    let other = (OURS, 50_009);
    add(&mut packets, 4, piece(other, WEB, SYN, (0, 0), b""));
    let rows = sums(&packets, Traffic::Protocols, "");
    let seen: Vec<_> = rows
        .iter()
        .map(|row| (&*row.protocol, row.packets))
        .collect();
    assert_eq!(seen, [("HTTP", 3), ("TCP", 1)]);
    let rows = sums(&packets, Traffic::Conversations, "");
    let seen: Vec<_> = rows.iter().map(|row| &*row.protocol).collect();
    assert_eq!(seen, ["HTTP", "TCP"]);
}

#[test]
fn how_it_adds_up() {
    let mut packets = sample();
    let dns = datagram((OURS, 50_002), (THEIRS, 53), &[0; 12]);
    add(&mut packets, 3_000_000, dns);
    let arp = [&[0, 1, 8, 0, 6, 4, 0, 1][..], &[0; 20]].concat();
    let frame = [&[0; 12][..], &[8, 6], &arp].concat();
    let raw = RawPacket {
        ts_us: 3_500_000,
        orig_len: 60,
        data: frame.clone(),
    };
    packets.add(raw, 1, dissect(1, &frame), &HashSet::new());

    let rows = sums(&packets, Traffic::Conversations, "");
    let seen: Vec<_> = rows
        .iter()
        .map(|row| (row.process_name.as_deref(), &*row.protocol, row.packets))
        .collect();
    let chrome = Some("Chrome.exe");
    assert_eq!(
        seen,
        [(chrome, "TCP", 2), (None, "TCP", 1), (None, "DNS", 1)]
    );
    let first = &rows[0];
    assert_eq!(
        (first.up_bytes, first.down_bytes, first.bytes),
        (40, 40, 80)
    );
    assert_eq!((first.duration_us, first.pid), (250, Some(10)));

    let rows = sums(&packets, Traffic::Applications, "");
    let seen: Vec<_> = rows
        .iter()
        .map(|row| (row.process_name.as_deref(), row.packets))
        .collect();
    assert_eq!(seen, [(chrome, 2), (None, 3)]);

    let rows = sums(&packets, Traffic::Protocols, "");
    let seen: Vec<_> = rows.iter().map(|row| (&*row.protocol, row.bytes)).collect();
    assert_eq!(seen, [("TCP", 120), ("DNS", 40), ("ARP", 60)]);
    // The search goes before adding up.
    assert_eq!(sums(&packets, Traffic::Protocols, "chrome")[0].bytes, 80);

    let sorted = Query {
        traffic: Some(Traffic::Protocols),
        sort: Some(Sort {
            column: Column::Packets,
            desc: false,
        }),
        ..query("tcp")
    };
    let (csv, count) = packets.csv(&sorted, ';', &Atlas::default()).unwrap();
    assert_eq!(count, 1);
    let lines: Vec<_> = csv.trim_start_matches('\u{feff}').lines().collect();
    assert_eq!(
        lines,
        [
            "name;pid;local;remote;country;owner;listed;proto;packets;losses;down_bytes;up_bytes;total;duration",
            ";;;;;;;TCP;3;0;40;80;120;300"
        ]
    );
}

#[test]
fn of_another_computer_the_one_that_opens_it_goes_first() {
    let mut packets = Packets::default();
    // It was already open: the higher port is not the server's.
    assert!(restore(
        &mut packets,
        1,
        piece(WEB, PROGRAM, ACK, (1, 1), b"a"),
        None
    ));
    assert!(restore(
        &mut packets,
        2,
        piece(PROGRAM, WEB, ACK, (1, 2), b"b"),
        None
    ));
    // Whoever asks for it, even with the lower one.
    let (low, high) = ((OURS, 40_000), (THEIRS, 60_000));
    assert!(restore(
        &mut packets,
        3,
        piece(low, high, SYN, (1, 0), b""),
        None
    ));
    assert!(restore(
        &mut packets,
        4,
        piece(high, low, SYN | ACK, (1, 2), b""),
        None
    ));
    assert!(restore(
        &mut packets,
        5,
        piece(low, high, ACK, (2, 2), b"c"),
        None
    ));
    let rows = sums(&packets, Traffic::Conversations, "");
    let seen: Vec<_> = rows
        .iter()
        .map(|row| (row.remote.as_deref().unwrap(), row.packets, row.up_bytes))
        .collect();
    assert_eq!(seen, [("1.2.3.4:80", 2, 41), ("1.2.3.4:60000", 3, 81)]);
    let (_, all) = self::rows(&packets, &query(""));
    assert!(all.iter().all(|row| row.inbound.is_none()));
}

#[test]
fn a_program_from_a_file_is_only_a_name() {
    let of = |comment| {
        let mut packets = Packets::default();
        restore(&mut packets, 1, tcp(50_000, ACK, false), Some(comment));
        assert!(packets.pending().is_empty(), "nobody is asked whose it is");
        let row = rows(&packets, &query("")).1.remove(0);
        assert_eq!(row.process, None);
        (row.process_name, row.pid)
    };
    let name = |name: &str| Some(name.to_string());
    assert_eq!(
        of("My app (x86).exe (12)"),
        (name("My app (x86).exe"), Some(12))
    );
    assert_eq!(of("System (4)"), (name("System"), Some(4)));
    assert_eq!(of("PID 77"), (None, Some(77)));
    for other in [
        "retransmission (3)",
        "a.exe",
        "PID x",
        "a\nb.exe (3)",
        ")",
        "",
    ] {
        assert_eq!(of(other), (None, None), "{other}");
    }
}

#[test]
fn of_a_file_that_does_not_fit_the_beginning_stays() {
    let mut packets = Packets::with_room(2, usize::MAX);
    let fits = [0, 1, 2].map(|n| restore(&mut packets, n, tcp(50_000, ACK, false), None));
    assert_eq!(fits, [true, true, false]);
    let status = packets.status();
    assert_eq!(
        (status.packets, status.discarded, status.unsaved),
        (2, 0, false)
    );
    assert_eq!(rows(&packets, &query("")).1[0].id, 1);
}

#[test]
fn it_is_known_whether_they_are_saved() {
    let mut packets = sample();
    assert!(packets.status().unsaved);
    let dir = tempfile::tempdir().unwrap();
    save(&mut packets, &dir.path().join("a.pcapng")).unwrap();
    assert!(!packets.status().unsaved);
    // One that comes while they are being written is not in the file.
    let before = packets.all();
    add(&mut packets, 9_000_000, tcp(50_000, ACK, false));
    packets.saved(&before);
    assert!(packets.status().unsaved);
}

fn save(packets: &mut Packets, path: &Path) -> std::io::Result<usize> {
    let all = packets.all();
    packets::save(path, &all)?;
    packets.saved(&all);
    Ok(all.len())
}

/// Everything in the file, as opening it does.
fn reopened(bytes: &[u8]) -> Packets {
    let mut packets = Packets::default();
    if let Ok(mut source) = PcapFileSource::from_reader(bytes) {
        while let Ok(Some(saved)) = source.next_saved() {
            let read = dissect(saved.link, &saved.raw.data);
            packets.restore(saved, read);
        }
    }
    packets
}

fn saved(packets: &mut Packets) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.pcapng");
    save(packets, &path).unwrap();
    std::fs::read(path).unwrap()
}

#[test]
fn opened_again_it_is_the_same() {
    let mut packets = sample();
    // Of another kind: each one is read as those of its own interface.
    let data = [&[2, 0, 0, 0][..], &tcp(50_003, SYN, false)].concat();
    let raw = RawPacket {
        ts_us: 1_000_400,
        orig_len: 99,
        data: data.clone(),
    };
    let ours = HashSet::from([IpAddr::from(OURS)]);
    packets.add(raw, 0, dissect(0, &data), &ours);
    let unlinked = |packets: &Packets| {
        let (_, mut rows) = rows(packets, &query(""));
        rows.iter_mut().for_each(|row| row.process = None);
        rows
    };
    let again = reopened(&saved(&mut packets));
    assert_eq!(unlinked(&again), unlinked(&packets));
    assert_eq!(rows(&again, &query("50003")).1[0].bytes, 99);
}

/// They come from anyone: whatever is in them, it is read or left.
#[test]
fn a_damaged_file_breaks_nothing() {
    let mut packets = sample();
    let mut say = |n, said: &[u8]| {
        add(
            &mut packets,
            n,
            piece(PROGRAM, WEB, ACK, (n as u32 * 50, 1), said),
        );
        add(&mut packets, n, datagram((OURS, 6000), (THEIRS, 53), said));
        add(&mut packets, n, datagram((OURS, 6001), (THEIRS, 443), said));
    };
    say(1, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    say(
        2,
        &[22, 3, 1, 0, 60, 1, 0, 0, 56, 3, 3, 1, 2, 3, 4, 5, 6, 7],
    );
    let whole = saved(&mut packets);
    // Always the same ones: a failure can be repeated.
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % below as u64) as usize
    };
    for _ in 0..3_000 {
        let cut = random(2) * random(whole.len());
        let mut bytes = whole[..whole.len() - cut].to_vec();
        for _ in 0..=random(4) {
            let at = random(bytes.len());
            bytes[at] = random(256) as u8;
        }
        let packets = reopened(&bytes);
        for by in [
            Traffic::Conversations,
            Traffic::Applications,
            Traffic::Protocols,
        ] {
            for row in sums(&packets, by, "") {
                if let Some(id) = row.conversation {
                    assert!(matches!(
                        packets.conversation(id),
                        Event::Conversation { .. }
                    ));
                }
            }
        }
    }
}

#[test]
fn conversations_say_where_they_go() {
    let countries = "93.0.0.0,93.255.255.255,DE\n";
    let owners = "93.0.0.0,93.255.255.255,1,Edge\n";
    let names = |_: &str| {
        Some(Country {
            code: "DE".into(),
            es: "Alemania".into(),
            en: "Germany".into(),
        })
    };
    let listed = "{\"cidr\":\"93.184.0.0/16\"}\n{\"records\":1}\n";
    let listed = Listed::read(listed.as_bytes()).unwrap();
    let atlas = Atlas::read(countries.as_bytes(), owners.as_bytes(), names).unwrap();
    let atlas = atlas.with(listed);
    let mut packets = Packets::default();
    let far = ([93, 184, 216, 34], 443);
    add(&mut packets, 1, piece(PROGRAM, far, SYN, (0, 0), b""));
    add(&mut packets, 2, piece(far, PROGRAM, SYN | ACK, (0, 1), b""));
    add(
        &mut packets,
        3,
        piece(PROGRAM, ([8, 8, 8, 8], 443), SYN, (0, 0), b""),
    );
    let ask = |filter: &str, by, spanish| {
        let query = Query {
            traffic: Some(by),
            severity: None,
            marks: vec![],
            spanish,
            ..query(filter)
        };
        match packets.query(&query, &atlas) {
            Event::TrafficRows { rows, .. } => rows,
            other => panic!("{other:?}"),
        }
    };
    let all = ask("", Traffic::Conversations, true);
    let owner = |row: &TrafficRow| row.place.as_ref().and_then(|place| place.owner.clone());
    let owners: Vec<_> = all.iter().map(owner).collect();
    assert_eq!(owners, [Some("Edge".into()), None]);
    for (filter, spanish, count) in [
        ("alemania", true, 1),
        ("alemania", false, 0),
        ("germany edge", false, 1),
        ("country:germany owner:edge port:443", false, 1),
        ("ip:93.0.0.0/8", false, 1),
        ("lista:sí", true, 1),
        ("lista:sí -país:alemania", true, 0),
    ] {
        let rows = ask(filter, Traffic::Conversations, spanish);
        assert_eq!(rows.len(), count, "{filter}");
        assert!(rows.iter().all(|row| row.packets == 2));
    }
    let refused = packets.query(&query("country:germany"), &atlas);
    assert!(
        matches!(
            refused,
            Event::Error {
                code: ErrorCode::NoField,
                ..
            }
        ),
        "one by one they say nothing of it"
    );
    let programs = ask("", Traffic::Applications, true);
    assert!(programs.iter().all(|row| row.place.is_none()));
}

/// The issue of each packet, in order.
fn issues(packets: &Packets) -> Vec<Option<Issue>> {
    let (_, rows) = rows(packets, &query(""));
    rows.into_iter().map(|row| row.issue).collect()
}

/// One after the other, a millisecond apart.
fn sequence(pieces: &[Vec<u8>]) -> Packets {
    let mut packets = Packets::default();
    for (at, piece) in (1..).zip(pieces) {
        add(&mut packets, at * 1000, piece.clone());
    }
    packets
}

fn up(flags: u8, numbers: (u32, u32), said: &[u8]) -> Vec<u8> {
    piece(PROGRAM, WEB, flags, numbers, said)
}

fn down(flags: u8, numbers: (u32, u32), said: &[u8]) -> Vec<u8> {
    piece(WEB, PROGRAM, flags, numbers, said)
}

const FIN: u8 = 0x01;
const RST: u8 = 0x04;

#[test]
fn a_healthy_conversation_has_nothing_to_tell() {
    let healthy = sequence(&[
        up(SYN, (u32::MAX - 3, 0), b""), // the numbers go round
        down(SYN | ACK, (100, u32::MAX - 2), b""),
        up(ACK, (u32::MAX - 2, 101), b""),
        up(ACK, (u32::MAX - 2, 101), b"hello"),
        up(ACK, (2, 101), b" there"),
        down(ACK, (101, 8), b"hi"),
        down(ACK, (103, 8), b""),
        // To know whether it is still there, with and without a byte that was already said.
        up(ACK, (7, 103), b""),
        up(ACK, (7, 103), b"e"),
        up(ACK, (7, 103), b"e"),
        down(FIN | ACK, (103, 8), b""),
        up(ACK, (8, 104), b""),
        // It had already said goodbye: nothing is lost.
        up(RST | ACK, (8, 104), b""),
    ]);
    assert_eq!(issues(&healthy), [None; 13]);
}

#[test]
fn what_is_sent_again_and_what_is_missing() {
    let packets = sequence(&[
        up(ACK, (10, 1), b"one"),
        up(ACK, (13, 1), b"two"),
        up(ACK, (13, 1), b"two"),
        // The next two, put together with something new.
        up(ACK, (13, 1), b"twothree"),
        // Nine bytes that have not been seen.
        up(ACK, (30, 1), b"five"),
        up(ACK, (34, 1), b"six"),
        // They come late, in two times: it is not known whether they were lost.
        up(ACK, (21, 1), b"fou"),
        up(ACK, (24, 1), b"r  .  "),
        up(ACK, (21, 1), b"fou"),
        up(FIN | ACK, (37, 1), b""),
        up(FIN | ACK, (37, 1), b""),
    ]);
    let (again, missing) = (Some(Issue::Repeated), Some(Issue::Missing));
    assert_eq!(
        issues(&packets),
        [
            None, None, again, again, missing, None, None, None, again, None, again
        ]
    );
    let rows = sums(&packets, Traffic::Conversations, "");
    assert_eq!((rows[0].losses, rows[0].packets), (5, 11));
}

#[test]
fn in_doubt_nothing_is_told() {
    // From before the capture began: it was not seen, so it is not known to be repeated.
    let begun = sequence(&[up(ACK, (100, 1), b"now"), up(ACK, (90, 1), b"before")]);
    assert_eq!(issues(&begun), [None; 2]);
    // Another connection with the same ports, whose beginning was not seen.
    let other = sequence(&[
        up(ACK, (100, 1), b"now"),
        up(ACK, (2_000_000_000, 1), b"far"),
        up(ACK, (2_000_000_003, 1), b"near"),
    ]);
    assert_eq!(issues(&other), [None; 3]);
    // The other side is full, and is asked whether it still is.
    let full = |numbers| {
        let mut data = down(ACK, numbers, b"");
        data[34..36].copy_from_slice(&[0, 0]);
        data
    };
    let waiting = sequence(&[
        up(ACK, (10, 1), b"all of it"),
        full((1, 19)),
        up(ACK, (19, 1), b"n"),
        full((1, 19)),
        up(ACK, (19, 1), b"n"),
        full((1, 19)),
        down(ACK, (1, 19), b""),
        up(ACK, (19, 1), b"now yes"),
    ]);
    assert_eq!(issues(&waiting), [None; 8]);
    // After a long silence.
    let mut quiet = Packets::default();
    add(&mut quiet, 1, up(ACK, (10, 1), b"one"));
    add(&mut quiet, 100_000_000, up(ACK, (500, 1), b"two"));
    assert_eq!(issues(&quiet), [None; 2]);
}

#[test]
fn a_connection_that_is_not_answered_refused_or_cut() {
    let (silence, refused) = (Some(Issue::NoAnswer), Some(Issue::Refused));
    let alone = sequence(&[
        up(SYN, (5, 0), b""),
        up(SYN, (5, 0), b""),
        up(SYN, (5, 0), b""),
        down(SYN | ACK, (9, 6), b""),
        down(SYN | ACK, (9, 6), b""),
    ]);
    let again = Some(Issue::Repeated);
    assert_eq!(issues(&alone), [None, silence, silence, None, again]);
    // Windows insists when it is told no.
    let closed = sequence(&[
        up(SYN, (5, 0), b""),
        down(RST | ACK, (0, 6), b""),
        up(SYN, (5, 0), b""),
        down(RST | ACK, (0, 6), b""),
        up(SYN, (5, 0), b""),
        up(SYN, (5, 0), b""),
    ]);
    assert_eq!(
        issues(&closed),
        [None, refused, None, refused, None, silence]
    );
    let cut = sequence(&[
        up(SYN, (5, 0), b""),
        down(SYN | ACK, (9, 6), b""),
        up(ACK, (6, 10), b"hello"),
        down(RST | ACK, (10, 11), b""),
        down(RST, (10, 0), b""),
        // The same ports, for another one.
        up(SYN, (5_000, 0), b""),
        down(SYN | ACK, (70, 5_001), b""),
        up(ACK, (5_001, 71), b"hello"),
    ]);
    let mut expected = [None; 8];
    expected[3] = Some(Issue::Cut);
    assert_eq!(issues(&cut), expected);
}

/// Within this machine each side has its own flow.
#[test]
fn also_within_this_machine() {
    let (one, other) = ((OURS, 50_000), (OURS, 3000));
    let packets = sequence(&[
        piece(one, other, SYN, (1, 0), b""),
        piece(other, one, RST | ACK, (0, 2), b""),
        piece(one, other, SYN, (90, 0), b""),
        piece(other, one, SYN | ACK, (1, 91), b""),
        piece(one, other, ACK, (91, 2), b"ping"),
        piece(one, other, ACK, (91, 2), b"ping"),
        piece(other, one, ACK, (2, 95), b"pong"),
    ]);
    let mut expected = [None; 7];
    expected[1] = Some(Issue::Refused);
    expected[5] = Some(Issue::Repeated);
    assert_eq!(issues(&packets), expected);
}

#[test]
fn what_the_capture_lost_is_not_blamed_on_the_network() {
    let mut packets = Packets::default();
    add(&mut packets, 1, up(ACK, (10, 1), b"one"));
    packets.fell_behind();
    add(&mut packets, 2, up(ACK, (30, 1), b"two"));
    assert_eq!(issues(&packets), [None, Some(Issue::NotCaptured)]);
    assert_eq!(sums(&packets, Traffic::Conversations, "")[0].losses, 0);
    // Another capture, after what there was.
    packets.resume();
    add(&mut packets, 3, up(ACK, (90, 1), b"one"));
    add(&mut packets, 4, up(ACK, (120, 1), b"two"));
    let missing = Some(Issue::Missing);
    let expected = [None, Some(Issue::NotCaptured), None, missing];
    assert_eq!(issues(&packets), expected);
    packets.clear();
    add(&mut packets, 5, up(ACK, (10, 1), b"one"));
    add(&mut packets, 6, up(ACK, (30, 1), b"two"));
    assert_eq!(issues(&packets), [None, missing]);
}

/// Some captures keep only the beginning of each packet.
#[test]
fn a_packet_kept_by_half_misses_nothing() {
    let mut packets = Packets::default();
    for (at, number) in [(1, 10), (2, 110)] {
        let mut data = up(ACK, (number, 1), &[7; 100]);
        let orig_len = data.len() as u32;
        data.truncate(60);
        let read = dissect(RAW_IP, &data);
        let raw = RawPacket {
            ts_us: at,
            orig_len,
            data,
        };
        packets.add(raw, RAW_IP, read, &HashSet::new());
    }
    assert_eq!(issues(&packets), [None; 2]);
}

#[test]
fn an_issue_can_be_searched_and_exported() {
    let packets = sequence(&[
        up(ACK, (10, 1), b"one"),
        up(ACK, (10, 1), b"one"),
        up(ACK, (30, 1), b"two"),
    ]);
    let found = |filter: &str, spanish| {
        let query = Query {
            spanish,
            ..query(filter)
        };
        let (_, rows) = rows(&packets, &query);
        rows.iter().map(|row| row.id).collect::<Vec<_>>()
    };
    assert_eq!(found("aviso:repetido", true), [2]);
    assert_eq!(found("issue:repeated", false), [2]);
    assert_eq!(found("aviso:falta", true), [3]);
    assert_eq!(found("-aviso:falta", true), [1, 2]);
    assert_eq!(found("aviso:", true), [1, 2, 3]);
    let (csv, _) = packets
        .csv(&query("issue:repeated"), ';', &Atlas::default())
        .unwrap();
    assert!(csv.contains(";Repeated\r\n"), "{csv}");
}

/// Two packets in memory, and two in each file: `count` go through, with a program from the third.
fn long_capture(start: String, most: u64, count: u64) -> (Packets, std::io::Result<Parts>) {
    let mut packets = Packets::with_room(2, usize::MAX);
    let mut parts = Parts::new(start, most, (2, 700), Box::new(|_| Ok(u64::MAX))).unwrap();
    packets.keep_old(true);
    for n in 0..count {
        add(&mut packets, n, tcp(50_000 + n as u16, ACK, false));
        for (flow, ..) in packets.pending() {
            packets.belongs(flow, 10, Some(program(10, "app.exe")));
        }
        if let Err(error) = parts.add(&packets.take_old()) {
            return (packets, Err(error));
        }
    }
    (packets, Ok(parts))
}

fn read_part(path: &str) -> Vec<(Option<String>, Option<String>)> {
    let opened = reopened(&std::fs::read(path).unwrap());
    let (_, rows) = rows(&opened, &query(""));
    let of = |row: PacketRow| (row.source, row.process_name);
    rows.into_iter().map(of).collect()
}

#[test]
fn a_long_capture_is_whole_on_disk_in_parts_that_open() {
    let dir = tempfile::tempdir().unwrap();
    let start = dir.path().join("a").to_string_lossy().into_owned();
    let (packets, parts) = long_capture(start.clone(), u64::MAX, 7);
    let last = parts.unwrap().end(&packets.all()).unwrap().unwrap();
    // 5 did not fit in memory, and the 2 that did are the last part.
    let mut path = Some(last.to_string_lossy().into_owned());
    let (mut found, mut sizes) = (Vec::new(), Vec::new());
    while let Some(one) = path {
        let part = read_part(&one);
        sizes.insert(0, part.len());
        found.splice(0..0, part);
        path = parts::file(one).before;
    }
    assert_eq!(sizes, [2, 2, 1, 2]);
    let app = Some("app.exe".to_string());
    let all = (0..7).map(|n| (Some(format!("192.168.1.10:{}", 50_000 + n)), app.clone()));
    assert_eq!(found, all.collect::<Vec<_>>());
    let first = parts::file(format!("{start}-part0001.pcapng"));
    assert_eq!(first.before, None);
    assert_eq!(first.after, Some(format!("{start}-part0002.pcapng")));
    assert_eq!(parts::file("C:\\other.pcapng".into()).after, None);
}

#[test]
fn a_long_capture_only_deletes_the_oldest_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::write(path("a-part0000.pcapng"), "of somebody else").unwrap();
    std::fs::write(path("other.pcapng"), "of somebody else").unwrap();
    let start = path("a").to_string_lossy().into_owned();
    let (packets, parts) = long_capture(start.clone(), 1_400, 12);
    let mut parts = parts.unwrap();
    parts.end(&packets.all()).unwrap();
    let status = parts.status();
    assert!(status.gone && status.bytes <= 1_400, "{status:?}");
    let mut left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
    left.sort_by_key(|entry| entry.as_ref().unwrap().file_name());
    let left = left.into_iter().map(|entry| entry.unwrap().file_name());
    let left: Vec<_> = left.map(|name| name.into_string().unwrap()).collect();
    assert!(left.starts_with(&["a-part0000.pcapng".into()]), "{left:?}");
    assert!(
        left.ends_with(&["a-part0006.pcapng".into(), "other.pcapng".into()]),
        "{left:?}"
    );
    assert!(!left.contains(&"a-part0001.pcapng".into()), "{left:?}");

    // It writes over nothing.
    let taken = Parts::new(start, u64::MAX, (2, 700), Box::new(|_| Ok(u64::MAX)));
    assert!(taken.is_ok(), "the first one was deleted");
    let start = path("b").to_string_lossy().into_owned();
    std::fs::write(path("b-part0001.pcapng"), "of somebody else").unwrap();
    let taken = Parts::new(start, u64::MAX, (2, 700), Box::new(|_| Ok(u64::MAX)));
    assert_eq!(taken.err().unwrap().kind(), ErrorKind::AlreadyExists);
}

#[test]
fn a_long_capture_does_not_fill_the_disk() {
    let dir = tempfile::tempdir().unwrap();
    let start = dir.path().join("a").to_string_lossy().into_owned();
    let nearly_full = Parts::new(start, u64::MAX, (2, 700), Box::new(|_| Ok(1 << 30)));
    assert_eq!(nearly_full.err().unwrap().kind(), ErrorKind::StorageFull);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

fn initial(name: &str) -> Vec<u8> {
    let mut all = include_str!("../../controller-dissect/tests/fixtures/quic.txt").lines();
    let hex = all.find_map(|line| line.strip_prefix(name)).unwrap().trim();
    let byte = |at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
    let said: Vec<_> = (0..hex.len()).step_by(2).map(byte).collect();
    datagram(PROGRAM, (THEIRS, 443), &said)
}

#[test]
fn quic_says_the_site_in_the_packet_that_completes_it() {
    let mut packets = Packets::default();
    add(&mut packets, 0, initial("middle"));
    // Another connection does not take part.
    add(
        &mut packets,
        1,
        datagram((OURS, 6_000), (THEIRS, 443), &initial("ends")[28..]),
    );
    add(
        &mut packets,
        2,
        datagram((THEIRS, 443), PROGRAM, &[0x40; 30]),
    );
    add(&mut packets, 3, initial("ends"));
    let infos = |packets: &Packets, filter: &str| {
        let (_, rows) = rows(packets, &query(filter));
        rows.into_iter().map(|row| row.info).collect::<Vec<_>>()
    };
    let all = ["Initial", "Initial", "Protected", "Initial example.com"];
    assert_eq!(infos(&packets, ""), all);
    assert_eq!(infos(&packets, "example.com"), all[3..]);
    // Chosen, any of its packets says it, and which bytes it was in.
    for (id, said) in [(1, true), (2, false), (4, true)] {
        let Event::Packet { layers, .. } = packets.packet(id) else {
            panic!()
        };
        let fields = &layers.last().unwrap().fields;
        let name = fields.iter().find(|field| field.name == "Server name");
        assert_eq!(name.is_some(), said, "{id}");
        assert!(name.is_none_or(|name| name.value == "example.com" && name.start < name.end));
    }
    let (_, first) = rows(&packets, &query("example.com"));
    let (_, sealed) = talk(&packets, first[0].conversation.unwrap());
    let sealed = sealed.unwrap();
    assert_eq!(
        (&*sealed.protocol, sealed.host.as_deref()),
        ("QUIC", Some("example.com"))
    );
    // Also from a file.
    assert_eq!(infos(&reopened(&saved(&mut packets)), ""), all);
}

fn timeline(packets: &Packets, query: &Query) -> (u64, u64, Vec<Moment>) {
    match packets.timeline(query) {
        Event::Timeline {
            start_us,
            step_us,
            moments,
        } => (start_us, step_us, moments),
        other => panic!("{other:?}"),
    }
}

/// Some 40 s: every 100 ms one that comes, and every second one that goes, sent twice.
fn forty_seconds() -> Packets {
    let mut packets = Packets::default();
    add(&mut packets, 0, tcp(50_000, SYN, false));
    for n in 1..400_u32 {
        let said = [7; 100];
        add(
            &mut packets,
            u64::from(n) * 100_000,
            piece(WEB, PROGRAM, ACK, (100 * n, 1), &said),
        );
        if n % 10 == 0 {
            for again in 0..2 {
                let at = u64::from(n) * 100_000 + 10 + again;
                add(
                    &mut packets,
                    at,
                    piece(PROGRAM, WEB, ACK, (n, 1), &said[..10]),
                );
            }
        }
    }
    packets
}

#[test]
fn over_time_it_adds_up_to_the_same_as_the_list() {
    let packets = forty_seconds();
    let talk = rows(&packets, &query("")).1[1].conversation.unwrap();
    let followed = Query {
        traffic: Some(Traffic::Conversation(talk)),
        ..query("")
    };
    for query in [
        query(""),
        query("pid:abc"),
        query("port:50000"),
        query("issue:repeated"),
        followed,
    ] {
        if query.filter == "pid:abc" {
            // What cannot be searched for is said as in the list.
            let refused = packets.query(&query, &Atlas::default());
            assert!(matches!(refused, Event::Error { .. }));
            assert_eq!(packets.timeline(&query), refused);
            continue;
        }
        let all = Query {
            limit: 1_000,
            ..query.clone()
        };
        let (total, rows) = rows(&packets, &all);
        assert!(total > 10, "{total} {query:?}");
        let (start, step, moments) = timeline(&packets, &query);
        assert_eq!(step, 500_000, "{query:?}");
        assert!(moments.len() <= 120);
        let mut expected = vec![Moment::default(); moments.len()];
        for (place, row) in rows.iter().enumerate() {
            let moment = &mut expected[((row.at_us - start) / step) as usize];
            if moment.packets == 0 {
                moment.row = place as u32;
            }
            moment.packets += 1;
            moment.losses += u32::from(row.issue == Some(Issue::Repeated));
            moment.bytes += u64::from(row.bytes);
            match row.inbound.unwrap() {
                true => moment.down_bytes += u64::from(row.bytes),
                false => moment.up_bytes += u64::from(row.bytes),
            }
        }
        assert_eq!(moments, expected, "{query:?}");
    }
    let losses: u32 = timeline(&packets, &query(""))
        .2
        .iter()
        .map(|moment| moment.losses)
        .sum();
    let listed = sums(&packets, Traffic::Conversations, "");
    assert_eq!(losses, listed.iter().map(|row| row.losses).sum::<u32>());
    assert!(losses >= 39, "{losses}");
}

#[test]
fn over_time_however_short_or_long_it_is() {
    assert_eq!(timeline(&Packets::default(), &query("")).2, []);
    for (last, step, count) in [
        (0, 1_000, 1),
        (119_999, 1_000, 120),
        (120_000, 2_000, 61),
        (3_600_000_000, 60_000_000, 61),
        (86_400_000_000, 900_000_000, 97),
        // From files with clocks that make no sense.
        (1_800_000_000_000_000, 29_491_200_000_000, 62),
        (u64::MAX, 241_591_910_400_000_000, 77),
    ] {
        let mut packets = Packets::default();
        for at in [0, last] {
            // As they come from a file, not knowing which way.
            restore(&mut packets, at, tcp(50_000, SYN, false), None);
        }
        let (start, found, moments) = timeline(&packets, &query(""));
        assert_eq!((start, found, moments.len()), (0, step, count), "{last}");
        assert_eq!(
            moments.last().unwrap().packets,
            if last == 0 { 2 } else { 1 }
        );
    }
}

#[test]
fn over_time_each_moment_leads_to_its_first_packet() {
    let mut packets = Packets::default();
    // The third one comes late: it is of the same moment as the first one.
    for at in [1_000_000, 1_020_000, 1_000_500, 1_040_000] {
        add(&mut packets, at, tcp(50_000, ACK, false));
    }
    let (start, step, moments) = timeline(&packets, &query(""));
    assert_eq!((start, step), (0, 1_000));
    let some: Vec<_> = moments.iter().filter(|moment| moment.packets > 0).collect();
    let rows: Vec<_> = some
        .iter()
        .map(|moment| (moment.row, moment.packets))
        .collect();
    assert_eq!(rows, [(0, 2), (1, 1), (3, 1)]);
}

#[test]
fn a_mark_leaves_nothing_out() {
    let packets = sample();
    let marked = |filter: &str, marks: &[&str]| {
        let query = Query {
            marks: marks.iter().map(|mark| mark.to_string()).collect(),
            ..query(filter)
        };
        let (_, rows) = rows(&packets, &query);
        rows.iter().map(|row| row.mark).collect::<Vec<_>>()
    };
    assert_eq!(marked("", &[]), [None; 3]);
    // The first one that finds it wins, and an empty one finds nothing.
    let all = ["", "port:50001", "chrome"];
    assert_eq!(marked("", &all), [Some(2), Some(2), Some(1)]);
    assert_eq!(marked("", &["", "tcp", "chrome"]), [Some(1); 3]);
    // Together with a search, which does leave out.
    assert_eq!(marked("50001", &all), [Some(1)]);

    let query = Query {
        marks: vec!["site:x".into()],
        ..query("")
    };
    let refused = packets.query(&query, &Atlas::default());
    let no_field = matches!(
        refused,
        Event::Error {
            code: ErrorCode::NoField,
            ..
        }
    );
    assert!(no_field, "{refused:?}");
}

#[test]
fn from_one_marked_packet_to_the_next() {
    let packets = sample();
    let next = |filter: &str, mark: &str, after: Option<u64>| match packets.next(
        &query(filter),
        mark,
        after,
    ) {
        Event::Next { row } => row,
        other => panic!("{other:?}"),
    };
    assert_eq!(next("", "chrome", None), Some(0));
    assert_eq!(next("", "chrome", Some(1)), Some(1));
    // After the last one, the first again; also from one that does not match.
    assert_eq!(next("", "chrome", Some(2)), Some(0));
    assert_eq!(next("", "50001", Some(1)), Some(2));
    assert_eq!(next("", "50001", Some(3)), Some(2), "the only one");
    // The place is the one it has among those that are listed.
    assert_eq!(next("port:50001", "tcp", None), Some(0));
    assert_eq!(next("port:50001", "chrome", None), None);
    assert_eq!(next("", "nothing like this", Some(1)), None);
    assert_eq!(next("", "", None), None);
    let refused = packets.next(&query(""), "port:x", None);
    let bad = matches!(
        refused,
        Event::Error {
            code: ErrorCode::BadValue,
            ..
        }
    );
    assert!(bad, "{refused:?}");
}
