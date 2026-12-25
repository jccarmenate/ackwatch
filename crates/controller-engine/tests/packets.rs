use std::{collections::HashSet, net::IpAddr, path::Path};

use controller_dissect::{RAW_IP, dissect};
use controller_engine::{
    packets::{Packets, Program},
    replay::PcapFileSource,
    source::{PacketSource, RawPacket},
};
use controller_protocol::*;

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

/// Between 192.168.1.10, which is this machine, and 1.2.3.4:443.
fn tcp(port: u16, flags: u8, inbound: bool) -> Vec<u8> {
    let mut data = vec![0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0];
    let (ours, theirs) = ([192, 168, 1, 10], [1, 2, 3, 4]);
    let (port, web) = (port.to_be_bytes(), 443_u16.to_be_bytes());
    let ends = match inbound {
        true => [theirs, ours].concat().into_iter().chain(web).chain(port),
        false => [ours, theirs].concat().into_iter().chain(port).chain(web),
    };
    data.extend(ends);
    data.extend([0, 0, 0, 5, 0, 0, 0, 9, 0x50, flags, 0x10, 0, 0, 0, 0, 0]);
    data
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
        key: ProcessKey { pid, started_ms: 1 },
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
        offset: 0,
        limit: 50,
    }
}

fn rows(packets: &Packets, query: &Query) -> (u32, Vec<PacketRow>) {
    match packets.query(query) {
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
    let packets = sample();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("José.pcapng");
    assert_eq!(packets.save(&path).unwrap(), 3);
    let bytes = std::fs::read(&path).unwrap();
    let says = |text: &[u8]| bytes.windows(text.len()).any(|part| part == text);
    assert!(says(b"Chrome.exe (10)"));

    let mut source = PcapFileSource::open(&path).unwrap();
    assert_eq!(u32::from(source.link_type()), RAW_IP);
    let first = source.next_packet().unwrap().unwrap();
    assert_eq!((first.ts_us, first.orig_len), (1_000_000, 40));
    assert_eq!(first.data, tcp(50_000, SYN, false));
    assert!(packets.save(Path::new("nowhere/a.pcapng")).is_err());
}

#[test]
fn as_a_table() {
    let (csv, count) = sample().csv(&query("chrome"), ';');
    assert_eq!(count, 2);
    let lines: Vec<_> = csv.trim_start_matches('\u{feff}').lines().collect();
    assert_eq!(
        lines[0],
        "time;name;pid;direction;source;destination;proto;bytes;info"
    );
    assert_eq!(
        lines[2],
        "0.000250;Chrome.exe;10;in;1.2.3.4:443;192.168.1.10:50000;TCP;40;SYN ACK seq=5 ack=9 win=4096 len=0"
    );
}
