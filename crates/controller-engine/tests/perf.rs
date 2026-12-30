//! Performance thresholds. They only make sense optimized:
//! `cargo test --release -p controller-engine --test perf -- --ignored`

use std::{
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use controller_dissect::{RAW_IP, dissect};
use controller_engine::{
    alerts::Alerts,
    journal::{Archive, Day, Journal, KEPT, Route, Shelf, Sum},
    monitor::Monitor,
    packets::{Packets, Program},
    places::Atlas,
    source::RawPacket,
    system::*,
};
use controller_protocol::*;

const PROCESSES: u32 = 300;
const FLOWS: u32 = 10_000;
const EVENTS: u32 = 1_000_000;

#[test]
#[ignore = "release"]
fn a_million_events_and_a_hundred_queries() {
    let mut monitor = Monitor::new(Coverage {
        level: Level::Full,
        reason: None,
    });
    let process = |pid| ProcessInfo {
        pid,
        started_ms: 1,
        parent_pid: pid / 4,
        name: format!("program-{pid}.exe"),
        path: Some(format!(r"C:\Program Files\program-{pid}.exe")),
        command_line: None,
        user: None,
    };
    monitor.set_processes((1..=PROCESSES).map(process).collect(), 0);

    let start = Instant::now();
    for n in 0..EVENTS {
        let flow = n % FLOWS;
        let event = SourceEvent::Traffic {
            proto: Proto::Tcp,
            local: SocketAddr::new(Ipv4Addr::new(192, 168, 1, 10).into(), 50_000),
            remote: SocketAddr::new(Ipv4Addr::from(0x0b00_0000 + flow).into(), 443),
            pid: 1 + flow % PROCESSES,
            received: n % 3 != 0,
            bytes: 1_400,
        };
        monitor.apply(event, 1_000);
    }
    let events = start.elapsed();

    let query = |view, column| Query {
        view,
        filter: "program".into(),
        sort: Some(Sort { column, desc: true }),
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
    };
    let start = Instant::now();
    for _ in 0..50 {
        let event = monitor.query(&query(View::Connections, Column::DownBytes), 2_000);
        assert!(matches!(event, Event::ConnectionRows { total: FLOWS, .. }));
        let event = monitor.query(&query(View::Processes, Column::DownRate), 2_000);
        assert!(matches!(
            event,
            Event::ProcessRows {
                total: PROCESSES,
                ..
            }
        ));
    }
    let queries = start.elapsed();

    println!("events {events:?}, queries {queries:?}");
    // Four times what was measured on 2026-12-22 on a Core Ultra 9 185H: 88 and 565 ms.
    assert!(events < Duration::from_millis(360));
    assert!(queries < Duration::from_millis(2_300));
}

/// 300,000 packets of 830 bytes are 20 seconds at 100 Mbit/s: reading them must leave time for
/// everything else, and searching must not be noticed in the window.
#[test]
#[ignore = "release"]
fn a_full_memory_of_packets() {
    const PACKETS: u32 = 300_000;
    let ours = HashSet::from([IpAddr::from([192, 168, 1, 10])]);
    let mut packets = Packets::default();
    let start = Instant::now();
    for n in 0..PACKETS {
        // IPv4 and TCP, from one of 1,000 connections, with encrypted data.
        let mut data = vec![
            0x45, 0, 3, 62, 0, 0, 0, 0, 64, 6, 0, 0, 192, 168, 1, 10, 1, 2, 3, 4,
        ];
        data.extend((50_000 + n as u16 % 1_000).to_be_bytes());
        data.extend([1, 187, 0, 0, 0, 5, 0, 0, 0, 9, 0x50, 0x10, 1, 0, 0, 0, 0, 0]);
        data.extend([23, 3, 3, 3, 17]);
        data.resize(830, 7);
        let read = dissect(RAW_IP, &data);
        let raw = RawPacket {
            ts_us: n.into(),
            orig_len: 830,
            data,
        };
        packets.add(raw, RAW_IP, read, &ours);
    }
    let read = start.elapsed();

    let mut query = Query {
        view: View::Packets,
        filter: "tls 50999".into(),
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
    };
    let start = Instant::now();
    for _ in 0..10 {
        assert!(matches!(
            packets.query(&query, &Atlas::default()),
            Event::PacketRows { total: 1.., .. }
        ));
    }
    let searches = start.elapsed() / 10;
    query.filter = "ip:1.2.0.0/16 port:50999 -program:x".into();
    let start = Instant::now();
    let found = packets.query(&query, &Atlas::default());
    let fields = start.elapsed();
    assert!(matches!(found, Event::PacketRows { total: 1.., .. }));
    query.filter.clear();
    let start = Instant::now();
    let Event::PacketRows { total, .. } = packets.query(&query, &Atlas::default()) else {
        panic!()
    };
    let list = start.elapsed();
    let start = Instant::now();
    let Event::Timeline { moments, .. } = packets.timeline(&query) else {
        panic!()
    };
    let timeline = start.elapsed();
    assert_eq!(
        moments.iter().map(|moment| moment.packets).sum::<u32>(),
        total
    );
    // What a whole page is painted with, and going through all of it for nothing.
    query.marks = ["ip:9.9.9.0/24", "port:1", "nothing"]
        .map(String::from)
        .to_vec();
    let start = Instant::now();
    let found = packets.query(&query, &Atlas::default());
    let marked = start.elapsed();
    assert!(matches!(found, Event::PacketRows { total: 1.., .. }));
    let start = Instant::now();
    let nowhere = packets.next(&query, "ip:9.9.9.0/24", None);
    let next = start.elapsed();
    assert_eq!(nowhere, Event::Next { row: None });
    // So as to write them: meanwhile nobody can look at them. Each one with its program.
    let program = Program {
        key: None,
        name: "chrome.exe".into(),
        path: None,
        services: vec![],
    };
    for (flow, ..) in packets.pending() {
        packets.belongs(flow, 10, Some(program.clone()));
    }
    let start = Instant::now();
    let all = packets.all();
    let copied = start.elapsed();
    assert_eq!(all.len() as u32, total);
    println!(
        "{total} packets: read in {read:?}, search {searches:?}, by fields {fields:?}, list {list:?}, over time {timeline:?}, marked {marked:?}, next {next:?}, copied {copied:?}"
    );
    assert!(copied < Duration::from_millis(300), "{copied:?}");
    assert!(marked < Duration::from_millis(10), "{marked:?}");
    assert!(next < Duration::from_millis(200), "{next:?}");
    assert!(timeline < Duration::from_millis(100), "{timeline:?}");
    assert!(read < Duration::from_secs(4), "{read:?}");
    assert!(searches < Duration::from_millis(100), "{searches:?}");
}

/// A year of 3,000 rows a day, as they come from the disk, to 100,000 different places.
struct Year(Vec<Vec<u8>>);

impl Archive for Year {
    fn days(&self) -> io::Result<Vec<u32>> {
        Ok((1..=self.0.len() as u32).collect())
    }
    fn load(&self, day: u32) -> io::Result<Day> {
        Ok(serde_json::from_slice(&self.0[day as usize - 1])?)
    }
    fn save(&self, _: u32, _: &Day) -> io::Result<()> {
        unreachable!()
    }
    fn remove(&self, _: u32) -> io::Result<()> {
        unreachable!()
    }
    fn clear(&self) -> io::Result<()> {
        unreachable!()
    }
    fn load_alerts(&self) -> io::Result<Alerts> {
        unreachable!()
    }
    fn save_alerts(&self, _: &Alerts) -> io::Result<()> {
        unreachable!()
    }
}

#[test]
#[ignore = "release"]
fn a_year_of_history() {
    let day = |day: u32| {
        let mut rows = Day::default();
        for n in 0..3_000 {
            let place = (day * 3_000 + n) % 100_000;
            let route = Route {
                name: format!("program-{}.exe", place % 50),
                host: format!("server-{place}.example.com"),
                port: 443,
                inbound: false,
                proto: Proto::Tcp,
                country: Some([b'A' + (place % 25) as u8, b'A' + (place % 8) as u8]),
            };
            let sum = Sum {
                down: 10_000,
                up: 500,
                connections: 3,
            };
            rows.add((n % 24) as u8, route, sum);
        }
        serde_json::to_vec(&rows).unwrap()
    };
    let year = Year((1..=KEPT).map(day).collect());
    let size = year.0.iter().map(Vec::len).sum::<usize>() >> 20;
    let past = Past {
        days: KEPT,
        back: 0,
        by: By::Connection,
    };
    let journal = Journal::default();
    let want = journal.want(past, KEPT);
    let start = Instant::now();
    let shelf = Shelf::read(&year, &want);
    let read = start.elapsed();
    let query = Query {
        view: View::History,
        filter: "example".into(),
        sort: Some(Sort {
            column: Column::Total,
            desc: true,
        }),
        process: None,
        active: false,
        reach: None,
        past: Some(past),
        traffic: None,
        severity: None,
        marks: vec![],
        spanish: false,
        offset: 0,
        limit: 50,
    };
    let countries: Vec<_> = (0..200_u8)
        .map(|n| {
            let code: String = [b'A' + n / 8, b'A' + n % 8]
                .map(char::from)
                .iter()
                .collect();
            let (es, en) = (format!("País {n}"), format!("Country {n}"));
            Country { code, es, en }
        })
        .collect();
    let start = Instant::now();
    let found = journal.find(&shelf, &want, past.by, &query, |_| None, &countries);
    let search = start.elapsed();
    assert_eq!(found.ok().map(|found| found.rows.len()), Some(100_000));
    println!("{size} MB, read {read:?}, search {search:?}");
    // Four times what was measured on 2026-12-24 on a Core Ultra 9 185H: 620 and 124 ms.
    assert!(read < Duration::from_millis(2_500));
    assert!(search < Duration::from_millis(500));
}

/// At 100 Mbit/s some 10,000 fit in a second.
#[test]
#[ignore = "release"]
fn a_flood_of_quic_connections() {
    const PACKETS: u32 = 20_000;
    let mut all = include_str!("../../controller-dissect/tests/fixtures/quic.txt").lines();
    let hex = all.find_map(|line| line.strip_prefix("one ")).unwrap();
    let mut data = vec![
        0x45, 0, 4, 204, 0, 0, 0, 0, 64, 17, 0, 0, 192, 168, 1, 10, 1, 2, 3, 4,
    ];
    data.extend([0, 0, 1, 187, 4, 184, 0, 0]);
    data.extend(
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap()),
    );
    let ours = HashSet::from([IpAddr::from([192, 168, 1, 10])]);
    let mut packets = Packets::default();
    let start = Instant::now();
    for n in 0..PACKETS {
        data[20..22].copy_from_slice(&(n as u16).to_be_bytes());
        let read = dissect(RAW_IP, &data);
        let raw = RawPacket {
            ts_us: n.into(),
            orig_len: 1_228,
            data: data.clone(),
        };
        packets.add(raw, RAW_IP, read, &ours);
    }
    let each = start.elapsed() / PACKETS;
    println!("{each:?} for each of them");
    assert!(each < Duration::from_micros(100), "{each:?}");
}
