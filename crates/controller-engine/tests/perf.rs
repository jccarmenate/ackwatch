//! Performance thresholds. They only make sense optimized:
//! `cargo test --release -p controller-engine --test perf -- --ignored`

use std::{
    net::{Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use controller_engine::{monitor::Monitor, system::*};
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
